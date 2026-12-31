//! Integration tests for the blind encrypted attachment blob store (`ICR ATTACH-001`, WP2).
//!
//! Covers:
//! - Full 1:1 multi-part upload -> complete -> fetch -> ack -> immediate hard-delete (disk + DB).
//! - 3-member group chat (host uploader AND guest uploader in both ack orders): blob persists
//!   for offline members and is immediately hard-deleted once ALL recipients ack.
//! - Group private DM (`recipient_grants` subset) isolation & immediate delete.
//! - Member removal blocks future fetches with uniform `404` and triggers immediate hard-delete
//!   when the last unacked member is removed.
//! - Cascade cleanup on 1:1 grant revoke, share revoke, session stop, and uploader `DELETE`.
//! - Uniform `404` on wrong token, missing token, unknown blob, non-cohort device, revoked grant,
//!   incomplete blob, and expired blob.
//! - Idempotent create & part resume + conflicting params/hash `409` + oversized create/part `413`.
//! - Large part uploads (`> 2 MiB`, e.g. `4 MiB`, exact `25 MiB` boundary, and `25 MiB + 1` `413`)
//!   proving Laravel/Axum's default 2 MiB `LimitBody` is overridden on `PUT /api/v1/blobs/{id}/parts/{n}`.
//! - `AGENTCHAT_BLOBS=off` omits `ServerInfo.blobs` and rejects `/api/v1/blobs*` with `503`.
//! - Hourly `mailbox:prune` sweeps expired (> 7 d) and stale incomplete (> 24 h) blobs from DB and disk.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use agentchat_crypto::{
    BLOB_PART_PLAIN_BYTES_DEFAULT, BLOB_PART_SEALED_MAX_BYTES, BLOB_TAG_LEN, BlobKeys, BlobLayout,
    derive_blob_keys, open_blob_part, padded_len, seal_blob_part,
};
use agentchat_protocol::{
    AnsweringMode, B64, BlobId, BlobSecret, GrantId, ShareDescriptor, ShareId, SharedSessionId,
    Timestamp,
};
use app::domain::limits::{BLOB_MAX_SEALED_BYTES, BLOB_PART_MAX_BYTES, BLOB_TTL_S};
use app::store::blobs::{self, BlobStorage, blob_dir, part_key};
use futures_util::StreamExt as _;
use laravel::axum::http::{HeaderMap, StatusCode};
use laravel::testing::prelude::*;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use support::{TestDevice, TestShare, enroll, now_ms, pair, random10, random32, redeem, rng, user};

struct SealedBlobFixture {
    id: BlobId,
    keys: BlobKeys,
    layout: BlobLayout,
    parts: Vec<Vec<u8>>,
    part_hashes: Vec<[u8; 32]>,
    sealed_bytes: u64,
    part_bytes: u32,
    sealed_sha256: [u8; 32],
}

impl SealedBlobFixture {
    fn build(plain: Vec<u8>, part_plain_bytes: u32, seed: u8) -> Self {
        let mut r = rng(seed);
        let id = BlobId::from_timestamp_and_random(now_ms(), random10(&mut r));
        let secret = BlobSecret::from_bytes(random32(&mut r));
        let keys = derive_blob_keys(&secret, &id);
        let padded_size = padded_len(plain.len() as u64);
        let mut padded = vec![0u8; usize::try_from(padded_size).unwrap()];
        padded[..plain.len()].copy_from_slice(&plain);
        let layout = BlobLayout {
            blob: id.clone(),
            padded_size,
            part_size: part_plain_bytes,
        };
        let part_count = agentchat_crypto::blob_part_count(&layout);
        let mut parts = Vec::with_capacity(part_count as usize);
        let mut part_hashes = Vec::with_capacity(part_count as usize);
        let mut full_hasher = Sha256::new();
        let mut sealed_bytes = 0u64;
        let mut offset = 0usize;
        for idx in 0..part_count {
            let chunk_len = agentchat_crypto::expected_part_plain_len(&layout, idx).unwrap();
            let ct =
                seal_blob_part(&keys, &layout, idx, &padded[offset..offset + chunk_len]).unwrap();
            offset += chunk_len;
            let part_sha: [u8; 32] = Sha256::digest(&ct).into();
            full_hasher.update(&ct);
            sealed_bytes += ct.len() as u64;
            part_hashes.push(part_sha);
            parts.push(ct);
        }
        let sealed_sha256: [u8; 32] = full_hasher.finalize().into();
        let part_bytes = part_plain_bytes + u32::try_from(BLOB_TAG_LEN).unwrap();
        Self {
            id,
            keys,
            layout,
            parts,
            part_hashes,
            sealed_bytes,
            part_bytes,
            sealed_sha256,
        }
    }

    fn fetch_token_b64(&self) -> String {
        B64(self.keys.fetch_token.to_vec()).encode()
    }

    fn create_payload(
        &self,
        grant: &GrantId,
        recipient_grants: &[GrantId],
        delete_on_ack: bool,
    ) -> serde_json::Value {
        let mut body = json!({
            "id": self.id,
            "grant": grant,
            "fetch_verifier": B64(self.keys.fetch_verifier.to_vec()),
            "sealed_bytes": self.sealed_bytes,
            "part_bytes": self.part_bytes,
            "sealed_sha256": B64(self.sealed_sha256.to_vec()),
            "delete_on_ack": delete_on_ack,
        });
        if !recipient_grants.is_empty() {
            body["recipient_grants"] = json!(recipient_grants);
        }
        body
    }

    async fn upload_all(
        &self,
        app: &Application,
        uploader: &TestDevice,
        grant: &GrantId,
        recipient_grants: &[GrantId],
        delete_on_ack: bool,
    ) {
        app.post("/api/v1/blobs")
            .token(&uploader.token)
            .json(self.create_payload(grant, recipient_grants, delete_on_ack))
            .await
            .assert_created();

        for (idx, (bytes, hash)) in self.parts.iter().zip(&self.part_hashes).enumerate() {
            app.put(format!("/api/v1/blobs/{}/parts/{idx}", self.id))
                .token(&uploader.token)
                .header("x-agentchat-part-sha256", hex::encode(hash))
                .body(bytes.clone())
                .await
                .assert_no_content();
        }

        app.post(format!("/api/v1/blobs/{}/complete", self.id))
            .token(&uploader.token)
            .await
            .assert_ok()
            .assert_json_path("complete", true);
    }
}

/// Fetches raw binary response bytes from `GET /api/v1/blobs/{id}/parts/{n}` over a real
/// loopback HTTP/1.1 connection so arbitrary non-UTF8 ciphertext can be authenticated & decrypted.
async fn fetch_part_bytes(
    app: &Application,
    device: &TestDevice,
    blob_id: &BlobId,
    part_index: u32,
    fetch_token: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = app.clone().into_router();
    let server_task = laravel::task::spawn(async move {
        let _ = laravel::axum::serve(listener, router.into_make_service()).await;
    });

    let url = format!("http://{addr}/api/v1/blobs/{blob_id}/parts/{part_index}");
    let response = laravel::http::client::PendingRequest::new()
        .get(url)
        .headers([
            ("host", "chat.test"),
            ("authorization", &format!("Bearer {}", device.token)),
            ("x-agentchat-blob-token", fetch_token),
        ])
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.bytes().to_vec();
    server_task.abort();
    (status, headers, bytes)
}

async fn blob_files_on_disk(blob_id: &BlobId) -> Vec<String> {
    let storage = laravel::resolve::<BlobStorage>().await.unwrap();
    let disk = storage.disk().expect("blob storage enabled");
    let dir = blob_dir(blob_id.as_str());
    let mut files = Vec::new();
    let mut stream = disk.all_files(&dir);
    while let Some(entry) = stream.next().await {
        if let Ok(path) = entry {
            files.push(path);
        }
    }
    files
}

async fn blob_part_exists_on_disk(blob_id: &BlobId, part_index: u32) -> bool {
    let prefix = format!("{}/{part_index:06}_", blob_dir(blob_id.as_str()));
    blob_files_on_disk(blob_id)
        .await
        .iter()
        .any(|path| path.starts_with(&prefix))
}

struct GroupTrio {
    host: TestDevice,
    bob: TestDevice,
    carol: TestDevice,
    share: TestShare,
    grant_bob: GrantId,
    grant_carol: GrantId,
}

async fn create_group_trio(app: &Application) -> GroupTrio {
    let host_user = user("alice").await;
    let bob_user = user("bob").await;
    let carol_user = user("carol").await;
    let host = enroll(app, &host_user, "alice-host", 11).await;
    let bob = enroll(app, &bob_user, "bob-guest", 12).await;
    let carol = enroll(app, &carol_user, "carol-guest", 13).await;

    let mut r = rng(14);
    let now = now_ms();
    let id = ShareId::from_timestamp_and_random(now, random10(&mut r));
    let session = SharedSessionId::from_timestamp_and_random(now, random10(&mut r));
    let secret = random32(&mut r);
    let derived = agentchat_crypto::derive_share_link_keys(&secret, &id);
    let descriptor = ShareDescriptor {
        session_label: "design-review-group".into(),
        owner_display: "Alice".into(),
        harness: "claude-code".into(),
        answering_hint: AnsweringMode::SharedContextOnly,
        created_at: Timestamp(now),
        group: true,
        owner_handle: None,
    };
    let sealed = agentchat_crypto::seal_share_descriptor(
        &derived.descriptor_aes_key,
        &id,
        &serde_json::to_vec(&descriptor).unwrap(),
        &mut r,
    )
    .unwrap();
    let share_req = json!({
        "id": id,
        "shared_session": session,
        "title": "Design Review Group",
        "runs_in": "claude-code",
        "answering_mode": AnsweringMode::SharedContextOnly,
        "sealed_descriptor": B64(sealed),
        "redeem_verifier": B64(derived.redeem_verifier.to_vec()),
        "max_redemptions": 10,
        "expires_at": now + 86_400_000,
        "public_meta": { "harness": "claude-code", "wakes_by_itself": false },
        "group": true,
    });
    let created = app
        .post("/api/v1/shares")
        .token(&host.token)
        .json(share_req)
        .await;
    created.assert_created();

    let share = TestShare {
        id,
        session,
        secret,
        derived,
        record: created.json(),
    };
    let grant_bob = redeem(app, &bob, &share).await;
    let grant_carol = redeem(app, &carol, &share).await;

    GroupTrio {
        host,
        bob,
        carol,
        share,
        grant_bob,
        grant_carol,
    }
}

#[laravel::test]
async fn one_to_one_upload_fetch_decrypt_ack_hard_deletes_immediately(app: Application) {
    // Verify `/.well-known/agent-chat` advertises exact 25 MiB part / 80 MiB max / 7 d TTL.
    app.get("/.well-known/agent-chat")
        .await
        .assert_ok()
        .assert_json_path("blobs.max_blob_bytes", BLOB_MAX_SEALED_BYTES)
        .assert_json_path("blobs.part_bytes", BLOB_PART_MAX_BYTES)
        .assert_json_path("blobs.ttl_s", BLOB_TTL_S);

    let p = pair(&app).await;
    // 250-byte plaintext with 100-byte plain parts -> 3 STREAM parts.
    let plain: Vec<u8> = (0..250u16)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let fixture = SealedBlobFixture::build(plain.clone(), 100, 21);
    assert_eq!(fixture.parts.len(), 3);

    fixture
        .upload_all(&app, &p.alice, &p.grant, &[], true)
        .await;

    for idx in 0..3u32 {
        assert!(blob_part_exists_on_disk(&fixture.id, idx).await);
    }

    // Bob fetches metadata & all 3 parts, verifying security headers and decrypting exact bytes.
    let tok = fixture.fetch_token_b64();
    app.get(format!("/api/v1/blobs/{}", fixture.id))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_ok()
        .assert_header("cache-control", "private, no-store")
        .assert_json_path("complete", true)
        .assert_json_path("parts", 3)
        .assert_json_path("fetched", false);

    let mut decrypted = Vec::new();
    for idx in 0..3u32 {
        let (status, headers, ct) = fetch_part_bytes(&app, &p.bob, &fixture.id, idx, &tok).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get("content-type").and_then(|v| v.to_str().ok()),
            Some("application/octet-stream")
        );
        assert_eq!(
            headers.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        assert_eq!(
            headers
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(ct, fixture.parts[idx as usize]);
        let pt = open_blob_part(&fixture.keys, &fixture.layout, idx, &ct).unwrap();
        decrypted.extend_from_slice(&pt);
    }
    assert_eq!(&decrypted[..plain.len()], plain.as_slice());

    // Bob acks -> immediate hard-delete from BOTH storage disk AND DB!
    app.post(format!("/api/v1/blobs/{}/ack", fixture.id))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_no_content();

    for idx in 0..3u32 {
        assert!(
            !blob_part_exists_on_disk(&fixture.id, idx).await,
            "part {idx} must be deleted from storage immediately on 1:1 ack"
        );
    }
    app.assert_database_empty("blobs").await;
    app.assert_database_empty("blob_parts").await;
    app.assert_database_empty("blob_recipients").await;

    // Subsequent GETs return uniform 404.
    app.get(format!("/api/v1/blobs/{}", fixture.id))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();
    app.get(format!("/api/v1/blobs/{}/parts/0", fixture.id))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();
}

#[laravel::test]
async fn group_chat_persists_for_offline_member_and_deletes_once_all_ack(app: Application) {
    let g = create_group_trio(&app).await;

    // Case 1: Host (Alice) uploads broadcast -> Bob acks -> blob STAYS for offline Carol -> Carol acks -> DELETED!
    let fixture = SealedBlobFixture::build(b"group broadcast from host".to_vec(), 256, 31);
    fixture
        .upload_all(&app, &g.host, &g.grant_bob, &[], true)
        .await;
    let tok = fixture.fetch_token_b64();

    // Bob fetches & acks while Carol is offline.
    let (status, _, ct_bob) = fetch_part_bytes(&app, &g.bob, &fixture.id, 0, &tok).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct_bob, fixture.parts[0]);
    app.post(format!("/api/v1/blobs/{}/ack", fixture.id))
        .token(&g.bob.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_no_content();

    // Blob MUST still exist for offline Carol!
    assert!(blob_part_exists_on_disk(&fixture.id, 0).await);
    app.assert_database_count("blobs", 1).await;

    // Duplicate ack from Bob must NOT prematurely delete Carol's blob!
    app.post(format!("/api/v1/blobs/{}/ack", fixture.id))
        .token(&g.bob.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_no_content();
    assert!(blob_part_exists_on_disk(&fixture.id, 0).await);

    // Carol comes online the next day, fetches & acks -> IMMEDIATELY hard-deleted!
    app.travel(1.days());
    let (status, _, ct_carol) = fetch_part_bytes(&app, &g.carol, &fixture.id, 0, &tok).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct_carol, fixture.parts[0]);
    app.post(format!("/api/v1/blobs/{}/ack", fixture.id))
        .token(&g.carol.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_no_content();

    assert!(!blob_part_exists_on_disk(&fixture.id, 0).await);
    app.assert_database_empty("blobs").await;
    app.get(format!("/api/v1/blobs/{}", fixture.id))
        .token(&g.carol.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();

    // Case 2: Guest (Bob) uploads broadcast -> Carol acks FIRST -> blob STAYS for Host! -> Host acks -> DELETED!
    let guest_fixture_a = SealedBlobFixture::build(b"guest upload order A".to_vec(), 256, 32);
    guest_fixture_a
        .upload_all(&app, &g.bob, &g.grant_bob, &[], true)
        .await;
    let tok_a = guest_fixture_a.fetch_token_b64();

    app.post(format!("/api/v1/blobs/{}/ack", guest_fixture_a.id))
        .token(&g.carol.token)
        .header("x-agentchat-blob-token", &tok_a)
        .await
        .assert_no_content();
    assert!(
        blob_part_exists_on_disk(&guest_fixture_a.id, 0).await,
        "blob must wait for group host ack when guest uploaded"
    );

    let (status, _, ct_host) =
        fetch_part_bytes(&app, &g.host, &guest_fixture_a.id, 0, &tok_a).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct_host, guest_fixture_a.parts[0]);
    app.post(format!("/api/v1/blobs/{}/ack", guest_fixture_a.id))
        .token(&g.host.token)
        .header("x-agentchat-blob-token", &tok_a)
        .await
        .assert_no_content();
    assert!(!blob_part_exists_on_disk(&guest_fixture_a.id, 0).await);
    app.assert_database_empty("blobs").await;

    // Case 3: Guest (Bob) uploads broadcast -> Host acks FIRST -> blob STAYS for Carol! -> Carol acks -> DELETED!
    let guest_fixture_b = SealedBlobFixture::build(b"guest upload order B".to_vec(), 256, 33);
    guest_fixture_b
        .upload_all(&app, &g.bob, &g.grant_bob, &[], true)
        .await;
    let tok_b = guest_fixture_b.fetch_token_b64();

    app.post(format!("/api/v1/blobs/{}/ack", guest_fixture_b.id))
        .token(&g.host.token)
        .header("x-agentchat-blob-token", &tok_b)
        .await
        .assert_no_content();
    assert!(
        blob_part_exists_on_disk(&guest_fixture_b.id, 0).await,
        "blob must stay for Carol after Host acks"
    );

    app.post(format!("/api/v1/blobs/{}/ack", guest_fixture_b.id))
        .token(&g.carol.token)
        .header("x-agentchat-blob-token", &tok_b)
        .await
        .assert_no_content();
    assert!(!blob_part_exists_on_disk(&guest_fixture_b.id, 0).await);
    app.assert_database_empty("blobs").await;

    // Case 4: Host private group DM targeting ONLY Bob -> Carol gets uniform 404, Bob ack deletes immediately!
    let dm = SealedBlobFixture::build(b"private dm to bob".to_vec(), 256, 34);
    dm.upload_all(
        &app,
        &g.host,
        &g.grant_bob,
        std::slice::from_ref(&g.grant_bob),
        true,
    )
    .await;
    let tok_dm = dm.fetch_token_b64();

    app.get(format!("/api/v1/blobs/{}/parts/0", dm.id))
        .token(&g.carol.token)
        .header("x-agentchat-blob-token", &tok_dm)
        .await
        .assert_not_found();

    app.post(format!("/api/v1/blobs/{}/ack", dm.id))
        .token(&g.bob.token)
        .header("x-agentchat-blob-token", &tok_dm)
        .await
        .assert_no_content();
    assert!(!blob_part_exists_on_disk(&dm.id, 0).await);
    app.assert_database_empty("blobs").await;
}

#[laravel::test]
async fn member_removal_blocks_fetch_and_cleans_up_if_last_unacked(app: Application) {
    let g = create_group_trio(&app).await;

    // Upload two blobs to the group.
    let blob1 = SealedBlobFixture::build(b"blob where carol is last unacked".to_vec(), 256, 41);
    blob1
        .upload_all(&app, &g.host, &g.grant_bob, &[], true)
        .await;
    let tok1 = blob1.fetch_token_b64();

    let blob2 = SealedBlobFixture::build(b"blob where bob has not acked yet".to_vec(), 256, 42);
    blob2
        .upload_all(&app, &g.host, &g.grant_bob, &[], true)
        .await;
    let tok2 = blob2.fetch_token_b64();

    // Bob acks blob1 (leaving ONLY Carol unacked on blob1), does NOT ack blob2 yet.
    app.post(format!("/api/v1/blobs/{}/ack", blob1.id))
        .token(&g.bob.token)
        .header("x-agentchat-blob-token", &tok1)
        .await
        .assert_no_content();
    assert!(blob_part_exists_on_disk(&blob1.id, 0).await);

    // Host removes Carol (`DELETE /api/v1/grants/{grant_carol}`).
    app.delete(format!("/api/v1/grants/{}", g.grant_carol))
        .token(&g.host.token)
        .await
        .assert_no_content();

    // Carol is immediately blocked with uniform 404 on BOTH blobs!
    app.get(format!("/api/v1/blobs/{}/parts/0", blob1.id))
        .token(&g.carol.token)
        .header("x-agentchat-blob-token", &tok1)
        .await
        .assert_not_found();
    app.get(format!("/api/v1/blobs/{}/parts/0", blob2.id))
        .token(&g.carol.token)
        .header("x-agentchat-blob-token", &tok2)
        .await
        .assert_not_found();

    // Because Carol was the LAST unacked member on blob1, blob1 is IMMEDIATELY hard-deleted!
    assert!(
        !blob_part_exists_on_disk(&blob1.id, 0).await,
        "blob1 must be deleted immediately when its last unacked member is removed"
    );
    app.assert_database_missing("blobs", json!({ "public_id": blob1.id.as_str() }))
        .await;

    // Meanwhile blob2 MUST stay for Bob, who hasn't acked it yet!
    assert!(blob_part_exists_on_disk(&blob2.id, 0).await);
    let (status, _, ct) = fetch_part_bytes(&app, &g.bob, &blob2.id, 0, &tok2).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct, blob2.parts[0]);

    // Stopping the host session cascades and deletes blob2 from both DB and storage.
    app.delete(format!("/api/v1/sessions/{}", g.share.session))
        .token(&g.host.token)
        .await
        .assert_no_content();
    assert!(!blob_part_exists_on_disk(&blob2.id, 0).await);
    app.assert_database_empty("blobs").await;
}

#[laravel::test]
async fn cascade_cleanup_on_direct_grant_share_and_uploader_delete(app: Application) {
    let p = pair(&app).await;

    // 1. Uploader DELETE revokes unfetched blob; non-uploader gets 404.
    let b1 = SealedBlobFixture::build(b"revoked by uploader".to_vec(), 256, 51);
    b1.upload_all(&app, &p.alice, &p.grant, &[], true).await;
    app.delete(format!("/api/v1/blobs/{}", b1.id))
        .token(&p.bob.token)
        .await
        .assert_not_found();
    assert!(blob_part_exists_on_disk(&b1.id, 0).await);

    app.delete(format!("/api/v1/blobs/{}", b1.id))
        .token(&p.alice.token)
        .await
        .assert_no_content();
    assert!(!blob_part_exists_on_disk(&b1.id, 0).await);
    app.assert_database_empty("blobs").await;

    // 2. Revoking share deletes 1:1 blobs on disk & DB.
    let b2 = SealedBlobFixture::build(b"revoked via share".to_vec(), 256, 52);
    b2.upload_all(&app, &p.alice, &p.grant, &[], true).await;
    assert!(blob_part_exists_on_disk(&b2.id, 0).await);

    app.delete(format!("/api/v1/shares/{}", p.share.id))
        .token(&p.alice.token)
        .await
        .assert_no_content();
    assert!(!blob_part_exists_on_disk(&b2.id, 0).await);
    app.assert_database_empty("blobs").await;
}

#[laravel::test]
async fn uniform_404_on_wrong_token_unknown_stranger_revoked_and_expired(app: Application) {
    let p = pair(&app).await;
    let stranger_user = user("mallory").await;
    let stranger = enroll(&app, &stranger_user, "mallory-laptop", 60).await;

    let fixture = SealedBlobFixture::build(b"secret attachment payload".to_vec(), 256, 61);
    // Create (not yet completed): recipient gets uniform 404 before complete!
    app.post("/api/v1/blobs")
        .token(&p.alice.token)
        .json(fixture.create_payload(&p.grant, &[], true))
        .await
        .assert_created();
    let tok = fixture.fetch_token_b64();
    app.get(format!("/api/v1/blobs/{}", fixture.id))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();

    // Finish uploading.
    app.put(format!("/api/v1/blobs/{}/parts/0", fixture.id))
        .token(&p.alice.token)
        .header(
            "x-agentchat-part-sha256",
            hex::encode(fixture.part_hashes[0]),
        )
        .body(fixture.parts[0].clone())
        .await
        .assert_no_content();
    app.post(format!("/api/v1/blobs/{}/complete", fixture.id))
        .token(&p.alice.token)
        .await
        .assert_ok();

    // 1. Unknown blob ID -> 404.
    let unknown_id = BlobId::from_timestamp_and_random(now_ms(), [0xEE; 10]);
    for path in [
        format!("/api/v1/blobs/{unknown_id}"),
        format!("/api/v1/blobs/{unknown_id}/parts/0"),
        "/api/v1/blobs/not-a-blob-id/parts/0".to_owned(),
    ] {
        app.get(&path)
            .token(&p.bob.token)
            .header("x-agentchat-blob-token", &tok)
            .await
            .assert_not_found();
    }
    app.post(format!("/api/v1/blobs/{unknown_id}/ack"))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();

    // 2. Missing or wrong token (1-bit flip) -> 404.
    let mut bad_tok_bytes = fixture.keys.fetch_token;
    bad_tok_bytes[0] ^= 0x01;
    let bad_tok = B64(bad_tok_bytes.to_vec()).encode();
    app.get(format!("/api/v1/blobs/{}/parts/0", fixture.id))
        .token(&p.bob.token)
        .await
        .assert_not_found();
    app.get(format!("/api/v1/blobs/{}/parts/0", fixture.id))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &bad_tok)
        .await
        .assert_not_found();
    app.post(format!("/api/v1/blobs/{}/ack", fixture.id))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &bad_tok)
        .await
        .assert_not_found();

    // 3. Non-cohort stranger EVEN WITH the real fetch token -> 404.
    app.get(format!("/api/v1/blobs/{}", fixture.id))
        .token(&stranger.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();
    app.get(format!("/api/v1/blobs/{}/parts/0", fixture.id))
        .token(&stranger.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();
    app.post(format!("/api/v1/blobs/{}/ack", fixture.id))
        .token(&stranger.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();

    // 4. Expired blob (> 7 days) -> uniform 404 even before prune runs!
    app.travel(7.days());
    app.travel(1.minutes());
    app.get(format!("/api/v1/blobs/{}", fixture.id))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();
    app.get(format!("/api/v1/blobs/{}/parts/0", fixture.id))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();
    app.post(format!("/api/v1/blobs/{}/ack", fixture.id))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();
}

#[laravel::test]
async fn idempotency_conflicts_and_oversized_rejections(app: Application) {
    let p = pair(&app).await;
    let fixture = SealedBlobFixture::build(vec![0x55; 180], 100, 71);
    assert_eq!(fixture.parts.len(), 2);

    // Create + upload part 0.
    let payload = fixture.create_payload(&p.grant, &[], true);
    app.post("/api/v1/blobs")
        .token(&p.alice.token)
        .json(&payload)
        .await
        .assert_created();
    app.put(format!("/api/v1/blobs/{}/parts/0", fixture.id))
        .token(&p.alice.token)
        .header(
            "x-agentchat-part-sha256",
            hex::encode(fixture.part_hashes[0]),
        )
        .body(fixture.parts[0].clone())
        .await
        .assert_no_content();

    // Idempotent create returns 201 with uploaded_parts: [0] for instant resume!
    app.post("/api/v1/blobs")
        .token(&p.alice.token)
        .json(&payload)
        .await
        .assert_created()
        .assert_json_path("uploaded_parts", json!([0]))
        .assert_json_path("complete", false);

    // Conflicting create (different sealed_bytes) -> 409.
    let mut conflicting = payload.clone();
    conflicting["sealed_bytes"] = json!(fixture.sealed_bytes + 1);
    app.post("/api/v1/blobs")
        .token(&p.alice.token)
        .json(conflicting)
        .await
        .assert_conflict();

    // Idempotent part 0 re-PUT with same hash (also test base64url header encoding!) -> 204.
    app.put(format!("/api/v1/blobs/{}/parts/0", fixture.id))
        .token(&p.alice.token)
        .header(
            "x-agentchat-part-sha256",
            B64(fixture.part_hashes[0].to_vec()).encode(),
        )
        .body(fixture.parts[0].clone())
        .await
        .assert_no_content();

    // Conflicting part 0 PUT with different content/hash -> 409.
    let mut tampered = fixture.parts[0].clone();
    tampered[0] ^= 0xFF;
    let tampered_sha: [u8; 32] = Sha256::digest(&tampered).into();
    app.put(format!("/api/v1/blobs/{}/parts/0", fixture.id))
        .token(&p.alice.token)
        .header("x-agentchat-part-sha256", hex::encode(tampered_sha))
        .body(tampered)
        .await
        .assert_conflict();

    // Body-vs-header hash mismatch on part 1 -> 409.
    app.put(format!("/api/v1/blobs/{}/parts/1", fixture.id))
        .token(&p.alice.token)
        .header("x-agentchat-part-sha256", hex::encode([0x11u8; 32]))
        .body(fixture.parts[1].clone())
        .await
        .assert_conflict();

    // Complete while part 1 is still missing -> 409.
    app.post(format!("/api/v1/blobs/{}/complete", fixture.id))
        .token(&p.alice.token)
        .await
        .assert_conflict();

    // Upload part 1 & complete -> 200.
    app.put(format!("/api/v1/blobs/{}/parts/1", fixture.id))
        .token(&p.alice.token)
        .header(
            "x-agentchat-part-sha256",
            hex::encode(fixture.part_hashes[1]),
        )
        .body(fixture.parts[1].clone())
        .await
        .assert_no_content();
    app.post(format!("/api/v1/blobs/{}/complete", fixture.id))
        .token(&p.alice.token)
        .await
        .assert_ok()
        .assert_json_path("complete", true);

    // PUT after complete -> 409.
    app.put(format!("/api/v1/blobs/{}/parts/0", fixture.id))
        .token(&p.alice.token)
        .header(
            "x-agentchat-part-sha256",
            hex::encode(fixture.part_hashes[0]),
        )
        .body(fixture.parts[0].clone())
        .await
        .assert_conflict();

    // Oversized create (> 80 MiB total or > 25 MiB part) -> 413.
    let big_id = BlobId::from_timestamp_and_random(now_ms(), [0x77; 10]);
    app.post("/api/v1/blobs")
        .token(&p.alice.token)
        .json(json!({
            "id": big_id,
            "grant": p.grant,
            "fetch_verifier": B64([0x22; 32].to_vec()),
            "sealed_bytes": BLOB_MAX_SEALED_BYTES + 1,
            "part_bytes": BLOB_PART_MAX_BYTES,
            "sealed_sha256": B64([0x33; 32].to_vec()),
            "delete_on_ack": true,
        }))
        .await
        .assert_status(413);
}

#[laravel::test]
async fn large_parts_above_2mib_and_at_25mib_limit_succeed_and_25mib_plus_one_returns_413(
    app: Application,
) {
    let p = pair(&app).await;

    // 1. 4 MiB encrypted part (> Axum/Laravel's 2 MiB default LimitBody!).
    let four_mib_plain = vec![0x42u8; 4 * 1024 * 1024];
    let fixture_4m =
        SealedBlobFixture::build(four_mib_plain.clone(), BLOB_PART_PLAIN_BYTES_DEFAULT, 81);
    assert_eq!(fixture_4m.parts.len(), 1);
    assert!(fixture_4m.parts[0].len() > 2 * 1024 * 1024);
    fixture_4m
        .upload_all(&app, &p.alice, &p.grant, &[], true)
        .await;
    let tok_4m = fixture_4m.fetch_token_b64();
    let (status, _, ct_4m) = fetch_part_bytes(&app, &p.bob, &fixture_4m.id, 0, &tok_4m).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct_4m.len(), fixture_4m.parts[0].len());
    let pt_4m = open_blob_part(&fixture_4m.keys, &fixture_4m.layout, 0, &ct_4m).unwrap();
    assert_eq!(&pt_4m[..four_mib_plain.len()], four_mib_plain.as_slice());

    // 2. Exact 25 MiB (`26_214_400` B) sealed part succeeds cleanly!
    let full_part_plain = vec![0x25u8; BLOB_PART_PLAIN_BYTES_DEFAULT as usize];
    let blob_id = BlobId::from_timestamp_and_random(now_ms(), [0x82; 10]);
    let secret = BlobSecret::from_bytes([0x83; 32]);
    let keys = derive_blob_keys(&secret, &blob_id);
    let layout = BlobLayout {
        blob: blob_id.clone(),
        padded_size: u64::from(BLOB_PART_PLAIN_BYTES_DEFAULT),
        part_size: BLOB_PART_PLAIN_BYTES_DEFAULT,
    };
    let sealed_25m = seal_blob_part(&keys, &layout, 0, &full_part_plain).unwrap();
    assert_eq!(sealed_25m.len(), BLOB_PART_SEALED_MAX_BYTES as usize);
    let sha_25m: [u8; 32] = Sha256::digest(&sealed_25m).into();

    app.post("/api/v1/blobs")
        .token(&p.alice.token)
        .json(json!({
            "id": blob_id,
            "grant": p.grant,
            "fetch_verifier": B64(keys.fetch_verifier.to_vec()),
            "sealed_bytes": sealed_25m.len(),
            "part_bytes": BLOB_PART_SEALED_MAX_BYTES,
            "sealed_sha256": B64(sha_25m.to_vec()),
            "delete_on_ack": true,
        }))
        .await
        .assert_created();

    app.put(format!("/api/v1/blobs/{blob_id}/parts/0"))
        .token(&p.alice.token)
        .header("x-agentchat-part-sha256", hex::encode(sha_25m))
        .body(sealed_25m.clone())
        .await
        .assert_no_content();

    app.post(format!("/api/v1/blobs/{blob_id}/complete"))
        .token(&p.alice.token)
        .await
        .assert_ok()
        .assert_json_path("complete", true);

    let tok_25m = B64(keys.fetch_token.to_vec()).encode();
    let (status, _, ct_25m) = fetch_part_bytes(&app, &p.bob, &blob_id, 0, &tok_25m).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct_25m.len(), BLOB_PART_SEALED_MAX_BYTES as usize);
    assert_eq!(Sha256::digest(&ct_25m).as_slice(), sha_25m.as_slice());

    // 3. `25 MiB + 1` byte part PUT returns `413 Payload Too Large`!
    let oversized_id = BlobId::from_timestamp_and_random(now_ms(), [0x84; 10]);
    app.post("/api/v1/blobs")
        .token(&p.alice.token)
        .json(json!({
            "id": oversized_id,
            "grant": p.grant,
            "fetch_verifier": B64(keys.fetch_verifier.to_vec()),
            "sealed_bytes": BLOB_PART_SEALED_MAX_BYTES,
            "part_bytes": BLOB_PART_SEALED_MAX_BYTES,
            "sealed_sha256": B64(sha_25m.to_vec()),
            "delete_on_ack": true,
        }))
        .await
        .assert_created();

    let too_big = vec![0x99u8; BLOB_PART_MAX_BYTES + 1];
    app.put(format!("/api/v1/blobs/{oversized_id}/parts/0"))
        .token(&p.alice.token)
        .header("x-agentchat-part-sha256", hex::encode([0xAAu8; 32]))
        .body(too_big)
        .await
        .assert_status(413);
}

#[tokio::test]
async fn agentchat_blobs_off_hides_server_info_and_rejects_blob_endpoints() {
    let app = app::testing::configure()
        .with_env("AGENTCHAT_BLOBS", "off")
        .create();
    app.boot().await.unwrap();

    app.scope(async || {
        let well_known = app.get("/.well-known/agent-chat").await;
        well_known.assert_ok();
        let info = well_known.json();
        assert!(
            info.get("blobs").is_none(),
            "ServerInfo.blobs must be omitted when AGENTCHAT_BLOBS=off: {info}"
        );

        let p = pair(&app).await;
        let fixture = SealedBlobFixture::build(b"disabled".to_vec(), 256, 91);
        app.post("/api/v1/blobs")
            .token(&p.alice.token)
            .json(fixture.create_payload(&p.grant, &[], true))
            .await
            .assert_service_unavailable();
    })
    .await;
}

#[laravel::test]
async fn mailbox_prune_sweeps_expired_and_stale_incomplete_blobs_from_db_and_disk(
    app: Application,
) {
    let p = pair(&app).await;

    // 1. Stale incomplete blob (2 parts declared, only part 0 uploaded, never completed).
    let incomplete = SealedBlobFixture::build(vec![0x11; 180], 100, 95);
    app.post("/api/v1/blobs")
        .token(&p.alice.token)
        .json(incomplete.create_payload(&p.grant, &[], true))
        .await
        .assert_created();
    app.put(format!("/api/v1/blobs/{}/parts/0", incomplete.id))
        .token(&p.alice.token)
        .header(
            "x-agentchat-part-sha256",
            hex::encode(incomplete.part_hashes[0]),
        )
        .body(incomplete.parts[0].clone())
        .await
        .assert_no_content();
    assert!(blob_part_exists_on_disk(&incomplete.id, 0).await);

    // 2. Completed blob (lives up to 7 days).
    let completed = SealedBlobFixture::build(b"completed blob for prune test".to_vec(), 256, 96);
    completed
        .upload_all(&app, &p.alice, &p.grant, &[], true)
        .await;
    assert!(blob_part_exists_on_disk(&completed.id, 0).await);

    // Immediately: prune keeps both.
    app.command("mailbox:prune").await.assert_successful();
    app.assert_database_count("blobs", 2).await;

    // After 25 hours: stale incomplete blob (> 24 h) is swept from DB AND disk; completed blob stays!
    app.travel(25.hours());
    app.command("mailbox:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("and 1 blob(s)");
    assert!(!blob_part_exists_on_disk(&incomplete.id, 0).await);
    app.assert_database_missing("blobs", json!({ "public_id": incomplete.id.as_str() }))
        .await;
    assert!(blob_part_exists_on_disk(&completed.id, 0).await);
    app.assert_database_has("blobs", json!({ "public_id": completed.id.as_str() }))
        .await;

    // After 7 days total: completed blob expires and is swept from DB AND disk!
    app.travel(6.days());
    app.command("mailbox:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("and 1 blob(s)");
    assert!(!blob_part_exists_on_disk(&completed.id, 0).await);
    app.assert_database_empty("blobs").await;
    app.assert_database_empty("blob_parts").await;
    app.assert_database_empty("blob_recipients").await;
    app.assert_database_empty("blob_deletions").await;
}

#[laravel::test]
async fn concurrent_part_put_race_preserves_winning_digest_and_completes_cleanly(app: Application) {
    let p = pair(&app).await;

    // 1. Live concurrent race: two PUTs to the same part with DIFFERENT digests.
    //    Exactly one must win (204), the other must get 409, the losing object must be cleaned
    //    up (only 1 file on disk), and the winning object's bytes MUST match `blob_parts`.
    let race_fixture = SealedBlobFixture::build(b"concurrent race payload A".to_vec(), 256, 101);
    app.post("/api/v1/blobs")
        .token(&p.alice.token)
        .json(race_fixture.create_payload(&p.grant, &[], true))
        .await
        .assert_created();

    let mut tampered = race_fixture.parts[0].clone();
    tampered[0] ^= 0xFF;
    let tampered_sha: [u8; 32] = Sha256::digest(&tampered).into();

    let path = format!("/api/v1/blobs/{}/parts/0", race_fixture.id);
    let req_valid = app
        .put(&path)
        .token(&p.alice.token)
        .header(
            "x-agentchat-part-sha256",
            hex::encode(race_fixture.part_hashes[0]),
        )
        .body(race_fixture.parts[0].clone());
    let req_tampered = app
        .put(&path)
        .token(&p.alice.token)
        .header("x-agentchat-part-sha256", hex::encode(tampered_sha))
        .body(tampered.clone());

    let (res_valid, res_tampered) = tokio::join!(req_valid, req_tampered);
    let statuses = (res_valid.status(), res_tampered.status());
    assert!(
        statuses == (StatusCode::NO_CONTENT, StatusCode::CONFLICT)
            || statuses == (StatusCode::CONFLICT, StatusCode::NO_CONTENT),
        "expected exactly one 204 and one 409, got {statuses:?}"
    );

    // Exactly one winning file must exist on disk (no orphaned losing object).
    let files = blob_files_on_disk(&race_fixture.id).await;
    assert_eq!(
        files.len(),
        1,
        "expected exactly 1 winning part object on disk, found {files:?}"
    );
    let blob_row = blobs::find_by_public_id(race_fixture.id.as_str())
        .await
        .unwrap()
        .unwrap();
    let winning_part = blobs::find_part(blob_row.id, 0).await.unwrap().unwrap();
    let winning_key = part_key(race_fixture.id.as_str(), 0, &winning_part.part_nonce);
    assert_eq!(files[0], winning_key);

    let storage = laravel::resolve::<BlobStorage>().await.unwrap();
    let disk = storage.disk().unwrap();
    let stored_bytes = disk
        .get_with_limit(&winning_key, u64::try_from(BLOB_PART_MAX_BYTES).unwrap())
        .await
        .unwrap();
    let stored_sha_hex = hex::encode(Sha256::digest(&stored_bytes));
    assert_eq!(
        stored_sha_hex, winning_part.part_sha256_hex,
        "stored object bytes MUST match the winning blob_parts digest (zero overwrite corruption)"
    );
    if statuses.0 == StatusCode::NO_CONTENT {
        app.post(format!("/api/v1/blobs/{}/complete", race_fixture.id))
            .token(&p.alice.token)
            .await
            .assert_ok()
            .assert_json_path("complete", true);
    }

    // 2. Deterministic winning-digest preservation + complete + decrypt:
    //    Upload valid part 0, simulate a late conflicting PUT writing its own unique nonce key
    //    and hitting `record_part` (Conflict), verify winning part stays intact & `complete` +
    //    recipient decrypt succeed 100%.
    let plain = b"deterministic winning part survives late conflicting PUT".to_vec();
    let fixture = SealedBlobFixture::build(plain.clone(), 256, 102);
    app.post("/api/v1/blobs")
        .token(&p.alice.token)
        .json(fixture.create_payload(&p.grant, &[], true))
        .await
        .assert_created();

    let part_path = format!("/api/v1/blobs/{}/parts/0", fixture.id);
    // Two concurrent identical PUTs both succeed idempotently with only 1 object kept on disk.
    let (r1, r2) = tokio::join!(
        app.put(&part_path)
            .token(&p.alice.token)
            .header(
                "x-agentchat-part-sha256",
                hex::encode(fixture.part_hashes[0]),
            )
            .body(fixture.parts[0].clone()),
        app.put(&part_path)
            .token(&p.alice.token)
            .header(
                "x-agentchat-part-sha256",
                hex::encode(fixture.part_hashes[0]),
            )
            .body(fixture.parts[0].clone()),
    );
    r1.assert_no_content();
    r2.assert_no_content();
    assert_eq!(blob_files_on_disk(&fixture.id).await.len(), 1);

    // Late conflicting PUT returns 409 and cannot overwrite the winning object.
    let mut conflicting = fixture.parts[0].clone();
    conflicting[0] ^= 0xAA;
    let conflicting_sha: [u8; 32] = Sha256::digest(&conflicting).into();
    app.put(&part_path)
        .token(&p.alice.token)
        .header("x-agentchat-part-sha256", hex::encode(conflicting_sha))
        .body(conflicting)
        .await
        .assert_conflict();
    assert_eq!(blob_files_on_disk(&fixture.id).await.len(), 1);

    app.post(format!("/api/v1/blobs/{}/complete", fixture.id))
        .token(&p.alice.token)
        .await
        .assert_ok()
        .assert_json_path("complete", true);

    let tok = fixture.fetch_token_b64();
    let (status, _, ct) = fetch_part_bytes(&app, &p.bob, &fixture.id, 0, &tok).await;
    assert_eq!(status, StatusCode::OK);
    let pt = open_blob_part(&fixture.keys, &fixture.layout, 0, &ct).unwrap();
    assert_eq!(&pt[..plain.len()], plain.as_slice());
}

#[cfg(unix)]
#[tokio::test]
async fn durable_blob_deletions_tombstone_retries_via_mailbox_prune_after_storage_failure() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp_dir = tempfile::tempdir().unwrap();
    let blob_root = tmp_dir.path().to_path_buf();

    let app = app::testing::configure()
        .with_env("AGENTCHAT_BLOB_DIR", blob_root.to_str().unwrap())
        .create();
    app.boot().await.unwrap();

    app.scope(async || {
        let p = pair(&app).await;
        let fixture = SealedBlobFixture::build(b"tombstone retry payload".to_vec(), 256, 105);
        fixture
            .upload_all(&app, &p.alice, &p.grant, &[], true)
            .await;

        let files_before = blob_files_on_disk(&fixture.id).await;
        assert_eq!(files_before.len(), 1);
        let blob_subdir = blob_root.join(blob_dir(fixture.id.as_str()));
        assert!(blob_subdir.is_dir());

        // Simulate transient storage deletion failure by removing write permission on the
        // blob's directory so `unlink` returns EACCES.
        std::fs::set_permissions(&blob_subdir, std::fs::Permissions::from_mode(0o555)).unwrap();

        let tok = fixture.fetch_token_b64();
        let ack_result = app
            .post(format!("/api/v1/blobs/{}/ack", fixture.id))
            .token(&p.bob.token)
            .header("x-agentchat-blob-token", &tok)
            .await;
        ack_result.assert_no_content();

        // DB row is deleted immediately (so recipient can no longer fetch), while a durable
        // `blob_deletions` tombstone is retained with attempts = 1 because storage failed!
        app.assert_database_empty("blobs").await;
        app.assert_database_count("blob_deletions", 1).await;
        app.assert_database_has(
            "blob_deletions",
            json!({ "public_id": fixture.id.as_str(), "attempts": 1 }),
        )
        .await;
        app.get(format!("/api/v1/blobs/{}/parts/0", fixture.id))
            .token(&p.bob.token)
            .header("x-agentchat-blob-token", &tok)
            .await
            .assert_not_found();

        // Running `mailbox:prune` while storage is still failing increments attempts and keeps
        // the tombstone.
        app.command("mailbox:prune").await.assert_successful();
        app.assert_database_has(
            "blob_deletions",
            json!({ "public_id": fixture.id.as_str(), "attempts": 2 }),
        )
        .await;

        // Restore storage permissions (simulating recovery) and run `mailbox:prune`.
        std::fs::set_permissions(&blob_subdir, std::fs::Permissions::from_mode(0o755)).unwrap();
        app.command("mailbox:prune").await.assert_successful();

        // Tombstone and ciphertext object are now both confirmed deleted!
        app.assert_database_empty("blob_deletions").await;
        assert!(
            blob_files_on_disk(&fixture.id).await.is_empty(),
            "ciphertext object must be deleted after tombstone retry succeeds"
        );
        assert!(
            !blob_subdir.exists(),
            "blob directory must be removed after tombstone retry succeeds"
        );
    })
    .await;
}

#[laravel::test]
async fn device_bound_one_to_one_grant_rejects_second_device_of_same_user_with_404(
    app: Application,
) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice = enroll(&app, &alice_user, "alice-host", 110).await;
    let bob_bound = enroll(&app, &bob_user, "bob-laptop", 111).await;
    let bob_other = enroll(&app, &bob_user, "bob-desktop", 112).await;

    let share = support::create_share(&app, &alice, support::ShareOptions::default(), 113).await;
    let grant = redeem(&app, &bob_bound, &share).await;

    // Bind `grant.grantee_device_id` to `bob_bound` via `POST /api/v1/grants/{grant}/connect`.
    let mut r = rng(114);
    let grantee_session = SharedSessionId::from_timestamp_and_random(now_ms(), random10(&mut r));
    app.post(format!("/api/v1/grants/{grant}/connect"))
        .token(&bob_bound.token)
        .json(json!({
            "grantee_shared_session": grantee_session,
            "title": "Bob paired session",
            "runs_in": "claude-code",
            "answering_mode": AnsweringMode::SharedContextOnly,
            "wakes_by_itself": false,
        }))
        .await
        .assert_no_content();

    let plain = b"device-bound 1:1 attachment payload".to_vec();
    let fixture = SealedBlobFixture::build(plain.clone(), 256, 115);
    fixture.upload_all(&app, &alice, &grant, &[], true).await;
    let tok = fixture.fetch_token_b64();

    // Bob's second device (same user, valid bearer + real fetch token!) gets uniform 404 on
    // show, get_part, and ack, and 403 on create.
    app.get(format!("/api/v1/blobs/{}", fixture.id))
        .token(&bob_other.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();
    app.get(format!("/api/v1/blobs/{}/parts/0", fixture.id))
        .token(&bob_other.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();
    app.post(format!("/api/v1/blobs/{}/ack", fixture.id))
        .token(&bob_other.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_not_found();

    let unauthorized_upload = SealedBlobFixture::build(b"from wrong device".to_vec(), 256, 116);
    app.post("/api/v1/blobs")
        .token(&bob_other.token)
        .json(unauthorized_upload.create_payload(&grant, &[], true))
        .await
        .assert_forbidden();

    // Bound device (`bob_bound`) fetches, decrypts, and acks cleanly!
    let (status, _, ct) = fetch_part_bytes(&app, &bob_bound, &fixture.id, 0, &tok).await;
    assert_eq!(status, StatusCode::OK);
    let pt = open_blob_part(&fixture.keys, &fixture.layout, 0, &ct).unwrap();
    assert_eq!(&pt[..plain.len()], plain.as_slice());

    app.post(format!("/api/v1/blobs/{}/ack", fixture.id))
        .token(&bob_bound.token)
        .header("x-agentchat-blob-token", &tok)
        .await
        .assert_no_content();
    app.assert_database_empty("blobs").await;
    assert!(!blob_part_exists_on_disk(&fixture.id, 0).await);
}

#[laravel::test]
async fn revoking_guest_uploader_anchor_grant_cleans_up_orphaned_group_blob(app: Application) {
    let g = create_group_trio(&app).await;

    // 1. Guest Bob uploads a group broadcast (recipients = Carol + Host via expect_host_ack).
    let broadcast = SealedBlobFixture::build(b"guest broadcast before kick".to_vec(), 256, 120);
    broadcast
        .upload_all(&app, &g.bob, &g.grant_bob, &[], true)
        .await;
    let tok_broadcast = broadcast.fetch_token_b64();

    // Carol acks, leaving ONLY `expect_host_ack = true` pending on `broadcast`.
    app.post(format!("/api/v1/blobs/{}/ack", broadcast.id))
        .token(&g.carol.token)
        .header("x-agentchat-blob-token", &tok_broadcast)
        .await
        .assert_no_content();
    assert!(blob_part_exists_on_disk(&broadcast.id, 0).await);

    // 2. Guest Bob ALSO uploads a host-only group DM (`recipient_grants = [grant_bob]` ->
    //    `blob_recipients` is empty, only `expect_host_ack = true`).
    let host_dm = SealedBlobFixture::build(b"guest dm to host before kick".to_vec(), 256, 121);
    host_dm
        .upload_all(
            &app,
            &g.bob,
            &g.grant_bob,
            std::slice::from_ref(&g.grant_bob),
            true,
        )
        .await;
    let tok_dm = host_dm.fetch_token_b64();
    assert!(blob_part_exists_on_disk(&host_dm.id, 0).await);

    // Revoke Bob's anchor grant (`DELETE /api/v1/grants/{grant_bob}`).
    app.delete(format!("/api/v1/grants/{}", g.grant_bob))
        .token(&g.host.token)
        .await
        .assert_no_content();

    // Both orphaned group blobs must be IMMEDIATELY deleted from DB AND storage!
    assert!(
        !blob_part_exists_on_disk(&broadcast.id, 0).await,
        "broadcast with only expect_host_ack left must be deleted when guest uploader grant is revoked"
    );
    assert!(
        !blob_part_exists_on_disk(&host_dm.id, 0).await,
        "host-only guest group DM must be deleted when guest uploader grant is revoked"
    );
    app.assert_database_empty("blobs").await;
    app.assert_database_empty("blob_parts").await;
    app.assert_database_empty("blob_recipients").await;
    app.assert_database_empty("blob_deletions").await;

    // Host gets uniform 404 on both.
    app.get(format!("/api/v1/blobs/{}/parts/0", broadcast.id))
        .token(&g.host.token)
        .header("x-agentchat-blob-token", &tok_broadcast)
        .await
        .assert_not_found();
    app.get(format!("/api/v1/blobs/{}/parts/0", host_dm.id))
        .token(&g.host.token)
        .header("x-agentchat-blob-token", &tok_dm)
        .await
        .assert_not_found();
}

#[laravel::test]
async fn delete_on_ack_false_in_request_still_hard_deletes_on_ack(app: Application) {
    let p = pair(&app).await;

    // Case 1: Explicit `"delete_on_ack": false`.
    let b1 = SealedBlobFixture::build(b"explicit false delete_on_ack".to_vec(), 256, 130);
    b1.upload_all(&app, &p.alice, &p.grant, &[], false).await;
    let tok1 = b1.fetch_token_b64();
    app.post(format!("/api/v1/blobs/{}/ack", b1.id))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &tok1)
        .await
        .assert_no_content();
    assert!(!blob_part_exists_on_disk(&b1.id, 0).await);
    app.assert_database_empty("blobs").await;
    app.assert_database_empty("blob_deletions").await;

    // Case 2: Omitted `delete_on_ack` field in JSON (deserializes as `false` via serde default).
    let b2 = SealedBlobFixture::build(b"omitted delete_on_ack".to_vec(), 256, 131);
    app.post("/api/v1/blobs")
        .token(&p.alice.token)
        .json(json!({
            "id": b2.id,
            "grant": p.grant,
            "fetch_verifier": B64(b2.keys.fetch_verifier.to_vec()),
            "sealed_bytes": b2.sealed_bytes,
            "part_bytes": b2.part_bytes,
            "sealed_sha256": B64(b2.sealed_sha256.to_vec()),
        }))
        .await
        .assert_created();
    app.put(format!("/api/v1/blobs/{}/parts/0", b2.id))
        .token(&p.alice.token)
        .header("x-agentchat-part-sha256", hex::encode(b2.part_hashes[0]))
        .body(b2.parts[0].clone())
        .await
        .assert_no_content();
    app.post(format!("/api/v1/blobs/{}/complete", b2.id))
        .token(&p.alice.token)
        .await
        .assert_ok();

    let tok2 = b2.fetch_token_b64();
    app.post(format!("/api/v1/blobs/{}/ack", b2.id))
        .token(&p.bob.token)
        .header("x-agentchat-blob-token", &tok2)
        .await
        .assert_no_content();
    assert!(!blob_part_exists_on_disk(&b2.id, 0).await);
    app.assert_database_empty("blobs").await;
    app.assert_database_empty("blob_deletions").await;
}

#[laravel::test]
async fn group_create_prunes_revoked_recipient_grants_and_succeeds_for_active_members(
    app: Application,
) {
    let g = create_group_trio(&app).await;

    // Revoke Carol concurrently before Host uploads.
    app.delete(format!("/api/v1/grants/{}", g.grant_carol))
        .token(&g.host.token)
        .await
        .assert_no_content();

    // 1. Host sends `recipient_grants: [grant_bob, grant_carol]` -> Carol is pruned, succeeds for Bob!
    let b1 = SealedBlobFixture::build(b"resilient cohort upload 1".to_vec(), 256, 140);
    b1.upload_all(
        &app,
        &g.host,
        &g.grant_bob,
        &[g.grant_bob.clone(), g.grant_carol.clone()],
        true,
    )
    .await;
    let tok1 = b1.fetch_token_b64();

    // Carol gets 404; Bob's single ack hard-deletes immediately (proving Carol wasn't registered).
    app.get(format!("/api/v1/blobs/{}/parts/0", b1.id))
        .token(&g.carol.token)
        .header("x-agentchat-blob-token", &tok1)
        .await
        .assert_not_found();
    app.post(format!("/api/v1/blobs/{}/ack", b1.id))
        .token(&g.bob.token)
        .header("x-agentchat-blob-token", &tok1)
        .await
        .assert_no_content();
    assert!(!blob_part_exists_on_disk(&b1.id, 0).await);
    app.assert_database_empty("blobs").await;

    // 2. Even if the host's anchor `grant` was the revoked `grant_carol`, re-anchoring onto
    //    surviving `grant_bob` succeeds!
    let b2 = SealedBlobFixture::build(b"resilient cohort re-anchor".to_vec(), 256, 141);
    b2.upload_all(
        &app,
        &g.host,
        &g.grant_carol,
        &[g.grant_carol.clone(), g.grant_bob.clone()],
        true,
    )
    .await;
    let tok2 = b2.fetch_token_b64();
    app.post(format!("/api/v1/blobs/{}/ack", b2.id))
        .token(&g.bob.token)
        .header("x-agentchat-blob-token", &tok2)
        .await
        .assert_no_content();
    assert!(!blob_part_exists_on_disk(&b2.id, 0).await);
    app.assert_database_empty("blobs").await;

    // 3. If ZERO active recipients remain after pruning (`recipient_grants: [grant_carol]`), reject with 422.
    let b3 = SealedBlobFixture::build(b"no active recipients".to_vec(), 256, 142);
    app.post("/api/v1/blobs")
        .token(&g.host.token)
        .json(b3.create_payload(&g.grant_bob, std::slice::from_ref(&g.grant_carol), true))
        .await
        .assert_unprocessable();

    // 4. A foreign grant from another session in `recipient_grants` is still rejected with 403!
    let other_share =
        support::create_share(&app, &g.host, support::ShareOptions::default(), 143).await;
    let foreign_grant = redeem(&app, &g.bob, &other_share).await;
    let b4 = SealedBlobFixture::build(b"foreign grant attempt".to_vec(), 256, 144);
    app.post("/api/v1/blobs")
        .token(&g.host.token)
        .json(b4.create_payload(&g.grant_bob, &[g.grant_bob.clone(), foreign_grant], true))
        .await
        .assert_forbidden();
}
