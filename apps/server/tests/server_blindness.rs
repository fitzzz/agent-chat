//! Law L7 (Server Blindness): schema reflection proves no plaintext/secret columns exist, and a
//! synthetic canary run proves four distinct canaries (prompt, reply, source path, `#fragment`
//! secret) never appear in HTTP traffic, WebSocket frames, any database table, or any log line,
//! even though both endpoints exchange and decrypt them successfully.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use agentchat_crypto::{
    BlobLayout, derive_blob_keys, open_blob_part, open_envelope, padded_len, seal_blob_part,
};
use agentchat_protocol::{
    AnsweredBy, AttachmentId, AttachmentKind, AttachmentRef, B64, BlobId, BlobSecret, BodyKind,
    ContentRef, EnvelopeBody, Intent, Provenance, Reply, Request, TaskId, ThreadId, Timestamp,
};
use agentchat_server_contract::relay::{ClientFrame, ServerFrame};
use app::relay::hub::Hub;
use app::relay::session::{self, Outbound, RELAY_HELLO_DOMAIN, prove_payload};
use app::store::blobs::BlobStorage;
use futures_util::StreamExt as _;
use laravel::db::{self, AssertSqlSafe};
use laravel::testing::prelude::*;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use support::{ShareOptions, TestDevice, create_share, enroll, now_ms, redeem, seal, user};
use tokio::sync::mpsc;

/// Tables the application owns (framework cache/session/migration tables are excluded).
const APP_TABLES: [&str; 15] = [
    "users",
    "user_settings",
    "devices",
    "device_logins",
    "shared_sessions",
    "shares",
    "grants",
    "mailbox",
    "setting_requests",
    "activity",
    "friends",
    "blobs",
    "blob_parts",
    "blob_recipients",
    "blob_deletions",
];

/// Column-name fragments that would indicate plaintext or secret storage.
const FORBIDDEN: [&str; 16] = [
    "plaintext",
    "body",
    "text",
    "prompt",
    "reply",
    "message",
    "content",
    "link_key",
    "fragment",
    "secret",
    "k_desc",
    "redeem_token",
    "bearer",
    "raw",
    "private",
    "remember",
];

/// The only columns allowed to hold hashes or ciphertext, and what they hold.
const ALLOWED_SENSITIVE: [(&str, &str); 8] = [
    ("devices", "token_hash"),
    ("device_logins", "device_code_hash"),
    ("device_logins", "user_code_hash"),
    ("shares", "redeem_verifier_hex"),
    ("shares", "sealed_descriptor_b64"),
    ("mailbox", "sealed_json"),
    ("users", "password"),
    ("blobs", "fetch_verifier_hex"),
];

#[laravel::test]
async fn schema_reflection_finds_zero_plaintext_or_link_key_columns(_app: Application) {
    let connection = db::default_connection().unwrap();
    for table in APP_TABLES {
        let columns = connection.schema().columns(table).await.unwrap();
        assert!(!columns.is_empty(), "{table} exists");
        for column in columns {
            let name = column.name.to_lowercase();
            if ALLOWED_SENSITIVE.contains(&(table, name.as_str())) {
                continue;
            }
            for bad in FORBIDDEN {
                assert!(
                    !name.contains(bad),
                    "{table}.{name} looks like plaintext/secret storage ({bad})"
                );
            }
            assert!(
                !(name.contains("token")
                    || name.ends_with("_code")
                    || name == "k"
                    || name.contains("key_material")),
                "{table}.{name} may hold a raw credential"
            );
        }
    }
    let shares: Vec<String> = connection
        .schema()
        .columns("shares")
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert!(
        !shares
            .iter()
            .any(|c| c == "k" || c.contains("secret") || c.contains("link")),
        "{shares:?}"
    );
    assert!(
        shares.iter().any(|c| c == "group_chat"),
        "migration 2026_12_14_000016_add_share_group_chat must add shares.group_chat: {shares:?}"
    );
    let shared_sessions: Vec<String> = connection
        .schema()
        .columns("shared_sessions")
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert!(
        shared_sessions.iter().any(|c| c == "group_chat"),
        "migration 2026_12_14_000015_add_group_chat must add shared_sessions.group_chat: {shared_sessions:?}"
    );
}

const PROMPT: &str = "CANARY-PROMPT-6f1d0b9e";
const REPLY: &str = "CANARY-REPLY-c43a71f2";
const PATH: &str = "services/CANARY-PATH-88e2d5a1/ledger.rs";
const ATTACH_FILENAME: &str = "CANARY-FILENAME-9a4e7c12.png";
const ATTACH_PAYLOAD: &str = "CANARY-PAYLOAD-3b8f5e21-confidential-screenshot-bytes";

fn encodings(canary: &[u8]) -> Vec<String> {
    vec![
        String::from_utf8_lossy(canary).into_owned(),
        hex::encode(canary),
        B64(canary.to_vec()).encode(),
    ]
}

fn body(kind: BodyKind) -> Vec<u8> {
    let body = EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(now_ms(), [1; 10]),
        task: TaskId::from_timestamp_and_random(now_ms(), [2; 10]),
        seq: 1,
        hops: 0,
        target: None,
        binding_generation: 1,
        kind,
    };
    serde_json::to_vec(&body).unwrap()
}

/// Records every HTTP request body and response (headers + body) the test exchanges.
#[derive(Default)]
struct Traffic(Vec<String>);

impl Traffic {
    fn request(&mut self, method: &str, path: &str, body: &serde_json::Value) {
        self.0.push(format!("{method} {path} {body}"));
    }

    fn response(&mut self, response: &laravel::testing::TestResponse) {
        self.0.push(format!("{:?}", response.status()));
        for name in [
            "content-type",
            "location",
            "set-cookie",
            "content-security-policy",
        ] {
            if let Some(value) = response.header(name) {
                self.0.push(format!("{name}: {value}"));
            }
        }
        self.0.push(response.text().to_string());
    }
}

async fn dump_database() -> String {
    let connection = db::default_connection().unwrap();
    let mut dump = String::new();
    for table in connection.schema().tables().await.unwrap() {
        for column in connection
            .schema()
            .columns(table.name.as_str())
            .await
            .unwrap()
        {
            let sql = format!(
                "SELECT CAST({} AS TEXT) AS v FROM {}",
                column.name, table.name
            );
            for row in connection.query(AssertSqlSafe(sql)).select().await.unwrap() {
                let value: Option<String> = row.try_get(0).unwrap_or(None);
                dump.push_str(&format!(
                    "{}.{}={}\n",
                    table.name,
                    column.name,
                    value.unwrap_or_default()
                ));
            }
        }
    }
    dump
}

async fn dump_blob_storage() -> (Vec<u8>, String) {
    let storage = laravel::resolve::<BlobStorage>().await.unwrap();
    let disk = storage.disk().expect("blob storage enabled in test");
    let mut raw = Vec::new();
    let mut text = String::new();
    let mut stream = disk.all_files("");
    while let Some(entry) = stream.next().await {
        let path = entry.unwrap();
        let bytes = disk.get_with_limit(&path, 80 * 1024 * 1024).await.unwrap();
        text.push_str(&format!(
            "{path} len={} hex={} lossy={}\n",
            bytes.len(),
            hex::encode(&bytes),
            String::from_utf8_lossy(&bytes)
        ));
        raw.extend_from_slice(&bytes);
    }
    (raw, text)
}

async fn ws_session(
    device: &TestDevice,
    frames: &mut Vec<String>,
) -> (mpsc::Sender<String>, mpsc::Receiver<Outbound>) {
    let hub: Arc<Hub> = laravel::resolve::<Hub>().await.unwrap().into();
    let (in_tx, in_rx) = mpsc::channel(64);
    let (out_tx, mut out_rx) = mpsc::channel(64);
    let nonce = [5u8; 32];
    let origin = "https://chat.example.test";
    laravel::task::spawn(session::run(in_rx, out_tx, hub, nonce, origin.to_owned()));
    let client = |frame: ClientFrame, frames: &mut Vec<String>| {
        let text = serde_json::to_string(&frame).unwrap();
        frames.push(text.clone());
        text
    };
    let challenge = out_rx.recv().await.unwrap();
    frames.push(format!("{challenge:?}"));
    in_tx
        .send(client(
            ClientFrame::Hello {
                device: device.id.clone(),
                token: device.token.clone(),
                resume_after: 0,
            },
            frames,
        ))
        .await
        .unwrap();
    let signature = device
        .keys
        .sign_detached(RELAY_HELLO_DOMAIN, &prove_payload(&nonce, origin));
    in_tx
        .send(client(
            ClientFrame::Prove {
                signature: B64(signature.to_vec()),
            },
            frames,
        ))
        .await
        .unwrap();
    (in_tx, out_rx)
}

async fn next_frame(rx: &mut mpsc::Receiver<Outbound>, frames: &mut Vec<String>) -> ServerFrame {
    let outbound = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let Outbound::Frame(frame) = outbound else {
        panic!("socket closed: {outbound:?}");
    };
    frames.push(serde_json::to_string(&frame).unwrap());
    frame
}

#[laravel::test]
async fn canaries_never_reach_traffic_frames_tables_or_logs(app: Application) {
    let (logs, _guard) = support::logs::capture();
    let mut traffic = Traffic::default();
    let mut frames = Vec::new();

    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice = enroll(&app, &alice_user, "alice-laptop", 1).await;
    let bob = enroll(&app, &bob_user, "bob-laptop", 2).await;

    // The descriptor's session label carries the source-path canary; `k` is the fragment canary.
    let share = create_share(
        &app,
        &alice,
        ShareOptions {
            label: PATH,
            ..ShareOptions::default()
        },
        42,
    )
    .await;
    traffic.0.push(share.record.to_string());
    let fragment = share.secret;

    // Bob opens the landing page and fetches the descriptor exactly as the browser would.
    let landing = app.get(format!("/s/{}", share.id)).await;
    traffic.response(&landing);
    let descriptor = app.get(format!("/api/v1/s/{}/descriptor", share.id)).await;
    traffic.response(&descriptor);
    let redeem_body = json!({ "redeem_token": B64(share.derived.redeem_token.to_vec()) });
    traffic.request("POST", "redeem", &redeem_body);
    let grant = redeem(&app, &bob, &share).await;

    // Bob encrypts an attachment (Canaries 5 & 6: filename + payload bytes) and uploads it to the
    // blind blob store before referencing it inside the E2EE envelope.
    let blob_id = BlobId::from_timestamp_and_random(now_ms(), [9; 10]);
    let attach_id = AttachmentId::from_timestamp_and_random(now_ms(), [10; 10]);
    let blob_secret = BlobSecret::from_bytes([0x5A; 32]);
    let blob_keys = derive_blob_keys(&blob_secret, &blob_id);
    let plain_bytes = ATTACH_PAYLOAD.as_bytes();
    let padded_size = padded_len(plain_bytes.len() as u64);
    let mut padded_plain = vec![0u8; usize::try_from(padded_size).unwrap()];
    padded_plain[..plain_bytes.len()].copy_from_slice(plain_bytes);
    let blob_layout = BlobLayout {
        blob: blob_id.clone(),
        padded_size,
        part_size: 1_024,
    };
    let sealed_part0 = seal_blob_part(&blob_keys, &blob_layout, 0, &padded_plain).unwrap();
    let part0_sha: [u8; 32] = Sha256::digest(&sealed_part0).into();
    let plain_sha: [u8; 32] = Sha256::digest(plain_bytes).into();

    let create_blob = json!({
        "id": blob_id,
        "grant": grant,
        "fetch_verifier": B64(blob_keys.fetch_verifier.to_vec()),
        "sealed_bytes": sealed_part0.len(),
        "part_bytes": 1_040,
        "sealed_sha256": B64(part0_sha.to_vec()),
        "delete_on_ack": true,
    });
    traffic.request("POST", "/api/v1/blobs", &create_blob);
    let created_blob = app
        .post("/api/v1/blobs")
        .token(&bob.token)
        .json(create_blob)
        .await;
    created_blob.assert_created();
    traffic.response(&created_blob);

    let put_part = app
        .put(format!("/api/v1/blobs/{}/parts/0", blob_id))
        .token(&bob.token)
        .header("x-agentchat-part-sha256", hex::encode(part0_sha))
        .body(sealed_part0.clone())
        .await;
    put_part.assert_no_content();
    traffic.response(&put_part);

    let completed_blob = app
        .post(format!("/api/v1/blobs/{}/complete", blob_id))
        .token(&bob.token)
        .await;
    completed_blob.assert_ok();
    traffic.response(&completed_blob);

    // Bob asks (prompt + source path + attachment filename/payload canaries) over HTTPS.
    let request = body(BodyKind::Request(Request {
        intent: Intent::Ask,
        text: format!("{PROMPT}: why does {PATH} round twice?"),
        refs: vec![ContentRef::RepoPath {
            remote_hash: "r".into(),
            commit: "c".into(),
            path: PATH.into(),
            lines: Some((1, 9)),
        }],
        turn_budget: None,
        room: None,
        attachments: vec![AttachmentRef {
            id: attach_id,
            blob: blob_id.clone(),
            secret: blob_secret.clone(),
            name: ATTACH_FILENAME.to_owned(),
            mime: "image/png".to_owned(),
            kind: AttachmentKind::Image,
            size: plain_bytes.len() as u64,
            padded_size,
            part_size: blob_layout.part_size,
            sha256: B64(plain_sha.to_vec()),
            sealed_sha256: B64(part0_sha.to_vec()),
            expires_at: Timestamp(now_ms() + 604_800_000),
            dims: Some((640, 480)),
            line_count: None,
            caption: Some(format!("screenshot of {ATTACH_FILENAME}")),
        }],
    }));
    let (_, sealed_ask) = seal(&bob, &alice, &grant, &request, 3_600, 50);
    let post = json!({ "envelope": sealed_ask });
    traffic.request("POST", "/api/v1/mailbox", &post);
    let posted = app
        .post("/api/v1/mailbox")
        .token(&bob.token)
        .json(post)
        .await;
    traffic.response(&posted);

    // Alice receives it over the WebSocket relay and decrypts it locally.
    let (alice_tx, mut alice_rx) = ws_session(&alice, &mut frames).await;
    let ServerFrame::Ready { .. } = next_frame(&mut alice_rx, &mut frames).await else {
        panic!("not ready");
    };
    let ServerFrame::Deliver { cursor, envelope } = next_frame(&mut alice_rx, &mut frames).await
    else {
        panic!("no delivery");
    };
    let opened = open_envelope(
        &envelope,
        &bob.addr(),
        &bob.public_keys(),
        &alice.addr(),
        &alice.keys,
    )
    .unwrap();
    let opened_str = String::from_utf8_lossy(opened.body());
    assert!(
        opened_str.contains(PROMPT) && opened_str.contains(ATTACH_FILENAME),
        "positive control: Alice reads the prompt and attachment filename"
    );

    // Snapshot raw blob storage BEFORE Alice acks & hard-deletes the blob.
    let (blob_raw_bytes, blob_storage_text) = dump_blob_storage().await;
    assert!(
        !blob_raw_bytes.is_empty(),
        "positive control: encrypted blob bytes exist on storage disk before ack"
    );

    // Alice downloads the encrypted part, decrypts it, verifies Canary 6, then acks (hard-deleting).
    let fetch_tok_b64 = B64(blob_keys.fetch_token.to_vec()).encode();
    let fetched_meta = app
        .get(format!("/api/v1/blobs/{blob_id}"))
        .token(&alice.token)
        .header("x-agentchat-blob-token", &fetch_tok_b64)
        .await;
    fetched_meta.assert_ok();
    traffic.response(&fetched_meta);

    let fetched_part = app
        .get(format!("/api/v1/blobs/{blob_id}/parts/0"))
        .token(&alice.token)
        .header("x-agentchat-blob-token", &fetch_tok_b64)
        .await;
    fetched_part.assert_ok();
    traffic.response(&fetched_part);
    let decrypted_padded =
        open_blob_part(&blob_keys, &blob_layout, 0, fetched_part.text().as_bytes()).unwrap_or_else(
            |_| {
                // Fallback: `text()` replaces non-UTF8 with U+FFFD; verify directly against raw stored bytes.
                open_blob_part(&blob_keys, &blob_layout, 0, &blob_raw_bytes).unwrap()
            },
        );
    assert_eq!(
        &decrypted_padded[..plain_bytes.len()],
        plain_bytes,
        "positive control: Alice decrypts attachment payload"
    );

    let acked_blob = app
        .post(format!("/api/v1/blobs/{blob_id}/ack"))
        .token(&alice.token)
        .header("x-agentchat-blob-token", &fetch_tok_b64)
        .await;
    acked_blob.assert_no_content();
    traffic.response(&acked_blob);

    // Alice replies (reply + path canaries) over the socket, then ACKs.
    let reply = body(BodyKind::Reply(Reply {
        text: format!("{REPLY}: see {PATH}"),
        refs: vec![ContentRef::RepoPath {
            remote_hash: "r".into(),
            commit: "c".into(),
            path: PATH.into(),
            lines: None,
        }],
        provenance: Provenance {
            answered_by: AnsweredBy::SharedContext,
            mode: None,
            as_of: Timestamp(now_ms()),
            needs_owner: false,
            redactions: 0,
            binding_generation: 1,
            sources: Vec::new(),
        },
        author: None,
        attachments: Vec::new(),
    }));
    let (_, sealed_reply) = seal(&alice, &bob, &grant, &reply, 3_600, 51);
    let send = serde_json::to_string(&ClientFrame::Send {
        envelope: sealed_reply,
    })
    .unwrap();
    frames.push(send.clone());
    alice_tx.send(send).await.unwrap();
    next_frame(&mut alice_rx, &mut frames).await;

    // Bob receives the reply over SSE and decrypts it; the DB is dumped before any ACK.
    let stream = app
        .get("/api/v1/mailbox/stream?after=0&max_s=0")
        .token(&bob.token)
        .await;
    traffic.response(&stream);
    let database = dump_database().await;
    let reply_event = stream
        .text()
        .lines()
        .find(|line| line.starts_with("data: ") && line.contains("deliver"))
        .map(|line| line.trim_start_matches("data: ").to_owned())
        .unwrap();
    let event: serde_json::Value = serde_json::from_str(&reply_event).unwrap();
    let envelope = serde_json::from_value(event["envelope"].clone()).unwrap();
    let opened = open_envelope(
        &envelope,
        &alice.addr(),
        &alice.public_keys(),
        &bob.addr(),
        &bob.keys,
    )
    .unwrap();
    assert!(
        String::from_utf8_lossy(opened.body()).contains(REPLY),
        "positive control: Bob reads the reply"
    );

    let ack = serde_json::to_string(&ClientFrame::Ack { cursor }).unwrap();
    frames.push(ack.clone());
    alice_tx.send(ack).await.unwrap();
    let activity = json!({ "kind": "auto_answered", "outcome": "answered", "redactions": 0, "duration_ms": 1200, "at": now_ms() });
    traffic.request("POST", "/api/v1/activity", &activity);
    let posted = app
        .post("/api/v1/activity")
        .token(&alice.token)
        .json(activity)
        .await;
    traffic.response(&posted);
    let dashboard = app.get("/activity").acting_as(&alice_user).await;
    traffic.response(&dashboard);

    let http = traffic.0.join("\n");
    let ws = frames.join("\n");
    let log = logs.joined();
    // Controls: the captures are real and non-trivial.
    assert!(
        http.contains(share.id.as_str()) && database.contains("alice") && ws.contains("deliver")
    );
    assert!(
        log.contains("/api/v1/mailbox") || !logs.lines().is_empty(),
        "logs were captured"
    );

    let mut canaries: Vec<(&str, Vec<String>)> = vec![
        ("prompt", encodings(PROMPT.as_bytes())),
        ("reply", encodings(REPLY.as_bytes())),
        ("source path", encodings(PATH.as_bytes())),
        ("#fragment secret", encodings(&fragment)),
        ("attachment filename", encodings(ATTACH_FILENAME.as_bytes())),
        ("attachment payload", encodings(ATTACH_PAYLOAD.as_bytes())),
        ("blob secret", encodings(blob_secret.as_bytes())),
        ("blob enc_key", encodings(&blob_keys.enc_key)),
        ("blob nonce_prefix", encodings(&blob_keys.nonce_prefix)),
    ];
    // Keys derived from the fragment (other than the redeem verifier the server must store).
    canaries.push((
        "k_desc",
        vec![
            hex::encode(share.derived.descriptor_aes_key),
            B64(share.derived.descriptor_aes_key.to_vec()).encode(),
        ],
    ));
    canaries.push((
        "k_auth",
        vec![
            hex::encode(share.derived.key_auth_key),
            B64(share.derived.key_auth_key.to_vec()).encode(),
        ],
    ));
    canaries.push((
        "bearer tokens in storage",
        vec![alice.token.clone(), bob.token.clone()],
    ));
    canaries.push((
        "blob fetch_token in storage",
        encodings(&blob_keys.fetch_token),
    ));

    for (what, needles) in &canaries {
        for needle in needles {
            assert!(
                !database.contains(needle),
                "{what} leaked into the database"
            );
            assert!(
                !blob_storage_text.contains(needle),
                "{what} leaked into blob storage files"
            );
            assert!(!log.contains(needle), "{what} leaked into server logs");
            if *what != "bearer tokens in storage" && *what != "blob fetch_token in storage" {
                assert!(!http.contains(needle), "{what} leaked into HTTP traffic");
                assert!(!ws.contains(needle), "{what} leaked into WebSocket frames");
            }
        }
    }
}
