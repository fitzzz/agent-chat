//! Blind encrypted attachment blob store endpoints (`ICR ATTACH-001`, Law L7).
//!
//! Stores and serves ONLY opaque `XChaCha20-Poly1305` ciphertext parts (`<= 25 MiB` each, `<= 80 MiB`
//! total, 7-day ceiling, immediate hard-delete once all intended recipients ack).
//!
//! Fetch and ack endpoints return a uniform `404 Not Found` on every auth, token, cohort, state,
//! or expiry failure so there is zero existence oracle.

use agentchat_crypto::verify_blob_fetch_token;
use agentchat_protocol::{B64, BlobId};
use agentchat_server_contract::CreateBlobRequest;
use axum::body::Body;
use futures_util::StreamExt as _;
use laravel::auth::Authenticated;
use laravel::container::Inject;
use laravel::http::{Created, NoContent};
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use sha2::{Digest as _, Sha256};

use crate::domain::limits::{
    BLOB_CREATES_PER_WINDOW, BLOB_MAX_PARTS, BLOB_MAX_SEALED_BYTES, BLOB_PART_MAX_BYTES,
    BLOB_PART_PUTS_PER_WINDOW, BLOB_TTL_S, RATE_WINDOW_S,
};
use crate::domain::now_ms;
use crate::http::extract::ApiJson;
use crate::http::guards::DeviceUser;
use crate::store::blobs::{
    self, AckOutcome, BlobRow, BlobStorage, CreateBlobOutcome, MarkCompletedOutcome, NewBlob,
    RecordPartOutcome,
};
use crate::store::{devices, shares};

const PRIVATE_NO_STORE: [(&str, &str); 1] = [("cache-control", "private, no-store")];
const BLOB_PART_HEADERS: [(&str, &str); 3] = [
    ("content-type", "application/octet-stream"),
    ("cache-control", "private, no-store"),
    ("x-content-type-options", "nosniff"),
];

const HEADER_BLOB_TOKEN: &str = "x-agentchat-blob-token";
const HEADER_PART_SHA256: &str = "x-agentchat-part-sha256";

fn require_disk(storage: &BlobStorage) -> laravel::Result<&laravel::storage::Disk> {
    storage.disk().ok_or_else(|| {
        laravel::abort_with(503, "encrypted blob storage is disabled on this server")
    })
}

/// Decodes a 32-byte value presented in an HTTP header as either 64-char hex or 43-char unpadded
/// base64url (the two lengths are disjoint, so decoding is unambiguous).
fn decode_32_byte_header(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    let bytes = if trimmed.len() == 64 {
        hex::decode(trimmed).ok()?
    } else if trimmed.len() == 43 {
        B64::decode(trimmed).ok()?.0
    } else {
        return None;
    };
    bytes.try_into().ok()
}

fn header_32_bytes(request: &Request, name: &str) -> Option<[u8; 32]> {
    let value = request.headers().get(name)?.to_str().ok()?;
    decode_32_byte_header(value)
}

fn token_matches(verifier_hex: &str, presented: &[u8; 32]) -> bool {
    let Ok(expected) = hex::decode(verifier_hex) else {
        return false;
    };
    let Ok(verifier): Result<[u8; 32], _> = expected.try_into() else {
        return false;
    };
    verify_blob_fetch_token(&verifier, presented)
}

/// Enforces device-bound grants (`grant.grantee_device_id`): when set, the caller's device must
/// match the bound device AND that bound device must not be revoked. Legacy user-level grants
/// (`grantee_device_id IS NULL`) continue matching at user level.
async fn grantee_device_matches(
    grant: &shares::GrantRow,
    caller_device_public: &str,
) -> laravel::Result<bool> {
    match grant.grantee_device_id.as_deref() {
        Some(bound_dev) => Ok(bound_dev == caller_device_public
            && devices::find_by_public_id(bound_dev)
                .await?
                .is_some_and(|d| d.revoked_at.is_none())),
        None => Ok(true),
    }
}

/// Deletes a losing or errored per-request part object, recording a durable single-key tombstone
/// if the disk delete fails transiently so `mailbox:prune` guarantees cleanup.
async fn cleanup_losing_part_object(disk: &laravel::storage::Disk, public_id: &str, key: &str) {
    match disk.delete(key).await {
        Ok(()) => {}
        Err(error) if error.is::<laravel::storage::NotFound>() => {}
        Err(error) => {
            tracing::error!(
                %error,
                blob = %public_id,
                key = %key,
                "failed deleting losing/errored blob part object; enqueueing durable tombstone"
            );
            if let Err(db_err) = blobs::enqueue_orphan_key_deletion(public_id, key).await {
                tracing::error!(
                    error = %db_err,
                    blob = %public_id,
                    key = %key,
                    "failed recording orphan blob part tombstone"
                );
            }
        }
    }
}

struct CohortAuth {
    caller_is_session_host: bool,
    recipient_grant_pks: Vec<i64>,
}

/// Checks live cohort membership for `me` on `blob`, returning `None` (mapped to uniform `404`)
/// on any revoked/stopped/out-of-cohort state.
async fn verify_live_cohort(
    me: &DeviceUser,
    blob: &BlobRow,
    now: i64,
) -> laravel::Result<Option<CohortAuth>> {
    let Some(session) = shares::find_session(blob.shared_session_id).await? else {
        return Ok(None);
    };
    if session.stopped_at.is_some() {
        return Ok(None);
    }
    let Some(owner_device) = devices::find(session.device_id).await? else {
        return Ok(None);
    };
    if owner_device.revoked_at.is_some() {
        return Ok(None);
    }
    let caller_is_session_host = me.device_pk() == session.device_id;
    let device_public = me.device_id()?.to_string();

    if !blob.group_cohort {
        let Some(grant_pk) = blob.grant_id else {
            return Ok(None);
        };
        let Some(grant) = shares::find_grant(grant_pk).await? else {
            return Ok(None);
        };
        if !grant.is_active(now) {
            return Ok(None);
        }
        let is_owner = caller_is_session_host && me.user_pk() == owner_device.user_id;
        let is_grantee = me.user_pk() == grant.grantee_user_id
            && !caller_is_session_host
            && grantee_device_matches(&grant, &device_public).await?;
        if !is_owner && !is_grantee {
            return Ok(None);
        }
        return Ok(Some(CohortAuth {
            caller_is_session_host: is_owner,
            recipient_grant_pks: vec![grant_pk],
        }));
    }

    // Group cohort blob (`shared_sessions.group_chat = TRUE`).
    if !session.group_chat {
        return Ok(None);
    }
    let recipient_grant_pks =
        blobs::caller_recipient_grant_ids(blob.id, me.user_pk(), &device_public, now).await?;

    let guest_anchor_active = if blob.uploader_device_id != session.device_id {
        match blob.grant_id {
            Some(grant_pk) => shares::find_grant(grant_pk)
                .await?
                .is_some_and(|g| g.is_active(now)),
            None => false,
        }
    } else {
        true
    };

    let is_active_host_recipient =
        caller_is_session_host && blob.expect_host_ack && guest_anchor_active;
    let is_active_recipient = !recipient_grant_pks.is_empty();
    let is_active_uploader = if me.device_pk() == blob.uploader_device_id {
        if caller_is_session_host {
            true
        } else if let Some(grant_pk) = blob.grant_id {
            if let Some(grant) = shares::find_grant(grant_pk).await? {
                grant.is_active(now)
                    && grant.grantee_user_id == me.user_pk()
                    && grantee_device_matches(&grant, &device_public).await?
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };

    if !is_active_host_recipient && !is_active_recipient && !is_active_uploader {
        return Ok(None);
    }

    Ok(Some(CohortAuth {
        caller_is_session_host,
        recipient_grant_pks,
    }))
}

/// Validates bearer + constant-time `X-Agentchat-Blob-Token` + completion + expiry + live cohort,
/// returning uniform `404` on any failure.
async fn authorize_blob_fetch(
    me: &DeviceUser,
    raw_id: &str,
    request: &Request,
) -> laravel::Result<(BlobRow, CohortAuth)> {
    let Ok(blob_id) = BlobId::parse(raw_id) else {
        return Err(laravel::abort(404));
    };
    let Some(presented_token) = header_32_bytes(request, HEADER_BLOB_TOKEN) else {
        return Err(laravel::abort(404));
    };
    let Some(blob) = blobs::find_by_public_id(blob_id.as_str()).await? else {
        return Err(laravel::abort(404));
    };
    let now = now_ms();
    if now >= blob.expires_at || blob.completed_at.is_none() {
        return Err(laravel::abort(404));
    }
    if !token_matches(&blob.fetch_verifier_hex, &presented_token) {
        return Err(laravel::abort(404));
    }
    let Some(cohort) = verify_live_cohort(me, &blob, now).await? else {
        return Err(laravel::abort(404));
    };
    Ok((blob, cohort))
}

/// `POST /api/v1/blobs`: register a new encrypted attachment blob upload session (idempotent).
pub async fn create(
    Authenticated(me): Authenticated<DeviceUser>,
    storage: Inject<BlobStorage>,
    ApiJson(req): ApiJson<CreateBlobRequest>,
) -> laravel::Result<Response> {
    let _disk = require_disk(&storage)?;

    if req.fetch_verifier.as_bytes().len() != 32 {
        return Err(laravel::abort_with(
            422,
            "`fetch_verifier` must be a 32-byte SHA-256 digest",
        ));
    }
    if req.sealed_sha256.as_bytes().len() != 32 {
        return Err(laravel::abort_with(
            422,
            "`sealed_sha256` must be a 32-byte SHA-256 digest",
        ));
    }
    if req.sealed_bytes == 0 || req.part_bytes == 0 {
        return Err(laravel::abort_with(
            422,
            "`sealed_bytes` and `part_bytes` must be positive",
        ));
    }
    if req.sealed_bytes > BLOB_MAX_SEALED_BYTES
        || usize::try_from(req.part_bytes).unwrap_or(usize::MAX) > BLOB_PART_MAX_BYTES
    {
        return Err(laravel::abort_with(
            413,
            "blob or part size exceeds server limit",
        ));
    }
    let part_count_u64 = req.sealed_bytes.div_ceil(u64::from(req.part_bytes));
    if part_count_u64 == 0 || part_count_u64 > u64::from(BLOB_MAX_PARTS) {
        return Err(laravel::abort_with(422, "blob part count is out of range"));
    }
    let part_count = i32::try_from(part_count_u64)
        .map_err(|_| laravel::abort_with(422, "invalid part count"))?;
    let sealed_bytes_i64 = i64::try_from(req.sealed_bytes)
        .map_err(|_| laravel::abort_with(422, "invalid sealed_bytes"))?;
    let part_bytes_i32 = i32::try_from(req.part_bytes)
        .map_err(|_| laravel::abort_with(422, "invalid part_bytes"))?;

    let now = now_ms();
    let grant = shares::find_grant_by_public_id(req.grant.as_str())
        .await?
        .ok_or_else(|| laravel::abort_with(403, "not authorized for this grant"))?;
    let session = shares::find_session(grant.shared_session_id)
        .await?
        .filter(|s| s.stopped_at.is_none())
        .ok_or_else(|| laravel::abort_with(403, "shared session is not active"))?;
    let owner_device = devices::find(session.device_id)
        .await?
        .filter(|d| d.revoked_at.is_none())
        .ok_or_else(|| laravel::abort_with(403, "session owner device is revoked"))?;

    let share_is_group = match grant.share_id {
        Some(share_id) => shares::find_share(share_id)
            .await?
            .is_some_and(|sh| sh.group_chat),
        None => true,
    };
    let group_cohort = session.group_chat && share_is_group;

    let device_public = me.device_id()?.to_string();
    let is_host = me.device_pk() == session.device_id && me.user_pk() == owner_device.user_id;
    let is_grantee = grant.is_active(now)
        && me.user_pk() == grant.grantee_user_id
        && me.device_pk() != session.device_id
        && !grant.muted
        && grantee_device_matches(&grant, &device_public).await?;
    if !is_host && !is_grantee {
        return Err(laravel::abort_with(403, "not authorized for this grant"));
    }
    // 1:1 grants must always be active; a group host may still upload to surviving active members
    // even if the anchor grant it passed was revoked concurrently.
    if !group_cohort && !grant.is_active(now) {
        return Err(laravel::abort_with(403, "grant is revoked or expired"));
    }

    // Resolve intended recipients (`blob_recipients` + `expect_host_ack`).
    // For group blobs with explicit `recipient_grants`, verify each grant belongs to this group
    // session (rejecting foreign grants) and prune any concurrently revoked/expired grants rather
    // than failing the entire upload; `create_blob` re-validates atomically inside its transaction.
    let (recipient_grant_ids, expect_host_ack) = if !req.recipient_grants.is_empty() {
        let mut unique_grants = Vec::with_capacity(req.recipient_grants.len());
        for gid in &req.recipient_grants {
            if !unique_grants.contains(gid) {
                unique_grants.push(gid.clone());
            }
        }
        if !group_cohort {
            if unique_grants.len() != 1 || unique_grants[0] != req.grant {
                return Err(laravel::abort_with(
                    403,
                    "recipient grants must match the 1:1 grant",
                ));
            }
            (vec![grant.id], false)
        } else {
            let active_cohort = blobs::active_group_grant_ids(session.id, now).await?;
            let mut validated_pks = Vec::with_capacity(unique_grants.len());
            for gid in &unique_grants {
                let Some(row) = shares::find_grant_by_public_id(gid.as_str()).await? else {
                    return Err(laravel::abort_with(
                        403,
                        "recipient grant does not belong to this group session",
                    ));
                };
                if row.shared_session_id != session.id {
                    return Err(laravel::abort_with(
                        403,
                        "recipient grant does not belong to this group session",
                    ));
                }
                if active_cohort.contains(&row.id) {
                    validated_pks.push(row.id);
                }
            }
            if is_host {
                (validated_pks, false)
            } else {
                // Guest uploader: if their own grant (host <-> guest link) is listed, the host
                // device is an intended recipient and must also ack before hard-delete.
                let host_targeted = validated_pks.contains(&grant.id);
                let others: Vec<i64> = validated_pks
                    .into_iter()
                    .filter(|&id| id != grant.id)
                    .collect();
                (others, host_targeted)
            }
        }
    } else if !group_cohort {
        (vec![grant.id], false)
    } else {
        let active_cohort = blobs::active_group_grant_ids(session.id, now).await?;
        if is_host {
            (active_cohort, false)
        } else {
            let others: Vec<i64> = active_cohort
                .into_iter()
                .filter(|&id| id != grant.id)
                .collect();
            (others, true)
        }
    };

    if recipient_grant_ids.is_empty() && !expect_host_ack {
        return Err(laravel::abort_with(
            422,
            "no active recipients available for this blob",
        ));
    }

    let anchor_grant_id = if group_cohort && is_host && !grant.is_active(now) {
        recipient_grant_ids[0]
    } else {
        grant.id
    };

    let verifier_hex = hex::encode(req.fetch_verifier.as_bytes());
    let sealed_sha256_hex = hex::encode(req.sealed_sha256.as_bytes());
    let ttl_ms = i64::from(BLOB_TTL_S) * 1_000;
    let new_blob = NewBlob {
        public_id: req.id.as_str(),
        uploader_device_id: me.device_pk(),
        grant_id: anchor_grant_id,
        shared_session_id: session.id,
        group_cohort,
        is_host,
        expect_host_ack,
        fetch_verifier_hex: &verifier_hex,
        sealed_bytes: sealed_bytes_i64,
        part_bytes: part_bytes_i32,
        part_count,
        sealed_sha256_hex: &sealed_sha256_hex,
        // Locked retention policy (Fitz #889): always hard-delete once all intended recipients ack,
        // ignoring any `false`/omitted value on `req.delete_on_ack`.
        delete_on_ack: true,
        recipient_grant_ids: &recipient_grant_ids,
        expires_at: now + ttl_ms,
    };

    // Fast-path idempotency before consuming per-device rate limit.
    if let Some(outcome) = blobs::check_existing_create(&new_blob, now).await? {
        return match outcome {
            CreateBlobOutcome::Existing(row, parts) => {
                Ok(Created(row.status(parts)?).with_headers(PRIVATE_NO_STORE))
            }
            CreateBlobOutcome::Conflict => Err(laravel::abort_with(
                409,
                "blob id already exists with conflicting parameters",
            )),
            CreateBlobOutcome::Created(_)
            | CreateBlobOutcome::QuotaExceeded
            | CreateBlobOutcome::NoActiveRecipients
            | CreateBlobOutcome::Unauthorized => Err(laravel::abort(500)),
        };
    }

    let rate_key = format!("blob-create:{}", me.device_pk());
    let window = i64::try_from(RATE_WINDOW_S).unwrap_or(600);
    if rate_limit::attempt(
        &rate_key,
        Limit::per(BLOB_CREATES_PER_WINDOW, window.seconds()),
    )
    .await?
    .is_err()
    {
        return Err(laravel::abort_with(429, "blob upload rate limit exceeded"));
    }

    match blobs::create_blob(&new_blob).await? {
        CreateBlobOutcome::Created(row) => {
            Ok(Created(row.status(Vec::new())?).with_headers(PRIVATE_NO_STORE))
        }
        CreateBlobOutcome::Existing(row, parts) => {
            Ok(Created(row.status(parts)?).with_headers(PRIVATE_NO_STORE))
        }
        CreateBlobOutcome::Conflict => Err(laravel::abort_with(
            409,
            "blob id already exists with conflicting parameters",
        )),
        CreateBlobOutcome::QuotaExceeded => {
            Err(laravel::abort_with(429, "blob storage quota exceeded"))
        }
        CreateBlobOutcome::NoActiveRecipients => Err(laravel::abort_with(
            422,
            "no active recipients available for this blob",
        )),
        CreateBlobOutcome::Unauthorized => Err(laravel::abort_with(
            403,
            "grant or session is no longer active",
        )),
    }
}

/// `PUT /api/v1/blobs/{id}/parts/{n}`: upload one encrypted part (`<= 25 MiB`).
pub async fn put_part(
    Authenticated(me): Authenticated<DeviceUser>,
    storage: Inject<BlobStorage>,
    Params((raw_id, part_index)): Params<(String, u32)>,
    request: Request,
) -> laravel::Result<NoContent> {
    let disk = require_disk(&storage)?;

    let rate_key = format!("blob-part-put:{}", me.device_pk());
    let window = i64::try_from(RATE_WINDOW_S).unwrap_or(600);
    if rate_limit::attempt(
        &rate_key,
        Limit::per(BLOB_PART_PUTS_PER_WINDOW, window.seconds()),
    )
    .await?
    .is_err()
    {
        return Err(laravel::abort_with(
            429,
            "blob part upload rate limit exceeded",
        ));
    }

    let expected_sha = header_32_bytes(&request, HEADER_PART_SHA256).ok_or_else(|| {
        laravel::abort_with(
            422,
            "missing or invalid `X-Agentchat-Part-Sha256` header (32-byte hex or base64url)",
        )
    })?;

    let blob_id = BlobId::parse(&raw_id).map_err(|_| laravel::abort(404))?;
    let now = now_ms();
    let blob = blobs::find_by_public_id(blob_id.as_str())
        .await?
        .filter(|b| b.uploader_device_id == me.device_pk() && now < b.expires_at)
        .ok_or_else(|| laravel::abort(404))?;

    if blob.completed_at.is_some() {
        return Err(laravel::abort_with(409, "blob upload is already complete"));
    }

    let expected_len = blob
        .expected_part_len(part_index)
        .ok_or_else(|| laravel::abort(404))?;
    let part_index_i32 = i32::try_from(part_index).map_err(|_| laravel::abort(404))?;

    // Explicitly enforce `BLOB_PART_MAX_BYTES` (`25 MiB`) as defense-in-depth alongside route
    // `LimitBody`.
    let body = request.into_http().into_body();
    let bytes = laravel::axum::body::to_bytes(body, BLOB_PART_MAX_BYTES)
        .await
        .map_err(|_| laravel::abort_with(413, "blob part exceeds 25 MiB limit"))?;

    if bytes.len() > BLOB_PART_MAX_BYTES {
        return Err(laravel::abort_with(413, "blob part exceeds 25 MiB limit"));
    }
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != expected_len {
        return Err(laravel::abort_with(
            422,
            "blob part length does not match declared blob layout",
        ));
    }

    let actual_sha: [u8; 32] = Sha256::digest(&bytes).into();
    if actual_sha != expected_sha {
        return Err(laravel::abort_with(
            409,
            "uploaded part bytes do not match `X-Agentchat-Part-Sha256`",
        ));
    }
    let actual_sha_hex = hex::encode(actual_sha);
    let sealed_len_i32 =
        i32::try_from(bytes.len()).map_err(|_| laravel::abort_with(413, "part too large"))?;

    // Fast-path idempotency / conflict check before writing to storage.
    if let Some(existing) = blobs::find_part(blob.id, part_index_i32).await? {
        return if existing.part_sha256_hex == actual_sha_hex
            && existing.sealed_bytes == sealed_len_i32
        {
            Ok(NoContent)
        } else {
            Err(laravel::abort_with(
                409,
                "blob part was already uploaded with a different digest",
            ))
        };
    }

    // Write to an immutable request-unique storage key so concurrent or late PUTs can never
    // overwrite a winning part or corrupt a completed blob across replicas or on S3/R2.
    let part_nonce = blobs::generate_part_nonce()?;
    let key = blobs::part_key(blob_id.as_str(), part_index, &part_nonce);
    disk.put(&key, bytes).await?;

    match blobs::record_part(
        blob.id,
        me.device_pk(),
        part_index_i32,
        sealed_len_i32,
        &actual_sha_hex,
        &part_nonce,
    )
    .await
    {
        Ok(RecordPartOutcome::Recorded) => Ok(NoContent),
        Ok(RecordPartOutcome::AlreadyMatches) => {
            cleanup_losing_part_object(disk, &blob.public_id, &key).await;
            Ok(NoContent)
        }
        Ok(RecordPartOutcome::Conflict) => {
            cleanup_losing_part_object(disk, &blob.public_id, &key).await;
            Err(laravel::abort_with(
                409,
                "blob part conflict or blob already completed",
            ))
        }
        Ok(RecordPartOutcome::NotFound) => {
            cleanup_losing_part_object(disk, &blob.public_id, &key).await;
            Err(laravel::abort(404))
        }
        Err(error) => {
            cleanup_losing_part_object(disk, &blob.public_id, &key).await;
            Err(error)
        }
    }
}

/// `POST /api/v1/blobs/{id}/complete`: verify all `0..part_count` parts and concatenated
/// `sealed_sha256`, freezing the blob for recipient fetches.
pub async fn complete(
    Authenticated(me): Authenticated<DeviceUser>,
    storage: Inject<BlobStorage>,
    Params(raw_id): Params<String>,
) -> laravel::Result<Response> {
    let disk = require_disk(&storage)?;
    let blob_id = BlobId::parse(&raw_id).map_err(|_| laravel::abort(404))?;
    let now = now_ms();
    let blob = blobs::find_by_public_id(blob_id.as_str())
        .await?
        .filter(|b| b.uploader_device_id == me.device_pk() && now < b.expires_at)
        .ok_or_else(|| laravel::abort(404))?;

    if blob.completed_at.is_some() {
        let parts = blobs::uploaded_part_indices(blob.id).await?;
        return Ok(Json(blob.status(parts)?).with_headers(PRIVATE_NO_STORE));
    }

    let expected_parts = blob.part_count_u32();
    let parts = blobs::list_parts(blob.id).await?;
    if u32::try_from(parts.len()).unwrap_or(u32::MAX) != expected_parts {
        return Err(laravel::abort_with(
            409,
            "not all blob parts have been uploaded",
        ));
    }
    for (idx, part) in parts.iter().enumerate() {
        let idx_i32 = i32::try_from(idx).unwrap_or(i32::MAX);
        if part.part_index != idx_i32 {
            return Err(laravel::abort_with(
                409,
                "not all blob parts have been uploaded",
            ));
        }
    }

    // Stream each winning part (identified by its immutable `part_nonce`) in order from storage
    // and verify both per-part digests and the concatenated `sealed_sha256_hex`.
    let mut full_hasher = Sha256::new();
    let mut total_bytes = 0u64;
    let mut verified_parts = Vec::with_capacity(parts.len());
    for (idx, part) in parts.iter().enumerate() {
        let part_index = u32::try_from(idx).unwrap_or(u32::MAX);
        let key = blobs::part_key(blob_id.as_str(), part_index, &part.part_nonce);
        let mut read = match disk.read_stream(&key).await {
            Ok(read) => read,
            Err(error) if error.is::<laravel::storage::NotFound>() => {
                return Err(laravel::abort_with(
                    409,
                    "a blob part is missing from storage",
                ));
            }
            Err(error) => return Err(error),
        };
        let mut part_hasher = Sha256::new();
        let mut part_bytes_read = 0u64;
        while let Some(chunk) = read.stream.next().await {
            let chunk = chunk?;
            let chunk_len = u64::try_from(chunk.len()).unwrap_or(0);
            part_bytes_read = part_bytes_read.saturating_add(chunk_len);
            total_bytes = total_bytes.saturating_add(chunk_len);
            part_hasher.update(&chunk);
            full_hasher.update(&chunk);
        }
        let expected_part_len = u64::try_from(part.sealed_bytes).unwrap_or(u64::MAX);
        let part_hex = hex::encode(part_hasher.finalize());
        if part_bytes_read != expected_part_len || part_hex != part.part_sha256_hex {
            return Err(laravel::abort_with(
                409,
                "stored blob part does not match recorded digest",
            ));
        }
        verified_parts.push((part.part_index, part.part_nonce.clone()));
    }

    let actual_hex = hex::encode(full_hasher.finalize());
    if total_bytes != blob.sealed_bytes_u64() || actual_hex != blob.sealed_sha256_hex {
        return Err(laravel::abort_with(
            409,
            "concatenated blob ciphertext does not match declared `sealed_sha256`",
        ));
    }

    let updated = match blobs::mark_completed(blob.id, me.device_pk(), &verified_parts).await? {
        MarkCompletedOutcome::Completed(row) => row,
        MarkCompletedOutcome::Incomplete => {
            return Err(laravel::abort_with(
                409,
                "not all blob parts have been uploaded",
            ));
        }
        MarkCompletedOutcome::NotFound => return Err(laravel::abort(404)),
    };
    let uploaded: Vec<u32> = (0..expected_parts).collect();
    Ok(Json(updated.status(uploaded)?).with_headers(PRIVATE_NO_STORE))
}

/// `GET /api/v1/blobs/{id}`: content-free status for the uploader (resume) or an authorized
/// cohort member presenting `X-Agentchat-Blob-Token` (uniform `404` on any failure).
pub async fn show(
    Authenticated(me): Authenticated<DeviceUser>,
    storage: Inject<BlobStorage>,
    Params(raw_id): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    let _disk = require_disk(&storage)?;
    let blob_id = BlobId::parse(&raw_id).map_err(|_| laravel::abort(404))?;
    let blob = blobs::find_by_public_id(blob_id.as_str())
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    let now = now_ms();
    if now >= blob.expires_at {
        return Err(laravel::abort(404));
    }

    if me.device_pk() == blob.uploader_device_id {
        // Uploader may inspect status (including incomplete uploads for resume) without the fetch
        // token, provided the cohort session is still active.
        if verify_live_cohort(&me, &blob, now).await?.is_none() {
            return Err(laravel::abort(404));
        }
    } else {
        if blob.completed_at.is_none() {
            return Err(laravel::abort(404));
        }
        let Some(presented) = header_32_bytes(&request, HEADER_BLOB_TOKEN) else {
            return Err(laravel::abort(404));
        };
        if !token_matches(&blob.fetch_verifier_hex, &presented) {
            return Err(laravel::abort(404));
        }
        if verify_live_cohort(&me, &blob, now).await?.is_none() {
            return Err(laravel::abort(404));
        }
    }

    let uploaded = blobs::uploaded_part_indices(blob.id).await?;
    Ok(Json(blob.status(uploaded)?).with_headers(PRIVATE_NO_STORE))
}

/// `GET /api/v1/blobs/{id}/parts/{n}`: streams raw ciphertext part bytes (`uniform 404` on any
/// auth/token/cohort/expiry failure).
pub async fn get_part(
    Authenticated(me): Authenticated<DeviceUser>,
    storage: Inject<BlobStorage>,
    Params((raw_id, part_index)): Params<(String, u32)>,
    request: Request,
) -> laravel::Result<Response> {
    let disk = require_disk(&storage)?;
    let (blob, _cohort) = authorize_blob_fetch(&me, &raw_id, &request).await?;
    if part_index >= blob.part_count_u32() {
        return Err(laravel::abort(404));
    }
    let part_index_i32 = i32::try_from(part_index).map_err(|_| laravel::abort(404))?;
    let Some(part) = blobs::find_part(blob.id, part_index_i32).await? else {
        return Err(laravel::abort(404));
    };

    let key = blobs::part_key(&blob.public_id, part_index, &part.part_nonce);
    let read = match disk.read_stream(&key).await {
        Ok(read) => read,
        Err(error) if error.is::<laravel::storage::NotFound>() => {
            return Err(laravel::abort(404));
        }
        Err(error) => return Err(error),
    };

    let content_length = read.metadata.size.to_string();
    let stream = read
        .stream
        .map(|chunk| chunk.map_err(|err| std::io::Error::other(err.to_string())));
    let mut response =
        (StatusCode::OK, BLOB_PART_HEADERS, Body::from_stream(stream)).into_response();
    if let Ok(len_val) = laravel::axum::http::HeaderValue::from_str(&content_length) {
        response
            .headers_mut()
            .insert(laravel::axum::http::header::CONTENT_LENGTH, len_val);
    }
    Ok(response)
}

/// `POST /api/v1/blobs/{id}/ack`: marks this recipient's consumption and immediately hard-deletes
/// all storage parts and DB rows once zero active unacked recipients remain (`delete_on_ack`).
pub async fn ack(
    Authenticated(me): Authenticated<DeviceUser>,
    storage: Inject<BlobStorage>,
    Params(raw_id): Params<String>,
    request: Request,
) -> laravel::Result<NoContent> {
    let disk = require_disk(&storage)?;
    let (blob, cohort) = authorize_blob_fetch(&me, &raw_id, &request).await?;

    match blobs::ack_and_maybe_delete(
        blob.id,
        me.device_pk(),
        cohort.caller_is_session_host,
        &cohort.recipient_grant_pks,
    )
    .await?
    {
        AckOutcome::Retained => Ok(NoContent),
        AckOutcome::Deleted(pending) => {
            let _ =
                blobs::process_blob_deletions_on_disk(disk, std::slice::from_ref(&pending)).await;
            Ok(NoContent)
        }
        AckOutcome::NotFound => Err(laravel::abort(404)),
    }
}

/// `DELETE /api/v1/blobs/{id}`: uploader-initiated revoke; immediately removes storage objects and
/// DB row (`404` otherwise).
pub async fn delete(
    Authenticated(me): Authenticated<DeviceUser>,
    storage: Inject<BlobStorage>,
    Params(raw_id): Params<String>,
) -> laravel::Result<NoContent> {
    let disk = require_disk(&storage)?;
    let blob_id = BlobId::parse(&raw_id).map_err(|_| laravel::abort(404))?;
    let Some(pending) = blobs::delete_by_uploader(blob_id.as_str(), me.device_pk()).await? else {
        return Err(laravel::abort(404));
    };
    let _ = blobs::process_blob_deletions_on_disk(disk, std::slice::from_ref(&pending)).await;
    Ok(NoContent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_32_byte_header_accepts_hex_and_base64url() {
        let bytes = [0xABu8; 32];
        let as_hex = hex::encode(bytes);
        let as_b64 = B64(bytes.to_vec()).encode();
        assert_eq!(as_hex.len(), 64);
        assert_eq!(as_b64.len(), 43);
        assert_eq!(decode_32_byte_header(&as_hex), Some(bytes));
        assert_eq!(decode_32_byte_header(&as_b64), Some(bytes));
        assert_eq!(decode_32_byte_header("short"), None);
        assert_eq!(decode_32_byte_header(&"z".repeat(64)), None);
    }
}
