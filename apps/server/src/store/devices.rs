//! Devices: public key bundles, SHA-256 bearer-token hashes, and LAN presence hints.

use std::collections::HashMap;

use agentchat_crypto::verify_kem_cert;
use agentchat_protocol::{B64, CipherSuite, DeviceId, DevicePublicKeys, KemKeyId, ParticipantId};
use agentchat_server_contract::{DeviceRecord, PeerPresence};
use laravel::db;

use crate::domain::limits::MAX_DIRECT_CANDIDATES;
use crate::domain::{now_ms, now_ts, to_ts};

/// A device row. The token hash column is deliberately not selected: it never leaves the guard's
/// lookup query.
#[derive(Clone, Debug, db::FromRow)]
pub struct DeviceRow {
    pub id: i64,
    pub public_id: String,
    pub user_id: i64,
    pub name: String,
    pub os: String,
    pub sign_key: String,
    pub kem_key_id: String,
    pub agree_key: String,
    pub kem_suite: String,
    pub kem_cert_sig: String,
    pub kem_not_after: i64,
    pub transport_key: Option<String>,
    pub direct_candidates_json: String,
    pub presence_at: Option<i64>,
    pub last_seen_at: i64,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

/// How long a device counts as online after its last authenticated request or relay frame.
pub const ONLINE_WINDOW_MS: i64 = 90_000;

/// How long a device's LAN presence advertisement stays fresh after its last `PUT /presence` or
/// WebSocket `Presence` frame (independent of normal API traffic or pings).
pub const PRESENCE_WINDOW_MS: i64 = ONLINE_WINDOW_MS;

impl DeviceRow {
    pub fn device_id(&self) -> laravel::Result<DeviceId> {
        DeviceId::parse(&self.public_id).map_err(|_| super::corrupt("device id"))
    }

    pub fn keys(&self) -> laravel::Result<DevicePublicKeys> {
        let b64 = |raw: &str| B64::decode(raw).map_err(|_| super::corrupt("device key"));
        let suite: CipherSuite =
            serde_json::from_value(serde_json::Value::String(self.kem_suite.clone()))
                .map_err(|_| super::corrupt("cipher suite"))?;
        Ok(DevicePublicKeys {
            sign: b64(&self.sign_key)?,
            kem_key_id: KemKeyId::parse(&self.kem_key_id)
                .map_err(|_| super::corrupt("kem key id"))?,
            agree: b64(&self.agree_key)?,
            suite,
            kem_cert_sig: b64(&self.kem_cert_sig)?,
            kem_not_after: to_ts(self.kem_not_after),
        })
    }

    pub fn direct_candidates(&self) -> Vec<String> {
        serde_json::from_str(&self.direct_candidates_json).unwrap_or_default()
    }

    pub fn transport_key_b64(&self) -> Option<B64> {
        self.transport_key
            .as_deref()
            .and_then(|raw| B64::decode(raw).ok())
    }

    pub fn is_online(&self, now: i64) -> bool {
        self.revoked_at.is_none() && now.saturating_sub(self.last_seen_at) <= ONLINE_WINDOW_MS
    }

    /// Whether the device has a fresh, non-revoked LAN presence advertisement.
    #[must_use]
    pub fn has_fresh_presence(&self, now: i64) -> bool {
        self.revoked_at.is_none()
            && self
                .presence_at
                .is_some_and(|at| now.saturating_sub(at) <= PRESENCE_WINDOW_MS)
    }

    /// Public directory/account view of a device.
    ///
    /// Deliberately omits LAN routing hints (`transport_key`, `direct_candidates`) so only the
    /// grant-checked presence endpoint exposes local network metadata.
    pub fn record(&self) -> laravel::Result<DeviceRecord> {
        Ok(DeviceRecord {
            id: self.device_id()?,
            name: self.name.clone(),
            os: self.os.clone(),
            keys: self.keys()?,
            transport_key: None,
            direct_candidates: Vec::new(),
            last_seen_at: to_ts(self.last_seen_at),
            revoked: self.revoked_at.is_some(),
        })
    }

    pub fn presence(&self, participant: ParticipantId) -> laravel::Result<PeerPresence> {
        Ok(PeerPresence {
            participant,
            device: self.device_id()?,
            transport_key: self.transport_key_b64(),
            direct_candidates: self.direct_candidates(),
            updated_at: to_ts(self.presence_at.unwrap_or(self.last_seen_at)),
        })
    }
}

/// Validates a public key bundle: sizes, suite, and the Ed25519 KEM certificate (unexpired).
///
/// # Errors
///
/// A `422` naming what is wrong with the bundle.
pub fn validate_keys(keys: &DevicePublicKeys) -> laravel::Result<()> {
    if keys.sign.as_bytes().len() != 32 || keys.agree.as_bytes().len() != 32 {
        return Err(laravel::abort_with(
            422,
            "device keys must be 32-byte Ed25519 and X25519 public keys",
        ));
    }
    if keys.kem_cert_sig.as_bytes().len() != 64 {
        return Err(laravel::abort_with(
            422,
            "the KEM certificate signature must be 64 bytes",
        ));
    }
    if keys.suite != CipherSuite::X25519ChaCha20 {
        return Err(laravel::abort_with(422, "unsupported cipher suite"));
    }
    if i64::try_from(keys.kem_not_after.as_millis()).is_err() {
        return Err(laravel::abort_with(
            422,
            "the KEM certificate expiry is out of range",
        ));
    }
    verify_kem_cert(keys, now_ts())
        .map_err(|_| laravel::abort_with(422, "the KEM certificate is invalid or expired"))
}

fn suite_str(suite: CipherSuite) -> String {
    serde_json::to_value(suite)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Registers a device for `user_id` with an already-hashed bearer token.
pub async fn insert(
    user_id: i64,
    public_id: &DeviceId,
    name: &str,
    os: &str,
    keys: &DevicePublicKeys,
    token_hash: &str,
) -> laravel::Result<i64> {
    let public_id = public_id.to_string();
    let sign = keys.sign.encode();
    let kem_key_id = keys.kem_key_id.to_string();
    let agree = keys.agree.encode();
    let suite = suite_str(keys.suite);
    let cert = keys.kem_cert_sig.encode();
    let not_after = crate::domain::from_ts(keys.kem_not_after);
    let now = now_ms();
    let empty = "[]";
    db::query!(
        "INSERT INTO devices (public_id, user_id, name, os, sign_key, kem_key_id, agree_key, \
         kem_suite, kem_cert_sig, kem_not_after, token_hash, direct_candidates_json, last_seen_at, \
         created_at) VALUES ({public_id}, {user_id}, {name}, {os}, {sign}, {kem_key_id}, {agree}, \
         {suite}, {cert}, {not_after}, {token_hash}, {empty}, {now}, {now}) RETURNING id"
    )
    .insert_returning_id()
    .await?
    .ok_or_else(|| laravel::abort_with(500, "device insert returned no id"))
}

/// Finds the active (unrevoked) device whose bearer-token hash matches.
pub async fn find_active_by_token_hash(token_hash: &str) -> laravel::Result<Option<DeviceRow>> {
    db::query!(
        "SELECT d.id, d.public_id, d.user_id, d.name, d.os, d.sign_key, d.kem_key_id, d.agree_key, \
         d.kem_suite, d.kem_cert_sig, d.kem_not_after, d.transport_key, d.direct_candidates_json, \
         d.presence_at, d.last_seen_at, d.created_at, d.revoked_at FROM devices d \
         WHERE d.token_hash = {token_hash} AND d.revoked_at IS NULL"
    )
    .select_one_as()
    .await
}

/// Finds a device (revoked or not) by its public `dv_` identifier.
pub async fn find_by_public_id(public_id: &str) -> laravel::Result<Option<DeviceRow>> {
    db::query!(
        "SELECT d.id, d.public_id, d.user_id, d.name, d.os, d.sign_key, d.kem_key_id, d.agree_key, \
         d.kem_suite, d.kem_cert_sig, d.kem_not_after, d.transport_key, d.direct_candidates_json, \
         d.presence_at, d.last_seen_at, d.created_at, d.revoked_at FROM devices d \
         WHERE d.public_id = {public_id}"
    )
    .select_one_as()
    .await
}

/// Finds a device by primary key.
pub async fn find(id: i64) -> laravel::Result<Option<DeviceRow>> {
    db::query!(
        "SELECT d.id, d.public_id, d.user_id, d.name, d.os, d.sign_key, d.kem_key_id, d.agree_key, \
         d.kem_suite, d.kem_cert_sig, d.kem_not_after, d.transport_key, d.direct_candidates_json, \
         d.presence_at, d.last_seen_at, d.created_at, d.revoked_at FROM devices d WHERE d.id = {id}"
    )
    .select_one_as()
    .await
}

/// Finds a batch of devices by primary key in one query.
pub async fn find_many(ids: &[i64]) -> laravel::Result<HashMap<i64, DeviceRow>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = db::query!(
        "SELECT d.id, d.public_id, d.user_id, d.name, d.os, d.sign_key, d.kem_key_id, d.agree_key, \
         d.kem_suite, d.kem_cert_sig, d.kem_not_after, d.transport_key, d.direct_candidates_json, \
         d.presence_at, d.last_seen_at, d.created_at, d.revoked_at FROM devices d \
         WHERE d.id IN ({...ids})"
    )
    .select_as::<DeviceRow>()
    .await?;
    Ok(rows.into_iter().map(|row| (row.id, row)).collect())
}

/// A participant's devices, optionally including revoked ones.
pub async fn for_user(user_id: i64, include_revoked: bool) -> laravel::Result<Vec<DeviceRow>> {
    db::query!(
        "SELECT d.id, d.public_id, d.user_id, d.name, d.os, d.sign_key, d.kem_key_id, d.agree_key, \
         d.kem_suite, d.kem_cert_sig, d.kem_not_after, d.transport_key, d.direct_candidates_json, \
         d.presence_at, d.last_seen_at, d.created_at, d.revoked_at FROM devices d \
         WHERE d.user_id = {user_id} AND ({include_revoked} OR d.revoked_at IS NULL) \
         ORDER BY d.created_at"
    )
    .select_as()
    .await
}

/// Active (non-revoked) devices for a batch of participants in a single query.
pub async fn for_users_active(user_ids: &[i64]) -> laravel::Result<Vec<DeviceRow>> {
    if user_ids.is_empty() {
        return Ok(Vec::new());
    }
    db::query!(
        "SELECT d.id, d.public_id, d.user_id, d.name, d.os, d.sign_key, d.kem_key_id, d.agree_key, \
         d.kem_suite, d.kem_cert_sig, d.kem_not_after, d.transport_key, d.direct_candidates_json, \
         d.presence_at, d.last_seen_at, d.created_at, d.revoked_at FROM devices d \
         WHERE d.user_id IN ({...user_ids}) AND d.revoked_at IS NULL \
         ORDER BY d.user_id, d.created_at"
    )
    .select_as()
    .await
}

/// Rotates a device's KEM key (the Ed25519 identity key is immutable).
pub async fn update_keys(id: i64, keys: &DevicePublicKeys) -> laravel::Result<()> {
    let kem_key_id = keys.kem_key_id.to_string();
    let agree = keys.agree.encode();
    let suite = suite_str(keys.suite);
    let cert = keys.kem_cert_sig.encode();
    let not_after = crate::domain::from_ts(keys.kem_not_after);
    db::query!(
        "UPDATE devices SET kem_key_id = {kem_key_id}, agree_key = {agree}, kem_suite = {suite}, \
         kem_cert_sig = {cert}, kem_not_after = {not_after} WHERE id = {id}"
    )
    .update()
    .await?;
    Ok(())
}

/// Records LAN presence hints (transport key + direct candidates).
pub async fn update_presence(
    id: i64,
    transport_key: Option<&B64>,
    direct_candidates: &[String],
) -> laravel::Result<()> {
    if direct_candidates.len() > MAX_DIRECT_CANDIDATES
        || direct_candidates
            .iter()
            .any(|c| c.len() > 128 || c.chars().any(char::is_control))
    {
        return Err(laravel::abort_with(
            422,
            "too many or malformed direct candidates",
        ));
    }
    if transport_key.is_some_and(|k| k.as_bytes().len() != 32) {
        return Err(laravel::abort_with(
            422,
            "the transport key must be 32 bytes",
        ));
    }
    let transport_key = transport_key.map(B64::encode);
    let candidates = serde_json::to_string(direct_candidates)?;
    let now = now_ms();
    // Explicit withdrawal (no transport key and no candidates) clears `presence_at` so peers drop
    // stale routes immediately.
    let presence_at = if transport_key.is_none() && direct_candidates.is_empty() {
        None
    } else {
        Some(now)
    };
    db::query!(
        "UPDATE devices SET transport_key = {transport_key}, direct_candidates_json = {candidates}, \
         presence_at = {presence_at}, last_seen_at = {now} WHERE id = {id} AND revoked_at IS NULL"
    )
    .update()
    .await?;
    Ok(())
}

/// Marks a device as seen now (throttled to one write per 30 s per device).
pub async fn touch(id: i64) -> laravel::Result<()> {
    let now = now_ms();
    let stale = now - 30_000;
    db::query!(
        "UPDATE devices SET last_seen_at = {now} WHERE id = {id} AND last_seen_at < {stale}"
    )
    .update()
    .await?;
    Ok(())
}

/// Revokes a device owned by `user_id` and atomically tears down all of its sessions, shares,
/// grants, orphaned grantee pairings, and pending setting requests in one transaction.
///
/// Safe to retry: even if `revoked_at` was already set, cleanup still runs idempotently so a
/// retry after a partial failure can never leave active children behind.
pub async fn revoke_with_cleanup(
    id: i64,
    user_id: i64,
) -> laravel::Result<(bool, super::shares::StopOutcome)> {
    let now = now_ms();
    db::transaction(async |_tx| {
        let changed = db::query!(
            "UPDATE devices SET revoked_at = {now} WHERE id = {id} AND user_id = {user_id} \
             AND revoked_at IS NULL"
        )
        .update()
        .await?;
        let stopped = super::shares::stop_all_for_device_in_tx(id, now).await?;
        super::settings::expire_pending_for_device(id).await?;
        Ok((changed > 0, stopped))
    })
    .await
}

/// Revokes a device owned by `user_id`, killing its bearer token and relay access.
pub async fn revoke(id: i64, user_id: i64) -> laravel::Result<bool> {
    let now = now_ms();
    let changed = db::query!(
        "UPDATE devices SET revoked_at = {now} WHERE id = {id} AND user_id = {user_id} \
         AND revoked_at IS NULL"
    )
    .update()
    .await?;
    Ok(changed > 0)
}
