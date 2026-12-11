//! RFC 8628 device authorization grants (`device_logins`).
//!
//! Only `SHA-256(device_code)` and `SHA-256(user_code)` are stored. The bearer token is minted on the first poll after a
//! human approves the user code in the dashboard, returned exactly once, and stored only as a
//! SHA-256 hash on the new device row.

use agentchat_protocol::DevicePublicKeys;
use laravel::db;

use crate::domain::{now_ms, secrets};

pub const PENDING: &str = "pending";
pub const APPROVED: &str = "approved";
pub const DENIED: &str = "denied";
pub const CONSUMED: &str = "consumed";

#[derive(Clone, Debug, db::FromRow)]
pub struct LoginRow {
    pub id: i64,
    pub bundle_json: String,
    pub device_name: String,
    pub os: String,
    pub user_id: Option<i64>,
    pub status: String,
    pub device_id: Option<i64>,
    pub last_polled_at: Option<i64>,
    pub expires_at: i64,
    pub created_at: i64,
}

impl LoginRow {
    pub fn keys(&self) -> laravel::Result<DevicePublicKeys> {
        serde_json::from_str(&self.bundle_json)
            .map_err(|_| super::corrupt("device login key bundle"))
    }

    pub fn is_expired(&self, now: i64) -> bool {
        now >= self.expires_at
    }
}

/// Starts a device login, returning `(device_code, user_code)`; the device code is returned to
/// the caller only.
pub async fn start(
    device_name: &str,
    os: &str,
    keys: &DevicePublicKeys,
    ttl_ms: i64,
) -> laravel::Result<(String, String)> {
    let bundle = serde_json::to_string(keys)?;
    let now = now_ms();
    let expires_at = now + ttl_ms;
    let status = PENDING;
    for _ in 0..4 {
        let device_code = secrets::new_device_code()?;
        let device_code_hash = secrets::sha256_hex(&device_code);
        let user_code = secrets::new_user_code()?;
        let user_code_hash = secrets::sha256_hex(&user_code);
        let result = db::query!(
            "INSERT INTO device_logins (device_code_hash, user_code_hash, bundle_json, device_name, os, \
             status, expires_at, created_at) VALUES ({device_code_hash}, {user_code_hash}, {bundle}, \
             {device_name}, {os}, {status}, {expires_at}, {now})"
        )
        .insert()
        .await;
        match result {
            Ok(_) => return Ok((device_code, user_code)),
            Err(error) if db::is_unique_violation(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Err(laravel::abort_with(
        503,
        "could not allocate a unique user code",
    ))
}

pub async fn find(id: i64) -> laravel::Result<Option<LoginRow>> {
    db::query!(
        "SELECT id, bundle_json, device_name, os, user_id, status, device_id, last_polled_at, \
         expires_at, created_at FROM device_logins WHERE id = {id}"
    )
    .select_one_as()
    .await
}

pub async fn find_by_device_code(device_code: &str) -> laravel::Result<Option<LoginRow>> {
    let hash = secrets::sha256_hex(device_code);
    db::query!(
        "SELECT id, bundle_json, device_name, os, user_id, status, device_id, last_polled_at, \
         expires_at, created_at FROM device_logins WHERE device_code_hash = {hash}"
    )
    .select_one_as()
    .await
}

/// Finds a login by its normalized `BCDF-GHJK` user code (looked up by SHA-256).
pub async fn find_by_user_code(user_code: &str) -> laravel::Result<Option<LoginRow>> {
    let hash = secrets::sha256_hex(user_code);
    db::query!(
        "SELECT id, bundle_json, device_name, os, user_id, status, device_id, last_polled_at, \
         expires_at, created_at FROM device_logins WHERE user_code_hash = {hash}"
    )
    .select_one_as()
    .await
}

pub async fn record_poll(id: i64) -> laravel::Result<()> {
    let now = now_ms();
    db::query!("UPDATE device_logins SET last_polled_at = {now} WHERE id = {id}")
        .update()
        .await?;
    Ok(())
}

/// Moves a pending, unexpired login to `approved` (for `user_id`) or `denied`.
pub async fn decide(id: i64, user_id: i64, approve: bool) -> laravel::Result<bool> {
    let now = now_ms();
    let status = if approve { APPROVED } else { DENIED };
    let pending = PENDING;
    let changed = db::query!(
        "UPDATE device_logins SET status = {status}, user_id = {user_id} WHERE id = {id} \
         AND status = {pending} AND expires_at > {now}"
    )
    .update()
    .await?;
    Ok(changed == 1)
}

/// Atomically claims an approved, unexpired login for token minting; only one poll can win.
pub async fn claim_approved(id: i64) -> laravel::Result<bool> {
    let approved = APPROVED;
    let consumed = CONSUMED;
    let now = now_ms();
    let changed = db::query!(
        "UPDATE device_logins SET status = {consumed} WHERE id = {id} AND status = {approved} \
         AND expires_at > {now}"
    )
    .update()
    .await?;
    Ok(changed == 1)
}

pub async fn attach_device(id: i64, device_id: i64) -> laravel::Result<()> {
    db::query!("UPDATE device_logins SET device_id = {device_id} WHERE id = {id}")
        .update()
        .await?;
    Ok(())
}

/// Deletes logins that expired more than a day ago (run by the hourly prune).
pub async fn prune(now: i64) -> laravel::Result<u64> {
    let cutoff = now - 86_400_000;
    db::query!("DELETE FROM device_logins WHERE expires_at < {cutoff}")
        .delete()
        .await
}
