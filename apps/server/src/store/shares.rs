//! Shared sessions, share links, and grants.

use std::collections::HashMap;

use agentchat_protocol::{AnsweringMode, B64, GrantId, ShareId, SharedSessionId};
use agentchat_server_contract::ShareRecord;
use laravel::db;

use super::{devices, users};
use crate::domain::relation::GrantFacts;
use crate::domain::settings::{mode_str, parse_mode};
use crate::domain::{now_ms, to_ts};

/// A grant issued by redeeming a share lasts a year unless revoked (the share link itself
/// expires much sooner; revocation is the normal way a grant ends).
pub const GRANT_LIFETIME_MS: i64 = 365 * 86_400_000;

/// Intents recorded on new grants. Purely informational: the recipient's Policy Guard decides.
pub const DEFAULT_GRANT_INTENTS: &str = r#"["ask","inform"]"#;

#[derive(Clone, Debug, db::FromRow)]
pub struct SessionRow {
    pub id: i64,
    pub public_id: String,
    pub device_id: i64,
    pub title: String,
    pub runs_in: String,
    pub answering_mode: String,
    pub wakes_by_itself: bool,
    pub created_at: i64,
    pub stopped_at: Option<i64>,
}

impl SessionRow {
    pub fn session_id(&self) -> laravel::Result<SharedSessionId> {
        SharedSessionId::parse(&self.public_id).map_err(|_| super::corrupt("shared session id"))
    }

    pub fn mode(&self) -> laravel::Result<AnsweringMode> {
        parse_mode(&self.answering_mode).ok_or_else(|| super::corrupt("answering mode"))
    }
}

#[derive(Clone, Debug, db::FromRow)]
pub struct ShareRow {
    pub id: i64,
    pub public_id: String,
    pub shared_session_id: i64,
    pub owner_device_id: i64,
    pub grantee_user_id: Option<i64>,
    pub sealed_descriptor_b64: String,
    pub redeem_verifier_hex: String,
    pub max_redemptions: i64,
    pub redeemed_count: i64,
    pub harness: Option<String>,
    pub wakes_by_itself: bool,
    pub expires_at: i64,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

impl ShareRow {
    pub fn share_id(&self) -> laravel::Result<ShareId> {
        ShareId::parse(&self.public_id).map_err(|_| super::corrupt("share id"))
    }

    pub fn sealed_descriptor(&self) -> laravel::Result<B64> {
        B64::decode(&self.sealed_descriptor_b64).map_err(|_| super::corrupt("sealed descriptor"))
    }

    pub fn is_usable(&self, now: i64) -> bool {
        self.revoked_at.is_none() && now < self.expires_at
    }
}

#[derive(Clone, Debug, db::FromRow)]
pub struct GrantRow {
    pub id: i64,
    pub public_id: String,
    pub shared_session_id: i64,
    pub share_id: Option<i64>,
    pub grantee_user_id: i64,
    pub intents_json: String,
    pub expires_at: i64,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub muted: bool,
    pub owner_device_id: i64,
    pub owner_user_id: i64,
    pub session_stopped_at: Option<i64>,
}

impl GrantRow {
    pub fn grant_id(&self) -> laravel::Result<GrantId> {
        GrantId::parse(&self.public_id).map_err(|_| super::corrupt("grant id"))
    }

    pub fn facts(&self, now: i64) -> GrantFacts {
        GrantFacts {
            owner_device: self.owner_device_id,
            owner_user: self.owner_user_id,
            grantee_user: self.grantee_user_id,
            revoked: self.revoked_at.is_some(),
            expired: now >= self.expires_at,
            muted: self.muted,
            session_stopped: self.session_stopped_at.is_some(),
        }
    }

    pub fn is_active(&self, now: i64) -> bool {
        self.revoked_at.is_none() && now < self.expires_at
    }
}

// ---------------------------------------------------------------------------------------------
// Shared sessions
// ---------------------------------------------------------------------------------------------

pub async fn find_session(id: i64) -> laravel::Result<Option<SessionRow>> {
    db::query!(
        "SELECT id, public_id, device_id, title, runs_in, answering_mode, wakes_by_itself, \
         created_at, stopped_at FROM shared_sessions WHERE id = {id}"
    )
    .select_one_as()
    .await
}

pub async fn find_session_by_public_id(public_id: &str) -> laravel::Result<Option<SessionRow>> {
    db::query!(
        "SELECT id, public_id, device_id, title, runs_in, answering_mode, wakes_by_itself, \
         created_at, stopped_at FROM shared_sessions WHERE public_id = {public_id}"
    )
    .select_one_as()
    .await
}

/// Sessions shared from any of a participant's devices.
pub async fn sessions_for_user(user_id: i64) -> laravel::Result<Vec<SessionRow>> {
    db::query!(
        "SELECT s.id, s.public_id, s.device_id, s.title, s.runs_in, s.answering_mode, \
         s.wakes_by_itself, s.created_at, s.stopped_at FROM shared_sessions s \
         JOIN devices d ON d.id = s.device_id WHERE d.user_id = {user_id} ORDER BY s.created_at"
    )
    .select_as()
    .await
}

/// Sessions shared from one device.
pub async fn sessions_for_device(device_id: i64) -> laravel::Result<Vec<SessionRow>> {
    db::query!(
        "SELECT id, public_id, device_id, title, runs_in, answering_mode, wakes_by_itself, \
         created_at, stopped_at FROM shared_sessions WHERE device_id = {device_id} \
         ORDER BY created_at"
    )
    .select_as()
    .await
}

/// Creates or refreshes the device-owned shared session a share points at. The owning device is
/// the local authority for its own session's answering mode.
///
/// # Errors
///
/// `403` when the session id already belongs to another device.
pub async fn upsert_session(
    device_id: i64,
    public_id: &SharedSessionId,
    title: &str,
    runs_in: &str,
    mode: AnsweringMode,
    wakes_by_itself: bool,
) -> laravel::Result<SessionRow> {
    let public = public_id.to_string();
    let mode = mode_str(mode);
    if let Some(existing) = find_session_by_public_id(&public).await? {
        if existing.device_id != device_id {
            return Err(laravel::abort_with(
                403,
                "that shared session belongs to another device",
            ));
        }
        let id = existing.id;
        db::query!(
            "UPDATE shared_sessions SET title = {title}, runs_in = {runs_in}, \
             answering_mode = {mode}, wakes_by_itself = {wakes_by_itself}, stopped_at = NULL \
             WHERE id = {id}"
        )
        .update()
        .await?;
        return find_session(id)
            .await?
            .ok_or_else(|| laravel::abort_with(500, "shared session vanished"));
    }
    let now = now_ms();
    let id = db::query!(
        "INSERT INTO shared_sessions (public_id, device_id, title, runs_in, answering_mode, \
         wakes_by_itself, created_at) VALUES ({public}, {device_id}, {title}, {runs_in}, {mode}, \
         {wakes_by_itself}, {now}) RETURNING id"
    )
    .insert_returning_id()
    .await?
    .ok_or_else(|| laravel::abort_with(500, "shared session insert returned no id"))?;
    find_session(id)
        .await?
        .ok_or_else(|| laravel::abort_with(500, "shared session vanished"))
}

pub async fn set_session_mode(id: i64, mode: AnsweringMode) -> laravel::Result<()> {
    let mode = mode_str(mode);
    db::query!(
        "UPDATE shared_sessions SET answering_mode = {mode} WHERE id = {id} AND stopped_at IS NULL"
    )
    .update()
    .await?;
    Ok(())
}

pub async fn set_session_wakes(id: i64, wakes: bool) -> laravel::Result<()> {
    db::query!("UPDATE shared_sessions SET wakes_by_itself = {wakes} WHERE id = {id}")
        .update()
        .await?;
    Ok(())
}

/// Stops a shared session, revokes all of its open shares and active grants, and returns the
/// distinct grantee user IDs whose grants were revoked so callers can notify them.
pub async fn stop_session(id: i64) -> laravel::Result<Vec<i64>> {
    let now = now_ms();
    laravel::db::transaction(async |_tx| {
        let grantees = db::query!(
            "SELECT DISTINCT grantee_user_id FROM grants \
             WHERE shared_session_id = {id} AND revoked_at IS NULL"
        )
        .select_as::<i64>()
        .await?;
        db::query!(
            "UPDATE shared_sessions SET stopped_at = {now} WHERE id = {id} AND stopped_at IS NULL"
        )
        .update()
        .await?;
        db::query!(
            "UPDATE shares SET revoked_at = {now} \
             WHERE shared_session_id = {id} AND revoked_at IS NULL"
        )
        .update()
        .await?;
        db::query!(
            "UPDATE grants SET revoked_at = {now} \
             WHERE shared_session_id = {id} AND revoked_at IS NULL"
        )
        .update()
        .await?;
        Ok(grantees)
    })
    .await
}

/// Stops all shared sessions owned by `device_id`, revoking their open shares and active grants,
/// and returns the distinct affected grantee user IDs.
pub async fn stop_all_for_device(device_id: i64) -> laravel::Result<Vec<i64>> {
    let now = now_ms();
    laravel::db::transaction(async |_tx| {
        let grantees = db::query!(
            "SELECT DISTINCT g.grantee_user_id FROM grants g \
             JOIN shared_sessions s ON s.id = g.shared_session_id \
             WHERE s.device_id = {device_id} AND g.revoked_at IS NULL"
        )
        .select_as::<i64>()
        .await?;
        db::query!(
            "UPDATE shared_sessions SET stopped_at = {now} \
             WHERE device_id = {device_id} AND stopped_at IS NULL"
        )
        .update()
        .await?;
        db::query!(
            "UPDATE shares SET revoked_at = {now} \
             WHERE owner_device_id = {device_id} AND revoked_at IS NULL"
        )
        .update()
        .await?;
        db::query!(
            "UPDATE grants SET revoked_at = {now} \
             WHERE shared_session_id IN (SELECT id FROM shared_sessions WHERE device_id = {device_id}) \
               AND revoked_at IS NULL"
        )
        .update()
        .await?;
        Ok(grantees)
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// Shares
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
pub struct NewShare<'a> {
    pub public_id: &'a ShareId,
    pub session_id: i64,
    pub owner_device_id: i64,
    pub grantee_user_id: Option<i64>,
    pub sealed_descriptor: &'a B64,
    pub redeem_verifier_hex: &'a str,
    pub max_redemptions: i64,
    pub harness: Option<&'a str>,
    pub wakes_by_itself: bool,
    pub expires_at: i64,
}

pub async fn insert_share(share: NewShare<'_>) -> laravel::Result<ShareRow> {
    let public_id = share.public_id.to_string();
    let session_id = share.session_id;
    let owner = share.owner_device_id;
    let grantee = share.grantee_user_id;
    let sealed = share.sealed_descriptor.encode();
    let verifier = share.redeem_verifier_hex;
    let max = share.max_redemptions;
    let harness = share.harness;
    let wakes = share.wakes_by_itself;
    let expires_at = share.expires_at;
    let now = now_ms();
    db::query!(
        "INSERT INTO shares (public_id, shared_session_id, owner_device_id, grantee_user_id, \
         sealed_descriptor_b64, redeem_verifier_hex, max_redemptions, redeemed_count, harness, \
         wakes_by_itself, expires_at, created_at) VALUES ({public_id}, {session_id}, {owner}, \
         {grantee}, {sealed}, {verifier}, {max}, 0, {harness}, {wakes}, {expires_at}, {now})"
    )
    .insert()
    .await?;
    find_share_by_public_id(&public_id)
        .await?
        .ok_or_else(|| laravel::abort_with(500, "inserted share vanished"))
}

pub async fn find_share_by_public_id(public_id: &str) -> laravel::Result<Option<ShareRow>> {
    db::query!(
        "SELECT id, public_id, shared_session_id, owner_device_id, grantee_user_id, \
         sealed_descriptor_b64, redeem_verifier_hex, max_redemptions, redeemed_count, harness, \
         wakes_by_itself, expires_at, created_at, revoked_at FROM shares WHERE public_id = {public_id}"
    )
    .select_one_as()
    .await
}

/// Atomically consumes one redemption; `false` when the share is exhausted, revoked, or expired.
pub async fn consume_redemption(id: i64) -> laravel::Result<bool> {
    let now = now_ms();
    let changed = db::query!(
        "UPDATE shares SET redeemed_count = redeemed_count + 1 WHERE id = {id} \
         AND redeemed_count < max_redemptions AND revoked_at IS NULL AND expires_at > {now}"
    )
    .update()
    .await?;
    Ok(changed == 1)
}

/// Revokes a share and every grant redeemed through it. Returns the affected grantee user ids.
pub async fn revoke_share(id: i64) -> laravel::Result<Vec<i64>> {
    let now = now_ms();
    db::query!("UPDATE shares SET revoked_at = {now} WHERE id = {id} AND revoked_at IS NULL")
        .update()
        .await?;
    let grantees = db::query!(
        "SELECT DISTINCT grantee_user_id FROM grants WHERE share_id = {id} AND revoked_at IS NULL"
    )
    .select_as::<i64>()
    .await?;
    db::query!("UPDATE grants SET revoked_at = {now} WHERE share_id = {id} AND revoked_at IS NULL")
        .update()
        .await?;
    Ok(grantees)
}

/// Builds the wire [`ShareRecord`] (zero `#fragment` material: the descriptor is sealed).
pub async fn share_record(share: &ShareRow) -> laravel::Result<ShareRecord> {
    let session = find_session(share.shared_session_id)
        .await?
        .ok_or_else(|| super::corrupt("share session"))?;
    let device = devices::find(share.owner_device_id)
        .await?
        .ok_or_else(|| super::corrupt("share owner device"))?;
    let owner = users::find(device.user_id)
        .await?
        .ok_or_else(|| super::corrupt("share owner"))?;
    Ok(ShareRecord {
        id: share.share_id()?,
        shared_session: session.session_id()?,
        owner: owner.participant()?,
        owner_device: device.device_id()?,
        owner_display: owner.name.clone(),
        owner_keys: device.keys()?,
        sealed_descriptor: share.sealed_descriptor()?,
        answering_mode: session.mode()?,
        expires_at: to_ts(share.expires_at),
        revoked: share.revoked_at.is_some(),
    })
}

// ---------------------------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------------------------

pub async fn insert_grant(
    public_id: &GrantId,
    session_id: i64,
    share_id: Option<i64>,
    grantee_user_id: i64,
) -> laravel::Result<GrantRow> {
    let public = public_id.to_string();
    let now = now_ms();
    let expires_at = now + GRANT_LIFETIME_MS;
    let intents = DEFAULT_GRANT_INTENTS;
    db::query!(
        "INSERT INTO grants (public_id, shared_session_id, share_id, grantee_user_id, intents_json, \
         expires_at, created_at, muted) VALUES ({public}, {session_id}, {share_id}, \
         {grantee_user_id}, {intents}, {expires_at}, {now}, false)"
    )
    .insert()
    .await?;
    find_grant_by_public_id(&public)
        .await?
        .ok_or_else(|| laravel::abort_with(500, "inserted grant vanished"))
}

pub async fn find_grant_by_public_id(public_id: &str) -> laravel::Result<Option<GrantRow>> {
    db::query!(
        "SELECT g.id, g.public_id, g.shared_session_id, g.share_id, g.grantee_user_id, \
         g.intents_json, g.expires_at, g.created_at, g.revoked_at, g.muted, \
         s.device_id AS owner_device_id, d.user_id AS owner_user_id, \
         s.stopped_at AS session_stopped_at FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id WHERE g.public_id = {public_id}"
    )
    .select_one_as()
    .await
}

pub async fn find_grant(id: i64) -> laravel::Result<Option<GrantRow>> {
    db::query!(
        "SELECT g.id, g.public_id, g.shared_session_id, g.share_id, g.grantee_user_id, \
         g.intents_json, g.expires_at, g.created_at, g.revoked_at, g.muted, \
         s.device_id AS owner_device_id, d.user_id AS owner_user_id, \
         s.stopped_at AS session_stopped_at FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id WHERE g.id = {id}"
    )
    .select_one_as()
    .await
}

/// The active grant a participant already holds through a share (idempotent redemption).
pub async fn active_grant_for_share(
    share_id: i64,
    user_id: i64,
) -> laravel::Result<Option<GrantRow>> {
    let now = now_ms();
    db::query!(
        "SELECT g.id, g.public_id, g.shared_session_id, g.share_id, g.grantee_user_id, \
         g.intents_json, g.expires_at, g.created_at, g.revoked_at, g.muted, \
         s.device_id AS owner_device_id, d.user_id AS owner_user_id, \
         s.stopped_at AS session_stopped_at FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id WHERE g.share_id = {share_id} \
         AND g.grantee_user_id = {user_id} AND g.revoked_at IS NULL AND g.expires_at > {now}"
    )
    .select_one_as()
    .await
}

#[derive(Debug, db::FromRow)]
struct SessionGrantCount {
    shared_session_id: i64,
    grant_count: i64,
}

pub async fn active_grant_count(session_id: i64) -> laravel::Result<i64> {
    let now = now_ms();
    Ok(db::query!(
        "SELECT COUNT(*) FROM grants WHERE shared_session_id = {session_id} \
         AND revoked_at IS NULL AND expires_at > {now}"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0))
}

/// Active grant counts per session for a batch of session primary keys in one query.
pub async fn active_grant_counts(session_ids: &[i64]) -> laravel::Result<HashMap<i64, i64>> {
    if session_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let now = now_ms();
    let rows = db::query!(
        "SELECT shared_session_id, COUNT(*) AS grant_count FROM grants \
         WHERE shared_session_id IN ({...session_ids}) AND revoked_at IS NULL AND expires_at > {now} \
         GROUP BY shared_session_id"
    )
    .select_as::<SessionGrantCount>()
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.shared_session_id, row.grant_count))
        .collect())
}

#[derive(Clone, Debug, db::FromRow)]
pub struct SessionGranteeRow {
    pub shared_session_id: i64,
    pub user_public_id: String,
    pub handle: String,
    pub display_name: String,
    pub online: bool,
}

/// Active grantees for a batch of sessions in one query (zero N+1).
pub async fn active_grantees_for_sessions(
    session_ids: &[i64],
) -> laravel::Result<HashMap<i64, Vec<SessionGranteeRow>>> {
    if session_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let now = now_ms();
    let cutoff = now - devices::ONLINE_WINDOW_MS;
    let rows = db::query!(
        "SELECT DISTINCT g.shared_session_id, u.public_id AS user_public_id, u.handle, \
         u.name AS display_name, \
         EXISTS(SELECT 1 FROM devices d WHERE d.user_id = u.id AND d.revoked_at IS NULL \
                AND d.last_seen_at >= {cutoff}) AS online \
         FROM grants g JOIN users u ON u.id = g.grantee_user_id \
         WHERE g.shared_session_id IN ({...session_ids}) AND g.revoked_at IS NULL \
           AND g.expires_at > {now} \
         ORDER BY u.name, u.handle"
    )
    .select_as::<SessionGranteeRow>()
    .await?;
    let mut out: HashMap<i64, Vec<SessionGranteeRow>> = HashMap::new();
    for row in rows {
        out.entry(row.shared_session_id).or_default().push(row);
    }
    Ok(out)
}

/// Whether `user_id` holds (or held) a grant for `session_id`.
pub async fn user_has_grant_for_session(session_id: i64, user_id: i64) -> laravel::Result<bool> {
    let count = db::query!(
        "SELECT COUNT(*) FROM grants WHERE shared_session_id = {session_id} \
         AND grantee_user_id = {user_id}"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    Ok(count > 0)
}

/// Participants related to `user_id` through any active grant on an active (non-stopped) session
/// hosted by an active (non-revoked) device, in either direction.
pub async fn related_user_ids(user_id: i64) -> laravel::Result<Vec<i64>> {
    let now = now_ms();
    db::query!(
        "SELECT DISTINCT d.user_id FROM grants g JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id WHERE g.grantee_user_id = {user_id} \
         AND g.revoked_at IS NULL AND g.expires_at > {now} \
         AND s.stopped_at IS NULL AND d.revoked_at IS NULL \
         UNION SELECT DISTINCT g.grantee_user_id FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id JOIN devices d ON d.id = s.device_id \
         WHERE d.user_id = {user_id} AND g.revoked_at IS NULL AND g.expires_at > {now} \
         AND s.stopped_at IS NULL AND d.revoked_at IS NULL"
    )
    .select_as::<i64>()
    .await
}
