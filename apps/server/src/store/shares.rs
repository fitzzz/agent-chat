//! Shared sessions, share links, and grants.

use std::collections::HashMap;

use agentchat_protocol::{ActionPolicy, AnsweringMode, B64, GrantId, ShareId, SharedSessionId};
use agentchat_server_contract::{ActiveDeviceGrantDto, ShareRecord};
use laravel::db;

use super::{devices, users};
use crate::domain::relation::GrantFacts;
use crate::domain::settings::{
    ROLE_GRANTEE, ROLE_OWNER, mode_str, parse_mode, parse_policy, policy_str,
};
use crate::domain::{now_ms, to_ts};

/// A non-group grant issued by redeeming a share lasts a year unless revoked (the share link
/// itself expires much sooner; revocation is the normal way a grant ends).
pub const GRANT_LIFETIME_MS: i64 = 365 * 86_400_000;

/// Far-future sentinel (`2100-01-01T00:00:00Z` in Unix ms) for joined group-chat room grants:
/// active room memberships stay valid until explicitly revoked, left, or closed, while keeping
/// `grants.expires_at` non-null and safely below `Number.MAX_SAFE_INTEGER`.
pub const ROOM_GRANT_NON_EXPIRING_AT: i64 = 4_102_444_800_000;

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
    /// Optional per-session action-policy override (`NULL` inherits the account default).
    pub action_policy: Option<String>,
    /// `owner` (shared through a link) or `grantee` (paired through a grant).
    pub role: String,
    /// `true` when multiple guests joining this session share one group chat (ICR GROUP-CHAT-001).
    pub group_chat: bool,
}

impl SessionRow {
    pub fn session_id(&self) -> laravel::Result<SharedSessionId> {
        SharedSessionId::parse(&self.public_id).map_err(|_| super::corrupt("shared session id"))
    }

    pub fn mode(&self) -> laravel::Result<AnsweringMode> {
        parse_mode(&self.answering_mode).ok_or_else(|| super::corrupt("answering mode"))
    }

    pub fn action_policy(&self) -> laravel::Result<Option<ActionPolicy>> {
        self.action_policy
            .as_deref()
            .map(|raw| parse_policy(raw).ok_or_else(|| super::corrupt("action policy")))
            .transpose()
    }

    /// The stored role, normalized to `owner` or `grantee`.
    #[must_use]
    pub fn role(&self) -> &'static str {
        if self.role == ROLE_GRANTEE {
            ROLE_GRANTEE
        } else {
            ROLE_OWNER
        }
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
    pub group_chat: bool,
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
    /// Public `ss_` id of the grantee's paired session (bidirectional tunnel), once connected.
    pub grantee_shared_session_id: Option<String>,
    /// Public `dv_` id of the grantee device that connected the paired session.
    pub grantee_device_id: Option<String>,
    pub owner_device_id: i64,
    pub owner_user_id: i64,
    pub owner_device_revoked_at: Option<i64>,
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
         created_at, stopped_at, action_policy, role, group_chat FROM shared_sessions WHERE id = {id}"
    )
    .select_one_as()
    .await
}

pub async fn find_session_by_public_id(public_id: &str) -> laravel::Result<Option<SessionRow>> {
    db::query!(
        "SELECT id, public_id, device_id, title, runs_in, answering_mode, wakes_by_itself, \
         created_at, stopped_at, action_policy, role, group_chat FROM shared_sessions \
         WHERE public_id = {public_id}"
    )
    .select_one_as()
    .await
}

/// Sessions shared from any of a participant's devices.
pub async fn sessions_for_user(user_id: i64) -> laravel::Result<Vec<SessionRow>> {
    db::query!(
        "SELECT s.id, s.public_id, s.device_id, s.title, s.runs_in, s.answering_mode, \
         s.wakes_by_itself, s.created_at, s.stopped_at, s.action_policy, s.role, s.group_chat \
         FROM shared_sessions s \
         JOIN devices d ON d.id = s.device_id WHERE d.user_id = {user_id} ORDER BY s.created_at"
    )
    .select_as()
    .await
}

/// Sessions shared from one device.
pub async fn sessions_for_device(device_id: i64) -> laravel::Result<Vec<SessionRow>> {
    db::query!(
        "SELECT id, public_id, device_id, title, runs_in, answering_mode, wakes_by_itself, \
         created_at, stopped_at, action_policy, role, group_chat FROM shared_sessions \
         WHERE device_id = {device_id} ORDER BY created_at"
    )
    .select_as()
    .await
}

/// Creates or refreshes the device-owned shared session a share points at. The owning device is
/// the local authority for its own session's answering mode; any pending `widen_answering_mode`
/// setting requests already satisfied by `mode` are resolved atomically.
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
    group_chat: bool,
) -> laravel::Result<SessionRow> {
    let (session, _) = upsert_session_outcome(
        device_id,
        public_id,
        title,
        runs_in,
        mode,
        wakes_by_itself,
        group_chat,
    )
    .await?;
    Ok(session)
}

/// Like [`upsert_session`], also returning the number of satisfied pending `widen_answering_mode`
/// setting requests that were auto-resolved so callers can push `Changed { what: "setting_requests" }`
/// after committing the transaction.
pub(crate) async fn upsert_session_outcome(
    device_id: i64,
    public_id: &SharedSessionId,
    title: &str,
    runs_in: &str,
    mode: AnsweringMode,
    wakes_by_itself: bool,
    group_chat: bool,
) -> laravel::Result<(SessionRow, u64)> {
    let public = public_id.to_string();
    let mode_s = mode_str(mode);
    let owner = ROLE_OWNER;
    if let Some(existing) = find_session_by_public_id(&public).await? {
        if existing.device_id != device_id {
            return Err(laravel::abort_with(
                403,
                "that shared session belongs to another device",
            ));
        }
        let id = existing.id;
        super::settings::lock_session(id).await?;
        let existing = find_session(id)
            .await?
            .ok_or_else(|| laravel::abort_with(500, "shared session vanished"))?;
        let effective_group = if existing.stopped_at.is_none() {
            existing.group_chat || group_chat
        } else {
            group_chat
        };
        db::query!(
            "UPDATE shared_sessions SET title = {title}, runs_in = {runs_in}, \
             answering_mode = {mode_s}, wakes_by_itself = {wakes_by_itself}, stopped_at = NULL, \
             role = {owner}, group_chat = {effective_group} WHERE id = {id}"
        )
        .update()
        .await?;
        let resolved = super::settings::resolve_satisfied_mode_requests(id, mode).await?;
        let updated = find_session(id)
            .await?
            .ok_or_else(|| laravel::abort_with(500, "shared session vanished"))?;
        return Ok((updated, resolved));
    }
    let now = now_ms();
    let id = db::query!(
        "INSERT INTO shared_sessions (public_id, device_id, title, runs_in, answering_mode, \
         wakes_by_itself, created_at, role, group_chat) VALUES ({public}, {device_id}, {title}, \
         {runs_in}, {mode_s}, {wakes_by_itself}, {now}, {owner}, {group_chat}) RETURNING id"
    )
    .insert_returning_id()
    .await?
    .ok_or_else(|| laravel::abort_with(500, "shared session insert returned no id"))?;
    let created = find_session(id)
        .await?
        .ok_or_else(|| laravel::abort_with(500, "shared session vanished"))?;
    Ok((created, 0))
}

pub async fn set_session_mode(id: i64, mode: AnsweringMode) -> laravel::Result<bool> {
    let mode = mode_str(mode);
    let changed = db::query!(
        "UPDATE shared_sessions SET answering_mode = {mode} WHERE id = {id} AND stopped_at IS NULL"
    )
    .update()
    .await?;
    Ok(changed == 1)
}

pub async fn set_session_wakes(id: i64, wakes: bool) -> laravel::Result<()> {
    db::query!("UPDATE shared_sessions SET wakes_by_itself = {wakes} WHERE id = {id}")
        .update()
        .await?;
    Ok(())
}

/// Sets (or, with `None`, clears) a session's action-policy override.
pub async fn set_session_action_policy(
    id: i64,
    policy: Option<ActionPolicy>,
) -> laravel::Result<bool> {
    let policy = policy.map(policy_str);
    let changed = db::query!(
        "UPDATE shared_sessions SET action_policy = {policy} WHERE id = {id} \
         AND stopped_at IS NULL"
    )
    .update()
    .await?;
    Ok(changed == 1)
}

/// Who has to hear about a stopped session (or a disconnected tunnel).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StopOutcome {
    /// Grantee participants whose grants on the stopped session(s) were revoked.
    pub grantees: Vec<i64>,
    /// Owner devices whose grants were revoked because the grantee side disconnected its paired
    /// session (symmetric disconnect of a bidirectional tunnel).
    pub paired_owner_devices: Vec<i64>,
    /// Grantee devices whose orphaned grantee-only sessions were retired.
    pub retired_grantee_devices: Vec<i64>,
    /// Other active co-member users on `group_chat = TRUE` sessions affected by this stop/leave.
    pub group_co_members: Vec<i64>,
}

#[derive(Clone, Debug, db::FromRow)]
struct RetiredSessionRow {
    id: i64,
    device_id: i64,
}

/// Retires grantee-only sessions in `candidate_public_ids` that have no remaining active
/// (non-revoked, unexpired) paired or owner grants, expiring their pending setting requests in the
/// same transaction. Returns the affected device primary keys.
async fn retire_orphaned_grantee_sessions(
    candidate_public_ids: &[String],
    now: i64,
) -> laravel::Result<Vec<i64>> {
    if candidate_public_ids.is_empty() {
        return Ok(Vec::new());
    }
    let role = ROLE_GRANTEE;
    let orphaned = db::query!(
        "SELECT id, device_id FROM shared_sessions \
         WHERE public_id IN ({...candidate_public_ids}) \
           AND role = {role} AND stopped_at IS NULL \
           AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.revoked_at IS NULL \
             AND g.expires_at > {now} AND g.grantee_shared_session_id = shared_sessions.public_id) \
           AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.revoked_at IS NULL \
             AND g.expires_at > {now} AND g.shared_session_id = shared_sessions.id) \
           AND NOT EXISTS (SELECT 1 FROM shares sh WHERE sh.revoked_at IS NULL \
             AND sh.expires_at > {now} AND sh.shared_session_id = shared_sessions.id)"
    )
    .select_as::<RetiredSessionRow>()
    .await?;
    if orphaned.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<i64> = orphaned.iter().map(|r| r.id).collect();
    db::query!(
        "UPDATE shared_sessions SET stopped_at = {now} WHERE id IN ({...ids}) AND stopped_at IS NULL"
    )
    .update()
    .await?;
    super::settings::expire_pending_for_sessions(&ids).await?;
    let mut devices: Vec<i64> = orphaned.into_iter().map(|r| r.device_id).collect();
    devices.sort_unstable();
    devices.dedup();
    Ok(devices)
}

/// Retires any grantee-only sessions whose paired grants have all expired or been revoked
/// (called from `mailbox:prune`).
pub async fn prune_orphaned_grantee_sessions(now: i64) -> laravel::Result<u64> {
    let role = ROLE_GRANTEE;
    db::transaction(async |_tx| {
        let orphaned = db::query!(
            "SELECT id, device_id FROM shared_sessions \
             WHERE role = {role} AND stopped_at IS NULL \
               AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.revoked_at IS NULL \
                 AND g.expires_at > {now} AND g.grantee_shared_session_id = shared_sessions.public_id) \
               AND NOT EXISTS (SELECT 1 FROM grants g WHERE g.revoked_at IS NULL \
                 AND g.expires_at > {now} AND g.shared_session_id = shared_sessions.id) \
               AND NOT EXISTS (SELECT 1 FROM shares sh WHERE sh.revoked_at IS NULL \
                 AND sh.expires_at > {now} AND sh.shared_session_id = shared_sessions.id)"
        )
        .select_as::<RetiredSessionRow>()
        .await?;
        if orphaned.is_empty() {
            return Ok(0);
        }
        let ids: Vec<i64> = orphaned.iter().map(|r| r.id).collect();
        let changed = db::query!(
            "UPDATE shared_sessions SET stopped_at = {now} WHERE id IN ({...ids}) AND stopped_at IS NULL"
        )
        .update()
        .await?;
        super::settings::expire_pending_for_sessions(&ids).await?;
        Ok(changed)
    })
    .await
}

/// Stops a shared session, revokes all of its open shares and active grants, expires its pending
/// setting requests, revokes every active grant whose grantee side is paired to this session
/// (symmetric disconnect), retires any orphaned grantee-only sessions on the far end, and cleans
/// up orphaned encrypted attachment blobs.
pub async fn stop_session(id: i64) -> laravel::Result<StopOutcome> {
    let now = now_ms();
    let (outcome, deleted_blobs) = laravel::db::transaction(async |_tx| {
        super::settings::lock_session(id).await?;
        let grantees = db::query!(
            "SELECT DISTINCT grantee_user_id FROM grants \
             WHERE shared_session_id = {id} AND revoked_at IS NULL"
        )
        .select_as::<i64>()
        .await?;
        let paired_grantee_sessions = db::query!(
            "SELECT DISTINCT grantee_shared_session_id FROM grants \
             WHERE shared_session_id = {id} AND revoked_at IS NULL \
               AND grantee_shared_session_id IS NOT NULL"
        )
        .select_as::<String>()
        .await?;
        let paired_owner_devices = db::query!(
            "SELECT DISTINCT s.device_id FROM grants g \
             JOIN shared_sessions s ON s.id = g.shared_session_id \
             JOIN shared_sessions gs ON gs.public_id = g.grantee_shared_session_id \
             WHERE gs.id = {id} AND g.revoked_at IS NULL"
        )
        .select_as::<i64>()
        .await?;
        let revoked_grant_ids = db::query!(
            "SELECT id FROM grants WHERE revoked_at IS NULL \
             AND (shared_session_id = {id} \
                  OR grantee_shared_session_id IN \
                    (SELECT public_id FROM shared_sessions WHERE id = {id}))"
        )
        .select_as::<i64>()
        .await?;
        let group_co_members = db::query!(
            "SELECT DISTINCT d.user_id FROM grants g_self \
             JOIN shares sh_self ON sh_self.id = g_self.share_id AND sh_self.group_chat = TRUE \
             JOIN shared_sessions gs ON gs.public_id = g_self.grantee_shared_session_id \
             JOIN shared_sessions s ON s.id = g_self.shared_session_id \
             JOIN devices d ON d.id = s.device_id \
             WHERE gs.id = {id} AND g_self.revoked_at IS NULL AND s.group_chat = TRUE \
             UNION SELECT DISTINCT g_peer.grantee_user_id FROM grants g_self \
             JOIN shares sh_self ON sh_self.id = g_self.share_id AND sh_self.group_chat = TRUE \
             JOIN shared_sessions gs ON gs.public_id = g_self.grantee_shared_session_id \
             JOIN shared_sessions s ON s.id = g_self.shared_session_id \
             JOIN grants g_peer ON g_peer.shared_session_id = s.id \
             JOIN shares sh_peer ON sh_peer.id = g_peer.share_id AND sh_peer.group_chat = TRUE \
             LEFT JOIN devices pd ON pd.public_id = g_peer.grantee_device_id \
             WHERE gs.id = {id} AND g_self.revoked_at IS NULL AND s.group_chat = TRUE \
               AND g_peer.id <> g_self.id AND g_peer.revoked_at IS NULL AND g_peer.expires_at > {now} \
               AND (g_peer.grantee_device_id IS NULL OR (pd.id IS NOT NULL AND pd.revoked_at IS NULL))"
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
        db::query!(
            "UPDATE grants SET revoked_at = {now} WHERE revoked_at IS NULL \
             AND grantee_shared_session_id IN \
               (SELECT public_id FROM shared_sessions WHERE id = {id})"
        )
        .update()
        .await?;
        let mut deleted_blobs = super::blobs::cleanup_for_sessions_in_tx(&[id]).await?;
        deleted_blobs
            .extend(super::blobs::cleanup_after_grants_revoked_in_tx(&revoked_grant_ids, now).await?);
        deleted_blobs.sort();
        deleted_blobs.dedup();
        super::settings::expire_pending_for_session(id).await?;
        let retired_grantee_devices =
            retire_orphaned_grantee_sessions(&paired_grantee_sessions, now).await?;
        Ok((
            StopOutcome {
                grantees,
                paired_owner_devices,
                retired_grantee_devices,
                group_co_members,
            },
            deleted_blobs,
        ))
    })
    .await?;
    super::blobs::delete_storage_for_public_ids(&deleted_blobs).await;
    Ok(outcome)
}

/// Runs the per-device session/share/grant/blob teardown inside an existing database transaction.
/// Returns the stop outcome plus deleted blob `public_id`s whose storage objects must be purged
/// after commit.
pub(crate) async fn stop_all_for_device_in_tx(
    device_id: i64,
    now: i64,
) -> laravel::Result<(StopOutcome, Vec<String>)> {
    let device_public: String = db::query!("SELECT public_id FROM devices WHERE id = {device_id}")
        .scalar::<String>()
        .await?
        .unwrap_or_default();
    let has_device_public = !device_public.is_empty();
    let owned_session_ids =
        db::query!("SELECT id FROM shared_sessions WHERE device_id = {device_id}")
            .select_as::<i64>()
            .await?;
    let revoked_grant_ids = db::query!(
        "SELECT id FROM grants WHERE revoked_at IS NULL \
         AND (grantee_shared_session_id IN \
                (SELECT public_id FROM shared_sessions WHERE device_id = {device_id}) \
              OR ({has_device_public} AND grantee_device_id = {device_public}) \
              OR shared_session_id IN \
                (SELECT id FROM shared_sessions WHERE device_id = {device_id}))"
    )
    .select_as::<i64>()
    .await?;
    let grantees = db::query!(
        "SELECT DISTINCT g.grantee_user_id FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         WHERE s.device_id = {device_id} AND g.revoked_at IS NULL"
    )
    .select_as::<i64>()
    .await?;
    let paired_grantee_sessions = db::query!(
        "SELECT DISTINCT g.grantee_shared_session_id FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         WHERE s.device_id = {device_id} AND g.revoked_at IS NULL \
           AND g.grantee_shared_session_id IS NOT NULL"
    )
    .select_as::<String>()
    .await?;
    let paired_owner_devices = db::query!(
        "SELECT DISTINCT s.device_id FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         LEFT JOIN shared_sessions gs ON gs.public_id = g.grantee_shared_session_id \
         WHERE g.revoked_at IS NULL \
           AND (gs.device_id = {device_id} \
                OR ({has_device_public} AND g.grantee_device_id = {device_public}))"
    )
    .select_as::<i64>()
    .await?;
    let group_co_members = db::query!(
        "SELECT DISTINCT d.user_id FROM grants g_self \
         JOIN shares sh_self ON sh_self.id = g_self.share_id AND sh_self.group_chat = TRUE \
         LEFT JOIN shared_sessions gs ON gs.public_id = g_self.grantee_shared_session_id \
         JOIN shared_sessions s ON s.id = g_self.shared_session_id \
         JOIN devices d ON d.id = s.device_id \
         WHERE (gs.device_id = {device_id} \
                OR ({has_device_public} AND g_self.grantee_device_id = {device_public})) \
           AND g_self.revoked_at IS NULL AND s.group_chat = TRUE \
         UNION SELECT DISTINCT g_peer.grantee_user_id FROM grants g_self \
         JOIN shares sh_self ON sh_self.id = g_self.share_id AND sh_self.group_chat = TRUE \
         LEFT JOIN shared_sessions gs ON gs.public_id = g_self.grantee_shared_session_id \
         JOIN shared_sessions s ON s.id = g_self.shared_session_id \
         JOIN grants g_peer ON g_peer.shared_session_id = s.id \
         JOIN shares sh_peer ON sh_peer.id = g_peer.share_id AND sh_peer.group_chat = TRUE \
         LEFT JOIN devices pd ON pd.public_id = g_peer.grantee_device_id \
         WHERE (gs.device_id = {device_id} \
                OR ({has_device_public} AND g_self.grantee_device_id = {device_public})) \
           AND g_self.revoked_at IS NULL AND s.group_chat = TRUE \
           AND g_peer.id <> g_self.id AND g_peer.revoked_at IS NULL AND g_peer.expires_at > {now} \
           AND (g_peer.grantee_device_id IS NULL OR (pd.id IS NOT NULL AND pd.revoked_at IS NULL))"
    )
    .select_as::<i64>()
    .await?;
    db::query!(
        "UPDATE grants SET revoked_at = {now} WHERE revoked_at IS NULL \
         AND (grantee_shared_session_id IN \
                (SELECT public_id FROM shared_sessions WHERE device_id = {device_id}) \
              OR ({has_device_public} AND grantee_device_id = {device_public}))"
    )
    .update()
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
    let mut deleted_blobs = super::blobs::cleanup_for_sessions_in_tx(&owned_session_ids).await?;
    deleted_blobs
        .extend(super::blobs::cleanup_after_grants_revoked_in_tx(&revoked_grant_ids, now).await?);
    deleted_blobs.sort();
    deleted_blobs.dedup();
    let retired_grantee_devices =
        retire_orphaned_grantee_sessions(&paired_grantee_sessions, now).await?;
    Ok((
        StopOutcome {
            grantees,
            paired_owner_devices,
            retired_grantee_devices,
            group_co_members,
        },
        deleted_blobs,
    ))
}

/// Stops all shared sessions owned by `device_id`, revoking their open shares, their active
/// grants, and the grants paired to them from the grantee side.
pub async fn stop_all_for_device(device_id: i64) -> laravel::Result<StopOutcome> {
    let now = now_ms();
    let (outcome, deleted_blobs) =
        laravel::db::transaction(async |_tx| stop_all_for_device_in_tx(device_id, now).await)
            .await?;
    super::blobs::delete_storage_for_public_ids(&deleted_blobs).await;
    Ok(outcome)
}

/// The grantee half of `POST /api/v1/grants/{grant}/connect`.
#[derive(Debug)]
pub struct GranteeSession<'a> {
    pub device_id: i64,
    pub device_public_id: &'a str,
    pub session: &'a SharedSessionId,
    pub title: &'a str,
    pub runs_in: &'a str,
    pub mode: AnsweringMode,
    pub wakes_by_itself: bool,
}

/// Outcome of pairing a grant with the grantee device's local session.
#[derive(Clone, Debug)]
pub struct ConnectOutcome {
    pub session: SessionRow,
    /// Device primary keys whose previously paired grantee-only session was retired.
    pub retired_devices: Vec<i64>,
    /// Number of pending `widen_answering_mode` requests auto-resolved on the paired session.
    pub resolved_setting_requests: u64,
}

/// Pairs a grant with the grantee device's own session `S_B` atomically inside one transaction:
/// locks and re-validates the grant, owner session, and owner device; verifies session ownership
/// under the lock; upserts `S_B` (`role = 'grantee'` when new; an existing session keeps its
/// role); conditionally updates `grants`; and retires any orphaned previously paired grantee-only
/// session along with its pending setting requests.
///
/// # Errors
///
/// `404` when the grant does not belong to `grantee_user_id`, `422` for the owner's sharing
/// device, `410` when the grant/session/owner device is no longer active, `403` when `S_B`
/// belongs to another device.
pub async fn connect_grant(
    grant_pk: i64,
    grantee_user_id: i64,
    grantee: GranteeSession<'_>,
) -> laravel::Result<ConnectOutcome> {
    let public = grantee.session.to_string();
    let device_id = grantee.device_id;
    let device_public = grantee.device_public_id.to_owned();
    let title = grantee.title.to_owned();
    let runs_in = grantee.runs_in.to_owned();
    let mode_val = grantee.mode;
    let mode = mode_str(mode_val);
    let wakes = grantee.wakes_by_itself;
    let role = ROLE_GRANTEE;
    let (session_pk, retired_devices, resolved_setting_requests) =
        laravel::db::transaction(async |_tx| {
            let now = now_ms();
            // Lock the grant row first so concurrent connects, stops, or revocations serialize.
            db::query!("UPDATE grants SET muted = muted WHERE id = {grant_pk}")
                .update()
                .await?;
            let grant = find_grant(grant_pk)
                .await?
                .filter(|g| g.grantee_user_id == grantee_user_id)
                .ok_or_else(|| laravel::abort(404))?;
            if grant.owner_device_id == device_id {
                return Err(laravel::abort_with(
                    422,
                    "the sharing device cannot connect to its own session",
                ));
            }
            if !grant.is_active(now)
                || grant.session_stopped_at.is_some()
                || grant.owner_device_revoked_at.is_some()
            {
                return Err(laravel::abort_with(
                    410,
                    "this connection was revoked or has expired",
                ));
            }
            if let Some(bound_device) = grant.grantee_device_id.as_deref()
                && bound_device != device_public
            {
                return Err(laravel::abort_with(
                    403,
                    "this grant is bound to another device",
                ));
            }
            if session_bound_to_other_device_grant(&public, grantee_user_id, &device_public).await?
            {
                return Err(laravel::abort_with(
                    403,
                    "that shared session belongs to another device",
                ));
            }
            let previous = grant
                .grantee_shared_session_id
                .clone()
                .filter(|prev| prev != &public);

            // Upsert S_B inside the transaction with strict ownership check on `device_id`.
            let (session_pk, resolved_setting_requests) = {
                // Portable insert-or-ignore avoids aborting a PostgreSQL transaction on conflict.
                db::query!(
                    "INSERT INTO shared_sessions (public_id, device_id, title, runs_in, \
                 answering_mode, wakes_by_itself, created_at, role) VALUES ({public}, \
                 {device_id}, {title}, {runs_in}, {mode}, {wakes}, {now}, {role}) \
                 ON CONFLICT(public_id) DO NOTHING"
                )
                .update()
                .await?;
                let existing = find_session_by_public_id(&public)
                    .await?
                    .ok_or_else(|| laravel::abort_with(500, "shared session vanished"))?;
                if existing.device_id != device_id {
                    return Err(laravel::abort_with(
                        403,
                        "that shared session belongs to another device",
                    ));
                }
                let id = existing.id;
                let updated = db::query!(
                    "UPDATE shared_sessions SET title = {title}, runs_in = {runs_in}, \
                 answering_mode = {mode}, wakes_by_itself = {wakes}, stopped_at = NULL \
                 WHERE id = {id} AND device_id = {device_id}"
                )
                .update()
                .await?;
                if updated != 1 {
                    return Err(laravel::abort_with(
                        403,
                        "that shared session belongs to another device",
                    ));
                }
                let resolved =
                    super::settings::resolve_satisfied_mode_requests(id, mode_val).await?;
                (id, resolved)
            };

            let grant_updated = db::query!(
                "UPDATE grants SET grantee_shared_session_id = {public}, \
             grantee_device_id = {device_public} \
             WHERE id = {grant_pk} AND revoked_at IS NULL AND expires_at > {now}"
            )
            .update()
            .await?;
            if grant_updated != 1 {
                return Err(laravel::abort_with(
                    410,
                    "this connection was revoked or has expired",
                ));
            }

            let retired_devices = match previous {
                Some(prev) => retire_orphaned_grantee_sessions(&[prev], now).await?,
                None => Vec::new(),
            };
            Ok((session_pk, retired_devices, resolved_setting_requests))
        })
        .await?;
    let session = find_session(session_pk)
        .await?
        .ok_or_else(|| laravel::abort_with(500, "shared session vanished"))?;
    Ok(ConnectOutcome {
        session,
        retired_devices,
        resolved_setting_requests,
    })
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
    pub group_chat: bool,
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
    let group_chat = share.group_chat;
    let expires_at = share.expires_at;
    let now = now_ms();
    db::query!(
        "INSERT INTO shares (public_id, shared_session_id, owner_device_id, grantee_user_id, \
         sealed_descriptor_b64, redeem_verifier_hex, max_redemptions, redeemed_count, harness, \
         wakes_by_itself, group_chat, expires_at, created_at) VALUES ({public_id}, {session_id}, \
         {owner}, {grantee}, {sealed}, {verifier}, {max}, 0, {harness}, {wakes}, {group_chat}, \
         {expires_at}, {now})"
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
         wakes_by_itself, group_chat, expires_at, created_at, revoked_at FROM shares \
         WHERE public_id = {public_id}"
    )
    .select_one_as()
    .await
}

/// Locks a share row portably inside a transaction to serialize concurrent redemptions.
pub async fn lock_share(id: i64) -> laravel::Result<()> {
    db::query!("UPDATE shares SET redeemed_count = redeemed_count WHERE id = {id}")
        .update()
        .await?;
    Ok(())
}

pub async fn find_share(id: i64) -> laravel::Result<Option<ShareRow>> {
    db::query!(
        "SELECT id, public_id, shared_session_id, owner_device_id, grantee_user_id, \
         sealed_descriptor_b64, redeem_verifier_hex, max_redemptions, redeemed_count, harness, \
         wakes_by_itself, group_chat, expires_at, created_at, revoked_at FROM shares \
         WHERE id = {id}"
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

/// Outcome of revoking a share link and all grants redeemed through it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevokeShareOutcome {
    pub grantees: Vec<i64>,
    pub retired_grantee_devices: Vec<i64>,
    /// Remaining active co-member users on a `group_chat = TRUE` session whose live map should refresh.
    pub group_co_members: Vec<i64>,
}

/// Atomically revokes a share, every grant redeemed through it, any orphaned grantee-only
/// sessions paired solely through those grants, and cleans up affected attachment blobs.
/// Safe to retry idempotently.
pub async fn revoke_share(id: i64) -> laravel::Result<RevokeShareOutcome> {
    let now = now_ms();
    let (outcome, deleted_blobs) = db::transaction(async |_tx| {
        db::query!("UPDATE shares SET revoked_at = {now} WHERE id = {id} AND revoked_at IS NULL")
            .update()
            .await?;
        let revoked_grant_ids = db::query!(
            "SELECT id FROM grants WHERE share_id = {id} AND revoked_at IS NULL"
        )
        .select_as::<i64>()
        .await?;
        let grantees = db::query!(
            "SELECT DISTINCT grantee_user_id FROM grants WHERE share_id = {id} AND revoked_at IS NULL"
        )
        .select_as::<i64>()
        .await?;
        let paired_grantee_sessions = db::query!(
            "SELECT DISTINCT grantee_shared_session_id FROM grants \
             WHERE share_id = {id} AND revoked_at IS NULL AND grantee_shared_session_id IS NOT NULL"
        )
        .select_as::<String>()
        .await?;
        db::query!(
            "UPDATE grants SET revoked_at = {now} WHERE share_id = {id} AND revoked_at IS NULL"
        )
        .update()
        .await?;
        let deleted_blobs =
            super::blobs::cleanup_after_grants_revoked_in_tx(&revoked_grant_ids, now).await?;
        let group_co_members = db::query!(
            "SELECT DISTINCT g.grantee_user_id FROM shares sh \
             JOIN shared_sessions s ON s.id = sh.shared_session_id \
             JOIN grants g ON g.shared_session_id = s.id \
             JOIN shares sh_peer ON sh_peer.id = g.share_id AND sh_peer.group_chat = TRUE \
             LEFT JOIN devices pd ON pd.public_id = g.grantee_device_id \
             WHERE sh.id = {id} AND sh.group_chat = TRUE AND s.group_chat = TRUE \
               AND g.revoked_at IS NULL AND g.expires_at > {now} \
               AND (g.grantee_device_id IS NULL OR (pd.id IS NOT NULL AND pd.revoked_at IS NULL))"
        )
        .select_as::<i64>()
        .await?;
        let retired_grantee_devices =
            retire_orphaned_grantee_sessions(&paired_grantee_sessions, now).await?;
        Ok((
            RevokeShareOutcome {
                grantees,
                retired_grantee_devices,
                group_co_members,
            },
            deleted_blobs,
        ))
    })
    .await?;
    super::blobs::delete_storage_for_public_ids(&deleted_blobs).await;
    Ok(outcome)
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
    grantee_device_id: Option<&str>,
) -> laravel::Result<GrantRow> {
    insert_grant_for_session(
        public_id,
        session_id,
        share_id,
        grantee_user_id,
        grantee_device_id,
        None,
        false,
    )
    .await
}

pub async fn insert_grant_for_session(
    public_id: &GrantId,
    session_id: i64,
    share_id: Option<i64>,
    grantee_user_id: i64,
    grantee_device_id: Option<&str>,
    grantee_shared_session_id: Option<&str>,
    is_group_chat: bool,
) -> laravel::Result<GrantRow> {
    let public = public_id.to_string();
    let now = now_ms();
    let expires_at = if is_group_chat {
        ROOM_GRANT_NON_EXPIRING_AT.max(now + GRANT_LIFETIME_MS)
    } else {
        now + GRANT_LIFETIME_MS
    };
    let intents = DEFAULT_GRANT_INTENTS;
    db::query!(
        "INSERT INTO grants (public_id, shared_session_id, share_id, grantee_user_id, \
         grantee_device_id, grantee_shared_session_id, intents_json, expires_at, created_at, muted) \
         VALUES ({public}, {session_id}, {share_id}, {grantee_user_id}, {grantee_device_id}, \
         {grantee_shared_session_id}, {intents}, {expires_at}, {now}, false)"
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
         g.grantee_shared_session_id, g.grantee_device_id, s.device_id AS owner_device_id, \
         d.user_id AS owner_user_id, d.revoked_at AS owner_device_revoked_at, \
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
         g.grantee_shared_session_id, g.grantee_device_id, s.device_id AS owner_device_id, \
         d.user_id AS owner_user_id, d.revoked_at AS owner_device_revoked_at, \
         s.stopped_at AS session_stopped_at FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id WHERE g.id = {id}"
    )
    .select_one_as()
    .await
}

/// The active grant a participant already holds through a usable share on an active session and
/// non-revoked owner device (idempotent redemption for single-use shares and `GET /shares/{id}`).
pub async fn active_grant_for_share(
    share_id: i64,
    user_id: i64,
) -> laravel::Result<Option<GrantRow>> {
    let now = now_ms();
    db::query!(
        "SELECT g.id, g.public_id, g.shared_session_id, g.share_id, g.grantee_user_id, \
         g.intents_json, g.expires_at, g.created_at, g.revoked_at, g.muted, \
         g.grantee_shared_session_id, g.grantee_device_id, s.device_id AS owner_device_id, \
         d.user_id AS owner_user_id, d.revoked_at AS owner_device_revoked_at, \
         s.stopped_at AS session_stopped_at FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id \
         LEFT JOIN shares sh ON sh.id = g.share_id \
         WHERE g.share_id = {share_id} \
           AND g.grantee_user_id = {user_id} AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND s.stopped_at IS NULL AND d.revoked_at IS NULL \
           AND (sh.id IS NULL OR sh.revoked_at IS NULL) \
         ORDER BY g.id LIMIT 1"
    )
    .select_one_as()
    .await
}

/// The active grant a specific redeeming device already holds through a multi-redemption share
/// (`max_redemptions > 1`), so a user connecting 2 different computers to a reusable/group share
/// gets distinct grants while remaining idempotent on the same computer (ICR GROUP-CHAT-001).
/// Also matches legacy `grantee_device_id IS NULL` rows (preferring device-bound rows first) so
/// pre-update grants re-redeem idempotently and can be backfilled.
pub async fn active_grant_for_share_device(
    share_id: i64,
    user_id: i64,
    device_public_id: &str,
) -> laravel::Result<Option<GrantRow>> {
    let now = now_ms();
    db::query!(
        "SELECT g.id, g.public_id, g.shared_session_id, g.share_id, g.grantee_user_id, \
         g.intents_json, g.expires_at, g.created_at, g.revoked_at, g.muted, \
         g.grantee_shared_session_id, g.grantee_device_id, s.device_id AS owner_device_id, \
         d.user_id AS owner_user_id, d.revoked_at AS owner_device_revoked_at, \
         s.stopped_at AS session_stopped_at FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id \
         LEFT JOIN shares sh ON sh.id = g.share_id \
         WHERE g.share_id = {share_id} \
           AND g.grantee_user_id = {user_id} \
           AND (g.grantee_device_id = {device_public_id} OR g.grantee_device_id IS NULL) \
           AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND s.stopped_at IS NULL AND d.revoked_at IS NULL \
           AND (sh.id IS NULL OR sh.revoked_at IS NULL) \
         ORDER BY CASE WHEN g.grantee_device_id IS NULL THEN 1 ELSE 0 END, g.id LIMIT 1"
    )
    .select_one_as()
    .await
}

/// Backfills `grantee_device_id` on a legacy `NULL`-device grant inside a transaction.
pub async fn bind_grant_device(grant_pk: i64, device_public_id: &str) -> laravel::Result<()> {
    db::query!(
        "UPDATE grants SET grantee_device_id = {device_public_id} \
         WHERE id = {grant_pk} AND grantee_device_id IS NULL"
    )
    .update()
    .await?;
    Ok(())
}

/// Active grant a specific local session on a redeeming device already holds through a
/// multi-redemption group share (`max_redemptions > 1`), or an unpaired (`NULL`-session) grant
/// on that same device. Grants bound to a *different* session on the same device are NOT returned,
/// so multiple bots/sessions sharing one machine each receive a distinct grant.
pub async fn active_grant_for_share_device_session(
    share_id: i64,
    user_id: i64,
    device_public_id: &str,
    session_public_id: &str,
) -> laravel::Result<Option<GrantRow>> {
    let now = now_ms();
    db::query!(
        "SELECT g.id, g.public_id, g.shared_session_id, g.share_id, g.grantee_user_id, \
         g.intents_json, g.expires_at, g.created_at, g.revoked_at, g.muted, \
         g.grantee_shared_session_id, g.grantee_device_id, s.device_id AS owner_device_id, \
         d.user_id AS owner_user_id, d.revoked_at AS owner_device_revoked_at, \
         s.stopped_at AS session_stopped_at FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id \
         LEFT JOIN shares sh ON sh.id = g.share_id \
         WHERE g.share_id = {share_id} \
           AND g.grantee_user_id = {user_id} \
           AND (g.grantee_device_id = {device_public_id} OR g.grantee_device_id IS NULL) \
           AND (g.grantee_shared_session_id = {session_public_id} OR g.grantee_shared_session_id IS NULL) \
           AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND s.stopped_at IS NULL AND d.revoked_at IS NULL \
           AND (sh.id IS NULL OR sh.revoked_at IS NULL) \
         ORDER BY CASE WHEN g.grantee_shared_session_id = {session_public_id} THEN 0 ELSE 1 END, \
                  CASE WHEN g.grantee_device_id IS NULL THEN 1 ELSE 0 END, \
                  g.id LIMIT 1"
    )
    .select_one_as()
    .await
}

/// Returns `true` if another user or another device already holds an active (unrevoked,
/// unexpired) grant bound to `session_public_id`, preventing cross-device session ID spoofing
/// during the window between `redeem` and `connect`.
pub async fn session_bound_to_other_device_grant(
    session_public_id: &str,
    user_id: i64,
    device_public_id: &str,
) -> laravel::Result<bool> {
    let now = now_ms();
    let count = db::query!(
        "SELECT COUNT(*) FROM grants \
         WHERE grantee_shared_session_id = {session_public_id} \
           AND revoked_at IS NULL AND expires_at > {now} \
           AND (grantee_user_id <> {user_id} \
                OR (grantee_device_id IS NOT NULL AND grantee_device_id <> {device_public_id}))"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    Ok(count > 0)
}

/// Backfills `grantee_device_id` and/or `grantee_shared_session_id` on an unpaired grant inside a
/// transaction so concurrent redemptions from sibling sessions on the same device never claim the
/// same row.
pub async fn bind_grant_device_and_session(
    grant_pk: i64,
    device_public_id: &str,
    session_public_id: &str,
) -> laravel::Result<()> {
    db::query!(
        "UPDATE grants \
         SET grantee_device_id = COALESCE(grantee_device_id, {device_public_id}), \
             grantee_shared_session_id = COALESCE(grantee_shared_session_id, {session_public_id}) \
         WHERE id = {grant_pk}"
    )
    .update()
    .await?;
    Ok(())
}

#[derive(Clone, Debug, db::FromRow)]
struct ActiveDeviceGrantRow {
    grant_public_id: String,
    session_public_id: String,
    role: String,
}

/// All active (non-revoked, non-expired) grants associated with `device_id` — both owner-side
/// grants on active owner sessions and grantee-side grants paired or bound to this device — in one
/// batched query (`GET /api/v1/grants`, T-05).
pub async fn active_device_grants(
    device_id: i64,
    user_id: i64,
    device_public_id: &str,
) -> laravel::Result<Vec<ActiveDeviceGrantDto>> {
    let now = now_ms();
    let rows = db::query!(
        "SELECT g.public_id AS grant_public_id, s.public_id AS session_public_id, \
         'owner' AS role \
         FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         WHERE s.device_id = {device_id} AND s.stopped_at IS NULL \
           AND g.revoked_at IS NULL AND g.expires_at > {now} \
         UNION ALL \
         SELECT g.public_id AS grant_public_id, \
         COALESCE(gs.public_id, s.public_id) AS session_public_id, \
         'grantee' AS role \
         FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices od ON od.id = s.device_id \
         LEFT JOIN shared_sessions gs ON gs.public_id = g.grantee_shared_session_id \
         WHERE g.grantee_user_id = {user_id} AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND s.stopped_at IS NULL AND od.revoked_at IS NULL \
           AND ((gs.id IS NOT NULL AND gs.device_id = {device_id} AND gs.stopped_at IS NULL) \
                OR (gs.id IS NULL AND g.grantee_device_id = {device_public_id})) \
         ORDER BY grant_public_id, role"
    )
    .select_as::<ActiveDeviceGrantRow>()
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(ActiveDeviceGrantDto {
            grant: GrantId::parse(&row.grant_public_id).map_err(|_| super::corrupt("grant id"))?,
            session: SharedSessionId::parse(&row.session_public_id)
                .map_err(|_| super::corrupt("shared session id"))?,
            role: row.role,
        });
    }
    Ok(out)
}

/// Outcome of revoking a single grant via `DELETE /api/v1/grants/{grant}` (T-05).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevokeGrantOutcome {
    pub revoked: bool,
    pub owner_device_id: i64,
    pub owner_user_id: i64,
    pub grantee_user_id: i64,
    pub retired_grantee_devices: Vec<i64>,
    pub remaining_co_members: Vec<i64>,
}

/// Atomically revokes one grant, retires its paired grantee-only session if orphaned, cleans up
/// affected attachment blobs (immediately deleting group blobs when the last unacked member was
/// removed), and returns affected users/devices for live notification
/// (`DELETE /api/v1/grants/{grant}`). Idempotent when already revoked.
pub async fn revoke_grant(grant_pk: i64) -> laravel::Result<RevokeGrantOutcome> {
    let now = now_ms();
    let (outcome, deleted_blobs) = db::transaction(async |_tx| {
        let Some(initial) = find_grant(grant_pk).await? else {
            return Ok((RevokeGrantOutcome::default(), Vec::new()));
        };
        super::settings::lock_session(initial.shared_session_id).await?;
        let Some(grant) = find_grant(grant_pk).await? else {
            return Ok((RevokeGrantOutcome::default(), Vec::new()));
        };
        let changed = db::query!(
            "UPDATE grants SET revoked_at = {now} WHERE id = {grant_pk} AND revoked_at IS NULL"
        )
        .update()
        .await?;
        if changed == 0 {
            return Ok((
                RevokeGrantOutcome {
                    revoked: false,
                    owner_device_id: grant.owner_device_id,
                    owner_user_id: grant.owner_user_id,
                    grantee_user_id: grant.grantee_user_id,
                    retired_grantee_devices: Vec::new(),
                    remaining_co_members: Vec::new(),
                },
                Vec::new(),
            ));
        }
        let deleted_blobs =
            super::blobs::cleanup_after_grants_revoked_in_tx(&[grant_pk], now).await?;
        let retired_grantee_devices = match grant.grantee_shared_session_id.as_ref() {
            Some(grantee_session) => {
                retire_orphaned_grantee_sessions(std::slice::from_ref(grantee_session), now).await?
            }
            None => Vec::new(),
        };
        let is_group_grant = match grant.share_id {
            Some(share_id) => find_share(share_id).await?.is_some_and(|sh| sh.group_chat),
            None => false,
        };
        let owner_session_id = grant.shared_session_id;
        let remaining_co_members = if is_group_grant {
            db::query!(
                "SELECT DISTINCT g.grantee_user_id FROM grants g \
                 JOIN shared_sessions s ON s.id = g.shared_session_id \
                 JOIN shares sh ON sh.id = g.share_id AND sh.group_chat = TRUE \
                 LEFT JOIN devices pd ON pd.public_id = g.grantee_device_id \
                 WHERE g.shared_session_id = {owner_session_id} AND s.group_chat = TRUE \
                   AND g.revoked_at IS NULL AND g.expires_at > {now} \
                   AND (g.grantee_device_id IS NULL OR (pd.id IS NOT NULL AND pd.revoked_at IS NULL))"
            )
            .select_as::<i64>()
            .await?
        } else {
            Vec::new()
        };
        Ok((
            RevokeGrantOutcome {
                revoked: true,
                owner_device_id: grant.owner_device_id,
                owner_user_id: grant.owner_user_id,
                grantee_user_id: grant.grantee_user_id,
                retired_grantee_devices,
                remaining_co_members,
            },
            deleted_blobs,
        ))
    })
    .await?;
    super::blobs::delete_storage_for_public_ids(&deleted_blobs).await;
    Ok(outcome)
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

#[derive(Debug, db::FromRow)]
struct PairedGrantCount {
    grantee_shared_session_id: String,
    grant_count: i64,
}

/// Active grants whose grantee side is paired to each of `session_public_ids` (the tunnels a
/// grantee-role session is connected through), in one query.
pub async fn paired_grant_counts(
    session_public_ids: &[String],
) -> laravel::Result<HashMap<String, i64>> {
    if session_public_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let now = now_ms();
    let rows = db::query!(
        "SELECT grantee_shared_session_id, COUNT(*) AS grant_count FROM grants \
         WHERE grantee_shared_session_id IN ({...session_public_ids}) AND revoked_at IS NULL \
           AND expires_at > {now} GROUP BY grantee_shared_session_id"
    )
    .select_as::<PairedGrantCount>()
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| (row.grantee_shared_session_id, row.grant_count))
        .collect())
}

/// One peer at the other end of a session's tunnel, as the server's tables describe it.
#[derive(Clone, Debug, db::FromRow)]
pub struct SessionPeerRow {
    /// The viewer's session this peer is connected to.
    pub shared_session_id: i64,
    pub user_id: i64,
    pub user_public_id: String,
    pub handle: String,
    pub display_name: String,
    /// The peer's device on the other end, when known (always on the grantee side; on the owner
    /// side once the grantee connected its paired session).
    pub device_public_id: Option<String>,
    pub device_name: Option<String>,
    pub device_last_seen_at: Option<i64>,
    pub device_revoked_at: Option<i64>,
    /// Whether any of the peer's devices is online (used when the exact device is unknown).
    pub any_online: bool,
    /// Stable public `ss_` id of the peer's paired session, when paired.
    pub peer_session_public_id: Option<String>,
    /// The title of the peer's own session on the other end of the tunnel, when paired.
    pub session_title: Option<String>,
    /// Where the peer's paired session runs (`runs_in`), when paired.
    pub session_runs_in: Option<String>,
    /// `"host"` or `"member"` on group chats; `None` on 1:1 sessions (ICR GROUP-CHAT-001).
    pub role: Option<String>,
    /// `true` ONLY for active owner-side group member grants on this session (never for hosts,
    /// inactive rows, or foreign co-members on dual-role sessions).
    pub removable: bool,
    /// Public `ss_` id of the group host session this peer belongs to (`None` for 1:1 peers).
    pub room_session_public_id: Option<String>,
    /// Title of the group host session this peer belongs to (`None` for 1:1 peers).
    pub room_title: Option<String>,
}

impl SessionPeerRow {
    /// Online if the exact peer device is online, else if any of the peer's devices is.
    #[must_use]
    pub fn online(&self, now: i64) -> bool {
        match (self.device_name.as_ref(), self.device_last_seen_at) {
            (Some(_), Some(last_seen)) => {
                self.device_revoked_at.is_none()
                    && now.saturating_sub(last_seen) <= devices::ONLINE_WINDOW_MS
            }
            _ => self.any_online,
        }
    }
}

/// Peers on all ends of every active tunnel touching `sessions`, in three batched queries (zero
/// N+1):
///
/// - **Owner side:** grantees of active grants on the session, with the grantee's connected
///   device and paired session title and `runs_in` when the grantee registered `S_B` (`role =
///   "member"` when `s.group_chat = TRUE`, else `None`).
/// - **Grantee side:** the owner (and owner device) of every active grant paired to the session
///   through `grants.grantee_shared_session_id`, with the owner session title and `runs_in`
///   (`role = "host"` when `s.group_chat = TRUE`, else `None`).
/// - **Group co-member side:** other active grantees on the same owner session, returned ONLY
///   when `s.group_chat = TRUE` (`role = "member"`). Pre-update `group_chat = FALSE` sessions
///   never expose co-grantees.
pub async fn session_peers(
    sessions: &[SessionRow],
) -> laravel::Result<HashMap<i64, Vec<SessionPeerRow>>> {
    if sessions.is_empty() {
        return Ok(HashMap::new());
    }
    let session_ids: Vec<i64> = sessions.iter().map(|s| s.id).collect();
    let now = now_ms();
    let cutoff = now - devices::ONLINE_WINDOW_MS;
    let owner_side = db::query!(
        "SELECT g.shared_session_id, u.id AS user_id, u.public_id AS user_public_id, u.handle, \
         u.name AS display_name, gd.public_id AS device_public_id, gd.name AS device_name, \
         gd.last_seen_at AS device_last_seen_at, gd.revoked_at AS device_revoked_at, \
         EXISTS(SELECT 1 FROM devices d WHERE d.user_id = u.id AND d.revoked_at IS NULL \
                AND d.last_seen_at >= {cutoff}) AS any_online, \
         COALESCE(gs.public_id, g.grantee_shared_session_id) AS peer_session_public_id, \
         gs.title AS session_title, \
         gs.runs_in AS session_runs_in, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN 'member' ELSE NULL END AS role, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN TRUE ELSE FALSE END AS removable, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN s.public_id ELSE NULL END AS room_session_public_id, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN s.title ELSE NULL END AS room_title \
         FROM grants g JOIN shared_sessions s ON s.id = g.shared_session_id \
         LEFT JOIN shares sh ON sh.id = g.share_id \
         JOIN users u ON u.id = g.grantee_user_id \
         LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
         LEFT JOIN shared_sessions gs ON gs.public_id = g.grantee_shared_session_id \
           AND gs.stopped_at IS NULL \
         WHERE g.shared_session_id IN ({...session_ids}) AND g.revoked_at IS NULL \
           AND g.expires_at > {now} \
           AND (g.grantee_device_id IS NULL OR (gd.id IS NOT NULL AND gd.revoked_at IS NULL)) \
         ORDER BY u.name, u.handle, g.id"
    )
    .select_as::<SessionPeerRow>()
    .await?;
    let grantee_side = db::query!(
        "SELECT gs.id AS shared_session_id, ou.id AS user_id, ou.public_id AS user_public_id, \
         ou.handle, ou.name AS display_name, od.public_id AS device_public_id, \
         od.name AS device_name, od.last_seen_at AS device_last_seen_at, \
         od.revoked_at AS device_revoked_at, \
         EXISTS(SELECT 1 FROM devices d WHERE d.user_id = ou.id AND d.revoked_at IS NULL \
                AND d.last_seen_at >= {cutoff}) AS any_online, \
         s.public_id AS peer_session_public_id, s.title AS session_title, \
         s.runs_in AS session_runs_in, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN 'host' ELSE NULL END AS role, \
         FALSE AS removable, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN s.public_id ELSE NULL END AS room_session_public_id, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN s.title ELSE NULL END AS room_title \
         FROM grants g JOIN shared_sessions gs ON gs.public_id = g.grantee_shared_session_id \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         LEFT JOIN shares sh ON sh.id = g.share_id \
         JOIN devices od ON od.id = s.device_id JOIN users ou ON ou.id = od.user_id \
         WHERE gs.id IN ({...session_ids}) AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND s.stopped_at IS NULL AND od.revoked_at IS NULL \
         ORDER BY ou.name, ou.handle, g.id"
    )
    .select_as::<SessionPeerRow>()
    .await?;
    let co_member_side = db::query!(
        "SELECT gs.id AS shared_session_id, u.id AS user_id, u.public_id AS user_public_id, \
         u.handle, u.name AS display_name, pd.public_id AS device_public_id, \
         pd.name AS device_name, pd.last_seen_at AS device_last_seen_at, \
         pd.revoked_at AS device_revoked_at, \
         EXISTS(SELECT 1 FROM devices d WHERE d.user_id = u.id AND d.revoked_at IS NULL \
                AND d.last_seen_at >= {cutoff}) AS any_online, \
         COALESCE(ps.public_id, g_peer.grantee_shared_session_id) AS peer_session_public_id, \
         ps.title AS session_title, \
         ps.runs_in AS session_runs_in, 'member' AS role, FALSE AS removable, \
         s.public_id AS room_session_public_id, s.title AS room_title \
         FROM grants g_self \
         JOIN shares sh_self ON sh_self.id = g_self.share_id AND sh_self.group_chat = TRUE \
         JOIN shared_sessions gs ON gs.public_id = g_self.grantee_shared_session_id \
         JOIN shared_sessions s ON s.id = g_self.shared_session_id \
         JOIN devices od ON od.id = s.device_id \
         JOIN grants g_peer ON g_peer.shared_session_id = s.id \
         JOIN shares sh_peer ON sh_peer.id = g_peer.share_id AND sh_peer.group_chat = TRUE \
         JOIN users u ON u.id = g_peer.grantee_user_id \
         LEFT JOIN devices pd ON pd.public_id = g_peer.grantee_device_id \
         LEFT JOIN shared_sessions ps ON ps.public_id = g_peer.grantee_shared_session_id \
           AND ps.stopped_at IS NULL \
         WHERE gs.id IN ({...session_ids}) AND s.group_chat = TRUE AND s.stopped_at IS NULL \
           AND od.revoked_at IS NULL \
           AND g_self.revoked_at IS NULL AND g_self.expires_at > {now} \
           AND g_peer.id <> g_self.id AND g_peer.revoked_at IS NULL AND g_peer.expires_at > {now} \
           AND (g_peer.grantee_device_id IS NULL OR (pd.id IS NOT NULL AND pd.revoked_at IS NULL)) \
           AND COALESCE(g_peer.grantee_shared_session_id, '') <> gs.public_id \
         ORDER BY u.name, u.handle, g_peer.id"
    )
    .select_as::<SessionPeerRow>()
    .await?;
    let mut out: HashMap<i64, Vec<SessionPeerRow>> = HashMap::new();
    for row in owner_side
        .into_iter()
        .chain(grantee_side)
        .chain(co_member_side)
    {
        let list = out.entry(row.shared_session_id).or_default();
        let duplicate = list.iter().any(|seen| {
            seen.user_id == row.user_id
                && seen.device_public_id == row.device_public_id
                && seen.peer_session_public_id == row.peer_session_public_id
                && seen.room_session_public_id == row.room_session_public_id
        });
        if !duplicate {
            list.push(row);
        }
    }
    Ok(out)
}

/// Historical peers on all ends of stopped/closed `sessions`, in three batched queries (zero N+1).
/// Unlike [`session_peers`], includes revoked/expired grants and stopped remote sessions so the
/// collapsed **Inactive** section still shows who each closed session was connected to (including
/// co-members of closed `group_chat = TRUE` sessions only).
pub async fn inactive_session_peers(
    sessions: &[SessionRow],
) -> laravel::Result<HashMap<i64, Vec<SessionPeerRow>>> {
    if sessions.is_empty() {
        return Ok(HashMap::new());
    }
    let session_ids: Vec<i64> = sessions.iter().map(|s| s.id).collect();
    let owner_side = db::query!(
        "SELECT g.shared_session_id, u.id AS user_id, u.public_id AS user_public_id, u.handle, \
         u.name AS display_name, gd.public_id AS device_public_id, gd.name AS device_name, \
         gd.last_seen_at AS device_last_seen_at, gd.revoked_at AS device_revoked_at, \
         FALSE AS any_online, \
         COALESCE(gs.public_id, g.grantee_shared_session_id) AS peer_session_public_id, \
         gs.title AS session_title, \
         gs.runs_in AS session_runs_in, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN 'member' ELSE NULL END AS role, \
         FALSE AS removable, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN s.public_id ELSE NULL END AS room_session_public_id, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN s.title ELSE NULL END AS room_title \
         FROM grants g JOIN shared_sessions s ON s.id = g.shared_session_id \
         LEFT JOIN shares sh ON sh.id = g.share_id \
         JOIN users u ON u.id = g.grantee_user_id \
         LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
         LEFT JOIN shared_sessions gs ON gs.public_id = g.grantee_shared_session_id \
         WHERE g.shared_session_id IN ({...session_ids}) \
         ORDER BY u.name, u.handle, g.id"
    )
    .select_as::<SessionPeerRow>()
    .await?;
    let grantee_side = db::query!(
        "SELECT gs.id AS shared_session_id, ou.id AS user_id, ou.public_id AS user_public_id, \
         ou.handle, ou.name AS display_name, od.public_id AS device_public_id, \
         od.name AS device_name, od.last_seen_at AS device_last_seen_at, \
         od.revoked_at AS device_revoked_at, \
         FALSE AS any_online, \
         s.public_id AS peer_session_public_id, s.title AS session_title, \
         s.runs_in AS session_runs_in, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN 'host' ELSE NULL END AS role, \
         FALSE AS removable, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN s.public_id ELSE NULL END AS room_session_public_id, \
         CASE WHEN s.group_chat = TRUE AND sh.group_chat = TRUE THEN s.title ELSE NULL END AS room_title \
         FROM grants g JOIN shared_sessions gs ON gs.public_id = g.grantee_shared_session_id \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         LEFT JOIN shares sh ON sh.id = g.share_id \
         JOIN devices od ON od.id = s.device_id JOIN users ou ON ou.id = od.user_id \
         WHERE gs.id IN ({...session_ids}) \
         ORDER BY ou.name, ou.handle, g.id"
    )
    .select_as::<SessionPeerRow>()
    .await?;
    let co_member_side = db::query!(
        "SELECT gs.id AS shared_session_id, u.id AS user_id, u.public_id AS user_public_id, \
         u.handle, u.name AS display_name, pd.public_id AS device_public_id, \
         pd.name AS device_name, pd.last_seen_at AS device_last_seen_at, \
         pd.revoked_at AS device_revoked_at, \
         FALSE AS any_online, \
         COALESCE(ps.public_id, g_peer.grantee_shared_session_id) AS peer_session_public_id, \
         ps.title AS session_title, \
         ps.runs_in AS session_runs_in, 'member' AS role, FALSE AS removable, \
         s.public_id AS room_session_public_id, s.title AS room_title \
         FROM grants g_self \
         JOIN shares sh_self ON sh_self.id = g_self.share_id AND sh_self.group_chat = TRUE \
         JOIN shared_sessions gs ON gs.public_id = g_self.grantee_shared_session_id \
         JOIN shared_sessions s ON s.id = g_self.shared_session_id \
         JOIN grants g_peer ON g_peer.shared_session_id = s.id \
         JOIN shares sh_peer ON sh_peer.id = g_peer.share_id AND sh_peer.group_chat = TRUE \
         JOIN users u ON u.id = g_peer.grantee_user_id \
         LEFT JOIN devices pd ON pd.public_id = g_peer.grantee_device_id \
         LEFT JOIN shared_sessions ps ON ps.public_id = g_peer.grantee_shared_session_id \
         WHERE gs.id IN ({...session_ids}) AND s.group_chat = TRUE \
           AND g_peer.id <> g_self.id \
           AND COALESCE(g_peer.grantee_shared_session_id, '') <> gs.public_id \
           AND g_peer.created_at <= COALESCE(g_self.revoked_at, gs.stopped_at, g_self.expires_at) \
           AND (gs.stopped_at IS NULL OR g_peer.created_at <= gs.stopped_at) \
           AND COALESCE(g_peer.revoked_at, g_peer.expires_at) >= g_self.created_at \
         ORDER BY u.name, u.handle, g_peer.id"
    )
    .select_as::<SessionPeerRow>()
    .await?;
    let mut out: HashMap<i64, Vec<SessionPeerRow>> = HashMap::new();
    for row in owner_side
        .into_iter()
        .chain(grantee_side)
        .chain(co_member_side)
    {
        let list = out.entry(row.shared_session_id).or_default();
        let duplicate = list.iter().any(|seen| {
            seen.user_id == row.user_id
                && seen.device_public_id == row.device_public_id
                && seen.peer_session_public_id == row.peer_session_public_id
                && seen.room_session_public_id == row.room_session_public_id
        });
        if !duplicate {
            list.push(row);
        }
    }
    Ok(out)
}

/// Active co-member user IDs (owner plus all active group-share grantees) on `owner_session_id`
/// when `group_chat = TRUE`; returns empty for non-group sessions.
pub async fn group_co_member_user_ids(owner_session_id: i64) -> laravel::Result<Vec<i64>> {
    let now = now_ms();
    db::query!(
        "SELECT DISTINCT d.user_id FROM shared_sessions s \
         JOIN devices d ON d.id = s.device_id \
         WHERE s.id = {owner_session_id} AND s.group_chat = TRUE AND s.stopped_at IS NULL \
           AND d.revoked_at IS NULL \
         UNION SELECT DISTINCT g.grantee_user_id FROM grants g \
         JOIN shares sh ON sh.id = g.share_id AND sh.group_chat = TRUE \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id \
         LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
         WHERE s.id = {owner_session_id} AND s.group_chat = TRUE AND s.stopped_at IS NULL \
           AND d.revoked_at IS NULL AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND (g.grantee_device_id IS NULL OR (gd.id IS NOT NULL AND gd.revoked_at IS NULL))"
    )
    .select_as::<i64>()
    .await
}

/// Outcome of a host removing one member from a `group_chat = TRUE` session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoveMemberOutcome {
    pub revoked: bool,
    pub retired_grantee_devices: Vec<i64>,
    pub remaining_co_members: Vec<i64>,
}

/// Host-only tightening (Law L8): revokes active grants held by `participant_user_id` on
/// `owner_session_id` (optionally scoped to one `device_public_id`), retires orphaned grantee-only
/// sessions, cleans up affected attachment blobs, and returns remaining group co-members for live
/// refresh.
pub async fn revoke_group_member(
    owner_session_id: i64,
    participant_user_id: i64,
    device_public_id: Option<&str>,
    session_public_id: Option<&str>,
) -> laravel::Result<RemoveMemberOutcome> {
    let now = now_ms();
    let device_filter = device_public_id.map(str::to_owned);
    let session_filter = session_public_id.map(str::to_owned);
    let (outcome, deleted_blobs) = db::transaction(async |_tx| {
        super::settings::lock_session(owner_session_id).await?;
        let revoked_grant_ids = match (device_filter.as_deref(), session_filter.as_deref()) {
            (Some(dev), Some(ss)) => {
                db::query!(
                    "SELECT id FROM grants \
                     WHERE shared_session_id = {owner_session_id} \
                       AND share_id IN (SELECT id FROM shares WHERE shared_session_id = {owner_session_id} AND group_chat = TRUE) \
                       AND grantee_user_id = {participant_user_id} \
                       AND grantee_device_id = {dev} \
                       AND grantee_shared_session_id = {ss} \
                       AND revoked_at IS NULL"
                )
                .select_as::<i64>()
                .await?
            }
            (None, Some(ss)) => {
                db::query!(
                    "SELECT id FROM grants \
                     WHERE shared_session_id = {owner_session_id} \
                       AND share_id IN (SELECT id FROM shares WHERE shared_session_id = {owner_session_id} AND group_chat = TRUE) \
                       AND grantee_user_id = {participant_user_id} \
                       AND grantee_shared_session_id = {ss} \
                       AND revoked_at IS NULL"
                )
                .select_as::<i64>()
                .await?
            }
            (Some(dev), None) => {
                db::query!(
                    "SELECT id FROM grants \
                     WHERE shared_session_id = {owner_session_id} \
                       AND share_id IN (SELECT id FROM shares WHERE shared_session_id = {owner_session_id} AND group_chat = TRUE) \
                       AND grantee_user_id = {participant_user_id} \
                       AND grantee_device_id = {dev} \
                       AND revoked_at IS NULL"
                )
                .select_as::<i64>()
                .await?
            }
            (None, None) => {
                db::query!(
                    "SELECT id FROM grants \
                     WHERE shared_session_id = {owner_session_id} \
                       AND share_id IN (SELECT id FROM shares WHERE shared_session_id = {owner_session_id} AND group_chat = TRUE) \
                       AND grantee_user_id = {participant_user_id} \
                       AND revoked_at IS NULL"
                )
                .select_as::<i64>()
                .await?
            }
        };
        let paired_grantee_sessions = match (device_filter.as_deref(), session_filter.as_deref()) {
            (Some(dev), Some(ss)) => {
                db::query!(
                    "SELECT DISTINCT grantee_shared_session_id FROM grants \
                     WHERE shared_session_id = {owner_session_id} \
                       AND share_id IN (SELECT id FROM shares WHERE shared_session_id = {owner_session_id} AND group_chat = TRUE) \
                       AND grantee_user_id = {participant_user_id} \
                       AND grantee_device_id = {dev} \
                       AND grantee_shared_session_id = {ss} \
                       AND revoked_at IS NULL"
                )
                .select_as::<String>()
                .await?
            }
            (None, Some(ss)) => {
                db::query!(
                    "SELECT DISTINCT grantee_shared_session_id FROM grants \
                     WHERE shared_session_id = {owner_session_id} \
                       AND share_id IN (SELECT id FROM shares WHERE shared_session_id = {owner_session_id} AND group_chat = TRUE) \
                       AND grantee_user_id = {participant_user_id} \
                       AND grantee_shared_session_id = {ss} \
                       AND revoked_at IS NULL"
                )
                .select_as::<String>()
                .await?
            }
            (Some(dev), None) => {
                db::query!(
                    "SELECT DISTINCT grantee_shared_session_id FROM grants \
                     WHERE shared_session_id = {owner_session_id} \
                       AND share_id IN (SELECT id FROM shares WHERE shared_session_id = {owner_session_id} AND group_chat = TRUE) \
                       AND grantee_user_id = {participant_user_id} \
                       AND grantee_device_id = {dev} \
                       AND revoked_at IS NULL AND grantee_shared_session_id IS NOT NULL"
                )
                .select_as::<String>()
                .await?
            }
            (None, None) => {
                db::query!(
                    "SELECT DISTINCT grantee_shared_session_id FROM grants \
                     WHERE shared_session_id = {owner_session_id} \
                       AND share_id IN (SELECT id FROM shares WHERE shared_session_id = {owner_session_id} AND group_chat = TRUE) \
                       AND grantee_user_id = {participant_user_id} \
                       AND revoked_at IS NULL AND grantee_shared_session_id IS NOT NULL"
                )
                .select_as::<String>()
                .await?
            }
        };
        if revoked_grant_ids.is_empty() {
            return Ok((RemoveMemberOutcome::default(), Vec::new()));
        }
        db::query!(
            "UPDATE grants SET revoked_at = {now} \
             WHERE id IN ({...revoked_grant_ids}) AND revoked_at IS NULL"
        )
        .update()
        .await?;
        let deleted_blobs =
            super::blobs::cleanup_after_grants_revoked_in_tx(&revoked_grant_ids, now).await?;
        let retired_grantee_devices =
            retire_orphaned_grantee_sessions(&paired_grantee_sessions, now).await?;
        let remaining_co_members = db::query!(
            "SELECT DISTINCT g.grantee_user_id FROM grants g \
             JOIN shares sh ON sh.id = g.share_id AND sh.group_chat = TRUE \
             LEFT JOIN devices pd ON pd.public_id = g.grantee_device_id \
             WHERE g.shared_session_id = {owner_session_id} \
               AND g.revoked_at IS NULL AND g.expires_at > {now} \
               AND (g.grantee_device_id IS NULL OR (pd.id IS NOT NULL AND pd.revoked_at IS NULL))"
        )
        .select_as::<i64>()
        .await?;
        Ok((
            RemoveMemberOutcome {
                revoked: true,
                retired_grantee_devices,
                remaining_co_members,
            },
            deleted_blobs,
        ))
    })
    .await?;
    super::blobs::delete_storage_for_public_ids(&deleted_blobs).await;
    Ok(outcome)
}

/// Whether `user_id` holds an active (unrevoked, unexpired) grant on an active (non-stopped)
/// `session_id` (and non-revoked grantee device when bound).
pub async fn user_has_grant_for_session(session_id: i64, user_id: i64) -> laravel::Result<bool> {
    let now = now_ms();
    let count = db::query!(
        "SELECT COUNT(*) FROM grants g \
         JOIN shared_sessions ss ON ss.id = g.shared_session_id \
         LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
         WHERE g.shared_session_id = {session_id} \
           AND g.grantee_user_id = {user_id} \
           AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND ss.stopped_at IS NULL \
           AND (g.grantee_device_id IS NULL OR (gd.id IS NOT NULL AND gd.revoked_at IS NULL))"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    Ok(count > 0)
}

/// Whether `user_id` holds an active (unrevoked, unexpired) `shares.group_chat = TRUE` grant on an
/// active (non-stopped) `session_id` (and non-revoked grantee device when bound).
pub async fn user_has_group_grant_for_session(
    session_id: i64,
    user_id: i64,
) -> laravel::Result<bool> {
    let now = now_ms();
    let count = db::query!(
        "SELECT COUNT(*) FROM grants g \
         JOIN shared_sessions ss ON ss.id = g.shared_session_id \
         JOIN shares sh ON sh.id = g.share_id AND sh.group_chat = TRUE \
         LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
         WHERE g.shared_session_id = {session_id} \
           AND g.grantee_user_id = {user_id} \
           AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND ss.stopped_at IS NULL \
           AND (g.grantee_device_id IS NULL OR (gd.id IS NOT NULL AND gd.revoked_at IS NULL))"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    Ok(count > 0)
}

/// Participants directly related to `user_id` through an active grant on an active (non-stopped)
/// session hosted by an active (non-revoked) device, in either direction — strictly excluding
/// group co-member-only relations so LAN `direct_candidates` never leak between co-members
/// (`GET /api/v1/presence`, T-14).
pub async fn direct_grant_related_user_ids(user_id: i64) -> laravel::Result<Vec<i64>> {
    let now = now_ms();
    db::query!(
        "SELECT DISTINCT d.user_id FROM grants g JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id \
         LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
         WHERE g.grantee_user_id = {user_id} \
           AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND s.stopped_at IS NULL AND d.revoked_at IS NULL \
           AND (g.grantee_device_id IS NULL OR (gd.id IS NOT NULL AND gd.revoked_at IS NULL)) \
         UNION SELECT DISTINCT g.grantee_user_id FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id \
         LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
         WHERE d.user_id = {user_id} AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND s.stopped_at IS NULL AND d.revoked_at IS NULL \
           AND (g.grantee_device_id IS NULL OR (gd.id IS NOT NULL AND gd.revoked_at IS NULL))"
    )
    .select_as::<i64>()
    .await
}

/// Participants related to `user_id` through any active grant on an active (non-stopped) session
/// hosted by an active (non-revoked) device, in either direction, plus co-members of active
/// share-scoped `group_chat = TRUE` sessions (never strangers, never pre-update or targeted
/// `shares.group_chat = FALSE` pairs).
pub async fn related_user_ids(user_id: i64) -> laravel::Result<Vec<i64>> {
    let now = now_ms();
    db::query!(
        "SELECT DISTINCT d.user_id FROM grants g JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id \
         LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
         WHERE g.grantee_user_id = {user_id} \
           AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND s.stopped_at IS NULL AND d.revoked_at IS NULL \
           AND (g.grantee_device_id IS NULL OR (gd.id IS NOT NULL AND gd.revoked_at IS NULL)) \
         UNION SELECT DISTINCT g.grantee_user_id FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id JOIN devices d ON d.id = s.device_id \
         LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
         WHERE d.user_id = {user_id} AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND s.stopped_at IS NULL AND d.revoked_at IS NULL \
           AND (g.grantee_device_id IS NULL OR (gd.id IS NOT NULL AND gd.revoked_at IS NULL)) \
         UNION SELECT DISTINCT g_peer.grantee_user_id FROM grants g_self \
         JOIN shares sh_self ON sh_self.id = g_self.share_id AND sh_self.group_chat = TRUE \
         JOIN shared_sessions s ON s.id = g_self.shared_session_id \
         JOIN devices d ON d.id = s.device_id \
         JOIN grants g_peer ON g_peer.shared_session_id = s.id \
         JOIN shares sh_peer ON sh_peer.id = g_peer.share_id AND sh_peer.group_chat = TRUE \
         LEFT JOIN devices d_self ON d_self.public_id = g_self.grantee_device_id \
         LEFT JOIN devices d_peer ON d_peer.public_id = g_peer.grantee_device_id \
         WHERE g_self.grantee_user_id = {user_id} AND g_self.revoked_at IS NULL AND g_self.expires_at > {now} \
           AND g_peer.revoked_at IS NULL AND g_peer.expires_at > {now} \
           AND g_peer.grantee_user_id <> {user_id} \
           AND s.group_chat = TRUE AND s.stopped_at IS NULL AND d.revoked_at IS NULL \
           AND (g_self.grantee_device_id IS NULL OR (d_self.id IS NOT NULL AND d_self.revoked_at IS NULL)) \
           AND (g_peer.grantee_device_id IS NULL OR (d_peer.id IS NOT NULL AND d_peer.revoked_at IS NULL))"
    )
    .select_as::<i64>()
    .await
}

/// Participants with whom `user_id` has ever shared a grant (active or historical), or temporally
/// overlapping co-members on a share-scoped `group_chat = TRUE` session, used solely to resolve
/// peer display names on the viewer's own historical activity log without allowing fabricated
/// references to unrelated accounts or post-removal joiners.
pub async fn historical_grant_peer_ids(user_id: i64) -> laravel::Result<Vec<i64>> {
    db::query!(
        "SELECT DISTINCT d.user_id FROM grants g JOIN shared_sessions s ON s.id = g.shared_session_id \
         JOIN devices d ON d.id = s.device_id WHERE g.grantee_user_id = {user_id} \
         UNION SELECT DISTINCT g.grantee_user_id FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id JOIN devices d ON d.id = s.device_id \
         WHERE d.user_id = {user_id} \
         UNION SELECT DISTINCT g_peer.grantee_user_id FROM grants g_self \
         JOIN shares sh_self ON sh_self.id = g_self.share_id AND sh_self.group_chat = TRUE \
         JOIN shared_sessions s ON s.id = g_self.shared_session_id \
         LEFT JOIN shared_sessions gs ON gs.public_id = g_self.grantee_shared_session_id \
         JOIN grants g_peer ON g_peer.shared_session_id = s.id \
         JOIN shares sh_peer ON sh_peer.id = g_peer.share_id AND sh_peer.group_chat = TRUE \
         WHERE g_self.grantee_user_id = {user_id} AND g_peer.grantee_user_id <> {user_id} \
           AND s.group_chat = TRUE \
           AND g_peer.created_at <= COALESCE(g_self.revoked_at, gs.stopped_at, g_self.expires_at) \
           AND (gs.stopped_at IS NULL OR g_peer.created_at <= gs.stopped_at) \
           AND COALESCE(g_peer.revoked_at, g_peer.expires_at) >= g_self.created_at"
    )
    .select_as::<i64>()
    .await
}
