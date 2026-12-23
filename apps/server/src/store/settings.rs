//! `setting_requests`: widening web changes waiting for one local confirmation (Law L8).

use std::collections::HashMap;

use agentchat_protocol::{AnsweringMode, DeviceId};
use agentchat_server_contract::{SettingRequestDto, SettingRequestKind, SettingRequestStatus};
use laravel::db;

use crate::domain::settings::parse_mode;
use crate::domain::{new_setting_request_id, now_ms, to_ts};

#[derive(Clone, Debug, db::FromRow)]
pub struct SettingRequestRow {
    pub id: i64,
    pub public_id: String,
    pub user_id: i64,
    pub device_id: i64,
    pub shared_session_id: Option<i64>,
    pub kind: String,
    pub payload_json: String,
    pub status: String,
    pub created_at: i64,
    pub decided_at: Option<i64>,
}

/// Kinds that widen a session's answering mode or intents (shown as `pending_widening_request`).
pub const MODE_KINDS: [SettingRequestKind; 2] = [
    SettingRequestKind::WidenAnsweringMode,
    SettingRequestKind::AllowIntent,
];

/// Kinds that widen a session's action policy (shown as `pending_action_policy_request`).
pub const ACTION_POLICY_KINDS: [SettingRequestKind; 1] =
    [SettingRequestKind::SetSessionActionPolicy];

fn enum_str<T: serde::Serialize>(value: T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn parse_enum<T: serde::de::DeserializeOwned>(raw: &str) -> laravel::Result<T> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned()))
        .map_err(|_| super::corrupt("setting request enum"))
}

impl SettingRequestRow {
    pub fn status(&self) -> laravel::Result<SettingRequestStatus> {
        parse_enum(&self.status)
    }

    pub fn kind(&self) -> laravel::Result<SettingRequestKind> {
        parse_enum(&self.kind)
    }

    pub fn dto(&self, device: DeviceId) -> laravel::Result<SettingRequestDto> {
        Ok(SettingRequestDto {
            id: self.public_id.clone(),
            device,
            kind: self.kind()?,
            payload: serde_json::from_str(&self.payload_json)
                .map_err(|_| super::corrupt("setting request payload"))?,
            status: self.status()?,
            created_at: to_ts(self.created_at),
        })
    }
}

/// Queues a widening request, superseding any still-pending request for the same session/kind.
pub async fn queue(
    user_id: i64,
    device_id: i64,
    shared_session_id: Option<i64>,
    kind: SettingRequestKind,
    payload: &serde_json::Value,
) -> laravel::Result<SettingRequestRow> {
    let kind = enum_str(kind);
    let pending = enum_str(SettingRequestStatus::Pending);
    let expired = enum_str(SettingRequestStatus::Expired);
    let now = now_ms();
    if let Some(session_id) = shared_session_id {
        db::query!(
            "UPDATE setting_requests SET status = {expired}, decided_at = {now} \
             WHERE device_id = {device_id} AND kind = {kind} AND status = {pending} \
             AND shared_session_id = {session_id}"
        )
        .update()
        .await?;
    } else {
        db::query!(
            "UPDATE setting_requests SET status = {expired}, decided_at = {now} \
             WHERE device_id = {device_id} AND kind = {kind} AND status = {pending} \
             AND shared_session_id IS NULL"
        )
        .update()
        .await?;
    }
    let public_id = new_setting_request_id()?;
    let payload = serde_json::to_string(payload)?;
    db::query!(
        "INSERT INTO setting_requests (public_id, user_id, device_id, shared_session_id, kind, \
         payload_json, status, created_at) VALUES ({public_id}, {user_id}, {device_id}, \
         {shared_session_id}, {kind}, {payload}, {pending}, {now})"
    )
    .insert()
    .await?;
    find_by_public_id(&public_id)
        .await?
        .ok_or_else(|| laravel::abort_with(500, "inserted setting request vanished"))
}

pub async fn find_by_public_id(public_id: &str) -> laravel::Result<Option<SettingRequestRow>> {
    db::query!(
        "SELECT id, public_id, user_id, device_id, shared_session_id, kind, payload_json, status, \
         created_at, decided_at FROM setting_requests WHERE public_id = {public_id}"
    )
    .select_one_as()
    .await
}

/// Locks a participant's row portably inside a transaction to serialize account-wide setting
/// mutations across SQLite and PostgreSQL.
pub async fn lock_user(user_id: i64) -> laravel::Result<()> {
    db::query!("UPDATE users SET created_at = created_at WHERE id = {user_id}")
        .update()
        .await?;
    Ok(())
}

/// Locks a shared session's row portably inside a transaction to serialize per-session setting
/// mutations, stops, and ACKs across SQLite and PostgreSQL.
pub async fn lock_session(session_id: i64) -> laravel::Result<()> {
    db::query!("UPDATE shared_sessions SET created_at = created_at WHERE id = {session_id}")
        .update()
        .await?;
    Ok(())
}

/// Pending requests addressed to one device (excluding requests targeting stopped sessions).
pub async fn pending_for_device(device_id: i64) -> laravel::Result<Vec<SettingRequestRow>> {
    let pending = enum_str(SettingRequestStatus::Pending);
    db::query!(
        "SELECT sr.id, sr.public_id, sr.user_id, sr.device_id, sr.shared_session_id, sr.kind, \
         sr.payload_json, sr.status, sr.created_at, sr.decided_at \
         FROM setting_requests sr \
         LEFT JOIN shared_sessions s ON s.id = sr.shared_session_id \
         WHERE sr.device_id = {device_id} AND sr.status = {pending} \
           AND (sr.shared_session_id IS NULL OR s.stopped_at IS NULL) \
         ORDER BY sr.id"
    )
    .select_as()
    .await
}

/// The pending widening request for a session, if any (shown on the sessions page).
pub async fn pending_for_session(
    shared_session_id: i64,
) -> laravel::Result<Option<SettingRequestRow>> {
    let pending = enum_str(SettingRequestStatus::Pending);
    db::query!(
        "SELECT id, public_id, user_id, device_id, shared_session_id, kind, payload_json, status, \
         created_at, decided_at FROM setting_requests WHERE shared_session_id = {shared_session_id} \
         AND status = {pending} ORDER BY id DESC LIMIT 1"
    )
    .select_one_as()
    .await
}

/// The latest pending request of one of `kinds` for each session in `shared_session_ids`, in one
/// query.
pub async fn pending_for_sessions(
    shared_session_ids: &[i64],
    kinds: &[SettingRequestKind],
) -> laravel::Result<HashMap<i64, SettingRequestRow>> {
    if shared_session_ids.is_empty() || kinds.is_empty() {
        return Ok(HashMap::new());
    }
    let pending = enum_str(SettingRequestStatus::Pending);
    let kinds: Vec<String> = kinds.iter().copied().map(enum_str).collect();
    let rows = db::query!(
        "SELECT id, public_id, user_id, device_id, shared_session_id, kind, payload_json, status, \
         created_at, decided_at FROM setting_requests \
         WHERE shared_session_id IN ({...shared_session_ids}) AND kind IN ({...kinds}) \
         AND status = {pending} ORDER BY id ASC"
    )
    .select_as::<SettingRequestRow>()
    .await?;
    let mut map = HashMap::new();
    for row in rows {
        if let Some(session_id) = row.shared_session_id {
            map.insert(session_id, row);
        }
    }
    Ok(map)
}

/// The latest pending account-wide request of `kind` for a participant (any of their devices).
pub async fn pending_account_request(
    user_id: i64,
    kind: SettingRequestKind,
) -> laravel::Result<Option<SettingRequestRow>> {
    let pending = enum_str(SettingRequestStatus::Pending);
    let kind = enum_str(kind);
    db::query!(
        "SELECT id, public_id, user_id, device_id, shared_session_id, kind, payload_json, status, \
         created_at, decided_at FROM setting_requests WHERE user_id = {user_id} \
         AND kind = {kind} AND shared_session_id IS NULL AND status = {pending} \
         ORDER BY id DESC LIMIT 1"
    )
    .select_one_as()
    .await
}

/// Pending requests waiting for this participant's local confirmation (excluding stopped sessions).
/// Account-wide requests are fanned out to every device but count once.
pub async fn count_pending_for_user(user_id: i64) -> laravel::Result<i64> {
    let pending = enum_str(SettingRequestStatus::Pending);
    let per_session = db::query!(
        "SELECT COUNT(*) FROM setting_requests sr \
         JOIN shared_sessions s ON s.id = sr.shared_session_id \
         WHERE sr.user_id = {user_id} AND sr.status = {pending} AND s.stopped_at IS NULL"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    let account_kinds = db::query!(
        "SELECT COUNT(DISTINCT kind) FROM setting_requests WHERE user_id = {user_id} \
         AND status = {pending} AND shared_session_id IS NULL"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0);
    Ok(per_session.saturating_add(account_kinds))
}

/// Records the local human's decision; `false` if the request was no longer pending.
pub async fn decide(id: i64, accepted: bool) -> laravel::Result<bool> {
    let status = enum_str(if accepted {
        SettingRequestStatus::Accepted
    } else {
        SettingRequestStatus::Declined
    });
    let pending = enum_str(SettingRequestStatus::Pending);
    let now = now_ms();
    let changed = db::query!(
        "UPDATE setting_requests SET status = {status}, decided_at = {now} WHERE id = {id} \
         AND status = {pending}"
    )
    .update()
    .await?;
    Ok(changed == 1)
}

/// Supersedes a pending widening request because the user tightened or stopped the same session.
pub async fn expire_pending_for_session(shared_session_id: i64) -> laravel::Result<()> {
    let pending = enum_str(SettingRequestStatus::Pending);
    let expired = enum_str(SettingRequestStatus::Expired);
    let now = now_ms();
    db::query!(
        "UPDATE setting_requests SET status = {expired}, decided_at = {now} \
         WHERE shared_session_id = {shared_session_id} AND status = {pending}"
    )
    .update()
    .await?;
    Ok(())
}

/// Supersedes pending widening requests for a batch of stopped/retired sessions.
pub async fn expire_pending_for_sessions(shared_session_ids: &[i64]) -> laravel::Result<()> {
    if shared_session_ids.is_empty() {
        return Ok(());
    }
    let pending = enum_str(SettingRequestStatus::Pending);
    let expired = enum_str(SettingRequestStatus::Expired);
    let now = now_ms();
    db::query!(
        "UPDATE setting_requests SET status = {expired}, decided_at = {now} \
         WHERE shared_session_id IN ({...shared_session_ids}) AND status = {pending}"
    )
    .update()
    .await?;
    Ok(())
}

/// Supersedes pending requests of `kinds` for one session (a tightening of that dial).
pub async fn expire_pending_for_session_kinds(
    shared_session_id: i64,
    kinds: &[SettingRequestKind],
) -> laravel::Result<()> {
    if kinds.is_empty() {
        return Ok(());
    }
    let pending = enum_str(SettingRequestStatus::Pending);
    let expired = enum_str(SettingRequestStatus::Expired);
    let kinds: Vec<String> = kinds.iter().copied().map(enum_str).collect();
    let now = now_ms();
    db::query!(
        "UPDATE setting_requests SET status = {expired}, decided_at = {now} \
         WHERE shared_session_id = {shared_session_id} AND kind IN ({...kinds}) \
         AND status = {pending}"
    )
    .update()
    .await?;
    Ok(())
}

/// Supersedes a participant's pending account-wide requests of `kind` on every device (another
/// device decided, or the web tightened the same setting).
pub async fn expire_pending_account_requests(
    user_id: i64,
    kind: SettingRequestKind,
) -> laravel::Result<()> {
    let pending = enum_str(SettingRequestStatus::Pending);
    let expired = enum_str(SettingRequestStatus::Expired);
    let kind = enum_str(kind);
    let now = now_ms();
    db::query!(
        "UPDATE setting_requests SET status = {expired}, decided_at = {now} \
         WHERE user_id = {user_id} AND kind = {kind} AND shared_session_id IS NULL \
         AND status = {pending}"
    )
    .update()
    .await?;
    Ok(())
}

/// Expires any pending widening requests addressed to a revoked device.
pub async fn expire_pending_for_device(device_id: i64) -> laravel::Result<()> {
    let pending = enum_str(SettingRequestStatus::Pending);
    let expired = enum_str(SettingRequestStatus::Expired);
    let now = now_ms();
    db::query!(
        "UPDATE setting_requests SET status = {expired}, decided_at = {now} \
         WHERE device_id = {device_id} AND status = {pending}"
    )
    .update()
    .await?;
    Ok(())
}

/// Resolves (marks `expired` with `decided_at`) any pending `widen_answering_mode` requests for
/// `shared_session_id` whose target answering mode is already satisfied by `synced_mode`
/// (`requested_to <= synced_mode`). Returns the number of requests resolved.
pub async fn resolve_satisfied_mode_requests(
    shared_session_id: i64,
    synced_mode: AnsweringMode,
) -> laravel::Result<u64> {
    let pending = enum_str(SettingRequestStatus::Pending);
    let kind = enum_str(SettingRequestKind::WidenAnsweringMode);
    let rows = db::query!(
        "SELECT id, public_id, user_id, device_id, shared_session_id, kind, payload_json, status, \
         created_at, decided_at FROM setting_requests \
         WHERE shared_session_id = {shared_session_id} AND kind = {kind} AND status = {pending}"
    )
    .select_as::<SettingRequestRow>()
    .await?;
    let mut satisfied_ids = Vec::new();
    for row in rows {
        let target = serde_json::from_str::<serde_json::Value>(&row.payload_json)
            .ok()
            .and_then(|v| v.get("to").and_then(|t| t.as_str()).and_then(parse_mode));
        if target.is_some_and(|requested| requested <= synced_mode) {
            satisfied_ids.push(row.id);
        }
    }
    if satisfied_ids.is_empty() {
        return Ok(0);
    }
    let expired = enum_str(SettingRequestStatus::Expired);
    let now = now_ms();
    let changed = db::query!(
        "UPDATE setting_requests SET status = {expired}, decided_at = {now} \
         WHERE id IN ({...satisfied_ids}) AND status = {pending}"
    )
    .update()
    .await?;
    Ok(changed)
}
