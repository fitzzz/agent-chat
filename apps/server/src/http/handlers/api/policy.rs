//! Dial 2, "Actions without asking" (ICR `AUTO-LIVE-001`): the account-wide "Actions from my
//! other computers" default (`user_settings.allow_own_computer_actions`, OFF by default) and the
//! optional per-session override (`shared_sessions.action_policy`).
//!
//! Law L8 holds on both: a web change that tightens applies immediately and is pushed to the
//! devices; a web change that widens is never applied by the server. It queues a
//! `EnableOwnComputerActions` / `SetSessionActionPolicy` setting request, and only the local human's
//! `POST /api/v1/setting-requests/{id}/ack {accepted: true}` applies it. The device API writes
//! directly because the owning device is the local authority (its daemon refuses these calls from
//! agents, Law L9).

use agentchat_protocol::{ActionPolicy, SharedSessionId};
use agentchat_server_contract::{
    SettingRequestKind, UpdateAccountActionPolicyRequest, UpdateSessionActionPolicyRequest,
    UserSettingsDto,
};
use laravel::auth::Authenticated;
use laravel::container::Inject;
use laravel::http::NoContent;
use laravel::prelude::*;
use serde::{Deserialize, Serialize};

use crate::domain::settings::{
    ModeChange, PolicyChange, classify_account_change, classify_policy_change,
    effective_action_policy,
};
use crate::http::extract::ApiJson;
use crate::http::guards::DeviceUser;
use crate::http::support::{notify_device, notify_user};
use crate::relay::hub::Hub;
use crate::store::settings::{ACTION_POLICY_KINDS, SettingRequestRow};
use crate::store::shares::SessionRow;
use crate::store::{devices, settings, shares, users};

/// The `Changed { what }` signal devices receive when account-wide settings change.
pub const SETTINGS_CHANGED: &str = "settings";

/// The payload of a `SetSessionActionPolicy` request.
///
/// Uses a single canonical `action_policy` field (`None` inherits the account default) so the
/// engine's serde deserializer (`#[serde(alias = "policy", alias = "to", default)]`) never fails
/// with a duplicate-field error. Legacy queued rows carrying `to` (or matching `to` + `action_policy`)
/// are still accepted when decoding on the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionActionPolicyPayload {
    pub session: SharedSessionId,
    pub from: Option<ActionPolicy>,
    pub action_policy: Option<ActionPolicy>,
    pub effective_from: ActionPolicy,
    pub effective_to: ActionPolicy,
}

/// Decodes the requested per-session action policy from a `SetSessionActionPolicy` payload JSON,
/// accepting canonical (`action_policy` only), legacy (`to` only), and dual-key payloads only when
/// both keys agree (including explicit `null` for inheritance).
pub(crate) fn decode_session_action_policy(raw: &str) -> laravel::Result<Option<ActionPolicy>> {
    let value: serde_json::Value = serde_json::from_str(raw)
        .map_err(|_| laravel::abort_with(500, "malformed session policy payload"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| laravel::abort_with(500, "malformed session policy payload"))?;
    let parse_opt = |v: &serde_json::Value| -> laravel::Result<Option<ActionPolicy>> {
        if v.is_null() {
            Ok(None)
        } else {
            serde_json::from_value::<ActionPolicy>(v.clone())
                .map(Some)
                .map_err(|_| laravel::abort_with(500, "malformed session policy payload"))
        }
    };
    match (obj.get("action_policy"), obj.get("to")) {
        (Some(ap), Some(to)) => {
            let ap = parse_opt(ap)?;
            let to = parse_opt(to)?;
            if ap != to {
                return Err(laravel::abort_with(
                    500,
                    "conflicting action_policy and to fields in payload",
                ));
            }
            Ok(ap)
        }
        (Some(ap), None) => parse_opt(ap),
        (None, Some(to)) => parse_opt(to),
        (None, None) => Err(laravel::abort_with(
            500,
            "missing action_policy in session policy payload",
        )),
    }
}

/// The payload of an `EnableOwnComputerActions` request (mirrors
/// `UpdateAccountActionPolicyRequest`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct AccountActionPolicyPayload {
    pub allow_own_computer_actions: bool,
}

/// The outcome of a web action-policy change (Law L8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyOutcome {
    Unchanged,
    /// Applied immediately and pushed to the devices.
    Applied,
    /// Queued as a setting request for one local confirmation.
    Requested,
    /// A pending confirmation request was withdrawn before anyone accepted it.
    Withdrawn,
}

/// The user-facing flash message for an outcome.
#[must_use]
pub const fn outcome_status(outcome: PolicyOutcome) -> &'static str {
    match outcome {
        PolicyOutcome::Unchanged => "Nothing changed.",
        PolicyOutcome::Applied => "Applied. Your computers pick it up right away.",
        PolicyOutcome::Requested => "Sent to your computer. Confirm it there to turn it on.",
        PolicyOutcome::Withdrawn => "Request withdrawn. It stays off.",
    }
}

/// Finds a live session hosted on one of `user_id`'s devices.
async fn owned_session(
    user_id: i64,
    session_public_id: &str,
) -> laravel::Result<(SessionRow, i64)> {
    let session = shares::find_session_by_public_id(session_public_id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    let device = devices::find(session.device_id)
        .await?
        .filter(|device| device.user_id == user_id)
        .ok_or_else(|| laravel::abort(404))?;
    if session.stopped_at.is_some() {
        return Err(laravel::abort_with(409, "that session is no longer shared"));
    }
    Ok((session, device.id))
}

/// Applies a dashboard per-session action-policy change for a session owned by `user_id`:
/// tighten immediately, widen only through a `SetSessionActionPolicy` confirmation on the
/// session's device. Serialized under `users` + `shared_sessions` locks in one transaction.
///
/// # Errors
///
/// `404` when the session does not belong to the participant, `409` once it stopped.
pub async fn change_session_action_policy(
    hub: &Hub,
    user_id: i64,
    session_public_id: &str,
    requested: Option<ActionPolicy>,
) -> laravel::Result<PolicyOutcome> {
    let (session_ref, device_pk) = owned_session(user_id, session_public_id).await?;
    let session_pk = session_ref.id;
    let outcome = laravel::db::transaction(async |_tx| {
        // Lock user then session in consistent order so concurrent account/session updates and
        // ACKs serialize cleanly.
        settings::lock_user(user_id).await?;
        settings::lock_session(session_pk).await?;
        let session = shares::find_session(session_pk)
            .await?
            .ok_or_else(|| laravel::abort(404))?;
        if session.stopped_at.is_some() {
            return Err(laravel::abort_with(409, "that session is no longer shared"));
        }
        let current = session.action_policy()?;
        let account = users::get_settings(user_id)
            .await?
            .allow_own_computer_actions;
        match classify_policy_change(current, requested, account) {
            PolicyChange::Unchanged => Ok(PolicyOutcome::Unchanged),
            PolicyChange::Apply => {
                if !shares::set_session_action_policy(session.id, requested).await? {
                    return Err(laravel::abort_with(409, "that session is no longer shared"));
                }
                settings::expire_pending_for_session_kinds(session.id, &ACTION_POLICY_KINDS)
                    .await?;
                Ok(PolicyOutcome::Applied)
            }
            PolicyChange::Widen => {
                let payload = serde_json::to_value(SessionActionPolicyPayload {
                    session: session.session_id()?,
                    from: current,
                    action_policy: requested,
                    effective_from: effective_action_policy(current, account),
                    effective_to: effective_action_policy(requested, account),
                })?;
                settings::queue(
                    user_id,
                    device_pk,
                    Some(session.id),
                    SettingRequestKind::SetSessionActionPolicy,
                    &payload,
                )
                .await?;
                Ok(PolicyOutcome::Requested)
            }
        }
    })
    .await?;

    match outcome {
        PolicyOutcome::Applied => notify_device(hub, device_pk, "sessions").await,
        PolicyOutcome::Requested => notify_device(hub, device_pk, "setting_requests").await,
        PolicyOutcome::Unchanged | PolicyOutcome::Withdrawn => {}
    }
    Ok(outcome)
}

/// Writes the account-wide flag and supersedes pending `EnableOwnComputerActions` requests inside
/// an already-open transaction holding `lock_user(user_id)`.
pub(crate) async fn apply_account_action_policy_in_tx(
    user_id: i64,
    allow: bool,
) -> laravel::Result<()> {
    users::set_allow_own_computer_actions(user_id, allow).await?;
    settings::expire_pending_account_requests(
        user_id,
        SettingRequestKind::EnableOwnComputerActions,
    )
    .await
}

/// Writes the account-wide flag, supersedes any pending `EnableOwnComputerActions` request on
/// every device atomically, and tells every device of the participant after commit.
async fn apply_account_action_policy(hub: &Hub, user_id: i64, allow: bool) -> laravel::Result<()> {
    laravel::db::transaction(async |_tx| {
        settings::lock_user(user_id).await?;
        apply_account_action_policy_in_tx(user_id, allow).await
    })
    .await?;
    notify_user(hub, user_id, SETTINGS_CHANGED).await
}

/// Applies a dashboard change of "Actions from my other computers": turning it off applies at
/// once; turning it on atomically queues one `EnableOwnComputerActions` request on every active
/// device of the participant (whichever computer the human is at confirms it; the others expire).
///
/// # Errors
///
/// `409` when turning it on and the participant has no active device to confirm on.
pub async fn change_account_action_policy(
    hub: &Hub,
    user_id: i64,
    requested: bool,
) -> laravel::Result<PolicyOutcome> {
    let (outcome, notify_devices) = laravel::db::transaction(async |_tx| {
        settings::lock_user(user_id).await?;
        let current = users::get_settings(user_id)
            .await?
            .allow_own_computer_actions;
        match classify_account_change(current, requested) {
            ModeChange::Unchanged => {
                let kind = SettingRequestKind::EnableOwnComputerActions;
                if !requested
                    && settings::pending_account_request(user_id, kind)
                        .await?
                        .is_some()
                {
                    // Turning it off while a confirmation is pending withdraws the request.
                    settings::expire_pending_account_requests(user_id, kind).await?;
                    return Ok((PolicyOutcome::Withdrawn, Vec::new()));
                }
                Ok((PolicyOutcome::Unchanged, Vec::new()))
            }
            ModeChange::Tighten => {
                apply_account_action_policy_in_tx(user_id, false).await?;
                Ok((PolicyOutcome::Applied, Vec::new()))
            }
            ModeChange::Widen => {
                let targets = devices::for_user(user_id, false).await?;
                if targets.is_empty() {
                    return Err(laravel::abort_with(
                        409,
                        "link a computer first: turning this on needs one confirmation there",
                    ));
                }
                let payload = serde_json::to_value(AccountActionPolicyPayload {
                    allow_own_computer_actions: true,
                })?;
                // Supersede any stale pending copies across all devices before fanning out.
                settings::expire_pending_account_requests(
                    user_id,
                    SettingRequestKind::EnableOwnComputerActions,
                )
                .await?;
                let mut device_ids = Vec::with_capacity(targets.len());
                for device in &targets {
                    settings::queue(
                        user_id,
                        device.id,
                        None,
                        SettingRequestKind::EnableOwnComputerActions,
                        &payload,
                    )
                    .await?;
                    device_ids.push(device.id);
                }
                Ok((PolicyOutcome::Requested, device_ids))
            }
        }
    })
    .await?;

    match outcome {
        PolicyOutcome::Applied => notify_user(hub, user_id, SETTINGS_CHANGED).await?,
        PolicyOutcome::Withdrawn => notify_user(hub, user_id, "setting_requests").await?,
        PolicyOutcome::Requested => {
            for device_id in notify_devices {
                notify_device(hub, device_id, "setting_requests").await;
            }
        }
        PolicyOutcome::Unchanged => {}
    }
    Ok(outcome)
}

/// Applies an accepted action-policy setting request inside the caller's atomic ACK transaction.
/// Returns `Ok(false)` when a target session is no longer active.
pub(crate) async fn apply_accepted_in_tx(row: &SettingRequestRow) -> laravel::Result<bool> {
    match row.kind()? {
        SettingRequestKind::EnableOwnComputerActions => {
            let payload: AccountActionPolicyPayload = serde_json::from_str(&row.payload_json)
                .map_err(|_| laravel::abort_with(500, "malformed account policy payload"))?;
            apply_account_action_policy_in_tx(row.user_id, payload.allow_own_computer_actions)
                .await?;
            Ok(true)
        }
        SettingRequestKind::SetSessionActionPolicy => {
            let requested = decode_session_action_policy(&row.payload_json)?;
            if let Some(session) = row.shared_session_id {
                return shares::set_session_action_policy(session, requested).await;
            }
            Ok(false)
        }
        SettingRequestKind::WidenAnsweringMode | SettingRequestKind::AllowIntent => Ok(true),
    }
}

/// `PUT /api/v1/sessions/{id}/action-policy`: the owning device pushes its locally confirmed
/// per-session override (`null` inherits the account default).
pub async fn set_session_action_policy(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    Params(id): Params<String>,
    ApiJson(body): ApiJson<UpdateSessionActionPolicyRequest>,
) -> laravel::Result<NoContent> {
    let session_ref = shares::find_session_by_public_id(&id)
        .await?
        .filter(|session| session.device_id == me.device_pk())
        .ok_or_else(|| laravel::abort(404))?;
    let session_pk = session_ref.id;
    let device_pk = me.device_pk();
    let requested = body.action_policy;
    laravel::db::transaction(async |_tx| {
        settings::lock_session(session_pk).await?;
        let session = shares::find_session(session_pk)
            .await?
            .filter(|s| s.device_id == device_pk)
            .ok_or_else(|| laravel::abort(404))?;
        if session.stopped_at.is_some() {
            return Err(laravel::abort_with(409, "that shared session has stopped"));
        }
        if !shares::set_session_action_policy(session.id, requested).await? {
            return Err(laravel::abort_with(409, "that shared session has stopped"));
        }
        settings::expire_pending_for_session_kinds(session.id, &ACTION_POLICY_KINDS).await
    })
    .await?;
    notify_device(&hub, device_pk, "sessions").await;
    Ok(NoContent)
}

/// `PUT /api/v1/settings/action-policy`: a device pushes the account-wide flag its local human
/// confirmed (or turned off).
pub async fn set_account_action_policy(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    ApiJson(body): ApiJson<UpdateAccountActionPolicyRequest>,
) -> laravel::Result<NoContent> {
    apply_account_action_policy(&hub, me.user_pk(), body.allow_own_computer_actions).await?;
    Ok(NoContent)
}

/// `GET /api/v1/settings`: the participant's account-wide settings.
pub async fn settings(
    Authenticated(me): Authenticated<DeviceUser>,
) -> laravel::Result<Json<UserSettingsDto>> {
    Ok(Json(users::get_settings(me.user_pk()).await?.dto()))
}
