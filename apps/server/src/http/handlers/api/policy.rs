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

/// The payload of a `SetSessionActionPolicy` request. `from`/`to` mirror `WidenAnsweringMode`;
/// `action_policy` mirrors `UpdateSessionActionPolicyRequest` (`None` inherits the account
/// default). `effective_from`/`effective_to` say what actually governs the session.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct SessionActionPolicyPayload {
    pub session: SharedSessionId,
    pub from: Option<ActionPolicy>,
    pub to: Option<ActionPolicy>,
    pub action_policy: Option<ActionPolicy>,
    pub effective_from: ActionPolicy,
    pub effective_to: ActionPolicy,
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
/// session's device.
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
    let (session, device_pk) = owned_session(user_id, session_public_id).await?;
    let current = session.action_policy()?;
    let account = users::get_settings(user_id)
        .await?
        .allow_own_computer_actions;
    match classify_policy_change(current, requested, account) {
        PolicyChange::Unchanged => Ok(PolicyOutcome::Unchanged),
        PolicyChange::Apply => {
            shares::set_session_action_policy(session.id, requested).await?;
            settings::expire_pending_for_session_kinds(session.id, &ACTION_POLICY_KINDS).await?;
            notify_device(hub, device_pk, "sessions").await;
            Ok(PolicyOutcome::Applied)
        }
        PolicyChange::Widen => {
            let payload = serde_json::to_value(SessionActionPolicyPayload {
                session: session.session_id()?,
                from: current,
                to: requested,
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
            notify_device(hub, device_pk, "setting_requests").await;
            Ok(PolicyOutcome::Requested)
        }
    }
}

/// Writes the account-wide flag, supersedes any pending `EnableOwnComputerActions` request on
/// every device, and tells every device of the participant.
async fn apply_account_action_policy(hub: &Hub, user_id: i64, allow: bool) -> laravel::Result<()> {
    users::set_allow_own_computer_actions(user_id, allow).await?;
    settings::expire_pending_account_requests(
        user_id,
        SettingRequestKind::EnableOwnComputerActions,
    )
    .await?;
    notify_user(hub, user_id, SETTINGS_CHANGED).await
}

/// Applies a dashboard change of "Actions from my other computers": turning it off applies at
/// once; turning it on queues one `EnableOwnComputerActions` request on every active device of
/// the participant (whichever computer the human is at confirms it; the others expire).
///
/// # Errors
///
/// `409` when turning it on and the participant has no active device to confirm on.
pub async fn change_account_action_policy(
    hub: &Hub,
    user_id: i64,
    requested: bool,
) -> laravel::Result<PolicyOutcome> {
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
                notify_user(hub, user_id, "setting_requests").await?;
                return Ok(PolicyOutcome::Withdrawn);
            }
            Ok(PolicyOutcome::Unchanged)
        }
        ModeChange::Tighten => {
            apply_account_action_policy(hub, user_id, false).await?;
            Ok(PolicyOutcome::Applied)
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
            for device in &targets {
                settings::queue(
                    user_id,
                    device.id,
                    None,
                    SettingRequestKind::EnableOwnComputerActions,
                    &payload,
                )
                .await?;
                notify_device(hub, device.id, "setting_requests").await;
            }
            Ok(PolicyOutcome::Requested)
        }
    }
}

/// Applies an accepted action-policy setting request (called from the ack handler after the
/// request was atomically decided). Other kinds are ignored here.
pub async fn apply_accepted(hub: &Hub, row: &SettingRequestRow) -> laravel::Result<()> {
    match row.kind()? {
        SettingRequestKind::EnableOwnComputerActions => {
            let payload: AccountActionPolicyPayload = serde_json::from_str(&row.payload_json)
                .map_err(|_| laravel::abort_with(500, "malformed account policy payload"))?;
            apply_account_action_policy(hub, row.user_id, payload.allow_own_computer_actions).await
        }
        SettingRequestKind::SetSessionActionPolicy => {
            let payload: SessionActionPolicyPayload = serde_json::from_str(&row.payload_json)
                .map_err(|_| laravel::abort_with(500, "malformed session policy payload"))?;
            if let Some(session) = row.shared_session_id {
                shares::set_session_action_policy(session, payload.to).await?;
            }
            Ok(())
        }
        SettingRequestKind::WidenAnsweringMode | SettingRequestKind::AllowIntent => Ok(()),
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
    let session = shares::find_session_by_public_id(&id)
        .await?
        .filter(|session| session.device_id == me.device_pk())
        .ok_or_else(|| laravel::abort(404))?;
    if session.stopped_at.is_some() {
        return Err(laravel::abort_with(409, "that shared session has stopped"));
    }
    shares::set_session_action_policy(session.id, body.action_policy).await?;
    settings::expire_pending_for_session_kinds(session.id, &ACTION_POLICY_KINDS).await?;
    notify_device(&hub, me.device_pk(), "sessions").await;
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
