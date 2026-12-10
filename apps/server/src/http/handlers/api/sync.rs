//! Device-side mirrors of server state: shared sessions, pending setting requests (Law L8),
//! content-free activity, and the signed connector compat feed.

use agentchat_protocol::{AnsweringMode, B64};
use agentchat_server_contract::web::ManagedSessionDto;
use agentchat_server_contract::{
    ActivityEventDto, SettingRequestAckRequest, SettingRequestDto, SettingRequestKind,
    SignedConnectorFeedDto, UpdateSessionModeRequest,
};
use laravel::auth::Authenticated;
use laravel::container::Inject;
use laravel::http::NoContent;
use laravel::prelude::*;
use serde::Deserialize;

use crate::config::ServerSettings;
use crate::domain::settings::{DEFAULT_ALLOW_OWN_COMPUTER_ACTIONS, effective_action_policy};
use crate::http::extract::ApiJson;
use crate::http::guards::DeviceUser;
use crate::http::handlers::api::policy;
use crate::http::support::{notify_device, notify_user};
use crate::relay::hub::Hub;
use crate::store::settings::{ACTION_POLICY_KINDS, MODE_KINDS};
use crate::store::shares::SessionRow;
use crate::store::{activity, devices, settings, shares, users};

/// The payload of a `WidenAnsweringMode` request.
#[derive(Debug, Deserialize, serde::Serialize)]
pub struct WidenModePayload {
    pub session: agentchat_protocol::SharedSessionId,
    pub from: AnsweringMode,
    pub to: AnsweringMode,
}

/// Builds the dashboard/API views of a batch of shared sessions in constant query count
/// (batching device metadata, pending setting requests, and active grant counts).
pub async fn managed_sessions(sessions: &[SessionRow]) -> laravel::Result<Vec<ManagedSessionDto>> {
    if sessions.is_empty() {
        return Ok(Vec::new());
    }
    let mut device_ids: Vec<i64> = sessions.iter().map(|s| s.device_id).collect();
    device_ids.sort_unstable();
    device_ids.dedup();
    let session_ids: Vec<i64> = sessions.iter().map(|s| s.id).collect();

    let session_public_ids: Vec<String> = sessions.iter().map(|s| s.public_id.clone()).collect();

    let devices_by_id = devices::find_many(&device_ids).await?;
    let pending_by_session = settings::pending_for_sessions(&session_ids, &MODE_KINDS).await?;
    let pending_policy_by_session =
        settings::pending_for_sessions(&session_ids, &ACTION_POLICY_KINDS).await?;
    let grant_counts = shares::active_grant_counts(&session_ids).await?;
    let paired_counts = shares::paired_grant_counts(&session_public_ids).await?;
    let mut user_ids: Vec<i64> = devices_by_id.values().map(|d| d.user_id).collect();
    user_ids.sort_unstable();
    user_ids.dedup();
    let account_defaults = users::allow_own_computer_actions_for(&user_ids).await?;

    let mut out = Vec::with_capacity(sessions.len());
    for session in sessions {
        let device = devices_by_id
            .get(&session.device_id)
            .ok_or_else(|| laravel::abort_with(500, "session device vanished"))?;
        let device_id = device.device_id()?;
        let pending = match pending_by_session.get(&session.id) {
            Some(row) => Some(row.dto(device_id.clone())?),
            None => None,
        };
        let pending_policy = match pending_policy_by_session.get(&session.id) {
            Some(row) => Some(row.dto(device_id.clone())?),
            None => None,
        };
        let grants = grant_counts
            .get(&session.id)
            .copied()
            .unwrap_or(0)
            .saturating_add(paired_counts.get(&session.public_id).copied().unwrap_or(0));
        let active_grants = u32::try_from(grants).unwrap_or(u32::MAX);
        let action_policy = session.action_policy()?;
        let account_default = account_defaults
            .get(&device.user_id)
            .copied()
            .unwrap_or(DEFAULT_ALLOW_OWN_COMPUTER_ACTIONS);
        out.push(ManagedSessionDto {
            id: session.session_id()?,
            device_id,
            device_name: device.name.clone(),
            title: session.title.clone(),
            runs_in: session.runs_in.clone(),
            answering_mode: session.mode()?,
            wakes_by_itself: session.wakes_by_itself,
            active_grants,
            pending_widening_request: pending,
            action_policy,
            effective_action_policy: effective_action_policy(action_policy, account_default),
            role: session.role().to_owned(),
            pending_action_policy_request: pending_policy,
        });
    }
    Ok(out)
}

/// `GET /api/v1/sessions`: this device's shared sessions with their server-side mode (a web
/// tightening shows up here immediately; the device applies it without asking).
pub async fn sessions(
    Authenticated(me): Authenticated<DeviceUser>,
) -> laravel::Result<Json<Vec<ManagedSessionDto>>> {
    let active: Vec<SessionRow> = shares::sessions_for_device(me.device_pk())
        .await?
        .into_iter()
        .filter(|session| session.stopped_at.is_none())
        .collect();
    Ok(Json(managed_sessions(&active).await?))
}

/// `PUT /api/v1/sessions/{id}/mode`: the owning local device pushes an authoritative answering
/// mode change (Law L8: local human authority lives on the owning device).
pub async fn set_session_mode(
    Authenticated(me): Authenticated<DeviceUser>,
    Params(id): Params<String>,
    ApiJson(body): ApiJson<UpdateSessionModeRequest>,
) -> laravel::Result<NoContent> {
    let session = shares::find_session_by_public_id(&id)
        .await?
        .filter(|session| session.device_id == me.device_pk())
        .ok_or_else(|| laravel::abort(404))?;
    if session.stopped_at.is_some() {
        return Err(laravel::abort_with(409, "that shared session has stopped"));
    }
    shares::set_session_mode(session.id, body.mode).await?;
    settings::expire_pending_for_session_kinds(session.id, &MODE_KINDS).await?;
    Ok(NoContent)
}

/// `DELETE /api/v1/sessions/{id}`: the owning device stops sharing a session.
pub async fn stop_session(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    Params(id): Params<String>,
) -> laravel::Result<NoContent> {
    let session = shares::find_session_by_public_id(&id)
        .await?
        .filter(|session| session.device_id == me.device_pk())
        .ok_or_else(|| laravel::abort(404))?;
    let stopped = shares::stop_session(session.id).await?;
    settings::expire_pending_for_session(session.id).await?;
    notify_stopped(&hub, &stopped).await?;
    Ok(NoContent)
}

/// Tells everyone on the other end of stopped sessions or disconnected tunnels.
pub async fn notify_stopped(hub: &Hub, stopped: &shares::StopOutcome) -> laravel::Result<()> {
    for grantee in &stopped.grantees {
        notify_user(hub, *grantee, "grants").await?;
    }
    for owner_device in &stopped.paired_owner_devices {
        notify_device(hub, *owner_device, "grants").await;
        notify_device(hub, *owner_device, "sessions").await;
    }
    Ok(())
}

/// `GET /api/v1/setting-requests`: widening requests waiting for this device's local human.
pub async fn setting_requests(
    Authenticated(me): Authenticated<DeviceUser>,
) -> laravel::Result<Json<Vec<SettingRequestDto>>> {
    let device_id = me.device_id()?;
    let mut out = Vec::new();
    for row in settings::pending_for_device(me.device_pk()).await? {
        out.push(row.dto(device_id.clone())?);
    }
    Ok(Json(out))
}

/// `POST /api/v1/setting-requests/{id}/ack`: the local human accepted or declined a widening.
pub async fn ack_setting_request(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    Params(id): Params<String>,
    ApiJson(body): ApiJson<SettingRequestAckRequest>,
) -> laravel::Result<NoContent> {
    let row = settings::find_by_public_id(&id)
        .await?
        .filter(|row| row.device_id == me.device_pk())
        .ok_or_else(|| laravel::abort(404))?;
    if !settings::decide(row.id, body.accepted).await? {
        return Err(laravel::abort_with(
            409,
            "this request is no longer pending",
        ));
    }
    if body.accepted {
        match row.kind()? {
            SettingRequestKind::WidenAnsweringMode => {
                let payload: WidenModePayload = serde_json::from_str(&row.payload_json)
                    .map_err(|_| laravel::abort_with(500, "malformed widening payload"))?;
                if let Some(session) = row.shared_session_id {
                    shares::set_session_mode(session, payload.to).await?;
                }
            }
            SettingRequestKind::EnableOwnComputerActions
            | SettingRequestKind::SetSessionActionPolicy => {
                policy::apply_accepted(&hub, &row).await?;
            }
            SettingRequestKind::AllowIntent => {}
        }
    } else if row.kind()? == SettingRequestKind::EnableOwnComputerActions {
        // One "no" from the human withdraws the account-wide request on every device.
        settings::expire_pending_account_requests(
            row.user_id,
            SettingRequestKind::EnableOwnComputerActions,
        )
        .await?;
    }
    notify_device(&hub, me.device_pk(), "setting_requests").await;
    Ok(NoContent)
}

/// `POST /api/v1/activity`: content-free metadata only (enum kind, counters, short outcome token).
pub async fn post_activity(
    Authenticated(me): Authenticated<DeviceUser>,
    ApiJson(event): ApiJson<ActivityEventDto>,
) -> laravel::Result<NoContent> {
    if !activity::is_outcome_token(&event.outcome) {
        return Err(laravel::abort_with(
            422,
            "`outcome` must be a short snake_case token",
        ));
    }
    let peer = match &event.peer {
        Some(peer) => Some(
            users::find_by_public_id(peer.as_str())
                .await?
                .ok_or_else(|| laravel::abort_with(422, "unknown peer"))?
                .id,
        ),
        None => None,
    };
    let session = match &event.shared_session {
        Some(session) => {
            let row = shares::find_session_by_public_id(session.as_str())
                .await?
                .ok_or_else(|| laravel::abort_with(422, "unknown shared session"))?;
            let owner_user = devices::find(row.device_id)
                .await?
                .map(|device| device.user_id);
            let allowed = owner_user == Some(me.user_pk())
                || shares::user_has_grant_for_session(row.id, me.user_pk()).await?;
            if !allowed {
                return Err(laravel::abort_with(422, "unknown shared session"));
            }
            Some(row.id)
        }
        None => None,
    };
    activity::record(me.user_pk(), me.device_pk(), &event, peer, session).await?;
    Ok(NoContent)
}

/// `GET /api/v1/connectors/feed`: the Ed25519-signed compat feed (signed offline; tighten-only).
pub async fn connector_feed(
    Authenticated(_me): Authenticated<DeviceUser>,
) -> laravel::Result<Json<SignedConnectorFeedDto>> {
    let config = laravel::config();
    let Some(path) = config.section::<ServerSettings>().connector_feed.clone() else {
        return Err(laravel::abort_with(
            404,
            "no connector feed is published on this server",
        ));
    };
    let index_json = std::fs::read_to_string(&path)
        .map_err(|_| laravel::abort_with(404, "the connector feed is unavailable"))?;
    let signature = std::fs::read_to_string(format!("{path}.sig"))
        .ok()
        .and_then(|raw| B64::decode(raw.trim()).ok())
        .filter(|sig| sig.as_bytes().len() == 64)
        .ok_or_else(|| laravel::abort_with(404, "the connector feed signature is unavailable"))?;
    Ok(Json(SignedConnectorFeedDto {
        index_json,
        signature,
    }))
}
