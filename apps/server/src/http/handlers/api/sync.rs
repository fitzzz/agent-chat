//! Device-side mirrors of server state: shared sessions, pending setting requests (Law L8),
//! content-free activity, and the signed connector compat feed.

use agentchat_protocol::{AnsweringMode, B64};
use agentchat_server_contract::web::ManagedSessionDto;
use agentchat_server_contract::{
    ActivityEventDto, SettingRequestAckRequest, SettingRequestDto, SettingRequestKind,
    SignedConnectorFeedDto,
};
use laravel::auth::Authenticated;
use laravel::container::Inject;
use laravel::http::NoContent;
use laravel::prelude::*;
use serde::Deserialize;

use crate::config::ServerSettings;
use crate::http::extract::ApiJson;
use crate::http::guards::DeviceUser;
use crate::http::support::notify_device;
use crate::relay::hub::Hub;
use crate::store::shares::SessionRow;
use crate::store::{activity, devices, settings, shares, users};

/// The payload of a `WidenAnsweringMode` request.
#[derive(Debug, Deserialize, serde::Serialize)]
pub struct WidenModePayload {
    pub session: agentchat_protocol::SharedSessionId,
    pub from: AnsweringMode,
    pub to: AnsweringMode,
}

/// Builds the dashboard/API view of a shared session.
pub async fn managed_session(session: &SessionRow) -> laravel::Result<ManagedSessionDto> {
    let device = devices::find(session.device_id)
        .await?
        .ok_or_else(|| laravel::abort_with(500, "session device vanished"))?;
    let device_id = device.device_id()?;
    let pending = match settings::pending_for_session(session.id).await? {
        Some(row) => Some(row.dto(device_id.clone())?),
        None => None,
    };
    Ok(ManagedSessionDto {
        id: session.session_id()?,
        device_id,
        device_name: device.name,
        title: session.title.clone(),
        runs_in: session.runs_in.clone(),
        answering_mode: session.mode()?,
        wakes_by_itself: session.wakes_by_itself,
        active_grants: u32::try_from(shares::active_grant_count(session.id).await?).unwrap_or(0),
        pending_widening_request: pending,
    })
}

/// `GET /api/v1/sessions`: this device's shared sessions with their server-side mode (a web
/// tightening shows up here immediately; the device applies it without asking).
pub async fn sessions(
    Authenticated(me): Authenticated<DeviceUser>,
) -> laravel::Result<Json<Vec<ManagedSessionDto>>> {
    let mut out = Vec::new();
    for session in shares::sessions_for_device(me.device_pk()).await? {
        if session.stopped_at.is_none() {
            out.push(managed_session(&session).await?);
        }
    }
    Ok(Json(out))
}

/// `DELETE /api/v1/sessions/{id}`: the owning device stops sharing a session.
pub async fn stop_session(
    Authenticated(me): Authenticated<DeviceUser>,
    Params(id): Params<String>,
) -> laravel::Result<NoContent> {
    let session = shares::find_session_by_public_id(&id)
        .await?
        .filter(|session| session.device_id == me.device_pk())
        .ok_or_else(|| laravel::abort(404))?;
    shares::stop_session(session.id).await?;
    settings::expire_pending_for_session(session.id).await?;
    Ok(NoContent)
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
    if body.accepted && row.kind()? == SettingRequestKind::WidenAnsweringMode {
        let payload: WidenModePayload = serde_json::from_str(&row.payload_json)
            .map_err(|_| laravel::abort_with(500, "malformed widening payload"))?;
        if let Some(session) = row.shared_session_id {
            shares::set_session_mode(session, payload.to).await?;
        }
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
