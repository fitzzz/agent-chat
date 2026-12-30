//! Server info, RFC 8628 device login, `me`, key rotation, the team directory, and presence.

use agentchat_brand::Brand;
use agentchat_server_contract::{
    DeviceLoginPollRequest, DeviceLoginPollResponse, DeviceLoginStartRequest,
    DeviceLoginStartResponse, DeviceRecord, DirectoryParticipant, PeerPresence, PresenceUpdate,
    SERVER_API_VERSION, ServerInfo, UpdateDeviceKeysRequest,
};
use laravel::auth::Authenticated;
use laravel::container::Inject;
use laravel::http::NoContent;
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};

use crate::config::ServerSettings;
use crate::domain::limits::{
    DEVICE_LOGIN_INTERVAL_S, DEVICE_LOGIN_POLLS_PER_MINUTE, DEVICE_LOGIN_STARTS_PER_MINUTE,
    DEVICE_LOGIN_TTL_S, DIRECTORY_LIMIT, MAILBOX_TTL_S, MAX_ENVELOPE_BYTES,
};
use crate::domain::{clean_label, new_device_id, now_ms, secrets};
use crate::http::extract::{ApiJson, QueryParams};
use crate::http::guards::{DeviceUser, transport_allowed};
use crate::http::support::{
    clean_os, directory_entries, directory_entry, notify_presence_peers, notify_user,
    notify_users_except_device, server_origins, server_url,
};
use crate::identity::ServerIdentity;
use crate::relay::hub::Hub;
use crate::store::blobs::BlobStorage;
use crate::store::{devices, friends, logins, shares, users};

const NO_STORE: [(&str, &str); 1] = [("cache-control", "no-store")];

fn slow_down_response() -> Response {
    let next_interval = DEVICE_LOGIN_INTERVAL_S + 5;
    (
        StatusCode::TOO_MANY_REQUESTS,
        [("cache-control", "no-store"), ("retry-after", "10")],
        Json(serde_json::json!({
            "error": "slow_down",
            "interval_s": next_interval,
        })),
    )
        .into_response()
}

/// `GET /.well-known/agent-chat`
pub async fn well_known(
    identity: Inject<ServerIdentity>,
    storage: Inject<BlobStorage>,
) -> Json<ServerInfo> {
    Json(ServerInfo {
        api_version: SERVER_API_VERSION,
        product_name: Brand::CURRENT.product_name.to_owned(),
        server_signing_key: identity.public_key(),
        supports_ws_relay: true,
        supports_sse_fallback: true,
        max_envelope_bytes: u32::try_from(MAX_ENVELOPE_BYTES).unwrap_or(u32::MAX),
        mailbox_ttl_s: MAILBOX_TTL_S,
        server_origins: server_origins(),
        blobs: storage.store_info(),
    })
}

/// `POST /api/v1/device-login` (RFC 8628 §3.1 device authorization request).
pub async fn start_login(request: Request) -> laravel::Result<Response> {
    let config = laravel::config();
    if !transport_allowed(&request, config.section::<ServerSettings>()) {
        return Err(laravel::abort_with(
            403,
            "device sign-in requires https (set AGENTCHAT_ALLOW_INSECURE_HTTP=1 only on a trusted LAN)",
        ));
    }
    let key = format!("device-login-start:{}", request.ip());
    if rate_limit::attempt(&key, Limit::per_minute(DEVICE_LOGIN_STARTS_PER_MINUTE))
        .await?
        .is_err()
    {
        return Err(laravel::abort_with(429, "too many sign-in attempts"));
    }
    let body: DeviceLoginStartRequest = parse_body(request).await?;
    let name = clean_label(&body.device_name)
        .ok_or_else(|| laravel::abort_with(422, "the device name is empty or too long"))?;
    let os = clean_os(&body.os).ok_or_else(|| laravel::abort_with(422, "invalid os"))?;
    devices::validate_keys(&body.device_keys)?;
    let ttl_ms = i64::try_from(DEVICE_LOGIN_TTL_S * 1_000).unwrap_or(600_000);
    let (device_code, user_code) = logins::start(&name, &os, &body.device_keys, ttl_ms).await?;
    Ok(Json(DeviceLoginStartResponse {
        device_code,
        user_code,
        verification_uri: format!("{}/link", server_url()),
        expires_in_s: u32::try_from(DEVICE_LOGIN_TTL_S).unwrap_or(600),
        interval_s: DEVICE_LOGIN_INTERVAL_S,
    })
    .with_headers(NO_STORE))
}

/// `POST /api/v1/device-login/token` (RFC 8628 §3.4 polling).
///
/// The bearer token is minted on the first poll after approval, returned exactly once, and
/// stored only as a SHA-256 hash. Refused over plain HTTP when HTTPS-only mode is active.
pub async fn poll_login(hub: Inject<Hub>, request: Request) -> laravel::Result<Response> {
    let config = laravel::config();
    if !transport_allowed(&request, config.section::<ServerSettings>()) {
        return Err(laravel::abort_with(
            403,
            "device sign-in requires https (set AGENTCHAT_ALLOW_INSECURE_HTTP=1 only on a trusted LAN)",
        ));
    }
    let key = format!("device-login-poll:{}", request.ip());
    if rate_limit::attempt(&key, Limit::per_minute(DEVICE_LOGIN_POLLS_PER_MINUTE))
        .await?
        .is_err()
    {
        return Ok(slow_down_response());
    }
    let body: DeviceLoginPollRequest = parse_body(request).await?;
    let Some(login) = logins::find_by_device_code(&body.device_code).await? else {
        return Err(laravel::abort_with(404, "unknown device code"));
    };
    let now = now_ms();
    let mut minted: Option<(i64, i64)> = None;
    let response = match login.status.as_str() {
        logins::CONSUMED => DeviceLoginPollResponse::Expired,
        logins::DENIED => DeviceLoginPollResponse::Denied,
        _ if login.is_expired(now) => DeviceLoginPollResponse::Expired,
        logins::PENDING => {
            let interval_ms = i64::from(DEVICE_LOGIN_INTERVAL_S) * 1_000;
            if login
                .last_polled_at
                .is_some_and(|last| now.saturating_sub(last) < interval_ms - 1_000)
            {
                // RFC 8628 §3.5 `slow_down`.
                return Ok(slow_down_response());
            }
            logins::record_poll(login.id).await?;
            DeviceLoginPollResponse::Pending
        }
        logins::APPROVED => {
            let (resp, minted_ids) = mint_device(&login).await?;
            minted = minted_ids;
            resp
        }
        _ => DeviceLoginPollResponse::Expired,
    };
    if let Some((user_id, device_pk)) = minted {
        let mut peer_ids = friends::visible_peer_ids(user_id).await?;
        peer_ids.push(user_id);
        notify_users_except_device(&hub, &peer_ids, Some(device_pk), "devices").await?;
        notify_user(&hub, user_id, "directory").await?;
    }
    Ok(Json(response).with_headers(NO_STORE))
}

async fn parse_body<T: serde::de::DeserializeOwned>(request: Request) -> laravel::Result<T> {
    let body = request.into_http().into_body();
    let bytes = laravel::axum::body::to_bytes(body, crate::http::extract::MAX_JSON_BODY_BYTES)
        .await
        .map_err(|_| laravel::abort_with(413, "the request body is too large"))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| laravel::abort_with(422, format!("invalid request body: {error}")))
}

async fn mint_device(
    login: &logins::LoginRow,
) -> laravel::Result<(DeviceLoginPollResponse, Option<(i64, i64)>)> {
    let login_id = login.id;
    let user_id = login
        .user_id
        .ok_or_else(|| laravel::abort_with(500, "approved login without a user"))?;
    let keys = login.keys()?;
    let device_name = login.device_name.clone();
    let os = login.os.clone();
    laravel::db::transaction(async |_tx| {
        if devices::validate_keys(&keys).is_err() {
            return Ok((DeviceLoginPollResponse::Expired, None));
        }
        if !logins::claim_approved(login_id).await? {
            return Ok((DeviceLoginPollResponse::Expired, None));
        }
        let user = users::find(user_id).await?.ok_or_else(|| {
            laravel::abort_with(410, "the approving participant no longer exists")
        })?;
        let device_id = new_device_id()?;
        let token = secrets::new_bearer_token()?;
        let token_hash = secrets::sha256_hex(&token);
        let device_pk =
            devices::insert(user.id, &device_id, &device_name, &os, &keys, &token_hash).await?;
        logins::attach_device(login_id, device_pk).await?;
        Ok((
            DeviceLoginPollResponse::Approved {
                participant: user.participant()?,
                device: device_id,
                handle: user.handle.clone(),
                display_name: user.name.clone(),
                bearer_token: token,
            },
            Some((user.id, device_pk)),
        ))
    })
    .await
}

/// `GET /api/v1/me`
pub async fn me(
    Authenticated(me): Authenticated<DeviceUser>,
) -> laravel::Result<Json<DirectoryParticipant>> {
    Ok(Json(directory_entry(&me.user).await?))
}

/// `PUT /api/v1/devices/keys`: KEM rotation. The Ed25519 identity key can never change.
pub async fn update_keys(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    ApiJson(body): ApiJson<UpdateDeviceKeysRequest>,
) -> laravel::Result<NoContent> {
    devices::validate_keys(&body.keys)?;
    if body.keys.sign != me.device.keys()?.sign {
        return Err(laravel::abort_with(
            422,
            "the device identity key cannot change",
        ));
    }
    devices::update_keys(me.device_pk(), &body.keys).await?;
    let mut peer_ids = friends::visible_peer_ids(me.user_pk()).await?;
    peer_ids.push(me.user_pk());
    notify_users_except_device(&hub, &peer_ids, Some(me.device_pk()), "devices").await?;
    Ok(NoContent)
}

async fn scoped_directory(
    me: &DeviceUser,
    query: &QueryParams,
) -> laravel::Result<Vec<DirectoryParticipant>> {
    let q = query.string("q").unwrap_or_default();
    if q.chars().count() > 64 {
        return Err(laravel::abort_with(422, "the search query is too long"));
    }
    let mut allowed_ids = friends::visible_peer_ids(me.user_pk()).await?;
    allowed_ids.push(me.user_pk());
    allowed_ids.sort_unstable();
    allowed_ids.dedup();
    let users_matched = users::search_within(&allowed_ids, q, DIRECTORY_LIMIT).await?;
    directory_entries(&users_matched).await
}

/// `GET /api/v1/directory?q=`: session-connected peers, accepted friends, and yourself only
/// (never global strangers, no emails, no revoked devices).
pub async fn directory(
    Authenticated(me): Authenticated<DeviceUser>,
    query: QueryParams,
) -> laravel::Result<Json<Vec<DirectoryParticipant>>> {
    Ok(Json(scoped_directory(&me, &query).await?))
}

/// `GET /api/v1/people?q=`: alias of the scoped directory returning only yourself, active
/// shared-session peers, and accepted friends.
pub async fn people(
    Authenticated(me): Authenticated<DeviceUser>,
    query: QueryParams,
) -> laravel::Result<Json<Vec<DirectoryParticipant>>> {
    Ok(Json(scoped_directory(&me, &query).await?))
}

/// `GET /api/v1/users/{id}/devices`: active device key bundles for yourself, an active shared
/// session peer, or an accepted friend. Unrelated accounts return `404` (no probing).
pub async fn user_devices(
    Authenticated(me): Authenticated<DeviceUser>,
    Params(id): Params<String>,
) -> laravel::Result<Json<Vec<DeviceRecord>>> {
    let user = users::find_by_public_id(&id)
        .await?
        .ok_or_else(|| laravel::abort_with(404, "unknown participant"))?;
    if !friends::can_see_participant(me.user_pk(), user.id).await? {
        return Err(laravel::abort_with(404, "unknown participant"));
    }
    let mut out = Vec::new();
    for device in devices::for_user(user.id, false).await? {
        out.push(device.record()?);
    }
    Ok(Json(out))
}

/// `PUT /api/v1/presence`
pub async fn put_presence(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    ApiJson(body): ApiJson<PresenceUpdate>,
) -> laravel::Result<NoContent> {
    let changed = devices::update_presence(
        me.device_pk(),
        body.transport_key.as_ref(),
        &body.direct_candidates,
    )
    .await?;
    if changed {
        notify_presence_peers(&hub, me.user_pk(), me.device_pk()).await?;
    }
    Ok(NoContent)
}

#[laravel::query]
#[derive(Debug)]
pub struct PresenceQuery {
    pub participant: Option<String>,
}

/// `GET /api/v1/presence`: LAN hints for my other devices and for peers I share an active direct
/// grant with (excluding group co-member-only relations). Honors optional `?participant=pt_...`
/// filtering and batches lookups to avoid N+1 queries.
pub async fn get_presence(
    Authenticated(me): Authenticated<DeviceUser>,
    query: Query<PresenceQuery>,
) -> laravel::Result<Json<Vec<PeerPresence>>> {
    let now = now_ms();
    let mut allowed_user_ids = shares::direct_grant_related_user_ids(me.user_pk()).await?;
    allowed_user_ids.push(me.user_pk());
    allowed_user_ids.sort_unstable();
    allowed_user_ids.dedup();

    if let Some(raw_participant) = query
        .participant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let Some(target) = users::find_by_public_id(raw_participant).await? else {
            return Ok(Json(Vec::new()));
        };
        if allowed_user_ids.binary_search(&target.id).is_err() {
            return Ok(Json(Vec::new()));
        }
        let participant = target.participant()?;
        let mut out = Vec::new();
        for device in devices::for_user(target.id, false).await? {
            if device.id == me.device_pk() || !device.has_fresh_presence(now) {
                continue;
            }
            out.push(device.presence(participant.clone())?);
        }
        return Ok(Json(out));
    }

    let users_by_id = users::find_many(&allowed_user_ids).await?;
    let active_devices = devices::for_users_active(&allowed_user_ids).await?;
    let mut out = Vec::new();
    for device in active_devices {
        if device.id == me.device_pk() || !device.has_fresh_presence(now) {
            continue;
        }
        let Some(user) = users_by_id.get(&device.user_id) else {
            continue;
        };
        out.push(device.presence(user.participant()?)?);
    }
    Ok(Json(out))
}
