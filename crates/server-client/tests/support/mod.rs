//! In-process fake control plane + ciphertext relay mirroring PLAN §10.3 routes.

#![allow(
    dead_code,
    reason = "shared test support; each test binary uses a subset"
)]

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_crypto::{DeviceKeys, DeviceSecret, verify_detached_ed25519};
use agentchat_protocol::{ActionPolicy, AnsweringMode, SharedSessionId};
use agentchat_protocol::{
    B64, DeviceAddr, DeviceId, EnvelopeHeader, GrantId, KemKeyId, ParticipantId, SealedEnvelope,
    ShareId, Timestamp,
};
use agentchat_server_client::RELAY_HELLO_DOMAIN;
use agentchat_server_contract::relay::{ClientFrame, ServerFrame};
use agentchat_server_contract::sse::MailboxEvent;
use agentchat_server_contract::web::ManagedSessionDto;
use agentchat_server_contract::{
    ActivityEventDto, ConnectGrantRequest, CreateShareRequest, DeviceLoginPollRequest,
    DeviceLoginPollResponse, DeviceLoginStartRequest, DeviceLoginStartResponse,
    DirectoryParticipant, MailboxAckRequest, MailboxEnvelopeItem, MailboxPage, MailboxPostOutcome,
    MailboxPostRequest, PeerPresence, PresenceUpdate, RedeemShareRequest, RedeemShareResponse,
    ServerInfo, SettingRequestAckRequest, SettingRequestDto, ShareDescriptorResponse, ShareRecord,
    UpdateAccountActionPolicyRequest, UpdateDeviceKeysRequest, UpdateSessionActionPolicyRequest,
    UserSettingsDto,
};
use agentchat_testkit::SeededRng;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::stream;
use tokio::sync::{Notify, broadcast, mpsc};

pub const NOW: u64 = 1_765_000_000_000;

#[derive(Default)]
pub struct ServerState {
    tokens: HashMap<String, (DeviceAddr, [u8; 32])>,
    logins: HashMap<String, (u32, DeviceLoginStartRequest)>,
    pub mailbox: BTreeMap<u64, (DeviceId, SealedEnvelope)>,
    next_cursor: u64,
    live: HashMap<DeviceId, Vec<mpsc::UnboundedSender<(u64, SealedEnvelope)>>>,
    pub ws_auth_failures: u32,
    pub hello_resume_after: Vec<(DeviceId, u64)>,
    pub setting_acks: Vec<(String, bool)>,
    pub activity_events: Vec<ActivityEventDto>,
    pub key_updates: u32,
    pub shares: HashMap<ShareId, ShareRecord>,
    pub sessions: Vec<ManagedSessionDto>,
    pub setting_requests: Vec<SettingRequestDto>,
    pub connected_grants: Vec<(GrantId, DeviceId, ConnectGrantRequest)>,
    pub session_action_policies: Vec<(SharedSessionId, Option<ActionPolicy>)>,
    pub allow_own_computer_actions: bool,
    presence: HashMap<ParticipantId, Vec<PeerPresence>>,
    participants: Vec<DirectoryParticipant>,
    changed_live: HashMap<DeviceId, Vec<mpsc::UnboundedSender<String>>>,
}

#[derive(Clone)]
pub struct FakeServer {
    pub state: Arc<Mutex<ServerState>>,
    pub origin: String,
    pub ws_enabled: Arc<AtomicBool>,
    pub sse_enabled: Arc<AtomicBool>,
    pub drop_pongs: Arc<AtomicBool>,
    pub fail_http_ack: Arc<AtomicBool>,
    notify: Arc<Notify>,
    kick: broadcast::Sender<()>,
}

fn lock(s: &Mutex<ServerState>) -> std::sync::MutexGuard<'_, ServerState> {
    s.lock().unwrap()
}

pub fn device_keys(seed: u8) -> DeviceKeys {
    let mut rng = SeededRng::new(u64::from(seed) + 1);
    DeviceKeys::from_secret(
        &DeviceSecret::from_bytes([seed; 32]),
        KemKeyId::from_timestamp_and_random(NOW, [seed; 10]),
        Timestamp(NOW + 86_400_000),
        &mut rng,
    )
}

pub fn device_addr(seed: u8) -> DeviceAddr {
    DeviceAddr {
        participant: ParticipantId::from_timestamp_and_random(NOW, [seed; 10]),
        device: DeviceId::from_timestamp_and_random(NOW, [seed.wrapping_add(90); 10]),
    }
}

impl FakeServer {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let (kick, _) = broadcast::channel(4);
        let server = Self {
            state: Arc::new(Mutex::new(ServerState::default())),
            origin: format!("http://{addr}"),
            ws_enabled: Arc::new(AtomicBool::new(true)),
            sse_enabled: Arc::new(AtomicBool::new(true)),
            drop_pongs: Arc::new(AtomicBool::new(false)),
            fail_http_ack: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
            kick,
        };
        let app = Router::new()
            .route("/.well-known/agent-chat", get(server_info))
            .route("/api/v1/device-login", post(login_start))
            .route("/api/v1/device-login/token", post(login_poll))
            .route("/api/v1/devices/keys", put(update_keys))
            .route("/api/v1/directory", get(directory))
            .route("/api/v1/users/{id}/devices", get(user_devices))
            .route("/api/v1/shares", post(share_create))
            .route("/api/v1/shares/{id}", get(share_get).delete(share_revoke))
            .route("/api/v1/shares/{id}/redeem", post(share_redeem))
            .route("/api/v1/s/{id}/descriptor", get(share_descriptor))
            .route("/api/v1/sessions", get(list_sessions))
            .route(
                "/api/v1/sessions/{id}/action-policy",
                put(session_action_policy),
            )
            .route("/api/v1/grants/{id}/connect", post(grant_connect))
            .route("/api/v1/settings", get(user_settings))
            .route("/api/v1/settings/action-policy", put(account_action_policy))
            .route("/api/v1/presence", put(presence_put).get(presence_get))
            .route("/api/v1/connectors/feed", get(connector_feed))
            .route("/api/v1/setting-requests", get(setting_list))
            .route("/api/v1/setting-requests/{id}/ack", post(setting_ack))
            .route("/api/v1/activity", post(activity_post))
            .route("/api/v1/mailbox", post(mailbox_post).get(mailbox_get))
            .route("/api/v1/mailbox/ack", post(mailbox_ack))
            .route("/api/v1/mailbox/stream", get(mailbox_stream))
            .route("/relay/v1/ws", get(relay_ws))
            .with_state(server.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        server
    }

    /// Directly enrolls a device (bypassing RFC 8628) and returns its bearer token.
    pub fn enroll(&self, addr: &DeviceAddr, keys: &DeviceKeys) -> String {
        let token = format!("tok-{}", addr.device);
        lock(&self.state).tokens.insert(
            token.clone(),
            (addr.clone(), keys.signing_verifying_bytes()),
        );
        token
    }

    pub fn add_participant(&self, p: DirectoryParticipant) {
        lock(&self.state).participants.push(p);
    }

    pub fn mailbox_len(&self) -> usize {
        lock(&self.state).mailbox.len()
    }

    pub fn ws_auth_failures(&self) -> u32 {
        lock(&self.state).ws_auth_failures
    }

    pub fn last_resume_after(&self, device: &DeviceId) -> Option<u64> {
        lock(&self.state)
            .hello_resume_after
            .iter()
            .rev()
            .find(|(d, _)| d == device)
            .map(|(_, r)| *r)
    }

    /// Drops every live WebSocket (simulates a deploy / network blip).
    pub fn kick_all(&self) {
        let _ = self.kick.send(());
    }

    fn device_for(&self, headers: &HeaderMap) -> Option<DeviceAddr> {
        let token = headers
            .get("authorization")?
            .to_str()
            .ok()?
            .strip_prefix("Bearer ")?;
        lock(&self.state).tokens.get(token).map(|(a, _)| a.clone())
    }

    /// Persists into the mailbox first, then pushes live (mailbox is truth).
    fn route(&self, envelope: SealedEnvelope) -> MailboxPostOutcome {
        let header: EnvelopeHeader = serde_json::from_slice(envelope.hdr.as_bytes()).unwrap();
        let mut st = lock(&self.state);
        st.next_cursor += 1;
        let cursor = st.next_cursor;
        st.mailbox
            .insert(cursor, (header.to.device.clone(), envelope.clone()));
        let mut live = false;
        if let Some(subs) = st.live.get_mut(&header.to.device) {
            subs.retain(|tx| tx.send((cursor, envelope.clone())).is_ok());
            live = !subs.is_empty();
        }
        drop(st);
        self.notify.notify_waiters();
        MailboxPostOutcome::Accepted {
            id: header.id,
            live,
        }
    }

    fn pending_for(&self, device: &DeviceId, after: u64) -> Vec<MailboxEnvelopeItem> {
        lock(&self.state)
            .mailbox
            .range(after.saturating_add(1)..)
            .filter(|(_, (d, _))| d == device)
            .map(|(c, (_, e))| MailboxEnvelopeItem {
                cursor: *c,
                envelope: e.clone(),
            })
            .collect()
    }

    pub fn push_changed(&self, device: &DeviceId, what: &str) {
        let mut st = lock(&self.state);
        if let Some(subs) = st.changed_live.get_mut(device) {
            subs.retain(|tx| tx.send(what.to_string()).is_ok());
        }
    }

    fn subscribe_changed(&self, device: &DeviceId) -> mpsc::UnboundedReceiver<String> {
        let (tx, rx) = mpsc::unbounded_channel();
        lock(&self.state)
            .changed_live
            .entry(device.clone())
            .or_default()
            .push(tx);
        rx
    }

    fn ack(&self, device: &DeviceId, cursor: u64) {
        let mut st = lock(&self.state);
        // Matches real server semantics (`apps/server/src/store/mailbox.rs`): Ack { cursor }
        // deletes ONLY the single row for `device` where `id == cursor`.
        st.mailbox
            .retain(|&c, (d, _)| !(d == device && c == cursor));
    }

    fn subscribe(&self, device: &DeviceId) -> mpsc::UnboundedReceiver<(u64, SealedEnvelope)> {
        let (tx, rx) = mpsc::unbounded_channel();
        lock(&self.state)
            .live
            .entry(device.clone())
            .or_default()
            .push(tx);
        rx
    }

    fn head(&self) -> u64 {
        lock(&self.state).next_cursor
    }
}

async fn server_info() -> Json<ServerInfo> {
    Json(ServerInfo {
        api_version: 1,
        product_name: "agent-chat".into(),
        server_signing_key: B64(vec![0; 32]),
        supports_ws_relay: true,
        supports_sse_fallback: true,
        max_envelope_bytes: 262_144,
        mailbox_ttl_s: 259_200,
        server_origins: Vec::new(),
        blobs: None,
    })
}

async fn login_start(
    State(s): State<FakeServer>,
    Json(req): Json<DeviceLoginStartRequest>,
) -> Json<DeviceLoginStartResponse> {
    let code = format!("dc-{}", lock(&s.state).logins.len() + 1);
    lock(&s.state).logins.insert(code.clone(), (0, req));
    Json(DeviceLoginStartResponse {
        device_code: code,
        user_code: "WDJB-MJHT".into(),
        verification_uri: format!("{}/link", s.origin),
        expires_in_s: 60,
        interval_s: 0,
    })
}

async fn login_poll(
    State(s): State<FakeServer>,
    Json(req): Json<DeviceLoginPollRequest>,
) -> Response {
    let mut st = lock(&s.state);
    let Some((polls, start)) = st.logins.get_mut(&req.device_code) else {
        return (StatusCode::BAD_REQUEST, "unknown device_code").into_response();
    };
    *polls += 1;
    if *polls < 2 {
        return Json(DeviceLoginPollResponse::Pending).into_response();
    }
    let sign: [u8; 32] = start.device_keys.sign.as_bytes().try_into().unwrap();
    let addr = device_addr(200);
    let token = "tok-approved-1".to_string();
    st.tokens.insert(token.clone(), (addr.clone(), sign));
    Json(DeviceLoginPollResponse::Approved {
        participant: addr.participant,
        device: addr.device,
        handle: "fitz".into(),
        display_name: "Fitz".into(),
        bearer_token: token,
    })
    .into_response()
}

async fn directory(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let needle = q.get("q").cloned().unwrap_or_default();
    let out: Vec<DirectoryParticipant> = lock(&s.state)
        .participants
        .iter()
        .filter(|p| p.handle.contains(&needle))
        .cloned()
        .collect();
    Json(out).into_response()
}

async fn user_devices(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let st = lock(&s.state);
    match st.participants.iter().find(|p| p.id.as_str() == id) {
        Some(p) => Json(p.devices.clone()).into_response(),
        None => (StatusCode::NOT_FOUND, "no such participant").into_response(),
    }
}

async fn presence_put(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Json(update): Json<PresenceUpdate>,
) -> Response {
    let Some(me) = s.device_for(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    lock(&s.state).presence.insert(
        me.participant.clone(),
        vec![PeerPresence {
            participant: me.participant,
            device: me.device,
            transport_key: update.transport_key,
            direct_candidates: update.direct_candidates,
            updated_at: Timestamp(NOW),
        }],
    );
    StatusCode::NO_CONTENT.into_response()
}

async fn presence_get(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let pid = q.get("participant").cloned().unwrap_or_default();
    let out = lock(&s.state)
        .presence
        .iter()
        .find(|(p, _)| p.as_str() == pid)
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    Json(out).into_response()
}

async fn connector_feed() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn update_keys(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Json(_req): Json<UpdateDeviceKeysRequest>,
) -> StatusCode {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED;
    }
    lock(&s.state).key_updates += 1;
    StatusCode::NO_CONTENT
}

#[derive(serde::Deserialize)]
struct CreateShareBody {
    #[serde(default)]
    id: Option<ShareId>,
    #[serde(flatten)]
    request: CreateShareRequest,
}

async fn share_create(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Json(CreateShareBody {
        id: client_id,
        request: req,
    }): Json<CreateShareBody>,
) -> Response {
    let Some(me) = s.device_for(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let id = client_id.unwrap_or_else(|| ShareId::from_timestamp_and_random(NOW, [77; 10]));
    let record = ShareRecord {
        id: id.clone(),
        shared_session: req.shared_session,
        owner: me.participant,
        owner_device: me.device,
        owner_display: "Fitz".into(),
        owner_keys: device_keys(1).public_keys(),
        sealed_descriptor: req.sealed_descriptor,
        answering_mode: req.answering_mode,
        expires_at: req.expires_at,
        revoked: false,
    };
    lock(&s.state).shares.insert(id, record.clone());
    Json(record).into_response()
}

async fn share_descriptor(State(s): State<FakeServer>, Path(id): Path<String>) -> Response {
    let Ok(share_id) = ShareId::parse(&id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let st = lock(&s.state);
    match st.shares.get(&share_id).filter(|r| !r.revoked) {
        Some(rec) => Json(ShareDescriptorResponse {
            share: rec.id.clone(),
            owner_display: rec.owner_display.clone(),
            sealed_descriptor: rec.sealed_descriptor.clone(),
            expires_at: rec.expires_at,
        })
        .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn list_sessions(State(s): State<FakeServer>, headers: HeaderMap) -> Response {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(lock(&s.state).sessions.clone()).into_response()
}

async fn grant_connect(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ConnectGrantRequest>,
) -> StatusCode {
    let Some(device) = s.device_for(&headers) else {
        return StatusCode::UNAUTHORIZED;
    };
    let Ok(grant) = GrantId::parse(&id) else {
        return StatusCode::BAD_REQUEST;
    };
    lock(&s.state)
        .connected_grants
        .push((grant, device.device, req));
    StatusCode::NO_CONTENT
}

async fn session_action_policy(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateSessionActionPolicyRequest>,
) -> StatusCode {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED;
    }
    let Ok(session) = SharedSessionId::parse(&id) else {
        return StatusCode::BAD_REQUEST;
    };
    lock(&s.state)
        .session_action_policies
        .push((session, req.action_policy));
    StatusCode::NO_CONTENT
}

async fn account_action_policy(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Json(req): Json<UpdateAccountActionPolicyRequest>,
) -> StatusCode {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED;
    }
    lock(&s.state).allow_own_computer_actions = req.allow_own_computer_actions;
    StatusCode::NO_CONTENT
}

async fn user_settings(State(s): State<FakeServer>, headers: HeaderMap) -> Response {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(UserSettingsDto {
        default_answering_mode: AnsweringMode::LiveReadOnly,
        allow_own_computer_actions: lock(&s.state).allow_own_computer_actions,
        notifications_enabled: true,
        tray_count_enabled: true,
        start_at_login: false,
    })
    .into_response()
}

async fn share_get(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(share_id) = ShareId::parse(&id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match lock(&s.state).shares.get(&share_id).cloned() {
        Some(rec) => Json(rec).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn share_redeem(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(_req): Json<RedeemShareRequest>,
) -> Response {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(share_id) = ShareId::parse(&id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match lock(&s.state).shares.get(&share_id).cloned() {
        Some(share) => Json(RedeemShareResponse {
            share,
            grant_id: GrantId::from_timestamp_and_random(NOW, [88; 10]),
        })
        .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn share_revoke(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> StatusCode {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED;
    }
    let Ok(share_id) = ShareId::parse(&id) else {
        return StatusCode::BAD_REQUEST;
    };
    if let Some(rec) = lock(&s.state).shares.get_mut(&share_id) {
        rec.revoked = true;
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}

async fn setting_list(State(s): State<FakeServer>, headers: HeaderMap) -> Response {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(lock(&s.state).setting_requests.clone()).into_response()
}

async fn activity_post(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Json(ev): Json<ActivityEventDto>,
) -> StatusCode {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED;
    }
    lock(&s.state).activity_events.push(ev);
    StatusCode::NO_CONTENT
}

async fn setting_ack(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<SettingRequestAckRequest>,
) -> StatusCode {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED;
    }
    lock(&s.state).setting_acks.push((id, body.accepted));
    StatusCode::NO_CONTENT
}

async fn mailbox_post(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Json(req): Json<MailboxPostRequest>,
) -> Response {
    if s.device_for(&headers).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(s.route(req.envelope)).into_response()
}

async fn mailbox_get(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, u64>>,
) -> Response {
    let Some(me) = s.device_for(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let after = q.get("after").copied().unwrap_or(0);
    let wait = q.get("wait").copied().unwrap_or(0).min(2);
    let mut items = s.pending_for(&me.device, after);
    if items.is_empty() && wait > 0 {
        let notified = s.notify.notified();
        let _ = tokio::time::timeout(Duration::from_secs(wait), notified).await;
        items = s.pending_for(&me.device, after);
    }
    Json(MailboxPage {
        items,
        head: s.head(),
        has_more: false,
    })
    .into_response()
}

async fn mailbox_ack(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Json(req): Json<MailboxAckRequest>,
) -> StatusCode {
    let Some(me) = s.device_for(&headers) else {
        return StatusCode::UNAUTHORIZED;
    };
    if s.fail_http_ack.load(Ordering::SeqCst) {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    s.ack(&me.device, req.cursor);
    StatusCode::NO_CONTENT
}

async fn mailbox_stream(
    State(s): State<FakeServer>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, u64>>,
) -> Response {
    if !s.sse_enabled.load(Ordering::SeqCst) {
        return (StatusCode::NOT_FOUND, "sse disabled").into_response();
    }
    let Some(me) = s.device_for(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let rx = s.subscribe(&me.device);
    let backlog: Vec<MailboxEvent> = s
        .pending_for(&me.device, q.get("after").copied().unwrap_or(0))
        .into_iter()
        .map(|i| MailboxEvent::Deliver {
            cursor: i.cursor,
            envelope: i.envelope,
        })
        .collect();
    let live = stream::unfold(rx, |mut rx| async move {
        let (cursor, envelope) = rx.recv().await?;
        Some((MailboxEvent::Deliver { cursor, envelope }, rx))
    });
    let events = futures_util::StreamExt::map(
        futures_util::StreamExt::chain(stream::iter(backlog), live),
        |ev| Ok::<_, Infallible>(Event::default().data(serde_json::to_string(&ev).unwrap())),
    );
    Sse::new(events).into_response()
}

async fn relay_ws(State(s): State<FakeServer>, ws: WebSocketUpgrade) -> Response {
    if !s.ws_enabled.load(Ordering::SeqCst) {
        // A corporate proxy refusing the upgrade.
        return (StatusCode::FORBIDDEN, "upgrade blocked").into_response();
    }
    ws.on_upgrade(move |socket| serve_ws(s, socket))
}

async fn send(ws: &mut WebSocket, frame: &ServerFrame) -> bool {
    ws.send(Message::Text(serde_json::to_string(frame).unwrap().into()))
        .await
        .is_ok()
}

async fn recv(ws: &mut WebSocket) -> Option<ClientFrame> {
    loop {
        match ws.recv().await? {
            Ok(Message::Text(t)) => return serde_json::from_str(t.as_str()).ok(),
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

async fn serve_ws(s: FakeServer, mut ws: WebSocket) {
    let nonce: Vec<u8> = (0..32u8)
        .map(|i| i.wrapping_mul(7).wrapping_add(3))
        .collect();
    if !send(
        &mut ws,
        &ServerFrame::Challenge {
            nonce: B64(nonce.clone()),
        },
    )
    .await
    {
        return;
    }
    let Some(ClientFrame::Hello {
        device,
        token,
        resume_after,
    }) = recv(&mut ws).await
    else {
        return;
    };
    let Some(ClientFrame::Prove { signature }) = recv(&mut ws).await else {
        return;
    };
    let identity = lock(&s.state).tokens.get(&token).cloned();
    let mut payload = nonce;
    payload.extend_from_slice(s.origin.as_bytes());
    let proven = identity.as_ref().is_some_and(|(addr, pk)| {
        addr.device == device
            && signature
                .as_bytes()
                .try_into()
                .ok()
                .is_some_and(|sig: [u8; 64]| {
                    verify_detached_ed25519(pk, RELAY_HELLO_DOMAIN, &payload, &sig).is_ok()
                })
    });
    if !proven {
        lock(&s.state).ws_auth_failures += 1;
        let _ = ws.send(Message::Close(None)).await;
        return;
    }
    lock(&s.state)
        .hello_resume_after
        .push((device.clone(), resume_after));
    let mut rx = s.subscribe(&device);
    let mut changed_rx = s.subscribe_changed(&device);
    let mut kick = s.kick.subscribe();
    if !send(
        &mut ws,
        &ServerFrame::Ready {
            head: s.head(),
            state_rev: None,
        },
    )
    .await
    {
        return;
    }
    for item in s.pending_for(&device, resume_after) {
        if !send(
            &mut ws,
            &ServerFrame::Deliver {
                cursor: item.cursor,
                envelope: item.envelope,
            },
        )
        .await
        {
            return;
        }
    }
    loop {
        tokio::select! {
            frame = recv(&mut ws) => match frame {
                Some(ClientFrame::Send { envelope }) => {
                    let reply = match s.route(envelope) {
                        MailboxPostOutcome::Accepted { id, live } => ServerFrame::Accepted { id, live },
                        MailboxPostOutcome::Rejected { id, code } => ServerFrame::Rejected { id, code },
                    };
                    if !send(&mut ws, &reply).await { break; }
                }
                Some(ClientFrame::Ack { cursor }) => s.ack(&device, cursor),
                Some(ClientFrame::Ping) => {
                    if !s.drop_pongs.load(Ordering::SeqCst)
                        && !send(&mut ws, &ServerFrame::Pong).await
                    {
                        break;
                    }
                }
                Some(_) => {}
                None => break,
            },
            live = rx.recv() => match live {
                Some((cursor, envelope)) => {
                    if !send(&mut ws, &ServerFrame::Deliver { cursor, envelope }).await { break; }
                }
                None => break,
            },
            what = changed_rx.recv() => match what {
                Some(what) => {
                    if !send(&mut ws, &ServerFrame::Changed { what }).await { break; }
                }
                None => break,
            },
            _ = kick.recv() => break,
        }
    }
}
