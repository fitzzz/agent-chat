#![forbid(unsafe_code)]

//! WP-2 REST Directory client + raw WebSocket relay (`/relay/v1/ws`) with automatic
//! SSE (`/api/v1/mailbox/stream`) and HTTPS long-poll fallback.
//!
//! * TLS: `reqwest 0.13` (`rustls-no-provider`) and `tokio-tungstenite 0.30`, both configured
//!   with one `rustls` `ClientConfig` (ring provider + `rustls-platform-verifier`, so corporate
//!   CAs installed in the OS trust store work). Plain `http://` is refused unless
//!   `allow_insecure_http` is set (loopback dev / tests).
//! * Enrollment: RFC 8628 device authorization (`POST /api/v1/device-login`, then poll
//!   `POST /api/v1/device-login/token`); an approved poll stores the bearer token in memory.
//! * Relay: see [`relay`] — challenge-prove handshake, cursor resume, contiguous watermark
//!   delete-on-ack, backpressure, and nack retry.

mod blobs;
mod relay;
mod sse;

use core::fmt;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use agentchat_connector_api::BoxStream;
use agentchat_ports::{
    AckToken, ActiveDeviceGrant, BlobStore, Directory, DirectoryError, Disposition, Incoming, Link,
    LinkError, LinkKind, Reachability,
};
use agentchat_protocol::{
    AnsweringMode, DeviceAddr, DeviceId, EnvelopeHeader, GrantId, ParticipantId, ReasonCode,
    SealedEnvelope, ShareId, SharedSessionId,
};
use agentchat_server_contract::relay::{ClientFrame, ServerFrame};
use agentchat_server_contract::web::ManagedSessionDto;
use agentchat_server_contract::{
    ActivityEventDto, BlobStoreInfo, ConnectGrantRequest, CreateShareRequest,
    DeviceLoginPollRequest, DeviceLoginPollResponse, DeviceLoginStartRequest,
    DeviceLoginStartResponse, DeviceRecord, DirectoryParticipant, MailboxPostOutcome,
    MailboxPostRequest, PeerPresence, PresenceUpdate, RedeemShareRequest, RedeemShareResponse,
    ServerInfo, SettingRequestAckRequest, SettingRequestDto, ShareDescriptorResponse, ShareRecord,
    SignedConnectorFeedDto, UpdateAccountActionPolicyRequest, UpdateDeviceKeysRequest,
    UpdateSessionActionPolicyRequest, UpdateSessionModeRequest, UserSettingsDto,
};
use async_trait::async_trait;
use futures_util::stream;
use reqwest::{Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::task::JoinHandle;
use url::{Host, Url};
use zeroize::Zeroizing;

pub use blobs::{BLOB_PART_TRANSFER_TIMEOUT, HEADER_BLOB_TOKEN, HEADER_PART_SHA256, HttpBlobStore};
pub use relay::{INCOMING_CHANNEL_CAPACITY, RELAY_HELLO_DOMAIN, RelayMode, RelayTuning};

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ERROR_BODY: usize = 200;
/// Maximum bytes read from an error HTTP response before UTF-8 decoding and truncation.
const MAX_ERROR_READ_BYTES: usize = 4 * 1024;
/// Maximum bytes read from an ordinary JSON control-plane REST response.
const MAX_REST_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Maximum bytes read from `GET /api/v1/mailbox` (100 * 256 KiB envelopes + base64/JSON headroom).
pub(crate) const MAX_MAILBOX_PAGE_BYTES: usize = 40 * 1024 * 1024;

#[derive(Clone)]
pub struct ServerClientConfig {
    pub base_url: String,
    pub device_id: Option<DeviceId>,
    pub bearer_token: Option<Zeroizing<String>>,
    pub allow_insecure_http: bool,
}

impl fmt::Debug for ServerClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerClientConfig")
            .field("base_url", &self.base_url)
            .field("device_id", &self.device_id)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

/// Proves possession of the device's Ed25519 identity key during the relay handshake.
pub trait RelayProver: Send + Sync {
    /// Returns `Ed25519.Sign(domain-separated(domain, payload))`.
    fn sign_relay_hello(&self, domain: &[u8], payload: &[u8]) -> [u8; 64];
}

impl RelayProver for agentchat_crypto::DeviceKeys {
    fn sign_relay_hello(&self, domain: &[u8], payload: &[u8]) -> [u8; 64] {
        self.sign_detached(domain, payload)
    }
}

impl RelayProver for agentchat_crypto::DeviceSecret {
    fn sign_relay_hello(&self, domain: &[u8], payload: &[u8]) -> [u8; 64] {
        self.sign_detached(domain, payload)
    }
}

/// Private wire shim matching the server's `CreateShareBody`: sends the client-minted `ShareId`
/// alongside the frozen `CreateShareRequest` without altering the frozen Ring-0 schema.
#[derive(Serialize)]
struct CreateShareWire<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a ShareId>,
    #[serde(flatten)]
    request: &'a CreateShareRequest,
}

#[derive(Default)]
struct Auth {
    device: Option<DeviceId>,
    token: Option<Zeroizing<String>>,
}

struct EndpointConfig {
    raw_base_url: String,
    base: Url,
    origin: String,
    http: reqwest::Client,
    tls: Option<Arc<rustls::ClientConfig>>,
}

/// Shared state reachable from the background relay task.
pub(crate) struct Core {
    endpoint: RwLock<EndpointConfig>,
    auth: RwLock<Auth>,
    prover: RwLock<Option<Arc<dyn RelayProver>>>,
    blobs_info: RwLock<Option<Option<BlobStoreInfo>>>,
    tuning: RelayTuning,
    relay: relay::RelayState,
}

struct Inner {
    core: Arc<Core>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(task) = self
            .task
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            task.abort();
        }
    }
}

enum PollLoginOutcome {
    Response(DeviceLoginPollResponse),
    SlowDown(Option<u32>),
}

/// Control-plane client implementing [`Directory`] and the relay [`Link`].
#[derive(Clone)]
pub struct ServerClient {
    inner: Arc<Inner>,
}

impl fmt::Debug for ServerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerClient")
            .field("base_url", &self.base_url())
            .field("relay_mode", &self.relay_mode())
            .field("bearer_token", &"[REDACTED]")
            .finish()
    }
}

fn net_err(err: impl fmt::Display) -> DirectoryError {
    DirectoryError::Network(err.to_string())
}

fn truncate(mut s: String) -> String {
    if s.len() > MAX_ERROR_BODY {
        let mut cut = MAX_ERROR_BODY;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

fn status_err(status: StatusCode, body: String) -> DirectoryError {
    let body = truncate(body);
    match status {
        StatusCode::UNAUTHORIZED => DirectoryError::Unauthorized,
        StatusCode::FORBIDDEN => DirectoryError::Forbidden(body),
        StatusCode::NOT_FOUND | StatusCode::GONE => DirectoryError::NotFound(body),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY | StatusCode::CONFLICT => {
            DirectoryError::Validation(body)
        }
        other => DirectoryError::Network(format!("HTTP {other}: {body}")),
    }
}

/// Streams a response body up to `max_bytes`, failing closed without buffering unbounded payloads.
async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, DirectoryError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(DirectoryError::Network(format!(
            "response body ({len} bytes) exceeds {max_bytes}-byte limit"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(net_err)? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(DirectoryError::Network(format!(
                "response body exceeds {max_bytes}-byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Reads at most `MAX_ERROR_READ_BYTES` of an error response body for bounded diagnostics.
async fn read_bounded_error_text(mut resp: reqwest::Response) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = MAX_ERROR_READ_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= MAX_ERROR_READ_BYTES {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

async fn read_bounded_json<T: DeserializeOwned>(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<T, DirectoryError> {
    let bytes = read_bounded_bytes(resp, max_bytes).await?;
    serde_json::from_slice(&bytes).map_err(net_err)
}

/// Returns `true` when `url` targets an exact loopback host (`localhost`, `127.0.0.1`, or `::1`).
#[must_use]
pub fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == std::net::Ipv6Addr::LOCALHOST,
        None => false,
    }
}

/// One `rustls` client config (platform verifier) shared by reqwest and the WebSocket.
///
/// Uses the process-default `CryptoProvider`: the workspace compiles `rustls` with the `ring`
/// feature only (no `aws-lc-rs` anywhere in `Cargo.lock`), so this resolves to *ring*
/// deterministically without calling the deprecated `ring::default_provider()`.
fn tls_config() -> Result<rustls::ClientConfig, DirectoryError> {
    use rustls_platform_verifier::BuilderVerifierExt as _;
    rustls::ClientConfig::builder()
        .with_platform_verifier()
        .map_err(net_err)
        .map(|builder| builder.with_no_client_auth())
}

fn build_endpoint_config(
    raw_url: &str,
    allow_insecure_http: bool,
) -> Result<EndpointConfig, DirectoryError> {
    let trimmed = raw_url.trim();
    let mut base = Url::parse(trimmed)
        .map_err(|e| DirectoryError::Validation(format!("invalid server URL: {e}")))?;
    if !base.username().is_empty() || base.password().is_some() {
        return Err(DirectoryError::Validation(
            "server URL must not contain credentials".into(),
        ));
    }
    match base.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => {
            return Err(DirectoryError::Validation(
                "refusing plain http:// server URL (enable allow_insecure_http only for loopback development)".into(),
            ));
        }
        other => {
            return Err(DirectoryError::Validation(format!(
                "unsupported server URL scheme `{other}`"
            )));
        }
    }
    if base.cannot_be_a_base() || base.host().is_none() {
        return Err(DirectoryError::Validation("server URL needs a host".into()));
    }
    base.set_query(None);
    base.set_fragment(None);
    if !base.path().ends_with('/') {
        let path = format!("{}/", base.path());
        base.set_path(&path);
    }
    let origin = base.origin().ascii_serialization();

    let tls = match tls_config() {
        Ok(cfg) => Some(Arc::new(cfg)),
        Err(err) if base.scheme() == "http" => {
            tracing::debug!(error = %err, "TLS verifier unavailable; plain http only");
            None
        }
        Err(err) => return Err(err),
    };
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!(
            "agentchat-server-client/",
            env!("CARGO_PKG_VERSION")
        ))
        .https_only(base.scheme() == "https" && !allow_insecure_http);
    if let Some(tls) = &tls {
        builder = builder.tls_backend_preconfigured(rustls::ClientConfig::clone(tls));
    }
    let http = builder.build().map_err(net_err)?;
    Ok(EndpointConfig {
        raw_base_url: trimmed.to_string(),
        base,
        origin,
        http,
        tls,
    })
}

impl Core {
    fn credentials(&self) -> Option<(DeviceId, Zeroizing<String>)> {
        let auth = self.auth.read().unwrap_or_else(|e| e.into_inner());
        Some((auth.device.clone()?, auth.token.clone()?))
    }

    fn token(&self) -> Result<Zeroizing<String>, DirectoryError> {
        self.auth
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .token
            .clone()
            .ok_or(DirectoryError::Unauthorized)
    }

    fn prover(&self) -> Option<Arc<dyn RelayProver>> {
        self.prover
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn http_client(&self) -> reqwest::Client {
        self.endpoint
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .http
            .clone()
    }

    fn endpoint(&self, segments: &[&str]) -> Result<Url, DirectoryError> {
        for seg in segments {
            if seg.is_empty() || *seg == "." || *seg == ".." {
                return Err(DirectoryError::Validation(format!(
                    "invalid path segment `{seg}`"
                )));
            }
        }
        let mut url = self
            .endpoint
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .base
            .clone();
        url.path_segments_mut()
            .map_err(|()| DirectoryError::Validation("base URL cannot be a base".into()))?
            .pop_if_empty()
            .extend(segments);
        Ok(url)
    }

    #[cfg(test)]
    fn ws_url(&self) -> Result<Url, DirectoryError> {
        let mut url = self.endpoint(&["relay", "v1", "ws"])?;
        let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
        url.set_scheme(scheme)
            .map_err(|()| DirectoryError::Validation("cannot derive websocket URL".into()))?;
        Ok(url)
    }

    pub(crate) fn ws_connect_parts(
        &self,
    ) -> Result<(Url, String, Option<Arc<rustls::ClientConfig>>), DirectoryError> {
        let guard = self.endpoint.read().unwrap_or_else(|e| e.into_inner());
        let mut url = guard.base.clone();
        url.path_segments_mut()
            .map_err(|()| DirectoryError::Validation("base URL cannot be a base".into()))?
            .pop_if_empty()
            .extend(["relay", "v1", "ws"]);
        let scheme = if guard.base.scheme() == "https" {
            "wss"
        } else {
            "ws"
        };
        url.set_scheme(scheme)
            .map_err(|()| DirectoryError::Validation("cannot derive websocket URL".into()))?;
        Ok((url, guard.origin.clone(), guard.tls.clone()))
    }

    async fn execute<B: Serialize + ?Sized>(
        &self,
        method: Method,
        url: Url,
        body: Option<&B>,
        authed: bool,
        timeout: Duration,
    ) -> Result<reqwest::Response, DirectoryError> {
        let http = self.http_client();
        let mut req = http.request(method, url).timeout(timeout);
        if authed {
            req = req.bearer_auth(self.token()?.as_str());
        }
        if let Some(body) = body {
            req = req.json(body);
        }
        let resp = req.send().await.map_err(net_err)?;
        let status = resp.status();
        if status.is_success() {
            Ok(resp)
        } else {
            Err(status_err(status, read_bounded_error_text(resp).await))
        }
    }

    async fn send_json<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        method: Method,
        segments: &[&str],
        body: Option<&B>,
        authed: bool,
    ) -> Result<T, DirectoryError> {
        let url = self.endpoint(segments)?;
        let resp = self
            .execute(method, url, body, authed, DEFAULT_REQUEST_TIMEOUT)
            .await?;
        read_bounded_json(resp, MAX_REST_JSON_BYTES).await
    }

    async fn send_empty<B: Serialize + ?Sized>(
        &self,
        method: Method,
        segments: &[&str],
        body: Option<&B>,
    ) -> Result<(), DirectoryError> {
        let url = self.endpoint(segments)?;
        self.execute(method, url, body, true, DEFAULT_REQUEST_TIMEOUT)
            .await
            .map(drop)
    }

    async fn get_url<T: DeserializeOwned>(
        &self,
        url: Url,
        timeout: Duration,
    ) -> Result<T, DirectoryError> {
        self.get_url_bounded(url, timeout, MAX_REST_JSON_BYTES)
            .await
    }

    pub(crate) async fn get_url_bounded<T: DeserializeOwned>(
        &self,
        url: Url,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<T, DirectoryError> {
        let resp = self
            .execute::<()>(Method::GET, url, None, true, timeout)
            .await?;
        read_bounded_json(resp, max_bytes).await
    }
}

impl ServerClient {
    /// Builds the client (frozen WP-0 factory). Fails on a malformed base URL or when plain
    /// `http://` is used without `allow_insecure_http`.
    pub fn new(cfg: ServerClientConfig) -> Result<Self, DirectoryError> {
        Self::with_tuning(cfg, RelayTuning::default())
    }

    /// Like [`ServerClient::new`] with explicit relay timings.
    pub fn with_tuning(
        cfg: ServerClientConfig,
        tuning: RelayTuning,
    ) -> Result<Self, DirectoryError> {
        let endpoint = build_endpoint_config(&cfg.base_url, cfg.allow_insecure_http)?;
        let core = Arc::new(Core {
            endpoint: RwLock::new(endpoint),
            auth: RwLock::new(Auth {
                device: cfg.device_id.clone(),
                token: cfg.bearer_token.clone(),
            }),
            prover: RwLock::new(None),
            blobs_info: RwLock::new(None),
            tuning,
            relay: relay::RelayState::default(),
        });
        Ok(Self {
            inner: Arc::new(Inner {
                core,
                task: Mutex::new(None),
            }),
        })
    }

    #[must_use]
    pub fn base_url(&self) -> String {
        self.inner
            .core
            .endpoint
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .raw_base_url
            .clone()
    }

    /// Server origin bound into the relay challenge signature (`scheme://host[:port]`).
    #[must_use]
    pub fn origin(&self) -> String {
        self.inner
            .core
            .endpoint
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .origin
            .clone()
    }

    #[must_use]
    pub fn relay_link(&self) -> Arc<dyn Link> {
        Arc::new(self.clone())
    }

    #[must_use]
    pub fn blob_store(&self) -> Arc<dyn BlobStore> {
        Arc::new(HttpBlobStore::new(self.clone()))
    }

    /// Installs the device-key prover used for the WebSocket challenge (without it the relay
    /// uses bearer-only SSE / long-poll).
    pub fn set_relay_prover(&self, prover: Arc<dyn RelayProver>) {
        *self
            .inner
            .core
            .prover
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(prover);
        self.inner.core.relay.wake();
    }

    /// Replaces the target server URL live without restarting the daemon. When the normalized
    /// server base (including any tenant path prefix) changes, any prior server's device
    /// credentials and relay mailbox state are cleared atomically so bearer tokens never leak
    /// across servers.
    pub fn reconfigure_url(
        &self,
        base_url: &str,
        allow_insecure_http: bool,
    ) -> Result<(), DirectoryError> {
        let parsed = Url::parse(base_url.trim())
            .map_err(|e| DirectoryError::Validation(format!("invalid server URL: {e}")))?;
        let allow_http =
            allow_insecure_http || (parsed.scheme() == "http" && is_loopback_url(&parsed));
        let endpoint = build_endpoint_config(base_url, allow_http)?;
        let changed = {
            let mut ep_guard = self
                .inner
                .core
                .endpoint
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let mut auth_guard = self
                .inner
                .core
                .auth
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let changed = ep_guard.base != endpoint.base;
            *ep_guard = endpoint;
            if changed {
                auth_guard.device = None;
                auth_guard.token = None;
            }
            changed
        };
        if changed {
            *self
                .inner
                .core
                .blobs_info
                .write()
                .unwrap_or_else(|e| e.into_inner()) = None;
            self.inner.core.relay.reset_session(true, false);
        }
        Ok(())
    }

    /// Replaces the device credentials (e.g. loaded from the OS keyring at startup or after
    /// RFC 8628 approval) and wakes/reconnects the relay session. Switching to a different device
    /// clears mailbox cursors so old deliveries and ACKs never cross device boundaries.
    pub fn set_credentials(&self, device: DeviceId, bearer_token: Zeroizing<String>) {
        let (changed, device_changed) = {
            let mut auth = self
                .inner
                .core
                .auth
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let device_changed = auth.device.as_ref().is_some_and(|prev| prev != &device);
            let changed = auth.device.as_ref() != Some(&device)
                || auth.token.as_deref().map(String::as_str) != Some(bearer_token.as_str());
            auth.device = Some(device);
            auth.token = Some(bearer_token);
            (changed, device_changed)
        };
        if changed {
            self.inner.core.relay.reset_session(device_changed, true);
        } else {
            self.inner.core.relay.wake();
        }
    }

    /// Convenience wrapper accepting a plain `String` bearer token (immediately wrapped in
    /// `Zeroizing`).
    pub fn set_credentials_str(&self, device: DeviceId, bearer_token: String) {
        self.set_credentials(device, Zeroizing::new(bearer_token));
    }

    /// Clears in-memory device/bearer credentials and disconnects the live relay session
    /// immediately (sign-out teardown).
    pub fn clear_credentials_sync(&self) {
        {
            let mut auth = self
                .inner
                .core
                .auth
                .write()
                .unwrap_or_else(|e| e.into_inner());
            auth.device = None;
            auth.token = None;
        }
        self.inner.core.relay.reset_session(true, false);
    }

    /// The bearer token currently held (to persist in the OS `SecretStore` after enrollment).
    #[must_use]
    pub fn bearer_token(&self) -> Option<Zeroizing<String>> {
        self.inner.core.token().ok()
    }

    #[must_use]
    pub fn device_id(&self) -> Option<DeviceId> {
        self.inner
            .core
            .auth
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .device
            .clone()
    }

    /// Which relay transport is currently live.
    #[must_use]
    pub fn relay_mode(&self) -> RelayMode {
        self.inner.core.relay.mode()
    }

    /// How many sessions of `mode` have been established so far.
    #[must_use]
    pub fn relay_sessions(&self, mode: RelayMode) -> u64 {
        self.inner.core.relay.sessions(mode)
    }

    /// Highest mailbox cursor the server reported.
    #[must_use]
    pub fn relay_head(&self) -> u64 {
        self.inner.core.relay.head()
    }

    /// Starts the background relay session (idempotent). Requires a Tokio runtime; returns
    /// `false` when called outside one.
    pub fn start_relay(&self) -> bool {
        let mut task = self.inner.task.lock().unwrap_or_else(|e| e.into_inner());
        if task.as_ref().is_some_and(|t| !t.is_finished()) {
            return true;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        *task = Some(handle.spawn(relay::run(Arc::clone(&self.inner.core))));
        true
    }

    /// Stops the background relay session, immediately publishing `Disconnected` and failing
    /// pending WebSocket waiters while preserving same-mailbox carry-over ACKs.
    pub fn stop_relay(&self) {
        if let Some(task) = self
            .inner
            .task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            task.abort();
        }
        let has_creds = self.inner.core.credentials().is_some();
        self.inner.core.relay.stop_session(has_creds);
    }

    /// Runs the RFC 8628 polling loop for a started device login until it is approved,
    /// denied, or expired, honouring the server's `interval_s`, `expires_in_s`, and `slow_down`.
    /// Installs credentials on approval.
    pub async fn complete_device_login(
        &self,
        start: &DeviceLoginStartResponse,
    ) -> Result<DeviceLoginPollResponse, DirectoryError> {
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(u64::from(start.expires_in_s));
        let mut interval = Duration::from_secs(u64::from(start.interval_s.max(1)));
        let req = DeviceLoginPollRequest {
            device_code: start.device_code.clone(),
        };
        loop {
            match self.poll_device_login_raw(&req).await? {
                PollLoginOutcome::Response(DeviceLoginPollResponse::Pending) => {}
                PollLoginOutcome::SlowDown(suggested_s) => {
                    // RFC 8628 §3.5: increase poll interval by at least 5 seconds.
                    let bumped = interval.saturating_add(Duration::from_secs(5));
                    interval = match suggested_s {
                        Some(s) => bumped.max(Duration::from_secs(u64::from(s))),
                        None => bumped,
                    };
                }
                PollLoginOutcome::Response(done) => {
                    if let DeviceLoginPollResponse::Approved {
                        device,
                        bearer_token,
                        ..
                    } = &done
                    {
                        self.set_credentials(device.clone(), Zeroizing::new(bearer_token.clone()));
                    }
                    return Ok(done);
                }
            }
            if tokio::time::Instant::now() + interval >= deadline {
                return Ok(DeviceLoginPollResponse::Expired);
            }
            tokio::time::sleep(interval).await;
        }
    }

    /// Side-effect-free RFC 8628 token poll: never mutates client credentials so a cancelled or
    /// superseded login cannot silently reauthenticate after sign-out.
    async fn poll_device_login_raw(
        &self,
        req: &DeviceLoginPollRequest,
    ) -> Result<PollLoginOutcome, DirectoryError> {
        let core = &self.inner.core;
        let url = core.endpoint(&["api", "v1", "device-login", "token"])?;
        let http = core.http_client();
        let resp = http
            .post(url)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .json(req)
            .send()
            .await
            .map_err(net_err)?;
        let status = resp.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u32>().ok());
            let text = read_bounded_error_text(resp).await;
            if let Ok(body) = serde_json::from_str::<serde_json::Value>(&text)
                && body.get("error").and_then(serde_json::Value::as_str) == Some("slow_down")
            {
                let suggested = body
                    .get("interval_s")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .or(retry_after);
                return Ok(PollLoginOutcome::SlowDown(suggested));
            }
            if let Some(secs) = retry_after {
                return Ok(PollLoginOutcome::SlowDown(Some(secs)));
            }
            return Err(status_err(status, text));
        }
        if !status.is_success() {
            return Err(status_err(status, read_bounded_error_text(resp).await));
        }
        let parsed: DeviceLoginPollResponse = read_bounded_json(resp, MAX_REST_JSON_BYTES).await?;
        Ok(PollLoginOutcome::Response(parsed))
    }

    async fn post_envelope(&self, envelope: &SealedEnvelope) -> Result<Disposition, LinkError> {
        let core = &self.inner.core;
        let url = core
            .endpoint(&["api", "v1", "mailbox"])
            .map_err(|e| LinkError::Io(e.to_string()))?;
        let body = MailboxPostRequest {
            envelope: envelope.clone(),
        };
        let resp = core
            .execute(
                Method::POST,
                url,
                Some(&body),
                true,
                core.tuning.send_timeout,
            )
            .await;
        let resp = match resp {
            Ok(resp) => resp,
            Err(DirectoryError::Unauthorized | DirectoryError::Forbidden(_)) => {
                return Err(LinkError::Rejected(ReasonCode::NotAuthorized));
            }
            Err(DirectoryError::Network(msg)) if msg.starts_with("HTTP 413") => {
                return Err(LinkError::Rejected(ReasonCode::TooLarge));
            }
            Err(DirectoryError::Validation(_)) => {
                return Err(LinkError::Rejected(ReasonCode::PolicyDenied));
            }
            Err(err) => return Err(LinkError::Unreachable(err.to_string())),
        };
        match read_bounded_json::<MailboxPostOutcome>(resp, MAX_REST_JSON_BYTES).await {
            Ok(MailboxPostOutcome::Accepted { live, .. }) => Ok(if live {
                Disposition::DeliveredLive
            } else {
                Disposition::QueuedOffline
            }),
            Ok(MailboxPostOutcome::Rejected {
                code: ReasonCode::RateLimited,
                ..
            }) => Err(LinkError::Unreachable(
                "relay rate limited (retryable)".into(),
            )),
            Ok(MailboxPostOutcome::Rejected { code, .. }) => Err(LinkError::Rejected(code)),
            Err(err) => Err(LinkError::Io(err.to_string())),
        }
    }
}

#[async_trait]
impl Directory for ServerClient {
    async fn server_info(&self) -> Result<ServerInfo, DirectoryError> {
        let info: ServerInfo = self
            .inner
            .core
            .send_json::<(), _>(Method::GET, &[".well-known", "agent-chat"], None, false)
            .await?;
        *self
            .inner
            .core
            .blobs_info
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(info.blobs.clone());
        Ok(info)
    }

    async fn start_device_login(
        &self,
        req: &DeviceLoginStartRequest,
    ) -> Result<DeviceLoginStartResponse, DirectoryError> {
        self.inner
            .core
            .send_json(
                Method::POST,
                &["api", "v1", "device-login"],
                Some(req),
                false,
            )
            .await
    }

    async fn poll_device_login(
        &self,
        req: &DeviceLoginPollRequest,
    ) -> Result<DeviceLoginPollResponse, DirectoryError> {
        match self.poll_device_login_raw(req).await? {
            PollLoginOutcome::Response(resp) => Ok(resp),
            PollLoginOutcome::SlowDown(_) => Ok(DeviceLoginPollResponse::Pending),
        }
    }

    async fn poll_device_login_hinted(
        &self,
        req: &DeviceLoginPollRequest,
    ) -> Result<(DeviceLoginPollResponse, Option<u32>), DirectoryError> {
        match self.poll_device_login_raw(req).await? {
            PollLoginOutcome::Response(resp) => Ok((resp, None)),
            PollLoginOutcome::SlowDown(hint) => {
                Ok((DeviceLoginPollResponse::Pending, Some(hint.unwrap_or(5))))
            }
        }
    }

    async fn update_device_keys(
        &self,
        req: &UpdateDeviceKeysRequest,
    ) -> Result<(), DirectoryError> {
        self.inner
            .core
            .send_empty(Method::PUT, &["api", "v1", "devices", "keys"], Some(req))
            .await
    }

    async fn me(&self) -> Result<DirectoryParticipant, DirectoryError> {
        match self
            .inner
            .core
            .send_json::<(), DirectoryParticipant>(Method::GET, &["api", "v1", "me"], None, true)
            .await
        {
            Ok(me) => Ok(me),
            Err(DirectoryError::NotFound(_)) => Err(DirectoryError::NotImplemented("me")),
            Err(DirectoryError::Network(msg)) if msg.starts_with("HTTP 405") => {
                Err(DirectoryError::NotImplemented("me"))
            }
            Err(err) => Err(err),
        }
    }

    async fn find_participants(
        &self,
        query: &str,
    ) -> Result<Vec<DirectoryParticipant>, DirectoryError> {
        let core = &self.inner.core;
        let mut url = core.endpoint(&["api", "v1", "directory"])?;
        url.query_pairs_mut().append_pair("q", query);
        core.get_url(url, DEFAULT_REQUEST_TIMEOUT).await
    }

    async fn devices(
        &self,
        participant: &ParticipantId,
    ) -> Result<Vec<DeviceRecord>, DirectoryError> {
        self.inner
            .core
            .send_json::<(), _>(
                Method::GET,
                &["api", "v1", "users", participant.as_str(), "devices"],
                None,
                true,
            )
            .await
    }

    async fn create_share(&self, req: &CreateShareRequest) -> Result<ShareRecord, DirectoryError> {
        self.create_share_with_id(None, req).await
    }

    async fn create_share_with_id(
        &self,
        id: Option<&ShareId>,
        req: &CreateShareRequest,
    ) -> Result<ShareRecord, DirectoryError> {
        let wire = CreateShareWire { id, request: req };
        self.inner
            .core
            .send_json(Method::POST, &["api", "v1", "shares"], Some(&wire), true)
            .await
    }

    async fn get_share(&self, share: &ShareId) -> Result<ShareRecord, DirectoryError> {
        self.inner
            .core
            .send_json::<(), _>(
                Method::GET,
                &["api", "v1", "shares", share.as_str()],
                None,
                true,
            )
            .await
    }

    async fn get_share_descriptor(
        &self,
        share: &ShareId,
    ) -> Result<ShareDescriptorResponse, DirectoryError> {
        self.inner
            .core
            .send_json::<(), _>(
                Method::GET,
                &["api", "v1", "s", share.as_str(), "descriptor"],
                None,
                false,
            )
            .await
    }

    async fn redeem_share(
        &self,
        share: &ShareId,
        req: &RedeemShareRequest,
    ) -> Result<RedeemShareResponse, DirectoryError> {
        self.inner
            .core
            .send_json(
                Method::POST,
                &["api", "v1", "shares", share.as_str(), "redeem"],
                Some(req),
                true,
            )
            .await
    }

    async fn revoke_share(&self, share: &ShareId) -> Result<(), DirectoryError> {
        self.inner
            .core
            .send_empty::<()>(
                Method::DELETE,
                &["api", "v1", "shares", share.as_str()],
                None,
            )
            .await
    }

    async fn publish_presence(&self, update: &PresenceUpdate) -> Result<(), DirectoryError> {
        self.inner
            .core
            .send_empty(Method::PUT, &["api", "v1", "presence"], Some(update))
            .await
    }

    async fn fetch_presence(
        &self,
        participant: &ParticipantId,
    ) -> Result<Vec<PeerPresence>, DirectoryError> {
        let core = &self.inner.core;
        let mut url = core.endpoint(&["api", "v1", "presence"])?;
        url.query_pairs_mut()
            .append_pair("participant", participant.as_str());
        core.get_url(url, DEFAULT_REQUEST_TIMEOUT).await
    }

    async fn fetch_all_presence(&self) -> Result<Vec<PeerPresence>, DirectoryError> {
        self.inner
            .core
            .send_json::<(), Vec<PeerPresence>>(Method::GET, &["api", "v1", "presence"], None, true)
            .await
    }

    async fn fetch_setting_requests(&self) -> Result<Vec<SettingRequestDto>, DirectoryError> {
        self.inner
            .core
            .send_json::<(), _>(Method::GET, &["api", "v1", "setting-requests"], None, true)
            .await
    }

    async fn ack_setting_request(&self, id: &str, accepted: bool) -> Result<(), DirectoryError> {
        self.inner
            .core
            .send_empty(
                Method::POST,
                &["api", "v1", "setting-requests", id, "ack"],
                Some(&SettingRequestAckRequest { accepted }),
            )
            .await
    }

    async fn post_activity_meta(&self, event: &ActivityEventDto) -> Result<(), DirectoryError> {
        self.inner
            .core
            .send_empty(Method::POST, &["api", "v1", "activity"], Some(event))
            .await
    }

    async fn post_activity_meta_batch(
        &self,
        events: &[ActivityEventDto],
    ) -> Result<(), DirectoryError> {
        match self
            .inner
            .core
            .send_empty(
                Method::POST,
                &["api", "v1", "activity", "batch"],
                Some(events),
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(DirectoryError::NotFound(_)) => {
                Err(DirectoryError::NotImplemented("post_activity_meta_batch"))
            }
            Err(DirectoryError::Network(msg)) if msg.starts_with("HTTP 405") => {
                Err(DirectoryError::NotImplemented("post_activity_meta_batch"))
            }
            Err(err) => Err(err),
        }
    }

    async fn fetch_connector_feed(&self) -> Result<Option<SignedConnectorFeedDto>, DirectoryError> {
        let core = &self.inner.core;
        let url = core.endpoint(&["api", "v1", "connectors", "feed"])?;
        let resp = match core
            .execute::<()>(Method::GET, url, None, true, DEFAULT_REQUEST_TIMEOUT)
            .await
        {
            Ok(resp) => resp,
            Err(DirectoryError::NotFound(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        if resp.status() == StatusCode::NO_CONTENT {
            return Ok(None);
        }
        read_bounded_json(resp, MAX_REST_JSON_BYTES).await.map(Some)
    }

    async fn list_sessions(&self) -> Result<Vec<ManagedSessionDto>, DirectoryError> {
        self.inner
            .core
            .send_json::<(), _>(Method::GET, &["api", "v1", "sessions"], None, true)
            .await
    }

    async fn set_session_mode(
        &self,
        session: &SharedSessionId,
        mode: AnsweringMode,
    ) -> Result<(), DirectoryError> {
        self.inner
            .core
            .send_empty(
                Method::PUT,
                &["api", "v1", "sessions", session.as_str(), "mode"],
                Some(&UpdateSessionModeRequest { mode }),
            )
            .await
    }

    async fn stop_session(&self, session: &SharedSessionId) -> Result<(), DirectoryError> {
        self.inner
            .core
            .send_empty::<()>(
                Method::DELETE,
                &["api", "v1", "sessions", session.as_str()],
                None,
            )
            .await
    }

    async fn connect_grant(
        &self,
        grant: &GrantId,
        req: &ConnectGrantRequest,
    ) -> Result<(), DirectoryError> {
        self.inner
            .core
            .send_empty(
                Method::POST,
                &["api", "v1", "grants", grant.as_str(), "connect"],
                Some(req),
            )
            .await
    }

    async fn set_session_action_policy(
        &self,
        session: &SharedSessionId,
        req: &UpdateSessionActionPolicyRequest,
    ) -> Result<(), DirectoryError> {
        self.inner
            .core
            .send_empty(
                Method::PUT,
                &["api", "v1", "sessions", session.as_str(), "action-policy"],
                Some(req),
            )
            .await
    }

    async fn set_account_action_policy(
        &self,
        req: &UpdateAccountActionPolicyRequest,
    ) -> Result<(), DirectoryError> {
        self.inner
            .core
            .send_empty(
                Method::PUT,
                &["api", "v1", "settings", "action-policy"],
                Some(req),
            )
            .await
    }

    async fn fetch_user_settings(&self) -> Result<UserSettingsDto, DirectoryError> {
        self.inner
            .core
            .send_json::<(), _>(Method::GET, &["api", "v1", "settings"], None, true)
            .await
    }

    async fn active_device_grants(&self) -> Result<Vec<ActiveDeviceGrant>, DirectoryError> {
        match self
            .inner
            .core
            .send_json::<(), Vec<ActiveDeviceGrant>>(
                Method::GET,
                &["api", "v1", "grants"],
                None,
                true,
            )
            .await
        {
            Ok(grants) => Ok(grants),
            Err(DirectoryError::NotFound(_)) => {
                Err(DirectoryError::NotImplemented("active_device_grants"))
            }
            Err(DirectoryError::Network(msg)) if msg.starts_with("HTTP 405") => {
                Err(DirectoryError::NotImplemented("active_device_grants"))
            }
            Err(err) => Err(err),
        }
    }

    async fn revoke_grant(&self, grant: &GrantId) -> Result<(), DirectoryError> {
        match self
            .inner
            .core
            .send_empty::<()>(
                Method::DELETE,
                &["api", "v1", "grants", grant.as_str()],
                None,
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(DirectoryError::NotFound(_)) => Err(DirectoryError::NotImplemented("revoke_grant")),
            Err(DirectoryError::Network(msg)) if msg.starts_with("HTTP 405") => {
                Err(DirectoryError::NotImplemented("revoke_grant"))
            }
            Err(err) => Err(err),
        }
    }

    async fn reconfigure_server(
        &self,
        base_url: &str,
        allow_insecure_http: bool,
    ) -> Result<(), DirectoryError> {
        self.reconfigure_url(base_url, allow_insecure_http)
    }

    async fn set_credentials(
        &self,
        device: DeviceId,
        bearer_token: &str,
    ) -> Result<(), DirectoryError> {
        ServerClient::set_credentials(self, device, Zeroizing::new(bearer_token.to_string()));
        Ok(())
    }

    async fn clear_credentials(&self) -> Result<(), DirectoryError> {
        self.clear_credentials_sync();
        Ok(())
    }
}

#[async_trait]
impl Link for ServerClient {
    fn kind(&self) -> LinkKind {
        LinkKind::Relay
    }

    /// The relay queues for offline peers, so it is `Online` whenever a session is live and
    /// `Degraded` (HTTPS POST still attempted) otherwise.
    async fn reachability(&self, _peer: &DeviceAddr) -> Reachability {
        match self.relay_mode() {
            RelayMode::Disconnected if self.inner.core.token().is_err() => Reachability::Offline,
            RelayMode::Disconnected => Reachability::Degraded,
            _ => Reachability::Online,
        }
    }

    async fn send(
        &self,
        _to: &DeviceAddr,
        envelope: &SealedEnvelope,
    ) -> Result<Disposition, LinkError> {
        let core = &self.inner.core;
        let header: EnvelopeHeader = serde_json::from_slice(envelope.hdr.as_bytes())
            .map_err(|e| LinkError::Io(format!("malformed envelope header: {e}")))?;
        let (waiter_token, waiter) = core.relay.register_pending(header.id.clone());
        if core.relay.ws_send(ClientFrame::Send {
            envelope: envelope.clone(),
        }) {
            match tokio::time::timeout(core.tuning.send_timeout, waiter).await {
                Ok(Ok(ServerFrame::Accepted { live, .. })) => {
                    return Ok(if live {
                        Disposition::DeliveredLive
                    } else {
                        Disposition::QueuedOffline
                    });
                }
                Ok(Ok(ServerFrame::Rejected {
                    code: ReasonCode::RateLimited,
                    ..
                })) => {
                    return Err(LinkError::Unreachable(
                        "relay rate limited (retryable)".into(),
                    ));
                }
                Ok(Ok(ServerFrame::Rejected { code, .. })) => {
                    return Err(LinkError::Rejected(code));
                }
                // Socket dropped or timed out: fall back to the HTTPS mailbox (idempotent on
                // EnvelopeId at the recipient).
                _ => core.relay.forget_pending(&header.id, waiter_token),
            }
        } else {
            core.relay.forget_pending(&header.id, waiter_token);
        }
        self.post_envelope(envelope).await
    }

    fn incoming(&self) -> BoxStream<'static, Incoming> {
        self.start_relay();
        let holder = Arc::clone(&self.inner.core.relay.incoming_rx);
        let core = Arc::clone(&self.inner.core);
        Box::pin(stream::unfold(
            (holder, core),
            |(holder, core)| async move {
                loop {
                    let item = {
                        let mut guard = holder.lock().await;
                        match guard.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => None,
                        }
                    };
                    match item {
                        Some((gen_id, msg)) => {
                            if gen_id == core.relay.mailbox_generation() {
                                return Some((msg, (holder, core)));
                            }
                            // Drop stale-generation item queued before a server/device reset.
                        }
                        None => return None,
                    }
                }
            },
        ))
    }

    async fn ack(&self, token: AckToken) -> Result<(), LinkError> {
        if token.link != LinkKind::Relay {
            return Err(LinkError::Io("ack token belongs to another link".into()));
        }
        let core = &self.inner.core;
        let (should_ack, sent_over_ws) = core.relay.ack_cursor(token.cursor, &token.envelope_id);
        if !should_ack || sent_over_ws {
            return Ok(());
        }
        if let Err(err) = core.post_ack(token.cursor).await {
            // The daemon already committed `inbox_accept`, so carry this cursor's server-side
            // deletion over to the next session even though this HTTP call failed.
            core.relay.record_carry_over(token.cursor);
            return Err(LinkError::Unreachable(err.to_string()));
        }
        Ok(())
    }

    async fn nack(&self, token: AckToken) -> Result<(), LinkError> {
        if token.link != LinkKind::Relay {
            return Err(LinkError::Io("nack token belongs to another link".into()));
        }
        self.inner
            .core
            .relay
            .nack_cursor(token.cursor, &token.envelope_id);
        Ok(())
    }

    fn change_notices(&self) -> Option<BoxStream<'static, String>> {
        let rx = self.inner.core.relay.subscribe_changes();
        Some(Box::pin(stream::unfold(rx, |mut rx| async move {
            match rx.recv().await {
                Ok(what) => Some((what, rx)),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    Some(("resync".to_string(), rx))
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
            }
        })))
    }

    fn liveness(&self) -> Option<BoxStream<'static, Reachability>> {
        let rx = self.inner.core.relay.subscribe_liveness();
        Some(Box::pin(stream::unfold(
            (rx, true),
            |(mut rx, first)| async move {
                if first {
                    let current = *rx.borrow_and_update();
                    return Some((current, (rx, false)));
                }
                if rx.changed().await.is_err() {
                    return None;
                }
                let next = *rx.borrow_and_update();
                Some((next, (rx, false)))
            },
        )))
    }

    async fn is_connected(&self) -> bool {
        !matches!(self.relay_mode(), RelayMode::Disconnected)
    }

    async fn publish_presence(
        &self,
        transport_key: Option<&[u8]>,
        candidates: &[String],
    ) -> Result<bool, LinkError> {
        if self.relay_mode() != RelayMode::WebSocket {
            return Ok(false);
        }
        let sent = self.inner.core.relay.ws_send(ClientFrame::Presence {
            transport_key: transport_key.map(|k| agentchat_protocol::B64(k.to_vec())),
            direct_candidates: candidates.to_vec(),
        });
        Ok(sent)
    }

    fn is_push_capable(&self) -> bool {
        matches!(self.relay_mode(), RelayMode::WebSocket | RelayMode::Sse)
    }

    fn relay_state_rev(&self) -> Option<i64> {
        self.inner.core.relay.state_rev()
    }

    async fn update_peer_candidates(
        &self,
        _peer: &DeviceAddr,
        _transport_key: Option<&[u8]>,
        _candidates: &[String],
    ) -> Result<(), LinkError> {
        // The relay routes by DeviceId server-side; LAN candidates are irrelevant here.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(url: &str, insecure: bool) -> ServerClientConfig {
        ServerClientConfig {
            base_url: url.into(),
            device_id: None,
            bearer_token: None,
            allow_insecure_http: insecure,
        }
    }

    #[test]
    fn url_policy_and_endpoint_derivation() {
        assert!(matches!(
            ServerClient::new(cfg("http://chat.example.com", false)),
            Err(DirectoryError::Validation(_))
        ));
        assert!(matches!(
            ServerClient::new(cfg("ftp://chat.example.com", true)),
            Err(DirectoryError::Validation(_))
        ));
        assert!(matches!(
            ServerClient::new(cfg("https://user:pass@chat.example.com", false)),
            Err(DirectoryError::Validation(_))
        ));
        assert!(ServerClient::new(cfg("not a url", true)).is_err());

        let client =
            ServerClient::new(cfg("https://chat.example.com/team-a?x=1#frag", false)).unwrap();
        let core = &client.inner.core;
        assert_eq!(client.origin(), "https://chat.example.com");
        assert_eq!(
            core.endpoint(&["api", "v1", "setting-requests", "a/b", "ack"])
                .unwrap()
                .as_str(),
            "https://chat.example.com/team-a/api/v1/setting-requests/a%2Fb/ack"
        );
        for bad in ["", ".", ".."] {
            assert!(matches!(
                core.endpoint(&["api", "v1", "setting-requests", bad, "ack"]),
                Err(DirectoryError::Validation(_))
            ));
        }
        assert_eq!(
            core.ws_url().unwrap().as_str(),
            "wss://chat.example.com/team-a/relay/v1/ws"
        );
        let plain = ServerClient::new(cfg("http://127.0.0.1:8080", true)).unwrap();
        assert_eq!(
            plain.inner.core.ws_url().unwrap().as_str(),
            "ws://127.0.0.1:8080/relay/v1/ws"
        );
        let dbg = format!("{client:?}");
        assert!(dbg.contains("REDACTED"));

        // Dynamic reconfiguration updates origin and rejects non-loopback plain http.
        assert!(
            client
                .reconfigure_url("http://localhost.evil.example", false)
                .is_err()
        );
        client
            .reconfigure_url("http://localhost:8080", false)
            .unwrap();
        assert_eq!(client.origin(), "http://localhost:8080");
        client
            .reconfigure_url("https://team.example.org", false)
            .unwrap();
        assert_eq!(client.origin(), "https://team.example.org");
    }

    #[test]
    fn status_mapping_is_coarse_and_bounded() {
        assert_eq!(
            status_err(StatusCode::UNAUTHORIZED, String::new()),
            DirectoryError::Unauthorized
        );
        assert!(matches!(
            status_err(StatusCode::NOT_FOUND, "x".into()),
            DirectoryError::NotFound(_)
        ));
        assert!(matches!(
            status_err(StatusCode::UNPROCESSABLE_ENTITY, "x".into()),
            DirectoryError::Validation(_)
        ));
        let DirectoryError::Forbidden(body) = status_err(StatusCode::FORBIDDEN, "é".repeat(500))
        else {
            panic!("expected forbidden");
        };
        assert!(body.len() <= MAX_ERROR_BODY);
    }
}
