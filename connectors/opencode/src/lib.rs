#![forbid(unsafe_code)]

//! WP-4 OpenCode agent connector over `opencode serve` REST.
//!
//! Probes `/openapi.json` (OpenCode v2: `/api/session`, `/api/session/active`,
//! `POST /api/session/{id}/prompt`, `GET /api/session/{id}/message`) with automatic fallback to
//! `/doc` (OpenCode v1: `/session`, `/session/status`, `POST /session/{id}/prompt_async`,
//! `GET /session/{id}/message`) BEFORE every wake. If required routes are missing for both
//! generations, the connector fails closed to `Drift` instead of guessing. Quiet notes set
//! `noReply: true` (recorded in history, no model turn).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorEvent,
    ConnectorFactory, ConnectorManifest, ConnectorRole, ContextExcerpt, DeliveryOutcome,
    DetectedSession, IntegrationPlan, NativeSessionId, ProbeReport, RingMode, RingOptions,
    RungProbe, SessionContext, SessionState,
};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Map, Value, json};

pub const CONNECTOR_ID: &str = "opencode";
pub const RUNG_ID: &str = "opencode-http";
const MANIFEST_TOML: &str = include_str!("../connector.toml");

/// OpenCode v1 routes (normalized `{id}` form) the connector falls back to when `/openapi.json`
/// is unavailable.
pub const REQUIRED_ROUTES: [&str; 4] = [
    "/session",
    "/session/status",
    "/session/{id}/prompt_async",
    "/session/{id}/message",
];

/// OpenCode v2 routes (normalized `{id}` form) verified against `opencode 2.5.1`.
pub const REQUIRED_ROUTES_V2: [&str; 4] = [
    "/api/session",
    "/api/session/active",
    "/api/session/{id}/prompt",
    "/api/session/{id}/message",
];

/// Detected OpenCode REST API generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiVersion {
    V1,
    V2,
}

impl ApiVersion {
    const fn sessions_route(self) -> &'static str {
        match self {
            Self::V1 => "/session",
            Self::V2 => "/api/session",
        }
    }

    const fn status_route(self) -> &'static str {
        match self {
            Self::V1 => "/session/status",
            Self::V2 => "/api/session/active",
        }
    }

    const fn prompt_method(self) -> &'static str {
        match self {
            Self::V1 => "POST /session/{id}/prompt_async",
            Self::V2 => "POST /api/session/{id}/prompt",
        }
    }

    const fn message_route(self) -> &'static str {
        match self {
            Self::V1 => "/session/{id}/message",
            Self::V2 => "/api/session/{id}/message",
        }
    }
}

/// Compiled capability ceiling (Law L8).
pub const CEILING: [Capability; 6] = [
    Capability::Discover,
    Capability::ReportState,
    Capability::WakeIdle,
    Capability::NoteNoWake,
    Capability::CorrelateReply,
    Capability::ReadContext,
];

mod door {
    use async_trait::async_trait;
    use serde_json::Value;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum DoorError {
        Rejected {
            code: i64,
            message: String,
        },
        Timeout,
        /// Post-write transport/body failure on a mutating request (delivery is ambiguous).
        Uncertain(String),
        Unreachable(String),
        Drift(String),
    }

    /// `call("<VERB> <route template>", {"id": .., "body": ..})`.
    #[async_trait]
    pub(crate) trait Door: Send + Sync {
        async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError>;
    }
}

use crate::door::{Door, DoorError};

/// Production HTTP door (`reqwest`, loopback `opencode serve`).
struct HttpDoor {
    base: String,
    client: Option<reqwest::Client>,
}

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

impl HttpDoor {
    #[allow(
        deprecated,
        reason = "ring is the workspace's only rustls provider; best-effort install so reqwest can build a client"
    )]
    fn new(base: String, timeout_ms: u64) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(timeout_ms))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .ok();
        Self { base, client }
    }
}

#[async_trait]
impl Door for HttpDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        let client = self
            .client
            .as_ref()
            .ok_or_else(|| DoorError::Unreachable("HTTP client unavailable".to_string()))?;
        let (verb, route) = method
            .split_once(' ')
            .ok_or_else(|| DoorError::Unreachable(format!("bad route `{method}`")))?;
        let id = params.get("id").and_then(Value::as_str).unwrap_or_default();
        if !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(DoorError::Unreachable(format!("bad session id `{id}`")));
        }
        let url = format!("{}{}", self.base, route.replace("{id}", id));
        let is_mutating = verb == "POST";
        let req = match verb {
            "GET" => client.get(&url),
            "POST" => client
                .post(&url)
                .json(params.get("body").unwrap_or(&Value::Null)),
            other => return Err(DoorError::Unreachable(format!("verb `{other}`"))),
        };
        let mut resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                DoorError::Timeout
            } else if is_mutating && !e.is_connect() {
                DoorError::Uncertain(e.to_string())
            } else {
                DoorError::Unreachable(e.to_string())
            }
        })?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(DoorError::Drift(format!(
                "refusing HTTP redirect ({}) outside loopback boundary",
                status.as_u16()
            )));
        }
        let mut raw = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            if e.is_timeout() {
                DoorError::Timeout
            } else if is_mutating {
                DoorError::Uncertain(e.to_string())
            } else {
                DoorError::Drift(e.to_string())
            }
        })? {
            if raw.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(if is_mutating && status.is_success() {
                    DoorError::Uncertain("HTTP response exceeded size limit".to_string())
                } else {
                    DoorError::Drift("HTTP response exceeded size limit".to_string())
                });
            }
            raw.extend_from_slice(&chunk);
        }
        let text = String::from_utf8_lossy(&raw);
        if !status.is_success() {
            return Err(DoorError::Rejected {
                code: i64::from(status.as_u16()),
                message: text.chars().take(300).collect(),
            });
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|e| {
            if is_mutating {
                DoorError::Uncertain(format!("non-JSON body after 2xx POST: {e}"))
            } else {
                DoorError::Drift(format!("non-JSON body: {e}"))
            }
        })
    }
}

/// Normalizes OpenAPI path templates (`/session/{sessionID}/x` -> `/session/{id}/x`).
#[must_use]
pub fn normalize_route(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if seg.starts_with('{') && seg.ends_with('}') {
                "{id}"
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Maps an OpenCode session status object:
/// - `None` (absent from `/session/status`) maps to `SessionState::Idle`;
/// - present objects with missing, non-string, or unrecognized `type` fail closed to
///   `SessionState::Unknown`.
#[must_use]
pub fn map_status(status: Option<&Value>) -> SessionState {
    let Some(status) = status else {
        return SessionState::Idle;
    };
    match status.get("type").and_then(Value::as_str) {
        Some("idle") => SessionState::Idle,
        Some("busy" | "retry") => SessionState::Busy,
        Some("permission") => SessionState::Blocked,
        Some("input") => SessionState::HumanDrafting,
        None | Some(_) => SessionState::Unknown,
    }
}

/// Normalizes a v2 `/api/session/active` payload into the same `session_id -> status object` map
/// accepted by [`map_status`]. Supports object maps, `{ "sessions" | "active": [...] }` wrappers,
/// and arrays of session objects or active session ID strings.
fn parse_v2_active_statuses(val: Value) -> Result<Map<String, Value>, ConnectorError> {
    let normalize_list = |arr: &[Value]| -> Result<Map<String, Value>, ConnectorError> {
        let mut out = Map::new();
        for item in arr {
            if let Some(id) = item.as_str() {
                out.insert(id.to_string(), json!({ "type": "busy" }));
                continue;
            }
            let Some(obj) = item.as_object() else {
                return Err(ConnectorError::Drift(
                    "/api/session/active contains invalid entry".to_string(),
                ));
            };
            let Some(id) = obj.get("id").and_then(Value::as_str) else {
                return Err(ConnectorError::Drift(
                    "/api/session/active entry lacks `id`".to_string(),
                ));
            };
            let status_val = if let Some(s) = obj.get("status") {
                if let Some(word) = s.as_str() {
                    json!({ "type": word })
                } else if s.is_object() {
                    s.clone()
                } else {
                    Value::Null
                }
            } else if let Some(t) = obj.get("type") {
                if let Some(word) = t.as_str() {
                    json!({ "type": word })
                } else {
                    Value::Null
                }
            } else {
                json!({ "type": "busy" })
            };
            out.insert(id.to_string(), status_val);
        }
        Ok(out)
    };

    match val {
        Value::Array(arr) => normalize_list(&arr),
        Value::Object(obj) => {
            if let Some(wrapped) = obj.get("sessions").or_else(|| obj.get("active")) {
                let Some(arr) = wrapped.as_array() else {
                    return Err(ConnectorError::Drift(
                        "/api/session/active wrapper field is not an array".to_string(),
                    ));
                };
                return normalize_list(arr);
            }
            // ID-indexed map: every entry must be a status object; reject metadata/wrapper shapes
            // so a blocked session is never misread as absent (`Idle`).
            if obj.values().any(|v| !v.is_object()) {
                return Err(ConnectorError::Drift(
                    "/api/session/active map contains non-object entry".to_string(),
                ));
            }
            Ok(obj)
        }
        _ => Err(ConnectorError::Drift(
            "/api/session/active has unexpected shape".to_string(),
        )),
    }
}

pub struct OpenCodeConnector {
    manifest: ConnectorManifest,
    door: Arc<dyn Door>,
    api_version: Mutex<Option<ApiVersion>>,
}

impl core::fmt::Debug for OpenCodeConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenCodeConnector").finish_non_exhaustive()
    }
}

fn map_err(e: DoorError) -> ConnectorError {
    match e {
        DoorError::Rejected { code, message } => {
            ConnectorError::Unavailable(format!("opencode HTTP {code}: {message}"))
        }
        DoorError::Timeout => ConnectorError::Timeout,
        DoorError::Uncertain(m) | DoorError::Unreachable(m) => ConnectorError::Unavailable(m),
        DoorError::Drift(m) => ConnectorError::Drift(m),
    }
}

impl OpenCodeConnector {
    fn with_door(manifest: ConnectorManifest, door: Arc<dyn Door>) -> Self {
        Self {
            manifest,
            door,
            api_version: Mutex::new(None),
        }
    }

    fn cached_api_version(&self) -> Option<ApiVersion> {
        *self
            .api_version
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set_api_version(&self, version: ApiVersion) {
        *self
            .api_version
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(version);
    }

    fn require_rung(&self) -> Result<(), ConnectorError> {
        if self.manifest.rungs.iter().any(|r| r.id == RUNG_ID) {
            Ok(())
        } else {
            Err(ConnectorError::Unavailable(format!(
                "rung `{RUNG_ID}` disabled"
            )))
        }
    }

    async fn get_raw(&self, route: &str, id: &str) -> Result<Value, DoorError> {
        self.door
            .call(&format!("GET {route}"), json!({ "id": id }))
            .await
    }

    async fn get(&self, route: &str, id: &str) -> Result<Value, ConnectorError> {
        self.get_raw(route, id).await.map_err(map_err)
    }

    fn classify_openapi(doc: &Value, spec_path: &str) -> Result<ApiVersion, ConnectorError> {
        let paths = doc
            .get("paths")
            .and_then(Value::as_object)
            .ok_or_else(|| ConnectorError::Drift(format!("{spec_path} lacks OpenAPI `paths`")))?;
        let have: Vec<String> = paths.keys().map(|k| normalize_route(k)).collect();
        let missing_v2: Vec<&str> = REQUIRED_ROUTES_V2
            .iter()
            .copied()
            .filter(|r| !have.iter().any(|h| h == r))
            .collect();
        if missing_v2.is_empty() {
            return Ok(ApiVersion::V2);
        }
        let missing_v1: Vec<&str> = REQUIRED_ROUTES
            .iter()
            .copied()
            .filter(|r| !have.iter().any(|h| h == r))
            .collect();
        if missing_v1.is_empty() {
            return Ok(ApiVersion::V1);
        }
        let missing = if spec_path == "/openapi.json" {
            missing_v2
        } else {
            missing_v1
        };
        Err(ConnectorError::Drift(format!(
            "opencode {spec_path} lacks {}",
            missing.join(", ")
        )))
    }

    /// Probes `/openapi.json` first (OpenCode v2), falling back to `/doc` (OpenCode v1) on 404/405.
    /// Fails closed to `ConnectorError::Drift` if required routes are missing for both generations.
    async fn detect_api_version(&self) -> Result<ApiVersion, ConnectorError> {
        match self.get_raw("/openapi.json", "").await {
            Ok(doc) => {
                let version = Self::classify_openapi(&doc, "/openapi.json")?;
                self.set_api_version(version);
                Ok(version)
            }
            Err(DoorError::Rejected {
                code: 404 | 405, ..
            }) => {
                let doc = self.get("/doc", "").await?;
                let version = Self::classify_openapi(&doc, "/doc")?;
                self.set_api_version(version);
                Ok(version)
            }
            Err(e) => Err(map_err(e)),
        }
    }

    async fn statuses_for(
        &self,
        version: ApiVersion,
    ) -> Result<Map<String, Value>, ConnectorError> {
        let raw = self.get(version.status_route(), "").await?;
        match version {
            ApiVersion::V1 => raw.as_object().cloned().ok_or_else(|| {
                ConnectorError::Drift("/session/status is not an object".to_string())
            }),
            ApiVersion::V2 => parse_v2_active_statuses(raw),
        }
    }

    async fn statuses(&self) -> Result<Map<String, Value>, ConnectorError> {
        if let Some(version) = self.cached_api_version() {
            return self.statuses_for(version).await;
        }
        match self.get_raw("/session/status", "").await {
            Ok(raw) => raw.as_object().cloned().ok_or_else(|| {
                ConnectorError::Drift("/session/status is not an object".to_string())
            }),
            Err(DoorError::Rejected {
                code: 404 | 405, ..
            }) => {
                let raw = self.get("/api/session/active", "").await?;
                self.set_api_version(ApiVersion::V2);
                parse_v2_active_statuses(raw)
            }
            Err(e) => Err(map_err(e)),
        }
    }

    async fn prompt_for(
        &self,
        version: ApiVersion,
        session: &NativeSessionId,
        text: &str,
        no_reply: bool,
    ) -> Result<Value, DoorError> {
        let mut body = json!({ "parts": [{ "type": "text", "text": text }] });
        if no_reply {
            body["noReply"] = json!(true);
        }
        self.door
            .call(
                version.prompt_method(),
                json!({ "id": session.0, "body": body }),
            )
            .await
    }

    pub(crate) async fn ring_doorbell(
        &self,
        session: &NativeSessionId,
        doorbell: &Doorbell,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require_rung()?;
        let version = self.detect_api_version().await?;
        let state = map_status(self.statuses_for(version).await?.get(&session.0));
        match state {
            SessionState::Blocked | SessionState::HumanDrafting | SessionState::Unknown => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Busy if options.mode == RingMode::IdleOnly => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Idle | SessionState::Busy => {}
        }
        match self
            .prompt_for(version, session, &doorbell.render(), false)
            .await
        {
            Ok(_) => Ok(DeliveryOutcome::Delivered { native_turn: None }),
            Err(DoorError::Timeout | DoorError::Uncertain(_)) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => Err(map_err(e)),
        }
    }

    pub(crate) async fn note_plain(
        &self,
        session: &NativeSessionId,
        note: &QuietNote,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require_rung()?;
        let text = note.render();
        let res = if let Some(version) = self.cached_api_version() {
            self.prompt_for(version, session, &text, true).await
        } else {
            match self.prompt_for(ApiVersion::V1, session, &text, true).await {
                Err(DoorError::Rejected {
                    code: 404 | 405, ..
                }) => {
                    let retry = self.prompt_for(ApiVersion::V2, session, &text, true).await;
                    if retry.is_ok() {
                        self.set_api_version(ApiVersion::V2);
                    }
                    retry
                }
                other => other,
            }
        };
        match res {
            Ok(_) => Ok(DeliveryOutcome::Queued),
            Err(DoorError::Timeout | DoorError::Uncertain(_)) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => Err(map_err(e)),
        }
    }
}

#[async_trait]
impl Connector for OpenCodeConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        CEILING.into_iter().collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let (available, detail) = match self.detect_api_version().await {
            Ok(_) => (true, None),
            Err(e) => (false, Some(e.to_string())),
        };
        Ok(ProbeReport {
            connector_id: CONNECTOR_ID.to_string(),
            harness_version: None,
            available,
            rungs: self
                .manifest
                .rungs
                .iter()
                .map(|r| RungProbe {
                    rung_id: r.id.clone(),
                    available,
                    detail: detail.clone(),
                })
                .collect(),
        })
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        self.require_rung()?;
        let (version, list) = if let Some(version) = self.cached_api_version() {
            (version, self.get(version.sessions_route(), "").await?)
        } else {
            match self.get_raw("/session", "").await {
                Ok(list) => (ApiVersion::V1, list),
                Err(DoorError::Rejected {
                    code: 404 | 405, ..
                }) => {
                    let list = self.get("/api/session", "").await?;
                    self.set_api_version(ApiVersion::V2);
                    (ApiVersion::V2, list)
                }
                Err(e) => return Err(map_err(e)),
            }
        };
        let mut sessions = list.as_array().cloned().ok_or_else(|| {
            ConnectorError::Drift(format!("{} is not a list", version.sessions_route()))
        })?;
        sessions.sort_by_key(|s| {
            std::cmp::Reverse(
                s.pointer("/time/updated")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            )
        });
        let max = self
            .manifest
            .params
            .get("max_sessions")
            .and_then(Value::as_u64)
            .and_then(|m| usize::try_from(m).ok())
            .unwrap_or(5);
        let statuses = self.statuses_for(version).await?;
        let mut out = Vec::new();
        for s in sessions.iter().take(max) {
            let id = s
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| ConnectorError::Drift("session without `id`".to_string()))?;
            out.push(DetectedSession {
                native_id: NativeSessionId(id.to_string()),
                title: s
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or(id)
                    .to_string(),
                connector_id: CONNECTOR_ID.to_string(),
                role: ConnectorRole::Agent,
                state: map_status(statuses.get(id)),
                process: None,
                cwd: s
                    .get("directory")
                    .and_then(Value::as_str)
                    .map(PathBuf::from),
                repo_root: None,
                harness_version: s.get("version").and_then(Value::as_str).map(str::to_string),
                metadata: Map::new(),
            });
        }
        Ok(out)
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        Ok(map_status(self.statuses().await?.get(&session.0)))
    }

    async fn ring(
        &self,
        session: &NativeSessionId,
        doorbell: Cleared<Doorbell>,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.ring_doorbell(session, doorbell.get(), options).await
    }

    async fn note(
        &self,
        session: &NativeSessionId,
        note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.note_plain(session, note.get()).await
    }

    async fn context(
        &self,
        session: &NativeSessionId,
        max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        self.require_rung()?;
        let messages = if let Some(version) = self.cached_api_version() {
            self.get(version.message_route(), &session.0).await?
        } else {
            match self.get_raw("/session/{id}/message", &session.0).await {
                Ok(m) => m,
                Err(DoorError::Rejected {
                    code: 404 | 405, ..
                }) => {
                    let m = self.get("/api/session/{id}/message", &session.0).await?;
                    self.set_api_version(ApiVersion::V2);
                    m
                }
                Err(e) => return Err(map_err(e)),
            }
        };
        let list = messages
            .as_array()
            .ok_or_else(|| ConnectorError::Drift("messages is not a list".to_string()))?;
        let text: Vec<&str> = list
            .iter()
            .filter_map(|m| m.get("parts").and_then(Value::as_array))
            .flatten()
            .filter(|p| p.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|p| p.get("text").and_then(Value::as_str))
            .collect();
        let joined = text.join("\n");
        let mut start = joined.len().saturating_sub(max_bytes);
        while !joined.is_char_boundary(start) {
            start += 1;
        }
        Ok(SessionContext {
            excerpts: vec![ContextExcerpt {
                source: format!("opencode:{}", session.0),
                content: joined[start..].to_string(),
            }],
            truncated: start > 0,
            ..SessionContext::default()
        })
    }

    fn events(&self) -> BoxStream<'static, ConnectorEvent> {
        Box::pin(stream::empty())
    }

    async fn integration_plan(&self) -> Result<IntegrationPlan, ConnectorError> {
        Ok(IntegrationPlan {
            connector_id: CONNECTOR_ID.to_string(),
            already_configured: true,
            steps: Vec::new(),
        })
    }

    async fn apply_integration(&self, _plan: &IntegrationPlan) -> Result<(), ConnectorError> {
        Ok(())
    }
}

pub fn bundled_manifest() -> Result<ConnectorManifest, ConnectorError> {
    toml::from_str(MANIFEST_TOML).map_err(|e| ConnectorError::InvalidManifest(e.to_string()))
}

fn fallback_manifest() -> ConnectorManifest {
    ConnectorManifest {
        schema: agentchat_connector_api::CONNECTOR_MANIFEST_SCHEMA,
        id: CONNECTOR_ID.to_string(),
        name: "OpenCode".to_string(),
        version: semver::Version::new(0, 1, 0),
        role: ConnectorRole::Agent,
        detect: Vec::new(),
        max_capabilities: CEILING.into_iter().collect(),
        rungs: Vec::new(),
        runtime: agentchat_connector_api::Runtime::Builtin,
        params: Map::new(),
        used_surface: agentchat_connector_api::UsedSurface::default(),
    }
}

fn validate_loopback_base_url(base: &str) -> Result<(), ConnectorError> {
    let rest = base.strip_prefix("http://").ok_or_else(|| {
        ConnectorError::InvalidManifest("opencode base_url must be http:// loopback".to_string())
    })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_whitespace)
    {
        return Err(ConnectorError::InvalidManifest(
            "opencode base_url must be http:// loopback".to_string(),
        ));
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (inner, rest_port) = after_bracket.split_once(']').ok_or_else(|| {
            ConnectorError::InvalidManifest("opencode base_url has invalid IPv6 host".to_string())
        })?;
        if !rest_port.is_empty() {
            let Some(port) = rest_port.strip_prefix(':') else {
                return Err(ConnectorError::InvalidManifest(
                    "opencode base_url has invalid IPv6 authority".to_string(),
                ));
            };
            port.parse::<u16>().map_err(|_| {
                ConnectorError::InvalidManifest("opencode base_url has invalid port".to_string())
            })?;
        }
        format!("[{inner}]")
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => {
                p.parse::<u16>().map_err(|_| {
                    ConnectorError::InvalidManifest(
                        "opencode base_url has invalid port".to_string(),
                    )
                })?;
                h.to_string()
            }
            None => authority.to_string(),
        }
    };
    if !matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        return Err(ConnectorError::InvalidManifest(
            "opencode base_url must be http:// loopback".to_string(),
        ));
    }
    Ok(())
}

fn validate(manifest: &ConnectorManifest) -> Result<(), ConnectorError> {
    if manifest.id != CONNECTOR_ID {
        return Err(ConnectorError::InvalidManifest(format!(
            "manifest id `{}`",
            manifest.id
        )));
    }
    let ceiling: BTreeSet<Capability> = CEILING.into_iter().collect();
    if !manifest.max_capabilities.is_subset(&ceiling) {
        return Err(ConnectorError::CeilingExceeded(
            "opencode manifest exceeds ceiling".to_string(),
        ));
    }
    let base = manifest
        .params
        .get("base_url")
        .and_then(Value::as_str)
        .unwrap_or("http://127.0.0.1:4096");
    validate_loopback_base_url(base)
}

#[derive(Debug)]
struct Factory;

impl ConnectorFactory for Factory {
    fn default_manifest(&self) -> ConnectorManifest {
        bundled_manifest().unwrap_or_else(|_| fallback_manifest())
    }

    fn create(
        &self,
        manifest: ConnectorManifest,
        _env: ConnectorEnv,
    ) -> Result<Arc<dyn Connector>, ConnectorError> {
        validate(&manifest)?;
        let base = manifest
            .params
            .get("base_url")
            .and_then(Value::as_str)
            .unwrap_or("http://127.0.0.1:4096")
            .trim_end_matches('/')
            .to_string();
        let timeout = manifest
            .params
            .get("http_timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(5_000);
        Ok(Arc::new(OpenCodeConnector::with_door(
            manifest,
            Arc::new(HttpDoor::new(base, timeout)),
        )))
    }
}

/// Frozen WP-0 factory entry point.
#[must_use]
pub fn factory() -> Box<dyn ConnectorFactory> {
    Box::new(Factory)
}

#[cfg(test)]
#[path = "../../conformance/harness.rs"]
#[macro_use]
mod harness;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::harness::{
        Replay, assert_doorbell_only, doorbell, hostile_doorbell, run_all, run_one,
    };

    replay_door!();
    replay_target!(OpenCodeConnector);

    fn build(
        replay: Replay,
        _scenario: &crate::harness::replay::Scenario,
    ) -> Box<dyn crate::harness::Target> {
        Box::new(OpenCodeConnector::with_door(
            bundled_manifest().unwrap(),
            Arc::new(ReplayDoor::new(replay, "http")),
        ))
    }

    #[tokio::test]
    async fn tier1_replay_conformance() {
        assert!(run_all(env!("CARGO_MANIFEST_DIR"), build).await >= 8);
    }

    #[tokio::test]
    async fn doorbell_only() {
        let bell = hostile_doorbell();
        let (out, observed) = run_one(
            env!("CARGO_MANIFEST_DIR"),
            "idle_wake_doorbell_only",
            &bell,
            build,
        )
        .await;
        assert_eq!(out["outcome"], "delivered");
        assert_doorbell_only(&observed, &bell);
    }

    #[tokio::test]
    async fn doc_probe_runs_before_prompt_async_and_drift_blocks_it() {
        let (_, observed) = run_one(
            env!("CARGO_MANIFEST_DIR"),
            "idle_wake_doorbell_only",
            &doorbell(),
            build,
        )
        .await;
        assert_eq!(observed[0].method, "GET /openapi.json");
        assert_eq!(observed[1].method, "GET /doc");
        assert_eq!(
            observed.last().unwrap().method,
            "POST /session/{id}/prompt_async"
        );
        let script = crate::harness::replay::ReplayScript::parse(
            r#"{"scenario":"x","op":"ring","session":"ses_1","expect":{"error":"drift"}}
{"door":"http","method":"GET /openapi.json","params":{},"error":{"code":404,"message":"not found"}}
{"door":"http","method":"GET /doc","params":{},"result":{"openapi":"3.1.0","paths":{"/session":{},"/session/status":{},"/session/{sessionID}/message":{},"/session/{sessionID}/prompt":{}}}}"#,
        )
        .unwrap();
        let replay = Replay::new(script);
        let c = OpenCodeConnector::with_door(
            bundled_manifest().unwrap(),
            Arc::new(ReplayDoor::new(replay.clone(), "http")),
        );
        let err = c
            .ring_doorbell(
                &NativeSessionId("ses_1".into()),
                &doorbell(),
                RingOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ConnectorError::Drift(ref m) if m.contains("prompt_async")));
        assert!(
            replay
                .observed()
                .iter()
                .all(|o| !o.method.starts_with("POST"))
        );
    }

    #[test]
    fn route_normalization_and_loopback_base_url() {
        assert_eq!(
            normalize_route("/session/{sessionID}/prompt_async"),
            "/session/{id}/prompt_async"
        );
        let mut m = bundled_manifest().unwrap();
        validate(&m).unwrap();
        m.params
            .insert("base_url".to_string(), json!("http://[::1]:4096"));
        validate(&m).unwrap();
        for bad in [
            "http://evil.example:4096",
            "http://127.0.0.1:4096@evil.example",
            "http://127.0.0.1@evil.example:4096",
            "https://127.0.0.1:4096",
        ] {
            m.params.insert("base_url".to_string(), json!(bad));
            assert!(validate(&m).is_err(), "{bad} must be rejected");
        }
    }

    #[tokio::test]
    async fn http_door_talks_to_a_loopback_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            req
        });
        let door = HttpDoor::new(format!("http://127.0.0.1:{port}"), 2_000);
        let got = door
            .call(
                "POST /session/{id}/prompt_async",
                json!({"id": "ses_1", "body": {"parts": [{"type": "text", "text": "x"}]}}),
            )
            .await
            .unwrap();
        assert_eq!(got, Value::Null);
        let req = server.await.unwrap();
        assert!(req.starts_with("POST /session/ses_1/prompt_async HTTP/1.1"));
        assert!(
            door.call("GET /session/{id}/message", json!({"id": "../x"}))
                .await
                .is_err()
        );
    }

    #[test]
    fn map_status_fails_closed_on_malformed_or_unknown_objects() {
        assert_eq!(map_status(None), SessionState::Idle);
        assert_eq!(
            map_status(Some(&json!({"type": "idle"}))),
            SessionState::Idle
        );
        assert_eq!(
            map_status(Some(&json!({"type": "busy"}))),
            SessionState::Busy
        );
        assert_eq!(
            map_status(Some(&json!({"type": "retry"}))),
            SessionState::Busy
        );
        assert_eq!(
            map_status(Some(&json!({"type": "permission"}))),
            SessionState::Blocked
        );
        assert_eq!(
            map_status(Some(&json!({"type": "input"}))),
            SessionState::HumanDrafting
        );
        for malformed in [
            json!({}),
            json!({"type": null}),
            json!({"type": 42}),
            json!({"type": "unexpected"}),
            json!("idle"),
            Value::Null,
        ] {
            assert_eq!(
                map_status(Some(&malformed)),
                SessionState::Unknown,
                "present malformed status {malformed} must fail closed to Unknown"
            );
        }
    }

    #[tokio::test]
    async fn ring_refuses_malformed_session_status_without_posting() {
        for status_entry in [r#"{}"#, r#"{"type":"mystery"}"#, r#"{"type":123}"#] {
            let script = crate::harness::replay::ReplayScript::parse(&format!(
                r#"{{"scenario":"malformed","op":"ring","session":"ses_1","expect":{{"outcome":"refused","state":"unknown"}}}}
{{"door":"http","method":"GET /openapi.json","params":{{}},"error":{{"code":404,"message":"not found"}}}}
{{"door":"http","method":"GET /doc","params":{{}},"result":{{"openapi":"3.1.0","paths":{{"/session":{{}},"/session/status":{{}},"/session/{{sessionID}}/message":{{}},"/session/{{sessionID}}/prompt_async":{{}}}}}}}}
{{"door":"http","method":"GET /session/status","params":{{}},"result":{{"ses_1":{status_entry}}}}}"#
            ))
            .unwrap();
            let replay = Replay::new(script);
            let c = OpenCodeConnector::with_door(
                bundled_manifest().unwrap(),
                Arc::new(ReplayDoor::new(replay.clone(), "http")),
            );
            let outcome = c
                .ring_doorbell(
                    &NativeSessionId("ses_1".into()),
                    &doorbell(),
                    RingOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(
                outcome,
                DeliveryOutcome::Refused {
                    state: SessionState::Unknown
                }
            );
            assert!(
                replay
                    .observed()
                    .iter()
                    .all(|o| !o.method.starts_with("POST")),
                "must not POST prompt_async when status is Unknown ({status_entry})"
            );
        }
    }

    #[tokio::test]
    async fn v2_api_discovery_wake_quiet_note_and_drift() {
        // 1. v2 OpenAPI probe + v2 discovery (array shape in /api/session/active)
        let v2_openapi = r#"{"openapi":"3.1.1","info":{"title":"opencode","version":"2.5.1"},"paths":{"/api/session":{},"/api/session/active":{},"/api/session/{sessionID}/prompt":{},"/api/session/{sessionID}/message":{}}}"#;
        let script = crate::harness::replay::ReplayScript::parse(&format!(
            r#"{{"scenario":"v2_flow","op":"probe","expect":{{}}}}
{{"door":"http","method":"GET /openapi.json","params":{{}},"result":{v2_openapi}}}
{{"door":"http","method":"GET /api/session","params":{{}},"result":[{{"id":"ses_1","title":"idle-task","directory":"/work/a","version":"2.5.1","time":{{"updated":10}}}},{{"id":"ses_2","title":"busy-task","directory":"/work/b","version":"2.5.1","time":{{"updated":20}}}},{{"id":"ses_3","title":"perm-task","directory":"/work/c","version":"2.5.1","time":{{"updated":15}}}}]}}
{{"door":"http","method":"GET /api/session/active","params":{{}},"result":[{{"id":"ses_2","status":"busy"}},{{"id":"ses_3","status":"permission"}}]}}
{{"door":"http","method":"GET /openapi.json","params":{{}},"result":{v2_openapi}}}
{{"door":"http","method":"GET /api/session/active","params":{{}},"result":[{{"id":"ses_2","status":"busy"}}]}}
{{"door":"http","method":"POST /api/session/{{id}}/prompt","params":{{"id":"ses_1","body":{{"parts":[{{"type":"text","text":"$ANY"}}],"noReply":"$ABSENT"}}}},"result":null}}
{{"door":"http","method":"POST /api/session/{{id}}/prompt","params":{{"id":"ses_1","body":{{"parts":[{{"type":"text","text":"$ANY"}}],"noReply":true}}}},"result":null}}"#
        ))
        .unwrap();
        let replay = Replay::new(script);
        let c = OpenCodeConnector::with_door(
            bundled_manifest().unwrap(),
            Arc::new(ReplayDoor::new(replay.clone(), "http")),
        );

        let probe = Connector::probe(&c).await.unwrap();
        assert!(probe.available);

        let sessions = Connector::discover(&c).await.unwrap();
        assert_eq!(sessions.len(), 3);
        assert_eq!(sessions[0].native_id.0, "ses_2");
        assert_eq!(sessions[0].state, SessionState::Busy);
        assert_eq!(sessions[1].native_id.0, "ses_3");
        assert_eq!(sessions[1].state, SessionState::Blocked);
        assert_eq!(sessions[2].native_id.0, "ses_1");
        assert_eq!(sessions[2].state, SessionState::Idle);

        let outcome = c
            .ring_doorbell(
                &NativeSessionId("ses_1".into()),
                &doorbell(),
                RingOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, DeliveryOutcome::Delivered { native_turn: None });

        let note_outcome = c
            .note_plain(
                &NativeSessionId("ses_1".into()),
                &crate::harness::quiet_note(),
            )
            .await
            .unwrap();
        assert_eq!(note_outcome, DeliveryOutcome::Queued);
        replay.check(&json!({})).unwrap();
    }

    #[tokio::test]
    async fn v2_api_drift_fails_closed_without_posting() {
        let script = crate::harness::replay::ReplayScript::parse(
            r#"{"scenario":"v2_drift","op":"ring","session":"ses_1","expect":{"error":"drift"}}
{"door":"http","method":"GET /openapi.json","params":{},"result":{"openapi":"3.1.1","paths":{"/api/session":{},"/api/session/active":{},"/api/session/{sessionID}/message":{}}}}"#,
        )
        .unwrap();
        let replay = Replay::new(script);
        let c = OpenCodeConnector::with_door(
            bundled_manifest().unwrap(),
            Arc::new(ReplayDoor::new(replay.clone(), "http")),
        );
        let err = c
            .ring_doorbell(
                &NativeSessionId("ses_1".into()),
                &doorbell(),
                RingOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, ConnectorError::Drift(ref m) if m.contains("/api/session/{id}/prompt"))
        );
        assert!(
            replay
                .observed()
                .iter()
                .all(|o| !o.method.starts_with("POST"))
        );
    }

    #[test]
    fn v2_active_status_mapping_handles_lists_wrappers_and_malformed_shapes() {
        let from_ids = parse_v2_active_statuses(json!(["ses_1"])).unwrap();
        assert_eq!(map_status(from_ids.get("ses_1")), SessionState::Busy);
        assert_eq!(map_status(from_ids.get("ses_idle")), SessionState::Idle);

        let from_wrapper = parse_v2_active_statuses(json!({
            "sessions": [
                {"id": "a", "status": "input"},
                {"id": "b", "status": {"type": "permission"}},
                {"id": "c", "status": 99}
            ]
        }))
        .unwrap();
        assert_eq!(
            map_status(from_wrapper.get("a")),
            SessionState::HumanDrafting
        );
        assert_eq!(map_status(from_wrapper.get("b")), SessionState::Blocked);
        assert_eq!(map_status(from_wrapper.get("c")), SessionState::Unknown);

        assert!(matches!(
            parse_v2_active_statuses(json!(42)),
            Err(ConnectorError::Drift(_))
        ));
    }

    #[tokio::test]
    async fn post_send_malformed_2xx_body_maps_to_uncertain() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            for idx in 0..3 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await.unwrap();
                let resp = match idx {
                    0 => {
                        let body = json!({
                            "openapi": "3.1.1",
                            "paths": {
                                "/api/session": {},
                                "/api/session/active": {},
                                "/api/session/{sessionID}/prompt": {},
                                "/api/session/{sessionID}/message": {}
                            }
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    1 => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
                    _ => "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{broken".to_string(),
                };
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let door = HttpDoor::new(format!("http://127.0.0.1:{port}"), 2_000);
        let c = OpenCodeConnector::with_door(bundled_manifest().unwrap(), Arc::new(door));
        let out = c
            .ring_doorbell(
                &NativeSessionId("ses_1".into()),
                &doorbell(),
                RingOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(out, DeliveryOutcome::Uncertain);
        server.await.unwrap();
    }
}
