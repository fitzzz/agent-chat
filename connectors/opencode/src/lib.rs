#![forbid(unsafe_code)]

//! WP-4 OpenCode agent connector over `opencode serve` REST.
//!
//! The `/doc` OpenAPI document is verified BEFORE every `prompt_async`; if the experimental
//! routes shift, the connector reports `Drift` cleanly instead of guessing. Doorbells use
//! `POST /session/{id}/prompt_async`; quiet notes use the same route with `noReply: true`
//! (recorded in history, no model turn); context is read from `GET /session/{id}/message`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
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

/// Routes (normalized `{id}` form) the connector depends on.
pub const REQUIRED_ROUTES: [&str; 4] = [
    "/session",
    "/session/status",
    "/session/{id}/prompt_async",
    "/session/{id}/message",
];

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
        Rejected { code: i64, message: String },
        Timeout,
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

impl HttpDoor {
    #[allow(
        deprecated,
        reason = "ring is the workspace's only rustls provider; best-effort install so reqwest can build a client"
    )]
    fn new(base: String, timeout_ms: u64) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(timeout_ms))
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
        let req = match verb {
            "GET" => client.get(&url),
            "POST" => client
                .post(&url)
                .json(params.get("body").unwrap_or(&Value::Null)),
            other => return Err(DoorError::Unreachable(format!("verb `{other}`"))),
        };
        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                DoorError::Timeout
            } else {
                DoorError::Unreachable(e.to_string())
            }
        })?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| {
            if e.is_timeout() {
                DoorError::Timeout
            } else {
                DoorError::Drift(e.to_string())
            }
        })?;
        if !status.is_success() {
            return Err(DoorError::Rejected {
                code: i64::from(status.as_u16()),
                message: text.chars().take(300).collect(),
            });
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).map_err(|e| DoorError::Drift(format!("non-JSON body: {e}")))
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

pub struct OpenCodeConnector {
    manifest: ConnectorManifest,
    door: Arc<dyn Door>,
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
        DoorError::Unreachable(m) => ConnectorError::Unavailable(m),
        DoorError::Drift(m) => ConnectorError::Drift(m),
    }
}

impl OpenCodeConnector {
    fn with_door(manifest: ConnectorManifest, door: Arc<dyn Door>) -> Self {
        Self { manifest, door }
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

    async fn get(&self, route: &str, id: &str) -> Result<Value, ConnectorError> {
        self.door
            .call(&format!("GET {route}"), json!({ "id": id }))
            .await
            .map_err(map_err)
    }

    /// Verifies the `/doc` OpenAPI surface; returns missing routes.
    async fn missing_routes(&self) -> Result<Vec<&'static str>, ConnectorError> {
        let doc = self.get("/doc", "").await?;
        let paths = doc
            .get("paths")
            .and_then(Value::as_object)
            .ok_or_else(|| ConnectorError::Drift("/doc lacks OpenAPI `paths`".to_string()))?;
        let have: Vec<String> = paths.keys().map(|k| normalize_route(k)).collect();
        Ok(REQUIRED_ROUTES
            .iter()
            .copied()
            .filter(|r| !have.iter().any(|h| h == r))
            .collect())
    }

    async fn statuses(&self) -> Result<Map<String, Value>, ConnectorError> {
        self.get("/session/status", "")
            .await?
            .as_object()
            .cloned()
            .ok_or_else(|| ConnectorError::Drift("/session/status is not an object".to_string()))
    }

    async fn prompt(
        &self,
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
                "POST /session/{id}/prompt_async",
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
        let missing = self.missing_routes().await?;
        if !missing.is_empty() {
            return Err(ConnectorError::Drift(format!(
                "opencode /doc lacks {}",
                missing.join(", ")
            )));
        }
        let state = map_status(self.statuses().await?.get(&session.0));
        match state {
            SessionState::Blocked | SessionState::HumanDrafting | SessionState::Unknown => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Busy if options.mode == RingMode::IdleOnly => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Idle | SessionState::Busy => {}
        }
        match self.prompt(session, &doorbell.render(), false).await {
            Ok(_) if state == SessionState::Busy => Ok(DeliveryOutcome::Queued),
            Ok(_) => Ok(DeliveryOutcome::Delivered { native_turn: None }),
            Err(DoorError::Timeout) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => Err(map_err(e)),
        }
    }

    pub(crate) async fn note_plain(
        &self,
        session: &NativeSessionId,
        note: &QuietNote,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require_rung()?;
        match self.prompt(session, &note.render(), true).await {
            Ok(_) => Ok(DeliveryOutcome::Queued),
            Err(DoorError::Timeout) => Ok(DeliveryOutcome::Uncertain),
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
        let (available, detail) = match self.missing_routes().await {
            Ok(m) if m.is_empty() => (true, None),
            Ok(m) => (false, Some(format!("/doc lacks {}", m.join(", ")))),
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
        let list = self.get("/session", "").await?;
        let mut sessions = list
            .as_array()
            .cloned()
            .ok_or_else(|| ConnectorError::Drift("/session is not a list".to_string()))?;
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
        let statuses = self.statuses().await?;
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
        let messages = self.get("/session/{id}/message", &session.0).await?;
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
        assert_eq!(observed[0].method, "GET /doc");
        assert_eq!(
            observed.last().unwrap().method,
            "POST /session/{id}/prompt_async"
        );
        let script = crate::harness::replay::ReplayScript::parse(
            r#"{"scenario":"x","op":"ring","session":"ses_1","expect":{"error":"drift"}}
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
}
