#![forbid(unsafe_code)]

//! WP-4 Herdr host connector over the `hc` OpenRPC socket.
//!
//! Safeguards enforced in code:
//! - **never `--force`**: every `terminal.send` carries an explicit `"force": false`;
//! - **60 s draft guard**: `terminal.send` passes `timeout = params.draft_wait_s` (default 60) so
//!   `hc` waits for a person's unfinished draft; a draft that outlasts it is `Refused`;
//! - `blocked` terminals (permission/question dialogs) are `Refused` before any write;
//! - working and `done` terminals are steered directly via `terminal.send` (never `"if": "idle"`,
//!   which rejects `done` and `working` turns in `hc`);
//! - `terminal.label` pins durable share labels; bare `herdr` / `herdr-app` CLIs are never run.

mod door;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorEvent,
    ConnectorFactory, ConnectorManifest, ConnectorRole, ContextExcerpt, DeliveryOutcome,
    DetectedSession, IntegrationPlan, IntegrationStep, NativeSessionId, ProbeReport, ProcessRef,
    RingMode, RingOptions, RungProbe, SessionContext, SessionState,
};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Map, Value, json};

use crate::door::{Door, DoorError, HcSocketDoor};

/// Stable connector id.
pub const CONNECTOR_ID: &str = "herdr";
/// The single `hc` OpenRPC rung.
pub const RUNG_ID: &str = "hc-openrpc";
const MANIFEST_TOML: &str = include_str!("../connector.toml");

/// Compiled capability ceiling: manifests and overlays can never exceed it (Law L8).
pub const CEILING: [Capability; 4] = [
    Capability::Discover,
    Capability::ReportState,
    Capability::WakeIdle,
    Capability::ReadContext,
];

/// `hc` methods this connector depends on (probed via `hello`).
pub const REQUIRED_METHODS: [&str; 5] = [
    "terminal.list",
    "terminal.get",
    "terminal.send",
    "terminal.label",
    "terminal.read",
];

fn param_str<'a>(m: &'a ConnectorManifest, key: &str, default: &'a str) -> &'a str {
    m.params.get(key).and_then(Value::as_str).unwrap_or(default)
}

fn param_u64(m: &ConnectorManifest, key: &str, default: u64) -> u64 {
    m.params.get(key).and_then(Value::as_u64).unwrap_or(default)
}

/// Maps an `hc` OSC 7501 status value on a live terminal to a `SessionState`.
///
/// - `null` (a silent live terminal that has not emitted OSC 7501) and `idle` / `done` / `error`
///   map to [`SessionState::Idle`] so both direct sends and Step-2 enclosing host guards steer
///   them immediately (`hc terminal.send` with `force: false` still enforces blocked-dialog and
///   60 s draft protection).
/// - Non-null unrecognized or malformed status objects fail closed to [`SessionState::Unknown`].
#[must_use]
pub fn map_status(status: &Value) -> SessionState {
    if status.is_null() {
        return SessionState::Idle;
    }
    match status.get("state").and_then(Value::as_str) {
        Some("idle" | "done" | "error") => SessionState::Idle,
        Some("working") => SessionState::Busy,
        Some("blocked") => SessionState::Blocked,
        _ => SessionState::Unknown,
    }
}

fn map_door_err(e: DoorError) -> ConnectorError {
    match e {
        DoorError::Rejected { code, message } => {
            ConnectorError::Unavailable(format!("hc error {code}: {message}"))
        }
        DoorError::Timeout | DoorError::Uncertain(_) => ConnectorError::Timeout,
        DoorError::Unreachable(m) => ConnectorError::Unavailable(m),
        DoorError::Drift(m) => ConnectorError::Drift(m),
    }
}

/// The Herdr connector.
pub struct HerdrConnector {
    manifest: ConnectorManifest,
    env: ConnectorEnv,
    door: Arc<dyn Door>,
    /// Binds each discovered terminal address to its originating `hc` control socket (CM-41).
    terminal_endpoints: Mutex<BTreeMap<String, String>>,
}

impl core::fmt::Debug for HerdrConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HerdrConnector")
            .field("version", &self.manifest.version)
            .finish()
    }
}

impl HerdrConnector {
    fn with_door(manifest: ConnectorManifest, env: ConnectorEnv, door: Arc<dyn Door>) -> Self {
        Self {
            manifest,
            env,
            door,
            terminal_endpoints: Mutex::new(BTreeMap::new()),
        }
    }

    fn rung_enabled(&self) -> bool {
        self.manifest.rungs.iter().any(|r| r.id == RUNG_ID)
    }

    fn require_rung(&self) -> Result<(), ConnectorError> {
        if self.rung_enabled() {
            Ok(())
        } else {
            Err(ConnectorError::Unavailable(format!(
                "rung `{RUNG_ID}` disabled"
            )))
        }
    }

    fn method<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        param_str(&self.manifest, key, default)
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, ConnectorError> {
        self.door.call(method, params).await.map_err(map_door_err)
    }

    async fn call_for_terminal(
        &self,
        terminal: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, DoorError> {
        let bound = self
            .terminal_endpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(terminal)
            .cloned();
        if let Some(ep) = bound {
            self.door.call_endpoint(&ep, method, params).await
        } else {
            self.door.call(method, params).await
        }
    }

    fn session_from(&self, t: &Value) -> Result<Option<DetectedSession>, ConnectorError> {
        let address = t
            .get("address")
            .and_then(Value::as_str)
            .ok_or_else(|| ConnectorError::Drift("terminal without `address`".to_string()))?;
        // Skip remote-machine terminals bridged over Herdr SSH (e.g. "omarchy-threadripper/t19bn").
        // Only local terminals running on this computer belong to this daemon's SessionGraph.
        if address.contains('/')
            || t.get("machine")
                .and_then(Value::as_str)
                .is_some_and(|m| !m.is_empty())
        {
            return Ok(None);
        }
        if t.get("state").and_then(Value::as_str) != Some("live") {
            return Ok(None);
        }
        let process = t
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok())
            .and_then(|pid| {
                let pid = serde_json::from_value(json!(pid)).ok()?;
                self.env.processes.info(pid).map(|info| ProcessRef {
                    pid: info.pid,
                    started_at_ms: info.started_at_ms,
                })
            });
        let mut metadata = Map::new();
        if let Some(fg) = t.pointer("/foreground/pid").and_then(Value::as_u64) {
            metadata.insert("foreground_pid".to_string(), json!(fg));
        }
        if let Some(labels) = t.get("labels").filter(|l| l.is_object()) {
            metadata.insert("labels".to_string(), labels.clone());
        }
        let title = t
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                t.get("title")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(address)
            .to_string();
        let cwd = t
            .pointer("/foreground/cwd")
            .or_else(|| t.get("cwd"))
            .and_then(Value::as_str)
            .map(PathBuf::from);
        Ok(Some(DetectedSession {
            native_id: NativeSessionId(address.to_string()),
            title,
            connector_id: CONNECTOR_ID.to_string(),
            role: ConnectorRole::Host,
            state: t.get("status").map_or(SessionState::Idle, map_status),
            process,
            cwd,
            repo_root: None,
            harness_version: None,
            metadata,
        }))
    }

    /// Doorbell wake/steer through `terminal.send` (zero peer free text; never `--force`).
    ///
    /// Never passes `"if": "idle"`: `hc` reports finished agent turns as `status.state = "done"`
    /// (and silent terminals as `status = null`), both of which `"if": "idle"` rejects with
    /// `status_mismatch`. Under default delivery (`RingMode::IdleOrQueue`), working terminals are
    /// steered directly through `terminal.send` (`"force": false` still refuses `blocked` dialogs
    /// and waits for any unfinished human draft).
    pub(crate) async fn ring_doorbell(
        &self,
        session: &NativeSessionId,
        doorbell: &Doorbell,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require_rung()?;
        let state = Connector::state(self, session).await?;
        match state {
            SessionState::Blocked | SessionState::HumanDrafting | SessionState::Unknown => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Busy if options.mode == RingMode::IdleOnly => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Idle | SessionState::Busy => {}
        }
        let params = json!({
            "terminal": session.0,
            "text": doorbell.render(),
            "force": false,
            "timeout": param_u64(&self.manifest, "draft_wait_s", 60),
        });
        match self
            .call_for_terminal(
                &session.0,
                self.method("send_method", "terminal.send"),
                params,
            )
            .await
        {
            Ok(result) => Ok(match result.get("turn").and_then(Value::as_u64) {
                Some(turn) => DeliveryOutcome::Delivered {
                    native_turn: Some(turn.to_string()),
                },
                // Text went in but the answer shape is unknown: never claim or retry.
                None => DeliveryOutcome::Uncertain,
            }),
            Err(DoorError::Timeout | DoorError::Uncertain(_) | DoorError::Drift(_)) => {
                Ok(DeliveryOutcome::Uncertain)
            }
            Err(DoorError::Rejected { message, .. }) => {
                let lower = message.to_ascii_lowercase();
                if lower.contains("draft") {
                    Ok(DeliveryOutcome::Refused {
                        state: SessionState::HumanDrafting,
                    })
                } else if lower.contains("blocked") {
                    Ok(DeliveryOutcome::Refused {
                        state: SessionState::Blocked,
                    })
                } else if lower.contains("working") || lower.contains("status") {
                    Ok(DeliveryOutcome::Refused {
                        state: SessionState::Busy,
                    })
                } else {
                    Err(ConnectorError::Unavailable(format!(
                        "hc refused send: {message}"
                    )))
                }
            }
            Err(DoorError::Unreachable(m)) => Err(ConnectorError::Unavailable(m)),
        }
    }

    /// Herdr has no non-waking note door; quiet notes go to the agent or the inbox digest.
    pub(crate) async fn note_plain(
        &self,
        _session: &NativeSessionId,
        _note: &QuietNote,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        Err(ConnectorError::Unavailable(
            "herdr has no non-waking note door".to_string(),
        ))
    }

    /// Durable share pin via `terminal.label` (`key=value`; an empty value removes the label).
    pub async fn pin_label(
        &self,
        session: &NativeSessionId,
        key: &str,
        value: &str,
    ) -> Result<(), ConnectorError> {
        self.require_rung()?;
        let safe_key: String = key
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .collect();
        if safe_key.is_empty() {
            return Err(ConnectorError::InvalidManifest(
                "empty label key".to_string(),
            ));
        }
        let mut labels = Map::new();
        labels.insert(safe_key, json!(value));
        self.call_for_terminal(
            &session.0,
            self.method("label_method", "terminal.label"),
            json!({ "terminal": session.0, "labels": labels }),
        )
        .await
        .map_err(map_door_err)
        .map(|_| ())
    }
}

#[async_trait]
impl Connector for HerdrConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        CEILING.into_iter().collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let hello = self.call("hello", json!({})).await;
        let required = [
            self.method("list_method", "terminal.list"),
            self.method("get_method", "terminal.get"),
            self.method("send_method", "terminal.send"),
            self.method("label_method", "terminal.label"),
            self.method("read_method", "terminal.read"),
        ];
        let (available, version, detail) = match &hello {
            Ok(v) => {
                let methods: Vec<&str> = v
                    .get("methods")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let missing: Vec<&str> = required
                    .iter()
                    .copied()
                    .filter(|m| !methods.contains(m))
                    .collect();
                let version = v
                    .get("version")
                    .and_then(Value::as_str)
                    .map(|s| format!("hc {s}"));
                if missing.is_empty() {
                    (true, version, None)
                } else {
                    (
                        false,
                        version,
                        Some(format!("hc lacks {}", missing.join(", "))),
                    )
                }
            }
            Err(e) => (false, None, Some(e.to_string())),
        };
        Ok(ProbeReport {
            connector_id: CONNECTOR_ID.to_string(),
            harness_version: version,
            available: available && self.rung_enabled(),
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
        let candidates = self.door.candidate_endpoints();
        let endpoints_to_query: Vec<Option<String>> = if candidates.is_empty() {
            vec![None]
        } else {
            candidates.into_iter().map(Some).collect()
        };
        let mut out = Vec::new();
        let mut new_bindings = BTreeMap::new();
        let mut last_err: Option<ConnectorError> = None;
        let mut any_ok = false;
        for ep in &endpoints_to_query {
            let res = match ep {
                Some(sock) => self
                    .door
                    .call_endpoint(
                        sock,
                        self.method("list_method", "terminal.list"),
                        json!({ "all": false }),
                    )
                    .await
                    .map_err(map_door_err),
                None => {
                    self.call(
                        self.method("list_method", "terminal.list"),
                        json!({ "all": false }),
                    )
                    .await
                }
            };
            match res {
                Ok(result) => {
                    any_ok = true;
                    let terminals = result
                        .get("terminals")
                        .and_then(Value::as_array)
                        .ok_or_else(|| {
                            ConnectorError::Drift(
                                "terminal.list result lacks `terminals`".to_string(),
                            )
                        })?;
                    for t in terminals {
                        if let Some(s) = self.session_from(t)? {
                            if let Some(sock) = ep {
                                new_bindings.insert(s.native_id.0.clone(), sock.clone());
                            }
                            out.push(s);
                        }
                    }
                }
                Err(ConnectorError::Drift(m)) => return Err(ConnectorError::Drift(m)),
                Err(e) => last_err = Some(e),
            }
        }
        if !any_ok && let Some(err) = last_err {
            return Err(err);
        }
        if any_ok {
            *self
                .terminal_endpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = new_bindings;
        }
        Ok(out)
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        self.require_rung()?;
        let t = self
            .call_for_terminal(
                &session.0,
                self.method("get_method", "terminal.get"),
                json!({ "terminal": session.0 }),
            )
            .await
            .map_err(map_door_err)?;
        if t.get("address").is_none() {
            return Err(ConnectorError::Drift(
                "terminal.get result lacks `address`".to_string(),
            ));
        }
        if t.get("state").and_then(Value::as_str) == Some("finished") {
            return Err(ConnectorError::SessionNotFound(session.0.clone()));
        }
        if t.get("state").and_then(Value::as_str) != Some("live") {
            return Ok(SessionState::Unknown);
        }
        Ok(t.get("status").map_or(SessionState::Idle, map_status))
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
        let r = self
            .call_for_terminal(
                &session.0,
                self.method("read_method", "terminal.read"),
                json!({ "terminal": session.0, "lines": param_u64(&self.manifest, "context_lines", 200) }),
            )
            .await
            .map_err(map_door_err)?;
        let text = r.get("text").and_then(Value::as_str).ok_or_else(|| {
            ConnectorError::Drift("terminal.read result lacks `text`".to_string())
        })?;
        let (content, truncated) = tail(text, max_bytes);
        Ok(SessionContext {
            excerpts: vec![ContextExcerpt {
                source: format!("herdr:{}", session.0),
                content,
            }],
            truncated: truncated || r.get("complete").and_then(Value::as_bool) == Some(false),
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
            steps: vec![IntegrationStep {
                description: "Shared Herdr terminals are pinned with an `agentchat.share` label via terminal.label (no files changed)".to_string(),
                target_path: None,
                reversible: true,
            }],
        })
    }

    async fn apply_integration(&self, _plan: &IntegrationPlan) -> Result<(), ConnectorError> {
        Ok(())
    }
}

/// Keeps the last `max_bytes` of `text` on a char boundary.
fn tail(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    let mut start = text.len() - max_bytes;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    (text[start..].to_string(), true)
}

fn fallback_manifest() -> ConnectorManifest {
    ConnectorManifest {
        schema: agentchat_connector_api::CONNECTOR_MANIFEST_SCHEMA,
        id: CONNECTOR_ID.to_string(),
        name: "Herdr (hc OpenRPC)".to_string(),
        version: semver::Version::new(0, 1, 0),
        role: ConnectorRole::Host,
        detect: Vec::new(),
        max_capabilities: CEILING.into_iter().collect(),
        rungs: Vec::new(),
        runtime: agentchat_connector_api::Runtime::Builtin,
        params: Map::new(),
        used_surface: agentchat_connector_api::UsedSurface::default(),
    }
}

/// Parses the bundled `connector.toml`.
pub fn bundled_manifest() -> Result<ConnectorManifest, ConnectorError> {
    toml::from_str(MANIFEST_TOML).map_err(|e| ConnectorError::InvalidManifest(e.to_string()))
}

fn validate(manifest: &ConnectorManifest) -> Result<(), ConnectorError> {
    if manifest.id != CONNECTOR_ID {
        return Err(ConnectorError::InvalidManifest(format!(
            "manifest id `{}` is not `{CONNECTOR_ID}`",
            manifest.id
        )));
    }
    let ceiling: BTreeSet<Capability> = CEILING.into_iter().collect();
    if !manifest.max_capabilities.is_subset(&ceiling) {
        return Err(ConnectorError::CeilingExceeded(
            "herdr manifest exceeds compiled ceiling".to_string(),
        ));
    }
    Ok(())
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
        env: ConnectorEnv,
    ) -> Result<Arc<dyn Connector>, ConnectorError> {
        validate(&manifest)?;
        let door = HcSocketDoor::new(
            env.clone(),
            param_str(&manifest, "socket_env", "HC_TERMINAL_SOCKET").to_string(),
            manifest
                .params
                .get("socket_path")
                .and_then(Value::as_str)
                .map(str::to_string),
            param_u64(&manifest, "rpc_timeout_ms", 5_000),
        );
        Ok(Arc::new(HerdrConnector::with_door(
            manifest,
            env,
            Arc::new(door),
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

    use agentchat_testkit::FakeSpawner;
    use serde_json::json;

    use super::*;
    use crate::harness::{
        Replay, assert_doorbell_only, doorbell, hostile_doorbell, run_all, run_one,
    };

    replay_door!();
    replay_target!(HerdrConnector);

    fn build(
        replay: Replay,
        scenario: &crate::harness::replay::Scenario,
    ) -> Box<dyn crate::harness::Target> {
        let (env, _) = crate::harness::env(&scenario.env, Arc::new(FakeSpawner::default()));
        let door = Arc::new(ReplayDoor::new(replay, "host_rpc"));
        Box::new(HerdrConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            door,
        ))
    }

    #[tokio::test]
    async fn tier1_replay_conformance() {
        let n = run_all(env!("CARGO_MANIFEST_DIR"), build).await;
        assert!(n >= 8);
    }

    #[tokio::test]
    async fn never_force() {
        for stem in [
            "idle_wake_doorbell_only",
            "busy_queue_no_interrupt",
            "draft_collision_refused",
            "uncertain_mid_call_timeout",
        ] {
            let (_, observed) = run_one(env!("CARGO_MANIFEST_DIR"), stem, &doorbell(), build).await;
            for call in observed.iter().filter(|c| c.method == "terminal.send") {
                assert_eq!(
                    call.params["force"],
                    json!(false),
                    "{stem}: force must be explicit false"
                );
                assert!(
                    call.params.get("if").is_none(),
                    "{stem}: must not pass `if: idle` (rejects `done` and `working` turns in hc)"
                );
                assert_eq!(call.params["timeout"], json!(60), "60 s draft guard");
            }
        }
        // Blocked terminals never see a send at all.
        let (_, observed) = run_one(
            env!("CARGO_MANIFEST_DIR"),
            "blocked_refused_no_force",
            &doorbell(),
            build,
        )
        .await;
        assert!(observed.iter().all(|c| c.method != "terminal.send"));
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
    async fn disabled_rung_and_ceiling() {
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let mut m = bundled_manifest().unwrap();
        m.rungs.clear();
        let replay = Replay::new(crate::harness::load(
            env!("CARGO_MANIFEST_DIR"),
            "busy_queue_no_interrupt",
            &doorbell(),
        ));
        let c = HerdrConnector::with_door(
            m,
            env.clone(),
            Arc::new(ReplayDoor::new(replay, "host_rpc")),
        );
        assert!(matches!(
            c.ring_doorbell(
                &NativeSessionId("t7".into()),
                &doorbell(),
                RingOptions::default()
            )
            .await,
            Err(ConnectorError::Unavailable(_))
        ));
        let mut wide = bundled_manifest().unwrap();
        wide.max_capabilities.insert(Capability::ForkReadOnly);
        assert!(matches!(
            factory().create(wide, env),
            Err(ConnectorError::CeilingExceeded(_))
        ));
    }

    #[tokio::test]
    async fn label_pin_and_context_tail() {
        let s = NativeSessionId("t7".to_string());
        let replay2 = Replay::new(crate::harness::replay::ReplayScript::parse(
            r#"{"scenario":"x","op":"context","expect":{}}
{"door":"host_rpc","method":"terminal.label","params":{"terminal":"t7","labels":{"agentchat.sharerm":"ss-1"}},"result":{"address":"t7"}}
{"door":"host_rpc","method":"terminal.read","params":{"terminal":"t7","lines":200},"result":{"text":"0123456789","complete":true,"how":"history"}}"#,
        ).unwrap());
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c = HerdrConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay2.clone(), "host_rpc")),
        );
        c.pin_label(&s, "agentchat.share; rm", "ss-1")
            .await
            .unwrap();
        let ctx = Connector::context(&c, &s, 4).await.unwrap();
        assert_eq!(ctx.excerpts[0].content, "6789");
        assert!(ctx.truncated);
        replay2.check(&json!({})).unwrap();
    }

    #[tokio::test]
    async fn hc_socket_door_speaks_ndjson_over_local_ipc_and_ignores_server_requests() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let listener = env.ipc.bind("hc.sock").await.unwrap();
        let server = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(conn.stream);
            let mut lines = tokio::io::BufReader::new(r).lines();
            let req: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(req["method"], "terminal.get");
            assert_eq!(req["jsonrpc"], "2.0");
            w.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"events.note\",\"params\":{}}\n")
                .await
                .unwrap();
            w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"address\":\"t7\",\"state\":\"live\",\"status\":{\"state\":\"idle\"}}}\n").await.unwrap();
            w.flush().await.unwrap();
        });
        let door = HcSocketDoor::new(
            env,
            "HC_TERMINAL_SOCKET".to_string(),
            Some("hc.sock".to_string()),
            2_000,
        );
        let got = door
            .call("terminal.get", json!({"terminal": "t7"}))
            .await
            .unwrap();
        assert_eq!(got["address"], "t7");
        server.await.unwrap();
    }

    #[test]
    fn bundled_manifest_parses_within_ceiling() {
        let m = bundled_manifest().unwrap();
        validate(&m).unwrap();
        assert_eq!(m.role, ConnectorRole::Host);
        assert!(
            m.used_surface
                .rpc_methods
                .iter()
                .any(|x| x == "terminal.send")
        );
        assert!(
            !m.used_surface
                .commands
                .iter()
                .any(|c| c.contains("--force"))
        );
    }

    #[tokio::test]
    async fn done_idle_working_and_silent_terminals_steer_immediately_while_guards_hold() {
        let s = NativeSessionId("t7".to_string());
        let bell = doorbell();
        for (label, status_json, expected_state) in [
            ("done", r#"{"state":"done"}"#, SessionState::Idle),
            ("idle", r#"{"state":"idle"}"#, SessionState::Idle),
            ("error", r#"{"state":"error"}"#, SessionState::Idle),
            ("silent", "null", SessionState::Idle),
            (
                "working",
                r#"{"state":"working","progress":50}"#,
                SessionState::Busy,
            ),
        ] {
            let script = format!(
                r#"{{"scenario":"{label}","op":"ring","expect":{{}}}}
{{"door":"host_rpc","method":"terminal.get","params":{{"terminal":"t7"}},"result":{{"address":"t7","state":"live","status":{status_json},"turn":9}}}}
{{"door":"host_rpc","method":"terminal.send","params":{{"terminal":"t7","text":"{}","force":false,"timeout":60}},"result":{{"turn":10,"status":null,"started":null}}}}"#,
                bell.render()
            );
            let replay = Replay::new(crate::harness::replay::ReplayScript::parse(&script).unwrap());
            let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
            let c = HerdrConnector::with_door(
                bundled_manifest().unwrap(),
                env,
                Arc::new(ReplayDoor::new(replay.clone(), "host_rpc")),
            );
            let parsed_status: Value = serde_json::from_str(status_json).unwrap();
            assert_eq!(map_status(&parsed_status), expected_state, "{label}");
            let out = c
                .ring_doorbell(&s, &bell, RingOptions::default())
                .await
                .unwrap();
            assert_eq!(
                out,
                DeliveryOutcome::Delivered {
                    native_turn: Some("10".to_string())
                },
                "{label} must steer directly"
            );
            let send = replay
                .observed()
                .into_iter()
                .find(|o| o.method == "terminal.send")
                .unwrap();
            assert_eq!(send.params["force"], json!(false), "{label}");
            assert!(send.params.get("if").is_none(), "{label}");
            assert_eq!(send.params["timeout"], json!(60), "{label}");
        }
        // Malformed non-null status still fails closed to Unknown (protects Step-2 guard).
        assert_eq!(
            map_status(&json!({"state": "mystery"})),
            SessionState::Unknown
        );
        assert_eq!(map_status(&json!({})), SessionState::Unknown);
    }

    #[tokio::test]
    async fn probe_honors_hot_patched_method_names() {
        let mut m = bundled_manifest().unwrap();
        m.params
            .insert("send_method".to_string(), json!("terminal.send2"));
        let replay = Replay::new(
            crate::harness::replay::ReplayScript::parse(
                r#"{"scenario":"x","op":"probe","expect":{}}
{"door":"host_rpc","method":"hello","params":{},"result":{"version":"0.2.0","methods":["terminal.list","terminal.get","terminal.send2","terminal.label","terminal.read"]}}"#,
            )
            .unwrap(),
        );
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c = HerdrConnector::with_door(m, env, Arc::new(ReplayDoor::new(replay, "host_rpc")));
        let report = Connector::probe(&c).await.unwrap();
        assert!(
            report.available,
            "hot-patched send_method must pass probe: {report:?}"
        );
    }

    #[tokio::test]
    async fn unknown_state_is_refused_and_post_send_drift_is_uncertain() {
        let script = r#"{"scenario":"unknown","op":"ring","expect":{}}
{"door":"host_rpc","method":"terminal.get","params":{"terminal":"t-unk"},"result":{"address":"t-unk","state":"live","status":{"state":"mystery"}}}"#;
        let replay = Replay::new(crate::harness::replay::ReplayScript::parse(script).unwrap());
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c = HerdrConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "host_rpc")),
        );
        let out = c
            .ring_doorbell(
                &NativeSessionId("t-unk".into()),
                &doorbell(),
                RingOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            DeliveryOutcome::Refused {
                state: SessionState::Unknown
            }
        );
        assert!(
            replay
                .observed()
                .iter()
                .all(|o| o.method != "terminal.send"),
            "unknown state must refuse before sending"
        );

        struct PostSendDriftDoor;
        #[async_trait]
        impl Door for PostSendDriftDoor {
            async fn call(&self, method: &str, _params: Value) -> Result<Value, DoorError> {
                if method == "terminal.get" {
                    Ok(json!({"address": "t-1", "state": "live", "status": {"state": "idle"}}))
                } else {
                    Err(DoorError::Drift("non-JSON line from hc".into()))
                }
            }
        }
        let (env2, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c2 = HerdrConnector::with_door(
            bundled_manifest().unwrap(),
            env2,
            Arc::new(PostSendDriftDoor),
        );
        let out2 = c2
            .ring_doorbell(
                &NativeSessionId("t-1".into()),
                &doorbell(),
                RingOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(out2, DeliveryOutcome::Uncertain);
    }

    #[tokio::test]
    async fn discover_clears_stale_terminal_bindings_when_zero_sessions_remain() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct EmptyAfterFirstDoor {
            empty: AtomicBool,
        }
        #[async_trait]
        impl Door for EmptyAfterFirstDoor {
            async fn call(&self, _method: &str, _params: Value) -> Result<Value, DoorError> {
                Ok(json!({"terminals": []}))
            }
            async fn call_endpoint(
                &self,
                _endpoint: &str,
                _method: &str,
                _params: Value,
            ) -> Result<Value, DoorError> {
                if self.empty.load(Ordering::Acquire) {
                    Ok(json!({"terminals": []}))
                } else {
                    Ok(
                        json!({"terminals": [{"address": "t-live", "state": "live", "status": {"state": "idle"}}]}),
                    )
                }
            }
            fn candidate_endpoints(&self) -> Vec<String> {
                vec!["/tmp/hc-a.sock".to_string()]
            }
        }

        let door = Arc::new(EmptyAfterFirstDoor {
            empty: AtomicBool::new(false),
        });
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c = HerdrConnector::with_door(bundled_manifest().unwrap(), env, door.clone());
        assert_eq!(Connector::discover(&c).await.unwrap().len(), 1);
        assert!(c.terminal_endpoints.lock().unwrap().contains_key("t-live"));

        door.empty.store(true, Ordering::Release);
        assert!(Connector::discover(&c).await.unwrap().is_empty());
        assert!(
            c.terminal_endpoints.lock().unwrap().is_empty(),
            "stale terminal bindings must be cleared when discovery succeeds with 0 sessions"
        );
    }

    #[tokio::test]
    async fn discover_skips_remote_machine_herdr_terminals() {
        struct StaticListDoor;
        #[async_trait]
        impl Door for StaticListDoor {
            async fn call(&self, _method: &str, _params: Value) -> Result<Value, DoorError> {
                Ok(json!({
                    "terminals": [
                        {"address": "t1", "state": "live", "title": "local-tab", "status": {"state": "idle"}},
                        {"address": "workstation/t19bn", "state": "live", "title": "remote-slash", "status": {"state": "idle"}},
                        {"address": "t2", "machine": "office-pc", "state": "live", "title": "remote-field", "status": {"state": "idle"}}
                    ]
                }))
            }
        }
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c =
            HerdrConnector::with_door(bundled_manifest().unwrap(), env, Arc::new(StaticListDoor));
        let found = Connector::discover(&c).await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].native_id.0, "t1");
    }
}
