#![forbid(unsafe_code)]

//! WP-4 Codex agent connector over the `codex app-server` control socket.
//!
//! - `thread/loaded/list` + `thread/read` discover live threads; `turn/start` carries ONLY the
//!   daemon-authored doorbell; `thread/inject_items` adds non-waking quiet notes; `thread/read`
//!   provides read-only context; `thread/fork {ephemeral: true}` gives a read-only fork.
//! - The socket rung is dropped automatically for `codex --no-daemon` processes (for example
//!   Codex inside Herdr) and whenever `!platform.supports_codex_control_socket` (native
//!   Windows); such sessions are reported with `wake_suppressed` so the host ladder routes
//!   through the enclosing host + hooks + MCP instead.
//! - Approval prompts for sessions we do not own are NEVER answered (see `door`).

mod door;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorEvent,
    ConnectorFactory, ConnectorManifest, ConnectorRole, ContextExcerpt, DeliveryOutcome,
    DetectedSession, IntegrationPlan, NativeSessionId, ProbeReport, ProcessRef, RingOptions,
    RungProbe, SessionContext, SessionState,
};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Map, Value, json};

use crate::door::{ControlSocketDoor, Door, DoorError, Resolver};

pub const CONNECTOR_ID: &str = "codex";
pub const RUNG_ID: &str = "codex-app-server";
const MANIFEST_TOML: &str = include_str!("../connector.toml");
const PID_PREFIX: &str = "pid-";

/// Compiled capability ceiling (Law L8).
pub const CEILING: [Capability; 7] = [
    Capability::Discover,
    Capability::ReportState,
    Capability::WakeIdle,
    Capability::NoteNoWake,
    Capability::CorrelateReply,
    Capability::ReadContext,
    Capability::ForkReadOnly,
];

/// A Codex process seen by `ProcessInspector`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CodexProcess {
    process: ProcessRef,
    cwd: Option<PathBuf>,
    no_daemon: bool,
}

/// Maps a `ThreadStatus` to a `SessionState`.
#[must_use]
pub fn map_status(status: &Value) -> SessionState {
    match status.get("type").and_then(Value::as_str) {
        Some("idle") => SessionState::Idle,
        Some("active") => {
            let flags: Vec<&str> = status
                .get("activeFlags")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if flags.contains(&"waitingOnApproval") {
                SessionState::Blocked
            } else if flags.contains(&"waitingOnUserInput") {
                SessionState::HumanDrafting
            } else {
                SessionState::Busy
            }
        }
        _ => SessionState::Unknown,
    }
}

pub struct CodexConnector {
    manifest: ConnectorManifest,
    env: ConnectorEnv,
    door: Arc<dyn Door>,
}

impl core::fmt::Debug for CodexConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CodexConnector").finish_non_exhaustive()
    }
}

fn map_err(e: DoorError) -> ConnectorError {
    match e {
        DoorError::Rejected { code, message } => {
            ConnectorError::Unavailable(format!("app-server error {code}: {message}"))
        }
        DoorError::Timeout => ConnectorError::Timeout,
        DoorError::Unreachable(m) => ConnectorError::Unavailable(m),
        DoorError::Drift(m) => ConnectorError::Drift(m),
    }
}

fn is_codex_client_process(name: &str, cmdline: &[String]) -> bool {
    let argv0 = cmdline.first().map(String::as_str).unwrap_or_default();
    let argv1 = cmdline.get(1).map(String::as_str).unwrap_or_default();
    let matches_bin = |arg: &str| {
        arg == "codex"
            || arg.ends_with("/codex")
            || arg.ends_with("\\codex.exe")
            || arg.ends_with("\\codex")
    };
    let is_codex = name == "codex"
        || matches_bin(argv0)
        || ((name == "node" || argv0.ends_with("/node") || argv0.ends_with("\\node.exe"))
            && matches_bin(argv1));
    let is_server = cmdline.iter().any(|a| a == "app-server");
    is_codex && !is_server
}

impl CodexConnector {
    fn with_door(manifest: ConnectorManifest, env: ConnectorEnv, door: Arc<dyn Door>) -> Self {
        Self {
            manifest,
            env,
            door,
        }
    }

    /// Socket rung usable at all on this platform / manifest?
    fn socket_rung(&self) -> bool {
        self.env.platform.supports_codex_control_socket
            && self.manifest.rungs.iter().any(|r| r.id == RUNG_ID)
    }

    fn require_socket(&self, session: &NativeSessionId) -> Result<(), ConnectorError> {
        if !self.socket_rung() {
            return Err(ConnectorError::Unavailable(
                "codex control socket unavailable on this platform or disabled".to_string(),
            ));
        }
        if session.0.starts_with(PID_PREFIX) {
            return Err(ConnectorError::Unavailable(
                "codex session runs with --no-daemon; socket rung suppressed".to_string(),
            ));
        }
        Ok(())
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, ConnectorError> {
        self.door.call(method, params).await.map_err(map_err)
    }

    fn codex_processes(&self) -> Vec<CodexProcess> {
        self.env
            .processes
            .list_processes()
            .into_iter()
            .filter(|p| is_codex_client_process(&p.name, &p.cmdline))
            .map(|p| CodexProcess {
                process: ProcessRef {
                    pid: p.pid,
                    started_at_ms: p.started_at_ms,
                },
                cwd: p.cwd.clone(),
                no_daemon: p.cmdline.iter().any(|a| a == "--no-daemon"),
            })
            .collect()
    }

    async fn read_thread(&self, id: &str, include_turns: bool) -> Result<Value, ConnectorError> {
        let r = self
            .call(
                "thread/read",
                json!({ "threadId": id, "includeTurns": include_turns }),
            )
            .await?;
        let thread = r.get("thread").cloned().ok_or_else(|| {
            ConnectorError::Drift("thread/read result lacks `thread`".to_string())
        })?;
        if thread.get("id").and_then(Value::as_str).is_none() {
            return Err(ConnectorError::Drift("thread without `id`".to_string()));
        }
        Ok(thread)
    }

    pub(crate) async fn ring_doorbell(
        &self,
        session: &NativeSessionId,
        doorbell: &Doorbell,
        _options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require_socket(session)?;
        let state = Connector::state(self, session).await?;
        if matches!(
            state,
            SessionState::Busy | SessionState::Blocked | SessionState::HumanDrafting
        ) {
            // Never steer or interrupt an active turn; never touch a pending approval.
            return Ok(DeliveryOutcome::Refused { state });
        }
        let params = json!({
            "threadId": session.0,
            "input": [{ "type": "text", "text": doorbell.render(), "text_elements": [] }],
        });
        match self.door.call("turn/start", params).await {
            Ok(r) => Ok(match r.pointer("/turn/id").and_then(Value::as_str) {
                Some(id) => DeliveryOutcome::Delivered {
                    native_turn: Some(id.to_string()),
                },
                None => DeliveryOutcome::Uncertain,
            }),
            Err(DoorError::Timeout) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => Err(map_err(e)),
        }
    }

    pub(crate) async fn note_plain(
        &self,
        session: &NativeSessionId,
        note: &QuietNote,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require_socket(session)?;
        let params = json!({
            "threadId": session.0,
            "items": [{
                "type": "message",
                "role": "user",
                "content": [{ "type": "input_text", "text": note.render() }],
            }],
        });
        match self.door.call("thread/inject_items", params).await {
            Ok(_) => Ok(DeliveryOutcome::Queued),
            Err(DoorError::Timeout) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => Err(map_err(e)),
        }
    }

    /// Native ephemeral read-only fork for Mode 2 side-helpers.
    pub async fn fork_read_only(
        &self,
        session: &NativeSessionId,
    ) -> Result<NativeSessionId, ConnectorError> {
        self.require_socket(session)?;
        let r = self
            .call(
                "thread/fork",
                json!({ "threadId": session.0, "ephemeral": true }),
            )
            .await?;
        r.pointer("/thread/id")
            .and_then(Value::as_str)
            .map(|id| NativeSessionId(id.to_string()))
            .ok_or_else(|| ConnectorError::Drift("thread/fork result lacks thread.id".to_string()))
    }
}

fn collect_text(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if k == "text" {
                    if let Some(s) = val.as_str() {
                        out.push(s.to_string());
                    }
                } else {
                    collect_text(val, out);
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|i| collect_text(i, out)),
        _ => {}
    }
}

#[async_trait]
impl Connector for CodexConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        CEILING.into_iter().collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let procs = self.codex_processes();
        let all_no_daemon = !procs.is_empty() && procs.iter().all(|p| p.no_daemon);
        let (available, detail) = if !self.env.platform.supports_codex_control_socket {
            (
                false,
                Some("platform lacks a codex control socket".to_string()),
            )
        } else if all_no_daemon {
            (
                false,
                Some(
                    "all live codex processes run with --no-daemon; socket rung suppressed"
                        .to_string(),
                ),
            )
        } else {
            match self.call("thread/loaded/list", json!({})).await {
                Ok(r) if r.get("data").is_some_and(Value::is_array) => (true, None),
                Ok(_) => (false, Some("thread/loaded/list shape drift".to_string())),
                Err(e) => (false, Some(e.to_string())),
            }
        };
        Ok(ProbeReport {
            connector_id: CONNECTOR_ID.to_string(),
            harness_version: None,
            available: available && self.socket_rung(),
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
        let procs = self.codex_processes();
        let mut matched: BTreeSet<u32> = BTreeSet::new();
        let mut out = Vec::new();
        if self.socket_rung() {
            match self.call("thread/loaded/list", json!({})).await {
                Ok(r) => {
                    let ids = r.get("data").and_then(Value::as_array).ok_or_else(|| {
                        ConnectorError::Drift("thread/loaded/list lacks `data`".to_string())
                    })?;
                    for id in ids.iter().filter_map(Value::as_str) {
                        let thread = self.read_thread(id, false).await?;
                        let cwd = thread.get("cwd").and_then(Value::as_str).map(PathBuf::from);
                        let process = procs
                            .iter()
                            .find(|p| {
                                !p.no_daemon && p.cwd == cwd && !matched.contains(&p.process.pid.0)
                            })
                            .map(|p| p.process);
                        if let Some(p) = process {
                            matched.insert(p.pid.0);
                        }
                        let mut metadata = Map::new();
                        metadata.insert("thread_id".to_string(), json!(id));
                        out.push(DetectedSession {
                            native_id: NativeSessionId(id.to_string()),
                            title: thread
                                .get("name")
                                .and_then(Value::as_str)
                                .or_else(|| thread.get("preview").and_then(Value::as_str))
                                .unwrap_or(id)
                                .to_string(),
                            connector_id: CONNECTOR_ID.to_string(),
                            role: ConnectorRole::Agent,
                            state: thread
                                .get("status")
                                .map_or(SessionState::Unknown, map_status),
                            process,
                            cwd,
                            repo_root: None,
                            harness_version: thread
                                .get("cliVersion")
                                .and_then(Value::as_str)
                                .map(str::to_string),
                            metadata,
                        });
                    }
                }
                Err(ConnectorError::Drift(m)) => return Err(ConnectorError::Drift(m)),
                Err(_) => {}
            }
        }
        // Processes without a reachable socket thread (`--no-daemon`, Windows, daemon down).
        for p in procs.iter().filter(|p| !matched.contains(&p.process.pid.0)) {
            let mut metadata = Map::new();
            metadata.insert("wake_suppressed".to_string(), json!(true));
            metadata.insert("no_daemon".to_string(), json!(p.no_daemon));
            out.push(DetectedSession {
                native_id: NativeSessionId(format!(
                    "{PID_PREFIX}{}-{}",
                    p.process.pid.0, p.process.started_at_ms
                )),
                title: "Codex".to_string(),
                connector_id: CONNECTOR_ID.to_string(),
                role: ConnectorRole::Agent,
                state: SessionState::Unknown,
                process: Some(p.process),
                cwd: p.cwd.clone(),
                repo_root: None,
                harness_version: None,
                metadata,
            });
        }
        Ok(out)
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        if session.0.starts_with(PID_PREFIX) || !self.socket_rung() {
            return Ok(SessionState::Unknown);
        }
        let thread = self.read_thread(&session.0, false).await?;
        Ok(thread
            .get("status")
            .map_or(SessionState::Unknown, map_status))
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
        self.require_socket(session)?;
        let thread = self.read_thread(&session.0, true).await?;
        let mut texts = Vec::new();
        collect_text(thread.get("turns").unwrap_or(&Value::Null), &mut texts);
        let joined = texts.join("\n");
        let truncated = joined.len() > max_bytes;
        let mut start = joined.len().saturating_sub(max_bytes);
        while !joined.is_char_boundary(start) {
            start += 1;
        }
        Ok(SessionContext {
            excerpts: vec![ContextExcerpt {
                source: format!("codex:{}", session.0),
                content: joined[start..].to_string(),
            }],
            truncated,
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

/// Parses the bundled `connector.toml`.
pub fn bundled_manifest() -> Result<ConnectorManifest, ConnectorError> {
    toml::from_str(MANIFEST_TOML).map_err(|e| ConnectorError::InvalidManifest(e.to_string()))
}

fn fallback_manifest() -> ConnectorManifest {
    ConnectorManifest {
        schema: agentchat_connector_api::CONNECTOR_MANIFEST_SCHEMA,
        id: CONNECTOR_ID.to_string(),
        name: "Codex".to_string(),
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
            "codex manifest exceeds ceiling".to_string(),
        ));
    }
    Ok(())
}

/// Explicit `params.control_socket`, else `<CODEX_HOME | HOME/.codex>/<params.socket_name>` read
/// from a live Codex process through the allowlisted `ProcessInspector::env_vars`.
fn resolver(env: &ConnectorEnv, manifest: &ConnectorManifest) -> Resolver {
    let explicit = manifest
        .params
        .get("control_socket")
        .and_then(Value::as_str)
        .map(str::to_string);
    let socket_name = manifest
        .params
        .get("socket_name")
        .and_then(Value::as_str)
        .unwrap_or("app-server-control.sock")
        .to_string();
    let processes = env.processes.clone();
    Arc::new(move || {
        if let Some(e) = &explicit {
            return Some(e.clone());
        }
        processes
            .list_processes()
            .iter()
            .filter(|p| {
                is_codex_client_process(&p.name, &p.cmdline)
                    && !p.cmdline.iter().any(|a| a == "--no-daemon")
            })
            .find_map(|p| {
                let vars = processes.env_vars(p.pid, &["CODEX_HOME", "HOME"]);
                let get = |k: &str| {
                    vars.iter()
                        .find(|(n, v)| n == k && !v.is_empty())
                        .map(|(_, v)| PathBuf::from(v.as_str()))
                };
                get("CODEX_HOME")
                    .or_else(|| get("HOME").map(|h| h.join(".codex")))
                    .map(|dir| dir.join(&socket_name).to_string_lossy().into_owned())
            })
            .or_else(|| {
                std::env::var("CODEX_HOME")
                    .ok()
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .or_else(|| {
                        std::env::var("HOME")
                            .ok()
                            .filter(|v| !v.is_empty())
                            .map(|h| PathBuf::from(h).join(".codex"))
                    })
                    .map(|dir| dir.join(&socket_name).to_string_lossy().into_owned())
            })
    })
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
        let door = ControlSocketDoor {
            endpoint: resolver(&env, &manifest),
            env: env.clone(),
            timeout_ms: manifest
                .params
                .get("rpc_timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(5_000),
            client_version: manifest.version.to_string(),
        };
        Ok(Arc::new(CodexConnector::with_door(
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
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::harness::{
        Replay, assert_doorbell_only, doorbell, hostile_doorbell, run_all, run_one,
    };

    replay_door!();
    replay_target!(CodexConnector);

    fn build(
        replay: Replay,
        scenario: &crate::harness::replay::Scenario,
    ) -> Box<dyn crate::harness::Target> {
        let (env, _) = crate::harness::env(&scenario.env, Arc::new(FakeSpawner::default()));
        Box::new(CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay, "local_socket")),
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
    async fn no_daemon_and_windows_suppress_the_socket_rung() {
        // --no-daemon session: never rung over the socket.
        let (out, observed) =
            run_one(env!("CARGO_MANIFEST_DIR"), "discover", &doorbell(), build).await;
        let sessions = out["sessions"].as_array().unwrap();
        let suppressed = sessions
            .iter()
            .find(|s| s["metadata"]["no_daemon"] == true)
            .unwrap();
        assert_eq!(suppressed["metadata"]["wake_suppressed"], true);
        assert!(!observed.is_empty());
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let replay = Replay::new(
            crate::harness::replay::ReplayScript::parse(
                r#"{"scenario":"x","op":"ring","expect":{}}"#,
            )
            .unwrap(),
        );
        let c = CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
        );
        let id = NativeSessionId(suppressed["native_id"].as_str().unwrap().to_string());
        assert!(matches!(
            c.ring_doorbell(&id, &doorbell(), RingOptions::default())
                .await,
            Err(ConnectorError::Unavailable(_))
        ));
        assert!(
            replay.observed().is_empty(),
            "no socket traffic for --no-daemon sessions"
        );

        // Windows (!supports_codex_control_socket): zero socket calls, processes only.
        let (env, _) = crate::harness::env(
            &json!({"os": "windows", "supports_codex_control_socket": false,
                    "processes": [{"pid": 9, "started_at_ms": 90, "name": "codex", "cmdline": ["codex"]}]}),
            Arc::new(FakeSpawner::default()),
        );
        let replay = Replay::new(
            crate::harness::replay::ReplayScript::parse(
                r#"{"scenario":"x","op":"discover","expect":{}}"#,
            )
            .unwrap(),
        );
        let c = CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
        );
        let found = Connector::discover(&c).await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].metadata["wake_suppressed"], true);
        assert!(!Connector::probe(&c).await.unwrap().available);
        assert!(matches!(
            c.ring_doorbell(
                &NativeSessionId("th-1".into()),
                &doorbell(),
                RingOptions::default()
            )
            .await,
            Err(ConnectorError::Unavailable(_))
        ));
        assert!(replay.observed().is_empty());

        // Linux with ONLY `--no-daemon` processes (e.g. Codex inside Herdr): probe drops socket
        // rung without touching the socket.
        let (env, _) = crate::harness::env(
            &json!({"os": "linux", "supports_codex_control_socket": true,
                    "processes": [{"pid": 10, "started_at_ms": 100, "name": "codex", "cmdline": ["codex", "--no-daemon"]}]}),
            Arc::new(FakeSpawner::default()),
        );
        let replay = Replay::new(
            crate::harness::replay::ReplayScript::parse(
                r#"{"scenario":"x","op":"probe","expect":{}}"#,
            )
            .unwrap(),
        );
        let c = CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
        );
        let report = Connector::probe(&c).await.unwrap();
        assert!(!report.available);
        assert!(replay.observed().is_empty());
    }

    #[tokio::test]
    async fn never_answers_foreign_approvals() {
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let listener = env.ipc.bind("codex.sock").await.unwrap();
        let server = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(conn.stream);
            let mut lines = tokio::io::BufReader::new(r).lines();
            let mut seen = Vec::new();
            let init: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(init["method"], "initialize");
            assert!(
                init.get("jsonrpc").is_none(),
                "codex framing omits `jsonrpc`"
            );
            // The owner's pending approval arrives first — it must be ignored, not answered.
            w.write_all(b"{\"id\":\"srv-7\",\"method\":\"item/commandExecution/requestApproval\",\"params\":{\"threadId\":\"th-1\",\"command\":\"git push --force\"}}\n").await.unwrap();
            w.write_all(b"{\"id\":1,\"result\":{\"userAgent\":\"codex/0.175.0\"}}\n")
                .await
                .unwrap();
            w.flush().await.unwrap();
            while let Ok(Some(line)) = lines.next_line().await {
                let msg: Value = serde_json::from_str(&line).unwrap();
                seen.push(msg.clone());
                if msg["method"] == "thread/read" {
                    w.write_all(b"{\"id\":\"srv-8\",\"method\":\"item/fileChange/requestApproval\",\"params\":{}}\n").await.unwrap();
                    w.write_all(b"{\"id\":2,\"result\":{\"thread\":{\"id\":\"th-1\",\"status\":{\"type\":\"idle\"}}}}\n").await.unwrap();
                    w.flush().await.unwrap();
                    break;
                }
            }
            seen
        });
        let door = ControlSocketDoor {
            env,
            endpoint: Arc::new(|| Some("codex.sock".to_string())),
            timeout_ms: 2_000,
            client_version: "0.1.0".to_string(),
        };
        let got = door
            .call("thread/read", json!({"threadId": "th-1"}))
            .await
            .unwrap();
        assert_eq!(got["thread"]["id"], "th-1");
        let seen = server.await.unwrap();
        let methods: Vec<&str> = seen.iter().filter_map(|m| m["method"].as_str()).collect();
        assert_eq!(methods, ["initialized", "thread/read"]);
        assert!(
            seen.iter()
                .all(|m| m.get("result").is_none() && m["id"] != "srv-7" && m["id"] != "srv-8"),
            "approval requests must never be answered: {seen:?}"
        );
    }

    #[tokio::test]
    async fn read_only_fork_is_ephemeral() {
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let replay = Replay::new(crate::harness::replay::ReplayScript::parse(
            r#"{"scenario":"x","op":"context","expect":{}}
{"door":"local_socket","method":"thread/fork","params":{"threadId":"th-1","ephemeral":true},"result":{"thread":{"id":"th-fork"}}}"#,
        ).unwrap());
        let c = CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
        );
        assert_eq!(
            c.fork_read_only(&NativeSessionId("th-1".into()))
                .await
                .unwrap()
                .0,
            "th-fork"
        );
        replay.check(&json!({})).unwrap();
    }

    #[test]
    fn bundled_manifest_parses_within_ceiling() {
        validate(&bundled_manifest().unwrap()).unwrap();
    }

    #[test]
    fn resolver_matches_node_wrapped_codex_and_skips_no_daemon() {
        let (env, _) = crate::harness::env(
            &json!({
                "processes": [
                    {
                        "pid": 100,
                        "name": "codex",
                        "cmdline": ["codex", "--no-daemon"],
                        "env": { "CODEX_HOME": "/tmp/no-daemon-codex" }
                    },
                    {
                        "pid": 200,
                        "name": "node",
                        "cmdline": ["/usr/local/bin/codex"],
                        "env": { "CODEX_HOME": "/tmp/node-wrapped-codex" }
                    }
                ]
            }),
            Arc::new(FakeSpawner::default()),
        );
        let resolve = resolver(&env, &bundled_manifest().unwrap());
        assert_eq!(
            resolve().as_deref(),
            Some("/tmp/node-wrapped-codex/app-server-control.sock")
        );
    }
}
