#![forbid(unsafe_code)]

//! WP-4 shared ACP connector: the ONLY crate allowed to depend on the quarantined
//! `agent-client-protocol = "5.7.0"` (Rule A7).
//!
//! - **Spawn-owned sessions**: [`AcpConnector::spawn_session`] starts an agent from a
//!   `params.agents` descriptor (Antigravity, Gemini CLI, OpenCode, Claude Code ACP, Goose),
//!   performs `initialize` + `session/new`, and rings sessions it owns. It REFUSES to spawn a
//!   second stdio process over an agent TUI already running in the same directory; reach live
//!   interactive sessions through the built-in live MCP plane or an enclosing host door
//!   (see also [`proxy::ProxyTap`]).
//! - Doorbells are ACP `session/prompt` text blocks carrying ONLY the daemon-authored rendering.
//! - Agent permission requests on daemon-spawned ACP sessions are answered `cancelled`; never approved.

mod door;
pub mod proxy;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use agent_client_protocol::schema::ProtocolVersion;
use agent_client_protocol::v1::schema::{
    AGENT_METHOD_NAMES, ContentBlock, InitializeRequest, NewSessionRequest, PromptRequest,
};
use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorEvent,
    ConnectorFactory, ConnectorManifest, ConnectorRole, DeliveryOutcome, DetectedSession,
    IntegrationPlan, NativeSessionId, ProbeReport, RingOptions, RungProbe, SessionContext,
    SessionState,
};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Map, Value, json};

use crate::door::{AcpProcessDoor, Door, DoorError};

pub const CONNECTOR_ID: &str = "acp";
pub const RUNG_ID: &str = "acp-stdio";
const MANIFEST_TOML: &str = include_str!("../connector.toml");

/// Compiled capability ceiling (Law L8).
pub const CEILING: [Capability; 4] = [
    Capability::Discover,
    Capability::ReportState,
    Capability::WakeIdle,
    Capability::CorrelateReply,
];

/// One agent descriptor from `params.agents` (reused by the 40+ ACP agents).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentDescriptor {
    pub name: String,
    pub display_name: Option<String>,
    pub command: String,
    pub args: Vec<String>,
    pub env_passthrough: Vec<String>,
}

struct Owned {
    agent: String,
    remote_session_id: String,
    cwd: PathBuf,
    state: SessionState,
    door: Arc<dyn Door>,
}

pub struct AcpConnector {
    manifest: ConnectorManifest,
    env: ConnectorEnv,
    owned: Mutex<BTreeMap<String, Owned>>,
    next_local_seq: std::sync::atomic::AtomicU64,
}

impl core::fmt::Debug for AcpConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AcpConnector").finish_non_exhaustive()
    }
}

fn map_err(e: DoorError) -> ConnectorError {
    match e {
        DoorError::Rejected { code, message } => {
            ConnectorError::Unavailable(format!("ACP agent error {code}: {message}"))
        }
        DoorError::Timeout => ConnectorError::Timeout,
        DoorError::Unreachable(m) => ConnectorError::Unavailable(m),
        DoorError::Drift(m) => ConnectorError::Drift(m),
    }
}

fn json_err(e: serde_json::Error) -> ConnectorError {
    ConnectorError::Io(e.to_string())
}

impl AcpConnector {
    fn new(manifest: ConnectorManifest, env: ConnectorEnv) -> Self {
        Self {
            manifest,
            env,
            owned: Mutex::new(BTreeMap::new()),
            next_local_seq: std::sync::atomic::AtomicU64::new(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Owned>> {
        self.owned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn rpc_timeout_ms(&self) -> u64 {
        self.manifest
            .params
            .get("rpc_timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(10_000)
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

    /// Agent descriptors from `params.agents`.
    #[must_use]
    pub fn agents(&self) -> Vec<AgentDescriptor> {
        let strings = |v: Option<&Value>| -> Vec<String> {
            v.and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let shared_passthrough = strings(self.manifest.params.get("env_passthrough"));
        self.manifest
            .params
            .get("agents")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|a| {
                        let mut passthrough = shared_passthrough.clone();
                        passthrough.extend(strings(a.get("env_passthrough")));
                        Some(AgentDescriptor {
                            name: a.get("name")?.as_str()?.to_string(),
                            display_name: a
                                .get("display_name")
                                .and_then(Value::as_str)
                                .map(str::to_string),
                            command: a.get("command")?.as_str()?.to_string(),
                            args: strings(a.get("args")),
                            env_passthrough: passthrough,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn door_of(
        &self,
        session: &NativeSessionId,
    ) -> Result<(Arc<dyn Door>, String, SessionState), ConnectorError> {
        let mut map = self.lock();
        if let Some(o) = map.get(&session.0) {
            if o.door.is_closed() {
                map.remove(&session.0);
                return Err(ConnectorError::SessionNotFound(format!(
                    "{} has exited",
                    session.0
                )));
            }
            return Ok((
                o.door.clone(),
                o.remote_session_id.clone(),
                o.door.live_state().unwrap_or(o.state),
            ));
        }
        Err(ConnectorError::SessionNotFound(format!(
            "{} is not spawn-owned",
            session.0
        )))
    }

    fn set_state(&self, session: &NativeSessionId, state: SessionState) {
        if let Some(o) = self.lock().get_mut(&session.0) {
            o.state = state;
        }
    }

    /// Refuses to double-spawn over a live TUI of the same agent in the same directory
    /// (canonicalizing paths so symlinks match and normalizing executable names / wrappers across
    /// Unix and Windows, CM-82).
    fn live_tui_in(&self, command: &str, cwd: &Path) -> bool {
        fn norm_exe(raw: &str) -> String {
            let base = raw
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(raw)
                .trim()
                .to_ascii_lowercase();
            for suffix in [".exe", ".cmd", ".bat"] {
                if let Some(stripped) = base.strip_suffix(suffix) {
                    return stripped.to_string();
                }
            }
            base
        }
        let target_exe = norm_exe(command);
        let target_cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
        self.env.processes.list_processes().iter().any(|p| {
            let Some(pcwd) = p.cwd.as_deref() else {
                return false;
            };
            let proc_cwd = std::fs::canonicalize(pcwd).unwrap_or_else(|_| pcwd.to_path_buf());
            if proc_cwd != target_cwd {
                return false;
            }
            if norm_exe(&p.name) == target_exe {
                return true;
            }
            if p.exe
                .as_ref()
                .and_then(|e| e.to_str())
                .is_some_and(|s| norm_exe(s) == target_exe)
            {
                return true;
            }
            p.cmdline
                .iter()
                .take(4)
                .any(|arg| norm_exe(arg) == target_exe)
        })
    }

    /// Registers an owned session over an already-initialized door, allocating a unique host-local
    /// handle if a distinct child returns an already-occupied remote `sessionId` (CM-81).
    async fn adopt(
        &self,
        agent: &str,
        cwd: &Path,
        door: Arc<dyn Door>,
    ) -> Result<NativeSessionId, ConnectorError> {
        let init = door
            .call(
                AGENT_METHOD_NAMES.initialize,
                serde_json::to_value(InitializeRequest::new(ProtocolVersion::V1))
                    .map_err(json_err)?,
            )
            .await
            .map_err(map_err)?;
        if init.get("protocolVersion").is_none() {
            return Err(ConnectorError::Drift(
                "initialize result lacks protocolVersion".to_string(),
            ));
        }
        let created = door
            .call(
                AGENT_METHOD_NAMES.session_new,
                serde_json::to_value(NewSessionRequest::new(cwd.to_path_buf()))
                    .map_err(json_err)?,
            )
            .await
            .map_err(map_err)?;
        let remote_sid = created
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| ConnectorError::Drift("session/new result lacks sessionId".to_string()))?
            .to_string();
        let mut map = self.lock();
        map.retain(|_, o| !o.door.is_closed());
        let local_id = if map.contains_key(&remote_sid) {
            let seq = self
                .next_local_seq
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            format!("{remote_sid}#{seq}")
        } else {
            remote_sid.clone()
        };
        map.insert(
            local_id.clone(),
            Owned {
                agent: agent.to_string(),
                remote_session_id: remote_sid,
                cwd: cwd.to_path_buf(),
                state: SessionState::Idle,
                door,
            },
        );
        Ok(NativeSessionId(local_id))
    }

    /// Spawns a NEW owned ACP session for `agent` in `cwd`.
    pub async fn spawn_session(
        &self,
        agent: &str,
        cwd: &Path,
    ) -> Result<NativeSessionId, ConnectorError> {
        self.require_rung()?;
        let desc = self
            .agents()
            .into_iter()
            .find(|a| a.name == agent)
            .ok_or_else(|| {
                ConnectorError::Unavailable(format!("no ACP descriptor for `{agent}`"))
            })?;
        if self.live_tui_in(&desc.command, cwd) {
            return Err(ConnectorError::Unavailable(format!(
                "`{}` is already running in {}; connect to the active session via MCP or an enclosing host door instead of spawning a second ACP process",
                desc.command,
                cwd.display(),
            )));
        }
        let door = AcpProcessDoor::spawn(
            &desc.command,
            &desc.args,
            cwd,
            &desc.env_passthrough,
            self.rpc_timeout_ms(),
        )
        .map_err(map_err)?;
        self.adopt(&desc.name, cwd, Arc::new(door)).await
    }

    pub(crate) async fn ring_doorbell(
        &self,
        session: &NativeSessionId,
        doorbell: &Doorbell,
        _options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require_rung()?;
        let (door, remote_sid, state) = self.door_of(session)?;
        if state != SessionState::Idle {
            // ACP v1 (`agent-client-protocol 5.7.0`) has no `session/steer` RPC: `session/prompt`
            // is strictly single-in-flight per session and `session/cancel` would abort the active
            // turn, so busy/blocked/drafting sessions cannot be prompted concurrently.
            return Ok(DeliveryOutcome::Refused { state });
        }
        let req = PromptRequest::new(remote_sid, vec![ContentBlock::from(doorbell.render())]);
        self.set_state(session, SessionState::Busy);
        let params = serde_json::to_value(&req).map_err(json_err)?;
        match door.call(AGENT_METHOD_NAMES.session_prompt, params).await {
            Ok(v) if v.get("stopReason").is_some() => {
                self.set_state(session, SessionState::Idle);
                Ok(DeliveryOutcome::Delivered { native_turn: None })
            }
            Ok(v) if v.get("dispatched").is_some() => {
                Ok(DeliveryOutcome::Delivered { native_turn: None })
            }
            Ok(_) => Ok(DeliveryOutcome::Uncertain),
            Err(DoorError::Timeout) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => {
                self.set_state(session, SessionState::Idle);
                Err(map_err(e))
            }
        }
    }

    pub(crate) async fn note_plain(
        &self,
        _session: &NativeSessionId,
        _note: &QuietNote,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        Err(ConnectorError::Unavailable(
            "ACP has no non-waking note door".to_string(),
        ))
    }
}

#[async_trait]
impl Connector for AcpConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        CEILING.into_iter().collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let doors: Vec<Arc<dyn Door>> = self.lock().values().map(|o| o.door.clone()).collect();
        for door in doors {
            let init = door
                .call(
                    AGENT_METHOD_NAMES.initialize,
                    serde_json::to_value(InitializeRequest::new(ProtocolVersion::V1))
                        .map_err(json_err)?,
                )
                .await
                .map_err(map_err)?;
            if init.get("protocolVersion").is_none() {
                return Err(ConnectorError::Drift(
                    "initialize result lacks protocolVersion".to_string(),
                ));
            }
        }
        let agents = self.agents();
        Ok(ProbeReport {
            connector_id: CONNECTOR_ID.to_string(),
            harness_version: Some("agent-client-protocol 5.7.0".to_string()),
            available: !agents.is_empty(),
            rungs: self
                .manifest
                .rungs
                .iter()
                .map(|r| RungProbe {
                    rung_id: r.id.clone(),
                    available: !agents.is_empty(),
                    detail: Some(format!("{} ACP agent descriptor(s)", agents.len())),
                })
                .collect(),
        })
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        let mut map = self.lock();
        map.retain(|_, o| !o.door.is_closed());
        let sessions: Vec<DetectedSession> = map
            .iter()
            .map(|(id, o)| {
                let mut metadata = Map::new();
                metadata.insert("agent".to_string(), json!(o.agent));
                metadata.insert("spawn_owned".to_string(), json!(true));
                DetectedSession {
                    native_id: NativeSessionId(id.clone()),
                    title: o.agent.clone(),
                    connector_id: CONNECTOR_ID.to_string(),
                    role: ConnectorRole::Agent,
                    state: o.door.live_state().unwrap_or(o.state),
                    process: None,
                    cwd: Some(o.cwd.clone()),
                    repo_root: None,
                    harness_version: None,
                    metadata,
                }
            })
            .collect();
        Ok(sessions)
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        let (_, _, st) = self.door_of(session)?;
        Ok(st)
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
        _session: &NativeSessionId,
        _max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        Err(ConnectorError::Unavailable(
            "ACP sessions expose no read-only transcript".to_string(),
        ))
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
        name: "Shared ACP".to_string(),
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
            "acp manifest exceeds ceiling".to_string(),
        ));
    }
    if let Some(agents) = manifest.params.get("agents").and_then(Value::as_array) {
        for agent in agents {
            if let Some(args) = agent.get("args").and_then(Value::as_array)
                && args
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|a| a == "--force" || a.starts_with("--force="))
            {
                return Err(ConnectorError::InvalidManifest(
                    "`--force` is never allowed in ACP agent descriptors".to_string(),
                ));
            }
        }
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
        Ok(Arc::new(AcpConnector::new(manifest, env)))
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
    use crate::proxy::ProxyTap;

    replay_door!();
    replay_target!(AcpConnector);

    /// Builds a connector whose pre-owned sessions (`env.acp_sessions`) share one replay door.
    fn build(
        replay: Replay,
        scenario: &crate::harness::replay::Scenario,
    ) -> Box<dyn crate::harness::Target> {
        let (env, _) = crate::harness::env(&scenario.env, Arc::new(FakeSpawner::default()));
        let c = AcpConnector::new(bundled_manifest().unwrap(), env);
        let door: Arc<dyn Door> = Arc::new(ReplayDoor::new(replay, "acp_stdio"));
        for s in scenario
            .env
            .get("acp_sessions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            let sid = s["id"].as_str().unwrap().to_string();
            c.lock().insert(
                sid.clone(),
                Owned {
                    agent: s["agent"].as_str().unwrap().to_string(),
                    remote_session_id: sid,
                    cwd: PathBuf::from(s["cwd"].as_str().unwrap()),
                    state: serde_json::from_value(s.get("state").cloned().unwrap_or(json!("idle")))
                        .unwrap(),
                    door: door.clone(),
                },
            );
        }
        Box::new(c)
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
    async fn spawn_owned_session_handshake_and_no_double_spawn() {
        let (env, _) = crate::harness::env(
            &json!({"processes": [{"pid": 7, "started_at_ms": 70, "name": "gemini", "cwd": "/work/live", "cmdline": ["gemini"]}]}),
            Arc::new(FakeSpawner::default()),
        );
        let c = AcpConnector::new(bundled_manifest().unwrap(), env);
        // A live Gemini TUI already runs in /work/live: never spawn a second stdio process.
        let err = c
            .spawn_session("gemini", Path::new("/work/live"))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ConnectorError::Unavailable(ref m)
                if m.contains("already running") && !m.contains("acp-proxy")
        ));
        assert!(
            c.spawn_session("no-such-agent", Path::new("/work"))
                .await
                .is_err()
        );

        // Handshake through the real ACP 5.7 schema types.
        let replay = Replay::new(crate::harness::replay::ReplayScript::parse(
            r#"{"scenario":"x","op":"discover","expect":{}}
{"door":"acp_stdio","method":"initialize","params":{"protocolVersion":1},"result":{"protocolVersion":1,"agentCapabilities":{}}}
{"door":"acp_stdio","method":"session/new","params":{"cwd":"/work/new","mcpServers":[]},"result":{"sessionId":"sess-9"}}"#,
        ).unwrap());
        let sid = c
            .adopt(
                "gemini",
                Path::new("/work/new"),
                Arc::new(ReplayDoor::new(replay.clone(), "acp_stdio")),
            )
            .await
            .unwrap();
        assert_eq!(sid.0, "sess-9");
        replay.check(&json!({})).unwrap();
        let found = Connector::discover(&c).await.unwrap();
        assert_eq!(found[0].metadata["spawn_owned"], true);
        // Sessions the connector does not own are never rung.
        assert!(matches!(
            c.ring_doorbell(
                &NativeSessionId("foreign".into()),
                &doorbell(),
                RingOptions::default()
            )
            .await,
            Err(ConnectorError::SessionNotFound(_))
        ));
    }

    #[test]
    fn proxy_tap_tracks_turns_permissions_and_injects_only_when_idle() {
        let mut tap = ProxyTap::new();
        tap.client_to_agent(r#"{"jsonrpc":"2.0","id":1,"method":"session/new","params":{"cwd":"/w","mcpServers":[]}}"#);
        assert!(tap.agent_to_client(r#"{"jsonrpc":"2.0","id":1,"result":{"sessionId":"s1"}}"#));
        assert_eq!(tap.state("s1"), Some(SessionState::Idle));
        tap.client_to_agent(r#"{"jsonrpc":"2.0","id":2,"method":"session/prompt","params":{"sessionId":"s1","prompt":[]}}"#);
        assert_eq!(tap.state("s1"), Some(SessionState::Busy));
        assert!(
            tap.doorbell_line("s1", &doorbell()).is_none(),
            "never inject into a busy turn"
        );
        assert!(tap.agent_to_client(r#"{"jsonrpc":"2.0","id":"p1","method":"session/request_permission","params":{"sessionId":"s1"}}"#));
        assert_eq!(tap.state("s1"), Some(SessionState::Blocked));
        tap.client_to_agent(r#"{"jsonrpc":"2.0","id":"p1","result":{"outcome":{"outcome":"selected","optionId":"allow"}}}"#);
        assert!(
            tap.agent_to_client(r#"{"jsonrpc":"2.0","id":2,"result":{"stopReason":"end_turn"}}"#)
        );
        assert_eq!(tap.state("s1"), Some(SessionState::Idle));

        let line = tap.doorbell_line("s1", &doorbell()).unwrap();
        let msg: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(msg["method"], "session/prompt");
        assert_eq!(msg["params"]["prompt"][0]["text"], doorbell().render());
        assert_eq!(tap.state("s1"), Some(SessionState::Busy));
        let id = msg["id"].as_str().unwrap();
        // The injected prompt's response is swallowed (the editor never asked for it).
        assert!(!tap.agent_to_client(&format!(
            r#"{{"jsonrpc":"2.0","id":"{id}","result":{{"stopReason":"end_turn"}}}}"#
        )));
        assert_eq!(tap.state("s1"), Some(SessionState::Idle));
        assert!(tap.doorbell_line("unknown", &doorbell()).is_none());
    }

    #[test]
    fn agent_env_passthrough_drops_secrets() {
        let allowed = door::env_allowlist(&[
            "GEMINI_API_KEY".into(),
            "ACME_HOME".into(),
            "OPENAI_API_KEY".into(),
        ]);
        assert!(allowed.contains(&"PATH".to_string()));
        assert!(allowed.contains(&"ACME_HOME".to_string()));
        assert!(!allowed.iter().any(|n| n.contains("API_KEY")));
    }

    #[test]
    fn bundled_manifest_lists_reusable_agent_descriptors() {
        let m = bundled_manifest().unwrap();
        validate(&m).unwrap();
        assert!(
            !m.used_surface
                .commands
                .iter()
                .any(|c| c.contains("acp-proxy")),
            "used_surface must not reference non-existent acp-proxy command"
        );
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c = AcpConnector::new(m, env);
        let agents = c.agents();
        let names: Vec<String> = agents.iter().map(|a| a.name.clone()).collect();
        for expected in [
            "antigravity",
            "gemini",
            "opencode",
            "claude-code-acp",
            "goose",
        ] {
            assert!(names.contains(&expected.to_string()), "missing {expected}");
        }
        assert!(
            !names.contains(&"crush".to_string()),
            "crush 1.0.0 has no acp command"
        );
        assert!(
            !names.contains(&"pi".to_string()),
            "pi 1.9.0 has no --acp flag"
        );
        assert!(names.len() >= 5);
        let gemini = agents.iter().find(|a| a.name == "gemini").unwrap();
        assert_eq!(gemini.args, vec!["--acp"]);
        let opencode = agents.iter().find(|a| a.name == "opencode").unwrap();
        assert_eq!(opencode.command, "opencode");
        assert_eq!(opencode.args, vec!["acp"]);
    }

    #[test]
    fn upstream_schemas_registry_parses_and_enforces_valid_provenance() {
        fn collect_toml_files(dir: &Path, out: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    if path.file_name().is_some_and(|n| n == "fixtures") {
                        continue;
                    }
                    collect_toml_files(&path, out);
                } else if path.extension().is_some_and(|e| e == "toml") {
                    out.push(path);
                }
            }
        }

        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../upstream-schemas");
        assert!(root.join("README.md").is_file(), "missing README.md");

        let registry_raw = std::fs::read_to_string(root.join("registry.toml")).unwrap();
        let registry: toml::Value = toml::from_str(&registry_raw).unwrap();
        assert_eq!(registry["schema_format"].as_integer(), Some(1));
        assert!(registry["sequence"].as_integer().unwrap_or(0) >= 1);
        assert_eq!(
            registry["signing_domain"].as_str(),
            Some("agentchat/v1/harness-registry")
        );
        for id in registry["harnesses"].as_array().unwrap() {
            let id = id.as_str().unwrap();
            assert!(
                root.join("harnesses")
                    .join(id)
                    .join("harness.toml")
                    .is_file(),
                "missing harness.toml for {id}"
            );
        }
        for id in registry["acp_agents"].as_array().unwrap() {
            let id = id.as_str().unwrap();
            assert!(
                root.join("acp/agents").join(format!("{id}.toml")).is_file(),
                "missing acp agent descriptor for {id}"
            );
        }
        for id in registry["hosts"].as_array().unwrap() {
            let id = id.as_str().unwrap();
            assert!(
                root.join("hosts").join(id).join("host.toml").is_file(),
                "missing host.toml for {id}"
            );
        }

        let mut toml_files = Vec::new();
        collect_toml_files(&root, &mut toml_files);
        toml_files.sort();
        assert!(
            toml_files.len() >= 25,
            "expected complete upstream-schemas registry, found {}",
            toml_files.len()
        );

        let valid_statuses = [
            "verified_live",
            "verified_binary",
            "verified_docs",
            "unverified",
        ];
        for path in &toml_files {
            let raw = std::fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            let parsed: toml::Value = toml::from_str(&raw)
                .unwrap_or_else(|e| panic!("invalid TOML in {}: {e}", path.display()));
            if path.file_name().is_some_and(|n| n == "registry.toml") {
                continue;
            }
            let status = parsed
                .get("provenance")
                .and_then(|p| p.get("status"))
                .and_then(toml::Value::as_str)
                .unwrap_or_else(|| panic!("{} missing provenance.status", path.display()));
            assert!(
                valid_statuses.contains(&status),
                "{} has invalid provenance.status `{status}`",
                path.display()
            );
        }
    }

    #[tokio::test]
    async fn process_door_cancels_permissions_and_returns_to_idle_after_dispatched_prompt() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

        let (client_to_agent_w, client_to_agent_r) = tokio::io::duplex(8192);
        let (agent_to_client_w, agent_to_client_r) = tokio::io::duplex(8192);
        let door = Arc::new(AcpProcessDoor::from_io(
            agent_to_client_r,
            client_to_agent_w,
            2_000,
        ));

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let fake_agent = tokio::spawn(async move {
            let mut lines = BufReader::new(client_to_agent_r).lines();
            let mut w = agent_to_client_w;
            // 1. initialize
            let init: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(init["method"], "initialize");
            let id = init["id"].as_u64().unwrap();
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":1}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // 2. session/new
            let new_s: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(new_s["method"], "session/new");
            let id = new_s["id"].as_u64().unwrap();
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc":"2.0","id":id,"result":{"sessionId":"s-live"}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // 3. session/prompt -> agent asks for permission & unknown client method, expects
            //    cancelled + -32601, then finishes the turn.
            let prompt: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(prompt["method"], "session/prompt");
            let prompt_id = prompt["id"].as_u64().unwrap();
            w.write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":\"perm-1\",\"method\":\"session/request_permission\",\"params\":{\"sessionId\":\"s-live\"}}\n",
            )
            .await
            .unwrap();
            w.write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":\"fs-1\",\"method\":\"fs/write_text_file\",\"params\":{}}\n",
            )
            .await
            .unwrap();
            w.flush().await.unwrap();
            let r1: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            let r2: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(r1["id"], "perm-1");
            assert_eq!(r1["result"]["outcome"]["outcome"], "cancelled");
            assert_eq!(r2["id"], "fs-1");
            assert_eq!(r2["error"]["code"], -32601);
            // Finish the prompt turn so the connector returns to Idle while the child stays alive.
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc":"2.0","id":prompt_id,"result":{"stopReason":"end_turn"}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            w.flush().await.unwrap();
            let _ = shutdown_rx.await;
            drop(w);
        });

        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c = AcpConnector::new(bundled_manifest().unwrap(), env);
        let sid = c
            .adopt("gemini", Path::new("/work/live"), door)
            .await
            .unwrap();
        assert_eq!(
            Connector::state(&c, &sid).await.unwrap(),
            SessionState::Idle
        );
        let outcome = c
            .ring_doorbell(&sid, &doorbell(), RingOptions::default())
            .await
            .unwrap();
        assert_eq!(outcome, DeliveryOutcome::Delivered { native_turn: None });
        // Give the reader task a turn to process the final response line while agent stays alive.
        for _ in 0..40 {
            if Connector::state(&c, &sid).await.unwrap() == SessionState::Idle {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            Connector::state(&c, &sid).await.unwrap(),
            SessionState::Idle,
            "spawn-owned ACP session must return to Idle once the prompt response arrives"
        );
        // Once the child exits (stdout EOF), discover drops it and state returns SessionNotFound (CM-80).
        let _ = shutdown_tx.send(());
        fake_agent.await.unwrap();
        for _ in 0..40 {
            if Connector::discover(&c).await.unwrap().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(Connector::discover(&c).await.unwrap().is_empty());
        assert!(matches!(
            Connector::state(&c, &sid).await,
            Err(ConnectorError::SessionNotFound(_))
        ));
    }
}
