#![forbid(unsafe_code)]

//! WP-4 Paseo host connector (fixture-first until Phase-0 spike `S-5`).
//!
//! Every wake goes through `paseo send --behavior queue` — external callers default to
//! `interrupt`, so the connector ALWAYS passes the explicit queue behavior, even for idle
//! agents. Paseo is the single writer for every nested agent it owns: the host never writes to
//! a child's socket or pipe (see `connector-host::SessionGraph`).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorEvent,
    ConnectorFactory, ConnectorManifest, ConnectorRole, ContextExcerpt, DeliveryOutcome,
    DetectedSession, IntegrationPlan, NativeSessionId, ProbeReport, ProcessRef, RingMode,
    RingOptions, RungProbe, SessionContext, SessionState, SpawnRequest,
};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Map, Value, json};

pub const CONNECTOR_ID: &str = "paseo";
pub const RUNG_ID: &str = "paseo-cli";
const MANIFEST_TOML: &str = include_str!("../connector.toml");

/// Compiled capability ceiling (Law L8).
pub const CEILING: [Capability; 5] = [
    Capability::Discover,
    Capability::ReportState,
    Capability::WakeIdle,
    Capability::QueueBehindTurn,
    Capability::ReadContext,
];

/// Non-secret variables the `paseo` CLI may see.
const CLI_ENV: [&str; 6] = [
    "PATH",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LANG",
    "XDG_CONFIG_HOME",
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

    /// `call(subcommand, {"args": [...]})` — the full argv after the binary.
    #[async_trait]
    pub(crate) trait Door: Send + Sync {
        async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError>;
    }
}

use crate::door::{Door, DoorError};

/// Production CLI door through the env-scrubbed `SpawnPort` (argv vector, never a shell).
struct CliDoor {
    env: ConnectorEnv,
    binary: String,
    timeout_ms: u64,
}

#[async_trait]
impl Door for CliDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        let args: Vec<String> = params
            .get("args")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let out = self
            .env
            .spawner
            .run(SpawnRequest {
                program: PathBuf::from(&self.binary),
                args,
                cwd: None,
                env_allowlist: CLI_ENV.iter().map(|s| (*s).to_string()).collect(),
                extra_env: Vec::new(),
                stdin: None,
                timeout_ms: self.timeout_ms,
                max_stdout_bytes: 1_048_576,
            })
            .await
            .map_err(|e| DoorError::Unreachable(e.to_string()))?;
        if out.timed_out {
            return Err(DoorError::Timeout);
        }
        if out.exit_code != 0 {
            return Err(DoorError::Rejected {
                code: i64::from(out.exit_code),
                message: String::from_utf8_lossy(&out.stderr)
                    .chars()
                    .take(300)
                    .collect(),
            });
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(Value::Null);
        }
        match serde_json::from_str(trimmed) {
            Ok(v) => Ok(v),
            Err(_) if method == "--version" => Ok(json!({ "version": trimmed })),
            Err(e) => Err(DoorError::Drift(format!("paseo output is not JSON: {e}"))),
        }
    }
}

/// Maps a Paseo agent status word.
#[must_use]
pub fn map_status(raw: Option<&str>) -> SessionState {
    match raw {
        Some("idle" | "ready" | "done") => SessionState::Idle,
        Some("running" | "busy" | "working") => SessionState::Busy,
        Some("waiting_permission" | "needs_permission" | "blocked") => SessionState::Blocked,
        Some("awaiting_input" | "drafting") => SessionState::HumanDrafting,
        _ => SessionState::Unknown,
    }
}

pub struct PaseoConnector {
    manifest: ConnectorManifest,
    env: ConnectorEnv,
    door: Arc<dyn Door>,
}

impl core::fmt::Debug for PaseoConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PaseoConnector").finish_non_exhaustive()
    }
}

fn map_err(e: DoorError) -> ConnectorError {
    match e {
        DoorError::Rejected { code, message } => {
            ConnectorError::Unavailable(format!("paseo exited {code}: {message}"))
        }
        DoorError::Timeout => ConnectorError::Timeout,
        DoorError::Unreachable(m) => ConnectorError::Unavailable(m),
        DoorError::Drift(m) => ConnectorError::Drift(m),
    }
}

impl PaseoConnector {
    fn with_door(manifest: ConnectorManifest, env: ConnectorEnv, door: Arc<dyn Door>) -> Self {
        Self {
            manifest,
            env,
            door,
        }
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

    async fn run(&self, args: &[&str]) -> Result<Value, DoorError> {
        let method = args.first().copied().unwrap_or_default();
        self.door.call(method, json!({ "args": args })).await
    }

    async fn agents(&self) -> Result<Vec<Value>, ConnectorError> {
        let v = self.run(&["ls", "--json"]).await.map_err(map_err)?;
        v.get("agents")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| ConnectorError::Drift("`paseo ls --json` lacks `agents`".to_string()))
    }

    pub(crate) async fn ring_doorbell(
        &self,
        session: &NativeSessionId,
        doorbell: &Doorbell,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require_rung()?;
        if session.0.is_empty() || session.0.starts_with('-') {
            return Err(ConnectorError::SessionNotFound(session.0.clone()));
        }
        let state = Connector::state(self, session).await?;
        match state {
            SessionState::Blocked | SessionState::HumanDrafting => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Busy if options.mode == RingMode::IdleOnly => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            _ => {}
        }
        let text = doorbell.render();
        // ALWAYS explicit queue: external callers default to `interrupt`.
        let args = [
            "send",
            "--behavior",
            "queue",
            "--json",
            session.0.as_str(),
            text.as_str(),
        ];
        match self.run(&args).await {
            Ok(_) if state == SessionState::Busy => Ok(DeliveryOutcome::Queued),
            Ok(v) => Ok(DeliveryOutcome::Delivered {
                native_turn: v.get("turn").and_then(|t| {
                    t.as_str()
                        .map(str::to_string)
                        .or_else(|| t.as_u64().map(|n| n.to_string()))
                }),
            }),
            Err(DoorError::Timeout) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => Err(map_err(e)),
        }
    }

    pub(crate) async fn note_plain(
        &self,
        _session: &NativeSessionId,
        _note: &QuietNote,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        Err(ConnectorError::Unavailable(
            "paseo has no non-waking note door".to_string(),
        ))
    }
}

#[async_trait]
impl Connector for PaseoConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        CEILING.into_iter().collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let v = self.run(&["--version"]).await;
        let (available, version, detail) = match v {
            Ok(v) => (
                true,
                v.get("version")
                    .and_then(Value::as_str)
                    .map(|s| format!("paseo {s}")),
                None,
            ),
            Err(e) => (false, None, Some(map_err(e).to_string())),
        };
        Ok(ProbeReport {
            connector_id: CONNECTOR_ID.to_string(),
            harness_version: version,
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
        let mut out = Vec::new();
        for agent in self.agents().await? {
            let id = agent
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| ConnectorError::Drift("paseo agent without `id`".to_string()))?;
            let process = agent
                .get("pid")
                .and_then(Value::as_u64)
                .and_then(|p| serde_json::from_value(json!(p)).ok())
                .and_then(|pid| self.env.processes.info(pid))
                .map(|i| ProcessRef {
                    pid: i.pid,
                    started_at_ms: i.started_at_ms,
                });
            let mut metadata = Map::new();
            metadata.insert("single_writer".to_string(), json!(true));
            if let Some(provider) = agent.get("provider").and_then(Value::as_str) {
                metadata.insert("provider".to_string(), json!(provider));
            }
            out.push(DetectedSession {
                native_id: NativeSessionId(id.to_string()),
                title: agent
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or(id)
                    .to_string(),
                connector_id: CONNECTOR_ID.to_string(),
                role: ConnectorRole::Host,
                state: map_status(agent.get("status").and_then(Value::as_str)),
                process,
                cwd: agent.get("cwd").and_then(Value::as_str).map(PathBuf::from),
                repo_root: None,
                harness_version: None,
                metadata,
            });
        }
        Ok(out)
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        let agents = self.agents().await?;
        agents
            .iter()
            .find(|a| a.get("id").and_then(Value::as_str) == Some(session.0.as_str()))
            .map(|a| map_status(a.get("status").and_then(Value::as_str)))
            .ok_or_else(|| ConnectorError::SessionNotFound(session.0.clone()))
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
        if session.0.is_empty() || session.0.starts_with('-') {
            return Err(ConnectorError::SessionNotFound(session.0.clone()));
        }
        let v = self
            .run(&["logs", session.0.as_str(), "--json"])
            .await
            .map_err(map_err)?;
        let text = v
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| ConnectorError::Drift("`paseo logs` lacks `text`".to_string()))?;
        let mut start = text.len().saturating_sub(max_bytes);
        while !text.is_char_boundary(start) {
            start += 1;
        }
        Ok(SessionContext {
            excerpts: vec![ContextExcerpt {
                source: format!("paseo:{}", session.0),
                content: text[start..].to_string(),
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
        name: "Paseo".to_string(),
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
            "paseo manifest exceeds ceiling".to_string(),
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
        let door = CliDoor {
            env: env.clone(),
            binary: manifest
                .params
                .get("binary")
                .and_then(Value::as_str)
                .unwrap_or("paseo")
                .to_string(),
            timeout_ms: manifest
                .params
                .get("cli_timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(10_000),
        };
        Ok(Arc::new(PaseoConnector::with_door(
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

    use agentchat_connector_api::SpawnOutput;
    use agentchat_testkit::FakeSpawner;
    use serde_json::json;

    use super::*;
    use crate::harness::{
        Replay, assert_doorbell_only, doorbell, hostile_doorbell, run_all, run_one,
    };

    replay_door!();
    replay_target!(PaseoConnector);

    fn build(
        replay: Replay,
        scenario: &crate::harness::replay::Scenario,
    ) -> Box<dyn crate::harness::Target> {
        let (env, _) = crate::harness::env(&scenario.env, Arc::new(FakeSpawner::default()));
        Box::new(PaseoConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay, "cli")),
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
    async fn explicit_queue() {
        for stem in [
            "idle_wake_doorbell_only",
            "busy_queue_no_interrupt",
            "uncertain_mid_call_timeout",
        ] {
            let (_, observed) = run_one(env!("CARGO_MANIFEST_DIR"), stem, &doorbell(), build).await;
            let sends: Vec<_> = observed.iter().filter(|c| c.method == "send").collect();
            assert_eq!(sends.len(), 1, "{stem}");
            let args: Vec<&str> = sends[0].params["args"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            assert_eq!(
                &args[..3],
                ["send", "--behavior", "queue"],
                "{stem}: explicit queue first"
            );
            assert!(!args.contains(&"interrupt"));
        }
    }

    #[tokio::test]
    async fn cli_door_spawns_argv_vector_with_scrubbed_env() {
        let spawner = Arc::new(FakeSpawner::default());
        *spawner.next_output.lock().unwrap() = Some(SpawnOutput {
            exit_code: 0,
            stdout: br#"{"queued":true}"#.to_vec(),
            stderr: Vec::new(),
            timed_out: false,
        });
        let (env, _) = crate::harness::env(&json!({}), spawner.clone());
        let door = CliDoor {
            env,
            binary: "paseo".to_string(),
            timeout_ms: 1_000,
        };
        let text = doorbell().render();
        door.call(
            "send",
            json!({"args": ["send", "--behavior", "queue", "a1", text]}),
        )
        .await
        .unwrap();
        let call = spawner.calls.lock().unwrap()[0].clone();
        assert_eq!(call.program, PathBuf::from("paseo"));
        assert_eq!(call.args[3], "a1");
        assert_eq!(
            call.args[4], text,
            "doorbell passed as ONE argv element (no shell)"
        );
        assert!(
            call.env_allowlist
                .iter()
                .all(|k| !k.contains("KEY") && !k.contains("TOKEN"))
        );
        *spawner.next_output.lock().unwrap() = Some(SpawnOutput {
            exit_code: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: true,
        });
        assert_eq!(
            door.call("send", json!({"args": []})).await,
            Err(DoorError::Timeout)
        );
        // Plain-text `--version` banner is accepted cleanly by probe.
        *spawner.next_output.lock().unwrap() = Some(SpawnOutput {
            exit_code: 0,
            stdout: b"paseo 0.4.2\n".to_vec(),
            stderr: Vec::new(),
            timed_out: false,
        });
        assert_eq!(
            door.call("--version", json!({"args": ["--version"]}))
                .await
                .unwrap(),
            json!({"version": "paseo 0.4.2"})
        );
    }

    #[test]
    fn bundled_manifest_is_single_writer_within_ceiling() {
        let m = bundled_manifest().unwrap();
        validate(&m).unwrap();
        assert_eq!(m.params["single_writer"], true);
    }
}
