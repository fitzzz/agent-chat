#![forbid(unsafe_code)]

//! WP-4 universal MCP baseline connector — the honest floor for every MCP-capable tool
//! (Cursor, Grok Build, Windsurf, VS Code, JetBrains, Pi, Aider, ...).
//!
//! It never types into anything: `wakes_by_itself = false` (`PullOnly`). A doorbell becomes a
//! queued `inbox` item plus a desktop-notification request carrying ONLY the daemon-authored
//! rendering; the agent pulls peer content through `agentchat-mcp`'s `inbox` tool on its next
//! turn. Because nothing is ever injected, there is no mid-call wake to become uncertain: a
//! failed notification still leaves the doorbell safely queued.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorEvent,
    ConnectorFactory, ConnectorManifest, ConnectorRole, DeliveryOutcome, DetectedSession,
    IntegrationPlan, IntegrationStep, NativeSessionId, ProbeReport, ProcessRef, RingOptions,
    RungProbe, SessionContext, SessionState,
};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Map, Value, json};
use tokio::io::AsyncWriteExt as _;

pub const CONNECTOR_ID: &str = "mcp-baseline";
pub const RUNG_ID: &str = "mcp-pull";
const MANIFEST_TOML: &str = include_str!("../connector.toml");

/// Compiled capability ceiling — deliberately NO `WakeIdle` (Law L8).
pub const CEILING: [Capability; 2] = [Capability::Discover, Capability::CorrelateReply];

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

    #[async_trait]
    pub(crate) trait Door: Send + Sync {
        async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError>;
    }
}

use crate::door::{Door, DoorError};

/// Production door over the daemon's MCP client registry in `<state_dir>/mcp-baseline/`:
/// `clients.json` (written as `agentchat-mcp` shims bind) and `notify.ndjson` (drained by the
/// shell's notifier).
struct RegistryDoor {
    root: PathBuf,
}

#[async_trait]
impl Door for RegistryDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        // A wedged filesystem must not stall the ring ladder.
        tokio::time::timeout(std::time::Duration::from_secs(2), self.exec(method, params))
            .await
            .map_err(|_| DoorError::Timeout)?
    }
}

impl RegistryDoor {
    async fn exec(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        let io = |e: std::io::Error| DoorError::Unreachable(e.to_string());
        match method {
            "clients.list" => match tokio::fs::read_to_string(self.root.join("clients.json")).await
            {
                Ok(raw) => serde_json::from_str(&raw).map_err(|e| DoorError::Drift(e.to_string())),
                Err(_) => Ok(json!({ "clients": [] })),
            },
            "notify.request" => {
                tokio::fs::create_dir_all(&self.root).await.map_err(io)?;
                let mut f = tokio::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(self.root.join("notify.ndjson"))
                    .await
                    .map_err(io)?;
                f.write_all((params.to_string() + "\n").as_bytes())
                    .await
                    .map_err(io)?;
                f.flush().await.map_err(io)?;
                Ok(json!({}))
            }
            other => Err(DoorError::Rejected {
                code: -32601,
                message: format!("no `{other}`"),
            }),
        }
    }
}

pub struct McpBaselineConnector {
    manifest: ConnectorManifest,
    door: Arc<dyn Door>,
}

impl core::fmt::Debug for McpBaselineConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("McpBaselineConnector")
            .finish_non_exhaustive()
    }
}

fn map_err(e: DoorError) -> ConnectorError {
    match e {
        DoorError::Rejected { code, message } => {
            ConnectorError::Unavailable(format!("{code}: {message}"))
        }
        DoorError::Timeout => ConnectorError::Timeout,
        DoorError::Unreachable(m) => ConnectorError::Unavailable(m),
        DoorError::Drift(m) => ConnectorError::Drift(m),
    }
}

impl McpBaselineConnector {
    fn with_door(manifest: ConnectorManifest, door: Arc<dyn Door>) -> Self {
        Self { manifest, door }
    }

    /// Pull-only: queue + notify. Never interrupts, never types, never `--force`.
    pub(crate) async fn ring_doorbell(
        &self,
        session: &NativeSessionId,
        doorbell: &Doorbell,
        _options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        let notify = json!({ "session": session.0, "text": doorbell.render() });
        // A failed or hung notification never changes the outcome: the doorbell is already
        // queued for `inbox`, and nothing was injected that could double-deliver.
        let _ = self.door.call("notify.request", notify).await;
        Ok(DeliveryOutcome::Queued)
    }

    pub(crate) async fn note_plain(
        &self,
        _session: &NativeSessionId,
        _note: &QuietNote,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        // Notes ride the `inbox` digest; nothing is pushed anywhere.
        Ok(DeliveryOutcome::Queued)
    }
}

#[async_trait]
impl Connector for McpBaselineConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        CEILING.into_iter().collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        Ok(ProbeReport {
            connector_id: CONNECTOR_ID.to_string(),
            harness_version: None,
            available: true,
            rungs: self
                .manifest
                .rungs
                .iter()
                .map(|r| RungProbe {
                    rung_id: r.id.clone(),
                    available: true,
                    detail: Some("pull-only floor: wakes_by_itself = false".to_string()),
                })
                .collect(),
        })
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        let v = self
            .door
            .call("clients.list", json!({}))
            .await
            .map_err(map_err)?;
        let clients = v
            .get("clients")
            .and_then(Value::as_array)
            .ok_or_else(|| ConnectorError::Drift("registry lacks `clients` list".to_string()))?;
        let mut out = Vec::new();
        for c in clients {
            let id = c
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| ConnectorError::Drift("client without `id`".to_string()))?;
            let process = match (
                c.get("pid").and_then(Value::as_u64),
                c.get("started_at_ms").and_then(Value::as_u64),
            ) {
                (Some(pid), Some(started)) => {
                    serde_json::from_value(json!(pid))
                        .ok()
                        .map(|pid| ProcessRef {
                            pid,
                            started_at_ms: started,
                        })
                }
                _ => None,
            };
            let mut metadata = Map::new();
            metadata.insert("pull_only".to_string(), json!(true));
            metadata.insert("wake_suppressed".to_string(), json!(true));
            out.push(DetectedSession {
                native_id: NativeSessionId(id.to_string()),
                title: c
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("MCP session")
                    .to_string(),
                connector_id: CONNECTOR_ID.to_string(),
                role: ConnectorRole::Agent,
                state: SessionState::Unknown,
                process,
                cwd: c.get("cwd").and_then(Value::as_str).map(PathBuf::from),
                repo_root: None,
                harness_version: None,
                metadata,
            });
        }
        Ok(out)
    }

    async fn state(&self, _session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        Ok(SessionState::Unknown)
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
            "MCP clients expose no transcript to the daemon".to_string(),
        ))
    }

    fn events(&self) -> BoxStream<'static, ConnectorEvent> {
        Box::pin(stream::empty())
    }

    async fn integration_plan(&self) -> Result<IntegrationPlan, ConnectorError> {
        Ok(IntegrationPlan {
            connector_id: CONNECTOR_ID.to_string(),
            already_configured: false,
            steps: vec![IntegrationStep {
                description: "Add `agentchat-mcp` as a stdio MCP server in the tool's MCP settings"
                    .to_string(),
                target_path: None,
                reversible: true,
            }],
        })
    }

    async fn apply_integration(&self, _plan: &IntegrationPlan) -> Result<(), ConnectorError> {
        Err(ConnectorError::Unavailable(
            "MCP registration is per-tool and applied by the user".to_string(),
        ))
    }
}

pub fn bundled_manifest() -> Result<ConnectorManifest, ConnectorError> {
    toml::from_str(MANIFEST_TOML).map_err(|e| ConnectorError::InvalidManifest(e.to_string()))
}

fn fallback_manifest() -> ConnectorManifest {
    ConnectorManifest {
        schema: agentchat_connector_api::CONNECTOR_MANIFEST_SCHEMA,
        id: CONNECTOR_ID.to_string(),
        name: "MCP (any tool)".to_string(),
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
            "mcp-baseline can never claim wake capabilities".to_string(),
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
        let door = RegistryDoor {
            root: env.state_dir.join(CONNECTOR_ID),
        };
        Ok(Arc::new(McpBaselineConnector::with_door(
            manifest,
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

    use super::*;
    use crate::harness::{Replay, assert_doorbell_only, hostile_doorbell, run_all, run_one};

    replay_door!();
    replay_target!(McpBaselineConnector);

    fn build(
        replay: Replay,
        _scenario: &crate::harness::replay::Scenario,
    ) -> Box<dyn crate::harness::Target> {
        Box::new(McpBaselineConnector::with_door(
            bundled_manifest().unwrap(),
            Arc::new(ReplayDoor::new(replay, "mcp_pull")),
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
        assert_eq!(out["outcome"], "queued");
        assert_doorbell_only(&observed, &bell);
    }

    #[test]
    fn ceiling_never_wakes() {
        let m = bundled_manifest().unwrap();
        validate(&m).unwrap();
        assert!(!CEILING.contains(&Capability::WakeIdle));
        let mut wide = m;
        wide.max_capabilities.insert(Capability::WakeIdle);
        assert!(validate(&wide).is_err());
    }

    #[tokio::test]
    async fn registry_door_round_trip() {
        let root =
            std::env::temp_dir().join(format!("agentchat-mcp-baseline-{}", std::process::id()));
        let door = RegistryDoor { root: root.clone() };
        assert_eq!(
            door.call("clients.list", json!({})).await.unwrap(),
            json!({"clients": []})
        );
        door.call(
            "notify.request",
            json!({"session": "m1", "text": "[agent-chat] x"}),
        )
        .await
        .unwrap();
        let written = std::fs::read_to_string(root.join("notify.ndjson")).unwrap();
        assert!(written.contains("[agent-chat] x"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
