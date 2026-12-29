#![forbid(unsafe_code)]

//! Frozen Ring-1 open, hot-patchable Connector API, manifest schema, delivery ladder types,
//! scrubbed `SpawnPort`, and signed compat feed contracts.
//!
//! Enforces Law L6 (`Connector::ring` accepts ONLY `Cleared<Doorbell>`, `Connector::note`
//! accepts ONLY `Cleared<QuietNote>` — zero peer free text ever crosses into live harnesses).

pub mod bots;

use core::fmt;
use core::pin::Pin;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use agentchat_platform_api::{LocalIpc, Os, Pid, PlatformCapabilities, ProcessInspector};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use agentchat_protocol::Timestamp;
use async_trait::async_trait;
use futures_core::Stream;
use schemars::JsonSchema;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type BoxStream<'a, T> = Pin<Box<dyn Stream<Item = T> + Send + 'a>>;

pub const CONNECTOR_MANIFEST_SCHEMA: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorRole {
    Agent,
    Host,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DoorKind {
    LocalSocket,
    HostRpc,
    HttpApi,
    Cli,
    Hooks,
    AcpStdio,
    McpLive,
    McpPull,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Discover,
    ReportState,
    WakeIdle,
    QueueBehindTurn,
    NoteNoWake,
    CorrelateReply,
    ReadContext,
    ForkReadOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DetectRule {
    ProcessName {
        pattern: String,
    },
    EnvVar {
        name: String,
        require_non_empty: bool,
    },
    BinaryOnPath {
        name: String,
    },
    LocalSocket {
        path_template: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RungSpec {
    pub id: String,
    pub door: DoorKind,
    pub priority: u8,
    pub capabilities: BTreeSet<Capability>,
    #[serde(default)]
    pub preview: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_oses: Vec<Os>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Runtime {
    Builtin,
    Descriptor,
    Process {
        command: String,
        #[serde(default)]
        args: Vec<String>,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UsedSurface {
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default)]
    pub rpc_methods: Vec<String>,
    #[serde(default)]
    pub http_routes: Vec<String>,
    #[serde(default)]
    pub env_vars: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConnectorManifest {
    pub schema: u16,
    pub id: String,
    pub name: String,
    #[schemars(with = "String")]
    pub version: Version,
    pub role: ConnectorRole,
    #[serde(default)]
    pub detect: Vec<DetectRule>,
    pub max_capabilities: BTreeSet<Capability>,
    pub rungs: Vec<RungSpec>,
    pub runtime: Runtime,
    #[serde(default)]
    pub params: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub used_surface: UsedSurface,
}

#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct NativeSessionId(pub String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct ProcessRef {
    pub pid: Pid,
    pub started_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Idle,
    Busy,
    Blocked,
    HumanDrafting,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DetectedSession {
    pub native_id: NativeSessionId,
    pub title: String,
    pub connector_id: String,
    pub role: ConnectorRole,
    pub state: SessionState,
    pub process: Option<ProcessRef>,
    pub cwd: Option<PathBuf>,
    pub repo_root: Option<PathBuf>,
    pub harness_version: Option<String>,
    #[serde(default)]
    pub metadata: serde_json::Map<String, serde_json::Value>,
}

/// Delivery mode for `Connector::ring`.
///
/// `IdleOrQueue` (wire name `"idle_or_queue"`, also accepting `"steer"`) is the default
/// steer-first delivery mode: idle, done, silent, and active (`Busy`) sessions are steered
/// directly through the harness's non-interrupting native door while `Blocked` permission dialogs
/// and `HumanDrafting` stay protected. `IdleOnly` refuses active (`Busy`) sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RingMode {
    #[serde(alias = "steer")]
    IdleOrQueue,
    IdleOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RingOptions {
    pub mode: RingMode,
    pub timeout_ms: u64,
}

impl Default for RingOptions {
    fn default() -> Self {
        Self {
            mode: RingMode::IdleOrQueue,
            timeout_ms: 5_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum DeliveryOutcome {
    Delivered { native_turn: Option<String> },
    Queued,
    Refused { state: SessionState },
    Uncertain,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContextExcerpt {
    pub source: String,
    pub content: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionContext {
    pub excerpts: Vec<ContextExcerpt>,
    pub truncated: bool,
    pub captured_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RungProbe {
    pub rung_id: String,
    pub available: bool,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProbeReport {
    pub connector_id: String,
    pub harness_version: Option<String>,
    pub available: bool,
    pub rungs: Vec<RungProbe>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ConnectorEvent {
    SessionAppeared(DetectedSession),
    SessionUpdated {
        native_id: NativeSessionId,
        state: SessionState,
    },
    SessionClosed {
        native_id: NativeSessionId,
    },
    DriftDetected {
        connector_id: String,
        detail: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IntegrationStep {
    pub description: String,
    pub target_path: Option<PathBuf>,
    pub reversible: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IntegrationPlan {
    pub connector_id: String,
    pub already_configured: bool,
    pub steps: Vec<IntegrationStep>,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ConnectorError {
    #[error("connector unavailable: {0}")]
    Unavailable(String),
    #[error("upstream protocol drift detected: {0}")]
    Drift(String),
    #[error("delivery timed out")]
    Timeout,
    #[error("session not found: {0}")]
    SessionNotFound(String),
    #[error("manifest exceeds compiled capability ceiling: {0}")]
    CeilingExceeded(String),
    #[error("invalid connector manifest: {0}")]
    InvalidManifest(String),
    #[error("connector I/O error: {0}")]
    Io(String),
    #[error("not yet implemented ({0})")]
    NotImplemented(&'static str),
}

// --- Scrubbed SpawnPort (never shell interpolation, bounded output & timeout) ---

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnRequest {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env_allowlist: Vec<String>,
    pub extra_env: Vec<(String, String)>,
    pub stdin: Option<Vec<u8>>,
    pub timeout_ms: u64,
    pub max_stdout_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

#[async_trait]
pub trait SpawnPort: Send + Sync {
    async fn run(&self, request: SpawnRequest) -> Result<SpawnOutput, ConnectorError>;
}

#[derive(Clone)]
pub struct ConnectorEnv {
    pub platform: PlatformCapabilities,
    pub processes: Arc<dyn ProcessInspector>,
    pub ipc: Arc<dyn LocalIpc>,
    pub spawner: Arc<dyn SpawnPort>,
    pub state_dir: PathBuf,
    /// Durable data directory (beside `agentchat.db`) for persistent container state such as the
    /// Grokbot bot and webhook registry.
    pub data_dir: PathBuf,
}

impl fmt::Debug for ConnectorEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorEnv")
            .field("platform", &self.platform)
            .field("state_dir", &self.state_dir)
            .field("data_dir", &self.data_dir)
            .finish()
    }
}

/// Signed lower-only compatibility feed (Law L8: can ONLY disable/step down broken rungs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CompatAction {
    DisableRung,
    DisableConnector,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CompatEntry {
    pub connector_id: String,
    #[schemars(with = "String")]
    pub version_req: VersionReq,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<Os>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rung_id: Option<String>,
    pub action: CompatAction,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerifiedCompatFeed {
    pub sequence: u64,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub entries: Vec<CompatEntry>,
}

#[async_trait]
pub trait Connector: Send + Sync {
    fn manifest(&self) -> &ConnectorManifest;

    /// Compiled-in ceiling that manifests/overlays can NEVER exceed (Law L8).
    fn capability_ceiling(&self) -> BTreeSet<Capability>;

    async fn probe(&self) -> Result<ProbeReport, ConnectorError>;
    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError>;
    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError>;

    /// Law L6: accepts ONLY `Cleared<Doorbell>` (zero peer free text).
    async fn ring(
        &self,
        session: &NativeSessionId,
        doorbell: Cleared<Doorbell>,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError>;

    /// Non-waking next-turn note (zero peer free text).
    async fn note(
        &self,
        session: &NativeSessionId,
        note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError>;

    /// Read-only context for Mode 2 `ReadOnlySideHelper`. Never modifies the live session.
    async fn context(
        &self,
        session: &NativeSessionId,
        max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError>;

    fn events(&self) -> BoxStream<'static, ConnectorEvent>;
    async fn integration_plan(&self) -> Result<IntegrationPlan, ConnectorError>;
    async fn apply_integration(&self, plan: &IntegrationPlan) -> Result<(), ConnectorError>;
}

pub trait ConnectorFactory: Send + Sync {
    fn default_manifest(&self) -> ConnectorManifest;
    fn create(
        &self,
        manifest: ConnectorManifest,
        env: ConnectorEnv,
    ) -> Result<Arc<dyn Connector>, ConnectorError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_mode_preserves_wire_compat_and_accepts_steer_alias() {
        assert_eq!(RingOptions::default().mode, RingMode::IdleOrQueue);
        assert_eq!(
            serde_json::to_string(&RingMode::IdleOrQueue).unwrap(),
            "\"idle_or_queue\""
        );
        assert_eq!(
            serde_json::from_str::<RingMode>("\"idle_or_queue\"").unwrap(),
            RingMode::IdleOrQueue
        );
        assert_eq!(
            serde_json::from_str::<RingMode>("\"steer\"").unwrap(),
            RingMode::IdleOrQueue
        );
        assert_eq!(
            serde_json::from_str::<RingMode>("\"idle_only\"").unwrap(),
            RingMode::IdleOnly
        );
    }
}
