//! Scriptable in-memory connector used by the host integration tests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use agentchat_connector_api::{
    BoxStream, CONNECTOR_MANIFEST_SCHEMA, Capability, Connector, ConnectorEnv, ConnectorError,
    ConnectorEvent, ConnectorFactory, ConnectorManifest, ConnectorRole, ContextExcerpt,
    DeliveryOutcome, DetectedSession, DoorKind, IntegrationPlan, NativeSessionId, ProbeReport,
    ProcessRef, RingOptions, RungProbe, RungSpec, Runtime, SessionContext, SessionState,
    UsedSurface,
};
use agentchat_platform_api::Pid;
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use semver::Version;
use serde_json::Value;

/// Shared, mutable script + call log for one fake connector id.
#[derive(Debug, Default)]
pub struct Script {
    pub sessions: Vec<DetectedSession>,
    pub states: BTreeMap<String, SessionState>,
    pub state_errors: BTreeMap<String, ConnectorError>,
    pub ring_outcomes: BTreeMap<String, Result<DeliveryOutcome, ConnectorError>>,
    pub harness_version: Option<String>,
    pub probe_delay_ms: u64,
    pub discover_error: bool,
    pub rings: Vec<(String, String)>,
    pub notes: Vec<(String, String)>,
    pub manifests_created: Vec<ConnectorManifest>,
}

pub type Shared = Arc<Mutex<Script>>;

pub fn caps(list: &[Capability]) -> BTreeSet<Capability> {
    list.iter().copied().collect()
}

pub fn manifest(
    id: &str,
    role: ConnectorRole,
    door: DoorKind,
    single_writer: bool,
) -> ConnectorManifest {
    let all = caps(&[
        Capability::Discover,
        Capability::ReportState,
        Capability::WakeIdle,
        Capability::NoteNoWake,
        Capability::ReadContext,
    ]);
    let mut params = serde_json::Map::new();
    if single_writer {
        params.insert("single_writer".to_string(), Value::Bool(true));
    }
    ConnectorManifest {
        schema: CONNECTOR_MANIFEST_SCHEMA,
        id: id.to_string(),
        name: format!("{id}-name"),
        version: Version::new(0, 1, 0),
        role,
        detect: Vec::new(),
        max_capabilities: all.clone(),
        rungs: vec![RungSpec {
            id: format!("{id}-wake"),
            door,
            priority: 10,
            capabilities: all,
            preview: false,
            supported_oses: Vec::new(),
        }],
        runtime: Runtime::Builtin,
        params,
        used_surface: UsedSurface::default(),
    }
}

pub fn session(id: &str, pid: Option<(u32, u64)>, meta: &[(&str, Value)]) -> DetectedSession {
    DetectedSession {
        native_id: NativeSessionId(id.to_string()),
        title: format!("title-{id}"),
        connector_id: String::new(),
        role: ConnectorRole::Agent,
        state: SessionState::Idle,
        process: pid.map(|(p, s)| ProcessRef {
            pid: Pid(p),
            started_at_ms: s,
        }),
        cwd: None,
        repo_root: None,
        harness_version: None,
        metadata: meta
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect(),
    }
}

pub struct FakeConnector {
    manifest: ConnectorManifest,
    ceiling: BTreeSet<Capability>,
    script: Shared,
}

fn lock(s: &Shared) -> std::sync::MutexGuard<'_, Script> {
    s.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl FakeConnector {
    fn wake_rung_enabled(&self) -> bool {
        self.manifest
            .rungs
            .iter()
            .any(|r| r.capabilities.contains(&Capability::WakeIdle))
    }
}

#[async_trait]
impl Connector for FakeConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        self.ceiling.clone()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let delay_ms = lock(&self.script).probe_delay_ms;
        if delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        }
        let broken = self
            .manifest
            .params
            .get("broken")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Ok(ProbeReport {
            connector_id: self.manifest.id.clone(),
            harness_version: lock(&self.script).harness_version.clone(),
            available: !broken,
            rungs: self
                .manifest
                .rungs
                .iter()
                .map(|r| RungProbe {
                    rung_id: r.id.clone(),
                    available: !broken,
                    detail: broken.then(|| "renamed method".to_string()),
                })
                .collect(),
        })
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        let role = self.manifest.role;
        if lock(&self.script).discover_error {
            return Err(ConnectorError::Drift("unreadable list".to_string()));
        }
        Ok(lock(&self.script)
            .sessions
            .iter()
            .cloned()
            .map(|mut s| {
                s.role = role;
                s
            })
            .collect())
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        let s = lock(&self.script);
        if let Some(err) = s.state_errors.get(&session.0) {
            return Err(err.clone());
        }
        Ok(s.states
            .get(&session.0)
            .copied()
            .unwrap_or(SessionState::Idle))
    }

    async fn ring(
        &self,
        session: &NativeSessionId,
        doorbell: Cleared<Doorbell>,
        _options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        if !self.wake_rung_enabled() {
            return Err(ConnectorError::Unavailable(
                "wake rung disabled".to_string(),
            ));
        }
        let mut s = lock(&self.script);
        s.rings.push((session.0.clone(), doorbell.get().render()));
        s.ring_outcomes
            .get(&session.0)
            .cloned()
            .unwrap_or(Ok(DeliveryOutcome::Delivered {
                native_turn: Some("1".to_string()),
            }))
    }

    async fn note(
        &self,
        session: &NativeSessionId,
        note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        lock(&self.script)
            .notes
            .push((session.0.clone(), note.get().render()));
        Ok(DeliveryOutcome::Queued)
    }

    async fn context(
        &self,
        session: &NativeSessionId,
        _max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        Ok(SessionContext {
            excerpts: vec![ContextExcerpt {
                source: self.manifest.id.clone(),
                content: format!("context of {}", session.0),
            }],
            truncated: false,
            captured_at: agentchat_protocol::Timestamp(0),
        })
    }

    fn events(&self) -> BoxStream<'static, ConnectorEvent> {
        Box::pin(stream::empty())
    }

    async fn integration_plan(&self) -> Result<IntegrationPlan, ConnectorError> {
        Ok(IntegrationPlan::default())
    }

    async fn apply_integration(&self, _plan: &IntegrationPlan) -> Result<(), ConnectorError> {
        Ok(())
    }
}

pub struct FakeFactory {
    pub manifest: ConnectorManifest,
    pub ceiling: BTreeSet<Capability>,
    pub script: Shared,
}

impl ConnectorFactory for FakeFactory {
    fn default_manifest(&self) -> ConnectorManifest {
        self.manifest.clone()
    }

    fn create(
        &self,
        manifest: ConnectorManifest,
        _env: ConnectorEnv,
    ) -> Result<Arc<dyn Connector>, ConnectorError> {
        lock(&self.script).manifests_created.push(manifest.clone());
        Ok(Arc::new(FakeConnector {
            manifest,
            ceiling: self.ceiling.clone(),
            script: self.script.clone(),
        }))
    }
}

/// Builds a factory + its shared script.
pub fn fake(
    id: &str,
    role: ConnectorRole,
    door: DoorKind,
    single_writer: bool,
) -> (Box<dyn ConnectorFactory>, Shared) {
    let m = manifest(id, role, door, single_writer);
    let script: Shared = Arc::new(Mutex::new(Script::default()));
    (
        Box::new(FakeFactory {
            ceiling: m.max_capabilities.clone(),
            manifest: m,
            script: script.clone(),
        }),
        script,
    )
}

pub fn script(s: &Shared) -> std::sync::MutexGuard<'_, Script> {
    lock(s)
}
