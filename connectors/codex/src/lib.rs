#![forbid(unsafe_code)]

//! WP-4 Codex connector (`app-server` socket, `--no-daemon` & `supports_codex_control_socket` aware,
//! `thread/inject_items`, never answers foreign approval prompts).

use std::collections::BTreeSet;
use std::sync::Arc;

use agentchat_connector_api::{
    BoxStream, CONNECTOR_MANIFEST_SCHEMA, Capability, Connector, ConnectorEnv, ConnectorError,
    ConnectorEvent, ConnectorFactory, ConnectorManifest, ConnectorRole, DeliveryOutcome,
    DetectedSession, DoorKind, IntegrationPlan, NativeSessionId, ProbeReport, RingOptions,
    RungSpec, Runtime, SessionContext, SessionState, UsedSurface,
};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use semver::Version;

#[derive(Debug)]
struct StubConnector {
    manifest: ConnectorManifest,
}

#[async_trait]
impl Connector for StubConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        self.manifest.max_capabilities.clone()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        Err(ConnectorError::NotImplemented("WP-4"))
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        Err(ConnectorError::NotImplemented("WP-4"))
    }

    async fn state(&self, _session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        Err(ConnectorError::NotImplemented("WP-4"))
    }

    async fn ring(
        &self,
        _session: &NativeSessionId,
        _doorbell: Cleared<Doorbell>,
        _options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        Err(ConnectorError::NotImplemented("WP-4"))
    }

    async fn note(
        &self,
        _session: &NativeSessionId,
        _note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        Err(ConnectorError::NotImplemented("WP-4"))
    }

    async fn context(
        &self,
        _session: &NativeSessionId,
        _max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        Err(ConnectorError::NotImplemented("WP-4"))
    }

    fn events(&self) -> BoxStream<'static, ConnectorEvent> {
        Box::pin(stream::empty())
    }

    async fn integration_plan(&self) -> Result<IntegrationPlan, ConnectorError> {
        Err(ConnectorError::NotImplemented("WP-4"))
    }

    async fn apply_integration(&self, _plan: &IntegrationPlan) -> Result<(), ConnectorError> {
        Err(ConnectorError::NotImplemented("WP-4"))
    }
}

#[derive(Debug)]
struct Factory;

impl ConnectorFactory for Factory {
    fn default_manifest(&self) -> ConnectorManifest {
        let caps: BTreeSet<Capability> = [
            Capability::Discover,
            Capability::ReportState,
            Capability::WakeIdle,
            Capability::NoteNoWake,
            Capability::CorrelateReply,
            Capability::ReadContext,
            Capability::ForkReadOnly,
        ]
        .into_iter()
        .collect();
        ConnectorManifest {
            schema: CONNECTOR_MANIFEST_SCHEMA,
            id: "codex".to_string(),
            name: "Codex (app-server)".to_string(),
            version: Version::new(0, 1, 0),
            role: ConnectorRole::Agent,
            detect: Vec::new(),
            max_capabilities: caps.clone(),
            rungs: vec![RungSpec {
                id: "codex-app-server".to_string(),
                door: DoorKind::LocalSocket,
                priority: 10,
                capabilities: caps,
                preview: false,
                supported_oses: Vec::new(),
            }],
            runtime: Runtime::Builtin,
            params: serde_json::Map::new(),
            used_surface: UsedSurface::default(),
        }
    }

    fn create(
        &self,
        manifest: ConnectorManifest,
        _env: ConnectorEnv,
    ) -> Result<Arc<dyn Connector>, ConnectorError> {
        Ok(Arc::new(StubConnector { manifest }))
    }
}

#[must_use]
pub fn factory() -> Box<dyn ConnectorFactory> {
    Box::new(Factory)
}
