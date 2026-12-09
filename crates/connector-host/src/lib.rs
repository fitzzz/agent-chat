#![forbid(unsafe_code)]

//! WP-4 open hot-patchable connector host: `SessionGraph` process-tree ancestry deduplication,
//! Doorbell-only wake ladder, Ed25519-signed lower-only compat feed, ceiling-bounded manifest
//! hot-swap with post-probe auto-rollback, generic descriptor door drivers, and the
//! `connector-rpc` out-of-process plugin host behind an env-scrubbed `SpawnPort`.

pub mod compat;
pub mod doors;
pub mod graph;
pub mod manifest;
pub mod markers;
pub mod plugin;
pub mod spawn;

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};

use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorFactory,
    ConnectorManifest, ConnectorRole, DeliveryOutcome, DoorKind, ProbeReport, RingMode,
    RingOptions, Runtime, SessionContext, SessionState, VerifiedCompatFeed,
};
use agentchat_ipc_contract::ShimContext;
use agentchat_platform_api::{Os, Pid};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use agentchat_ports::{Clock, EndpointId, EndpointSummary, Endpoints};
use agentchat_protocol::Timestamp;
use async_trait::async_trait;
use futures_util::stream;
use tokio::sync::broadcast;

pub use crate::compat::{FeedError, StepDown, verify_feed};
pub use crate::graph::{Candidate, GraphEndpoint, Member, SessionGraph, endpoint_id};
pub use crate::manifest::{
    ContractAttestation, ManifestBundle, ManifestOutcome, bundle_signing_payload,
};
pub use crate::plugin::{PluginTrust, ProcessPluginConnector, exe_fingerprint};
pub use crate::spawn::ScrubbedSpawner;

/// Connector id of the honest pull-only floor endpoint bound to unknown MCP clients.
pub const MCP_BASELINE_ID: &str = "mcp-baseline";

/// Capabilities a declarative descriptor connector may ever claim (no context, no forks).
pub const DESCRIPTOR_CEILING: [Capability; 5] = [
    Capability::Discover,
    Capability::ReportState,
    Capability::WakeIdle,
    Capability::QueueBehindTurn,
    Capability::NoteNoWake,
];

/// Doors a declarative descriptor connector may use.
pub const DESCRIPTOR_DOORS: [DoorKind; 5] = [
    DoorKind::Cli,
    DoorKind::HostRpc,
    DoorKind::HttpApi,
    DoorKind::Hooks,
    DoorKind::McpPull,
];

/// Wall-clock `ports::Clock` adapter (the only ambient time read in this crate).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    #[allow(
        clippy::disallowed_types,
        reason = "concrete Ring-2 adapter implementing ports::Clock (boundaries.md allowlist)"
    )]
    fn now(&self) -> Timestamp {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Timestamp(ms)
    }
}

enum Origin {
    Factory(Arc<dyn ConnectorFactory>),
    Plugin(PluginTrust),
}

struct Slot {
    id: String,
    origin: Origin,
    /// Last accepted manifest (compiled default or a verified signed update).
    base: ConnectorManifest,
    ceiling: BTreeSet<Capability>,
    doors: BTreeSet<DoorKind>,
    instance: Arc<dyn Connector>,
    harness_version: Option<String>,
    step_down: StepDown,
}

impl Slot {
    fn effective_manifest(&self, os: Os) -> ConnectorManifest {
        let mut m = self.base.clone();
        m.rungs.retain(|r| {
            !self.step_down.disabled_rungs.contains(&r.id)
                && (r.supported_oses.is_empty() || r.supported_oses.contains(&os))
        });
        m
    }

    fn single_writer(&self) -> bool {
        self.base
            .params
            .get("single_writer")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    }

    fn can_wake(&self, os: Os) -> bool {
        !self.step_down.disable_connector
            && self.effective_manifest(os).rungs.iter().any(|r| {
                r.capabilities.contains(&Capability::WakeIdle)
                    && self.ceiling.contains(&Capability::WakeIdle)
            })
    }
}

#[derive(Default)]
struct FeedState {
    last_sequence: Option<u64>,
    entries: Vec<agentchat_connector_api::CompatEntry>,
}

/// The connector host behind `ports::Endpoints`.
pub struct ConnectorHost {
    env: ConnectorEnv,
    feed_keys: Vec<[u8; 32]>,
    clock: Arc<dyn Clock>,
    slots: RwLock<Vec<Slot>>,
    graph: RwLock<SessionGraph>,
    baseline: Mutex<BTreeMap<EndpointId, EndpointSummary>>,
    feed: Mutex<FeedState>,
    changes: broadcast::Sender<EndpointId>,
    anon_counter: Mutex<u64>,
}

impl fmt::Debug for ConnectorHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<String> = read(&self.slots).iter().map(|s| s.id.clone()).collect();
        f.debug_struct("ConnectorHost")
            .field("env", &self.env)
            .field("connectors", &ids)
            .field("feed_keys", &self.feed_keys.len())
            .finish()
    }
}

fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl ConnectorHost {
    /// Frozen WP-0 constructor (PLAN §4.12). Connectors whose factory fails are skipped.
    #[must_use]
    pub fn new(
        env: ConnectorEnv,
        factories: Vec<Box<dyn ConnectorFactory>>,
        feed_keys: Vec<[u8; 32]>,
    ) -> Self {
        let os = env.platform.os;
        let mut slots = Vec::new();
        for factory in factories {
            let factory: Arc<dyn ConnectorFactory> = Arc::from(factory);
            let base = factory.default_manifest();
            let mut effective = base.clone();
            effective
                .rungs
                .retain(|r| r.supported_oses.is_empty() || r.supported_oses.contains(&os));
            match factory.create(effective, env.clone()) {
                Ok(instance) => {
                    let ceiling = instance.capability_ceiling();
                    slots.push(Slot {
                        id: base.id.clone(),
                        doors: manifest::door_ceiling(&base),
                        origin: Origin::Factory(factory),
                        base,
                        ceiling,
                        instance,
                        harness_version: None,
                        step_down: StepDown::default(),
                    });
                }
                Err(e) => {
                    tracing::warn!(connector = %base.id, error = %e, "connector factory failed");
                }
            }
        }
        let (changes, _) = broadcast::channel(256);
        Self {
            env,
            feed_keys,
            clock: Arc::new(SystemClock),
            slots: RwLock::new(slots),
            graph: RwLock::new(SessionGraph::default()),
            baseline: Mutex::new(BTreeMap::new()),
            feed: Mutex::new(FeedState::default()),
            changes,
            anon_counter: Mutex::new(0),
        }
    }

    /// Replaces the wall clock (tests use `testkit::FakeClock`).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Ids of every registered connector.
    #[must_use]
    pub fn connector_ids(&self) -> Vec<String> {
        read(&self.slots).iter().map(|s| s.id.clone()).collect()
    }

    /// The currently effective (OS- and compat-stepped-down) manifest of one connector.
    #[must_use]
    pub fn effective_manifest(&self, id: &str) -> Option<ConnectorManifest> {
        let os = self.env.platform.os;
        read(&self.slots)
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.effective_manifest(os))
    }

    /// Whether a compat feed disabled the connector entirely.
    #[must_use]
    pub fn is_disabled(&self, id: &str) -> bool {
        read(&self.slots)
            .iter()
            .any(|s| s.id == id && s.step_down.disable_connector)
    }

    fn instance(&self, id: &str) -> Option<Arc<dyn Connector>> {
        read(&self.slots)
            .iter()
            .find(|s| s.id == id && !s.step_down.disable_connector)
            .map(|s| s.instance.clone())
    }

    fn instantiate(
        &self,
        slot: &Slot,
        manifest: ConnectorManifest,
    ) -> Result<Arc<dyn Connector>, ConnectorError> {
        match &slot.origin {
            Origin::Factory(f) => f.create(manifest, self.env.clone()),
            Origin::Plugin(trust) => Ok(Arc::new(ProcessPluginConnector::new(
                manifest,
                trust.ceiling.clone(),
                self.env.spawner.clone(),
            )?)),
        }
    }

    /// Probes every connector, recording the harness version used for compat matching.
    pub async fn probe_all(&self) -> Vec<ProbeReport> {
        let targets: Vec<(String, Arc<dyn Connector>)> = read(&self.slots)
            .iter()
            .map(|s| (s.id.clone(), s.instance.clone()))
            .collect();
        let mut reports = Vec::new();
        for (id, inst) in targets {
            match inst.probe().await {
                Ok(report) => {
                    if let Some(slot) = write(&self.slots).iter_mut().find(|s| s.id == id) {
                        slot.harness_version.clone_from(&report.harness_version);
                    }
                    reports.push(report);
                }
                Err(e) => reports.push(ProbeReport {
                    connector_id: id,
                    harness_version: None,
                    available: false,
                    rungs: vec![agentchat_connector_api::RungProbe {
                        rung_id: "*".to_string(),
                        available: false,
                        detail: Some(e.to_string()),
                    }],
                }),
            }
        }
        reports
    }

    /// Re-discovers every enabled connector and rebuilds the deduplicated `SessionGraph`.
    pub async fn refresh(&self) -> Vec<EndpointSummary> {
        struct Target {
            id: String,
            name: String,
            role: ConnectorRole,
            single_writer: bool,
            can_wake: bool,
            instance: Arc<dyn Connector>,
        }
        let os = self.env.platform.os;
        let targets: Vec<Target> = read(&self.slots)
            .iter()
            .filter(|s| !s.step_down.disable_connector)
            .map(|s| Target {
                id: s.id.clone(),
                name: s.base.name.clone(),
                role: s.base.role,
                single_writer: s.single_writer(),
                can_wake: s.can_wake(os),
                instance: s.instance.clone(),
            })
            .collect();
        let mut candidates = Vec::new();
        for t in &targets {
            match t.instance.discover().await {
                Ok(sessions) => {
                    for mut session in sessions {
                        session.connector_id.clone_from(&t.id);
                        candidates.push(Candidate {
                            connector_id: t.id.clone(),
                            connector_name: t.name.clone(),
                            role: t.role,
                            single_writer: t.single_writer,
                            can_wake: t.can_wake,
                            session,
                        });
                    }
                }
                Err(e) => {
                    tracing::debug!(connector = %t.id, error = %e, "discover failed");
                }
            }
        }
        let graph = SessionGraph::build(candidates, self.env.processes.as_ref());
        let changed: Vec<EndpointId> = {
            let old = read(&self.graph);
            let mut ids: BTreeSet<EndpointId> = BTreeSet::new();
            for ep in graph.endpoints() {
                if old.get(&ep.id) != Some(ep) {
                    ids.insert(ep.id.clone());
                }
            }
            for ep in old.endpoints() {
                if graph.get(&ep.id).is_none() {
                    ids.insert(ep.id.clone());
                }
            }
            ids.into_iter().collect()
        };
        let summaries = self.summaries_of(&graph);
        *write(&self.graph) = graph;
        for id in changed {
            let _ = self.changes.send(id);
        }
        summaries
    }

    fn summaries_of(&self, graph: &SessionGraph) -> Vec<EndpointSummary> {
        let mut out: Vec<EndpointSummary> = graph.endpoints().map(GraphEndpoint::summary).collect();
        out.extend(lock(&self.baseline).values().cloned());
        out
    }

    /// Snapshot of one merged endpoint (ladder, guard, suppression notes).
    #[must_use]
    pub fn endpoint(&self, id: &EndpointId) -> Option<GraphEndpoint> {
        read(&self.graph).get(id).cloned()
    }

    /// Verifies a signed `index.json` + `index.sig` pair, then applies it (channel 1).
    pub async fn apply_signed_compat_feed(
        &self,
        index_json: &[u8],
        signature: &[u8],
    ) -> Result<VerifiedCompatFeed, ConnectorError> {
        let last = lock(&self.feed).last_sequence;
        let feed = verify_feed(
            index_json,
            signature,
            &self.feed_keys,
            self.clock.now(),
            last,
        )
        .map_err(|e| ConnectorError::InvalidManifest(format!("compat feed rejected: {e}")))?;
        self.apply_compat_feed(&feed).await?;
        Ok(feed)
    }

    /// Channel 2: verifies, ceiling-checks, swaps in, probes, and auto-rolls-back a signed
    /// manifest update.
    pub async fn apply_manifest_update(
        &self,
        bundle: &ManifestBundle,
    ) -> Result<ManifestOutcome, ConnectorError> {
        let candidate = manifest::verify_bundle(bundle, &self.feed_keys)?;
        let (previous_base, previous_instance, harness_version) = {
            let slots = read(&self.slots);
            let slot = slots.iter().find(|s| s.id == candidate.id).ok_or_else(|| {
                ConnectorError::InvalidManifest(format!("unknown connector `{}`", candidate.id))
            })?;
            manifest::check_ceiling(&candidate, &slot.ceiling, &slot.doors)?;
            if candidate.runtime != slot.base.runtime || candidate.role != slot.base.role {
                return Err(ConnectorError::CeilingExceeded(
                    "runtime/role changes require local human trust (channel 3)".to_string(),
                ));
            }
            if candidate.version <= slot.base.version {
                return Err(ConnectorError::InvalidManifest(format!(
                    "manifest version {} does not advance past {}",
                    candidate.version, slot.base.version
                )));
            }
            (
                slot.base.clone(),
                slot.instance.clone(),
                slot.harness_version.clone(),
            )
        };
        let harness_version = match harness_version {
            Some(v) => Some(v),
            None => previous_instance
                .probe()
                .await
                .ok()
                .and_then(|r| r.harness_version),
        };
        manifest::check_attestations(
            &candidate,
            &bundle.attestations,
            harness_version.as_deref(),
            self.env.platform.os,
        )?;

        // Swap in.
        let new_instance = {
            let mut slots = write(&self.slots);
            let Some(slot) = slots.iter_mut().find(|s| s.id == candidate.id) else {
                return Err(ConnectorError::InvalidManifest(
                    "connector vanished".to_string(),
                ));
            };
            slot.base = candidate.clone();
            let effective = slot.effective_manifest(self.env.platform.os);
            let inst = match self.instantiate(slot, effective) {
                Ok(i) => i,
                Err(e) => {
                    slot.base = previous_base;
                    return Ok(ManifestOutcome::RolledBack {
                        reason: format!("create failed: {e}"),
                    });
                }
            };
            slot.instance = inst.clone();
            inst
        };
        // Post-apply probe; roll back automatically on failure.
        let probe = new_instance.probe().await;
        let healthy = matches!(&probe, Ok(r) if r.available);
        if healthy {
            Ok(ManifestOutcome::Applied {
                version: candidate.version,
            })
        } else {
            let reason = match probe {
                Ok(r) => format!(
                    "post-apply probe reported unavailable: {}",
                    r.rungs
                        .iter()
                        .filter_map(|p| p.detail.clone())
                        .collect::<Vec<_>>()
                        .join("; ")
                ),
                Err(e) => format!("post-apply probe failed: {e}"),
            };
            let mut slots = write(&self.slots);
            if let Some(slot) = slots.iter_mut().find(|s| s.id == candidate.id) {
                slot.base = previous_base;
                slot.instance = previous_instance;
            }
            Ok(ManifestOutcome::RolledBack { reason })
        }
    }

    /// Channel 3: registers a locally trusted out-of-process `connector-rpc` plugin.
    ///
    /// Requires the publisher's signature over the manifest TOML and the exact executable
    /// fingerprint the human pinned; capabilities are clamped to the human-confirmed ceiling.
    pub fn add_process_plugin(
        &self,
        manifest_toml: &str,
        manifest_signature: &[u8; 64],
        exe_bytes: &[u8],
        trust: PluginTrust,
    ) -> Result<(), ConnectorError> {
        agentchat_crypto::verify_detached_ed25519(
            &trust.publisher_key,
            plugin::PLUGIN_MANIFEST_DOMAIN,
            manifest_toml.as_bytes(),
            manifest_signature,
        )
        .map_err(|_| {
            ConnectorError::InvalidManifest("plugin publisher signature invalid".to_string())
        })?;
        if exe_fingerprint(exe_bytes) != trust.exe_fingerprint {
            return Err(ConnectorError::InvalidManifest(
                "plugin executable does not match the pinned fingerprint".to_string(),
            ));
        }
        let m = manifest::parse_manifest(manifest_toml)?;
        if !matches!(m.runtime, Runtime::Process { .. }) {
            return Err(ConnectorError::InvalidManifest(
                "not a process plugin".to_string(),
            ));
        }
        manifest::check_ceiling(&m, &trust.ceiling, &manifest::door_ceiling(&m))?;
        let mut slots = write(&self.slots);
        if slots.iter().any(|s| s.id == m.id) {
            return Err(ConnectorError::InvalidManifest(format!(
                "connector `{}` already registered",
                m.id
            )));
        }
        let instance: Arc<dyn Connector> = Arc::new(ProcessPluginConnector::new(
            m.clone(),
            trust.ceiling.clone(),
            self.env.spawner.clone(),
        )?);
        slots.push(Slot {
            id: m.id.clone(),
            doors: manifest::door_ceiling(&m),
            ceiling: instance.capability_ceiling(),
            origin: Origin::Plugin(trust),
            base: m,
            instance,
            harness_version: None,
            step_down: StepDown::default(),
        });
        Ok(())
    }

    /// Layer 2: registers a declarative descriptor connector from a local `connector.toml`.
    pub fn add_descriptor(&self, manifest_toml: &str) -> Result<(), ConnectorError> {
        let m = manifest::parse_manifest(manifest_toml)?;
        let ceiling: BTreeSet<Capability> = DESCRIPTOR_CEILING.into_iter().collect();
        let doors: BTreeSet<DoorKind> = DESCRIPTOR_DOORS.into_iter().collect();
        manifest::check_ceiling(&m, &ceiling, &doors)?;
        let factory: Arc<dyn ConnectorFactory> = Arc::new(doors::DescriptorFactory::new(m.clone()));
        let instance = factory.create(m.clone(), self.env.clone())?;
        let mut slots = write(&self.slots);
        if slots.iter().any(|s| s.id == m.id) {
            return Err(ConnectorError::InvalidManifest(format!(
                "connector `{}` already registered",
                m.id
            )));
        }
        slots.push(Slot {
            id: m.id.clone(),
            doors: manifest::door_ceiling(&m),
            ceiling,
            origin: Origin::Factory(factory),
            base: m,
            instance,
            harness_version: None,
            step_down: StepDown::default(),
        });
        Ok(())
    }

    fn baseline_endpoint(&self, peer: Option<Pid>, shim: &ShimContext) -> EndpointId {
        let anchor = match peer.and_then(|p| self.env.processes.info(p)) {
            Some(info) => format!("{}-{}", info.pid.0, info.started_at_ms),
            None => {
                let mut n = lock(&self.anon_counter);
                *n += 1;
                format!("anon-{n}")
            }
        };
        let id = endpoint_id(MCP_BASELINE_ID, &anchor);
        let cwd = shim.cwd.as_ref().map(std::path::PathBuf::from);
        let title = cwd
            .as_ref()
            .and_then(|c| c.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "MCP session".to_string());
        let summary = EndpointSummary {
            id: id.clone(),
            title,
            runs_in: "MCP client".to_string(),
            connector_id: MCP_BASELINE_ID.to_string(),
            wakes_by_itself: false,
            cwd,
            repo_root: None,
        };
        let inserted = lock(&self.baseline).insert(id.clone(), summary).is_none();
        if inserted {
            let _ = self.changes.send(id.clone());
        }
        id
    }

    async fn ring_ladder(
        &self,
        ep: &GraphEndpoint,
        doorbell: &Cleared<Doorbell>,
        mode: RingMode,
    ) -> DeliveryOutcome {
        // 1. Host guard first (Herdr `blocked` / 60 s human draft) — never ring past it.
        if let Some(guard) = &ep.guard
            && let Some(inst) = self.instance(&guard.connector_id)
            && let Ok(state) = inst.state(&guard.native_id).await
            && matches!(state, SessionState::Blocked | SessionState::HumanDrafting)
        {
            return DeliveryOutcome::Refused { state };
        }
        // 2. Walk the merged ladder.
        let mut last_refusal: Option<DeliveryOutcome> = None;
        for member in &ep.ladder {
            let Some(inst) = self.instance(&member.connector_id) else {
                continue;
            };
            let options = RingOptions {
                mode,
                ..RingOptions::default()
            };
            match inst
                .ring(&member.native_id, doorbell.clone(), options)
                .await
            {
                Ok(outcome @ (DeliveryOutcome::Delivered { .. } | DeliveryOutcome::Queued)) => {
                    return outcome;
                }
                // Never double-ring after an uncertain dispatch.
                Ok(DeliveryOutcome::Uncertain) => return DeliveryOutcome::Uncertain,
                Ok(DeliveryOutcome::Refused {
                    state: state @ (SessionState::Blocked | SessionState::HumanDrafting),
                }) => return DeliveryOutcome::Refused { state },
                Ok(refused @ DeliveryOutcome::Refused { .. }) => last_refusal = Some(refused),
                Err(ConnectorError::Drift(detail)) => {
                    tracing::warn!(connector = %member.connector_id, %detail, "connector drift; stepping down");
                }
                Err(e) => {
                    tracing::debug!(connector = %member.connector_id, error = %e, "rung unavailable; stepping down");
                }
            }
        }
        // 3. MCP pull floor: the agent reads `inbox` on its next turn (honest, no wake).
        match (mode, last_refusal) {
            (RingMode::IdleOnly, Some(refused)) => refused,
            _ => DeliveryOutcome::Queued,
        }
    }
}

#[async_trait]
impl Endpoints for ConnectorHost {
    async fn list(&self) -> Vec<EndpointSummary> {
        self.refresh().await
    }

    /// Kernel-PID MCP binding (Law L9): only the attested peer pid is used; `shim` contributes
    /// nothing but a display cwd for the honest pull-only fallback endpoint.
    async fn bind_client(&self, peer: Option<Pid>, shim: &ShimContext) -> Option<EndpointId> {
        if let Some(pid) = peer {
            if read(&self.graph).is_empty() {
                self.refresh().await;
            }
            let bound = read(&self.graph).bind_pid(self.env.processes.as_ref(), pid);
            if bound.is_some() {
                return bound;
            }
            self.refresh().await;
            let bound = read(&self.graph).bind_pid(self.env.processes.as_ref(), pid);
            if bound.is_some() {
                return bound;
            }
        }
        Some(self.baseline_endpoint(peer, shim))
    }

    async fn ring(
        &self,
        endpoint: &EndpointId,
        doorbell: Cleared<Doorbell>,
        mode: RingMode,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        if lock(&self.baseline).contains_key(endpoint) {
            return Ok(DeliveryOutcome::Queued);
        }
        let ep = read(&self.graph)
            .get(endpoint)
            .cloned()
            .ok_or_else(|| ConnectorError::SessionNotFound(endpoint.0.clone()))?;
        Ok(self.ring_ladder(&ep, &doorbell, mode).await)
    }

    async fn note(
        &self,
        endpoint: &EndpointId,
        note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        if lock(&self.baseline).contains_key(endpoint) {
            return Ok(DeliveryOutcome::Queued);
        }
        let ep = read(&self.graph)
            .get(endpoint)
            .cloned()
            .ok_or_else(|| ConnectorError::SessionNotFound(endpoint.0.clone()))?;
        for member in &ep.note_order {
            let Some(inst) = self.instance(&member.connector_id) else {
                continue;
            };
            if !inst
                .manifest()
                .max_capabilities
                .contains(&Capability::NoteNoWake)
            {
                continue;
            }
            if let Ok(outcome) = inst.note(&member.native_id, note.clone()).await {
                return Ok(outcome);
            }
        }
        // Inbox digest floor (never wakes).
        Ok(DeliveryOutcome::Queued)
    }

    async fn context(
        &self,
        endpoint: &EndpointId,
        max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        let ep = read(&self.graph)
            .get(endpoint)
            .cloned()
            .ok_or_else(|| ConnectorError::SessionNotFound(endpoint.0.clone()))?;
        let mut last =
            ConnectorError::Unavailable("no connector exposes read-only context".to_string());
        for member in &ep.context_order {
            let Some(inst) = self.instance(&member.connector_id) else {
                continue;
            };
            match inst.context(&member.native_id, max_bytes).await {
                Ok(ctx) => return Ok(ctx),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Applies a verified, strictly step-down feed: monotonic sequence + expiry are re-checked,
    /// then each connector's rungs are disabled ONLY for the matching version range / OS.
    async fn apply_compat_feed(&self, feed: &VerifiedCompatFeed) -> Result<(), ConnectorError> {
        {
            let state = lock(&self.feed);
            compat::check_freshness(feed, self.clock.now(), state.last_sequence).map_err(|e| {
                ConnectorError::InvalidManifest(format!("compat feed rejected: {e}"))
            })?;
        }
        // Learn harness versions where unknown (needed for precise range matching).
        let unknown: Vec<(String, Arc<dyn Connector>)> = read(&self.slots)
            .iter()
            .filter(|s| s.harness_version.is_none())
            .map(|s| (s.id.clone(), s.instance.clone()))
            .collect();
        let mut learned = BTreeMap::new();
        for (id, inst) in unknown {
            if let Ok(report) = inst.probe().await
                && let Some(v) = report.harness_version
            {
                learned.insert(id, v);
            }
        }
        {
            let mut slots = write(&self.slots);
            for idx in 0..slots.len() {
                if let Some(v) = learned.remove(&slots[idx].id) {
                    slots[idx].harness_version = Some(v);
                }
                let step = compat::step_down_for(
                    &feed.entries,
                    &slots[idx].id,
                    slots[idx].harness_version.as_deref(),
                    self.env.platform.os,
                );
                if step != slots[idx].step_down {
                    slots[idx].step_down = step;
                    let effective = slots[idx].effective_manifest(self.env.platform.os);
                    match self.instantiate(&slots[idx], effective) {
                        Ok(inst) => slots[idx].instance = inst,
                        Err(e) => {
                            tracing::warn!(connector = %slots[idx].id, error = %e, "step-down rebuild failed; disabling connector");
                            slots[idx].step_down.disable_connector = true;
                        }
                    }
                }
            }
        }
        {
            let mut state = lock(&self.feed);
            state.last_sequence = Some(feed.sequence);
            state.entries.clone_from(&feed.entries);
        }
        self.refresh().await;
        Ok(())
    }

    fn changes(&self) -> BoxStream<'static, EndpointId> {
        let rx = self.changes.subscribe();
        Box::pin(stream::unfold(rx, |mut rx| async move {
            loop {
                match rx.recv().await {
                    Ok(id) => return Some((id, rx)),
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        }))
    }
}
