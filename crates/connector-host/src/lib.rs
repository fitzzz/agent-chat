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
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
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
/// File under `state_dir` persisting the compat-feed high-water mark and active step-downs.
pub const COMPAT_FEED_STATE_FILE: &str = "compat-feed.json";
const COMPAT_FEED_STATE_SCHEMA: u16 = 1;
static COMPAT_WRITE_COUNTER: AtomicU64 = AtomicU64::new(0);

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
    Plugin {
        trust: PluginTrust,
        staged_program: PathBuf,
    },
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
    step_downs: BTreeMap<String, StepDown>,
    harness_versions: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct PersistedCompatFeed {
    schema: u16,
    last_sequence: Option<u64>,
    #[serde(default)]
    entries: Vec<agentchat_connector_api::CompatEntry>,
    #[serde(default)]
    step_downs: BTreeMap<String, StepDown>,
    #[serde(default)]
    harness_versions: BTreeMap<String, String>,
}

fn load_persisted_compat_feed(state_dir: &Path) -> PersistedCompatFeed {
    let path = state_dir.join(COMPAT_FEED_STATE_FILE);
    let raw = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return PersistedCompatFeed::default();
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "failed reading persisted compat feed state");
            return PersistedCompatFeed::default();
        }
    };
    match serde_json::from_slice::<PersistedCompatFeed>(&raw) {
        Ok(state) if state.schema == COMPAT_FEED_STATE_SCHEMA => state,
        Ok(state) => {
            tracing::warn!(
                path = %path.display(),
                schema = state.schema,
                "unsupported persisted compat feed schema; ignoring"
            );
            PersistedCompatFeed::default()
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "corrupt persisted compat feed state; ignoring");
            PersistedCompatFeed::default()
        }
    }
}

fn save_persisted_compat_feed(
    state_dir: &Path,
    state: &PersistedCompatFeed,
) -> Result<(), ConnectorError> {
    std::fs::create_dir_all(state_dir)
        .map_err(|e| ConnectorError::Io(format!("create state dir for compat feed: {e}")))?;
    let payload = serde_json::to_vec_pretty(state)
        .map_err(|e| ConnectorError::Io(format!("serialize compat feed state: {e}")))?;
    let target = state_dir.join(COMPAT_FEED_STATE_FILE);
    let nonce = COMPAT_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = state_dir.join(format!(".compat-feed-{}-{nonce}.tmp", std::process::id()));
    let write_res = (|| -> Result<(), ConnectorError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| ConnectorError::Io(format!("create compat feed temp file: {e}")))?;
        file.write_all(&payload)
            .map_err(|e| ConnectorError::Io(format!("write compat feed state: {e}")))?;
        file.sync_all()
            .map_err(|e| ConnectorError::Io(format!("sync compat feed state: {e}")))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(ConnectorError::Io(format!(
            "commit compat feed state: {err}"
        )));
    }
    Ok(())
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
    feed_apply_lock: tokio::sync::Mutex<()>,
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
        let persisted = load_persisted_compat_feed(&env.state_dir);
        let mut slots = Vec::new();
        for factory in factories {
            let factory: Arc<dyn ConnectorFactory> = Arc::from(factory);
            let base = factory.default_manifest();
            let harness_version = persisted.harness_versions.get(&base.id).cloned();
            let step_down = persisted
                .step_downs
                .get(&base.id)
                .cloned()
                .unwrap_or_else(|| {
                    compat::step_down_for(
                        &persisted.entries,
                        &base.id,
                        harness_version.as_deref(),
                        os,
                    )
                });
            let mut effective = base.clone();
            effective.rungs.retain(|r| {
                !step_down.disabled_rungs.contains(&r.id)
                    && (r.supported_oses.is_empty() || r.supported_oses.contains(&os))
            });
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
                        harness_version,
                        step_down,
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
            feed: Mutex::new(FeedState {
                last_sequence: persisted.last_sequence,
                entries: persisted.entries,
                step_downs: persisted.step_downs,
                harness_versions: persisted.harness_versions,
            }),
            feed_apply_lock: tokio::sync::Mutex::new(()),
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
            Origin::Plugin {
                trust,
                staged_program,
            } => Ok(Arc::new(ProcessPluginConnector::with_verified_program(
                manifest,
                trust.ceiling.clone(),
                self.env.spawner.clone(),
                staged_program.clone(),
                trust.exe_fingerprint,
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
    ///
    /// Serialized end-to-end with `apply_compat_feed` so concurrent callers cannot race on
    /// sequence validation, harness probing, or disk commit.
    pub async fn apply_signed_compat_feed(
        &self,
        index_json: &[u8],
        signature: &[u8],
    ) -> Result<VerifiedCompatFeed, ConnectorError> {
        let guard = self.feed_apply_lock.lock().await;
        let last = lock(&self.feed).last_sequence;
        let feed = verify_feed(
            index_json,
            signature,
            &self.feed_keys,
            self.clock.now(),
            last,
        )
        .map_err(|e| ConnectorError::InvalidManifest(format!("compat feed rejected: {e}")))?;
        self.apply_compat_feed_locked(&guard, &feed).await?;
        Ok(feed)
    }

    async fn apply_compat_feed_locked(
        &self,
        _guard: &tokio::sync::MutexGuard<'_, ()>,
        feed: &VerifiedCompatFeed,
    ) -> Result<(), ConnectorError> {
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

        // Compute the new step-downs and build the persisted state before mutating live slots.
        let mut persisted = {
            let state = lock(&self.feed);
            PersistedCompatFeed {
                schema: COMPAT_FEED_STATE_SCHEMA,
                last_sequence: Some(feed.sequence),
                entries: feed.entries.clone(),
                step_downs: state.step_downs.clone(),
                harness_versions: state.harness_versions.clone(),
            }
        };
        let planned: Vec<(String, Option<String>, StepDown)> = {
            let slots = read(&self.slots);
            slots
                .iter()
                .map(|slot| {
                    let version = slot
                        .harness_version
                        .clone()
                        .or_else(|| learned.get(&slot.id).cloned());
                    let step = compat::step_down_for(
                        &feed.entries,
                        &slot.id,
                        version.as_deref(),
                        self.env.platform.os,
                    );
                    (slot.id.clone(), version, step)
                })
                .collect()
        };
        for (id, version, step) in &planned {
            if let Some(v) = version {
                persisted.harness_versions.insert(id.clone(), v.clone());
            }
            if *step == StepDown::default() {
                persisted.step_downs.remove(id);
            } else {
                persisted.step_downs.insert(id.clone(), step.clone());
            }
        }
        save_persisted_compat_feed(&self.env.state_dir, &persisted)?;

        let mut rebuild_disabled = false;
        {
            let mut slots = write(&self.slots);
            for (id, version, step) in planned {
                let Some(slot) = slots.iter_mut().find(|s| s.id == id) else {
                    continue;
                };
                if version.is_some() {
                    slot.harness_version = version;
                }
                if step != slot.step_down {
                    slot.step_down = step;
                    let effective = slot.effective_manifest(self.env.platform.os);
                    match self.instantiate(slot, effective) {
                        Ok(inst) => slot.instance = inst,
                        Err(e) => {
                            tracing::warn!(connector = %slot.id, error = %e, "step-down rebuild failed; disabling connector");
                            slot.step_down.disable_connector = true;
                            persisted
                                .step_downs
                                .insert(slot.id.clone(), slot.step_down.clone());
                            rebuild_disabled = true;
                        }
                    }
                }
            }
        }
        if rebuild_disabled {
            let _ = save_persisted_compat_feed(&self.env.state_dir, &persisted);
        }
        {
            let mut state = lock(&self.feed);
            state.last_sequence = persisted.last_sequence;
            state.entries = persisted.entries;
            state.step_downs = persisted.step_downs;
            state.harness_versions = persisted.harness_versions;
        }
        self.refresh().await;
        Ok(())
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
    /// fingerprint the human pinned; stages `exe_bytes` into an immutable content-addressed path
    /// under `state_dir/plugins/` and executes ONLY that verified binary (never resolving via
    /// `PATH`); capabilities are clamped to the human-confirmed ceiling.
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
        let m = manifest::parse_manifest(manifest_toml)?;
        if !matches!(m.runtime, Runtime::Process { .. }) {
            return Err(ConnectorError::InvalidManifest(
                "not a process plugin".to_string(),
            ));
        }
        manifest::check_ceiling(&m, &trust.ceiling, &manifest::door_ceiling(&m))?;
        let staged_program = plugin::stage_verified_executable(
            &self.env.state_dir,
            self.env.platform.os,
            exe_bytes,
            trust.exe_fingerprint,
        )?;
        let (harness_version, step_down) = {
            let feed = lock(&self.feed);
            let hv = feed.harness_versions.get(&m.id).cloned();
            let sd = feed.step_downs.get(&m.id).cloned().unwrap_or_else(|| {
                compat::step_down_for(&feed.entries, &m.id, hv.as_deref(), self.env.platform.os)
            });
            (hv, sd)
        };
        let mut effective = m.clone();
        let os = self.env.platform.os;
        effective.rungs.retain(|r| {
            !step_down.disabled_rungs.contains(&r.id)
                && (r.supported_oses.is_empty() || r.supported_oses.contains(&os))
        });
        let mut slots = write(&self.slots);
        if slots.iter().any(|s| s.id == m.id) {
            return Err(ConnectorError::InvalidManifest(format!(
                "connector `{}` already registered",
                m.id
            )));
        }
        let instance: Arc<dyn Connector> = Arc::new(ProcessPluginConnector::with_verified_program(
            effective,
            trust.ceiling.clone(),
            self.env.spawner.clone(),
            staged_program.clone(),
            trust.exe_fingerprint,
        )?);
        slots.push(Slot {
            id: m.id.clone(),
            doors: manifest::door_ceiling(&m),
            ceiling: instance.capability_ceiling(),
            origin: Origin::Plugin {
                trust,
                staged_program,
            },
            base: m,
            instance,
            harness_version,
            step_down,
        });
        Ok(())
    }

    /// Layer 2: registers a declarative descriptor connector from a local `connector.toml`.
    pub fn add_descriptor(&self, manifest_toml: &str) -> Result<(), ConnectorError> {
        let m = manifest::parse_manifest(manifest_toml)?;
        let ceiling: BTreeSet<Capability> = DESCRIPTOR_CEILING.into_iter().collect();
        let doors: BTreeSet<DoorKind> = DESCRIPTOR_DOORS.into_iter().collect();
        manifest::check_ceiling(&m, &ceiling, &doors)?;
        let (harness_version, step_down) = {
            let feed = lock(&self.feed);
            let hv = feed.harness_versions.get(&m.id).cloned();
            let sd = feed.step_downs.get(&m.id).cloned().unwrap_or_else(|| {
                compat::step_down_for(&feed.entries, &m.id, hv.as_deref(), self.env.platform.os)
            });
            (hv, sd)
        };
        let mut effective = m.clone();
        let os = self.env.platform.os;
        effective.rungs.retain(|r| {
            !step_down.disabled_rungs.contains(&r.id)
                && (r.supported_oses.is_empty() || r.supported_oses.contains(&os))
        });
        let factory: Arc<dyn ConnectorFactory> = Arc::new(doors::DescriptorFactory::new(m.clone()));
        let instance = factory.create(effective, self.env.clone())?;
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
            harness_version,
            step_down,
        });
        Ok(())
    }

    fn baseline_endpoint(&self, peer: Option<Pid>, shim: &ShimContext) -> EndpointId {
        let peer_info = peer.and_then(|p| self.env.processes.info(p));
        let ancestry = peer
            .map(|p| self.env.processes.ancestry(p))
            .unwrap_or_default();
        let anchor = match &peer_info {
            Some(info) => format!("{}-{}", info.pid.0, info.started_at_ms),
            None => {
                let mut n = lock(&self.anon_counter);
                *n += 1;
                format!("anon-{n}")
            }
        };
        let id = endpoint_id(MCP_BASELINE_ID, &anchor);
        let cwd = shim
            .cwd
            .as_ref()
            .map(std::path::PathBuf::from)
            .or_else(|| ancestry.iter().find_map(|p| p.cwd.clone()));
        let runs_in = detect_mcp_client_name(&ancestry);
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(std::path::PathBuf::from);
        let title = baseline_title(cwd.as_deref(), home.as_deref(), &runs_in);
        let summary = EndpointSummary {
            id: id.clone(),
            title,
            runs_in,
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
        // Fail closed when the enclosing host guard is unavailable, errors, or reports `Unknown`.
        if let Some(guard) = &ep.guard {
            let Some(inst) = self.instance(&guard.connector_id) else {
                tracing::debug!(
                    connector = %guard.connector_id,
                    "enclosing host guard unavailable; refusing live ring"
                );
                return DeliveryOutcome::Refused {
                    state: SessionState::Unknown,
                };
            };
            match inst.state(&guard.native_id).await {
                Ok(SessionState::Idle | SessionState::Busy) => {}
                Ok(
                    state @ (SessionState::Blocked
                    | SessionState::HumanDrafting
                    | SessionState::Unknown),
                ) => return DeliveryOutcome::Refused { state },
                Err(e) => {
                    tracing::debug!(
                        connector = %guard.connector_id,
                        error = %e,
                        "enclosing host guard state probe failed; refusing live ring"
                    );
                    return DeliveryOutcome::Refused {
                        state: SessionState::Unknown,
                    };
                }
            }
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
        let cached = read(&self.graph).get(endpoint).cloned();
        let ep = match cached {
            Some(ep) => ep,
            None => {
                self.refresh().await;
                read(&self.graph)
                    .get(endpoint)
                    .cloned()
                    .ok_or_else(|| ConnectorError::SessionNotFound(endpoint.0.clone()))?
            }
        };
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
    /// then each connector's rungs are disabled ONLY for the matching version range / OS and
    /// persisted to `state_dir/compat-feed.json`.
    async fn apply_compat_feed(&self, feed: &VerifiedCompatFeed) -> Result<(), ConnectorError> {
        let guard = self.feed_apply_lock.lock().await;
        self.apply_compat_feed_locked(&guard, feed).await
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

fn known_agent_label(token: &str) -> Option<&'static str> {
    let lower = token.trim().trim_end_matches(".exe").to_ascii_lowercase();
    match lower.as_str() {
        "agy" | "antigravity" | "antigravity-cli" | "language_server_linux_x64" => {
            Some("Antigravity")
        }
        "claude" | "claude-code" => Some("Claude Code"),
        "codex" => Some("Codex"),
        "opencode" => Some("OpenCode"),
        "cursor" | "cursor-agent" => Some("Cursor"),
        "gemini" | "gemini-cli" => Some("Gemini CLI"),
        "pi" => Some("Pi"),
        "amp" => Some("Amp"),
        "goose" => Some("Goose"),
        "crush" => Some("Crush"),
        "zed" => Some("Zed"),
        "windsurf" => Some("Windsurf"),
        _ => None,
    }
}

fn detect_mcp_client_name(ancestry: &[agentchat_platform_api::ProcessInfo]) -> String {
    for proc in ancestry {
        if let Some(label) = known_agent_label(&proc.name) {
            return label.to_string();
        }
        if let Some(exe_name) = proc
            .exe
            .as_ref()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            && let Some(label) = known_agent_label(exe_name)
        {
            return label.to_string();
        }
        for arg in proc.cmdline.iter().take(3) {
            let base = std::path::Path::new(arg)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(arg);
            if let Some(label) = known_agent_label(base) {
                return label.to_string();
            }
        }
    }
    "MCP client".to_string()
}

fn baseline_title(
    cwd: Option<&std::path::Path>,
    home: Option<&std::path::Path>,
    runs_in: &str,
) -> String {
    if let Some(dir) = cwd {
        let is_home = home.is_some_and(|h| h == dir);
        if !is_home
            && let Some(name) = dir.file_name().map(|n| n.to_string_lossy().into_owned())
            && !name.is_empty()
        {
            return name;
        }
    }
    if runs_in == "MCP client" {
        "MCP session".to_string()
    } else {
        format!("{runs_in} session")
    }
}

#[cfg(test)]
mod baseline_naming_tests {
    use std::path::{Path, PathBuf};

    use agentchat_platform_api::{Pid, ProcessInfo};

    use super::{baseline_title, detect_mcp_client_name};

    #[test]
    fn detects_antigravity_from_ancestry_and_avoids_home_username_title() {
        let ancestry = vec![
            ProcessInfo {
                pid: Pid(10),
                parent: Some(Pid(9)),
                started_at_ms: 1,
                name: "agentchat-mcp".into(),
                exe: Some(PathBuf::from("/home/alice/.local/bin/agentchat-mcp")),
                cwd: Some(PathBuf::from("/home/alice")),
                cmdline: vec!["agentchat-mcp".into()],
            },
            ProcessInfo {
                pid: Pid(9),
                parent: Some(Pid(1)),
                started_at_ms: 1,
                name: "agy".into(),
                exe: Some(PathBuf::from("/usr/local/bin/agy")),
                cwd: Some(PathBuf::from("/home/alice")),
                cmdline: vec!["agy".into()],
            },
        ];
        let runs_in = detect_mcp_client_name(&ancestry);
        assert_eq!(runs_in, "Antigravity");
        assert_eq!(
            baseline_title(
                Some(Path::new("/home/alice")),
                Some(Path::new("/home/alice")),
                &runs_in,
            ),
            "Antigravity session"
        );
        assert_eq!(
            baseline_title(
                Some(Path::new("/home/alice/Work/Repos/nexus")),
                Some(Path::new("/home/alice")),
                &runs_in,
            ),
            "nexus"
        );
    }

    #[test]
    fn falls_back_to_mcp_client_when_unknown() {
        assert_eq!(detect_mcp_client_name(&[]), "MCP client");
        assert_eq!(
            baseline_title(
                Some(Path::new("/home/alice")),
                Some(Path::new("/home/alice")),
                "MCP client",
            ),
            "MCP session"
        );
    }
}
