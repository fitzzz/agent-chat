#![forbid(unsafe_code)]

//! WP-4 open hot-patchable connector host: `SessionGraph` process-tree ancestry deduplication,
//! Doorbell-only wake ladder, Ed25519-signed lower-only compat feed, ceiling-bounded manifest
//! hot-swap with post-probe auto-rollback, generic descriptor door drivers, and the
//! `connector-rpc` out-of-process plugin host behind an env-scrubbed `SpawnPort`.

pub mod compat;
pub mod doors;
pub mod graph;
mod listeners;
mod managed;
pub mod manifest;
pub mod markers;
pub mod mcp;
pub mod plugin;
pub mod spawn;

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use agentchat_connector_api::bots::{BOT_CONNECTOR_ID, BotError, BotRegistry};
use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorFactory,
    ConnectorManifest, ConnectorRole, DeliveryOutcome, DoorKind, ProbeReport, ProcessRef, RingMode,
    RingOptions, Runtime, SessionContext, SessionState, VerifiedCompatFeed,
};
use agentchat_ipc_contract::{ListenerKind, ShimContext, WakePath};
use agentchat_platform_api::{Os, Pid, RuntimeProfile};
use agentchat_policy::{Cleared, Doorbell, Limits, QuietNote};
use agentchat_ports::{Clock, EndpointId, EndpointSummary, Endpoints, LiveListener};
use agentchat_protocol::Timestamp;
use async_trait::async_trait;
use futures_util::stream;
use tokio::sync::broadcast;

pub use crate::compat::{FeedError, StepDown, verify_feed};
pub use crate::graph::{Candidate, GraphEndpoint, Member, SessionGraph, endpoint_id};
pub use crate::manifest::{
    ContractAttestation, ManifestBundle, ManifestOutcome, bundle_signing_payload,
};
pub use crate::mcp::MCP_CONNECTOR_ID;
pub use crate::plugin::{PluginTrust, ProcessPluginConnector, exe_fingerprint};
pub use crate::spawn::ScrubbedSpawner;

use crate::listeners::{Listeners, Offer};
use crate::managed::BotClaim;
use crate::mcp::{McpSessionConnector, RUNG_LIVE_CHANNEL, RUNG_LIVE_LISTEN};

/// Resolves the nearest enclosing git repository root for `cwd`, supporting both standard
/// `.git/` directories (containing `HEAD`) and git worktree/submodule `.git` gitfiles
/// (`gitdir: ...`) without following a `.git` symlink outside the tree.
#[must_use]
pub fn resolve_git_repo_root(cwd: &Path) -> Option<PathBuf> {
    let start = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    for ancestor in start.ancestors() {
        let dot_git = ancestor.join(".git");
        let Ok(meta) = std::fs::symlink_metadata(&dot_git) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let is_git_root = if meta.is_dir() {
            std::fs::symlink_metadata(dot_git.join("HEAD"))
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
        } else if meta.is_file() {
            std::fs::read_to_string(&dot_git)
                .is_ok_and(|content| content.trim_start().starts_with("gitdir:"))
        } else {
            false
        };
        if is_git_root {
            return Some(
                std::fs::canonicalize(ancestor).unwrap_or_else(|_| ancestor.to_path_buf()),
            );
        }
    }
    None
}

/// File under `state_dir` persisting the compat-feed high-water mark and active step-downs.
pub const COMPAT_FEED_STATE_FILE: &str = "compat-feed.json";
const COMPAT_FEED_STATE_SCHEMA: u16 = 1;
/// Refused bot bindings remembered so that each is a warning only once.
const MAX_REFUSED_BOT_WARNINGS: usize = 64;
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
pub const DESCRIPTOR_DOORS: [DoorKind; 4] = [
    DoorKind::Cli,
    DoorKind::HostRpc,
    DoorKind::HttpApi,
    DoorKind::Hooks,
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
    BuiltinMcp,
    Plugin {
        trust: PluginTrust,
        staged_program: PathBuf,
    },
}

fn manifest_single_writer(m: &ConnectorManifest) -> bool {
    m.params
        .get("single_writer")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

struct Slot {
    id: String,
    origin: Origin,
    /// Last accepted manifest (compiled default or a verified signed update).
    base: ConnectorManifest,
    /// Immutable factory constraint: a single-writer host can never be weakened by a manifest update.
    single_writer: bool,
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
        self.single_writer
    }

    fn has_effective_capability(&self, os: Os, cap: Capability) -> bool {
        !self.step_down.disable_connector
            && self.ceiling.contains(&cap)
            && self
                .effective_manifest(os)
                .rungs
                .iter()
                .any(|r| r.capabilities.contains(&cap))
    }

    fn can_wake(&self, os: Os) -> bool {
        self.has_effective_capability(os, Capability::WakeIdle)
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
    self_process: Option<ProcessRef>,
    mcp: Arc<McpSessionConnector>,
    listeners: Arc<Listeners>,
    listener_accept_timeout: Duration,
    slots: Arc<RwLock<Vec<Slot>>>,
    graph: Arc<RwLock<SessionGraph>>,
    refresh_lock: tokio::sync::Mutex<()>,
    ring_locks: Arc<Mutex<BTreeMap<EndpointId, Weak<tokio::sync::Mutex<()>>>>>,
    feed: Mutex<FeedState>,
    feed_apply_lock: tokio::sync::Mutex<()>,
    changes: broadcast::Sender<EndpointId>,
    /// Last successful discovery per connector, reused while its next one fails.
    last_discovered: Mutex<BTreeMap<String, Vec<Candidate>>>,
    /// Where each managed bot's shims run. The bot connector itself cannot know.
    bot_cwds: RwLock<BTreeMap<String, BotDir>>,
    /// Bot bindings already warned about, oldest first: process, its start time, and the reason. A
    /// misconfigured shim reconnects for as long as it lives.
    refused_bot_warnings: Mutex<VecDeque<(Pid, u64, &'static str)>>,
}

#[derive(Clone, PartialEq, Eq)]
struct BotDir {
    cwd: PathBuf,
    repo_root: Option<PathBuf>,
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
        let limits = Limits::default();
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let listeners = Arc::new(Listeners::new(
            Arc::clone(&clock),
            Duration::from_secs(u64::from(limits.wake_grace_s)),
        ));
        let persisted = load_persisted_compat_feed(&env.state_dir);
        let self_process = env
            .processes
            .info(Pid(std::process::id()))
            .map(|p| ProcessRef {
                pid: p.pid,
                started_at_ms: p.started_at_ms,
            });

        let mut slots = Vec::new();

        // Register built-in Live MCP session connector (`id = "mcp"`).
        let mcp_base = mcp::mcp_manifest();
        let mcp_hv = persisted.harness_versions.get(MCP_CONNECTOR_ID).cloned();
        let mcp_step = persisted
            .step_downs
            .get(MCP_CONNECTOR_ID)
            .cloned()
            .unwrap_or_else(|| {
                compat::step_down_for(&persisted.entries, MCP_CONNECTOR_ID, mcp_hv.as_deref(), os)
            });
        let mut mcp_effective = mcp_base.clone();
        mcp_effective.rungs.retain(|r| {
            !mcp_step.disabled_rungs.contains(&r.id)
                && (r.supported_oses.is_empty() || r.supported_oses.contains(&os))
        });
        let mcp = Arc::new(McpSessionConnector::new(
            mcp_effective,
            Arc::clone(&env.processes),
            Arc::clone(&listeners),
        ));
        slots.push(Slot {
            id: MCP_CONNECTOR_ID.to_string(),
            doors: manifest::door_ceiling(&mcp_base),
            ceiling: mcp.capability_ceiling(),
            single_writer: false,
            origin: Origin::BuiltinMcp,
            base: mcp_base,
            instance: Arc::clone(&mcp) as Arc<dyn Connector>,
            harness_version: mcp_hv,
            step_down: mcp_step,
        });

        for factory in factories {
            let factory: Arc<dyn ConnectorFactory> = Arc::from(factory);
            let base = factory.default_manifest();
            if base.id == MCP_CONNECTOR_ID {
                continue;
            }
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
                    let single_writer = manifest_single_writer(&base);
                    slots.push(Slot {
                        id: base.id.clone(),
                        doors: manifest::door_ceiling(&base),
                        origin: Origin::Factory(factory),
                        single_writer,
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
            clock,
            self_process,
            mcp,
            listeners,
            listener_accept_timeout: Duration::from_millis(limits.listener_accept_timeout_ms),
            slots: Arc::new(RwLock::new(slots)),
            graph: Arc::new(RwLock::new(SessionGraph::default())),
            refresh_lock: tokio::sync::Mutex::new(()),
            ring_locks: Arc::new(Mutex::new(BTreeMap::new())),
            feed: Mutex::new(FeedState {
                last_sequence: persisted.last_sequence,
                entries: persisted.entries,
                step_downs: persisted.step_downs,
                harness_versions: persisted.harness_versions,
            }),
            feed_apply_lock: tokio::sync::Mutex::new(()),
            changes,
            last_discovered: Mutex::new(BTreeMap::new()),
            bot_cwds: RwLock::new(BTreeMap::new()),
            refused_bot_warnings: Mutex::new(VecDeque::new()),
        }
    }

    /// Whether this is a managed container whose built-in bot connector is active (a compat feed
    /// can turn it off).
    fn serves_managed_bots(&self) -> bool {
        self.env.platform.runtime_profile == RuntimeProfile::Grokbot
            && read(&self.slots)
                .iter()
                .any(|s| s.id == BOT_CONNECTOR_ID && !s.step_down.disable_connector)
    }

    /// Logs that `pid` got no bot: a warning the first time for this process and reason, detail
    /// after that.
    fn log_refused_bot(
        &self,
        pid: Pid,
        why: &'static str,
        slug: Option<&str>,
        error: Option<&BotError>,
    ) {
        let info = self.env.processes.info(pid);
        let key = (pid, info.as_ref().map_or(0, |p| p.started_at_ms), why);
        let caller_kind = managed::caller_label(info.as_ref());
        let error = error.map(tracing::field::display);
        let first = {
            let mut warned = lock(&self.refused_bot_warnings);
            let first = !warned.contains(&key);
            if first {
                if warned.len() >= MAX_REFUSED_BOT_WARNINGS {
                    warned.pop_front();
                }
                warned.push_back(key);
            }
            first
        };
        if first {
            tracing::warn!(pid = pid.0, caller_kind, slug, error, %why, "not binding this process to a bot");
        } else {
            tracing::debug!(pid = pid.0, caller_kind, slug, error, %why, "still not binding this process to a bot");
        }
    }

    /// Remembers where `slug`'s shim runs, as the kernel reports it, or as the shim says when the
    /// kernel cannot. Returns `true` when that changed. A shim outside any repository never hides
    /// the repository (and its policy) another shim of the same bot already showed.
    fn learn_bot_dir(&self, slug: &str, pid: Pid, shim: &ShimContext) -> bool {
        let usable = |dir: &Path| {
            dir.is_absolute()
                .then(|| std::fs::canonicalize(dir).ok())
                .flatten()
                .filter(|dir| dir.is_dir())
        };
        let Some(cwd) = self
            .env
            .processes
            .info(pid)
            .and_then(|p| usable(&p.cwd?))
            .or_else(|| usable(Path::new(shim.cwd.as_deref()?)))
        else {
            return false;
        };
        let dir = BotDir {
            repo_root: resolve_git_repo_root(&cwd),
            cwd,
        };
        let mut dirs = write(&self.bot_cwds);
        if dirs
            .get(slug)
            .is_some_and(|old| *old == dir || (old.repo_root.is_some() && dir.repo_root.is_none()))
        {
            return false;
        }
        dirs.insert(slug.to_string(), dir);
        true
    }

    /// The bot id belongs to the built-in connector: whoever holds it decides which sessions may
    /// run without tool hooks.
    fn refuse_reserved_id(id: &str) -> Result<(), ConnectorError> {
        if id == BOT_CONNECTOR_ID {
            return Err(ConnectorError::InvalidManifest(format!(
                "connector id `{id}` is reserved"
            )));
        }
        Ok(())
    }

    /// Replaces the wall clock (tests use `testkit::FakeClock`).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        let grace = Duration::from_secs(u64::from(Limits::default().wake_grace_s));
        self.clock = Arc::clone(&clock);
        self.listeners = Arc::new(Listeners::new(clock, grace));
        self.rebind_mcp_listeners();
        self
    }

    /// Overrides the daemon's own `ProcessRef` (tests verifying daemon-descendant refusal).
    #[must_use]
    pub fn with_self_process(mut self, self_process: Option<ProcessRef>) -> Self {
        self.self_process = self_process;
        self
    }

    /// Overrides the `Waking` coalescing grace duration (tests).
    #[must_use]
    pub fn with_wake_grace(mut self, grace: Duration) -> Self {
        self.listeners = Arc::new(Listeners::new(Arc::clone(&self.clock), grace));
        self.rebind_mcp_listeners();
        self
    }

    /// Overrides the live listener accept handshake timeout (tests).
    #[must_use]
    pub fn with_listener_accept_timeout(mut self, timeout: Duration) -> Self {
        self.listener_accept_timeout = timeout;
        self
    }

    fn rebind_mcp_listeners(&mut self) {
        let os = self.env.platform.os;
        let effective = read(&self.slots)
            .iter()
            .find(|s| s.id == MCP_CONNECTOR_ID)
            .map(|s| s.effective_manifest(os))
            .unwrap_or_else(mcp::mcp_manifest);
        self.mcp = Arc::new(McpSessionConnector::new(
            effective,
            Arc::clone(&self.env.processes),
            Arc::clone(&self.listeners),
        ));
        if let Some(slot) = write(&self.slots)
            .iter_mut()
            .find(|s| s.id == MCP_CONNECTOR_ID)
        {
            slot.instance = Arc::clone(&self.mcp) as Arc<dyn Connector>;
        }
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
            Origin::BuiltinMcp => {
                self.mcp.sync_effective_rungs(&manifest);
                Ok(Arc::clone(&self.mcp) as Arc<dyn Connector>)
            }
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

    /// Probes every connector, updating the live harness version and recomputing active compat
    /// step-downs if an installed harness was upgraded or downgraded.
    pub async fn probe_all(&self) -> Vec<ProbeReport> {
        let _guard = self.feed_apply_lock.lock().await;
        let targets: Vec<(String, Arc<dyn Connector>)> = read(&self.slots)
            .iter()
            .map(|s| (s.id.clone(), s.instance.clone()))
            .collect();
        let mut reports = Vec::new();
        let mut changed_versions: Vec<(String, Option<String>)> = Vec::new();
        for (id, inst) in targets {
            match inst.probe().await {
                Ok(report) => {
                    changed_versions.push((id, report.harness_version.clone()));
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
        let entries = lock(&self.feed).entries.clone();
        let os = self.env.platform.os;
        let mut state_changed = false;
        let mut persisted_updates: Vec<(String, Option<String>, StepDown)> = Vec::new();
        {
            let mut slots = write(&self.slots);
            for (id, new_ver) in changed_versions {
                let Some(slot) = slots.iter_mut().find(|s| s.id == id) else {
                    continue;
                };
                let ver_changed = slot.harness_version != new_ver;
                slot.harness_version = new_ver.clone();
                if !entries.is_empty() || ver_changed {
                    let recomputed =
                        compat::step_down_for(&entries, &slot.id, new_ver.as_deref(), os);
                    if recomputed != slot.step_down {
                        slot.step_down = recomputed;
                        let effective = slot.effective_manifest(os);
                        match self.instantiate(slot, effective) {
                            Ok(inst) => slot.instance = inst,
                            Err(e) => {
                                tracing::warn!(connector = %slot.id, error = %e, "probe step-down rebuild failed; disabling connector");
                                slot.step_down.disable_connector = true;
                            }
                        }
                        state_changed = true;
                    }
                    if ver_changed || state_changed {
                        persisted_updates.push((slot.id.clone(), new_ver, slot.step_down.clone()));
                    }
                }
            }
        }
        if !persisted_updates.is_empty() {
            let persisted = {
                let mut feed = lock(&self.feed);
                for (id, ver, step) in persisted_updates {
                    match ver {
                        Some(v) => {
                            feed.harness_versions.insert(id.clone(), v);
                        }
                        None => {
                            feed.harness_versions.remove(&id);
                        }
                    }
                    if step == StepDown::default() {
                        feed.step_downs.remove(&id);
                    } else {
                        feed.step_downs.insert(id, step);
                    }
                }
                PersistedCompatFeed {
                    schema: COMPAT_FEED_STATE_SCHEMA,
                    last_sequence: feed.last_sequence,
                    entries: feed.entries.clone(),
                    step_downs: feed.step_downs.clone(),
                    harness_versions: feed.harness_versions.clone(),
                }
            };
            let _ = save_persisted_compat_feed(&self.env.state_dir, &persisted);
            self.retire_disabled_listeners();
        }
        reports
    }

    /// Re-discovers every enabled connector and rebuilds the deduplicated `SessionGraph`.
    /// Serialized so overlapping `list()` and `bind_client()` calls cannot publish an older
    /// discovery snapshot over a newer binding.
    pub async fn refresh(&self) -> Vec<EndpointSummary> {
        let _refresh_guard = self.refresh_lock.lock().await;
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
        lock(&self.last_discovered).retain(|id, _| targets.iter().any(|t| &t.id == id));
        for t in &targets {
            match t.instance.discover().await {
                Ok(sessions) => {
                    let mut found = Vec::with_capacity(sessions.len());
                    for mut session in sessions {
                        session.connector_id.clone_from(&t.id);
                        if t.id == BOT_CONNECTOR_ID
                            && let Some(dir) = read(&self.bot_cwds).get(&session.native_id.0)
                        {
                            session.cwd = Some(dir.cwd.clone());
                            session.repo_root.clone_from(&dir.repo_root);
                        }
                        if session.repo_root.is_none()
                            && let Some(cwd) = session.cwd.as_deref()
                        {
                            session.repo_root = resolve_git_repo_root(cwd);
                        }
                        found.push(Candidate {
                            connector_id: t.id.clone(),
                            connector_name: t.name.clone(),
                            role: t.role,
                            single_writer: t.single_writer,
                            can_wake: t.can_wake,
                            session,
                        });
                    }
                    lock(&self.last_discovered).insert(t.id.clone(), found.clone());
                    candidates.extend(found);
                }
                // Failing to look is not the same as finding nothing: dropping the sessions here
                // would soon close every one of their shares.
                Err(e) => {
                    let known = lock(&self.last_discovered)
                        .get(&t.id)
                        .cloned()
                        .unwrap_or_default();
                    if known.is_empty() {
                        tracing::debug!(connector = %t.id, error = %e, "discover failed");
                    } else {
                        tracing::warn!(connector = %t.id, error = %e, "discover failed; keeping the sessions already known");
                    }
                    candidates.extend(known);
                }
            }
        }
        let graph = SessionGraph::build(candidates, self.env.processes.as_ref());
        let summaries = self.summaries_of(&graph);
        let changed: Vec<EndpointId> = {
            let old = read(&self.graph);
            let old_summaries: BTreeMap<EndpointId, EndpointSummary> = self
                .summaries_of(&old)
                .into_iter()
                .map(|s| (s.id.clone(), s))
                .collect();
            let mut ids: BTreeSet<EndpointId> = BTreeSet::new();
            for summary in &summaries {
                if old_summaries.get(&summary.id) != Some(summary) {
                    ids.insert(summary.id.clone());
                }
            }
            for id in old_summaries.keys() {
                if graph.get(id).is_none() {
                    ids.insert(id.clone());
                }
            }
            ids.into_iter().collect()
        };
        *write(&self.graph) = graph;
        for id in changed {
            let _ = self.changes.send(id);
        }
        summaries
    }

    /// Returns endpoint summaries from the most recently built `SessionGraph` without re-running
    /// connector discovery (used by change-event view rebuilds to avoid self-triggering loops).
    #[must_use]
    pub fn cached_summaries(&self) -> Vec<EndpointSummary> {
        let graph = read(&self.graph);
        self.summaries_of(&graph)
    }

    fn listener_wake_allowed(&self, ep: &GraphEndpoint) -> bool {
        if ep.single_writer {
            return false;
        }
        match self.listeners.parked_kind(&ep.id) {
            Some(kind) => self.mcp_rung_enabled(kind),
            None => {
                !self.is_disabled(MCP_CONNECTOR_ID)
                    && self.listeners.is_active(&ep.id)
                    && (self.mcp_rung_enabled(ListenerKind::ToolResult)
                        || self.mcp_rung_enabled(ListenerKind::Channel))
            }
        }
    }

    fn retire_disabled_listeners(&self) {
        let tool_ok = self.mcp_rung_enabled(ListenerKind::ToolResult);
        let chan_ok = self.mcp_rung_enabled(ListenerKind::Channel);
        self.listeners.retire_where(
            |kind| match kind {
                ListenerKind::ToolResult => !tool_ok,
                ListenerKind::Channel => !chan_ok,
                ListenerKind::HookRewake => false,
            },
            self.change_emitter(),
        );
    }

    fn summaries_of(&self, graph: &SessionGraph) -> Vec<EndpointSummary> {
        graph
            .endpoints()
            .map(|ep| {
                let mut summary = ep.summary();
                summary.wakes_by_itself = ep.native_can_wake || self.listener_wake_allowed(ep);
                summary
            })
            .collect()
    }

    fn mcp_rung_enabled(&self, kind: ListenerKind) -> bool {
        let slots = read(&self.slots);
        let Some(slot) = slots.iter().find(|s| s.id == MCP_CONNECTOR_ID) else {
            return false;
        };
        if slot.step_down.disable_connector {
            return false;
        }
        match kind {
            ListenerKind::ToolResult => !slot
                .step_down
                .disabled_rungs
                .iter()
                .any(|r| r == RUNG_LIVE_LISTEN),
            ListenerKind::Channel => !slot
                .step_down
                .disabled_rungs
                .iter()
                .any(|r| r == RUNG_LIVE_CHANNEL),
            ListenerKind::HookRewake => true,
        }
    }

    fn ring_lock_for(&self, endpoint: &EndpointId) -> Arc<tokio::sync::Mutex<()>> {
        acquire_weak_ring_lock(&self.ring_locks, endpoint)
    }

    fn change_emitter(&self) -> Arc<dyn Fn(EndpointId) + Send + Sync> {
        let tx = self.changes.clone();
        Arc::new(move |id| {
            let _ = tx.send(id);
        })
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
        // Re-probe installed harness versions so binary upgrades/downgrades are reflected before
        // evaluating version-scoped compat entries.
        let targets: Vec<(String, Arc<dyn Connector>)> = read(&self.slots)
            .iter()
            .map(|s| (s.id.clone(), s.instance.clone()))
            .collect();
        let mut learned = BTreeMap::new();
        for (id, inst) in targets {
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
                    let version = learned
                        .get(&slot.id)
                        .cloned()
                        .or_else(|| slot.harness_version.clone());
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
        self.retire_disabled_listeners();
        self.refresh().await;
        Ok(())
    }

    /// Channel 2: verifies, ceiling-checks, probes a detached candidate, and atomically swaps in
    /// a signed manifest update (serialized with compat feed updates so rollbacks never clobber
    /// concurrent updates or expose unprobed instances).
    pub async fn apply_manifest_update(
        &self,
        bundle: &ManifestBundle,
    ) -> Result<ManifestOutcome, ConnectorError> {
        let _guard = self.feed_apply_lock.lock().await;
        let candidate = manifest::verify_bundle(bundle, &self.feed_keys)?;
        let (previous_instance, cached_version) = {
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
            if slot.single_writer && !manifest_single_writer(&candidate) {
                return Err(ConnectorError::CeilingExceeded(
                    "manifest update cannot remove host single_writer constraint".to_string(),
                ));
            }
            if candidate.version <= slot.base.version {
                return Err(ConnectorError::InvalidManifest(format!(
                    "manifest version {} does not advance past {}",
                    candidate.version, slot.base.version
                )));
            }
            (slot.instance.clone(), slot.harness_version.clone())
        };
        // Re-probe the installed harness so attestations are checked against the live version.
        let harness_version = previous_instance
            .probe()
            .await
            .ok()
            .and_then(|r| r.harness_version)
            .or(cached_version);
        manifest::check_attestations(
            &candidate,
            &bundle.attestations,
            harness_version.as_deref(),
            self.env.platform.os,
        )?;

        // Build a detached candidate instance under current step-down policy before publishing.
        let os = self.env.platform.os;
        let detached_instance = {
            let slots = read(&self.slots);
            let Some(slot) = slots.iter().find(|s| s.id == candidate.id) else {
                return Err(ConnectorError::InvalidManifest(
                    "connector vanished".to_string(),
                ));
            };
            let mut effective = candidate.clone();
            effective.rungs.retain(|r| {
                !slot.step_down.disabled_rungs.contains(&r.id)
                    && (r.supported_oses.is_empty() || r.supported_oses.contains(&os))
            });
            match self.instantiate(slot, effective) {
                Ok(i) => i,
                Err(e) => {
                    return Ok(ManifestOutcome::RolledBack {
                        reason: format!("create failed: {e}"),
                    });
                }
            }
        };

        // Probe the detached candidate BEFORE making it visible to live discovery/dispatch.
        let probe = detached_instance.probe().await;
        let healthy = matches!(&probe, Ok(r) if r.available);
        if healthy {
            let probed_ver = probe
                .ok()
                .and_then(|r| r.harness_version)
                .or(harness_version);
            {
                let mut slots = write(&self.slots);
                let Some(slot) = slots.iter_mut().find(|s| s.id == candidate.id) else {
                    return Err(ConnectorError::InvalidManifest(
                        "connector vanished".to_string(),
                    ));
                };
                slot.base = candidate.clone();
                slot.instance = detached_instance;
                if probed_ver.is_some() {
                    slot.harness_version = probed_ver;
                }
            }
            self.refresh().await;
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
        Self::refuse_reserved_id(&m.id)?;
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
        let single_writer = manifest_single_writer(&m);
        slots.push(Slot {
            id: m.id.clone(),
            doors: manifest::door_ceiling(&m),
            ceiling: instance.capability_ceiling(),
            single_writer,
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
        Self::refuse_reserved_id(&m.id)?;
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
        let single_writer = manifest_single_writer(&m);
        slots.push(Slot {
            id: m.id.clone(),
            doors: manifest::door_ceiling(&m),
            ceiling,
            single_writer,
            origin: Origin::Factory(factory),
            base: m,
            instance,
            harness_version,
            step_down,
        });
        Ok(())
    }

    async fn ring_unified(
        &self,
        ep: &GraphEndpoint,
        doorbell: &Cleared<Doorbell>,
        mode: RingMode,
    ) -> DeliveryOutcome {
        // Step 0 — Single-Writer Orchestrator (Paseo, T3 Code): owns ALL writes; live MCP
        // listener is suppressed. Dispatch strictly to `[host]`.
        if ep.single_writer {
            return ring_from_step2(&self.slots, &self.mcp, ep, doorbell, mode).await;
        }

        // Step 1 — Live MCP Listener (Rung 0: `mcp-live-listen` / `mcp-live-channel`).
        if self.listener_wake_allowed(ep) {
            // Check enclosing host guard ONLY for `SessionState::Blocked` (active permission
            // prompt). Do NOT refuse on `HumanDrafting` because MCP delivery never writes PTY stdin.
            // `Busy` does not stop Step 1 even for `IdleOnly`: a terminal reads busy while its agent
            // waits on the very `listen` call a `ToolResult` listener answers. A `Channel`
            // listener never takes an `IdleOnly` bell (`Listeners::offer`), so that falls through
            // to Step 2, which refuses a busy terminal (#469).
            if let Some(guard) = &ep.guard
                && let Some(inst) = self.instance(&guard.connector_id)
                && matches!(
                    inst.state(&guard.native_id).await,
                    Ok(SessionState::Blocked)
                )
            {
                return DeliveryOutcome::Refused {
                    state: SessionState::Blocked,
                };
            }
            let slots_ref = Arc::clone(&self.slots);
            let mcp_ref = Arc::clone(&self.mcp);
            let graph_ref = Arc::clone(&self.graph);
            let listeners_ref = Arc::clone(&self.listeners);
            let ring_locks_ref = Arc::clone(&self.ring_locks);
            let on_grace_expire = move |ep_id: EndpointId,
                                        retained_bell: Cleared<Doorbell>,
                                        retained_mode: RingMode| {
                tokio::spawn(async move {
                    let ep_lock = acquire_weak_ring_lock(&ring_locks_ref, &ep_id);
                    let _guard = ep_lock.lock().await;
                    if listeners_ref.is_active(&ep_id) {
                        return;
                    }
                    let current = read(&graph_ref).get(&ep_id).cloned();
                    if let Some(ep) = current {
                        let _ = ring_from_step2(
                            &slots_ref,
                            &mcp_ref,
                            &ep,
                            &retained_bell,
                            retained_mode,
                        )
                        .await;
                    }
                });
            };
            match self
                .listeners
                .offer(
                    &ep.id,
                    doorbell.clone(),
                    mode,
                    self.listener_accept_timeout,
                    self.change_emitter(),
                    on_grace_expire,
                )
                .await
            {
                Offer::Delivered => return DeliveryOutcome::Delivered { native_turn: None },
                Offer::Coalesced => return DeliveryOutcome::Queued,
                Offer::Uncertain => return DeliveryOutcome::Uncertain,
                Offer::None | Offer::Gone => {}
            }
        }

        // Steps 2–5 — Enclosing host guard -> Native agent door -> Host door -> Honest pull floor.
        ring_from_step2(&self.slots, &self.mcp, ep, doorbell, mode).await
    }
}

fn acquire_weak_ring_lock(
    locks: &Mutex<BTreeMap<EndpointId, Weak<tokio::sync::Mutex<()>>>>,
    endpoint: &EndpointId,
) -> Arc<tokio::sync::Mutex<()>> {
    let mut map = lock(locks);
    if let Some(existing) = map.get(endpoint).and_then(Weak::upgrade) {
        return existing;
    }
    map.retain(|_, w| w.strong_count() > 0);
    let created = Arc::new(tokio::sync::Mutex::new(()));
    map.insert(endpoint.clone(), Arc::downgrade(&created));
    created
}

fn slot_instance(slots: &RwLock<Vec<Slot>>, id: &str) -> Option<Arc<dyn Connector>> {
    read(slots)
        .iter()
        .find(|s| s.id == id && !s.step_down.disable_connector)
        .map(|s| s.instance.clone())
}

async fn ring_from_step2(
    slots: &RwLock<Vec<Slot>>,
    mcp: &McpSessionConnector,
    ep: &GraphEndpoint,
    doorbell: &Cleared<Doorbell>,
    mode: RingMode,
) -> DeliveryOutcome {
    // Step 2 — Enclosing host guard (Herdr `blocked` / 60 s human draft): fail-closed before
    // touching any native or PTY door.
    if let Some(guard) = &ep.guard {
        let Some(inst) = slot_instance(slots, &guard.connector_id) else {
            tracing::debug!(
                connector = %guard.connector_id,
                "enclosing host guard unavailable; refusing live ring"
            );
            return DeliveryOutcome::Refused {
                state: SessionState::Unknown,
            };
        };
        match inst.state(&guard.native_id).await {
            // An `IdleOnly` wake must not fall through to a native door that cannot see that the
            // enclosing terminal is mid-turn.
            Ok(SessionState::Busy) if mode == RingMode::IdleOnly => {
                return DeliveryOutcome::Refused {
                    state: SessionState::Busy,
                };
            }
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
    // Steps 3–4 — Native agent door, then multiplexer host door.
    let mut last_refusal: Option<DeliveryOutcome> = None;
    for member in &ep.ladder {
        if member.connector_id == MCP_CONNECTOR_ID {
            continue;
        }
        let Some(inst) = slot_instance(slots, &member.connector_id) else {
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
            // A busy session refuses an `IdleOnly` wake outright: the next door (often a host
            // terminal that reports silent panes as idle) must not steer it into the turn.
            Ok(DeliveryOutcome::Refused {
                state: SessionState::Busy,
            }) if mode == RingMode::IdleOnly => {
                return DeliveryOutcome::Refused {
                    state: SessionState::Busy,
                };
            }
            Ok(refused @ DeliveryOutcome::Refused { .. }) => last_refusal = Some(refused),
            Err(ConnectorError::Drift(detail)) => {
                tracing::warn!(
                    connector = %member.connector_id,
                    endpoint = %ep.id.0,
                    %detail,
                    "connector drift; stepping down"
                );
            }
            Err(e) => {
                tracing::warn!(
                    connector = %member.connector_id,
                    endpoint = %ep.id.0,
                    error = %e,
                    "connector rung ring failed; stepping down"
                );
            }
        }
    }
    // Step 5 — Honest MCP pull floor: the agent reads `inbox` on its next turn (when enabled).
    let pull_enabled = !read(slots)
        .iter()
        .any(|s| s.id == MCP_CONNECTOR_ID && s.step_down.disable_connector)
        && mcp.pull_enabled();
    match (mode, last_refusal, pull_enabled) {
        (RingMode::IdleOnly, Some(refused), _) => refused,
        // Every door errored: nothing showed the session idle, so an `IdleOnly` wake is not owed.
        (RingMode::IdleOnly, None, _) if !ep.ladder.is_empty() => DeliveryOutcome::Refused {
            state: SessionState::Unknown,
        },
        (_, _, true) => DeliveryOutcome::Queued,
        (_, Some(refused), false) => refused,
        (_, None, false) => DeliveryOutcome::Refused {
            state: SessionState::Unknown,
        },
    }
}

#[async_trait]
impl Endpoints for ConnectorHost {
    async fn list(&self) -> Vec<EndpointSummary> {
        self.refresh().await
    }

    async fn cached_list(&self) -> Vec<EndpointSummary> {
        self.cached_summaries()
    }

    /// Kernel-PID MCP binding (Law L9): fails closed (`None`) when `peer` is absent or descends
    /// from `agentchatd`. Registers/refreshes the session anchor in the built-in `mcp` connector
    /// so `SessionGraph` merges same-process and shared-server-parent native+MCP sessions and
    /// separates standalone/IDE windows cleanly.
    async fn bind_client(&self, peer: Option<Pid>, shim: &ShimContext) -> Option<EndpointId> {
        let pid = peer?;
        if self.serves_managed_bots() {
            let claim = managed::resolve_bot(
                self.env.processes.as_ref(),
                pid,
                self.self_process,
                &BotRegistry::for_grokbot(&self.env.data_dir, &self.env.state_dir),
            );
            match claim {
                BotClaim::NotABot => {}
                BotClaim::UnscopedCli => {
                    tracing::debug!(
                        pid = pid.0,
                        "multi-bot CLI call without --grokbot; leaving unbound"
                    );
                    return None;
                }
                BotClaim::Refused(why) => {
                    self.log_refused_bot(pid, why, None, None);
                    return None;
                }
                BotClaim::Failed { why, error } => {
                    self.log_refused_bot(pid, why, None, Some(&error));
                    return None;
                }
                BotClaim::Bot {
                    slug,
                    shim: is_shim,
                } => {
                    let id = endpoint_id(BOT_CONNECTOR_ID, &slug);
                    // A person may run the command line from anywhere; the shim runs where the
                    // bot works.
                    let moved = is_shim && self.learn_bot_dir(&slug, pid, shim);
                    if moved || self.endpoint(&id).is_none() {
                        self.refresh().await;
                    }
                    let bound = self.endpoint(&id).map(|ep| ep.id);
                    if bound.is_none() {
                        self.log_refused_bot(
                            pid,
                            "registered bot endpoint missing after refresh; failing closed",
                            Some(&slug),
                            None,
                        );
                    }
                    return bound;
                }
            }
        }
        let anchor =
            mcp::resolve_anchor(self.env.processes.as_ref(), pid, shim, self.self_process)?;
        let hook_recorded = mcp::record_codex_hook_session(
            &self.env.state_dir,
            self.env.processes.as_ref(),
            pid,
            shim,
        );
        let explicit_cwd = shim.cwd.as_ref().is_some_and(|s| !s.is_empty());
        let anchor_changed = self.mcp.register_anchor(anchor.clone(), explicit_cwd);
        let session_hint = shim
            .markers
            .get(mcp::CODEX_SESSION_MARKER)
            .and_then(|s| mcp::valid_codex_session_id(s));
        let mut refreshed = false;
        if anchor_changed || hook_recorded || read(&self.graph).is_empty() {
            self.refresh().await;
            refreshed = true;
        }
        let bound = read(&self.graph).bind_pid_with_hints(
            self.env.processes.as_ref(),
            pid,
            anchor.cwd.as_deref(),
            session_hint,
        );
        if bound
            .as_ref()
            .is_some_and(|ep| !ep.0.starts_with("ep_mcp_"))
            || (bound.is_some() && refreshed)
        {
            return bound;
        }
        self.refresh().await;
        read(&self.graph).bind_pid_with_hints(
            self.env.processes.as_ref(),
            pid,
            anchor.cwd.as_deref(),
            session_hint,
        )
    }

    async fn ring(
        &self,
        endpoint: &EndpointId,
        doorbell: Cleared<Doorbell>,
        mode: RingMode,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        let ep_lock = self.ring_lock_for(endpoint);
        let _guard = ep_lock.lock().await;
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
        Ok(self.ring_unified(&ep, &doorbell, mode).await)
    }

    async fn note(
        &self,
        endpoint: &EndpointId,
        note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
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
        let os = self.env.platform.os;
        let mut last_err: Option<ConnectorError> = None;
        for member in &ep.note_order {
            let (inst, has_cap) = {
                let slots = read(&self.slots);
                match slots
                    .iter()
                    .find(|s| s.id == member.connector_id && !s.step_down.disable_connector)
                {
                    Some(slot) => (
                        Some(slot.instance.clone()),
                        slot.has_effective_capability(os, Capability::NoteNoWake),
                    ),
                    None => (None, false),
                }
            };
            let Some(inst) = inst else {
                continue;
            };
            if !has_cap {
                continue;
            }
            match inst.note(&member.native_id, note.clone()).await {
                Ok(outcome) => return Ok(outcome),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            ConnectorError::Unavailable("no connector supports NoteNoWake".to_string())
        }))
    }

    async fn context(
        &self,
        endpoint: &EndpointId,
        max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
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
        let os = self.env.platform.os;
        let mut last =
            ConnectorError::Unavailable("no connector exposes read-only context".to_string());
        for member in &ep.context_order {
            let (inst, has_cap) = {
                let slots = read(&self.slots);
                match slots
                    .iter()
                    .find(|s| s.id == member.connector_id && !s.step_down.disable_connector)
                {
                    Some(slot) => (
                        Some(slot.instance.clone()),
                        slot.has_effective_capability(os, Capability::ReadContext),
                    ),
                    None => (None, false),
                }
            };
            let Some(inst) = inst else {
                continue;
            };
            if !has_cap {
                continue;
            }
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

    async fn attach_listener(
        &self,
        endpoint: &EndpointId,
        peer: Option<Pid>,
        kind: ListenerKind,
    ) -> Result<LiveListener, ConnectorError> {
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
        if ep.single_writer {
            return Err(ConnectorError::Unavailable(
                "host is single-writer".to_string(),
            ));
        }
        if !self.mcp_rung_enabled(kind) {
            return Err(ConnectorError::Unavailable(
                "live MCP rung disabled by compat feed".to_string(),
            ));
        }
        if kind == ListenerKind::Channel {
            let verified = peer.is_some_and(|pid| {
                mcp::verify_claude_channel_cmdline(self.env.processes.as_ref(), pid)
            });
            if !verified {
                return Err(ConnectorError::Unavailable(
                    "claude channel not enabled on launch".to_string(),
                ));
            }
        }
        Ok(self
            .listeners
            .attach(endpoint.clone(), kind, self.change_emitter()))
    }

    /// Only a registered bot of this managed container, and only while no agent session with its
    /// own tools is merged into it.
    fn is_host_confined(&self, endpoint: &EndpointId) -> bool {
        self.serves_managed_bots()
            && read(&self.graph).get(endpoint).is_some_and(|ep| {
                ep.agent.is_none()
                    && ep.host.as_ref().is_some_and(|host| {
                        host.connector_id == BOT_CONNECTOR_ID
                            && *endpoint == endpoint_id(BOT_CONNECTOR_ID, &host.native_id.0)
                    })
            })
    }

    async fn wake_path(&self, endpoint: &EndpointId) -> WakePath {
        let cached = read(&self.graph).get(endpoint).cloned();
        let ep = match cached {
            Some(ep) => Some(ep),
            None => {
                self.refresh().await;
                read(&self.graph).get(endpoint).cloned()
            }
        };
        match ep {
            Some(ep) if ep.native_can_wake => WakePath::Native,
            Some(ep) if self.listener_wake_allowed(&ep) => WakePath::Listening,
            _ => WakePath::NextTurn,
        }
    }
}
