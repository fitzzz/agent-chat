#![forbid(unsafe_code)]

//! WP-4 Paseo host connector (verified against Paseo 0.20.3).
//!
//! Every wake goes through `paseo send --behavior <steer|queue> --no-wait --json` and never
//! `interrupt` (the default for external callers without `PASEO_AGENT_ID`). Providers that take a
//! prompt into a running turn natively get `steer`; every other provider (Antigravity over ACP,
//! unknown ones) ALWAYS gets `queue`, idle or busy: Paseo treats an external caller as a person and
//! replaces the running turn when a person's steer is refused, cancelling the tool in flight (Fitz
//! #469). Paseo is the single writer for every nested agent it owns: the host never writes to a
//! child's socket or pipe (see `connector-host::SessionGraph`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
const CLI_ENV: [&str; 7] = [
    "PATH",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LANG",
    "XDG_CONFIG_HOME",
    "PASEO_HOME",
];

/// Prefers the bundled headless CLI wrapper (`<appdir>/resources/bin/paseo` on Linux or
/// `<bundle>/Contents/Resources/bin/paseo` on macOS) when the configured `paseo` binary resolves
/// to a Linux/macOS Electron desktop launcher (`AppRun` / `Paseo`), which otherwise prints startup
/// logs to stdout and crashes without `$DISPLAY`. When not found on `PATH`, falls back to standard
/// macOS `/Applications/Paseo.app` and `$HOME/Applications/Paseo.app` bundle locations.
fn resolve_paseo_binary_with(
    configured: &str,
    path_env: Option<&std::ffi::OsStr>,
    home: Option<&Path>,
    macos_applications_dir: &Path,
) -> PathBuf {
    let candidate = PathBuf::from(configured);
    let resolved = if candidate.components().count() == 1 {
        path_env.and_then(|paths| {
            std::env::split_paths(paths)
                .map(|dir| dir.join(configured))
                .find(|p| p.is_file())
        })
    } else if candidate.is_file() {
        Some(candidate.clone())
    } else {
        None
    };
    if let Some(path) = resolved {
        if let Ok(canon) = std::fs::canonicalize(&path)
            && let Some(app_dir) = canon.parent()
        {
            let headless = app_dir.join("resources").join("bin").join("paseo");
            if headless.is_file() {
                return headless;
            }
            if let Some(macos_headless) = app_dir
                .parent()
                .map(|p| p.join("Resources").join("bin").join("paseo"))
                && macos_headless.is_file()
            {
                return macos_headless;
            }
        }
    } else {
        let system_app = macos_applications_dir
            .join("Paseo.app")
            .join("Contents")
            .join("Resources")
            .join("bin")
            .join("paseo");
        if system_app.is_file() {
            return system_app;
        }
        if let Some(home_dir) = home {
            let user_app = home_dir
                .join("Applications")
                .join("Paseo.app")
                .join("Contents")
                .join("Resources")
                .join("bin")
                .join("paseo");
            if user_app.is_file() {
                return user_app;
            }
        }
    }
    candidate
}

fn resolve_paseo_binary(configured: &str) -> PathBuf {
    let path_env = std::env::var_os("PATH");
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    resolve_paseo_binary_with(
        configured,
        path_env.as_deref(),
        home.as_deref(),
        Path::new("/Applications"),
    )
}

/// Parses JSON from Paseo stdout, tolerating leading desktop startup log lines emitted by the
/// Electron wrapper before the trailing JSON array/object.
fn parse_json_stdout(trimmed: &str) -> Result<Value, serde_json::Error> {
    match serde_json::from_str(trimmed) {
        Ok(v) => Ok(v),
        Err(first_err) => {
            let mut offset = 0;
            for line in trimmed.split_inclusive('\n') {
                let t = line.trim_start();
                if (t.starts_with('[') || t.starts_with('{'))
                    && let Ok(v) = serde_json::from_str::<Value>(trimmed[offset..].trim())
                {
                    return Ok(v);
                }
                offset += line.len();
            }
            Err(first_err)
        }
    }
}

fn expand_home_path_with(
    raw: &str,
    env_lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = env_lookup("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| env_lookup("USERPROFILE").filter(|v| !v.is_empty()))
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

fn expand_home_path(raw: &str) -> PathBuf {
    expand_home_path_with(raw, |k| std::env::var_os(k))
}

/// Safety refresh interval for cached `discover()` results when Paseo state mtimes are unchanged.
const DISCOVER_CACHE_SAFETY_TTL: Duration = Duration::from_secs(60);

fn paseo_home_dir() -> Option<PathBuf> {
    std::env::var_os("PASEO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
                .map(|h| PathBuf::from(h).join(".paseo"))
        })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileStamp {
    exists: bool,
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
}

#[allow(
    clippy::disallowed_types,
    reason = "Paseo connector stat-based mtime cache skips redundant Node CLI spawns during discover()"
)]
fn file_stamp(path: &Path) -> FileStamp {
    let Ok(meta) = std::fs::metadata(path) else {
        return FileStamp {
            exists: false,
            len: 0,
            mtime_secs: 0,
            mtime_nanos: 0,
        };
    };
    let (mtime_secs, mtime_nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
    FileStamp {
        exists: true,
        len: meta.len(),
        mtime_secs,
        mtime_nanos,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PaseoStateFingerprint {
    root: FileStamp,
    pid_file: FileStamp,
    db: FileStamp,
    db_wal: FileStamp,
    agents_dir: FileStamp,
    runtime_dir: FileStamp,
}

impl PaseoStateFingerprint {
    fn capture(dir: &Path) -> Self {
        Self {
            root: file_stamp(dir),
            pid_file: file_stamp(&dir.join("paseo.pid")),
            db: file_stamp(&dir.join("paseo.db")),
            db_wal: file_stamp(&dir.join("paseo.db-wal")),
            agents_dir: file_stamp(&dir.join("agents")),
            runtime_dir: file_stamp(&dir.join("runtime")),
        }
    }
}

#[derive(Clone, Debug)]
enum CachedDiscoverOutcome {
    Sessions(Vec<DetectedSession>),
    Unavailable(String),
    Timeout,
}

#[allow(
    clippy::disallowed_types,
    reason = "Paseo connector uses monotonic Instant for discover() safety refresh TTL"
)]
#[derive(Clone, Debug)]
struct CachedDiscover {
    fingerprint: Option<PaseoStateFingerprint>,
    fetched_at: std::time::Instant,
    outcome: CachedDiscoverOutcome,
}

/// Reads the live Paseo daemon PID from `$PASEO_HOME/paseo.pid` (or `$HOME/.paseo/paseo.pid` /
/// `%USERPROFILE%\.paseo\paseo.pid`) when `paseo ls -g --json` does not include per-agent PIDs,
/// so `SessionGraph` can verify kernel process ancestry for nested `agy`/`claude`/`codex` agents
/// launched by Paseo.
fn read_paseo_daemon_pid() -> Option<u64> {
    let dir = paseo_home_dir()?;
    let raw = std::fs::read_to_string(dir.join("paseo.pid")).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    val.get("pid").and_then(Value::as_u64)
}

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
                program: resolve_paseo_binary(&self.binary),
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
        match parse_json_stdout(trimmed) {
            Ok(v) => Ok(v),
            Err(_) if method == "--version" => {
                let ver = trimmed
                    .lines()
                    .rev()
                    .map(str::trim)
                    .find(|line| !line.is_empty())
                    .unwrap_or(trimmed);
                Ok(json!({ "version": ver }))
            }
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
        Some("permission" | "waiting_permission" | "needs_permission" | "blocked") => {
            SessionState::Blocked
        }
        Some("awaiting_input" | "drafting") => SessionState::HumanDrafting,
        _ => SessionState::Unknown,
    }
}

const STEER: &str = "steer";
const QUEUE: &str = "queue";

/// Paseo providers whose sessions normally take a prompt INTO a running turn without ending it
/// (Claude's queued `next` message, Codex `turn/steer`, Pi `steer`, OpenCode `delivery: "steer"`).
/// A provider can still refuse a single steer, and Paseo then replaces the turn, so this default
/// is overridable through the manifest's `native_steer_providers` (signed hot-patch step-down).
///
/// Every other provider, including Antigravity over ACP (which Paseo can only steer while it waits
/// on deferred background tools), refuses a mid-turn steer. Paseo treats an external caller as a
/// person, and a person's refused steer REPLACES the running turn, cancelling the tool in flight.
const NATIVE_STEER_PROVIDERS: &[&str] = &["claude", "codex", "pi", "opencode"];

/// The provider id as `paseo ls --json` reports it, which is `<provider>/<model>` once a model is
/// chosen (`claude/opus`), reduced to the lowercase provider.
fn provider_id(raw: &str) -> String {
    raw.split('/')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
}

/// `steer` only for a provider that steers natively. Every other provider, including an unknown
/// one, always gets `queue`, idle or busy: an idle agent starts the queued prompt after Paseo's
/// ~2 s quiet window, and a turn that started in the meantime is never replaced (the `ls` read
/// and the `send` are two separate CLI runs, so the idle state can be stale).
fn active_turn_behavior(provider: Option<&str>, natives: &[String]) -> &'static str {
    let native = provider.is_some_and(|p| {
        let id = provider_id(p);
        natives.contains(&id)
    });
    if native { STEER } else { QUEUE }
}

/// Matches Commander's rejection of `--behavior queue` on older Paseo releases (verified on Paseo
/// `0.13.2`, whose `paseo send --behavior` only accepted `interrupt` or `steer`).
fn is_unsupported_queue_behavior(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("--behavior")
        && lower.contains("queue")
        && (lower.contains("invalid") || lower.contains("allowed choices"))
}

pub struct PaseoConnector {
    manifest: ConnectorManifest,
    env: ConnectorEnv,
    door: Arc<dyn Door>,
    /// Optional Paseo home directory + safety TTL for caching `discover()` output when Paseo's
    /// on-disk state has not changed. Never consulted by `state()` or `ring()`.
    discover_cache_cfg: Option<(Option<PathBuf>, Duration)>,
    discover_cache: Mutex<Option<CachedDiscover>>,
    /// Set once an older Paseo rejects `ls --background`, so later polls use the legacy listing
    /// instead of failing on every tick. Cleared when `probe` sees another Paseo version.
    legacy_listing: AtomicBool,
    /// Set once an older Paseo (such as `0.13.2`) rejects `send --behavior queue`, so idle wakes
    /// fall back to `--behavior steer` while busy non-native turns stay refused instead of
    /// interrupting. Cleared when `probe` sees another Paseo version.
    legacy_no_queue: AtomicBool,
    /// The version `probe` last saw, so an in-place Paseo upgrade retries `ls --background` and
    /// `send --behavior queue`.
    probed_version: Mutex<Option<String>>,
}

/// Lists every live agent, including **background** agents (and agents in background
/// workspaces). Paseo's `ls` hides those by default; without them a background agent has no host
/// row, its `agentchat-mcp` shim falls back to a disposable `ep_mcp_<pid>` endpoint, and the next
/// Paseo restart closes its shares and group-chat memberships as if the person had left.
const LS_ARGS: [&str; 4] = ["ls", "-g", "--background", "--json"];
/// Listing for Paseo builds that predate `ls --background`.
const LS_ARGS_LEGACY: [&str; 3] = ["ls", "-g", "--json"];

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
    #[cfg(test)]
    fn with_door(manifest: ConnectorManifest, env: ConnectorEnv, door: Arc<dyn Door>) -> Self {
        Self {
            manifest,
            env,
            door,
            discover_cache_cfg: None,
            discover_cache: Mutex::new(None),
            legacy_listing: AtomicBool::new(false),
            legacy_no_queue: AtomicBool::new(false),
            probed_version: Mutex::new(None),
        }
    }

    fn with_discover_cache(
        manifest: ConnectorManifest,
        env: ConnectorEnv,
        door: Arc<dyn Door>,
        paseo_dir: Option<PathBuf>,
        safety_ttl: Duration,
    ) -> Self {
        Self {
            manifest,
            env,
            door,
            discover_cache_cfg: Some((paseo_dir, safety_ttl)),
            discover_cache: Mutex::new(None),
            legacy_listing: AtomicBool::new(false),
            legacy_no_queue: AtomicBool::new(false),
            probed_version: Mutex::new(None),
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
        let legacy = self.legacy_listing.load(Ordering::Relaxed);
        let listed = if legacy {
            self.run(&LS_ARGS_LEGACY).await
        } else {
            self.run(&LS_ARGS).await
        };
        let v = match listed {
            Err(DoorError::Rejected { message, .. })
                if !legacy && message.contains("unknown option '--background'") =>
            {
                self.legacy_listing.store(true, Ordering::Relaxed);
                self.run(&LS_ARGS_LEGACY).await
            }
            other => other,
        }
        .map_err(map_err)?;
        if let Some(arr) = v.as_array() {
            return Ok(arr.clone());
        }
        v.get("agents")
            .and_then(Value::as_array)
            .cloned()
            .ok_or_else(|| ConnectorError::Drift("`paseo ls -g --json` lacks `agents`".to_string()))
    }

    /// Providers that get `steer`: the manifest's `native_steer_providers` when present (an empty
    /// list steers none), else [`NATIVE_STEER_PROVIDERS`].
    fn native_steer_providers(&self) -> Vec<String> {
        match self
            .manifest
            .params
            .get("native_steer_providers")
            .and_then(Value::as_array)
        {
            Some(list) => list
                .iter()
                .filter_map(Value::as_str)
                .map(provider_id)
                .collect(),
            None => NATIVE_STEER_PROVIDERS
                .iter()
                .map(|p| (*p).to_string())
                .collect(),
        }
    }

    /// One agent's live `ls` entry (never the discover cache).
    async fn agent(&self, session: &NativeSessionId) -> Result<Value, ConnectorError> {
        self.agents()
            .await?
            .into_iter()
            .find(|a| a.get("id").and_then(Value::as_str) == Some(session.0.as_str()))
            .ok_or_else(|| ConnectorError::SessionNotFound(session.0.clone()))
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
        let agent = self.agent(session).await?;
        let state = map_status(agent.get("status").and_then(Value::as_str));
        match state {
            SessionState::Blocked | SessionState::HumanDrafting | SessionState::Unknown => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Busy if options.mode == RingMode::IdleOnly => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Idle | SessionState::Busy => {}
        }
        let provider = agent.get("provider").and_then(Value::as_str);
        let requested_behavior = active_turn_behavior(provider, &self.native_steer_providers());
        let legacy_no_queue = self.legacy_no_queue.load(Ordering::Relaxed);
        let behavior = if requested_behavior == QUEUE && legacy_no_queue {
            if state == SessionState::Busy {
                // Never fall back to `steer` on a busy non-native provider: Paseo replaces the
                // running turn when a person-steer is refused (#469).
                return Ok(DeliveryOutcome::Refused {
                    state: SessionState::Busy,
                });
            }
            STEER
        } else {
            requested_behavior
        };
        let text = doorbell.render();
        // Always an explicit behavior + --no-wait: a caller without `PASEO_AGENT_ID` is a person to
        // Paseo and defaults to `interrupt` (which replaces the turn), and omitting `--no-wait`
        // blocks until turn completion (tripping the CLI timeout).
        let send_args = |b: &'static str| {
            [
                "send",
                "--behavior",
                b,
                "--no-wait",
                "--json",
                session.0.as_str(),
                text.as_str(),
            ]
        };
        let send_res = self.run(&send_args(behavior)).await;
        let (effective_behavior, final_res) = match send_res {
            Err(DoorError::Rejected { ref message, .. })
                if behavior == QUEUE && is_unsupported_queue_behavior(message) =>
            {
                self.legacy_no_queue.store(true, Ordering::Relaxed);
                if state == SessionState::Busy {
                    return Ok(DeliveryOutcome::Refused {
                        state: SessionState::Busy,
                    });
                }
                (STEER, self.run(&send_args(STEER)).await)
            }
            other => (behavior, other),
        };
        match final_res {
            Ok(v) => {
                let paseo_queued = v.get("deliveryStatus").and_then(Value::as_str)
                    == Some("queued")
                    || v.get("queued").and_then(Value::as_bool) == Some(true);
                if paseo_queued || (effective_behavior == QUEUE && state == SessionState::Busy) {
                    Ok(DeliveryOutcome::Queued)
                } else {
                    Ok(DeliveryOutcome::Delivered {
                        native_turn: v.get("turn").and_then(|t| {
                            t.as_str()
                                .map(str::to_string)
                                .or_else(|| t.as_u64().map(|n| n.to_string()))
                        }),
                    })
                }
            }
            // `send` already ran: a timeout or an unreadable reply leaves the delivery unknown,
            // which is terminal (never retried as if nothing happened).
            Err(DoorError::Timeout | DoorError::Drift(_)) => Ok(DeliveryOutcome::Uncertain),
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
        if let Ok(seen) = &v
            && let Some(ver) = seen.get("version").and_then(Value::as_str)
        {
            let mut last = self
                .probed_version
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if last.as_deref().is_some_and(|prev| prev != ver) {
                // Paseo changed under a running daemon: try `ls --background` and
                // `send --behavior queue` again and drop any listing cached under the old version.
                self.legacy_listing.store(false, Ordering::Relaxed);
                self.legacy_no_queue.store(false, Ordering::Relaxed);
                *self
                    .discover_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
            }
            *last = Some(ver.to_string());
        }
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

    #[allow(
        clippy::disallowed_types,
        reason = "Paseo connector uses monotonic Instant for discover() safety refresh TTL"
    )]
    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        self.require_rung()?;
        let now = std::time::Instant::now();
        let fingerprint = self
            .discover_cache_cfg
            .as_ref()
            .map(|(dir, _)| dir.as_deref().map(PaseoStateFingerprint::capture));
        if let Some((_, ttl)) = &self.discover_cache_cfg
            && let Some(fp) = &fingerprint
        {
            let guard = self
                .discover_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.as_ref()
                && cached.fingerprint == *fp
                && now.saturating_duration_since(cached.fetched_at) < *ttl
            {
                return match &cached.outcome {
                    CachedDiscoverOutcome::Sessions(sessions) => Ok(sessions.clone()),
                    CachedDiscoverOutcome::Unavailable(msg) => {
                        Err(ConnectorError::Unavailable(msg.clone()))
                    }
                    CachedDiscoverOutcome::Timeout => Err(ConnectorError::Timeout),
                };
            }
        }
        let mut out = Vec::new();
        let fallback_daemon_pid = read_paseo_daemon_pid();
        let agents = match self.agents().await {
            Ok(a) => a,
            Err(err) => {
                // Negative-cache Unavailable / Timeout outcomes (e.g., Paseo CLI installed on disk
                // while Paseo daemon is stopped) under the current state fingerprint so periodic
                // discovery does not fork Node.js on every tick. Any `~/.paseo` change invalidates
                // the cache immediately.
                let cached_err = match &err {
                    ConnectorError::Unavailable(msg) => {
                        Some(CachedDiscoverOutcome::Unavailable(msg.clone()))
                    }
                    ConnectorError::Timeout => Some(CachedDiscoverOutcome::Timeout),
                    _ => None,
                };
                if let (Some(fp), Some(outcome)) = (fingerprint, cached_err) {
                    let mut guard = self
                        .discover_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    *guard = Some(CachedDiscover {
                        fingerprint: fp,
                        fetched_at: now,
                        outcome,
                    });
                }
                return Err(err);
            }
        };
        for agent in agents {
            let id = agent
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| ConnectorError::Drift("paseo agent without `id`".to_string()))?;
            let explicit_pid = agent.get("pid").and_then(Value::as_u64);
            let used_fallback_daemon_pid = explicit_pid.is_none() && fallback_daemon_pid.is_some();
            let process = explicit_pid
                .or(fallback_daemon_pid)
                .and_then(|p| serde_json::from_value(json!(p)).ok())
                .and_then(|pid| self.env.processes.info(pid))
                .map(|i| ProcessRef {
                    pid: i.pid,
                    started_at_ms: i.started_at_ms,
                });
            let mut metadata = Map::new();
            metadata.insert("single_writer".to_string(), json!(true));
            if used_fallback_daemon_pid && process.is_some() {
                metadata.insert("shared_daemon_pid".to_string(), json!(true));
            }
            if let Some(provider) = agent.get("provider").and_then(Value::as_str) {
                metadata.insert("provider".to_string(), json!(provider));
            }
            let title = agent
                .get("title")
                .or_else(|| agent.get("name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && *s != "-")
                .unwrap_or(id)
                .to_string();
            out.push(DetectedSession {
                native_id: NativeSessionId(id.to_string()),
                title,
                connector_id: CONNECTOR_ID.to_string(),
                role: ConnectorRole::Host,
                state: map_status(agent.get("status").and_then(Value::as_str)),
                process,
                cwd: agent
                    .get("cwd")
                    .and_then(Value::as_str)
                    .map(expand_home_path),
                repo_root: None,
                harness_version: None,
                metadata,
            });
        }
        if let Some(fp) = fingerprint {
            let mut guard = self
                .discover_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = Some(CachedDiscover {
                fingerprint: fp,
                fetched_at: now,
                outcome: CachedDiscoverOutcome::Sessions(out.clone()),
            });
        }
        Ok(out)
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        let agent = self.agent(session).await?;
        Ok(map_status(agent.get("status").and_then(Value::as_str)))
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
        let text: String = if let Some(s) = v.get("text").and_then(Value::as_str) {
            s.to_string()
        } else if let Some(items) = v.get("items").and_then(Value::as_array) {
            items
                .iter()
                .filter_map(|item| {
                    item.get("text")
                        .or_else(|| item.get("content"))
                        .and_then(Value::as_str)
                })
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            return Err(ConnectorError::Drift(
                "`paseo logs` lacks `text` or `items`".to_string(),
            ));
        };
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
        Ok(Arc::new(PaseoConnector::with_discover_cache(
            manifest,
            env,
            Arc::new(door),
            paseo_home_dir(),
            DISCOVER_CACHE_SAFETY_TTL,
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
    async fn explicit_steer() {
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
                ["send", "--behavior", "steer"],
                "{stem}: explicit steer first"
            );
            assert!(
                !args.contains(&"queue"),
                "{stem}: native-steer providers never queue"
            );
            assert!(!args.contains(&"interrupt"), "{stem}: must never interrupt");
        }
    }

    #[tokio::test]
    async fn an_unreadable_reply_after_send_is_uncertain_not_an_error() {
        struct DriftAfterSend;
        #[async_trait]
        impl Door for DriftAfterSend {
            async fn call(&self, method: &str, _params: Value) -> Result<Value, DoorError> {
                if method == "send" {
                    // `paseo send` exited 0 (so it ran) but printed something we cannot parse.
                    return Err(DoorError::Drift("paseo output is not JSON".into()));
                }
                Ok(json!([{"id": "ag-1", "status": "idle", "provider": "antigravity"}]))
            }
        }
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let conn =
            PaseoConnector::with_door(bundled_manifest().unwrap(), env, Arc::new(DriftAfterSend));
        let outcome = conn
            .ring_doorbell(
                &NativeSessionId("ag-1".into()),
                &doorbell(),
                RingOptions {
                    mode: RingMode::IdleOrQueue,
                    timeout_ms: 5_000,
                },
            )
            .await
            .unwrap();
        assert_eq!(outcome, DeliveryOutcome::Uncertain);
    }

    #[tokio::test]
    async fn cli_door_spawns_argv_vector_with_scrubbed_env() {
        let spawner = Arc::new(FakeSpawner::default());
        *spawner.next_output.lock().unwrap() = Some(SpawnOutput {
            exit_code: 0,
            stdout: br#"{"steered":true}"#.to_vec(),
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
            json!({"args": ["send", "--behavior", "steer", "a1", text]}),
        )
        .await
        .unwrap();
        let call = spawner.calls.lock().unwrap()[0].clone();
        assert_eq!(call.program, resolve_paseo_binary("paseo"));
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
        // Plain-text `--version` banner with leading Electron startup logs is accepted cleanly.
        *spawner.next_output.lock().unwrap() = Some(SpawnOutput {
            exit_code: 0,
            stdout: b"13:10:55.119 > [desktop] app startup\n0.20.3\n".to_vec(),
            stderr: Vec::new(),
            timed_out: false,
        });
        assert_eq!(
            door.call("--version", json!({"args": ["--version"]}))
                .await
                .unwrap(),
            json!({"version": "0.20.3"})
        );
        // Startup log lines before trailing JSON array are tolerated cleanly.
        *spawner.next_output.lock().unwrap() = Some(SpawnOutput {
            exit_code: 0,
            stdout: b"13:10:55.119 > [desktop] app startup\n[{\"id\":\"a1\",\"name\":\"demo\",\"status\":\"idle\"}]\n".to_vec(),
            stderr: Vec::new(),
            timed_out: false,
        });
        assert_eq!(
            door.call("ls", json!({"args": ["ls", "-g", "--json"]}))
                .await
                .unwrap(),
            json!([{"id": "a1", "name": "demo", "status": "idle"}])
        );
    }

    #[test]
    fn providers_without_native_steer_are_always_queued_never_steered() {
        let natives: Vec<String> = NATIVE_STEER_PROVIDERS
            .iter()
            .map(|p| (*p).to_string())
            .collect();
        // `paseo ls --json` reports `<provider>/<model>` once a model is chosen.
        for provider in [
            "claude",
            "codex",
            "pi",
            "opencode",
            " Claude ",
            "claude/opus",
            "codex/gpt-5",
        ] {
            assert_eq!(
                active_turn_behavior(Some(provider), &natives),
                STEER,
                "{provider}"
            );
        }
        // Idle or busy, never a person-steer: the idle read may already be stale.
        for provider in [
            Some("antigravity"),
            Some("antigravity/gemini-3"),
            Some("gemini"),
            Some(""),
            None,
        ] {
            assert_eq!(
                active_turn_behavior(provider, &natives),
                QUEUE,
                "{provider:?}"
            );
        }
        // A manifest step-down removes a provider from the steer list.
        let stepped_down = vec!["codex".to_string()];
        assert_eq!(
            active_turn_behavior(Some("claude/opus"), &stepped_down),
            QUEUE
        );
        assert_eq!(active_turn_behavior(Some("codex"), &stepped_down), STEER);
    }

    #[test]
    fn paseo_020_array_and_permission_status_parse_cleanly() {
        assert_eq!(map_status(Some("permission")), SessionState::Blocked);
        assert_eq!(
            parse_json_stdout("13:10:55 [desktop] startup\n[]").unwrap(),
            json!([])
        );
    }

    #[test]
    fn bundled_manifest_is_single_writer_within_ceiling() {
        let m = bundled_manifest().unwrap();
        validate(&m).unwrap();
        assert_eq!(m.params["single_writer"], true);
    }

    #[test]
    fn cli_env_includes_paseo_home_and_expand_home_falls_back_to_userprofile() {
        use std::ffi::OsString;

        assert!(
            CLI_ENV.contains(&"PASEO_HOME"),
            "CLI_ENV must pass PASEO_HOME so CLI matches read_paseo_daemon_pid"
        );
        assert_eq!(
            expand_home_path_with("~/work/repo", |k| match k {
                "HOME" => Some(OsString::from("/home/alice")),
                "USERPROFILE" => Some(OsString::from("C:\\Users\\alice")),
                _ => None,
            }),
            PathBuf::from("/home/alice").join("work/repo")
        );
        assert_eq!(
            expand_home_path_with("~/work/repo", |k| match k {
                "USERPROFILE" => Some(OsString::from("C:\\Users\\alice")),
                _ => None,
            }),
            PathBuf::from("C:\\Users\\alice").join("work/repo")
        );
        assert_eq!(
            expand_home_path_with("~/work/repo", |k| match k {
                "HOME" => Some(OsString::new()),
                "USERPROFILE" => Some(OsString::from("C:\\Users\\bob")),
                _ => None,
            }),
            PathBuf::from("C:\\Users\\bob").join("work/repo")
        );
        assert_eq!(
            expand_home_path_with("/abs/path", |_| None),
            PathBuf::from("/abs/path")
        );
    }

    #[tokio::test]
    async fn unknown_state_is_refused_without_sending() {
        let script = r#"{"scenario":"unknown","op":"ring","expect":{}}
{"door":"cli","method":"ls","params":{"args":["ls","-g","--background","--json"]},"result":[{"id":"ag-unk","title":"t","status":"mystery"}]}"#;
        let replay = Replay::new(crate::harness::replay::ReplayScript::parse(script).unwrap());
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c = PaseoConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "cli")),
        );
        let out = c
            .ring_doorbell(
                &NativeSessionId("ag-unk".into()),
                &doorbell(),
                RingOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            DeliveryOutcome::Refused {
                state: SessionState::Unknown
            }
        );
        assert!(
            replay
                .observed()
                .iter()
                .all(|o| !o.method.starts_with("send")),
            "unknown state must refuse before calling paseo send"
        );
    }

    /// Answers `ls` like Paseo would and records every argv it received.
    struct ListingDoor {
        supports_background: bool,
        calls: Mutex<Vec<Vec<String>>>,
    }

    #[async_trait]
    impl Door for ListingDoor {
        async fn call(&self, _method: &str, params: Value) -> Result<Value, DoorError> {
            let args: Vec<String> = params["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a.as_str().unwrap().to_string())
                .collect();
            let background = args.iter().any(|a| a == "--background");
            self.calls.lock().unwrap().push(args);
            if background && !self.supports_background {
                return Err(DoorError::Rejected {
                    code: 1,
                    message: "error: unknown option '--background'".to_string(),
                });
            }
            let mut agents = vec![json!({"id": "ag-fg", "name": "foreground", "status": "idle"})];
            if background {
                agents.push(json!({"id": "ag-bg", "name": "company-brain", "status": "idle"}));
            }
            Ok(Value::Array(agents))
        }
    }

    #[tokio::test]
    async fn discover_includes_background_agents_so_their_shim_binds_the_host_row() {
        let door = Arc::new(ListingDoor {
            supports_background: true,
            calls: Mutex::new(Vec::new()),
        });
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let conn = PaseoConnector::with_door(bundled_manifest().unwrap(), env, door.clone());

        let ids: Vec<String> = conn
            .discover()
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.native_id.0)
            .collect();
        assert_eq!(ids, ["ag-fg", "ag-bg"]);
        assert_eq!(
            conn.state(&NativeSessionId("ag-bg".into())).await.unwrap(),
            SessionState::Idle,
            "a background agent is a live, ringable session"
        );
        assert!(
            door.calls
                .lock()
                .unwrap()
                .iter()
                .all(|args| args == &LS_ARGS.map(String::from)),
        );
    }

    #[tokio::test]
    async fn older_paseo_without_background_listing_falls_back_once_and_stays_legacy() {
        let door = Arc::new(ListingDoor {
            supports_background: false,
            calls: Mutex::new(Vec::new()),
        });
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let conn = PaseoConnector::with_door(bundled_manifest().unwrap(), env, door.clone());

        let first = conn.discover().await.unwrap();
        assert_eq!(
            first.len(),
            1,
            "legacy listing still discovers foreground agents"
        );
        let second = conn.discover().await.unwrap();
        assert_eq!(second.len(), 1);
        let calls = door.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            [
                LS_ARGS.map(String::from).to_vec(),
                LS_ARGS_LEGACY.map(String::from).to_vec(),
                LS_ARGS_LEGACY.map(String::from).to_vec(),
            ],
            "the rejected flag is tried once, then never again"
        );
    }

    #[tokio::test]
    async fn discover_caches_when_state_unchanged_but_state_is_always_live() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingDoor {
            ls_calls: AtomicUsize,
            status: Mutex<&'static str>,
        }

        #[async_trait]
        impl Door for CountingDoor {
            async fn call(&self, _method: &str, _params: Value) -> Result<Value, DoorError> {
                self.ls_calls.fetch_add(1, Ordering::SeqCst);
                let status = *self.status.lock().unwrap();
                Ok(json!([{"id": "ag-1", "name": "demo", "status": status}]))
            }
        }

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let tmp_path =
            std::env::temp_dir().join(format!("agentchat-paseo-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_path);
        std::fs::create_dir_all(&tmp_path).unwrap();
        let tmp = TempDirGuard(tmp_path);
        std::fs::write(tmp.0.join("paseo.db"), b"v1").unwrap();
        let door = Arc::new(CountingDoor {
            ls_calls: AtomicUsize::new(0),
            status: Mutex::new("idle"),
        });
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let conn = PaseoConnector::with_discover_cache(
            bundled_manifest().unwrap(),
            env,
            door.clone(),
            Some(tmp.0.clone()),
            Duration::from_secs(60),
        );

        let first = conn.discover().await.unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(door.ls_calls.load(Ordering::SeqCst), 1);

        // Unchanged Paseo directory within safety TTL -> cached, zero extra CLI spawns.
        let second = conn.discover().await.unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(door.ls_calls.load(Ordering::SeqCst), 1);

        // Connector::state() MUST ALWAYS query live (never use discover cache).
        *door.status.lock().unwrap() = "busy";
        let st = conn.state(&NativeSessionId("ag-1".into())).await.unwrap();
        assert_eq!(st, SessionState::Busy);
        assert_eq!(door.ls_calls.load(Ordering::SeqCst), 2);

        // Mutating paseo.db invalidates the discover cache immediately.
        std::fs::write(tmp.0.join("paseo.db"), b"v2-longer-payload").unwrap();
        let third = conn.discover().await.unwrap();
        assert_eq!(third[0].state, SessionState::Busy);
        assert_eq!(door.ls_calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn discover_negative_caches_unavailable_paseo_until_state_changes() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct FlakyDoor {
            ls_calls: AtomicUsize,
            running: Mutex<bool>,
        }

        #[async_trait]
        impl Door for FlakyDoor {
            async fn call(&self, _method: &str, _params: Value) -> Result<Value, DoorError> {
                self.ls_calls.fetch_add(1, Ordering::SeqCst);
                if *self.running.lock().unwrap() {
                    Ok(json!([{"id": "ag-1", "name": "demo", "status": "idle"}]))
                } else {
                    Err(DoorError::Rejected {
                        code: 1,
                        message: "paseo daemon not running".into(),
                    })
                }
            }
        }

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let tmp_path = std::env::temp_dir().join(format!(
            "agentchat-paseo-neg-cache-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_path);
        std::fs::create_dir_all(&tmp_path).unwrap();
        let tmp = TempDirGuard(tmp_path);
        let door = Arc::new(FlakyDoor {
            ls_calls: AtomicUsize::new(0),
            running: Mutex::new(false),
        });
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let conn = PaseoConnector::with_discover_cache(
            bundled_manifest().unwrap(),
            env,
            door.clone(),
            Some(tmp.0.clone()),
            Duration::from_secs(60),
        );

        assert!(matches!(
            conn.discover().await,
            Err(ConnectorError::Unavailable(_))
        ));
        assert_eq!(door.ls_calls.load(Ordering::SeqCst), 1);

        // Repeated discover while ~/.paseo is unchanged must NOT re-fork Node.js.
        assert!(matches!(
            conn.discover().await,
            Err(ConnectorError::Unavailable(_))
        ));
        assert_eq!(door.ls_calls.load(Ordering::SeqCst), 1);

        // Once Paseo starts and writes paseo.pid, cache invalidates immediately.
        *door.running.lock().unwrap() = true;
        std::fs::write(tmp.0.join("paseo.pid"), br#"{"pid":12345}"#).unwrap();
        let sessions = conn.discover().await.unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(door.ls_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn resolve_paseo_binary_supports_macos_app_bundle_and_applications_fallback() {
        let root = std::env::temp_dir().join(format!(
            "agentchat-paseo-macos-resolve-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let apps = root.join("Applications");
        let home = root.join("home");
        let macos_bin = apps.join("Paseo.app/Contents/MacOS/Paseo");
        let macos_cli = apps.join("Paseo.app/Contents/Resources/bin/paseo");
        std::fs::create_dir_all(macos_bin.parent().unwrap()).unwrap();
        std::fs::create_dir_all(macos_cli.parent().unwrap()).unwrap();
        std::fs::write(&macos_bin, b"launcher").unwrap();
        std::fs::write(&macos_cli, b"headless").unwrap();

        // 1. Resolved `.app/Contents/MacOS/Paseo` upgrades to `../Resources/bin/paseo`.
        let got_bundle = resolve_paseo_binary_with(
            macos_bin.to_str().unwrap(),
            None,
            Some(&home),
            &root.join("NoApps"),
        );
        assert_eq!(got_bundle, std::fs::canonicalize(&macos_cli).unwrap());

        // 2. Missing from PATH falls back to `/Applications/Paseo.app/Contents/Resources/bin/paseo`.
        let got_sys = resolve_paseo_binary_with("paseo", None, Some(&home), &apps);
        assert_eq!(got_sys, macos_cli);

        // 3. Missing from `/Applications` falls back to `$HOME/Applications/Paseo.app/...`.
        let user_cli = home.join("Applications/Paseo.app/Contents/Resources/bin/paseo");
        std::fs::create_dir_all(user_cli.parent().unwrap()).unwrap();
        std::fs::write(&user_cli, b"user-headless").unwrap();
        let got_user =
            resolve_paseo_binary_with("paseo", None, Some(&home), &root.join("EmptyApps"));
        assert_eq!(got_user, user_cli);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn legacy_paseo_without_queue_falls_back_to_steer_when_idle_and_refuses_busy() {
        use std::sync::Mutex;

        struct LegacyPaseoDoor {
            status: Mutex<&'static str>,
            version: Mutex<&'static str>,
            supports_queue: AtomicBool,
            recorded: Mutex<Vec<Vec<String>>>,
        }

        #[async_trait]
        impl Door for LegacyPaseoDoor {
            async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
                let args: Vec<String> = params["args"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
                if method == "--version" {
                    return Ok(json!({ "version": *self.version.lock().unwrap() }));
                }
                if method == "ls" {
                    return Ok(json!([{
                        "id": "3f487d8d",
                        "title": "company-brain",
                        "status": *self.status.lock().unwrap(),
                        "provider": "antigravity/gemini",
                        "cwd": "/work/company-brain"
                    }]));
                }
                self.recorded.lock().unwrap().push(args.clone());
                if args.get(2).map(String::as_str) == Some("queue")
                    && !self.supports_queue.load(Ordering::Relaxed)
                {
                    return Err(DoorError::Rejected {
                        code: 1,
                        message: "error: option '--behavior <behavior>' argument 'queue' is invalid. Allowed choices are interrupt, steer.".into(),
                    });
                }
                Ok(json!({ "agentId": "3f487d8d", "status": "sent" }))
            }
        }

        let door = Arc::new(LegacyPaseoDoor {
            status: Mutex::new("idle"),
            version: Mutex::new("0.13.2"),
            supports_queue: AtomicBool::new(false),
            recorded: Mutex::new(Vec::new()),
        });
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let conn = PaseoConnector::with_door(bundled_manifest().unwrap(), env, door.clone());
        let id = NativeSessionId("3f487d8d".into());

        // 1. First probe records 0.13.2.
        let p = conn.probe().await.unwrap();
        assert_eq!(p.harness_version.as_deref(), Some("paseo 0.13.2"));

        // 2. First idle wake tries `--behavior queue`, sees 0.13.2 rejection, falls back to `steer`.
        let out = conn
            .ring_doorbell(&id, &doorbell(), RingOptions::default())
            .await
            .unwrap();
        assert!(matches!(out, DeliveryOutcome::Delivered { .. }), "{out:?}");
        {
            let calls = door.recorded.lock().unwrap();
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[0][2], "queue");
            assert_eq!(calls[1][2], "steer");
        }

        // 3. Cached `legacy_no_queue`: next idle wake goes straight to `steer`.
        let out2 = conn
            .ring_doorbell(&id, &doorbell(), RingOptions::default())
            .await
            .unwrap();
        assert!(
            matches!(out2, DeliveryOutcome::Delivered { .. }),
            "{out2:?}"
        );
        assert_eq!(door.recorded.lock().unwrap().len(), 3);
        assert_eq!(door.recorded.lock().unwrap()[2][2], "steer");

        // 4. Busy Antigravity on legacy Paseo MUST be refused (never `steer` -> #469).
        *door.status.lock().unwrap() = "running";
        let busy_out = conn
            .ring_doorbell(&id, &doorbell(), RingOptions::default())
            .await
            .unwrap();
        assert_eq!(
            busy_out,
            DeliveryOutcome::Refused {
                state: SessionState::Busy
            }
        );
        assert_eq!(door.recorded.lock().unwrap().len(), 3);

        // 5. After in-place Paseo upgrade to 0.20.3, `probe()` resets `legacy_no_queue` so busy
        //    Antigravity wakes use `--behavior queue` again!
        *door.version.lock().unwrap() = "0.20.3";
        door.supports_queue.store(true, Ordering::Relaxed);
        let p2 = conn.probe().await.unwrap();
        assert_eq!(p2.harness_version.as_deref(), Some("paseo 0.20.3"));
        let upgraded_out = conn
            .ring_doorbell(&id, &doorbell(), RingOptions::default())
            .await
            .unwrap();
        assert_eq!(upgraded_out, DeliveryOutcome::Queued);
        assert_eq!(door.recorded.lock().unwrap().len(), 4);
        assert_eq!(door.recorded.lock().unwrap()[3][2], "queue");
    }
}
