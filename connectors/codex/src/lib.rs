#![forbid(unsafe_code)]

//! WP-4 Codex agent connector over the `codex app-server` WebSocket control socket / loopback
//! WebSocket AND the socket-free `codex queue` CLI for standalone `--no-daemon` and Windows TUIs.
//!
//! - `thread/loaded/list` + `thread/read` discover non-ephemeral live threads; `turn/start`
//!   carries ONLY the daemon-authored `Doorbell::render()` (verified against Codex `0.175.0`:
//!   atomically starts a new turn when idle AND steers an already-active turn directly without
//!   queuing, while `waitingOnApproval` and `waitingOnUserInput` remain safely refused);
//!   `thread/inject_items` adds non-waking quiet notes; `thread/read` provides read-only context;
//!   `thread/fork {ephemeral: true, excludeTurns: true}` gives a read-only fork.
//! - Invariant I1 (No Hidden Turns): loaded daemon threads with no live attached non-`--no-daemon`
//!   Codex TUI matching their `cwd` are marked detached (`wake_suppressed`) during discovery and
//!   refused at ring time so Codex's ~60 s post-exit retention window never runs an invisible turn.
//! - Standalone `--no-daemon` and native Windows Codex processes (not enclosed by Herdr/Paseo/T3)
//!   whose thread UUID is attested via hook session state or a unique writer lock wake via
//!   `codex queue --disable daemon_auto_start --thread <id> --message <doorbell>` (the only
//!   socket-free CLI delivery subcommand exposed by Codex `0.175.0`; no `codex steer` CLI exists).
//! - Approval prompts for sessions we do not own are NEVER answered (see `door`).

mod door;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorEvent,
    ConnectorFactory, ConnectorManifest, ConnectorRole, ContextExcerpt, DeliveryOutcome,
    DetectedSession, IntegrationPlan, NativeSessionId, ProbeReport, ProcessRef, RingMode,
    RingOptions, RungProbe, SessionContext, SessionState,
};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Map, Value, json};

use crate::door::{
    ControlEndpoint, ControlSocketDoor, Door, DoorError, MultiResolver, QueueCliDoor, Resolver,
    WsUrl,
};

pub const CONNECTOR_ID: &str = "codex";
pub const RUNG_ID: &str = "codex-app-server";
pub const QUEUE_CLI_RUNG_ID: &str = "codex-queue-cli";
/// Metadata key recording the live `codex app-server` PID that spawns `agentchat-mcp` & hooks.
pub const META_SHARED_PARENT_PID: &str = "shared_parent_pid";
/// Metadata key recording the live `codex app-server` start timestamp (PID-reuse guard).
pub const META_SHARED_PARENT_STARTED_AT_MS: &str = "shared_parent_started_at_ms";
/// Optional runtime descriptor (`0600`) inside `state_dir` for authenticated loopback `ws://`.
pub const CODEX_WS_DESCRIPTOR: &str = "codex-ws.json";

const MANIFEST_TOML: &str = include_str!("../connector.toml");
const PID_PREFIX: &str = "pid-";
const QUEUE_PREFIX: &str = "queue-";
const DEFAULT_SOCKET_NAME: &str = "app-server-control/app-server-control.sock";
const DEFAULT_LEGACY_SOCKET_NAME: &str = "app-server-control.sock";
const QUEUE_ADD_RETRY_DELAYS_MS: [u64; 2] = [50, 150];
const HOST_ENV_MARKERS: [&str; 4] = [
    "HC_TERMINAL_ID",
    "HERDR_PANE_ID",
    "PASEO_AGENT_ID",
    "T3CODE_THREAD_ID",
];

/// Compiled capability ceiling (Law L8).
pub const CEILING: [Capability; 8] = [
    Capability::Discover,
    Capability::ReportState,
    Capability::WakeIdle,
    Capability::QueueBehindTurn,
    Capability::NoteNoWake,
    Capability::CorrelateReply,
    Capability::ReadContext,
    Capability::ForkReadOnly,
];

/// A live Codex TUI client process seen by `ProcessInspector`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CodexProcess {
    process: ProcessRef,
    cwd: Option<PathBuf>,
    no_daemon: bool,
    remote_ws: bool,
    program: Option<PathBuf>,
}

/// Maps a `ThreadStatus` to a `SessionState`.
#[must_use]
pub fn map_status(status: &Value) -> SessionState {
    match status.get("type").and_then(Value::as_str) {
        Some("idle") => SessionState::Idle,
        Some("active") => {
            let flags: Vec<&str> = status
                .get("activeFlags")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if flags.contains(&"waitingOnApproval") {
                SessionState::Blocked
            } else if flags.contains(&"waitingOnUserInput") {
                SessionState::HumanDrafting
            } else {
                SessionState::Busy
            }
        }
        _ => SessionState::Unknown,
    }
}

pub struct CodexConnector {
    manifest: ConnectorManifest,
    env: ConnectorEnv,
    door: Arc<dyn Door>,
    queue_cli: Arc<dyn Door>,
    endpoint_probe: Resolver,
    /// Maps each discovered thread ID to the exact `ControlEndpoint` that owned it (CM-41).
    thread_endpoints: Mutex<BTreeMap<String, ControlEndpoint>>,
    /// Maps normalized cwd -> count of non-ephemeral loaded threads seen during last discovery
    /// so `ring_doorbell` refuses ambiguous same-cwd detached threads (CM-05).
    loaded_threads_per_cwd: Mutex<BTreeMap<PathBuf, usize>>,
}

impl core::fmt::Debug for CodexConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CodexConnector").finish_non_exhaustive()
    }
}

fn map_err(e: DoorError) -> ConnectorError {
    match e {
        DoorError::Rejected { code, message } => {
            ConnectorError::Unavailable(format!("app-server error {code}: {message}"))
        }
        DoorError::Timeout | DoorError::Uncertain(_) => ConnectorError::Timeout,
        DoorError::Unreachable(m) => ConnectorError::Unavailable(m),
        DoorError::Drift(m) => ConnectorError::Drift(m),
    }
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn paths_match(a: Option<&Path>, b: Option<&Path>) -> bool {
    match (a, b) {
        (Some(pa), Some(pb)) => pa == pb || canonical_or_raw(pa) == canonical_or_raw(pb),
        (None, None) => true,
        _ => false,
    }
}

fn normalized_basename(raw: &str) -> String {
    let tail = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    tail.trim().trim_end_matches(".exe").to_ascii_lowercase()
}

fn is_codex_basename(base: &str) -> bool {
    matches!(
        base,
        "codex" | "codex-aarch64-apple-darwin" | "codex-x86_64-apple-darwin"
    )
}

fn matches_codex_bin(arg: &str) -> bool {
    if is_codex_basename(&normalized_basename(arg)) {
        return true;
    }
    let norm = arg.replace('\\', "/").to_ascii_lowercase();
    norm.contains("/@openai/codex/")
}

fn is_codex_binary(name: &str, cmdline: &[String]) -> bool {
    let argv0 = cmdline.first().map(String::as_str).unwrap_or_default();
    let lower = normalized_basename(name);
    let argv0_base = normalized_basename(argv0);
    if is_codex_basename(&lower) || matches_codex_bin(argv0) {
        return true;
    }
    if matches!(lower.as_str(), "node" | "bun" | "deno")
        || matches!(argv0_base.as_str(), "node" | "bun" | "deno")
    {
        return cmdline.iter().skip(1).take(3).any(|a| matches_codex_bin(a));
    }
    false
}

fn is_codex_client_process(name: &str, cmdline: &[String]) -> bool {
    if !is_codex_binary(name, cmdline) {
        return false;
    }
    let is_helper = cmdline
        .iter()
        .any(|a| matches!(a.as_str(), "app-server" | "queue"));
    !is_helper
}

fn is_codex_app_server_process(name: &str, cmdline: &[String]) -> bool {
    if !is_codex_binary(name, cmdline) {
        return false;
    }
    if !cmdline.iter().any(|a| a == "app-server") {
        return false;
    }
    let is_aux = cmdline.iter().any(|a| {
        matches!(
            a.as_str(),
            "pid-update-loop" | "generate-json-schema" | "generate-ts" | "proxy"
        )
    }) || cmdline.windows(2).any(|w| {
        w[0] == "daemon" && matches!(w[1].as_str(), "stop" | "version" | "restart" | "update")
    });
    !is_aux
}

fn is_transient_queue_error(code: i64, message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    (code == -32_603
        && (lower.contains("begin_with")
            || lower.contains("transaction depth")
            || lower.contains("queue storage")))
        || lower.contains("database is locked")
}

fn is_valid_thread_token(raw: &str) -> bool {
    let len = raw.len();
    (8..=128).contains(&len)
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn process_codex_home(env: &ConnectorEnv, process: ProcessRef) -> Option<PathBuf> {
    let vars = env
        .processes
        .env_vars(process.pid, &["CODEX_HOME", "HOME", "USERPROFILE"]);
    let get = |k: &str| {
        vars.iter()
            .find(|(n, v)| n == k && !v.is_empty())
            .map(|(_, v)| PathBuf::from(v.as_str()))
    };
    get("CODEX_HOME")
        .or_else(|| get("HOME").map(|h| h.join(".codex")))
        .or_else(|| get("USERPROFILE").map(|h| h.join(".codex")))
}

fn explicit_env_codex_home() -> Option<PathBuf> {
    std::env::var("CODEX_HOME")
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn env_codex_home() -> Option<PathBuf> {
    explicit_env_codex_home()
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".codex"))
        })
        .or_else(|| {
            std::env::var("USERPROFILE")
                .ok()
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".codex"))
        })
}

fn existing_socket_in_dir(dir: &Path, socket_name: &str, legacy_name: &str) -> Option<String> {
    let primary = dir.join(socket_name);
    if primary.exists() {
        return Some(canonical_or_raw(&primary).to_string_lossy().into_owned());
    }
    let legacy = dir.join(legacy_name);
    if legacy.exists() {
        return Some(canonical_or_raw(&legacy).to_string_lossy().into_owned());
    }
    None
}

fn resolve_socket_in_dir(dir: &Path, socket_name: &str, legacy_name: &str) -> String {
    existing_socket_in_dir(dir, socket_name, legacy_name)
        .unwrap_or_else(|| dir.join(socket_name).to_string_lossy().into_owned())
}

fn read_bearer_file(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Reads an optional `<state_dir>/codex-ws.json` descriptor for authenticated loopback `ws://`.
fn load_ws_descriptor(env: &ConnectorEnv) -> Option<ControlEndpoint> {
    let raw = std::fs::read_to_string(env.state_dir.join(CODEX_WS_DESCRIPTOR)).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    if let Some(pid_raw) = val.get("pid").and_then(Value::as_u64) {
        let target_pid = u32::try_from(pid_raw).ok()?;
        let started_opt = val.get("started_at_ms").and_then(Value::as_u64);
        let pid = serde_json::from_value(json!(target_pid)).ok()?;
        let live = env
            .processes
            .info(pid)
            .is_some_and(|info| started_opt.is_none_or(|s| info.started_at_ms == s));
        if !live {
            return None;
        }
    }
    let ws_url_raw = val.get("ws_url").and_then(Value::as_str)?;
    let url = WsUrl::parse(ws_url_raw).ok()?;
    let bearer = val
        .get("token_file")
        .and_then(Value::as_str)
        .map(Path::new)
        .and_then(read_bearer_file)
        .or_else(|| {
            val.get("token")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
    Some(ControlEndpoint::LoopbackWs { url, bearer })
}

/// Reads a kernel-attested Codex hook session mapping written by `ConnectorHost` for one live
/// standalone `--no-daemon` / Windows `codex` process.
fn read_attested_hook_thread(state_dir: &Path, process: ProcessRef) -> Option<String> {
    let path = state_dir
        .join("codex")
        .join("sessions")
        .join(format!("{}-{}.json", process.pid.0, process.started_at_ms));
    let raw = std::fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let recorded_pid = val.get("pid").and_then(Value::as_u64)?;
    let recorded_started = val.get("started_at_ms").and_then(Value::as_u64)?;
    if recorded_pid != u64::from(process.pid.0) || recorded_started != process.started_at_ms {
        return None;
    }
    let tid = val.get("thread_id").and_then(Value::as_str)?;
    is_valid_thread_token(tid).then(|| tid.to_string())
}

/// If `<codex_home>/thread-writer-locks/` holds exactly ONE regular, actively locked
/// `<uuid>.lock` file (verified by non-blocking lock probe returning `WouldBlock` so stale
/// leftover files from exited processes are rejected), returns that `<uuid>`.
fn unique_writer_lock_thread(codex_home: &Path) -> Option<String> {
    let dir = codex_home.join("thread-writer-locks");
    let entries = std::fs::read_dir(dir).ok()?;
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        let Some(stem) = name_str.strip_suffix(".lock") else {
            continue;
        };
        if !is_valid_thread_token(stem) {
            continue;
        }
        // Only treat the lock file as live proof if an OS file lock is actively held on it;
        // an unlocked leftover file is stale and must be ignored (CM-42).
        let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
        else {
            continue;
        };
        match file.try_lock() {
            Ok(()) => {
                let _ = file.unlock();
                continue;
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                found.push(stem.to_string());
                if found.len() > 1 {
                    return None;
                }
            }
            Err(std::fs::TryLockError::Error(_)) => continue,
        }
    }
    (found.len() == 1).then(|| found.remove(0))
}

fn has_enclosing_host_marker(env: &ConnectorEnv, process: ProcessRef) -> bool {
    if env
        .processes
        .env_vars(process.pid, &HOST_ENV_MARKERS)
        .iter()
        .any(|(_, v)| !v.is_empty())
    {
        return true;
    }
    env.processes
        .ancestry(process.pid)
        .iter()
        .skip(1)
        .any(|ancestor| {
            env.processes
                .env_vars(ancestor.pid, &HOST_ENV_MARKERS)
                .iter()
                .any(|(_, v)| !v.is_empty())
        })
}

impl CodexConnector {
    fn with_doors(
        manifest: ConnectorManifest,
        env: ConnectorEnv,
        door: Arc<dyn Door>,
        queue_cli: Arc<dyn Door>,
        endpoint_probe: Resolver,
    ) -> Self {
        Self {
            manifest,
            env,
            door,
            queue_cli,
            endpoint_probe,
            thread_endpoints: Mutex::new(BTreeMap::new()),
            loaded_threads_per_cwd: Mutex::new(BTreeMap::new()),
        }
    }

    #[cfg(test)]
    fn with_door(manifest: ConnectorManifest, env: ConnectorEnv, door: Arc<dyn Door>) -> Self {
        let queue_cli = Arc::new(QueueCliDoor {
            env: env.clone(),
            timeout_ms: 8_000,
        });
        let probe = resolver(&env, &manifest);
        Self::with_doors(manifest, env, door, queue_cli, probe)
    }

    fn has_loopback_ws_endpoint(&self) -> bool {
        matches!(
            (self.endpoint_probe)(),
            Some(ControlEndpoint::LoopbackWs { .. })
        )
    }

    /// Control-socket / loopback-WS rung usable on this platform & manifest?
    fn socket_rung(&self) -> bool {
        self.manifest.rungs.iter().any(|r| r.id == RUNG_ID)
            && (self.env.platform.supports_codex_control_socket || self.has_loopback_ws_endpoint())
    }

    /// Socket-free `codex queue` CLI rung usable on this manifest?
    fn queue_cli_rung(&self) -> bool {
        self.manifest
            .rungs
            .iter()
            .any(|r| r.id == QUEUE_CLI_RUNG_ID)
    }

    fn require_socket(&self, session: &NativeSessionId) -> Result<(), ConnectorError> {
        if !self.socket_rung() {
            return Err(ConnectorError::Unavailable(
                "codex control socket unavailable on this platform or disabled".to_string(),
            ));
        }
        if session.0.starts_with(PID_PREFIX) || session.0.starts_with(QUEUE_PREFIX) {
            return Err(ConnectorError::Unavailable(
                "codex session has no control-socket thread; socket rung suppressed".to_string(),
            ));
        }
        Ok(())
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, ConnectorError> {
        self.door.call(method, params).await.map_err(map_err)
    }

    async fn call_for_thread(
        &self,
        thread_id: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, DoorError> {
        let bound = self
            .thread_endpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(thread_id)
            .cloned();
        if let Some(ep) = bound {
            self.door.call_endpoint(&ep, method, params).await
        } else {
            self.door.call(method, params).await
        }
    }

    fn list_codex_procs_and_servers(&self) -> (usize, Vec<CodexProcess>, Vec<ProcessRef>) {
        let all = self.env.processes.list_processes();
        let total = all.len();
        let clients = all
            .iter()
            .filter(|p| is_codex_client_process(&p.name, &p.cmdline))
            .map(|p| CodexProcess {
                process: ProcessRef {
                    pid: p.pid,
                    started_at_ms: p.started_at_ms,
                },
                cwd: p.cwd.clone(),
                no_daemon: p.cmdline.iter().any(|a| a == "--no-daemon"),
                remote_ws: p
                    .cmdline
                    .iter()
                    .any(|a| a == "--remote" || a.starts_with("--remote=")),
                program: p.exe.clone().or_else(|| {
                    p.cmdline
                        .first()
                        .filter(|a| matches_codex_bin(a))
                        .map(PathBuf::from)
                }),
            })
            .collect();
        let servers = all
            .iter()
            .filter(|p| is_codex_app_server_process(&p.name, &p.cmdline))
            .map(|p| ProcessRef {
                pid: p.pid,
                started_at_ms: p.started_at_ms,
            })
            .collect();
        (total, clients, servers)
    }

    fn codex_processes(&self) -> Vec<CodexProcess> {
        self.list_codex_procs_and_servers().1
    }

    /// Resolves the attested live thread UUID for an unmatched standalone `--no-daemon` or Windows
    /// Codex process, returning `None` for host-enclosed processes (Herdr/Paseo/T3) or ambiguous
    /// multi-process homes.
    fn attested_standalone_thread(
        &self,
        proc: &CodexProcess,
        unmatched_standalone_count_for_home: usize,
    ) -> Option<(String, Option<PathBuf>)> {
        if has_enclosing_host_marker(&self.env, proc.process) {
            return None;
        }
        let home = process_codex_home(&self.env, proc.process);
        if let Some(tid) = read_attested_hook_thread(&self.env.state_dir, proc.process) {
            return Some((tid, home));
        }
        if unmatched_standalone_count_for_home == 1
            && let Some(dir) = home.as_deref()
            && let Some(tid) = unique_writer_lock_thread(dir)
        {
            return Some((tid, home));
        }
        None
    }

    /// Finds the live standalone Codex process currently owning `queue-<thread_id>` (I1 guard).
    fn find_live_queue_owner(&self, thread_id: &str) -> Option<(CodexProcess, Option<PathBuf>)> {
        let procs = self.codex_processes();
        let standalone: Vec<&CodexProcess> = procs
            .iter()
            .filter(|p| p.no_daemon || !self.socket_rung())
            .collect();
        for p in &standalone {
            if let Some(tid) = read_attested_hook_thread(&self.env.state_dir, p.process)
                && tid == thread_id
            {
                let home = process_codex_home(&self.env, p.process);
                return Some(((*p).clone(), home));
            }
        }
        for p in &standalone {
            // Never fall back to a writer-lock filename when a conflicting attested hook mapping
            // already binds this process to a different thread (CM-42).
            if read_attested_hook_thread(&self.env.state_dir, p.process).is_some() {
                continue;
            }
            let home = process_codex_home(&self.env, p.process);
            let same_home_count = standalone
                .iter()
                .filter(|other| {
                    let other_home = process_codex_home(&self.env, other.process);
                    paths_match(home.as_deref(), other_home.as_deref())
                })
                .count();
            if same_home_count == 1
                && let Some(dir) = home.as_deref()
                && unique_writer_lock_thread(dir).as_deref() == Some(thread_id)
            {
                return Some(((*p).clone(), home));
            }
        }
        None
    }

    async fn read_thread(&self, id: &str, include_turns: bool) -> Result<Value, ConnectorError> {
        let r = self
            .call_for_thread(
                id,
                "thread/read",
                json!({ "threadId": id, "includeTurns": include_turns }),
            )
            .await
            .map_err(map_err)?;
        let thread = r.get("thread").cloned().ok_or_else(|| {
            ConnectorError::Drift("thread/read result lacks `thread`".to_string())
        })?;
        if thread.get("id").and_then(Value::as_str).is_none() {
            return Err(ConnectorError::Drift("thread without `id`".to_string()));
        }
        Ok(thread)
    }

    async fn read_thread_on(
        &self,
        endpoint: Option<&ControlEndpoint>,
        id: &str,
        include_turns: bool,
    ) -> Result<Value, ConnectorError> {
        let params = json!({ "threadId": id, "includeTurns": include_turns });
        let r = match endpoint {
            Some(ep) => self
                .door
                .call_endpoint(ep, "thread/read", params)
                .await
                .map_err(map_err)?,
            None => self.call("thread/read", params).await?,
        };
        let thread = r.get("thread").cloned().ok_or_else(|| {
            ConnectorError::Drift("thread/read result lacks `thread`".to_string())
        })?;
        if thread.get("id").and_then(Value::as_str).is_none() {
            return Err(ConnectorError::Drift("thread without `id`".to_string()));
        }
        Ok(thread)
    }

    async fn list_loaded_thread_ids(
        &self,
        endpoint: Option<&ControlEndpoint>,
    ) -> Result<Vec<String>, ConnectorError> {
        const MAX_PAGES: usize = 50;
        const MAX_THREADS: usize = 500;
        let mut cursor: Option<String> = None;
        let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
        let mut seen_ids: BTreeSet<String> = BTreeSet::new();
        let mut out: Vec<String> = Vec::new();
        for _ in 0..MAX_PAGES {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let r = match endpoint {
                Some(ep) => self
                    .door
                    .call_endpoint(ep, "thread/loaded/list", params)
                    .await
                    .map_err(map_err)?,
                None => self.call("thread/loaded/list", params).await?,
            };
            let ids = r.get("data").and_then(Value::as_array).ok_or_else(|| {
                ConnectorError::Drift("thread/loaded/list lacks `data`".to_string())
            })?;
            for id in ids.iter().filter_map(Value::as_str) {
                if seen_ids.insert(id.to_string()) {
                    out.push(id.to_string());
                    if out.len() >= MAX_THREADS {
                        return Ok(out);
                    }
                }
            }
            let next = r
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty());
            match next {
                Some(c) if seen_cursors.insert(c.to_string()) => {
                    cursor = Some(c.to_string());
                }
                _ => break,
            }
        }
        Ok(out)
    }

    async fn ring_queue_cli(
        &self,
        thread_id: &str,
        doorbell: &Doorbell,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        if !self.queue_cli_rung() {
            return Err(ConnectorError::Unavailable(
                "codex-queue-cli rung disabled".to_string(),
            ));
        }
        if !is_valid_thread_token(thread_id) {
            return Err(ConnectorError::SessionNotFound(thread_id.to_string()));
        }
        // Invariant I1: confirm the owning standalone TUI process is still alive before enqueueing.
        let Some((owner, codex_home)) = self.find_live_queue_owner(thread_id) else {
            return Ok(DeliveryOutcome::Refused {
                state: SessionState::Unknown,
            });
        };
        let mut params = Map::new();
        params.insert("threadId".to_string(), json!(thread_id));
        params.insert("message".to_string(), json!(doorbell.render()));
        if let Some(home) = codex_home {
            params.insert(
                "codexHome".to_string(),
                json!(home.to_string_lossy().into_owned()),
            );
        }
        if let Some(program) = owner.program {
            params.insert(
                "program".to_string(),
                json!(program.to_string_lossy().into_owned()),
            );
        }
        let payload = Value::Object(params);
        let mut attempt = 0usize;
        loop {
            match self.queue_cli.call("codex.queue", payload.clone()).await {
                Ok(_) => return Ok(DeliveryOutcome::Queued),
                Err(DoorError::Timeout) => return Ok(DeliveryOutcome::Uncertain),
                Err(DoorError::Rejected { code, message })
                    if attempt < QUEUE_ADD_RETRY_DELAYS_MS.len()
                        && is_transient_queue_error(code, &message) =>
                {
                    let delay = QUEUE_ADD_RETRY_DELAYS_MS[attempt];
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                Err(e) => return Err(map_err(e)),
            }
        }
    }

    pub(crate) async fn ring_doorbell(
        &self,
        session: &NativeSessionId,
        doorbell: &Doorbell,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        if let Some(thread_id) = session.0.strip_prefix(QUEUE_PREFIX) {
            // The standalone queue CLI cannot see whether the thread is mid-turn, so an
            // `IdleOnly` wake is not owed (#469).
            if options.mode == RingMode::IdleOnly {
                return Ok(DeliveryOutcome::Refused {
                    state: SessionState::Unknown,
                });
            }
            return self.ring_queue_cli(thread_id, doorbell).await;
        }
        self.require_socket(session)?;
        let thread = self.read_thread(&session.0, false).await?;
        if thread.get("ephemeral").and_then(Value::as_bool) == Some(true) {
            return Ok(DeliveryOutcome::Refused {
                state: SessionState::Unknown,
            });
        }
        let state = thread
            .get("status")
            .map_or(SessionState::Unknown, map_status);
        match state {
            SessionState::Blocked | SessionState::HumanDrafting | SessionState::Unknown => {
                // Never touch a pending approval, active user-input prompt, or unknown state.
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Busy if options.mode == RingMode::IdleOnly => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            SessionState::Idle | SessionState::Busy => {}
        }
        // Invariant I1 (No Hidden Turns): when OS process telemetry is present, require positive
        // live TUI attachment evidence for this thread: either an attested hook mapping for this
        // exact thread, OR a matching `thread_cwd` whose live non-`--no-daemon` TUI count is at
        // least the number of loaded non-ephemeral threads in that cwd (rejecting ambiguous
        // surviving-TUI guesses after one of two same-cwd windows closes, CM-05).
        let (total_procs, client_procs, _) = self.list_codex_procs_and_servers();
        if total_procs > 0 {
            let attested = client_procs.iter().any(|p| {
                !p.no_daemon
                    && read_attested_hook_thread(&self.env.state_dir, p.process).as_deref()
                        == Some(session.0.as_str())
            });
            if !attested {
                let Some(thread_cwd) = thread.get("cwd").and_then(Value::as_str).map(PathBuf::from)
                else {
                    return Ok(DeliveryOutcome::Refused {
                        state: SessionState::Unknown,
                    });
                };
                let matching_tuis = client_procs
                    .iter()
                    .filter(|p| {
                        !p.no_daemon && paths_match(p.cwd.as_deref(), Some(thread_cwd.as_path()))
                    })
                    .count();
                let canon_cwd = canonical_or_raw(&thread_cwd);
                let loaded_in_cwd = self
                    .loaded_threads_per_cwd
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&canon_cwd)
                    .copied()
                    .unwrap_or(1);
                if matching_tuis == 0 || loaded_in_cwd > matching_tuis {
                    return Ok(DeliveryOutcome::Refused {
                        state: SessionState::Unknown,
                    });
                }
            }
        }

        // Primary wake/steer RPC: verified against `codex 0.175.0`, `turn/start` starts a new turn
        // when idle AND steers an already-active turn directly (zero queuing, zero `expectedTurnId`
        // race, and never overrides `approvalPolicy`, `sandboxPolicy`, or `model`).
        let start_params = json!({
            "threadId": session.0,
            "input": [{ "type": "text", "text": doorbell.render(), "text_elements": [] }],
        });
        match self
            .call_for_thread(&session.0, "turn/start", start_params)
            .await
        {
            Ok(r) => Ok(match r.pointer("/turn/id").and_then(Value::as_str) {
                Some(id) => DeliveryOutcome::Delivered {
                    native_turn: Some(id.to_string()),
                },
                None => DeliveryOutcome::Uncertain,
            }),
            Err(DoorError::Timeout | DoorError::Uncertain(_)) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => Err(map_err(e)),
        }
    }

    pub(crate) async fn note_plain(
        &self,
        session: &NativeSessionId,
        note: &QuietNote,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require_socket(session)?;
        let params = json!({
            "threadId": session.0,
            "items": [{
                "type": "message",
                "role": "user",
                "content": [{ "type": "input_text", "text": note.render() }],
            }],
        });
        match self
            .call_for_thread(&session.0, "thread/inject_items", params)
            .await
        {
            Ok(_) => Ok(DeliveryOutcome::Queued),
            Err(DoorError::Timeout | DoorError::Uncertain(_)) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => Err(map_err(e)),
        }
    }

    /// Native ephemeral read-only fork for Mode 2 side-helpers.
    pub async fn fork_read_only(
        &self,
        session: &NativeSessionId,
    ) -> Result<NativeSessionId, ConnectorError> {
        self.require_socket(session)?;
        let r = self
            .call_for_thread(
                &session.0,
                "thread/fork",
                json!({ "threadId": session.0, "ephemeral": true, "excludeTurns": true }),
            )
            .await
            .map_err(map_err)?;
        r.pointer("/thread/id")
            .and_then(Value::as_str)
            .map(|id| NativeSessionId(id.to_string()))
            .ok_or_else(|| ConnectorError::Drift("thread/fork result lacks thread.id".to_string()))
    }
}

fn collect_text(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if k == "text" {
                    if let Some(s) = val.as_str() {
                        out.push(s.to_string());
                    }
                } else {
                    collect_text(val, out);
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|i| collect_text(i, out)),
        _ => {}
    }
}

#[async_trait]
impl Connector for CodexConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        CEILING.into_iter().collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let procs = self.codex_processes();
        let all_no_daemon = !procs.is_empty() && procs.iter().all(|p| p.no_daemon);
        let (socket_avail, socket_detail) = if !self.socket_rung() {
            (
                false,
                Some("platform lacks a codex control socket or loopback ws endpoint".to_string()),
            )
        } else if all_no_daemon {
            (
                false,
                Some(
                    "all live codex processes run with --no-daemon; socket rung suppressed"
                        .to_string(),
                ),
            )
        } else {
            match self.call("thread/loaded/list", json!({})).await {
                Ok(r) if r.get("data").is_some_and(Value::is_array) => (true, None),
                Ok(_) => (false, Some("thread/loaded/list shape drift".to_string())),
                Err(e) => (false, Some(e.to_string())),
            }
        };
        let has_queue_owner = self.queue_cli_rung()
            && procs.iter().any(|p| {
                (p.no_daemon || !self.socket_rung())
                    && self.attested_standalone_thread(p, 1).is_some()
            });
        let rungs = self
            .manifest
            .rungs
            .iter()
            .map(|r| {
                if r.id == RUNG_ID {
                    RungProbe {
                        rung_id: r.id.clone(),
                        available: socket_avail,
                        detail: socket_detail.clone(),
                    }
                } else if r.id == QUEUE_CLI_RUNG_ID {
                    RungProbe {
                        rung_id: r.id.clone(),
                        available: has_queue_owner,
                        detail: (!has_queue_owner).then(|| {
                            "no attested standalone --no-daemon codex session".to_string()
                        }),
                    }
                } else {
                    RungProbe {
                        rung_id: r.id.clone(),
                        available: false,
                        detail: None,
                    }
                }
            })
            .collect();
        Ok(ProbeReport {
            connector_id: CONNECTOR_ID.to_string(),
            harness_version: None,
            available: socket_avail || has_queue_owner,
            rungs,
        })
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        let (total_procs, procs, app_servers) = self.list_codex_procs_and_servers();
        let mut matched: BTreeSet<u32> = BTreeSet::new();
        let mut out = Vec::new();
        let all_no_daemon = !procs.is_empty() && procs.iter().all(|p| p.no_daemon);

        if self.socket_rung() && !all_no_daemon {
            let candidates = self.door.candidate_endpoints();
            let endpoints_to_query: Vec<Option<ControlEndpoint>> = if candidates.is_empty() {
                vec![None]
            } else {
                candidates.into_iter().map(Some).collect()
            };
            let mut threads: Vec<(usize, String, Value, Option<ControlEndpoint>)> = Vec::new();
            let mut new_thread_endpoints: BTreeMap<String, ControlEndpoint> = BTreeMap::new();
            let mut seq_idx = 0usize;
            let mut any_ok = false;
            for ep in &endpoints_to_query {
                match self.list_loaded_thread_ids(ep.as_ref()).await {
                    Ok(ids) => {
                        any_ok = true;
                        for id in ids {
                            match self.read_thread_on(ep.as_ref(), &id, false).await {
                                Ok(thread) => {
                                    if thread.get("ephemeral").and_then(Value::as_bool)
                                        == Some(true)
                                    {
                                        continue;
                                    }
                                    if let Some(bound_ep) = ep {
                                        new_thread_endpoints.insert(id.clone(), bound_ep.clone());
                                    }
                                    threads.push((seq_idx, id, thread, ep.clone()));
                                    seq_idx += 1;
                                }
                                Err(ConnectorError::Drift(m)) => {
                                    return Err(ConnectorError::Drift(m));
                                }
                                Err(_) => {
                                    // Thread vanished between list and read; skip without hiding
                                    // remaining healthy sessions (CM-85).
                                    continue;
                                }
                            }
                        }
                    }
                    Err(ConnectorError::Drift(m)) => return Err(ConnectorError::Drift(m)),
                    Err(_) => {}
                }
            }
            if any_ok {
                *self
                    .thread_endpoints
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = new_thread_endpoints;
            }
            // Count non-ephemeral loaded threads per canonical cwd so we never guess which
            // thread owns a surviving TUI after another same-cwd TUI closes (CM-05).
            let mut loaded_per_cwd: BTreeMap<PathBuf, usize> = BTreeMap::new();
            for (_, _, thread, _) in &threads {
                if let Some(c) = thread.get("cwd").and_then(Value::as_str) {
                    *loaded_per_cwd
                        .entry(canonical_or_raw(Path::new(c)))
                        .or_insert(0) += 1;
                }
            }
            *self
                .loaded_threads_per_cwd
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = loaded_per_cwd.clone();

            threads.sort_by(|(ia, _, ta, _), (ib, _, tb, _)| {
                let ua = ta.get("updatedAt").and_then(Value::as_u64).unwrap_or(0);
                let ub = tb.get("updatedAt").and_then(Value::as_u64).unwrap_or(0);
                ub.cmp(&ua).then_with(|| ia.cmp(ib))
            });

            for (_, id, thread, _ep) in threads {
                let cwd = thread.get("cwd").and_then(Value::as_str).map(PathBuf::from);
                // 1. Prefer an exact attested hook mapping `(pid, started_at_ms) -> thread_id`.
                let attested_proc = procs.iter().find(|p| {
                    !p.no_daemon
                        && !matched.contains(&p.process.pid.0)
                        && read_attested_hook_thread(&self.env.state_dir, p.process).as_deref()
                            == Some(id.as_str())
                });
                // 2. Otherwise match a live TUI in the same cwd ONLY when that cwd is not
                //    over-subscribed (loaded threads <= live TUIs in cwd, preventing detached
                //    threads from stealing a surviving sibling TUI's process).
                let matched_proc = attested_proc.or_else(|| {
                    let dir = cwd.as_deref()?;
                    let canon = canonical_or_raw(dir);
                    let loaded_count = loaded_per_cwd.get(&canon).copied().unwrap_or(0);
                    let live_in_cwd = procs
                        .iter()
                        .filter(|p| !p.no_daemon && paths_match(p.cwd.as_deref(), Some(dir)))
                        .count();
                    if loaded_count > live_in_cwd {
                        return None;
                    }
                    procs.iter().find(|p| {
                        !p.no_daemon
                            && paths_match(p.cwd.as_deref(), Some(dir))
                            && !matched.contains(&p.process.pid.0)
                    })
                });
                let process = matched_proc.map(|p| p.process);
                if let Some(p) = process {
                    matched.insert(p.pid.0);
                }
                let mut metadata = Map::new();
                metadata.insert("thread_id".to_string(), json!(id));

                // Match this thread's `codex app-server` parent (which spawns `agentchat-mcp`
                // and hooks in daemon mode) so `SessionGraph` merges them onto one endpoint.
                let tui_home = process.and_then(|p| process_codex_home(&self.env, p));
                if let Some(ref home) = tui_home {
                    metadata.insert(
                        "codex_home".to_string(),
                        json!(home.to_string_lossy().into_owned()),
                    );
                }
                let shared_parent = app_servers
                    .iter()
                    .copied()
                    .find(|srv| {
                        let srv_home = process_codex_home(&self.env, *srv);
                        match (tui_home.as_deref(), srv_home.as_deref()) {
                            (Some(a), Some(b)) => paths_match(Some(a), Some(b)),
                            _ => app_servers.len() == 1,
                        }
                    })
                    .or_else(|| (app_servers.len() == 1).then(|| app_servers[0]));
                if let Some(srv) = shared_parent {
                    metadata.insert(META_SHARED_PARENT_PID.to_string(), json!(srv.pid.0));
                    metadata.insert(
                        META_SHARED_PARENT_STARTED_AT_MS.to_string(),
                        json!(srv.started_at_ms),
                    );
                }

                // Invariant I1: if real OS processes exist and no live TUI process matched
                // this loaded thread, mark it detached so we never wake a headless thread.
                if process.is_none() && total_procs > 0 {
                    metadata.insert("wake_suppressed".to_string(), json!(true));
                    metadata.insert("detached".to_string(), json!(true));
                }

                out.push(DetectedSession {
                    native_id: NativeSessionId(id.clone()),
                    title: thread
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            thread
                                .get("preview")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                        })
                        .unwrap_or(&id)
                        .to_string(),
                    connector_id: CONNECTOR_ID.to_string(),
                    role: ConnectorRole::Agent,
                    state: thread
                        .get("status")
                        .map_or(SessionState::Unknown, map_status),
                    process,
                    cwd,
                    repo_root: None,
                    harness_version: thread
                        .get("cliVersion")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    metadata,
                });
            }
        }

        // Unmatched Codex TUI processes (`--no-daemon`, Windows without WS, or blank startup).
        let unmatched: Vec<&CodexProcess> = procs
            .iter()
            .filter(|p| !matched.contains(&p.process.pid.0))
            .collect();
        for p in &unmatched {
            let p_home = process_codex_home(&self.env, p.process);
            let same_home_count = unmatched
                .iter()
                .filter(|other| {
                    let other_home = process_codex_home(&self.env, other.process);
                    paths_match(p_home.as_deref(), other_home.as_deref())
                })
                .count();

            if self.queue_cli_rung()
                && (p.no_daemon || !self.socket_rung())
                && let Some((thread_id, home)) = self.attested_standalone_thread(p, same_home_count)
            {
                let mut metadata = Map::new();
                metadata.insert("thread_id".to_string(), json!(thread_id));
                metadata.insert("queue_cli_only".to_string(), json!(true));
                metadata.insert("no_daemon".to_string(), json!(p.no_daemon));
                if let Some(dir) = home {
                    metadata.insert(
                        "codex_home".to_string(),
                        json!(dir.to_string_lossy().into_owned()),
                    );
                }
                let title = p
                    .cwd
                    .as_deref()
                    .and_then(Path::file_name)
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Codex")
                    .to_string();
                out.push(DetectedSession {
                    native_id: NativeSessionId(format!("{QUEUE_PREFIX}{thread_id}")),
                    title,
                    connector_id: CONNECTOR_ID.to_string(),
                    role: ConnectorRole::Agent,
                    state: SessionState::Idle,
                    process: Some(p.process),
                    cwd: p.cwd.clone(),
                    repo_root: None,
                    harness_version: None,
                    metadata,
                });
                continue;
            }

            let mut metadata = Map::new();
            metadata.insert("wake_suppressed".to_string(), json!(true));
            metadata.insert("no_daemon".to_string(), json!(p.no_daemon));
            out.push(DetectedSession {
                native_id: NativeSessionId(format!(
                    "{PID_PREFIX}{}-{}",
                    p.process.pid.0, p.process.started_at_ms
                )),
                title: "Codex".to_string(),
                connector_id: CONNECTOR_ID.to_string(),
                role: ConnectorRole::Agent,
                state: SessionState::Unknown,
                process: Some(p.process),
                cwd: p.cwd.clone(),
                repo_root: None,
                harness_version: None,
                metadata,
            });
        }
        Ok(out)
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        if let Some(thread_id) = session.0.strip_prefix(QUEUE_PREFIX) {
            return Ok(if self.find_live_queue_owner(thread_id).is_some() {
                SessionState::Idle
            } else {
                SessionState::Unknown
            });
        }
        if session.0.starts_with(PID_PREFIX) || !self.socket_rung() {
            return Ok(SessionState::Unknown);
        }
        let thread = self.read_thread(&session.0, false).await?;
        Ok(thread
            .get("status")
            .map_or(SessionState::Unknown, map_status))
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
        self.require_socket(session)?;
        let thread = self.read_thread(&session.0, true).await?;
        let mut texts = Vec::new();
        collect_text(thread.get("turns").unwrap_or(&Value::Null), &mut texts);
        let joined = texts.join("\n");
        let truncated = joined.len() > max_bytes;
        let mut start = joined.len().saturating_sub(max_bytes);
        while !joined.is_char_boundary(start) {
            start += 1;
        }
        Ok(SessionContext {
            excerpts: vec![ContextExcerpt {
                source: format!("codex:{}", session.0),
                content: joined[start..].to_string(),
            }],
            truncated,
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

/// Parses the bundled `connector.toml`.
pub fn bundled_manifest() -> Result<ConnectorManifest, ConnectorError> {
    toml::from_str(MANIFEST_TOML).map_err(|e| ConnectorError::InvalidManifest(e.to_string()))
}

fn fallback_manifest() -> ConnectorManifest {
    ConnectorManifest {
        schema: agentchat_connector_api::CONNECTOR_MANIFEST_SCHEMA,
        id: CONNECTOR_ID.to_string(),
        name: "Codex".to_string(),
        version: semver::Version::new(0, 2, 0),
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
            "codex manifest exceeds ceiling".to_string(),
        ));
    }
    Ok(())
}

/// Resolves the active Codex control endpoint:
/// 1. Explicit `params.control_socket` (either `ws://127.0.0.1:...` or a local socket path).
/// 2. Runtime loopback WS descriptor `<state_dir>/codex-ws.json` (for Windows / `--remote`).
/// 3. When `supports_codex_control_socket`: `<CODEX_HOME | HOME/.codex>/<params.socket_name>`
///    (falling back to `params.legacy_socket_name`), canonicalized when present on disk so
///    symlinked daemon sockets stay below `SUN_LEN`.
fn resolver(env: &ConnectorEnv, manifest: &ConnectorManifest) -> Resolver {
    let explicit = manifest
        .params
        .get("control_socket")
        .and_then(Value::as_str)
        .map(str::to_string);
    let explicit_token_file = manifest
        .params
        .get("ws_token_file")
        .and_then(Value::as_str)
        .map(PathBuf::from);
    let socket_name = manifest
        .params
        .get("socket_name")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_SOCKET_NAME)
        .to_string();
    let legacy_socket_name = manifest
        .params
        .get("legacy_socket_name")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_LEGACY_SOCKET_NAME)
        .to_string();
    let env_clone = env.clone();
    Arc::new(move || {
        if let Some(e) = &explicit {
            if e.starts_with("ws://") {
                let url = WsUrl::parse(e).ok()?;
                let bearer = explicit_token_file.as_deref().and_then(read_bearer_file);
                return Some(ControlEndpoint::LoopbackWs { url, bearer });
            }
            let p = Path::new(e);
            let resolved = if p.exists() {
                canonical_or_raw(p).to_string_lossy().into_owned()
            } else {
                e.clone()
            };
            return Some(ControlEndpoint::LocalSocket(resolved));
        }

        if let Some(ws) = load_ws_descriptor(&env_clone) {
            return Some(ws);
        }

        if !env_clone.platform.supports_codex_control_socket {
            return None;
        }

        // Honor explicit daemon-level `CODEX_HOME` first so isolated profiles are never
        // hijacked by another `codex` process running on the same machine.
        if let Some(dir) = explicit_env_codex_home() {
            return Some(ControlEndpoint::LocalSocket(resolve_socket_in_dir(
                &dir,
                &socket_name,
                &legacy_socket_name,
            )));
        }

        // Collect candidate `CODEX_HOME` directories from live `codex app-server` daemons,
        // live non-`--no-daemon` clients, and default `HOME/.codex`, preferring the first
        // candidate whose control socket actually exists on disk.
        let all = env_clone.processes.list_processes();
        let mut candidates: Vec<PathBuf> = Vec::new();
        let mut push_unique = |dir: PathBuf| {
            if !candidates
                .iter()
                .any(|existing| paths_match(Some(existing), Some(&dir)))
            {
                candidates.push(dir);
            }
        };
        for p in all
            .iter()
            .filter(|p| is_codex_app_server_process(&p.name, &p.cmdline))
        {
            if let Some(dir) = process_codex_home(
                &env_clone,
                ProcessRef {
                    pid: p.pid,
                    started_at_ms: p.started_at_ms,
                },
            ) {
                push_unique(dir);
            }
        }
        for p in all.iter().filter(|p| {
            is_codex_client_process(&p.name, &p.cmdline)
                && !p.cmdline.iter().any(|a| a == "--no-daemon")
        }) {
            if let Some(dir) = process_codex_home(
                &env_clone,
                ProcessRef {
                    pid: p.pid,
                    started_at_ms: p.started_at_ms,
                },
            ) {
                push_unique(dir);
            }
        }
        if let Some(dir) = env_codex_home() {
            push_unique(dir);
        }
        if let Some(existing) = candidates
            .iter()
            .find_map(|dir| existing_socket_in_dir(dir, &socket_name, &legacy_socket_name))
        {
            return Some(ControlEndpoint::LocalSocket(existing));
        }
        let first = candidates.into_iter().next()?;
        Some(ControlEndpoint::LocalSocket(resolve_socket_in_dir(
            &first,
            &socket_name,
            &legacy_socket_name,
        )))
    })
}

fn multi_resolver(env: &ConnectorEnv, manifest: &ConnectorManifest) -> MultiResolver {
    let explicit = manifest
        .params
        .get("control_socket")
        .and_then(Value::as_str)
        .map(str::to_string);
    let explicit_token_file = manifest
        .params
        .get("ws_token_file")
        .and_then(Value::as_str)
        .map(PathBuf::from);
    let socket_name = manifest
        .params
        .get("socket_name")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_SOCKET_NAME)
        .to_string();
    let legacy_socket_name = manifest
        .params
        .get("legacy_socket_name")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_LEGACY_SOCKET_NAME)
        .to_string();
    let env_clone = env.clone();
    Arc::new(move || {
        let mut out = Vec::new();
        let mut push_ep = |ep: ControlEndpoint| {
            if !out.contains(&ep) {
                out.push(ep);
            }
        };
        if let Some(e) = &explicit {
            if e.starts_with("ws://") {
                if let Ok(url) = WsUrl::parse(e) {
                    let bearer = explicit_token_file.as_deref().and_then(read_bearer_file);
                    push_ep(ControlEndpoint::LoopbackWs { url, bearer });
                }
                return out;
            }
            let p = Path::new(e);
            let resolved = if p.exists() {
                canonical_or_raw(p).to_string_lossy().into_owned()
            } else {
                e.clone()
            };
            push_ep(ControlEndpoint::LocalSocket(resolved));
            return out;
        }
        if let Some(ws) = load_ws_descriptor(&env_clone) {
            push_ep(ws);
        }
        if !env_clone.platform.supports_codex_control_socket {
            return out;
        }
        if let Some(dir) = explicit_env_codex_home() {
            push_ep(ControlEndpoint::LocalSocket(resolve_socket_in_dir(
                &dir,
                &socket_name,
                &legacy_socket_name,
            )));
            return out;
        }
        let all = env_clone.processes.list_processes();
        let mut candidates: Vec<PathBuf> = Vec::new();
        let mut push_unique = |dir: PathBuf| {
            if !candidates
                .iter()
                .any(|existing| paths_match(Some(existing), Some(&dir)))
            {
                candidates.push(dir);
            }
        };
        for p in all
            .iter()
            .filter(|p| is_codex_app_server_process(&p.name, &p.cmdline))
        {
            if let Some(dir) = process_codex_home(
                &env_clone,
                ProcessRef {
                    pid: p.pid,
                    started_at_ms: p.started_at_ms,
                },
            ) {
                push_unique(dir);
            }
        }
        for p in all.iter().filter(|p| {
            is_codex_client_process(&p.name, &p.cmdline)
                && !p.cmdline.iter().any(|a| a == "--no-daemon")
        }) {
            if let Some(dir) = process_codex_home(
                &env_clone,
                ProcessRef {
                    pid: p.pid,
                    started_at_ms: p.started_at_ms,
                },
            ) {
                push_unique(dir);
            }
        }
        if let Some(dir) = env_codex_home() {
            push_unique(dir);
        }
        for dir in &candidates {
            if let Some(existing) = existing_socket_in_dir(dir, &socket_name, &legacy_socket_name) {
                push_ep(ControlEndpoint::LocalSocket(existing));
            }
        }
        if out.is_empty()
            && let Some(first) = candidates.into_iter().next()
        {
            out.push(ControlEndpoint::LocalSocket(resolve_socket_in_dir(
                &first,
                &socket_name,
                &legacy_socket_name,
            )));
        }
        out
    })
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
        let endpoint = resolver(&env, &manifest);
        let endpoints = multi_resolver(&env, &manifest);
        let door = ControlSocketDoor {
            endpoint: Arc::clone(&endpoint),
            endpoints,
            env: env.clone(),
            timeout_ms: manifest
                .params
                .get("rpc_timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(5_000),
            client_version: manifest.version.to_string(),
        };
        let queue_cli = QueueCliDoor {
            env: env.clone(),
            timeout_ms: manifest
                .params
                .get("queue_cli_timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(8_000),
        };
        Ok(Arc::new(CodexConnector::with_doors(
            manifest,
            env,
            Arc::new(door),
            Arc::new(queue_cli),
            endpoint,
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

    use agentchat_testkit::FakeSpawner;
    use serde_json::json;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::door::read_frame;
    use crate::harness::{
        Replay, assert_doorbell_only, doorbell, hostile_doorbell, run_all, run_one,
    };

    replay_door!();
    replay_target!(CodexConnector);

    fn build(
        replay: Replay,
        scenario: &crate::harness::replay::Scenario,
    ) -> Box<dyn crate::harness::Target> {
        let (env, _) = crate::harness::env(&scenario.env, Arc::new(FakeSpawner::default()));
        Box::new(CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay, "local_socket")),
        ))
    }

    fn server_text_frame(body: &Value) -> Vec<u8> {
        let bytes = body.to_string().into_bytes();
        let mut frame = vec![0x81];
        if bytes.len() < 126 {
            frame.push(u8::try_from(bytes.len()).unwrap());
        } else if let Ok(l16) = u16::try_from(bytes.len()) {
            frame.push(126);
            frame.extend_from_slice(&l16.to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&bytes);
        frame
    }

    async fn read_http_upgrade(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
        }
        String::from_utf8(head).unwrap()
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
    async fn no_daemon_and_windows_suppress_the_socket_rung() {
        // --no-daemon session without attested thread id: never rung over the socket.
        let (out, observed) =
            run_one(env!("CARGO_MANIFEST_DIR"), "discover", &doorbell(), build).await;
        let sessions = out["sessions"].as_array().unwrap();
        let suppressed = sessions
            .iter()
            .find(|s| s["metadata"]["no_daemon"] == true)
            .unwrap();
        assert_eq!(suppressed["metadata"]["wake_suppressed"], true);
        assert!(!observed.is_empty());
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let replay = Replay::new(
            crate::harness::replay::ReplayScript::parse(
                r#"{"scenario":"x","op":"ring","expect":{}}"#,
            )
            .unwrap(),
        );
        let c = CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
        );
        let id = NativeSessionId(suppressed["native_id"].as_str().unwrap().to_string());
        assert!(matches!(
            c.ring_doorbell(&id, &doorbell(), RingOptions::default())
                .await,
            Err(ConnectorError::Unavailable(_))
        ));
        assert!(
            replay.observed().is_empty(),
            "no socket traffic for --no-daemon sessions"
        );

        // Windows (!supports_codex_control_socket, no WS descriptor, no attested thread): zero socket calls.
        let (env, _) = crate::harness::env(
            &json!({"os": "windows", "supports_codex_control_socket": false,
                    "processes": [{"pid": 9, "started_at_ms": 90, "name": "codex", "cmdline": ["codex"]}]}),
            Arc::new(FakeSpawner::default()),
        );
        let replay = Replay::new(
            crate::harness::replay::ReplayScript::parse(
                r#"{"scenario":"x","op":"discover","expect":{}}"#,
            )
            .unwrap(),
        );
        let c = CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
        );
        let found = Connector::discover(&c).await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].metadata["wake_suppressed"], true);
        assert!(!Connector::probe(&c).await.unwrap().available);
        assert!(matches!(
            c.ring_doorbell(
                &NativeSessionId("th-1".into()),
                &doorbell(),
                RingOptions::default()
            )
            .await,
            Err(ConnectorError::Unavailable(_))
        ));
        assert!(replay.observed().is_empty());

        // Linux with ONLY `--no-daemon` processes (e.g. Codex inside Herdr): probe drops socket
        // rung without touching the socket.
        let (env, _) = crate::harness::env(
            &json!({"os": "linux", "supports_codex_control_socket": true,
                    "processes": [{"pid": 10, "started_at_ms": 100, "name": "codex", "cmdline": ["codex", "--no-daemon"]}]}),
            Arc::new(FakeSpawner::default()),
        );
        let replay = Replay::new(
            crate::harness::replay::ReplayScript::parse(
                r#"{"scenario":"x","op":"probe","expect":{}}"#,
            )
            .unwrap(),
        );
        let c = CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
        );
        let report = Connector::probe(&c).await.unwrap();
        assert!(!report.available);
        assert!(replay.observed().is_empty());
    }

    #[tokio::test]
    async fn websocket_over_uds_never_answers_foreign_approvals_and_handles_ping() {
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let listener = env.ipc.bind("codex.sock").await.unwrap();
        let server = tokio::spawn(async move {
            let mut conn = listener.accept().await.unwrap();
            let req = read_http_upgrade(&mut conn.stream).await;
            assert!(req.starts_with("GET / HTTP/1.1\r\n"), "{req}");
            assert!(req.contains("Upgrade: websocket\r\n"));
            assert!(!req.contains("Origin:"), "must omit browser Origin header");
            let client_key = req
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key:"))
                .unwrap()
                .trim();
            let accept = crate::door::ws_accept_for(client_key);
            let upgrade_resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            conn.stream
                .write_all(upgrade_resp.as_bytes())
                .await
                .unwrap();

            let mut seen = Vec::new();
            let (fin, op, payload) = read_frame(&mut conn.stream).await.unwrap();
            assert!(fin && op == 0x1);
            let init: Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(init["method"], "initialize");
            assert!(
                init.get("jsonrpc").is_none(),
                "codex framing omits `jsonrpc`"
            );
            assert_eq!(init["params"]["capabilities"]["experimentalApi"], true);

            // Send RFC 6455 Ping -> expect masked Pong, then send a foreign approval request
            // BEFORE our initialize response (approval MUST be ignored, never answered).
            conn.stream
                .write_all(&[0x89, 0x02, b'h', b'i'])
                .await
                .unwrap();
            let (pfin, pop, ppayload) = read_frame(&mut conn.stream).await.unwrap();
            assert!(pfin && pop == 0xA && ppayload == b"hi");

            conn.stream
                .write_all(&server_text_frame(&json!({
                    "id": "srv-7",
                    "method": "item/commandExecution/requestApproval",
                    "params": {"threadId": "th-1", "command": "git push --force"}
                })))
                .await
                .unwrap();
            conn.stream
                .write_all(&server_text_frame(
                    &json!({"id": 1, "result": {"userAgent": "codex/0.175.0"}}),
                ))
                .await
                .unwrap();

            loop {
                let (fin, op, payload) = read_frame(&mut conn.stream).await.unwrap();
                assert!(fin && op == 0x1);
                let msg: Value = serde_json::from_slice(&payload).unwrap();
                seen.push(msg.clone());
                if msg["method"] == "thread/read" {
                    conn.stream
                        .write_all(&server_text_frame(&json!({
                            "id": "srv-8",
                            "method": "item/fileChange/requestApproval",
                            "params": {}
                        })))
                        .await
                        .unwrap();
                    // Also test fragmented server text response across two frames!
                    let full = json!({"id": 2, "result": {"thread": {"id": "th-1", "status": {"type": "idle"}}}}).to_string();
                    let (a, b) = full.as_bytes().split_at(16);
                    let mut f1 = vec![0x01, u8::try_from(a.len()).unwrap()];
                    f1.extend_from_slice(a);
                    let mut f2 = vec![0x80, u8::try_from(b.len()).unwrap()];
                    f2.extend_from_slice(b);
                    conn.stream.write_all(&f1).await.unwrap();
                    conn.stream.write_all(&f2).await.unwrap();
                    break;
                }
            }
            seen
        });
        let door = ControlSocketDoor {
            env,
            endpoint: Arc::new(|| Some(ControlEndpoint::LocalSocket("codex.sock".to_string()))),
            endpoints: Arc::new(|| vec![ControlEndpoint::LocalSocket("codex.sock".to_string())]),
            timeout_ms: 2_000,
            client_version: "0.2.0".to_string(),
        };
        let got = door
            .call("thread/read", json!({"threadId": "th-1"}))
            .await
            .unwrap();
        assert_eq!(got["thread"]["id"], "th-1");
        let seen = server.await.unwrap();
        let methods: Vec<&str> = seen.iter().filter_map(|m| m["method"].as_str()).collect();
        assert_eq!(methods, ["initialized", "thread/read"]);
        assert!(
            seen.iter()
                .all(|m| m.get("result").is_none() && m["id"] != "srv-7" && m["id"] != "srv-8"),
            "approval requests must never be answered: {seen:?}"
        );
    }

    #[tokio::test]
    async fn loopback_ws_door_authenticates_with_bearer_token() {
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_upgrade(&mut s).await;
            assert!(req.contains("Authorization: Bearer cap-token-123\r\n"));
            let client_key = req
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key:"))
                .unwrap()
                .trim();
            let accept = crate::door::ws_accept_for(client_key);
            let upgrade_resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            s.write_all(upgrade_resp.as_bytes()).await.unwrap();
            let (_, _, init_bytes) = read_frame(&mut s).await.unwrap();
            let init: Value = serde_json::from_slice(&init_bytes).unwrap();
            assert_eq!(init["method"], "initialize");
            s.write_all(&server_text_frame(&json!({"id": 1, "result": {}})))
                .await
                .unwrap();
            let (_, _, _) = read_frame(&mut s).await.unwrap(); // initialized
            let (_, _, req_bytes) = read_frame(&mut s).await.unwrap();
            let rpc: Value = serde_json::from_slice(&req_bytes).unwrap();
            assert_eq!(rpc["method"], "thread/loaded/list");
            s.write_all(&server_text_frame(
                &json!({"id": 2, "result": {"data": ["th-win-1"]}}),
            ))
            .await
            .unwrap();
        });
        let door = ControlSocketDoor {
            env,
            endpoint: Arc::new(move || {
                Some(ControlEndpoint::LoopbackWs {
                    url: WsUrl::parse(&format!("ws://127.0.0.1:{port}")).unwrap(),
                    bearer: Some("cap-token-123".to_string()),
                })
            }),
            endpoints: Arc::new(move || {
                vec![ControlEndpoint::LoopbackWs {
                    url: WsUrl::parse(&format!("ws://127.0.0.1:{port}")).unwrap(),
                    bearer: Some("cap-token-123".to_string()),
                }]
            }),
            timeout_ms: 2_000,
            client_version: "0.2.0".to_string(),
        };
        let got = door.call("thread/loaded/list", json!({})).await.unwrap();
        assert_eq!(got["data"], json!(["th-win-1"]));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn steers_active_turn_via_turn_start_respects_idle_only_and_retries_queue_cli() {
        let bell = doorbell();
        // 1. Default mode steers an active (`Busy`) thread directly via `turn/start` (never queues).
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let steer_script = format!(
            r#"{{"scenario":"x","op":"ring","expect":{{}}}}
{{"door":"local_socket","method":"thread/read","params":{{"threadId":"th-1","includeTurns":false}},"result":{{"thread":{{"id":"th-1","status":{{"type":"active","activeFlags":[]}}}}}}}}
{{"door":"local_socket","method":"turn/start","params":{{"threadId":"th-1","input":[{{"type":"text","text":"{}","text_elements":[]}}]}},"result":{{"turn":{{"id":"turn-steered"}}}}}}"#,
            bell.render()
        );
        let replay =
            Replay::new(crate::harness::replay::ReplayScript::parse(&steer_script).unwrap());
        let c = CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
        );
        let out = c
            .ring_doorbell(
                &NativeSessionId("th-1".into()),
                &bell,
                RingOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            DeliveryOutcome::Delivered {
                native_turn: Some("turn-steered".into())
            }
        );
        let turn_start = replay
            .observed()
            .into_iter()
            .find(|o| o.method == "turn/start")
            .unwrap();
        assert!(turn_start.params.get("approvalPolicy").is_none());
        assert!(turn_start.params.get("sandboxPolicy").is_none());
        assert!(turn_start.params.get("model").is_none());

        // 2. Explicit `IdleOnly` refuses a busy thread without calling `turn/start`.
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let busy_only_script = r#"{"scenario":"x","op":"ring","expect":{}}
{"door":"local_socket","method":"thread/read","params":{"threadId":"th-1"},"result":{"thread":{"id":"th-1","status":{"type":"active","activeFlags":[]}}}}"#;
        let replay =
            Replay::new(crate::harness::replay::ReplayScript::parse(busy_only_script).unwrap());
        let c = CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
        );
        assert_eq!(
            c.ring_doorbell(
                &NativeSessionId("th-1".into()),
                &bell,
                RingOptions {
                    mode: RingMode::IdleOnly,
                    timeout_ms: 5_000,
                },
            )
            .await
            .unwrap(),
            DeliveryOutcome::Refused {
                state: SessionState::Busy
            }
        );
        assert_eq!(replay.observed().len(), 1);

        // 3. Standalone `--no-daemon` `codex-queue-cli` still retries transient lock errors.
        let (env, _) = crate::harness::env(
            &json!({
                "processes": [{
                    "pid": 400,
                    "parent": 1,
                    "started_at_ms": 4000,
                    "name": "codex",
                    "cwd": "/work/standalone",
                    "cmdline": ["/usr/local/bin/codex", "--no-daemon"],
                    "env": {"CODEX_HOME": "/tmp/fake-codex-retry"}
                }]
            }),
            Arc::new(FakeSpawner::default()),
        );
        let sessions_dir = env.state_dir.join("codex").join("sessions");
        std::fs::create_dir_all(&sessions_dir).unwrap();
        std::fs::write(
            sessions_dir.join("400-4000.json"),
            json!({
                "pid": 400,
                "started_at_ms": 4000,
                "thread_id": "01a26122-9827-7560-b7a3-5d630a30e85d",
                "cwd": "/work/standalone"
            })
            .to_string(),
        )
        .unwrap();
        let cli_script = format!(
            r#"{{"scenario":"x","op":"ring","expect":{{}}}}
{{"door":"cli","method":"codex.queue","params":{{"threadId":"01a26122-9827-7560-b7a3-5d630a30e85d","message":"{}"}},"error":{{"code":1,"message":"database is locked"}}}}
{{"door":"cli","method":"codex.queue","params":{{"threadId":"01a26122-9827-7560-b7a3-5d630a30e85d","message":"{}"}},"result":{{"queued":true}}}}"#,
            bell.render(),
            bell.render()
        );
        let cli_replay =
            Replay::new(crate::harness::replay::ReplayScript::parse(&cli_script).unwrap());
        let sock_replay = Replay::new(
            crate::harness::replay::ReplayScript::parse(
                r#"{"scenario":"x","op":"ring","expect":{}}"#,
            )
            .unwrap(),
        );
        let manifest = bundled_manifest().unwrap();
        let probe = resolver(&env, &manifest);
        let c = CodexConnector::with_doors(
            manifest,
            env.clone(),
            Arc::new(ReplayDoor::new(sock_replay, "local_socket")),
            Arc::new(ReplayDoor::new(cli_replay.clone(), "cli")),
            probe,
        );
        assert_eq!(
            c.ring_doorbell(
                &NativeSessionId("queue-01a26122-9827-7560-b7a3-5d630a30e85d".into()),
                &bell,
                RingOptions::default(),
            )
            .await
            .unwrap(),
            DeliveryOutcome::Queued
        );
        assert_eq!(cli_replay.observed().len(), 2);
        let _ = std::fs::remove_dir_all(&env.state_dir);
    }

    #[tokio::test]
    async fn detached_loaded_thread_is_refused_for_i1_no_hidden_turns() {
        // Real OS process list contains only an unrelated daemon (`agentchatd`) and `codex app-server`,
        // with ZERO live `codex` TUI client processes (simulating post-TUI-exit 60 s grace period).
        let (env, _) = crate::harness::env(
            &json!({
                "processes": [
                    {"pid": 50, "started_at_ms": 500, "name": "agentchatd", "cmdline": ["agentchatd"]},
                    {"pid": 500, "started_at_ms": 5000, "name": "codex", "cmdline": ["codex", "app-server", "--listen", "unix://", "--managed-daemon"]}
                ]
            }),
            Arc::new(FakeSpawner::default()),
        );
        let script = r#"{"scenario":"x","op":"ring","expect":{}}
{"door":"local_socket","method":"thread/read","params":{"threadId":"th-detached"},"result":{"thread":{"id":"th-detached","cwd":"/work/billing","ephemeral":false,"status":{"type":"idle"}}}}"#;
        let replay = Replay::new(crate::harness::replay::ReplayScript::parse(script).unwrap());
        let c = CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
        );
        let out = c
            .ring_doorbell(
                &NativeSessionId("th-detached".into()),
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
        assert_eq!(
            replay.observed().len(),
            1,
            "must NOT send turn/start to a detached thread"
        );
    }

    #[tokio::test]
    async fn standalone_no_daemon_with_attested_hook_thread_wakes_via_codex_queue_cli() {
        let (env, _) = crate::harness::env(
            &json!({
                "processes": [{
                    "pid": 400,
                    "parent": 1,
                    "started_at_ms": 4000,
                    "name": "codex",
                    "cwd": "/work/standalone",
                    "cmdline": ["/usr/local/bin/codex", "--no-daemon"],
                    "env": {"CODEX_HOME": "/tmp/fake-codex-home"}
                }]
            }),
            Arc::new(FakeSpawner::default()),
        );
        // Simulate kernel-attested hook session mapping written by ConnectorHost.
        let sessions_dir = env.state_dir.join("codex").join("sessions");
        std::fs::create_dir_all(&sessions_dir).unwrap();
        std::fs::write(
            sessions_dir.join("400-4000.json"),
            json!({
                "pid": 400,
                "started_at_ms": 4000,
                "thread_id": "01a26122-9827-7560-b7a3-5d630a30e85d",
                "cwd": "/work/standalone"
            })
            .to_string(),
        )
        .unwrap();

        let bell = doorbell();
        let script = format!(
            r#"{{"scenario":"x","op":"ring","expect":{{}}}}
{{"door":"cli","method":"codex.queue","params":{{"threadId":"01a26122-9827-7560-b7a3-5d630a30e85d","message":"{}","codexHome":"/tmp/fake-codex-home"}},"result":{{"queued":true}}}}"#,
            bell.render()
        );
        let cli_replay = Replay::new(crate::harness::replay::ReplayScript::parse(&script).unwrap());
        let sock_replay = Replay::new(
            crate::harness::replay::ReplayScript::parse(
                r#"{"scenario":"x","op":"discover","expect":{}}"#,
            )
            .unwrap(),
        );
        let manifest = bundled_manifest().unwrap();
        let probe = resolver(&env, &manifest);
        let c = CodexConnector::with_doors(
            manifest,
            env.clone(),
            Arc::new(ReplayDoor::new(sock_replay.clone(), "local_socket")),
            Arc::new(ReplayDoor::new(cli_replay.clone(), "cli")),
            probe,
        );

        let discovered = Connector::discover(&c).await.unwrap();
        assert_eq!(discovered.len(), 1);
        assert_eq!(
            discovered[0].native_id.0,
            "queue-01a26122-9827-7560-b7a3-5d630a30e85d"
        );
        assert!(
            discovered[0].metadata.get("wake_suppressed").is_none(),
            "attested standalone --no-daemon session must be wakeable: {:?}",
            discovered[0].metadata
        );
        assert!(sock_replay.observed().is_empty());

        // The queue CLI cannot see whether the thread is mid-turn: an `IdleOnly` notice is
        // refused without running it (#469).
        let out = c
            .ring_doorbell(
                &discovered[0].native_id,
                &bell,
                RingOptions {
                    mode: RingMode::IdleOnly,
                    ..RingOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            DeliveryOutcome::Refused {
                state: SessionState::Unknown
            }
        );
        assert!(cli_replay.observed().is_empty());

        let out = c
            .ring_doorbell(&discovered[0].native_id, &bell, RingOptions::default())
            .await
            .unwrap();
        assert_eq!(out, DeliveryOutcome::Queued);
        assert_eq!(cli_replay.observed().len(), 1);
        let _ = std::fs::remove_dir_all(&env.state_dir);
    }

    #[tokio::test]
    async fn read_only_fork_is_ephemeral_with_exclude_turns() {
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let replay = Replay::new(crate::harness::replay::ReplayScript::parse(
            r#"{"scenario":"x","op":"context","expect":{}}
{"door":"local_socket","method":"thread/fork","params":{"threadId":"th-1","ephemeral":true,"excludeTurns":true},"result":{"thread":{"id":"th-fork"}}}"#,
        )
        .unwrap());
        let c = CodexConnector::with_door(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay, "local_socket")),
        );
        let forked = c
            .fork_read_only(&NativeSessionId("th-1".into()))
            .await
            .unwrap();
        assert_eq!(forked.0, "th-fork");
    }

    #[test]
    fn manifest_and_status_mapping() {
        let m = bundled_manifest().unwrap();
        assert_eq!(m.id, "codex");
        assert!(m.max_capabilities.contains(&Capability::QueueBehindTurn));
        assert_eq!(
            m.params.get("socket_name").and_then(Value::as_str),
            Some("app-server-control/app-server-control.sock")
        );
        assert_eq!(map_status(&json!({"type": "idle"})), SessionState::Idle);
        assert_eq!(
            map_status(&json!({"type": "active", "activeFlags": []})),
            SessionState::Busy
        );
        assert_eq!(
            map_status(&json!({"type": "active", "activeFlags": ["waitingOnApproval"]})),
            SessionState::Blocked
        );
        assert_eq!(
            map_status(&json!({"type": "active", "activeFlags": ["waitingOnUserInput"]})),
            SessionState::HumanDrafting
        );
    }

    #[test]
    fn resolver_skips_socketless_codex_home_for_live_daemon() {
        let base = std::env::temp_dir().join(format!(
            "agentchat-codex-resolver-multi-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let dead_home = base.join("dead-home");
        let live_home = base.join("live-home");
        let sock_dir = live_home.join("app-server-control");
        std::fs::create_dir_all(&dead_home).unwrap();
        std::fs::create_dir_all(&sock_dir).unwrap();
        let sock_path = sock_dir.join("app-server-control.sock");
        std::fs::write(&sock_path, b"").unwrap();

        let (env, _) = crate::harness::env(
            &json!({
                "processes": [
                    {
                        "pid": 100,
                        "started_at_ms": 1,
                        "name": "codex",
                        "cmdline": ["codex"],
                        "cwd": "/repo/a",
                        "env": { "CODEX_HOME": dead_home.to_string_lossy() }
                    },
                    {
                        "pid": 200,
                        "started_at_ms": 2,
                        "name": "codex",
                        "cmdline": ["codex", "app-server", "--listen", "unix://", "--managed-daemon"],
                        "cwd": "/repo/b",
                        "env": { "CODEX_HOME": live_home.to_string_lossy() }
                    }
                ]
            }),
            Arc::new(FakeSpawner::default()),
        );
        // Only run the multi-process selection check if the host environment has no explicit
        // `CODEX_HOME` override (which intentionally takes highest precedence).
        if explicit_env_codex_home().is_none() {
            let probe = resolver(&env, &bundled_manifest().unwrap());
            let expected = canonical_or_raw(&sock_path).to_string_lossy().into_owned();
            assert_eq!(probe(), Some(ControlEndpoint::LocalSocket(expected)));
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn unknown_state_is_refused_and_discover_clears_stale_bindings() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct UnknownAndEmptyDoor {
            empty: AtomicBool,
        }
        #[async_trait]
        impl Door for UnknownAndEmptyDoor {
            async fn call(&self, method: &str, _params: Value) -> Result<Value, DoorError> {
                if method == "thread/read" {
                    Ok(json!({"thread": {"id": "th-unk", "status": {"type": "mystery"}}}))
                } else {
                    Ok(json!({"data": []}))
                }
            }
            async fn call_endpoint(
                &self,
                _endpoint: &ControlEndpoint,
                method: &str,
                _params: Value,
            ) -> Result<Value, DoorError> {
                match method {
                    "thread/loaded/list" if self.empty.load(Ordering::Acquire) => {
                        Ok(json!({"data": []}))
                    }
                    "thread/loaded/list" => Ok(json!({"data": ["th-1"]})),
                    "thread/read" => Ok(json!({
                        "thread": {
                            "id": "th-1",
                            "name": "billing",
                            "cwd": "/work/billing",
                            "status": {"type": "idle"}
                        }
                    })),
                    _ => Err(DoorError::Unreachable("unexpected call".into())),
                }
            }
            fn candidate_endpoints(&self) -> Vec<ControlEndpoint> {
                vec![ControlEndpoint::LocalSocket("/tmp/codex-a.sock".into())]
            }
        }

        let door = Arc::new(UnknownAndEmptyDoor {
            empty: AtomicBool::new(false),
        });
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c = CodexConnector::with_door(bundled_manifest().unwrap(), env, door.clone());
        let out = c
            .ring_doorbell(
                &NativeSessionId("th-unk".into()),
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

        let _ = Connector::discover(&c).await.unwrap();
        assert!(c.thread_endpoints.lock().unwrap().contains_key("th-1"));
        door.empty.store(true, Ordering::Release);
        assert!(Connector::discover(&c).await.unwrap().is_empty());
        assert!(
            c.thread_endpoints.lock().unwrap().is_empty(),
            "stale thread bindings must be cleared when discovery returns 0 threads"
        );
    }

    #[test]
    fn macos_homebrew_cask_and_npm_codex_binaries_are_recognized() {
        assert!(matches_codex_bin(
            "/opt/homebrew/Caskroom/codex/0.175.0/codex-aarch64-apple-darwin"
        ));
        assert!(matches_codex_bin(
            "/usr/local/Caskroom/codex/0.175.0/codex-x86_64-apple-darwin"
        ));
        assert!(matches_codex_bin(
            "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js"
        ));
        assert!(is_codex_client_process(
            "codex-aarch64-apple-darwin",
            &["/opt/homebrew/Caskroom/codex/0.175.0/codex-aarch64-apple-darwin".into()],
        ));
        assert!(is_codex_app_server_process(
            "codex-x86_64-apple-darwin",
            &[
                "/usr/local/Caskroom/codex/0.175.0/codex-x86_64-apple-darwin".into(),
                "app-server".into(),
            ],
        ));
        assert!(is_codex_client_process(
            "node",
            &[
                "/opt/homebrew/bin/node".into(),
                "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js".into(),
            ],
        ));
        assert!(!is_codex_binary(
            "node",
            &["node".into(), "/opt/app/index.js".into()],
        ));
    }
}
