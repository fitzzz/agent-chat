//! Minimal request/response IPC client to `agentchatd` (NDJSON JSON-RPC 2.0), handshaking as
//! `ClientKind::McpShim`. The daemon binds this connection to the calling agent session from the
//! kernel-verified peer PID; the shim only forwards allowlisted environment markers as hints and
//! never names a session itself.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::Poll;
use std::time::Duration;

use agentchat_ipc_contract::{
    CAP_ATTACHMENTS_V1, CAP_DAEMON_GUIDANCE_V1, CAP_DOORBELL_FALLBACK_V1, CAP_INBOX_DEFER_V1,
    CAP_MESSAGE_V1, CAP_RESTARTING_NOTIF_V1, CAP_TOOL_CATALOG_V1, ClientBuildInfo, ClientKind,
    DaemonBuildInfo, HelloParams, HelloResult, IPC_VERSION, JsonRpcRequest, JsonRpcResponse,
    ShimContext,
};
use agentchat_platform_api::{AppPaths, IpcStream, LocalIpc, RuntimeProfile};
use agentchat_platform_portable::{
    PortablePaths, clean_daemon_env, discover_endpoint, host_profile_pin_at,
};
use serde::Serialize;
use serde_json::Value;
use tokio::io::{
    AsyncBufRead as _, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader,
};

/// Largest IPC frame accepted (`policy::Limits::ipc_max_frame_bytes`).
pub const IPC_MAX_FRAME_BYTES: u64 = 1 << 20;

/// Default timeout for opening and handshaking an IPC connection to `agentchatd`.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout for foreground request/response IPC calls (`ask` can wait up to 25 s).
pub(crate) const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(35);

/// Default timeout for `mcp.ack` on the dedicated wake connection.
pub(crate) const ACK_TIMEOUT: Duration = Duration::from_secs(5);

/// Returns `true` for session-scoped MCP IPC methods that must not run on an unbound shim
/// connection (`daemon.hello` returned `bound_endpoint: null`).
#[must_use]
pub fn requires_bound_endpoint(method: &str) -> bool {
    matches!(
        method,
        "mcp.ask"
            | "mcp.connect"
            | "mcp.reply"
            | "mcp.share_session"
            | "mcp.inbox"
            | "mcp.close_session"
            | "mcp.read_attachment"
            | "mcp.read_shared"
            | "mcp.search_shared"
            | "mcp.status"
            | "mcp.wait"
            | "mcp.ack"
    )
}

/// Negotiated capabilities advertised by this `agentchat-mcp` binary in `HelloParams.client_build`.
pub const SHIM_CAPABILITIES: &[&str] = &[
    CAP_DAEMON_GUIDANCE_V1,
    CAP_TOOL_CATALOG_V1,
    CAP_DOORBELL_FALLBACK_V1,
    CAP_RESTARTING_NOTIF_V1,
    CAP_MESSAGE_V1,
    crate::room::CAP_ROOM_V1,
    CAP_INBOX_DEFER_V1,
    crate::room::CAP_ROOM_PRIVATE_V1,
    CAP_ATTACHMENTS_V1,
];

/// Retry delays (ms) when `daemon.hello` hits a transient `-32000` cookie-rotation race.
const COOKIE_RETRY_DELAYS_MS: &[u64] = &[50, 100, 200];

/// JSON-RPC error code returned by `agentchatd` BEFORE dispatch when inside its pre-shutdown
/// drain window (`astra-25`), making reconnect + retry safe even for mutating methods.
pub(crate) const DAEMON_RESTARTING_CODE: i32 = -32050;

/// Retry delays (ms) when `agentchatd` rejects a call pre-dispatch with `DAEMON_RESTARTING_CODE`.
const RESTART_RETRY_DELAYS_MS: &[u64] = &[150, 300, 600];

/// Host environment markers forwarded to the daemon's `SessionGraph` (names only from this list).
/// Only markers actively consumed by `connector-host/src/markers.rs` belong here.
pub const MARKER_ALLOWLIST: &[&str] = &[
    "HC_TERMINAL_ID",
    "HERDR_PANE_ID",
    "HERDR_ENV",
    "PASEO_AGENT_ID",
    "T3CODE_THREAD_ID",
];

/// Returns `true` only for read-only, idempotent IPC methods safe to auto-retry once after an
/// ambiguous connection drop. Mutating methods (`mcp.ask`, `mcp.reply`, `mcp.share_session`,
/// `mcp.inbox`) must never be blindly re-sent because the daemon may have already applied them.
#[must_use]
pub fn is_idempotent_method(method: &str) -> bool {
    matches!(
        method,
        "mcp.find_peer" | "mcp.status" | "daemon.status" | "mcp.guidance"
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaemonError {
    Unavailable(String),
    DisconnectedUncertain {
        method: String,
        detail: String,
    },
    Rejected {
        code: i32,
        message: String,
    },
    Unsupported(String),
    /// The connected daemon's `shim_epoch` is below what the call requires. Nothing was written.
    TooOld {
        required: u32,
        actual: u32,
    },
    Protocol(String),
}

impl std::fmt::Display for DaemonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "agentchatd is not reachable: {m}"),
            Self::DisconnectedUncertain { method, detail } => write!(
                f,
                "agentchatd disconnected during `{method}` ({detail}); the request may already have been applied — check `status` or `inbox` before retrying"
            ),
            Self::Rejected { code, message } => write!(f, "agentchatd refused ({code}): {message}"),
            Self::Unsupported(m) => write!(f, "agentchatd does not support this method: {m}"),
            Self::TooOld { required, actual } => write!(
                f,
                "agentchatd is too old for this request (epoch {actual}, needs {required}); nothing was sent"
            ),
            Self::Protocol(m) => write!(f, "unexpected reply from agentchatd: {m}"),
        }
    }
}

impl std::error::Error for DaemonError {}

/// Shim context from this process: working directory plus allowlisted markers.
#[must_use]
pub fn shim_context(lookup: impl Fn(&str) -> Option<String>, cwd: Option<String>) -> ShimContext {
    let markers: BTreeMap<String, String> = MARKER_ALLOWLIST
        .iter()
        .filter_map(|name| lookup(name).map(|v| ((*name).to_string(), v)))
        .filter(|(_, v)| !v.is_empty() && v.len() <= 256)
        .collect();
    ShimContext { cwd, markers }
}

pub(crate) struct DedicatedConnection {
    reader: BufReader<tokio::io::ReadHalf<Box<dyn IpcStream>>>,
    writer: tokio::io::WriteHalf<Box<dyn IpcStream>>,
    next_id: u64,
    bound_endpoint: Option<String>,
    daemon_build: Option<DaemonBuildInfo>,
    restarting: bool,
    /// The last call failed before a single byte of it left this process, so the daemon cannot
    /// have seen it.
    nothing_sent: bool,
}

impl DedicatedConnection {
    pub(crate) fn bound_endpoint(&self) -> Option<&str> {
        self.bound_endpoint.as_deref()
    }

    pub(crate) fn daemon_build(&self) -> Option<&DaemonBuildInfo> {
        self.daemon_build.as_ref()
    }

    fn boot_id(&self) -> Option<&str> {
        self.daemon_build.as_ref().map(|b| b.boot_id.as_str())
    }

    pub(crate) async fn open(target: &DaemonTarget) -> Result<Self, DaemonError> {
        Self::open_with_timeout(target, CONNECT_TIMEOUT).await
    }

    pub(crate) async fn open_with_timeout(
        target: &DaemonTarget,
        timeout: Duration,
    ) -> Result<Self, DaemonError> {
        let fut = async {
            let mut attempt = 0usize;
            let mut start_tried = false;
            loop {
                match Self::open_once(target).await {
                    Ok(conn) => return Ok(conn),
                    // Only an absent daemon is ever started; one that answers and refuses us
                    // (`Rejected`) is running and stays as it is.
                    Err(DaemonError::Unavailable(detail)) if !start_tried => {
                        start_tried = true;
                        if !target.maybe_autostart_daemon().await {
                            return Err(DaemonError::Unavailable(detail));
                        }
                    }
                    Err(DaemonError::Rejected { code: -32000, .. })
                        if attempt < COOKIE_RETRY_DELAYS_MS.len() =>
                    {
                        let delay = COOKIE_RETRY_DELAYS_MS[attempt];
                        attempt += 1;
                        tracing::debug!(
                            attempt,
                            delay_ms = delay,
                            "daemon.hello rejected ipc cookie (-32000); re-reading cookie and retrying"
                        );
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    Err(err) => return Err(err),
                }
            }
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| DaemonError::Unavailable("connect/hello timed out".into()))?
    }

    async fn open_once(target: &DaemonTarget) -> Result<Self, DaemonError> {
        let endpoint = target.resolve_endpoint().await;
        let stream = target
            .ipc
            .connect(&endpoint)
            .await
            .map_err(|e| DaemonError::Unavailable(e.to_string()))?;
        let cookie = tokio::fs::read(&target.cookie_path)
            .await
            .map_err(|e| DaemonError::Unavailable(format!("read ipc.cookie: {e}")))?;
        let (r, w) = tokio::io::split(stream);
        let mut conn = Self {
            reader: BufReader::new(r),
            writer: w,
            next_id: 1,
            bound_endpoint: None,
            daemon_build: None,
            restarting: false,
            nothing_sent: false,
        };
        let hello = HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie_string(&cookie),
            popup_token: None,
            tty: false,
            shim: Some(target.shim.clone()),
            client_build: Some(ClientBuildInfo {
                release: agentchat_brand::RELEASE_VERSION.to_string(),
                shim_epoch: agentchat_brand::SHIM_EPOCH,
                capabilities: SHIM_CAPABILITIES
                    .iter()
                    .map(|cap| (*cap).to_string())
                    .collect(),
            }),
        };
        let hello_val = conn.call_raw("daemon.hello", &hello).await?;
        conn.bound_endpoint = hello_val
            .get("bound_endpoint")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if let Ok(parsed) = serde_json::from_value::<HelloResult>(hello_val) {
            conn.daemon_build = parsed.daemon_build;
        }
        Ok(conn)
    }

    /// Non-blocking health check before sending a request on an idle IPC #1 connection:
    /// drains any queued `daemon.restarting` notifications and detects immediate EOF so the next
    /// mutating call reconnects cleanly instead of hitting a false `DisconnectedUncertain`.
    pub(crate) async fn check_idle_health(&mut self) -> bool {
        if self.restarting {
            return false;
        }
        loop {
            let poll_res =
                std::future::poll_fn(|cx| match Pin::new(&mut self.reader).poll_fill_buf(cx) {
                    Poll::Pending => Poll::Ready(Ok(None)),
                    Poll::Ready(Ok([])) => Poll::Ready(Err(())),
                    Poll::Ready(Ok(buf)) => Poll::Ready(Ok(Some(buf.to_vec()))),
                    Poll::Ready(Err(_)) => Poll::Ready(Err(())),
                })
                .await;
            let bytes = match poll_res {
                Ok(None) => return true,
                Ok(Some(b)) => b,
                Err(()) => return false,
            };
            if let Some(nl) = bytes.iter().position(|b| *b == b'\n') {
                let line = &bytes[..nl];
                let consume = nl + 1;
                let is_restarting = serde_json::from_slice::<Value>(line).ok().is_some_and(|v| {
                    v.get("id").is_none_or(Value::is_null)
                        && v.get("method").and_then(Value::as_str) == Some("daemon.restarting")
                });
                Pin::new(&mut self.reader).consume(consume);
                if is_restarting {
                    self.restarting = true;
                    return false;
                }
                continue;
            }
            return true;
        }
    }

    pub(crate) async fn call<P: Serialize>(
        &mut self,
        method: &str,
        params: &P,
    ) -> Result<Value, DaemonError> {
        self.call_raw(method, params).await
    }

    pub(crate) async fn call_with_timeout<P: Serialize>(
        &mut self,
        method: &str,
        params: &P,
        timeout: Duration,
    ) -> Result<Value, DaemonError> {
        tokio::time::timeout(timeout, self.call_raw(method, params))
            .await
            .map_err(|_| DaemonError::Unavailable(format!("{method} timed out")))?
    }

    async fn call_raw<P: Serialize>(
        &mut self,
        method: &str,
        params: &P,
    ) -> Result<Value, DaemonError> {
        let params =
            serde_json::to_value(params).map_err(|e| DaemonError::Protocol(e.to_string()))?;
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let request = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id,
            method: method.into(),
            params,
        };
        let mut line =
            serde_json::to_string(&request).map_err(|e| DaemonError::Protocol(e.to_string()))?;
        line.push('\n');
        self.nothing_sent = false;
        let mut rest = line.as_bytes();
        while !rest.is_empty() {
            let failure = match self.writer.write(rest).await {
                Ok(0) => "connection closed".to_string(),
                Ok(n) => {
                    rest = &rest[n..];
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => e.to_string(),
            };
            self.nothing_sent = rest.len() == line.len();
            return Err(DaemonError::Unavailable(failure));
        }
        self.writer
            .flush()
            .await
            .map_err(|e| DaemonError::Unavailable(e.to_string()))?;
        loop {
            let mut buf = Vec::new();
            let n = (&mut self.reader)
                .take(IPC_MAX_FRAME_BYTES + 2)
                .read_until(b'\n', &mut buf)
                .await
                .map_err(|e| DaemonError::Unavailable(e.to_string()))?;
            if n == 0 {
                return Err(DaemonError::Unavailable("connection closed".into()));
            }
            let payload_len = buf
                .len()
                .saturating_sub(usize::from(buf.last() == Some(&b'\n')));
            if u64::try_from(payload_len).unwrap_or(u64::MAX) > IPC_MAX_FRAME_BYTES {
                return Err(DaemonError::Protocol("frame too large".into()));
            }
            let value: Value =
                serde_json::from_slice(&buf).map_err(|e| DaemonError::Protocol(e.to_string()))?;
            // Server-initiated notifications (no id) are skipped on this request/response socket;
            // live wakes arrive via dedicated IPC #2 (`wake.rs`) using `mcp.wait`.
            if value.get("id").is_none_or(Value::is_null) {
                if value.get("method").and_then(Value::as_str) == Some("daemon.restarting") {
                    self.restarting = true;
                }
                continue;
            }
            let response: JsonRpcResponse =
                serde_json::from_value(value).map_err(|e| DaemonError::Protocol(e.to_string()))?;
            if response.id != id {
                continue;
            }
            if let Some(err) = response.error {
                if err.code == -32601 {
                    return Err(DaemonError::Unsupported(err.message));
                }
                return Err(DaemonError::Rejected {
                    code: err.code,
                    message: err.message,
                });
            }
            return Ok(response.result.unwrap_or(Value::Null));
        }
    }
}

/// Minimum time between two attempts of this shim to start the daemon.
const AUTOSTART_COOLDOWN: Duration = Duration::from_secs(10);

/// How long `agentchatd --daemonize` may take to hand over to the detached daemon.
const DAEMONIZE_TIMEOUT: Duration = Duration::from_secs(3);

/// How long a started daemon may take to listen; with [`DAEMONIZE_TIMEOUT`] this stays inside
/// [`CONNECT_TIMEOUT`].
const AUTOSTART_READY_TIMEOUT: Duration = Duration::from_secs(5);

const AUTOSTART_POLL: Duration = Duration::from_millis(50);

/// Starts a missing daemon on machines where no service manager does it.
struct DaemonAutostart {
    state_dir: PathBuf,
    /// The machine-wide `host-profile.json`, written by the installer on hosts that manage their own
    /// sessions.
    host_profile: PathBuf,
    /// Asked for on our command line or in our environment.
    requested: bool,
    /// `agentchatd` beside this executable. Never looked up on `PATH`.
    daemon_bin: Option<PathBuf>,
    /// Held while starting, so concurrent calls in this shim make one attempt between them.
    last_attempt: tokio::sync::Mutex<Option<tokio::time::Instant>>,
}

impl DaemonAutostart {
    fn new(paths: &PortablePaths, requested: bool) -> Self {
        let brand = agentchat_brand::Brand::CURRENT;
        let daemon_bin = std::env::current_exe().ok().map(|exe| {
            exe.with_file_name(format!(
                "{}{}",
                brand.bin_daemon,
                std::env::consts::EXE_SUFFIX
            ))
        });
        Self {
            state_dir: paths.state_dir(),
            host_profile: paths.host_profile_path(),
            requested,
            daemon_bin,
            last_attempt: tokio::sync::Mutex::new(None),
        }
    }

    /// Whether this install starts its daemon automatically when missing. Read afresh each time,
    /// because an install or upgrade can change it while this shim runs.
    fn is_enabled(&self) -> bool {
        self.requested
            || host_profile_pin_at(&self.host_profile) == Some(RuntimeProfile::Grokbot)
            || self.receipt_enables_autostart(std::env::consts::OS)
    }

    fn receipt_supervisor(&self) -> Option<String> {
        std::fs::read_to_string(self.state_dir.join("install.json"))
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')).ok())
            .and_then(|r| {
                r.get("supervisor")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
    }

    fn receipt_enables_autostart(&self, os: &str) -> bool {
        match self.receipt_supervisor().as_deref() {
            Some("on_demand" | "launchd-user") => true,
            None if os == "macos" => true,
            _ => false,
        }
    }

    /// The user turned automatic starts off, or `agentchat update` is swapping binaries and will
    /// restart the daemon itself.
    fn is_blocked(&self) -> bool {
        if self.state_dir.join("daemon.disabled").exists() {
            return true;
        }
        std::fs::File::open(self.state_dir.join("locks").join("self-update.lock"))
            .is_ok_and(|f| matches!(f.try_lock_shared(), Err(std::fs::TryLockError::WouldBlock)))
    }

    /// Claims the start across every shim of this user. `Err(())` means another shim is starting
    /// the daemon right now; `Ok(None)` means there is no state directory to coordinate in yet,
    /// where the daemon's own single-instance lock still settles any race.
    fn claim_start(&self) -> Result<Option<std::fs::File>, ()> {
        let locks = self.state_dir.join("locks");
        if !self.state_dir.is_dir() || std::fs::create_dir_all(&locks).is_err() {
            return Ok(None);
        }
        let Ok(file) = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(locks.join("daemon-start.lock"))
        else {
            return Ok(None);
        };
        match file.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => Err(()),
            _ => Ok(Some(file)),
        }
    }

    /// Runs `agentchatd --daemonize` and reports whether it handed over to a detached daemon.
    async fn spawn(&self) -> bool {
        let Some(bin) = self.daemon_bin.as_deref().filter(|b| b.is_file()) else {
            tracing::debug!("no agentchatd beside this executable; not starting one");
            return false;
        };
        let mut cmd = std::process::Command::new(bin);
        clean_daemon_env(&mut cmd);
        // Our stdin and stdout carry the MCP protocol and must not leak into the daemon.
        cmd.arg("--daemonize")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        // Tokio reaps the child even when we stop waiting for it.
        let mut cmd = tokio::process::Command::from(cmd);
        match tokio::time::timeout(DAEMONIZE_TIMEOUT, cmd.status()).await {
            Ok(Ok(status)) => status.success(),
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "could not start agentchatd");
                false
            }
            Err(_) => false,
        }
    }
}

/// Follows the endpoint the running daemon records, instead of one the user pinned.
#[derive(Clone)]
pub struct EndpointDiscovery {
    /// `<state_dir>/daemon.endpoint`, re-read on every reconnect.
    file: PathBuf,
    autostart: Arc<DaemonAutostart>,
}

/// How to reach and authenticate to the daemon.
#[derive(Clone)]
pub struct DaemonTarget {
    pub ipc: Arc<dyn LocalIpc>,
    pub endpoint: String,
    /// Discovery (and on-demand start) of the default daemon. `None` when an explicit endpoint is
    /// set: then nothing else is dialed and no daemon is ever started.
    pub endpoint_file: Option<EndpointDiscovery>,
    pub cookie_path: PathBuf,
    pub shim: ShimContext,
}

impl std::fmt::Debug for DaemonTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonTarget")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl DaemonTarget {
    /// The local daemon for `paths` (endpoint override first, then the daemon's recorded endpoint).
    /// `start_daemon` starts a missing daemon even when the install does not say to.
    #[must_use]
    pub fn local(
        ipc: Arc<dyn LocalIpc>,
        paths: &PortablePaths,
        endpoint: Option<&str>,
        shim: ShimContext,
        start_daemon: bool,
    ) -> Self {
        let explicit = endpoint.map(str::trim).filter(|e| !e.is_empty());
        Self {
            ipc,
            endpoint: discover_endpoint(paths, endpoint),
            endpoint_file: explicit.is_none().then(|| EndpointDiscovery {
                file: paths.state_dir().join("daemon.endpoint"),
                autostart: Arc::new(DaemonAutostart::new(paths, start_daemon)),
            }),
            cookie_path: paths.state_dir().join("ipc.cookie"),
            shim,
        }
    }

    /// Returns a cloned target with the given optional Codex runtime thread hint applied.
    /// Passing `None` explicitly clears any `CODEX_SESSION_ID` marker so unhinted calls never
    /// inherit a previous thread's binding.
    #[must_use]
    pub fn with_codex_session_hint(&self, codex_session_id: Option<&str>) -> Self {
        let mut target = self.clone();
        match codex_session_id {
            Some(tid) => {
                target
                    .shim
                    .markers
                    .insert(CODEX_SESSION_MARKER.to_string(), tid.to_string());
            }
            None => {
                target.shim.markers.remove(CODEX_SESSION_MARKER);
            }
        }
        target
    }

    /// Re-reads `daemon.endpoint` when present so reconnects survive daemon restarts.
    pub async fn resolve_endpoint(&self) -> String {
        if let Some(discovery) = &self.endpoint_file
            && let Ok(text) = tokio::fs::read_to_string(&discovery.file).await
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() && !trimmed.contains('\n') {
                return trimmed.to_string();
            }
        }
        self.endpoint.clone()
    }

    /// Whether a daemon is listening and has written the cookie we authenticate with.
    async fn daemon_answers(&self) -> bool {
        let endpoint = self.resolve_endpoint().await;
        self.ipc.connect(&endpoint).await.is_ok() && self.cookie_path.is_file()
    }

    /// Starts the daemon when it is missing and this install starts it on demand. Returns `true`
    /// when a daemon is listening afterwards, so connecting again is worthwhile.
    async fn maybe_autostart_daemon(&self) -> bool {
        let Some(autostart) = self.endpoint_file.as_ref().map(|d| &d.autostart) else {
            return false;
        };
        if !autostart.is_enabled() {
            return false;
        }
        let mut last_attempt = autostart.last_attempt.lock().await;
        // It may have come up while we waited for another call's attempt.
        if self.daemon_answers().await {
            return true;
        }
        if autostart.is_blocked() || last_attempt.is_some_and(|t| t.elapsed() < AUTOSTART_COOLDOWN)
        {
            return false;
        }
        *last_attempt = Some(tokio::time::Instant::now());
        // Held until the daemon listens, so other shims wait for it instead of starting more.
        let _claim = match autostart.claim_start() {
            Ok(claim) => {
                if !autostart.spawn().await {
                    return false;
                }
                claim
            }
            Err(()) => None,
        };
        let deadline = tokio::time::Instant::now() + AUTOSTART_READY_TIMEOUT;
        while tokio::time::Instant::now() < deadline {
            if self.daemon_answers().await {
                return true;
            }
            tokio::time::sleep(AUTOSTART_POLL).await;
        }
        tracing::warn!("agentchatd was started but is not listening yet");
        false
    }
}

/// Internal `ShimContext.markers` key carrying Codex's runtime-injected thread ID when a single
/// `agentchat-mcp` process is shared across multiple Codex threads by `codex app-server`.
pub const CODEX_SESSION_MARKER: &str = "CODEX_SESSION_ID";

/// Bounded LRU cache size for per-session-hint IPC #1 keys.
const MAX_POOLED_KEYS: usize = 16;

/// Maximum idle connections kept per session-hint key.
const MAX_IDLE_PER_KEY: usize = 2;

/// Short bounded delay before a single re-handshake when a session-scoped call sees an unbound
/// IPC #1 connection (`bound_endpoint: None`).
const UNBOUND_REHANDSHAKE_DELAY: Duration = Duration::from_millis(150);

struct ConnPool {
    /// Ordered from least-recently-used (front) to most-recently-used (back).
    entries: VecDeque<(Option<String>, Vec<DedicatedConnection>)>,
}

impl ConnPool {
    fn new() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }

    fn checkout(&mut self, key: Option<&str>) -> Option<DedicatedConnection> {
        let pos = self.entries.iter().position(|(k, _)| k.as_deref() == key)?;
        let (k, mut idle) = self.entries.remove(pos)?;
        let conn = idle.pop();
        self.entries.push_back((k, idle));
        conn
    }

    fn checkin(&mut self, key: Option<&str>, conn: DedicatedConnection) {
        if conn.restarting || conn.bound_endpoint().is_none() {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|(k, _)| k.as_deref() == key)
            && let Some((k, mut idle)) = self.entries.remove(pos)
        {
            if idle.len() < MAX_IDLE_PER_KEY {
                idle.push(conn);
            }
            self.entries.push_back((k, idle));
            return;
        }
        if self.entries.len() >= MAX_POOLED_KEYS {
            self.entries.pop_front();
        }
        self.entries
            .push_back((key.map(str::to_string), vec![conn]));
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Endpoint IDs of managed bots are `ep_grokbot_<slug>_<hash>`.
const MANAGED_BOT_ENDPOINT_PREFIX: &str = "ep_grokbot_";

/// Lazily connected, auto-reconnecting daemon client with a non-blocking bounded LRU pool keyed by
/// `Option<codex_session_id>` so concurrent hints never tear down each other's sockets and
/// waiting `mcp.ask(wait_s > 0)` never blocks concurrent `status`/`inbox`/`reply` calls.
pub struct DaemonClient {
    target: DaemonTarget,
    pool: StdMutex<ConnPool>,
    last_daemon_build: Arc<StdMutex<Option<DaemonBuildInfo>>>,
    /// The bot this shim was started for (`--grokbot=<name>`). Only checked here, never sent: the
    /// daemon binds from what it observes itself (Law L9).
    expected_bot: Option<String>,
    /// Managed-bot endpoint each session hint was first bound to. A daemon restart must bind the
    /// same one, or this shim would silently read another, empty inbox. Ordinary sessions are
    /// never pinned: their endpoint may legitimately change when a host is recognized.
    pinned_bots: StdMutex<BTreeMap<Option<String>, String>>,
    next_id: AtomicU64,
    connect_timeout: Duration,
    call_timeout: Duration,
}

impl std::fmt::Debug for DaemonClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonClient")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

fn cookie_string(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let trimmed = text.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        trimmed.to_ascii_lowercase()
    } else {
        raw.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl DaemonClient {
    #[must_use]
    pub fn new(target: DaemonTarget) -> Self {
        Self {
            target,
            pool: StdMutex::new(ConnPool::new()),
            last_daemon_build: Arc::new(StdMutex::new(None)),
            expected_bot: None,
            pinned_bots: StdMutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            connect_timeout: CONNECT_TIMEOUT,
            call_timeout: DEFAULT_CALL_TIMEOUT,
        }
    }

    /// Refuses session-scoped calls unless the daemon binds this shim to the managed bot `slug`.
    #[must_use]
    pub fn with_expected_grokbot_slug(mut self, slug: Option<String>) -> Self {
        self.expected_bot = slug;
        self
    }

    /// Why `conn` must not carry the session-scoped `method`, or `None` when its binding is the
    /// expected one. Remembers the first managed-bot endpoint seen for `codex_session_id`.
    fn binding_problem(
        &self,
        conn: &DedicatedConnection,
        codex_session_id: Option<&str>,
        method: &str,
    ) -> Option<String> {
        let changed = || {
            Some(format!(
                "session binding changed or is not bound to the expected bot endpoint; refusing `{method}`; restart this MCP server and verify --grokbot=<name>"
            ))
        };
        let mut pinned = self.pinned_bots.lock().unwrap_or_else(|e| e.into_inner());
        let key = codex_session_id.map(str::to_string);
        let Some(bound) = conn.bound_endpoint() else {
            if self.expected_bot.is_some() || pinned.contains_key(&key) {
                return changed();
            }
            return Some(format!(
                "session is not bound to an active agent endpoint; refusing `{method}`; restart this MCP server (and verify --grokbot=<name> if multiple bots share this container)"
            ));
        };
        if self.expected_bot.as_ref().is_some_and(|slug| {
            !bound.starts_with(&format!("{MANAGED_BOT_ENDPOINT_PREFIX}{slug}_"))
        }) || pinned.get(&key).is_some_and(|prev| prev != bound)
        {
            return changed();
        }
        if bound.starts_with(MANAGED_BOT_ENDPOINT_PREFIX) {
            if pinned.len() >= MAX_POOLED_KEYS && !pinned.contains_key(&key) {
                pinned.pop_last();
            }
            pinned.insert(key, bound.to_string());
        }
        None
    }

    /// `true` iff `conn` talks to the daemon run this shim reached last.
    fn is_current_boot(&self, conn: &DedicatedConnection) -> bool {
        self.last_daemon_build
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|b| b.boot_id.as_str())
            == conn.boot_id()
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_timeouts(mut self, connect_timeout: Duration, call_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.call_timeout = call_timeout;
        self
    }

    #[must_use]
    pub fn target(&self) -> &DaemonTarget {
        &self.target
    }

    /// Latest `DaemonBuildInfo` observed from `daemon.hello` (`None` for legacy `<= v0.120` daemons).
    #[must_use]
    pub fn last_daemon_build(&self) -> Option<DaemonBuildInfo> {
        self.last_daemon_build
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Shared handle to `last_daemon_build` for `WakeClient`.
    #[must_use]
    pub fn daemon_build_handle(&self) -> Arc<StdMutex<Option<DaemonBuildInfo>>> {
        Arc::clone(&self.last_daemon_build)
    }

    fn checkout(&self, codex_session_id: Option<&str>) -> Option<DedicatedConnection> {
        loop {
            let conn = self
                .pool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .checkout(codex_session_id)?;
            if self.is_current_boot(&conn) {
                return Some(conn);
            }
        }
    }

    fn checkin(&self, codex_session_id: Option<&str>, conn: DedicatedConnection) {
        if !self.is_current_boot(&conn) {
            return;
        }
        self.pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .checkin(codex_session_id, conn);
    }

    /// Ensures an IPC #1 connection for `codex_session_id` has completed `daemon.hello`
    /// (reusing a healthy cached connection when already open) and returns the connected daemon's
    /// `DaemonBuildInfo` (`None` for legacy `<= v0.120` daemons that omit `daemon_build`).
    ///
    /// # Errors
    /// The daemon is unreachable or rejects `daemon.hello`.
    pub async fn ensure_daemon_build(
        &self,
        codex_session_id: Option<&str>,
    ) -> Result<Option<DaemonBuildInfo>, DaemonError> {
        let conn = match self.checkout(codex_session_id) {
            Some(mut c) => {
                if c.check_idle_health().await {
                    c
                } else {
                    drop(c);
                    self.open(codex_session_id).await?
                }
            }
            None => self.open(codex_session_id).await?,
        };
        let build = conn.daemon_build().cloned();
        self.checkin(codex_session_id, conn);
        Ok(build)
    }
    async fn open(
        &self,
        codex_session_id: Option<&str>,
    ) -> Result<DedicatedConnection, DaemonError> {
        let target = self.target.with_codex_session_hint(codex_session_id);
        let mut conn =
            DedicatedConnection::open_with_timeout(&target, self.connect_timeout).await?;
        conn.next_id = self.next_id.fetch_add(100, Ordering::Relaxed);
        if !self.is_current_boot(&conn) {
            // Every idle socket still points at the daemon run that is gone.
            self.pool.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
        *self
            .last_daemon_build
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = conn.daemon_build.clone();
        Ok(conn)
    }

    /// Calls `method` without a per-request Codex thread hint.
    #[cfg(test)]
    pub async fn call<P: Serialize>(&self, method: &str, params: &P) -> Result<Value, DaemonError> {
        self.call_with_hint(method, params, None, None).await
    }

    /// Calls `method`, atomically selecting or re-handshaking the connection for `codex_session_id`
    /// under a single lock so concurrent or unhinted requests never inherit another thread's IPC
    /// binding.
    ///
    /// Takes the active connection out of the cache before awaiting I/O so cancelling or dropping
    /// a call mid-frame can never poison the shared stream.
    ///
    /// Only idempotent read-only methods (`mcp.find_peer`, `mcp.status`, `daemon.status`,
    /// `mcp.guidance`) are auto-retried once after a connection drop; mutating methods surface
    /// [`DaemonError::DisconnectedUncertain`] instead of risking duplicate side effects. A call of
    /// which not one byte was sent is retried once whatever the method.
    ///
    /// `min_daemon_epoch` is checked on the very connection that would carry the request, before every
    /// write including retries, so a daemon downgraded since an earlier check never receives it.
    ///
    /// # Errors
    /// The daemon is older than `min_daemon_epoch` ([`DaemonError::TooOld`], nothing written),
    /// is unreachable, the connection is unbound for a session-scoped method, the call
    /// disconnects/times out mid-flight, the daemon refuses the call, or replies with garbage.
    pub async fn call_with_hint<P: Serialize>(
        &self,
        method: &str,
        params: &P,
        codex_session_id: Option<&str>,
        min_daemon_epoch: Option<u32>,
    ) -> Result<Value, DaemonError> {
        let params =
            serde_json::to_value(params).map_err(|e| DaemonError::Protocol(e.to_string()))?;
        let max_attempts = if is_idempotent_method(method) { 2 } else { 1 };
        let mut attempt = 0usize;
        let mut restart_attempts = 0usize;
        let mut rebind_retried = false;
        let mut resent_unsent = false;
        loop {
            // Check out an idle connection without holding the pool lock across I/O so concurrent
            // calls (including `mcp.status`/`inbox` during a waiting `mcp.ask`) never stall each
            // other, and future cancellation drops any half-written stream cleanly.
            let mut conn = match self.checkout(codex_session_id) {
                Some(mut c) => {
                    if c.check_idle_health().await {
                        c
                    } else {
                        tracing::debug!(
                            %method,
                            "invalidating stale/restarting idle IPC #1 socket before call"
                        );
                        drop(c);
                        self.open(codex_session_id).await?
                    }
                }
                None => self.open(codex_session_id).await?,
            };
            if let Some(required) = min_daemon_epoch {
                let actual = conn.daemon_build().map_or(0, |b| b.shim_epoch);
                if actual < required {
                    self.checkin(codex_session_id, conn);
                    return Err(DaemonError::TooOld { required, actual });
                }
            }
            if requires_bound_endpoint(method)
                && let Some(message) = self.binding_problem(&conn, codex_session_id, method)
            {
                // Never cache an unbound or wrongly bound connection for session-scoped calls;
                // drop it and retry a fresh handshake once after a short delay before failing
                // closed.
                drop(conn);
                if !rebind_retried {
                    rebind_retried = true;
                    tracing::debug!(
                        %method,
                        "IPC #1 handshake returned no or an unexpected endpoint; re-handshaking once"
                    );
                    tokio::time::sleep(UNBOUND_REHANDSHAKE_DELAY).await;
                    continue;
                }
                return Err(DaemonError::Rejected {
                    code: -32001,
                    message,
                });
            }
            match conn
                .call_with_timeout(method, &params, self.call_timeout)
                .await
            {
                Ok(val) => {
                    self.checkin(codex_session_id, conn);
                    return Ok(val);
                }
                Err(DaemonError::Rejected {
                    code: DAEMON_RESTARTING_CODE,
                    message,
                }) => {
                    drop(conn);
                    if let Some(&delay_ms) = RESTART_RETRY_DELAYS_MS.get(restart_attempts) {
                        restart_attempts += 1;
                        tracing::debug!(
                            %method,
                            restart_attempts,
                            delay_ms,
                            %message,
                            "daemon rejected pre-dispatch during restart drain (-32050); reconnecting"
                        );
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        continue;
                    }
                    return Err(DaemonError::Rejected {
                        code: DAEMON_RESTARTING_CODE,
                        message,
                    });
                }
                Err(err @ (DaemonError::Rejected { .. } | DaemonError::Unsupported(_))) => {
                    self.checkin(codex_session_id, conn);
                    return Err(err);
                }
                Err(DaemonError::Unavailable(m)) => {
                    let nothing_sent = conn.nothing_sent;
                    drop(conn);
                    if nothing_sent && !resent_unsent {
                        resent_unsent = true;
                        tracing::debug!(%method, %m, "dead idle connection; sending on a fresh one");
                        continue;
                    }
                    if attempt + 1 < max_attempts {
                        attempt += 1;
                        tracing::debug!(%method, %m, "daemon connection dropped; retrying idempotent call");
                        continue;
                    }
                    if !is_idempotent_method(method) {
                        return Err(DaemonError::DisconnectedUncertain {
                            method: method.to_string(),
                            detail: m,
                        });
                    }
                    return Err(DaemonError::Unavailable(m));
                }
                Err(DaemonError::Protocol(m)) => {
                    drop(conn);
                    return Err(DaemonError::Protocol(m));
                }
                Err(
                    err @ (DaemonError::DisconnectedUncertain { .. } | DaemonError::TooOld { .. }),
                ) => {
                    drop(conn);
                    return Err(err);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use agentchat_platform_portable::PortableIpc;
    use serde_json::json;
    use tokio::sync::Mutex;

    use super::*;

    fn temp_target(label: &str) -> (std::path::PathBuf, DaemonTarget) {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentchat-mcp-daemon-{label}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let endpoint = dir.join("d.sock").to_string_lossy().into_owned();
        let cookie_path = dir.join("ipc.cookie");
        std::fs::write(&cookie_path, [0x2a_u8; 32]).unwrap();
        let target = DaemonTarget {
            ipc: Arc::new(PortableIpc),
            endpoint,
            endpoint_file: None,
            cookie_path,
            shim: ShimContext::default(),
        };
        (dir, target)
    }

    async fn read_json_line(
        lines: &mut tokio::io::Lines<BufReader<tokio::io::ReadHalf<Box<dyn IpcStream>>>>,
    ) -> Option<Value> {
        lines
            .next_line()
            .await
            .ok()
            .flatten()
            .map(|l| serde_json::from_str(&l).unwrap())
    }

    async fn reply_ok(w: &mut tokio::io::WriteHalf<Box<dyn IpcStream>>, id: &Value, result: Value) {
        let resp = json!({ "jsonrpc": "2.0", "id": id, "result": result });
        w.write_all(format!("{resp}\n").as_bytes()).await.unwrap();
        w.flush().await.unwrap();
    }

    #[test]
    fn shim_context_only_forwards_allowlisted_markers() {
        let env = |k: &str| match k {
            "HC_TERMINAL_ID" => Some("t-7".to_string()),
            "HERDR_ENV" => Some(String::new()),
            "CLAUDECODE" => Some("1".to_string()),
            "TERM_PROGRAM" => Some("ghostty".to_string()),
            "AWS_SECRET_ACCESS_KEY" => Some("nope".to_string()),
            _ => None,
        };
        let ctx = shim_context(env, Some("/work".into()));
        assert_eq!(ctx.markers.len(), 1);
        assert_eq!(
            ctx.markers.get("HC_TERMINAL_ID").map(String::as_str),
            Some("t-7")
        );
        assert_eq!(ctx.cwd.as_deref(), Some("/work"));
    }

    #[test]
    fn cookie_encoding() {
        assert_eq!(cookie_string(&[1, 2]), "0102");
        assert_eq!(cookie_string("AB".repeat(32).as_bytes()), "ab".repeat(32));
    }

    #[test]
    fn idempotent_method_allowlist() {
        for m in ["mcp.find_peer", "mcp.status", "daemon.status"] {
            assert!(is_idempotent_method(m), "{m} should be idempotent");
        }
        for m in [
            "mcp.ask",
            "mcp.reply",
            "mcp.share_session",
            "mcp.inbox",
            "share.set_mode",
            "unknown.method",
        ] {
            assert!(!is_idempotent_method(m), "{m} must not auto-retry");
        }
    }

    #[tokio::test]
    async fn idempotent_methods_auto_retry_once_on_disconnect() {
        for method in ["mcp.find_peer", "mcp.status", "daemon.status"] {
            let (dir, target) = temp_target("retry-ok");
            let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
            let method_owned = method.to_string();
            let attempts = Arc::new(AtomicUsize::new(0));
            let attempts_srv = Arc::clone(&attempts);
            let server = tokio::spawn(async move {
                // Connection 1: accept hello, read method call, drop connection without replying.
                let conn1 = listener.accept().await.unwrap();
                let (r1, mut w1) = tokio::io::split(conn1.stream);
                let mut l1 = BufReader::new(r1).lines();
                let hello1 = read_json_line(&mut l1).await.unwrap();
                assert_eq!(hello1["method"], "daemon.hello");
                reply_ok(
                    &mut w1,
                    &hello1["id"],
                    json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_test" }),
                )
                .await;
                let call1 = read_json_line(&mut l1).await.unwrap();
                assert_eq!(call1["method"], method_owned);
                attempts_srv.fetch_add(1, Ordering::SeqCst);
                drop((l1, w1));

                // Connection 2: retry succeeds.
                let conn2 = listener.accept().await.unwrap();
                let (r2, mut w2) = tokio::io::split(conn2.stream);
                let mut l2 = BufReader::new(r2).lines();
                let hello2 = read_json_line(&mut l2).await.unwrap();
                reply_ok(
                    &mut w2,
                    &hello2["id"],
                    json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_test" }),
                )
                .await;
                let call2 = read_json_line(&mut l2).await.unwrap();
                assert_eq!(call2["method"], method_owned);
                attempts_srv.fetch_add(1, Ordering::SeqCst);
                reply_ok(&mut w2, &call2["id"], json!({ "ok": true })).await;
            });

            let client = DaemonClient::new(target);
            let res = client.call(method, &json!({})).await.unwrap();
            assert_eq!(res["ok"], true);
            server.await.unwrap();
            assert_eq!(attempts.load(Ordering::SeqCst), 2);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn mutating_methods_never_auto_retry_on_ambiguous_disconnect() {
        for method in ["mcp.ask", "mcp.reply", "mcp.share_session", "mcp.inbox"] {
            let (dir, target) = temp_target("no-retry");
            let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
            let method_owned = method.to_string();
            let mutating_calls = Arc::new(AtomicUsize::new(0));
            let mutating_calls_srv = Arc::clone(&mutating_calls);
            let server = tokio::spawn(async move {
                // Connection 1: accept hello, read mutating call, drop connection mid-call.
                let conn1 = listener.accept().await.unwrap();
                let (r1, mut w1) = tokio::io::split(conn1.stream);
                let mut l1 = BufReader::new(r1).lines();
                let hello1 = read_json_line(&mut l1).await.unwrap();
                reply_ok(
                    &mut w1,
                    &hello1["id"],
                    json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_test" }),
                )
                .await;
                let call1 = read_json_line(&mut l1).await.unwrap();
                assert_eq!(call1["method"], method_owned);
                mutating_calls_srv.fetch_add(1, Ordering::SeqCst);
                drop((l1, w1));

                // Connection 2: must ONLY be opened by the subsequent `daemon.status` check, never
                // by an automatic retry of the mutating method.
                let conn2 = listener.accept().await.unwrap();
                let (r2, mut w2) = tokio::io::split(conn2.stream);
                let mut l2 = BufReader::new(r2).lines();
                let hello2 = read_json_line(&mut l2).await.unwrap();
                reply_ok(
                    &mut w2,
                    &hello2["id"],
                    json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_test" }),
                )
                .await;
                let call2 = read_json_line(&mut l2).await.unwrap();
                assert_eq!(
                    call2["method"], "daemon.status",
                    "mutating method {method_owned} must not be retried"
                );
                reply_ok(&mut w2, &call2["id"], json!({ "running": true })).await;
            });

            let client = DaemonClient::new(target);
            let err = client.call(method, &json!({})).await.unwrap_err();
            assert!(
                matches!(&err, DaemonError::DisconnectedUncertain { method: m, .. } if m == method),
                "unexpected error for {method}: {err:?}"
            );
            assert!(err.to_string().contains("may already have been applied"));
            assert_eq!(mutating_calls.load(Ordering::SeqCst), 1);

            // Subsequent read-only call cleanly reconnects on a fresh connection.
            let status = client.call("daemon.status", &json!({})).await.unwrap();
            assert_eq!(status["running"], true);
            server.await.unwrap();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn codex_session_hint_rehandshakes_only_when_thread_changes_and_handles_none_and_concurrency()
     {
        let (dir, target) = temp_target("codex-hint");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let release_first = Arc::new(tokio::sync::Notify::new());
        let first_in_flight = Arc::new(tokio::sync::Notify::new());
        let release_srv = Arc::clone(&release_first);
        let in_flight_srv = Arc::clone(&first_in_flight);
        let server = tokio::spawn(async move {
            let mut pairings: Vec<(Option<String>, String)> = Vec::new();
            // Connection 1: thread A, two calls (second held briefly to race concurrent B).
            let conn1 = listener.accept().await.unwrap();
            let (r1, mut w1) = tokio::io::split(conn1.stream);
            let mut l1 = BufReader::new(r1).lines();
            let hello1 = read_json_line(&mut l1).await.unwrap();
            let h1 = hello1["params"]["shim"]["markers"]
                .get(CODEX_SESSION_MARKER)
                .and_then(Value::as_str)
                .map(ToString::to_string);
            reply_ok(
                &mut w1,
                &hello1["id"],
                json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_codex_a" }),
            )
            .await;
            let c1 = read_json_line(&mut l1).await.unwrap();
            pairings.push((h1.clone(), c1["params"]["tag"].as_str().unwrap().into()));
            reply_ok(&mut w1, &c1["id"], json!({ "ok": true })).await;
            let c2 = read_json_line(&mut l1).await.unwrap();
            pairings.push((h1.clone(), c2["params"]["tag"].as_str().unwrap().into()));
            in_flight_srv.notify_one();
            release_srv.notified().await;
            reply_ok(&mut w1, &c2["id"], json!({ "ok": true })).await;

            // Connection 2 & 3: one None call and one B call (in whatever order waiters acquire the lock).
            for _ in 0..2 {
                let conn = listener.accept().await.unwrap();
                let (r, mut w) = tokio::io::split(conn.stream);
                let mut l = BufReader::new(r).lines();
                let hello = read_json_line(&mut l).await.unwrap();
                let h = hello["params"]["shim"]["markers"]
                    .get(CODEX_SESSION_MARKER)
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                reply_ok(
                    &mut w,
                    &hello["id"],
                    json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_any" }),
                )
                .await;
                let c = read_json_line(&mut l).await.unwrap();
                pairings.push((h, c["params"]["tag"].as_str().unwrap().into()));
                reply_ok(&mut w, &c["id"], json!({ "ok": true })).await;
            }
            pairings
        });

        let client = Arc::new(DaemonClient::new(target));
        let a = "01a26122-aaaa-7000-8000-000000000001";
        let b = "01a26122-bbbb-7000-8000-000000000002";
        client
            .call_with_hint("daemon.status", &json!({"tag": "A1"}), Some(a), None)
            .await
            .unwrap();

        let c_a2 = Arc::clone(&client);
        let t_a2 = tokio::spawn(async move {
            c_a2.call_with_hint("daemon.status", &json!({"tag": "A2"}), Some(a), None)
                .await
                .unwrap();
        });
        first_in_flight.notified().await;

        let c_none = Arc::clone(&client);
        let t_none = tokio::spawn(async move {
            c_none
                .call_with_hint("daemon.status", &json!({"tag": "NONE"}), None, None)
                .await
                .unwrap();
        });
        let c_b = Arc::clone(&client);
        let t_b = tokio::spawn(async move {
            c_b.call_with_hint("daemon.status", &json!({"tag": "B1"}), Some(b), None)
                .await
                .unwrap();
        });
        tokio::task::yield_now().await;
        release_first.notify_one();

        t_a2.await.unwrap();
        t_none.await.unwrap();
        t_b.await.unwrap();
        let pairings = server.await.unwrap();
        assert_eq!(pairings.len(), 4);
        assert_eq!(pairings[0], (Some(a.to_string()), "A1".to_string()));
        assert_eq!(pairings[1], (Some(a.to_string()), "A2".to_string()));
        assert!(pairings.contains(&(None, "NONE".to_string())));
        assert!(pairings.contains(&(Some(b.to_string()), "B1".to_string())));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unbound_shim_refuses_session_scoped_methods() {
        let (dir, target) = temp_target("unbound");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let server = tokio::spawn(async move {
            // Unbound connections are never cached; accept each handshake until daemon.status arrives.
            loop {
                let conn = listener.accept().await.unwrap();
                let (r, mut w) = tokio::io::split(conn.stream);
                let mut l = BufReader::new(r).lines();
                let hello = read_json_line(&mut l).await.unwrap();
                assert_eq!(hello["method"], "daemon.hello");
                reply_ok(
                    &mut w,
                    &hello["id"],
                    json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": null }),
                )
                .await;
                // Only daemon.status should reach the server; mcp.ask / mcp.connect must be refused locally.
                if let Some(next) = read_json_line(&mut l).await {
                    assert_eq!(next["method"], "daemon.status");
                    reply_ok(&mut w, &next["id"], json!({ "running": true })).await;
                    break;
                }
            }
        });

        let client = DaemonClient::new(target);
        for method in ["mcp.ask", "mcp.connect"] {
            let err = client.call(method, &json!({})).await.unwrap_err();
            assert!(
                matches!(err, DaemonError::Rejected { code: -32001, .. }),
                "expected unbound rejection for {method}, got {err:?}"
            );
        }
        let status = client.call("daemon.status", &json!({})).await.unwrap();
        assert_eq!(status["running"], true);
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stalled_call_times_out_and_next_call_uses_fresh_connection() {
        let (dir, target) = temp_target("stall-timeout");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let server = tokio::spawn(async move {
            // Connection 1 stalls after receiving partial response bytes.
            let conn1 = listener.accept().await.unwrap();
            let (r1, mut w1) = tokio::io::split(conn1.stream);
            let mut l1 = BufReader::new(r1).lines();
            let hello1 = read_json_line(&mut l1).await.unwrap();
            reply_ok(
                &mut w1,
                &hello1["id"],
                json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_1" }),
            )
            .await;
            let _call1 = read_json_line(&mut l1).await.unwrap();
            w1.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"res")
                .await
                .unwrap();
            w1.flush().await.unwrap();

            // Connection 2 replies cleanly.
            let conn2 = listener.accept().await.unwrap();
            let (r2, mut w2) = tokio::io::split(conn2.stream);
            let mut l2 = BufReader::new(r2).lines();
            let hello2 = read_json_line(&mut l2).await.unwrap();
            reply_ok(
                &mut w2,
                &hello2["id"],
                json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_1" }),
            )
            .await;
            let call2 = read_json_line(&mut l2).await.unwrap();
            assert_eq!(call2["method"], "daemon.status");
            reply_ok(&mut w2, &call2["id"], json!({ "running": true })).await;
            drop((l1, w1));
        });

        let client = DaemonClient::new(target)
            .with_timeouts(Duration::from_millis(500), Duration::from_millis(80));
        let err = client.call("mcp.ask", &json!({})).await.unwrap_err();
        assert!(
            matches!(err, DaemonError::DisconnectedUncertain { .. }),
            "{err:?}"
        );
        let ok = client.call("daemon.status", &json!({})).await.unwrap();
        assert_eq!(ok["running"], true);
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn daemon_restarting_notification_invalidates_idle_ipc1_before_mutating_call() {
        let (dir, target) = temp_target("restarting-ipc1");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let (restarting_sent_tx, restarting_sent_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            // Connection 1: hello, status call, then daemon sends `daemon.restarting` while idle.
            let conn1 = listener.accept().await.unwrap();
            let (r1, mut w1) = tokio::io::split(conn1.stream);
            let mut l1 = BufReader::new(r1).lines();
            let hello1 = read_json_line(&mut l1).await.unwrap();
            assert_eq!(
                hello1["params"]["client_build"]["release"],
                agentchat_brand::RELEASE_VERSION
            );
            reply_ok(
                &mut w1,
                &hello1["id"],
                json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_1" }),
            )
            .await;
            let st = read_json_line(&mut l1).await.unwrap();
            reply_ok(&mut w1, &st["id"], json!({ "running": true })).await;
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "daemon.restarting",
                "params": { "reason": "self-update" }
            });
            w1.write_all(format!("{notif}\n").as_bytes()).await.unwrap();
            w1.flush().await.unwrap();
            let _ = restarting_sent_tx.send(());

            // Connection 2: mutating `mcp.reply` arrives cleanly on fresh connection!
            let conn2 = listener.accept().await.unwrap();
            let (r2, mut w2) = tokio::io::split(conn2.stream);
            let mut l2 = BufReader::new(r2).lines();
            let hello2 = read_json_line(&mut l2).await.unwrap();
            reply_ok(
                &mut w2,
                &hello2["id"],
                json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_1" }),
            )
            .await;
            let reply_call = read_json_line(&mut l2).await.unwrap();
            assert_eq!(reply_call["method"], "mcp.reply");
            reply_ok(&mut w2, &reply_call["id"], json!({ "state": "completed" })).await;
        });

        let client = DaemonClient::new(target);
        client.call("daemon.status", &json!({})).await.unwrap();
        restarting_sent_rx.await.unwrap();
        // Give the kernel pipe a moment so the notification bytes are readable on idle IPC #1.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let res = client.call("mcp.reply", &json!({})).await.unwrap();
        assert_eq!(res["state"], "completed");
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dedicated_connection_retries_transient_32000_cookie_race() {
        let (dir, target) = temp_target("cookie-race");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let cookie_path = target.cookie_path.clone();
        let server = tokio::spawn(async move {
            // Attempt 1: reject with -32000 and rotate cookie file on disk.
            let conn1 = listener.accept().await.unwrap();
            let (r1, mut w1) = tokio::io::split(conn1.stream);
            let mut l1 = BufReader::new(r1).lines();
            let hello1 = read_json_line(&mut l1).await.unwrap();
            std::fs::write(&cookie_path, "bb".repeat(32)).unwrap();
            let err = json!({
                "jsonrpc": "2.0",
                "id": hello1["id"],
                "error": { "code": -32000, "message": "invalid ipc cookie" }
            });
            w1.write_all(format!("{err}\n").as_bytes()).await.unwrap();
            w1.flush().await.unwrap();

            // Attempt 2: client re-reads updated cookie and succeeds!
            let conn2 = listener.accept().await.unwrap();
            let (r2, mut w2) = tokio::io::split(conn2.stream);
            let mut l2 = BufReader::new(r2).lines();
            let hello2 = read_json_line(&mut l2).await.unwrap();
            assert_eq!(hello2["params"]["cookie"], "bb".repeat(32));
            reply_ok(
                &mut w2,
                &hello2["id"],
                json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_1" }),
            )
            .await;
            let call = read_json_line(&mut l2).await.unwrap();
            reply_ok(&mut w2, &call["id"], json!({ "running": true })).await;
        });

        let client = DaemonClient::new(target);
        let res = client.call("daemon.status", &json!({})).await.unwrap();
        assert_eq!(res["running"], true);
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unbound_ipc1_connection_is_never_cached_and_recovers_via_rehandshake() {
        let (dir, target) = temp_target("unbound-recover");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let server = tokio::spawn(async move {
            // Connection 1: unbound hello -> client must drop & re-handshake.
            let conn1 = listener.accept().await.unwrap();
            let (r1, mut w1) = tokio::io::split(conn1.stream);
            let mut l1 = BufReader::new(r1).lines();
            let hello1 = read_json_line(&mut l1).await.unwrap();
            reply_ok(
                &mut w1,
                &hello1["id"],
                json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": null }),
            )
            .await;

            // Connection 2: bound hello -> mcp.inbox succeeds.
            let conn2 = listener.accept().await.unwrap();
            let (r2, mut w2) = tokio::io::split(conn2.stream);
            let mut l2 = BufReader::new(r2).lines();
            let hello2 = read_json_line(&mut l2).await.unwrap();
            reply_ok(
                &mut w2,
                &hello2["id"],
                json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_1" }),
            )
            .await;
            let inbox = read_json_line(&mut l2).await.unwrap();
            assert_eq!(inbox["method"], "mcp.inbox");
            reply_ok(&mut w2, &inbox["id"], json!({ "items": [] })).await;
        });

        let client = DaemonClient::new(target);
        let res = client
            .call_with_hint("mcp.inbox", &json!({}), None, None)
            .await
            .unwrap();
        assert_eq!(res["items"], json!([]));
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pool_reuses_per_codex_hint_and_waiting_ask_does_not_block_status() {
        let (dir, target) = temp_target("pool-and-waiting-ask");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let hellos = Arc::new(AtomicUsize::new(0));
        let hellos_srv = Arc::clone(&hellos);
        let (ask_release_tx, ask_release_rx) = tokio::sync::oneshot::channel::<()>();
        let ask_release_rx = Arc::new(Mutex::new(Some(ask_release_rx)));
        let server = tokio::spawn(async move {
            let mut tasks = Vec::new();
            // Accept 3 connections: hint A, hint B, and transient waiting mcp.ask.
            for _ in 0..3 {
                let conn = listener.accept().await.unwrap();
                let hellos_c = Arc::clone(&hellos_srv);
                let ask_rx_c = Arc::clone(&ask_release_rx);
                tasks.push(tokio::spawn(async move {
                    let (r, mut w) = tokio::io::split(conn.stream);
                    let mut lines = BufReader::new(r).lines();
                    let Some(hello) = read_json_line(&mut lines).await else {
                        return;
                    };
                    hellos_c.fetch_add(1, Ordering::SeqCst);
                    reply_ok(
                        &mut w,
                        &hello["id"],
                        json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_1" }),
                    )
                    .await;
                    while let Some(call) = read_json_line(&mut lines).await {
                        if call["method"] == "mcp.ask" {
                            if let Some(rx) = ask_rx_c.lock().await.take() {
                                let _ = rx.await;
                            }
                            reply_ok(&mut w, &call["id"], json!({ "state": "completed" })).await;
                        } else {
                            reply_ok(&mut w, &call["id"], json!({ "ok": true })).await;
                        }
                    }
                }));
            }
            for t in tasks {
                let _ = t.await;
            }
        });

        let client = Arc::new(DaemonClient::new(target));
        // Alternating between two Codex hints must reuse pooled connections (<= 2 hellos).
        for _ in 0..3 {
            client
                .call_with_hint("mcp.status", &json!({}), Some("th-a"), None)
                .await
                .unwrap();
            client
                .call_with_hint("mcp.status", &json!({}), Some("th-b"), None)
                .await
                .unwrap();
        }
        assert_eq!(hellos.load(Ordering::SeqCst), 2);

        // Start a waiting mcp.ask(wait_s=5) on hint A; concurrent mcp.status on hint A must
        // complete promptly without waiting for the slow ask!
        let c_ask = Arc::clone(&client);
        let ask_task = tokio::spawn(async move {
            c_ask
                .call_with_hint("mcp.ask", &json!({ "wait_s": 5 }), Some("th-a"), None)
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let started = tokio::time::Instant::now();
        let st = client
            .call_with_hint("mcp.status", &json!({}), Some("th-a"), None)
            .await
            .unwrap();
        assert_eq!(st["ok"], true);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "status must not block behind waiting ask: {:?}",
            started.elapsed()
        );
        let _ = ask_release_tx.send(());
        let ask_res = ask_task.await.unwrap();
        assert_eq!(ask_res["state"], "completed");
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A default-endpoint target whose "daemon" is a script that logs its arguments to
    /// `spawns.log` and exits with `exit_code`.
    #[cfg(unix)]
    fn autostart_target(label: &str, requested: bool, exit_code: i32) -> (PathBuf, DaemonTarget) {
        use std::os::unix::fs::PermissionsExt as _;

        let (dir, mut target) = temp_target(label);
        let bin = dir.join("agentchatd");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\necho \"$* clean=$AGENTCHAT_DAEMON_CLEAN_ENV\" >> '{}'\nexit {exit_code}\n",
                dir.join("spawns.log").display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        target.endpoint_file = Some(EndpointDiscovery {
            file: dir.join("daemon.endpoint"),
            autostart: Arc::new(DaemonAutostart {
                state_dir: dir.clone(),
                host_profile: dir.join("host-profile.json"),
                requested,
                daemon_bin: Some(bin),
                last_attempt: tokio::sync::Mutex::new(None),
            }),
        });
        (dir, target)
    }

    #[cfg(unix)]
    fn spawns(dir: &std::path::Path) -> usize {
        std::fs::read_to_string(dir.join("spawns.log"))
            .unwrap_or_default()
            .lines()
            .inspect(|args| assert_eq!(*args, "--daemonize clean=1"))
            .count()
    }

    /// Listens on `target` once the fake daemon ran, answering every hello with `reply`.
    #[cfg(unix)]
    fn listen_after_spawn(
        dir: PathBuf,
        target: &DaemonTarget,
        reply: Value,
    ) -> tokio::task::JoinHandle<()> {
        let endpoint = target.endpoint.clone();
        tokio::spawn(async move {
            while spawns(&dir) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let listener = PortableIpc.bind(&endpoint).await.unwrap();
            loop {
                let conn = listener.accept().await.unwrap();
                let reply = reply.clone();
                tokio::spawn(async move {
                    let (r, mut w) = tokio::io::split(conn.stream);
                    let mut lines = BufReader::new(r).lines();
                    if let Some(hello) = read_json_line(&mut lines).await {
                        let mut resp = reply;
                        resp["jsonrpc"] = json!("2.0");
                        resp["id"] = hello["id"].clone();
                        let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
                        let _ = lines.next_line().await;
                    }
                });
            }
        })
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_missing_daemon_is_started_once_for_concurrent_calls() {
        let (dir, target) = autostart_target("start-once", true, 0);
        let server = listen_after_spawn(
            dir.clone(),
            &target,
            json!({ "result": { "ipc_version": 1, "bound_endpoint": "ep_test" } }),
        );
        let wake = target.clone();
        let (a, b, c) = tokio::join!(
            DedicatedConnection::open(&target),
            DedicatedConnection::open(&wake),
            DedicatedConnection::open(&target),
        );
        for conn in [a, b, c] {
            assert_eq!(conn.unwrap().bound_endpoint(), Some("ep_test"));
        }
        assert_eq!(spawns(&dir), 1);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_daemon_that_rejects_us_is_never_started_again() {
        for code in [-32000, -32001] {
            let (dir, target) = autostart_target("rejects", true, 0);
            // Something is already listening, so only the refusal is seen.
            std::fs::write(dir.join("spawns.log"), "--daemonize clean=1\n").unwrap();
            let server = listen_after_spawn(
                dir.clone(),
                &target,
                json!({ "error": { "code": code, "message": "no" } }),
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
            let err = DedicatedConnection::open(&target).await.err();
            assert!(
                matches!(err, Some(DaemonError::Rejected { code: c, .. }) if c == code),
                "{err:?}"
            );
            assert_eq!(spawns(&dir), 1, "nothing may be spawned on {code}");
            server.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_start_is_not_repeated_during_the_cooldown() {
        let (dir, target) = autostart_target("cooldown", true, 1);
        for _ in 0..3 {
            let err = DedicatedConnection::open(&target).await.err();
            assert!(matches!(err, Some(DaemonError::Unavailable(_))), "{err:?}");
        }
        assert_eq!(spawns(&dir), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nothing_is_started_when_disabled_updating_or_not_on_demand() {
        // Standard install: nobody asked for on-demand starts.
        let (dir, target) = autostart_target("standard", false, 1);
        std::fs::write(dir.join("install.json"), r#"{"supervisor":"systemd-user"}"#).unwrap();
        assert!(!target.maybe_autostart_daemon().await);
        assert_eq!(spawns(&dir), 0);

        // The receipt opts in, but the user turned automatic starts off.
        std::fs::write(dir.join("install.json"), r#"{"supervisor":"on_demand"}"#).unwrap();
        std::fs::write(dir.join("daemon.disabled"), "").unwrap();
        assert!(!target.maybe_autostart_daemon().await);
        assert_eq!(spawns(&dir), 0);
        std::fs::remove_file(dir.join("daemon.disabled")).unwrap();

        // An update is running.
        std::fs::create_dir_all(dir.join("locks")).unwrap();
        let lock = std::fs::File::create(dir.join("locks/self-update.lock")).unwrap();
        lock.try_lock().unwrap();
        assert!(!target.maybe_autostart_daemon().await);
        assert_eq!(spawns(&dir), 0);
        drop(lock);

        // With nothing in the way the receipt alone is enough.
        assert!(!target.maybe_autostart_daemon().await);
        assert_eq!(spawns(&dir), 1);
        let _ = std::fs::remove_dir_all(&dir);

        // `launchd-user` also autostart-kickstarts, while respecting `daemon.disabled` and update lock.
        let (dir, target) = autostart_target("launchd-user", false, 1);
        std::fs::write(dir.join("install.json"), r#"{"supervisor":"launchd-user"}"#).unwrap();
        std::fs::write(dir.join("daemon.disabled"), "").unwrap();
        assert!(!target.maybe_autostart_daemon().await);
        assert_eq!(spawns(&dir), 0);
        std::fs::remove_file(dir.join("daemon.disabled")).unwrap();
        assert!(!target.maybe_autostart_daemon().await);
        assert_eq!(spawns(&dir), 1);
        let _ = std::fs::remove_dir_all(&dir);

        // macOS dev installs without an install receipt still autostart; Linux without receipt does not.
        let (dir, target) = autostart_target("macos-dev-no-receipt", false, 1);
        let autostart = &target.endpoint_file.as_ref().unwrap().autostart;
        assert!(autostart.receipt_enables_autostart("macos"));
        assert!(!autostart.receipt_enables_autostart("linux"));
        std::fs::write(dir.join("install.json"), r#"{"supervisor":"launchd-user"}"#).unwrap();
        assert!(autostart.receipt_enables_autostart("macos"));
        assert!(autostart.receipt_enables_autostart("linux"));
        std::fs::write(dir.join("install.json"), r#"{"supervisor":"systemd-user"}"#).unwrap();
        assert!(!autostart.receipt_enables_autostart("macos"));
        assert!(!autostart.receipt_enables_autostart("linux"));
        let _ = std::fs::remove_dir_all(&dir);

        // So is the host profile, when it names a managed container.
        let (dir, target) = autostart_target("host-profile", false, 1);
        std::fs::write(dir.join("install.json"), r#"{"supervisor":"systemd-user"}"#).unwrap();
        for (pin, want) in [
            ("{}", 0),
            (r#"{"runtime_profile":"standard"}"#, 0),
            (r#"{"runtime_profile":"grokbot"}"#, 1),
        ] {
            std::fs::write(dir.join("host-profile.json"), pin).unwrap();
            assert!(!target.maybe_autostart_daemon().await);
            assert_eq!(spawns(&dir), want, "{pin}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_abandoned_start_leaves_no_zombie() {
        let (dir, target) = autostart_target("zombie", true, 0);
        let bin = dir.join("agentchatd");
        let pid_file = dir.join("pid");
        std::fs::write(
            &bin,
            format!("#!/bin/sh\necho $$ > '{}'\nsleep 0.3\n", pid_file.display()),
        )
        .unwrap();
        let autostart = &target.endpoint_file.as_ref().unwrap().autostart;
        let given_up = tokio::time::timeout(Duration::from_millis(100), autostart.spawn()).await;
        assert!(given_up.is_err());
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        let status = PathBuf::from("/proc").join(pid.trim());
        for _ in 0..300 {
            if !status.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!status.exists(), "the child was never reaped");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_explicit_endpoint_never_starts_a_daemon() {
        let paths = agentchat_platform_portable::PortablePaths::rooted(std::path::Path::new("/r"));
        let target = |endpoint| {
            DaemonTarget::local(
                Arc::new(PortableIpc),
                &paths,
                endpoint,
                ShimContext::default(),
                true,
            )
        };
        assert!(target(Some("/tmp/other.sock")).endpoint_file.is_none());
        assert!(target(None).endpoint_file.is_some());
        assert!(target(Some("  ")).endpoint_file.is_some());
    }

    /// One `daemon.hello` answer: the endpoint it binds and the daemon run it comes from.
    fn hello_answer(bound: Option<&str>, boot: &str) -> Value {
        json!({
            "ipc_version": 1,
            "view_contract": 1,
            "bound_endpoint": bound,
            "daemon_build": {
                "release": "0.146",
                "boot_id": boot,
                "shim_epoch": 7,
                "min_recommended_shim_epoch": 1,
                "min_required_shim_epoch": 0,
                "guidance_rev": "r"
            }
        })
    }

    /// Serves one connection per `(bound endpoint, boot, calls)` and hangs up after `calls`
    /// answered calls. Returns every method called, in order.
    async fn serve_bindings(
        listener: Box<dyn agentchat_platform_api::IpcListener>,
        script: Vec<(Option<&'static str>, &'static str, usize)>,
    ) -> Vec<String> {
        let mut seen = Vec::new();
        for (bound, boot, calls) in script {
            let conn = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(conn.stream);
            let mut l = BufReader::new(r).lines();
            let hello = read_json_line(&mut l).await.unwrap();
            reply_ok(&mut w, &hello["id"], hello_answer(bound, boot)).await;
            for _ in 0..calls {
                let Some(call) = read_json_line(&mut l).await else {
                    break;
                };
                seen.push(call["method"].as_str().unwrap().to_string());
                reply_ok(&mut w, &call["id"], json!({ "items": [] })).await;
            }
        }
        seen
    }

    async fn inbox(client: &DaemonClient) -> Result<Value, DaemonError> {
        client.call("mcp.inbox", &json!({})).await
    }

    fn is_wrong_binding(res: &Result<Value, DaemonError>) -> bool {
        matches!(res, Err(DaemonError::Rejected { code: -32001, message })
            if message.contains("restart this MCP server") && message.contains("--grokbot=<name>"))
    }

    #[tokio::test]
    async fn a_bot_shim_never_reads_another_endpoints_inbox_after_a_restart() {
        const BOT: &str = "ep_grokbot_it-bot_aa412cb778a96a59";
        // Started with `--grokbot=it-bot`, or pinned by its first binding.
        for slug in [Some("it-bot".to_string()), None] {
            for lost in [Some("ep_mcp_4242"), Some("ep_grokbot_lead_00"), None] {
                let (dir, target) = temp_target("bot-binding");
                let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
                let server = tokio::spawn(serve_bindings(
                    listener,
                    vec![
                        (Some(BOT), "b1", 1),
                        (lost, "b2", 0),
                        (lost, "b2", 0),
                        (Some(BOT), "b2", 1),
                    ],
                ));
                let client = DaemonClient::new(target).with_expected_grokbot_slug(slug.clone());
                inbox(&client).await.unwrap();
                let res = inbox(&client).await;
                assert!(is_wrong_binding(&res), "{slug:?} {lost:?}: {res:?}");
                inbox(&client).await.unwrap();
                assert_eq!(server.await.unwrap(), ["mcp.inbox"; 2]);
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }

    #[tokio::test]
    async fn a_bot_shim_refuses_a_first_binding_that_is_not_its_bot() {
        let (dir, target) = temp_target("bot-first-binding");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let server = tokio::spawn(serve_bindings(
            listener,
            // `it-bot-2` shares the name's prefix but is another bot.
            vec![
                (Some("ep_mcp_1"), "b1", 0),
                (Some("ep_grokbot_it-bot-2_00"), "b1", 0),
            ],
        ));
        let client = DaemonClient::new(target).with_expected_grokbot_slug(Some("it-bot".into()));
        let res = inbox(&client).await;
        assert!(is_wrong_binding(&res), "{res:?}");
        assert!(server.await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_ordinary_session_may_move_to_a_better_endpoint() {
        let (dir, target) = temp_target("desktop-merge");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let server = tokio::spawn(serve_bindings(
            listener,
            vec![
                (Some("ep_mcp_4242"), "b1", 1),
                (Some("ep_claude_native"), "b2", 1),
            ],
        ));
        let client = DaemonClient::new(target);
        inbox(&client).await.unwrap();
        inbox(&client).await.unwrap();
        assert_eq!(server.await.unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Accepts reads forever, but every write fails before a byte is taken.
    struct DeadWriter;

    impl tokio::io::AsyncRead for DeadWriter {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for DeadWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn dead_connection(boot: Option<&str>) -> DedicatedConnection {
        let (r, writer) = tokio::io::split(Box::new(DeadWriter) as Box<dyn IpcStream>);
        DedicatedConnection {
            reader: BufReader::new(r),
            writer,
            next_id: 1,
            bound_endpoint: Some("ep_test".into()),
            daemon_build: boot.map(|b| {
                serde_json::from_value(hello_answer(None, b)["daemon_build"].take()).unwrap()
            }),
            restarting: false,
            nothing_sent: false,
        }
    }

    #[tokio::test]
    async fn a_call_of_which_nothing_was_sent_is_retried_once() {
        let (dir, target) = temp_target("pre-write");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let server = tokio::spawn(serve_bindings(listener, vec![(Some("ep_test"), "b1", 1)]));
        let client = DaemonClient::new(target);
        client.checkin(None, dead_connection(None));
        inbox(&client).await.unwrap();
        assert_eq!(server.await.unwrap(), ["mcp.inbox"], "sent exactly once");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_restarted_daemon_evicts_every_idle_connection_of_the_old_one() {
        let (dir, target) = temp_target("boot-evict");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let server = tokio::spawn(serve_bindings(
            listener,
            vec![(Some("ep_test"), "b1", 0), (Some("ep_test"), "b2", 1)],
        ));
        let client = DaemonClient::new(target);
        let first = client.open(None).await.unwrap();
        let late = dead_connection(Some("b1"));
        for hint in [Some("thread-a"), Some("thread-b")] {
            client.checkin(hint, dead_connection(Some("b1")));
        }
        assert_eq!(client.pool.lock().unwrap().entries.len(), 2);

        let second = client.open(None).await.unwrap();
        assert!(client.pool.lock().unwrap().entries.is_empty());
        // Calls that were still running on the old daemon do not put its sockets back.
        client.checkin(None, first);
        client.checkin(Some("thread-a"), late);
        assert!(client.pool.lock().unwrap().entries.is_empty());
        client.checkin(None, second);
        inbox(&client).await.unwrap();
        assert_eq!(server.await.unwrap(), ["mcp.inbox"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
