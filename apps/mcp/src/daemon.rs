//! Minimal request/response IPC client to `agentchatd` (NDJSON JSON-RPC 2.0), handshaking as
//! `ClientKind::McpShim`. The daemon binds this connection to the calling agent session from the
//! kernel-verified peer PID; the shim only forwards allowlisted environment markers as hints and
//! never names a session itself.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::Poll;
use std::time::Duration;

use agentchat_ipc_contract::{
    CAP_DAEMON_GUIDANCE_V1, CAP_DOORBELL_FALLBACK_V1, CAP_RESTARTING_NOTIF_V1, CAP_TOOL_CATALOG_V1,
    ClientBuildInfo, ClientKind, DaemonBuildInfo, HelloParams, HelloResult, IPC_VERSION,
    JsonRpcRequest, JsonRpcResponse, ShimContext,
};
use agentchat_platform_api::{AppPaths, IpcStream, LocalIpc};
use agentchat_platform_portable::discover_endpoint;
use serde::Serialize;
use serde_json::Value;
use tokio::io::{
    AsyncBufRead as _, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader,
};
use tokio::sync::Mutex;

/// Largest IPC frame accepted (`policy::Limits::ipc_max_frame_bytes`).
pub const IPC_MAX_FRAME_BYTES: u64 = 1 << 20;

/// Negotiated capabilities advertised by this `agentchat-mcp` binary in `HelloParams.client_build`.
pub const SHIM_CAPABILITIES: &[&str] = &[
    CAP_DAEMON_GUIDANCE_V1,
    CAP_TOOL_CATALOG_V1,
    CAP_DOORBELL_FALLBACK_V1,
    CAP_RESTARTING_NOTIF_V1,
];

/// Retry delays (ms) when `daemon.hello` hits a transient `-32000` cookie-rotation race.
const COOKIE_RETRY_DELAYS_MS: &[u64] = &[50, 100, 200];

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
    DisconnectedUncertain { method: String, detail: String },
    Rejected { code: i32, message: String },
    Unsupported(String),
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
    daemon_build: Option<DaemonBuildInfo>,
    restarting: bool,
}

impl DedicatedConnection {
    pub(crate) async fn open(target: &DaemonTarget) -> Result<Self, DaemonError> {
        let mut attempt = 0usize;
        loop {
            match Self::open_once(target).await {
                Ok(conn) => return Ok(conn),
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
            daemon_build: None,
            restarting: false,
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
        let hello_val = conn.call("daemon.hello", &hello).await?;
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
        self.writer
            .write_all(line.as_bytes())
            .await
            .map_err(|e| DaemonError::Unavailable(e.to_string()))?;
        self.writer
            .flush()
            .await
            .map_err(|e| DaemonError::Unavailable(e.to_string()))?;
        loop {
            let mut buf = Vec::new();
            let n = (&mut self.reader)
                .take(IPC_MAX_FRAME_BYTES + 1)
                .read_until(b'\n', &mut buf)
                .await
                .map_err(|e| DaemonError::Unavailable(e.to_string()))?;
            if n == 0 {
                return Err(DaemonError::Unavailable("connection closed".into()));
            }
            if u64::try_from(buf.len()).unwrap_or(u64::MAX) > IPC_MAX_FRAME_BYTES {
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

/// How to reach and authenticate to the daemon.
#[derive(Clone)]
pub struct DaemonTarget {
    pub ipc: Arc<dyn LocalIpc>,
    pub endpoint: String,
    /// Optional `daemon.endpoint` file re-read on every reconnect when no explicit override is set.
    pub endpoint_file: Option<std::path::PathBuf>,
    pub cookie_path: std::path::PathBuf,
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
    #[must_use]
    pub fn local(
        ipc: Arc<dyn LocalIpc>,
        paths: &dyn AppPaths,
        endpoint: Option<&str>,
        shim: ShimContext,
    ) -> Self {
        let explicit = endpoint.map(str::trim).filter(|e| !e.is_empty());
        Self {
            ipc,
            endpoint: discover_endpoint(paths, endpoint),
            endpoint_file: explicit
                .is_none()
                .then(|| paths.state_dir().join("daemon.endpoint")),
            cookie_path: paths.state_dir().join("ipc.cookie"),
            shim,
        }
    }

    /// Re-reads `daemon.endpoint` when present so reconnects survive daemon restarts.
    pub async fn resolve_endpoint(&self) -> String {
        if let Some(path) = &self.endpoint_file
            && let Ok(text) = tokio::fs::read_to_string(path).await
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() && !trimmed.contains('\n') {
                return trimmed.to_string();
            }
        }
        self.endpoint.clone()
    }
}

/// Internal `ShimContext.markers` key carrying Codex's runtime-injected thread ID when a single
/// `agentchat-mcp` process is shared across multiple Codex threads by `codex app-server`.
pub const CODEX_SESSION_MARKER: &str = "CODEX_SESSION_ID";

struct ConnState {
    active: Option<DedicatedConnection>,
    codex_session_id: Option<String>,
}

/// Lazily connected, auto-reconnecting daemon client (one request in flight at a time).
pub struct DaemonClient {
    target: DaemonTarget,
    conn: Mutex<ConnState>,
    shared_codex_hint: Arc<StdMutex<Option<String>>>,
    last_daemon_build: Arc<StdMutex<Option<DaemonBuildInfo>>>,
    next_id: AtomicU64,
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
            conn: Mutex::new(ConnState {
                active: None,
                codex_session_id: None,
            }),
            shared_codex_hint: Arc::new(StdMutex::new(None)),
            last_daemon_build: Arc::new(StdMutex::new(None)),
            next_id: AtomicU64::new(1),
        }
    }

    #[must_use]
    pub fn target(&self) -> &DaemonTarget {
        &self.target
    }

    /// Shared handle to the active Codex thread hint so `WakeClient` (IPC #2) always propagates
    /// `CODEX_SESSION_MARKER` when reconnecting or parking `mcp.wait`.
    #[must_use]
    pub fn codex_hint_handle(&self) -> Arc<StdMutex<Option<String>>> {
        Arc::clone(&self.shared_codex_hint)
    }

    /// Latest `DaemonBuildInfo` observed from `daemon.hello` (`None` for legacy `<= v0.117` daemons).
    #[must_use]
    pub fn last_daemon_build(&self) -> Option<DaemonBuildInfo> {
        self.last_daemon_build
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Updates Codex's runtime-injected thread identifier (`_meta.threadId` /
    /// `_meta["x-codex-turn-metadata"].thread_id`) for shared `codex app-server` disambiguation.
    /// Re-handshakes IPC #1 only when the active thread actually changes.
    pub async fn set_codex_session_hint(&self, thread_id: &str) {
        {
            let mut shared = self
                .shared_codex_hint
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if shared.as_deref() != Some(thread_id) {
                *shared = Some(thread_id.to_string());
            }
        }
        let mut guard = self.conn.lock().await;
        if guard.codex_session_id.as_deref() != Some(thread_id) {
            guard.codex_session_id = Some(thread_id.to_string());
            guard.active = None;
        }
    }

    async fn open(
        &self,
        codex_session_id: Option<&str>,
    ) -> Result<DedicatedConnection, DaemonError> {
        let mut target = self.target.clone();
        if let Some(tid) = codex_session_id {
            target
                .shim
                .markers
                .insert(CODEX_SESSION_MARKER.to_string(), tid.to_string());
        }
        let mut conn = DedicatedConnection::open(&target).await?;
        conn.next_id = self.next_id.fetch_add(100, Ordering::Relaxed);
        *self
            .last_daemon_build
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = conn.daemon_build.clone();
        Ok(conn)
    }

    /// Calls `method`, connecting (and handshaking) on first use.
    ///
    /// Only idempotent read-only methods (`mcp.find_peer`, `mcp.status`, `daemon.status`,
    /// `mcp.guidance`) are auto-retried once after a connection drop; mutating methods surface
    /// [`DaemonError::DisconnectedUncertain`] instead of risking duplicate side effects.
    ///
    /// # Errors
    /// The daemon is unreachable, disconnects mid-call on a mutating method, refuses the call, or
    /// replies with garbage.
    pub async fn call<P: Serialize>(&self, method: &str, params: &P) -> Result<Value, DaemonError> {
        let params =
            serde_json::to_value(params).map_err(|e| DaemonError::Protocol(e.to_string()))?;
        let mut guard = self.conn.lock().await;
        let max_attempts = if is_idempotent_method(method) { 2 } else { 1 };
        for attempt in 0..max_attempts {
            if let Some(conn) = guard.active.as_mut()
                && !conn.check_idle_health().await
            {
                tracing::debug!(%method, "invalidating stale/restarting idle IPC #1 socket before call");
                guard.active = None;
            }
            if guard.active.is_none() {
                let hint = guard.codex_session_id.clone();
                guard.active = Some(self.open(hint.as_deref()).await?);
            }
            let Some(conn) = guard.active.as_mut() else {
                continue;
            };
            match conn.call(method, &params).await {
                Ok(val) => {
                    if conn.restarting {
                        guard.active = None;
                    }
                    return Ok(val);
                }
                Err(DaemonError::Unavailable(m)) => {
                    guard.active = None;
                    if attempt + 1 < max_attempts {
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
                    guard.active = None;
                    return Err(DaemonError::Protocol(m));
                }
                other => return other,
            }
        }
        Err(DaemonError::Unavailable("reconnect failed".into()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use agentchat_platform_portable::PortableIpc;
    use serde_json::json;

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
                    json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": null }),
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
                    json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": null }),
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
                    json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": null }),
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
                    json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": null }),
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
    async fn codex_session_hint_rehandshakes_only_when_thread_changes() {
        let (dir, target) = temp_target("codex-hint");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let server = tokio::spawn(async move {
            let mut seen_hints = Vec::new();
            // Connection 1 handles two calls for thread A without reconnecting.
            let conn1 = listener.accept().await.unwrap();
            let (r1, mut w1) = tokio::io::split(conn1.stream);
            let mut l1 = BufReader::new(r1).lines();
            let hello1 = read_json_line(&mut l1).await.unwrap();
            seen_hints.push(
                hello1["params"]["shim"]["markers"][CODEX_SESSION_MARKER]
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
            reply_ok(
                &mut w1,
                &hello1["id"],
                json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_codex_a" }),
            )
            .await;
            for _ in 0..2 {
                let c = read_json_line(&mut l1).await.unwrap();
                reply_ok(&mut w1, &c["id"], json!({ "running": true })).await;
            }
            // Connection 2 opens when Codex switches to thread B.
            let conn2 = listener.accept().await.unwrap();
            let (r2, mut w2) = tokio::io::split(conn2.stream);
            let mut l2 = BufReader::new(r2).lines();
            let hello2 = read_json_line(&mut l2).await.unwrap();
            seen_hints.push(
                hello2["params"]["shim"]["markers"][CODEX_SESSION_MARKER]
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
            reply_ok(
                &mut w2,
                &hello2["id"],
                json!({ "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_codex_b" }),
            )
            .await;
            let c3 = read_json_line(&mut l2).await.unwrap();
            reply_ok(&mut w2, &c3["id"], json!({ "running": true })).await;
            seen_hints
        });

        let client = DaemonClient::new(target);
        client
            .set_codex_session_hint("01a26122-aaaa-7000-8000-000000000001")
            .await;
        client.call("daemon.status", &json!({})).await.unwrap();
        // Same thread -> reuses connection 1.
        client
            .set_codex_session_hint("01a26122-aaaa-7000-8000-000000000001")
            .await;
        client.call("daemon.status", &json!({})).await.unwrap();
        // Different thread -> opens connection 2 with updated CODEX_SESSION_ID.
        client
            .set_codex_session_hint("01a26122-bbbb-7000-8000-000000000002")
            .await;
        client.call("daemon.status", &json!({})).await.unwrap();
        let seen = server.await.unwrap();
        assert_eq!(
            seen,
            vec![
                "01a26122-aaaa-7000-8000-000000000001",
                "01a26122-bbbb-7000-8000-000000000002"
            ]
        );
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
}
