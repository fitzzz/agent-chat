//! Minimal request/response IPC client to `agentchatd` (NDJSON JSON-RPC 2.0), handshaking as
//! `ClientKind::McpShim`. The daemon binds this connection to the calling agent session from the
//! kernel-verified peer PID; the shim only forwards allowlisted environment markers as hints and
//! never names a session itself.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_ipc_contract::{
    ClientKind, HelloParams, IPC_VERSION, JsonRpcRequest, JsonRpcResponse, ShimContext,
};
use agentchat_platform_api::{AppPaths, IpcStream, LocalIpc};
use agentchat_platform_portable::discover_endpoint;
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::sync::Mutex;

/// Largest IPC frame accepted (`policy::Limits::ipc_max_frame_bytes`).
pub const IPC_MAX_FRAME_BYTES: u64 = 1 << 20;

/// Environment markers forwarded to the daemon's `SessionGraph` (names only from this list).
pub const MARKER_ALLOWLIST: &[&str] = &[
    "HC_TERMINAL_ID",
    "HERDR_PANE_ID",
    "HERDR_ENV",
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_SANDBOX",
    "OPENCODE",
    "PASEO_AGENT_ID",
    "T3CODE_THREAD_ID",
    "TERM_PROGRAM",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaemonError {
    Unavailable(String),
    Rejected { code: i32, message: String },
    Protocol(String),
}

impl std::fmt::Display for DaemonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(m) => write!(f, "agentchatd is not reachable: {m}"),
            Self::Rejected { code, message } => write!(f, "agentchatd refused ({code}): {message}"),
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

struct Connection {
    reader: BufReader<tokio::io::ReadHalf<Box<dyn IpcStream>>>,
    writer: tokio::io::WriteHalf<Box<dyn IpcStream>>,
}

/// How to reach and authenticate to the daemon.
#[derive(Clone)]
pub struct DaemonTarget {
    pub ipc: Arc<dyn LocalIpc>,
    pub endpoint: String,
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
        Self {
            ipc,
            endpoint: discover_endpoint(paths, endpoint),
            cookie_path: paths.state_dir().join("ipc.cookie"),
            shim,
        }
    }
}

/// Lazily connected, auto-reconnecting daemon client (one request in flight at a time).
pub struct DaemonClient {
    target: DaemonTarget,
    conn: Mutex<Option<Connection>>,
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
            conn: Mutex::new(None),
            next_id: AtomicU64::new(1),
        }
    }

    async fn round_trip(
        &self,
        conn: &mut Connection,
        method: &str,
        params: Value,
    ) -> Result<Value, DaemonError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let request = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id,
            method: method.into(),
            params,
        };
        let mut line =
            serde_json::to_string(&request).map_err(|e| DaemonError::Protocol(e.to_string()))?;
        line.push('\n');
        conn.writer
            .write_all(line.as_bytes())
            .await
            .map_err(|e| DaemonError::Unavailable(e.to_string()))?;
        conn.writer
            .flush()
            .await
            .map_err(|e| DaemonError::Unavailable(e.to_string()))?;
        loop {
            let mut buf = Vec::new();
            let n = (&mut conn.reader)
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
            // Server notifications (no id) are not used by the shim.
            if value.get("id").is_none_or(Value::is_null) {
                continue;
            }
            let response: JsonRpcResponse =
                serde_json::from_value(value).map_err(|e| DaemonError::Protocol(e.to_string()))?;
            if response.id != id {
                continue;
            }
            if let Some(err) = response.error {
                return Err(DaemonError::Rejected {
                    code: err.code,
                    message: err.message,
                });
            }
            return Ok(response.result.unwrap_or(Value::Null));
        }
    }

    async fn open(&self) -> Result<Connection, DaemonError> {
        let stream = self
            .target
            .ipc
            .connect(&self.target.endpoint)
            .await
            .map_err(|e| DaemonError::Unavailable(e.to_string()))?;
        let cookie = tokio::fs::read(&self.target.cookie_path)
            .await
            .map_err(|e| DaemonError::Unavailable(format!("read ipc.cookie: {e}")))?;
        let (r, w) = tokio::io::split(stream);
        let mut conn = Connection {
            reader: BufReader::new(r),
            writer: w,
        };
        let hello = HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie_string(&cookie),
            popup_token: None,
            tty: false,
            shim: Some(self.target.shim.clone()),
        };
        let params =
            serde_json::to_value(&hello).map_err(|e| DaemonError::Protocol(e.to_string()))?;
        self.round_trip(&mut conn, "daemon.hello", params).await?;
        Ok(conn)
    }

    /// Calls `method`, connecting (and handshaking) on first use and once more after a drop.
    ///
    /// # Errors
    /// The daemon is unreachable, refuses the call, or replies with garbage.
    pub async fn call<P: Serialize>(&self, method: &str, params: &P) -> Result<Value, DaemonError> {
        let params =
            serde_json::to_value(params).map_err(|e| DaemonError::Protocol(e.to_string()))?;
        let mut guard = self.conn.lock().await;
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(self.open().await?);
            }
            let Some(conn) = guard.as_mut() else { continue };
            match self.round_trip(conn, method, params.clone()).await {
                Err(DaemonError::Unavailable(m)) if attempt == 0 => {
                    tracing::debug!(%m, "daemon connection dropped; reconnecting");
                    *guard = None;
                }
                Err(DaemonError::Protocol(m)) => {
                    *guard = None;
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
    use super::*;

    #[test]
    fn shim_context_only_forwards_allowlisted_markers() {
        let env = |k: &str| match k {
            "HC_TERMINAL_ID" => Some("t-7".to_string()),
            "HERDR_ENV" => Some(String::new()),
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
}
