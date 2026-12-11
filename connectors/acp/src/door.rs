//! ACP stdio door for SPAWN-OWNED sessions: NDJSON JSON-RPC 2.0 to a child agent process
//! started with a cleared, allowlisted environment.
//!
//! Agent -> client requests are answered conservatively (we advertise no client
//! capabilities): `session/request_permission` is answered `cancelled` (deny) and every other
//! request gets `-32601`. Nothing ever approves an action on the owner's behalf.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use agentchat_connector_api::SessionState;
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, oneshot};

const MAX_ACP_LINE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_REPLY_QUEUE: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DoorError {
    Rejected { code: i64, message: String },
    Timeout,
    Unreachable(String),
    Drift(String),
}

#[async_trait]
pub(crate) trait Door: Send + Sync {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError>;

    /// Live state observed directly from the transport (e.g. an async `session/prompt` turn
    /// completing on a spawned child). Replay doors leave this as `None`.
    fn live_state(&self) -> Option<SessionState> {
        None
    }

    /// Returns `true` once the underlying stdio stream has closed / child exited.
    fn is_closed(&self) -> bool {
        false
    }
}

const SAFE_ENV: [&str; 18] = [
    "PATH",
    "HOME",
    "USER",
    "USERNAME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "DBUS_SESSION_BUS_ADDRESS",
];

/// Conservative secret-name filter for agent env passthrough.
pub(crate) fn is_secret_name(name: &str) -> bool {
    let up = name.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "API_KEY",
        "APIKEY",
        "CREDENTIAL",
        "AUTH",
        "PRIVATE",
        "COOKIE",
    ]
    .iter()
    .any(|m| up.contains(m))
        || up.ends_with("_KEY")
        || [
            "AWS_",
            "ANTHROPIC_",
            "OPENAI_",
            "GITHUB_",
            "GH_",
            "GOOGLE_",
            "GEMINI_",
        ]
        .iter()
        .any(|p| up.starts_with(p))
}

/// Non-secret env names the spawned agent may inherit.
pub(crate) fn env_allowlist(passthrough: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in SAFE_ENV
        .iter()
        .copied()
        .chain(passthrough.iter().map(String::as_str))
    {
        let ok = !name.is_empty()
            && !is_secret_name(name)
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if ok && !out.iter().any(|existing| existing == name) {
            out.push(name.to_string());
        }
    }
    out
}

type Pending = Arc<Mutex<BTreeMap<u64, oneshot::Sender<Result<Value, DoorError>>>>>;
type BoxWriter = Box<dyn AsyncWrite + Send + Unpin>;

pub(crate) struct AcpProcessDoor {
    stdin: Arc<Mutex<BoxWriter>>,
    pending: Pending,
    dispatched_prompts: Arc<Mutex<BTreeSet<u64>>>,
    in_flight_prompts: Arc<AtomicUsize>,
    closed: Arc<AtomicBool>,
    next_id: Mutex<u64>,
    timeout_ms: u64,
    _child: Option<Child>,
}

impl core::fmt::Debug for AcpProcessDoor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AcpProcessDoor").finish_non_exhaustive()
    }
}

impl AcpProcessDoor {
    /// Spawns the agent (argv vector, no shell, cleared + allowlisted env).
    pub(crate) fn spawn(
        program: &str,
        args: &[String],
        cwd: &Path,
        passthrough: &[String],
        timeout_ms: u64,
    ) -> Result<Self, DoorError> {
        if args
            .iter()
            .any(|a| a == "--force" || a.starts_with("--force="))
        {
            return Err(DoorError::Unreachable(
                "`--force` is never passed to an ACP agent".to_string(),
            ));
        }
        let mut cmd = Command::new(PathBuf::from(program));
        cmd.args(args)
            .current_dir(cwd)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        for name in env_allowlist(passthrough) {
            if let Ok(v) = std::env::var(&name) {
                cmd.env(name, v);
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| DoorError::Unreachable(format!("{program}: {e}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| DoorError::Unreachable("no stdin".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| DoorError::Unreachable("no stdout".to_string()))?;
        let mut door = Self::from_io(stdout, stdin, timeout_ms);
        door._child = Some(child);
        Ok(door)
    }

    /// Drives the ACP NDJSON protocol over an arbitrary async reader/writer pair (also used by
    /// hermetic duplex tests).
    pub(crate) fn from_io<R, W>(stdout: R, stdin: W, timeout_ms: u64) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let pending: Pending = Arc::new(Mutex::new(BTreeMap::new()));
        let dispatched_prompts: Arc<Mutex<BTreeSet<u64>>> = Arc::new(Mutex::new(BTreeSet::new()));
        let in_flight_prompts = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicBool::new(false));
        let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<String>(MAX_REPLY_QUEUE);
        let reader_pending = pending.clone();
        let reader_dispatched = dispatched_prompts.clone();
        let reader_in_flight = in_flight_prompts.clone();
        let reader_closed = closed.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut buf = Vec::new();
                let read_res = (&mut reader)
                    .take(MAX_ACP_LINE_BYTES + 1)
                    .read_until(b'\n', &mut buf)
                    .await;
                let Ok(n) = read_res else {
                    break;
                };
                if n == 0 {
                    break;
                }
                if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_ACP_LINE_BYTES {
                    // Oversized frame: terminate reader rather than buffering unbounded memory.
                    break;
                }
                let Ok(line) = std::str::from_utf8(&buf) else {
                    continue;
                };
                let Ok(msg) = serde_json::from_str::<Value>(line.trim()) else {
                    continue;
                };
                match (msg.get("method").and_then(Value::as_str), msg.get("id")) {
                    // Agent -> client request: deny / not supported, never approve.
                    (Some(method), Some(id)) => {
                        let reply = if method == "session/request_permission" {
                            json!({ "jsonrpc": "2.0", "id": id, "result": { "outcome": { "outcome": "cancelled" } } })
                        } else {
                            json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "agent-chat grants no client capabilities" } })
                        };
                        let _ = reply_tx.try_send(reply.to_string());
                    }
                    (None, Some(id)) => {
                        if let Some(n) = id.as_u64() {
                            if reader_dispatched.lock().await.remove(&n) {
                                reader_in_flight.fetch_sub(1, Ordering::SeqCst);
                            }
                            if let Some(tx) = reader_pending.lock().await.remove(&n) {
                                let res = if let Some(err) = msg.get("error") {
                                    Err(DoorError::Rejected {
                                        code: err
                                            .get("code")
                                            .and_then(Value::as_i64)
                                            .unwrap_or(-32_000),
                                        message: err
                                            .get("message")
                                            .and_then(Value::as_str)
                                            .unwrap_or_default()
                                            .to_string(),
                                    })
                                } else {
                                    msg.get("result").cloned().ok_or_else(|| {
                                        DoorError::Drift("response without result".to_string())
                                    })
                                };
                                let _ = tx.send(res);
                            }
                        }
                    }
                    _ => {}
                }
            }
            // Stream closed: mark terminal state and fail all waiting RPCs immediately (CM-80).
            reader_closed.store(true, Ordering::Release);
            reader_dispatched.lock().await.clear();
            reader_in_flight.store(0, Ordering::SeqCst);
            let mut waiters = reader_pending.lock().await;
            for (_, tx) in std::mem::take(&mut *waiters) {
                let _ = tx.send(Err(DoorError::Unreachable(
                    "ACP process exited".to_string(),
                )));
            }
        });
        let stdin: Arc<Mutex<BoxWriter>> = Arc::new(Mutex::new(Box::new(stdin)));
        let pump_stdin = stdin.clone();
        let pump_closed = closed.clone();
        tokio::spawn(async move {
            while let Some(line) = reply_rx.recv().await {
                if pump_closed.load(Ordering::Acquire) {
                    break;
                }
                let mut w = pump_stdin.lock().await;
                if w.write_all(format!("{line}\n").as_bytes()).await.is_err()
                    || w.flush().await.is_err()
                {
                    pump_closed.store(true, Ordering::Release);
                    break;
                }
            }
        });
        Self {
            stdin,
            pending,
            dispatched_prompts,
            in_flight_prompts,
            closed,
            next_id: Mutex::new(0),
            timeout_ms,
            _child: None,
        }
    }
}

#[async_trait]
impl Door for AcpProcessDoor {
    fn live_state(&self) -> Option<SessionState> {
        if self.closed.load(Ordering::Acquire) {
            return Some(SessionState::Unknown);
        }
        Some(if self.in_flight_prompts.load(Ordering::SeqCst) > 0 {
            SessionState::Busy
        } else {
            SessionState::Idle
        })
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(DoorError::Unreachable("ACP process exited".to_string()));
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(self.timeout_ms);
        let id = {
            let mut n = self.next_id.lock().await;
            *n += 1;
            *n
        };
        let is_prompt =
            method == agent_client_protocol::v1::schema::AGENT_METHOD_NAMES.session_prompt;
        let rx = if is_prompt {
            self.dispatched_prompts.lock().await.insert(id);
            self.in_flight_prompts.fetch_add(1, Ordering::SeqCst);
            None
        } else {
            let (tx, rx) = oneshot::channel();
            self.pending.lock().await.insert(id, tx);
            Some(rx)
        };
        let line = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
            .to_string()
            + "\n";
        let write_fut = async {
            let mut w = self.stdin.lock().await;
            w.write_all(line.as_bytes()).await?;
            w.flush().await
        };
        let write_res = tokio::time::timeout_at(deadline, write_fut).await;
        match write_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if is_prompt && self.dispatched_prompts.lock().await.remove(&id) {
                    self.in_flight_prompts.fetch_sub(1, Ordering::SeqCst);
                } else {
                    self.pending.lock().await.remove(&id);
                }
                return Err(DoorError::Unreachable(e.to_string()));
            }
            Err(_) => {
                if is_prompt && self.dispatched_prompts.lock().await.remove(&id) {
                    self.in_flight_prompts.fetch_sub(1, Ordering::SeqCst);
                } else {
                    self.pending.lock().await.remove(&id);
                }
                return Err(DoorError::Timeout);
            }
        }
        let Some(rx) = rx else {
            // A prompt turn may run for minutes: dispatch, don't wait for `stopReason`; the
            // reader task transitions `live_state()` back to Idle when the response arrives.
            return Ok(json!({ "dispatched": true }));
        };
        match tokio::time::timeout_at(deadline, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(DoorError::Unreachable("ACP process exited".to_string())),
            Err(_) => {
                self.pending.lock().await.remove(&id);
                Err(DoorError::Timeout)
            }
        }
    }
}
