//! ACP stdio door for SPAWN-OWNED sessions: NDJSON JSON-RPC 2.0 to a child agent process
//! started with a cleared, allowlisted environment.
//!
//! Agent -> client requests are answered conservatively (we advertise no client
//! capabilities): `session/request_permission` is answered `cancelled` (deny) and every other
//! request gets `-32601`. Nothing ever approves an action on the owner's behalf.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{Mutex, oneshot};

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
}

const SAFE_ENV: [&str; 8] = [
    "PATH",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LANG",
    "TERM",
    "TMPDIR",
    "TEMP",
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
    SAFE_ENV
        .iter()
        .map(|s| (*s).to_string())
        .chain(passthrough.iter().cloned())
        .filter(|n| !is_secret_name(n) && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .collect()
}

type Pending = Arc<Mutex<BTreeMap<u64, oneshot::Sender<Result<Value, DoorError>>>>>;

pub(crate) struct AcpProcessDoor {
    stdin: Arc<Mutex<ChildStdin>>,
    pending: Pending,
    next_id: Mutex<u64>,
    timeout_ms: u64,
    _child: Mutex<Child>,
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
        let pending: Pending = Arc::new(Mutex::new(BTreeMap::new()));
        let (reply_tx, mut reply_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let reader_pending = pending.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let Ok(msg) = serde_json::from_str::<Value>(&line) else {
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
                        let _ = reply_tx.send(reply.to_string());
                    }
                    (None, Some(id)) => {
                        if let Some(n) = id.as_u64()
                            && let Some(tx) = reader_pending.lock().await.remove(&n)
                        {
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
                    _ => {}
                }
            }
        });
        let stdin = Arc::new(Mutex::new(stdin));
        let pump_stdin = stdin.clone();
        tokio::spawn(async move {
            while let Some(line) = reply_rx.recv().await {
                let mut w = pump_stdin.lock().await;
                let _ = w.write_all(format!("{line}\n").as_bytes()).await;
                let _ = w.flush().await;
            }
        });
        Ok(Self {
            stdin,
            pending,
            next_id: Mutex::new(0),
            timeout_ms,
            _child: Mutex::new(child),
        })
    }
}

#[async_trait]
impl Door for AcpProcessDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        let id = {
            let mut n = self.next_id.lock().await;
            *n += 1;
            *n
        };
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id, tx);
        let line = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
            .to_string()
            + "\n";
        {
            let mut w = self.stdin.lock().await;
            w.write_all(line.as_bytes())
                .await
                .map_err(|e| DoorError::Unreachable(e.to_string()))?;
            w.flush()
                .await
                .map_err(|e| DoorError::Unreachable(e.to_string()))?;
        }
        if method == agent_client_protocol::v1::schema::AGENT_METHOD_NAMES.session_prompt {
            // A prompt turn may run for minutes: dispatch, don't wait for `stopReason`.
            return Ok(json!({ "dispatched": true }));
        }
        match tokio::time::timeout(Duration::from_millis(self.timeout_ms), rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(DoorError::Drift("agent exited".to_string())),
            Err(_) => {
                self.pending.lock().await.remove(&id);
                Err(DoorError::Timeout)
            }
        }
    }
}
