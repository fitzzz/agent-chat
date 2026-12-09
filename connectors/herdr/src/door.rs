//! Herdr `hc` OpenRPC door: NDJSON JSON-RPC 2.0 over the `hc` terminal socket via `LocalIpc`.

use std::time::Duration;

use agentchat_connector_api::ConnectorEnv;
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

/// Failure of one door exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DoorError {
    /// `hc` answered with a JSON-RPC error.
    Rejected { code: i64, message: String },
    /// The request was written but no answer arrived (delivery uncertain).
    Timeout,
    /// Nothing was sent (socket missing / refused).
    Unreachable(String),
    /// The answer was not JSON-RPC shaped.
    Drift(String),
}

#[async_trait]
pub(crate) trait Door: Send + Sync {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError>;
}

/// Production door: resolves the `hc` socket, writes one request line, reads until the matching
/// response. Server-initiated messages are ignored (never answered).
pub(crate) struct HcSocketDoor {
    env: ConnectorEnv,
    socket_env: String,
    socket_path: Option<String>,
    timeout_ms: u64,
}

impl HcSocketDoor {
    pub(crate) fn new(
        env: ConnectorEnv,
        socket_env: String,
        socket_path: Option<String>,
        timeout_ms: u64,
    ) -> Self {
        Self {
            env,
            socket_env,
            socket_path,
            timeout_ms,
        }
    }

    /// Explicit `params.socket_path`, else the allowlisted socket variable of any live process
    /// running inside `hc` (read through `ProcessInspector`, never the daemon's own env dump).
    fn endpoint(&self) -> Option<String> {
        if let Some(p) = &self.socket_path {
            return Some(p.clone());
        }
        let wanted = [self.socket_env.as_str()];
        self.env.processes.list_processes().iter().find_map(|p| {
            self.env
                .processes
                .env_vars(p.pid, &wanted)
                .into_iter()
                .find(|(k, v)| k == &self.socket_env && !v.is_empty())
                .map(|(_, v)| v.as_str().to_string())
        })
    }
}

impl core::fmt::Debug for HcSocketDoor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HcSocketDoor")
            .field("socket_env", &self.socket_env)
            .finish()
    }
}

#[async_trait]
impl Door for HcSocketDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        let endpoint = self.endpoint().ok_or_else(|| {
            DoorError::Unreachable(format!("no `{}` socket found", self.socket_env))
        })?;
        // `terminal.send` may legitimately block for the draft wait; give it room.
        let extra = params.get("timeout").and_then(Value::as_u64).unwrap_or(0) * 1_000;
        let timeout = Duration::from_millis(self.timeout_ms.saturating_add(extra));
        ndjson_call(&self.env, &endpoint, method, params, timeout).await
    }
}

/// One NDJSON JSON-RPC exchange over `env.ipc` (connection per call).
pub(crate) async fn ndjson_call(
    env: &ConnectorEnv,
    endpoint: &str,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value, DoorError> {
    let stream = env
        .ipc
        .connect(endpoint)
        .await
        .map_err(|e| DoorError::Unreachable(e.to_string()))?;
    let (read, mut write) = tokio::io::split(stream);
    let mut line =
        json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    line.push('\n');
    write
        .write_all(line.as_bytes())
        .await
        .map_err(|e| DoorError::Unreachable(e.to_string()))?;
    write
        .flush()
        .await
        .map_err(|e| DoorError::Unreachable(e.to_string()))?;
    let mut reader = BufReader::new(read);
    let read_reply = async {
        loop {
            let mut buf = String::new();
            let n = reader
                .read_line(&mut buf)
                .await
                .map_err(|e| DoorError::Drift(e.to_string()))?;
            if n == 0 {
                return Err(DoorError::Drift("hc closed the connection".to_string()));
            }
            let msg: Value = serde_json::from_str(buf.trim())
                .map_err(|e| DoorError::Drift(format!("non-JSON line from hc: {e}")))?;
            if msg.get("method").is_some() || msg.get("id").and_then(Value::as_u64) != Some(1) {
                continue;
            }
            if let Some(err) = msg.get("error") {
                return Err(DoorError::Rejected {
                    code: err.get("code").and_then(Value::as_i64).unwrap_or(-32_000),
                    message: err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                });
            }
            return msg
                .get("result")
                .cloned()
                .ok_or_else(|| DoorError::Drift("JSON-RPC response without result".to_string()));
        }
    };
    tokio::time::timeout(timeout, read_reply)
        .await
        .map_err(|_| DoorError::Timeout)?
}
