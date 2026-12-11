//! Herdr `hc` OpenRPC door: NDJSON JSON-RPC 2.0 over the `hc` terminal socket via `LocalIpc`.

use std::time::Duration;

use agentchat_connector_api::ConnectorEnv;
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

const MAX_REPLY_BYTES: u64 = 4 * 1024 * 1024;

/// Failure of one door exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DoorError {
    /// `hc` answered with a JSON-RPC error.
    Rejected { code: i64, message: String },
    /// The request was written but no answer arrived (delivery uncertain).
    Timeout,
    /// Transport loss or malformed reply after sending the request (delivery uncertain).
    Uncertain(String),
    /// Nothing was sent (socket missing / refused).
    Unreachable(String),
    /// The answer was not JSON-RPC shaped.
    Drift(String),
}

#[async_trait]
pub(crate) trait Door: Send + Sync {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError>;

    async fn call_endpoint(
        &self,
        _endpoint: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, DoorError> {
        self.call(method, params).await
    }

    fn candidate_endpoints(&self) -> Vec<String> {
        Vec::new()
    }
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

    /// Collects all distinct `hc` control sockets across live processes in deterministic order
    /// (explicit `params.socket_path` first if configured).
    fn endpoints(&self) -> Vec<String> {
        if let Some(p) = &self.socket_path {
            return vec![p.clone()];
        }
        let wanted = [self.socket_env.as_str()];
        let mut out = Vec::new();
        for p in &self.env.processes.list_processes() {
            for (k, v) in self.env.processes.env_vars(p.pid, &wanted) {
                if k == self.socket_env && !v.is_empty() && !out.iter().any(|e| e == v.as_str()) {
                    out.push(v.as_str().to_string());
                }
            }
        }
        out
    }

    fn endpoint(&self) -> Option<String> {
        self.endpoints().into_iter().next()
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
        self.call_endpoint(&endpoint, method, params).await
    }

    async fn call_endpoint(
        &self,
        endpoint: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, DoorError> {
        // `terminal.send` may legitimately block for the draft wait; give it room.
        let extra = params.get("timeout").and_then(Value::as_u64).unwrap_or(0) * 1_000;
        let timeout = Duration::from_millis(self.timeout_ms.saturating_add(extra));
        ndjson_call(&self.env, endpoint, method, params, timeout).await
    }

    fn candidate_endpoints(&self) -> Vec<String> {
        self.endpoints()
    }
}

/// One NDJSON JSON-RPC exchange over `env.ipc` (connection per call), bounded by one end-to-end
/// deadline covering connect, write, flush, and bounded reply reading.
pub(crate) async fn ndjson_call(
    env: &ConnectorEnv,
    endpoint: &str,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value, DoorError> {
    let mut request_sent = false;
    let exchange = async {
        let stream = env
            .ipc
            .connect(endpoint)
            .await
            .map_err(|e| DoorError::Unreachable(e.to_string()))?;
        let (read, mut write) = tokio::io::split(stream);
        let mut line =
            json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
        line.push('\n');
        request_sent = true;
        write
            .write_all(line.as_bytes())
            .await
            .map_err(|e| DoorError::Uncertain(e.to_string()))?;
        write
            .flush()
            .await
            .map_err(|e| DoorError::Uncertain(e.to_string()))?;
        let mut reader = BufReader::new(read);
        loop {
            let mut buf = Vec::new();
            let n = (&mut reader)
                .take(MAX_REPLY_BYTES + 1)
                .read_until(b'\n', &mut buf)
                .await
                .map_err(|e| DoorError::Uncertain(e.to_string()))?;
            if n == 0 {
                return Err(DoorError::Uncertain(
                    "hc closed the connection before reply".to_string(),
                ));
            }
            if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_REPLY_BYTES {
                return Err(DoorError::Drift("hc reply exceeded size limit".to_string()));
            }
            let text = std::str::from_utf8(&buf)
                .map_err(|_| DoorError::Drift("non-UTF-8 line from hc".to_string()))?;
            let msg: Value = serde_json::from_str(text.trim())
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
    match tokio::time::timeout(timeout, exchange).await {
        Ok(res) => res,
        Err(_) if request_sent => Err(DoorError::Timeout),
        Err(_) => Err(DoorError::Unreachable(format!(
            "hc connect timed out after {} ms",
            timeout.as_millis()
        ))),
    }
}
