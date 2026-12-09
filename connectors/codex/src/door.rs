//! `codex app-server` control-socket door (JSON-RPC lite NDJSON over `LocalIpc`).
//!
//! Every connection performs the `initialize` / `initialized` handshake, sends exactly one
//! request, and reads until the matching response. Server-initiated requests — including
//! `item/commandExecution/requestApproval` and every other approval prompt belonging to the
//! session's owner — are NEVER answered: nothing but our own request is ever written.

use std::time::Duration;

use agentchat_connector_api::ConnectorEnv;
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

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

/// Resolves the control-socket endpoint at call time (sessions come and go).
pub(crate) type Resolver = std::sync::Arc<dyn Fn() -> Option<String> + Send + Sync>;

pub(crate) struct ControlSocketDoor {
    pub(crate) env: ConnectorEnv,
    pub(crate) endpoint: Resolver,
    pub(crate) timeout_ms: u64,
    pub(crate) client_version: String,
}

impl core::fmt::Debug for ControlSocketDoor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ControlSocketDoor").finish_non_exhaustive()
    }
}

async fn write_line(
    w: &mut (impl tokio::io::AsyncWrite + Unpin),
    msg: &Value,
) -> Result<(), DoorError> {
    let mut line = msg.to_string();
    line.push('\n');
    w.write_all(line.as_bytes())
        .await
        .map_err(|e| DoorError::Unreachable(e.to_string()))?;
    w.flush()
        .await
        .map_err(|e| DoorError::Unreachable(e.to_string()))
}

async fn read_response(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    id: u64,
) -> Result<Value, DoorError> {
    loop {
        let mut buf = String::new();
        let n = reader
            .read_line(&mut buf)
            .await
            .map_err(|e| DoorError::Drift(e.to_string()))?;
        if n == 0 {
            return Err(DoorError::Drift(
                "app-server closed the connection".to_string(),
            ));
        }
        let msg: Value = serde_json::from_str(buf.trim())
            .map_err(|e| DoorError::Drift(format!("non-JSON line from app-server: {e}")))?;
        // Notifications and server->client requests (approvals!) are ignored, never answered.
        if msg.get("method").is_some() {
            continue;
        }
        if msg.get("id").and_then(Value::as_u64) != Some(id) {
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
            .ok_or_else(|| DoorError::Drift("response without result".to_string()));
    }
}

#[async_trait]
impl Door for ControlSocketDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        let endpoint = (self.endpoint)()
            .ok_or_else(|| DoorError::Unreachable("no codex control socket".to_string()))?;
        let stream = self
            .env
            .ipc
            .connect(&endpoint)
            .await
            .map_err(|e| DoorError::Unreachable(e.to_string()))?;
        let (read, mut write) = tokio::io::split(stream);
        let mut reader = BufReader::new(read);
        let timeout = Duration::from_millis(self.timeout_ms);
        write_line(
            &mut write,
            &json!({ "id": 1, "method": "initialize", "params": {
                "clientInfo": { "name": "agent-chat", "title": "agent-chat", "version": self.client_version },
            }}),
        )
        .await?;
        tokio::time::timeout(timeout, read_response(&mut reader, 1))
            .await
            .map_err(|_| DoorError::Unreachable("app-server initialize timed out".to_string()))??;
        write_line(&mut write, &json!({ "method": "initialized" })).await?;
        write_line(
            &mut write,
            &json!({ "id": 2, "method": method, "params": params }),
        )
        .await?;
        tokio::time::timeout(timeout, read_response(&mut reader, 2))
            .await
            .map_err(|_| DoorError::Timeout)?
    }
}
