//! Claude Code doors: the per-session inbox socket (`local_socket`) and the hooks state
//! directory (`hooks`) maintained from `SessionStart` / `UserPromptSubmit` / `PreToolUse` /
//! `Stop` hook events.

use std::path::PathBuf;
use std::time::Duration;

use agentchat_connector_api::ConnectorEnv;
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

const MAX_ACK_BYTES: u64 = 64 * 1024;
const MAX_TRANSCRIPT_READ_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DoorError {
    Rejected {
        code: i64,
        message: String,
    },
    Timeout,
    /// Post-write transport loss or malformed acknowledgement (delivery ambiguous; never double-ring).
    Uncertain(String),
    Unreachable(String),
    Drift(String),
}

#[async_trait]
pub(crate) trait Door: Send + Sync {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError>;
}

/// `inbound {socket, line}`: writes ONE pre-rendered line to Claude's inbox socket and reads
/// Claude's one-line verdict (`accepted` / `held` / `refused`).
pub(crate) struct InboxSocketDoor {
    pub(crate) env: ConnectorEnv,
    pub(crate) timeout_ms: u64,
    pub(crate) ack_expected: bool,
}

impl core::fmt::Debug for InboxSocketDoor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InboxSocketDoor").finish_non_exhaustive()
    }
}

#[async_trait]
impl Door for InboxSocketDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        if method != "inbound" {
            return Err(DoorError::Unreachable(format!(
                "inbox socket has no `{method}`"
            )));
        }
        let socket = params
            .get("socket")
            .and_then(Value::as_str)
            .ok_or_else(|| DoorError::Unreachable("missing socket".to_string()))?;
        let line = params
            .get("line")
            .and_then(Value::as_str)
            .ok_or_else(|| DoorError::Unreachable("missing line".to_string()))?;
        let mut wrote_line = false;
        let exchange = async {
            let stream = self
                .env
                .ipc
                .connect(socket)
                .await
                .map_err(|e| DoorError::Unreachable(e.to_string()))?;
            let (read, mut write) = tokio::io::split(stream);
            let mut bytes = line.as_bytes().to_vec();
            bytes.push(b'\n');
            wrote_line = true;
            write
                .write_all(&bytes)
                .await
                .map_err(|e| DoorError::Uncertain(e.to_string()))?;
            write
                .flush()
                .await
                .map_err(|e| DoorError::Uncertain(e.to_string()))?;
            if !self.ack_expected {
                return Ok(json!({ "status": "written" }));
            }
            let mut reader = BufReader::new(read);
            let mut ack_buf = Vec::new();
            let n = (&mut reader)
                .take(MAX_ACK_BYTES + 1)
                .read_until(b'\n', &mut ack_buf)
                .await
                .map_err(|e| DoorError::Uncertain(e.to_string()))?;
            if n == 0 {
                return Err(DoorError::Uncertain(
                    "inbox socket closed before ack".to_string(),
                ));
            }
            if u64::try_from(ack_buf.len()).unwrap_or(u64::MAX) > MAX_ACK_BYTES {
                return Err(DoorError::Uncertain(
                    "inbox ack exceeded size limit".to_string(),
                ));
            }
            let ack_text = std::str::from_utf8(&ack_buf)
                .map_err(|_| DoorError::Uncertain("non-UTF-8 inbox ack".to_string()))?;
            let ack: Value = serde_json::from_str(ack_text.trim())
                .map_err(|e| DoorError::Uncertain(format!("ack is not JSON: {e}")))?;
            if let Some(err) = ack.get("error") {
                return Err(DoorError::Rejected {
                    code: err.get("code").and_then(Value::as_i64).unwrap_or(-1),
                    message: err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                });
            }
            Ok(ack)
        };
        match tokio::time::timeout(Duration::from_millis(self.timeout_ms), exchange).await {
            Ok(res) => res,
            Err(_) if wrote_line => Err(DoorError::Timeout),
            Err(_) => Err(DoorError::Unreachable(format!(
                "inbox socket connect timed out after {} ms",
                self.timeout_ms
            ))),
        }
    }
}

/// Hooks state directory: `<state_dir>/claude-code/sessions/<id>.json` (written from hook
/// events) and `<state_dir>/claude-code/notes/<id>.ndjson` (drained by `UserPromptSubmit`).
pub(crate) struct HooksDirDoor {
    pub(crate) root: PathBuf,
}

impl core::fmt::Debug for HooksDirDoor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HooksDirDoor")
            .field("root", &self.root)
            .finish()
    }
}

fn safe_id(session: &str) -> Result<String, DoorError> {
    if session.is_empty()
        || !session
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '-' | '_'))
    {
        return Err(DoorError::Unreachable(format!(
            "bad session id `{session}`"
        )));
    }
    Ok(session.to_string())
}

#[async_trait]
impl Door for HooksDirDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        let session = safe_id(
            params
                .get("session")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )?;
        let io = |e: std::io::Error| DoorError::Unreachable(e.to_string());
        match method {
            "state.read" => {
                let path = self.root.join("sessions").join(format!("{session}.json"));
                match tokio::fs::read_to_string(&path).await {
                    Ok(raw) => serde_json::from_str(&raw)
                        .map_err(|e| DoorError::Drift(format!("hook state is not JSON: {e}"))),
                    Err(_) => Ok(json!({ "state": "unknown" })),
                }
            }
            "note.queue" => {
                // Only write hook-queued notes when a live hook session state file exists;
                // otherwise return Unavailable so quiet notes fall back to the pull inbox (CM-38).
                let state_path = self.root.join("sessions").join(format!("{session}.json"));
                if !state_path.exists() {
                    return Err(DoorError::Unreachable(
                        "no active claude hook state for quiet note queue".to_string(),
                    ));
                }
                let dir = self.root.join("notes");
                tokio::fs::create_dir_all(&dir).await.map_err(io)?;
                let text = params
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let line = json!({ "text": text }).to_string() + "\n";
                let mut f = tokio::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(dir.join(format!("{session}.ndjson")))
                    .await
                    .map_err(io)?;
                f.write_all(line.as_bytes()).await.map_err(io)?;
                f.flush().await.map_err(io)?;
                Ok(json!({}))
            }
            "transcript.tail" => {
                let state_path = self.root.join("sessions").join(format!("{session}.json"));
                let raw = tokio::fs::read_to_string(&state_path).await.map_err(io)?;
                let state: Value =
                    serde_json::from_str(&raw).map_err(|e| DoorError::Drift(e.to_string()))?;
                let path = state
                    .get("transcript_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| DoorError::Unreachable("no transcript_path yet".to_string()))?;
                let meta = tokio::fs::symlink_metadata(path).await.map_err(io)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(DoorError::Unreachable(
                        "transcript_path must be a regular file".to_string(),
                    ));
                }
                let max = params
                    .get("max_bytes")
                    .and_then(Value::as_u64)
                    .and_then(|m| usize::try_from(m).ok())
                    .unwrap_or(4096)
                    .min(MAX_TRANSCRIPT_READ_BYTES as usize);
                let file = tokio::fs::File::open(path).await.map_err(io)?;
                let mut buf = Vec::new();
                file.take(MAX_TRANSCRIPT_READ_BYTES)
                    .read_to_end(&mut buf)
                    .await
                    .map_err(io)?;
                let text = String::from_utf8_lossy(&buf);
                let mut start = text.len().saturating_sub(max);
                while !text.is_char_boundary(start) {
                    start += 1;
                }
                Ok(json!({
                    "text": &text[start..],
                    "truncated": start > 0 || meta.len() > MAX_TRANSCRIPT_READ_BYTES
                }))
            }
            other => Err(DoorError::Unreachable(format!(
                "hooks door has no `{other}`"
            ))),
        }
    }
}
