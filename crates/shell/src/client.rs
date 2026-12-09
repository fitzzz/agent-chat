//! NDJSON JSON-RPC 2.0 client for the daemon's local IPC (one UTF-8 JSON object per line).

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use agentchat_ipc_contract::{
    ClientKind, HelloParams, HelloResult, IPC_VERSION, JsonRpcNotification, JsonRpcRequest,
    JsonRpcResponse,
};
use agentchat_platform_api::{IpcStream, LocalIpc};
use agentchat_viewmodel::VIEW_CONTRACT_VERSION;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::io::{AsyncWriteExt as _, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot};

use crate::ShellError;

/// Largest IPC frame accepted (`policy::Limits::ipc_max_frame_bytes`, 1 MiB).
pub const IPC_MAX_FRAME_BYTES: usize = 1 << 20;

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<JsonRpcResponse>>>>;

/// Reads the daemon's `ipc.cookie` from `state_dir`: a 64-hex-character file is used as-is,
/// raw bytes are hex-encoded.
///
/// # Errors
/// I/O failures (including a missing cookie, which means the daemon never started).
pub fn read_cookie(state_dir: &Path) -> Result<String, ShellError> {
    let raw = std::fs::read(state_dir.join("ipc.cookie"))
        .map_err(|e| ShellError::Ipc(format!("read ipc.cookie: {e}")))?;
    let text = String::from_utf8_lossy(&raw);
    let trimmed = text.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(trimmed.to_ascii_lowercase());
    }
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

/// A connected, handshaken daemon session.
pub struct DaemonClient {
    writer: tokio::sync::Mutex<WriteHalf<Box<dyn IpcStream>>>,
    pending: Pending,
    next_id: AtomicU64,
    notifications: mpsc::Receiver<JsonRpcNotification>,
    reader: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for DaemonClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonClient").finish_non_exhaustive()
    }
}

impl Drop for DaemonClient {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl DaemonClient {
    /// Connects and starts the reader task (no handshake yet).
    ///
    /// # Errors
    /// The daemon endpoint is unreachable.
    pub async fn connect(ipc: &dyn LocalIpc, endpoint: &str) -> Result<Self, ShellError> {
        let stream = ipc
            .connect(endpoint)
            .await
            .map_err(|e| ShellError::Ipc(e.to_string()))?;
        let (read, write) = tokio::io::split(stream);
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let (note_tx, note_rx) = mpsc::channel(64);
        let reader = tokio::spawn(read_loop(read, Arc::clone(&pending), note_tx));
        Ok(Self {
            writer: tokio::sync::Mutex::new(write),
            pending,
            next_id: AtomicU64::new(1),
            notifications: note_rx,
            reader,
        })
    }

    /// Sends a fully specified `daemon.hello`.
    ///
    /// # Errors
    /// Transport failure or the daemon rejecting the handshake.
    pub async fn hello_with(&self, params: &HelloParams) -> Result<HelloResult, ShellError> {
        self.request("daemon.hello", params).await
    }

    /// Sends `daemon.hello` as a human-surface client.
    ///
    /// # Errors
    /// Transport failure or the daemon rejecting the cookie/client kind.
    pub async fn hello(
        &self,
        client: ClientKind,
        cookie: String,
    ) -> Result<HelloResult, ShellError> {
        self.request(
            "daemon.hello",
            &HelloParams {
                client,
                ipc_version: IPC_VERSION,
                view_contract: Some(VIEW_CONTRACT_VERSION),
                cookie,
                popup_token: None,
                tty: false,
                shim: None,
            },
        )
        .await
    }

    /// One JSON-RPC call.
    ///
    /// # Errors
    /// Transport failure, connection loss, a JSON-RPC error, or an unexpected result shape.
    pub async fn request<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<R, ShellError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id,
            method: method.to_string(),
            params: serde_json::to_value(params).map_err(|e| ShellError::Ipc(e.to_string()))?,
        };
        let mut line =
            serde_json::to_string(&request).map_err(|e| ShellError::Ipc(e.to_string()))?;
        line.push('\n');
        let (tx, rx) = oneshot::channel();
        if let Ok(mut map) = self.pending.lock() {
            map.insert(id, tx);
        }
        let write_result = {
            let mut w = self.writer.lock().await;
            match w.write_all(line.as_bytes()).await {
                Ok(()) => w.flush().await.map_err(|e| ShellError::Ipc(e.to_string())),
                Err(e) => Err(ShellError::Ipc(format!("send {method}: {e}"))),
            }
        };
        if let Err(err) = write_result {
            if let Ok(mut map) = self.pending.lock() {
                map.remove(&id);
            }
            return Err(err);
        }
        let response = rx.await.map_err(|_| {
            ShellError::Ipc(format!("daemon closed the connection during {method}"))
        })?;
        if let Some(err) = response.error {
            return Err(ShellError::Rejected {
                code: err.code,
                message: err.message,
            });
        }
        serde_json::from_value(response.result.unwrap_or(Value::Null))
            .map_err(|e| ShellError::Ipc(format!("{method} result: {e}")))
    }

    /// Next server notification; `None` once the connection is gone.
    pub async fn next_notification(&mut self) -> Option<JsonRpcNotification> {
        self.notifications.recv().await
    }
}

/// Reads one `\n`-terminated frame into `buf` (without the newline). `Ok(false)` on clean EOF.
///
/// # Errors
/// I/O errors, or `InvalidData` when a frame exceeds `max` bytes.
pub async fn read_frame<R>(reader: &mut R, buf: &mut Vec<u8>, max: usize) -> std::io::Result<bool>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    use tokio::io::AsyncBufReadExt as _;
    buf.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(!buf.is_empty());
        }
        if let Some(pos) = available.iter().position(|b| *b == b'\n') {
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            return if buf.len() > max {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "IPC frame too large",
                ))
            } else {
                Ok(true)
            };
        }
        let n = available.len();
        buf.extend_from_slice(available);
        reader.consume(n);
        if buf.len() > max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "IPC frame too large",
            ));
        }
    }
}

async fn read_loop(
    read: ReadHalf<Box<dyn IpcStream>>,
    pending: Pending,
    notes: mpsc::Sender<JsonRpcNotification>,
) {
    let mut reader = tokio::io::BufReader::new(read);
    let mut buf = Vec::with_capacity(4096);
    loop {
        match read_frame(&mut reader, &mut buf, IPC_MAX_FRAME_BYTES).await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                tracing::warn!(error = %e, "daemon IPC stream failed; disconnecting");
                break;
            }
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Ok(value) = serde_json::from_slice::<Value>(&buf) else {
            tracing::warn!("ignoring malformed IPC frame");
            continue;
        };
        if value.get("id").is_some_and(|id| !id.is_null()) {
            if let Ok(response) = serde_json::from_value::<JsonRpcResponse>(value)
                && let Some(tx) = pending.lock().ok().and_then(|mut m| m.remove(&response.id))
            {
                let _ = tx.send(response);
            }
        } else if let Ok(note) = serde_json::from_value::<JsonRpcNotification>(value)
            && notes.send(note).await.is_err()
        {
            break;
        }
    }
    if let Ok(mut map) = pending.lock() {
        map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames_are_bounded() {
        let data = b"{\"a\":1}\n\nlast-without-newline";
        let mut reader = tokio::io::BufReader::new(&data[..]);
        let mut buf = Vec::new();
        assert!(read_frame(&mut reader, &mut buf, 64).await.unwrap());
        assert_eq!(buf, b"{\"a\":1}");
        assert!(read_frame(&mut reader, &mut buf, 64).await.unwrap());
        assert!(buf.is_empty());
        assert!(read_frame(&mut reader, &mut buf, 64).await.unwrap());
        assert_eq!(buf, b"last-without-newline");
        assert!(!read_frame(&mut reader, &mut buf, 64).await.unwrap());
        let big = [b'x'; 100];
        let mut reader = tokio::io::BufReader::with_capacity(8, &big[..]);
        assert!(read_frame(&mut reader, &mut buf, 64).await.is_err());
    }

    #[test]
    fn cookie_formats() {
        let dir = std::env::temp_dir().join(format!("agentchat-cookie-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ipc.cookie"), [0xab_u8; 32]).unwrap();
        assert_eq!(read_cookie(&dir).unwrap(), "ab".repeat(32));
        std::fs::write(dir.join("ipc.cookie"), format!("{}\n", "CD".repeat(32))).unwrap();
        assert_eq!(read_cookie(&dir).unwrap(), "cd".repeat(32));
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(read_cookie(&dir).is_err());
    }
}
