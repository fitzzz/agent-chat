//! NDJSON JSON-RPC 2.0 client for the daemon's local IPC (one UTF-8 JSON object per line).

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_ipc_contract::{
    ClientKind, HelloParams, HelloResult, IPC_VERSION, JsonRpcNotification, JsonRpcRequest,
    JsonRpcResponse,
};
use agentchat_platform_api::{IpcStream, LocalIpc};
use agentchat_viewmodel::{VIEW_CONTRACT_VERSION, ViewSnapshot};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::io::{AsyncWriteExt as _, ReadHalf, WriteHalf};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::ShellError;

/// Largest IPC frame accepted (`policy::Limits::ipc_max_frame_bytes`, 1 MiB).
pub const IPC_MAX_FRAME_BYTES: usize = 1 << 20;

/// Default deadline for a single JSON-RPC request/response round-trip.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Deadline for interactive `view.dispatch` calls that may await an OS presence dialog (such as
/// Linux `pkcheck`, which has a 120 s command timeout).
pub const INTERACTIVE_DISPATCH_TIMEOUT: Duration = Duration::from_secs(135);

/// Maximum buffered daemon notifications before the oldest unread notification is dropped.
pub const MAX_BUFFERED_NOTIFICATIONS: usize = 64;

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<JsonRpcResponse>>>>;

/// Decodes the daemon's `view.subscribe` response (`{ "snapshots": [...] }`), accepting a bare
/// JSON array fallback for older stand-ins.
#[must_use]
pub fn decode_subscribe_snapshots(value: Value) -> Vec<ViewSnapshot> {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum SubscribeResult {
        Envelope { snapshots: Vec<ViewSnapshot> },
        Bare(Vec<ViewSnapshot>),
    }
    match serde_json::from_value::<SubscribeResult>(value) {
        Ok(SubscribeResult::Envelope { snapshots } | SubscribeResult::Bare(snapshots)) => snapshots,
        Err(_) => Vec::new(),
    }
}

struct QueueState {
    items: VecDeque<JsonRpcNotification>,
    closed: bool,
}

/// Non-blocking bounded notification queue so `read_loop` never stalls waiting on a slow consumer.
/// `view.snapshot` notifications for the same screen are coalesced to the newest revision; other
/// bursts drop the oldest unread notification once full.
struct NotificationQueue {
    state: Mutex<QueueState>,
    notify: Notify,
}

impl NotificationQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(QueueState {
                items: VecDeque::with_capacity(MAX_BUFFERED_NOTIFICATIONS),
                closed: false,
            }),
            notify: Notify::new(),
        }
    }

    fn snapshot_screen(note: &JsonRpcNotification) -> Option<&str> {
        if note.method != "view.snapshot" {
            return None;
        }
        note.params
            .get("snapshot")
            .and_then(|s| s.get("screen"))
            .and_then(Value::as_str)
    }

    fn push(&self, note: JsonRpcNotification) {
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(screen) = Self::snapshot_screen(&note).map(ToString::to_string) {
                state
                    .items
                    .retain(|existing| Self::snapshot_screen(existing) != Some(screen.as_str()));
            }
            if state.items.len() >= MAX_BUFFERED_NOTIFICATIONS {
                state.items.pop_front();
                tracing::debug!("dropped oldest daemon notification during burst");
            }
            state.items.push_back(note);
        }
        self.notify.notify_one();
    }

    fn close(&self) {
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.closed = true;
        }
        self.notify.notify_waiters();
    }

    /// Cancel-safe receive of the next queued notification (`None` once the reader exited and the
    /// buffer is drained).
    async fn recv(&self) -> Option<JsonRpcNotification> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(note) = state.items.pop_front() {
                    return Some(note);
                }
                if state.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

struct PendingGuard {
    pending: Pending,
    id: u64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.pending.lock() {
            map.remove(&self.id);
        }
    }
}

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

struct WriteRequest {
    frame: String,
    deadline: tokio::time::Instant,
    done: oneshot::Sender<Result<(), String>>,
}

/// Cloneable RPC sender bound to a [`DaemonClient`] connection so callers can dispatch slow
/// interactive requests concurrently without holding `&DaemonClient` across the event loop.
#[derive(Clone)]
pub struct DaemonRequester {
    writer_tx: mpsc::Sender<WriteRequest>,
    pending: Pending,
    next_id: Arc<AtomicU64>,
    request_timeout: Duration,
}

impl std::fmt::Debug for DaemonRequester {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonRequester")
            .field("request_timeout", &self.request_timeout)
            .finish_non_exhaustive()
    }
}

impl DaemonRequester {
    /// One JSON-RPC call bounded by `request_timeout`.
    ///
    /// # Errors
    /// Transport failure, timeout, connection loss, a JSON-RPC error, or an unexpected result shape.
    pub async fn request<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<R, ShellError> {
        self.request_with_timeout(method, params, self.request_timeout)
            .await
    }

    /// One JSON-RPC call bounded by an explicit `timeout`.
    ///
    /// # Errors
    /// Transport failure, timeout, connection loss, a JSON-RPC error, or an unexpected result shape.
    pub async fn request_with_timeout<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
        timeout: Duration,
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
        let _guard = PendingGuard {
            pending: Arc::clone(&self.pending),
            id,
        };
        let deadline = tokio::time::Instant::now() + timeout;
        let response = tokio::time::timeout_at(deadline, async {
            let (write_tx, write_rx) = oneshot::channel();
            self.writer_tx
                .send(WriteRequest {
                    frame: line,
                    deadline,
                    done: write_tx,
                })
                .await
                .map_err(|_| ShellError::Ipc(format!("daemon writer closed during {method}")))?;
            write_rx
                .await
                .map_err(|_| ShellError::Ipc(format!("daemon writer stopped during {method}")))?
                .map_err(|e| ShellError::Ipc(format!("send {method}: {e}")))?;
            rx.await.map_err(|_| {
                ShellError::Ipc(format!("daemon closed the connection during {method}"))
            })
        })
        .await
        .map_err(|_| ShellError::Ipc(format!("daemon request {method} timed out")))??;
        if let Some(err) = response.error {
            return Err(ShellError::Rejected {
                code: err.code,
                message: err.message,
            });
        }
        serde_json::from_value(response.result.unwrap_or(Value::Null))
            .map_err(|e| ShellError::Ipc(format!("{method} result: {e}")))
    }
}

/// A connected, handshaken daemon session.
pub struct DaemonClient {
    requester: DaemonRequester,
    notifications: Arc<NotificationQueue>,
    reader: tokio::task::JoinHandle<()>,
    writer: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for DaemonClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonClient")
            .field("request_timeout", &self.requester.request_timeout)
            .finish_non_exhaustive()
    }
}

impl Drop for DaemonClient {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

async fn write_loop(
    mut write: WriteHalf<Box<dyn IpcStream>>,
    mut rx: mpsc::Receiver<WriteRequest>,
) {
    while let Some(req) = rx.recv().await {
        if req.done.is_closed() || tokio::time::Instant::now() >= req.deadline {
            let _ = req
                .done
                .send(Err("write timed out before send".to_string()));
            continue;
        }
        let res = match tokio::time::timeout_at(req.deadline, async {
            write
                .write_all(req.frame.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            write.flush().await.map_err(|e| e.to_string())?;
            Ok(())
        })
        .await
        {
            Ok(inner) => inner,
            Err(_) => Err("write timed out".to_string()),
        };
        let failed = res.is_err();
        let _ = req.done.send(res);
        if failed {
            // Close the stream on any write failure or timeout so subsequent callers never reuse a half-written frame.
            break;
        }
    }
}

impl DaemonClient {
    /// Connects and starts the reader and writer tasks (no handshake yet).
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
        let notifications = Arc::new(NotificationQueue::new());
        let (writer_tx, writer_rx) = mpsc::channel(64);
        let reader = tokio::spawn(read_loop(
            read,
            Arc::clone(&pending),
            Arc::clone(&notifications),
        ));
        let writer = tokio::spawn(write_loop(write, writer_rx));
        Ok(Self {
            requester: DaemonRequester {
                writer_tx,
                pending,
                next_id: Arc::new(AtomicU64::new(1)),
                request_timeout: DEFAULT_REQUEST_TIMEOUT,
            },
            notifications,
            reader,
            writer,
        })
    }

    /// Returns a cloneable handle for issuing concurrent RPC requests on this connection.
    #[must_use]
    pub fn requester(&self) -> DaemonRequester {
        self.requester.clone()
    }

    /// Overrides the per-request deadline (defaults to [`DEFAULT_REQUEST_TIMEOUT`]).
    #[must_use]
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.requester.request_timeout = timeout;
        self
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
                client_build: None,
            },
        )
        .await
    }

    /// One JSON-RPC call bounded by `request_timeout`.
    ///
    /// # Errors
    /// Transport failure, timeout, connection loss, a JSON-RPC error, or an unexpected result shape.
    pub async fn request<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<R, ShellError> {
        self.requester.request(method, params).await
    }

    /// One JSON-RPC call bounded by an explicit `timeout`.
    ///
    /// # Errors
    /// Transport failure, timeout, connection loss, a JSON-RPC error, or an unexpected result shape.
    pub async fn request_with_timeout<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
        timeout: Duration,
    ) -> Result<R, ShellError> {
        self.requester
            .request_with_timeout(method, params, timeout)
            .await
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
    notes: Arc<NotificationQueue>,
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
        } else if let Ok(note) = serde_json::from_value::<JsonRpcNotification>(value) {
            // Never await on a bounded channel here: blocking read_loop would deadlock in-flight
            // RPC callers waiting on a response frame behind a notification burst.
            notes.push(note);
        }
    }
    if let Ok(mut map) = pending.lock() {
        map.clear();
    }
    notes.close();
}

#[cfg(test)]
mod tests {
    use agentchat_testkit::FakeLocalIpc;
    use agentchat_viewmodel::{ScreenState, SetupView};
    use serde_json::json;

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

    #[test]
    fn decode_subscribe_snapshots_accepts_envelope_and_bare_array() {
        let snap = ViewSnapshot {
            v: VIEW_CONTRACT_VERSION,
            rev: 7,
            state: ScreenState::Setup(SetupView::EnterServer {
                default_url: None,
                error: None,
            }),
        };
        let env = decode_subscribe_snapshots(json!({ "snapshots": [&snap] }));
        assert_eq!(env, vec![snap.clone()]);
        let bare = decode_subscribe_snapshots(json!([&snap]));
        assert_eq!(bare, vec![snap]);
        assert!(decode_subscribe_snapshots(Value::Null).is_empty());
        assert!(decode_subscribe_snapshots(json!({})).is_empty());
    }

    #[tokio::test]
    async fn read_loop_does_not_deadlock_on_snapshot_bursts_and_keeps_latest() {
        let ipc = FakeLocalIpc::default();
        let listener = ipc.bind("burst-test").await.unwrap();
        let server = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(conn.stream);
            let mut reader = tokio::io::BufReader::new(r);
            let mut buf = Vec::new();
            assert!(
                read_frame(&mut reader, &mut buf, IPC_MAX_FRAME_BYTES)
                    .await
                    .unwrap()
            );
            let req: JsonRpcRequest = serde_json::from_slice(&buf).unwrap();
            // Blast 200 snapshots (>> 64 buffer) and 100 generic notifications BEFORE replying.
            for rev in 1..=200u64 {
                let note = JsonRpcNotification {
                    jsonrpc: "2.0".into(),
                    method: "view.snapshot".into(),
                    params: json!({
                        "snapshot": {
                            "v": VIEW_CONTRACT_VERSION,
                            "rev": rev,
                            "screen": "setup",
                            "state": { "step": "enter_server", "default_url": null, "error": null }
                        }
                    }),
                };
                let line = format!("{}\n", serde_json::to_string(&note).unwrap());
                w.write_all(line.as_bytes()).await.unwrap();
            }
            for seq in 1..=100u64 {
                let note = JsonRpcNotification {
                    jsonrpc: "2.0".into(),
                    method: "daemon.ping".into(),
                    params: json!({ "seq": seq }),
                };
                let line = format!("{}\n", serde_json::to_string(&note).unwrap());
                w.write_all(line.as_bytes()).await.unwrap();
            }
            let reply = JsonRpcResponse {
                jsonrpc: "2.0".into(),
                id: req.id,
                result: Some(json!({ "ok": true })),
                error: None,
            };
            let line = format!("{}\n", serde_json::to_string(&reply).unwrap());
            w.write_all(line.as_bytes()).await.unwrap();
            w.flush().await.unwrap();
            // Wait until client disconnects.
            let _ = read_frame(&mut reader, &mut buf, IPC_MAX_FRAME_BYTES).await;
        });

        let mut client = DaemonClient::connect(&ipc, "burst-test")
            .await
            .unwrap()
            .with_request_timeout(Duration::from_secs(2));
        let reply: Value = client.request("daemon.status", &json!({})).await.unwrap();
        assert_eq!(reply["ok"], true);

        // Drain queued notifications: the buffer was bounded at MAX_BUFFERED_NOTIFICATIONS,
        // and the newest ping (seq=100) was preserved while oldest notifications were dropped.
        let mut drained = Vec::new();
        while let Ok(Some(n)) =
            tokio::time::timeout(Duration::from_millis(50), client.next_notification()).await
        {
            drained.push(n);
        }
        assert!(drained.len() <= MAX_BUFFERED_NOTIFICATIONS);
        assert_eq!(
            drained.last().and_then(|n| n.params["seq"].as_u64()),
            Some(100)
        );
        drop(client);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn snapshot_burst_coalesces_to_newest_revision_per_screen() {
        let ipc = FakeLocalIpc::default();
        let listener = ipc.bind("coalesce-test").await.unwrap();
        let server = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(conn.stream);
            let mut reader = tokio::io::BufReader::new(r);
            let mut buf = Vec::new();
            assert!(
                read_frame(&mut reader, &mut buf, IPC_MAX_FRAME_BYTES)
                    .await
                    .unwrap()
            );
            let req: JsonRpcRequest = serde_json::from_slice(&buf).unwrap();
            for rev in 1..=150u64 {
                let note = JsonRpcNotification {
                    jsonrpc: "2.0".into(),
                    method: "view.snapshot".into(),
                    params: json!({
                        "snapshot": {
                            "v": VIEW_CONTRACT_VERSION,
                            "rev": rev,
                            "screen": "setup",
                            "state": { "step": "enter_server", "default_url": null, "error": null }
                        }
                    }),
                };
                let line = format!("{}\n", serde_json::to_string(&note).unwrap());
                w.write_all(line.as_bytes()).await.unwrap();
            }
            let reply = JsonRpcResponse {
                jsonrpc: "2.0".into(),
                id: req.id,
                result: Some(json!({ "ok": true })),
                error: None,
            };
            let line = format!("{}\n", serde_json::to_string(&reply).unwrap());
            w.write_all(line.as_bytes()).await.unwrap();
            w.flush().await.unwrap();
        });

        let mut client = DaemonClient::connect(&ipc, "coalesce-test")
            .await
            .unwrap()
            .with_request_timeout(Duration::from_secs(2));
        let _: Value = client.request("daemon.status", &json!({})).await.unwrap();
        let note = client.next_notification().await.unwrap();
        assert_eq!(note.method, "view.snapshot");
        assert_eq!(note.params["snapshot"]["rev"], 150);
        // Server closed stream after reply, so no stale snapshots remain.
        assert!(client.next_notification().await.is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn request_times_out_and_cleans_pending_map() {
        let ipc = FakeLocalIpc::default();
        let listener = ipc.bind("timeout-test").await.unwrap();
        let _server = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            let (r, _w) = tokio::io::split(conn.stream);
            let mut reader = tokio::io::BufReader::new(r);
            let mut buf = Vec::new();
            let _ = read_frame(&mut reader, &mut buf, IPC_MAX_FRAME_BYTES).await;
            // Deliberately never reply while keeping the stream open.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let client = DaemonClient::connect(&ipc, "timeout-test")
            .await
            .unwrap()
            .with_request_timeout(Duration::from_millis(50));
        let err = client
            .request::<_, Value>("daemon.status", &json!({}))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ShellError::Ipc(m) if m.contains("timed out")),
            "unexpected error: {err:?}"
        );
        assert!(client.requester.pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn blocked_write_timeout_aborts_writer_and_never_writes_expired_queued_frame() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct BlockingWriteStream {
            writes: Arc<Mutex<Vec<u8>>>,
            block: Arc<std::sync::atomic::AtomicBool>,
        }

        impl tokio::io::AsyncRead for BlockingWriteStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }

        impl tokio::io::AsyncWrite for BlockingWriteStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                if self.block.load(Ordering::Acquire) {
                    Poll::Pending
                } else {
                    self.writes.lock().unwrap().extend_from_slice(buf);
                    Poll::Ready(Ok(buf.len()))
                }
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let writes = Arc::new(Mutex::new(Vec::new()));
        let block = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let stream: Box<dyn IpcStream> = Box::new(BlockingWriteStream {
            writes: Arc::clone(&writes),
            block: Arc::clone(&block),
        });
        let (read, write) = tokio::io::split(stream);
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let notifications = Arc::new(NotificationQueue::new());
        let (writer_tx, writer_rx) = mpsc::channel(8);
        let reader = tokio::spawn(read_loop(
            read,
            Arc::clone(&pending),
            Arc::clone(&notifications),
        ));
        let writer = tokio::spawn(write_loop(write, writer_rx));
        let client = DaemonClient {
            requester: DaemonRequester {
                writer_tx,
                pending,
                next_id: Arc::new(AtomicU64::new(1)),
                request_timeout: Duration::from_millis(40),
            },
            notifications,
            reader,
            writer,
        };

        // First request blocks in write_all and times out; writer loop must break out.
        let err = client
            .request::<_, Value>("daemon.first", &json!({}))
            .await
            .unwrap_err();
        assert!(matches!(&err, ShellError::Ipc(m) if m.contains("timed out")));

        // Allow writer task to finish breaking out, then unblock stream.
        tokio::time::sleep(Duration::from_millis(20)).await;
        block.store(false, Ordering::Release);

        // Subsequent request must fail immediately with closed writer and zero bytes written.
        let err2 = client
            .request::<_, Value>("daemon.second", &json!({}))
            .await
            .unwrap_err();
        assert!(matches!(&err2, ShellError::Ipc(m) if m.contains("writer closed")));
        assert!(writes.lock().unwrap().is_empty());
    }
}
