//! Relay session engine: raw WebSocket (`/relay/v1/ws`, Ed25519 challenge-prove, cursor resume)
//! with automatic SSE (`/api/v1/mailbox/stream`) and HTTPS long-poll (`/api/v1/mailbox`)
//! fallback. The server mailbox is the source of truth; rows are deleted only when this client
//! ACKs a cursor, which the daemon does after `Store::inbox_accept` commits.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_ports::{AckToken, Incoming, LinkKind};
use agentchat_protocol::{B64, EnvelopeHeader, EnvelopeId, SealedEnvelope};
use agentchat_server_contract::relay::{ClientFrame, ServerFrame};
use agentchat_server_contract::sse::MailboxEvent;
use agentchat_server_contract::{MailboxAckRequest, MailboxPage};
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

use crate::Core;
use crate::sse::SseParser;

/// Ed25519 domain for `ClientFrame::Prove` (`sign(domain, nonce || origin)`).
pub const RELAY_HELLO_DOMAIN: &[u8] = b"agentchat/v1/relay-hello";
/// Acks re-sent after an abnormal WebSocket drop (server deletion is idempotent).
const CARRY_OVER_ACKS: usize = 256;

type Ws = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

/// Which relay transport is currently live.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RelayMode {
    Disconnected,
    WebSocket,
    Sse,
    LongPoll,
}

/// Relay timing knobs (defaults suit production; tests shrink them).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayTuning {
    pub handshake_timeout: Duration,
    pub send_timeout: Duration,
    pub ping_interval: Duration,
    pub reconnect_min: Duration,
    pub reconnect_max: Duration,
    /// Server-side long-poll hold (`wait=`), capped by `limits.inbox_wait_max_s` (25 s).
    pub long_poll_wait_s: u32,
    /// A fallback (SSE / long-poll) session is recycled after this long to retry WebSocket.
    pub retry_websocket_after: Duration,
    pub max_event_bytes: usize,
}

impl Default for RelayTuning {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
            send_timeout: Duration::from_secs(10),
            ping_interval: Duration::from_secs(25),
            reconnect_min: Duration::from_millis(500),
            reconnect_max: Duration::from_secs(30),
            long_poll_wait_s: 25,
            retry_websocket_after: Duration::from_secs(300),
            max_event_bytes: 1_048_576,
        }
    }
}

/// Delivered-but-unacked cursor bookkeeping driving `resume_after`.
#[derive(Debug, Default)]
struct CursorBook {
    outstanding: BTreeSet<u64>,
    max_delivered: u64,
    ws_acks: Vec<u64>,
    carry_over: Vec<u64>,
}

impl CursorBook {
    /// Returns `true` when `cursor` is not already surfaced-and-pending.
    fn deliver(&mut self, cursor: u64) -> bool {
        self.max_delivered = self.max_delivered.max(cursor);
        self.outstanding.insert(cursor)
    }

    fn ack(&mut self, cursor: u64) {
        self.outstanding.remove(&cursor);
    }

    /// Everything at or below this cursor has been acked by the daemon.
    fn resume_after(&self) -> u64 {
        self.outstanding
            .first()
            .map_or(self.max_delivered, |c| c.saturating_sub(1))
    }
}

#[derive(Debug)]
pub(crate) struct RelayState {
    mode: Mutex<RelayMode>,
    ws_out: Mutex<Option<mpsc::UnboundedSender<ClientFrame>>>,
    pending: Mutex<HashMap<EnvelopeId, oneshot::Sender<ServerFrame>>>,
    book: Mutex<CursorBook>,
    incoming_tx: mpsc::UnboundedSender<Incoming>,
    pub(crate) incoming_rx: Arc<AsyncMutex<Option<mpsc::UnboundedReceiver<Incoming>>>>,
    head: AtomicU64,
    sessions: Mutex<HashMap<RelayMode, u64>>,
    wake: Notify,
}

impl Default for RelayState {
    fn default() -> Self {
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
        Self {
            mode: Mutex::new(RelayMode::Disconnected),
            ws_out: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            book: Mutex::new(CursorBook::default()),
            incoming_tx,
            incoming_rx: Arc::new(AsyncMutex::new(Some(incoming_rx))),
            head: AtomicU64::new(0),
            sessions: Mutex::new(HashMap::new()),
            wake: Notify::new(),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl RelayState {
    pub(crate) fn mode(&self) -> RelayMode {
        *lock(&self.mode)
    }

    fn set_mode(&self, mode: RelayMode) {
        *lock(&self.mode) = mode;
        if mode != RelayMode::Disconnected {
            *lock(&self.sessions).entry(mode).or_default() += 1;
        }
    }

    pub(crate) fn sessions(&self, mode: RelayMode) -> u64 {
        lock(&self.sessions).get(&mode).copied().unwrap_or(0)
    }

    pub(crate) fn head(&self) -> u64 {
        self.head.load(Ordering::SeqCst)
    }

    pub(crate) fn resume_after(&self) -> u64 {
        lock(&self.book).resume_after()
    }

    /// Sends a frame over the live WebSocket, if any.
    pub(crate) fn ws_send(&self, frame: ClientFrame) -> bool {
        lock(&self.ws_out)
            .as_ref()
            .is_some_and(|tx| tx.send(frame).is_ok())
    }

    pub(crate) fn register_pending(&self, id: EnvelopeId) -> oneshot::Receiver<ServerFrame> {
        let (tx, rx) = oneshot::channel();
        lock(&self.pending).insert(id, tx);
        rx
    }

    pub(crate) fn forget_pending(&self, id: &EnvelopeId) {
        lock(&self.pending).remove(id);
    }

    pub(crate) fn wake(&self) {
        self.wake.notify_waiters();
    }

    /// Records a cursor whose ACK needs to be re-sent on the next relay session.
    pub(crate) fn record_carry_over(&self, cursor: u64) {
        let mut book = lock(&self.book);
        book.carry_over.push(cursor);
        let overflow = book.carry_over.len().saturating_sub(CARRY_OVER_ACKS);
        book.carry_over.drain(..overflow);
    }

    /// Records a cursor queued on the active WebSocket so an abnormal drop carries it over.
    fn record_ws_ack(&self, cursor: u64) {
        let mut book = lock(&self.book);
        book.ws_acks.push(cursor);
        let overflow = book.ws_acks.len().saturating_sub(CARRY_OVER_ACKS);
        book.ws_acks.drain(..overflow);
    }

    /// Records a daemon ACK; returns whether it went out over the WebSocket.
    pub(crate) fn ack_cursor(&self, cursor: u64) -> bool {
        lock(&self.book).ack(cursor);
        let sent = self.ws_send(ClientFrame::Ack { cursor });
        if sent {
            self.record_ws_ack(cursor);
        }
        sent
    }

    fn surface(&self, cursor: u64, envelope: SealedEnvelope) -> Option<u64> {
        let Ok(header) = serde_json::from_slice::<EnvelopeHeader>(envelope.hdr.as_bytes()) else {
            // Poison row: nothing downstream could ever process it; drop it from the mailbox.
            tracing::warn!(cursor, "dropping relay envelope with malformed header");
            return Some(cursor);
        };
        if !lock(&self.book).deliver(cursor) {
            return None; // already surfaced and awaiting the daemon's ack
        }
        let item = Incoming {
            envelope,
            ack: AckToken {
                link: LinkKind::Relay,
                cursor,
                envelope_id: header.id,
            },
            received_via: LinkKind::Relay,
        };
        if self.incoming_tx.send(item).is_err() {
            tracing::debug!("relay incoming consumer dropped");
        }
        None
    }

    fn take_carry_over(&self) -> Vec<u64> {
        std::mem::take(&mut lock(&self.book).carry_over)
    }

    fn end_ws_session(&self) {
        *lock(&self.ws_out) = None;
        lock(&self.pending).clear();
        let mut book = lock(&self.book);
        let acks = std::mem::take(&mut book.ws_acks);
        book.carry_over.extend(acks);
        let overflow = book.carry_over.len().saturating_sub(CARRY_OVER_ACKS);
        book.carry_over.drain(..overflow);
    }
}

/// Background loop: WebSocket first, then SSE, then long-poll; reconnects with backoff.
pub(crate) async fn run(core: Arc<Core>) {
    let tuning = core.tuning.clone();
    let mut backoff = tuning.reconnect_min;
    loop {
        let established = match ws_session(&core).await {
            Ok(()) => true,
            Err(err) => {
                tracing::debug!(error = %err, "relay websocket unavailable; trying SSE");
                match sse_session(&core).await {
                    Ok(()) => true,
                    Err(err) => {
                        tracing::debug!(error = %err, "relay SSE unavailable; trying long-poll");
                        match poll_session(&core).await {
                            Ok(()) => true,
                            Err(err) => {
                                tracing::debug!(error = %err, "relay long-poll unavailable");
                                false
                            }
                        }
                    }
                }
            }
        };
        core.relay.set_mode(RelayMode::Disconnected);
        let sleep_for = if established {
            backoff = tuning.reconnect_min;
            tuning.reconnect_min
        } else {
            let d = backoff;
            backoff = (backoff * 2).min(tuning.reconnect_max);
            d
        };
        tokio::select! {
            () = tokio::time::sleep(sleep_for) => {}
            () = core.relay.wake.notified() => {
                backoff = tuning.reconnect_min;
            }
        }
    }
}

async fn next_server_frame(ws: &mut Ws) -> Result<ServerFrame, String> {
    loop {
        match ws.next().await {
            Some(Ok(Message::Text(text))) => {
                return serde_json::from_str(text.as_str()).map_err(|e| e.to_string());
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
            Some(Ok(Message::Binary(_))) => return Err("unexpected binary frame".into()),
            Some(Ok(Message::Close(_))) | None => return Err("websocket closed".into()),
            Some(Err(e)) => return Err(e.to_string()),
        }
    }
}

async fn send_frame(ws: &mut Ws, frame: &ClientFrame) -> Result<(), String> {
    let text = serde_json::to_string(frame).map_err(|e| e.to_string())?;
    ws.send(Message::text(text))
        .await
        .map_err(|e| e.to_string())
}

/// `Err` = could not establish (caller falls back); `Ok` = established, later ended.
async fn ws_session(core: &Arc<Core>) -> Result<(), String> {
    let (device, token) = core.credentials().ok_or("not enrolled")?;
    let prover = core.prover().ok_or("no device prover configured")?;
    let url = core.ws_url().map_err(|e| e.to_string())?;
    let request = url
        .as_str()
        .into_client_request()
        .map_err(|e| e.to_string())?;
    let connector = match (url.scheme(), &core.tls) {
        ("wss", Some(tls)) => Connector::Rustls(Arc::clone(tls)),
        ("wss", None) => return Err("TLS unavailable for wss".into()),
        _ => Connector::Plain,
    };
    let tuning = &core.tuning;
    let (mut ws, _resp) = tokio::time::timeout(
        tuning.handshake_timeout,
        tokio_tungstenite::connect_async_tls_with_config(request, None, true, Some(connector)),
    )
    .await
    .map_err(|_| "websocket connect timed out".to_string())?
    .map_err(|e| e.to_string())?;

    let handshake = async {
        let ServerFrame::Challenge { nonce } = next_server_frame(&mut ws).await? else {
            return Err("expected challenge".to_string());
        };
        let resume_after = core.relay.resume_after();
        send_frame(
            &mut ws,
            &ClientFrame::Hello {
                device: device.clone(),
                token: token.to_string(),
                resume_after,
            },
        )
        .await?;
        let mut payload = nonce.as_bytes().to_vec();
        payload.extend_from_slice(core.origin.as_bytes());
        let signature = prover.sign_relay_hello(RELAY_HELLO_DOMAIN, &payload);
        send_frame(
            &mut ws,
            &ClientFrame::Prove {
                signature: B64(signature.to_vec()),
            },
        )
        .await?;
        match next_server_frame(&mut ws).await? {
            ServerFrame::Ready { head } => Ok(head),
            other => Err(format!("expected ready, got {other:?}")),
        }
    };
    let head = tokio::time::timeout(tuning.handshake_timeout, handshake)
        .await
        .map_err(|_| "relay handshake timed out".to_string())??;

    // Established.
    core.relay.head.store(head, Ordering::SeqCst);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<ClientFrame>();
    for cursor in core.relay.take_carry_over() {
        if out_tx.send(ClientFrame::Ack { cursor }).is_ok() {
            core.relay.record_ws_ack(cursor);
        }
    }
    *lock(&core.relay.ws_out) = Some(out_tx);
    core.relay.set_mode(RelayMode::WebSocket);

    let mut ping = tokio::time::interval(tuning.ping_interval);
    ping.tick().await;
    let mut awaiting_pong = false;
    loop {
        tokio::select! {
            msg = ws.next() => match msg {
                Some(Ok(Message::Text(text))) => {
                    awaiting_pong = false;
                    match serde_json::from_str::<ServerFrame>(text.as_str()) {
                        Ok(frame) => handle_ws_frame(core, frame),
                        Err(err) => tracing::debug!(error = %err, "ignoring unknown relay frame"),
                    }
                }
                Some(Ok(Message::Ping(p))) => {
                    awaiting_pong = false;
                    if ws.send(Message::Pong(p)).await.is_err() {
                        break;
                    }
                }
                Some(Ok(Message::Pong(_))) => {
                    awaiting_pong = false;
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {}
            },
            frame = out_rx.recv() => match frame {
                Some(frame) => {
                    if send_frame(&mut ws, &frame).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
            _ = ping.tick() => {
                if awaiting_pong {
                    tracing::debug!("relay websocket missed pong; reconnecting");
                    break;
                }
                if send_frame(&mut ws, &ClientFrame::Ping).await.is_err() {
                    break;
                }
                awaiting_pong = true;
            }
        }
    }
    core.relay.end_ws_session();
    let _ = ws.close(None).await;
    Ok(())
}

fn handle_ws_frame(core: &Core, frame: ServerFrame) {
    match frame {
        ServerFrame::Deliver { cursor, envelope } => {
            if let Some(poison) = core.relay.surface(cursor, envelope) {
                core.relay.ack_cursor(poison);
            }
        }
        ServerFrame::Accepted { ref id, .. } | ServerFrame::Rejected { ref id, .. } => {
            let waiter = lock(&core.relay.pending).remove(id);
            if let Some(tx) = waiter {
                let _ = tx.send(frame);
            }
        }
        ServerFrame::Ready { head } => core.relay.head.store(head, Ordering::SeqCst),
        ServerFrame::Changed { what } => tracing::debug!(%what, "relay change notice"),
        ServerFrame::Challenge { .. } | ServerFrame::Pong => {}
    }
}

async fn reack_over_http(core: &Core) {
    for cursor in core.relay.take_carry_over() {
        if let Err(err) = core.post_ack(cursor).await {
            tracing::debug!(error = %err, cursor, "carry-over ack failed; will retry");
            core.relay.record_carry_over(cursor);
        }
    }
}

async fn drain_available_pages(core: &Core) {
    loop {
        let before = lock(&core.relay.book).max_delivered;
        let Ok(page) = core.fetch_page(before, 0).await else {
            break;
        };
        let has_more = page.has_more;
        surface_page(core, page).await;
        let after = lock(&core.relay.book).max_delivered;
        if !has_more || after <= before {
            break;
        }
    }
}

/// Resolves once the fallback session should recycle to retry WebSocket (either after
/// `retry_websocket_after` or immediately if a device prover was newly installed).
async fn wait_for_ws_upgrade(core: &Core, started_without_prover: bool) {
    let timer = tokio::time::sleep(core.tuning.retry_websocket_after);
    if !started_without_prover {
        timer.await;
        return;
    }
    tokio::pin!(timer);
    loop {
        if core.prover().is_some() {
            return;
        }
        tokio::select! {
            () = &mut timer => return,
            () = core.relay.wake.notified() => {}
        }
    }
}

async fn sse_session(core: &Arc<Core>) -> Result<(), String> {
    let (_device, token) = core.credentials().ok_or("not enrolled")?;
    let started_without_prover = core.prover().is_none();
    let mut url = core
        .endpoint(&["api", "v1", "mailbox", "stream"])
        .map_err(|e| e.to_string())?;
    url.query_pairs_mut()
        .append_pair("after", &core.relay.resume_after().to_string());
    let resp = tokio::time::timeout(
        core.tuning.handshake_timeout,
        core.http
            .get(url)
            .bearer_auth(token.as_str())
            .header("accept", "text/event-stream")
            .send(),
    )
    .await
    .map_err(|_| "SSE connect timed out".to_string())?
    .map_err(|e| e.to_string())?;
    let is_stream = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));
    if !resp.status().is_success() || !is_stream {
        return Err(format!("SSE refused with HTTP {}", resp.status()));
    }

    core.relay.set_mode(RelayMode::Sse);
    reack_over_http(core).await;
    let body = async {
        let mut parser = SseParser::new(core.tuning.max_event_bytes);
        let mut bytes = resp.bytes_stream();
        while let Some(chunk) = bytes.next().await {
            let Ok(chunk) = chunk else { break };
            let Ok(events) = parser.push(&chunk) else {
                break;
            };
            for data in events {
                match serde_json::from_str::<MailboxEvent>(&data) {
                    Ok(MailboxEvent::Deliver { cursor, envelope }) => {
                        if let Some(poison) = core.relay.surface(cursor, envelope) {
                            let _ = core.post_ack(poison).await;
                        }
                    }
                    Ok(MailboxEvent::Available { head }) => {
                        core.relay.head.store(head, Ordering::SeqCst);
                        drain_available_pages(core).await;
                    }
                    Ok(MailboxEvent::Changed { what }) => {
                        tracing::debug!(%what, "relay change notice")
                    }
                    Err(err) => tracing::debug!(error = %err, "ignoring unknown SSE event"),
                }
            }
        }
    };
    tokio::select! {
        () = body => {}
        () = wait_for_ws_upgrade(core, started_without_prover) => {}
    }
    Ok(())
}

async fn surface_page(core: &Core, page: MailboxPage) {
    core.relay.head.store(page.head, Ordering::SeqCst);
    for item in page.items {
        if let Some(poison) = core.relay.surface(item.cursor, item.envelope) {
            let _ = core.post_ack(poison).await;
        }
    }
}

async fn poll_session(core: &Arc<Core>) -> Result<(), String> {
    let started_without_prover = core.prover().is_none();
    // First page (no hold) proves the endpoint works and replays anything unacked.
    let first = core
        .fetch_page(core.relay.resume_after(), 0)
        .await
        .map_err(|e| e.to_string())?;
    core.relay.set_mode(RelayMode::LongPoll);
    reack_over_http(core).await;
    let mut has_more = first.has_more;
    surface_page(core, first).await;
    let body = async {
        loop {
            let after = lock(&core.relay.book).max_delivered;
            let wait = if has_more {
                0
            } else {
                core.tuning.long_poll_wait_s
            };
            match core.fetch_page(after, wait).await {
                Ok(page) => {
                    has_more = page.has_more;
                    surface_page(core, page).await;
                }
                Err(err) => {
                    tracing::debug!(error = %err, "long-poll ended");
                    break;
                }
            }
        }
    };
    tokio::select! {
        () = body => {}
        () = wait_for_ws_upgrade(core, started_without_prover) => {}
    }
    Ok(())
}

impl Core {
    pub(crate) async fn post_ack(
        &self,
        cursor: u64,
    ) -> Result<(), agentchat_ports::DirectoryError> {
        self.send_empty(
            reqwest::Method::POST,
            &["api", "v1", "mailbox", "ack"],
            Some(&MailboxAckRequest { cursor }),
        )
        .await
    }

    pub(crate) async fn fetch_page(
        &self,
        after: u64,
        wait_s: u32,
    ) -> Result<MailboxPage, agentchat_ports::DirectoryError> {
        let mut url = self.endpoint(&["api", "v1", "mailbox"])?;
        url.query_pairs_mut()
            .append_pair("after", &after.to_string())
            .append_pair("wait", &wait_s.to_string());
        let timeout = Duration::from_secs(u64::from(wait_s)) + self.tuning.handshake_timeout;
        self.get_url(url, timeout).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_book_resume_watermark_tracks_lowest_unacked() {
        let mut book = CursorBook::default();
        assert_eq!(book.resume_after(), 0);
        assert!(book.deliver(3));
        assert!(book.deliver(5));
        assert!(
            !book.deliver(3),
            "re-delivery of a pending cursor is suppressed"
        );
        assert_eq!(book.resume_after(), 2);
        book.ack(3);
        assert_eq!(book.resume_after(), 4);
        book.ack(5);
        assert_eq!(book.resume_after(), 5);
    }
}
