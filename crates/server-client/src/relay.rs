//! Relay session engine: raw WebSocket (`/relay/v1/ws`, Ed25519 challenge-prove, cursor resume)
//! with automatic SSE (`/api/v1/mailbox/stream`) and HTTPS long-poll (`/api/v1/mailbox`)
//! fallback. The server mailbox is the source of truth; rows are deleted individually when this
//! client ACKs each durably processed cursor (`WHERE id = cursor`).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_ports::{AckToken, Incoming, LinkKind, Reachability};
use agentchat_protocol::{B64, EnvelopeHeader, EnvelopeId, SealedEnvelope};
use agentchat_server_contract::relay::{ClientFrame, ServerFrame};
use agentchat_server_contract::sse::MailboxEvent;
use agentchat_server_contract::{MailboxAckRequest, MailboxPage};
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::sync::{Mutex as AsyncMutex, Notify, broadcast, mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

use crate::Core;
use crate::sse::SseParser;

/// Ed25519 domain for `ClientFrame::Prove` (`sign(domain, nonce || origin)`).
pub const RELAY_HELLO_DOMAIN: &[u8] = b"agentchat/v1/relay-hello";
/// Bounded incoming delivery buffer (applies backpressure to the relay socket).
pub const INCOMING_CHANNEL_CAPACITY: usize = 128;
/// Bounded outbound WebSocket frame queue.
const WS_OUT_CAPACITY: usize = 128;
/// Bounded broadcast queue for server-pushed change notices (`ServerFrame::Changed`).
const CHANGE_NOTICE_CAPACITY: usize = 64;
/// Upper bound on pending per-cursor ACKs carried across disconnects or offline periods.
const MAX_CARRY_OVER_ACKS: usize = 4_096;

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

/// Delivered-but-unacked cursor bookkeeping driving `resume_after` and per-cursor server ACKs.
///
/// Server `Ack { cursor }` deletes ONLY the single delivered mailbox row with `id = cursor`, so
/// every durably processed cursor must be acknowledged individually (even out of order) while
/// `resume_after` continues to hold at the lowest outstanding or retrying cursor.
#[derive(Debug, Default)]
struct CursorBook {
    /// Cursors currently surfaced to the daemon and awaiting `ack` or `nack`.
    outstanding: BTreeSet<u64>,
    /// Cursors that failed processing and were explicitly `nack`ed for retry.
    needs_retry: BTreeSet<u64>,
    /// Cursors durably acked by the daemon that sit above an older unacked/retried cursor.
    acked_pending: BTreeSet<u64>,
    /// Highest contiguous cursor durably acked (every delivered cursor `<= contiguous_acked` is done).
    contiguous_acked: u64,
    /// Highest cursor delivered from the server so far.
    max_delivered: u64,
    /// Cursors whose `Ack` frame was queued on the current WebSocket since the last confirmed `Pong`.
    ws_in_flight_acks: VecDeque<u64>,
    /// Cursors whose `Ack` failed delivery or was interrupted by disconnect and must be re-sent.
    carry_over_acks: BTreeSet<u64>,
}

impl CursorBook {
    fn clear(&mut self) {
        *self = Self::default();
    }

    fn insert_carry_over(&mut self, cursor: u64) {
        if cursor == 0 {
            return;
        }
        self.carry_over_acks.insert(cursor);
        while self.carry_over_acks.len() > MAX_CARRY_OVER_ACKS {
            let _ = self.carry_over_acks.pop_first();
        }
    }

    fn record_ws_ack(&mut self, cursor: u64) {
        if cursor == 0 {
            return;
        }
        self.ws_in_flight_acks.push_back(cursor);
        while self.ws_in_flight_acks.len() > MAX_CARRY_OVER_ACKS {
            let _ = self.ws_in_flight_acks.pop_front();
        }
    }

    /// Returns `true` when `cursor` should be surfaced to the daemon.
    fn deliver(&mut self, cursor: u64) -> bool {
        if cursor <= self.contiguous_acked || self.acked_pending.contains(&cursor) {
            return false;
        }
        self.needs_retry.remove(&cursor);
        self.max_delivered = self.max_delivered.max(cursor);
        self.outstanding.insert(cursor)
    }

    /// Reverses `deliver` if pushing into the incoming channel was cancelled/dropped.
    fn undo_deliver(&mut self, cursor: u64) {
        if self.outstanding.remove(&cursor) {
            self.needs_retry.insert(cursor);
        }
    }

    /// Lowest cursor that still blocks advancing the contiguous resume floor.
    fn lowest_blocked(&self) -> Option<u64> {
        match (self.outstanding.first(), self.needs_retry.first()) {
            (Some(&a), Some(&b)) => Some(a.min(b)),
            (Some(&a), None) => Some(a),
            (None, Some(&b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Marks `cursor` durably processed. Returns `true` the first time `cursor` transitions to
    /// durably acked (so the caller emits `Ack { cursor }` for that single mailbox row).
    fn ack(&mut self, cursor: u64) -> bool {
        self.outstanding.remove(&cursor);
        self.needs_retry.remove(&cursor);
        let newly_acked = cursor > self.contiguous_acked && self.acked_pending.insert(cursor);
        let barrier = self.lowest_blocked();
        while let Some(&next) = self.acked_pending.first() {
            if barrier.is_some_and(|b| next >= b) {
                break;
            }
            self.acked_pending.pop_first();
            self.contiguous_acked = self.contiguous_acked.max(next);
        }
        newly_acked
    }

    /// Releases a cursor for retry without advancing the ACK watermark.
    fn nack(&mut self, cursor: u64) {
        if cursor <= self.contiguous_acked || self.acked_pending.contains(&cursor) {
            return;
        }
        self.outstanding.remove(&cursor);
        self.needs_retry.insert(cursor);
    }

    /// Everything at or below this cursor has been durably processed; resuming after this cursor
    /// replays every unacked or nacked envelope.
    fn resume_after(&self) -> u64 {
        self.lowest_blocked()
            .map_or(self.max_delivered.max(self.contiguous_acked), |c| {
                c.saturating_sub(1)
            })
    }

    fn has_retry_pending(&self) -> bool {
        !self.needs_retry.is_empty()
    }
}

#[derive(Debug)]
pub(crate) struct RelayState {
    mode: Mutex<RelayMode>,
    ws_out: Mutex<Option<mpsc::Sender<ClientFrame>>>,
    pending: Mutex<HashMap<EnvelopeId, oneshot::Sender<ServerFrame>>>,
    book: Mutex<CursorBook>,
    incoming_tx: mpsc::Sender<Incoming>,
    pub(crate) incoming_rx: Arc<AsyncMutex<Option<mpsc::Receiver<Incoming>>>>,
    changes_tx: broadcast::Sender<String>,
    liveness_tx: watch::Sender<Reachability>,
    head: AtomicU64,
    reset_gen: AtomicU64,
    sessions: Mutex<HashMap<RelayMode, u64>>,
    wake: Notify,
    reset_notify: Notify,
    retry_notify: Notify,
}

impl Default for RelayState {
    fn default() -> Self {
        let (incoming_tx, incoming_rx) = mpsc::channel(INCOMING_CHANNEL_CAPACITY);
        let (changes_tx, _) = broadcast::channel(CHANGE_NOTICE_CAPACITY);
        let (liveness_tx, _) = watch::channel(Reachability::Offline);
        Self {
            mode: Mutex::new(RelayMode::Disconnected),
            ws_out: Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
            book: Mutex::new(CursorBook::default()),
            incoming_tx,
            incoming_rx: Arc::new(AsyncMutex::new(Some(incoming_rx))),
            changes_tx,
            liveness_tx,
            head: AtomicU64::new(0),
            reset_gen: AtomicU64::new(0),
            sessions: Mutex::new(HashMap::new()),
            wake: Notify::new(),
            reset_notify: Notify::new(),
            retry_notify: Notify::new(),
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

    fn set_mode(&self, mode: RelayMode, has_credentials: bool) {
        *lock(&self.mode) = mode;
        if mode != RelayMode::Disconnected {
            *lock(&self.sessions).entry(mode).or_default() += 1;
        }
        let reach = match mode {
            RelayMode::Disconnected if has_credentials => Reachability::Degraded,
            RelayMode::Disconnected => Reachability::Offline,
            RelayMode::WebSocket | RelayMode::Sse | RelayMode::LongPoll => Reachability::Online,
        };
        let _ = self.liveness_tx.send(reach);
    }

    pub(crate) fn subscribe_changes(&self) -> broadcast::Receiver<String> {
        self.changes_tx.subscribe()
    }

    pub(crate) fn subscribe_liveness(&self) -> watch::Receiver<Reachability> {
        self.liveness_tx.subscribe()
    }

    fn emit_change(&self, what: String) {
        let _ = self.changes_tx.send(what);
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

    pub(crate) fn reset_generation(&self) -> u64 {
        self.reset_gen.load(Ordering::SeqCst)
    }

    /// Forces any active relay session to disconnect immediately. When `clear_cursors` is true
    /// (sign-out or server change), all cursor watermarks are cleared so state never leaks across
    /// accounts or servers.
    pub(crate) fn reset_session(&self, clear_cursors: bool, has_credentials: bool) {
        self.reset_gen.fetch_add(1, Ordering::SeqCst);
        *lock(&self.ws_out) = None;
        lock(&self.pending).clear();
        if clear_cursors {
            lock(&self.book).clear();
            self.head.store(0, Ordering::SeqCst);
        }
        self.set_mode(RelayMode::Disconnected, has_credentials);
        self.reset_notify.notify_waiters();
        self.wake.notify_waiters();
    }

    /// Attempts to enqueue a frame over the live WebSocket without blocking.
    pub(crate) fn ws_send(&self, frame: ClientFrame) -> bool {
        let tx = lock(&self.ws_out).clone();
        tx.is_some_and(|tx| tx.try_send(frame).is_ok())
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
        lock(&self.book).insert_carry_over(cursor);
    }

    fn record_ws_ack(&self, cursor: u64) {
        lock(&self.book).record_ws_ack(cursor);
    }

    fn ws_in_flight_len(&self) -> usize {
        lock(&self.book).ws_in_flight_acks.len()
    }

    fn confirm_ws_acks(&self, count: usize) {
        let mut book = lock(&self.book);
        let to_drop = count.min(book.ws_in_flight_acks.len());
        book.ws_in_flight_acks.drain(..to_drop);
    }

    /// Records a daemon ACK for `cursor` and emits a per-cursor server ACK if newly acked.
    /// Returns `(should_ack_on_server, sent_over_ws)`.
    pub(crate) fn ack_cursor(&self, cursor: u64) -> (bool, bool) {
        if !lock(&self.book).ack(cursor) {
            return (false, true);
        }
        let sent = self.ws_send(ClientFrame::Ack { cursor });
        if sent {
            self.record_ws_ack(cursor);
        }
        (true, sent)
    }

    /// Releases a failed cursor for retry without acknowledging it.
    pub(crate) fn nack_cursor(&self, cursor: u64) {
        lock(&self.book).nack(cursor);
        self.retry_notify.notify_one();
    }

    /// Surfaces an envelope to the bounded incoming channel with backpressure.
    /// Returns `Some(cursor)` if a poison envelope was dropped and needs a server ACK.
    async fn surface(&self, cursor: u64, envelope: SealedEnvelope, epoch: u64) -> Option<u64> {
        let Ok(header) = serde_json::from_slice::<EnvelopeHeader>(envelope.hdr.as_bytes()) else {
            // Poison row: nothing downstream could ever process it; ACK only this single cursor.
            tracing::warn!(cursor, "dropping relay envelope with malformed header");
            let mut book = lock(&self.book);
            book.max_delivered = book.max_delivered.max(cursor);
            return book.ack(cursor).then_some(cursor);
        };
        if !lock(&self.book).deliver(cursor) {
            return None; // already surfaced or durably acked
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
        let reset = self.reset_notify.notified();
        tokio::pin!(reset);
        tokio::select! {
            res = self.incoming_tx.send(item) => {
                if res.is_err() {
                    lock(&self.book).undo_deliver(cursor);
                    tracing::debug!("relay incoming consumer dropped");
                }
            }
            () = &mut reset => {
                if self.reset_generation() != epoch {
                    lock(&self.book).undo_deliver(cursor);
                }
            }
        }
        None
    }

    fn take_carry_over(&self) -> Vec<u64> {
        let mut book = lock(&self.book);
        std::mem::take(&mut book.carry_over_acks)
            .into_iter()
            .collect()
    }

    fn end_ws_session(&self, unsent_acks: impl IntoIterator<Item = u64>) {
        *lock(&self.ws_out) = None;
        lock(&self.pending).clear();
        let mut book = lock(&self.book);
        let in_flight = std::mem::take(&mut book.ws_in_flight_acks);
        for c in in_flight.into_iter().chain(unsent_acks) {
            book.insert_carry_over(c);
        }
    }
}

/// Background loop: WebSocket first, then SSE, then long-poll; reconnects with backoff.
pub(crate) async fn run(core: Arc<Core>) {
    let tuning = core.tuning.clone();
    let mut backoff = tuning.reconnect_min;
    loop {
        if core.credentials().is_none() {
            core.relay.set_mode(RelayMode::Disconnected, false);
            core.relay.wake.notified().await;
            backoff = tuning.reconnect_min;
            continue;
        }
        let epoch = core.relay.reset_generation();
        let established = match ws_session(&core, epoch).await {
            Ok(()) => true,
            Err(err) => {
                tracing::debug!(error = %err, "relay websocket unavailable; trying SSE");
                if core.relay.reset_generation() != epoch || core.credentials().is_none() {
                    false
                } else {
                    match sse_session(&core, epoch).await {
                        Ok(()) => true,
                        Err(err) => {
                            tracing::debug!(error = %err, "relay SSE unavailable; trying long-poll");
                            if core.relay.reset_generation() != epoch
                                || core.credentials().is_none()
                            {
                                false
                            } else {
                                match poll_session(&core, epoch).await {
                                    Ok(()) => true,
                                    Err(err) => {
                                        tracing::debug!(error = %err, "relay long-poll unavailable");
                                        false
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };
        let has_creds = core.credentials().is_some();
        core.relay.set_mode(RelayMode::Disconnected, has_creds);
        if core.relay.reset_generation() != epoch {
            backoff = tuning.reconnect_min;
            continue;
        }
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

async fn wait_reset(core: &Core, epoch: u64) {
    loop {
        let notified = core.relay.reset_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if core.relay.reset_generation() != epoch {
            return;
        }
        notified.await;
    }
}

/// `Err` = could not establish (caller falls back); `Ok` = established, later ended.
async fn ws_session(core: &Arc<Core>, epoch: u64) -> Result<(), String> {
    let (device, token) = core.credentials().ok_or("not enrolled")?;
    let prover = core.prover().ok_or("no device prover configured")?;
    let (url, origin, tls) = core.ws_connect_parts().map_err(|e| e.to_string())?;
    let request = url
        .as_str()
        .into_client_request()
        .map_err(|e| e.to_string())?;
    let connector = match (url.scheme(), &tls) {
        ("wss", Some(tls)) => Connector::Rustls(Arc::clone(tls)),
        ("wss", None) => return Err("TLS unavailable for wss".into()),
        _ => Connector::Plain,
    };
    let tuning = &core.tuning;
    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(tuning.max_event_bytes);
    ws_cfg.max_frame_size = Some(tuning.max_event_bytes);
    let (mut ws, _resp) = tokio::time::timeout(
        tuning.handshake_timeout,
        tokio_tungstenite::connect_async_tls_with_config(
            request,
            Some(ws_cfg),
            true,
            Some(connector),
        ),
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
        payload.extend_from_slice(origin.as_bytes());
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

    if core.relay.reset_generation() != epoch {
        let _ = ws.close(None).await;
        return Ok(());
    }

    // Established.
    core.relay.head.store(head, Ordering::SeqCst);
    let (out_tx, mut out_rx) = mpsc::channel::<ClientFrame>(WS_OUT_CAPACITY);
    let carry_over = core.relay.take_carry_over();
    let mut carry_failed = false;
    for (idx, cursor) in carry_over.iter().copied().enumerate() {
        if send_frame(&mut ws, &ClientFrame::Ack { cursor })
            .await
            .is_err()
        {
            for &rem in &carry_over[idx..] {
                core.relay.record_carry_over(rem);
            }
            carry_failed = true;
            break;
        }
        core.relay.record_ws_ack(cursor);
    }
    if carry_failed {
        core.relay.end_ws_session(std::iter::empty());
        let _ = ws.close(None).await;
        return Ok(());
    }
    *lock(&core.relay.ws_out) = Some(out_tx);
    core.relay.set_mode(RelayMode::WebSocket, true);

    let mut ping = tokio::time::interval(tuning.ping_interval);
    ping.tick().await;
    let mut awaiting_pong = false;
    let mut ping_ack_mark: usize = 0;
    loop {
        if core.relay.reset_generation() != epoch {
            break;
        }
        tokio::select! {
            () = wait_reset(core, epoch) => break,
            msg = ws.next() => match msg {
                Some(Ok(Message::Text(text))) => {
                    awaiting_pong = false;
                    match serde_json::from_str::<ServerFrame>(text.as_str()) {
                        Ok(frame) => {
                            if matches!(frame, ServerFrame::Pong) && ping_ack_mark > 0 {
                                core.relay.confirm_ws_acks(ping_ack_mark);
                                ping_ack_mark = 0;
                            }
                            handle_ws_frame(core, frame, epoch).await;
                        }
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
                        if let ClientFrame::Ack { cursor } = frame {
                            core.relay.record_carry_over(cursor);
                        }
                        break;
                    }
                }
                None => break,
            },
            () = core.relay.retry_notify.notified() => {
                if lock(&core.relay.book).has_retry_pending() {
                    tokio::time::sleep(tuning.reconnect_min).await;
                    let after = core.relay.resume_after();
                    if let Ok(page) = core.fetch_page(after, 0).await {
                        surface_page(core, page, epoch).await;
                    }
                }
            },
            _ = ping.tick() => {
                if awaiting_pong {
                    tracing::debug!("relay websocket missed pong; reconnecting");
                    break;
                }
                ping_ack_mark = core.relay.ws_in_flight_len();
                if send_frame(&mut ws, &ClientFrame::Ping).await.is_err() {
                    break;
                }
                awaiting_pong = true;
            }
        }
    }
    let mut unsent_acks = Vec::new();
    while let Ok(frame) = out_rx.try_recv() {
        if let ClientFrame::Ack { cursor } = frame {
            unsent_acks.push(cursor);
        }
    }
    core.relay.end_ws_session(unsent_acks);
    let _ = ws.close(None).await;
    Ok(())
}

async fn handle_ws_frame(core: &Core, frame: ServerFrame, epoch: u64) {
    match frame {
        ServerFrame::Deliver { cursor, envelope } => {
            if let Some(poison_cursor) = core.relay.surface(cursor, envelope, epoch).await {
                if core.relay.ws_send(ClientFrame::Ack {
                    cursor: poison_cursor,
                }) {
                    core.relay.record_ws_ack(poison_cursor);
                } else {
                    core.relay.record_carry_over(poison_cursor);
                }
            }
        }
        ServerFrame::Accepted { ref id, .. } | ServerFrame::Rejected { ref id, .. } => {
            let waiter = lock(&core.relay.pending).remove(id);
            if let Some(tx) = waiter {
                let _ = tx.send(frame);
            }
        }
        ServerFrame::Ready { head } => core.relay.head.store(head, Ordering::SeqCst),
        ServerFrame::Changed { what } => {
            tracing::debug!(%what, "relay change notice");
            core.relay.emit_change(what);
        }
        ServerFrame::Challenge { .. } | ServerFrame::Pong => {}
    }
}

async fn reack_over_http(core: &Core) {
    let cursors = core.relay.take_carry_over();
    for (idx, cursor) in cursors.iter().copied().enumerate() {
        if let Err(err) = core.post_ack(cursor).await {
            tracing::debug!(error = %err, cursor, "carry-over ack failed; will retry");
            for &rem in &cursors[idx..] {
                core.relay.record_carry_over(rem);
            }
            break;
        }
    }
}

async fn drain_available_pages(core: &Core, epoch: u64) {
    loop {
        if core.relay.reset_generation() != epoch {
            break;
        }
        let before = lock(&core.relay.book).max_delivered;
        let Ok(page) = core.fetch_page(before, 0).await else {
            break;
        };
        let has_more = page.has_more;
        surface_page(core, page, epoch).await;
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

async fn sse_session(core: &Arc<Core>, epoch: u64) -> Result<(), String> {
    let (_device, token) = core.credentials().ok_or("not enrolled")?;
    let started_without_prover = core.prover().is_none();
    let mut url = core
        .endpoint(&["api", "v1", "mailbox", "stream"])
        .map_err(|e| e.to_string())?;
    url.query_pairs_mut()
        .append_pair("after", &core.relay.resume_after().to_string());
    let http = core.http_client();
    let resp = tokio::time::timeout(
        core.tuning.handshake_timeout,
        http.get(url)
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

    if core.relay.reset_generation() != epoch {
        return Ok(());
    }

    core.relay.set_mode(RelayMode::Sse, true);
    reack_over_http(core).await;
    let body = async {
        let mut parser = SseParser::new(core.tuning.max_event_bytes);
        let mut bytes = resp.bytes_stream();
        loop {
            tokio::select! {
                chunk = bytes.next() => {
                    let Some(Ok(chunk)) = chunk else { break };
                    let Ok(events) = parser.push(&chunk) else {
                        break;
                    };
                    for data in events {
                        match serde_json::from_str::<MailboxEvent>(&data) {
                            Ok(MailboxEvent::Deliver { cursor, envelope }) => {
                                if let Some(watermark) =
                                    core.relay.surface(cursor, envelope, epoch).await
                                    && core.post_ack(watermark).await.is_err()
                                {
                                    core.relay.record_carry_over(watermark);
                                }
                            }
                            Ok(MailboxEvent::Available { head }) => {
                                core.relay.head.store(head, Ordering::SeqCst);
                                drain_available_pages(core, epoch).await;
                            }
                            Ok(MailboxEvent::Changed { what }) => {
                                tracing::debug!(%what, "relay change notice");
                                core.relay.emit_change(what);
                            }
                            Err(err) => tracing::debug!(error = %err, "ignoring unknown SSE event"),
                        }
                    }
                }
                () = core.relay.retry_notify.notified() => {
                    if lock(&core.relay.book).has_retry_pending() {
                        tokio::time::sleep(core.tuning.reconnect_min).await;
                        let after = core.relay.resume_after();
                        if let Ok(page) = core.fetch_page(after, 0).await {
                            surface_page(core, page, epoch).await;
                        }
                    }
                }
            }
        }
    };
    tokio::select! {
        () = wait_reset(core, epoch) => {}
        () = body => {}
        () = wait_for_ws_upgrade(core, started_without_prover) => {}
    }
    Ok(())
}

async fn surface_page(core: &Core, page: MailboxPage, epoch: u64) {
    core.relay.head.store(page.head, Ordering::SeqCst);
    for item in page.items {
        if core.relay.reset_generation() != epoch {
            return;
        }
        if let Some(watermark) = core.relay.surface(item.cursor, item.envelope, epoch).await
            && core.post_ack(watermark).await.is_err()
        {
            core.relay.record_carry_over(watermark);
        }
    }
}

async fn poll_session(core: &Arc<Core>, epoch: u64) -> Result<(), String> {
    let started_without_prover = core.prover().is_none();
    // First page (no hold) proves the endpoint works and replays anything unacked.
    let first = core
        .fetch_page(core.relay.resume_after(), 0)
        .await
        .map_err(|e| e.to_string())?;
    if core.relay.reset_generation() != epoch {
        return Ok(());
    }
    core.relay.set_mode(RelayMode::LongPoll, true);
    reack_over_http(core).await;
    let mut has_more = first.has_more;
    surface_page(core, first, epoch).await;
    let body = async {
        loop {
            let retry_pending = lock(&core.relay.book).has_retry_pending();
            let after = if retry_pending {
                tokio::time::sleep(core.tuning.reconnect_min).await;
                core.relay.resume_after()
            } else {
                lock(&core.relay.book).max_delivered
            };
            let wait = if has_more || retry_pending {
                0
            } else {
                core.tuning.long_poll_wait_s
            };
            match core.fetch_page(after, wait).await {
                Ok(page) => {
                    has_more = page.has_more;
                    surface_page(core, page, epoch).await;
                }
                Err(err) => {
                    tracing::debug!(error = %err, "long-poll ended");
                    break;
                }
            }
        }
    };
    tokio::select! {
        () = wait_reset(core, epoch) => {}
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
    fn cursor_book_emits_per_cursor_acks_while_resume_tracks_lowest_unacked() {
        let mut book = CursorBook::default();
        assert_eq!(book.resume_after(), 0);
        assert!(book.deliver(3));
        assert!(book.deliver(5));
        assert!(
            !book.deliver(3),
            "re-delivery of a pending cursor is suppressed"
        );
        assert_eq!(book.resume_after(), 2);
        // Acking 5 out-of-order emits a single-row ACK for 5 while keeping resume_after at 2.
        assert!(book.ack(5));
        assert!(!book.ack(5), "duplicate ACK for cursor 5 is suppressed");
        assert_eq!(book.resume_after(), 2);
        // Once cursor 3 is acked, it ALSO emits a single-row ACK for 3 and advances resume_after.
        assert!(book.ack(3));
        assert_eq!(book.resume_after(), 5);
    }

    #[test]
    fn cursor_book_nack_releases_for_retry_and_preserves_per_cursor_acks() {
        let mut book = CursorBook::default();
        assert!(book.deliver(1));
        assert!(book.deliver(2));
        book.nack(1);
        assert!(book.has_retry_pending());
        assert_eq!(book.resume_after(), 0);
        // Acking 2 while 1 is nacked emits a single-row ACK for 2 without advancing resume_after.
        assert!(book.ack(2));
        assert_eq!(book.resume_after(), 0);
        // Re-delivering 1 succeeds; re-delivering already-acked 2 is suppressed.
        assert!(book.deliver(1));
        assert!(!book.deliver(2));
        assert!(!book.has_retry_pending());
        // Acking 1 emits a single-row ACK for 1 and advances resume_after to 2.
        assert!(book.ack(1));
        assert_eq!(book.resume_after(), 2);
    }

    #[test]
    fn carry_over_preserves_all_unconfirmed_cursors_not_just_max() {
        let mut book = CursorBook::default();
        book.insert_carry_over(1);
        book.insert_carry_over(2);
        book.insert_carry_over(3);
        let taken: Vec<u64> = std::mem::take(&mut book.carry_over_acks)
            .into_iter()
            .collect();
        assert_eq!(taken, vec![1, 2, 3]);
    }
}
