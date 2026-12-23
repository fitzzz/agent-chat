//! Relay session engine: raw WebSocket (`/relay/v1/ws`, Ed25519 challenge-prove, cursor resume)
//! with automatic SSE (`/api/v1/mailbox/stream`) and HTTPS long-poll (`/api/v1/mailbox`)
//! fallback. The server mailbox is the source of truth; rows are deleted individually when this
//! client ACKs each durably processed cursor (`WHERE id = cursor`).

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_ports::{AckToken, Incoming, LinkKind, Reachability};
use agentchat_protocol::{B64, EnvelopeHeader, EnvelopeId, SealedEnvelope};
use agentchat_server_contract::relay::{ClientFrame, ServerFrame};
use agentchat_server_contract::sse::MailboxEvent;
use agentchat_server_contract::{MailboxAckRequest, MailboxPage};
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, Notify, broadcast, mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use url::Url;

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
/// Maximum HTTP response header bytes read from an HTTP CONNECT proxy.
const MAX_PROXY_HEADER_BYTES: usize = 8_192;
/// Maximum pages fetched in one retry pass so the WS loop stays responsive to pings and ACKs.
const MAX_RETRY_PAGES_PER_PASS: usize = 16;

/// A Ping is lost once both it and the socket's last inbound frame are this many
/// `ping_interval`s old (30 s in production).
const PONG_SILENCE_MULTIPLIER: u32 = 2;
/// Hard cap in `ping_interval`s on an unanswered Ping (60 s in production), even while other
/// frames arrive: the server's RFC 6455 Ping writer can outlive a wedged protocol session.
const PONG_HARD_CAP_MULTIPLIER: u32 = 4;

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;
type PendingWaiter = (u64, oneshot::Sender<ServerFrame>);
type IncomingRx = Arc<AsyncMutex<Option<mpsc::Receiver<(u64, Incoming)>>>>;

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
            ping_interval: Duration::from_secs(15),
            reconnect_min: Duration::from_millis(500),
            reconnect_max: Duration::from_secs(60),
            long_poll_wait_s: 15,
            retry_websocket_after: Duration::from_secs(300),
            max_event_bytes: 1_048_576,
        }
    }
}

/// Minimum lifetime for a relay session to be considered healthy enough to reset reconnect backoff.
const HEALTHY_SESSION_MIN_UPTIME: Duration = Duration::from_secs(60);
/// Minimum Pong responses received on a WS session to reset reconnect backoff even before 60 s.
const HEALTHY_SESSION_MIN_PONGS: u32 = 2;
/// Minimum spacing between `INFO`-level relay connect/disconnect logs during reconnect storms.
const RELAY_LOG_MIN_INTERVAL: Duration = Duration::from_secs(30);
/// Maximum consecutive transient errors tolerated in-place inside `poll_session` before reconnecting.
const MAX_TRANSIENT_POLL_ERRORS: u32 = 3;

#[derive(Clone, Debug)]
struct SessionOutcome {
    healthy: bool,
    mode: RelayMode,
    uptime: Duration,
    close_code: Option<u16>,
    reason: &'static str,
    ws: WsDiagnostics,
}

/// WebSocket keepalive state captured when a session ends (empty for SSE and long-poll).
#[derive(Clone, Debug, Default)]
struct WsDiagnostics {
    pongs_received: u32,
    since_last_rx_ms: Option<u64>,
    since_ping_ms: Option<u64>,
    /// Sanitized read-error kind from [`ws_error_kind`].
    err_kind: Option<Cow<'static, str>>,
}

/// The single outstanding application-level `ClientFrame::Ping`.
struct PendingPing {
    /// When the Ping finished writing, so write latency never shrinks the Pong window.
    sent_at: tokio::time::Instant,
    /// In-flight ACKs written before this Ping, confirmed by its `ServerFrame::Pong`.
    ack_mark: usize,
}

impl PendingPing {
    /// When this Ping counts as missed: after [`PONG_SILENCE_MULTIPLIER`] intervals without any
    /// inbound frame, or after [`PONG_HARD_CAP_MULTIPLIER`] intervals regardless of traffic.
    fn deadline(
        &self,
        last_rx_at: tokio::time::Instant,
        ping_interval: Duration,
    ) -> tokio::time::Instant {
        let silence =
            self.sent_at.max(last_rx_at) + ping_interval.saturating_mul(PONG_SILENCE_MULTIPLIER);
        let hard_cap = self.sent_at + ping_interval.saturating_mul(PONG_HARD_CAP_MULTIPLIER);
        silence.min(hard_cap)
    }
}

fn elapsed_ms(since: tokio::time::Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Classifies a WebSocket error for logs using fixed names only. The error's own text is never
/// used because it can carry URLs, headers, or frame payloads.
fn ws_error_kind(err: &tokio_tungstenite::tungstenite::Error) -> Cow<'static, str> {
    use tokio_tungstenite::tungstenite::Error;
    Cow::Borrowed(match err {
        // `ErrorKind`'s `Debug` output is only the variant name.
        Error::Io(io) => return Cow::Owned(format!("io:{:?}", io.kind())),
        Error::Protocol(ProtocolError::ResetWithoutClosingHandshake) => {
            "reset_without_closing_handshake"
        }
        Error::Protocol(_) => "protocol",
        Error::ConnectionClosed => "connection_closed",
        Error::AlreadyClosed => "already_closed",
        Error::Tls(_) => "tls",
        Error::Capacity(_) => "capacity",
        Error::WriteBufferFull(_) => "write_buffer_full",
        Error::Utf8(_) => "utf8",
        Error::AttackAttempt => "attack_attempt",
        Error::Url(_) => "url",
        Error::Http(_) => "http",
        Error::HttpFormat(_) => "http_format",
    })
}

/// Full-jitter backoff delay in `[min_delay, cap]` without external RNG dependencies.
fn jittered_backoff(min_delay: Duration, cap: Duration, attempt: u64) -> Duration {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher as _, Hasher as _};

    let lo_ms = u64::try_from(min_delay.as_millis()).unwrap_or(u64::MAX);
    let hi_ms = u64::try_from(cap.as_millis())
        .unwrap_or(u64::MAX)
        .max(lo_ms);
    let span = hi_ms.saturating_sub(lo_ms);
    if span == 0 {
        return Duration::from_millis(lo_ms);
    }
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(attempt);
    let offset = hasher.finish() % (span + 1);
    Duration::from_millis(lo_ms.saturating_add(offset))
}

/// Delivered-but-unacked cursor bookkeeping driving `resume_after` and per-cursor server ACKs.
///
/// Server `Ack { cursor }` deletes ONLY the single delivered mailbox row with `id = cursor`, so
/// every durably processed cursor must be acknowledged individually (even out of order) while
/// `resume_after` continues to hold at the lowest outstanding, retrying, or deferred cursor.
#[derive(Debug, Default)]
struct CursorBook {
    /// Cursors currently surfaced to the daemon and awaiting `ack` or `nack`.
    outstanding: BTreeSet<u64>,
    /// Cursors that failed processing and were explicitly `nack`ed for retry.
    needs_retry: BTreeSet<u64>,
    /// Envelope IDs bound to currently active (`outstanding` or `needs_retry`) cursors so stale
    /// or unknown ACKs/NACKs from another mailbox can never advance or mutate this book.
    delivered_ids: HashMap<u64, EnvelopeId>,
    /// Lowest cursor deferred when the bounded incoming channel was full during WS replay.
    deferred_min_cursor: Option<u64>,
    /// Counts [`CursorBook::defer_cursor`] calls so a scan can tell whether a live `Deliver` was
    /// deferred after it started.
    deferrals: u64,
    /// Cursors durably acked by the daemon that sit above an older unacked/retried cursor.
    acked_pending: BTreeSet<u64>,
    /// Highest contiguous cursor durably acked (every delivered cursor `<= contiguous_acked` is done).
    contiguous_acked: u64,
    /// Highest cursor delivered from the server so far.
    max_delivered: u64,
    /// Cursors whose `Ack` frame is queued in `out_rx` and not yet written to the socket.
    ws_queued_acks: BTreeSet<u64>,
    /// Cursors whose `Ack` frame was written to the current WebSocket since the last `Pong`.
    ws_in_flight_acks: VecDeque<u64>,
    /// Cursors whose `Ack` failed delivery or was interrupted by disconnect and must be re-sent.
    carry_over_acks: BTreeSet<u64>,
}

/// What the client knew when a mailbox scan started. Live deliveries continue during the scan, so
/// only cursors known up front can be judged absent from the pages it fetched.
struct ScanSnapshot {
    after: u64,
    known: BTreeSet<u64>,
    deferrals: u64,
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

    fn record_ws_queued_ack(&mut self, cursor: u64) {
        if cursor != 0 {
            self.ws_queued_acks.insert(cursor);
        }
    }

    fn mark_ws_ack_written(&mut self, cursor: u64) {
        if cursor == 0 {
            return;
        }
        self.ws_queued_acks.remove(&cursor);
        self.ws_in_flight_acks.push_back(cursor);
        while self.ws_in_flight_acks.len() > MAX_CARRY_OVER_ACKS {
            let _ = self.ws_in_flight_acks.pop_front();
        }
    }

    fn drain_ws_acks_to_carry_over(&mut self, extra: impl IntoIterator<Item = u64>) {
        let queued = std::mem::take(&mut self.ws_queued_acks);
        let in_flight = std::mem::take(&mut self.ws_in_flight_acks);
        for c in queued.into_iter().chain(in_flight).chain(extra) {
            self.insert_carry_over(c);
        }
    }

    /// Returns `true` when `cursor` has not yet been surfaced or durably acked.
    fn should_deliver(&self, cursor: u64) -> bool {
        cursor > self.contiguous_acked
            && !self.acked_pending.contains(&cursor)
            && !self.outstanding.contains(&cursor)
    }

    /// Commits `cursor` as surfaced to the daemon and binds it to `envelope_id`.
    fn deliver(&mut self, cursor: u64, envelope_id: EnvelopeId) -> bool {
        if cursor <= self.contiguous_acked || self.acked_pending.contains(&cursor) {
            return false;
        }
        self.needs_retry.remove(&cursor);
        self.max_delivered = self.max_delivered.max(cursor);
        if self.outstanding.insert(cursor) {
            self.delivered_ids.insert(cursor, envelope_id);
            true
        } else {
            false
        }
    }

    /// Records that a live WebSocket `Deliver` arrived while `incoming_tx` was full, without
    /// blocking the socket loop or advancing `resume_after` past `cursor`.
    fn defer_cursor(&mut self, cursor: u64) {
        if !self.should_deliver(cursor) {
            return;
        }
        self.deferrals = self.deferrals.wrapping_add(1);
        self.deferred_min_cursor = Some(match self.deferred_min_cursor {
            Some(existing) => existing.min(cursor),
            None => cursor,
        });
    }

    /// Lowest cursor that still blocks advancing the contiguous resume floor.
    fn lowest_blocked(&self) -> Option<u64> {
        [
            self.outstanding.first().copied(),
            self.needs_retry.first().copied(),
            self.deferred_min_cursor,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn advance_contiguous(&mut self) {
        let barrier = self.lowest_blocked();
        while let Some(&next) = self.acked_pending.first() {
            if barrier.is_some_and(|b| next >= b) {
                break;
            }
            self.acked_pending.pop_first();
            self.contiguous_acked = self.contiguous_acked.max(next);
        }
    }

    /// Marks a known delivered `cursor` durably processed. Rejects unknown cursors or envelope
    /// mismatches so stale tokens from another mailbox can never mutate this book.
    fn ack(&mut self, cursor: u64, envelope_id: &EnvelopeId) -> bool {
        if self.delivered_ids.get(&cursor) != Some(envelope_id) {
            return false;
        }
        self.delivered_ids.remove(&cursor);
        self.outstanding.remove(&cursor);
        self.needs_retry.remove(&cursor);
        let newly_acked = cursor > self.contiguous_acked && self.acked_pending.insert(cursor);
        self.advance_contiguous();
        newly_acked
    }

    /// Marks a malformed (poison) envelope cursor acked so the server deletes it.
    fn ack_poison(&mut self, cursor: u64) -> bool {
        self.max_delivered = self.max_delivered.max(cursor);
        self.delivered_ids.remove(&cursor);
        self.outstanding.remove(&cursor);
        self.needs_retry.remove(&cursor);
        let newly_acked = cursor > self.contiguous_acked && self.acked_pending.insert(cursor);
        self.advance_contiguous();
        newly_acked
    }

    /// Releases a known delivered cursor for retry without advancing the ACK watermark.
    fn nack(&mut self, cursor: u64, envelope_id: &EnvelopeId) -> bool {
        if cursor <= self.contiguous_acked || self.acked_pending.contains(&cursor) {
            return false;
        }
        if self.delivered_ids.get(&cursor) != Some(envelope_id) {
            return false;
        }
        self.outstanding.remove(&cursor);
        self.needs_retry.insert(cursor);
        true
    }

    /// Captures the state a mailbox scan starts from. Take it before fetching the first page.
    fn begin_scan(&self) -> ScanSnapshot {
        ScanSnapshot {
            after: self.resume_after(),
            known: self.delivered_ids.keys().copied().collect(),
            deferrals: self.deferrals,
        }
    }

    /// After an authoritative full page scan that reached `has_more == false` with no
    /// backpressure stops, retires any `needs_retry` cursors above the scan start that were
    /// absent from the server (e.g., expired by TTL) and clears `deferred_min_cursor` if no
    /// deferred rows remain. Cursors first delivered or deferred while the scan ran may postdate
    /// the fetched pages, so they stay pending for the next scan.
    fn reconcile_authoritative_scan(&mut self, scan: &ScanSnapshot, seen_cursors: &BTreeSet<u64>) {
        let absent: Vec<u64> = self
            .needs_retry
            .iter()
            .copied()
            .filter(|&c| c > scan.after && scan.known.contains(&c) && !seen_cursors.contains(&c))
            .collect();
        for c in absent {
            self.needs_retry.remove(&c);
            self.delivered_ids.remove(&c);
            if c > self.contiguous_acked {
                self.acked_pending.insert(c);
            }
        }
        if self.deferrals == scan.deferrals
            && self.deferred_min_cursor.is_some_and(|c| c > scan.after)
        {
            self.deferred_min_cursor = None;
        }
        self.advance_contiguous();
    }

    /// Everything at or below this cursor has been durably processed; resuming after this cursor
    /// replays every unacked, nacked, or deferred envelope.
    fn resume_after(&self) -> u64 {
        self.lowest_blocked()
            .map_or(self.max_delivered.max(self.contiguous_acked), |c| {
                c.saturating_sub(1)
            })
    }

    fn has_retry_pending(&self) -> bool {
        !self.needs_retry.is_empty() || self.deferred_min_cursor.is_some()
    }
}

#[derive(Debug)]
pub(crate) struct RelayState {
    mode: Mutex<RelayMode>,
    ws_out: Mutex<Option<mpsc::Sender<ClientFrame>>>,
    pending: Mutex<HashMap<EnvelopeId, Vec<PendingWaiter>>>,
    next_waiter_id: AtomicU64,
    book: Mutex<CursorBook>,
    incoming_tx: mpsc::Sender<(u64, Incoming)>,
    pub(crate) incoming_rx: IncomingRx,
    changes_tx: broadcast::Sender<String>,
    liveness_tx: watch::Sender<Reachability>,
    head: AtomicU64,
    state_rev: Mutex<Option<i64>>,
    reset_gen: AtomicU64,
    mailbox_gen: AtomicU64,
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
            next_waiter_id: AtomicU64::new(1),
            book: Mutex::new(CursorBook::default()),
            incoming_tx,
            incoming_rx: Arc::new(AsyncMutex::new(Some(incoming_rx))),
            changes_tx,
            liveness_tx,
            head: AtomicU64::new(0),
            state_rev: Mutex::new(None),
            reset_gen: AtomicU64::new(0),
            mailbox_gen: AtomicU64::new(1),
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

enum NonBlockingSurface {
    Delivered,
    Skipped,
    Poison(u64),
    Backpressure,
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
        // `send_replace` retains the latest value even when no liveness subscriber exists yet.
        let _ = self.liveness_tx.send_replace(reach);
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

    pub(crate) fn state_rev(&self) -> Option<i64> {
        *lock(&self.state_rev)
    }

    fn set_state_rev(&self, rev: Option<i64>) {
        *lock(&self.state_rev) = rev;
    }

    pub(crate) fn resume_after(&self) -> u64 {
        lock(&self.book).resume_after()
    }

    pub(crate) fn reset_generation(&self) -> u64 {
        self.reset_gen.load(Ordering::SeqCst)
    }

    pub(crate) fn mailbox_generation(&self) -> u64 {
        self.mailbox_gen.load(Ordering::SeqCst)
    }

    /// Forces any active relay session to disconnect immediately. When `clear_cursors` is true
    /// (sign-out, server change, or device change), all cursor watermarks are cleared and
    /// `mailbox_gen` is incremented so state never leaks across accounts, devices, or servers.
    pub(crate) fn reset_session(&self, clear_cursors: bool, has_credentials: bool) {
        self.reset_gen.fetch_add(1, Ordering::SeqCst);
        *lock(&self.ws_out) = None;
        lock(&self.pending).clear();
        if clear_cursors {
            self.mailbox_gen.fetch_add(1, Ordering::SeqCst);
            lock(&self.book).clear();
            self.head.store(0, Ordering::SeqCst);
            *lock(&self.state_rev) = None;
        } else {
            lock(&self.book).drain_ws_acks_to_carry_over(std::iter::empty());
        }
        self.set_mode(RelayMode::Disconnected, has_credentials);
        self.reset_notify.notify_waiters();
        self.wake.notify_waiters();
    }

    /// Tears down live relay state when `stop_relay()` explicitly stops the background task,
    /// preserving same-mailbox carry-over ACKs while failing pending sends and publishing
    /// `Disconnected` immediately.
    pub(crate) fn stop_session(&self, has_credentials: bool) {
        self.reset_gen.fetch_add(1, Ordering::SeqCst);
        *lock(&self.ws_out) = None;
        lock(&self.pending).clear();
        lock(&self.book).drain_ws_acks_to_carry_over(std::iter::empty());
        self.set_mode(RelayMode::Disconnected, has_credentials);
        self.reset_notify.notify_waiters();
    }

    /// Attempts to enqueue a frame over the live WebSocket without blocking.
    pub(crate) fn ws_send(&self, frame: ClientFrame) -> bool {
        let tx = lock(&self.ws_out).clone();
        tx.is_some_and(|tx| tx.try_send(frame).is_ok())
    }

    /// Registers a waiter for `id`, returning `(waiter_token, receiver)` so cleanup only removes
    /// the registration that owns `waiter_token`.
    pub(crate) fn register_pending(&self, id: EnvelopeId) -> (u64, oneshot::Receiver<ServerFrame>) {
        let token = self.next_waiter_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.pending).entry(id).or_default().push((token, tx));
        (token, rx)
    }

    pub(crate) fn forget_pending(&self, id: &EnvelopeId, token: u64) {
        let mut pending = lock(&self.pending);
        if let Some(waiters) = pending.get_mut(id) {
            waiters.retain(|(t, _)| *t != token);
            if waiters.is_empty() {
                pending.remove(id);
            }
        }
    }

    fn resolve_pending(&self, id: &EnvelopeId, frame: ServerFrame) {
        let waiters = lock(&self.pending).remove(id);
        if let Some(waiters) = waiters {
            for (_, tx) in waiters {
                let _ = tx.send(frame.clone());
            }
        }
    }

    pub(crate) fn wake(&self) {
        self.wake.notify_waiters();
    }

    /// Records a cursor whose ACK needs to be re-sent on the next relay session.
    pub(crate) fn record_carry_over(&self, cursor: u64) {
        lock(&self.book).insert_carry_over(cursor);
    }

    fn record_ws_ack_written(&self, cursor: u64) {
        lock(&self.book).mark_ws_ack_written(cursor);
    }

    fn ws_in_flight_len(&self) -> usize {
        lock(&self.book).ws_in_flight_acks.len()
    }

    fn confirm_ws_acks(&self, count: usize) {
        let mut book = lock(&self.book);
        let to_drop = count.min(book.ws_in_flight_acks.len());
        book.ws_in_flight_acks.drain(..to_drop);
    }

    /// Records a daemon ACK for a known delivered `(cursor, envelope_id)` and emits a per-cursor
    /// server ACK if newly acked. Returns `(should_ack_on_server, sent_over_ws)`.
    pub(crate) fn ack_cursor(&self, cursor: u64, envelope_id: &EnvelopeId) -> (bool, bool) {
        if !lock(&self.book).ack(cursor, envelope_id) {
            return (false, true);
        }
        let sent = self.ws_send(ClientFrame::Ack { cursor });
        if sent {
            lock(&self.book).record_ws_queued_ack(cursor);
        }
        (true, sent)
    }

    /// Releases a known failed cursor for retry without acknowledging it.
    pub(crate) fn nack_cursor(&self, cursor: u64, envelope_id: &EnvelopeId) {
        if lock(&self.book).nack(cursor, envelope_id) {
            self.retry_notify.notify_one();
        }
    }

    /// Non-blocking surface used by the live WebSocket loop so a large offline replay backlog
    /// never stalls outbound `Send`s (receipts), `Ack`s, `Ping`/`Pong`, or `wait_reset`.
    fn try_surface_nonblocking(
        &self,
        cursor: u64,
        envelope: SealedEnvelope,
        epoch: u64,
        mailbox_gen: u64,
    ) -> NonBlockingSurface {
        if self.reset_generation() != epoch || self.mailbox_generation() != mailbox_gen {
            return NonBlockingSurface::Skipped;
        }
        let Ok(header) = serde_json::from_slice::<EnvelopeHeader>(envelope.hdr.as_bytes()) else {
            tracing::warn!(cursor, "dropping relay envelope with malformed header");
            return if lock(&self.book).ack_poison(cursor) {
                NonBlockingSurface::Poison(cursor)
            } else {
                NonBlockingSurface::Skipped
            };
        };
        if !lock(&self.book).should_deliver(cursor) {
            return NonBlockingSurface::Skipped;
        }
        match self.incoming_tx.try_reserve() {
            Ok(permit) => {
                if self.reset_generation() != epoch || self.mailbox_generation() != mailbox_gen {
                    return NonBlockingSurface::Skipped;
                }
                if !lock(&self.book).deliver(cursor, header.id.clone()) {
                    return NonBlockingSurface::Skipped;
                }
                permit.send((
                    mailbox_gen,
                    Incoming {
                        envelope,
                        ack: AckToken {
                            link: LinkKind::Relay,
                            cursor,
                            envelope_id: header.id,
                        },
                        received_via: LinkKind::Relay,
                    },
                ));
                NonBlockingSurface::Delivered
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                // Defer to the paginated HTTP retry pump once the daemon frees incoming slots.
                lock(&self.book).defer_cursor(cursor);
                self.retry_notify.notify_one();
                NonBlockingSurface::Backpressure
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                tracing::debug!("relay incoming consumer dropped");
                NonBlockingSurface::Skipped
            }
        }
    }

    /// Surfaces an envelope to the bounded incoming channel with cancellation-safe permit
    /// reservation (cursor state is only committed synchronously once capacity is reserved).
    /// Returns `Some(cursor)` if a poison envelope was dropped and needs a server ACK.
    async fn surface(
        &self,
        cursor: u64,
        envelope: SealedEnvelope,
        epoch: u64,
        mailbox_gen: u64,
    ) -> Option<u64> {
        if self.reset_generation() != epoch || self.mailbox_generation() != mailbox_gen {
            return None;
        }
        let Ok(header) = serde_json::from_slice::<EnvelopeHeader>(envelope.hdr.as_bytes()) else {
            tracing::warn!(cursor, "dropping relay envelope with malformed header");
            return lock(&self.book).ack_poison(cursor).then_some(cursor);
        };
        if !lock(&self.book).should_deliver(cursor) {
            return None;
        }
        let reset = self.reset_notify.notified();
        tokio::pin!(reset);
        reset.as_mut().enable();
        if self.reset_generation() != epoch || self.mailbox_generation() != mailbox_gen {
            return None;
        }
        let permit = tokio::select! {
            res = self.incoming_tx.reserve() => match res {
                Ok(p) => p,
                Err(_) => {
                    tracing::debug!("relay incoming consumer dropped");
                    return None;
                }
            },
            () = &mut reset => return None,
        };
        if self.reset_generation() != epoch || self.mailbox_generation() != mailbox_gen {
            return None;
        }
        if !lock(&self.book).deliver(cursor, header.id.clone()) {
            return None;
        }
        permit.send((
            mailbox_gen,
            Incoming {
                envelope,
                ack: AckToken {
                    link: LinkKind::Relay,
                    cursor,
                    envelope_id: header.id,
                },
                received_via: LinkKind::Relay,
            },
        ));
        None
    }

    fn take_carry_over(&self) -> Vec<u64> {
        let mut book = lock(&self.book);
        std::mem::take(&mut book.carry_over_acks)
            .into_iter()
            .collect()
    }

    fn end_ws_session(&self, mailbox_gen: u64, unsent_acks: impl IntoIterator<Item = u64>) {
        *lock(&self.ws_out) = None;
        lock(&self.pending).clear();
        if self.mailbox_generation() == mailbox_gen {
            lock(&self.book).drain_ws_acks_to_carry_over(unsent_acks);
        }
    }
}

/// Background loop: WebSocket first, then SSE, then long-poll; reconnects with jittered backoff.
pub(crate) async fn run(core: Arc<Core>) {
    let tuning = core.tuning.clone();
    let mut backoff = tuning.reconnect_min;
    let mut attempt: u64 = 0;
    let mut last_disconnect_log: Option<tokio::time::Instant> = None;
    let mut suppressed_disconnects: u64 = 0;
    loop {
        if core.credentials().is_none() {
            let notified = core.relay.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if core.credentials().is_none() {
                core.relay.set_mode(RelayMode::Disconnected, false);
                notified.await;
                backoff = tuning.reconnect_min;
                attempt = 0;
                continue;
            }
        }
        let epoch = core.relay.reset_generation();
        let mailbox_gen = core.relay.mailbox_generation();
        let outcome = match ws_session(&core, epoch, mailbox_gen).await {
            Ok(outcome) => Some(outcome),
            Err(err) => {
                tracing::debug!(error = %err, "relay websocket unavailable; trying SSE");
                if core.relay.reset_generation() != epoch || core.credentials().is_none() {
                    None
                } else {
                    match sse_session(&core, epoch, mailbox_gen).await {
                        Ok(outcome) => Some(outcome),
                        Err(err) => {
                            tracing::debug!(error = %err, "relay SSE unavailable; trying long-poll");
                            if core.relay.reset_generation() != epoch
                                || core.credentials().is_none()
                            {
                                None
                            } else {
                                match poll_session(&core, epoch, mailbox_gen).await {
                                    Ok(outcome) => Some(outcome),
                                    Err(err) => {
                                        tracing::debug!(error = %err, "relay long-poll unavailable");
                                        None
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
        if let Some(ref outcome) = outcome {
            let now = tokio::time::Instant::now();
            let should_log = outcome.uptime >= RELAY_LOG_MIN_INTERVAL
                || last_disconnect_log
                    .is_none_or(|t| now.saturating_duration_since(t) >= RELAY_LOG_MIN_INTERVAL);
            if should_log {
                tracing::info!(
                    target: "agentchat::relay",
                    mode = ?outcome.mode,
                    close_code = ?outcome.close_code,
                    uptime_ms = u64::try_from(outcome.uptime.as_millis()).unwrap_or(u64::MAX),
                    reason = outcome.reason,
                    pongs_received = outcome.ws.pongs_received,
                    since_last_rx_ms = outcome.ws.since_last_rx_ms,
                    since_ping_ms = outcome.ws.since_ping_ms,
                    err_kind = outcome.ws.err_kind.as_deref(),
                    suppressed = suppressed_disconnects,
                    "relay session disconnected"
                );
                last_disconnect_log = Some(now);
                suppressed_disconnects = 0;
            } else {
                suppressed_disconnects = suppressed_disconnects.saturating_add(1);
                tracing::debug!(
                    target: "agentchat::relay",
                    mode = ?outcome.mode,
                    close_code = ?outcome.close_code,
                    uptime_ms = u64::try_from(outcome.uptime.as_millis()).unwrap_or(u64::MAX),
                    reason = outcome.reason,
                    pongs_received = outcome.ws.pongs_received,
                    since_last_rx_ms = outcome.ws.since_last_rx_ms,
                    since_ping_ms = outcome.ws.since_ping_ms,
                    err_kind = outcome.ws.err_kind.as_deref(),
                    "relay session disconnected"
                );
            }
        }
        if core.relay.reset_generation() != epoch {
            backoff = tuning.reconnect_min;
            attempt = 0;
            continue;
        }
        let healthy = outcome.as_ref().is_some_and(|o| o.healthy);
        let sleep_for = if healthy {
            backoff = tuning.reconnect_min;
            attempt = 0;
            tuning.reconnect_min
        } else {
            attempt = attempt.wrapping_add(1);
            let d = jittered_backoff(tuning.reconnect_min, backoff, attempt);
            backoff = (backoff * 2).min(tuning.reconnect_max);
            d
        };
        let wake = core.relay.wake.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();
        if core.relay.reset_generation() != epoch {
            backoff = tuning.reconnect_min;
            attempt = 0;
            continue;
        }
        tokio::select! {
            () = tokio::time::sleep(sleep_for) => {}
            () = wake => {
                backoff = tuning.reconnect_min;
                attempt = 0;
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

async fn send_frame_bounded(
    ws: &mut Ws,
    frame: &ClientFrame,
    timeout: Duration,
    core: &Core,
    epoch: u64,
) -> Result<(), String> {
    let text = serde_json::to_string(frame).map_err(|e| e.to_string())?;
    tokio::select! {
        () = wait_reset(core, epoch) => Err("relay session reset".into()),
        res = tokio::time::timeout(timeout, ws.send(Message::text(text))) => {
            res.map_err(|_| "websocket write timed out".to_string())?
                .map_err(|e| e.to_string())
        }
    }
}

async fn send_pong_bounded(
    ws: &mut Ws,
    payload: tokio_tungstenite::tungstenite::Bytes,
    timeout: Duration,
    core: &Core,
    epoch: u64,
) -> Result<(), String> {
    tokio::select! {
        () = wait_reset(core, epoch) => Err("relay session reset".into()),
        res = tokio::time::timeout(timeout, ws.send(Message::Pong(payload))) => {
            res.map_err(|_| "websocket pong write timed out".to_string())?
                .map_err(|e| e.to_string())
        }
    }
}

async fn close_bounded(ws: &mut Ws, timeout: Duration) {
    let _ = tokio::time::timeout(timeout, ws.close(None)).await;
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

fn env_nonempty(keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn host_matches_no_proxy(host: &str, port: u16, no_proxy: &str) -> bool {
    let host_lc = host.trim_matches(['[', ']']).to_ascii_lowercase();
    for entry in no_proxy.split(',') {
        let item = entry.trim();
        if item.is_empty() {
            continue;
        }
        if item == "*" {
            return true;
        }
        let (pattern, expected_port) = match item.rsplit_once(':') {
            Some((h, p)) if !h.contains(']') && p.parse::<u16>().is_ok() => {
                (h, p.parse::<u16>().ok())
            }
            _ => (item, None),
        };
        if let Some(ep) = expected_port
            && ep != port
        {
            continue;
        }
        let pat = pattern.trim_matches(['[', ']']).to_ascii_lowercase();
        let pat_no_dot = pat.strip_prefix('.').unwrap_or(&pat);
        if host_lc == pat_no_dot
            || (host_lc.len() > pat_no_dot.len()
                && host_lc.ends_with(pat_no_dot)
                && host_lc.as_bytes()[host_lc.len() - pat_no_dot.len() - 1] == b'.')
        {
            return true;
        }
    }
    false
}

/// Resolves an HTTP proxy URL for `target` from standard `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`
/// and `NO_PROXY` environment variables.
fn resolve_ws_proxy(target: &Url) -> Option<Url> {
    let host = target.host_str()?;
    let port = target.port_or_known_default()?;
    if let Some(no_proxy) = env_nonempty(&["NO_PROXY", "no_proxy"])
        && host_matches_no_proxy(host, port, &no_proxy)
    {
        return None;
    }
    let raw = match target.scheme() {
        "wss" => env_nonempty(&["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]),
        "ws" => env_nonempty(&["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]),
        _ => None,
    }?;
    Url::parse(&raw).ok()
}

fn encode_base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(n & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

async fn connect_via_http_proxy(
    proxy: &Url,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    if !matches!(proxy.scheme(), "http" | "https") {
        return Err(format!("unsupported proxy scheme `{}`", proxy.scheme()));
    }
    let proxy_host = proxy
        .host_str()
        .ok_or_else(|| "proxy URL missing host".to_string())?;
    let proxy_port = proxy
        .port_or_known_default()
        .ok_or_else(|| "proxy URL missing port".to_string())?;
    let mut stream = TcpStream::connect((proxy_host, proxy_port))
        .await
        .map_err(|e| format!("proxy TCP connect failed: {e}"))?;
    let _ = stream.set_nodelay(true);

    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if !proxy.username().is_empty() || proxy.password().is_some() {
        let creds = format!("{}:{}", proxy.username(), proxy.password().unwrap_or(""));
        req.push_str("Proxy-Authorization: Basic ");
        req.push_str(&encode_base64_std(creds.as_bytes()));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("proxy CONNECT write failed: {e}"))?;

    let mut resp = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        if resp.len() >= MAX_PROXY_HEADER_BYTES {
            return Err("proxy CONNECT response headers exceeded limit".into());
        }
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| format!("proxy CONNECT read failed: {e}"))?;
        if n == 0 {
            return Err("proxy closed connection during CONNECT".into());
        }
        resp.push(byte[0]);
        if resp.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header_text = String::from_utf8_lossy(&resp);
    let status_line = header_text.lines().next().unwrap_or("");
    let status_ok = status_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|code| code == "200");
    if !status_ok {
        return Err(format!("proxy CONNECT rejected: {status_line}"));
    }
    Ok(stream)
}

async fn connect_ws(
    url: &Url,
    ws_cfg: WebSocketConfig,
    connector: Connector,
    timeout: Duration,
) -> Result<Ws, String> {
    let request = url
        .as_str()
        .into_client_request()
        .map_err(|e| e.to_string())?;
    if let Some(proxy) = resolve_ws_proxy(url) {
        let target_host = url
            .host_str()
            .ok_or_else(|| "websocket URL missing host".to_string())?;
        let target_port = url
            .port_or_known_default()
            .ok_or_else(|| "websocket URL missing port".to_string())?;
        let connect_fut = async {
            let tunnel = connect_via_http_proxy(&proxy, target_host, target_port).await?;
            let (ws, _resp) = tokio_tungstenite::client_async_tls_with_config(
                request,
                tunnel,
                Some(ws_cfg),
                Some(connector),
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok::<Ws, String>(ws)
        };
        tokio::time::timeout(timeout, connect_fut)
            .await
            .map_err(|_| "proxied websocket connect timed out".to_string())?
    } else {
        let (ws, _resp) = tokio::time::timeout(
            timeout,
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
        Ok(ws)
    }
}

/// Paginates `GET /api/v1/mailbox` to drain NACKed or backpressure-deferred cursors, and retires confirmed-absent expired cursors after
/// a complete authoritative scan (`!has_more`).
///
/// The WebSocket loop polls this alongside the socket (`nonblocking = true`), so live deliveries,
/// ACKs, and NACKs may interleave with every fetch.
///
/// Returns `true` if a complete scan finished cleanly with no remaining deferred/retry work.
async fn retry_pending_pages(core: &Core, epoch: u64, mailbox_gen: u64, nonblocking: bool) -> bool {
    let scan = lock(&core.relay.book).begin_scan();
    let mut after = scan.after;
    let mut seen_cursors = BTreeSet::new();
    let mut hit_backpressure = false;

    for _ in 0..MAX_RETRY_PAGES_PER_PASS {
        if core.relay.reset_generation() != epoch || core.relay.mailbox_generation() != mailbox_gen
        {
            return false;
        }
        let Ok(page) = core.fetch_page(after, 0).await else {
            return false;
        };
        core.relay.head.store(page.head, Ordering::SeqCst);
        let has_more = page.has_more;
        let mut last_cursor = after;
        for item in page.items {
            if core.relay.reset_generation() != epoch
                || core.relay.mailbox_generation() != mailbox_gen
            {
                return false;
            }
            last_cursor = last_cursor.max(item.cursor);
            seen_cursors.insert(item.cursor);
            if nonblocking {
                match core.relay.try_surface_nonblocking(
                    item.cursor,
                    item.envelope,
                    epoch,
                    mailbox_gen,
                ) {
                    NonBlockingSurface::Delivered | NonBlockingSurface::Skipped => {}
                    NonBlockingSurface::Poison(poison) => {
                        if core.relay.ws_send(ClientFrame::Ack { cursor: poison }) {
                            lock(&core.relay.book).record_ws_queued_ack(poison);
                        } else {
                            core.relay.record_carry_over(poison);
                        }
                    }
                    NonBlockingSurface::Backpressure => {
                        hit_backpressure = true;
                        break;
                    }
                }
            } else if let Some(poison) = core
                .relay
                .surface(item.cursor, item.envelope, epoch, mailbox_gen)
                .await
                && core.post_ack(poison).await.is_err()
            {
                core.relay.record_carry_over(poison);
            }
        }
        if hit_backpressure {
            return false;
        }
        if !has_more || last_cursor <= after {
            lock(&core.relay.book).reconcile_authoritative_scan(&scan, &seen_cursors);
            return !lock(&core.relay.book).has_retry_pending();
        }
        after = last_cursor;
    }
    false
}

/// `Err` = could not establish (caller falls back); `Ok` = established, later ended.
async fn ws_session(
    core: &Arc<Core>,
    epoch: u64,
    mailbox_gen: u64,
) -> Result<SessionOutcome, String> {
    let (device, token) = core.credentials().ok_or("not enrolled")?;
    let prover = core.prover().ok_or("no device prover configured")?;
    let (url, origin, tls) = core.ws_connect_parts().map_err(|e| e.to_string())?;
    let connector = match (url.scheme(), &tls) {
        ("wss", Some(tls)) => Connector::Rustls(Arc::clone(tls)),
        ("wss", None) => return Err("TLS unavailable for wss".into()),
        _ => Connector::Plain,
    };
    let tuning = &core.tuning;
    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(tuning.max_event_bytes);
    ws_cfg.max_frame_size = Some(tuning.max_event_bytes);
    let mut ws = connect_ws(&url, ws_cfg, connector, tuning.handshake_timeout).await?;

    let handshake = async {
        let ServerFrame::Challenge { nonce } = next_server_frame(&mut ws).await? else {
            return Err("expected challenge".to_string());
        };
        let resume_after = core.relay.resume_after();
        send_frame_bounded(
            &mut ws,
            &ClientFrame::Hello {
                device: device.clone(),
                token: token.to_string(),
                resume_after,
            },
            tuning.handshake_timeout,
            core,
            epoch,
        )
        .await?;
        let mut payload = nonce.as_bytes().to_vec();
        payload.extend_from_slice(origin.as_bytes());
        let signature = prover.sign_relay_hello(RELAY_HELLO_DOMAIN, &payload);
        send_frame_bounded(
            &mut ws,
            &ClientFrame::Prove {
                signature: B64(signature.to_vec()),
            },
            tuning.handshake_timeout,
            core,
            epoch,
        )
        .await?;
        match next_server_frame(&mut ws).await? {
            ServerFrame::Ready { head, state_rev } => Ok((head, state_rev)),
            other => Err(format!("expected ready, got {other:?}")),
        }
    };
    let (head, state_rev) = tokio::time::timeout(tuning.handshake_timeout, handshake)
        .await
        .map_err(|_| "relay handshake timed out".to_string())??;

    if core.relay.reset_generation() != epoch || core.relay.mailbox_generation() != mailbox_gen {
        close_bounded(&mut ws, tuning.send_timeout).await;
        return Ok(SessionOutcome {
            healthy: true,
            mode: RelayMode::WebSocket,
            uptime: Duration::ZERO,
            close_code: None,
            reason: "reset",
            ws: WsDiagnostics::default(),
        });
    }

    // Established.
    let established_at = tokio::time::Instant::now();
    core.relay.head.store(head, Ordering::SeqCst);
    core.relay.set_state_rev(state_rev);
    let (out_tx, mut out_rx) = mpsc::channel::<ClientFrame>(WS_OUT_CAPACITY);
    let carry_over = core.relay.take_carry_over();
    let mut carry_failed = false;
    for (idx, cursor) in carry_over.iter().copied().enumerate() {
        if send_frame_bounded(
            &mut ws,
            &ClientFrame::Ack { cursor },
            tuning.send_timeout,
            core,
            epoch,
        )
        .await
        .is_err()
        {
            for &rem in &carry_over[idx..] {
                core.relay.record_carry_over(rem);
            }
            carry_failed = true;
            break;
        }
        core.relay.record_ws_ack_written(cursor);
    }
    if carry_failed {
        core.relay.end_ws_session(mailbox_gen, std::iter::empty());
        close_bounded(&mut ws, tuning.send_timeout).await;
        return Ok(SessionOutcome {
            healthy: false,
            mode: RelayMode::WebSocket,
            uptime: established_at.elapsed(),
            close_code: None,
            reason: "carry_over_failed",
            ws: WsDiagnostics::default(),
        });
    }
    *lock(&core.relay.ws_out) = Some(out_tx);
    core.relay.set_mode(RelayMode::WebSocket, true);
    tracing::info!(
        target: "agentchat::relay",
        mode = ?RelayMode::WebSocket,
        head,
        ?state_rev,
        "relay session established"
    );

    let mut ping = tokio::time::interval(tuning.ping_interval);
    // `Burst` would replay ticks missed during a stall and judge a Ping sent moments earlier.
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    let mut pending_ping: Option<PendingPing> = None;
    let mut last_rx_at = tokio::time::Instant::now();
    let mut pongs_received: u32 = 0;
    let mut err_kind: Option<Cow<'static, str>> = None;
    let mut retry_backoff = tuning.reconnect_min;
    let mut retry_deadline: Option<tokio::time::Instant> = None;
    // At most one retry pass, polled by the `select!` below and dropped with the session.
    let mut retry_inflight: Option<Pin<Box<dyn Future<Output = bool> + Send + '_>>> = None;
    let mut close_code: Option<u16> = None;
    let reason: &'static str;
    loop {
        if core.relay.reset_generation() != epoch || core.relay.mailbox_generation() != mailbox_gen
        {
            reason = "reset";
            break;
        }
        if retry_inflight.is_none()
            && retry_deadline.is_none()
            && lock(&core.relay.book).has_retry_pending()
        {
            retry_deadline = Some(tokio::time::Instant::now() + retry_backoff);
        }
        let retry_sleep = async {
            match retry_deadline {
                Some(when) => tokio::time::sleep_until(when).await,
                None => std::future::pending::<()>().await,
            }
        };
        let retry_pass = async {
            match retry_inflight.as_mut() {
                Some(pass) => pass.await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            // Buffered frames are read before any timer runs, so a Pong that already arrived
            // always beats the tick that would declare it missed.
            biased;
            () = wait_reset(core, epoch) => {
                reason = "reset";
                break;
            }
            msg = ws.next() => match msg {
                Some(Ok(Message::Text(text))) => {
                    last_rx_at = tokio::time::Instant::now();
                    match serde_json::from_str::<ServerFrame>(text.as_str()) {
                        Ok(frame) => {
                            if matches!(frame, ServerFrame::Pong) {
                                pongs_received = pongs_received.saturating_add(1);
                                if let Some(pending) = pending_ping.take()
                                    && pending.ack_mark > 0
                                {
                                    core.relay.confirm_ws_acks(pending.ack_mark);
                                }
                            }
                            handle_ws_frame(core, frame, epoch, mailbox_gen);
                        }
                        Err(err) => tracing::debug!(error = %err, "ignoring unknown relay frame"),
                    }
                }
                Some(Ok(Message::Ping(p))) => {
                    last_rx_at = tokio::time::Instant::now();
                    if send_pong_bounded(&mut ws, p, tuning.send_timeout, core, epoch)
                        .await
                        .is_err()
                    {
                        reason = "pong_write_error";
                        break;
                    }
                }
                Some(Ok(Message::Pong(_))) => {
                    last_rx_at = tokio::time::Instant::now();
                    pongs_received = pongs_received.saturating_add(1);
                }
                Some(Ok(Message::Close(frame))) => {
                    close_code = frame.map(|f| u16::from(f.code));
                    reason = "close_frame";
                    break;
                }
                None => {
                    reason = "eof";
                    break;
                }
                Some(Err(err)) => {
                    err_kind = Some(ws_error_kind(&err));
                    reason = "read_error";
                    break;
                }
                Some(Ok(_)) => {}
            },
            frame = out_rx.recv() => match frame {
                Some(frame) => {
                    let ack_cursor = match &frame {
                        ClientFrame::Ack { cursor } => Some(*cursor),
                        _ => None,
                    };
                    if send_frame_bounded(&mut ws, &frame, tuning.send_timeout, core, epoch)
                        .await
                        .is_err()
                    {
                        if let Some(cursor) = ack_cursor {
                            core.relay.record_carry_over(cursor);
                        }
                        reason = "write_error";
                        break;
                    }
                    if let Some(cursor) = ack_cursor {
                        core.relay.record_ws_ack_written(cursor);
                    }
                }
                None => {
                    reason = "out_channel_closed";
                    break;
                }
            },
            finished = retry_pass => {
                retry_inflight = None;
                if finished {
                    retry_backoff = tuning.reconnect_min;
                } else {
                    retry_backoff = (retry_backoff * 2).min(tuning.reconnect_max);
                    retry_deadline = Some(tokio::time::Instant::now() + retry_backoff);
                }
            },
            () = core.relay.retry_notify.notified() => {
                if retry_inflight.is_none()
                    && retry_deadline.is_none()
                    && lock(&core.relay.book).has_retry_pending()
                {
                    retry_backoff = tuning.reconnect_min;
                    retry_deadline = Some(tokio::time::Instant::now() + retry_backoff);
                }
            },
            () = retry_sleep => {
                retry_deadline = None;
                if retry_inflight.is_none() && lock(&core.relay.book).has_retry_pending() {
                    retry_inflight =
                        Some(Box::pin(retry_pending_pages(core, epoch, mailbox_gen, true)));
                }
            },
            _ = ping.tick() => {
                if let Some(pending) = &pending_ping {
                    let now = tokio::time::Instant::now();
                    let deadline = pending.deadline(last_rx_at, tuning.ping_interval);
                    if now >= deadline {
                        reason = "missed_pong";
                        break;
                    }
                    // Keep waiting on the same Ping and its ACK mark. Ticks land just short of a
                    // deadline measured from the end of the write, so check again exactly then.
                    ping.reset_at(deadline.min(now + tuning.ping_interval));
                    continue;
                }
                // Snapshot only ACKs already written to the socket before this Ping.
                let mark = core.relay.ws_in_flight_len();
                if send_frame_bounded(&mut ws, &ClientFrame::Ping, tuning.send_timeout, core, epoch)
                    .await
                    .is_err()
                {
                    reason = "ping_write_error";
                    break;
                }
                pending_ping = Some(PendingPing {
                    sent_at: tokio::time::Instant::now(),
                    ack_mark: mark,
                });
            }
        }
    }
    drop(retry_inflight);
    let diagnostics = WsDiagnostics {
        pongs_received,
        since_last_rx_ms: Some(elapsed_ms(last_rx_at)),
        since_ping_ms: pending_ping.as_ref().map(|p| elapsed_ms(p.sent_at)),
        err_kind,
    };
    let mut unsent_acks = Vec::new();
    while let Ok(frame) = out_rx.try_recv() {
        if let ClientFrame::Ack { cursor } = frame {
            unsent_acks.push(cursor);
        }
    }
    core.relay.end_ws_session(mailbox_gen, unsent_acks);
    close_bounded(&mut ws, tuning.send_timeout).await;
    let uptime = established_at.elapsed();
    let healthy =
        uptime >= HEALTHY_SESSION_MIN_UPTIME || pongs_received >= HEALTHY_SESSION_MIN_PONGS;
    Ok(SessionOutcome {
        healthy,
        mode: RelayMode::WebSocket,
        uptime,
        close_code,
        reason,
        ws: diagnostics,
    })
}

fn handle_ws_frame(core: &Core, frame: ServerFrame, epoch: u64, mailbox_gen: u64) {
    match frame {
        ServerFrame::Deliver { cursor, envelope } => {
            if let NonBlockingSurface::Poison(poison_cursor) =
                core.relay
                    .try_surface_nonblocking(cursor, envelope, epoch, mailbox_gen)
            {
                if core.relay.ws_send(ClientFrame::Ack {
                    cursor: poison_cursor,
                }) {
                    lock(&core.relay.book).record_ws_queued_ack(poison_cursor);
                } else {
                    core.relay.record_carry_over(poison_cursor);
                }
            }
        }
        ServerFrame::Accepted { ref id, .. } | ServerFrame::Rejected { ref id, .. } => {
            let id = id.clone();
            core.relay.resolve_pending(&id, frame);
        }
        ServerFrame::Ready { head, state_rev } => {
            core.relay.head.store(head, Ordering::SeqCst);
            core.relay.set_state_rev(state_rev);
        }
        ServerFrame::Changed { what } => {
            tracing::debug!(%what, "relay change notice");
            core.relay.emit_change(what);
        }
        ServerFrame::Challenge { .. } | ServerFrame::Pong => {}
    }
}

async fn reack_over_http(core: &Core, mailbox_gen: u64) {
    if core.relay.mailbox_generation() != mailbox_gen {
        return;
    }
    let cursors = core.relay.take_carry_over();
    for (idx, cursor) in cursors.iter().copied().enumerate() {
        if core.relay.mailbox_generation() != mailbox_gen {
            break;
        }
        if let Err(err) = core.post_ack(cursor).await {
            tracing::debug!(error = %err, cursor, "carry-over ack failed; will retry");
            if core.relay.mailbox_generation() == mailbox_gen {
                for &rem in &cursors[idx..] {
                    core.relay.record_carry_over(rem);
                }
            }
            break;
        }
    }
}

async fn drain_available_pages(core: &Core, epoch: u64, mailbox_gen: u64) {
    loop {
        if core.relay.reset_generation() != epoch || core.relay.mailbox_generation() != mailbox_gen
        {
            break;
        }
        let before = lock(&core.relay.book).max_delivered;
        let Ok(page) = core.fetch_page(before, 0).await else {
            break;
        };
        let has_more = page.has_more;
        surface_page(core, page, epoch, mailbox_gen).await;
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
        let wake = core.relay.wake.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();
        if core.prover().is_some() {
            return;
        }
        tokio::select! {
            () = &mut timer => return,
            () = wake => {}
        }
    }
}

async fn sse_session(
    core: &Arc<Core>,
    epoch: u64,
    mailbox_gen: u64,
) -> Result<SessionOutcome, String> {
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

    if core.relay.reset_generation() != epoch || core.relay.mailbox_generation() != mailbox_gen {
        return Ok(SessionOutcome {
            healthy: true,
            mode: RelayMode::Sse,
            uptime: Duration::ZERO,
            close_code: None,
            reason: "reset",
            ws: WsDiagnostics::default(),
        });
    }

    let established_at = tokio::time::Instant::now();
    core.relay.set_state_rev(None);
    core.relay.set_mode(RelayMode::Sse, true);
    tracing::info!(
        target: "agentchat::relay",
        mode = ?RelayMode::Sse,
        "relay session established"
    );
    reack_over_http(core, mailbox_gen).await;
    let body = async {
        let mut parser = SseParser::new(core.tuning.max_event_bytes);
        let mut bytes = resp.bytes_stream();
        let mut retry_backoff = core.tuning.reconnect_min;
        let mut retry_deadline: Option<tokio::time::Instant> = None;
        loop {
            if retry_deadline.is_none() && lock(&core.relay.book).has_retry_pending() {
                retry_deadline = Some(tokio::time::Instant::now() + retry_backoff);
            }
            let retry_sleep = async {
                match retry_deadline {
                    Some(when) => tokio::time::sleep_until(when).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                chunk = bytes.next() => {
                    let Some(Ok(chunk)) = chunk else { break };
                    let Ok(events) = parser.push(&chunk) else {
                        break;
                    };
                    for data in events {
                        match serde_json::from_str::<MailboxEvent>(&data) {
                            Ok(MailboxEvent::Deliver { cursor, envelope }) => {
                                if let Some(watermark) = core
                                    .relay
                                    .surface(cursor, envelope, epoch, mailbox_gen)
                                    .await
                                    && core.post_ack(watermark).await.is_err()
                                {
                                    core.relay.record_carry_over(watermark);
                                }
                            }
                            Ok(MailboxEvent::Available { head }) => {
                                core.relay.head.store(head, Ordering::SeqCst);
                                drain_available_pages(core, epoch, mailbox_gen).await;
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
                    if lock(&core.relay.book).has_retry_pending() && retry_deadline.is_none() {
                        retry_backoff = core.tuning.reconnect_min;
                        retry_deadline = Some(tokio::time::Instant::now() + retry_backoff);
                    }
                }
                () = retry_sleep => {
                    retry_deadline = None;
                    if lock(&core.relay.book).has_retry_pending() {
                        if retry_pending_pages(core, epoch, mailbox_gen, false).await {
                            retry_backoff = core.tuning.reconnect_min;
                        } else {
                            retry_backoff = (retry_backoff * 2).min(core.tuning.reconnect_max);
                            retry_deadline = Some(tokio::time::Instant::now() + retry_backoff);
                        }
                    }
                }
            }
        }
    };
    let (reason, upgraded) = tokio::select! {
        () = wait_reset(core, epoch) => ("reset", true),
        () = body => ("sse_ended", false),
        () = wait_for_ws_upgrade(core, started_without_prover) => ("ws_upgrade_retry", true),
    };
    let uptime = established_at.elapsed();
    Ok(SessionOutcome {
        healthy: upgraded || uptime >= HEALTHY_SESSION_MIN_UPTIME,
        mode: RelayMode::Sse,
        uptime,
        close_code: None,
        reason,
        ws: WsDiagnostics::default(),
    })
}

async fn surface_page(
    core: &Core,
    page: MailboxPage,
    epoch: u64,
    mailbox_gen: u64,
) -> BTreeSet<u64> {
    core.relay.head.store(page.head, Ordering::SeqCst);
    let mut seen = BTreeSet::new();
    for item in page.items {
        if core.relay.reset_generation() != epoch || core.relay.mailbox_generation() != mailbox_gen
        {
            return seen;
        }
        seen.insert(item.cursor);
        if let Some(watermark) = core
            .relay
            .surface(item.cursor, item.envelope, epoch, mailbox_gen)
            .await
            && core.post_ack(watermark).await.is_err()
        {
            core.relay.record_carry_over(watermark);
        }
    }
    seen
}

async fn poll_session(
    core: &Arc<Core>,
    epoch: u64,
    mailbox_gen: u64,
) -> Result<SessionOutcome, String> {
    let started_without_prover = core.prover().is_none();
    let scan = lock(&core.relay.book).begin_scan();
    // First page (no hold) proves the endpoint works and replays anything unacked.
    let first = core
        .fetch_page(scan.after, 0)
        .await
        .map_err(|e| e.to_string())?;
    if core.relay.reset_generation() != epoch || core.relay.mailbox_generation() != mailbox_gen {
        return Ok(SessionOutcome {
            healthy: true,
            mode: RelayMode::LongPoll,
            uptime: Duration::ZERO,
            close_code: None,
            reason: "reset",
            ws: WsDiagnostics::default(),
        });
    }
    let established_at = tokio::time::Instant::now();
    core.relay.set_state_rev(None);
    core.relay.set_mode(RelayMode::LongPoll, true);
    tracing::info!(
        target: "agentchat::relay",
        mode = ?RelayMode::LongPoll,
        "relay session established"
    );
    reack_over_http(core, mailbox_gen).await;
    let mut has_more = first.has_more;
    let seen = surface_page(core, first, epoch, mailbox_gen).await;
    if !has_more {
        lock(&core.relay.book).reconcile_authoritative_scan(&scan, &seen);
    }
    let body = async {
        let mut retry_backoff = core.tuning.reconnect_min;
        let mut transient_errors: u32 = 0;
        loop {
            let retry_pending = lock(&core.relay.book).has_retry_pending();
            if retry_pending {
                tokio::time::sleep(retry_backoff).await;
                if retry_pending_pages(core, epoch, mailbox_gen, false).await {
                    retry_backoff = core.tuning.reconnect_min;
                } else {
                    retry_backoff = (retry_backoff * 2).min(core.tuning.reconnect_max);
                }
                continue;
            }
            retry_backoff = core.tuning.reconnect_min;
            let after = lock(&core.relay.book).max_delivered;
            let wait = if has_more {
                0
            } else {
                core.tuning.long_poll_wait_s
            };
            match core.fetch_page(after, wait).await {
                Ok(page) => {
                    transient_errors = 0;
                    has_more = page.has_more;
                    let _ = surface_page(core, page, epoch, mailbox_gen).await;
                }
                Err(err) => {
                    let is_auth = matches!(
                        err,
                        agentchat_ports::DirectoryError::Unauthorized
                            | agentchat_ports::DirectoryError::Forbidden(_)
                    );
                    transient_errors = transient_errors.saturating_add(1);
                    if is_auth || transient_errors > MAX_TRANSIENT_POLL_ERRORS {
                        tracing::debug!(error = %err, transient_errors, "long-poll ended");
                        break;
                    }
                    let delay = jittered_backoff(
                        core.tuning.reconnect_min,
                        (core.tuning.reconnect_min * (1u32 << (transient_errors - 1)))
                            .min(Duration::from_secs(5)),
                        u64::from(transient_errors),
                    );
                    tracing::debug!(
                        error = %err,
                        transient_errors,
                        delay_ms = delay.as_millis(),
                        "transient long-poll error; retrying in place"
                    );
                    tokio::time::sleep(delay).await;
                }
            }
        }
    };
    let (reason, upgraded) = tokio::select! {
        () = wait_reset(core, epoch) => ("reset", true),
        () = body => ("long_poll_ended", false),
        () = wait_for_ws_upgrade(core, started_without_prover) => ("ws_upgrade_retry", true),
    };
    let uptime = established_at.elapsed();
    Ok(SessionOutcome {
        healthy: upgraded || uptime >= HEALTHY_SESSION_MIN_UPTIME,
        mode: RelayMode::LongPoll,
        uptime,
        close_code: None,
        reason,
        ws: WsDiagnostics::default(),
    })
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
        self.get_url_bounded(url, timeout, crate::MAX_MAILBOX_PAGE_BYTES)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eid(seed: u8) -> EnvelopeId {
        EnvelopeId::from_timestamp_and_random(1, [seed; 10])
    }

    #[test]
    fn cursor_book_emits_per_cursor_acks_while_resume_tracks_lowest_unacked() {
        let mut book = CursorBook::default();
        let e3 = eid(3);
        let e5 = eid(5);
        assert_eq!(book.resume_after(), 0);
        assert!(book.deliver(3, e3.clone()));
        assert!(book.deliver(5, e5.clone()));
        assert!(
            !book.deliver(3, e3.clone()),
            "re-delivery of a pending cursor is suppressed"
        );
        assert_eq!(book.resume_after(), 2);
        // Unknown or mismatched ACK must not advance resume floor (TC-15).
        assert!(!book.ack(99, &eid(99)));
        assert!(!book.ack(5, &e3));
        assert_eq!(book.resume_after(), 2);
        // Acking 5 out-of-order emits a single-row ACK for 5 while keeping resume_after at 2.
        assert!(book.ack(5, &e5));
        assert!(
            !book.ack(5, &e5),
            "duplicate ACK for cursor 5 is suppressed"
        );
        assert_eq!(book.resume_after(), 2);
        // Once cursor 3 is acked, it ALSO emits a single-row ACK for 3 and advances resume_after.
        assert!(book.ack(3, &e3));
        assert_eq!(book.resume_after(), 5);
    }

    #[test]
    fn cursor_book_nack_releases_for_retry_and_preserves_per_cursor_acks() {
        let mut book = CursorBook::default();
        let e1 = eid(1);
        let e2 = eid(2);
        assert!(book.deliver(1, e1.clone()));
        assert!(book.deliver(2, e2.clone()));
        assert!(book.nack(1, &e1));
        assert!(book.has_retry_pending());
        assert_eq!(book.resume_after(), 0);
        // Acking 2 while 1 is nacked emits a single-row ACK for 2 without advancing resume_after.
        assert!(book.ack(2, &e2));
        assert_eq!(book.resume_after(), 0);
        // Re-delivering 1 succeeds; re-delivering already-acked 2 is suppressed.
        assert!(book.deliver(1, e1.clone()));
        assert!(!book.deliver(2, e2));
        assert!(!book.has_retry_pending());
        // Acking 1 emits a single-row ACK for 1 and advances resume_after to 2.
        assert!(book.ack(1, &e1));
        assert_eq!(book.resume_after(), 2);
    }

    #[test]
    fn cursor_book_retires_expired_nacked_cursor_after_authoritative_scan() {
        // TC-19: if a nacked cursor expires on the server and an authoritative scan (!has_more)
        // no longer returns it, the floor advances and retry_pending clears.
        let mut book = CursorBook::default();
        let e1 = eid(1);
        let e2 = eid(2);
        assert!(book.deliver(1, e1.clone()));
        assert!(book.deliver(2, e2.clone()));
        assert!(book.nack(1, &e1));
        assert!(book.ack(2, &e2));
        assert_eq!(book.resume_after(), 0);
        let scan = book.begin_scan();
        book.reconcile_authoritative_scan(&scan, &BTreeSet::new());
        assert!(!book.has_retry_pending());
        assert_eq!(book.resume_after(), 2);
    }

    #[test]
    fn scan_reconcile_keeps_cursors_that_arrived_while_the_scan_was_in_flight() {
        let mut book = CursorBook::default();
        assert!(book.deliver(1, eid(1)));
        assert!(book.nack(1, &eid(1)));
        let scan = book.begin_scan();
        // Live traffic during the fetch: cursor 2 is delivered and nacked, cursor 3 is deferred.
        assert!(book.deliver(2, eid(2)));
        assert!(book.nack(2, &eid(2)));
        book.defer_cursor(3);
        // The page was cut before 2 and 3 existed, so only the expired cursor 1 is retired.
        book.reconcile_authoritative_scan(&scan, &BTreeSet::new());
        assert!(!book.needs_retry.contains(&1));
        assert!(book.needs_retry.contains(&2));
        assert_eq!(book.deferred_min_cursor, Some(3));
        assert_eq!(book.resume_after(), 1);
        // The next scan sees both and settles them.
        let scan = book.begin_scan();
        assert!(book.deliver(2, eid(2)));
        assert!(book.deliver(3, eid(3)));
        book.reconcile_authoritative_scan(&scan, &BTreeSet::from([2, 3]));
        assert!(!book.has_retry_pending());
    }

    #[test]
    fn pong_deadline_extends_with_traffic_up_to_the_hard_cap() {
        let interval = Duration::from_secs(15);
        let sent_at = tokio::time::Instant::now();
        let ping = PendingPing {
            sent_at,
            ack_mark: 0,
        };
        let at = |secs| sent_at + Duration::from_secs(secs);
        // Traffic older than the Ping does not shorten its window.
        assert_eq!(ping.deadline(sent_at, interval), at(30));
        assert_eq!(ping.deadline(at(10), interval), at(40));
        assert_eq!(ping.deadline(at(59), interval), at(60));
    }

    #[test]
    fn read_error_kinds_never_expose_error_text() {
        use tokio_tungstenite::tungstenite::Error;
        use tokio_tungstenite::tungstenite::error::UrlError;

        const SECRET: &str = "wss://chat.test/relay?token=secret-bearer-sentinel";
        let cases = [
            (
                Error::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    SECRET,
                )),
                "io:ConnectionReset",
            ),
            (Error::Io(std::io::Error::other(SECRET)), "io:Other"),
            (
                Error::Protocol(ProtocolError::ResetWithoutClosingHandshake),
                "reset_without_closing_handshake",
            ),
            (Error::Protocol(ProtocolError::WrongHttpMethod), "protocol"),
            (Error::Utf8(SECRET.into()), "utf8"),
            (Error::Url(UrlError::UnableToConnect(SECRET.into())), "url"),
            (
                Error::WriteBufferFull(Box::new(Message::text(SECRET))),
                "write_buffer_full",
            ),
            (Error::ConnectionClosed, "connection_closed"),
        ];
        for (err, expected) in cases {
            let kind = ws_error_kind(&err);
            assert_eq!(kind, expected);
            assert!(!kind.contains("sentinel"));
        }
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

    #[test]
    fn queued_ws_acks_are_not_confirmed_until_written_before_ping() {
        // TC-22: an ACK still queued (not written) is NOT in ws_in_flight_acks and survives Pong.
        let state = RelayState::default();
        let e1 = eid(1);
        assert!(lock(&state.book).deliver(1, e1.clone()));
        lock(&state.book).record_ws_queued_ack(1);
        assert_eq!(state.ws_in_flight_len(), 0);
        // A Pong confirming 0 in-flight ACKs must not drop queued cursor 1.
        state.confirm_ws_acks(0);
        state.end_ws_session(state.mailbox_generation(), std::iter::empty());
        assert_eq!(state.take_carry_over(), vec![1]);
    }

    #[test]
    fn no_proxy_matching_handles_domains_ports_and_wildcards() {
        assert!(host_matches_no_proxy(
            "localhost",
            8080,
            "localhost,127.0.0.1"
        ));
        assert!(host_matches_no_proxy(
            "api.internal.local",
            443,
            ".internal.local"
        ));
        assert!(host_matches_no_proxy(
            "internal.local",
            443,
            ".internal.local"
        ));
        assert!(!host_matches_no_proxy(
            "evilinternal.local",
            443,
            ".internal.local"
        ));
        assert!(host_matches_no_proxy(
            "chat.example.com",
            443,
            "chat.example.com:443"
        ));
        assert!(!host_matches_no_proxy(
            "chat.example.com",
            8443,
            "chat.example.com:443"
        ));
        assert!(host_matches_no_proxy("anything.test", 443, "*"));
    }

    #[test]
    fn relay_tuning_defaults_and_jittered_backoff_bounds() {
        let tuning = RelayTuning::default();
        assert_eq!(tuning.ping_interval, Duration::from_secs(15));
        assert_eq!(tuning.long_poll_wait_s, 15);
        assert_eq!(tuning.reconnect_min, Duration::from_millis(500));
        assert_eq!(tuning.reconnect_max, Duration::from_secs(60));
        for attempt in 0..32 {
            let d = jittered_backoff(Duration::from_millis(500), Duration::from_secs(8), attempt);
            assert!(d >= Duration::from_millis(500));
            assert!(d <= Duration::from_secs(8));
        }
    }
}
