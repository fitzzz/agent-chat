//! Engine core: shared state, ports, typed errors, caller identity, and cross-cutting helpers
//! (progress notification, activity log, ring ledger, session view rows).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use agentchat_connector_api::{DeliveryOutcome, RingMode};
use agentchat_crypto::{CryptoError, DeviceKeys, Opened, open_at_rest, seal_at_rest};
use agentchat_ipc_contract::{ClientKind, DaemonStatusResult, DeliveryId, InboxItem, WakePath};
use agentchat_platform_api::DaemonPlatform;
use agentchat_policy::{
    Cleared, Doorbell, HeldRequest, HoldReason, InboundDelivery, Limits, PeerOrigin,
};
use agentchat_ports::{
    Answerer, Clock, Directory, DirectoryError, EndpointId, Endpoints, Entropy, Link, LinkError,
    RingAttemptStatus, SharedNote, SharedSessionRecord, Store, StoreError,
};
use agentchat_protocol::{
    AnsweringMode, DeviceAddr, DeviceId, DevicePublicKeys, EnvelopeId, GrantId, HoldId, Intent,
    ParticipantId, Provenance, ReasonCode, ShareId, SharedSessionId, TaskId, TaskState, ThreadId,
    Timestamp, TrustLevel,
};
use agentchat_scanner::{PathPolicy, Scanner, Severity};
use agentchat_server_contract::ActivityEventKind;
use agentchat_viewmodel::{
    ActivityItem, ApprovalCard, ConnectionState, DomainEvent, SessionRow, SharedState,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use zeroize::Zeroizing;

use crate::identity::LocalIdentity;
use crate::local::{LocalPair, LocalTaskBridge, LoopbackEnvelope};
use crate::origin::{OriginEvidence, OwnDeviceConfirmation};
use crate::rng::{EntropyRng, IdGen};
use crate::view::ViewHost;
use crate::{DaemonConfig, DaemonParts};

/// Tainted-turn lease lifetime after `ApproveLive` (bounded in time and turns).
pub const TAINTED_LEASE_S: u64 = 15 * 60;
/// Outbox retry base delay.
pub const RETRY_BASE_S: u64 = 5;
/// Outbox retry ceiling.
pub const RETRY_MAX_S: u64 = 600;
/// Maximum activity records kept in memory for doctor/status.
const MAX_ACTIVITY: usize = 500;
/// Maximum number of grants tracked simultaneously in per-grant rate/repeat/auto-turn maps.
pub const MAX_TRACKED_GRANTS: usize = 1_024;
/// Maximum label length for peer-supplied display names / titles in doorbells & cards.
pub const MAX_LABEL_CHARS: usize = 80;

const LEASES_SECRET_KEY: &str = "agentchat/tainted-leases";
const RATE_STATE_SECRET_KEY: &str = "agentchat/rate-state";
const OUTBOX_META_SECRET_KEY: &str = "agentchat/outbox-meta";
const OUTBOUND_TICKETS_SECRET_KEY: &str = "agentchat/outbound-tickets";
const PENDING_INBOX_ENTRIES_KEY: &str = "agentchat/pending-inbox-entries";

/// Monotonic identifier for a single local IPC connection (used to scope inbox leases).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnId(pub u64);

/// Maps `ActivityEventKind` to the canonical snake_case token expected by `POST /api/v1/activity`.
#[must_use]
pub const fn activity_outcome_token(kind: ActivityEventKind) -> &'static str {
    match kind {
        ActivityEventKind::AutoAnswered => "auto_answered",
        ActivityEventKind::HeldForOwner => "held_for_owner",
        ActivityEventKind::OwnerApproved => "owner_approved",
        ActivityEventKind::OwnerDeclined => "owner_declined",
        ActivityEventKind::BlockedByPolicy => "blocked_by_policy",
        ActivityEventKind::RedactedOutbound => "redacted_outbound",
        ActivityEventKind::RequestSent => "request_sent",
        ActivityEventKind::RequestReceived => "request_received",
    }
}

/// Maximum tracked `(GrantId, ThreadId)` auto-turn counters (for slow-loop G9 protection).
pub const MAX_TRACKED_THREADS: usize = 4_096;
const DIRTY_SESSION_MODES_KEY: &str = "agentchat/dirty-session-modes";
const PENDING_SERVER_STOPS_KEY: &str = "agentchat/pending-server-stops";
const HOLD_DRAFTS_SECRET_KEY: &str = "agentchat/hold-drafts";

/// Strips ANSI/C1 escapes (CSI, OSC, DCS, SOS, PM, APC), ASCII/Unicode control chars,
/// BiDi override characters, zero-width formatters, and invisible Unicode Tag characters
/// (`U+E0000..=U+E007F`) from untrusted peer labels before showing them in doorbells,
/// inbox metadata, or approval cards.
#[must_use]
pub fn sanitize_label(raw: &str, max_chars: usize, fallback: &str) -> String {
    let (cleaned, _) = agentchat_policy::sanitize(raw);
    let mut out = String::with_capacity(cleaned.len().min(max_chars));
    let mut prev_space = true;
    let mut count = 0usize;
    for c in cleaned.chars() {
        if c.is_control() || c.is_whitespace() {
            if !prev_space {
                if count >= max_chars {
                    break;
                }
                out.push(' ');
                count += 1;
                prev_space = true;
            }
            continue;
        }
        if count >= max_chars {
            break;
        }
        prev_space = false;
        out.push(c);
        count += 1;
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Typed engine error mapped onto JSON-RPC error codes by the IPC server.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum EngineError {
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("blocked by policy: {0:?}")]
    Policy(ReasonCode),
    #[error("held for owner review: {0}")]
    HeldForOwner(String),
    #[error("unavailable: {0}")]
    Unavailable(String),
    #[error("internal error: {0}")]
    Internal(String),
}

impl EngineError {
    /// JSON-RPC 2.0 error code.
    #[must_use]
    pub const fn code(&self) -> i32 {
        match self {
            Self::Forbidden(_) => -32001,
            Self::NotFound(_) => -32004,
            Self::Invalid(_) => -32602,
            Self::Policy(_) => -32010,
            Self::HeldForOwner(_) => -32011,
            Self::Unavailable(_) => -32003,
            Self::Internal(_) => -32603,
        }
    }
}

impl From<StoreError> for EngineError {
    fn from(e: StoreError) -> Self {
        Self::Internal(format!("store: {e}"))
    }
}
impl From<DirectoryError> for EngineError {
    fn from(e: DirectoryError) -> Self {
        match e {
            DirectoryError::NotFound(m) => Self::NotFound(m),
            DirectoryError::Forbidden(m) => Self::Forbidden(m),
            DirectoryError::Validation(m) => Self::Invalid(m),
            other => Self::Unavailable(format!("directory: {other}")),
        }
    }
}
impl From<CryptoError> for EngineError {
    fn from(e: CryptoError) -> Self {
        Self::Invalid(format!("crypto: {e}"))
    }
}
impl From<LinkError> for EngineError {
    fn from(e: LinkError) -> Self {
        Self::Unavailable(format!("link: {e}"))
    }
}

/// Authenticated local caller (attested by `daemon.hello` + OS peer credentials).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub kind: ClientKind,
    pub tty: bool,
    /// Endpoint bound via kernel PID + `SessionGraph` (never caller-supplied).
    pub endpoint: Option<EndpointId>,
}

impl Caller {
    /// A local human surface (tray, notification action, popup, external view).
    #[must_use]
    pub fn human(kind: ClientKind) -> Self {
        Self {
            kind,
            tty: false,
            endpoint: None,
        }
    }

    /// An MCP shim bound to a calling session.
    #[must_use]
    pub fn mcp(endpoint: EndpointId) -> Self {
        Self {
            kind: ClientKind::McpShim,
            tty: false,
            endpoint: Some(endpoint),
        }
    }

    /// Human surfaces, or an interactive (TTY) CLI.
    #[must_use]
    pub const fn is_local_human(&self) -> bool {
        self.kind.is_human_surface() || (matches!(self.kind, ClientKind::Cli) && self.tty)
    }
}

/// Where a mode/setting change originated (Law L8: tighten freely, widen locally).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeOrigin {
    Local,
    Web,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// We asked a peer (asker side).
    Outbound,
    /// A peer asked us (owner side).
    Inbound,
}

/// Ticket (`TaskId`) state machine record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub task: TaskId,
    pub thread: ThreadId,
    pub direction: Direction,
    pub peer: DeviceAddr,
    pub grant: GrantId,
    pub session: Option<SharedSessionId>,
    /// Asker endpoint (outbound) or owner session endpoint (inbound).
    pub endpoint: Option<EndpointId>,
    pub intent: Intent,
    pub state: TaskState,
    pub reason: Option<ReasonCode>,
    pub reply_text: Option<String>,
    pub provenance: Option<Provenance>,
    pub reply_source: PeerOrigin,
    pub reply_from: Option<String>,
    pub origin_evidence: Option<OriginEvidence>,
    pub seq: u32,
    pub created_at: Timestamp,
    /// Number of in-flight `ask(wait_s)` waiters (replies are returned inline instead of rung).
    pub waiting: u32,
    /// Owner explicitly approved a live-session turn for this ticket.
    pub live_approved: bool,
}

impl Ticket {
    #[must_use]
    pub const fn is_open(&self) -> bool {
        matches!(
            self.state,
            TaskState::Submitted
                | TaskState::Working
                | TaskState::InputRequired
                | TaskState::AuthRequired
        )
    }
}

/// An owner approval hold (always backed by a MAC-persisted `Cleared<HeldRequest>`).
#[derive(Debug)]
pub struct HoldEntry {
    pub held: Cleared<HeldRequest>,
    pub display_reason: HoldReason,
    pub draft: Option<String>,
    pub session: Option<SharedSessionId>,
    pub confirm_code: String,
    pub card: ApprovalCard,
    pub opened: Option<Opened>,
    pub origin_evidence: Option<OriginEvidence>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxEntry {
    pub endpoint: Option<EndpointId>,
    pub item: InboxItem,
    pub is_note: bool,
    #[serde(skip)]
    pub lease: Option<(DeliveryId, ConnId)>,
    #[serde(default)]
    pub nudged: bool,
    #[serde(default)]
    pub last_ring_floor: bool,
    /// Sender device (for crossing-ask detection and same-peer Cooling visibility).
    #[serde(default)]
    pub peer: Option<DeviceAddr>,
    /// Set for auto-routed live peer requests: releasing this item mints a confined turn with
    /// this capability (AUTO-LIVE-001 "lease at content release").
    #[serde(default)]
    pub live_capability: Option<agentchat_policy::confine::ConfineCapability>,
    /// Set for daemon-authored session-closed notices (carries the sanitized session title so
    /// `DoorbellKind::SessionClosed` renders accurately on catchup and hooks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_closed_title: Option<String>,
    /// Local cryptographic / structural origin proof captured at envelope acceptance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_evidence: Option<OriginEvidence>,
    /// Local-pair grant ID used to compute `PeerRouteKey` for same-PC isolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_route_grant: Option<GrantId>,
}

/// Time- and turn-bounded lease after an owner approves a live turn on a tainted request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintedTurnLease {
    pub endpoint: EndpointId,
    pub ticket: TaskId,
    pub expires_at: Timestamp,
    pub turns_left: u32,
}

/// Owner-side open share link (k-derived key-auth key kept for ShareRedeem verification).
/// `Debug` ALWAYS redacts `key_auth`.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnerShare {
    pub share: ShareId,
    pub session: SharedSessionId,
    pub key_auth: Zeroizing<[u8; 32]>,
    pub mode: AnsweringMode,
    pub expires_at: Timestamp,
    pub single_use: bool,
    pub for_participant: Option<ParticipantId>,
}

impl fmt::Debug for OwnerShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnerShare")
            .field("share", &self.share)
            .field("session", &self.session)
            .field("key_auth", &"[REDACTED]")
            .field("mode", &self.mode)
            .field("expires_at", &self.expires_at)
            .field("single_use", &self.single_use)
            .field("for_participant", &self.for_participant)
            .finish()
    }
}

/// Grantee-side redemption awaiting the owner's `ShareAccept`.
/// `Debug` ALWAYS redacts `key_auth`.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingRedeem {
    pub share: ShareId,
    pub key_auth: Zeroizing<[u8; 32]>,
    pub grant: GrantId,
    pub session: SharedSessionId,
    pub owner: DeviceAddr,
    pub owner_keys: DevicePublicKeys,
    pub owner_display: String,
    pub title: String,
    pub expires_at: Timestamp,
}

impl fmt::Debug for PendingRedeem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingRedeem")
            .field("share", &self.share)
            .field("key_auth", &"[REDACTED]")
            .field("grant", &self.grant)
            .field("session", &self.session)
            .field("owner", &self.owner)
            .field("owner_display", &self.owner_display)
            .field("title", &self.title)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Durable metadata for an outbox entry (recipient for receipt ownership checks + receipt flag).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxMeta {
    pub to: DeviceAddr,
    pub requires_receipt: bool,
    pub expires_at: Timestamp,
}

/// Durable outbound ticket metadata persisted across daemon restarts so asynchronous replies
/// still ring and populate the asker's original session endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredOutboundTicket {
    pub thread: ThreadId,
    pub peer: DeviceAddr,
    pub grant: GrantId,
    pub session: Option<SharedSessionId>,
    pub endpoint: Option<EndpointId>,
    pub intent: Intent,
    pub created_at: Timestamp,
}

/// Web-originated widening request awaiting a local human click (Law L8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingSetting {
    WidenMode {
        session: SharedSessionId,
        mode: AnsweringMode,
    },
    AllowIntent {
        session: SharedSessionId,
        intent: Intent,
    },
    /// Turn ON the account-wide "Actions from my other computers" default.
    EnableOwnComputerActions,
    /// Widen one session's action policy override.
    SetSessionActionPolicy {
        session: SharedSessionId,
        policy: Option<agentchat_protocol::ActionPolicy>,
    },
}

/// Content-free activity record (pilot comparison metrics + owner alerts).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityRecord {
    pub kind: ActivityEventKind,
    pub summary: String,
    pub mode: Option<AnsweringMode>,
    pub redactions: u32,
    pub at: Timestamp,
}

/// In-flight automatic answer job (cancelled on mode narrowing / revocation).
#[derive(Clone, Debug)]
pub struct AnswerJob {
    pub session: SharedSessionId,
    pub mode: AnsweringMode,
    pub generation: u32,
    pub token: CancellationToken,
}

#[derive(Debug, Default)]
pub struct State {
    pub paused: bool,
    pub tickets: BTreeMap<TaskId, Ticket>,
    pub holds: BTreeMap<HoldId, HoldEntry>,
    pub inbox: Vec<InboxEntry>,
    pub leases: BTreeMap<EndpointId, TaintedTurnLease>,
    pub owner_shares: BTreeMap<ShareId, OwnerShare>,
    pub redeems: BTreeMap<ShareId, PendingRedeem>,
    pub session_grants: BTreeMap<SharedSessionId, BTreeSet<GrantId>>,
    pub session_shares: BTreeMap<SharedSessionId, BTreeSet<ShareId>>,
    pub revoked_received: BTreeSet<GrantId>,
    pub jobs: BTreeMap<TaskId, AnswerJob>,
    pub rate: BTreeMap<GrantId, VecDeque<Timestamp>>,
    pub grant_auto_turns: BTreeMap<GrantId, VecDeque<Timestamp>>,
    pub thread_auto_turns: BTreeMap<(GrantId, ThreadId), u32>,
    pub thread_auto_turns_order: VecDeque<(GrantId, ThreadId)>,
    pub repeats: BTreeMap<GrantId, ([u8; 32], u32)>,
    pub creating_sessions: BTreeSet<SharedSessionId>,
    pub dirty_session_modes: BTreeMap<SharedSessionId, AnsweringMode>,
    pub pending_server_stops: BTreeSet<SharedSessionId>,
    pub settings: BTreeMap<String, PendingSetting>,
    pub activity: VecDeque<ActivityRecord>,
    pub popup_tokens: BTreeSet<String>,
    pub hold_popup_tokens: BTreeMap<HoldId, String>,
    pub outbox_meta: BTreeMap<EnvelopeId, OutboxMeta>,
    pub outbound_tickets: BTreeMap<TaskId, StoredOutboundTicket>,
    pub login_poll_cancel: Option<CancellationToken>,
    pub quiet_notes: u32,
    pub tampered_holds: u32,
    pub server_url: Option<String>,
    pub connection: Option<ConnectionState>,
    /// AUTO-LIVE-001: proof-of-hook heartbeats (process-attested entries persisted encrypted across restarts).
    pub hooks: BTreeMap<EndpointId, crate::live::HookProof>,
    /// Persisted process anchors (`EndpointId -> ProcessRef`) for auto-closing shares when the
    /// owning local agent harness process exits.
    pub session_anchors: BTreeMap<EndpointId, agentchat_connector_api::ProcessRef>,
    /// Live local MCP IPC connections currently attached per bound endpoint (prevents reaping a
    /// session while a live MCP client connection is open).
    pub active_endpoint_conns: BTreeMap<EndpointId, BTreeSet<ConnId>>,
    /// Active `mcp.wait` waiters currently parked per endpoint.
    pub active_endpoint_waiters: BTreeMap<EndpointId, usize>,
    /// AUTO-LIVE-001: active confined live turns per endpoint.
    pub turns: BTreeMap<EndpointId, crate::live::ConfinedTurn>,
    /// AUTO-LIVE-001: pending action escalations (Wait-or-Park decision cards).
    pub action_holds: BTreeMap<HoldId, crate::live::ActionHold>,
    /// AUTO-LIVE-001: per-thread human turn budgets and turns used (both directions).
    pub thread_budgets: BTreeMap<ThreadId, u16>,
    pub thread_turns_used: BTreeMap<ThreadId, u16>,
    /// Account-wide "Actions from my other computers" (locally authoritative, OFF by default).
    pub allow_own_computer_actions: bool,
    /// Opt-in 1b setting: restrict peer-turn file reads strictly to the active workspace
    /// (`false` by default = 1a, allowing non-fenced external reads under harness permissions).
    pub restrict_reads_to_workspace: bool,
    /// Cleared live deliveries awaiting reply (for `NoAnswer` escalation and wake doorbells).
    pub live_deliveries: BTreeMap<TaskId, Cleared<InboundDelivery>>,
    /// Shares opened by `connect` from an agent session, paired as soon as `ShareAccept` lands.
    pub pending_pairs: BTreeMap<ShareId, EndpointId>,
    /// Locally confirmed own computers bound to Ed25519 signing keys (Law L8).
    pub own_devices: BTreeMap<DeviceId, OwnDeviceConfirmation>,
    /// Active zero-server same-PC local pairs keyed by `grant_b_to_a`.
    pub local_pairs: BTreeMap<GrantId, LocalPair>,
    /// Active two-`TaskId` loopback bridges keyed by receiver inbound `TaskId`.
    pub local_task_bridges: BTreeMap<TaskId, LocalTaskBridge>,
}

/// Shared engine internals (all ports are injected; zero concrete adapters, Law L4).
pub struct Inner {
    pub cfg: DaemonConfig,
    pub platform: DaemonPlatform,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub store: Arc<dyn Store>,
    pub link: Arc<dyn Link>,
    pub directory: Arc<dyn Directory>,
    pub endpoints: Arc<dyn Endpoints>,
    pub answerers: Vec<Arc<dyn Answerer>>,
    pub identity: LocalIdentity,
    pub scanner: Scanner,
    pub ids: IdGen,
    pub state: Mutex<State>,
    pub secrets_lock: AsyncMutex<()>,
    pub pair_lock: AsyncMutex<()>,
    pub views: ViewHost,
    pub answer_slots: Arc<Semaphore>,
    pub progress: Notify,
    pub tasks: TaskTracker,
    pub shutdown: CancellationToken,
    pub local_loopback_tx: mpsc::UnboundedSender<LoopbackEnvelope>,
    pub local_loopback_rx: Mutex<Option<mpsc::UnboundedReceiver<LoopbackEnvelope>>>,
}

impl core::fmt::Debug for Inner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EngineInner")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// The headless, ports-only daemon engine.
#[derive(Clone, Debug)]
pub struct Engine {
    pub(crate) inner: Arc<Inner>,
}

impl Engine {
    /// Builds an engine from injected ports and a loaded identity.
    #[must_use]
    pub fn new(parts: DaemonParts, cfg: DaemonConfig, identity: LocalIdentity) -> Self {
        let ids = IdGen::new(Arc::clone(&parts.clock), Arc::clone(&parts.entropy));
        let secrets: Vec<agentchat_scanner::LocalSecret<'_>> = cfg
            .local_secrets
            .iter()
            .map(|s| agentchat_scanner::LocalSecret {
                label: s.label.as_str(),
                value: s.value.as_slice(),
            })
            .collect();
        let deny_globs = crate::HARD_DENIED_GLOBS
            .iter()
            .map(|g| (*g).to_string())
            .collect();
        let scanner = Scanner::new(
            Scanner::default_rules_toml(),
            &secrets,
            PathPolicy {
                shared_roots: Vec::new(),
                deny_globs,
            },
            identity.scanner_salt,
        )
        .or_else(|_| {
            Scanner::with_default_rules(&secrets, PathPolicy::default(), identity.scanner_salt)
        })
        .unwrap_or_else(|_| unreachable!("built-in rules with empty path policy always build"));
        let views = ViewHost::new(cfg.brand, *identity.view_key);
        let slots = usize::from(cfg.limits.answer_concurrency.max(1));
        let state = State {
            server_url: cfg.server_url.clone(),
            ..State::default()
        };
        let (local_loopback_tx, local_loopback_rx) = mpsc::unbounded_channel();
        Self {
            inner: Arc::new(Inner {
                platform: parts.platform,
                clock: parts.clock,
                entropy: parts.entropy,
                store: parts.store,
                link: parts.link,
                directory: parts.directory,
                endpoints: parts.endpoints,
                answerers: parts.answerers,
                identity,
                scanner,
                ids,
                state: Mutex::new(state),
                secrets_lock: AsyncMutex::new(()),
                pair_lock: AsyncMutex::new(()),
                views,
                answer_slots: Arc::new(Semaphore::new(slots)),
                progress: Notify::new(),
                tasks: TaskTracker::new(),
                shutdown: CancellationToken::new(),
                local_loopback_tx,
                local_loopback_rx: Mutex::new(Some(local_loopback_rx)),
                cfg,
            }),
        }
    }

    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn now(&self) -> Timestamp {
        self.inner.clock.now()
    }

    pub(crate) fn limits(&self) -> &Limits {
        &self.inner.cfg.limits
    }

    /// This device's address (live-updated on enrollment without restart).
    #[must_use]
    pub fn me(&self) -> DeviceAddr {
        self.inner.identity.me()
    }

    /// This device's display name (live-updated on enrollment without restart).
    #[must_use]
    pub fn display_name(&self) -> String {
        self.inner.identity.display_name()
    }

    /// Whether this device is currently enrolled with a team server.
    #[must_use]
    pub fn is_enrolled(&self) -> bool {
        self.inner.identity.is_enrolled()
    }

    /// Snapshot of this device's active + retained KEM key bundle.
    #[must_use]
    pub fn keys_snapshot(&self) -> DeviceKeys {
        self.inner.identity.keys_snapshot()
    }

    /// This device's public keys (published to the directory and pinned by peers).
    #[must_use]
    pub fn public_keys(&self) -> DevicePublicKeys {
        self.inner.identity.public_keys()
    }

    /// The presenter-backed view host (snapshots + revision broadcast).
    #[must_use]
    pub fn views(&self) -> &ViewHost {
        &self.inner.views
    }

    /// Wakes every waiter (tickets, shares) after any state transition.
    pub(crate) fn bump(&self) {
        self.inner.progress.notify_waiters();
    }

    /// Waits until `check` returns `Some`, or `timeout_ms` elapses (returns the last `check`).
    pub(crate) async fn wait_until<T>(
        &self,
        timeout_ms: u64,
        mut check: impl FnMut(&Self) -> Option<T>,
    ) -> Option<T> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        loop {
            let notified = self.inner.progress.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(v) = check(self) {
                return Some(v);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return check(self);
            }
        }
    }

    pub(crate) fn record_activity(
        &self,
        kind: ActivityEventKind,
        summary: impl Into<String>,
        mode: Option<AnsweringMode>,
        redactions: u32,
        peer: Option<&DeviceAddr>,
        session: Option<&SharedSessionId>,
    ) {
        let at = self.now();
        let summary = summary.into();
        {
            let mut st = self.state();
            st.activity.push_front(ActivityRecord {
                kind,
                summary: summary.clone(),
                mode,
                redactions,
                at,
            });
            st.activity.truncate(MAX_ACTIVITY);
        }
        self.inner
            .views
            .emit(&DomainEvent::ActivityRecorded(ActivityItem {
                summary,
                peer_display: None,
                mode,
                redactions,
                at,
            }));
        // Content-free metadata only (kind/enums/counters), best effort.
        let event = agentchat_server_contract::ActivityEventDto {
            kind,
            peer: peer.map(|p| p.participant.clone()),
            shared_session: session.cloned(),
            answering_mode: mode,
            outcome: activity_outcome_token(kind).to_string(),
            redactions,
            duration_ms: 0,
            at,
        };
        let directory = Arc::clone(&self.inner.directory);
        self.inner.tasks.spawn(async move {
            let _ = directory.post_activity_meta(&event).await;
        });
    }

    /// Records a content-free local activity item for desktop views and toast notifications
    /// without posting a duplicate server analytics event.
    pub(crate) fn record_local_activity(
        &self,
        summary: impl Into<String>,
        peer_display: Option<String>,
        mode: Option<AnsweringMode>,
        redactions: u32,
    ) {
        let at = self.now();
        self.inner
            .views
            .emit(&DomainEvent::ActivityRecorded(ActivityItem {
                summary: summary.into(),
                peer_display,
                mode,
                redactions,
                at,
            }));
    }

    /// Recent activity (newest first).
    #[must_use]
    pub fn activity(&self) -> Vec<ActivityRecord> {
        self.state().activity.iter().cloned().collect()
    }

    /// Snapshot of a ticket.
    #[must_use]
    pub fn ticket(&self, task: &TaskId) -> Option<Ticket> {
        self.state().tickets.get(task).cloned()
    }

    /// Pending holds: `(id, display reason, card)`.
    #[must_use]
    pub fn pending_holds(&self) -> Vec<(HoldId, HoldReason, ApprovalCard)> {
        self.state()
            .holds
            .iter()
            .map(|(id, h)| (id.clone(), h.display_reason, h.card.clone()))
            .collect()
    }

    /// Active tainted-turn lease for an endpoint (expired leases are pruned).
    #[must_use]
    pub fn active_lease(&self, endpoint: &EndpointId) -> Option<TaintedTurnLease> {
        let now = self.now();
        let mut st = self.state();
        if let Some(lease) = st.leases.get(endpoint)
            && (lease.expires_at <= now || lease.turns_left == 0)
        {
            st.leases.remove(endpoint);
        }
        st.leases.get(endpoint).cloned()
    }

    /// Number of quiet notes emitted (Mode 2 side-helper answers).
    #[must_use]
    pub fn quiet_notes_emitted(&self) -> u32 {
        self.state().quiet_notes
    }

    /// Pending web setting requests awaiting a local click.
    #[must_use]
    pub fn pending_settings(&self) -> Vec<(String, PendingSetting)> {
        self.state()
            .settings
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// `daemon.status` payload.
    pub async fn status(&self) -> DaemonStatusResult {
        let sessions = self
            .inner
            .store
            .list_shared_sessions()
            .await
            .unwrap_or_default();
        let link_online = self.inner.link.is_connected().await;
        let st = self.state();
        let connected = match st.connection {
            Some(ConnectionState::Disconnected) => false,
            Some(_) => true,
            None => link_online,
        };
        DaemonStatusResult {
            running: !self.inner.shutdown.is_cancelled(),
            connected,
            server_url: st.server_url.clone(),
            active_sessions: u32::try_from(sessions.iter().filter(|s| !s.stopped).count())
                .unwrap_or(u32::MAX),
            pending_holds: u32::try_from(st.holds.len()).unwrap_or(u32::MAX),
            paused: st.paused,
        }
    }

    /// Pause / resume automatic handling (paused requests are held, G5).
    pub fn set_paused(&self, paused: bool) {
        self.state().paused = paused;
        self.inner
            .views
            .emit(&DomainEvent::PausedChanged { paused });
    }

    /// Issues a one-time popup token (the shell embeds it when launching an approval popup).
    #[must_use]
    pub fn issue_popup_token(&self) -> String {
        let token = crate::rng::to_hex(&self.inner.ids.bytes32());
        self.state().popup_tokens.insert(token.clone());
        token
    }

    pub(crate) fn consume_popup_token(&self, token: &str) -> bool {
        let mut st = self.state();
        let ok = st.popup_tokens.remove(token);
        if ok {
            st.hold_popup_tokens.retain(|_, v| v != token);
        }
        ok
    }

    fn popup_token_path(&self, hold: &HoldId) -> std::path::PathBuf {
        self.inner
            .platform
            .paths
            .runtime_dir()
            .join("popups")
            .join(format!("{hold}.token"))
    }

    /// Mints and atomically writes (`0600` in a `0700` dir) a single-use popup token for `hold`
    /// so explicit desktop `Review…` popups authenticate as `ClientKind::Popup` without a 6-digit
    /// code prompt. No-ops when no private-file writer is configured.
    pub(crate) fn write_hold_popup_token(&self, hold: &HoldId) {
        let Some(writer) = &self.inner.cfg.write_private_file else {
            return;
        };
        let token = crate::rng::to_hex(&self.inner.ids.bytes32());
        let path = self.popup_token_path(hold);
        if let Err(err) = writer(&path, format!("{token}\n").as_bytes()) {
            tracing::warn!(
                target: "agentchat::holds",
                %hold,
                %err,
                "could not write one-time popup token file"
            );
            return;
        }
        let mut st = self.state();
        if let Some(prev) = st.hold_popup_tokens.insert(hold.clone(), token.clone()) {
            st.popup_tokens.remove(&prev);
        }
        st.popup_tokens.insert(token);
    }

    /// Revokes any unused popup token for `hold` and removes its runtime file.
    pub(crate) fn clear_hold_popup_token(&self, hold: &HoldId) {
        let prev = {
            let mut st = self.state();
            let prev = st.hold_popup_tokens.remove(hold);
            if let Some(tok) = &prev {
                st.popup_tokens.remove(tok);
            }
            prev
        };
        if prev.is_some() || self.inner.cfg.write_private_file.is_some() {
            let _ = std::fs::remove_file(self.popup_token_path(hold));
        }
    }

    /// Rebuilds the Sessions rows from the store + live endpoints.
    pub async fn refresh_sessions_view(&self) {
        let endpoints = self.inner.endpoints.list().await;
        let shared = self
            .inner
            .store
            .list_shared_sessions()
            .await
            .unwrap_or_default();
        let grants = self.active_grants_by_session().await;
        let received = self
            .inner
            .store
            .list_received_shares()
            .await
            .unwrap_or_default();
        let revoked = self.state().revoked_received.clone();
        // Plain-English connected peers per local session ("Fitz · office-pc").
        let mut peers: BTreeMap<SharedSessionId, Vec<String>> = BTreeMap::new();
        for (session, ids) in &grants {
            for id in ids {
                let Ok(Some(g)) = self.inner.store.grant(id).await else {
                    continue;
                };
                for device in &g.grantee_devices {
                    let (display, _) = self.peer_display(device).await;
                    let device_name = received
                        .iter()
                        .find(|r| &r.grant == id && &r.owner == device && !revoked.contains(id))
                        .map(|r| r.peer_device_name.clone())
                        .filter(|d| !d.is_empty());
                    let label = match device_name {
                        Some(d) => {
                            format!("{display} · {}", sanitize_label(&d, MAX_LABEL_CHARS, ""))
                        }
                        None => display,
                    };
                    let list = peers.entry(session.clone()).or_default();
                    if !list.contains(&label) {
                        list.push(label);
                    }
                }
            }
        }
        let rows = endpoints
            .iter()
            .map(|ep| {
                let share = shared.iter().find(|s| s.endpoint == ep.id && !s.stopped);
                SessionRow {
                    key: ep.id.0.clone(),
                    title: ep.title.clone(),
                    runs_in: ep.runs_in.clone(),
                    shared: share.map(|s| SharedState {
                        session: s.id.clone(),
                        mode: s.mode,
                        share_url: None,
                        active_grants: u32::try_from(grants.get(&s.id).map_or(0, BTreeSet::len))
                            .unwrap_or(u32::MAX),
                        action_policy: s.action_policy,
                        effective_action_policy: self.effective_action_policy(s),
                        connected_peers: peers.get(&s.id).cloned().unwrap_or_default(),
                        is_grantee: s.is_grantee,
                    }),
                    wakes_by_itself: ep.wakes_by_itself,
                }
            })
            .collect();
        self.inner.views.emit(&DomainEvent::SessionsUpdated(rows));
    }

    /// Non-transactional host wake with a durable ring ledger (crash boundary 4): writes
    /// `dispatching` BEFORE calling the connector and NEVER retries an uncertain wake.
    pub(crate) async fn ring_with_ledger(
        &self,
        task: &TaskId,
        endpoint: &EndpointId,
        doorbell: Cleared<Doorbell>,
    ) -> Result<DeliveryOutcome, EngineError> {
        let attempt = self
            .inner
            .store
            .begin_ring_attempt(task, endpoint, self.now())
            .await?;
        let outcome = self
            .inner
            .endpoints
            .ring(endpoint, doorbell, RingMode::IdleOrQueue)
            .await;
        let (status, outcome) = match outcome {
            Ok(DeliveryOutcome::Delivered { native_turn }) => (
                RingAttemptStatus::Delivered,
                DeliveryOutcome::Delivered { native_turn },
            ),
            Ok(DeliveryOutcome::Queued) => (RingAttemptStatus::Queued, DeliveryOutcome::Queued),
            Ok(DeliveryOutcome::Refused { state }) => (
                RingAttemptStatus::Refused,
                DeliveryOutcome::Refused { state },
            ),
            Ok(DeliveryOutcome::Uncertain)
            | Err(agentchat_connector_api::ConnectorError::Timeout) => {
                (RingAttemptStatus::Uncertain, DeliveryOutcome::Uncertain)
            }
            Err(_) => (
                RingAttemptStatus::Refused,
                DeliveryOutcome::Refused {
                    state: agentchat_connector_api::SessionState::Unknown,
                },
            ),
        };
        self.inner
            .store
            .finish_ring_attempt(&attempt, status)
            .await?;
        if status == RingAttemptStatus::Uncertain {
            self.mark_delivery_uncertain(task).await;
        }
        Ok(outcome)
    }

    pub(crate) async fn mark_delivery_uncertain(&self, task: &TaskId) {
        let existing_reply = self
            .state()
            .tickets
            .get(task)
            .and_then(|t| t.reply_text.clone());
        let _ = self
            .inner
            .store
            .task_set(
                task,
                TaskState::DeliveryUncertain,
                None,
                existing_reply.as_deref(),
            )
            .await;
        if let Some(t) = self.state().tickets.get_mut(task) {
            t.state = TaskState::DeliveryUncertain;
        }
        self.record_activity(
            ActivityEventKind::BlockedByPolicy,
            "Couldn't confirm that a session was woken. Check it before retrying.",
            None,
            0,
            None,
            None,
        );
        self.bump();
    }

    /// `true` iff `endpoint` has at least one unstopped owner share OR at least one open outbound
    /// ticket waiting for a reply.
    pub async fn has_active_interest(&self, endpoint: &EndpointId) -> bool {
        let has_open_outbound = self.state().tickets.values().any(|t| {
            t.direction == Direction::Outbound
                && t.is_open()
                && t.endpoint.as_ref() == Some(endpoint)
        });
        if has_open_outbound {
            return true;
        }
        self.inner
            .store
            .list_shared_sessions()
            .await
            .unwrap_or_default()
            .iter()
            .any(|s| s.endpoint == *endpoint && !s.stopped)
    }

    /// Current daemon-truthful wake path for `endpoint`.
    pub async fn endpoint_wake_path(&self, endpoint: Option<&EndpointId>) -> WakePath {
        match endpoint {
            Some(ep) => self.inner.endpoints.wake_path(ep).await,
            None => WakePath::NextTurn,
        }
    }

    pub(crate) fn next_delivery_id(&self) -> DeliveryId {
        let bytes = self.inner.ids.bytes32();
        DeliveryId(format!("dl_{}", crate::rng::to_hex(&bytes[..12])))
    }

    pub(crate) fn set_ticket_state(
        &self,
        task: &TaskId,
        state: TaskState,
        reason: Option<ReasonCode>,
    ) {
        if let Some(t) = self.state().tickets.get_mut(task) {
            t.state = state;
            t.reason = reason;
        }
        self.bump();
    }

    pub(crate) async fn session_record(
        &self,
        id: &SharedSessionId,
    ) -> Result<SharedSessionRecord, EngineError> {
        self.inner
            .store
            .get_shared_session(id)
            .await?
            .ok_or_else(|| EngineError::NotFound(format!("shared session {id}")))
    }

    pub(crate) async fn peer_display(&self, addr: &DeviceAddr) -> (String, bool) {
        let (display, verified, _) = self.peer_trust_label(addr).await;
        (display, verified)
    }

    pub(crate) async fn peer_trust_label(&self, addr: &DeviceAddr) -> (String, bool, &'static str) {
        match self.inner.store.get_pinned_device(addr).await {
            Ok(Some(p)) => {
                let label = match p.trust {
                    TrustLevel::VerifiedInPerson => "verified_in_person",
                    TrustLevel::VerifiedByLink => "verified_by_link",
                    TrustLevel::DirectoryObserved => "directory_observed",
                    TrustLevel::Unverified => "unverified",
                };
                (
                    sanitize_label(&p.display_name, MAX_LABEL_CHARS, "Unknown sender"),
                    p.trust >= TrustLevel::VerifiedByLink,
                    label,
                )
            }
            _ => ("Unknown sender".to_string(), false, "unverified"),
        }
    }

    /// Publishes an owner note into a shared session's Mode 1/Mode 2 context. Always scanned by
    /// the Outbound DLP Scanner first (PLAN.md §5.3): High/Critical findings are refused; Low
    /// findings are redacted in place.
    pub async fn publish_note(
        &self,
        caller: &Caller,
        session_id: &SharedSessionId,
        title: String,
        body: String,
    ) -> Result<SharedNote, EngineError> {
        let session = self.session_record(session_id).await?;
        if session.stopped {
            return Err(EngineError::Invalid(
                "session is no longer shared".to_string(),
            ));
        }
        if caller.kind == ClientKind::McpShim {
            if caller.endpoint.as_ref() != Some(&session.endpoint) {
                return Err(EngineError::Forbidden(
                    "agents may only publish notes to their own session".to_string(),
                ));
            }
            if self.active_lease(&session.endpoint).is_some() {
                return Err(EngineError::Forbidden(
                    "publish_note is blocked during a tainted turn".to_string(),
                ));
            }
        } else if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "publish_note requires a local human or the session's agent".to_string(),
            ));
        }
        let scan_field = |text: String| -> Result<(String, u32), EngineError> {
            let report = self.inner.scanner.scan(&text);
            match report.worst_severity() {
                None => Ok((text, 0)),
                Some(worst) if worst >= Severity::High => Err(EngineError::HeldForOwner(format!(
                    "note contains a secret ({worst:?}) and was not published"
                ))),
                Some(_) => Ok(self.inner.scanner.redact(&text, &report)),
            }
        };
        let (clean_title, r1) = scan_field(title)?;
        let (clean_body, r2) = scan_field(body)?;
        let redactions = r1.saturating_add(r2);
        let note = SharedNote {
            id: self.inner.ids.note(),
            session: session.id.clone(),
            title: clean_title,
            body: clean_body,
            created_at: self.now(),
        };
        self.inner.store.publish_note(&note).await?;
        if redactions > 0 {
            self.record_activity(
                ActivityEventKind::RedactedOutbound,
                "Redacted a note before publishing it to shared context.",
                None,
                redactions,
                None,
                Some(&session.id),
            );
        }
        Ok(note)
    }

    /// Requests the engine to stop background work.
    pub fn shutdown(&self) {
        self.inner.shutdown.cancel();
        self.inner.tasks.close();
    }

    /// Waits for spawned background tasks (answer jobs, best-effort posts) to finish.
    pub async fn drain(&self) {
        self.inner.tasks.close();
        self.inner.tasks.wait().await;
        self.inner.tasks.reopen();
    }

    /// Tickets snapshot (for status views and tests).
    #[must_use]
    pub fn tickets(&self) -> Vec<Ticket> {
        self.state().tickets.values().cloned().collect()
    }

    // -----------------------------------------------------------------------------------------
    // Encrypted SecretStore persistence helpers for crash-safe engine state
    // -----------------------------------------------------------------------------------------

    pub(crate) async fn put_encrypted_secret<T: Serialize>(
        &self,
        key: &str,
        aad: &[u8],
        value: &T,
    ) -> Result<(), EngineError> {
        let pt = serde_json::to_vec(value)
            .map_err(|e| EngineError::Internal(format!("encode {key}: {e}")))?;
        let (ct, nonce) = seal_at_rest(
            &self.inner.identity.view_key,
            aad,
            &pt,
            &mut EntropyRng(self.inner.entropy.as_ref()),
        )?;
        let mut blob = Vec::with_capacity(24 + ct.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        self.inner
            .platform
            .secrets
            .put(key, &blob)
            .await
            .map_err(|e| EngineError::Unavailable(format!("secret store put {key}: {e}")))
    }

    pub(crate) async fn get_encrypted_secret<T: for<'de> Deserialize<'de>>(
        &self,
        key: &str,
        aad: &[u8],
    ) -> Option<T> {
        let raw = self.inner.platform.secrets.get(key).await.ok()??;
        if raw.len() <= 24 {
            return None;
        }
        let nonce: [u8; 24] = raw[..24].try_into().ok()?;
        let pt = open_at_rest(&self.inner.identity.view_key, aad, &raw[24..], &nonce).ok()?;
        serde_json::from_slice(&pt).ok()
    }

    pub(crate) async fn persist_leases(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let now = self.now();
        let leases: Vec<TaintedTurnLease> = {
            let mut st = self.state();
            st.leases
                .retain(|_, l| l.expires_at > now && l.turns_left > 0);
            st.leases.values().cloned().collect()
        };
        let _ = self
            .put_encrypted_secret(LEASES_SECRET_KEY, b"agentchat/v1/tainted-leases", &leases)
            .await;
    }

    pub(crate) async fn load_leases(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let Some(leases) = self
            .get_encrypted_secret::<Vec<TaintedTurnLease>>(
                LEASES_SECRET_KEY,
                b"agentchat/v1/tainted-leases",
            )
            .await
        else {
            return;
        };
        let now = self.now();
        let mut st = self.state();
        for lease in leases {
            if lease.expires_at > now && lease.turns_left > 0 {
                st.leases.insert(lease.endpoint.clone(), lease);
            }
        }
    }

    pub(crate) async fn persist_rate_state(&self) {
        #[derive(Serialize)]
        struct PersistedRate {
            rate: BTreeMap<GrantId, Vec<Timestamp>>,
            grant_auto_turns: BTreeMap<GrantId, Vec<Timestamp>>,
            repeats: BTreeMap<GrantId, (String, u32)>,
        }
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = {
            let st = self.state();
            PersistedRate {
                rate: st
                    .rate
                    .iter()
                    .map(|(g, q)| (g.clone(), q.iter().copied().collect()))
                    .collect(),
                grant_auto_turns: st
                    .grant_auto_turns
                    .iter()
                    .map(|(g, q)| (g.clone(), q.iter().copied().collect()))
                    .collect(),
                repeats: st
                    .repeats
                    .iter()
                    .map(|(g, (d, n))| (g.clone(), (crate::rng::to_hex(d), *n)))
                    .collect(),
            }
        };
        let _ = self
            .put_encrypted_secret(RATE_STATE_SECRET_KEY, b"agentchat/v1/rate-state", &snapshot)
            .await;
    }

    pub(crate) async fn load_rate_state(&self) {
        #[derive(Deserialize)]
        struct PersistedRate {
            #[serde(default)]
            rate: BTreeMap<GrantId, Vec<Timestamp>>,
            #[serde(default)]
            grant_auto_turns: BTreeMap<GrantId, Vec<Timestamp>>,
            #[serde(default)]
            repeats: BTreeMap<GrantId, (String, u32)>,
        }
        let _guard = self.inner.secrets_lock.lock().await;
        let Some(loaded) = self
            .get_encrypted_secret::<PersistedRate>(
                RATE_STATE_SECRET_KEY,
                b"agentchat/v1/rate-state",
            )
            .await
        else {
            return;
        };
        let now = self.now();
        let window_start = now.saturating_sub_secs(u64::from(self.limits().rate_window_s));
        let mut st = self.state();
        for (grant, ts) in loaded.rate {
            if st.rate.len() >= MAX_TRACKED_GRANTS {
                break;
            }
            let kept: VecDeque<Timestamp> = ts.into_iter().filter(|t| *t >= window_start).collect();
            if !kept.is_empty() {
                st.rate.insert(grant, kept);
            }
        }
        for (grant, ts) in loaded.grant_auto_turns {
            if st.grant_auto_turns.len() >= MAX_TRACKED_GRANTS {
                break;
            }
            let kept: VecDeque<Timestamp> = ts.into_iter().filter(|t| *t >= window_start).collect();
            if !kept.is_empty() {
                st.grant_auto_turns.insert(grant, kept);
            }
        }
        for (grant, (hex_digest, count)) in loaded.repeats {
            if st.repeats.len() >= MAX_TRACKED_GRANTS {
                break;
            }
            if let Some(bytes) = crate::rng::from_hex(&hex_digest)
                && let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice())
            {
                st.repeats.insert(grant, (arr, count));
            }
        }
    }

    pub(crate) async fn persist_outbox_meta(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let now = self.now();
        let snapshot: BTreeMap<EnvelopeId, OutboxMeta> = {
            let mut st = self.state();
            st.outbox_meta.retain(|_, m| m.expires_at > now);
            st.outbox_meta.clone()
        };
        let _ = self
            .put_encrypted_secret(
                OUTBOX_META_SECRET_KEY,
                b"agentchat/v1/outbox-meta",
                &snapshot,
            )
            .await;
    }

    pub(crate) async fn load_outbox_meta(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let Some(loaded) = self
            .get_encrypted_secret::<BTreeMap<EnvelopeId, OutboxMeta>>(
                OUTBOX_META_SECRET_KEY,
                b"agentchat/v1/outbox-meta",
            )
            .await
        else {
            return;
        };
        let now = self.now();
        let mut st = self.state();
        for (id, meta) in loaded {
            if meta.expires_at > now {
                st.outbox_meta.insert(id, meta);
            }
        }
    }

    pub(crate) async fn persist_outbound_tickets(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = self.state().outbound_tickets.clone();
        let _ = self
            .put_encrypted_secret(
                OUTBOUND_TICKETS_SECRET_KEY,
                b"agentchat/v1/outbound-tickets",
                &snapshot,
            )
            .await;
    }

    pub(crate) async fn load_outbound_tickets(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let Some(loaded) = self
            .get_encrypted_secret::<BTreeMap<TaskId, StoredOutboundTicket>>(
                OUTBOUND_TICKETS_SECRET_KEY,
                b"agentchat/v1/outbound-tickets",
            )
            .await
        else {
            return;
        };
        let mut st = self.state();
        for (task, rec) in loaded {
            st.outbound_tickets.insert(task, rec);
        }
    }

    pub(crate) async fn persist_inbox(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot: Vec<InboxEntry> = self.state().inbox.clone();
        let _ = self
            .put_encrypted_secret(
                PENDING_INBOX_ENTRIES_KEY,
                b"agentchat/v1/pending-inbox-entries",
                &snapshot,
            )
            .await;
    }

    pub(crate) async fn load_inbox(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let Some(loaded) = self
            .get_encrypted_secret::<Vec<InboxEntry>>(
                PENDING_INBOX_ENTRIES_KEY,
                b"agentchat/v1/pending-inbox-entries",
            )
            .await
        else {
            return;
        };
        let mut st = self.state();
        for mut entry in loaded {
            entry.lease = None;
            st.inbox.push(entry);
        }
    }

    pub(crate) async fn persist_dirty_session_modes(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = self.state().dirty_session_modes.clone();
        let _ = self
            .put_encrypted_secret(
                DIRTY_SESSION_MODES_KEY,
                b"agentchat/v1/dirty-session-modes",
                &snapshot,
            )
            .await;
    }

    pub(crate) async fn persist_pending_server_stops(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot: Vec<SharedSessionId> =
            self.state().pending_server_stops.iter().cloned().collect();
        let _ = self
            .put_encrypted_secret(
                PENDING_SERVER_STOPS_KEY,
                b"agentchat/v1/pending-server-stops",
                &snapshot,
            )
            .await;
    }

    pub(crate) async fn load_dirty_session_sync(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if let Some(modes) = self
            .get_encrypted_secret::<BTreeMap<SharedSessionId, AnsweringMode>>(
                DIRTY_SESSION_MODES_KEY,
                b"agentchat/v1/dirty-session-modes",
            )
            .await
        {
            let mut st = self.state();
            for (sid, mode) in modes {
                st.dirty_session_modes.insert(sid, mode);
            }
        }
        if let Some(stops) = self
            .get_encrypted_secret::<Vec<SharedSessionId>>(
                PENDING_SERVER_STOPS_KEY,
                b"agentchat/v1/pending-server-stops",
            )
            .await
        {
            let mut st = self.state();
            for sid in stops {
                st.pending_server_stops.insert(sid);
            }
        }
    }

    pub(crate) async fn persist_hold_draft(&self, id: &HoldId, draft: Option<&str>) {
        let _guard = self.inner.secrets_lock.lock().await;
        let mut map = self
            .get_encrypted_secret::<BTreeMap<HoldId, String>>(
                HOLD_DRAFTS_SECRET_KEY,
                b"agentchat/v1/hold-drafts",
            )
            .await
            .unwrap_or_default();
        match draft {
            Some(text) => {
                map.insert(id.clone(), text.to_string());
            }
            None => {
                map.remove(id);
            }
        }
        let _ = self
            .put_encrypted_secret(HOLD_DRAFTS_SECRET_KEY, b"agentchat/v1/hold-drafts", &map)
            .await;
    }

    pub(crate) async fn load_hold_draft(&self, id: &HoldId) -> Option<String> {
        let _guard = self.inner.secrets_lock.lock().await;
        self.get_encrypted_secret::<BTreeMap<HoldId, String>>(
            HOLD_DRAFTS_SECRET_KEY,
            b"agentchat/v1/hold-drafts",
        )
        .await
        .and_then(|mut map| map.remove(id))
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize_label;

    #[test]
    fn sanitize_label_strips_c1_ansi_osc_st_dcs_apc_and_unicode_tags() {
        // 1. Existing ESC CSI + BiDi + CRLF behavior preserved.
        assert_eq!(
            sanitize_label("Evil\u{001B}[31m\u{202E}Name\r\nFakePrompt", 80, "Unknown"),
            "EvilName FakePrompt"
        );
        // 2. Unicode Tag prompt-injection characters (U+E0000..=U+E007F) stripped completely.
        assert_eq!(
            sanitize_label(
                "Alice\u{E0049}\u{E0047}\u{E004E}\u{E004F}\u{E0052}\u{E0045} Bob",
                80,
                "Unknown"
            ),
            "Alice Bob"
        );
        // 3. 8-bit C1 CSI (\u{009B}) and C1 OSC (\u{009D}...\u{009C}) stripped cleanly.
        assert_eq!(
            sanitize_label(
                "Safe\u{009B}31m\u{009D}8;;https://evil.example\u{009C}Name",
                80,
                "Unknown"
            ),
            "SafeName"
        );
        // 4. 7-bit OSC terminated with ST (ESC \) leaks ZERO trailing backslash.
        assert_eq!(
            sanitize_label("One\u{001B}]0;evil-title\u{001B}\\Two", 80, "Unknown"),
            "OneTwo"
        );
        // 5. DCS (ESC P) and APC (ESC _) payloads stripped completely.
        assert_eq!(
            sanitize_label(
                "A\u{001B}Pdcs-payload\u{001B}\\B\u{001B}_apc-payload\u{001B}\\C",
                80,
                "Unknown"
            ),
            "ABC"
        );
    }
}
