//! Engine core: shared state, ports, typed errors, caller identity, and cross-cutting helpers
//! (progress notification, activity log, ring ledger, session view rows).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use agentchat_connector_api::{DeliveryOutcome, RingMode};
use agentchat_crypto::{CryptoError, DeviceKeys, Opened, open_at_rest, seal_at_rest};
use agentchat_ipc_contract::{
    ClientBuildInfo, ClientKind, ConnectedShimSummary, DaemonBuildInfo, DaemonShutdownParams,
    DaemonShutdownResult, DaemonStatusResult, DeliveryId, GuidanceBundle, InboxItem,
    PrepareRestartResult, ShimRestartLevel, WakePath,
};
use agentchat_platform_api::{DaemonPlatform, Pid, RuntimeProfile};
use agentchat_policy::confine::ConfinePhase;
use agentchat_policy::{
    Cleared, Doorbell, HeldRequest, HoldReason, InboundDelivery, InboxItemKind, Limits, PeerOrigin,
};
use agentchat_ports::{
    Answerer, AttachmentVault, BlobStore, Clock, Directory, DirectoryError, EndpointId, Endpoints,
    Entropy, Link, LinkError, RingAttemptStatus, SharedNote, SharedSessionRecord, Store,
    StoreError,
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
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore, broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use zeroize::Zeroizing;

use crate::identity::LocalIdentity;
use crate::local::{LocalPair, LocalTaskBridge, LoopbackEnvelope};
use crate::origin::OriginEvidence;
use crate::rng::{EntropyRng, IdGen};
use crate::view::ViewHost;
use crate::{DaemonConfig, DaemonParts, NamedSecret, SharedScanner};

/// File in `state_dir` mirroring the enrolled/configured server URL (`0600`) so offline CLI
/// commands (`agentchat update`) never silently fall through to public cloud.
pub const SERVER_URL_FILE: &str = "server_url";

/// Tainted-turn lease lifetime after `ApproveLive` (bounded in time and turns).
pub const TAINTED_LEASE_S: u64 = 15 * 60;
/// First shim epoch that suppresses `notifications/tools/list_changed` for Antigravity.
const AGY_LIST_CHANGED_FIX_EPOCH: u32 = 4;
/// Shortest time a peer must leave live-delivered envelopes unreceipted before its capabilities
/// are downgraded. Covers lost fire-and-forget receipts and short relay reconnects.
pub(crate) const LIVE_SILENCE_MIN_S: u64 = 30;
/// Longest a private group message waits for an online host to confirm its capabilities.
pub(crate) const PRIVATE_CAPS_WAIT_MS: u64 = 2_500;
/// Outbox retry base delay.
pub const RETRY_BASE_S: u64 = 5;
/// Outbox retry ceiling.
pub const RETRY_MAX_S: u64 = 600;
/// Maximum activity records kept in memory for doctor/status.
const MAX_ACTIVITY: usize = 500;
/// Activity metadata batch flush threshold (events).
pub(crate) const ACTIVITY_FLUSH_BATCH_SIZE: usize = 25;
/// Per-participant directory device-key cache TTL (10 minutes).
pub(crate) const DEVICE_KEYS_CACHE_TTL_MS: u64 = 10 * 60 * 1_000;
/// Maximum number of grants tracked simultaneously in per-grant rate/repeat/auto-turn maps.
pub const MAX_TRACKED_GRANTS: usize = 1_024;
/// Maximum label length for peer-supplied display names / titles in doorbells & cards.
pub const MAX_LABEL_CHARS: usize = 80;

const LEASES_SECRET_KEY: &str = "agentchat/tainted-leases";
const RATE_STATE_SECRET_KEY: &str = "agentchat/rate-state";
const OUTBOX_META_SECRET_KEY: &str = "agentchat/outbox-meta";
const OUTBOUND_TICKETS_SECRET_KEY: &str = "agentchat/outbound-tickets";
const INBOUND_TICKETS_SECRET_KEY: &str = "agentchat/inbound-tickets";
const LIVE_DELIVERIES_SECRET_KEY: &str = "agentchat/live-deliveries";
const PENDING_INBOX_ENTRIES_KEY: &str = "agentchat/pending-inbox-entries";
const PENDING_INBOX_ENTRIES_AAD: &[u8] = b"agentchat/v1/pending-inbox-entries";
/// Copy of an unread inbox that can never be decoded again, kept instead of being overwritten.
const UNREADABLE_INBOX_ENTRIES_KEY: &str = "agentchat/pending-inbox-entries.unreadable";
/// Maximum number of completed/terminal tickets kept resident in memory before pruning (ES-69).
const MAX_TERMINAL_TICKETS: usize = 512;
/// Age threshold after which terminal tickets with no active references are evicted from memory.
const TERMINAL_TICKET_RETENTION_S: u64 = 3_600;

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
/// BiDi override characters, zero-width formatters, invisible Unicode Tag characters
/// (`U+E0000..=U+E007F`), Private Use Area, and noncharacters from peer labels while
/// preserving `<`, `>`, emojis, Unicode, and punctuation for human display views and
/// stored/wire room titles. LLM wake prompts and framed banners must still pass through
/// Ring-0 [`agentchat_policy::SafeLabel`].
#[must_use]
pub fn sanitize_label(raw: &str, max_chars: usize, fallback: &str) -> String {
    agentchat_policy::sanitize_display_label(raw, max_chars, fallback)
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
    /// Optional capabilities negotiated in `HelloParams.client_build`.
    pub capabilities: BTreeSet<String>,
}

impl Caller {
    /// A local human surface (tray, notification action, popup, external view).
    #[must_use]
    pub fn human(kind: ClientKind) -> Self {
        Self {
            kind,
            tty: false,
            endpoint: None,
            capabilities: BTreeSet::new(),
        }
    }

    /// An MCP shim bound to a calling session.
    #[must_use]
    pub fn mcp(endpoint: EndpointId) -> Self {
        Self {
            kind: ClientKind::McpShim,
            tty: false,
            endpoint: Some(endpoint),
            capabilities: BTreeSet::new(),
        }
    }

    /// `true` iff the caller negotiated capability `cap` during `daemon.hello`.
    #[must_use]
    pub fn has_capability(&self, cap: &str) -> bool {
        self.capabilities.contains(cap)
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
    /// Number of in-flight `ask(wait_s)` or ticket-scoped `mcp.wait` waiters.
    pub waiting: u32,
    /// Number of content-capable waiters (`ask(wait_s)` or `mcp.wait(ToolResult)`); only these
    /// suppress doorbell ringing on reply arrival (ES-36).
    pub content_waiters: u32,
    /// Owner explicitly approved a live-session turn for this ticket.
    pub live_approved: bool,
    /// Group-chat metadata (`T-12`, `T-26`).
    pub room: crate::room::RoomTicketMeta,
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

    /// Whether an inbound ticket can still be resumed and replied to after content pull
    /// (includes `DeliveryUncertain` when the wake was uncertain but content remained unread).
    #[must_use]
    pub const fn can_resume_inbound(&self) -> bool {
        matches!(self.direction, Direction::Inbound)
            && (self.is_open() || matches!(self.state, TaskState::DeliveryUncertain))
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
    /// `true` for optional group posts stored under non-live modes (`SharedContextOnly` /
    /// `ReadOnlySideHelper`): visible ONLY to interactive human TTY peeks, NEVER returned to
    /// `McpShim` or non-TTY CLI even with `include_notes: true` (`T-04`, Invariant I3).
    #[serde(default)]
    pub human_only: bool,
    /// `true` iff this live-eligible catch-up digest arrived before hook proof returned and must
    /// stay invisible to agents until `guard_status(ep) == GuardStatus::Enforced` (`F-16`, I3).
    #[serde(default)]
    pub awaiting_hook_proof: bool,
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
    /// `true` iff the local owner explicitly approved this request via `approve_live` (`T-04`).
    #[serde(default)]
    pub owner_approved: bool,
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
    /// Target shared session ID for rebuilding inbound `st.tickets` across daemon restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SharedSessionId>,
    /// Wire sequence number for rebuilding inbound `st.tickets` across daemon restarts.
    #[serde(default)]
    pub seq: u32,
    /// `true` iff this group-chat entry is reply-optional (`Cooling`, zero Stop nudge / NoAnswer).
    #[serde(default)]
    pub reply_optional: bool,
    /// `true` iff this entry is a quiet ride-along (stored in order without ringing until next wake).
    #[serde(default)]
    pub quiet_ride_along: bool,
    /// Canonical host `SharedSessionId` when this entry belongs to a group chat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_session: Option<SharedSessionId>,
    /// Host device address when this entry belongs to a group chat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_host: Option<DeviceAddr>,
    /// Set ONLY on private 1-member group entries, whose `room_session` and `room_host` stay
    /// `None` (ICR ROOM-PRIVATE-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_room: Option<crate::room::PrivateRoomRef>,
    /// Source wire `EnvelopeId` for crash-replay host-inbox deduplication (`T-12`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_envelope_id: Option<EnvelopeId>,
    /// `true` iff `live_capability == Some(ReadOnly)` came from an explicit session/repo clamp
    /// rather than v0.133's automatic room `ReadOnly` default (`AC134-13`).
    #[serde(default)]
    pub explicit_read_only_clamp: bool,
    /// Bounded redelivery counter for unacknowledged directed deliveries returned to inbox (`AC134-21`).
    #[serde(default)]
    pub requeue_count: u8,
}

impl InboxEntry {
    /// `(room host, room session)` of a public OR private group entry.
    #[must_use]
    pub(crate) fn room_ref(&self) -> Option<(Option<&DeviceAddr>, &SharedSessionId)> {
        crate::room::model::room_ref(
            self.room_host.as_ref(),
            self.room_session.as_ref(),
            self.private_room.as_ref(),
        )
    }

    /// `true` for any public or private group-chat entry.
    #[must_use]
    pub(crate) fn is_room(&self) -> bool {
        self.room_ref().is_some()
    }
}

/// Durable pending terminal status for unanswered live turns / legacy NoAnswer cleanup (`AC134-07`, `AC134-14`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTerminalClose {
    pub ticket: TaskId,
    pub wire_task: TaskId,
    pub peer: DeviceAddr,
    pub grant: GrantId,
    pub thread: ThreadId,
    pub seq: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<SharedSessionId>,
    pub state: TaskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<ReasonCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_directed_room: Option<SharedSessionId>,
}

/// Durable encrypted sealed envelope waiting for initial hook proof on a live session (`AC134-16`, `F4`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingHookProofEntry {
    pub task: TaskId,
    pub endpoint: EndpointId,
    pub session: SharedSessionId,
    pub sealed: agentchat_protocol::SealedEnvelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_evidence: Option<OriginEvidence>,
    pub received_at: Timestamp,
    pub expires_at: Timestamp,
}

/// Live connected `agentchat-mcp` process tracked for kernel-attested staleness reporting
/// (Invariant U7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectedShimRecord {
    pub peer_pid: Option<Pid>,
    pub endpoint: Option<EndpointId>,
    pub harness: Option<String>,
    pub client_build: Option<ClientBuildInfo>,
    pub started_at_ms: Option<u64>,
    pub exe_path: Option<String>,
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
    /// `true` iff this untargeted share activates sticky group mode when 2+ guests connect.
    pub group: bool,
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
            .field("group", &self.group)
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
    /// Grantee's public key bundle sent in `ShareRedeem` (survives local KEM rotation).
    pub grantee_keys: Option<DevicePublicKeys>,
    pub owner_display: String,
    pub title: String,
    pub expires_at: Timestamp,
    /// Calling local agent endpoint when opened via `mcp.connect` (`None` for CLI `share.open`).
    pub local_endpoint: Option<EndpointId>,
    /// `true` iff the decrypted `ShareDescriptor` declared this link group-capable (`T-01`).
    pub group: bool,
    /// `true` when opened via `connect_share` with a local endpoint so a daemon restart before
    /// `ShareAccept` automatically restores `pending_pairs` and finishes pairing (`ASTRA-07`).
    pub pair_on_accept: bool,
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

/// Detailed wake-ring outcome distinguishing coalesced suppression from a real connector outcome (`F-10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RingLedgerOutcome {
    Outcome(DeliveryOutcome),
    Coalesced,
    /// Suppressed: the endpoint runs a human turn and the request opens after it (ICR
    /// HUMAN-TURN-DEFER-001). Nothing was recorded, so the later wake is not a retry.
    DeferredForHumanTurn,
}

/// Durable metadata for an outbox entry (recipient for receipt ownership checks + receipt flag + optional request task).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxMeta {
    pub to: DeviceAddr,
    pub requires_receipt: bool,
    pub expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<TaskId>,
    /// `true` iff this outbox envelope carries a teardown/ack control payload (`GrantRevoked`,
    /// `SessionDisconnect`, `Receipt`) that must still transmit after grant revocation (`T-02`, `F-02`).
    /// Content-bearing controls (`RoomHistoryReplay`, `RoomState`) set `is_control = false`.
    /// Pre-patch persisted records default to `false` (fail-closed on grant revocation).
    #[serde(default)]
    pub is_control: bool,
    /// Canonical host `SharedSessionId` for room-scoped outbox envelopes (`RoomHistoryReplay`,
    /// `RoomState`) so member removal drops queued retries even without grant revocation (`F-02`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_session: Option<SharedSessionId>,
    /// Effective TTL (seconds) sealed into the envelope header (`F-05` live-silence downgrade).
    #[serde(default)]
    pub sealed_ttl_s: u32,
    /// Count of `Disposition::DeliveredLive` transmissions for a `>72h` envelope that have not
    /// been receipted (detects rolled-back `v0.132` peers without affecting offline `Queued` peers).
    #[serde(default)]
    pub live_unreceipted_attempts: u8,
    /// First `DeliveredLive` transmission counted in `live_unreceipted_attempts`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_live_at: Option<Timestamp>,
    /// This envelope already triggered its one live-silence downgrade.
    #[serde(default)]
    pub live_downgraded: bool,
    /// `true` iff every peer that processes this envelope also receipts it, so silence means
    /// something. Peers may drop other controls (for example a rate-limited
    /// `RoomHistoryRequest`) without a receipt. Entries saved before this field never count.
    #[serde(default)]
    pub silence_eligible: bool,
}

/// Durable inbound ticket metadata for unread queued auto-live and owner-approved live requests
/// so `mcp.reply` and confinement survive daemon restarts before first inbox read (ES-05).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredInboundTicket {
    pub thread: ThreadId,
    pub peer: DeviceAddr,
    pub grant: GrantId,
    pub session: Option<SharedSessionId>,
    pub endpoint: Option<EndpointId>,
    pub intent: Intent,
    pub seq: u32,
    pub created_at: Timestamp,
    pub live_approved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_evidence: Option<OriginEvidence>,
    #[serde(flatten, default)]
    pub room: crate::room::RoomTicketMeta,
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
    /// Persisted display label of the answering member (preserves guest reply attribution across restart, `T-24`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_from: Option<String>,
    #[serde(flatten, default)]
    pub room: crate::room::RoomTicketMeta,
}

/// One persisted outbound ticket together with the group member it was addressed to.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredOutboundRow {
    #[serde(flatten)]
    ticket: StoredOutboundTicket,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    directed_session: Option<SharedSessionId>,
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

/// In-flight automatic answer job (cancelled on mode narrowing / grant or session revocation).
#[derive(Clone, Debug)]
pub struct AnswerJob {
    pub session: SharedSessionId,
    pub grant: GrantId,
    pub peer: DeviceAddr,
    pub mode: AnsweringMode,
    pub generation: u32,
    pub owner_released: bool,
    pub token: CancellationToken,
}

/// Grantee-side per-grant backoff ledger for reconnect `SessionConnect` / `RoomHistoryRequest`
/// probes (`attempts` capped at 5 before server grant reconciliation & local retirement).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantProbeLedgerEntry {
    pub attempts: u8,
    pub next_allowed_at: Timestamp,
}

#[derive(Debug, Default)]
pub struct State {
    pub paused: bool,
    pub tickets: BTreeMap<TaskId, Ticket>,
    pub holds: BTreeMap<HoldId, HoldEntry>,
    pub inbox: Vec<InboxEntry>,
    /// Persisted unread entries that could not be validated at startup. Always written back with
    /// `inbox`, and retried until they load (`degraded_recovery_keys`).
    pub unrecovered_inbox: Vec<InboxEntry>,
    pub leases: BTreeMap<EndpointId, TaintedTurnLease>,
    /// Post-peer mode-widening fence per endpoint (`FIX-C1`): armed whenever a turn finishes a
    /// peer reply (`TaintedTurnLease` / `ConfinedTurn`) or reads untrusted `PeerOrigin::Peer`
    /// content (`inbox`/`ask`/`status`/`wait`). Blocks `share_session` mode widening until a real
    /// `Stop` or human `UserPromptSubmit` turn boundary (or `delegated_cooling_s` on unhooked
    /// endpoints) without interfering with normal post-reply tool calls.
    pub peer_widening_fences: BTreeMap<EndpointId, Timestamp>,
    pub owner_shares: BTreeMap<ShareId, OwnerShare>,
    pub redeems: BTreeMap<GrantId, PendingRedeem>,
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
    /// Session of the one member a guest's public directed group message names (its ticket only
    /// names the host). Persisted with `outbound_tickets`.
    pub directed_sessions: BTreeMap<TaskId, SharedSessionId>,
    /// Durable inbound ticket metadata for queued/leased live requests (ES-05).
    pub inbound_tickets: BTreeMap<TaskId, StoredInboundTicket>,
    /// Tickets currently mid-reply to prevent concurrent double-sends (ES-45).
    pub replying_tickets: BTreeSet<TaskId>,
    /// Deferred unanswered-turn closure requested while `reply` owns `replying_tickets` (`AC134-05`).
    pub deferred_unanswered_close: BTreeMap<TaskId, crate::live::ReleaseReason>,
    /// Durable pending terminal closures awaiting outbox enqueue (`AC134-07`, `AC134-14`).
    pub pending_terminal_closes: BTreeMap<TaskId, PendingTerminalClose>,
    /// Durable live envelopes awaiting first verified hook proof (`AC134-16`, `F4`).
    pub pending_hook_proof: BTreeMap<TaskId, PendingHookProofEntry>,
    /// Enforced endpoints whose expired restored turn was pruned during startup and need a FIFO wake (`AC134-10`).
    pub startup_ring_endpoints: BTreeSet<EndpointId>,
    /// Persisted legacy v0.133 `HoldReason::NoAnswer` holds reconciled silently at startup (`AC134-14`).
    pub legacy_no_answer_holds: Vec<(HoldId, Cleared<HeldRequest>)>,
    /// Tasks whose wake attempt crashed (`dispatching` -> `DeliveryUncertain`); never rung twice (ES-02).
    pub uncertain_ring_tasks: BTreeSet<TaskId>,
    /// Live tickets whose last wake a host or listener queued (it still holds the wake and will
    /// release it when the session goes idle). The next `ring_next_live` skips each once instead
    /// of queuing a duplicate that would start a second, empty turn (#469). In memory only: a
    /// restarted daemon rings again.
    pub queued_live_wakes: BTreeSet<TaskId>,
    /// Envelopes currently persisted in `pending-inbox` awaiting completion/retry (ES-01, ES-03).
    pub pending_inbox_ids: BTreeSet<EnvelopeId>,
    /// Loopback envelopes currently persisted in `pending-loopback` awaiting completion/retry (ES-01, ES-03).
    pub pending_loopback_ids: BTreeSet<EnvelopeId>,
    /// Endpoints currently reserved for a live turn admission between lease and confinement setup (ES-07).
    pub live_turn_reservations: BTreeMap<EndpointId, (DeliveryId, TaskId)>,
    pub login_poll_cancel: Option<CancellationToken>,
    /// Monotonic generation incremented on every `start_login`, `sign_out`, or `set_server`
    /// origin change so stale login completions can never overwrite newer auth state.
    pub login_generation: u64,
    pub quiet_notes: u32,
    pub tampered_holds: u32,
    pub server_url: Option<String>,
    pub connection: Option<ConnectionState>,
    /// AUTO-LIVE-001: proof-of-hook heartbeats (process-attested entries persisted encrypted across restarts).
    pub hooks: BTreeMap<EndpointId, crate::live::HookProof>,
    /// Persisted process anchors (`EndpointId -> ProcessRef`) for auto-closing shares when the
    /// owning local agent harness process exits.
    pub session_anchors: BTreeMap<EndpointId, agentchat_connector_api::ProcessRef>,
    /// First-observed absence timestamp for persistent host-managed endpoints (`ep_paseo_`,
    /// `ep_herdr_`, `ep_t3code_`) so brief host daemon restarts (`server restart`) survive within
    /// `Limits::wake_grace_s` instead of prematurely closing shares or dropping group rooms.
    pub host_endpoint_missing_since: BTreeMap<EndpointId, Timestamp>,
    /// Endpoints whose share/group room was recently closed or disconnected locally/remotely, so
    /// an empty `mcp.inbox` call surfaces an explicit reconnect warning instead of bare `No messages.`.
    pub disconnected_endpoints: BTreeSet<EndpointId>,
    /// Live local MCP IPC connections currently attached per bound endpoint (prevents reaping a
    /// session while a live MCP client connection is open).
    pub active_endpoint_conns: BTreeMap<EndpointId, BTreeSet<ConnId>>,
    /// Active `mcp.wait` waiters currently parked per endpoint.
    pub active_endpoint_waiters: BTreeMap<EndpointId, usize>,
    /// AUTO-LIVE-001: active confined live turns per endpoint.
    pub turns: BTreeMap<EndpointId, crate::live::ConfinedTurn>,
    /// Most recent harness `lastUserInput` SHA-256 digest observed per endpoint via hook events
    /// (ephemeral; used to detect queued human turns in harnesses like Antigravity that omit
    /// `UserPromptSubmit` and keep incrementing `invocationNum` without firing `Stop`).
    pub last_user_input_hashes: BTreeMap<EndpointId, [u8; 32]>,
    /// Who started the turn each endpoint is running (ephemeral, ICR HUMAN-TURN-DEFER-001).
    pub turn_origins: BTreeMap<EndpointId, crate::human_turn::EndpointTurnOrigin>,
    /// Wakes dispatched by the daemon whose prompt hook has not arrived yet (ephemeral).
    pub pending_peer_wakes: BTreeMap<EndpointId, crate::human_turn::PendingPeerWake>,
    /// Wakes owed to endpoints whose human turn ended with requests waiting (ephemeral).
    pub post_human_wakes: BTreeMap<EndpointId, crate::human_turn::PostHumanWake>,
    /// Last [`crate::live::ConfinedTurn::generation`] handed out.
    pub confined_turn_generation: u64,
    /// Endpoints that ever proved a harness hook in this daemon run. Losing that proof fails
    /// closed instead of falling back to host-delegated confinement.
    pub hooked_endpoints: BTreeSet<EndpointId>,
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
    /// Grants opened by `connect` from an agent session, paired as soon as `ShareAccept` lands.
    pub pending_pairs: BTreeMap<GrantId, EndpointId>,
    /// Monotonic generation incremented on close-all so in-flight connects cannot create sessions
    /// after the human closed everything.
    pub connect_cancel_gen: u64,
    /// Known grant expirations for received shares (so mirror grants and peer resolution enforce
    /// the same deadline as the owner grant).
    pub grant_expiries: BTreeMap<GrantId, Timestamp>,
    /// Active zero-server same-PC local pairs keyed by `grant_b_to_a`.
    pub local_pairs: BTreeMap<GrantId, LocalPair>,
    /// Active two-`TaskId` loopback bridges keyed by receiver inbound `TaskId`.
    pub local_task_bridges: BTreeMap<TaskId, LocalTaskBridge>,
    /// Live connected MCP shim connections keyed by `ConnId` (kernel-attested staleness).
    pub connected_shims: BTreeMap<ConnId, ConnectedShimRecord>,
    /// Endpoints that have already received the one-time `Required` shim-restart `DaemonNotice`
    /// during this daemon boot (`fable-14`, `astra-32`).
    pub required_restart_notified: BTreeSet<EndpointId>,
    /// SecretStore recovery keys that failed to load/decrypt on startup (`astra-55`; surfaced in `doctor`).
    pub degraded_recovery_keys: BTreeSet<String>,
    /// LEGACY-INFORM-COMPAT (L-011): content-free count of outbound `Intent::Inform` calls
    /// coerced to `Intent::Ask` during this daemon boot (exit evidence surfaced in `doctor`).
    pub legacy_inform_outbound: u64,
    /// LEGACY-INFORM-COMPAT (L-011): content-free count of authorized inbound wire `Intent::Inform`
    /// envelopes unified onto `Intent::Ask` during this daemon boot (exit evidence in `doctor`).
    pub legacy_inform_inbound: u64,
    /// Host-side group-chat rooms keyed by canonical host `SharedSessionId` (ICR GROUP-CHAT-001).
    pub host_rooms: BTreeMap<SharedSessionId, crate::room::HostRoom>,
    /// Guest-side group-chat rooms keyed by the guest's `GrantId` to the host (ICR GROUP-CHAT-001).
    pub guest_rooms: BTreeMap<GrantId, crate::room::GuestRoom>,
    /// Grants for which this daemon has already announced `CAP_ROOM_V1` via `SessionConnect`.
    pub announced_room_caps: BTreeSet<GrantId>,
    /// Per-grant set of wire capabilities already confirmed delivered via `SessionConnect` (`F-04`).
    pub announced_wire_caps: BTreeMap<GrantId, BTreeSet<String>>,
    /// Per-boot in-memory set of grants already announced via `SessionConnect` during this daemon run (`F-04`, `F-05`).
    pub boot_announced_wire_caps: BTreeSet<GrantId>,
    /// Per-boot in-memory set of active `HostRoom` member grants already probed with `RoomState` (`F-04`).
    pub boot_probed_host_room_members: BTreeSet<GrantId>,
    /// Active hub two-`TaskId` group relay bridges keyed by `hub_task` (`T_Y`).
    pub room_relays: BTreeMap<TaskId, crate::room::RoomRelayBridge>,
    /// Private member-to-member relay bridges keyed by `hub_task`, persisted only to
    /// `agentchat/room-private-relays` (ICR ROOM-PRIVATE-001).
    pub room_private_relays: BTreeMap<TaskId, crate::room::RoomRelayBridge>,
    /// Private pair threads and their insertion order (ICR ROOM-PRIVATE-001).
    pub private_threads: BTreeMap<ThreadId, crate::room::PrivateRoomRef>,
    pub private_threads_order: VecDeque<ThreadId>,
    /// Hub-side automatic-message streak per private pair, keyed by room and the pair's two
    /// member sessions in order (ICR ROOM-PRIVATE-001). Never touches `HostRoom.auto_streak`.
    pub private_auto_streak: BTreeMap<(SharedSessionId, SharedSessionId, SharedSessionId), u16>,
    /// Wire capabilities this host announced to each room member (ICR ROOM-PRIVATE-001).
    pub host_announced_wire_caps: BTreeMap<GrantId, BTreeSet<String>>,
    /// Last time a rejected private message made this guest re-check the host's capabilities.
    pub private_caps_refresh_at: BTreeMap<GrantId, Timestamp>,
    /// Grants whose last re-check above reached an online host.
    pub private_caps_refresh_live: BTreeSet<GrantId>,
    /// Cumulative sequence gaps observed across guest group chats during this boot.
    pub group_seq_gaps: u64,
    /// Cumulative hub auto-streak breaker trips during this boot.
    pub group_breaker_trips: u64,
    /// Cached own directory identity off the group message hot path (`T-25`).
    pub own_handle_cache: Option<String>,
    pub own_display_name_cache: Option<String>,
    pub own_device_name_cache: Option<String>,
    /// Owner-side redeemed `(GrantId -> ShareId)` binding (`T-01`).
    pub grant_shares: BTreeMap<GrantId, ShareId>,
    /// Grantee-side `(GrantId -> ShareDescriptor.group)` eligibility map (`T-01`).
    pub grant_group_eligible: BTreeMap<GrantId, bool>,
    /// Grants known to be paired on the server control plane (`T-05`).
    pub server_paired_grants: BTreeSet<GrantId>,
    /// Durable retry queue for server `DELETE /api/v1/grants/{grant}` calls (`T-05`).
    pub pending_server_grant_revokes: BTreeSet<GrantId>,
    /// Durable retry queue for server `POST /api/v1/grants/{grant}/connect` calls (`T-18`).
    pub pending_server_connects: BTreeMap<GrantId, agentchat_server_contract::ConnectGrantRequest>,
    /// Per-endpoint connect cancel generations checked before mirror creation (`T-18`).
    pub endpoint_connect_cancel_gen: BTreeMap<EndpointId, u64>,
    /// Grants currently inside `connect_share`'s initial `RoomState` wait window (`T-18`).
    pub pending_room_state_connects: BTreeSet<GrantId>,
    /// Bounded non-default room thread -> `(host, host_session)` mapping (`T-13`).
    pub room_threads: BTreeMap<ThreadId, (DeviceAddr, SharedSessionId)>,
    pub room_threads_order: VecDeque<ThreadId>,
    /// Per-speaker directed room auto-turn counters for G9 (`T-09`).
    pub room_directed_auto_turns: BTreeMap<(GrantId, ThreadId, ParticipantId), u32>,
    pub room_directed_auto_turns_order: VecDeque<(GrantId, ThreadId, ParticipantId)>,
    /// Grants currently mid-pairing/redemption so `sync_server_sessions` never revokes them (`T-21`).
    pub in_flight_pairings: BTreeSet<GrantId>,
    /// Already-fanned-out member `(GrantId -> EnvelopeId)` map keyed by source `EnvelopeId` for
    /// crash/persist-failure retry dedup while preserving exact per-member history IDs (`T-23`, `F-12`).
    pub fanout_sent_by_envelope: BTreeMap<EnvelopeId, BTreeMap<GrantId, EnvelopeId>>,
    /// Per-grant alternating-epoch `RoomState` notice rate limiter (`(window_start, count)`, `T-35`).
    pub room_state_epoch_rate: BTreeMap<GrantId, (Timestamp, u32)>,
    /// Server's advertised `mailbox_ttl_s` from `/.well-known/agent-chat` (`ROOM-HISTORY-001`).
    /// Defaults to `LEGACY_MAX_TTL_S` (72 h) until discovered for zero-breaking rolling compat.
    pub server_mailbox_ttl_s: Option<u32>,
    /// Canonical primary origin advertised first by the configured server via
    /// `/.well-known/agent-chat` (`ServerInfo.server_origins[0]`), populated only when
    /// `server_origins` matches `server_url`'s scheme and includes `server_url`'s canonical
    /// origin. Used when minting outgoing share links so legacy-domain devices emit the
    /// server's primary custom domain without re-enrolling.
    pub(crate) server_canonical_origin: Option<String>,
    /// Canonical alias origins advertised by the configured server via `/.well-known/agent-chat`
    /// (`ServerInfo.server_origins`), filtered to match `server_url`'s scheme so HTTPS devices
    /// never accept an HTTP downgrade. Cleared whenever `server_info_generation` bumps.
    pub(crate) server_alias_origins: BTreeSet<String>,
    /// Monotonic generation incremented on server origin changes, sign-out, teardown, and
    /// reconnect resets so stale in-flight `server_info()` responses never overwrite newer state (`F-13`).
    pub server_info_generation: u64,
    /// Peer-advertised wire capabilities per `GrantId` (from `SessionConnect.caps` /
    /// `RoomState.caps` / `ShareAccept.caps` / `PeerCaps.caps`), persisted encrypted in
    /// `agentchat/peer-grant-caps`.
    pub peer_grant_caps: BTreeMap<GrantId, BTreeSet<String>>,
    /// Counts authoritative `peer_grant_caps` updates, so a decision made before an `await` can
    /// tell that the peer has answered since.
    pub peer_grant_caps_rev: BTreeMap<GrantId, u64>,
    /// Last time a peer proved it handles envelopes that live longer than 72 h.
    pub peer_grant_modern_evidence: BTreeMap<GrantId, Timestamp>,
    /// Grants whose missing 7-day capability this daemon run already tried to restore.
    pub boot_ttl_heal_sent: BTreeSet<GrantId>,
    /// Grants whose peer session does not wake automatically, persisted with `peer_grant_caps`.
    pub peer_passive_wake: BTreeSet<GrantId>,
    /// Local managed endpoints that did not wake automatically when last checked.
    pub local_passive_wake: BTreeSet<EndpointId>,
    /// Local managed endpoints peers were last told do not wake automatically, persisted with
    /// `peer_grant_caps` so a change across a restart is still announced.
    pub announced_passive_wake: BTreeSet<EndpointId>,
    /// Endpoints already logged as unable to wake during this daemon run.
    pub warned_passive_bots: BTreeSet<EndpointId>,
    /// Remote group-chat memberships kept while their local session is down (ICR ROOM-PRESENCE-001).
    pub parked_memberships: BTreeMap<GrantId, crate::room::presence::ParkedMembership>,
    /// Endpoints whose harness exited implicitly while their shared sessions stay parked offline.
    pub parked_endpoints: BTreeMap<EndpointId, crate::resume::ParkedEndpoint>,
    /// Kernel-attested durable conversation bindings per endpoint (for `agy`/`claude`/`codex` resume).
    pub conversation_bindings: BTreeMap<EndpointId, crate::resume::ConversationBinding>,
    /// Host-side bounded encrypted room history ring buffers keyed by host `SharedSessionId`,
    /// persisted encrypted in `agentchat/room-history` (`ICR ROOM-HISTORY-001`).
    pub room_history: BTreeMap<SharedSessionId, VecDeque<agentchat_protocol::RoomHistoryEntry>>,
    /// Per-member delivered `EnvelopeId`s keyed by `(host_session -> member_grant -> history_seq)`
    /// so `Control::RoomHistoryReplay` matches each member's 7-day mailbox `EnvelopeId`.
    pub room_history_member_envelopes:
        BTreeMap<SharedSessionId, BTreeMap<GrantId, BTreeMap<u64, EnvelopeId>>>,
    /// Guest-side in-flight `Control::RoomHistoryRequest` dedup guard (`(target_seq, sent_at)`).
    pub in_flight_history_requests: BTreeMap<GrantId, (u64, Timestamp)>,
    /// Host-side per-grant sliding window rate limiter for inbound `Control::RoomHistoryRequest` (`F-03`).
    pub history_request_rate: BTreeMap<GrantId, VecDeque<Timestamp>>,
    /// Guest-side per-grant sliding window rate limiter for inbound `Control::RoomHistoryReplay` (`F-03`).
    pub history_replay_rate: BTreeMap<GrantId, VecDeque<Timestamp>>,
    /// Per-endpoint timestamp of the last fired wake ring for burst coalescing (`catchup_coalesce_ms`).
    pub last_wake_ring_at: BTreeMap<EndpointId, Timestamp>,
    /// Per-endpoint async locks serializing `endpoints.ring(...)` + coalesce evaluation so concurrent
    /// rings observe refusals and `DoorbellKind` compatibility accurately (`ASTRA-15`, `F-10`).
    pub endpoint_ring_locks: BTreeMap<EndpointId, Arc<tokio::sync::Mutex<()>>>,
    /// Timestamp when the relay transitioned away from `Connected` (for brief-reconnect de-amplification).
    pub last_disconnected_at: Option<Timestamp>,
    /// Timestamp of the last full REST control-plane sync (`reconcile_on_start`, full reconnect, or safety sync).
    pub last_full_sync_at: Option<Timestamp>,
    /// Last control-plane `ServerFrame::Ready.state_rev` that was fully synced.
    pub last_synced_state_rev: Option<i64>,
    /// Timestamp of the last `/.well-known/agent-chat` refresh (refreshed on connect + every 6 hours).
    pub last_server_info_refresh_at: Option<Timestamp>,
    /// Timestamp of the last own-identity (`/api/v1/me`) cache refresh (refreshed on connect + every 6 hours).
    pub last_identity_cache_refresh_at: Option<Timestamp>,
    /// Last published `(transport_key, direct_candidates)` tuple so unchanged presence is never re-sent.
    pub last_published_presence: Option<(Vec<u8>, Vec<String>)>,
    /// Timestamp of the last peer presence fetch (rate-limits non-forced fetches to 5 min).
    pub last_presence_fetch_at: Option<Timestamp>,
    /// Buffered content-free activity metadata awaiting 60 s or >=25-event batch flush.
    pub pending_activity_meta: Vec<agentchat_server_contract::ActivityEventDto>,
    /// Owner-side rate limiter for `Control::GrantRevoked` replies to unauthorized `SessionConnect`
    /// envelopes (at most 1 per `(grant, sender_device)` per 6 hours).
    pub grant_revoked_reply_sent: BTreeMap<(GrantId, DeviceId), Timestamp>,
    /// Grantee-side per-grant retry ledger (`attempts`, `next_allowed_at`) for reconnect probes.
    pub grant_probe_ledger: BTreeMap<GrantId, GrantProbeLedgerEntry>,
    /// Per-participant directory device-key cache (`10 min` TTL, invalidated on `Changed("devices")`
    /// or proof verification failure).
    pub device_keys_cache:
        BTreeMap<ParticipantId, (Timestamp, Vec<agentchat_server_contract::DeviceRecord>)>,
    /// Local outbound attachment policy (`AllowOwnComputerWorkspace` default, ICR ATTACH-001).
    pub attachment_outbound_policy: agentchat_protocol::AttachmentOutboundPolicy,
    /// Encrypted local attachment metadata index (`agentchat/attachments-v1`).
    pub attachments_index: crate::attachments::index::AttachmentIndex,
    /// Pending resumable outbound attachment upload jobs (`agentchat/attachment-jobs-v1`, outside
    /// SQLite outbox for lossless N-1 rollback).
    pub attachment_jobs: BTreeMap<TaskId, crate::attachments::jobs::PendingUploadJob>,
    /// Active background upload tasks currently running (prevents duplicate concurrent uploads).
    pub active_upload_jobs: BTreeSet<TaskId>,
    /// Single-flight in-flight inbound attachment downloads keyed by local `AttachmentId`
    /// (prevents concurrent duplicate fetches and decouples download completion from the 8 s
    /// grace timeout — Opus P0-3).
    pub in_flight_attachment_fetches:
        BTreeMap<agentchat_protocol::AttachmentId, Arc<tokio::sync::Notify>>,
    /// Timestamp of the last peer content released to each endpoint (for hookless 900 s quiet
    /// window in `policy::attach::attach_scope`).
    pub last_peer_content_at: BTreeMap<EndpointId, Timestamp>,
    /// Endpoints that have received peer content or run a peer turn since the last verified
    /// human prompt (`UserPromptSubmit` / `agy` new human input). Persisted across daemon
    /// restarts in `SecretStore("agentchat/peer-influenced-v1")` and NEVER cleared on `Stop`,
    /// turn release, or cooling (Opus P0-1).
    pub peer_influenced_endpoints: BTreeSet<EndpointId>,
    /// Rate-limiter for 60 s-spaced `SessionConnect` cap refreshes before refusing stale 1:1 caps.
    pub attach_caps_refresh_at: BTreeMap<GrantId, Timestamp>,
    /// Outbound attachment send summaries keyed by ticket `TaskId`.
    pub ticket_sent_attachments:
        BTreeMap<TaskId, Vec<agentchat_ipc_contract::SentAttachmentSummary>>,
    /// Inbound reply attachment summaries keyed by outbound ticket `TaskId`.
    pub ticket_reply_attachments: BTreeMap<TaskId, Vec<agentchat_ipc_contract::AttachmentSummary>>,
    /// Legacy group members for whom attachments were omitted, keyed by outbound ticket `TaskId`.
    pub ticket_attachments_omitted_for: BTreeMap<TaskId, Vec<String>>,
}

impl State {
    /// Clears cached `/.well-known/agent-chat` discovery state (`server_mailbox_ttl_s`,
    /// `server_canonical_origin`, and `server_alias_origins`) and bumps `server_info_generation`
    /// so stale in-flight `server_info()` completions never overwrite newer state (`F-13`).
    pub(crate) fn reset_server_info(&mut self) {
        self.server_mailbox_ttl_s = None;
        self.server_canonical_origin = None;
        self.server_alias_origins.clear();
        self.server_info_generation = self.server_info_generation.wrapping_add(1);
    }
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
    pub blobs: Arc<dyn BlobStore>,
    pub vault: Arc<dyn AttachmentVault>,
    pub identity: LocalIdentity,
    pub scanner: SharedScanner,
    pub dynamic_secrets: Mutex<Vec<NamedSecret>>,
    pub ids: IdGen,
    pub boot_id: String,
    pub state: Mutex<State>,
    pub secrets_lock: AsyncMutex<()>,
    pub pair_lock: AsyncMutex<()>,
    pub auth_lock: AsyncMutex<()>,
    pub session_create_lock: AsyncMutex<()>,
    /// Per-room async send lock serializing member `next_seq_by_member` allocation through durable
    /// `send_body` outbox reservation (`T-23` / `AST-003`).
    pub room_send_locks: Mutex<BTreeMap<SharedSessionId, Arc<AsyncMutex<()>>>>,
    pub views: ViewHost,
    pub answer_slots: Arc<Semaphore>,
    pub progress: Notify,
    pub tasks: TaskTracker,
    pub shutdown: CancellationToken,
    pub daemon_shutdown: Mutex<Option<CancellationToken>>,
    pub restarting: AtomicBool,
    pub restarting_tx: broadcast::Sender<Option<String>>,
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

fn build_engine_scanner(secrets: &[NamedSecret], salt: [u8; 16]) -> Arc<Scanner> {
    let refs: Vec<agentchat_scanner::LocalSecret<'_>> = secrets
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
    Arc::new(
        Scanner::new(
            Scanner::default_rules_toml(),
            &refs,
            PathPolicy {
                shared_roots: Vec::new(),
                deny_globs,
            },
            salt,
        )
        .or_else(|_| Scanner::with_default_rules(&refs, PathPolicy::default(), salt))
        .unwrap_or_else(|_| unreachable!("built-in rules with empty path policy always build")),
    )
}

impl Engine {
    /// Builds an engine from injected ports and a loaded identity.
    #[must_use]
    pub fn new(parts: DaemonParts, cfg: DaemonConfig, identity: LocalIdentity) -> Self {
        let ids = IdGen::new(Arc::clone(&parts.clock), Arc::clone(&parts.entropy));
        let built_scanner = build_engine_scanner(&cfg.local_secrets, identity.scanner_salt);
        let scanner: SharedScanner = match &cfg.shared_scanner {
            Some(shared) => {
                *shared.write().unwrap_or_else(|e| e.into_inner()) = Arc::clone(&built_scanner);
                Arc::clone(shared)
            }
            None => Arc::new(RwLock::new(built_scanner)),
        };
        let dynamic_secrets = Mutex::new(cfg.local_secrets.clone());
        let views = ViewHost::new(cfg.brand, *identity.view_key);
        let slots = usize::from(cfg.limits.answer_concurrency.max(1));
        let state = State {
            server_url: cfg.server_url.clone(),
            ..State::default()
        };
        let (local_loopback_tx, local_loopback_rx) = mpsc::unbounded_channel();
        let (restarting_tx, _) = broadcast::channel(16);
        let boot_id = format!("boot_{}", crate::rng::to_hex(&ids.bytes32()[..8]));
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
                blobs: parts.blobs,
                vault: parts.vault,
                identity,
                scanner,
                dynamic_secrets,
                ids,
                boot_id,
                state: Mutex::new(state),
                secrets_lock: AsyncMutex::new(()),
                pair_lock: AsyncMutex::new(()),
                auth_lock: AsyncMutex::new(()),
                session_create_lock: AsyncMutex::new(()),
                room_send_locks: Mutex::new(BTreeMap::new()),
                views,
                answer_slots: Arc::new(Semaphore::new(slots)),
                progress: Notify::new(),
                tasks: TaskTracker::new(),
                shutdown: CancellationToken::new(),
                daemon_shutdown: Mutex::new(None),
                restarting: AtomicBool::new(false),
                restarting_tx,
                local_loopback_tx,
                local_loopback_rx: Mutex::new(Some(local_loopback_rx)),
                cfg,
            }),
        }
    }

    /// Returns the shared live-updatable scanner handle used by outbound DLP and answerers.
    #[must_use]
    pub fn shared_scanner(&self) -> SharedScanner {
        Arc::clone(&self.inner.scanner)
    }

    /// Returns a snapshot of the current Outbound Scanner.
    pub(crate) fn current_scanner(&self) -> Arc<Scanner> {
        Arc::clone(&self.inner.scanner.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Adds or replaces exact local secret fingerprints by label and swaps the shared scanner
    /// live (protecting both outbound DLP and shared-scanner answering workers immediately).
    pub fn upsert_local_secrets(&self, mut updates: Vec<NamedSecret>) {
        let mut guard = self
            .inner
            .dynamic_secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Rebuilding the scanner is costly, and periodic callers mostly bring what is known.
        updates.retain(|u| {
            !guard
                .iter()
                .any(|s| s.label == u.label && s.value == u.value)
        });
        if updates.is_empty() {
            return;
        }
        for secret in updates {
            if let Some(existing) = guard.iter_mut().find(|s| s.label == secret.label) {
                *existing = secret;
            } else {
                guard.push(secret);
            }
        }
        let rebuilt = build_engine_scanner(&guard, self.inner.identity.scanner_salt);
        *self
            .inner
            .scanner
            .write()
            .unwrap_or_else(|e| e.into_inner()) = rebuilt;
    }

    /// Removes a dynamic local secret fingerprint by label and rebuilds the shared scanner.
    pub fn remove_local_secret(&self, label: &str) {
        let mut guard = self
            .inner
            .dynamic_secrets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let before = guard.len();
        guard.retain(|s| s.label != label);
        if guard.len() != before {
            let rebuilt = build_engine_scanner(&guard, self.inner.identity.scanner_salt);
            *self
                .inner
                .scanner
                .write()
                .unwrap_or_else(|e| e.into_inner()) = rebuilt;
        }
    }

    /// Collects workspace `.env*` secrets for `repo_root` via the configured collector (if any)
    /// and updates the shared scanner live.
    pub(crate) fn refresh_workspace_secrets(&self, repo_root: &std::path::Path) {
        if let Some(collector) = &self.inner.cfg.workspace_secret_collector {
            let found = collector(repo_root);
            self.upsert_local_secrets(found);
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

    /// `true` while any session is handling a connected message without tool hooks: a
    /// host-delegated turn, or a managed bot's request that the owner approved.
    #[must_use]
    pub fn has_active_delegated_turn(&self) -> bool {
        let now = self.now();
        let managed = self.inner.platform.caps.runtime_profile == RuntimeProfile::Grokbot;
        let st = self.state();
        st.turns
            .values()
            .any(|t| t.host_delegated && !t.delegated_cooling_is_over(now))
            || (managed
                && st.leases.values().any(|l| {
                    l.expires_at > now
                        && l.turns_left > 0
                        && crate::live::is_managed_bot_endpoint(&l.endpoint)
                }))
    }

    /// `true` while any session is handling a connected message, confined or owner-approved.
    #[must_use]
    pub fn has_active_confined_turn(&self) -> bool {
        let now = self.now();
        let st = self.state();
        !st.turns.is_empty()
            || st
                .leases
                .values()
                .any(|l| l.expires_at > now && l.turns_left > 0)
    }

    /// First-time setup in a managed container may run without a terminal: a person still approves
    /// the sign-in in their own browser. Never on an ordinary machine, once enrolled, or while a
    /// connected message is being handled.
    #[must_use]
    pub fn allows_non_tty_grokbot_setup(&self) -> bool {
        self.inner.platform.caps.runtime_profile == RuntimeProfile::Grokbot
            && !self.is_enrolled()
            && !self.has_active_confined_turn()
    }

    /// Refuses a change that would widen access while a host-delegated turn is active. No hook
    /// watches that turn's tools, so a terminal alone does not prove a person is asking.
    pub(crate) fn refuse_widening_during_delegated_turn(&self) -> Result<(), EngineError> {
        if self.has_active_delegated_turn() {
            return Err(EngineError::Forbidden(
                "this change is blocked while an agent is handling a connected message; try again when it finishes"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Arms the per-endpoint post-peer mode-widening fence (`FIX-C1`), marks the endpoint as
    /// peer-influenced until a verified human prompt (Opus P0-1), and records
    /// `last_peer_content_at` for hookless attachment quiet-window enforcement (`ICR ATTACH-001`).
    pub(crate) fn arm_peer_widening_fence(&self, endpoint: &EndpointId) {
        let now = self.now();
        let newly_influenced = {
            let mut st = self.state();
            st.peer_widening_fences.insert(endpoint.clone(), now);
            st.last_peer_content_at.insert(endpoint.clone(), now);
            st.peer_influenced_endpoints.insert(endpoint.clone())
        };
        if newly_influenced {
            self.spawn_persist_peer_influenced();
        }
    }

    /// Marks `endpoint` as peer-influenced until a verified human prompt arrives (persisted across
    /// daemon restarts; NEVER cleared on `Stop` or turn release).
    pub(crate) fn mark_peer_influenced(&self, endpoint: &EndpointId) {
        let now = self.now();
        let newly_influenced = {
            let mut st = self.state();
            st.last_peer_content_at.insert(endpoint.clone(), now);
            st.peer_influenced_endpoints.insert(endpoint.clone())
        };
        if newly_influenced {
            self.spawn_persist_peer_influenced();
        }
    }

    /// Clears `endpoint`'s persistent peer-influenced marker on a verified human prompt.
    pub(crate) fn clear_peer_influenced(&self, endpoint: &EndpointId) {
        let removed = self.state().peer_influenced_endpoints.remove(endpoint);
        if removed {
            self.spawn_persist_peer_influenced();
        }
    }

    /// `true` if `endpoint` has received peer content or run a peer turn since the last verified
    /// human prompt.
    #[must_use]
    pub(crate) fn is_peer_influenced(&self, endpoint: &EndpointId) -> bool {
        self.state().peer_influenced_endpoints.contains(endpoint)
    }

    pub(crate) fn spawn_persist_peer_influenced(&self) {
        if tokio::runtime::Handle::try_current().is_ok() {
            let engine = self.clone();
            self.inner.tasks.spawn(async move {
                engine.persist_peer_influenced_endpoints().await;
            });
        }
    }

    /// Loads persisted `peer_influenced_endpoints` from `SecretStore("agentchat/peer-influenced-v1")`.
    pub(crate) async fn load_peer_influenced_endpoints(&self) {
        #[derive(serde::Deserialize)]
        struct StoredPeerInfluenced {
            #[serde(default)]
            endpoints: BTreeSet<EndpointId>,
            #[serde(default)]
            owner_participant: Option<ParticipantId>,
            #[serde(default)]
            server_url: Option<String>,
        }
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret::<StoredPeerInfluenced>(
                crate::attachments::index::PEER_INFLUENCED_KEY,
                crate::attachments::index::PEER_INFLUENCED_AAD,
            )
            .await
        };
        let Some(stored) = loaded else {
            return;
        };
        let me = self.me();
        let current_server = self.state().server_url.clone();
        if stored
            .owner_participant
            .as_ref()
            .is_some_and(|p| p != &me.participant)
        {
            return;
        }
        if let (Some(a), Some(b)) = (&stored.server_url, &current_server)
            && a != b
        {
            return;
        }
        self.state()
            .peer_influenced_endpoints
            .extend(stored.endpoints);
    }

    /// Persists `peer_influenced_endpoints` to `SecretStore("agentchat/peer-influenced-v1")`.
    pub(crate) async fn persist_peer_influenced_endpoints(&self) {
        #[derive(serde::Serialize)]
        struct StoredPeerInfluenced {
            endpoints: BTreeSet<EndpointId>,
            owner_participant: Option<ParticipantId>,
            server_url: Option<String>,
        }
        let snapshot = {
            let me = self.me();
            let st = self.state();
            StoredPeerInfluenced {
                endpoints: st.peer_influenced_endpoints.clone(),
                owner_participant: Some(me.participant),
                server_url: st.server_url.clone(),
            }
        };
        let _guard = self.inner.secrets_lock.lock().await;
        if let Err(err) = self
            .put_encrypted_secret(
                crate::attachments::index::PEER_INFLUENCED_KEY,
                crate::attachments::index::PEER_INFLUENCED_AAD,
                &snapshot,
            )
            .await
        {
            tracing::warn!(target: "agentchat::attachments", %err, "failed to persist peer-influenced endpoints");
        }
    }

    /// Arms the mode-widening fence and persistent peer-influenced marker when untrusted
    /// `PeerOrigin::Peer` items (excluding daemon-authored notices) are returned to an
    /// endpoint-bound caller.
    pub(crate) fn arm_peer_widening_fence_for_items(&self, caller: &Caller, items: &[InboxItem]) {
        let Some(ep) = caller.endpoint.as_ref() else {
            return;
        };
        let has_peer_content = items.iter().any(|item| {
            item.source == PeerOrigin::Peer && item.item_kind != Some(InboxItemKind::DaemonNotice)
        });
        if has_peer_content {
            if caller.kind == ClientKind::McpShim {
                self.arm_peer_widening_fence(ep);
            } else {
                self.mark_peer_influenced(ep);
            }
        }
    }

    /// Arms the mode-widening fence and persistent peer-influenced marker when untrusted
    /// `PeerOrigin::Peer` reply text is returned to an endpoint-bound caller via `ask(wait_s)`,
    /// `ticket_status`, or `mcp.wait`.
    pub(crate) fn arm_peer_widening_fence_for_reply(
        &self,
        caller: &Caller,
        has_reply: bool,
        source: PeerOrigin,
    ) {
        if has_reply
            && source == PeerOrigin::Peer
            && let Some(ep) = caller.endpoint.as_ref()
        {
            if caller.kind == ClientKind::McpShim {
                self.arm_peer_widening_fence(ep);
            } else {
                self.mark_peer_influenced(ep);
            }
        }
    }

    /// Clears the post-peer mode-widening fence for `endpoint` at a verified turn boundary.
    pub(crate) fn clear_peer_widening_fence(&self, endpoint: &EndpointId) {
        self.state().peer_widening_fences.remove(endpoint);
    }

    /// `true` while `endpoint` is fenced against `share_session` mode widening after touching
    /// untrusted peer content in the current turn (`FIX-C1`).
    ///
    /// Hooked endpoints (with a live proof in `st.hooks`) require an explicit `Stop` or fresh
    /// human `UserPromptSubmit` turn boundary (never auto-expiring mid-turn). Unhooked endpoints
    /// clear once `limits.delegated_cooling_s` (15 s) has elapsed since `armed_at`.
    pub(crate) fn has_peer_widening_fence(&self, endpoint: &EndpointId, now: Timestamp) -> bool {
        let cooling_s = u64::from(self.limits().delegated_cooling_s);
        let mut st = self.state();
        let Some(&armed_at) = st.peer_widening_fences.get(endpoint) else {
            return false;
        };
        let has_hook_proof = st
            .hooks
            .get(endpoint)
            .is_some_and(|proof| proof.process.is_none_or(|p| self.process_is_live(p)));
        if has_hook_proof {
            return true;
        }
        if now >= armed_at.saturating_add_secs(cooling_s) {
            st.peer_widening_fences.remove(endpoint);
            return false;
        }
        true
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
        // Same-PC loopback exchanges (`peer == me`) stay strictly local (zero server calls, ES-64).
        if peer.is_some_and(|p| *p == self.me()) {
            return;
        }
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
        let batch_to_flush: Option<Vec<agentchat_server_contract::ActivityEventDto>> = {
            let mut st = self.state();
            if st.pending_activity_meta.len() >= MAX_ACTIVITY {
                let drop_count = st.pending_activity_meta.len() + 1 - MAX_ACTIVITY;
                st.pending_activity_meta.drain(..drop_count);
            }
            st.pending_activity_meta.push(event);
            if st.pending_activity_meta.len() >= ACTIVITY_FLUSH_BATCH_SIZE {
                let take = st
                    .pending_activity_meta
                    .len()
                    .min(ACTIVITY_FLUSH_BATCH_SIZE);
                Some(st.pending_activity_meta.drain(..take).collect())
            } else {
                None
            }
        };
        if let Some(batch) = batch_to_flush {
            let directory = Arc::clone(&self.inner.directory);
            self.inner.tasks.spawn(async move {
                Self::send_activity_batch(directory.as_ref(), &batch).await;
            });
        }
    }

    async fn send_activity_batch(
        directory: &dyn Directory,
        events: &[agentchat_server_contract::ActivityEventDto],
    ) {
        if events.is_empty() {
            return;
        }
        match directory.post_activity_meta_batch(events).await {
            Ok(()) => {}
            Err(DirectoryError::NotImplemented(_) | DirectoryError::NotFound(_)) => {
                for ev in events {
                    let _ = directory.post_activity_meta(ev).await;
                }
            }
            Err(_) => {}
        }
    }

    /// Flushes any buffered content-free activity metadata to the server (zero HTTP calls when empty).
    pub async fn flush_activity_meta(&self) {
        loop {
            let batch: Vec<agentchat_server_contract::ActivityEventDto> = {
                let mut st = self.state();
                if st.pending_activity_meta.is_empty() {
                    return;
                }
                let take = st
                    .pending_activity_meta
                    .len()
                    .min(ACTIVITY_FLUSH_BATCH_SIZE);
                st.pending_activity_meta.drain(..take).collect()
            };
            Self::send_activity_batch(self.inner.directory.as_ref(), &batch).await;
        }
    }

    /// Returns cached directory devices for `participant` (10 min TTL), fetching on cache miss or expiry.
    pub(crate) async fn cached_participant_devices(
        &self,
        participant: &ParticipantId,
    ) -> Result<Vec<agentchat_server_contract::DeviceRecord>, DirectoryError> {
        let now = self.now();
        {
            let st = self.state();
            if let Some((fetched_at, cached)) = st.device_keys_cache.get(participant)
                && now.as_millis().saturating_sub(fetched_at.as_millis()) < DEVICE_KEYS_CACHE_TTL_MS
            {
                return Ok(cached.clone());
            }
        }
        let fresh = self.inner.directory.devices(participant).await?;
        {
            let mut st = self.state();
            if st.device_keys_cache.len() >= MAX_TRACKED_GRANTS
                && !st.device_keys_cache.contains_key(participant)
                && let Some(oldest_key) = st
                    .device_keys_cache
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| k.clone())
            {
                st.device_keys_cache.remove(&oldest_key);
            }
            st.device_keys_cache
                .insert(participant.clone(), (now, fresh.clone()));
        }
        Ok(fresh)
    }

    /// Invalidates cached directory device keys for one participant or all participants.
    pub(crate) fn invalidate_device_keys_cache(&self, participant: Option<&ParticipantId>) {
        let mut st = self.state();
        match participant {
            Some(p) => {
                st.device_keys_cache.remove(p);
            }
            None => st.device_keys_cache.clear(),
        }
    }

    /// Clears sync/presence/device caches on sign-out or server origin change.
    pub(crate) fn clear_sync_caches(&self) {
        let mut st = self.state();
        st.last_disconnected_at = None;
        st.last_full_sync_at = None;
        st.last_synced_state_rev = None;
        st.last_server_info_refresh_at = None;
        st.last_identity_cache_refresh_at = None;
        st.last_published_presence = None;
        st.last_presence_fetch_at = None;
        st.device_keys_cache.clear();
        st.grant_revoked_reply_sent.clear();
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

    /// Unique identifier for this daemon process boot (changes on every restart).
    #[must_use]
    pub fn boot_id(&self) -> &str {
        &self.inner.boot_id
    }

    /// Registers the outer supervisor shutdown token so `daemon.shutdown` can cleanly exit `Daemon::run`.
    pub fn set_daemon_shutdown(&self, token: CancellationToken) {
        *self
            .inner
            .daemon_shutdown
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(token);
    }

    /// `true` once `daemon.shutdown` has entered its pre-shutdown drain window.
    #[must_use]
    pub fn is_restarting(&self) -> bool {
        self.inner.restarting.load(Ordering::Acquire)
    }

    /// Subscribes to `daemon.restarting` broadcast events for live IPC connections.
    #[must_use]
    pub fn subscribe_restarting(&self) -> broadcast::Receiver<Option<String>> {
        self.inner.restarting_tx.subscribe()
    }

    /// Tracks one connected `agentchat-mcp` shim for `daemon.status` staleness reporting.
    pub fn register_connected_shim(&self, conn_id: ConnId, rec: ConnectedShimRecord) {
        self.state().connected_shims.insert(conn_id, rec);
    }

    /// Removes a disconnected `agentchat-mcp` shim from the live inventory.
    pub fn unregister_connected_shim(&self, conn_id: ConnId) {
        self.state().connected_shims.remove(&conn_id);
    }

    fn installed_at_ms_from_receipt(&self) -> Option<u64> {
        let receipt_path = self.inner.platform.paths.state_dir().join("install.json");
        let raw = std::fs::read_to_string(&receipt_path).ok()?;
        let trimmed = raw.trim_start_matches('\u{feff}');
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
            && let Some(ms) = val
                .get("installed_at_ms")
                .and_then(serde_json::Value::as_u64)
            && ms > 0
        {
            return Some(ms);
        }
        // Fallback for older receipts written before `installed_at_ms` existed (`fable-13`).
        let mtime = std::fs::metadata(&receipt_path).ok()?.modified().ok()?;
        let ms = u64::try_from(
            mtime
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_millis(),
        )
        .ok()?;
        (ms > 0).then_some(ms)
    }

    fn shim_restart_classification_with_install_ms(
        &self,
        client_build: Option<&ClientBuildInfo>,
        started_at_ms: Option<u64>,
        exe_path: Option<&str>,
        installed_at_ms: Option<u64>,
    ) -> (bool, ShimRestartLevel, Option<String>) {
        let release_differs = client_build.is_some_and(|b| {
            !b.release.is_empty() && b.release != agentchat_brand::RELEASE_VERSION
        });
        let started_before_install = matches!(
            (started_at_ms, installed_at_ms),
            (Some(started), Some(installed)) if started > 0 && started < installed
        );
        let exe_deleted_or_old = exe_path.is_some_and(|p| {
            p.contains("(deleted)") || p.contains(".agentchat-old") || p.ends_with(".old")
        });
        let stale = release_differs || started_before_install || exe_deleted_or_old;

        let epoch = client_build.map_or(0, |b| b.shim_epoch);
        #[allow(
            clippy::absurd_extreme_comparisons,
            reason = "MIN_REQUIRED_SHIM_EPOCH starts at 0 and may increase in future releases"
        )]
        let (level, reason) = if epoch < agentchat_brand::MIN_REQUIRED_SHIM_EPOCH {
            (
                ShimRestartLevel::Required,
                Some(format!(
                    "MCP session shim epoch {epoch} is below required epoch {}",
                    agentchat_brand::MIN_REQUIRED_SHIM_EPOCH
                )),
            )
        } else if epoch < agentchat_brand::MIN_RECOMMENDED_SHIM_EPOCH {
            (
                ShimRestartLevel::Recommended,
                Some(
                    "Restart this agent session's MCP server to enable live guidance refresh."
                        .to_string(),
                ),
            )
        } else {
            (ShimRestartLevel::None, None)
        };
        (stale, level, reason)
    }

    /// Classifies whether a connected shim is stale and what restart level applies (Invariant U7).
    #[must_use]
    pub fn shim_restart_classification(
        &self,
        client_build: Option<&ClientBuildInfo>,
        started_at_ms: Option<u64>,
        exe_path: Option<&str>,
    ) -> (bool, ShimRestartLevel, Option<String>) {
        let installed_at_ms = self.installed_at_ms_from_receipt();
        self.shim_restart_classification_with_install_ms(
            client_build,
            started_at_ms,
            exe_path,
            installed_at_ms,
        )
    }

    /// Enqueues at most one calm static Ring-0 `DaemonNotice` per `(endpoint, boot_id)` when a
    /// connected MCP shim falls below `MIN_REQUIRED_SHIM_EPOCH` (`fable-14`, `astra-32`).
    pub async fn maybe_enqueue_required_restart_notice(&self, ep: &EndpointId) {
        let should_enqueue = self.state().required_restart_notified.insert(ep.clone());
        if !should_enqueue {
            return;
        }
        let notice_ticket = self.inner.ids.task();
        let notice_thread = self.inner.ids.thread();
        let entry = InboxEntry {
            endpoint: Some(ep.clone()),
            item: InboxItem {
                ticket: notice_ticket,
                thread: notice_thread,
                from_display: self.inner.cfg.brand.product_name.to_string(),
                intent: Intent::Inform,
                framed_text: agentchat_policy::guidance::REQUIRED_SHIM_RESTART_NOTICE.to_string(),
                received_at: self.now(),
                turns_remaining: None,
                source: PeerOrigin::OwnComputer,
                from_device: None,
                item_kind: Some(InboxItemKind::DaemonNotice),
                room: None,
                to: None,
                participants: Vec::new(),
                reply_expected: None,
                private: false,
                attachments: Vec::new(),
            },
            is_note: false,
            human_only: false,
            awaiting_hook_proof: false,
            lease: None,
            nudged: false,
            last_ring_floor: false,
            peer: None,
            live_capability: None,
            owner_approved: false,
            session_closed_title: None,
            origin_evidence: None,
            peer_route_grant: None,
            session: None,
            seq: 0,
            reply_optional: false,
            quiet_ride_along: false,
            room_session: None,
            room_host: None,
            private_room: None,
            source_envelope_id: None,
            explicit_read_only_clamp: false,
            requeue_count: 0,
        };
        self.state().inbox.push(entry);
        self.persist_inbox().await;
        self.bump();
    }

    /// `true` iff a connected MCP shim is an older Antigravity build predating client-side
    /// `notifications/tools/list_changed` suppression (`AC134-18`). Pinned to the epoch that
    /// shipped the fix, so later `SHIM_EPOCH` bumps never flag healthy shims.
    #[must_use]
    pub fn is_legacy_antigravity_shim(
        harness: Option<&str>,
        client_build: Option<&ClientBuildInfo>,
    ) -> bool {
        let is_agy = harness.is_some_and(|h| {
            let lower = h.trim().to_ascii_lowercase();
            lower == "agy"
                || lower.starts_with("agy")
                || lower.contains("antigravity")
                || lower.contains("jetski")
        });
        is_agy && client_build.is_some_and(|b| b.shim_epoch < AGY_LIST_CHANGED_FIX_EPOCH)
    }

    /// Builds `DaemonBuildInfo` returned in `HelloResult.daemon_build`.
    #[must_use]
    pub fn daemon_build_info(
        &self,
        client_build: Option<&ClientBuildInfo>,
        started_at_ms: Option<u64>,
        exe_path: Option<&str>,
    ) -> DaemonBuildInfo {
        self.daemon_build_info_with_harness(client_build, started_at_ms, exe_path, None)
    }

    /// Builds `DaemonBuildInfo` returned in `HelloResult.daemon_build`, including targeted
    /// non-breaking reload guidance for older Antigravity shims (`AC134-18`).
    #[must_use]
    pub fn daemon_build_info_with_harness(
        &self,
        client_build: Option<&ClientBuildInfo>,
        started_at_ms: Option<u64>,
        exe_path: Option<&str>,
        harness: Option<&str>,
    ) -> DaemonBuildInfo {
        let (_stale, mut restart_level, mut restart_reason) =
            self.shim_restart_classification(client_build, started_at_ms, exe_path);
        if restart_level == ShimRestartLevel::None
            && Self::is_legacy_antigravity_shim(harness, client_build)
        {
            restart_level = ShimRestartLevel::Recommended;
            restart_reason = Some(
                "Start a fresh Antigravity chat to pick up the updated MCP shim and tool-list safety fix."
                    .to_string(),
            );
        }
        DaemonBuildInfo {
            release: agentchat_brand::RELEASE_VERSION.to_string(),
            boot_id: self.inner.boot_id.clone(),
            shim_epoch: agentchat_brand::SHIM_EPOCH,
            min_recommended_shim_epoch: agentchat_brand::MIN_RECOMMENDED_SHIM_EPOCH,
            min_required_shim_epoch: agentchat_brand::MIN_REQUIRED_SHIM_EPOCH,
            guidance_rev: agentchat_policy::guidance::guidance_rev(),
            restart_level,
            restart_reason,
        }
    }

    /// Builds the Ring-0 static const-only `GuidanceBundle` for `mcp.guidance` tailored to the
    /// caller's negotiated capabilities (ICR MSG-UNIFY-001: older shims lacking `CAP_MESSAGE_V1`
    /// still expose `intent` in their compiled schema and receive `TOOL_DESC_ASK_LEGACY_INTENT`).
    #[must_use]
    pub fn guidance_bundle_for(&self, caller: &Caller) -> GuidanceBundle {
        self.guidance_bundle_for_session(caller, false)
    }

    /// Builds `GuidanceBundle` for a connected IPC session; for older Antigravity shims lacking
    /// client-side `list_changed` suppression (`AC134-18`), serves an empty `tool_descriptions`
    /// override map so their compiled catalog hash stays unchanged (zero `list_changed` push)
    /// while live runtime guidance strings (`reply_guidance`, `listen_hint`, `preamble_*`) still update.
    #[must_use]
    pub fn guidance_bundle_for_session(
        &self,
        caller: &Caller,
        is_legacy_antigravity_shim: bool,
    ) -> GuidanceBundle {
        let tool_descriptions = if is_legacy_antigravity_shim {
            BTreeMap::new()
        } else {
            agentchat_policy::guidance::tool_descriptions_for_caps(
                caller.has_capability(agentchat_ipc_contract::CAP_MESSAGE_V1),
                caller.has_capability(agentchat_ipc_contract::CAP_INBOX_DEFER_V1),
                caller.has_capability(agentchat_ipc_contract::CAP_ROOM_PRIVATE_V1),
            )
        };
        GuidanceBundle {
            daemon_version: agentchat_brand::RELEASE_VERSION.to_string(),
            guidance_rev: agentchat_policy::guidance::guidance_rev(),
            reply_guidance: agentchat_policy::guidance::REPLY_GUIDANCE.to_string(),
            listen_hint: agentchat_policy::guidance::LISTEN_HINT.to_string(),
            preamble_own_open: agentchat_policy::guidance::PREAMBLE_OWN_OPEN.to_string(),
            preamble_own_closed: agentchat_policy::guidance::PREAMBLE_OWN_CLOSED.to_string(),
            preamble_peer_open: agentchat_policy::guidance::PREAMBLE_PEER_OPEN.to_string(),
            preamble_peer_closed: agentchat_policy::guidance::PREAMBLE_PEER_CLOSED.to_string(),
            tool_descriptions,
        }
    }

    /// Builds the default Ring-0 static const-only `GuidanceBundle` for `mcp.guidance`.
    #[must_use]
    pub fn guidance_bundle(&self) -> GuidanceBundle {
        GuidanceBundle {
            daemon_version: agentchat_brand::RELEASE_VERSION.to_string(),
            guidance_rev: agentchat_policy::guidance::guidance_rev(),
            reply_guidance: agentchat_policy::guidance::REPLY_GUIDANCE.to_string(),
            listen_hint: agentchat_policy::guidance::LISTEN_HINT.to_string(),
            preamble_own_open: agentchat_policy::guidance::PREAMBLE_OWN_OPEN.to_string(),
            preamble_own_closed: agentchat_policy::guidance::PREAMBLE_OWN_CLOSED.to_string(),
            preamble_peer_open: agentchat_policy::guidance::PREAMBLE_PEER_OPEN.to_string(),
            preamble_peer_closed: agentchat_policy::guidance::PREAMBLE_PEER_CLOSED.to_string(),
            tool_descriptions: agentchat_policy::guidance::tool_descriptions(),
        }
    }

    /// `daemon.prepare_restart`: reports whether active confined live turns are currently running.
    #[must_use]
    pub fn prepare_restart(&self) -> PrepareRestartResult {
        let st = self.state();
        let active_confined_turns = u32::try_from(
            st.turns
                .values()
                .filter(|t| t.phase == ConfinePhase::Answering)
                .count(),
        )
        .unwrap_or(u32::MAX);
        let pending_holds =
            u32::try_from(st.holds.len().saturating_add(st.action_holds.len())).unwrap_or(u32::MAX);
        let active_waits =
            u32::try_from(st.active_endpoint_waiters.values().sum::<usize>()).unwrap_or(u32::MAX);
        let ready = active_confined_turns == 0;
        let detail = (!ready).then(|| {
            format!("{active_confined_turns} active confined live turn(s) currently answering")
        });
        PrepareRestartResult {
            ready,
            active_confined_turns,
            pending_holds,
            active_waits,
            detail,
        }
    }

    /// `daemon.shutdown`: drains in-flight `ask(wait_s)` calls to `Submitted`, broadcasts
    /// `daemon.restarting` to live IPC connections, and schedules clean daemon shutdown after
    /// `drain_ms` (default `PRE_SHUTDOWN_DRAIN_MS` = 500 ms).
    #[must_use]
    pub fn request_daemon_shutdown(&self, params: DaemonShutdownParams) -> DaemonShutdownResult {
        let drain_ms = params
            .drain_ms
            .unwrap_or(crate::PRE_SHUTDOWN_DRAIN_MS)
            .min(crate::MAX_SHUTDOWN_DRAIN_MS);
        let already = self.inner.restarting.swap(true, Ordering::AcqRel);
        // Wake in-flight `ask(wait_s)` waiters immediately so they return `Submitted`.
        self.bump();
        let _ = self.inner.restarting_tx.send(params.reason);
        if !already && tokio::runtime::Handle::try_current().is_ok() {
            let engine = self.clone();
            tokio::spawn(async move {
                if drain_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(u64::from(drain_ms))).await;
                }
                let outer = engine
                    .inner
                    .daemon_shutdown
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(tok) = outer {
                    tok.cancel();
                }
                engine.shutdown();
            });
        }
        DaemonShutdownResult {
            accepted: true,
            draining_ms: drain_ms,
        }
    }

    /// Mirrors the normalized server URL to `<state_dir>/server_url` (`0600`) so offline CLI
    /// commands (such as `agentchat update` while `agentchatd` is stopped) never fall back to
    /// public cloud for self-hosted enrollments.
    pub(crate) fn write_server_url_mirror(&self, url: &str) {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return;
        }
        let path = self.inner.platform.paths.state_dir().join(SERVER_URL_FILE);
        let content = format!("{trimmed}\n");
        let write_result = if let Some(writer) = &self.inner.cfg.write_private_file {
            writer(&path, content.as_bytes())
        } else {
            if let Some(parent) = path.parent()
                && let Err(err) = std::fs::create_dir_all(parent)
            {
                tracing::warn!(target: "agentchat::setup", %err, "could not create state_dir for server_url mirror");
            }
            std::fs::write(&path, content.as_bytes()).map_err(|e| e.to_string())
        };
        if let Err(err) = write_result {
            tracing::warn!(target: "agentchat::setup", %err, "could not write state_dir/server_url mirror; removing stale mirror if present");
            let _ = std::fs::remove_file(&path);
        }
    }

    /// Removes `<state_dir>/server_url` on `setup.sign_out`.
    pub(crate) fn remove_server_url_mirror(&self) {
        let path = self.inner.platform.paths.state_dir().join(SERVER_URL_FILE);
        if let Err(err) = std::fs::remove_file(&path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(target: "agentchat::setup", %err, "could not remove state_dir/server_url mirror");
        }
    }

    /// `daemon.status` payload.
    pub async fn status(&self) -> DaemonStatusResult {
        const MAX_REPORTED_SHIMS: usize = 64;
        fn restart_rank(level: ShimRestartLevel) -> u8 {
            match level {
                ShimRestartLevel::None => 0,
                ShimRestartLevel::Recommended => 1,
                ShimRestartLevel::Required => 2,
            }
        }
        let sessions = self
            .inner
            .store
            .list_shared_sessions()
            .await
            .unwrap_or_default();
        let link_online = self.inner.link.is_connected().await;
        let (connected, server_url, pending_holds, paused, shim_records) = {
            let st = self.state();
            let connected = match st.connection {
                Some(ConnectionState::Disconnected) => false,
                Some(_) => true,
                None => link_online,
            };
            (
                connected,
                st.server_url.clone(),
                u32::try_from(st.holds.len().saturating_add(st.action_holds.len()))
                    .unwrap_or(u32::MAX),
                st.paused,
                st.connected_shims
                    .iter()
                    .map(|(id, rec)| (*id, rec.clone()))
                    .collect::<Vec<_>>(),
            )
        };
        // Read `install.json` at most once per status call (`astra-31`), and deduplicate dual
        // IPC #1 + IPC #2 sockets belonging to the same shim process/session (`fable-14`, `carbon-09`).
        type ShimDedupKey = (Option<u32>, Option<String>, Option<u64>);
        let installed_at_ms = self.installed_at_ms_from_receipt();
        let mut deduped: BTreeMap<ShimDedupKey, ConnectedShimSummary> = BTreeMap::new();
        for (conn_id, rec) in shim_records {
            let (stale, restart_level, _) = self.shim_restart_classification_with_install_ms(
                rec.client_build.as_ref(),
                rec.started_at_ms,
                rec.exe_path.as_deref(),
                installed_at_ms,
            );
            let key = match (rec.peer_pid, rec.endpoint.as_ref()) {
                (Some(pid), ep) => (Some(pid.0), ep.map(|e| e.0.clone()), None),
                (None, Some(ep)) => (None, Some(ep.0.clone()), None),
                (None, None) => (None, None, Some(conn_id.0)),
            };
            let release = rec.client_build.as_ref().map(|b| b.release.clone());
            let shim_epoch = rec.client_build.as_ref().map_or(0, |b| b.shim_epoch);
            deduped
                .entry(key)
                .and_modify(|existing| {
                    if existing.harness.is_none() {
                        existing.harness = rec.harness.clone();
                    }
                    if existing.release.is_none() {
                        existing.release = release.clone();
                    }
                    if existing.shim_epoch == 0 && shim_epoch > 0 {
                        existing.shim_epoch = shim_epoch;
                    }
                    existing.stale |= stale;
                    if restart_rank(restart_level) > restart_rank(existing.restart_level) {
                        existing.restart_level = restart_level;
                    }
                })
                .or_insert_with(|| ConnectedShimSummary {
                    harness: rec.harness,
                    release,
                    shim_epoch,
                    stale,
                    restart_level,
                });
        }
        let connected_shims = deduped.into_values().take(MAX_REPORTED_SHIMS).collect();
        DaemonStatusResult {
            running: !self.inner.shutdown.is_cancelled(),
            connected,
            server_url,
            active_sessions: u32::try_from(sessions.iter().filter(|s| !s.stopped).count())
                .unwrap_or(u32::MAX),
            pending_holds,
            paused,
            daemon_version: Some(agentchat_brand::RELEASE_VERSION.to_string()),
            boot_id: Some(self.inner.boot_id.clone()),
            connected_shims,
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
        self.refresh_sessions_view_with_snapshot(&endpoints).await;
    }

    /// Rebuilds the Sessions rows from the store + a pre-fetched endpoint snapshot (avoids
    /// triggering redundant `ConnectorHost::refresh()` passes).
    pub(crate) async fn refresh_sessions_view_with_snapshot(
        &self,
        endpoints: &[agentchat_ports::EndpointSummary],
    ) {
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
        // `T-22`: Populate `connected_peers` from `GuestRoom.members` and authoritative
        // `(group_title, group_member_count)` from `host_rooms` / `guest_rooms` so tray and CLI
        // never guess group membership from `connected_peers.len() >= 2`!
        let mut group_meta: BTreeMap<SharedSessionId, (String, u32)> = BTreeMap::new();
        {
            let me = self.me();
            let st = self.state();
            for s in &shared {
                if s.stopped {
                    continue;
                }
                if let Some(hr) = st.host_rooms.get(&s.id)
                    && hr.active
                {
                    let count =
                        u32::try_from(hr.members.len().saturating_add(1)).unwrap_or(u32::MAX);
                    group_meta.insert(s.id.clone(), (hr.title.clone(), count));
                }
                let Some(grant_ids) = grants.get(&s.id) else {
                    continue;
                };
                for g_id in grant_ids {
                    let Some(gr) = Self::guest_room_key_for_grant(&st, g_id)
                        .and_then(|k| st.guest_rooms.get(&k))
                    else {
                        continue;
                    };
                    group_meta.entry(s.id.clone()).or_insert_with(|| {
                        (
                            gr.title.clone(),
                            u32::try_from(gr.members.len()).unwrap_or(u32::MAX),
                        )
                    });
                    let list = peers.entry(s.id.clone()).or_default();
                    for m in &gr.members {
                        if m.session.as_ref() == Some(&s.id)
                            || (m.participant == me.participant
                                && m.device == me.device
                                && m.session.is_none()
                                && !m.host)
                        {
                            continue;
                        }
                        let base = crate::room::format_member_label(&m.handle, &m.display_name);
                        let label = if !m.device_name.is_empty() {
                            format!(
                                "{base} · {}",
                                sanitize_label(&m.device_name, MAX_LABEL_CHARS, "")
                            )
                        } else {
                            base
                        };
                        if !list.contains(&label) {
                            list.push(label);
                        }
                    }
                }
            }
        }
        let live_ep_ids: BTreeSet<&EndpointId> = endpoints.iter().map(|ep| &ep.id).collect();
        let make_shared_state = |s: &SharedSessionRecord| {
            let (group_title, group_member_count) = group_meta
                .get(&s.id)
                .map_or((None, 0), |(t, c)| (Some(t.clone()), *c));
            SharedState {
                session: s.id.clone(),
                mode: s.mode,
                share_url: None,
                active_grants: u32::try_from(grants.get(&s.id).map_or(0, BTreeSet::len))
                    .unwrap_or(u32::MAX),
                action_policy: s.action_policy,
                effective_action_policy: self.effective_action_policy(s),
                connected_peers: peers.get(&s.id).cloned().unwrap_or_default(),
                is_grantee: s.is_grantee,
                group_title,
                group_member_count,
            }
        };
        let mut rows: Vec<SessionRow> = endpoints
            .iter()
            .map(|ep| {
                let share = shared
                    .iter()
                    .find(|s| s.endpoint == ep.id && !s.stopped && !s.is_grantee)
                    .or_else(|| shared.iter().find(|s| s.endpoint == ep.id && !s.stopped));
                SessionRow {
                    key: ep.id.0.clone(),
                    title: ep.title.clone(),
                    runs_in: ep.runs_in.clone(),
                    shared: share.map(make_shared_state),
                    wakes_by_itself: ep.wakes_by_itself,
                }
            })
            .collect();
        // Also surface parked / offline shared sessions whose local harness process is not
        // currently running so humans can inspect them in `agentchat sessions` / tray and stop
        // them explicitly anytime via `agentchat stop <session>` or Stop sharing.
        let parked_eps: BTreeSet<EndpointId> = {
            let st = self.state();
            let mut eps: BTreeSet<EndpointId> = st.parked_endpoints.keys().cloned().collect();
            for p in st.parked_memberships.values() {
                eps.insert(p.endpoint.clone());
            }
            eps
        };
        let mut parked_by_ep: BTreeMap<&EndpointId, &SharedSessionRecord> = BTreeMap::new();
        for s in &shared {
            if s.stopped || live_ep_ids.contains(&s.endpoint) || !parked_eps.contains(&s.endpoint) {
                continue;
            }
            parked_by_ep
                .entry(&s.endpoint)
                .and_modify(|existing| {
                    if existing.is_grantee && !s.is_grantee {
                        *existing = s;
                    }
                })
                .or_insert(s);
        }
        for (ep, s) in parked_by_ep {
            let runs_in = if s.runs_in.to_ascii_lowercase().contains("offline") {
                s.runs_in.clone()
            } else {
                format!("{} · offline", s.runs_in)
            };
            rows.push(SessionRow {
                key: ep.0.clone(),
                title: s.title.clone(),
                runs_in,
                shared: Some(make_shared_state(s)),
                wakes_by_itself: false,
            });
        }
        self.inner.views.emit(&DomainEvent::SessionsUpdated(rows));
    }

    /// Returns `true` when `endpoint` is idle and already received a wake ring within
    /// `limits.catchup_coalesce_ms` while at least one compatible unleased wakeable item is still
    /// sitting in `st.inbox` (`ICR ROOM-HISTORY-001` burst coalescing, `F-10`).
    pub(crate) fn should_coalesce_wake_ring_inner(
        &self,
        st: &State,
        endpoint: &EndpointId,
        exclude_task: &TaskId,
        kind: agentchat_policy::DoorbellKind,
        guard_admits_live: bool,
        now: Timestamp,
    ) -> bool {
        let coalesce_ms = u64::from(self.limits().catchup_coalesce_ms);
        if coalesce_ms == 0 {
            return false;
        }
        // Explicit owner approvals and active tainted-turn leases NEVER coalesce (`F-10`).
        if matches!(
            kind,
            agentchat_policy::DoorbellKind::ApprovedRequest
                | agentchat_policy::DoorbellKind::ActionApproved
        ) {
            return false;
        }
        if st.turns.contains_key(endpoint) || st.leases.contains_key(endpoint) {
            return false;
        }
        let Some(last_ring) = st.last_wake_ring_at.get(endpoint) else {
            return false;
        };
        if now.as_millis().saturating_sub(last_ring.as_millis()) >= coalesce_ms {
            return false;
        }
        st.inbox.iter().any(|e| {
            let compatible = if kind == agentchat_policy::DoorbellKind::LiveQuestion {
                // Never starve a `LiveQuestion` behind a ticket-scoped `ReplyReady` (`F-10`).
                e.live_capability.is_some() || e.item.item_kind == Some(InboxItemKind::DaemonNotice)
            } else {
                true
            };
            e.endpoint.as_ref() == Some(endpoint)
                && e.lease.is_none()
                && !e.human_only
                && !e.quiet_ride_along
                && !e.is_note
                && (!e.awaiting_hook_proof || guard_admits_live)
                && e.item.ticket != *exclude_task
                && compatible
        })
    }

    /// Decorates a Ring-0 wake `SafeLabel` title with `(N unread)` when multiple unleased
    /// wakeable items are queued for `endpoint` so the agent drains everything in one `inbox()`.
    pub(crate) fn decorate_wake_title(&self, endpoint: &EndpointId, base_title: &str) -> String {
        let guard_admits_live = self.guard_status(endpoint).admits_live();
        let count = {
            let st = self.state();
            st.inbox
                .iter()
                .filter(|e| {
                    e.endpoint.as_ref() == Some(endpoint)
                        && e.lease.is_none()
                        && !e.human_only
                        && !e.quiet_ride_along
                        && !e.is_note
                        && (!e.awaiting_hook_proof || guard_admits_live)
                })
                .count()
        };
        if count > 1 {
            sanitize_label(
                &format!("{base_title} ({count} unread)"),
                MAX_LABEL_CHARS,
                base_title,
            )
        } else {
            base_title.to_string()
        }
    }

    /// Returns (creating if needed) the per-endpoint async mutex serializing wake-ring evaluation
    /// and dispatch (`ASTRA-15`, `F-10`), pruning unreferenced entries if the map grows large.
    pub(crate) fn endpoint_ring_lock(&self, endpoint: &EndpointId) -> Arc<tokio::sync::Mutex<()>> {
        let mut st = self.state();
        if !st.endpoint_ring_locks.contains_key(endpoint) && st.endpoint_ring_locks.len() >= 256 {
            st.endpoint_ring_locks
                .retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        Arc::clone(
            st.endpoint_ring_locks
                .entry(endpoint.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// Stamps `last_ring_floor = true` on `ticket` for `WakePath::NextTurn` endpoints when a
    /// non-`reply_optional` item was either queued directly OR coalesced behind a `reply_optional`
    /// wake with no existing unleased non-`reply_optional` floor nudge (`ASTRA-16`, `F-10`).
    pub(crate) async fn stamp_next_turn_floor_if_needed(
        &self,
        endpoint: &EndpointId,
        ticket: &TaskId,
        ring_res: &RingLedgerOutcome,
    ) {
        let is_queued = matches!(
            ring_res,
            RingLedgerOutcome::Outcome(DeliveryOutcome::Queued)
        );
        let is_coalesced = matches!(ring_res, RingLedgerOutcome::Coalesced);
        if !is_queued && !is_coalesced {
            return;
        }
        let wake = self.endpoint_wake_path(Some(endpoint)).await;
        if wake != agentchat_ipc_contract::WakePath::NextTurn {
            return;
        }
        let stamped = {
            let mut st = self.state();
            let already_has_floor_nudge = is_coalesced
                && st.inbox.iter().any(|e| {
                    e.endpoint.as_ref() == Some(endpoint)
                        && e.lease.is_none()
                        && !e.is_note
                        && !e.human_only
                        && !e.reply_optional
                        && !e.quiet_ride_along
                        && e.last_ring_floor
                        && !e.nudged
                });
            if already_has_floor_nudge {
                false
            } else if let Some(entry) = st
                .inbox
                .iter_mut()
                .rev()
                .find(|e| e.endpoint.as_ref() == Some(endpoint) && e.item.ticket == *ticket)
                && !entry.reply_optional
            {
                entry.last_ring_floor = true;
                true
            } else {
                false
            }
        };
        if stamped {
            self.persist_inbox().await;
        }
    }

    /// Non-transactional host wake with a durable ring ledger (crash boundary 4): writes
    /// `dispatching` BEFORE calling the connector and NEVER retries an uncertain wake.
    /// Returns [`RingLedgerOutcome::Coalesced`] when suppressed by the per-endpoint burst window
    /// so callers never stamp `last_ring_floor = true` on coalesced items (`F-10`).
    pub(crate) async fn ring_with_ledger_detailed(
        &self,
        task: &TaskId,
        endpoint: &EndpointId,
        doorbell: Cleared<Doorbell>,
    ) -> Result<RingLedgerOutcome, EngineError> {
        self.ring_with_ledger_mode(task, endpoint, doorbell, RingMode::IdleOrQueue)
            .await
    }

    /// [`Engine::ring_with_ledger_detailed`] with an explicit [`RingMode`]. The single place that
    /// keeps an unsolicited `LiveQuestion` doorbell out of a human turn, whichever path rang it.
    pub(crate) async fn ring_with_ledger_mode(
        &self,
        task: &TaskId,
        endpoint: &EndpointId,
        doorbell: Cleared<Doorbell>,
        mode: RingMode,
    ) -> Result<RingLedgerOutcome, EngineError> {
        let ep_lock = self.endpoint_ring_lock(endpoint);
        let _ep_guard = ep_lock.lock().await;
        let kind = doorbell.get().kind;
        let bypass_coalesce = matches!(
            kind,
            agentchat_policy::DoorbellKind::ApprovedRequest
                | agentchat_policy::DoorbellKind::ActionApproved
        );
        let guard_admits_live = self.guard_status(endpoint).admits_live();
        let now = self.now();
        let is_live_question = kind == agentchat_policy::DoorbellKind::LiveQuestion;
        {
            let st = self.state();
            if is_live_question && st.holds_live_wake(endpoint, now) {
                return Ok(RingLedgerOutcome::DeferredForHumanTurn);
            }
            if st.uncertain_ring_tasks.contains(task) {
                return Ok(RingLedgerOutcome::Outcome(DeliveryOutcome::Uncertain));
            }
            if !bypass_coalesce
                && !st.leases.contains_key(endpoint)
                && self.should_coalesce_wake_ring_inner(
                    &st,
                    endpoint,
                    task,
                    kind,
                    guard_admits_live,
                    now,
                )
            {
                return Ok(RingLedgerOutcome::Coalesced);
            }
        }
        let attempt = self
            .inner
            .store
            .begin_ring_attempt(task, endpoint, self.now())
            .await?;
        let bell_text = is_live_question.then(|| doorbell.get().render());
        // Before the ring: the prompt hook can arrive while the connector is still answering.
        if let Some(text) = bell_text.as_deref() {
            self.arm_peer_wake(endpoint, Some(text), false);
        }
        let outcome = self.inner.endpoints.ring(endpoint, doorbell, mode).await;
        if let Some(text) = bell_text.as_deref()
            && !matches!(outcome, Ok(DeliveryOutcome::Delivered { .. }))
        {
            self.disarm_peer_wake(endpoint, text);
        }
        // Stamp `last_wake_ring_at` ONLY on real `Delivered` / `Queued` wakes — NEVER on
        // `Refused`, `Uncertain`, or `Err` (`F-10`).
        if matches!(
            outcome,
            Ok(DeliveryOutcome::Delivered { .. } | DeliveryOutcome::Queued)
        ) {
            let mut st = self.state();
            st.last_wake_ring_at.insert(endpoint.clone(), self.now());
            if is_live_question && matches!(outcome, Ok(DeliveryOutcome::Queued)) {
                st.queued_live_wakes.insert(task.clone());
            } else {
                st.queued_live_wakes.remove(task);
            }
        }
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
        if status == RingAttemptStatus::Queued
            && self.is_endpoint_passive_wake(endpoint).await
            && self.state().warned_passive_bots.insert(endpoint.clone())
        {
            tracing::warn!(
                target: "agentchat::live",
                endpoint = %endpoint.0,
                "a message is queued for a managed agent that cannot be woken; it waits for the agent's next turn"
            );
        }
        Ok(RingLedgerOutcome::Outcome(outcome))
    }

    /// Convenience wrapper over [`Engine::ring_with_ledger_detailed`] for callers that do not
    /// distinguish coalesced wakes from queued wakes.
    pub(crate) async fn ring_with_ledger(
        &self,
        task: &TaskId,
        endpoint: &EndpointId,
        doorbell: Cleared<Doorbell>,
    ) -> Result<DeliveryOutcome, EngineError> {
        match self
            .ring_with_ledger_detailed(task, endpoint, doorbell)
            .await?
        {
            RingLedgerOutcome::Outcome(outcome) => Ok(outcome),
            RingLedgerOutcome::Coalesced | RingLedgerOutcome::DeferredForHumanTurn => {
                Ok(DeliveryOutcome::Queued)
            }
        }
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

    /// `true` iff `endpoint` belongs to a managed agent that nothing can wake right now. Always
    /// `false` for ordinary sessions, for agents with a native wake, and while one listens.
    pub(crate) async fn is_endpoint_passive_wake(&self, endpoint: &EndpointId) -> bool {
        let passive = self.inner.endpoints.is_host_confined(endpoint)
            && self.endpoint_wake_path(Some(endpoint)).await == WakePath::NextTurn;
        let mut st = self.state();
        if passive {
            st.local_passive_wake.insert(endpoint.clone());
        } else {
            st.local_passive_wake.remove(endpoint);
        }
        passive
    }

    /// The local endpoint that receives requests sent over the same-PC pair behind `grant`.
    fn local_pair_receiver(&self, grant: &GrantId) -> Option<EndpointId> {
        let pair = self.local_pair_by_grant(grant)?;
        Some(if *grant == pair.grant_b_to_a {
            pair.ep_a
        } else {
            pair.ep_b
        })
    }

    /// Whether the session reached over the 1:1 connection `grant` does not wake automatically.
    pub(crate) async fn is_peer_passive_wake(&self, grant: &GrantId) -> bool {
        match self.local_pair_receiver(grant) {
            Some(ep) => self.is_endpoint_passive_wake(&ep).await,
            None => self.state().peer_passive_wake.contains(grant),
        }
    }

    /// Whether the one session an open outbound `ticket` waits on does not wake automatically.
    /// Always `false` for group broadcasts and settled tickets.
    pub(crate) fn ticket_recipient_passive_wake(&self, ticket: &Ticket) -> bool {
        if ticket.direction != Direction::Outbound
            || !ticket.is_open()
            || ticket.reply_text.is_some()
            || ticket.room.reply_optional
        {
            return false;
        }
        let local = self.local_pair_receiver(&ticket.grant);
        let st = self.state();
        let (room, member) = match (&ticket.room.private_room, &ticket.room.room_session) {
            (Some(p), _) => (&p.session, Some(&p.peer_session)),
            (None, Some(room)) => (
                room,
                st.directed_sessions
                    .get(&ticket.task)
                    .or(ticket.session.as_ref()),
            ),
            (None, None) => {
                return match local {
                    Some(ep) => st.local_passive_wake.contains(&ep),
                    None => st.peer_passive_wake.contains(&ticket.grant),
                };
            }
        };
        let Some(member) = member else {
            return false;
        };
        if let Some(hr) = st.host_rooms.get(room) {
            return if *member == hr.session {
                st.local_passive_wake.contains(&hr.endpoint)
            } else {
                hr.members
                    .values()
                    .find(|m| m.session == *member)
                    .is_some_and(|m| m.is_passive_wake(&st))
            };
        }
        Self::guest_room_key_for_grant(&st, &ticket.grant)
            .and_then(|key| st.guest_rooms.get(&key))
            .is_some_and(|gr| {
                gr.members
                    .iter()
                    .any(|m| m.passive_wake && m.session.as_ref() == Some(member))
            })
    }

    /// [`Self::ticket_recipient_passive_wake`] after re-reading a recipient on this computer.
    pub(crate) async fn recipient_passive_wake_now(&self, ticket: &Ticket) -> bool {
        if let Some(ep) = self.local_pair_receiver(&ticket.grant) {
            self.is_endpoint_passive_wake(&ep).await;
        }
        self.ticket_recipient_passive_wake(ticket)
    }

    /// `true` until the peer's daemon has receipted the envelope that carries `task`.
    pub(crate) fn awaits_receipt(&self, task: &TaskId) -> bool {
        self.state()
            .outbox_meta
            .values()
            .any(|m| m.task.as_ref() == Some(task))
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
        self.refresh_managed_secrets().await;
        let scanner = self.current_scanner();
        let scan_field = |text: String| -> Result<(String, u32), EngineError> {
            let report = scanner.scan(&text);
            match report.worst_severity() {
                None => Ok((text, 0)),
                Some(worst) if worst >= Severity::High => Err(EngineError::HeldForOwner(format!(
                    "note contains a secret ({worst:?}) and was not published"
                ))),
                Some(_) => Ok(scanner.redact(&text, &report)),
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

    /// Waits for spawned background tasks (answer jobs, best-effort posts) to finish and flushes
    /// any buffered content-free activity metadata.
    pub async fn drain(&self) {
        self.flush_activity_meta().await;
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

    /// Fallible encrypted secret read returning `Ok(None)` ONLY when the key is absent, and
    /// propagating transient `SecretStore` / AEAD / decode failures as `Err` so read-modify-write
    /// callers never overwrite durable indexes with empty lists (`T-25` / `AST-051`).
    pub(crate) async fn try_get_encrypted_secret<T: for<'de> Deserialize<'de>>(
        &self,
        key: &str,
        aad: &[u8],
    ) -> Result<Option<T>, EngineError> {
        let raw = match self.inner.platform.secrets.get(key).await {
            Ok(Some(raw)) => raw,
            Ok(None) => return Ok(None),
            Err(agentchat_platform_api::PlatformError::NotFound(_)) => return Ok(None),
            Err(err) => {
                return Err(EngineError::Unavailable(format!(
                    "secret store get {key}: {err}"
                )));
            }
        };
        if raw.len() <= 24 {
            return Err(EngineError::Internal(format!(
                "encrypted recovery blob {key} is truncated ({} bytes)",
                raw.len()
            )));
        }
        let nonce = <[u8; 24]>::try_from(&raw[..24]).map_err(|_| {
            EngineError::Internal(format!("encrypted recovery blob {key} has invalid nonce"))
        })?;
        let pt = open_at_rest(&self.inner.identity.view_key, aad, &raw[24..], &nonce).map_err(
            |err| {
                EngineError::Internal(format!("encrypted recovery blob {key} AEAD failed: {err}"))
            },
        )?;
        serde_json::from_slice(&pt).map(Some).map_err(|err| {
            EngineError::Internal(format!(
                "encrypted recovery blob {key} JSON decode failed: {err}"
            ))
        })
    }

    pub(crate) async fn get_encrypted_secret<T: for<'de> Deserialize<'de>>(
        &self,
        key: &str,
        aad: &[u8],
    ) -> Option<T> {
        match self.try_get_encrypted_secret(key, aad).await {
            Ok(val) => val,
            Err(err) => {
                tracing::error!(target: "agentchat::recovery", key, %err, "secret store read failed during recovery");
                self.state().degraded_recovery_keys.insert(key.to_string());
                None
            }
        }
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
            thread_auto_turns: Vec<(GrantId, ThreadId, u32)>,
            thread_budgets: BTreeMap<ThreadId, u16>,
            thread_turns_used: BTreeMap<ThreadId, u16>,
        }
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = {
            let st = self.state();
            let thread_auto_turns: Vec<(GrantId, ThreadId, u32)> = st
                .thread_auto_turns_order
                .iter()
                .filter_map(|k| {
                    st.thread_auto_turns
                        .get(k)
                        .map(|n| (k.0.clone(), k.1.clone(), *n))
                })
                .collect();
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
                thread_auto_turns,
                thread_budgets: st.thread_budgets.clone(),
                thread_turns_used: st.thread_turns_used.clone(),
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
            #[serde(default)]
            thread_auto_turns: Vec<(GrantId, ThreadId, u32)>,
            #[serde(default)]
            thread_budgets: BTreeMap<ThreadId, u16>,
            #[serde(default)]
            thread_turns_used: BTreeMap<ThreadId, u16>,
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
        for (grant, thread, count) in loaded.thread_auto_turns {
            if st.thread_auto_turns.len() >= MAX_TRACKED_THREADS {
                break;
            }
            let key = (grant, thread);
            if st.thread_auto_turns.insert(key.clone(), count).is_none() {
                st.thread_auto_turns_order.push_back(key);
            }
        }
        for (thread, budget) in loaded.thread_budgets {
            if st.thread_budgets.len() >= MAX_TRACKED_THREADS {
                break;
            }
            st.thread_budgets.insert(thread, budget);
        }
        for (thread, used) in loaded.thread_turns_used {
            if st.thread_turns_used.len() >= MAX_TRACKED_THREADS {
                break;
            }
            st.thread_turns_used.insert(thread, used);
        }
    }

    pub(crate) async fn persist_outbox_meta(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        // Keep expired entries intact until `retry_outbox` explicitly settles their outbound
        // tickets via `fail_outbound_task` (`T-25` / `AST-025`).
        let snapshot: BTreeMap<EnvelopeId, OutboxMeta> = self.state().outbox_meta.clone();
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
        // Retain even expired entries so startup `retry_outbox` settles any offline-expired tasks
        // via `fail_outbound_task` after `load_outbound_tickets` hydrates them (`T-25` / `AST-025`).
        let mut st = self.state();
        for (id, meta) in loaded {
            st.outbox_meta.insert(id, meta);
        }
    }

    pub(crate) async fn persist_outbound_tickets(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot: BTreeMap<TaskId, StoredOutboundRow> = {
            let st = self.state();
            st.outbound_tickets
                .iter()
                .map(|(task, ticket)| {
                    let row = StoredOutboundRow {
                        ticket: ticket.clone(),
                        directed_session: st.directed_sessions.get(task).cloned(),
                    };
                    (task.clone(), row)
                })
                .collect()
        };
        let _ = self
            .put_encrypted_secret(
                OUTBOUND_TICKETS_SECRET_KEY,
                b"agentchat/v1/outbound-tickets",
                &snapshot,
            )
            .await;
    }

    pub(crate) async fn load_outbound_tickets(&self) {
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret::<BTreeMap<TaskId, StoredOutboundRow>>(
                OUTBOUND_TICKETS_SECRET_KEY,
                b"agentchat/v1/outbound-tickets",
            )
            .await
        };
        let Some(loaded) = loaded else {
            return;
        };
        let revoked_received = self.state().revoked_received.clone();
        let cutoff = self.now().saturating_sub_secs(TERMINAL_TICKET_RETENTION_S);
        let mut pruned = false;
        for (task, row) in loaded {
            let StoredOutboundRow {
                ticket: rec,
                directed_session,
            } = row;
            if revoked_received.contains(&rec.grant) {
                pruned = true;
                continue;
            }
            let task_row = self.inner.store.task_get(&task).await.ok().flatten();
            let (state, reason, reply_text) = match task_row {
                Some((s, r, txt))
                    if matches!(
                        s,
                        TaskState::Submitted
                            | TaskState::Working
                            | TaskState::InputRequired
                            | TaskState::AuthRequired
                    ) =>
                {
                    (s, r, txt)
                }
                Some((s, r, txt)) => {
                    // Retain recently-terminal outbound tickets across restart so parked SEP-2663
                    // `ask` Tasks reconnecting after completion receive the result instead of NotFound (`astra-21`).
                    if rec.created_at < cutoff {
                        pruned = true;
                        continue;
                    }
                    (s, r, txt)
                }
                None => (TaskState::Submitted, None, None),
            };
            let mut st = self.state();
            st.outbound_tickets.insert(task.clone(), rec.clone());
            if let Some(session) = directed_session {
                st.directed_sessions.insert(task.clone(), session);
            }
            // Hydrate into `state.tickets` so ticket_status, wait, and grant teardown find it
            // immediately after restart without waiting for a late reply (ES-35).
            st.tickets.entry(task.clone()).or_insert_with(|| Ticket {
                task,
                thread: rec.thread,
                direction: Direction::Outbound,
                peer: rec.peer,
                grant: rec.grant,
                session: rec.session,
                endpoint: rec.endpoint,
                intent: rec.intent,
                state,
                reason,
                reply_text,
                provenance: None,
                reply_source: PeerOrigin::Peer,
                reply_from: rec.reply_from,
                origin_evidence: None,
                seq: 0,
                created_at: rec.created_at,
                waiting: 0,
                content_waiters: 0,
                live_approved: false,
                room: rec.room,
            });
        }
        if pruned {
            self.persist_outbound_tickets().await;
        }
    }

    pub(crate) async fn persist_inbound_tickets(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = self.state().inbound_tickets.clone();
        let _ = self
            .put_encrypted_secret(
                INBOUND_TICKETS_SECRET_KEY,
                b"agentchat/v1/inbound-tickets",
                &snapshot,
            )
            .await;
    }

    /// Persists verified inbound ticket metadata so unread queued/leased live requests remain
    /// replyable across daemon restarts (ES-05).
    pub(crate) async fn record_stored_inbound_ticket(&self, ticket: &Ticket) {
        if ticket.direction != Direction::Inbound {
            return;
        }
        self.state().inbound_tickets.insert(
            ticket.task.clone(),
            StoredInboundTicket {
                thread: ticket.thread.clone(),
                peer: ticket.peer.clone(),
                grant: ticket.grant.clone(),
                session: ticket.session.clone(),
                endpoint: ticket.endpoint.clone(),
                intent: ticket.intent,
                seq: ticket.seq,
                created_at: ticket.created_at,
                live_approved: ticket.live_approved,
                origin_evidence: ticket.origin_evidence.clone(),
                room: ticket.room.clone(),
            },
        );
        self.persist_inbound_tickets().await;
    }

    pub(crate) async fn forget_stored_inbound_ticket(&self, task: &TaskId) {
        if self.state().inbound_tickets.remove(task).is_some() {
            self.persist_inbound_tickets().await;
        }
    }

    pub(crate) async fn load_inbound_tickets(&self) {
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret::<BTreeMap<TaskId, StoredInboundTicket>>(
                INBOUND_TICKETS_SECRET_KEY,
                b"agentchat/v1/inbound-tickets",
            )
            .await
        };
        let Some(loaded) = loaded else {
            return;
        };
        let mut pruned = false;
        for (task, rec) in loaded {
            let task_row = self.inner.store.task_get(&task).await.ok().flatten();
            let state = match task_row {
                Some((s, _, _))
                    if matches!(
                        s,
                        TaskState::Submitted
                            | TaskState::Working
                            | TaskState::InputRequired
                            | TaskState::AuthRequired
                            | TaskState::DeliveryUncertain
                    ) =>
                {
                    s
                }
                Some(_) => {
                    pruned = true;
                    continue;
                }
                None => TaskState::Working,
            };
            let grant_ok = self
                .inner
                .store
                .grant(&rec.grant)
                .await
                .ok()
                .flatten()
                .is_some_and(|g| !g.revoked && g.expires_at.is_none_or(|e| e > self.now()));
            if !grant_ok {
                pruned = true;
                continue;
            }
            let mut st = self.state();
            st.inbound_tickets.insert(task.clone(), rec.clone());
            st.tickets.entry(task.clone()).or_insert_with(|| Ticket {
                task,
                thread: rec.thread,
                direction: Direction::Inbound,
                peer: rec.peer,
                grant: rec.grant,
                session: rec.session,
                endpoint: rec.endpoint,
                intent: rec.intent,
                state,
                reason: None,
                reply_text: None,
                provenance: None,
                reply_source: PeerOrigin::Peer,
                reply_from: None,
                origin_evidence: rec.origin_evidence,
                seq: rec.seq,
                created_at: rec.created_at,
                waiting: 0,
                content_waiters: 0,
                live_approved: rec.live_approved,
                room: rec.room,
            });
        }
        if pruned {
            self.persist_inbound_tickets().await;
        }
    }

    /// Persists MAC-authenticated `Cleared<InboundDelivery>` records for active/queued live turns
    /// so `NoAnswer` escalation, `ring_next_live`, and `ring_action_approved` survive restarts (ES-06).
    pub(crate) async fn persist_live_deliveries(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot: BTreeMap<TaskId, agentchat_policy::DeliveryRecord> = {
            let st = self.state();
            st.live_deliveries
                .iter()
                .filter_map(|(task, d)| {
                    agentchat_policy::to_delivery_record(d, &self.inner.identity.clearance)
                        .map(|rec| (task.clone(), rec))
                })
                .collect()
        };
        let _ = self
            .put_encrypted_secret(
                LIVE_DELIVERIES_SECRET_KEY,
                b"agentchat/v1/live-deliveries",
                &snapshot,
            )
            .await;
    }

    pub(crate) async fn load_live_deliveries(&self) {
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret::<BTreeMap<TaskId, agentchat_policy::DeliveryRecord>>(
                LIVE_DELIVERIES_SECRET_KEY,
                b"agentchat/v1/live-deliveries",
            )
            .await
        };
        let Some(loaded) = loaded else {
            return;
        };
        let mut st = self.state();
        for (task, rec) in loaded {
            if let Some(delivery) =
                agentchat_policy::restore_delivery(&rec, &self.inner.identity.clearance)
            {
                st.live_deliveries.insert(task, delivery);
            }
        }
    }

    pub(crate) async fn persist_inbox_strict(&self) -> Result<(), EngineError> {
        let _guard = self.inner.secrets_lock.lock().await;
        if self.inbox_recovery_degraded() {
            Box::pin(self.try_recover_degraded_inbox_locked()).await?;
        }
        let snapshot: Vec<InboxEntry> = {
            let st = self.state();
            st.inbox
                .iter()
                .chain(&st.unrecovered_inbox)
                .cloned()
                .collect()
        };
        self.put_encrypted_secret(
            PENDING_INBOX_ENTRIES_KEY,
            PENDING_INBOX_ENTRIES_AAD,
            &snapshot,
        )
        .await
    }

    /// `true` while persisted unread messages may be missing from the in-memory inbox.
    pub(crate) fn inbox_recovery_degraded(&self) -> bool {
        self.state()
            .degraded_recovery_keys
            .contains(PENDING_INBOX_ENTRIES_KEY)
    }

    /// Retries an inbox recovery that failed at startup, so the snapshot written next cannot drop
    /// messages this daemon never loaded. The caller holds `secrets_lock`.
    ///
    /// Fails while the stored inbox cannot be read. A stored inbox that was read but can never be
    /// decoded is copied aside first: refusing forever would block every later message.
    async fn try_recover_degraded_inbox_locked(&self) -> Result<(), EngineError> {
        // Cloned, not taken: this future may be dropped at any `await` below, and until
        // `hydrate_inbox_entries` commits, the old state must stay complete.
        let mut pending = self.state().unrecovered_inbox.clone();
        if pending.is_empty() {
            match self
                .try_get_encrypted_secret::<Vec<InboxEntry>>(
                    PENDING_INBOX_ENTRIES_KEY,
                    PENDING_INBOX_ENTRIES_AAD,
                )
                .await
            {
                Ok(stored) => {
                    let st = self.state();
                    pending = stored
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|e| {
                            !st.inbox.iter().any(|have| {
                                have.endpoint == e.endpoint
                                    && have.item.ticket == e.item.ticket
                                    && have.item.item_kind == e.item.item_kind
                                    && have.source_envelope_id == e.source_envelope_id
                            })
                        })
                        .collect();
                }
                Err(EngineError::Internal(err)) => {
                    let secrets = &self.inner.platform.secrets;
                    let kept = match secrets.get(PENDING_INBOX_ENTRIES_KEY).await {
                        Ok(Some(raw)) => secrets.put(UNREADABLE_INBOX_ENTRIES_KEY, &raw).await,
                        Ok(None) => Ok(()),
                        Err(e) => Err(e),
                    };
                    if kept.is_err() {
                        return Err(Self::inbox_recovery_refusal());
                    }
                    tracing::error!(
                        target: "agentchat::recovery",
                        %err,
                        "stored unread inbox cannot be decoded; kept a copy and started a new one"
                    );
                    let mut st = self.state();
                    st.degraded_recovery_keys.remove(PENDING_INBOX_ENTRIES_KEY);
                    st.degraded_recovery_keys
                        .insert(UNREADABLE_INBOX_ENTRIES_KEY.to_string());
                    return Ok(());
                }
                Err(_) => return Err(Self::inbox_recovery_refusal()),
            }
        }
        Box::pin(self.hydrate_inbox_entries(pending)).await;
        self.bump();
        Ok(())
    }

    fn inbox_recovery_refusal() -> EngineError {
        EngineError::Unavailable(
            "inbox recovery degraded; refusing to overwrite unread snapshot".to_string(),
        )
    }

    pub(crate) async fn persist_inbox(&self) {
        if let Err(err) = self.persist_inbox_strict().await {
            tracing::warn!(target: "agentchat::inbox", %err, "failed to persist encrypted inbox");
        }
    }

    /// Evicts oldest terminal tickets from in-memory `State.tickets` once over the bounded cap
    /// or retention age, preserving tickets referenced by holds, turns, leases, inbox, jobs,
    /// live deliveries, or active waiters (ES-69).
    pub(crate) fn prune_terminal_tickets(&self) {
        let now = self.now();
        let cutoff = now.saturating_sub_secs(TERMINAL_TICKET_RETENTION_S);
        let mut st = self.state();
        let mut pinned: BTreeSet<TaskId> = BTreeSet::new();
        for h in st.holds.values() {
            pinned.insert(h.held.get().body.task.clone());
        }
        for ah in st.action_holds.values() {
            pinned.insert(ah.ticket.clone());
        }
        for t in st.turns.values() {
            pinned.insert(t.ticket.clone());
        }
        for l in st.leases.values() {
            pinned.insert(l.ticket.clone());
        }
        for e in &st.inbox {
            pinned.insert(e.item.ticket.clone());
        }
        for tk in st.jobs.keys() {
            pinned.insert(tk.clone());
        }
        for tk in st.live_deliveries.keys() {
            pinned.insert(tk.clone());
        }
        for tk in st.replying_tickets.iter() {
            pinned.insert(tk.clone());
        }
        for tk in st.room_relays.keys().chain(st.room_private_relays.keys()) {
            pinned.insert(tk.clone());
        }
        for tk in st.attachment_jobs.keys() {
            pinned.insert(tk.clone());
        }
        // `T-03` & `T-23`: Expire orphaned open inbound AND outbound `reply_optional` tickets
        // older than `max_ttl_s` with no remaining inbox entry and clean up their stored rows.
        let optional_ttl_cutoff = now.saturating_sub_secs(u64::from(self.limits().max_ttl_s));
        let inbox_tickets: BTreeSet<TaskId> =
            st.inbox.iter().map(|e| e.item.ticket.clone()).collect();
        let orphaned_optional: Vec<TaskId> = st
            .tickets
            .iter()
            .filter(|(tk, t)| {
                t.room.reply_optional
                    && t.is_open()
                    && t.created_at < optional_ttl_cutoff
                    && !inbox_tickets.contains(*tk)
                    && !pinned.contains(*tk)
            })
            .map(|(tk, _)| tk.clone())
            .collect();
        for tk in &orphaned_optional {
            if let Some(t) = st.tickets.get_mut(tk) {
                t.state = TaskState::Completed;
                t.reason = None;
            }
            st.inbound_tickets.remove(tk);
            st.outbound_tickets.remove(tk);
            st.live_deliveries.remove(tk);
        }
        // First drop old terminal tickets past the retention threshold.
        st.tickets.retain(|tk, t| {
            t.is_open() || t.waiting > 0 || pinned.contains(tk) || t.created_at >= cutoff
        });
        // Then cap total remaining terminal tickets at MAX_TERMINAL_TICKETS (evicting oldest).
        let mut terminal: Vec<(Timestamp, TaskId)> = st
            .tickets
            .iter()
            .filter(|(tk, t)| !t.is_open() && t.waiting == 0 && !pinned.contains(*tk))
            .map(|(tk, t)| (t.created_at, tk.clone()))
            .collect();
        if terminal.len() > MAX_TERMINAL_TICKETS {
            terminal.sort_by_key(|(ts, _)| *ts);
            let to_drop = terminal.len() - MAX_TERMINAL_TICKETS;
            for (_, tk) in terminal.into_iter().take(to_drop) {
                st.tickets.remove(&tk);
            }
        }
        let retained_tickets: BTreeSet<TaskId> = st.tickets.keys().cloned().collect();
        st.outbound_tickets
            .retain(|tk, _| retained_tickets.contains(tk));
        st.directed_sessions
            .retain(|tk, _| retained_tickets.contains(tk));
    }

    pub(crate) async fn load_inbox(&self) {
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret::<Vec<InboxEntry>>(
                PENDING_INBOX_ENTRIES_KEY,
                PENDING_INBOX_ENTRIES_AAD,
            )
            .await
        };
        let Some(loaded) = loaded else {
            return;
        };
        if self.hydrate_inbox_entries(loaded).await {
            self.persist_inbox().await;
        }
    }

    /// Validates persisted inbox entries and adds them, with their tickets, to the live state.
    /// Returns `true` when an entry was dropped or rewritten, so the snapshot must be saved.
    ///
    /// Entries whose ticket, grant, or session could not be looked up become the new
    /// `unrecovered_inbox`. All state changes happen in one step at the end.
    async fn hydrate_inbox_entries(&self, loaded: Vec<InboxEntry>) -> bool {
        let now = self.now();
        let stored_inbound = self.state().inbound_tickets.clone();
        let mut rebuilt_tickets: Vec<Ticket> = Vec::new();
        let mut kept_entries: Vec<InboxEntry> = Vec::with_capacity(loaded.len());
        let mut unrecovered: Vec<InboxEntry> = Vec::new();
        let mut pruned_stale = false;
        for mut entry in loaded {
            entry.lease = None;
            if entry.item.item_kind == Some(InboxItemKind::Reply) {
                // Hydrate terminal outbound ticket from unread Reply so parked SEP-2663 `ask`
                // Tasks reconnecting after completion-before-restart recover the reply (`astra-21`).
                if let (Some(peer), Some(grant)) =
                    (entry.peer.clone(), entry.peer_route_grant.clone())
                {
                    let (state, reason, reply_text) =
                        match self.inner.store.task_get(&entry.item.ticket).await {
                            Ok(Some((s, r, txt))) => {
                                let s = if matches!(
                                    s,
                                    TaskState::Submitted
                                        | TaskState::Working
                                        | TaskState::InputRequired
                                        | TaskState::AuthRequired
                                ) {
                                    TaskState::Completed
                                } else {
                                    s
                                };
                                (s, r, txt.or_else(|| Some(entry.item.framed_text.clone())))
                            }
                            _ => (
                                TaskState::Completed,
                                None,
                                Some(entry.item.framed_text.clone()),
                            ),
                        };
                    rebuilt_tickets.push(Ticket {
                        task: entry.item.ticket.clone(),
                        thread: entry.item.thread.clone(),
                        direction: Direction::Outbound,
                        peer,
                        grant,
                        session: entry.session.clone(),
                        endpoint: entry.endpoint.clone(),
                        intent: Intent::Ask,
                        state,
                        reason,
                        reply_text,
                        provenance: None,
                        reply_source: entry.item.source,
                        reply_from: Some(entry.item.from_display.clone()),
                        origin_evidence: entry.origin_evidence.clone(),
                        seq: entry.seq,
                        created_at: entry.item.received_at,
                        waiting: 0,
                        content_waiters: 0,
                        live_approved: false,
                        room: crate::room::RoomTicketMeta {
                            reply_optional: false,
                            room_session: entry.room_session.clone(),
                            room_host: entry.room_host.clone(),
                            room_author_label: entry
                                .item
                                .room
                                .as_ref()
                                .map(|_| entry.item.from_display.clone()),
                            room_to_label: entry.item.to.clone(),
                            private_room: entry.private_room.clone(),
                        },
                    });
                }
                kept_entries.push(entry);
                continue;
            }
            let is_inbound_request = entry.live_capability.is_some()
                || entry.item.item_kind == Some(InboxItemKind::Request);
            if !is_inbound_request {
                // LEGACY-INFORM-COMPAT (L-011): rescue pre-upgrade unread peer `Inform` notes so
                // they surface in default `inbox()` as closed informational items instead of
                // staying hidden behind `include_notes: true`. Internal daemon-authored digests
                // (`InboxItemKind::DaemonNotice`, e.g. Mode 2 `SideHelperAnswered`) stay quiet.
                if entry.is_note && entry.item.item_kind == Some(InboxItemKind::Inform) {
                    entry.is_note = false;
                    pruned_stale = true;
                }
                kept_entries.push(entry);
                continue;
            }
            // Fail-closed validation for persisted live / inbound request entries (`astra-22`):
            // require verified peer/grant, non-error SQLite state that is still open, and an
            // active (non-revoked, non-expired) grant + unstopped session before admitting into
            // `st.inbox` or `st.tickets`.
            let (Some(peer), Some(grant)) = (entry.peer.clone(), entry.peer_route_grant.clone())
            else {
                pruned_stale = true;
                continue;
            };
            let task_row = match self.inner.store.task_get(&entry.item.ticket).await {
                Ok(row) => row,
                Err(err) => {
                    tracing::error!(
                        target: "agentchat::recovery",
                        ticket = %entry.item.ticket,
                        %err,
                        "withholding persisted inbound inbox entry because task_get failed"
                    );
                    unrecovered.push(entry);
                    continue;
                }
            };
            let (state, reason) = match task_row {
                Some((s, r, _))
                    if matches!(
                        s,
                        TaskState::Submitted
                            | TaskState::Working
                            | TaskState::InputRequired
                            | TaskState::AuthRequired
                            | TaskState::DeliveryUncertain
                    ) =>
                {
                    (s, r)
                }
                Some(_) => {
                    // Already terminal before restart — drop stale unread request copy.
                    pruned_stale = true;
                    continue;
                }
                None => {
                    // If `live_capability` is set, require a corroborating persisted inbound ticket
                    // rather than fabricating `Submitted` + `live_approved = true` out of thin air.
                    if entry.live_capability.is_some()
                        && !stored_inbound.contains_key(&entry.item.ticket)
                    {
                        tracing::warn!(
                            target: "agentchat::recovery",
                            ticket = %entry.item.ticket,
                            "quarantining live inbox entry missing both SQLite task row and inbound_tickets record"
                        );
                        pruned_stale = true;
                        continue;
                    }
                    (TaskState::Submitted, None)
                }
            };
            let grant_row = match self.inner.store.grant(&grant).await {
                Ok(Some(g)) if !g.revoked && g.expires_at.is_none_or(|e| e > now) => g,
                Ok(_) => {
                    pruned_stale = true;
                    continue;
                }
                Err(err) => {
                    tracing::error!(
                        target: "agentchat::recovery",
                        ticket = %entry.item.ticket,
                        %err,
                        "withholding persisted inbound inbox entry because grant lookup failed"
                    );
                    unrecovered.push(entry);
                    continue;
                }
            };
            let session = entry.session.clone().or(Some(grant_row.session.clone()));
            if let Some(ref sid) = session {
                match self.inner.store.get_shared_session(sid).await {
                    Ok(Some(s)) if !s.stopped => {}
                    Ok(_) => {
                        pruned_stale = true;
                        continue;
                    }
                    Err(err) => {
                        tracing::error!(
                            target: "agentchat::recovery",
                            ticket = %entry.item.ticket,
                            %err,
                            "withholding persisted inbound inbox entry because session lookup failed"
                        );
                        unrecovered.push(entry);
                        continue;
                    }
                }
            }
            let live_approved = entry.live_capability.is_some()
                || stored_inbound
                    .get(&entry.item.ticket)
                    .is_some_and(|r| r.live_approved);
            let canonical_intent = agentchat_policy::canonical_request_intent(entry.item.intent);
            if entry.item.intent != canonical_intent {
                entry.item.intent = canonical_intent;
                pruned_stale = true;
            }
            rebuilt_tickets.push(Ticket {
                task: entry.item.ticket.clone(),
                thread: entry.item.thread.clone(),
                direction: Direction::Inbound,
                peer,
                grant,
                session,
                endpoint: entry.endpoint.clone(),
                intent: canonical_intent,
                state,
                reason,
                reply_text: None,
                provenance: None,
                reply_source: PeerOrigin::Peer,
                reply_from: None,
                origin_evidence: entry.origin_evidence.clone(),
                seq: entry.seq,
                created_at: entry.item.received_at,
                waiting: 0,
                content_waiters: 0,
                live_approved,
                room: crate::room::RoomTicketMeta {
                    reply_optional: entry.reply_optional,
                    room_session: entry.room_session.clone(),
                    room_host: entry.room_host.clone(),
                    room_author_label: entry
                        .item
                        .room
                        .as_ref()
                        .map(|_| entry.item.from_display.clone()),
                    room_to_label: entry.item.to.clone(),
                    private_room: entry.private_room.clone(),
                },
            });
            kept_entries.push(entry);
        }
        {
            let mut st = self.state();
            for ticket in rebuilt_tickets {
                match st.tickets.entry(ticket.task.clone()) {
                    std::collections::btree_map::Entry::Vacant(v) => {
                        v.insert(ticket);
                    }
                    std::collections::btree_map::Entry::Occupied(mut o) => {
                        if ticket.direction == Direction::Outbound {
                            let existing = o.get_mut();
                            if ticket.reply_text.is_some() && existing.reply_text.is_none() {
                                existing.state = ticket.state;
                                existing.reason = ticket.reason;
                                existing.reply_text = ticket.reply_text;
                                existing.reply_source = ticket.reply_source;
                                if existing.origin_evidence.is_none() {
                                    existing.origin_evidence = ticket.origin_evidence;
                                }
                            }
                            // Merge `reply_from` and `reply_source` independently of `reply_text`
                            // so restored outbound tickets preserve the answering group member (`T-24`).
                            if existing.reply_from.is_none() && ticket.reply_from.is_some() {
                                existing.reply_from = ticket.reply_from;
                                existing.reply_source = ticket.reply_source;
                            }
                        }
                    }
                }
            }
            for entry in kept_entries {
                st.inbox.push(entry);
            }
            if unrecovered.is_empty() {
                st.degraded_recovery_keys.remove(PENDING_INBOX_ENTRIES_KEY);
            } else {
                st.degraded_recovery_keys
                    .insert(PENDING_INBOX_ENTRIES_KEY.to_string());
            }
            st.unrecovered_inbox = unrecovered;
        }
        pruned_stale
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
