//! Engine core: shared state, ports, typed errors, caller identity, and cross-cutting helpers
//! (progress notification, activity log, ring ledger, session view rows).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use agentchat_connector_api::{DeliveryOutcome, RingMode};
use agentchat_crypto::{CryptoError, Opened};
use agentchat_ipc_contract::{ClientKind, DaemonStatusResult, InboxItem};
use agentchat_platform_api::DaemonPlatform;
use agentchat_policy::{Cleared, Doorbell, HeldRequest, HoldReason, Limits};
use agentchat_ports::{
    Answerer, Clock, Directory, DirectoryError, EndpointId, Endpoints, Entropy, Link, LinkError,
    RingAttemptStatus, SharedNote, SharedSessionRecord, Store, StoreError,
};
use agentchat_protocol::{
    AnsweringMode, DeviceAddr, DevicePublicKeys, EnvelopeId, GrantId, HoldId, Intent,
    ParticipantId, Provenance, ReasonCode, ShareId, SharedSessionId, TaskId, TaskState, ThreadId,
    Timestamp, TrustLevel,
};
use agentchat_scanner::{PathPolicy, Scanner, Severity};
use agentchat_server_contract::ActivityEventKind;
use agentchat_viewmodel::{
    ActivityItem, ApprovalCard, ConnectionState, DomainEvent, SessionRow, SharedState,
};
use thiserror::Error;
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::identity::LocalIdentity;
use crate::rng::IdGen;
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboxEntry {
    pub endpoint: Option<EndpointId>,
    pub item: InboxItem,
    pub is_note: bool,
}

/// Time- and turn-bounded lease after an owner approves a live turn on a tainted request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaintedTurnLease {
    pub endpoint: EndpointId,
    pub ticket: TaskId,
    pub expires_at: Timestamp,
    pub turns_left: u32,
}

/// Owner-side open share link (k-derived key-auth key kept for ShareRedeem verification).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerShare {
    pub share: ShareId,
    pub session: SharedSessionId,
    pub key_auth: [u8; 32],
    pub mode: AnsweringMode,
    pub expires_at: Timestamp,
    pub single_use: bool,
    pub for_participant: Option<ParticipantId>,
}

/// Grantee-side redemption awaiting the owner's `ShareAccept`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingRedeem {
    pub share: ShareId,
    pub key_auth: [u8; 32],
    pub grant: GrantId,
    pub session: SharedSessionId,
    pub owner: DeviceAddr,
    pub owner_keys: DevicePublicKeys,
    pub owner_display: String,
    pub title: String,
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
    pub thread_turns: BTreeMap<ThreadId, u32>,
    pub repeats: BTreeMap<GrantId, (String, u32)>,
    pub settings: BTreeMap<String, PendingSetting>,
    pub activity: VecDeque<ActivityRecord>,
    pub popup_tokens: BTreeSet<String>,
    pub fire_and_forget: BTreeSet<EnvelopeId>,
    pub quiet_notes: u32,
    pub tampered_holds: u32,
    pub server_url: Option<String>,
    pub connection: Option<ConnectionState>,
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
    pub views: ViewHost,
    pub answer_slots: Arc<Semaphore>,
    pub progress: Notify,
    pub tasks: TaskTracker,
    pub shutdown: CancellationToken,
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
                views,
                answer_slots: Arc::new(Semaphore::new(slots)),
                progress: Notify::new(),
                tasks: TaskTracker::new(),
                shutdown: CancellationToken::new(),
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

    /// This device's address.
    #[must_use]
    pub fn me(&self) -> &DeviceAddr {
        &self.inner.identity.me
    }

    /// This device's public keys (published to the directory and pinned by peers).
    #[must_use]
    pub fn public_keys(&self) -> DevicePublicKeys {
        self.inner.identity.keys.public_keys()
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
            outcome: format!("{kind:?}"),
            redactions,
            duration_ms: 0,
            at,
        };
        let directory = Arc::clone(&self.inner.directory);
        self.inner.tasks.spawn(async move {
            let _ = directory.post_activity_meta(&event).await;
        });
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
        let st = self.state();
        DaemonStatusResult {
            running: !self.inner.shutdown.is_cancelled(),
            connected: !matches!(st.connection, None | Some(ConnectionState::Disconnected)),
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
        self.state().popup_tokens.remove(token)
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
        let grants = self.state().session_grants.clone();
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
        let _ = self
            .inner
            .store
            .task_set(task, TaskState::DeliveryUncertain, None, None)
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
                (p.display_name, p.trust >= TrustLevel::VerifiedByLink, label)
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
}
