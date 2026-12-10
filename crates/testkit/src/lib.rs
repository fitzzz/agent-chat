#![forbid(unsafe_code)]

//! Frozen Ring-2 hermetic test doubles (`FakeClock`, `SeededEntropy`, `InMemoryStore`,
//! `SimNet`, `FakeDirectory`, `FakeEndpoints`, `FakeAnswerer`, `FakeRepoReader`,
//! `FakeWorkerRuntime`, and `FakePlatform` for `DaemonPlatform` / `ShellPlatform`).

use core::convert::Infallible;
use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use agentchat_connector_api::{
    BoxStream, ConnectorError, DeliveryOutcome, RingMode, SessionContext, SpawnOutput, SpawnPort,
    SpawnRequest, VerifiedCompatFeed,
};
use agentchat_crypto::audit_chain_next;
use agentchat_ipc_contract::{ListenerKind, ShimContext, WakePath};
use agentchat_platform_api::{
    AppPaths, AutostartStatus, DaemonPlatform, IpcConnection, IpcListener, IpcStream, Lifecycle,
    LocalIpc, Notification, NotificationEvent, Notifier, NotifierCapabilities, Os, PanelCommand,
    PanelEvent, PanelHost, PeerProcess, Pid, PlatformCapabilities, PlatformError, PresenceProof,
    ProcessInfo, ProcessInspector, Sandbox, SandboxPolicy, SandboxStrength, SandboxedCommand,
    SecretStore, SecretStoreStatus, ShellPlatform, SurfaceLauncher, SurfaceRequest, TrayEvent,
    TrayHost, TrayModel, UserPresence,
};
use agentchat_policy::{
    Cleared, Doorbell, GrantSnapshot, HeldRecord, InboundDelivery, OutboundMessage, QuietNote,
    Receipt,
};
use agentchat_ports::{
    Accepted, AckToken, AnswerError, AnswerOutcome, AnswerScope, Answerer, Clock, Directory,
    DirectoryError, Disposition, EndpointId, EndpointSummary, Endpoints, Entropy, GrepMatch,
    Incoming, Link, LinkError, LinkKind, ListenerId, ListenerWake, LiveListener, OutboxRecord,
    OutboxState, PinnedPeerDevice, Reachability, Readiness, ReceivedShareRecord, RepoFile,
    RepoReader, RingAttemptId, RingAttemptRecord, RingAttemptStatus, SharedNote,
    SharedSessionRecord, Store, StoreError, WorkerJob, WorkerOutput, WorkerRuntime,
};
use agentchat_protocol::{
    ActionPolicy, AnsweringMode, B64, DeviceAddr, DeviceId, EnvelopeId, GrantId, HoldId,
    ParticipantId, ReasonCode, SealedEnvelope, ShareId, SharedSessionId, TaskId, TaskState,
    Timestamp,
};
use agentchat_server_contract::{
    ActivityEventDto, ConnectGrantRequest, CreateShareRequest, DeviceLoginPollRequest,
    DeviceLoginPollResponse, DeviceLoginStartRequest, DeviceLoginStartResponse, DeviceRecord,
    DirectoryParticipant, PeerPresence, PresenceUpdate, RedeemShareRequest, RedeemShareResponse,
    ServerInfo, SettingRequestDto, ShareDescriptorResponse, ShareRecord, SignedConnectorFeedDto,
    UpdateAccountActionPolicyRequest, UpdateDeviceKeysRequest, UpdateSessionActionPolicyRequest,
    UserSettingsDto,
};
use async_trait::async_trait;
use futures_util::stream;
use rand_core::{TryCryptoRng, TryRng};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use zeroize::Zeroizing;

// --- Deterministic Clock & Entropy ---

#[derive(Debug)]
pub struct FakeClock {
    now_ms: AtomicU64,
}

impl FakeClock {
    #[must_use]
    pub const fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    pub fn advance_ms(&self, delta: u64) -> Timestamp {
        let next = self.now_ms.fetch_add(delta, Ordering::SeqCst) + delta;
        Timestamp(next)
    }

    pub fn set(&self, ts: Timestamp) {
        self.now_ms.store(ts.as_millis(), Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.now_ms.load(Ordering::SeqCst))
    }
}

#[derive(Debug)]
pub struct SeededEntropy {
    state: Mutex<u64>,
}

impl SeededEntropy {
    #[must_use]
    pub fn new(seed: u64) -> Self {
        let nonzero = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self {
            state: Mutex::new(nonzero),
        }
    }

    #[must_use]
    pub fn next_u64(&self) -> u64 {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut x = *guard;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *guard = x;
        x
    }

    #[must_use]
    pub fn rng(&self) -> SeededRng {
        SeededRng(self.next_u64())
    }
}

impl Entropy for SeededEntropy {
    fn fill(&self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

#[derive(Clone, Debug)]
pub struct SeededRng(u64);

impl SeededRng {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self(if seed == 0 { 1 } else { seed })
    }
}

impl TryRng for SeededRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok((self.try_next_u64()? >> 32) as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        Ok(x)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for SeededRng {}

// --- InMemoryStore ---

#[derive(Debug, Default)]
struct StoreState {
    outbox: BTreeMap<EnvelopeId, OutboxRecord>,
    seen: BTreeSet<EnvelopeId>,
    ring_attempts: BTreeMap<String, RingAttemptRecord>,
    pinned: BTreeMap<DeviceAddr, PinnedPeerDevice>,
    sessions: BTreeMap<SharedSessionId, SharedSessionRecord>,
    grants: BTreeMap<GrantId, GrantSnapshot>,
    received_shares: Vec<ReceivedShareRecord>,
    holds: BTreeMap<HoldId, HeldRecord>,
    tasks: BTreeMap<TaskId, (TaskState, Option<ReasonCode>, Option<String>)>,
    notes: Vec<SharedNote>,
    audit: Vec<([u8; 32], Vec<u8>)>,
    attempt_seq: u64,
    local_settings: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
pub struct InMemoryStore {
    inner: Mutex<StoreState>,
}

impl InMemoryStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl Store for InMemoryStore {
    async fn outbox_reserve(
        &self,
        message: Cleared<OutboundMessage>,
        to: &DeviceAddr,
        sealed: &SealedEnvelope,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<(), StoreError> {
        let envelope_id = message.receipt().envelope_id.clone();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.outbox.insert(
            envelope_id.clone(),
            OutboxRecord {
                envelope_id,
                to: to.clone(),
                sealed: sealed.clone(),
                state: OutboxState::Reserved,
                attempts: 0,
                next_retry_at: now,
                expires_at,
            },
        );
        Ok(())
    }

    async fn outbox_set(
        &self,
        id: &EnvelopeId,
        state: OutboxState,
        attempts: u32,
        next_retry_at: Timestamp,
    ) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rec = guard
            .outbox
            .get_mut(id)
            .ok_or_else(|| StoreError::NotFound(id.to_string()))?;
        rec.state = state;
        rec.attempts = attempts;
        rec.next_retry_at = next_retry_at;
        Ok(())
    }

    async fn outbox_due(&self, now: Timestamp) -> Result<Vec<OutboxRecord>, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard
            .outbox
            .values()
            .filter(|r| {
                matches!(r.state, OutboxState::Reserved | OutboxState::Sent)
                    && r.next_retry_at <= now
                    && r.expires_at > now
            })
            .cloned()
            .collect())
    }

    async fn inbox_accept(
        &self,
        _sealed: &SealedEnvelope,
        envelope_id: &EnvelopeId,
        _now: Timestamp,
    ) -> Result<Accepted, StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.seen.insert(envelope_id.clone()) {
            Ok(Accepted::New)
        } else {
            Ok(Accepted::Duplicate)
        }
    }

    async fn begin_ring_attempt(
        &self,
        task: &TaskId,
        endpoint: &EndpointId,
        now: Timestamp,
    ) -> Result<RingAttemptId, StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.attempt_seq = guard.attempt_seq.saturating_add(1);
        let id = RingAttemptId(format!("ra_{}", guard.attempt_seq));
        guard.ring_attempts.insert(
            id.0.clone(),
            RingAttemptRecord {
                id: id.clone(),
                task: task.clone(),
                endpoint: endpoint.clone(),
                status: RingAttemptStatus::Dispatching,
                started_at: now,
            },
        );
        Ok(id)
    }

    async fn finish_ring_attempt(
        &self,
        attempt: &RingAttemptId,
        status: RingAttemptStatus,
    ) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rec = guard
            .ring_attempts
            .get_mut(&attempt.0)
            .ok_or_else(|| StoreError::NotFound(attempt.0.clone()))?;
        rec.status = status;
        Ok(())
    }

    async fn incomplete_ring_attempts(&self) -> Result<Vec<RingAttemptRecord>, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard
            .ring_attempts
            .values()
            .filter(|r| r.status == RingAttemptStatus::Dispatching)
            .cloned()
            .collect())
    }

    async fn put_pinned_device(&self, peer: &PinnedPeerDevice) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pinned.insert(peer.addr.clone(), peer.clone());
        Ok(())
    }

    async fn get_pinned_device(
        &self,
        addr: &DeviceAddr,
    ) -> Result<Option<PinnedPeerDevice>, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.pinned.get(addr).cloned())
    }

    async fn put_shared_session(&self, session: &SharedSessionRecord) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.sessions.insert(session.id.clone(), session.clone());
        Ok(())
    }

    async fn get_shared_session(
        &self,
        id: &SharedSessionId,
    ) -> Result<Option<SharedSessionRecord>, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.sessions.get(id).cloned())
    }

    async fn list_shared_sessions(&self) -> Result<Vec<SharedSessionRecord>, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.sessions.values().cloned().collect())
    }

    async fn grant(&self, id: &GrantId) -> Result<Option<GrantSnapshot>, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.grants.get(id).cloned())
    }

    async fn list_grants(&self) -> Result<Vec<GrantSnapshot>, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.grants.values().cloned().collect())
    }

    async fn put_grant(&self, grant: &GrantSnapshot) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.grants.insert(grant.id.clone(), grant.clone());
        Ok(())
    }

    async fn revoke_grant(&self, id: &GrantId) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(g) = guard.grants.get_mut(id) {
            g.revoked = true;
        }
        Ok(())
    }

    async fn set_mode(
        &self,
        session: &SharedSessionId,
        mode: AnsweringMode,
    ) -> Result<u32, StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rec = guard
            .sessions
            .get_mut(session)
            .ok_or_else(|| StoreError::NotFound(session.to_string()))?;
        rec.mode = mode;
        rec.binding_generation = rec.binding_generation.saturating_add(1);
        let next_gen = rec.binding_generation;
        for grant in guard.grants.values_mut() {
            if &grant.session == session {
                grant.mode = mode;
            }
        }
        Ok(next_gen)
    }

    async fn put_received_share(&self, share: &ReceivedShareRecord) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Schema v3 semantics: keyed by grant (upsert keeps the original insertion order).
        if let Some(existing) = guard
            .received_shares
            .iter_mut()
            .find(|r| r.grant == share.grant)
        {
            *existing = share.clone();
        } else {
            guard.received_shares.push(share.clone());
        }
        Ok(())
    }

    async fn list_received_shares(&self) -> Result<Vec<ReceivedShareRecord>, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.received_shares.clone())
    }

    async fn delete_received_share_by_grant(&self, grant: &GrantId) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.received_shares.retain(|r| &r.grant != grant);
        Ok(())
    }

    async fn get_local_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.local_settings.get(key).cloned())
    }

    async fn put_local_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .local_settings
            .insert(key.to_string(), value.to_string());
        Ok(())
    }

    async fn hold_put(&self, id: &HoldId, record: &HeldRecord) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.holds.insert(id.clone(), record.clone());
        Ok(())
    }

    async fn hold_take(&self, id: &HoldId) -> Result<Option<HeldRecord>, StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.holds.remove(id))
    }

    async fn hold_list(&self) -> Result<Vec<(HoldId, HeldRecord)>, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard
            .holds
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    async fn task_set(
        &self,
        task: &TaskId,
        state: TaskState,
        reason: Option<ReasonCode>,
        reply_text: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let existing_reply = guard.tasks.get(task).and_then(|(_, _, r)| r.clone());
        let next_reply = reply_text.map(str::to_string).or(existing_reply);
        guard
            .tasks
            .insert(task.clone(), (state, reason, next_reply));
        Ok(())
    }

    async fn task_get(
        &self,
        task: &TaskId,
    ) -> Result<Option<(TaskState, Option<ReasonCode>, Option<String>)>, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.tasks.get(task).cloned())
    }

    async fn publish_note(&self, note: &SharedNote) -> Result<(), StoreError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.notes.push(note.clone());
        Ok(())
    }

    async fn notes_for_share(
        &self,
        session: &SharedSessionId,
    ) -> Result<Vec<SharedNote>, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard
            .notes
            .iter()
            .filter(|n| &n.session == session)
            .cloned()
            .collect())
    }

    async fn audit_append(&self, receipt: &Receipt) -> Result<[u8; 32], StoreError> {
        let bytes = serde_json::to_vec(receipt).map_err(|e| StoreError::Io(e.to_string()))?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let prev = guard.audit.last().map_or([0u8; 32], |(h, _)| *h);
        let next = audit_chain_next(&prev, &bytes);
        guard.audit.push((next, bytes));
        Ok(next)
    }

    async fn verify_audit_chain(&self) -> Result<u64, StoreError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut prev = [0u8; 32];
        for (idx, (stored, bytes)) in guard.audit.iter().enumerate() {
            let expected = audit_chain_next(&prev, bytes);
            if &expected != stored {
                return Err(StoreError::AuditTampered {
                    seq: (idx + 1) as u64,
                });
            }
            prev = *stored;
        }
        Ok(guard.audit.len() as u64)
    }
}

// --- SimNet (In-Process Simulated Network for Multi-Daemon Tests) ---

#[derive(Debug, Default)]
struct SimNetInner {
    inboxes: BTreeMap<DeviceAddr, mpsc::UnboundedSender<Incoming>>,
    offline: BTreeSet<DeviceAddr>,
    queued: BTreeMap<DeviceAddr, Vec<Incoming>>,
    acked: Vec<AckToken>,
    nacked: Vec<AckToken>,
    cursor: u64,
}

#[derive(Clone, Debug, Default)]
pub struct SimNet {
    inner: Arc<Mutex<SimNetInner>>,
}

impl SimNet {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn attach(&self, addr: DeviceAddr, kind: LinkKind) -> SimLink {
        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.inboxes.insert(addr.clone(), tx.clone());
            if let Some(pending) = guard.queued.remove(&addr) {
                for item in pending {
                    let _ = tx.send(item);
                }
            }
        }
        SimLink {
            addr,
            kind,
            net: self.clone(),
            rx: Arc::new(AsyncMutex::new(Some(rx))),
        }
    }

    pub fn set_offline(&self, addr: &DeviceAddr, offline: bool) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if offline {
            guard.offline.insert(addr.clone());
        } else {
            guard.offline.remove(addr);
            if let (Some(tx), Some(pending)) =
                (guard.inboxes.get(addr).cloned(), guard.queued.remove(addr))
            {
                for item in pending {
                    let _ = tx.send(item);
                }
            }
        }
    }

    #[must_use]
    pub fn acked_tokens(&self) -> Vec<AckToken> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.acked.clone()
    }

    #[must_use]
    pub fn nacked_tokens(&self) -> Vec<AckToken> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.nacked.clone()
    }
}

#[derive(Clone)]
pub struct SimLink {
    addr: DeviceAddr,
    kind: LinkKind,
    net: SimNet,
    rx: Arc<AsyncMutex<Option<mpsc::UnboundedReceiver<Incoming>>>>,
}

impl fmt::Debug for SimLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimLink")
            .field("addr", &self.addr)
            .field("kind", &self.kind)
            .finish()
    }
}

#[async_trait]
impl Link for SimLink {
    fn kind(&self) -> LinkKind {
        self.kind
    }

    async fn reachability(&self, peer: &DeviceAddr) -> Reachability {
        let guard = self.net.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.offline.contains(peer) || !guard.inboxes.contains_key(peer) {
            Reachability::Offline
        } else {
            Reachability::Online
        }
    }

    async fn send(
        &self,
        to: &DeviceAddr,
        envelope: &SealedEnvelope,
    ) -> Result<Disposition, LinkError> {
        let mut guard = self.net.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.cursor = guard.cursor.saturating_add(1);
        let cursor = guard.cursor;
        let header: agentchat_protocol::EnvelopeHeader =
            serde_json::from_slice(envelope.hdr.as_bytes())
                .map_err(|e| LinkError::Io(e.to_string()))?;
        let item = Incoming {
            envelope: envelope.clone(),
            ack: AckToken {
                link: self.kind,
                cursor,
                envelope_id: header.id,
            },
            received_via: self.kind,
        };
        if guard.offline.contains(to) {
            if self.kind == LinkKind::Direct {
                return Err(LinkError::Unreachable(to.device.to_string()));
            }
            guard.queued.entry(to.clone()).or_default().push(item);
            return Ok(Disposition::QueuedOffline);
        }
        if let Some(tx) = guard.inboxes.get(to)
            && tx.send(item).is_ok()
        {
            return Ok(Disposition::DeliveredLive);
        }
        if self.kind == LinkKind::Direct {
            Err(LinkError::Unreachable(to.device.to_string()))
        } else {
            Ok(Disposition::QueuedOffline)
        }
    }

    fn incoming(&self) -> BoxStream<'static, Incoming> {
        let rx_holder = Arc::clone(&self.rx);
        Box::pin(stream::unfold(rx_holder, |holder| async move {
            let mut guard = holder.lock().await;
            let item = match guard.as_mut() {
                Some(rx) => rx.recv().await,
                None => None,
            };
            drop(guard);
            item.map(|msg| (msg, holder))
        }))
    }

    async fn ack(&self, token: AckToken) -> Result<(), LinkError> {
        let mut guard = self.net.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.acked.push(token);
        Ok(())
    }

    async fn nack(&self, token: AckToken) -> Result<(), LinkError> {
        let mut guard = self.net.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.nacked.push(token);
        Ok(())
    }

    async fn update_peer_candidates(
        &self,
        _peer: &DeviceAddr,
        _transport_key: Option<&[u8]>,
        _candidates: &[String],
    ) -> Result<(), LinkError> {
        Ok(())
    }
}

// --- FakeDirectory ---

#[derive(Debug, Default)]
struct DirectoryState {
    participants: Vec<DirectoryParticipant>,
    shares: BTreeMap<ShareId, ShareRecord>,
    setting_requests: Vec<SettingRequestDto>,
    activity: Vec<ActivityEventDto>,
    feed: Option<SignedConnectorFeedDto>,
    connected_grants: Vec<(GrantId, ConnectGrantRequest)>,
    session_action_policies: BTreeMap<SharedSessionId, Option<ActionPolicy>>,
    allow_own_computer_actions: bool,
}

#[derive(Clone, Debug, Default)]
pub struct FakeDirectory {
    inner: Arc<Mutex<DirectoryState>>,
}

impl FakeDirectory {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_participant(&self, p: DirectoryParticipant) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.participants.push(p);
    }

    pub fn push_setting_request(&self, req: SettingRequestDto) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.setting_requests.push(req);
    }
}

#[async_trait]
impl Directory for FakeDirectory {
    async fn server_info(&self) -> Result<ServerInfo, DirectoryError> {
        Ok(ServerInfo {
            api_version: 1,
            product_name: "agent-chat".to_string(),
            server_signing_key: B64(vec![0u8; 32]),
            supports_ws_relay: true,
            supports_sse_fallback: true,
            max_envelope_bytes: 262_144,
            mailbox_ttl_s: 259_200,
        })
    }

    async fn start_device_login(
        &self,
        _req: &DeviceLoginStartRequest,
    ) -> Result<DeviceLoginStartResponse, DirectoryError> {
        Ok(DeviceLoginStartResponse {
            device_code: "dev-code-1".to_string(),
            user_code: "ABCD-1234".to_string(),
            verification_uri: "https://chat.test/link".to_string(),
            expires_in_s: 600,
            interval_s: 1,
        })
    }

    async fn poll_device_login(
        &self,
        _req: &DeviceLoginPollRequest,
    ) -> Result<DeviceLoginPollResponse, DirectoryError> {
        Ok(DeviceLoginPollResponse::Pending)
    }

    async fn update_device_keys(
        &self,
        _req: &UpdateDeviceKeysRequest,
    ) -> Result<(), DirectoryError> {
        Ok(())
    }

    async fn find_participants(
        &self,
        query: &str,
    ) -> Result<Vec<DirectoryParticipant>, DirectoryError> {
        let q = query.to_lowercase();
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard
            .participants
            .iter()
            .filter(|p| {
                p.handle.to_lowercase().contains(&q) || p.display_name.to_lowercase().contains(&q)
            })
            .cloned()
            .collect())
    }

    async fn devices(
        &self,
        participant: &ParticipantId,
    ) -> Result<Vec<DeviceRecord>, DirectoryError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard
            .participants
            .iter()
            .find(|p| &p.id == participant)
            .map(|p| p.devices.clone())
            .unwrap_or_default())
    }

    async fn create_share(&self, req: &CreateShareRequest) -> Result<ShareRecord, DirectoryError> {
        self.create_share_with_id(None, req).await
    }

    async fn create_share_with_id(
        &self,
        client_id: Option<&ShareId>,
        req: &CreateShareRequest,
    ) -> Result<ShareRecord, DirectoryError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let id = match client_id {
            Some(id) => {
                if guard.shares.contains_key(id) {
                    return Err(DirectoryError::Validation(
                        "that share id is already in use".to_string(),
                    ));
                }
                id.clone()
            }
            None => ShareId::from_timestamp_and_random(
                req.expires_at.as_millis(),
                [guard.shares.len() as u8; 10],
            ),
        };
        let owner_p = guard
            .participants
            .first()
            .map(|p| p.id.clone())
            .unwrap_or_else(|| ParticipantId::from_timestamp_and_random(1, [1; 10]));
        let (owner_d, owner_keys) = guard
            .participants
            .first()
            .and_then(|p| p.devices.first())
            .map(|d| (d.id.clone(), d.keys.clone()))
            .unwrap_or_else(|| {
                (
                    DeviceId::from_timestamp_and_random(1, [2; 10]),
                    agentchat_protocol::DevicePublicKeys {
                        sign: B64(vec![0; 32]),
                        kem_key_id: agentchat_protocol::KemKeyId::from_timestamp_and_random(
                            1, [3; 10],
                        ),
                        agree: B64(vec![0; 32]),
                        suite: agentchat_protocol::CipherSuite::X25519ChaCha20,
                        kem_cert_sig: B64(vec![0; 64]),
                        kem_not_after: req.expires_at,
                    },
                )
            });
        let record = ShareRecord {
            id: id.clone(),
            shared_session: req.shared_session.clone(),
            owner: owner_p,
            owner_device: owner_d,
            owner_display: "Owner".to_string(),
            owner_keys,
            sealed_descriptor: req.sealed_descriptor.clone(),
            answering_mode: req.answering_mode,
            expires_at: req.expires_at,
            revoked: false,
        };
        guard.shares.insert(id, record.clone());
        Ok(record)
    }

    async fn get_share(&self, share: &ShareId) -> Result<ShareRecord, DirectoryError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .shares
            .get(share)
            .cloned()
            .ok_or_else(|| DirectoryError::NotFound(share.to_string()))
    }

    async fn get_share_descriptor(
        &self,
        share: &ShareId,
    ) -> Result<ShareDescriptorResponse, DirectoryError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rec = guard
            .shares
            .get(share)
            .filter(|r| !r.revoked)
            .ok_or_else(|| DirectoryError::NotFound(share.to_string()))?;
        Ok(ShareDescriptorResponse {
            share: rec.id.clone(),
            owner_display: rec.owner_display.clone(),
            sealed_descriptor: rec.sealed_descriptor.clone(),
            expires_at: rec.expires_at,
        })
    }

    async fn redeem_share(
        &self,
        share: &ShareId,
        _req: &RedeemShareRequest,
    ) -> Result<RedeemShareResponse, DirectoryError> {
        let rec = self.get_share(share).await?;
        let grant_id = GrantId::from_timestamp_and_random(rec.expires_at.as_millis(), [9; 10]);
        Ok(RedeemShareResponse {
            share: rec,
            grant_id,
        })
    }

    async fn revoke_share(&self, share: &ShareId) -> Result<(), DirectoryError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rec) = guard.shares.get_mut(share) {
            rec.revoked = true;
        }
        Ok(())
    }

    async fn publish_presence(&self, _update: &PresenceUpdate) -> Result<(), DirectoryError> {
        Ok(())
    }

    async fn fetch_presence(
        &self,
        _participant: &ParticipantId,
    ) -> Result<Vec<PeerPresence>, DirectoryError> {
        Ok(Vec::new())
    }

    async fn fetch_setting_requests(&self) -> Result<Vec<SettingRequestDto>, DirectoryError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.setting_requests.clone())
    }

    async fn ack_setting_request(&self, id: &str, _accepted: bool) -> Result<(), DirectoryError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.setting_requests.retain(|r| r.id != id);
        Ok(())
    }

    async fn post_activity_meta(&self, event: &ActivityEventDto) -> Result<(), DirectoryError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.activity.push(event.clone());
        Ok(())
    }

    async fn fetch_connector_feed(&self) -> Result<Option<SignedConnectorFeedDto>, DirectoryError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.feed.clone())
    }

    async fn connect_grant(
        &self,
        grant: &GrantId,
        req: &ConnectGrantRequest,
    ) -> Result<(), DirectoryError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.connected_grants.push((grant.clone(), req.clone()));
        Ok(())
    }

    async fn set_session_action_policy(
        &self,
        session: &SharedSessionId,
        req: &UpdateSessionActionPolicyRequest,
    ) -> Result<(), DirectoryError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .session_action_policies
            .insert(session.clone(), req.action_policy);
        Ok(())
    }

    async fn set_account_action_policy(
        &self,
        req: &UpdateAccountActionPolicyRequest,
    ) -> Result<(), DirectoryError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.allow_own_computer_actions = req.allow_own_computer_actions;
        Ok(())
    }

    async fn fetch_user_settings(&self) -> Result<UserSettingsDto, DirectoryError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(UserSettingsDto {
            default_answering_mode: AnsweringMode::LiveReadOnly,
            allow_own_computer_actions: guard.allow_own_computer_actions,
            notifications_enabled: true,
            tray_count_enabled: true,
            start_at_login: true,
        })
    }
}

impl FakeDirectory {
    /// Grants registered through `connect_grant` (bidirectional pairing).
    #[must_use]
    pub fn connected_grants(&self) -> Vec<(GrantId, ConnectGrantRequest)> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.connected_grants.clone()
    }

    /// Per-session action policies synced through `set_session_action_policy`.
    #[must_use]
    pub fn session_action_policy(&self, session: &SharedSessionId) -> Option<Option<ActionPolicy>> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.session_action_policies.get(session).copied()
    }

    /// Activity events posted through `post_activity_meta`.
    #[must_use]
    pub fn activity(&self) -> Vec<ActivityEventDto> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.activity.clone()
    }
}

// --- FakeEndpoints, FakeRepoReader, FakeAnswerer, FakeWorkerRuntime ---

#[derive(Debug, Default)]
struct EndpointsState {
    endpoints: Vec<EndpointSummary>,
    rings: Vec<(EndpointId, Doorbell)>,
    notes: Vec<(EndpointId, QuietNote)>,
    contexts: BTreeMap<EndpointId, SessionContext>,
    listeners: BTreeMap<
        EndpointId,
        (
            ListenerId,
            ListenerKind,
            mpsc::UnboundedSender<ListenerWake>,
        ),
    >,
    next_listener: u64,
}

#[derive(Clone, Debug, Default)]
pub struct FakeEndpoints {
    inner: Arc<Mutex<EndpointsState>>,
}

impl FakeEndpoints {
    #[must_use]
    pub fn new(endpoints: Vec<EndpointSummary>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(EndpointsState {
                endpoints,
                ..EndpointsState::default()
            })),
        }
    }

    pub fn set_context(&self, endpoint: EndpointId, ctx: SessionContext) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.contexts.insert(endpoint, ctx);
    }

    #[must_use]
    pub fn recorded_rings(&self) -> Vec<(EndpointId, Doorbell)> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.rings.clone()
    }

    #[must_use]
    pub fn recorded_notes(&self) -> Vec<(EndpointId, QuietNote)> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.notes.clone()
    }
}

#[async_trait]
impl Endpoints for FakeEndpoints {
    async fn list(&self) -> Vec<EndpointSummary> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.endpoints.clone()
    }

    async fn bind_client(&self, _peer: Option<Pid>, _shim: &ShimContext) -> Option<EndpointId> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.endpoints.first().map(|e| e.id.clone())
    }

    async fn ring(
        &self,
        endpoint: &EndpointId,
        doorbell: Cleared<Doorbell>,
        _mode: RingMode,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        let listener_tx = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.rings.push((endpoint.clone(), doorbell.get().clone()));
            guard.listeners.remove(endpoint).map(|(_, _, tx)| tx)
        };
        if let Some(tx) = listener_tx {
            let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
            if tx
                .send(ListenerWake::Doorbell {
                    bell: doorbell,
                    accept: Box::new(move |ok| {
                        let _ = ack_tx.send(ok);
                    }),
                })
                .is_ok()
                && matches!(ack_rx.await, Ok(true))
            {
                return Ok(DeliveryOutcome::Delivered { native_turn: None });
            }
        }
        Ok(DeliveryOutcome::Delivered { native_turn: None })
    }

    async fn note(
        &self,
        endpoint: &EndpointId,
        note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.notes.push((endpoint.clone(), note.get().clone()));
        Ok(DeliveryOutcome::Queued)
    }

    async fn context(
        &self,
        endpoint: &EndpointId,
        _max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.contexts.get(endpoint).cloned().unwrap_or_default())
    }

    async fn apply_compat_feed(&self, _feed: &VerifiedCompatFeed) -> Result<(), ConnectorError> {
        Ok(())
    }

    fn changes(&self) -> BoxStream<'static, EndpointId> {
        Box::pin(stream::empty())
    }

    async fn attach_listener(
        &self,
        endpoint: &EndpointId,
        _peer: Option<Pid>,
        kind: ListenerKind,
    ) -> Result<LiveListener, ConnectorError> {
        let (tx, rx) = mpsc::unbounded_channel();
        let id = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.next_listener += 1;
            let id = ListenerId(guard.next_listener);
            if let Some((_, _, prev)) = guard.listeners.insert(endpoint.clone(), (id, kind, tx)) {
                let _ = prev.send(ListenerWake::Superseded);
            }
            id
        };
        let inner = Arc::clone(&self.inner);
        let ep = endpoint.clone();
        let wakes = Box::pin(stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        }));
        Ok(LiveListener::new(id, wakes, move || {
            let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard
                .listeners
                .get(&ep)
                .is_some_and(|(cur, _, _)| *cur == id)
            {
                guard.listeners.remove(&ep);
            }
        }))
    }

    async fn wake_path(&self, endpoint: &EndpointId) -> WakePath {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard
            .endpoints
            .iter()
            .any(|e| e.id == *endpoint && e.wakes_by_itself)
        {
            WakePath::Native
        } else if guard.listeners.contains_key(endpoint) {
            WakePath::Listening
        } else {
            WakePath::NextTurn
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct FakeRepoReader {
    pub files: BTreeMap<String, String>,
    pub commit: String,
}

#[async_trait]
impl RepoReader for FakeRepoReader {
    async fn list(&self) -> Result<Vec<String>, AnswerError> {
        Ok(self.files.keys().cloned().collect())
    }

    async fn read(
        &self,
        rel_path: &str,
        _start_line: Option<u32>,
        _end_line: Option<u32>,
    ) -> Result<RepoFile, AnswerError> {
        let content = self
            .files
            .get(rel_path)
            .cloned()
            .ok_or_else(|| AnswerError::PathDenied(rel_path.to_string()))?;
        Ok(RepoFile {
            rel_path: rel_path.to_string(),
            content,
            commit: self.commit.clone(),
        })
    }

    async fn grep(&self, query: &str, max_matches: usize) -> Result<Vec<GrepMatch>, AnswerError> {
        let mut out = Vec::new();
        for (path, content) in &self.files {
            for (idx, line) in content.lines().enumerate() {
                if line.contains(query) {
                    out.push(GrepMatch {
                        rel_path: path.clone(),
                        line: (idx + 1) as u32,
                        excerpt: line.to_string(),
                    });
                    if out.len() >= max_matches {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug)]
pub struct FakeAnswerer {
    pub mode: AnsweringMode,
    pub outcome: AnswerOutcome,
}

#[async_trait]
impl Answerer for FakeAnswerer {
    fn mode(&self) -> AnsweringMode {
        self.mode
    }

    async fn readiness(&self) -> Readiness {
        Readiness::Ready
    }

    async fn answer(
        &self,
        _delivery: &Cleared<InboundDelivery>,
        _scope: AnswerScope<'_>,
    ) -> Result<AnswerOutcome, AnswerError> {
        Ok(self.outcome.clone())
    }
}

#[derive(Clone, Debug)]
pub struct FakeWorkerRuntime {
    pub output: WorkerOutput,
}

#[async_trait]
impl WorkerRuntime for FakeWorkerRuntime {
    fn id(&self) -> &str {
        "fake-worker"
    }

    async fn run(
        &self,
        _job: WorkerJob,
        _repo: Option<Arc<dyn RepoReader>>,
    ) -> Result<WorkerOutput, AnswerError> {
        Ok(self.output.clone())
    }
}

// --- FakePlatform Doubles (100% OS-Agnostic In-Memory Platform) ---

#[derive(Clone, Debug)]
pub struct FakePaths {
    pub root: PathBuf,
}

impl AppPaths for FakePaths {
    fn config_dir(&self) -> PathBuf {
        self.root.join("config")
    }
    fn data_dir(&self) -> PathBuf {
        self.root.join("data")
    }
    fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }
    fn cache_dir(&self) -> PathBuf {
        self.root.join("cache")
    }
    fn runtime_dir(&self) -> PathBuf {
        self.root.join("run")
    }
}

#[derive(Debug, Default)]
pub struct FakeSecretStore {
    values: Mutex<BTreeMap<String, Vec<u8>>>,
}

#[async_trait]
impl SecretStore for FakeSecretStore {
    async fn status(&self) -> SecretStoreStatus {
        SecretStoreStatus::Ready
    }

    async fn get(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        let guard = self.values.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.get(key).cloned().map(Zeroizing::new))
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<(), PlatformError> {
        let mut guard = self.values.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(key.to_string(), value.to_vec());
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), PlatformError> {
        let mut guard = self.values.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(key);
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct FakeLocalIpc {
    listeners: Arc<Mutex<BTreeMap<String, mpsc::UnboundedSender<IpcConnection>>>>,
}

struct FakeIpcListener {
    endpoint: String,
    rx: AsyncMutex<mpsc::UnboundedReceiver<IpcConnection>>,
}

#[async_trait]
impl IpcListener for FakeIpcListener {
    fn endpoint_name(&self) -> &str {
        &self.endpoint
    }

    async fn accept(&self) -> Result<IpcConnection, PlatformError> {
        let mut guard = self.rx.lock().await;
        guard
            .recv()
            .await
            .ok_or_else(|| PlatformError::Io("listener closed".to_string()))
    }
}

#[async_trait]
impl LocalIpc for FakeLocalIpc {
    async fn bind(&self, endpoint: &str) -> Result<Box<dyn IpcListener>, PlatformError> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut guard = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(endpoint.to_string(), tx);
        Ok(Box::new(FakeIpcListener {
            endpoint: endpoint.to_string(),
            rx: AsyncMutex::new(rx),
        }))
    }

    async fn connect(&self, endpoint: &str) -> Result<Box<dyn IpcStream>, PlatformError> {
        let tx = {
            let guard = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .get(endpoint)
                .cloned()
                .ok_or_else(|| PlatformError::NotFound(endpoint.to_string()))?
        };
        let (client, server) = tokio::io::duplex(64 * 1024);
        let conn = IpcConnection {
            stream: Box::new(server),
            peer: PeerProcess {
                pid: Some(Pid(1000)),
                same_user: true,
            },
        };
        tx.send(conn)
            .map_err(|_| PlatformError::Io("listener dropped".to_string()))?;
        Ok(Box::new(client))
    }
}

#[derive(Debug, Default)]
pub struct FakeProcessInspector {
    pub processes: Mutex<BTreeMap<Pid, ProcessInfo>>,
    pub envs: Mutex<BTreeMap<Pid, BTreeMap<String, String>>>,
}

impl FakeProcessInspector {
    pub fn insert(&self, info: ProcessInfo, env: BTreeMap<String, String>) {
        let pid = info.pid;
        self.processes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pid, info);
        self.envs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pid, env);
    }
    pub fn remove(&self, pid: Pid) {
        self.processes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&pid);
        self.envs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&pid);
    }
}

impl ProcessInspector for FakeProcessInspector {
    fn info(&self, pid: Pid) -> Option<ProcessInfo> {
        self.processes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .cloned()
    }

    fn ancestry(&self, pid: Pid) -> Vec<ProcessInfo> {
        let map = self.processes.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        let mut cur = Some(pid);
        let mut guard_depth = 0usize;
        while let Some(p) = cur {
            if guard_depth > 64 {
                break;
            }
            guard_depth += 1;
            let Some(info) = map.get(&p).cloned() else {
                break;
            };
            cur = info.parent;
            out.push(info);
        }
        out
    }

    fn list_processes(&self) -> Vec<ProcessInfo> {
        self.processes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    fn env_vars(&self, pid: Pid, allowlist: &[&str]) -> Vec<(String, Zeroizing<String>)> {
        let guard = self.envs.lock().unwrap_or_else(|e| e.into_inner());
        let Some(env_map) = guard.get(&pid) else {
            return Vec::new();
        };
        allowlist
            .iter()
            .filter_map(|key| {
                env_map
                    .get(*key)
                    .map(|val| ((*key).to_string(), Zeroizing::new(val.clone())))
            })
            .collect()
    }
}

#[derive(Clone, Debug)]
pub struct FakeSandbox {
    pub strength: SandboxStrength,
}

impl Sandbox for FakeSandbox {
    fn strength(&self) -> SandboxStrength {
        self.strength
    }

    fn wrap(
        &self,
        command: SandboxedCommand,
        _policy: &SandboxPolicy,
    ) -> Result<SandboxedCommand, PlatformError> {
        if self.strength == SandboxStrength::None {
            return Err(PlatformError::Unsupported("no sandbox".to_string()));
        }
        Ok(command)
    }
}

#[derive(Debug, Default)]
pub struct FakeSpawner {
    pub calls: Mutex<Vec<SpawnRequest>>,
    pub next_output: Mutex<Option<SpawnOutput>>,
}

#[async_trait]
impl SpawnPort for FakeSpawner {
    async fn run(&self, request: SpawnRequest) -> Result<SpawnOutput, ConnectorError> {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(request);
        let out = self
            .next_output
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or(SpawnOutput {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: false,
            });
        Ok(out)
    }
}

#[derive(Debug, Default)]
pub struct FakeTrayHost;

#[async_trait]
impl TrayHost for FakeTrayHost {
    async fn start(
        &self,
        _initial: TrayModel,
        _events: mpsc::Sender<TrayEvent>,
    ) -> Result<(), PlatformError> {
        Ok(())
    }
    async fn apply(&self, _model: TrayModel) -> Result<(), PlatformError> {
        Ok(())
    }
    async fn stop(&self) -> Result<(), PlatformError> {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct FakeNotifier;

#[async_trait]
impl Notifier for FakeNotifier {
    async fn capabilities(&self) -> NotifierCapabilities {
        NotifierCapabilities {
            actions: true,
            persistence: true,
            markup: false,
        }
    }
    async fn start(&self, _events: mpsc::Sender<NotificationEvent>) -> Result<(), PlatformError> {
        Ok(())
    }
    async fn show(&self, _notification: Notification) -> Result<(), PlatformError> {
        Ok(())
    }
    async fn dismiss(&self, _key: &str) -> Result<(), PlatformError> {
        Ok(())
    }
}

/// Records every `PanelCommand` and reports a configurable availability.
#[derive(Debug, Default)]
pub struct FakePanelHost {
    pub available: bool,
    pub commands: Mutex<Vec<PanelCommand>>,
    pub events: Mutex<Option<mpsc::Sender<PanelEvent>>>,
}

impl FakePanelHost {
    #[must_use]
    pub fn available() -> Self {
        Self {
            available: true,
            ..Self::default()
        }
    }

    /// Snapshot of commands received so far.
    #[must_use]
    pub fn commands(&self) -> Vec<PanelCommand> {
        self.commands
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Emits a panel event to the started shell (no-op before `start`).
    pub async fn emit(&self, event: PanelEvent) {
        let tx = self
            .events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(tx) = tx {
            let _ = tx.send(event).await;
        }
    }
}

#[async_trait]
impl PanelHost for FakePanelHost {
    fn available(&self) -> bool {
        self.available
    }
    async fn start(&self, events: mpsc::Sender<PanelEvent>) -> Result<(), PlatformError> {
        *self.events.lock().unwrap_or_else(|e| e.into_inner()) = Some(events);
        Ok(())
    }
    async fn send(&self, cmd: PanelCommand) -> Result<(), PlatformError> {
        self.commands
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(cmd);
        Ok(())
    }
    async fn stop(&self) -> Result<(), PlatformError> {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct FakeSurfaceLauncher;

#[async_trait]
impl SurfaceLauncher for FakeSurfaceLauncher {
    async fn open(&self, _request: SurfaceRequest) -> Result<(), PlatformError> {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct FakeLifecycle;

#[async_trait]
impl Lifecycle for FakeLifecycle {
    async fn autostart_status(&self) -> Result<AutostartStatus, PlatformError> {
        Ok(AutostartStatus::Unsupported)
    }
    async fn set_autostart(&self, _enabled: bool) -> Result<(), PlatformError> {
        Ok(())
    }
    async fn register_url_scheme(&self, _scheme: &str) -> Result<(), PlatformError> {
        Ok(())
    }
    async fn survives_logout(&self) -> bool {
        false
    }
}

#[derive(Debug, Default)]
pub struct FakeUserPresence;

#[async_trait]
impl UserPresence for FakeUserPresence {
    async fn available(&self) -> bool {
        true
    }
    async fn verify(&self, _reason: &str) -> Result<PresenceProof, PlatformError> {
        Ok(PresenceProof {
            method: "fake".to_string(),
            verified: true,
        })
    }
}

#[must_use]
pub fn fake_daemon_platform(root: PathBuf) -> DaemonPlatform {
    DaemonPlatform {
        caps: PlatformCapabilities {
            os: Os::Linux,
            desktop: Some("fake".to_string()),
            headless: true,
            has_native_tray: false,
            has_notification_actions: false,
            requires_daemon_claude_hold: false,
            supports_codex_control_socket: true,
            max_local_socket_path_bytes: 108,
        },
        paths: Arc::new(FakePaths { root }),
        ipc: Arc::new(FakeLocalIpc::default()),
        secrets: Arc::new(FakeSecretStore::default()),
        processes: Arc::new(FakeProcessInspector::default()),
        sandbox: Arc::new(FakeSandbox {
            strength: SandboxStrength::Full,
        }),
        lifecycle: Arc::new(FakeLifecycle),
        presence: Arc::new(FakeUserPresence),
    }
}

#[must_use]
pub fn fake_shell_platform(root: PathBuf) -> ShellPlatform {
    ShellPlatform {
        caps: PlatformCapabilities {
            os: Os::Linux,
            desktop: Some("fake".to_string()),
            headless: true,
            has_native_tray: true,
            has_notification_actions: true,
            requires_daemon_claude_hold: false,
            supports_codex_control_socket: true,
            max_local_socket_path_bytes: 108,
        },
        paths: Arc::new(FakePaths { root }),
        ipc: Arc::new(FakeLocalIpc::default()),
        tray: Arc::new(FakeTrayHost),
        notifier: Arc::new(FakeNotifier),
        surfaces: Arc::new(FakeSurfaceLauncher),
        lifecycle: Arc::new(FakeLifecycle),
        panel: Arc::new(FakePanelHost::default()),
    }
}

#[cfg(test)]
mod tests {
    use agentchat_platform_api::conformance::{
        Expectations, daemon_platform_conforms, shell_platform_conforms,
    };

    use super::*;

    #[tokio::test]
    async fn fake_platform_passes_conformance_suite() {
        let daemon = fake_daemon_platform(PathBuf::from("/tmp/ac-test"));
        let shell = fake_shell_platform(PathBuf::from("/tmp/ac-test"));
        let exp = Expectations::headless("test-conformance-sock");
        daemon_platform_conforms(&daemon, &exp).await.unwrap();
        shell_platform_conforms(&shell, &exp).await.unwrap();
    }
}
