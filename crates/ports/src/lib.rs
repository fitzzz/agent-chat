#![forbid(unsafe_code)]

//! Frozen Ring-1 hexagonal ports consumed exclusively by `agentchat-engine` (Law L4) and
//! implemented by Ring-2 adapters (`store`, `transport`, `transport-iroh`, `server-client`,
//! `connector-host`, `answering`, and `testkit` doubles).

use core::fmt;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agentchat_connector_api::{
    BoxStream, ConnectorError, DeliveryOutcome, RingMode, SessionContext, VerifiedCompatFeed,
};
use agentchat_crypto::{BlobKeys, BlobLayout};
use agentchat_ipc_contract::{ListenerKind, ShimContext, WakePath};
use agentchat_platform_api::Pid;
use agentchat_policy::{
    Cleared, Doorbell, GrantSnapshot, HeldRecord, HoldReason, InboundDelivery, OutboundMessage,
    QuietNote, Receipt,
};
use agentchat_protocol::{
    ActionPolicy, AnsweringMode, AttachmentId, BlobId, ContentRef, DeviceAddr, DeviceId,
    DevicePublicKeys, EnvelopeId, GrantId, HoldId, Intent, NoteId, ParticipantId, ReasonCode,
    SealedEnvelope, ShareId, SharedSessionId, TaskId, TaskState, Timestamp, TrustLevel,
};
use agentchat_scanner::ViewExt;
use agentchat_server_contract::web::ManagedSessionDto;
use agentchat_server_contract::{
    ActivityEventDto, BlobStatus, BlobStoreInfo, ConnectGrantRequest, CreateBlobRequest,
    CreateShareRequest, DeviceLoginPollRequest, DeviceLoginPollResponse, DeviceLoginStartRequest,
    DeviceLoginStartResponse, DeviceRecord, DirectoryParticipant, PeerPresence, PresenceUpdate,
    RedeemShareRequest, RedeemShareResponse, ServerInfo, SettingRequestDto,
    ShareDescriptorResponse, ShareRecord, SignedConnectorFeedDto, UpdateAccountActionPolicyRequest,
    UpdateDeviceKeysRequest, UpdateSessionActionPolicyRequest, UserSettingsDto,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;

// --- Clock & Entropy ---

pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
}

pub trait Entropy: Send + Sync {
    fn fill(&self, dst: &mut [u8]);
}

// --- Transport Link ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Direct,
    Relay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reachability {
    Online,
    Degraded,
    Offline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    DeliveredLive,
    QueuedOffline,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AckToken {
    pub link: LinkKind,
    pub cursor: u64,
    pub envelope_id: EnvelopeId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incoming {
    pub envelope: SealedEnvelope,
    pub ack: AckToken,
    pub received_via: LinkKind,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum LinkError {
    #[error("peer unreachable: {0}")]
    Unreachable(String),
    #[error("connection timed out")]
    Timeout,
    #[error("peer rejected envelope: {0:?}")]
    Rejected(ReasonCode),
    #[error("transport I/O error: {0}")]
    Io(String),
    #[error("not yet implemented ({0})")]
    NotImplemented(&'static str),
}

#[async_trait]
pub trait Link: Send + Sync {
    fn kind(&self) -> LinkKind;
    async fn reachability(&self, peer: &DeviceAddr) -> Reachability;
    async fn send(
        &self,
        to: &DeviceAddr,
        envelope: &SealedEnvelope,
    ) -> Result<Disposition, LinkError>;
    fn incoming(&self) -> BoxStream<'static, Incoming>;
    async fn ack(&self, token: AckToken) -> Result<(), LinkError>;
    async fn update_peer_candidates(
        &self,
        peer: &DeviceAddr,
        transport_key: Option<&[u8]>,
        candidates: &[String],
    ) -> Result<(), LinkError>;

    /// Releases a failed delivery cursor for retry instead of acknowledging it.
    async fn nack(&self, _token: AckToken) -> Result<(), LinkError> {
        Ok(())
    }

    /// Server-pushed change notifications (`ServerFrame::Changed` / `MailboxEvent::Changed`).
    fn change_notices(&self) -> Option<BoxStream<'static, String>> {
        None
    }

    /// Link-level connection state changes (e.g. relay connected / reconnecting / offline).
    fn liveness(&self) -> Option<BoxStream<'static, Reachability>> {
        None
    }

    /// Whether this link currently holds a live connection (independent of a specific peer).
    async fn is_connected(&self) -> bool {
        false
    }

    /// Local direct-transport public key and address candidates for presence publishing.
    fn local_presence(&self) -> Option<(Vec<u8>, Vec<String>)> {
        None
    }

    /// Publishes local LAN presence over an already-connected duplex transport (e.g. WS
    /// `ClientFrame::Presence`), returning `Ok(true)` if sent on the wire or `Ok(false)` when
    /// callers should fall back to `Directory::publish_presence`.
    async fn publish_presence(
        &self,
        _transport_key: Option<&[u8]>,
        _candidates: &[String],
    ) -> Result<bool, LinkError> {
        Ok(false)
    }

    /// Whether the active relay transport supports server-initiated push notices (WS or SSE).
    fn is_push_capable(&self) -> bool {
        false
    }

    /// Monotonic control-plane state revision advertised by the server in `ServerFrame::Ready`.
    fn relay_state_rev(&self) -> Option<i64> {
        None
    }

    /// Explicitly admits a verified/pinned peer's transport public key into the LAN allowlist.
    async fn allow_peer(&self, _peer: &DeviceAddr, _transport_key: &[u8]) -> Result<(), LinkError> {
        Ok(())
    }

    /// Removes a peer's direct route and revokes its transport key from the LAN allowlist.
    async fn revoke_peer(&self, _peer: &DeviceAddr) -> Result<(), LinkError> {
        Ok(())
    }

    /// Revokes every admitted peer's direct route, transport key, and active LAN connections
    /// (used on sign-out so no authenticated LAN traffic survives after credentials are cleared).
    async fn revoke_all_peers(&self) -> Result<(), LinkError> {
        Ok(())
    }
}

// --- Endpoints (SessionGraph + ConnectorHost) ---

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EndpointId(pub String);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSummary {
    pub id: EndpointId,
    pub title: String,
    pub runs_in: String,
    pub connector_id: String,
    pub wakes_by_itself: bool,
    pub cwd: Option<PathBuf>,
    pub repo_root: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ListenerId(pub u64);

pub enum ListenerWake {
    /// Ladder selected this listener (Law L6: ONLY `Cleared<Doorbell>`).
    /// Call `accept(true)` once delivered to client, `accept(false)` if pre-write unavailable.
    Doorbell {
        bell: Cleared<Doorbell>,
        accept: Box<dyn FnOnce(bool) + Send>,
    },
    Superseded,
}

impl fmt::Debug for ListenerWake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Doorbell { bell, .. } => f
                .debug_struct("ListenerWake::Doorbell")
                .field("bell", bell)
                .finish_non_exhaustive(),
            Self::Superseded => f.write_str("ListenerWake::Superseded"),
        }
    }
}

pub struct LiveListener {
    pub id: ListenerId,
    pub wakes: BoxStream<'static, ListenerWake>,
    detach: Option<Box<dyn FnOnce() + Send>>,
}

impl fmt::Debug for LiveListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveListener")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl LiveListener {
    pub fn new(
        id: ListenerId,
        wakes: BoxStream<'static, ListenerWake>,
        detach: impl FnOnce() + Send + 'static,
    ) -> Self {
        Self {
            id,
            wakes,
            detach: Some(Box::new(detach)),
        }
    }
}

impl Drop for LiveListener {
    fn drop(&mut self) {
        if let Some(detach) = self.detach.take() {
            detach();
        }
    }
}

#[async_trait]
pub trait Endpoints: Send + Sync {
    async fn list(&self) -> Vec<EndpointSummary>;
    /// Returns the most recently cached endpoint summaries without re-running connector discovery.
    async fn cached_list(&self) -> Vec<EndpointSummary> {
        self.list().await
    }
    async fn bind_client(&self, peer: Option<Pid>, shim: &ShimContext) -> Option<EndpointId>;
    async fn ring(
        &self,
        endpoint: &EndpointId,
        doorbell: Cleared<Doorbell>,
        mode: RingMode,
    ) -> Result<DeliveryOutcome, ConnectorError>;
    async fn note(
        &self,
        endpoint: &EndpointId,
        note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError>;
    async fn context(
        &self,
        endpoint: &EndpointId,
        max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError>;
    async fn apply_compat_feed(&self, feed: &VerifiedCompatFeed) -> Result<(), ConnectorError>;
    fn changes(&self) -> BoxStream<'static, EndpointId>;

    async fn attach_listener(
        &self,
        endpoint: &EndpointId,
        peer: Option<Pid>,
        kind: ListenerKind,
    ) -> Result<LiveListener, ConnectorError> {
        let _ = (endpoint, peer, kind);
        Err(ConnectorError::NotImplemented("attach_listener"))
    }

    async fn wake_path(&self, endpoint: &EndpointId) -> WakePath {
        let _ = endpoint;
        WakePath::NextTurn
    }

    /// `true` only for a session whose managed host verifiably runs and sandboxes the agent's
    /// tools itself. Fail-closed default: no endpoint is host-confined.
    fn is_host_confined(&self, _endpoint: &EndpointId) -> bool {
        false
    }
}

// --- Directory (Server Control Plane REST Client) ---

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum DirectoryError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("validation failed: {0}")]
    Validation(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("not yet implemented ({0})")]
    NotImplemented(&'static str),
}

/// One active (non-revoked, non-expired) grant scoped to the authenticated device
/// (`GET /api/v1/grants`, `T-05`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveDeviceGrant {
    pub grant: GrantId,
    pub session: SharedSessionId,
    pub role: String,
}

#[async_trait]
pub trait Directory: Send + Sync {
    async fn server_info(&self) -> Result<ServerInfo, DirectoryError>;
    async fn start_device_login(
        &self,
        req: &DeviceLoginStartRequest,
    ) -> Result<DeviceLoginStartResponse, DirectoryError>;
    async fn poll_device_login(
        &self,
        req: &DeviceLoginPollRequest,
    ) -> Result<DeviceLoginPollResponse, DirectoryError>;
    /// Like [`Directory::poll_device_login`], also returning any server-requested RFC 8628
    /// `slow_down` / `Retry-After` interval hint (in seconds).
    async fn poll_device_login_hinted(
        &self,
        req: &DeviceLoginPollRequest,
    ) -> Result<(DeviceLoginPollResponse, Option<u32>), DirectoryError> {
        self.poll_device_login(req).await.map(|r| (r, None))
    }
    async fn update_device_keys(&self, req: &UpdateDeviceKeysRequest)
    -> Result<(), DirectoryError>;
    /// Fetches the authenticated participant's own directory record (`GET /api/v1/me`).
    async fn me(&self) -> Result<DirectoryParticipant, DirectoryError> {
        Err(DirectoryError::NotImplemented("me"))
    }
    async fn find_participants(
        &self,
        query: &str,
    ) -> Result<Vec<DirectoryParticipant>, DirectoryError>;
    async fn devices(
        &self,
        participant: &ParticipantId,
    ) -> Result<Vec<DeviceRecord>, DirectoryError>;
    async fn create_share(&self, req: &CreateShareRequest) -> Result<ShareRecord, DirectoryError>;
    /// Creates a share with an optional client-minted `ShareId` so the descriptor HKDF salt and
    /// AAD match the server's share id before upload.
    async fn create_share_with_id(
        &self,
        id: Option<&ShareId>,
        req: &CreateShareRequest,
    ) -> Result<ShareRecord, DirectoryError> {
        let _ = id;
        self.create_share(req).await
    }
    async fn get_share(&self, share: &ShareId) -> Result<ShareRecord, DirectoryError>;
    /// Public ciphertext-only descriptor (`GET /api/v1/s/{share}/descriptor`) usable before the
    /// grantee has redeemed the share.
    async fn get_share_descriptor(
        &self,
        share: &ShareId,
    ) -> Result<ShareDescriptorResponse, DirectoryError> {
        let rec = self.get_share(share).await?;
        Ok(ShareDescriptorResponse {
            share: rec.id,
            owner_display: rec.owner_display,
            sealed_descriptor: rec.sealed_descriptor,
            expires_at: rec.expires_at,
        })
    }
    async fn redeem_share(
        &self,
        share: &ShareId,
        req: &RedeemShareRequest,
    ) -> Result<RedeemShareResponse, DirectoryError>;
    async fn revoke_share(&self, share: &ShareId) -> Result<(), DirectoryError>;
    async fn publish_presence(&self, update: &PresenceUpdate) -> Result<(), DirectoryError>;
    async fn fetch_presence(
        &self,
        participant: &ParticipantId,
    ) -> Result<Vec<PeerPresence>, DirectoryError>;
    /// Fetches fresh LAN presence hints for all direct-grant peers and own other devices in one
    /// unfiltered `GET /api/v1/presence` call.
    async fn fetch_all_presence(&self) -> Result<Vec<PeerPresence>, DirectoryError> {
        Err(DirectoryError::NotImplemented("fetch_all_presence"))
    }
    async fn fetch_setting_requests(&self) -> Result<Vec<SettingRequestDto>, DirectoryError>;
    async fn ack_setting_request(&self, id: &str, accepted: bool) -> Result<(), DirectoryError>;
    async fn post_activity_meta(&self, event: &ActivityEventDto) -> Result<(), DirectoryError>;
    /// Posts a batch of content-free activity metadata events (`POST /api/v1/activity/batch`).
    async fn post_activity_meta_batch(
        &self,
        events: &[ActivityEventDto],
    ) -> Result<(), DirectoryError> {
        let _ = events;
        Err(DirectoryError::NotImplemented("post_activity_meta_batch"))
    }
    async fn fetch_connector_feed(&self) -> Result<Option<SignedConnectorFeedDto>, DirectoryError>;
    /// Server-side mirror of this device's active shared sessions (`GET /api/v1/sessions`).
    async fn list_sessions(&self) -> Result<Vec<ManagedSessionDto>, DirectoryError> {
        Err(DirectoryError::NotImplemented("list_sessions"))
    }
    /// Syncs a locally authoritative answering-mode change to the server (`PUT /api/v1/sessions/{id}/mode`).
    async fn set_session_mode(
        &self,
        session: &SharedSessionId,
        mode: AnsweringMode,
    ) -> Result<(), DirectoryError> {
        let _ = (session, mode);
        Err(DirectoryError::NotImplemented("set_session_mode"))
    }
    /// Stops a shared session on the server (`DELETE /api/v1/sessions/{id}`).
    async fn stop_session(&self, session: &SharedSessionId) -> Result<(), DirectoryError> {
        let _ = session;
        Err(DirectoryError::NotImplemented("stop_session"))
    }
    /// Dynamically updates the target server URL without restarting the daemon.
    async fn reconfigure_server(
        &self,
        _base_url: &str,
        _allow_insecure_http: bool,
    ) -> Result<(), DirectoryError> {
        Ok(())
    }
    /// Dynamically installs device credentials after enrollment completes.
    async fn set_credentials(
        &self,
        _device: DeviceId,
        _bearer_token: &str,
    ) -> Result<(), DirectoryError> {
        Ok(())
    }
    /// Clears in-memory bearer credentials and tears down any active relay session on sign-out.
    async fn clear_credentials(&self) -> Result<(), DirectoryError> {
        Ok(())
    }
    /// Registers the grantee's paired local session for a grant
    /// (`POST /api/v1/grants/{grant}/connect`, AUTO-LIVE-001 bidirectional tunnels).
    async fn connect_grant(
        &self,
        grant: &GrantId,
        req: &ConnectGrantRequest,
    ) -> Result<(), DirectoryError> {
        let _ = (grant, req);
        Err(DirectoryError::NotImplemented("connect_grant"))
    }
    /// Syncs a locally authoritative per-session action policy
    /// (`PUT /api/v1/sessions/{id}/action-policy`).
    async fn set_session_action_policy(
        &self,
        session: &SharedSessionId,
        req: &UpdateSessionActionPolicyRequest,
    ) -> Result<(), DirectoryError> {
        let _ = (session, req);
        Err(DirectoryError::NotImplemented("set_session_action_policy"))
    }
    /// Syncs the locally authoritative account-wide action default
    /// (`PUT /api/v1/settings/action-policy`).
    async fn set_account_action_policy(
        &self,
        req: &UpdateAccountActionPolicyRequest,
    ) -> Result<(), DirectoryError> {
        let _ = req;
        Err(DirectoryError::NotImplemented("set_account_action_policy"))
    }
    /// Fetches the signed-in user's settings (`GET /api/v1/settings`).
    async fn fetch_user_settings(&self) -> Result<UserSettingsDto, DirectoryError> {
        Err(DirectoryError::NotImplemented("fetch_user_settings"))
    }
    /// Lists all active grants scoped to this device (both owner sessions and paired grantee
    /// sessions, `GET /api/v1/grants`). Returns `DirectoryError::NotImplemented` on pre-v0.129
    /// servers.
    async fn active_device_grants(&self) -> Result<Vec<ActiveDeviceGrant>, DirectoryError> {
        Err(DirectoryError::NotImplemented("active_device_grants"))
    }
    /// Revokes one grant on the server (`DELETE /api/v1/grants/{grant}`). Returns
    /// `DirectoryError::NotImplemented` on pre-v0.129 servers.
    async fn revoke_grant(&self, grant: &GrantId) -> Result<(), DirectoryError> {
        let _ = grant;
        Err(DirectoryError::NotImplemented("revoke_grant"))
    }
}

// --- Local Durable Store ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Accepted {
    New,
    Duplicate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxState {
    Reserved,
    Sent,
    Acknowledged,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxRecord {
    pub envelope_id: EnvelopeId,
    pub to: DeviceAddr,
    pub sealed: SealedEnvelope,
    pub state: OutboxState,
    pub attempts: u32,
    pub next_retry_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RingAttemptId(pub String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RingAttemptStatus {
    Dispatching,
    Delivered,
    Queued,
    Refused,
    Uncertain,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingAttemptRecord {
    pub id: RingAttemptId,
    pub task: TaskId,
    pub endpoint: EndpointId,
    pub status: RingAttemptStatus,
    pub started_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedPeerDevice {
    pub addr: DeviceAddr,
    pub keys: DevicePublicKeys,
    pub trust: TrustLevel,
    pub display_name: String,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivedShareRecord {
    pub share: ShareId,
    /// Primary key (schema v3): one record per redemption grant, so an untargeted link redeemed
    /// by several peers never collides.
    pub grant: GrantId,
    pub session: SharedSessionId,
    /// The device this side sends requests to (the share owner, or the connected grantee
    /// when this record was created by an inbound `Control::SessionConnect`).
    pub owner: DeviceAddr,
    pub owner_display: String,
    pub title: String,
    pub created_at: Timestamp,
    /// Human device name of `owner` (`office-pc`), for device-aware peer matching.
    #[serde(default)]
    pub peer_device_name: String,
    /// Local agent endpoint that owns this remote/local share link (`None` for pre-upgrade
    /// records — resolved via `grants[grant].session -> shared_sessions.endpoint` — or for
    /// unbound CLI-redeemed links not yet paired to a session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_endpoint: Option<EndpointId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedSessionRecord {
    pub id: SharedSessionId,
    pub endpoint: EndpointId,
    pub title: String,
    pub runs_in: String,
    pub mode: AnsweringMode,
    pub binding_generation: u32,
    pub shared_paths: Vec<String>,
    pub repo_root: Option<PathBuf>,
    pub stopped: bool,
    /// Per-session action policy override (`None` = inherit the account default).
    #[serde(default)]
    pub action_policy: Option<ActionPolicy>,
    /// `true` for a grantee-side paired session (`S_B`) created by `connect`.
    #[serde(default)]
    pub is_grantee: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedNote {
    pub id: NoteId,
    pub session: SharedSessionId,
    pub title: String,
    pub body: String,
    pub created_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantCreate {
    pub id: GrantId,
    pub session: SharedSessionId,
    pub grantee_devices: Vec<DeviceAddr>,
    pub intents: BTreeSet<Intent>,
    pub mode: AnsweringMode,
    pub expires_at: Option<Timestamp>,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum StoreError {
    #[error("storage I/O error: {0}")]
    Io(String),
    #[error("encryption or integrity failure: {0}")]
    Integrity(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("audit hash-chain tampered at seq {seq}")]
    AuditTampered { seq: u64 },
    #[error("not yet implemented ({0})")]
    NotImplemented(&'static str),
}

#[async_trait]
pub trait Store: Send + Sync {
    async fn outbox_reserve(
        &self,
        message: Cleared<OutboundMessage>,
        to: &DeviceAddr,
        sealed: &SealedEnvelope,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<(), StoreError>;
    async fn outbox_set(
        &self,
        id: &EnvelopeId,
        state: OutboxState,
        attempts: u32,
        next_retry_at: Timestamp,
    ) -> Result<(), StoreError>;
    async fn outbox_due(&self, now: Timestamp) -> Result<Vec<OutboxRecord>, StoreError>;

    async fn inbox_accept(
        &self,
        sealed: &SealedEnvelope,
        envelope_id: &EnvelopeId,
        now: Timestamp,
    ) -> Result<Accepted, StoreError>;

    /// Marks an accepted inbox envelope as durably processed so housekeeping can prune it once
    /// the replay-dedup freshness window passes.
    async fn inbox_mark_processed(
        &self,
        id: &EnvelopeId,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let _ = (id, now);
        Ok(false)
    }

    /// Lists accepted inbox envelopes whose `processed_at` is still `NULL`, ordered by arrival.
    async fn inbox_list_pending(
        &self,
    ) -> Result<Vec<(EnvelopeId, SealedEnvelope, Timestamp)>, StoreError> {
        Err(StoreError::NotImplemented("inbox_list_pending"))
    }

    /// Reports whether an accepted inbox row is already processed (`Some(true)`), still pending
    /// (`Some(false)`), or absent (`None`).
    async fn inbox_is_processed(&self, id: &EnvelopeId) -> Result<Option<bool>, StoreError> {
        let _ = id;
        Ok(None)
    }

    /// Reports whether `id` has been recorded in `seen_envelopes` (retained for the full
    /// replay-dedup freshness window even after processed `inbox` rows are pruned).
    async fn is_envelope_seen(&self, id: &EnvelopeId) -> Result<bool, StoreError> {
        Ok(self.inbox_is_processed(id).await?.is_some())
    }

    /// Runs periodic SQLite housekeeping (pruning expired processed inbox rows, replay-dedup keys,
    /// terminal outbox rows, and old messages).
    async fn prune(&self, now: Timestamp) -> Result<(), StoreError> {
        let _ = now;
        Ok(())
    }

    async fn begin_ring_attempt(
        &self,
        task: &TaskId,
        endpoint: &EndpointId,
        now: Timestamp,
    ) -> Result<RingAttemptId, StoreError>;
    async fn finish_ring_attempt(
        &self,
        attempt: &RingAttemptId,
        status: RingAttemptStatus,
    ) -> Result<(), StoreError>;
    async fn incomplete_ring_attempts(&self) -> Result<Vec<RingAttemptRecord>, StoreError>;

    async fn put_pinned_device(&self, peer: &PinnedPeerDevice) -> Result<(), StoreError>;
    async fn get_pinned_device(
        &self,
        addr: &DeviceAddr,
    ) -> Result<Option<PinnedPeerDevice>, StoreError>;

    async fn put_shared_session(&self, session: &SharedSessionRecord) -> Result<(), StoreError>;
    async fn get_shared_session(
        &self,
        id: &SharedSessionId,
    ) -> Result<Option<SharedSessionRecord>, StoreError>;
    async fn list_shared_sessions(&self) -> Result<Vec<SharedSessionRecord>, StoreError>;

    async fn grant(&self, id: &GrantId) -> Result<Option<GrantSnapshot>, StoreError>;
    /// Lists all persisted grants so callers can derive session-grant indices directly from the store.
    async fn list_grants(&self) -> Result<Vec<GrantSnapshot>, StoreError> {
        Err(StoreError::NotImplemented("list_grants"))
    }
    async fn put_grant(&self, grant: &GrantSnapshot) -> Result<(), StoreError>;
    async fn revoke_grant(&self, id: &GrantId) -> Result<(), StoreError>;
    async fn set_mode(
        &self,
        session: &SharedSessionId,
        mode: AnsweringMode,
    ) -> Result<u32, StoreError>;

    async fn put_received_share(&self, share: &ReceivedShareRecord) -> Result<(), StoreError>;
    async fn list_received_shares(&self) -> Result<Vec<ReceivedShareRecord>, StoreError>;
    /// Removes the received-share route keyed by `grant` (symmetric disconnect/revocation).
    async fn delete_received_share_by_grant(&self, grant: &GrantId) -> Result<(), StoreError> {
        let _ = grant;
        Err(StoreError::NotImplemented("delete_received_share_by_grant"))
    }

    /// Sets (or clears with `None`) a session's action policy override.
    async fn set_session_action_policy(
        &self,
        session: &SharedSessionId,
        policy: Option<ActionPolicy>,
    ) -> Result<(), StoreError> {
        let mut record = self
            .get_shared_session(session)
            .await?
            .ok_or_else(|| StoreError::NotFound(session.to_string()))?;
        if record.stopped {
            return Err(StoreError::Integrity(format!(
                "cannot update action policy for stopped session {session}"
            )));
        }
        record.action_policy = policy;
        self.put_shared_session(&record).await
    }

    /// Locally authoritative settings (`local_settings` table in schema v3).
    async fn get_local_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let _ = key;
        Err(StoreError::NotImplemented("get_local_setting"))
    }
    async fn put_local_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let _ = (key, value);
        Err(StoreError::NotImplemented("put_local_setting"))
    }

    async fn hold_put(&self, id: &HoldId, record: &HeldRecord) -> Result<(), StoreError>;
    async fn hold_take(&self, id: &HoldId) -> Result<Option<HeldRecord>, StoreError>;
    async fn hold_list(&self) -> Result<Vec<(HoldId, HeldRecord)>, StoreError>;

    /// Lists all independently authenticated holds together with the count of damaged/tampered
    /// rows skipped so one corrupt row never hides valid pending approvals.
    async fn hold_list_checked(&self) -> Result<(Vec<(HoldId, HeldRecord)>, u32), StoreError> {
        Ok((self.hold_list().await?, 0))
    }

    async fn task_set(
        &self,
        task: &TaskId,
        state: TaskState,
        reason: Option<ReasonCode>,
        reply_text: Option<&str>,
    ) -> Result<(), StoreError>;
    async fn task_get(
        &self,
        task: &TaskId,
    ) -> Result<Option<(TaskState, Option<ReasonCode>, Option<String>)>, StoreError>;

    async fn publish_note(&self, note: &SharedNote) -> Result<(), StoreError>;
    async fn notes_for_share(
        &self,
        session: &SharedSessionId,
    ) -> Result<Vec<SharedNote>, StoreError>;

    async fn audit_append(&self, receipt: &Receipt) -> Result<[u8; 32], StoreError>;
    async fn verify_audit_chain(&self) -> Result<u64, StoreError>;
}

// --- Dual Answering Engine Ports ---

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "readiness", rename_all = "snake_case")]
pub enum Readiness {
    Ready,
    Degraded { reason: String },
    Unavailable { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoFile {
    pub rel_path: String,
    pub content: String,
    pub commit: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrepMatch {
    pub rel_path: String,
    pub line: u32,
    pub excerpt: String,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum AnswerError {
    #[error("worker runtime unavailable: {0}")]
    Unavailable(String),
    #[error("sandbox strength insufficient for worker: {0}")]
    InsufficientSandbox(String),
    #[error("repository access denied: {0}")]
    PathDenied(String),
    #[error("inference error: {0}")]
    Inference(String),
    #[error("not yet implemented ({0})")]
    NotImplemented(&'static str),
}

#[async_trait]
pub trait RepoReader: Send + Sync {
    async fn list(&self) -> Result<Vec<String>, AnswerError>;
    async fn read(
        &self,
        rel_path: &str,
        start_line: Option<u32>,
        end_line: Option<u32>,
    ) -> Result<RepoFile, AnswerError>;
    async fn grep(&self, query: &str, max_matches: usize) -> Result<Vec<GrepMatch>, AnswerError>;
    /// `true` iff `raw_path` (absolute or workspace-relative) canonicalizes inside this reader's
    /// root and is not denied by scanner globs, repository policy, or self-protection fences.
    /// Fails closed (`false`) by default.
    fn check_path(&self, raw_path: &str) -> bool {
        let _ = raw_path;
        false
    }

    /// `true` iff `raw_path` is permitted for a peer-turn read when `restrict_reads_to_workspace`
    /// is `false` (default 1a: harness permission delegation with hard fences) or `true` (opt-in
    /// 1b: workspace-only reads). Always allows verified canonical harness tool-output spill reads
    /// (`output.txt`) while canonicalizing symlinks and enforcing scanner/repo/secret fences.
    fn check_read_path(&self, raw_path: &str, restrict_reads_to_workspace: bool) -> bool {
        let _ = restrict_reads_to_workspace;
        self.check_path(raw_path)
    }
}

pub struct AnswerScope<'a> {
    pub session: &'a SharedSessionRecord,
    pub repo: Arc<dyn RepoReader>,
    pub notes: &'a [SharedNote],
    pub session_context: Option<&'a SessionContext>,
    pub max_tool_calls: u16,
    pub now: Timestamp,
}

impl fmt::Debug for AnswerScope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnswerScope")
            .field("session", &self.session.id)
            .field("notes", &self.notes.len())
            .field("has_context", &self.session_context.is_some())
            .field("max_tool_calls", &self.max_tool_calls)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnswerOutcome {
    Draft {
        text: String,
        sources: Vec<ContentRef>,
        emit_quiet_note: bool,
    },
    AskOwner {
        reason: HoldReason,
        partial: Option<String>,
    },
}

#[async_trait]
pub trait Answerer: Send + Sync {
    fn mode(&self) -> AnsweringMode;
    async fn readiness(&self) -> Readiness;
    async fn answer(
        &self,
        delivery: &Cleared<InboundDelivery>,
        scope: AnswerScope<'_>,
    ) -> Result<AnswerOutcome, AnswerError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerJob {
    pub system_prompt: String,
    pub user_prompt: String,
    pub allow_read_tools: bool,
    pub max_tool_calls: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerOutput {
    pub answer_text: String,
    pub needs_owner: bool,
    pub sources: Vec<ContentRef>,
    pub tool_calls_used: u16,
}

#[async_trait]
pub trait WorkerRuntime: Send + Sync {
    fn id(&self) -> &str;
    /// Returns `false` for placeholder runtimes when no model is configured on this device.
    fn is_configured(&self) -> bool {
        true
    }
    async fn run(
        &self,
        job: WorkerJob,
        repo: Option<Arc<dyn RepoReader>>,
    ) -> Result<WorkerOutput, AnswerError>;
}

/// Optional helper alias for consistent `DeviceId` re-export across ports consumers.
pub type LocalDeviceId = DeviceId;

// --- Blind Encrypted Blob Store (ICR ATTACH-001) ---

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BlobError {
    #[error("server does not support attachments")]
    Unsupported,
    #[error("unauthorized")]
    Unauthorized,
    #[error("blob not found or expired")]
    NotFound,
    #[error("blob exceeds size limit")]
    TooLarge,
    #[error("blob quota exceeded")]
    Quota,
    #[error("blob part conflict")]
    Conflict,
    #[error("network error: {0}")]
    Network(String),
}

#[async_trait]
pub trait BlobStore: Send + Sync {
    async fn info(&self) -> Option<BlobStoreInfo>;
    async fn create(&self, req: &CreateBlobRequest) -> Result<BlobStatus, BlobError>;
    async fn put_part(
        &self,
        blob: &BlobId,
        n: u32,
        sha256: &[u8; 32],
        bytes: Vec<u8>,
    ) -> Result<(), BlobError>;
    async fn complete(&self, blob: &BlobId) -> Result<BlobStatus, BlobError>;
    async fn status(
        &self,
        blob: &BlobId,
        token: Option<&[u8; 32]>,
    ) -> Result<BlobStatus, BlobError>;
    async fn get_part(&self, blob: &BlobId, n: u32, token: &[u8; 32])
    -> Result<Vec<u8>, BlobError>;
    async fn ack(&self, blob: &BlobId, token: &[u8; 32]) -> Result<(), BlobError>;
    async fn delete(&self, blob: &BlobId) -> Result<(), BlobError>;
}

/// Fail-closed stand-in when no remote blob store is configured or supported.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoBlobStore;

#[async_trait]
impl BlobStore for NoBlobStore {
    async fn info(&self) -> Option<BlobStoreInfo> {
        None
    }
    async fn create(&self, _req: &CreateBlobRequest) -> Result<BlobStatus, BlobError> {
        Err(BlobError::Unsupported)
    }
    async fn put_part(
        &self,
        _blob: &BlobId,
        _n: u32,
        _sha256: &[u8; 32],
        _bytes: Vec<u8>,
    ) -> Result<(), BlobError> {
        Err(BlobError::Unsupported)
    }
    async fn complete(&self, _blob: &BlobId) -> Result<BlobStatus, BlobError> {
        Err(BlobError::Unsupported)
    }
    async fn status(
        &self,
        _blob: &BlobId,
        _token: Option<&[u8; 32]>,
    ) -> Result<BlobStatus, BlobError> {
        Err(BlobError::Unsupported)
    }
    async fn get_part(
        &self,
        _blob: &BlobId,
        _n: u32,
        _token: &[u8; 32],
    ) -> Result<Vec<u8>, BlobError> {
        Err(BlobError::Unsupported)
    }
    async fn ack(&self, _blob: &BlobId, _token: &[u8; 32]) -> Result<(), BlobError> {
        Err(BlobError::Unsupported)
    }
    async fn delete(&self, _blob: &BlobId) -> Result<(), BlobError> {
        Err(BlobError::Unsupported)
    }
}

// --- Local Encrypted Attachment Vault (ICR ATTACH-001) ---

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    #[error("attachment path is invalid or forbidden: {0}")]
    InvalidPath(String),
    #[error("attachment file is empty")]
    EmptyFile,
    #[error("attachment exceeds maximum size ({max_bytes} bytes)")]
    TooLarge { max_bytes: u64 },
    #[error("attachment not found: {0}")]
    NotFound(String),
    #[error("destination already exists: {0}")]
    AlreadyExists(String),
    #[error("attachment decryption or integrity failure: {0}")]
    Integrity(String),
    #[error("attachment text is not valid UTF-8")]
    InvalidUtf8,
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("vault I/O error: {0}")]
    Io(String),
    #[error("not yet implemented ({0})")]
    NotImplemented(&'static str),
}

type StagedRangeReader = Box<dyn Fn(u64, usize) -> Result<Vec<u8>, VaultError> + Send + Sync>;

/// Kernel-observed identity of the opened source file handle captured during staging (used by
/// `engine::attachments::outbound` to detect parent-directory symlink swaps between path fencing
/// and `open_regular_nofollow` — Opus P1-1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StagedSourceIdentity {
    /// Kernel-resolved real path of the opened handle when supported by the OS platform crate.
    pub real_path: Option<PathBuf>,
    /// Opaque `(dev, ino)` file identity of the opened handle when supported by the OS.
    pub dev_ino: Option<(u64, u64)>,
}

/// Immutable daemon-owned staging snapshot of an outbound source file.
///
/// Dropping a `StagedFile` deletes its ephemeral staging file automatically via the RAII cleanup
/// callback supplied by the Ring-2 vault adapter (keeping `agentchat-ports` free of `std::fs`).
pub struct StagedFile {
    path: PathBuf,
    size: u64,
    sha256: [u8; 32],
    head: Vec<u8>,
    source_identity: StagedSourceIdentity,
    reader: StagedRangeReader,
    cleanup: Option<Box<dyn FnOnce() + Send>>,
}

impl fmt::Debug for StagedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedFile")
            .field("path", &self.path)
            .field("size", &self.size)
            .field("head_len", &self.head.len())
            .finish_non_exhaustive()
    }
}

impl StagedFile {
    /// Creates a staged file backed by a custom range reader and RAII drop cleanup hook.
    pub fn new(
        path: PathBuf,
        size: u64,
        sha256: [u8; 32],
        head: Vec<u8>,
        reader: impl Fn(u64, usize) -> Result<Vec<u8>, VaultError> + Send + Sync + 'static,
        cleanup: impl FnOnce() + Send + 'static,
    ) -> Self {
        Self {
            path,
            size,
            sha256,
            head,
            source_identity: StagedSourceIdentity::default(),
            reader: Box::new(reader),
            cleanup: Some(Box::new(cleanup)),
        }
    }

    /// Attaches kernel-observed identity of the opened source handle (Opus P1-1).
    #[must_use]
    pub fn with_source_identity(mut self, identity: StagedSourceIdentity) -> Self {
        self.source_identity = identity;
        self
    }

    /// Kernel-observed identity of the opened source handle, if available on this OS/vault.
    #[must_use]
    pub fn source_identity(&self) -> &StagedSourceIdentity {
        &self.source_identity
    }

    /// Creates an in-memory staged snapshot (used by `MemVault` in tests).
    #[must_use]
    pub fn in_memory(path: PathBuf, sha256: [u8; 32], bytes: Vec<u8>) -> Self {
        let size = bytes.len() as u64;
        let head = bytes[..bytes.len().min(65_536)].to_vec();
        let shared = Arc::new(bytes);
        Self {
            path,
            size,
            sha256,
            head,
            source_identity: StagedSourceIdentity::default(),
            reader: Box::new(move |offset, len| {
                let start = usize::try_from(offset)
                    .map_err(|_| VaultError::Integrity("staged read offset overflow".into()))?;
                if start >= shared.len() || len == 0 {
                    return Ok(Vec::new());
                }
                let end = start.saturating_add(len).min(shared.len());
                Ok(shared[start..end].to_vec())
            }),
            cleanup: None,
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    #[must_use]
    pub const fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// First up to 64 KiB of the staged bytes captured during staging (for magic/header checks).
    #[must_use]
    pub fn head(&self) -> &[u8] {
        &self.head
    }

    /// Reads up to `len` untouched bytes starting at `offset` from this immutable staged snapshot.
    pub fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>, VaultError> {
        (self.reader)(offset, len)
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            cleanup();
        }
    }
}

#[async_trait]
pub trait AttachmentVault: Send + Sync {
    async fn stage_source(&self, resolved: &Path, max_bytes: u64)
    -> Result<StagedFile, VaultError>;
    async fn save_outbound_part(
        &self,
        blob: &BlobId,
        part: u32,
        sealed: &[u8],
    ) -> Result<(), VaultError>;
    async fn load_outbound_part(&self, blob: &BlobId, part: u32) -> Result<Vec<u8>, VaultError>;
    async fn delete_outbound_parts(&self, blob: &BlobId) -> Result<(), VaultError>;
    async fn store_received_sealed(
        &self,
        id: &AttachmentId,
        sealed_parts: &[Vec<u8>],
    ) -> Result<(), VaultError>;
    /// Copies an already-stored sealed blob (`from`) to a newly receiver-minted local `AttachmentId`
    /// (`to`) for same-PC loopback isolation (Opus P0-2).
    async fn copy_received_sealed(
        &self,
        from: &AttachmentId,
        to: &AttachmentId,
    ) -> Result<(), VaultError>;
    /// Opens, AEAD-verifies, and decrypts all parts of a stored received sealed blob in RAM (used
    /// to recover from local vault on server 404 before marking `Unavailable` and to verify
    /// same-PC loopback blobs).
    async fn read_received_plaintext(
        &self,
        id: &AttachmentId,
        keys: &BlobKeys,
        layout: &BlobLayout,
        plain_size: u64,
    ) -> Result<Vec<u8>, VaultError>;
    #[allow(
        clippy::too_many_arguments,
        reason = "ICR ATTACH-001 frozen AttachmentVault::read_text_page port signature"
    )]
    async fn read_text_page(
        &self,
        id: &AttachmentId,
        keys: &BlobKeys,
        layout: &BlobLayout,
        plain_size: u64,
        offset: u64,
        max_bytes: u32,
    ) -> Result<(String, Option<u64>, bool), VaultError>;
    #[allow(
        clippy::too_many_arguments,
        reason = "ICR ATTACH-001 frozen AttachmentVault::materialize_view port signature"
    )]
    async fn materialize_view(
        &self,
        endpoint_hash: &str,
        id: &AttachmentId,
        ordinal: u8,
        ext: ViewExt,
        keys: &BlobKeys,
        layout: &BlobLayout,
        plain_size: u64,
    ) -> Result<PathBuf, VaultError>;
    #[allow(
        clippy::too_many_arguments,
        reason = "ICR ATTACH-001 frozen AttachmentVault::export_file port signature"
    )]
    async fn export_file(
        &self,
        id: &AttachmentId,
        keys: &BlobKeys,
        layout: &BlobLayout,
        plain_size: u64,
        dest: &Path,
        force: bool,
    ) -> Result<(), VaultError>;
    async fn remove_local(&self, id: &AttachmentId) -> Result<(), VaultError>;
    async fn remove_endpoint_views(&self, endpoint_hash: &str) -> Result<(), VaultError>;
    async fn purge_staging_and_views(&self) -> Result<(), VaultError>;
    async fn prune(
        &self,
        now: Timestamp,
        retention_s: u64,
        view_ttl_s: u64,
    ) -> Result<u64, VaultError>;
    async fn usage_bytes(&self) -> Result<u64, VaultError>;
}

/// Fail-closed stand-in when no attachment vault is wired.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAttachmentVault;

#[async_trait]
impl AttachmentVault for NoAttachmentVault {
    async fn stage_source(
        &self,
        _resolved: &Path,
        _max_bytes: u64,
    ) -> Result<StagedFile, VaultError> {
        Err(VaultError::NotImplemented("stage_source"))
    }
    async fn save_outbound_part(
        &self,
        _blob: &BlobId,
        _part: u32,
        _sealed: &[u8],
    ) -> Result<(), VaultError> {
        Err(VaultError::NotImplemented("save_outbound_part"))
    }
    async fn load_outbound_part(&self, _blob: &BlobId, _part: u32) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::NotImplemented("load_outbound_part"))
    }
    async fn delete_outbound_parts(&self, _blob: &BlobId) -> Result<(), VaultError> {
        Ok(())
    }
    async fn store_received_sealed(
        &self,
        _id: &AttachmentId,
        _sealed_parts: &[Vec<u8>],
    ) -> Result<(), VaultError> {
        Err(VaultError::NotImplemented("store_received_sealed"))
    }
    async fn copy_received_sealed(
        &self,
        _from: &AttachmentId,
        _to: &AttachmentId,
    ) -> Result<(), VaultError> {
        Err(VaultError::NotImplemented("copy_received_sealed"))
    }
    async fn read_received_plaintext(
        &self,
        _id: &AttachmentId,
        _keys: &BlobKeys,
        _layout: &BlobLayout,
        _plain_size: u64,
    ) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::NotImplemented("read_received_plaintext"))
    }
    async fn read_text_page(
        &self,
        _id: &AttachmentId,
        _keys: &BlobKeys,
        _layout: &BlobLayout,
        _plain_size: u64,
        _offset: u64,
        _max_bytes: u32,
    ) -> Result<(String, Option<u64>, bool), VaultError> {
        Err(VaultError::NotImplemented("read_text_page"))
    }
    async fn materialize_view(
        &self,
        _endpoint_hash: &str,
        _id: &AttachmentId,
        _ordinal: u8,
        _ext: ViewExt,
        _keys: &BlobKeys,
        _layout: &BlobLayout,
        _plain_size: u64,
    ) -> Result<PathBuf, VaultError> {
        Err(VaultError::NotImplemented("materialize_view"))
    }
    async fn export_file(
        &self,
        _id: &AttachmentId,
        _keys: &BlobKeys,
        _layout: &BlobLayout,
        _plain_size: u64,
        _dest: &Path,
        _force: bool,
    ) -> Result<(), VaultError> {
        Err(VaultError::NotImplemented("export_file"))
    }
    async fn remove_local(&self, _id: &AttachmentId) -> Result<(), VaultError> {
        Ok(())
    }
    async fn remove_endpoint_views(&self, _endpoint_hash: &str) -> Result<(), VaultError> {
        Ok(())
    }
    async fn purge_staging_and_views(&self) -> Result<(), VaultError> {
        Ok(())
    }
    async fn prune(
        &self,
        _now: Timestamp,
        _retention_s: u64,
        _view_ttl_s: u64,
    ) -> Result<u64, VaultError> {
        Ok(0)
    }
    async fn usage_bytes(&self) -> Result<u64, VaultError> {
        Ok(0)
    }
}
