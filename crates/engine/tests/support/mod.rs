//! Hermetic multi-daemon harness for engine integration tests.
//!
//! The engine crate has no `async-trait` dev-dependency (and must not add one without touching
//! the frozen lockfile), so the few port doubles that need custom behaviour are written as the
//! explicit `BoxFuture` expansion that `#[async_trait]` would produce.

#![allow(dead_code, reason = "shared by several integration test binaries")]

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_connector_api::{
    BoxStream, ConnectorError, DeliveryOutcome, RingMode, SessionContext, VerifiedCompatFeed,
};
use agentchat_engine::{
    Caller, DaemonConfig, DaemonParts, Engine, LocalIdentity, NamedSecret, rng::IdGen,
};
use agentchat_ipc_contract::{ClientKind, ListenerKind, ShimContext, WakePath};
use agentchat_platform_api::{
    DaemonPlatform, Pid, PlatformError, PresenceProof, SecretStore, UserPresence,
};
use agentchat_policy::{Cleared, Doorbell, InboundDelivery, QuietNote};
use agentchat_ports::{
    AckToken, ActiveDeviceGrant, AnswerError, AnswerOutcome, AnswerScope, Answerer, BlobStore,
    Directory, DirectoryError, Disposition, EndpointId, EndpointSummary, Endpoints, Incoming, Link,
    LinkError, LinkKind, ListenerId, ListenerWake, LiveListener, Reachability, Readiness,
};
use agentchat_protocol::{
    AnsweringMode, B64, DeviceAddr, DeviceId, GrantId, ParticipantId, SealedEnvelope, ShareId,
    Timestamp,
};
use agentchat_server_contract::web::ManagedSessionDto;
use agentchat_server_contract::{
    ActivityEventDto, CreateShareRequest, DeviceLoginPollRequest, DeviceLoginPollResponse,
    DeviceLoginStartRequest, DeviceLoginStartResponse, DeviceRecord, DirectoryParticipant,
    PeerPresence, PresenceUpdate, RedeemShareRequest, RedeemShareResponse, ServerInfo,
    SettingRequestDto, ShareDescriptorResponse, ShareRecord, SignedConnectorFeedDto,
    UpdateDeviceKeysRequest, UserSettingsDto,
};
use agentchat_testkit::{
    FakeBlobStore, FakeClock, FakeProcessInspector, FakeReceivedFiles, FakeSecretStore,
    InMemoryStore, MemVault, SeededEntropy, SimLink, SimNet,
};
use futures_util::future::BoxFuture;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

pub const T0: u64 = 1_765_000_000_000;

// ---------------------------------------------------------------------------------------------
// Directory double: shared team directory, per-node view so every node can own shares.
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct DirState {
    pub participants: Vec<DirectoryParticipant>,
    pub shares: BTreeMap<ShareId, ShareRecord>,
    pub create_requests: Vec<CreateShareRequest>,
    pub redeem_tokens: Vec<Vec<u8>>,
    pub settings: Vec<SettingRequestDto>,
    pub acks: Vec<(String, bool)>,
    pub activity: Vec<ActivityEventDto>,
    pub server_sessions: Option<Vec<ManagedSessionDto>>,
    pub user_settings: Option<UserSettingsDto>,
    pub fail_get_share_404: bool,
    pub fail_devices_network: bool,
    pub fail_update_keys: bool,
    pub update_keys_calls: usize,
    pub find_participants_calls: usize,
    pub devices_calls: usize,
    pub active_device_grants: Option<BTreeMap<DeviceId, Vec<ActiveDeviceGrant>>>,
    pub revoked_grants: Vec<GrantId>,
    pub fail_revoke_grant: bool,
    pub connect_grant_calls: Vec<GrantId>,
    pub fail_connect_grant: bool,
    pub event_log: Vec<String>,
    pub reconfigured_urls: Vec<String>,
    pub credentials_cleared: usize,
    pub seq: u64,
    pub mailbox_ttl_s: Option<u32>,
    pub server_origins: Vec<String>,
    pub server_info_calls: usize,
    pub legacy_device_idempotent_redeem: bool,
    pub legacy_redeemed_grants: BTreeMap<(ShareId, DeviceAddr), GrantId>,
    pub fail_redeem_410: bool,
}

#[derive(Clone, Debug, Default)]
pub struct TeamDirectory {
    pub state: Arc<Mutex<DirState>>,
}

impl TeamDirectory {
    pub fn lock(&self) -> std::sync::MutexGuard<'_, DirState> {
        self.state.lock().unwrap()
    }
}

#[derive(Clone, Debug)]
pub struct NodeDirectory {
    pub team: TeamDirectory,
    pub me: DeviceAddr,
    pub display: String,
    pub keys: agentchat_protocol::DevicePublicKeys,
}

impl Directory for NodeDirectory {
    fn server_info<'a, 'b>(&'a self) -> BoxFuture<'b, Result<ServerInfo, DirectoryError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let (mailbox_ttl_s, server_origins) = {
                let mut g = self.team.lock();
                g.server_info_calls += 1;
                (g.mailbox_ttl_s.unwrap_or(604_800), g.server_origins.clone())
            };
            Ok(ServerInfo {
                api_version: 1,
                product_name: "agent-chat".into(),
                server_signing_key: B64(vec![0; 32]),
                supports_ws_relay: true,
                supports_sse_fallback: true,
                max_envelope_bytes: 262_144,
                mailbox_ttl_s,
                server_origins,
                blobs: None,
            })
        })
    }
    fn start_device_login<'a, 'r, 'b>(
        &'a self,
        _req: &'r DeviceLoginStartRequest,
    ) -> BoxFuture<'b, Result<DeviceLoginStartResponse, DirectoryError>>
    where
        'a: 'b,
        'r: 'b,
        Self: 'b,
    {
        Box::pin(async {
            Ok(DeviceLoginStartResponse {
                device_code: "dc".into(),
                user_code: "ABCD-1234".into(),
                verification_uri: "https://chat.test/link".into(),
                expires_in_s: 1,
                interval_s: 1,
            })
        })
    }
    fn poll_device_login<'a, 'r, 'b>(
        &'a self,
        _req: &'r DeviceLoginPollRequest,
    ) -> BoxFuture<'b, Result<DeviceLoginPollResponse, DirectoryError>>
    where
        'a: 'b,
        'r: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(DeviceLoginPollResponse::Pending) })
    }
    fn update_device_keys<'a, 'r, 'b>(
        &'a self,
        req: &'r UpdateDeviceKeysRequest,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        'r: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let mut st = self.team.lock();
            st.update_keys_calls += 1;
            if st.fail_update_keys {
                return Err(DirectoryError::Network(
                    "simulated key publish outage".into(),
                ));
            }
            for p in &mut st.participants {
                for d in &mut p.devices {
                    if d.id == self.me.device {
                        d.keys = req.keys.clone();
                    }
                }
            }
            Ok(())
        })
    }
    fn find_participants<'a, 'q, 'b>(
        &'a self,
        query: &'q str,
    ) -> BoxFuture<'b, Result<Vec<DirectoryParticipant>, DirectoryError>>
    where
        'a: 'b,
        'q: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let mut st = self.team.lock();
            st.find_participants_calls += 1;
            let q = query.to_lowercase();
            Ok(st
                .participants
                .iter()
                .filter(|p| {
                    p.handle.to_lowercase().contains(&q)
                        || p.display_name.to_lowercase().contains(&q)
                })
                .cloned()
                .collect())
        })
    }
    fn devices<'a, 'p, 'b>(
        &'a self,
        participant: &'p ParticipantId,
    ) -> BoxFuture<'b, Result<Vec<DeviceRecord>, DirectoryError>>
    where
        'a: 'b,
        'p: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let mut st = self.team.lock();
            st.devices_calls += 1;
            if st.fail_devices_network {
                return Err(DirectoryError::Network(
                    "simulated transient directory outage".into(),
                ));
            }
            Ok(st
                .participants
                .iter()
                .find(|p| &p.id == participant)
                .map(|p| p.devices.clone())
                .unwrap_or_default())
        })
    }
    fn create_share<'a, 'r, 'b>(
        &'a self,
        req: &'r CreateShareRequest,
    ) -> BoxFuture<'b, Result<ShareRecord, DirectoryError>>
    where
        'a: 'b,
        'r: 'b,
        Self: 'b,
    {
        self.create_share_with_id(None, req)
    }
    fn create_share_with_id<'a, 'i, 'r, 'b>(
        &'a self,
        client_id: Option<&'i ShareId>,
        req: &'r CreateShareRequest,
    ) -> BoxFuture<'b, Result<ShareRecord, DirectoryError>>
    where
        'a: 'b,
        'i: 'b,
        'r: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let mut st = self.team.lock();
            st.seq += 1;
            let id = match client_id {
                Some(id) => id.clone(),
                None => {
                    let mut rnd = [0u8; 10];
                    rnd[..8].copy_from_slice(&st.seq.to_be_bytes());
                    ShareId::from_timestamp_and_random(T0, rnd)
                }
            };
            let record = ShareRecord {
                id: id.clone(),
                shared_session: req.shared_session.clone(),
                owner: self.me.participant.clone(),
                owner_device: self.me.device.clone(),
                owner_display: self.display.clone(),
                owner_keys: self.keys.clone(),
                sealed_descriptor: req.sealed_descriptor.clone(),
                answering_mode: req.answering_mode,
                expires_at: req.expires_at,
                revoked: false,
            };
            st.create_requests.push(req.clone());
            st.shares.insert(id, record.clone());
            Ok(record)
        })
    }
    fn get_share<'a, 's, 'b>(
        &'a self,
        share: &'s ShareId,
    ) -> BoxFuture<'b, Result<ShareRecord, DirectoryError>>
    where
        'a: 'b,
        's: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let st = self.team.lock();
            if st.fail_get_share_404 {
                return Err(DirectoryError::NotFound("owner/grantee only".into()));
            }
            st.shares
                .get(share)
                .cloned()
                .ok_or_else(|| DirectoryError::NotFound(share.to_string()))
        })
    }
    fn get_share_descriptor<'a, 's, 'b>(
        &'a self,
        share: &'s ShareId,
    ) -> BoxFuture<'b, Result<ShareDescriptorResponse, DirectoryError>>
    where
        'a: 'b,
        's: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let rec = self
                .team
                .lock()
                .shares
                .get(share)
                .filter(|r| !r.revoked)
                .cloned()
                .ok_or_else(|| DirectoryError::NotFound(share.to_string()))?;
            Ok(ShareDescriptorResponse {
                share: rec.id,
                owner_display: rec.owner_display,
                sealed_descriptor: rec.sealed_descriptor,
                expires_at: rec.expires_at,
            })
        })
    }
    fn redeem_share<'a, 's, 'r, 'b>(
        &'a self,
        share: &'s ShareId,
        req: &'r RedeemShareRequest,
    ) -> BoxFuture<'b, Result<RedeemShareResponse, DirectoryError>>
    where
        'a: 'b,
        's: 'b,
        'r: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let mut st = self.team.lock();
            st.seq += 1;
            let mut rnd = [7u8; 10];
            rnd[..8].copy_from_slice(&st.seq.to_be_bytes());
            st.redeem_tokens.push(req.redeem_token.as_bytes().to_vec());
            if st.fail_redeem_410 {
                return Err(DirectoryError::NotFound("410 share link expired".into()));
            }
            let record = st
                .shares
                .get(share)
                .cloned()
                .ok_or_else(|| DirectoryError::NotFound(share.to_string()))?;
            if record.revoked {
                return Err(DirectoryError::Forbidden("revoked".into()));
            }
            let grant_id = if st.legacy_device_idempotent_redeem {
                let key = (share.clone(), self.me.clone());
                if let Some(existing) = st.legacy_redeemed_grants.get(&key) {
                    existing.clone()
                } else {
                    let g = GrantId::from_timestamp_and_random(T0, rnd);
                    st.legacy_redeemed_grants.insert(key, g.clone());
                    g
                }
            } else {
                GrantId::from_timestamp_and_random(T0, rnd)
            };
            Ok(RedeemShareResponse {
                share: record,
                grant_id,
            })
        })
    }
    fn revoke_share<'a, 's, 'b>(
        &'a self,
        share: &'s ShareId,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        's: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let mut st = self.team.lock();
            st.event_log.push(format!("revoke_share:{share}"));
            if let Some(r) = st.shares.get_mut(share) {
                r.revoked = true;
            }
            Ok(())
        })
    }
    fn publish_presence<'a, 'u, 'b>(
        &'a self,
        _u: &'u PresenceUpdate,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        'u: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(()) })
    }
    fn fetch_presence<'a, 'p, 'b>(
        &'a self,
        _p: &'p ParticipantId,
    ) -> BoxFuture<'b, Result<Vec<PeerPresence>, DirectoryError>>
    where
        'a: 'b,
        'p: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn fetch_setting_requests<'a, 'b>(
        &'a self,
    ) -> BoxFuture<'b, Result<Vec<SettingRequestDto>, DirectoryError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move { Ok(self.team.lock().settings.clone()) })
    }
    fn ack_setting_request<'a, 'i, 'b>(
        &'a self,
        id: &'i str,
        accepted: bool,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        'i: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let mut st = self.team.lock();
            st.settings.retain(|r| r.id != id);
            st.acks.push((id.to_string(), accepted));
            Ok(())
        })
    }
    fn post_activity_meta<'a, 'e, 'b>(
        &'a self,
        event: &'e ActivityEventDto,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        'e: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.team.lock().activity.push(event.clone());
            Ok(())
        })
    }
    fn fetch_connector_feed<'a, 'b>(
        &'a self,
    ) -> BoxFuture<'b, Result<Option<SignedConnectorFeedDto>, DirectoryError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(None) })
    }
    fn list_sessions<'a, 'b>(
        &'a self,
    ) -> BoxFuture<'b, Result<Vec<ManagedSessionDto>, DirectoryError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            match self.team.lock().server_sessions.clone() {
                Some(list) => Ok(list),
                None => Err(DirectoryError::NotImplemented("list_sessions")),
            }
        })
    }
    fn set_session_mode<'a, 's, 'b>(
        &'a self,
        session: &'s agentchat_protocol::SharedSessionId,
        mode: AnsweringMode,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        's: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let mut team = self.team.lock();
            if let Some(list) = team.server_sessions.as_mut() {
                if let Some(row) = list
                    .iter_mut()
                    .find(|s| s.id == *session && s.device_id == self.me.device)
                {
                    row.answering_mode = mode;
                    return Ok(());
                }
                return Err(DirectoryError::NotFound(session.to_string()));
            }
            Err(DirectoryError::NotImplemented("set_session_mode"))
        })
    }
    fn stop_session<'a, 's, 'b>(
        &'a self,
        session: &'s agentchat_protocol::SharedSessionId,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        's: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let mut team = self.team.lock();
            if let Some(list) = team.server_sessions.as_mut() {
                let before = list.len();
                list.retain(|s| !(s.id == *session && s.device_id == self.me.device));
                if list.len() < before {
                    return Ok(());
                }
                return Err(DirectoryError::NotFound(session.to_string()));
            }
            Err(DirectoryError::NotImplemented("stop_session"))
        })
    }
    fn reconfigure_server<'a, 'u, 'b>(
        &'a self,
        base_url: &'u str,
        _allow_insecure_http: bool,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        'u: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.team
                .lock()
                .reconfigured_urls
                .push(base_url.to_string());
            Ok(())
        })
    }
    fn clear_credentials<'a, 'b>(&'a self) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.team.lock().credentials_cleared += 1;
            Ok(())
        })
    }
    fn fetch_user_settings<'a, 'b>(
        &'a self,
    ) -> BoxFuture<'b, Result<UserSettingsDto, DirectoryError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            match self.team.lock().user_settings.clone() {
                Some(settings) => Ok(settings),
                None => Err(DirectoryError::NotImplemented("fetch_user_settings")),
            }
        })
    }
    fn connect_grant<'a, 'g, 'r, 'b>(
        &'a self,
        grant: &'g GrantId,
        _req: &'r agentchat_server_contract::ConnectGrantRequest,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        'g: 'b,
        'r: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let mut st = self.team.lock();
            if st.fail_connect_grant {
                return Err(DirectoryError::Network(
                    "simulated connect_grant outage".into(),
                ));
            }
            st.connect_grant_calls.push(grant.clone());
            Ok(())
        })
    }
    fn active_device_grants<'a, 'b>(
        &'a self,
    ) -> BoxFuture<'b, Result<Vec<ActiveDeviceGrant>, DirectoryError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            match &self.team.lock().active_device_grants {
                Some(map) => Ok(map.get(&self.me.device).cloned().unwrap_or_default()),
                None => Err(DirectoryError::NotImplemented("active_device_grants")),
            }
        })
    }
    fn revoke_grant<'a, 'g, 'b>(
        &'a self,
        grant: &'g GrantId,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        'g: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            let mut st = self.team.lock();
            if st.fail_revoke_grant {
                return Err(DirectoryError::Network(
                    "simulated revoke_grant outage".into(),
                ));
            }
            st.revoked_grants.push(grant.clone());
            if let Some(map) = st.active_device_grants.as_mut() {
                for list in map.values_mut() {
                    list.retain(|g| &g.grant != grant);
                }
            }
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Endpoints double: records rings (live wakes) and quiet notes; configurable ring outcome.
// ---------------------------------------------------------------------------------------------

type ListenerSlot = (ListenerId, tokio::sync::mpsc::UnboundedSender<ListenerWake>);
type ListenerMap = Arc<Mutex<BTreeMap<EndpointId, ListenerSlot>>>;

#[derive(Debug)]
pub struct RecordingEndpoints {
    pub endpoints: Mutex<Vec<EndpointSummary>>,
    pub rings: Mutex<Vec<(EndpointId, Doorbell)>>,
    /// Every ring's endpoint, doorbell kind, and `RingMode` (Fix B: notices ring `IdleOnly`).
    pub ring_log: Mutex<Vec<(EndpointId, agentchat_policy::DoorbellKind, RingMode)>>,
    pub notes: Mutex<Vec<(EndpointId, QuietNote)>>,
    pub context: Mutex<SessionContext>,
    pub pid_bindings: Mutex<BTreeMap<Pid, EndpointId>>,
    pub ring_outcome: Mutex<DeliveryOutcome>,
    pub ring_modes: Mutex<Vec<RingMode>>,
    /// While set, a ring stays in flight until this is notified.
    pub ring_gate: Mutex<Option<Arc<Notify>>>,
    pub context_reads: AtomicUsize,
    pub listeners: ListenerMap,
    /// The kind of the listener parked on each endpoint (mirrors `ConnectorHost` Step 1).
    pub listener_kinds: Arc<Mutex<BTreeMap<EndpointId, ListenerKind>>>,
    pub next_listener: AtomicU64,
    pub wake_path_override: Mutex<Option<WakePath>>,
}

impl RecordingEndpoints {
    pub fn new(endpoint: &str, title: &str) -> Self {
        Self {
            endpoints: Mutex::new(vec![EndpointSummary {
                id: EndpointId(endpoint.to_string()),
                title: title.to_string(),
                runs_in: "Claude Code".to_string(),
                connector_id: "claude-code".to_string(),
                wakes_by_itself: true,
                cwd: None,
                repo_root: None,
            }]),
            rings: Mutex::new(Vec::new()),
            ring_log: Mutex::new(Vec::new()),
            notes: Mutex::new(Vec::new()),
            context: Mutex::new(SessionContext::default()),
            pid_bindings: Mutex::new(BTreeMap::new()),
            ring_outcome: Mutex::new(DeliveryOutcome::Delivered { native_turn: None }),
            ring_modes: Mutex::new(Vec::new()),
            ring_gate: Mutex::new(None),
            context_reads: AtomicUsize::new(0),
            listeners: Arc::new(Mutex::new(BTreeMap::new())),
            listener_kinds: Arc::new(Mutex::new(BTreeMap::new())),
            next_listener: AtomicU64::new(1),
            wake_path_override: Mutex::new(None),
        }
    }

    pub fn add_endpoint(&self, endpoint: &str, title: &str) -> EndpointId {
        let id = EndpointId(endpoint.to_string());
        self.endpoints.lock().unwrap().push(EndpointSummary {
            id: id.clone(),
            title: title.to_string(),
            runs_in: "Claude Code".to_string(),
            connector_id: "claude-code".to_string(),
            wakes_by_itself: true,
            cwd: None,
            repo_root: None,
        });
        id
    }

    pub fn ring_count(&self) -> usize {
        self.rings.lock().unwrap().len()
    }

    pub fn doorbells(&self) -> Vec<(EndpointId, Doorbell)> {
        self.rings.lock().unwrap().clone()
    }

    pub fn note_count(&self) -> usize {
        self.notes.lock().unwrap().len()
    }
}

impl Endpoints for RecordingEndpoints {
    fn list<'a, 'b>(&'a self) -> BoxFuture<'b, Vec<EndpointSummary>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move { self.endpoints.lock().unwrap().clone() })
    }
    fn bind_client<'a, 's, 'b>(
        &'a self,
        peer: Option<Pid>,
        _shim: &'s ShimContext,
    ) -> BoxFuture<'b, Option<EndpointId>>
    where
        'a: 'b,
        's: 'b,
        Self: 'b,
    {
        Box::pin(
            async move { peer.and_then(|p| self.pid_bindings.lock().unwrap().get(&p).cloned()) },
        )
    }
    fn ring<'a, 'e, 'b>(
        &'a self,
        endpoint: &'e EndpointId,
        doorbell: Cleared<Doorbell>,
        mode: RingMode,
    ) -> BoxFuture<'b, Result<DeliveryOutcome, ConnectorError>>
    where
        'a: 'b,
        'e: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.ring_modes.lock().unwrap().push(mode);
            self.ring_log
                .lock()
                .unwrap()
                .push((endpoint.clone(), doorbell.get().kind, mode));
            self.rings
                .lock()
                .unwrap()
                .push((endpoint.clone(), doorbell.get().clone()));
            let gate = self.ring_gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                gate.notified().await;
            }
            // Like `ConnectorHost` Step 1, an `IdleOnly` ring is never pushed down a channel
            // listener, which cannot tell whether the session is mid-turn.
            let channel_skips = mode == RingMode::IdleOnly
                && self.listener_kinds.lock().unwrap().get(endpoint)
                    == Some(&ListenerKind::Channel);
            let listener_tx = if channel_skips {
                None
            } else {
                self.listeners
                    .lock()
                    .unwrap()
                    .remove(endpoint)
                    .map(|(_, tx)| tx)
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
            Ok(self.ring_outcome.lock().unwrap().clone())
        })
    }
    fn note<'a, 'e, 'b>(
        &'a self,
        endpoint: &'e EndpointId,
        note: Cleared<QuietNote>,
    ) -> BoxFuture<'b, Result<DeliveryOutcome, ConnectorError>>
    where
        'a: 'b,
        'e: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.notes
                .lock()
                .unwrap()
                .push((endpoint.clone(), note.get().clone()));
            Ok(DeliveryOutcome::Queued)
        })
    }
    fn context<'a, 'e, 'b>(
        &'a self,
        _endpoint: &'e EndpointId,
        _max_bytes: usize,
    ) -> BoxFuture<'b, Result<SessionContext, ConnectorError>>
    where
        'a: 'b,
        'e: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.context_reads.fetch_add(1, Ordering::SeqCst);
            Ok(self.context.lock().unwrap().clone())
        })
    }
    fn apply_compat_feed<'a, 'f, 'b>(
        &'a self,
        _feed: &'f VerifiedCompatFeed,
    ) -> BoxFuture<'b, Result<(), ConnectorError>>
    where
        'a: 'b,
        'f: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(()) })
    }
    fn changes(&self) -> BoxStream<'static, EndpointId> {
        Box::pin(futures_util::stream::pending())
    }
    fn attach_listener<'a, 'e, 'b>(
        &'a self,
        endpoint: &'e EndpointId,
        _peer: Option<Pid>,
        kind: ListenerKind,
    ) -> BoxFuture<'b, Result<LiveListener, ConnectorError>>
    where
        'a: 'b,
        'e: 'b,
        Self: 'b,
    {
        self.listener_kinds
            .lock()
            .unwrap()
            .insert(endpoint.clone(), kind);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let id = ListenerId(self.next_listener.fetch_add(1, Ordering::Relaxed));
        let ep = endpoint.clone();
        let listeners = Arc::clone(&self.listeners);
        Box::pin(async move {
            if let Some((_, prev)) = listeners.lock().unwrap().insert(ep.clone(), (id, tx)) {
                let _ = prev.send(ListenerWake::Superseded);
            }
            let drop_listeners = Arc::clone(&listeners);
            let drop_ep = ep;
            let wakes = Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|item| (item, rx))
            }));
            Ok(LiveListener::new(id, wakes, move || {
                let mut map = drop_listeners.lock().unwrap();
                if map.get(&drop_ep).is_some_and(|(cur, _)| *cur == id) {
                    map.remove(&drop_ep);
                }
            }))
        })
    }
    fn wake_path<'a, 'e, 'b>(&'a self, endpoint: &'e EndpointId) -> BoxFuture<'b, WakePath>
    where
        'a: 'b,
        'e: 'b,
        Self: 'b,
    {
        let ep = endpoint.clone();
        Box::pin(async move {
            if let Some(ov) = *self.wake_path_override.lock().unwrap() {
                return ov;
            }
            if self.listeners.lock().unwrap().contains_key(&ep) {
                WakePath::Listening
            } else if self
                .endpoints
                .lock()
                .unwrap()
                .iter()
                .any(|e| e.id == ep && e.wakes_by_itself)
            {
                WakePath::Native
            } else {
                WakePath::NextTurn
            }
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Scripted answerer (records calls; optional gate to keep a job in flight).
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
pub struct ScriptedAnswerer {
    pub mode: AnsweringMode,
    pub outcomes: Mutex<VecDeque<AnswerOutcome>>,
    pub default: Mutex<AnswerOutcome>,
    pub calls: AtomicUsize,
    pub saw_context: AtomicUsize,
    pub gate: Option<Arc<Notify>>,
    pub started: Arc<Notify>,
}

impl ScriptedAnswerer {
    pub fn new(mode: AnsweringMode, text: &str, quiet: bool) -> Self {
        Self {
            mode,
            outcomes: Mutex::new(VecDeque::new()),
            default: Mutex::new(AnswerOutcome::Draft {
                text: text.to_string(),
                sources: Vec::new(),
                emit_quiet_note: quiet,
            }),
            calls: AtomicUsize::new(0),
            saw_context: AtomicUsize::new(0),
            gate: None,
            started: Arc::new(Notify::new()),
        }
    }

    pub fn gated(mut self, gate: Arc<Notify>) -> Self {
        self.gate = Some(gate);
        self
    }

    pub fn push(&self, outcome: AnswerOutcome) {
        self.outcomes.lock().unwrap().push_back(outcome);
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Answerer for ScriptedAnswerer {
    fn mode(&self) -> AnsweringMode {
        self.mode
    }
    fn readiness<'a, 'b>(&'a self) -> BoxFuture<'b, Readiness>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { Readiness::Ready })
    }
    fn answer<'a, 'd, 's, 'b>(
        &'a self,
        _delivery: &'d Cleared<InboundDelivery>,
        scope: AnswerScope<'s>,
    ) -> BoxFuture<'b, Result<AnswerOutcome, AnswerError>>
    where
        'a: 'b,
        'd: 'b,
        's: 'b,
        Self: 'b,
    {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if scope.session_context.is_some() {
            self.saw_context.fetch_add(1, Ordering::SeqCst);
        }
        Box::pin(async move {
            self.started.notify_waiters();
            if let Some(gate) = &self.gate {
                gate.notified().await;
            }
            let next = self.outcomes.lock().unwrap().pop_front();
            Ok(next.unwrap_or_else(|| self.default.lock().unwrap().clone()))
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Link wrapper that can fail sends (crash boundary 1) and records every sent envelope.
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
pub struct TapLink {
    pub inner: SimLink,
    pub fail_sends: AtomicBool,
    pub reject_sends_with: Mutex<Option<agentchat_protocol::ReasonCode>>,
    pub sent: Mutex<Vec<(DeviceAddr, SealedEnvelope)>>,
    pub event_log: Option<TeamDirectory>,
}

impl Link for TapLink {
    fn kind(&self) -> LinkKind {
        self.inner.kind()
    }
    fn reachability<'a, 'p, 'b>(&'a self, peer: &'p DeviceAddr) -> BoxFuture<'b, Reachability>
    where
        'a: 'b,
        'p: 'b,
        Self: 'b,
    {
        self.inner.reachability(peer)
    }
    fn send<'a, 't, 'e, 'b>(
        &'a self,
        to: &'t DeviceAddr,
        envelope: &'e SealedEnvelope,
    ) -> BoxFuture<'b, Result<Disposition, LinkError>>
    where
        'a: 'b,
        't: 'b,
        'e: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.sent
                .lock()
                .unwrap()
                .push((to.clone(), envelope.clone()));
            if let Some(team) = &self.event_log {
                team.lock().event_log.push(format!("send:{}", to.device));
            }
            if let Some(code) = *self.reject_sends_with.lock().unwrap() {
                return Err(LinkError::Rejected(code));
            }
            if self.fail_sends.load(Ordering::SeqCst) {
                return Err(LinkError::Unreachable("simulated crash before send".into()));
            }
            self.inner.send(to, envelope).await
        })
    }
    fn incoming(&self) -> BoxStream<'static, Incoming> {
        self.inner.incoming()
    }
    fn ack<'a, 'b>(&'a self, token: AckToken) -> BoxFuture<'b, Result<(), LinkError>>
    where
        'a: 'b,
        Self: 'b,
    {
        self.inner.ack(token)
    }
    fn nack<'a, 'b>(&'a self, token: AckToken) -> BoxFuture<'b, Result<(), LinkError>>
    where
        'a: 'b,
        Self: 'b,
    {
        self.inner.nack(token)
    }
    fn update_peer_candidates<'a, 'p, 'k, 'c, 'b>(
        &'a self,
        peer: &'p DeviceAddr,
        transport_key: Option<&'k [u8]>,
        candidates: &'c [String],
    ) -> BoxFuture<'b, Result<(), LinkError>>
    where
        'a: 'b,
        'p: 'b,
        'k: 'b,
        'c: 'b,
        Self: 'b,
    {
        self.inner
            .update_peer_candidates(peer, transport_key, candidates)
    }
}

// ---------------------------------------------------------------------------------------------
// User presence double.
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
pub struct Presence {
    pub verified: AtomicBool,
    pub asked: AtomicUsize,
}

impl UserPresence for Presence {
    fn available<'a, 'b>(&'a self) -> BoxFuture<'b, bool>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { true })
    }
    fn verify<'a, 'r, 'b>(
        &'a self,
        _reason: &'r str,
    ) -> BoxFuture<'b, Result<PresenceProof, PlatformError>>
    where
        'a: 'b,
        'r: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if self.verified.load(Ordering::SeqCst) {
                Ok(PresenceProof {
                    method: "test".into(),
                    verified: true,
                })
            } else {
                Err(PlatformError::PresenceCancelled)
            }
        })
    }
}

// ---------------------------------------------------------------------------------------------
// World / Node.
// ---------------------------------------------------------------------------------------------

pub struct World {
    pub net: SimNet,
    pub team: TeamDirectory,
    pub clock: Arc<FakeClock>,
    pub blobs: Arc<FakeBlobStore>,
    seed: AtomicU64,
}

pub struct Node {
    pub name: String,
    pub engine: Engine,
    pub addr: DeviceAddr,
    pub store: Arc<InMemoryStore>,
    pub endpoints: Arc<RecordingEndpoints>,
    pub link: Arc<TapLink>,
    pub sim: SimLink,
    pub secrets: Arc<FakeSecretStore>,
    pub processes: Arc<FakeProcessInspector>,
    pub paths_root: PathBuf,
    pub presence: Arc<Presence>,
    pub m1: Arc<ScriptedAnswerer>,
    pub m2: Arc<ScriptedAnswerer>,
    pub endpoint: EndpointId,
    pub bg: CancellationToken,
    pub cfg: DaemonConfig,
    pub directory: NodeDirectory,
    pub vault: Arc<MemVault>,
    pub received_files: Arc<FakeReceivedFiles>,
    pub blobs: Arc<dyn BlobStore>,
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

impl World {
    pub fn new() -> Self {
        let clock = Arc::new(FakeClock::new(T0));
        let blobs = Arc::new(FakeBlobStore::with_clock(clock.clone()));
        Self {
            net: SimNet::new(),
            team: TeamDirectory::default(),
            clock,
            blobs,
            seed: AtomicU64::new(100),
        }
    }

    pub async fn node(&self, name: &str) -> Node {
        self.node_with(name, DaemonConfig::default(), None, None)
            .await
    }

    pub async fn node_with(
        &self,
        name: &str,
        cfg: DaemonConfig,
        m1: Option<ScriptedAnswerer>,
        m2: Option<ScriptedAnswerer>,
    ) -> Node {
        self.node_with_root(
            name,
            cfg,
            m1,
            m2,
            PathBuf::from("/nonexistent/agentchat-test"),
        )
        .await
    }

    pub async fn node_with_root(
        &self,
        name: &str,
        mut cfg: DaemonConfig,
        m1: Option<ScriptedAnswerer>,
        m2: Option<ScriptedAnswerer>,
        paths_root: PathBuf,
    ) -> Node {
        let seed = self.seed.fetch_add(17, Ordering::SeqCst);
        let ids = IdGen::new(self.clock.clone(), Arc::new(SeededEntropy::new(seed)));
        let secrets = Arc::new(FakeSecretStore::default());
        let identity = LocalIdentity::load_or_create(secrets.as_ref(), &ids, name)
            .await
            .unwrap();
        let addr = identity.me();
        let keys = identity.public_keys();
        self.team.lock().participants.push(DirectoryParticipant {
            id: addr.participant.clone(),
            handle: name.to_lowercase(),
            display_name: name.to_string(),
            online: true,
            devices: vec![DeviceRecord {
                id: addr.device.clone(),
                name: name.to_string(),
                os: "linux".into(),
                keys: keys.clone(),
                transport_key: None,
                direct_candidates: Vec::new(),
                last_seen_at: Timestamp(T0),
                revoked: false,
            }],
        });
        let sim = self.net.attach(addr.clone(), LinkKind::Relay);
        let link = Arc::new(TapLink {
            inner: sim.clone(),
            fail_sends: AtomicBool::new(false),
            reject_sends_with: Mutex::new(None),
            sent: Mutex::new(Vec::new()),
            event_log: Some(self.team.clone()),
        });
        let endpoint = EndpointId(format!("ep-{}", name.to_lowercase()));
        let endpoints = Arc::new(RecordingEndpoints::new(
            &endpoint.0,
            &format!("{name}'s billing-api"),
        ));
        let m1 = Arc::new(m1.unwrap_or_else(|| {
            ScriptedAnswerer::new(
                AnsweringMode::SharedContextOnly,
                "Use the `event_id` field.",
                false,
            )
        }));
        let m2 = Arc::new(m2.unwrap_or_else(|| {
            ScriptedAnswerer::new(
                AnsweringMode::ReadOnlySideHelper,
                "Use `event_id` (decided earlier today).",
                true,
            )
        }));
        let presence = Arc::new(Presence {
            verified: AtomicBool::new(true),
            asked: AtomicUsize::new(0),
        });
        cfg.display_name = name.to_string();
        cfg.server_url
            .get_or_insert_with(|| "https://chat.test".into());
        let directory = NodeDirectory {
            team: self.team.clone(),
            me: addr.clone(),
            display: name.to_string(),
            keys,
        };
        let store = Arc::new(InMemoryStore::new());
        let processes = Arc::new(FakeProcessInspector::default());
        let vault = Arc::new(MemVault::new());
        let received_files = Arc::new(FakeReceivedFiles::default());
        let blobs: Arc<dyn BlobStore> = self.blobs.clone();
        let mut node = Node {
            name: name.to_string(),
            engine: Engine::new(
                dummy_parts_with_root(
                    self,
                    &secrets,
                    &processes,
                    &presence,
                    &store,
                    &link,
                    &endpoints,
                    &m1,
                    &m2,
                    &directory,
                    &vault,
                    &received_files,
                    blobs.clone(),
                    seed,
                    paths_root.clone(),
                ),
                cfg.clone(),
                identity,
            ),
            addr,
            store,
            endpoints,
            link,
            sim,
            secrets,
            processes,
            paths_root,
            presence,
            m1,
            m2,
            endpoint,
            bg: CancellationToken::new(),
            cfg,
            directory,
            vault,
            received_files,
            blobs,
        };
        node.start();
        node
    }

    /// Creates a node enrolled as a specific device under an existing (or new) participant so
    /// tests can exercise multi-device same-user discovery and routing.
    pub async fn node_device(
        &self,
        participant: ParticipantId,
        handle: &str,
        display_name: &str,
        device_name: &str,
        last_seen_at: Timestamp,
        m1: Option<ScriptedAnswerer>,
    ) -> Node {
        self.node_device_with(
            participant,
            handle,
            display_name,
            device_name,
            last_seen_at,
            m1,
            DaemonConfig::default(),
            PathBuf::from("/nonexistent/agentchat-test"),
        )
        .await
    }

    /// [`World::node_device`] with an explicit config and platform paths root.
    #[allow(clippy::too_many_arguments, reason = "test harness constructor")]
    pub async fn node_device_with(
        &self,
        participant: ParticipantId,
        handle: &str,
        display_name: &str,
        device_name: &str,
        last_seen_at: Timestamp,
        m1: Option<ScriptedAnswerer>,
        mut cfg: DaemonConfig,
        paths_root: PathBuf,
    ) -> Node {
        let seed = self.seed.fetch_add(17, Ordering::SeqCst);
        let ids = IdGen::new(self.clock.clone(), Arc::new(SeededEntropy::new(seed)));
        let secrets = Arc::new(FakeSecretStore::default());
        let identity = LocalIdentity::load_or_create(secrets.as_ref(), &ids, display_name)
            .await
            .unwrap();
        let device_id = identity.me().device;
        identity
            .apply_enrollment(
                secrets.as_ref(),
                participant.clone(),
                device_id.clone(),
                display_name,
            )
            .await
            .unwrap();
        let addr = identity.me();
        let keys = identity.public_keys();
        {
            let mut team = self.team.lock();
            let rec = DeviceRecord {
                id: device_id,
                name: device_name.to_string(),
                os: "linux".into(),
                keys: keys.clone(),
                transport_key: None,
                direct_candidates: Vec::new(),
                last_seen_at,
                revoked: false,
            };
            if let Some(p) = team.participants.iter_mut().find(|p| p.id == participant) {
                p.devices.push(rec);
            } else {
                team.participants.push(DirectoryParticipant {
                    id: participant,
                    handle: handle.to_string(),
                    display_name: display_name.to_string(),
                    online: true,
                    devices: vec![rec],
                });
            }
        }
        let sim = self.net.attach(addr.clone(), LinkKind::Relay);
        let link = Arc::new(TapLink {
            inner: sim.clone(),
            fail_sends: AtomicBool::new(false),
            reject_sends_with: Mutex::new(None),
            sent: Mutex::new(Vec::new()),
            event_log: Some(self.team.clone()),
        });
        let endpoint = EndpointId(format!("ep-{}", device_name.to_lowercase()));
        let endpoints = Arc::new(RecordingEndpoints::new(&endpoint.0, device_name));
        let m1 = Arc::new(m1.unwrap_or_else(|| {
            ScriptedAnswerer::new(
                AnsweringMode::SharedContextOnly,
                "Reply from device.",
                false,
            )
        }));
        let m2 = Arc::new(ScriptedAnswerer::new(
            AnsweringMode::ReadOnlySideHelper,
            "Helper reply from device.",
            true,
        ));
        let presence = Arc::new(Presence {
            verified: AtomicBool::new(true),
            asked: AtomicUsize::new(0),
        });
        cfg.display_name = display_name.to_string();
        cfg.server_url = Some("https://chat.test".into());
        let directory = NodeDirectory {
            team: self.team.clone(),
            me: addr.clone(),
            display: display_name.to_string(),
            keys,
        };
        let store = Arc::new(InMemoryStore::new());
        let processes = Arc::new(FakeProcessInspector::default());
        let vault = Arc::new(MemVault::new());
        let received_files = Arc::new(FakeReceivedFiles::default());
        let blobs: Arc<dyn BlobStore> = self.blobs.clone();
        let mut node = Node {
            name: device_name.to_string(),
            engine: Engine::new(
                dummy_parts_with_root(
                    self,
                    &secrets,
                    &processes,
                    &presence,
                    &store,
                    &link,
                    &endpoints,
                    &m1,
                    &m2,
                    &directory,
                    &vault,
                    &received_files,
                    blobs.clone(),
                    seed,
                    paths_root.clone(),
                ),
                cfg.clone(),
                identity,
            ),
            addr,
            store,
            endpoints,
            link,
            sim,
            secrets,
            processes,
            paths_root,
            presence,
            m1,
            m2,
            endpoint,
            bg: CancellationToken::new(),
            cfg,
            directory,
            vault,
            received_files,
            blobs,
        };
        node.start();
        node
    }

    /// Simulates a daemon crash + restart: stops the background loop, rebuilds the engine from
    /// the SAME durable store, secret store, and vault (identity reloaded), and reconciles.
    pub async fn restart(&self, node: &mut Node) -> agentchat_engine::lifecycle::Reconciliation {
        let blobs = node.blobs.clone();
        self.restart_with_blobs(node, blobs).await
    }

    /// Like [`World::restart`], replacing the node's [`BlobStore`] (e.g. swapping a gated/slow
    /// store for the healthy shared `FakeBlobStore` on restart).
    pub async fn restart_with_blobs(
        &self,
        node: &mut Node,
        blobs: Arc<dyn BlobStore>,
    ) -> agentchat_engine::lifecycle::Reconciliation {
        node.bg.cancel();
        node.engine.shutdown();
        tokio::task::yield_now().await;
        node.blobs = blobs.clone();
        let seed = self.seed.fetch_add(17, Ordering::SeqCst);
        let ids = IdGen::new(self.clock.clone(), Arc::new(SeededEntropy::new(seed)));
        let identity = LocalIdentity::load_or_create(node.secrets.as_ref(), &ids, &node.name)
            .await
            .unwrap();
        assert_eq!(identity.me(), node.addr);
        node.engine = Engine::new(
            dummy_parts_with_root(
                self,
                &node.secrets,
                &node.processes,
                &node.presence,
                &node.store,
                &node.link,
                &node.endpoints,
                &node.m1,
                &node.m2,
                &node.directory,
                &node.vault,
                &node.received_files,
                blobs,
                seed,
                node.paths_root.clone(),
            ),
            node.cfg.clone(),
            identity,
        );
        let report = node.engine.reconcile_on_start().await;
        node.bg = CancellationToken::new();
        node.start();
        report
    }
}

#[allow(clippy::too_many_arguments, reason = "test wiring helper")]
fn dummy_parts_with_root(
    world: &World,
    secrets: &Arc<FakeSecretStore>,
    processes: &Arc<FakeProcessInspector>,
    presence: &Arc<Presence>,
    store: &Arc<InMemoryStore>,
    link: &Arc<TapLink>,
    endpoints: &Arc<RecordingEndpoints>,
    m1: &Arc<ScriptedAnswerer>,
    m2: &Arc<ScriptedAnswerer>,
    directory: &NodeDirectory,
    vault: &Arc<MemVault>,
    received_files: &Arc<FakeReceivedFiles>,
    blobs: Arc<dyn BlobStore>,
    seed: u64,
    paths_root: PathBuf,
) -> DaemonParts {
    let mut platform: DaemonPlatform = agentchat_testkit::fake_daemon_platform(paths_root);
    platform.secrets = secrets.clone() as Arc<dyn SecretStore>;
    platform.processes = processes.clone();
    platform.presence = presence.clone();
    platform.files = received_files.clone();
    DaemonParts {
        platform,
        clock: world.clock.clone(),
        entropy: Arc::new(SeededEntropy::new(seed ^ 0xA5A5)),
        store: store.clone(),
        link: link.clone(),
        directory: Arc::new(directory.clone()),
        endpoints: endpoints.clone(),
        answerers: vec![m1.clone(), m2.clone()],
        blobs,
        vault: vault.clone(),
    }
}

impl Node {
    pub fn start(&mut self) {
        let engine = self.engine.clone();
        let token = self.bg.clone();
        tokio::spawn(engine.run_background_every(token, Duration::from_secs(3_600)));
    }

    pub fn me_mcp(&self) -> Caller {
        Caller::mcp(self.endpoint.clone())
    }

    pub fn shell() -> Caller {
        Caller::human(ClientKind::Shell)
    }

    pub fn popup() -> Caller {
        Caller::human(ClientKind::Popup)
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.bg.cancel();
        self.engine.shutdown();
    }
}

/// Polls `cond` every 5 ms until true or `ms` elapse.
pub async fn eventually(ms: u64, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
    loop {
        if cond() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Owner `owner` shares its session; `grantee` opens the link and completes mutual pinning.
///
/// `None` pins the pre-AUTO-LIVE-001 default (`SharedContextOnly`) so legacy scenarios keep
/// exercising automatic answerers; live-mode tests pass `Some(AnsweringMode::LiveReadOnly)`
/// (or call `share_session` directly to exercise the new `LiveReadOnly` default).
pub async fn share_between(
    owner: &Node,
    grantee: &Node,
    mode: Option<AnsweringMode>,
) -> agentchat_ports::ReceivedShareRecord {
    let mode = mode.or(Some(AnsweringMode::SharedContextOnly));
    let shared = owner
        .engine
        .share_session(
            &owner.me_mcp(),
            agentchat_ipc_contract::ShareSessionParams {
                for_participant: None,
                title: Some(format!("{}-billing-api", owner.name.to_lowercase())),
                mode,
                shared_paths: vec!["src".into()],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    let opened = grantee.engine.open_share(&shared.share_url).await.unwrap();
    let record = grantee
        .engine
        .wait_share_accepted(&opened.share, 3_000)
        .await
        .expect("share accepted");
    // AUTO-LIVE-001: every accepted link pairs back (bidirectional tunnel) before scenarios run.
    grantee
        .engine
        .upgrade_unpaired_shares(&grantee.endpoint, None)
        .await;
    let owner_store = owner.store.clone();
    let grant = record.grant.clone();
    for _ in 0..400 {
        if agentchat_ports::Store::list_received_shares(owner_store.as_ref())
            .await
            .unwrap()
            .iter()
            .any(|r| r.grant == grant)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Let the SessionConnect receipt settle so outbox assertions only see scenario traffic.
    for _ in 0..400 {
        let due =
            agentchat_ports::Store::outbox_due(grantee.store.as_ref(), Timestamp(T0 + 86_400_000))
                .await
                .unwrap();
        if due.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    record
}

pub fn named_secret(label: &str, value: &str) -> NamedSecret {
    NamedSecret {
        label: label.into(),
        value: zeroize::Zeroizing::new(value.as_bytes().to_vec()),
    }
}

pub fn device(n: u8) -> DeviceAddr {
    DeviceAddr {
        participant: ParticipantId::from_timestamp_and_random(T0, [n; 10]),
        device: DeviceId::from_timestamp_and_random(T0, [n; 10]),
    }
}
