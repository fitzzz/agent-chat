//! Slice 1 (P-14 / T-148) Agent Chat efficiency & rolling-compat regression tests:
//! - `on_reconnect` skips the REST sync burst when `Ready.state_rev` is unchanged or reconnect is brief;
//! - `handle_change_notice` routes notices narrowly (`sessions`/`grants`/`settings`, `setting_requests`,
//!   `presence`, `directory`, `devices`);
//! - `refresh_own_identity_cache` uses `/api/v1/me` instead of full directory scan;
//! - `publish_local_presence` prefers WS `ClientFrame::Presence` and skips unchanged re-publishes;
//! - `sync_active_peer_presences` uses ONE unfiltered `fetch_all_presence` call;
//! - `record_activity` buffers events (<25 = 0 HTTP calls until flush, >=25 flushes automatically);
//! - owner-side rate-limited `Control::GrantRevoked` on revoked `SessionConnect` (1 per 6 hours);
//! - grantee-side per-grant probe retry ledger (`5m -> 30m -> 2h -> 24h`, 5-strike cap -> reconcile
//!   against `GET /api/v1/grants` and locally retire dead/revoked grants);
//! - 10-minute per-participant device-key cache in `owner_accept_session_connect`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::type_complexity,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use agentchat_connector_api::BoxStream;
use agentchat_engine::{DaemonConfig, DaemonParts, Engine, LocalIdentity, rng::IdGen};
use agentchat_ports::{
    AckToken, ActiveDeviceGrant, Clock as _, Directory, DirectoryError, Disposition, Incoming,
    Link, LinkError, LinkKind, Reachability, Store as _,
};
use agentchat_protocol::{
    AnsweringMode, B64, BodyKind, Control, DeviceAddr, DeviceId, DevicePublicKeys, EnvelopeBody,
    EnvelopeHeader, GrantId, ParticipantId, SealedEnvelope, ShareId, SharedSessionId, Timestamp,
    TrustLevel,
};
use agentchat_server_contract::web::ManagedSessionDto;
use agentchat_server_contract::{
    ActivityEventDto, CreateShareRequest, DeviceLoginPollRequest, DeviceLoginPollResponse,
    DeviceLoginStartRequest, DeviceLoginStartResponse, DeviceRecord, DirectoryParticipant,
    PeerPresence, PresenceUpdate, RedeemShareRequest, RedeemShareResponse, ServerInfo,
    SettingRequestDto, ShareRecord, SignedConnectorFeedDto, UpdateDeviceKeysRequest,
    UserSettingsDto,
};
use agentchat_testkit::{FakeClock, FakeEndpoints, FakeSecretStore, InMemoryStore, SeededEntropy};
use futures_util::future::BoxFuture;
use support::{World, share_between};

#[derive(Default)]
struct SpyCounts {
    server_info: AtomicUsize,
    me: AtomicUsize,
    find_participants: AtomicUsize,
    list_sessions: AtomicUsize,
    setting_requests: AtomicUsize,
    fetch_all_presence: AtomicUsize,
    fetch_presence: AtomicUsize,
    publish_presence_http: AtomicUsize,
    publish_presence_ws: AtomicUsize,
    activity_single: AtomicUsize,
    activity_batch: AtomicUsize,
    devices: AtomicUsize,
    active_grants: AtomicUsize,
}

struct SpyDirectory {
    counts: Arc<SpyCounts>,
    me: DirectoryParticipant,
    presences: Mutex<Vec<PeerPresence>>,
    devices_map: Mutex<Vec<DeviceRecord>>,
    active_grants: Mutex<Vec<ActiveDeviceGrant>>,
}

impl Directory for SpyDirectory {
    fn server_info<'a, 'b>(&'a self) -> BoxFuture<'b, Result<ServerInfo, DirectoryError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.counts.server_info.fetch_add(1, Ordering::SeqCst);
            Ok(ServerInfo {
                api_version: 1,
                product_name: "agent-chat".into(),
                server_signing_key: B64(vec![0; 32]),
                supports_ws_relay: true,
                supports_sse_fallback: true,
                max_envelope_bytes: 262_144,
                mailbox_ttl_s: 604_800,
                server_origins: Vec::new(),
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
        Box::pin(async { Err(DirectoryError::NotImplemented("login")) })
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
        Box::pin(async { Err(DirectoryError::NotImplemented("poll")) })
    }
    fn update_device_keys<'a, 'r, 'b>(
        &'a self,
        _req: &'r UpdateDeviceKeysRequest,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        'r: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(()) })
    }
    fn me<'a, 'b>(&'a self) -> BoxFuture<'b, Result<DirectoryParticipant, DirectoryError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.counts.me.fetch_add(1, Ordering::SeqCst);
            Ok(self.me.clone())
        })
    }
    fn find_participants<'a, 'q, 'b>(
        &'a self,
        _query: &'q str,
    ) -> BoxFuture<'b, Result<Vec<DirectoryParticipant>, DirectoryError>>
    where
        'a: 'b,
        'q: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.counts.find_participants.fetch_add(1, Ordering::SeqCst);
            Ok(vec![self.me.clone()])
        })
    }
    fn devices<'a, 'p, 'b>(
        &'a self,
        _participant: &'p ParticipantId,
    ) -> BoxFuture<'b, Result<Vec<DeviceRecord>, DirectoryError>>
    where
        'a: 'b,
        'p: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.counts.devices.fetch_add(1, Ordering::SeqCst);
            Ok(self.devices_map.lock().unwrap().clone())
        })
    }
    fn create_share<'a, 'r, 'b>(
        &'a self,
        _req: &'r CreateShareRequest,
    ) -> BoxFuture<'b, Result<ShareRecord, DirectoryError>>
    where
        'a: 'b,
        'r: 'b,
        Self: 'b,
    {
        Box::pin(async { Err(DirectoryError::NotImplemented("create_share")) })
    }
    fn get_share<'a, 's, 'b>(
        &'a self,
        _share: &'s ShareId,
    ) -> BoxFuture<'b, Result<ShareRecord, DirectoryError>>
    where
        'a: 'b,
        's: 'b,
        Self: 'b,
    {
        Box::pin(async { Err(DirectoryError::NotFound("no share".into())) })
    }
    fn redeem_share<'a, 's, 'r, 'b>(
        &'a self,
        _share: &'s ShareId,
        _req: &'r RedeemShareRequest,
    ) -> BoxFuture<'b, Result<RedeemShareResponse, DirectoryError>>
    where
        'a: 'b,
        's: 'b,
        'r: 'b,
        Self: 'b,
    {
        Box::pin(async { Err(DirectoryError::NotImplemented("redeem")) })
    }
    fn revoke_share<'a, 's, 'b>(
        &'a self,
        _share: &'s ShareId,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        's: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(()) })
    }
    fn publish_presence<'a, 'u, 'b>(
        &'a self,
        _update: &'u PresenceUpdate,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        'u: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.counts
                .publish_presence_http
                .fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
    fn fetch_presence<'a, 'p, 'b>(
        &'a self,
        _participant: &'p ParticipantId,
    ) -> BoxFuture<'b, Result<Vec<PeerPresence>, DirectoryError>>
    where
        'a: 'b,
        'p: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.counts.fetch_presence.fetch_add(1, Ordering::SeqCst);
            Ok(self.presences.lock().unwrap().clone())
        })
    }
    fn fetch_all_presence<'a, 'b>(
        &'a self,
    ) -> BoxFuture<'b, Result<Vec<PeerPresence>, DirectoryError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.counts
                .fetch_all_presence
                .fetch_add(1, Ordering::SeqCst);
            Ok(self.presences.lock().unwrap().clone())
        })
    }
    fn fetch_setting_requests<'a, 'b>(
        &'a self,
    ) -> BoxFuture<'b, Result<Vec<SettingRequestDto>, DirectoryError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.counts.setting_requests.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        })
    }
    fn ack_setting_request<'a, 'i, 'b>(
        &'a self,
        _id: &'i str,
        _accepted: bool,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        'i: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(()) })
    }
    fn post_activity_meta<'a, 'e, 'b>(
        &'a self,
        _event: &'e ActivityEventDto,
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        'e: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.counts.activity_single.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
    fn post_activity_meta_batch<'a, 'e, 'b>(
        &'a self,
        _events: &'e [ActivityEventDto],
    ) -> BoxFuture<'b, Result<(), DirectoryError>>
    where
        'a: 'b,
        'e: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            self.counts.activity_batch.fetch_add(1, Ordering::SeqCst);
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
            self.counts.list_sessions.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        })
    }
    fn fetch_user_settings<'a, 'b>(
        &'a self,
    ) -> BoxFuture<'b, Result<UserSettingsDto, DirectoryError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async {
            Ok(UserSettingsDto {
                default_answering_mode: AnsweringMode::LiveReadOnly,
                allow_own_computer_actions: false,
                notifications_enabled: true,
                tray_count_enabled: true,
                start_at_login: false,
            })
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
            self.counts.active_grants.fetch_add(1, Ordering::SeqCst);
            Ok(self.active_grants.lock().unwrap().clone())
        })
    }
}

struct SpyLink {
    counts: Arc<SpyCounts>,
    push_capable: AtomicBool,
    state_rev: AtomicI64, // -1 means None
    local_presence: Mutex<Option<(Vec<u8>, Vec<String>)>>,
    ws_presence_ok: AtomicBool,
    liveness_tx: tokio::sync::broadcast::Sender<Reachability>,
}

impl Link for SpyLink {
    fn kind(&self) -> LinkKind {
        LinkKind::Relay
    }
    fn reachability<'a, 'p, 'b>(&'a self, _peer: &'p DeviceAddr) -> BoxFuture<'b, Reachability>
    where
        'a: 'b,
        'p: 'b,
        Self: 'b,
    {
        Box::pin(async { Reachability::Online })
    }
    fn send<'a, 'p, 'e, 'b>(
        &'a self,
        _to: &'p DeviceAddr,
        _envelope: &'e SealedEnvelope,
    ) -> BoxFuture<'b, Result<Disposition, LinkError>>
    where
        'a: 'b,
        'p: 'b,
        'e: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(Disposition::DeliveredLive) })
    }
    fn incoming(&self) -> BoxStream<'static, Incoming> {
        Box::pin(futures_util::stream::pending())
    }
    fn liveness(&self) -> Option<BoxStream<'static, Reachability>> {
        let rx = self.liveness_tx.subscribe();
        Some(Box::pin(futures_util::stream::unfold(
            rx,
            |mut rx| async move {
                loop {
                    match rx.recv().await {
                        Ok(r) => return Some((r, rx)),
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    }
                }
            },
        )))
    }
    fn ack<'a, 'b>(&'a self, _token: AckToken) -> BoxFuture<'b, Result<(), LinkError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(()) })
    }
    fn update_peer_candidates<'a, 'p, 'k, 'c, 'b>(
        &'a self,
        _peer: &'p DeviceAddr,
        _transport_key: Option<&'k [u8]>,
        _candidates: &'c [String],
    ) -> BoxFuture<'b, Result<(), LinkError>>
    where
        'a: 'b,
        'p: 'b,
        'k: 'b,
        'c: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(()) })
    }
    fn local_presence(&self) -> Option<(Vec<u8>, Vec<String>)> {
        self.local_presence.lock().unwrap().clone()
    }
    fn publish_presence<'a, 'k, 'c, 'b>(
        &'a self,
        _transport_key: Option<&'k [u8]>,
        _candidates: &'c [String],
    ) -> BoxFuture<'b, Result<bool, LinkError>>
    where
        'a: 'b,
        'k: 'b,
        'c: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            if self.ws_presence_ok.load(Ordering::SeqCst) {
                self.counts
                    .publish_presence_ws
                    .fetch_add(1, Ordering::SeqCst);
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }
    fn is_push_capable(&self) -> bool {
        self.push_capable.load(Ordering::SeqCst)
    }
    fn relay_state_rev(&self) -> Option<i64> {
        let v = self.state_rev.load(Ordering::SeqCst);
        (v >= 0).then_some(v)
    }
}

fn build_spy_engine(
    seed: u64,
    initial_rev: i64,
) -> (
    Engine,
    Arc<FakeClock>,
    Arc<SpyCounts>,
    Arc<SpyLink>,
    Arc<SpyDirectory>,
    Arc<InMemoryStore>,
) {
    let clock = Arc::new(FakeClock::new(support::T0));
    let entropy = Arc::new(SeededEntropy::new(seed));
    let ids = IdGen::new(clock.clone(), entropy.clone());
    let me = DeviceAddr {
        participant: ParticipantId::from_timestamp_and_random(support::T0, [1; 10]),
        device: DeviceId::from_timestamp_and_random(support::T0, [2; 10]),
    };
    let identity = LocalIdentity::generate(me.clone(), "Fitz", &ids);
    let my_keys: DevicePublicKeys = identity.public_keys();
    let counts = Arc::new(SpyCounts::default());
    let dir = Arc::new(SpyDirectory {
        counts: counts.clone(),
        me: DirectoryParticipant {
            id: me.participant.clone(),
            handle: "fitz".into(),
            display_name: "Fitz".into(),
            online: true,
            devices: vec![DeviceRecord {
                id: me.device.clone(),
                name: "threadripper".into(),
                os: "linux".into(),
                keys: my_keys,
                transport_key: None,
                direct_candidates: Vec::new(),
                last_seen_at: Timestamp(support::T0),
                revoked: false,
            }],
        },
        presences: Mutex::new(Vec::new()),
        devices_map: Mutex::new(Vec::new()),
        active_grants: Mutex::new(Vec::new()),
    });
    let (liveness_tx, _) = tokio::sync::broadcast::channel(16);
    let link = Arc::new(SpyLink {
        counts: counts.clone(),
        push_capable: AtomicBool::new(true),
        state_rev: AtomicI64::new(initial_rev),
        local_presence: Mutex::new(Some((vec![0x77; 32], vec!["10.0.0.5:4444".into()]))),
        ws_presence_ok: AtomicBool::new(true),
        liveness_tx,
    });
    let store = Arc::new(InMemoryStore::default());
    let mut platform = agentchat_testkit::fake_daemon_platform(
        std::env::temp_dir().join(format!("agentchat-slice1-{seed}")),
    );
    platform.secrets = Arc::new(FakeSecretStore::default());
    let parts = DaemonParts {
        platform,
        clock: clock.clone(),
        entropy,
        store: store.clone(),
        link: link.clone(),
        directory: dir.clone(),
        endpoints: Arc::new(FakeEndpoints::default()),
        answerers: Vec::new(),
        blobs: Arc::new(agentchat_ports::NoBlobStore),
        vault: Arc::new(agentchat_testkit::MemVault::new()),
    };
    let engine = Engine::new(parts, DaemonConfig::default(), identity);
    (engine, clock, counts, link, dir, store)
}

#[tokio::test]
async fn on_reconnect_skips_rest_burst_when_state_rev_matches_and_syncs_when_rev_changes() {
    let (engine, clock, counts, link, _dir, _store) = build_spy_engine(101, 42);

    // Initial startup sync populates last_synced_state_rev = Some(42), uses /api/v1/me (not directory),
    // and publishes presence via WS (not HTTP PUT).
    engine.reconcile_on_start().await;
    assert_eq!(counts.me.load(Ordering::SeqCst), 1);
    assert_eq!(
        counts.find_participants.load(Ordering::SeqCst),
        0,
        "refresh_own_identity_cache must use GET /api/v1/me instead of downloading full directory"
    );
    assert_eq!(counts.publish_presence_ws.load(Ordering::SeqCst), 1);
    assert_eq!(counts.publish_presence_http.load(Ordering::SeqCst), 0);

    // Reset counters and advance clock 10 minutes (not a brief reconnect), keeping state_rev == 42.
    counts.server_info.store(0, Ordering::SeqCst);
    counts.list_sessions.store(0, Ordering::SeqCst);
    counts.setting_requests.store(0, Ordering::SeqCst);
    counts.fetch_all_presence.store(0, Ordering::SeqCst);
    counts.publish_presence_ws.store(0, Ordering::SeqCst);
    clock.advance_ms(10 * 60 * 1_000);

    engine.handle_reconnect().await;
    assert_eq!(
        counts.server_info.load(Ordering::SeqCst),
        0,
        "matching Ready.state_rev must skip server_info REST call"
    );
    assert_eq!(
        counts.list_sessions.load(Ordering::SeqCst),
        0,
        "matching Ready.state_rev must skip list_sessions REST call"
    );
    assert_eq!(
        counts.setting_requests.load(Ordering::SeqCst),
        0,
        "matching Ready.state_rev must skip setting_requests REST call"
    );
    assert_eq!(
        counts.publish_presence_ws.load(Ordering::SeqCst),
        0,
        "unchanged local presence must not re-send on matching-rev reconnect"
    );

    // Drive real liveness transitions through `run_background_every`: Online -> Offline ->
    // advance 120 s (simulating laptop wake from sleep) -> Online with matching state_rev == 42.
    // REST burst MUST stay skipped while WS presence MUST re-publish once to revive `presence_at`
    // past the 90 s `PRESENCE_WINDOW_MS` (SV-53).
    let shutdown = tokio_util::sync::CancellationToken::new();
    let bg = tokio::spawn(
        engine
            .clone()
            .run_background_every(shutdown.clone(), std::time::Duration::from_secs(3600)),
    );
    tokio::task::yield_now().await;
    let _ = link.liveness_tx.send(Reachability::Online);
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let _ = link.liveness_tx.send(Reachability::Offline);
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    clock.advance_ms(120_000);
    counts.server_info.store(0, Ordering::SeqCst);
    counts.list_sessions.store(0, Ordering::SeqCst);
    counts.setting_requests.store(0, Ordering::SeqCst);
    counts.publish_presence_ws.store(0, Ordering::SeqCst);
    counts.publish_presence_http.store(0, Ordering::SeqCst);
    let _ = link.liveness_tx.send(Reachability::Online);
    for _ in 0..50 {
        if counts.publish_presence_ws.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    shutdown.cancel();
    let _ = bg.await;
    assert_eq!(counts.server_info.load(Ordering::SeqCst), 0);
    assert_eq!(counts.list_sessions.load(Ordering::SeqCst), 0);
    assert_eq!(counts.setting_requests.load(Ordering::SeqCst), 0);
    assert_eq!(
        counts.publish_presence_ws.load(Ordering::SeqCst),
        1,
        "long offline (>=60s) reconnect must re-publish WS presence to revive expired presence_at"
    );
    assert_eq!(counts.publish_presence_http.load(Ordering::SeqCst), 0);

    // Now server advertises a new state_rev = 99 -> reconnect MUST run full REST sync!
    link.state_rev.store(99, Ordering::SeqCst);
    engine.handle_reconnect().await;
    assert_eq!(counts.server_info.load(Ordering::SeqCst), 1);
    assert_eq!(counts.list_sessions.load(Ordering::SeqCst), 1);
    assert_eq!(counts.setting_requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn change_notice_routing_uses_narrow_handlers_and_single_unfiltered_presence_and_activity_batch()
 {
    let (engine, _clock, counts, _link, _dir, store) = build_spy_engine(102, 7);
    // Add two pinned peers with active received shares so presence sync has 2 peers.
    for idx in [10u8, 11u8] {
        let peer = DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(support::T0, [idx; 10]),
            device: DeviceId::from_timestamp_and_random(support::T0, [idx + 20; 10]),
        };
        let ids = IdGen::new(
            Arc::new(FakeClock::new(support::T0)),
            Arc::new(SeededEntropy::new(u64::from(idx))),
        );
        let peer_ident = LocalIdentity::generate(peer.clone(), "Peer", &ids);
        store
            .put_pinned_device(&agentchat_ports::PinnedPeerDevice {
                addr: peer.clone(),
                keys: peer_ident.public_keys(),
                trust: TrustLevel::VerifiedByLink,
                display_name: "Peer".into(),
                revoked: false,
            })
            .await
            .unwrap();
        store
            .put_received_share(&agentchat_ports::ReceivedShareRecord {
                share: ShareId::from_timestamp_and_random(support::T0, [idx; 10]),
                grant: GrantId::from_timestamp_and_random(support::T0, [idx + 40; 10]),
                session: SharedSessionId::from_timestamp_and_random(support::T0, [idx + 60; 10]),
                owner: peer,
                owner_display: "Peer".into(),
                title: "demo".into(),
                created_at: Timestamp(support::T0),
                peer_device_name: "pc".into(),
                local_endpoint: None,
            })
            .await
            .unwrap();
    }

    // "setting_requests" -> ONLY fetch_setting_requests, NOT list_sessions.
    engine.handle_change_notice("setting_requests").await;
    assert_eq!(counts.setting_requests.load(Ordering::SeqCst), 1);
    assert_eq!(counts.list_sessions.load(Ordering::SeqCst), 0);

    // "sessions" -> ONLY sync_server_sessions, NOT setting_requests.
    engine.handle_change_notice("sessions").await;
    assert_eq!(counts.list_sessions.load(Ordering::SeqCst), 1);
    assert_eq!(counts.setting_requests.load(Ordering::SeqCst), 1);

    // "presence" -> ONE unfiltered fetch_all_presence for both peers (0 per-participant calls!).
    engine.handle_change_notice("presence").await;
    assert_eq!(counts.fetch_all_presence.load(Ordering::SeqCst), 1);
    assert_eq!(counts.fetch_presence.load(Ordering::SeqCst), 0);

    // "directory" -> calls /api/v1/me, NOT full find_participants("").
    engine.handle_change_notice("directory").await;
    assert_eq!(counts.me.load(Ordering::SeqCst), 1);
    assert_eq!(counts.find_participants.load(Ordering::SeqCst), 0);

    // Activity flush when empty does ZERO HTTP calls.
    engine.flush_activity_meta().await;
    assert_eq!(counts.activity_batch.load(Ordering::SeqCst), 0);
    assert_eq!(counts.activity_single.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn owner_sends_rate_limited_grant_revoked_on_revoked_session_connect_and_silences_grantee() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let bob = w.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    // `share_between` already completes bidirectional SessionConnect pairing.
    assert!(
        alice
            .store
            .list_received_shares()
            .await
            .unwrap()
            .iter()
            .any(|r| r.grant == share.grant),
        "initial pairing must succeed"
    );

    // Simulate local-only revocation on Alice (e.g. Alice revoked grant locally while Bob missed
    // the original GrantRevoked envelope, leaving Bob holding a stale ReceivedShareRecord).
    alice.store.revoke_grant(&share.grant).await.unwrap();

    // Bob still has the received share locally; when Bob sends another SessionConnect to Alice,
    // Alice rejects it AND replies with Control::GrantRevoked, which silences Bob!
    let bob_rec = bob
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.grant == share.grant)
        .expect("bob still holds stale received share");
    let connect_body = EnvelopeBody {
        thread: agentchat_protocol::ThreadId::from_timestamp_and_random(support::T0, [9; 10]),
        task: agentchat_protocol::TaskId::from_timestamp_and_random(support::T0, [8; 10]),
        seq: 0,
        hops: 0,
        target: Some(bob_rec.session.clone()),
        binding_generation: 0,
        kind: BodyKind::Control(Control::SessionConnect {
            share: bob_rec.share.clone(),
            grant: share.grant.clone(),
            grantee_session: SharedSessionId::from_timestamp_and_random(support::T0, [7; 10]),
            grantee_device_name: "bob-pc".into(),
            grantee_session_title: "bob-chat".into(),
            grantee_runs_in: "Claude Code".into(),
            proof: B64(vec![0u8; 32]),
            caps: vec!["room_v1".into()],
            passive_wake: false,
        }),
    };
    let sealed = seal_for_test(&bob, &alice, &share.grant, &connect_body, w.clock.now());
    let env_id = serde_json::from_slice::<EnvelopeHeader>(sealed.hdr.as_bytes())
        .unwrap()
        .id;
    let incoming = Incoming {
        envelope: sealed,
        ack: AckToken {
            link: LinkKind::Relay,
            cursor: 901,
            envelope_id: env_id,
        },
        received_via: LinkKind::Relay,
    };
    let outcome = alice.engine.handle_incoming(incoming).await;
    assert_eq!(
        outcome,
        agentchat_engine::pipeline::inbound::InboundOutcome::Dropped("session connect rejected")
    );

    // Bob's background loop receives Alice's Control::GrantRevoked and deletes the stale share!
    let mut silenced = false;
    for _ in 0..400 {
        if bob
            .store
            .list_received_shares()
            .await
            .unwrap()
            .into_iter()
            .all(|r| r.grant != share.grant)
        {
            silenced = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(
        silenced,
        "owner Control::GrantRevoked reply must silence the grantee and remove the stale share"
    );

    // Verify rate limit: a second revoked SessionConnect within 6 hours does NOT send a second
    // Control::GrantRevoked reply!
    let before_outbox = alice.store.outbox_due(w.clock.now()).await.unwrap().len();
    let sealed2 = seal_for_test(
        &bob,
        &alice,
        &share.grant,
        &connect_body,
        w.clock.now().saturating_add_secs(10),
    );
    let env_id2 = serde_json::from_slice::<EnvelopeHeader>(sealed2.hdr.as_bytes())
        .unwrap()
        .id;
    let _ = alice
        .engine
        .handle_incoming(Incoming {
            envelope: sealed2,
            ack: AckToken {
                link: LinkKind::Relay,
                cursor: 902,
                envelope_id: env_id2,
            },
            received_via: LinkKind::Relay,
        })
        .await;
    let after_outbox = alice.store.outbox_due(w.clock.now()).await.unwrap().len();
    assert_eq!(
        before_outbox, after_outbox,
        "second revoked SessionConnect within 6 h must be rate-limited"
    );
}

#[tokio::test]
async fn grantee_probe_ledger_backs_off_and_retires_dead_grant_after_5_strikes() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let bob = w.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    assert!(
        alice
            .store
            .list_received_shares()
            .await
            .unwrap()
            .iter()
            .any(|r| r.grant == share.grant)
    );
    // Server says Bob has NO active grants (grant was revoked on server while Bob was offline).
    w.team
        .lock()
        .active_device_grants
        .get_or_insert_with(Default::default)
        .insert(bob.engine.me().device.clone(), Vec::new());

    // Stop Alice's background loop so no Receipt/PeerCaps ever comes back for stale_grant.
    alice.bg.cancel();
    let stale_grant = GrantId::from_timestamp_and_random(support::T0, [0xAA; 10]);
    let stale_share = ShareId::from_timestamp_and_random(support::T0, [0xBB; 10]);
    let stale_session = SharedSessionId::from_timestamp_and_random(support::T0, [0xCC; 10]);
    let bob_local_session = SharedSessionId::from_timestamp_and_random(support::T0, [0xDD; 10]);
    bob.store
        .put_shared_session(&agentchat_ports::SharedSessionRecord {
            id: bob_local_session.clone(),
            endpoint: bob.endpoint.clone(),
            title: "bob-stale".into(),
            runs_in: "Claude Code".into(),
            mode: AnsweringMode::LiveReadOnly,
            action_policy: None,
            is_grantee: true,
            binding_generation: 1,
            shared_paths: Vec::new(),
            repo_root: None,
            stopped: false,
        })
        .await
        .unwrap();
    bob.store
        .put_grant(&agentchat_policy::GrantSnapshot {
            id: stale_grant.clone(),
            session: bob_local_session,
            grantee_devices: vec![alice.engine.me()],
            mode: AnsweringMode::LiveReadOnly,
            action_policy: None,
            intents: std::collections::BTreeSet::from([agentchat_protocol::Intent::Ask]),
            muted: false,
            revoked: false,
            expires_at: Some(w.clock.now().saturating_add_secs(86_400 * 30)),
        })
        .await
        .unwrap();
    bob.store
        .put_received_share(&agentchat_ports::ReceivedShareRecord {
            share: stale_share,
            grant: stale_grant.clone(),
            session: stale_session,
            owner: alice.engine.me(),
            owner_display: "Alice".into(),
            title: "old-session".into(),
            created_at: w.clock.now(),
            peer_device_name: "alice-pc".into(),
            local_endpoint: Some(bob.endpoint.clone()),
        })
        .await
        .unwrap();

    // Attempt 1 (t=0): sends once, schedules next at +5m.
    bob.engine.handle_reconnect().await;
    // Rapid reconnect 10s later: MUST be suppressed by 5m backoff!
    w.clock.advance_ms(10_000);
    bob.engine.handle_reconnect().await;
    assert!(
        bob.store
            .list_received_shares()
            .await
            .unwrap()
            .iter()
            .any(|r| r.grant == stale_grant),
        "still retrying before 5 strikes"
    );

    // Advance past 5m (attempt 2), 30m (attempt 3), 2h (attempt 4), 24h (attempt 5),
    // then next reconnect hits 5-strike cap -> reconciles GET /api/v1/grants -> retires stale_grant!
    for step_s in [5 * 60 + 1, 30 * 60 + 1, 2 * 3_600 + 1, 24 * 3_600 + 1, 1] {
        w.clock.advance_ms(step_s * 1_000);
        bob.engine.handle_reconnect().await;
    }

    assert!(
        bob.store
            .list_received_shares()
            .await
            .unwrap()
            .iter()
            .all(|r| r.grant != stale_grant),
        "after 5 unanswered reconnect probes, stale grant absent from GET /api/v1/grants must be locally retired"
    );
}

fn seal_for_test(
    from: &support::Node,
    to: &support::Node,
    grant: &GrantId,
    body: &EnvelopeBody,
    now: Timestamp,
) -> SealedEnvelope {
    let envelope_id =
        agentchat_protocol::EnvelopeId::from_timestamp_and_random(now.as_millis(), [0x42; 10]);
    let limits = agentchat_policy::Limits::default();
    let scanner = agentchat_scanner::Scanner::with_default_rules(
        &[],
        agentchat_scanner::PathPolicy::default(),
        [0u8; 16],
    )
    .unwrap();
    let cleared = match agentchat_policy::evaluate_outbound(
        body.clone(),
        &agentchat_policy::OutboundContext {
            envelope_id: envelope_id.clone(),
            now,
            limits: &limits,
            tainted_turn_active: false,
            allow_redacted_low: true,
        },
        &scanner,
    ) {
        agentchat_policy::OutboundVerdict::Send(c)
        | agentchat_policy::OutboundVerdict::SendRedacted { message: c, .. } => c,
        other => panic!("unexpected outbound verdict: {other:?}"),
    };
    let to_keys = to.engine.public_keys();
    let header = EnvelopeHeader {
        v: agentchat_protocol::PROTOCOL_VERSION,
        id: envelope_id,
        from: from.engine.me(),
        to: to.engine.me(),
        to_kem_key: to_keys.kem_key_id.clone(),
        grant: grant.clone(),
        sent_at: now,
        ttl_s: 3_600,
        suite: to_keys.suite,
    };
    let entropy = SeededEntropy::new(777);
    let mut rng = agentchat_engine::rng::EntropyRng(&entropy);
    let sender_keys = from.engine.keys_snapshot();
    let plaintext = serde_json::to_vec(&cleared.get().body).unwrap();
    agentchat_crypto::seal_envelope(&header, &plaintext, &sender_keys, &to_keys, &mut rng).unwrap()
}

#[tokio::test]
async fn device_keys_cache_avoids_redundant_directory_calls_during_session_connect() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let bob = w.node("Bob").await;

    // `share_between` runs ShareRedeem (1 directory lookup to pin Bob) + SessionConnect.
    // On SessionConnect, owner_accept_session_connect takes the pin.keys fast path with ZERO
    // extra directory.devices() calls!
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    assert!(
        alice
            .store
            .list_received_shares()
            .await
            .unwrap()
            .iter()
            .any(|r| r.grant == share.grant)
    );

    // Send a second SessionConnect re-announce from Bob -> Alice verifies against pin.keys with
    // ZERO directory.devices() calls!
    w.team.lock().devices_calls = 0;
    bob.engine
        .upgrade_unpaired_shares(&bob.endpoint, None)
        .await;
    alice.engine.handle_change_notice("devices").await;
    assert_eq!(
        w.team.lock().devices_calls,
        0,
        "owner_accept_session_connect must verify pin.keys fast path with zero directory.devices() calls"
    );
}
