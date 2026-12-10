//! HybridRouter + OutboxPump integration tests over testkit `SimNet` and scripted links.

#![cfg(test)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_connector_api::BoxStream;
use agentchat_policy::{
    Cleared, Limits, OutboundContext, OutboundMessage, OutboundVerdict, evaluate_outbound,
};
use agentchat_ports::{
    AckToken, Clock as _, Disposition, Incoming, Link, LinkError, LinkKind, OutboxState,
    Reachability, Store,
};
use agentchat_protocol::{
    B64, BodyKind, CipherSuite, DeviceAddr, DeviceId, EnvelopeBody, EnvelopeHeader, EnvelopeId,
    GrantId, Intent, KemKeyId, ParticipantId, ReasonCode, Request, SealedEnvelope, TaskId,
    ThreadId, Timestamp,
};
use agentchat_scanner::{PathPolicy, Scanner};
use agentchat_testkit::{FakeClock, InMemoryStore, SeededEntropy, SimNet};
use agentchat_transport::{HybridRouter, OutboxPump, RetryPolicy, RouterConfig};
use futures_util::{StreamExt as _, stream};

const NOW: u64 = 1_765_000_000_000;

fn addr(seed: u8) -> DeviceAddr {
    DeviceAddr {
        participant: ParticipantId::from_timestamp_and_random(NOW, [seed; 10]),
        device: DeviceId::from_timestamp_and_random(NOW, [seed.wrapping_add(80); 10]),
    }
}

fn env_id(seed: u8) -> EnvelopeId {
    EnvelopeId::from_timestamp_and_random(NOW, [seed; 10])
}

fn envelope(id: &EnvelopeId, from: &DeviceAddr, to: &DeviceAddr) -> SealedEnvelope {
    let header = EnvelopeHeader {
        v: 1,
        id: id.clone(),
        from: from.clone(),
        to: to.clone(),
        to_kem_key: KemKeyId::from_timestamp_and_random(NOW, [9; 10]),
        grant: GrantId::from_timestamp_and_random(NOW, [8; 10]),
        sent_at: Timestamp(NOW),
        ttl_s: 600,
        suite: CipherSuite::X25519ChaCha20,
    };
    SealedEnvelope {
        hdr: B64(serde_json::to_vec(&header).unwrap()),
        enc: B64(vec![1; 32]),
        ct: B64(vec![2; 48]),
        sig: B64(vec![3; 64]),
    }
}

fn cleared(id: &EnvelopeId) -> Cleared<OutboundMessage> {
    let scanner = Scanner::with_default_rules(&[], PathPolicy::default(), [0; 16]).unwrap();
    let limits = Limits::default();
    let ctx = OutboundContext {
        envelope_id: id.clone(),
        now: Timestamp(NOW),
        limits: &limits,
        tainted_turn_active: false,
        allow_redacted_low: false,
    };
    let body = EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(NOW, [1; 10]),
        task: TaskId::from_timestamp_and_random(NOW, [2; 10]),
        seq: 1,
        hops: 0,
        target: None,
        binding_generation: 0,
        kind: BodyKind::Request(Request {
            intent: Intent::Ask,
            text: "which field?".into(),
            refs: Vec::new(),
            turn_budget: None,
        }),
    };
    match evaluate_outbound(body, &ctx, &scanner) {
        OutboundVerdict::Send(m) => m,
        other => panic!("{other:?}"),
    }
}

#[derive(Clone, Copy, Debug)]
enum Behaviour {
    Hang,
    Fail,
    Reject,
    Deliver(Disposition),
}

/// Scripted link recording every send and ack.
struct ScriptedLink {
    kind: LinkKind,
    reach: Reachability,
    behaviour: Mutex<Behaviour>,
    sends: AtomicUsize,
    acks: Mutex<Vec<AckToken>>,
}

impl ScriptedLink {
    fn new(kind: LinkKind, reach: Reachability, behaviour: Behaviour) -> Arc<Self> {
        Arc::new(Self {
            kind,
            reach,
            behaviour: Mutex::new(behaviour),
            sends: AtomicUsize::new(0),
            acks: Mutex::new(Vec::new()),
        })
    }

    fn set(&self, behaviour: Behaviour) {
        *self.behaviour.lock().unwrap() = behaviour;
    }

    fn sends(&self) -> usize {
        self.sends.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl Link for ScriptedLink {
    fn kind(&self) -> LinkKind {
        self.kind
    }

    async fn reachability(&self, _peer: &DeviceAddr) -> Reachability {
        self.reach
    }

    async fn send(
        &self,
        _to: &DeviceAddr,
        _env: &SealedEnvelope,
    ) -> Result<Disposition, LinkError> {
        self.sends.fetch_add(1, Ordering::SeqCst);
        let behaviour = *self.behaviour.lock().unwrap();
        match behaviour {
            Behaviour::Hang => std::future::pending().await,
            Behaviour::Fail => Err(LinkError::Unreachable("scripted".into())),
            Behaviour::Reject => Err(LinkError::Rejected(ReasonCode::NotAuthorized)),
            Behaviour::Deliver(d) => Ok(d),
        }
    }

    fn incoming(&self) -> BoxStream<'static, Incoming> {
        Box::pin(stream::empty())
    }

    async fn ack(&self, token: AckToken) -> Result<(), LinkError> {
        self.acks.lock().unwrap().push(token);
        Ok(())
    }

    async fn update_peer_candidates(
        &self,
        _peer: &DeviceAddr,
        _key: Option<&[u8]>,
        _candidates: &[String],
    ) -> Result<(), LinkError> {
        Ok(())
    }
}

fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new(NOW))
}

#[tokio::test]
async fn default_budget_is_1500ms() {
    assert_eq!(RouterConfig::default().direct_connect_timeout_ms, 1_500);
}

#[tokio::test]
async fn direct_lan_success_skips_relay() {
    let net = SimNet::new();
    let (alice, bob) = (addr(1), addr(2));
    let direct = Arc::new(net.attach(alice.clone(), LinkKind::Direct));
    let relay = ScriptedLink::new(
        LinkKind::Relay,
        Reachability::Online,
        Behaviour::Deliver(Disposition::DeliveredLive),
    );
    let bob_direct = net.attach(bob.clone(), LinkKind::Direct);
    let router = HybridRouter::new(
        Some(direct),
        relay.clone(),
        RouterConfig::default(),
        clock(),
    );

    let env = envelope(&env_id(10), &alice, &bob);
    let delivery = router.deliver(&bob, &env).await.unwrap();
    assert_eq!(delivery.via, LinkKind::Direct);
    assert_eq!(delivery.disposition, Disposition::DeliveredLive);
    assert_eq!(relay.sends(), 0);
    let got = bob_direct.incoming().next().await.unwrap();
    assert_eq!(got.envelope, env);
    assert_eq!(router.reachability(&bob).await, Reachability::Online);
}

#[tokio::test]
async fn direct_timeout_fails_over_to_relay_within_budget() {
    let (alice, bob) = (addr(3), addr(4));
    let direct = ScriptedLink::new(LinkKind::Direct, Reachability::Online, Behaviour::Hang);
    let relay = ScriptedLink::new(
        LinkKind::Relay,
        Reachability::Online,
        Behaviour::Deliver(Disposition::QueuedOffline),
    );
    let router = HybridRouter::new(
        Some(direct.clone()),
        relay.clone(),
        RouterConfig {
            direct_connect_timeout_ms: 40,
        },
        clock(),
    );
    let started = tokio::time::Instant::now();
    let delivery = router
        .deliver(&bob, &envelope(&env_id(11), &alice, &bob))
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(delivery.via, LinkKind::Relay);
    assert_eq!(delivery.disposition, Disposition::QueuedOffline);
    assert_eq!((direct.sends(), relay.sends()), (1, 1));
    assert!(elapsed >= Duration::from_millis(40), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(1_000), "{elapsed:?}");
}

#[tokio::test]
async fn direct_error_fails_over_instantly_and_offline_direct_is_skipped() {
    let (alice, bob) = (addr(5), addr(6));
    // Instant failover: direct errors (AP isolation) → relay without waiting the budget.
    let direct = ScriptedLink::new(LinkKind::Direct, Reachability::Online, Behaviour::Fail);
    let relay = ScriptedLink::new(
        LinkKind::Relay,
        Reachability::Online,
        Behaviour::Deliver(Disposition::DeliveredLive),
    );
    let router = HybridRouter::new(
        Some(direct.clone()),
        relay.clone(),
        RouterConfig::default(),
        clock(),
    );
    let started = tokio::time::Instant::now();
    let delivery = router
        .deliver(&bob, &envelope(&env_id(12), &alice, &bob))
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(delivery.via, LinkKind::Relay);
    assert_eq!((direct.sends(), relay.sends()), (1, 1));

    // No fresh candidates (remote office): direct is not even attempted.
    let offline = ScriptedLink::new(LinkKind::Direct, Reachability::Offline, Behaviour::Hang);
    let router = HybridRouter::new(
        Some(offline.clone()),
        relay.clone(),
        RouterConfig::default(),
        clock(),
    );
    let delivery = router
        .deliver(&bob, &envelope(&env_id(13), &alice, &bob))
        .await
        .unwrap();
    assert_eq!(delivery.via, LinkKind::Relay);
    assert_eq!(offline.sends(), 0);

    // Relay-only router (direct disabled, e.g. Windows default).
    let router = HybridRouter::new(None, relay.clone(), RouterConfig::default(), clock());
    assert_eq!(
        router
            .send(&bob, &envelope(&env_id(14), &alice, &bob))
            .await
            .unwrap(),
        Disposition::DeliveredLive
    );

    // Relay failure after direct failure surfaces the relay error.
    relay.set(Behaviour::Fail);
    let router = HybridRouter::new(Some(direct), relay, RouterConfig::default(), clock());
    assert!(matches!(
        router
            .deliver(&bob, &envelope(&env_id(15), &alice, &bob))
            .await,
        Err(LinkError::Unreachable(_))
    ));
}

#[tokio::test]
async fn duplicate_delivery_across_links_surfaces_once_and_acks_every_copy() {
    // SimNet keeps one inbox per address, so model the LAN and the relay as separate nets.
    let (alice, bob) = (addr(7), addr(8));
    let lan = SimNet::new();
    let wan = SimNet::new();
    let a_lan = lan.attach(alice.clone(), LinkKind::Direct);
    let a_wan = wan.attach(alice.clone(), LinkKind::Relay);
    let bob_router = HybridRouter::new(
        Some(Arc::new(lan.attach(bob.clone(), LinkKind::Direct))),
        Arc::new(wan.attach(bob.clone(), LinkKind::Relay)),
        RouterConfig::default(),
        clock(),
    );
    let mut inbox = bob_router.incoming();

    // Direct delivered late (after the sender already failed over): identical envelope twice.
    let env = envelope(&env_id(20), &alice, &bob);
    a_lan.send(&bob, &env).await.unwrap();
    a_wan.send(&bob, &env).await.unwrap();
    let first = inbox.next().await.unwrap();
    assert_eq!(first.envelope, env);
    // The parked duplicate is not surfaced.
    assert!(
        tokio::time::timeout(Duration::from_millis(50), inbox.next())
            .await
            .is_err()
    );
    assert!(lan.acked_tokens().is_empty() && wan.acked_tokens().is_empty());

    // Daemon ACKs after inbox_accept → BOTH copies are acked (relay deletes its mailbox row).
    bob_router.ack(first.ack.clone()).await.unwrap();
    let acked: Vec<AckToken> = lan
        .acked_tokens()
        .into_iter()
        .chain(wan.acked_tokens())
        .collect();
    assert_eq!(acked.len(), 2);
    assert!(acked.iter().all(|t| t.envelope_id == env_id(20)));
    assert!(acked.iter().any(|t| t.link == LinkKind::Direct));
    assert!(acked.iter().any(|t| t.link == LinkKind::Relay));

    // A late relay re-delivery (e.g. after reconnect) is acked immediately, never surfaced.
    a_wan.send(&bob, &env).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), inbox.next())
            .await
            .is_err()
    );
    assert_eq!(wan.acked_tokens().len(), 2);

    // A different envelope still flows.
    let other = envelope(&env_id(21), &alice, &bob);
    a_wan.send(&bob, &other).await.unwrap();
    assert_eq!(inbox.next().await.unwrap().envelope, other);
}

#[tokio::test]
async fn outbox_pump_sends_retries_with_jitter_and_fails_on_rejection() {
    let (alice, bob) = (addr(30), addr(31));
    let store = Arc::new(InMemoryStore::new());
    let clock = clock();
    let direct = ScriptedLink::new(LinkKind::Direct, Reachability::Online, Behaviour::Fail);
    let relay = ScriptedLink::new(LinkKind::Relay, Reachability::Online, Behaviour::Fail);
    let router = Arc::new(HybridRouter::new(
        Some(direct.clone()),
        relay.clone(),
        RouterConfig::default(),
        clock.clone(),
    ));
    let policy = RetryPolicy {
        base_ms: 1_000,
        max_ms: 60_000,
        poll_interval_ms: 10,
    };
    let pump = OutboxPump::new(
        store.clone(),
        router,
        clock.clone(),
        Arc::new(SeededEntropy::new(7)),
        policy,
    );

    let a = env_id(40);
    let b = env_id(41);
    let now = Timestamp(NOW);
    store
        .outbox_reserve(
            cleared(&a),
            &bob,
            &envelope(&a, &alice, &bob),
            now,
            now.saturating_add_secs(600),
        )
        .await
        .unwrap();
    store
        .outbox_reserve(
            cleared(&b),
            &bob,
            &envelope(&b, &alice, &bob),
            now,
            now.saturating_add_secs(600),
        )
        .await
        .unwrap();

    // Pass 1: both links down → both retry later, attempts = 1, state stays Reserved.
    let report = pump.run_once().await.unwrap();
    assert_eq!(report.retrying.len(), 2);
    assert!(store.outbox_due(clock.now()).await.unwrap().is_empty());
    clock.advance_ms(1_000);
    let due = store.outbox_due(clock.now()).await.unwrap();
    assert_eq!(
        due.len(),
        2,
        "retry must be scheduled within [base/2, base]"
    );
    assert!(
        due.iter()
            .all(|r| r.attempts == 1 && r.state == OutboxState::Reserved)
    );

    // Pass 2: relay recovers → Sent via relay (awaiting receipt), backoff doubles.
    relay.set(Behaviour::Deliver(Disposition::QueuedOffline));
    let report = pump.run_once().await.unwrap();
    assert_eq!(report.delivered.len(), 2);
    assert!(
        report
            .delivered
            .iter()
            .all(|(_, via, d)| *via == LinkKind::Relay && *d == Disposition::QueuedOffline)
    );
    clock.advance_ms(999);
    assert!(store.outbox_due(clock.now()).await.unwrap().is_empty());
    clock.advance_ms(1_001);
    let due = store.outbox_due(clock.now()).await.unwrap();
    assert!(
        due.iter()
            .all(|r| r.state == OutboxState::Sent && r.attempts == 2)
    );

    // Receipt for `a` arrives (engine marks Acknowledged); `b` is rejected permanently.
    store
        .outbox_set(&a, OutboxState::Acknowledged, 2, clock.now())
        .await
        .unwrap();
    relay.set(Behaviour::Reject);
    let report = pump.run_once().await.unwrap();
    assert_eq!(report.failed, vec![b.clone()]);
    clock.advance_ms(3_600_000);
    assert!(store.outbox_due(clock.now()).await.unwrap().is_empty());
}

#[tokio::test]
async fn outbox_pump_run_loop_wakes_and_shuts_down() {
    let (alice, bob) = (addr(50), addr(51));
    let store = Arc::new(InMemoryStore::new());
    let clock = clock();
    let relay = ScriptedLink::new(
        LinkKind::Relay,
        Reachability::Online,
        Behaviour::Deliver(Disposition::DeliveredLive),
    );
    let router = Arc::new(HybridRouter::new(
        None,
        relay.clone(),
        RouterConfig::default(),
        clock.clone(),
    ));
    let pump = Arc::new(OutboxPump::new(
        store.clone(),
        router,
        clock.clone(),
        Arc::new(SeededEntropy::new(1)),
        RetryPolicy {
            poll_interval_ms: 60_000,
            ..RetryPolicy::default()
        },
    ));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let runner = {
        let pump = Arc::clone(&pump);
        tokio::spawn(async move {
            pump.run(async {
                let _ = stop_rx.await;
            })
            .await;
        })
    };
    tokio::task::yield_now().await;
    let id = env_id(60);
    let now = clock.now();
    store
        .outbox_reserve(
            cleared(&id),
            &bob,
            &envelope(&id, &alice, &bob),
            now,
            now.saturating_add_secs(60),
        )
        .await
        .unwrap();
    pump.wake();
    for _ in 0..50 {
        if relay.sends() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(relay.sends(), 1);
    stop_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_millis(500), runner)
        .await
        .unwrap()
        .unwrap();
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if matches!(
            name.as_ref(),
            "target" | ".git" | "node_modules" | "xtask" | "tests"
        ) {
            continue;
        }
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Strips a trailing `#[cfg(test)] mod tests` block (mirrors `xtask arch-check`).
fn production_part(src: &str) -> &str {
    src.find("#[cfg(test)]").map_or(src, |i| &src[..i])
}

#[test]
fn link_send_is_called_from_exactly_one_site_in_router_rs() {
    let root = workspace_root();
    let router_rs = root.join("crates/transport/src/router.rs");
    let router_src = std::fs::read_to_string(&router_rs).unwrap();
    assert_eq!(
        production_part(&router_src).matches("Link::send(").count(),
        1,
        "router.rs must hold exactly one `Link::send(` call"
    );
    let mut files = Vec::new();
    for top in ["crates", "apps", "connectors"] {
        rust_sources(&root.join(top), &mut files);
    }
    assert!(files.len() > 10);
    for file in files {
        if file.canonicalize().unwrap() == router_rs.canonicalize().unwrap() {
            continue;
        }
        let src = std::fs::read_to_string(&file).unwrap();
        assert!(
            !production_part(&src).contains("Link::send("),
            "`Link::send(` found outside router.rs in {}",
            file.display()
        );
    }
    // The pump in this crate goes through `HybridRouter::deliver`, never a link directly.
    let pump_src = std::fs::read_to_string(root.join("crates/transport/src/pump.rs")).unwrap();
    assert!(production_part(&pump_src).contains("router.deliver("));
    assert!(!production_part(&pump_src).contains(".send("));
}

#[tokio::test]
async fn nack_releases_pending_dedup_entry_for_immediate_redelivery() {
    let (alice, bob) = (addr(21), addr(22));
    let wan = SimNet::new();
    let a_wan = wan.attach(alice.clone(), LinkKind::Relay);
    let bob_router = HybridRouter::new(
        None,
        Arc::new(wan.attach(bob.clone(), LinkKind::Relay)),
        RouterConfig::default(),
        clock(),
    );
    let mut inbox = bob_router.incoming();
    let env = envelope(&env_id(77), &alice, &bob);
    a_wan.send(&bob, &env).await.unwrap();
    let first = inbox.next().await.unwrap();

    // Nacking must remove the pending dedup marker so a redelivery surfaces right away.
    bob_router.nack(first.ack.clone()).await.unwrap();
    assert_eq!(wan.nacked_tokens().len(), 1);

    a_wan.send(&bob, &env).await.unwrap();
    let redelivered = tokio::time::timeout(Duration::from_secs(1), inbox.next())
        .await
        .expect("redelivery must not be suppressed after nack")
        .unwrap();
    assert_eq!(redelivered.envelope, env);
    bob_router.ack(redelivered.ack).await.unwrap();
}
