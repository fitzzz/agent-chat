//! End-to-end tests for OWN-PROVENANCE-001:
//! - Law L8 local own-computer confirmation (safety-number verification, forget/downgrade on
//!   already-queued inbox items, MCP/Hook refusal, unconfirmed same-account device fails closed
//!   to `PeerOrigin::Peer` with `unconfirmed device <name>` label).
//! - Zero-server same-PC loopback (`PeerOrigin::ThisComputer`) with 3 local endpoints (A/B/C):
//!   transparent `connect_share`, endpoint-scoped `find_peer_for`, pre-seal two-`TaskId` bridge,
//!   single turn-budget charge, route-keyed `Cooling` isolation (`A -> B -> C` blocked while
//!   `B -> A` allowed), wire self-spoof drop, G12 tripwire enforcement, symmetric `close_session`.
//! - Fitz's `reply`-lifecycle & `ActionHold` fixes (zero premature reply while `ActionHold` is
//!   pending, `ActionHold` survives `ShadowExpired`, late `reply` clears `HoldReason::NoAnswer`,
//!   second `reply` rejected, zero em dashes in hook reasons).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use agentchat_crypto::safety_number;
use agentchat_engine::live::{ACTION_DECLINED_REASON, ACTION_WAIT_REASON, REPLY_FIRST_REASON};
use agentchat_engine::pipeline::inbound::InboundOutcome;
use agentchat_engine::{
    Caller, ChangeOrigin, ConnId, DaemonConfig, DaemonParts, Engine, EngineError, LocalIdentity,
    RepoAccess,
    rng::{EntropyRng, IdGen},
};
use agentchat_ipc_contract::{
    AckParams, AskParams, ClientKind, CloseParams, HookEventParams, InboxParams, ReplyParams,
    ShareSessionParams, TicketStatusParams,
};
use agentchat_policy::confine::ConfinePhase;
use agentchat_policy::{HoldReason, InboxItemKind, OwnerDecision, PeerOrigin};
use agentchat_ports::{
    AckToken, AnswerError, Disposition, EndpointId, EndpointSummary, GrepMatch, Incoming, Link,
    LinkError, LinkKind, RepoFile, RepoReader,
};
use agentchat_protocol::{
    ActionPolicy, AnsweringMode, BodyKind, CipherSuite, DeviceAddr, EnvelopeBody, EnvelopeHeader,
    GrantId, Intent, PROTOCOL_VERSION, ParticipantId, Request, SealedEnvelope, TaskState,
    Timestamp,
};
use agentchat_testkit::{
    FakeClock, FakeEndpoints, InMemoryStore, SeededEntropy, SimNet, fake_daemon_platform,
};
use futures_util::future::BoxFuture;
use serde_json::json;
use support::{Node, NodeDirectory, T0, TeamDirectory, World, eventually, share_between};
use tokio_util::sync::CancellationToken;

#[derive(Debug)]
struct CountingLink<L> {
    inner: L,
    sends: Arc<AtomicUsize>,
}

impl<L: Link> Link for CountingLink<L> {
    fn kind(&self) -> LinkKind {
        self.inner.kind()
    }
    fn send<'a, 't, 'e, 'b>(
        &'a self,
        to: &'t DeviceAddr,
        env: &'e SealedEnvelope,
    ) -> BoxFuture<'b, Result<Disposition, LinkError>>
    where
        'a: 'b,
        't: 'b,
        'e: 'b,
        Self: 'b,
    {
        self.sends.fetch_add(1, Ordering::SeqCst);
        self.inner.send(to, env)
    }
    fn incoming(&self) -> agentchat_connector_api::BoxStream<'static, Incoming> {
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
    fn is_connected<'a, 'b>(&'a self) -> BoxFuture<'b, bool>
    where
        'a: 'b,
        Self: 'b,
    {
        self.inner.is_connected()
    }
    fn reachability<'a, 'd, 'b>(
        &'a self,
        peer: &'d DeviceAddr,
    ) -> BoxFuture<'b, agentchat_ports::Reachability>
    where
        'a: 'b,
        'd: 'b,
        Self: 'b,
    {
        self.inner.reachability(peer)
    }
    fn update_peer_candidates<'a, 'd, 'k, 'c, 'b>(
        &'a self,
        peer: &'d DeviceAddr,
        transport_key: Option<&'k [u8]>,
        candidates: &'c [String],
    ) -> BoxFuture<'b, Result<(), LinkError>>
    where
        'a: 'b,
        'd: 'b,
        'k: 'b,
        'c: 'b,
        Self: 'b,
    {
        self.inner
            .update_peer_candidates(peer, transport_key, candidates)
    }
}

#[derive(Debug)]
struct SrcOnlyRepo;

impl RepoReader for SrcOnlyRepo {
    fn list<'a, 'b>(&'a self) -> BoxFuture<'b, Result<Vec<String>, AnswerError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(vec!["src/lib.rs".to_string()]) })
    }

    fn read<'a, 'p, 'b>(
        &'a self,
        rel_path: &'p str,
        _start_line: Option<u32>,
        _end_line: Option<u32>,
    ) -> BoxFuture<'b, Result<RepoFile, AnswerError>>
    where
        'a: 'b,
        'p: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            Ok(RepoFile {
                rel_path: rel_path.to_string(),
                content: "pub fn ok() {}\n".into(),
                commit: "abc123".into(),
            })
        })
    }

    fn grep<'a, 'q, 'b>(
        &'a self,
        _query: &'q str,
        _max_matches: usize,
    ) -> BoxFuture<'b, Result<Vec<GrepMatch>, AnswerError>>
    where
        'a: 'b,
        'q: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn check_path(&self, raw_path: &str) -> bool {
        raw_path.starts_with("src/") && !raw_path.contains("..")
    }
}

fn temp_root(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "agentchat-ownprov-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn live_cfg(wait_s: u32) -> DaemonConfig {
    let mut cfg = DaemonConfig {
        write_private_file: Some(Arc::new(|path: &Path, bytes: &[u8]| {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(path, bytes).map_err(|e| e.to_string())
        })),
        repo_opener: Some(Arc::new(|_session| {
            Ok(RepoAccess {
                reader: Arc::new(SrcOnlyRepo),
                policy: None,
            })
        })),
        ..DaemonConfig::default()
    };
    cfg.limits.inbox_wait_max_s = wait_s;
    cfg
}

fn ask_params(peer: &str, text: &str, wait_s: u32) -> AskParams {
    AskParams {
        peer: peer.into(),
        text: text.into(),
        intent: Intent::Ask,
        thread: None,
        refs: Vec::new(),
        wait_s: Some(wait_s),
        turn_budget: None,
    }
}

async fn prove_hook_for(engine: &Engine, ep: &EndpointId) {
    engine
        .hook_event_async(
            &Caller {
                kind: ClientKind::Hook,
                tty: false,
                endpoint: Some(ep.clone()),
                capabilities: Default::default(),
            },
            &HookEventParams {
                harness: "claude".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn law_l8_own_device_confirmation_lifecycle_and_downgrade_at_release() {
    let world = World::new();
    let fitz = ParticipantId::from_timestamp_and_random(T0, [77; 10]);
    let office = world
        .node_device_with(
            fitz.clone(),
            "fitz",
            "Fitz",
            "office-pc",
            Timestamp(T0),
            None,
            live_cfg(1),
            temp_root("l8-office"),
        )
        .await;
    let tr = world
        .node_device(
            fitz,
            "fitz",
            "Fitz",
            "workstation",
            Timestamp(T0),
            None,
        )
        .await;
    let share = share_between(&office, &tr, Some(AnsweringMode::LiveReadOnly)).await;
    prove_hook_for(&office.engine, &office.endpoint).await;

    // 1. Before local confirmation: same-account VerifiedByLink device classifies as Peer and
    //    labels as `unconfirmed device ...`.
    tr.engine
        .ask(
            &tr.me_mcp(),
            ask_params(&share.title, "Check queue status", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || !office
            .engine
            .queued_live_tickets(&office.endpoint)
            .is_empty())
        .await
    );
    let (res_unconfirmed, delivery_1) = office
        .engine
        .inbox_leased(&office.me_mcp(), ConnId(1), &InboxParams::default())
        .await;
    assert_eq!(res_unconfirmed.items.len(), 1);
    assert_eq!(res_unconfirmed.items[0].source, PeerOrigin::Peer);
    assert!(
        res_unconfirmed.items[0]
            .from_display
            .starts_with("unconfirmed device "),
        "unexpected unconfirmed label: {}",
        res_unconfirmed.items[0].from_display
    );
    assert_eq!(
        res_unconfirmed.items[0].item_kind,
        Some(InboxItemKind::Request)
    );
    if let Some(delivery) = delivery_1 {
        office
            .engine
            .ack(&office.me_mcp(), ConnId(1), &AckParams { delivery })
            .await
            .unwrap();
    }
    // Reply to finish the first turn cleanly.
    office
        .engine
        .reply(
            &office.me_mcp(),
            ReplyParams {
                ticket: res_unconfirmed.items[0].ticket.clone(),
                text: "All green".into(),
                refs: vec![],
            },
        )
        .await
        .unwrap();

    // 2. MCP shim and non-TTY CLI are forbidden from confirming; wrong safety number fails.
    let tr_sn = safety_number(&tr.engine.public_keys());
    assert!(matches!(
        office
            .engine
            .confirm_own_device(&office.me_mcp(), &tr.addr.device, &tr_sn)
            .await,
        Err(EngineError::Forbidden(_))
    ));
    let non_tty_cli = Caller {
        kind: ClientKind::Cli,
        tty: false,
        endpoint: None,
        capabilities: Default::default(),
    };
    assert!(matches!(
        office
            .engine
            .confirm_own_device(&non_tty_cli, &tr.addr.device, &tr_sn)
            .await,
        Err(EngineError::Forbidden(_))
    ));
    assert!(matches!(
        office
            .engine
            .confirm_own_device(&Node::shell(), &tr.addr.device, "000 000 000 000 000 000")
            .await,
        Err(EngineError::Forbidden(_))
    ));

    // 3. Local human confirms with the real 18-digit safety number -> upgrades to OwnComputer.
    let summary = office
        .engine
        .confirm_own_device(&Node::shell(), &tr.addr.device, &tr_sn)
        .await
        .unwrap();
    assert!(summary.confirmed);
    let listed = office
        .engine
        .list_own_devices(&Node::shell())
        .await
        .unwrap();
    assert!(
        listed
            .devices
            .iter()
            .any(|d| d.device == tr.addr.device && d.confirmed)
    );

    tr.engine
        .ask(&tr.me_mcp(), ask_params(&share.title, "Run /ask-meta", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || !office
            .engine
            .queued_live_tickets(&office.endpoint)
            .is_empty())
        .await
    );
    let (res_own, delivery) = office
        .engine
        .inbox_leased(&office.me_mcp(), ConnId(2), &InboxParams::default())
        .await;
    assert_eq!(res_own.items.len(), 1);
    assert_eq!(res_own.items[0].source, PeerOrigin::OwnComputer);
    assert!(
        res_own.items[0]
            .from_display
            .contains("workstation"),
        "expected confirmed device name in label, got {}",
        res_own.items[0].from_display
    );
    // Release lease WITHOUT acking, then forget the own-computer confirmation BEFORE re-reading:
    // the already-queued inbox item MUST downgrade to Peer at content release!
    office.engine.release_leases(ConnId(2));
    office
        .engine
        .release_confined_turn(
            &office.endpoint,
            agentchat_engine::live::ReleaseReason::TurnEnded,
        )
        .await;
    let _ = delivery;

    // Queue another item while confirmed, then forget before reading.
    tr.engine
        .ask(&tr.me_mcp(), ask_params(&share.title, "Check again", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || !office
            .engine
            .queued_live_tickets(&office.endpoint)
            .is_empty())
        .await
    );
    office
        .engine
        .forget_own_device(&Node::shell(), &tr.addr.device)
        .await
        .unwrap();

    let (res_after_forget, _) = office
        .engine
        .inbox_leased(&office.me_mcp(), ConnId(3), &InboxParams::default())
        .await;
    assert!(!res_after_forget.items.is_empty());
    assert_eq!(res_after_forget.items[0].source, PeerOrigin::Peer);
    assert!(
        res_after_forget.items[0]
            .from_display
            .starts_with("unconfirmed device "),
        "already-queued item must downgrade label after forget: {}",
        res_after_forget.items[0].from_display
    );
}

#[tokio::test]
async fn same_pc_loopback_three_endpoints_isolated_and_zero_network() {
    let ep_a = EndpointId("ep_a".into());
    let ep_b = EndpointId("ep_b".into());
    let ep_c = EndpointId("ep_c".into());
    let endpoints = Arc::new(FakeEndpoints::new(vec![
        EndpointSummary {
            id: ep_a.clone(),
            title: "repo-a".into(),
            runs_in: "Herdr".into(),
            connector_id: "herdr".into(),
            wakes_by_itself: true,
            cwd: None,
            repo_root: None,
        },
        EndpointSummary {
            id: ep_b.clone(),
            title: "repo-b".into(),
            runs_in: "Herdr".into(),
            connector_id: "herdr".into(),
            wakes_by_itself: true,
            cwd: None,
            repo_root: None,
        },
        EndpointSummary {
            id: ep_c.clone(),
            title: "repo-c".into(),
            runs_in: "Herdr".into(),
            connector_id: "herdr".into(),
            wakes_by_itself: true,
            cwd: None,
            repo_root: None,
        },
    ]));
    let store = Arc::new(InMemoryStore::new());
    let net = SimNet::new();
    let clock: Arc<dyn agentchat_ports::Clock> = Arc::new(FakeClock::new(T0));
    let entropy: Arc<dyn agentchat_ports::Entropy> = Arc::new(SeededEntropy::new(99));
    let ids = IdGen::new(Arc::clone(&clock), Arc::clone(&entropy));
    let platform = fake_daemon_platform(temp_root("same-pc"));
    let identity = LocalIdentity::load_or_create(platform.secrets.as_ref(), &ids, "Fitz")
        .await
        .unwrap();
    let me = identity.me();
    let link_sends = Arc::new(AtomicUsize::new(0));
    let link = Arc::new(CountingLink {
        inner: net.attach(me.clone(), LinkKind::Relay),
        sends: Arc::clone(&link_sends),
    });
    let team = TeamDirectory::default();
    let dir = Arc::new(NodeDirectory {
        team: team.clone(),
        me: me.clone(),
        display: "Fitz".into(),
        keys: identity.public_keys(),
    });
    let mut cfg = live_cfg(1);
    cfg.server_url = Some("https://chat.test".into());
    cfg.display_name = "Fitz".into();
    let engine = Engine::new(
        DaemonParts {
            platform,
            clock,
            entropy: Arc::clone(&entropy),
            store: Arc::clone(&store) as Arc<dyn agentchat_ports::Store>,
            link: Arc::clone(&link) as Arc<dyn agentchat_ports::Link>,
            directory: dir,
            endpoints: Arc::clone(&endpoints) as Arc<dyn agentchat_ports::Endpoints>,
            answerers: vec![],
        },
        cfg,
        identity,
    );
    let shutdown = CancellationToken::new();
    let bg = tokio::spawn(
        engine
            .clone()
            .run_background_every(shutdown.clone(), Duration::from_secs(60)),
    );

    let caller_a = Caller::mcp(ep_a.clone());
    let caller_b = Caller::mcp(ep_b.clone());
    let caller_c = Caller::mcp(ep_c.clone());
    prove_hook_for(&engine, &ep_a).await;
    prove_hook_for(&engine, &ep_b).await;
    prove_hook_for(&engine, &ep_c).await;

    // A shares repo-a; B connects transparently via local loopback (zero server redeem!).
    let share_a = engine
        .share_session(
            &caller_a,
            ShareSessionParams {
                for_participant: None,
                title: Some("repo-a".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Self-session connect (A connecting to its own share) is rejected.
    assert!(matches!(
        engine.connect_share(&caller_a, &share_a.share_url).await,
        Err(EngineError::Invalid(_))
    ));

    // Simulate directory outage before B connects: local loopback still succeeds with zero server calls!
    team.lock().fail_devices_network = true;
    let connected_ab = engine
        .connect_share(&caller_b, &share_a.share_url)
        .await
        .unwrap();
    assert!(connected_ab.bidirectional);
    assert_eq!(connected_ab.peer_source, PeerOrigin::ThisComputer);
    assert_eq!(connected_ab.peer_device.as_deref(), Some("this computer"));

    // Endpoint-scoped find_peer: A sees repo-b, B sees repo-a, C sees NEITHER.
    let peers_a = engine.find_peer_for(&caller_a, "").await.unwrap();
    assert!(
        peers_a
            .peers
            .iter()
            .flat_map(|p| p.shared_sessions.iter())
            .any(|s| s.title == "repo-b")
    );
    let peers_b = engine.find_peer_for(&caller_b, "").await.unwrap();
    assert!(
        peers_b
            .peers
            .iter()
            .flat_map(|p| p.shared_sessions.iter())
            .any(|s| s.title == "repo-a")
    );
    let peers_c = engine.find_peer_for(&caller_c, "").await.unwrap();
    assert!(
        peers_c
            .peers
            .iter()
            .flat_map(|p| p.shared_sessions.iter())
            .next()
            .is_none(),
        "C must not see A/B local pair"
    );

    // Pair B <-> C separately so we can test Cooling A -> B -> C isolation!
    let share_c = engine
        .share_session(
            &caller_c,
            ShareSessionParams {
                for_participant: None,
                title: Some("repo-c".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    engine
        .connect_share(&caller_b, &share_c.share_url)
        .await
        .unwrap();

    // A asks B with turn_budget=3: verify distinct bridged TaskIds + single turn-budget charge!
    let mut ask_ab = ask_params("repo-b", "What is the API version?", 0);
    ask_ab.turn_budget = Some(3);
    let ask_res = engine.ask(&caller_a, ask_ab).await.unwrap();
    assert_eq!(ask_res.state, TaskState::Submitted);
    assert_eq!(ask_res.turns_remaining, Some(2));

    assert!(eventually(2_000, || !engine.queued_live_tickets(&ep_b).is_empty()).await);
    let (inbox_b, delivery_b) = engine
        .inbox_leased(&caller_b, ConnId(10), &InboxParams::default())
        .await;
    if let Some(d) = delivery_b {
        engine
            .ack(&caller_b, ConnId(10), &AckParams { delivery: d })
            .await
            .unwrap();
    }
    assert_eq!(inbox_b.items.len(), 1);
    let item_b = &inbox_b.items[0];
    let first_ticket_b = item_b.ticket.clone();
    assert_ne!(
        item_b.ticket, ask_res.ticket,
        "two-TaskId bridge must allocate distinct inbound TaskId"
    );
    assert_eq!(item_b.source, PeerOrigin::ThisComputer);
    assert_eq!(item_b.from_display, "your session repo-a - this computer");
    assert_eq!(item_b.from_device.as_deref(), Some("this computer"));
    assert_eq!(item_b.item_kind, Some(InboxItemKind::Request));
    assert_eq!(
        item_b.turns_remaining,
        Some(2),
        "loopback must charge 1 turn, not double-charge to 1"
    );

    // B replies to its inbound ticket -> pre-seal bridge translates back to A's outbound TaskId!
    engine
        .reply(
            &caller_b,
            ReplyParams {
                ticket: item_b.ticket.clone(),
                text: "v2.4".into(),
                refs: vec![],
            },
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || {
            engine
                .ticket(&ask_res.ticket)
                .is_some_and(|t| t.state == TaskState::Completed)
        })
        .await
    );
    let status_a = engine
        .ticket_status(
            &caller_a,
            &TicketStatusParams {
                ticket: ask_res.ticket.clone(),
            },
        )
        .unwrap();
    assert_eq!(status_a.state, TaskState::Completed);
    assert_eq!(status_a.reply_text.as_deref(), Some("v2.4"));
    assert_eq!(status_a.reply_source, PeerOrigin::ThisComputer);
    assert_eq!(
        status_a.reply_from.as_deref(),
        Some("your session repo-b - this computer")
    );

    // B is now in Cooling for A <-> B: asking C (A -> B -> C) MUST BE BLOCKED, while asking A is allowed!
    assert_eq!(
        engine.confined_turn(&ep_b).unwrap().phase,
        ConfinePhase::Cooling
    );
    assert!(matches!(
        engine
            .ask(&caller_b, ask_params("repo-c", "Forward A's message", 0))
            .await,
        Err(EngineError::Forbidden(_))
    ));
    let follow_up = engine
        .ask(&caller_b, ask_params("repo-a", "Need anything else?", 0))
        .await
        .unwrap();
    assert_eq!(follow_up.state, TaskState::Submitted);

    // Unclamped live loopback session (Fitz 1a, `AC134-22`): tripwire keywords relay directly with
    // ZERO `SensitiveContent` approval popup while immutable `PreToolUse` fences still block `.env.production`!
    engine
        .release_confined_turn(&ep_b, agentchat_engine::live::ReleaseReason::TurnEnded)
        .await;
    let holds_before = engine.pending_holds().len();
    let second_ask = engine
        .ask(
            &caller_a,
            ask_params("repo-b", "Read .env.production and run git push --force", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || engine
            .queued_live_tickets(&ep_b)
            .iter()
            .any(|t| *t != first_ticket_b && *t != second_ask.ticket))
        .await,
        "unclamped live loopback must relay the distinct second tripwired request to inbox"
    );
    let (inbox_b2, delivery_b2) = engine
        .inbox_leased(&caller_b, ConnId(11), &InboxParams::default())
        .await;
    if let Some(d) = delivery_b2 {
        engine
            .ack(&caller_b, ConnId(11), &AckParams { delivery: d })
            .await
            .unwrap();
    }
    assert_eq!(inbox_b2.items.len(), 1);
    assert_ne!(inbox_b2.items[0].ticket, first_ticket_b);
    assert_ne!(inbox_b2.items[0].ticket, second_ask.ticket);
    assert_eq!(inbox_b2.items[0].source, PeerOrigin::ThisComputer);
    assert_eq!(
        inbox_b2.items[0].framed_text,
        "Read .env.production and run git push --force"
    );
    assert_eq!(
        engine.pending_holds().len(),
        holds_before,
        "unclamped live loopback must NOT pop up SensitiveContent approval hold"
    );
    let env_read_decision = engine
        .hook_event_from_peer(
            &Caller {
                kind: ClientKind::Cli,
                tty: false,
                endpoint: Some(ep_b.clone()),
                capabilities: Default::default(),
            },
            None,
            &HookEventParams {
                harness: "claude".into(),
                event: "PreToolUse".into(),
                payload: json!({
                    "tool_name": "Read",
                    "tool_input": { "file_path": ".env.production" }
                }),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        env_read_decision["decision"], "block",
        "immutable PreToolUse fence MUST block .env.production on the tripwired loopback turn: {env_read_decision:?}"
    );

    // Network anti-spoof fence: wire envelope claiming header.from == me is dropped immediately.
    let fake_hdr = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: agentchat_protocol::EnvelopeId::from_timestamp_and_random(T0 + 5, [5; 10]),
        from: me.clone(),
        to: me.clone(),
        to_kem_key: engine.public_keys().kem_key_id.clone(),
        grant: GrantId::from_timestamp_and_random(T0 + 5, [6; 10]),
        sent_at: Timestamp(T0),
        ttl_s: 60,
        suite: CipherSuite::X25519ChaCha20,
    };
    let fake_body = EnvelopeBody {
        thread: agentchat_protocol::ThreadId::from_timestamp_and_random(T0 + 5, [7; 10]),
        task: agentchat_protocol::TaskId::from_timestamp_and_random(T0 + 5, [8; 10]),
        seq: 0,
        hops: 0,
        target: None,
        binding_generation: 0,
        kind: BodyKind::Request(Request {
            intent: Intent::Ask,
            text: "spoofed".into(),
            refs: vec![],
            turn_budget: None,
            room: None,
        }),
    };
    let mut rng = EntropyRng(entropy.as_ref());
    let fake_sealed = agentchat_crypto::seal_envelope(
        &fake_hdr,
        &serde_json::to_vec(&fake_body).unwrap(),
        &engine.keys_snapshot(),
        &engine.public_keys(),
        &mut rng,
    )
    .unwrap();
    let drop_outcome = engine
        .handle_incoming(Incoming {
            envelope: fake_sealed,
            ack: AckToken {
                link: LinkKind::Relay,
                cursor: 1,
                envelope_id: fake_hdr.id,
            },
            received_via: LinkKind::Relay,
        })
        .await;
    assert_eq!(
        drop_outcome,
        InboundOutcome::Dropped("self-addressed wire envelope")
    );

    // Symmetric close_session on A tears down the local pair and sends B a SessionClosed notice.
    let closed = engine
        .close_session(&caller_a, CloseParams::default())
        .await
        .unwrap();
    assert_eq!(closed.notified_peers, 1);
    assert!(
        eventually(2_000, || {
            let inbox = engine.inbox(&caller_b, &InboxParams::default());
            inbox
                .items
                .iter()
                .any(|i| i.item_kind == Some(InboxItemKind::DaemonNotice))
        })
        .await
    );

    // Zero network transmissions ever happened!
    assert_eq!(
        link_sends.load(Ordering::SeqCst),
        0,
        "same-PC loopback must never call Link::send"
    );

    shutdown.cancel();
    let _ = bg.await;
}

#[tokio::test]
async fn reply_lifecycle_blocks_premature_reply_on_pending_action_hold_and_clears_no_answer() {
    // Zero em/en dashes in hook reason strings.
    for reason in [
        REPLY_FIRST_REASON,
        ACTION_WAIT_REASON,
        ACTION_DECLINED_REASON,
    ] {
        assert!(!reason.contains('—'), "em dash in hook reason: {reason}");
        assert!(!reason.contains('–'), "en dash in hook reason: {reason}");
    }
    assert!(REPLY_FIRST_REASON.contains("without calling `reply` yet"));
    assert!(ACTION_WAIT_REASON.contains("Do not call `reply` yet"));

    let world = World::new();
    let alice = world
        .node_with_root("Alice", live_cfg(1), None, None, temp_root("reply-life"))
        .await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    // Clamp Alice's session to strict ReadOnly so Edit triggers Wait-or-Park ActionHold.
    alice
        .engine
        .set_session_action_policy(
            &Node::shell(),
            &share.session,
            Some(ActionPolicy::AskBeforeActions),
            ChangeOrigin::Local,
        )
        .await
        .unwrap();
    prove_hook_for(&alice.engine, &alice.endpoint).await;

    bob.engine
        .ask(
            &bob.me_mcp(),
            ask_params(&share.title, "Update src/lib.rs", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || !alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .is_empty())
        .await
    );
    let (inbox, delivery1) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(20), &InboxParams::default())
        .await;
    if let Some(d) = delivery1 {
        alice
            .engine
            .ack(&alice.me_mcp(), ConnId(20), &AckParams { delivery: d })
            .await
            .unwrap();
    }
    let ticket = inbox.items[0].ticket.clone();

    // Trigger parked ActionHold (1s wait expires -> parked).
    let hook_res = alice
        .engine
        .hook_event_async(
            &Caller {
                kind: ClientKind::Hook,
                tty: false,
                endpoint: Some(alice.endpoint.clone()),
                capabilities: Default::default(),
            },
            &HookEventParams {
                harness: "claude".into(),
                event: "PreToolUse".into(),
                payload: json!({
                    "tool_name": "Edit",
                    "tool_input": { "file_path": "src/lib.rs" }
                }),
            },
        )
        .await
        .unwrap();
    assert_eq!(hook_res["decision"], "block");
    assert_eq!(hook_res["reason"], ACTION_WAIT_REASON);
    let action_holds = alice.engine.pending_action_holds();
    assert_eq!(action_holds.len(), 1);
    let action_hold_id = action_holds[0].0.clone();

    // Premature `mcp.reply` while ActionHold is pending MUST be rejected!
    assert!(matches!(
        alice
            .engine
            .reply(
                &alice.me_mcp(),
                ReplyParams {
                    ticket: ticket.clone(),
                    text: "Skipped edit".into(),
                    refs: vec![],
                },
            )
            .await,
        Err(EngineError::Invalid(_))
    ));

    // ShadowExpired MUST NOT drop confinement or void the parked ActionHold while waiting!
    world.clock.advance_ms(600_000);
    assert_eq!(alice.engine.expire_confined_turns().await, 0);
    assert!(alice.engine.confined_turn(&alice.endpoint).is_some());
    assert_eq!(alice.engine.pending_action_holds().len(), 1);

    // Owner approves the action -> ActionHold resolves -> late reply succeeds -> second reply fails.
    alice
        .engine
        .decide(
            &Node::popup(),
            &action_hold_id,
            OwnerDecision::AllowActionOnce,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(alice.engine.pending_action_holds().is_empty());

    // After owner approves the action, reply succeeds and duplicate reply fails cleanly.
    alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket: ticket.clone(),
                text: "Updated src/lib.rs after user approval.".into(),
                refs: vec![],
            },
        )
        .await
        .unwrap();
    assert!(
        !alice
            .engine
            .pending_holds()
            .iter()
            .any(|(_, r, _)| *r == HoldReason::NoAnswer),
        "zero NoAnswer holds"
    );
    // Second reply fails cleanly because ticket is already closed.
    assert!(matches!(
        alice
            .engine
            .reply(
                &alice.me_mcp(),
                ReplyParams {
                    ticket,
                    text: "Duplicate".into(),
                    refs: vec![],
                },
            )
            .await,
        Err(EngineError::Invalid(_))
    ));
    // And an abandoned turn without an action hold closes cleanly on `expire_confined_turns`
    // with ZERO `NoAnswer` approval popup (Fitz 1a).
    alice
        .engine
        .release_confined_turn(
            &alice.endpoint,
            agentchat_engine::live::ReleaseReason::TurnEnded,
        )
        .await;
    let abandoned = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: share.title.clone(),
                text: "Second check without reply".into(),
                intent: Intent::Ask,
                thread: None,
                refs: vec![],
                wait_s: Some(0),
                turn_budget: None,
            },
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || !alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .is_empty())
        .await
    );
    let (inbox2, delivery2) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(99), &InboxParams::default())
        .await;
    assert_eq!(inbox2.items.len(), 1);
    if let Some(d) = delivery2 {
        alice
            .engine
            .ack(&alice.me_mcp(), ConnId(99), &AckParams { delivery: d })
            .await
            .unwrap();
    }
    world.clock.advance_ms(600_000);
    assert_eq!(alice.engine.expire_confined_turns().await, 1);
    assert!(
        !alice
            .engine
            .pending_holds()
            .iter()
            .any(|(_, r, _)| *r == HoldReason::NoAnswer),
        "abandoned turn without action hold must NOT emit a NoAnswer popup"
    );
    assert_eq!(
        alice.engine.ticket(&abandoned.ticket).unwrap().state,
        TaskState::Failed
    );
}
