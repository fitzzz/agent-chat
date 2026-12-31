//! Host-delegated live turns in a managed Grokbot container: gating, delivery without hooks,
//! turn timers, hop containment, explicit clamps, the anti-widening lock, first-time setup without
//! a terminal, and unchanged fail-closed behavior everywhere else.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_engine::{
    Caller, ChangeOrigin, ConnId, DaemonConfig, DaemonParts, Engine, EngineError, IpcCookie,
    IpcServer, LocalIdentity, rng::IdGen,
};
use agentchat_ipc_contract::{
    AckParams, AskParams, CAP_MESSAGE_V1, CAP_ROOM_V1, ClientKind, CloseParams, HookEventParams,
    IPC_VERSION, InboxItem, InboxParams, ListenerKind, ReplyParams, ShareSessionParams,
    ShareSessionResult, TicketStatusParams, WaitParams, WaitResult,
};
use agentchat_platform_api::{
    IpcConnection, PeerProcess, Pid, ProcessInfo, RuntimeProfile, SecretStore,
};
use agentchat_policy::confine::ConfinePhase;
use agentchat_policy::{DoorbellKind, GuardStatus, HoldReason, OwnerDecision, guidance};
use agentchat_ports::{Clock as _, EndpointId, EndpointSummary, ReceivedShareRecord, Store as _};
use agentchat_protocol::{
    ActionPolicy, AnsweringMode, HoldId, Intent, SharedSessionId, TaskId, TaskState,
};
use agentchat_testkit::{FakeEndpoints, SeededEntropy, fake_daemon_platform};
use agentchat_viewmodel::ViewIntent;
use serde_json::{Value, json};
use support::{Node, World, eventually, share_between};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio_util::sync::CancellationToken;

const BOT_EP: &str = "ep_grokbot_it-bot_0123456789abcdef";

fn temp_root(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "agentchat-delegated-{tag}-{}-{n}",
        std::process::id()
    ))
}

fn live_cfg() -> DaemonConfig {
    let mut cfg = DaemonConfig {
        write_private_file: Some(Arc::new(|path: &Path, bytes: &[u8]| {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(path, bytes).map_err(|e| e.to_string())
        })),
        ..DaemonConfig::default()
    };
    cfg.limits.inbox_wait_max_s = 1;
    cfg
}

fn summary(id: &str) -> EndpointSummary {
    EndpointSummary {
        id: EndpointId(id.to_string()),
        title: "it-bot".into(),
        runs_in: "Grokbot".into(),
        connector_id: "grokbot".into(),
        wakes_by_itself: true,
        cwd: None,
        repo_root: None,
    }
}

/// A node whose engine runs on `profile` with the managed-bot endpoint double.
struct Bot {
    node: Node,
    fake: FakeEndpoints,
    root: PathBuf,
    profile: RuntimeProfile,
}

impl Bot {
    async fn start(world: &World, name: &str, profile: RuntimeProfile, ep: &str) -> Self {
        let root = temp_root(name);
        let mut node = world
            .node_with_root(name, live_cfg(), None, None, root.clone())
            .await;
        node.endpoint = EndpointId(ep.to_string());
        let fake =
            FakeEndpoints::new(vec![summary(ep)]).with_host_confined(EndpointId(ep.to_string()));
        let mut bot = Self {
            node,
            fake,
            root,
            profile,
        };
        bot.rebuild(world).await;
        bot
    }

    async fn grokbot(world: &World, name: &str) -> Self {
        Self::start(world, name, RuntimeProfile::Grokbot, BOT_EP).await
    }

    /// (Re)starts the daemon over the same durable stores.
    async fn rebuild(&mut self, world: &World) {
        static SEED: AtomicU64 = AtomicU64::new(90_000);
        let seed = SEED.fetch_add(17, Ordering::SeqCst);
        let node = &mut self.node;
        node.bg.cancel();
        node.engine.shutdown();
        tokio::task::yield_now().await;
        let ids = IdGen::new(world.clock.clone(), Arc::new(SeededEntropy::new(seed)));
        let identity = LocalIdentity::load_or_create(node.secrets.as_ref(), &ids, &node.name)
            .await
            .unwrap();
        let mut platform = fake_daemon_platform(self.root.clone());
        platform.caps.runtime_profile = self.profile;
        platform.secrets = node.secrets.clone() as Arc<dyn SecretStore>;
        platform.processes = node.processes.clone();
        platform.presence = node.presence.clone();
        node.engine = Engine::new(
            DaemonParts {
                platform,
                clock: world.clock.clone(),
                entropy: Arc::new(SeededEntropy::new(seed ^ 0xA5A5)),
                store: node.store.clone(),
                link: node.link.clone(),
                directory: Arc::new(node.directory.clone()),
                endpoints: Arc::new(self.fake.clone()),
                answerers: vec![node.m1.clone(), node.m2.clone()],
                blobs: Arc::new(agentchat_ports::NoBlobStore),
                vault: Arc::new(agentchat_testkit::MemVault::new()),
            },
            node.cfg.clone(),
            identity,
        );
        node.engine.reconcile_on_start().await;
        node.bg = CancellationToken::new();
        node.start();
    }

    fn guard(&self) -> GuardStatus {
        self.node.engine.guard_status(&self.node.endpoint)
    }

    fn phase(&self) -> Option<ConfinePhase> {
        self.node
            .engine
            .confined_turn(&self.node.endpoint)
            .map(|t| t.phase)
    }

    fn markers(&self) -> usize {
        std::fs::read_dir(self.root.join("run").join("confine")).map_or(0, Iterator::count)
    }

    async fn queued(&self, n: usize) -> bool {
        eventually(2_000, || {
            self.node
                .engine
                .queued_live_tickets(&self.node.endpoint)
                .len()
                == n
        })
        .await
    }

    async fn pull(&self) -> Vec<InboxItem> {
        let caller = room_mcp(&self.node);
        let (res, delivery) = self
            .node
            .engine
            .inbox_leased(&caller, ConnId(1), &InboxParams::default())
            .await;
        if let Some(delivery) = delivery {
            self.node
                .engine
                .ack(&caller, ConnId(1), &AckParams { delivery })
                .await
                .unwrap();
        }
        res.items
    }

    async fn reply(&self, ticket: &TaskId) {
        self.node
            .engine
            .reply(
                &self.node.me_mcp(),
                ReplyParams {
                    ticket: ticket.clone(),
                    text: "done".into(),
                    refs: Vec::new(),
                    attachments: Vec::new(),
                },
            )
            .await
            .unwrap();
    }

    async fn clamp(&self, share: &ReceivedShareRecord, policy: Option<ActionPolicy>) {
        self.node
            .engine
            .set_session_action_policy(&Node::shell(), &share.session, policy, ChangeOrigin::Local)
            .await
            .unwrap();
    }
}

impl Drop for Bot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn room_mcp(node: &Node) -> Caller {
    Caller {
        capabilities: BTreeSet::from([CAP_MESSAGE_V1.to_string(), CAP_ROOM_V1.to_string()]),
        ..node.me_mcp()
    }
}

fn ask(peer: &str, text: &str) -> AskParams {
    AskParams {
        peer: peer.to_string(),
        text: text.to_string(),
        intent: Intent::Ask,
        thread: None,
        refs: Vec::new(),
        wait_s: Some(0),
        turn_budget: None,
        attachments: Vec::new(),
    }
}

async fn send(from: &Node, share: &ReceivedShareRecord, text: &str) -> TaskId {
    from.engine
        .ask(&from.me_mcp(), ask(&share.title, text))
        .await
        .unwrap()
        .ticket
}

/// A one-to-one link for a second peer (an open link for two people would form a group chat).
async fn direct_share(bot: &Bot, guest: &Node) -> ReceivedShareRecord {
    let link = bot
        .node
        .engine
        .share_session(
            &bot.node.me_mcp(),
            ShareSessionParams {
                for_participant: Some(guest.addr.participant.clone()),
                title: None,
                mode: None,
                shared_paths: Vec::new(),
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    let opened = guest.engine.open_share(&link.share_url).await.unwrap();
    guest
        .engine
        .wait_share_accepted(&opened.share, 3_000)
        .await
        .unwrap()
}

/// The bot hosts a group chat that every guest joins.
async fn form_room(bot: &Bot, guests: &[&Node]) -> ShareSessionResult {
    let shared = bot
        .node
        .engine
        .share_session(
            &room_mcp(&bot.node),
            ShareSessionParams {
                for_participant: None,
                title: Some("Ops Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: Vec::new(),
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    for guest in guests {
        guest
            .engine
            .connect_share(&room_mcp(guest), &shared.share_url)
            .await
            .unwrap();
    }
    for _ in 0..200 {
        let ready = guests[0].engine.find_peer("").await.is_ok_and(|found| {
            found
                .group_chats
                .iter()
                .any(|g| g.members.len() > guests.len())
        });
        if ready {
            return shared;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("group roster did not sync");
}

async fn post_to_room(from: &Node, text: &str) {
    from.engine
        .ask(&room_mcp(from), ask("Ops Room", text))
        .await
        .unwrap();
}

fn forbidden<T: std::fmt::Debug>(res: Result<T, EngineError>) -> bool {
    matches!(res, Err(EngineError::Forbidden(_)))
}

fn cli(tty: bool) -> Caller {
    Caller {
        kind: ClientKind::Cli,
        tty,
        endpoint: None,
        capabilities: BTreeSet::new(),
    }
}

#[tokio::test]
async fn host_delegation_needs_every_gate() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Gate").await;
    assert_eq!(bot.guard(), GuardStatus::HostDelegated);

    // The connector stops vouching for the host.
    bot.fake.set_host_confined(bot.node.endpoint.clone(), false);
    assert_eq!(bot.guard(), GuardStatus::Unverified);

    // Same endpoint and connector on an ordinary machine.
    let desktop = Bot::start(&world, "Desk", RuntimeProfile::Standard, BOT_EP).await;
    assert_eq!(desktop.guard(), GuardStatus::Unverified);

    // A coding harness inside the container still needs its own hook proof.
    let claude = Bot::start(
        &world,
        "Coder",
        RuntimeProfile::Grokbot,
        "ep_claude-code_x_0123456789abcdef",
    )
    .await;
    assert_eq!(claude.guard(), GuardStatus::Unverified);

    // No private marker writer: nothing can be confined or delegated.
    let mut markerless = Bot::grokbot(&world, "NoMarker").await;
    markerless.node.cfg.write_private_file = None;
    markerless.rebuild(&world).await;
    assert_eq!(markerless.guard(), GuardStatus::Unverified);
}

#[tokio::test]
async fn a_lost_hook_proof_never_downgrades_to_host_delegation() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Hooked").await;
    let pid = Pid(4_100);
    bot.node.processes.insert(
        ProcessInfo {
            pid,
            parent: None,
            started_at_ms: 1_000,
            name: "claude".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["claude".into()],
        },
        BTreeMap::new(),
    );
    bot.node
        .engine
        .record_hook_heartbeat_for_peer(&bot.node.endpoint, "claude", Some(pid))
        .await;
    assert_eq!(bot.guard(), GuardStatus::Enforced, "a real hook wins");
    bot.node.processes.remove(pid);
    for _ in 0..3 {
        assert_eq!(bot.guard(), GuardStatus::Unverified);
    }
}

#[tokio::test]
async fn delegated_turn_delivers_contains_hops_and_frees_the_next_peer() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Bot").await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    let bob_share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let carol_share = direct_share(&bot, &carol).await;
    let to_carol = share_between(&carol, &bot.node, None).await;
    let limits = bot.node.cfg.limits.clone();

    let first = send(&bob, &bob_share, "Which field is the idempotency key?").await;
    assert!(bot.queued(1).await);
    assert!(bot.node.engine.pending_holds().is_empty());
    let (_, bell) = bot.fake.recorded_rings().pop().unwrap();
    assert_eq!(bell.kind, DoorbellKind::LiveQuestion);
    assert!(!bell.render().contains("idempotency"));

    let items = bot.pull().await;
    assert_eq!(items.len(), 1);
    assert_eq!(bot.markers(), 1, "update refuses to swap mid-turn");
    let turn = bot.node.engine.confined_turn(&bot.node.endpoint).unwrap();
    assert!(turn.host_delegated);
    assert_eq!(turn.phase, ConfinePhase::Answering);
    let grace_ms = u64::from(limits.delegated_turn_grace_s) * 1_000;
    assert_eq!(turn.shadow_deadline.0, turn.started_at.0 + grace_ms);
    assert_eq!(turn.marker_expires_at, turn.shadow_deadline);

    // Hop containment: no third peer, no new share, no new connection while answering.
    let second = send(&carol, &carol_share, "And what about retries?").await;
    assert!(bot.queued(1).await);
    assert!(bot.pull().await.is_empty(), "one peer at a time");
    let me = bot.node.me_mcp();
    let engine = &bot.node.engine;
    assert!(forbidden(
        engine.ask(&me, ask(&to_carol.title, "leak")).await
    ));
    assert!(forbidden(
        engine
            .share_session(
                &me,
                ShareSessionParams {
                    for_participant: None,
                    title: None,
                    mode: None,
                    shared_paths: Vec::new(),
                    ttl_s: None,
                },
            )
            .await
    ));
    assert!(forbidden(
        engine.connect_share(&me, "https://chat.test/s/x#y").await
    ));

    // Same-turn `reply(A); ask(C)` chaining stays blocked for the cooling window only.
    bot.reply(&first).await;
    assert_eq!(bot.phase(), Some(ConfinePhase::Cooling));
    assert!(forbidden(
        engine.ask(&me, ask(&to_carol.title, "leak")).await
    ));
    assert!(bot.pull().await.is_empty());
    world
        .clock
        .advance_ms(u64::from(limits.delegated_cooling_s) * 1_000);
    let next = bot.pull().await;
    assert_eq!(next.len(), 1, "the next peer is not left waiting");
    assert_eq!(next[0].ticket, second);

    // Once that turn has cooled too, the agent may start its own conversation.
    bot.reply(&second).await;
    world
        .clock
        .advance_ms(u64::from(limits.delegated_cooling_s) * 1_000);
    engine
        .ask(&me, ask(&to_carol.title, "unrelated question"))
        .await
        .unwrap();
    assert_eq!(bot.phase(), None);
    assert_eq!(bot.markers(), 0);
}

#[tokio::test]
async fn tool_activity_renews_the_deadline_and_silence_closes_the_turn() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Slow").await;
    let bob = world.node("Bob").await;
    let share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let ticket = send(&bob, &share, "Please look into this").await;
    assert!(bot.queued(1).await);
    assert_eq!(bot.pull().await.len(), 1);
    let engine = &bot.node.engine;
    let grace_ms = u64::from(bot.node.cfg.limits.delegated_turn_grace_s) * 1_000;

    world.clock.advance_ms(grace_ms - 1_000);
    assert_eq!(engine.expire_confined_turns().await, 0);
    let _ = bot.pull().await;
    world.clock.advance_ms(grace_ms - 1_000);
    assert_eq!(
        engine.expire_confined_turns().await,
        0,
        "an inbox check renews the working window"
    );
    world.clock.advance_ms(1_000);
    assert_eq!(engine.expire_confined_turns().await, 1);
    assert_eq!(bot.phase(), None);
    assert!(
        eventually(2_000, || bob
            .engine
            .ticket(&ticket)
            .is_some_and(|t| t.state == TaskState::Failed))
        .await,
        "the asker is told"
    );
}

#[tokio::test]
async fn a_parked_listener_receives_the_next_peer_after_cooling() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Listener").await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    let bob_share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let carol_share = direct_share(&bot, &carol).await;
    let first = send(&bob, &bob_share, "one").await;
    assert!(bot.queued(1).await);
    assert_eq!(bot.pull().await.len(), 1);
    let second = send(&carol, &carol_share, "two").await;
    assert!(bot.queued(1).await);
    bot.reply(&first).await;
    world
        .clock
        .advance_ms(u64::from(bot.node.cfg.limits.delegated_cooling_s) * 1_000);
    let res = bot
        .node
        .engine
        .wait(
            &room_mcp(&bot.node),
            ConnId(7),
            None,
            WaitParams {
                ticket: None,
                kind: ListenerKind::ToolResult,
                max_wait_s: 2,
                include_notes: false,
            },
        )
        .await
        .unwrap();
    let (WaitResult::Ready { items, .. }, _) = res else {
        panic!("expected the second peer's message");
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].ticket, second);
}

#[tokio::test]
async fn an_explicit_clamp_holds_at_arrival_and_again_at_release() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Clamp").await;
    let bob = world.node("Bob").await;
    let share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    // Queued while unclamped, then clamped before the agent pulls it.
    send(&bob, &share, "Which field is the key?").await;
    assert!(bot.queued(1).await);
    bot.clamp(&share, Some(ActionPolicy::AskBeforeActions))
        .await;
    assert!(bot.pull().await.is_empty());
    let holds = bot.node.engine.pending_holds();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].1, HoldReason::LiveConfinementUnavailable);

    // Arriving while clamped.
    send(&bob, &share, "And the second key?").await;
    assert!(
        eventually(2_000, || bot.node.engine.pending_holds().len() == 2).await,
        "a clamped session must ask the owner instead of waiting for a hook that never comes"
    );
    assert!(bot.pull().await.is_empty());
    assert_eq!(bot.phase(), None);
    assert_eq!(bot.markers(), 0);
}

#[tokio::test]
async fn a_clamped_group_host_keeps_posts_away_from_the_agent() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Host").await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    let shared = form_room(&bot, &[&bob, &carol]).await;
    let post = |text: &'static str| post_to_room(&bob, text);
    post("Build is green").await;
    assert!(bot.queued(1).await);
    let got = bot.pull().await;
    assert!(got.iter().any(|i| i.framed_text.contains("Build is green")));

    // An FYI-only wake asks for no reply, so nothing else would end it: it must not lock the bot
    // for minutes once another peer is waiting, but it keeps the anti-chain window.
    let turn = bot.node.engine.confined_turn(&bot.node.endpoint).unwrap();
    assert!(turn.host_delegated && turn.started_in_cooling);
    let dave = world.node("Dave").await;
    share_between(&dave, &bot.node, Some(AnsweringMode::LiveReadOnly)).await;
    let to_bot = dave
        .store
        .list_received_shares()
        .await
        .unwrap()
        .pop()
        .unwrap();
    let waiting = send(&dave, &to_bot, "Are you free?").await;
    assert!(bot.queued(1).await);
    assert!(bot.pull().await.is_empty());
    world
        .clock
        .advance_ms(u64::from(bot.node.cfg.limits.delegated_cooling_s) * 1_000);
    let got = bot.pull().await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].ticket, waiting);
    bot.reply(&waiting).await;
    world
        .clock
        .advance_ms(u64::from(bot.node.cfg.limits.delegated_cooling_s) * 1_000);
    assert_eq!(bot.node.engine.expire_confined_turns().await, 1);

    bot.node
        .engine
        .set_session_action_policy(
            &Node::shell(),
            &shared.session,
            Some(ActionPolicy::AskBeforeActions),
            ChangeOrigin::Local,
        )
        .await
        .unwrap();
    post("Now rotate the keys").await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        bot.pull()
            .await
            .iter()
            .all(|i| !i.framed_text.contains("rotate")),
        "a clamp nothing can enforce must not reach the agent"
    );
    assert_eq!(bot.phase(), None);
}

#[tokio::test]
async fn an_active_turn_survives_a_daemon_restart() {
    let world = World::new();
    let mut bot = Bot::grokbot(&world, "Restart").await;
    let bob = world.node("Bob").await;
    let share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let ticket = send(&bob, &share, "Still there?").await;
    assert!(bot.queued(1).await);
    assert_eq!(bot.pull().await.len(), 1);
    bot.rebuild(&world).await;
    let turn = bot
        .node
        .engine
        .confined_turn(&bot.node.endpoint)
        .expect("turn restored");
    assert!(turn.host_delegated);
    assert_eq!(turn.ticket, ticket);
    bot.reply(&ticket).await;
    assert!(
        eventually(2_000, || bob
            .engine
            .ticket(&ticket)
            .is_some_and(|t| t.state == TaskState::Completed))
        .await
    );
}

#[tokio::test]
async fn widening_is_locked_while_a_delegated_turn_is_active_even_with_a_terminal() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Lock").await;
    let bob = world.node("Bob").await;
    let share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    bot.clamp(&share, Some(ActionPolicy::AskBeforeActions))
        .await;
    bot.clamp(&share, None).await;
    let first = send(&bob, &share, "Hello?").await;
    assert!(bot.queued(1).await);
    assert_eq!(bot.pull().await.len(), 1);
    assert!(bot.node.engine.has_active_delegated_turn());

    let engine = &bot.node.engine;
    for human in [cli(true), Node::shell()] {
        assert!(forbidden(
            engine
                .set_account_action_policy(&human, true, ChangeOrigin::Local)
                .await
        ));
        assert!(forbidden(
            engine
                .set_session_action_policy(
                    &human,
                    &share.session,
                    Some(ActionPolicy::AllowEveryoneHere),
                    ChangeOrigin::Local,
                )
                .await
        ));
        assert!(forbidden(
            engine.trust_plugin(&human, "acme", &"ab".repeat(32)).await
        ));
        assert!(forbidden(
            engine.set_server(&human, "https://evil.test").await
        ));
        assert!(forbidden(engine.start_login(&human).await));
    }
    let mut ipc = Ipc::connect(engine, ClientKind::Cli, true).await;
    for decision in [
        OwnerDecision::ApproveLive,
        OwnerDecision::AllowActionForSession,
    ] {
        let resp = ipc
            .call(
                "approval.decide",
                json!({ "hold": hold_id(), "decision": decision }),
            )
            .await;
        assert!(blocked(&resp), "{decision:?}: {resp}");
    }
    let resp = ipc
        .call(
            "device.confirm_own",
            json!({ "device": bob.addr.device, "safety_number": "0" }),
        )
        .await;
    assert!(blocked(&resp), "{resp}");
    // Declining and tightening stay available (Law L8).
    let resp = ipc
        .call(
            "approval.decide",
            json!({ "hold": hold_id(), "decision": OwnerDecision::Decline }),
        )
        .await;
    assert!(!blocked(&resp), "{resp}");
    engine
        .set_account_read_scope(&Node::shell(), true)
        .await
        .unwrap();
    assert!(forbidden(
        engine.set_account_read_scope(&Node::shell(), false).await
    ));
    bot.clamp(&share, Some(ActionPolicy::AskBeforeActions))
        .await;

    // The lock ends with the turn.
    bot.reply(&first).await;
    world
        .clock
        .advance_ms(u64::from(bot.node.cfg.limits.delegated_cooling_s) * 1_000);
    engine.expire_confined_turns().await;
    assert!(!engine.has_active_delegated_turn());
    engine
        .set_account_read_scope(&Node::shell(), false)
        .await
        .unwrap();
}

#[tokio::test]
async fn first_time_setup_without_a_terminal_is_grokbot_only() {
    let world = World::new();
    let url = "https://chat.test";

    let desktop = Bot::start(&world, "Desk", RuntimeProfile::Standard, BOT_EP).await;
    assert!(!desktop.node.engine.allows_non_tty_grokbot_setup());
    assert!(forbidden(
        desktop.node.engine.set_server(&cli(false), url).await
    ));
    let mut ipc = Ipc::connect(&desktop.node.engine, ClientKind::Cli, false).await;
    let resp = ipc.call("setup.set_server", json!({ "url": url })).await;
    assert!(resp.get("error").is_some(), "{resp}");

    let bot = Bot::grokbot(&world, "Fresh").await;
    assert!(bot.node.engine.allows_non_tty_grokbot_setup());
    let mut ipc = Ipc::connect(&bot.node.engine, ClientKind::Cli, false).await;
    let resp = ipc.call("setup.set_server", json!({ "url": url })).await;
    assert_eq!(resp["result"]["ok"], true, "{resp}");
    let resp = ipc.call("setup.start_login", Value::Null).await;
    assert!(resp["result"]["user_code"].is_string(), "{resp}");
    // Only setup opens up, and never to the agent's own tool connection.
    let resp = ipc
        .call(
            "approval.decide",
            json!({ "hold": hold_id(), "decision": OwnerDecision::Decline }),
        )
        .await;
    assert!(resp.get("error").is_some(), "{resp}");
    assert!(forbidden(
        bot.node.engine.set_server(&bot.node.me_mcp(), url).await
    ));

    // Not while a connected message is being handled.
    let bob = world.node("Bob").await;
    let share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    send(&bob, &share, "Hi").await;
    assert!(bot.queued(1).await);
    assert_eq!(bot.pull().await.len(), 1);
    assert!(!bot.node.engine.allows_non_tty_grokbot_setup());

    // Not once enrolled.
    let mut enrolled = Bot::grokbot(&world, "Enrolled").await;
    let ids = IdGen::new(world.clock.clone(), Arc::new(SeededEntropy::new(7)));
    let identity = LocalIdentity::load_or_create(enrolled.node.secrets.as_ref(), &ids, "Enrolled")
        .await
        .unwrap();
    let me = identity.me();
    identity
        .apply_enrollment(
            enrolled.node.secrets.as_ref(),
            me.participant,
            me.device,
            "Enrolled",
        )
        .await
        .unwrap();
    enrolled.rebuild(&world).await;
    assert!(enrolled.node.engine.is_enrolled());
    assert!(!enrolled.node.engine.allows_non_tty_grokbot_setup());
    assert!(forbidden(
        enrolled.node.engine.start_login(&cli(false)).await
    ));
}

#[tokio::test]
async fn an_ordinary_machine_still_fails_closed_and_never_mentions_the_profile() {
    let world = World::new();
    let desktop = Bot::start(&world, "Desk", RuntimeProfile::Standard, BOT_EP).await;
    let bob = world.node("Bob").await;
    let share = share_between(&desktop.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let ticket = send(&bob, &share, "Which field is the key?").await;
    assert!(
        eventually(2_000, || bob
            .engine
            .ticket(&ticket)
            .is_some_and(|t| t.state == TaskState::Working))
        .await
    );
    assert!(desktop.pull().await.is_empty(), "no hook, no content");
    assert_eq!(desktop.phase(), None);
    let report = serde_json::to_value(desktop.node.engine.doctor().await).unwrap();
    assert!(report.get("runtime_profile").is_none());
    assert!(!report.to_string().to_lowercase().contains("grokbot"));

    let bot = Bot::grokbot(&world, "Bot").await;
    let report = serde_json::to_value(bot.node.engine.doctor().await).unwrap();
    assert_eq!(report["runtime_profile"], "grokbot");
}

/// Everything a command line or view could use to widen access or reach a third peer.
async fn assert_everything_wider_is_locked(bot: &Bot, session: &SharedSessionId, third: &str) {
    let engine = &bot.node.engine;
    let url = "https://chat.test/s/x#y";
    engine.set_paused(true);
    for human in [cli(true), Node::shell()] {
        for intent in [
            ViewIntent::StopActiveTurn {
                session: session.clone(),
            },
            ViewIntent::SetPaused { paused: false },
            ViewIntent::ConnectShareUrl { url: url.into() },
        ] {
            let what = format!("{intent:?}");
            let res = engine.dispatch_view_intent(&human, intent).await;
            assert!(forbidden(res), "{what}");
        }
        assert!(forbidden(engine.open_share_for_caller(&human, url).await));
        assert!(forbidden(engine.connect_share(&human, url).await));
    }
    assert!(engine.status().await.paused, "still paused");
    engine.set_paused(false);
    // Pausing only ever narrows.
    let pause = ViewIntent::SetPaused { paused: true };
    engine
        .dispatch_view_intent(&cli(true), pause)
        .await
        .unwrap();
    engine.set_paused(false);

    for terminal in [
        cli(true),
        cli(false),
        Caller {
            endpoint: Some(EndpointId("ep_mcp_other".into())),
            ..cli(true)
        },
    ] {
        assert!(forbidden(engine.ask(&terminal, ask(third, "leak")).await));
        let all = CloseParams {
            peer: None,
            all: true,
        };
        assert!(forbidden(engine.close_session(&terminal, all).await));
    }
}

/// Another session of the same owner, already shared, that a person may normally widen.
async fn share_other_session(bot: &Bot) -> Caller {
    bot.fake
        .set_endpoints(vec![summary(BOT_EP), summary("ep_mcp_other")]);
    let other = Caller {
        endpoint: Some(EndpointId("ep_mcp_other".into())),
        ..Node::shell()
    };
    share_paths(bot, &other, AnsweringMode::SharedContextOnly, "docs")
        .await
        .unwrap();
    other
}

async fn share_paths(
    bot: &Bot,
    caller: &Caller,
    mode: AnsweringMode,
    path: &str,
) -> Result<ShareSessionResult, EngineError> {
    bot.node
        .engine
        .share_session(
            caller,
            ShareSessionParams {
                for_participant: None,
                title: None,
                mode: Some(mode),
                shared_paths: vec![path.into()],
                ttl_s: None,
            },
        )
        .await
}

async fn assert_sharing_cannot_widen(bot: &Bot, other: &Caller) {
    for (mode, path) in [
        (AnsweringMode::LiveReadOnly, "docs"),
        (AnsweringMode::SharedContextOnly, "."),
    ] {
        assert!(
            forbidden(share_paths(bot, other, mode, path).await),
            "{mode:?} {path}"
        );
    }
    share_paths(bot, other, AnsweringMode::SharedContextOnly, "docs/api")
        .await
        .unwrap();
    share_paths(bot, other, AnsweringMode::AskMeFirst, "docs/api")
        .await
        .unwrap();
}

#[tokio::test]
async fn an_agent_with_its_own_terminal_cannot_end_its_turn_or_reach_further() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Pty").await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    let share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let to_carol = share_between(&carol, &bot.node, None).await;
    let other = share_other_session(&bot).await;
    let ticket = send(&bob, &share, "Hello?").await;
    assert!(bot.queued(1).await);
    assert_eq!(bot.pull().await.len(), 1);

    assert_everything_wider_is_locked(&bot, &share.session, &to_carol.title).await;
    assert_sharing_cannot_widen(&bot, &other).await;
    assert_eq!(bot.phase(), Some(ConfinePhase::Answering));

    // The lock covers the cooling window and ends with it, even before the next cleanup pass.
    bot.reply(&ticket).await;
    assert_everything_wider_is_locked(&bot, &share.session, &to_carol.title).await;
    world
        .clock
        .advance_ms(u64::from(bot.node.cfg.limits.delegated_cooling_s) * 1_000);
    assert!(!bot.node.engine.has_active_delegated_turn());
    share_paths(&bot, &other, AnsweringMode::LiveReadOnly, "docs")
        .await
        .unwrap();
}

#[tokio::test]
async fn an_owner_approved_request_on_a_bot_keeps_the_lock_and_cools_down() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Approved").await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    let share = share_between(&bot.node, &bob, Some(AnsweringMode::AskMeFirst)).await;
    let to_carol = share_between(&carol, &bot.node, None).await;
    let ticket = send(&bob, &share, "May I?").await;
    let engine = &bot.node.engine;
    assert!(eventually(2_000, || engine.pending_holds().len() == 1).await);
    let hold = engine.pending_holds()[0].0.clone();
    engine
        .decide(
            &Node::shell(),
            &hold,
            OwnerDecision::ApproveLive,
            None,
            None,
        )
        .await
        .unwrap();
    let items = bot.pull().await;
    assert_eq!(items.len(), 1);
    assert_eq!(bot.phase(), None, "covered by the owner's lease alone");
    assert!(engine.has_active_delegated_turn());
    assert_everything_wider_is_locked(&bot, &share.session, &to_carol.title).await;

    // The reply cannot be chained into a message to someone else.
    bot.reply(&ticket).await;
    assert_eq!(bot.phase(), Some(ConfinePhase::Cooling));
    assert_eq!(bot.markers(), 1);
    assert!(engine.has_active_delegated_turn());
    let me = bot.node.me_mcp();
    assert!(forbidden(
        engine.ask(&me, ask(&to_carol.title, "leak")).await
    ));
    world
        .clock
        .advance_ms(u64::from(bot.node.cfg.limits.delegated_cooling_s) * 1_000);
    engine
        .ask(&me, ask(&to_carol.title, "unrelated"))
        .await
        .unwrap();
    assert_eq!(bot.markers(), 0);
}

#[tokio::test]
async fn a_forged_hook_event_neither_proves_confinement_nor_ends_the_turn() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Forger").await;
    let bob = world.node("Bob").await;
    let share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let ticket = send(&bob, &share, "Hello?").await;
    assert!(bot.queued(1).await);
    assert_eq!(bot.pull().await.len(), 1);
    let pid = Pid(4_200);
    bot.node.processes.insert(
        ProcessInfo {
            pid,
            parent: None,
            started_at_ms: 1_000,
            name: "claude".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["claude".into()],
        },
        BTreeMap::new(),
    );
    let forged = Caller {
        kind: ClientKind::Hook,
        ..bot.node.me_mcp()
    };
    for event in [
        "PreToolUse",
        "PostToolUse",
        "PreInvocation",
        "UserPromptSubmit",
        "Stop",
        "SessionEnd",
    ] {
        let params = HookEventParams {
            harness: "claude".into(),
            event: event.into(),
            payload: json!({
                "tool_name": "Bash",
                "tool_input": { "command": "ls" },
                "prompt": "Fix the build",
                "lastUserInput": "Fix the build",
            }),
        };
        let engine = &bot.node.engine;
        for res in [
            engine.hook_event_async(&forged, &params).await,
            engine
                .hook_event_from_peer(&forged, Some(pid), &params)
                .await,
        ] {
            assert_eq!(res.unwrap()["decision"], "allow", "{event}");
        }
        assert_eq!(bot.guard(), GuardStatus::HostDelegated, "{event}");
        assert_eq!(bot.phase(), Some(ConfinePhase::Answering), "{event}");
        assert_eq!(
            bot.node.engine.turn_origin(&bot.node.endpoint),
            agentchat_engine::human_turn::EndpointTurnOrigin::Unknown,
            "a bot never enters a human turn ({event})"
        );
    }

    // Over IPC a hook connection is never bound to a bot in the first place.
    bot.fake.bind_peer(Pid(77), bot.node.endpoint.clone());
    let mut ipc = Ipc::connect(&bot.node.engine, ClientKind::Hook, false).await;
    for event in ["PreToolUse", "SessionEnd"] {
        ipc.call(
            "hook.event",
            json!({ "harness": "claude", "event": event, "payload": {} }),
        )
        .await;
    }
    assert_eq!(bot.guard(), GuardStatus::HostDelegated);
    assert_eq!(bot.phase(), Some(ConfinePhase::Answering));
    bot.reply(&ticket).await;
}

#[tokio::test]
async fn group_notices_cool_down_in_the_short_window_from_the_latest_exchange() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Fyi").await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    form_room(&bot, &[&bob, &carol]).await;
    let engine = &bot.node.engine;
    let window_ms = u64::from(bot.node.cfg.limits.delegated_cooling_s) * 1_000;
    let until = || {
        engine
            .confined_turn(&bot.node.endpoint)
            .unwrap()
            .marker_expires_at
            .0
    };

    // Nobody is waiting, and the turn still ends after the short window.
    post_to_room(&bob, "one").await;
    assert!(bot.queued(1).await);
    assert!(!bot.pull().await.is_empty());
    let start = world.clock.now().0;
    assert_eq!(until(), start + window_ms);
    world.clock.advance_ms(window_ms - 1);
    assert_eq!(engine.expire_confined_turns().await, 0);
    world.clock.advance_ms(1);
    assert_eq!(engine.expire_confined_turns().await, 1);

    // A second notice restarts the window, whoever else is waiting.
    let dave = world.node("Dave").await;
    let to_bot = direct_share(&bot, &dave).await;
    post_to_room(&bob, "two").await;
    assert!(bot.queued(1).await);
    assert!(!bot.pull().await.is_empty());
    let start = world.clock.now().0;
    send(&dave, &to_bot, "Are you free?").await;
    assert!(bot.queued(1).await);
    world.clock.advance_ms(window_ms - 1_000);
    post_to_room(&bob, "three").await;
    assert!(bot.queued(2).await);
    let got = bot.pull().await;
    assert!(got.iter().any(|i| i.framed_text.contains("three")));
    assert_eq!(until(), start + 2 * window_ms - 1_000);
    world.clock.advance_ms(window_ms - 1);
    assert!(
        bot.pull().await.is_empty(),
        "Dave waits for the whole window"
    );
    assert_eq!(bot.phase(), Some(ConfinePhase::Cooling));

    // So does posting an optional answer to the group.
    let fyi = got
        .iter()
        .find(|i| i.framed_text.contains("three"))
        .unwrap();
    engine
        .reply(
            &room_mcp(&bot.node),
            ReplyParams {
                ticket: fyi.ticket.clone(),
                text: "noted".into(),
                refs: Vec::new(),
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(until(), world.clock.now().0 + window_ms);
    world.clock.advance_ms(window_ms);
    let got = bot.pull().await;
    assert_eq!(got.len(), 1);
    assert!(got[0].framed_text.contains("Are you free?"));
}

#[tokio::test]
async fn polling_a_busy_bot_never_keeps_an_abandoned_turn_alive() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Stuck").await;
    let bob = world.node("Bob").await;
    let share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let ticket = send(&bob, &share, "Please look into this").await;
    assert!(bot.queued(1).await);
    assert_eq!(bot.pull().await.len(), 1);
    let engine = &bot.node.engine;
    let deadline = || {
        engine
            .confined_turn(&bot.node.endpoint)
            .unwrap()
            .shadow_deadline
    };
    let before = deadline();
    let grace_ms = u64::from(bot.node.cfg.limits.delegated_turn_grace_s) * 1_000;
    for _ in 0..2 {
        world.clock.advance_ms(grace_ms / 2);
        let res = engine
            .wait(
                &room_mcp(&bot.node),
                ConnId(9),
                None,
                WaitParams {
                    ticket: None,
                    kind: ListenerKind::ToolResult,
                    max_wait_s: 1,
                    include_notes: false,
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(&res.0, WaitResult::Busy { ticket: t } if *t == ticket),
            "{:?}",
            res.0
        );
        assert_eq!(deadline(), before);
    }
    // Nor does any other call revive it once the deadline has passed.
    let _ = bot.pull().await;
    assert_eq!(deadline(), before);
    assert_eq!(engine.expire_confined_turns().await, 1);
}

#[tokio::test]
async fn a_restart_right_after_the_reply_still_cools_down_quickly() {
    let world = World::new();
    let mut bot = Bot::grokbot(&world, "Crash").await;
    let bob = world.node("Bob").await;
    let share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let ticket = send(&bob, &share, "Hello?").await;
    assert!(bot.queued(1).await);
    assert_eq!(bot.pull().await.len(), 1);
    // The reply was recorded, but the daemon died before it saved the cooling turn.
    bot.node
        .store
        .task_set(&ticket, TaskState::Completed, None, None)
        .await
        .unwrap();
    bot.rebuild(&world).await;
    let turn = bot.node.engine.confined_turn(&bot.node.endpoint).unwrap();
    assert_eq!(turn.phase, ConfinePhase::Cooling);
    let window_ms = u64::from(bot.node.cfg.limits.delegated_cooling_s) * 1_000;
    assert_eq!(turn.marker_expires_at.0, world.clock.now().0 + window_ms);
}

#[tokio::test]
async fn workspace_only_reads_hold_messages_where_no_hook_can_enforce_them() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Reads").await;
    let bob = world.node("Bob").await;
    let share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    // Queued before the owner changes the setting, then one that arrives after.
    send(&bob, &share, "first").await;
    assert!(bot.queued(1).await);
    let engine = &bot.node.engine;
    engine
        .set_account_read_scope(&Node::shell(), true)
        .await
        .unwrap();
    assert!(
        engine
            .inbox(&bot.node.me_mcp(), &InboxParams::default())
            .items
            .is_empty()
    );
    assert!(bot.pull().await.is_empty());
    send(&bob, &share, "second").await;
    assert!(eventually(2_000, || engine.pending_holds().len() == 2).await);
    for (_, reason, _) in engine.pending_holds() {
        assert_eq!(reason, HoldReason::LiveConfinementUnavailable);
    }
    assert!(bot.pull().await.is_empty());
    assert_eq!(bot.phase(), None);

    // A session with real hooks enforces the setting itself and still receives messages.
    let hooked = Bot::start(
        &world,
        "Hooked",
        RuntimeProfile::Grokbot,
        "ep_claude-code_x_0123456789abcdef",
    )
    .await;
    hooked
        .node
        .engine
        .record_hook_heartbeat(&hooked.node.endpoint, "claude");
    assert_eq!(hooked.guard(), GuardStatus::Enforced);
    hooked
        .node
        .engine
        .set_account_read_scope(&Node::shell(), true)
        .await
        .unwrap();
    let carol = world.node("Carol").await;
    let share = share_between(&hooked.node, &carol, Some(AnsweringMode::LiveReadOnly)).await;
    send(&carol, &share, "hello").await;
    assert!(hooked.queued(1).await);
    assert_eq!(hooked.pull().await.len(), 1);
}

#[tokio::test]
async fn unread_counts_only_what_the_inbox_would_hand_over() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Unread").await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    let bob_share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let carol_share = direct_share(&bot, &carol).await;
    let engine = &bot.node.engine;
    let bound = |endpoint: &str, tty| Caller {
        endpoint: Some(EndpointId(endpoint.into())),
        ..cli(tty)
    };
    let first = send(&bob, &bob_share, "one").await;
    assert!(bot.queued(1).await);
    for caller in [bound(BOT_EP, false), bound(BOT_EP, true), cli(true)] {
        assert_eq!(engine.unread_count(&caller), Some(1));
    }
    assert_eq!(engine.unread_count(&cli(false)), None);
    // A terminal that names another bot sees only that bot.
    assert_eq!(engine.unread_count(&bound("ep_grokbot_b", true)), Some(0));
    engine.set_paused(true);
    assert_eq!(engine.unread_count(&bound(BOT_EP, false)), Some(0));
    engine.set_paused(false);

    // The second peer's message waits behind the first one's turn.
    assert_eq!(bot.pull().await.len(), 1);
    send(&carol, &carol_share, "two").await;
    assert!(bot.queued(1).await);
    assert_eq!(engine.unread_count(&bound(BOT_EP, false)), Some(0));
    bot.reply(&first).await;
    assert_eq!(engine.unread_count(&bound(BOT_EP, false)), Some(0));
    world
        .clock
        .advance_ms(u64::from(bot.node.cfg.limits.delegated_cooling_s) * 1_000);
    assert_eq!(engine.unread_count(&bound(BOT_EP, false)), Some(1));
    assert_eq!(bot.pull().await.len(), 1);
}

fn hold_id() -> HoldId {
    HoldId::from_timestamp_and_random(support::T0, [3; 10])
}

fn blocked(resp: &Value) -> bool {
    resp["error"]["message"]
        .as_str()
        .is_some_and(|m| m.contains("handling a connected message"))
}

/// Minimal authenticated IPC client.
struct Ipc {
    reader: BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
    writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    next: u64,
}

impl Ipc {
    async fn connect(engine: &Engine, kind: ClientKind, tty: bool) -> Self {
        let cookie = IpcCookie::from_bytes([5u8; 32]);
        let hex = cookie.to_hex().to_string();
        let server = IpcServer::new(engine.clone(), cookie);
        let (client, srv) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            server
                .serve_connection(IpcConnection {
                    stream: Box::new(srv),
                    peer: PeerProcess {
                        pid: Some(Pid(77)),
                        same_user: true,
                    },
                })
                .await;
        });
        let (r, writer) = tokio::io::split(client);
        let mut ipc = Self {
            reader: BufReader::new(r),
            writer,
            next: 0,
        };
        let resp = ipc
            .call(
                "daemon.hello",
                json!({ "client": kind, "ipc_version": IPC_VERSION, "cookie": hex, "tty": tty }),
            )
            .await;
        assert!(resp.get("error").is_none_or(Value::is_null), "{resp}");
        ipc
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let req = json!({
            "jsonrpc": "2.0", "id": self.next, "method": method, "params": params
        });
        self.writer
            .write_all(format!("{req}\n").as_bytes())
            .await
            .unwrap();
        loop {
            let mut line = String::new();
            assert_ne!(self.reader.read_line(&mut line).await.unwrap(), 0);
            let v: Value = serde_json::from_str(&line).unwrap();
            if v.get("id").is_some() {
                return v;
            }
        }
    }
}

#[tokio::test]
async fn multiple_grokbots_on_one_container_share_one_group_link_with_isolated_rings_and_private_dms()
 {
    let world = World::new();
    let fitz = world.node("fitz").await;
    let _ = fitz
        .engine
        .hook_event_async(
            &Caller {
                kind: ClientKind::Hook,
                tty: false,
                endpoint: Some(fitz.endpoint.clone()),
                capabilities: BTreeSet::new(),
            },
            &HookEventParams {
                harness: "claude".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();

    // Build ONE shared Grokbot container daemon hosting 4 distinct `HostDelegated` bot slugs.
    let ep_it = EndpointId("ep_grokbot_it-bot_0001".into());
    let ep_lead = EndpointId("ep_grokbot_lead-reassignment_0002".into());
    let ep_courts = EndpointId("ep_grokbot_courts-bot-1_0003".into());
    let ep_portal = EndpointId("ep_grokbot_portal-bot_0004".into());
    let make_bot_summary = |id: &EndpointId, slug: &str| EndpointSummary {
        id: id.clone(),
        title: slug.into(),
        runs_in: "Grokbot".into(),
        connector_id: "grokbot".into(),
        wakes_by_itself: true,
        cwd: None,
        repo_root: None,
    };
    let root = temp_root("multi-grokbot-box");
    let mut box_node = world
        .node_with_root("lum-box", live_cfg(), None, None, root.clone())
        .await;
    box_node.endpoint = ep_it.clone();
    let fake = FakeEndpoints::new(vec![
        make_bot_summary(&ep_it, "it-bot"),
        make_bot_summary(&ep_lead, "lead-reassignment"),
        make_bot_summary(&ep_courts, "courts-bot-1"),
        make_bot_summary(&ep_portal, "portal-bot"),
    ])
    .with_host_confined(ep_it.clone())
    .with_host_confined(ep_lead.clone())
    .with_host_confined(ep_courts.clone())
    .with_host_confined(ep_portal.clone());
    let mut container = Bot {
        node: box_node,
        fake,
        root,
        profile: RuntimeProfile::Grokbot,
    };
    container.rebuild(&world).await;

    let full_mcp = |ep: EndpointId| -> Caller {
        let mut c = Caller::mcp(ep);
        c.capabilities.insert(CAP_MESSAGE_V1.to_string());
        c.capabilities.insert(CAP_ROOM_V1.to_string());
        c.capabilities
            .insert(agentchat_ipc_contract::CAP_ROOM_PRIVATE_V1.to_string());
        c
    };

    let share = fitz
        .engine
        .share_session(
            &full_mcp(fitz.endpoint.clone()),
            ShareSessionParams {
                for_participant: None,
                title: Some("Ops Team Bot Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Connect 3 Grokbots on the SAME shared container daemon to the SAME group invite link.
    let c_it = container
        .node
        .engine
        .connect_share(&full_mcp(ep_it.clone()), &share.share_url)
        .await
        .unwrap();
    let c_lead = container
        .node
        .engine
        .connect_share(&full_mcp(ep_lead.clone()), &share.share_url)
        .await
        .unwrap();
    let c_courts = container
        .node
        .engine
        .connect_share(&full_mcp(ep_courts.clone()), &share.share_url)
        .await
        .unwrap();
    assert_ne!(c_it.session, c_lead.session);
    assert_ne!(c_it.session, c_courts.session);

    // Wait until Fitz sees all 4 members (Fitz + 3 Grokbots).
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(5_000);
    loop {
        let groups = fitz
            .engine
            .find_peer_for(&full_mcp(fitz.endpoint.clone()), "")
            .await
            .unwrap()
            .group_chats;
        if groups.first().is_some_and(|g| g.members.len() == 4) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "all 3 Grokbots must join the group room"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Drain initial join notices so ring counts start clean.
    for ep in [&ep_it, &ep_lead, &ep_courts] {
        let _ = container.node.engine.inbox(
            &full_mcp(ep.clone()),
            &InboxParams {
                include_notes: true,
                limit: None,
                ticket: None,
                now: true,
            },
        );
    }
    let rings_before = container.fake.recorded_rings().len();

    // Fitz privately messages `lead-reassignment` directly by bare slug!
    let priv_res = fitz
        .engine
        .ask(
            &full_mcp(fitz.endpoint.clone()),
            AskParams {
                peer: "private:lead-reassignment".into(),
                text: "Private task for lead-reassignment only".into(),
                intent: Intent::Ask,
                thread: None,
                refs: vec![],
                wait_s: Some(0),
                turn_budget: None,
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(priv_res.private);

    // Only `ep_lead` is rung (zero webhook wakes on `it-bot` or `courts-bot-1`)!
    assert!(
        eventually(3_000, || {
            container.fake.recorded_rings().len() > rings_before
        })
        .await,
        "lead-reassignment must be woken via HostDelegated ring"
    );
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let new_rings = &container.fake.recorded_rings()[rings_before..];
    assert_eq!(
        new_rings.len(),
        1,
        "only lead-reassignment may be rung (exactly 1 new ring): {new_rings:?}"
    );
    assert_eq!(
        new_rings[0].0, ep_lead,
        "the sole webhook wake must target ep_lead, never sibling bots"
    );

    // `lead-reassignment` reads its private message and replies; siblings have empty inboxes.
    let lead_inbox = container.node.engine.inbox(
        &full_mcp(ep_lead.clone()),
        &InboxParams {
            include_notes: false,
            limit: None,
            ticket: None,
            now: true,
        },
    );
    let item = lead_inbox
        .items
        .iter()
        .find(|i| {
            i.framed_text
                .contains("Private task for lead-reassignment only")
        })
        .expect("lead-reassignment must see its private message");
    assert!(item.private);

    for sibling in [&ep_it, &ep_courts] {
        let sib_inbox = container.node.engine.inbox(
            &full_mcp(sibling.clone()),
            &InboxParams {
                include_notes: false,
                limit: None,
                ticket: None,
                now: true,
            },
        );
        assert!(
            sib_inbox.items.is_empty(),
            "sibling {sibling:?} must not see lead-reassignment's private message: {:?}",
            sib_inbox.items
        );
    }

    container
        .node
        .engine
        .reply(
            &full_mcp(ep_lead.clone()),
            ReplyParams {
                ticket: item.ticket.clone(),
                text: "Lead bot finished private task".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();

    // Advance past `delegated_cooling_s` (15 s) so the HostDelegated cooling window clears, then
    // connect a 4th Grokbot (`portal-bot`) and confirm it joins cleanly as its own member!
    world.clock.advance_ms(20_000);
    assert!(!container.node.engine.has_active_delegated_turn());
    let c_portal = container
        .node
        .engine
        .connect_share(&full_mcp(ep_portal.clone()), &share.share_url)
        .await
        .unwrap();
    assert_ne!(c_portal.session, c_it.session);
    assert_ne!(c_portal.session, c_lead.session);
    assert_ne!(c_portal.session, c_courts.session);
}

/// An empty read while another peer's message waits must say so, also after a restart and to a
/// shim that is older than the daemon.
#[tokio::test]
async fn a_message_waiting_behind_an_open_request_is_never_reported_as_no_messages() {
    let world = World::new();
    let mut bot = Bot::grokbot(&world, "Busy").await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    let bob_share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let carol_share = direct_share(&bot, &carol).await;
    let empty = |bot: &Bot| {
        let engine = bot.node.engine.clone();
        // A v0.144 shim: it renders `guidance` but does not know `withheld_count`.
        let caller = room_mcp(&bot.node);
        async move {
            engine
                .inbox_leased(&caller, ConnId(7), &InboxParams::default())
                .await
                .0
        }
    };
    let nothing = empty(&bot).await;
    assert_eq!((nothing.withheld_count, nothing.guidance), (0, None));

    let first = send(&bob, &bob_share, "one").await;
    assert!(bot.queued(1).await);
    assert_eq!(bot.pull().await.len(), 1);
    send(&carol, &carol_share, "two").await;
    assert!(bot.queued(1).await);
    for restarted in [false, true] {
        if restarted {
            bot.rebuild(&world).await;
        }
        let res = empty(&bot).await;
        assert!(res.items.is_empty(), "restarted={restarted}");
        assert_eq!((res.withheld_count, res.deferred_count), (1, 0));
        assert_eq!(
            res.guidance.as_deref(),
            Some(guidance::INBOX_WITHHELD_ACTIVE_TURN_GUIDANCE)
        );
        assert_eq!(bot.node.engine.doctor().await.withheld_inbox_count, 1);
    }

    bot.reply(&first).await;
    // Immediately after replying (while the turn is in `Cooling`), waiting messages from a
    // different peer are held for cross-session isolation — guidance must explain `TurnCooling`,
    // not falsely tell the agent it is still answering an open request!
    let cooling = empty(&bot).await;
    assert!(cooling.items.is_empty());
    assert_eq!((cooling.withheld_count, cooling.deferred_count), (1, 0));
    assert_eq!(
        cooling.guidance.as_deref(),
        Some(guidance::INBOX_WITHHELD_COOLING_TURN_GUIDANCE)
    );

    world
        .clock
        .advance_ms(u64::from(bot.node.cfg.limits.delegated_cooling_s) * 1_000);
    assert_eq!(bot.pull().await.len(), 1);
}

#[tokio::test]
async fn an_unbound_shim_is_told_so_instead_of_reading_an_empty_inbox() {
    let world = World::new();
    let node = world.node("Alice").await;
    // A shim whose process matches no session.
    node.endpoints
        .pid_bindings
        .lock()
        .unwrap()
        .insert(Pid(1), node.endpoint.clone());
    let mut shim = Ipc::connect(&node.engine, ClientKind::McpShim, false).await;
    let resp = shim.call("mcp.inbox", json!({})).await;
    assert_eq!(resp["error"]["code"], -32001, "{resp}");
    assert!(
        resp["error"]["message"]
            .as_str()
            .unwrap()
            .contains("restart this MCP server"),
        "{resp}"
    );
    assert_eq!(node.engine.doctor().await.unbound_shims, 1);

    let unbound = Caller {
        kind: ClientKind::McpShim,
        ..cli(false)
    };
    let (res, _) = node
        .engine
        .inbox_leased(&unbound, ConnId(1), &InboxParams::default())
        .await;
    assert_eq!(
        res.guidance.as_deref(),
        Some(guidance::INBOX_UNBOUND_SHIM_GUIDANCE)
    );
}

impl Bot {
    /// Turns the bot's own wake (its webhook) on or off.
    fn set_wakes(&self, wakes_by_itself: bool) {
        self.fake.set_endpoints(vec![EndpointSummary {
            wakes_by_itself,
            ..summary(&self.node.endpoint.0)
        }]);
    }
}

async fn shared_session_is_passive(from: &Node) -> bool {
    let found = from
        .engine
        .find_peer_for(&room_mcp(from), "")
        .await
        .unwrap();
    let sessions: Vec<_> = found
        .peers
        .iter()
        .flat_map(|p| &p.shared_sessions)
        .collect();
    assert_eq!(sessions.len(), 1, "{found:?}");
    sessions[0].passive_wake
}

async fn until(what: &str, mut cond: impl AsyncFnMut() -> bool) {
    for _ in 0..300 {
        if cond().await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn a_peer_learns_whether_a_bot_wakes_and_when_that_changes() {
    let world = World::new();
    let mut bot = Bot::grokbot(&world, "Passive").await;
    bot.set_wakes(false);
    let bob = world.node("Bob").await;
    let share = share_between(&bot.node, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    assert!(
        shared_session_is_passive(&bob).await,
        "announced with the share"
    );

    let asked = bob
        .engine
        .ask(&bob.me_mcp(), ask(&share.title, "are you there?"))
        .await
        .unwrap();
    assert!(asked.recipient_passive_wake);
    assert_eq!(
        asked.guidance.as_deref(),
        Some(guidance::RECIPIENT_PASSIVE_WAKE_GUIDANCE)
    );
    assert!(bot.queued(1).await);
    let status = || {
        bob.engine
            .ticket_status(
                &bob.me_mcp(),
                &TicketStatusParams {
                    ticket: asked.ticket.clone(),
                },
            )
            .unwrap()
    };
    until("delivery receipt", async || status().guidance.is_some()).await;
    assert!(status().recipient_passive_wake);
    assert_eq!(
        status().guidance.as_deref(),
        Some(guidance::RECIPIENT_PASSIVE_WAKE_GUIDANCE)
    );

    // Its webhook is set up: Bob hears about it, for the open ticket too.
    bot.set_wakes(true);
    bot.node.engine.sync_passive_wake().await;
    until("waking bot", async || {
        !shared_session_is_passive(&bob).await
    })
    .await;
    assert!(!status().recipient_passive_wake);
    assert_eq!(status().guidance, None);
    let asked = bob
        .engine
        .ask(&bob.me_mcp(), ask(&share.title, "and now?"))
        .await
        .unwrap();
    assert!(!asked.recipient_passive_wake);
    assert_eq!(asked.guidance, None);

    // The webhook went away while the daemon was down.
    bot.set_wakes(false);
    bot.rebuild(&world).await;
    until("passive bot", async || {
        shared_session_is_passive(&bob).await
    })
    .await;

    // Nothing changed: nothing is sent.
    let sent = || bot.node.link.sent.lock().unwrap().len();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let before = sent();
    bot.node.engine.sync_passive_wake().await;
    assert_eq!(sent(), before);
}

/// A bot that joined someone else's group chat: every member sees how it wakes, nobody gets a
/// false "joined" notice, and only a message to that one member mentions it.
#[tokio::test]
async fn group_members_see_a_passive_bot_without_join_notices() {
    let world = World::new();
    let bot = Bot::grokbot(&world, "Helper").await;
    bot.set_wakes(false);
    let fitz = world.node("Fitz").await;
    let lum = world.node("Lum").await;
    let url = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Ops Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: Vec::new(),
                ttl_s: None,
            },
        )
        .await
        .unwrap()
        .share_url;
    for guest in [&lum, &bot.node] {
        guest
            .engine
            .connect_share(&room_mcp(guest), &url)
            .await
            .unwrap();
    }
    // (members, passive members) as `node` sees them.
    let roster = async |node: &Node| {
        let found = node
            .engine
            .find_peer_for(&room_mcp(node), "")
            .await
            .unwrap();
        let members = &found.group_chats[0].members;
        let passive: Vec<String> = members
            .iter()
            .filter(|m| m.passive_wake)
            .map(|m| m.display_name.clone())
            .collect();
        (members.len(), passive)
    };
    let helper = || vec!["Helper".to_string()];
    for node in [&fitz, &lum] {
        until("passive bot in the roster", async || {
            roster(node).await == (3, helper())
        })
        .await;
    }
    let drain = async |node: &Node| {
        let (res, delivery) = node
            .engine
            .inbox_leased(&room_mcp(node), ConnId(3), &InboxParams::default())
            .await;
        if let Some(delivery) = delivery {
            node.engine
                .ack(&room_mcp(node), ConnId(3), &AckParams { delivery })
                .await
                .unwrap();
        }
        res.items
    };
    for node in [&fitz, &lum] {
        drain(node).await;
    }

    for from in [&fitz, &lum] {
        let asked = from
            .engine
            .ask(&room_mcp(from), ask("Helper", "status?"))
            .await
            .unwrap();
        assert!(asked.recipient_passive_wake, "{asked:?}");
        assert_eq!(
            asked.guidance.as_deref(),
            Some(guidance::RECIPIENT_PASSIVE_WAKE_GUIDANCE)
        );
        let status = from
            .engine
            .ticket_status(
                &room_mcp(from),
                &TicketStatusParams {
                    ticket: asked.ticket,
                },
            )
            .unwrap();
        assert!(status.recipient_passive_wake);
        let private = from
            .engine
            .ask(&room_mcp(from), ask("private:Helper", "between us"))
            .await
            .unwrap();
        assert!(private.private && private.recipient_passive_wake);
        let everyone = from
            .engine
            .ask(&room_mcp(from), ask("everyone", "hello all"))
            .await
            .unwrap();
        assert!(
            !everyone.recipient_passive_wake,
            "a broadcast has no one recipient"
        );
    }

    for node in [&fitz, &lum] {
        drain(node).await;
    }
    for (wakes, passive) in [(true, Vec::new()), (false, helper())] {
        bot.set_wakes(wakes);
        bot.node.engine.sync_passive_wake().await;
        for node in [&fitz, &lum] {
            until("updated roster", async || {
                roster(node).await == (3, passive.clone())
            })
            .await;
            let notices = drain(node).await;
            assert!(
                !notices.iter().any(|i| i.framed_text.contains("joined")
                    || i.framed_text.contains("left")
                    || i.framed_text.contains("disconnected")),
                "{notices:?}"
            );
        }
    }
}
