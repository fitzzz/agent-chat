#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test suite"
)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agentchat_engine::DaemonConfig;
use agentchat_engine::engine::{Caller, ChangeOrigin, ConnId, Engine, EngineError};
use agentchat_engine::identity::LocalIdentity;
use agentchat_engine::rng::IdGen;
use agentchat_engine::{DaemonParts, RepoAccess};
use agentchat_ipc_contract::{
    AckParams, AskParams, ClientKind, HookEventParams, InboxParams, ListenerKind, ReplyParams,
    ShareSessionParams, TicketStatusParams, WaitParams, WaitResult,
};
use agentchat_platform_api::{Pid, ProcessInfo, SecretStore as _};
use agentchat_policy::{GuardStatus, HoldReason, InboxItemKind, Limits, OwnerDecision};
use agentchat_ports::{
    AnswerError, Clock as _, EndpointId, EndpointSummary, GrepMatch, LinkKind, RepoFile,
    RepoReader, Store as _,
};
use agentchat_protocol::{
    ActionPolicy, AnsweringMode, Intent, ParticipantId, TaskId, TaskState, ThreadId, Timestamp,
};
use agentchat_server_contract::{SettingRequestDto, SettingRequestKind, SettingRequestStatus};
use agentchat_testkit::{FakeEndpoints, InMemoryStore, SeededEntropy, fake_daemon_platform};
use futures_util::future::BoxFuture;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use support::{Node, T0, World, share_between};

struct AllowRepo;

impl RepoReader for AllowRepo {
    fn list<'a, 'b>(&'a self) -> BoxFuture<'b, Result<Vec<String>, AnswerError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(vec!["a.rs".into(), "b.rs".into(), "README.md".into()]) })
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
                content: "fn main() {}\n".into(),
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
        !raw_path.contains("..") && !raw_path.starts_with('/')
    }
}

fn temp_root(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "agentchat-audit-reg-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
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
                reader: Arc::new(AllowRepo),
                policy: None,
            })
        })),
        ..DaemonConfig::default()
    };
    cfg.limits.inbox_wait_max_s = wait_s;
    cfg
}

fn hook_caller(node: &Node) -> Caller {
    Caller {
        kind: ClientKind::Hook,
        tty: false,
        endpoint: Some(node.endpoint.clone()),
        capabilities: Default::default(),
    }
}

fn insert_claude_process(node: &Node, claude_pid: u32, hook_pid: u32) -> Pid {
    node.processes.insert(
        ProcessInfo {
            pid: Pid(claude_pid),
            parent: Some(Pid(1)),
            started_at_ms: 1_000,
            name: "claude".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["claude".into()],
        },
        std::collections::BTreeMap::new(),
    );
    node.processes.insert(
        ProcessInfo {
            pid: Pid(hook_pid),
            parent: Some(Pid(claude_pid)),
            started_at_ms: 1_050,
            name: "agentchat".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["agentchat".into(), "hook".into(), "claude".into()],
        },
        std::collections::BTreeMap::new(),
    );
    Pid(hook_pid)
}

async fn prove_anchored_hook(node: &Node, claude_pid: u32, hook_pid: u32) -> Pid {
    let peer = insert_claude_process(node, claude_pid, hook_pid);
    node.engine
        .hook_event_from_peer(
            &hook_caller(node),
            Some(peer),
            &HookEventParams {
                harness: "claude".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    peer
}

/// ES-05 & ES-06: Unread auto-live requests preserve their inbound reply ticket and delivery
/// evidence across daemon restart before first inbox read, and mid-turn restart still escalates
/// `NoAnswer` on Stop.
#[tokio::test]
async fn es05_es06_unread_live_and_mid_turn_delivery_survive_restart() {
    let w = World::new();
    let root = temp_root("es05");
    let mut alice = w
        .node_with_root("Alice", live_cfg(2), None, None, root)
        .await;
    let bob = w.node("Bob").await;

    let _hook_pid = prove_anchored_hook(&alice, 4100, 4101).await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let asked = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: share.title.clone(),
                text: "Can you reply after restart?".into(),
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
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !alice.engine.queued_live_tickets(&alice.endpoint).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Restart Alice BEFORE first inbox read!
    w.restart(&mut alice).await;
    let (inbox_res, delivery) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(10), &InboxParams::default())
        .await;
    assert_eq!(inbox_res.items.len(), 1);
    let ticket = inbox_res.items[0].ticket.clone();
    if let Some(d) = delivery {
        alice
            .engine
            .ack(&alice.me_mcp(), ConnId(10), &AckParams { delivery: d })
            .await
            .unwrap();
    }
    let rep = alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket,
                text: "Yes, survived restart!".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(rep.state, TaskState::Completed);

    let settled = bob.engine.wait_ticket(&asked.ticket, 2_000).await.unwrap();
    assert_eq!(settled.state, TaskState::Completed);
    assert_eq!(
        settled.reply_text.as_deref(),
        Some("Yes, survived restart!")
    );

    // End the Cooling turn via Stop.
    let _ = alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&alice),
            Some(Pid(4101)),
            &HookEventParams {
                harness: "claude".into(),
                event: "Stop".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();

    // ES-06: Second auto-live request restarted mid-turn still nudges on first Stop, then closes
    // cleanly on second Stop with zero `NoAnswer` approval popup (Fitz 1a).
    let asked2 = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: share.title.clone(),
                text: "Will unanswered turn close cleanly after restart?".into(),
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
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !alice.engine.queued_live_tickets(&alice.endpoint).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let (inbox2, d2) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(11), &InboxParams::default())
        .await;
    assert_eq!(inbox2.items.len(), 1);
    if let Some(d) = d2 {
        alice
            .engine
            .ack(&alice.me_mcp(), ConnId(11), &AckParams { delivery: d })
            .await
            .unwrap();
    }
    w.restart(&mut alice).await;
    // First Stop nudges; second Stop closes cleanly without a `NoAnswer` approval popup.
    let first_stop = alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&alice),
            Some(Pid(4101)),
            &HookEventParams {
                harness: "claude".into(),
                event: "Stop".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    assert_eq!(first_stop["decision"], "block");
    let second_stop = alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&alice),
            Some(Pid(4101)),
            &HookEventParams {
                harness: "claude".into(),
                event: "Stop".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    assert_eq!(second_stop["decision"], "allow");
    assert!(
        alice.engine.pending_holds().is_empty(),
        "unanswered live turn must NOT pop up a NoAnswer approval hold"
    );
    assert!(alice.engine.confined_turn(&alice.endpoint).is_none());
    let alice_ticket = alice.engine.ticket(&asked2.ticket).unwrap();
    assert_eq!(alice_ticket.state, TaskState::Failed);
    assert_eq!(
        alice_ticket.reason,
        Some(agentchat_protocol::ReasonCode::Unavailable)
    );
}

/// ES-08: Large inbox backlogs (20 × 60 KiB = 1.2 MiB > 1 MiB IPC frame limit) are split into
/// frame-safe batches without losing or repeating any item.
#[tokio::test]
async fn es08_batched_inbox_fits_within_ipc_frame_limit() {
    let w = World::new();
    let payload_60k = "word ".repeat(12 * 1024);
    let alice = w
        .node_with(
            "Alice",
            DaemonConfig::default(),
            Some(support::ScriptedAnswerer::new(
                AnsweringMode::SharedContextOnly,
                &payload_60k,
                false,
            )),
            None,
        )
        .await;
    let bob = w.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::SharedContextOnly)).await;
    let max_frame = Limits::default().ipc_max_frame_bytes;

    // Queue 20 async 60 KiB replies into Bob's inbox (`wait_s: 0` so replies land in inbox).
    for i in 0..20u32 {
        let res = bob
            .engine
            .ask(
                &bob.me_mcp(),
                AskParams {
                    peer: share.title.clone(),
                    text: format!("item-{i}: please return the large fixture"),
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
        assert_eq!(res.state, TaskState::Submitted);
        assert!(
            support::eventually(3_000, || {
                bob.engine
                    .ticket(&res.ticket)
                    .is_some_and(|t| t.state == TaskState::Completed)
            })
            .await,
            "async reply {i} must arrive in Bob's inbox"
        );
    }

    let mut total_received = 0usize;
    let mut batches = 0usize;
    while total_received < 20 {
        let conn = ConnId(100 + batches as u64);
        let (res, delivery) = bob
            .engine
            .inbox_leased(
                &bob.me_mcp(),
                conn,
                &InboxParams {
                    limit: Some(100),
                    include_notes: false,
                    ticket: None,
                    now: false,
                },
            )
            .await;
        assert!(!res.items.is_empty(), "must make progress");
        let serialized_len = serde_json::to_vec(&res).unwrap().len();
        assert!(
            serialized_len < max_frame,
            "batch {batches} serialized size {serialized_len} must fit in {max_frame}"
        );
        total_received += res.items.len();
        batches += 1;
        if let Some(d) = delivery {
            bob.engine
                .ack(&bob.me_mcp(), conn, &AckParams { delivery: d })
                .await
                .unwrap();
        }
    }
    assert_eq!(total_received, 20);
    assert!(batches >= 2, "20x60KiB must split across multiple frames");
}

/// ES-09 & ES-10: Same-PC loopback with `turn_budget = 1` permits the first ask (not held as
/// over-budget), rejects the second, and preserves the exhausted budget across restart.
#[tokio::test]
async fn es09_es10_loopback_last_turn_budget_and_restart_persistence() {
    let w = World::new();
    let ep_a = EndpointId("ep-a".into());
    let ep_b = EndpointId("ep-b".into());
    let endpoints = Arc::new(FakeEndpoints::new(vec![
        EndpointSummary {
            id: ep_a.clone(),
            title: "Session A".into(),
            runs_in: "Claude Code".into(),
            connector_id: "claude-code".into(),
            wakes_by_itself: true,
            cwd: None,
            repo_root: None,
        },
        EndpointSummary {
            id: ep_b.clone(),
            title: "Session B".into(),
            runs_in: "Claude Code".into(),
            connector_id: "claude-code".into(),
            wakes_by_itself: true,
            cwd: None,
            repo_root: None,
        },
    ]));
    let store = Arc::new(InMemoryStore::new());
    let root = temp_root("es09");
    let platform = fake_daemon_platform(root.clone());
    let secrets = platform.secrets.clone();
    let ids = IdGen::new(w.clock.clone(), Arc::new(SeededEntropy::new(701)));
    let identity = LocalIdentity::load_or_create(secrets.as_ref(), &ids, "LocalUser")
        .await
        .unwrap();
    let sim = w.net.attach(identity.me(), LinkKind::Relay);
    let mut cfg = live_cfg(2);
    cfg.server_url = Some("https://chat.test".into());
    let engine = Engine::new(
        DaemonParts {
            platform,
            clock: w.clock.clone(),
            entropy: Arc::new(SeededEntropy::new(702)),
            store: store.clone(),
            link: Arc::new(sim.clone()),
            directory: Arc::new(agentchat_testkit::FakeDirectory::default()),
            endpoints: endpoints.clone(),
            answerers: vec![],
            blobs: Arc::new(agentchat_ports::NoBlobStore),
            vault: Arc::new(agentchat_testkit::MemVault::new()),
        },
        cfg.clone(),
        identity,
    );
    let bg = CancellationToken::new();
    tokio::spawn(
        engine
            .clone()
            .run_background_every(bg.clone(), Duration::from_secs(3_600)),
    );

    engine.record_hook_heartbeat(&ep_a, "claude");
    engine.record_hook_heartbeat(&ep_b, "claude");
    let shared = engine
        .share_session(
            &Caller::mcp(ep_a.clone()),
            ShareSessionParams {
                title: Some("loopback-a".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                for_participant: None,
                ttl_s: Some(3600),
            },
        )
        .await
        .unwrap();
    let _ = engine
        .connect_share(&Caller::mcp(ep_b.clone()), &shared.share_url)
        .await
        .unwrap();

    let thread = ThreadId::from_timestamp_and_random(T0 + 55, [7; 10]);
    let first = engine
        .ask(
            &Caller::mcp(ep_b.clone()),
            AskParams {
                peer: "loopback-a".into(),
                text: "First and only allowed turn".into(),
                intent: Intent::Ask,
                thread: Some(thread.clone()),
                refs: vec![],
                wait_s: Some(0),
                turn_budget: Some(1),
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(first.state, TaskState::Submitted);
    assert_eq!(first.turns_remaining, Some(0));

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !engine.queued_live_tickets(&ep_a).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        engine.pending_holds().is_empty(),
        "budget=1 first loopback turn must route, not hold"
    );

    let second = engine
        .ask(
            &Caller::mcp(ep_b.clone()),
            AskParams {
                peer: "loopback-a".into(),
                text: "Over budget turn".into(),
                intent: Intent::Ask,
                thread: Some(thread.clone()),
                refs: vec![],
                wait_s: Some(0),
                turn_budget: None,
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(second.state, TaskState::Rejected);
    assert_eq!(second.turns_remaining, Some(0));

    // Restart engine on the SAME store & secrets -> turns_remaining stays 0 (ES-10).
    bg.cancel();
    engine.shutdown();
    let mut platform2 = fake_daemon_platform(root);
    platform2.secrets = secrets.clone();
    let identity2 = LocalIdentity::load_or_create(secrets.as_ref(), &ids, "LocalUser")
        .await
        .unwrap();
    let engine2 = Engine::new(
        DaemonParts {
            platform: platform2,
            clock: w.clock.clone(),
            entropy: Arc::new(SeededEntropy::new(703)),
            store,
            link: Arc::new(sim),
            directory: Arc::new(agentchat_testkit::FakeDirectory::default()),
            endpoints,
            answerers: vec![],
            blobs: Arc::new(agentchat_ports::NoBlobStore),
            vault: Arc::new(agentchat_testkit::MemVault::new()),
        },
        cfg,
        identity2,
    );
    engine2.reconcile_on_start().await;
    assert_eq!(engine2.turns_remaining(&thread), Some(0));
}

/// ES-11 (updated for MSG-UNIFY-001): Legacy `Intent::Inform` is canonicalized to a normal
/// waking/auto-answered message, completes the sender's outbound ticket with a `Reply`, carries
/// the retired-intent guidance notice, and leaves zero lingering active interest after close.
#[tokio::test]
async fn es11_delivered_inform_completes_outbound_ticket() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let bob = w.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::SharedContextOnly)).await;

    let res = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: share.title.clone(),
                text: "FYI deployment finished.".into(),
                intent: Intent::Inform,
                thread: None,
                refs: vec![],
                wait_s: Some(2),
                turn_budget: None,
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(res.state, TaskState::Completed);
    assert!(
        res.reply_text.is_some(),
        "canonicalized inform completes via a Reply rather than a silent note Status::Completed"
    );
    assert_eq!(
        res.guidance.as_deref(),
        Some(agentchat_policy::guidance::INTENT_RETIRED_NOTICE),
        "legacy inform sends surface the retired-intent guidance notice"
    );
    let ticket = bob.engine.ticket(&res.ticket).unwrap();
    assert_eq!(ticket.intent, Intent::Ask);
    assert!(
        !ticket.is_open(),
        "completed canonicalized inform must not leave an open outbound ticket"
    );
    // Close Bob's reciprocal session and confirm zero lingering active interest from the Inform.
    bob.engine
        .close_session(
            &bob.me_mcp(),
            agentchat_ipc_contract::CloseParams {
                peer: Some(share.session.as_str().to_string()),
                all: false,
            },
        )
        .await
        .unwrap();
    assert!(
        !bob.engine.has_active_interest(&bob.endpoint).await,
        "completed inform must not keep active interest alive after close"
    );
}

/// ES-14: Switching the server URL to a different origin clears credentials from the prior origin.
#[tokio::test]
async fn es14_set_server_origin_switch_clears_old_credentials() {
    let w = World::new();
    let alice = w.node("Alice").await;
    alice
        .secrets
        .put("agentchat/bearer-token", b"secret-origin-a-token")
        .await
        .unwrap();
    alice
        .secrets
        .put("agentchat/bearer-origin", b"https://chat.test")
        .await
        .unwrap();

    alice
        .engine
        .set_server(&Node::shell(), "https://other.example")
        .await
        .unwrap();

    assert!(
        alice
            .secrets
            .get("agentchat/bearer-token")
            .await
            .unwrap()
            .is_none(),
        "bearer token from previous origin must be cleared on origin switch"
    );
    assert!(!alice.engine.is_enrolled());
}

/// ES-18: Re-sharing an existing owner session from an MCP shim rejects widening `shared_paths`
/// while permitting narrowing.
#[tokio::test]
async fn es18_mcp_reshare_blocks_folder_widening_and_allows_narrowing() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let first = alice
        .engine
        .share_session(
            &alice.me_mcp(),
            ShareSessionParams {
                title: Some("scoped".into()),
                mode: Some(AnsweringMode::SharedContextOnly),
                shared_paths: vec!["docs".into()],
                for_participant: None,
                ttl_s: Some(3600),
            },
        )
        .await
        .unwrap();

    let widen_err = alice
        .engine
        .share_session(
            &alice.me_mcp(),
            ShareSessionParams {
                title: Some("scoped".into()),
                mode: Some(AnsweringMode::SharedContextOnly),
                shared_paths: vec![".".into()],
                for_participant: None,
                ttl_s: Some(3600),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(widen_err, EngineError::Forbidden(_)));
    let rec = alice
        .store
        .get_shared_session(&first.session)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.shared_paths, vec!["docs".to_string()]);

    alice
        .engine
        .share_session(
            &alice.me_mcp(),
            ShareSessionParams {
                title: Some("scoped".into()),
                mode: Some(AnsweringMode::SharedContextOnly),
                shared_paths: vec!["docs/public".into()],
                for_participant: None,
                ttl_s: Some(3600),
            },
        )
        .await
        .unwrap();
    let narrowed = alice
        .store
        .get_shared_session(&first.session)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(narrowed.shared_paths, vec!["docs/public".to_string()]);
}

/// ES-22: Same-PC `connect_share` enforces `for_participant`.
#[tokio::test]
async fn es22_local_connect_enforces_for_participant() {
    let w = World::new();
    let ep_a = EndpointId("ep-a".into());
    let ep_b = EndpointId("ep-b".into());
    let endpoints = Arc::new(FakeEndpoints::new(vec![
        EndpointSummary {
            id: ep_a.clone(),
            title: "A".into(),
            runs_in: "Claude Code".into(),
            connector_id: "claude-code".into(),
            wakes_by_itself: true,
            cwd: None,
            repo_root: None,
        },
        EndpointSummary {
            id: ep_b.clone(),
            title: "B".into(),
            runs_in: "Claude Code".into(),
            connector_id: "claude-code".into(),
            wakes_by_itself: true,
            cwd: None,
            repo_root: None,
        },
    ]));
    let platform = fake_daemon_platform(temp_root("es22"));
    let ids = IdGen::new(w.clock.clone(), Arc::new(SeededEntropy::new(801)));
    let identity = LocalIdentity::load_or_create(platform.secrets.as_ref(), &ids, "LocalUser")
        .await
        .unwrap();
    let sim = w.net.attach(identity.me(), LinkKind::Relay);
    let cfg = DaemonConfig {
        server_url: Some("https://chat.test".into()),
        ..DaemonConfig::default()
    };
    let engine = Engine::new(
        DaemonParts {
            platform,
            clock: w.clock.clone(),
            entropy: Arc::new(SeededEntropy::new(802)),
            store: Arc::new(InMemoryStore::new()),
            link: Arc::new(sim),
            directory: Arc::new(agentchat_testkit::FakeDirectory::default()),
            endpoints,
            answerers: vec![],
            blobs: Arc::new(agentchat_ports::NoBlobStore),
            vault: Arc::new(agentchat_testkit::MemVault::new()),
        },
        cfg,
        identity,
    );

    let other_participant = ParticipantId::from_timestamp_and_random(T0, [99; 10]);
    let shared = engine
        .share_session(
            &Caller::mcp(ep_a),
            ShareSessionParams {
                title: Some("restricted".into()),
                mode: Some(AnsweringMode::AskMeFirst),
                shared_paths: vec![],
                for_participant: Some(other_participant),
                ttl_s: Some(3600),
            },
        )
        .await
        .unwrap();

    let err = engine
        .connect_share(&Caller::mcp(ep_b), &shared.share_url)
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::Forbidden(_)));
}

/// ES-24: Revoking/closing a session purges unread `ApproveLive` requests from inbox.
#[tokio::test]
async fn es24_revoke_purges_unread_approved_live_request() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let bob = w.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::AskMeFirst)).await;

    let _ = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: share.title.clone(),
                text: "Please approve live".into(),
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
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !alice.engine.pending_holds().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let hold_id = alice.engine.pending_holds()[0].0.clone();
    alice
        .engine
        .decide(
            &Node::shell(),
            &hold_id,
            OwnerDecision::ApproveLive,
            None,
            None,
        )
        .await
        .unwrap();

    alice
        .engine
        .revoke_share(&Node::shell(), &share.session)
        .await
        .unwrap();

    let (inbox, _) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(20), &InboxParams::default())
        .await;
    assert!(
        inbox
            .items
            .iter()
            .all(|i| i.item_kind != Some(InboxItemKind::Request)),
        "revoked session must not leak unread approved live requests"
    );
}

/// ES-26 & ES-28: Server `SetSessionActionPolicy` payload containing BOTH `to` and `action_policy`
/// deserializes cleanly, and clearing an explicit `Some(AskBeforeActions)` clamp when account
/// default is OFF is treated as a widening requiring local confirmation.
#[tokio::test]
async fn es26_es28_duplicate_action_policy_fields_and_strict_clamp_removal_widening() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let share = alice
        .engine
        .share_session(
            &alice.me_mcp(),
            ShareSessionParams {
                title: Some("strict-session".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                for_participant: None,
                ttl_s: Some(3600),
            },
        )
        .await
        .unwrap();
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

    w.team.lock().settings.push(SettingRequestDto {
        id: "sr-clear-strict".into(),
        device: alice.addr.device.clone(),
        kind: SettingRequestKind::SetSessionActionPolicy,
        payload: json!({
            "session": share.session,
            "to": null,
            "action_policy": null,
        }),
        status: SettingRequestStatus::Pending,
        created_at: Timestamp(T0 + 1),
    });

    alice.engine.sync_setting_requests().await.unwrap();

    let rec = alice
        .store
        .get_shared_session(&share.session)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.action_policy, Some(ActionPolicy::AskBeforeActions));
    assert_eq!(
        alice.engine.pending_settings().len(),
        1,
        "clearing strict clamp must surface for local confirmation"
    );
}

/// ES-30: Confine marker write failure rolls back live admission, withholds content, and holds
/// the request as `LiveConfinementUnavailable`.
#[tokio::test]
async fn es30_marker_write_failure_holds_instead_of_releasing_content() {
    let w = World::new();
    let root = temp_root("es30");
    let fail_writes = Arc::new(AtomicBool::new(true));
    let fail_clone = Arc::clone(&fail_writes);
    let cfg = DaemonConfig {
        write_private_file: Some(Arc::new(move |path: &Path, bytes: &[u8]| {
            if fail_clone.load(Ordering::SeqCst) {
                return Err("injected marker failure".to_string());
            }
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(path, bytes).map_err(|e| e.to_string())
        })),
        ..DaemonConfig::default()
    };
    let alice = w.node_with_root("Alice", cfg, None, None, root).await;
    let bob = w.node("Bob").await;
    let _ = prove_anchored_hook(&alice, 4200, 4201).await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    let _ = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: share.title.clone(),
                text: "Should fail closed on marker error".into(),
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
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !alice.engine.queued_live_tickets(&alice.endpoint).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let (res, delivery) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(30), &InboxParams::default())
        .await;
    assert!(
        res.items.is_empty(),
        "content must not be released when confine marker write fails"
    );
    assert!(delivery.is_none());
    let holds = alice.engine.pending_holds();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].1, HoldReason::LiveConfinementUnavailable);
}

/// ES-31, ES-32, ES-33, ES-43, ES-44, ES-57:
/// - PreToolUse shadow renewal survives restart (ES-31)
/// - Parked ActionHold survives restart & blocks premature reply (ES-33)
/// - ActionHold carries CLI confirm code & status/doctor include it (ES-43, ES-44)
/// - Late approval renews shadow deadline before releasing hold (ES-57)
/// - Parked AllowActionOnce is strictly bound to the reviewed `(tool, input)` digest (ES-32)
#[tokio::test]
async fn es31_es32_es33_es43_es44_es57_action_hold_lifecycle() {
    let w = World::new();
    let root = temp_root("es32");
    let mut alice = w
        .node_with_root("Alice", live_cfg(1), None, None, root)
        .await;
    let bob = w.node("Bob").await;
    let hook_pid = prove_anchored_hook(&alice, 4300, 4301).await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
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

    let _ = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: share.title.clone(),
                text: "Edit a.rs please".into(),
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
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !alice.engine.queued_live_tickets(&alice.endpoint).is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let (res, delivery) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(40), &InboxParams::default())
        .await;
    let ticket = res.items[0].ticket.clone();
    if let Some(d) = delivery {
        alice
            .engine
            .ack(&alice.me_mcp(), ConnId(40), &AckParams { delivery: d })
            .await
            .unwrap();
    }

    // ES-31: Advance 60s, call a benign read tool to extend shadow deadline to 180s,
    // advance to 130s (past original 120s deadline), restart -> turn MUST survive!
    w.clock.advance_ms(60_000);
    let _ = alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&alice),
            Some(hook_pid),
            &HookEventParams {
                harness: "claude".into(),
                event: "PreToolUse".into(),
                payload: json!({ "tool_name": "Read", "tool_input": { "file_path": "README.md" } }),
            },
        )
        .await
        .unwrap();
    w.clock.advance_ms(70_000);
    w.restart(&mut alice).await;
    assert!(
        alice.engine.confined_turn(&alice.endpoint).is_some(),
        "renewed shadow deadline must persist across restart (ES-31)"
    );

    // Trigger Wait-or-Park on Edit(a.rs) and let the 1s wait park it.
    let edit_a = json!({ "tool_name": "Edit", "tool_input": { "file_path": "a.rs", "old_string": "x", "new_string": "y" } });
    let blocked = alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&alice),
            Some(hook_pid),
            &HookEventParams {
                harness: "claude".into(),
                event: "PreToolUse".into(),
                payload: edit_a.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(blocked["decision"], "block");

    // ES-44: status and doctor include parked action holds.
    assert_eq!(alice.engine.status().await.pending_holds, 1);
    assert_eq!(alice.engine.doctor().await.pending_holds, 1);

    // ES-33: Restart with parked ActionHold -> card survives and premature reply stays blocked!
    w.restart(&mut alice).await;
    let pending_actions = alice.engine.pending_action_holds();
    assert_eq!(
        pending_actions.len(),
        1,
        "parked ActionHold must survive restart"
    );
    let (hold_id, card, parked) = pending_actions[0].clone();
    assert!(parked);
    let premature = alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket,
                text: "premature".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(premature, EngineError::Invalid(_)));

    // ES-43: Card carries 6-digit confirm code; CLI with wrong code is refused.
    let code = card
        .risk_chips
        .iter()
        .find_map(|c| c.label.strip_prefix("confirm code "))
        .expect("ActionHold must carry a confirm code chip")
        .to_string();
    let cli_tty = Caller {
        kind: ClientKind::Cli,
        tty: true,
        endpoint: None,
        capabilities: Default::default(),
    };
    let bad_cli = alice
        .engine
        .decide(
            &cli_tty,
            &hold_id,
            OwnerDecision::AllowActionOnce,
            None,
            Some("000000"),
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_cli, EngineError::Forbidden(_)));

    // ES-57: Advance well past shadow deadline, approve via CLI with valid code, then immediately
    // run expire_confined_turns() -> turn MUST remain active!
    w.clock.advance_ms(300_000);
    alice
        .engine
        .decide(
            &cli_tty,
            &hold_id,
            OwnerDecision::AllowActionOnce,
            None,
            Some(&code),
        )
        .await
        .unwrap();
    assert_eq!(
        alice.engine.expire_confined_turns().await,
        0,
        "late approval must renew shadow deadline before removing hold (ES-57)"
    );

    // ES-32: A DIFFERENT edit `Edit(b.rs)` must NOT consume the AllowActionOnce for `Edit(a.rs)`!
    let edit_b = json!({ "tool_name": "Edit", "tool_input": { "file_path": "b.rs", "old_string": "x", "new_string": "z" } });
    let b_resp = alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&alice),
            Some(hook_pid),
            &HookEventParams {
                harness: "claude".into(),
                event: "PreToolUse".into(),
                payload: edit_b,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        b_resp["decision"], "block",
        "different edit must not consume AllowActionOnce"
    );

    // The exact approved edit `Edit(a.rs)` MUST succeed once!
    let a_resp = alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&alice),
            Some(hook_pid),
            &HookEventParams {
                harness: "claude".into(),
                event: "PreToolUse".into(),
                payload: edit_a,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        a_resp["decision"], "allow",
        "exact approved edit must be allowed once"
    );
}

/// ES-35: Outbound tickets are hydrated into `State.tickets` on startup so `ticket_status` works
/// immediately after restart before any peer response arrives.
#[tokio::test]
async fn es35_outbound_ticket_hydrated_on_restart() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let mut bob = w.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::AskMeFirst)).await;

    bob.link.fail_sends.store(true, Ordering::SeqCst);
    let asked = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: share.title.clone(),
                text: "Offline question".into(),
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

    w.restart(&mut bob).await;
    let status = bob
        .engine
        .ticket_status(
            &bob.me_mcp(),
            &TicketStatusParams {
                ticket: asked.ticket,
            },
        )
        .unwrap();
    assert_eq!(status.state, TaskState::Submitted);
}

/// ES-36 & ES-63: Notice-only ticket wait (`ListenerKind::Channel`) omits BOTH `reply_text` AND
/// `provenance`, and leaves the durable unread reply in the inbox for normal tool retrieval.
#[tokio::test]
async fn es36_es63_notice_ticket_wait_omits_provenance_and_retains_inbox_reply() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let bob = w.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::AskMeFirst)).await;

    let asked = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: share.title.clone(),
                text: "Need a reply".into(),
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
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !alice.engine.pending_holds().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let bob_eng = bob.engine.clone();
    let bob_caller = bob.me_mcp();
    let tk = asked.ticket.clone();
    let wait_task = tokio::spawn(async move {
        bob_eng
            .wait(
                &bob_caller,
                ConnId(50),
                None,
                WaitParams {
                    ticket: Some(tk),
                    kind: ListenerKind::Channel,
                    max_wait_s: 3,
                    include_notes: false,
                },
            )
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    let hold_id = alice.engine.pending_holds()[0].0.clone();
    alice
        .engine
        .decide(
            &Node::shell(),
            &hold_id,
            OwnerDecision::SendEditedReply,
            Some("Here is the answer".into()),
            None,
        )
        .await
        .unwrap();

    let (wait_res, _) = tokio::time::timeout(Duration::from_secs(2), wait_task)
        .await
        .unwrap()
        .unwrap();
    match wait_res {
        WaitResult::Ready {
            ticket: Some(status),
            ..
        } => {
            assert_eq!(status.state, TaskState::Completed);
            assert!(
                status.reply_text.is_none(),
                "Channel wait must omit reply_text"
            );
            assert!(
                status.provenance.is_none(),
                "Channel wait must omit provenance (ES-63)"
            );
        }
        other => panic!("expected Ready with ticket status, got {other:?}"),
    }

    let (inbox, _) = bob
        .engine
        .inbox_leased(&bob.me_mcp(), ConnId(51), &InboxParams::default())
        .await;
    assert_eq!(inbox.items.len(), 1);
    assert!(inbox.items[0].framed_text.contains("Here is the answer"));
}

/// ES-40: Unbound MCP shim (`endpoint = None`) is rejected before creating tickets or consuming shares.
#[tokio::test]
async fn es40_unbound_mcp_ask_and_connect_rejected() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let bob = w.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::AskMeFirst)).await;
    let unbound = Caller {
        kind: ClientKind::McpShim,
        tty: false,
        endpoint: None,
        capabilities: Default::default(),
    };

    let ask_err = bob
        .engine
        .ask(
            &unbound,
            AskParams {
                peer: share.title.clone(),
                text: "should fail".into(),
                intent: Intent::Ask,
                thread: None,
                refs: vec![],
                wait_s: Some(0),
                turn_budget: None,
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(ask_err, EngineError::Forbidden(_)));

    let url_res = alice
        .engine
        .share_session(
            &alice.me_mcp(),
            ShareSessionParams {
                title: Some("single-use".into()),
                mode: Some(AnsweringMode::AskMeFirst),
                shared_paths: vec![],
                for_participant: None,
                ttl_s: Some(3600),
            },
        )
        .await
        .unwrap();
    let conn_err = bob
        .engine
        .connect_share(&unbound, &url_res.share_url)
        .await
        .unwrap_err();
    assert!(matches!(conn_err, EngineError::Forbidden(_)));
}

/// ES-41: Default `mcp.wait(include_notes = false)` wakes promptly when an outbound request is
/// declined remotely (non-note terminal `DaemonNotice`).
#[tokio::test]
async fn es41_default_listener_wakes_on_terminal_status_notice() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let bob = w.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::AskMeFirst)).await;

    let _ = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: share.title.clone(),
                text: "Will be declined".into(),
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
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !alice.engine.pending_holds().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let bob_eng = bob.engine.clone();
    let bob_caller = bob.me_mcp();
    let wait_task = tokio::spawn(async move {
        bob_eng
            .wait(
                &bob_caller,
                ConnId(60),
                None,
                WaitParams {
                    ticket: None,
                    kind: ListenerKind::ToolResult,
                    max_wait_s: 3,
                    include_notes: false,
                },
            )
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    let hold_id = alice.engine.pending_holds()[0].0.clone();
    alice
        .engine
        .decide(&Node::shell(), &hold_id, OwnerDecision::Decline, None, None)
        .await
        .unwrap();

    let (wait_res, _) = tokio::time::timeout(Duration::from_secs(2), wait_task)
        .await
        .unwrap()
        .unwrap();
    match wait_res {
        WaitResult::Ready { items, .. } => {
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].item_kind, Some(InboxItemKind::DaemonNotice));
        }
        other => panic!("expected Ready with terminal DaemonNotice, got {other:?}"),
    }
}

/// ES-45: Concurrent replies for the same inbound ticket can never both send.
#[tokio::test]
async fn es45_concurrent_replies_only_send_once() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let bob = w.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::AskMeFirst)).await;

    let _ = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: share.title.clone(),
                text: "Answer once".into(),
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
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !alice.engine.pending_holds().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let hold_id = alice.engine.pending_holds()[0].0.clone();
    alice
        .engine
        .decide(
            &Node::shell(),
            &hold_id,
            OwnerDecision::ApproveLive,
            None,
            None,
        )
        .await
        .unwrap();
    let (inbox, _) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(70), &InboxParams::default())
        .await;
    let ticket = inbox.items[0].ticket.clone();

    let caller = alice.me_mcp();
    let (r1, r2) = tokio::join!(
        alice.engine.reply(
            &caller,
            ReplyParams {
                ticket: ticket.clone(),
                text: "reply 1".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        ),
        alice.engine.reply(
            &caller,
            ReplyParams {
                ticket,
                text: "reply 2".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        ),
    );
    let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
    assert_eq!(ok_count, 1, "exactly one concurrent reply may succeed");
}

/// ES-51: Explicit session ID always beats a newer session whose title matches that ID, and
/// ambiguous shared names return a disambiguation error instead of silently picking the newest.
#[tokio::test]
async fn es51_explicit_id_beats_matching_title_and_ambiguous_name_rejected() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let carol = w.node("Carol").await;
    let dave = w.node("Dave").await;
    let bob = w.node("Bob").await;

    let s1 = alice
        .engine
        .share_session(
            &alice.me_mcp(),
            ShareSessionParams {
                title: Some("shared-name".into()),
                mode: Some(AnsweringMode::AskMeFirst),
                shared_paths: vec![],
                for_participant: None,
                ttl_s: Some(3600),
            },
        )
        .await
        .unwrap();
    let o1 = bob.engine.open_share(&s1.share_url).await.unwrap();
    let _ = bob
        .engine
        .wait_share_accepted(&o1.share, 2_000)
        .await
        .unwrap();

    // Carol shares a session whose title equals Alice's exact session ID!
    let s2 = carol
        .engine
        .share_session(
            &carol.me_mcp(),
            ShareSessionParams {
                title: Some(s1.session.as_str().to_string()),
                mode: Some(AnsweringMode::AskMeFirst),
                shared_paths: vec![],
                for_participant: None,
                ttl_s: Some(3600),
            },
        )
        .await
        .unwrap();
    let o2 = bob.engine.open_share(&s2.share_url).await.unwrap();
    let _ = bob
        .engine
        .wait_share_accepted(&o2.share, 2_000)
        .await
        .unwrap();

    // Querying s1's explicit session ID MUST reach s1, never Carol's s2.
    let res = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: s1.session.as_str().to_string(),
                text: "targeted by exact ID".into(),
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
    let tk = bob.engine.ticket(&res.ticket).unwrap();
    assert_eq!(tk.session.as_ref(), Some(&s1.session));

    // Dave shares a session with the same display title `"shared-name"` -> ambiguous!
    let s3 = dave
        .engine
        .share_session(
            &dave.me_mcp(),
            ShareSessionParams {
                title: Some("shared-name".into()),
                mode: Some(AnsweringMode::AskMeFirst),
                shared_paths: vec![],
                for_participant: None,
                ttl_s: Some(3600),
            },
        )
        .await
        .unwrap();
    let o3 = bob.engine.open_share(&s3.share_url).await.unwrap();
    let _ = bob
        .engine
        .wait_share_accepted(&o3.share, 2_000)
        .await
        .unwrap();

    let ambig = bob
        .engine
        .ask(
            &bob.me_mcp(),
            AskParams {
                peer: "shared-name".into(),
                text: "ambiguous".into(),
                intent: Intent::Ask,
                thread: None,
                refs: vec![],
                wait_s: Some(0),
                turn_budget: None,
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(ambig, EngineError::Invalid(m) if m.contains("multiple shared sessions")));
}

/// ES-53: Malformed view/clearance/device keys are refused without overwriting original records.
#[tokio::test]
async fn es53_malformed_keys_refused_without_overwriting() {
    let clock = Arc::new(agentchat_testkit::FakeClock::new(T0));
    let entropy = Arc::new(agentchat_testkit::SeededEntropy::new(77));
    let ids = IdGen::new(clock, entropy);
    let secrets = agentchat_testkit::FakeSecretStore::default();
    let _ = LocalIdentity::load_or_create(&secrets, &ids, "Alice")
        .await
        .unwrap();

    secrets.put("agentchat/view-key", b"corrupt").await.unwrap();
    let err = LocalIdentity::load_or_create(&secrets, &ids, "Alice")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("malformed"),
        "expected malformed key error, got {err}"
    );
    assert_eq!(
        secrets
            .get("agentchat/view-key")
            .await
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(b"corrupt".as_slice())
    );
}

/// ES-56: Production `hook_event_from_peer` with empty process ancestry stays `Unverified`.
#[tokio::test]
async fn es56_unanchored_production_hook_event_stays_unverified() {
    let w = World::new();
    let root = temp_root("es56");
    let alice = w
        .node_with_root("Alice", live_cfg(2), None, None, root)
        .await;
    let _ = alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&alice),
            Some(Pid(9999)),
            &HookEventParams {
                harness: "claude".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Unverified
    );
}

/// ES-73: An authorized request with `target: None` routes using `grant.session`.
#[tokio::test]
async fn es73_optional_target_none_routes_via_grant_session() {
    let w = World::new();
    let alice = w.node("Alice").await;
    let bob = w.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::AskMeFirst)).await;

    let body = agentchat_protocol::EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(T0 + 10, [11; 10]),
        task: TaskId::from_timestamp_and_random(T0 + 10, [12; 10]),
        seq: 0,
        hops: 0,
        target: None,
        binding_generation: 0,
        kind: agentchat_protocol::BodyKind::Request(agentchat_protocol::Request {
            intent: Intent::Ask,
            text: "Does target=None route via grant.session?".into(),
            refs: vec![],
            turn_budget: None,
            room: None,
            attachments: Vec::new(),
        }),
    };
    let hdr = agentchat_protocol::EnvelopeHeader {
        v: agentchat_protocol::PROTOCOL_VERSION,
        id: agentchat_protocol::EnvelopeId::from_timestamp_and_random(T0 + 10, [13; 10]),
        from: bob.addr.clone(),
        to: alice.addr.clone(),
        to_kem_key: alice.engine.public_keys().kem_key_id,
        grant: share.grant.clone(),
        sent_at: w.clock.now(),
        ttl_s: 600,
        suite: agentchat_protocol::CipherSuite::X25519ChaCha20,
    };
    let sealed = agentchat_crypto::seal_envelope(
        &hdr,
        &serde_json::to_vec(&body).unwrap(),
        &bob.engine.keys_snapshot(),
        &alice.engine.public_keys(),
        &mut agentchat_testkit::SeededRng::new(77),
    )
    .unwrap();
    let outcome = alice
        .engine
        .handle_incoming(agentchat_ports::Incoming {
            envelope: sealed,
            ack: agentchat_ports::AckToken {
                link: agentchat_ports::LinkKind::Relay,
                cursor: 700,
                envelope_id: hdr.id.clone(),
            },
            received_via: agentchat_ports::LinkKind::Relay,
        })
        .await;
    assert_eq!(
        outcome,
        agentchat_engine::pipeline::inbound::InboundOutcome::Processed
    );
    let holds = alice.engine.pending_holds();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].1, HoldReason::AskMeFirstMode);
}
