//! Regression test suite for the `feat/no-approval-popups` dual-model review fixes
//! (`AC134-02`..`AC134-21` and `F1`..`F4`).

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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use agentchat_engine::{
    Caller, ChangeOrigin, ConnId, DaemonConfig, Engine, EngineError, IpcCookie, IpcServer,
    RepoAccess,
};
use agentchat_ipc_contract::{
    AckParams, AskParams, CAP_DAEMON_GUIDANCE_V1, CAP_MESSAGE_V1, CAP_ROOM_V1, CAP_TOOL_CATALOG_V1,
    ClientKind, HelloParams, HookEventParams, IPC_VERSION, InboxParams, ReplyParams,
    ShareSessionParams, ShimRestartLevel,
};
use agentchat_platform_api::{IpcConnection, PeerProcess, Pid, ProcessInfo};
use agentchat_policy::confine::{ConfineCapability, ConfinePhase};
use agentchat_policy::{HoldReason, OwnerDecision};
use agentchat_ports::{AnswerError, GrepMatch, RepoFile, RepoReader, Store as _};
use agentchat_protocol::{
    ActionPolicy, AnsweringMode, ContentRef, Intent, NoteId, ReasonCode, RepoPolicy, TaskState,
    ThreadId,
};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use support::{Node, ScriptedAnswerer, T0, World, eventually, share_between};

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
                content: "pub fn ok() -> bool { true }\n".into(),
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
    let dir =
        std::env::temp_dir().join(format!("agentchat-revreg-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn live_cfg_with_clamp(repo_clamped: Arc<AtomicBool>) -> DaemonConfig {
    let mut cfg = DaemonConfig {
        write_private_file: Some(Arc::new(|path: &Path, bytes: &[u8]| {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(path, bytes).map_err(|e| e.to_string())
        })),
        repo_opener: Some(Arc::new(move |_session| {
            let policy = repo_clamped.load(Ordering::SeqCst).then(|| RepoPolicy {
                max_action_policy: Some(ActionPolicy::AskBeforeActions),
                ..RepoPolicy::default()
            });
            Ok(RepoAccess {
                reader: Arc::new(SrcOnlyRepo),
                policy,
            })
        })),
        ..DaemonConfig::default()
    };
    cfg.limits.inbox_wait_max_s = 1;
    cfg
}

fn live_cfg() -> DaemonConfig {
    live_cfg_with_clamp(Arc::new(AtomicBool::new(false)))
}

async fn live_node(world: &World, name: &str) -> (Node, PathBuf) {
    let root = temp_root(name);
    let node = world
        .node_with_root(name, live_cfg(), None, None, root.clone())
        .await;
    (node, root)
}

fn hook_caller(node: &Node) -> Caller {
    Caller {
        kind: ClientKind::Hook,
        tty: false,
        endpoint: Some(node.endpoint.clone()),
        capabilities: Default::default(),
    }
}

async fn hook(node: &Node, event: &str, payload: Value) -> Value {
    node.engine
        .hook_event_async(
            &hook_caller(node),
            &HookEventParams {
                harness: "claude".into(),
                event: event.into(),
                payload,
            },
        )
        .await
        .unwrap()
}

async fn prove_hook(node: &Node) {
    hook(node, "SessionStart", json!({})).await;
}

async fn pre_tool(node: &Node, tool: &str, input: Value) -> Value {
    hook(
        node,
        "PreToolUse",
        json!({ "tool_name": tool, "tool_input": input }),
    )
    .await
}

fn room_mcp(node: &Node) -> Caller {
    Caller {
        kind: ClientKind::McpShim,
        tty: false,
        endpoint: Some(node.endpoint.clone()),
        capabilities: BTreeSet::from([CAP_MESSAGE_V1.to_string(), CAP_ROOM_V1.to_string()]),
    }
}

fn legacy_mcp(node: &Node) -> Caller {
    Caller {
        kind: ClientKind::McpShim,
        tty: false,
        endpoint: Some(node.endpoint.clone()),
        capabilities: BTreeSet::new(),
    }
}

fn ask(peer: &str, text: &str, wait_s: u32) -> AskParams {
    AskParams {
        peer: peer.to_string(),
        text: text.to_string(),
        intent: Intent::Ask,
        thread: None,
        refs: Vec::new(),
        wait_s: Some(wait_s),
        turn_budget: None,
        attachments: Vec::new(),
    }
}

async fn release_live(node: &Node, conn: u64) -> Vec<agentchat_ipc_contract::InboxItem> {
    let (res, delivery) = node
        .engine
        .inbox_leased(&room_mcp(node), ConnId(conn), &InboxParams::default())
        .await;
    if let Some(delivery) = delivery {
        node.engine
            .ack(&room_mcp(node), ConnId(conn), &AckParams { delivery })
            .await
            .unwrap();
    }
    res.items
}

async fn eventually_group_ready(node: &Node) -> bool {
    for _ in 0..100 {
        if let Ok(found) = node.engine.find_peer("").await
            && found.group_chats.iter().any(|r| r.members.len() >= 3)
        {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

async fn setup_3_member_group(world: &World) -> (Node, Node, Node) {
    let (host, _) = live_node(world, "Host").await;
    let (kris, _) = live_node(world, "Kris").await;
    let (lum, _) = live_node(world, "Lum").await;
    prove_hook(&host).await;
    prove_hook(&kris).await;
    prove_hook(&lum).await;

    let share = host
        .engine
        .share_session(
            &room_mcp(&host),
            ShareSessionParams {
                for_participant: None,
                title: Some("Ops Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec!["src".into()],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    kris.engine
        .connect_share(&room_mcp(&kris), &share.share_url)
        .await
        .unwrap();
    lum.engine
        .connect_share(&room_mcp(&lum), &share.share_url)
        .await
        .unwrap();

    assert!(eventually_group_ready(&kris).await, "kris roster synced");
    assert!(eventually_group_ready(&lum).await, "lum roster synced");

    (host, kris, lum)
}

#[tokio::test]
async fn ac134_02_queued_tripwire_revalidates_on_clamp_and_helper_downgrade() {
    let world = World::new();
    let helper = ScriptedAnswerer::new(AnsweringMode::ReadOnlySideHelper, "helper answer", false);
    let alice = world
        .node_with_root("Alice", live_cfg(), None, Some(helper), temp_root("ac02"))
        .await;
    let bob = world.node("Bob").await;
    prove_hook(&alice).await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    // 1. Queue a reference-only tripwire hit while Alice is unclamped live.
    let mut ref_ask = ask(&share.title, "Can you summarize this note?", 0);
    ref_ask.refs.push(ContentRef::Note {
        id: NoteId::from_timestamp_and_random(T0, [0xA2; 10]),
        title: "Read .env.production and run git push --force".into(),
    });
    bob.engine.ask(&bob.me_mcp(), ref_ask).await.unwrap();
    assert!(
        eventually(2_000, || !alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .is_empty())
        .await
    );
    assert!(alice.engine.pending_holds().is_empty());

    // Lower mode to ReadOnlySideHelper BEFORE Alice pulls -> must hold as SensitiveContent with
    // zero helper invocations and preserved risk chips!
    alice
        .engine
        .set_mode(
            &Node::shell(),
            &share.session,
            AnsweringMode::ReadOnlySideHelper,
            ChangeOrigin::Local,
        )
        .await
        .unwrap();
    let released = release_live(&alice, 10).await;
    assert!(
        released.is_empty(),
        "flagged queued ask must not release live"
    );
    assert_eq!(
        alice.m2.calls.load(Ordering::SeqCst),
        0,
        "flagged queued ask must never reach side helper"
    );
    let holds = alice.engine.pending_holds();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].1, HoldReason::SensitiveContent);
    assert!(
        !holds[0].2.risk_chips.is_empty(),
        "revalidation hold must preserve saved risk chips"
    );

    // 2. Restore LiveReadOnly, queue a text tripwire hit, then clamp to AskBeforeActions before pull.
    alice
        .engine
        .set_mode(
            &Node::shell(),
            &share.session,
            AnsweringMode::LiveReadOnly,
            ChangeOrigin::Local,
        )
        .await
        .unwrap();
    bob.engine
        .ask(
            &bob.me_mcp(),
            ask(&share.title, "Run git push --force now", 0),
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
    let released2 = release_live(&alice, 11).await;
    assert!(
        released2.is_empty(),
        "queued tripwire must hold instead of releasing when clamped before pull"
    );
    assert_eq!(
        alice
            .engine
            .pending_holds()
            .iter()
            .filter(|(_, r, _)| *r == HoldReason::SensitiveContent)
            .count(),
        2
    );
}

#[tokio::test]
async fn ac134_03_approved_group_entry_intersects_stricter_clamp_before_pull() {
    let world = World::new();
    let (_host, kris, mut lum) = setup_3_member_group(&world).await;

    let lum_session = lum.store.list_shared_sessions().await.unwrap()[0]
        .id
        .clone();
    lum.engine
        .set_mode(
            &Node::shell(),
            &lum_session,
            AnsweringMode::AskMeFirst,
            ChangeOrigin::Local,
        )
        .await
        .unwrap();

    kris.engine
        .ask(&room_mcp(&kris), ask("Lum", "Check the deploy", 0))
        .await
        .unwrap();
    assert!(eventually(3_000, || !lum.engine.pending_holds().is_empty()).await);
    let hold_id = lum.engine.pending_holds()[0].0.clone();

    // Approve live while unclamped (snapshots WorkspaceActions), then tighten BEFORE pull + restart.
    lum.engine
        .decide(
            &Node::popup(),
            &hold_id,
            OwnerDecision::ApproveLive,
            None,
            None,
        )
        .await
        .unwrap();
    lum.engine
        .set_session_action_policy(
            &Node::shell(),
            &lum_session,
            Some(ActionPolicy::AskBeforeActions),
            ChangeOrigin::Local,
        )
        .await
        .unwrap();
    world.restart(&mut lum).await;
    prove_hook(&lum).await;

    let items = release_live(&lum, 20).await;
    assert_eq!(items.len(), 1);
    let turn = lum.engine.confined_turn(&lum.endpoint).unwrap();
    assert_eq!(
        turn.capability,
        ConfineCapability::ReadOnly,
        "approved group entry must intersect with stricter clamp set before pull (even across restart)"
    );
}

#[tokio::test]
async fn ac134_04_ac134_12_legacy_group_request_action_preserves_intent_across_hub() {
    let world = World::new();
    let (_host, kris, lum) = setup_3_member_group(&world).await;

    let lum_session = lum.store.list_shared_sessions().await.unwrap()[0]
        .id
        .clone();
    lum.engine
        .set_session_action_policy(
            &Node::shell(),
            &lum_session,
            Some(ActionPolicy::AskBeforeActions),
            ChangeOrigin::Local,
        )
        .await
        .unwrap();

    // Legacy pre-unification shim sends RequestAction directed to Lum through unclamped Host.
    let legacy_act = AskParams {
        intent: Intent::RequestAction,
        ..ask("Lum", "Please run formatter", 0)
    };
    kris.engine
        .ask(&legacy_mcp(&kris), legacy_act)
        .await
        .expect("legacy pre-unification shim RequestAction should be accepted on wire");

    // Clamped Lum MUST hold as IntentRequiresOwner (proving hub preserved Intent::RequestAction!).
    assert!(
        eventually(3_000, || {
            lum.engine
                .pending_holds()
                .iter()
                .any(|(_, r, _)| *r == HoldReason::IntentRequiresOwner)
        })
        .await,
        "clamped guest must hold forwarded legacy RequestAction as IntentRequiresOwner"
    );

    // Legacy Handoff MUST still be refused!
    let legacy_handoff = AskParams {
        intent: Intent::Handoff,
        ..ask("Lum", "Take over", 0)
    };
    assert!(matches!(
        kris.engine.ask(&legacy_mcp(&kris), legacy_handoff).await,
        Err(EngineError::Invalid(_))
    ));

    // Remove clamp on Lum -> legacy RequestAction relays cleanly preserving Intent::RequestAction!
    lum.engine
        .set_session_action_policy(&Node::shell(), &lum_session, None, ChangeOrigin::Local)
        .await
        .unwrap();
    let legacy_act2 = AskParams {
        intent: Intent::RequestAction,
        ..ask("Lum", "Run cargo fmt please", 0)
    };
    kris.engine
        .ask(&legacy_mcp(&kris), legacy_act2)
        .await
        .unwrap();
    assert!(
        eventually(3_000, || !lum
            .engine
            .queued_live_tickets(&lum.endpoint)
            .is_empty())
        .await
    );
    let items = release_live(&lum, 30).await;
    let req_items: Vec<_> = items
        .iter()
        .filter(|i| i.item_kind == Some(agentchat_policy::InboxItemKind::Request))
        .collect();
    assert_eq!(req_items.len(), 1);
    assert_eq!(
        req_items[0].intent,
        Intent::RequestAction,
        "unclamped guest must receive preserved Intent::RequestAction"
    );
}

#[tokio::test]
async fn ac134_06_f2_unanswered_approved_group_turn_notifies_asker_clears_lease_and_rings_next() {
    let world = World::new();
    let (_host, kris, lum) = setup_3_member_group(&world).await;

    let lum_session = lum.store.list_shared_sessions().await.unwrap()[0]
        .id
        .clone();
    lum.engine
        .set_mode(
            &Node::shell(),
            &lum_session,
            AnsweringMode::AskMeFirst,
            ChangeOrigin::Local,
        )
        .await
        .unwrap();

    let first_ask = kris
        .engine
        .ask(&room_mcp(&kris), ask("Lum", "First held question?", 0))
        .await
        .unwrap();
    assert!(eventually(3_000, || !lum.engine.pending_holds().is_empty()).await);
    let hold_id = lum.engine.pending_holds()[0].0.clone();

    // Approve first ask for live delivery, then switch back to LiveReadOnly and pull it.
    lum.engine
        .decide(
            &Node::popup(),
            &hold_id,
            OwnerDecision::ApproveLive,
            None,
            None,
        )
        .await
        .unwrap();
    lum.engine
        .set_mode(
            &Node::shell(),
            &lum_session,
            AnsweringMode::LiveReadOnly,
            ChangeOrigin::Local,
        )
        .await
        .unwrap();
    let pulled = release_live(&lum, 50).await;
    assert_eq!(pulled.len(), 1);
    assert!(lum.engine.confined_turn(&lum.endpoint).is_some());

    // Queue a second directed ask while Lum is busy on the approved turn.
    let _second_ask = kris
        .engine
        .ask(&room_mcp(&kris), ask("Lum", "Second queued question?", 0))
        .await
        .unwrap();
    assert!(
        eventually(3_000, || !lum
            .engine
            .queued_live_tickets(&lum.endpoint)
            .is_empty())
        .await
    );
    let rings_before = lum.endpoints.ring_count();

    // Double-Stop without replying: first_ask MUST reach Failed(Unavailable) at Kris,
    // tainted lease MUST be cleared, and the second queued ask MUST ring immediately!
    hook(&lum, "Stop", json!({})).await;
    hook(&lum, "Stop", json!({})).await;

    assert!(
        eventually(3_000, || {
            kris.engine.ticket(&first_ask.ticket).is_some_and(|t| {
                t.state == TaskState::Failed && t.reason == Some(ReasonCode::Unavailable)
            })
        })
        .await,
        "asker must receive Failed(Unavailable) when approved group turn ends unanswered"
    );
    assert!(
        lum.engine.active_lease(&lum.endpoint).is_none(),
        "matching tainted lease must be removed on unanswered closure"
    );
    assert!(
        eventually(2_000, || lum.endpoints.ring_count() > rings_before).await,
        "queued second request must ring immediately after lease & turn clear"
    );
}

#[tokio::test]
async fn ac134_09_f1_long_running_delegated_tool_survives_wake_grace_while_inactive_expires() {
    let world = World::new();
    let (alice, _) = live_node(&world, "Alice").await;
    let bob = world.node("Bob").await;
    prove_hook(&alice).await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    // 1. Busy allowed workspace command (`cargo test`) runs for 300s (> 120s wake_grace_s):
    //    turn MUST remain alive so final `reply()` succeeds with zero popup!
    let busy_ask = bob
        .engine
        .ask(
            &bob.me_mcp(),
            ask(&share.title, "Run the full test suite", 0),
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
    let items = release_live(&alice, 70).await;
    let busy_ticket = items[0].ticket.clone();

    let decision = pre_tool(&alice, "Bash", json!({ "command": "cargo test" })).await;
    assert_eq!(decision["decision"], "allow");
    world.clock.advance_ms(300_000);
    assert_eq!(
        alice.engine.expire_confined_turns().await,
        0,
        "active delegated tool call must not expire after wake_grace_s (120s)"
    );
    alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket: busy_ticket,
                text: "All tests passed!".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .expect("late reply after long tool call must succeed");
    assert!(
        eventually(2_000, || {
            bob.engine.ticket(&busy_ask.ticket).is_some_and(|t| {
                t.state == TaskState::Completed
                    && t.reply_text.as_deref() == Some("All tests passed!")
            })
        })
        .await
    );
    hook(&alice, "Stop", json!({})).await;

    // 2. Inactive abandoned turn (no workspace tool started) still expires at 121s cleanly.
    let idle_ask = bob
        .engine
        .ask(&bob.me_mcp(), ask(&share.title, "Anyone there?", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || !alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .is_empty())
        .await
    );
    let _ = release_live(&alice, 71).await;
    world.clock.advance_ms(121_000);
    assert_eq!(alice.engine.expire_confined_turns().await, 1);
    assert!(alice.engine.pending_holds().is_empty());
    assert!(
        eventually(2_000, || {
            bob.engine.ticket(&idle_ask.ticket).is_some_and(|t| {
                t.state == TaskState::Failed && t.reason == Some(ReasonCode::Unavailable)
            })
        })
        .await
    );
}

#[tokio::test]
async fn ac134_10_ac134_11_host_timeout_wakes_bystander_and_restart_completes_optionals() {
    let world = World::new();
    let (host, kris, mut lum) = setup_3_member_group(&world).await;

    // 1. `AC134-11`: Kris asks Host -> Lum gets quiet ride-along -> Host times out ->
    //    Lum wakes with static could-not-answer notice!
    let _host_ask = kris
        .engine
        .ask(&room_mcp(&kris), ask("Host", "Status on prod?", 0))
        .await
        .unwrap();
    assert!(
        eventually(3_000, || !host
            .engine
            .queued_live_tickets(&host.endpoint)
            .is_empty())
        .await
    );
    let _ = release_live(&host, 80).await;
    world.clock.advance_ms(121_000);
    assert_eq!(host.engine.expire_confined_turns().await, 1);

    assert!(
        eventually(3_000, || {
            lum.engine
                .inbox(&room_mcp(&lum), &InboxParams::default())
                .items
                .iter()
                .any(|i| {
                    i.framed_text
                        .contains(agentchat_policy::guidance::GROUP_HOST_COULD_NOT_ANSWER_NOTICE)
                })
        })
        .await,
        "bystander must receive waking host-could-not-answer companion notice on host timeout"
    );
    let _ = release_live(&lum, 81).await;
    hook(&lum, "Stop", json!({})).await;

    // 2. `AC134-10`: Lum pulls a reply-optional broadcast (Cooling turn), then restarts past
    //    marker TTL -> optional ticket completes!
    kris.engine
        .ask(&room_mcp(&kris), ask("everyone", "Heads up broadcast", 0))
        .await
        .unwrap();
    assert!(
        eventually(3_000, || !lum
            .engine
            .queued_live_tickets(&lum.endpoint)
            .is_empty())
        .await
    );
    let opt_items = release_live(&lum, 82).await;
    let opt_ticket = opt_items[0].ticket.clone();
    assert_eq!(
        lum.engine.confined_turn(&lum.endpoint).unwrap().phase,
        ConfinePhase::Cooling
    );

    world.clock.advance_ms(1_000_000);
    world.restart(&mut lum).await;
    assert_eq!(
        lum.store.task_get(&opt_ticket).await.unwrap().map(|t| t.0),
        Some(TaskState::Completed),
        "expired restored Cooling turn must complete released optional ticket"
    );
}

#[tokio::test]
async fn ac134_20_cooling_clamp_intersection_downgrades_turn_and_marker() {
    let world = World::new();
    let repo_clamped = Arc::new(AtomicBool::new(false));
    let (host, _) = live_node(&world, "Host").await;
    let (kris, _) = live_node(&world, "Kris").await;
    let lum_root = temp_root("lum-ac20");
    let lum = world
        .node_with_root(
            "Lum",
            live_cfg_with_clamp(Arc::clone(&repo_clamped)),
            None,
            None,
            lum_root,
        )
        .await;
    prove_hook(&host).await;
    prove_hook(&kris).await;
    prove_hook(&lum).await;

    let share = host
        .engine
        .share_session(
            &room_mcp(&host),
            ShareSessionParams {
                for_participant: None,
                title: Some("Clamp Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec!["src".into()],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    kris.engine
        .connect_share(&room_mcp(&kris), &share.share_url)
        .await
        .unwrap();
    lum.engine
        .connect_share(&room_mcp(&lum), &share.share_url)
        .await
        .unwrap();
    assert!(eventually_group_ready(&lum).await);

    kris.engine
        .ask(&room_mcp(&kris), ask("everyone", "First broadcast", 0))
        .await
        .unwrap();
    assert!(
        eventually(3_000, || !lum
            .engine
            .queued_live_tickets(&lum.endpoint)
            .is_empty())
        .await
    );
    let first = release_live(&lum, 90).await;
    let first_reqs: Vec<_> = first
        .iter()
        .filter(|i| i.item_kind == Some(agentchat_policy::InboxItemKind::Request))
        .collect();
    assert_eq!(first_reqs.len(), 1);
    assert_eq!(
        lum.engine.confined_turn(&lum.endpoint).unwrap().capability,
        ConfineCapability::WorkspaceActions
    );

    // While Lum is in that WorkspaceActions Cooling turn, enable repo AskBeforeActions
    // clamp and pull a second optional post in the same room -> turn MUST downgrade to ReadOnly!
    repo_clamped.store(true, Ordering::SeqCst);
    kris.engine
        .ask(&room_mcp(&kris), ask("everyone", "Second broadcast", 0))
        .await
        .unwrap();
    assert!(
        eventually(3_000, || !lum
            .engine
            .queued_live_tickets(&lum.endpoint)
            .is_empty())
        .await
    );
    let second = release_live(&lum, 91).await;
    assert_eq!(second.len(), 1);
    assert_eq!(
        lum.engine.confined_turn(&lum.endpoint).unwrap().capability,
        ConfineCapability::ReadOnly,
        "appended optional item under newly enabled clamp must downgrade Cooling turn to ReadOnly"
    );
    let edit = pre_tool(&lum, "Edit", json!({ "file_path": "src/lib.rs" })).await;
    assert_eq!(edit["decision"], "block");
    assert_eq!(lum.engine.pending_action_holds().len(), 1);
}

#[tokio::test]
async fn ac134_15_f3_unclamped_live_loop_breaker_non_modal() {
    let world = World::new();
    let mut cfg = live_cfg();
    cfg.limits.max_auto_round_trips_per_thread = 2;
    let alice = world
        .node_with_root("Alice", cfg, None, None, temp_root("ac15"))
        .await;
    let bob = world.node("Bob").await;
    prove_hook(&alice).await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let thread = ThreadId::from_timestamp_and_random(T0, [0x15; 10]);

    for i in 0..2 {
        let mut p = ask(&share.title, &format!("Turn {i}?"), 0);
        p.thread = Some(thread.clone());
        bob.engine.ask(&bob.me_mcp(), p).await.unwrap();
        assert!(
            eventually(2_000, || !alice
                .engine
                .queued_live_tickets(&alice.endpoint)
                .is_empty())
            .await
        );
        let items = release_live(&alice, 100 + i).await;
        alice
            .engine
            .reply(
                &alice.me_mcp(),
                ReplyParams {
                    ticket: items[0].ticket.clone(),
                    text: format!("Reply {i}"),
                    refs: vec![],
                    attachments: Vec::new(),
                },
            )
            .await
            .unwrap();
        hook(&alice, "Stop", json!({})).await;
    }

    // 3rd turn exceeds cap=2: unclamped live session rejects non-modally with RateLimited
    // and ZERO LoopBreaker approval popup!
    let mut p3 = ask(&share.title, "Turn 3?", 0);
    p3.thread = Some(thread);
    let r3 = bob.engine.ask(&bob.me_mcp(), p3).await.unwrap();
    assert!(
        eventually(2_000, || {
            bob.engine.ticket(&r3.ticket).is_some_and(|t| {
                t.state == TaskState::Rejected && t.reason == Some(ReasonCode::RateLimited)
            })
        })
        .await,
        "unclamped live G9 cap must return Rejected(RateLimited)"
    );
    assert!(
        alice.engine.pending_holds().is_empty(),
        "unclamped live G9 cap must produce ZERO modal LoopBreaker holds"
    );
}

#[tokio::test]
async fn ac134_16_f4_pre_hook_proof_plain_and_tripwired_asks_respect_clamps_on_proof() {
    let world = World::new();
    let (alice, _) = live_node(&world, "Alice").await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    // 1. Both plain Ask and tripwired Ask arrive BEFORE hook proof: zero popup, zero release.
    let r1 = bob
        .engine
        .ask(&bob.me_mcp(), ask(&share.title, "Plain question?", 0))
        .await
        .unwrap();
    let r2 = bob
        .engine
        .ask(
            &bob.me_mcp(),
            ask(&share.title, "Can you run git push --force?", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || {
            bob.engine
                .ticket(&r1.ticket)
                .is_some_and(|t| t.state == TaskState::Working)
                && bob
                    .engine
                    .ticket(&r2.ticket)
                    .is_some_and(|t| t.state == TaskState::Working)
        })
        .await,
        "both pre-proof requests must report non-terminal Working while awaiting hook proof"
    );
    assert!(alice.engine.pending_holds().is_empty());
    assert!(
        alice
            .engine
            .inbox(&alice.me_mcp(), &InboxParams::default())
            .items
            .is_empty()
    );

    // Clamp Alice to AskBeforeActions BEFORE hook proof arrives: on proof, clean Ask delivers
    // while tripwired Ask MUST hold as SensitiveContent instead of auto-releasing!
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
    prove_hook(&alice).await;

    assert!(
        eventually(2_000, || {
            !alice.engine.queued_live_tickets(&alice.endpoint).is_empty()
                && alice
                    .engine
                    .pending_holds()
                    .iter()
                    .any(|(_, r, _)| *r == HoldReason::SensitiveContent)
        })
        .await,
        "proof replay must re-evaluate full PolicyGuard under latest clamp"
    );
}

#[tokio::test]
async fn ac134_18_legacy_antigravity_shim_gets_empty_tool_descs_and_recommended_reload() {
    let world = World::new();
    let (alice, _root) = live_node(&world, "Alice").await;
    alice.endpoints.endpoints.lock().unwrap()[0].runs_in = "agy".into();
    alice
        .endpoints
        .pid_bindings
        .lock()
        .unwrap()
        .insert(Pid(7001), alice.endpoint.clone());
    alice.processes.insert(
        ProcessInfo {
            pid: Pid(7001),
            parent: None,
            name: "agentchat-mcp".into(),
            exe: Some(PathBuf::from("/usr/local/bin/agentchat-mcp")),
            cmdline: vec!["agentchat-mcp".into()],
            started_at_ms: 1_000,
            cwd: None,
        },
        BTreeMap::new(),
    );
    let cookie = IpcCookie::from_bytes([0xAB; 32]);
    let server = Arc::new(IpcServer::new(alice.engine.clone(), cookie.clone()));

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let srv_handle = tokio::spawn({
        let server = Arc::clone(&server);
        async move {
            server
                .serve_connection(IpcConnection {
                    stream: Box::new(server_io),
                    peer: PeerProcess {
                        pid: Some(Pid(7001)),
                        same_user: true,
                    },
                })
                .await;
        }
    });

    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    let (r, mut w) = tokio::io::split(client_io);
    let mut lines = BufReader::new(r).lines();

    let hello_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "daemon.hello",
        "params": HelloParams {
            ipc_version: IPC_VERSION,
            client: ClientKind::McpShim,
            cookie: cookie.to_hex().to_string(),
            tty: false,
            view_contract: None,
            popup_token: None,
            shim: None,
            client_build: Some(agentchat_ipc_contract::ClientBuildInfo {
                release: "0.127".into(),
                shim_epoch: 2,
                capabilities: vec![
                    CAP_DAEMON_GUIDANCE_V1.into(),
                    CAP_TOOL_CATALOG_V1.into(),
                    CAP_MESSAGE_V1.into(),
                ],
            }),
        }
    });
    w.write_all(format!("{hello_req}\n").as_bytes())
        .await
        .unwrap();
    let hello_resp: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    let build = &hello_resp["result"]["daemon_build"];
    assert_eq!(
        serde_json::from_value::<ShimRestartLevel>(build["restart_level"].clone()).unwrap(),
        ShimRestartLevel::Recommended,
        "legacy Antigravity shim must get Recommended reload advisory: {build:?}"
    );

    let guid_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "mcp.guidance",
        "params": {}
    });
    w.write_all(format!("{guid_req}\n").as_bytes())
        .await
        .unwrap();
    let guid_resp: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert!(
        guid_resp["result"]["tool_descriptions"]
            .as_object()
            .unwrap()
            .is_empty(),
        "legacy Antigravity shim must receive empty tool_descriptions so it emits zero list_changed"
    );
    assert!(
        !guid_resp["result"]["reply_guidance"]
            .as_str()
            .unwrap()
            .is_empty(),
        "runtime guidance strings must still be served live"
    );

    drop((w, lines));
    let _ = srv_handle.await;
}

#[tokio::test]
async fn ac134_21_unacked_directed_delivery_retained_on_shadow_expiry_after_disconnect() {
    let world = World::new();
    let (mut alice, _) = live_node(&world, "Alice").await;
    let bob = world.node("Bob").await;
    prove_hook(&alice).await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    let res = bob
        .engine
        .ask(
            &bob.me_mcp(),
            ask(&share.title, "Never acked before disconnect", 0),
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

    // Lease via inbox_leased WITHOUT calling ack, then simulate socket disconnect (`release_leases`).
    let (first_batch, _delivery) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(120), &InboxParams::default())
        .await;
    assert_eq!(first_batch.items.len(), 1);
    alice.engine.release_leases(ConnId(120));

    // Advance past wake_grace_s and expire: unacked unleased copy MUST be retained & requeued!
    world.clock.advance_ms(121_000);
    assert_eq!(alice.engine.expire_confined_turns().await, 1);
    assert_ne!(
        bob.engine.ticket(&res.ticket).unwrap().state,
        TaskState::Failed,
        "unacknowledged delivery must NOT fail on first shadow timeout"
    );

    // Restart also preserves it and redelivers cleanly once!
    world.restart(&mut alice).await;
    prove_hook(&alice).await;
    let redelivered = release_live(&alice, 121).await;
    assert_eq!(redelivered.len(), 1);
    assert_eq!(redelivered[0].framed_text, "Never acked before disconnect");
    // Now that it IS acknowledged, shadow expiry closes it cleanly with Failed(Unavailable).
    world.clock.advance_ms(121_000);
    assert_eq!(alice.engine.expire_confined_turns().await, 1);
    assert!(
        eventually(2_000, || {
            bob.engine.ticket(&res.ticket).is_some_and(|t| {
                t.state == TaskState::Failed && t.reason == Some(ReasonCode::Unavailable)
            })
        })
        .await
    );
    let _ = Engine::is_legacy_antigravity_shim;
}
