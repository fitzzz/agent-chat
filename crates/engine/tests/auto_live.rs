//! ICR AUTO-LIVE-001 end-to-end engine scenarios: zero-click live Q&A under proof-of-hook
//! confinement, Wait-or-Park action escalation, own-computer `ActGrant`s, bidirectional
//! tunnels over one grant, `NoAnswer` escalation, FIFO live queueing, turn budgets, crossing
//! asks, action-policy Law L8 rules, and the SIGTERM supervisor.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agentchat_connector_api::ProcessRef;
use agentchat_engine::live::{
    ACTION_WAIT_REASON, CONFINED_TURNS_SECRET_KEY, HOOK_PROOFS_SECRET_KEY, REPLY_FIRST_REASON,
};
use agentchat_engine::{
    Caller, ChangeOrigin, ConnId, DaemonConfig, EngineError, IpcCookie, IpcServer, RepoAccess,
};
use agentchat_ipc_contract::{
    AckParams, AskParams, ClientKind, HelloParams, HookEventParams, IPC_VERSION, InboxParams,
    ReplyParams,
};
use agentchat_platform_api::{IpcConnection, PeerProcess, Pid, ProcessInfo, SecretStore as _};
use agentchat_policy::confine::{ConfineCapability, ConfinePhase};
use agentchat_policy::{DoorbellKind, GuardStatus, HoldReason, OwnerDecision};
use agentchat_ports::{AnswerError, GrepMatch, RepoFile, RepoReader, Store as _};
use agentchat_protocol::{
    ActionPolicy, AnsweringMode, Intent, ParticipantId, ReasonCode, TaskState, ThreadId, Timestamp,
};
use agentchat_server_contract::ActivityEventKind;
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use support::{Node, T0, World, eventually, share_between};
use tokio_util::sync::CancellationToken;

/// Workspace double: everything under `src/` is inside the shared workspace.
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
            if rel_path == "src/lib.rs" {
                Ok(RepoFile {
                    rel_path: rel_path.to_string(),
                    content: "pub fn idempotency_key() -> &'static str { \"event_id\" }\n".into(),
                    commit: "abc123".into(),
                })
            } else {
                Err(AnswerError::PathDenied(rel_path.to_string()))
            }
        })
    }

    fn grep<'a, 'q, 'b>(
        &'a self,
        query: &'q str,
        _max_matches: usize,
    ) -> BoxFuture<'b, Result<Vec<GrepMatch>, AnswerError>>
    where
        'a: 'b,
        'q: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            Ok(if "event_id".contains(query) {
                vec![GrepMatch {
                    rel_path: "src/lib.rs".into(),
                    line: 1,
                    excerpt: "event_id".into(),
                }]
            } else {
                Vec::new()
            })
        })
    }

    fn check_path(&self, raw_path: &str) -> bool {
        raw_path.starts_with("src/") && !raw_path.contains("..")
    }
}

fn temp_root(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "agentchat-autolive-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Live-capable daemon config: private marker writer + workspace reader + short Wait-or-Park.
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

async fn live_node(world: &World, name: &str, wait_s: u32) -> (Node, PathBuf) {
    let root = temp_root(name);
    let node = world
        .node_with_root(name, live_cfg(wait_s), None, None, root.clone())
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

/// Releases the oldest live request to the owner's agent (`mcp.inbox`) and acks it.
async fn release_live(node: &Node, conn: u64) -> Vec<agentchat_ipc_contract::InboxItem> {
    let (res, delivery) = node
        .engine
        .inbox_leased(&node.me_mcp(), ConnId(conn), &InboxParams::default())
        .await;
    if let Some(delivery) = delivery {
        node.engine
            .ack(&node.me_mcp(), ConnId(conn), &AckParams { delivery })
            .await
            .unwrap();
    }
    res.items
}

fn marker_files(root: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(root.join("run").join("confine"))
        .map(|rd| rd.filter_map(Result::ok).map(|e| e.path()).collect())
        .unwrap_or_default()
}

#[tokio::test]
async fn live_default_fails_closed_without_proof_of_hook() {
    let world = World::new();
    let (alice, _root) = live_node(&world, "Alice", 1).await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let res = bob
        .engine
        .ask(
            &bob.me_mcp(),
            ask(&share.title, "Which field is the key?", 0),
        )
        .await
        .unwrap();
    // `AC134-16` / `F4`: Before hook proof arrives, content is NEVER released and ZERO doorbell
    // rings, AND zero modal `LiveConfinementUnavailable` approval popup is shown; once proof
    // arrives, full PolicyGuard reruns and delivers cleanly under confinement.
    assert!(
        eventually(2_000, || bob
            .engine
            .ticket(&res.ticket)
            .is_some_and(|t| { t.state == TaskState::Working }))
        .await
    );
    assert!(
        alice.engine.pending_holds().is_empty(),
        "awaiting initial hook proof must not pop up a modal hold card"
    );
    assert!(
        alice
            .engine
            .inbox(&alice.me_mcp(), &InboxParams::default())
            .items
            .is_empty(),
        "content must never be released before hook proof"
    );
    assert_eq!(
        alice.endpoints.ring_count(),
        0,
        "never rings an unconfined live agent"
    );
    // Once hook proof arrives, the queued request re-evaluates and delivers cleanly!
    prove_hook(&alice).await;
    assert!(
        eventually(2_000, || !alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .is_empty())
        .await,
        "hook proof must release queued live request under confinement"
    );
    let released = release_live(&alice, 1).await;
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].framed_text, "Which field is the key?");
    assert!(alice.engine.confined_turn(&alice.endpoint).is_some());
}

#[tokio::test]
async fn zero_click_live_question_lease_at_release_cooling_and_release() {
    let world = World::new();
    let (alice, root) = live_node(&world, "Alice", 1).await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    // Alice is also a grantee of Carol's session (third peer for hop containment).
    let carol_share = share_between(&carol, &alice, None).await;
    prove_hook(&alice).await;

    let res = bob
        .engine
        .ask(
            &bob.me_mcp(),
            ask(&share.title, "Which field is the idempotency key?", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .len()
            == 1)
        .await
    );
    // Zero clicks: no hold, a content-free LiveQuestion doorbell, no lease before release.
    assert!(alice.engine.pending_holds().is_empty());
    let (ep, bell) = alice
        .endpoints
        .rings
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert_eq!(ep, alice.endpoint);
    assert_eq!(bell.kind, DoorbellKind::LiveQuestion);
    assert!(!bell.render().contains("idempotency"));
    assert!(alice.engine.confined_turn(&alice.endpoint).is_none());
    assert!(marker_files(&root).is_empty());

    // Content release mints the confined turn + 0600 fail-closed marker.
    // Default live peer turns delegate workspace tool permissions to the host harness
    // (`WorkspaceActions`) while keeping every immutable fence enforced.
    let items = release_live(&alice, 1).await;
    assert_eq!(items.len(), 1);
    assert!(items[0].framed_text.contains("idempotency"));
    let turn = alice.engine.confined_turn(&alice.endpoint).unwrap();
    assert_eq!(turn.phase, ConfinePhase::Answering);
    assert_eq!(turn.capability, ConfineCapability::WorkspaceActions);
    let markers = marker_files(&root);
    assert_eq!(markers.len(), 1);
    let marker: Value = serde_json::from_slice(&std::fs::read(&markers[0]).unwrap()).unwrap();
    assert_eq!(marker["phase"], "answering");
    assert_eq!(marker["capability"], "workspace_actions");
    assert_eq!(marker["harness"], "claude");

    // Workspace reads, repo skill scripts, commands, and workspace edits delegate to the harness
    // with zero Agent Chat approval popups.
    assert_eq!(
        pre_tool(&alice, "Read", json!({"file_path": "src/lib.rs"})).await["decision"],
        "allow"
    );
    assert_eq!(
        pre_tool(
            &alice,
            "Bash",
            json!({"command": "python3 .codex/skills/ask-meta/scripts/meta_run.py --output json"})
        )
        .await["decision"],
        "allow"
    );
    assert_eq!(
        pre_tool(&alice, "Bash", json!({"command": "cargo test"})).await["decision"],
        "allow"
    );
    assert_eq!(
        pre_tool(&alice, "Edit", json!({"file_path": "src/lib.rs"})).await["decision"],
        "allow"
    );
    assert!(
        alice.engine.pending_action_holds().is_empty(),
        "default harness-delegated turn must not pop duplicate Agent Chat approval holds"
    );

    // Every immutable hard fence remains enforced (`HardDeny`) under WorkspaceActions.
    for (tool, input) in [
        ("Read", json!({"file_path": "/etc/passwd"})),
        ("Write", json!({"file_path": "/tmp/outside.rs"})),
        ("Write", json!({"file_path": "~/.claude/settings.json"})),
        ("Write", json!({"file_path": "~/.codex/config.toml"})),
        ("Write", json!({"file_path": "~/.gemini/settings.json"})),
        ("Write", json!({"file_path": "~/.ssh/authorized_keys"})),
        ("Bash", json!({"command": "agentchat approve hd_1"})),
        ("Bash", json!({"command": "cat ~/.ssh/id_ed25519"})),
        ("mcp__agent-chat__share_session", json!({"title": "x"})),
        (
            "mcp__agent-chat__connect",
            json!({"url": "https://evil.test/s/sh_1#v=1&k=x"}),
        ),
    ] {
        assert_eq!(
            pre_tool(&alice, tool, input.clone()).await["decision"],
            "block",
            "immutable fence must hard-deny {tool} {input}"
        );
    }
    assert!(alice.engine.pending_action_holds().is_empty());

    // Answering: no outbound asks at all.
    let err = alice
        .engine
        .ask(&alice.me_mcp(), ask("Bob", "follow-up?", 0))
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::Forbidden(_)));

    // Reply -> Cooling; Bob gets the answer; both content-free counters reach the server.
    alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket: res.ticket.clone(),
                text: "Use `event_id`.".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        alice.engine.confined_turn(&alice.endpoint).unwrap().phase,
        ConfinePhase::Cooling
    );
    assert!(
        eventually(2_000, || bob.engine.ticket(&res.ticket).unwrap().state
            == TaskState::Completed)
        .await
    );
    alice.engine.flush_activity_meta().await;
    bob.engine.flush_activity_meta().await;
    assert!(
        eventually(2_000, || {
            let team = world.team.lock();
            team.activity.iter().any(|e| {
                e.kind == ActivityEventKind::RequestReceived
                    && e.shared_session.as_ref() == Some(&share.session)
            }) && team
                .activity
                .iter()
                .any(|e| e.kind == ActivityEventKind::RequestSent && e.shared_session.is_some())
        })
        .await
    );

    // Cooling: the same connected peer can be asked; a third peer cannot (A -> B -> C).
    alice
        .engine
        .ask(&alice.me_mcp(), ask("Bob", "Anything else you need?", 0))
        .await
        .unwrap();
    let err = alice
        .engine
        .ask(&alice.me_mcp(), ask(&carol_share.title, "relay this", 0))
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::Forbidden(_)));

    // Stop releases the turn and removes the marker.
    assert_eq!(hook(&alice, "Stop", json!({})).await["decision"], "allow");
    assert!(alice.engine.confined_turn(&alice.endpoint).is_none());
    assert!(marker_files(&root).is_empty());
    assert!(alice.engine.pending_action_holds().is_empty());
}

#[tokio::test]
async fn wait_or_park_allow_continues_the_same_turn_and_fences_still_hold() {
    let world = World::new();
    let (alice, _root) = live_node(&world, "Alice", 5).await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    // Explicitly clamp this session to strict read-only so Wait-or-Park action escalation runs.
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
    bob.engine
        .ask(
            &bob.me_mcp(),
            ask(&share.title, "Can you fix the retry bug?", 0),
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
    release_live(&alice, 2).await;

    let engine = alice.engine.clone();
    let caller = hook_caller(&alice);
    let waiting = tokio::spawn(async move {
        engine
            .hook_event_async(
                &caller,
                &HookEventParams {
                    harness: "claude".into(),
                    event: "PreToolUse".into(),
                    payload: json!({"tool_name": "Edit", "tool_input": {"file_path": "src/auth.rs"}}),
                },
            )
            .await
            .unwrap()
    });
    assert!(eventually(3_000, || alice.engine.pending_action_holds().len() == 1).await);
    let (hold, card, parked) = alice.engine.pending_action_holds()[0].clone();
    assert!(!parked);
    let view = card.action_request.clone().unwrap();
    assert_eq!(view.target.as_deref(), Some("src/auth.rs"));
    assert_eq!(view.summary, "Edit `src/auth.rs`");
    assert!(view.wait_deadline_ms.is_some());
    alice
        .engine
        .decide(
            &Node::shell(),
            &hold,
            OwnerDecision::AllowActionForTurn,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(waiting.await.unwrap()["decision"], "allow");
    assert_eq!(
        alice.presence.asked.load(Ordering::SeqCst),
        0,
        "per-request Allow from the panel never asks for presence"
    );
    assert_eq!(
        alice
            .engine
            .confined_turn(&alice.endpoint)
            .unwrap()
            .capability,
        ConfineCapability::WorkspaceActions
    );
    // Same turn: further edits and commands run without another card.
    assert_eq!(
        pre_tool(&alice, "Bash", json!({"command": "cargo test"})).await["decision"],
        "allow"
    );
    assert_eq!(
        pre_tool(&alice, "Write", json!({"file_path": "src/new.rs"})).await["decision"],
        "allow"
    );
    // Immutable fences still hold under WorkspaceActions.
    assert_eq!(
        pre_tool(
            &alice,
            "Write",
            json!({"file_path": "~/.claude/settings.json"})
        )
        .await["decision"],
        "block"
    );
    assert_eq!(
        pre_tool(&alice, "Bash", json!({"command": "agentchat approve hd_1"})).await["decision"],
        "block"
    );
    assert_eq!(
        pre_tool(&alice, "Write", json!({"file_path": "/tmp/outside.rs"})).await["decision"],
        "block"
    );
    assert!(alice.engine.pending_action_holds().is_empty());
}

#[tokio::test]
async fn parked_allow_once_wakes_the_agent_with_action_approved() {
    let world = World::new();
    let (alice, _root) = live_node(&world, "Alice", 1).await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    // Explicitly clamp this session to strict read-only so Wait-or-Park action escalation runs.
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
    bob.engine
        .ask(
            &bob.me_mcp(),
            ask(&share.title, "Please bump the version", 0),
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
    release_live(&alice, 3).await;
    let parked = pre_tool(&alice, "Edit", json!({"file_path": "src/version.rs"})).await;
    assert_eq!(parked["reason"], ACTION_WAIT_REASON);
    let (hold, _, was_parked) = alice.engine.pending_action_holds()[0].clone();
    assert!(was_parked);
    let rings_before = alice.endpoints.ring_count();
    alice
        .engine
        .decide(
            &Node::popup(),
            &hold,
            OwnerDecision::AllowActionOnce,
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(alice.endpoints.ring_count(), rings_before + 1);
    let (_, bell) = alice
        .endpoints
        .rings
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert_eq!(bell.kind, DoorbellKind::ActionApproved);
    // Exactly one retry is allowed; the next action asks again.
    assert_eq!(
        pre_tool(&alice, "Edit", json!({"file_path": "src/version.rs"})).await["decision"],
        "allow"
    );
    assert_eq!(
        pre_tool(&alice, "Edit", json!({"file_path": "src/version.rs"})).await["reason"],
        ACTION_WAIT_REASON
    );
}

#[tokio::test]
async fn own_computers_policy_mints_act_grant_for_verified_own_device_only() {
    let world = World::new();
    let fitz = ParticipantId::from_timestamp_and_random(T0, [42; 10]);
    let root = temp_root("own");
    let office = world
        .node_device_with(
            fitz.clone(),
            "fitz",
            "Fitz",
            "office-pc",
            Timestamp(T0),
            None,
            live_cfg(1),
            root,
        )
        .await;
    let threadripper = world
        .node_device(fitz, "fitz", "Fitz", "workstation", Timestamp(T0), None)
        .await;
    let share = share_between(&office, &threadripper, Some(AnsweringMode::LiveReadOnly)).await;
    prove_hook(&office).await;

    // Explicit per-session `AskBeforeActions` clamp holds `RequestAction` as `IntentRequiresOwner`.
    office
        .engine
        .set_session_action_policy(
            &Node::shell(),
            &share.session,
            Some(ActionPolicy::AskBeforeActions),
            ChangeOrigin::Local,
        )
        .await
        .unwrap();
    let act = AskParams {
        intent: Intent::RequestAction,
        ..ask(&share.title, "please run the formatter", 0)
    };
    threadripper
        .engine
        .ask(&threadripper.me_mcp(), act.clone())
        .await
        .unwrap();
    assert!(eventually(2_000, || !office.engine.pending_holds().is_empty()).await);
    assert_eq!(
        office.engine.pending_holds()[0].1,
        HoldReason::IntentRequiresOwner
    );

    // Turning ON account own-computer actions needs one local confirmation (user presence) and
    // is OFF -> ON only locally (MCP shims are forbidden).
    assert!(matches!(
        office
            .engine
            .set_account_action_policy(&office.me_mcp(), true, ChangeOrigin::Local)
            .await,
        Err(EngineError::Forbidden(_))
    ));
    office
        .engine
        .set_account_action_policy(&Node::shell(), true, ChangeOrigin::Local)
        .await
        .unwrap();
    assert_eq!(office.presence.asked.load(Ordering::SeqCst), 1);
    assert_eq!(
        office
            .store
            .get_local_setting("account_allow_own_computer_actions")
            .await
            .unwrap()
            .as_deref(),
        Some("true")
    );

    // Fitz `#763 = A`: Remove the explicit per-session clamp so the session inherits
    // `AllowOwnComputers`. Another computer signed into the same account qualifies automatically
    // as `PeerOrigin::OwnComputer` and mints `ActGrant` (`g13:auto_live_act`) with zero manual
    // safety-number confirmation.
    office
        .engine
        .set_session_action_policy(&Node::shell(), &share.session, None, ChangeOrigin::Local)
        .await
        .unwrap();

    let receipts_before_own = office.store.audit_receipts().len();
    let act_own = AskParams {
        intent: Intent::RequestAction,
        ..ask(&share.title, "please run cargo fmt", 0)
    };
    threadripper
        .engine
        .ask(&threadripper.me_mcp(), act_own)
        .await
        .unwrap();
    assert!(
        eventually(2_000, || !office
            .engine
            .queued_live_tickets(&office.endpoint)
            .is_empty())
        .await
    );
    let released = release_live(&office, 3).await;
    assert_eq!(
        released[0].source,
        agentchat_policy::PeerOrigin::OwnComputer,
        "same-account device must automatically classify as OwnComputer"
    );
    let own_route_notes: Vec<Option<String>> = office.store.audit_receipts()[receipts_before_own..]
        .iter()
        .flat_map(|r| r.stages.iter())
        .filter(|s| s.stage == agentchat_policy::Stage::Route)
        .map(|s| s.note.clone())
        .collect();
    assert!(
        own_route_notes
            .iter()
            .any(|n| n.as_deref() == Some("g13:auto_live_act")),
        "same-account device under AllowOwnComputers must route g13:auto_live_act with ActGrant: {own_route_notes:?}"
    );
    let turn = office.engine.confined_turn(&office.endpoint).unwrap();
    assert_eq!(turn.capability, ConfineCapability::WorkspaceActions);
    assert_eq!(
        pre_tool(&office, "Edit", json!({"file_path": "src/fmt.rs"})).await["decision"],
        "allow"
    );
    assert!(office.engine.pending_action_holds().is_empty());
}

#[tokio::test]
async fn bidirectional_tunnel_lets_the_owner_ask_back_and_tears_down_symmetrically() {
    let world = World::new();
    let alice = world.node("Alice").await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    // Alice holds a reverse route to Bob's paired session keyed by the SAME grant.
    let routes = alice.store.list_received_shares().await.unwrap();
    let route = routes.iter().find(|r| r.grant == share.grant).unwrap();
    assert_eq!(route.owner, bob.addr);
    assert_eq!(route.peer_device_name, "Bob");
    let mirror = bob.store.grant(&share.grant).await.unwrap().unwrap();
    assert_eq!(mirror.grantee_devices, vec![alice.addr.clone()]);
    assert!(mirror.intents.contains(&Intent::RequestAction));
    let s_b = bob
        .store
        .get_shared_session(&mirror.session)
        .await
        .unwrap()
        .unwrap();
    assert!(s_b.is_grantee);
    assert_eq!(s_b.mode, AnsweringMode::LiveReadOnly);
    assert_eq!(route.session, s_b.id);

    // Alice asks Bob by device name with zero reverse share link: it reaches Bob's session
    // (held only because Bob's agent has no verified hook yet).
    let res = alice
        .engine
        .ask(&alice.me_mcp(), ask("Bob", "Which branch are you on?", 0))
        .await
        .unwrap();
    assert!(eventually(2_000, || !bob.engine.pending_holds().is_empty()).await);
    assert_eq!(
        bob.engine.pending_holds()[0].1,
        HoldReason::LiveConfinementUnavailable
    );
    assert!(
        eventually(2_000, || alice.engine.ticket(&res.ticket).unwrap().state
            == TaskState::InputRequired)
        .await
    );
    let peers = alice.engine.find_peer("Bob").await.unwrap();
    assert!(peers.peers.iter().any(|p| {
        p.shared_sessions
            .iter()
            .any(|s| s.session == s_b.id && s.device.as_deref() == Some("Bob"))
    }));

    // Bob disconnects: Alice drops the reverse route and Bob's device from the grant.
    bob.engine
        .revoke_share(&Node::shell(), &share.session)
        .await
        .unwrap();
    assert!(
        eventually(2_000, || {
            futures_util::FutureExt::now_or_never(alice.store.list_received_shares())
                .and_then(Result::ok)
                .is_some_and(|r| r.iter().all(|x| x.grant != share.grant))
        })
        .await
    );
    let g = alice.store.grant(&share.grant).await.unwrap().unwrap();
    assert!(g.revoked && g.grantee_devices.is_empty());
    assert!(
        bob.store
            .grant(&share.grant)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
}

#[tokio::test]
async fn owner_stop_revokes_the_mirrored_grant_on_the_grantee() {
    let world = World::new();
    let alice = world.node("Alice").await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let owner_session = alice
        .store
        .list_shared_sessions()
        .await
        .unwrap()
        .into_iter()
        .find(|s| !s.is_grantee)
        .unwrap();
    alice
        .engine
        .revoke_share(&Node::shell(), &owner_session.id)
        .await
        .unwrap();
    assert!(
        eventually(2_000, || {
            futures_util::FutureExt::now_or_never(bob.store.grant(&share.grant))
                .and_then(Result::ok)
                .flatten()
                .is_some_and(|g| g.revoked)
        })
        .await
    );
    // Bob's grantee-only paired session is stopped once orphaned.
    let s_b = bob
        .store
        .list_shared_sessions()
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.is_grantee)
        .unwrap();
    assert!(s_b.stopped);
    assert!(
        alice
            .store
            .list_received_shares()
            .await
            .unwrap()
            .iter()
            .all(|r| r.grant != share.grant)
    );
}

#[tokio::test]
async fn unanswered_live_turn_closes_cleanly_without_no_answer_popup_on_stop_and_shadow_timeout() {
    let world = World::new();
    let (alice, _root) = live_node(&world, "Alice", 1).await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    prove_hook(&alice).await;

    let first_ask = bob
        .engine
        .ask(&bob.me_mcp(), ask(&share.title, "First question?", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || !alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .is_empty())
        .await
    );
    release_live(&alice, 5).await;
    // First Stop nudges the agent to reply; the second ends the turn and closes the ticket cleanly
    // with ZERO `NoAnswer` approval popup (Fitz 1a).
    let first = hook(&alice, "Stop", json!({})).await;
    assert_eq!(first["decision"], "block");
    assert_eq!(first["reason"], REPLY_FIRST_REASON);
    let second = hook(&alice, "Stop", json!({"stop_hook_active": true})).await;
    assert_eq!(second["decision"], "allow");
    assert!(alice.engine.confined_turn(&alice.endpoint).is_none());
    assert!(
        alice.engine.pending_holds().is_empty(),
        "unanswered live turn must NOT emit a NoAnswer approval popup"
    );
    assert!(
        eventually(2_000, || bob.engine.ticket(&first_ask.ticket).is_some_and(
            |t| t.state == TaskState::Failed && t.reason == Some(ReasonCode::Unavailable)
        ))
        .await,
        "sender must be notified cleanly with Failed(Unavailable)"
    );

    // Shadow timer: an agent that dies mid-turn never leaves the request in limbo, and never pops
    // up a `NoAnswer` tray approval card.
    let second_ask = bob
        .engine
        .ask(&bob.me_mcp(), ask(&share.title, "Second question?", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || !alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .is_empty())
        .await
    );
    release_live(&alice, 6).await;
    world.clock.advance_ms(121_000);
    assert_eq!(alice.engine.expire_confined_turns().await, 1);
    assert!(
        alice.engine.pending_holds().is_empty(),
        "shadow timeout must NOT emit a NoAnswer approval popup"
    );
    assert!(
        eventually(2_000, || bob.engine.ticket(&second_ask.ticket).is_some_and(
            |t| t.state == TaskState::Failed && t.reason == Some(ReasonCode::Unavailable)
        ))
        .await,
        "sender must be notified cleanly on shadow timeout"
    );
}

#[tokio::test]
async fn concurrent_live_asks_queue_fifo_and_ring_after_release() {
    let world = World::new();
    let (alice, _root) = live_node(&world, "Alice", 1).await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let link = alice
        .engine
        .share_session(
            &alice.me_mcp(),
            agentchat_ipc_contract::ShareSessionParams {
                for_participant: Some(carol.addr.participant.clone()),
                title: None,
                mode: None,
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    let opened = carol.engine.open_share(&link.share_url).await.unwrap();
    let carol_share = carol
        .engine
        .wait_share_accepted(&opened.share, 3_000)
        .await
        .unwrap();
    prove_hook(&alice).await;

    let first = bob
        .engine
        .ask(&bob.me_mcp(), ask(&share.title, "Bob's question?", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .len()
            == 1)
        .await
    );
    let items = release_live(&alice, 7).await;
    assert_eq!(items[0].ticket, first.ticket);
    let rings = alice.endpoints.ring_count();
    let second = carol
        .engine
        .ask(
            &carol.me_mcp(),
            ask(&carol_share.title, "Carol's question?", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .len()
            == 1)
        .await
    );
    assert_eq!(
        alice.endpoints.ring_count(),
        rings,
        "busy endpoint: queued, not rung"
    );
    assert!(
        release_live(&alice, 8).await.is_empty(),
        "Carol waits behind Bob"
    );
    alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket: first.ticket.clone(),
                text: "done".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(
        release_live(&alice, 9).await.is_empty(),
        "Cooling admits only the same peer"
    );
    hook(&alice, "Stop", json!({})).await;
    assert_eq!(
        alice.endpoints.ring_count(),
        rings + 1,
        "next queued ask rung after release"
    );
    let items = release_live(&alice, 10).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].ticket, second.ticket);
}

#[tokio::test]
async fn human_turn_budget_is_shared_and_stops_cleanly() {
    let world = World::new();
    let alice = world.node("Alice").await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::SharedContextOnly)).await;
    let thread = ThreadId::from_timestamp_and_random(T0, [9; 10]);
    let with_budget = |text: &str, budget: Option<u16>| AskParams {
        thread: Some(thread.clone()),
        turn_budget: budget,
        ..ask(&share.title, text, 2)
    };
    let one = bob
        .engine
        .ask(&bob.me_mcp(), with_budget("q1?", Some(2)))
        .await
        .unwrap();
    assert_eq!(one.turns_remaining, Some(1));
    assert_eq!(one.state, TaskState::Completed);
    assert_eq!(
        alice.engine.turns_remaining(&thread),
        Some(1),
        "budget propagated"
    );
    let two = bob
        .engine
        .ask(&bob.me_mcp(), with_budget("q2?", None))
        .await
        .unwrap();
    assert_eq!(two.turns_remaining, Some(0));
    let three = bob
        .engine
        .ask(&bob.me_mcp(), with_budget("q3?", None))
        .await
        .unwrap();
    assert_eq!(three.state, TaskState::Rejected);
    assert_eq!(three.reason, Some(ReasonCode::RateLimited));
    // Clamped to the hard per-thread cap.
    assert_eq!(bob.engine.clamp_turn_budget(500), 20);
}

#[tokio::test]
async fn crossing_ask_returns_early_instead_of_deadlocking() {
    let world = World::new();
    let (alice, _root) = live_node(&world, "Alice", 1).await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    prove_hook(&alice).await;
    bob.engine
        .ask(&bob.me_mcp(), ask(&share.title, "Bob asks first?", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || !alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .is_empty())
        .await
    );
    // Alice's own outbound ask cannot be delivered right now (relay down): without crossing
    // detection it would block the full 5 s while Bob's question waits for her.
    alice
        .link
        .fail_sends
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let res = tokio::time::timeout(
        Duration::from_secs(3),
        alice
            .engine
            .ask(&alice.me_mcp(), ask("Bob", "Alice asks too?", 5)),
    )
    .await
    .expect("crossing ask returns early")
    .unwrap();
    assert!(matches!(
        res.state,
        TaskState::Submitted | TaskState::Working
    ));
}

#[tokio::test]
async fn action_policies_follow_law_l8_and_agents_can_never_widen() {
    let world = World::new();
    let alice = world.node("Alice").await;
    let bob = world.node("Bob").await;
    share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let session = alice
        .store
        .list_shared_sessions()
        .await
        .unwrap()
        .into_iter()
        .find(|s| !s.is_grantee)
        .unwrap();
    assert_eq!(
        alice.engine.account_action_policy(),
        ActionPolicy::AskBeforeActions
    );
    // Agents and hooks can never change action policies.
    for caller in [alice.me_mcp(), hook_caller(&alice)] {
        assert!(matches!(
            alice
                .engine
                .set_session_action_policy(
                    &caller,
                    &session.id,
                    Some(ActionPolicy::AllowEveryoneHere),
                    ChangeOrigin::Local
                )
                .await,
            Err(EngineError::Forbidden(_))
        ));
    }
    // Web widening must go through a setting request.
    assert!(matches!(
        alice
            .engine
            .set_session_action_policy(
                &Node::shell(),
                &session.id,
                Some(ActionPolicy::AllowEveryoneHere),
                ChangeOrigin::Web
            )
            .await,
        Err(EngineError::Forbidden(_))
    ));
    // Presence denied: the widening is refused.
    alice.presence.verified.store(false, Ordering::SeqCst);
    assert!(
        alice
            .engine
            .set_session_action_policy(
                &Node::shell(),
                &session.id,
                Some(ActionPolicy::AllowEveryoneHere),
                ChangeOrigin::Local
            )
            .await
            .is_err()
    );
    alice.presence.verified.store(true, Ordering::SeqCst);
    let effective = alice
        .engine
        .set_session_action_policy(
            &Node::shell(),
            &session.id,
            Some(ActionPolicy::AllowEveryoneHere),
            ChangeOrigin::Local,
        )
        .await
        .unwrap();
    assert_eq!(effective, ActionPolicy::AllowEveryoneHere);
    let asked = alice.presence.asked.load(Ordering::SeqCst);
    // Tightening (including from the web) applies at once without presence.
    alice
        .engine
        .set_session_action_policy(&Node::shell(), &session.id, None, ChangeOrigin::Web)
        .await
        .unwrap();
    assert_eq!(alice.presence.asked.load(Ordering::SeqCst), asked);
    let stored = alice
        .store
        .get_shared_session(&session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.action_policy, None);
    // Account default: OFF applies immediately; web ON is refused.
    assert!(matches!(
        alice
            .engine
            .set_account_action_policy(&Node::shell(), true, ChangeOrigin::Web)
            .await,
        Err(EngineError::Forbidden(_))
    ));
    alice
        .engine
        .set_account_action_policy(&Node::shell(), false, ChangeOrigin::Web)
        .await
        .unwrap();
}

#[tokio::test]
async fn supervisor_exits_cleanly_on_sigterm_even_when_tasks_finish_first() {
    let world = World::new();
    let alice = world.node("Alice").await;
    // Tasks that return Ok(()) the instant they observe cancellation (the old exit-1 race).
    let shutdown = CancellationToken::new();
    let a = shutdown.clone();
    let b = shutdown.clone();
    let ipc = tokio::spawn(async move { a.cancelled().await });
    let bg = tokio::spawn(async move { b.cancelled().await });
    shutdown.cancel();
    tokio::task::yield_now().await;
    assert!(
        agentchat_engine::supervise(alice.engine.clone(), shutdown, ipc, bg)
            .await
            .is_ok()
    );

    // A background loop that stops on its own while the daemon should keep running is an error.
    let shutdown = CancellationToken::new();
    let a = shutdown.clone();
    let ipc = tokio::spawn(async move { a.cancelled().await });
    let bg = tokio::spawn(async {});
    let err = agentchat_engine::supervise(alice.engine.clone(), shutdown, ipc, bg)
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("background loop exited unexpectedly")
    );
}

#[tokio::test]
async fn server_sync_tightens_action_policies_immediately_and_never_widens() {
    use agentchat_server_contract::{UserSettingsDto, web::ManagedSessionDto};

    let world = World::new();
    let alice = world.node("Alice").await;
    let bob = world.node("Bob").await;
    share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let session = alice
        .store
        .list_shared_sessions()
        .await
        .unwrap()
        .into_iter()
        .find(|s| !s.is_grantee)
        .unwrap();

    // Server advertising ON / AllowEveryoneHere MUST NEVER widen local OFF / AskBeforeActions.
    {
        let mut st = world.team.lock();
        st.user_settings = Some(UserSettingsDto {
            default_answering_mode: AnsweringMode::LiveReadOnly,
            allow_own_computer_actions: true,
            notifications_enabled: true,
            tray_count_enabled: true,
            start_at_login: true,
        });
        st.server_sessions = Some(vec![ManagedSessionDto {
            id: session.id.clone(),
            device_id: alice.addr.device.clone(),
            device_name: "Alice".into(),
            title: session.title.clone(),
            runs_in: session.runs_in.clone(),
            answering_mode: AnsweringMode::LiveReadOnly,
            wakes_by_itself: true,
            active_grants: 1,
            pending_widening_request: None,
            action_policy: Some(ActionPolicy::AllowEveryoneHere),
            effective_action_policy: ActionPolicy::AllowEveryoneHere,
            role: "owner".into(),
            pending_action_policy_request: None,
        }]);
    }
    alice.engine.sync_server_sessions().await.unwrap();
    assert_eq!(
        alice.engine.account_action_policy(),
        ActionPolicy::AskBeforeActions,
        "server must never widen account-wide own-computer actions"
    );
    let stored = alice
        .store
        .get_shared_session(&session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.action_policy, None,
        "server must never widen per-session action policy"
    );

    // Local human turns BOTH ON; then server tightens BOTH back down -> applies immediately.
    alice
        .engine
        .set_account_action_policy(&Node::shell(), true, ChangeOrigin::Local)
        .await
        .unwrap();
    alice
        .engine
        .set_session_action_policy(
            &Node::shell(),
            &session.id,
            Some(ActionPolicy::AllowEveryoneHere),
            ChangeOrigin::Local,
        )
        .await
        .unwrap();
    {
        let mut st = world.team.lock();
        st.user_settings
            .as_mut()
            .unwrap()
            .allow_own_computer_actions = false;
        let row = &mut st.server_sessions.as_mut().unwrap()[0];
        row.action_policy = Some(ActionPolicy::AskBeforeActions);
        row.effective_action_policy = ActionPolicy::AskBeforeActions;
    }
    let applied = alice.engine.sync_server_sessions().await.unwrap();
    assert!(applied >= 2);
    assert_eq!(
        alice.engine.account_action_policy(),
        ActionPolicy::AskBeforeActions,
        "web OFF must tighten local account policy immediately"
    );
    let stored = alice
        .store
        .get_shared_session(&session.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.action_policy,
        Some(ActionPolicy::AskBeforeActions),
        "web session policy tightening must apply locally immediately"
    );
}

#[tokio::test]
async fn connect_share_creates_one_grantee_session_and_routes_both_ways() {
    let world = World::new();
    let (alice, _root_a) = live_node(&world, "Alice", 2).await;
    let (bob, _root_b) = live_node(&world, "Bob", 2).await;
    hook(&alice, "SessionStart", json!({})).await;
    hook(&bob, "SessionStart", json!({})).await;

    let shared = alice
        .engine
        .share_session(
            &alice.me_mcp(),
            agentchat_ipc_contract::ShareSessionParams {
                title: Some("Sync check".into()),
                mode: None,
                for_participant: None,
                ttl_s: None,
                shared_paths: Vec::new(),
            },
        )
        .await
        .unwrap();

    // Direct `connect_share` must pair ONCE without racing `complete_pending_pair`.
    let connected = bob
        .engine
        .connect_share(&bob.me_mcp(), &shared.share_url)
        .await
        .unwrap();
    assert!(connected.bidirectional);
    let bob_sessions = bob.store.list_shared_sessions().await.unwrap();
    assert_eq!(
        bob_sessions.len(),
        1,
        "connect_share must create exactly one grantee session"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let alice_route = loop {
        let routes = alice.store.list_received_shares().await.unwrap();
        if let Some(r) = routes.into_iter().next() {
            break r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "owner never received reverse route from SessionConnect"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let bob_grant = bob.store.grant(&alice_route.grant).await.unwrap().unwrap();
    assert_eq!(
        alice_route.session, bob_grant.session,
        "owner's reverse route must match grantee's stored mirror grant session"
    );

    // Owner (`alice`) asks grantee (`bob`) first: must arrive zero-click without g4:no_grant.
    let target = alice_route.session.to_string();
    let res = alice
        .engine
        .ask(&alice.me_mcp(), ask(&target, "What time?", 0))
        .await
        .unwrap();
    assert_ne!(res.state, TaskState::Rejected);
    assert!(
        eventually(2_000, || !bob
            .engine
            .queued_live_tickets(&bob.endpoint)
            .is_empty())
        .await,
        "grantee must receive owner's ask zero-click over the paired tunnel"
    );
}

fn insert_paseo_claude_hook_tree(node: &Node, claude_pid: u32, claude_started_ms: u64) -> Pid {
    let hook_pid = claude_pid + 2;
    let sh_pid = claude_pid + 1;
    node.processes.insert(
        ProcessInfo {
            pid: Pid(1),
            parent: None,
            started_at_ms: 10,
            name: "systemd".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["systemd".into()],
        },
        BTreeMap::new(),
    );
    node.processes.insert(
        ProcessInfo {
            pid: Pid(50),
            parent: Some(Pid(1)),
            started_at_ms: 100,
            name: "paseo".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["paseo".into(), "daemon".into()],
        },
        BTreeMap::new(),
    );
    node.processes.insert(
        ProcessInfo {
            pid: Pid(claude_pid),
            parent: Some(Pid(50)),
            started_at_ms: claude_started_ms,
            name: "claude".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["claude".into()],
        },
        BTreeMap::new(),
    );
    node.processes.insert(
        ProcessInfo {
            pid: Pid(sh_pid),
            parent: Some(Pid(claude_pid)),
            started_at_ms: claude_started_ms + 50,
            name: "sh".into(),
            exe: None,
            cwd: None,
            cmdline: vec![
                "sh".into(),
                "-c".into(),
                "agentchat hook claude SessionStart".into(),
            ],
        },
        BTreeMap::new(),
    );
    node.processes.insert(
        ProcessInfo {
            pid: Pid(hook_pid),
            parent: Some(Pid(sh_pid)),
            started_at_ms: claude_started_ms + 55,
            name: "agentchat".into(),
            exe: None,
            cwd: None,
            cmdline: vec![
                "agentchat".into(),
                "hook".into(),
                "claude".into(),
                "SessionStart".into(),
            ],
        },
        BTreeMap::new(),
    );
    Pid(hook_pid)
}

async fn prove_hook_with_peer(node: &Node, peer_pid: Pid) {
    node.engine
        .hook_event_from_peer(
            &hook_caller(node),
            Some(peer_pid),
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
async fn hook_proof_persists_across_daemon_restart_with_live_process_and_routes_zero_click() {
    let world = World::new();
    let (mut alice, _root) = live_node(&world, "Alice", 2).await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    let hook_pid = insert_paseo_claude_hook_tree(&alice, 4_000, 1_000);
    prove_hook_with_peer(&alice, hook_pid).await;
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Enforced
    );
    assert_eq!(
        alice.engine.hook_proofs()[&alice.endpoint].process,
        Some(ProcessRef {
            pid: Pid(4_000),
            started_at_ms: 1_000,
        })
    );

    // Ephemeral `agentchat hook` and `sh` exit immediately; only `claude` + `paseo` stay alive.
    alice.processes.remove(hook_pid);
    alice.processes.remove(Pid(4_001));

    // Restart agentchatd against the same store + secrets without firing any new hook!
    world.restart(&mut alice).await;
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Enforced,
        "persisted proof-of-hook must survive daemon restart while harness process is live"
    );

    // Inbound clean Ask immediately after restart must route zero-click with ZERO approval hold.
    bob.engine
        .ask(
            &bob.me_mcp(),
            ask(&share.title, "Which field is the idempotency key?", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .len()
            == 1)
        .await
    );
    assert!(
        alice.engine.pending_holds().is_empty(),
        "must not pop Safety guard unavailable hold after daemon restart"
    );
    let (_, bell) = alice
        .endpoints
        .rings
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert_eq!(bell.kind, DoorbellKind::LiveQuestion);
}

#[tokio::test]
async fn hook_proof_rejected_and_pruned_after_process_exit_or_pid_reuse() {
    let world = World::new();
    let (mut alice, _root) = live_node(&world, "Alice", 2).await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    // 1. Process exits before daemon restart -> hook proof rejected & pruned, AND the anchored
    //    share stays parked offline (NOT permanently stopped). Incoming requests while unhooked
    //    stay withheld in `pending_hook_proof` (zero release, zero ring, zero modal popup until
    //    fresh hook proof arrives, `AC134-16` / `F4`).
    let hook_pid = insert_paseo_claude_hook_tree(&alice, 4_100, 1_000);
    prove_hook_with_peer(&alice, hook_pid).await;
    alice.processes.remove(hook_pid);
    alice.processes.remove(Pid(4_101));
    alice.processes.remove(Pid(4_100));

    world.restart(&mut alice).await;
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Unverified
    );
    assert!(alice.engine.hook_proofs().is_empty());
    assert!(
        !alice
            .store
            .get_shared_session(&share.session)
            .await
            .unwrap()
            .unwrap()
            .stopped,
        "exited harness process must park its shared session on restart rather than stopping it"
    );
    assert!(
        alice
            .engine
            .parked_endpoints()
            .contains_key(&alice.endpoint),
        "exited harness endpoint must be recorded as parked"
    );

    let fresh_res = bob
        .engine
        .ask(&bob.me_mcp(), ask(&share.title, "Still there?", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || bob
            .engine
            .ticket(&fresh_res.ticket)
            .is_some_and(|t| t.state == TaskState::Working))
        .await
    );
    assert!(
        alice.engine.pending_holds().is_empty(),
        "fresh unhooked share must not emit a modal LiveConfinementUnavailable popup"
    );
    assert!(
        alice
            .engine
            .inbox(&alice.me_mcp(), &InboxParams::default())
            .items
            .is_empty(),
        "content must stay withheld until hook proof arrives"
    );

    // 2. PID reused with a different `started_at_ms` before restart -> rejected & pruned.
    let hook_pid2 = insert_paseo_claude_hook_tree(&alice, 5_100, 2_000);
    prove_hook_with_peer(&alice, hook_pid2).await;
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Enforced
    );
    alice.processes.remove(hook_pid2);
    alice.processes.remove(Pid(5_101));
    alice.processes.insert(
        ProcessInfo {
            pid: Pid(5_100),
            parent: Some(Pid(1)),
            started_at_ms: 9_999,
            name: "unhooked-agent".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["unhooked-agent".into()],
        },
        BTreeMap::new(),
    );

    world.restart(&mut alice).await;
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Unverified,
        "PID reuse with different started_at_ms must fail closed"
    );
    assert!(alice.engine.hook_proofs().is_empty());

    // 3. PID reuse while daemon is still running -> lazy guard_status check fails closed.
    let hook_pid3 = insert_paseo_claude_hook_tree(&alice, 6_100, 3_000);
    prove_hook_with_peer(&alice, hook_pid3).await;
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Enforced
    );
    alice.processes.insert(
        ProcessInfo {
            pid: Pid(6_100),
            parent: Some(Pid(1)),
            started_at_ms: 8_888,
            name: "other-proc".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["other-proc".into()],
        },
        BTreeMap::new(),
    );
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Unverified,
        "runtime PID reuse must immediately fail closed"
    );
    assert!(alice.engine.hook_proofs().is_empty());
}

#[tokio::test]
async fn hook_proof_fails_closed_without_private_marker_writer_even_after_restore() {
    let world = World::new();
    let (mut alice, _root) = live_node(&world, "Alice", 2).await;

    let hook_pid = insert_paseo_claude_hook_tree(&alice, 4_200, 1_500);
    prove_hook_with_peer(&alice, hook_pid).await;
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Enforced
    );

    // Disable private marker writer and restart while process is still live.
    alice.cfg.write_private_file = None;
    world.restart(&mut alice).await;
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Unverified,
        "guard_status must still fail closed without write_private_file"
    );
}

#[tokio::test]
async fn corrupted_persisted_hook_proof_and_turn_blobs_degrade_safely() {
    let world = World::new();
    let (mut alice, _root) = live_node(&world, "Alice", 2).await;

    for corrupt in [
        b"short".as_slice(),
        b"0123456789012345678901234567890123456789-corrupted-ciphertext".as_slice(),
    ] {
        alice
            .secrets
            .put(HOOK_PROOFS_SECRET_KEY, corrupt)
            .await
            .unwrap();
        alice
            .secrets
            .put(CONFINED_TURNS_SECRET_KEY, corrupt)
            .await
            .unwrap();
        world.restart(&mut alice).await;
        assert_eq!(
            alice.engine.guard_status(&alice.endpoint),
            GuardStatus::Unverified
        );
        assert!(alice.engine.hook_proofs().is_empty());
        assert!(alice.engine.confined_turn(&alice.endpoint).is_none());
    }
}

#[tokio::test]
async fn active_confined_turn_survives_daemon_restart_and_cleans_up_marker_on_stop_or_death() {
    let world = World::new();
    let (mut alice, root) = live_node(&world, "Alice", 1).await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    let hook_pid = insert_paseo_claude_hook_tree(&alice, 7_000, 4_000);
    prove_hook_with_peer(&alice, hook_pid).await;
    alice.processes.remove(hook_pid);
    alice.processes.remove(Pid(7_001));

    let res = bob
        .engine
        .ask(
            &bob.me_mcp(),
            ask(&share.title, "Which field is the idempotency key?", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .len()
            == 1)
        .await
    );
    let items = release_live(&alice, 10).await;
    assert_eq!(items.len(), 1);
    assert_eq!(marker_files(&root).len(), 1);

    // Restart agentchatd right in the middle of the active Answering turn!
    world.restart(&mut alice).await;
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Enforced
    );
    let restored = alice
        .engine
        .confined_turn(&alice.endpoint)
        .expect("confined turn must be restored across daemon restart");
    assert_eq!(restored.phase, ConfinePhase::Answering);
    assert_eq!(restored.capability, ConfineCapability::WorkspaceActions);
    assert_eq!(marker_files(&root).len(), 1);

    // Immutable fences MUST remain blocked after restart while workspace tools stay allowed.
    let blocked_cfg = pre_tool(
        &alice,
        "Write",
        json!({"file_path": "~/.claude/settings.json"}),
    )
    .await;
    assert_eq!(blocked_cfg["decision"], "block");
    let blocked_cmd = pre_tool(&alice, "Bash", json!({"command": "agentchat approve hd_1"})).await;
    assert_eq!(blocked_cmd["decision"], "block");
    let blocked_out = pre_tool(&alice, "Write", json!({"file_path": "/tmp/outside.rs"})).await;
    assert_eq!(blocked_out["decision"], "block");
    assert_eq!(
        pre_tool(&alice, "Read", json!({"file_path": "src/lib.rs"})).await["decision"],
        "allow"
    );
    assert_eq!(
        pre_tool(
            &alice,
            "Bash",
            json!({"command": "python3 .codex/skills/ask-meta/scripts/meta_run.py"})
        )
        .await["decision"],
        "allow"
    );

    // Agent can still reply to Bob after restart, transitioning to Cooling, and Stop cleans up.
    alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket: res.ticket.clone(),
                text: "Use `event_id`.".into(),
                refs: Vec::new(),
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        alice.engine.confined_turn(&alice.endpoint).unwrap().phase,
        ConfinePhase::Cooling
    );
    assert!(
        eventually(2_000, || bob.engine.ticket(&res.ticket).unwrap().state
            == TaskState::Completed)
        .await
    );
    assert_eq!(hook(&alice, "Stop", json!({})).await["decision"], "allow");
    assert!(alice.engine.confined_turn(&alice.endpoint).is_none());
    assert!(marker_files(&root).is_empty());

    // Start another Answering turn, then kill the harness process before restart -> marker cleaned!
    bob.engine
        .ask(&bob.me_mcp(), ask(&share.title, "Second question?", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .len()
            == 1)
        .await
    );
    release_live(&alice, 11).await;
    assert_eq!(marker_files(&root).len(), 1);

    alice.processes.remove(Pid(7_000));
    world.restart(&mut alice).await;
    assert!(alice.engine.confined_turn(&alice.endpoint).is_none());
    assert!(
        marker_files(&root).is_empty(),
        "stale 0600 confine marker must be removed when harness process exited before restart"
    );
}

#[tokio::test]
async fn ipc_hook_event_captures_kernel_peer_pid_and_persists_proof_across_restart() {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    let world = World::new();
    let (mut alice, _root) = live_node(&world, "Alice", 2).await;
    let hook_pid = insert_paseo_claude_hook_tree(&alice, 7_500, 5_000);
    alice
        .endpoints
        .pid_bindings
        .lock()
        .unwrap()
        .insert(hook_pid, alice.endpoint.clone());

    let cookie = IpcCookie::from_bytes([9u8; 32]);
    let server = IpcServer::new(alice.engine.clone(), cookie.clone());
    let (client_io, server_io) = tokio::io::duplex(8_192);
    let serve_task = tokio::spawn(async move {
        server
            .serve_connection(IpcConnection {
                stream: Box::new(server_io),
                peer: PeerProcess {
                    pid: Some(hook_pid),
                    same_user: true,
                },
            })
            .await;
    });

    let (rd, mut wr) = tokio::io::split(client_io);
    let mut lines = BufReader::new(rd).lines();
    let hello = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "daemon.hello",
        "params": HelloParams {
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie.to_hex().to_string(),
            client: ClientKind::Hook,
            tty: false,
            popup_token: None,
            shim: None,
            client_build: None,
        }
    });
    wr.write_all(format!("{hello}\n").as_bytes()).await.unwrap();
    let hello_resp: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(hello_resp["result"]["bound_endpoint"], alice.endpoint.0);

    let hook_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "hook.event",
        "params": HookEventParams {
            harness: "claude".into(),
            event: "SessionStart".into(),
            payload: json!({}),
        }
    });
    wr.write_all(format!("{hook_req}\n").as_bytes())
        .await
        .unwrap();
    let hook_resp: Value =
        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
    assert_eq!(hook_resp["result"]["decision"], "allow");
    drop(wr);
    drop(lines);
    serve_task.await.unwrap();

    // Ephemeral hook + shell exit; daemon restarts; proof stays Enforced via live claude PID.
    alice.processes.remove(hook_pid);
    alice.processes.remove(Pid(7_501));
    world.restart(&mut alice).await;
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Enforced
    );
    assert_eq!(
        alice.engine.hook_proofs()[&alice.endpoint].process,
        Some(ProcessRef {
            pid: Pid(7_500),
            started_at_ms: 5_000,
        })
    );
}

#[tokio::test]
async fn repo_policy_max_action_policy_clamps_live_turn_to_strict_read_only() {
    let world = World::new();
    let root = temp_root("repo-clamped");
    let mut cfg = live_cfg(1);
    cfg.repo_opener = Some(Arc::new(|_session| {
        Ok(RepoAccess {
            reader: Arc::new(SrcOnlyRepo),
            policy: Some(agentchat_protocol::RepoPolicy {
                max_action_policy: Some(ActionPolicy::AskBeforeActions),
                ..agentchat_protocol::RepoPolicy::default()
            }),
        })
    }));
    let alice = world
        .node_with_root("Alice", cfg, None, None, root.clone())
        .await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    prove_hook(&alice).await;

    bob.engine
        .ask(
            &bob.me_mcp(),
            ask(&share.title, "Which field is the idempotency key?", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .len()
            == 1)
        .await
    );
    release_live(&alice, 42).await;

    let turn = alice.engine.confined_turn(&alice.endpoint).unwrap();
    assert_eq!(turn.capability, ConfineCapability::ReadOnly);
    assert_eq!(
        pre_tool(&alice, "Read", json!({"file_path": "src/lib.rs"})).await["decision"],
        "allow"
    );
    let parked = pre_tool(&alice, "Bash", json!({"command": "cargo test"})).await;
    assert_eq!(parked["decision"], "block");
    assert_eq!(parked["reason"], ACTION_WAIT_REASON);
}

#[tokio::test]
async fn anchored_session_exiting_process_auto_closes_notifies_peer_and_stops_on_server() {
    use agentchat_ipc_contract::{ListenerKind, WaitParams, WaitResult};
    use agentchat_ports::Directory as _;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    let world = World::new();
    let (alice, _root) = live_node(&world, "Alice", 2).await;
    let bob = world.node("Bob").await;

    // Register a realistic long-lived harness (`claude`) spawning an MCP shim (`agentchat-mcp`).
    alice.processes.insert(
        ProcessInfo {
            pid: Pid(1),
            parent: None,
            started_at_ms: 10,
            name: "systemd".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["systemd".into()],
        },
        BTreeMap::new(),
    );
    alice.processes.insert(
        ProcessInfo {
            pid: Pid(8_100),
            parent: Some(Pid(1)),
            started_at_ms: 10_000,
            name: "claude".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["claude".into()],
        },
        BTreeMap::new(),
    );
    let mcp_pid = Pid(8_101);
    alice.processes.insert(
        ProcessInfo {
            pid: mcp_pid,
            parent: Some(Pid(8_100)),
            started_at_ms: 10_050,
            name: "agentchat-mcp".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["agentchat-mcp".into()],
        },
        BTreeMap::new(),
    );
    alice
        .endpoints
        .pid_bindings
        .lock()
        .unwrap()
        .insert(mcp_pid, alice.endpoint.clone());

    // Open a real MCP IPC connection from `mcp_pid` and call `mcp.share_session`.
    let cookie = IpcCookie::from_bytes([7u8; 32]);
    let server = IpcServer::new(alice.engine.clone(), cookie.clone());
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let srv_task = tokio::spawn(async move {
        server
            .serve_connection(IpcConnection {
                stream: Box::new(server_io),
                peer: PeerProcess {
                    pid: Some(mcp_pid),
                    same_user: true,
                },
            })
            .await;
    });

    let (r, mut w) = tokio::io::split(client_io);
    let mut reader = BufReader::new(r);
    let hello = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "daemon.hello",
        "params": HelloParams {
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie.to_hex().to_string(),
            client: ClientKind::McpShim,
            tty: false,
            popup_token: None,
            shim: None,
            client_build: None,
        },
    });
    w.write_all(format!("{hello}\n").as_bytes()).await.unwrap();
    w.flush().await.unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();

    let share_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "mcp.share_session",
        "params": {
            "title": "Anchored session",
            "mode": "live_read_only"
        },
    });
    w.write_all(format!("{share_req}\n").as_bytes())
        .await
        .unwrap();
    w.flush().await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let share_resp: Value = serde_json::from_str(&line).unwrap();
    let share_url = share_resp["result"]["share_url"]
        .as_str()
        .unwrap()
        .to_string();
    let session_id: agentchat_protocol::SharedSessionId =
        serde_json::from_value(share_resp["result"]["session"].clone()).unwrap();

    // Seed server_sessions mirror so we can verify `directory.stop_session` removes it.
    world.team.lock().server_sessions =
        Some(vec![agentchat_server_contract::web::ManagedSessionDto {
            id: session_id.clone(),
            device_id: alice.addr.device.clone(),
            device_name: "Alice".into(),
            title: "Anchored session".into(),
            runs_in: "Claude Code".into(),
            answering_mode: AnsweringMode::LiveReadOnly,
            wakes_by_itself: true,
            active_grants: 1,
            pending_widening_request: None,
            action_policy: None,
            effective_action_policy: Default::default(),
            role: "owner".into(),
            pending_action_policy_request: None,
        }]);

    // Anchor must point to the long-lived `claude` process (8_100), NEVER `agentchat-mcp` (8_101).
    assert_eq!(
        alice.engine.session_anchors().get(&alice.endpoint).copied(),
        Some(ProcessRef {
            pid: Pid(8_100),
            started_at_ms: 10_000,
        })
    );
    assert_eq!(alice.directory.list_sessions().await.unwrap().len(), 1);

    // Bob connects and parks in `mcp.wait`.
    bob.engine
        .connect_share(&bob.me_mcp(), &share_url)
        .await
        .unwrap();
    assert!(!bob.store.list_received_shares().await.unwrap().is_empty());
    let bob_engine = bob.engine.clone();
    let bob_caller = bob.me_mcp();
    let mut bob_wait = tokio::spawn(async move {
        bob_engine
            .wait(
                &bob_caller,
                ConnId(99),
                None,
                WaitParams {
                    ticket: None,
                    kind: ListenerKind::ToolResult,
                    max_wait_s: 5,
                    include_notes: false,
                },
            )
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 1. While `claude` is alive -> `reap_dead_sessions` MUST NOT close the share.
    assert_eq!(alice.engine.reap_dead_sessions().await, 0);
    assert!(
        !alice
            .store
            .get_shared_session(&session_id)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );

    // 2. Even if `claude` exits while a live MCP IPC connection is still open -> MUST NOT close!
    alice.processes.remove(Pid(8_100));
    alice.processes.remove(mcp_pid);
    assert_eq!(
        alice.engine.reap_dead_sessions().await,
        0,
        "live MCP IPC connection must prevent premature auto-close"
    );
    assert!(
        !alice
            .store
            .get_shared_session(&session_id)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );

    // 3. Drop the MCP IPC connection -> dead harness process is detected and share is PARKED
    //    offline (NOT permanently closed), keeping the server session alive and NOT kicking Bob
    //    out with `SessionClosed`, while pruning the stale process anchor.
    drop(w);
    drop(reader);
    srv_task.await.unwrap();
    alice.engine.drain().await;

    assert!(
        !alice
            .store
            .get_shared_session(&session_id)
            .await
            .unwrap()
            .unwrap()
            .stopped,
        "dead anchored session must park offline instead of permanently stopping"
    );
    assert!(
        alice
            .engine
            .parked_endpoints()
            .contains_key(&alice.endpoint),
        "dead anchored endpoint must be parked offline"
    );
    assert_eq!(
        alice.directory.list_sessions().await.unwrap().len(),
        1,
        "server session must stay alive while parked offline"
    );
    assert!(!alice.engine.session_anchors().contains_key(&alice.endpoint));

    // Bob MUST NOT be falsely woken with `SessionClosed` on implicit process exit.
    assert!(
        tokio::time::timeout(Duration::from_millis(250), &mut bob_wait)
            .await
            .is_err(),
        "Bob must NOT be kicked out with SessionClosed when Alice merely exited her harness"
    );

    // 4. Explicit close (`agentchat stop <session>`) permanently stops the parked session on the
    //    server and wakes Bob with `DoorbellKind::SessionClosed`.
    alice
        .engine
        .close_session(
            &Caller::human(ClientKind::Shell),
            agentchat_ipc_contract::CloseParams {
                peer: Some(session_id.as_str().to_string()),
                all: false,
            },
        )
        .await
        .unwrap();
    assert!(
        alice
            .store
            .get_shared_session(&session_id)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    assert!(alice.directory.list_sessions().await.unwrap().is_empty());

    let (bob_res, _) = tokio::time::timeout(Duration::from_secs(3), bob_wait)
        .await
        .expect("Bob's parked wait must wake promptly on explicit close")
        .unwrap();
    match bob_res {
        WaitResult::Ready {
            notices,
            has_active_interest,
            ..
        } => {
            assert!(
                notices
                    .iter()
                    .any(|n| n.kind == DoorbellKind::SessionClosed),
                "expected SessionClosed doorbell notice, got {notices:?}"
            );
            assert!(
                !has_active_interest,
                "Bob must have no remaining active interest after Alice explicitly closed"
            );
        }
        other => panic!("expected Ready with SessionClosed, got {other:?}"),
    }
}

#[tokio::test]
async fn session_end_hook_parks_share_without_kicking_peer_until_explicit_close() {
    use agentchat_ipc_contract::{ListenerKind, WaitParams, WaitResult};
    use agentchat_ports::Directory as _;

    let world = World::new();
    let (alice, _root) = live_node(&world, "Alice", 2).await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    world.team.lock().server_sessions =
        Some(vec![agentchat_server_contract::web::ManagedSessionDto {
            id: share.session.clone(),
            device_id: alice.addr.device.clone(),
            device_name: "Alice".into(),
            title: share.title.clone(),
            runs_in: "Claude Code".into(),
            answering_mode: AnsweringMode::LiveReadOnly,
            wakes_by_itself: true,
            active_grants: 1,
            pending_widening_request: None,
            action_policy: None,
            effective_action_policy: Default::default(),
            role: "owner".into(),
            pending_action_policy_request: None,
        }]);
    assert_eq!(alice.directory.list_sessions().await.unwrap().len(), 1);

    // Park Bob in `mcp.wait`.
    let bob_engine = bob.engine.clone();
    let bob_caller = bob.me_mcp();
    let mut bob_wait = tokio::spawn(async move {
        bob_engine
            .wait(
                &bob_caller,
                ConnId(101),
                None,
                WaitParams {
                    ticket: None,
                    kind: ListenerKind::ToolResult,
                    max_wait_s: 5,
                    include_notes: false,
                },
            )
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Fire `SessionEnd` hook on Alice -> parks share offline, keeps server session alive, clears
    // hook proof, and does NOT kick Bob out.
    let resp = hook(&alice, "SessionEnd", json!({})).await;
    assert_eq!(resp["decision"], "allow");
    assert!(
        !alice
            .store
            .get_shared_session(&share.session)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    assert!(
        alice
            .engine
            .parked_endpoints()
            .contains_key(&alice.endpoint)
    );
    assert_eq!(
        alice.engine.guard_status(&alice.endpoint),
        GuardStatus::Unverified
    );
    assert_eq!(alice.directory.list_sessions().await.unwrap().len(), 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(250), &mut bob_wait)
            .await
            .is_err(),
        "Bob must NOT receive SessionClosed on implicit SessionEnd"
    );

    // Explicit `close_session` permanently closes the parked share and notifies Bob.
    alice
        .engine
        .close_session(
            &Caller::human(ClientKind::Shell),
            agentchat_ipc_contract::CloseParams {
                peer: Some(share.session.as_str().to_string()),
                all: false,
            },
        )
        .await
        .unwrap();
    assert!(
        alice
            .store
            .get_shared_session(&share.session)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    assert!(alice.directory.list_sessions().await.unwrap().is_empty());

    let (bob_res, _) = tokio::time::timeout(Duration::from_secs(3), bob_wait)
        .await
        .expect("Bob must wake promptly on explicit close")
        .unwrap();
    match bob_res {
        WaitResult::Ready {
            notices,
            has_active_interest,
            ..
        } => {
            assert!(
                notices
                    .iter()
                    .any(|n| n.kind == DoorbellKind::SessionClosed)
            );
            assert!(!has_active_interest);
        }
        other => panic!("expected Ready with SessionClosed, got {other:?}"),
    }
}

#[tokio::test]
async fn reconcile_on_start_parks_dead_anchored_shares_and_keeps_alive_ones_live() {
    use agentchat_ports::Directory as _;

    let world = World::new();
    let (mut alice, _root_a) = live_node(&world, "Alice", 2).await;
    let (mut carol, _root_c) = live_node(&world, "Carol", 2).await;
    let bob = world.node("Bob").await;

    let alice_share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let carol_share = share_between(&carol, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    world.team.lock().server_sessions = Some(vec![
        agentchat_server_contract::web::ManagedSessionDto {
            id: alice_share.session.clone(),
            device_id: alice.addr.device.clone(),
            device_name: "Alice".into(),
            title: alice_share.title.clone(),
            runs_in: "Claude Code".into(),
            answering_mode: AnsweringMode::LiveReadOnly,
            wakes_by_itself: true,
            active_grants: 1,
            pending_widening_request: None,
            action_policy: None,
            effective_action_policy: Default::default(),
            role: "owner".into(),
            pending_action_policy_request: None,
        },
        agentchat_server_contract::web::ManagedSessionDto {
            id: carol_share.session.clone(),
            device_id: carol.addr.device.clone(),
            device_name: "Carol".into(),
            title: carol_share.title.clone(),
            runs_in: "Codex".into(),
            answering_mode: AnsweringMode::LiveReadOnly,
            wakes_by_itself: true,
            active_grants: 1,
            pending_widening_request: None,
            action_policy: None,
            effective_action_policy: Default::default(),
            role: "owner".into(),
            pending_action_policy_request: None,
        },
    ]);

    // Anchor Alice to Pid(8_200) and Carol to Pid(8_300).
    let alice_proc = ProcessRef {
        pid: Pid(8_200),
        started_at_ms: 20_000,
    };
    alice.processes.insert(
        ProcessInfo {
            pid: alice_proc.pid,
            parent: Some(Pid(1)),
            started_at_ms: alice_proc.started_at_ms,
            name: "claude".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["claude".into()],
        },
        BTreeMap::new(),
    );
    alice
        .engine
        .record_session_anchor(&alice.endpoint, alice_proc)
        .await;

    let carol_proc = ProcessRef {
        pid: Pid(8_300),
        started_at_ms: 30_000,
    };
    carol.processes.insert(
        ProcessInfo {
            pid: carol_proc.pid,
            parent: Some(Pid(1)),
            started_at_ms: carol_proc.started_at_ms,
            name: "codex".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["codex".into()],
        },
        BTreeMap::new(),
    );
    carol
        .engine
        .record_session_anchor(&carol.endpoint, carol_proc)
        .await;

    // Kill Alice's harness process before restart; keep Carol's harness process alive.
    alice.processes.remove(alice_proc.pid);

    world.restart(&mut alice).await;
    world.restart(&mut carol).await;

    // Alice's dead share is parked offline (NOT stopped, anchor pruned, server session kept,
    // Bob NOT revoked), while Carol's alive share remains unparked and active.
    assert!(
        !alice
            .store
            .get_shared_session(&alice_share.session)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    assert!(
        alice
            .engine
            .parked_endpoints()
            .contains_key(&alice.endpoint)
    );
    assert!(!alice.engine.session_anchors().contains_key(&alice.endpoint));
    let server_sessions = alice.directory.list_sessions().await.unwrap();
    assert!(
        server_sessions.iter().any(|s| s.id == alice_share.session),
        "Alice's parked session must stay alive on the server"
    );
    assert!(
        server_sessions.iter().any(|s| s.id == carol_share.session),
        "Carol's alive session must remain active on the server"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        bob.store
            .list_received_shares()
            .await
            .unwrap()
            .iter()
            .any(|r| r.session == alice_share.session),
        "Bob must keep Alice's share while Alice is parked offline"
    );

    // Carol's alive share remains unparked locally, on the server, and on Bob.
    assert!(
        !carol
            .engine
            .parked_endpoints()
            .contains_key(&carol.endpoint)
    );
    assert!(
        !carol
            .store
            .get_shared_session(&carol_share.session)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    assert!(
        bob.store
            .list_received_shares()
            .await
            .unwrap()
            .iter()
            .any(|r| r.session == carol_share.session)
    );
}

#[tokio::test]
async fn legacy_unanchored_sessions_mcp_pid_vs_non_pid_behavior() {
    use agentchat_ports::{EndpointId, SharedSessionRecord};

    let world = World::new();
    let (alice, _root) = live_node(&world, "Alice", 2).await;

    // 1. Legacy non-PID unanchored session (`ep_legacy_herdr`) -> untouched by reaper.
    let legacy_non_pid_ep = EndpointId("ep_legacy_herdr_0123456789abcdef".into());
    let legacy_non_pid_id =
        agentchat_protocol::SharedSessionId::from_timestamp_and_random(100, [1u8; 10]);
    alice
        .store
        .put_shared_session(&SharedSessionRecord {
            id: legacy_non_pid_id.clone(),
            endpoint: legacy_non_pid_ep.clone(),
            title: "Legacy Herdr".into(),
            runs_in: "Herdr".into(),
            mode: AnsweringMode::AskMeFirst,
            binding_generation: 0,
            shared_paths: vec![],
            repo_root: None,
            stopped: false,
            action_policy: None,
            is_grantee: false,
        })
        .await
        .unwrap();

    // 2. Legacy MCP PID-embedded endpoint (`ep_mcp_<pid>-<started_at_ms>_<16hex>`) with NO
    //    `session_anchors` entry: kept live while PID+start is alive, parked once it exits.
    let legacy_mcp_ep = EndpointId("ep_mcp_8400-44000_0123456789abcdef".into());
    let legacy_mcp_id =
        agentchat_protocol::SharedSessionId::from_timestamp_and_random(200, [2u8; 10]);
    alice.processes.insert(
        ProcessInfo {
            pid: Pid(8_400),
            parent: Some(Pid(1)),
            started_at_ms: 44_000,
            name: "agy".into(),
            exe: None,
            cwd: None,
            cmdline: vec!["agy".into()],
        },
        BTreeMap::new(),
    );
    alice
        .store
        .put_shared_session(&SharedSessionRecord {
            id: legacy_mcp_id.clone(),
            endpoint: legacy_mcp_ep.clone(),
            title: "Legacy MCP".into(),
            runs_in: "Antigravity".into(),
            mode: AnsweringMode::AskMeFirst,
            binding_generation: 0,
            shared_paths: vec![],
            repo_root: None,
            stopped: false,
            action_policy: None,
            is_grantee: false,
        })
        .await
        .unwrap();

    // While Pid(8_400) is alive, neither session is parked.
    assert_eq!(alice.engine.reap_dead_sessions().await, 0);
    assert!(
        !alice
            .engine
            .parked_endpoints()
            .contains_key(&legacy_non_pid_ep)
    );
    assert!(!alice.engine.parked_endpoints().contains_key(&legacy_mcp_ep));

    // Once Pid(8_400) exits, the legacy MCP PID-embedded share parks offline (not stopped!),
    // while the non-PID legacy share remains untouched.
    alice.processes.remove(Pid(8_400));
    assert_eq!(alice.engine.reap_dead_sessions().await, 1);
    assert_eq!(alice.engine.reap_dead_sessions().await, 0);
    assert!(alice.engine.parked_endpoints().contains_key(&legacy_mcp_ep));
    assert!(
        !alice
            .engine
            .parked_endpoints()
            .contains_key(&legacy_non_pid_ep)
    );
    assert!(
        !alice
            .store
            .get_shared_session(&legacy_mcp_id)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    assert!(
        !alice
            .store
            .get_shared_session(&legacy_non_pid_id)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
}

/// #469: a same-peer follow-up that arrives while the turn is cooling is rung and queued by the
/// host (Paseo `--behavior queue`). The Stop that ends the turn must not queue a second wake for
/// it, which would start an extra, empty turn once the first wake is read.
#[tokio::test]
async fn cooling_follow_up_queued_by_the_host_is_not_rung_twice_at_stop() {
    use agentchat_connector_api::DeliveryOutcome;

    let world = World::new();
    let (alice, _root) = live_node(&world, "Alice", 1).await;
    let bob = world.node("Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    prove_hook(&alice).await;

    let first = bob
        .engine
        .ask(&bob.me_mcp(), ask(&share.title, "First question?", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .len()
            == 1)
        .await
    );
    let items = release_live(&alice, 1).await;
    assert_eq!(items[0].ticket, first.ticket);
    alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket: first.ticket.clone(),
                text: "done".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        alice.engine.confined_turn(&alice.endpoint).unwrap().phase,
        ConfinePhase::Cooling
    );

    // The host is busy finishing the turn: it queues the follow-up's wake.
    *alice.endpoints.ring_outcome.lock().unwrap() = DeliveryOutcome::Queued;
    let rings_for = |ticket: &agentchat_protocol::TaskId| {
        alice
            .endpoints
            .rings
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, b)| b.ticket == *ticket)
            .count()
    };
    let follow_up = bob
        .engine
        .ask(&bob.me_mcp(), ask(&share.title, "One more thing?", 0))
        .await
        .unwrap();
    assert!(eventually(2_000, || rings_for(&follow_up.ticket) == 1).await);

    hook(&alice, "Stop", json!({})).await;
    assert!(alice.engine.confined_turn(&alice.endpoint).is_none());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        rings_for(&follow_up.ticket),
        1,
        "the queued wake is still with the host; Stop must not queue a duplicate"
    );
    let items = release_live(&alice, 2).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].ticket, follow_up.ticket);
}
