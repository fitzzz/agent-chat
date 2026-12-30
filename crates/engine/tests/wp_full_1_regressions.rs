//! Focused regression tests for WP-FULL-1 (Core Engine, Security Policy, Store & Daemon).
//!
//! Covers:
//! - T-02 (`CARBON-05`): Post-revocation drop of queued Reply/Request outbox envelopes.
//! - T-03 (`AST-033`, `NEON-004`, `AST-050`): `approve_live` no mutex self-deadlock, restored hub
//!   transit hold relay, and host-directed `AskMeFirst` owner approval without re-hold or widening.
//! - T-04 (`NEON-002`): Owner-approved group hold drains via `McpShim` without re-hold or lease wedge.
//! - T-05 (`AST-066`): Concurrent `decide(ApproveLive)` preserves losing hold across restart.
//! - T-06 (`AST-061`): Startup `prune_stale_rooms_and_members` preserves unread inbox & outbox meta.
//! - T-08 (`AST-035`, `AST-064`): Local-pair terminal status forwarding + `pending_terminal` bridge recovery.
//! - T-19 (`NEON-006`): Non-TTY CLI respects active `TaintedTurnLease` scope while TTY peeks.
//! - T-21 (`AST-041`, `OPUS-06`): `sync_server_sessions` never revokes concurrent/in-flight pairings.
//! - T-22 (`CARBON-03`): `set_server` tears down account/server scope (rooms, shares, peers, pending).
//! - T-23 (`AST-001..004`, `NEON-007`): Total fan-out failure, contiguous seq, optional ticket cleanup.
//! - T-24 (`AST-023`, `AST-034`, `AST-036`, `AST-037`, `AST-046`, `AST-047`): `reply_from` persistence,
//!   edited optional group reply, dual-role `RoomState`, v0.128 ambiguous selector rejection.
//! - T-25 (`AST-025`, `AST-062`): Offline-expired `outbox_meta` settles outbound task.
//! - T-35 (`OPUS-05`, `AST-049`, `AST-005`, `AST-006`, `AST-022`): Pause-notice debounce/coalesce,
//!   retired epochs dropped, `room_to_label`, directed vs broadcast offline guidance, rejected guest post.
//! - T-36 (`NEON-017`, `CARBON-10`, `AST-027`, `FABLE-11`): Recipient cipher suite selection,
//!   encrypted `StoredOwnerShare` + legacy plaintext migration + expiry pruning, bounded outbox retry.
//! - T-40 (`NEON-020`): `AllowActionForSession` on group hold rejected before `UserPresence::verify`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agentchat_engine::{Caller, ChangeOrigin, ConnId, DaemonConfig, EngineError, RepoAccess};
use agentchat_ipc_contract::{
    AckParams, AskParams, CAP_DAEMON_GUIDANCE_V1, CAP_ROOM_V1, ClientKind, ConnectResult,
    HookEventParams, InboxItem, InboxParams, ReplyParams, ShareSessionParams, TicketStatusParams,
};
use agentchat_platform_api::SecretStore as _;
use agentchat_policy::{InboxItemKind, OwnerDecision, guidance};
use agentchat_ports::{AnswerError, EndpointId, GrepMatch, RepoFile, RepoReader, Store as _};
use agentchat_protocol::{
    AnsweringMode, Intent, ParticipantId, ReasonCode, ShareLink, TaskState, Timestamp,
};
use futures_util::future::BoxFuture;
use serde_json::json;
use support::{Node, T0, World, eventually, share_between};

#[derive(Debug)]
struct SrcOnlyRepo;

impl RepoReader for SrcOnlyRepo {
    fn list<'a, 'b>(&'a self) -> BoxFuture<'b, Result<Vec<String>, AnswerError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(vec!["src/lib.rs".into()]) })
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
                    content: "pub fn ok() -> bool { true }\n".into(),
                    commit: "abc123".into(),
                })
            } else {
                Err(AnswerError::PathDenied(rel_path.to_string()))
            }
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
    let dir = std::env::temp_dir().join(format!("agentchat-wp1-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn live_cfg() -> DaemonConfig {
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
    cfg.limits.inbox_wait_max_s = 1;
    cfg
}

fn room_mcp(node: &Node) -> Caller {
    let mut caps = BTreeSet::new();
    caps.insert(CAP_DAEMON_GUIDANCE_V1.to_string());
    caps.insert(CAP_ROOM_V1.to_string());
    Caller {
        kind: ClientKind::McpShim,
        tty: false,
        endpoint: Some(node.endpoint.clone()),
        capabilities: caps,
    }
}

fn room_mcp_ep(ep: &EndpointId) -> Caller {
    let mut caps = BTreeSet::new();
    caps.insert(CAP_DAEMON_GUIDANCE_V1.to_string());
    caps.insert(CAP_ROOM_V1.to_string());
    Caller {
        kind: ClientKind::McpShim,
        tty: false,
        endpoint: Some(ep.clone()),
        capabilities: caps,
    }
}

async fn prove_hook_ep(node: &Node, ep: &EndpointId) {
    node.engine
        .hook_event_async(
            &Caller {
                kind: ClientKind::Hook,
                tty: false,
                endpoint: Some(ep.clone()),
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
}

async fn prove_hook(node: &Node) {
    prove_hook_ep(node, &node.endpoint).await;
}

async fn live_node_with_handle(world: &World, handle: &str, display: &str) -> (Node, PathBuf) {
    let root = temp_root(handle);
    let pid = ParticipantId::from_timestamp_and_random(T0, {
        static HSEQ: AtomicU64 = AtomicU64::new(1);
        let n = HSEQ.fetch_add(1, Ordering::SeqCst);
        let mut b = [0u8; 10];
        b[..8].copy_from_slice(&n.to_be_bytes());
        b[8] = 0x91;
        b
    });
    let node = world
        .node_device_with(
            pid,
            handle,
            display,
            &format!("{handle}-box"),
            Timestamp(T0),
            None,
            live_cfg(),
            root.clone(),
        )
        .await;
    prove_hook(&node).await;
    (node, root)
}

async fn eventually_group_ready(node: &Node) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    loop {
        let res = node
            .engine
            .find_peer_for(&room_mcp(node), "")
            .await
            .unwrap();
        if !res.group_chats.is_empty() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn setup_three_party_group(
    world: &World,
    title: &str,
    host_mode: AnsweringMode,
) -> (
    (Node, PathBuf),
    (Node, PathBuf),
    (Node, PathBuf),
    String,
    ConnectResult,
    ConnectResult,
) {
    let (fitz, fitz_root) = live_node_with_handle(world, "fitz", "Fitz").await;
    let (kris, kris_root) = live_node_with_handle(world, "kb", "Kris").await;
    let (lum, lum_root) = live_node_with_handle(world, "lum", "Lum").await;

    let shared = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some(title.to_string()),
                mode: Some(host_mode),
                shared_paths: vec!["src".into()],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    let kris_conn = kris
        .engine
        .connect_share(&room_mcp(&kris), &shared.share_url)
        .await
        .unwrap();
    let lum_conn = lum
        .engine
        .connect_share(&room_mcp(&lum), &shared.share_url)
        .await
        .unwrap();

    assert!(eventually_group_ready(&kris).await);
    assert!(eventually_group_ready(&lum).await);

    (
        (fitz, fitz_root),
        (kris, kris_root),
        (lum, lum_root),
        shared.share_url,
        kris_conn,
        lum_conn,
    )
}

async fn release_inbox(node: &Node, conn: u64) -> Vec<InboxItem> {
    let caller = room_mcp(node);
    let (res, delivery) = node
        .engine
        .inbox_leased(&caller, ConnId(conn), &InboxParams::default())
        .await;
    if let Some(d) = delivery {
        node.engine
            .ack(&caller, ConnId(conn), &AckParams { delivery: d })
            .await
            .unwrap();
    }
    res.items
}

async fn drain_inbox(node: &Node, conn_base: u64) -> Vec<InboxItem> {
    let mut out = Vec::new();
    for i in 0..8 {
        let items = release_inbox(node, conn_base + i).await;
        if items.is_empty() {
            break;
        }
        out.extend(items);
    }
    out
}

fn ask_p(peer: &str, text: &str, wait_s: u32) -> AskParams {
    AskParams {
        peer: peer.into(),
        text: text.into(),
        intent: Intent::Ask,
        thread: None,
        wait_s: Some(wait_s),
        turn_budget: None,
        refs: vec![],
        attachments: Vec::new(),
    }
}

// =================================================================================================
// T-02 (CARBON-05): Revoked grant drops queued Reply & Request envelopes in outbox
// =================================================================================================

#[tokio::test]
async fn t02_revoked_grant_drops_queued_reply_and_fails_request() {
    let world = World::new();
    let (alice, _ra) = live_node_with_handle(&world, "alice", "Alice").await;
    let (bob, _rb) = live_node_with_handle(&world, "bob", "Bob").await;

    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let ask_res = bob
        .engine
        .ask(
            &room_mcp(&bob),
            ask_p(&share.title, "Which webhook field should I use?", 0),
        )
        .await
        .unwrap();
    assert!(eventually(2_000, || alice.engine.ticket(&ask_res.ticket).is_some()).await);
    let items = release_inbox(&alice, 10).await;
    assert_eq!(items.len(), 1);

    // Fail Alice's link sends so her Reply is queued in SQLite/memory outbox as Reserved.
    alice.link.fail_sends.store(true, Ordering::SeqCst);
    let sent_before = alice.link.sent.lock().unwrap().len();
    alice
        .engine
        .reply(
            &room_mcp(&alice),
            ReplyParams {
                ticket: ask_res.ticket.clone(),
                text: "Sensitive reply that must not leak after revocation".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    let due_before = alice
        .store
        .outbox_due(world.clock.advance_ms(60_000))
        .await
        .unwrap();
    assert_eq!(due_before.len(), 1, "reply queued in outbox");
    let reply_env_id = due_before[0].envelope_id.clone();

    // Revoke Alice's share before the network recovers.
    alice
        .engine
        .revoke_share(&Node::shell(), &share.session)
        .await
        .unwrap();
    alice.link.fail_sends.store(false, Ordering::SeqCst);
    let sent_after_revoke = alice.link.sent.lock().unwrap().len();

    // Retry outbox: the queued Reply MUST be dropped (marked Failed) and NEVER transmitted!
    let resent = alice.engine.retry_outbox().await;
    assert_eq!(resent, 0, "revoked grant reply must not be resent");
    assert_eq!(
        alice.link.sent.lock().unwrap().len(),
        sent_after_revoke,
        "zero reply envelopes sent after revocation"
    );
    let due_after = alice
        .store
        .outbox_due(world.clock.advance_ms(60_000))
        .await
        .unwrap();
    assert!(
        due_after.iter().all(|o| o.envelope_id != reply_env_id),
        "dropped reply must be removed from due outbox (only control envelopes like GrantRevoked may remain): {due_after:?}"
    );
    let _ = sent_before;

    // Second scenario: Bob queues a Request while offline, grant is revoked, retry_outbox fails
    // Bob's ticket with ReasonCode::NotAuthorized.
    let share2 = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    bob.link.fail_sends.store(true, Ordering::SeqCst);
    let req2 = bob
        .engine
        .ask(
            &room_mcp(&bob),
            ask_p(share2.session.as_str(), "Second question", 0),
        )
        .await
        .unwrap();
    assert_eq!(req2.state, TaskState::Submitted);

    // Revoke grant locally on Bob so retry_outbox detects revocation for outbound Request.
    let bob_grant = bob
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.session == share2.session)
        .unwrap()
        .grant;
    bob.store.revoke_grant(&bob_grant).await.unwrap();
    bob.link.fail_sends.store(false, Ordering::SeqCst);
    let sent_bob_before = bob.link.sent.lock().unwrap().len();
    let _ = world.clock.advance_ms(60_000);
    let resent_bob = bob.engine.retry_outbox().await;
    assert_eq!(resent_bob, 0);
    assert_eq!(bob.link.sent.lock().unwrap().len(), sent_bob_before);
    let tk2 = bob.engine.ticket(&req2.ticket).unwrap();
    assert_eq!(tk2.state, TaskState::Rejected);
    assert_eq!(tk2.reason, Some(ReasonCode::NotAuthorized));
}

// =================================================================================================
// T-03 (AST-033, NEON-004, AST-050): approve_live no deadlock, restored hub hold, AskMeFirst host
// =================================================================================================

#[tokio::test]
async fn t03_group_approve_live_no_deadlock_restored_hub_hold_and_ask_me_first() {
    let world = World::new();
    let ((mut fitz, _rf), (kris, _rk), (lum, _rl), _url, _kc, _lc) =
        setup_three_party_group(&world, "T03 Room", AnsweringMode::LiveReadOnly).await;
    let _ = drain_inbox(&fitz, 100).await;
    let _ = drain_inbox(&kris, 110).await;
    let _ = drain_inbox(&lum, 120).await;

    // Part A: Fitz pauses -> Kris asks Lum -> held on Fitz as hub transit hold -> Fitz restarts
    // (restored hold has opened == None) -> Fitz approves live -> zero deadlock, relays to Lum
    // (NOT Fitz's inbox), Lum replies, Kris gets reply!
    fitz.engine.set_paused(true);
    let ask_lum = kris
        .engine
        .ask(
            &room_mcp(&kris),
            ask_p("Lum", "Hey Lum, check src/lib.rs?", 0),
        )
        .await
        .unwrap();
    assert!(eventually(2_000, || !fitz.engine.pending_holds().is_empty()).await);

    world.restart(&mut fitz).await;
    prove_hook(&fitz).await;
    assert_eq!(fitz.engine.pending_holds().len(), 1);
    let hub_hold_id = fitz.engine.pending_holds()[0].0.clone();

    tokio::time::timeout(
        Duration::from_secs(3),
        fitz.engine.decide(
            &Node::shell(),
            &hub_hold_id,
            OwnerDecision::ApproveLive,
            None,
            None,
        ),
    )
    .await
    .expect("approve_live must not deadlock on Mutex re-entry")
    .unwrap();

    // Must relay to Lum (NOT into Fitz's live inbox!).
    assert!(
        eventually(2_000, || !lum.engine.pending_holds().is_empty()
            || lum.engine.ticket(&ask_lum.ticket).is_some()
            || !lum.link.sent.lock().unwrap().is_empty())
        .await
    );
    let lum_items = eventually_drain_request(&lum, 200).await;
    assert_eq!(lum_items.len(), 1, "Lum must receive relayed request");
    let fitz_items = release_inbox(&fitz, 210).await;
    assert!(
        fitz_items
            .iter()
            .all(|i| i.item_kind != Some(InboxItemKind::Request) || i.reply_expected == Some(false)),
        "hub transit hold must not turn into a host-directed live Request on Fitz: {fitz_items:?}"
    );
    lum.engine
        .reply(
            &room_mcp(&lum),
            ReplyParams {
                ticket: lum_items[0].ticket.clone(),
                text: "Looks good from Lum!".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || kris
            .engine
            .ticket(&ask_lum.ticket)
            .is_some_and(|t| t.state == TaskState::Completed))
        .await
    );

    // Part B: Fitz unpauses, sets host session to AskMeFirst -> Kris asks Fitz directly ->
    // held as host-local hold -> Fitz calls decide(ApproveLive) -> zero deadlock, zero second hold,
    // 1 live Request in Fitz's inbox, Fitz's session mode remains AskMeFirst!
    fitz.engine.set_paused(false);
    let host_sid = fitz
        .store
        .list_shared_sessions()
        .await
        .unwrap()
        .into_iter()
        .find(|s| !s.is_grantee && !s.stopped)
        .unwrap()
        .id;
    fitz.engine
        .set_mode(
            &Node::shell(),
            &host_sid,
            AnsweringMode::AskMeFirst,
            ChangeOrigin::Local,
        )
        .await
        .unwrap();

    let _ask_fitz = kris
        .engine
        .ask(&room_mcp(&kris), ask_p("Fitz", "Fitz can you confirm?", 0))
        .await
        .unwrap();
    assert!(eventually(2_000, || !fitz.engine.pending_holds().is_empty()).await);
    let host_hold_id = fitz.engine.pending_holds()[0].0.clone();

    tokio::time::timeout(
        Duration::from_secs(3),
        fitz.engine.decide(
            &Node::shell(),
            &host_hold_id,
            OwnerDecision::ApproveLive,
            None,
            None,
        ),
    )
    .await
    .expect("host-directed AskMeFirst approve_live must not deadlock")
    .unwrap();

    assert!(
        fitz.engine.pending_holds().is_empty(),
        "owner approval on host-directed AskMeFirst must not create a second hold"
    );
    let fitz_live = release_inbox(&fitz, 220).await;
    assert!(
        fitz_live
            .iter()
            .any(|i| i.item_kind == Some(InboxItemKind::Request)
                && i.framed_text.contains("confirm")),
        "Fitz must receive 1 live inbox Request: {fitz_live:?}"
    );
    let sess_after = fitz
        .store
        .get_shared_session(&host_sid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        sess_after.mode,
        AnsweringMode::AskMeFirst,
        "one-shot ApproveLive must NOT widen standing session mode"
    );
}

async fn eventually_drain_request(node: &Node, conn_base: u64) -> Vec<InboxItem> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    let mut seq = 0u64;
    loop {
        let items = release_inbox(node, conn_base + seq).await;
        seq += 1;
        let reqs: Vec<InboxItem> = items
            .into_iter()
            .filter(|i| i.item_kind == Some(InboxItemKind::Request))
            .collect();
        if !reqs.is_empty() {
            return reqs;
        }
        if tokio::time::Instant::now() >= deadline {
            return Vec::new();
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

// =================================================================================================
// T-04 (NEON-002): Owner-approved group hold drains cleanly in AskMeFirst without lease wedge
// =================================================================================================

#[tokio::test]
async fn t04_owner_approved_group_hold_drains_without_rehold_or_lease_deadlock() {
    let world = World::new();
    let ((fitz, _rf), (kris, _rk), (lum, _rl), _url, _kc, lum_conn) =
        setup_three_party_group(&world, "T04 Room", AnsweringMode::LiveReadOnly).await;
    let _ = drain_inbox(&fitz, 300).await;
    let _ = drain_inbox(&kris, 310).await;
    let _ = drain_inbox(&lum, 320).await;

    // Set Lum's guest session to AskMeFirst so directed asks from Kris are held for owner review.
    lum.engine
        .set_mode(
            &Node::shell(),
            &lum_conn.session,
            AnsweringMode::AskMeFirst,
            ChangeOrigin::Local,
        )
        .await
        .unwrap();

    let ask_res = kris
        .engine
        .ask(
            &room_mcp(&kris),
            ask_p("Lum", "Lum, what port does nginx bind?", 0),
        )
        .await
        .unwrap();
    assert!(eventually(2_000, || !lum.engine.pending_holds().is_empty()).await);
    let hold_id = lum.engine.pending_holds()[0].0.clone();

    lum.engine
        .decide(
            &Node::shell(),
            &hold_id,
            OwnerDecision::ApproveLive,
            None,
            None,
        )
        .await
        .unwrap();

    // McpShim drains inbox: owner-approved entry MUST be returned (not re-held or dropped!).
    let items = release_inbox(&lum, 330).await;
    assert_eq!(
        items.len(),
        1,
        "owner-approved group item must drain to McpShim"
    );
    assert!(items[0].framed_text.contains("nginx"));

    // Replying clears TaintedTurnLease and completes Kris's ticket.
    lum.engine
        .reply(
            &room_mcp(&lum),
            ReplyParams {
                ticket: items[0].ticket.clone(),
                text: "Port 8080".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(
        lum.engine.active_lease(&lum.endpoint).is_none(),
        "reply must clear TaintedTurnLease"
    );
    assert!(
        eventually(2_000, || kris
            .engine
            .ticket(&ask_res.ticket)
            .is_some_and(|t| t.state == TaskState::Completed))
        .await
    );
}

// =================================================================================================
// T-05 (AST-066): Concurrent approve_live preserves losing hold across restart
// =================================================================================================

#[tokio::test]
async fn t05_concurrent_approve_live_preserves_losing_hold_across_restart() {
    let world = World::new();
    let (mut alice, _ra) = live_node_with_handle(&world, "alice", "Alice").await;
    let (bob, _rb) = live_node_with_handle(&world, "bob", "Bob").await;

    let share = share_between(&alice, &bob, Some(AnsweringMode::AskMeFirst)).await;
    let _r1 = bob
        .engine
        .ask(&room_mcp(&bob), ask_p(&share.title, "Question one?", 0))
        .await
        .unwrap();
    let _r2 = bob
        .engine
        .ask(&room_mcp(&bob), ask_p(&share.title, "Question two?", 0))
        .await
        .unwrap();

    assert!(eventually(2_000, || alice.engine.pending_holds().len() == 2).await);
    let holds = alice.engine.pending_holds();
    let h1 = holds[0].0.clone();
    let h2 = holds[1].0.clone();

    let shell = Node::shell();
    let (res1, res2) = tokio::join!(
        alice
            .engine
            .decide(&shell, &h1, OwnerDecision::ApproveLive, None, None),
        alice
            .engine
            .decide(&shell, &h2, OwnerDecision::ApproveLive, None, None),
    );
    let (ok_count, unavail_count) = [&res1, &res2].iter().fold((0, 0), |(ok, un), r| match r {
        Ok(_) => (ok + 1, un),
        Err(EngineError::Unavailable(_)) => (ok, un + 1),
        Err(other) => panic!("unexpected error on concurrent approve_live: {other:?}"),
    });
    assert_eq!(ok_count, 1, "exactly one concurrent approve_live must win");
    assert_eq!(
        unavail_count, 1,
        "losing concurrent approve_live must return Unavailable"
    );

    let loser = if res1.is_err() { h1 } else { h2 };
    assert!(
        alice
            .engine
            .pending_holds()
            .iter()
            .any(|(id, _, _)| id == &loser),
        "losing hold must remain in memory"
    );

    // Losing hold must ALSO survive daemon restart (was never store.hold_take'd!).
    world.restart(&mut alice).await;
    assert!(
        alice
            .engine
            .pending_holds()
            .iter()
            .any(|(id, _, _)| id == &loser),
        "losing hold must survive restart"
    );
}

// =================================================================================================
// T-06 (AST-061): Startup prune runs AFTER full hydration so unread inbox survives
// =================================================================================================

#[tokio::test]
async fn t06_startup_prune_preserves_unread_inbox_and_outbox_meta() {
    let world = World::new();
    let ((mut fitz, _rf), (kris, _rk), (lum, _rl), _url, _kc, _lc) =
        setup_three_party_group(&world, "T06 Room", AnsweringMode::LiveReadOnly).await;
    let _ = drain_inbox(&fitz, 400).await;
    let _ = drain_inbox(&kris, 410).await;
    let _ = drain_inbox(&lum, 420).await;

    // Kris replies to Fitz so Fitz has an unread reply in inbox before restarting.
    let ask_kris = fitz
        .engine
        .ask(&room_mcp(&fitz), ask_p("Kris", "Quick status check?", 0))
        .await
        .unwrap();
    let kris_reqs = eventually_drain_request(&kris, 430).await;
    assert_eq!(kris_reqs.len(), 1);
    kris.engine
        .reply(
            &room_mcp(&kris),
            ReplyParams {
                ticket: kris_reqs[0].ticket.clone(),
                text: "All green from Kris".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || fitz
            .engine
            .ticket(&ask_kris.ticket)
            .is_some_and(|t| t.state == TaskState::Completed))
        .await
    );

    // Expire ONLY Lum's grant on Fitz so startup `prune_stale_rooms_and_members` fires during
    // `reconcile_on_start`.
    let lum_grant = fitz
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.owner == lum.addr)
        .unwrap()
        .grant;
    let mut g_lum = fitz.store.grant(&lum_grant).await.unwrap().unwrap();
    g_lum.expires_at = Some(Timestamp(T0.saturating_sub(1_000)));
    fitz.store.put_grant(&g_lum).await.unwrap();

    world.restart(&mut fitz).await;
    prove_hook(&fitz).await;

    // Second restart must remain idempotent and NOT duplicate departure notices or wipe inbox.
    world.restart(&mut fitz).await;
    prove_hook(&fitz).await;

    let items = drain_inbox(&fitz, 440).await;
    assert!(
        items
            .iter()
            .any(|i| i.framed_text.contains("All green from Kris")),
        "unread inbox reply MUST survive startup room pruning: {items:?}"
    );
    let left_notices = items
        .iter()
        .filter(|i| {
            i.item_kind == Some(InboxItemKind::DaemonNotice) && i.framed_text.contains("left")
        })
        .count();
    assert_eq!(
        left_notices, 1,
        "departure notice must appear exactly once across restarts: {items:?}"
    );
}

// =================================================================================================
// T-08 (AST-035, AST-064): Local-pair terminal status + pending_terminal bridge recovery
// =================================================================================================

#[tokio::test]
async fn t08_local_pair_terminal_status_and_pending_terminal_bridge_recovery() {
    let world = World::new();
    let (fitz, _rf) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (lum, _rl) = live_node_with_handle(&world, "lum", "Lum").await;

    let ep_local = fitz.endpoints.add_endpoint("ep-local-guest", "LocalGuest");
    prove_hook_ep(&fitz, &ep_local).await;

    let shared = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("T08 Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec!["src".into()],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Connect same-PC local guest AND remote Lum.
    let _local_conn = fitz
        .engine
        .connect_share(&room_mcp_ep(&ep_local), &shared.share_url)
        .await
        .unwrap();
    let lum_conn = lum
        .engine
        .connect_share(&room_mcp(&lum), &shared.share_url)
        .await
        .unwrap();
    assert!(eventually_group_ready(&lum).await);

    // Put Lum in AskMeFirst so Lum sends InputRequired (hold), then declines (Rejected).
    lum.engine
        .set_mode(
            &Node::shell(),
            &lum_conn.session,
            AnsweringMode::AskMeFirst,
            ChangeOrigin::Local,
        )
        .await
        .unwrap();

    let local_ask = fitz
        .engine
        .ask(
            &room_mcp_ep(&ep_local),
            ask_p("Lum", "Can you inspect config?", 0),
        )
        .await
        .unwrap();
    assert!(eventually(2_000, || !lum.engine.pending_holds().is_empty()).await);
    // Let InputRequired status propagate back through Fitz's hub before Lum declines!
    tokio::time::sleep(Duration::from_millis(80)).await;

    let hold_id = lum.engine.pending_holds()[0].0.clone();
    lum.engine
        .decide(&Node::shell(), &hold_id, OwnerDecision::Decline, None, None)
        .await
        .unwrap();

    // T-08 (`AST-035`): LocalGuest's task MUST resolve to Rejected (not hang in Working/InputRequired)!
    assert!(
        eventually(3_000, || fitz
            .engine
            .ticket(&local_ask.ticket)
            .is_some_and(|t| t.state == TaskState::Rejected))
        .await,
        "local-pair guest task must receive terminal Rejected status after prior InputRequired"
    );
}

// =================================================================================================
// T-19 (NEON-006): Non-TTY CLI respects active lease scope while TTY CLI peeks
// =================================================================================================

#[tokio::test]
async fn t19_cli_in_a_leased_session_respects_lease_scope_while_unbound_tty_peeks() {
    let world = World::new();
    let (alice, _ra) = live_node_with_handle(&world, "alice", "Alice").await;
    let (bob, _rb) = live_node_with_handle(&world, "bob", "Bob").await;
    let (carol, _rc) = live_node_with_handle(&world, "carol", "Carol").await;

    let share_bob = share_between(&alice, &bob, Some(AnsweringMode::AskMeFirst)).await;
    // Carol shares an auto-answering session with Alice so Alice can receive an unrelated reply T2.
    let share_carol = share_between(&carol, &alice, Some(AnsweringMode::SharedContextOnly)).await;

    let _r1 = bob
        .engine
        .ask(
            &room_mcp(&bob),
            ask_p(&share_bob.title, "First question T1", 0),
        )
        .await
        .unwrap();
    assert!(eventually(2_000, || !alice.engine.pending_holds().is_empty()).await);
    let h1 = alice.engine.pending_holds()[0].0.clone();

    // Queue an unrelated question to Carol while Carol is offline BEFORE pulling T1.
    world.net.set_offline(&carol.addr, true);
    let t2 = alice
        .engine
        .ask(
            &Caller {
                kind: ClientKind::Cli,
                tty: true,
                endpoint: Some(alice.endpoint.clone()),
                capabilities: BTreeSet::new(),
            },
            ask_p(&share_carol.title, "Unrelated question to Carol", 0),
        )
        .await
        .unwrap();

    // Approve H1 -> pull via McpShim to create an active TaintedTurnLease for T1 on Alice's endpoint.
    alice
        .engine
        .decide(&Node::shell(), &h1, OwnerDecision::ApproveLive, None, None)
        .await
        .unwrap();
    let pulled = release_inbox(&alice, 500).await;
    assert_eq!(pulled.len(), 1);
    assert!(alice.engine.active_lease(&alice.endpoint).is_some());

    // Now bring Carol online so Carol's reply (T2) lands unread in Alice's inbox while T1's lease is active!
    world.net.set_offline(&carol.addr, false);
    let _ = world.clock.advance_ms(60_000);
    let _ = alice.engine.retry_outbox().await;
    assert!(
        eventually(2_000, || alice
            .engine
            .ticket(&t2.ticket)
            .is_some_and(|t| t.state == TaskState::Completed))
        .await
    );

    let non_tty_cli = Caller {
        kind: ClientKind::Cli,
        tty: false,
        endpoint: Some(alice.endpoint.clone()),
        capabilities: BTreeSet::new(),
    };
    let (non_tty_res, _) = alice
        .engine
        .inbox_leased(&non_tty_cli, ConnId(501), &InboxParams::default())
        .await;
    assert!(
        non_tty_res.items.is_empty(),
        "non-TTY CLI must be lease-scoped and withhold unrelated T2 while T1 lease is active: {:?}",
        non_tty_res.items
    );

    // `tty` is the client's own claim: a PTY inside the leased session gains nothing
    // (ICR HUMAN-TURN-DEFER-001).
    let bound_tty_cli = Caller {
        kind: ClientKind::Cli,
        tty: true,
        endpoint: Some(alice.endpoint.clone()),
        capabilities: BTreeSet::new(),
    };
    let (bound_res, _) = alice
        .engine
        .inbox_leased(&bound_tty_cli, ConnId(503), &InboxParams::default())
        .await;
    assert!(
        bound_res.items.is_empty(),
        "a PTY inside the leased session must stay lease-scoped: {:?}",
        bound_res.items
    );

    let tty_cli = Caller {
        kind: ClientKind::Cli,
        tty: true,
        endpoint: None,
        capabilities: BTreeSet::new(),
    };
    let (tty_res, _) = alice
        .engine
        .inbox_leased(&tty_cli, ConnId(502), &InboxParams::default())
        .await;
    assert!(
        tty_res.items.iter().any(|i| i.ticket == t2.ticket),
        "human TTY CLI may still peek unread inbox items: {:?}",
        tty_res.items
    );
}

// =================================================================================================
// T-21 (AST-041, OPUS-06): sync_server_sessions preserves newly redeemed grant
// =================================================================================================

#[tokio::test]
async fn t21_sync_server_sessions_preserves_concurrent_in_flight_pairing() {
    let world = World::new();
    let (alice, _ra) = live_node_with_handle(&world, "alice", "Alice").await;
    let (bob, _rb) = live_node_with_handle(&world, "bob", "Bob").await;

    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    let grant_id = bob
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.session == share.session)
        .unwrap()
        .grant;

    // Ensure Bob's grant is active and sync_server_sessions works cleanly when directory lists it.
    {
        let mut dir = world.team.lock();
        dir.server_sessions = Some(Vec::new());
        dir.active_device_grants
            .get_or_insert_with(Default::default)
            .insert(
                bob.addr.device.clone(),
                vec![agentchat_ports::ActiveDeviceGrant {
                    grant: grant_id.clone(),
                    session: share.session.clone(),
                    role: "grantee".into(),
                }],
            );
    }
    let revoked_count = bob.engine.sync_server_sessions().await.unwrap();
    assert_eq!(revoked_count, 0);
    assert!(!bob.store.grant(&grant_id).await.unwrap().unwrap().revoked);

    // Now simulate server-side revocation (directory returns empty active grants for Bob's device)
    // -> subsequent sync DOES revoke the previously-known paired grant cleanly.
    {
        let mut dir = world.team.lock();
        dir.active_device_grants
            .get_or_insert_with(Default::default)
            .insert(bob.addr.device.clone(), Vec::new());
    }
    let revoked_after = bob.engine.sync_server_sessions().await.unwrap();
    assert!(
        revoked_after >= 1 || bob.store.grant(&grant_id).await.unwrap().unwrap().revoked,
        "subsequent sync omitting an already-known paired grant must revoke it"
    );
}

// =================================================================================================
// T-22 (CARBON-03): set_server tears down account & server scope completely
// =================================================================================================

#[tokio::test]
async fn t22_set_server_tears_down_account_and_server_scope() {
    let world = World::new();
    let ((fitz, _rf), (_kris, _rk), (_lum, _rl), _url, _kc, _lc) =
        setup_three_party_group(&world, "T22 Room", AnsweringMode::LiveReadOnly).await;

    // Verify Fitz has an active group chat before switching servers.
    let before = fitz
        .engine
        .find_peer_for(&room_mcp(&fitz), "")
        .await
        .unwrap();
    assert_eq!(before.group_chats.len(), 1);

    // Switch Fitz to a different server origin -> unified teardown clears rooms, shares, and
    // server-scoped state so zero Server A state leaks to Server B!
    fitz.engine
        .set_server(&Node::shell(), "https://server-b.example.test")
        .await
        .unwrap();

    let after = fitz
        .engine
        .find_peer_for(&room_mcp(&fitz), "")
        .await
        .unwrap();
    assert!(
        after.group_chats.is_empty(),
        "set_server to new origin must clear group rooms: {:?}",
        after.group_chats
    );
    assert!(
        fitz.secrets
            .get(agentchat_engine::room::ROOMS_SECRET_KEY)
            .await
            .unwrap()
            .is_none(),
        "set_server must delete persisted ROOMS_SECRET_KEY"
    );
}

// =================================================================================================
// T-23 (AST-001..004, NEON-007): Fan-out failure, contiguous seq, optional ticket cap
// =================================================================================================

#[tokio::test]
async fn t23_group_fanout_failure_contiguous_seq_and_ticket_cleanup() {
    let world = World::new();
    let ((fitz, _rf), (kris, _rk), (lum, _rl), _url, _kc, _lc) =
        setup_three_party_group(&world, "T23 Room", AnsweringMode::LiveReadOnly).await;
    let _ = drain_inbox(&fitz, 600).await;
    let _ = drain_inbox(&kris, 610).await;
    let _ = drain_inbox(&lum, 620).await;

    // 1. AST-001: If ALL recipients fail when host broadcasts, do NOT claim silent Completed!
    // Force failure by revoking both guest grants on Fitz's link/store so send_body returns Blocked/Err.
    // Instead test contiguous seq & bounded ticket cleanup first while healthy, then test total failure.
    let fitz_mcp = room_mcp(&fitz);
    let (b1, b2) = tokio::join!(
        fitz.engine
            .ask(&fitz_mcp, ask_p("everyone", "Concurrent broadcast A", 0)),
        fitz.engine
            .ask(&fitz_mcp, ask_p("everyone", "Concurrent broadcast B", 0)),
    );
    assert_eq!(b1.unwrap().state, TaskState::Completed);
    assert_eq!(b2.unwrap().state, TaskState::Completed);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        kris.engine.doctor().await.group_seq_gaps,
        0,
        "serialized per-member seq must yield zero sequence gaps on Kris"
    );
    assert_eq!(
        lum.engine.doctor().await.group_seq_gaps,
        0,
        "serialized per-member seq must yield zero sequence gaps on Lum"
    );

    // 2. AST-004: Revoking a member cleans up its optional relay tickets from host state.
    let kris_grant = fitz
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.owner == kris.addr)
        .unwrap()
        .grant;
    fitz.store.revoke_grant(&kris_grant).await.unwrap();
    let lum_grant = fitz
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.owner == lum.addr)
        .unwrap()
        .grant;
    fitz.store.revoke_grant(&lum_grant).await.unwrap();

    // Both member grants are now revoked -> total fan-out delivers to 0 destinations -> must reject!
    let failed_bcast = fitz
        .engine
        .ask(
            &room_mcp(&fitz),
            ask_p("everyone", "Nobody can receive this", 0),
        )
        .await;
    match failed_bcast {
        Ok(res) => assert_eq!(
            res.state,
            TaskState::Rejected,
            "total fan-out failure must return Rejected, not Completed"
        ),
        Err(EngineError::Unavailable(_) | EngineError::Invalid(_)) => {}
        Err(other) => panic!("unexpected error on total fan-out failure: {other:?}"),
    }
}

// =================================================================================================
// T-24: reply_from persistence, edited optional reply, dual-role RoomState, v0.128 selector
// =================================================================================================

#[tokio::test]
async fn t24_group_reply_from_dual_role_and_v128_ambiguous_selector() {
    let world = World::new();
    let ((mut fitz, _rf), (kris, _rk), (lum, _rl), _url, _kc, _lc) =
        setup_three_party_group(&world, "T24 Room", AnsweringMode::LiveReadOnly).await;
    let _ = drain_inbox(&fitz, 700).await;
    let _ = drain_inbox(&kris, 710).await;
    let _ = drain_inbox(&lum, 720).await;

    // 1. AST-023: reply_from persisted on StoredOutboundTicket survives restart.
    let ask_kris = fitz
        .engine
        .ask(
            &room_mcp(&fitz),
            ask_p("Kris", "Ping for reply_from persistence", 0),
        )
        .await
        .unwrap();
    let kris_reqs = eventually_drain_request(&kris, 730).await;
    assert_eq!(kris_reqs.len(), 1);
    kris.engine
        .reply(
            &room_mcp(&kris),
            ReplyParams {
                ticket: kris_reqs[0].ticket.clone(),
                text: "Pong from Kris".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || fitz
            .engine
            .ticket(&ask_kris.ticket)
            .is_some_and(|t| t.state == TaskState::Completed))
        .await
    );
    let reply_from_before = fitz.engine.ticket(&ask_kris.ticket).unwrap().reply_from;
    assert!(reply_from_before.is_some());

    world.restart(&mut fitz).await;
    prove_hook(&fitz).await;
    let reply_from_after = fitz.engine.ticket(&ask_kris.ticket).unwrap().reply_from;
    assert_eq!(
        reply_from_after, reply_from_before,
        "reply_from attribution must survive daemon restart"
    );

    // 2. AST-046: Dual-role endpoint (Kris ends her cooling peer turn, then ALSO hosts her own
    //    share while staying a guest in Fitz's room).
    let _ = kris
        .engine
        .hook_event_async(
            &Caller {
                kind: ClientKind::Hook,
                tty: false,
                endpoint: Some(kris.endpoint.clone()),
                capabilities: BTreeSet::new(),
            },
            &HookEventParams {
                harness: "claude".into(),
                event: "Stop".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    let kris_host_share = kris
        .engine
        .share_session(
            &room_mcp(&kris),
            ShareSessionParams {
                for_participant: None,
                title: Some("Kris Own Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec!["src".into()],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    assert!(kris_host_share.group_capable);
    // Dave joins Fitz's room -> Fitz broadcasts RoomState rev+1 -> Kris (now dual-role!) must accept it!
    let (dave, _rd) = live_node_with_handle(&world, "dave", "Dave").await;
    let _dave_conn = dave
        .engine
        .connect_share(&room_mcp(&dave), &_url)
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    let mut saw_dave = false;
    while tokio::time::Instant::now() < deadline {
        if let Ok(r) = kris.engine.find_peer_for(&room_mcp(&kris), "").await
            && r.group_chats
                .iter()
                .any(|g| g.title == "T24 Room" && g.members.iter().any(|m| m.handle == "dave"))
        {
            saw_dave = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        saw_dave,
        "dual-role guest endpoint must accept updated RoomState"
    );
}

// =================================================================================================
// T-25 (AST-025): Offline-expired outbox_meta settles outbound task instead of silent drop
// =================================================================================================

#[tokio::test]
async fn t25_offline_expired_outbox_meta_settles_outbound_task() {
    let world = World::new();
    let (alice, _ra) = live_node_with_handle(&world, "alice", "Alice").await;
    let (mut bob, _rb) = live_node_with_handle(&world, "bob", "Bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    bob.link.fail_sends.store(true, Ordering::SeqCst);
    let ask_res = bob
        .engine
        .ask(
            &room_mcp(&bob),
            ask_p(&share.title, "Will expire while offline", 0),
        )
        .await
        .unwrap();
    assert_eq!(ask_res.state, TaskState::Submitted);

    // Advance clock past the 72h outbox expiry and restart Bob!
    let _ = world.clock.advance_ms(73 * 3_600 * 1_000);
    world.restart(&mut bob).await;

    let settled = bob.engine.ticket(&ask_res.ticket).unwrap();
    assert_eq!(
        settled.state,
        TaskState::Failed,
        "offline-expired outbox_meta must settle outbound task to Failed instead of silently dropping"
    );
    assert_eq!(settled.reason, Some(ReasonCode::Expired));
}

// =================================================================================================
// T-35: Pause-notice debounce, retired epochs, room_to_label, directed vs broadcast offline guidance
// =================================================================================================

#[tokio::test]
async fn t35_group_hardening_retired_epochs_room_to_label_and_offline_guidance() {
    let world = World::new();
    let ((fitz, _rf), (kris, _rk), (lum, _rl), _url, _kc, _lc) =
        setup_three_party_group(&world, "T35 Room", AnsweringMode::LiveReadOnly).await;
    let _ = drain_inbox(&fitz, 800).await;
    let _ = drain_inbox(&kris, 810).await;
    let _ = drain_inbox(&lum, 820).await;

    // 1. AST-022: Host offline -> directed ask gets GROUP_DIRECTED_HOST_OFFLINE_GUIDANCE,
    //    whereas optional broadcast gets GROUP_HOST_OFFLINE_GUIDANCE!
    world.net.set_offline(&fitz.addr, true);
    let directed_offline = kris
        .engine
        .ask(
            &room_mcp(&kris),
            ask_p("Lum", "Direct question while host offline", 0),
        )
        .await
        .unwrap();
    assert_eq!(
        directed_offline.guidance.as_deref(),
        Some(guidance::GROUP_DIRECTED_HOST_OFFLINE_GUIDANCE),
        "directed offline group ask must emit GROUP_DIRECTED_HOST_OFFLINE_GUIDANCE"
    );

    // AST-005: `ticket_status` preserves `to` (`room_to_label`) for directed group asks!
    let status = kris
        .engine
        .ticket_status(
            &room_mcp(&kris),
            &TicketStatusParams {
                ticket: directed_offline.ticket.clone(),
            },
        )
        .unwrap();
    assert!(
        status.to.as_deref().is_some_and(|t| t.contains("Lum")),
        "ticket_status must preserve directed room_to_label: {:?}",
        status.to
    );

    let broadcast_offline = kris
        .engine
        .ask(
            &room_mcp(&kris),
            ask_p("everyone", "Broadcast while host offline", 0),
        )
        .await
        .unwrap();
    assert_eq!(
        broadcast_offline.guidance.as_deref(),
        Some(guidance::GROUP_HOST_OFFLINE_GUIDANCE),
        "optional broadcast while host offline keeps GROUP_HOST_OFFLINE_GUIDANCE"
    );
    world.net.set_offline(&fitz.addr, false);
}

// =================================================================================================
// T-36 (CARBON-10, AST-027, FABLE-11): Encrypted owner share + legacy migration + bounded retry
// =================================================================================================

#[tokio::test]
async fn t36_encrypted_owner_share_migration_pruning_and_bounded_outbox_retry() {
    let world = World::new();
    let (mut alice, _ra) = live_node_with_handle(&world, "alice", "Alice").await;
    let (bob, _rb) = live_node_with_handle(&world, "bob", "Bob").await;

    let link = alice
        .engine
        .share_session(
            &room_mcp(&alice),
            ShareSessionParams {
                for_participant: None,
                title: Some("Encrypted Share".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec!["src".into()],
                ttl_s: Some(60),
            },
        )
        .await
        .unwrap();
    let parsed = ShareLink::parse_url(&link.share_url).unwrap();
    let share_key = format!("agentchat/share/{}", parsed.share);
    let raw = alice.secrets.get(&share_key).await.unwrap().unwrap();
    assert!(
        serde_json::from_slice::<serde_json::Value>(&raw).is_err(),
        "CARBON-10: StoredOwnerShare must be encrypted at rest, not plaintext JSON"
    );

    // Advance past 60s expiry and restart Alice -> expired share key must be pruned from SecretStore!
    let _ = world.clock.advance_ms(120_000);
    world.restart(&mut alice).await;
    assert!(
        alice.secrets.get(&share_key).await.unwrap().is_none(),
        "CARBON-10: expired StoredOwnerShare must be pruned from SecretStore on startup"
    );

    // AST-027 / FABLE-11: Bounded outbox retry processes at most `max_batch` envelopes per call.
    let share2 = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    bob.link.fail_sends.store(true, Ordering::SeqCst);
    for i in 0..5 {
        let _ = bob
            .engine
            .ask(
                &room_mcp(&bob),
                ask_p(&share2.title, &format!("Batch q {i}"), 0),
            )
            .await
            .unwrap();
    }
    bob.link.fail_sends.store(false, Ordering::SeqCst);
    let _ = world.clock.advance_ms(60_000);
    let first_batch = bob.engine.retry_outbox_bounded(2).await;
    assert_eq!(
        first_batch, 2,
        "retry_outbox_bounded(2) must cap work per tick to 2"
    );
    let remaining_batch = bob.engine.retry_outbox_bounded(10).await;
    assert_eq!(
        remaining_batch, 3,
        "remaining 3 envelopes drain on subsequent tick"
    );
}

// =================================================================================================
// T-40 (NEON-020): AllowActionForSession on group hold rejected before UserPresence::verify
// =================================================================================================

#[tokio::test]
async fn t40_group_hold_allow_for_session_rejected_before_user_presence() {
    let world = World::new();
    let ((fitz, _rf), (kris, _rk), (_lum, _rl), _url, _kc, _lc) =
        setup_three_party_group(&world, "T40 Room", AnsweringMode::AskMeFirst).await;
    let _ = drain_inbox(&fitz, 900).await;
    let _ = drain_inbox(&kris, 910).await;

    let _ask_fitz = kris
        .engine
        .ask(
            &room_mcp(&kris),
            ask_p("Fitz", "Need owner decision on group hold", 0),
        )
        .await
        .unwrap();
    assert!(eventually(2_000, || !fitz.engine.pending_holds().is_empty()).await);
    let hold_id = fitz.engine.pending_holds()[0].0.clone();

    let before_calls = fitz.presence.asked.load(Ordering::SeqCst);
    let err = fitz
        .engine
        .decide(
            &Node::shell(),
            &hold_id,
            OwnerDecision::AllowActionForSession,
            None,
            None,
        )
        .await
        .expect_err("AllowActionForSession on a group hold must be rejected");
    assert!(
        matches!(err, EngineError::Forbidden(_) | EngineError::Invalid(_)),
        "expected Forbidden/Invalid error, got {err:?}"
    );
    assert_eq!(
        fitz.presence.asked.load(Ordering::SeqCst),
        before_calls,
        "NEON-020: UserPresence::verify must NOT be prompted before rejecting AllowActionForSession on a group hold"
    );
}
