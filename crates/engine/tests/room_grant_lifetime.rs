//! Regression tests for `v0.147` decoupled group-room grant lifetime, upgrade startup
//! self-heal, periodic room-member pruning, and stale-grant enforcement in `find_peer_for`
//! and `room/private.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agentchat_engine::{Caller, DaemonConfig, EngineError};
use agentchat_ipc_contract::{
    AskParams, CAP_DAEMON_GUIDANCE_V1, CAP_MESSAGE_V1, CAP_ROOM_PRIVATE_V1, CAP_ROOM_V1,
    CloseParams, HookEventParams, InboxParams, ReplyParams, ShareSessionParams, TicketStatusParams,
};
use agentchat_ports::{Clock as _, Store as _};
use agentchat_protocol::{AnsweringMode, GrantId, Intent, Timestamp};
use serde_json::json;
use support::{Node, World};
use tokio_util::sync::CancellationToken;

fn mcp_caller(node: &Node) -> Caller {
    let mut c = Caller::mcp(node.endpoint.clone());
    for cap in [
        CAP_ROOM_V1,
        CAP_DAEMON_GUIDANCE_V1,
        CAP_MESSAGE_V1,
        CAP_ROOM_PRIVATE_V1,
    ] {
        c.capabilities.insert(cap.to_string());
    }
    c
}

async fn prove_hook(node: &Node) {
    let _ = node
        .engine
        .hook_event_async(
            &Caller {
                kind: agentchat_ipc_contract::ClientKind::Hook,
                tty: false,
                endpoint: Some(node.endpoint.clone()),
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

async fn until<F, Fut>(ms: u64, what: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
    loop {
        if cond().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after {ms}ms waiting for: {what}"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn temp_root(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "agentchat-room-grant-lifetime-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn live_cfg() -> DaemonConfig {
    DaemonConfig {
        write_private_file: Some(Arc::new(|path: &Path, bytes: &[u8]| {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(path, bytes).map_err(|e| e.to_string())
        })),
        ..DaemonConfig::default()
    }
}

async fn setup_three_member_room(
    w: &World,
    ttl_s: Option<u32>,
) -> (Node, Node, Node, String, GrantId, GrantId) {
    let host = w
        .node_with_root("Host", live_cfg(), None, None, temp_root("host"))
        .await;
    let bob = w
        .node_with_root("Bob", live_cfg(), None, None, temp_root("bob"))
        .await;
    let carol = w
        .node_with_root("Carol", live_cfg(), None, None, temp_root("carol"))
        .await;
    for n in [&host, &bob, &carol] {
        prove_hook(n).await;
    }

    let shared = host
        .engine
        .share_session(
            &mcp_caller(&host),
            ShareSessionParams {
                mode: Some(AnsweringMode::LiveReadOnly),
                title: Some("Acme Room".into()),
                shared_paths: vec![],
                ttl_s,
                for_participant: None,
            },
        )
        .await
        .unwrap();

    bob.engine
        .connect_share(&mcp_caller(&bob), &shared.share_url)
        .await
        .unwrap();
    carol
        .engine
        .connect_share(&mcp_caller(&carol), &shared.share_url)
        .await
        .unwrap();

    // Wait until Host has an active 3-member room and both guests have received RoomState.
    until(
        3_000,
        "3-member room active on host and both guests",
        || async {
            let fp_h = host
                .engine
                .find_peer_for(&mcp_caller(&host), "")
                .await
                .unwrap();
            let fp_b = bob
                .engine
                .find_peer_for(&mcp_caller(&bob), "")
                .await
                .unwrap();
            let fp_c = carol
                .engine
                .find_peer_for(&mcp_caller(&carol), "")
                .await
                .unwrap();
            fp_h.group_chats.len() == 1
                && fp_h.group_chats[0].members.len() == 3
                && fp_b.group_chats.len() == 1
                && fp_c.group_chats.len() == 1
        },
    )
    .await;

    let bob_grant = bob
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .grant;
    let carol_grant = carol
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .grant;

    (host, bob, carol, shared.share_url, bob_grant, carol_grant)
}

#[tokio::test]
async fn room_member_stays_authorized_past_invite_link_expiry_while_unredeemed_link_expires() {
    let w = World::new();
    // Use default 7-day invite TTL (`ttl_s: None`) to mirror production rooms.
    let (host, bob, carol, share_url, bob_grant, carol_grant) =
        setup_three_member_room(&w, None).await;
    let dave = w.node("Dave").await;
    prove_hook(&dave).await;

    // Both host grants and guest mirror grants must have decoupled `expires_at == None`.
    for g in [&bob_grant, &carol_grant] {
        let host_g = host.store.grant(g).await.unwrap().unwrap();
        assert_eq!(
            host_g.expires_at, None,
            "host room-member grant must not expire on invite TTL"
        );
    }
    assert_eq!(
        bob.store
            .grant(&bob_grant)
            .await
            .unwrap()
            .unwrap()
            .expires_at,
        None
    );
    assert_eq!(
        carol
            .store
            .grant(&carol_grant)
            .await
            .unwrap()
            .unwrap()
            .expires_at,
        None
    );

    // Advance to day 6 and run normal KEM rotation (7-day KEM cert lifetime), then advance to day 8
    // — strictly past the default 7-day invite-link expiry!
    w.clock.advance_ms(6 * 86_400_000);
    for n in [&host, &bob, &carol, &dave] {
        n.engine.maybe_rotate_kem().await;
    }
    w.clock.advance_ms(2 * 86_400_000);
    for n in [&host, &bob, &carol] {
        prove_hook(n).await;
    }

    // (a) Unredeemed invite link MUST still expire on schedule.
    let late_join = dave
        .engine
        .connect_share(&mcp_caller(&dave), &share_url)
        .await;
    assert!(
        late_join.is_err(),
        "unredeemed invite link must be rejected after TTL expires"
    );

    // (b) Joined members Bob & Carol stay authorized past invite expiry for find_peer + private ask + reply.
    let fp_h = host
        .engine
        .find_peer_for(&mcp_caller(&host), "")
        .await
        .unwrap();
    assert_eq!(fp_h.group_chats.len(), 1);
    assert_eq!(fp_h.group_chats[0].members.len(), 3);

    let ask_res = host
        .engine
        .ask(
            &mcp_caller(&host),
            AskParams {
                peer: "private:Bob".into(),
                text: "Still connected past day 7?".into(),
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

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let received_ticket = loop {
        let inbox = bob.engine.inbox(
            &mcp_caller(&bob),
            &InboxParams {
                include_notes: false,
                now: true,
                ..Default::default()
            },
        );
        if let Some(item) = inbox
            .items
            .into_iter()
            .find(|i| i.framed_text.contains("Still connected past day 7?"))
        {
            break item.ticket;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Bob to receive private message past invite expiry; ask_res={ask_res:?}, status={:?}, bob_inbox={:?}",
            host.engine.ticket_status(
                &mcp_caller(&host),
                &TicketStatusParams {
                    ticket: ask_res.ticket.clone(),
                },
            ),
            bob.engine.inbox(
                &mcp_caller(&bob),
                &InboxParams {
                    include_notes: true,
                    now: true,
                    ..Default::default()
                },
            )
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    };

    bob.engine
        .reply(
            &mcp_caller(&bob),
            ReplyParams {
                ticket: received_ticket,
                text: "Yes, loud and clear!".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();

    until(
        3_000,
        "Host receives Bob's private reply past invite expiry",
        || async {
            host.engine
                .ticket_status(
                    &mcp_caller(&host),
                    &TicketStatusParams {
                        ticket: ask_res.ticket.clone(),
                    },
                )
                .is_ok_and(|s| s.reply_text.as_deref() == Some("Yes, loud and clear!"))
        },
    )
    .await;

    // (c) Explicit close_session STILL revokes membership immediately.
    bob.engine
        .close_session(
            &mcp_caller(&bob),
            CloseParams {
                peer: None,
                all: false,
            },
        )
        .await
        .unwrap();
    until(3_000, "explicit leave removes Bob immediately", || async {
        let fp = host
            .engine
            .find_peer_for(&mcp_caller(&host), "")
            .await
            .unwrap();
        fp.group_chats.len() == 1 && fp.group_chats[0].members.len() == 2
    })
    .await;
}

#[tokio::test]
async fn upgrade_startup_lifts_active_room_grant_expiries_without_resurrecting_expired_or_revoked()
{
    let w = World::new();
    let (host, bob, carol, _share_url, bob_grant, carol_grant) =
        setup_three_member_room(&w, Some(7 * 86_400)).await;

    let now = w.clock.now();
    // Simulate pre-v0.147 persisted state on Host & Bob:
    // - Bob's grant is still active with a legacy 1h expiry (should be lifted on startup).
    // - Carol's grant is ALREADY expired (must NOT be resurrected; must be pruned on startup).
    let mut g_bob_host = host.store.grant(&bob_grant).await.unwrap().unwrap();
    g_bob_host.expires_at = Some(now.saturating_add_secs(3_600));
    host.store.put_grant(&g_bob_host).await.unwrap();

    let mut g_carol_host = host.store.grant(&carol_grant).await.unwrap().unwrap();
    g_carol_host.expires_at = Some(Timestamp(now.as_millis().saturating_sub(1_000)));
    host.store.put_grant(&g_carol_host).await.unwrap();

    let mut g_bob_guest = bob.store.grant(&bob_grant).await.unwrap().unwrap();
    g_bob_guest.expires_at = Some(now.saturating_add_secs(3_600));
    bob.store.put_grant(&g_bob_guest).await.unwrap();

    // Simulate daemon upgrade restart via reconcile_on_start on Host and Bob.
    host.engine.reconcile_on_start().await;
    bob.engine.reconcile_on_start().await;

    // Active Bob grant is lifted to None on both Host and Bob.
    assert_eq!(
        host.store
            .grant(&bob_grant)
            .await
            .unwrap()
            .unwrap()
            .expires_at,
        None
    );
    assert_eq!(
        bob.store
            .grant(&bob_grant)
            .await
            .unwrap()
            .unwrap()
            .expires_at,
        None
    );

    // Already-expired Carol grant is NOT resurrected and IS pruned from Host's room.
    assert!(
        host.store
            .grant(&carol_grant)
            .await
            .unwrap()
            .unwrap()
            .expires_at
            .is_some_and(|e| e <= now),
        "already-expired grant must never be resurrected"
    );
    let fp_after = host
        .engine
        .find_peer_for(&mcp_caller(&host), "")
        .await
        .unwrap();
    assert_eq!(fp_after.group_chats.len(), 1);
    assert!(
        !fp_after.group_chats[0]
            .members
            .iter()
            .any(|m| m.display_name == "Carol"),
        "already-expired Carol must be pruned on startup"
    );

    // Advancing clock past Bob's old 1h deadline keeps Bob live and reachable!
    w.clock.advance_ms(7_200_000);
    let fp_later = host
        .engine
        .find_peer_for(&mcp_caller(&host), "")
        .await
        .unwrap();
    assert_eq!(fp_later.group_chats.len(), 1);
    assert!(
        fp_later.group_chats[0]
            .members
            .iter()
            .any(|m| m.display_name == "Bob"),
        "lifted Bob membership must survive past legacy 1h expiry"
    );
    let _ = carol;
}

#[tokio::test]
async fn expired_room_grant_never_shows_online_in_find_peer_and_private_ask_fails_fast() {
    let w = World::new();
    let (host, bob, carol, _share_url, bob_grant, carol_grant) =
        setup_three_member_room(&w, Some(7 * 86_400)).await;

    let past = Timestamp(w.clock.now().as_millis().saturating_sub(5_000));

    // (1) Expire Bob's grant on Host, then immediately attempt private ask BEFORE find_peer:
    // must fail fast with Forbidden (expired/revoked) instead of sealing onto a dead grant.
    let mut g_bob = host.store.grant(&bob_grant).await.unwrap().unwrap();
    g_bob.expires_at = Some(past);
    host.store.put_grant(&g_bob).await.unwrap();

    let priv_err = host
        .engine
        .ask(
            &mcp_caller(&host),
            AskParams {
                peer: "private:Bob".into(),
                text: "Should fail fast".into(),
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
    assert!(
        matches!(priv_err, EngineError::Forbidden(ref msg) if msg.contains("expired")),
        "private ask to expired member must fail fast with Forbidden(expired), got: {priv_err:?}"
    );

    // (2) Expire Carol's grant on Host, then call find_peer: Carol must NEVER appear online.
    let mut g_carol = host.store.grant(&carol_grant).await.unwrap().unwrap();
    g_carol.expires_at = Some(past);
    host.store.put_grant(&g_carol).await.unwrap();

    let fp = host
        .engine
        .find_peer_for(&mcp_caller(&host), "")
        .await
        .unwrap();
    for gc in &fp.group_chats {
        assert!(
            !gc.members
                .iter()
                .any(|m| m.display_name == "Bob" || m.display_name == "Carol"),
            "find_peer must prune and hide expired members: {:?}",
            gc.members
        );
    }

    // (3) Guest-side expired mirror grant also fails fast on private ask.
    let (host2, bob2, _carol2, _url2, bob2_grant, _carol2_grant) =
        setup_three_member_room(&w, Some(7 * 86_400)).await;
    let past2 = Timestamp(w.clock.now().as_millis().saturating_sub(5_000));
    let mut g_bob2_guest = bob2.store.grant(&bob2_grant).await.unwrap().unwrap();
    g_bob2_guest.expires_at = Some(past2);
    bob2.store.put_grant(&g_bob2_guest).await.unwrap();

    let guest_err = bob2
        .engine
        .ask(
            &mcp_caller(&bob2),
            AskParams {
                peer: "private:Host".into(),
                text: "Guest expired".into(),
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
    assert!(
        matches!(guest_err, EngineError::Forbidden(ref msg) if msg.contains("expired")),
        "guest private ask on expired grant must fail fast with Forbidden, got: {guest_err:?}"
    );
    let _ = (bob, carol, host2);
}

#[tokio::test]
async fn periodic_background_tick_prunes_expired_room_member() {
    let w = World::new();
    let (host, bob, carol, _share_url, bob_grant, _carol_grant) =
        setup_three_member_room(&w, Some(7 * 86_400)).await;

    let past = Timestamp(w.clock.now().as_millis().saturating_sub(5_000));
    let mut g_bob = host.store.grant(&bob_grant).await.unwrap().unwrap();
    g_bob.expires_at = Some(past);
    host.store.put_grant(&g_bob).await.unwrap();

    // Drive a fast background loop (1ms tick -> 30 ticks = ~30ms hits ACTIVITY_FLUSH_EVERY_TICKS).
    // When periodic tick prunes Bob, Host broadcasts updated RoomState to Carol (2 members left).
    let shutdown = CancellationToken::new();
    let bg = tokio::spawn(
        host.engine
            .clone()
            .run_background_every(shutdown.clone(), Duration::from_millis(1)),
    );

    until(
        3_000,
        "periodic tick prunes Bob and updates Carol's roster",
        || async {
            let fp_c = carol
                .engine
                .find_peer_for(&mcp_caller(&carol), "")
                .await
                .unwrap();
            fp_c.group_chats.len() == 1
                && fp_c.group_chats[0].members.len() == 2
                && !fp_c.group_chats[0]
                    .members
                    .iter()
                    .any(|m| m.display_name == "Bob")
        },
    )
    .await;

    shutdown.cancel();
    let _ = bg.await;
    let _ = bob;
}

#[tokio::test]
async fn guest_reconnecting_with_fresh_link_after_expiry_supersedes_old_guest_room_and_sends_on_new_grant()
 {
    let w = World::new();
    let (host, bob, _carol, _share_url, bob_old_grant, _carol_grant) =
        setup_three_member_room(&w, Some(7 * 86_400)).await;

    // Reproduce exact Dec 25 field bug (tk_01MAQTJE18N7JBPNT4KEWR4KXX):
    // Bob's old grant expires on BOTH Host and Bob while both daemons stay running, leaving the
    // old grant sitting lexicographically first in Bob's `guest_rooms`.
    let past = Timestamp(w.clock.now().as_millis().saturating_sub(5_000));
    let mut g_host = host.store.grant(&bob_old_grant).await.unwrap().unwrap();
    g_host.expires_at = Some(past);
    host.store.put_grant(&g_host).await.unwrap();
    let mut g_bob = bob.store.grant(&bob_old_grant).await.unwrap().unwrap();
    g_bob.expires_at = Some(past);
    bob.store.put_grant(&g_bob).await.unwrap();

    // Advance clock slightly so the new grant ULID sorts strictly AFTER `bob_old_grant`.
    w.clock.advance_ms(10_000);

    // Host mints a fresh share link on the SAME room; Bob reconnects on the same endpoint.
    let fresh = host
        .engine
        .share_session(
            &mcp_caller(&host),
            ShareSessionParams {
                mode: Some(AnsweringMode::LiveReadOnly),
                title: Some("Acme Room".into()),
                shared_paths: vec![],
                ttl_s: Some(29 * 86_400),
                for_participant: None,
            },
        )
        .await
        .unwrap();

    bob.engine
        .connect_share(&mcp_caller(&bob), &fresh.share_url)
        .await
        .unwrap();

    // Wait for RoomState on the new grant to land on Bob.
    until(3_000, "Bob receives RoomState on fresh grant", || async {
        let fp = bob
            .engine
            .find_peer_for(&mcp_caller(&bob), "")
            .await
            .unwrap();
        fp.group_chats.len() == 1 && fp.group_chats[0].members.len() == 3
    })
    .await;

    // Immediately after reconnecting, Bob sends a private message to Host — must route on the NEW
    // grant and be accepted by Host (NOT rejected `not_authorized` via the old expired grant!).
    let ask_res = bob
        .engine
        .ask(
            &mcp_caller(&bob),
            AskParams {
                peer: "private:Host".into(),
                text: "Reconnected cleanly on new grant!".into(),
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

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let inbox = host.engine.inbox(
            &mcp_caller(&host),
            &InboxParams {
                include_notes: false,
                now: true,
                ..Default::default()
            },
        );
        if inbox
            .items
            .iter()
            .any(|i| i.framed_text.contains("Reconnected cleanly on new grant!"))
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Host must receive Bob's message on the new grant, status={:?}",
            bob.engine.ticket_status(
                &mcp_caller(&bob),
                &TicketStatusParams {
                    ticket: ask_res.ticket.clone(),
                },
            )
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}
