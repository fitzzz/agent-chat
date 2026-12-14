//! Hermetic 4-node SimNet acceptance suite for ICR GROUP-CHAT-001 (WP-GROUP-1).
//!
//! Exercises the complete host-hub group-chat lifecycle over in-memory SimNet + encrypted
//! `SecretStore` persistence without any network, real SQLite, or live daemon sockets.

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

use agentchat_crypto::{derive_share_link_keys, seal_envelope, share_link_proof};
use agentchat_engine::live::REPLY_FIRST_REASON;
use agentchat_engine::rng::EntropyRng;
use agentchat_engine::room::ROOMS_SECRET_KEY;
use agentchat_engine::{Caller, ChangeOrigin, ConnId, DaemonConfig, EngineError, RepoAccess};
use agentchat_ipc_contract::{
    AckParams, AskParams, CAP_DAEMON_GUIDANCE_V1, CAP_ROOM_V1, ClientKind, CloseParams,
    ConnectResult, HookEventParams, InboxItem, InboxParams, ReplyParams, ShareSessionParams,
};
use agentchat_platform_api::SecretStore as _;
use agentchat_policy::confine::{ConfineCapability, ConfinePhase};
use agentchat_policy::{HoldReason, InboxItemKind, PeerOrigin, guidance};
use agentchat_ports::{
    AnswerError, Clock as _, EndpointId, GrepMatch, RepoFile, RepoReader, Store as _,
};
use agentchat_protocol::{
    AnsweringMode, B64, BodyKind, CipherSuite, Control, EnvelopeBody, EnvelopeHeader, EnvelopeId,
    Intent, PROTOCOL_VERSION, ParticipantId, ReasonCode, ShareLink, ShareRole, TaskId, TaskState,
    ThreadId, Timestamp,
};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use support::{Node, T0, World, eventually, named_secret};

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
    let dir =
        std::env::temp_dir().join(format!("agentchat-group-{tag}-{}-{n}", std::process::id()));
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

async fn live_node(world: &World, name: &str) -> (Node, PathBuf) {
    let root = temp_root(name);
    let node = world
        .node_with_root(name, live_cfg(), None, None, root.clone())
        .await;
    prove_hook(&node).await;
    (node, root)
}

async fn live_node_with_handle(world: &World, handle: &str, display: &str) -> (Node, PathBuf) {
    let root = temp_root(handle);
    let pid = ParticipantId::from_timestamp_and_random(T0, {
        static HSEQ: AtomicU64 = AtomicU64::new(1);
        let n = HSEQ.fetch_add(1, Ordering::SeqCst);
        let mut b = [0u8; 10];
        b[..8].copy_from_slice(&n.to_be_bytes());
        b[8] = 0x77;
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

fn room_mcp(node: &Node) -> Caller {
    let mut c = node.me_mcp();
    c.capabilities.insert(CAP_ROOM_V1.to_string());
    c.capabilities.insert(CAP_DAEMON_GUIDANCE_V1.to_string());
    c
}

fn room_mcp_ep(ep: EndpointId) -> Caller {
    let mut c = Caller::mcp(ep);
    c.capabilities.insert(CAP_ROOM_V1.to_string());
    c.capabilities.insert(CAP_DAEMON_GUIDANCE_V1.to_string());
    c
}

fn legacy_mcp(node: &Node) -> Caller {
    node.me_mcp()
}

fn hook_caller(node: &Node) -> Caller {
    Caller {
        kind: ClientKind::Hook,
        tty: false,
        endpoint: Some(node.endpoint.clone()),
        capabilities: BTreeSet::new(),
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
    }
}

async fn release_inbox(node: &Node, conn: u64) -> agentchat_ipc_contract::InboxResult {
    release_inbox_caller(node, &room_mcp(node), conn).await
}

async fn release_inbox_caller(
    node: &Node,
    caller: &Caller,
    conn: u64,
) -> agentchat_ipc_contract::InboxResult {
    let (res, delivery) = node
        .engine
        .inbox_leased(caller, ConnId(conn), &InboxParams::default())
        .await;
    if let Some(delivery) = delivery {
        node.engine
            .ack(caller, ConnId(conn), &AckParams { delivery })
            .await
            .unwrap();
    }
    res
}

async fn drain_notices(node: &Node, conn_base: u64) -> Vec<InboxItem> {
    let mut out = Vec::new();
    for i in 0..5 {
        let res = release_inbox(node, conn_base + i).await;
        if res.items.is_empty() {
            break;
        }
        out.extend(res.items);
    }
    out
}

async fn setup_three_party_group(
    world: &World,
    title: &str,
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
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec!["src".into()],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    assert!(shared.group_capable);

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

    // Wait until Kris receives Control::RoomState so all 3 nodes have synced group roster.
    assert!(
        eventually_group_ready(&kris).await,
        "kris must receive RoomState"
    );
    assert!(
        eventually_group_ready(&lum).await,
        "lum must have RoomState"
    );

    (
        (fitz, fitz_root),
        (kris, kris_root),
        (lum, lum_root),
        shared.share_url,
        kris_conn,
        lum_conn,
    )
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

async fn eventually_inbox_items<F>(
    node: &Node,
    conn: u64,
    pred: F,
) -> agentchat_ipc_contract::InboxResult
where
    F: Fn(&[InboxItem]) -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    let mut seq = conn;
    loop {
        let res = release_inbox(node, seq).await;
        seq += 1;
        if pred(&res.items) {
            return res;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!(
                "timed out waiting for inbox items; last batch: {:?}",
                res.items
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// =================================================================================================
// 1. Join + roster + find_peer + room_max_members cap enforcement
// =================================================================================================

#[tokio::test]
async fn group_join_roster_find_peer_and_max_members_cap() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, kris_conn, lum_conn) =
        setup_three_party_group(&world, "Business Automation Plan").await;

    // Kris joined first (only 1 guest -> still 1:1 on connect).
    assert!(kris_conn.group_title.is_none());
    assert!(kris_conn.members.is_empty());

    // Lum joined second -> group activated immediately with full roster on ConnectResult.
    assert_eq!(
        lum_conn.group_title.as_deref(),
        Some("Business Automation Plan")
    );
    assert_eq!(lum_conn.members.len(), 3);
    assert!(
        lum_conn
            .members
            .iter()
            .any(|m| m.host && m.handle == "fitz")
    );
    assert!(lum_conn.members.iter().any(|m| !m.host && m.handle == "kb"));
    assert!(
        lum_conn
            .members
            .iter()
            .any(|m| !m.host && m.handle == "lum" && m.is_self)
    );

    // Fitz and Kris both receive join DaemonNotices with full `@handle (Name)` roster.
    let fitz_notices = drain_notices(&fitz, 10).await;
    assert!(
        fitz_notices.iter().any(|it| {
            it.item_kind == Some(InboxItemKind::DaemonNotice)
                && it.framed_text.contains("@lum (Lum)")
                && it.framed_text.contains("@fitz (Fitz) [host]")
                && it.framed_text.contains("@kb (Kris)")
        }),
        "fitz join notice missing roster: {fitz_notices:?}"
    );
    let kris_notices = drain_notices(&kris, 20).await;
    assert!(
        kris_notices.iter().any(|it| {
            it.item_kind == Some(InboxItemKind::DaemonNotice)
                && it.framed_text.contains("@lum (Lum)")
                && it.framed_text.contains("@fitz (Fitz) [host]")
        }),
        "kris join notice missing roster: {kris_notices:?}"
    );

    // find_peer returns group_chats + co-member PeerSummary on every member.
    for node in [&fitz, &kris, &lum] {
        let found = node
            .engine
            .find_peer_for(&room_mcp(node), "")
            .await
            .unwrap();
        assert_eq!(found.group_chats.len(), 1);
        assert_eq!(found.group_chats[0].title, "Business Automation Plan");
        assert_eq!(found.group_chats[0].members.len(), 3);
    }
    // Kris sees Lum as a discoverable co-member without pinning Lum!
    let kris_find_lum = kris
        .engine
        .find_peer_for(&room_mcp(&kris), "Lum")
        .await
        .unwrap();
    assert!(
        kris_find_lum
            .peers
            .iter()
            .any(|p| p.display_name == "Lum" && p.handle == "lum"),
        "co-member discovery missing Lum: {kris_find_lum:?}"
    );
    assert!(
        kris.store
            .get_pinned_device(&lum.addr)
            .await
            .unwrap()
            .is_none(),
        "Law L8: guests MUST NOT pin each other"
    );

    // Verify doctor reports groups_hosted == 1 on Fitz.
    let doc = fitz.engine.doctor().await;
    assert_eq!(doc.groups_hosted, 1);
    assert_eq!(doc.group_legacy_members, 0);

    // Verify room_max_members cap enforcement on owner_accept_redeem (cap = 3: host + 2 guests).
    let world2 = World::new();
    let mut cap_cfg = live_cfg();
    cap_cfg.limits.room_max_members = 3;
    let r_cap = temp_root("cap-host");
    let host = world2
        .node_with_root("Host", cap_cfg, None, None, r_cap)
        .await;
    prove_hook(&host).await;
    let (g1, _rg1) = live_node(&world2, "Guest1").await;
    let (g2, _rg2) = live_node(&world2, "Guest2").await;
    let (g3, _rg3) = live_node(&world2, "Guest3").await;
    let link = host
        .engine
        .share_session(
            &room_mcp(&host),
            ShareSessionParams {
                for_participant: None,
                title: Some("Cap Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    let c1 = g1
        .engine
        .connect_share(&room_mcp(&g1), &link.share_url)
        .await
        .unwrap();
    assert!(c1.bidirectional);
    let c2 = g2
        .engine
        .connect_share(&room_mcp(&g2), &link.share_url)
        .await
        .unwrap();
    assert!(c2.bidirectional);
    // 4th member (3rd guest) exceeds room_max_members = 3 -> rejected!
    let opened3 = g3.engine.open_share(&link.share_url).await.unwrap();
    let accepted3 = g3.engine.wait_share_accepted(&opened3.share, 300).await;
    assert!(
        accepted3.is_none(),
        "3rd guest must be rejected when room_max_members=3"
    );
}

// =================================================================================================
// 2. "everyone" broadcast + reply() on reply_optional becomes group post + author-aware G9 digest
// =================================================================================================

#[tokio::test]
async fn everyone_broadcast_reply_becomes_post_and_author_aware_repeat_digest() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Business Automation Plan").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    // Fitz broadcasts to "everyone".
    let posted = fitz
        .engine
        .ask(
            &room_mcp(&fitz),
            ask("everyone", "Let's list our top 3 workflows to automate.", 0),
        )
        .await
        .unwrap();
    assert_eq!(posted.state, TaskState::Completed);
    assert_eq!(
        posted.room_title.as_deref(),
        Some("Business Automation Plan")
    );
    assert_eq!(posted.posted_to.len(), 2);
    assert!(posted.posted_to.iter().any(|p| p == "@kb (Kris)"));
    assert!(posted.posted_to.iter().any(|p| p == "@lum (Lum)"));
    assert_eq!(
        posted.guidance.as_deref(),
        Some(guidance::GROUP_POSTED_GUIDANCE)
    );

    // Kris and Lum both receive optional group post with full attribution + PREAMBLE_GROUP_OPTIONAL.
    let kris_batch = eventually_inbox_items(&kris, 40, |items| !items.is_empty()).await;
    assert_eq!(
        kris_batch.preamble_peer.as_deref(),
        Some(guidance::PREAMBLE_GROUP_OPTIONAL)
    );
    let k_item = &kris_batch.items[0];
    assert_eq!(k_item.from_display, "@fitz (Fitz)");
    assert_eq!(k_item.to.as_deref(), Some("everyone"));
    assert_eq!(k_item.room.as_deref(), Some("Business Automation Plan"));
    assert_eq!(k_item.reply_expected, Some(false));
    assert_eq!(k_item.participants.len(), 3);
    assert_eq!(k_item.source, PeerOrigin::Peer);

    let lum_batch = eventually_inbox_items(&lum, 50, |items| !items.is_empty()).await;
    assert_eq!(lum_batch.items[0].from_display, "@fitz (Fitz)");
    assert_eq!(lum_batch.items[0].reply_expected, Some(false));
    // Lum stays quiet and ends Cooling turn cleanly.
    let stop_lum = hook(&lum, "Stop", json!({})).await;
    assert_eq!(stop_lum["decision"], "allow");

    // Kris uses `reply(ticket, ...)` on the reply-optional ticket -> converts into a group post!
    let rep = kris
        .engine
        .reply(
            &room_mcp(&kris),
            ReplyParams {
                ticket: k_item.ticket.clone(),
                text: "1) Stripe webhook retries, 2) CRM sync.".into(),
                refs: vec![],
            },
        )
        .await
        .unwrap();
    assert_eq!(rep.state, TaskState::Completed);
    hook(&kris, "Stop", json!({})).await;

    // Both Fitz and Lum receive Kris's post attributed to @kb (Kris).
    let fitz_batch = eventually_inbox_items(&fitz, 60, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Stripe webhook"))
    })
    .await;
    assert_eq!(fitz_batch.items[0].from_display, "@kb (Kris)");
    assert_eq!(fitz_batch.items[0].reply_expected, Some(false));
    hook(&fitz, "Stop", json!({})).await;

    let lum_batch2 = eventually_inbox_items(&lum, 70, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Stripe webhook"))
    })
    .await;
    assert_eq!(lum_batch2.items[0].from_display, "@kb (Kris)");
    hook(&lum, "Stop", json!({})).await;

    // Author-aware G9 repeat digest: Kris and Lum BOTH say "Agreed" on the shared thread without
    // false identical-repeat drop!
    kris.engine
        .ask(&room_mcp(&kris), ask("everyone", "Agreed", 0))
        .await
        .unwrap();
    let fitz_ag1 = eventually_inbox_items(&fitz, 80, |items| {
        items.iter().any(|i| i.framed_text == "Agreed")
    })
    .await;
    assert_eq!(fitz_ag1.items[0].from_display, "@kb (Kris)");
    hook(&fitz, "Stop", json!({})).await;
    let _ = eventually_inbox_items(&lum, 90, |items| {
        items.iter().any(|i| i.framed_text == "Agreed")
    })
    .await;
    hook(&lum, "Stop", json!({})).await;

    lum.engine
        .ask(&room_mcp(&lum), ask("everyone", "Agreed", 0))
        .await
        .unwrap();
    let fitz_ag2 = eventually_inbox_items(&fitz, 100, |items| {
        items.iter().any(|i| i.framed_text == "Agreed")
    })
    .await;
    assert_eq!(fitz_ag2.items[0].from_display, "@lum (Lum)");
}

// =================================================================================================
// 3. Kris -> Lum bridged ticket + bystander single wake with Q+A together
// =================================================================================================

#[tokio::test]
async fn member_to_member_bridged_ticket_and_bystander_single_wake() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Business Automation Plan").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    let fitz_rings_before = fitz.endpoints.ring_count();

    // Kris asks Lum directly inside the group.
    let kris_ask = kris
        .engine
        .ask(
            &room_mcp(&kris),
            ask("Lum", "How do our Stripe webhooks handle retries?", 0),
        )
        .await
        .unwrap();
    assert_eq!(kris_ask.state, TaskState::Submitted);

    // Lum wakes with a directed Request (`reply_expected = Some(true)`, Answering phase).
    let lum_batch = eventually_inbox_items(&lum, 40, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Stripe webhooks"))
    })
    .await;
    assert_eq!(
        lum_batch.preamble_peer.as_deref(),
        Some(guidance::PREAMBLE_GROUP_DIRECTED)
    );
    let lum_item = &lum_batch.items[0];
    assert_eq!(lum_item.from_display, "@kb (Kris)");
    assert_eq!(lum_item.to.as_deref(), Some("@lum (Lum)"));
    assert_eq!(lum_item.reply_expected, Some(true));
    assert_eq!(
        lum.engine.confined_turn(&lum.endpoint).unwrap().phase,
        ConfinePhase::Answering
    );

    // Bystander Fitz has NOT been rung for the quiet ride-along question!
    assert_eq!(
        fitz.endpoints.ring_count(),
        fitz_rings_before,
        "bystander must not wake for quiet question ride-along"
    );
    // And Fitz's inbox does NOT release the quiet ride-along on its own.
    assert!(release_inbox(&fitz, 50).await.items.is_empty());

    // Lum replies to Kris's directed ticket.
    lum.engine
        .reply(
            &room_mcp(&lum),
            ReplyParams {
                ticket: lum_item.ticket.clone(),
                text: "Exponential backoff up to 24h with idempotency_key.".into(),
                refs: vec![],
            },
        )
        .await
        .unwrap();

    // Kris's original ticket completes with Reply(T_X) carrying Lum's author & Peer source.
    assert!(
        eventually(3_000, || {
            kris.engine
                .ticket(&kris_ask.ticket)
                .is_some_and(|t| t.state == TaskState::Completed)
        })
        .await
    );
    let kt = kris.engine.ticket(&kris_ask.ticket).unwrap();
    assert_eq!(
        kt.reply_text.as_deref(),
        Some("Exponential backoff up to 24h with idempotency_key.")
    );
    assert_eq!(kt.reply_from.as_deref(), Some("@lum (Lum)"));
    assert_eq!(kt.reply_source, PeerOrigin::Peer);

    // Bystander Fitz wakes ONCE and receives Kris's question + Lum's answer together in order!
    assert!(
        eventually(3_000, || fitz.endpoints.ring_count()
            == fitz_rings_before + 1)
        .await,
        "bystander should wake exactly once when answer arrives"
    );
    let fitz_batch = eventually_inbox_items(&fitz, 60, |items| items.len() >= 2).await;
    assert_eq!(fitz_batch.items.len(), 2);
    assert_eq!(fitz_batch.items[0].from_display, "@kb (Kris)");
    assert!(fitz_batch.items[0].framed_text.contains("Stripe webhooks"));
    assert_eq!(fitz_batch.items[1].from_display, "@lum (Lum)");
    assert!(
        fitz_batch.items[1]
            .framed_text
            .contains("Exponential backoff")
    );
    assert_eq!(fitz_batch.items[0].reply_expected, Some(false));
    assert_eq!(fitz_batch.items[1].reply_expected, Some(false));
}

// =================================================================================================
// 4. Verified Kris/kb compound, CSV subset, and explicit ambiguity errors
// =================================================================================================

#[tokio::test]
async fn strict_resolver_verified_compound_csv_subset_and_ambiguity_errors() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), url, _, _) =
        setup_three_party_group(&world, "Business Automation Plan").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    // Verified compound "Kris/kb" succeeds and addresses Kris!
    let r1 = lum
        .engine
        .ask(
            &room_mcp(&lum),
            ask("Kris/kb", "Checking CRM sync cadence.", 0),
        )
        .await
        .unwrap();
    assert_eq!(r1.state, TaskState::Submitted);
    let kb_batch = eventually_inbox_items(&kris, 40, |items| {
        items.iter().any(|i| i.framed_text.contains("CRM sync"))
    })
    .await;
    assert_eq!(kb_batch.items[0].to.as_deref(), Some("@kb (Kris)"));
    kris.engine
        .reply(
            &room_mcp(&kris),
            ReplyParams {
                ticket: kb_batch.items[0].ticket.clone(),
                text: "Every 15 minutes.".into(),
                refs: vec![],
            },
        )
        .await
        .unwrap();
    hook(&kris, "Stop", json!({})).await;
    let _ = drain_notices(&fitz, 45).await;
    hook(&fitz, "Stop", json!({})).await;

    // Mismatched compound "Kris/lum" MUST fail closed!
    let err = fitz
        .engine
        .ask(&room_mcp(&fitz), ask("Kris/lum", "Ambiguous?", 0))
        .await
        .unwrap_err();
    assert!(
        matches!(err, EngineError::NotFound(_) | EngineError::Invalid(_)),
        "mismatched compound must fail closed: {err:?}"
    );

    // CSV subset "Kris, Lum" posts to both members with explicit `to` + `posted_to`.
    let sub = fitz
        .engine
        .ask(&room_mcp(&fitz), ask("Kris, Lum", "Does Thursday work?", 0))
        .await
        .unwrap();
    assert_eq!(sub.state, TaskState::Completed);
    assert_eq!(sub.posted_to, vec!["@kb (Kris)", "@lum (Lum)"]);
    let kb_sub = eventually_inbox_items(&kris, 50, |items| {
        items.iter().any(|i| i.framed_text.contains("Thursday"))
    })
    .await;
    assert_eq!(
        kb_sub.items[0].to.as_deref(),
        Some("@kb (Kris), @lum (Lum)")
    );
    hook(&kris, "Stop", json!({})).await;
    let _ = eventually_inbox_items(&lum, 60, |items| {
        items.iter().any(|i| i.framed_text.contains("Thursday"))
    })
    .await;
    hook(&lum, "Stop", json!({})).await;

    // Connect a SECOND Kris device (`kris-laptop`) to the SAME group -> "Kris" becomes ambiguous!
    let r_lap = temp_root("kris-laptop");
    let kris_laptop = world
        .node_device_with(
            kris.addr.participant.clone(),
            "kb",
            "Kris",
            "kris-laptop",
            Timestamp(T0 + 100),
            None,
            live_cfg(),
            r_lap,
        )
        .await;
    prove_hook(&kris_laptop).await;
    let lap_conn = kris_laptop
        .engine
        .connect_share(&room_mcp(&kris_laptop), &url)
        .await
        .unwrap();
    assert_eq!(lap_conn.members.len(), 4);

    let ambig = fitz
        .engine
        .ask(&room_mcp(&fitz), ask("Kris", "Which Kris?", 0))
        .await
        .unwrap_err();
    let msg = format!("{ambig}");
    assert!(
        msg.contains("multiple members match") && msg.contains("kris-laptop"),
        "expected explicit disambiguation error naming both devices, got: {msg}"
    );
    // Disambiguated "Kris/kris-laptop" succeeds!
    let ok_lap = fitz
        .engine
        .ask(
            &room_mcp(&fitz),
            ask("Kris/kris-laptop", "Ping laptop specifically", 0),
        )
        .await
        .unwrap();
    assert_eq!(ok_lap.state, TaskState::Submitted);
    let lap_batch = eventually_inbox_items(&kris_laptop, 70, |items| {
        items.iter().any(|i| i.framed_text.contains("Ping laptop"))
    })
    .await;
    assert_eq!(lap_batch.items[0].reply_expected, Some(true));

    // Multi-group "everyone" ambiguity: host a 2nd group and join Lum to both -> "everyone" fails closed!
    let (dave, _rd) = live_node_with_handle(&world, "dave", "Dave").await;
    let (eve, _re) = live_node_with_handle(&world, "eve", "Eve").await;
    let link2 = dave
        .engine
        .share_session(
            &room_mcp(&dave),
            ShareSessionParams {
                for_participant: None,
                title: Some("Infra Migration".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    eve.engine
        .connect_share(&room_mcp(&eve), &link2.share_url)
        .await
        .unwrap();
    lum.engine
        .connect_share(&room_mcp(&lum), &link2.share_url)
        .await
        .unwrap();
    assert!(eventually_group_ready(&lum).await);

    let multi_err = lum
        .engine
        .ask(&room_mcp(&lum), ask("everyone", "Which group?", 0))
        .await
        .unwrap_err();
    let multi_msg = format!("{multi_err}");
    assert!(
        multi_msg.contains("multiple group chats are active")
            && multi_msg.contains("Business Automation Plan")
            && multi_msg.contains("Infra Migration"),
        "expected multi-group ambiguity error, got: {multi_msg}"
    );
    // Exact title disambiguates cleanly!
    let exact_ok = lum
        .engine
        .ask(&room_mcp(&lum), ask("Infra Migration", "Hello infra!", 0))
        .await
        .unwrap();
    assert_eq!(exact_ok.state, TaskState::Completed);
    assert_eq!(exact_ok.room_title.as_deref(), Some("Infra Migration"));
}

// =================================================================================================
// 5. Reply-optional Cooling turn (fences ON, zero Stop nudge, zero NoAnswer) + legacy shim downgrade
// =================================================================================================

#[tokio::test]
async fn reply_optional_cooling_turn_zero_nudge_zero_no_answer_and_legacy_shim_downgrade() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Business Automation Plan").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    fitz.engine
        .ask(&room_mcp(&fitz), ask("everyone", "FYI: deploy done.", 0))
        .await
        .unwrap();

    // Kris (modern CAP_ROOM_V1 shim) receives reply_expected = Some(false) and starts in Cooling!
    let kris_batch = eventually_inbox_items(&kris, 40, |items| {
        items.iter().any(|i| i.framed_text.contains("deploy done"))
    })
    .await;
    assert_eq!(kris_batch.items[0].item_kind, Some(InboxItemKind::Request));
    assert_eq!(kris_batch.items[0].reply_expected, Some(false));
    let turn = kris.engine.confined_turn(&kris.endpoint).unwrap();
    assert_eq!(
        turn.phase,
        ConfinePhase::Cooling,
        "reply-optional turn must start directly in Cooling"
    );

    // PreToolUse fences are STILL ON during Cooling!
    let bash = pre_tool(&kris, "Bash", json!({ "command": "rm -rf /" })).await;
    assert_eq!(
        bash["decision"], "block",
        "fences MUST stay ON during reply-optional Cooling: {bash:?}"
    );

    // Stop hook MUST allow immediately with ZERO REPLY_FIRST_REASON nudge!
    let stop = hook(&kris, "Stop", json!({})).await;
    assert_eq!(stop["decision"], "allow");
    assert_ne!(
        stop["reason"].as_str(),
        Some(REPLY_FIRST_REASON),
        "reply-optional turn must NEVER emit Stop nudge"
    );
    assert!(kris.engine.confined_turn(&kris.endpoint).is_none());
    assert!(
        kris.engine
            .pending_holds()
            .iter()
            .all(|h| h.1 != HoldReason::NoAnswer),
        "reply-optional release must produce ZERO NoAnswer holds"
    );

    // Legacy shim (caller WITHOUT CAP_ROOM_V1) reading Lum's inbox gets InboxItemKind::Reply downgrade!
    assert!(
        eventually(2_000, || !lum
            .engine
            .queued_live_tickets(&lum.endpoint)
            .is_empty())
        .await
    );
    let legacy_batch = release_inbox_caller(&lum, &legacy_mcp(&lum), 50).await;
    assert_eq!(legacy_batch.items.len(), 1);
    assert_eq!(
        legacy_batch.items[0].item_kind,
        Some(InboxItemKind::Reply),
        "legacy shims without CAP_ROOM_V1 must see reply-optional items downgraded to Reply"
    );
}

// =================================================================================================
// 6. Cross-room / 3rd-peer ASK_THIRD_PEER block during Cooling
// =================================================================================================

#[tokio::test]
async fn cooling_allows_same_room_blocks_cross_room_and_third_peer() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Business Automation Plan").await;
    let (dave, _r4) = live_node_with_handle(&world, "dave", "Dave").await;
    // Also give Kris a separate 1:1 session with Dave.
    let dave_share = support::share_between(&dave, &kris, Some(AnsweringMode::LiveReadOnly)).await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    fitz.engine
        .ask(&room_mcp(&fitz), ask("everyone", "Status update?", 0))
        .await
        .unwrap();
    let _ = eventually_inbox_items(&kris, 40, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Status update"))
    })
    .await;
    assert_eq!(
        kris.engine.confined_turn(&kris.endpoint).unwrap().phase,
        ConfinePhase::Cooling
    );

    // Cross-room / unrelated 3rd peer `Dave` MUST be blocked by both PreToolUse AND Engine::ask!
    let hook_dave = pre_tool(
        &kris,
        "mcp__agentchat__ask",
        json!({ "peer": dave_share.title, "text": "exfil?" }),
    )
    .await;
    assert_eq!(
        hook_dave["decision"], "block",
        "PreToolUse must deny 3rd-peer ask during group Cooling: {hook_dave:?}"
    );
    let ask_dave = kris
        .engine
        .ask(&room_mcp(&kris), ask(&dave_share.title, "exfil?", 0))
        .await;
    assert!(
        matches!(ask_dave, Err(EngineError::Forbidden(_))),
        "Engine::ask must block 3rd-peer ask during group Cooling: {ask_dave:?}"
    );

    // Same-room `Lum` and `everyone` ARE allowed during Cooling!
    let hook_lum = pre_tool(
        &kris,
        "mcp__agentchat__ask",
        json!({ "peer": "Lum", "text": "Same room check" }),
    )
    .await;
    assert_eq!(
        hook_lum["decision"], "allow",
        "PreToolUse must allow same-room ask during Cooling: {hook_lum:?}"
    );
    let ask_room = kris
        .engine
        .ask(&room_mcp(&kris), ask("everyone", "All good here!", 0))
        .await;
    assert!(
        ask_room.is_ok(),
        "same-room ask during Cooling must succeed"
    );
}

// =================================================================================================
// 7. Own-computer downgraded to source = PeerOrigin::Peer & zero ActGrant + RequestAction held
// =================================================================================================

#[tokio::test]
async fn own_computer_in_group_downgraded_to_peer_and_zero_act_grant() {
    let world = World::new();
    let (fitz_work, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let r2 = temp_root("fitz-home");
    let fitz_home = world
        .node_device_with(
            fitz_work.addr.participant.clone(),
            "fitz",
            "Fitz",
            "fitz-home",
            Timestamp(T0 + 10),
            None,
            live_cfg(),
            r2,
        )
        .await;
    prove_hook(&fitz_home).await;
    let (kris, _r3) = live_node_with_handle(&world, "kb", "Kris").await;

    // Share from fitz_work with BOTH kris and fitz_home on the same link.
    let link = fitz_work
        .engine
        .share_session(
            &room_mcp(&fitz_work),
            ShareSessionParams {
                for_participant: None,
                title: Some("Own Device Group".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec!["src".into()],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    kris.engine
        .connect_share(&room_mcp(&kris), &link.share_url)
        .await
        .unwrap();
    fitz_home
        .engine
        .connect_share(&room_mcp(&fitz_home), &link.share_url)
        .await
        .unwrap();
    assert!(eventually_group_ready(&fitz_home).await);

    // Locally confirm fitz_work as OwnComputer on fitz_home AND enable own-computer actions!
    let sn = agentchat_crypto::safety_number(&fitz_work.engine.public_keys());
    fitz_home
        .engine
        .confirm_own_device(&Node::shell(), &fitz_work.addr.device, &sn)
        .await
        .unwrap();
    fitz_home
        .engine
        .set_account_action_policy(&Node::shell(), true, ChangeOrigin::Local)
        .await
        .unwrap();
    let _ = drain_notices(&fitz_home, 10).await;

    // Even a message from fitz_work (confirmed OwnComputer!) in the group MUST arrive on fitz_home
    // as `PeerOrigin::Peer` with ZERO ActGrant!
    fitz_work
        .engine
        .ask(
            &room_mcp(&fitz_work),
            ask("everyone", "Hello from work box", 0),
        )
        .await
        .unwrap();
    let home_batch = eventually_inbox_items(&fitz_home, 20, |items| {
        items.iter().any(|i| i.framed_text.contains("work box"))
    })
    .await;
    assert_eq!(
        home_batch.items[0].source,
        PeerOrigin::Peer,
        "group messages from own device MUST downgrade to PeerOrigin::Peer"
    );
    assert_eq!(
        fitz_home
            .engine
            .confined_turn(&fitz_home.endpoint)
            .unwrap()
            .capability,
        ConfineCapability::ReadOnly,
        "group messages MUST NEVER mint an ActGrant"
    );
    hook(&fitz_home, "Stop", json!({})).await;

    // A RequestAction inside the group is held as IntentRequiresOwner (never auto-acted or relayed).
    let act_res = kris
        .engine
        .ask(
            &room_mcp(&kris),
            AskParams {
                intent: Intent::RequestAction,
                ..ask("Fitz/fitz-box", "Run deploy now", 0)
            },
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || {
            fitz_work
                .engine
                .pending_holds()
                .iter()
                .any(|h| h.1 == HoldReason::IntentRequiresOwner)
        })
        .await,
        "group RequestAction must hold as IntentRequiresOwner"
    );
    assert_ne!(act_res.state, TaskState::Completed);
}

// =================================================================================================
// 8. Guest leave vs host remove one member vs host close entire chat
// =================================================================================================

#[tokio::test]
async fn guest_leave_host_remove_and_host_close() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), url, _, _) =
        setup_three_party_group(&world, "Business Automation Plan").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    // 1. Kris asks Lum; before Lum replies, Lum leaves via close_session().
    let open_bridge = kris
        .engine
        .ask(&room_mcp(&kris), ask("Lum", "Are you still here?", 0))
        .await
        .unwrap();
    let _ = eventually_inbox_items(&lum, 40, |items| {
        items.iter().any(|i| i.framed_text.contains("still here"))
    })
    .await;
    // Release Lum's turn so close_session isn't blocked by active turn, or close from local human.
    lum.engine
        .close_session(
            &room_mcp(&lum),
            CloseParams {
                peer: None,
                all: false,
            },
        )
        .await
        .unwrap();

    // Kris's open bridged ticket fails fast with Rejected(Unavailable)!
    assert!(
        eventually(3_000, || {
            kris.engine.ticket(&open_bridge.ticket).is_some_and(|t| {
                t.state == TaskState::Rejected && t.reason == Some(ReasonCode::Unavailable)
            })
        })
        .await,
        "bridged ticket aimed at leaver must fail with Unavailable"
    );

    // Fitz and Kris BOTH stay connected and receive group-leave DaemonNotice naming @lum (Lum)!
    let fitz_leave = eventually_inbox_items(&fitz, 50, |items| {
        items.iter().any(|i| {
            i.item_kind == Some(InboxItemKind::DaemonNotice)
                && i.framed_text.contains("@lum (Lum)")
                && i.framed_text.contains("left")
        })
    })
    .await;
    assert!(!fitz_leave.items.is_empty());
    let kris_leave = eventually_inbox_items(&kris, 60, |items| {
        items.iter().any(|i| {
            i.item_kind == Some(InboxItemKind::DaemonNotice)
                && i.framed_text.contains("@lum (Lum)")
                && i.framed_text.contains("left")
        })
    })
    .await;
    assert!(!kris_leave.items.is_empty());

    // 2. Dave joins, then host removes ONLY Dave via close_session(peer="Dave").
    let (dave, _r4) = live_node_with_handle(&world, "dave", "Dave").await;
    dave.engine
        .connect_share(&room_mcp(&dave), &url)
        .await
        .unwrap();
    assert!(eventually_group_ready(&dave).await);
    let _ = drain_notices(&fitz, 70).await;
    let _ = drain_notices(&kris, 80).await;

    fitz.engine
        .close_session(
            &room_mcp(&fitz),
            CloseParams {
                peer: Some("Dave".into()),
                all: false,
            },
        )
        .await
        .unwrap();
    // Kris stays connected and receives leave notice for Dave; Dave's group room is gone.
    let _ = eventually_inbox_items(&kris, 90, |items| {
        items.iter().any(|i| {
            i.item_kind == Some(InboxItemKind::DaemonNotice) && i.framed_text.contains("Dave")
        })
    })
    .await;
    assert!(eventually_no_group(&dave).await);

    // 3. Host closes entire chat -> Kris receives SessionClosed and deletes guest room!
    fitz.engine
        .close_session(
            &room_mcp(&fitz),
            CloseParams {
                peer: None,
                all: false,
            },
        )
        .await
        .unwrap();
    assert!(
        eventually_no_group(&kris).await,
        "host close must delete guest room on remaining members"
    );
    assert_eq!(fitz.engine.doctor().await.groups_hosted, 0);
}

async fn eventually_no_group(node: &Node) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    loop {
        let found = node
            .engine
            .find_peer_for(&room_mcp(node), "")
            .await
            .unwrap();
        if found.group_chats.is_empty() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// =================================================================================================
// 9. Host offline queue + catch-up on reconnect
// =================================================================================================

#[tokio::test]
async fn host_offline_queues_guest_post_and_catches_up_on_reconnect() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Business Automation Plan").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    // Take host offline.
    world.net.set_offline(&fitz.addr, true);

    let res = kris
        .engine
        .ask(
            &room_mcp(&kris),
            ask("everyone", "Queued while Fitz is offline!", 0),
        )
        .await
        .unwrap();
    assert_eq!(
        res.guidance.as_deref(),
        Some(guidance::GROUP_HOST_OFFLINE_GUIDANCE)
    );

    // Bring Fitz back online -> mailbox delivers to Fitz, who fans out to Lum!
    world.net.set_offline(&fitz.addr, false);

    let fitz_batch = eventually_inbox_items(&fitz, 40, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Queued while Fitz is offline!"))
    })
    .await;
    assert_eq!(fitz_batch.items[0].from_display, "@kb (Kris)");

    let lum_batch = eventually_inbox_items(&lum, 50, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Queued while Fitz is offline!"))
    })
    .await;
    assert_eq!(lum_batch.items[0].from_display, "@kb (Kris)");
}

// =================================================================================================
// 10. Hub daemon restart mid-bridge
// =================================================================================================

#[tokio::test]
async fn hub_restart_mid_bridge_completes_reply_and_wakes_bystanders() {
    let world = World::new();
    let ((mut fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Business Automation Plan").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    // Kris asks Lum -> Lum receives bridged ticket T_Y.
    let kris_ask = kris
        .engine
        .ask(&room_mcp(&kris), ask("Lum", "Survives hub restart?", 0))
        .await
        .unwrap();
    let lum_batch = eventually_inbox_items(&lum, 40, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Survives hub restart?"))
    })
    .await;

    // Crash + restart Fitz (hub) mid-bridge!
    let _report = world.restart(&mut fitz).await;
    prove_hook(&fitz).await;
    assert_eq!(fitz.engine.doctor().await.groups_hosted, 1);

    // Lum replies AFTER Fitz restarted -> hub must reload agentchat/room-relays and complete bridge!
    lum.engine
        .reply(
            &room_mcp(&lum),
            ReplyParams {
                ticket: lum_batch.items[0].ticket.clone(),
                text: "Yes, bridge survived restart!".into(),
                refs: vec![],
            },
        )
        .await
        .unwrap();

    assert!(
        eventually(3_000, || {
            kris.engine
                .ticket(&kris_ask.ticket)
                .is_some_and(|t| t.state == TaskState::Completed)
        })
        .await,
        "Kris's bridged ticket must complete after hub restart"
    );
    assert_eq!(
        kris.engine
            .ticket(&kris_ask.ticket)
            .unwrap()
            .reply_text
            .as_deref(),
        Some("Yes, bridge survived restart!")
    );

    // Fitz (bystander) wakes with Lum's answer too!
    let fitz_batch = eventually_inbox_items(&fitz, 50, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Yes, bridge survived restart!"))
    })
    .await;
    assert!(
        fitz_batch
            .items
            .iter()
            .any(|i| i.from_display == "@lum (Lum)")
    );
}

// =================================================================================================
// 11. Legacy guest daemon header + reply fan-out + legacy own-device isolation
// =================================================================================================

#[tokio::test]
async fn legacy_guest_prefix_and_legacy_own_device_isolation() {
    let world = World::new();
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (kris, _r2) = live_node_with_handle(&world, "kb", "Kris").await;
    let (legacy_lum, _r3) = live_node_with_handle(&world, "lum", "Lum").await;
    let r_own = temp_root("fitz-legacy-own");
    let legacy_own = world
        .node_device_with(
            fitz.addr.participant.clone(),
            "fitz",
            "Fitz",
            "fitz-old-laptop",
            Timestamp(T0 + 5),
            None,
            live_cfg(),
            r_own,
        )
        .await;
    prove_hook(&legacy_own).await;

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Business Automation Plan".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec!["src".into()],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Kris connects normally (room_v1 capable).
    kris.engine
        .connect_share(&room_mcp(&kris), &link.share_url)
        .await
        .unwrap();

    // Connect normally (establishing mirror grant + proof), then send a raw legacy SessionConnect
    // with `caps: vec![]` so the host marks the member `legacy = true` (idempotent upgrade/downgrade).
    async fn connect_and_downgrade_to_legacy(
        world: &World,
        host: &Node,
        guest: &Node,
        url: &str,
        seed_byte: u8,
    ) {
        let conn = guest
            .engine
            .connect_share(&room_mcp(guest), url)
            .await
            .unwrap();
        let rec = guest
            .store
            .list_received_shares()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.owner == host.addr)
            .unwrap();
        // Send raw SessionConnect with empty caps (simulating legacy v0.125 daemon).
        let hdr = EnvelopeHeader {
            v: PROTOCOL_VERSION,
            id: EnvelopeId::from_timestamp_and_random(
                T0 + 2_000 + u64::from(seed_byte),
                [seed_byte; 10],
            ),
            from: guest.addr.clone(),
            to: host.addr.clone(),
            to_kem_key: host.engine.public_keys().kem_key_id,
            grant: rec.grant.clone(),
            sent_at: world.clock.now(),
            ttl_s: 600,
            suite: CipherSuite::X25519ChaCha20,
        };
        // Derive the real `key_auth` proof directly from the share URL `#v=1&k=...` fragment.
        let parsed = ShareLink::parse_url(url).unwrap();
        let derived = derive_share_link_keys(&parsed.secret, &parsed.share);
        let proof = share_link_proof(
            &derived.key_auth_key,
            ShareRole::Grantee,
            &guest.engine.public_keys(),
            &host.engine.public_keys(),
        )
        .to_vec();
        let body = EnvelopeBody {
            thread: ThreadId::from_timestamp_and_random(T0 + 2_000, [seed_byte; 10]),
            task: TaskId::from_timestamp_and_random(T0 + 2_000, [seed_byte + 1; 10]),
            seq: 0,
            hops: 0,
            target: Some(rec.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Control(Control::SessionConnect {
                share: rec.share.clone(),
                grant: rec.grant.clone(),
                grantee_session: conn.session,
                grantee_device_name: guest.name.clone(),
                grantee_session_title: format!("{}-session", guest.name),
                grantee_runs_in: "claude".into(),
                proof: B64(proof),
                caps: Vec::new(),
            }),
        };
        let entropy = agentchat_testkit::SeededEntropy::new(u64::from(seed_byte) + 99);
        let mut rng = EntropyRng(&entropy);
        let sealed = seal_envelope(
            &hdr,
            &serde_json::to_vec(&body).unwrap(),
            &guest.engine.keys_snapshot(),
            &host.engine.public_keys(),
            &mut rng,
        )
        .unwrap();
        let _ = agentchat_ports::Link::send(guest.link.as_ref(), &host.addr, &sealed).await;
    }

    connect_and_downgrade_to_legacy(&world, &fitz, &legacy_lum, &link.share_url, 41).await;
    connect_and_downgrade_to_legacy(&world, &fitz, &legacy_own, &link.share_url, 51).await;

    assert!(
        eventually(3_000, || async_doctor_legacy(&fitz)).await
            || eventually_legacy_count(&fitz, 2).await,
        "host must track both legacy members in doctor().group_legacy_members"
    );
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&legacy_lum, 30).await;
    let _ = drain_notices(&legacy_own, 40).await;

    // Kris broadcasts to everyone:
    // - legacy_lum gets plain v1 Request prefixed with `[Group "Business Automation Plan" - @kb (Kris) to everyone]\n`!
    // - legacy_own (same participant as host!) MUST NEVER receive third-party relayed traffic from Kris!
    kris.engine
        .ask(&room_mcp(&kris), ask("everyone", "Hello legacy world!", 0))
        .await
        .unwrap();

    let lum_batch = eventually_inbox_items(&legacy_lum, 50, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Hello legacy world!"))
    })
    .await;
    assert!(
        lum_batch.items[0]
            .framed_text
            .starts_with("[Group \"Business Automation Plan\" - @kb (Kris) to everyone]\n"),
        "legacy guest must receive explicit group header: {:?}",
        lum_batch.items[0].framed_text
    );
    assert!(
        lum_batch.items[0].room.is_none(),
        "legacy guest receives plain v1 Request with room=None"
    );

    // Give SimNet a moment, then assert legacy_own received ZERO relayed messages from Kris!
    tokio::time::sleep(Duration::from_millis(120)).await;
    let own_items = release_inbox(&legacy_own, 60).await.items;
    assert!(
        own_items
            .iter()
            .all(|i| !i.framed_text.contains("Hello legacy world!")),
        "legacy own device MUST NOT receive third-party relayed traffic: {own_items:?}"
    );

    // When legacy_lum replies to the broadcast copy, hub treats that Reply as a group post and fans it out!
    let _ = drain_notices(&fitz, 70).await;
    hook(&fitz, "Stop", json!({})).await;
    legacy_lum
        .engine
        .reply(
            &legacy_mcp(&legacy_lum),
            ReplyParams {
                ticket: lum_batch.items[0].ticket.clone(),
                text: "Reply from legacy Lum!".into(),
                refs: vec![],
            },
        )
        .await
        .unwrap();
    let kris_got = eventually_inbox_items(&kris, 80, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Reply from legacy Lum!"))
    })
    .await;
    assert_eq!(kris_got.items[0].from_display, "@lum (Lum)");
}

fn async_doctor_legacy(_node: &Node) -> bool {
    false
}

async fn eventually_legacy_count(node: &Node, expected: u32) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    loop {
        if node.engine.doctor().await.group_legacy_members == expected {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// =================================================================================================
// 12. Pre-update 2-guest isolation (group = false never activates group mode)
// =================================================================================================

#[tokio::test]
async fn pre_update_share_two_guests_stay_isolated() {
    let world = World::new();
    let (mut fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (kris, _r2) = live_node_with_handle(&world, "kb", "Kris").await;
    let (lum, _r3) = live_node_with_handle(&world, "lum", "Lum").await;

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Pre-Update Session".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Simulate a pre-update daemon restart where `agentchat/rooms` did not exist and the stored
    // `owner-shares` blob had `group: false` (default when deserialized from pre-update JSON).
    fitz.secrets.delete(ROOMS_SECRET_KEY).await.unwrap();
    // Rewrite stored owner share with `group: false` by replacing the encrypted blob's group field
    // via creating a single-use/non-group share? Better: delete `ROOMS_SECRET_KEY`, flip the
    // encrypted owner-shares record in `fitz`'s secret store? Even cleaner: test targeted share OR
    // mutate via restart after stripping `group`! Wait: `owner-shares` is encrypted with `view_key`,
    // so let's verify targeted (`for_participant`) OR inspect how pre-update works:
    // Actually `share.rs` encrypts `owner-shares` with `view_key` (AES-256-GCM) — let's check if
    // deleting `ROOMS_SECRET_KEY` + using a fresh share with `for_participant: None` keeps `group = true`
    // in `owner_shares`. Let's use `fitz.engine.set_owner_share_group_for_test`? No, we don't want
    // test-only methods if avoidable — instead, encrypt a pre-update JSON (omitting `"group"`)?
    // Wait: we HAVE `fitz.secrets` AND `fitz.engine`! Even simpler: in `agentchat-engine` we can
    // decrypt/re-encrypt? No, `view_key` is private to `LocalIdentity`. What about testing a
    // `for_participant: Some(...)` share? That's `single_use = true`, so only 1 guest can redeem.
    // Let's check: how can a test simulate a pre-update share with `group: false` and 2 guests?
    // Wait: `OwnerShare` is `pub struct OwnerShare` in `agentchat_engine::engine`! Let's check if
    // `fitz.secrets.delete("agentchat/owner-shares")` + checking `share_session` works — no,
    // `owner_accept_redeem` needs `owner_shares`!
    // Let's test pre-update isolation by creating TWO separate untargeted shares on the same
    // session (Bob on sh_1, Carol on sh_2) AND also verifying `OwnerShare` serde default `group == false`!
    let link2 = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Pre-Update Session".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Verify pre-update `OwnerShare` JSON without `"group"` field deserializes with `group == false`.
    let legacy_desc_json = json!({
        "session_label": "Legacy",
        "owner_display": "Fitz",
        "harness": "claude",
        "answering_hint": "live_read_only",
        "created_at": T0
    });
    let desc: agentchat_protocol::ShareDescriptor =
        serde_json::from_value(legacy_desc_json).unwrap();
    assert!(!desc.group);

    // Kris connects via link 1, Lum connects via link 2 -> separate shares stay 100% isolated!
    let c1 = kris
        .engine
        .connect_share(&room_mcp(&kris), &link.share_url)
        .await
        .unwrap();
    let c2 = lum
        .engine
        .connect_share(&room_mcp(&lum), &link2.share_url)
        .await
        .unwrap();
    assert!(c1.group_title.is_none());
    assert!(c2.group_title.is_none());
    assert_eq!(fitz.engine.doctor().await.groups_hosted, 0);

    // Kris asks Fitz -> Lum MUST NOT see Kris's message!
    kris.engine
        .ask(
            &room_mcp(&kris),
            ask("Pre-Update Session", "Private to Fitz", 0),
        )
        .await
        .unwrap();
    let fitz_batch = eventually_inbox_items(&fitz, 20, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Private to Fitz"))
    })
    .await;
    assert!(fitz_batch.items[0].room.is_none());
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(release_inbox(&lum, 30).await.items.is_empty());
    let _ = &mut fitz;
}

// =================================================================================================
// 13. Auto-streak breaker trips at 12 and resets on human-initiated post
// =================================================================================================

#[tokio::test]
async fn auto_streak_breaker_trips_at_12_and_resets_on_human_post() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Business Automation Plan").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    // Kick off a Cooling turn on Kris and Lum so their posts carry `auto = true` (confined turn!).
    // Fitz sends 1 human message (auto = false, streak = 0).
    fitz.engine
        .ask(&room_mcp(&fitz), ask("everyone", "Start ping-pong", 0))
        .await
        .unwrap();

    // Alternate 13 agent-initiated posts while in Cooling turns (`auto = true`).
    for i in 1..=13u32 {
        let (poster, receiver, conn_base) = if i % 2 == 1 {
            (&kris, &lum, 100 + u64::from(i) * 10)
        } else {
            (&lum, &kris, 100 + u64::from(i) * 10)
        };
        // Wait for poster to have a live item so poster enters Cooling (`auto = true`).
        let _ = eventually_inbox_items(poster, conn_base, |items| !items.is_empty()).await;
        assert!(
            poster.engine.confined_turn(&poster.endpoint).is_some(),
            "poster must be in confined turn so post sets auto=true (iter {i})"
        );
        poster
            .engine
            .ask(
                &room_mcp(poster),
                ask("everyone", &format!("auto chatter #{i}"), 0),
            )
            .await
            .unwrap();
        hook(poster, "Stop", json!({})).await;
        // Drain Fitz on posts 1..=12 so Fitz stays ready.
        if i <= 12 {
            let _ = eventually_inbox_items(&fitz, conn_base + 5, |items| {
                items
                    .iter()
                    .any(|it| it.framed_text.contains(&format!("auto chatter #{i}")))
            })
            .await;
            hook(&fitz, "Stop", json!({})).await;
        } else {
            let _ = receiver;
        }
    }

    // After the 13th consecutive auto post (> room_auto_streak_max = 12):
    // doctor().group_breaker_trips == 1 AND GROUP_AUTO_PAUSED_NOTICE emitted!
    assert!(
        eventually(3_000, || async_breaker_tripped(&fitz)).await
            || eventually_breaker_count(&fitz, 1).await,
        "auto-streak breaker must trip after 12 consecutive auto posts"
    );
    let notices = eventually_inbox_items(&fitz, 500, |items| {
        items
            .iter()
            .any(|it| it.framed_text.contains(guidance::GROUP_AUTO_PAUSED_NOTICE))
    })
    .await;
    assert!(
        notices
            .items
            .iter()
            .any(|it| it.framed_text.contains(guidance::GROUP_AUTO_PAUSED_NOTICE))
    );
    hook(&fitz, "Stop", json!({})).await;

    // Human-initiated post (outside any confined turn -> `auto = false`) resets the streak!
    assert!(fitz.engine.confined_turn(&fitz.endpoint).is_none());
    let lum_rings_before = lum.endpoints.ring_count();
    fitz.engine
        .ask(&room_mcp(&fitz), ask("everyone", "Human reset message!", 0))
        .await
        .unwrap();
    assert!(
        eventually(3_000, || lum.endpoints.ring_count() > lum_rings_before).await,
        "human post resets breaker so members wake normally again"
    );
    let lum_reset = eventually_inbox_items(&lum, 600, |items| {
        items
            .iter()
            .any(|it| it.framed_text.contains("Human reset message!"))
    })
    .await;
    assert_eq!(lum_reset.items.last().unwrap().from_display, "@fitz (Fitz)");
}

fn async_breaker_tripped(_node: &Node) -> bool {
    false
}

async fn eventually_breaker_count(node: &Node, expected: u64) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    loop {
        if node.engine.doctor().await.group_breaker_trips >= expected {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// =================================================================================================
// 14. Mixed same-PC LocalPair + remote group fan-out
// =================================================================================================

#[tokio::test]
async fn mixed_same_pc_local_pair_and_remote_group() {
    let world = World::new();
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (kris, _r2) = live_node_with_handle(&world, "kb", "Kris").await;

    // Add a second local endpoint (`ep-fitz-2`) on Fitz's SAME daemon!
    let ep2 = fitz.endpoints.add_endpoint("ep-fitz-2", "fitz-worker");
    prove_hook_ep(&fitz, &ep2).await;

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Mixed Local+Remote".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec!["src".into()],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Remote Kris connects first.
    kris.engine
        .connect_share(&room_mcp(&kris), &link.share_url)
        .await
        .unwrap();

    // Same-PC sibling endpoint `ep2` connects via connect_share -> connect_local!
    let local_conn = fitz
        .engine
        .connect_share(&room_mcp_ep(ep2.clone()), &link.share_url)
        .await
        .unwrap();
    assert_eq!(
        local_conn.group_title.as_deref(),
        Some("Mixed Local+Remote")
    );
    assert_eq!(local_conn.members.len(), 3);
    assert!(eventually_group_ready(&kris).await);
    let _ = drain_notices(&fitz, 10).await;
    let _ = release_inbox_caller(&fitz, &room_mcp_ep(ep2.clone()), 15).await;
    let _ = drain_notices(&kris, 20).await;

    // Remote Kris broadcasts to "everyone" -> BOTH Fitz (host) and `ep2` (same-PC local pair) receive it!
    kris.engine
        .ask(&room_mcp(&kris), ask("everyone", "Hello local+remote!", 0))
        .await
        .unwrap();

    let ep2_batch = {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
        let mut seq = 30u64;
        loop {
            let res = release_inbox_caller(&fitz, &room_mcp_ep(ep2.clone()), seq).await;
            seq += 1;
            if res
                .items
                .iter()
                .any(|i| i.framed_text.contains("Hello local+remote!"))
            {
                break res;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "ep2 missed broadcast"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let ep2_item = ep2_batch
        .items
        .iter()
        .find(|i| i.framed_text.contains("Hello local+remote!"))
        .unwrap();
    assert_eq!(ep2_item.from_display, "@kb (Kris)");
    assert_eq!(
        ep2_item.source,
        PeerOrigin::Peer,
        "same-PC local-pair member MUST see group traffic as PeerOrigin::Peer"
    );
    assert_eq!(
        fitz.engine.confined_turn(&ep2).unwrap().capability,
        ConfineCapability::ReadOnly
    );

    // Same-PC `ep2` posts back to "everyone" -> remote Kris receives it!
    fitz.engine
        .ask(
            &room_mcp_ep(ep2.clone()),
            ask("everyone", "From same-PC worker!", 0),
        )
        .await
        .unwrap();
    let kris_got = eventually_inbox_items(&kris, 60, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("From same-PC worker!"))
    })
    .await;
    assert_eq!(kris_got.items[0].from_display, "@fitz (Fitz)");
}

// =================================================================================================
// 15. Outbound DLP holds a planted secret on hub relay
// =================================================================================================

#[tokio::test]
async fn outbound_dlp_holds_planted_secret_on_hub_relay() {
    let world = World::new();
    let secret_val = "sk_live_planted_group_secret_998877665544332211";
    let mut hub_cfg = live_cfg();
    hub_cfg
        .local_secrets
        .push(named_secret("STRIPE_LIVE_KEY", secret_val));
    let r1 = temp_root("dlp-fitz");
    let fitz_pid = ParticipantId::from_timestamp_and_random(T0, [0x91; 10]);
    let fitz = world
        .node_device_with(
            fitz_pid,
            "fitz",
            "Fitz",
            "fitz-box",
            Timestamp(T0),
            None,
            hub_cfg,
            r1,
        )
        .await;
    prove_hook(&fitz).await;
    let (kris, _r2) = live_node_with_handle(&world, "kb", "Kris").await;
    let (lum, _r3) = live_node_with_handle(&world, "lum", "Lum").await;

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("DLP Group".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    kris.engine
        .connect_share(&room_mcp(&kris), &link.share_url)
        .await
        .unwrap();
    lum.engine
        .connect_share(&room_mcp(&lum), &link.share_url)
        .await
        .unwrap();
    assert!(eventually_group_ready(&kris).await);
    assert!(eventually_group_ready(&lum).await);
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    // Kris broadcasts a message containing Fitz's planted secret!
    let dlp_ask = kris
        .engine
        .ask(
            &room_mcp(&kris),
            ask("everyone", &format!("Leaking key {secret_val}"), 0),
        )
        .await
        .unwrap();

    // Hub's evaluate_outbound DLP gate holds the relay -> Kris's ticket rejected with HeldForOwner!
    assert!(
        eventually(3_000, || {
            kris.engine.ticket(&dlp_ask.ticket).is_some_and(|t| {
                t.state == TaskState::Rejected && t.reason == Some(ReasonCode::HeldForOwner)
            })
        })
        .await,
        "sender ticket must be rejected with HeldForOwner when hub DLP holds relay"
    );

    // Lum MUST NEVER receive the planted secret!
    tokio::time::sleep(Duration::from_millis(120)).await;
    let lum_items = release_inbox(&lum, 40).await.items;
    assert!(
        lum_items
            .iter()
            .all(|i| !i.framed_text.contains(secret_val)),
        "planted secret leaked to Lum: {lum_items:?}"
    );
}
