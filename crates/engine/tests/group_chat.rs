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
        attachments: Vec::new(),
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

    // Fitz and Kris both receive join DaemonNotices with structured `participants` (`T-24`:
    // raw prose roster interpolation dropped in favor of structured `participants`).
    let fitz_notices = drain_notices(&fitz, 10).await;
    assert!(
        fitz_notices.iter().any(|it| {
            it.item_kind == Some(InboxItemKind::DaemonNotice)
                && it.framed_text.contains("@lum (Lum)")
                && it.participants.iter().any(|p| p == "@fitz (Fitz)")
                && it.participants.iter().any(|p| p == "@kb (Kris)")
                && it.participants.iter().any(|p| p == "@lum (Lum)")
        }),
        "fitz join notice missing structured roster: {fitz_notices:?}"
    );
    let kris_notices = drain_notices(&kris, 20).await;
    assert!(
        kris_notices.iter().any(|it| {
            it.item_kind == Some(InboxItemKind::DaemonNotice)
                && it.framed_text.contains("@lum (Lum)")
                && it.participants.iter().any(|p| p == "@fitz (Fitz)")
                && it.participants.iter().any(|p| p == "@kb (Kris)")
                && it.participants.iter().any(|p| p == "@lum (Lum)")
        }),
        "kris join notice missing structured roster: {kris_notices:?}"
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

    // Kris and Lum both receive optional group post with full attribution + the optional
    // preamble for shims without CAP_ROOM_PRIVATE_V1 (this harness's `room_v1` shim).
    let kris_batch = eventually_inbox_items(&kris, 40, |items| !items.is_empty()).await;
    assert_eq!(
        kris_batch.preamble_peer.as_deref(),
        Some(guidance::PREAMBLE_GROUP_OPTIONAL_SELECTOR)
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
                attachments: Vec::new(),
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
        Some(guidance::PREAMBLE_GROUP_DIRECTED_SELECTOR)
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
                attachments: Vec::new(),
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
                attachments: Vec::new(),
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

    // Immutable self-protection AND out-of-workspace shell mutation fences are STILL ON during
    // Cooling even under WorkspaceActions (`AC134-01`)!
    let fenced_bash = pre_tool(&kris, "Bash", json!({ "command": "agentchat approve 123" })).await;
    assert_eq!(
        fenced_bash["decision"], "block",
        "immutable fences MUST stay ON during reply-optional Cooling: {fenced_bash:?}"
    );
    let outside_rm = pre_tool(&kris, "Bash", json!({ "command": "rm -rf /" })).await;
    assert_eq!(
        outside_rm["decision"], "block",
        "outside-workspace shell mutation MUST hard-deny during Cooling (`AC134-01`): {outside_rm:?}"
    );
    let outside_redirect = pre_tool(
        &kris,
        "Bash",
        json!({ "command": "echo test > /tmp/outside-ac134.txt" }),
    )
    .await;
    assert_eq!(
        outside_redirect["decision"], "block",
        "outside-workspace shell redirect MUST hard-deny during Cooling: {outside_redirect:?}"
    );
    assert!(
        kris.engine.pending_action_holds().is_empty(),
        "hard-denied outside shell mutations must create ZERO action holds"
    );
    let normal_bash = pre_tool(&kris, "Bash", json!({ "command": "cargo test" })).await;
    assert_eq!(
        normal_bash["decision"], "allow",
        "group turns delegate workspace commands to harness permissions with zero Wait-or-Park popup: {normal_bash:?}"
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

    // Enable own-computer actions on fitz_home (fitz_work is automatically trusted as OwnComputer
    // in 1:1 sessions under Fitz #763 = A).
    fitz_home
        .engine
        .set_account_action_policy(&Node::shell(), true, ChangeOrigin::Local)
        .await
        .unwrap();
    let _ = drain_notices(&fitz_home, 10).await;

    // Even a message from fitz_work (same-account OwnComputer!) in the group MUST arrive on fitz_home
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
    // Group messages run under `WorkspaceActions` (harness-permissions delegation + immutable
    // fences, Fitz 1a) while provenance stays fail-closed `PeerOrigin::Peer` (never `OwnComputer`).
    assert_eq!(
        fitz_home
            .engine
            .confined_turn(&fitz_home.endpoint)
            .unwrap()
            .capability,
        ConfineCapability::WorkspaceActions,
        "unclamped group messages must delegate under WorkspaceActions + immutable fences"
    );
    hook(&fitz_home, "Stop", json!({})).await;

    // `T-19` (ASTRA-041): Non-`Ask` intents (`RequestAction`, `Handoff`) are refused fail-closed
    // in group chats (never auto-acted or relayed).
    let act_err = kris
        .engine
        .ask(
            &room_mcp(&kris),
            AskParams {
                intent: Intent::RequestAction,
                ..ask("Fitz/fitz-box", "Run deploy now", 0)
            },
        )
        .await
        .expect_err("group RequestAction must fail closed with EngineError::Invalid");
    assert!(
        matches!(act_err, agentchat_engine::EngineError::Invalid(_)),
        "expected Invalid for group RequestAction, got {act_err:?}"
    );
    let handoff_err = kris
        .engine
        .ask(
            &room_mcp(&kris),
            AskParams {
                intent: Intent::Handoff,
                ..ask("Fitz/fitz-box", "Take over", 0)
            },
        )
        .await
        .expect_err("group Handoff must fail closed with EngineError::Invalid");
    assert!(matches!(
        handoff_err,
        agentchat_engine::EngineError::Invalid(_)
    ));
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
    // `T-02`: MCP close_session is blocked during an active peer turn; release via Stop first.
    assert!(
        lum.engine
            .close_session(
                &room_mcp(&lum),
                CloseParams {
                    peer: None,
                    all: false,
                },
            )
            .await
            .is_err(),
        "MCP close_session must be blocked during an active peer turn"
    );
    // Double-Stop releases an Answering turn cleanly (first Stop nudges, second releases),
    // closing Lum's unanswered turn with `Failed(Unavailable)` BEFORE Lum closes the session
    // (`AC134-08`: verifies status flows across the hub bridge rather than teardown masking it!).
    hook(&lum, "Stop", json!({})).await;
    hook(&lum, "Stop", json!({})).await;
    assert!(
        lum.engine.pending_holds().is_empty(),
        "double-Stop must not create a NoAnswer popup"
    );
    assert!(
        eventually(3_000, || {
            kris.engine.ticket(&open_bridge.ticket).is_some_and(|t| {
                t.state == TaskState::Failed && t.reason == Some(ReasonCode::Unavailable)
            })
        })
        .await,
        "bridged ticket must reach Failed(Unavailable) from double-Stop before session teardown"
    );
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
    // Release any Cooling turn on Fitz before calling MCP `close_session` (`T-02`).
    hook(&fitz, "Stop", json!({})).await;

    let removed = fitz
        .engine
        .close_session(
            &room_mcp(&fitz),
            CloseParams {
                peer: Some("Dave".into()),
                all: false,
            },
        )
        .await
        .unwrap();
    assert!(
        removed.summary.contains("Removed") && removed.summary.contains("Dave"),
        "removing one member from an active room must report member removal truthfully: {}",
        removed.summary
    );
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
                attachments: Vec::new(),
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
                passive_wake: false,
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
        eventually_legacy_count(&fitz, 2).await,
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
                attachments: Vec::new(),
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
// 12. Pre-update 2-guest isolation (genuine pre-update StoredOwnerShare group=false + targeted)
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
    let parsed = agentchat_protocol::ShareLink::parse_url(&link.share_url).unwrap();
    let share_key = format!("agentchat/share/{}", parsed.share);

    // Verify fresh `StoredOwnerShare` is encrypted at rest (`CARBON-10`), then overwrite with
    // a genuine pre-update `v0.125` plaintext JSON blob lacking `"group"` and delete
    // `ROOMS_SECRET_KEY` to simulate a pre-update `v0.125` daemon restart (`T-27` / ASTRA-071).
    let raw = fitz
        .secrets
        .get(&share_key)
        .await
        .unwrap()
        .expect("stored owner share exists");
    assert!(
        serde_json::from_slice::<serde_json::Value>(&raw).is_err(),
        "new StoredOwnerShare must be encrypted at rest (CARBON-10)"
    );
    let derived = agentchat_crypto::derive_share_link_keys(&parsed.secret, &parsed.share);
    let key_auth_hex: String = derived
        .key_auth_key
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let legacy_stored_share = json!({
        "session": link.session,
        "key_auth_hex": key_auth_hex,
        "mode": AnsweringMode::LiveReadOnly,
        "expires_at": Timestamp(T0 + 86_400_000),
        "single_use": false,
        "for_participant": null,
    });
    fitz.secrets
        .put(
            &share_key,
            &serde_json::to_vec(&legacy_stored_share).unwrap(),
        )
        .await
        .unwrap();
    let _ = fitz.secrets.delete(ROOMS_SECRET_KEY).await;
    world.restart(&mut fitz).await;
    prove_hook(&fitz).await;

    // Verify pre-update `ShareDescriptor` JSON without `"group"` field deserializes with `group == false`.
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

    // BOTH Kris and Lum connect via the SAME pre-update (`group == false`) link -> MUST stay 100% isolated!
    let c1 = kris
        .engine
        .connect_share(&room_mcp(&kris), &link.share_url)
        .await
        .unwrap();
    let c2 = lum
        .engine
        .connect_share(&room_mcp(&lum), &link.share_url)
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
    // Release Fitz's confined turn before creating another share.
    hook(&fitz, "Stop", json!({})).await;
    hook(&fitz, "Stop", json!({})).await;

    // Also verify a targeted (`for_participant: Some(...)`) share on a session never joins a group.
    let (dave, _r4) = live_node_with_handle(&world, "dave", "Dave").await;
    let targeted = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: Some(dave.addr.participant.clone()),
                title: Some("Pre-Update Session".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    assert!(!targeted.group_capable);
    assert!(targeted.group_title.is_none());
    assert!(targeted.members.is_empty());
    let c3 = dave
        .engine
        .connect_share(&room_mcp(&dave), &targeted.share_url)
        .await
        .unwrap();
    assert!(c3.group_title.is_none());
    assert!(c3.members.is_empty());
    assert_eq!(fitz.engine.doctor().await.groups_hosted, 0);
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
        eventually_breaker_count(&fitz, 1).await,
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
                title: Some("Mixed Local and Remote".into()),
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
        Some("Mixed Local and Remote")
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
        ConfineCapability::WorkspaceActions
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
    assert_eq!(
        kris_got.items[0].from_display, "@fitz (Fitz) - fitz-worker",
        "multi-session same-participant speaker must be disambiguated by session title (T-06)"
    );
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

// =================================================================================================
// 16. T-01: Forged member RoomTag.author rejected & unauthenticated 1:1 req.room stripped
// =================================================================================================

#[tokio::test]
async fn t01_forged_member_author_rejected_and_unauthenticated_1to1_room_stripped() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Auth Room").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    // 1. Kris crafts a raw wire Request claiming `room.author = Some(Fitz)` on Kris's grant.
    let kris_rec = kris
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let forged_task = TaskId::from_timestamp_and_random(T0 + 50, [0xA1; 10]);
    let forged_body = EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(T0 + 50, [0xA2; 10]),
        task: forged_task.clone(),
        seq: 1,
        hops: 0,
        target: Some(kris_rec.session.clone()),
        binding_generation: 0,
        kind: BodyKind::Request(agentchat_protocol::Request {
            intent: Intent::Ask,
            text: "Impersonating Fitz!".into(),
            refs: vec![],
            turn_budget: None,
            room: Some(agentchat_protocol::RoomTag {
                session: kris_rec.session.clone(),
                seq: 0,
                author: Some(agentchat_protocol::RoomAuthor {
                    participant: fitz.addr.participant.clone(),
                    device: fitz.addr.device.clone(),
                    handle: "fitz".into(),
                    display_name: "Fitz".into(),
                    session_title: "Auth Room".into(),
                }),
                to: vec![],
                reply_expected: false,
                quiet: false,
                auto: false,
                in_reply_to: None,
                to_sessions: vec![],
                auto_paused_notice: false,
                private: None,
            }),
            attachments: Vec::new(),
        }),
    };
    let hdr = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: EnvelopeId::from_timestamp_and_random(T0 + 50, [0xA3; 10]),
        suite: CipherSuite::X25519ChaCha20,
        from: kris.addr.clone(),
        to: fitz.addr.clone(),
        to_kem_key: fitz.engine.public_keys().kem_key_id.clone(),
        grant: kris_rec.grant.clone(),
        sent_at: Timestamp(T0 + 50),
        ttl_s: 3_600,
    };
    let entropy = agentchat_testkit::SeededEntropy::new(101);
    let mut rng = EntropyRng(&entropy);
    let sealed = seal_envelope(
        &hdr,
        &serde_json::to_vec(&forged_body).unwrap(),
        &kris.engine.keys_snapshot(),
        &fitz.engine.public_keys(),
        &mut rng,
    )
    .unwrap();
    let _ = agentchat_ports::Link::send(kris.link.as_ref(), &fitz.addr, &sealed).await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        release_inbox(&lum, 40)
            .await
            .items
            .iter()
            .all(|i| !i.framed_text.contains("Impersonating Fitz!")),
        "forged room.author MUST NOT be relayed to Lum"
    );
    assert!(
        release_inbox(&fitz, 41)
            .await
            .items
            .iter()
            .all(|i| !i.framed_text.contains("Impersonating Fitz!")),
        "forged room.author MUST NOT be delivered to Fitz"
    );

    // 2. Malicious 1:1 peer attaches `req.room` on a targeted 1:1 grant (no GuestRoom) -> stripped!
    let (dave, _r4) = live_node_with_handle(&world, "dave", "Dave").await;
    let (eve, _r5) = live_node_with_handle(&world, "eve", "Eve").await;
    let targeted = dave
        .engine
        .share_session(
            &room_mcp(&dave),
            ShareSessionParams {
                for_participant: Some(eve.addr.participant.clone()),
                title: Some("Private 1to1".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    eve.engine
        .connect_share(&room_mcp(&eve), &targeted.share_url)
        .await
        .unwrap();
    let eve_rec = eve
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let spoof_body = EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(T0 + 60, [0xB1; 10]),
        task: TaskId::from_timestamp_and_random(T0 + 60, [0xB2; 10]),
        seq: 1,
        hops: 0,
        target: Some(eve_rec.session.clone()),
        binding_generation: 0,
        kind: BodyKind::Request(agentchat_protocol::Request {
            intent: Intent::Ask,
            text: "Spoofed room tag on 1:1".into(),
            refs: vec![],
            turn_budget: None,
            room: Some(agentchat_protocol::RoomTag {
                session: eve_rec.session.clone(),
                seq: 1,
                author: Some(agentchat_protocol::RoomAuthor {
                    participant: fitz.addr.participant.clone(),
                    device: fitz.addr.device.clone(),
                    handle: "fitz".into(),
                    display_name: "your MacBook".into(),
                    session_title: "Fake Room".into(),
                }),
                to: vec![],
                reply_expected: true,
                quiet: false,
                auto: false,
                in_reply_to: None,
                to_sessions: vec![],
                auto_paused_notice: false,
                private: None,
            }),
            attachments: Vec::new(),
        }),
    };
    let spoof_hdr = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: EnvelopeId::from_timestamp_and_random(T0 + 60, [0xB3; 10]),
        suite: CipherSuite::X25519ChaCha20,
        from: eve.addr.clone(),
        to: dave.addr.clone(),
        to_kem_key: dave.engine.public_keys().kem_key_id.clone(),
        grant: eve_rec.grant.clone(),
        sent_at: Timestamp(T0 + 60),
        ttl_s: 3_600,
    };
    let entropy2 = agentchat_testkit::SeededEntropy::new(102);
    let mut rng2 = EntropyRng(&entropy2);
    let sealed2 = seal_envelope(
        &spoof_hdr,
        &serde_json::to_vec(&spoof_body).unwrap(),
        &eve.engine.keys_snapshot(),
        &dave.engine.public_keys(),
        &mut rng2,
    )
    .unwrap();
    let _ = agentchat_ports::Link::send(eve.link.as_ref(), &dave.addr, &sealed2).await;
    let dave_batch = eventually_inbox_items(&dave, 50, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Spoofed room tag on 1:1"))
    })
    .await;
    assert!(
        dave_batch.items[0].room.is_none(),
        "unauthenticated req.room on 1:1 grant MUST be stripped: {:?}",
        dave_batch.items[0]
    );
    assert!(
        !dave_batch.items[0].from_display.contains("your MacBook"),
        "spoofed author must not replace authenticated peer label: {:?}",
        dave_batch.items[0].from_display
    );
}

// =================================================================================================
// 17. T-02 & T-03: Group ReadOnly confinement, non-TTY CLI fencing, PreInvocation survival,
//     and scoped release_confined_turn preserving unread optional room messages
// =================================================================================================

#[tokio::test]
async fn t02_t03_group_readonly_confinement_cli_fence_and_scoped_release() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Confine Room").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    // Kris broadcasts msg #1 -> Lum receives optional group message -> Cooling + ReadOnly!
    kris.engine
        .ask(&room_mcp(&kris), ask("everyone", "Optional msg #1", 0))
        .await
        .unwrap();
    let lum_b1 = eventually_inbox_items(&lum, 40, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Optional msg #1"))
    })
    .await;
    assert_eq!(lum_b1.items.len(), 1);
    let turn = lum.engine.confined_turn(&lum.endpoint).unwrap();
    assert_eq!(turn.phase, ConfinePhase::Cooling);
    assert_eq!(
        turn.capability,
        ConfineCapability::WorkspaceActions,
        "unclamped group turns delegate workspace tool permissions to the host harness (Fitz 1a)"
    );

    // T-02: First PreInvocation MUST NOT drop a turn that started directly in Cooling!
    hook(&lum, "PreInvocation", json!({})).await;
    assert!(
        lum.engine.confined_turn(&lum.endpoint).is_some(),
        "T-02: started_in_cooling turn must survive first PreInvocation"
    );

    // T-02: Non-TTY CLI `ask` and `close_session` MUST be fenced while any confined turn is active!
    let mut non_tty_cli = Caller::human(ClientKind::Cli);
    non_tty_cli.tty = false;
    assert!(
        lum.engine
            .ask(&non_tty_cli, ask("everyone", "cli escape", 0))
            .await
            .is_err(),
        "T-02: unbound non-TTY CLI ask must be blocked while confined turn is active"
    );
    assert!(
        lum.engine
            .close_session(
                &non_tty_cli,
                CloseParams {
                    peer: None,
                    all: true,
                },
            )
            .await
            .is_err(),
        "T-02: non-TTY CLI close_session(--all) must be blocked while confined turn is active"
    );

    // T-03: While Lum is still in Cooling from msg #1, Fitz broadcasts msg #2 (unread in inbox).
    fitz.engine
        .ask(&room_mcp(&fitz), ask("everyone", "Optional msg #2", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || {
            !lum.engine.queued_live_tickets(&lum.endpoint).is_empty()
        })
        .await
    );
    // Stop releases Lum's Cooling turn (completing ONLY msg #1, NOT unread msg #2!).
    hook(&lum, "Stop", json!({})).await;
    assert!(lum.engine.confined_turn(&lum.endpoint).is_none());
    let lum_b2 = eventually_inbox_items(&lum, 50, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Optional msg #2"))
    })
    .await;
    assert!(
        lum_b2
            .items
            .iter()
            .any(|i| i.framed_text.contains("Optional msg #2")),
        "T-03: Stop MUST NOT silently drop or complete unread optional room msg #2"
    );
}

// =================================================================================================
// 18. T-04 & T-08: Non-live host (SharedContextOnly) Invariant I3 + human_only + auto-answer fanout
//     + hub transit decoupling under AskMeFirst + per-member mute
// =================================================================================================

#[tokio::test]
async fn t04_t08_non_live_host_invariant_i3_hub_transit_decoupling_and_per_member_mute() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Policy Room").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    // 1. T-08: Set Fitz to AskMeFirst -> Kris asks Lum directly -> hub MUST still relay Kris->Lum!
    let fitz_sid = fitz
        .store
        .list_shared_sessions()
        .await
        .unwrap()
        .into_iter()
        .find(|s| !s.stopped && !s.is_grantee)
        .unwrap()
        .id;
    fitz.engine
        .set_mode(
            &Caller::human(ClientKind::Shell),
            &fitz_sid,
            AnsweringMode::AskMeFirst,
            ChangeOrigin::Local,
        )
        .await
        .unwrap();

    let kris_to_lum = kris
        .engine
        .ask(
            &room_mcp(&kris),
            ask("Lum", "Can hub relay under AskMeFirst?", 0),
        )
        .await
        .unwrap();
    let lum_got = eventually_inbox_items(&lum, 40, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Can hub relay under AskMeFirst?"))
    })
    .await;
    lum.engine
        .reply(
            &room_mcp(&lum),
            ReplyParams {
                ticket: lum_got.items[0].ticket.clone(),
                text: "Yes, hub transit is decoupled!".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(
        eventually(3_000, || {
            kris.engine
                .ticket(&kris_to_lum.ticket)
                .is_some_and(|t| t.state == TaskState::Completed)
        })
        .await,
        "T-08: AskMeFirst on host must not block member-to-member hub transit"
    );
    hook(&lum, "Stop", json!({})).await;
    let _ = drain_notices(&kris, 45).await;

    // 2. T-04 & T-08: Switch Fitz to SharedContextOnly:
    //    - Optional broadcast -> hidden from Fitz MCP, visible to interactive TTY peek, zero turn!
    //    - Directed ask to Fitz -> auto-answered by m1 (SharedContextOnly) AND fanned out to Lum!
    fitz.engine
        .set_mode(
            &Caller::human(ClientKind::Shell),
            &fitz_sid,
            AnsweringMode::SharedContextOnly,
            ChangeOrigin::Local,
        )
        .await
        .unwrap();

    kris.engine
        .ask(
            &room_mcp(&kris),
            ask("everyone", "Optional broadcast to non-live host", 0),
        )
        .await
        .unwrap();
    let _ = eventually_inbox_items(&lum, 50, |items| {
        items.iter().any(|i| {
            i.framed_text
                .contains("Optional broadcast to non-live host")
        })
    })
    .await;
    hook(&lum, "Stop", json!({})).await;

    // Fitz MCP sees ZERO room requests and stays unconfined (Invariant I3)!
    let fitz_mcp = release_inbox(&fitz, 55).await;
    assert!(
        fitz_mcp.items.iter().all(|i| !i
            .framed_text
            .contains("Optional broadcast to non-live host")),
        "T-04: non-live host MCP must NEVER see human_only optional room posts: {:?}",
        fitz_mcp.items
    );
    assert!(fitz.engine.confined_turn(&fitz.endpoint).is_none());
    // Interactive human TTY peek DOES see the optional post!
    let mut tty_human = Caller::human(ClientKind::Cli);
    tty_human.tty = true;
    let fitz_tty = fitz.engine.inbox(&tty_human, &InboxParams::default());
    assert!(
        fitz_tty.items.iter().any(|i| i
            .framed_text
            .contains("Optional broadcast to non-live host")),
        "T-04: interactive human TTY must see human_only optional room post: {:?}",
        fitz_tty.items
    );

    // Directed ask to non-live Fitz -> auto-answered once by m1 AND fanned out to Lum!
    let directed_fitz = kris
        .engine
        .ask(
            &room_mcp(&kris),
            ask("Fitz", "What does src/lib.rs export?", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(3_000, || {
            kris.engine
                .ticket(&directed_fitz.ticket)
                .is_some_and(|t| t.state == TaskState::Completed)
        })
        .await,
        "T-04: non-live host must auto-answer directed group asks"
    );
    assert_eq!(fitz.m1.calls(), 1);
    assert!(fitz.engine.confined_turn(&fitz.endpoint).is_none());
    let lum_fanout = eventually_inbox_items(&lum, 60, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Reply from device."))
    })
    .await;
    assert!(
        !lum_fanout.items.is_empty(),
        "T-08: host auto-answer must fan out to bystander Lum"
    );
}

// =================================================================================================
// 19. T-05: Bidirectional grant revocation sync (Web <-> Daemon) via FakeDirectory
// =================================================================================================

#[tokio::test]
async fn t05_bidirectional_grant_revocation_sync_owner_and_guest() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Sync Room").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    let fitz_sid = fitz
        .store
        .list_shared_sessions()
        .await
        .unwrap()
        .into_iter()
        .find(|s| !s.stopped && !s.is_grantee)
        .unwrap()
        .id;
    let kris_grant = kris.store.list_received_shares().await.unwrap()[0]
        .grant
        .clone();
    let lum_grant = lum.store.list_received_shares().await.unwrap()[0]
        .grant
        .clone();

    // Seed server_sessions + active_device_grants with BOTH Kris and Lum, then remove Lum from
    // Fitz's active_device_grants to simulate Web dashboard "Remove Lum"!
    {
        let mut dir = world.team.lock();
        dir.server_sessions = Some(vec![agentchat_server_contract::web::ManagedSessionDto {
            id: fitz_sid.clone(),
            device_id: fitz.addr.device.clone(),
            device_name: "fitz-box".into(),
            title: "Sync Room".into(),
            runs_in: "claude".into(),
            answering_mode: AnsweringMode::LiveReadOnly,
            wakes_by_itself: false,
            active_grants: 1,
            pending_widening_request: None,
            action_policy: None,
            effective_action_policy: Default::default(),
            role: "owner".into(),
            pending_action_policy_request: None,
        }]);
        let mut grants_map = std::collections::BTreeMap::new();
        grants_map.insert(
            fitz.addr.device.clone(),
            vec![agentchat_ports::ActiveDeviceGrant {
                grant: kris_grant.clone(),
                session: fitz_sid.clone(),
                role: "owner".into(),
            }],
        );
        grants_map.insert(lum.addr.device.clone(), vec![]);
        dir.active_device_grants = Some(grants_map);
    }

    // 1. Owner sync prunes missing Lum grant, sends GrantRevoked, and broadcasts RoomState to Kris!
    let applied = fitz.engine.sync_server_sessions().await.unwrap();
    assert!(applied >= 1, "owner sync must prune missing Lum grant");
    assert!(eventually_no_group(&lum).await);
    let kris_notice = eventually_inbox_items(&kris, 40, |items| {
        items.iter().any(|i| {
            i.item_kind == Some(InboxItemKind::DaemonNotice) && i.framed_text.contains("Lum")
        })
    })
    .await;
    assert!(!kris_notice.items.is_empty());

    // 2. Local host revoke queues/calls directory.revoke_grant(&kris_grant) (and retries on outage)!
    world.team.lock().fail_revoke_grant = true;
    fitz.engine
        .close_session(
            &room_mcp(&fitz),
            CloseParams {
                peer: Some("Kris".into()),
                all: false,
            },
        )
        .await
        .unwrap();
    assert!(
        !world.team.lock().revoked_grants.contains(&kris_grant),
        "revoke_grant failed while outage flag set"
    );
    world.team.lock().fail_revoke_grant = false;
    let _ = fitz.engine.sync_server_sessions().await;
    assert!(
        world.team.lock().revoked_grants.contains(&kris_grant),
        "T-05: pending_server_grant_revokes must flush on next sync_server_sessions"
    );
    let _ = lum_grant;
}

// =================================================================================================
// 20. T-10, T-11, T-12, T-13, T-17, T-18, T-19, T-20, T-22, T-25: Comprehensive P1/P2 Regressions
// =================================================================================================

#[tokio::test]
async fn t17_reusable_share_survival_multi_share_activation_and_empty_room_guidance() {
    let world = World::new();
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (kris, _r2) = live_node_with_handle(&world, "kb", "Kris").await;
    let (lum, _r3) = live_node_with_handle(&world, "lum", "Lum").await;
    let (dave, _r4) = live_node_with_handle(&world, "dave", "Dave").await;

    let link1 = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Reusable Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // T-17(a): Guest 1 joins reusable group link and leaves -> share stays alive for Guests 2 & 3!
    kris.engine
        .connect_share(&room_mcp(&kris), &link1.share_url)
        .await
        .unwrap();
    kris.engine
        .close_session(&room_mcp(&kris), CloseParams::default())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !fitz
            .store
            .list_shared_sessions()
            .await
            .unwrap()
            .into_iter()
            .find(|s| !s.is_grantee)
            .unwrap()
            .stopped,
        "T-17: reusable group share session must NOT auto-stop when Guest 1 leaves"
    );

    // T-17(c): Second untargeted link on same session activates ONE unified group with link1!
    let link2 = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Reusable Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    lum.engine
        .connect_share(&room_mcp(&lum), &link1.share_url)
        .await
        .unwrap();
    dave.engine
        .connect_share(&room_mcp(&dave), &link2.share_url)
        .await
        .unwrap();
    assert!(eventually_group_ready(&lum).await);
    assert!(eventually_group_ready(&dave).await);
    assert_eq!(fitz.engine.doctor().await.groups_hosted, 1);

    // T-17(b): Both guests leave -> host `ask("everyone")` returns Rejected(Unavailable) + guidance!
    lum.engine
        .close_session(&room_mcp(&lum), CloseParams::default())
        .await
        .unwrap();
    dave.engine
        .close_session(&room_mcp(&dave), CloseParams::default())
        .await
        .unwrap();
    assert!(
        eventually(2_000, || {
            let peers = futures_util::FutureExt::now_or_never(
                fitz.engine.find_peer_for(&room_mcp(&fitz), ""),
            );
            peers.is_some_and(|r| {
                r.ok()
                    .and_then(|fp| fp.group_chats.into_iter().next())
                    .is_some_and(|g| g.members.len() == 1)
            })
        })
        .await
    );
    let _ = drain_notices(&fitz, 20).await;
    let empty_res = fitz
        .engine
        .ask(&room_mcp(&fitz), ask("everyone", "Anyone still here?", 0))
        .await
        .unwrap();
    assert_eq!(empty_res.state, TaskState::Rejected);
    assert_eq!(empty_res.reason, Some(ReasonCode::Unavailable));
    assert_eq!(
        empty_res.guidance.as_deref(),
        Some(guidance::GROUP_EMPTY_ROOM_GUIDANCE)
    );
}

#[tokio::test]
async fn t12_t13_t18_t19_t20_t22_t25_regressions() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Kris").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    // T-13: Unbound MCP `find_peer` returns directory peers ONLY (zero local groups/shares).
    let unbound_mcp = Caller {
        kind: ClientKind::McpShim,
        endpoint: None,
        capabilities: BTreeSet::from([CAP_ROOM_V1.to_string()]),
        tty: false,
    };
    let unbound_fp = fitz.engine.find_peer_for(&unbound_mcp, "").await.unwrap();
    assert!(
        unbound_fp.group_chats.is_empty(),
        "T-13: unbound MCP find_peer must hide local group chats"
    );
    assert!(
        unbound_fp
            .peers
            .iter()
            .all(|p| p.shared_sessions.is_empty()),
        "T-13: unbound MCP find_peer must hide local shared_sessions"
    );

    // T-20: Bound `find_peer` deduplicates 1:1 `shared_sessions` covered by active group chat.
    let bound_fp = kris
        .engine
        .find_peer_for(&room_mcp(&kris), "")
        .await
        .unwrap();
    assert_eq!(bound_fp.group_chats.len(), 1);
    assert!(
        bound_fp.peers.iter().all(|p| p.shared_sessions.is_empty()),
        "T-20: 1:1 shared_sessions covered by active group chat must be deduplicated: {:?}",
        bound_fp.peers
    );

    // T-13: Ambiguous `close_session(peer="Kris")` when room titled "Kris" AND member "Kris" match!
    let ambig = fitz
        .engine
        .close_session(
            &room_mcp(&fitz),
            CloseParams {
                peer: Some("Kris".into()),
                all: false,
            },
        )
        .await
        .expect_err("T-13: ambiguous close_session(peer='Kris') must fail closed");
    assert!(matches!(ambig, EngineError::Invalid(_)));

    // T-20: Broadcast with `turn_budget` attaches `GROUP_TURN_BUDGET_DIRECTED_ONLY` guidance!
    let mut bcast = ask("everyone", "Broadcast with turn budget", 0);
    bcast.turn_budget = Some(3);
    let bcast_res = fitz.engine.ask(&room_mcp(&fitz), bcast).await.unwrap();
    assert_eq!(
        bcast_res.guidance.as_deref(),
        Some(guidance::GROUP_TURN_BUDGET_DIRECTED_ONLY)
    );
    let _ = eventually_inbox_items(&kris, 40, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Broadcast with turn budget"))
    })
    .await;
    hook(&kris, "Stop", json!({})).await;
    let _ = eventually_inbox_items(&lum, 41, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Broadcast with turn budget"))
    })
    .await;
    hook(&lum, "Stop", json!({})).await;

    // T-22: Unbound non-TTY CLI `inbox` attaches `UNBOUND_INBOX_GUIDANCE`!
    let mut unbound_cli = Caller::human(ClientKind::Cli);
    unbound_cli.tty = false;
    let cli_inbox = fitz.engine.inbox(&unbound_cli, &InboxParams::default());
    assert_eq!(
        cli_inbox.guidance.as_deref(),
        Some(guidance::UNBOUND_INBOX_GUIDANCE)
    );

    // T-25: Hot-path caching — 5 group broadcasts invoke `find_participants` & `devices` 0 times!
    let fp_before = world.team.lock().find_participants_calls;
    let dev_before = world.team.lock().devices_calls;
    for i in 1..=5 {
        fitz.engine
            .ask(
                &room_mcp(&fitz),
                ask("everyone", &format!("hot path #{i}"), 0),
            )
            .await
            .unwrap();
    }
    let _ = eventually_inbox_items(&kris, 50, |items| {
        items.iter().any(|i| i.framed_text.contains("hot path #5"))
    })
    .await;
    assert_eq!(
        world.team.lock().find_participants_calls,
        fp_before,
        "T-25: hot path broadcasts must not call directory.find_participants"
    );
    assert_eq!(
        world.team.lock().devices_calls,
        dev_before,
        "T-25: hot path broadcasts must not call directory.devices"
    );

    // T-19: Legacy v0.118..v0.125 shim (has CAP_DAEMON_GUIDANCE_V1, lacks CAP_ROOM_V1) receives
    // legacy group preamble (no `participants=` reference)!
    let legacy_v0125_shim = Caller {
        kind: ClientKind::McpShim,
        endpoint: Some(lum.endpoint.clone()),
        capabilities: BTreeSet::from([CAP_DAEMON_GUIDANCE_V1.to_string()]),
        tty: false,
    };
    let leg_items = release_inbox_caller(&lum, &legacy_v0125_shim, 60).await;
    assert!(
        leg_items.preamble_peer.as_deref().is_some_and(|p| p
            == guidance::PREAMBLE_GROUP_OPTIONAL_LEGACY
            && !p.contains("participants=")),
        "T-19: legacy shim must receive PREAMBLE_GROUP_OPTIONAL_LEGACY: {:?}",
        leg_items.preamble_peer
    );
    hook(&lum, "Stop", json!({})).await;

    // T-12: `sign_out` clears host_rooms & guest_rooms cleanly!
    fitz.engine
        .sign_out(&Caller::human(ClientKind::Shell))
        .await
        .unwrap();
    assert_eq!(
        fitz.engine.doctor().await.groups_hosted,
        0,
        "T-12: sign_out must clear host rooms"
    );
    kris.engine
        .sign_out(&Caller::human(ClientKind::Shell))
        .await
        .unwrap();
    assert!(
        kris.engine
            .find_peer_for(&room_mcp(&kris), "")
            .await
            .unwrap()
            .group_chats
            .is_empty(),
        "T-12: sign_out must clear guest rooms"
    );
}

#[tokio::test]
async fn t10_t11_t18_per_member_isolation_local_pair_reply_optional_and_connect_retry() {
    let world = World::new();
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (kris, _r2) = live_node_with_handle(&world, "kb", "Kris").await;
    let ep2 = fitz.endpoints.add_endpoint("ep-fitz-2", "fitz-worker");
    prove_hook_ep(&fitz, &ep2).await;

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("LocalPair Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // T-18: Simulate transient `connect_grant` failure during Kris's connect -> queued & retried!
    world.team.lock().fail_connect_grant = true;
    kris.engine
        .connect_share(&room_mcp(&kris), &link.share_url)
        .await
        .unwrap();
    let kris_grant = kris.store.list_received_shares().await.unwrap()[0]
        .grant
        .clone();
    assert!(
        !world.team.lock().connect_grant_calls.contains(&kris_grant),
        "connect_grant failed during outage"
    );
    world.team.lock().fail_connect_grant = false;
    let _ = kris.engine.sync_server_sessions().await;
    assert!(
        world.team.lock().connect_grant_calls.contains(&kris_grant),
        "T-18: pending_server_connects must retry connect_grant on sync"
    );

    // Connect same-PC `ep2` to activate group!
    fitz.engine
        .connect_share(&room_mcp_ep(ep2.clone()), &link.share_url)
        .await
        .unwrap();
    assert!(eventually_group_ready(&kris).await);
    let _ = drain_notices(&fitz, 10).await;
    let _ = release_inbox_caller(&fitz, &room_mcp_ep(ep2.clone()), 11).await;
    let _ = drain_notices(&kris, 12).await;

    // T-11: Kris broadcasts -> local-pair guest `ep2` receives optional copy and calls `reply()`
    // -> `reply_optional_group` resolves `GuestRoom` via `guest_room_key_for_grant` and posts back!
    kris.engine
        .ask(
            &room_mcp(&kris),
            ask("everyone", "Ping local-pair guest!", 0),
        )
        .await
        .unwrap();
    let ep2_batch = {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
        let mut seq = 20u64;
        loop {
            let res = release_inbox_caller(&fitz, &room_mcp_ep(ep2.clone()), seq).await;
            seq += 1;
            if res
                .items
                .iter()
                .any(|i| i.framed_text.contains("Ping local-pair guest!"))
            {
                break res;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "ep2 never received broadcast"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    };
    let ep2_ticket = ep2_batch
        .items
        .iter()
        .find(|i| i.framed_text.contains("Ping local-pair guest!"))
        .unwrap()
        .ticket
        .clone();
    fitz.engine
        .reply(
            &room_mcp_ep(ep2.clone()),
            ReplyParams {
                ticket: ep2_ticket,
                text: "Reply via local-pair reply_optional_group!".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    let kris_got = eventually_inbox_items(&kris, 40, |items| {
        items.iter().any(|i| {
            i.framed_text
                .contains("Reply via local-pair reply_optional_group!")
        })
    })
    .await;
    assert!(!kris_got.items.is_empty());

    // T-10: Revoke Kris's grant in Fitz's store directly (simulating stale member) -> Fitz
    // broadcasts -> `ep2` STILL receives it AND Kris is auto-pruned AND `posted_to` excludes Kris!
    let _ = fitz.store.revoke_grant(&kris_grant).await;
    hook(&fitz, "Stop", json!({})).await;
    let _ = fitz.engine.hook_event(
        &room_mcp_ep(ep2.clone()),
        &HookEventParams {
            event: "Stop".into(),
            harness: "claude".into(),
            payload: json!({}),
        },
    );
    let res = fitz
        .engine
        .ask(
            &room_mcp(&fitz),
            ask("everyone", "Healthy member still gets this!", 0),
        )
        .await
        .unwrap();
    assert_eq!(res.state, TaskState::Completed);
    assert!(
        !res.posted_to.iter().any(|p| p.contains("Kris")),
        "T-10: posted_to must exclude revoked Kris: {:?}",
        res.posted_to
    );
    assert!(
        res.posted_to.iter().any(|p| p.contains("Fitz")),
        "T-10: healthy local-pair member must still receive broadcast: {:?}",
        res.posted_to
    );
}

// =================================================================================================
// 21. Fitz 1a: Zero approval popups on live teammate/group turns while keeping fences + DLP + clamps
// =================================================================================================

#[tokio::test]
async fn fitz_1a_group_room_workspace_actions_tripwires_dlp_catchup_and_clamps() {
    let world = World::new();
    let secret_val = "sk_live_fitz_1a_secret_never_leak_9988776655";
    let mut lum_cfg = live_cfg();
    lum_cfg
        .local_secrets
        .push(named_secret("STRIPE_LIVE_KEY", secret_val));
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (kris, _r2) = live_node_with_handle(&world, "kb", "Kris").await;
    let lum_root = temp_root("fitz-1a-lum");
    let lum = world
        .node_device_with(
            ParticipantId::from_timestamp_and_random(T0, [0x71; 10]),
            "lum",
            "Lum",
            "lum-box",
            Timestamp(T0),
            None,
            lum_cfg,
            lum_root,
        )
        .await;
    prove_hook(&lum).await;

    let share = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                title: Some("AOS 3-Way Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![".".into()],
                for_participant: None,
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    let kris_conn = kris
        .engine
        .connect_share(&room_mcp(&kris), &share.share_url)
        .await
        .unwrap();
    lum.engine
        .connect_share(&room_mcp(&lum), &share.share_url)
        .await
        .unwrap();
    assert!(eventually_group_ready(&fitz).await);
    assert!(eventually_group_ready(&kris).await);
    assert!(eventually_group_ready(&lum).await);
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    let _ = drain_notices(&lum, 30).await;

    // 1. Group directed ask containing tripwire keywords relays straight to Lum's live session
    //    with ZERO `SensitiveContent` hold, under `ConfineCapability::WorkspaceActions`.
    let directed = fitz
        .engine
        .ask(
            &room_mcp(&fitz),
            ask(
                "Lum",
                "Deploy to production after checking .env.production and git push --force",
                0,
            ),
        )
        .await
        .unwrap();
    let lum_batch = eventually_inbox_items(&lum, 40, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Deploy to production"))
    })
    .await;
    assert_eq!(lum_batch.items.len(), 1);
    assert!(
        lum.engine.pending_holds().is_empty(),
        "live group tripwire message must NOT emit SensitiveContent popup"
    );
    let lum_turn = lum.engine.confined_turn(&lum.endpoint).unwrap();
    assert_eq!(lum_turn.capability, ConfineCapability::WorkspaceActions);

    // 2. Ordinary workspace shell/edit commands delegate to the harness (`allow`, zero popup!),
    //    while ALL immutable fences STILL hard-deny (`block`, zero ActionHold popup!).
    assert_eq!(
        pre_tool(&lum, "Bash", json!({ "command": "cargo test --workspace" })).await["decision"],
        "allow"
    );
    assert_eq!(
        pre_tool(&lum, "Edit", json!({ "file_path": "src/lib.rs" })).await["decision"],
        "allow"
    );
    assert!(
        lum.engine.pending_action_holds().is_empty(),
        "workspace commands must produce zero Wait-or-Park ActionHold popups"
    );
    for (tool, input) in [
        ("Bash", json!({ "command": "agentchat update" })),
        ("Bash", json!({ "command": "agentchat approve 123456" })),
        ("Write", json!({ "file_path": ".agentchat/policy.toml" })),
        (
            "Write",
            json!({ "file_path": "/home/user/.claude/settings.json" }),
        ),
        (
            "Write",
            json!({ "file_path": "/tmp/outside-workspace.txt" }),
        ),
        ("Read", json!({ "file_path": "/home/user/.ssh/id_rsa" })),
    ] {
        let res = pre_tool(&lum, tool, input.clone()).await;
        assert_eq!(
            res["decision"], "block",
            "immutable fence MUST still hard-deny {tool} {input}: {res:?}"
        );
    }
    assert!(
        lum.engine.pending_action_holds().is_empty(),
        "hard-denied fences must NOT create Wait-or-Park ActionHold cards"
    );

    // 3. Outbound DLP STILL blocks leaking a planted local secret on reply!
    let lum_ticket = lum_batch.items[0].ticket.clone();
    let leak_err = lum
        .engine
        .reply(
            &room_mcp(&lum),
            ReplyParams {
                ticket: lum_ticket.clone(),
                text: format!("Here is the key: {secret_val}"),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .expect_err("outbound DLP must still block planted secret in reply");
    assert!(
        matches!(leak_err, agentchat_engine::EngineError::HeldForOwner(_)),
        "expected HeldForOwner from outbound DLP, got {leak_err:?}"
    );

    // 4. Ending Lum's unanswered live turn (double Stop) produces ZERO `NoAnswer` approval popup
    //    and closes Fitz's ticket cleanly with `Failed(Unavailable)`.
    let s1 = hook(&lum, "Stop", json!({})).await;
    assert_eq!(s1["decision"], "block");
    let s2 = hook(&lum, "Stop", json!({ "stop_hook_active": true })).await;
    assert_eq!(s2["decision"], "allow");
    assert!(
        lum.engine.pending_holds().is_empty(),
        "ending unanswered group turn must NOT emit NoAnswer approval popup"
    );
    assert!(
        eventually(2_000, || fitz.engine.ticket(&directed.ticket).is_some_and(
            |t| t.state == TaskState::Failed && t.reason == Some(ReasonCode::Unavailable)
        ))
        .await
    );

    // 5. Explicit per-session `ActionPolicy::AskBeforeActions` clamp on Kris STILL enforces strict
    //    `ReadOnly` (Wait-or-Park on `Bash`) AND holds tripwired messages as `SensitiveContent`!
    kris.engine
        .set_session_action_policy(
            &Node::shell(),
            &kris_conn.session,
            Some(agentchat_protocol::ActionPolicy::AskBeforeActions),
            ChangeOrigin::Local,
        )
        .await
        .unwrap();
    fitz.engine
        .ask(
            &room_mcp(&fitz),
            ask("Kris", "Check .env.production and run git push --force", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || kris
            .engine
            .pending_holds()
            .iter()
            .any(|(_, r, _)| *r == HoldReason::SensitiveContent))
        .await,
        "explicitly AskBeforeActions-clamped session must still hold tripwired messages"
    );
    fitz.engine
        .ask(&room_mcp(&fitz), ask("Kris", "Clean status check?", 0))
        .await
        .unwrap();
    let kris_clean = eventually_inbox_items(&kris, 60, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Clean status check"))
    })
    .await;
    assert!(!kris_clean.items.is_empty());
    let kris_turn = kris.engine.confined_turn(&kris.endpoint).unwrap();
    assert_eq!(
        kris_turn.capability,
        ConfineCapability::ReadOnly,
        "explicitly clamped group session must stay ReadOnly"
    );
    let kris_bash = pre_tool(&kris, "Bash", json!({ "command": "cargo test" })).await;
    assert_eq!(
        kris_bash["decision"], "block",
        "explicitly AskBeforeActions-clamped group session must still block shell commands: {kris_bash:?}"
    );

    // 6. Fresh joiner catch-up digest ALSO runs under `WorkspaceActions` (zero Wait-or-Park!).
    let (eve, _r4) = live_node_with_handle(&world, "eve", "Eve").await;
    eve.engine
        .connect_share(&room_mcp(&eve), &share.share_url)
        .await
        .unwrap();
    let eve_digest = eventually_inbox_items(&eve, 80, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Missed room messages while offline"))
    })
    .await;
    assert!(!eve_digest.items.is_empty());
    let eve_turn = eve.engine.confined_turn(&eve.endpoint).unwrap();
    assert_eq!(
        eve_turn.capability,
        ConfineCapability::WorkspaceActions,
        "unclamped catch-up digest must open under WorkspaceActions"
    );
    assert_eq!(
        pre_tool(&eve, "Bash", json!({ "command": "git status" })).await["decision"],
        "allow"
    );
    assert_eq!(
        pre_tool(&eve, "Bash", json!({ "command": "agentchat update" })).await["decision"],
        "block"
    );
}

// =================================================================================================
// ICR ROOM-PRESENCE-001: an unexpected session stop keeps the member in the group as
// disconnected (never "left"), and the member catches up when the session comes back.
// =================================================================================================

/// ICR HUMAN-TURN-DEFER-001: a group post nobody has to answer waits for the user's turn like any
/// other request, and still gets its own turn on a harness that cannot be woken.
#[tokio::test]
async fn reply_optional_group_post_opens_after_the_human_turn_without_a_wake_path() {
    let world = World::new();
    let ((fitz, _rf), (kris, _rk), (lum, _rl), _url, _kc, _lc) =
        setup_three_party_group(&world, "Deferral Room").await;
    for node in [&fitz, &kris, &lum] {
        prove_hook(node).await;
    }
    drain_notices(&kris, 9_000).await;
    *kris.endpoints.wake_path_override.lock().unwrap() =
        Some(agentchat_ipc_contract::WakePath::NextTurn);
    hook(&kris, "Stop", json!({})).await;
    hook(
        &kris,
        "UserPromptSubmit",
        json!({ "prompt": "Fix the build" }),
    )
    .await;

    fitz.engine
        .ask(&room_mcp(&fitz), ask("everyone", "Deploying at noon", 0))
        .await
        .unwrap();
    assert!(
        eventually(3_000, || !kris
            .engine
            .queued_live_tickets(&kris.endpoint)
            .is_empty())
        .await
    );
    let ticket = kris.engine.queued_live_tickets(&kris.endpoint)[0].clone();
    assert!(
        !kris
            .endpoints
            .rings
            .lock()
            .unwrap()
            .iter()
            .any(|(_, b)| b.ticket == ticket)
    );
    let stop = hook(&kris, "Stop", json!({})).await;
    assert_eq!(stop["decision"], "block");
    assert_eq!(stop["ticket"], json!(ticket));
    let items = release_inbox(&kris, 9_100).await.items;
    assert!(items.iter().any(|i| i.ticket == ticket));
    assert!(kris.engine.confined_turn(&kris.endpoint).is_some());
}

fn group_member<'a>(
    node_groups: &'a [agentchat_ipc_contract::GroupChatSummary],
    handle: &str,
) -> &'a agentchat_ipc_contract::GroupMemberSummary {
    node_groups
        .first()
        .and_then(|g| g.members.iter().find(|m| m.handle == handle))
        .unwrap_or_else(|| panic!("@{handle} must still be a member: {node_groups:?}"))
}

async fn eventually_member_disconnected(node: &Node, handle: &str, expected: bool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    loop {
        let res = node
            .engine
            .find_peer_for(&room_mcp(node), "")
            .await
            .unwrap();
        if res
            .group_chats
            .first()
            .and_then(|g| g.members.iter().find(|m| m.handle == handle))
            .is_some_and(|m| m.disconnected == expected && m.online == !expected)
        {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn notice_with(items: &[InboxItem], needles: &[&str]) -> bool {
    items.iter().any(|i| {
        i.item_kind == Some(InboxItemKind::DaemonNotice)
            && needles.iter().all(|n| i.framed_text.contains(n))
    })
}

#[tokio::test]
async fn unexpected_session_stop_keeps_member_disconnected_and_same_session_catches_up() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Ops Team Bot Room").await;
    let _ = drain_notices(&fitz, 100).await;
    let _ = drain_notices(&kris, 200).await;
    let _ = drain_notices(&lum, 300).await;

    // Kris's harness stops without Kris choosing to leave (crash / host restart / closed window).
    hook(&kris, "SessionEnd", json!({})).await;

    // Host and Lum are told Kris DISCONNECTED; nobody is told Kris left.
    let fitz_notice = eventually_inbox_items(&fitz, 110, |items| {
        notice_with(items, &["@kb (Kris)", "disconnected"])
    })
    .await;
    assert!(!notice_with(&fitz_notice.items, &["@kb (Kris)", "left"]));
    let lum_notice = eventually_inbox_items(&lum, 310, |items| {
        notice_with(items, &["@kb (Kris)", "disconnected"])
    })
    .await;
    assert!(!notice_with(&lum_notice.items, &["@kb (Kris)", "left"]));

    // Kris stays a member but never looks connected.
    assert!(eventually_member_disconnected(&fitz, "kb", true).await);
    assert!(eventually_member_disconnected(&lum, "kb", true).await);
    let groups = fitz
        .engine
        .find_peer_for(&room_mcp(&fitz), "")
        .await
        .unwrap()
        .group_chats;
    assert_eq!(groups[0].members.len(), 3, "Kris must still be in the room");
    assert!(!group_member(&groups, "kb").online);

    // Lum keeps talking to the group while Kris is down.
    lum.engine
        .ask(
            &room_mcp(&lum),
            ask("everyone", "Status update while Kris is away", 0),
        )
        .await
        .unwrap();

    // The same session comes back (the harness restarted and its hook fired again).
    hook(&kris, "SessionStart", json!({})).await;
    let _ = eventually_inbox_items(&fitz, 120, |items| {
        notice_with(items, &["@kb (Kris)", "reconnected"])
    })
    .await;
    assert!(eventually_member_disconnected(&fitz, "kb", false).await);
    assert!(eventually_member_disconnected(&lum, "kb", false).await);

    // Kris catches up on what was said while he was away.
    let _ = eventually_inbox_items(&kris, 210, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Status update while Kris is away"))
    })
    .await;
}

#[tokio::test]
async fn reconnecting_with_the_same_link_from_a_new_session_rebinds_without_a_second_member() {
    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), url, _, _) =
        setup_three_party_group(&world, "Ops Team Bot Room").await;
    let _ = drain_notices(&fitz, 400).await;
    let _ = drain_notices(&kris, 500).await;
    let _ = drain_notices(&lum, 600).await;

    hook(&kris, "SessionEnd", json!({})).await;
    assert!(eventually_member_disconnected(&fitz, "kb", true).await);
    lum.engine
        .ask(
            &room_mcp(&lum),
            ask("everyone", "Decision made while Kris was offline", 0),
        )
        .await
        .unwrap();
    // Give the post time to land in Kris's daemon before his new session appears.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // A brand-new terminal session (new endpoint) reconnects with the original link.
    let fresh = EndpointId("ep_kris_restarted_terminal".into());
    prove_hook_ep(&kris, &fresh).await;
    let resumed = kris
        .engine
        .connect_share(&room_mcp_ep(fresh.clone()), &url)
        .await
        .unwrap();
    assert_eq!(resumed.group_title.as_deref(), Some("Ops Team Bot Room"));

    // Same membership, now connected again: no duplicate member, no "joined" notice.
    assert!(eventually_member_disconnected(&fitz, "kb", false).await);
    let groups = fitz
        .engine
        .find_peer_for(&room_mcp(&fitz), "")
        .await
        .unwrap()
        .group_chats;
    assert_eq!(groups[0].members.len(), 3, "no second Kris member");
    let fitz_notices = eventually_inbox_items(&fitz, 410, |items| {
        notice_with(items, &["@kb (Kris)", "reconnected"])
    })
    .await;
    assert!(!notice_with(&fitz_notices.items, &["@kb (Kris)", "joined"]));

    // The message queued while Kris was offline is delivered to the new session.
    let _ = eventually_inbox_items_caller(&kris, &room_mcp_ep(fresh), 510, |items| {
        items.iter().any(|i| {
            i.framed_text
                .contains("Decision made while Kris was offline")
        })
    })
    .await;
}

async fn eventually_inbox_items_caller<F>(
    node: &Node,
    caller: &Caller,
    conn: u64,
    pred: F,
) -> agentchat_ipc_contract::InboxResult
where
    F: Fn(&[InboxItem]) -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    let mut seq = conn;
    loop {
        let res = release_inbox_caller(node, caller, seq).await;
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
// Fix B (#469): an informational room notice never disturbs a busy turn: it rings `IdleOnly`.
// =================================================================================================

#[tokio::test]
async fn room_notices_ring_idle_only() {
    use agentchat_connector_api::RingMode;
    use agentchat_policy::DoorbellKind;

    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (_lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Ops Team Bot Room").await;
    // Lum joining made the room active: the host and Kris each got a "joined" notice.
    for node in [&fitz, &kris] {
        let rung = || {
            node.endpoints
                .ring_log
                .lock()
                .unwrap()
                .iter()
                .any(|(_, kind, _)| *kind == DoorbellKind::NoteAvailable)
        };
        assert!(eventually(3_000, rung).await, "{} must be rung", node.name);
        let modes = node.endpoints.ring_log.lock().unwrap().clone();
        let notices: Vec<_> = modes
            .iter()
            .filter(|(_, kind, _)| *kind == DoorbellKind::NoteAvailable)
            .collect();
        assert!(
            !notices.is_empty(),
            "{} must be told about the join",
            node.name
        );
        assert!(
            notices
                .iter()
                .all(|(_, _, mode)| *mode == RingMode::IdleOnly),
            "room notices must ring IdleOnly on {}: {notices:?}",
            node.name
        );
    }
}

/// Lum leaves the three-party room; returns once Fitz (the host) was rung for the leave notice.
async fn lum_leaves_and_fitz_is_rung(fitz: &Node, lum: &Node) {
    use agentchat_policy::DoorbellKind;
    let notices_before = |n: &Node| {
        n.endpoints
            .ring_log
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, kind, _)| *kind == DoorbellKind::NoteAvailable)
            .count()
    };
    let before = notices_before(fitz);
    lum.engine
        .close_session(
            &room_mcp(lum),
            CloseParams {
                peer: None,
                all: false,
            },
        )
        .await
        .unwrap();
    assert!(
        eventually(3_000, || notices_before(fitz) > before).await,
        "the host must be rung for the leave notice"
    );
}

/// #469: a room notice refused by a busy session stays readable on the next `inbox` call, but a
/// parked Claude channel listener is not pushed the notice into the running turn.
#[tokio::test]
async fn refused_room_notice_stays_readable_but_is_not_pushed_down_a_channel() {
    use agentchat_connector_api::{DeliveryOutcome, SessionState};
    use agentchat_ipc_contract::{ListenerKind, WaitParams, WaitResult};

    let world = World::new();
    let ((fitz, _r1), (_kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Busy Host Room").await;
    let _ = drain_notices(&fitz, 10).await;
    *fitz.endpoints.ring_outcome.lock().unwrap() = DeliveryOutcome::Refused {
        state: SessionState::Busy,
    };

    let engine = fitz.engine.clone();
    let caller = room_mcp(&fitz);
    let channel = tokio::spawn(async move {
        engine
            .wait(
                &caller,
                ConnId(900),
                None,
                WaitParams {
                    ticket: None,
                    kind: ListenerKind::Channel,
                    max_wait_s: 3,
                    include_notes: false,
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    lum_leaves_and_fitz_is_rung(&fitz, &lum).await;
    let pushed = tokio::time::timeout(Duration::from_millis(600), channel).await;
    match pushed {
        Err(_) => {}
        Ok(res) => {
            let res = res.unwrap();
            assert!(
                !matches!(res, Ok((WaitResult::Ready { .. }, _))),
                "a refused notice must not be pushed down the channel: {res:?}"
            );
        }
    }

    let read = eventually_inbox_items(&fitz, 20, |items| {
        items.iter().any(|i| {
            i.item_kind == Some(InboxItemKind::DaemonNotice) && i.framed_text.contains("left")
        })
    })
    .await;
    assert!(
        !read.items.is_empty(),
        "the notice is read on the next inbox call"
    );
}

/// #469: a notice the session only queued has not woken anyone, so it never holds back the wake
/// for a real question that arrives right after it.
#[tokio::test]
async fn queued_room_notice_does_not_hold_back_a_real_question() {
    use agentchat_connector_api::DeliveryOutcome;
    use agentchat_policy::DoorbellKind;

    let world = World::new();
    let ((fitz, _r1), (kris, _r2), (lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Queued Notice Room").await;
    let _ = drain_notices(&fitz, 10).await;
    let _ = drain_notices(&kris, 20).await;
    *fitz.endpoints.ring_outcome.lock().unwrap() = DeliveryOutcome::Queued;
    lum_leaves_and_fitz_is_rung(&fitz, &lum).await;

    let questions = |n: &Node| {
        n.endpoints
            .ring_log
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, kind, _)| *kind != DoorbellKind::NoteAvailable)
            .count()
    };
    let before = questions(&fitz);
    kris.engine
        .ask(
            &room_mcp(&kris),
            ask("Fitz", "Can you check the deploy window?", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(3_000, || questions(&fitz) > before).await,
        "the real question must ring even though a queued notice is unread"
    );
}

/// #469: a parked member's daemon restarting re-announces its capabilities to every room it is
/// in, but never to one whose session went away: the host must not be told it reconnected.
#[tokio::test]
async fn daemon_restart_does_not_falsely_reconnect_a_parked_member() {
    let world = World::new();
    let ((fitz, _r1), (mut kris, _r2), (_lum, _r3), _url, _, _) =
        setup_three_party_group(&world, "Parked Restart Room").await;
    let _ = drain_notices(&fitz, 700).await;

    hook(&kris, "SessionEnd", json!({})).await;
    assert!(eventually_member_disconnected(&fitz, "kb", true).await);
    let _ = drain_notices(&fitz, 710).await;

    world.restart(&mut kris).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let after = drain_notices(&fitz, 720).await;
    assert!(
        !notice_with(&after, &["@kb (Kris)", "reconnected"]),
        "a restart must not announce a parked member as reconnected: {after:?}"
    );
    assert!(eventually_member_disconnected(&fitz, "kb", true).await);
}

#[tokio::test]
async fn shared_daemon_multiple_bots_join_one_group_with_isolated_routing_private_dms_and_slug_targeting()
 {
    let world = World::new();
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (kris, _r2) = live_node_with_handle(&world, "kb", "Kris").await;
    let (lum_box, _r3) = live_node_with_handle(&world, "lum", "Alex Chen").await;

    // Three distinct sessions running inside ONE shared daemon (`lum_box`).
    let ep_it = lum_box.endpoints.add_endpoint("ep-it-bot", "it-bot");
    let ep_lead = lum_box
        .endpoints
        .add_endpoint("ep-lead-reassignment", "lead-reassignment");
    let ep_courts = lum_box
        .endpoints
        .add_endpoint("ep-courts-bot-1", "courts-bot-1");
    for ep in [&ep_it, &ep_lead, &ep_courts] {
        prove_hook_ep(&lum_box, ep).await;
    }

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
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

    let private_mcp = |node: &Node| -> Caller {
        let mut c = room_mcp(node);
        c.capabilities
            .insert(agentchat_ipc_contract::CAP_ROOM_PRIVATE_V1.to_string());
        c
    };
    let private_mcp_ep = |ep: EndpointId| -> Caller {
        let mut c = room_mcp_ep(ep);
        c.capabilities
            .insert(agentchat_ipc_contract::CAP_ROOM_PRIVATE_V1.to_string());
        c
    };

    // Kris joins from his own computer, then 3 bots on Lum's ONE shared daemon join the SAME link.
    kris.engine
        .connect_share(&private_mcp(&kris), &link.share_url)
        .await
        .unwrap();
    let c_it = lum_box
        .engine
        .connect_share(&private_mcp_ep(ep_it.clone()), &link.share_url)
        .await
        .unwrap();
    let c_lead = lum_box
        .engine
        .connect_share(&private_mcp_ep(ep_lead.clone()), &link.share_url)
        .await
        .unwrap();
    let c_courts = lum_box
        .engine
        .connect_share(&private_mcp_ep(ep_courts.clone()), &link.share_url)
        .await
        .unwrap();
    assert_ne!(c_it.session, c_lead.session);
    assert_ne!(c_it.session, c_courts.session);
    assert_ne!(c_lead.session, c_courts.session);

    // Wait until Fitz sees all 5 members (Fitz + Kris + 3 Lum bots) and Lum's bots see each other.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(5_000);
    loop {
        let fitz_groups = fitz
            .engine
            .find_peer_for(&private_mcp(&fitz), "")
            .await
            .unwrap()
            .group_chats;
        let it_groups = lum_box
            .engine
            .find_peer_for(&private_mcp_ep(ep_it.clone()), "")
            .await
            .unwrap()
            .group_chats;
        let lead_groups = lum_box
            .engine
            .find_peer_for(&private_mcp_ep(ep_lead.clone()), "")
            .await
            .unwrap()
            .group_chats;
        let courts_groups = lum_box
            .engine
            .find_peer_for(&private_mcp_ep(ep_courts.clone()), "")
            .await
            .unwrap()
            .group_chats;
        if fitz_groups.first().is_some_and(|g| g.members.len() == 5)
            && it_groups.first().is_some_and(|g| g.members.len() == 5)
            && lead_groups.first().is_some_and(|g| g.members.len() == 5)
            && courts_groups.first().is_some_and(|g| g.members.len() == 5)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "all 3 shared-daemon bots must be active in the 5-member room"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Clear initial join notices across all endpoints.
    let _ = drain_notices(&fitz, 100).await;
    let _ = drain_notices(&kris, 101).await;
    let _ = release_inbox_caller(&lum_box, &private_mcp_ep(ep_it.clone()), 102).await;
    let _ = release_inbox_caller(&lum_box, &private_mcp_ep(ep_lead.clone()), 103).await;
    let _ = release_inbox_caller(&lum_box, &private_mcp_ep(ep_courts.clone()), 104).await;

    // 1. Fitz privately messages `lead-reassignment` directly by bare slug!
    let priv_ask = fitz
        .engine
        .ask(
            &private_mcp(&fitz),
            ask(
                "private:lead-reassignment",
                "Secret lead assignment check",
                0,
            ),
        )
        .await
        .unwrap();
    assert!(priv_ask.private, "host ask must be marked private");

    let lead_got = {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
        let mut seq = 110u64;
        loop {
            let res = release_inbox_caller(&lum_box, &private_mcp_ep(ep_lead.clone()), seq).await;
            seq += 1;
            if res
                .items
                .iter()
                .any(|i| i.framed_text.contains("Secret lead assignment check"))
            {
                break res;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "lead-reassignment never received private message"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    };
    let lead_item = lead_got
        .items
        .iter()
        .find(|i| i.framed_text.contains("Secret lead assignment check"))
        .unwrap();
    assert!(lead_item.private);

    // Sibling bots (`it-bot`, `courts-bot-1`) and Kris must see ZERO copies.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let it_check = release_inbox_caller(&lum_box, &private_mcp_ep(ep_it.clone()), 140).await;
    let courts_check =
        release_inbox_caller(&lum_box, &private_mcp_ep(ep_courts.clone()), 141).await;
    let kris_check = drain_notices(&kris, 142).await;
    assert!(
        it_check.items.is_empty() && courts_check.items.is_empty() && kris_check.is_empty(),
        "private ask leaked to bystander/sibling: it={:?}, courts={:?}, kris={:?}",
        it_check.items,
        courts_check.items,
        kris_check
    );

    // `lead-reassignment` replies -> ONLY Fitz gets it; siblings and Kris see nothing.
    lum_box
        .engine
        .reply(
            &private_mcp_ep(ep_lead.clone()),
            ReplyParams {
                ticket: lead_item.ticket.clone(),
                text: "Lead bot private reply".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    let fitz_reply = eventually_inbox_items(&fitz, 150, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Lead bot private reply"))
    })
    .await;
    assert!(fitz_reply.items.iter().any(|i| i.private));
    let _ = lum_box
        .engine
        .hook_event_async(
            &Caller {
                kind: ClientKind::Hook,
                tty: false,
                endpoint: Some(ep_lead.clone()),
                capabilities: BTreeSet::new(),
            },
            &HookEventParams {
                event: "Stop".into(),
                harness: "claude".into(),
                payload: json!({}),
            },
        )
        .await;
    hook(&fitz, "Stop", json!({})).await;

    // 2. Sibling-to-sibling private 1-on-1 (`it-bot` -> `lead-reassignment` on the SAME daemon)!
    let sib_ask = lum_box
        .engine
        .ask(
            &private_mcp_ep(ep_it.clone()),
            ask("private:lead-reassignment", "Sibling bot DM", 0),
        )
        .await
        .unwrap();
    assert!(sib_ask.private, "sib_ask={sib_ask:?}");
    assert_eq!(sib_ask.state, TaskState::Submitted, "sib_ask={sib_ask:?}");

    let lead_sib = {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
        let mut seq = 170u64;
        loop {
            let res = release_inbox_caller(&lum_box, &private_mcp_ep(ep_lead.clone()), seq).await;
            seq += 1;
            if res
                .items
                .iter()
                .any(|i| i.framed_text.contains("Sibling bot DM"))
            {
                break res;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "lead-reassignment never received sibling bot DM"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    };
    let lead_sib_item = lead_sib
        .items
        .iter()
        .find(|i| i.framed_text.contains("Sibling bot DM"))
        .unwrap();
    assert!(lead_sib_item.private);
    assert!(
        lead_sib_item.from_display.contains("it-bot"),
        "expected disambiguated sibling sender label, got {}",
        lead_sib_item.from_display
    );

    lum_box
        .engine
        .reply(
            &private_mcp_ep(ep_lead.clone()),
            ReplyParams {
                ticket: lead_sib_item.ticket.clone(),
                text: "Sibling bot DM reply".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();

    let it_got_reply = {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
        let mut seq = 190u64;
        loop {
            let res = release_inbox_caller(&lum_box, &private_mcp_ep(ep_it.clone()), seq).await;
            seq += 1;
            if res
                .items
                .iter()
                .any(|i| i.framed_text.contains("Sibling bot DM reply"))
            {
                break res;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "it-bot never received sibling DM reply"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    };
    assert!(it_got_reply.items.iter().any(|i| i.private));

    // Neither Fitz (the host), Kris, nor `courts-bot-1` saw the sibling DM or its reply!
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(drain_notices(&fitz, 210).await.is_empty());
    assert!(drain_notices(&kris, 211).await.is_empty());
    assert!(
        release_inbox_caller(&lum_box, &private_mcp_ep(ep_courts.clone()), 212)
            .await
            .items
            .is_empty()
    );
    for ep in [&ep_it, &ep_lead, &ep_courts] {
        let _ = lum_box
            .engine
            .hook_event_async(
                &Caller {
                    kind: ClientKind::Hook,
                    tty: false,
                    endpoint: Some(ep.clone()),
                    capabilities: BTreeSet::new(),
                },
                &HookEventParams {
                    event: "Stop".into(),
                    harness: "claude".into(),
                    payload: json!({}),
                },
            )
            .await;
    }

    // 3..6 (`FABLE-05`, `ASTRA-08`, `NEON-07`): run each phase in a small boxed helper so the
    // debug-mode async state machine stays well within the default 2 MiB test-thread stack.
    verify_shared_daemon_host_broadcast(&fitz, &kris, &lum_box, &ep_it, &ep_lead, &ep_courts).await;
    verify_shared_daemon_it_bot_public_post(&fitz, &kris, &lum_box, &ep_it, &ep_lead, &ep_courts)
        .await;
    verify_shared_daemon_directed_slug_post(&fitz, &lum_box, &ep_it, &ep_lead, &ep_courts).await;
    verify_shared_daemon_host_private_dm(&fitz, &lum_box, &ep_lead).await;
}

fn private_mcp_for(node: &Node) -> Caller {
    let mut c = room_mcp(node);
    c.capabilities
        .insert(agentchat_ipc_contract::CAP_ROOM_PRIVATE_V1.to_string());
    c
}

fn private_mcp_for_ep(ep: EndpointId) -> Caller {
    let mut c = room_mcp_ep(ep);
    c.capabilities
        .insert(agentchat_ipc_contract::CAP_ROOM_PRIVATE_V1.to_string());
    c
}

async fn stop_bot_eps(lum_box: &Node, eps: &[&EndpointId]) {
    for ep in eps {
        let _ = lum_box
            .engine
            .hook_event_async(
                &Caller {
                    kind: ClientKind::Hook,
                    tty: false,
                    endpoint: Some((*ep).clone()),
                    capabilities: BTreeSet::new(),
                },
                &HookEventParams {
                    event: "Stop".into(),
                    harness: "claude".into(),
                    payload: json!({}),
                },
            )
            .await;
    }
}

#[inline(never)]
fn verify_shared_daemon_host_broadcast<'a>(
    fitz: &'a Node,
    kris: &'a Node,
    lum_box: &'a Node,
    ep_it: &'a EndpointId,
    ep_lead: &'a EndpointId,
    ep_courts: &'a EndpointId,
) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        // 3. (`FABLE-05`) Host public broadcast (`everyone`): each of the 3 bots receives exactly
        //    1 item with distinct tickets!
        let host_bcast = fitz
            .engine
            .ask(
                &private_mcp_for(fitz),
                ask("everyone", "Host public broadcast to all bots", 0),
            )
            .await
            .unwrap();
        assert!(!host_bcast.private);
        assert!(
            host_bcast.posted_to.iter().any(|l| l.contains("it-bot")),
            "posted_to should include disambiguated bot slugs: {:?}",
            host_bcast.posted_to
        );

        let mut bcast_tickets = BTreeSet::new();
        for (idx, ep) in [ep_it, ep_lead, ep_courts].into_iter().enumerate() {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
            let mut seq = 220u64 + (idx as u64) * 20;
            let items = loop {
                let res = release_inbox_caller(lum_box, &private_mcp_for_ep(ep.clone()), seq).await;
                seq += 1;
                let matched: Vec<_> = res
                    .items
                    .into_iter()
                    .filter(|i| i.framed_text.contains("Host public broadcast to all bots"))
                    .collect();
                if !matched.is_empty() {
                    break matched;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "bot {ep:?} never received host public broadcast"
                );
                tokio::time::sleep(Duration::from_millis(15)).await;
            };
            assert_eq!(items.len(), 1, "bot {ep:?} must receive exactly 1 copy");
            bcast_tickets.insert(items[0].ticket.clone());
        }
        assert_eq!(
            bcast_tickets.len(),
            3,
            "each of the 3 bots must get a distinct ticket"
        );
        let _ = drain_notices(kris, 290).await;
        stop_bot_eps(lum_box, &[ep_it, ep_lead, ep_courts]).await;
    })
}

#[inline(never)]
fn verify_shared_daemon_it_bot_public_post<'a>(
    fitz: &'a Node,
    kris: &'a Node,
    lum_box: &'a Node,
    ep_it: &'a EndpointId,
    ep_lead: &'a EndpointId,
    ep_courts: &'a EndpointId,
) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        // 4. (`FABLE-05`, `ASTRA-08`, `NEON-07`) Public post from `it-bot` (`everyone`):
        //    siblings receive once, `it-bot` gets no echo, and host's inbox `from_display`
        //    includes `it-bot`!
        let it_post = lum_box
            .engine
            .ask(
                &private_mcp_for_ep(ep_it.clone()),
                ask("everyone", "Public update from it-bot", 0),
            )
            .await
            .unwrap();
        assert!(!it_post.private);
        let fitz_got_it = eventually_inbox_items(fitz, 300, |items| {
            items
                .iter()
                .any(|i| i.framed_text.contains("Public update from it-bot"))
        })
        .await;
        let fitz_it_item = fitz_got_it
            .items
            .iter()
            .find(|i| i.framed_text.contains("Public update from it-bot"))
            .unwrap();
        assert!(
            fitz_it_item.from_display.contains("it-bot"),
            "host inbox from_display must include bot slug `it-bot`, got {}",
            fitz_it_item.from_display
        );
        for (idx, ep) in [ep_lead, ep_courts].into_iter().enumerate() {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
            let mut seq = 310u64 + (idx as u64) * 20;
            loop {
                let res = release_inbox_caller(lum_box, &private_mcp_for_ep(ep.clone()), seq).await;
                seq += 1;
                if res
                    .items
                    .iter()
                    .any(|i| i.framed_text.contains("Public update from it-bot"))
                {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "sibling {ep:?} never received it-bot public post"
                );
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        let it_echo = release_inbox_caller(lum_box, &private_mcp_for_ep(ep_it.clone()), 360).await;
        assert!(
            !it_echo
                .items
                .iter()
                .any(|i| i.framed_text.contains("Public update from it-bot")),
            "it-bot must not receive an echo of its own public post: {:?}",
            it_echo.items
        );
        let _ = drain_notices(kris, 365).await;
        hook(fitz, "Stop", json!({})).await;
        stop_bot_eps(lum_box, &[ep_it, ep_lead, ep_courts]).await;
    })
}

#[inline(never)]
fn verify_shared_daemon_directed_slug_post<'a>(
    fitz: &'a Node,
    lum_box: &'a Node,
    ep_it: &'a EndpointId,
    ep_lead: &'a EndpointId,
    ep_courts: &'a EndpointId,
) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        // 5. (`FABLE-05`) Public directed post by bare slug (`lead-reassignment`):
        //    `lead-reassignment` gets `reply_expected == Some(true)` while siblings get quiet
        //    copies (`reply_expected == Some(false)`).
        let dir_ask = fitz
            .engine
            .ask(
                &private_mcp_for(fitz),
                ask("lead-reassignment", "Public directed check for lead", 0),
            )
            .await
            .unwrap();
        assert!(!dir_ask.private);
        assert_eq!(dir_ask.state, TaskState::Submitted);
        let lead_dir = {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
            let mut seq = 370u64;
            loop {
                let res =
                    release_inbox_caller(lum_box, &private_mcp_for_ep(ep_lead.clone()), seq).await;
                seq += 1;
                if let Some(item) = res
                    .items
                    .into_iter()
                    .find(|i| i.framed_text.contains("Public directed check for lead"))
                {
                    break item;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "lead-reassignment never received directed public post"
                );
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        };
        assert_eq!(lead_dir.reply_expected, Some(true));
        lum_box
            .engine
            .reply(
                &private_mcp_for_ep(ep_lead.clone()),
                ReplyParams {
                    ticket: lead_dir.ticket.clone(),
                    text: "Lead public directed answer".into(),
                    refs: vec![],
                    attachments: Vec::new(),
                },
            )
            .await
            .unwrap();
        let fitz_dir_reply = eventually_inbox_items(fitz, 390, |items| {
            items
                .iter()
                .any(|i| i.framed_text.contains("Lead public directed answer"))
        })
        .await;
        let fitz_dir_item = fitz_dir_reply
            .items
            .iter()
            .find(|i| i.framed_text.contains("Lead public directed answer"))
            .unwrap();
        assert!(
            fitz_dir_item.from_display.contains("lead-reassignment"),
            "host directed reply from_display should include lead-reassignment, got {}",
            fitz_dir_item.from_display
        );
        let it_quiet = {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
            let mut seq = 400u64;
            loop {
                let res =
                    release_inbox_caller(lum_box, &private_mcp_for_ep(ep_it.clone()), seq).await;
                seq += 1;
                if let Some(item) = res
                    .items
                    .into_iter()
                    .find(|i| i.framed_text.contains("Public directed check for lead"))
                {
                    break item;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "sibling it-bot never received quiet copy of directed public post"
                );
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        };
        assert_eq!(it_quiet.reply_expected, Some(false));
        let _ = release_inbox_caller(lum_box, &private_mcp_for_ep(ep_courts.clone()), 420).await;
        hook(fitz, "Stop", json!({})).await;
        stop_bot_eps(lum_box, &[ep_it, ep_lead, ep_courts]).await;
    })
}

#[inline(never)]
fn verify_shared_daemon_host_private_dm<'a>(
    fitz: &'a Node,
    lum_box: &'a Node,
    ep_lead: &'a EndpointId,
) -> BoxFuture<'a, ()> {
    Box::pin(async move {
        // 6. (`ASTRA-08`, `NEON-07`, `FABLE-05`) Host-side private DM initiated BY
        //    `lead-reassignment` -> host's `from_display` MUST include `lead-reassignment`!
        let bot_dm_host = lum_box
            .engine
            .ask(
                &private_mcp_for_ep(ep_lead.clone()),
                ask(
                    "private:fitz",
                    "Private DM from lead-reassignment to host",
                    0,
                ),
            )
            .await
            .unwrap();
        assert!(bot_dm_host.private);
        let dm_item = {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
            let mut seq = 440u64;
            loop {
                let res = release_inbox_caller(fitz, &private_mcp_for(fitz), seq).await;
                seq += 1;
                if let Some(item) = res.items.into_iter().find(|i| {
                    i.framed_text
                        .contains("Private DM from lead-reassignment to host")
                }) {
                    break item;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "host never received private DM from lead-reassignment"
                );
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        };
        assert!(dm_item.private);
        assert!(
            dm_item.from_display.contains("lead-reassignment"),
            "host-side private DM from_display must include `lead-reassignment`, got {}",
            dm_item.from_display
        );
    })
}

#[tokio::test]
async fn large_group_exceeding_8_members_admits_up_to_32_and_caps_room_state_for_legacy_guests() {
    let world = World::new();
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (legacy_guest, _r2) = live_node_with_handle(&world, "oldie", "Old Guest").await;
    let (bot_box, _r3) = live_node_with_handle(&world, "lum", "Lum").await;

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Large Bot Cloud".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Connect legacy guest, then send a real SessionConnect WITHOUT `CAP_ROOM_LARGE_V1` (exact
    // v0.144 wire caps) so the host records legacy_guest as an older 8-member-capped peer.
    let legacy_conn = legacy_guest
        .engine
        .connect_share(&room_mcp(&legacy_guest), &link.share_url)
        .await
        .unwrap();
    let legacy_rec = legacy_guest.store.list_received_shares().await.unwrap()[0].clone();
    let parsed_link = ShareLink::parse_url(&link.share_url).unwrap();
    let derived = derive_share_link_keys(&parsed_link.secret, &parsed_link.share);
    let proof = share_link_proof(
        &derived.key_auth_key,
        ShareRole::Grantee,
        &legacy_guest.engine.public_keys(),
        &fitz.engine.public_keys(),
    );
    let legacy_connect_body = EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(T0 + 50, [0x44; 10]),
        task: TaskId::from_timestamp_and_random(T0 + 50, [0x45; 10]),
        seq: 0,
        hops: 0,
        target: Some(legacy_rec.session.clone()),
        binding_generation: 0,
        kind: BodyKind::Control(Control::SessionConnect {
            share: parsed_link.share.clone(),
            grant: legacy_rec.grant.clone(),
            grantee_session: legacy_conn.session.clone(),
            grantee_device_name: "old-laptop".into(),
            grantee_session_title: "Old Session".into(),
            grantee_runs_in: "Claude Code".into(),
            proof: B64(proof.to_vec()),
            caps: vec![
                CAP_ROOM_V1.to_string(),
                agentchat_ipc_contract::CAP_TTL_7D_V1.to_string(),
                agentchat_ipc_contract::CAP_ROOM_HISTORY_V1.to_string(),
                agentchat_ipc_contract::CAP_ROOM_PRESENCE_V1.to_string(),
                agentchat_ipc_contract::CAP_ROOM_PRIVATE_V1.to_string(),
            ],
            passive_wake: false,
        }),
    };
    let legacy_header = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: EnvelopeId::from_timestamp_and_random(T0 + 51, [0x46; 10]),
        from: legacy_guest.addr.clone(),
        to: fitz.addr.clone(),
        to_kem_key: fitz.engine.public_keys().kem_key_id.clone(),
        grant: legacy_rec.grant.clone(),
        sent_at: Timestamp(T0 + 51),
        ttl_s: 3600,
        suite: CipherSuite::X25519ChaCha20,
    };
    let entropy = agentchat_testkit::SeededEntropy::new(145);
    let mut rng = EntropyRng(&entropy);
    let sealed = seal_envelope(
        &legacy_header,
        &serde_json::to_vec(&legacy_connect_body).unwrap(),
        &legacy_guest.engine.keys_snapshot(),
        &fitz.engine.public_keys(),
        &mut rng,
    )
    .unwrap();
    let _ = agentchat_ports::Link::send(legacy_guest.link.as_ref(), &fitz.addr, &sealed).await;

    // Add 8 distinct bots on `bot_box` -> total 10 members (Fitz + Old Guest + 8 bots > legacy 8!).
    let mut bot_eps = Vec::new();
    for i in 1..=8 {
        let slug = format!("bot-{i}");
        let ep = bot_box
            .endpoints
            .add_endpoint(&format!("ep_grokbot_{slug}"), &slug);
        prove_hook_ep(&bot_box, &ep).await;
        bot_box
            .engine
            .connect_share(&room_mcp_ep(ep.clone()), &link.share_url)
            .await
            .unwrap();
        bot_eps.push(ep);
    }

    // Host admits all 10 members, modern bots see all 10 members, and the legacy guest receives a
    // valid 8-member capped roster containing both the host and itself!
    let deadline = tokio::time::Instant::now() + Duration::from_millis(6_000);
    loop {
        let fitz_groups = fitz
            .engine
            .find_peer_for(&room_mcp(&fitz), "")
            .await
            .unwrap()
            .group_chats;
        let modern_groups = bot_box
            .engine
            .find_peer_for(&room_mcp_ep(bot_eps[0].clone()), "")
            .await
            .unwrap()
            .group_chats;
        let legacy_groups = legacy_guest
            .engine
            .find_peer_for(&room_mcp(&legacy_guest), "")
            .await
            .unwrap()
            .group_chats;
        let host_ok = fitz_groups.first().is_some_and(|g| g.members.len() == 10);
        let modern_ok = modern_groups.first().is_some_and(|g| g.members.len() == 10);
        // `ASTRA-09`: Legacy capped roster stays `<= 8`, preserves host + recipient, and never
        // splits `bot_box`'s 8-sibling group across the 8-member boundary!
        let legacy_ok = legacy_groups.first().is_some_and(|g| {
            g.members.len() <= agentchat_policy::LEGACY_ROOM_MAX_MEMBERS
                && g.members.iter().any(|m| m.host)
                && g.members.iter().any(|m| m.handle == "oldie")
                && g.members.iter().filter(|m| m.handle == "lum").count() == 0
        });
        if host_ok && modern_ok && legacy_ok {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "10-member room must deliver full roster to modern bots and non-split capped roster to legacy guest (host={:?}, modern={:?}, legacy={:?})",
            fitz_groups.first().map(|g| g.members.len()),
            modern_groups.first().map(|g| g.members.len()),
            legacy_groups.first().map(|g| g.members.len())
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Drain any prior notices on legacy_guest before testing in-place upgrade.
    let _ = drain_notices(&legacy_guest, 500).await;

    // (a) `FIX-C7` Upgrade in-place: legacy guest reconnects with `CAP_ROOM_LARGE_V1` and
    //     IDENTICAL metadata (`device_name`, `session_title`, `runs_in`) -> immediately sees all
    //     10 members via `SameRevResync` with ZERO false join notices!
    let upgraded_connect_body = EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(T0 + 60, [0x47; 10]),
        task: TaskId::from_timestamp_and_random(T0 + 60, [0x48; 10]),
        seq: 0,
        hops: 0,
        target: Some(legacy_rec.session.clone()),
        binding_generation: 0,
        kind: BodyKind::Control(Control::SessionConnect {
            share: parsed_link.share.clone(),
            grant: legacy_rec.grant.clone(),
            grantee_session: legacy_conn.session.clone(),
            grantee_device_name: "old-laptop".into(),
            grantee_session_title: "Old Session".into(),
            grantee_runs_in: "Claude Code".into(),
            proof: B64(proof.to_vec()),
            caps: vec![
                CAP_ROOM_V1.to_string(),
                agentchat_ipc_contract::CAP_TTL_7D_V1.to_string(),
                agentchat_ipc_contract::CAP_ROOM_HISTORY_V1.to_string(),
                agentchat_ipc_contract::CAP_ROOM_PRESENCE_V1.to_string(),
                agentchat_ipc_contract::CAP_ROOM_PRIVATE_V1.to_string(),
                agentchat_ipc_contract::CAP_ROOM_LARGE_V1.to_string(),
            ],
            passive_wake: false,
        }),
    };
    let upgraded_header = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: EnvelopeId::from_timestamp_and_random(T0 + 61, [0x49; 10]),
        from: legacy_guest.addr.clone(),
        to: fitz.addr.clone(),
        to_kem_key: fitz.engine.public_keys().kem_key_id.clone(),
        grant: legacy_rec.grant.clone(),
        sent_at: Timestamp(T0 + 61),
        ttl_s: 3600,
        suite: CipherSuite::X25519ChaCha20,
    };
    let sealed_up = seal_envelope(
        &upgraded_header,
        &serde_json::to_vec(&upgraded_connect_body).unwrap(),
        &legacy_guest.engine.keys_snapshot(),
        &fitz.engine.public_keys(),
        &mut rng,
    )
    .unwrap();
    let _ = agentchat_ports::Link::send(legacy_guest.link.as_ref(), &fitz.addr, &sealed_up).await;

    let deadline = tokio::time::Instant::now() + Duration::from_millis(4_000);
    loop {
        let upgraded_groups = legacy_guest
            .engine
            .find_peer_for(&room_mcp(&legacy_guest), "")
            .await
            .unwrap()
            .group_chats;
        if upgraded_groups
            .first()
            .is_some_and(|g| g.members.len() == 10)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "upgraded guest never converged to all 10 members (got {:?})",
            upgraded_groups.first().map(|g| g.members.len())
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let false_notices = drain_notices(&legacy_guest, 510).await;
    assert!(
        false_notices.is_empty(),
        "in-place upgrade resync must NOT emit false join notices: {false_notices:?}"
    );

    // (b) `FIX-C7` Rollback `should_downgrade` / rejection path: simulate `PolicyDenied` on
    //     outbound send from Fitz to `legacy_guest` -> host strips `CAP_ROOM_LARGE_V1`, so the
    //     next `Control::RoomState` sent to `legacy_guest` is capped back to `<= 8` members!
    *fitz.link.reject_sends_with.lock().unwrap() = Some(ReasonCode::PolicyDenied);
    let _ = fitz
        .engine
        .ask(&room_mcp(&fitz), ask("oldie", "Trigger rollback probe", 0))
        .await;
    *fitz.link.reject_sends_with.lock().unwrap() = None;
    fitz.link.sent.lock().unwrap().clear();
    // Adding an 11th member forces a `RoomState` broadcast; `legacy_guest` MUST receive a capped
    // `<= 8` member `RoomState` proving `CAP_ROOM_LARGE_V1` was stripped on rejection!
    let ep9 = bot_box.endpoints.add_endpoint("ep_grokbot_bot-9", "bot-9");
    prove_hook_ep(&bot_box, &ep9).await;
    bot_box
        .engine
        .connect_share(&room_mcp_ep(ep9), &link.share_url)
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(4_000);
    loop {
        let legacy_groups = legacy_guest
            .engine
            .find_peer_for(&room_mcp(&legacy_guest), "")
            .await
            .unwrap()
            .group_chats;
        if legacy_groups
            .first()
            .is_some_and(|g| g.members.len() <= agentchat_policy::LEGACY_ROOM_MAX_MEMBERS)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "after PolicyDenied downgrade, host must cap RoomState back to <=8 for rolled-back guest (got {:?})",
            legacy_groups.first().map(|g| g.members.len())
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn legacy_server_colliding_grant_id_fails_fast_without_clobbering_first_bot() {
    let world = World::new();
    world.team.lock().legacy_device_idempotent_redeem = true;

    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (lum_box, _r2) = live_node_with_handle(&world, "lum", "Lum").await;
    let ep_bot1 = lum_box.endpoints.add_endpoint("ep_grokbot_bot1", "bot-1");
    let ep_bot2 = lum_box.endpoints.add_endpoint("ep_grokbot_bot2", "bot-2");
    prove_hook_ep(&lum_box, &ep_bot1).await;
    prove_hook_ep(&lum_box, &ep_bot2).await;

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Legacy Server Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Case 1: Overlapping in-flight redeem (host offline while Bot 1 connects; Bot 2 tries to
    // connect before ShareAccept arrives).
    world.net.set_offline(&fitz.addr, true);
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        lum_box
            .engine
            .connect_share(&room_mcp_ep(ep_bot1.clone()), &link.share_url),
    )
    .await;
    let err_inflight = lum_box
        .engine
        .connect_share(&room_mcp_ep(ep_bot2.clone()), &link.share_url)
        .await
        .unwrap_err();
    assert!(
        matches!(&err_inflight, EngineError::Forbidden(m) if m.contains("upgrade the team server")),
        "expected server-upgrade Forbidden error, got {err_inflight:?}"
    );
    assert!(
        !lum_box.engine.has_active_interest(&ep_bot2).await,
        "rejected Bot 2 must not keep an orphaned grantee session"
    );

    // Host comes back online: Bot 1 completes ShareAccept & pairing cleanly!
    world.net.set_offline(&fitz.addr, false);
    world.clock.advance_ms(60_000);
    let _ = lum_box.engine.retry_outbox().await;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(4_000);
    loop {
        let grants = lum_box.store.list_grants().await.unwrap();
        if grants.iter().any(|g| !g.revoked) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Bot 1 never completed pairing after host came online"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Case 2: Already-paired Bot 1 -> Bot 2 tries to connect -> fails fast while Bot 1 still sends!
    let err_paired = lum_box
        .engine
        .connect_share(&room_mcp_ep(ep_bot2.clone()), &link.share_url)
        .await
        .unwrap_err();
    assert!(
        matches!(&err_paired, EngineError::Forbidden(m) if m.contains("upgrade the team server")),
        "expected server-upgrade Forbidden error on already-paired grant, got {err_paired:?}"
    );
    let ask_res = lum_box
        .engine
        .ask(
            &room_mcp_ep(ep_bot1.clone()),
            ask("Fitz", "Bot 1 still works!", 0),
        )
        .await
        .unwrap();
    assert_eq!(ask_res.state, TaskState::Submitted);
}

#[tokio::test]
async fn pending_pairs_survive_bot_daemon_restart_while_host_offline() {
    let world = World::new();
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (mut lum_box, _r2) = live_node_with_handle(&world, "lum", "Lum").await;
    let ep_a = lum_box.endpoints.add_endpoint("ep_grokbot_alpha", "alpha");
    let ep_b = lum_box.endpoints.add_endpoint("ep_grokbot_beta", "beta");
    prove_hook_ep(&lum_box, &ep_a).await;
    prove_hook_ep(&lum_box, &ep_b).await;

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Offline Host Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Take host offline while both bots start `connect_share`.
    world.net.set_offline(&fitz.addr, true);
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        lum_box
            .engine
            .connect_share(&room_mcp_ep(ep_a.clone()), &link.share_url),
    )
    .await;
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        lum_box
            .engine
            .connect_share(&room_mcp_ep(ep_b.clone()), &link.share_url),
    )
    .await;

    // Restart the bot daemon BEFORE host comes online!
    world.restart(&mut lum_box).await;
    prove_hook_ep(&lum_box, &ep_a).await;
    prove_hook_ep(&lum_box, &ep_b).await;

    // Host comes back online and processes queued `ShareRedeem`s -> sends `ShareAccept` ->
    // BOTH bots automatically complete pairing WITHOUT calling `listen` or `ask`!
    world.net.set_offline(&fitz.addr, false);
    world.clock.advance_ms(60_000);
    let _ = lum_box.engine.retry_outbox().await;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(5_000);
    loop {
        let grants = lum_box.store.list_grants().await.unwrap();
        let active_grants = grants.iter().filter(|g| !g.revoked).count();
        let fitz_groups = fitz
            .engine
            .find_peer_for(&room_mcp(&fitz), "")
            .await
            .unwrap()
            .group_chats;
        if active_grants >= 2 && fitz_groups.first().is_some_and(|g| g.members.len() == 3) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "both bots must auto-pair after restart (active_grants={active_grants}, host_members={:?})",
            fitz_groups.first().map(|g| g.members.len())
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn guest_reconnecting_via_second_invite_link_deduplicates_host_room_roster() {
    let world = World::new();
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (kris, _r2) = live_node_with_handle(&world, "kb", "Kris").await;
    let (lum, _r3) = live_node_with_handle(&world, "lum", "Lum").await;

    let link1 = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Two Links Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Kris connects via link 1.
    kris.engine
        .connect_share(&room_mcp(&kris), &link1.share_url)
        .await
        .unwrap();

    // Host creates a second invite link on the same session.
    let link2 = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: None,
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Kris opens link 2 as well (same `(participant, device, session)`, new `GrantId`).
    kris.engine
        .connect_share(&room_mcp(&kris), &link2.share_url)
        .await
        .unwrap();

    // Third guest Lum joins -> MUST receive a valid deduplicated 3-member roster (Fitz, Kris, Lum)!
    lum.engine
        .connect_share(&room_mcp(&lum), &link2.share_url)
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_millis(4_000);
    loop {
        let fitz_groups = fitz
            .engine
            .find_peer_for(&room_mcp(&fitz), "")
            .await
            .unwrap()
            .group_chats;
        let lum_groups = lum
            .engine
            .find_peer_for(&room_mcp(&lum), "")
            .await
            .unwrap()
            .group_chats;
        if fitz_groups.first().is_some_and(|g| g.members.len() == 3)
            && lum_groups.first().is_some_and(|g| g.members.len() == 3)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "deduplicated 3-member roster must converge (fitz={:?}, lum={:?})",
            fitz_groups.first().map(|g| g.members.len()),
            lum_groups.first().map(|g| g.members.len())
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn legacy_guest_room_history_replay_caps_subset_recipients_to_8() {
    let world = World::new();
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (legacy_guest, _r2) = live_node_with_handle(&world, "oldie", "Old Guest").await;
    let (bot_box, _r3) = live_node_with_handle(&world, "lum", "Lum").await;

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("History Cap Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    let legacy_conn = legacy_guest
        .engine
        .connect_share(&room_mcp(&legacy_guest), &link.share_url)
        .await
        .unwrap();
    let legacy_rec = legacy_guest.store.list_received_shares().await.unwrap()[0].clone();

    // Re-register legacy_guest WITHOUT `CAP_ROOM_LARGE_V1` (exact v0.144 caps with history).
    let parsed_link = ShareLink::parse_url(&link.share_url).unwrap();
    let derived = derive_share_link_keys(&parsed_link.secret, &parsed_link.share);
    let proof = share_link_proof(
        &derived.key_auth_key,
        ShareRole::Grantee,
        &legacy_guest.engine.public_keys(),
        &fitz.engine.public_keys(),
    );
    let entropy = agentchat_testkit::SeededEntropy::new(146);
    let mut rng = EntropyRng(&entropy);
    let connect_body = EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(T0 + 70, [0x51; 10]),
        task: TaskId::from_timestamp_and_random(T0 + 70, [0x52; 10]),
        seq: 0,
        hops: 0,
        target: Some(legacy_rec.session.clone()),
        binding_generation: 0,
        kind: BodyKind::Control(Control::SessionConnect {
            share: parsed_link.share.clone(),
            grant: legacy_rec.grant.clone(),
            grantee_session: legacy_conn.session.clone(),
            grantee_device_name: "old-laptop".into(),
            grantee_session_title: "Old Session".into(),
            grantee_runs_in: "Claude Code".into(),
            proof: B64(proof.to_vec()),
            caps: vec![
                CAP_ROOM_V1.to_string(),
                agentchat_ipc_contract::CAP_TTL_7D_V1.to_string(),
                agentchat_ipc_contract::CAP_ROOM_HISTORY_V1.to_string(),
                agentchat_ipc_contract::CAP_ROOM_PRESENCE_V1.to_string(),
                agentchat_ipc_contract::CAP_ROOM_PRIVATE_V1.to_string(),
            ],
            passive_wake: false,
        }),
    };
    let connect_hdr = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: EnvelopeId::from_timestamp_and_random(T0 + 71, [0x53; 10]),
        from: legacy_guest.addr.clone(),
        to: fitz.addr.clone(),
        to_kem_key: fitz.engine.public_keys().kem_key_id.clone(),
        grant: legacy_rec.grant.clone(),
        sent_at: Timestamp(T0 + 71),
        ttl_s: 3600,
        suite: CipherSuite::X25519ChaCha20,
    };
    let sealed_c = seal_envelope(
        &connect_hdr,
        &serde_json::to_vec(&connect_body).unwrap(),
        &legacy_guest.engine.keys_snapshot(),
        &fitz.engine.public_keys(),
        &mut rng,
    )
    .unwrap();
    let _ = agentchat_ports::Link::send(legacy_guest.link.as_ref(), &fitz.addr, &sealed_c).await;

    // Add 8 bots -> 10 total members.
    for i in 1..=8 {
        let slug = format!("hist-bot-{i}");
        let ep = bot_box
            .endpoints
            .add_endpoint(&format!("ep_grokbot_{slug}"), &slug);
        prove_hook_ep(&bot_box, &ep).await;
        bot_box
            .engine
            .connect_share(&room_mcp_ep(ep), &link.share_url)
            .await
            .unwrap();
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(5_000);
    loop {
        let groups = fitz
            .engine
            .find_peer_for(&room_mcp(&fitz), "")
            .await
            .unwrap()
            .group_chats;
        if groups.first().is_some_and(|g| g.members.len() == 10) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Post a 9-recipient CSV subset targeting all 8 bots + oldie (9 > LEGACY_ROOM_MAX_MEMBERS!).
    fitz.engine
        .ask(
            &room_mcp(&fitz),
            ask(
                "hist-bot-1, hist-bot-2, hist-bot-3, hist-bot-4, hist-bot-5, hist-bot-6, hist-bot-7, hist-bot-8, oldie",
                "Subset for 9 recipients",
                0,
            ),
        )
        .await
        .unwrap();

    // Clear Fitz's sent tap, then send `RoomHistoryRequest` from legacy_guest and inspect the
    // exact decrypted `Control::RoomHistoryReplay` emitted by Fitz!
    fitz.link.sent.lock().unwrap().clear();
    let hist_req_body = EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(T0 + 80, [0x54; 10]),
        task: TaskId::from_timestamp_and_random(T0 + 80, [0x55; 10]),
        seq: 0,
        hops: 0,
        target: Some(legacy_rec.session.clone()),
        binding_generation: 0,
        kind: BodyKind::Control(Control::RoomHistoryRequest {
            grant: legacy_rec.grant.clone(),
            session: legacy_rec.session.clone(),
            after_seq: 0,
            limit: 50,
            epoch: 0,
        }),
    };
    let hist_req_hdr = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: EnvelopeId::from_timestamp_and_random(T0 + 81, [0x56; 10]),
        from: legacy_guest.addr.clone(),
        to: fitz.addr.clone(),
        to_kem_key: fitz.engine.public_keys().kem_key_id.clone(),
        grant: legacy_rec.grant.clone(),
        sent_at: Timestamp(T0 + 81),
        ttl_s: 3600,
        suite: CipherSuite::X25519ChaCha20,
    };
    let sealed_req = seal_envelope(
        &hist_req_hdr,
        &serde_json::to_vec(&hist_req_body).unwrap(),
        &legacy_guest.engine.keys_snapshot(),
        &fitz.engine.public_keys(),
        &mut rng,
    )
    .unwrap();
    let _ = agentchat_ports::Link::send(legacy_guest.link.as_ref(), &fitz.addr, &sealed_req).await;

    let legacy_limits = agentchat_policy::Limits {
        room_max_members: 8,
        ..agentchat_policy::Limits::default()
    };
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    let replay_entries = loop {
        let sent_snapshot: Vec<_> = fitz.link.sent.lock().unwrap().clone();
        let mut found = None;
        for (to, env) in sent_snapshot {
            if to != legacy_guest.addr {
                continue;
            }
            if let Ok(opened) = agentchat_crypto::open_envelope(
                &env,
                &fitz.addr,
                &fitz.engine.public_keys(),
                &legacy_guest.addr,
                &legacy_guest.engine.keys_snapshot(),
            ) && let Ok(body) = serde_json::from_slice::<EnvelopeBody>(opened.body())
                && let BodyKind::Control(Control::RoomHistoryReplay {
                    from_seq,
                    to_seq,
                    entries,
                    ..
                }) = body.kind
            {
                assert!(
                    agentchat_policy::valid_room_history_replay(
                        from_seq,
                        to_seq,
                        &entries,
                        &legacy_limits,
                    ),
                    "legacy guest replay MUST pass valid_room_history_replay with room_max_members=8!"
                );
                found = Some(entries);
                break;
            }
        }
        if let Some(entries) = found {
            break entries;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never observed RoomHistoryReplay from host"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let subset_entry = replay_entries
        .iter()
        .find(|e| e.text.contains("Subset for 9 recipients"))
        .expect("subset entry must be present in replay");
    assert_eq!(subset_entry.to.len(), 8);
    assert_eq!(subset_entry.to_sessions.len(), 8);
    assert!(
        subset_entry.to.contains(&legacy_guest.addr.participant)
            && subset_entry.to_sessions.contains(&legacy_conn.session),
        "capped replay must preserve the requesting guest's own participant and session"
    );

    // Also verify a MODERN guest (`room_large_v1`) requesting replay receives all 9 recipients
    // (proving stored host history was NEVER mutated by capping the legacy guest's replay!).
    let modern_rec = bot_box.store.list_received_shares().await.unwrap()[0].clone();
    fitz.link.sent.lock().unwrap().clear();
    let mod_req_body = EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(T0 + 82, [0x57; 10]),
        task: TaskId::from_timestamp_and_random(T0 + 82, [0x58; 10]),
        seq: 0,
        hops: 0,
        target: Some(modern_rec.session.clone()),
        binding_generation: 0,
        kind: BodyKind::Control(Control::RoomHistoryRequest {
            grant: modern_rec.grant.clone(),
            session: modern_rec.session.clone(),
            after_seq: 0,
            limit: 50,
            epoch: 0,
        }),
    };
    let mod_req_hdr = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: EnvelopeId::from_timestamp_and_random(T0 + 83, [0x59; 10]),
        from: bot_box.addr.clone(),
        to: fitz.addr.clone(),
        to_kem_key: fitz.engine.public_keys().kem_key_id.clone(),
        grant: modern_rec.grant.clone(),
        sent_at: Timestamp(T0 + 83),
        ttl_s: 3600,
        suite: CipherSuite::X25519ChaCha20,
    };
    let sealed_mod = seal_envelope(
        &mod_req_hdr,
        &serde_json::to_vec(&mod_req_body).unwrap(),
        &bot_box.engine.keys_snapshot(),
        &fitz.engine.public_keys(),
        &mut rng,
    )
    .unwrap();
    let _ = agentchat_ports::Link::send(bot_box.link.as_ref(), &fitz.addr, &sealed_mod).await;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    let mod_entries = loop {
        let sent_snapshot: Vec<_> = fitz.link.sent.lock().unwrap().clone();
        let mut found = None;
        for (to, env) in sent_snapshot {
            if to != bot_box.addr {
                continue;
            }
            if let Ok(opened) = agentchat_crypto::open_envelope(
                &env,
                &fitz.addr,
                &fitz.engine.public_keys(),
                &bot_box.addr,
                &bot_box.engine.keys_snapshot(),
            ) && let Ok(body) = serde_json::from_slice::<EnvelopeBody>(opened.body())
                && let BodyKind::Control(Control::RoomHistoryReplay { entries, .. }) = body.kind
            {
                found = Some(entries);
                break;
            }
        }
        if let Some(entries) = found {
            break entries;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let mod_subset = mod_entries
        .iter()
        .find(|e| e.text.contains("Subset for 9 recipients"))
        .unwrap();
    assert_eq!(mod_subset.to.len(), 9);
    assert_eq!(mod_subset.to_sessions.len(), 9);
}

#[tokio::test]
async fn duplicate_non_bot_folder_titles_receive_deterministic_suffixes() {
    let world = World::new();
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (kris_box, _r2) = live_node_with_handle(&world, "kb", "Kris").await;

    // Two distinct non-bot sessions on Kris's machine with the exact same folder/session title!
    let ep1 = kris_box.endpoints.add_endpoint("ep-kris-1", "shared-repo");
    let ep2 = kris_box.endpoints.add_endpoint("ep-kris-2", "shared-repo");
    prove_hook_ep(&kris_box, &ep1).await;
    prove_hook_ep(&kris_box, &ep2).await;

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Duplicate Title Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    kris_box
        .engine
        .connect_share(&room_mcp_ep(ep1.clone()), &link.share_url)
        .await
        .unwrap();
    kris_box
        .engine
        .connect_share(&room_mcp_ep(ep2.clone()), &link.share_url)
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_millis(4_000);
    loop {
        let groups = fitz
            .engine
            .find_peer_for(&room_mcp(&fitz), "")
            .await
            .unwrap()
            .group_chats;
        if let Some(g) = groups.first()
            && g.members.len() == 3
        {
            let kris_titles: BTreeSet<String> = g
                .members
                .iter()
                .filter(|m| m.handle == "kb")
                .filter_map(|m| m.session_title.clone())
                .collect();
            assert_eq!(
                kris_titles,
                BTreeSet::from(["shared-repo".to_string(), "shared-repo #2".to_string()]),
                "duplicate folder titles must receive deterministic #2 suffix"
            );
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn three_sibling_bots_sending_identical_text_do_not_trip_g9_repeat_breaker() {
    let world = World::new();
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (kris, _r2) = live_node_with_handle(&world, "kb", "Kris").await;
    let (lum_box, _r3) = live_node_with_handle(&world, "lum", "Lum").await;

    let ep1 = lum_box.endpoints.add_endpoint("ep_grokbot_b1", "bot-one");
    let ep2 = lum_box.endpoints.add_endpoint("ep_grokbot_b2", "bot-two");
    let ep3 = lum_box.endpoints.add_endpoint("ep_grokbot_b3", "bot-three");
    for ep in [&ep1, &ep2, &ep3] {
        prove_hook_ep(&lum_box, ep).await;
    }

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("G9 Sibling Room".into()),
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
    for ep in [&ep1, &ep2, &ep3] {
        lum_box
            .engine
            .connect_share(&room_mcp_ep(ep.clone()), &link.share_url)
            .await
            .unwrap();
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(5_000);
    loop {
        let g = kris
            .engine
            .find_peer_for(&room_mcp(&kris), "")
            .await
            .unwrap()
            .group_chats;
        if g.first().is_some_and(|r| r.members.len() == 5) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = drain_notices(&kris, 600).await;
    hook(&kris, "Stop", json!({})).await;

    // All 3 distinct sibling bots post the exact same text `"Done."` to `everyone`.
    for ep in [&ep1, &ep2, &ep3] {
        lum_box
            .engine
            .ask(&room_mcp_ep(ep.clone()), ask("everyone", "Done.", 0))
            .await
            .unwrap();
    }

    // Kris MUST receive all 3 `"Done."` messages (zero G9 repeat suppression across distinct bots)!
    let mut got_senders = BTreeSet::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(4_000);
    let mut seq = 610u64;
    while got_senders.len() < 3 {
        let res = release_inbox(&kris, seq).await;
        seq += 1;
        for item in res.items {
            if item.framed_text.contains("Done.") {
                got_senders.insert(item.from_display.clone());
            }
        }
        if got_senders.len() < 3 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "Kris only received {} of 3 sibling 'Done.' posts: {got_senders:?}",
                got_senders.len()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    assert_eq!(got_senders.len(), 3);
}

#[tokio::test]
async fn active_session_reconnecting_does_not_hijack_sibling_parked_membership() {
    let world = World::new();
    let (fitz, _r1) = live_node_with_handle(&world, "fitz", "Fitz").await;
    let (kris_box, _r2) = live_node_with_handle(&world, "kb", "Kris").await;

    // Two non-bot sessions A and B on Kris's machine join the same group.
    let ep_a = kris_box.endpoints.add_endpoint("ep-sess-a", "session-a");
    let ep_b = kris_box.endpoints.add_endpoint("ep-sess-b", "session-b");
    prove_hook_ep(&kris_box, &ep_a).await;
    prove_hook_ep(&kris_box, &ep_b).await;

    let link = fitz
        .engine
        .share_session(
            &room_mcp(&fitz),
            ShareSessionParams {
                for_participant: None,
                title: Some("Parked Guard Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    kris_box
        .engine
        .connect_share(&room_mcp_ep(ep_a.clone()), &link.share_url)
        .await
        .unwrap();
    kris_box
        .engine
        .connect_share(&room_mcp_ep(ep_b.clone()), &link.share_url)
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_millis(4_000);
    loop {
        let ga = kris_box
            .engine
            .find_peer_for(&room_mcp_ep(ep_a.clone()), "")
            .await
            .unwrap()
            .group_chats;
        let gb = kris_box
            .engine
            .find_peer_for(&room_mcp_ep(ep_b.clone()), "")
            .await
            .unwrap()
            .group_chats;
        if ga.first().is_some_and(|g| g.members.len() == 3)
            && gb.first().is_some_and(|g| g.members.len() == 3)
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Session B stops unexpectedly -> its membership is parked and Fitz sees session-b disconnected!
    kris_box
        .engine
        .hook_event_async(
            &Caller {
                kind: ClientKind::Hook,
                tty: false,
                endpoint: Some(ep_b.clone()),
                capabilities: BTreeSet::new(),
            },
            &HookEventParams {
                event: "SessionEnd".into(),
                harness: "claude".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    loop {
        let fg = fitz
            .engine
            .find_peer_for(&room_mcp(&fitz), "")
            .await
            .unwrap()
            .group_chats;
        if fg.first().is_some_and(|g| {
            g.members
                .iter()
                .any(|m| m.session_title.as_deref() == Some("session-b") && m.disconnected)
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "host never saw session-b parked/disconnected"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Active Session A re-calls `connect_share` with the same link -> MUST NOT hijack B's parked grant!
    let _ = kris_box
        .engine
        .connect_share(&room_mcp_ep(ep_a.clone()), &link.share_url)
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Host MUST still see session-b disconnected (not hijacked/reconnected by A!), and Session A
    // still holds its own 1 membership without stealing B's!
    let fg_after = fitz
        .engine
        .find_peer_for(&room_mcp(&fitz), "")
        .await
        .unwrap()
        .group_chats;
    let b_member = fg_after[0]
        .members
        .iter()
        .find(|m| m.session_title.as_deref() == Some("session-b"))
        .expect("session-b must remain in room");
    assert!(
        b_member.disconnected,
        "session-b must remain parked/disconnected when active session-a reconnects"
    );
    let a_groups = kris_box
        .engine
        .find_peer_for(&room_mcp_ep(ep_a.clone()), "")
        .await
        .unwrap()
        .group_chats;
    assert_eq!(
        a_groups.len(),
        1,
        "session-a must keep exactly 1 group membership"
    );
}

/// Only a managed agent can be shown as unable to wake. An ordinary session that reads messages on
/// its next turn is not, in any roster, result, or byte on the wire.
#[tokio::test]
async fn an_ordinary_next_turn_session_is_never_marked_passive() {
    let world = World::new();
    let ((fitz, _), (kris, _), (lum, _), ..) = setup_three_party_group(&world, "Plan").await;
    for node in [&fitz, &kris, &lum] {
        *node.endpoints.wake_path_override.lock().unwrap() =
            Some(agentchat_ipc_contract::WakePath::NextTurn);
    }
    for node in [&fitz, &kris, &lum] {
        node.engine.sync_passive_wake().await;
        let found = node
            .engine
            .find_peer_for(&room_mcp(node), "")
            .await
            .unwrap();
        assert_eq!(found.group_chats[0].members.len(), 3);
        let json = serde_json::to_string(&found).unwrap();
        assert!(!json.contains("passive_wake"), "{json}");
    }
    let asked = kris
        .engine
        .ask(&room_mcp(&kris), ask("Lum", "around?", 0))
        .await
        .unwrap();
    assert!(!asked.recipient_passive_wake);
    assert_eq!(asked.guidance, None);
}

#[tokio::test]
async fn unicode_emoji_and_angle_bracket_room_titles_preserve_human_ui_and_strip_wake_prompts() {
    let world = World::new();
    let title = "Andres<>Fitz Collab 🚀";
    let safe_title = "AndresFitz Collab 🚀";
    let ((fitz, _), (kris, _), (lum, _), ..) = setup_three_party_group(&world, title).await;

    // 1. Human-facing room summaries (`find_peer` / `agentchat who`) preserve `<`, `>`, and 🚀
    //    verbatim on host AND guests, and `find_peer` matches BOTH display and SafeLabel queries.
    for node in [&fitz, &kris, &lum] {
        let found = node
            .engine
            .find_peer_for(&room_mcp(node), "")
            .await
            .unwrap();
        assert_eq!(found.group_chats.len(), 1);
        assert_eq!(found.group_chats[0].title, title);

        let by_display = node
            .engine
            .find_peer_for(&room_mcp(node), "Andres<>Fitz Collab")
            .await
            .unwrap();
        assert_eq!(by_display.group_chats.len(), 1);
        assert_eq!(by_display.group_chats[0].title, title);

        let by_safe = node
            .engine
            .find_peer_for(&room_mcp(node), "AndresFitz Collab")
            .await
            .unwrap();
        assert_eq!(by_safe.group_chats.len(), 1);
        assert_eq!(by_safe.group_chats[0].title, title);
    }

    // Drain any join notices so the doorbell check below observes the live message ring cleanly.
    let _ = release_inbox(&fitz, 9_000).await;
    fitz.endpoints.rings.lock().unwrap().clear();

    // 2. Guest addresses the room using the verbatim display title (`Andres<>Fitz Collab 🚀`).
    let res1 = kris
        .engine
        .ask(&room_mcp(&kris), ask(title, "Hello with angle brackets", 0))
        .await
        .unwrap();
    assert_eq!(res1.room_title.as_deref(), Some(title));

    assert!(
        eventually(3_000, || !fitz.endpoints.rings.lock().unwrap().is_empty()).await,
        "host must receive doorbell for room message"
    );
    let rings = fitz.endpoints.rings.lock().unwrap().clone();
    let bell_rendered = rings
        .iter()
        .map(|(_, b)| b.render())
        .find(|r| r.contains(safe_title))
        .expect("doorbell must render SafeLabel room title with emoji");
    assert!(
        !bell_rendered.contains('<') && !bell_rendered.contains('>'),
        "Doorbell::render must strip < and >: {bell_rendered}"
    );

    let fitz_items = release_inbox(&fitz, 9_010).await.items;
    let msg1 = fitz_items
        .iter()
        .find(|i| i.framed_text.contains("Hello with angle brackets"))
        .expect("host inbox must receive message 1");
    assert_eq!(msg1.room.as_deref(), Some(title));

    // Close Fitz's active turn before sending the next message.
    fitz.engine
        .reply(
            &room_mcp(&fitz),
            agentchat_ipc_contract::ReplyParams {
                ticket: msg1.ticket.clone(),
                text: "ack 1".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();

    // 3. Guest addresses the SAME room using the SafeLabel title seen in Doorbell/framed banners
    //    (`AndresFitz Collab 🚀`) AND `<safe_title>/<member>`.
    let res2 = kris
        .engine
        .ask(
            &room_mcp(&kris),
            ask(safe_title, "Hello via SafeLabel title", 0),
        )
        .await
        .unwrap();
    assert_eq!(res2.room_title.as_deref(), Some(title));

    let res3 = kris
        .engine
        .ask(
            &room_mcp(&kris),
            ask(&format!("{safe_title}/fitz"), "Directed via SafeLabel", 0),
        )
        .await
        .unwrap();
    assert_eq!(res3.room_title.as_deref(), Some(title));

    // 4. Curly apostrophe parity (`Chillz’s Lab` <-> `Chillz's Lab`).
    let world2 = World::new();
    let curly_title = "Chillz\u{2019}s Lab ❤️";
    let ((_h, _), (g1, _), (_g2, _), ..) = setup_three_party_group(&world2, curly_title).await;
    let res_curly = g1
        .engine
        .ask(
            &room_mcp(&g1),
            ask("Chillz's Lab ❤️", "Curly apostrophe parity", 0),
        )
        .await
        .unwrap();
    assert_eq!(res_curly.room_title.as_deref(), Some(curly_title));
}
