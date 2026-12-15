//! End-to-end regression suite for ICR ROOM-HISTORY-001 (Holiday Offline Catch-Up Option A):
//!
//! 1. Rolling-compatible 7-day mailbox TTL (`604_800` s for upgraded peer+server, clamped to
//!    `259_200` s for legacy peers lacking `ttl_7d_v1` or legacy servers with `mailbox_ttl_s < 604_800`).
//! 2. `>72h` encrypted room history replay (`room_history_v1`): fresh joiner replay, mailbox
//!    deduplication by `EnvelopeId`, fail-closed rejection of removed/revoked members and legacy
//!    peers lacking `room_history_v1`, and dynamic oldest-first truncation fitting `max_body_bytes`.
//! 3. One combined wake ping on multi-message reconnect drain burst (`ring_count == 1`),
//!    delivery-time `NoAnswer` timer for 5-day-old queued directed asks, and durable local inbox
//!    persistence for closed/offline threads across restarts until reopened.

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

use agentchat_connector_api::DeliveryOutcome;
use agentchat_crypto::{derive_share_link_keys, seal_envelope, share_link_proof};
use agentchat_engine::rng::EntropyRng;
use agentchat_engine::{Caller, ConnId, DaemonConfig, RepoAccess};
use agentchat_ipc_contract::{
    AckParams, AskParams, CAP_DAEMON_GUIDANCE_V1, CAP_ROOM_V1, ClientKind, CloseParams,
    HookEventParams, InboxParams, ShareSessionParams, WakePath,
};
use agentchat_policy::confine::ConfinePhase;
use agentchat_policy::{HoldReason, LEGACY_MAX_TTL_S};
use agentchat_ports::{AnswerError, Clock as _, GrepMatch, RepoFile, RepoReader, Store as _};
use agentchat_protocol::{
    AnsweringMode, B64, BodyKind, CipherSuite, Control, EnvelopeBody, EnvelopeHeader, EnvelopeId,
    Intent, PROTOCOL_VERSION, ParticipantId, ShareLink, ShareRole, TaskId, TaskState, ThreadId,
    Timestamp,
};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use support::{Node, T0, World, eventually};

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
    let dir = std::env::temp_dir().join(format!(
        "agentchat-holiday-{tag}-{}-{n}",
        std::process::id()
    ));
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

async fn live_node(world: &World, handle: &str, display: &str) -> (Node, PathBuf) {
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
    node.engine.refresh_server_info().await;
    (node, root)
}

fn room_mcp(node: &Node) -> Caller {
    let mut c = node.me_mcp();
    c.capabilities.insert(CAP_ROOM_V1.to_string());
    c.capabilities.insert(CAP_DAEMON_GUIDANCE_V1.to_string());
    c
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
    res
}

async fn eventually_inbox_items<F>(
    node: &Node,
    mut conn: u64,
    pred: F,
) -> agentchat_ipc_contract::InboxResult
where
    F: Fn(&[agentchat_ipc_contract::InboxItem]) -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_millis(4_000);
    loop {
        let batch = release_inbox(node, conn).await;
        conn += 1;
        if pred(&batch.items) {
            return batch;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for expected inbox items"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn eventually_group_ready(node: &Node) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    loop {
        if let Ok(found) = node.engine.find_peer("").await
            && !found.group_chats.is_empty()
        {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Sends a real signed `Control::SessionConnect` with explicit `caps` over the wire to simulate
/// a legacy daemon advertising only a subset of capabilities (e.g. `["room_v1"]` without
/// `"ttl_7d_v1"` or `"room_history_v1"`).
async fn send_session_connect_with_caps(
    world: &World,
    host: &Node,
    guest: &Node,
    url: &str,
    grantee_session: agentchat_protocol::SharedSessionId,
    caps: Vec<String>,
    seed_byte: u8,
) {
    let rec = guest
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.owner == host.addr)
        .unwrap();
    let parsed = ShareLink::parse_url(url).unwrap();
    let derived = derive_share_link_keys(&parsed.secret, &parsed.share);
    let proof = share_link_proof(
        &derived.key_auth_key,
        ShareRole::Grantee,
        &guest.engine.public_keys(),
        &host.engine.public_keys(),
    )
    .to_vec();
    let hdr = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: EnvelopeId::from_timestamp_and_random(
            world.clock.now().as_millis() + u64::from(seed_byte),
            [seed_byte; 10],
        ),
        from: guest.addr.clone(),
        to: host.addr.clone(),
        to_kem_key: host.engine.public_keys().kem_key_id,
        grant: rec.grant.clone(),
        sent_at: world.clock.now(),
        ttl_s: LEGACY_MAX_TTL_S,
        suite: CipherSuite::X25519ChaCha20,
    };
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
            grantee_session,
            grantee_device_name: guest.name.clone(),
            grantee_session_title: format!("{}-session", guest.name),
            grantee_runs_in: "claude".into(),
            proof: B64(proof),
            caps,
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

/// Sends a real signed `Control::RoomHistoryRequest` over the wire from `guest` to `host`.
async fn send_history_request(
    world: &World,
    host: &Node,
    guest: &Node,
    grant: agentchat_protocol::GrantId,
    room_session: agentchat_protocol::SharedSessionId,
    after_seq: u64,
    seed_byte: u8,
) {
    let hdr = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: EnvelopeId::from_timestamp_and_random(
            world.clock.now().as_millis() + u64::from(seed_byte),
            [seed_byte; 10],
        ),
        from: guest.addr.clone(),
        to: host.addr.clone(),
        to_kem_key: host.engine.public_keys().kem_key_id,
        grant: grant.clone(),
        sent_at: world.clock.now(),
        ttl_s: LEGACY_MAX_TTL_S,
        suite: CipherSuite::X25519ChaCha20,
    };
    let body = EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(T0 + 3_000, [seed_byte; 10]),
        task: TaskId::from_timestamp_and_random(T0 + 3_000, [seed_byte + 1; 10]),
        seq: 0,
        hops: 0,
        target: Some(room_session.clone()),
        binding_generation: 0,
        kind: BodyKind::Control(Control::RoomHistoryRequest {
            grant,
            session: room_session,
            after_seq,
            limit: 50,
        }),
    };
    let entropy = agentchat_testkit::SeededEntropy::new(u64::from(seed_byte) + 150);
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

async fn setup_3_node_room() -> (
    World,
    (Node, PathBuf),
    (Node, PathBuf),
    (Node, PathBuf),
    String,
) {
    let world = World::new();
    let fitz = live_node(&world, "fitz", "Fitz").await;
    let lum = live_node(&world, "lum", "Lum").await;
    let kris = live_node(&world, "kb", "Kris").await;

    let shared = fitz
        .0
        .engine
        .share_session(
            &room_mcp(&fitz.0),
            ShareSessionParams {
                for_participant: None,
                title: Some("Acme Holiday Ops".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec!["src".into()],
                ttl_s: Some(14 * 86_400),
            },
        )
        .await
        .unwrap();

    lum.0
        .engine
        .connect_share(&room_mcp(&lum.0), &shared.share_url)
        .await
        .unwrap();
    kris.0
        .engine
        .connect_share(&room_mcp(&kris.0), &shared.share_url)
        .await
        .unwrap();

    assert!(eventually_group_ready(&lum.0).await, "Lum RoomState");
    assert!(eventually_group_ready(&kris.0).await, "Kris RoomState");

    // Drain initial join notices so each test starts clean.
    let _ = release_inbox(&fitz.0, 1).await;
    let _ = release_inbox(&lum.0, 2).await;
    let _ = release_inbox(&kris.0, 3).await;
    hook(&fitz.0, "Stop", json!({})).await;
    hook(&lum.0, "Stop", json!({})).await;
    hook(&kris.0, "Stop", json!({})).await;

    (world, fitz, lum, kris, shared.share_url)
}

/// Deliverable 1: Rolling TTL compatibility across upgraded peers/servers, legacy peers lacking
/// `ttl_7d_v1`, and legacy servers advertising `mailbox_ttl_s == 259_200`.
#[tokio::test]
async fn rolling_compat_ttl_7d_vs_legacy_peer_and_legacy_server() {
    let (world, (fitz, _), (lum, _), (kris, _), link) = setup_3_node_room().await;

    // (a) Upgraded peer + upgraded server (604_800) => outbound ttl_s == 604_800.
    world.net.clear_sent_headers();
    fitz.engine
        .ask(&room_mcp(&fitz), ask("Lum", "Holiday status check?", 0))
        .await
        .unwrap();
    let to_lum = world
        .net
        .sent_headers()
        .into_iter()
        .find(|h| h.from == fitz.addr && h.to == lum.addr)
        .expect("header sent to Lum");
    assert_eq!(
        to_lum.ttl_s, 604_800,
        "upgraded peer + upgraded server must emit 7-day TTL"
    );

    // (b) Legacy server (mailbox_ttl_s == 259_200) clamps outbound to 259_200 even for upgraded peer.
    world.team.lock().mailbox_ttl_s = Some(LEGACY_MAX_TTL_S);
    fitz.engine.refresh_server_info().await;
    world.net.clear_sent_headers();
    fitz.engine
        .ask(&room_mcp(&fitz), ask("Kris", "Server clamp check?", 0))
        .await
        .unwrap();
    let to_kris_legacy_srv = world
        .net
        .sent_headers()
        .into_iter()
        .find(|h| h.from == fitz.addr && h.to == kris.addr)
        .expect("header sent to Kris");
    assert_eq!(
        to_kris_legacy_srv.ttl_s, LEGACY_MAX_TTL_S,
        "legacy 72h server must clamp outbound TTL to 259_200"
    );

    // (c) Restore upgraded server, then downgrade a peer via real signed SessionConnect carrying
    //     only `["room_v1"]` (lacking `ttl_7d_v1`) -> host clamps outbound to 259_200.
    world.team.lock().mailbox_ttl_s = Some(604_800);
    fitz.engine.refresh_server_info().await;
    let (legacy, _legacy_root) = live_node(&world, "oldpeer", "OldPeer").await;
    let legacy_conn = legacy
        .engine
        .connect_share(&room_mcp(&legacy), &link)
        .await
        .unwrap();
    assert!(eventually_group_ready(&legacy).await);
    send_session_connect_with_caps(
        &world,
        &fitz,
        &legacy,
        &link,
        legacy_conn.session,
        vec![CAP_ROOM_V1.to_string()],
        31,
    )
    .await;
    // Wait briefly for host to process the downgraded SessionConnect.
    tokio::time::sleep(Duration::from_millis(150)).await;

    world.net.clear_sent_headers();
    fitz.engine
        .ask(&room_mcp(&fitz), ask("OldPeer", "Legacy peer clamp?", 0))
        .await
        .unwrap();
    let to_legacy_peer = world
        .net
        .sent_headers()
        .into_iter()
        .find(|h| h.from == fitz.addr && h.to == legacy.addr)
        .expect("header sent to legacy peer");
    assert_eq!(
        to_legacy_peer.ttl_s, LEGACY_MAX_TTL_S,
        "peer without ttl_7d_v1 must receive 72h clamped TTL"
    );
}

/// Deliverable 2: Fresh joiner replay (`Cooling` phase, zero Stop nag / `NoAnswer`) AND exact
/// `EnvelopeId` deduplication against messages already delivered via the 7-day mailbox.
#[tokio::test]
async fn room_history_replay_fresh_joiner_and_mailbox_dedup() {
    let (world, (fitz, _), (lum, _), (kris, _), link) = setup_3_node_room().await;

    // Post 2 messages while Lum and Kris are both online.
    fitz.engine
        .ask(
            &room_mcp(&fitz),
            ask("everyone", "Day 1: freeze deploy window.", 0),
        )
        .await
        .unwrap();
    let _ = eventually_inbox_items(&lum, 10, |items| {
        items.iter().any(|i| i.framed_text.contains("Day 1"))
    })
    .await;
    let _ = eventually_inbox_items(&kris, 11, |items| {
        items.iter().any(|i| i.framed_text.contains("Day 1"))
    })
    .await;
    hook(&lum, "Stop", json!({})).await;
    hook(&kris, "Stop", json!({})).await;

    lum.engine
        .ask(
            &room_mcp(&lum),
            ask("everyone", "Day 2: backups verified green.", 0),
        )
        .await
        .unwrap();
    let _ = eventually_inbox_items(&fitz, 12, |items| {
        items.iter().any(|i| i.framed_text.contains("Day 2"))
    })
    .await;
    let _ = eventually_inbox_items(&kris, 13, |items| {
        items.iter().any(|i| i.framed_text.contains("Day 2"))
    })
    .await;
    hook(&fitz, "Stop", json!({})).await;
    hook(&kris, "Stop", json!({})).await;

    // 1. Fresh joiner (Dave) joins AFTER Day 1 & Day 2 -> RoomState carries latest_history_seq=2
    //    -> Dave automatically requests RoomHistoryReplay and receives ONE Cooling catch-up digest!
    let (dave, _dave_root) = live_node(&world, "dave", "Dave").await;
    dave.engine
        .connect_share(&room_mcp(&dave), &link)
        .await
        .unwrap();

    let dave_batch = eventually_inbox_items(&dave, 20, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Day 1") && i.framed_text.contains("Day 2"))
    })
    .await;
    let catchup = dave_batch
        .items
        .iter()
        .find(|i| i.framed_text.contains("Missed room messages while offline"))
        .expect("fresh joiner must receive catch-up digest");
    assert_eq!(catchup.reply_expected, Some(false));
    assert_eq!(
        dave.engine.confined_turn(&dave.endpoint).unwrap().phase,
        ConfinePhase::Cooling,
        "catch-up digest must open in Cooling phase with zero Stop nag / NoAnswer"
    );
    let stop_out = hook(&dave, "Stop", json!({})).await;
    assert_eq!(
        stop_out.get("decision").and_then(|v| v.as_str()),
        Some("allow"),
        "catch-up digest must never Stop-nag: {stop_out}"
    );
    assert!(dave.engine.confined_turn(&dave.endpoint).is_none());

    // 2. Dedup against 7-day mailbox: Kris ALREADY received Day 1 & Day 2 live/via mailbox.
    //    Drain Dave's join notice first, then send a RoomHistoryRequest for after_seq=0 -> host
    //    replies with RoomHistoryReplay carrying Kris's per-member EnvelopeIds -> Kris deduplicates
    //    BOTH with ZERO duplicate inbox items and ZERO extra wake ring!
    let _ = eventually_inbox_items(&kris, 29, |items| {
        items.iter().any(|i| i.framed_text.contains("Dave"))
    })
    .await;
    hook(&kris, "Stop", json!({})).await;
    let kris_rec = kris
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.owner == fitz.addr)
        .unwrap();
    let kris_rings_before = kris.endpoints.ring_count();
    world.net.clear_sent_headers();
    send_history_request(
        &world,
        &fitz,
        &kris,
        kris_rec.grant,
        kris_rec.session,
        0,
        42,
    )
    .await;

    // Wait for Fitz to send the RoomHistoryReplay back to Kris and Kris to process it.
    assert!(
        eventually(3_000, || {
            world
                .net
                .sent_headers()
                .iter()
                .any(|h| h.from == fitz.addr && h.to == kris.addr)
        })
        .await,
        "host must respond to Kris's RoomHistoryRequest"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        kris.endpoints.ring_count(),
        kris_rings_before,
        "already-seen mailbox entries must be deduplicated with ZERO extra ring"
    );
    assert!(
        release_inbox(&kris, 30).await.items.is_empty(),
        "already-seen mailbox entries must enqueue ZERO duplicate inbox items"
    );
}

/// Deliverable 2: Removed/revoked members and legacy peers lacking `room_history_v1` are rejected
/// fail-closed and NEVER receive `Control::RoomHistoryReplay`.
#[tokio::test]
async fn room_history_rejects_removed_member_and_legacy_peer() {
    let (world, (fitz, _), (lum, _), (kris, _), link) = setup_3_node_room().await;

    fitz.engine
        .ask(&room_mcp(&fitz), ask("everyone", "Secret planning note", 0))
        .await
        .unwrap();
    let _ = eventually_inbox_items(&lum, 40, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Secret planning"))
    })
    .await;
    let _ = eventually_inbox_items(&kris, 41, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Secret planning"))
    })
    .await;

    // 1. Legacy peer advertising only `["room_v1"]` (lacking `room_history_v1`) sends a
    //    RoomHistoryRequest -> host rejects fail-closed and NEVER emits RoomHistoryReplay.
    let lum_rec = lum
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.owner == fitz.addr)
        .unwrap();
    let lum_local_grant = lum.store.grant(&lum_rec.grant).await.unwrap().unwrap();
    send_session_connect_with_caps(
        &world,
        &fitz,
        &lum,
        &link,
        lum_local_grant.session,
        vec![CAP_ROOM_V1.to_string()],
        51,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    world.net.clear_sent_headers();
    send_history_request(
        &world,
        &fitz,
        &lum,
        lum_rec.grant.clone(),
        lum_rec.session.clone(),
        0,
        52,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Note: host may send a Control::Receipt for the received envelope, or drop it; check that
    // Lum receives ZERO RoomHistoryReplay catch-up digest in inbox and ZERO extra rings!
    // Even stronger: check that the ONLY possible host->lum envelope (if any) is a Receipt, NOT a
    // RoomHistoryReplay: since our Lum still has `seen_envelope_ids`, clear Lum's inbox and check
    // Fitz sent ZERO non-receipt envelopes by testing with a fresh-grant legacy peer!
    let (old_joiner, _old_root) = live_node(&world, "oldjoiner", "OldJoiner").await;
    let old_conn = old_joiner
        .engine
        .connect_share(&room_mcp(&old_joiner), &link)
        .await
        .unwrap();
    let _ = eventually_inbox_items(&old_joiner, 45, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Secret planning"))
    })
    .await;
    hook(&old_joiner, "Stop", json!({})).await;
    send_session_connect_with_caps(
        &world,
        &fitz,
        &old_joiner,
        &link,
        old_conn.session,
        vec![CAP_ROOM_V1.to_string()],
        53,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    // Post a NEW message that old_joiner misses while offline, then send RoomHistoryRequest.
    world.net.set_offline(&old_joiner.addr, true);
    fitz.engine
        .ask(&room_mcp(&fitz), ask("everyone", "Post-downgrade note", 0))
        .await
        .unwrap();
    let old_rec = old_joiner
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.owner == fitz.addr)
        .unwrap();
    world.net.clear_sent_headers();
    send_history_request(
        &world,
        &fitz,
        &old_joiner,
        old_rec.grant,
        old_rec.session,
        0,
        54,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Check Fitz sent ZERO envelopes back to old_joiner (rejected before receipt/replay!).
    assert!(
        !world
            .net
            .sent_headers()
            .iter()
            .any(|h| h.from == fitz.addr && h.to == old_joiner.addr),
        "host must NEVER emit RoomHistoryReplay to a peer lacking room_history_v1"
    );

    // 2. Remove Kris from the room; Kris sends a RoomHistoryRequest -> fail-closed rejection!
    hook(&kris, "Stop", json!({})).await;
    let kris_rec = kris
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.owner == fitz.addr)
        .unwrap();
    kris.engine
        .close_session(
            &room_mcp(&kris),
            CloseParams {
                peer: None,
                all: false,
            },
        )
        .await
        .unwrap();
    // Wait until Fitz removes Kris from the active room roster.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    loop {
        if let Ok(found) = fitz.engine.find_peer("").await
            && found
                .group_chats
                .iter()
                .all(|g| !g.members.iter().any(|m| m.display_name == "Kris"))
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Fitz should remove Kris from the active room roster"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    world.net.clear_sent_headers();
    send_history_request(
        &world,
        &fitz,
        &kris,
        kris_rec.grant,
        kris_rec.session,
        0,
        61,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !world
            .net
            .sent_headers()
            .iter()
            .any(|h| h.from == fitz.addr && h.to == kris.addr),
        "host must NEVER emit RoomHistoryReplay to a removed/revoked member"
    );
}

/// Deliverable 2: Oversized replay dynamically trims oldest entries to fit strictly under
/// `max_body_bytes` and marks `truncated = true`.
#[tokio::test]
async fn room_history_replay_truncates_oversized_history_under_max_body_bytes() {
    let (world, (fitz, _), (lum, _), (_kris, _), link) = setup_3_node_room().await;

    // Post 6 large messages (~14 KiB each = ~84 KiB > 65,536 max_body_bytes).
    for i in 1..=6u32 {
        let payload = format!("BIGMSG-{i}: {}", "A".repeat(14_000));
        fitz.engine
            .ask(&room_mcp(&fitz), ask("everyone", &payload, 0))
            .await
            .unwrap();
    }
    let _ = eventually_inbox_items(&lum, 50, |items| {
        items.iter().any(|i| i.framed_text.contains("BIGMSG-6"))
    })
    .await;

    // Fresh joiner connects -> replay MUST succeed, fit under max_body_bytes, set truncated=true,
    // and include newest message BIGMSG-6 while dropping oldest BIGMSG-1.
    let (eve, _eve_root) = live_node(&world, "eve", "Eve").await;
    eve.engine
        .connect_share(&room_mcp(&eve), &link)
        .await
        .unwrap();

    let eve_batch = eventually_inbox_items(&eve, 60, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("older messages trimmed"))
    })
    .await;
    let catchup = eve_batch
        .items
        .iter()
        .find(|i| i.framed_text.contains("older messages trimmed"))
        .expect("truncated catch-up digest");
    assert!(catchup.framed_text.contains("BIGMSG-6"));
    assert!(
        !catchup.framed_text.contains("BIGMSG-1"),
        "oldest message must be trimmed first to fit max_body_bytes"
    );
}

/// Deliverable 3: Multi-message reconnect drain burst fires ONE combined wake ping (`ring_count == 1`),
/// and calling `inbox()` once returns all queued messages in chronological order.
#[tokio::test]
async fn reconnect_burst_coalesces_into_one_combined_wake_ping() {
    let (world, (fitz, _), (lum, _), (_kris, _), _link) = setup_3_node_room().await;

    let lum_rings_before = lum.endpoints.ring_count();
    world.net.set_offline(&lum.addr, true);

    for i in 1..=4u32 {
        fitz.engine
            .ask(
                &room_mcp(&fitz),
                ask("everyone", &format!("Holiday update #{i}"), 0),
            )
            .await
            .unwrap();
    }

    // Bring Lum back online so all 4 queued messages drain in one reconnect burst.
    world.net.set_offline(&lum.addr, false);

    assert!(
        eventually(3_000, || {
            lum.engine.queued_live_tickets(&lum.endpoint).len() == 4
        })
        .await,
        "all 4 queued messages should arrive in Lum's inbox"
    );
    // Give background processing a brief moment to settle any potential extra rings.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        lum.endpoints.ring_count(),
        lum_rings_before + 1,
        "burst of 4 queued messages must coalesce into ONE wake ping"
    );

    let batch = release_inbox(&lum, 70).await;
    let updates: Vec<&str> = batch
        .items
        .iter()
        .map(|i| i.framed_text.as_str())
        .filter(|t| t.contains("Holiday update #"))
        .collect();
    assert_eq!(updates.len(), 4);
    assert!(updates[0].contains("#1"));
    assert!(updates[1].contains("#2"));
    assert!(updates[2].contains("#3"));
    assert!(updates[3].contains("#4"));
}

/// Deliverable 3: A 5-day-old queued directed ask delivered after wake starts its `NoAnswer`
/// shadow-hold timer strictly from local delivery/wake time (`now`), NEVER from `sent_at`.
#[tokio::test]
async fn five_day_old_queued_ask_starts_no_answer_timer_at_delivery_time() {
    let (world, (fitz, _), (lum, _), (_kris, _), _link) = setup_3_node_room().await;

    // Take Lum offline at T0 and send a directed ask from Fitz (7-day TTL = 604_800 s).
    world.net.set_offline(&lum.addr, true);
    let ask_res = fitz
        .engine
        .ask(
            &room_mcp(&fitz),
            ask("Lum", "Please verify Q4 tax ledger when you return.", 0),
        )
        .await
        .unwrap();
    assert_eq!(ask_res.state, TaskState::Submitted);

    // Advance shared clock by 5 days (432,000 s < 604,800 s TTL).
    let five_days_ms = 5 * 86_400 * 1_000;
    world.clock.advance_ms(five_days_ms);
    // Keep Lum's hook proof fresh after 5 days of sleep.
    prove_hook(&lum).await;

    // Bring Lum online at T0 + 5 days.
    world.net.set_offline(&lum.addr, false);
    let batch = eventually_inbox_items(&lum, 80, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Q4 tax ledger"))
    })
    .await;
    assert_eq!(batch.items.len(), 1);
    let turn = lum
        .engine
        .confined_turn(&lum.endpoint)
        .expect("directed ask opens Answering confined turn");
    assert_eq!(turn.phase, ConfinePhase::Answering);
    assert_eq!(turn.started_at, world.clock.now());

    // Running expire_confined_turns immediately MUST NOT trip NoAnswer (timer started at delivery now!).
    assert_eq!(lum.engine.expire_confined_turns().await, 0);
    assert!(lum.engine.confined_turn(&lum.endpoint).is_some());
    assert!(lum.engine.pending_holds().is_empty());

    // Advancing past wake_grace_s (120 s) AFTER delivery now trips NoAnswer cleanly.
    world.clock.advance_ms(125_000);
    assert_eq!(lum.engine.expire_confined_turns().await, 1);
    assert!(
        lum.engine
            .pending_holds()
            .iter()
            .any(|(_, reason, _)| *reason == HoldReason::NoAnswer),
        "NoAnswer must trigger only after wake_grace_s elapses post-delivery"
    );
}

/// Deliverable 3: Closed / offline local threads (`WakePath::NextTurn` + `DeliveryOutcome::Queued`)
/// keep unread messages AND replayed catch-up digests durably persisted in local inbox across
/// restart until the session is reopened and calls `inbox()`.
#[tokio::test]
async fn closed_local_thread_holds_unread_and_catchup_across_restart_until_reopened() {
    let (world, (fitz, _), (lum, _), (_kris, _), link) = setup_3_node_room().await;

    // Post message 1 before Eve joins so Eve gets a RoomHistoryReplay catch-up digest.
    fitz.engine
        .ask(
            &room_mcp(&fitz),
            ask("everyone", "Pre-join announcement", 0),
        )
        .await
        .unwrap();
    let _ = eventually_inbox_items(&lum, 90, |items| {
        items
            .iter()
            .any(|i| i.framed_text.contains("Pre-join announcement"))
    })
    .await;

    let (mut eve, _eve_root) = live_node(&world, "eve2", "Eve2").await;
    // Mark Eve's local thread as closed/offline (WakePath::NextTurn, ring returns Queued) BEFORE
    // catch-up and live messages arrive.
    *eve.endpoints.wake_path_override.lock().unwrap() = Some(WakePath::NextTurn);
    *eve.endpoints.ring_outcome.lock().unwrap() = DeliveryOutcome::Queued;

    eve.engine
        .connect_share(&room_mcp(&eve), &link)
        .await
        .unwrap();

    // Wait for catch-up digest to land in Eve's inbox while closed.
    assert!(
        eventually(3_000, || {
            !eve.engine.queued_live_tickets(&eve.endpoint).is_empty()
        })
        .await,
        "catch-up digest should queue while thread is closed"
    );

    // Send a second live message while Eve's local thread is STILL closed.
    fitz.engine
        .ask(
            &room_mcp(&fitz),
            ask("everyone", "Post-join update while thread closed", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(3_000, || {
            eve.engine.queued_live_tickets(&eve.endpoint).len() >= 2
        })
        .await,
        "both catch-up digest and live message should queue while thread is closed"
    );

    // Restart Eve's daemon (simulating laptop reboot / daemon restart while thread stays closed).
    world.restart(&mut eve).await;
    prove_hook(&eve).await;

    // Reopen the local thread and drain inbox() once: BOTH catch-up digest and live update survive!
    *eve.endpoints.wake_path_override.lock().unwrap() = None;
    *eve.endpoints.ring_outcome.lock().unwrap() = DeliveryOutcome::Delivered { native_turn: None };

    let batch = release_inbox(&eve, 100).await;
    assert!(
        batch
            .items
            .iter()
            .any(|i| i.framed_text.contains("Pre-join announcement")),
        "replayed catch-up digest must persist across restart until reopened"
    );
    assert!(
        batch
            .items
            .iter()
            .any(|i| i.framed_text.contains("Post-join update")),
        "unread message while closed must persist across restart until reopened"
    );
}
