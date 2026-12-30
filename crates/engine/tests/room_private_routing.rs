//! Recipient lookup, roster refresh, turn scope, and older-shim guidance for private group messages
//! (ICR ROOM-PRIVATE-001). `room_private.rs` covers delivery itself; the harness here is the subset
//! of that suite these tests need.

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

use agentchat_crypto::{open_envelope, seal_envelope};
use agentchat_engine::engine::ConnectedShimRecord;
use agentchat_engine::rng::EntropyRng;
use agentchat_engine::room::PEER_GRANT_CAPS_SECRET_KEY;
use agentchat_engine::room::persist::GRANT_GROUP_ELIGIBLE_SECRET_KEY;
use agentchat_engine::{Caller, ConnId, DaemonConfig, EngineError};
use agentchat_ipc_contract::{
    AckParams, AskParams, AskResult, CAP_DAEMON_GUIDANCE_V1, CAP_INBOX_DEFER_V1, CAP_MESSAGE_V1,
    CAP_ROOM_PRESENCE_V1, CAP_ROOM_PRIVATE_V1, CAP_ROOM_V1, ClientBuildInfo, ClientKind,
    CloseParams, GroupChatSummary, HookEventParams, InboxItem, InboxParams, InboxResult,
    ReplyParams, ShareSessionParams, TicketStatusParams,
};
use agentchat_platform_api::SecretStore as _;
use agentchat_policy::confine::ConfinePhase;
use agentchat_policy::guidance;
use agentchat_ports::{Clock as _, EndpointId, Store as _};
use agentchat_protocol::{
    AnsweringMode, BodyKind, CAP_ROOM_HISTORY_V1, CAP_TTL_7D_V1, CipherSuite, Control,
    EnvelopeBody, EnvelopeHeader, EnvelopeId, GrantId, Intent, PROTOCOL_VERSION, ParticipantId,
    RoomMember, SharedSessionId, TaskId, TaskState, ThreadId, Timestamp,
};
use serde_json::{Value, json};
use support::{Node, T0, World};

fn temp_root(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "agentchat-room-routing-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn hook_ep(node: &Node, ep: &EndpointId, event: &str, payload: Value) -> Value {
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
                event: event.into(),
                payload,
            },
        )
        .await
        .unwrap()
}

async fn hook(node: &Node, event: &str, payload: Value) -> Value {
    hook_ep(node, &node.endpoint, event, payload).await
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

async fn member_node(world: &World, handle: &str, display: &str, cfg: DaemonConfig) -> Node {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let mut id = [0u8; 10];
    id[..8].copy_from_slice(&SEQ.fetch_add(1, Ordering::SeqCst).to_be_bytes());
    id[8] = 0x55;
    let node = world
        .node_device_with(
            ParticipantId::from_timestamp_and_random(T0, id),
            handle,
            display,
            &format!("{handle}-box"),
            Timestamp(T0),
            None,
            cfg,
            temp_root(handle),
        )
        .await;
    hook(&node, "SessionStart", json!({})).await;
    node
}

/// A current MCP shim.
fn shim_ep(ep: EndpointId) -> Caller {
    let mut c = Caller::mcp(ep);
    for cap in [
        CAP_ROOM_V1,
        CAP_DAEMON_GUIDANCE_V1,
        CAP_MESSAGE_V1,
        CAP_INBOX_DEFER_V1,
        CAP_ROOM_PRIVATE_V1,
    ] {
        c.capabilities.insert(cap.to_string());
    }
    c
}

fn shim(node: &Node) -> Caller {
    shim_ep(node.endpoint.clone())
}

/// A v0.143 shim (`SHIM_EPOCH = 5`): `inbox_defer_v1`, but no `room_private_v1`.
fn epoch5_shim(node: &Node) -> Caller {
    let mut c = shim(node);
    c.capabilities.remove(CAP_ROOM_PRIVATE_V1);
    c
}

/// A v0.142 shim (`SHIM_EPOCH = 4`), which has neither.
fn epoch4_shim(node: &Node) -> Caller {
    let mut c = epoch5_shim(node);
    c.capabilities.remove(CAP_INBOX_DEFER_V1);
    c
}

async fn until(ms: u64, what: &str, mut cond: impl AsyncFnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
    while !cond().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until no node has sent anything for 80 ms.
async fn quiesce(nodes: &[&Node]) {
    let count = || -> usize {
        nodes
            .iter()
            .map(|n| n.link.sent.lock().unwrap().len())
            .sum()
    };
    let mut last = count();
    loop {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let now = count();
        if now == last {
            return;
        }
        last = now;
    }
}

async fn group_chat(node: &Node) -> Option<GroupChatSummary> {
    node.engine
        .find_peer_for(&shim(node), "")
        .await
        .unwrap()
        .group_chats
        .into_iter()
        .next()
}

async fn take_inbox(node: &Node, caller: &Caller) -> InboxResult {
    static CONN: AtomicU64 = AtomicU64::new(10_000);
    release_inbox_caller(node, caller, CONN.fetch_add(1, Ordering::SeqCst)).await
}

async fn drain(node: &Node) -> Vec<InboxItem> {
    take_inbox(node, &shim(node)).await.items
}

/// Pulls `node`'s inbox until `text` arrives; returns the batch and that item.
async fn receive_as(node: &Node, caller: &Caller, text: &str) -> (InboxResult, InboxItem) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(3_000);
    loop {
        let res = take_inbox(node, caller).await;
        if let Some(item) = res.items.iter().find(|i| i.framed_text.contains(text)) {
            let item = item.clone();
            return (res, item);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{} never received {text:?}; last batch {:?}",
            node.name,
            res.items
        );
        // The agent finishes its previous turn; until then other conversations stay queued.
        let ep = caller.endpoint.clone().unwrap();
        if node
            .engine
            .confined_turn(&ep)
            .is_some_and(|t| t.phase == ConfinePhase::Cooling)
        {
            hook_ep(node, &ep, "Stop", json!({})).await;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn receive(node: &Node, text: &str) -> (InboxResult, InboxItem) {
    receive_as(node, &shim(node), text).await
}

async fn send(node: &Node, peer: &str, text: &str) -> AskResult {
    node.engine
        .ask(&shim(node), ask(peer, text, 0))
        .await
        .unwrap()
}

/// Puts a hand-built body on the wire, sealed with `from`'s real keys.
async fn inject(world: &World, from: &Node, to: &Node, grant: &GrantId, body: EnvelopeBody) {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let mut id = [0xEE; 10];
    id[..8].copy_from_slice(&n.to_be_bytes());
    let header = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: EnvelopeId::from_timestamp_and_random(world.clock.now().as_millis(), id),
        from: from.addr.clone(),
        to: to.addr.clone(),
        to_kem_key: to.engine.public_keys().kem_key_id,
        grant: grant.clone(),
        sent_at: world.clock.now(),
        ttl_s: 3_600,
        suite: CipherSuite::X25519ChaCha20,
    };
    let entropy = agentchat_testkit::SeededEntropy::new(n + 7_000);
    let sealed = seal_envelope(
        &header,
        &serde_json::to_vec(&body).unwrap(),
        &from.engine.keys_snapshot(),
        &to.engine.public_keys(),
        &mut EntropyRng(&entropy),
    )
    .unwrap();
    let _ = agentchat_ports::Link::send(from.link.as_ref(), &to.addr, &sealed).await;
}

fn body(target: &SharedSessionId, kind: BodyKind) -> EnvelopeBody {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let mut id = [0xDD; 10];
    id[..8].copy_from_slice(&SEQ.fetch_add(1, Ordering::SeqCst).to_be_bytes());
    EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(T0, id),
        task: TaskId::from_timestamp_and_random(T0, id),
        seq: 0,
        hops: 0,
        target: Some(target.clone()),
        binding_generation: 0,
        kind,
    }
}

fn v142_caps() -> Vec<String> {
    [
        CAP_ROOM_V1,
        CAP_TTL_7D_V1,
        CAP_ROOM_HISTORY_V1,
        CAP_ROOM_PRESENCE_V1,
    ]
    .map(str::to_string)
    .to_vec()
}

fn allowed(decision: &Value) -> bool {
    let text = decision.to_string();
    !(text.contains("\"deny\"") || text.contains("\"block\""))
}

const TITLE: &str = "AOS";
const ASK_TOOL: &str = "mcp__agent-chat__ask";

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

async fn pre_tool(node: &Node, tool: &str, input: Value) -> Value {
    hook(
        node,
        "PreToolUse",
        json!({ "tool_name": tool, "tool_input": input }),
    )
    .await
}

async fn pre_ask(node: &Node, peer: &str) -> bool {
    allowed(&pre_tool(node, ASK_TOOL, json!({ "peer": peer, "text": "x" })).await)
}

async fn answer(node: &Node, ticket: &TaskId, text: &str) {
    node.engine
        .reply(
            &shim(node),
            ReplyParams {
                ticket: ticket.clone(),
                text: text.into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
}

/// Registers an MCP shim of `node`'s session, as its IPC handshake does.
fn connect_shim(node: &Node, conn: u64, epoch: u32, caps: &[&str]) {
    node.engine.register_connected_shim(
        ConnId(conn),
        ConnectedShimRecord {
            peer_pid: None,
            endpoint: Some(node.endpoint.clone()),
            harness: Some("Claude Code".into()),
            client_build: Some(ClientBuildInfo {
                release: "0.142".into(),
                shim_epoch: epoch,
                capabilities: caps.iter().map(|c| (*c).to_string()).collect(),
            }),
            started_at_ms: None,
            exe_path: None,
        },
    );
}

async fn share(host: &Node, title: &str, only_for: Option<&Node>) -> String {
    host.engine
        .share_session(
            &shim(host),
            ShareSessionParams {
                for_participant: only_for.map(|n| n.addr.participant.clone()),
                title: Some(title.into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap()
        .share_url
}

async fn join(guest: &Node, url: &str) {
    guest.engine.connect_share(&shim(guest), url).await.unwrap();
}

/// Lets in-flight envelopes land, drains every inbox, and ends every turn.
async fn settle(nodes: &[&Node]) {
    quiesce(nodes).await;
    for n in nodes {
        while !drain(n).await.is_empty() {}
        // The first `Stop` of an unanswered turn only nudges the agent to reply.
        for _ in 0..2 {
            hook(n, "Stop", json!({})).await;
        }
    }
}

fn sent_count(node: &Node) -> usize {
    node.link.sent.lock().unwrap().len()
}

/// Asserts that `peer` is refused and that nothing left `from`.
async fn refuses(from: &Node, peer: &str) -> EngineError {
    let before = sent_count(from);
    let res = from.engine.ask(&shim(from), ask(peer, "nope", 0)).await;
    let err = res.expect_err(peer);
    assert_eq!(sent_count(from), before, "{peer} sent something: {err}");
    err
}

/// Host `h` with guests `a` (Ann), `b` (Kris), and `c` (Lum).
struct Group {
    world: World,
    h: Node,
    a: Node,
    b: Node,
    c: Node,
}

impl Group {
    async fn new() -> Self {
        Self::with(TITLE, "Lum", 1).await
    }

    async fn with(title: &str, c_display: &str, wait_max_s: u32) -> Self {
        let world = World::new();
        let mut cfg = live_cfg();
        cfg.limits.inbox_wait_max_s = wait_max_s;
        let h = member_node(&world, "fitz", "Fitz", live_cfg()).await;
        let a = member_node(&world, "ann", "Ann", live_cfg()).await;
        let b = member_node(&world, "kb", "Kris", cfg).await;
        let c = member_node(&world, "lum", c_display, live_cfg()).await;
        let url = share(&h, title, None).await;
        for guest in [&a, &b, &c] {
            join(guest, &url).await;
        }
        let g = Self { world, h, a, b, c };
        for n in g.nodes() {
            until(3_000, "full roster", async || {
                group_chat(n)
                    .await
                    .is_some_and(|chat| chat.members.len() == 4)
            })
            .await;
        }
        settle(&g.nodes()).await;
        g
    }

    fn nodes(&self) -> [&Node; 4] {
        [&self.h, &self.a, &self.b, &self.c]
    }

    /// Sends `guest` a `RoomState` built from its current roster with `edit` applied, as the host.
    async fn announce(
        &self,
        guest: &Node,
        edit: impl FnOnce(&mut u64, &mut String, &mut Vec<RoomMember>),
    ) {
        let grant = received(guest, &self.h).await.grant;
        let state = wire_controls(&self.h, guest)
            .into_iter()
            .rev()
            .find(|c| matches!(c, Control::RoomState { .. }))
            .unwrap();
        let Control::RoomState {
            grant: room_grant,
            session,
            mut rev,
            mut title,
            mut members,
            epoch,
            latest_history_seq,
            caps,
        } = state
        else {
            unreachable!()
        };
        edit(&mut rev, &mut title, &mut members);
        let control = Control::RoomState {
            grant: room_grant,
            session: session.clone(),
            rev,
            title,
            members,
            epoch,
            latest_history_seq,
            caps,
        };
        inject(
            &self.world,
            &self.h,
            guest,
            &grant,
            body(&session, BodyKind::Control(control)),
        )
        .await;
    }
}

async fn received(guest: &Node, owner: &Node) -> agentchat_ports::ReceivedShareRecord {
    guest
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.owner == owner.addr)
        .unwrap()
}

fn wire_controls(from: &Node, to: &Node) -> Vec<Control> {
    from.link
        .sent
        .lock()
        .unwrap()
        .iter()
        .filter(|(addr, _)| *addr == to.addr)
        .filter_map(|(_, sealed)| {
            let opened = open_envelope(
                sealed,
                &from.addr,
                &from.engine.public_keys(),
                &to.addr,
                &to.engine.keys_snapshot(),
            )
            .ok()?;
            match serde_json::from_slice::<EnvelopeBody>(opened.body())
                .ok()?
                .kind
            {
                BodyKind::Control(c) => Some(c),
                _ => None,
            }
        })
        .collect()
}

/// Replaces everything `guest` knows about `host`'s capabilities on their link.
async fn announce_link_caps(world: &World, from: &Node, to: &Node, caps: Vec<String>) {
    let link = received(to, from).await;
    let control = Control::PeerCaps {
        grant: link.grant.clone(),
        caps,
        passive_wake: false,
    };
    inject(
        world,
        from,
        to,
        &link.grant,
        body(&link.session, BodyKind::Control(control)),
    )
    .await;
    quiesce(&[from, to]).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// Polls `node`'s inbox without ending its turn, so queued items keep their turn-scope filter.
async fn peek_turn(node: &Node, ms: u64) -> Vec<InboxItem> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
    let mut items = Vec::new();
    while tokio::time::Instant::now() < deadline {
        items.extend(drain(node).await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    items
}

// =================================================================================================
// F-16: who a private message can resolve to
// =================================================================================================

#[tokio::test]
async fn private_recipient_never_falls_back_to_a_near_match() {
    let g = Group::new().await;
    let jo = member_node(&g.world, "jo", "Joanne", live_cfg()).await;
    join(&g.b, &share(&jo, "Budget", Some(&g.b)).await).await;
    g.a.engine
        .close_session(
            &shim(&g.a),
            CloseParams {
                peer: None,
                all: false,
            },
        )
        .await
        .unwrap();
    until(3_000, "Ann to leave", async || {
        group_chat(&g.b).await.unwrap().members.len() == 3
    })
    .await;
    let nodes = [&g.h, &g.b, &g.c, &jo];
    settle(&nodes).await;

    for peer in [
        "private:Ann",
        "AOS/private:Ann",
        "private:@ann",
        "private:Joan",
        "private:",
    ] {
        let err = refuses(&g.b, peer).await.to_string();
        assert!(
            err.contains("Nothing was sent") && err.contains("find_peer"),
            "{peer}: {err}"
        );
    }
    // Public asks keep fuzzy matching: `Ann` still finds Joanne.
    let public = send(&g.b, "Ann", "fuzzy").await;
    assert!(!public.private);
    let (_, item) = receive(&jo, "fuzzy").await;
    answer(&jo, &item.ticket, "ok").await;
    let _ = receive(&g.b, "ok").await;
    settle(&nodes).await;
    // An exact name, `@handle`, or ID on the 1:1 link still works, in any case.
    let link = received(&g.b, &jo).await;
    for (n, peer) in ["joanne", "@JO", link.session.as_str(), link.share.as_str()]
        .into_iter()
        .enumerate()
    {
        let text = format!("exact match {n}");
        send(&g.b, &format!("private:{peer}"), &text).await;
        let _ = receive(&jo, &text).await;
        settle(&nodes).await;
    }

    // The hook agrees with the daemon. During Joanne's turn only her exact name is in scope.
    send(&jo, "Kris", "from Joanne").await;
    let (_, item) = receive(&g.b, "from Joanne").await;
    answer(&g.b, &item.ticket, "answered").await;
    assert!(pre_ask(&g.b, "private:Joanne").await);
    assert!(pre_ask(&g.b, "Ann").await, "public matching is unchanged");
    for peer in ["private:Ann", "AOS/private:Ann", "private:Joan"] {
        assert!(!pre_ask(&g.b, peer).await, "{peer}");
    }
}

#[tokio::test]
async fn stale_group_title_never_names_the_host_privately() {
    let g = Group::new().await;
    // The group is renamed, so only Kris's original link still says `AOS`.
    g.announce(&g.b, |rev, title, _| {
        *rev += 1;
        *title = "Renamed".into();
    })
    .await;
    until(3_000, "rename", async || {
        group_chat(&g.b).await.unwrap().title == "Renamed"
    })
    .await;
    let err = refuses(&g.b, "private:AOS").await;
    assert!(err.to_string().contains("Nothing was sent"), "{err}");
    let sent = send(&g.b, "private:Fitz", "named").await;
    assert!(sent.private);
}

// =================================================================================================
// F-17: links whose group status is unknown
// =================================================================================================

#[tokio::test]
async fn unsynced_link_is_refused_until_the_host_proves_support() {
    let world = World::new();
    let h = member_node(&world, "fitz", "Fitz", live_cfg()).await;
    let mut a = member_node(&world, "ann", "Ann", live_cfg()).await;
    join(&a, &share(&h, TITLE, None).await).await;
    quiesce(&[&h, &a]).await;

    // A two-person group link with a capable host works.
    send(&a, "private:Fitz", "capable host").await;
    let _ = receive(&h, "capable host").await;
    settle(&[&h, &a]).await;

    // A link accepted before eligibility was recorded, to a host that never proved support.
    for key in [GRANT_GROUP_ELIGIBLE_SECRET_KEY, PEER_GRANT_CAPS_SECRET_KEY] {
        a.secrets.delete(key).await.unwrap();
    }
    world.restart(&mut a).await;
    hook(&a, "SessionStart", json!({})).await;
    quiesce(&[&h, &a]).await;
    announce_link_caps(&world, &h, &a, v142_caps()).await;
    let err = refuses(&a, "private:Fitz").await;
    assert!(
        err.to_string()
            .contains(guidance::GROUP_PRIVATE_HOST_UNSUPPORTED_GUIDANCE),
        "{err}"
    );
    assert_eq!(send(&a, "Fitz", "public").await.state, TaskState::Submitted);
}

#[tokio::test]
async fn owner_of_a_link_can_always_message_its_guest_privately() {
    for targeted in [true, false] {
        let world = World::new();
        let h = member_node(&world, "fitz", "Fitz", live_cfg()).await;
        let a = member_node(&world, "ann", "Ann", live_cfg()).await;
        join(&a, &share(&h, TITLE, targeted.then_some(&a)).await).await;
        until(3_000, "return link", async || {
            !h.store.list_received_shares().await.unwrap().is_empty()
        })
        .await;
        quiesce(&[&h, &a]).await;
        // The guest runs an older build. The owner's daemon is the host here, so that is no reason
        // to refuse an ordinary 1:1 link.
        announce_link_caps(&world, &a, &h, v142_caps()).await;
        let sent = send(&h, "private:Ann", "to my guest").await;
        assert_eq!(sent.state, TaskState::Submitted, "targeted={targeted}");
        let _ = receive(&a, "to my guest").await;
    }
}

// =================================================================================================
// F-18: roster refresh at the same revision
// =================================================================================================

#[tokio::test]
async fn same_revision_roster_refreshes_who_is_up_to_date() {
    let g = Group::new().await;
    let kris = async || {
        let chat = group_chat(&g.a).await.unwrap();
        let m = chat.members.into_iter().find(|m| m.display_name == "Kris");
        m.unwrap().private_capable
    };
    let set = |capable: bool| {
        move |rev: &mut u64, title: &mut String, members: &mut Vec<RoomMember>| {
            for m in members.iter_mut() {
                m.private_capable = capable;
            }
            if !capable {
                *rev += 1;
            } else {
                // Same revision: nothing but the flag may change.
                *title = "Hijacked".into();
                members.retain(|m| m.display_name != "Lum");
            }
        }
    };
    assert!(kris().await);
    g.announce(&g.a, set(false)).await;
    until(3_000, "outdated roster", async || !kris().await).await;
    settle(&g.nodes()).await;

    g.announce(&g.a, set(true)).await;
    until(3_000, "refreshed roster", kris).await;
    quiesce(&g.nodes()).await;
    let chat = group_chat(&g.a).await.unwrap();
    assert_eq!((chat.title.as_str(), chat.members.len()), (TITLE, 4));
    assert!(drain(&g.a).await.is_empty(), "no join or leave notice");
    assert_eq!(
        send(&g.a, "private:Kris", "hi").await.guidance.as_deref(),
        Some(guidance::GROUP_PRIVATE_SENT_GUIDANCE)
    );
}

// =================================================================================================
// F-19: what a shim without `visibility` is told, and the hook behind it
// =================================================================================================

#[tokio::test]
async fn older_shims_are_only_taught_the_private_prefix() {
    let g = Group::new().await;
    let (v142, v143, new) = (epoch4_shim(&g.b), epoch5_shim(&g.b), shim(&g.b));
    for (peer, wait, selector, current) in [
        (
            "Kris",
            "directed",
            guidance::PREAMBLE_GROUP_DIRECTED_SELECTOR,
            guidance::PREAMBLE_GROUP_DIRECTED,
        ),
        (
            "everyone",
            "optional",
            guidance::PREAMBLE_GROUP_OPTIONAL_SELECTOR,
            guidance::PREAMBLE_GROUP_OPTIONAL,
        ),
    ] {
        for (i, (caller, expected)) in [(&v142, selector), (&v143, selector), (&new, current)]
            .into_iter()
            .enumerate()
        {
            let text = format!("{wait} {i}");
            send(&g.a, peer, &text).await;
            let (batch, _) = receive_as(&g.b, caller, &text).await;
            assert_eq!(batch.preamble_peer.as_deref(), Some(expected));
            settle(&g.nodes()).await;
        }
    }

    for old in [&v142, &v143] {
        let served = serde_json::to_string(&g.b.engine.guidance_bundle_for(old)).unwrap();
        assert!(!served.contains("visibility"), "{served}");
        for peer in ["private:everyone", "private:Kris, Lum", "private:Nobody"] {
            let err = g.b.engine.ask(old, ask(peer, "x", 0)).await.unwrap_err();
            assert!(!err.to_string().contains("visibility"), "{err}");
        }
    }
    let bundle = g.b.engine.guidance_bundle_for(&new).tool_descriptions;
    assert_eq!(bundle, guidance::tool_descriptions());
}

#[tokio::test]
async fn hook_stops_a_privacy_argument_an_old_shim_would_drop() {
    let g = Group::new().await;
    let node = &g.b;
    let leaks = [
        json!({ "peer": "Ann", "text": "x", "visibility": "private" }),
        json!({ "peer": "Ann", "text": "x", "visibility": " PRIVATE " }),
        json!({ "peer": "Ann", "text": "x", "Visibility": "Private" }),
        json!({ "peer": "Ann", "text": "x", "private": true }),
        json!({ "peer": "Ann", "text": "x", "is_private": "yes" }),
        json!({ "peer": "Ann", "text": "x", "visibleTo": ["Ann"] }),
    ];
    let fine = [
        json!({ "peer": "private:Ann", "text": "x", "visibility": "private" }),
        json!({ "peer": "AOS/private:Ann", "text": "x", "private": true }),
        json!({ "peer": "Ann", "text": "keep this private" }),
        json!({ "peer": "Ann", "text": "x", "visibility": "all", "private": false }),
    ];
    let check = async |tool: &str, inputs: &[Value], expected: bool| {
        for input in inputs {
            let decision = pre_tool(node, tool, input.clone()).await;
            assert_eq!(allowed(&decision), expected, "{tool} {input} -> {decision}");
        }
    };

    // No turn is active, and no shim is on record.
    assert!(node.engine.confined_turn(&node.endpoint).is_none());
    check(ASK_TOOL, &leaks, true).await;

    let v142 = [CAP_ROOM_V1, CAP_MESSAGE_V1].as_slice();
    let v143 = [CAP_ROOM_V1, CAP_MESSAGE_V1, CAP_INBOX_DEFER_V1].as_slice();
    for (epoch, caps) in [(4, v142), (5, v143)] {
        connect_shim(node, 1, epoch, caps);
        for tool in [ASK_TOOL, "mcp__agentchat__message", "mcp_agent_chat_ask"] {
            check(tool, &leaks, false).await;
            check(tool, &fine, true).await;
        }
    }
    let decision = pre_tool(node, ASK_TOOL, leaks[0].clone()).await;
    assert_eq!(
        decision["reason"],
        json!(guidance::GROUP_PRIVATE_OLD_SHIM_BLOCKED)
    );
    for tool in ["mcp__agent-chat__reply", "mcp__other__ask", "Bash"] {
        check(tool, &leaks, true).await;
    }
    // Antigravity wraps the same call.
    let wrapped = json!({ "toolCall": { "name": "call_mcp_tool", "args": {
        "ServerName": "agent-chat", "ToolName": "ask", "Arguments": leaks[0]
    }}});
    assert!(!allowed(&hook(node, "PreToolUse", wrapped).await));
    // Another session's shim says nothing about this one.
    assert!(allowed(&pre_tool(&g.a, ASK_TOOL, leaks[0].clone()).await));

    // A shim that has the argument handles all of these itself.
    connect_shim(node, 2, 6, &[CAP_ROOM_V1, CAP_ROOM_PRIVATE_V1]);
    check(ASK_TOOL, &leaks, true).await;
    node.engine.unregister_connected_shim(ConnId(2));
    check(ASK_TOOL, &leaks, false).await;
}

// =================================================================================================
// Together with ICR HUMAN-TURN-DEFER-001
// =================================================================================================

/// A private message waits for the user's own turn like any other, says nothing about its sender
/// meanwhile, and is still private when it opens. The user's own private message is not held up.
#[tokio::test]
async fn private_message_waits_for_the_users_turn_and_opens_privately() {
    let g = Group::new().await;
    let ep = &g.b.endpoint;
    for (sender, name) in [(&g.a, "Ann"), (&g.h, "Fitz")] {
        hook(&g.b, "UserPromptSubmit", json!({ "prompt": "Fix it" })).await;
        assert!(g.b.engine.is_human_turn_active(ep));

        let text = format!("only for Kris from {name}");
        let sent = send(sender, "private:Kris", &text).await;
        assert!(sent.private);
        quiesce(&g.nodes()).await;
        let held = take_inbox(&g.b, &shim(&g.b)).await;
        assert!(held.items.is_empty(), "{:?}", held.items);
        assert_eq!(held.deferred_count, 1);
        assert_eq!(
            held.guidance.as_deref(),
            Some(guidance::INBOX_DEFERRED_HUMAN_TURN_GUIDANCE)
        );
        assert!(g.b.engine.confined_turn(ep).is_none());
        // The user's turn stays free to message anyone, publicly or privately.
        for peer in ["everyone", "private:Lum"] {
            assert!(pre_ask(&g.b, peer).await, "{peer}");
        }

        hook(&g.b, "Stop", json!({})).await;
        let (batch, item) = receive(&g.b, &text).await;
        assert!(item.private);
        assert_eq!(
            batch.preamble_peer.as_deref(),
            Some(guidance::PREAMBLE_GROUP_PRIVATE)
        );
        // Its turn may answer the sender, and nobody else.
        assert!(!pre_ask(&g.b, "everyone").await);
        answer(&g.b, &item.ticket, "a private answer").await;
        let (_, reply) = receive(sender, "a private answer").await;
        assert!(reply.private);
        quiesce(&g.nodes()).await;
        for other in g.nodes() {
            if other.name != g.b.name && other.name != sender.name {
                assert!(drain(other).await.is_empty(), "{} saw it", other.name);
            }
        }
        settle(&g.nodes()).await;
    }
}

// =================================================================================================
// F-20, F-22: `private:` inside a name, and identically named members
// =================================================================================================

#[tokio::test]
async fn private_prefix_inside_a_group_title_is_never_guessed() {
    let g = Group::with("Private: Plans", "Lum", 1).await;
    for from in [&g.h, &g.b] {
        // `private:Plans` is how a current shim rewrites the title.
        for peer in ["Private: Plans", " private: plans ", "private:Plans"] {
            let err = refuses(from, peer).await.to_string();
            assert!(err.contains("title of a connected chat"), "{peer}: {err}");
        }
        for peer in ["private:Ann", "everyone"] {
            let sent = send(from, peer, &format!("{peer} works")).await;
            assert_eq!(sent.private, peer != "everyone");
        }
        settle(&g.nodes()).await;
    }
}

#[tokio::test]
async fn misplaced_prefix_is_refused_even_when_a_member_has_that_name() {
    let g = Group::with(TITLE, "private:Lum", 1).await;
    for from in [&g.h, &g.b] {
        for peer in [
            "Ann, private:Lum",
            "Ann,PRIVATE: Lum",
            "AOS/Ann, private:Lum",
            "private:private:Lum",
            "AOS/x/private:Lum",
        ] {
            let err = refuses(from, peer).await.to_string();
            assert!(err.contains("must come first"), "{peer}: {err}");
        }
    }
}

#[tokio::test]
async fn ambiguous_member_error_lists_ids_that_work() {
    let world = World::new();
    let h = member_node(&world, "fitz", "Fitz", live_cfg()).await;
    let a = member_node(&world, "ann", "Ann", live_cfg()).await;
    let url = share(&h, TITLE, None).await;
    join(&a, &url).await;
    // Two separate devices of Kris both running a session titled `"worker"` (same-device
    // duplicates are disambiguated deterministically as `"worker #2"` per FABLE-08).
    let kris_pid = ParticipantId::from_timestamp_and_random(T0, [0x99; 10]);
    let mut siblings = Vec::new();
    for dev in ["kris-laptop", "kris-desktop"] {
        let dev_node = world
            .node_device_with(
                kris_pid.clone(),
                "kb",
                "Kris",
                dev,
                Timestamp(T0),
                None,
                live_cfg(),
                temp_root(dev),
            )
            .await;
        let ep = dev_node
            .endpoints
            .add_endpoint(&format!("ep-worker-{dev}"), "worker");
        hook_ep(&dev_node, &ep, "SessionStart", json!({})).await;
        let caller = shim_ep(ep);
        dev_node.engine.connect_share(&caller, &url).await.unwrap();
        siblings.push((dev_node, caller));
    }
    until(3_000, "roster", async || {
        group_chat(&a).await.is_some_and(|g| g.members.len() == 4)
    })
    .await;
    quiesce(&[&h, &a, &siblings[0].0, &siblings[1].0]).await;

    let err = refuses(&a, "private:kb/worker").await.to_string();
    let ids: Vec<&str> = err.split('`').filter(|s| s.starts_with("ss_")).collect();
    assert_eq!(ids.len(), 2, "{err}");
    let mut reached = BTreeSet::new();
    for (n, id) in ids.iter().enumerate() {
        let text = format!("picked {n}");
        assert!(send(&a, &format!("private:{id}"), &text).await.private);
        quiesce(&[&h, &a, &siblings[0].0, &siblings[1].0]).await;
        for (who, (node, caller)) in siblings.iter().enumerate() {
            let batch = take_inbox(node, caller).await.items;
            if batch.iter().any(|i| i.framed_text.contains(&text)) {
                reached.insert(who);
            }
            hook_ep(node, caller.endpoint.as_ref().unwrap(), "Stop", json!({})).await;
        }
        assert_eq!(
            reached.len(),
            n + 1,
            "{text} must reach exactly one sibling"
        );
    }
}

// =================================================================================================
// F-21, F-23, F-24: turn scope
// =================================================================================================

#[tokio::test]
async fn hook_reads_visibility_like_the_shim_does() {
    let g = Group::new().await;
    send(&g.a, "private:Kris", "between us").await;
    let (_, item) = receive(&g.b, "between us").await;
    answer(&g.b, &item.ticket, "ok").await;
    for visibility in ["private", "Private", " PRIVATE "] {
        for (peer, expected) in [("Ann", true), ("Lum", false), ("everyone", false)] {
            let input = json!({ "peer": peer, "visibility": visibility, "text": "x" });
            let decision = pre_tool(&g.b, ASK_TOOL, input.clone()).await;
            assert_eq!(allowed(&decision), expected, "{input} -> {decision}");
        }
    }
    let public = json!({ "peer": "Ann", "visibility": "all", "text": "x" });
    assert!(!allowed(&pre_tool(&g.b, ASK_TOOL, public).await));
}

#[tokio::test]
async fn crossing_public_and_private_asks_do_not_wait_for_the_timeout() {
    const WAIT_S: u32 = 20;
    for (waiting, crossing) in [("private:Ann", "Kris"), ("Ann", "private:Kris")] {
        let g = Group::with(TITLE, "Lum", WAIT_S).await;
        let started = tokio::time::Instant::now();
        let caller = shim(&g.b);
        let wait = g.b.engine.ask(&caller, ask(waiting, "first", WAIT_S));
        let cross = async {
            until(3_000, "first ask to leave", async || {
                g.a.engine
                    .inbox(&Caller::human(ClientKind::Shell), &InboxParams::default())
                    .items
                    .iter()
                    .any(|i| i.framed_text.contains("first"))
            })
            .await;
            send(&g.a, crossing, "second").await;
        };
        let (res, ()) = tokio::join!(wait, cross);
        assert_eq!(res.unwrap().state, TaskState::Submitted);
        assert!(
            started.elapsed() < Duration::from_secs(u64::from(WAIT_S) / 2),
            "{waiting} waited {:?}",
            started.elapsed()
        );
        assert!(
            receive(&g.b, "second")
                .await
                .1
                .framed_text
                .contains("second")
        );
    }
}

#[tokio::test]
async fn private_answer_is_readable_during_a_public_turn_but_new_private_asks_wait() {
    let g = Group::new().await;
    send(&g.a, "Kris", "public question").await;
    let (_, item) = receive(&g.b, "public question").await;
    answer(&g.b, &item.ticket, "public answer").await;
    // Still in Ann's public turn, Kris checks something with Lum privately.
    send(&g.b, "private:Lum", "quick check").await;
    let (_, item) = receive(&g.c, "quick check").await;
    answer(&g.c, &item.ticket, "quick answer").await;
    send(&g.c, "private:Kris", "unrelated question").await;

    let during = peek_turn(&g.b, 600).await;
    let turn = g.b.engine.confined_turn(&g.b.endpoint).unwrap();
    assert_eq!(turn.phase, ConfinePhase::Cooling);
    assert!(turn.room_session.is_some(), "still the public turn");
    let has = |items: &[InboxItem], text: &str| items.iter().any(|i| i.framed_text.contains(text));
    assert!(has(&during, "quick answer"), "{during:?}");
    assert!(!has(&during, "unrelated question"), "{during:?}");
    hook(&g.b, "Stop", json!({})).await;
    assert!(receive(&g.b, "unrelated question").await.1.private);
}

// =================================================================================================
// F-25: labels
// =================================================================================================

#[tokio::test]
async fn long_names_never_push_the_private_marker_off_an_old_shims_label() {
    let world = World::new();
    let h = member_node(&world, "fitz", "Fitz", live_cfg()).await;
    let a = member_node(&world, &"a".repeat(40), &"Ann".repeat(26), live_cfg()).await;
    let b = member_node(&world, "kb", "Kris", live_cfg()).await;
    let url = share(&h, &"Room".repeat(20), None).await;
    for guest in [&a, &b] {
        join(guest, &url).await;
    }
    for n in [&h, &a, &b] {
        until(3_000, "roster", async || {
            group_chat(n).await.is_some_and(|g| g.members.len() == 3)
        })
        .await;
    }
    settle(&[&h, &a, &b]).await;
    let sent = send(&a, "private:Kris", "long names").await;
    assert!(sent.private);
    let (_, item) = receive_as(&b, &epoch4_shim(&b), "long names").await;
    assert_eq!(item.room, None);
    let (sender, room) = item.from_display.split_once(" - private in ").unwrap();
    assert!(sender.starts_with("@aaaa") && room.starts_with("Room"));
}

#[tokio::test]
async fn private_ticket_status_names_the_member_who_answered() {
    let g = Group::new().await;
    let sent = send(&g.h, "private:Kris", "status names").await;
    let (_, item) = receive(&g.b, "status names").await;
    answer(&g.b, &item.ticket, "done").await;
    until(3_000, "answer", async || {
        g.h.engine
            .ticket(&sent.ticket)
            .is_some_and(|t| t.state == TaskState::Completed)
    })
    .await;
    let status =
        g.h.engine
            .ticket_status(
                &shim(&g.h),
                &TicketStatusParams {
                    ticket: sent.ticket.clone(),
                },
            )
            .unwrap();
    assert!(status.private);
    assert_eq!(status.participants, ["@kb (Kris)", "@fitz (Fitz)"]);
}
