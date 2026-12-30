//! Hermetic SimNet acceptance suite for private 1-member group messages (ICR ROOM-PRIVATE-001).
//!
//! `H` hosts the group; `A`, `B`, and `C` are guests. Every envelope a daemon puts on the wire is
//! decrypted with its recipient's keys, so "nobody else got it" is checked on the wire as well as
//! in inboxes, wakes, approval holds, activity, and replayed history.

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
use agentchat_engine::rng::EntropyRng;
use agentchat_engine::room::{ROOM_PRIVATE_RELAYS_SECRET_KEY, ROOM_RELAYS_SECRET_KEY};
use agentchat_engine::{Caller, ChangeOrigin, ConnId, DaemonConfig, Engine, RepoAccess};
use agentchat_ipc_contract::{
    AckParams, AskParams, AskResult, CAP_DAEMON_GUIDANCE_V1, CAP_MESSAGE_V1, CAP_ROOM_PRESENCE_V1,
    CAP_ROOM_PRIVATE_V1, CAP_ROOM_V1, ClientBuildInfo, ClientKind, GroupChatSummary,
    HookEventParams, InboxItem, InboxParams, InboxResult, ReplyParams, ReplyResult,
    ShareSessionParams, TicketStatusParams,
};
use agentchat_platform_api::SecretStore as _;
use agentchat_policy::confine::ConfinePhase;
use agentchat_policy::{InboxItemKind, LEGACY_MAX_TTL_S, OwnerDecision, PeerOrigin, guidance};
use agentchat_ports::{
    AnswerError, Clock as _, EndpointId, GrepMatch, RepoFile, RepoReader, Store as _,
};
use agentchat_protocol::{
    AnsweringMode, BodyKind, CAP_ROOM_HISTORY_V1, CAP_TTL_7D_V1, CipherSuite, Control,
    EnvelopeBody, EnvelopeHeader, EnvelopeId, GrantId, Intent, PROTOCOL_VERSION, ParticipantId,
    ReasonCode, RepoPolicy, Request, RoomPrivate, RoomTag, SharedSessionId, StatusUpdate, TaskId,
    TaskState, ThreadId, Timestamp,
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
    let dir = std::env::temp_dir().join(format!(
        "agentchat-room-private-{tag}-{}-{n}",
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
    prove_hook(&node).await;
    node
}

/// A current MCP shim.
fn shim_ep(ep: EndpointId) -> Caller {
    let mut c = Caller::mcp(ep);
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

fn shim(node: &Node) -> Caller {
    shim_ep(node.endpoint.clone())
}

/// A shim still running from before `room_private_v1` (`SHIM_EPOCH <= 5`).
fn old_shim(node: &Node) -> Caller {
    let mut c = shim(node);
    c.capabilities.remove(CAP_ROOM_PRIVATE_V1);
    c
}

const TITLE: &str = "AOS";
const H: &str = "@fitz (Fitz)";
const A: &str = "@ann (Ann)";
const B: &str = "@kb (Kris)";

struct Group {
    world: World,
    h: Node,
    a: Node,
    b: Node,
    c: Node,
    url: String,
}

/// Everything a member could notice. Two equal snapshots mean the member saw nothing.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    envelopes: usize,
    rings: usize,
    notes: usize,
    activity: usize,
    holds: usize,
    inbox: usize,
}

impl Group {
    async fn new() -> Self {
        Self::with_host_cfg(live_cfg()).await
    }

    async fn with_host_cfg(cfg: DaemonConfig) -> Self {
        Self::with(cfg, TITLE).await
    }

    async fn with(cfg: DaemonConfig, title: &str) -> Self {
        let world = World::new();
        let h = member_node(&world, "fitz", "Fitz", cfg).await;
        let a = member_node(&world, "ann", "Ann", live_cfg()).await;
        let b = member_node(&world, "kb", "Kris", live_cfg()).await;
        let c = member_node(&world, "lum", "Lum", live_cfg()).await;
        let url = h
            .engine
            .share_session(
                &shim(&h),
                ShareSessionParams {
                    for_participant: None,
                    title: Some(title.into()),
                    mode: Some(AnsweringMode::LiveReadOnly),
                    shared_paths: vec!["src".into()],
                    ttl_s: None,
                },
            )
            .await
            .unwrap()
            .share_url;
        for guest in [&a, &b, &c] {
            guest
                .engine
                .connect_share(&shim(guest), &url)
                .await
                .unwrap();
        }
        let g = Self {
            world,
            h,
            a,
            b,
            c,
            url,
        };
        for n in [&g.h, &g.a, &g.b, &g.c] {
            until(3_000, "full roster", async || {
                group_chat(n)
                    .await
                    .is_some_and(|chat| chat.members.len() == 4)
            })
            .await;
        }
        g.settle().await;
        g
    }

    fn nodes(&self) -> [&Node; 4] {
        [&self.h, &self.a, &self.b, &self.c]
    }

    /// Lets in-flight envelopes land, then drains every inbox.
    async fn settle(&self) {
        quiesce(&self.nodes()).await;
        for n in self.nodes() {
            while !drain(n).await.is_empty() {}
            hook(n, "Stop", json!({})).await;
        }
    }

    fn seen(&self, who: &Node) -> Seen {
        let mut tty = Caller::human(ClientKind::Cli);
        tty.tty = true;
        Seen {
            envelopes: self
                .nodes()
                .iter()
                .flat_map(|n| n.link.sent.lock().unwrap().clone())
                .filter(|(to, _)| *to == who.addr)
                .count(),
            rings: who.endpoints.ring_count(),
            notes: who.endpoints.note_count(),
            activity: who.engine.activity().len(),
            holds: who.engine.pending_holds().len(),
            inbox: who.engine.inbox(&tty, &InboxParams::default()).items.len(),
        }
    }

    /// Decrypted bodies `from` sent to `to`.
    fn wire(&self, from: &Node, to: &Node) -> Vec<EnvelopeBody> {
        wire(from, to)
    }

    /// Asserts that `text` left `from` for nobody except `allowed`.
    fn assert_only_reached(&self, text: &str, allowed: &[&Node]) {
        for from in self.nodes() {
            for to in self.nodes() {
                if allowed.iter().any(|n| n.addr == to.addr) {
                    continue;
                }
                for body in self.wire(from, to) {
                    assert!(
                        !serde_json::to_string(&body).unwrap().contains(text),
                        "{} leaked {text:?} to {}",
                        from.name,
                        to.name
                    );
                }
            }
        }
    }

    async fn host_session(&self) -> SharedSessionId {
        self.h
            .store
            .list_shared_sessions()
            .await
            .unwrap()
            .into_iter()
            .find(|s| !s.stopped && !s.is_grantee)
            .unwrap()
            .id
    }

    async fn set_host_mode(&self, mode: AnsweringMode) {
        let sid = self.host_session().await;
        self.h
            .engine
            .set_mode(
                &Caller::human(ClientKind::Shell),
                &sid,
                mode,
                ChangeOrigin::Local,
            )
            .await
            .unwrap();
    }

    async fn grant_of(&self, guest: &Node) -> GrantId {
        guest
            .store
            .list_received_shares()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.owner == self.h.addr)
            .unwrap()
            .grant
    }

    /// The member session `guest` occupies in the group, as every roster shows it.
    async fn session_of(&self, guest: &Node) -> SharedSessionId {
        let grant = self.grant_of(guest).await;
        guest.store.grant(&grant).await.unwrap().unwrap().session
    }
}

fn wire(from: &Node, to: &Node) -> Vec<EnvelopeBody> {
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
            serde_json::from_slice(opened.body()).ok()
        })
        .collect()
}

fn requests(bodies: &[EnvelopeBody]) -> Vec<Request> {
    bodies
        .iter()
        .filter_map(|b| match &b.kind {
            BodyKind::Request(r) => Some(r.clone()),
            _ => None,
        })
        .collect()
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

async fn answer(node: &Node, ticket: &TaskId, text: &str) -> ReplyResult {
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
        .unwrap()
}

async fn settled(node: &Node, ticket: &TaskId, state: TaskState) {
    assert!(
        eventually(3_000, || node
            .engine
            .ticket(ticket)
            .is_some_and(|t| t.state == state))
        .await,
        "{}: ticket is {:?}, expected {state:?}",
        node.name,
        node.engine.ticket(ticket).map(|t| (t.state, t.reason))
    );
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

fn request(text: &str, room: RoomTag) -> BodyKind {
    BodyKind::Request(Request {
        intent: Intent::Ask,
        text: text.into(),
        refs: vec![],
        turn_budget: None,
        room: Some(room),
        attachments: Vec::new(),
    })
}

/// The exact tag a guest puts on a private request to its hub.
fn guest_private_tag(room: &SharedSessionId, peer: &SharedSessionId) -> RoomTag {
    RoomTag {
        session: room.clone(),
        seq: 0,
        author: None,
        to: vec![RoomTag::unroutable_private_participant()],
        reply_expected: true,
        quiet: false,
        auto: false,
        in_reply_to: None,
        to_sessions: vec![RoomTag::unroutable_private_session()],
        auto_paused_notice: false,
        private: Some(RoomPrivate { peer: peer.clone() }),
    }
}

/// Status updates `from` sent `to` for `task`.
fn statuses(from: &Node, to: &Node, task: &TaskId) -> Vec<StatusUpdate> {
    wire(from, to)
        .into_iter()
        .filter(|b| b.task == *task)
        .filter_map(|b| match b.kind {
            BodyKind::Status(s) => Some(s),
            _ => None,
        })
        .collect()
}

/// Re-sends the host's newest `RoomState` to `guest` with `caps`, as a host on another release
/// would announce itself.
async fn announce_host_caps(g: &Group, guest: &Node, caps: Vec<String>) {
    let grant = g.grant_of(guest).await;
    let state = g
        .wire(&g.h, guest)
        .into_iter()
        .rev()
        .find_map(|b| match b.kind {
            BodyKind::Control(c @ Control::RoomState { .. }) => Some(c),
            _ => None,
        })
        .unwrap();
    let Control::RoomState {
        grant: room_grant,
        session,
        rev,
        title,
        members,
        epoch,
        latest_history_seq,
        ..
    } = state
    else {
        unreachable!()
    };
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
        &g.world,
        &g.h,
        guest,
        &grant,
        body(&session, BodyKind::Control(control)),
    )
    .await;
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

/// Re-sends `guest`'s newest `SessionConnect` with `caps`.
async fn announce_guest_caps(g: &Group, guest: &Node, caps: Vec<String>) {
    let grant = g.grant_of(guest).await;
    let mut connect = g
        .wire(guest, &g.h)
        .into_iter()
        .rev()
        .find_map(|b| match b.kind {
            BodyKind::Control(c @ Control::SessionConnect { .. }) => Some(c),
            _ => None,
        })
        .unwrap();
    if let Control::SessionConnect { caps: slot, .. } = &mut connect {
        *slot = caps;
    }
    let sid = g.host_session().await;
    inject(
        &g.world,
        guest,
        &g.h,
        &grant,
        body(&sid, BodyKind::Control(connect)),
    )
    .await;
}

/// Capability announcements `from` sent `to`.
fn connects(from: &Node, to: &Node) -> usize {
    wire(from, to)
        .iter()
        .filter(|b| matches!(b.kind, BodyKind::Control(Control::SessionConnect { .. })))
        .count()
}

/// Everything unread at `node`, for any of its sessions, without marking it read.
fn unread(node: &Node) -> Vec<InboxItem> {
    let mut tty = Caller::human(ClientKind::Cli);
    tty.tty = true;
    node.engine.inbox(&tty, &InboxParams::default()).items
}

async fn ask_with_budget(node: &Node, caller: &Caller, peer: &str, budget: u16) -> AskResult {
    let mut params = ask(peer, &format!("{} to {peer}", node.name), 0);
    params.turn_budget = Some(budget);
    node.engine.ask(caller, params).await.unwrap()
}

async fn decide(
    node: &Node,
    decision: OwnerDecision,
) -> Result<agentchat_engine::holds::DecideOutcome, agentchat_engine::EngineError> {
    let (hold, _, _) = node.engine.pending_holds().pop().unwrap();
    node.engine
        .decide(
            &Caller::human(ClientKind::Shell),
            &hold,
            decision,
            None,
            None,
        )
        .await
}

async fn held(node: &Node) {
    until(3_000, "hold", async || {
        node.engine.pending_holds().len() == 1
    })
    .await;
}

/// A group whose host computer also runs a second session (`fitz-worker`) that joined it, plus one
/// remote guest.
struct Family {
    world: World,
    h: Node,
    a: Node,
    sibling: Caller,
}

impl Family {
    async fn new() -> Self {
        let world = World::new();
        let h = member_node(&world, "fitz", "Fitz", live_cfg()).await;
        let a = member_node(&world, "ann", "Ann", live_cfg()).await;
        let ep2 = h.endpoints.add_endpoint("ep-fitz-2", "fitz-worker");
        hook_ep(&h, &ep2, "SessionStart", json!({})).await;
        let sibling = shim_ep(ep2);
        let url = h
            .engine
            .share_session(
                &shim(&h),
                ShareSessionParams {
                    for_participant: None,
                    title: Some(TITLE.into()),
                    mode: Some(AnsweringMode::LiveReadOnly),
                    shared_paths: vec![],
                    ttl_s: None,
                },
            )
            .await
            .unwrap()
            .share_url;
        a.engine.connect_share(&shim(&a), &url).await.unwrap();
        let joined = h.engine.connect_share(&sibling, &url).await.unwrap();
        assert_eq!(joined.group_private_messages, Some(true));
        assert!(joined.members.iter().all(|m| m.private_capable));
        until(3_000, "roster", async || {
            group_chat(&a).await.is_some_and(|g| g.members.len() == 3)
        })
        .await;
        quiesce(&[&h, &a]).await;
        for (node, caller) in [(&h, shim(&h)), (&h, sibling.clone()), (&a, shim(&a))] {
            while !take_inbox(node, &caller).await.items.is_empty() {}
        }
        Self {
            world,
            h,
            a,
            sibling,
        }
    }

    /// Both sessions on the host computer run a hook again.
    async fn prove_hooks(&self) {
        prove_hook(&self.h).await;
        let ep = self.sibling.endpoint.clone().unwrap();
        hook_ep(&self.h, &ep, "SessionStart", json!({})).await;
    }
}

async fn reply_as(node: &Node, caller: &Caller, ticket: &TaskId, text: &str) -> ReplyResult {
    node.engine
        .reply(
            caller,
            ReplyParams {
                ticket: ticket.clone(),
                text: text.into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap()
}

// =================================================================================================
// Zero-leak canaries
// =================================================================================================

#[tokio::test]
async fn guest_to_guest_private_ask_and_reply_reach_only_the_two_parties() {
    let g = Group::new().await;
    let (h0, c0) = (g.seen(&g.h), g.seen(&g.c));

    let sent = send(&g.a, "private:Kris", "salary-question").await;
    assert!(sent.private);
    assert_eq!(sent.room_title.as_deref(), Some(TITLE));
    assert_eq!(sent.to.as_deref(), Some(B));
    assert_eq!(sent.participants, [A, B]);
    assert!(sent.posted_to.is_empty());
    assert_eq!(
        sent.guidance.as_deref(),
        Some(guidance::GROUP_PRIVATE_SENT_GUIDANCE)
    );

    let (batch, item) = receive(&g.b, "salary-question").await;
    assert!(item.private);
    assert_eq!(item.from_display, A);
    assert_eq!(item.source, PeerOrigin::Peer);
    assert_eq!(item.room.as_deref(), Some(TITLE));
    assert_eq!(item.to.as_deref(), Some(B));
    assert_eq!(item.participants, [A, B]);
    assert_eq!(item.reply_expected, Some(true));
    assert_eq!(
        batch.preamble_peer.as_deref(),
        Some(guidance::PREAMBLE_GROUP_PRIVATE)
    );

    let replied = answer(&g.b, &item.ticket, "salary-answer").await;
    assert!(replied.private);
    assert_eq!(
        replied.guidance.as_deref(),
        Some(guidance::REPLY_GUIDANCE_PRIVATE)
    );
    let (batch, reply) = receive(&g.a, "salary-answer").await;
    assert!(reply.private);
    assert_eq!(reply.item_kind, Some(InboxItemKind::Reply));
    assert_eq!(reply.from_display, B);
    assert_eq!(reply.participants, [B, A]);
    assert_eq!(
        batch.preamble_peer.as_deref(),
        Some(guidance::PREAMBLE_GROUP_PRIVATE_CLOSED)
    );
    let status =
        g.a.engine
            .ticket_status(
                &shim(&g.a),
                &TicketStatusParams {
                    ticket: sent.ticket.clone(),
                },
            )
            .unwrap();
    assert!(status.private);
    assert_eq!(status.reply_text.as_deref(), Some("salary-answer"));
    assert_eq!(status.participants, [B, A]);

    quiesce(&g.nodes()).await;
    let h1 = g.seen(&g.h);
    assert_eq!(g.seen(&g.c), c0, "C noticed a private exchange");
    assert_eq!(
        Seen {
            envelopes: h0.envelopes,
            ..h1
        },
        h0,
        "H's agent or owner noticed a message H only relayed"
    );
    assert!(drain(&g.c).await.is_empty());
    assert!(drain(&g.h).await.is_empty());

    // Hub -> recipient carries no group sequence number.
    let relayed = requests(&g.wire(&g.h, &g.b)).pop().unwrap().room.unwrap();
    assert_eq!(relayed.seq, 0);
    assert!(relayed.private.is_some());

    // A later public post must not carry anything of the private exchange along.
    hook(&g.b, "Stop", json!({})).await;
    send(&g.a, "everyone", "public-hello").await;
    for n in [&g.h, &g.c] {
        let (batch, item) = receive(n, "public-hello").await;
        assert_eq!(batch.items.len(), 1, "{:?}", batch.items);
        assert!(!item.private);
    }
    for n in [&g.a, &g.b, &g.c] {
        assert_eq!(n.engine.doctor().await.group_seq_gaps, 0);
    }
    // H is allowed on the wire (it relays), C never.
    g.assert_only_reached("salary-", &[&g.h, &g.a, &g.b]);
}

#[tokio::test]
async fn host_and_guest_private_asks_reach_no_bystander() {
    let g = Group::new().await;
    let (a0, c0) = (g.seen(&g.a), g.seen(&g.c));

    // H -> B, with the answer returned inline.
    let asker = {
        let engine = g.h.engine.clone();
        let caller = shim(&g.h);
        tokio::spawn(async move {
            engine
                .ask(&caller, ask("private:Kris", "h-to-b", 1))
                .await
                .unwrap()
        })
    };
    let (_, item) = receive(&g.b, "h-to-b").await;
    assert!(item.private);
    assert_eq!(item.participants, [H, B]);
    assert!(answer(&g.b, &item.ticket, "b-to-h").await.private);
    let inline = asker.await.unwrap();
    assert!(inline.private);
    assert_eq!(inline.reply_text.as_deref(), Some("b-to-h"));
    assert_eq!(inline.reply_from.as_deref(), Some(B));
    assert_eq!(
        inline.preamble_peer.as_deref(),
        Some(guidance::PREAMBLE_GROUP_PRIVATE_CLOSED)
    );
    hook(&g.b, "Stop", json!({})).await;
    quiesce(&g.nodes()).await;
    assert_eq!(g.seen(&g.a), a0);
    assert_eq!(g.seen(&g.c), c0);

    // A -> H.
    let b0 = g.seen(&g.b);
    let sent = send(&g.a, "private:Fitz", "a-to-h").await;
    assert_eq!(sent.participants, [A, H]);
    let (batch, item) = receive(&g.h, "a-to-h").await;
    assert!(item.private);
    assert_eq!(item.from_display, A);
    assert_eq!(item.participants, [A, H]);
    assert_eq!(
        batch.preamble_peer.as_deref(),
        Some(guidance::PREAMBLE_GROUP_PRIVATE)
    );
    // Persisted records must look like 1:1 traffic to an older daemon.
    for (node, ticket) in [(&g.h, &item.ticket), (&g.a, &sent.ticket)] {
        let t = node.engine.ticket(ticket).unwrap();
        assert!(t.room.is_private());
        assert_eq!(t.room.room_session, None);
        assert_eq!(t.room.room_host, None);
    }
    assert!(answer(&g.h, &item.ticket, "h-to-a").await.private);
    let (_, reply) = receive(&g.a, "h-to-a").await;
    assert!(reply.private);
    assert_eq!(reply.from_display, H);
    quiesce(&g.nodes()).await;
    assert_eq!(g.seen(&g.b), b0);
    assert_eq!(g.seen(&g.c), c0);
    for text in ["a-to-h", "h-to-a"] {
        g.assert_only_reached(text, &[&g.h, &g.a]);
    }
    for text in ["h-to-b", "b-to-h"] {
        g.assert_only_reached(text, &[&g.h, &g.b]);
    }
}

#[tokio::test]
async fn owner_decisions_and_automatic_answers_on_private_asks_stay_private() {
    let g = Group::new().await;
    g.set_host_mode(AnsweringMode::AskMeFirst).await;
    let (b0, c0) = (g.seen(&g.b), g.seen(&g.c));
    let owner = Caller::human(ClientKind::Shell);
    let held = async |text: &str| {
        let sent = send(&g.a, "private:Fitz", text).await;
        until(3_000, "hold", async || {
            g.h.engine.pending_holds().len() == 1
        })
        .await;
        let (id, _, card) = g.h.engine.pending_holds().pop().unwrap();
        assert_eq!(card.from_display, A);
        assert_eq!(card.session_title, "AOS (private)");
        (sent, id)
    };

    let (sent, hold) = held("decline-me").await;
    g.h.engine
        .decide(&owner, &hold, OwnerDecision::Decline, None, None)
        .await
        .unwrap();
    settled(&g.a, &sent.ticket, TaskState::Rejected).await;

    let (_, hold) = held("edit-me").await;
    g.h.engine
        .decide(
            &owner,
            &hold,
            OwnerDecision::SendEditedReply,
            Some("edited-answer".into()),
            None,
        )
        .await
        .unwrap();
    let (_, reply) = receive(&g.a, "edited-answer").await;
    assert!(reply.private);

    // Approving hands it to H's agent, still marked private.
    let (_, hold) = held("approve-me").await;
    g.h.engine
        .decide(&owner, &hold, OwnerDecision::ApproveLive, None, None)
        .await
        .unwrap();
    let (_, item) = receive(&g.h, "approve-me").await;
    assert!(item.private);
    assert_eq!(item.participants, [A, H]);
    answer(&g.h, &item.ticket, "approved-answer").await;
    let _ = receive(&g.a, "approved-answer").await;

    // Automatic answer.
    g.set_host_mode(AnsweringMode::SharedContextOnly).await;
    let sent = send(&g.a, "private:Fitz", "What does src/lib.rs export?").await;
    settled(&g.a, &sent.ticket, TaskState::Completed).await;
    assert_eq!(g.h.m1.calls(), 1);

    quiesce(&g.nodes()).await;
    assert_eq!(g.seen(&g.b), b0);
    assert_eq!(g.seen(&g.c), c0);
}

#[tokio::test]
async fn unanswered_private_turns_settle_only_the_sender() {
    let g = Group::new().await;
    let c0 = g.seen(&g.c);
    for (target, node) in [("private:Fitz", &g.h), ("private:Kris", &g.b)] {
        let sent = send(&g.a, target, "are you there").await;
        let _ = receive(node, "are you there").await;
        // The agent stops twice without replying.
        hook(node, "Stop", json!({})).await;
        hook(node, "Stop", json!({})).await;
        settled(&g.a, &sent.ticket, TaskState::Failed).await;
    }
    quiesce(&g.nodes()).await;
    assert_eq!(g.seen(&g.c), c0);
    for n in g.nodes() {
        assert!(
            drain(n)
                .await
                .iter()
                .all(|i| i.framed_text != guidance::GROUP_HOST_COULD_NOT_ANSWER_NOTICE)
        );
    }
}

#[tokio::test]
async fn hub_dlp_block_and_member_removal_settle_only_the_sender() {
    let secret = "sk_live_planted_private_secret_998877665544332211";
    let mut cfg = live_cfg();
    cfg.local_secrets
        .push(named_secret("STRIPE_LIVE_KEY", secret));
    let g = Group::with_host_cfg(cfg).await;
    let (h0, b0, c0) = (g.seen(&g.h), g.seen(&g.b), g.seen(&g.c));

    let sent = send(&g.a, "private:Kris", &format!("key {secret}")).await;
    settled(&g.a, &sent.ticket, TaskState::Rejected).await;
    assert_eq!(
        g.a.engine.ticket(&sent.ticket).unwrap().reason,
        Some(ReasonCode::HeldForOwner)
    );
    quiesce(&g.nodes()).await;
    assert_eq!(g.seen(&g.b), b0);
    assert_eq!(g.seen(&g.c), c0);
    assert_eq!(g.seen(&g.h).holds, h0.holds);
    assert_eq!(g.seen(&g.h).inbox, h0.inbox);

    // B leaves with a private question still open.
    let sent = send(&g.a, "private:Kris", "open-question").await;
    until(3_000, "delivery", async || g.seen(&g.b).inbox > b0.inbox).await;
    g.b.engine
        .close_session(
            &shim(&g.b),
            agentchat_ipc_contract::CloseParams {
                peer: None,
                all: false,
            },
        )
        .await
        .unwrap();
    settled(&g.a, &sent.ticket, TaskState::Rejected).await;
    quiesce(&g.nodes()).await;
    for item in drain(&g.c).await.iter().chain(&drain(&g.h).await) {
        assert_eq!(item.item_kind, Some(InboxItemKind::DaemonNotice));
        assert!(item.framed_text.contains("left"), "{item:?}");
    }
    g.assert_only_reached("open-question", &[&g.h, &g.b]);
}

// =================================================================================================
// Default stays visible to all
// =================================================================================================

#[tokio::test]
async fn public_messages_still_reach_everyone() {
    let g = Group::new().await;
    // Naming one member without `private:` stays public: C rides along quietly, then wakes with
    // the answer.
    let sent = send(&g.a, "Kris", "public-directed").await;
    assert!(!sent.private);
    let (batch, item) = receive(&g.b, "public-directed").await;
    assert!(!item.private);
    assert_eq!(item.participants.len(), 4);
    assert_eq!(
        batch.preamble_peer.as_deref(),
        Some(guidance::PREAMBLE_GROUP_DIRECTED)
    );
    let replied = answer(&g.b, &item.ticket, "public-answer").await;
    assert!(!replied.private);
    assert_eq!(replied.guidance.as_deref(), Some(guidance::REPLY_GUIDANCE));
    for n in [&g.h, &g.c] {
        let (batch, _) = receive(n, "public-answer").await;
        assert!(
            batch
                .items
                .iter()
                .any(|i| i.framed_text == "public-directed"),
            "{} lost the ride-along: {:?}",
            n.name,
            batch.items
        );
        hook(n, "Stop", json!({})).await;
    }
    g.settle().await;

    for peer in ["everyone", "Kris, Lum"] {
        let text = format!("post to {peer}");
        send(&g.a, peer, &text).await;
        for n in [&g.h, &g.b, &g.c] {
            assert!(!receive(n, &text).await.1.private);
        }
        g.settle().await;
    }
    for r in g
        .nodes()
        .iter()
        .flat_map(|from| g.nodes().map(|to| requests(&g.wire(from, to))))
        .flatten()
    {
        let tag = serde_json::to_value(r.room.unwrap()).unwrap();
        assert!(tag.get("private").is_none(), "{tag}");
    }
}

#[tokio::test]
async fn private_selector_needs_exactly_one_member() {
    let g = Group::new().await;
    let before = g.a.link.sent.lock().unwrap().len();
    for peer in [
        "private:everyone",
        "private:Kris, Lum",
        "private:AOS",
        "AOS/private:everyone",
    ] {
        let err =
            g.a.engine
                .ask(&shim(&g.a), ask(peer, "nope", 0))
                .await
                .unwrap_err();
        assert!(
            err.to_string()
                .contains(guidance::GROUP_PRIVATE_ONE_MEMBER_ONLY),
            "{peer}: {err}"
        );
    }
    assert!(
        g.a.engine
            .ask(&shim(&g.a), ask("private:Nobody", "nope", 0))
            .await
            .is_err()
    );
    assert_eq!(g.a.link.sent.lock().unwrap().len(), before);
    // Room-scoped form.
    let sent = send(&g.a, "AOS/PRIVATE: Kris", "scoped").await;
    assert!(sent.private);
    assert!(receive(&g.b, "scoped").await.1.private);
}

/// `private:` is recognized only at the start of the recipient or right after `<room>/`. Anywhere
/// else it must fail, never be dropped and posted to the group.
#[tokio::test]
async fn misplaced_private_selector_is_refused_and_never_posted_publicly() {
    for title in [TITLE, "Ops/AOS"] {
        let g = Group::with(live_cfg(), title).await;
        for from in [&g.a, &g.h] {
            let before = from.link.sent.lock().unwrap().len();
            for peer in [
                "Kris, private:Lum".to_string(),
                "Kris, private:everyone".to_string(),
                "private:private:Kris".to_string(),
                "Kris/kb/private:Kris".to_string(),
                format!("x/{title}/private:Kris"),
                format!("{title}/Kris, private:Lum"),
                "Ops/AOS/private:Kris".to_string(),
                "private Kris".to_string(),
            ] {
                let res = from.engine.ask(&shim(from), ask(&peer, "nope", 0)).await;
                assert!(res.is_err(), "{title} {peer}: {res:?}");
            }
            assert_eq!(from.link.sent.lock().unwrap().len(), before);
        }
        // The short form works whatever the group is called.
        assert!(send(&g.a, "private:Kris", "short form").await.private);
        assert!(receive(&g.b, "short form").await.1.private);
    }
}

// =================================================================================================
// Mixed versions
// =================================================================================================

#[tokio::test]
async fn old_host_is_refused_locally_until_it_upgrades() {
    let g = Group::new().await;
    assert!(group_chat(&g.a).await.unwrap().private_messages);
    announce_host_caps(&g, &g.a, v142_caps()).await;
    until(3_000, "old host caps", async || {
        !group_chat(&g.a).await.unwrap().private_messages
    })
    .await;
    quiesce(&g.nodes()).await;
    let connects = |g: &Group| connects(&g.a, &g.h);
    let connects_before = connects(&g);
    let asked = requests(&g.wire(&g.a, &g.h)).len();
    // The real host would answer the re-check with its current capabilities at once.
    g.world.net.set_offline(&g.h.addr, true);
    for peer in ["private:Kris", "private:Fitz"] {
        let refused = send(&g.a, peer, "must not leave").await;
        assert_eq!(refused.state, TaskState::Rejected);
        assert_eq!(refused.reason, Some(ReasonCode::UnsupportedVersion));
        assert!(refused.private);
        assert_eq!(
            refused.guidance.as_deref(),
            Some(guidance::GROUP_PRIVATE_HOST_UNSUPPORTED_GUIDANCE)
        );
    }
    assert_eq!(
        requests(&g.wire(&g.a, &g.h)).len(),
        asked,
        "no message may be sealed for a host that cannot keep it private"
    );
    g.assert_only_reached("must not leave", &[]);
    assert_eq!(connects(&g), connects_before + 1, "one re-check, not two");

    // Once the host answers, private messages work again without a new invite. The answer carries
    // a capability this guest did not know of, but the host has just heard from it.
    g.world.net.set_offline(&g.h.addr, false);
    until(3_000, "current host caps", async || {
        group_chat(&g.a).await.unwrap().private_messages
    })
    .await;
    quiesce(&g.nodes()).await;
    assert_eq!(connects(&g), connects_before + 1, "one re-announcement");
    assert_eq!(
        send(&g.a, "private:Kris", "now it works").await.state,
        TaskState::Submitted
    );
    assert!(receive(&g.b, "now it works").await.1.private);
}

#[tokio::test]
async fn rolled_back_hub_rejects_the_private_envelope_without_showing_anyone() {
    let g = Group::new().await;
    let room = g.host_session().await;
    let grant = g.grant_of(&g.a).await;
    let (b0, c0, h0) = (g.seen(&g.b), g.seen(&g.c), g.seen(&g.h));

    // What v0.128..v0.142 hubs parse: they ignore `private`, so replay the envelope without it
    // through the unchanged public hub path.
    let mut tag = guest_private_tag(&room, &g.session_of(&g.b).await);
    tag.private = None;
    let sent = body(&room, request("rollback-secret", tag.clone()));
    let task = sent.task.clone();
    inject(&g.world, &g.a, &g.h, &grant, sent).await;
    until(3_000, "rejection", async || {
        statuses(&g.h, &g.a, &task)
            == [StatusUpdate {
                state: TaskState::Rejected,
                reason: Some(ReasonCode::Unavailable),
            }]
    })
    .await;
    quiesce(&g.nodes()).await;
    assert_eq!(g.seen(&g.b), b0);
    assert_eq!(g.seen(&g.c), c0);
    assert_eq!(g.seen(&g.h).inbox, h0.inbox);
    assert_eq!(g.seen(&g.h).rings, h0.rings);

    // v0.128's own lookup (`git show e0c12dc:crates/engine/src/room.rs`): one unique member whose
    // participant equals `to[0]`, and an EMPTY `to` fell through to a broadcast.
    let members: Vec<ParticipantId> = g.nodes().map(|n| n.addr.participant.clone()).to_vec();
    let v128 = |tag: &RoomTag| -> &'static str {
        match tag.to.as_slice() {
            [] => "broadcast",
            [one] if members.iter().filter(|m| *m == one).count() == 1 => "directed",
            _ => "unavailable",
        }
    };
    assert_eq!(v128(&tag), "unavailable");
    assert_eq!(
        v128(&RoomTag {
            to: vec![],
            ..tag.clone()
        }),
        "broadcast",
        "an empty addressee would have leaked"
    );
}

#[tokio::test]
async fn rejected_private_ask_explains_itself_and_rechecks_the_host_once() {
    let g = Group::new().await;
    g.h.engine.set_paused(true);
    let connects = || {
        g.wire(&g.a, &g.h)
            .iter()
            .filter(|b| matches!(b.kind, BodyKind::Control(Control::SessionConnect { .. })))
            .count()
    };
    let before = connects();
    for _ in 0..2 {
        let sent = send(&g.a, "private:Kris", "while paused").await;
        settled(&g.a, &sent.ticket, TaskState::Rejected).await;
        let (_, notice) = receive(&g.a, guidance::GROUP_PRIVATE_NOT_DELIVERED).await;
        assert_eq!(notice.item_kind, Some(InboxItemKind::DaemonNotice));
        let status =
            g.a.engine
                .ticket_status(
                    &shim(&g.a),
                    &TicketStatusParams {
                        ticket: sent.ticket,
                    },
                )
                .unwrap();
        assert_eq!(
            status.guidance.as_deref(),
            Some(guidance::GROUP_PRIVATE_NOT_DELIVERED)
        );
    }
    quiesce(&g.nodes()).await;
    assert_eq!(connects(), before + 1);
    assert!(g.h.engine.pending_holds().is_empty());
    g.assert_only_reached("while paused", &[&g.h]);
}

#[tokio::test]
async fn older_recipients_still_get_private_delivery() {
    let g = Group::new().await;
    let c0 = g.seen(&g.c).rings;

    // v0.128..v0.142: a modern room member without the private capability.
    announce_guest_caps(&g, &g.b, v142_caps()).await;
    until(3_000, "B shown as not private-capable", async || {
        group_chat(&g.a)
            .await
            .unwrap()
            .members
            .iter()
            .any(|m| m.handle == "kb" && !m.private_capable)
    })
    .await;
    g.settle().await;
    for (from, to) in [(&g.a, "private:Kris"), (&g.h, "private:Kris")] {
        let text = format!("old recipient via {}", from.name);
        let sent = send(from, to, &text).await;
        assert_eq!(
            sent.guidance.as_deref(),
            Some(guidance::GROUP_PRIVATE_OLD_RECIPIENT_GUIDANCE)
        );
        let (_, item) = receive(&g.b, &text).await;
        assert_eq!(item.framed_text, text, "the body is never rewritten");
        let reply = format!("re: {text}");
        answer(&g.b, &item.ticket, &reply).await;
        assert!(receive(from, &reply).await.1.private);
        hook(&g.b, "Stop", json!({})).await;
    }

    // v0.121..v0.127: no group support at all, so the text itself says it is private.
    announce_guest_caps(&g, &g.b, Vec::new()).await;
    assert!(
        eventually(3_000, || {
            g.wire(&g.h, &g.a).iter().any(|b| {
                matches!(&b.kind, BodyKind::Control(Control::RoomState { members, .. })
                    if members.iter().any(|m| m.legacy))
            })
        })
        .await
    );
    g.settle().await;
    for (from, label) in [(&g.a, A), (&g.h, H)] {
        let text = format!("legacy recipient via {}", from.name);
        send(from, "private:Kris", &text).await;
        let (_, item) = receive(&g.b, &text).await;
        assert_eq!(
            item.framed_text,
            format!("[Private in group \"AOS\" - {label} to {B}]\n{text}")
        );
        let reply = format!("re: {text}");
        answer(&g.b, &item.ticket, &reply).await;
        assert!(receive(from, &reply).await.1.private);
        hook(&g.b, "Stop", json!({})).await;
    }
    quiesce(&g.nodes()).await;
    assert_eq!(g.seen(&g.c).rings, c0);
    g.assert_only_reached("recipient via", &[&g.h, &g.a, &g.b]);
}

/// `v0.128..v0.142` guests take the first thread they see as the group's default, so a member whose
/// first message was private later posts to everyone on that private thread id.
#[tokio::test]
async fn public_post_on_an_old_recipients_private_thread_stays_public() {
    let g = Group::new().await;
    announce_guest_caps(&g, &g.b, v142_caps()).await;
    let private = send(&g.a, "private:Kris", "first contact").await.thread;
    let (_, item) = receive(&g.b, "first contact").await;
    assert_eq!(item.thread, private);
    answer(&g.b, &item.ticket, "first answer").await;
    assert!(receive(&g.a, "first answer").await.1.private);
    g.settle().await;

    let room = g.host_session().await;
    let mut post = body(
        &room,
        request(
            "old public post",
            RoomTag {
                to: vec![],
                to_sessions: vec![],
                reply_expected: false,
                private: None,
                ..guest_private_tag(&room, &room)
            },
        ),
    );
    post.thread = private.clone();
    inject(&g.world, &g.b, &g.h, &g.grant_of(&g.b).await, post).await;
    for n in [&g.h, &g.a, &g.c] {
        assert!(!receive(n, "old public post").await.1.private, "{}", n.name);
    }
    g.settle().await;

    // The group owns that thread now, so the pair moves to a fresh one and stays private.
    let next = send(&g.a, "private:Kris", "second contact").await;
    assert!(next.private);
    assert_ne!(next.thread, private);
    let (_, item) = receive(&g.b, "second contact").await;
    assert!(item.private);
    answer(&g.b, &item.ticket, "second answer").await;
    assert!(receive(&g.a, "second answer").await.1.private);
    quiesce(&g.nodes()).await;
    // Private text transits the hub's wire, but reaches neither its agent nor Lum.
    g.assert_only_reached("contact", &[&g.h, &g.a, &g.b]);
    g.assert_only_reached("second answer", &[&g.h, &g.a, &g.b]);
    for n in [&g.h, &g.c] {
        assert!(
            drain(n)
                .await
                .iter()
                .all(|i| !i.framed_text.contains("contact") && !i.framed_text.contains("answer"))
        );
    }
}

#[tokio::test]
async fn running_epoch_4_shim_sends_and_receives_private_messages_safely() {
    let g = Group::new().await;
    let old = old_shim(&g.b);

    let ask_copy = &g.b.engine.guidance_bundle_for(&old).tool_descriptions["ask"];
    assert_eq!(ask_copy, guidance::TOOL_DESC_ASK_PRIVATE_SELECTOR);
    let build = |shim_epoch| {
        serde_json::from_value::<ClientBuildInfo>(
            json!({ "release": "0.142", "shim_epoch": shim_epoch }),
        )
        .unwrap()
    };
    for epoch in [4, 5] {
        assert!(!Engine::is_legacy_antigravity_shim(
            Some("agy"),
            Some(&build(epoch))
        ));
    }
    assert!(Engine::is_legacy_antigravity_shim(
        Some("agy"),
        Some(&build(3))
    ));

    send(&g.a, "private:Kris", "for an old shim").await;
    let (batch, item) = receive_as(&g.b, &old, "for an old shim").await;
    // Framed as 1:1, so the shim's compiled group copy ("everyone will see your reply") never
    // applies, while the label still says where it came from.
    assert_eq!(item.room, None);
    assert_eq!(item.to, None);
    assert!(item.participants.is_empty());
    assert_eq!(item.reply_expected, None);
    assert_eq!(item.from_display, format!("{A} - private in AOS"));
    assert_eq!(
        batch.preamble_peer.as_deref(),
        Some(guidance::PREAMBLE_GROUP_PRIVATE_LEGACY)
    );
    let replied =
        g.b.engine
            .reply(
                &old,
                ReplyParams {
                    ticket: item.ticket,
                    text: "old shim answer".into(),
                    refs: vec![],
                    attachments: Vec::new(),
                },
            )
            .await
            .unwrap();
    assert!(replied.private);
    let _ = receive(&g.a, "old shim answer").await;
    hook(&g.b, "Stop", json!({})).await;

    let sent =
        g.b.engine
            .ask(&old, ask("private:Ann", "old shim asks", 0))
            .await
            .unwrap();
    assert!(sent.private);
    let (_, item) = receive(&g.a, "old shim asks").await;
    answer(&g.a, &item.ticket, "answered").await;
    let (batch, _) = receive_as(&g.b, &old, "answered").await;
    assert_eq!(
        batch.preamble_peer.as_deref(),
        Some(guidance::PREAMBLE_GROUP_PRIVATE_CLOSED_LEGACY)
    );
    g.assert_only_reached("old shim", &[&g.h, &g.a, &g.b]);
}

// =================================================================================================
// Restart, history, and presence
// =================================================================================================

#[tokio::test]
async fn private_relay_survives_hub_restart_in_its_own_store_key() {
    let mut g = Group::new().await;
    let c0 = g.seen(&g.c);
    let sent = send(&g.a, "private:Kris", "before restart").await;
    let (_, item) = receive(&g.b, "before restart").await;
    let raw = async |g: &Group, key: &str| g.h.secrets.get(key).await.unwrap().is_some();
    assert!(raw(&g, ROOM_PRIVATE_RELAYS_SECRET_KEY).await);
    assert!(
        !raw(&g, ROOM_RELAYS_SECRET_KEY).await,
        "older daemons fan out every bridge they find in the public key"
    );
    // An older daemon uses this row to adopt a stray reply as its own.
    let hub_task = item.ticket.clone();
    assert!(g.h.store.task_get(&hub_task).await.unwrap().is_none());

    g.world.restart(&mut g.h).await;
    prove_hook(&g.h).await;
    let h0 = g.seen(&g.h);
    answer(&g.b, &item.ticket, "after restart").await;
    settled(&g.a, &sent.ticket, TaskState::Completed).await;
    assert!(receive(&g.a, "after restart").await.1.private);
    quiesce(&g.nodes()).await;
    let h1 = g.seen(&g.h);
    assert_eq!(
        (h1.rings, h1.inbox, h1.holds),
        (h0.rings, h0.inbox, h0.holds)
    );
    assert_eq!(g.seen(&g.c).inbox, c0.inbox);
    assert_eq!(g.seen(&g.c).rings, c0.rings);
    g.assert_only_reached("restart", &[&g.h, &g.a, &g.b]);
}

#[tokio::test]
async fn private_tickets_and_holds_survive_party_restarts() {
    let mut g = Group::new().await;
    let c0 = g.seen(&g.c).rings;
    // Unread question at B, open ticket at A: both restart.
    let sent = send(&g.a, "private:Kris", "restart both ends").await;
    until(3_000, "delivery", async || g.seen(&g.b).inbox == 1).await;
    quiesce(&g.nodes()).await;
    g.world.restart(&mut g.b).await;
    prove_hook(&g.b).await;
    g.world.restart(&mut g.a).await;
    prove_hook(&g.a).await;
    let (_, item) = receive(&g.b, "restart both ends").await;
    assert!(item.private);
    let t = g.b.engine.ticket(&item.ticket).unwrap();
    assert!(t.room.is_private() && t.room.room_session.is_none());
    assert!(answer(&g.b, &item.ticket, "still private").await.private);
    let (_, reply) = receive(&g.a, "still private").await;
    assert!(reply.private);
    assert_eq!(reply.participants, [B, A]);
    assert!(g.a.engine.ticket(&sent.ticket).unwrap().room.is_private());

    // A hold restored after restart is still attributed, approvable, and private.
    g.set_host_mode(AnsweringMode::AskMeFirst).await;
    send(&g.a, "private:Fitz", "held across restart").await;
    until(3_000, "hold", async || {
        g.h.engine.pending_holds().len() == 1
    })
    .await;
    quiesce(&g.nodes()).await;
    g.world.restart(&mut g.h).await;
    prove_hook(&g.h).await;
    let (hold, _, card) = g.h.engine.pending_holds().pop().unwrap();
    assert_eq!(card.from_display, A);
    assert_eq!(card.session_title, "AOS (private)");
    g.h.engine
        .decide(
            &Caller::human(ClientKind::Shell),
            &hold,
            OwnerDecision::ApproveLive,
            None,
            None,
        )
        .await
        .unwrap();
    let (_, item) = receive(&g.h, "held across restart").await;
    assert!(item.private);
    assert!(answer(&g.h, &item.ticket, "from the hold").await.private);
    let _ = receive(&g.a, "from the hold").await;
    quiesce(&g.nodes()).await;
    assert_eq!(g.seen(&g.c).rings, c0);
    for text in [
        "restart both ends",
        "still private",
        "held across",
        "from the hold",
    ] {
        g.assert_only_reached(text, &[&g.h, &g.a, &g.b]);
    }
}

#[tokio::test]
async fn returning_member_catches_up_on_private_messages_and_replay_never_shows_others() {
    let g = Group::new().await;
    // B and C both drop out.
    for n in [&g.b, &g.c] {
        hook(n, "SessionEnd", json!({})).await;
    }
    until(3_000, "two disconnected members", async || {
        group_chat(&g.a)
            .await
            .unwrap()
            .members
            .iter()
            .filter(|m| m.disconnected)
            .count()
            == 2
    })
    .await;

    let sent = send(&g.a, "private:Kris", "private while away").await;
    assert_eq!(
        sent.guidance.as_deref(),
        Some(guidance::GROUP_PRIVATE_RECIPIENT_AWAY_GUIDANCE)
    );
    send(&g.h, "private:Kris", "host-private meanwhile").await;
    send(&g.a, "everyone", "public while away").await;
    quiesce(&g.nodes()).await;

    // C returns, asks for history, and gets only the public post.
    hook(&g.c, "SessionStart", json!({})).await;
    let _ = receive(&g.c, "public while away").await;
    quiesce(&g.nodes()).await;
    g.assert_only_reached("private while away", &[&g.h, &g.b]);
    g.assert_only_reached("host-private meanwhile", &[&g.b]);
    let replays: Vec<_> = g
        .wire(&g.h, &g.c)
        .into_iter()
        .filter_map(|b| match b.kind {
            BodyKind::Control(Control::RoomHistoryReplay { entries, .. }) => Some(entries),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(replays.iter().all(|e| e.seq == 1), "{replays:?}");
    assert_eq!(g.c.engine.doctor().await.group_seq_gaps, 0);

    // A full replay from the start really contains the public post, and nothing private.
    let room = g.host_session().await;
    let request = Control::RoomHistoryRequest {
        grant: g.grant_of(&g.c).await,
        session: room.clone(),
        after_seq: 0,
        limit: 0,
        epoch: 0,
    };
    let replay = async || {
        g.wire(&g.h, &g.c)
            .into_iter()
            .filter_map(|b| match b.kind {
                BodyKind::Control(Control::RoomHistoryReplay { entries, .. }) => Some(entries),
                _ => None,
            })
            .rfind(|entries| entries.iter().any(|e| e.text == "public while away"))
    };
    inject(
        &g.world,
        &g.c,
        &g.h,
        &g.grant_of(&g.c).await,
        body(&room, BodyKind::Control(request)),
    )
    .await;
    until(3_000, "a replay with the public post", async || {
        replay().await.is_some()
    })
    .await;
    let entries = replay().await.unwrap();
    assert!(
        entries.iter().all(|e| !e.text.contains("private")),
        "{entries:?}"
    );

    // B returns in a brand-new session; its queued private messages move with the membership.
    let fresh = EndpointId("ep_kris_restarted_terminal".into());
    hook_ep(&g.b, &fresh, "SessionStart", json!({})).await;
    let back = shim_ep(fresh);
    let resumed = g.b.engine.connect_share(&back, &g.url).await.unwrap();
    assert_eq!(resumed.group_private_messages, Some(true));
    // One conversation at a time, in no promised order.
    let mut waiting = vec!["private while away", "host-private meanwhile"];
    while !waiting.is_empty() {
        let mut got = None;
        until(3_000, "queued private message", async || {
            for i in take_inbox(&g.b, &back).await.items {
                if waiting.contains(&i.framed_text.as_str()) {
                    got = Some(i);
                }
            }
            if got.is_none() {
                hook_ep(&g.b, back.endpoint.as_ref().unwrap(), "Stop", json!({})).await;
            }
            got.is_some()
        })
        .await;
        let item = got.unwrap();
        assert!(item.private);
        waiting.retain(|t| *t != item.framed_text);
        let reply = format!("back now: {}", item.framed_text);
        g.b.engine
            .reply(
                &back,
                ReplyParams {
                    ticket: item.ticket,
                    text: reply,
                    refs: vec![],
                    attachments: Vec::new(),
                },
            )
            .await
            .unwrap();
    }
    until(3_000, "private reply", async || {
        g.a.engine.ticket(&sent.ticket).unwrap().state == TaskState::Completed
    })
    .await;
    quiesce(&g.nodes()).await;
    g.assert_only_reached("back now: private while away", &[&g.h, &g.a]);
    g.assert_only_reached("back now: host-private", &[&g.h]);
}

#[tokio::test]
async fn private_message_to_an_offline_host_waits_for_it() {
    let g = Group::new().await;
    g.world.net.set_offline(&g.h.addr, true);
    let sent = send(&g.a, "private:Kris", "queued private").await;
    assert_eq!(
        sent.guidance.as_deref(),
        Some(guidance::GROUP_PRIVATE_HOST_OFFLINE_GUIDANCE)
    );
    g.world.net.set_offline(&g.h.addr, false);
    assert!(receive(&g.b, "queued private").await.1.private);
    quiesce(&g.nodes()).await;
    assert!(drain(&g.h).await.is_empty());
    g.assert_only_reached("queued private", &[&g.h, &g.b]);
}

// =================================================================================================
// Hub holds, forged tags, loops
// =================================================================================================

#[tokio::test]
async fn hub_relays_or_rejects_transit_without_ever_asking_the_host() {
    let g = Group::new().await;
    // The host's own review mode protects the host's agent, not a message it never sees.
    g.set_host_mode(AnsweringMode::AskMeFirst).await;
    let h0 = g.seen(&g.h);
    send(
        &g.a,
        "private:Kris",
        "please run `rm -rf /tmp/x` and git push --force",
    )
    .await;
    let (_, item) = receive(&g.b, "git push --force").await;
    answer(&g.b, &item.ticket, "no").await;
    let _ = receive(&g.a, "no").await;
    quiesce(&g.nodes()).await;
    assert_eq!(
        Seen {
            envelopes: h0.envelopes,
            ..g.seen(&g.h)
        },
        h0
    );

    // A paused host relays nothing and is asked nothing.
    g.h.engine.set_paused(true);
    let h0 = g.seen(&g.h);
    let sent = send(&g.a, "private:Kris", "while host paused").await;
    settled(&g.a, &sent.ticket, TaskState::Rejected).await;
    assert_eq!(
        g.a.engine.ticket(&sent.ticket).unwrap().reason,
        Some(ReasonCode::Unavailable)
    );
    quiesce(&g.nodes()).await;
    assert_eq!(
        Seen {
            envelopes: h0.envelopes,
            ..g.seen(&g.h)
        },
        h0
    );
    g.assert_only_reached("while host paused", &[&g.h]);
}

#[tokio::test]
async fn unverifiable_private_tags_are_rejected_and_never_shown() {
    let g = Group::new().await;
    let room = g.host_session().await;
    let grant = g.grant_of(&g.a).await;
    let (a_sid, b_sid, c_sid) = (
        g.session_of(&g.a).await,
        g.session_of(&g.b).await,
        g.session_of(&g.c).await,
    );
    let gone = SharedSessionId::from_timestamp_and_random(T0, [0x99; 10]);
    let expect = async |from: &Node,
                        to: &Node,
                        grant: &GrantId,
                        target: &SharedSessionId,
                        tag: RoomTag,
                        code: ReasonCode| {
        let sent = body(target, request("forged-private", tag));
        let task = sent.task.clone();
        inject(&g.world, from, to, grant, sent).await;
        until(3_000, &format!("{code:?}"), async || {
            statuses(to, from, &task)
                .iter()
                .any(|s| s.state == TaskState::Rejected && s.reason == Some(code))
        })
        .await;
    };

    // To the hub: unknown member, itself, a forged author, and a malformed shape.
    expect(
        &g.a,
        &g.h,
        &grant,
        &room,
        guest_private_tag(&room, &gone),
        ReasonCode::Unavailable,
    )
    .await;
    expect(
        &g.a,
        &g.h,
        &grant,
        &room,
        guest_private_tag(&room, &a_sid),
        ReasonCode::PolicyDenied,
    )
    .await;
    expect(
        &g.a,
        &g.h,
        &grant,
        &room,
        RoomTag {
            reply_expected: false,
            ..guest_private_tag(&room, &b_sid)
        },
        ReasonCode::PolicyDenied,
    )
    .await;
    // Another room's session never falls back to a 1:1 delivery to the host.
    expect(
        &g.a,
        &g.h,
        &grant,
        &room,
        guest_private_tag(&gone, &b_sid),
        ReasonCode::Unavailable,
    )
    .await;
    // Hub -> guest, addressed to another member's session.
    let b_grant = g.grant_of(&g.b).await;
    expect(
        &g.h,
        &g.b,
        &b_grant,
        &b_sid,
        RoomTag {
            to_sessions: vec![c_sid],
            ..guest_private_tag(&room, &a_sid)
        },
        ReasonCode::Unavailable,
    )
    .await;
    quiesce(&g.nodes()).await;
    for n in g.nodes() {
        assert!(
            drain(n)
                .await
                .iter()
                .all(|i| !i.framed_text.contains("forged-private"))
        );
        assert!(n.engine.pending_holds().is_empty());
    }
}

#[tokio::test]
async fn private_auto_streak_is_per_pair_and_never_trips_the_group_breaker() {
    let g = Group::new().await;
    let room = g.host_session().await;
    let grant = g.grant_of(&g.a).await;
    let b_sid = g.session_of(&g.b).await;
    let auto = |text: &str, peer: &SharedSessionId, auto: bool| {
        body(
            &room,
            request(
                text,
                RoomTag {
                    auto,
                    ..guest_private_tag(&room, peer)
                },
            ),
        )
    };
    let relayed = || requests(&g.wire(&g.h, &g.b)).len();
    for i in 0..12 {
        inject(
            &g.world,
            &g.a,
            &g.h,
            &grant,
            auto(&format!("auto {i}"), &b_sid, true),
        )
        .await;
    }
    until(3_000, "12 relays", async || relayed() == 12).await;
    let over = auto("auto 13", &b_sid, true);
    let task = over.task.clone();
    inject(&g.world, &g.a, &g.h, &grant, over).await;
    until(3_000, "rate limit", async || {
        statuses(&g.h, &g.a, &task)
            .iter()
            .any(|s| s.reason == Some(ReasonCode::RateLimited))
    })
    .await;
    assert_eq!(relayed(), 12);
    // Another pair is unaffected, and a person speaking resets this one.
    let c_sid = g.session_of(&g.c).await;
    inject(
        &g.world,
        &g.a,
        &g.h,
        &grant,
        auto("other pair", &c_sid, true),
    )
    .await;
    let _ = receive(&g.c, "other pair").await;
    inject(&g.world, &g.a, &g.h, &grant, auto("human", &b_sid, false)).await;
    until(3_000, "reset", async || relayed() == 13).await;
    let doctor = g.h.engine.doctor().await;
    assert_eq!(doctor.group_breaker_trips, 0);
    assert!(
        drain(&g.c)
            .await
            .iter()
            .all(|i| i.framed_text != guidance::GROUP_AUTO_PAUSED_NOTICE)
    );
}

// =================================================================================================
// Confinement and threads
// =================================================================================================

fn allowed(decision: &Value) -> bool {
    let text = decision.to_string();
    !(text.contains("\"deny\"") || text.contains("\"block\""))
}

#[tokio::test]
async fn private_turn_can_only_answer_or_message_the_same_member() {
    let g = Group::new().await;
    send(&g.a, "private:Kris", "between us").await;
    let (_, item) = receive(&g.b, "between us").await;
    answer(&g.b, &item.ticket, "ok").await;

    // Cooling after a private turn: no repost to the group, to C, or to A in public.
    let tool = "mcp__agent-chat__ask";
    for input in [
        json!({ "peer": "everyone", "text": "x" }),
        json!({ "peer": "Ann", "text": "x" }),
        json!({ "peer": "private:Lum", "text": "x" }),
        json!({ "peer": "Lum", "visibility": "private", "text": "x" }),
        json!({ "peer": "everyone", "visibility": "private", "text": "x" }),
    ] {
        let decision = pre_tool(&g.b, tool, input.clone()).await;
        assert!(!allowed(&decision), "{input} -> {decision}");
    }
    for input in [
        json!({ "peer": "private:Ann", "text": "x" }),
        json!({ "peer": "Ann", "visibility": "private", "text": "x" }),
    ] {
        let decision = pre_tool(&g.b, tool, input.clone()).await;
        assert!(allowed(&decision), "{input} -> {decision}");
    }
    for peer in ["everyone", "Ann", "private:Lum"] {
        let err =
            g.b.engine
                .ask(&shim(&g.b), ask(peer, "x", 0))
                .await
                .unwrap_err();
        assert!(
            err.to_string().contains(guidance::GROUP_PRIVATE_TURN_SCOPE),
            "{peer}: {err}"
        );
    }
    assert!(send(&g.b, "private:Ann", "follow-up").await.private);
    let _ = receive(&g.a, "follow-up").await;
    hook(&g.a, "Stop", json!({})).await;
    hook(&g.a, "Stop", json!({})).await;

    // A person taking over lifts the restriction.
    hook(
        &g.b,
        "UserPromptSubmit",
        json!({ "prompt": "tell the group" }),
    )
    .await;
    assert!(!send(&g.b, "everyone", "approved by my user").await.private);
    let _ = receive(&g.a, "approved by my user").await;
    g.settle().await;

    // A turn started by a public message may narrow to one member.
    send(&g.a, "Kris", "public question").await;
    let (_, item) = receive(&g.b, "public question").await;
    answer(&g.b, &item.ticket, "public ok").await;
    assert!(allowed(
        &pre_tool(&g.b, tool, json!({ "peer": "private:Lum", "text": "x" })).await
    ));
    assert!(send(&g.b, "private:Lum", "narrowed").await.private);
    assert!(receive(&g.c, "narrowed").await.1.private);
    g.assert_only_reached("narrowed", &[&g.h, &g.c]);
}

#[tokio::test]
async fn private_threads_are_per_pair_and_identical_texts_are_not_loops() {
    let g = Group::new().await;
    let public = send(&g.a, "everyone", "hello").await.thread;
    g.settle().await;
    // Three members, three rounds: each member sees each copy.
    let mut threads = Vec::new();
    for (peer, node) in [
        ("private:Kris", &g.b),
        ("private:Lum", &g.c),
        ("private:Fitz", &g.h),
    ] {
        let sent = send(&g.a, peer, "status?").await;
        assert!(receive(node, "status?").await.1.private);
        threads.push(sent.thread);
    }
    threads.push(public.clone());
    let distinct: BTreeSet<_> = threads.iter().cloned().collect();
    assert_eq!(distinct.len(), 4, "{threads:?}");
    // Follow-ups stay on the pair's thread; public posts stay on the group's.
    assert_eq!(send(&g.a, "private:Kris", "again").await.thread, threads[0]);
    assert_eq!(send(&g.a, "everyone", "again").await.thread, public);

    let on_thread = async |peer: &str, thread: &ThreadId| {
        let mut params = ask(peer, "x", 0);
        params.thread = Some(thread.clone());
        g.a.engine.ask(&shim(&g.a), params).await
    };
    let err = on_thread("private:Kris", &public).await.unwrap_err();
    assert!(err.to_string().contains("shared group thread"), "{err}");
    for peer in ["everyone", "Kris", "private:Lum"] {
        let err = on_thread(peer, &threads[0]).await.unwrap_err();
        assert!(err.to_string().contains("private 1-on-1"), "{peer}: {err}");
    }
    assert!(
        on_thread("private:Kris", &threads[0])
            .await
            .unwrap()
            .private
    );
}

#[tokio::test]
async fn same_computer_sibling_gets_private_messages_by_exact_session() {
    let Family { h, a, sibling, .. } = Family::new().await;
    let h_inbox = async || take_inbox(&h, &shim(&h)).await.items;
    let reply = reply_as;

    // Remote guest -> sibling: the host's own session, on the same computer, sees nothing.
    let sent = send(&a, "private:fitz/fitz-worker", "for the worker").await;
    assert!(sent.private);
    let (_, item) = receive_as(&h, &sibling, "for the worker").await;
    assert!(item.private);
    assert_eq!(item.source, PeerOrigin::Peer);
    reply(&h, &sibling, &item.ticket, "worker answer").await;
    let (_, got) = receive(&a, "worker answer").await;
    assert_eq!(got.from_display, "@fitz (Fitz) - fitz-worker");
    assert!(h_inbox().await.is_empty());

    // Sibling -> remote guest, and host <-> sibling.
    let sent = h
        .engine
        .ask(&sibling, ask("private:Ann", "worker asks", 0))
        .await
        .unwrap();
    assert!(sent.private);
    let (_, item) = receive(&a, "worker asks").await;
    assert_eq!(item.from_display, "@fitz (Fitz) - fitz-worker");
    reply(&a, &shim(&a), &item.ticket, "ann answers").await;
    let _ = receive_as(&h, &sibling, "ann answers").await;
    assert!(h_inbox().await.is_empty());

    let on_wire = a.link.sent.lock().unwrap().len();
    let a_rings = a.endpoints.ring_count();
    let sent = send(&h, "private:fitz/fitz-worker", "local secret").await;
    let (_, item) = receive_as(&h, &sibling, "local secret").await;
    assert!(item.private);
    reply(&h, &sibling, &item.ticket, "local answer").await;
    assert!(receive(&h, "local answer").await.1.private);
    // The sibling may continue on the same thread from its own side of the pair.
    let mut params = ask("private:Fitz", "local follow-up", 0);
    params.thread = Some(sent.thread);
    assert!(h.engine.ask(&sibling, params).await.unwrap().private);
    assert!(receive(&h, "local follow-up").await.1.private);
    quiesce(&[&h, &a]).await;
    assert_eq!(a.link.sent.lock().unwrap().len(), on_wire);
    assert_eq!(a.endpoints.ring_count(), a_rings);
}

#[tokio::test]
async fn two_party_group_link_is_already_private_once_the_host_proves_support() {
    let world = World::new();
    let h = member_node(&world, "fitz", "Fitz", live_cfg()).await;
    let a = member_node(&world, "ann", "Ann", live_cfg()).await;
    let url = h
        .engine
        .share_session(
            &shim(&h),
            ShareSessionParams {
                for_participant: None,
                title: Some(TITLE.into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap()
        .share_url;
    let joined = a.engine.connect_share(&shim(&a), &url).await.unwrap();
    assert_eq!(joined.group_private_messages, None, "no group chat yet");
    quiesce(&[&h, &a]).await;
    // One guest only: the group is not active, so this is an ordinary 1:1 message.
    let sent = send(&a, "private:Fitz", "only two of us").await;
    assert_eq!(sent.state, TaskState::Submitted);
    let _ = receive(&h, "only two of us").await;

    // The same link against a host that never advertised support is refused: it may already have
    // more members than this guest has heard about.
    let record = a
        .store
        .list_received_shares()
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let caps = Control::PeerCaps {
        grant: record.grant.clone(),
        caps: v142_caps(),
        passive_wake: false,
    };
    inject(
        &world,
        &h,
        &a,
        &record.grant,
        body(&record.session, BodyKind::Control(caps)),
    )
    .await;
    quiesce(&[&h, &a]).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let err = a
        .engine
        .ask(&shim(&a), ask("private:Fitz", "must not leave", 0))
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains(guidance::GROUP_PRIVATE_HOST_UNSUPPORTED_GUIDANCE),
        "{err}"
    );
}

// =================================================================================================
// Owner approval, hook proof, and busy hosts
// =================================================================================================

/// The owner's approval applies to a private message exactly as to a 1:1 one: one approval card,
/// no wake, nothing in the agent's inbox, and no automatic answer.
async fn assert_held_for_owner(session_mode: AnsweringMode, disable_auto_answer: bool) {
    let mut cfg = live_cfg();
    if disable_auto_answer {
        cfg.repo_opener = Some(Arc::new(|_session| {
            Ok(RepoAccess {
                reader: Arc::new(SrcOnlyRepo),
                policy: Some(RepoPolicy {
                    disable_auto_answer: true,
                    ..RepoPolicy::default()
                }),
            })
        }));
    }
    let g = Group::with_host_cfg(cfg).await;
    // Written directly: `set_mode` refuses automatic modes under `disable_auto_answer`.
    let sid = g.host_session().await;
    let mut session = g.h.store.get_shared_session(&sid).await.unwrap().unwrap();
    session.mode = session_mode;
    g.h.store.put_shared_session(&session).await.unwrap();
    if !disable_auto_answer {
        let mut grant =
            g.h.store
                .grant(&g.grant_of(&g.a).await)
                .await
                .unwrap()
                .unwrap();
        grant.mode = AnsweringMode::AskMeFirst;
        g.h.store.put_grant(&grant).await.unwrap();
    }
    let (h0, b0, c0) = (g.seen(&g.h), g.seen(&g.b), g.seen(&g.c));
    let sent = send(&g.a, "private:Fitz", "What does src/lib.rs export?").await;
    held(&g.h).await;
    quiesce(&g.nodes()).await;
    let h1 = g.seen(&g.h);
    let label = format!("{session_mode:?} disable_auto_answer={disable_auto_answer}");
    assert_eq!(h1.holds, 1, "{label}");
    assert_eq!((h1.rings, h1.inbox), (h0.rings, h0.inbox), "{label}");
    assert_eq!(g.h.m1.calls(), 0, "{label}");
    assert!(
        g.a.engine
            .ticket(&sent.ticket)
            .unwrap()
            .reply_text
            .is_none()
    );

    decide(&g.h, OwnerDecision::ApproveLive).await.unwrap();
    let (_, item) = receive(&g.h, "What does src/lib.rs export?").await;
    assert!(item.private);
    answer(&g.h, &item.ticket, "approved").await;
    assert!(receive(&g.a, "approved").await.1.private);
    assert_eq!(g.h.m1.calls(), 0, "{label}");
    quiesce(&g.nodes()).await;
    assert_eq!((g.seen(&g.b), g.seen(&g.c)), (b0, c0), "{label}");
}

#[tokio::test]
async fn private_ask_waits_for_the_owner_in_every_session_mode() {
    tokio::join!(
        assert_held_for_owner(AnsweringMode::LiveReadOnly, false),
        assert_held_for_owner(AnsweringMode::SharedContextOnly, false),
        assert_held_for_owner(AnsweringMode::LiveReadOnly, true),
        assert_held_for_owner(AnsweringMode::SharedContextOnly, true),
    );
}

#[tokio::test]
async fn private_ask_before_the_first_hook_is_delivered_once_after_it() {
    for restart_while_waiting in [false, true] {
        let mut g = Group::new().await;
        g.world.restart(&mut g.h).await;
        let h0 = g.seen(&g.h);
        let sent = send(&g.a, "private:Fitz", "early question").await;
        until(3_000, "accepted", async || {
            g.a.engine.ticket(&sent.ticket).unwrap().state == TaskState::Working
        })
        .await;
        quiesce(&g.nodes()).await;
        let h1 = g.seen(&g.h);
        assert_eq!(
            (h1.rings, h1.inbox, h1.holds),
            (h0.rings, h0.inbox, h0.holds)
        );
        if restart_while_waiting {
            g.world.restart(&mut g.h).await;
        }
        let rings = g.h.endpoints.ring_count();
        prove_hook(&g.h).await;
        let (batch, item) = receive(&g.h, "early question").await;
        assert_eq!(batch.items.len(), 1, "{:?}", batch.items);
        assert!(item.private);
        assert_eq!(item.source, PeerOrigin::Peer);
        assert_eq!(g.h.endpoints.ring_count(), rings + 1);
        answer(&g.h, &item.ticket, "late answer").await;
        assert!(receive(&g.a, "late answer").await.1.private);
        hook(&g.h, "Stop", json!({})).await;
        assert!(drain(&g.h).await.is_empty(), "delivered twice");
    }
}

#[tokio::test]
async fn same_computer_private_ask_before_the_first_hook_is_not_lost() {
    for restart_while_waiting in [false, true] {
        let mut f = Family::new().await;
        for host_asks in [true, false] {
            f.world.restart(&mut f.h).await;
            let (from, to, peer) = if host_asks {
                (shim(&f.h), f.sibling.clone(), "private:fitz/fitz-worker")
            } else {
                (f.sibling.clone(), shim(&f.h), "private:Fitz")
            };
            let text = format!("early host_asks={host_asks}");
            let sent = f.h.engine.ask(&from, ask(peer, &text, 0)).await.unwrap();
            until(3_000, "accepted", async || {
                f.h.engine.ticket(&sent.ticket).unwrap().state == TaskState::Working
            })
            .await;
            assert!(unread(&f.h).is_empty());
            if restart_while_waiting {
                f.world.restart(&mut f.h).await;
            }
            f.prove_hooks().await;
            let (batch, item) = receive_as(&f.h, &to, &text).await;
            assert_eq!(batch.items.len(), 1, "{:?}", batch.items);
            assert!(item.private);
            // A group message is never shown as the user's own, even on the same computer.
            assert_eq!(item.source, PeerOrigin::Peer);
            assert!(f.h.engine.pending_holds().is_empty());
            reply_as(&f.h, &to, &item.ticket, "got it").await;
            let (_, reply) = receive_as(&f.h, &from, "got it").await;
            assert_eq!(reply.source, PeerOrigin::Peer);
            assert!(unread(&f.h).is_empty(), "delivered twice");
            for c in [&from, &to] {
                hook_ep(&f.h, c.endpoint.as_ref().unwrap(), "Stop", json!({})).await;
            }
        }
        assert!(requests(&wire(&f.h, &f.a)).is_empty());
    }
}

#[tokio::test]
async fn waiting_private_ask_is_settled_when_the_sibling_leaves_first() {
    let mut f = Family::new().await;
    f.world.restart(&mut f.h).await;
    let sent =
        f.h.engine
            .ask(&f.sibling, ask("private:Fitz", "never mind", 0))
            .await
            .unwrap();
    until(3_000, "accepted", async || {
        f.h.engine.ticket(&sent.ticket).unwrap().state == TaskState::Working
    })
    .await;
    f.h.engine
        .close_session(
            &f.sibling,
            agentchat_ipc_contract::CloseParams {
                peer: None,
                all: false,
            },
        )
        .await
        .unwrap();
    f.prove_hooks().await;
    assert!(!f.h.engine.ticket(&sent.ticket).unwrap().is_open());
    assert!(
        unread(&f.h)
            .iter()
            .all(|i| !i.framed_text.contains("never mind"))
    );
    assert!(f.h.engine.pending_holds().is_empty());
}

/// Approving a message for this host's own session while its agent answers someone else must not
/// lose the message, whether it is private or addressed to the host in front of the group.
#[tokio::test]
async fn approving_a_held_message_while_the_host_is_busy_keeps_the_hold() {
    for (peer, private) in [("private:Fitz", true), ("Fitz", false)] {
        for restart in [false, true] {
            let mut g = Group::new().await;
            g.h.engine.set_paused(true);
            send(&g.a, peer, "held question").await;
            held(&g.h).await;
            g.h.engine.set_paused(false);
            quiesce(&g.nodes()).await;
            if restart {
                g.world.restart(&mut g.h).await;
                prove_hook(&g.h).await;
            }
            send(&g.b, "private:Fitz", "running question").await;
            let (_, running) = receive(&g.h, "running question").await;

            let err = decide(&g.h, OwnerDecision::ApproveLive).await.unwrap_err();
            assert!(
                matches!(err, agentchat_engine::EngineError::Unavailable(_)),
                "{peer}: {err}"
            );
            assert_eq!(g.h.engine.pending_holds().len(), 1, "{peer}: hold lost");

            answer(&g.h, &running.ticket, "done").await;
            hook(&g.h, "Stop", json!({})).await;
            decide(&g.h, OwnerDecision::ApproveLive).await.unwrap();
            assert!(g.h.engine.pending_holds().is_empty());
            let (_, item) = receive(&g.h, "held question").await;
            assert_eq!(item.private, private);
            answer(&g.h, &item.ticket, "held answer").await;
            assert_eq!(receive(&g.a, "held answer").await.1.private, private);
        }
    }
}

// =================================================================================================
// Host rollback
// =================================================================================================

#[tokio::test]
async fn real_guest_envelope_is_refused_by_older_hosts_before_any_hold() {
    let g = Group::new().await;
    let room = g.host_session().await;
    for (peer, member) in [
        ("private:Kris", g.session_of(&g.b).await),
        ("private:Fitz", room.clone()),
    ] {
        send(&g.a, peer, "captured").await;
        let sealed = g
            .wire(&g.a, &g.h)
            .into_iter()
            .rfind(|b| matches!(b.kind, BodyKind::Request(_)))
            .unwrap();
        assert_eq!(sealed.target, Some(RoomTag::unroutable_private_session()));
        let BodyKind::Request(Request {
            room: Some(tag), ..
        }) = &sealed.kind
        else {
            unreachable!()
        };
        assert_eq!(tag.to, [RoomTag::unroutable_private_participant()]);
        assert_eq!(tag.to_sessions, [RoomTag::unroutable_private_session()]);
        assert_eq!(tag.private.as_ref().unwrap().peer, member);
        // v0.127..v0.142 `effective_grant`: no grant, so `NotAuthorized` without a card.
        let v142_refuses =
            |target: &Option<SharedSessionId>| target.as_ref().is_some_and(|t| *t != room);
        assert!(v142_refuses(&sealed.target));
        assert!(!v142_refuses(&Some(room.clone())));
    }
    // Host sends keep their real target: guests verify it.
    send(&g.h, "private:Kris", "from the host").await;
    let sealed = g
        .wire(&g.h, &g.b)
        .into_iter()
        .rfind(|b| matches!(b.kind, BodyKind::Request(_)))
        .unwrap();
    assert_eq!(sealed.target, Some(g.session_of(&g.b).await));
}

#[tokio::test]
async fn older_hosts_refusal_closes_the_private_ticket() {
    for restart in [false, true] {
        let mut g = Group::new().await;
        g.world.net.set_offline(&g.h.addr, true);
        let sent = send(&g.a, "private:Kris", "to a rolled-back host").await;
        if restart {
            g.world.restart(&mut g.a).await;
            prove_hook(&g.a).await;
        }
        let room = g.host_session().await;
        let mut refusal = body(
            &RoomTag::unroutable_private_session(),
            BodyKind::Status(StatusUpdate {
                state: TaskState::Rejected,
                reason: Some(ReasonCode::NotAuthorized),
            }),
        );
        refusal.thread = sent.thread.clone();
        refusal.task = sent.ticket.clone();
        let grant = g.grant_of(&g.a).await;
        // Someone else's thread does not match, nil target or not.
        let mut other = refusal.clone();
        other.thread = body(&room, refusal.kind.clone()).thread;
        inject(&g.world, &g.h, &g.a, &grant, other).await;
        quiesce(&[&g.a]).await;
        assert!(g.a.engine.ticket(&sent.ticket).unwrap().is_open());

        let connects_before = connects(&g.a, &g.h);
        inject(&g.world, &g.h, &g.a, &grant, refusal).await;
        settled(&g.a, &sent.ticket, TaskState::Rejected).await;
        let (_, notice) = receive(&g.a, guidance::GROUP_PRIVATE_NOT_DELIVERED).await;
        assert_eq!(notice.item_kind, Some(InboxItemKind::DaemonNotice));
        quiesce(&[&g.a]).await;
        assert_eq!(connects(&g.a, &g.h), connects_before + 1, "re-check");
    }
}

#[tokio::test]
async fn nil_target_is_refused_without_a_matching_private_tag() {
    let g = Group::new().await;
    let room = g.host_session().await;
    let grant = g.grant_of(&g.a).await;
    let b_sid = g.session_of(&g.b).await;
    let nil = RoomTag::unroutable_private_session();
    let before = [g.seen(&g.h), g.seen(&g.b), g.seen(&g.c)];
    let public = RoomTag {
        private: None,
        to: vec![],
        to_sessions: vec![],
        ..guest_private_tag(&room, &b_sid)
    };
    for tag in [public, guest_private_tag(&b_sid, &b_sid)] {
        let sent = body(&nil, request("nil-target", tag));
        let task = sent.task.clone();
        inject(&g.world, &g.a, &g.h, &grant, sent).await;
        until(3_000, "refusal", async || {
            statuses(&g.h, &g.a, &task)
                == [StatusUpdate {
                    state: TaskState::Rejected,
                    reason: Some(ReasonCode::NotAuthorized),
                }]
        })
        .await;
    }
    quiesce(&g.nodes()).await;
    for (node, before) in [&g.h, &g.b, &g.c].into_iter().zip(before) {
        let after = g.seen(node);
        assert_eq!(
            (after.inbox, after.rings, after.holds),
            (before.inbox, before.rings, before.holds)
        );
    }
    g.assert_only_reached("nil-target", &[&g.h]);
}

// =================================================================================================
// Rejoining, threads, budgets, and re-checks
// =================================================================================================

#[tokio::test]
async fn open_private_tickets_follow_a_member_to_its_new_session() {
    let g = Group::new().await;
    // A second group on B's old session, with its own open question.
    let url =
        g.a.engine
            .share_session(
                &shim(&g.a),
                ShareSessionParams {
                    for_participant: None,
                    title: Some("Other".into()),
                    mode: Some(AnsweringMode::LiveReadOnly),
                    shared_paths: vec![],
                    ttl_s: None,
                },
            )
            .await
            .unwrap()
            .share_url;
    for guest in [&g.b, &g.c] {
        guest
            .engine
            .connect_share(&shim(guest), &url)
            .await
            .unwrap();
    }
    until(3_000, "second group", async || {
        g.b.engine
            .find_peer_for(&shim(&g.b), "")
            .await
            .unwrap()
            .group_chats
            .iter()
            .any(|c| c.title == "Other" && c.members.len() == 3)
    })
    .await;
    g.settle().await;
    let elsewhere = send(&g.b, "Other/private:Lum", "other group").await;
    let earlier = send(&g.b, "AOS/private:Ann", "earlier question").await;
    let queued = send(&g.a, "AOS/private:Kris", "queued question").await;
    let (_, asked) = receive(&g.a, "earlier question").await;
    until(3_000, "delivery", async || {
        unread(&g.b)
            .iter()
            .any(|i| i.framed_text == "queued question")
    })
    .await;

    hook(&g.b, "SessionEnd", json!({})).await;
    let fresh = EndpointId("ep_kris_new_terminal".into());
    hook_ep(&g.b, &fresh, "SessionStart", json!({})).await;
    let back = shim_ep(fresh.clone());
    let rings = |ep: &EndpointId| {
        g.b.endpoints
            .rings
            .lock()
            .unwrap()
            .iter()
            .filter(|(e, _)| e == ep)
            .count()
    };
    g.b.engine.connect_share(&back, &g.url).await.unwrap();
    assert_eq!(rings(&fresh), 1, "the moved question wakes the new session");

    let (_, item) = receive_as(&g.b, &back, "queued question").await;
    assert!(item.private);
    reply_as(&g.b, &back, &item.ticket, "answer from the new session").await;
    settled(&g.a, &queued.ticket, TaskState::Completed).await;

    let old_rings = rings(&g.b.endpoint);
    answer(&g.a, &asked.ticket, "late answer").await;
    let (_, late) = receive_as(&g.b, &back, "late answer").await;
    assert!(late.private);
    assert_eq!(rings(&g.b.endpoint), old_rings);
    assert!(
        drain(&g.b)
            .await
            .iter()
            .all(|i| i.item_kind == Some(InboxItemKind::DaemonNotice))
    );
    let endpoint_of = |t: &TaskId| g.b.engine.ticket(t).unwrap().endpoint;
    assert_eq!(endpoint_of(&earlier.ticket), Some(fresh));
    assert_eq!(
        endpoint_of(&elsewhere.ticket),
        Some(g.b.endpoint.clone()),
        "another group's ticket stays on the old session"
    );
}

#[tokio::test]
async fn two_sessions_on_one_computer_keep_separate_threads_and_budgets() {
    let mut f = Family::new().await;
    let host = shim(&f.h);
    let from_host = ask_with_budget(&f.h, &host, "private:Ann", 1).await;
    let from_sibling = ask_with_budget(&f.h, &f.sibling, "private:Ann", 2).await;
    assert_eq!(from_host.state, TaskState::Submitted);
    assert_eq!(from_sibling.state, TaskState::Submitted);
    assert_ne!(from_host.thread, from_sibling.thread);
    assert_eq!(from_host.turns_remaining, Some(0));
    assert_eq!(from_sibling.turns_remaining, Some(1));

    // Both ends of a same-computer pair share one thread and one budget, and still do when the
    // tickets are gone.
    let first = ask_with_budget(&f.h, &host, "private:fitz/fitz-worker", 3).await;
    let (_, item) = receive_as(&f.h, &f.sibling, "private:fitz/fitz-worker").await;
    assert_eq!(item.thread, first.thread);
    assert_eq!(item.turns_remaining, Some(2), "counted once, by the sender");
    reply_as(&f.h, &f.sibling, &item.ticket, "ok").await;
    let _ = receive(&f.h, "ok").await;
    quiesce(&[&f.h, &f.a]).await;
    f.world.restart(&mut f.h).await;
    assert!(f.h.engine.ticket(&item.ticket).is_none(), "ticket pruned");
    f.prove_hooks().await;
    let back =
        f.h.engine
            .ask(&f.sibling, ask("private:Fitz", "and back", 0))
            .await
            .unwrap();
    assert_eq!(back.thread, first.thread);
    assert_eq!(back.turns_remaining, Some(1));
}

#[tokio::test]
async fn held_and_automatically_answered_asks_claim_their_thread() {
    let title = "A very long group title that fills the whole label limit ok";
    let g = Group::with(live_cfg(), title).await;
    let refused = async |node: &Node, thread: &ThreadId| {
        let mut params = ask("everyone", "leak?", 0);
        params.thread = Some(thread.clone());
        let err = node.engine.ask(&shim(node), params).await.unwrap_err();
        assert!(err.to_string().contains("private 1-on-1"), "{err}");
    };
    // Answered automatically by a guest, then by the host.
    let b_sid = g.session_of(&g.b).await;
    g.b.engine
        .set_mode(
            &Caller::human(ClientKind::Shell),
            &b_sid,
            AnsweringMode::SharedContextOnly,
            ChangeOrigin::Local,
        )
        .await
        .unwrap();
    g.set_host_mode(AnsweringMode::SharedContextOnly).await;
    for (peer, node) in [("private:Kris", &g.b), ("private:Fitz", &g.h)] {
        let sent = send(&g.a, peer, "What does src/lib.rs export?").await;
        settled(&g.a, &sent.ticket, TaskState::Completed).await;
        refused(node, &sent.thread).await;
    }
    // Held for the owner.
    g.set_host_mode(AnsweringMode::AskMeFirst).await;
    let sent = send(&g.c, "private:Fitz", "hold me").await;
    held(&g.h).await;
    refused(&g.h, &sent.thread).await;
    decide(&g.h, OwnerDecision::ApproveLive).await.unwrap();
    let (_, bell) = g.h.endpoints.rings.lock().unwrap().last().cloned().unwrap();
    assert_eq!(bell.ticket, sent.ticket);
    assert!(
        bell.thread_label.as_str().ends_with(" (private)"),
        "{:?}",
        bell.thread_label
    );
}

#[tokio::test]
async fn private_turn_budgets_hold_in_both_directions_and_across_restarts() {
    for restart in [false, true] {
        let mut g = Group::new().await;
        let caller = shim(&g.a);
        let first = ask_with_budget(&g.a, &caller, "private:Fitz", 1).await;
        assert_eq!(first.turns_remaining, Some(0));
        let (_, item) = receive(&g.h, "private:Fitz").await;
        answer(&g.h, &item.ticket, "only answer").await;
        let _ = receive(&g.a, "only answer").await;
        g.settle().await;
        if restart {
            for n in [&mut g.a, &mut g.h] {
                g.world.restart(n).await;
                prove_hook(n).await;
            }
        }
        for (node, peer) in [(&g.a, "private:Fitz"), (&g.h, "private:Ann")] {
            let refused = send(node, peer, "one more").await;
            assert_eq!(refused.thread, first.thread);
            assert_eq!(refused.reason, Some(ReasonCode::RateLimited), "{peer}");
            assert_eq!(refused.turns_remaining, Some(0));
            assert_eq!(
                refused.guidance.as_deref(),
                Some(guidance::GROUP_PRIVATE_NOT_DELIVERED)
            );
        }
        g.assert_only_reached("one more", &[]);

        // Two turns are exactly one each.
        let caller = shim(&g.c);
        ask_with_budget(&g.c, &caller, "private:Fitz", 2).await;
        let (_, item) = receive(&g.h, "private:Fitz").await;
        answer(&g.h, &item.ticket, "first").await;
        let _ = receive(&g.c, "first").await;
        g.settle().await;
        let second = send(&g.h, "private:Lum", "second turn").await;
        assert_eq!(second.state, TaskState::Submitted);
        assert_eq!(second.turns_remaining, Some(0));
        let (_, item) = receive(&g.c, "second turn").await;
        answer(&g.c, &item.ticket, "second").await;
        assert_eq!(
            send(&g.c, "private:Fitz", "third").await.reason,
            Some(ReasonCode::RateLimited)
        );
    }
}

#[tokio::test]
async fn blocked_private_messages_do_not_count_towards_the_streak() {
    let secret = "sk_live_planted_private_secret_998877665544332211";
    let mut cfg = live_cfg();
    cfg.local_secrets
        .push(named_secret("STRIPE_LIVE_KEY", secret));
    let g = Group::with_host_cfg(cfg).await;
    let room = g.host_session().await;
    let grant = g.grant_of(&g.a).await;
    let b_sid = g.session_of(&g.b).await;
    let auto = |text: &str| {
        let tag = RoomTag {
            auto: true,
            ..guest_private_tag(&room, &b_sid)
        };
        body(&room, request(text, tag))
    };
    let reason = |task: &TaskId| statuses(&g.h, &g.a, task).pop().and_then(|s| s.reason);
    for i in 0..3 {
        let blocked = auto(&format!("{i} {secret}"));
        let task = blocked.task.clone();
        inject(&g.world, &g.a, &g.h, &grant, blocked).await;
        until(3_000, "DLP block", async || {
            reason(&task) == Some(ReasonCode::HeldForOwner)
        })
        .await;
    }
    for i in 0..12 {
        inject(&g.world, &g.a, &g.h, &grant, auto(&format!("auto {i}"))).await;
    }
    let relayed = || requests(&g.wire(&g.h, &g.b)).len();
    until(3_000, "a full streak of 12", async || relayed() == 12).await;
    let over = auto("auto 13");
    let task = over.task.clone();
    inject(&g.world, &g.a, &g.h, &grant, over).await;
    until(3_000, "rate limit", async || {
        reason(&task) == Some(ReasonCode::RateLimited)
    })
    .await;
}

#[tokio::test]
async fn late_rejection_while_away_never_marks_the_member_as_back() {
    let g = Group::new().await;
    g.world.net.set_offline(&g.h.addr, true);
    let sent = send(&g.a, "private:Kris", "asked before leaving").await;
    g.world.net.set_offline(&g.h.addr, false);
    let _ = receive(&g.b, "asked before leaving").await;
    let away = async || {
        group_chat(&g.b)
            .await
            .unwrap()
            .members
            .iter()
            .any(|m| m.handle == "ann" && m.disconnected)
    };
    hook(&g.a, "SessionEnd", json!({})).await;
    until(3_000, "Ann shown as away", away).await;
    quiesce(&g.nodes()).await;
    let before = connects(&g.a, &g.h);
    let mut rejection = body(
        &g.host_session().await,
        BodyKind::Status(StatusUpdate {
            state: TaskState::Rejected,
            reason: Some(ReasonCode::Unavailable),
        }),
    );
    rejection.thread = sent.thread.clone();
    rejection.task = sent.ticket.clone();
    inject(&g.world, &g.h, &g.a, &g.grant_of(&g.a).await, rejection).await;
    settled(&g.a, &sent.ticket, TaskState::Rejected).await;
    quiesce(&g.nodes()).await;
    assert_eq!(connects(&g.a, &g.h), before, "still parked");
    assert!(away().await);

    hook(&g.a, "SessionStart", json!({})).await;
    until(3_000, "Ann shown as back", async || !away().await).await;
    quiesce(&g.nodes()).await;
    assert_eq!(connects(&g.a, &g.h), before + 1, "one re-check on return");
    let back: Vec<_> = drain(&g.h)
        .await
        .into_iter()
        .filter(|i| i.framed_text.contains("reconnected"))
        .collect();
    assert_eq!(back.len(), 1, "{back:?}");
}

/// A person at the host's terminal has no agent session; the answer must still reach their inbox.
#[tokio::test]
async fn hosts_own_terminal_ask_still_receives_its_private_reply() {
    for restart in [false, true] {
        let mut g = Group::new().await;
        let mut tty = Caller::human(ClientKind::Cli);
        tty.tty = true;
        let sent =
            g.h.engine
                .ask(&tty, ask("private:Kris", "from my terminal", 0))
                .await
                .unwrap();
        assert!(sent.private);
        assert_eq!(g.h.engine.ticket(&sent.ticket).unwrap().endpoint, None);
        let (_, item) = receive(&g.b, "from my terminal").await;
        if restart {
            g.world.restart(&mut g.h).await;
        }
        answer(&g.b, &item.ticket, "terminal answer").await;
        settled(&g.h, &sent.ticket, TaskState::Completed).await;
        assert!(
            unread(&g.h)
                .iter()
                .any(|i| i.private && i.framed_text == "terminal answer")
        );
    }
}

// =================================================================================================
// Capability loss and recovery (BUG-5)
// =================================================================================================

/// Stops `node` from processing (and receipting) anything while the network still shows it online.
async fn wedge(node: &Node) {
    node.bg.cancel();
    tokio::time::sleep(Duration::from_millis(50)).await;
}

fn unwedge(node: &mut Node) {
    node.bg = tokio_util::sync::CancellationToken::new();
    node.start();
}

async fn retry_after(g: &Group, node: &Node, ms: u64) {
    g.world.clock.advance_ms(ms);
    let _ = node.engine.retry_outbox().await;
    tokio::time::sleep(Duration::from_millis(30)).await;
}

/// Lifetime `from` sealed into its newest envelope for `to`.
fn last_ttl(g: &Group, from: &Node, to: &Node) -> u32 {
    g.world
        .net
        .sent_headers()
        .into_iter()
        .rfind(|h| h.from == from.addr && h.to == to.addr)
        .unwrap()
        .ttl_s
}

const WEEK_S: u32 = 604_800;

/// A group on a server that keeps messages for 7 days.
async fn modern_group() -> Group {
    let g = Group::new().await;
    for node in g.nodes() {
        node.engine.refresh_server_info().await;
    }
    g
}

async fn private_ready(node: &Node) -> bool {
    group_chat(node).await.unwrap().private_messages
}

/// The field report: the first private message worked, a receipt got lost, and seconds later the
/// second one was refused with `unsupported_version` although both computers ran the same release.
#[tokio::test]
async fn a_lost_receipt_never_costs_private_messages() {
    let mut g = modern_group().await;
    send(&g.a, "private:Fitz", "first private").await;
    let (_, item) = receive(&g.h, "first private").await;
    answer(&g.h, &item.ticket, "first answer").await;
    receive(&g.a, "first answer").await;
    g.settle().await;

    wedge(&g.h).await;
    send(&g.a, "everyone", "unrelated post").await;
    assert_eq!(last_ttl(&g, &g.a, &g.h), WEEK_S);
    // Retry #1 comes about 5 s later, long before silence means anything.
    retry_after(&g, &g.a, 6_000).await;
    assert!(private_ready(&g.a).await);
    send(&g.a, "everyone", "second post").await;
    assert_eq!(
        last_ttl(&g, &g.a, &g.h),
        WEEK_S,
        "one lost receipt is not a rollback"
    );
    // Lasting silence drops the 7-day lifetime, but never the private capability.
    retry_after(&g, &g.a, 60_000).await;
    send(&g.a, "everyone", "third post").await;
    assert_eq!(last_ttl(&g, &g.a, &g.h), LEGACY_MAX_TTL_S);
    assert!(private_ready(&g.a).await);

    unwedge(&mut g.h);
    let second = send(&g.a, "private:Fitz", "second private").await;
    assert_eq!((second.state, second.reason), (TaskState::Submitted, None));
    assert!(receive(&g.h, "second private").await.1.private);
}

/// A host drops a rate-limited history request without a receipt, so its silence proves nothing.
#[tokio::test]
async fn an_unanswered_history_request_never_downgrades_the_host() {
    let g = modern_group().await;
    wedge(&g.h).await;
    let grant = g.grant_of(&g.a).await;
    let Some(Control::RoomState {
        grant: room_grant,
        session,
        rev,
        title,
        members,
        epoch,
        latest_history_seq,
        caps,
    }) = g
        .wire(&g.h, &g.a)
        .into_iter()
        .rev()
        .find_map(|b| match b.kind {
            BodyKind::Control(c @ Control::RoomState { .. }) => Some(c),
            _ => None,
        })
    else {
        panic!("no roster was sent");
    };
    let newer = Control::RoomState {
        grant: room_grant,
        session: session.clone(),
        rev,
        title,
        members,
        epoch,
        latest_history_seq: latest_history_seq + 5,
        caps,
    };
    inject(
        &g.world,
        &g.h,
        &g.a,
        &grant,
        body(&session, BodyKind::Control(newer)),
    )
    .await;
    let asked = || {
        g.wire(&g.a, &g.h)
            .iter()
            .filter(|b| {
                matches!(
                    b.kind,
                    BodyKind::Control(Control::RoomHistoryRequest { .. })
                )
            })
            .count()
    };
    until(3_000, "history request", async || asked() == 1).await;
    for _ in 0..3 {
        retry_after(&g, &g.a, 60_000).await;
    }
    assert_eq!(asked(), 4, "delivered live and retried three times");
    assert!(private_ready(&g.a).await);
    send(&g.a, "everyone", "still modern").await;
    assert_eq!(last_ttl(&g, &g.a, &g.h), WEEK_S);
}

/// One silent envelope downgrades once. After the host has announced itself again, later retries
/// of that same envelope must not undo it.
#[tokio::test]
async fn a_silent_envelope_downgrades_only_once() {
    let g = modern_group().await;
    wedge(&g.h).await;
    let Some(caps) = g
        .wire(&g.h, &g.a)
        .into_iter()
        .rev()
        .find_map(|b| match b.kind {
            BodyKind::Control(Control::RoomState { caps, .. }) => Some(caps),
            _ => None,
        })
    else {
        panic!("no roster was sent");
    };
    send(&g.a, "everyone", "never receipted").await;
    retry_after(&g, &g.a, 60_000).await;
    send(&g.a, "everyone", "legacy lifetime").await;
    assert_eq!(last_ttl(&g, &g.a, &g.h), LEGACY_MAX_TTL_S);

    announce_host_caps(&g, &g.a, caps).await;
    quiesce(&[&g.a]).await;
    for _ in 0..3 {
        retry_after(&g, &g.a, 700_000).await;
    }
    send(&g.a, "everyone", "modern again").await;
    assert_eq!(last_ttl(&g, &g.a, &g.h), WEEK_S);
    assert!(private_ready(&g.a).await);
}

/// A guest whose stored capabilities went stale asks an online host and sends in the same call.
#[tokio::test]
async fn a_private_ask_waits_for_an_online_host_to_confirm_itself() {
    let g = Group::new().await;
    announce_host_caps(&g, &g.a, v142_caps()).await;
    until(3_000, "stale host caps", async || {
        !private_ready(&g.a).await
    })
    .await;
    quiesce(&g.nodes()).await;
    let before = requests(&g.wire(&g.a, &g.h)).len();
    let sent = send(&g.a, "private:Kris", "same call").await;
    assert_eq!((sent.state, sent.reason), (TaskState::Submitted, None));
    assert_eq!(requests(&g.wire(&g.a, &g.h)).len(), before + 1);
    assert!(receive(&g.b, "same call").await.1.private);
}

/// State saved by a daemon that had dropped the capability by mistake heals at the next start.
#[tokio::test]
async fn a_restart_restores_a_lost_private_capability() {
    let mut g = Group::new().await;
    announce_host_caps(&g, &g.a, v142_caps()).await;
    until(3_000, "stale host caps", async || {
        !private_ready(&g.a).await
    })
    .await;
    quiesce(&g.nodes()).await;
    g.world.restart(&mut g.a).await;
    until(3_000, "healed", async || private_ready(&g.a).await).await;
}

/// Without any word from the host, the refusal says "not delivered", not "the host is too old".
#[tokio::test]
async fn an_unconfirmed_offline_host_is_unavailable_and_costs_no_wait() {
    let mut g = Group::new().await;
    g.world.net.set_offline(&g.h.addr, true);
    g.a.secrets
        .delete("agentchat/peer-grant-caps")
        .await
        .unwrap();
    g.world.restart(&mut g.a).await;
    prove_hook(&g.a).await;
    let before = requests(&g.wire(&g.a, &g.h)).len();
    let started = tokio::time::Instant::now();
    for _ in 0..2 {
        let refused = send(&g.a, "private:Kris", "must not leave").await;
        assert_eq!(refused.state, TaskState::Rejected);
        assert_eq!(refused.reason, Some(ReasonCode::Unavailable));
        assert_eq!(
            refused.guidance.as_deref(),
            Some(guidance::GROUP_PRIVATE_NOT_DELIVERED)
        );
    }
    assert!(started.elapsed() < Duration::from_millis(2_000));
    assert_eq!(requests(&g.wire(&g.a, &g.h)).len(), before);
}
