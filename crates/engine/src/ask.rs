//! MCP-facing ticket operations: `find_peer`, `ask` (with bounded `wait_s`), `reply` (live
//! session, owner-session-only + tainted-turn lease), `inbox` (framed untrusted items), `status`.
//! None of these accept a caller-supplied session: the caller's endpoint comes from the IPC
//! handshake (kernel PID binding, Law L9).

use std::collections::{BTreeSet, HashMap, HashSet};

use agentchat_ipc_contract::{
    AskParams, AskResult, CAP_DAEMON_GUIDANCE_V1, ClientKind, DeliveryId, FindPeerResult,
    InboxItem, InboxParams, InboxResult, PeerDeviceSummary, PeerSharedSessionSummary, PeerSummary,
    ReplyParams, ReplyResult, TicketStatusParams, TicketStatusResult, WakePath,
};
use agentchat_policy::{InboxItemKind, PeerOrigin, guidance};
use agentchat_ports::{EndpointId, ReceivedShareRecord};
use agentchat_protocol::{
    AnsweredBy, BodyKind, DeviceId, EnvelopeBody, ParticipantId, Provenance, ReasonCode, Reply,
    Request, SharedSessionId, TaskState, Timestamp,
};
use agentchat_server_contract::{DeviceRecord, DirectoryParticipant};

use crate::engine::{
    Caller, ConnId, Direction, Engine, EngineError, InboxEntry, MAX_LABEL_CHARS,
    StoredOutboundTicket, Ticket, sanitize_label,
};
use crate::local::LocalTaskBridge;
use crate::origin::PeerRouteKey;
use crate::pipeline::outbound::SendOutcome;

/// Computes daemon-authoritative preambles for a batch of `InboxItem`s when the caller
/// negotiated `daemon_guidance_v1`.
pub(crate) fn preambles_for_items(
    caller: &Caller,
    items: &[InboxItem],
) -> (Option<String>, Option<String>) {
    if !caller.has_capability(CAP_DAEMON_GUIDANCE_V1) {
        return (None, None);
    }
    let mut has_own = false;
    let mut own_open = false;
    let mut has_peer = false;
    let mut peer_open = false;
    for item in items {
        if item.item_kind == Some(InboxItemKind::DaemonNotice) {
            continue;
        }
        let is_open = match item.item_kind {
            Some(InboxItemKind::Request) => true,
            Some(InboxItemKind::Reply | InboxItemKind::Inform | InboxItemKind::DaemonNotice) => {
                false
            }
            None => item.intent != agentchat_protocol::Intent::Inform,
        };
        if item.source.is_own() {
            has_own = true;
            own_open |= is_open;
        } else {
            has_peer = true;
            peer_open |= is_open;
        }
    }
    let preamble_own =
        has_own.then(|| guidance::preamble(PeerOrigin::ThisComputer, own_open).to_string());
    let preamble_peer =
        has_peer.then(|| guidance::preamble(PeerOrigin::Peer, peer_open).to_string());
    (preamble_own, preamble_peer)
}

/// Computes daemon-authoritative preamble for a single reply (`AskResult` / `TicketStatusResult`)
/// when the caller negotiated `daemon_guidance_v1`.
pub(crate) fn preambles_for_reply(
    caller: &Caller,
    has_reply: bool,
    source: PeerOrigin,
) -> (Option<String>, Option<String>) {
    if !has_reply || !caller.has_capability(CAP_DAEMON_GUIDANCE_V1) {
        return (None, None);
    }
    if source.is_own() {
        (Some(guidance::PREAMBLE_OWN_CLOSED.to_string()), None)
    } else {
        (None, Some(guidance::PREAMBLE_PEER_CLOSED.to_string()))
    }
}

/// Default number of inbox items returned.
pub const DEFAULT_INBOX_LIMIT: usize = 20;
/// Matches the server's `devices::ONLINE_WINDOW_MS` (90 s) for per-device online status.
const DEVICE_ONLINE_WINDOW_MS: u64 = 90_000;
/// Matches the server's `limits::DIRECTORY_LIMIT` for deciding whether a follow-up query is needed.
const DIRECTORY_PAGE_LIMIT: usize = 50;

/// RAII waiter registration ensuring `Ticket::waiting` is always decremented even on early return
/// or future cancellation.
pub(crate) struct WaitGuard<'a> {
    engine: &'a Engine,
    task: agentchat_protocol::TaskId,
}

impl<'a> WaitGuard<'a> {
    pub(crate) fn enter(engine: &'a Engine, task: &agentchat_protocol::TaskId) -> Self {
        if let Some(t) = engine.state().tickets.get_mut(task) {
            t.waiting = t.waiting.saturating_add(1);
        }
        Self {
            engine,
            task: task.clone(),
        }
    }
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        if let Some(t) = self.engine.state().tickets.get_mut(&self.task) {
            t.waiting = t.waiting.saturating_sub(1);
        }
    }
}

fn device_is_online(d: &DeviceRecord, participant_online: bool, now: Timestamp) -> bool {
    if d.revoked {
        return false;
    }
    if d.last_seen_at.0 > 0 {
        now.0.saturating_sub(d.last_seen_at.0) <= DEVICE_ONLINE_WINDOW_MS
    } else {
        participant_online
    }
}

pub(crate) fn matches_query(haystacks: &[String], query: &str) -> bool {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    let q_no_at = q.trim_start_matches('@');
    let lowered: Vec<String> = haystacks
        .iter()
        .filter(|h| !h.trim().is_empty())
        .map(|h| h.to_lowercase())
        .collect();
    if lowered
        .iter()
        .any(|h| h.contains(&q) || (!q_no_at.is_empty() && h.contains(q_no_at)))
    {
        return true;
    }
    let tokens: Vec<&str> = q
        .split_whitespace()
        .map(|t| t.trim_start_matches('@'))
        .filter(|t| !t.is_empty())
        .collect();
    !tokens.is_empty()
        && tokens
            .iter()
            .all(|tok| lowered.iter().any(|h| h.contains(tok)))
}

fn peer_haystacks(peer: &PeerSummary) -> Vec<String> {
    let mut out = vec![peer.handle.clone(), peer.display_name.clone()];
    if !peer.handle.is_empty() {
        out.push(format!("@{}", peer.handle));
    }
    for d in &peer.devices {
        out.push(d.name.clone());
        if !peer.handle.is_empty() {
            out.push(format!("{}/{}", peer.handle, d.name));
        }
        if !peer.display_name.is_empty() {
            out.push(format!("{}/{}", peer.display_name, d.name));
        }
    }
    for s in &peer.shared_sessions {
        out.push(s.title.clone());
        out.push(s.session.as_str().to_string());
        if !peer.handle.is_empty() {
            out.push(format!("{}/{}", peer.handle, s.title));
        }
        if !peer.display_name.is_empty() {
            out.push(format!("{}/{}", peer.display_name, s.title));
        }
        if let Some(dev) = &s.device {
            out.push(format!("{dev}/{}", s.title));
            if !peer.handle.is_empty() {
                out.push(format!("{}/{dev}/{}", peer.handle, s.title));
            }
        }
    }
    out
}

pub(crate) fn share_match_candidates(
    share: &ReceivedShareRecord,
    participant: Option<&DirectoryParticipant>,
    device_name: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let exact_ids = vec![
        share.session.as_str().to_string(),
        share.share.as_str().to_string(),
    ];
    let mut names = vec![share.title.clone(), share.owner_display.clone()];
    if !share.owner_display.is_empty() {
        names.push(format!("{}/{}", share.owner_display, share.title));
    }
    if let Some(p) = participant {
        if !p.handle.is_empty() {
            names.push(p.handle.clone());
            names.push(format!("@{}", p.handle));
            names.push(format!("{}/{}", p.handle, share.title));
        }
        if !p.display_name.is_empty() {
            names.push(p.display_name.clone());
            names.push(format!("{}/{}", p.display_name, share.title));
        }
    }
    let device_name = device_name
        .filter(|d| !d.is_empty())
        .or_else(|| Some(share.peer_device_name.as_str()).filter(|d| !d.is_empty()));
    if let Some(dev) = device_name {
        names.push(dev.to_string());
        names.push(format!("{dev}/{}", share.title));
        if !share.owner_display.is_empty() {
            names.push(format!("{}/{dev}", share.owner_display));
        }
        if let Some(p) = participant {
            if !p.handle.is_empty() {
                names.push(format!("{}/{dev}", p.handle));
                names.push(format!("{}/{dev}/{}", p.handle, share.title));
            }
            if !p.display_name.is_empty() {
                names.push(format!("{}/{dev}", p.display_name));
            }
        }
    }
    (exact_ids, names)
}

impl Engine {
    /// `mcp.find_peer`: directory search enriched with peer devices (computer names) and locally
    /// accepted shared sessions. Matches handle, display name, computer name, or shared session
    /// title (case-insensitive substring / token match; empty query `""` lists all known peers).
    /// Includes self when the participant has at least one other active device or accepted share.
    pub async fn find_peer(&self, query: &str) -> Result<FindPeerResult, EngineError> {
        self.find_peer_for(&Caller::human(ClientKind::Cli), query)
            .await
    }

    /// Endpoint-scoped `mcp.find_peer` that surfaces same-PC local pairs strictly to their
    /// paired endpoints and falls back cleanly when the directory is offline.
    pub async fn find_peer_for(
        &self,
        caller: &Caller,
        query: &str,
    ) -> Result<FindPeerResult, EngineError> {
        let me = self.me();
        let now = self.now();
        let revoked = self.state().revoked_received.clone();
        let received: Vec<ReceivedShareRecord> = self
            .inner
            .store
            .list_received_shares()
            .await?
            .into_iter()
            .filter(|s| {
                !revoked.contains(&s.grant)
                    && self.received_share_visible_to_endpoint(s, caller.endpoint.as_ref())
            })
            .collect();
        let has_local_shares = received.iter().any(|s| s.owner == me);

        let mut found = match self.inner.directory.find_participants("").await {
            Ok(list) => list,
            Err(_) if has_local_shares => Vec::new(),
            Err(err) => return Err(err.into()),
        };
        let trimmed = query.trim();
        if !trimmed.is_empty()
            && trimmed.chars().count() <= 64
            && found.len() >= DIRECTORY_PAGE_LIMIT
            && let Ok(extra) = self.inner.directory.find_participants(trimmed).await
        {
            let mut seen: HashSet<ParticipantId> = found.iter().map(|p| p.id.clone()).collect();
            for p in extra {
                if seen.insert(p.id.clone()) {
                    found.push(p);
                }
            }
        }

        let mut peers = Vec::new();
        let mut included_participants: HashSet<ParticipantId> = HashSet::new();
        for p in found {
            let is_self = p.id == me.participant;
            let device_names: HashMap<DeviceId, String> = p
                .devices
                .iter()
                .filter(|d| !d.revoked)
                .map(|d| (d.id.clone(), d.name.clone()))
                .collect();
            let mut devices: Vec<PeerDeviceSummary> = p
                .devices
                .iter()
                .filter(|d| !d.revoked && (!is_self || d.id != me.device))
                .map(|d| PeerDeviceSummary {
                    name: d.name.clone(),
                    os: d.os.clone(),
                    online: device_is_online(d, p.online, now),
                })
                .collect();
            let mut seen_sessions: BTreeSet<SharedSessionId> = BTreeSet::new();
            let shared_sessions: Vec<PeerSharedSessionSummary> = received
                .iter()
                .rev()
                .filter(|s| s.owner.participant == p.id && seen_sessions.insert(s.session.clone()))
                .map(|s| {
                    let dev = if s.owner == me {
                        Some("this computer".to_string())
                    } else {
                        device_names
                            .get(&s.owner.device)
                            .cloned()
                            .or_else(|| Some(s.peer_device_name.clone()).filter(|d| !d.is_empty()))
                    };
                    PeerSharedSessionSummary {
                        title: s.title.clone(),
                        device: dev,
                        session: s.session.clone(),
                    }
                })
                .collect();
            if is_self
                && shared_sessions
                    .iter()
                    .any(|s| s.device.as_deref() == Some("this computer"))
                && !devices.iter().any(|d| d.name == "this computer")
            {
                devices.push(PeerDeviceSummary {
                    name: "this computer".to_string(),
                    os: format!("{:?}", self.inner.platform.caps.os).to_lowercase(),
                    online: true,
                });
            }
            if is_self && devices.is_empty() && shared_sessions.is_empty() {
                continue;
            }
            let online = if is_self && !devices.is_empty() {
                devices.iter().any(|d| d.online)
            } else {
                p.online || devices.iter().any(|d| d.online)
            };
            included_participants.insert(p.id.clone());
            peers.push(PeerSummary {
                participant: p.id,
                handle: p.handle,
                display_name: p.display_name,
                online,
                devices,
                shared_sessions,
            });
        }

        // Also surface any accepted shared sessions whose owner isn't in the directory response
        // (including same-PC local pairs when the directory is offline).
        let mut fallback_by_owner: HashMap<ParticipantId, PeerSummary> = HashMap::new();
        for s in received.iter().rev() {
            if included_participants.contains(&s.owner.participant) {
                continue;
            }
            let is_this_pc = s.owner == me;
            let entry = fallback_by_owner
                .entry(s.owner.participant.clone())
                .or_insert_with(|| PeerSummary {
                    participant: s.owner.participant.clone(),
                    handle: String::new(),
                    display_name: if is_this_pc {
                        self.display_name()
                    } else {
                        s.owner_display.clone()
                    },
                    online: is_this_pc,
                    devices: Vec::new(),
                    shared_sessions: Vec::new(),
                });
            if !entry
                .shared_sessions
                .iter()
                .any(|existing| existing.session == s.session)
            {
                let dev_label = if is_this_pc {
                    Some("this computer".to_string())
                } else {
                    Some(s.peer_device_name.clone()).filter(|d| !d.is_empty())
                };
                entry.shared_sessions.push(PeerSharedSessionSummary {
                    title: s.title.clone(),
                    device: dev_label.clone(),
                    session: s.session.clone(),
                });
                if let Some(dev_name) = dev_label
                    && !entry.devices.iter().any(|d| d.name == dev_name)
                {
                    entry.devices.push(PeerDeviceSummary {
                        name: dev_name,
                        os: if is_this_pc {
                            format!("{:?}", self.inner.platform.caps.os).to_lowercase()
                        } else {
                            String::new()
                        },
                        online: is_this_pc,
                    });
                }
            }
        }
        peers.extend(fallback_by_owner.into_values());

        let matched = peers
            .into_iter()
            .filter(|peer| matches_query(&peer_haystacks(peer), query))
            .collect();
        Ok(FindPeerResult { peers: matched })
    }

    /// Resolves an `ask` target by display name, handle, device name (`office-pc`),
    /// session title, compound forms, or `SharedSessionId`, across owner-shared,
    /// bidirectionally connected, and same-PC local-pair sessions visible to `caller_ep`.
    pub(crate) async fn resolve_peer(
        &self,
        caller_ep: Option<&EndpointId>,
        query: &str,
    ) -> Result<ReceivedShareRecord, EngineError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Err(EngineError::NotFound(
                "no active shared session matches ``; open a share link first".to_string(),
            ));
        }
        let revoked = self.state().revoked_received.clone();
        let shares: Vec<ReceivedShareRecord> = self
            .inner
            .store
            .list_received_shares()
            .await?
            .into_iter()
            .rev()
            .filter(|s| {
                !revoked.contains(&s.grant) && self.received_share_visible_to_endpoint(s, caller_ep)
            })
            .collect();
        if shares.is_empty() {
            return Err(EngineError::NotFound(format!(
                "no active shared session matches `{query}`; open a share link first"
            )));
        }
        let participants = self
            .inner
            .directory
            .find_participants("")
            .await
            .unwrap_or_default();
        let by_participant: HashMap<ParticipantId, &DirectoryParticipant> =
            participants.iter().map(|p| (p.id.clone(), p)).collect();
        let device_names: HashMap<DeviceId, &str> = participants
            .iter()
            .flat_map(|p| p.devices.iter())
            .filter(|d| !d.revoked)
            .map(|d| (d.id.clone(), d.name.as_str()))
            .collect();

        let q_lower = trimmed.to_lowercase();
        let enriched: Vec<(ReceivedShareRecord, Vec<String>, Vec<String>)> = shares
            .into_iter()
            .map(|s| {
                let participant = by_participant.get(&s.owner.participant).copied();
                let device_name = device_names.get(&s.owner.device).copied();
                let (exact_ids, names) = share_match_candidates(&s, participant, device_name);
                (s, exact_ids, names)
            })
            .collect();

        // Priority 1: exact match on session/share ID, computer name, title, handle, display name,
        // or compound (`handle/device`, `device/title`, `handle/title`).
        if let Some((share, _, _)) = enriched.iter().find(|(_, exact_ids, names)| {
            exact_ids.iter().any(|id| id == trimmed)
                || names.iter().any(|n| n.to_lowercase() == q_lower)
        }) {
            return Ok(share.clone());
        }

        // Priority 2: case-insensitive substring or multi-token match across the same fields.
        if let Some((share, _, _)) = enriched
            .into_iter()
            .find(|(_, _, names)| matches_query(names, trimmed))
        {
            return Ok(share);
        }

        Err(EngineError::NotFound(format!(
            "no active shared session matches `{query}`; open a share link first"
        )))
    }

    /// `mcp.ask`: sends a request to a shared session and optionally waits for the reply.
    pub async fn ask(&self, caller: &Caller, params: AskParams) -> Result<AskResult, EngineError> {
        let tainted = caller
            .endpoint
            .as_ref()
            .is_some_and(|ep| self.active_lease(ep).is_some());
        if tainted {
            // max_hops = 1 enforced bidirectionally: a turn approved on a peer's behalf cannot
            // fan out to a third party (A -> B -> C).
            return Err(EngineError::Forbidden(
                "ask is blocked during a tainted turn (max_hops = 1)".to_string(),
            ));
        }
        let confined = caller
            .endpoint
            .as_ref()
            .and_then(|ep| self.confined_turn(ep));
        if confined
            .as_ref()
            .is_some_and(|t| t.phase == agentchat_policy::confine::ConfinePhase::Answering)
        {
            return Err(EngineError::Forbidden(
                "answer the current peer request with `reply` before asking anyone".to_string(),
            ));
        }
        let share = self
            .resolve_peer(caller.endpoint.as_ref(), &params.peer)
            .await?;
        let target_route = self.peer_route_key(&share.owner, Some(&share.grant));
        if let Some(turn) = &confined
            && target_route != self.peer_route_key(&turn.peer, turn.peer_route_grant.as_ref())
        {
            // Cooling: only the same connected peer route (A -> B -> C stays blocked).
            return Err(EngineError::Forbidden(
                "during a peer turn you can only ask the same connected peer (max_hops = 1)"
                    .to_string(),
            ));
        }
        let is_local_loopback = share.owner == self.me() && self.is_local_pair_grant(&share.grant);
        if !is_local_loopback && let Some(ep) = &caller.endpoint {
            // In-place upgrade: pair this accepted link back so the peer can ask us too.
            self.upgrade_unpaired_shares(ep, Some(&share.grant)).await;
        }
        let thread = params
            .thread
            .clone()
            .unwrap_or_else(|| self.inner.ids.thread());
        let turn_budget = params
            .turn_budget
            .map(|b| self.clamp_turn_budget(b))
            .or_else(|| self.thread_budget(&thread));
        let task = self.inner.ids.task();
        if self.turns_remaining(&thread) == Some(0) {
            let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
            return Ok(AskResult {
                ticket: task,
                thread,
                state: TaskState::Rejected,
                reply_text: None,
                provenance: None,
                reason: Some(ReasonCode::RateLimited),
                wake,
                has_active_interest: false,
                turns_remaining: Some(0),
                reply_source: PeerOrigin::Peer,
                reply_from: None,
                guidance: None,
                preamble_own: None,
                preamble_peer: None,
            });
        }
        let wire_task = if is_local_loopback {
            let tk_in = self.inner.ids.task();
            if let Some(pair) = self.local_pair_by_grant(&share.grant) {
                let (asker_ep, receiver_ep, reply_grant) = if share.grant == pair.grant_b_to_a {
                    (pair.ep_b, pair.ep_a, pair.grant_a_to_b)
                } else {
                    (pair.ep_a, pair.ep_b, pair.grant_b_to_a)
                };
                self.register_local_task_bridge(LocalTaskBridge {
                    asker_task: task.clone(),
                    receiver_task: tk_in.clone(),
                    asker_endpoint: asker_ep,
                    receiver_endpoint: receiver_ep,
                    request_grant: share.grant.clone(),
                    reply_grant,
                })
                .await;
            }
            tk_in
        } else {
            task.clone()
        };
        let body = EnvelopeBody {
            thread: thread.clone(),
            task: wire_task.clone(),
            seq: 0,
            hops: 0,
            target: Some(share.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Request(Request {
                intent: params.intent,
                text: params.text.clone(),
                refs: params.refs.clone(),
                turn_budget,
            }),
        };
        let wait_s = params
            .wait_s
            .unwrap_or(0)
            .min(self.limits().inbox_wait_max_s);
        {
            let mut st = self.state();
            let now = self.now();
            st.tickets.insert(
                task.clone(),
                Ticket {
                    task: task.clone(),
                    thread: thread.clone(),
                    direction: Direction::Outbound,
                    peer: share.owner.clone(),
                    grant: share.grant.clone(),
                    session: Some(share.session.clone()),
                    endpoint: caller.endpoint.clone(),
                    intent: params.intent,
                    state: TaskState::Submitted,
                    reason: None,
                    reply_text: None,
                    provenance: None,
                    reply_source: PeerOrigin::Peer,
                    reply_from: None,
                    origin_evidence: None,
                    seq: 0,
                    created_at: now,
                    waiting: 0,
                    live_approved: false,
                },
            );
            st.outbound_tickets.insert(
                task.clone(),
                StoredOutboundTicket {
                    thread: thread.clone(),
                    peer: share.owner.clone(),
                    grant: share.grant.clone(),
                    session: Some(share.session.clone()),
                    endpoint: caller.endpoint.clone(),
                    intent: params.intent,
                    created_at: now,
                },
            );
        }
        self.persist_outbound_tickets().await;
        // Register the inline waiter and persist `Submitted` BEFORE transmitting so a fast
        // concurrent reply neither rings a spurious doorbell nor gets overwritten by `Submitted`.
        let _wait_guard = (wait_s > 0).then(|| WaitGuard::enter(self, &task));
        let _ = self
            .inner
            .store
            .task_set(&task, TaskState::Submitted, None, None)
            .await;
        let outcome = self
            .send_body(&share.owner, &share.grant, body, tainted)
            .await;
        match outcome {
            Ok(SendOutcome::Sent { .. }) => {
                self.note_thread_request(&thread, turn_budget);
                let local_session = self
                    .inner
                    .store
                    .grant(&share.grant)
                    .await
                    .ok()
                    .flatten()
                    .map(|g| g.session);
                let title = sanitize_label(&share.title, MAX_LABEL_CHARS, "a shared session");
                self.record_activity(
                    agentchat_server_contract::ActivityEventKind::RequestSent,
                    format!(
                        "Asked {} on {title}",
                        sanitize_label(&share.owner_display, MAX_LABEL_CHARS, "a teammate")
                    ),
                    None,
                    0,
                    Some(&share.owner),
                    local_session.as_ref(),
                );
            }
            Ok(SendOutcome::Held { .. }) => {
                // Our own outgoing text tripped the DLP scanner: never sent.
                if is_local_loopback {
                    self.remove_local_task_bridge(&wire_task).await;
                }
                self.state().outbound_tickets.remove(&task);
                self.persist_outbound_tickets().await;
                let _ = self
                    .inner
                    .store
                    .task_set(
                        &task,
                        TaskState::Rejected,
                        Some(ReasonCode::HeldForOwner),
                        None,
                    )
                    .await;
                self.set_ticket_state(&task, TaskState::Rejected, Some(ReasonCode::HeldForOwner));
                let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                let has_active_interest = match caller.endpoint.as_ref() {
                    Some(ep) => self.has_active_interest(ep).await,
                    None => false,
                };
                return Ok(AskResult {
                    ticket: task,
                    thread: thread.clone(),
                    state: TaskState::Rejected,
                    reply_text: None,
                    provenance: None,
                    reason: Some(ReasonCode::HeldForOwner),
                    wake,
                    has_active_interest,
                    turns_remaining: self.turns_remaining(&thread),
                    reply_source: PeerOrigin::Peer,
                    reply_from: None,
                    guidance: None,
                    preamble_own: None,
                    preamble_peer: None,
                });
            }
            Ok(SendOutcome::Blocked(code)) => {
                if is_local_loopback {
                    self.remove_local_task_bridge(&wire_task).await;
                }
                self.state().outbound_tickets.remove(&task);
                self.persist_outbound_tickets().await;
                let _ = self
                    .inner
                    .store
                    .task_set(&task, TaskState::Rejected, Some(code), None)
                    .await;
                self.set_ticket_state(&task, TaskState::Rejected, Some(code));
                let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                let has_active_interest = match caller.endpoint.as_ref() {
                    Some(ep) => self.has_active_interest(ep).await,
                    None => false,
                };
                return Ok(AskResult {
                    ticket: task,
                    thread: thread.clone(),
                    state: TaskState::Rejected,
                    reply_text: None,
                    provenance: None,
                    reason: Some(code),
                    wake,
                    has_active_interest,
                    turns_remaining: self.turns_remaining(&thread),
                    reply_source: PeerOrigin::Peer,
                    reply_from: None,
                    guidance: None,
                    preamble_own: None,
                    preamble_peer: None,
                });
            }
            Err(e) => {
                if is_local_loopback {
                    self.remove_local_task_bridge(&wire_task).await;
                }
                self.state().outbound_tickets.remove(&task);
                self.persist_outbound_tickets().await;
                let _ = self
                    .inner
                    .store
                    .task_set(
                        &task,
                        TaskState::Failed,
                        Some(ReasonCode::Unavailable),
                        None,
                    )
                    .await;
                self.set_ticket_state(&task, TaskState::Failed, Some(ReasonCode::Unavailable));
                return Err(e);
            }
        }
        let ticket = if wait_s > 0 {
            self.wait_settled_or_crossing(
                &task,
                caller.endpoint.as_ref(),
                &target_route,
                u64::from(wait_s) * 1_000,
            )
            .await
        } else {
            self.ticket(&task)
        }
        .ok_or_else(|| EngineError::Internal("ticket vanished".to_string()))?;
        let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
        let has_active_interest = match caller.endpoint.as_ref() {
            Some(ep) => self.has_active_interest(ep).await,
            None => false,
        };
        let (reply_source, reply_from) = if ticket.reply_text.is_some() {
            let live_origin = self
                .classify_origin(&ticket.peer, ticket.origin_evidence.as_ref())
                .await;
            let effective = ticket.reply_source.min(live_origin);
            let from = if effective != ticket.reply_source || ticket.reply_from.is_none() {
                Some(
                    self.format_sender_label(
                        effective,
                        &ticket.peer,
                        ticket.origin_evidence.as_ref(),
                        Some(&ticket.grant),
                        None,
                    )
                    .await
                    .0,
                )
            } else {
                ticket.reply_from
            };
            (effective, from)
        } else {
            (PeerOrigin::Peer, None)
        };
        let (preamble_own, preamble_peer) =
            preambles_for_reply(caller, ticket.reply_text.is_some(), reply_source);
        Ok(AskResult {
            ticket: task,
            thread: thread.clone(),
            state: ticket.state,
            reply_text: ticket.reply_text,
            provenance: ticket.provenance,
            reason: ticket.reason,
            wake,
            has_active_interest,
            turns_remaining: self.turns_remaining(&thread),
            reply_source,
            reply_from,
            guidance: None,
            preamble_own,
            preamble_peer,
        })
    }

    /// Inline `ask` wait that also returns early when the SAME peer route's crossing request is
    /// waiting for this session (no deadlock: the agent answers it, then checks `status`), or
    /// when `daemon.shutdown` enters its pre-shutdown drain window (Invariant U6).
    async fn wait_settled_or_crossing(
        &self,
        task: &agentchat_protocol::TaskId,
        endpoint: Option<&agentchat_ports::EndpointId>,
        target_route: &PeerRouteKey,
        timeout_ms: u64,
    ) -> Option<Ticket> {
        let settled = |e: &Self| {
            let t = e.state().tickets.get(task).cloned()?;
            if e.is_restarting() || !matches!(t.state, TaskState::Submitted | TaskState::Working) {
                return Some(t);
            }
            endpoint
                .is_some_and(|ep| e.has_crossing_request(ep, target_route))
                .then_some(t)
        };
        self.wait_until(timeout_ms, settled)
            .await
            .or_else(|| self.ticket(task))
    }

    async fn wait_settled(
        &self,
        task: &agentchat_protocol::TaskId,
        timeout_ms: u64,
    ) -> Option<Ticket> {
        let settled = |e: &Self| {
            e.state()
                .tickets
                .get(task)
                .cloned()
                .filter(|t| !matches!(t.state, TaskState::Submitted | TaskState::Working))
        };
        self.wait_until(timeout_ms, settled)
            .await
            .or_else(|| self.ticket(task))
    }

    /// Waits until the ticket leaves `Submitted`/`Working`, up to `timeout_ms`.
    pub async fn wait_ticket(
        &self,
        task: &agentchat_protocol::TaskId,
        timeout_ms: u64,
    ) -> Option<Ticket> {
        let _guard = WaitGuard::enter(self, task);
        self.wait_settled(task, timeout_ms).await
    }

    /// `mcp.reply`: the owner's live session answers a ticket it was explicitly given.
    pub async fn reply(
        &self,
        caller: &Caller,
        params: ReplyParams,
    ) -> Result<ReplyResult, EngineError> {
        let ticket = self
            .ticket(&params.ticket)
            .filter(|t| t.direction == Direction::Inbound)
            .ok_or_else(|| EngineError::NotFound(format!("ticket {}", params.ticket)))?;
        if !ticket.is_open() {
            return Err(EngineError::Invalid("ticket is already closed".to_string()));
        }
        let has_pending_action_hold = self
            .state()
            .action_holds
            .values()
            .any(|h| h.ticket == params.ticket);
        if has_pending_action_hold {
            return Err(EngineError::Invalid(
                "an action approval for this ticket is still pending; wait for your user to approve or decline it before calling `reply`"
                    .to_string(),
            ));
        }
        match caller.kind {
            ClientKind::McpShim => {
                let Some(ep) = caller.endpoint.as_ref() else {
                    return Err(EngineError::Forbidden(
                        "only the owner session the request was approved for may reply".to_string(),
                    ));
                };
                if !ticket.live_approved || caller.endpoint != ticket.endpoint {
                    return Err(EngineError::Forbidden(
                        "only the owner session the request was approved for may reply".to_string(),
                    ));
                }
                if self.confined_turn(ep).is_some_and(|t| {
                    t.phase == agentchat_policy::confine::ConfinePhase::Answering
                        && t.ticket != params.ticket
                }) {
                    return Err(EngineError::Forbidden(
                        "a peer turn may only reply to its own request".to_string(),
                    ));
                }
                if let Some(lease) = self.active_lease(ep)
                    && lease.ticket != params.ticket
                {
                    return Err(EngineError::Forbidden(
                        "tainted turn may only reply to the approved ticket".to_string(),
                    ));
                }
            }
            _ if caller.is_local_human() => {}
            _ => return Err(EngineError::Forbidden("reply not permitted".to_string())),
        }
        let binding_generation = match &ticket.session {
            Some(s) => self
                .session_record(s)
                .await
                .map_or(0, |r| r.binding_generation),
            None => 0,
        };
        let tainted = caller
            .endpoint
            .as_ref()
            .is_some_and(|ep| self.active_lease(ep).is_some());
        let wire_task = self
            .bridge_receiver_to_asker(&ticket.task)
            .unwrap_or_else(|| ticket.task.clone());
        let body = EnvelopeBody {
            thread: ticket.thread.clone(),
            task: wire_task,
            seq: ticket.seq.saturating_add(1),
            hops: 0,
            target: ticket.session.clone(),
            binding_generation,
            kind: BodyKind::Reply(Reply {
                text: params.text,
                refs: params.refs,
                provenance: Provenance {
                    answered_by: if caller.kind == ClientKind::McpShim {
                        AnsweredBy::LiveSession
                    } else {
                        AnsweredBy::Human
                    },
                    mode: None,
                    as_of: self.now(),
                    needs_owner: false,
                    redactions: 0,
                    binding_generation,
                    sources: Vec::new(),
                },
            }),
        };
        match self
            .send_body(&ticket.peer, &ticket.grant, body, tainted)
            .await?
        {
            SendOutcome::Sent { redactions, .. } => {
                let mut lease_removed = false;
                if let Some(ep) = &ticket.endpoint {
                    let mut st = self.state();
                    if st.leases.get(ep).is_some_and(|l| l.ticket == ticket.task) {
                        st.leases.remove(ep);
                        lease_removed = true;
                    }
                }
                if lease_removed {
                    self.persist_leases().await;
                }
                let _ = self
                    .inner
                    .store
                    .task_set(&ticket.task, TaskState::Completed, None, None)
                    .await;
                self.set_ticket_state(&ticket.task, TaskState::Completed, None);
                self.remove_local_task_bridge(&ticket.task).await;
                let resolved_no_answer_holds =
                    self.resolve_no_answer_holds_for_ticket(&ticket.task).await;
                if let Some(ep) = &ticket.endpoint {
                    self.cool_confined_turn(ep, &ticket.task).await;
                }
                let (peer_display, _) = self.peer_display(&ticket.peer).await;
                let session_title = match &ticket.session {
                    Some(s) => match self.session_record(s).await {
                        Ok(r) => sanitize_label(&r.title, MAX_LABEL_CHARS, "a shared session"),
                        Err(_) => "a shared session".to_string(),
                    },
                    None => "a shared session".to_string(),
                };
                let who = if caller.kind == ClientKind::McpShim {
                    "Your agent"
                } else {
                    "You"
                };
                // Content-free counter for the Shared Sessions map. If this late reply cleared a
                // stale `HoldReason::NoAnswer` hold, record `OwnerApproved` so the web portal's
                // `NEEDS YOU` counter clears alongside incrementing `received`.
                let activity_kind = if resolved_no_answer_holds > 0 {
                    agentchat_server_contract::ActivityEventKind::OwnerApproved
                } else {
                    agentchat_server_contract::ActivityEventKind::RequestReceived
                };
                self.record_activity(
                    activity_kind,
                    format!("{who} answered {peer_display} on {session_title}"),
                    None,
                    redactions,
                    Some(&ticket.peer),
                    ticket.session.as_ref(),
                );
                let ep = caller.endpoint.as_ref().or(ticket.endpoint.as_ref());
                let wake = self.endpoint_wake_path(ep).await;
                let has_active_interest = match ep {
                    Some(ep) => self.has_active_interest(ep).await,
                    None => false,
                };
                Ok(ReplyResult {
                    ticket: ticket.task,
                    state: TaskState::Completed,
                    redactions,
                    wake,
                    has_active_interest,
                    guidance: (caller.kind == ClientKind::McpShim)
                        .then(|| guidance::REPLY_GUIDANCE.to_string()),
                })
            }
            SendOutcome::Held { worst } => Err(EngineError::HeldForOwner(format!(
                "reply contains a secret ({worst:?}) and was not sent"
            ))),
            SendOutcome::Blocked(code) => Err(EngineError::Policy(code)),
        }
    }

    /// `mcp.inbox`: returns framed untrusted items addressed to the caller's PID-bound session
    /// (for `McpShim` and non-TTY `Cli`), or performs a non-destructive peek for interactive TTY
    /// `Cli` and local human surfaces.
    ///
    /// Enforces:
    /// - Optional `params.ticket` scoping (still scoped to `caller.endpoint`).
    /// - Lease-scoped drain: under an active `TaintedTurnLease`, `McpShim` sees ONLY the leased
    ///   ticket's items.
    /// - Skips entries currently leased by another in-flight IPC connection (`entry.lease.is_none()`).
    pub fn inbox(&self, caller: &Caller, params: &InboxParams) -> InboxResult {
        let limit = params
            .limit
            .map_or(DEFAULT_INBOX_LIMIT, |l| {
                usize::try_from(l).unwrap_or(DEFAULT_INBOX_LIMIT)
            })
            .clamp(1, 100);
        let scoped_drain = matches!(caller.kind, ClientKind::McpShim)
            || (caller.kind == ClientKind::Cli && !caller.tty);
        let active_lease_ticket = if matches!(caller.kind, ClientKind::McpShim) {
            caller
                .endpoint
                .as_ref()
                .and_then(|ep| self.active_lease(ep))
                .map(|l| l.ticket)
        } else {
            None
        };
        let filter = caller
            .endpoint
            .as_ref()
            .map_or(crate::live::LiveFilter::Open, |ep| self.live_filter(ep));
        let me = self.me();
        let matched_entries: Vec<InboxEntry> = {
            let mut st = self.state();
            if !scoped_drain {
                // Interactive TTY CLI / human surfaces peek without stealing items from agents.
                st.inbox
                    .iter()
                    .filter(|entry| {
                        (params.include_notes || !entry.is_note)
                            && params
                                .ticket
                                .as_ref()
                                .is_none_or(|tk| entry.item.ticket == *tk)
                    })
                    .take(limit)
                    .cloned()
                    .collect()
            } else {
                let mut matched = Vec::new();
                let mut released = Vec::new();
                let mut live_taken = false;
                let local_pairs = st.local_pairs.clone();
                let mut keep = Vec::with_capacity(st.inbox.len());
                for entry in std::mem::take(&mut st.inbox) {
                    let note_ok = params.include_notes || !entry.is_note;
                    let ticket_ok = params
                        .ticket
                        .as_ref()
                        .is_none_or(|tk| entry.item.ticket == *tk);
                    let lease_ok = active_lease_ticket
                        .as_ref()
                        .is_none_or(|tk| entry.item.ticket == *tk);
                    let visible = note_ok
                        && ticket_ok
                        && lease_ok
                        && entry.lease.is_none()
                        && caller.endpoint.is_some()
                        && entry.endpoint == caller.endpoint
                        && matched.len() < limit
                        && crate::live::live_entry_visible(
                            &filter,
                            &me,
                            &local_pairs,
                            &entry,
                            &mut live_taken,
                        );
                    if visible {
                        if let Some(cap) = entry.live_capability {
                            released.push((entry.item.ticket.clone(), cap));
                        }
                        matched.push(entry);
                    } else {
                        keep.push(entry);
                    }
                }
                let changed = !matched.is_empty();
                st.inbox = keep;
                drop(st);
                if !released.is_empty()
                    && let Some(ep) = caller.endpoint.clone()
                    && tokio::runtime::Handle::try_current().is_ok()
                {
                    let engine = self.clone();
                    self.inner.tasks.spawn(async move {
                        engine.begin_confined_turns(&ep, released).await;
                    });
                }
                if changed && tokio::runtime::Handle::try_current().is_ok() {
                    let engine = self.clone();
                    self.inner.tasks.spawn(async move {
                        engine.persist_inbox().await;
                    });
                }
                matched
            }
        };
        let items: Vec<InboxItem> = matched_entries
            .iter()
            .map(|entry| self.reclassify_inbox_entry_sync(entry))
            .collect();
        let (preamble_own, preamble_peer) = preambles_for_items(caller, &items);
        InboxResult {
            items,
            wake: WakePath::NextTurn,
            has_active_interest: false,
            guidance: None,
            preamble_own,
            preamble_peer,
        }
    }

    /// IPC-backed `mcp.inbox` that leases matched entries to `conn` before writing the response
    /// frame so a broken socket never loses unread items. Caller commits with `Engine::ack` on
    /// write success or releases with `Engine::release_leases` on write failure.
    pub async fn inbox_leased(
        &self,
        caller: &Caller,
        conn: ConnId,
        params: &InboxParams,
    ) -> (InboxResult, Option<DeliveryId>) {
        let limit = params
            .limit
            .map_or(DEFAULT_INBOX_LIMIT, |l| {
                usize::try_from(l).unwrap_or(DEFAULT_INBOX_LIMIT)
            })
            .clamp(1, 100);
        let scoped_drain = matches!(caller.kind, ClientKind::McpShim)
            || (caller.kind == ClientKind::Cli && !caller.tty);
        let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
        let has_active_interest = match caller.endpoint.as_ref() {
            Some(ep) => self.has_active_interest(ep).await,
            None => false,
        };
        if !scoped_drain {
            let entries: Vec<InboxEntry> = {
                let st = self.state();
                st.inbox
                    .iter()
                    .filter(|entry| {
                        (params.include_notes || !entry.is_note)
                            && params
                                .ticket
                                .as_ref()
                                .is_none_or(|tk| entry.item.ticket == *tk)
                    })
                    .take(limit)
                    .cloned()
                    .collect()
            };
            let mut items = Vec::with_capacity(entries.len());
            for entry in &entries {
                items.push(self.reclassify_inbox_entry(entry).await);
            }
            let (preamble_own, preamble_peer) = preambles_for_items(caller, &items);
            return (
                InboxResult {
                    items,
                    wake,
                    has_active_interest,
                    guidance: None,
                    preamble_own,
                    preamble_peer,
                },
                None,
            );
        }

        let active_lease_ticket = if matches!(caller.kind, ClientKind::McpShim) {
            caller
                .endpoint
                .as_ref()
                .and_then(|ep| self.active_lease(ep))
                .map(|l| l.ticket)
        } else {
            None
        };
        let delivery = self.next_delivery_id();
        let mut matched_entries = Vec::new();
        let mut released = Vec::new();
        let filter = caller
            .endpoint
            .as_ref()
            .map_or(crate::live::LiveFilter::Open, |ep| self.live_filter(ep));
        let me = self.me();
        let mut live_taken = false;
        {
            let mut st = self.state();
            let local_pairs = st.local_pairs.clone();
            for entry in &mut st.inbox {
                if matched_entries.len() >= limit {
                    break;
                }
                let note_ok = params.include_notes || !entry.is_note;
                let ticket_ok = params
                    .ticket
                    .as_ref()
                    .is_none_or(|tk| entry.item.ticket == *tk);
                let lease_ok = active_lease_ticket
                    .as_ref()
                    .is_none_or(|tk| entry.item.ticket == *tk);
                let visible = note_ok
                    && ticket_ok
                    && lease_ok
                    && entry.lease.is_none()
                    && caller.endpoint.is_some()
                    && entry.endpoint == caller.endpoint
                    && crate::live::live_entry_visible(
                        &filter,
                        &me,
                        &local_pairs,
                        entry,
                        &mut live_taken,
                    );
                if visible {
                    entry.lease = Some((delivery.clone(), conn));
                    if let Some(cap) = entry.live_capability {
                        released.push((entry.item.ticket.clone(), cap));
                    }
                    matched_entries.push(entry.clone());
                }
            }
        }
        let mut items = Vec::with_capacity(matched_entries.len());
        for entry in &matched_entries {
            items.push(self.reclassify_inbox_entry(entry).await);
        }
        if let Some(ep) = &caller.endpoint
            && !released.is_empty()
        {
            // Content release: the confined live turn starts NOW (never at doorbell time).
            self.begin_confined_turns(ep, released).await;
        }
        let delivery_opt = (!items.is_empty()).then_some(delivery);
        let (preamble_own, preamble_peer) = preambles_for_items(caller, &items);
        (
            InboxResult {
                items,
                wake,
                has_active_interest,
                guidance: None,
                preamble_own,
                preamble_peer,
            },
            delivery_opt,
        )
    }

    /// `mcp.status`: ticket state (`McpShim` and non-TTY `Cli` only see their own tickets).
    pub fn ticket_status(
        &self,
        caller: &Caller,
        params: &TicketStatusParams,
    ) -> Result<TicketStatusResult, EngineError> {
        let endpoint_scoped = matches!(caller.kind, ClientKind::McpShim)
            || (caller.kind == ClientKind::Cli && !caller.tty);
        let t = self
            .ticket(&params.ticket)
            .filter(|t| !endpoint_scoped || (t.endpoint.is_some() && t.endpoint == caller.endpoint))
            .ok_or_else(|| EngineError::NotFound(format!("ticket {}", params.ticket)))?;
        let (reply_source, reply_from) = if t.reply_text.is_some() {
            let live_origin = self.classify_origin_cached(&t.peer, t.origin_evidence.as_ref());
            let effective = t.reply_source.min(live_origin);
            let from = if effective != t.reply_source {
                let same_participant = t.peer.participant == self.me().participant;
                Some(
                    agentchat_policy::sender_label(
                        effective,
                        t.reply_from.as_deref().unwrap_or("connected session"),
                        None,
                        None,
                        &self.display_name(),
                        same_participant,
                    )
                    .as_str()
                    .to_string(),
                )
            } else {
                t.reply_from
            };
            (effective, from)
        } else {
            (PeerOrigin::Peer, None)
        };
        let (preamble_own, preamble_peer) =
            preambles_for_reply(caller, t.reply_text.is_some(), reply_source);
        Ok(TicketStatusResult {
            ticket: t.task,
            thread: t.thread,
            state: t.state,
            reply_text: t.reply_text,
            provenance: t.provenance,
            reason: t.reason,
            reply_source,
            reply_from,
            guidance: None,
            preamble_own,
            preamble_peer,
        })
    }
}
