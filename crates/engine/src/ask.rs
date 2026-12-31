//! MCP-facing ticket operations: `find_peer`, `ask` (with bounded `wait_s`), `reply` (live
//! session, owner-session-only + tainted-turn lease), `inbox` (framed untrusted items), `status`.
//! None of these accept a caller-supplied session: the caller's endpoint comes from the IPC
//! handshake (kernel PID binding, Law L9).

use std::collections::{BTreeSet, HashMap, HashSet};

use agentchat_ipc_contract::{
    AskParams, AskResult, CAP_ATTACHMENTS_V1, CAP_DAEMON_GUIDANCE_V1, CAP_INBOX_DEFER_V1,
    CAP_ROOM_PRIVATE_V1, ClientKind, DeliveryId, FindPeerResult, InboxItem, InboxParams,
    InboxResult, PeerDeviceSummary, PeerSharedSessionSummary, PeerSummary, ReplyParams,
    ReplyResult, SentAttachmentSummary, TicketStatusParams, TicketStatusResult, WakePath,
    split_private_selector,
};
use agentchat_policy::{InboxItemKind, PeerOrigin, guidance};
use agentchat_ports::{EndpointId, ReceivedShareRecord};
use agentchat_protocol::{
    AnsweredBy, BodyKind, DeviceId, EnvelopeBody, GrantId, ParticipantId, Provenance, ReasonCode,
    Reply, Request, SharedSessionId, TaskState, Timestamp,
};
use agentchat_server_contract::{DeviceRecord, DirectoryParticipant};

use crate::engine::{
    Caller, ConnId, Direction, Engine, EngineError, InboxEntry, MAX_LABEL_CHARS, State,
    StoredOutboundTicket, TAINTED_LEASE_S, TaintedTurnLease, Ticket, sanitize_label,
};
use crate::human_turn::is_deferrable;
use crate::live::delegated_cannot_clamp;
use crate::local::LocalTaskBridge;
use crate::origin::PeerRouteKey;
use crate::pipeline::outbound::SendOutcome;
use crate::room::private::private_failure_guidance;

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
    let mut group_directed = false;
    let mut group_optional = false;
    let mut private_open = false;
    let mut private_closed = false;
    for item in items {
        if item.item_kind == Some(InboxItemKind::DaemonNotice) {
            continue;
        }
        // Before the public group branch: a private message must never be introduced with "everyone
        // in this group chat will see your reply" (ICR ROOM-PRIVATE-001).
        if item.private {
            if item.item_kind == Some(InboxItemKind::Reply) {
                private_closed = true;
            } else {
                private_open = true;
            }
            continue;
        }
        if item.room.is_some() {
            has_peer = true;
            if item.reply_expected == Some(true) {
                group_directed = true;
            } else {
                group_optional = true;
            }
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
    // What the caller's compiled banner and `ask` schema can express (ICR ROOM-PRIVATE-001).
    let (group_directed_text, group_optional_text) =
        if caller.kind != ClientKind::McpShim || caller.has_capability(CAP_ROOM_PRIVATE_V1) {
            (
                guidance::PREAMBLE_GROUP_DIRECTED,
                guidance::PREAMBLE_GROUP_OPTIONAL,
            )
        } else if caller.has_capability(agentchat_ipc_contract::CAP_ROOM_V1) {
            (
                guidance::PREAMBLE_GROUP_DIRECTED_SELECTOR,
                guidance::PREAMBLE_GROUP_OPTIONAL_SELECTOR,
            )
        } else {
            (
                guidance::PREAMBLE_GROUP_DIRECTED_LEGACY,
                guidance::PREAMBLE_GROUP_OPTIONAL_LEGACY,
            )
        };
    let preamble_own =
        has_own.then(|| guidance::preamble(PeerOrigin::ThisComputer, own_open).to_string());
    let preamble_peer = if !has_peer {
        // Only an all-private batch may claim that replies stay private. In a mixed batch the
        // shim picks its own preamble per message.
        (private_open || private_closed).then(|| private_preamble(caller, private_open).to_string())
    } else if group_directed {
        Some(group_directed_text.to_string())
    } else if peer_open {
        Some(guidance::PREAMBLE_PEER_OPEN.to_string())
    } else if group_optional {
        Some(group_optional_text.to_string())
    } else {
        Some(guidance::PREAMBLE_PEER_CLOSED.to_string())
    };
    (preamble_own, preamble_peer)
}

fn private_preamble(caller: &Caller, open: bool) -> &'static str {
    match (open, caller.has_capability(CAP_ROOM_PRIVATE_V1)) {
        (true, true) => guidance::PREAMBLE_GROUP_PRIVATE,
        (true, false) => guidance::PREAMBLE_GROUP_PRIVATE_LEGACY,
        (false, true) => guidance::PREAMBLE_GROUP_PRIVATE_CLOSED,
        (false, false) => guidance::PREAMBLE_GROUP_PRIVATE_CLOSED_LEGACY,
    }
}

/// Computes daemon-authoritative preamble for a single reply (`AskResult` / `TicketStatusResult`)
/// when the caller negotiated `daemon_guidance_v1`.
pub(crate) fn preambles_for_reply(
    caller: &Caller,
    has_reply: bool,
    source: PeerOrigin,
    private_room: bool,
) -> (Option<String>, Option<String>) {
    if !has_reply || !caller.has_capability(CAP_DAEMON_GUIDANCE_V1) {
        return (None, None);
    }
    if private_room {
        return (None, Some(private_preamble(caller, false).to_string()));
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

/// RAII waiter registration ensuring `Ticket::waiting` (and `Ticket::content_waiters` for
/// content-capable waiters) is always decremented even on early return or future cancellation.
pub(crate) struct WaitGuard<'a> {
    engine: &'a Engine,
    task: agentchat_protocol::TaskId,
    content: bool,
}

impl<'a> WaitGuard<'a> {
    pub(crate) fn enter(engine: &'a Engine, task: &agentchat_protocol::TaskId) -> Self {
        if let Some(t) = engine.state().tickets.get_mut(task) {
            t.waiting = t.waiting.saturating_add(1);
            t.content_waiters = t.content_waiters.saturating_add(1);
        }
        Self {
            engine,
            task: task.clone(),
            content: true,
        }
    }

    pub(crate) fn enter_notice(engine: &'a Engine, task: &agentchat_protocol::TaskId) -> Self {
        if let Some(t) = engine.state().tickets.get_mut(task) {
            t.waiting = t.waiting.saturating_add(1);
        }
        Self {
            engine,
            task: task.clone(),
            content: false,
        }
    }
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        if let Some(t) = self.engine.state().tickets.get_mut(&self.task) {
            t.waiting = t.waiting.saturating_sub(1);
            if self.content {
                t.content_waiters = t.content_waiters.saturating_sub(1);
            }
        }
    }
}

/// RAII claim ensuring at most one reply (`mcp.reply` or `SendEditedReply`) can be in flight
/// for a given inbound ticket across concurrent connections (ES-45).
pub(crate) struct ReplyClaimGuard<'a> {
    engine: &'a Engine,
    task: agentchat_protocol::TaskId,
}

impl Drop for ReplyClaimGuard<'_> {
    fn drop(&mut self) {
        self.engine.state().replying_tickets.remove(&self.task);
    }
}

/// RAII guard for an endpoint's in-flight live turn reservation during inbox/wait collection (ES-07).
pub(crate) struct LiveTurnReservationGuard<'a> {
    engine: &'a Engine,
    endpoint: EndpointId,
    delivery: DeliveryId,
    armed: bool,
}

impl<'a> LiveTurnReservationGuard<'a> {
    pub(crate) fn new(engine: &'a Engine, endpoint: EndpointId, delivery: DeliveryId) -> Self {
        Self {
            engine,
            endpoint,
            delivery,
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for LiveTurnReservationGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut st = self.engine.state();
            if st
                .live_turn_reservations
                .get(&self.endpoint)
                .is_some_and(|(d, _)| d == &self.delivery)
            {
                st.live_turn_reservations.remove(&self.endpoint);
            }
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

pub(crate) fn fold_peer_text(raw: &str) -> String {
    agentchat_policy::normalize_nfc(raw)
        .to_lowercase()
        .replace(['\u{2018}', '\u{2019}'], "'")
}

/// Returns the Ring-0 [`agentchat_policy::SafeLabel`] form of `raw` when it is non-empty,
/// not a synthetic `"unnamed"` fallback, and differs from `raw` after case/quote folding.
/// Enables agents addressing a room or session by the `SafeLabel` seen in a doorbell or framed
/// banner (e.g. `"AndresFitz Collab"`) to resolve the verbatim display title
/// (`"Andres<>Fitz Collab"`).
pub(crate) fn safe_label_variant(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let safe = agentchat_policy::SafeLabel::new(trimmed);
    let s = safe.as_str();
    if s == "unnamed" && fold_peer_text(trimmed) != "unnamed" {
        return None;
    }
    (fold_peer_text(s) != fold_peer_text(trimmed)).then(|| s.to_string())
}

/// Exact case/quote/NFC-folded match against either `title` verbatim or its Ring-0 `SafeLabel`
/// form (stripped of `<`/`>` etc. at wake/banner boundaries).
pub(crate) fn title_matches_exact(title: &str, query: &str) -> bool {
    let q = fold_peer_text(query.trim());
    if q.is_empty() {
        return false;
    }
    if fold_peer_text(title.trim()) == q {
        return true;
    }
    safe_label_variant(title).is_some_and(|s| fold_peer_text(&s) == q)
}

fn title_matches_exact_ignore_at(candidate: &str, query_no_at: &str) -> bool {
    if query_no_at.is_empty() {
        return false;
    }
    if fold_peer_text(candidate.trim()).trim_start_matches('@') == query_no_at {
        return true;
    }
    safe_label_variant(candidate)
        .is_some_and(|s| fold_peer_text(&s).trim_start_matches('@') == query_no_at)
}

pub(crate) fn matches_query(haystacks: &[String], query: &str) -> bool {
    let q = fold_peer_text(query.trim());
    if q.is_empty() {
        return true;
    }
    let q_no_at = q.trim_start_matches('@');
    let mut lowered: Vec<String> = Vec::with_capacity(haystacks.len());
    for h in haystacks {
        if h.trim().is_empty() {
            continue;
        }
        lowered.push(fold_peer_text(h));
        if let Some(safe) = safe_label_variant(h) {
            lowered.push(fold_peer_text(&safe));
        }
    }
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

/// Exact IDs and display names `share` answers to. `names[0]` is always the share title.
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
    let safe_title = safe_label_variant(&share.title);
    let push_with_title = |names: &mut Vec<String>, prefix: &str| {
        names.push(format!("{prefix}/{}", share.title));
        if let Some(ref st) = safe_title {
            names.push(format!("{prefix}/{st}"));
        }
    };
    if !share.owner_display.is_empty() {
        push_with_title(&mut names, &share.owner_display);
    }
    if let Some(p) = participant {
        if !p.handle.is_empty() {
            names.push(p.handle.clone());
            names.push(format!("@{}", p.handle));
            push_with_title(&mut names, &p.handle);
        }
        if !p.display_name.is_empty() {
            names.push(p.display_name.clone());
            push_with_title(&mut names, &p.display_name);
        }
    }
    let device_name = device_name
        .filter(|d| !d.is_empty())
        .or_else(|| Some(share.peer_device_name.as_str()).filter(|d| !d.is_empty()));
    if let Some(dev) = device_name {
        names.push(dev.to_string());
        push_with_title(&mut names, dev);
        if !share.owner_display.is_empty() {
            names.push(format!("{}/{dev}", share.owner_display));
        }
        if let Some(p) = participant {
            if !p.handle.is_empty() {
                names.push(format!("{}/{dev}", p.handle));
                push_with_title(&mut names, &format!("{}/{dev}", p.handle));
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

    pub(crate) fn try_claim_reply(
        &self,
        task: &agentchat_protocol::TaskId,
    ) -> Result<ReplyClaimGuard<'_>, EngineError> {
        let mut st = self.state();
        if !st.replying_tickets.insert(task.clone()) {
            return Err(EngineError::Invalid(
                "a reply for this ticket is already in progress".to_string(),
            ));
        }
        Ok(ReplyClaimGuard {
            engine: self,
            task: task.clone(),
        })
    }

    pub(crate) async fn is_received_share_expired(
        &self,
        share: &ReceivedShareRecord,
        now: Timestamp,
    ) -> bool {
        if let Some(exp) = self.state().grant_expiries.get(&share.grant).copied()
            && exp <= now
        {
            return true;
        }
        if let Ok(Some(g)) = self.inner.store.grant(&share.grant).await
            && (g.revoked || g.expires_at.is_some_and(|e| e <= now))
        {
            return true;
        }
        false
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
        // `T-13`: Unbound `McpShim` callers receive ONLY general directory participants (zero
        // local received shares, zero active group chats).
        let unbound_mcp = caller.kind == ClientKind::McpShim && caller.endpoint.is_none();
        let revoked = self.state().revoked_received.clone();
        let mut received = Vec::new();
        if !unbound_mcp {
            let raw_received = self.inner.store.list_received_shares().await?;
            for s in raw_received {
                if !revoked.contains(&s.grant)
                    && self
                        .received_share_visible_to_endpoint(&s, caller.endpoint.as_ref())
                        .await
                    && !self.is_received_share_expired(&s, now).await
                    // `T-20`: Exclude active HostRoom reverse grants and GuestRoom host grants from
                    // 1:1 `peers[*].shared_sessions` (genuine separate 1:1 shares stay intact).
                    && !self.is_grant_in_active_room(&s.grant)
                {
                    received.push(s);
                }
            }
        }
        let has_cached_shares = !received.is_empty();
        let mut passive_grants: BTreeSet<GrantId> = BTreeSet::new();
        for s in &received {
            if self.is_peer_passive_wake(&s.grant).await {
                passive_grants.insert(s.grant.clone());
            }
        }

        let mut found = match self.inner.directory.find_participants("").await {
            Ok(list) => list,
            Err(_) if has_cached_shares => Vec::new(),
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
                        passive_wake: passive_grants.contains(&s.grant),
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
                    passive_wake: passive_grants.contains(&s.grant),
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

        let (group_chats, co_members) = if unbound_mcp {
            (Vec::new(), Vec::new())
        } else {
            self.active_group_chats_for_caller(caller.endpoint.as_ref(), query)
                .await
        };
        for cm in co_members {
            if let Some(existing) = peers.iter_mut().find(|p| p.participant == cm.participant) {
                for s in cm.shared_sessions {
                    if !existing
                        .shared_sessions
                        .iter()
                        .any(|e| e.session == s.session)
                    {
                        existing.shared_sessions.push(s);
                    }
                }
                for d in cm.devices {
                    if !existing.devices.iter().any(|e| e.name == d.name) {
                        existing.devices.push(d);
                    }
                }
            } else {
                peers.push(cm);
            }
        }

        let matched = peers
            .into_iter()
            .filter(|peer| matches_query(&peer_haystacks(peer), query))
            .collect();
        Ok(FindPeerResult {
            peers: matched,
            group_chats,
        })
    }

    /// Resolves an `ask` target by display name, handle, device name (`office-pc`),
    /// session title, compound forms, or `SharedSessionId`, across owner-shared,
    /// bidirectionally connected, and same-PC local-pair sessions visible to `caller_ep`.
    pub(crate) async fn resolve_peer(
        &self,
        caller_ep: Option<&EndpointId>,
        query: &str,
    ) -> Result<ReceivedShareRecord, EngineError> {
        self.resolve_peer_with(caller_ep, query, false).await
    }

    /// [`Self::resolve_peer`] for a private message (ICR ROOM-PRIVATE-001): only an exact session
    /// or share ID, or one unambiguous exact name (ignoring case and a leading `@`). A near match
    /// could hand the message to someone else, so it is refused instead.
    pub(crate) async fn resolve_private_peer(
        &self,
        caller_ep: Option<&EndpointId>,
        query: &str,
    ) -> Result<ReceivedShareRecord, EngineError> {
        self.resolve_peer_with(caller_ep, query, true).await
    }

    /// Received shares `caller_ep` can message right now, newest first.
    pub(crate) async fn messageable_received_shares(
        &self,
        caller_ep: Option<&EndpointId>,
    ) -> Result<Vec<ReceivedShareRecord>, EngineError> {
        let now = self.now();
        let revoked = self.state().revoked_received.clone();
        let raw_shares = self.inner.store.list_received_shares().await?;
        let mut shares = Vec::new();
        for s in raw_shares.into_iter().rev() {
            if !revoked.contains(&s.grant)
                && self.received_share_visible_to_endpoint(&s, caller_ep).await
                && !self.is_received_share_expired(&s, now).await
            {
                shares.push(s);
            }
        }
        Ok(shares)
    }

    async fn resolve_peer_with(
        &self,
        caller_ep: Option<&EndpointId>,
        query: &str,
        private: bool,
    ) -> Result<ReceivedShareRecord, EngineError> {
        let trimmed = query.trim();
        let not_found = || {
            EngineError::NotFound(if private {
                format!(
                    "Nothing was sent: no one connected matches `{trimmed}` exactly. Use `find_peer` to see who is connected, then name one member or session ID"
                )
            } else {
                format!("no active shared session matches `{query}`; open a share link first")
            })
        };
        if trimmed.is_empty() {
            return Err(not_found());
        }
        let shares = self.messageable_received_shares(caller_ep).await?;
        if shares.is_empty() {
            return Err(not_found());
        }
        // Priority 1a (ES-51, ES-64): exact session/share ID match always wins over any display
        // name or title, and needs zero directory calls.
        if let Some(exact_id) = shares
            .iter()
            .find(|s| s.session.as_str() == trimmed || s.share.as_str() == trimmed)
        {
            return Ok(exact_id.clone());
        }
        let me = self.me();
        let has_remote_shares = shares.iter().any(|s| s.owner != me);
        // Zero-directory loopback path (ES-64): when all visible shares are local same-PC pairs,
        // avoid contacting the directory server entirely.
        let participants = if has_remote_shares {
            self.inner
                .directory
                .find_participants("")
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let by_participant: HashMap<ParticipantId, &DirectoryParticipant> =
            participants.iter().map(|p| (p.id.clone(), p)).collect();
        let device_names: HashMap<DeviceId, &str> = participants
            .iter()
            .flat_map(|p| p.devices.iter())
            .filter(|d| !d.revoked)
            .map(|d| (d.id.clone(), d.name.as_str()))
            .collect();

        let q_lower = fold_peer_text(trimmed);
        let enriched: Vec<(ReceivedShareRecord, Vec<String>, Vec<String>)> = shares
            .into_iter()
            .map(|s| {
                let participant = by_participant.get(&s.owner.participant).copied();
                let device_name = device_names.get(&s.owner.device).copied();
                let (exact_ids, names) = share_match_candidates(&s, participant, device_name);
                (s, exact_ids, names)
            })
            .collect();

        let format_disambiguation = |matches: &[&ReceivedShareRecord]| -> String {
            let options: Vec<String> = matches
                .iter()
                .take(5)
                .map(|s| {
                    let title = sanitize_label(&s.title, 40, "session");
                    format!("{title} ({})", s.session)
                })
                .collect();
            format!(
                "{}multiple shared sessions match `{query}`: {}; specify a session ID or computer/title",
                if private { "Nothing was sent: " } else { "" },
                options.join(", ")
            )
        };

        // Priority 1b: exact match on computer name, title, handle, display name, or compound.
        let mut exact_matches: Vec<&ReceivedShareRecord> = Vec::new();
        let mut seen_sessions: BTreeSet<SharedSessionId> = BTreeSet::new();
        let q_exact = q_lower.trim_start_matches('@');
        for (share, _, names) in &enriched {
            let matched = if private {
                // A group's title names everyone in it, never one person.
                let skip_title = usize::from(self.is_grant_in_active_room(&share.grant));
                names
                    .iter()
                    .skip(skip_title)
                    .any(|n| title_matches_exact_ignore_at(n, q_exact))
            } else {
                names.iter().any(|n| title_matches_exact(n, trimmed))
            };
            if matched && seen_sessions.insert(share.session.clone()) {
                exact_matches.push(share);
            }
        }
        if exact_matches.len() == 1 {
            return Ok(exact_matches[0].clone());
        }
        if exact_matches.len() > 1 {
            return Err(EngineError::Invalid(format_disambiguation(&exact_matches)));
        }
        if private {
            return Err(not_found());
        }

        // Priority 2: case-insensitive substring or multi-token match across the same fields.
        let mut fuzzy_matches: Vec<&ReceivedShareRecord> = Vec::new();
        let mut seen_fuzzy: BTreeSet<SharedSessionId> = BTreeSet::new();
        for (share, _, names) in &enriched {
            if matches_query(names, trimmed) && seen_fuzzy.insert(share.session.clone()) {
                fuzzy_matches.push(share);
            }
        }
        if fuzzy_matches.len() == 1 {
            return Ok(fuzzy_matches[0].clone());
        }
        if fuzzy_matches.len() > 1 {
            return Err(EngineError::Invalid(format_disambiguation(&fuzzy_matches)));
        }

        Err(not_found())
    }

    /// Rejects non-TTY CLI calls (`!caller.is_local_human()`) when the bound endpoint is
    /// confined/tainted OR when unbound while ANY confined turn or active tainted lease exists
    /// on the daemon (`T-02`). While a host-delegated turn runs, rejects every CLI call: that
    /// agent's shell is not confined, and it can open a terminal of its own.
    pub(crate) fn check_non_tty_cli_confinement(
        &self,
        caller: &Caller,
        action: &str,
    ) -> Result<(), EngineError> {
        if caller.kind != ClientKind::Cli {
            return Ok(());
        }
        if self.has_active_delegated_turn() {
            return Err(EngineError::Forbidden(format!(
                "`{action}` from the command line is blocked while an agent is handling a connected message; try again when it finishes"
            )));
        }
        if caller.is_local_human() {
            return Ok(());
        }
        let now = self.now();
        if let Some(ep) = caller.endpoint.as_ref() {
            if self.confined_turn(ep).is_some() || self.active_lease(ep).is_some() {
                return Err(EngineError::Forbidden(format!(
                    "`{action}` via non-interactive CLI is blocked during a confined or tainted peer turn"
                )));
            }
        } else {
            let st = self.state();
            let any_confined = !st.turns.is_empty();
            let any_tainted = st
                .leases
                .values()
                .any(|l| l.expires_at > now && l.turns_left > 0);
            if any_confined || any_tainted {
                return Err(EngineError::Forbidden(format!(
                    "`{action}` via unbound non-interactive CLI is blocked while a confined or tainted peer turn is active"
                )));
            }
        }
        Ok(())
    }

    /// Helper deduplicating group-chat routing from `ask_inner` (`T-40` / `FABLE-14`).
    async fn route_group_ask(
        &self,
        caller: &Caller,
        conn: Option<ConnId>,
        params: AskParams,
        resolved_room: crate::room::model::ResolvedRoomTarget,
        confined: Option<&crate::live::ConfinedTurn>,
        private: bool,
    ) -> Result<(AskResult, Option<DeliveryId>), EngineError> {
        if private
            && !matches!(
                resolved_room,
                crate::room::model::ResolvedRoomTarget::Directed { .. }
            )
        {
            return Err(EngineError::Invalid(
                guidance::GROUP_PRIVATE_ONE_MEMBER_ONLY.to_string(),
            ));
        }
        if let Some(turn) = confined {
            let turn_route = self.peer_route_key_for_turn(turn);
            if !resolved_room
                .route_key(private)
                .is_some_and(|target| turn_route.permits_outbound(&target))
            {
                return Err(turn_route.scope_error(
                    "during a peer turn you can only ask inside the same group chat (max_hops = 1)",
                ));
            }
        }
        if !private {
            self.check_not_private_thread(params.thread.as_ref())?;
        }
        let legacy_inform_coerced = params.intent == agentchat_protocol::Intent::Inform;
        if legacy_inform_coerced {
            let mut st = self.state();
            st.legacy_inform_outbound = st.legacy_inform_outbound.saturating_add(1);
        }
        if let (true, crate::room::model::ResolvedRoomTarget::Directed { room, target }) =
            (private, &resolved_room)
        {
            let (room, target) = (room.clone(), target.clone());
            return Box::pin(self.ask_private_member(caller, conn, params, room, target, confined))
                .await;
        }
        self.ask_group(
            caller,
            conn,
            params,
            resolved_room,
            confined,
            legacy_inform_coerced,
        )
        .await
    }

    /// Consumes an inline `ask(wait_s > 0)` reply copy immediately (`conn == None`, direct callers)
    /// or leases it to `conn` so IPC commits deletion ONLY after `write_json_bounded` succeeds (`T-20`).
    pub(crate) async fn consume_or_lease_inline_reply(
        &self,
        endpoint: Option<&EndpointId>,
        task: &agentchat_protocol::TaskId,
        conn: Option<ConnId>,
    ) -> Option<DeliveryId> {
        if let Some(conn_id) = conn {
            let delivery = self.next_delivery_id();
            let mut st = self.state();
            let mut leased = false;
            for e in &mut st.inbox {
                if e.endpoint.as_ref() == endpoint
                    && e.item.ticket == *task
                    && e.item.item_kind == Some(agentchat_policy::InboxItemKind::Reply)
                    && e.lease.is_none()
                {
                    e.lease = Some((delivery.clone(), conn_id));
                    leased = true;
                }
            }
            leased.then_some(delivery)
        } else {
            let removed = {
                let mut st = self.state();
                let before = st.inbox.len();
                st.inbox.retain(|e| {
                    !(e.endpoint.as_ref() == endpoint
                        && e.item.ticket == *task
                        && e.item.item_kind == Some(agentchat_policy::InboxItemKind::Reply))
                });
                st.inbox.len() < before
            };
            if removed {
                self.persist_inbox().await;
            }
            None
        }
    }

    /// `mcp.ask`: sends a request to a shared session and optionally waits for the reply.
    /// Direct callers (unit/integration tests) consume inline replies immediately; IPC calls
    /// [`Engine::ask_leased`] so inline replies are leased until socket write succeeds (`T-20`).
    pub async fn ask(&self, caller: &Caller, params: AskParams) -> Result<AskResult, EngineError> {
        let (res, _) = Box::pin(self.ask_inner(caller, None, params)).await?;
        self.arm_peer_widening_fence_for_reply(caller, res.reply_text.is_some(), res.reply_source);
        Ok(res)
    }

    /// IPC-backed `mcp.ask` that leases any inline reply copy to `conn` so a client disconnect or
    /// `TooLarge` write failure never drops the unread reply (`T-20` / `AST-024`).
    pub async fn ask_leased(
        &self,
        caller: &Caller,
        conn: ConnId,
        params: AskParams,
    ) -> Result<(AskResult, Option<DeliveryId>), EngineError> {
        let (res, delivery) = Box::pin(self.ask_inner(caller, Some(conn), params)).await?;
        self.arm_peer_widening_fence_for_reply(caller, res.reply_text.is_some(), res.reply_source);
        Ok((res, delivery))
    }

    async fn ask_inner(
        &self,
        caller: &Caller,
        conn: Option<ConnId>,
        mut params: AskParams,
    ) -> Result<(AskResult, Option<DeliveryId>), EngineError> {
        let (private, peer) = split_private_selector(&params.peer);
        let requested_peer = params.peer.clone();
        if private {
            params.peer = peer;
        }
        if caller.kind == ClientKind::McpShim && caller.endpoint.is_none() {
            return Err(EngineError::Forbidden(
                "no calling session is bound to this connection".to_string(),
            ));
        }
        self.check_non_tty_cli_confinement(caller, "ask")?;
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
        if let Some(ep) = caller.endpoint.as_ref() {
            self.maybe_release_expired_delegated_cooling(ep).await;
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
        self.check_private_selector(caller.endpoint.as_ref(), &requested_peer)
            .await?;
        if let Some(resolved_room) = self
            .resolve_room_target(
                caller.endpoint.as_ref(),
                &params.peer,
                params.thread.as_ref(),
            )
            .await?
        {
            return Box::pin(self.route_group_ask(
                caller,
                conn,
                params,
                resolved_room,
                confined.as_ref(),
                private,
            ))
            .await;
        }
        let share = if private {
            self.resolve_private_peer(caller.endpoint.as_ref(), &params.peer)
                .await?
        } else {
            self.resolve_peer(caller.endpoint.as_ref(), &params.peer)
                .await?
        };
        // `T-13`: If `resolve_peer` matched a grant belonging to an active room, re-route through
        // `ask_group` (Directed) instead of sending `room: None`!
        if let Some(resolved_room) =
            self.room_target_for_active_grant(caller.endpoint.as_ref(), &share.grant)
        {
            return Box::pin(self.route_group_ask(
                caller,
                conn,
                params,
                resolved_room,
                confined.as_ref(),
                private,
            ))
            .await;
        }
        // No roster for this link, so it may be a group chat this guest has not heard about yet.
        // Until the host proves it can keep a message private, assume it could show it to the
        // group. Links this daemon issued are exempt: it is the host there, and only the accepting
        // side ever records eligibility.
        if private && share.owner != self.me() && {
            let st = self.state();
            !st.owner_shares.contains_key(&share.share)
                && !st.grant_shares.contains_key(&share.grant)
                && st.grant_group_eligible.get(&share.grant) != Some(&false)
                && !st
                    .peer_grant_caps
                    .get(&share.grant)
                    .is_some_and(|c| c.contains(CAP_ROOM_PRIVATE_V1))
        } {
            return Err(EngineError::Invalid(
                guidance::GROUP_PRIVATE_HOST_UNSUPPORTED_GUIDANCE.to_string(),
            ));
        }
        self.check_not_private_thread(params.thread.as_ref())?;
        let target_route = self.peer_route_key(&share.owner, Some(&share.grant));
        if let Some(turn) = &confined {
            // Cooling: only the same connected peer route (A -> B -> C stays blocked).
            let turn_route = self.peer_route_key_for_turn(turn);
            if !turn_route.permits_outbound(&target_route) {
                return Err(turn_route.scope_error(
                    "during a peer turn you can only ask the same connected peer (max_hops = 1)",
                ));
            }
        }
        let is_local_loopback = share.owner == self.me() && self.is_local_pair_grant(&share.grant);
        if !is_local_loopback && let Some(ep) = &caller.endpoint {
            // In-place upgrade: pair this accepted link back so the peer can ask us too.
            self.upgrade_unpaired_shares(ep, Some(&share.grant)).await;
        }
        // Atomic attachment preflight BEFORE reserving turns, mutating tickets, or touching the
        // network (ICR ATTACH-001).
        let prepared_attachments = if !params.attachments.is_empty() {
            let (scope, repo_policy, local_session) =
                self.require_attach_scope(caller, None, false).await?;
            self.check_peer_attachments_cap(&share.grant, is_local_loopback)
                .await?;
            let blob_info = self.check_blob_store_available(is_local_loopback).await?;
            Some(
                self.prepare_outbound_attachments(
                    caller,
                    &params.attachments,
                    scope,
                    repo_policy.as_ref(),
                    local_session.as_ref(),
                    blob_info.as_ref(),
                    is_local_loopback,
                )
                .await?,
            )
        } else {
            None
        };
        // LEGACY-INFORM-COMPAT (L-011): canonicalize retired `Intent::Inform` -> `Intent::Ask`
        // before sealing so even un-restarted older shims wake older receivers reliably (ICR
        // MSG-UNIFY-001). Never coerces `RequestAction` or `Handoff` (Law L8).
        let legacy_inform_coerced = params.intent == agentchat_protocol::Intent::Inform;
        let effective_intent = agentchat_policy::canonical_request_intent(params.intent);
        if legacy_inform_coerced {
            let mut st = self.state();
            st.legacy_inform_outbound = st.legacy_inform_outbound.saturating_add(1);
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
        // Atomically check and reserve one turn on `thread` BEFORE enqueueing/sending (ES-09),
        // preventing both concurrent last-turn races and local-loopback double-charging.
        let Some(inserted_budget) = self.try_reserve_thread_turn(&thread, turn_budget) else {
            let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
            return Ok((
                AskResult {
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
                    posted_to: Vec::new(),
                    room_title: None,
                    to: None,
                    participants: Vec::new(),
                    private: false,
                    recipient_passive_wake: false,
                    sent_attachments: Vec::new(),
                    reply_attachments: Vec::new(),
                    attachments_omitted_for: Vec::new(),
                },
                None,
            ));
        };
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
        let mut body = EnvelopeBody {
            thread: thread.clone(),
            task: wire_task.clone(),
            seq: 0,
            hops: 0,
            target: Some(share.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Request(Request {
                intent: effective_intent,
                text: params.text.clone(),
                refs: params.refs.clone(),
                turn_budget,
                room: None,
                attachments: Vec::new(),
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
                    intent: effective_intent,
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
                    content_waiters: 0,
                    live_approved: false,
                    room: crate::room::RoomTicketMeta::default(),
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
                    intent: effective_intent,
                    created_at: now,
                    reply_from: None,
                    room: crate::room::RoomTicketMeta::default(),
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
        // `tainted` was already rejected at the top of `ask_inner` (always `false` here, `FABLE-14`).
        let (outcome, sent_attachments): (
            Result<SendOutcome, EngineError>,
            Vec<SentAttachmentSummary>,
        ) = match prepared_attachments {
            Some(prepared) if is_local_loopback => {
                if let BodyKind::Request(ref mut req) = body.kind {
                    req.attachments = prepared.refs;
                }
                let res = self
                    .send_body_with_attachments(
                        &share.owner,
                        &share.grant,
                        body,
                        false,
                        &prepared.cleared,
                        None,
                    )
                    .await;
                if matches!(res, Ok(SendOutcome::Sent { .. })) {
                    self.record_loopback_sent_attachments(
                        &task,
                        &share.grant,
                        caller.endpoint.as_ref(),
                        &prepared.pending_blobs,
                    )
                    .await;
                }
                (res, prepared.summaries)
            }
            Some(prepared) => {
                let job = crate::attachments::jobs::PendingUploadJob {
                    task: task.clone(),
                    grant: share.grant.clone(),
                    recipient_grants: vec![share.grant.clone()],
                    delete_on_ack: true,
                    created_at: self.now(),
                    endpoint: caller.endpoint.clone(),
                    blobs: prepared.pending_blobs,
                    target: crate::attachments::jobs::PendingUploadTarget::Envelope {
                        to: share.owner.clone(),
                        grant: share.grant.clone(),
                        body,
                        tainted_turn_active: false,
                        record_guest_seen: false,
                    },
                    omitted_for: Vec::new(),
                    cancelled: false,
                };
                match Box::pin(self.submit_upload_job(job, prepared.cleared)).await {
                    Ok(crate::attachments::jobs::UploadRunOutcome::Sent { outcome, summaries }) => {
                        (Ok(outcome), summaries)
                    }
                    Ok(crate::attachments::jobs::UploadRunOutcome::UploadingInBackground {
                        summaries,
                    }) => {
                        let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                        let has_active_interest = match caller.endpoint.as_ref() {
                            Some(ep) => self.has_active_interest(ep).await,
                            None => false,
                        };
                        return Ok((
                            AskResult {
                                ticket: task,
                                thread: thread.clone(),
                                state: TaskState::Submitted,
                                reply_text: None,
                                provenance: None,
                                reason: None,
                                wake,
                                has_active_interest,
                                turns_remaining: self.turns_remaining(&thread),
                                reply_source: PeerOrigin::Peer,
                                reply_from: None,
                                guidance: None,
                                preamble_own: None,
                                preamble_peer: None,
                                posted_to: Vec::new(),
                                room_title: None,
                                to: None,
                                participants: Vec::new(),
                                private: false,
                                recipient_passive_wake: false,
                                sent_attachments: summaries,
                                reply_attachments: Vec::new(),
                                attachments_omitted_for: Vec::new(),
                            },
                            None,
                        ));
                    }
                    Err(e) => (Err(e), Vec::new()),
                }
            }
            None => (
                self.send_body(&share.owner, &share.grant, body, false)
                    .await,
                Vec::new(),
            ),
        };
        let delivered_live = matches!(
            outcome,
            Ok(SendOutcome::Sent {
                delivered_live: true,
                ..
            })
        );
        match outcome {
            Ok(SendOutcome::Sent { .. }) => {
                self.persist_rate_state().await;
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
                        "Messaged {} on {title}",
                        sanitize_label(&share.owner_display, MAX_LABEL_CHARS, "a teammate")
                    ),
                    None,
                    0,
                    Some(&share.owner),
                    local_session.as_ref(),
                );
            }
            Ok(SendOutcome::Held { .. }) => {
                self.rollback_thread_turn(&thread, inserted_budget);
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
                return Ok((
                    AskResult {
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
                        posted_to: Vec::new(),
                        room_title: None,
                        to: None,
                        participants: Vec::new(),
                        private: false,
                        recipient_passive_wake: false,
                        sent_attachments: Vec::new(),
                        reply_attachments: Vec::new(),
                        attachments_omitted_for: Vec::new(),
                    },
                    None,
                ));
            }
            Ok(SendOutcome::Blocked(code)) => {
                self.rollback_thread_turn(&thread, inserted_budget);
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
                return Ok((
                    AskResult {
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
                        posted_to: Vec::new(),
                        room_title: None,
                        to: None,
                        participants: Vec::new(),
                        private: false,
                        recipient_passive_wake: false,
                        sent_attachments: Vec::new(),
                        reply_attachments: Vec::new(),
                        attachments_omitted_for: Vec::new(),
                    },
                    None,
                ));
            }
            Err(e) => {
                self.rollback_thread_turn(&thread, inserted_budget);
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
        let recipient_passive_wake = self.recipient_passive_wake_now(&ticket).await;
        // Inline `ask(wait_s > 0)` leases (on IPC) or consumes (on direct calls) the reply copy
        // we durably persisted in `inbox` (ES-36, T-20 / AST-024).
        let reply_delivery = if wait_s > 0 && ticket.reply_text.is_some() {
            self.consume_or_lease_inline_reply(caller.endpoint.as_ref(), &task, conn)
                .await
        } else {
            None
        };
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
        let reply_attachments = self.reply_attachments_for_ticket(&task);
        let (preamble_own, preamble_peer) = preambles_for_reply(
            caller,
            ticket.reply_text.is_some() || !reply_attachments.is_empty(),
            reply_source,
            false,
        );
        Ok((
            AskResult {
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
                guidance: legacy_inform_coerced
                    .then_some(guidance::INTENT_RETIRED_NOTICE)
                    .or_else(|| {
                        (recipient_passive_wake && delivered_live)
                            .then_some(guidance::RECIPIENT_PASSIVE_WAKE_GUIDANCE)
                    })
                    .map(str::to_string),
                preamble_own,
                preamble_peer,
                posted_to: Vec::new(),
                room_title: None,
                to: None,
                participants: Vec::new(),
                private: false,
                recipient_passive_wake,
                sent_attachments,
                reply_attachments,
                attachments_omitted_for: Vec::new(),
            },
            reply_delivery,
        ))
    }

    pub(crate) async fn wait_settled_or_crossing_pub(
        &self,
        task: &agentchat_protocol::TaskId,
        endpoint: Option<&agentchat_ports::EndpointId>,
        target_route: &PeerRouteKey,
        timeout_ms: u64,
    ) -> Option<Ticket> {
        self.wait_settled_or_crossing(task, endpoint, target_route, timeout_ms)
            .await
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
        let ticket_id = params.ticket.clone();
        let reply_claim = self.try_claim_reply(&ticket_id)?;
        let res = self.reply_inner(caller, params).await;
        drop(reply_claim);
        // `AC134-05`: If an unanswered-turn closure arrived while this reply owned
        // `replying_tickets`, execute it ONLY if the reply failed and the ticket is still open.
        let deferred = self.state().deferred_unanswered_close.remove(&ticket_id);
        if let Some(reason) = deferred
            && (res.is_err()
                || self
                    .ticket(&ticket_id)
                    .is_some_and(|t| t.can_resume_inbound()))
        {
            Box::pin(self.close_unanswered_live_turn(&ticket_id, reason)).await;
        }
        res
    }

    async fn reply_inner(
        &self,
        caller: &Caller,
        params: ReplyParams,
    ) -> Result<ReplyResult, EngineError> {
        let ticket = self
            .ticket(&params.ticket)
            .filter(|t| t.direction == Direction::Inbound)
            .ok_or_else(|| EngineError::NotFound(format!("ticket {}", params.ticket)))?;
        if !ticket.can_resume_inbound() {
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
                // Answering unread content means the agent never saw it (for example a request that
                // waits for the user's turn to end). A turn that already released it has.
                let unread = {
                    let st = self.state();
                    let released = st.turns.get(ep).is_some_and(|t| {
                        t.ticket == params.ticket || t.released_tickets.contains(&params.ticket)
                    });
                    !released
                        && st.inbox.iter().any(|e| {
                            e.endpoint.as_ref() == Some(ep)
                                && e.item.ticket == params.ticket
                                && e.item.item_kind == Some(InboxItemKind::Request)
                                && e.live_capability.is_some()
                                && e.lease.is_none()
                                && !e.human_only
                        })
                };
                if unread {
                    return Err(EngineError::Invalid(
                        "read this message with `inbox` before calling `reply`".to_string(),
                    ));
                }
                if let Some(turn) = self.confined_turn(ep) {
                    if turn.phase == agentchat_policy::confine::ConfinePhase::Answering
                        && turn.ticket != params.ticket
                    {
                        return Err(EngineError::Forbidden(
                            "a peer turn may only reply to its own request".to_string(),
                        ));
                    }
                    // `T-02`: During `Cooling`, verify `params.ticket`'s `PeerRouteKey` matches
                    // `peer_route_key_for_turn(&turn)` (blocks cross-room / cross-DM replies).
                    if turn.phase == agentchat_policy::confine::ConfinePhase::Cooling {
                        let ticket_route = {
                            let me = self.me();
                            let st = self.state();
                            crate::room::route_key_for_live_item(
                                &me,
                                &st,
                                &ticket.peer,
                                Some(&ticket.grant),
                                ticket.room.room_host.as_ref(),
                                ticket.room.room_session.as_ref(),
                                ticket.room.private_room.as_ref(),
                            )
                        };
                        let turn_route = self.peer_route_key_for_turn(&turn);
                        if !turn_route.permits_outbound(&ticket_route) {
                            return Err(turn_route.scope_error(
                                "during a peer turn you may only reply inside the same peer or group chat (max_hops = 1)",
                            ));
                        }
                    }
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
        if ticket.room.reply_optional && ticket.room.room_session.is_some() {
            return self
                .reply_optional_group(
                    caller,
                    &ticket,
                    params.text,
                    params.refs,
                    params.attachments,
                    None,
                )
                .await;
        }
        let is_local_loopback = ticket.peer == self.me() && self.is_local_pair_grant(&ticket.grant);
        let local_session = match &ticket.session {
            Some(s) => self.session_record(s).await.ok(),
            None => None,
        };
        let prepared_attachments = if !params.attachments.is_empty() {
            let (scope, repo_policy, resolved_session) = self
                .require_attach_scope(caller, local_session.as_ref(), ticket.room.is_room())
                .await?;
            self.check_peer_attachments_cap(&ticket.grant, is_local_loopback)
                .await?;
            let blob_info = self.check_blob_store_available(is_local_loopback).await?;
            Some(
                self.prepare_outbound_attachments(
                    caller,
                    &params.attachments,
                    scope,
                    repo_policy.as_ref(),
                    resolved_session.as_ref(),
                    blob_info.as_ref(),
                    is_local_loopback,
                )
                .await?,
            )
        } else {
            None
        };
        let binding_generation = local_session.as_ref().map_or(0, |r| r.binding_generation);
        let tainted = caller
            .endpoint
            .as_ref()
            .is_some_and(|ep| self.active_lease(ep).is_some());
        let wire_task = self
            .bridge_receiver_to_asker(&ticket.task)
            .unwrap_or_else(|| ticket.task.clone());
        let reply_text_for_fanout = params.text.clone();
        let reply_refs_for_fanout = params.refs.clone();
        let mut body = EnvelopeBody {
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
                author: None,
                attachments: Vec::new(),
            }),
        };
        let (send_outcome, sent_attachments, fanout_att_refs, fanout_cleared) =
            match prepared_attachments {
                Some(prepared) if is_local_loopback => {
                    if let BodyKind::Reply(ref mut rep) = body.kind {
                        rep.attachments = prepared.refs.clone();
                    }
                    let outcome = self
                        .send_body_with_attachments(
                            &ticket.peer,
                            &ticket.grant,
                            body,
                            tainted,
                            &prepared.cleared,
                            None,
                        )
                        .await?;
                    if matches!(outcome, SendOutcome::Sent { .. }) {
                        self.record_loopback_sent_attachments(
                            &ticket.task,
                            &ticket.grant,
                            caller.endpoint.as_ref(),
                            &prepared.pending_blobs,
                        )
                        .await;
                    }
                    (outcome, prepared.summaries, prepared.refs, prepared.cleared)
                }
                Some(prepared) => {
                    let recipient_grants = if let Some(room_sid) =
                        self.host_room_for_caller(caller, &ticket)
                        && !ticket.room.is_private()
                    {
                        let st = self.state();
                        st.host_rooms
                            .get(&room_sid)
                            .map(|hr| {
                                let mut gs: Vec<GrantId> = hr
                                    .members
                                    .values()
                                    .filter(|m| {
                                        !m.local_pair
                                            && crate::room::roster::member_attachments_capable(
                                                &st, m,
                                            )
                                    })
                                    .map(|m| m.grant.clone())
                                    .collect();
                                if !gs.contains(&ticket.grant) {
                                    gs.push(ticket.grant.clone());
                                }
                                gs
                            })
                            .unwrap_or_else(|| vec![ticket.grant.clone()])
                    } else {
                        vec![ticket.grant.clone()]
                    };
                    let att_refs_for_fanout = prepared.refs;
                    let cleared_clone = prepared.cleared.clone();
                    let job = crate::attachments::jobs::PendingUploadJob {
                        task: ticket.task.clone(),
                        grant: ticket.grant.clone(),
                        recipient_grants,
                        delete_on_ack: true,
                        created_at: self.now(),
                        endpoint: caller.endpoint.clone().or_else(|| ticket.endpoint.clone()),
                        blobs: prepared.pending_blobs,
                        target: crate::attachments::jobs::PendingUploadTarget::Envelope {
                            to: ticket.peer.clone(),
                            grant: ticket.grant.clone(),
                            body,
                            tainted_turn_active: tainted,
                            record_guest_seen: false,
                        },
                        omitted_for: Vec::new(),
                        cancelled: false,
                    };
                    match Box::pin(self.submit_upload_job(job, prepared.cleared)).await? {
                        crate::attachments::jobs::UploadRunOutcome::Sent { outcome, summaries } => {
                            (outcome, summaries, att_refs_for_fanout, cleared_clone)
                        }
                        crate::attachments::jobs::UploadRunOutcome::UploadingInBackground {
                            summaries,
                        } => {
                            let ep = caller.endpoint.as_ref().or(ticket.endpoint.as_ref());
                            let wake = self.endpoint_wake_path(ep).await;
                            let has_active_interest = match ep {
                                Some(ep) => self.has_active_interest(ep).await,
                                None => false,
                            };
                            return Ok(ReplyResult {
                                private: ticket.room.is_private(),
                                ticket: ticket.task,
                                state: TaskState::Submitted,
                                redactions: 0,
                                wake,
                                has_active_interest,
                                guidance: None,
                                sent_attachments: summaries,
                            });
                        }
                    }
                }
                None => (
                    self.send_body(&ticket.peer, &ticket.grant, body, tainted)
                        .await?,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                ),
            };
        match send_outcome {
            SendOutcome::Sent {
                envelope,
                redactions,
                ..
            } => {
                let mut lease_removed = false;
                let mut cooling = None;
                if let Some(ep) = &ticket.endpoint {
                    let after_lease = self.delegated_cooling_after_lease(ep, &ticket).await;
                    let mut st = self.state();
                    if st.leases.get(ep).is_some_and(|l| l.ticket == ticket.task) {
                        st.leases.remove(ep);
                        lease_removed = true;
                        // In the same step, so the lock never lapses between the two.
                        if let Some(turn) = after_lease
                            && !st.turns.contains_key(ep)
                        {
                            st.turns.insert(ep.clone(), turn.clone());
                            cooling = Some(turn);
                        }
                    }
                }
                if lease_removed {
                    self.persist_leases().await;
                }
                if let Some(turn) = cooling {
                    self.save_confined_turn(&turn).await;
                    self.mark_peer_influenced(&turn.endpoint);
                }
                let _ = self
                    .inner
                    .store
                    .task_set(&ticket.task, TaskState::Completed, None, None)
                    .await;
                self.set_ticket_state(&ticket.task, TaskState::Completed, None);
                self.forget_stored_inbound_ticket(&ticket.task).await;
                self.remove_local_task_bridge(&ticket.task).await;
                let resolved_no_answer_holds =
                    self.resolve_no_answer_holds_for_ticket(&ticket.task).await;
                if let Some(ep) = &ticket.endpoint {
                    let was_confined = self.confined_turn(ep).is_some();
                    self.cool_confined_turn(ep, &ticket.task).await;
                    if lease_removed || was_confined || caller.kind == ClientKind::McpShim {
                        self.arm_peer_widening_fence(ep);
                    }
                } else if caller.kind == ClientKind::McpShim
                    && let Some(ep) = &caller.endpoint
                {
                    self.arm_peer_widening_fence(ep);
                }
                self.persist_live_deliveries().await;
                // `F-08`: Record guest-side directed reply `EnvelopeId` so replay never echoes it.
                if self.state().guest_rooms.contains_key(&ticket.grant) {
                    self.record_guest_room_seen_envelope(&ticket.grant, envelope.clone())
                        .await;
                }
                // `T-08` / `T-11` / `F-08`: Unified host-directed reply bystander fan-out gated by
                // `host_room_for_caller`, carrying exact `reply_envelope` for history dedup.
                self.finalize_host_reply_fanout(
                    Some(caller),
                    &ticket,
                    crate::room::model::MessageParts {
                        text: &reply_text_for_fanout,
                        refs: &reply_refs_for_fanout,
                        attachments: &fanout_att_refs,
                    },
                    &fanout_cleared,
                    Some(envelope),
                )
                .await;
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
                let private = ticket.room.is_private();
                Ok(ReplyResult {
                    private,
                    ticket: ticket.task,
                    state: TaskState::Completed,
                    redactions,
                    wake,
                    has_active_interest,
                    guidance: (caller.kind == ClientKind::McpShim).then(|| {
                        if private {
                            guidance::REPLY_GUIDANCE_PRIVATE
                        } else {
                            guidance::REPLY_GUIDANCE
                        }
                        .to_string()
                    }),
                    sent_attachments,
                })
            }
            SendOutcome::Held { worst } => Err(EngineError::HeldForOwner(format!(
                "reply contains a secret ({worst:?}) and was not sent"
            ))),
            SendOutcome::Blocked(code) => Err(EngineError::Policy(code)),
        }
    }

    /// `true` when `caller` consumes its own session's inbox instead of peeking at everything.
    ///
    /// `tty` is the client's own claim, and an agent can run the CLI under a PTY. A terminal that
    /// belongs to a session running a human, confined, or tainted turn is therefore treated as that
    /// agent; unbound terminals and idle sessions keep the peek.
    fn is_scoped_drain(&self, caller: &Caller) -> bool {
        match caller.kind {
            ClientKind::McpShim => true,
            ClientKind::Cli => {
                !caller.tty
                    || caller.endpoint.as_ref().is_some_and(|ep| {
                        self.is_human_turn_active(ep)
                            || self.confined_turn(ep).is_some()
                            || self.active_lease(ep).is_some()
                    })
            }
            _ => false,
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
        let scoped_drain = self.is_scoped_drain(caller);
        // `T-19` (`NEON-006`): Enforce `TaintedTurnLease` isolation for BOTH `McpShim` AND
        // non-TTY `Cli` scoped drains!
        let active_lease_ticket = if scoped_drain {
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
        let guard = caller
            .endpoint
            .as_ref()
            .map_or(agentchat_policy::GuardStatus::Unverified, |ep| {
                self.guard_status(ep)
            });
        let guard_admits_live = guard.admits_live();
        let read_scope = self.account_read_scope();
        // Never release an explicitly clamped request where nothing could enforce the clamp.
        let live_admitted = |cap: Option<agentchat_policy::confine::ConfineCapability>| {
            guard_admits_live && !cap.is_some_and(|c| delegated_cannot_clamp(guard, c, read_scope))
        };
        let me = self.me();
        let now = self.now();
        let gate = HumanTurnGate::for_inbox(caller, params);
        let mut deferred_count = 0u32;
        let mut opened_in_human_turn = false;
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
                let mut batch = crate::live::LiveBatchState::default();
                // `T-18` / `T-04`: Share `waking_rooms`, `quiet_ride_along`, and `human_only`
                // filtering identically with `collect_leased_inbox_batch`!
                let mut waking_rooms: BTreeSet<crate::origin::PeerRouteKey> = BTreeSet::new();
                if let crate::live::LiveFilter::SamePeer(
                    ref rk @ crate::origin::PeerRouteKey::Room { .. },
                ) = filter
                {
                    waking_rooms.insert(rk.clone());
                }
                let paused = st.paused;
                let mut human_turn = false;
                let mut held = false;
                let mut active_lease_ticket = active_lease_ticket;
                if let Some(ep) = caller.endpoint.as_ref() {
                    human_turn = st.human_turn_active(ep, now);
                    held = gate.holds(&st, ep, now);
                    if held {
                        deferred_count = st.waiting_live_count(ep, guard_admits_live);
                    }
                    active_lease_ticket = active_lease_ticket.or_else(|| {
                        approved_without_lease(&st, ep, &filter, &me, params.ticket.as_ref())
                    });
                }
                for e in &st.inbox {
                    if held && is_deferrable(e) {
                        continue;
                    }
                    let live_ok = (e.live_capability.is_none() || e.owner_approved)
                        || (!paused && live_admitted(e.live_capability));
                    let proof_ok = !e.awaiting_hook_proof || (guard_admits_live && !paused);
                    if !e.quiet_ride_along
                        && !e.human_only
                        && live_ok
                        && proof_ok
                        && e.lease.is_none()
                        && caller.endpoint.is_some()
                        && e.endpoint == caller.endpoint
                        && (params.include_notes || !e.is_note)
                        && params.ticket.as_ref().is_none_or(|tk| e.item.ticket == *tk)
                        && let (Some(h), Some(s)) = (&e.room_host, &e.room_session)
                    {
                        waking_rooms.insert(crate::origin::PeerRouteKey::Room {
                            host: h.clone(),
                            session: s.clone(),
                        });
                    }
                }
                let mut keep = Vec::with_capacity(st.inbox.len());
                let inbox_items = std::mem::take(&mut st.inbox);
                for mut entry in inbox_items {
                    let live_ok = (entry.live_capability.is_none() || entry.owner_approved)
                        || (!paused && live_admitted(entry.live_capability));
                    let proof_ok = !entry.awaiting_hook_proof || (guard_admits_live && !paused);
                    let note_ok = !entry.human_only
                        && live_ok
                        && proof_ok
                        && (params.include_notes || !entry.is_note);
                    let ticket_ok = params
                        .ticket
                        .as_ref()
                        .is_none_or(|tk| entry.item.ticket == *tk);
                    let lease_ok = active_lease_ticket
                        .as_ref()
                        .is_none_or(|tk| entry.item.ticket == *tk);
                    let quiet_ok = !entry.quiet_ride_along
                        || params.ticket.is_some()
                        || match (&entry.room_host, &entry.room_session) {
                            (Some(h), Some(s)) => {
                                waking_rooms.contains(&crate::origin::PeerRouteKey::Room {
                                    host: h.clone(),
                                    session: s.clone(),
                                })
                            }
                            _ => false,
                        };
                    let visible = !(held && is_deferrable(&entry))
                        && note_ok
                        && ticket_ok
                        && lease_ok
                        && quiet_ok
                        && entry.lease.is_none()
                        && caller.endpoint.is_some()
                        && entry.endpoint == caller.endpoint
                        && matched.len() < limit
                        && crate::live::live_entry_visible(&filter, &me, &st, &entry, &mut batch);
                    if visible {
                        entry.awaiting_hook_proof = false;
                        if let Some(cap) = entry.live_capability {
                            released.push((entry.item.ticket.clone(), cap));
                        }
                        matched.push(entry);
                    } else {
                        keep.push(entry);
                    }
                }
                let changed = !matched.is_empty();
                if changed && let Some(ref ep) = caller.endpoint {
                    // `F-10`: Clear wake coalesce timer when items drain from `Engine::inbox`.
                    st.last_wake_ring_at.remove(ep);
                }
                let has_remaining_unleased_live = changed
                    && params.ticket.is_some()
                    && caller.endpoint.as_ref().is_some_and(|ep| {
                        !st.turns.contains_key(ep)
                            && keep.iter().any(|e| {
                                e.endpoint.as_ref() == Some(ep)
                                    && e.live_capability.is_some()
                                    && e.lease.is_none()
                                    && !e.human_only
                                    && !e.quiet_ride_along
                                    && (!e.awaiting_hook_proof || guard_admits_live)
                            })
                    });
                st.inbox = keep;
                opened_in_human_turn = human_turn && !released.is_empty();
                let rearmed = matched
                    .iter()
                    .find(|e| is_lease_fenced(e))
                    .is_some_and(|e| {
                        caller
                            .endpoint
                            .as_ref()
                            .is_some_and(|ep| rearm_tainted_lease(&mut st, ep, &e.item.ticket, now))
                    });
                drop(st);
                if rearmed && tokio::runtime::Handle::try_current().is_ok() {
                    let engine = self.clone();
                    self.inner.tasks.spawn(async move {
                        engine.persist_leases().await;
                    });
                }
                if !released.is_empty()
                    && let Some(ep) = caller.endpoint.clone()
                    && tokio::runtime::Handle::try_current().is_ok()
                {
                    let engine = self.clone();
                    self.inner.tasks.spawn(async move {
                        let _ = engine
                            .begin_confined_turns(&ep, released, opened_in_human_turn)
                            .await;
                    });
                } else if has_remaining_unleased_live
                    && let Some(ep) = caller.endpoint.clone()
                    && tokio::runtime::Handle::try_current().is_ok()
                {
                    let engine = self.clone();
                    self.inner.tasks.spawn(async move {
                        engine.ring_next_live(&ep).await;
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
        let mut items: Vec<InboxItem> = matched_entries
            .iter()
            .map(|entry| self.reclassify_inbox_entry_sync(entry))
            .collect();
        self.refresh_inbox_item_attachments(&mut items);
        self.arm_peer_widening_fence_for_items(caller, &items);
        let (preamble_own, preamble_peer) = preambles_for_items(caller, &items);
        crate::room::gate_inbox_items_for_caller(caller, &mut items);
        let withheld = match caller.endpoint.as_ref() {
            Some(ep) if scoped_drain && items.is_empty() && deferred_count == 0 => {
                self.state().withheld_inbox(
                    ep,
                    now,
                    guard_admits_live,
                    params.include_notes,
                    params.ticket.as_ref(),
                    None,
                )
            }
            _ => Withheld::default(),
        };
        let legacy_attach_notice = (caller.kind == ClientKind::McpShim
            && !caller.has_capability(CAP_ATTACHMENTS_V1)
            && items.iter().any(|i| !i.attachments.is_empty()))
        .then_some(guidance::LEGACY_SHIM_ATTACHMENTS_GUIDANCE);
        let guidance = match caller.endpoint.as_ref() {
            None if scoped_drain => unbound_inbox_guidance(caller),
            None => human_turn_guidance(deferred_count, opened_in_human_turn),
            Some(ep) => human_turn_guidance(deferred_count, opened_in_human_turn)
                .or_else(|| self.withheld_guidance(ep, scoped_drain && items.is_empty(), withheld)),
        }
        .or(legacy_attach_notice)
        .map(str::to_string);
        InboxResult {
            items,
            wake: WakePath::NextTurn,
            has_active_interest: false,
            guidance,
            preamble_own,
            preamble_peer,
            deferred_count,
            withheld_count: withheld.count,
        }
    }
}

/// `InboxResult.guidance` for a caller that is not bound to any session.
const fn unbound_inbox_guidance(caller: &Caller) -> Option<&'static str> {
    match caller.kind {
        ClientKind::Cli => Some(guidance::UNBOUND_INBOX_GUIDANCE),
        ClientKind::McpShim => Some(guidance::INBOX_UNBOUND_SHIM_GUIDANCE),
        _ => None,
    }
}

/// How a release treats requests that wait for a human turn to end (ICR HUMAN-TURN-DEFER-001).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HumanTurnGate {
    /// A parked `listen`: nobody asked, so requests always wait.
    Listener,
    /// `inbox`: requests wait unless the caller asked for them.
    Inbox { open_now: bool },
}

impl HumanTurnGate {
    fn for_inbox(caller: &Caller, params: &InboxParams) -> Self {
        Self::Inbox {
            // A client that cannot send `now` would have no way to read them at all.
            open_now: params.now
                || params.ticket.is_some()
                || !caller.has_capability(CAP_INBOX_DEFER_V1),
        }
    }

    fn holds(self, st: &State, ep: &EndpointId, now: Timestamp) -> bool {
        match self {
            Self::Listener => st.holds_live_wake(ep, now),
            Self::Inbox { open_now } => !open_now && st.human_turn_active(ep, now),
        }
    }

    const fn opted_in(self) -> bool {
        matches!(self, Self::Inbox { open_now: true })
    }
}

/// Why unread entries of a session stayed in the inbox. Ordered by how much it explains: the
/// first reason that applies to any entry is the one the agent is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum WithheldReason {
    ActiveTurn,
    TurnCooling,
    AwaitingConfinement,
    Paused,
    LeasedElsewhere,
    HeldForOwner,
}

impl WithheldReason {
    const fn guidance(self) -> &'static str {
        match self {
            Self::ActiveTurn => guidance::INBOX_WITHHELD_ACTIVE_TURN_GUIDANCE,
            Self::TurnCooling => guidance::INBOX_WITHHELD_COOLING_TURN_GUIDANCE,
            Self::AwaitingConfinement => guidance::INBOX_WITHHELD_CONFINEMENT_GUIDANCE,
            Self::Paused => guidance::INBOX_WITHHELD_PAUSED_GUIDANCE,
            Self::LeasedElsewhere => guidance::INBOX_WITHHELD_LEASED_GUIDANCE,
            Self::HeldForOwner => guidance::INBOX_WITHHELD_HELD_FOR_OWNER_GUIDANCE,
        }
    }
}

/// Unread entries a read could not release: how many, and the dominant reason.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Withheld {
    pub count: u32,
    pub reason: Option<WithheldReason>,
}

impl Withheld {
    fn add(&mut self, reason: WithheldReason) {
        self.count = self.count.saturating_add(1);
        self.reason = Some(self.reason.map_or(reason, |r| r.min(reason)));
    }
}

impl State {
    /// Classifies the unread entries still waiting for `ep` after a read that released nothing.
    /// `own` is that read's delivery, whose reservation does not count as another turn. Quiet
    /// group messages count only next to a message from the same group that would wake.
    pub(crate) fn withheld_inbox(
        &self,
        ep: &EndpointId,
        now: Timestamp,
        guard_admits_live: bool,
        include_notes: bool,
        ticket_filter: Option<&agentchat_protocol::TaskId>,
        own: Option<&DeliveryId>,
    ) -> Withheld {
        let turn_reason = self.peer_turn_withheld_reason(ep, now, own);
        let matching = || {
            self.inbox.iter().filter(|e| {
                e.endpoint.as_ref() == Some(ep)
                    && (include_notes || !e.is_note)
                    && ticket_filter.is_none_or(|tk| e.item.ticket == *tk)
            })
        };
        let waking_rooms: BTreeSet<_> = matching()
            .filter(|e| !e.quiet_ride_along && !e.human_only)
            .filter_map(|e| Some((e.room_host.as_ref()?, e.room_session.as_ref()?)))
            .collect();
        let mut out = Withheld::default();
        for e in matching() {
            let quiet = e.quiet_ride_along
                && !matches!(
                    (&e.room_host, &e.room_session),
                    (Some(h), Some(s)) if waking_rooms.contains(&(h, s))
                );
            if quiet {
                continue;
            }
            // Without a reason the entry became unreadable between lease and release, and an
            // immediate retry works.
            out.add(
                self.withheld_reason(e, turn_reason, guard_admits_live)
                    .unwrap_or(WithheldReason::LeasedElsewhere),
            );
        }
        out
    }

    fn peer_turn_withheld_reason(
        &self,
        ep: &EndpointId,
        now: Timestamp,
        own: Option<&DeliveryId>,
    ) -> Option<WithheldReason> {
        if let Some(turn) = self.turns.get(ep) {
            return Some(match turn.phase {
                agentchat_policy::confine::ConfinePhase::Answering => WithheldReason::ActiveTurn,
                agentchat_policy::confine::ConfinePhase::Cooling => WithheldReason::TurnCooling,
            });
        }
        if self
            .live_turn_reservations
            .get(ep)
            .is_some_and(|(d, _)| Some(d) != own)
            || self
                .leases
                .get(ep)
                .is_some_and(|l| l.expires_at > now && l.turns_left > 0)
        {
            Some(WithheldReason::ActiveTurn)
        } else {
            None
        }
    }

    fn withheld_reason(
        &self,
        e: &InboxEntry,
        turn_reason: Option<WithheldReason>,
        guard_admits_live: bool,
    ) -> Option<WithheldReason> {
        let needs_guard =
            e.awaiting_hook_proof || (e.live_capability.is_some() && !e.owner_approved);
        if e.human_only {
            Some(WithheldReason::HeldForOwner)
        } else if e.lease.is_some() {
            Some(WithheldReason::LeasedElsewhere)
        } else if let Some(reason) = turn_reason {
            Some(reason)
        } else if needs_guard && !guard_admits_live {
            Some(WithheldReason::AwaitingConfinement)
        } else if self.paused {
            Some(WithheldReason::Paused)
        } else {
            None
        }
    }

    /// Unread messages for `ep` that a read by its agent could not release right now. Leaves out
    /// quiet group messages and copies that only the owner can see.
    pub(crate) fn blocked_inbox_count(
        &self,
        ep: &EndpointId,
        now: Timestamp,
        guard_admits_live: bool,
    ) -> u32 {
        let turn_reason = self.peer_turn_withheld_reason(ep, now, None);
        let n = self
            .inbox
            .iter()
            .filter(|e| {
                e.endpoint.as_ref() == Some(ep)
                    && !e.is_note
                    && !e.quiet_ride_along
                    && !e.human_only
                    && self
                        .withheld_reason(e, turn_reason, guard_admits_live)
                        .is_some()
            })
            .count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }
}

/// Entries leased for one response.
#[derive(Debug, Default)]
pub(crate) struct LeasedBatch {
    pub entries: Vec<InboxEntry>,
    pub items: Vec<InboxItem>,
    pub confine_rollback: Option<crate::live::ConfineRollback>,
    /// Requests left untouched (never leased, acked, or reserved) until the human turn ends.
    pub deferred_count: u32,
    /// Peer requests were opened inside the user's own turn, on request.
    pub opened_in_human_turn: bool,
    /// Set only when nothing was released and nothing waits for a human turn.
    pub withheld: Withheld,
}

/// `true` for a 1:1 request the owner approved: a `TaintedTurnLease` is its only fence.
fn is_lease_fenced(entry: &InboxEntry) -> bool {
    entry.owner_approved
        && entry.live_capability.is_none()
        && entry.item.item_kind == Some(InboxItemKind::Request)
}

/// The owner-approved 1:1 request whose lease ran out (its `Stop` or 15 minutes came before the
/// read). It must be released alone, exactly as if the lease still stood.
fn approved_without_lease(
    st: &State,
    ep: &EndpointId,
    filter: &crate::live::LiveFilter,
    me: &agentchat_protocol::DeviceAddr,
    ticket_filter: Option<&agentchat_protocol::TaskId>,
) -> Option<agentchat_protocol::TaskId> {
    st.inbox
        .iter()
        .find(|e| {
            e.endpoint.as_ref() == Some(ep)
                && e.lease.is_none()
                && !e.human_only
                && is_lease_fenced(e)
                && ticket_filter.is_none_or(|tk| e.item.ticket == *tk)
                && st
                    .tickets
                    .get(&e.item.ticket)
                    .is_some_and(Ticket::can_resume_inbound)
                && crate::live::live_entry_visible(
                    filter,
                    me,
                    st,
                    e,
                    &mut crate::live::LiveBatchState::default(),
                )
        })
        .map(|e| e.item.ticket.clone())
}

fn human_turn_guidance(deferred_count: u32, opened_in_human_turn: bool) -> Option<&'static str> {
    if opened_in_human_turn {
        Some(guidance::INBOX_NOW_CONFINED_GUIDANCE)
    } else if deferred_count > 0 {
        Some(guidance::INBOX_DEFERRED_HUMAN_TURN_GUIDANCE)
    } else {
        None
    }
}

/// Restores the one-turn fence of an owner-approved request at the moment its content is released.
/// Returns `false` when a lease already stands.
fn rearm_tainted_lease(
    st: &mut State,
    ep: &EndpointId,
    ticket: &agentchat_protocol::TaskId,
    now: Timestamp,
) -> bool {
    if st
        .leases
        .get(ep)
        .is_some_and(|l| l.expires_at > now && l.turns_left > 0)
    {
        return false;
    }
    st.leases.insert(
        ep.clone(),
        TaintedTurnLease {
            endpoint: ep.clone(),
            ticket: ticket.clone(),
            expires_at: now.saturating_add_secs(TAINTED_LEASE_S),
            turns_left: 1,
        },
    );
    true
}

/// Result of revalidating a queued live or owner-approved request right before content release (ES-29).
pub(crate) enum RevalidateOutcome {
    Keep(Option<agentchat_policy::confine::ConfineCapability>),
    DropStale,
    Hold(agentchat_policy::HoldReason),
    RerouteAutoAnswer(agentchat_protocol::AnsweringMode),
    /// `T-04`: Mode downgraded before read on a `reply_optional` group post -> convert to a
    /// `human_only` note and complete the local ticket without auto-answering or holding.
    ConvertToHumanOnly,
    /// `AC134-16` / `F4`: Guard temporarily unverified (e.g. post-restart before first hook
    /// heartbeat) on a confinement-capable daemon -> keep entry hidden with `awaiting_hook_proof`
    /// without opening a modal popup.
    DeferAwaitingHookProof,
}

impl Engine {
    pub(crate) async fn revalidate_queued_request_entry(
        &self,
        ep: &EndpointId,
        entry: &InboxEntry,
    ) -> RevalidateOutcome {
        // `T-04` (`NEON-002`): Route owner-approved entries (`entry.owner_approved`, or pre-patch
        // persisted entries with `ticket.live_approved && !live_deliveries.contains_key`) through
        // the owner-approved branch so explicitly approved group/1:1 holds are NEVER dropped under
        // `AskMeFirst`, `AutoAnswer`, or `GuardStatus::Unverified`!
        let open_ticket = self
            .ticket(&entry.item.ticket)
            .filter(|t| t.can_resume_inbound());
        let is_owner_approved = entry.owner_approved
            || (!entry.reply_optional
                && open_ticket.as_ref().is_some_and(|t| t.live_approved)
                && !self
                    .state()
                    .live_deliveries
                    .contains_key(&entry.item.ticket));
        if entry.live_capability.is_none() || is_owner_approved {
            // Owner-approved or non-auto-live entries: only validate request ticket, grant & session (ES-24, ES-05).
            if entry.item.item_kind != Some(agentchat_policy::InboxItemKind::Request) {
                return RevalidateOutcome::Keep(None);
            }
            let Some(ticket) = open_ticket else {
                return RevalidateOutcome::DropStale;
            };
            let grant_ok = self
                .inner
                .store
                .grant(&ticket.grant)
                .await
                .ok()
                .flatten()
                .is_some_and(|g| !g.revoked && g.expires_at.is_none_or(|e| e > self.now()));
            if !grant_ok {
                return RevalidateOutcome::DropStale;
            }
            let session_rec = match &ticket.session {
                Some(sid) => match self.session_record(sid).await {
                    Ok(s) if !s.stopped && s.endpoint == *ep => Some(s),
                    _ => return RevalidateOutcome::DropStale,
                },
                None => None,
            };
            // `AC134-03` & `AC134-13`: Intersect owner-approved room capability with the latest
            // session/repo action policy at release time so stricter clamps set before pull apply.
            let guard = self.guard_status(ep);
            let cap = if guard.admits_live() {
                match (entry.live_capability, session_rec.as_ref()) {
                    (Some(orig_cap), Some(session)) => {
                        let current_cap = self.live_ask_capability(session);
                        let effective = if entry.room_session.is_some()
                            && orig_cap == agentchat_policy::confine::ConfineCapability::ReadOnly
                            && !entry.explicit_read_only_clamp
                        {
                            current_cap
                        } else if orig_cap == agentchat_policy::confine::ConfineCapability::ReadOnly
                            || current_cap == agentchat_policy::confine::ConfineCapability::ReadOnly
                        {
                            agentchat_policy::confine::ConfineCapability::ReadOnly
                        } else {
                            agentchat_policy::confine::ConfineCapability::WorkspaceActions
                        };
                        Some(effective)
                    }
                    (cap, _) => cap,
                }
                // The owner approved this exact request, so an unenforceable clamp does not hold
                // it again (that would loop): it runs under the owner's one-turn lease. On a
                // managed bot that lease keeps the widening lock (`has_active_delegated_turn`),
                // and the reply starts the same cooling window as any delegated turn.
                .filter(|c| !delegated_cannot_clamp(guard, *c, self.account_read_scope()))
            } else {
                None
            };
            return RevalidateOutcome::Keep(cap);
        }
        let Some(orig_cap) = entry.live_capability else {
            return RevalidateOutcome::Keep(None);
        };

        // Auto-live request: revalidate ticket, grant, paused, session mode, hook guard, origin & repo cap (`F-01`).
        let Some(ticket) = open_ticket else {
            return RevalidateOutcome::DropStale;
        };
        let Some(grant) = self
            .inner
            .store
            .grant(&ticket.grant)
            .await
            .ok()
            .flatten()
            .filter(|g| !g.revoked && !g.muted && g.expires_at.is_none_or(|e| e > self.now()))
        else {
            return RevalidateOutcome::DropStale;
        };
        let Some(sid) = ticket.session.as_ref() else {
            return RevalidateOutcome::DropStale;
        };
        let Ok(session) = self.session_record(sid).await else {
            return RevalidateOutcome::DropStale;
        };
        if session.stopped || session.endpoint != *ep {
            return RevalidateOutcome::DropStale;
        }
        if self.state().paused {
            if entry.reply_optional || ticket.room.reply_optional {
                return RevalidateOutcome::ConvertToHumanOnly;
            }
            return RevalidateOutcome::Hold(agentchat_policy::HoldReason::Paused);
        }
        let has_risk_chips = self
            .state()
            .live_deliveries
            .get(&entry.item.ticket)
            .is_some_and(|d| !d.get().risk_chips.is_empty());
        let repo = self.repo_policy_fail_closed(&session);
        let mut effective_mode = grant.mode.min(session.mode);
        if let Some(ref p) = repo {
            if p.disable_auto_answer {
                effective_mode = agentchat_protocol::AnsweringMode::AskMeFirst;
            } else if let Some(cap) = p.max_mode {
                effective_mode = effective_mode.min(cap);
            }
        }
        if effective_mode != agentchat_protocol::AnsweringMode::LiveReadOnly {
            if entry.reply_optional || ticket.room.reply_optional {
                return RevalidateOutcome::ConvertToHumanOnly;
            }
            return match effective_mode {
                agentchat_protocol::AnsweringMode::AskMeFirst => {
                    RevalidateOutcome::Hold(agentchat_policy::HoldReason::AskMeFirstMode)
                }
                other => {
                    // `AC134-02` & `AC134-04`: Never dispatch flagged or RequestAction entries
                    // directly to an automatic helper when mode lowered before pull.
                    if ticket.intent == agentchat_protocol::Intent::RequestAction {
                        RevalidateOutcome::Hold(agentchat_policy::HoldReason::IntentRequiresOwner)
                    } else if has_risk_chips {
                        RevalidateOutcome::Hold(agentchat_policy::HoldReason::SensitiveContent)
                    } else {
                        RevalidateOutcome::RerouteAutoAnswer(other)
                    }
                }
            };
        }
        let guard = self.guard_status(ep);
        if !guard.admits_live() {
            if entry.reply_optional || ticket.room.reply_optional {
                return RevalidateOutcome::ConvertToHumanOnly;
            }
            if self.inner.cfg.write_private_file.is_some() {
                return RevalidateOutcome::DeferAwaitingHookProof;
            }
            return RevalidateOutcome::Hold(
                agentchat_policy::HoldReason::LiveConfinementUnavailable,
            );
        }
        let current_cap = self.live_ask_capability(&session);
        // `AC134-13`: Legacy v0.133 room entries defaulted to `ReadOnly` without an explicit clamp;
        // recompute their capability from the current session/repo policy on v0.134.
        let effective_cap = if entry.room_session.is_some()
            && orig_cap == agentchat_policy::confine::ConfineCapability::ReadOnly
            && !entry.explicit_read_only_clamp
        {
            current_cap
        } else if orig_cap == agentchat_policy::confine::ConfineCapability::ReadOnly
            || current_cap == agentchat_policy::confine::ConfineCapability::ReadOnly
        {
            agentchat_policy::confine::ConfineCapability::ReadOnly
        } else {
            agentchat_policy::confine::ConfineCapability::WorkspaceActions
        };
        // `AC134-02`: Reapply G12 tripwire gate when an unclamped session was clamped before pull.
        if current_cap == agentchat_policy::confine::ConfineCapability::ReadOnly && has_risk_chips {
            if entry.reply_optional || ticket.room.reply_optional {
                return RevalidateOutcome::ConvertToHumanOnly;
            }
            return RevalidateOutcome::Hold(agentchat_policy::HoldReason::SensitiveContent);
        }
        if ticket.intent == agentchat_protocol::Intent::RequestAction
            && current_cap == agentchat_policy::confine::ConfineCapability::ReadOnly
        {
            let origin = self
                .classify_origin(&ticket.peer, ticket.origin_evidence.as_ref())
                .await;
            let action_policy = self.effective_action_policy(&session);
            if agentchat_policy::authorize_action(
                guard,
                action_policy,
                origin.is_own(),
                repo.as_ref(),
            )
            .is_none()
            {
                return RevalidateOutcome::Hold(agentchat_policy::HoldReason::IntentRequiresOwner);
            }
            return RevalidateOutcome::Keep(Some(effective_cap));
        }
        if delegated_cannot_clamp(guard, effective_cap, self.account_read_scope()) {
            if entry.reply_optional || ticket.room.reply_optional {
                return RevalidateOutcome::ConvertToHumanOnly;
            }
            return RevalidateOutcome::Hold(
                agentchat_policy::HoldReason::LiveConfinementUnavailable,
            );
        }
        RevalidateOutcome::Keep(Some(effective_cap))
    }

    /// Shared atomic lease + live-turn reservation + revalidation + IPC frame-budget batcher
    /// used by both `mcp.inbox` (`inbox_leased`) and `mcp.wait(ToolResult)` (ES-07, ES-08, ES-29, ES-30).
    #[allow(
        clippy::too_many_arguments,
        reason = "shared inbox leasing helper parameterized by caller/wait filters"
    )]
    pub(crate) async fn collect_leased_inbox_batch(
        &self,
        ep: &EndpointId,
        conn: ConnId,
        delivery: &DeliveryId,
        limit: usize,
        include_notes: bool,
        ticket_filter: Option<&agentchat_protocol::TaskId>,
        enforce_active_lease_scope: bool,
        extra_per_item_bytes: usize,
        gate: HumanTurnGate,
    ) -> LeasedBatch {
        let me = self.me();
        let now = self.now();
        let guard_admits_live = self.guard_status(ep).admits_live();
        let mut matched_entries = Vec::new();
        // `T-18`: Track the full set of reserved live tickets so dropping/overflowing one tail
        // item never drops `live_guard` while earlier live tickets remain reserved!
        let mut reserved_live_tickets: BTreeSet<agentchat_protocol::TaskId> = BTreeSet::new();
        let active_lease_ticket_for_guard: Option<agentchat_protocol::TaskId>;
        let human_turn;
        let mut deferred_count = 0u32;
        {
            let mut st = self.state();
            human_turn = st.human_turn_active(ep, now);
            let held = gate.holds(&st, ep, now);
            if held {
                deferred_count = st.waiting_live_count(ep, guard_admits_live);
            }
            let mut active_lease_ticket = if enforce_active_lease_scope {
                st.leases
                    .get(ep)
                    .filter(|l| l.expires_at > now && l.turns_left > 0)
                    .map(|l| l.ticket.clone())
            } else {
                None
            };
            active_lease_ticket_for_guard = st
                .leases
                .get(ep)
                .filter(|l| l.expires_at > now && l.turns_left > 0)
                .map(|l| l.ticket.clone());
            let filter = match st.turns.get(ep) {
                None => crate::live::LiveFilter::Open,
                Some(t) if t.phase == agentchat_policy::confine::ConfinePhase::Answering => {
                    crate::live::LiveFilter::OnlyTicket(t.ticket.clone())
                }
                Some(t) => crate::live::LiveFilter::SamePeer(crate::room::route_key_for_live_item(
                    &me,
                    &st,
                    &t.peer,
                    t.peer_route_grant.as_ref(),
                    t.room_host.as_ref(),
                    t.room_session.as_ref(),
                    t.private_room.as_ref(),
                )),
            };
            if enforce_active_lease_scope && active_lease_ticket.is_none() {
                active_lease_ticket = approved_without_lease(&st, ep, &filter, &me, ticket_filter);
            }
            let mut batch = crate::live::LiveBatchState {
                directed_taken: st.live_turn_reservations.contains_key(ep),
                room: None,
            };
            let mut waking_rooms: BTreeSet<crate::origin::PeerRouteKey> = BTreeSet::new();
            if let crate::live::LiveFilter::SamePeer(
                ref rk @ crate::origin::PeerRouteKey::Room { .. },
            ) = filter
            {
                waking_rooms.insert(rk.clone());
            }
            for e in &st.inbox {
                if !(held && is_deferrable(e))
                    && !e.quiet_ride_along
                    && !e.human_only
                    && (!e.awaiting_hook_proof || guard_admits_live)
                    && e.lease.is_none()
                    && e.endpoint.as_ref() == Some(ep)
                    && (include_notes || !e.is_note)
                    && ticket_filter.is_none_or(|tk| e.item.ticket == *tk)
                    && let (Some(h), Some(s)) = (&e.room_host, &e.room_session)
                {
                    waking_rooms.insert(crate::origin::PeerRouteKey::Room {
                        host: h.clone(),
                        session: s.clone(),
                    });
                }
            }
            let mut leased_indices = Vec::new();
            for (idx, entry) in st.inbox.iter().enumerate() {
                if matched_entries.len() >= limit {
                    break;
                }
                if held && is_deferrable(entry) {
                    continue;
                }
                // `T-04` & `F-16`: `human_only` entries are NEVER visible to leased agent/non-TTY
                // consumers, and `awaiting_hook_proof` entries stay invisible until the guard
                // admits live delivery.
                let note_ok = !entry.human_only
                    && (!entry.awaiting_hook_proof || guard_admits_live)
                    && (include_notes || !entry.is_note);
                let ticket_ok = ticket_filter.is_none_or(|tk| entry.item.ticket == *tk);
                let lease_ok = active_lease_ticket
                    .as_ref()
                    .is_none_or(|tk| entry.item.ticket == *tk);
                let quiet_ok = !entry.quiet_ride_along
                    || ticket_filter.is_some()
                    || match (&entry.room_host, &entry.room_session) {
                        (Some(h), Some(s)) => {
                            waking_rooms.contains(&crate::origin::PeerRouteKey::Room {
                                host: h.clone(),
                                session: s.clone(),
                            })
                        }
                        _ => false,
                    };
                let visible = note_ok
                    && ticket_ok
                    && lease_ok
                    && quiet_ok
                    && entry.lease.is_none()
                    && entry.endpoint.as_ref() == Some(ep)
                    && crate::live::live_entry_visible(&filter, &me, &st, entry, &mut batch);
                if visible {
                    if entry.live_capability.is_some()
                        && !matches!(filter, crate::live::LiveFilter::OnlyTicket(_))
                    {
                        reserved_live_tickets.insert(entry.item.ticket.clone());
                    }
                    leased_indices.push(idx);
                    matched_entries.push(entry.clone());
                }
            }
            for idx in leased_indices {
                st.inbox[idx].lease = Some((delivery.clone(), conn));
            }
            if let Some(first_tk) = reserved_live_tickets.iter().next().cloned() {
                st.live_turn_reservations
                    .insert(ep.clone(), (delivery.clone(), first_tk));
            }
        }
        let mut live_guard = (!reserved_live_tickets.is_empty())
            .then(|| LiveTurnReservationGuard::new(self, ep.clone(), delivery.clone()));

        let max_frame = self.limits().ipc_max_frame_bytes;
        let byte_budget = max_frame.saturating_sub(4096).max(512);
        let mut used_bytes = 0usize;
        let mut kept_entries = Vec::with_capacity(matched_entries.len());
        let mut kept_items = Vec::with_capacity(matched_entries.len());
        let mut released_live: Vec<(
            agentchat_protocol::TaskId,
            agentchat_policy::confine::ConfineCapability,
        )> = Vec::new();
        let mut lease_fenced: Option<agentchat_protocol::TaskId> = None;
        let mut unlease_overflow: Vec<agentchat_protocol::TaskId> = Vec::new();
        let mut inbox_mutated = false;
        // Entries this pass moved from the inbox to the owner's review.
        let mut moved_to_owner = Withheld::default();

        for (idx, entry) in matched_entries.iter().enumerate() {
            let effective_cap = match self.revalidate_queued_request_entry(ep, entry).await {
                RevalidateOutcome::Keep(cap) => {
                    // `T-04` defense-in-depth (Invariant I3): never release a room `Request`
                    // with `effective_cap == None` unless explicitly owner-approved (`active_lease`).
                    if cap.is_none()
                        && entry.is_room()
                        && entry.item.item_kind == Some(InboxItemKind::Request)
                        && active_lease_ticket_for_guard.as_ref() != Some(&entry.item.ticket)
                    {
                        {
                            let mut st = self.state();
                            if let Some(e) = st.inbox.iter_mut().find(|e| {
                                e.endpoint.as_ref() == Some(ep)
                                    && e.item.ticket == entry.item.ticket
                                    && e.lease
                                        .as_ref()
                                        .is_some_and(|(d, c)| d == delivery && *c == conn)
                            }) {
                                e.lease = None;
                                e.human_only = true;
                                e.awaiting_hook_proof = false;
                                e.item.item_kind = Some(InboxItemKind::Inform);
                            }
                        }
                        inbox_mutated = true;
                        continue;
                    }
                    if entry.awaiting_hook_proof {
                        let mut st = self.state();
                        if let Some(e) = st.inbox.iter_mut().find(|e| {
                            e.endpoint.as_ref() == Some(ep)
                                && e.item.ticket == entry.item.ticket
                                && e.lease
                                    .as_ref()
                                    .is_some_and(|(d, c)| d == delivery && *c == conn)
                        }) {
                            e.awaiting_hook_proof = false;
                            inbox_mutated = true;
                        }
                    }
                    cap
                }
                RevalidateOutcome::ConvertToHumanOnly => {
                    {
                        let mut st = self.state();
                        if let Some(e) = st.inbox.iter_mut().find(|e| {
                            e.endpoint.as_ref() == Some(ep)
                                && e.item.ticket == entry.item.ticket
                                && e.lease
                                    .as_ref()
                                    .is_some_and(|(d, c)| d == delivery && *c == conn)
                        }) {
                            e.lease = None;
                            e.human_only = true;
                            e.awaiting_hook_proof = false;
                            e.live_capability = None;
                            e.item.item_kind = Some(InboxItemKind::Inform);
                            e.item.intent = agentchat_protocol::Intent::Inform;
                        }
                        st.live_deliveries.remove(&entry.item.ticket);
                        st.inbound_tickets.remove(&entry.item.ticket);
                        if let Some(t) = st.tickets.get_mut(&entry.item.ticket) {
                            t.state = TaskState::Completed;
                            t.reason = None;
                        }
                    }
                    let _ = self
                        .inner
                        .store
                        .task_set(&entry.item.ticket, TaskState::Completed, None, None)
                        .await;
                    self.persist_live_deliveries().await;
                    self.persist_inbound_tickets().await;
                    reserved_live_tickets.remove(&entry.item.ticket);
                    if reserved_live_tickets.is_empty() {
                        live_guard = None;
                    }
                    inbox_mutated = true;
                    continue;
                }
                RevalidateOutcome::DropStale => {
                    {
                        let mut st = self.state();
                        st.inbox.retain(|e| {
                            !(e.endpoint.as_ref() == Some(ep)
                                && e.item.ticket == entry.item.ticket
                                && e.lease
                                    .as_ref()
                                    .is_some_and(|(d, c)| d == delivery && *c == conn))
                        });
                    }
                    reserved_live_tickets.remove(&entry.item.ticket);
                    if reserved_live_tickets.is_empty() {
                        live_guard = None;
                    }
                    inbox_mutated = true;
                    if entry.item.item_kind == Some(InboxItemKind::Request) {
                        self.settle_stale_request(&entry.item.ticket).await;
                    }
                    continue;
                }
                RevalidateOutcome::DeferAwaitingHookProof => {
                    {
                        let mut st = self.state();
                        if let Some(e) = st.inbox.iter_mut().find(|e| {
                            e.endpoint.as_ref() == Some(ep)
                                && e.item.ticket == entry.item.ticket
                                && e.lease
                                    .as_ref()
                                    .is_some_and(|(d, c)| d == delivery && *c == conn)
                        }) {
                            e.lease = None;
                            e.awaiting_hook_proof = true;
                        }
                    }
                    reserved_live_tickets.remove(&entry.item.ticket);
                    if reserved_live_tickets.is_empty() {
                        live_guard = None;
                    }
                    inbox_mutated = true;
                    continue;
                }
                RevalidateOutcome::Hold(reason) => {
                    moved_to_owner.add(if reason == agentchat_policy::HoldReason::Paused {
                        WithheldReason::Paused
                    } else {
                        WithheldReason::HeldForOwner
                    });
                    let live_delivery = {
                        let mut st = self.state();
                        st.inbox.retain(|e| {
                            !(e.endpoint.as_ref() == Some(ep)
                                && e.item.ticket == entry.item.ticket
                                && e.lease
                                    .as_ref()
                                    .is_some_and(|(d, c)| d == delivery && *c == conn))
                        });
                        st.live_deliveries.remove(&entry.item.ticket)
                    };
                    reserved_live_tickets.remove(&entry.item.ticket);
                    if reserved_live_tickets.is_empty() {
                        live_guard = None;
                    }
                    inbox_mutated = true;
                    self.persist_live_deliveries().await;
                    if let Some(d) = live_delivery {
                        let chips = d.get().risk_chips.clone();
                        self.escalate_or_hold(None, &d, reason, chips, None).await;
                    }
                    continue;
                }
                RevalidateOutcome::RerouteAutoAnswer(mode) => {
                    let live_delivery = {
                        let mut st = self.state();
                        st.inbox.retain(|e| {
                            !(e.endpoint.as_ref() == Some(ep)
                                && e.item.ticket == entry.item.ticket
                                && e.lease
                                    .as_ref()
                                    .is_some_and(|(d, c)| d == delivery && *c == conn))
                        });
                        st.live_deliveries.remove(&entry.item.ticket)
                    };
                    reserved_live_tickets.remove(&entry.item.ticket);
                    if reserved_live_tickets.is_empty() {
                        live_guard = None;
                    }
                    inbox_mutated = true;
                    self.persist_live_deliveries().await;
                    if let Some(d) = live_delivery {
                        self.dispatch_answer(d, None, mode).await;
                    }
                    continue;
                }
            };
            let mut item = self.reclassify_inbox_entry(entry).await;
            let mut item_bytes = serde_json::to_vec(&item)
                .map_or(0, |v| v.len())
                .saturating_add(extra_per_item_bytes)
                .saturating_add(16);
            // `T-18` (`CARBON-04`): Guard a single oversized item against infinite `TooLarge`
            // retry loops by truncating `framed_text` cleanly when it alone exceeds `byte_budget`.
            if kept_items.is_empty() && item_bytes > byte_budget {
                let excess = item_bytes - byte_budget;
                const SUFFIX: &str = "\n[truncated to fit IPC frame limit]";
                if item.framed_text.len() > excess + SUFFIX.len() + 32 {
                    let mut target = item.framed_text.len() - excess - SUFFIX.len() - 32;
                    while target > 0 && !item.framed_text.is_char_boundary(target) {
                        target -= 1;
                    }
                    item.framed_text.truncate(target);
                    item.framed_text.push_str(SUFFIX);
                    item_bytes = serde_json::to_vec(&item)
                        .map_or(0, |v| v.len())
                        .saturating_add(extra_per_item_bytes)
                        .saturating_add(16);
                }
            }
            // Frame-size-bounded prefix (ES-08): stop before overflowing the wire limit while
            // always attempting at least 1 item (an oversized single item is rejected explicitly in IPC).
            if !kept_items.is_empty() && used_bytes.saturating_add(item_bytes) > byte_budget {
                for overflow in &matched_entries[idx..] {
                    unlease_overflow.push(overflow.item.ticket.clone());
                    reserved_live_tickets.remove(&overflow.item.ticket);
                }
                if reserved_live_tickets.is_empty() {
                    live_guard = None;
                }
                break;
            }
            used_bytes = used_bytes.saturating_add(item_bytes);
            if let Some(cap) = effective_cap {
                released_live.push((entry.item.ticket.clone(), cap));
            } else if entry.owner_approved && entry.item.item_kind == Some(InboxItemKind::Request) {
                lease_fenced = Some(entry.item.ticket.clone());
            }
            kept_entries.push(entry.clone());
            kept_items.push(item);
        }

        if !unlease_overflow.is_empty() {
            let mut st = self.state();
            for entry in &mut st.inbox {
                if entry.endpoint.as_ref() == Some(ep)
                    && entry
                        .lease
                        .as_ref()
                        .is_some_and(|(d, c)| d == delivery && *c == conn)
                    && unlease_overflow.contains(&entry.item.ticket)
                {
                    entry.lease = None;
                }
            }
        }
        if inbox_mutated {
            self.persist_inbox().await;
        }

        // The user may have started typing while the entries were being revalidated.
        if !released_live.is_empty()
            && !human_turn
            && !gate.opted_in()
            && self.is_human_turn_active(ep)
        {
            let late: BTreeSet<agentchat_protocol::TaskId> =
                released_live.drain(..).map(|(tk, _)| tk).collect();
            self.return_leased(ep, conn, delivery, &late);
            kept_entries.retain(|e| !late.contains(&e.item.ticket));
            kept_items.retain(|i| !late.contains(&i.ticket));
            deferred_count = self.state().waiting_live_count(ep, guard_admits_live);
        }

        let mut confine_rollback = None;
        let mut opened_in_human_turn = false;
        if !released_live.is_empty() {
            // Content release: fail-closed confinement setup MUST succeed before returning text (ES-30).
            match self
                .begin_confined_turns(ep, released_live.clone(), human_turn)
                .await
            {
                Ok(rb) => {
                    if let Some(ref mut guard) = live_guard {
                        guard.disarm();
                    }
                    let generation = rb.as_ref().and_then(|r| r.turn_generation);
                    let still_confined = self
                        .confined_turn(ep)
                        .is_some_and(|t| Some(t.generation) == generation);
                    if still_confined {
                        confine_rollback = rb;
                        opened_in_human_turn = human_turn;
                    } else {
                        // The user took over before the content left the daemon: never hand it to
                        // a turn that is no longer confined.
                        let stale: BTreeSet<agentchat_protocol::TaskId> =
                            released_live.iter().map(|(tk, _)| tk.clone()).collect();
                        self.return_leased(ep, conn, delivery, &stale);
                        kept_entries.retain(|e| !stale.contains(&e.item.ticket));
                        kept_items.retain(|i| !stale.contains(&i.ticket));
                    }
                }
                Err(err) => {
                    tracing::warn!(target: "agentchat::live", %err, "confinement setup failed; holding request instead of releasing content");
                    let failed_tickets: BTreeSet<agentchat_protocol::TaskId> =
                        released_live.iter().map(|(tk, _)| tk.clone()).collect();
                    kept_entries.retain(|e| !failed_tickets.contains(&e.item.ticket));
                    kept_items.retain(|i| !failed_tickets.contains(&i.ticket));
                    drop(live_guard);
                    for tk in &failed_tickets {
                        moved_to_owner.add(WithheldReason::HeldForOwner);
                        self.escalate_live_with_reason(
                            tk,
                            agentchat_policy::HoldReason::LiveConfinementUnavailable,
                        )
                        .await;
                    }
                }
            }
        }

        // An owner-approved request must never reach the agent without its one-turn fence.
        if let Some(ticket) = lease_fenced.filter(|tk| kept_items.iter().any(|i| i.ticket == *tk)) {
            let rearmed = rearm_tainted_lease(&mut self.state(), ep, &ticket, self.now());
            if rearmed {
                self.persist_leases().await;
                confine_rollback
                    .get_or_insert_with(|| crate::live::ConfineRollback {
                        endpoint: ep.clone(),
                        prior_turn: None,
                        added_tickets: Vec::new(),
                        appended_only: false,
                        turn_generation: None,
                        rearmed_lease: None,
                    })
                    .rearmed_lease = Some(ticket);
            }
        }

        if !kept_items.is_empty() {
            self.state().last_wake_ring_at.remove(ep);
        }

        let mut withheld = Withheld::default();
        if kept_items.is_empty() && deferred_count == 0 {
            withheld = self.state().withheld_inbox(
                ep,
                self.now(),
                guard_admits_live,
                include_notes,
                ticket_filter,
                Some(delivery),
            );
            withheld.count = withheld.count.saturating_add(moved_to_owner.count);
            withheld.reason = [withheld.reason, moved_to_owner.reason]
                .into_iter()
                .flatten()
                .min();
        }

        LeasedBatch {
            entries: kept_entries,
            items: kept_items,
            confine_rollback,
            deferred_count,
            opened_in_human_turn,
            withheld,
        }
    }

    /// Puts `tickets` leased by this response back into the inbox, unread.
    fn return_leased(
        &self,
        ep: &EndpointId,
        conn: ConnId,
        delivery: &DeliveryId,
        tickets: &BTreeSet<agentchat_protocol::TaskId>,
    ) {
        let mut st = self.state();
        for entry in &mut st.inbox {
            if entry.endpoint.as_ref() == Some(ep)
                && tickets.contains(&entry.item.ticket)
                && entry
                    .lease
                    .as_ref()
                    .is_some_and(|(d, c)| d == delivery && *c == conn)
            {
                entry.lease = None;
            }
        }
    }

    /// Closes the ticket of a queued request that can no longer be released (its grant, session,
    /// or binding is gone), so it never stays open with nothing left to answer it.
    async fn settle_stale_request(&self, ticket: &agentchat_protocol::TaskId) {
        if let Some(open) = self.ticket(ticket).filter(Ticket::can_resume_inbound) {
            let grant_ok = self
                .inner
                .store
                .grant(&open.grant)
                .await
                .ok()
                .flatten()
                .is_some_and(|g| !g.revoked && g.expires_at.is_none_or(|e| e > self.now()));
            if grant_ok && !open.room.reply_optional {
                // Tells the asker, durably.
                self.close_unanswered_live_turn(ticket, crate::live::ReleaseReason::TurnEnded)
                    .await;
                return;
            }
            let reason = Some(ReasonCode::Unavailable);
            let _ = self
                .inner
                .store
                .task_set(ticket, TaskState::Failed, reason, None)
                .await;
            self.set_ticket_state(ticket, TaskState::Failed, reason);
        }
        if self.state().live_deliveries.remove(ticket).is_some() {
            self.persist_live_deliveries().await;
        }
        self.forget_stored_inbound_ticket(ticket).await;
    }

    /// IPC-backed `mcp.inbox` that leases matched entries to `conn` before writing the response
    /// frame so a broken socket never loses unread items.
    pub async fn inbox_leased(
        &self,
        caller: &Caller,
        conn: ConnId,
        params: &InboxParams,
    ) -> (InboxResult, Option<DeliveryId>) {
        let (res, delivery, _) = self.inbox_leased_with_rollback(caller, conn, params).await;
        (res, delivery)
    }

    /// IPC-backed `mcp.inbox` returning the [`crate::live::ConfineRollback`] token so the IPC
    /// layer can undo confinement markers when `write_json_bounded` fails (`T-18` / `NEON-005`).
    pub async fn inbox_leased_with_rollback(
        &self,
        caller: &Caller,
        conn: ConnId,
        params: &InboxParams,
    ) -> (
        InboxResult,
        Option<DeliveryId>,
        Option<crate::live::ConfineRollback>,
    ) {
        let limit = params
            .limit
            .map_or(DEFAULT_INBOX_LIMIT, |l| {
                usize::try_from(l).unwrap_or(DEFAULT_INBOX_LIMIT)
            })
            .clamp(1, 100);
        let scoped_drain = self.is_scoped_drain(caller);
        if scoped_drain && let Some(ep) = caller.endpoint.as_ref() {
            self.settle_delegated_endpoint(ep).await;
        }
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
            let max_frame = self.limits().ipc_max_frame_bytes;
            let byte_budget = max_frame.saturating_sub(4096).max(512);
            let mut used_bytes = 0usize;
            let mut items = Vec::with_capacity(entries.len());
            for entry in &entries {
                let item = self.reclassify_inbox_entry(entry).await;
                let item_bytes = serde_json::to_vec(&item)
                    .map_or(0, |v| v.len())
                    .saturating_add(16);
                if !items.is_empty() && used_bytes.saturating_add(item_bytes) > byte_budget {
                    break;
                }
                used_bytes = used_bytes.saturating_add(item_bytes);
                items.push(item);
            }
            self.refresh_inbox_item_attachments(&mut items);
            let (preamble_own, preamble_peer) = preambles_for_items(caller, &items);
            crate::room::gate_inbox_items_for_caller(caller, &mut items);
            return (
                InboxResult {
                    items,
                    wake,
                    has_active_interest,
                    guidance: None,
                    preamble_own,
                    preamble_peer,
                    deferred_count: 0,
                    withheld_count: 0,
                },
                None,
                None,
            );
        }

        let Some(ep) = caller.endpoint.as_ref() else {
            return (
                InboxResult {
                    items: Vec::new(),
                    wake,
                    has_active_interest,
                    guidance: unbound_inbox_guidance(caller).map(str::to_string),
                    preamble_own: None,
                    preamble_peer: None,
                    deferred_count: 0,
                    withheld_count: 0,
                },
                None,
                None,
            );
        };
        if self.inbox_recovery_degraded() {
            // Unread messages may be missing since startup; the save retries loading them.
            self.persist_inbox().await;
        }
        let delivery = self.next_delivery_id();
        // `T-19` (`NEON-006`): Pass `scoped_drain` so non-TTY CLI callers obey `TaintedTurnLease` isolation!
        let LeasedBatch {
            mut items,
            confine_rollback,
            deferred_count,
            opened_in_human_turn,
            withheld,
            ..
        } = self
            .collect_leased_inbox_batch(
                ep,
                conn,
                &delivery,
                limit,
                params.include_notes,
                params.ticket.as_ref(),
                scoped_drain,
                0,
                HumanTurnGate::for_inbox(caller, params),
            )
            .await;
        let delivery_opt = (!items.is_empty()).then_some(delivery);
        self.refresh_inbox_item_attachments(&mut items);
        self.arm_peer_widening_fence_for_items(caller, &items);
        let (preamble_own, preamble_peer) = preambles_for_items(caller, &items);
        crate::room::gate_inbox_items_for_caller(caller, &mut items);
        let human_turn_note = human_turn_guidance(deferred_count, opened_in_human_turn);
        let legacy_attach_notice = (caller.kind == ClientKind::McpShim
            && !caller.has_capability(CAP_ATTACHMENTS_V1)
            && items.iter().any(|i| !i.attachments.is_empty()))
        .then_some(guidance::LEGACY_SHIM_ATTACHMENTS_GUIDANCE);
        let guidance = if human_turn_note.is_some() {
            human_turn_note.map(str::to_string)
        } else if let Some(note) = self.withheld_guidance(ep, items.is_empty(), withheld) {
            Some(note.to_string())
        } else if items.is_empty() && !has_active_interest {
            let was_disconnected = self.state().disconnected_endpoints.remove(ep);
            Some(
                if was_disconnected {
                    guidance::INBOX_DISCONNECTED_GUIDANCE
                } else {
                    guidance::INBOX_NOT_CONNECTED_GUIDANCE
                }
                .to_string(),
            )
        } else {
            if has_active_interest {
                self.state().disconnected_endpoints.remove(ep);
            }
            legacy_attach_notice.map(str::to_string)
        };
        (
            InboxResult {
                items,
                wake,
                has_active_interest,
                guidance,
                preamble_own,
                preamble_peer,
                deferred_count,
                withheld_count: withheld.count,
            },
            delivery_opt,
            confine_rollback,
        )
    }

    /// Explains an empty read that is not an empty inbox. `None` when there is nothing to explain.
    fn withheld_guidance(
        &self,
        ep: &EndpointId,
        empty: bool,
        withheld: Withheld,
    ) -> Option<&'static str> {
        if !empty {
            return None;
        }
        if let Some(reason) = withheld.reason {
            tracing::info!(
                target: "agentchat::inbox",
                endpoint = %ep.0,
                withheld_count = withheld.count,
                withheld_reason = ?reason,
                "inbox returned empty with withheld entries"
            );
        }
        if self.inbox_recovery_degraded() {
            return Some(guidance::INBOX_RECOVERY_DEGRADED_GUIDANCE);
        }
        withheld.reason.map(WithheldReason::guidance)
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
        let (room, to, participants) = self.room_meta_for_ticket(&t);
        let private = t.room.is_private();
        let recipient_passive_wake = self.ticket_recipient_passive_wake(&t);
        let guidance = self.ticket_status_guidance(&t, recipient_passive_wake);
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
        let (sent_attachments, attachments_omitted_for) = {
            let st = self.state();
            (
                st.ticket_sent_attachments
                    .get(&t.task)
                    .cloned()
                    .unwrap_or_default(),
                st.ticket_attachments_omitted_for
                    .get(&t.task)
                    .cloned()
                    .unwrap_or_default(),
            )
        };
        let reply_attachments = self.reply_attachments_for_ticket(&t.task);
        let (preamble_own, preamble_peer) = preambles_for_reply(
            caller,
            t.reply_text.is_some() || !reply_attachments.is_empty(),
            reply_source,
            private,
        );
        self.arm_peer_widening_fence_for_reply(
            caller,
            t.reply_text.is_some() || !reply_attachments.is_empty(),
            reply_source,
        );
        Ok(TicketStatusResult {
            ticket: t.task,
            thread: t.thread,
            state: t.state,
            reply_text: t.reply_text,
            provenance: t.provenance,
            reason: t.reason,
            reply_source,
            reply_from,
            guidance,
            preamble_own,
            preamble_peer,
            room,
            to,
            participants,
            private,
            recipient_passive_wake,
            sent_attachments,
            reply_attachments,
            attachments_omitted_for,
        })
    }

    /// `TicketStatusResult.guidance`: why a private message failed, else that its recipient has
    /// the message but does not wake automatically.
    pub(crate) fn ticket_status_guidance(
        &self,
        t: &Ticket,
        recipient_passive_wake: bool,
    ) -> Option<String> {
        if t.room.is_private()
            && t.reply_text.is_none()
            && let Some(text) = private_failure_guidance(t.state, t.reason)
        {
            return Some(text.to_string());
        }
        if t.direction == Direction::Inbound
            && t.room.reply_optional
            && t.state == TaskState::Working
        {
            return Some(guidance::REPLY_OPTIONAL_BROADCAST_STATUS_GUIDANCE.to_string());
        }
        (recipient_passive_wake && !self.awaits_receipt(&t.task))
            .then(|| guidance::RECIPIENT_PASSIVE_WAKE_GUIDANCE.to_string())
    }
}
