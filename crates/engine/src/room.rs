//! Group-chat & multi-agent thread host-hub state machine, encrypted persistence, strict target
//! resolver, fan-out / two-`TaskId` bridge pipeline, and daemon-attested roster helpers
//! (`ICR GROUP-CHAT-001`).
//!
//! Architecture invariants:
//! - Zero SQLite schema bump: persisted in encrypted `SecretStore` keys `agentchat/rooms` and
//!   `agentchat/room-relays` (identical pattern to `agentchat/local-pairs`).
//! - Zero trust-store widening on guests (Law L8): guests pin ONLY the host and hold ONLY the
//!   host's grant; all fan-out and member-to-member bridging runs deterministically on the host's
//!   `agentchatd` over existing pairwise E2EE tunnels (`hops = 0`, sole `seal()` site).
//! - Fail-closed provenance: every group-chat message carries `origin_evidence = None` ->
//!   `PeerOrigin::Peer` and zero `ActGrant`, even across same-account devices or same-PC loopback.
//! - Pre-update isolation: only shares created with `group = true` (untargeted shares post-update)
//!   activate sticky group mode when 2+ guests connect.

use std::collections::{BTreeMap, BTreeSet};

use agentchat_connector_api::RingMode;
use agentchat_crypto::{Opened, audit_chain_next};
use agentchat_ipc_contract::{
    AskParams, AskResult, CAP_ROOM_V1, GroupChatSummary, GroupMemberSummary, InboxItem,
    PeerDeviceSummary, PeerSharedSessionSummary, PeerSummary, ReplyResult,
};
use agentchat_policy::confine::ConfineCapability;
use agentchat_policy::{
    Cleared, InboundDelivery, InboxItemKind, PeerOrigin, SafeLabel, build_daemon_notice_doorbell,
    build_doorbell, guidance,
};
use agentchat_ports::{EndpointId, SharedSessionRecord};
use agentchat_protocol::{
    BodyKind, ContentRef, Control, DeviceAddr, DeviceId, EnvelopeBody, EnvelopeHeader, GrantId,
    Intent, ParticipantId, ReasonCode, Reply, Request, RoomAuthor, RoomMember, RoomTag, ShareId,
    SharedSessionId, TaskId, TaskState, ThreadId,
};
use agentchat_server_contract::DirectoryParticipant;
use serde::{Deserialize, Serialize};

use crate::ask::preambles_for_reply;
use crate::engine::{
    Caller, Direction, Engine, EngineError, InboxEntry, MAX_LABEL_CHARS, StoredOutboundTicket,
    Ticket, sanitize_label,
};
use crate::live::ConfinedTurn;
use crate::local::{LocalPair, LocalTaskBridge};
use crate::origin::PeerRouteKey;
use crate::pipeline::outbound::SendOutcome;

/// Encrypted `SecretStore` key persisting host and guest group-chat rooms across restarts.
pub const ROOMS_SECRET_KEY: &str = "agentchat/rooms";
const ROOMS_AAD: &[u8] = b"agentchat/v1/rooms";

/// Encrypted `SecretStore` key persisting active hub two-`TaskId` group relay bridges.
pub const ROOM_RELAYS_SECRET_KEY: &str = "agentchat/room-relays";
const ROOM_RELAYS_AAD: &[u8] = b"agentchat/v1/room-relays";

const BROADCAST_ALIASES: &[&str] = &[
    "everyone",
    "all",
    "group",
    "room",
    "others",
    "the others",
    "*",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRoomMember {
    pub grant: GrantId,
    pub participant: ParticipantId,
    pub device: DeviceId,
    #[serde(default)]
    pub handle: String,
    pub display_name: String,
    #[serde(default)]
    pub device_name: String,
    pub session: SharedSessionId,
    #[serde(default)]
    pub session_title: String,
    #[serde(default)]
    pub legacy: bool,
    #[serde(default)]
    pub local_pair: bool,
    /// For `local_pair == true`, the host -> guest loopback grant (`LocalPair.grant_a_to_b`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_grant: Option<GrantId>,
    /// For `local_pair == true`, the sibling local endpoint (`LocalPair.ep_b`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_endpoint: Option<EndpointId>,
    /// Monotonic insertion counter preserving deterministic join ordering in rosters.
    #[serde(default)]
    pub join_order: u64,
    /// The `ShareId` through which this member joined the host session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<ShareId>,
}

impl HostRoomMember {
    #[must_use]
    pub fn device_addr(&self) -> DeviceAddr {
        DeviceAddr {
            participant: self.participant.clone(),
            device: self.device.clone(),
        }
    }

    #[must_use]
    pub fn send_grant(&self) -> &GrantId {
        self.outbound_grant.as_ref().unwrap_or(&self.grant)
    }

    #[must_use]
    pub fn label(&self) -> String {
        format_member_label(&self.handle, &self.display_name)
    }

    #[must_use]
    pub fn to_room_author(&self) -> RoomAuthor {
        RoomAuthor {
            participant: self.participant.clone(),
            device: self.device.clone(),
            handle: self.handle.clone(),
            display_name: self.display_name.clone(),
            session_title: self.session_title.clone(),
        }
    }

    #[must_use]
    pub fn to_room_member(&self) -> RoomMember {
        RoomMember {
            participant: self.participant.clone(),
            device: self.device.clone(),
            handle: self.handle.clone(),
            display_name: self.display_name.clone(),
            device_name: self.device_name.clone(),
            session_title: self.session_title.clone(),
            host: false,
            legacy: self.legacy,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRoom {
    pub session: SharedSessionId,
    pub endpoint: EndpointId,
    pub title: String,
    pub group_capable: bool,
    /// Sticky once 2+ guests join a `group_capable` session.
    pub active: bool,
    pub rev: u64,
    pub next_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_thread: Option<ThreadId>,
    #[serde(default)]
    pub auto_streak: u16,
    #[serde(default)]
    pub breaker_notified: bool,
    #[serde(default)]
    pub next_join_order: u64,
    /// `ShareId`s participating in this room's group chat (set once 2+ guests join the same
    /// `group = true` link, plus any subsequent untargeted shares minted on an already-active room).
    #[serde(default)]
    pub group_shares: BTreeSet<ShareId>,
    #[serde(default)]
    pub members: BTreeMap<GrantId, HostRoomMember>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestRoom {
    pub grant: GrantId,
    pub host: DeviceAddr,
    pub host_session: SharedSessionId,
    pub local_endpoint: EndpointId,
    pub rev: u64,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_thread: Option<ThreadId>,
    #[serde(default)]
    pub last_seq: u64,
    #[serde(default)]
    pub members: Vec<RoomMember>,
    /// Populated for same-PC `local_pair` guests so self-exclusion distinguishes `ep_b` from host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_session: Option<SharedSessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_session_title: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRooms {
    #[serde(default)]
    pub host_rooms: BTreeMap<SharedSessionId, HostRoom>,
    #[serde(default)]
    pub guest_rooms: BTreeMap<GrantId, GuestRoom>,
    #[serde(default)]
    pub announced_room_caps: BTreeSet<GrantId>,
}

/// Active hub two-`TaskId` bridge for member-to-member directed tickets (and legacy broadcast replies).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomRelayBridge {
    pub room_session: SharedSessionId,
    pub hub_task: TaskId,
    pub asker_device: DeviceAddr,
    pub asker_grant: GrantId,
    pub asker_task: TaskId,
    pub asker_author: RoomAuthor,
    pub target_device: DeviceAddr,
    pub target_grant: GrantId,
    pub target_author: RoomAuthor,
    pub thread: ThreadId,
    pub question_text: String,
    /// `true` when this bridge tracks a plain v1 broadcast copy sent to a legacy guest so its
    /// `Reply` can be fanned out as a group post.
    #[serde(default)]
    pub legacy_broadcast: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RoomTargetMember {
    pub participant: ParticipantId,
    pub device: DeviceId,
    pub handle: String,
    pub display_name: String,
    pub device_name: String,
    pub session_title: String,
    pub host: bool,
    pub legacy: bool,
    /// Present on host side (`HostRoomMember.grant`).
    pub member_grant: Option<GrantId>,
    pub member_session: Option<SharedSessionId>,
}

impl RoomTargetMember {
    #[must_use]
    pub fn label(&self) -> String {
        format_member_label(&self.handle, &self.display_name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ActiveRoomView {
    pub is_host: bool,
    pub host: DeviceAddr,
    pub session: SharedSessionId,
    pub guest_grant: Option<GrantId>,
    pub title: String,
    pub default_thread: Option<ThreadId>,
    pub other_members: Vec<RoomTargetMember>,
}

impl ActiveRoomView {
    #[must_use]
    pub fn route_key(&self) -> PeerRouteKey {
        PeerRouteKey::Room {
            host: self.host.clone(),
            session: self.session.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ResolvedRoomTarget {
    Broadcast {
        room: ActiveRoomView,
        targets: Vec<RoomTargetMember>,
    },
    Subset {
        room: ActiveRoomView,
        targets: Vec<RoomTargetMember>,
    },
    Directed {
        room: ActiveRoomView,
        target: RoomTargetMember,
    },
}

impl ResolvedRoomTarget {
    #[must_use]
    pub fn room(&self) -> &ActiveRoomView {
        match self {
            Self::Broadcast { room, .. }
            | Self::Subset { room, .. }
            | Self::Directed { room, .. } => room,
        }
    }

    #[must_use]
    pub fn route_key(&self) -> PeerRouteKey {
        self.room().route_key()
    }
}

/// Formats a canonical `@handle (Display Name)` label (sanitized with `SafeLabel`).
#[must_use]
pub fn format_member_label(handle: &str, display_name: &str) -> String {
    let clean_handle = handle.trim().trim_start_matches('@').trim();
    let clean_name = display_name.trim();
    let raw = match (clean_handle.is_empty(), clean_name.is_empty()) {
        (false, false) => format!("@{clean_handle} ({clean_name})"),
        (false, true) => format!("@{clean_handle}"),
        (true, false) => clean_name.to_string(),
        (true, true) => "unnamed".to_string(),
    };
    SafeLabel::new(&raw).as_str().to_string()
}

/// Extracts `(handle, display_name)` cleanly without duplicating `@handle (Name)`.
#[must_use]
pub(crate) fn split_handle_and_display(
    dir_handle: Option<&str>,
    dir_name: Option<&str>,
    fallback_display: &str,
) -> (String, String) {
    let h = dir_handle
        .map(|s| s.trim().trim_start_matches('@').trim())
        .filter(|s| !s.is_empty());
    let n = dir_name.map(str::trim).filter(|s| !s.is_empty());
    if let (Some(handle), Some(name)) = (h, n) {
        return (
            sanitize_label(handle, 40, ""),
            sanitize_label(name, MAX_LABEL_CHARS, "unnamed"),
        );
    }
    let fb = fallback_display.trim();
    if let Some(rest) = fb.strip_prefix('@')
        && let Some((raw_h, rest_name)) = rest.split_once(" (")
        && let Some(raw_n) = rest_name.strip_suffix(')')
    {
        return (
            sanitize_label(h.unwrap_or(raw_h), 40, ""),
            sanitize_label(n.unwrap_or(raw_n), MAX_LABEL_CHARS, "unnamed"),
        );
    }
    (
        h.map(|s| sanitize_label(s, 40, "")).unwrap_or_default(),
        sanitize_label(n.unwrap_or(fb), MAX_LABEL_CHARS, "unnamed"),
    )
}

#[must_use]
pub(crate) fn roster_participant_labels(members: &[RoomMember]) -> Vec<String> {
    members
        .iter()
        .map(|m| format_member_label(&m.handle, &m.display_name))
        .collect()
}

#[must_use]
pub(crate) fn format_roster_notice_list(members: &[RoomMember]) -> String {
    members
        .iter()
        .map(|m| {
            let label = format_member_label(&m.handle, &m.display_name);
            if m.host {
                format!("{label} [host]")
            } else {
                label
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Lock-free canonical `PeerRouteKey` computation supporting `Room`, `Local`, and `Remote { addr, grant }`.
#[must_use]
#[allow(
    clippy::too_many_arguments,
    reason = "lock-free route key helper taking borrowed Engine::state maps"
)]
pub(crate) fn route_key_with_rooms(
    me: &DeviceAddr,
    local_pairs: &BTreeMap<GrantId, LocalPair>,
    host_rooms: &BTreeMap<SharedSessionId, HostRoom>,
    guest_rooms: &BTreeMap<GrantId, GuestRoom>,
    addr: &DeviceAddr,
    grant: Option<&GrantId>,
    room_host: Option<&DeviceAddr>,
    room_session: Option<&SharedSessionId>,
) -> PeerRouteKey {
    if let (Some(host), Some(session)) = (room_host, room_session) {
        return PeerRouteKey::Room {
            host: host.clone(),
            session: session.clone(),
        };
    }
    if let Some(g) = grant {
        if let Some(gr) = guest_rooms.get(g) {
            return PeerRouteKey::Room {
                host: gr.host.clone(),
                session: gr.host_session.clone(),
            };
        }
        if let Some(hr) = host_rooms.values().find(|r| {
            r.active
                && (r.members.contains_key(g)
                    || r.members
                        .values()
                        .any(|m| m.outbound_grant.as_ref() == Some(g)))
        }) {
            return PeerRouteKey::Room {
                host: me.clone(),
                session: hr.session.clone(),
            };
        }
        if addr == me {
            let canonical = local_pairs
                .values()
                .find(|p| p.contains_grant(g))
                .map_or_else(|| g.clone(), |p| p.grant_b_to_a.clone());
            return PeerRouteKey::Local(canonical);
        }
        return PeerRouteKey::Remote {
            addr: addr.clone(),
            grant: Some(g.clone()),
        };
    }
    PeerRouteKey::Remote {
        addr: addr.clone(),
        grant: None,
    }
}

/// Downgrades `reply_expected == Some(false)` group items to `InboxItemKind::Reply` for legacy
/// shims lacking `CAP_ROOM_V1` so older shims never prompt the agent to call `reply`.
pub(crate) fn gate_inbox_items_for_caller(caller: &Caller, items: &mut [InboxItem]) {
    if caller.has_capability(CAP_ROOM_V1) {
        return;
    }
    for item in items {
        if item.reply_expected == Some(false)
            && item.item_kind.unwrap_or(InboxItemKind::Request) == InboxItemKind::Request
        {
            item.item_kind = Some(InboxItemKind::Reply);
        }
    }
}

fn member_matches_tier1(m: &RoomTargetMember, token: &str) -> bool {
    m.participant.as_str() == token
        || m.device.as_str() == token
        || m.member_session
            .as_ref()
            .is_some_and(|s| s.as_str() == token)
}

fn member_single_keys_lower(m: &RoomTargetMember) -> Vec<String> {
    let mut keys = Vec::new();
    let h = m.handle.trim().trim_start_matches('@').to_ascii_lowercase();
    if !h.is_empty() {
        keys.push(h.clone());
        keys.push(format!("@{h}"));
    }
    let dn = m.display_name.trim().to_ascii_lowercase();
    if !dn.is_empty() {
        keys.push(dn);
    }
    let dev = m.device_name.trim().to_ascii_lowercase();
    if !dev.is_empty() {
        keys.push(dev);
    }
    let st = m.session_title.trim().to_ascii_lowercase();
    if !st.is_empty() {
        keys.push(st);
    }
    keys.push(m.participant.as_str().to_ascii_lowercase());
    keys.push(m.label().to_ascii_lowercase());
    keys
}

fn member_matches_tier2(m: &RoomTargetMember, token_lower: &str) -> bool {
    let h = m.handle.trim().trim_start_matches('@').to_ascii_lowercase();
    let dn = m.display_name.trim().to_ascii_lowercase();
    let dev = m.device_name.trim().to_ascii_lowercase();
    let st = m.session_title.trim().to_ascii_lowercase();

    if !h.is_empty() && (token_lower == h || token_lower == format!("@{h}")) {
        return true;
    }
    if !dn.is_empty() && token_lower == dn {
        return true;
    }
    if !dev.is_empty() && token_lower == dev {
        return true;
    }
    if token_lower == m.label().to_ascii_lowercase() {
        return true;
    }
    if !dev.is_empty() {
        if !h.is_empty()
            && (token_lower == format!("{h}/{dev}") || token_lower == format!("@{h}/{dev}"))
        {
            return true;
        }
        if !dn.is_empty() && token_lower == format!("{dn}/{dev}") {
            return true;
        }
    }
    if !st.is_empty() {
        if !h.is_empty()
            && (token_lower == format!("{h}/{st}") || token_lower == format!("@{h}/{st}"))
        {
            return true;
        }
        if !dn.is_empty() && token_lower == format!("{dn}/{st}") {
            return true;
        }
    }
    false
}

/// Verified compound `A/B` (e.g. `"Kris/kb"` or `"kb/Kris"`): accepted ONLY when both halves
/// identify the exact same member and there is no Tier 1/2 exact match.
fn member_matches_tier3_compound(m: &RoomTargetMember, token_lower: &str) -> bool {
    let mut parts = token_lower.split('/');
    let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let a = a.trim();
    let b = b.trim();
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let keys = member_single_keys_lower(m);
    keys.iter().any(|k| k == a) && keys.iter().any(|k| k == b)
}

fn match_member_in_room(
    room: &ActiveRoomView,
    token: &str,
) -> Result<Option<RoomTargetMember>, EngineError> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let token_lower = trimmed.to_ascii_lowercase();

    let tier1: Vec<&RoomTargetMember> = room
        .other_members
        .iter()
        .filter(|m| member_matches_tier1(m, trimmed))
        .collect();
    if !tier1.is_empty() {
        return pick_single_member(trimmed, &tier1);
    }

    let tier2: Vec<&RoomTargetMember> = room
        .other_members
        .iter()
        .filter(|m| member_matches_tier2(m, &token_lower))
        .collect();
    if !tier2.is_empty() {
        return pick_single_member(trimmed, &tier2);
    }

    let tier3: Vec<&RoomTargetMember> = room
        .other_members
        .iter()
        .filter(|m| member_matches_tier3_compound(m, &token_lower))
        .collect();
    if !tier3.is_empty() {
        return pick_single_member(trimmed, &tier3);
    }

    Ok(None)
}

fn pick_single_member(
    query: &str,
    matches: &[&RoomTargetMember],
) -> Result<Option<RoomTargetMember>, EngineError> {
    match matches {
        [] => Ok(None),
        [one] => Ok(Some((*one).clone())),
        many => {
            let options: Vec<String> = many
                .iter()
                .take(8)
                .map(|m| {
                    let dev = if m.device_name.is_empty() {
                        m.device.as_str()
                    } else {
                        m.device_name.as_str()
                    };
                    format!("{} on {dev}", m.label())
                })
                .collect();
            Err(EngineError::Invalid(format!(
                "multiple members match \"{query}\": {}; specify name/computer",
                options.join(", ")
            )))
        }
    }
}

fn disambiguate_rooms(
    rooms: Vec<ActiveRoomView>,
    thread_hint: Option<&ThreadId>,
) -> Result<ActiveRoomView, EngineError> {
    if rooms.len() == 1 {
        return Ok(rooms.into_iter().next().unwrap_or_else(|| unreachable!()));
    }
    if let Some(th) = thread_hint {
        let narrowed: Vec<ActiveRoomView> = rooms
            .iter()
            .filter(|r| r.default_thread.as_ref() == Some(th))
            .cloned()
            .collect();
        if narrowed.len() == 1 {
            return Ok(narrowed
                .into_iter()
                .next()
                .unwrap_or_else(|| unreachable!()));
        }
    }
    let titles: Vec<String> = rooms.iter().map(|r| format!("\"{}\"", r.title)).collect();
    Err(EngineError::Invalid(format!(
        "multiple group chats are active: {}; specify the chat title or a member name",
        titles.join(", ")
    )))
}

fn format_legacy_group_prefix(
    room_title: &str,
    author_label: &str,
    to_label: &str,
    text: &str,
) -> String {
    let safe_room = SafeLabel::new(room_title);
    let safe_author = SafeLabel::new(author_label);
    let safe_to = SafeLabel::new(to_label);
    format!("[Group \"{safe_room}\" - {safe_author} to {safe_to}]\n{text}")
}

impl Engine {
    // -----------------------------------------------------------------------------------------
    // Encrypted SecretStore persistence (zero SQLite schema bump)
    // -----------------------------------------------------------------------------------------

    pub(crate) async fn load_rooms(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let Some(stored) = self
            .get_encrypted_secret::<StoredRooms>(ROOMS_SECRET_KEY, ROOMS_AAD)
            .await
        else {
            return;
        };
        let mut st = self.state();
        st.host_rooms = stored.host_rooms;
        st.guest_rooms = stored.guest_rooms;
        st.announced_room_caps = stored.announced_room_caps;
    }

    pub(crate) async fn persist_rooms(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = {
            let st = self.state();
            StoredRooms {
                host_rooms: st.host_rooms.clone(),
                guest_rooms: st.guest_rooms.clone(),
                announced_room_caps: st.announced_room_caps.clone(),
            }
        };
        let _ = self
            .put_encrypted_secret(ROOMS_SECRET_KEY, ROOMS_AAD, &snapshot)
            .await;
    }

    pub(crate) async fn load_room_relays(&self) {
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret::<BTreeMap<TaskId, RoomRelayBridge>>(
                ROOM_RELAYS_SECRET_KEY,
                ROOM_RELAYS_AAD,
            )
            .await
        };
        let Some(loaded) = loaded else {
            return;
        };
        let now = self.now();
        let mut st = self.state();
        for (hub_task, bridge) in loaded {
            let target_session = st
                .host_rooms
                .get(&bridge.room_session)
                .and_then(|r| r.members.get(&bridge.target_grant))
                .map(|m| m.session.clone());
            // Rebuild matching outbound hub ticket so PolicyGuard G4 accepts Reply(hub_task)
            // after a hub daemon restart.
            st.tickets
                .entry(hub_task.clone())
                .or_insert_with(|| Ticket {
                    task: hub_task.clone(),
                    thread: bridge.thread.clone(),
                    direction: Direction::Outbound,
                    peer: bridge.target_device.clone(),
                    grant: bridge.target_grant.clone(),
                    session: target_session,
                    endpoint: None,
                    intent: Intent::Ask,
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
                    reply_optional: false,
                    room_session: Some(bridge.room_session.clone()),
                    room_host: Some(self.me()),
                    room_author_label: None,
                });
            st.room_relays.insert(hub_task, bridge);
        }
    }

    pub(crate) async fn persist_room_relays(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = self.state().room_relays.clone();
        let _ = self
            .put_encrypted_secret(ROOM_RELAYS_SECRET_KEY, ROOM_RELAYS_AAD, &snapshot)
            .await;
    }

    /// One-time startup `Control::SessionConnect` re-announcement with `caps: ["room_v1"]` for
    /// active paired received shares that do not yet have a `GuestRoom`, allowing upgraded guests
    /// to upgrade from `legacy: true` to `legacy: false` in place without re-sharing.
    pub(crate) async fn reannounce_room_caps(&self) {
        let me = self.me();
        let now = self.now();
        let (revoked, guest_room_grants, already_announced) = {
            let st = self.state();
            (
                st.revoked_received.clone(),
                st.guest_rooms.keys().cloned().collect::<BTreeSet<_>>(),
                st.announced_room_caps.clone(),
            )
        };
        let Ok(received) = self.inner.store.list_received_shares().await else {
            return;
        };
        let mut newly_announced = Vec::new();
        for record in received {
            if record.owner == me
                || revoked.contains(&record.grant)
                || guest_room_grants.contains(&record.grant)
                || already_announced.contains(&record.grant)
                || self.is_received_share_expired(&record, now).await
            {
                continue;
            }
            let Ok(Some(local_grant)) = self.inner.store.grant(&record.grant).await else {
                continue;
            };
            if local_grant.revoked {
                continue;
            }
            let Ok(Some(local_session)) = self
                .inner
                .store
                .get_shared_session(&local_grant.session)
                .await
            else {
                continue;
            };
            if local_session.stopped || !local_session.is_grantee {
                continue;
            }
            let Ok(Some(owner_pin)) = self.inner.store.get_pinned_device(&record.owner).await
            else {
                continue;
            };
            if owner_pin.revoked {
                continue;
            }
            let proof = match self.load_grant_key(&record.grant).await {
                Some(key) => agentchat_crypto::share_link_proof(
                    &key,
                    agentchat_protocol::ShareRole::Grantee,
                    &self.public_keys(),
                    &owner_pin.keys,
                )
                .to_vec(),
                None => Vec::new(),
            };
            let body = EnvelopeBody {
                thread: self.inner.ids.thread(),
                task: self.inner.ids.task(),
                seq: 0,
                hops: 0,
                target: Some(record.session.clone()),
                binding_generation: 0,
                kind: BodyKind::Control(Control::SessionConnect {
                    share: record.share.clone(),
                    grant: record.grant.clone(),
                    grantee_session: local_session.id.clone(),
                    grantee_device_name: self.display_device_name().await,
                    grantee_session_title: local_session.title.clone(),
                    grantee_runs_in: local_session.runs_in.clone(),
                    proof: agentchat_protocol::B64(proof),
                    caps: vec![CAP_ROOM_V1.to_string()],
                }),
            };
            if self
                .send_body(&record.owner, &record.grant, body, false)
                .await
                .is_ok()
            {
                newly_announced.push(record.grant);
            }
        }
        if !newly_announced.is_empty() {
            {
                let mut st = self.state();
                for g in newly_announced {
                    st.announced_room_caps.insert(g);
                }
            }
            self.persist_rooms().await;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Identity & Roster helpers
    // -----------------------------------------------------------------------------------------

    /// Returns this participant's directory handle (without `@`) when known.
    pub(crate) async fn own_handle(&self) -> Option<String> {
        let me = self.me().participant;
        let people = self.inner.directory.find_participants("").await.ok()?;
        people
            .into_iter()
            .find(|p| p.id == me)
            .map(|p| sanitize_label(p.handle.trim().trim_start_matches('@'), 40, ""))
            .filter(|h| !h.is_empty())
    }

    async fn directory_participant(
        &self,
        participant: &ParticipantId,
    ) -> Option<DirectoryParticipant> {
        let people = self.inner.directory.find_participants("").await.ok()?;
        people.into_iter().find(|p| &p.id == participant)
    }

    pub(crate) async fn own_room_author(&self, session_title: &str) -> RoomAuthor {
        let me = self.me();
        let dir = self.directory_participant(&me.participant).await;
        let (handle, display_name) = split_handle_and_display(
            dir.as_ref().map(|p| p.handle.as_str()),
            dir.as_ref().map(|p| p.display_name.as_str()),
            &self.display_name(),
        );
        RoomAuthor {
            participant: me.participant,
            device: me.device,
            handle,
            display_name,
            session_title: sanitize_label(session_title, MAX_LABEL_CHARS, "Shared session"),
        }
    }

    pub(crate) async fn host_room_roster_members(&self, room: &HostRoom) -> Vec<RoomMember> {
        let me = self.me();
        let own_author = self.own_room_author(&room.title).await;
        let own_device_name = self.display_device_name().await;
        let mut out = Vec::with_capacity(room.members.len() + 1);
        out.push(RoomMember {
            participant: me.participant,
            device: me.device,
            handle: own_author.handle,
            display_name: own_author.display_name,
            device_name: own_device_name,
            session_title: sanitize_label(&room.title, MAX_LABEL_CHARS, "Shared session"),
            host: true,
            legacy: false,
        });
        let mut ordered: Vec<&HostRoomMember> = room.members.values().collect();
        ordered.sort_by(|a, b| a.join_order.cmp(&b.join_order).then(a.grant.cmp(&b.grant)));
        for m in ordered {
            out.push(m.to_room_member());
        }
        out
    }

    pub(crate) async fn host_room_member_summaries(
        &self,
        room: &HostRoom,
    ) -> Vec<GroupMemberSummary> {
        let roster = self.host_room_roster_members(room).await;
        let me = self.me();
        roster
            .into_iter()
            .map(|m| GroupMemberSummary {
                is_self: m.host && m.participant == me.participant && m.device == me.device,
                participant: m.participant,
                handle: m.handle,
                display_name: m.display_name,
                device: (!m.device_name.is_empty()).then_some(m.device_name),
                session_title: (!m.session_title.is_empty()).then_some(m.session_title),
                host: m.host,
                online: true,
                legacy: m.legacy,
            })
            .collect()
    }

    pub(crate) fn guest_room_member_summaries(&self, room: &GuestRoom) -> Vec<GroupMemberSummary> {
        let me = self.me();
        let is_local_guest = room.host == me;
        room.members
            .iter()
            .map(|m| {
                let is_self = if is_local_guest {
                    !m.host
                        && m.participant == me.participant
                        && m.device == me.device
                        && room
                            .self_session_title
                            .as_deref()
                            .is_none_or(|t| t == m.session_title)
                } else {
                    m.participant == me.participant && m.device == me.device
                };
                GroupMemberSummary {
                    participant: m.participant.clone(),
                    handle: m.handle.clone(),
                    display_name: m.display_name.clone(),
                    device: (!m.device_name.is_empty()).then(|| m.device_name.clone()),
                    session_title: (!m.session_title.is_empty()).then(|| m.session_title.clone()),
                    host: m.host,
                    is_self,
                    online: true,
                    legacy: m.legacy,
                }
            })
            .collect()
    }

    /// Author-aware G9 repeat digest: includes effective speaker participant on group messages so
    /// Kris and Lum both saying `"Agreed"` never trigger a false identical-repeat drop.
    pub(crate) fn request_repeat_digest(&self, header: &EnvelopeHeader, req: &Request) -> [u8; 32] {
        let Some(room) = &req.room else {
            return audit_chain_next(&self.inner.identity.view_key, req.text.as_bytes());
        };
        let speaker = room
            .author
            .as_ref()
            .map_or(&header.from.participant, |a| &a.participant);
        let mut buf = Vec::with_capacity(speaker.as_str().len() + 1 + req.text.len());
        buf.extend_from_slice(speaker.as_str().as_bytes());
        buf.push(0);
        buf.extend_from_slice(req.text.as_bytes());
        audit_chain_next(&self.inner.identity.view_key, &buf)
    }

    pub(crate) async fn emit_room_daemon_notice(
        &self,
        ep: &EndpointId,
        room_title: &str,
        text: String,
        participants: Vec<String>,
        room_session: Option<SharedSessionId>,
        room_host: Option<DeviceAddr>,
    ) {
        let ticket = self.inner.ids.task();
        let thread = self.inner.ids.thread();
        let now = self.now();
        let safe_title = sanitize_label(room_title, MAX_LABEL_CHARS, "group chat");
        let entry = InboxEntry {
            endpoint: Some(ep.clone()),
            item: InboxItem {
                ticket: ticket.clone(),
                thread,
                from_display: self.inner.cfg.brand.product_name.to_string(),
                intent: Intent::Inform,
                framed_text: text,
                received_at: now,
                turns_remaining: None,
                source: PeerOrigin::Peer,
                from_device: None,
                item_kind: Some(InboxItemKind::DaemonNotice),
                room: Some(safe_title.clone()),
                to: None,
                participants,
                reply_expected: None,
            },
            is_note: false,
            lease: None,
            nudged: false,
            last_ring_floor: false,
            peer: None,
            live_capability: None,
            session_closed_title: None,
            origin_evidence: None,
            peer_route_grant: None,
            session: None,
            seq: 0,
            reply_optional: false,
            quiet_ride_along: false,
            room_session,
            room_host,
        };
        self.state().inbox.push(entry);
        self.persist_inbox().await;
        if self.confined_turn(ep).is_none() {
            let bell = build_daemon_notice_doorbell(
                self.inner.ids.envelope(),
                self.inner.cfg.brand.product_name,
                &safe_title,
                ticket,
                now,
            );
            let _ = self
                .inner
                .endpoints
                .ring(ep, bell, RingMode::IdleOrQueue)
                .await;
        }
        self.bump();
    }

    // -----------------------------------------------------------------------------------------
    // Host-hub room lifecycle (share, redeem cap, join, leave, remove, close)
    // -----------------------------------------------------------------------------------------

    /// Creates or updates the `HostRoom` record when an untargeted share (`group = true`) is
    /// created on `session`. Pre-update / single-use shares (`group = false`) never mark a room
    /// `group_capable`.
    pub(crate) async fn ensure_host_room_for_share(
        &self,
        session: &SharedSessionRecord,
        share_id: &ShareId,
        group_capable: bool,
    ) {
        if !group_capable {
            return;
        }
        {
            let mut st = self.state();
            let entry = st
                .host_rooms
                .entry(session.id.clone())
                .or_insert_with(|| HostRoom {
                    session: session.id.clone(),
                    endpoint: session.endpoint.clone(),
                    title: sanitize_label(&session.title, MAX_LABEL_CHARS, "Shared session"),
                    group_capable: true,
                    active: false,
                    rev: 0,
                    next_seq: 1,
                    default_thread: None,
                    auto_streak: 0,
                    breaker_notified: false,
                    next_join_order: 1,
                    group_shares: BTreeSet::new(),
                    members: BTreeMap::new(),
                });
            entry.group_capable = true;
            entry.title = sanitize_label(&session.title, MAX_LABEL_CHARS, "Shared session");
            entry.endpoint = session.endpoint.clone();
            if entry.active {
                entry.group_shares.insert(share_id.clone());
            }
        }
        self.persist_rooms().await;
    }

    /// Enforces `Limits.room_max_members` (total participants including host) on `ShareRedeem`
    /// and local-pair connects for group-capable sessions.
    pub(crate) async fn host_room_can_accept_member(
        &self,
        session_id: &SharedSessionId,
        incoming_grant: &GrantId,
    ) -> Result<(), EngineError> {
        let max_members = usize::from(self.limits().room_max_members);
        let active_grants = self.grants_for_session(session_id).await;
        let mut distinct_other_grants: BTreeSet<GrantId> = active_grants
            .into_iter()
            .filter(|g| g != incoming_grant)
            .collect();
        {
            let st = self.state();
            if let Some(room) = st.host_rooms.get(session_id) {
                for g in room.members.keys() {
                    if g != incoming_grant {
                        distinct_other_grants.insert(g.clone());
                    }
                }
            }
        }
        // Host occupies 1 slot; total members after admitting `incoming_grant` would be 1 + others + 1.
        if distinct_other_grants.len() + 2 > max_members {
            return Err(EngineError::Forbidden(format!(
                "group chat has reached the maximum of {max_members} members"
            )));
        }
        Ok(())
    }

    /// Registers or updates a member on a group-capable owner session (`owner_accept_session_connect`
    /// or `connect_local`). Activates sticky group mode once 2+ members are connected, broadcasts
    /// `Control::RoomState` ONLY to `room_v1`-capable peers, updates local-pair `GuestRoom`s, and
    /// emits join `DaemonNotice`s.
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors validated member registration fields from SessionConnect / connect_local"
    )]
    pub(crate) async fn host_room_register_member(
        &self,
        owner_session: &SharedSessionRecord,
        share: &ShareId,
        grant: &GrantId,
        peer: &DeviceAddr,
        pinned_display: &str,
        device_name: &str,
        member_session: &SharedSessionId,
        session_title: &str,
        legacy: bool,
        local_pair: bool,
        outbound_grant: Option<GrantId>,
        local_endpoint: Option<EndpointId>,
    ) {
        let share_allows_group = {
            let st = self.state();
            let share_is_group = st
                .owner_shares
                .get(share)
                .map(|s| s.group)
                .unwrap_or_else(|| {
                    // After expiry or restart, a share already tracked in `group_shares` or an
                    // existing member's share remains group-eligible.
                    st.host_rooms.get(&owner_session.id).is_some_and(|r| {
                        r.group_capable
                            && (r.group_shares.contains(share)
                                || r.members.contains_key(grant)
                                || r.members.values().any(|m| m.share.as_ref() == Some(share)))
                    })
                });
            let room_allows = st.host_rooms.get(&owner_session.id).is_none_or(|r| {
                !r.active || r.group_shares.contains(share) || r.members.contains_key(grant)
            });
            share_is_group && room_allows
        };
        if !share_allows_group {
            return;
        }
        let dir = self.directory_participant(&peer.participant).await;
        let (handle, display_name) = split_handle_and_display(
            dir.as_ref().map(|p| p.handle.as_str()),
            dir.as_ref().map(|p| p.display_name.as_str()),
            pinned_display,
        );
        let safe_dev = sanitize_label(device_name, MAX_LABEL_CHARS, "");
        let safe_title = sanitize_label(session_title, MAX_LABEL_CHARS, "Shared session");

        let (became_active, is_new_member, should_broadcast, room_snapshot, newcomer_label) = {
            let mut st = self.state();
            let room = st
                .host_rooms
                .entry(owner_session.id.clone())
                .or_insert_with(|| HostRoom {
                    session: owner_session.id.clone(),
                    endpoint: owner_session.endpoint.clone(),
                    title: sanitize_label(&owner_session.title, MAX_LABEL_CHARS, "Shared session"),
                    group_capable: true,
                    active: false,
                    rev: 0,
                    next_seq: 1,
                    default_thread: None,
                    auto_streak: 0,
                    breaker_notified: false,
                    next_join_order: 1,
                    group_shares: BTreeSet::new(),
                    members: BTreeMap::new(),
                });
            let was_active = room.active;
            let existed = room.members.contains_key(grant);
            let prev_legacy = room.members.get(grant).map(|m| m.legacy);
            let join_order = room.members.get(grant).map_or_else(
                || {
                    let next = room.next_join_order;
                    room.next_join_order = room.next_join_order.saturating_add(1);
                    next
                },
                |m| m.join_order,
            );
            let member = HostRoomMember {
                grant: grant.clone(),
                participant: peer.participant.clone(),
                device: peer.device.clone(),
                handle,
                display_name,
                device_name: safe_dev,
                session: member_session.clone(),
                session_title: safe_title,
                legacy,
                local_pair,
                outbound_grant,
                local_endpoint,
                join_order,
                share: Some(share.clone()),
            };
            let newcomer_label = member.label();
            room.members.insert(grant.clone(), member);
            if !room.active {
                let same_share_count = room
                    .members
                    .values()
                    .filter(|m| m.share.as_ref() == Some(share))
                    .count();
                if same_share_count >= 2 {
                    room.active = true;
                    room.group_shares.insert(share.clone());
                    // Isolate any pre-existing 1:1 guests who connected via a different ShareId.
                    room.members.retain(|_, m| m.share.as_ref() == Some(share));
                }
            }
            let became_active = !was_active && room.active;
            let is_new = !existed;
            let legacy_upgraded = prev_legacy.is_some_and(|old| old != legacy);
            let should_broadcast = room.active && (became_active || is_new || legacy_upgraded);
            if should_broadcast {
                room.rev = room.rev.saturating_add(1);
            }
            (
                became_active,
                is_new,
                should_broadcast,
                room.clone(),
                newcomer_label,
            )
        };

        self.persist_rooms().await;

        if !should_broadcast {
            return;
        }
        let roster = self.host_room_roster_members(&room_snapshot).await;
        self.broadcast_room_state(&room_snapshot, &roster, Some(grant))
            .await;

        if became_active || is_new_member {
            let notice_text = format!(
                "[agent-chat] {newcomer_label} joined \"{}\". Connected now: {}.",
                room_snapshot.title,
                format_roster_notice_list(&roster)
            );
            self.emit_room_daemon_notice(
                &room_snapshot.endpoint,
                &room_snapshot.title,
                notice_text,
                roster_participant_labels(&roster),
                Some(room_snapshot.session.clone()),
                Some(self.me()),
            )
            .await;
        }
    }

    async fn broadcast_room_state(
        &self,
        room: &HostRoom,
        roster: &[RoomMember],
        just_joined_grant: Option<&GrantId>,
    ) {
        let me = self.me();
        let mut local_notices: Vec<(EndpointId, String)> = Vec::new();
        // Update in-memory GuestRoom for every same-PC local-pair member.
        {
            let mut st = self.state();
            for member in room.members.values() {
                if !member.local_pair {
                    continue;
                }
                let Some(ep_b) = member.local_endpoint.clone() else {
                    continue;
                };
                let prev = st.guest_rooms.get(&member.grant).cloned();
                let gr = GuestRoom {
                    grant: member.grant.clone(),
                    host: me.clone(),
                    host_session: room.session.clone(),
                    local_endpoint: ep_b.clone(),
                    rev: room.rev,
                    title: room.title.clone(),
                    default_thread: prev
                        .as_ref()
                        .and_then(|p| p.default_thread.clone())
                        .or_else(|| room.default_thread.clone()),
                    last_seq: prev.as_ref().map_or(0, |p| p.last_seq),
                    members: roster.to_vec(),
                    self_session: Some(member.session.clone()),
                    self_session_title: Some(member.session_title.clone()),
                };
                if just_joined_grant != Some(&member.grant)
                    && let Some(notice) = diff_roster_notice(
                        &room.title,
                        prev.as_ref().map(|p| p.members.as_slice()),
                        roster,
                        &me,
                        Some(&member.session_title),
                    )
                {
                    local_notices.push((ep_b, notice));
                }
                st.guest_rooms.insert(member.grant.clone(), gr);
            }
        }
        if !local_notices.is_empty() {
            let participants = roster_participant_labels(roster);
            for (ep, text) in local_notices {
                self.emit_room_daemon_notice(
                    &ep,
                    &room.title,
                    text,
                    participants.clone(),
                    Some(room.session.clone()),
                    Some(me.clone()),
                )
                .await;
            }
        }
        self.persist_rooms().await;

        // Send `Control::RoomState` ONLY to remote, non-legacy (`room_v1`-capable) members.
        for member in room.members.values() {
            if member.legacy || member.local_pair {
                continue;
            }
            let body = EnvelopeBody {
                thread: self.inner.ids.thread(),
                task: self.inner.ids.task(),
                seq: 0,
                hops: 0,
                target: Some(member.session.clone()),
                binding_generation: 0,
                kind: BodyKind::Control(Control::RoomState {
                    grant: member.grant.clone(),
                    session: room.session.clone(),
                    rev: room.rev,
                    title: room.title.clone(),
                    members: roster.to_vec(),
                }),
            };
            let _ = self
                .send_body(&member.device_addr(), &member.grant, body, false)
                .await;
        }
    }

    /// Removes one member from a `HostRoom` (on guest disconnect, host per-member removal, or
    /// local-pair teardown), fails open bridged tickets aimed at the leaver with
    /// `TaskState::Rejected(ReasonCode::Unavailable)`, broadcasts updated `Control::RoomState`,
    /// and emits a group-leave `DaemonNotice` on the host.
    ///
    /// Returns `Some(leaver_label)` iff `grant` belonged to an active `HostRoom`.
    pub(crate) async fn host_room_remove_member(&self, grant: &GrantId) -> Option<String> {
        let (removed_member, room_snapshot, was_active) = {
            let mut st = self.state();
            let room_sid = st
                .host_rooms
                .iter()
                .find(|(_, r)| {
                    r.members.contains_key(grant)
                        || r.members
                            .values()
                            .any(|m| m.outbound_grant.as_ref() == Some(grant))
                })
                .map(|(sid, _)| sid.clone())?;
            let room = st.host_rooms.get_mut(&room_sid)?;
            let member_key = if room.members.contains_key(grant) {
                grant.clone()
            } else {
                room.members
                    .iter()
                    .find(|(_, m)| m.outbound_grant.as_ref() == Some(grant))
                    .map(|(k, _)| k.clone())?
            };
            let member = room.members.remove(&member_key)?;
            let was_active = room.active;
            if was_active {
                room.rev = room.rev.saturating_add(1);
            }
            let room_cloned = room.clone();
            if member.local_pair {
                st.guest_rooms.remove(&member.grant);
            }
            (member, room_cloned, was_active)
        };

        self.fail_room_relays_for_grant(&removed_member.grant, ReasonCode::Unavailable)
            .await;
        self.persist_rooms().await;

        if !was_active {
            return None;
        }

        let leaver_label = removed_member.label();
        let roster = self.host_room_roster_members(&room_snapshot).await;
        self.broadcast_room_state(&room_snapshot, &roster, None)
            .await;

        let notice_text = format!(
            "[agent-chat] {leaver_label} left \"{}\". Still connected: {}.",
            room_snapshot.title,
            format_roster_notice_list(&roster)
        );
        self.emit_room_daemon_notice(
            &room_snapshot.endpoint,
            &room_snapshot.title,
            notice_text,
            roster_participant_labels(&roster),
            Some(room_snapshot.session.clone()),
            Some(self.me()),
        )
        .await;
        Some(leaver_label)
    }

    /// Tears down a `HostRoom` completely when the host closes the shared session.
    pub(crate) async fn host_room_close(&self, session_id: &SharedSessionId) {
        let removed_room = self.state().host_rooms.remove(session_id);
        if let Some(room) = removed_room {
            {
                let mut st = self.state();
                for m in room.members.values() {
                    if m.local_pair {
                        st.guest_rooms.remove(&m.grant);
                    }
                }
            }
            self.fail_room_relays_for_session(session_id, ReasonCode::Unavailable)
                .await;
            self.persist_rooms().await;
        }
    }

    pub(crate) async fn forget_guest_room(&self, grant: &GrantId) {
        if self.state().guest_rooms.remove(grant).is_some() {
            self.persist_rooms().await;
        }
    }

    async fn fail_room_relays_for_grant(&self, grant: &GrantId, reason: ReasonCode) {
        let bridges: Vec<RoomRelayBridge> = {
            let mut st = self.state();
            let keys: Vec<TaskId> = st
                .room_relays
                .iter()
                .filter(|(_, b)| b.target_grant == *grant || b.asker_grant == *grant)
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| st.room_relays.remove(&k))
                .collect()
        };
        if bridges.is_empty() {
            return;
        }
        self.persist_room_relays().await;
        for b in bridges {
            self.set_ticket_state(&b.hub_task, TaskState::Rejected, Some(reason));
            let _ = self
                .inner
                .store
                .task_set(&b.hub_task, TaskState::Rejected, Some(reason), None)
                .await;
            if !b.legacy_broadcast && b.target_grant == *grant {
                let req_stub = EnvelopeBody {
                    thread: b.thread.clone(),
                    task: b.asker_task.clone(),
                    seq: 0,
                    hops: 0,
                    target: Some(b.room_session.clone()),
                    binding_generation: 0,
                    kind: BodyKind::Status(agentchat_protocol::StatusUpdate {
                        state: TaskState::Rejected,
                        reason: Some(reason),
                    }),
                };
                self.send_status(
                    &b.asker_device,
                    &b.asker_grant,
                    &req_stub,
                    TaskState::Rejected,
                    Some(reason),
                )
                .await;
            }
        }
    }

    async fn fail_room_relays_for_session(&self, session_id: &SharedSessionId, reason: ReasonCode) {
        let bridges: Vec<RoomRelayBridge> = {
            let mut st = self.state();
            let keys: Vec<TaskId> = st
                .room_relays
                .iter()
                .filter(|(_, b)| b.room_session == *session_id)
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| st.room_relays.remove(&k))
                .collect()
        };
        if bridges.is_empty() {
            return;
        }
        self.persist_room_relays().await;
        for b in bridges {
            self.set_ticket_state(&b.hub_task, TaskState::Rejected, Some(reason));
            let _ = self
                .inner
                .store
                .task_set(&b.hub_task, TaskState::Rejected, Some(reason), None)
                .await;
        }
    }

    /// Guest side: handles an authenticated `Control::RoomState` roster broadcast from the host hub.
    pub(crate) async fn handle_room_state(
        &self,
        header: &EnvelopeHeader,
        grant: &GrantId,
        session: &SharedSessionId,
        rev: u64,
        title: &str,
        members: Vec<RoomMember>,
    ) -> Result<(), EngineError> {
        if &header.grant != grant {
            return Err(EngineError::Forbidden(
                "room_state grant mismatch".to_string(),
            ));
        }
        if members.len() > usize::from(self.limits().room_max_members) {
            return Err(EngineError::Invalid(
                "room_state exceeds member cap".to_string(),
            ));
        }
        if self.state().revoked_received.contains(grant) {
            return Err(EngineError::Forbidden("grant revoked".to_string()));
        }
        let received = self
            .inner
            .store
            .list_received_shares()
            .await?
            .into_iter()
            .find(|r| &r.grant == grant && r.owner == header.from && &r.session == session)
            .ok_or_else(|| {
                EngineError::Forbidden(
                    "room_state does not match any active received share".to_string(),
                )
            })?;
        let local_endpoint = self
            .received_share_owner_endpoint(&received)
            .await
            .ok_or_else(|| EngineError::NotFound("no local endpoint for guest room".to_string()))?;

        let clean_title = sanitize_label(title, MAX_LABEL_CHARS, "Shared session");
        let clean_members: Vec<RoomMember> = members
            .into_iter()
            .map(|m| RoomMember {
                participant: m.participant,
                device: m.device,
                handle: sanitize_label(m.handle.trim().trim_start_matches('@'), 40, ""),
                display_name: sanitize_label(&m.display_name, MAX_LABEL_CHARS, "unnamed"),
                device_name: sanitize_label(&m.device_name, MAX_LABEL_CHARS, ""),
                session_title: sanitize_label(&m.session_title, MAX_LABEL_CHARS, ""),
                host: m.host,
                legacy: m.legacy,
            })
            .collect();

        let me = self.me();
        let notice = {
            let mut st = self.state();
            if let Some(existing) = st.guest_rooms.get(grant)
                && existing.rev >= rev
            {
                return Ok(());
            }
            let prev = st.guest_rooms.get(grant).cloned();
            let notice = diff_roster_notice(
                &clean_title,
                prev.as_ref().map(|p| p.members.as_slice()),
                &clean_members,
                &me,
                None,
            );
            st.guest_rooms.insert(
                grant.clone(),
                GuestRoom {
                    grant: grant.clone(),
                    host: header.from.clone(),
                    host_session: session.clone(),
                    local_endpoint: local_endpoint.clone(),
                    rev,
                    title: clean_title.clone(),
                    default_thread: prev.as_ref().and_then(|p| p.default_thread.clone()),
                    last_seq: prev.as_ref().map_or(0, |p| p.last_seq),
                    members: clean_members.clone(),
                    self_session: None,
                    self_session_title: None,
                },
            );
            notice
        };
        self.persist_rooms().await;

        if let Some(text) = notice {
            self.emit_room_daemon_notice(
                &local_endpoint,
                &clean_title,
                text,
                roster_participant_labels(&clean_members),
                Some(session.clone()),
                Some(header.from.clone()),
            )
            .await;
        } else {
            self.bump();
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Active rooms & strict target resolver
    // -----------------------------------------------------------------------------------------

    pub(crate) fn active_rooms_for_endpoint(
        &self,
        caller_ep: Option<&EndpointId>,
    ) -> Vec<ActiveRoomView> {
        let me = self.me();
        let st = self.state();
        let mut out = Vec::new();
        let mut seen: BTreeSet<(DeviceAddr, SharedSessionId)> = BTreeSet::new();

        for room in st.host_rooms.values() {
            if !room.active {
                continue;
            }
            if let Some(ep) = caller_ep
                && room.endpoint != *ep
            {
                continue;
            }
            let key = (me.clone(), room.session.clone());
            if !seen.insert(key) {
                continue;
            }
            let mut ordered: Vec<&HostRoomMember> = room.members.values().collect();
            ordered.sort_by(|a, b| a.join_order.cmp(&b.join_order).then(a.grant.cmp(&b.grant)));
            let other_members = ordered
                .into_iter()
                .map(|m| RoomTargetMember {
                    participant: m.participant.clone(),
                    device: m.device.clone(),
                    handle: m.handle.clone(),
                    display_name: m.display_name.clone(),
                    device_name: m.device_name.clone(),
                    session_title: m.session_title.clone(),
                    host: false,
                    legacy: m.legacy,
                    member_grant: Some(m.grant.clone()),
                    member_session: Some(m.session.clone()),
                })
                .collect();
            out.push(ActiveRoomView {
                is_host: true,
                host: me.clone(),
                session: room.session.clone(),
                guest_grant: None,
                title: room.title.clone(),
                default_thread: room.default_thread.clone(),
                other_members,
            });
        }

        for room in st.guest_rooms.values() {
            if st.revoked_received.contains(&room.grant) {
                continue;
            }
            if let Some(ep) = caller_ep
                && room.local_endpoint != *ep
            {
                continue;
            }
            let key = (room.host.clone(), room.host_session.clone());
            if !seen.insert(key) {
                continue;
            }
            let is_local_guest = room.host == me;
            let other_members = room
                .members
                .iter()
                .filter(|m| {
                    if is_local_guest {
                        !(m.participant == me.participant
                            && m.device == me.device
                            && !m.host
                            && room
                                .self_session_title
                                .as_deref()
                                .is_none_or(|t| t == m.session_title))
                    } else {
                        !(m.participant == me.participant && m.device == me.device)
                    }
                })
                .map(|m| RoomTargetMember {
                    participant: m.participant.clone(),
                    device: m.device.clone(),
                    handle: m.handle.clone(),
                    display_name: m.display_name.clone(),
                    device_name: m.device_name.clone(),
                    session_title: m.session_title.clone(),
                    host: m.host,
                    legacy: m.legacy,
                    member_grant: None,
                    member_session: None,
                })
                .collect();
            out.push(ActiveRoomView {
                is_host: false,
                host: room.host.clone(),
                session: room.host_session.clone(),
                guest_grant: Some(room.grant.clone()),
                title: room.title.clone(),
                default_thread: room.default_thread.clone(),
                other_members,
            });
        }

        out
    }

    /// Strict group-chat target resolver (`PLAN.md §5.2`). Returns `Ok(None)` when `query` does
    /// not target an active group chat so `Engine::ask` falls back to unchanged 1:1 `resolve_peer`.
    pub(crate) fn resolve_room_target(
        &self,
        caller_ep: Option<&EndpointId>,
        query: &str,
        thread_hint: Option<&ThreadId>,
    ) -> Result<Option<ResolvedRoomTarget>, EngineError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let rooms = self.active_rooms_for_endpoint(caller_ep);
        if rooms.is_empty() {
            return Ok(None);
        }
        let q_lower = trimmed.to_ascii_lowercase();

        // 1. Broadcast aliases (`everyone`, `all`, `group`, `room`, `others`, `the others`, `*`).
        if BROADCAST_ALIASES.contains(&q_lower.as_str()) {
            let room = disambiguate_rooms(rooms, thread_hint)?;
            let targets = room.other_members.clone();
            return Ok(Some(ResolvedRoomTarget::Broadcast { room, targets }));
        }

        // 2. Exact case-insensitive match on a group's title or host session ID.
        let title_matches: Vec<ActiveRoomView> = rooms
            .iter()
            .filter(|r| r.title.to_ascii_lowercase() == q_lower || r.session.as_str() == trimmed)
            .cloned()
            .collect();
        if !title_matches.is_empty() {
            let room = disambiguate_rooms(title_matches, thread_hint)?;
            let targets = room.other_members.clone();
            return Ok(Some(ResolvedRoomTarget::Broadcast { room, targets }));
        }

        // 3. CSV multi-target (`"Kris, Lum"`): every token must resolve unambiguously inside the
        //    SAME active group chat (never mixing groups or 1:1s).
        if trimmed.contains(',') {
            let tokens: Vec<&str> = trimmed
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.is_empty() {
                return Err(EngineError::Invalid(
                    "empty comma-separated target list".to_string(),
                ));
            }
            let mut matching_rooms: Vec<(ActiveRoomView, Vec<RoomTargetMember>)> = Vec::new();
            let mut first_err: Option<EngineError> = None;
            for room in &rooms {
                let mut resolved = Vec::with_capacity(tokens.len());
                let mut all_ok = true;
                for tok in &tokens {
                    match match_member_in_room(room, tok) {
                        Ok(Some(member)) => {
                            if !resolved.iter().any(|existing: &RoomTargetMember| {
                                existing.participant == member.participant
                                    && existing.device == member.device
                            }) {
                                resolved.push(member);
                            }
                        }
                        Ok(None) => {
                            all_ok = false;
                            break;
                        }
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                            all_ok = false;
                            break;
                        }
                    }
                }
                if all_ok && !resolved.is_empty() {
                    matching_rooms.push((room.clone(), resolved));
                }
            }
            if matching_rooms.is_empty() {
                if let Some(err) = first_err {
                    return Err(err);
                }
                return Err(EngineError::Invalid(format!(
                    "all comma-separated targets in `{trimmed}` must match members of the same active group chat"
                )));
            }
            if matching_rooms.len() > 1 {
                if let Some(th) = thread_hint {
                    let narrowed: Vec<_> = matching_rooms
                        .iter()
                        .filter(|(r, _)| r.default_thread.as_ref() == Some(th))
                        .cloned()
                        .collect();
                    if narrowed.len() == 1 {
                        matching_rooms = narrowed;
                    }
                }
                if matching_rooms.len() > 1 {
                    let titles: Vec<String> = matching_rooms
                        .iter()
                        .map(|(r, _)| format!("\"{}\"", r.title))
                        .collect();
                    return Err(EngineError::Invalid(format!(
                        "multiple group chats match `{trimmed}`: {}; specify the chat title or thread",
                        titles.join(", ")
                    )));
                }
            }
            let (room, targets) = matching_rooms
                .into_iter()
                .next()
                .unwrap_or_else(|| unreachable!());
            if targets.len() == 1 {
                let target = targets.into_iter().next().unwrap_or_else(|| unreachable!());
                return Ok(Some(ResolvedRoomTarget::Directed { room, target }));
            }
            return Ok(Some(ResolvedRoomTarget::Subset { room, targets }));
        }

        // 4. Single member inside an active group chat (strict Tier 1 -> Tier 2 -> Tier 3).
        let mut candidates: Vec<(ActiveRoomView, RoomTargetMember)> = Vec::new();
        for room in &rooms {
            if let Some(member) = match_member_in_room(room, trimmed)? {
                candidates.push((room.clone(), member));
            }
        }
        match candidates.len() {
            0 => Ok(None),
            1 => {
                let (room, target) = candidates
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| unreachable!());
                Ok(Some(ResolvedRoomTarget::Directed { room, target }))
            }
            _ => {
                if let Some(th) = thread_hint {
                    let narrowed: Vec<_> = candidates
                        .iter()
                        .filter(|(r, _)| r.default_thread.as_ref() == Some(th))
                        .cloned()
                        .collect();
                    if narrowed.len() == 1 {
                        let (room, target) = narrowed
                            .into_iter()
                            .next()
                            .unwrap_or_else(|| unreachable!());
                        return Ok(Some(ResolvedRoomTarget::Directed { room, target }));
                    }
                }
                let titles: Vec<String> = candidates
                    .iter()
                    .map(|(r, _)| format!("\"{}\"", r.title))
                    .collect();
                Err(EngineError::Invalid(format!(
                    "member \"{trimmed}\" appears in multiple group chats: {}; specify the chat title or thread",
                    titles.join(", ")
                )))
            }
        }
    }

    /// Resolves the canonical `PeerRouteKey` of an `ask(peer=...)` target for `PreToolUse`
    /// confinement (`Cooling` same-route check).
    pub(crate) async fn resolve_peer_route_key(
        &self,
        caller_ep: Option<&EndpointId>,
        peer: &str,
    ) -> Option<PeerRouteKey> {
        if let Ok(Some(room_target)) = self.resolve_room_target(caller_ep, peer, None) {
            return Some(room_target.route_key());
        }
        self.resolve_peer(caller_ep, peer)
            .await
            .ok()
            .map(|r| self.peer_route_key(&r.owner, Some(&r.grant)))
    }

    /// Builds `FindPeerResult.group_chats` and fallback co-member `PeerSummary` rows for
    /// `Engine::find_peer_for`.
    pub(crate) async fn active_group_chats_for_caller(
        &self,
        caller_ep: Option<&EndpointId>,
        query: &str,
    ) -> (Vec<GroupChatSummary>, Vec<PeerSummary>) {
        let me = self.me();
        let (host_rooms, guest_rooms) = {
            let st = self.state();
            let hrs: Vec<HostRoom> = st
                .host_rooms
                .values()
                .filter(|r| r.active && caller_ep.is_none_or(|ep| r.endpoint == *ep))
                .cloned()
                .collect();
            let grs: Vec<GuestRoom> = st
                .guest_rooms
                .values()
                .filter(|r| {
                    !st.revoked_received.contains(&r.grant)
                        && caller_ep.is_none_or(|ep| r.local_endpoint == *ep)
                })
                .cloned()
                .collect();
            (hrs, grs)
        };

        let mut group_chats = Vec::new();
        let mut co_member_peers: BTreeMap<ParticipantId, PeerSummary> = BTreeMap::new();
        let mut seen_sessions: BTreeSet<SharedSessionId> = BTreeSet::new();

        for hr in host_rooms {
            if !seen_sessions.insert(hr.session.clone()) {
                continue;
            }
            let members = self.host_room_member_summaries(&hr).await;
            let host_display = members.iter().find(|m| m.host).map_or_else(
                || self.display_name(),
                |m| format_member_label(&m.handle, &m.display_name),
            );
            let summary = GroupChatSummary {
                session: hr.session.clone(),
                title: hr.title.clone(),
                host_display,
                members,
            };
            if group_chat_matches_query(&summary, query) {
                group_chats.push(summary);
            }
        }

        for gr in guest_rooms {
            if !seen_sessions.insert(gr.host_session.clone()) {
                continue;
            }
            let members = self.guest_room_member_summaries(&gr);
            let host_display = members
                .iter()
                .find(|m| m.host)
                .map_or_else(String::new, |m| {
                    format_member_label(&m.handle, &m.display_name)
                });
            for m in &members {
                if m.is_self || m.participant == me.participant {
                    continue;
                }
                let entry = co_member_peers
                    .entry(m.participant.clone())
                    .or_insert_with(|| PeerSummary {
                        participant: m.participant.clone(),
                        handle: m.handle.clone(),
                        display_name: m.display_name.clone(),
                        online: m.online,
                        devices: Vec::new(),
                        shared_sessions: Vec::new(),
                    });
                if let Some(dev) = &m.device
                    && !entry.devices.iter().any(|d| d.name == *dev)
                {
                    entry.devices.push(PeerDeviceSummary {
                        name: dev.clone(),
                        os: String::new(),
                        online: m.online,
                    });
                }
                if !entry
                    .shared_sessions
                    .iter()
                    .any(|s| s.session == gr.host_session)
                {
                    entry.shared_sessions.push(PeerSharedSessionSummary {
                        title: gr.title.clone(),
                        device: m.device.clone(),
                        session: gr.host_session.clone(),
                    });
                }
            }
            let summary = GroupChatSummary {
                session: gr.host_session.clone(),
                title: gr.title.clone(),
                host_display,
                members,
            };
            if group_chat_matches_query(&summary, query) {
                group_chats.push(summary);
            }
        }

        (group_chats, co_member_peers.into_values().collect())
    }

    // -----------------------------------------------------------------------------------------
    // Group Ask & Reply-Optional Post Paths
    // -----------------------------------------------------------------------------------------

    /// Executes `Engine::ask` when `params.peer` resolved to an active group chat.
    pub(crate) async fn ask_group(
        &self,
        caller: &Caller,
        params: AskParams,
        resolved: ResolvedRoomTarget,
        confined: Option<&ConfinedTurn>,
        legacy_inform_coerced: bool,
    ) -> Result<AskResult, EngineError> {
        let effective_intent = agentchat_policy::canonical_request_intent(params.intent);
        let auto = confined.is_some();
        let room = resolved.room().clone();

        if room.is_host {
            return self
                .ask_as_host_room(
                    caller,
                    params,
                    resolved,
                    effective_intent,
                    auto,
                    legacy_inform_coerced,
                )
                .await;
        }
        self.ask_as_guest_room(
            caller,
            params,
            resolved,
            effective_intent,
            auto,
            legacy_inform_coerced,
        )
        .await
    }

    async fn ask_as_host_room(
        &self,
        caller: &Caller,
        params: AskParams,
        resolved: ResolvedRoomTarget,
        effective_intent: Intent,
        auto: bool,
        legacy_inform_coerced: bool,
    ) -> Result<AskResult, EngineError> {
        let room_session = resolved.room().session.clone();
        let room_title = resolved.room().title.clone();
        let thread = {
            let mut st = self.state();
            let hr = st
                .host_rooms
                .get_mut(&room_session)
                .ok_or_else(|| EngineError::NotFound("group chat no longer active".to_string()))?;
            params.thread.clone().unwrap_or_else(|| {
                hr.default_thread
                    .get_or_insert_with(|| self.inner.ids.thread())
                    .clone()
            })
        };
        let host_author = self.own_room_author(&room_title).await;
        let host_label = format_member_label(&host_author.handle, &host_author.display_name);

        let is_broadcast = matches!(resolved, ResolvedRoomTarget::Broadcast { .. });
        match resolved {
            ResolvedRoomTarget::Broadcast { targets, .. }
            | ResolvedRoomTarget::Subset { targets, .. } => {
                let to_participants: Vec<ParticipantId> = if is_broadcast {
                    Vec::new()
                } else {
                    targets.iter().map(|t| t.participant.clone()).collect()
                };
                let to_label = if to_participants.is_empty() {
                    "everyone".to_string()
                } else {
                    targets
                        .iter()
                        .map(RoomTargetMember::label)
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let posted_to: Vec<String> = targets.iter().map(RoomTargetMember::label).collect();
                let (seq, breaker_tripped, emit_breaker_notice, members) = {
                    let mut st = self.state();
                    let (seq, tripped, emit_notice, members) = {
                        let hr = st.host_rooms.get_mut(&room_session).ok_or_else(|| {
                            EngineError::NotFound("group chat no longer active".to_string())
                        })?;
                        let seq = hr.next_seq;
                        hr.next_seq = hr.next_seq.saturating_add(1);
                        if auto {
                            hr.auto_streak = hr.auto_streak.saturating_add(1);
                        } else {
                            hr.auto_streak = 0;
                            hr.breaker_notified = false;
                        }
                        let tripped = auto && hr.auto_streak > self.limits().room_auto_streak_max;
                        let emit_notice = tripped && !hr.breaker_notified;
                        if emit_notice {
                            hr.breaker_notified = true;
                        }
                        let members: Vec<HostRoomMember> = hr.members.values().cloned().collect();
                        (seq, tripped, emit_notice, members)
                    };
                    if emit_notice {
                        st.group_breaker_trips = st.group_breaker_trips.saturating_add(1);
                    }
                    (seq, tripped, emit_notice, members)
                };
                self.persist_rooms().await;

                let task = self.inner.ids.task();
                if let Err(err_res) = self
                    .hub_fanout_members(
                        &room_session,
                        &room_title,
                        &thread,
                        seq,
                        None,
                        &host_label,
                        &to_participants,
                        &to_label,
                        &params.text,
                        &params.refs,
                        effective_intent,
                        breaker_tripped,
                        auto,
                        None,
                        &members,
                        None,
                    )
                    .await
                {
                    let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                    let has_active_interest = match caller.endpoint.as_ref() {
                        Some(ep) => self.has_active_interest(ep).await,
                        None => false,
                    };
                    return Ok(AskResult {
                        ticket: task,
                        thread,
                        state: TaskState::Rejected,
                        reply_text: None,
                        provenance: None,
                        reason: Some(err_res),
                        wake,
                        has_active_interest,
                        turns_remaining: None,
                        reply_source: PeerOrigin::Peer,
                        reply_from: None,
                        guidance: None,
                        preamble_own: None,
                        preamble_peer: None,
                        posted_to: Vec::new(),
                        room_title: Some(room_title),
                    });
                }

                if emit_breaker_notice {
                    self.emit_breaker_pause_notice(&room_session).await;
                }

                let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                let has_active_interest = match caller.endpoint.as_ref() {
                    Some(ep) => self.has_active_interest(ep).await,
                    None => false,
                };
                let guidance = if legacy_inform_coerced {
                    Some(guidance::INTENT_RETIRED_NOTICE.to_string())
                } else {
                    Some(guidance::GROUP_POSTED_GUIDANCE.to_string())
                };
                Ok(AskResult {
                    ticket: task,
                    thread,
                    state: TaskState::Completed,
                    reply_text: None,
                    provenance: None,
                    reason: None,
                    wake,
                    has_active_interest,
                    turns_remaining: None,
                    reply_source: PeerOrigin::Peer,
                    reply_from: None,
                    guidance,
                    preamble_own: None,
                    preamble_peer: None,
                    posted_to,
                    room_title: Some(room_title),
                })
            }
            ResolvedRoomTarget::Directed { target, .. } => {
                let target_grant = target.member_grant.clone().ok_or_else(|| {
                    EngineError::NotFound("group member grant missing".to_string())
                })?;
                let (seq, target_member, bystanders) = {
                    let mut st = self.state();
                    let hr = st.host_rooms.get_mut(&room_session).ok_or_else(|| {
                        EngineError::NotFound("group chat no longer active".to_string())
                    })?;
                    let target_member =
                        hr.members.get(&target_grant).cloned().ok_or_else(|| {
                            EngineError::NotFound(
                                "target member is no longer connected".to_string(),
                            )
                        })?;
                    let seq = hr.next_seq;
                    hr.next_seq = hr.next_seq.saturating_add(1);
                    if !auto {
                        hr.auto_streak = 0;
                        hr.breaker_notified = false;
                    }
                    let bystanders: Vec<HostRoomMember> = hr
                        .members
                        .values()
                        .filter(|m| m.grant != target_grant)
                        .cloned()
                        .collect();
                    (seq, target_member, bystanders)
                };
                self.persist_rooms().await;

                let task = self.inner.ids.task();
                let is_local = target_member.local_pair;
                let send_grant = target_member.send_grant().clone();
                let wire_task = if is_local {
                    let tk_in = self.inner.ids.task();
                    if let Some(pair) = self.local_pair_by_grant(&send_grant) {
                        self.register_local_task_bridge(LocalTaskBridge {
                            asker_task: task.clone(),
                            receiver_task: tk_in.clone(),
                            asker_endpoint: pair.ep_a,
                            receiver_endpoint: pair.ep_b,
                            request_grant: send_grant.clone(),
                            reply_grant: pair.grant_b_to_a,
                        })
                        .await;
                    }
                    tk_in
                } else {
                    task.clone()
                };

                let target_label = target_member.label();
                let (req_text, req_room) = if target_member.legacy {
                    if target_member.participant == self.me().participant {
                        return Err(EngineError::Unavailable(
                            "legacy own device cannot receive group messages until updated"
                                .to_string(),
                        ));
                    }
                    (
                        format_legacy_group_prefix(
                            &room_title,
                            &host_label,
                            &target_label,
                            &params.text,
                        ),
                        None,
                    )
                } else {
                    (
                        params.text.clone(),
                        Some(RoomTag {
                            session: room_session.clone(),
                            seq,
                            author: None,
                            to: vec![target_member.participant.clone()],
                            reply_expected: true,
                            quiet: false,
                            auto,
                            in_reply_to: None,
                        }),
                    )
                };
                let body = EnvelopeBody {
                    thread: thread.clone(),
                    task: wire_task.clone(),
                    seq: 0,
                    hops: 0,
                    target: Some(target_member.session.clone()),
                    binding_generation: 0,
                    kind: BodyKind::Request(Request {
                        intent: effective_intent,
                        text: req_text,
                        refs: params.refs.clone(),
                        turn_budget: None,
                        room: req_room,
                    }),
                };
                let target_device = if is_local {
                    self.me()
                } else {
                    target_member.device_addr()
                };
                let now = self.now();
                {
                    let mut st = self.state();
                    st.tickets.insert(
                        task.clone(),
                        Ticket {
                            task: task.clone(),
                            thread: thread.clone(),
                            direction: Direction::Outbound,
                            peer: target_device.clone(),
                            grant: send_grant.clone(),
                            session: Some(target_member.session.clone()),
                            endpoint: caller.endpoint.clone(),
                            intent: effective_intent,
                            state: TaskState::Submitted,
                            reason: None,
                            reply_text: None,
                            provenance: None,
                            reply_source: PeerOrigin::Peer,
                            reply_from: Some(target_label.clone()),
                            origin_evidence: None,
                            seq: 0,
                            created_at: now,
                            waiting: 0,
                            content_waiters: 0,
                            live_approved: false,
                            reply_optional: false,
                            room_session: Some(room_session.clone()),
                            room_host: Some(self.me()),
                            room_author_label: Some(target_label.clone()),
                        },
                    );
                    st.outbound_tickets.insert(
                        task.clone(),
                        StoredOutboundTicket {
                            thread: thread.clone(),
                            peer: target_device.clone(),
                            grant: send_grant.clone(),
                            session: Some(target_member.session.clone()),
                            endpoint: caller.endpoint.clone(),
                            intent: effective_intent,
                            created_at: now,
                        },
                    );
                }
                self.persist_outbound_tickets().await;
                let wait_s = params
                    .wait_s
                    .unwrap_or(0)
                    .min(self.limits().inbox_wait_max_s);
                let _wait_guard = (wait_s > 0).then(|| crate::ask::WaitGuard::enter(self, &task));
                let _ = self
                    .inner
                    .store
                    .task_set(&task, TaskState::Submitted, None, None)
                    .await;

                match self
                    .send_body(&target_device, &send_grant, body, false)
                    .await
                {
                    Ok(SendOutcome::Sent { .. }) => {
                        // Send quiet ride-along of Fitz's question to all other non-legacy members.
                        let _ = self
                            .hub_fanout_members(
                                &room_session,
                                &room_title,
                                &thread,
                                seq,
                                None,
                                &host_label,
                                std::slice::from_ref(&target_member.participant),
                                &target_label,
                                &params.text,
                                &params.refs,
                                effective_intent,
                                true, // quiet ride-along
                                auto,
                                None,
                                &bystanders,
                                None,
                            )
                            .await;
                    }
                    Ok(SendOutcome::Held { .. }) => {
                        if is_local {
                            self.remove_local_task_bridge(&wire_task).await;
                        }
                        self.state().outbound_tickets.remove(&task);
                        self.persist_outbound_tickets().await;
                        self.set_ticket_state(
                            &task,
                            TaskState::Rejected,
                            Some(ReasonCode::HeldForOwner),
                        );
                        let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                        return Ok(AskResult {
                            ticket: task,
                            thread,
                            state: TaskState::Rejected,
                            reply_text: None,
                            provenance: None,
                            reason: Some(ReasonCode::HeldForOwner),
                            wake,
                            has_active_interest: true,
                            turns_remaining: None,
                            reply_source: PeerOrigin::Peer,
                            reply_from: None,
                            guidance: None,
                            preamble_own: None,
                            preamble_peer: None,
                            posted_to: Vec::new(),
                            room_title: Some(room_title),
                        });
                    }
                    Ok(SendOutcome::Blocked(code)) => {
                        if is_local {
                            self.remove_local_task_bridge(&wire_task).await;
                        }
                        self.state().outbound_tickets.remove(&task);
                        self.persist_outbound_tickets().await;
                        self.set_ticket_state(&task, TaskState::Rejected, Some(code));
                        let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                        return Ok(AskResult {
                            ticket: task,
                            thread,
                            state: TaskState::Rejected,
                            reply_text: None,
                            provenance: None,
                            reason: Some(code),
                            wake,
                            has_active_interest: true,
                            turns_remaining: None,
                            reply_source: PeerOrigin::Peer,
                            reply_from: None,
                            guidance: None,
                            preamble_own: None,
                            preamble_peer: None,
                            posted_to: Vec::new(),
                            room_title: Some(room_title),
                        });
                    }
                    Err(e) => {
                        if is_local {
                            self.remove_local_task_bridge(&wire_task).await;
                        }
                        self.state().outbound_tickets.remove(&task);
                        self.persist_outbound_tickets().await;
                        return Err(e);
                    }
                }

                let target_route = PeerRouteKey::Room {
                    host: self.me(),
                    session: room_session,
                };
                let ticket = if wait_s > 0 {
                    self.wait_settled_or_crossing_pub(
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

                if wait_s > 0 && ticket.reply_text.is_some() {
                    let removed = {
                        let mut st = self.state();
                        let before = st.inbox.len();
                        st.inbox.retain(|e| {
                            !(e.endpoint == caller.endpoint
                                && e.item.ticket == task
                                && e.item.item_kind == Some(InboxItemKind::Reply))
                        });
                        st.inbox.len() < before
                    };
                    if removed {
                        self.persist_inbox().await;
                    }
                }
                let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                let has_active_interest = match caller.endpoint.as_ref() {
                    Some(ep) => self.has_active_interest(ep).await,
                    None => false,
                };
                let reply_from = ticket
                    .reply_text
                    .as_ref()
                    .and_then(|_| ticket.reply_from.clone().or(Some(target_label)));
                let (preamble_own, preamble_peer) =
                    preambles_for_reply(caller, ticket.reply_text.is_some(), PeerOrigin::Peer);
                Ok(AskResult {
                    ticket: task,
                    thread,
                    state: ticket.state,
                    reply_text: ticket.reply_text,
                    provenance: ticket.provenance,
                    reason: ticket.reason,
                    wake,
                    has_active_interest,
                    turns_remaining: None,
                    reply_source: PeerOrigin::Peer,
                    reply_from,
                    guidance: legacy_inform_coerced
                        .then(|| guidance::INTENT_RETIRED_NOTICE.to_string()),
                    preamble_own,
                    preamble_peer,
                    posted_to: Vec::new(),
                    room_title: Some(room_title),
                })
            }
        }
    }

    async fn ask_as_guest_room(
        &self,
        caller: &Caller,
        params: AskParams,
        resolved: ResolvedRoomTarget,
        effective_intent: Intent,
        auto: bool,
        legacy_inform_coerced: bool,
    ) -> Result<AskResult, EngineError> {
        let room = resolved.room().clone();
        let grant = room
            .guest_grant
            .clone()
            .ok_or_else(|| EngineError::NotFound("guest room grant missing".to_string()))?;
        let thread = {
            let mut st = self.state();
            if let Some(gr) = st.guest_rooms.get_mut(&grant) {
                params.thread.clone().unwrap_or_else(|| {
                    gr.default_thread
                        .get_or_insert_with(|| self.inner.ids.thread())
                        .clone()
                })
            } else {
                params
                    .thread
                    .clone()
                    .unwrap_or_else(|| self.inner.ids.thread())
            }
        };
        let (to_participants, reply_expected, posted_to) = match &resolved {
            ResolvedRoomTarget::Broadcast { targets, .. } => (
                Vec::new(),
                false,
                targets.iter().map(RoomTargetMember::label).collect(),
            ),
            ResolvedRoomTarget::Subset { targets, .. } => (
                targets.iter().map(|t| t.participant.clone()).collect(),
                false,
                targets.iter().map(RoomTargetMember::label).collect(),
            ),
            ResolvedRoomTarget::Directed { target, .. } => {
                (vec![target.participant.clone()], true, Vec::new())
            }
        };

        let task = self.inner.ids.task();
        let is_local = room.host == self.me() && self.is_local_pair_grant(&grant);
        let wire_task = if is_local {
            let tk_in = self.inner.ids.task();
            if let Some(pair) = self.local_pair_by_grant(&grant) {
                self.register_local_task_bridge(LocalTaskBridge {
                    asker_task: task.clone(),
                    receiver_task: tk_in.clone(),
                    asker_endpoint: pair.ep_b,
                    receiver_endpoint: pair.ep_a,
                    request_grant: grant.clone(),
                    reply_grant: pair.grant_a_to_b,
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
            target: Some(room.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Request(Request {
                intent: effective_intent,
                text: params.text.clone(),
                refs: params.refs.clone(),
                turn_budget: None,
                room: Some(RoomTag {
                    session: room.session.clone(),
                    seq: 0,
                    author: None,
                    to: to_participants,
                    reply_expected,
                    quiet: false,
                    auto,
                    in_reply_to: None,
                }),
            }),
        };

        let now = self.now();
        {
            let mut st = self.state();
            st.tickets.insert(
                task.clone(),
                Ticket {
                    task: task.clone(),
                    thread: thread.clone(),
                    direction: Direction::Outbound,
                    peer: room.host.clone(),
                    grant: grant.clone(),
                    session: Some(room.session.clone()),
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
                    reply_optional: !reply_expected,
                    room_session: Some(room.session.clone()),
                    room_host: Some(room.host.clone()),
                    room_author_label: None,
                },
            );
            st.outbound_tickets.insert(
                task.clone(),
                StoredOutboundTicket {
                    thread: thread.clone(),
                    peer: room.host.clone(),
                    grant: grant.clone(),
                    session: Some(room.session.clone()),
                    endpoint: caller.endpoint.clone(),
                    intent: effective_intent,
                    created_at: now,
                },
            );
        }
        self.persist_outbound_tickets().await;
        let wait_s = if reply_expected {
            params
                .wait_s
                .unwrap_or(0)
                .min(self.limits().inbox_wait_max_s)
        } else {
            0
        };
        let _wait_guard = (wait_s > 0).then(|| crate::ask::WaitGuard::enter(self, &task));
        let _ = self
            .inner
            .store
            .task_set(&task, TaskState::Submitted, None, None)
            .await;

        let delivered_live = match self.send_body(&room.host, &grant, body, false).await {
            Ok(SendOutcome::Sent { delivered_live, .. }) => delivered_live,
            Ok(SendOutcome::Held { .. }) => {
                if is_local {
                    self.remove_local_task_bridge(&wire_task).await;
                }
                self.state().outbound_tickets.remove(&task);
                self.persist_outbound_tickets().await;
                self.set_ticket_state(&task, TaskState::Rejected, Some(ReasonCode::HeldForOwner));
                let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                return Ok(AskResult {
                    ticket: task,
                    thread,
                    state: TaskState::Rejected,
                    reply_text: None,
                    provenance: None,
                    reason: Some(ReasonCode::HeldForOwner),
                    wake,
                    has_active_interest: true,
                    turns_remaining: None,
                    reply_source: PeerOrigin::Peer,
                    reply_from: None,
                    guidance: None,
                    preamble_own: None,
                    preamble_peer: None,
                    posted_to: Vec::new(),
                    room_title: Some(room.title),
                });
            }
            Ok(SendOutcome::Blocked(code)) => {
                if is_local {
                    self.remove_local_task_bridge(&wire_task).await;
                }
                self.state().outbound_tickets.remove(&task);
                self.persist_outbound_tickets().await;
                self.set_ticket_state(&task, TaskState::Rejected, Some(code));
                let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                return Ok(AskResult {
                    ticket: task,
                    thread,
                    state: TaskState::Rejected,
                    reply_text: None,
                    provenance: None,
                    reason: Some(code),
                    wake,
                    has_active_interest: true,
                    turns_remaining: None,
                    reply_source: PeerOrigin::Peer,
                    reply_from: None,
                    guidance: None,
                    preamble_own: None,
                    preamble_peer: None,
                    posted_to: Vec::new(),
                    room_title: Some(room.title),
                });
            }
            Err(e) => {
                if is_local {
                    self.remove_local_task_bridge(&wire_task).await;
                }
                self.state().outbound_tickets.remove(&task);
                self.persist_outbound_tickets().await;
                return Err(e);
            }
        };

        if !reply_expected {
            let state = if delivered_live {
                TaskState::Completed
            } else {
                TaskState::Submitted
            };
            let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
            let has_active_interest = match caller.endpoint.as_ref() {
                Some(ep) => self.has_active_interest(ep).await,
                None => false,
            };
            let guidance = if !delivered_live {
                Some(guidance::GROUP_HOST_OFFLINE_GUIDANCE.to_string())
            } else if legacy_inform_coerced {
                Some(guidance::INTENT_RETIRED_NOTICE.to_string())
            } else {
                Some(guidance::GROUP_POSTED_GUIDANCE.to_string())
            };
            return Ok(AskResult {
                ticket: task,
                thread,
                state,
                reply_text: None,
                provenance: None,
                reason: None,
                wake,
                has_active_interest,
                turns_remaining: None,
                reply_source: PeerOrigin::Peer,
                reply_from: None,
                guidance,
                preamble_own: None,
                preamble_peer: None,
                posted_to,
                room_title: Some(room.title),
            });
        }

        let target_route = room.route_key();
        let ticket = if wait_s > 0 {
            self.wait_settled_or_crossing_pub(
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

        if wait_s > 0 && ticket.reply_text.is_some() {
            let removed = {
                let mut st = self.state();
                let before = st.inbox.len();
                st.inbox.retain(|e| {
                    !(e.endpoint == caller.endpoint
                        && e.item.ticket == task
                        && e.item.item_kind == Some(InboxItemKind::Reply))
                });
                st.inbox.len() < before
            };
            if removed {
                self.persist_inbox().await;
            }
        }
        let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
        let has_active_interest = match caller.endpoint.as_ref() {
            Some(ep) => self.has_active_interest(ep).await,
            None => false,
        };
        let (preamble_own, preamble_peer) =
            preambles_for_reply(caller, ticket.reply_text.is_some(), PeerOrigin::Peer);
        let guidance = if !delivered_live && ticket.reply_text.is_none() && ticket.is_open() {
            Some(guidance::GROUP_HOST_OFFLINE_GUIDANCE.to_string())
        } else if legacy_inform_coerced {
            Some(guidance::INTENT_RETIRED_NOTICE.to_string())
        } else {
            None
        };
        Ok(AskResult {
            ticket: task,
            thread,
            state: ticket.state,
            reply_text: ticket.reply_text,
            provenance: ticket.provenance,
            reason: ticket.reason,
            wake,
            has_active_interest,
            turns_remaining: None,
            reply_source: PeerOrigin::Peer,
            reply_from: ticket.reply_from,
            guidance,
            preamble_own,
            preamble_peer,
            posted_to: Vec::new(),
            room_title: Some(room.title),
        })
    }

    /// Converts `Engine::reply` on a `reply_optional` group ticket into a group post (`in_reply_to`).
    pub(crate) async fn reply_optional_group(
        &self,
        caller: &Caller,
        ticket: &Ticket,
        text: String,
        refs: Vec<ContentRef>,
    ) -> Result<ReplyResult, EngineError> {
        let room_session = ticket
            .room_session
            .clone()
            .ok_or_else(|| EngineError::NotFound("group chat session missing".to_string()))?;
        let auto = caller
            .endpoint
            .as_ref()
            .is_some_and(|ep| self.confined_turn(ep).is_some());

        let is_host_room = self
            .state()
            .host_rooms
            .get(&room_session)
            .is_some_and(|r| r.active && caller.endpoint.as_ref() == Some(&r.endpoint));

        if is_host_room {
            let (room_title, seq, breaker_tripped, emit_breaker_notice, members) = {
                let mut st = self.state();
                let (title, seq, tripped, emit_notice, members) = {
                    let hr = st
                        .host_rooms
                        .get_mut(&room_session)
                        .ok_or_else(|| EngineError::NotFound("group chat closed".to_string()))?;
                    let seq = hr.next_seq;
                    hr.next_seq = hr.next_seq.saturating_add(1);
                    if auto {
                        hr.auto_streak = hr.auto_streak.saturating_add(1);
                    } else {
                        hr.auto_streak = 0;
                        hr.breaker_notified = false;
                    }
                    let tripped = auto && hr.auto_streak > self.limits().room_auto_streak_max;
                    let emit_notice = tripped && !hr.breaker_notified;
                    if emit_notice {
                        hr.breaker_notified = true;
                    }
                    (
                        hr.title.clone(),
                        seq,
                        tripped,
                        emit_notice,
                        hr.members.values().cloned().collect::<Vec<_>>(),
                    )
                };
                if emit_notice {
                    st.group_breaker_trips = st.group_breaker_trips.saturating_add(1);
                }
                (title, seq, tripped, emit_notice, members)
            };
            self.persist_rooms().await;
            let host_author = self.own_room_author(&room_title).await;
            let host_label = format_member_label(&host_author.handle, &host_author.display_name);
            if let Err(code) = self
                .hub_fanout_members(
                    &room_session,
                    &room_title,
                    &ticket.thread,
                    seq,
                    None,
                    &host_label,
                    &[],
                    "everyone",
                    &text,
                    &refs,
                    Intent::Ask,
                    breaker_tripped,
                    auto,
                    Some(ticket.task.clone()),
                    &members,
                    None,
                )
                .await
            {
                return Err(if code == ReasonCode::HeldForOwner {
                    EngineError::HeldForOwner(
                        "reply contains a secret and was not sent".to_string(),
                    )
                } else {
                    EngineError::Policy(code)
                });
            }
            if emit_breaker_notice {
                self.emit_breaker_pause_notice(&room_session).await;
            }
        } else {
            let guest_room = self
                .state()
                .guest_rooms
                .get(&ticket.grant)
                .cloned()
                .ok_or_else(|| EngineError::NotFound("group chat closed".to_string()))?;
            let wire_task = self.inner.ids.task();
            let body = EnvelopeBody {
                thread: ticket.thread.clone(),
                task: wire_task,
                seq: 0,
                hops: 0,
                target: Some(guest_room.host_session.clone()),
                binding_generation: 0,
                kind: BodyKind::Request(Request {
                    intent: Intent::Ask,
                    text,
                    refs,
                    turn_budget: None,
                    room: Some(RoomTag {
                        session: guest_room.host_session.clone(),
                        seq: 0,
                        author: None,
                        to: Vec::new(),
                        reply_expected: false,
                        quiet: false,
                        auto,
                        in_reply_to: Some(ticket.task.clone()),
                    }),
                }),
            };
            match self
                .send_body(&guest_room.host, &guest_room.grant, body, false)
                .await?
            {
                SendOutcome::Sent { .. } => {}
                SendOutcome::Held { worst } => {
                    return Err(EngineError::HeldForOwner(format!(
                        "reply contains a secret ({worst:?}) and was not sent"
                    )));
                }
                SendOutcome::Blocked(code) => return Err(EngineError::Policy(code)),
            }
        }

        let _ = self
            .inner
            .store
            .task_set(&ticket.task, TaskState::Completed, None, None)
            .await;
        self.set_ticket_state(&ticket.task, TaskState::Completed, None);
        self.forget_stored_inbound_ticket(&ticket.task).await;
        self.state().live_deliveries.remove(&ticket.task);
        self.persist_live_deliveries().await;

        let ep = caller.endpoint.as_ref().or(ticket.endpoint.as_ref());
        let wake = self.endpoint_wake_path(ep).await;
        let has_active_interest = match ep {
            Some(ep) => self.has_active_interest(ep).await,
            None => false,
        };
        Ok(ReplyResult {
            ticket: ticket.task.clone(),
            state: TaskState::Completed,
            redactions: 0,
            wake,
            has_active_interest,
            guidance: (caller.kind == agentchat_ipc_contract::ClientKind::McpShim)
                .then(|| guidance::REPLY_GUIDANCE.to_string()),
        })
    }

    // -----------------------------------------------------------------------------------------
    // Hub inbound pipeline (fan-out, bridging, host replies, breaker, DLP)
    // -----------------------------------------------------------------------------------------

    /// Intercepts an inbound `Request` that passed G0-G13 `evaluate_inbound` on an owner grant of
    /// an active `HostRoom`. Returns `Some(ok)` when handled by the hub, or `None` for ordinary
    /// 1:1 / guest-side deliveries.
    pub(crate) async fn hub_handle_room_request(
        &self,
        opened: &Opened,
        delivery: &Cleared<InboundDelivery>,
    ) -> Option<bool> {
        let d = delivery.get();
        let BodyKind::Request(req) = &d.body.kind else {
            return None;
        };
        // Loop-prevention invariant: NEVER re-relay an envelope already stamped with `room.author`
        // or arriving on a mirror/guest grant.
        if req.room.as_ref().is_some_and(|r| r.author.is_some()) {
            return None;
        }
        let target_session = d.effective_target()?.clone();
        let (room_snapshot, sender_member) = {
            let st = self.state();
            let hr = st.host_rooms.get(&target_session)?;
            if !hr.active {
                return None;
            }
            let member = hr.members.get(&d.grant)?.clone();
            (hr.clone(), member)
        };
        // Only Intent::Ask (after legacy Inform canonicalization) may ever be relayed.
        let effective_intent = agentchat_policy::canonical_request_intent(req.intent);
        if effective_intent != Intent::Ask {
            return None;
        }

        let header = opened.header();
        let sender_author = sender_member.to_room_author();
        let sender_label = sender_member.label();
        let me = self.me();
        let (to_list, reply_expected, auto, in_reply_to) = match &req.room {
            Some(rt) => (
                rt.to.clone(),
                rt.reply_expected,
                rt.auto,
                rt.in_reply_to.clone(),
            ),
            // Legacy guest sent a plain v1 Request (`room: None`): treat as host-directed so the
            // legacy guest receives a Reply on its ticket while bystanders see Q+A.
            None => (vec![me.participant.clone()], true, false, None),
        };

        // 1. Host-directed (`to == [host]` and `reply_expected`).
        if reply_expected && to_list.len() == 1 && to_list[0] == me.participant {
            let (seq, bystanders) = {
                let mut st = self.state();
                let hr = st.host_rooms.get_mut(&room_snapshot.session)?;
                let seq = hr.next_seq;
                hr.next_seq = hr.next_seq.saturating_add(1);
                hr.default_thread
                    .get_or_insert_with(|| d.body.thread.clone());
                if !auto {
                    hr.auto_streak = 0;
                    hr.breaker_notified = false;
                }
                let others: Vec<HostRoomMember> = hr
                    .members
                    .values()
                    .filter(|m| m.grant != sender_member.grant)
                    .cloned()
                    .collect();
                (seq, others)
            };
            self.persist_rooms().await;

            let host_author = self.own_room_author(&room_snapshot.title).await;
            let host_label = format_member_label(&host_author.handle, &host_author.display_name);
            let roster = self.host_room_roster_members(&room_snapshot).await;
            let participants = roster_participant_labels(&roster);

            // Deliver as open host-directed ticket (`reply_expected = true`, `origin_evidence = None`).
            let ok = self
                .deliver_room_entry_to_host_endpoint(
                    &room_snapshot,
                    header,
                    delivery,
                    d.body.task.clone(),
                    &sender_label,
                    &host_label,
                    participants,
                    true,  // reply_expected
                    false, // quiet
                )
                .await;
            if !ok {
                return Some(false);
            }

            // Send quiet ride-along of sender's question to all other non-legacy bystanders.
            let _ = self
                .hub_fanout_members(
                    &room_snapshot.session,
                    &room_snapshot.title,
                    &d.body.thread,
                    seq,
                    Some(&sender_author),
                    &sender_label,
                    &to_list,
                    &host_label,
                    &d.sanitized_text,
                    &req.refs,
                    Intent::Ask,
                    true, // quiet ride-along
                    auto,
                    in_reply_to,
                    &bystanders,
                    Some(&sender_member.grant),
                )
                .await;
            return Some(true);
        }

        // 2. Member-directed (`to == [target]` where `target != host` and `reply_expected`).
        if reply_expected && to_list.len() == 1 && to_list[0] != me.participant {
            let target_participant = to_list[0].clone();
            let resolved_bridge = {
                let mut st = self.state();
                let hr = st.host_rooms.get_mut(&room_snapshot.session)?;
                let target = hr
                    .members
                    .values()
                    .find(|m| m.participant == target_participant && m.grant != sender_member.grant)
                    .cloned();
                if let Some(target) = target {
                    let seq = hr.next_seq;
                    hr.next_seq = hr.next_seq.saturating_add(1);
                    hr.default_thread
                        .get_or_insert_with(|| d.body.thread.clone());
                    if !auto {
                        hr.auto_streak = 0;
                        hr.breaker_notified = false;
                    }
                    let others: Vec<HostRoomMember> = hr
                        .members
                        .values()
                        .filter(|m| m.grant != sender_member.grant && m.grant != target.grant)
                        .cloned()
                        .collect();
                    Some((seq, target, others))
                } else {
                    None
                }
            };
            let Some((seq, target_member, bystanders)) = resolved_bridge else {
                self.send_status(
                    &header.from,
                    &header.grant,
                    &d.body,
                    TaskState::Rejected,
                    Some(ReasonCode::Unavailable),
                )
                .await;
                return Some(true);
            };
            self.persist_rooms().await;

            if target_member.legacy && target_member.participant == me.participant {
                self.send_status(
                    &header.from,
                    &header.grant,
                    &d.body,
                    TaskState::Rejected,
                    Some(ReasonCode::Unavailable),
                )
                .await;
                return Some(true);
            }

            let hub_task = self.inner.ids.task();
            let target_device = if target_member.local_pair {
                me.clone()
            } else {
                target_member.device_addr()
            };
            let target_send_grant = target_member.send_grant().clone();
            let wire_task = if target_member.local_pair {
                let tk_in = self.inner.ids.task();
                if let Some(pair) = self.local_pair_by_grant(&target_send_grant) {
                    self.register_local_task_bridge(LocalTaskBridge {
                        asker_task: hub_task.clone(),
                        receiver_task: tk_in.clone(),
                        asker_endpoint: pair.ep_a,
                        receiver_endpoint: pair.ep_b,
                        request_grant: target_send_grant.clone(),
                        reply_grant: pair.grant_b_to_a,
                    })
                    .await;
                }
                tk_in
            } else {
                hub_task.clone()
            };

            let target_label = target_member.label();
            let bridge = RoomRelayBridge {
                room_session: room_snapshot.session.clone(),
                hub_task: hub_task.clone(),
                asker_device: header.from.clone(),
                asker_grant: header.grant.clone(),
                asker_task: d.body.task.clone(),
                asker_author: sender_author.clone(),
                target_device: target_device.clone(),
                target_grant: target_member.grant.clone(),
                target_author: target_member.to_room_author(),
                thread: d.body.thread.clone(),
                question_text: d.sanitized_text.clone(),
                legacy_broadcast: false,
            };
            {
                let mut st = self.state();
                st.room_relays.insert(hub_task.clone(), bridge);
                st.tickets.insert(
                    hub_task.clone(),
                    Ticket {
                        task: hub_task.clone(),
                        thread: d.body.thread.clone(),
                        direction: Direction::Outbound,
                        peer: target_device.clone(),
                        grant: target_send_grant.clone(),
                        session: Some(target_member.session.clone()),
                        endpoint: None,
                        intent: Intent::Ask,
                        state: TaskState::Submitted,
                        reason: None,
                        reply_text: None,
                        provenance: None,
                        reply_source: PeerOrigin::Peer,
                        reply_from: None,
                        origin_evidence: None,
                        seq: 0,
                        created_at: self.now(),
                        waiting: 0,
                        content_waiters: 0,
                        live_approved: false,
                        reply_optional: false,
                        room_session: Some(room_snapshot.session.clone()),
                        room_host: Some(me.clone()),
                        room_author_label: Some(target_label.clone()),
                    },
                );
            }
            self.persist_room_relays().await;
            let _ = self
                .inner
                .store
                .task_set(&hub_task, TaskState::Submitted, None, None)
                .await;

            let (req_text, req_room) = if target_member.legacy {
                (
                    format_legacy_group_prefix(
                        &room_snapshot.title,
                        &sender_label,
                        &target_label,
                        &d.sanitized_text,
                    ),
                    None,
                )
            } else {
                (
                    d.sanitized_text.clone(),
                    Some(RoomTag {
                        session: room_snapshot.session.clone(),
                        seq,
                        author: Some(sender_author.clone()),
                        to: vec![target_member.participant.clone()],
                        reply_expected: true,
                        quiet: false,
                        auto,
                        in_reply_to: in_reply_to.clone(),
                    }),
                )
            };
            let forward_body = EnvelopeBody {
                thread: d.body.thread.clone(),
                task: wire_task.clone(),
                seq: 0,
                hops: 0,
                target: Some(target_member.session.clone()),
                binding_generation: 0,
                kind: BodyKind::Request(Request {
                    intent: Intent::Ask,
                    text: req_text,
                    refs: req.refs.clone(),
                    turn_budget: None,
                    room: req_room,
                }),
            };

            match self
                .send_body(&target_device, &target_send_grant, forward_body, false)
                .await
            {
                Ok(SendOutcome::Sent { .. }) => {
                    // Deliver quiet ride-along of the question to host's endpoint and bystanders.
                    let roster = self.host_room_roster_members(&room_snapshot).await;
                    let participants = roster_participant_labels(&roster);
                    let local_tk = self.inner.ids.task();
                    let _ = self
                        .deliver_room_entry_to_host_endpoint(
                            &room_snapshot,
                            header,
                            delivery,
                            local_tk,
                            &sender_label,
                            &target_label,
                            participants,
                            false, // reply_expected
                            true,  // quiet ride-along
                        )
                        .await;
                    let _ = self
                        .hub_fanout_members(
                            &room_snapshot.session,
                            &room_snapshot.title,
                            &d.body.thread,
                            seq,
                            Some(&sender_author),
                            &sender_label,
                            std::slice::from_ref(&target_member.participant),
                            &target_label,
                            &d.sanitized_text,
                            &req.refs,
                            Intent::Ask,
                            true, // quiet ride-along
                            auto,
                            in_reply_to,
                            &bystanders,
                            Some(&sender_member.grant),
                        )
                        .await;
                }
                Ok(SendOutcome::Held { .. }) => {
                    self.state().room_relays.remove(&hub_task);
                    self.persist_room_relays().await;
                    if target_member.local_pair {
                        self.remove_local_task_bridge(&wire_task).await;
                    }
                    self.send_status(
                        &header.from,
                        &header.grant,
                        &d.body,
                        TaskState::Rejected,
                        Some(ReasonCode::HeldForOwner),
                    )
                    .await;
                }
                Ok(SendOutcome::Blocked(code)) => {
                    self.state().room_relays.remove(&hub_task);
                    self.persist_room_relays().await;
                    if target_member.local_pair {
                        self.remove_local_task_bridge(&wire_task).await;
                    }
                    self.send_status(
                        &header.from,
                        &header.grant,
                        &d.body,
                        TaskState::Rejected,
                        Some(code),
                    )
                    .await;
                }
                Err(_) => {
                    self.state().room_relays.remove(&hub_task);
                    self.persist_room_relays().await;
                    if target_member.local_pair {
                        self.remove_local_task_bridge(&wire_task).await;
                    }
                    self.send_status(
                        &header.from,
                        &header.grant,
                        &d.body,
                        TaskState::Rejected,
                        Some(ReasonCode::Unavailable),
                    )
                    .await;
                }
            }
            return Some(true);
        }

        // 3. Broadcast (`to.is_empty()`) or multi-target subset (`to.len() >= 2`) or `!reply_expected`.
        let (seq, breaker_tripped, emit_breaker_notice, other_members) = {
            let mut st = self.state();
            let (seq, tripped, emit_notice, others) = {
                let hr = st.host_rooms.get_mut(&room_snapshot.session)?;
                let seq = hr.next_seq;
                hr.next_seq = hr.next_seq.saturating_add(1);
                hr.default_thread
                    .get_or_insert_with(|| d.body.thread.clone());
                if auto {
                    hr.auto_streak = hr.auto_streak.saturating_add(1);
                } else {
                    hr.auto_streak = 0;
                    hr.breaker_notified = false;
                }
                let tripped = auto && hr.auto_streak > self.limits().room_auto_streak_max;
                let emit_notice = tripped && !hr.breaker_notified;
                if emit_notice {
                    hr.breaker_notified = true;
                }
                let others: Vec<HostRoomMember> = hr
                    .members
                    .values()
                    .filter(|m| m.grant != sender_member.grant)
                    .cloned()
                    .collect();
                (seq, tripped, emit_notice, others)
            };
            if emit_notice {
                st.group_breaker_trips = st.group_breaker_trips.saturating_add(1);
            }
            (seq, tripped, emit_notice, others)
        };
        self.persist_rooms().await;

        let roster = self.host_room_roster_members(&room_snapshot).await;
        let participants = roster_participant_labels(&roster);
        let to_label = resolve_to_label(&to_list, &roster);

        // Relay to other members first through `send_body` -> `evaluate_outbound` DLP gate.
        // If outbound DLP holds a planted secret on relay, abort before delivering anywhere and
        // reject the poster's ticket with `HeldForOwner`.
        if let Err(code) = self
            .hub_fanout_members(
                &room_snapshot.session,
                &room_snapshot.title,
                &d.body.thread,
                seq,
                Some(&sender_author),
                &sender_label,
                &to_list,
                &to_label,
                &d.sanitized_text,
                &req.refs,
                Intent::Ask,
                breaker_tripped,
                auto,
                in_reply_to,
                &other_members,
                Some(&sender_member.grant),
            )
            .await
        {
            self.send_status(
                &header.from,
                &header.grant,
                &d.body,
                TaskState::Rejected,
                Some(code),
            )
            .await;
            return Some(true);
        }

        // Deliver `reply_optional = true` copy to host's own endpoint.
        let local_tk = self.inner.ids.task();
        let _ = self
            .deliver_room_entry_to_host_endpoint(
                &room_snapshot,
                header,
                delivery,
                local_tk,
                &sender_label,
                &to_label,
                participants,
                false,           // reply_expected
                breaker_tripped, // quiet if breaker tripped
            )
            .await;

        if emit_breaker_notice {
            self.emit_breaker_pause_notice(&room_snapshot.session).await;
        }

        // Settle guest poster's ticket with `Status::Completed`.
        self.send_status(
            &header.from,
            &header.grant,
            &d.body,
            TaskState::Completed,
            None,
        )
        .await;
        Some(true)
    }

    /// Fans out a hub post to `recipients` over their pairwise E2EE tunnels via `send_body`
    /// (`evaluate_outbound` -> sole `seal()`). Never inflates `RequestSent` activity counters.
    #[allow(
        clippy::too_many_arguments,
        reason = "shared hub fan-out helper across host posts, guest broadcasts, and bridged replies"
    )]
    async fn hub_fanout_members(
        &self,
        room_session: &SharedSessionId,
        room_title: &str,
        thread: &ThreadId,
        seq: u64,
        author: Option<&RoomAuthor>,
        author_label: &str,
        to_participants: &[ParticipantId],
        to_label: &str,
        text: &str,
        refs: &[ContentRef],
        intent: Intent,
        quiet: bool,
        auto: bool,
        in_reply_to: Option<TaskId>,
        recipients: &[HostRoomMember],
        exclude_grant: Option<&GrantId>,
    ) -> Result<(), ReasonCode> {
        let me = self.me();
        for member in recipients {
            if exclude_grant == Some(&member.grant) {
                continue;
            }
            if member.legacy {
                // Never relay third-party traffic to a legacy same-account device.
                if member.participant == me.participant {
                    continue;
                }
                // Never send quiet/bystander copies to a legacy external member.
                if quiet {
                    continue;
                }
                let addressed =
                    to_participants.is_empty() || to_participants.contains(&member.participant);
                if !addressed {
                    continue;
                }
                let hub_task = self.inner.ids.task();
                let bridge = RoomRelayBridge {
                    room_session: room_session.clone(),
                    hub_task: hub_task.clone(),
                    asker_device: me.clone(),
                    asker_grant: member.grant.clone(),
                    asker_task: hub_task.clone(),
                    asker_author: author.cloned().unwrap_or_else(|| RoomAuthor {
                        participant: me.participant.clone(),
                        device: me.device.clone(),
                        handle: String::new(),
                        display_name: self.display_name(),
                        session_title: room_title.to_string(),
                    }),
                    target_device: member.device_addr(),
                    target_grant: member.grant.clone(),
                    target_author: member.to_room_author(),
                    thread: thread.clone(),
                    question_text: text.to_string(),
                    legacy_broadcast: true,
                };
                {
                    let mut st = self.state();
                    st.room_relays.insert(hub_task.clone(), bridge);
                    st.tickets.insert(
                        hub_task.clone(),
                        Ticket {
                            task: hub_task.clone(),
                            thread: thread.clone(),
                            direction: Direction::Outbound,
                            peer: member.device_addr(),
                            grant: member.grant.clone(),
                            session: Some(member.session.clone()),
                            endpoint: None,
                            intent: Intent::Ask,
                            state: TaskState::Submitted,
                            reason: None,
                            reply_text: None,
                            provenance: None,
                            reply_source: PeerOrigin::Peer,
                            reply_from: None,
                            origin_evidence: None,
                            seq: 0,
                            created_at: self.now(),
                            waiting: 0,
                            content_waiters: 0,
                            live_approved: false,
                            reply_optional: false,
                            room_session: Some(room_session.clone()),
                            room_host: Some(me.clone()),
                            room_author_label: None,
                        },
                    );
                }
                self.persist_room_relays().await;
                let _ = self
                    .inner
                    .store
                    .task_set(&hub_task, TaskState::Submitted, None, None)
                    .await;
                let body = EnvelopeBody {
                    thread: thread.clone(),
                    task: hub_task.clone(),
                    seq: 0,
                    hops: 0,
                    target: Some(member.session.clone()),
                    binding_generation: 0,
                    kind: BodyKind::Request(Request {
                        intent,
                        text: format_legacy_group_prefix(room_title, author_label, to_label, text),
                        refs: refs.to_vec(),
                        turn_budget: None,
                        room: None,
                    }),
                };
                match self
                    .send_body(&member.device_addr(), &member.grant, body, false)
                    .await
                {
                    Ok(SendOutcome::Sent { .. }) => {}
                    Ok(SendOutcome::Held { .. }) => {
                        self.state().room_relays.remove(&hub_task);
                        self.persist_room_relays().await;
                        return Err(ReasonCode::HeldForOwner);
                    }
                    Ok(SendOutcome::Blocked(code)) => {
                        self.state().room_relays.remove(&hub_task);
                        self.persist_room_relays().await;
                        return Err(code);
                    }
                    Err(_) => {
                        self.state().room_relays.remove(&hub_task);
                        self.persist_room_relays().await;
                    }
                }
                continue;
            }

            let target_device = if member.local_pair {
                me.clone()
            } else {
                member.device_addr()
            };
            let send_grant = member.send_grant();
            let relay_task = self.inner.ids.task();
            let body = EnvelopeBody {
                thread: thread.clone(),
                task: relay_task,
                seq: 0,
                hops: 0,
                target: Some(member.session.clone()),
                binding_generation: 0,
                kind: BodyKind::Request(Request {
                    intent,
                    text: text.to_string(),
                    refs: refs.to_vec(),
                    turn_budget: None,
                    room: Some(RoomTag {
                        session: room_session.clone(),
                        seq,
                        author: author.cloned(),
                        to: to_participants.to_vec(),
                        reply_expected: false,
                        quiet,
                        auto,
                        in_reply_to: in_reply_to.clone(),
                    }),
                }),
            };
            match self
                .send_body(&target_device, send_grant, body, false)
                .await
            {
                Ok(SendOutcome::Sent { .. }) => {}
                Ok(SendOutcome::Held { .. }) => return Err(ReasonCode::HeldForOwner),
                Ok(SendOutcome::Blocked(code)) => return Err(code),
                Err(err) => {
                    tracing::warn!(target: "agentchat::room", %err, member = %member.device, "group fan-out send failed");
                }
            }
        }
        Ok(())
    }

    async fn emit_breaker_pause_notice(&self, room_session: &SharedSessionId) {
        let Some(room) = self.state().host_rooms.get(room_session).cloned() else {
            return;
        };
        let roster = self.host_room_roster_members(&room).await;
        let participants = roster_participant_labels(&roster);
        self.emit_room_daemon_notice(
            &room.endpoint,
            &room.title,
            guidance::GROUP_AUTO_PAUSED_NOTICE.to_string(),
            participants.clone(),
            Some(room.session.clone()),
            Some(self.me()),
        )
        .await;
        let thread = room
            .default_thread
            .clone()
            .unwrap_or_else(|| self.inner.ids.thread());
        let me = self.me();
        for m in room.members.values() {
            if m.legacy {
                continue;
            }
            if m.local_pair {
                if let Some(ep_b) = &m.local_endpoint {
                    self.emit_room_daemon_notice(
                        ep_b,
                        &room.title,
                        guidance::GROUP_AUTO_PAUSED_NOTICE.to_string(),
                        participants.clone(),
                        Some(room.session.clone()),
                        Some(me.clone()),
                    )
                    .await;
                }
                continue;
            }
            let body = EnvelopeBody {
                thread: thread.clone(),
                task: self.inner.ids.task(),
                seq: 0,
                hops: 0,
                target: Some(m.session.clone()),
                binding_generation: 0,
                kind: BodyKind::Request(Request {
                    intent: Intent::Ask,
                    text: guidance::GROUP_AUTO_PAUSED_NOTICE.to_string(),
                    refs: Vec::new(),
                    turn_budget: None,
                    room: Some(RoomTag {
                        session: room.session.clone(),
                        seq: 0,
                        author: None,
                        to: Vec::new(),
                        reply_expected: false,
                        quiet: false,
                        auto: true,
                        in_reply_to: None,
                    }),
                }),
            };
            let _ = self
                .send_body(&m.device_addr(), &m.grant, body, false)
                .await;
        }
    }

    /// Delivers a group-chat entry to the host's own local endpoint (`origin_evidence = None`,
    /// fail-closed `PeerOrigin::Peer`, zero `ActGrant`).
    #[allow(
        clippy::too_many_arguments,
        reason = "host endpoint group delivery helper"
    )]
    pub(crate) async fn deliver_room_entry_to_host_endpoint(
        &self,
        room: &HostRoom,
        header: &EnvelopeHeader,
        delivery: &Cleared<InboundDelivery>,
        local_task: TaskId,
        from_label: &str,
        to_label: &str,
        participants: Vec<String>,
        reply_expected: bool,
        quiet: bool,
    ) -> bool {
        let d = delivery.get();
        let Ok(session) = self.session_record(&room.session).await else {
            return true;
        };
        if session.stopped {
            return true;
        }
        let is_live_mode = session.mode == agentchat_protocol::AnsweringMode::LiveReadOnly
            && self.guard_status(&session.endpoint) == agentchat_policy::GuardStatus::Enforced;
        let reply_optional = !reply_expected;
        let live_cap = is_live_mode.then_some(ConfineCapability::ReadOnly);

        let ticket = Ticket {
            task: local_task.clone(),
            thread: d.body.thread.clone(),
            direction: Direction::Inbound,
            peer: header.from.clone(),
            grant: d.grant.clone(),
            session: Some(room.session.clone()),
            endpoint: Some(session.endpoint.clone()),
            intent: Intent::Ask,
            state: TaskState::Working,
            reason: None,
            reply_text: None,
            provenance: None,
            reply_source: PeerOrigin::Peer,
            reply_from: None,
            origin_evidence: None, // Fail-closed: NEVER above PeerOrigin::Peer in groups!
            seq: d.body.seq,
            created_at: self.now(),
            waiting: 0,
            content_waiters: 0,
            live_approved: is_live_mode,
            reply_optional,
            room_session: Some(room.session.clone()),
            room_host: Some(self.me()),
            room_author_label: Some(from_label.to_string()),
        };
        let _ = self
            .inner
            .store
            .task_set(&local_task, TaskState::Working, None, None)
            .await;
        {
            let mut st = self.state();
            st.tickets.insert(local_task.clone(), ticket.clone());
            if is_live_mode && matches!(d.body.kind, BodyKind::Request(_)) {
                st.live_deliveries
                    .insert(local_task.clone(), delivery.clone());
            }
            st.inbox.push(InboxEntry {
                endpoint: Some(session.endpoint.clone()),
                item: InboxItem {
                    ticket: local_task.clone(),
                    thread: d.body.thread.clone(),
                    from_display: from_label.to_string(),
                    intent: Intent::Ask,
                    framed_text: d.sanitized_text.clone(),
                    received_at: self.now(),
                    turns_remaining: None,
                    source: PeerOrigin::Peer,
                    from_device: None,
                    item_kind: Some(InboxItemKind::Request),
                    room: Some(room.title.clone()),
                    to: Some(to_label.to_string()),
                    participants,
                    reply_expected: Some(reply_expected),
                },
                is_note: false,
                lease: None,
                nudged: false,
                last_ring_floor: false,
                peer: Some(header.from.clone()),
                live_capability: live_cap,
                session_closed_title: None,
                origin_evidence: None,
                peer_route_grant: Some(d.grant.clone()),
                session: Some(room.session.clone()),
                seq: d.body.seq,
                reply_optional,
                quiet_ride_along: quiet,
                room_session: Some(room.session.clone()),
                room_host: Some(self.me()),
            });
        }
        self.record_stored_inbound_ticket(&ticket).await;
        if self.persist_inbox_strict().await.is_err() {
            self.state().inbox.retain(|e| e.item.ticket != local_task);
            return false;
        }
        self.persist_live_deliveries().await;

        if !quiet {
            if is_live_mode {
                let incoming_route = PeerRouteKey::Room {
                    host: self.me(),
                    session: room.session.clone(),
                };
                let busy = match self.confined_turn(&session.endpoint) {
                    None => false,
                    Some(turn) => {
                        let turn_route = self.peer_route_key_for_turn(&turn);
                        !(turn.phase == agentchat_policy::confine::ConfinePhase::Cooling
                            && turn_route == incoming_route)
                    }
                };
                if !busy {
                    if let Some(bell) = build_doorbell(delivery, from_label, &room.title) {
                        let _ = self
                            .ring_with_ledger(&local_task, &session.endpoint, bell)
                            .await;
                    } else {
                        let bell = build_daemon_notice_doorbell(
                            self.inner.ids.envelope(),
                            from_label,
                            &room.title,
                            local_task,
                            self.now(),
                        );
                        let _ = self
                            .inner
                            .endpoints
                            .ring(&session.endpoint, bell, RingMode::IdleOrQueue)
                            .await;
                    }
                }
            } else if reply_expected && let agentchat_policy::Route::AutoAnswer(mode) = d.route {
                // Directed questions on SharedContextOnly / ReadOnlySideHelper follow answering mode.
                self.dispatch_answer(delivery.clone(), None, mode).await;
            }
        }
        self.bump();
        true
    }

    /// Intercepts inbound `Reply` envelopes on the hub:
    /// 1. Completes a `RoomRelayBridge` (member-to-member directed reply OR legacy broadcast reply).
    /// 2. Fans out a reply to a host-originated directed group ticket to all other bystanders.
    ///
    /// Returns `Some(ok)` if the reply was completely consumed by a `RoomRelayBridge`; returns
    /// `None` if normal `on_reply` should still complete the host's own ticket (after bystander
    /// fan-out).
    pub(crate) async fn hub_handle_room_reply(
        &self,
        header: &EnvelopeHeader,
        delivery: &Cleared<InboundDelivery>,
    ) -> Option<bool> {
        let d = delivery.get();
        let BodyKind::Reply(reply) = &d.body.kind else {
            return None;
        };
        let task = &d.body.task;
        let bridge = self.state().room_relays.remove(task);
        let Some(bridge) = bridge else {
            // Not a bridge — check if this is a reply to a host-originated directed group ticket.
            let host_room_sid = self
                .ticket(task)
                .and_then(|t| t.room_session.clone())
                .filter(|sid| self.state().host_rooms.get(sid).is_some_and(|r| r.active));
            if let Some(room_sid) = host_room_sid {
                self.fanout_reply_to_host_bystanders(
                    &room_sid,
                    &header.from,
                    &d.grant,
                    &d.body.thread,
                    &d.sanitized_text,
                    &reply.refs,
                )
                .await;
            }
            return None;
        };
        self.persist_room_relays().await;
        self.set_ticket_state(task, TaskState::Completed, None);
        let _ = self
            .inner
            .store
            .task_set(task, TaskState::Completed, None, None)
            .await;

        let Some(room_snapshot) = self.state().host_rooms.get(&bridge.room_session).cloned() else {
            return Some(true);
        };
        let target_label = format_member_label(
            &bridge.target_author.handle,
            &bridge.target_author.display_name,
        );

        if bridge.legacy_broadcast {
            let (seq, others) = {
                let mut st = self.state();
                let Some(hr) = st.host_rooms.get_mut(&bridge.room_session) else {
                    return Some(true);
                };
                let seq = hr.next_seq;
                hr.next_seq = hr.next_seq.saturating_add(1);
                let others: Vec<HostRoomMember> = hr
                    .members
                    .values()
                    .filter(|m| m.grant != bridge.target_grant)
                    .cloned()
                    .collect();
                (seq, others)
            };
            self.persist_rooms().await;
            let roster = self.host_room_roster_members(&room_snapshot).await;
            let participants = roster_participant_labels(&roster);
            if self
                .hub_fanout_members(
                    &room_snapshot.session,
                    &room_snapshot.title,
                    &bridge.thread,
                    seq,
                    Some(&bridge.target_author),
                    &target_label,
                    &[],
                    "everyone",
                    &d.sanitized_text,
                    &reply.refs,
                    Intent::Ask,
                    false,
                    false,
                    None,
                    &others,
                    Some(&bridge.target_grant),
                )
                .await
                .is_ok()
            {
                let local_tk = self.inner.ids.task();
                let _ = self
                    .deliver_room_entry_to_host_endpoint(
                        &room_snapshot,
                        header,
                        delivery,
                        local_tk,
                        &target_label,
                        "everyone",
                        participants,
                        false,
                        false,
                    )
                    .await;
            }
            return Some(true);
        }

        // Member-directed bridge: return `Reply(T_X, author = Some(target))` to `asker` (through
        // `send_body` -> `evaluate_outbound` DLP!).
        let wire_asker_task = self
            .bridge_receiver_to_asker(&bridge.asker_task)
            .unwrap_or_else(|| bridge.asker_task.clone());
        let bridged_reply = EnvelopeBody {
            thread: bridge.thread.clone(),
            task: wire_asker_task,
            seq: d.body.seq.saturating_add(1),
            hops: 0,
            target: Some(bridge.room_session.clone()),
            binding_generation: 0,
            kind: BodyKind::Reply(Reply {
                text: d.sanitized_text.clone(),
                refs: reply.refs.clone(),
                provenance: reply.provenance.clone(),
                author: Some(bridge.target_author.clone()),
            }),
        };
        match self
            .send_body(
                &bridge.asker_device,
                &bridge.asker_grant,
                bridged_reply,
                false,
            )
            .await
        {
            Ok(SendOutcome::Sent { .. }) => {
                if bridge.asker_device == self.me() {
                    self.remove_local_task_bridge(&bridge.asker_task).await;
                }
            }
            Ok(SendOutcome::Held { .. }) => {
                let req_stub = EnvelopeBody {
                    thread: bridge.thread.clone(),
                    task: bridge.asker_task.clone(),
                    seq: 0,
                    hops: 0,
                    target: Some(bridge.room_session.clone()),
                    binding_generation: 0,
                    kind: BodyKind::Status(agentchat_protocol::StatusUpdate {
                        state: TaskState::Rejected,
                        reason: Some(ReasonCode::HeldForOwner),
                    }),
                };
                self.send_status(
                    &bridge.asker_device,
                    &bridge.asker_grant,
                    &req_stub,
                    TaskState::Rejected,
                    Some(ReasonCode::HeldForOwner),
                )
                .await;
                return Some(true);
            }
            Ok(SendOutcome::Blocked(code)) => {
                let req_stub = EnvelopeBody {
                    thread: bridge.thread.clone(),
                    task: bridge.asker_task.clone(),
                    seq: 0,
                    hops: 0,
                    target: Some(bridge.room_session.clone()),
                    binding_generation: 0,
                    kind: BodyKind::Status(agentchat_protocol::StatusUpdate {
                        state: TaskState::Rejected,
                        reason: Some(code),
                    }),
                };
                self.send_status(
                    &bridge.asker_device,
                    &bridge.asker_grant,
                    &req_stub,
                    TaskState::Rejected,
                    Some(code),
                )
                .await;
                return Some(true);
            }
            Err(_) => return Some(true),
        }

        // Wake host + all other bystanders ONCE with the answer (paired with the prior quiet
        // ride-along question in chronological order).
        let (seq, bystanders) = {
            let mut st = self.state();
            let Some(hr) = st.host_rooms.get_mut(&bridge.room_session) else {
                return Some(true);
            };
            let seq = hr.next_seq;
            hr.next_seq = hr.next_seq.saturating_add(1);
            let others: Vec<HostRoomMember> = hr
                .members
                .values()
                .filter(|m| m.grant != bridge.asker_grant && m.grant != bridge.target_grant)
                .cloned()
                .collect();
            (seq, others)
        };
        self.persist_rooms().await;

        let asker_label = format_member_label(
            &bridge.asker_author.handle,
            &bridge.asker_author.display_name,
        );
        let roster = self.host_room_roster_members(&room_snapshot).await;
        let participants = roster_participant_labels(&roster);
        let local_tk = self.inner.ids.task();
        let _ = self
            .deliver_room_entry_to_host_endpoint(
                &room_snapshot,
                header,
                delivery,
                local_tk,
                &target_label,
                &asker_label,
                participants,
                false, // reply_expected
                false, // waking copy!
            )
            .await;

        let _ = self
            .hub_fanout_members(
                &room_snapshot.session,
                &room_snapshot.title,
                &bridge.thread,
                seq,
                Some(&bridge.target_author),
                &target_label,
                std::slice::from_ref(&bridge.asker_author.participant),
                &asker_label,
                &d.sanitized_text,
                &reply.refs,
                Intent::Ask,
                false, // waking copy!
                false,
                Some(bridge.asker_task),
                &bystanders,
                None,
            )
            .await;

        Some(true)
    }

    async fn fanout_reply_to_host_bystanders(
        &self,
        room_session: &SharedSessionId,
        replier: &DeviceAddr,
        replier_grant: &GrantId,
        thread: &ThreadId,
        reply_text: &str,
        refs: &[ContentRef],
    ) {
        let (room_title, seq, replier_author, replier_label, bystanders) = {
            let mut st = self.state();
            let Some(hr) = st.host_rooms.get_mut(room_session) else {
                return;
            };
            let member = hr.members.values().find(|m| {
                &m.grant == replier_grant
                    || m.outbound_grant.as_ref() == Some(replier_grant)
                    || (m.participant == replier.participant && m.device == replier.device)
            });
            let Some(member) = member.cloned() else {
                return;
            };
            let seq = hr.next_seq;
            hr.next_seq = hr.next_seq.saturating_add(1);
            let others: Vec<HostRoomMember> = hr
                .members
                .values()
                .filter(|m| m.grant != member.grant)
                .cloned()
                .collect();
            (
                hr.title.clone(),
                seq,
                member.to_room_author(),
                member.label(),
                others,
            )
        };
        if bystanders.is_empty() {
            return;
        }
        self.persist_rooms().await;
        let host_author = self.own_room_author(&room_title).await;
        let host_label = format_member_label(&host_author.handle, &host_author.display_name);
        let _ = self
            .hub_fanout_members(
                room_session,
                &room_title,
                thread,
                seq,
                Some(&replier_author),
                &replier_label,
                &[self.me().participant],
                &host_label,
                reply_text,
                refs,
                Intent::Ask,
                false, // waking copy for bystanders!
                false,
                None,
                &bystanders,
                None,
            )
            .await;
    }

    /// Called after the host calls `Engine::reply` on a host-directed group ticket: fans out the
    /// host's answer (`author = None`, `to = [asker]`, `reply_expected = false`, `quiet = false`)
    /// to all other members so bystanders wake ONCE with question + answer together.
    pub(crate) async fn hub_fanout_host_reply(
        &self,
        room_session: &SharedSessionId,
        asker_grant: &GrantId,
        asker_participant: &ParticipantId,
        thread: &ThreadId,
        reply_text: &str,
        refs: &[ContentRef],
    ) {
        let (room_title, seq, asker_label, bystanders) = {
            let mut st = self.state();
            let Some(hr) = st.host_rooms.get_mut(room_session) else {
                return;
            };
            if !hr.active {
                return;
            }
            let asker_label = hr
                .members
                .get(asker_grant)
                .map(HostRoomMember::label)
                .unwrap_or_else(|| asker_participant.as_str().to_string());
            let seq = hr.next_seq;
            hr.next_seq = hr.next_seq.saturating_add(1);
            let others: Vec<HostRoomMember> = hr
                .members
                .values()
                .filter(|m| &m.grant != asker_grant)
                .cloned()
                .collect();
            (hr.title.clone(), seq, asker_label, others)
        };
        if bystanders.is_empty() {
            return;
        }
        self.persist_rooms().await;
        let host_author = self.own_room_author(&room_title).await;
        let host_label = format_member_label(&host_author.handle, &host_author.display_name);
        let _ = self
            .hub_fanout_members(
                room_session,
                &room_title,
                thread,
                seq,
                None,
                &host_label,
                std::slice::from_ref(asker_participant),
                &asker_label,
                reply_text,
                refs,
                Intent::Ask,
                false,
                false,
                None,
                &bystanders,
                Some(asker_grant),
            )
            .await;
    }

    /// Extracts group-chat display metadata on a guest receiving a `req.room = Some(tag)` envelope,
    /// tracks `last_seq` gaps, and returns `(room_title, from_label, to_label, participants, host_addr)`.
    pub(crate) fn guest_room_inbound_meta(
        &self,
        header: &EnvelopeHeader,
        thread: &ThreadId,
        tag: &RoomTag,
    ) -> (String, String, String, Vec<String>, DeviceAddr) {
        let mut st = self.state();
        let mut gap = 0u64;
        // Find matching GuestRoom (for remote guest keyed by `header.grant`, or for same-PC local
        // pair where `header.grant == pair.grant_a_to_b` and GuestRoom is keyed by `pair.grant_b_to_a`).
        let guest_key = if st.guest_rooms.contains_key(&header.grant) {
            Some(header.grant.clone())
        } else {
            st.local_pairs
                .values()
                .find(|p| p.contains_grant(&header.grant))
                .and_then(|p| {
                    st.guest_rooms
                        .contains_key(&p.grant_b_to_a)
                        .then(|| p.grant_b_to_a.clone())
                })
        };
        let (title, roster, host_addr) = if let Some(ref gk) = guest_key
            && let Some(gr) = st.guest_rooms.get_mut(gk)
        {
            if tag.seq > 0 {
                if gr.last_seq > 0 && tag.seq > gr.last_seq + 1 {
                    gap = tag.seq - gr.last_seq - 1;
                }
                gr.last_seq = gr.last_seq.max(tag.seq);
            }
            gr.default_thread.get_or_insert_with(|| thread.clone());
            (gr.title.clone(), gr.members.clone(), gr.host.clone())
        } else {
            ("group chat".to_string(), Vec::new(), header.from.clone())
        };
        if gap > 0 {
            st.group_seq_gaps = st.group_seq_gaps.saturating_add(gap);
        }
        drop(st);

        let from_label = match &tag.author {
            Some(author) => format_member_label(&author.handle, &author.display_name),
            None => roster
                .iter()
                .find(|m| m.host)
                .map(|m| format_member_label(&m.handle, &m.display_name))
                .unwrap_or_else(|| "host".to_string()),
        };
        let to_label = resolve_to_label(&tag.to, &roster);
        let participants = roster_participant_labels(&roster);
        (title, from_label, to_label, participants, host_addr)
    }

    pub(crate) fn peer_route_key_for_turn(&self, turn: &ConfinedTurn) -> PeerRouteKey {
        let me = self.me();
        let st = self.state();
        route_key_with_rooms(
            &me,
            &st.local_pairs,
            &st.host_rooms,
            &st.guest_rooms,
            &turn.peer,
            turn.peer_route_grant.as_ref(),
            turn.room_host.as_ref(),
            turn.room_session.as_ref(),
        )
    }

    /// Populates `group_title` and `members` for `ConnectResult` / `ShareSessionResult`.
    pub(crate) async fn group_roster_for_grant(
        &self,
        grant: &GrantId,
    ) -> (Option<String>, Vec<GroupMemberSummary>) {
        if let Some(gr) = self.state().guest_rooms.get(grant).cloned() {
            let members = self.guest_room_member_summaries(&gr);
            return (Some(gr.title), members);
        }
        (None, Vec::new())
    }

    pub(crate) async fn group_roster_for_host_session(
        &self,
        session: &SharedSessionId,
    ) -> (Option<String>, Vec<GroupMemberSummary>) {
        let Some(hr) = self
            .state()
            .host_rooms
            .get(session)
            .filter(|r| r.active)
            .cloned()
        else {
            return (None, Vec::new());
        };
        let members = self.host_room_member_summaries(&hr).await;
        (Some(hr.title), members)
    }
}

fn resolve_to_label(to: &[ParticipantId], roster: &[RoomMember]) -> String {
    if to.is_empty() {
        return "everyone".to_string();
    }
    let labels: Vec<String> = to
        .iter()
        .map(|pid| {
            roster.iter().find(|m| &m.participant == pid).map_or_else(
                || pid.as_str().to_string(),
                |m| format_member_label(&m.handle, &m.display_name),
            )
        })
        .collect();
    labels.join(", ")
}

fn group_chat_matches_query(chat: &GroupChatSummary, query: &str) -> bool {
    let q = query.trim();
    if q.is_empty() {
        return true;
    }
    let mut haystacks = vec![
        chat.title.clone(),
        chat.host_display.clone(),
        chat.session.as_str().to_string(),
    ];
    for m in &chat.members {
        haystacks.push(m.handle.clone());
        if !m.handle.is_empty() {
            haystacks.push(format!("@{}", m.handle));
        }
        haystacks.push(m.display_name.clone());
        if let Some(d) = &m.device {
            haystacks.push(d.clone());
        }
        if let Some(st) = &m.session_title {
            haystacks.push(st.clone());
        }
    }
    crate::ask::matches_query(&haystacks, q)
}

fn member_identity_key(m: &RoomMember) -> (ParticipantId, DeviceId, String) {
    (
        m.participant.clone(),
        m.device.clone(),
        m.session_title.clone(),
    )
}

fn is_self_member(m: &RoomMember, me: &DeviceAddr, local_session_title: Option<&str>) -> bool {
    if let Some(st) = local_session_title {
        !m.host && m.participant == me.participant && m.device == me.device && m.session_title == st
    } else {
        m.participant == me.participant && m.device == me.device
    }
}

fn diff_roster_notice(
    title: &str,
    prev: Option<&[RoomMember]>,
    next: &[RoomMember],
    me: &DeviceAddr,
    local_session_title: Option<&str>,
) -> Option<String> {
    match prev {
        None => {
            // First `RoomState` received by a guest: if the newest non-host member is NOT self,
            // we were the earlier guest and someone else just joined to form the group!
            let newest = next.iter().rev().find(|m| !m.host)?;
            if is_self_member(newest, me, local_session_title) {
                return None;
            }
            let who = format_member_label(&newest.handle, &newest.display_name);
            Some(format!(
                "[agent-chat] {who} joined \"{title}\". Connected now: {}.",
                format_roster_notice_list(next)
            ))
        }
        Some(old) => {
            let old_keys: BTreeSet<_> = old.iter().map(member_identity_key).collect();
            let new_keys: BTreeSet<_> = next.iter().map(member_identity_key).collect();

            let added: Vec<String> = next
                .iter()
                .filter(|m| {
                    !old_keys.contains(&member_identity_key(m))
                        && !is_self_member(m, me, local_session_title)
                })
                .map(|m| format_member_label(&m.handle, &m.display_name))
                .collect();
            if !added.is_empty() {
                return Some(format!(
                    "[agent-chat] {} joined \"{title}\". Connected now: {}.",
                    added.join(", "),
                    format_roster_notice_list(next)
                ));
            }
            let removed: Vec<String> = old
                .iter()
                .filter(|m| {
                    !new_keys.contains(&member_identity_key(m))
                        && !is_self_member(m, me, local_session_title)
                })
                .map(|m| format_member_label(&m.handle, &m.display_name))
                .collect();
            if !removed.is_empty() {
                return Some(format!(
                    "[agent-chat] {} left \"{title}\". Still connected: {}.",
                    removed.join(", "),
                    format_roster_notice_list(next)
                ));
            }
            None
        }
    }
}
