//! Data structures and typed Parameter Objects for group-chat rooms (`ICR GROUP-CHAT-001`, `T-26`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use agentchat_ipc_contract::{AskResult, SentAttachmentSummary, WakePath};
use agentchat_policy::{Cleared, InboundDelivery, OutboundAttachment, PeerOrigin};
use agentchat_ports::{EndpointId, SharedSessionRecord};
use agentchat_protocol::{
    AttachmentRef, ContentRef, DeviceAddr, DeviceId, EnvelopeId, GrantId, Intent, ParticipantId,
    ReasonCode, RoomAuthor, RoomMember, RoomTag, ShareId, SharedSessionId, TaskId, TaskState,
    ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};

use super::audience::RoomWide;
use super::format_member_label;
use crate::engine::{MAX_LABEL_CHARS, sanitize_label};
use crate::origin::PeerRouteKey;

/// Maximum per-member recent reply-optional relay tasks tracked on the hub for guest rollback
/// self-healing (`T-19`).
pub(crate) const MAX_RECENT_OPTIONAL_TASKS_PER_MEMBER: usize = 64;

/// Maximum `legacy_broadcast` bridges retained per legacy member and globally (`T-07`).
pub(crate) const MAX_LEGACY_BRIDGES_PER_MEMBER: usize = 16;
pub(crate) const MAX_LEGACY_BRIDGES_TOTAL: usize = 512;

/// Maximum non-default room thread mappings retained (`T-13`).
pub(crate) const MAX_ROOM_THREADS: usize = 1_024;

/// The two ends of a private 1-member group message (`ICR ROOM-PRIVATE-001`).
///
/// Private tickets, inbox entries, and confined turns carry this INSTEAD of `room_session` /
/// `room_host`, which stay `None`. Daemons before `room_private_v1` decide who sees a reply from
/// `room_session` alone, so after a rollback they treat these records as plain 1:1 traffic and
/// answer only the sender.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateRoomRef {
    /// The group host's device.
    pub host: DeviceAddr,
    /// The host's shared session (canonical room anchor).
    pub session: SharedSessionId,
    /// The other party's member session (`session` itself when the other party is the host).
    pub peer_session: SharedSessionId,
    /// This side's own member session. Two sessions on one computer can both write to the same
    /// member, so the other party alone does not identify the pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_session: Option<SharedSessionId>,
}

impl PrivateRoomRef {
    #[must_use]
    pub(crate) fn route_key(&self) -> PeerRouteKey {
        PeerRouteKey::RoomPrivate {
            host: self.host.clone(),
            session: self.session.clone(),
            peer_session: self.peer_session.clone(),
        }
    }

    /// `true` iff both refer to the same two members of the same group, from either side. When a
    /// side does not know its own session, only the other party can be compared.
    #[must_use]
    pub(crate) fn same_pair(&self, other: &Self) -> bool {
        if self.host != other.host || self.session != other.session {
            return false;
        }
        match (&self.self_session, &other.self_session) {
            (Some(own), Some(other_own)) => {
                (own == other_own && self.peer_session == other.peer_session)
                    || (*own == other.peer_session && self.peer_session == *other_own)
            }
            _ => self.peer_session == other.peer_session,
        }
    }
}

/// Shared group-chat metadata embedded on `Ticket`, `StoredInboundTicket`, and
/// `StoredOutboundTicket` via `#[serde(flatten, default)]` (`T-12`, `T-26`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomTicketMeta {
    /// `true` iff this group-chat ticket is reply-optional (starts in `Cooling`, never
    /// nudges on Stop, never escalates `NoAnswer`; suppresses completed `DaemonNotice` on outbound).
    #[serde(default)]
    pub reply_optional: bool,
    /// Canonical host `SharedSessionId` when this ticket belongs to a group chat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_session: Option<SharedSessionId>,
    /// Host device address when this ticket belongs to a group chat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_host: Option<DeviceAddr>,
    /// Daemon-attested author label (`@handle (Name)`) for group-chat tickets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_author_label: Option<String>,
    /// Daemon-attested addressee label (e.g. `"@alice, @bob"` for subset posts) so `ticket_status`
    /// preserves named subset addressees instead of flipping to `"everyone"` (`T-35` / `AST-005`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_to_label: Option<String>,
    /// Set ONLY on private 1-member group tickets, whose `room_session` and `room_host` stay
    /// `None` (`ICR ROOM-PRIVATE-001`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_room: Option<PrivateRoomRef>,
}

impl RoomTicketMeta {
    #[must_use]
    pub fn is_private(&self) -> bool {
        self.private_room.is_some()
    }

    /// `(room host, room session)` of a public OR private group ticket. Code that decides who may
    /// see something must read `room_session` (public only) or take a `RoomWide` instead.
    #[must_use]
    pub fn room_ref(&self) -> Option<(Option<&DeviceAddr>, &SharedSessionId)> {
        room_ref(
            self.room_host.as_ref(),
            self.room_session.as_ref(),
            self.private_room.as_ref(),
        )
    }

    /// `true` for any public or private group-chat ticket.
    #[must_use]
    pub fn is_room(&self) -> bool {
        self.room_ref().is_some()
    }
}

/// `(room host, room session)` shared by tickets, inbox entries, and confined turns.
pub(crate) fn room_ref<'a>(
    host: Option<&'a DeviceAddr>,
    session: Option<&'a SharedSessionId>,
    private: Option<&'a PrivateRoomRef>,
) -> Option<(Option<&'a DeviceAddr>, &'a SharedSessionId)> {
    match private {
        Some(p) => Some((Some(&p.host), &p.session)),
        None => session.map(|s| (host, s)),
    }
}

/// Outcome of advancing a `HostRoom`'s automatic-chatter streak breaker (`T-15`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreakAdvance {
    /// `true` iff the breaker is currently tripped (`auto_streak > max_streak`) for this post.
    pub tripped: bool,
    /// `true` iff this post crossed the threshold for the first time since last human reset.
    pub emit_notice: bool,
}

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
    /// Set while the member's local agent session is down after an unexpected stop (their
    /// daemon sent `Control::RoomPresence { connected: false }`); they stay in the room and keep
    /// receiving fan-out so they can catch up (ICR ROOM-PRESENCE-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disconnected_since: Option<Timestamp>,
    /// The member's session does not wake automatically, as its daemon last announced. For
    /// same-PC members use [`Self::is_passive_wake`], which reads the live value.
    #[serde(default)]
    pub passive_wake: bool,
}

impl HostRoomMember {
    /// Whether this member's session does not wake automatically.
    #[must_use]
    pub(crate) fn is_passive_wake(&self, st: &crate::engine::State) -> bool {
        match &self.local_endpoint {
            Some(ep) if self.local_pair => st.local_passive_wake.contains(ep),
            _ => self.passive_wake,
        }
    }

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
            session: Some(self.session.clone()),
            disconnected: self.disconnected_since.is_some(),
            private_capable: false,
            passive_wake: self.passive_wake,
            attachments_capable: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRoom {
    pub session: SharedSessionId,
    pub endpoint: EndpointId,
    pub title: String,
    /// Kept serialized as `true` for `N-1` (`v0.128.0`) rollback safety (`T-26`).
    pub group_capable: bool,
    /// Sticky once 2+ guests join group-eligible shares of this session.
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
    /// `ShareId`s issued with `group = true` on this owner session (`T-17`).
    #[serde(default)]
    pub group_shares: BTreeSet<ShareId>,
    #[serde(default)]
    pub members: BTreeMap<GrantId, HostRoomMember>,
    /// Random per-room incarnation epoch so guests resync even if `rev` restarts (`T-19`).
    #[serde(default)]
    pub epoch: u64,
    /// Per-recipient monotonic sequence counters stamped on send (`T-20`).
    #[serde(default)]
    pub next_seq_by_member: BTreeMap<GrantId, u64>,
    /// Bounded LRU (64/member) of recent reply-optional relay tasks for guest rollback detection (`T-19`).
    #[serde(skip)]
    pub recent_optional_tasks: BTreeMap<GrantId, VecDeque<TaskId>>,
    /// Latest monotonic room history sequence recorded in `agentchat/room-history` (`ROOM-HISTORY-001`).
    #[serde(default)]
    pub latest_history_seq: u64,
    /// Set while the host's local agent session is parked offline after an implicit process exit
    /// (harness exit, `SessionEnd`, closed tab); guests stay in the room and see the host as
    /// disconnected until the host resumes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_disconnected_since: Option<Timestamp>,
}

impl HostRoom {
    /// Constructs a new `HostRoom` with a fresh incarnation `epoch` (`T-19`, `T-26`).
    #[must_use]
    pub fn new(session: &SharedSessionRecord, epoch: u64) -> Self {
        Self {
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
            epoch,
            next_seq_by_member: BTreeMap::new(),
            recent_optional_tasks: BTreeMap::new(),
            latest_history_seq: 0,
            host_disconnected_since: None,
        }
    }

    /// Advances the room's automatic-chatter streak breaker (`T-15`):
    /// - `Some(true)`: automated agent post — increments `auto_streak` and checks `max_streak`.
    /// - `Some(false)`: confirmed human post — resets `auto_streak = 0` and `breaker_notified = false`.
    /// - `None`: untagged legacy post — neutral (never resets a tripped breaker).
    pub fn advance_auto_streak(&mut self, auto: Option<bool>, max_streak: u16) -> StreakAdvance {
        match auto {
            Some(true) => {
                self.auto_streak = self.auto_streak.saturating_add(1);
                let tripped = self.auto_streak > max_streak;
                let emit_notice = tripped && !self.breaker_notified;
                if emit_notice {
                    self.breaker_notified = true;
                }
                StreakAdvance {
                    tripped,
                    emit_notice,
                }
            }
            Some(false) => {
                self.auto_streak = 0;
                self.breaker_notified = false;
                StreakAdvance {
                    tripped: false,
                    emit_notice: false,
                }
            }
            None => StreakAdvance {
                tripped: self.auto_streak > max_streak,
                emit_notice: false,
            },
        }
    }

    /// Allocates and returns the next recipient-monotonic sequence number for `member_grant` (`T-20`).
    pub fn next_seq_for_member(&mut self, member_grant: &GrantId) -> u64 {
        let entry = self
            .next_seq_by_member
            .entry(member_grant.clone())
            .or_insert(1);
        let seq = *entry;
        *entry = entry.saturating_add(1);
        seq
    }

    /// Records a reply-optional `relay_task` sent to `member_grant` in the bounded rollback LRU (`T-19`).
    /// Returns the evicted `TaskId` when the 64-entry ring overflows so the caller can remove it
    /// from `st.tickets` without leaking memory (`T-23` / `AST-004`).
    pub fn record_optional_relay_task(
        &mut self,
        member_grant: &GrantId,
        relay_task: TaskId,
    ) -> Option<TaskId> {
        let q = self
            .recent_optional_tasks
            .entry(member_grant.clone())
            .or_default();
        let evicted = if q.len() >= MAX_RECENT_OPTIONAL_TASKS_PER_MEMBER {
            q.pop_front()
        } else {
            None
        };
        q.push_back(relay_task);
        evicted
    }

    /// Consumes `task` if it was a recent reply-optional relay task sent to `member_grant` (`T-19`).
    pub fn take_optional_relay_task(&mut self, member_grant: &GrantId, task: &TaskId) -> bool {
        let Some(q) = self.recent_optional_tasks.get_mut(member_grant) else {
            return false;
        };
        if let Some(pos) = q.iter().position(|t| t == task) {
            q.remove(pos);
            true
        } else {
            false
        }
    }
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
    /// Populated for same-PC `local_pair` guests (and modern `room_v1` guests) for exact self match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_session: Option<SharedSessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_session_title: Option<String>,
    /// Last accepted host incarnation `epoch` (`T-19`).
    #[serde(default)]
    pub epoch: u64,
    /// Per-member muted speakers inside this guest room so muting one teammate never silences others (`T-08`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub muted_members: BTreeSet<ParticipantId>,
    /// Bounded history (cap 16) of retired non-zero host incarnation epochs so delayed old
    /// `RoomState` frames can never flip a room back to a stale epoch (`T-35` / `AST-049`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_epochs: Vec<u64>,
    /// Last room epoch for which a guest auto-pause notice was already emitted (reset on any
    /// non-auto post or epoch change, `T-35` / `OPUS-05`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_pause_notice_epoch: Option<u64>,
    /// Highest host room history sequence observed by this guest (`ROOM-HISTORY-001`).
    #[serde(default)]
    pub last_seen_history_seq: u64,
    /// Bounded LRU (256) of recently observed room `EnvelopeId`s for 7-day mailbox vs replay dedup.
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    pub seen_envelope_ids: VecDeque<EnvelopeId>,
    /// Bounded LRU (256) of non-directed room `EnvelopeId`s already surfaced in a `RoomHistoryReplay`
    /// digest so late-arriving 7-day mailbox copies do not present duplicate items (`F-08`).
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    pub replayed_envelope_ids: VecDeque<EnvelopeId>,
}

/// Maximum recent room `EnvelopeId`s retained per `GuestRoom` for replay deduplication.
pub(crate) const MAX_GUEST_SEEN_ENVELOPES: usize = 256;

impl GuestRoom {
    /// Records `id` in the bounded per-room seen set (returns `true` if newly inserted).
    pub fn record_seen_envelope(&mut self, id: EnvelopeId) -> bool {
        if self.seen_envelope_ids.contains(&id) {
            return false;
        }
        if self.seen_envelope_ids.len() >= MAX_GUEST_SEEN_ENVELOPES {
            self.seen_envelope_ids.pop_front();
        }
        self.seen_envelope_ids.push_back(id);
        true
    }

    /// Records `id` in the bounded per-room replayed set (returns `true` if newly inserted).
    pub fn record_replayed_envelope(&mut self, id: EnvelopeId) -> bool {
        if self.replayed_envelope_ids.contains(&id) {
            return false;
        }
        if self.replayed_envelope_ids.len() >= MAX_GUEST_SEEN_ENVELOPES {
            self.replayed_envelope_ids.pop_front();
        }
        self.replayed_envelope_ids.push_back(id);
        true
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRooms {
    #[serde(default)]
    pub host_rooms: BTreeMap<SharedSessionId, HostRoom>,
    #[serde(default)]
    pub guest_rooms: BTreeMap<GrantId, GuestRoom>,
    #[serde(default)]
    pub announced_room_caps: BTreeSet<GrantId>,
    /// Per-grant wire capability sets confirmed delivered via `SessionConnect` (`F-04`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub announced_wire_caps: BTreeMap<GrantId, BTreeSet<String>>,
    /// Bound account participant for cross-account sign-out isolation (`T-12`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_participant: Option<ParticipantId>,
    /// Bound canonical server URL for cross-server sign-out isolation (`T-12`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    /// Persisted bounded non-default room thread -> `(host, host_session)` mapping (`T-13`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub room_threads: BTreeMap<ThreadId, (DeviceAddr, SharedSessionId)>,
    /// Private pair threads, never shared with the group (`ICR ROOM-PRIVATE-001`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub private_threads: BTreeMap<ThreadId, PrivateRoomRef>,
    /// Wire capabilities this host actually announced to each member in `RoomState.caps`, so an
    /// upgraded host re-announces once even when the member upgraded first
    /// (`ICR ROOM-PRIVATE-001`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub host_announced_wire_caps: BTreeMap<GrantId, BTreeSet<String>>,
}

fn default_true() -> bool {
    true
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
    /// Kept serialized as `String::new()` for `N-1` (`v0.128.0`) rollback safety while never
    /// persisting peer plaintext (`T-07`, `T-26`).
    #[serde(default)]
    pub question_text: String,
    /// `true` when this bridge tracks a plain v1 broadcast copy sent to a legacy guest so its
    /// `Reply` can be fanned out as a group post.
    #[serde(default)]
    pub legacy_broadcast: bool,
    /// Bridge creation timestamp for TTL expiration sweeping (`T-07`).
    #[serde(default)]
    pub created_at: Timestamp,
    /// Actual send grant (`target_member.send_grant()`) so local-pair bridges survive restart (`T-11`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_send_grant: Option<GrantId>,
    /// Bound account participant for sign-out isolation (`T-12`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_participant: Option<ParticipantId>,
    /// Bound server URL for sign-out isolation (`T-12`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    /// `true` once the forwarded request was durably enqueued to the target member (`T-24` / `AST-036`).
    /// Pre-patch persisted records default to `true`.
    #[serde(default = "default_true")]
    pub forwarded: bool,
    /// Terminal status awaiting durable enqueue back to the asker (`T-08` / `AST-064`, `T-24` / `AST-037`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_terminal: Option<(TaskState, Option<ReasonCode>)>,
    /// `true` for a private member-to-member relay (`ICR ROOM-PRIVATE-001`). Such bridges live
    /// ONLY in `agentchat/room-private-relays`: an older daemon would read this record from
    /// `agentchat/room-relays`, ignore the flag, and show the reply to the group.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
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
    /// The member's session stopped unexpectedly (`ICR ROOM-PRESENCE-001`).
    pub disconnected: bool,
    /// The member's daemon marks private messages as private (`ICR ROOM-PRIVATE-001`).
    pub private_capable: bool,
    /// The member's daemon supports E2EE file attachments (`ICR ATTACH-001`).
    pub attachments_capable: bool,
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
    /// Formats `target`'s label within this room, appending ` - <session_title|device_name>` when
    /// multiple members in this room share `target.participant` (`FIX-C9` / `ASTRA-08`).
    #[must_use]
    pub fn format_target_label(&self, target: &RoomTargetMember) -> String {
        let base = target.label();
        let same_pid_count = self
            .other_members
            .iter()
            .filter(|m| m.participant == target.participant)
            .count()
            + usize::from(self.is_host && self.host.participant == target.participant);
        if same_pid_count > 1 {
            let disambig = if !target.session_title.trim().is_empty() {
                Some(target.session_title.trim())
            } else if !target.device_name.trim().is_empty() {
                Some(target.device_name.trim())
            } else {
                None
            };
            if let Some(d) = disambig {
                return agentchat_policy::SafeLabel::new(&format!("{base} - {d}"))
                    .as_str()
                    .to_string();
            }
        }
        base
    }

    #[must_use]
    pub fn private_ref(&self, peer_session: SharedSessionId) -> PrivateRoomRef {
        PrivateRoomRef {
            host: self.host.clone(),
            session: self.session.clone(),
            peer_session,
            // A guest's own session is not part of this view; `private.rs` fills it in.
            self_session: self.is_host.then(|| self.session.clone()),
        }
    }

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

    /// Route key of this target. `None` for a private message that does not name exactly one
    /// member with a known session (`ICR ROOM-PRIVATE-001`).
    #[must_use]
    pub fn route_key(&self, private: bool) -> Option<PeerRouteKey> {
        if !private {
            return Some(self.room().route_key());
        }
        match self {
            Self::Directed { room, target } => {
                Some(room.private_ref(target.member_session.clone()?).route_key())
            }
            Self::Broadcast { .. } | Self::Subset { .. } => None,
        }
    }
}

/// Classification of a room message delivery (`T-26`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeliveryClass {
    /// Addressed to one member who owes a `reply` (`reply_expected = true, quiet = false`).
    Directed,
    /// Broadcast or reply-optional copy (`reply_expected = false, quiet = false`).
    Optional,
    /// Quiet bystander ride-along (`reply_expected = false, quiet = true`).
    QuietRideAlong,
}

impl DeliveryClass {
    #[must_use]
    pub const fn reply_expected(self) -> bool {
        matches!(self, Self::Directed)
    }

    #[must_use]
    pub const fn quiet(self) -> bool {
        matches!(self, Self::QuietRideAlong)
    }
}

/// Compiler-checked bundle of message body parts copied across room send, hub relay, and
/// history sites so attachments are never silently dropped during copy (`ICR ATTACH-001` WP5).
#[derive(Clone, Copy, Debug)]
pub(crate) struct MessageParts<'a> {
    pub text: &'a str,
    pub refs: &'a [ContentRef],
    pub attachments: &'a [AttachmentRef],
}

/// Typed Parameter Object for `Engine::hub_fanout_members` (`T-26`).
pub(crate) struct FanoutSpec<'a> {
    /// Proof that this message is not private (`ICR ROOM-PRIVATE-001`).
    pub proof: RoomWide,
    pub room_session: &'a SharedSessionId,
    pub room_title: &'a str,
    pub thread: &'a ThreadId,
    pub author: Option<&'a RoomAuthor>,
    pub author_label: &'a str,
    pub to_participants: &'a [ParticipantId],
    pub to_sessions: &'a [SharedSessionId],
    pub to_label: &'a str,
    pub parts: MessageParts<'a>,
    /// Policy-cleared local outbound attachments (when host originated the attachments).
    pub cleared_attachments: &'a [Cleared<OutboundAttachment>],
    /// Policy-cleared inbound delivery (when hub is relaying a guest's attachments via `HubRelay`).
    pub relay_delivery: Option<&'a Cleared<InboundDelivery>>,
    pub intent: Intent,
    pub delivery_class: DeliveryClass,
    pub auto: bool,
    pub in_reply_to: Option<TaskId>,
    pub recipients: &'a [HostRoomMember],
    pub exclude_grant: Option<&'a GrantId>,
    /// Set on `legacy_broadcast` reply fan-out so two legacy guests never ping-pong (`T-15`).
    pub skip_legacy_recipients: bool,
}

/// Per-recipient delivery outcome summary returned by `Engine::hub_fanout_members` (`T-10`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FanoutReport {
    pub delivered_labels: Vec<String>,
    pub delivered_grants: Vec<GrantId>,
    pub delivered_envelopes: Vec<(GrantId, EnvelopeId)>,
    pub pruned_grants: Vec<GrantId>,
    pub attachments_omitted_for: Vec<String>,
}

/// Typed Parameter Object for `Engine::host_room_register_member` (`T-26`).
pub(crate) struct MemberRegistration<'a> {
    pub owner_session: &'a SharedSessionRecord,
    pub share: &'a ShareId,
    pub grant: &'a GrantId,
    pub peer: &'a DeviceAddr,
    pub pinned_display: &'a str,
    pub device_name: &'a str,
    pub member_session: &'a SharedSessionId,
    pub session_title: &'a str,
    pub legacy: bool,
    pub local_pair: bool,
    pub outbound_grant: Option<GrantId>,
    pub local_endpoint: Option<EndpointId>,
    /// The member's `room_private_v1` support changed with this connect, so the roster must be
    /// broadcast again (`ICR ROOM-PRIVATE-001`).
    pub private_caps_changed: bool,
    /// The member's `room_large_v1` support changed with this connect, so in rooms exceeding
    /// `LEGACY_ROOM_MAX_MEMBERS` the member needs an updated roster immediately (`FIX-C7`).
    pub large_caps_changed: bool,
    /// The member's `attachments_v1` support changed with this connect, so the roster must be
    /// broadcast again (`ICR ATTACH-001`).
    pub attachments_caps_changed: bool,
}

/// Typed Parameter Object for `Engine::deliver_room_entry_to_host_endpoint` (`T-26`).
pub(crate) struct HostDeliverySpec<'a> {
    pub room: &'a HostRoom,
    pub delivery: &'a Cleared<InboundDelivery>,
    pub local_task: TaskId,
    pub from_label: &'a str,
    pub to_label: &'a str,
    pub participants: Vec<String>,
    pub room_tag: RoomTag,
    pub delivery_class: DeliveryClass,
    /// `true` when the local owner just explicitly approved a hub transit hold (`T-03` / `AST-050`),
    /// routing a host-directed ask straight to `approve_live` without re-holding in `AskMeFirst`.
    pub owner_approved: bool,
    /// The sender's member session when this is a private message (`ICR ROOM-PRIVATE-001`).
    pub private_peer: Option<SharedSessionId>,
}

/// Three-way outcome of delivering a room entry to the host's local endpoint (`T-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostDeliveryOutcome {
    /// Entry was delivered (live, auto-answered, or human-only note).
    Delivered,
    /// Host session was stopped or missing (no delivery occurred).
    Skipped,
    /// Local durable persistence failed (caller should retry).
    PersistFailed,
}

/// Parameter object for `AskResult::posted` (`T-26`).
pub(crate) struct PostedAskOutcome {
    pub ticket: TaskId,
    pub thread: ThreadId,
    pub state: TaskState,
    pub wake: WakePath,
    pub has_active_interest: bool,
    pub guidance: Option<String>,
    pub posted_to: Vec<String>,
    pub room_title: Option<String>,
    pub to: Option<String>,
    pub participants: Vec<String>,
    pub sent_attachments: Vec<SentAttachmentSummary>,
    pub attachments_omitted_for: Vec<String>,
}

/// Ergonomic `AskResult` constructors for group-chat rejection and broadcast/subset posts (`T-26`).
pub(crate) trait AskResultExt {
    fn rejected(
        ticket: TaskId,
        thread: ThreadId,
        reason: ReasonCode,
        wake: WakePath,
        has_active_interest: bool,
        room_title: Option<String>,
        guidance: Option<String>,
    ) -> AskResult;

    fn posted(outcome: PostedAskOutcome) -> AskResult;
}

impl AskResultExt for AskResult {
    fn rejected(
        ticket: TaskId,
        thread: ThreadId,
        reason: ReasonCode,
        wake: WakePath,
        has_active_interest: bool,
        room_title: Option<String>,
        guidance: Option<String>,
    ) -> AskResult {
        AskResult {
            ticket,
            thread,
            state: TaskState::Rejected,
            reply_text: None,
            provenance: None,
            reason: Some(reason),
            wake,
            has_active_interest,
            turns_remaining: None,
            reply_source: PeerOrigin::Peer,
            reply_from: None,
            guidance,
            preamble_own: None,
            preamble_peer: None,
            posted_to: Vec::new(),
            room_title,
            to: None,
            participants: Vec::new(),
            private: false,
            recipient_passive_wake: false,
            sent_attachments: Vec::new(),
            reply_attachments: Vec::new(),
            attachments_omitted_for: Vec::new(),
        }
    }

    fn posted(outcome: PostedAskOutcome) -> AskResult {
        AskResult {
            ticket: outcome.ticket,
            thread: outcome.thread,
            state: outcome.state,
            reply_text: None,
            provenance: None,
            reason: None,
            wake: outcome.wake,
            has_active_interest: outcome.has_active_interest,
            turns_remaining: None,
            reply_source: PeerOrigin::Peer,
            reply_from: None,
            guidance: outcome.guidance,
            preamble_own: None,
            preamble_peer: None,
            posted_to: outcome.posted_to,
            room_title: outcome.room_title,
            to: outcome.to,
            participants: outcome.participants,
            private: false,
            recipient_passive_wake: false,
            sent_attachments: outcome.sent_attachments,
            reply_attachments: Vec::new(),
            attachments_omitted_for: outcome.attachments_omitted_for,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{StoredInboundTicket, StoredOutboundTicket};
    use agentchat_protocol::{DeviceId, Intent, ParticipantId, ShareId};

    /// ICR ROOM-PRIVATE-001: a v0.142 daemon reading a private record after a rollback must see
    /// plain 1:1 traffic, because it shows the group every reply whose record has `room_session`.
    #[test]
    fn v0142_daemons_read_private_records_as_one_to_one() {
        #[derive(Deserialize)]
        struct RoomTicketMetaV142 {
            #[serde(default)]
            reply_optional: bool,
            #[serde(default)]
            room_session: Option<SharedSessionId>,
            #[serde(default)]
            room_host: Option<DeviceAddr>,
        }
        #[derive(Deserialize)]
        struct StoredTicketV142 {
            #[serde(flatten, default)]
            room: RoomTicketMetaV142,
        }
        let id = |n: u8| [n; 10];
        let host = DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(1, id(1)),
            device: DeviceId::from_timestamp_and_random(1, id(2)),
        };
        let session = SharedSessionId::from_timestamp_and_random(1, id(3));
        let stored = |room: RoomTicketMeta| StoredOutboundTicket {
            thread: ThreadId::from_timestamp_and_random(1, id(4)),
            peer: host.clone(),
            grant: GrantId::from_timestamp_and_random(1, id(5)),
            session: Some(session.clone()),
            endpoint: None,
            intent: Intent::Ask,
            created_at: Timestamp(1),
            reply_from: None,
            room,
        };
        let private = stored(RoomTicketMeta {
            room_author_label: Some("@kb (Kris)".into()),
            private_room: Some(PrivateRoomRef {
                host: host.clone(),
                session: session.clone(),
                peer_session: SharedSessionId::from_timestamp_and_random(1, id(6)),
                self_session: Some(session.clone()),
            }),
            ..RoomTicketMeta::default()
        });
        let json = serde_json::to_value(&private).unwrap();
        let old: StoredTicketV142 = serde_json::from_value(json.clone()).unwrap();
        assert!(!old.room.reply_optional);
        assert_eq!(old.room.room_session, None);
        assert_eq!(old.room.room_host, None);
        assert_eq!(
            serde_json::from_value::<StoredOutboundTicket>(json).unwrap(),
            private
        );

        // Public records gain no key, and v0.142 records load as not private.
        let public = stored(RoomTicketMeta {
            room_session: Some(session.clone()),
            room_host: Some(host.clone()),
            ..RoomTicketMeta::default()
        });
        let json = serde_json::to_value(&public).unwrap();
        assert!(json.get("private_room").is_none());
        let loaded: StoredOutboundTicket = serde_json::from_value(json).unwrap();
        assert!(!loaded.room.is_private());
        let rooms = serde_json::to_value(StoredRooms::default()).unwrap();
        assert!(rooms.get("private_threads").is_none());
        assert!(rooms.get("host_announced_wire_caps").is_none());
    }

    #[test]
    fn same_pair_matches_two_members_from_either_side_only() {
        let sid = |n: u8| SharedSessionId::from_timestamp_and_random(1, [n; 10]);
        let pair = |own: Option<u8>, peer: u8| PrivateRoomRef {
            host: DeviceAddr {
                participant: ParticipantId::from_timestamp_and_random(1, [1; 10]),
                device: DeviceId::from_timestamp_and_random(1, [2; 10]),
            },
            session: sid(9),
            peer_session: sid(peer),
            self_session: own.map(sid),
        };
        assert!(pair(Some(3), 4).same_pair(&pair(Some(3), 4)));
        assert!(pair(Some(3), 4).same_pair(&pair(Some(4), 3)));
        assert!(!pair(Some(3), 4).same_pair(&pair(Some(5), 4)));
        assert!(!pair(Some(3), 4).same_pair(&pair(Some(3), 5)));
        // Without its own session a side can only compare the other party.
        assert!(pair(None, 4).same_pair(&pair(Some(3), 4)));
        assert!(!pair(None, 3).same_pair(&pair(Some(3), 4)));
        let mut elsewhere = pair(Some(3), 4);
        elsewhere.session = sid(8);
        assert!(!pair(Some(3), 4).same_pair(&elsewhere));
        // Turns are scoped per endpoint, so the route key does not carry the own session.
        assert_eq!(pair(Some(3), 4).route_key(), pair(Some(5), 4).route_key());
    }

    #[test]
    fn v0128_persisted_room_and_ticket_fixtures_round_trip() {
        let p_host = ParticipantId::from_timestamp_and_random(1_765_000_000_000, [1; 10]);
        let d_host = DeviceId::from_timestamp_and_random(1_765_000_000_000, [2; 10]);
        let p_guest = ParticipantId::from_timestamp_and_random(1_765_000_000_000, [3; 10]);
        let d_guest = DeviceId::from_timestamp_and_random(1_765_000_000_000, [4; 10]);
        let s_host = SharedSessionId::from_timestamp_and_random(1_765_000_000_000, [5; 10]);
        let s_guest = SharedSessionId::from_timestamp_and_random(1_765_000_000_000, [6; 10]);
        let sh = ShareId::from_timestamp_and_random(1_765_000_000_000, [7; 10]);
        let g = GrantId::from_timestamp_and_random(1_765_000_000_000, [8; 10]);
        let th = ThreadId::from_timestamp_and_random(1_765_000_000_000, [9; 10]);
        let tk1 = TaskId::from_timestamp_and_random(1_765_000_000_000, [10; 10]);
        let tk2 = TaskId::from_timestamp_and_random(1_765_000_000_000, [11; 10]);

        // Exact v0.128.0 StoredRooms fixture (omitting all new T-12/T-13/T-19/T-20 fields).
        let stored_rooms_json = serde_json::json!({
            "host_rooms": {
                s_host.as_str(): {
                    "session": s_host,
                    "endpoint": "ep-1",
                    "title": "Design Review",
                    "group_capable": true,
                    "group_shares": [sh],
                    "active": true,
                    "rev": 3,
                    "next_seq": 10,
                    "default_thread": th,
                    "auto_streak": 2,
                    "auto_paused": false,
                    "members": {
                        g.as_str(): {
                            "grant": g,
                            "share": sh,
                            "participant": p_guest,
                            "device": d_guest,
                            "handle": "kb",
                            "display_name": "Kris",
                            "device_name": "mac",
                            "session": s_guest,
                            "session_title": "kris-session",
                            "legacy": false,
                            "join_order": 1,
                            "local_pair": false
                        }
                    }
                }
            },
            "guest_rooms": {
                g.as_str(): {
                    "grant": g,
                    "host": { "participant": p_host, "device": d_host },
                    "host_session": s_host,
                    "local_endpoint": "ep-2",
                    "rev": 3,
                    "title": "Design Review",
                    "default_thread": th,
                    "last_seq": 9,
                    "members": [{
                        "participant": p_host,
                        "device": d_host,
                        "handle": "fitz",
                        "display_name": "Fitz",
                        "device_name": "box",
                        "session_title": "Design Review",
                        "host": true,
                        "legacy": false
                    }]
                }
            },
            "announced_room_caps": [g]
        });
        let rooms: StoredRooms = serde_json::from_value(stored_rooms_json).unwrap();
        assert_eq!(rooms.host_rooms.len(), 1);
        let hr = rooms.host_rooms.get(&s_host).unwrap();
        assert!(hr.group_capable);
        assert_eq!(hr.epoch, 0);
        assert!(hr.next_seq_by_member.is_empty());
        assert_eq!(rooms.guest_rooms.len(), 1);
        let gr = rooms.guest_rooms.get(&g).unwrap();
        assert_eq!(gr.epoch, 0);
        assert!(gr.muted_members.is_empty());
        assert!(gr.members[0].session.is_none());
        // Serialized HostRoom preserves `group_capable = true` for N-1 rollback safety.
        let reencoded = serde_json::to_value(hr).unwrap();
        assert_eq!(reencoded["group_capable"], serde_json::Value::Bool(true));

        // Exact v0.128.0 RoomRelayBridge fixture (with legacy `question_text`, without new fields).
        let bridge_json = serde_json::json!({
            "room_session": s_host,
            "hub_task": tk1,
            "asker_task": tk2,
            "asker_grant": g,
            "asker_device": { "participant": p_guest, "device": d_guest },
            "asker_author": {
                "participant": p_guest,
                "device": d_guest,
                "handle": "kb",
                "display_name": "Kris",
                "session_title": "kris-session"
            },
            "target_grant": g,
            "target_device": { "participant": p_host, "device": d_host },
            "target_author": {
                "participant": p_host,
                "device": d_host,
                "handle": "fitz",
                "display_name": "Fitz",
                "session_title": "Design Review"
            },
            "thread": th,
            "question_text": "legacy text",
            "legacy_broadcast": false
        });
        let mut bridge: RoomRelayBridge = serde_json::from_value(bridge_json).unwrap();
        assert_eq!(bridge.created_at, Timestamp(0));
        assert!(bridge.target_send_grant.is_none());
        // Rollback-safe empty question_text still serializes as "" for v0.128.0 readers.
        bridge.question_text.clear();
        let bridge_reencoded = serde_json::to_value(&bridge).unwrap();
        assert_eq!(bridge_reencoded["question_text"], serde_json::json!(""));

        // Exact v0.128.0 StoredOutboundTicket & StoredInboundTicket fixtures (flat RoomTicketMeta).
        let out_ticket_json = serde_json::json!({
            "task": tk1,
            "thread": th,
            "peer": { "participant": p_host, "device": d_host },
            "grant": g,
            "endpoint": "ep-2",
            "intent": "ask",
            "seq": 1,
            "created_at": 1_765_000_000_000u64,
            "reply_optional": true,
            "room_session": s_host,
            "room_host": { "participant": p_host, "device": d_host },
            "room_author_label": "@fitz (Fitz)"
        });
        let out_tk: StoredOutboundTicket = serde_json::from_value(out_ticket_json).unwrap();
        assert!(out_tk.room.reply_optional);
        assert_eq!(out_tk.room.room_session, Some(s_host.clone()));
        assert_eq!(
            out_tk.room.room_author_label.as_deref(),
            Some("@fitz (Fitz)")
        );
        assert_eq!(out_tk.intent, Intent::Ask);
        // Re-serializing keeps flat keys for v0.128.0 rollback compat.
        let out_re = serde_json::to_value(&out_tk).unwrap();
        assert_eq!(out_re["reply_optional"], serde_json::json!(true));
        assert_eq!(out_re["room_session"], serde_json::json!(s_host));

        let in_ticket_json = serde_json::json!({
            "task": tk2,
            "thread": th,
            "peer": { "participant": p_guest, "device": d_guest },
            "grant": g,
            "session": s_host,
            "endpoint": "ep-1",
            "intent": "ask",
            "seq": 2,
            "created_at": 1_765_000_000_000u64,
            "live_approved": false,
            "reply_optional": true,
            "room_session": s_host
        });
        let in_tk: StoredInboundTicket = serde_json::from_value(in_ticket_json).unwrap();
        assert!(in_tk.room.reply_optional);
        assert_eq!(in_tk.room.room_session, Some(s_host));
    }
}
