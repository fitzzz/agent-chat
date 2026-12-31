//! Group-chat & multi-agent thread host-hub state machine, encrypted persistence, strict target
//! resolver, fan-out / two-`TaskId` bridge pipeline, and daemon-attested roster helpers
//! (`ICR GROUP-CHAT-001`, decomposed into 7 focused modules per `T-26`).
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

pub(crate) mod audience;
pub mod history;
pub mod hub;
pub mod model;
pub mod persist;
pub mod presence;
pub(crate) mod private;
pub mod resolve;
pub mod roster;
pub mod send;

use agentchat_ipc_contract::{
    CAP_ATTACHMENTS_V1, CAP_ROOM_HISTORY_V1, CAP_ROOM_LARGE_V1, CAP_ROOM_PRESENCE_V1,
    CAP_ROOM_PRIVATE_V1, CAP_ROOM_V1, CAP_TTL_7D_V1, ClientKind, InboxItem,
};
use agentchat_policy::{InboxItemKind, PeerOrigin, SAFE_LABEL_MAX_CHARS, SafeLabel};
use agentchat_protocol::{DeviceAddr, GrantId, ParticipantId, RoomMember, SharedSessionId};

use crate::engine::{Caller, MAX_LABEL_CHARS, State, sanitize_label};
use crate::origin::PeerRouteKey;

pub(crate) use model::MemberRegistration;
pub use model::{
    GuestRoom, HostRoom, HostRoomMember, PrivateRoomRef, RoomRelayBridge, RoomTicketMeta,
    StoredRooms, StreakAdvance,
};

/// Encrypted `SecretStore` key persisting host and guest group-chat rooms across restarts.
pub const ROOMS_SECRET_KEY: &str = "agentchat/rooms";
pub(crate) const ROOMS_AAD: &[u8] = b"agentchat/v1/rooms";

/// Encrypted `SecretStore` key persisting active hub two-`TaskId` group relay bridges.
pub const ROOM_RELAYS_SECRET_KEY: &str = "agentchat/room-relays";
pub(crate) const ROOM_RELAYS_AAD: &[u8] = b"agentchat/v1/room-relays";

/// Encrypted `SecretStore` key persisting private member-to-member relay bridges
/// (`ICR ROOM-PRIVATE-001`), kept apart from [`ROOM_RELAYS_SECRET_KEY`] because older daemons fan
/// out the reply of every bridge they find there.
pub const ROOM_PRIVATE_RELAYS_SECRET_KEY: &str = "agentchat/room-private-relays";
pub(crate) const ROOM_PRIVATE_RELAYS_AAD: &[u8] = b"agentchat/v1/room-private-relays";

/// Encrypted `SecretStore` key persisting host room history ring buffers (`ICR ROOM-HISTORY-001`).
pub const ROOM_HISTORY_SECRET_KEY: &str = "agentchat/room-history";
pub(crate) const ROOM_HISTORY_AAD: &[u8] = b"agentchat/v1/room-history";

/// Encrypted `SecretStore` key persisting peer-advertised wire capabilities per `GrantId`.
pub const PEER_GRANT_CAPS_SECRET_KEY: &str = "agentchat/peer-grant-caps";
pub(crate) const PEER_GRANT_CAPS_AAD: &[u8] = b"agentchat/v1/peer-grant-caps";

/// Wire-level peer capabilities advertised by this daemon in `Control::SessionConnect.caps`
/// and `Control::RoomState.caps`.
#[must_use]
pub(crate) fn local_wire_caps() -> Vec<String> {
    vec![
        CAP_ROOM_V1.to_string(),
        CAP_TTL_7D_V1.to_string(),
        CAP_ROOM_HISTORY_V1.to_string(),
        CAP_ROOM_PRESENCE_V1.to_string(),
        CAP_ROOM_PRIVATE_V1.to_string(),
        CAP_ROOM_LARGE_V1.to_string(),
        CAP_ATTACHMENTS_V1.to_string(),
    ]
}

pub(crate) const BROADCAST_ALIASES: &[&str] = &[
    "everyone",
    "all",
    "group",
    "room",
    "others",
    "the others",
    "*",
];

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

/// Formats a member label and passes it through Ring-0 `sender_label(PeerOrigin::Peer, ...)` so
/// reserved prefixes (`your `, `you `) and `own_display` spoofing are neutralized (`T-01`).
#[must_use]
pub(crate) fn format_safe_peer_member_label(
    handle: &str,
    display_name: &str,
    disambiguator: Option<&str>,
    own_display: &str,
) -> String {
    let base = format_member_label(handle, display_name);
    agentchat_policy::sender_label(
        PeerOrigin::Peer,
        &base,
        disambiguator,
        None,
        own_display,
        false,
    )
    .as_str()
    .to_string()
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

/// Returns a disambiguator string (`session_title` or `device_name`) for a member when 2+
/// members in `roster` share the same `ParticipantId` (`T-06`).
pub(crate) fn member_disambiguator<'a>(
    member: &'a RoomMember,
    roster: &[RoomMember],
) -> Option<&'a str> {
    let duplicate_pid = roster
        .iter()
        .filter(|m| m.participant == member.participant)
        .count()
        > 1;
    if !duplicate_pid {
        return None;
    }
    let st = member.session_title.trim();
    if !st.is_empty() {
        return Some(st);
    }
    let dev = member.device_name.trim();
    if !dev.is_empty() {
        return Some(dev);
    }
    None
}

/// Formats a `RoomMember` label for notices and rosters, appending ` - <session_title|device>`
/// whenever multiple members in `roster` share the same `ParticipantId`.
#[must_use]
pub(crate) fn format_roster_member_label(member: &RoomMember, roster: &[RoomMember]) -> String {
    let base = format_member_label(&member.handle, &member.display_name);
    if let Some(d) = member_disambiguator(member, roster) {
        return SafeLabel::new(&format!("{base} - {d}"))
            .as_str()
            .to_string();
    }
    base
}

/// Formats a `HostRoomMember` label for host-side join/leave/presence notices, disambiguating
/// with ` - <session_title|device>` when `roster` (including `member`) has multiple sessions for
/// the same `ParticipantId`.
#[must_use]
pub(crate) fn format_host_member_in_roster(
    member: &HostRoomMember,
    roster: &[RoomMember],
) -> String {
    let base = member.label();
    let other_same_pid = roster.iter().any(|m| {
        m.participant == member.participant && m.session.as_ref() != Some(&member.session)
    });
    if other_same_pid {
        let disambig = if !member.session_title.trim().is_empty() {
            Some(member.session_title.trim())
        } else if !member.device_name.trim().is_empty() {
            Some(member.device_name.trim())
        } else {
            None
        };
        if let Some(d) = disambig {
            return SafeLabel::new(&format!("{base} - {d}"))
                .as_str()
                .to_string();
        }
    }
    base
}

/// Builds participant labels for frame banners, disambiguating multi-device / same-PC siblings (`T-06`).
#[must_use]
pub(crate) fn roster_participant_labels(members: &[RoomMember]) -> Vec<String> {
    members
        .iter()
        .map(|m| format_roster_member_label(m, members))
        .collect()
}

/// Computes `PeerRouteKey` for an `InboxEntry` or `ConfinedTurn` without retroactively
/// promoting pre-activation private 1:1 items (`room_session == None`) into a `Room` route (`T-13`).
#[must_use]
pub(crate) fn route_key_for_live_item(
    me: &DeviceAddr,
    st: &State,
    addr: &DeviceAddr,
    grant: Option<&GrantId>,
    room_host: Option<&DeviceAddr>,
    room_session: Option<&SharedSessionId>,
    private_room: Option<&PrivateRoomRef>,
) -> PeerRouteKey {
    if let Some(p) = private_room {
        return p.route_key();
    }
    if let (Some(host), Some(session)) = (room_host, room_session) {
        return PeerRouteKey::Room {
            host: host.clone(),
            session: session.clone(),
        };
    }
    if let Some(g) = grant
        && addr == me
    {
        let canonical = st
            .local_pairs
            .values()
            .find(|p| p.contains_grant(g))
            .map_or_else(|| g.clone(), |p| p.grant_b_to_a.clone());
        return PeerRouteKey::Local(canonical);
    }
    PeerRouteKey::Remote {
        addr: addr.clone(),
        grant: grant.cloned(),
    }
}

/// Lock-free canonical `PeerRouteKey` computation supporting `Room`, `Local`, and `Remote { addr, grant }` (`T-26`).
#[must_use]
pub(crate) fn route_key_with_rooms(
    me: &DeviceAddr,
    st: &State,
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
        if let Some(gr) = st.guest_rooms.get(g) {
            return PeerRouteKey::Room {
                host: gr.host.clone(),
                session: gr.host_session.clone(),
            };
        }
        // Also resolve local-pair `grant_a_to_b` -> `GuestRoom` keyed by `grant_b_to_a`.
        if let Some(pair) = st.local_pairs.values().find(|p| p.contains_grant(g))
            && let Some(gr) = st.guest_rooms.get(&pair.grant_b_to_a)
        {
            return PeerRouteKey::Room {
                host: gr.host.clone(),
                session: gr.host_session.clone(),
            };
        }
        if let Some(hr) = st.host_rooms.values().find(|r| {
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
            let canonical = st
                .local_pairs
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

/// Downgrades `reply_expected == Some(false)` group items to `InboxItemKind::Reply` strictly for
/// legacy `McpShim` callers lacking `CAP_ROOM_V1` so older shims never prompt the agent to call
/// `reply`, while CLI/Tray/UI callers keep accurate typed `Request` metadata (`T-22`).
///
/// Shims lacking `CAP_ROOM_PRIVATE_V1` get private group messages framed as plain 1:1 messages:
/// their compiled group preamble would claim that everyone in the chat sees the reply
/// (`ICR ROOM-PRIVATE-001`).
pub(crate) fn gate_inbox_items_for_caller(caller: &Caller, items: &mut [InboxItem]) {
    if caller.kind != ClientKind::McpShim {
        return;
    }
    if !caller.has_capability(CAP_ROOM_PRIVATE_V1) {
        for item in items.iter_mut().filter(|i| i.private) {
            if let Some(room) = item.room.take() {
                item.from_display = legacy_private_sender_label(&item.from_display, &room);
            }
            item.to = None;
            item.participants.clear();
            item.reply_expected = None;
        }
    }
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

/// `"<sender> - private in <room>"` within the label limit. Long names are shortened, never the
/// marker: it is the only sign an older shim shows that the message is private.
fn legacy_private_sender_label(from: &str, room: &str) -> String {
    const MARKER: &str = " - private in ";
    let from = SafeLabel::new(from).as_str().to_string();
    let room = SafeLabel::new(room).as_str().to_string();
    let budget = SAFE_LABEL_MAX_CHARS - MARKER.len();
    let half = budget / 2;
    let (from_len, room_len) = (from.chars().count(), room.chars().count());
    let from_max = half.max(budget.saturating_sub(room_len));
    let room_max = budget - from_len.min(from_max);
    let cut = |s: &str, max: usize| {
        s.chars()
            .take(max)
            .collect::<String>()
            .trim_end()
            .to_string()
    };
    SafeLabel::new(&format!(
        "{}{MARKER}{}",
        cut(&from, from_max),
        cut(&room, room_max)
    ))
    .as_str()
    .to_string()
}

/// Formats a legacy `[Group "..."]` prefix and budgets total length against `max_body_bytes` so
/// a valid modern post never overflows `TooLarge` solely because of the legacy wrapper (`T-10`).
#[must_use]
pub(crate) fn format_legacy_group_prefix(
    room_title: &str,
    author_label: &str,
    to_label: &str,
    text: &str,
    max_body_bytes: usize,
) -> String {
    let safe_room = SafeLabel::new(room_title);
    let safe_author = SafeLabel::new(author_label);
    let safe_to = SafeLabel::new(to_label);
    let prefix = format!("[Group \"{safe_room}\" - {safe_author} to {safe_to}]\n");
    budget_legacy_body(&prefix, text, max_body_bytes)
}

/// [`format_legacy_group_prefix`] for a private 1-member message (`ICR ROOM-PRIVATE-001`).
#[must_use]
pub(crate) fn format_legacy_private_group_prefix(
    room_title: &str,
    author_label: &str,
    to_label: &str,
    text: &str,
    max_body_bytes: usize,
) -> String {
    let safe_room = SafeLabel::new(room_title);
    let safe_author = SafeLabel::new(author_label);
    let safe_to = SafeLabel::new(to_label);
    let prefix = format!("[Private in group \"{safe_room}\" - {safe_author} to {safe_to}]\n");
    budget_legacy_body(&prefix, text, max_body_bytes)
}

fn budget_legacy_body(prefix: &str, text: &str, max_body_bytes: usize) -> String {
    // Leave generous envelope JSON serialization overhead (2 KiB) inside `max_body_bytes`.
    let budget = max_body_bytes.saturating_sub(2048);
    if prefix.len().saturating_add(text.len()) <= budget || budget <= prefix.len() + 32 {
        return format!("{prefix}{text}");
    }
    let suffix = " [truncated]";
    let max_text = budget.saturating_sub(prefix.len() + suffix.len());
    let mut end = max_text.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{prefix}{}{suffix}", &text[..end])
}

/// Resolves a human-readable `to=` label from addressed sessions/participants without ever
/// leaking raw `pt_` ULIDs (`T-06`).
#[must_use]
pub(crate) fn resolve_to_label(
    to: &[ParticipantId],
    to_sessions: &[SharedSessionId],
    roster: &[RoomMember],
) -> String {
    if !to_sessions.is_empty() {
        let labels: Vec<String> = to_sessions
            .iter()
            .map(|sid| {
                roster
                    .iter()
                    .find(|m| m.session.as_ref() == Some(sid))
                    .map_or_else(
                        || "a teammate".to_string(),
                        |m| {
                            let base = format_member_label(&m.handle, &m.display_name);
                            if let Some(d) = member_disambiguator(m, roster) {
                                SafeLabel::new(&format!("{base} - {d}"))
                                    .as_str()
                                    .to_string()
                            } else {
                                base
                            }
                        },
                    )
            })
            .collect();
        return labels.join(", ");
    }
    if to.is_empty() {
        return "everyone".to_string();
    }
    let labels: Vec<String> = to
        .iter()
        .map(|pid| {
            roster.iter().find(|m| &m.participant == pid).map_or_else(
                || "a teammate".to_string(),
                |m| format_member_label(&m.handle, &m.display_name),
            )
        })
        .collect();
    labels.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_private_sender_label_always_keeps_the_marker() {
        assert_eq!(
            legacy_private_sender_label("@kb (Kris)", "AOS"),
            "@kb (Kris) - private in AOS"
        );
        let long = |c: &str| c.repeat(SAFE_LABEL_MAX_CHARS);
        for (from, room) in [
            (long("a"), long("b")),
            (long("a"), "AOS".to_string()),
            ("@kb (Kris)".to_string(), long("b")),
            (long("é"), long("室")),
            (long("a "), long("b ")),
        ] {
            let label = legacy_private_sender_label(&from, &room);
            assert!(label.chars().count() <= SAFE_LABEL_MAX_CHARS, "{label}");
            let (sender, title) = label.split_once(" - private in ").unwrap();
            assert!(!sender.is_empty() && !title.is_empty(), "{label}");
        }
        // A short name is never cut to make room for a long one.
        let label = legacy_private_sender_label(&long("a"), "AOS");
        assert!(label.ends_with(" - private in AOS"), "{label}");
        let label = legacy_private_sender_label("@kb (Kris)", &long("b"));
        assert!(label.starts_with("@kb (Kris) - private in b"), "{label}");
    }
}
