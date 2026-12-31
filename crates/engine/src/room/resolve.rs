//! Active room views, strict target resolution (`<room>/<member>`, CSV, 1:1 collision checks,
//! Unicode lowercase), `PreToolUse` route-key resolution, and authenticated repeat-digest hashing
//! (`T-06`, `T-09`, `T-13`, `T-20`).

use std::collections::{BTreeMap, BTreeSet};

use agentchat_crypto::audit_chain_next;
use agentchat_ipc_contract::{
    GroupChatSummary, PeerDeviceSummary, PeerSummary, has_misplaced_private_selector,
    split_private_selector, to_private_selector,
};
use agentchat_ports::{EndpointId, ReceivedShareRecord};
use agentchat_protocol::{
    DeviceAddr, EnvelopeHeader, GrantId, ParticipantId, Request, SharedSessionId, ThreadId,
};

use super::model::{
    ActiveRoomView, GuestRoom, HostRoom, HostRoomMember, ResolvedRoomTarget, RoomTargetMember,
};
use super::private::member_private_capable;
use super::roster::is_self_member;
use super::{BROADCAST_ALIASES, format_member_label, route_key_for_live_item};
use crate::engine::{Engine, EngineError};
use crate::live::ConfinedTurn;
use crate::origin::PeerRouteKey;

fn member_matches_tier1(m: &RoomTargetMember, token: &str) -> bool {
    m.participant.as_str() == token
        || m.device.as_str() == token
        || m.member_session
            .as_ref()
            .is_some_and(|s| s.as_str() == token)
}

fn folded_variants(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = vec![crate::ask::fold_peer_text(trimmed)];
    if let Some(safe) = crate::ask::safe_label_variant(trimmed) {
        let folded = crate::ask::fold_peer_text(&safe);
        if !out.contains(&folded) {
            out.push(folded);
        }
    }
    out
}

fn member_single_keys_lower(m: &RoomTargetMember) -> Vec<String> {
    let mut keys = Vec::new();
    let h = crate::ask::fold_peer_text(m.handle.trim().trim_start_matches('@'));
    if !h.is_empty() {
        keys.push(h.clone());
        keys.push(format!("@{h}"));
    }
    keys.extend(folded_variants(&m.display_name));
    keys.extend(folded_variants(&m.device_name));
    keys.extend(folded_variants(&m.session_title));
    keys.push(m.participant.as_str().to_lowercase());
    keys.push(crate::ask::fold_peer_text(&m.label()));
    keys
}

fn member_matches_tier2(m: &RoomTargetMember, token_lower: &str) -> bool {
    let h = crate::ask::fold_peer_text(m.handle.trim().trim_start_matches('@'));
    let dns = folded_variants(&m.display_name);
    let devs = folded_variants(&m.device_name);
    let sts = folded_variants(&m.session_title);

    if !h.is_empty() && (token_lower == h || token_lower == format!("@{h}")) {
        return true;
    }
    if dns.iter().any(|dn| token_lower == dn) {
        return true;
    }
    if devs.iter().any(|dev| token_lower == dev) {
        return true;
    }
    let base_label = crate::ask::fold_peer_text(&m.label());
    if token_lower == base_label {
        return true;
    }
    for st in &sts {
        if (!m.host && token_lower == st) || token_lower == format!("{base_label} - {st}") {
            return true;
        }
        if !h.is_empty()
            && (token_lower == format!("{h}/{st}") || token_lower == format!("@{h}/{st}"))
        {
            return true;
        }
        if dns.iter().any(|dn| token_lower == format!("{dn}/{st}")) {
            return true;
        }
    }
    for dev in &devs {
        if token_lower == format!("{base_label} - {dev}") {
            return true;
        }
        if !h.is_empty()
            && (token_lower == format!("{h}/{dev}") || token_lower == format!("@{h}/{dev}"))
        {
            return true;
        }
        if dns.iter().any(|dn| token_lower == format!("{dn}/{dev}")) {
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
    let token_lower = crate::ask::fold_peer_text(trimmed);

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
                    let qual = if !m.session_title.is_empty() {
                        m.session_title.as_str()
                    } else if !m.device_name.is_empty() {
                        m.device_name.as_str()
                    } else {
                        m.device.as_str()
                    };
                    // Siblings can share every name, so always show an ID that selects one.
                    match &m.member_session {
                        Some(session) => format!("{} ({qual}, `{session}`)", m.label()),
                        None => format!("{} ({qual})", m.label()),
                    }
                })
                .collect();
            Err(EngineError::Invalid(format!(
                "multiple members match \"{query}\": {}; specify name/computer or session id",
                options.join(", ")
            )))
        }
    }
}

fn room_matches_thread(
    room: &ActiveRoomView,
    thread_hint: &ThreadId,
    room_threads: &BTreeMap<ThreadId, (DeviceAddr, SharedSessionId)>,
) -> bool {
    if room.default_thread.as_ref() == Some(thread_hint) {
        return true;
    }
    room_threads
        .get(thread_hint)
        .is_some_and(|(h, s)| h == &room.host && s == &room.session)
}

fn disambiguate_rooms(
    rooms: Vec<ActiveRoomView>,
    thread_hint: Option<&ThreadId>,
    room_threads: &BTreeMap<ThreadId, (DeviceAddr, SharedSessionId)>,
) -> Result<ActiveRoomView, EngineError> {
    if rooms.len() == 1 {
        return Ok(rooms.into_iter().next().unwrap_or_else(|| unreachable!()));
    }
    if let Some(th) = thread_hint {
        let narrowed: Vec<ActiveRoomView> = rooms
            .iter()
            .filter(|r| room_matches_thread(r, th, room_threads))
            .cloned()
            .collect();
        if narrowed.len() == 1 {
            return Ok(narrowed
                .into_iter()
                .next()
                .unwrap_or_else(|| unreachable!()));
        }
    }
    // `T-35` (`AST-056`): include stable `<room_session_id>/everyone` selectors so colliding
    // titles always yield unambiguous suggestions.
    let titles: Vec<String> = rooms
        .iter()
        .map(|r| format!("\"{}\" (`{}/everyone`)", r.title, r.session))
        .collect();
    Err(EngineError::Invalid(format!(
        "multiple group chats are active: {}; specify `<session_id>/everyone`, the chat title, or a member name",
        titles.join(", ")
    )))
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

impl Engine {
    /// Authenticated author-aware G9 repeat digest (`T-09`): trusts `room.author` ONLY when
    /// `room_binding_for_inbound` verifies the envelope belongs to a real `GuestRoom`, and hashes
    /// `(speaker_participant, speaker_device, room_session, text)` so two devices of the same
    /// participant never collide.
    pub(crate) fn request_repeat_digest(&self, header: &EnvelopeHeader, req: &Request) -> [u8; 32] {
        let Some(room) = &req.room else {
            return audit_chain_next(&self.inner.identity.view_key, req.text.as_bytes());
        };
        let verified_guest = self
            .room_binding_for_inbound(header, &room.session)
            .is_some();
        let (speaker_pid, speaker_dev, speaker_session_title) = if verified_guest {
            match &room.author {
                Some(a) => (
                    a.participant.as_str(),
                    a.device.as_str(),
                    a.session_title.as_str(),
                ),
                None => (
                    header.from.participant.as_str(),
                    header.from.device.as_str(),
                    "",
                ),
            }
        } else {
            (
                header.from.participant.as_str(),
                header.from.device.as_str(),
                "",
            )
        };
        // Identical private text to two members is two different messages, not a repeat loop
        // (`ICR ROOM-PRIVATE-001`). Distinct sibling bots on one shared device also carry distinct
        // `author.session_title`, so 3 sibling bots replying `"Done."` never trip G9 (`FIX-C10`).
        let private_peer = room.private.as_ref().map_or("", |p| p.peer.as_str());
        let mut buf = Vec::with_capacity(
            speaker_pid.len()
                + speaker_dev.len()
                + speaker_session_title.len()
                + room.session.as_str().len()
                + private_peer.len()
                + req.text.len()
                + 5,
        );
        buf.extend_from_slice(speaker_pid.as_bytes());
        buf.push(0);
        buf.extend_from_slice(speaker_dev.as_bytes());
        buf.push(0);
        buf.extend_from_slice(speaker_session_title.as_bytes());
        buf.push(0);
        buf.extend_from_slice(room.session.as_str().as_bytes());
        buf.push(0);
        if !private_peer.is_empty() {
            buf.extend_from_slice(private_peer.as_bytes());
            buf.push(0);
        }
        buf.extend_from_slice(req.text.as_bytes());
        audit_chain_next(&self.inner.identity.view_key, &buf)
    }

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
                    disconnected: m.disconnected_since.is_some(),
                    private_capable: member_private_capable(&st, m),
                    attachments_capable: super::roster::member_attachments_capable(&st, m),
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
            let other_members = room
                .members
                .iter()
                .filter(|m| {
                    !is_self_member(
                        m,
                        &me,
                        room.self_session.as_ref(),
                        room.self_session_title.as_deref(),
                    )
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
                    member_session: m.session.clone(),
                    disconnected: m.disconnected,
                    private_capable: m.private_capable,
                    attachments_capable: m.attachments_capable,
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

    /// Returns `true` iff `grant` belongs to any active `HostRoom` member or `GuestRoom`.
    pub(crate) fn is_grant_in_active_room(&self, grant: &GrantId) -> bool {
        let st = self.state();
        if Self::guest_room_key_for_grant(&st, grant).is_some() {
            return true;
        }
        st.host_rooms.values().any(|r| {
            r.active
                && (r.members.contains_key(grant)
                    || r.members
                        .values()
                        .any(|m| m.outbound_grant.as_ref() == Some(grant)))
        })
    }

    /// Strict group-chat target resolver (`PLAN.md §5.2`, `T-06`, `T-13`).
    /// Returns `Ok(None)` when `query` does not target an active group chat so `Engine::ask`
    /// falls back to unchanged 1:1 `resolve_peer`.
    ///
    /// Also supports explicit `<room_title>/<member>` and `<room_session_id>/<member>` syntax
    /// (`T-13`). Returns `(ResolvedRoomTarget, is_explicit_room_selector)` so callers know whether
    /// to check for 1:1 collisions.
    pub(crate) fn resolve_room_target_inner(
        &self,
        caller_ep: Option<&EndpointId>,
        query: &str,
        thread_hint: Option<&ThreadId>,
    ) -> Result<Option<(ResolvedRoomTarget, bool)>, EngineError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let rooms = self.active_rooms_for_endpoint(caller_ep);
        if rooms.is_empty() {
            return Ok(None);
        }
        let room_threads = {
            let st = self.state();
            let mut threads = st.room_threads.clone();
            threads.extend(
                st.private_threads
                    .iter()
                    .map(|(th, p)| (th.clone(), (p.host.clone(), p.session.clone()))),
            );
            threads
        };
        let q_lower = crate::ask::fold_peer_text(trimmed);

        // 1. Broadcast aliases (`everyone`, `all`, `group`, `room`, `others`, `the others`, `*`).
        if BROADCAST_ALIASES.contains(&q_lower.as_str()) {
            let room = disambiguate_rooms(rooms, thread_hint, &room_threads)?;
            let targets = room.other_members.clone();
            return Ok(Some((
                ResolvedRoomTarget::Broadcast { room, targets },
                true,
            )));
        }

        // 1b. Explicit `<room_title>/<member>` or `<room_session_id>/<member>` syntax (`T-13`).
        // Try `split_once('/')` first (preserving `<room>/<handle>/<device>`), then fall back to
        // `rsplit_once('/')` so rooms whose own title contains `/` (e.g. `API/Web/everyone`) also
        // resolve cleanly.
        let mut slash_splits: Vec<(&str, &str)> = Vec::new();
        if let Some(pair) = trimmed.split_once('/') {
            slash_splits.push(pair);
        }
        if let Some(pair) = trimmed.rsplit_once('/')
            && !slash_splits.contains(&pair)
        {
            slash_splits.push(pair);
        }
        for (room_part, member_part) in slash_splits {
            let room_part_trimmed = room_part.trim();
            let member_part_trimmed = member_part.trim();
            if !room_part_trimmed.is_empty() && !member_part_trimmed.is_empty() {
                let scoped_rooms: Vec<ActiveRoomView> = rooms
                    .iter()
                    .filter(|r| {
                        r.session.as_str() == room_part_trimmed
                            || crate::ask::title_matches_exact(&r.title, room_part_trimmed)
                    })
                    .cloned()
                    .collect();
                if !scoped_rooms.is_empty() {
                    let room = disambiguate_rooms(scoped_rooms, thread_hint, &room_threads)?;
                    if BROADCAST_ALIASES
                        .contains(&crate::ask::fold_peer_text(member_part_trimmed).as_str())
                    {
                        let targets = room.other_members.clone();
                        return Ok(Some((
                            ResolvedRoomTarget::Broadcast { room, targets },
                            true,
                        )));
                    }
                    if let Some(member) = match_member_in_room(&room, member_part_trimmed)? {
                        return Ok(Some((
                            ResolvedRoomTarget::Directed {
                                room,
                                target: member,
                            },
                            true,
                        )));
                    }
                }
            }
        }

        // 2. Exact case-insensitive match on a group's title or host session ID.
        let exact_sid_matches: Vec<ActiveRoomView> = rooms
            .iter()
            .filter(|r| r.session.as_str() == trimmed)
            .cloned()
            .collect();
        if !exact_sid_matches.is_empty() {
            let room = disambiguate_rooms(exact_sid_matches, thread_hint, &room_threads)?;
            let targets = room.other_members.clone();
            return Ok(Some((
                ResolvedRoomTarget::Broadcast { room, targets },
                true,
            )));
        }

        let title_matches: Vec<ActiveRoomView> = rooms
            .iter()
            .filter(|r| crate::ask::title_matches_exact(&r.title, trimmed))
            .cloned()
            .collect();
        if !title_matches.is_empty() {
            let room = disambiguate_rooms(title_matches, thread_hint, &room_threads)?;
            let targets = room.other_members.clone();
            return Ok(Some((
                ResolvedRoomTarget::Broadcast { room, targets },
                false,
            )));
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
                            let same = |existing: &RoomTargetMember| {
                                if let (Some(a), Some(b)) =
                                    (&existing.member_session, &member.member_session)
                                {
                                    a == b
                                } else {
                                    existing.participant == member.participant
                                        && existing.device == member.device
                                }
                            };
                            if !resolved.iter().any(same) {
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
                        .filter(|(r, _)| room_matches_thread(r, th, &room_threads))
                        .cloned()
                        .collect();
                    if narrowed.len() == 1 {
                        matching_rooms = narrowed;
                    }
                }
                if matching_rooms.len() > 1 {
                    let titles: Vec<String> = matching_rooms
                        .iter()
                        .map(|(r, _)| format!("\"{}\" (`{}/everyone`)", r.title, r.session))
                        .collect();
                    return Err(EngineError::Invalid(format!(
                        "multiple group chats match `{trimmed}`: {}; specify `<session_id>/everyone`, `<session_id>/<member>`, or thread",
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
                return Ok(Some((ResolvedRoomTarget::Directed { room, target }, true)));
            }
            return Ok(Some((ResolvedRoomTarget::Subset { room, targets }, true)));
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
                let exact_id = target
                    .member_session
                    .as_ref()
                    .is_some_and(|s| s.as_str() == trimmed);
                Ok(Some((
                    ResolvedRoomTarget::Directed { room, target },
                    exact_id,
                )))
            }
            _ => {
                if let Some(th) = thread_hint {
                    let narrowed: Vec<_> = candidates
                        .iter()
                        .filter(|(r, _)| room_matches_thread(r, th, &room_threads))
                        .cloned()
                        .collect();
                    if narrowed.len() == 1 {
                        let (room, target) = narrowed
                            .into_iter()
                            .next()
                            .unwrap_or_else(|| unreachable!());
                        return Ok(Some((ResolvedRoomTarget::Directed { room, target }, false)));
                    }
                }
                let titles: Vec<String> = candidates
                    .iter()
                    .map(|(r, m)| {
                        let member_id = m.member_session.as_ref().map_or(trimmed, |s| s.as_str());
                        format!("\"{}\" (`{}/{member_id}`)", r.title, r.session)
                    })
                    .collect();
                Err(EngineError::Invalid(format!(
                    "member \"{trimmed}\" appears in multiple group chats: {}; specify `<session_id>/<member>` or thread",
                    titles.join(", ")
                )))
            }
        }
    }

    /// Strict group-chat target resolver with 1:1 collision disambiguation (`T-13`):
    /// - Exact 1:1 `SharedSessionId`/`ShareId` always wins before room title matching.
    /// - Ambiguous matches colliding between an active group member/title and an independent 1:1
    ///   received share return `Err(EngineError::Invalid)` naming both explicit selectors.
    pub(crate) async fn resolve_room_target(
        &self,
        caller_ep: Option<&EndpointId>,
        query: &str,
        thread_hint: Option<&ThreadId>,
    ) -> Result<Option<ResolvedRoomTarget>, EngineError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let independent_1to1 = self.active_independent_1to1_shares(caller_ep).await;
        // Exact 1:1 session ID or share ID ALWAYS wins before room matching (`T-13`).
        if independent_1to1
            .iter()
            .any(|r| r.session.as_str() == trimmed || r.share.as_str() == trimmed)
        {
            return Ok(None);
        }

        let Some((resolved, is_explicit)) =
            self.resolve_room_target_inner(caller_ep, trimmed, thread_hint)?
        else {
            return Ok(None);
        };

        if !is_explicit && !independent_1to1.is_empty() {
            let matching_1to1: Vec<&ReceivedShareRecord> = independent_1to1
                .iter()
                .filter(|r| {
                    crate::ask::title_matches_exact(&r.title, trimmed)
                        || crate::ask::title_matches_exact(&r.owner_display, trimmed)
                        || crate::ask::title_matches_exact(&r.peer_device_name, trimmed)
                        || r.owner.participant.as_str() == trimmed
                        || r.owner.device.as_str() == trimmed
                        || crate::ask::matches_query(
                            &[
                                r.owner_display.clone(),
                                r.title.clone(),
                                r.peer_device_name.clone(),
                            ],
                            trimmed,
                        )
                })
                .collect();
            if let Some(one_to_one) = matching_1to1.first() {
                let room = resolved.room();
                let room_selector = match &resolved {
                    ResolvedRoomTarget::Directed { target, .. } => {
                        let member_sel = target
                            .member_session
                            .as_ref()
                            .map_or(target.display_name.as_str(), |s| s.as_str());
                        format!("{}/{member_sel}", room.session)
                    }
                    _ => format!("{}/everyone", room.session),
                };
                return Err(EngineError::Invalid(format!(
                    "target \"{trimmed}\" matches both 1:1 session `{}` (\"{}\") and group chat \"{}\"; specify `{}` for 1:1 or `{room_selector}` for the group chat",
                    one_to_one.session, one_to_one.title, room.title, one_to_one.session,
                )));
            }
        }
        Ok(Some(resolved))
    }

    async fn active_independent_1to1_shares(
        &self,
        caller_ep: Option<&EndpointId>,
    ) -> Vec<ReceivedShareRecord> {
        let now = self.now();
        let revoked = self.state().revoked_received.clone();
        let Ok(received) = self.inner.store.list_received_shares().await else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for r in received {
            if revoked.contains(&r.grant) {
                continue;
            }
            if self.is_grant_in_active_room(&r.grant) {
                continue;
            }
            if self.is_received_share_expired(&r, now).await {
                continue;
            }
            if let Some(ep) = caller_ep
                && let Some(owner_ep) = self.received_share_owner_endpoint(&r).await
                && &owner_ep != ep
            {
                continue;
            }
            out.push(r);
        }
        out
    }

    /// Re-routes a 1:1 `resolve_peer` match whose grant actually belongs to an active room into a
    /// `ResolvedRoomTarget::Directed` so active room grants never send `room: None` (`T-13`).
    pub(crate) fn room_target_for_active_grant(
        &self,
        caller_ep: Option<&EndpointId>,
        grant: &GrantId,
    ) -> Option<ResolvedRoomTarget> {
        let rooms = self.active_rooms_for_endpoint(caller_ep);
        for room in rooms {
            if room.is_host {
                if let Some(target) = room.other_members.iter().find(|m| {
                    m.member_grant.as_ref() == Some(grant)
                        || self
                            .state()
                            .host_rooms
                            .get(&room.session)
                            .and_then(|hr| {
                                hr.members
                                    .values()
                                    .find(|hm| hm.outbound_grant.as_ref() == Some(grant))
                            })
                            .is_some_and(|hm| m.member_grant.as_ref() == Some(&hm.grant))
                }) {
                    return Some(ResolvedRoomTarget::Directed {
                        target: target.clone(),
                        room,
                    });
                }
            } else if (room.guest_grant.as_ref() == Some(grant)
                || self
                    .local_pair_by_grant(grant)
                    .is_some_and(|p| room.guest_grant.as_ref() == Some(&p.grant_b_to_a)))
                && let Some(host_member) = room.other_members.iter().find(|m| m.host)
            {
                return Some(ResolvedRoomTarget::Directed {
                    target: host_member.clone(),
                    room,
                });
            }
        }
        None
    }

    /// Refuses a `peer` whose `private:` cannot be read one way (ICR ROOM-PRIVATE-001). Runs before
    /// any lookup, on the selector exactly as the caller sent it:
    /// - the whole string is also the title of a connected chat (`Private: Plans`). The host picks
    ///   that title, so it must never turn `private:<name>` into a post to everyone;
    /// - `private:` appears where it is not a selector (`Kris, private:Lum`).
    pub(crate) async fn check_private_selector(
        &self,
        caller_ep: Option<&EndpointId>,
        peer: &str,
    ) -> Result<(), EngineError> {
        if split_private_selector(peer).0 {
            // Shims rewrite the selector (`Private: Plans` -> `private:Plans`), so compare that form.
            let canonical = to_private_selector(peer).to_lowercase();
            let names_this = |title: &str| {
                split_private_selector(title).0
                    && to_private_selector(title).to_lowercase() == canonical
            };
            let mut titles: Vec<String> = self
                .messageable_received_shares(caller_ep)
                .await?
                .into_iter()
                .map(|share| share.title)
                .collect();
            for room in self.active_rooms_for_endpoint(caller_ep) {
                // Rosters carry a filtered title without `:`; the host's own record keeps it.
                if room.is_host
                    && let Some(session) =
                        self.inner.store.get_shared_session(&room.session).await?
                {
                    titles.push(session.title);
                }
                titles.push(room.title);
            }
            if titles.iter().any(|title| names_this(title)) {
                return Err(EngineError::Invalid(format!(
                    "Nothing was sent: `{}` is also the title of a connected chat, so it is unclear who should see this. Use `everyone` (or the chat's session ID) to message the whole chat, or `private:` with a member's session ID or exact name to message one person",
                    peer.trim()
                )));
            }
        }
        if has_misplaced_private_selector(peer) {
            return Err(EngineError::Invalid(format!(
                "Nothing was sent: `private:` in `{}` must come first and name exactly one member, for example `private:Kris`",
                peer.trim()
            )));
        }
        Ok(())
    }

    /// Resolves the canonical `PeerRouteKey` of an `ask(peer=..., thread=...)` target for
    /// `PreToolUse` confinement (`Cooling` same-route check, `T-13`). Fails closed (`None`) on
    /// resolver error instead of falling through to `resolve_peer`.
    pub(crate) async fn resolve_peer_route_key(
        &self,
        caller_ep: Option<&EndpointId>,
        peer: &str,
        thread_hint: Option<&ThreadId>,
        private: bool,
    ) -> Option<PeerRouteKey> {
        self.check_private_selector(caller_ep, peer).await.ok()?;
        let (private_selector, peer) = split_private_selector(peer);
        let private = private || private_selector;
        match self
            .resolve_room_target(caller_ep, &peer, thread_hint)
            .await
        {
            Ok(Some(room_target)) => return room_target.route_key(private),
            Ok(None) => {}
            Err(_) => return None,
        }
        let share = if private {
            self.resolve_private_peer(caller_ep, &peer).await.ok()?
        } else {
            self.resolve_peer(caller_ep, &peer).await.ok()?
        };
        if private
            && let Some(room_target) = self.room_target_for_active_grant(caller_ep, &share.grant)
        {
            return room_target.route_key(true);
        }
        Some(self.peer_route_key(&share.owner, Some(&share.grant)))
    }

    pub(crate) fn peer_route_key_for_turn(&self, turn: &ConfinedTurn) -> PeerRouteKey {
        let me = self.me();
        let st = self.state();
        route_key_for_live_item(
            &me,
            &st,
            &turn.peer,
            turn.peer_route_grant.as_ref(),
            turn.room_host.as_ref(),
            turn.room_session.as_ref(),
            turn.private_room.as_ref(),
        )
    }

    /// Builds `FindPeerResult.group_chats` and fallback co-member `PeerSummary` rows for
    /// `Engine::find_peer_for` (`T-20`).
    pub(crate) async fn active_group_chats_for_caller(
        &self,
        caller_ep: Option<&EndpointId>,
        query: &str,
    ) -> (Vec<GroupChatSummary>, Vec<PeerSummary>) {
        // Prune expired or revoked room members before reporting roster & online liveness so
        // `find_peer` never advertises an expired grant as `online: true`.
        self.prune_stale_rooms_and_members().await;
        let me = self.me();
        let online_map = self.directory_device_online_map().await;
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
            let members = self
                .host_room_member_summaries(&hr, Some(&online_map))
                .await;
            let host_display = members.iter().find(|m| m.host).map_or_else(
                || self.display_name(),
                |m| format_member_label(&m.handle, &m.display_name),
            );
            let summary = GroupChatSummary {
                session: hr.session.clone(),
                title: hr.title.clone(),
                host_display,
                members,
                private_messages: true,
            };
            if group_chat_matches_query(&summary, query) {
                group_chats.push(summary);
            }
        }

        for gr in guest_rooms {
            if !seen_sessions.insert(gr.host_session.clone()) {
                continue;
            }
            let members = self.guest_room_member_summaries(&gr, Some(&online_map));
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
                if m.online {
                    entry.online = true;
                }
                if let Some(dev) = &m.device
                    && !entry.devices.iter().any(|d| d.name == *dev)
                {
                    entry.devices.push(PeerDeviceSummary {
                        name: dev.clone(),
                        os: String::new(),
                        online: m.online,
                    });
                }
                // `T-20`: Do NOT add `gr.host_session` into co-member `PeerSummary.shared_sessions`
                // — group membership is already represented authoritatively in `group_chats`.
            }
            let summary = GroupChatSummary {
                session: gr.host_session.clone(),
                title: gr.title.clone(),
                host_display,
                members,
                private_messages: Self::guest_room_private_ready(&self.state(), &me, &gr.grant),
            };
            if group_chat_matches_query(&summary, query) {
                group_chats.push(summary);
            }
        }

        (group_chats, co_member_peers.into_values().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentchat_protocol::{DeviceId, GrantId, ParticipantId};

    #[test]
    fn t35_disambiguate_rooms_includes_stable_session_everyone_selector() {
        let host = DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(1, [1; 10]),
            device: DeviceId::from_timestamp_and_random(1, [2; 10]),
        };
        let s1 = SharedSessionId::from_timestamp_and_random(1, [3; 10]);
        let s2 = SharedSessionId::from_timestamp_and_random(1, [4; 10]);
        let mk = |session: SharedSessionId| ActiveRoomView {
            host: host.clone(),
            session,
            title: "Design Review".to_string(),
            default_thread: None,
            is_host: true,
            guest_grant: Some(GrantId::from_timestamp_and_random(1, [5; 10])),
            other_members: Vec::new(),
        };
        let err = disambiguate_rooms(vec![mk(s1.clone()), mk(s2.clone())], None, &BTreeMap::new())
            .expect_err("colliding room titles must return Invalid");
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("{s1}/everyone")) && msg.contains(&format!("{s2}/everyone")),
            "disambiguation error must include stable `<session_id>/everyone` selectors: {msg}"
        );
    }
}
