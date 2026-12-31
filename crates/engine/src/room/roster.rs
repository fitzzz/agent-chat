//! Host/guest room roster management, identity caching off the hot path, `Control::RoomState`
//! validation & broadcasting, and inbound room authority helpers (`T-01`, `T-06`, `T-08`, `T-11`,
//! `T-17`, `T-18`, `T-19`, `T-20`, `T-24`, `T-25`).

use std::collections::{BTreeMap, BTreeSet};

use agentchat_connector_api::RingMode;
use agentchat_ipc_contract::{GroupMemberSummary, InboxItem};
use agentchat_policy::{InboxItemKind, PeerOrigin, SafeLabel, build_daemon_notice_doorbell};
use agentchat_ports::{EndpointId, SharedSessionRecord};
use agentchat_protocol::{
    BodyKind, Control, DeviceAddr, DeviceId, EnvelopeBody, EnvelopeHeader, GrantId, Intent,
    ParticipantId, ReasonCode, RoomAuthor, RoomMember, RoomTag, ShareId, SharedSessionId, ThreadId,
};
use agentchat_server_contract::DirectoryParticipant;

use super::model::{GuestRoom, HostRoom, HostRoomMember, MAX_ROOM_THREADS, MemberRegistration};
use super::private::member_private_capable;
use super::{
    format_member_label, format_safe_peer_member_label, member_disambiguator, resolve_to_label,
    roster_participant_labels, split_handle_and_display,
};
use crate::engine::{
    Caller, Direction, Engine, EngineError, InboxEntry, MAX_LABEL_CHARS, State, Ticket,
    sanitize_label,
};

/// Liveness window (seconds) for marking remote directory devices `online` (`T-20`).
const DEVICE_ONLINE_WINDOW_SECS: u64 = 90;

/// Parameter object for `Engine::handle_room_state` (`T-26`).
pub(crate) struct InboundRoomState<'a> {
    pub header: &'a EnvelopeHeader,
    pub grant: &'a GrantId,
    pub session: &'a SharedSessionId,
    pub rev: u64,
    pub epoch: u64,
    pub latest_history_seq: u64,
    pub caps: &'a [String],
    pub title: &'a str,
    pub members: Vec<RoomMember>,
}

/// `true` iff `member`'s daemon supports `CAP_ATTACHMENTS_V1` (ICR ATTACH-001).
pub(crate) fn member_attachments_capable(st: &State, member: &HostRoomMember) -> bool {
    !member.legacy
        && (member.local_pair
            || st
                .peer_grant_caps
                .get(&member.grant)
                .is_some_and(|c| c.contains(agentchat_protocol::CAP_ATTACHMENTS_V1)))
}

impl Engine {
    /// `true` iff `grant` belongs to an active member of the group this daemon hosts as `session`.
    pub(crate) fn is_hosted_member(&self, session: &SharedSessionId, grant: &GrantId) -> bool {
        self.state()
            .host_rooms
            .get(session)
            .is_some_and(|r| r.active && r.members.contains_key(grant))
    }

    /// Generates a fresh non-zero random epoch for a new `HostRoom` incarnation (`T-19`).
    pub(crate) fn next_room_epoch(&self) -> u64 {
        self.inner.ids.u64().max(1)
    }

    /// Refreshes cached own handle, display name, and device name off the message hot path (`T-25`).
    ///
    /// Queries `GET /api/v1/me` first instead of downloading the entire team directory, falling
    /// back cleanly to `find_participants("")` when talking to an older server or test double.
    pub(crate) async fn refresh_own_identity_cache(&self) {
        let me = self.me();
        let fallback_display = self.display_name();
        let mine = match self.inner.directory.me().await {
            Ok(p) if p.id == me.participant => Some(p),
            Ok(p) => Some(p),
            Err(
                agentchat_ports::DirectoryError::NotImplemented(_)
                | agentchat_ports::DirectoryError::NotFound(_),
            ) => self
                .inner
                .directory
                .find_participants("")
                .await
                .ok()
                .and_then(|people| people.into_iter().find(|p| p.id == me.participant)),
            Err(_) => None,
        };
        if let Some(mine) = mine {
            let (handle, display) = split_handle_and_display(
                Some(mine.handle.as_str()),
                Some(mine.display_name.as_str()),
                &fallback_display,
            );
            let dev_name = mine
                .devices
                .iter()
                .find(|d| d.id == me.device && !d.revoked)
                .map(|d| sanitize_label(&d.name, MAX_LABEL_CHARS, ""))
                .filter(|s| !s.is_empty());
            let mut st = self.state();
            if !handle.is_empty() {
                st.own_handle_cache = Some(handle);
            }
            if !display.is_empty() {
                st.own_display_name_cache = Some(display);
            }
            if let Some(dn) = dev_name {
                st.own_device_name_cache = Some(dn);
            }
            st.last_identity_cache_refresh_at = Some(self.now());
        }
        if self.state().own_device_name_cache.is_none() {
            let dn = self.display_device_name().await;
            if !dn.is_empty() {
                self.state().own_device_name_cache = Some(dn);
            }
        }
    }

    /// Returns this participant's directory handle (without `@`) when known, preferring cache (`T-25`).
    pub(crate) async fn own_handle(&self) -> Option<String> {
        if let Some(h) = self.state().own_handle_cache.clone() {
            return Some(h);
        }
        self.refresh_own_identity_cache().await;
        self.state().own_handle_cache.clone()
    }

    pub(crate) async fn directory_participant(
        &self,
        participant: &ParticipantId,
    ) -> Option<DirectoryParticipant> {
        let people = self.inner.directory.find_participants("").await.ok()?;
        people.into_iter().find(|p| &p.id == participant)
    }

    /// Synchronous zero-I/O own `RoomAuthor` builder using cached identity (`T-25`).
    #[must_use]
    pub(crate) fn own_room_author(&self, session_title: &str) -> RoomAuthor {
        let me = self.me();
        let (cached_handle, cached_display) = {
            let st = self.state();
            (
                st.own_handle_cache.clone(),
                st.own_display_name_cache.clone(),
            )
        };
        let (handle, display_name) = split_handle_and_display(
            cached_handle.as_deref(),
            cached_display.as_deref(),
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

    /// Synchronous zero-I/O host roster builder using cached own identity (`T-06`, `T-25`).
    #[must_use]
    pub(crate) fn host_room_roster_members(&self, room: &HostRoom) -> Vec<RoomMember> {
        let me = self.me();
        let own_author = self.own_room_author(&room.title);
        let own_device_name = self
            .state()
            .own_device_name_cache
            .clone()
            .unwrap_or_else(|| sanitize_label(&self.display_name(), MAX_LABEL_CHARS, ""));
        let host_passive = self.state().local_passive_wake.contains(&room.endpoint);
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
            session: Some(room.session.clone()),
            disconnected: room.host_disconnected_since.is_some(),
            private_capable: true,
            passive_wake: host_passive,
            attachments_capable: true,
        });
        let mut ordered: Vec<&HostRoomMember> = room.members.values().collect();
        ordered.sort_by(|a, b| a.join_order.cmp(&b.join_order).then(a.grant.cmp(&b.grant)));
        let st = self.state();
        for m in ordered {
            out.push(RoomMember {
                private_capable: member_private_capable(&st, m),
                passive_wake: m.is_passive_wake(&st),
                attachments_capable: member_attachments_capable(&st, m),
                ..m.to_room_member()
            });
        }
        drop(st);
        out
    }

    /// Fetches a `(ParticipantId, DeviceId) -> online` liveness map from the directory (`T-20`).
    pub(crate) async fn directory_device_online_map(
        &self,
    ) -> BTreeMap<(ParticipantId, DeviceId), bool> {
        let now = self.now();
        let cutoff = now.saturating_sub_secs(DEVICE_ONLINE_WINDOW_SECS);
        let Ok(people) = self.inner.directory.find_participants("").await else {
            return BTreeMap::new();
        };
        let mut map = BTreeMap::new();
        for p in people {
            for d in p.devices {
                let is_online = !d.revoked && d.last_seen_at >= cutoff;
                map.insert((p.id.clone(), d.id), is_online);
            }
        }
        map
    }

    /// Re-reads whether this computer's own sessions in `room` wake automatically, for the
    /// synchronous roster builder.
    async fn refresh_room_passive_wake(&self, room: &HostRoom) {
        let local = room
            .members
            .values()
            .filter(|m| m.local_pair)
            .filter_map(|m| m.local_endpoint.as_ref());
        for ep in std::iter::once(&room.endpoint).chain(local) {
            self.is_endpoint_passive_wake(ep).await;
        }
    }

    pub(crate) async fn host_room_member_summaries(
        &self,
        room: &HostRoom,
        online_map: Option<&BTreeMap<(ParticipantId, DeviceId), bool>>,
    ) -> Vec<GroupMemberSummary> {
        let fetched;
        let online_lookup = match online_map {
            Some(m) => m,
            None => {
                fetched = self.directory_device_online_map().await;
                &fetched
            }
        };
        self.refresh_room_passive_wake(room).await;
        let now = self.now();
        let mut live_room = room.clone();
        let mut expired_grants = Vec::new();
        for (g, m) in &live_room.members {
            if m.local_pair {
                continue;
            }
            if let Ok(rec) = self.inner.store.grant(g).await
                && rec.is_none_or(|gr| gr.revoked || gr.expires_at.is_some_and(|e| e <= now))
            {
                expired_grants.push(g.clone());
            }
        }
        for g in expired_grants {
            live_room.members.remove(&g);
        }
        let roster = self.host_room_roster_members(&live_room);
        let me = self.me();
        roster
            .into_iter()
            .map(|m| {
                let is_self = m.session.as_ref() == Some(&room.session)
                    || (m.host && m.participant == me.participant && m.device == me.device);
                let is_local = m.participant == me.participant && m.device == me.device;
                let disconnected =
                    m.disconnected && (!is_self || room.host_disconnected_since.is_some());
                let online = !disconnected
                    && (is_self
                        || is_local
                        || online_lookup
                            .get(&(m.participant.clone(), m.device.clone()))
                            .copied()
                            .unwrap_or(false));
                GroupMemberSummary {
                    disconnected,
                    is_self,
                    participant: m.participant,
                    handle: m.handle,
                    display_name: m.display_name,
                    device: (!m.device_name.is_empty()).then_some(m.device_name),
                    session_title: (!m.session_title.is_empty()).then_some(m.session_title),
                    host: m.host,
                    online,
                    legacy: m.legacy,
                    private_capable: m.private_capable,
                    passive_wake: m.passive_wake,
                    attachments_capable: m.attachments_capable,
                }
            })
            .collect()
    }

    pub(crate) fn guest_room_member_summaries(
        &self,
        room: &GuestRoom,
        online_map: Option<&BTreeMap<(ParticipantId, DeviceId), bool>>,
    ) -> Vec<GroupMemberSummary> {
        let me = self.me();
        room.members
            .iter()
            .map(|m| {
                let is_self = is_self_member(
                    m,
                    &me,
                    room.self_session.as_ref(),
                    room.self_session_title.as_deref(),
                );
                let is_local = m.participant == me.participant && m.device == me.device;
                let disconnected = m.disconnected && !is_self;
                let online = if disconnected {
                    false
                } else if is_self || is_local {
                    true
                } else if let Some(lookup) = online_map {
                    lookup
                        .get(&(m.participant.clone(), m.device.clone()))
                        .copied()
                        .unwrap_or(false)
                } else {
                    true
                };
                GroupMemberSummary {
                    disconnected,
                    participant: m.participant.clone(),
                    handle: m.handle.clone(),
                    display_name: m.display_name.clone(),
                    device: (!m.device_name.is_empty()).then(|| m.device_name.clone()),
                    session_title: (!m.session_title.is_empty()).then(|| m.session_title.clone()),
                    host: m.host,
                    is_self,
                    online,
                    legacy: m.legacy,
                    private_capable: m.private_capable,
                    passive_wake: m.passive_wake,
                    attachments_capable: m.attachments_capable,
                }
            })
            .collect()
    }

    /// Resolves the canonical `GuestRoom` map key for `grant` (direct hit OR `local_pairs`
    /// `grant_a_to_b` -> `grant_b_to_a`, `T-11`).
    #[must_use]
    pub(crate) fn guest_room_key_for_grant(st: &State, grant: &GrantId) -> Option<GrantId> {
        if st.guest_rooms.contains_key(grant) {
            return Some(grant.clone());
        }
        st.local_pairs
            .values()
            .find(|p| p.contains_grant(grant))
            .and_then(|p| {
                st.guest_rooms
                    .contains_key(&p.grant_b_to_a)
                    .then(|| p.grant_b_to_a.clone())
            })
    }

    /// Verifies that an inbound envelope with `RoomTag.session == tag_session` arrived on an
    /// authenticated `GuestRoom` whose `host == header.from` and `host_session == tag_session`
    /// (`T-01`). Returns `None` on any spoofed or 1:1 envelope.
    #[must_use]
    pub(crate) fn room_binding_for_inbound(
        &self,
        header: &EnvelopeHeader,
        tag_session: &SharedSessionId,
    ) -> Option<GrantId> {
        let st = self.state();
        let key = Self::guest_room_key_for_grant(&st, &header.grant)?;
        let gr = st.guest_rooms.get(&key)?;
        if st.revoked_received.contains(&key) {
            return None;
        }
        if gr.host == header.from && gr.host_session == *tag_session {
            Some(key)
        } else {
            None
        }
    }

    /// Returns `Some(room_session)` iff `caller` is the host endpoint answering an inbound
    /// ticket from an active member of that `HostRoom` (`T-11`).
    #[must_use]
    pub(crate) fn host_room_for_caller(
        &self,
        caller: &Caller,
        ticket: &Ticket,
    ) -> Option<SharedSessionId> {
        if ticket.direction != Direction::Inbound {
            return None;
        }
        let room_sid = ticket.room.room_session.as_ref()?;
        let caller_ep = caller.endpoint.as_ref().or(ticket.endpoint.as_ref())?;
        let st = self.state();
        let hr = st.host_rooms.get(room_sid)?;
        if !hr.active || &hr.endpoint != caller_ep {
            return None;
        }
        let is_member = hr.members.contains_key(&ticket.grant)
            || hr
                .members
                .values()
                .any(|m| m.outbound_grant.as_ref() == Some(&ticket.grant));
        is_member.then(|| room_sid.clone())
    }

    /// Records a bounded non-default thread -> `(host, host_session)` association (`T-13`).
    pub(crate) fn record_room_thread(
        &self,
        thread: &ThreadId,
        host: &DeviceAddr,
        room_session: &SharedSessionId,
    ) -> bool {
        let mut st = self.state();
        let val = (host.clone(), room_session.clone());
        // Once the group uses a thread it can no longer identify a private pair. (An older
        // recipient may adopt a private thread as its default for later group posts.)
        if st.private_threads.remove(thread).is_some() {
            st.private_threads_order.retain(|k| k != thread);
        }
        if st.room_threads.get(thread) == Some(&val) {
            return false;
        }
        let existed = st.room_threads.contains_key(thread);
        if existed {
            // `T-35` (`AST-055`): unlink existing entry so rebinding never duplicates queue slots.
            st.room_threads_order.retain(|k| k != thread);
        } else {
            while st.room_threads.len() >= MAX_ROOM_THREADS {
                if let Some(oldest) = st.room_threads_order.pop_front() {
                    st.room_threads.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        st.room_threads.insert(thread.clone(), val);
        st.room_threads_order.push_back(thread.clone());
        true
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
        const MAX_UNREAD_DAEMON_NOTICES_PER_ENDPOINT: usize = 32;
        let ticket = self.inner.ids.task();
        let thread = self.inner.ids.thread();
        let now = self.now();
        let display_title = sanitize_label(room_title, MAX_LABEL_CHARS, "Group chat");
        let wake_base = SafeLabel::new(&display_title);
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
                room: Some(display_title),
                to: None,
                participants,
                reply_expected: None,
                private: false,
                attachments: Vec::new(),
            },
            is_note: false,
            human_only: false,
            awaiting_hook_proof: false,
            lease: None,
            // Already announced: the `IdleOnly` ring below is the notice's only push. A later
            // `bump` never sends it down a Claude channel, hook rewake, or Stop-hook continuation
            // into a turn nothing re-checked as idle; it stays readable on the next `inbox` call
            // and a waiting `listen` still returns it (#469).
            nudged: true,
            last_ring_floor: false,
            peer: None,
            live_capability: None,
            owner_approved: false,
            session_closed_title: None,
            origin_evidence: None,
            peer_route_grant: None,
            session: None,
            seq: 0,
            reply_optional: false,
            quiet_ride_along: false,
            room_session: room_session.clone(),
            room_host,
            private_room: None,
            source_envelope_id: None,
            explicit_read_only_clamp: false,
            requeue_count: 0,
        };
        {
            let mut st = self.state();
            // `T-35` (`OPUS-05`): coalesce unread room `DaemonNotice` entries for the same
            // `(endpoint, room_session)` so repeated pause/roster churn cannot append unbounded
            // duplicates, and cap unread `DaemonNotice` entries per endpoint.
            if room_session.is_some() {
                st.inbox.retain(|e| {
                    !(e.endpoint.as_ref() == Some(ep)
                        && e.lease.is_none()
                        && e.item.item_kind == Some(InboxItemKind::DaemonNotice)
                        && e.room_session == room_session)
                });
            }
            st.inbox.push(entry);
            let mut unread_notice_indices: Vec<usize> = st
                .inbox
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    e.endpoint.as_ref() == Some(ep)
                        && e.lease.is_none()
                        && e.item.item_kind == Some(InboxItemKind::DaemonNotice)
                })
                .map(|(i, _)| i)
                .collect();
            if unread_notice_indices.len() > MAX_UNREAD_DAEMON_NOTICES_PER_ENDPOINT {
                let excess = unread_notice_indices.len() - MAX_UNREAD_DAEMON_NOTICES_PER_ENDPOINT;
                unread_notice_indices.truncate(excess);
                for idx in unread_notice_indices.into_iter().rev() {
                    st.inbox.remove(idx);
                }
            }
        }
        self.persist_inbox().await;
        if self.confined_turn(ep).is_none() {
            let ep_lock = self.endpoint_ring_lock(ep);
            let _ep_guard = ep_lock.lock().await;
            let guard_admits_live = self.guard_status(ep).admits_live();
            let ring_now = self.now();
            let should_ring = {
                let st = self.state();
                !st.turns.contains_key(ep)
                    && !self.should_coalesce_wake_ring_inner(
                        &st,
                        ep,
                        &ticket,
                        agentchat_policy::DoorbellKind::NoteAvailable,
                        guard_admits_live,
                        ring_now,
                    )
            };
            if should_ring {
                let topic = self.decorate_wake_title(ep, wake_base.as_str());
                let bell = build_daemon_notice_doorbell(
                    self.inner.ids.envelope(),
                    self.inner.cfg.brand.product_name,
                    &topic,
                    ticket,
                    now,
                );
                let outcome = self
                    .inner
                    .endpoints
                    // A room notice is informational: it never disturbs a busy turn and is read
                    // from the inbox on the agent's next turn.
                    .ring(ep, bell, RingMode::IdleOnly)
                    .await;
                // Only a ring that reached the session counts toward the wake cooldown: a queued
                // notice has not woken anyone, so it must not hold back a real wake (#469).
                if matches!(
                    outcome,
                    Ok(agentchat_connector_api::DeliveryOutcome::Delivered { .. })
                ) {
                    self.state()
                        .last_wake_ring_at
                        .insert(ep.clone(), self.now());
                }
            }
        }
        self.bump();
    }

    // -----------------------------------------------------------------------------------------
    // Host-hub room lifecycle (share, redeem cap, join, leave, remove, close)
    // -----------------------------------------------------------------------------------------

    /// Creates or updates the `HostRoom` record when an untargeted share (`group = true`) is
    /// created on `session` (`T-17`, `T-24`, `T-25`, `T-26`). Records `share_id` in
    /// `room.group_shares` strictly at `share_session` issuance.
    pub(crate) async fn ensure_host_room_for_share(
        &self,
        session: &SharedSessionRecord,
        share_id: &ShareId,
        group_capable: bool,
    ) {
        if !group_capable {
            return;
        }
        if self.state().own_handle_cache.is_none() || self.state().own_device_name_cache.is_none() {
            self.refresh_own_identity_cache().await;
        }
        let display_title = sanitize_label(&session.title, MAX_LABEL_CHARS, "Shared session");
        let epoch = self.next_room_epoch();
        let should_rebroadcast = {
            let mut st = self.state();
            let entry = st
                .host_rooms
                .entry(session.id.clone())
                .or_insert_with(|| HostRoom::new(session, epoch));
            entry.group_capable = true;
            let title_changed = entry.title != display_title;
            entry.title = display_title;
            entry.endpoint = session.endpoint.clone();
            entry.group_shares.insert(share_id.clone());
            if entry.active && title_changed {
                entry.rev = entry.rev.saturating_add(1);
                Some(entry.clone())
            } else {
                None
            }
        };
        self.persist_rooms().await;
        if let Some(room_snapshot) = should_rebroadcast {
            let roster = self.host_room_roster_members(&room_snapshot);
            self.broadcast_room_state(&room_snapshot, &roster, None)
                .await;
        }
    }

    /// Enforces `Limits.room_max_members` (total participants including host) on `ShareRedeem`
    /// and local-pair connects for group-eligible shares (`T-17`: counts ONLY `group_shares`
    /// grants, never targeted 1:1 shares on the same session).
    pub(crate) async fn host_room_can_accept_member(
        &self,
        session_id: &SharedSessionId,
        incoming_grant: &GrantId,
    ) -> Result<(), EngineError> {
        let max_members = usize::from(self.limits().room_max_members);
        let active_grants = self.grants_for_session(session_id).await;
        let mut distinct_other_grants: BTreeSet<GrantId> = BTreeSet::new();
        {
            let st = self.state();
            if let Some(room) = st.host_rooms.get(session_id) {
                for g in &active_grants {
                    if g == incoming_grant {
                        continue;
                    }
                    let is_group_grant = room.members.contains_key(g)
                        || st
                            .grant_shares
                            .get(g)
                            .is_some_and(|sh| room.group_shares.contains(sh))
                        || st
                            .local_pairs
                            .get(g)
                            .is_some_and(|p| room.group_shares.contains(&p.share));
                    if is_group_grant {
                        distinct_other_grants.insert(g.clone());
                    }
                }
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

    /// Registers or updates a member on a group-capable owner session (`T-17`, `T-19`, `T-24`, `T-25`, `T-26`).
    pub(crate) async fn host_room_register_member(&self, reg: MemberRegistration<'_>) {
        let share_allows_group = {
            let st = self.state();
            let in_group_shares = st.host_rooms.get(&reg.owner_session.id).is_some_and(|r| {
                r.group_shares.contains(reg.share) || r.members.contains_key(reg.grant)
            });
            let share_is_group = st
                .owner_shares
                .get(reg.share)
                .map(|s| s.group)
                .unwrap_or(in_group_shares);
            share_is_group || in_group_shares
        };
        if !share_allows_group {
            return;
        }
        // Skip directory round-trip for same-PC local pairs (`T-25`).
        let (handle, display_name) = if reg.local_pair {
            let own = self.own_room_author(reg.session_title);
            (own.handle, own.display_name)
        } else {
            let dir = self.directory_participant(&reg.peer.participant).await;
            split_handle_and_display(
                dir.as_ref().map(|p| p.handle.as_str()),
                dir.as_ref().map(|p| p.display_name.as_str()),
                reg.pinned_display,
            )
        };

        // Re-check session-not-stopped and grant-not-revoked AFTER directory await (`T-17`).
        let live_grant = self
            .inner
            .store
            .grant(reg.grant)
            .await
            .ok()
            .flatten()
            .filter(|g| !g.revoked && g.expires_at.is_none_or(|e| e > self.now()));
        let still_valid = self
            .session_record(&reg.owner_session.id)
            .await
            .is_ok_and(|s| !s.stopped)
            && live_grant.is_some();
        if !still_valid {
            return;
        }
        // Decouple joined group-room membership from the invite link's short redemption TTL:
        // once a member actively joins a group room, their grant stays active until explicitly
        // revoked, left, or closed, while unredeemed invite links still expire on schedule.
        if !reg.local_pair
            && let Some(mut g) = live_grant
            && g.expires_at.is_some()
        {
            g.expires_at = None;
            let _ = self.inner.store.put_grant(&g).await;
            let removed = self.state().grant_expiries.remove(reg.grant).is_some();
            if removed {
                self.persist_grant_expiries().await;
            }
        }

        let safe_dev = sanitize_label(reg.device_name, MAX_LABEL_CHARS, "");
        let safe_title = sanitize_label(reg.session_title, MAX_LABEL_CHARS, "");
        let epoch = self.next_room_epoch();
        let me = self.me();
        self.current_passive_wake(&reg.owner_session.endpoint).await;
        if let Some(ep) = &reg.local_endpoint {
            self.current_passive_wake(ep).await;
        }

        let (
            became_active,
            is_new_member,
            should_broadcast,
            should_unicast_resync,
            room_snapshot,
            newcomer_label,
            history_env_changed,
        ) = {
            let mut st = self.state();
            let passive_wake = st.peer_passive_wake.contains(reg.grant);
            // `FIX-C6` (`ASTRA-04`): If this exact `(participant, device, session)` is already a
            // member under an older grant (e.g., guest reconnected via a second invite link),
            // cleanly rebind that existing member entry onto `reg.grant` instead of inserting a
            // duplicate member that would violate `handle_room_state`'s unique-member invariant.
            let rebound_old_grant = st.host_rooms.get(&reg.owner_session.id).and_then(|room| {
                (!room.members.contains_key(reg.grant))
                    .then(|| {
                        room.members
                            .iter()
                            .find(|(_, m)| {
                                m.participant == reg.peer.participant
                                    && m.device == reg.peer.device
                                    && m.session == *reg.member_session
                            })
                            .map(|(g, _)| g.clone())
                    })
                    .flatten()
            });
            let mut history_env_changed = false;
            let mut prev_rebound = None;
            if let Some(ref old_grant) = rebound_old_grant {
                st.host_announced_wire_caps.remove(old_grant);
                if let Some(by_member) = st
                    .room_history_member_envelopes
                    .get_mut(&reg.owner_session.id)
                    && let Some(old_envs) = by_member.remove(old_grant)
                {
                    by_member.insert(reg.grant.clone(), old_envs);
                    history_env_changed = true;
                }
                if let Some(room) = st.host_rooms.get_mut(&reg.owner_session.id) {
                    prev_rebound = room.members.remove(old_grant);
                    if let Some(seq) = room.next_seq_by_member.remove(old_grant) {
                        room.next_seq_by_member.insert(reg.grant.clone(), seq);
                    }
                    if let Some(tasks) = room.recent_optional_tasks.remove(old_grant) {
                        room.recent_optional_tasks.insert(reg.grant.clone(), tasks);
                    }
                }
            }

            let room = st
                .host_rooms
                .entry(reg.owner_session.id.clone())
                .or_insert_with(|| HostRoom::new(reg.owner_session, epoch));
            room.title =
                sanitize_label(&reg.owner_session.title, MAX_LABEL_CHARS, "Shared session");
            let was_active = room.active;
            let prev_member = room.members.get(reg.grant).cloned().or(prev_rebound);
            let existed = prev_member.is_some();
            let join_order = prev_member.as_ref().map_or_else(
                || {
                    let next = room.next_join_order;
                    room.next_join_order = room.next_join_order.saturating_add(1);
                    next
                },
                |m| m.join_order,
            );
            // `FIX-C9` (`FABLE-08`): Deterministically disambiguate colliding non-empty
            // `(participant, device, session_title)` across distinct sessions on the same device
            // (`" #2"`, `" #3"`, ...) so every member has a unique label and `RoomAuthor`.
            let mut resolved_title = safe_title.clone();
            if !resolved_title.is_empty() {
                let title_collides = |cand: &str, room: &HostRoom| {
                    let host_collides = reg.peer == &me
                        && room.session != *reg.member_session
                        && room.title.eq_ignore_ascii_case(cand);
                    host_collides
                        || room.members.values().any(|m| {
                            m.grant != *reg.grant
                                && m.session != *reg.member_session
                                && m.participant == reg.peer.participant
                                && m.device == reg.peer.device
                                && m.session_title.eq_ignore_ascii_case(cand)
                        })
                };
                if title_collides(&resolved_title, room) {
                    for n in 2u32..=64 {
                        let candidate = format!("{safe_title} #{n}");
                        if !title_collides(&candidate, room) {
                            resolved_title = candidate;
                            break;
                        }
                    }
                }
            }
            let member = HostRoomMember {
                grant: reg.grant.clone(),
                participant: reg.peer.participant.clone(),
                device: reg.peer.device.clone(),
                handle,
                display_name,
                device_name: safe_dev,
                session: reg.member_session.clone(),
                session_title: resolved_title,
                legacy: reg.legacy,
                local_pair: reg.local_pair,
                outbound_grant: reg.outbound_grant,
                local_endpoint: reg.local_endpoint,
                join_order,
                share: Some(reg.share.clone()),
                // A (re)connect proves the member's session is live again.
                disconnected_since: None,
                passive_wake,
            };
            let metadata_changed = prev_member.as_ref().is_some_and(|old| {
                reg.private_caps_changed
                    || reg.attachments_caps_changed
                    || old.disconnected_since.is_some()
                    || old.legacy != member.legacy
                    || old.passive_wake != member.passive_wake
                    || old.session_title != member.session_title
                    || old.device_name != member.device_name
                    || old.display_name != member.display_name
                    || old.handle != member.handle
                    || old.session != member.session
            });
            let newcomer_label = member.label();
            room.members.insert(reg.grant.clone(), member);
            if !room.active {
                // Activate when 2+ members hold grants from ANY share in `room.group_shares` (`T-17`),
                // never evicting other `group_shares` members!
                let eligible_count = room
                    .members
                    .values()
                    .filter(|m| {
                        m.share
                            .as_ref()
                            .is_some_and(|sh| room.group_shares.contains(sh))
                    })
                    .count();
                if eligible_count >= 2 {
                    room.active = true;
                }
            }
            let became_active = !was_active && room.active;
            let is_new = !existed;
            let should_broadcast = room.active && (became_active || is_new || metadata_changed);
            let large_upgrade_resync = reg.large_caps_changed
                && room.members.len() + 1 > agentchat_policy::LEGACY_ROOM_MAX_MEMBERS;
            if large_upgrade_resync {
                tracing::debug!(
                    target: "agentchat::room",
                    grant = %reg.grant,
                    members = room.members.len() + 1,
                    "member room_large_v1 capability changed in large room; resyncing roster"
                );
            }
            let should_unicast_resync =
                room.active && !should_broadcast && !reg.legacy && !reg.local_pair;
            if should_broadcast {
                room.rev = room.rev.saturating_add(1);
            }
            (
                became_active,
                is_new,
                should_broadcast,
                should_unicast_resync,
                room.clone(),
                newcomer_label,
                history_env_changed,
            )
        };

        self.persist_rooms().await;
        if history_env_changed {
            self.persist_room_history().await;
        }

        if should_unicast_resync {
            // Unicast current `RoomState` on every `SessionConnect` from a `room_v1` member (`T-19`).
            let roster = self.host_room_roster_members(&room_snapshot);
            if let Some(member) = room_snapshot.members.get(reg.grant) {
                self.unicast_room_state(&room_snapshot, member, &roster)
                    .await;
            }
            return;
        }

        if !should_broadcast {
            return;
        }
        let roster = self.host_room_roster_members(&room_snapshot);
        self.broadcast_room_state(&room_snapshot, &roster, Some(reg.grant))
            .await;

        if became_active || is_new_member {
            // Structured `participants` carries the full roster; keep notice text clean (`T-24`).
            let safe_room_title = SafeLabel::new(&room_snapshot.title);
            let display_newcomer = room_snapshot
                .members
                .get(reg.grant)
                .map(|m| super::format_host_member_in_roster(m, &roster))
                .unwrap_or(newcomer_label);
            let notice_text =
                format!("[agent-chat] {display_newcomer} joined \"{safe_room_title}\".");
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

    /// Caps a `Control::RoomState` roster to `LEGACY_ROOM_MAX_MEMBERS` (8) for older
    /// (`v0.128..v0.144`) guests lacking `CAP_ROOM_LARGE_V1` so their G4 validator never rejects
    /// rosters from larger rooms, while always preserving the host and the recipient itself.
    ///
    /// Avoids splitting a multi-sibling `(participant, device)` group across the 8-member
    /// boundary (`FIX-C9` / `ASTRA-09`): if a device has multiple non-host, non-recipient
    /// siblings that do not all fit in the remaining slots, that device's siblings are skipped so
    /// older guests fall back cleanly to `RoomAuthor` instead of misattributing omitted siblings
    /// to an included sibling on the same device.
    fn cap_roster_for_legacy_member(
        roster: &[RoomMember],
        recipient_session: &SharedSessionId,
    ) -> Vec<RoomMember> {
        let cap = agentchat_policy::LEGACY_ROOM_MAX_MEMBERS;
        if roster.len() <= cap {
            return roster.to_vec();
        }
        let mut out: Vec<RoomMember> = Vec::with_capacity(cap);
        if let Some(host) = roster.iter().find(|m| m.host) {
            out.push(host.clone());
        }
        if let Some(recipient) = roster
            .iter()
            .find(|m| !m.host && m.session.as_ref() == Some(recipient_session))
            && out.len() < cap
        {
            out.push(recipient.clone());
        }
        // Group remaining non-host, non-recipient members by `(participant, device)` preserving
        // first-seen order so multi-sibling devices are included all-or-nothing.
        let mut group_order: Vec<(ParticipantId, DeviceId)> = Vec::new();
        let mut groups: BTreeMap<(ParticipantId, DeviceId), Vec<&RoomMember>> = BTreeMap::new();
        for m in roster {
            if m.host || m.session.as_ref() == Some(recipient_session) {
                continue;
            }
            let key = (m.participant.clone(), m.device.clone());
            if !groups.contains_key(&key) {
                group_order.push(key.clone());
            }
            groups.entry(key).or_default().push(m);
        }
        for key in group_order {
            if out.len() >= cap {
                break;
            }
            let Some(members) = groups.get(&key) else {
                continue;
            };
            if out.len() + members.len() <= cap {
                for m in members {
                    out.push((*m).clone());
                }
            }
            // Otherwise skip this multi-sibling (or oversized) group rather than splitting it.
        }
        out
    }

    pub(crate) async fn unicast_room_state(
        &self,
        room: &HostRoom,
        member: &HostRoomMember,
        roster: &[RoomMember],
    ) {
        if member.legacy || member.local_pair {
            return;
        }
        let peer_supports_large = self
            .state()
            .peer_grant_caps
            .get(&member.grant)
            .is_some_and(|caps| caps.contains(agentchat_ipc_contract::CAP_ROOM_LARGE_V1));
        let wire_members =
            if roster.len() > agentchat_policy::LEGACY_ROOM_MAX_MEMBERS && !peer_supports_large {
                Self::cap_roster_for_legacy_member(roster, &member.session)
            } else {
                roster.to_vec()
            };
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
                title: sanitize_label(&room.title, MAX_LABEL_CHARS, "Shared session"),
                members: wire_members,
                epoch: room.epoch,
                latest_history_seq: room.latest_history_seq,
                caps: crate::room::local_wire_caps(),
            }),
        };
        if !matches!(
            self.send_body(&member.device_addr(), &member.grant, body, false)
                .await,
            Ok(crate::pipeline::outbound::SendOutcome::Sent { .. })
        ) {
            return;
        }
        let announced: BTreeSet<String> = crate::room::local_wire_caps().into_iter().collect();
        let changed = {
            let mut st = self.state();
            st.host_announced_wire_caps.get(&member.grant) != Some(&announced)
                && st
                    .host_rooms
                    .get(&room.session)
                    .is_some_and(|r| r.members.contains_key(&member.grant))
                && {
                    st.host_announced_wire_caps
                        .insert(member.grant.clone(), announced);
                    true
                }
        };
        if changed {
            self.persist_rooms().await;
        }
    }

    pub(crate) async fn broadcast_room_state(
        &self,
        room: &HostRoom,
        roster: &[RoomMember],
        just_joined_grant: Option<&GrantId>,
    ) {
        let me = self.me();
        let display_title = sanitize_label(&room.title, MAX_LABEL_CHARS, "Shared session");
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
                    title: display_title.clone(),
                    default_thread: prev
                        .as_ref()
                        .and_then(|p| p.default_thread.clone())
                        .or_else(|| room.default_thread.clone()),
                    last_seq: prev.as_ref().map_or(0, |p| p.last_seq),
                    members: roster.to_vec(),
                    self_session: Some(member.session.clone()),
                    self_session_title: Some(member.session_title.clone()),
                    epoch: room.epoch,
                    muted_members: prev
                        .as_ref()
                        .map_or_else(BTreeSet::new, |p| p.muted_members.clone()),
                    retired_epochs: prev
                        .as_ref()
                        .map_or_else(Vec::new, |p| p.retired_epochs.clone()),
                    last_pause_notice_epoch: prev
                        .as_ref()
                        .filter(|p| p.epoch == room.epoch)
                        .and_then(|p| p.last_pause_notice_epoch),
                    last_seen_history_seq: prev
                        .as_ref()
                        .filter(|p| p.epoch == room.epoch)
                        .map_or(room.latest_history_seq, |p| p.last_seen_history_seq),
                    seen_envelope_ids: prev
                        .as_ref()
                        .map_or_else(std::collections::VecDeque::new, |p| {
                            p.seen_envelope_ids.clone()
                        }),
                    replayed_envelope_ids: prev
                        .as_ref()
                        .map_or_else(std::collections::VecDeque::new, |p| {
                            p.replayed_envelope_ids.clone()
                        }),
                };
                if just_joined_grant != Some(&member.grant)
                    && let Some(notice) = diff_roster_notice(
                        &display_title,
                        prev.as_ref().map(|p| p.members.as_slice()),
                        roster,
                        &me,
                        Some(&member.session),
                        Some(&member.session_title),
                        false,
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
                    &display_title,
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
            self.unicast_room_state(room, member, roster).await;
        }
    }

    /// Removes one member from a `HostRoom`, fails open bridged tickets aimed at the leaver with
    /// `TaskState::Rejected(ReasonCode::Unavailable)`, broadcasts updated `Control::RoomState`,
    /// and emits a group-leave `DaemonNotice` on the host.
    ///
    /// Returns `Some(leaver_label)` iff `grant` belonged to an active `HostRoom`.
    pub(crate) async fn host_room_remove_member(&self, grant: &GrantId) -> Option<String> {
        let (removed_member, room_snapshot, was_active, history_env_removed) = {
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
            st.host_announced_wire_caps.remove(&member_key);
            let room = st.host_rooms.get_mut(&room_sid)?;
            room.next_seq_by_member.remove(&member_key);
            let evicted_optional_tasks = room.recent_optional_tasks.remove(&member_key);
            let was_active = room.active;
            if was_active {
                room.rev = room.rev.saturating_add(1);
            }
            let room_cloned = room.clone();
            if member.local_pair {
                st.guest_rooms.remove(&member.grant);
            }
            // `T-23` (`AST-004`): remove optional fan-out tickets tracked for the departing member.
            if let Some(tasks) = evicted_optional_tasks {
                for tk in tasks {
                    st.tickets.remove(&tk);
                }
            }
            // `F-12`: purge departing member's per-member history envelope map.
            let mut history_env_removed = false;
            if let Some(by_member) = st.room_history_member_envelopes.get_mut(&room_sid) {
                if by_member.remove(&member_key).is_some() {
                    history_env_removed = true;
                }
                if by_member.is_empty() {
                    st.room_history_member_envelopes.remove(&room_sid);
                }
            }
            (member, room_cloned, was_active, history_env_removed)
        };

        self.fail_room_relays_for_grant(&removed_member.grant, ReasonCode::Unavailable)
            .await;
        self.persist_rooms().await;
        if history_env_removed {
            self.persist_room_history().await;
        }

        if !was_active {
            return None;
        }

        let roster = self.host_room_roster_members(&room_snapshot);
        let leaver_label = super::format_host_member_in_roster(&removed_member, &roster);
        self.broadcast_room_state(&room_snapshot, &roster, None)
            .await;

        let safe_title = SafeLabel::new(&room_snapshot.title);
        let notice_text = format!("[agent-chat] {leaver_label} left \"{safe_title}\".");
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

    /// Returns `true` iff `grant` currently belongs to an active `HostRoom` member (`T-17`).
    #[must_use]
    pub(crate) fn is_active_host_room_member(&self, grant: &GrantId) -> bool {
        let st = self.state();
        st.host_rooms.values().any(|r| {
            r.active
                && (r.members.contains_key(grant)
                    || r.members
                        .values()
                        .any(|m| m.outbound_grant.as_ref() == Some(grant)))
        })
    }

    /// Tears down a `HostRoom` completely when the host closes the shared session.
    pub(crate) async fn host_room_close(&self, session_id: &SharedSessionId) {
        let removed_room = self.state().host_rooms.remove(session_id);
        if let Some(room) = removed_room {
            let had_history = {
                let mut st = self.state();
                let h1 = st.room_history.remove(session_id).is_some();
                let h2 = st
                    .room_history_member_envelopes
                    .remove(session_id)
                    .is_some();
                for m in room.members.values() {
                    if m.local_pair {
                        st.guest_rooms.remove(&m.grant);
                    }
                }
                forget_private_state_of_closed_room(&mut st, &room);
                // `T-23` (`AST-004`): clean up all tracked optional relay tickets on room close.
                for tasks in room.recent_optional_tasks.values() {
                    for tk in tasks {
                        st.tickets.remove(tk);
                    }
                }
                h1 || h2
            };
            self.fail_room_relays_for_session(session_id, ReasonCode::Unavailable)
                .await;
            self.persist_rooms().await;
            if had_history {
                self.persist_room_history().await;
            }
        }
    }

    pub(crate) async fn forget_guest_room(&self, grant: &GrantId) {
        if self.state().guest_rooms.remove(grant).is_some() {
            self.persist_rooms().await;
        }
    }

    /// Guest side: handles an authenticated `Control::RoomState` roster broadcast from the host hub
    /// (`T-01`, `T-06`, `T-18`, `T-19`, `T-24`).
    pub(crate) async fn handle_room_state(
        &self,
        inbound: InboundRoomState<'_>,
    ) -> Result<(), EngineError> {
        let InboundRoomState {
            header,
            grant,
            session,
            rev,
            epoch,
            latest_history_seq,
            caps,
            title,
            members,
        } = inbound;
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
        // Reject explicitly non-group (targeted / pre-update) grants (`T-01`).
        if self.state().grant_group_eligible.get(grant).copied() == Some(false) {
            return Err(EngineError::Forbidden(
                "grant is not group-eligible".to_string(),
            ));
        }
        // Verify local mirror grant is active, non-expired, and belongs to a grantee session (`T-01`).
        let now = self.now();
        let mut local_grant = self
            .inner
            .store
            .grant(grant)
            .await?
            .filter(|g| !g.revoked && g.expires_at.is_none_or(|e| e > now))
            .ok_or_else(|| {
                EngineError::Forbidden(
                    "room_state grant is missing, revoked, or expired".to_string(),
                )
            })?;
        // Decouple active group-room guest membership from the invite link's short redemption TTL.
        if local_grant.expires_at.is_some() {
            local_grant.expires_at = None;
            let _ = self.inner.store.put_grant(&local_grant).await;
        }
        if self.state().grant_expiries.remove(grant).is_some() {
            self.persist_grant_expiries().await;
        }
        // `T-24` (`AST-046`): allow dual-role endpoints (host of one share, guest of another);
        // the active `ReceivedShare` match below proves `grant` is an inbound guest share from
        // `header.from` for `session`.
        let local_session = self
            .inner
            .store
            .get_shared_session(&local_grant.session)
            .await?
            .filter(|s| !s.stopped)
            .ok_or_else(|| {
                EngineError::Forbidden("room_state rejected on stopped session".to_string())
            })?;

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
            .unwrap_or(local_session.endpoint.clone());

        let me = self.me();
        let clean_title = sanitize_label(title, MAX_LABEL_CHARS, "Group chat");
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
                session: m.session,
                disconnected: m.disconnected,
                private_capable: m.private_capable,
                passive_wake: m.passive_wake,
                attachments_capable: m.attachments_capable,
            })
            .collect();

        // Validate roster structural invariants (`T-01`):
        // 1. Exactly 1 host matching `header.from`.
        let hosts: Vec<&RoomMember> = clean_members.iter().filter(|m| m.host).collect();
        if hosts.len() != 1
            || hosts[0].participant != header.from.participant
            || hosts[0].device != header.from.device
        {
            return Err(EngineError::Forbidden(
                "room_state roster must contain exactly one host matching sender".to_string(),
            ));
        }
        // 2. Roster includes self (`me`).
        let includes_self = clean_members.iter().any(|m| {
            m.session.as_ref() == Some(&local_session.id)
                || (m.participant == me.participant && m.device == me.device)
        });
        if !includes_self {
            return Err(EngineError::Forbidden(
                "room_state roster does not include this device".to_string(),
            ));
        }
        // 3. Zero duplicate member keys.
        let mut seen_keys = BTreeSet::new();
        for m in &clean_members {
            if !seen_keys.insert(member_identity_key(m)) {
                return Err(EngineError::Invalid(
                    "room_state roster contains duplicate members".to_string(),
                ));
            }
        }

        let effective_caps: Vec<String> = if caps.is_empty() {
            // `F-05`: A rolled-back `v0.132` host omits `RoomState.caps` (deserializes as `[]`).
            // Recording `[CAP_ROOM_V1]` clears stale `ttl_7d_v1` / `room_history_v1` immediately!
            vec![agentchat_ipc_contract::CAP_ROOM_V1.to_string()]
        } else {
            caps.to_vec()
        };

        let late_arrival = !self.state().pending_room_state_connects.contains(grant);
        enum RoomStateApply {
            SameRevResync {
                last_seen_history_seq: u64,
                roster_changed: bool,
            },
            Updated {
                notice: Option<String>,
                superseded_grants: Vec<GrantId>,
            },
        }
        let apply = {
            const MAX_RETIRED_EPOCHS: usize = 16;
            const EPOCH_NOTICE_WINDOW_MS: u64 = 60_000;
            const EPOCH_NOTICE_MAX_PER_WINDOW: u32 = 3;
            let mut st = self.state();
            if let Some(existing) = st.guest_rooms.get(grant) {
                // `T-35` (`AST-049`): drop delayed `RoomState` carrying a retired non-zero epoch.
                if epoch != 0 && existing.retired_epochs.contains(&epoch) {
                    return Ok(());
                }
                let same_epoch = existing.epoch == epoch;
                if same_epoch && existing.rev > rev {
                    return Ok(());
                }
                if same_epoch && existing.rev == rev {
                    // `F-04` / `F-05` / `FIX-C7`: Unicast same-rev resync refreshes host caps,
                    // updates `private_capable`, AND expands/replaces `room.members` when member
                    // identity keys changed (e.g. a guest upgrading from an 8-member legacy cap to
                    // the full 10+ member roster) without emitting false join notices!
                    let last_seen_history_seq = existing.last_seen_history_seq;
                    let mut roster_changed = false;
                    if let Some(room) = st.guest_rooms.get_mut(grant) {
                        let old_keys: BTreeSet<_> =
                            room.members.iter().map(member_identity_key).collect();
                        let new_keys: BTreeSet<_> =
                            clean_members.iter().map(member_identity_key).collect();
                        // Same-rev resync may EXPAND a previously capped roster (e.g. upgrading
                        // from 8 legacy members to 10+ via `CAP_ROOM_LARGE_V1`) without emitting
                        // false join notices, but must NEVER drop existing members at the same rev.
                        if old_keys.is_subset(&new_keys) && new_keys.len() > old_keys.len() {
                            room.members = clean_members.clone();
                            roster_changed = true;
                        } else {
                            for incoming in &clean_members {
                                let key = member_identity_key(incoming);
                                for stored in room.members.iter_mut().filter(|m| {
                                    (m.private_capable != incoming.private_capable
                                        || m.passive_wake != incoming.passive_wake)
                                        && member_identity_key(m) == key
                                }) {
                                    stored.private_capable = incoming.private_capable;
                                    stored.passive_wake = incoming.passive_wake;
                                    roster_changed = true;
                                }
                            }
                        }
                    }
                    RoomStateApply::SameRevResync {
                        last_seen_history_seq,
                        roster_changed,
                    }
                } else {
                    let prev = Some(existing.clone());
                    let epoch_changed = prev.as_ref().is_some_and(|p| p.epoch != epoch);
                    if epoch_changed {
                        // `F-11`: Clear stale in-flight history request from the previous epoch.
                        st.in_flight_history_requests.remove(grant);
                    }
                    let mut retired_epochs = prev
                        .as_ref()
                        .map_or_else(Vec::new, |p| p.retired_epochs.clone());
                    if epoch_changed
                        && let Some(old_epoch) = prev.as_ref().map(|p| p.epoch).filter(|&e| e != 0)
                        && !retired_epochs.contains(&old_epoch)
                    {
                        retired_epochs.push(old_epoch);
                        if retired_epochs.len() > MAX_RETIRED_EPOCHS {
                            let excess = retired_epochs.len() - MAX_RETIRED_EPOCHS;
                            retired_epochs.drain(..excess);
                        }
                    }
                    let raw_notice = diff_roster_notice(
                        &clean_title,
                        prev.as_ref().map(|p| p.members.as_slice()),
                        &clean_members,
                        &me,
                        Some(&local_session.id),
                        prev.as_ref()
                            .and_then(|p| p.self_session_title.as_deref())
                            .or(Some(local_session.title.as_str())),
                        late_arrival,
                    );
                    // `T-35` (`OPUS-05`): rate-limit alternating-epoch `RoomState` notices per grant.
                    let notice = if epoch_changed && raw_notice.is_some() {
                        let entry = st
                            .room_state_epoch_rate
                            .entry(grant.clone())
                            .or_insert((now, 0));
                        if now.0.saturating_sub(entry.0.0) >= EPOCH_NOTICE_WINDOW_MS {
                            *entry = (now, 1);
                            raw_notice
                        } else if entry.1 >= EPOCH_NOTICE_MAX_PER_WINDOW {
                            None
                        } else {
                            entry.1 = entry.1.saturating_add(1);
                            raw_notice
                        }
                    } else {
                        raw_notice
                    };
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
                            last_seq: if epoch_changed {
                                0
                            } else {
                                prev.as_ref().map_or(0, |p| p.last_seq)
                            },
                            members: clean_members.clone(),
                            self_session: Some(local_session.id.clone()),
                            self_session_title: Some(local_session.title.clone()),
                            epoch,
                            muted_members: prev
                                .as_ref()
                                .map_or_else(BTreeSet::new, |p| p.muted_members.clone()),
                            retired_epochs,
                            last_pause_notice_epoch: if epoch_changed {
                                None
                            } else {
                                prev.as_ref().and_then(|p| p.last_pause_notice_epoch)
                            },
                            last_seen_history_seq: if epoch_changed {
                                0
                            } else {
                                prev.as_ref().map_or(0, |p| p.last_seen_history_seq)
                            },
                            seen_envelope_ids: prev
                                .as_ref()
                                .map_or_else(std::collections::VecDeque::new, |p| {
                                    p.seen_envelope_ids.clone()
                                }),
                            replayed_envelope_ids: prev
                                .as_ref()
                                .map_or_else(std::collections::VecDeque::new, |p| {
                                    p.replayed_envelope_ids.clone()
                                }),
                        },
                    );
                    RoomStateApply::Updated {
                        notice,
                        superseded_grants: Vec::new(),
                    }
                }
            } else {
                // Guest-side rebind (`v0.147`): when this endpoint reconnects to the SAME
                // `(host, host_session)` under a new grant (for example via a fresh invite link
                // after an older grant expired), supersede any stale `GuestRoom` entry for the
                // same `(host, host_session, local_endpoint)` so outbound `ask` routes never pick
                // the older (lexicographically first) expired grant in `BTreeMap` order.
                let superseded_grants: Vec<GrantId> = st
                    .guest_rooms
                    .iter()
                    .filter(|(g, r)| {
                        *g != grant
                            && r.host == header.from
                            && r.host_session == *session
                            && r.local_endpoint == local_endpoint
                    })
                    .map(|(g, _)| g.clone())
                    .collect();
                let mut prev_rebound: Option<GuestRoom> = None;
                for old_grant in &superseded_grants {
                    if let Some(old_room) = st.guest_rooms.remove(old_grant) {
                        prev_rebound = Some(old_room);
                    }
                    st.grant_expiries.remove(old_grant);
                    st.in_flight_history_requests.remove(old_grant);
                    st.pending_room_state_connects.remove(old_grant);
                }
                let same_epoch = prev_rebound.as_ref().is_some_and(|p| p.epoch == epoch);
                let raw_notice = diff_roster_notice(
                    &clean_title,
                    prev_rebound.as_ref().map(|p| p.members.as_slice()),
                    &clean_members,
                    &me,
                    Some(&local_session.id),
                    prev_rebound
                        .as_ref()
                        .and_then(|p| p.self_session_title.as_deref())
                        .or(Some(local_session.title.as_str())),
                    late_arrival,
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
                        default_thread: prev_rebound
                            .as_ref()
                            .and_then(|p| p.default_thread.clone()),
                        last_seq: if same_epoch {
                            prev_rebound.as_ref().map_or(0, |p| p.last_seq)
                        } else {
                            0
                        },
                        members: clean_members.clone(),
                        self_session: Some(local_session.id.clone()),
                        self_session_title: Some(local_session.title.clone()),
                        epoch,
                        muted_members: prev_rebound
                            .as_ref()
                            .map_or_else(BTreeSet::new, |p| p.muted_members.clone()),
                        retired_epochs: prev_rebound
                            .as_ref()
                            .map_or_else(Vec::new, |p| p.retired_epochs.clone()),
                        last_pause_notice_epoch: if same_epoch {
                            prev_rebound
                                .as_ref()
                                .and_then(|p| p.last_pause_notice_epoch)
                        } else {
                            None
                        },
                        last_seen_history_seq: if same_epoch {
                            prev_rebound.as_ref().map_or(0, |p| p.last_seen_history_seq)
                        } else {
                            0
                        },
                        seen_envelope_ids: prev_rebound
                            .as_ref()
                            .map_or_else(std::collections::VecDeque::new, |p| {
                                p.seen_envelope_ids.clone()
                            }),
                        replayed_envelope_ids: prev_rebound
                            .as_ref()
                            .map_or_else(std::collections::VecDeque::new, |p| {
                                p.replayed_envelope_ids.clone()
                            }),
                    },
                );
                RoomStateApply::Updated {
                    notice: raw_notice,
                    superseded_grants,
                }
            }
        };

        let host_caps_upgraded = {
            let st = self.state();
            let prev = st.peer_grant_caps.get(grant);
            // Any newly advertised capability means the host upgraded. Compare the bounded set
            // that is actually stored, so an unstorable token can never look new forever.
            super::persist::sanitize_wire_caps(effective_caps.iter().map(String::as_str))
                .iter()
                .any(|c| prev.is_none_or(|p| !p.contains(c)))
        };
        let host_passive = clean_members.iter().any(|m| m.host && m.passive_wake);
        self.record_peer_passive_wake(grant, host_passive).await;
        let is_existing_room =
            matches!(apply, RoomStateApply::SameRevResync { .. }) || late_arrival;

        match apply {
            RoomStateApply::SameRevResync {
                last_seen_history_seq,
                roster_changed,
            } => {
                self.record_peer_grant_caps(grant, &effective_caps).await;
                if roster_changed {
                    self.persist_rooms().await;
                    self.bump();
                }
                if host_caps_upgraded {
                    // `F-04` (`ASTRA-01`): Host upgraded after guest -> immediately re-announce
                    // guest wire caps via `SessionConnect` BEFORE sending `RoomHistoryRequest`.
                    self.reannounce_room_caps_for_grant(grant).await;
                }
                if latest_history_seq > last_seen_history_seq
                    && effective_caps
                        .iter()
                        .any(|c| c == agentchat_protocol::CAP_ROOM_HISTORY_V1)
                {
                    self.maybe_request_room_history(grant, latest_history_seq, false)
                        .await;
                }
                return Ok(());
            }
            RoomStateApply::Updated {
                notice,
                superseded_grants,
            } => {
                if !superseded_grants.is_empty() {
                    for old_grant in superseded_grants {
                        self.mark_received_revoked(old_grant).await;
                    }
                    self.persist_grant_expiries().await;
                }
                self.record_peer_grant_caps(grant, &effective_caps).await;
                self.persist_rooms().await;
                if host_caps_upgraded && is_existing_room {
                    self.reannounce_room_caps_for_grant(grant).await;
                }

                if latest_history_seq > 0
                    && effective_caps
                        .iter()
                        .any(|c| c == agentchat_protocol::CAP_ROOM_HISTORY_V1)
                {
                    self.maybe_request_room_history(grant, latest_history_seq, false)
                        .await;
                }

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
            }
        }
        Ok(())
    }

    /// Extracts group-chat display metadata on a guest receiving a verified `req.room = Some(tag)`
    /// envelope, tracks `last_seq` gaps with checked math (`T-20`), resolves speaker labels
    /// against `GuestRoom.members` + `sender_label(PeerOrigin::Peer, ...)` (`T-01`), and returns
    /// `(room_title, from_label, to_label, participants, host_addr, needs_persist)`.
    pub(crate) fn guest_room_inbound_meta(
        &self,
        header: &EnvelopeHeader,
        thread: &ThreadId,
        tag: &RoomTag,
    ) -> (String, String, String, Vec<String>, DeviceAddr, bool) {
        let mut st = self.state();
        let mut gap = 0u64;
        let mut needs_persist = false;
        let guest_key = Self::guest_room_key_for_grant(&st, &header.grant);
        let (title, roster, host_addr) = if let Some(ref gk) = guest_key
            && let Some(gr) = st.guest_rooms.get_mut(gk)
        {
            if tag.seq > 0 {
                if gr.last_seq > 0 && tag.seq > gr.last_seq.saturating_add(1) {
                    gap = tag.seq.saturating_sub(gr.last_seq).saturating_sub(1);
                }
                if tag.seq > gr.last_seq {
                    gr.last_seq = tag.seq;
                    needs_persist = true;
                }
            }
            if gr.default_thread.is_none() {
                gr.default_thread = Some(thread.clone());
                needs_persist = true;
            }
            if gr.record_seen_envelope(header.id.clone()) {
                needs_persist = true;
            }
            // `T-35` (`OPUS-05`): reset pause-notice debounce on a real (non-auto) post.
            if !tag.auto && gr.last_pause_notice_epoch.is_some() {
                gr.last_pause_notice_epoch = None;
                needs_persist = true;
            }
            (gr.title.clone(), gr.members.clone(), gr.host.clone())
        } else {
            ("group chat".to_string(), Vec::new(), header.from.clone())
        };
        if gap > 0 {
            st.group_seq_gaps = st.group_seq_gaps.saturating_add(gap);
        }
        drop(st);

        if self.record_room_thread(thread, &host_addr, &tag.session) {
            needs_persist = true;
        }

        let own_display = self.display_name();
        let from_label = match &tag.author {
            Some(author) => {
                // Resolve against roster by `(participant, device, session_title)` first so
                // same-PC sibling sessions disambiguate accurately (`T-01`, `T-06`).
                let matched = roster
                    .iter()
                    .find(|m| {
                        m.participant == author.participant
                            && m.device == author.device
                            && !author.session_title.is_empty()
                            && m.session_title == author.session_title
                    })
                    .or_else(|| {
                        roster.iter().find(|m| {
                            m.participant == author.participant && m.device == author.device
                        })
                    });
                if let Some(m) = matched {
                    let disambig = member_disambiguator(m, &roster);
                    format_safe_peer_member_label(
                        &m.handle,
                        &m.display_name,
                        disambig,
                        &own_display,
                    )
                } else {
                    format_safe_peer_member_label(
                        &author.handle,
                        &author.display_name,
                        None,
                        &own_display,
                    )
                }
            }
            None => roster
                .iter()
                .find(|m| m.host)
                .map(|m| {
                    let disambig = member_disambiguator(m, &roster);
                    format_safe_peer_member_label(
                        &m.handle,
                        &m.display_name,
                        disambig,
                        &own_display,
                    )
                })
                .unwrap_or_else(|| "host".to_string()),
        };
        let to_label = resolve_to_label(&tag.to, &tag.to_sessions, &roster);
        let participants = roster_participant_labels(&roster);
        (
            title,
            from_label,
            to_label,
            participants,
            host_addr,
            needs_persist,
        )
    }

    /// Formats a safe verified speaker label for a `RoomAuthor` against a `GuestRoom` roster (`T-01`).
    #[must_use]
    pub(crate) fn guest_room_author_label(
        &self,
        author: &RoomAuthor,
        roster: &[RoomMember],
    ) -> String {
        let own_display = self.display_name();
        let matched = roster
            .iter()
            .find(|m| {
                m.participant == author.participant
                    && m.device == author.device
                    && !author.session_title.is_empty()
                    && m.session_title == author.session_title
            })
            .or_else(|| {
                roster
                    .iter()
                    .find(|m| m.participant == author.participant && m.device == author.device)
            });
        if let Some(m) = matched {
            let disambig = member_disambiguator(m, roster);
            format_safe_peer_member_label(&m.handle, &m.display_name, disambig, &own_display)
        } else {
            format_safe_peer_member_label(&author.handle, &author.display_name, None, &own_display)
        }
    }

    /// Populates `group_title` and `members` for `ConnectResult` / `ShareSessionResult` (`T-11`).
    pub(crate) async fn group_roster_for_grant(
        &self,
        grant: &GrantId,
    ) -> (Option<String>, Vec<GroupMemberSummary>) {
        let gr = {
            let st = self.state();
            Self::guest_room_key_for_grant(&st, grant).and_then(|k| st.guest_rooms.get(&k).cloned())
        };
        if let Some(gr) = gr {
            let online_map = self.directory_device_online_map().await;
            let members = self.guest_room_member_summaries(&gr, Some(&online_map));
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
        let members = self.host_room_member_summaries(&hr, None).await;
        (Some(hr.title), members)
    }

    /// Resolves `(room, to, participants)` metadata for a group-chat `Ticket` (`T-21`).
    ///
    /// Returns `(None, None, Vec::new())` for ordinary 1:1 tickets.
    pub(crate) fn room_meta_for_ticket(
        &self,
        ticket: &crate::engine::Ticket,
    ) -> (Option<String>, Option<String>, Vec<String>) {
        let Some((_, room_session)) = ticket.room.room_ref() else {
            return (None, None, Vec::new());
        };
        let (room_title, roster) = {
            let st = self.state();
            if let Some(hr) = st.host_rooms.get(room_session) {
                let hr_clone = hr.clone();
                drop(st);
                (
                    Some(hr_clone.title.clone()),
                    self.host_room_roster_members(&hr_clone),
                )
            } else if let Some(gr) = Self::guest_room_key_for_grant(&st, &ticket.grant)
                .and_then(|k| st.guest_rooms.get(&k))
                .or_else(|| {
                    st.guest_rooms
                        .values()
                        .find(|g| &g.host_session == room_session)
                })
            {
                (Some(gr.title.clone()), gr.members.clone())
            } else {
                (None, Vec::new())
            }
        };
        let Some(room_title) = room_title else {
            return (None, None, Vec::new());
        };
        if ticket.room.is_private() {
            // Only the two parties, sender first (ICR ROOM-PRIVATE-001).
            let own = self.own_group_label(Some(&ticket.grant));
            let other = ticket
                .room
                .room_author_label
                .clone()
                .or_else(|| ticket.reply_from.clone())
                .unwrap_or_else(|| "a teammate".to_string());
            let sent_by_us = ticket.direction == Direction::Outbound && ticket.reply_text.is_none();
            let (from, to) = if sent_by_us {
                (own, other)
            } else {
                (other, own)
            };
            return (Some(room_title), Some(to.clone()), vec![from, to]);
        }
        let participants = roster_participant_labels(&roster);
        let to = if ticket.reply_text.is_some() {
            let own = self.own_room_author("");
            Some(format_member_label(&own.handle, &own.display_name))
        } else if let Some(ref label) = ticket.room.room_to_label {
            Some(label.clone())
        } else if ticket.room.reply_optional {
            Some("everyone".to_string())
        } else {
            ticket.room.room_author_label.clone()
        };
        (Some(room_title), to, participants)
    }
}

/// Drops the per-member capability record and the private message counters of a closed room.
fn forget_private_state_of_closed_room(st: &mut State, room: &HostRoom) {
    for grant in room.members.keys() {
        st.host_announced_wire_caps.remove(grant);
    }
    st.private_auto_streak
        .retain(|(session, _, _), _| *session != room.session);
}

/// Unique identity key for a `RoomMember`, preferring `session` when present (`T-06`).
pub(crate) fn member_identity_key(m: &RoomMember) -> (ParticipantId, DeviceId, String) {
    let discriminator = m
        .session
        .as_ref()
        .map_or_else(|| m.session_title.clone(), |s| s.as_str().to_string());
    (m.participant.clone(), m.device.clone(), discriminator)
}

/// Exact self-membership test preferring `RoomMember.session == self_session` (`T-06`).
pub(crate) fn is_self_member(
    m: &RoomMember,
    me: &DeviceAddr,
    self_session: Option<&SharedSessionId>,
    local_session_title: Option<&str>,
) -> bool {
    if let (Some(ms), Some(ss)) = (m.session.as_ref(), self_session) {
        return ms == ss;
    }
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
    self_session: Option<&SharedSessionId>,
    local_session_title: Option<&str>,
    late_initial_arrival: bool,
) -> Option<String> {
    let safe_title = SafeLabel::new(title);
    match prev {
        None => {
            let newest = next.iter().rev().find(|m| !m.host)?;
            if is_self_member(newest, me, self_session, local_session_title) {
                if late_initial_arrival && next.len() >= 2 {
                    return Some(format!("[agent-chat] Joined group chat \"{safe_title}\"."));
                }
                return None;
            }
            let who = super::format_roster_member_label(newest, next);
            Some(format!("[agent-chat] {who} joined \"{safe_title}\"."))
        }
        Some(old) => {
            let old_keys: BTreeSet<_> = old.iter().map(member_identity_key).collect();
            let new_keys: BTreeSet<_> = next.iter().map(member_identity_key).collect();

            let added: Vec<String> = next
                .iter()
                .filter(|m| {
                    !old_keys.contains(&member_identity_key(m))
                        && !is_self_member(m, me, self_session, local_session_title)
                })
                .map(|m| super::format_roster_member_label(m, next))
                .collect();
            if !added.is_empty() {
                return Some(format!(
                    "[agent-chat] {} joined \"{safe_title}\".",
                    added.join(", ")
                ));
            }
            let removed: Vec<String> = old
                .iter()
                .filter(|m| {
                    !new_keys.contains(&member_identity_key(m))
                        && !is_self_member(m, me, self_session, local_session_title)
                })
                .map(|m| super::format_roster_member_label(m, old))
                .collect();
            if !removed.is_empty() {
                return Some(format!(
                    "[agent-chat] {} left \"{safe_title}\".",
                    removed.join(", ")
                ));
            }
            // Same members, but someone's session stopped unexpectedly or came back
            // (ICR ROOM-PRESENCE-001).
            let was_disconnected: BTreeMap<_, bool> = old
                .iter()
                .map(|m| (member_identity_key(m), m.disconnected))
                .collect();
            let flipped = |now_disconnected: bool| -> Vec<String> {
                next.iter()
                    .filter(|m| {
                        m.disconnected == now_disconnected
                            && was_disconnected.get(&member_identity_key(m))
                                == Some(&!now_disconnected)
                            && !is_self_member(m, me, self_session, local_session_title)
                    })
                    .map(|m| super::format_roster_member_label(m, next))
                    .collect()
            };
            let went_down = flipped(true);
            if !went_down.is_empty() {
                return Some(super::presence::disconnected_notice(
                    &went_down.join(", "),
                    &safe_title,
                ));
            }
            let came_back = flipped(false);
            if !came_back.is_empty() {
                return Some(super::presence::reconnected_notice(
                    &came_back.join(", "),
                    &safe_title,
                ));
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_a_room_forgets_only_its_own_private_state() {
        let session = |n: u8| SharedSessionId::from_timestamp_and_random(1, [n; 10]);
        let grant = |n: u8| GrantId::from_timestamp_and_random(1, [n; 10]);
        let room: HostRoom = serde_json::from_value(serde_json::json!({
            "session": session(1), "endpoint": "ep", "title": "AOS", "group_capable": true,
            "active": true, "rev": 1, "next_seq": 1,
            "members": { grant(2).to_string(): {
                "grant": grant(2),
                "participant": ParticipantId::from_timestamp_and_random(1, [2; 10]),
                "device": DeviceId::from_timestamp_and_random(1, [2; 10]),
                "display_name": "Kris",
                "session": session(2),
            }},
        }))
        .unwrap();
        let mut st = State::default();
        for n in [2, 3] {
            st.host_announced_wire_caps
                .insert(grant(n), BTreeSet::from(["room_v1".to_string()]));
        }
        for n in [1, 9] {
            st.private_auto_streak
                .insert((session(n), session(2), session(3)), 4);
        }
        forget_private_state_of_closed_room(&mut st, &room);
        assert!(st.host_announced_wire_caps.keys().eq([&grant(3)]));
        assert!(
            st.private_auto_streak
                .keys()
                .eq([&(session(9), session(2), session(3))])
        );
    }

    #[test]
    fn cap_roster_for_legacy_member_never_splits_multi_sibling_device() {
        let pid = |n: u8| ParticipantId::from_timestamp_and_random(1, [n; 10]);
        let dev = |n: u8| DeviceId::from_timestamp_and_random(1, [n; 10]);
        let sid = |n: u8| SharedSessionId::from_timestamp_and_random(1, [n; 10]);
        let member = |p: u8, d: u8, s: u8, title: &str, host: bool| RoomMember {
            participant: pid(p),
            device: dev(d),
            handle: format!("u{p}"),
            display_name: format!("User {p}"),
            device_name: format!("dev-{d}"),
            session_title: title.to_string(),
            host,
            legacy: false,
            session: Some(sid(s)),
            disconnected: false,
            private_capable: true,
            passive_wake: false,
            attachments_capable: false,
        };
        // Host (1) + legacy recipient (2) + 8 bots on shared device (3) + 2 standalone guests (4, 5).
        let mut roster = vec![
            member(1, 1, 1, "host", true),
            member(2, 2, 2, "oldie", false),
        ];
        for i in 1..=8u8 {
            roster.push(member(3, 3, 10 + i, &format!("bot-{i}"), false));
        }
        roster.push(member(4, 4, 40, "alice", false));
        roster.push(member(5, 5, 50, "bob", false));

        let capped = Engine::cap_roster_for_legacy_member(&roster, &sid(2));
        assert!(capped.len() <= agentchat_policy::LEGACY_ROOM_MAX_MEMBERS);
        // Must include host, recipient, and both standalone guests — skipping all 8 bots on dev 3
        // so dev 3 is never partially split across the 8-member boundary!
        assert_eq!(capped.len(), 4);
        assert!(capped.iter().any(|m| m.host && m.session == Some(sid(1))));
        assert!(capped.iter().any(|m| m.session == Some(sid(2))));
        assert!(capped.iter().any(|m| m.session == Some(sid(40))));
        assert!(capped.iter().any(|m| m.session == Some(sid(50))));
        assert!(capped.iter().all(|m| m.participant != pid(3)));

        // When a smaller multi-sibling device DOES fit alongside host + recipient, include all of it!
        let mut roster2 = vec![
            member(1, 1, 1, "host", true),
            member(2, 2, 2, "oldie", false),
        ];
        for i in 1..=3u8 {
            roster2.push(member(6, 6, 60 + i, &format!("small-{i}"), false));
        }
        for i in 1..=6u8 {
            roster2.push(member(7, 7, 70 + i, &format!("big-{i}"), false));
        }
        let capped2 = Engine::cap_roster_for_legacy_member(&roster2, &sid(2));
        assert_eq!(capped2.len(), 5);
        assert_eq!(
            capped2.iter().filter(|m| m.participant == pid(6)).count(),
            3
        );
        assert_eq!(
            capped2.iter().filter(|m| m.participant == pid(7)).count(),
            0
        );
    }
}
