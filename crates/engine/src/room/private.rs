//! Private 1-member group messages (`ICR ROOM-PRIVATE-001`): outbound sends, verified inbound
//! metadata, private pair threads, the per-pair automatic-message cap, and the hub relay between
//! two guests.
//!
//! Confidentiality rules enforced here:
//! - Only the sender and the one addressed member ever receive the message, its reply, or a
//!   failure. Nothing in this module can reach a group-wide path: those need a
//!   [`super::audience::RoomWide`] proof, which a private message cannot produce.
//! - A guest never seals a private message for a host that did not advertise `room_private_v1`,
//!   and the envelope it does seal names an unroutable addressee, so a host that rolled back
//!   rejects it instead of posting it to the group.
//! - The host's `agentchatd` relays guest-to-guest private messages in memory. It stores no
//!   plaintext and shows nothing to the host's own agent, inbox, holds, or activity feed.

use agentchat_ipc_contract::{AskParams, AskResult, CAP_ROOM_PRIVATE_V1, DeliveryId, WakePath};
use agentchat_policy::{Cleared, InboundDelivery, PeerOrigin, SafeLabel, guidance};
use agentchat_protocol::{
    BodyKind, DeviceAddr, EnvelopeBody, EnvelopeHeader, GrantId, Intent, ReasonCode, Request,
    RoomPrivate, RoomTag, SharedSessionId, TaskId, TaskState, ThreadId,
};
use agentchat_server_contract::ActivityEventKind;

use super::model::{
    ActiveRoomView, DeliveryClass, HostDeliveryOutcome, HostDeliverySpec, HostRoom, HostRoomMember,
    MAX_ROOM_THREADS, PrivateRoomRef, RoomRelayBridge, RoomTargetMember, RoomTicketMeta,
};
use super::send::OutboundSendSettlement;
use super::{
    format_legacy_private_group_prefix, format_member_label, format_safe_peer_member_label,
    member_disambiguator,
};
use crate::ask::{WaitGuard, preambles_for_reply};
use crate::engine::{
    Caller, ConnId, Direction, Engine, EngineError, State, StoredOutboundTicket, Ticket,
};
use crate::live::ConfinedTurn;
use crate::pipeline::outbound::SendOutcome;

/// Minimum spacing between capability re-checks triggered by rejected private messages.
const PRIVATE_CAPS_REFRESH_S: u64 = 60;

/// Verified display metadata of a private message this daemon's own session received.
#[derive(Clone, Debug)]
pub(crate) struct PrivateInbound {
    pub room: PrivateRoomRef,
    pub title: String,
    pub from_label: String,
    pub to_label: String,
}

impl PrivateInbound {
    /// The two parties, sender first. Never the full roster.
    pub(crate) fn participants(&self) -> Vec<String> {
        vec![self.from_label.clone(), self.to_label.clone()]
    }

    pub(crate) fn ticket_meta(&self) -> RoomTicketMeta {
        RoomTicketMeta {
            reply_optional: false,
            room_session: None,
            room_host: None,
            room_author_label: Some(self.from_label.clone()),
            room_to_label: Some(self.to_label.clone()),
            private_room: Some(self.room.clone()),
        }
    }
}

/// Doorbell topic for a private message: the group title, marked private.
#[must_use]
pub(crate) fn private_wake_title(title: &str) -> String {
    format!("{} (private)", SafeLabel::new(title))
}

/// What this daemon must do with an authenticated private request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrivateIntake {
    /// Addressed to this daemon's own session (as the group host or as a guest).
    Own,
    /// Addressed to another member; this daemon only relays it as the group's hub.
    HubTransit,
    /// Names no room or member this daemon can verify. Must be rejected, never shown.
    Unroutable,
}

/// `true` iff `member`'s daemon marks private messages as private.
pub(crate) fn member_private_capable(st: &State, member: &HostRoomMember) -> bool {
    !member.legacy
        && (member.local_pair
            || st
                .peer_grant_caps
                .get(&member.grant)
                .is_some_and(|c| c.contains(CAP_ROOM_PRIVATE_V1)))
}

/// `AskResult.guidance` / `TicketStatusResult.guidance` for a settled private ticket.
pub(crate) fn private_failure_guidance(
    state: TaskState,
    reason: Option<ReasonCode>,
) -> Option<&'static str> {
    match (state, reason) {
        (TaskState::Rejected, Some(ReasonCode::Unavailable)) => {
            Some(guidance::GROUP_PRIVATE_NOT_DELIVERED)
        }
        (TaskState::Rejected, Some(ReasonCode::UnsupportedVersion)) => {
            Some(guidance::GROUP_PRIVATE_HOST_UNSUPPORTED_GUIDANCE)
        }
        _ => None,
    }
}

impl Engine {
    // -----------------------------------------------------------------------------------------
    // Verified inbound metadata
    // -----------------------------------------------------------------------------------------

    /// Classifies a wire request carrying `RoomTag.private` before anything is shown or held.
    pub(crate) fn classify_private_intake(
        &self,
        header: &EnvelopeHeader,
        tag: &RoomTag,
        peer: &SharedSessionId,
    ) -> PrivateIntake {
        let st = self.state();
        // Host first: a same-PC guest's grant also keys its own `GuestRoom` on this daemon.
        if let Some(room) = st.host_rooms.get(&tag.session)
            && room.active
            && room.members.contains_key(&header.grant)
        {
            return if *peer == room.session {
                PrivateIntake::Own
            } else {
                PrivateIntake::HubTransit
            };
        }
        let Some(room) = Self::guest_room_key_for_grant(&st, &header.grant)
            .filter(|key| !st.revoked_received.contains(key))
            .and_then(|key| st.guest_rooms.get(&key))
        else {
            return PrivateIntake::Unroutable;
        };
        let for_this_session = tag.to_sessions.is_empty()
            || room
                .self_session
                .as_ref()
                .is_none_or(|own| tag.to_sessions.contains(own));
        if room.host == header.from && room.host_session == tag.session && for_this_session {
            PrivateIntake::Own
        } else {
            PrivateIntake::Unroutable
        }
    }

    /// Resolves who sent a private request held or delivered for this daemon's own session, from
    /// the authenticated `(from, grant)` pair. `None` for public tags and unverified rooms.
    ///
    /// Locally persisted copies hide `tag.session` from older daemons (see
    /// `agentchat_policy::to_record`), so the room is found through the grant.
    pub(crate) fn private_inbound(
        &self,
        from: &DeviceAddr,
        grant: &GrantId,
        tag: &RoomTag,
    ) -> Option<PrivateInbound> {
        let peer = &tag.private.as_ref()?.peer;
        let masked = tag.session == RoomTag::unroutable_private_session();
        let own_display = self.display_name();
        let hosted = {
            let st = self.state();
            st.host_rooms
                .values()
                .find(|r| {
                    r.active
                        && r.members.contains_key(grant)
                        && (masked || r.session == tag.session)
                })
                .cloned()
        };
        if let Some(room) = hosted {
            let member = room.members.get(grant)?;
            // `peer` names the host on the guest's envelope and the sender once rebound locally.
            if *peer != room.session && *peer != member.session {
                return None;
            }
            let host = self.own_room_author(&room.title);
            return Some(PrivateInbound {
                room: PrivateRoomRef {
                    host: self.me(),
                    session: room.session.clone(),
                    peer_session: member.session.clone(),
                },
                from_label: member.label(),
                to_label: format_member_label(&host.handle, &host.display_name),
                title: room.title,
            });
        }
        let room = {
            let st = self.state();
            let key = Self::guest_room_key_for_grant(&st, grant)
                .filter(|key| !st.revoked_received.contains(key))?;
            st.guest_rooms.get(&key).cloned()?
        };
        if room.host != *from || !(masked || room.host_session == tag.session) {
            return None;
        }
        let from_label = match room
            .members
            .iter()
            .find(|m| m.session.as_ref() == Some(peer))
        {
            Some(m) => format_safe_peer_member_label(
                &m.handle,
                &m.display_name,
                member_disambiguator(m, &room.members),
                &own_display,
            ),
            None => match &tag.author {
                Some(author) => self.guest_room_author_label(author, &room.members),
                None => "host".to_string(),
            },
        };
        Some(PrivateInbound {
            room: PrivateRoomRef {
                host: room.host,
                session: room.host_session,
                peer_session: peer.clone(),
            },
            title: room.title,
            from_label,
            to_label: self.own_group_label(Some(grant)),
        })
    }

    /// This session's own label as the group sees it: from the roster when `grant` binds a guest
    /// room (a guest may not have looked up its own handle yet), else this host's identity.
    pub(crate) fn own_group_label(&self, grant: Option<&GrantId>) -> String {
        let from_roster = grant.and_then(|grant| {
            let st = self.state();
            let room = st
                .guest_rooms
                .get(&Self::guest_room_key_for_grant(&st, grant)?)?;
            let own = room.self_session.as_ref()?;
            room.members
                .iter()
                .find(|m| m.session.as_ref() == Some(own))
                .map(|m| format_member_label(&m.handle, &m.display_name))
        });
        from_roster.unwrap_or_else(|| {
            let own = self.own_room_author("");
            format_member_label(&own.handle, &own.display_name)
        })
    }

    /// Whether private messages work in the guest room behind `grant`.
    pub(crate) fn guest_room_private_ready(st: &State, me: &DeviceAddr, grant: &GrantId) -> bool {
        Self::guest_room_key_for_grant(st, grant)
            .and_then(|key| st.guest_rooms.get(&key).map(|room| (key, room)))
            .is_some_and(|(key, room)| {
                room.host == *me
                    || st
                        .peer_grant_caps
                        .get(&key)
                        .is_some_and(|c| c.contains(CAP_ROOM_PRIVATE_V1))
            })
    }

    /// `ConnectResult.group_private_messages`: present only when `connect` joined a group chat.
    pub(crate) fn group_private_messages(
        &self,
        grant: &GrantId,
        group_title: Option<&String>,
    ) -> Option<bool> {
        let me = self.me();
        group_title.map(|_| Self::guest_room_private_ready(&self.state(), &me, grant))
    }

    // -----------------------------------------------------------------------------------------
    // Private pair threads
    // -----------------------------------------------------------------------------------------

    /// Refuses reusing a private pair's thread on any other route, so a follow-up that forgot the
    /// `private:` selector fails instead of continuing a private exchange in front of the group.
    pub(crate) fn check_not_private_thread(
        &self,
        thread: Option<&ThreadId>,
    ) -> Result<(), EngineError> {
        if thread.is_some_and(|th| self.state().private_threads.contains_key(th)) {
            return Err(EngineError::Invalid(
                "That thread belongs to a private 1-on-1 exchange and cannot be used for public group messages or a different member."
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn is_public_room_thread(st: &State, pair: &PrivateRoomRef, thread: &ThreadId) -> bool {
        st.room_threads.contains_key(thread)
            || st
                .host_rooms
                .get(&pair.session)
                .is_some_and(|r| r.default_thread.as_ref() == Some(thread))
            || st.guest_rooms.values().any(|r| {
                r.host_session == pair.session && r.default_thread.as_ref() == Some(thread)
            })
    }

    /// Remembers `thread` as private to `pair` (bounded). Returns `false` when it already belongs
    /// to the group or to another pair.
    pub(crate) fn record_private_thread(&self, thread: &ThreadId, pair: &PrivateRoomRef) -> bool {
        let mut st = self.state();
        if let Some(existing) = st.private_threads.get(thread) {
            return existing == pair;
        }
        if Self::is_public_room_thread(&st, pair, thread) {
            return false;
        }
        while st.private_threads.len() >= MAX_ROOM_THREADS {
            let Some(oldest) = st.private_threads_order.pop_front() else {
                break;
            };
            st.private_threads.remove(&oldest);
        }
        st.private_threads.insert(thread.clone(), pair.clone());
        st.private_threads_order.push_back(thread.clone());
        true
    }

    /// The thread for a private send: an explicit one when it is not shared with anyone else,
    /// otherwise the pair's own thread, minted on first use.
    fn private_thread_for(
        &self,
        explicit: Option<&ThreadId>,
        pair: &PrivateRoomRef,
    ) -> Result<ThreadId, EngineError> {
        if let Some(thread) = explicit {
            let (recorded_elsewhere, same_exchange) = {
                let st = self.state();
                (
                    st.private_threads.get(thread).is_some_and(|p| p != pair),
                    // Both ends of a same-PC pair share this daemon, so the thread may be
                    // recorded from the other end's point of view.
                    st.tickets
                        .values()
                        .any(|t| t.thread == *thread && t.room.private_room.as_ref() == Some(pair)),
                )
            };
            if same_exchange {
                return Ok(thread.clone());
            }
            if recorded_elsewhere {
                self.check_not_private_thread(Some(thread))?;
            }
            if !self.record_private_thread(thread, pair) {
                return Err(EngineError::Invalid(
                    "Cannot reuse the shared group thread for a private message; omit `thread` to use a private thread."
                        .to_string(),
                ));
            }
            return Ok(thread.clone());
        }
        let existing = {
            let st = self.state();
            st.private_threads_order
                .iter()
                .rev()
                .find(|th| {
                    st.private_threads.get(*th) == Some(pair)
                        && !Self::is_public_room_thread(&st, pair, th)
                })
                .cloned()
        };
        Ok(existing.unwrap_or_else(|| {
            let fresh = self.inner.ids.thread();
            let _ = self.record_private_thread(&fresh, pair);
            fresh
        }))
    }

    /// Advances the pair's automatic-message streak on the hub. Returns `false` once agents have
    /// gone back and forth more than `room_auto_streak_max` times without a person. Unlike the
    /// group breaker this never posts a notice, which would reveal the exchange.
    fn advance_private_streak(
        &self,
        room: &SharedSessionId,
        a: &SharedSessionId,
        b: &SharedSessionId,
        auto: bool,
    ) -> bool {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let key = (room.clone(), lo.clone(), hi.clone());
        let mut st = self.state();
        if !auto {
            st.private_auto_streak.remove(&key);
            return true;
        }
        if !st.private_auto_streak.contains_key(&key)
            && st.private_auto_streak.len() >= MAX_ROOM_THREADS
        {
            st.private_auto_streak.pop_first();
        }
        let streak = st.private_auto_streak.entry(key).or_insert(0);
        *streak = streak.saturating_add(1);
        *streak <= self.limits().room_auto_streak_max
    }

    // -----------------------------------------------------------------------------------------
    // Outbound: host or guest -> one member
    // -----------------------------------------------------------------------------------------

    /// Sends a private message to exactly one member of `room`.
    #[allow(
        clippy::too_many_arguments,
        reason = "group-chat ask parameters threaded from ask_inner"
    )]
    pub(crate) async fn ask_private_member(
        &self,
        caller: &Caller,
        conn: Option<ConnId>,
        params: AskParams,
        room: ActiveRoomView,
        target: RoomTargetMember,
        confined: Option<&ConfinedTurn>,
    ) -> Result<(AskResult, Option<DeliveryId>), EngineError> {
        if agentchat_policy::canonical_request_intent(params.intent) != Intent::Ask {
            return Err(EngineError::Invalid(
                "group chats only support normal messages (`ask`), not action or handoff intents"
                    .to_string(),
            ));
        }
        let auto = confined.is_some();
        let me = self.me();
        let labels = PrivateAskLabels {
            room_title: room.title.clone(),
            own: self.own_group_label(room.guest_grant.as_ref()),
            target: target.label(),
        };

        // Fail closed BEFORE sealing anything: an older host would show this to the whole group.
        if let Some(grant) = &room.guest_grant
            && !Self::guest_room_private_ready(&self.state(), &me, grant)
        {
            let thread = params
                .thread
                .clone()
                .unwrap_or_else(|| self.inner.ids.thread());
            return Ok((
                self.refused_private_ask(
                    caller,
                    &labels,
                    self.inner.ids.task(),
                    thread,
                    ReasonCode::UnsupportedVersion,
                )
                .await,
                None,
            ));
        }
        let peer_session = target.member_session.clone().ok_or_else(|| {
            EngineError::Invalid(guidance::GROUP_PRIVATE_HOST_UNSUPPORTED_GUIDANCE.to_string())
        })?;
        let pair = room.private_ref(peer_session.clone());

        let route = if let Some(grant) = room.guest_grant.clone() {
            // Guest: the host's daemon relays, or receives it when the host is the target.
            PrivateAskRoute {
                device: room.host.clone(),
                is_local: room.host == me && self.is_local_pair_grant(&grant),
                grant,
                session: room.session.clone(),
                legacy: false,
                to: RoomTag::unroutable_private_participant(),
                to_session: RoomTag::unroutable_private_session(),
                tag_peer: peer_session,
                reply_from: None,
            }
        } else {
            let member = target
                .member_grant
                .as_ref()
                .and_then(|g| {
                    self.state()
                        .host_rooms
                        .get(&room.session)
                        .and_then(|r| r.members.get(g).cloned())
                })
                .ok_or_else(|| {
                    EngineError::NotFound("target member is no longer connected".to_string())
                })?;
            if member.legacy && member.participant == me.participant {
                return Err(EngineError::Unavailable(
                    "legacy own device cannot receive group messages until updated".to_string(),
                ));
            }
            PrivateAskRoute {
                device: if member.local_pair {
                    me.clone()
                } else {
                    member.device_addr()
                },
                grant: member.send_grant().clone(),
                is_local: member.local_pair,
                session: member.session.clone(),
                legacy: member.legacy,
                to: member.participant.clone(),
                to_session: member.session.clone(),
                tag_peer: room.session.clone(),
                reply_from: Some(labels.target.clone()),
            }
        };

        let thread = self.private_thread_for(params.thread.as_ref(), &pair)?;
        self.persist_rooms().await;
        let task = self.inner.ids.task();
        if room.is_host
            && !self.advance_private_streak(&room.session, &room.session, &pair.peer_session, auto)
        {
            let res = self
                .refused_private_ask(caller, &labels, task, thread, ReasonCode::RateLimited)
                .await;
            return Ok((res, None));
        }
        let turn_budget = params
            .turn_budget
            .map(|b| self.clamp_turn_budget(b))
            .or_else(|| self.thread_budget(&thread));
        let Some(inserted_budget) = self.try_reserve_thread_turn(&thread, turn_budget) else {
            let mut res = self
                .refused_private_ask(caller, &labels, task, thread, ReasonCode::RateLimited)
                .await;
            res.turns_remaining = Some(0);
            return Ok((res, None));
        };

        let wire_task = self
            .maybe_bridge_local_room_task(route.is_local, &task, &route.grant, room.is_host)
            .await;
        let (text, tag) = if route.legacy {
            (
                format_legacy_private_group_prefix(
                    &labels.room_title,
                    &labels.own,
                    &labels.target,
                    &params.text,
                    self.limits().max_body_bytes as usize,
                ),
                None,
            )
        } else {
            (
                params.text.clone(),
                Some(RoomTag {
                    session: room.session.clone(),
                    seq: 0,
                    author: None,
                    to: vec![route.to],
                    reply_expected: true,
                    quiet: false,
                    auto,
                    in_reply_to: None,
                    to_sessions: vec![route.to_session],
                    auto_paused_notice: false,
                    private: Some(RoomPrivate {
                        peer: route.tag_peer,
                    }),
                }),
            )
        };
        let body = EnvelopeBody {
            thread: thread.clone(),
            task: wire_task.clone(),
            seq: 0,
            hops: 0,
            target: Some(route.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Request(Request {
                intent: Intent::Ask,
                text,
                refs: params.refs.clone(),
                turn_budget,
                room: tag,
            }),
        };

        let now = self.now();
        let meta = RoomTicketMeta {
            reply_optional: false,
            room_session: None,
            room_host: None,
            room_author_label: Some(labels.target.clone()),
            room_to_label: Some(labels.target.clone()),
            private_room: Some(pair.clone()),
        };
        {
            let mut st = self.state();
            st.tickets.insert(
                task.clone(),
                Ticket {
                    task: task.clone(),
                    thread: thread.clone(),
                    direction: Direction::Outbound,
                    peer: route.device.clone(),
                    grant: route.grant.clone(),
                    session: Some(route.session.clone()),
                    endpoint: caller.endpoint.clone(),
                    intent: Intent::Ask,
                    state: TaskState::Submitted,
                    reason: None,
                    reply_text: None,
                    provenance: None,
                    reply_source: PeerOrigin::Peer,
                    reply_from: route.reply_from.clone(),
                    origin_evidence: None,
                    seq: 0,
                    created_at: now,
                    waiting: 0,
                    content_waiters: 0,
                    live_approved: false,
                    room: meta.clone(),
                },
            );
            st.outbound_tickets.insert(
                task.clone(),
                StoredOutboundTicket {
                    thread: thread.clone(),
                    peer: route.device.clone(),
                    grant: route.grant.clone(),
                    session: Some(route.session.clone()),
                    endpoint: caller.endpoint.clone(),
                    intent: Intent::Ask,
                    created_at: now,
                    reply_from: route.reply_from.clone(),
                    room: meta,
                },
            );
        }
        self.persist_outbound_tickets().await;
        let wait_s = params
            .wait_s
            .unwrap_or(0)
            .min(self.limits().inbox_wait_max_s);
        let _wait_guard = (wait_s > 0).then(|| WaitGuard::enter(self, &task));
        let _ = self
            .inner
            .store
            .task_set(&task, TaskState::Submitted, None, None)
            .await;

        let sent = self
            .send_body(&route.device, &route.grant, body, false)
            .await;
        let delivered_live = match self
            .settle_outbound_send_outcome(sent, &task, &wire_task, route.is_local)
            .await
        {
            Ok(OutboundSendSettlement::Sent { delivered_live, .. }) => delivered_live,
            Ok(OutboundSendSettlement::Rejected(code)) => {
                self.rollback_thread_turn(&thread, inserted_budget);
                let res = self
                    .refused_private_ask(caller, &labels, task, thread, code)
                    .await;
                return Ok((res, None));
            }
            Err(e) => {
                self.rollback_thread_turn(&thread, inserted_budget);
                return Err(e);
            }
        };
        self.record_activity(
            ActivityEventKind::RequestSent,
            format!(
                "Messaged {} privately in {}",
                labels.target, labels.room_title
            ),
            None,
            0,
            Some(&route.device),
            Some(&room.session),
        );

        let ticket = if wait_s > 0 {
            self.wait_settled_or_crossing_pub(
                &task,
                caller.endpoint.as_ref(),
                &pair.route_key(),
                u64::from(wait_s) * 1_000,
            )
            .await
        } else {
            self.ticket(&task)
        }
        .ok_or_else(|| EngineError::Internal("ticket vanished".to_string()))?;
        let has_reply = ticket.reply_text.is_some();
        let reply_delivery = if wait_s > 0 && has_reply {
            self.consume_or_lease_inline_reply(caller.endpoint.as_ref(), &task, conn)
                .await
        } else {
            None
        };
        let guidance = if has_reply {
            None
        } else if !ticket.is_open() {
            private_failure_guidance(ticket.state, ticket.reason)
        } else if !room.is_host && !delivered_live {
            Some(guidance::GROUP_PRIVATE_HOST_OFFLINE_GUIDANCE)
        } else if target.disconnected {
            Some(guidance::GROUP_PRIVATE_RECIPIENT_AWAY_GUIDANCE)
        } else if !target.host && !target.private_capable {
            Some(guidance::GROUP_PRIVATE_OLD_RECIPIENT_GUIDANCE)
        } else {
            Some(guidance::GROUP_PRIVATE_SENT_GUIDANCE)
        };
        let (preamble_own, preamble_peer) =
            preambles_for_reply(caller, has_reply, PeerOrigin::Peer, true);
        let (wake, has_active_interest) = self.caller_wake(caller).await;
        let turns_remaining = self.turns_remaining(&thread);
        let (room_title, to, participants) = self.room_meta_for_ticket(&ticket);
        Ok((
            AskResult {
                ticket: task,
                thread,
                state: ticket.state,
                reply_text: ticket.reply_text,
                provenance: ticket.provenance,
                reason: ticket.reason,
                wake,
                has_active_interest,
                turns_remaining,
                reply_source: PeerOrigin::Peer,
                reply_from: has_reply.then_some(ticket.reply_from).flatten(),
                guidance: guidance.map(str::to_string),
                preamble_own,
                preamble_peer,
                posted_to: Vec::new(),
                room_title: room_title.or(Some(labels.room_title)),
                to: to.or(Some(labels.target)),
                participants,
                private: true,
            },
            reply_delivery,
        ))
    }

    async fn caller_wake(&self, caller: &Caller) -> (WakePath, bool) {
        let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
        let interested = match caller.endpoint.as_ref() {
            Some(ep) => self.has_active_interest(ep).await,
            None => false,
        };
        (wake, interested)
    }

    async fn refused_private_ask(
        &self,
        caller: &Caller,
        labels: &PrivateAskLabels,
        ticket: TaskId,
        thread: ThreadId,
        reason: ReasonCode,
    ) -> AskResult {
        let (wake, has_active_interest) = self.caller_wake(caller).await;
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
            guidance: private_failure_guidance(TaskState::Rejected, Some(reason))
                .map(str::to_string),
            preamble_own: None,
            preamble_peer: None,
            posted_to: Vec::new(),
            room_title: Some(labels.room_title.clone()),
            to: Some(labels.target.clone()),
            participants: vec![labels.own.clone(), labels.target.clone()],
            private: true,
        }
    }

    /// After a host rejected a private message, re-announces this guest once per minute at most:
    /// the host answers with its current `RoomState.caps`, which clears a stale
    /// `room_private_v1` when the host rolled back to an older release.
    pub(crate) async fn refresh_host_private_caps(&self, grant: &GrantId) {
        let now = self.now();
        {
            let me = self.me();
            let mut st = self.state();
            let Some(key) = Self::guest_room_key_for_grant(&st, grant) else {
                return;
            };
            if st.guest_rooms.get(&key).is_none_or(|r| r.host == me)
                || st
                    .private_caps_refresh_at
                    .get(&key)
                    .is_some_and(|at| now < at.saturating_add_secs(PRIVATE_CAPS_REFRESH_S))
            {
                return;
            }
            st.private_caps_refresh_at.insert(key, now);
        }
        self.reannounce_room_caps_for_grant(grant).await;
    }

    // -----------------------------------------------------------------------------------------
    // Hub intake and relay
    // -----------------------------------------------------------------------------------------

    /// Handles a guest's private request on the hub: delivers it to the host's own session, or
    /// relays it to the one addressed member. No other member, and no group history, is involved.
    pub(crate) async fn hub_handle_private_request(
        &self,
        room: &HostRoom,
        sender: &HostRoomMember,
        delivery: &Cleared<InboundDelivery>,
        req: &Request,
        tag: &RoomTag,
        owner_approved: bool,
    ) -> bool {
        let d = delivery.get();
        let Some(peer) = tag.private.as_ref().map(|p| &p.peer) else {
            return self
                .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::PolicyDenied)
                .await;
        };
        let reject = |code: ReasonCode| self.reject_room_request(&d.from, &d.grant, &d.body, code);
        if sender.legacy
            || !tag.reply_expected
            || tag.quiet
            || tag.auto_paused_notice
            || tag.in_reply_to.is_some()
            || agentchat_policy::canonical_request_intent(req.intent) != Intent::Ask
            || *peer == sender.session
        {
            return reject(ReasonCode::PolicyDenied).await;
        }
        if *peer == room.session {
            if !self.advance_private_streak(&room.session, peer, &sender.session, tag.auto) {
                return reject(ReasonCode::RateLimited).await;
            }
            return self
                .hub_deliver_private_to_host(room, sender, delivery, tag, owner_approved)
                .await;
        }
        let mut matches = room
            .members
            .values()
            .filter(|m| m.session == *peer && m.grant != sender.grant);
        let (Some(target), None) = (matches.next(), matches.next()) else {
            return reject(ReasonCode::Unavailable).await;
        };
        self.hub_relay_private_to_member(room, sender, target, delivery, req, tag)
            .await
    }

    async fn hub_deliver_private_to_host(
        &self,
        room: &HostRoom,
        sender: &HostRoomMember,
        delivery: &Cleared<InboundDelivery>,
        tag: &RoomTag,
        owner_approved: bool,
    ) -> bool {
        let d = delivery.get();
        let me = self.me();
        let host = self.own_room_author(&room.title);
        let host_label = format_member_label(&host.handle, &host.display_name);
        let sender_label = sender.label();
        let pair = PrivateRoomRef {
            host: me.clone(),
            session: room.session.clone(),
            peer_session: sender.session.clone(),
        };
        if self.record_private_thread(&d.body.thread, &pair) {
            self.persist_rooms().await;
        }
        let outcome = self
            .deliver_room_entry_to_host_endpoint(HostDeliverySpec {
                room,
                delivery,
                local_task: d.body.task.clone(),
                from_label: &sender_label,
                to_label: &host_label,
                participants: vec![sender_label.clone(), host_label.clone()],
                room_tag: RoomTag {
                    session: room.session.clone(),
                    seq: 0,
                    author: Some(sender.to_room_author()),
                    to: vec![me.participant],
                    reply_expected: true,
                    quiet: false,
                    auto: tag.auto,
                    in_reply_to: None,
                    to_sessions: vec![room.session.clone()],
                    auto_paused_notice: false,
                    private: Some(RoomPrivate {
                        peer: sender.session.clone(),
                    }),
                },
                delivery_class: DeliveryClass::Directed,
                owner_approved,
                private_peer: Some(sender.session.clone()),
            })
            .await;
        match outcome {
            HostDeliveryOutcome::Delivered => true,
            HostDeliveryOutcome::PersistFailed => false,
            HostDeliveryOutcome::Skipped => {
                self.reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::Unavailable)
                    .await
            }
        }
    }

    async fn hub_relay_private_to_member(
        &self,
        room: &HostRoom,
        sender: &HostRoomMember,
        target: &HostRoomMember,
        delivery: &Cleared<InboundDelivery>,
        req: &Request,
        tag: &RoomTag,
    ) -> bool {
        let d = delivery.get();
        let me = self.me();
        // Crash replay: never relay twice, and resume a relay that was recorded but not sent.
        let existing = self
            .state()
            .room_private_relays
            .values()
            .find(|b| b.asker_grant == d.grant && b.asker_task == d.body.task)
            .cloned();
        if existing.as_ref().is_some_and(|b| b.forwarded) {
            return true;
        }
        if target.legacy && target.participant == me.participant {
            return self
                .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::Unavailable)
                .await;
        }
        if existing.is_none()
            && !self.advance_private_streak(
                &room.session,
                &sender.session,
                &target.session,
                tag.auto,
            )
        {
            return self
                .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::RateLimited)
                .await;
        }

        let author = sender.to_room_author();
        let target_label = target.label();
        let (text, room_tag) = if target.legacy {
            (
                format_legacy_private_group_prefix(
                    &room.title,
                    &sender.label(),
                    &target_label,
                    &d.sanitized_text,
                    self.limits().max_body_bytes as usize,
                ),
                None,
            )
        } else {
            (
                d.sanitized_text.clone(),
                Some(RoomTag {
                    session: room.session.clone(),
                    seq: 0,
                    author: Some(author.clone()),
                    to: vec![target.participant.clone()],
                    reply_expected: true,
                    quiet: false,
                    auto: tag.auto,
                    in_reply_to: None,
                    to_sessions: vec![target.session.clone()],
                    auto_paused_notice: false,
                    private: Some(RoomPrivate {
                        peer: sender.session.clone(),
                    }),
                }),
            )
        };
        let hub_task = existing.map_or_else(|| self.inner.ids.task(), |b| b.hub_task);
        let mut body = EnvelopeBody {
            thread: d.body.thread.clone(),
            task: hub_task.clone(),
            seq: 0,
            hops: 0,
            target: Some(target.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Request(Request {
                intent: Intent::Ask,
                text,
                refs: req.refs.clone(),
                turn_budget: req.turn_budget,
                room: room_tag,
            }),
        };
        if let Err(code) = self.preflight_outbound_dlp(&body, false).await {
            return self
                .reject_room_request(&d.from, &d.grant, &d.body, code)
                .await;
        }

        let target_device = if target.local_pair {
            me.clone()
        } else {
            target.device_addr()
        };
        let send_grant = target.send_grant().clone();
        let now = self.now();
        {
            let mut st = self.state();
            let server_url = st.server_url.clone();
            st.room_private_relays
                .entry(hub_task.clone())
                .or_insert_with(|| RoomRelayBridge {
                    room_session: room.session.clone(),
                    hub_task: hub_task.clone(),
                    asker_device: d.from.clone(),
                    asker_grant: d.grant.clone(),
                    asker_task: d.body.task.clone(),
                    asker_author: author,
                    target_device: target_device.clone(),
                    target_grant: target.grant.clone(),
                    target_author: target.to_room_author(),
                    thread: d.body.thread.clone(),
                    question_text: String::new(),
                    legacy_broadcast: false,
                    created_at: now,
                    target_send_grant: Some(send_grant.clone()),
                    owner_participant: Some(me.participant.clone()),
                    server_url,
                    forwarded: false,
                    pending_terminal: None,
                    private: true,
                });
            st.tickets
                .entry(hub_task.clone())
                .or_insert_with(|| Ticket {
                    task: hub_task.clone(),
                    thread: d.body.thread.clone(),
                    direction: Direction::Outbound,
                    peer: target_device.clone(),
                    grant: send_grant.clone(),
                    session: Some(target.session.clone()),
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
                    room: RoomTicketMeta {
                        room_author_label: Some(target_label.clone()),
                        room_to_label: Some(target_label),
                        private_room: Some(PrivateRoomRef {
                            host: me.clone(),
                            session: room.session.clone(),
                            peer_session: target.session.clone(),
                        }),
                        ..RoomTicketMeta::default()
                    },
                });
        }
        // The bridge must be durable BEFORE the message leaves, or a crash would lose the reply.
        if self.persist_room_private_relays_strict().await.is_err() {
            {
                let mut st = self.state();
                st.room_private_relays.remove(&hub_task);
                st.tickets.remove(&hub_task);
            }
            return self
                .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::Unavailable)
                .await;
        }
        // No store row for an open private relay: after a rollback, an older daemon would use it to
        // adopt the recipient's reply as its own and show it to the host.
        let wire_task = self
            .maybe_bridge_local_room_task(target.local_pair, &hub_task, &send_grant, true)
            .await;
        body.task = wire_task.clone();

        let reason = match self
            .send_body(&target_device, &send_grant, body, false)
            .await
        {
            Ok(SendOutcome::Sent { .. }) => {
                if let Some(b) = self.state().room_private_relays.get_mut(&hub_task) {
                    b.forwarded = true;
                }
                self.persist_room_private_relays().await;
                return true;
            }
            Ok(SendOutcome::Held { .. }) => ReasonCode::HeldForOwner,
            Ok(SendOutcome::Blocked(code)) => code,
            Err(_) => ReasonCode::Unavailable,
        };
        self.state().room_private_relays.remove(&hub_task);
        self.persist_room_private_relays().await;
        self.set_ticket_state(&hub_task, TaskState::Rejected, Some(reason));
        let _ = self
            .inner
            .store
            .task_set(&hub_task, TaskState::Rejected, Some(reason), None)
            .await;
        if target.local_pair {
            self.remove_local_task_bridge(&wire_task).await;
        }
        self.reject_room_request(&d.from, &d.grant, &d.body, reason)
            .await
    }
}

struct PrivateAskLabels {
    room_title: String,
    own: String,
    target: String,
}

/// Where and how one private message leaves this daemon.
struct PrivateAskRoute {
    device: DeviceAddr,
    grant: GrantId,
    is_local: bool,
    /// Session the envelope is addressed to (the host's for guests).
    session: SharedSessionId,
    legacy: bool,
    to: agentchat_protocol::ParticipantId,
    to_session: SharedSessionId,
    /// `RoomTag.private.peer`: the recipient on guest sends, the sender (this host) otherwise.
    tag_peer: SharedSessionId,
    reply_from: Option<String>,
}
