//! Private 1-member group messages (`ICR ROOM-PRIVATE-001`): outbound sends, verified inbound
//! metadata, private pair threads, the per-pair automatic-message cap, and the hub relay between
//! two guests.
//!
//! Confidentiality rules enforced here:
//! - Only the sender and the one addressed member ever receive the message, its reply, or a
//!   failure. Nothing in this module can reach a group-wide path: those need a
//!   [`super::audience::RoomWide`] proof, which a private message cannot produce.
//! - A guest never seals a private message for a host that did not advertise `room_private_v1`,
//!   and the envelope it does seal names an unroutable target and addressee, so a host that rolled
//!   back refuses it before its owner or the group can see it.
//! - The host's `agentchatd` relays guest-to-guest private messages in memory. It stores no
//!   plaintext and shows nothing to the host's own agent, inbox, holds, or activity feed.

use agentchat_ipc_contract::{
    AskParams, AskResult, CAP_ROOM_PRIVATE_V1, DeliveryId, SentAttachmentSummary, WakePath,
};
use agentchat_policy::{
    Cleared, InboundDelivery, PeerOrigin, SAFE_LABEL_MAX_CHARS, SafeLabel, guidance,
};
use agentchat_protocol::{
    AttachmentRef, BodyKind, DeviceAddr, EnvelopeBody, EnvelopeHeader, GrantId, Intent, ReasonCode,
    Request, RoomPrivate, RoomTag, SharedSessionId, TaskId, TaskState, ThreadId, Timestamp,
};
use agentchat_server_contract::ActivityEventKind;

use super::model::{
    ActiveRoomView, DeliveryClass, HostDeliveryOutcome, HostDeliverySpec, HostRoom, HostRoomMember,
    MAX_ROOM_THREADS, PrivateRoomRef, RoomRelayBridge, RoomTargetMember, RoomTicketMeta,
};
use super::roster::member_attachments_capable;
use super::send::OutboundSendSettlement;
use super::{
    format_legacy_private_group_prefix, format_member_label, format_safe_peer_member_label,
    member_disambiguator,
};
use crate::ask::{WaitGuard, preambles_for_reply};
use crate::attachments::jobs::{PendingUploadJob, PendingUploadTarget, UploadRunOutcome};
use crate::engine::{
    Caller, ConnId, Direction, Engine, EngineError, PRIVATE_CAPS_WAIT_MS, State,
    StoredOutboundTicket, Ticket,
};
use crate::live::ConfinedTurn;
use crate::pipeline::outbound::SendOutcome;

/// Minimum spacing between capability re-checks triggered by undeliverable private messages.
const PRIVATE_CAPS_REFRESH_S: u64 = 60;

const PUBLIC_THREAD_REUSE: &str = "Cannot reuse the shared group thread for a private message; omit `thread` to use a private thread.";

/// Marks a doorbell or approval title as private.
const PRIVATE_TITLE_SUFFIX: &str = " (private)";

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

/// Doorbell topic for a private message: the group title, marked private. Doorbells cap titles at
/// [`SAFE_LABEL_MAX_CHARS`], so a long group title is shortened instead of losing the marker.
#[must_use]
pub(crate) fn private_wake_title(title: &str) -> String {
    let safe = SafeLabel::new(title);
    let room = SAFE_LABEL_MAX_CHARS - PRIVATE_TITLE_SUFFIX.len();
    let short: String = safe.as_str().chars().take(room).collect();
    format!("{}{PRIVATE_TITLE_SUFFIX}", short.trim_end())
}

/// Result of claiming a thread for a private pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ThreadClaim {
    /// Newly recorded; the rooms must be persisted.
    Added,
    /// Already recorded for the same pair.
    Known,
    /// Belongs to another private pair.
    OtherPair,
    /// Shared with the whole group.
    Public,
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
        (
            TaskState::Rejected,
            Some(
                ReasonCode::Unavailable
                | ReasonCode::NotAuthorized
                | ReasonCode::HeldForOwner
                | ReasonCode::RateLimited,
            ),
        ) => Some(guidance::GROUP_PRIVATE_NOT_DELIVERED),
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
            let roster = self.host_room_roster_members(&room);
            let host = self.own_room_author(&room.title);
            return Some(PrivateInbound {
                room: PrivateRoomRef {
                    host: self.me(),
                    session: room.session.clone(),
                    peer_session: member.session.clone(),
                    self_session: Some(room.session.clone()),
                },
                from_label: super::format_host_member_in_roster(member, &roster),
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
                self_session: room.self_session,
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
                .map(|m| super::format_roster_member_label(m, &room.members))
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

    /// Remembers `thread` as private to `pair` (bounded), unless it already belongs to the group
    /// or to another pair.
    pub(crate) fn record_private_thread(
        &self,
        thread: &ThreadId,
        pair: &PrivateRoomRef,
    ) -> ThreadClaim {
        Self::claim_private_thread(&mut self.state(), thread, pair)
    }

    fn claim_private_thread(
        st: &mut State,
        thread: &ThreadId,
        pair: &PrivateRoomRef,
    ) -> ThreadClaim {
        if let Some(existing) = st.private_threads.get(thread) {
            return if existing.same_pair(pair) {
                ThreadClaim::Known
            } else {
                ThreadClaim::OtherPair
            };
        }
        if Self::is_public_room_thread(st, pair, thread) {
            return ThreadClaim::Public;
        }
        while st.private_threads.len() >= MAX_ROOM_THREADS {
            let Some(oldest) = st.private_threads_order.pop_front() else {
                break;
            };
            st.private_threads.remove(&oldest);
        }
        st.private_threads.insert(thread.clone(), pair.clone());
        st.private_threads_order.push_back(thread.clone());
        ThreadClaim::Added
    }

    /// The thread for a private send: an explicit one when it is not shared with anyone else,
    /// otherwise the pair's own thread, minted on first use.
    fn private_thread_for(
        &self,
        explicit: Option<&ThreadId>,
        pair: &PrivateRoomRef,
    ) -> Result<ThreadId, EngineError> {
        if let Some(thread) = explicit {
            return match self.record_private_thread(thread, pair) {
                ThreadClaim::Added | ThreadClaim::Known => Ok(thread.clone()),
                ThreadClaim::OtherPair => {
                    self.check_not_private_thread(Some(thread))?;
                    // Released between the two checks: the group has just started using it.
                    Err(EngineError::Invalid(PUBLIC_THREAD_REUSE.to_string()))
                }
                ThreadClaim::Public => Err(EngineError::Invalid(PUBLIC_THREAD_REUSE.to_string())),
            };
        }
        let fresh = self.inner.ids.thread();
        // One lock for lookup and insert, so two first messages cannot open two threads.
        let mut st = self.state();
        let existing = st
            .private_threads_order
            .iter()
            .rev()
            .find(|th| {
                st.private_threads
                    .get(*th)
                    .is_some_and(|p| p.same_pair(pair))
                    && !Self::is_public_room_thread(&st, pair, th)
            })
            .cloned();
        Ok(existing.unwrap_or_else(|| {
            let _ = Self::claim_private_thread(&mut st, &fresh, pair);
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
            target: room.format_target_label(&target),
        };

        // Fail closed BEFORE sealing anything: an older host would show this to the whole group.
        if let Some(grant) = &room.guest_grant
            && !Self::guest_room_private_ready(&self.state(), &me, grant)
        {
            // The stored capabilities may be stale, so let an online host confirm them first.
            if let Some(refusal) = Box::pin(self.await_host_private_caps(grant)).await {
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
                        refusal,
                    )
                    .await,
                    None,
                ));
            }
            // The caller's turn may have changed during the wait, and with it whom it may ask.
            if let Some(ep) = &caller.endpoint
                && (self.confined_turn(ep).map(|t| t.generation) != confined.map(|t| t.generation)
                    || self.active_lease(ep).is_some())
            {
                return Err(EngineError::Unavailable(
                    "this session's turn changed while the group chat's host was being checked; nothing was sent, try again"
                        .to_string(),
                ));
            }
        }
        let peer_session = target.member_session.clone().ok_or_else(|| {
            EngineError::Invalid(guidance::GROUP_PRIVATE_HOST_UNSUPPORTED_GUIDANCE.to_string())
        })?;
        let mut pair = room.private_ref(peer_session.clone());
        if let Some(grant) = &room.guest_grant {
            let st = self.state();
            pair.self_session = Self::guest_room_key_for_grant(&st, grant)
                .and_then(|key| st.guest_rooms.get(&key))
                .and_then(|r| r.self_session.clone());
        }
        // The addressed member, when this daemon hosts the group.
        let mut host_target: Option<HostRoomMember> = None;

        let route = if let Some(grant) = room.guest_grant.clone() {
            let is_local = room.host == me && self.is_local_pair_grant(&grant);
            if !is_local {
                let now = self.now();
                let expired_or_revoked =
                    self.state().revoked_received.contains(&grant)
                        || self
                            .state()
                            .grant_expiries
                            .get(&grant)
                            .is_some_and(|exp| *exp <= now)
                        || self.inner.store.grant(&grant).await?.is_none_or(|g| {
                            g.revoked || g.expires_at.is_some_and(|exp| exp <= now)
                        });
                if expired_or_revoked {
                    self.prune_stale_rooms_and_members().await;
                    return Err(EngineError::Forbidden(
                        "cannot send private message: your room membership grant has expired or been revoked; reconnect with a fresh invite link"
                            .to_string(),
                    ));
                }
            }
            // Guest: the host's daemon relays, or receives it when the host is the target.
            PrivateAskRoute {
                device: room.host.clone(),
                is_local,
                grant,
                session: room.session.clone(),
                target: RoomTag::unroutable_private_session(),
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
            if !member.local_pair {
                let now = self.now();
                let grant_valid = self
                    .inner
                    .store
                    .grant(&member.grant)
                    .await?
                    .is_some_and(|g| !g.revoked && g.expires_at.is_none_or(|exp| exp > now));
                if !grant_valid {
                    self.prune_stale_rooms_and_members().await;
                    return Err(EngineError::Forbidden(format!(
                        "cannot send private message to {}: that member's grant has expired or been revoked; share a fresh invite link to reconnect them",
                        labels.target
                    )));
                }
            }
            if member.legacy && member.participant == me.participant {
                return Err(EngineError::Unavailable(
                    "legacy own device cannot receive group messages until updated".to_string(),
                ));
            }
            let member = host_target.insert(member);
            PrivateAskRoute {
                device: if member.local_pair {
                    me.clone()
                } else {
                    member.device_addr()
                },
                grant: member.send_grant().clone(),
                is_local: member.local_pair,
                session: member.session.clone(),
                target: member.session.clone(),
                legacy: member.legacy,
                to: member.participant.clone(),
                to_session: member.session.clone(),
                tag_peer: room.session.clone(),
                reply_from: Some(labels.target.clone()),
            }
        };

        let thread = self.private_thread_for(params.thread.as_ref(), &pair)?;
        self.persist_rooms().await;

        let prepared_attachments = if params.attachments.is_empty() {
            None
        } else {
            let (scope, repo_policy, session_record) =
                self.require_attach_scope(caller, None, true).await?;
            if !target.attachments_capable {
                return Err(EngineError::Invalid(format!(
                    "{} does not support file attachments yet -- ask them to run `agentchat update`",
                    labels.target
                )));
            }
            if let Some(ref grant) = room.guest_grant {
                self.check_peer_attachments_cap(grant, route.is_local)
                    .await?;
            }
            let blob_info = self.check_blob_store_available(route.is_local).await?;
            Some(
                Box::pin(self.prepare_outbound_attachments(
                    caller,
                    &params.attachments,
                    scope,
                    repo_policy.as_ref(),
                    session_record.as_ref(),
                    blob_info.as_ref(),
                    route.is_local,
                ))
                .await?,
            )
        };

        let task = self.inner.ids.task();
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
        let mut body = EnvelopeBody {
            thread: thread.clone(),
            task: task.clone(),
            seq: 0,
            hops: 0,
            target: Some(route.target.clone()),
            binding_generation: 0,
            kind: BodyKind::Request(Request {
                intent: Intent::Ask,
                text,
                refs: params.refs.clone(),
                turn_budget,
                room: tag,
                attachments: Vec::new(),
            }),
        };
        // Only a message that can really leave counts towards the pair's automatic streak. A
        // blocked one still goes through `send_body`, which records and reports the block.
        if room.is_host
            && self.preflight_outbound_dlp(&body, false).await.is_ok()
            && !self.advance_private_streak(&room.session, &room.session, &pair.peer_session, auto)
        {
            self.rollback_thread_turn(&thread, inserted_budget);
            self.persist_rate_state().await;
            let res = self
                .refused_private_ask(caller, &labels, task, thread, ReasonCode::RateLimited)
                .await;
            return Ok((res, None));
        }
        let wire_task = self
            .maybe_bridge_local_room_task(route.is_local, &task, &route.grant, room.is_host)
            .await;
        body.task = wire_task.clone();

        let now = self.now();
        let meta = RoomTicketMeta {
            reply_optional: false,
            room_session: None,
            room_host: None,
            room_author_label: Some(labels.target.clone()),
            room_to_label: Some(labels.target.clone()),
            private_room: Some(pair.clone()),
        };
        // The member may have left while the message was being prepared.
        let still_member = |st: &State| {
            host_target
                .as_ref()
                .is_none_or(|m| is_current_member(st, &room.session, m))
        };
        let recorded = {
            let mut st = self.state();
            let current = still_member(&st);
            if current {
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
            current
        };
        if !recorded {
            if route.is_local {
                self.remove_local_task_bridge(&wire_task).await;
            }
            self.rollback_thread_turn(&thread, inserted_budget);
            self.persist_rate_state().await;
            let res = self
                .refused_private_ask(caller, &labels, task, thread, ReasonCode::Unavailable)
                .await;
            return Ok((res, None));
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

        let still_there = still_member(&self.state());
        let mut sent_attachments: Vec<SentAttachmentSummary> = Vec::new();
        let sent = if !still_there {
            Ok(SendOutcome::Blocked(ReasonCode::Unavailable))
        } else if let Some(prepared) = prepared_attachments {
            if route.is_local {
                let att_refs: Vec<AttachmentRef> = prepared.refs;
                if let BodyKind::Request(r) = &mut body.kind {
                    r.attachments = att_refs;
                }
                let res = self
                    .send_body_with_attachments(
                        &route.device,
                        &route.grant,
                        body,
                        false,
                        &prepared.cleared,
                        None,
                    )
                    .await;
                if matches!(res, Ok(SendOutcome::Sent { .. })) {
                    self.record_loopback_sent_attachments(
                        &task,
                        &route.grant,
                        caller.endpoint.as_ref(),
                        &prepared.pending_blobs,
                    )
                    .await;
                    sent_attachments = prepared
                        .pending_blobs
                        .iter()
                        .map(|b| {
                            b.to_sent_summary(
                                agentchat_ipc_contract::AttachmentSendState::Sent,
                                None,
                            )
                        })
                        .collect();
                }
                res
            } else {
                let recipient_grants = if room.is_host || target.host {
                    vec![route.grant.clone()]
                } else if let Some(ref tg) = target.member_grant {
                    vec![tg.clone()]
                } else {
                    // Guest-to-guest private send (Astra P1-2 / Opus P2-4): pass the uploader's
                    // host-grant so the server registers ONLY the host (`expect_host_ack = true`,
                    // zero bystanders!). The host hub downloads & acks this hop and re-uploads
                    // strictly for `target.grant` before relaying.
                    vec![route.grant.clone()]
                };
                let job = PendingUploadJob {
                    task: task.clone(),
                    grant: route.grant.clone(),
                    recipient_grants,
                    delete_on_ack: true,
                    created_at: now,
                    endpoint: caller.endpoint.clone(),
                    blobs: prepared.pending_blobs,
                    target: PendingUploadTarget::Envelope {
                        to: route.device.clone(),
                        grant: route.grant.clone(),
                        body,
                        tainted_turn_active: false,
                        record_guest_seen: false,
                    },
                    omitted_for: Vec::new(),
                    cancelled: false,
                };
                match Box::pin(self.submit_upload_job(job, prepared.cleared)).await {
                    Ok(UploadRunOutcome::Sent { outcome, summaries }) => {
                        sent_attachments = summaries;
                        Ok(outcome)
                    }
                    Ok(UploadRunOutcome::UploadingInBackground { summaries }) => {
                        self.persist_rate_state().await;
                        let (wake, has_active_interest) = self.caller_wake(caller).await;
                        let turns_remaining = self.turns_remaining(&thread);
                        return Ok((
                            AskResult {
                                ticket: task,
                                thread,
                                state: TaskState::Submitted,
                                reply_text: None,
                                provenance: None,
                                reason: None,
                                wake,
                                has_active_interest,
                                turns_remaining,
                                reply_source: PeerOrigin::Peer,
                                reply_from: None,
                                guidance: Some(guidance::GROUP_PRIVATE_SENT_GUIDANCE.to_string()),
                                preamble_own: None,
                                preamble_peer: None,
                                posted_to: Vec::new(),
                                room_title: Some(labels.room_title),
                                to: Some(labels.target.clone()),
                                participants: vec![labels.own, labels.target],
                                private: true,
                                recipient_passive_wake: false,
                                sent_attachments: summaries,
                                reply_attachments: Vec::new(),
                                attachments_omitted_for: Vec::new(),
                            },
                            None,
                        ));
                    }
                    Err(e) => Err(e),
                }
            }
        } else {
            self.send_body(&route.device, &route.grant, body, false)
                .await
        };
        let delivered_live = match self
            .settle_outbound_send_outcome(sent, &task, &wire_task, route.is_local)
            .await
        {
            Ok(OutboundSendSettlement::Sent { delivered_live, .. }) => delivered_live,
            Ok(OutboundSendSettlement::Rejected(code)) => {
                self.rollback_thread_turn(&thread, inserted_budget);
                self.persist_rate_state().await;
                let res = self
                    .refused_private_ask(caller, &labels, task, thread, code)
                    .await;
                return Ok((res, None));
            }
            Err(e) => {
                self.rollback_thread_turn(&thread, inserted_budget);
                self.persist_rate_state().await;
                return Err(e);
            }
        };
        self.persist_rate_state().await;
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
        let recipient_passive_wake = self.recipient_passive_wake_now(&ticket).await;
        let guidance = if has_reply {
            None
        } else if !ticket.is_open() {
            private_failure_guidance(ticket.state, ticket.reason)
        } else if !room.is_host && !delivered_live {
            Some(guidance::GROUP_PRIVATE_HOST_OFFLINE_GUIDANCE)
        } else if target.disconnected {
            Some(guidance::GROUP_PRIVATE_RECIPIENT_AWAY_GUIDANCE)
        } else if recipient_passive_wake {
            Some(guidance::RECIPIENT_PASSIVE_WAKE_GUIDANCE)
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
        let reply_attachments = self
            .state()
            .ticket_reply_attachments
            .get(&task)
            .cloned()
            .unwrap_or_default();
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
                recipient_passive_wake,
                sent_attachments,
                reply_attachments,
                attachments_omitted_for: Vec::new(),
            },
            reply_delivery,
        ))
    }

    /// Asks the host behind `grant` for its current capabilities and, when it is online, waits up
    /// to [`PRIVATE_CAPS_WAIT_MS`] for the answer. `None` once private messages are confirmed to
    /// work, else why the message must not be sent.
    ///
    /// Adds no delay when the host is offline or was re-checked moments ago.
    async fn await_host_private_caps(&self, grant: &GrantId) -> Option<ReasonCode> {
        let me = self.me();
        let caps_rev = |st: &State| {
            Self::guest_room_key_for_grant(st, grant)
                .and_then(|key| st.peer_grant_caps_rev.get(&key).copied())
                .unwrap_or(0)
        };
        let still_guest = |st: &State| {
            Self::guest_room_key_for_grant(st, grant).is_some_and(|key| {
                !st.revoked_received.contains(&key) && !st.parked_memberships.contains_key(&key)
            })
        };
        let rev_before = caps_rev(&self.state());
        if self.refresh_host_private_caps(grant).await {
            self.wait_until(PRIVATE_CAPS_WAIT_MS, |engine| {
                let st = engine.state();
                // Any answer ends the wait, also one that still lacks the capability.
                (caps_rev(&st) != rev_before
                    || !still_guest(&st)
                    || Self::guest_room_private_ready(&st, &me, grant))
                .then_some(())
            })
            .await;
        }
        let st = self.state();
        if !still_guest(&st) {
            return Some(ReasonCode::Unavailable);
        }
        if Self::guest_room_private_ready(&st, &me, grant) {
            return None;
        }
        let host_answered = Self::guest_room_key_for_grant(&st, grant)
            .is_some_and(|key| st.peer_grant_caps.contains_key(&key));
        Some(if host_answered {
            ReasonCode::UnsupportedVersion
        } else {
            ReasonCode::Unavailable
        })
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
            recipient_passive_wake: false,
            sent_attachments: Vec::new(),
            reply_attachments: Vec::new(),
            attachments_omitted_for: Vec::new(),
        }
    }

    /// After a private message was refused here or rejected by the host, re-announces this guest
    /// once per minute at most. The host answers with its current `RoomState.caps`, which clears a
    /// stale `room_private_v1` after a host rollback and restores one this daemon dropped.
    ///
    /// Does nothing while the membership is parked: a `SessionConnect` would tell the host that a
    /// closed session came back. Resuming the membership re-announces instead.
    ///
    /// Returns `true` iff the host's answer can arrive any moment: an announcement reached an
    /// online host now, or did within the last [`PRIVATE_CAPS_WAIT_MS`].
    pub(crate) async fn refresh_host_private_caps(&self, grant: &GrantId) -> bool {
        let now = self.now();
        let key = {
            let me = self.me();
            let mut st = self.state();
            let Some(key) = Self::guest_room_key_for_grant(&st, grant) else {
                return false;
            };
            if st.guest_rooms.get(&key).is_none_or(|r| r.host == me)
                || st.parked_memberships.contains_key(&key)
            {
                return false;
            }
            if recently_refreshed(&st, &key, now) {
                return st.private_caps_refresh_live.contains(&key)
                    && st
                        .private_caps_refresh_at
                        .get(&key)
                        .is_some_and(|at| now.0.saturating_sub(at.0) < PRIVATE_CAPS_WAIT_MS);
            }
            st.private_caps_refresh_at
                .retain(|_, at| now < at.saturating_add_secs(PRIVATE_CAPS_REFRESH_S));
            st.private_caps_refresh_live.remove(&key);
            st.private_caps_refresh_at.insert(key.clone(), now);
            key
        };
        let delivered = self.announce_room_caps_now(grant).await;
        if delivered {
            self.state().private_caps_refresh_live.insert(key);
        }
        delivered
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
        let sender_label = {
            let roster = self.host_room_roster_members(room);
            super::format_host_member_in_roster(sender, &roster)
        };
        let pair = PrivateRoomRef {
            host: me.clone(),
            session: room.session.clone(),
            peer_session: sender.session.clone(),
            self_session: Some(room.session.clone()),
        };
        if self.record_private_thread(&d.body.thread, &pair) == ThreadClaim::Added {
            self.persist_rooms().await;
        }
        // A crash replay is reported as delivered again, but its turn was already counted.
        let already_delivered = self
            .state()
            .inbox
            .iter()
            .any(|e| e.source_envelope_id.as_ref() == Some(&d.envelope_id));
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
            HostDeliveryOutcome::Delivered => {
                // A sender on this computer already counted the turn when it sent the message.
                if !sender.local_pair
                    && !already_delivered
                    && let BodyKind::Request(req) = &d.body.kind
                {
                    let _ = self.note_thread_request(&d.body.thread, req.turn_budget);
                }
                true
            }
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
        if !req.attachments.is_empty() && !member_attachments_capable(&self.state(), target) {
            return self
                .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::UnsupportedVersion)
                .await;
        }
        if !target.local_pair {
            let now = self.now();
            let target_grant_live = self
                .inner
                .store
                .grant(&target.grant)
                .await
                .ok()
                .flatten()
                .is_some_and(|g| !g.revoked && g.expires_at.is_none_or(|exp| exp > now));
            if !target_grant_live {
                self.prune_stale_rooms_and_members().await;
                return self
                    .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::NotAuthorized)
                    .await;
            }
        }
        let author = sender.to_room_author();
        let (sender_label, target_label) = {
            let roster = self.host_room_roster_members(room);
            (
                super::format_host_member_in_roster(sender, &roster),
                super::format_host_member_in_roster(target, &roster),
            )
        };
        let (text, room_tag) = if target.legacy {
            (
                format_legacy_private_group_prefix(
                    &room.title,
                    &sender_label,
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
        let hub_task = existing
            .as_ref()
            .map_or_else(|| self.inner.ids.task(), |b| b.hub_task.clone());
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
                attachments: Vec::new(),
            }),
        };
        if let Err(code) = self.preflight_outbound_dlp(&body, false).await {
            return self
                .reject_room_request(&d.from, &d.grant, &d.body, code)
                .await;
        }

        // After DLP: a blocked message must not count towards the streak.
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

        let target_device = if target.local_pair {
            me.clone()
        } else {
            target.device_addr()
        };
        let send_grant = target.send_grant().clone();
        let now = self.now();
        // Either member may have left since `room` was read. Removing a member drops it from the
        // room before failing its relays, so a relay inserted while both are still listed is
        // always seen by that sweep.
        let both_present = |st: &State| {
            is_current_member(st, &room.session, sender)
                && is_current_member(st, &room.session, target)
        };
        let recorded = {
            let mut st = self.state();
            let current = both_present(&st);
            if current {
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
                                self_session: Some(sender.session.clone()),
                            }),
                            ..RoomTicketMeta::default()
                        },
                    });
            }
            current
        };
        if !recorded {
            return self
                .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::Unavailable)
                .await;
        }
        // The bridge must be durable BEFORE the message leaves, or a crash would lose the reply.
        let persisted = self.persist_room_private_relays_strict().await.is_ok();
        let left = {
            let mut st = self.state();
            let open = st
                .room_private_relays
                .get(&hub_task)
                .is_some_and(|b| b.pending_terminal.is_none());
            if !open {
                // Removing a member (or closing the room) settled the relay and told the asker.
                return true;
            }
            if both_present(&st) {
                if !persisted {
                    st.close_relay(
                        &hub_task,
                        TaskState::Rejected,
                        Some(ReasonCode::Unavailable),
                    );
                }
                None
            } else {
                st.mark_relay_terminal(
                    &hub_task,
                    TaskState::Rejected,
                    Some(ReasonCode::Unavailable),
                )
            }
        };
        if let Some(bridge) = left {
            self.settle_closed_relay(&bridge).await;
            return true;
        }
        if !persisted {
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

        // Astra P1-2 / Opus P2-4: re-seal & re-upload private guest-to-guest attachments strictly
        // for `target.grant` (and ack sender's host-targeted blob) so ZERO bystanders are ever
        // registered in `blob_recipients`.
        let (relayed_cleared, relay_delivery) = if !req.attachments.is_empty() {
            match self
                .relay_private_attachments_to_member(
                    &req.attachments,
                    sender.local_pair,
                    &send_grant,
                    target.local_pair,
                )
                .await
            {
                Ok(Some((new_refs, new_cleared))) => {
                    if let BodyKind::Request(r) = &mut body.kind {
                        r.attachments = new_refs;
                    }
                    (new_cleared, None)
                }
                Ok(None) => {
                    if let BodyKind::Request(r) = &mut body.kind {
                        r.attachments = req.attachments.clone();
                    }
                    (Vec::new(), Some(delivery))
                }
                Err(EngineError::Forbidden(_) | EngineError::Invalid(_)) => {
                    if target.local_pair {
                        self.remove_local_task_bridge(&wire_task).await;
                    }
                    let closed = self.state().mark_relay_terminal(
                        &hub_task,
                        TaskState::Rejected,
                        Some(ReasonCode::PolicyDenied),
                    );
                    if let Some(bridge) = closed {
                        self.settle_closed_relay(&bridge).await;
                    }
                    return true;
                }
                Err(_) => {
                    // Transient blob store error: keep relay bridge open and retry on next delivery!
                    return false;
                }
            }
        } else {
            (Vec::new(), None)
        };

        let reason = match self
            .send_body_with_attachments(
                &target_device,
                &send_grant,
                body,
                false,
                &relayed_cleared,
                relay_delivery,
            )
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
        if target.local_pair {
            self.remove_local_task_bridge(&wire_task).await;
        }
        let closed = self
            .state()
            .mark_relay_terminal(&hub_task, TaskState::Rejected, Some(reason));
        // `None`: the transport already failed this task and told the asker.
        if let Some(bridge) = closed {
            self.settle_closed_relay(&bridge).await;
        }
        true
    }
}

/// `true` iff `member` still holds the same place in the active group hosted as `room`.
fn is_current_member(st: &State, room: &SharedSessionId, member: &HostRoomMember) -> bool {
    st.host_rooms.get(room).is_some_and(|r| {
        r.active
            && r.members
                .get(&member.grant)
                .is_some_and(|m| m.session == member.session)
    })
}

/// `true` iff a private-capability re-check for `grant` was sent within the last minute.
pub(crate) fn recently_refreshed(st: &State, grant: &GrantId, now: Timestamp) -> bool {
    st.private_caps_refresh_at
        .get(grant)
        .is_some_and(|at| now < at.saturating_add_secs(PRIVATE_CAPS_REFRESH_S))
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
    /// Session whose replies this ticket accepts (the host's for guests).
    session: SharedSessionId,
    /// `EnvelopeBody.target`. Nil on guest sends, so a rolled-back host refuses the envelope.
    target: SharedSessionId,
    legacy: bool,
    to: agentchat_protocol::ParticipantId,
    to_session: SharedSessionId,
    /// `RoomTag.private.peer`: the recipient on guest sends, the sender (this host) otherwise.
    tag_peer: SharedSessionId,
    reply_from: Option<String>,
}

#[cfg(test)]
mod tests {
    //! Races between a relay (or a host's own private send) and a member leaving. Each test stops
    //! the daemon inside one secret-store call and lets the member leave meanwhile.

    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    use agentchat_crypto::{open_envelope, seal_envelope};
    use agentchat_ipc_contract::ClientKind;
    use agentchat_platform_api::{
        DaemonPlatform, PlatformError, RuntimeProfile, SecretStore, SecretStoreStatus,
    };
    use agentchat_policy::{GrantSnapshot, InboundContext, InboundVerdict, evaluate_inbound};
    use agentchat_ports::{
        EndpointId, EndpointSummary, LinkKind, PinnedPeerDevice, SharedSessionRecord, Store as _,
    };
    use agentchat_protocol::{
        AnsweredBy, AnsweringMode, B64, CipherSuite, PROTOCOL_VERSION, Provenance, Reply,
        StatusUpdate, TrustLevel,
    };
    use agentchat_testkit::{
        FakeClock, FakeDirectory, FakeEndpoints, FakeSecretStore, InMemoryStore, SeededEntropy,
        SimNet, fake_daemon_platform,
    };
    use futures_util::future::BoxFuture;
    use tokio::sync::Notify;
    use zeroize::Zeroizing;

    use super::*;
    use crate::identity::{KEY_CLEARANCE, LocalIdentity};
    use crate::rng::{EntropyRng, IdGen};
    use crate::room::ROOM_PRIVATE_RELAYS_SECRET_KEY;
    use crate::{DaemonConfig, DaemonParts};

    #[test]
    fn private_title_keeps_its_marker_at_every_length() {
        assert_eq!(private_wake_title("AOS"), "AOS (private)");
        for len in 45..80 {
            let title = private_wake_title(&"a".repeat(len));
            assert!(title.ends_with("a (private)"), "{title}");
            assert_eq!(SafeLabel::new(&title).as_str(), title);
        }
        assert!(!private_wake_title(&format!("{} b", "a".repeat(49))).contains("  "));
    }

    #[test]
    fn undelivered_private_messages_explain_themselves() {
        use ReasonCode as R;
        for reason in [
            R::Unavailable,
            R::NotAuthorized,
            R::HeldForOwner,
            R::RateLimited,
        ] {
            assert_eq!(
                private_failure_guidance(TaskState::Rejected, Some(reason)),
                Some(guidance::GROUP_PRIVATE_NOT_DELIVERED)
            );
        }
        // A recipient's own "no" is an answer, not a delivery failure.
        assert_eq!(
            private_failure_guidance(TaskState::Rejected, Some(R::PolicyDenied)),
            None
        );
        assert_eq!(
            private_failure_guidance(TaskState::Failed, Some(R::Unavailable)),
            None
        );
    }

    /// Stops the first matching call until `release`.
    #[derive(Debug, Default)]
    struct GatedSecrets {
        inner: FakeSecretStore,
        gate: Mutex<Option<(&'static str, String)>>,
        entered: Notify,
        release: Notify,
    }

    impl GatedSecrets {
        fn stop_at(&self, op: &'static str, key: &str) {
            *self.gate.lock().unwrap() = Some((op, key.to_string()));
        }

        async fn pass(&self, op: &'static str, key: &str) {
            let hit = self
                .gate
                .lock()
                .unwrap()
                .take_if(|(o, k)| *o == op && k == key)
                .is_some();
            if hit {
                self.entered.notify_one();
                self.release.notified().await;
            }
        }
    }

    impl SecretStore for GatedSecrets {
        fn status<'a, 'b>(&'a self) -> BoxFuture<'b, SecretStoreStatus>
        where
            'a: 'b,
            Self: 'b,
        {
            Box::pin(async { SecretStoreStatus::Ready })
        }

        fn get<'a, 'k, 'b>(
            &'a self,
            key: &'k str,
        ) -> BoxFuture<'b, Result<Option<Zeroizing<Vec<u8>>>, PlatformError>>
        where
            'a: 'b,
            'k: 'b,
            Self: 'b,
        {
            Box::pin(async move {
                self.pass("get", key).await;
                self.inner.get(key).await
            })
        }

        fn put<'a, 'k, 'v, 'b>(
            &'a self,
            key: &'k str,
            value: &'v [u8],
        ) -> BoxFuture<'b, Result<(), PlatformError>>
        where
            'a: 'b,
            'k: 'b,
            'v: 'b,
            Self: 'b,
        {
            Box::pin(async move {
                self.pass("put", key).await;
                self.inner.put(key, value).await
            })
        }

        fn delete<'a, 'k, 'b>(&'a self, key: &'k str) -> BoxFuture<'b, Result<(), PlatformError>>
        where
            'a: 'b,
            'k: 'b,
            Self: 'b,
        {
            Box::pin(async move { self.inner.delete(key).await })
        }
    }

    const NOW: u64 = 1_765_238_400_000;

    fn id10(n: u8) -> [u8; 10] {
        [n; 10]
    }

    struct Guest {
        identity: LocalIdentity,
        member: HostRoomMember,
    }

    /// The host's daemon with guests A and B in one group, and nothing else running.
    struct Hub {
        eng: Engine,
        secrets: Arc<GatedSecrets>,
        store: Arc<InMemoryStore>,
        clock: Arc<FakeClock>,
        entropy: Arc<SeededEntropy>,
        room: SharedSessionId,
        a: Guest,
        b: Guest,
    }

    impl Hub {
        async fn new(seed: u64) -> Self {
            let clock = Arc::new(FakeClock::new(NOW));
            let entropy = Arc::new(SeededEntropy::new(seed));
            let secrets = Arc::new(GatedSecrets::default());
            let store = Arc::new(InMemoryStore::new());
            let ids = IdGen::new(clock.clone(), entropy.clone());
            let identity = LocalIdentity::load_or_create(secrets.as_ref(), &ids, "Host")
                .await
                .unwrap();
            let ep = EndpointId("ep-hub".into());
            let mut platform: DaemonPlatform = fake_daemon_platform(std::env::temp_dir().join(
                format!("agentchat-private-unit-{seed}-{}", std::process::id()),
            ));
            platform.secrets = secrets.clone();
            // DLP reads the managed keys here, which gives the tests a place to stop it.
            platform.caps.runtime_profile = RuntimeProfile::Grokbot;
            let eng = Engine::new(
                DaemonParts {
                    store: store.clone(),
                    link: Arc::new(SimNet::new().attach(identity.me(), LinkKind::Relay)),
                    directory: Arc::new(FakeDirectory::default()),
                    endpoints: Arc::new(FakeEndpoints::new(vec![EndpointSummary {
                        id: ep.clone(),
                        title: "Plan".into(),
                        runs_in: "Claude Code".into(),
                        connector_id: "claude-code".into(),
                        wakes_by_itself: true,
                        cwd: None,
                        repo_root: None,
                    }])),
                    answerers: vec![],
                    blobs: Arc::new(agentchat_ports::NoBlobStore),
                    vault: Arc::new(agentchat_testkit::MemVault::new()),
                    platform,
                    clock: clock.clone(),
                    entropy: entropy.clone(),
                },
                DaemonConfig::default(),
                identity,
            );
            let session = SharedSessionRecord {
                id: SharedSessionId::from_timestamp_and_random(NOW, id10(1)),
                endpoint: ep,
                title: "AOS".into(),
                runs_in: "Claude Code".into(),
                mode: AnsweringMode::LiveReadOnly,
                binding_generation: 0,
                shared_paths: Vec::new(),
                repo_root: None,
                stopped: false,
                action_policy: None,
                is_grantee: false,
            };
            store.put_shared_session(&session).await.unwrap();
            let mut room = HostRoom::new(&session, 1);
            room.active = true;
            let mut guests = Vec::new();
            for (n, handle) in [(10, "ann"), (20, "kb")] {
                let identity =
                    LocalIdentity::load_or_create(&FakeSecretStore::default(), &ids, handle)
                        .await
                        .unwrap();
                let addr = identity.me();
                store
                    .put_pinned_device(&PinnedPeerDevice {
                        addr: addr.clone(),
                        keys: identity.public_keys(),
                        trust: TrustLevel::VerifiedByLink,
                        display_name: handle.into(),
                        revoked: false,
                    })
                    .await
                    .unwrap();
                let member = HostRoomMember {
                    grant: GrantId::from_timestamp_and_random(NOW, id10(n)),
                    participant: addr.participant.clone(),
                    device: addr.device.clone(),
                    handle: handle.into(),
                    display_name: handle.into(),
                    device_name: String::new(),
                    session: SharedSessionId::from_timestamp_and_random(NOW, id10(n + 1)),
                    session_title: String::new(),
                    legacy: false,
                    local_pair: false,
                    outbound_grant: None,
                    local_endpoint: None,
                    join_order: u64::from(n),
                    share: None,
                    disconnected_since: None,
                    passive_wake: false,
                };
                store
                    .put_grant(&GrantSnapshot {
                        id: member.grant.clone(),
                        session: session.id.clone(),
                        grantee_devices: vec![addr],
                        intents: BTreeSet::from([Intent::Ask]),
                        mode: AnsweringMode::LiveReadOnly,
                        expires_at: None,
                        revoked: false,
                        muted: false,
                        action_policy: None,
                    })
                    .await
                    .unwrap();
                room.members.insert(member.grant.clone(), member.clone());
                guests.push(Guest { identity, member });
            }
            eng.state().host_rooms.insert(session.id.clone(), room);
            let b = guests.pop().unwrap();
            let a = guests.pop().unwrap();
            Self {
                eng,
                secrets,
                store,
                clock,
                entropy,
                room: session.id,
                a,
                b,
            }
        }

        /// `body` from `guest` as this daemon's policy would clear it.
        async fn cleared(
            &self,
            guest: &Guest,
            body: &EnvelopeBody,
        ) -> (EnvelopeHeader, Cleared<InboundDelivery>) {
            let header = EnvelopeHeader {
                v: PROTOCOL_VERSION,
                id: self.eng.inner.ids.envelope(),
                from: guest.identity.me(),
                to: self.eng.me(),
                to_kem_key: self.eng.public_keys().kem_key_id,
                grant: guest.member.grant.clone(),
                sent_at: Timestamp(NOW),
                ttl_s: 3_600,
                suite: CipherSuite::X25519ChaCha20,
            };
            let sealed = seal_envelope(
                &header,
                &serde_json::to_vec(body).unwrap(),
                &guest.identity.keys_snapshot(),
                &self.eng.public_keys(),
                &mut EntropyRng(self.entropy.as_ref()),
            )
            .unwrap();
            let opened = open_envelope(
                &sealed,
                &header.from,
                &guest.identity.public_keys(),
                &header.to,
                &self.eng.keys_snapshot(),
            )
            .unwrap();
            let grant = self
                .store
                .grant(&guest.member.grant)
                .await
                .unwrap()
                .unwrap();
            let ctx = InboundContext {
                now: Timestamp(NOW),
                limits: self.eng.limits(),
                already_seen: false,
                sender_pinned: true,
                grant: Some(&grant),
                matching_open_ticket: true,
                owner_paused: false,
                window_requests: 0,
                budget_exceeded: false,
                thread_auto_turns: 0,
                identical_repeat_count: 0,
                repo_policy: None,
                live_confinement_active: true,
                host_delegated: false,
                act_grant: None,
            };
            let InboundVerdict::Deliver(delivery) = evaluate_inbound(&opened, body, &ctx) else {
                panic!("policy must clear {body:?}");
            };
            (header, delivery)
        }

        /// A's private question for B, exactly as a guest seals it.
        fn question(&self) -> EnvelopeBody {
            EnvelopeBody {
                thread: self.eng.inner.ids.thread(),
                task: self.eng.inner.ids.task(),
                seq: 0,
                hops: 0,
                target: Some(RoomTag::unroutable_private_session()),
                binding_generation: 0,
                kind: BodyKind::Request(Request {
                    intent: Intent::Ask,
                    text: "for B only".into(),
                    refs: vec![],
                    turn_budget: None,
                    room: Some(RoomTag {
                        session: self.room.clone(),
                        seq: 0,
                        author: None,
                        to: vec![RoomTag::unroutable_private_participant()],
                        reply_expected: true,
                        quiet: false,
                        auto: false,
                        in_reply_to: None,
                        to_sessions: vec![RoomTag::unroutable_private_session()],
                        auto_paused_notice: false,
                        private: Some(RoomPrivate {
                            peer: self.b.member.session.clone(),
                        }),
                    }),
                    attachments: Vec::new(),
                }),
            }
        }

        /// B's answer to the open relay.
        fn answer(&self, bridge: &RoomRelayBridge) -> EnvelopeBody {
            EnvelopeBody {
                thread: bridge.thread.clone(),
                task: bridge.hub_task.clone(),
                seq: 1,
                hops: 0,
                target: Some(self.b.member.session.clone()),
                binding_generation: 0,
                kind: BodyKind::Reply(Reply {
                    text: "for A only".into(),
                    refs: vec![],
                    provenance: Provenance {
                        answered_by: AnsweredBy::LiveSession,
                        mode: None,
                        as_of: Timestamp(NOW),
                        needs_owner: false,
                        redactions: 0,
                        binding_generation: 0,
                        sources: vec![],
                    },
                    author: None,
                    attachments: Vec::new(),
                }),
            }
        }

        /// Relays A's question to B and returns the open bridge.
        async fn relayed(&self) -> (EnvelopeBody, RoomRelayBridge) {
            let question = self.question();
            let (_, delivery) = self.cleared(&self.a, &question).await;
            assert_eq!(
                self.eng.hub_handle_room_request(&delivery, false).await,
                Some(true)
            );
            let bridge = self
                .eng
                .state()
                .room_private_relays
                .values()
                .next()
                .cloned()
                .unwrap();
            assert!(bridge.forwarded);
            (question, bridge)
        }

        /// Everything queued for `guest`, decrypted.
        async fn sent_to(&self, guest: &Guest) -> Vec<BodyKind> {
            let later = Timestamp(NOW).saturating_add_secs(crate::engine::RETRY_MAX_S + 60);
            let mut due = self.store.outbox_due(later).await.unwrap();
            due.sort_by_key(|r| r.envelope_id.clone());
            due.into_iter()
                .filter(|r| r.to == guest.identity.me())
                .map(|r| {
                    let opened = open_envelope(
                        &r.sealed,
                        &self.eng.me(),
                        &self.eng.public_keys(),
                        &r.to,
                        &guest.identity.keys_snapshot(),
                    )
                    .unwrap();
                    serde_json::from_slice::<EnvelopeBody>(opened.body())
                        .unwrap()
                        .kind
                })
                .collect()
        }

        /// Terminal statuses queued for A.
        async fn told_a(&self) -> Vec<StatusUpdate> {
            self.sent_to(&self.a)
                .await
                .into_iter()
                .filter_map(|k| match k {
                    BodyKind::Status(s) => Some(s),
                    _ => None,
                })
                .collect()
        }

        fn assert_host_saw_nothing(&self) {
            let st = self.eng.state();
            assert!(st.inbox.iter().all(|e| !e.item.private), "{:?}", st.inbox);
            assert!(st.holds.is_empty());
            drop(st);
            assert!(self.eng.activity().is_empty(), "{:?}", self.eng.activity());
        }

        /// Runs `work`, stops it at `op` on `key`, removes B, and lets it finish.
        async fn while_b_leaves<T: Send + 'static>(
            &self,
            op: &'static str,
            key: &str,
            work: impl Future<Output = T> + Send + 'static,
        ) -> T {
            self.secrets.stop_at(op, key);
            let work = tokio::spawn(work);
            self.secrets.entered.notified().await;
            let eng = self.eng.clone();
            let b = self.b.member.grant.clone();
            let leaving = tokio::spawn(async move { eng.host_room_remove_member(&b).await });
            while self.eng.state().host_rooms[&self.room].members.len() == 2 {
                tokio::task::yield_now().await;
            }
            self.secrets.release.notify_one();
            let out = work.await.unwrap();
            leaving.await.unwrap();
            out
        }
    }

    const REJECTED: StatusUpdate = StatusUpdate {
        state: TaskState::Rejected,
        reason: Some(ReasonCode::Unavailable),
    };

    #[tokio::test]
    async fn relay_is_not_sent_when_the_recipient_leaves_while_it_is_prepared() {
        for (seed, op, key) in [
            (1, "get", KEY_CLEARANCE),
            (2, "put", ROOM_PRIVATE_RELAYS_SECRET_KEY),
        ] {
            let hub = Hub::new(seed).await;
            let question = hub.question();
            let (_, delivery) = hub.cleared(&hub.a, &question).await;
            let eng = hub.eng.clone();
            let handled = hub
                .while_b_leaves(op, key, async move {
                    eng.hub_handle_room_request(&delivery, false).await
                })
                .await;
            assert_eq!(handled, Some(true));
            assert_eq!(hub.sent_to(&hub.b).await, [], "{key}");
            assert_eq!(hub.told_a().await, [REJECTED], "{key}");
            let st = hub.eng.state();
            assert!(st.room_private_relays.is_empty(), "{key}");
            assert!(st.tickets.values().all(|t| !t.is_open()), "{key}");
        }
    }

    #[tokio::test]
    async fn host_send_is_refused_when_the_recipient_leaves_while_it_is_prepared() {
        for (seed, op, key) in [
            (3, "get", KEY_CLEARANCE),
            (4, "put", "agentchat/outbound-tickets"),
        ] {
            let hub = Hub::new(seed).await;
            let caller = Caller::human(ClientKind::Shell);
            let room = hub.eng.active_rooms_for_endpoint(None).pop().unwrap();
            let target = room
                .other_members
                .iter()
                .find(|m| m.handle == "kb")
                .cloned()
                .unwrap();
            let params = AskParams {
                peer: "Kris".into(),
                text: "for B only".into(),
                intent: Intent::Ask,
                thread: None,
                refs: vec![],
                wait_s: None,
                turn_budget: Some(3),
                attachments: Vec::new(),
            };
            let eng = hub.eng.clone();
            let (res, _) = hub
                .while_b_leaves(op, key, async move {
                    eng.ask_private_member(&caller, None, params, room, target, None)
                        .await
                })
                .await
                .unwrap();
            assert_eq!(res.state, TaskState::Rejected, "{key}");
            assert_eq!(res.reason, Some(ReasonCode::Unavailable), "{key}");
            assert_eq!(hub.sent_to(&hub.b).await, [], "{key}");
            let st = hub.eng.state();
            assert!(st.outbound_tickets.is_empty(), "{key}");
            assert!(st.thread_turns_used.is_empty(), "the turn is given back");
        }
    }

    /// B's answer passed policy just before B was removed, and arrives while that removal is
    /// still being written to disk.
    #[tokio::test]
    async fn reply_during_removal_never_reaches_the_host() {
        for (seed, leaver_is_target) in [(5, true), (6, false)] {
            let hub = Hub::new(seed).await;
            let (_, bridge) = hub.relayed().await;
            let (header, reply) = hub.cleared(&hub.b, &hub.answer(&bridge)).await;
            hub.secrets.stop_at("put", ROOM_PRIVATE_RELAYS_SECRET_KEY);
            let leaver = if leaver_is_target { &hub.b } else { &hub.a };
            let (eng, grant) = (hub.eng.clone(), leaver.member.grant.clone());
            let removal = tokio::spawn(async move {
                eng.fail_room_relays_for_grant(&grant, ReasonCode::Unavailable)
                    .await;
            });
            hub.secrets.entered.notified().await;
            assert!(!hub.eng.ticket(&bridge.hub_task).unwrap().is_open());
            let evidence = crate::origin::OriginEvidence::Remote {
                signer_sign_pk: hub.b.identity.public_keys().sign,
            };
            assert!(hub.eng.on_reply(&header, &reply, evidence).await);
            hub.assert_host_saw_nothing();
            hub.secrets.release.notify_one();
            removal.await.unwrap();
            hub.assert_host_saw_nothing();
            assert!(hub.eng.state().room_private_relays.is_empty());
            let expected: &[StatusUpdate] = if leaver_is_target { &[REJECTED] } else { &[] };
            assert_eq!(hub.told_a().await, expected);
        }
    }

    /// Second line of defence: an open relay ticket without its bridge is still not the host's.
    #[tokio::test]
    async fn reply_to_an_orphaned_relay_ticket_is_dropped() {
        let hub = Hub::new(7).await;
        let (_, bridge) = hub.relayed().await;
        let (header, reply) = hub.cleared(&hub.b, &hub.answer(&bridge)).await;
        hub.eng.state().room_private_relays.clear();
        assert!(hub.eng.ticket(&bridge.hub_task).unwrap().is_open());
        let evidence = crate::origin::OriginEvidence::Remote {
            signer_sign_pk: hub.b.identity.public_keys().sign,
        };
        assert!(hub.eng.on_reply(&header, &reply, evidence).await);
        hub.assert_host_saw_nothing();
    }

    /// The asker's status cannot be queued at first. It is retried, also after a restart, and the
    /// asker hears about the failure exactly once.
    #[tokio::test]
    async fn failed_status_is_retried_after_a_restart_exactly_once() {
        let hub = Hub::new(8).await;
        let (_, bridge) = hub.relayed().await;
        let good = hub
            .store
            .get_pinned_device(&hub.a.identity.me())
            .await
            .unwrap()
            .unwrap();
        let mut unusable = good.clone();
        unusable.keys.kem_cert_sig = B64(vec![0; 64]);
        hub.store.put_pinned_device(&unusable).await.unwrap();
        hub.eng
            .fail_room_relays_for_grant(&hub.b.member.grant, ReasonCode::Unavailable)
            .await;
        assert_eq!(hub.told_a().await, []);
        let pending = Some((TaskState::Rejected, Some(ReasonCode::Unavailable)));
        assert_eq!(
            hub.eng.state().room_private_relays[&bridge.hub_task].pending_terminal,
            pending
        );

        // Restart.
        {
            let mut st = hub.eng.state();
            st.room_private_relays.clear();
            st.tickets.clear();
        }
        hub.eng.load_room_relays().await;
        assert!(!hub.eng.ticket(&bridge.hub_task).unwrap().is_open());
        let (header, reply) = hub.cleared(&hub.b, &hub.answer(&bridge)).await;
        assert_eq!(
            hub.eng.hub_handle_room_reply(&header, &reply).await,
            Some(true),
            "a late answer is dropped"
        );
        hub.assert_host_saw_nothing();
        assert_eq!(
            hub.eng.state().room_private_relays[&bridge.hub_task].pending_terminal,
            pending
        );

        hub.store.put_pinned_device(&good).await.unwrap();
        for _ in 0..2 {
            hub.eng.resume_pending_room_relays().await;
            assert_eq!(hub.told_a().await, [REJECTED]);
        }
        assert!(hub.eng.state().room_private_relays.is_empty());
    }

    #[tokio::test]
    async fn capability_recheck_times_are_forgotten_after_a_minute() {
        let hub = Hub::new(9).await;
        let guest_room = |n: u8| crate::room::GuestRoom {
            grant: GrantId::from_timestamp_and_random(NOW, id10(n)),
            host: hub.a.identity.me(),
            host_session: SharedSessionId::from_timestamp_and_random(NOW, id10(n)),
            local_endpoint: EndpointId("ep-hub".into()),
            rev: 1,
            title: "Elsewhere".into(),
            default_thread: None,
            last_seq: 0,
            members: vec![],
            self_session: None,
            self_session_title: None,
            epoch: 0,
            muted_members: BTreeSet::new(),
            retired_epochs: vec![],
            last_pause_notice_epoch: None,
            last_seen_history_seq: 0,
            seen_envelope_ids: Default::default(),
            replayed_envelope_ids: Default::default(),
        };
        let (one, two) = (guest_room(40), guest_room(41));
        {
            let mut st = hub.eng.state();
            st.guest_rooms.insert(one.grant.clone(), one.clone());
            st.guest_rooms.insert(two.grant.clone(), two.clone());
            st.parked_memberships.insert(
                two.grant.clone(),
                crate::room::presence::ParkedMembership {
                    endpoint: two.local_endpoint.clone(),
                    since: Timestamp(NOW),
                },
            );
        }
        let times = || {
            let st = hub.eng.state();
            st.private_caps_refresh_at
                .keys()
                .cloned()
                .collect::<Vec<_>>()
        };
        hub.eng.refresh_host_private_caps(&one.grant).await;
        hub.eng.refresh_host_private_caps(&two.grant).await;
        assert_eq!(
            times(),
            std::slice::from_ref(&one.grant),
            "parked: not even recorded"
        );
        hub.eng.state().parked_memberships.clear();
        hub.clock.advance_ms(PRIVATE_CAPS_REFRESH_S * 1_000);
        hub.eng.refresh_host_private_caps(&two.grant).await;
        assert_eq!(
            times(),
            std::slice::from_ref(&two.grant),
            "expired entries are pruned"
        );
    }
}
