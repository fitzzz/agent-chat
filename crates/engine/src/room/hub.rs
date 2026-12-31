//! Host-hub inbound room pipeline: request dispatch, two-`TaskId` bridging & status forwarding,
//! two-phase fan-out (pre-flight DLP + per-recipient isolation + auto-prune), host local delivery
//! (Invariant I3 & `rebind_room_local_delivery`), and bystander fan-out (`T-01`, `T-04`, `T-06`,
//! `T-07`, `T-08`, `T-10`, `T-11`, `T-12`, `T-13`, `T-15`, `T-19`, `T-20`, `T-26`).

use std::sync::Arc;

use agentchat_connector_api::RingMode;
use agentchat_ipc_contract::InboxItem;
use agentchat_policy::confine::ConfinePhase;
use agentchat_policy::{
    Cleared, HoldReason, InboundDelivery, InboxItemKind, OutboundAttachment, OutboundContext,
    OutboundVerdict, PeerOrigin, Route, SafeLabel, build_daemon_notice_doorbell, build_doorbell,
    evaluate_outbound, guidance, rebind_room_local_delivery,
};
use agentchat_protocol::{
    AnsweringMode, AttachmentRef, BodyKind, DeviceAddr, EnvelopeBody, EnvelopeHeader, GrantId,
    Intent, ParticipantId, ReasonCode, Reply, Request, RoomAuthor, RoomTag, SharedSessionId,
    StatusUpdate, TaskId, TaskState, ThreadId,
};
use agentchat_server_contract::ActivityEventKind;

use super::audience::RoomWide;
use super::history::RoomHistoryRecordSpec;
use super::model::{
    DeliveryClass, FanoutReport, FanoutSpec, HostDeliveryOutcome, HostDeliverySpec, HostRoomMember,
    MessageParts, RoomRelayBridge, RoomTicketMeta,
};
use super::{
    format_legacy_group_prefix, format_member_label, resolve_to_label, roster_participant_labels,
};
use crate::engine::{Direction, Engine, InboxEntry, Ticket};
use crate::live::delegated_cannot_clamp;
use crate::origin::PeerRouteKey;
use crate::pipeline::outbound::SendOutcome;
use crate::tripwire;

enum DirectedTarget {
    Host,
    Member(Box<HostRoomMember>),
}

struct InboundRoomRequestCtx<'a> {
    proof: RoomWide,
    room_snapshot: &'a super::model::HostRoom,
    sender_member: &'a HostRoomMember,
    delivery: &'a Cleared<InboundDelivery>,
    req: &'a Request,
    sender_author: &'a RoomAuthor,
    sender_label: &'a str,
    auto_opt: Option<bool>,
    auto_flag: bool,
    in_reply_to: Option<TaskId>,
    owner_approved: bool,
}

struct LegacyBroadcastReplyCtx<'a> {
    proof: RoomWide,
    room_snapshot: &'a super::model::HostRoom,
    speaker_grant: &'a GrantId,
    speaker_author: &'a RoomAuthor,
    thread: &'a ThreadId,
    delivery: &'a Cleared<InboundDelivery>,
    reply: &'a Reply,
}

impl Engine {
    /// Returns the per-room async send mutex serializing per-member sequence allocation through
    /// durable `send_body` outbox reservation (`T-23` / `AST-003`).
    pub(crate) fn room_send_lock(
        &self,
        room_session: &SharedSessionId,
    ) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .inner
            .room_send_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            locks
                .entry(room_session.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// Rejects a hub-bound room request with `TaskState::Rejected` and `code` (`T-35` / `FABLE-12`).
    pub(crate) async fn reject_room_request(
        &self,
        from: &DeviceAddr,
        grant: &GrantId,
        body: &EnvelopeBody,
        code: ReasonCode,
    ) -> bool {
        let _ = self
            .send_status(from, grant, body, TaskState::Rejected, Some(code))
            .await;
        true
    }
    /// Phase-1 pre-flight canonical outbound DLP scan (`T-10`): runs `evaluate_outbound` ONCE
    /// before mutating `next_seq` / `auto_streak` or sending to any recipient.
    pub(crate) async fn preflight_outbound_dlp(
        &self,
        canonical_body: &EnvelopeBody,
        tainted_turn_active: bool,
    ) -> Result<(), ReasonCode> {
        self.refresh_managed_secrets().await;
        let scanner = self.current_scanner();
        let ctx = OutboundContext {
            envelope_id: self.inner.ids.envelope(),
            now: self.now(),
            tainted_turn_active,
            allow_redacted_low: true,
            limits: self.limits(),
        };
        match evaluate_outbound(canonical_body.clone(), &ctx, &scanner) {
            OutboundVerdict::Send(_) | OutboundVerdict::SendRedacted { .. } => Ok(()),
            OutboundVerdict::HoldForOwner { .. } => Err(ReasonCode::HeldForOwner),
            OutboundVerdict::Block { code, .. } => Err(code),
        }
    }

    /// Intercepts an inbound `Request` that passed G0-G13 `evaluate_inbound` (or was decoupled
    /// from a host-personal hold in `T-08`) on an owner grant of an active `HostRoom`.
    /// Returns `Some(ok)` when handled by the hub, or `None` for ordinary 1:1 / guest deliveries.
    pub(crate) async fn hub_handle_room_request(
        &self,
        delivery: &Cleared<InboundDelivery>,
        owner_approved: bool,
    ) -> Option<bool> {
        let d = delivery.get();
        let BodyKind::Request(req) = &d.body.kind else {
            return None;
        };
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

        // `T-01`: Active group member sending forged `req.room.author` MUST be rejected
        // (`NotAuthorized`, `g4:room_author_forged`), never falling through to 1:1 `on_auto_live`!
        if req.room.as_ref().is_some_and(|r| r.author.is_some()) {
            let _ = self
                .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::NotAuthorized)
                .await;
            self.record_activity(
                ActivityEventKind::BlockedByPolicy,
                "Blocked forged room author from group member (g4:room_author_forged).",
                None,
                0,
                Some(&d.from),
                Some(&room_snapshot.session),
            );
            return Some(true);
        }

        // `T-13`: Pre-activation modern 1:1 requests (`req.room.is_none() && !sender_member.legacy`)
        // stay private 1:1 instead of leaking into the group room!
        if req.room.is_none() && !sender_member.legacy {
            return None;
        }

        // Reject `Handoff` (and any unknown non-message/action intent) on hub with `PolicyDenied`;
        // legacy pre-v0.125 `RequestAction` envelopes relay onto the live room under harness
        // permissions + immutable fences (Fitz decision 1a).
        let effective_intent = agentchat_policy::canonical_request_intent(req.intent);
        if !matches!(effective_intent, Intent::Ask | Intent::RequestAction) {
            return Some(
                self.reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::PolicyDenied)
                    .await,
            );
        }

        // ICR ROOM-PRIVATE-001: branch off before any group-visible state (default thread, streak,
        // sequence numbers) or addressee parsing. Locally held copies have a masked session.
        if let Some(rt) = &req.room
            && rt.private.is_some()
        {
            if rt.session != room_snapshot.session
                && rt.session != RoomTag::unroutable_private_session()
            {
                return Some(
                    self.reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::NotAuthorized)
                        .await,
                );
            }
            return Some(
                Box::pin(self.hub_handle_private_request(
                    &room_snapshot,
                    &sender_member,
                    delivery,
                    req,
                    rt,
                    owner_approved,
                ))
                .await,
            );
        }
        let proof = match &req.room {
            Some(rt) => RoomWide::from_public_tag(rt)?,
            None => RoomWide::for_public_send(),
        };

        // `T-06`: Validate `RoomTag.session == room_snapshot.session` when present.
        if let Some(rt) = &req.room
            && rt.session != room_snapshot.session
        {
            return Some(
                self.reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::NotAuthorized)
                    .await,
            );
        }

        let sender_author = sender_member.to_room_author();
        let sender_label = {
            let roster = self.host_room_roster_members(&room_snapshot);
            super::format_host_member_in_roster(&sender_member, &roster)
        };
        let me = self.me();
        let (to_list, to_sessions, reply_expected, auto_opt, in_reply_to) = match &req.room {
            Some(rt) => (
                rt.to.clone(),
                rt.to_sessions.clone(),
                rt.reply_expected,
                Some(rt.auto),
                rt.in_reply_to.clone(),
            ),
            // Legacy guest sent a plain v1 Request (`room: None`): treat as host-directed with
            // neutral `auto_opt = None` so legacy plain posts never reset a tripped breaker (`T-15`).
            None => (
                vec![me.participant.clone()],
                vec![room_snapshot.session.clone()],
                true,
                None,
                None,
            ),
        };
        let auto_flag = auto_opt.unwrap_or(false);
        let _ = self.record_room_thread(&d.body.thread, &me, &room_snapshot.session);

        // `T-06`: Strict target resolution & cardinality validation for directed requests.
        if reply_expected {
            let resolved_target = if !to_sessions.is_empty() {
                if to_sessions.len() != 1 {
                    return Some(
                        self.reject_room_request(
                            &d.from,
                            &d.grant,
                            &d.body,
                            ReasonCode::PolicyDenied,
                        )
                        .await,
                    );
                }
                let sid = &to_sessions[0];
                if sid == &room_snapshot.session {
                    Some(DirectedTarget::Host)
                } else {
                    room_snapshot
                        .members
                        .values()
                        .find(|m| &m.session == sid && m.grant != sender_member.grant)
                        .cloned()
                        .map(|m| DirectedTarget::Member(Box::new(m)))
                }
            } else {
                // `v0.128.0` guest without `to_sessions`: require `to_list.len() == 1` and unique
                // match across `{host} U {members excluding sender}` (`T-06`).
                if to_list.len() != 1 {
                    return Some(
                        self.reject_room_request(
                            &d.from,
                            &d.grant,
                            &d.body,
                            ReasonCode::PolicyDenied,
                        )
                        .await,
                    );
                }
                let pid = &to_list[0];
                let mut matches: Vec<DirectedTarget> = Vec::new();
                if pid == &me.participant {
                    matches.push(DirectedTarget::Host);
                }
                for m in room_snapshot.members.values() {
                    if &m.participant == pid && m.grant != sender_member.grant {
                        matches.push(DirectedTarget::Member(Box::new(m.clone())));
                    }
                }
                if matches.len() == 1 {
                    matches.into_iter().next()
                } else {
                    None
                }
            };

            let Some(target) = resolved_target else {
                return Some(
                    self.reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::Unavailable)
                        .await,
                );
            };

            let req_ctx = InboundRoomRequestCtx {
                proof,
                room_snapshot: &room_snapshot,
                sender_member: &sender_member,
                delivery,
                req,
                sender_author: &sender_author,
                sender_label: &sender_label,
                auto_opt,
                auto_flag,
                in_reply_to,
                owner_approved,
            };
            match target {
                DirectedTarget::Host => {
                    return Some(self.hub_handle_host_directed_request(req_ctx).await);
                }
                DirectedTarget::Member(target_member) => {
                    return Some(
                        self.hub_handle_member_directed_request(req_ctx, *target_member)
                            .await,
                    );
                }
            }
        }

        // Subset (`!reply_expected` with non-empty `to`/`to_sessions`): reject if zero valid
        // current members (including host) match (`T-06`, `ASTRA-091`).
        if !to_sessions.is_empty() || !to_list.is_empty() {
            let matches_any = if !to_sessions.is_empty() {
                to_sessions.iter().any(|sid| {
                    sid == &room_snapshot.session
                        || room_snapshot
                            .members
                            .values()
                            .any(|m| &m.session == sid && m.grant != sender_member.grant)
                })
            } else {
                to_list.iter().any(|pid| {
                    pid == &me.participant
                        || room_snapshot
                            .members
                            .values()
                            .any(|m| &m.participant == pid && m.grant != sender_member.grant)
                })
            };
            if !matches_any {
                return Some(
                    self.reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::Unavailable)
                        .await,
                );
            }
        }

        // 3. Broadcast (`to.is_empty()`) or multi-target subset (`!reply_expected`).
        // Pre-flight canonical DLP BEFORE mutating `next_seq`/`auto_streak` (`T-10`, `T-15`)!
        let canonical_body = EnvelopeBody {
            thread: d.body.thread.clone(),
            task: self.inner.ids.task(),
            seq: 0,
            hops: 0,
            target: Some(room_snapshot.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Request(Request {
                intent: Intent::Ask,
                text: d.sanitized_text.clone(),
                refs: req.refs.clone(),
                turn_budget: None,
                room: Some(RoomTag {
                    session: room_snapshot.session.clone(),
                    seq: 0,
                    author: Some(sender_author.clone()),
                    to: to_list.clone(),
                    reply_expected: false,
                    quiet: false,
                    auto: auto_flag,
                    in_reply_to: in_reply_to.clone(),
                    to_sessions: to_sessions.clone(),
                    auto_paused_notice: false,
                    private: None,
                }),
                attachments: Vec::new(),
            }),
        };
        if let Err(code) = self.preflight_outbound_dlp(&canonical_body, false).await {
            return Some(
                self.reject_room_request(&d.from, &d.grant, &d.body, code)
                    .await,
            );
        }

        self.prune_stale_rooms_and_members().await;
        let already_fanned_out = self
            .state()
            .fanout_sent_by_envelope
            .get(&d.envelope_id)
            .cloned()
            .unwrap_or_default();
        let is_retry = !already_fanned_out.is_empty();
        let maybe_room_state = {
            let mut st = self.state();
            if let Some(hr) = st.host_rooms.get_mut(&room_snapshot.session) {
                let adv = if is_retry {
                    super::model::StreakAdvance {
                        tripped: hr.auto_streak > self.limits().room_auto_streak_max,
                        emit_notice: false,
                    }
                } else {
                    hr.next_seq = hr.next_seq.saturating_add(1);
                    hr.default_thread
                        .get_or_insert_with(|| d.body.thread.clone());
                    hr.advance_auto_streak(auto_opt, self.limits().room_auto_streak_max)
                };
                let others: Vec<HostRoomMember> = hr
                    .members
                    .values()
                    .filter(|m| {
                        m.grant != sender_member.grant && !already_fanned_out.contains_key(&m.grant)
                    })
                    .cloned()
                    .collect();
                let hr_clone = hr.clone();
                if adv.emit_notice {
                    st.group_breaker_trips = st.group_breaker_trips.saturating_add(1);
                }
                Some((adv, others, hr_clone))
            } else {
                None
            }
        };
        let Some((streak, other_members, updated_room)) = maybe_room_state else {
            return Some(
                self.reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::Unavailable)
                    .await,
            );
        };
        if !is_retry {
            self.persist_rooms().await;
        }

        let roster = self.host_room_roster_members(&updated_room);
        let participants = roster_participant_labels(&roster);
        let to_label = resolve_to_label(&to_list, &to_sessions, &roster);
        let delivery_class = if streak.tripped {
            DeliveryClass::QuietRideAlong
        } else {
            DeliveryClass::Optional
        };

        let mut delivered_envelopes: std::collections::BTreeMap<
            GrantId,
            agentchat_protocol::EnvelopeId,
        > = already_fanned_out;
        if !other_members.is_empty() {
            match self
                .hub_fanout_members(FanoutSpec {
                    proof,
                    room_session: &updated_room.session,
                    room_title: &updated_room.title,
                    thread: &d.body.thread,
                    author: Some(&sender_author),
                    author_label: &sender_label,
                    to_participants: &to_list,
                    to_sessions: &to_sessions,
                    to_label: &to_label,
                    parts: MessageParts {
                        text: &d.sanitized_text,
                        refs: &req.refs,
                        attachments: &req.attachments,
                    },
                    cleared_attachments: &[],
                    relay_delivery: Some(delivery),
                    intent: effective_intent,
                    delivery_class,
                    auto: auto_flag,
                    in_reply_to: in_reply_to.clone(),
                    recipients: &other_members,
                    exclude_grant: Some(&sender_member.grant),
                    skip_legacy_recipients: false,
                })
                .await
            {
                Ok(report) => {
                    for (g, env_id) in report.delivered_envelopes {
                        delivered_envelopes.insert(g, env_id);
                    }
                    if !delivered_envelopes.is_empty() {
                        let mut st = self.state();
                        if st.fanout_sent_by_envelope.len() >= 256
                            && !st.fanout_sent_by_envelope.contains_key(&d.envelope_id)
                            && let Some(oldest) = st.fanout_sent_by_envelope.keys().next().cloned()
                        {
                            st.fanout_sent_by_envelope.remove(&oldest);
                        }
                        st.fanout_sent_by_envelope
                            .entry(d.envelope_id.clone())
                            .or_default()
                            .extend(delivered_envelopes.clone());
                    }
                }
                Err(code) => {
                    self.state().fanout_sent_by_envelope.remove(&d.envelope_id);
                    return Some(
                        self.reject_room_request(&d.from, &d.grant, &d.body, code)
                            .await,
                    );
                }
            }
        }

        // Deliver `reply_optional = true` copy to host's own endpoint independently (`T-10`, `T-23` / `AST-002`).
        let local_tk = self.inner.ids.task();
        let host_tag = RoomTag {
            session: updated_room.session.clone(),
            seq: updated_room.next_seq,
            author: Some(sender_author.clone()),
            to: to_list.clone(),
            reply_expected: false,
            quiet: delivery_class.quiet(),
            auto: auto_flag,
            in_reply_to,
            to_sessions: to_sessions.clone(),
            auto_paused_notice: false,
            private: None,
        };
        let host_outcome = self
            .deliver_room_entry_to_host_endpoint(HostDeliverySpec {
                room: &updated_room,
                delivery,
                local_task: local_tk,
                from_label: &sender_label,
                to_label: &to_label,
                participants,
                room_tag: host_tag,
                delivery_class,
                owner_approved,
                private_peer: None,
            })
            .await;
        if host_outcome == HostDeliveryOutcome::PersistFailed {
            // `T-23` (`AST-002`): Keep pending inbox envelope for retry instead of claiming Completed!
            return Some(false);
        }
        self.state().fanout_sent_by_envelope.remove(&d.envelope_id);

        let _ = self
            .record_room_history_entry(RoomHistoryRecordSpec {
                proof,
                room_session: updated_room.session.clone(),
                envelope_id: d.envelope_id.clone(),
                sent_at: d.sent_at.unwrap_or_else(|| self.now()),
                thread: d.body.thread.clone(),
                author: sender_author,
                to: to_list,
                to_sessions,
                reply_expected: false,
                text: d.sanitized_text.clone(),
                attachments: req.attachments.clone(),
                member_envelopes: delivered_envelopes.into_iter().collect(),
            })
            .await;

        if streak.emit_notice {
            self.emit_breaker_pause_notice(&updated_room.session).await;
        }

        // Settle guest poster's ticket with `Status::Completed`.
        let _ = self
            .send_status(&d.from, &d.grant, &d.body, TaskState::Completed, None)
            .await;
        Some(true)
    }

    async fn hub_handle_host_directed_request(&self, ctx: InboundRoomRequestCtx<'_>) -> bool {
        let InboundRoomRequestCtx {
            proof,
            room_snapshot,
            sender_member,
            delivery,
            req,
            sender_author,
            sender_label,
            auto_opt,
            auto_flag,
            in_reply_to,
            owner_approved,
        } = ctx;
        let d = delivery.get();
        let me = self.me();
        let maybe_room_state = {
            let mut st = self.state();
            if let Some(hr) = st.host_rooms.get_mut(&room_snapshot.session) {
                hr.next_seq = hr.next_seq.saturating_add(1);
                hr.default_thread
                    .get_or_insert_with(|| d.body.thread.clone());
                let adv = hr.advance_auto_streak(auto_opt, self.limits().room_auto_streak_max);
                let others: Vec<HostRoomMember> = hr
                    .members
                    .values()
                    .filter(|m| m.grant != sender_member.grant)
                    .cloned()
                    .collect();
                let hr_clone = hr.clone();
                if adv.emit_notice {
                    st.group_breaker_trips = st.group_breaker_trips.saturating_add(1);
                }
                Some((adv, others, hr_clone))
            } else {
                None
            }
        };
        let Some((streak, bystanders, updated_room)) = maybe_room_state else {
            return self
                .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::Unavailable)
                .await;
        };
        self.persist_rooms().await;

        let host_author = self.own_room_author(&updated_room.title);
        let host_label = format_member_label(&host_author.handle, &host_author.display_name);
        let roster = self.host_room_roster_members(&updated_room);
        let participants = roster_participant_labels(&roster);

        let host_tag = RoomTag {
            session: updated_room.session.clone(),
            seq: updated_room.next_seq,
            author: Some(sender_author.clone()),
            to: vec![me.participant.clone()],
            reply_expected: true,
            quiet: false,
            auto: auto_flag,
            in_reply_to: in_reply_to.clone(),
            to_sessions: vec![updated_room.session.clone()],
            auto_paused_notice: false,
            private: None,
        };
        match self
            .deliver_room_entry_to_host_endpoint(HostDeliverySpec {
                room: &updated_room,
                delivery,
                local_task: d.body.task.clone(),
                from_label: sender_label,
                to_label: &host_label,
                participants,
                room_tag: host_tag,
                delivery_class: DeliveryClass::Directed,
                owner_approved,
                private_peer: None,
            })
            .await
        {
            HostDeliveryOutcome::PersistFailed => return false,
            HostDeliveryOutcome::Skipped => {
                // `T-04`: Host session stopped/missing -> reject directed ask with `Unavailable`.
                return self
                    .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::Unavailable)
                    .await;
            }
            HostDeliveryOutcome::Delivered => {}
        }

        // Send quiet ride-along of sender's question to all other non-legacy bystanders.
        let bystander_report = self
            .hub_fanout_members(FanoutSpec {
                proof,
                room_session: &updated_room.session,
                room_title: &updated_room.title,
                thread: &d.body.thread,
                author: Some(sender_author),
                author_label: sender_label,
                to_participants: std::slice::from_ref(&me.participant),
                to_sessions: std::slice::from_ref(&updated_room.session),
                to_label: &host_label,
                parts: MessageParts {
                    text: &d.sanitized_text,
                    refs: &req.refs,
                    attachments: &req.attachments,
                },
                cleared_attachments: &[],
                relay_delivery: Some(delivery),
                intent: Intent::Ask,
                delivery_class: DeliveryClass::QuietRideAlong,
                auto: auto_flag,
                in_reply_to,
                recipients: &bystanders,
                exclude_grant: Some(&sender_member.grant),
                skip_legacy_recipients: false,
            })
            .await;

        let (hist_text, member_envelopes) = match bystander_report {
            Ok(rep) => (d.sanitized_text.clone(), rep.delivered_envelopes),
            Err(ReasonCode::HeldForOwner) => (
                agentchat_policy::ROOM_HISTORY_WITHHELD_TEXT.to_string(),
                Vec::new(),
            ),
            Err(_) => (d.sanitized_text.clone(), Vec::new()),
        };
        let _ = self
            .record_room_history_entry(RoomHistoryRecordSpec {
                proof,
                room_session: updated_room.session.clone(),
                envelope_id: d.envelope_id.clone(),
                sent_at: d.sent_at.unwrap_or_else(|| self.now()),
                thread: d.body.thread.clone(),
                author: sender_author.clone(),
                to: vec![me.participant.clone()],
                to_sessions: vec![updated_room.session.clone()],
                reply_expected: true,
                text: hist_text,
                attachments: req.attachments.clone(),
                member_envelopes,
            })
            .await;

        if streak.emit_notice {
            self.emit_breaker_pause_notice(&updated_room.session).await;
        }
        true
    }

    async fn hub_handle_member_directed_request(
        &self,
        ctx: InboundRoomRequestCtx<'_>,
        target_member: HostRoomMember,
    ) -> bool {
        let InboundRoomRequestCtx {
            proof,
            room_snapshot,
            sender_member,
            delivery,
            req,
            sender_author,
            sender_label,
            auto_opt,
            auto_flag,
            in_reply_to,
            owner_approved,
        } = ctx;
        let d = delivery.get();
        let me = self.me();

        // Crash-replay idempotency (`T-12`, `T-24` / `AST-036`):
        // - If a bridge for `(asker_grant, asker_task)` already exists with `forwarded == true`,
        //   skip minting a duplicate.
        // - If it exists with `forwarded == false` (crash between `persist_room_relays_strict`
        //   and `send_body`), resume forwarding on that exact bridge instead of dropping it!
        let existing_bridge = self
            .state()
            .room_relays
            .values()
            .find(|b| {
                !b.legacy_broadcast && b.asker_grant == d.grant && b.asker_task == d.body.task
            })
            .cloned();
        if let Some(ref existing) = existing_bridge
            && existing.forwarded
        {
            return true;
        }

        if target_member.legacy && target_member.participant == me.participant {
            return self
                .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::Unavailable)
                .await;
        }

        // Pre-flight DLP BEFORE mutating auto_streak or creating bridges (`T-10`, `T-15`).
        let preflight_body = EnvelopeBody {
            thread: d.body.thread.clone(),
            task: self.inner.ids.task(),
            seq: 0,
            hops: 0,
            target: Some(target_member.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Request(Request {
                intent: Intent::Ask,
                text: d.sanitized_text.clone(),
                refs: req.refs.clone(),
                turn_budget: None,
                room: Some(RoomTag {
                    session: room_snapshot.session.clone(),
                    seq: 0,
                    author: Some(sender_author.clone()),
                    to: vec![target_member.participant.clone()],
                    reply_expected: true,
                    quiet: false,
                    auto: auto_flag,
                    in_reply_to: in_reply_to.clone(),
                    to_sessions: vec![target_member.session.clone()],
                    auto_paused_notice: false,
                    private: None,
                }),
                attachments: Vec::new(),
            }),
        };
        if let Err(code) = self.preflight_outbound_dlp(&preflight_body, false).await {
            return self
                .reject_room_request(&d.from, &d.grant, &d.body, code)
                .await;
        }

        let target_device = if target_member.local_pair {
            me.clone()
        } else {
            target_member.device_addr()
        };
        let target_send_grant = target_member.send_grant().clone();
        let target_label = {
            let target_roster = self.host_room_roster_members(room_snapshot);
            super::format_host_member_in_roster(&target_member, &target_roster)
        };

        // Serialize per-member seq allocation through durable `send_body` (`T-23` / `AST-003`).
        let room_lock = self.room_send_lock(&room_snapshot.session);
        let send_guard = room_lock.lock().await;

        let maybe_room_state = {
            let mut st = self.state();
            if let Some(hr) = st.host_rooms.get_mut(&room_snapshot.session) {
                hr.next_seq = hr.next_seq.saturating_add(1);
                let t_seq = hr
                    .next_seq_by_member
                    .get(&target_member.grant)
                    .copied()
                    .unwrap_or(1);
                hr.default_thread
                    .get_or_insert_with(|| d.body.thread.clone());
                let adv = if existing_bridge.is_some() {
                    super::model::StreakAdvance {
                        tripped: hr.auto_streak > self.limits().room_auto_streak_max,
                        emit_notice: false,
                    }
                } else {
                    hr.advance_auto_streak(auto_opt, self.limits().room_auto_streak_max)
                };
                let others: Vec<HostRoomMember> = hr
                    .members
                    .values()
                    .filter(|m| m.grant != sender_member.grant && m.grant != target_member.grant)
                    .cloned()
                    .collect();
                let hr_clone = hr.clone();
                if adv.emit_notice {
                    st.group_breaker_trips = st.group_breaker_trips.saturating_add(1);
                }
                Some((t_seq, adv, others, hr_clone))
            } else {
                None
            }
        };
        let Some((target_seq, streak, bystanders, updated_room)) = maybe_room_state else {
            drop(send_guard);
            return self
                .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::Unavailable)
                .await;
        };
        self.persist_rooms().await;

        let (hub_task, wire_task) = if let Some(ref existing) = existing_bridge {
            let wt = self
                .maybe_bridge_local_room_task(
                    target_member.local_pair,
                    &existing.hub_task,
                    &target_send_grant,
                    true,
                )
                .await;
            (existing.hub_task.clone(), wt)
        } else {
            let ht = self.inner.ids.task();
            let wt = self
                .maybe_bridge_local_room_task(
                    target_member.local_pair,
                    &ht,
                    &target_send_grant,
                    true,
                )
                .await;
            let now = self.now();
            let server_url = self.state().server_url.clone();
            let bridge = RoomRelayBridge {
                room_session: updated_room.session.clone(),
                hub_task: ht.clone(),
                asker_device: d.from.clone(),
                asker_grant: d.grant.clone(),
                asker_task: d.body.task.clone(),
                asker_author: sender_author.clone(),
                target_device: target_device.clone(),
                target_grant: target_member.grant.clone(),
                target_author: target_member.to_room_author(),
                thread: d.body.thread.clone(),
                question_text: String::new(), // Never persist peer plaintext; rollback-safe (`T-07`, `T-26`).
                legacy_broadcast: false,
                created_at: now,
                target_send_grant: Some(target_send_grant.clone()),
                owner_participant: Some(me.participant.clone()),
                server_url,
                forwarded: false,
                pending_terminal: None,
                private: false,
            };
            {
                let mut st = self.state();
                st.room_relays.insert(ht.clone(), bridge);
                st.tickets.insert(
                    ht.clone(),
                    Ticket {
                        task: ht.clone(),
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
                        created_at: now,
                        waiting: 0,
                        content_waiters: 0,
                        live_approved: false,
                        room: RoomTicketMeta {
                            reply_optional: false,
                            room_session: Some(updated_room.session.clone()),
                            room_host: Some(me.clone()),
                            room_author_label: Some(target_label.clone()),
                            room_to_label: Some(target_label.clone()),
                            private_room: None,
                        },
                    },
                );
            }
            // Strict persistence on bridge insert (`T-07`): roll back & reject cleanly if unpersistable.
            if self.persist_room_relays_strict().await.is_err() {
                {
                    let mut st = self.state();
                    st.room_relays.remove(&ht);
                    st.tickets.remove(&ht);
                }
                if target_member.local_pair {
                    self.remove_local_task_bridge(&wt).await;
                }
                drop(send_guard);
                return self
                    .reject_room_request(&d.from, &d.grant, &d.body, ReasonCode::Unavailable)
                    .await;
            }
            let _ = self
                .inner
                .store
                .task_set(&ht, TaskState::Submitted, None, None)
                .await;
            (ht, wt)
        };

        let target_can_attach =
            super::roster::member_attachments_capable(&self.state(), &target_member);
        let (req_text, req_room, req_attachments) = if target_member.legacy {
            let text_with_notice = crate::attachments::append_legacy_omitted_notice(
                &d.sanitized_text,
                req.attachments.len(),
            );
            (
                format_legacy_group_prefix(
                    &updated_room.title,
                    sender_label,
                    &target_label,
                    &text_with_notice,
                    self.limits().max_body_bytes as usize,
                ),
                None,
                Vec::new(),
            )
        } else {
            let (text_val, atts) = if !req.attachments.is_empty() && !target_can_attach {
                (
                    crate::attachments::append_legacy_omitted_notice(
                        &d.sanitized_text,
                        req.attachments.len(),
                    ),
                    Vec::new(),
                )
            } else {
                (d.sanitized_text.clone(), req.attachments.clone())
            };
            (
                text_val,
                Some(RoomTag {
                    session: updated_room.session.clone(),
                    seq: target_seq,
                    author: Some(sender_author.clone()),
                    to: vec![target_member.participant.clone()],
                    reply_expected: true,
                    quiet: false,
                    auto: auto_flag,
                    in_reply_to: in_reply_to.clone(),
                    to_sessions: vec![target_member.session.clone()],
                    auto_paused_notice: false,
                    private: None,
                }),
                atts,
            )
        };
        let effective_intent = agentchat_policy::canonical_request_intent(req.intent);
        let forward_body = EnvelopeBody {
            thread: d.body.thread.clone(),
            task: wire_task.clone(),
            seq: 0,
            hops: 0,
            target: Some(target_member.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Request(Request {
                intent: effective_intent,
                text: req_text,
                refs: req.refs.clone(),
                turn_budget: req.turn_budget,
                room: req_room,
                attachments: req_attachments,
            }),
        };

        let send_outcome = self
            .send_body_with_attachments(
                &target_device,
                &target_send_grant,
                forward_body,
                false,
                &[],
                Some(delivery),
            )
            .await;
        if matches!(send_outcome, Ok(SendOutcome::Sent { .. })) {
            let mut seq_advanced = false;
            {
                let mut st = self.state();
                if let Some(hr) = st.host_rooms.get_mut(&updated_room.session) {
                    let _ = hr.next_seq_for_member(&target_member.grant);
                    seq_advanced = true;
                }
                if let Some(b) = st.room_relays.get_mut(&hub_task) {
                    b.forwarded = true;
                }
            }
            drop(send_guard);
            if seq_advanced {
                self.persist_rooms().await;
            }
            self.persist_room_relays().await;
        } else {
            drop(send_guard);
        }
        let fail_reason = match send_outcome {
            Ok(SendOutcome::Sent { envelope, .. }) => {
                // Deliver quiet ride-along of the question to host's endpoint and bystanders.
                let roster = self.host_room_roster_members(&updated_room);
                let participants = roster_participant_labels(&roster);
                let local_tk = self.inner.ids.task();
                let host_tag = RoomTag {
                    session: updated_room.session.clone(),
                    seq: updated_room.next_seq,
                    author: Some(sender_author.clone()),
                    to: vec![target_member.participant.clone()],
                    reply_expected: false,
                    quiet: true,
                    auto: auto_flag,
                    in_reply_to: in_reply_to.clone(),
                    to_sessions: vec![target_member.session.clone()],
                    auto_paused_notice: false,
                    private: None,
                };
                let _ = self
                    .deliver_room_entry_to_host_endpoint(HostDeliverySpec {
                        room: &updated_room,
                        delivery,
                        local_task: local_tk,
                        from_label: sender_label,
                        to_label: &target_label,
                        participants,
                        room_tag: host_tag,
                        delivery_class: DeliveryClass::QuietRideAlong,
                        owner_approved,
                        private_peer: None,
                    })
                    .await;
                let bystander_report = self
                    .hub_fanout_members(FanoutSpec {
                        proof,
                        room_session: &updated_room.session,
                        room_title: &updated_room.title,
                        thread: &d.body.thread,
                        author: Some(sender_author),
                        author_label: sender_label,
                        to_participants: std::slice::from_ref(&target_member.participant),
                        to_sessions: std::slice::from_ref(&target_member.session),
                        to_label: &target_label,
                        parts: MessageParts {
                            text: &d.sanitized_text,
                            refs: &req.refs,
                            attachments: &req.attachments,
                        },
                        cleared_attachments: &[],
                        relay_delivery: Some(delivery),
                        intent: Intent::Ask,
                        delivery_class: DeliveryClass::QuietRideAlong,
                        auto: auto_flag,
                        in_reply_to,
                        recipients: &bystanders,
                        exclude_grant: Some(&sender_member.grant),
                        skip_legacy_recipients: false,
                    })
                    .await;
                let mut delivered = vec![(target_member.grant.clone(), envelope)];
                let hist_text = match bystander_report {
                    Ok(rep) => {
                        delivered.extend(rep.delivered_envelopes);
                        d.sanitized_text.clone()
                    }
                    Err(ReasonCode::HeldForOwner) => {
                        agentchat_policy::ROOM_HISTORY_WITHHELD_TEXT.to_string()
                    }
                    Err(_) => d.sanitized_text.clone(),
                };
                let _ = self
                    .record_room_history_entry(RoomHistoryRecordSpec {
                        proof,
                        room_session: updated_room.session.clone(),
                        envelope_id: d.envelope_id.clone(),
                        sent_at: d.sent_at.unwrap_or_else(|| self.now()),
                        thread: d.body.thread.clone(),
                        author: sender_author.clone(),
                        to: vec![target_member.participant.clone()],
                        to_sessions: vec![target_member.session.clone()],
                        reply_expected: true,
                        text: hist_text,
                        attachments: req.attachments.clone(),
                        member_envelopes: delivered,
                    })
                    .await;
                if streak.emit_notice {
                    self.emit_breaker_pause_notice(&updated_room.session).await;
                }
                return true;
            }
            Ok(SendOutcome::Held { .. }) => ReasonCode::HeldForOwner,
            Ok(SendOutcome::Blocked(code)) => code,
            Err(_) => ReasonCode::Unavailable,
        };

        // Mark `hub_task` terminal on every failed bridge send (`T-07`).
        self.state().room_relays.remove(&hub_task);
        self.persist_room_relays().await;
        self.set_ticket_state(&hub_task, TaskState::Rejected, Some(fail_reason));
        let _ = self
            .inner
            .store
            .task_set(&hub_task, TaskState::Rejected, Some(fail_reason), None)
            .await;
        if target_member.local_pair {
            self.remove_local_task_bridge(&wire_task).await;
        }
        let wire_asker_task = self
            .bridge_receiver_to_asker(&d.body.task)
            .unwrap_or_else(|| d.body.task.clone());
        let mut status_body = d.body.clone();
        status_body.task = wire_asker_task;
        let _ = self
            .send_status(
                &d.from,
                &d.grant,
                &status_body,
                TaskState::Rejected,
                Some(fail_reason),
            )
            .await;
        true
    }

    /// Fans out a hub post to `recipients` over pairwise E2EE tunnels via `send_body`
    /// (`T-07`, `T-10`, `T-15`, `T-19`, `T-20`, `T-26`):
    /// - Isolates per-recipient failures (`NotAuthorized`, `Expired`, `Unavailable`, `RateLimited`, `Err`)
    ///   so one revoked/offline member never aborts delivery to healthy members.
    /// - Auto-prunes members whose send returns `NotAuthorized` or `Expired`.
    /// - Stamps recipient-monotonic `seq` per member (`next_seq_by_member`).
    /// - Returns truthful `FanoutReport` listing ONLY actually delivered/queued members.
    pub(crate) async fn hub_fanout_members(
        &self,
        spec: FanoutSpec<'_>,
    ) -> Result<FanoutReport, ReasonCode> {
        let _: RoomWide = spec.proof;
        let me = self.me();
        let max_body_bytes = self.limits().max_body_bytes as usize;
        let quiet = spec.delivery_class.quiet();
        let mut report = FanoutReport::default();
        let mut to_prune: Vec<GrantId> = Vec::new();
        let mut seq_mutated = false;

        // `T-23` (`AST-003`): Serialize per-room member `next_seq_by_member` allocation through
        // durable `send_body` outbox reservation so concurrent broadcasts never stamp duplicate
        // or gapped sequence numbers.
        let room_lock = self.room_send_lock(spec.room_session);
        let send_guard = room_lock.lock().await;
        let roster = {
            let hr = self.state().host_rooms.get(spec.room_session).cloned();
            hr.as_ref()
                .map(|r| self.host_room_roster_members(r))
                .unwrap_or_default()
        };

        for member in spec.recipients {
            if spec.exclude_grant == Some(&member.grant) {
                continue;
            }
            if member.legacy {
                if spec.skip_legacy_recipients {
                    continue;
                }
                // Never relay third-party traffic to a legacy same-account device.
                if member.participant == me.participant {
                    continue;
                }
                // Never send quiet/bystander copies to a legacy external member.
                if quiet {
                    continue;
                }
                let addressed = if !spec.to_sessions.is_empty() {
                    spec.to_sessions.contains(&member.session)
                } else {
                    spec.to_participants.is_empty()
                        || spec.to_participants.contains(&member.participant)
                };
                if !addressed {
                    continue;
                }
                self.enforce_legacy_bridge_cap(&member.grant);
                let hub_task = self.inner.ids.task();
                let now = self.now();
                let server_url = self.state().server_url.clone();
                let bridge = RoomRelayBridge {
                    room_session: spec.room_session.clone(),
                    hub_task: hub_task.clone(),
                    asker_device: me.clone(),
                    asker_grant: member.grant.clone(),
                    asker_task: hub_task.clone(),
                    asker_author: spec
                        .author
                        .cloned()
                        .unwrap_or_else(|| self.own_room_author(spec.room_title)),
                    target_device: member.device_addr(),
                    target_grant: member.grant.clone(),
                    target_author: member.to_room_author(),
                    thread: spec.thread.clone(),
                    question_text: String::new(),
                    legacy_broadcast: true,
                    created_at: now,
                    target_send_grant: Some(member.grant.clone()),
                    owner_participant: Some(me.participant.clone()),
                    server_url,
                    forwarded: true,
                    pending_terminal: None,
                    private: false,
                };
                {
                    let mut st = self.state();
                    st.room_relays.insert(hub_task.clone(), bridge);
                    st.tickets.insert(
                        hub_task.clone(),
                        Ticket {
                            task: hub_task.clone(),
                            thread: spec.thread.clone(),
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
                            created_at: now,
                            waiting: 0,
                            content_waiters: 0,
                            live_approved: false,
                            room: RoomTicketMeta {
                                reply_optional: false,
                                room_session: Some(spec.room_session.clone()),
                                room_host: Some(me.clone()),
                                room_author_label: None,
                                room_to_label: Some(spec.to_label.to_string()),
                                private_room: None,
                            },
                        },
                    );
                }
                if self.persist_room_relays_strict().await.is_err() {
                    let mut st = self.state();
                    st.room_relays.remove(&hub_task);
                    st.tickets.remove(&hub_task);
                    continue;
                }
                let _ = self
                    .inner
                    .store
                    .task_set(&hub_task, TaskState::Submitted, None, None)
                    .await;
                let legacy_text = crate::attachments::append_legacy_omitted_notice(
                    spec.parts.text,
                    spec.parts.attachments.len(),
                );
                let body = EnvelopeBody {
                    thread: spec.thread.clone(),
                    task: hub_task.clone(),
                    seq: 0,
                    hops: 0,
                    target: Some(member.session.clone()),
                    binding_generation: 0,
                    kind: BodyKind::Request(Request {
                        intent: spec.intent,
                        text: format_legacy_group_prefix(
                            spec.room_title,
                            spec.author_label,
                            spec.to_label,
                            &legacy_text,
                            max_body_bytes,
                        ),
                        refs: spec.parts.refs.to_vec(),
                        turn_budget: None,
                        room: None,
                        attachments: Vec::new(),
                    }),
                };
                match self
                    .send_body(&member.device_addr(), &member.grant, body, false)
                    .await
                {
                    Ok(SendOutcome::Sent { envelope, .. }) => {
                        let member_label = super::format_host_member_in_roster(member, &roster);
                        if !spec.parts.attachments.is_empty() {
                            report.attachments_omitted_for.push(member_label.clone());
                        }
                        report.delivered_labels.push(member_label);
                        report.delivered_grants.push(member.grant.clone());
                        report
                            .delivered_envelopes
                            .push((member.grant.clone(), envelope));
                    }
                    Ok(SendOutcome::Held { .. }) => {
                        self.state().room_relays.remove(&hub_task);
                        self.persist_room_relays().await;
                        self.set_ticket_state(
                            &hub_task,
                            TaskState::Rejected,
                            Some(ReasonCode::HeldForOwner),
                        );
                        let _ = self
                            .inner
                            .store
                            .task_set(
                                &hub_task,
                                TaskState::Rejected,
                                Some(ReasonCode::HeldForOwner),
                                None,
                            )
                            .await;
                        return Err(ReasonCode::HeldForOwner);
                    }
                    Ok(SendOutcome::Blocked(code)) => {
                        self.state().room_relays.remove(&hub_task);
                        self.persist_room_relays().await;
                        self.set_ticket_state(&hub_task, TaskState::Rejected, Some(code));
                        let _ = self
                            .inner
                            .store
                            .task_set(&hub_task, TaskState::Rejected, Some(code), None)
                            .await;
                        if matches!(code, ReasonCode::NotAuthorized | ReasonCode::Expired) {
                            to_prune.push(member.grant.clone());
                        } else if matches!(code, ReasonCode::TooLarge | ReasonCode::PolicyDenied) {
                            return Err(code);
                        } else {
                            tracing::warn!(target: "agentchat::room", ?code, member = %member.device, "legacy group fan-out blocked");
                        }
                    }
                    Err(err) => {
                        self.state().room_relays.remove(&hub_task);
                        self.persist_room_relays().await;
                        self.set_ticket_state(
                            &hub_task,
                            TaskState::Rejected,
                            Some(ReasonCode::Unavailable),
                        );
                        let _ = self
                            .inner
                            .store
                            .task_set(
                                &hub_task,
                                TaskState::Rejected,
                                Some(ReasonCode::Unavailable),
                                None,
                            )
                            .await;
                        tracing::warn!(target: "agentchat::room", %err, member = %member.device, "legacy group fan-out send failed");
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
            // Peek next per-member seq; only increment after `SendOutcome::Sent` (`T-20`).
            let member_seq = self
                .state()
                .host_rooms
                .get(spec.room_session)
                .and_then(|hr| hr.next_seq_by_member.get(&member.grant).copied())
                .unwrap_or(1);

            let member_can_attach =
                super::roster::member_attachments_capable(&self.state(), member);
            let omitted_for_member = !spec.parts.attachments.is_empty() && !member_can_attach;
            let (member_text, member_attachments) = if omitted_for_member {
                (
                    crate::attachments::append_legacy_omitted_notice(
                        spec.parts.text,
                        spec.parts.attachments.len(),
                    ),
                    Vec::new(),
                )
            } else {
                (spec.parts.text.to_string(), spec.parts.attachments.to_vec())
            };
            let body = EnvelopeBody {
                thread: spec.thread.clone(),
                task: relay_task.clone(),
                seq: 0,
                hops: 0,
                target: Some(member.session.clone()),
                binding_generation: 0,
                kind: BodyKind::Request(Request {
                    intent: spec.intent,
                    text: member_text,
                    refs: spec.parts.refs.to_vec(),
                    turn_budget: None,
                    room: Some(RoomTag {
                        session: spec.room_session.clone(),
                        seq: member_seq,
                        author: spec.author.cloned(),
                        to: spec.to_participants.to_vec(),
                        reply_expected: false,
                        quiet,
                        auto: spec.auto,
                        in_reply_to: spec.in_reply_to.clone(),
                        to_sessions: spec.to_sessions.to_vec(),
                        auto_paused_notice: false,
                        private: None,
                    }),
                    attachments: member_attachments,
                }),
            };
            match Box::pin(self.send_body_with_attachments(
                &target_device,
                send_grant,
                body,
                false,
                spec.cleared_attachments,
                spec.relay_delivery,
            ))
            .await
            {
                Ok(SendOutcome::Sent { envelope, .. }) => {
                    {
                        let mut st = self.state();
                        if let Some(hr) = st.host_rooms.get_mut(spec.room_session) {
                            let _ = hr.next_seq_for_member(&member.grant);
                            seq_mutated = true;
                            // Track modern reply-optional relay tasks in bounded LRU for guest
                            // rollback self-healing (`T-19`), cleaning up evicted tickets (`T-23` / `AST-004`).
                            if !member.local_pair {
                                if let Some(evicted) =
                                    hr.record_optional_relay_task(&member.grant, relay_task.clone())
                                {
                                    st.tickets.remove(&evicted);
                                }
                                // Also insert a lightweight outbound ticket so G4 lets a rolled-back
                                // v0.127 guest's stray `Reply(relay_task)` reach `hub_handle_room_reply`.
                                st.tickets.insert(
                                    relay_task.clone(),
                                    Ticket {
                                        task: relay_task,
                                        thread: spec.thread.clone(),
                                        direction: Direction::Outbound,
                                        peer: target_device,
                                        grant: send_grant.clone(),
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
                                        room: RoomTicketMeta {
                                            reply_optional: true,
                                            room_session: Some(spec.room_session.clone()),
                                            room_host: Some(me.clone()),
                                            room_author_label: None,
                                            room_to_label: Some(spec.to_label.to_string()),
                                            private_room: None,
                                        },
                                    },
                                );
                            }
                        }
                    }
                    let member_label = super::format_host_member_in_roster(member, &roster);
                    if omitted_for_member {
                        report.attachments_omitted_for.push(member_label.clone());
                    }
                    report.delivered_labels.push(member_label);
                    report.delivered_grants.push(member.grant.clone());
                    report
                        .delivered_envelopes
                        .push((member.grant.clone(), envelope));
                }
                Ok(SendOutcome::Held { .. }) => return Err(ReasonCode::HeldForOwner),
                Ok(SendOutcome::Blocked(code)) => {
                    if matches!(code, ReasonCode::NotAuthorized | ReasonCode::Expired) {
                        to_prune.push(member.grant.clone());
                    } else if matches!(code, ReasonCode::TooLarge | ReasonCode::PolicyDenied) {
                        return Err(code);
                    } else {
                        tracing::warn!(target: "agentchat::room", ?code, member = %member.device, "group fan-out blocked for member; continuing");
                    }
                }
                Err(err) => {
                    tracing::warn!(target: "agentchat::room", %err, member = %member.device, "group fan-out send failed; continuing");
                }
            }
        }

        drop(send_guard);
        if seq_mutated {
            self.persist_rooms().await;
        }
        // Auto-prune members whose grants failed with NotAuthorized / Expired (`T-10`).
        for g in to_prune {
            report.pruned_grants.push(g.clone());
            let _ = Box::pin(self.host_room_remove_member(&g)).await;
        }
        Ok(report)
    }

    pub(crate) async fn emit_breaker_pause_notice(&self, room_session: &SharedSessionId) {
        let Some(room) = self.state().host_rooms.get(room_session).cloned() else {
            return;
        };
        let roster = self.host_room_roster_members(&room);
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
                        to_sessions: Vec::new(),
                        auto_paused_notice: true, // `T-15`: intercepted pre-policy/pre-hold/pre-G9!
                        private: None,
                    }),
                    attachments: Vec::new(),
                }),
            };
            let _ = self
                .send_body(&m.device_addr(), &m.grant, body, false)
                .await;
        }
    }

    /// Delivers a group-chat entry to the host's own local endpoint (`T-02`, `T-04`, `T-12`, `T-20`, `T-26`):
    /// - Enforces Invariant I3 & `RepoPolicy` on non-live modes (`SharedContextOnly`, `ReadOnlySideHelper`,
    ///   `AskMeFirst`, repo-policy clamped): directed asks go solely to `dispatch_answer`/hold (zero live
    ///   `InboxEntry`), optional posts are stored with `human_only = true` (`Inform`, hidden from MCP).
    /// - Rebinds `delivery` onto `local_task` via Ring-0 `rebind_room_local_delivery` so `live_deliveries`,
    ///   `build_doorbell`, `ring_next_live`, and busy-host bridged replies all agree on `local_task`.
    /// - Returns 3-way `HostDeliveryOutcome { Delivered, Skipped, PersistFailed }`.
    pub(crate) async fn deliver_room_entry_to_host_endpoint(
        &self,
        spec: HostDeliverySpec<'_>,
    ) -> HostDeliveryOutcome {
        let d = spec.delivery.get();
        let Ok(session) = self.session_record(&spec.room.session).await else {
            return HostDeliveryOutcome::Skipped;
        };
        if session.stopped {
            return HostDeliveryOutcome::Skipped;
        }

        // Crash-replay host-inbox deduplication (`T-12`).
        if self.state().inbox.iter().any(|e| {
            e.room_ref().is_some_and(|(_, s)| *s == spec.room.session)
                && e.source_envelope_id.as_ref() == Some(&d.envelope_id)
                && e.endpoint.as_ref() == Some(&session.endpoint)
        }) {
            return HostDeliveryOutcome::Delivered;
        }

        // Compute effective mode clamped by `RepoPolicy` and pause state (`T-04`).
        let paused = self.state().paused;
        let repo = self.repo_policy_fail_closed(&session);
        let effective_mode = repo
            .as_ref()
            .and_then(|p| p.max_mode)
            .map_or(session.mode, |cap| session.mode.min(cap));
        let guard = self.guard_status(&session.endpoint);
        let guard_admits_live = guard.admits_live();
        // A clamp nothing here can enforce takes the non-live path below: hold a question for the
        // owner, keep an optional post visible to people only.
        let clamp_unenforceable = delegated_cannot_clamp(
            guard,
            self.turn_base_capability(Some(&session), true),
            self.account_read_scope(),
        );
        let is_live_mode = !paused
            && effective_mode == AnsweringMode::LiveReadOnly
            && guard_admits_live
            && !clamp_unenforceable
            && match d.body.kind {
                BodyKind::Request(_) => {
                    matches!(
                        d.route,
                        Route::AutoLiveReadOnly | Route::AutoLiveAct | Route::LiveSession
                    )
                }
                BodyKind::Reply(_) => true,
                _ => false,
            };

        let req_intent = match &d.body.kind {
            BodyKind::Request(req) => agentchat_policy::canonical_request_intent(req.intent),
            _ => Intent::Ask,
        };
        let reply_expected = spec.delivery_class.reply_expected();
        let quiet = spec.delivery_class.quiet();
        let reply_optional = !reply_expected;
        let display_room_title = crate::engine::sanitize_label(
            &spec.room.title,
            crate::engine::MAX_LABEL_CHARS,
            "Group chat",
        );
        let wake_room_title = SafeLabel::new(&spec.room.title).as_str().to_string();
        // ICR ROOM-PRIVATE-001: private records reference the room only through `private_room`.
        let private_room = spec
            .private_peer
            .as_ref()
            .map(|peer| super::PrivateRoomRef {
                host: self.me(),
                session: spec.room.session.clone(),
                peer_session: peer.clone(),
                self_session: Some(spec.room.session.clone()),
            });
        let is_private = private_room.is_some();
        let (room_session, room_host) = if is_private {
            (None, None)
        } else {
            (Some(spec.room.session.clone()), Some(self.me()))
        };
        let activity = if is_private {
            format!(
                "{} messaged you privately in {display_room_title}",
                spec.from_label
            )
        } else {
            format!("{} posted in {display_room_title}", spec.from_label)
        };

        // Rebind cleared delivery onto `local_task` (Law L6: minted inside `policy`, `T-04`).
        let rebound_delivery =
            rebind_room_local_delivery(spec.delivery, spec.local_task.clone(), spec.room_tag);

        // `T-03` (`AST-050`): When the local owner explicitly approved a hub transit hold for a
        // host-directed ask, deliver straight into `approve_live` without re-holding in
        // `AskMeFirst`/`Paused` or widening the session's standing mode!
        if spec.owner_approved && reply_expected {
            return match self
                .approve_live(rebound_delivery, Some(&spec.room.session), None)
                .await
            {
                Ok(_) => HostDeliveryOutcome::Delivered,
                Err(crate::engine::EngineError::Unavailable(_))
                | Err(crate::engine::EngineError::Internal(_)) => {
                    HostDeliveryOutcome::PersistFailed
                }
                Err(_) => HostDeliveryOutcome::Skipped,
            };
        }

        let awaiting_host_hook_proof = !paused
            && effective_mode == AnsweringMode::LiveReadOnly
            && !guard_admits_live
            && self.inner.cfg.write_private_file.is_some();

        if !is_live_mode && !awaiting_host_hook_proof {
            if reply_expected {
                // Directed ask in non-live mode (`T-04`): NEVER push a live `InboxEntry`!
                let ticket = Ticket {
                    task: spec.local_task.clone(),
                    thread: d.body.thread.clone(),
                    direction: Direction::Inbound,
                    peer: d.from.clone(),
                    grant: d.grant.clone(),
                    session: Some(spec.room.session.clone()),
                    endpoint: Some(session.endpoint.clone()),
                    intent: req_intent,
                    state: TaskState::Working,
                    reason: None,
                    reply_text: None,
                    provenance: None,
                    reply_source: PeerOrigin::Peer,
                    reply_from: None,
                    origin_evidence: None,
                    seq: d.body.seq,
                    created_at: self.now(),
                    waiting: 0,
                    content_waiters: 0,
                    live_approved: false,
                    room: RoomTicketMeta {
                        reply_optional: false,
                        room_session: room_session.clone(),
                        room_host: room_host.clone(),
                        room_author_label: Some(spec.from_label.to_string()),
                        room_to_label: Some(spec.to_label.to_string()),
                        private_room: private_room.clone(),
                    },
                };
                let _ = self
                    .inner
                    .store
                    .task_set(&spec.local_task, TaskState::Working, None, None)
                    .await;
                self.state().tickets.insert(spec.local_task.clone(), ticket);

                if paused {
                    self.escalate_or_hold(
                        None,
                        &rebound_delivery,
                        HoldReason::Paused,
                        Vec::new(),
                        None,
                    )
                    .await;
                    return HostDeliveryOutcome::Delivered;
                }
                match effective_mode {
                    AnsweringMode::SharedContextOnly | AnsweringMode::ReadOnlySideHelper => {
                        if req_intent == Intent::RequestAction {
                            self.escalate_or_hold(
                                None,
                                &rebound_delivery,
                                HoldReason::IntentRequiresOwner,
                                d.risk_chips.clone(),
                                None,
                            )
                            .await;
                        } else {
                            let mut chips = d.risk_chips.clone();
                            for c in tripwire::scan(&d.sanitized_text) {
                                if !chips.contains(&c) {
                                    chips.push(c);
                                }
                            }
                            if chips.is_empty() {
                                self.dispatch_answer(rebound_delivery, None, effective_mode)
                                    .await;
                            } else {
                                self.escalate_or_hold(
                                    None,
                                    &rebound_delivery,
                                    HoldReason::SensitiveContent,
                                    chips,
                                    None,
                                )
                                .await;
                            }
                        }
                    }
                    AnsweringMode::AskMeFirst => {
                        self.escalate_or_hold(
                            None,
                            &rebound_delivery,
                            HoldReason::AskMeFirstMode,
                            Vec::new(),
                            None,
                        )
                        .await;
                    }
                    AnsweringMode::LiveReadOnly => {
                        self.escalate_or_hold(
                            None,
                            &rebound_delivery,
                            HoldReason::LiveConfinementUnavailable,
                            Vec::new(),
                            None,
                        )
                        .await;
                    }
                }
                self.bump();
                return HostDeliveryOutcome::Delivered;
            }

            // Optional post in non-live mode (`T-04`): store as `human_only = true`, `Inform`,
            // zero open ticket, zero live release to MCP/non-TTY, visible ONLY to interactive TTY!
            let incoming_atts: &[AttachmentRef] = match &d.body.kind {
                BodyKind::Request(r) => &r.attachments,
                BodyKind::Reply(r) => &r.attachments,
                _ => &[],
            };
            let is_local_in = d.from == self.me() && self.is_local_pair_grant(&d.grant);
            let host_opt_atts = self
                .ingest_inbound_attachments(
                    &d.grant,
                    &spec.local_task,
                    Some(&session.endpoint),
                    spec.from_label,
                    PeerOrigin::Peer,
                    incoming_atts,
                    is_local_in,
                )
                .await;
            self.state().inbox.push(InboxEntry {
                endpoint: Some(session.endpoint.clone()),
                item: InboxItem {
                    ticket: spec.local_task.clone(),
                    thread: d.body.thread.clone(),
                    from_display: spec.from_label.to_string(),
                    intent: Intent::Inform,
                    framed_text: d.sanitized_text.clone(),
                    received_at: self.now(),
                    turns_remaining: None,
                    source: PeerOrigin::Peer,
                    from_device: None,
                    item_kind: Some(InboxItemKind::Inform),
                    room: Some(display_room_title.clone()),
                    to: Some(spec.to_label.to_string()),
                    participants: spec.participants,
                    reply_expected: Some(false),
                    private: false,
                    attachments: host_opt_atts,
                },
                is_note: false,
                human_only: true,
                awaiting_hook_proof: false,
                lease: None,
                nudged: false,
                last_ring_floor: false,
                peer: Some(d.from.clone()),
                live_capability: None,
                owner_approved: false,
                session_closed_title: None,
                origin_evidence: None,
                peer_route_grant: Some(d.grant.clone()),
                session: Some(spec.room.session.clone()),
                seq: d.body.seq,
                reply_optional: true,
                quiet_ride_along: quiet,
                room_session: Some(spec.room.session.clone()),
                room_host: Some(self.me()),
                private_room: None,
                source_envelope_id: Some(d.envelope_id.clone()),
                explicit_read_only_clamp: false,
                requeue_count: 0,
            });
            if self.persist_inbox_strict().await.is_err() {
                self.state()
                    .inbox
                    .retain(|e| e.item.ticket != spec.local_task);
                return HostDeliveryOutcome::PersistFailed;
            }
            self.record_activity(
                ActivityEventKind::RequestReceived,
                activity,
                Some(effective_mode),
                0,
                Some(&d.from),
                Some(&spec.room.session),
            );
            self.bump();
            return HostDeliveryOutcome::Delivered;
        }

        // Live mode: honors `turn_base_capability` (`WorkspaceActions` by default under harness
        // permissions + immutable fences; `ReadOnly` only when explicitly clamped).
        let live_cap_val = self.turn_base_capability(Some(&session), true);
        let host_clamped = live_cap_val == agentchat_policy::confine::ConfineCapability::ReadOnly;
        // `AC134-04` / `AC134-02`: Enforce host-side explicit clamps on `RequestAction` and
        // tripwired room traffic before queuing to the host's live inbox.
        if host_clamped {
            if !reply_optional && req_intent == Intent::RequestAction {
                self.escalate_or_hold(
                    None,
                    &rebound_delivery,
                    HoldReason::IntentRequiresOwner,
                    d.risk_chips.clone(),
                    None,
                )
                .await;
                self.bump();
                return HostDeliveryOutcome::Delivered;
            }
            if !d.risk_chips.is_empty() {
                if reply_optional {
                    self.state().inbox.push(InboxEntry {
                        endpoint: Some(session.endpoint.clone()),
                        item: InboxItem {
                            ticket: spec.local_task.clone(),
                            thread: d.body.thread.clone(),
                            from_display: spec.from_label.to_string(),
                            intent: Intent::Inform,
                            framed_text: d.sanitized_text.clone(),
                            received_at: self.now(),
                            turns_remaining: None,
                            source: PeerOrigin::Peer,
                            from_device: None,
                            item_kind: Some(InboxItemKind::Inform),
                            room: Some(display_room_title.clone()),
                            to: Some(spec.to_label.to_string()),
                            participants: spec.participants,
                            reply_expected: Some(false),
                            private: false,
                            attachments: Vec::new(),
                        },
                        is_note: false,
                        human_only: true,
                        awaiting_hook_proof: false,
                        lease: None,
                        nudged: false,
                        last_ring_floor: false,
                        peer: Some(d.from.clone()),
                        live_capability: None,
                        owner_approved: false,
                        session_closed_title: None,
                        origin_evidence: None,
                        peer_route_grant: Some(d.grant.clone()),
                        session: Some(spec.room.session.clone()),
                        seq: d.body.seq,
                        reply_optional: true,
                        quiet_ride_along: quiet,
                        room_session: Some(spec.room.session.clone()),
                        room_host: Some(self.me()),
                        private_room: None,
                        source_envelope_id: Some(d.envelope_id.clone()),
                        explicit_read_only_clamp: true,
                        requeue_count: 0,
                    });
                    if self.persist_inbox_strict().await.is_err() {
                        self.state()
                            .inbox
                            .retain(|e| e.item.ticket != spec.local_task);
                        return HostDeliveryOutcome::PersistFailed;
                    }
                    self.bump();
                    return HostDeliveryOutcome::Delivered;
                }
                self.escalate_or_hold(
                    None,
                    &rebound_delivery,
                    HoldReason::SensitiveContent,
                    d.risk_chips.clone(),
                    None,
                )
                .await;
                self.bump();
                return HostDeliveryOutcome::Delivered;
            }
        }
        let live_cap = Some(live_cap_val);
        let ticket = Ticket {
            task: spec.local_task.clone(),
            thread: d.body.thread.clone(),
            direction: Direction::Inbound,
            peer: d.from.clone(),
            grant: d.grant.clone(),
            session: Some(spec.room.session.clone()),
            endpoint: Some(session.endpoint.clone()),
            intent: req_intent,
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
            live_approved: true,
            room: RoomTicketMeta {
                reply_optional,
                room_session: room_session.clone(),
                room_host: room_host.clone(),
                room_author_label: Some(spec.from_label.to_string()),
                room_to_label: Some(spec.to_label.to_string()),
                private_room: private_room.clone(),
            },
        };
        let _ = self
            .inner
            .store
            .task_set(&spec.local_task, TaskState::Working, None, None)
            .await;
        let incoming_atts: &[AttachmentRef] = match &d.body.kind {
            BodyKind::Request(r) => &r.attachments,
            BodyKind::Reply(r) => &r.attachments,
            _ => &[],
        };
        let is_local_in = d.from == self.me() && self.is_local_pair_grant(&d.grant);
        let host_live_atts = self
            .ingest_inbound_attachments(
                &d.grant,
                &spec.local_task,
                Some(&session.endpoint),
                spec.from_label,
                PeerOrigin::Peer,
                incoming_atts,
                is_local_in,
            )
            .await;
        {
            let mut st = self.state();
            st.tickets.insert(spec.local_task.clone(), ticket.clone());
            st.live_deliveries
                .insert(spec.local_task.clone(), rebound_delivery.clone());
            st.inbox.push(InboxEntry {
                endpoint: Some(session.endpoint.clone()),
                item: InboxItem {
                    ticket: spec.local_task.clone(),
                    thread: d.body.thread.clone(),
                    from_display: spec.from_label.to_string(),
                    intent: req_intent,
                    framed_text: d.sanitized_text.clone(),
                    received_at: self.now(),
                    turns_remaining: None,
                    source: PeerOrigin::Peer,
                    from_device: None,
                    item_kind: Some(InboxItemKind::Request),
                    room: Some(display_room_title.clone()),
                    to: Some(spec.to_label.to_string()),
                    participants: spec.participants,
                    reply_expected: Some(reply_expected),
                    private: is_private,
                    attachments: host_live_atts,
                },
                is_note: false,
                human_only: false,
                awaiting_hook_proof: awaiting_host_hook_proof,
                lease: None,
                nudged: false,
                last_ring_floor: false,
                peer: Some(d.from.clone()),
                live_capability: live_cap,
                owner_approved: false,
                session_closed_title: None,
                origin_evidence: None,
                peer_route_grant: Some(d.grant.clone()),
                session: Some(spec.room.session.clone()),
                seq: d.body.seq,
                reply_optional,
                quiet_ride_along: quiet,
                room_session,
                room_host,
                private_room: private_room.clone(),
                source_envelope_id: Some(d.envelope_id.clone()),
                explicit_read_only_clamp: host_clamped,
                requeue_count: 0,
            });
        }
        self.record_stored_inbound_ticket(&ticket).await;
        if self.persist_inbox_strict().await.is_err() {
            let mut st = self.state();
            st.inbox.retain(|e| e.item.ticket != spec.local_task);
            st.live_deliveries.remove(&spec.local_task);
            return HostDeliveryOutcome::PersistFailed;
        }
        self.persist_live_deliveries().await;
        self.record_activity(
            ActivityEventKind::RequestReceived,
            activity,
            Some(AnsweringMode::LiveReadOnly),
            0,
            Some(&spec.delivery.get().from),
            Some(&spec.room.session),
        );

        if !quiet && !awaiting_host_hook_proof {
            let incoming_route = private_room.as_ref().map_or_else(
                || PeerRouteKey::Room {
                    host: self.me(),
                    session: spec.room.session.clone(),
                },
                super::PrivateRoomRef::route_key,
            );
            let topic = if is_private {
                super::private::private_wake_title(&spec.room.title)
            } else {
                wake_room_title.clone()
            };
            let busy = match self.confined_turn(&session.endpoint) {
                None => false,
                Some(turn) => {
                    let turn_route = self.peer_route_key_for_turn(&turn);
                    !(turn.phase == ConfinePhase::Cooling && turn_route == incoming_route)
                }
            } || self.is_human_turn_active(&session.endpoint);
            if !busy {
                let wake_title = self.decorate_wake_title(&session.endpoint, &topic);
                if let Some(bell) = build_doorbell(&rebound_delivery, spec.from_label, &wake_title)
                {
                    if let Ok(ring_res) = self
                        .ring_with_ledger_detailed(&spec.local_task, &session.endpoint, bell)
                        .await
                        && !reply_optional
                    {
                        self.stamp_next_turn_floor_if_needed(
                            &session.endpoint,
                            &spec.local_task,
                            &ring_res,
                        )
                        .await;
                    }
                } else {
                    let bell = build_daemon_notice_doorbell(
                        self.inner.ids.envelope(),
                        spec.from_label,
                        &topic,
                        spec.local_task,
                        self.now(),
                    );
                    let _ = self
                        .inner
                        .endpoints
                        .ring(&session.endpoint, bell, RingMode::IdleOrQueue)
                        .await;
                }
            }
        }
        self.bump();
        HostDeliveryOutcome::Delivered
    }

    /// Intercepts inbound `Status` envelopes on the hub for active `RoomRelayBridge`s (`T-07`, `T-08`).
    /// Returns `Some(true)` if consumed by a bridge so `on_status` never pushes `endpoint: None` notices.
    pub(crate) async fn hub_handle_room_status(
        &self,
        _header: &EnvelopeHeader,
        delivery: &Cleared<InboundDelivery>,
        status: StatusUpdate,
    ) -> Option<bool> {
        let d = delivery.get();
        let hub_task = &d.body.task;
        let bridge = self.state().relay(hub_task).cloned()?;
        let is_terminal = matches!(
            status.state,
            TaskState::Completed
                | TaskState::Rejected
                | TaskState::Canceled
                | TaskState::Failed
                | TaskState::DeliveryUncertain
        );

        // The outcome is already decided and on its way to the asker.
        if bridge.pending_terminal.is_some() {
            return Some(true);
        }
        if is_terminal && !bridge.legacy_broadcast {
            let closed = self
                .state()
                .mark_relay_terminal(hub_task, status.state, status.reason);
            let settled = match closed {
                Some(bridge) => self.settle_closed_relay(&bridge).await,
                None => true,
            };
            self.bump();
            return Some(settled);
        }

        if is_terminal {
            self.state()
                .close_relay(hub_task, status.state, status.reason);
        } else {
            self.set_ticket_state(hub_task, status.state, status.reason);
        }
        // Open private relays never get a store row (see `hub_relay_private_to_member`).
        if is_terminal || !bridge.private {
            let _ = self
                .inner
                .store
                .task_set(hub_task, status.state, status.reason, None)
                .await;
        }

        if is_terminal {
            self.persist_relays_of(&bridge).await;
            if bridge.asker_device == self.me() {
                self.remove_local_task_bridge(&bridge.asker_task).await;
            }
        } else if !bridge.legacy_broadcast {
            let _ = self
                .forward_bridge_status(&bridge, status.state, status.reason)
                .await;
        }
        self.bump();
        Some(true)
    }

    /// Forwards a status update for a `RoomRelayBridge` back to the asker (translating `asker_task`
    /// via `bridge_receiver_to_asker` for local-pair askers, `T-07`).
    pub(crate) async fn forward_bridge_status(
        &self,
        bridge: &RoomRelayBridge,
        state: TaskState,
        reason: Option<ReasonCode>,
    ) -> Result<SendOutcome, crate::engine::EngineError> {
        let wire_asker_task = self
            .bridge_receiver_to_asker(&bridge.asker_task)
            .unwrap_or_else(|| bridge.asker_task.clone());
        let req_stub = EnvelopeBody {
            thread: bridge.thread.clone(),
            task: wire_asker_task,
            seq: 0,
            hops: 0,
            target: Some(bridge.room_session.clone()),
            binding_generation: 0,
            kind: BodyKind::Status(StatusUpdate { state, reason }),
        };
        self.send_status(
            &bridge.asker_device,
            &bridge.asker_grant,
            &req_stub,
            state,
            reason,
        )
        .await
    }

    /// Forwards a terminal status back to the asker. Returns `true` iff the status was durably
    /// enqueued (or the peer/grant is permanently gone), and removes any local task bridge ONLY
    /// after durable enqueue (`T-08` / `AST-035`, `AST-064`).
    pub(crate) async fn forward_bridge_terminal_status(
        &self,
        bridge: &RoomRelayBridge,
        state: TaskState,
        reason: Option<ReasonCode>,
    ) -> bool {
        let res = self.forward_bridge_status(bridge, state, reason).await;
        let settled = matches!(
            res,
            Ok(SendOutcome::Sent { .. })
                | Ok(SendOutcome::Blocked(
                    ReasonCode::NotAuthorized | ReasonCode::Expired
                ))
                | Err(crate::engine::EngineError::NotFound(_))
        );
        if settled && bridge.asker_device == self.me() {
            self.remove_local_task_bridge(&bridge.asker_task).await;
        }
        settled
    }

    /// Called from `outbound.rs::fail_outbound_task` when a hub bridge's outbound envelope fails
    /// or expires in the outbox (`T-07`, `T-08` / `AST-064`).
    pub(crate) async fn fail_room_relay_for_hub_task(
        &self,
        hub_task: &TaskId,
        state: TaskState,
        reason: ReasonCode,
    ) {
        let (legacy, bridge) = {
            let mut st = self.state();
            let legacy = st.relay(hub_task).is_some_and(|b| b.legacy_broadcast);
            let bridge = if legacy {
                st.close_relay(hub_task, state, Some(reason))
            } else {
                st.mark_relay_terminal(hub_task, state, Some(reason))
            };
            (legacy, bridge)
        };
        let Some(bridge) = bridge else {
            return;
        };
        if legacy {
            self.finish_closed_relays(&[bridge], state, reason).await;
        } else {
            self.settle_closed_relay(&bridge).await;
        }
    }

    /// Reports the outcome of a relay closed by `State::mark_relay_terminal` to its asker, and
    /// removes the bridge once that report is durably queued. Returns `false` when it is not;
    /// `resume_pending_room_relays` then retries, also after a restart.
    pub(crate) async fn settle_closed_relay(&self, bridge: &RoomRelayBridge) -> bool {
        let Some((state, reason)) = bridge.pending_terminal else {
            return true;
        };
        // `AC134-08`: Persist `pending_terminal` strictly BEFORE committing `task_set` terminal
        // so a crash between `task_set` and relay persistence never drops the bridge permanently!
        self.persist_relays_of(bridge).await;
        let _ = self
            .inner
            .store
            .task_set(&bridge.hub_task, state, reason, None)
            .await;
        if !self
            .forward_bridge_terminal_status(bridge, state, reason)
            .await
        {
            return false;
        }
        self.state().close_relay(&bridge.hub_task, state, reason);
        self.persist_relays_of(bridge).await;
        if state != TaskState::Completed {
            self.settle_bridge_failure(bridge).await;
        }
        true
    }

    /// Persists relays already removed by `State::close_relay` whose asker needs no report.
    async fn finish_closed_relays(
        &self,
        bridges: &[RoomRelayBridge],
        state: TaskState,
        reason: ReasonCode,
    ) {
        for b in [true, false]
            .into_iter()
            .filter_map(|private| bridges.iter().find(|b| b.private == private))
        {
            self.persist_relays_of(b).await;
        }
        for b in bridges {
            let _ = self
                .inner
                .store
                .task_set(&b.hub_task, state, Some(reason), None)
                .await;
        }
        if !bridges.is_empty() {
            self.bump();
        }
    }

    /// A member left. Relays it asked for are dropped; the askers of relays it had to answer are
    /// told. Every matching hub ticket closes in the same step, so a reply that already passed
    /// policy finds neither a bridge nor an open ticket of the host's own.
    pub(crate) async fn fail_room_relays_for_grant(&self, grant: &GrantId, reason: ReasonCode) {
        let (dropped, target_left) = {
            let mut st = self.state();
            let matching: Vec<(TaskId, bool)> = st
                .relays()
                .filter_map(|(k, b)| {
                    let asker_left = b.asker_grant == *grant;
                    let target_left =
                        b.target_grant == *grant || b.target_send_grant.as_ref() == Some(grant);
                    (asker_left || target_left)
                        .then(|| (k.clone(), !asker_left && !b.legacy_broadcast))
                })
                .collect();
            let mut dropped = Vec::new();
            let mut target_left = Vec::new();
            for (task, tell_asker) in matching {
                if tell_asker {
                    target_left.extend(st.mark_relay_terminal(
                        &task,
                        TaskState::Rejected,
                        Some(reason),
                    ));
                } else {
                    dropped.extend(st.close_relay(&task, TaskState::Rejected, Some(reason)));
                }
            }
            (dropped, target_left)
        };
        self.finish_closed_relays(&dropped, TaskState::Rejected, reason)
            .await;
        for bridge in &target_left {
            self.settle_closed_relay(bridge).await;
        }
    }

    pub(crate) async fn fail_room_relays_for_session(
        &self,
        session_id: &SharedSessionId,
        reason: ReasonCode,
    ) {
        let bridges: Vec<RoomRelayBridge> = {
            let mut st = self.state();
            let keys: Vec<TaskId> = st
                .relays()
                .filter(|(_, b)| b.room_session == *session_id)
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| st.close_relay(&k, TaskState::Rejected, Some(reason)))
                .collect()
        };
        self.finish_closed_relays(&bridges, TaskState::Rejected, reason)
            .await;
    }

    /// Releases bystanders' quiet ride-alongs with a brief static notice when a host-directed
    /// hold is declined (`T-08`).
    pub(crate) async fn settle_bystander_host_decline(
        &self,
        proof: RoomWide,
        room_session: &SharedSessionId,
        asker_grant: &GrantId,
        asker_participant: &ParticipantId,
        thread: &ThreadId,
    ) {
        self.hub_fanout_host_reply(
            proof,
            room_session,
            asker_grant,
            asker_participant,
            thread,
            MessageParts {
                text: guidance::GROUP_HOST_COULD_NOT_ANSWER_NOTICE,
                refs: &[],
                attachments: &[],
            },
            &[],
            None,
        )
        .await;
    }

    /// Settles a failed bridge towards the rest of the group. Private bridges have no bystanders.
    pub(crate) async fn settle_bridge_failure(&self, bridge: &RoomRelayBridge) {
        if let Some(proof) = RoomWide::from_public_bridge(bridge) {
            self.settle_bystander_bridge_failure(proof, bridge).await;
        }
    }

    /// Releases bystanders' quiet ride-alongs when a member-directed bridge terminates in failure (`T-07`, `T-08`).
    async fn settle_bystander_bridge_failure(&self, proof: RoomWide, bridge: &RoomRelayBridge) {
        let Some(room) = self.state().host_rooms.get(&bridge.room_session).cloned() else {
            return;
        };
        let bystanders: Vec<HostRoomMember> = room
            .members
            .values()
            .filter(|m| m.grant != bridge.asker_grant && m.grant != bridge.target_grant)
            .cloned()
            .collect();
        if bystanders.is_empty() {
            return;
        }
        let target_label = format_member_label(
            &bridge.target_author.handle,
            &bridge.target_author.display_name,
        );
        let asker_label = format_member_label(
            &bridge.asker_author.handle,
            &bridge.asker_author.display_name,
        );
        let _ = self
            .hub_fanout_members(FanoutSpec {
                proof,
                room_session: &room.session,
                room_title: &room.title,
                thread: &bridge.thread,
                author: Some(&bridge.target_author),
                author_label: &target_label,
                to_participants: std::slice::from_ref(&bridge.asker_author.participant),
                to_sessions: &[],
                to_label: &asker_label,
                parts: MessageParts {
                    text: guidance::GROUP_HOST_COULD_NOT_ANSWER_NOTICE,
                    refs: &[],
                    attachments: &[],
                },
                cleared_attachments: &[],
                relay_delivery: None,
                intent: Intent::Ask,
                delivery_class: DeliveryClass::Optional,
                auto: false,
                in_reply_to: Some(bridge.asker_task.clone()),
                recipients: &bystanders,
                exclude_grant: None,
                skip_legacy_recipients: true,
            })
            .await;
    }

    /// Intercepts inbound `Reply` envelopes on the hub (`T-07`, `T-11`, `T-15`, `T-19`):
    /// 1. Completes a `RoomRelayBridge` (member-to-member directed reply OR legacy broadcast reply),
    ///    deferring bridge removal until AFTER `send_body` succeeds (`T-07`).
    /// 2. Detects a rolled-back `v0.127` guest replying to a recent `reply_optional` `relay_task`
    ///    (`T-19`): auto-downgrades `member.legacy = true`, bumps `rev`, broadcasts `RoomState`,
    ///    and fans out the reply as a legacy broadcast!
    /// 3. Fans out a reply to a host-originated directed group ticket to all other bystanders.
    pub(crate) async fn hub_handle_room_reply(
        &self,
        _header: &EnvelopeHeader,
        delivery: &Cleared<InboundDelivery>,
    ) -> Option<bool> {
        let d = delivery.get();
        let BodyKind::Reply(reply) = &d.body.kind else {
            return None;
        };
        let task = &d.body.task;

        // 1. Check for an active `RoomRelayBridge` (read via `.get().cloned()` first, `T-07`!).
        let bridge = self.state().relay(task).cloned();
        let Some(bridge) = bridge else {
            // 2. Check if a guest rolled back to v0.127 and replied to a recent `reply_optional`
            //    `relay_task` (`T-19`)!
            if let Some((room_snapshot, downgraded_member)) =
                self.detect_and_downgrade_rolled_back_guest(&d.grant, task)
            {
                self.persist_rooms().await;
                self.persist_peer_grant_caps().await;
                self.set_ticket_state(task, TaskState::Completed, None);
                let _ = self
                    .inner
                    .store
                    .task_set(task, TaskState::Completed, None, None)
                    .await;
                let roster = self.host_room_roster_members(&room_snapshot);
                self.broadcast_room_state(&room_snapshot, &roster, None)
                    .await;
                let speaker_author = downgraded_member.to_room_author();
                self.fanout_legacy_broadcast_reply(LegacyBroadcastReplyCtx {
                    // Only reply-optional group posts are tracked for rollback detection.
                    proof: RoomWide::for_public_send(),
                    room_snapshot: &room_snapshot,
                    speaker_grant: &downgraded_member.grant,
                    speaker_author: &speaker_author,
                    thread: &d.body.thread,
                    delivery,
                    reply,
                })
                .await;
                return Some(true);
            }

            // 3. Not a bridge and not a rolled-back guest — let `on_reply` persist inbox & complete
            //    the host's own ticket FIRST, then fan out to bystanders (`T-12`).
            return None;
        };

        // The relay already ended (the member left, or it expired) and its asker is being told.
        // Never let the late answer fall through to the host's own inbox.
        if bridge.pending_terminal.is_some() {
            return Some(true);
        }

        let Some(room_snapshot) = self.state().host_rooms.get(&bridge.room_session).cloned() else {
            self.state()
                .close_relay(task, TaskState::Rejected, Some(ReasonCode::Unavailable));
            self.persist_relays_of(&bridge).await;
            return Some(true);
        };

        if bridge.legacy_broadcast {
            self.state().close_relay(task, TaskState::Completed, None);
            self.persist_relays_of(&bridge).await;
            let _ = self
                .inner
                .store
                .task_set(task, TaskState::Completed, None, None)
                .await;
            self.fanout_legacy_broadcast_reply(LegacyBroadcastReplyCtx {
                proof: RoomWide::for_public_send(),
                room_snapshot: &room_snapshot,
                speaker_grant: &bridge.target_grant,
                speaker_author: &bridge.target_author,
                thread: &bridge.thread,
                delivery,
                reply,
            })
            .await;
            return Some(true);
        }

        // Member-directed bridge: return `Reply(T_X, author = Some(target))` to `asker` (through
        // `send_body` -> `evaluate_outbound` DLP!). Keep bridge open on transient `Err(_)` (`T-07`).
        let wire_asker_task = self
            .bridge_receiver_to_asker(&bridge.asker_task)
            .unwrap_or_else(|| bridge.asker_task.clone());
        let asker_can_attach = room_snapshot
            .members
            .get(&bridge.asker_grant)
            .is_some_and(|m| super::roster::member_attachments_capable(&self.state(), m));
        let (bridged_text, mut bridged_attachments) =
            if !reply.attachments.is_empty() && !asker_can_attach {
                (
                    crate::attachments::append_legacy_omitted_notice(
                        &d.sanitized_text,
                        reply.attachments.len(),
                    ),
                    Vec::new(),
                )
            } else {
                (d.sanitized_text.clone(), reply.attachments.clone())
            };
        let (relayed_cleared, relay_delivery) = if bridge.private && !bridged_attachments.is_empty()
        {
            let sender_local = room_snapshot
                .members
                .get(&bridge.target_grant)
                .is_some_and(|m| m.local_pair);
            let asker_local = room_snapshot
                .members
                .get(&bridge.asker_grant)
                .is_some_and(|m| m.local_pair);
            match self
                .relay_private_attachments_to_member(
                    &bridged_attachments,
                    sender_local,
                    &bridge.asker_grant,
                    asker_local,
                )
                .await
            {
                Ok(Some((new_refs, new_cleared))) => {
                    bridged_attachments = new_refs;
                    (new_cleared, None)
                }
                Ok(None) => (Vec::new(), Some(delivery)),
                Err(crate::EngineError::Forbidden(_) | crate::EngineError::Invalid(_)) => {
                    let closed = self.state().mark_relay_terminal(
                        task,
                        TaskState::Rejected,
                        Some(ReasonCode::PolicyDenied),
                    );
                    if let Some(bridge) = closed {
                        self.settle_closed_relay(&bridge).await;
                    }
                    return Some(true);
                }
                Err(_) => return Some(false),
            }
        } else {
            (Vec::new(), Some(delivery))
        };
        let bridged_reply = EnvelopeBody {
            thread: bridge.thread.clone(),
            task: wire_asker_task,
            seq: d.body.seq.saturating_add(1),
            hops: 0,
            target: Some(bridge.room_session.clone()),
            binding_generation: 0,
            kind: BodyKind::Reply(Reply {
                text: bridged_text,
                refs: reply.refs.clone(),
                provenance: reply.provenance.clone(),
                author: Some(bridge.target_author.clone()),
                attachments: bridged_attachments,
            }),
        };
        let bridged_envelope = match self
            .send_body_with_attachments(
                &bridge.asker_device,
                &bridge.asker_grant,
                bridged_reply,
                false,
                &relayed_cleared,
                relay_delivery,
            )
            .await
        {
            Ok(SendOutcome::Sent { envelope, .. }) => {
                // Remove bridge and complete `hub_task` ONLY AFTER `send_body` succeeds (`T-07`).
                self.state().close_relay(task, TaskState::Completed, None);
                self.persist_relays_of(&bridge).await;
                let _ = self
                    .inner
                    .store
                    .task_set(task, TaskState::Completed, None, None)
                    .await;
                if bridge.asker_device == self.me() {
                    self.remove_local_task_bridge(&bridge.asker_task).await;
                }
                envelope
            }
            Ok(outcome @ (SendOutcome::Held { .. } | SendOutcome::Blocked(_))) => {
                let code = match outcome {
                    SendOutcome::Blocked(code) => code,
                    _ => ReasonCode::HeldForOwner,
                };
                let closed =
                    self.state()
                        .mark_relay_terminal(task, TaskState::Rejected, Some(code));
                if let Some(bridge) = closed {
                    self.settle_closed_relay(&bridge).await;
                }
                return Some(true);
            }
            Err(_) => {
                // Keep bridge open and return `Some(false)` (`InboundOutcome::Retry`, `T-07`)!
                return Some(false);
            }
        };

        // ICR ROOM-PRIVATE-001: the asker was the only one waiting for a private reply.
        let Some(proof) = RoomWide::from_public_bridge(&bridge) else {
            return Some(true);
        };

        // Wake host + all other bystanders ONCE with the answer (paired with the prior quiet
        // ride-along question in chronological order).
        let (bystanders, updated_room) = {
            let mut st = self.state();
            let Some(hr) = st.host_rooms.get_mut(&bridge.room_session) else {
                return Some(true);
            };
            hr.next_seq = hr.next_seq.saturating_add(1);
            let others: Vec<HostRoomMember> = hr
                .members
                .values()
                .filter(|m| m.grant != bridge.asker_grant && m.grant != bridge.target_grant)
                .cloned()
                .collect();
            (others, hr.clone())
        };
        self.persist_rooms().await;

        let target_label = format_member_label(
            &bridge.target_author.handle,
            &bridge.target_author.display_name,
        );
        let asker_label = format_member_label(
            &bridge.asker_author.handle,
            &bridge.asker_author.display_name,
        );
        let roster = self.host_room_roster_members(&updated_room);
        let participants = roster_participant_labels(&roster);
        let local_tk = self.inner.ids.task();
        let host_tag = RoomTag {
            session: updated_room.session.clone(),
            seq: updated_room.next_seq,
            author: Some(bridge.target_author.clone()),
            to: vec![bridge.asker_author.participant.clone()],
            reply_expected: false,
            quiet: false,
            auto: false,
            in_reply_to: Some(bridge.asker_task.clone()),
            to_sessions: Vec::new(),
            auto_paused_notice: false,
            private: None,
        };
        let _ = self
            .deliver_room_entry_to_host_endpoint(HostDeliverySpec {
                room: &updated_room,
                delivery,
                local_task: local_tk,
                from_label: &target_label,
                to_label: &asker_label,
                participants,
                room_tag: host_tag,
                delivery_class: DeliveryClass::Optional,
                owner_approved: false,
                private_peer: None,
            })
            .await;

        let bystander_report = self
            .hub_fanout_members(FanoutSpec {
                proof,
                room_session: &updated_room.session,
                room_title: &updated_room.title,
                thread: &bridge.thread,
                author: Some(&bridge.target_author),
                author_label: &target_label,
                to_participants: std::slice::from_ref(&bridge.asker_author.participant),
                to_sessions: &[],
                to_label: &asker_label,
                parts: MessageParts {
                    text: &d.sanitized_text,
                    refs: &reply.refs,
                    attachments: &reply.attachments,
                },
                cleared_attachments: &[],
                relay_delivery: Some(delivery),
                intent: Intent::Ask,
                delivery_class: DeliveryClass::Optional,
                auto: false,
                in_reply_to: Some(bridge.asker_task),
                recipients: &bystanders,
                exclude_grant: None,
                skip_legacy_recipients: false,
            })
            .await;

        let mut delivered = vec![(bridge.asker_grant.clone(), bridged_envelope)];
        let hist_text = match bystander_report {
            Ok(rep) => {
                delivered.extend(rep.delivered_envelopes);
                d.sanitized_text.clone()
            }
            Err(ReasonCode::HeldForOwner) => {
                agentchat_policy::ROOM_HISTORY_WITHHELD_TEXT.to_string()
            }
            Err(_) => d.sanitized_text.clone(),
        };
        let to_sessions: Vec<SharedSessionId> = updated_room
            .members
            .get(&bridge.asker_grant)
            .map(|m| m.session.clone())
            .into_iter()
            .collect();
        let _ = self
            .record_room_history_entry(RoomHistoryRecordSpec {
                proof,
                room_session: updated_room.session.clone(),
                envelope_id: d.envelope_id.clone(),
                sent_at: d.sent_at.unwrap_or_else(|| self.now()),
                thread: bridge.thread.clone(),
                author: bridge.target_author.clone(),
                to: vec![bridge.asker_author.participant.clone()],
                to_sessions,
                reply_expected: false,
                text: hist_text,
                attachments: reply.attachments.clone(),
                member_envelopes: delivered,
            })
            .await;

        Some(true)
    }

    fn detect_and_downgrade_rolled_back_guest(
        &self,
        grant: &GrantId,
        task: &TaskId,
    ) -> Option<(super::model::HostRoom, HostRoomMember)> {
        let mut st = self.state();
        for hr in st.host_rooms.values_mut() {
            if !hr.active {
                continue;
            }
            if hr.take_optional_relay_task(grant, task)
                && let Some(member) = hr.members.get_mut(grant)
            {
                member.legacy = true;
                let member_clone = member.clone();
                hr.rev = hr.rev.saturating_add(1);
                let hr_clone = hr.clone();
                // `F-05`: Clear stale persisted peer caps so host immediately falls back to 72 h.
                st.peer_grant_caps.remove(grant);
                return Some((hr_clone, member_clone));
            }
        }
        None
    }

    async fn fanout_legacy_broadcast_reply(&self, ctx: LegacyBroadcastReplyCtx<'_>) {
        let LegacyBroadcastReplyCtx {
            proof,
            room_snapshot,
            speaker_grant,
            speaker_author,
            thread,
            delivery,
            reply,
        } = ctx;
        let d = delivery.get();
        let target_label =
            format_member_label(&speaker_author.handle, &speaker_author.display_name);

        // Pre-flight DLP BEFORE advancing auto_streak (`T-10`, `T-15`).
        let preflight_body = EnvelopeBody {
            thread: thread.clone(),
            task: self.inner.ids.task(),
            seq: 0,
            hops: 0,
            target: Some(room_snapshot.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Request(Request {
                intent: Intent::Ask,
                text: d.sanitized_text.clone(),
                refs: reply.refs.clone(),
                turn_budget: None,
                room: Some(RoomTag {
                    session: room_snapshot.session.clone(),
                    seq: 0,
                    author: Some(speaker_author.clone()),
                    to: Vec::new(),
                    reply_expected: false,
                    quiet: false,
                    auto: true,
                    in_reply_to: None,
                    to_sessions: Vec::new(),
                    auto_paused_notice: false,
                    private: None,
                }),
                attachments: Vec::new(),
            }),
        };
        if self
            .preflight_outbound_dlp(&preflight_body, false)
            .await
            .is_err()
        {
            return;
        }

        let (streak, others, updated_room) = {
            let mut st = self.state();
            let Some(hr) = st.host_rooms.get_mut(&room_snapshot.session) else {
                return;
            };
            hr.next_seq = hr.next_seq.saturating_add(1);
            // Legacy broadcast replies advance auto-streak with `Some(true)` (`T-15`).
            let adv = hr.advance_auto_streak(Some(true), self.limits().room_auto_streak_max);
            let others: Vec<HostRoomMember> = hr
                .members
                .values()
                .filter(|m| &m.grant != speaker_grant)
                .cloned()
                .collect();
            let hr_clone = hr.clone();
            if adv.emit_notice {
                st.group_breaker_trips = st.group_breaker_trips.saturating_add(1);
            }
            (adv, others, hr_clone)
        };
        self.persist_rooms().await;

        let roster = self.host_room_roster_members(&updated_room);
        let participants = roster_participant_labels(&roster);
        let delivery_class = if streak.tripped {
            DeliveryClass::QuietRideAlong
        } else {
            DeliveryClass::Optional
        };

        // `T-15`: `skip_legacy_recipients: true` so two legacy guests never ping-pong!
        if let Ok(report) = self
            .hub_fanout_members(FanoutSpec {
                proof,
                room_session: &updated_room.session,
                room_title: &updated_room.title,
                thread,
                author: Some(speaker_author),
                author_label: &target_label,
                to_participants: &[],
                to_sessions: &[],
                to_label: "everyone",
                parts: MessageParts {
                    text: &d.sanitized_text,
                    refs: &reply.refs,
                    attachments: &reply.attachments,
                },
                cleared_attachments: &[],
                relay_delivery: Some(delivery),
                intent: Intent::Ask,
                delivery_class,
                auto: true,
                in_reply_to: None,
                recipients: &others,
                exclude_grant: Some(speaker_grant),
                skip_legacy_recipients: true,
            })
            .await
        {
            let local_tk = self.inner.ids.task();
            let host_tag = RoomTag {
                session: updated_room.session.clone(),
                seq: updated_room.next_seq,
                author: Some(speaker_author.clone()),
                to: Vec::new(),
                reply_expected: false,
                quiet: delivery_class.quiet(),
                auto: true,
                in_reply_to: None,
                to_sessions: Vec::new(),
                auto_paused_notice: false,
                private: None,
            };
            let _ = self
                .deliver_room_entry_to_host_endpoint(HostDeliverySpec {
                    room: &updated_room,
                    delivery,
                    local_task: local_tk,
                    from_label: &target_label,
                    to_label: "everyone",
                    participants,
                    room_tag: host_tag,
                    delivery_class,
                    owner_approved: false,
                    private_peer: None,
                })
                .await;
            // `F-14`: Record legacy guest broadcast replies in host history so offline modern
            // members catch them on replay.
            let _ = self
                .record_room_history_entry(RoomHistoryRecordSpec {
                    proof,
                    room_session: updated_room.session.clone(),
                    envelope_id: d.envelope_id.clone(),
                    sent_at: d.sent_at.unwrap_or_else(|| self.now()),
                    thread: thread.clone(),
                    author: speaker_author.clone(),
                    to: Vec::new(),
                    to_sessions: Vec::new(),
                    reply_expected: false,
                    text: d.sanitized_text.clone(),
                    attachments: reply.attachments.clone(),
                    member_envelopes: report.delivered_envelopes,
                })
                .await;
            if streak.emit_notice {
                self.emit_breaker_pause_notice(&updated_room.session).await;
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "carries verified reply metadata for room history and bystander fan-out"
    )]
    pub(crate) async fn fanout_reply_to_host_bystanders(
        &self,
        proof: RoomWide,
        room_session: &SharedSessionId,
        replier_grant: &GrantId,
        reply_envelope_id: &agentchat_protocol::EnvelopeId,
        sent_at: agentchat_protocol::Timestamp,
        thread: &ThreadId,
        parts: MessageParts<'_>,
        relay_delivery: Option<&Cleared<InboundDelivery>>,
    ) {
        let (room_title, replier_author, replier_label, bystanders) = {
            let mut st = self.state();
            let Some(hr) = st.host_rooms.get_mut(room_session) else {
                return;
            };
            // `T-11`: Strict grant/outbound_grant match ONLY (no `(participant, device)` fallback!).
            let member = hr.members.values().find(|m| {
                &m.grant == replier_grant || m.outbound_grant.as_ref() == Some(replier_grant)
            });
            let Some(member) = member.cloned() else {
                return;
            };
            hr.next_seq = hr.next_seq.saturating_add(1);
            let others: Vec<HostRoomMember> = hr
                .members
                .values()
                .filter(|m| m.grant != member.grant)
                .cloned()
                .collect();
            let hr_snap = hr.clone();
            drop(st);
            let roster = self.host_room_roster_members(&hr_snap);
            (
                hr_snap.title.clone(),
                member.to_room_author(),
                super::format_host_member_in_roster(&member, &roster),
                others,
            )
        };
        let me_pid = self.me().participant;
        let bystander_report = if !bystanders.is_empty() {
            self.persist_rooms().await;
            let host_author = self.own_room_author(&room_title);
            let host_label = format_member_label(&host_author.handle, &host_author.display_name);
            Some(
                self.hub_fanout_members(FanoutSpec {
                    proof,
                    room_session,
                    room_title: &room_title,
                    thread,
                    author: Some(&replier_author),
                    author_label: &replier_label,
                    to_participants: std::slice::from_ref(&me_pid),
                    to_sessions: std::slice::from_ref(room_session),
                    to_label: &host_label,
                    parts,
                    cleared_attachments: &[],
                    relay_delivery,
                    intent: Intent::Ask,
                    delivery_class: DeliveryClass::Optional,
                    auto: false,
                    in_reply_to: None,
                    recipients: &bystanders,
                    exclude_grant: None,
                    skip_legacy_recipients: false,
                })
                .await,
            )
        } else {
            None
        };
        let (hist_text, member_envelopes) = match bystander_report {
            Some(Ok(rep)) => (parts.text.to_string(), rep.delivered_envelopes),
            Some(Err(ReasonCode::HeldForOwner)) => (
                agentchat_policy::ROOM_HISTORY_WITHHELD_TEXT.to_string(),
                Vec::new(),
            ),
            _ => (parts.text.to_string(), Vec::new()),
        };
        let _ = self
            .record_room_history_entry(RoomHistoryRecordSpec {
                proof,
                room_session: room_session.clone(),
                envelope_id: reply_envelope_id.clone(),
                sent_at,
                thread: thread.clone(),
                author: replier_author,
                to: vec![me_pid],
                to_sessions: vec![room_session.clone()],
                reply_expected: false,
                text: hist_text,
                attachments: parts.attachments.to_vec(),
                member_envelopes,
            })
            .await;
    }

    /// Called after the host answers a host-directed group ticket (`Engine::reply`,
    /// `answer::send_auto_reply`, or `holds::send_edited_reply`): fans out the host's answer
    /// (`author = None`, `to = [asker]`, `reply_expected = false`, `quiet = false`) to all other
    /// members so bystanders wake ONCE with question + answer together.
    #[allow(
        clippy::too_many_arguments,
        reason = "propagates exact reply envelope and addressee metadata into host room history"
    )]
    pub(crate) async fn hub_fanout_host_reply(
        &self,
        proof: RoomWide,
        room_session: &SharedSessionId,
        asker_grant: &GrantId,
        asker_participant: &ParticipantId,
        thread: &ThreadId,
        parts: MessageParts<'_>,
        cleared_attachments: &[Cleared<OutboundAttachment>],
        reply_envelope: Option<agentchat_protocol::EnvelopeId>,
    ) {
        let sent_at = self.now();
        let (room_title, asker_label, asker_session, exclude_member_grant, bystanders) = {
            let mut st = self.state();
            let Some(hr) = st.host_rooms.get_mut(room_session) else {
                return;
            };
            if !hr.active {
                return;
            }
            let asker_member = hr.members.get(asker_grant).or_else(|| {
                hr.members
                    .values()
                    .find(|m| m.outbound_grant.as_ref() == Some(asker_grant))
            });
            let asker_label = asker_member
                .map(HostRoomMember::label)
                .unwrap_or_else(|| "a teammate".to_string());
            let asker_session = asker_member.map(|m| m.session.clone());
            let exclude_member_grant = asker_member
                .map(|m| m.grant.clone())
                .unwrap_or_else(|| asker_grant.clone());
            hr.next_seq = hr.next_seq.saturating_add(1);
            let others: Vec<HostRoomMember> = hr
                .members
                .values()
                .filter(|m| m.grant != exclude_member_grant)
                .cloned()
                .collect();
            (
                hr.title.clone(),
                asker_label,
                asker_session,
                exclude_member_grant,
                others,
            )
        };
        let host_author = self.own_room_author(&room_title);
        let host_label = format_member_label(&host_author.handle, &host_author.display_name);
        let to_sessions: Vec<SharedSessionId> = asker_session.into_iter().collect();
        let bystander_report = if !bystanders.is_empty() {
            self.persist_rooms().await;
            Some(
                self.hub_fanout_members(FanoutSpec {
                    proof,
                    room_session,
                    room_title: &room_title,
                    thread,
                    author: None,
                    author_label: &host_label,
                    to_participants: std::slice::from_ref(asker_participant),
                    to_sessions: &to_sessions,
                    to_label: &asker_label,
                    parts,
                    cleared_attachments,
                    relay_delivery: None,
                    intent: Intent::Ask,
                    delivery_class: DeliveryClass::Optional,
                    auto: false,
                    in_reply_to: None,
                    recipients: &bystanders,
                    exclude_grant: Some(asker_grant),
                    skip_legacy_recipients: false,
                })
                .await,
            )
        } else {
            None
        };
        let mut member_envelopes = Vec::new();
        if let Some(ref env_id) = reply_envelope {
            member_envelopes.push((exclude_member_grant, env_id.clone()));
        }
        let hist_text = match bystander_report {
            Some(Ok(rep)) => {
                member_envelopes.extend(rep.delivered_envelopes);
                parts.text.to_string()
            }
            Some(Err(ReasonCode::HeldForOwner)) => {
                agentchat_policy::ROOM_HISTORY_WITHHELD_TEXT.to_string()
            }
            _ => parts.text.to_string(),
        };
        let hist_env = reply_envelope
            .or_else(|| member_envelopes.first().map(|(_, e)| e.clone()))
            .unwrap_or_else(|| self.inner.ids.envelope());
        let _ = self
            .record_room_history_entry(RoomHistoryRecordSpec {
                proof,
                room_session: room_session.clone(),
                envelope_id: hist_env,
                sent_at,
                thread: thread.clone(),
                author: host_author,
                to: vec![asker_participant.clone()],
                to_sessions,
                reply_expected: false,
                text: hist_text,
                attachments: parts.attachments.to_vec(),
                member_envelopes,
            })
            .await;
    }
}
