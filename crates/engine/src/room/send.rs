//! Outbound group-chat send paths (`ask_group`, `ask_as_host_room`, `ask_as_guest_room`,
//! `reply_optional_group`, `finalize_host_reply_fanout`, and shared helpers `maybe_bridge_local_room_task`
//! / `settle_outbound_send_outcome`) (`T-02`, `T-06`, `T-08`, `T-10`, `T-11`, `T-12`, `T-15`, `T-16`,
//! `T-17`, `T-19`, `T-20`, `T-26`).

use agentchat_ipc_contract::{
    AskParams, AskResult, AttachmentInput, AttachmentSendState, ClientKind, DeliveryId,
    ReplyResult, SentAttachmentSummary,
};
use agentchat_policy::attach::OutboundAttachment;
use agentchat_policy::{Cleared, PeerOrigin, guidance};
use agentchat_ports::EndpointId;
use agentchat_protocol::{
    AttachmentRef, BodyKind, ContentRef, DeviceAddr, EnvelopeBody, EnvelopeId, GrantId, Intent,
    ParticipantId, ReasonCode, Request, RoomTag, SharedSessionId, TaskId, TaskState, ThreadId,
};
use agentchat_server_contract::ActivityEventKind;

use super::audience::RoomWide;
use super::history::RoomHistoryRecordSpec;

use super::model::{
    AskResultExt, DeliveryClass, FanoutSpec, HostRoomMember, MessageParts, PostedAskOutcome,
    ResolvedRoomTarget, RoomTargetMember, RoomTicketMeta,
};
use super::roster::member_attachments_capable;
use super::{format_legacy_group_prefix, format_member_label};
use crate::ask::preambles_for_reply;
use crate::attachments::jobs::{PendingUploadJob, PendingUploadTarget, UploadRunOutcome};
use crate::engine::{Caller, ConnId, Direction, Engine, EngineError, StoredOutboundTicket, Ticket};
use crate::live::ConfinedTurn;
use crate::local::LocalTaskBridge;
use crate::origin::PeerRouteKey;
use crate::pipeline::outbound::SendOutcome;

/// Outcome of `Engine::settle_outbound_send_outcome` (`T-26`).
pub(crate) enum OutboundSendSettlement {
    Sent {
        envelope: EnvelopeId,
        delivered_live: bool,
        redactions: u32,
    },
    Rejected(ReasonCode),
}

struct TerminalBroadcastTicket<'a> {
    task: &'a TaskId,
    thread: &'a ThreadId,
    endpoint: Option<EndpointId>,
    room_session: &'a SharedSessionId,
    host: &'a DeviceAddr,
    state: TaskState,
    reason: Option<ReasonCode>,
    to_label: Option<String>,
}

impl Engine {
    /// Registers a `LocalTaskBridge` when `is_local` is true and returns the wire `TaskId` (`T-26`).
    pub(crate) async fn maybe_bridge_local_room_task(
        &self,
        is_local: bool,
        asker_task: &TaskId,
        send_grant: &GrantId,
        asker_is_host: bool,
    ) -> TaskId {
        if !is_local {
            return asker_task.clone();
        }
        let tk_in = self.inner.ids.task();
        if let Some(pair) = self.local_pair_by_grant(send_grant) {
            let (asker_ep, receiver_ep, reply_grant) = if asker_is_host {
                (pair.ep_a, pair.ep_b, pair.grant_b_to_a)
            } else {
                (pair.ep_b, pair.ep_a, pair.grant_a_to_b)
            };
            self.register_local_task_bridge(LocalTaskBridge {
                asker_task: asker_task.clone(),
                receiver_task: tk_in.clone(),
                asker_endpoint: asker_ep,
                receiver_endpoint: receiver_ep,
                request_grant: send_grant.clone(),
                reply_grant,
            })
            .await;
        }
        tk_in
    }

    /// Settles an outbound `send_body` result uniformly, cleaning up local bridges and persisted
    /// outbound ticket state on `Held` / `Blocked` / `Err` (`T-26`).
    pub(crate) async fn settle_outbound_send_outcome(
        &self,
        result: Result<SendOutcome, EngineError>,
        task: &TaskId,
        wire_task: &TaskId,
        is_local: bool,
    ) -> Result<OutboundSendSettlement, EngineError> {
        match result {
            Ok(SendOutcome::Sent {
                envelope,
                delivered_live,
                redactions,
            }) => Ok(OutboundSendSettlement::Sent {
                envelope,
                delivered_live,
                redactions,
            }),
            Ok(SendOutcome::Held { .. }) => {
                if is_local {
                    self.remove_local_task_bridge(wire_task).await;
                }
                self.state().outbound_tickets.remove(task);
                self.persist_outbound_tickets().await;
                self.set_ticket_state(task, TaskState::Rejected, Some(ReasonCode::HeldForOwner));
                let _ = self
                    .inner
                    .store
                    .task_set(
                        task,
                        TaskState::Rejected,
                        Some(ReasonCode::HeldForOwner),
                        None,
                    )
                    .await;
                Ok(OutboundSendSettlement::Rejected(ReasonCode::HeldForOwner))
            }
            Ok(SendOutcome::Blocked(code)) => {
                if is_local {
                    self.remove_local_task_bridge(wire_task).await;
                }
                self.state().outbound_tickets.remove(task);
                self.persist_outbound_tickets().await;
                self.set_ticket_state(task, TaskState::Rejected, Some(code));
                let _ = self
                    .inner
                    .store
                    .task_set(task, TaskState::Rejected, Some(code), None)
                    .await;
                Ok(OutboundSendSettlement::Rejected(code))
            }
            Err(e) => {
                if is_local {
                    self.remove_local_task_bridge(wire_task).await;
                }
                self.state().outbound_tickets.remove(task);
                self.persist_outbound_tickets().await;
                self.set_ticket_state(task, TaskState::Failed, None);
                let _ = self
                    .inner
                    .store
                    .task_set(task, TaskState::Failed, None, None)
                    .await;
                Err(e)
            }
        }
    }

    /// Executes `Engine::ask` when `params.peer` resolved to an active group chat.
    pub(crate) async fn ask_group(
        &self,
        caller: &Caller,
        conn: Option<ConnId>,
        params: AskParams,
        resolved: ResolvedRoomTarget,
        confined: Option<&ConfinedTurn>,
        legacy_inform_coerced: bool,
    ) -> Result<(AskResult, Option<DeliveryId>), EngineError> {
        // Refuse `Handoff` (and `RequestAction` from modern `CAP_MESSAGE_V1` shims) in group chats
        // (`T-19`), while allowing pre-unification legacy shims lacking `CAP_MESSAGE_V1` to send
        // `RequestAction` onto the wire so each recipient's policy evaluates it (`AC134-12`).
        let effective_intent = agentchat_policy::canonical_request_intent(params.intent);
        let legacy_action_allowed = effective_intent == Intent::RequestAction
            && !caller.has_capability(agentchat_ipc_contract::CAP_MESSAGE_V1)
            && !caller.has_capability(agentchat_ipc_contract::CAP_ROOM_V1);
        if effective_intent != Intent::Ask && !legacy_action_allowed {
            return Err(EngineError::Invalid(
                "group chats only support normal messages (`ask`), not action or handoff intents"
                    .to_string(),
            ));
        }
        let auto = confined.is_some();
        let room = resolved.room().clone();

        if room.is_host {
            return Box::pin(self.ask_as_host_room(
                caller,
                conn,
                params,
                resolved,
                effective_intent,
                auto,
                legacy_inform_coerced,
            ))
            .await;
        }
        Box::pin(self.ask_as_guest_room(
            caller,
            conn,
            params,
            resolved,
            effective_intent,
            auto,
            legacy_inform_coerced,
        ))
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "group-chat ask parameters threaded from ask_inner"
    )]
    async fn ask_as_host_room(
        &self,
        caller: &Caller,
        conn: Option<ConnId>,
        params: AskParams,
        resolved: ResolvedRoomTarget,
        effective_intent: Intent,
        auto: bool,
        legacy_inform_coerced: bool,
    ) -> Result<(AskResult, Option<DeliveryId>), EngineError> {
        let room_session = resolved.room().session.clone();
        let room_title = resolved.room().title.clone();
        let me = self.me();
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
        let _ = self.record_room_thread(&thread, &me, &room_session);

        let host_author = self.own_room_author(&room_title);
        let host_label = format_member_label(&host_author.handle, &host_author.display_name);

        let is_broadcast = matches!(resolved, ResolvedRoomTarget::Broadcast { .. });
        match resolved {
            ResolvedRoomTarget::Broadcast { targets, .. }
            | ResolvedRoomTarget::Subset { targets, .. } => {
                // Prune any stale/revoked members before fan-out (`T-10`).
                self.prune_stale_rooms_and_members().await;
                let members: Vec<HostRoomMember> = {
                    let st = self.state();
                    let hr = st.host_rooms.get(&room_session).ok_or_else(|| {
                        EngineError::NotFound("group chat no longer active".to_string())
                    })?;
                    hr.members.values().cloned().collect()
                };

                let task = self.inner.ids.task();
                let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                let has_active_interest = match caller.endpoint.as_ref() {
                    Some(ep) => self.has_active_interest(ep).await,
                    None => false,
                };

                // Empty room guard (`T-17`): return clear static guidance and Rejected(Unavailable).
                if members.is_empty() {
                    self.record_terminal_broadcast_ticket(TerminalBroadcastTicket {
                        task: &task,
                        thread: &thread,
                        endpoint: caller.endpoint.clone(),
                        room_session: &room_session,
                        host: &me,
                        state: TaskState::Rejected,
                        reason: Some(ReasonCode::Unavailable),
                        to_label: None,
                    })
                    .await;
                    return Ok((
                        AskResult::rejected(
                            task,
                            thread,
                            ReasonCode::Unavailable,
                            wake,
                            has_active_interest,
                            Some(room_title),
                            Some(guidance::GROUP_EMPTY_ROOM_GUIDANCE.to_string()),
                        ),
                        None,
                    ));
                }

                let to_participants: Vec<ParticipantId> = if is_broadcast {
                    Vec::new()
                } else {
                    targets.iter().map(|t| t.participant.clone()).collect()
                };
                let to_sessions: Vec<SharedSessionId> = if is_broadcast {
                    Vec::new()
                } else {
                    targets
                        .iter()
                        .filter_map(|t| t.member_session.clone())
                        .collect()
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

                // Phase 1 (`T-10`): pre-flight canonical DLP BEFORE mutating next_seq / auto_streak!
                let canonical_body = EnvelopeBody {
                    thread: thread.clone(),
                    task: task.clone(),
                    seq: 0,
                    hops: 0,
                    target: Some(room_session.clone()),
                    binding_generation: 0,
                    kind: BodyKind::Request(Request {
                        intent: effective_intent,
                        text: params.text.clone(),
                        refs: params.refs.clone(),
                        turn_budget: None,
                        room: Some(RoomTag {
                            session: room_session.clone(),
                            seq: 0,
                            author: None,
                            to: to_participants.clone(),
                            reply_expected: false,
                            quiet: false,
                            auto,
                            in_reply_to: None,
                            to_sessions: to_sessions.clone(),
                            auto_paused_notice: false,
                            private: None,
                        }),
                        attachments: Vec::new(),
                    }),
                };
                if let Err(code) = self.preflight_outbound_dlp(&canonical_body, false).await {
                    self.record_terminal_broadcast_ticket(TerminalBroadcastTicket {
                        task: &task,
                        thread: &thread,
                        endpoint: caller.endpoint.clone(),
                        room_session: &room_session,
                        host: &me,
                        state: TaskState::Rejected,
                        reason: Some(code),
                        to_label: Some(to_label.clone()),
                    })
                    .await;
                    return Ok((
                        AskResult::rejected(
                            task,
                            thread,
                            code,
                            wake,
                            has_active_interest,
                            Some(room_title),
                            None,
                        ),
                        None,
                    ));
                }

                // Attachment capability check, scope check, and preparation BEFORE advancing seq.
                let mut host_omitted_for: Vec<String> = Vec::new();
                let mut capable_remote_grants: Vec<GrantId> = Vec::new();
                let prepared_attachments = if params.attachments.is_empty() {
                    None
                } else {
                    let (scope, repo_policy, session_record) =
                        self.require_attach_scope(caller, None, true).await?;
                    let hr_snap = self
                        .state()
                        .host_rooms
                        .get(&room_session)
                        .cloned()
                        .ok_or_else(|| {
                            EngineError::NotFound("group chat no longer active".to_string())
                        })?;
                    let roster = self.host_room_roster_members(&hr_snap);
                    let (capable_count, omitted_labels, remote_grants) = {
                        let st = self.state();
                        let mut capable_count = 0usize;
                        let mut omitted = Vec::new();
                        let mut remotes = Vec::new();
                        for m in &members {
                            if member_attachments_capable(&st, m) {
                                capable_count += 1;
                                if !m.local_pair {
                                    remotes.push(m.grant.clone());
                                }
                            } else {
                                omitted.push(super::format_host_member_in_roster(m, &roster));
                            }
                        }
                        (capable_count, omitted, remotes)
                    };
                    if capable_count == 0
                        || (!is_broadcast && targets.iter().all(|t| !t.attachments_capable))
                    {
                        return Err(EngineError::Invalid(
                            "no recipients in this group chat support file attachments yet -- ask them to run `agentchat update`".to_string(),
                        ));
                    }
                    host_omitted_for = omitted_labels;
                    capable_remote_grants = remote_grants;
                    let all_local_loopback = capable_remote_grants.is_empty();
                    let blob_info = self.check_blob_store_available(all_local_loopback).await?;
                    Some(
                        self.prepare_outbound_attachments(
                            caller,
                            &params.attachments,
                            scope,
                            repo_policy.as_ref(),
                            session_record.as_ref(),
                            blob_info.as_ref(),
                            all_local_loopback,
                        )
                        .await?,
                    )
                };

                let streak = {
                    let mut st = self.state();
                    let advance = {
                        let hr = st.host_rooms.get_mut(&room_session).ok_or_else(|| {
                            EngineError::NotFound("group chat no longer active".to_string())
                        })?;
                        hr.next_seq = hr.next_seq.saturating_add(1);
                        hr.advance_auto_streak(Some(auto), self.limits().room_auto_streak_max)
                    };
                    if advance.emit_notice {
                        st.group_breaker_trips = st.group_breaker_trips.saturating_add(1);
                    }
                    advance
                };
                self.persist_rooms().await;

                if !capable_remote_grants.is_empty()
                    && let Some(prepared) = prepared_attachments
                {
                    self.record_terminal_broadcast_ticket(TerminalBroadcastTicket {
                        task: &task,
                        thread: &thread,
                        endpoint: caller.endpoint.clone(),
                        room_session: &room_session,
                        host: &me,
                        state: TaskState::Submitted,
                        reason: None,
                        to_label: Some(to_label.clone()),
                    })
                    .await;
                    if !host_omitted_for.is_empty() {
                        self.state()
                            .ticket_attachments_omitted_for
                            .insert(task.clone(), host_omitted_for.clone());
                    }
                    let job = PendingUploadJob {
                        task: task.clone(),
                        grant: capable_remote_grants[0].clone(),
                        recipient_grants: capable_remote_grants,
                        delete_on_ack: true,
                        created_at: self.now(),
                        endpoint: caller.endpoint.clone(),
                        blobs: prepared.pending_blobs,
                        target: PendingUploadTarget::HostGroupFanout {
                            room_session: room_session.clone(),
                            room_title: room_title.clone(),
                            thread: thread.clone(),
                            to_participants: to_participants.clone(),
                            to_sessions: to_sessions.clone(),
                            to_label: to_label.clone(),
                            text: params.text.clone(),
                            refs: params.refs.clone(),
                            intent: effective_intent,
                            auto,
                            quiet: streak.tripped,
                            in_reply_to: None,
                        },
                        omitted_for: host_omitted_for.clone(),
                        cancelled: false,
                    };
                    let participants = {
                        let hr = self.state().host_rooms.get(&room_session).cloned();
                        hr.as_ref()
                            .map(|r| {
                                super::roster_participant_labels(&self.host_room_roster_members(r))
                            })
                            .unwrap_or_default()
                    };
                    match Box::pin(self.submit_upload_job(job, prepared.cleared)).await? {
                        UploadRunOutcome::UploadingInBackground { summaries } => {
                            return Ok((
                                AskResult::posted(PostedAskOutcome {
                                    ticket: task,
                                    thread,
                                    state: TaskState::Submitted,
                                    wake,
                                    has_active_interest,
                                    guidance: Some(guidance::GROUP_POSTED_GUIDANCE.to_string()),
                                    posted_to: Vec::new(),
                                    room_title: Some(room_title),
                                    to: Some(to_label),
                                    participants,
                                    sent_attachments: summaries,
                                    attachments_omitted_for: host_omitted_for,
                                }),
                                None,
                            ));
                        }
                        UploadRunOutcome::Sent { outcome, summaries } => match outcome {
                            SendOutcome::Sent { .. } => {
                                if streak.emit_notice {
                                    self.emit_breaker_pause_notice(&room_session).await;
                                }
                                self.record_activity(
                                    ActivityEventKind::RequestSent,
                                    format!("Posted to group chat {room_title}"),
                                    None,
                                    0,
                                    None,
                                    Some(&room_session),
                                );
                                let guidance_str = if legacy_inform_coerced {
                                    Some(guidance::INTENT_RETIRED_NOTICE.to_string())
                                } else if params.turn_budget.is_some() {
                                    Some(guidance::GROUP_TURN_BUDGET_DIRECTED_ONLY.to_string())
                                } else {
                                    Some(guidance::GROUP_POSTED_GUIDANCE.to_string())
                                };
                                let posted_to: Vec<String> = {
                                    let hr = self.state().host_rooms.get(&room_session).cloned();
                                    hr.as_ref()
                                        .map(|r| {
                                            let roster = self.host_room_roster_members(r);
                                            members
                                                .iter()
                                                .map(|m| {
                                                    super::format_host_member_in_roster(m, &roster)
                                                })
                                                .collect()
                                        })
                                        .unwrap_or_default()
                                };
                                return Ok((
                                    AskResult::posted(PostedAskOutcome {
                                        ticket: task,
                                        thread,
                                        state: TaskState::Completed,
                                        wake,
                                        has_active_interest,
                                        guidance: guidance_str,
                                        posted_to,
                                        room_title: Some(room_title),
                                        to: Some(to_label),
                                        participants,
                                        sent_attachments: summaries,
                                        attachments_omitted_for: host_omitted_for,
                                    }),
                                    None,
                                ));
                            }
                            SendOutcome::Held { .. } => {
                                self.record_terminal_broadcast_ticket(TerminalBroadcastTicket {
                                    task: &task,
                                    thread: &thread,
                                    endpoint: caller.endpoint.clone(),
                                    room_session: &room_session,
                                    host: &me,
                                    state: TaskState::Rejected,
                                    reason: Some(ReasonCode::HeldForOwner),
                                    to_label: Some(to_label.clone()),
                                })
                                .await;
                                return Ok((
                                    AskResult::rejected(
                                        task,
                                        thread,
                                        ReasonCode::HeldForOwner,
                                        wake,
                                        has_active_interest,
                                        Some(room_title),
                                        None,
                                    ),
                                    None,
                                ));
                            }
                            SendOutcome::Blocked(code) => {
                                self.record_terminal_broadcast_ticket(TerminalBroadcastTicket {
                                    task: &task,
                                    thread: &thread,
                                    endpoint: caller.endpoint.clone(),
                                    room_session: &room_session,
                                    host: &me,
                                    state: TaskState::Rejected,
                                    reason: Some(code),
                                    to_label: Some(to_label.clone()),
                                })
                                .await;
                                return Ok((
                                    AskResult::rejected(
                                        task,
                                        thread,
                                        code,
                                        wake,
                                        has_active_interest,
                                        Some(room_title),
                                        None,
                                    ),
                                    None,
                                ));
                            }
                        },
                    }
                }

                let (att_refs, cleared_atts, loopback_blobs) = match prepared_attachments {
                    Some(p) => (p.refs, p.cleared, Some(p.pending_blobs)),
                    None => (Vec::new(), Vec::new(), None),
                };

                let delivery_class = if streak.tripped {
                    DeliveryClass::QuietRideAlong
                } else {
                    DeliveryClass::Optional
                };
                let post_sent_at = self.now();
                let fanout_res = self
                    .hub_fanout_members(FanoutSpec {
                        proof: RoomWide::for_public_send(),
                        room_session: &room_session,
                        room_title: &room_title,
                        thread: &thread,
                        author: None,
                        author_label: &host_label,
                        to_participants: &to_participants,
                        to_sessions: &to_sessions,
                        to_label: &to_label,
                        parts: MessageParts {
                            text: &params.text,
                            refs: &params.refs,
                            attachments: &att_refs,
                        },
                        cleared_attachments: &cleared_atts,
                        relay_delivery: None,
                        intent: effective_intent,
                        delivery_class,
                        auto,
                        in_reply_to: None,
                        recipients: &members,
                        exclude_grant: None,
                        skip_legacy_recipients: false,
                    })
                    .await;

                let report = match fanout_res {
                    Ok(report) => report,
                    Err(code) => {
                        self.record_terminal_broadcast_ticket(TerminalBroadcastTicket {
                            task: &task,
                            thread: &thread,
                            endpoint: caller.endpoint.clone(),
                            room_session: &room_session,
                            host: &me,
                            state: TaskState::Rejected,
                            reason: Some(code),
                            to_label: Some(to_label.clone()),
                        })
                        .await;
                        return Ok((
                            AskResult::rejected(
                                task,
                                thread,
                                code,
                                wake,
                                has_active_interest,
                                Some(room_title),
                                None,
                            ),
                            None,
                        ));
                    }
                };

                // `T-23` (`AST-001`): Non-empty recipient fan-out delivering to ZERO destinations
                // MUST settle as `Rejected(Unavailable)` instead of falsely claiming `Completed`!
                if report.delivered_grants.is_empty() {
                    self.record_terminal_broadcast_ticket(TerminalBroadcastTicket {
                        task: &task,
                        thread: &thread,
                        endpoint: caller.endpoint.clone(),
                        room_session: &room_session,
                        host: &me,
                        state: TaskState::Rejected,
                        reason: Some(ReasonCode::Unavailable),
                        to_label: Some(to_label.clone()),
                    })
                    .await;
                    return Ok((
                        AskResult::rejected(
                            task,
                            thread,
                            ReasonCode::Unavailable,
                            wake,
                            has_active_interest,
                            Some(room_title),
                            None,
                        ),
                        None,
                    ));
                }

                let sent_attachments = if let Some(blobs) = loopback_blobs {
                    let primary_grant =
                        report.delivered_grants.first().cloned().unwrap_or_else(|| {
                            GrantId::from_timestamp_and_random(post_sent_at.as_millis(), [0; 10])
                        });
                    self.record_loopback_sent_attachments(
                        &task,
                        &primary_grant,
                        caller.endpoint.as_ref(),
                        &blobs,
                    )
                    .await;
                    blobs
                        .iter()
                        .map(|b| b.to_sent_summary(AttachmentSendState::Sent, None))
                        .collect()
                } else {
                    Vec::new()
                };
                if !report.attachments_omitted_for.is_empty() {
                    self.state()
                        .ticket_attachments_omitted_for
                        .insert(task.clone(), report.attachments_omitted_for.clone());
                }

                if streak.emit_notice {
                    self.emit_breaker_pause_notice(&room_session).await;
                }

                let hist_env = report
                    .delivered_envelopes
                    .first()
                    .map(|(_, e)| e.clone())
                    .unwrap_or_else(|| self.inner.ids.envelope());
                let _ = self
                    .record_room_history_entry(RoomHistoryRecordSpec {
                        proof: RoomWide::for_public_send(),
                        room_session: room_session.clone(),
                        envelope_id: hist_env,
                        sent_at: post_sent_at,
                        thread: thread.clone(),
                        author: self.own_room_author(&room_title),
                        to: to_participants.clone(),
                        to_sessions: to_sessions.clone(),
                        reply_expected: false,
                        text: params.text.clone(),
                        attachments: att_refs,
                        member_envelopes: report.delivered_envelopes,
                    })
                    .await;

                // Persist terminal Completed ticket so `mcp.status` resolves host broadcasts (`T-20`, `T-35` / `AST-005`).
                self.record_terminal_broadcast_ticket(TerminalBroadcastTicket {
                    task: &task,
                    thread: &thread,
                    endpoint: caller.endpoint.clone(),
                    room_session: &room_session,
                    host: &me,
                    state: TaskState::Completed,
                    reason: None,
                    to_label: Some(to_label.clone()),
                })
                .await;
                self.record_activity(
                    ActivityEventKind::RequestSent,
                    format!("Posted to group chat {room_title}"),
                    None,
                    0,
                    None,
                    Some(&room_session),
                );

                let guidance_str = if legacy_inform_coerced {
                    Some(guidance::INTENT_RETIRED_NOTICE.to_string())
                } else if params.turn_budget.is_some() {
                    // `T-20`: note that turn_budget applies only to directed 1-member messages.
                    Some(guidance::GROUP_TURN_BUDGET_DIRECTED_ONLY.to_string())
                } else {
                    Some(guidance::GROUP_POSTED_GUIDANCE.to_string())
                };
                let participants = {
                    let hr = self.state().host_rooms.get(&room_session).cloned();
                    hr.as_ref()
                        .map(|r| {
                            super::roster_participant_labels(&self.host_room_roster_members(r))
                        })
                        .unwrap_or_default()
                };
                Ok((
                    AskResult::posted(PostedAskOutcome {
                        ticket: task,
                        thread,
                        state: TaskState::Completed,
                        wake,
                        has_active_interest,
                        guidance: guidance_str,
                        posted_to: report.delivered_labels,
                        room_title: Some(room_title),
                        to: Some(to_label),
                        participants,
                        sent_attachments,
                        attachments_omitted_for: report.attachments_omitted_for,
                    }),
                    None,
                ))
            }
            ResolvedRoomTarget::Directed { target, .. } => {
                let target_grant = target.member_grant.clone().ok_or_else(|| {
                    EngineError::NotFound("group member grant missing".to_string())
                })?;
                let (target_member, bystanders, target_label) = {
                    let hr = self
                        .state()
                        .host_rooms
                        .get(&room_session)
                        .cloned()
                        .ok_or_else(|| {
                            EngineError::NotFound("group chat no longer active".to_string())
                        })?;
                    let target_member =
                        hr.members.get(&target_grant).cloned().ok_or_else(|| {
                            EngineError::NotFound(
                                "target member is no longer connected".to_string(),
                            )
                        })?;
                    let bystanders: Vec<HostRoomMember> = hr
                        .members
                        .values()
                        .filter(|m| m.grant != target_grant)
                        .cloned()
                        .collect();
                    let roster = self.host_room_roster_members(&hr);
                    let target_label = super::format_host_member_in_roster(&target_member, &roster);
                    (target_member, bystanders, target_label)
                };

                if target_member.legacy && target_member.participant == me.participant {
                    return Err(EngineError::Unavailable(
                        "legacy own device cannot receive group messages until updated".to_string(),
                    ));
                }

                let mut directed_omitted_for: Vec<String> = Vec::new();
                let mut directed_remote_grants: Vec<GrantId> = Vec::new();
                let prepared_attachments = if params.attachments.is_empty() {
                    None
                } else {
                    let (scope, repo_policy, session_record) =
                        self.require_attach_scope(caller, None, true).await?;
                    let hr_snap = self.state().host_rooms.get(&room_session).cloned();
                    let roster = hr_snap
                        .as_ref()
                        .map(|r| self.host_room_roster_members(r))
                        .unwrap_or_default();
                    {
                        let st = self.state();
                        if !member_attachments_capable(&st, &target_member) {
                            return Err(EngineError::Invalid(format!(
                                "{target_label} does not support file attachments yet -- ask them to run `agentchat update`"
                            )));
                        }
                        if !target_member.local_pair {
                            directed_remote_grants.push(target_member.grant.clone());
                        }
                        for b in &bystanders {
                            if member_attachments_capable(&st, b) {
                                if !b.local_pair {
                                    directed_remote_grants.push(b.grant.clone());
                                }
                            } else {
                                directed_omitted_for
                                    .push(super::format_host_member_in_roster(b, &roster));
                            }
                        }
                    }
                    let all_local_loopback = directed_remote_grants.is_empty();
                    let blob_info = self.check_blob_store_available(all_local_loopback).await?;
                    Some(
                        self.prepare_outbound_attachments(
                            caller,
                            &params.attachments,
                            scope,
                            repo_policy.as_ref(),
                            session_record.as_ref(),
                            blob_info.as_ref(),
                            all_local_loopback,
                        )
                        .await?,
                    )
                };

                // Apply `turn_budget` on directed group asks (`T-20`).
                let turn_budget = params
                    .turn_budget
                    .map(|b| self.clamp_turn_budget(b))
                    .or_else(|| self.thread_budget(&thread));
                let reserved_budget = self.try_reserve_thread_turn(&thread, turn_budget);
                let Some(inserted_budget) = reserved_budget else {
                    let task = self.inner.ids.task();
                    let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                    let has_active_interest = match caller.endpoint.as_ref() {
                        Some(ep) => self.has_active_interest(ep).await,
                        None => false,
                    };
                    let mut res = AskResult::rejected(
                        task,
                        thread,
                        ReasonCode::RateLimited,
                        wake,
                        has_active_interest,
                        Some(room_title),
                        None,
                    );
                    res.turns_remaining = Some(0);
                    return Ok((res, None));
                };

                let task = self.inner.ids.task();
                let is_local = target_member.local_pair;
                let send_grant = target_member.send_grant().clone();

                // Allocate per-recipient seq (`T-20`) & advance auto-streak (`T-15`) after preflight DLP.
                let preflight_body = EnvelopeBody {
                    thread: thread.clone(),
                    task: task.clone(),
                    seq: 0,
                    hops: 0,
                    target: Some(target_member.session.clone()),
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
                if let Err(code) = self.preflight_outbound_dlp(&preflight_body, false).await {
                    self.rollback_thread_turn(&thread, inserted_budget);
                    let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                    let has_active_interest = match caller.endpoint.as_ref() {
                        Some(ep) => self.has_active_interest(ep).await,
                        None => false,
                    };
                    return Ok((
                        AskResult::rejected(
                            task,
                            thread,
                            code,
                            wake,
                            has_active_interest,
                            Some(room_title),
                            None,
                        ),
                        None,
                    ));
                }

                // Serialize per-member seq allocation through durable `send_body` (`T-23` / `AST-003`).
                let room_lock = self.room_send_lock(&room_session);
                let mut send_guard = Some(room_lock.lock().await);

                let (target_seq, streak) = {
                    let mut st = self.state();
                    let (t_seq, advance) = {
                        let hr = st.host_rooms.get_mut(&room_session).ok_or_else(|| {
                            EngineError::NotFound("group chat no longer active".to_string())
                        })?;
                        hr.next_seq = hr.next_seq.saturating_add(1);
                        let t_seq = hr
                            .next_seq_by_member
                            .get(&target_member.grant)
                            .copied()
                            .unwrap_or(1);
                        let adv =
                            hr.advance_auto_streak(Some(auto), self.limits().room_auto_streak_max);
                        (t_seq, adv)
                    };
                    if advance.emit_notice {
                        st.group_breaker_trips = st.group_breaker_trips.saturating_add(1);
                    }
                    (t_seq, advance)
                };
                self.persist_rooms().await;

                let wire_task = self
                    .maybe_bridge_local_room_task(is_local, &task, &send_grant, true)
                    .await;

                let (req_text, req_room) = if target_member.legacy {
                    (
                        format_legacy_group_prefix(
                            &room_title,
                            &host_label,
                            &target_label,
                            &params.text,
                            self.limits().max_body_bytes as usize,
                        ),
                        None,
                    )
                } else {
                    (
                        params.text.clone(),
                        Some(RoomTag {
                            session: room_session.clone(),
                            seq: target_seq,
                            author: None,
                            to: vec![target_member.participant.clone()],
                            reply_expected: true,
                            quiet: false,
                            auto,
                            in_reply_to: None,
                            to_sessions: vec![target_member.session.clone()],
                            auto_paused_notice: false,
                            private: None,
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
                        turn_budget,
                        room: req_room,
                        attachments: Vec::new(),
                    }),
                };
                let target_device = if is_local {
                    me.clone()
                } else {
                    target_member.device_addr()
                };
                let now = self.now();
                let room_meta = RoomTicketMeta {
                    reply_optional: false,
                    room_session: Some(room_session.clone()),
                    room_host: Some(me.clone()),
                    room_author_label: Some(target_label.clone()),
                    room_to_label: Some(target_label.clone()),
                    private_room: None,
                };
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
                            room: room_meta.clone(),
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
                            reply_from: Some(target_label.clone()),
                            room: room_meta,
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

                if !directed_omitted_for.is_empty() {
                    self.state()
                        .ticket_attachments_omitted_for
                        .insert(task.clone(), directed_omitted_for.clone());
                }

                let mut sent_attachments: Vec<SentAttachmentSummary> = Vec::new();
                let mut job_handled_fanout = false;
                let send_res = if let Some(prepared) = prepared_attachments {
                    if directed_remote_grants.is_empty() {
                        let att_refs = prepared.refs;
                        let mut local_body = body;
                        if let BodyKind::Request(r) = &mut local_body.kind {
                            r.attachments = att_refs.clone();
                        }
                        let res = self
                            .send_body_with_attachments(
                                &target_device,
                                &send_grant,
                                local_body,
                                false,
                                &prepared.cleared,
                                None,
                            )
                            .await;
                        if matches!(res, Ok(SendOutcome::Sent { .. })) {
                            self.record_loopback_sent_attachments(
                                &task,
                                &send_grant,
                                caller.endpoint.as_ref(),
                                &prepared.pending_blobs,
                            )
                            .await;
                            sent_attachments = prepared
                                .pending_blobs
                                .iter()
                                .map(|b| b.to_sent_summary(AttachmentSendState::Sent, None))
                                .collect();
                        }
                        (res, att_refs, prepared.cleared)
                    } else {
                        // Release `room_send_lock` before `submit_upload_job`, because
                        // `finalize_upload_job` calls `hub_fanout_members` which acquires it.
                        send_guard.take();
                        job_handled_fanout = true;
                        let job = PendingUploadJob {
                            task: task.clone(),
                            grant: directed_remote_grants[0].clone(),
                            recipient_grants: directed_remote_grants,
                            delete_on_ack: true,
                            created_at: now,
                            endpoint: caller.endpoint.clone(),
                            blobs: prepared.pending_blobs,
                            target: PendingUploadTarget::HostGroupDirected {
                                room_session: room_session.clone(),
                                room_title: room_title.clone(),
                                target_grant: target_member.grant.clone(),
                                target_device: target_device.clone(),
                                send_grant: send_grant.clone(),
                                target_participant: target_member.participant.clone(),
                                target_session: target_member.session.clone(),
                                target_label: target_label.clone(),
                                body,
                                text: params.text.clone(),
                                refs: params.refs.clone(),
                                intent: effective_intent,
                                auto,
                            },
                            omitted_for: directed_omitted_for.clone(),
                            cancelled: false,
                        };
                        match Box::pin(self.submit_upload_job(job, prepared.cleared)).await {
                            Ok(UploadRunOutcome::Sent { outcome, summaries }) => {
                                sent_attachments = summaries;
                                (Ok(outcome), Vec::new(), Vec::new())
                            }
                            Ok(UploadRunOutcome::UploadingInBackground { summaries }) => {
                                let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                                let has_active_interest = match caller.endpoint.as_ref() {
                                    Some(ep) => self.has_active_interest(ep).await,
                                    None => false,
                                };
                                let participants = {
                                    let hr = self.state().host_rooms.get(&room_session).cloned();
                                    hr.as_ref()
                                        .map(|r| {
                                            super::roster_participant_labels(
                                                &self.host_room_roster_members(r),
                                            )
                                        })
                                        .unwrap_or_default()
                                };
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
                                        guidance: None,
                                        preamble_own: None,
                                        preamble_peer: None,
                                        posted_to: Vec::new(),
                                        room_title: Some(room_title),
                                        to: Some(target_label),
                                        participants,
                                        private: false,
                                        recipient_passive_wake: false,
                                        sent_attachments: summaries,
                                        reply_attachments: Vec::new(),
                                        attachments_omitted_for: directed_omitted_for,
                                    },
                                    None,
                                ));
                            }
                            Err(e) => (Err(e), Vec::new(), Vec::new()),
                        }
                    }
                } else {
                    (
                        self.send_body(&target_device, &send_grant, body, false)
                            .await,
                        Vec::new(),
                        Vec::new(),
                    )
                };
                let (send_res, directed_att_refs, directed_cleared_atts) = send_res;
                let delivered_live = matches!(
                    send_res,
                    Ok(SendOutcome::Sent {
                        delivered_live: true,
                        ..
                    })
                );
                if !job_handled_fanout && matches!(send_res, Ok(SendOutcome::Sent { .. })) {
                    let advanced = {
                        let mut st = self.state();
                        if let Some(hr) = st.host_rooms.get_mut(&room_session) {
                            let _ = hr.next_seq_for_member(&target_member.grant);
                            true
                        } else {
                            false
                        }
                    };
                    drop(send_guard);
                    if advanced {
                        self.persist_rooms().await;
                    }
                } else {
                    drop(send_guard);
                }
                match self
                    .settle_outbound_send_outcome(send_res, &task, &wire_task, is_local)
                    .await
                {
                    Ok(OutboundSendSettlement::Sent { envelope, .. }) => {
                        self.record_activity(
                            ActivityEventKind::RequestSent,
                            format!("Asked {target_label} in {room_title}"),
                            None,
                            0,
                            Some(&target_device),
                            Some(&room_session),
                        );
                        if !job_handled_fanout {
                            let ask_sent_at = self.now();
                            // Send quiet ride-along of host's question to all other non-legacy members.
                            let bystander_report = self
                                .hub_fanout_members(FanoutSpec {
                                    proof: RoomWide::for_public_send(),
                                    room_session: &room_session,
                                    room_title: &room_title,
                                    thread: &thread,
                                    author: None,
                                    author_label: &host_label,
                                    to_participants: std::slice::from_ref(
                                        &target_member.participant,
                                    ),
                                    to_sessions: std::slice::from_ref(&target_member.session),
                                    to_label: &target_label,
                                    parts: MessageParts {
                                        text: &params.text,
                                        refs: &params.refs,
                                        attachments: &directed_att_refs,
                                    },
                                    cleared_attachments: &directed_cleared_atts,
                                    relay_delivery: None,
                                    intent: effective_intent,
                                    delivery_class: DeliveryClass::QuietRideAlong,
                                    auto,
                                    in_reply_to: None,
                                    recipients: &bystanders,
                                    exclude_grant: None,
                                    skip_legacy_recipients: false,
                                })
                                .await;
                            let mut delivered =
                                vec![(target_member.grant.clone(), envelope.clone())];
                            let hist_text = match bystander_report {
                                Ok(rep) => {
                                    delivered.extend(rep.delivered_envelopes);
                                    params.text.clone()
                                }
                                Err(ReasonCode::HeldForOwner) => {
                                    agentchat_policy::ROOM_HISTORY_WITHHELD_TEXT.to_string()
                                }
                                Err(_) => params.text.clone(),
                            };
                            let _ = self
                                .record_room_history_entry(RoomHistoryRecordSpec {
                                    proof: RoomWide::for_public_send(),
                                    room_session: room_session.clone(),
                                    envelope_id: envelope,
                                    sent_at: ask_sent_at,
                                    thread: thread.clone(),
                                    author: self.own_room_author(&room_title),
                                    to: vec![target_member.participant.clone()],
                                    to_sessions: vec![target_member.session.clone()],
                                    reply_expected: true,
                                    text: hist_text,
                                    attachments: directed_att_refs,
                                    member_envelopes: delivered,
                                })
                                .await;
                        }
                        if streak.emit_notice {
                            self.emit_breaker_pause_notice(&room_session).await;
                        }
                    }
                    Ok(OutboundSendSettlement::Rejected(code)) => {
                        self.rollback_thread_turn(&thread, inserted_budget);
                        let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                        let has_active_interest = match caller.endpoint.as_ref() {
                            Some(ep) => self.has_active_interest(ep).await,
                            None => false,
                        };
                        return Ok((
                            AskResult::rejected(
                                task,
                                thread,
                                code,
                                wake,
                                has_active_interest,
                                Some(room_title),
                                None,
                            ),
                            None,
                        ));
                    }
                    Err(e) => {
                        self.rollback_thread_turn(&thread, inserted_budget);
                        return Err(e);
                    }
                }

                let target_route = PeerRouteKey::Room {
                    host: me,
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
                let recipient_passive_wake = self.recipient_passive_wake_now(&ticket).await;
                let (resolved_room, to, participants) = self.room_meta_for_ticket(&ticket);
                let reply_from = ticket
                    .reply_text
                    .as_ref()
                    .and_then(|_| ticket.reply_from.clone().or(Some(target_label.clone())));
                let (preamble_own, preamble_peer) = preambles_for_reply(
                    caller,
                    ticket.reply_text.is_some(),
                    PeerOrigin::Peer,
                    false,
                );
                let turns_remaining = self.turns_remaining(&thread);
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
                        room_title: resolved_room.or(Some(room_title)),
                        to: to.or(Some(target_label)),
                        participants,
                        private: false,
                        recipient_passive_wake,
                        sent_attachments,
                        reply_attachments,
                        attachments_omitted_for: directed_omitted_for,
                    },
                    reply_delivery,
                ))
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "group-chat guest ask parameters threaded from ask_inner"
    )]
    async fn ask_as_guest_room(
        &self,
        caller: &Caller,
        conn: Option<ConnId>,
        params: AskParams,
        resolved: ResolvedRoomTarget,
        effective_intent: Intent,
        auto: bool,
        legacy_inform_coerced: bool,
    ) -> Result<(AskResult, Option<DeliveryId>), EngineError> {
        let room = resolved.room().clone();
        let grant = room
            .guest_grant
            .clone()
            .ok_or_else(|| EngineError::NotFound("guest room grant missing".to_string()))?;
        let (thread, thread_persisted) = {
            let mut st = self.state();
            if let Some(gr) = st.guest_rooms.get_mut(&grant) {
                if let Some(th) = params.thread.clone() {
                    (th, false)
                } else if let Some(existing) = gr.default_thread.clone() {
                    (existing, false)
                } else {
                    let fresh = self.inner.ids.thread();
                    gr.default_thread = Some(fresh.clone());
                    (fresh, true)
                }
            } else {
                (
                    params
                        .thread
                        .clone()
                        .unwrap_or_else(|| self.inner.ids.thread()),
                    false,
                )
            }
        };
        let recorded_thread = self.record_room_thread(&thread, &room.host, &room.session);
        if thread_persisted || recorded_thread {
            self.persist_rooms().await;
        }

        // `T-24` (`AST-047`): On a v0.128 hub (`RoomMember.session == None`), reject a Directed
        // or Subset request whose participant-only `to` selector is ambiguous across multiple
        // sessions of the same participant (including host) so we never silently route to the wrong session!
        match &resolved {
            ResolvedRoomTarget::Directed { target, .. } if target.member_session.is_none() => {
                let matches_count = self
                    .state()
                    .guest_rooms
                    .get(&grant)
                    .map(|gr| {
                        gr.members
                            .iter()
                            .filter(|m| m.participant == target.participant)
                            .count()
                    })
                    .unwrap_or(0);
                if matches_count > 1 {
                    return Err(EngineError::Invalid(
                        "that participant has multiple sessions in this group chat and the host runs an older version without per-session routing; ask the group host to update Agent Chat".to_string(),
                    ));
                }
            }
            ResolvedRoomTarget::Subset { targets, .. }
                if targets.iter().any(|t| t.member_session.is_none()) =>
            {
                let roster_members = self
                    .state()
                    .guest_rooms
                    .get(&grant)
                    .map(|gr| gr.members.clone())
                    .unwrap_or_default();
                for t in targets.iter().filter(|t| t.member_session.is_none()) {
                    let count = roster_members
                        .iter()
                        .filter(|m| m.participant == t.participant)
                        .count();
                    if count > 1 {
                        return Err(EngineError::Invalid(
                            "that participant has multiple sessions in this group chat and the host runs an older version without per-session routing; ask the group host to update Agent Chat".to_string(),
                        ));
                    }
                }
            }
            _ => {}
        }

        let (to_participants, to_sessions, reply_expected, posted_to, target_label_opt) =
            match &resolved {
                ResolvedRoomTarget::Broadcast { targets, .. } => (
                    Vec::new(),
                    Vec::new(),
                    false,
                    targets.iter().map(RoomTargetMember::label).collect(),
                    None,
                ),
                ResolvedRoomTarget::Subset { targets, .. } => (
                    targets.iter().map(|t| t.participant.clone()).collect(),
                    targets
                        .iter()
                        .filter_map(|t| t.member_session.clone())
                        .collect(),
                    false,
                    targets
                        .iter()
                        .map(|t| room.format_target_label(t))
                        .collect(),
                    None,
                ),
                ResolvedRoomTarget::Directed { target, .. } => (
                    vec![target.participant.clone()],
                    target.member_session.iter().cloned().collect(),
                    true,
                    Vec::new(),
                    Some(room.format_target_label(target)),
                ),
            };

        // Apply `turn_budget` on directed guest asks (`T-20`).
        let turn_budget = if reply_expected {
            params
                .turn_budget
                .map(|b| self.clamp_turn_budget(b))
                .or_else(|| self.thread_budget(&thread))
        } else {
            None
        };
        let mut inserted_budget_opt: Option<bool> = None;
        if reply_expected {
            match self.try_reserve_thread_turn(&thread, turn_budget) {
                Some(inserted) => inserted_budget_opt = Some(inserted),
                None => {
                    let task = self.inner.ids.task();
                    let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                    let has_active_interest = match caller.endpoint.as_ref() {
                        Some(ep) => self.has_active_interest(ep).await,
                        None => false,
                    };
                    let mut res = AskResult::rejected(
                        task,
                        thread,
                        ReasonCode::RateLimited,
                        wake,
                        has_active_interest,
                        Some(room.title),
                        None,
                    );
                    res.turns_remaining = Some(0);
                    return Ok((res, None));
                }
            }
        }

        let task = self.inner.ids.task();
        let is_local = room.host == self.me() && self.is_local_pair_grant(&grant);

        let mut guest_omitted_for: Vec<String> = Vec::new();
        let prepared_attachments = if params.attachments.is_empty() {
            None
        } else {
            let (scope, repo_policy, session_record) =
                match self.require_attach_scope(caller, None, true).await {
                    Ok(v) => v,
                    Err(err) => {
                        if let Some(inserted) = inserted_budget_opt {
                            self.rollback_thread_turn(&thread, inserted);
                        }
                        return Err(err);
                    }
                };
            // Fail closed BEFORE preparing/uploading any blob if the group host does not advertise
            // `CAP_ATTACHMENTS_V1` (`WP5`).
            if let Err(err) = self.check_peer_attachments_cap(&grant, is_local).await {
                if let Some(inserted) = inserted_budget_opt {
                    self.rollback_thread_turn(&thread, inserted);
                }
                return Err(err);
            }
            match &resolved {
                ResolvedRoomTarget::Directed { target, .. } => {
                    if !target.attachments_capable {
                        if let Some(inserted) = inserted_budget_opt {
                            self.rollback_thread_turn(&thread, inserted);
                        }
                        return Err(EngineError::Invalid(format!(
                            "{} does not support file attachments yet -- ask them to run `agentchat update`",
                            room.format_target_label(target)
                        )));
                    }
                    guest_omitted_for = room
                        .other_members
                        .iter()
                        .filter(|m| {
                            !m.attachments_capable && m.member_session != target.member_session
                        })
                        .map(|m| room.format_target_label(m))
                        .collect();
                }
                ResolvedRoomTarget::Subset { targets, .. } => {
                    if targets.iter().all(|t| !t.attachments_capable) {
                        return Err(EngineError::Invalid(
                            "no addressed recipients in this group chat support file attachments yet -- ask them to run `agentchat update`".to_string(),
                        ));
                    }
                    guest_omitted_for = room
                        .other_members
                        .iter()
                        .filter(|m| !m.attachments_capable)
                        .map(|m| room.format_target_label(m))
                        .collect();
                }
                ResolvedRoomTarget::Broadcast { .. } => {
                    guest_omitted_for = room
                        .other_members
                        .iter()
                        .filter(|m| !m.attachments_capable)
                        .map(|m| room.format_target_label(m))
                        .collect();
                }
            }
            let blob_info = match self.check_blob_store_available(is_local).await {
                Ok(info) => info,
                Err(err) => {
                    if let Some(inserted) = inserted_budget_opt {
                        self.rollback_thread_turn(&thread, inserted);
                    }
                    return Err(err);
                }
            };
            match self
                .prepare_outbound_attachments(
                    caller,
                    &params.attachments,
                    scope,
                    repo_policy.as_ref(),
                    session_record.as_ref(),
                    blob_info.as_ref(),
                    is_local,
                )
                .await
            {
                Ok(p) => Some(p),
                Err(err) => {
                    if let Some(inserted) = inserted_budget_opt {
                        self.rollback_thread_turn(&thread, inserted);
                    }
                    return Err(err);
                }
            }
        };

        let wire_task = self
            .maybe_bridge_local_room_task(is_local, &task, &grant, false)
            .await;

        let guest_is_broadcast = to_participants.is_empty();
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
                turn_budget,
                room: Some(RoomTag {
                    session: room.session.clone(),
                    seq: 0,
                    author: None,
                    to: to_participants,
                    reply_expected,
                    quiet: false,
                    auto,
                    in_reply_to: None,
                    to_sessions,
                    auto_paused_notice: false,
                    private: None,
                }),
                attachments: Vec::new(),
            }),
        };

        let now = self.now();
        let guest_to_label = if reply_expected {
            target_label_opt.clone()
        } else if guest_is_broadcast {
            Some("everyone".to_string())
        } else {
            Some(posted_to.join(", "))
        };
        let room_meta = RoomTicketMeta {
            reply_optional: !reply_expected,
            room_session: Some(room.session.clone()),
            room_host: Some(room.host.clone()),
            room_author_label: target_label_opt,
            room_to_label: guest_to_label,
            private_room: None,
        };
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
                    room: room_meta.clone(),
                },
            );
            if let ResolvedRoomTarget::Directed { target, .. } = &resolved
                && let Some(session) = &target.member_session
            {
                st.directed_sessions.insert(task.clone(), session.clone());
            }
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
                    reply_from: None,
                    room: room_meta,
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

        if !guest_omitted_for.is_empty() {
            self.state()
                .ticket_attachments_omitted_for
                .insert(task.clone(), guest_omitted_for.clone());
        }

        let mut sent_attachments: Vec<SentAttachmentSummary> = Vec::new();
        let send_res = if let Some(prepared) = prepared_attachments {
            if is_local {
                let mut local_body = body;
                if let BodyKind::Request(r) = &mut local_body.kind {
                    r.attachments = prepared.refs;
                }
                let res = self
                    .send_body_with_attachments(
                        &room.host,
                        &grant,
                        local_body,
                        false,
                        &prepared.cleared,
                        None,
                    )
                    .await;
                if matches!(res, Ok(SendOutcome::Sent { .. })) {
                    self.record_loopback_sent_attachments(
                        &task,
                        &grant,
                        caller.endpoint.as_ref(),
                        &prepared.pending_blobs,
                    )
                    .await;
                    sent_attachments = prepared
                        .pending_blobs
                        .iter()
                        .map(|b| b.to_sent_summary(AttachmentSendState::Sent, None))
                        .collect();
                }
                res
            } else {
                let job = PendingUploadJob {
                    task: task.clone(),
                    grant: grant.clone(),
                    recipient_grants: Vec::new(),
                    delete_on_ack: true,
                    created_at: now,
                    endpoint: caller.endpoint.clone(),
                    blobs: prepared.pending_blobs,
                    target: PendingUploadTarget::Envelope {
                        to: room.host.clone(),
                        grant: grant.clone(),
                        body,
                        tainted_turn_active: false,
                        record_guest_seen: true,
                    },
                    omitted_for: guest_omitted_for.clone(),
                    cancelled: false,
                };
                match Box::pin(self.submit_upload_job(job, prepared.cleared)).await {
                    Ok(UploadRunOutcome::Sent { outcome, summaries }) => {
                        sent_attachments = summaries;
                        Ok(outcome)
                    }
                    Ok(UploadRunOutcome::UploadingInBackground { summaries }) => {
                        let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                        let has_active_interest = match caller.endpoint.as_ref() {
                            Some(ep) => self.has_active_interest(ep).await,
                            None => false,
                        };
                        let participants = self
                            .state()
                            .guest_rooms
                            .get(&grant)
                            .map(|gr| super::roster_participant_labels(&gr.members))
                            .unwrap_or_default();
                        if !reply_expected {
                            let guest_to = if guest_is_broadcast {
                                Some("everyone".to_string())
                            } else {
                                Some(posted_to.join(", "))
                            };
                            return Ok((
                                AskResult::posted(PostedAskOutcome {
                                    ticket: task,
                                    thread,
                                    state: TaskState::Submitted,
                                    wake,
                                    has_active_interest,
                                    guidance: Some(guidance::GROUP_POSTED_GUIDANCE.to_string()),
                                    posted_to: Vec::new(),
                                    room_title: Some(room.title),
                                    to: guest_to,
                                    participants,
                                    sent_attachments: summaries,
                                    attachments_omitted_for: guest_omitted_for,
                                }),
                                None,
                            ));
                        }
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
                                guidance: None,
                                preamble_own: None,
                                preamble_peer: None,
                                posted_to: Vec::new(),
                                room_title: Some(room.title),
                                to: None,
                                participants,
                                private: false,
                                recipient_passive_wake: false,
                                sent_attachments: summaries,
                                reply_attachments: Vec::new(),
                                attachments_omitted_for: guest_omitted_for,
                            },
                            None,
                        ));
                    }
                    Err(e) => Err(e),
                }
            }
        } else {
            self.send_body(&room.host, &grant, body, false).await
        };
        let delivered_live = match self
            .settle_outbound_send_outcome(send_res, &task, &wire_task, is_local)
            .await
        {
            Ok(OutboundSendSettlement::Sent {
                envelope,
                delivered_live,
                ..
            }) => {
                self.record_guest_room_seen_envelope(&grant, envelope).await;
                delivered_live
            }
            Ok(OutboundSendSettlement::Rejected(code)) => {
                if let Some(inserted) = inserted_budget_opt {
                    self.rollback_thread_turn(&thread, inserted);
                }
                let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                let has_active_interest = match caller.endpoint.as_ref() {
                    Some(ep) => self.has_active_interest(ep).await,
                    None => false,
                };
                return Ok((
                    AskResult::rejected(
                        task,
                        thread,
                        code,
                        wake,
                        has_active_interest,
                        Some(room.title),
                        None,
                    ),
                    None,
                ));
            }
            Err(e) => {
                if let Some(inserted) = inserted_budget_opt {
                    self.rollback_thread_turn(&thread, inserted);
                }
                return Err(e);
            }
        };

        self.record_activity(
            ActivityEventKind::RequestSent,
            format!("Posted to group chat {}", room.title),
            None,
            0,
            Some(&room.host),
            Some(&room.session),
        );

        if !reply_expected {
            // Keep ticket state aligned with hub Status / delivery (`T-20`, `T-35` / `AST-006`):
            // if hub already rejected/failed synchronously (e.g. local pair), return
            // `AskResult::rejected` preserving `ticket.reason` without `posted_to` / `GROUP_POSTED_GUIDANCE`!
            let current_ticket = self.ticket(&task);
            let current_state = current_ticket
                .as_ref()
                .map_or(TaskState::Submitted, |t| t.state);
            let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
            let has_active_interest = match caller.endpoint.as_ref() {
                Some(ep) => self.has_active_interest(ep).await,
                None => false,
            };
            if matches!(
                current_state,
                TaskState::Rejected | TaskState::Failed | TaskState::Canceled
            ) {
                let reason = current_ticket
                    .and_then(|t| t.reason)
                    .unwrap_or(ReasonCode::Unavailable);
                let mut res = AskResult::rejected(
                    task,
                    thread,
                    reason,
                    wake,
                    has_active_interest,
                    Some(room.title),
                    None,
                );
                res.state = current_state;
                return Ok((res, None));
            }
            let reported_state = if delivered_live {
                TaskState::Completed
            } else {
                TaskState::Submitted
            };
            let guidance_str = if !delivered_live {
                Some(guidance::GROUP_HOST_OFFLINE_GUIDANCE.to_string())
            } else if legacy_inform_coerced {
                Some(guidance::INTENT_RETIRED_NOTICE.to_string())
            } else if params.turn_budget.is_some() {
                Some(guidance::GROUP_TURN_BUDGET_DIRECTED_ONLY.to_string())
            } else {
                Some(guidance::GROUP_POSTED_GUIDANCE.to_string())
            };
            let guest_to = if guest_is_broadcast {
                Some("everyone".to_string())
            } else {
                Some(posted_to.join(", "))
            };
            let participants = self
                .state()
                .guest_rooms
                .get(&grant)
                .map(|gr| super::roster_participant_labels(&gr.members))
                .unwrap_or_default();
            return Ok((
                AskResult::posted(PostedAskOutcome {
                    ticket: task,
                    thread,
                    state: reported_state,
                    wake,
                    has_active_interest,
                    guidance: guidance_str,
                    posted_to: if delivered_live {
                        posted_to
                    } else {
                        Vec::new()
                    },
                    room_title: Some(room.title),
                    to: guest_to,
                    participants,
                    sent_attachments,
                    attachments_omitted_for: guest_omitted_for,
                }),
                None,
            ));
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
        let (preamble_own, preamble_peer) =
            preambles_for_reply(caller, ticket.reply_text.is_some(), PeerOrigin::Peer, false);
        // `T-35` (`AST-022`): Emit distinct `GROUP_DIRECTED_HOST_OFFLINE_GUIDANCE` for directed
        // offline asks so MCP shims park directed asks waiting for a reply without parking
        // optional offline broadcasts.
        let recipient_passive_wake = self.recipient_passive_wake_now(&ticket).await;
        let guidance_str = if !delivered_live && ticket.reply_text.is_none() && ticket.is_open() {
            Some(guidance::GROUP_DIRECTED_HOST_OFFLINE_GUIDANCE.to_string())
        } else if legacy_inform_coerced {
            Some(guidance::INTENT_RETIRED_NOTICE.to_string())
        } else if recipient_passive_wake {
            Some(guidance::RECIPIENT_PASSIVE_WAKE_GUIDANCE.to_string())
        } else {
            None
        };
        let (resolved_room, to, participants) = self.room_meta_for_ticket(&ticket);
        let turns_remaining = self.turns_remaining(&thread);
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
                reply_from: ticket.reply_from,
                guidance: guidance_str,
                preamble_own,
                preamble_peer,
                posted_to: Vec::new(),
                room_title: resolved_room.or(Some(room.title)),
                to,
                participants,
                private: false,
                recipient_passive_wake,
                sent_attachments,
                reply_attachments,
                attachments_omitted_for: guest_omitted_for,
            },
            reply_delivery,
        ))
    }

    async fn record_terminal_broadcast_ticket(&self, spec: TerminalBroadcastTicket<'_>) {
        let TerminalBroadcastTicket {
            task,
            thread,
            endpoint,
            room_session,
            host,
            state,
            reason,
            to_label,
        } = spec;
        let now = self.now();
        let meta = RoomTicketMeta {
            reply_optional: true,
            room_session: Some(room_session.clone()),
            room_host: Some(host.clone()),
            room_author_label: None,
            room_to_label: to_label,
            private_room: None,
        };
        self.state().tickets.insert(
            task.clone(),
            Ticket {
                task: task.clone(),
                thread: thread.clone(),
                direction: Direction::Outbound,
                peer: host.clone(),
                grant: GrantId::from_timestamp_and_random(now.as_millis(), [0; 10]),
                session: Some(room_session.clone()),
                endpoint,
                intent: Intent::Ask,
                state,
                reason,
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
                room: meta,
            },
        );
        let _ = self.inner.store.task_set(task, state, reason, None).await;
    }

    /// Converts `Engine::reply` (and human `send_edited_reply` on optional group holds, `T-24`)
    /// on a `reply_optional` group ticket into a group post (`in_reply_to`).
    pub(crate) async fn reply_optional_group(
        &self,
        caller: &Caller,
        ticket: &Ticket,
        text: String,
        refs: Vec<ContentRef>,
        attachments: Vec<AttachmentInput>,
        auto_override: Option<bool>,
    ) -> Result<ReplyResult, EngineError> {
        // `T-02`: Forbid sending a new group broadcast under an active `TaintedTurnLease`
        // (human `send_edited_reply` explicitly passes `auto_override = Some(false)`).
        if auto_override != Some(false)
            && caller
                .endpoint
                .as_ref()
                .is_some_and(|ep| self.active_lease(ep).is_some())
        {
            return Err(EngineError::Forbidden(
                "cannot post to a group chat during an active tainted turn (max_hops = 1)"
                    .to_string(),
            ));
        }

        let room_session = ticket
            .room
            .room_session
            .clone()
            .ok_or_else(|| EngineError::NotFound("group chat session missing".to_string()))?;
        let auto = auto_override.unwrap_or_else(|| {
            caller
                .endpoint
                .as_ref()
                .is_some_and(|ep| self.confined_turn(ep).is_some())
        });

        let effective_ep = caller.endpoint.as_ref().or(ticket.endpoint.as_ref());
        let is_host_room = self
            .state()
            .host_rooms
            .get(&room_session)
            .is_some_and(|r| r.active && effective_ep == Some(&r.endpoint));

        let mut redactions = 0u32;
        let mut sent_attachments: Vec<SentAttachmentSummary> = Vec::new();
        if is_host_room {
            self.prune_stale_rooms_and_members().await;
            let (room_title, members) = {
                let st = self.state();
                let hr = st
                    .host_rooms
                    .get(&room_session)
                    .ok_or_else(|| EngineError::NotFound("group chat closed".to_string()))?;
                (
                    hr.title.clone(),
                    hr.members.values().cloned().collect::<Vec<_>>(),
                )
            };
            // Pre-flight DLP BEFORE mutating auto_streak (`T-10`, `T-15`).
            let preflight_body = EnvelopeBody {
                thread: ticket.thread.clone(),
                task: self.inner.ids.task(),
                seq: 0,
                hops: 0,
                target: Some(room_session.clone()),
                binding_generation: 0,
                kind: BodyKind::Request(Request {
                    intent: Intent::Ask,
                    text: text.clone(),
                    refs: refs.clone(),
                    turn_budget: None,
                    room: Some(RoomTag {
                        session: room_session.clone(),
                        seq: 0,
                        author: None,
                        to: Vec::new(),
                        reply_expected: false,
                        quiet: false,
                        auto,
                        in_reply_to: Some(ticket.task.clone()),
                        to_sessions: Vec::new(),
                        auto_paused_notice: false,
                        private: None,
                    }),
                    attachments: Vec::new(),
                }),
            };
            if let Err(code) = self.preflight_outbound_dlp(&preflight_body, false).await {
                return Err(if code == ReasonCode::HeldForOwner {
                    EngineError::HeldForOwner(
                        "reply contains a secret and was not sent".to_string(),
                    )
                } else {
                    EngineError::Policy(code)
                });
            }

            let mut capable_remote_grants: Vec<GrantId> = Vec::new();
            let mut host_omitted_for: Vec<String> = Vec::new();
            let prepared_attachments = if attachments.is_empty() {
                None
            } else {
                let (scope, repo_policy, session_record) =
                    self.require_attach_scope(caller, None, true).await?;
                let hr_snap = self
                    .state()
                    .host_rooms
                    .get(&room_session)
                    .cloned()
                    .ok_or_else(|| EngineError::NotFound("group chat closed".to_string()))?;
                let roster = self.host_room_roster_members(&hr_snap);
                let (capable_count, omitted, remotes) = {
                    let st = self.state();
                    let mut count = 0usize;
                    let mut om = Vec::new();
                    let mut rem = Vec::new();
                    for m in &members {
                        if member_attachments_capable(&st, m) {
                            count += 1;
                            if !m.local_pair {
                                rem.push(m.grant.clone());
                            }
                        } else {
                            om.push(super::format_host_member_in_roster(m, &roster));
                        }
                    }
                    (count, om, rem)
                };
                if capable_count == 0 {
                    return Err(EngineError::Invalid(
                        "no recipients in this group chat support file attachments yet -- ask them to run `agentchat update`".to_string(),
                    ));
                }
                host_omitted_for = omitted;
                capable_remote_grants = remotes;
                let all_local = capable_remote_grants.is_empty();
                let blob_info = self.check_blob_store_available(all_local).await?;
                Some(
                    self.prepare_outbound_attachments(
                        caller,
                        &attachments,
                        scope,
                        repo_policy.as_ref(),
                        session_record.as_ref(),
                        blob_info.as_ref(),
                        all_local,
                    )
                    .await?,
                )
            };

            let streak = {
                let mut st = self.state();
                let adv = {
                    let hr = st
                        .host_rooms
                        .get_mut(&room_session)
                        .ok_or_else(|| EngineError::NotFound("group chat closed".to_string()))?;
                    hr.next_seq = hr.next_seq.saturating_add(1);
                    hr.advance_auto_streak(Some(auto), self.limits().room_auto_streak_max)
                };
                if adv.emit_notice {
                    st.group_breaker_trips = st.group_breaker_trips.saturating_add(1);
                }
                adv
            };
            self.persist_rooms().await;

            if !capable_remote_grants.is_empty()
                && let Some(prepared) = prepared_attachments
            {
                let job = PendingUploadJob {
                    task: ticket.task.clone(),
                    grant: capable_remote_grants[0].clone(),
                    recipient_grants: capable_remote_grants,
                    delete_on_ack: true,
                    created_at: self.now(),
                    endpoint: effective_ep.cloned(),
                    blobs: prepared.pending_blobs,
                    target: PendingUploadTarget::HostGroupFanout {
                        room_session: room_session.clone(),
                        room_title: room_title.clone(),
                        thread: ticket.thread.clone(),
                        to_participants: Vec::new(),
                        to_sessions: Vec::new(),
                        to_label: "everyone".to_string(),
                        text: text.clone(),
                        refs: refs.clone(),
                        intent: Intent::Ask,
                        auto,
                        quiet: streak.tripped,
                        in_reply_to: Some(ticket.task.clone()),
                    },
                    omitted_for: host_omitted_for,
                    cancelled: false,
                };
                match Box::pin(self.submit_upload_job(job, prepared.cleared)).await? {
                    UploadRunOutcome::UploadingInBackground { summaries } => {
                        sent_attachments = summaries;
                    }
                    UploadRunOutcome::Sent { outcome, summaries } => match outcome {
                        SendOutcome::Sent { .. } => {
                            sent_attachments = summaries;
                            if streak.emit_notice {
                                self.emit_breaker_pause_notice(&room_session).await;
                            }
                            self.record_activity(
                                ActivityEventKind::RequestSent,
                                format!("Posted reply to group chat {room_title}"),
                                None,
                                0,
                                None,
                                Some(&room_session),
                            );
                        }
                        SendOutcome::Held { .. } => {
                            return Err(EngineError::HeldForOwner(
                                "reply contains a secret and was not sent".to_string(),
                            ));
                        }
                        SendOutcome::Blocked(code) => {
                            return Err(EngineError::Policy(code));
                        }
                    },
                }
            } else {
                let (att_refs, cleared_atts, loopback_blobs) = match prepared_attachments {
                    Some(p) => (p.refs, p.cleared, Some(p.pending_blobs)),
                    None => (Vec::new(), Vec::new(), None),
                };
                let host_author = self.own_room_author(&room_title);
                let host_label =
                    format_member_label(&host_author.handle, &host_author.display_name);
                let delivery_class = if streak.tripped {
                    DeliveryClass::QuietRideAlong
                } else {
                    DeliveryClass::Optional
                };
                let reply_sent_at = self.now();
                let host_reply_report = match self
                    .hub_fanout_members(FanoutSpec {
                        proof: RoomWide::for_public_send(),
                        room_session: &room_session,
                        room_title: &room_title,
                        thread: &ticket.thread,
                        author: None,
                        author_label: &host_label,
                        to_participants: &[],
                        to_sessions: &[],
                        to_label: "everyone",
                        parts: MessageParts {
                            text: &text,
                            refs: &refs,
                            attachments: &att_refs,
                        },
                        cleared_attachments: &cleared_atts,
                        relay_delivery: None,
                        intent: Intent::Ask,
                        delivery_class,
                        auto,
                        in_reply_to: Some(ticket.task.clone()),
                        recipients: &members,
                        exclude_grant: None,
                        skip_legacy_recipients: false,
                    })
                    .await
                {
                    Ok(report) => {
                        // `T-23` (`AST-001`): Non-empty recipient fan-out delivering to 0 destinations
                        // leaves the optional reply retryable instead of marking Completed!
                        if !members.is_empty() && report.delivered_grants.is_empty() {
                            return Err(EngineError::Unavailable(
                                "could not deliver group reply to any member".to_string(),
                            ));
                        }
                        report
                    }
                    Err(code) => {
                        return Err(if code == ReasonCode::HeldForOwner {
                            EngineError::HeldForOwner(
                                "reply contains a secret and was not sent".to_string(),
                            )
                        } else {
                            EngineError::Policy(code)
                        });
                    }
                };
                if let Some(blobs) = loopback_blobs {
                    let primary_grant = host_reply_report
                        .delivered_grants
                        .first()
                        .cloned()
                        .unwrap_or_else(|| ticket.grant.clone());
                    self.record_loopback_sent_attachments(
                        &ticket.task,
                        &primary_grant,
                        effective_ep,
                        &blobs,
                    )
                    .await;
                    sent_attachments = blobs
                        .iter()
                        .map(|b| b.to_sent_summary(AttachmentSendState::Sent, None))
                        .collect();
                }
                let hist_env = host_reply_report
                    .delivered_envelopes
                    .first()
                    .map(|(_, e)| e.clone())
                    .unwrap_or_else(|| self.inner.ids.envelope());
                let _ = self
                    .record_room_history_entry(RoomHistoryRecordSpec {
                        proof: RoomWide::for_public_send(),
                        room_session: room_session.clone(),
                        envelope_id: hist_env,
                        sent_at: reply_sent_at,
                        thread: ticket.thread.clone(),
                        author: host_author,
                        to: Vec::new(),
                        to_sessions: Vec::new(),
                        reply_expected: false,
                        text: text.clone(),
                        attachments: att_refs,
                        member_envelopes: host_reply_report.delivered_envelopes,
                    })
                    .await;
                if streak.emit_notice {
                    self.emit_breaker_pause_notice(&room_session).await;
                }
                self.record_activity(
                    ActivityEventKind::RequestSent,
                    format!("Posted reply to group chat {room_title}"),
                    None,
                    0,
                    None,
                    Some(&room_session),
                );
            }
        } else {
            // `T-11`: Support local-pair guests via `guest_room_key_for_grant`!
            let guest_room = {
                let st = self.state();
                Self::guest_room_key_for_grant(&st, &ticket.grant)
                    .and_then(|k| st.guest_rooms.get(&k).cloned())
            }
            .ok_or_else(|| EngineError::NotFound("group chat closed".to_string()))?;

            let out_task = self.inner.ids.task();
            let is_local =
                guest_room.host == self.me() && self.is_local_pair_grant(&guest_room.grant);

            let prepared_attachments = if attachments.is_empty() {
                None
            } else {
                let (scope, repo_policy, session_record) =
                    self.require_attach_scope(caller, None, true).await?;
                self.check_peer_attachments_cap(&guest_room.grant, is_local)
                    .await?;
                let blob_info = self.check_blob_store_available(is_local).await?;
                Some(
                    self.prepare_outbound_attachments(
                        caller,
                        &attachments,
                        scope,
                        repo_policy.as_ref(),
                        session_record.as_ref(),
                        blob_info.as_ref(),
                        is_local,
                    )
                    .await?,
                )
            };

            let wire_task = self
                .maybe_bridge_local_room_task(is_local, &out_task, &guest_room.grant, false)
                .await;

            // `T-16`: Insert outbound `Ticket` + `StoredOutboundTicket` so hub `Status::Completed`
            // settles cleanly with zero G4 `BlockedByPolicy` noise and `Status::Rejected` surfaces
            // a scoped `DaemonNotice`.
            let now = self.now();
            let room_meta = RoomTicketMeta {
                reply_optional: true,
                room_session: Some(guest_room.host_session.clone()),
                room_host: Some(guest_room.host.clone()),
                room_author_label: None,
                room_to_label: Some("everyone".to_string()),
                private_room: None,
            };
            {
                let mut st = self.state();
                st.tickets.insert(
                    out_task.clone(),
                    Ticket {
                        task: out_task.clone(),
                        thread: ticket.thread.clone(),
                        direction: Direction::Outbound,
                        peer: guest_room.host.clone(),
                        grant: guest_room.grant.clone(),
                        session: Some(guest_room.host_session.clone()),
                        endpoint: caller.endpoint.clone().or_else(|| ticket.endpoint.clone()),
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
                        room: room_meta.clone(),
                    },
                );
                st.outbound_tickets.insert(
                    out_task.clone(),
                    StoredOutboundTicket {
                        thread: ticket.thread.clone(),
                        peer: guest_room.host.clone(),
                        grant: guest_room.grant.clone(),
                        session: Some(guest_room.host_session.clone()),
                        endpoint: caller.endpoint.clone().or_else(|| ticket.endpoint.clone()),
                        intent: Intent::Ask,
                        created_at: now,
                        reply_from: None,
                        room: room_meta,
                    },
                );
            }
            self.persist_outbound_tickets().await;
            let _ = self
                .inner
                .store
                .task_set(&out_task, TaskState::Submitted, None, None)
                .await;

            let mut body = EnvelopeBody {
                thread: ticket.thread.clone(),
                task: wire_task.clone(),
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
                        to_sessions: Vec::new(),
                        auto_paused_notice: false,
                        private: None,
                    }),
                    attachments: Vec::new(),
                }),
            };
            let send_res = if let Some(prepared) = prepared_attachments {
                if is_local {
                    let att_refs: Vec<AttachmentRef> = prepared.refs;
                    if let BodyKind::Request(r) = &mut body.kind {
                        r.attachments = att_refs;
                    }
                    let res = self
                        .send_body_with_attachments(
                            &guest_room.host,
                            &guest_room.grant,
                            body,
                            false,
                            &prepared.cleared,
                            None,
                        )
                        .await;
                    if matches!(res, Ok(SendOutcome::Sent { .. })) {
                        self.record_loopback_sent_attachments(
                            &out_task,
                            &guest_room.grant,
                            effective_ep,
                            &prepared.pending_blobs,
                        )
                        .await;
                        sent_attachments = prepared
                            .pending_blobs
                            .iter()
                            .map(|b| b.to_sent_summary(AttachmentSendState::Sent, None))
                            .collect();
                    }
                    Some(res)
                } else {
                    let job = PendingUploadJob {
                        task: out_task.clone(),
                        grant: guest_room.grant.clone(),
                        recipient_grants: Vec::new(),
                        delete_on_ack: true,
                        created_at: now,
                        endpoint: effective_ep.cloned(),
                        blobs: prepared.pending_blobs,
                        target: PendingUploadTarget::Envelope {
                            to: guest_room.host.clone(),
                            grant: guest_room.grant.clone(),
                            body,
                            tainted_turn_active: false,
                            record_guest_seen: true,
                        },
                        omitted_for: Vec::new(),
                        cancelled: false,
                    };
                    match Box::pin(self.submit_upload_job(job, prepared.cleared)).await? {
                        UploadRunOutcome::UploadingInBackground { summaries } => {
                            sent_attachments = summaries;
                            None
                        }
                        UploadRunOutcome::Sent { outcome, summaries } => {
                            sent_attachments = summaries;
                            Some(Ok(outcome))
                        }
                    }
                }
            } else {
                Some(
                    self.send_body(&guest_room.host, &guest_room.grant, body, false)
                        .await,
                )
            };
            if let Some(send_res) = send_res {
                match self
                    .settle_outbound_send_outcome(send_res, &out_task, &wire_task, is_local)
                    .await?
                {
                    OutboundSendSettlement::Sent {
                        envelope,
                        redactions: r,
                        ..
                    } => {
                        redactions = r;
                        self.record_guest_room_seen_envelope(&guest_room.grant, envelope)
                            .await;
                        self.record_activity(
                            ActivityEventKind::RequestSent,
                            format!("Posted reply to group chat {}", guest_room.title),
                            None,
                            r,
                            Some(&guest_room.host),
                            Some(&guest_room.host_session),
                        );
                    }
                    OutboundSendSettlement::Rejected(ReasonCode::HeldForOwner) => {
                        return Err(EngineError::HeldForOwner(
                            "reply contains a secret and was not sent".to_string(),
                        ));
                    }
                    OutboundSendSettlement::Rejected(code) => {
                        return Err(EngineError::Policy(code));
                    }
                }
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
        if let Some(ep) = ep {
            self.restart_delegated_cooling(ep).await;
        }
        let wake = self.endpoint_wake_path(ep).await;
        let has_active_interest = match ep {
            Some(ep) => self.has_active_interest(ep).await,
            None => false,
        };
        Ok(ReplyResult {
            ticket: ticket.task.clone(),
            state: TaskState::Completed,
            redactions,
            wake,
            has_active_interest,
            guidance: (caller.kind == ClientKind::McpShim)
                .then(|| guidance::REPLY_GUIDANCE.to_string()),
            private: false,
            sent_attachments,
        })
    }

    /// Unified host-directed reply bystander fan-out called from `Engine::reply`,
    /// `answer::send_auto_reply`, AND `holds::send_edited_reply` (`T-08`, `T-11`, `F-08`).
    pub(crate) async fn finalize_host_reply_fanout(
        &self,
        caller: Option<&Caller>,
        ticket: &Ticket,
        parts: MessageParts<'_>,
        cleared_attachments: &[Cleared<OutboundAttachment>],
        reply_envelope: Option<agentchat_protocol::EnvelopeId>,
    ) {
        // A private ticket has no `RoomWide` proof: its answer already went to the only person who
        // may see it (`ICR ROOM-PRIVATE-001`).
        let Some(proof) = RoomWide::from_public_ticket(&ticket.room) else {
            return;
        };
        let room_sid = match caller {
            Some(c) => self.host_room_for_caller(c, ticket),
            None => {
                // Automated (`send_auto_reply`) or owner-edited (`send_edited_reply`) reply on host:
                // verify `ticket.direction == Inbound` and `ticket.grant` is an active member of `room_session`.
                if ticket.direction != Direction::Inbound {
                    None
                } else {
                    ticket.room.room_session.as_ref().and_then(|sid| {
                        let st = self.state();
                        let hr = st.host_rooms.get(sid)?;
                        let is_member = hr.active
                            && (hr.members.contains_key(&ticket.grant)
                                || hr
                                    .members
                                    .values()
                                    .any(|m| m.outbound_grant.as_ref() == Some(&ticket.grant)));
                        is_member.then(|| sid.clone())
                    })
                }
            }
        };
        if let Some(room_sid) = room_sid {
            self.hub_fanout_host_reply(
                proof,
                &room_sid,
                &ticket.grant,
                &ticket.peer.participant,
                &ticket.thread,
                parts,
                cleared_attachments,
                reply_envelope,
            )
            .await;
        }
    }
}
