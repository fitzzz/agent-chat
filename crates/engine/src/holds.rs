//! Hold state machine: MAC-persisted `Cleared<HeldRequest>` records, approval cards, owner
//! decisions (`ApproveLive` with user-presence + `TaintedTurnLease`, `ApproveSharedFiles`,
//! `ApproveSideHelper`, `SendEditedReply`, `Decline`), mute, and restart restoration.

use agentchat_crypto::Opened;
use agentchat_ipc_contract::{ClientKind, InboxItem};
use agentchat_policy::{
    Cleared, HeldRequest, HoldReason, InboundDelivery, InboxItemKind, OwnerDecision, PeerOrigin,
    build_doorbell, escalate_cleared, release, restore, to_record,
};
use agentchat_protocol::{
    AnsweredBy, AnsweringMode, BodyKind, EnvelopeBody, HoldId, Intent, Provenance, ReasonCode,
    Reply, TaskId, TaskState,
};
use agentchat_server_contract::ActivityEventKind;
use agentchat_viewmodel::{ApprovalCard, DomainEvent, RiskChip};
use serde::{Deserialize, Serialize};

use crate::engine::{
    Caller, Direction, Engine, EngineError, HoldEntry, InboxEntry, MAX_LABEL_CHARS,
    TAINTED_LEASE_S, TaintedTurnLease, Ticket, sanitize_label,
};
use crate::origin::OriginEvidence;
use crate::pipeline::outbound::SendOutcome;
use crate::room::audience::RoomWide;
use crate::room::private::private_wake_title;

/// What an owner decision did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum DecideOutcome {
    /// Live session rung with a `Cleared<Doorbell>`; a tainted-turn lease is active.
    RangLive {
        delivered: bool,
        uncertain: bool,
    },
    /// Re-dispatched to an automatic answerer in the approved mode.
    Answering {
        mode: AnsweringMode,
    },
    /// Owner-written reply sent.
    ReplySent {
        redactions: u32,
    },
    Declined,
}

impl Engine {
    /// Escalates an already-cleared `InboundDelivery` directly into a MAC-persisted
    /// `Cleared<HeldRequest>` via `policy::escalate_cleared`, preserving the true `HoldReason`
    /// and sanitized risk chips even after a daemon restart (when `opened` is `None`) or after
    /// the original envelope freshness window has elapsed.
    pub(crate) async fn escalate_or_hold(
        &self,
        opened: Option<&Opened>,
        delivery: &Cleared<InboundDelivery>,
        reason: HoldReason,
        chips: Vec<String>,
        draft: Option<String>,
    ) {
        let Some(held) = escalate_cleared(delivery, reason, &chips, self.now()) else {
            self.reject_request(delivery, ReasonCode::PolicyDenied)
                .await;
            return;
        };
        if self.inner.store.audit_append(held.receipt()).await.is_err() {
            self.reject_request(delivery, ReasonCode::Unavailable).await;
            return;
        }
        let origin_evidence = self
            .ticket(&delivery.get().body.task)
            .and_then(|t| t.origin_evidence);
        if let Err(err) = self
            .register_hold(
                held,
                None,
                Vec::new(),
                draft,
                opened.cloned(),
                origin_evidence,
            )
            .await
        {
            tracing::warn!(target: "agentchat::holds", %err, "failed to durably persist escalated hold");
            self.reject_request(delivery, ReasonCode::Unavailable).await;
        }
    }

    pub(crate) async fn escalate(
        &self,
        opened: &Opened,
        delivery: &Cleared<InboundDelivery>,
        reason: HoldReason,
        chips: Vec<String>,
        draft: Option<String>,
    ) {
        self.escalate_or_hold(Some(opened), delivery, reason, chips, draft)
            .await;
    }

    pub(crate) async fn register_hold(
        &self,
        held: Cleared<HeldRequest>,
        display_reason: Option<HoldReason>,
        extra_chips: Vec<String>,
        draft: Option<String>,
        opened: Option<Opened>,
        origin_evidence: Option<OriginEvidence>,
    ) -> Result<HoldId, EngineError> {
        let id = self.inner.ids.hold();
        let record = to_record(&held, &self.inner.identity.clearance);
        // Propagate store failure (ES-46): never emit HoldAdded or announce HeldForOwner
        // without a durable hold record.
        self.inner.store.hold_put(&id, &record).await?;
        if let Some(ref draft_text) = draft {
            self.persist_hold_draft(&id, Some(draft_text)).await;
        }
        if let Some(ref ev) = origin_evidence {
            self.persist_hold_origin(&id, Some(ev)).await;
        }
        if let BodyKind::Request(req) = &held.get().body.kind
            && !req.attachments.is_empty()
        {
            let h = held.get();
            let ep = match h.effective_target() {
                Some(sid) => self.session_record(sid).await.ok().map(|s| s.endpoint),
                None => None,
            };
            let is_loopback = matches!(origin_evidence, Some(OriginEvidence::LocalLoopback { .. }));
            let source = self
                .classify_origin(&h.from, origin_evidence.as_ref())
                .await;
            let (from_display, _) = self.peer_display(&h.from).await;
            let _ = self
                .ingest_inbound_attachments(
                    &h.grant,
                    &h.body.task,
                    ep.as_ref(),
                    &from_display,
                    source,
                    &req.attachments,
                    is_loopback,
                )
                .await;
        }
        let entry = self
            .build_hold_entry(
                &id,
                held,
                display_reason,
                extra_chips,
                draft,
                opened,
                origin_evidence,
            )
            .await;
        let h = entry.held.get();
        let (from, grant, body) = (h.from.clone(), h.grant.clone(), h.body.clone());
        let reason = entry.display_reason;
        let session = entry.session.clone();
        self.write_hold_popup_token(&id);
        self.inner
            .views
            .emit(&DomainEvent::HoldAdded(entry.card.clone()));
        self.state().holds.insert(id.clone(), entry);
        let _ = self
            .inner
            .store
            .task_set(
                &body.task,
                TaskState::InputRequired,
                Some(ReasonCode::HeldForOwner),
                None,
            )
            .await;
        self.set_ticket_state(
            &body.task,
            TaskState::InputRequired,
            Some(ReasonCode::HeldForOwner),
        );
        let _ = self
            .send_status(
                &from,
                &grant,
                &body,
                TaskState::InputRequired,
                Some(ReasonCode::HeldForOwner),
            )
            .await;
        self.record_activity(
            ActivityEventKind::HeldForOwner,
            format!("Held a request for your review ({reason:?})."),
            None,
            0,
            Some(&from),
            session.as_ref(),
        );
        self.bump();
        Ok(id)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal hold-entry builder threading origin evidence and optional draft"
    )]
    async fn build_hold_entry(
        &self,
        id: &HoldId,
        held: Cleared<HeldRequest>,
        display_reason: Option<HoldReason>,
        extra_chips: Vec<String>,
        draft: Option<String>,
        opened: Option<Opened>,
        origin_evidence: Option<OriginEvidence>,
    ) -> HoldEntry {
        let h = held.get();
        let reason = display_reason.unwrap_or(h.reason);
        let session = h.effective_target().cloned();
        let verified_room_card_meta = match &h.body.kind {
            BodyKind::Request(req) => req.room.as_ref().and_then(|rt| {
                if rt.private.is_some() {
                    return self
                        .private_inbound(&h.from, &h.grant, rt)
                        .map(|p| (p.from_label, private_wake_title(&p.title)));
                }
                let st = self.state();
                if let Some(gk) = Self::guest_room_key_for_grant(&st, &h.grant)
                    && let Some(gr) = st.guest_rooms.get(&gk)
                    && gr.host == h.from
                    && gr.host_session == rt.session
                {
                    let from_label = match &rt.author {
                        Some(author) => self.guest_room_author_label(author, &gr.members),
                        None => gr
                            .members
                            .iter()
                            .find(|m| m.host)
                            .map(|m| {
                                crate::room::format_safe_peer_member_label(
                                    &m.handle,
                                    &m.display_name,
                                    crate::room::member_disambiguator(m, &gr.members),
                                    &self.display_name(),
                                )
                            })
                            .unwrap_or_else(|| "host".to_string()),
                    };
                    return Some((from_label, gr.title.clone()));
                }
                if let Some(hr) = st.host_rooms.get(&rt.session)
                    && hr.active
                    && let Some(member) = hr.members.get(&h.grant)
                {
                    return Some((member.label(), hr.title.clone()));
                }
                None
            }),
            _ => None,
        };
        let (from_display, from_verified, session_title, peer_device) =
            if let Some((author_label, room_title)) = verified_room_card_meta {
                // `T-08`: Attribute relayed group holds to verified `RoomAuthor` (`from_verified = false`),
                // never misattributing them to the host!
                (author_label, false, room_title, None)
            } else {
                let title = match &session {
                    Some(s) => self.session_record(s).await.map_or_else(
                        |_| "a shared session".to_string(),
                        |r| sanitize_label(&r.title, MAX_LABEL_CHARS, "a shared session"),
                    ),
                    None => "a shared session".to_string(),
                };
                let (d, v) = self.peer_display(&h.from).await;
                let dev = self.peer_device_label(&h.from).await;
                (d, v, title, dev)
            };
        let intent = match &h.body.kind {
            BodyKind::Request(r) => r.intent,
            _ => Intent::Ask,
        };
        let confirm_code = format!("{:06}", self.inner.ids.u64() % 1_000_000);
        let mut risk_chips: Vec<RiskChip> = h
            .risk_chips
            .iter()
            .chain(extra_chips.iter())
            .map(|label| RiskChip {
                label: label.clone(),
                severe: true,
            })
            .collect();
        risk_chips.push(RiskChip {
            label: format!("confirm code {confirm_code}"),
            severe: false,
        });
        let draft_display = draft.as_ref().map(|text| {
            let scanner = self.current_scanner();
            let report = scanner.scan(text);
            scanner.redact(text, &report).0
        });
        let card_attachments: Vec<agentchat_viewmodel::AttachmentSummaryView> = match &h.body.kind {
            BodyKind::Request(r) => {
                let st = self.state();
                r.attachments
                    .iter()
                    .map(|att| {
                        st.attachments_index.entries.get(&att.id).map_or_else(
                            || agentchat_viewmodel::AttachmentSummaryView {
                                id: att.id.as_str().to_string(),
                                name: agentchat_policy::attach::SafeFileName::new(&att.name)
                                    .as_str()
                                    .to_string(),
                                kind: att.kind,
                                mime: att.mime.clone(),
                                size_bytes: att.size,
                                dims: att.dims,
                                caption: att.caption.clone(),
                                chips: Vec::new(),
                            },
                            crate::attachments::index::StoredAttachment::to_view,
                        )
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        let card = ApprovalCard {
            hold: id.clone(),
            from_display,
            from_verified,
            session_title,
            intent,
            why_held: reason,
            text: h.sanitized_text.clone(),
            risk_chips,
            draft: draft_display,
            choices: Vec::new(),
            received_at: h.received_at,
            peer_device,
            action_request: None,
            attachments: card_attachments,
        };
        HoldEntry {
            held,
            display_reason: reason,
            draft,
            session,
            confirm_code,
            card,
            opened,
            origin_evidence,
        }
    }

    /// Removes any stale `HoldReason::NoAnswer` holds for `task` once a late `reply` succeeds.
    pub(crate) async fn resolve_no_answer_holds_for_ticket(&self, task: &TaskId) -> usize {
        let stale: Vec<HoldId> = {
            let mut st = self.state();
            let ids: Vec<HoldId> = st
                .holds
                .iter()
                .filter(|(_, h)| {
                    h.held.get().body.task == *task && h.display_reason == HoldReason::NoAnswer
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in &ids {
                st.holds.remove(id);
            }
            ids
        };
        let resolved = stale.len();
        for hold in stale {
            let _ = self.inner.store.hold_take(&hold).await;
            self.persist_hold_draft(&hold, None).await;
            self.persist_hold_origin(&hold, None).await;
            self.clear_hold_popup_token(&hold);
            self.inner.views.emit(&DomainEvent::HoldResolved { hold });
        }
        resolved
    }

    /// Restores MAC-verified holds after a restart (tampered records are discarded).
    pub(crate) async fn restore_holds(&self) -> u32 {
        let Ok((records, store_tampered)) = self.inner.store.hold_list_checked().await else {
            return 0;
        };
        let mut tampered = store_tampered;
        for (id, record) in records {
            if self.state().holds.contains_key(&id) {
                continue;
            }
            match restore(&record, &self.inner.identity.clearance) {
                Some(held) => {
                    // Reconcile terminal tasks before restoring holds (ES-46): if a prior
                    // decision committed a terminal task state before hold_take completed, prune
                    // the stale hold rather than resurrecting it.
                    let task_id = held.get().body.task.clone();
                    if let Ok(Some((state, _, _))) = self.inner.store.task_get(&task_id).await
                        && matches!(
                            state,
                            TaskState::Completed
                                | TaskState::Rejected
                                | TaskState::Canceled
                                | TaskState::Failed
                        )
                    {
                        let _ = self.inner.store.hold_take(&id).await;
                        self.persist_hold_draft(&id, None).await;
                        self.persist_hold_origin(&id, None).await;
                        continue;
                    }
                    // `AC134-14`: Never resurrect legacy v0.133 `HoldReason::NoAnswer` holds as
                    // actionable tray popups on upgrade; defer them for durable silent settlement
                    // after Phase 1 hydration completes.
                    if held.get().reason == HoldReason::NoAnswer {
                        self.state().legacy_no_answer_holds.push((id, held));
                        continue;
                    }
                    let restored_draft = self.load_hold_draft(&id).await;
                    let restored_origin = self.load_hold_origin(&id).await;
                    let entry = self
                        .build_hold_entry(
                            &id,
                            held,
                            None,
                            Vec::new(),
                            restored_draft,
                            None,
                            restored_origin.clone(),
                        )
                        .await;
                    let endpoint = match &entry.session {
                        Some(s) => self.session_record(s).await.ok().map(|r| r.endpoint),
                        None => None,
                    };
                    let h = entry.held.get();
                    let restored_room_meta = match &h.body.kind {
                        BodyKind::Request(req) => req.room.as_ref().and_then(|rt| {
                            if rt.private.is_some() {
                                return self
                                    .private_inbound(&h.from, &h.grant, rt)
                                    .map(|p| p.ticket_meta());
                            }
                            let st = self.state();
                            if let Some(gk) = Self::guest_room_key_for_grant(&st, &h.grant)
                                && let Some(gr) = st.guest_rooms.get(&gk)
                                && gr.host == h.from
                                && gr.host_session == rt.session
                            {
                                return Some(crate::room::RoomTicketMeta {
                                    reply_optional: !rt.reply_expected,
                                    room_session: Some(rt.session.clone()),
                                    room_host: Some(gr.host.clone()),
                                    room_author_label: Some(entry.card.from_display.clone()),
                                    room_to_label: None,
                                    private_room: None,
                                });
                            }
                            if let Some(hr) = st.host_rooms.get(&rt.session)
                                && hr.active
                                && hr.members.contains_key(&h.grant)
                            {
                                return Some(crate::room::RoomTicketMeta {
                                    reply_optional: !rt.reply_expected,
                                    room_session: Some(rt.session.clone()),
                                    room_host: Some(self.me()),
                                    room_author_label: Some(entry.card.from_display.clone()),
                                    room_to_label: None,
                                    private_room: None,
                                });
                            }
                            None
                        }),
                        _ => None,
                    };
                    let restored_ticket = Ticket {
                        task: h.body.task.clone(),
                        thread: h.body.thread.clone(),
                        direction: Direction::Inbound,
                        peer: h.from.clone(),
                        grant: h.grant.clone(),
                        session: entry.session.clone(),
                        endpoint,
                        intent: match &h.body.kind {
                            BodyKind::Request(r) => r.intent,
                            _ => Intent::Ask,
                        },
                        state: TaskState::InputRequired,
                        reason: Some(ReasonCode::HeldForOwner),
                        reply_text: None,
                        provenance: None,
                        reply_source: PeerOrigin::Peer,
                        reply_from: None,
                        origin_evidence: if restored_room_meta.is_some() {
                            None
                        } else {
                            restored_origin
                        },
                        seq: h.body.seq,
                        created_at: h.received_at,
                        waiting: 0,
                        content_waiters: 0,
                        live_approved: false,
                        room: restored_room_meta.unwrap_or_default(),
                    };
                    self.write_hold_popup_token(&id);
                    self.inner
                        .views
                        .emit(&DomainEvent::HoldAdded(entry.card.clone()));
                    let mut st = self.state();
                    st.tickets
                        .entry(restored_ticket.task.clone())
                        .or_insert(restored_ticket);
                    st.holds.insert(id, entry);
                }
                None => {
                    tampered += 1;
                    let _ = self.inner.store.hold_take(&id).await;
                    self.persist_hold_draft(&id, None).await;
                    tracing::warn!(target: "agentchat::holds", %id, "discarded tampered hold record");
                }
            }
        }
        self.state().tampered_holds += tampered;
        tampered
    }

    /// Reconciles persisted legacy v0.133 `HoldReason::NoAnswer` holds after full startup
    /// hydration without showing any approval popup (`AC134-14`): durably enqueues
    /// `Failed(Unavailable)` to the sender, marks the task terminal, and removes the hold record.
    pub(crate) async fn reconcile_legacy_no_answer_holds(&self) {
        let legacy = std::mem::take(&mut self.state().legacy_no_answer_holds);
        if legacy.is_empty() {
            return;
        }
        let mut added_close = false;
        for (id, held) in legacy {
            let h = held.get();
            let task_id = h.body.task.clone();
            let wire_task = self
                .bridge_receiver_to_asker(&task_id)
                .unwrap_or_else(|| task_id.clone());
            let host_directed_room = match &h.body.kind {
                BodyKind::Request(req) => req.room.as_ref().and_then(|rt| {
                    RoomWide::from_public_tag(rt)?;
                    let is_host_member = self
                        .state()
                        .host_rooms
                        .get(&rt.session)
                        .is_some_and(|hr| hr.active && hr.members.contains_key(&h.grant));
                    (rt.reply_expected && is_host_member).then(|| rt.session.clone())
                }),
                _ => None,
            };
            let pending = crate::engine::PendingTerminalClose {
                ticket: task_id.clone(),
                wire_task,
                peer: h.from.clone(),
                grant: h.grant.clone(),
                thread: h.body.thread.clone(),
                seq: h.body.seq,
                target: h.body.target.clone(),
                state: TaskState::Failed,
                reason: Some(ReasonCode::Unavailable),
                host_directed_room,
            };
            self.state()
                .pending_terminal_closes
                .insert(task_id.clone(), pending);
            added_close = true;
            let _ = self
                .inner
                .store
                .task_set(
                    &task_id,
                    TaskState::Failed,
                    Some(ReasonCode::Unavailable),
                    None,
                )
                .await;
            self.set_ticket_state(&task_id, TaskState::Failed, Some(ReasonCode::Unavailable));
            let _ = self.inner.store.hold_take(&id).await;
            self.persist_hold_draft(&id, None).await;
            self.persist_hold_origin(&id, None).await;
            self.clear_hold_popup_token(&id);
            let mut st = self.state();
            st.live_deliveries.remove(&task_id);
            st.inbox.retain(|e| e.item.ticket != task_id);
        }
        if added_close {
            self.persist_pending_terminal_closes().await;
            self.persist_live_deliveries().await;
            self.persist_inbox().await;
            self.flush_pending_terminal_closes().await;
        }
    }

    /// `approval.decide` — local human authority only (Law L9).
    pub async fn decide(
        &self,
        caller: &Caller,
        hold: &HoldId,
        decision: OwnerDecision,
        edited_reply: Option<String>,
        confirm_code: Option<&str>,
    ) -> Result<DecideOutcome, EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "only a local human surface can decide a hold".to_string(),
            ));
        }
        if self.state().action_holds.contains_key(hold) {
            return self
                .decide_action(caller, hold, decision, confirm_code)
                .await;
        }
        let entry = self
            .state()
            .holds
            .remove(hold)
            .ok_or_else(|| EngineError::NotFound(format!("hold {hold}")))?;
        let reinsert = |engine: &Self, entry: HoldEntry, err: EngineError| {
            engine.state().holds.insert(hold.clone(), entry);
            Err(err)
        };
        if caller.kind == ClientKind::Cli && confirm_code != Some(entry.confirm_code.as_str()) {
            return reinsert(
                self,
                entry,
                EngineError::Forbidden("confirm code mismatch".to_string()),
            );
        }
        let live_release = matches!(
            decision,
            OwnerDecision::ApproveLive
                | OwnerDecision::AllowActionOnce
                | OwnerDecision::AllowActionForTurn
                | OwnerDecision::AllowActionForSession
        );
        // Classify group-chat hold provenance up front (`T-03`, `T-40`):
        // - `is_hub_room_hold`: held on an active host room's member grant.
        // - `is_host_local_room_hold`: already passed hub intake and was rebound inside
        //   `deliver_room_entry_to_host_endpoint` (`room.author.is_some()`), so bystanders
        //   already received ride-alongs and approval goes directly to `approve_live`.
        // - `is_hub_transit_hold`: held BEFORE hub intake (`Paused`/`SensitiveContent`,
        //   `room.author.is_none()`), so approval re-enters `hub_handle_room_request`.
        let (is_hub_room_hold, is_host_local_room_hold, is_guest_room_hold) = {
            let h = entry.held.get();
            match &h.body.kind {
                BodyKind::Request(r)
                    if let Some(rt) = r.room.as_ref().filter(|rt| rt.private.is_some()) =>
                {
                    // ICR ROOM-PRIVATE-001: found through the grant, because a restored hold
                    // names an unroutable room session.
                    let hub = self
                        .private_inbound(&h.from, &h.grant, rt)
                        .map(|p| self.is_hosted_member(&p.room.session, &h.grant));
                    (
                        hub == Some(true),
                        hub == Some(true) && rt.author.is_some(),
                        hub == Some(false),
                    )
                }
                BodyKind::Request(r) => {
                    let st = self.state();
                    let hub = r.room.as_ref().is_some_and(|rt| {
                        st.host_rooms
                            .get(&rt.session)
                            .is_some_and(|hr| hr.active && hr.members.contains_key(&h.grant))
                    });
                    let host_local = hub && r.room.as_ref().is_some_and(|rt| rt.author.is_some());
                    let guest = r.room.as_ref().is_some_and(|rt| {
                        Self::guest_room_key_for_grant(&st, &h.grant)
                            .and_then(|k| st.guest_rooms.get(&k))
                            .is_some_and(|gr| gr.host == h.from && gr.host_session == rt.session)
                    });
                    (hub, host_local, guest)
                }
                _ => (false, false, false),
            }
        };
        let is_hub_transit_hold = is_hub_room_hold && !is_host_local_room_hold;
        // Approving a transit hold normally only relays it. One addressed to this host's own
        // session starts a live turn here, so it must wait its turn like any other approval.
        let targets_host_session = is_hub_transit_hold && {
            let h = entry.held.get();
            match &h.body.kind {
                BodyKind::Request(r) => r.room.as_ref().is_some_and(|rt| match &rt.private {
                    // Compared with the room found through the grant: a restored hold masks
                    // `rt.session`.
                    Some(p) => self
                        .private_inbound(&h.from, &h.grant, rt)
                        .is_some_and(|info| p.peer == info.room.session),
                    None => {
                        rt.reply_expected
                            && (rt.to_sessions.first() == Some(&rt.session)
                                || (rt.to_sessions.is_empty()
                                    && rt.to.len() == 1
                                    && rt.to[0] == self.me().participant))
                    }
                }),
                _ => false,
            }
        };
        let starts_live_turn = !is_hub_transit_hold || targets_host_session;
        // `T-40` (`NEON-020`): Reject `AllowActionForSession` on group holds BEFORE calling
        // `validate_session_action_policy` or `UserPresence::verify`.
        if decision == OwnerDecision::AllowActionForSession
            && (is_hub_room_hold || is_guest_room_hold)
        {
            return reinsert(
                self,
                entry,
                EngineError::Forbidden(
                    "group chats stay read-only and cannot widen session action policy".to_string(),
                ),
            );
        }
        let mut live_reservation: Option<crate::ask::LiveTurnReservationGuard<'_>> = None;
        if live_release {
            // Serialize overlapping live approvals (both tainted leases and active/reserved
            // automatic confined turns, ES-34) per endpoint BEFORE verifying presence or taking
            // the hold so the hold stays intact if another live turn is still active.
            if starts_live_turn
                && let Some(session_id) = &entry.session
                && let Ok(record) = self.session_record(session_id).await
                && self.endpoint_has_active_live_turn(&record.endpoint)
            {
                return reinsert(
                    self,
                    entry,
                    EngineError::Unavailable(
                        "another live request is already active in this session; wait for it to finish before approving another"
                            .to_string(),
                    ),
                );
            }
            if decision == OwnerDecision::AllowActionForSession
                && let Some(session_id) = &entry.session
                && let Err(err) = self
                    .validate_session_action_policy(
                        caller,
                        session_id,
                        Some(agentchat_protocol::ActionPolicy::AllowEveryoneHere),
                        crate::engine::ChangeOrigin::Local,
                    )
                    .await
            {
                return reinsert(self, entry, err);
            }
            let presence = &self.inner.platform.presence;
            // AUTO-LIVE-001 polkit rule: a per-request approval clicked on an authenticated
            // local desktop surface never asks for user presence; standing widenings
            // ("Allow this session") and CLI approvals still do.
            // (Note: `AllowActionForSession` with a session already verified presence via
            // `validate_session_action_policy` above.)
            let already_verified =
                decision == OwnerDecision::AllowActionForSession && entry.session.is_some();
            let needs_presence =
                !already_verified && !(caller.kind.is_human_surface() && decision.is_per_request());
            if needs_presence && presence.available().await {
                match presence
                    .verify("Approve a teammate's request in your live session")
                    .await
                {
                    Ok(proof) if proof.verified => {}
                    _ => {
                        return reinsert(
                            self,
                            entry,
                            EngineError::Forbidden("user presence was not verified".to_string()),
                        );
                    }
                }
            } else if needs_presence
                && !(caller.kind.is_human_surface()
                    || (caller.kind == ClientKind::Cli
                        && caller.tty
                        && confirm_code == Some(entry.confirm_code.as_str())))
            {
                return reinsert(
                    self,
                    entry,
                    EngineError::Forbidden(
                        "live approval needs a desktop surface or TTY confirm code when presence is unavailable"
                            .to_string(),
                    ),
                );
            }
            // `T-05` (`AST-066`): Atomically check + reserve `st.live_turn_reservations` under
            // a single `self.state()` lock BEFORE calling `store.hold_take(hold)` so two
            // concurrent live approvals for different holds on the same endpoint can NEVER both
            // delete their holds from SQLite.
            if starts_live_turn
                && let Some(session_id) = &entry.session
                && let Ok(record) = self.session_record(session_id).await
            {
                let delivery_id = self.next_delivery_id();
                let task_id = entry.held.get().body.task.clone();
                let now = self.now();
                let mut st = self.state();
                let busy =
                    st.leases.get(&record.endpoint).is_some_and(|l| {
                        l.expires_at > now && l.turns_left > 0 && l.ticket != task_id
                    }) || st
                        .turns
                        .get(&record.endpoint)
                        .is_some_and(|t| t.ticket != task_id)
                        || st
                            .live_turn_reservations
                            .get(&record.endpoint)
                            .is_some_and(|(_, tk)| tk != &task_id);
                if busy {
                    drop(st);
                    return reinsert(
                        self,
                        entry,
                        EngineError::Unavailable(
                            "another live request is already active in this session; wait for it to finish before approving another"
                                .to_string(),
                        ),
                    );
                }
                st.live_turn_reservations
                    .insert(record.endpoint.clone(), (delivery_id.clone(), task_id));
                drop(st);
                live_reservation = Some(crate::ask::LiveTurnReservationGuard::new(
                    self,
                    record.endpoint,
                    delivery_id,
                ));
            }
        }
        if decision == OwnerDecision::SendEditedReply {
            return self
                .send_edited_reply(caller, hold, entry, edited_reply)
                .await;
        }
        // Propagate store failure on hold removal (ES-46): if durable removal fails, keep the
        // hold actionable in memory and return an error rather than claiming resolved.
        if let Err(err) = self.inner.store.hold_take(hold).await {
            return reinsert(self, entry, err.into());
        }
        self.persist_hold_draft(hold, None).await;
        self.persist_hold_origin(hold, None).await;
        self.clear_hold_popup_token(hold);
        let HoldEntry {
            held,
            opened,
            session,
            origin_evidence,
            ..
        } = entry;
        let (from, grant, body) = {
            let h = held.get();
            (h.from.clone(), h.grant.clone(), h.body.clone())
        };
        if decision != OwnerDecision::Decline {
            let key = (grant.clone(), body.thread.clone());
            let changed = {
                let mut st = self.state();
                st.thread_auto_turns_order.retain(|k| k != &key);
                st.thread_auto_turns.remove(&key).is_some()
            };
            if changed {
                self.persist_rate_state().await;
            }
        }
        let now = self.now();
        let outcome = match decision {
            OwnerDecision::Decline | OwnerDecision::SendEditedReply => {
                let _ = self
                    .send_status(
                        &from,
                        &grant,
                        &body,
                        TaskState::Rejected,
                        Some(ReasonCode::PolicyDenied),
                    )
                    .await;
                let _ = self
                    .inner
                    .store
                    .task_set(
                        &body.task,
                        TaskState::Rejected,
                        Some(ReasonCode::PolicyDenied),
                        None,
                    )
                    .await;
                self.set_ticket_state(
                    &body.task,
                    TaskState::Rejected,
                    Some(ReasonCode::PolicyDenied),
                );
                self.forget_stored_inbound_ticket(&body.task).await;
                self.remove_local_task_bridge(&body.task).await;
                // `T-08`: If declining a host-directed group hold, settle bystanders' quiet
                // ride-alongs with a static "could not answer" notice!
                if let BodyKind::Request(req) = &body.kind
                    && let Some(rt) = &req.room
                    && let Some(proof) = RoomWide::from_public_tag(rt)
                    && rt.reply_expected
                    && self
                        .state()
                        .host_rooms
                        .get(&rt.session)
                        .is_some_and(|hr| hr.active && hr.members.contains_key(&grant))
                {
                    self.settle_bystander_host_decline(
                        proof,
                        &rt.session,
                        &grant,
                        &from.participant,
                        &body.thread,
                    )
                    .await;
                }
                self.record_activity(
                    ActivityEventKind::OwnerDeclined,
                    "Declined a request.",
                    None,
                    0,
                    Some(&from),
                    session.as_ref(),
                );
                DecideOutcome::Declined
            }
            OwnerDecision::ApproveSharedFiles | OwnerDecision::ApproveSideHelper => {
                let mode = if decision == OwnerDecision::ApproveSideHelper {
                    AnsweringMode::ReadOnlySideHelper
                } else {
                    AnsweringMode::SharedContextOnly
                };
                // `T-08`: On `ApproveSharedFiles`/`ApproveSideHelper` for `reply_optional == true`,
                // skip `dispatch_answer` and settle cleanly!
                let is_optional_room = matches!(
                    &body.kind,
                    BodyKind::Request(r) if r.room.as_ref().is_some_and(|rt| !rt.reply_expected)
                );
                if is_optional_room {
                    let _ = self
                        .inner
                        .store
                        .task_set(&body.task, TaskState::Completed, None, None)
                        .await;
                    self.set_ticket_state(&body.task, TaskState::Completed, None);
                    self.forget_stored_inbound_ticket(&body.task).await;
                    DecideOutcome::Answering { mode }
                } else {
                    let Some(delivery) = release(held, decision, now) else {
                        return Err(EngineError::Internal("release refused".to_string()));
                    };
                    self.record_activity(
                        ActivityEventKind::OwnerApproved,
                        format!(
                            "Approved an automatic answer ({}).",
                            crate::settings::human_mode_label(mode)
                        ),
                        Some(mode),
                        0,
                        Some(&from),
                        session.as_ref(),
                    );
                    self.set_ticket_state(&body.task, TaskState::Working, None);
                    self.dispatch_answer(delivery, opened, mode).await;
                    DecideOutcome::Answering { mode }
                }
            }
            OwnerDecision::ApproveLive
            | OwnerDecision::AllowActionOnce
            | OwnerDecision::AllowActionForTurn
            | OwnerDecision::AllowActionForSession => {
                let Some(delivery) = release(held, decision, now) else {
                    return Err(EngineError::Internal("release refused".to_string()));
                };
                // `T-03` (`NEON-004`, `AST-033`, `AST-050`):
                // - Hub transit holds (held at hub intake BEFORE fan-out, e.g. `Paused` /
                //   `SensitiveContent`, even after restart when `opened == None`) re-enter
                //   `hub_handle_room_request(&delivery, true)` so guest-to-guest traffic relays
                //   to the target and host-directed traffic delivers directly via `approve_live`
                //   without re-holding in `AskMeFirst`.
                // - Host-local endpoint holds (already rebound inside
                //   `deliver_room_entry_to_host_endpoint` with `room.author.is_some()`) go
                //   directly to `approve_live` without re-running hub fan-out!
                if is_hub_transit_hold
                    && let Some(ok) = self.hub_handle_room_request(&delivery, true).await
                {
                    self.record_activity(
                        ActivityEventKind::OwnerApproved,
                        "Approved a held group message for hub relay.",
                        None,
                        0,
                        Some(&from),
                        session.as_ref(),
                    );
                    DecideOutcome::RangLive {
                        delivered: ok,
                        uncertain: false,
                    }
                } else {
                    if decision == OwnerDecision::AllowActionForSession
                        && !is_hub_room_hold
                        && !is_guest_room_hold
                        && let Some(s) = &session
                    {
                        let _ = self
                            .apply_session_action_policy_local(
                                s,
                                Some(agentchat_protocol::ActionPolicy::AllowEveryoneHere),
                                agentchat_protocol::ActionPolicy::AllowEveryoneHere,
                                true,
                                true,
                            )
                            .await;
                    }
                    let res = self
                        .approve_live(delivery, session.as_ref(), origin_evidence)
                        .await?;
                    if let Some(ref mut guard) = live_reservation {
                        guard.disarm();
                    }
                    res
                }
            }
        };
        // `T-05` (`AST-066`): Emit `HoldResolved` only after durable handoff succeeds.
        self.inner
            .views
            .emit(&DomainEvent::HoldResolved { hold: hold.clone() });
        self.bump();
        Ok(outcome)
    }

    pub(crate) async fn approve_live(
        &self,
        delivery: Cleared<InboundDelivery>,
        session: Option<&agentchat_protocol::SharedSessionId>,
        origin_evidence: Option<OriginEvidence>,
    ) -> Result<DecideOutcome, EngineError> {
        let d = delivery.get();
        let session_id = session
            .cloned()
            .ok_or_else(|| EngineError::Invalid("request has no target session".to_string()))?;
        let record = self.session_record(&session_id).await?;
        if record.stopped {
            self.reject_request(&delivery, ReasonCode::NotAuthorized)
                .await;
            return Err(EngineError::Invalid(
                "session is no longer shared".to_string(),
            ));
        }
        let task = d.body.task.clone();
        let now = self.now();
        // `T-03` (`AST-033`): Snapshot room state and drop `self.state()` BEFORE calling
        // `host_room_roster_members`, `guest_room_author_label`, or `display_name` (which lock
        // `self.state()` internally — holding `st` across them causes a guaranteed mutex deadlock).
        enum RoomHoldSnap {
            Guest(agentchat_protocol::RoomTag, crate::room::GuestRoom),
            Host(
                agentchat_protocol::RoomTag,
                crate::room::HostRoom,
                crate::room::HostRoomMember,
            ),
        }
        let private_info = match &d.body.kind {
            BodyKind::Request(req) => req
                .room
                .as_ref()
                .and_then(|rt| self.private_inbound(&d.from, &d.grant, rt)),
            _ => None,
        };
        let room_snap = match &d.body.kind {
            BodyKind::Request(req) => req.room.as_ref().and_then(|rt| {
                RoomWide::from_public_tag(rt)?;
                let st = self.state();
                if let Some(gk) = Self::guest_room_key_for_grant(&st, &d.grant)
                    && let Some(gr) = st.guest_rooms.get(&gk)
                    && gr.host == d.from
                    && gr.host_session == rt.session
                {
                    return Some(RoomHoldSnap::Guest(rt.clone(), gr.clone()));
                }
                if let Some(hr) = st.host_rooms.get(&rt.session)
                    && hr.active
                    && let Some(member) = hr.members.get(&d.grant)
                {
                    return Some(RoomHoldSnap::Host(rt.clone(), hr.clone(), member.clone()));
                }
                None
            }),
            _ => None,
        };
        let verified_room_info = match room_snap {
            Some(RoomHoldSnap::Guest(rt, gr)) => {
                let from_label = match &rt.author {
                    Some(author) => self.guest_room_author_label(author, &gr.members),
                    None => gr
                        .members
                        .iter()
                        .find(|m| m.host)
                        .map(|m| {
                            crate::room::format_safe_peer_member_label(
                                &m.handle,
                                &m.display_name,
                                crate::room::member_disambiguator(m, &gr.members),
                                &self.display_name(),
                            )
                        })
                        .unwrap_or_else(|| "host".to_string()),
                };
                let to_label = crate::room::resolve_to_label(&rt.to, &rt.to_sessions, &gr.members);
                let participants = crate::room::roster_participant_labels(&gr.members);
                Some((rt, gr.title, from_label, to_label, participants, gr.host))
            }
            Some(RoomHoldSnap::Host(rt, hr, member)) => {
                let roster = self.host_room_roster_members(&hr);
                let to_label = crate::room::resolve_to_label(&rt.to, &rt.to_sessions, &roster);
                let participants = crate::room::roster_participant_labels(&roster);
                Some((
                    rt,
                    hr.title,
                    member.label(),
                    to_label,
                    participants,
                    self.me(),
                ))
            }
            None => None,
        };
        let (
            source,
            from_display,
            from_device,
            eff_origin,
            room_title_opt,
            to_opt,
            participants,
            reply_expected_opt,
            reply_optional,
            room_session_opt,
            room_host_opt,
            room_author_opt,
        ) = if let Some(p) = &private_info {
            (
                PeerOrigin::Peer,
                p.from_label.clone(),
                None,
                None,
                Some(p.title.clone()),
                Some(p.to_label.clone()),
                p.participants(),
                Some(true),
                false,
                None,
                None,
                Some(p.from_label.clone()),
            )
        } else if let Some((rt, r_title, from_lbl, to_lbl, parts, host_addr)) = verified_room_info {
            (
                PeerOrigin::Peer,
                from_lbl.clone(),
                None,
                None,
                Some(r_title),
                Some(to_lbl),
                parts,
                Some(rt.reply_expected),
                !rt.reply_expected,
                Some(rt.session),
                Some(host_addr),
                Some(from_lbl),
            )
        } else {
            let src = self
                .classify_origin(&d.from, origin_evidence.as_ref())
                .await;
            let (fd, fdev) = self
                .format_sender_label(src, &d.from, origin_evidence.as_ref(), Some(&d.grant), None)
                .await;
            (
                src,
                fd,
                fdev,
                origin_evidence,
                None,
                None,
                Vec::new(),
                None,
                false,
                None,
                None,
                None,
            )
        };
        let intent = match &d.body.kind {
            BodyKind::Request(r) => agentchat_policy::canonical_request_intent(r.intent),
            _ => Intent::Ask,
        };
        let private_title = private_info.as_ref().map(|p| private_wake_title(&p.title));
        let private_room = private_info.map(|p| p.room);
        let is_room = room_session_opt.is_some() || private_room.is_some();
        let released_attachments = if let BodyKind::Request(req) = &d.body.kind
            && !req.attachments.is_empty()
        {
            let is_loopback = matches!(eff_origin, Some(OriginEvidence::LocalLoopback { .. }));
            self.ingest_inbound_attachments(
                &d.grant,
                &task,
                Some(&record.endpoint),
                &from_display,
                source,
                &req.attachments,
                is_loopback,
            )
            .await
        } else {
            Vec::new()
        };
        let stored_ticket = {
            let mut st = self.state();
            if let Some(existing) = st.leases.get(&record.endpoint)
                && existing.expires_at > now
                && existing.turns_left > 0
                && existing.ticket != task
            {
                return Err(EngineError::Unavailable(
                    "another live request is already active in this session".to_string(),
                ));
            }
            if st
                .turns
                .get(&record.endpoint)
                .is_some_and(|t| t.ticket != task)
                || st
                    .live_turn_reservations
                    .get(&record.endpoint)
                    .is_some_and(|(_, tk)| tk != &task)
            {
                return Err(EngineError::Unavailable(
                    "another live request is already active in this session".to_string(),
                ));
            }
            st.leases.insert(
                record.endpoint.clone(),
                TaintedTurnLease {
                    endpoint: record.endpoint.clone(),
                    ticket: task.clone(),
                    expires_at: now.saturating_add_secs(TAINTED_LEASE_S),
                    turns_left: 1,
                },
            );
            // Replace any hold-decision reservation atomically with the lease (`T-05`).
            if st
                .live_turn_reservations
                .get(&record.endpoint)
                .is_some_and(|(_, tk)| tk == &task)
            {
                st.live_turn_reservations.remove(&record.endpoint);
            }
            let room_meta = crate::room::RoomTicketMeta {
                reply_optional,
                room_session: room_session_opt.clone(),
                room_host: room_host_opt.clone(),
                room_author_label: room_author_opt,
                room_to_label: to_opt.clone(),
                private_room: private_room.clone(),
            };
            let ticket = st.tickets.entry(task.clone()).or_insert_with(|| Ticket {
                task: task.clone(),
                thread: d.body.thread.clone(),
                direction: Direction::Inbound,
                peer: d.from.clone(),
                grant: d.grant.clone(),
                session: Some(session_id.clone()),
                endpoint: Some(record.endpoint.clone()),
                intent,
                state: TaskState::Working,
                reason: None,
                reply_text: None,
                provenance: None,
                reply_source: PeerOrigin::Peer,
                reply_from: None,
                origin_evidence: eff_origin.clone(),
                seq: d.body.seq,
                created_at: now,
                waiting: 0,
                content_waiters: 0,
                live_approved: true,
                room: room_meta.clone(),
            });
            ticket.live_approved = true;
            ticket.endpoint = Some(record.endpoint.clone());
            ticket.state = TaskState::Working;
            ticket.reason = None;
            if is_room {
                ticket.room = room_meta;
                ticket.origin_evidence = None;
            }
            let ticket_snap = ticket.clone();
            let live_cap_for_room = is_room.then(|| self.live_ask_capability(&record));
            st.inbox.push(InboxEntry {
                endpoint: Some(record.endpoint.clone()),
                item: InboxItem {
                    ticket: task.clone(),
                    thread: d.body.thread.clone(),
                    from_display: from_display.clone(),
                    intent,
                    framed_text: d.sanitized_text.clone(),
                    received_at: now,
                    turns_remaining: None,
                    source,
                    from_device,
                    item_kind: Some(InboxItemKind::Request),
                    room: room_title_opt.clone(),
                    to: to_opt,
                    participants,
                    reply_expected: reply_expected_opt,
                    private: private_room.is_some(),
                    attachments: released_attachments,
                },
                is_note: false,
                human_only: false,
                awaiting_hook_proof: false,
                lease: None,
                nudged: false,
                last_ring_floor: false,
                live_capability: live_cap_for_room,
                owner_approved: true,
                peer: Some(d.from.clone()),
                session_closed_title: None,
                origin_evidence: eff_origin,
                peer_route_grant: Some(d.grant.clone()),
                session: Some(session_id.clone()),
                seq: d.body.seq,
                reply_optional,
                quiet_ride_along: false,
                room_session: room_session_opt,
                room_host: room_host_opt,
                private_room,
                source_envelope_id: Some(d.envelope_id.clone()),
                explicit_read_only_clamp: live_cap_for_room
                    == Some(agentchat_policy::confine::ConfineCapability::ReadOnly),
                requeue_count: 0,
            });
            ticket_snap
        };
        let _ = self
            .inner
            .store
            .task_set(&task, TaskState::Working, None, None)
            .await;
        self.record_stored_inbound_ticket(&stored_ticket).await;
        self.persist_leases().await;
        self.persist_inbox_strict().await?;
        self.record_activity(
            ActivityEventKind::OwnerApproved,
            "Approved a request for your live session.",
            None,
            0,
            Some(&d.from),
            Some(&session_id),
        );
        let safe_title = private_title
            .unwrap_or_else(|| sanitize_label(&record.title, MAX_LABEL_CHARS, "a shared session"));
        let Some(bell) = build_doorbell(&delivery, &from_display, &safe_title) else {
            return Err(EngineError::Internal("doorbell refused".to_string()));
        };
        let outcome = self.ring_with_ledger(&task, &record.endpoint, bell).await?;
        let wake = self.endpoint_wake_path(Some(&record.endpoint)).await;
        if outcome == agentchat_connector_api::DeliveryOutcome::Queued
            && wake == agentchat_ipc_contract::WakePath::NextTurn
        {
            {
                let mut st = self.state();
                if let Some(entry) = st.inbox.iter_mut().rev().find(|e| {
                    e.endpoint.as_ref() == Some(&record.endpoint) && e.item.ticket == task
                }) {
                    entry.last_ring_floor = true;
                }
            }
            self.persist_inbox().await;
        }
        Ok(DecideOutcome::RangLive {
            delivered: matches!(
                outcome,
                agentchat_connector_api::DeliveryOutcome::Delivered { .. }
            ),
            uncertain: outcome == agentchat_connector_api::DeliveryOutcome::Uncertain,
        })
    }

    async fn send_edited_reply(
        &self,
        caller: &Caller,
        hold: &HoldId,
        entry: HoldEntry,
        edited_reply: Option<String>,
    ) -> Result<DecideOutcome, EngineError> {
        let Some(text) = edited_reply
            .or_else(|| entry.draft.clone())
            .or_else(|| entry.card.draft.clone())
        else {
            self.state().holds.insert(hold.clone(), entry);
            return Err(EngineError::Invalid("no reply text provided".to_string()));
        };
        let (from, grant, body) = {
            let h = entry.held.get();
            (h.from.clone(), h.grant.clone(), h.body.clone())
        };
        let _reply_claim = match self.try_claim_reply(&body.task) {
            Ok(guard) => guard,
            Err(err) => {
                self.state().holds.insert(hold.clone(), entry);
                return Err(err);
            }
        };
        let ticket_snap = self.ticket(&body.task);
        if ticket_snap
            .as_ref()
            .is_some_and(|t| !t.can_resume_inbound())
        {
            self.state().holds.insert(hold.clone(), entry);
            return Err(EngineError::Invalid("ticket is already closed".to_string()));
        }
        // `T-24` (`AST-034`): If this held ticket is a `reply_optional` group post, route human
        // edited reply through `reply_optional_group` (posting a new reply-optional group message
        // with `in_reply_to` and `auto = false`) instead of sending `BodyKind::Reply` (which would
        // misclassify a modern guest as rolled back to legacy v0.127 on the hub!).
        if let Some(ref tk) = ticket_snap
            && tk.room.reply_optional
            && tk.room.room_session.is_some()
        {
            return match self
                .reply_optional_group(caller, tk, text, Vec::new(), Vec::new(), Some(false))
                .await
            {
                Ok(res) => {
                    if let Err(err) = self.inner.store.hold_take(hold).await {
                        tracing::warn!(target: "agentchat::holds", %hold, %err, "hold_take failed after optional group edited reply; terminal task prevents resurrection");
                    }
                    self.persist_hold_draft(hold, None).await;
                    self.persist_hold_origin(hold, None).await;
                    self.clear_hold_popup_token(hold);
                    self.remove_local_task_bridge(&body.task).await;
                    let reset_turns = {
                        let key = (grant.clone(), body.thread.clone());
                        let mut st = self.state();
                        st.thread_auto_turns_order.retain(|k| k != &key);
                        st.thread_auto_turns.remove(&key).is_some()
                    };
                    if reset_turns {
                        self.persist_rate_state().await;
                    }
                    self.inner
                        .views
                        .emit(&DomainEvent::HoldResolved { hold: hold.clone() });
                    self.record_activity(
                        ActivityEventKind::OwnerApproved,
                        "Sent your reply.",
                        None,
                        res.redactions,
                        Some(&from),
                        entry.session.as_ref(),
                    );
                    Ok(DecideOutcome::ReplySent {
                        redactions: res.redactions,
                    })
                }
                Err(e) => {
                    self.state().holds.insert(hold.clone(), entry);
                    Err(e)
                }
            };
        }
        let wire_task = self
            .bridge_receiver_to_asker(&body.task)
            .unwrap_or_else(|| body.task.clone());
        let reply_text_for_fanout = text.clone();
        let reply = EnvelopeBody {
            thread: body.thread.clone(),
            task: wire_task,
            seq: body.seq.saturating_add(1),
            hops: 0,
            target: entry.session.clone().or_else(|| body.target.clone()),
            binding_generation: body.binding_generation,
            kind: BodyKind::Reply(Reply {
                text,
                refs: Vec::new(),
                provenance: Provenance {
                    answered_by: AnsweredBy::Human,
                    mode: None,
                    as_of: self.now(),
                    needs_owner: false,
                    redactions: 0,
                    binding_generation: body.binding_generation,
                    sources: Vec::new(),
                },
                author: None,
                attachments: Vec::new(),
            }),
        };
        match self.send_body(&from, &grant, reply, false).await {
            Ok(SendOutcome::Sent {
                envelope,
                redactions,
                ..
            }) => {
                let ticket_snap = self.ticket(&body.task);
                let _ = self
                    .inner
                    .store
                    .task_set(&body.task, TaskState::Completed, None, None)
                    .await;
                self.set_ticket_state(&body.task, TaskState::Completed, None);
                self.forget_stored_inbound_ticket(&body.task).await;
                if let Err(err) = self.inner.store.hold_take(hold).await {
                    tracing::warn!(target: "agentchat::holds", %hold, %err, "hold_take failed after edited reply sent; terminal task prevents resurrection");
                }
                self.persist_hold_draft(hold, None).await;
                self.persist_hold_origin(hold, None).await;
                self.clear_hold_popup_token(hold);
                self.remove_local_task_bridge(&body.task).await;
                // `F-08`: Record guest-side edited reply `EnvelopeId` so replay never echoes it.
                if self.state().guest_rooms.contains_key(&grant) {
                    self.record_guest_room_seen_envelope(&grant, envelope.clone())
                        .await;
                }
                // `T-08` / `F-08`: Fan out host's edited reply to group bystanders with exact `reply_envelope`!
                if let Some(ref tk) = ticket_snap {
                    self.finalize_host_reply_fanout(
                        None,
                        tk,
                        crate::room::model::MessageParts {
                            text: &reply_text_for_fanout,
                            refs: &[],
                            attachments: &[],
                        },
                        &[],
                        Some(envelope),
                    )
                    .await;
                }
                let reset_turns = {
                    let key = (grant.clone(), body.thread.clone());
                    let mut st = self.state();
                    st.thread_auto_turns_order.retain(|k| k != &key);
                    st.thread_auto_turns.remove(&key).is_some()
                };
                if reset_turns {
                    self.persist_rate_state().await;
                }
                self.inner
                    .views
                    .emit(&DomainEvent::HoldResolved { hold: hold.clone() });
                self.record_activity(
                    ActivityEventKind::OwnerApproved,
                    "Sent your reply.",
                    None,
                    redactions,
                    Some(&from),
                    entry.session.as_ref(),
                );
                Ok(DecideOutcome::ReplySent { redactions })
            }
            Ok(SendOutcome::Held { worst }) => {
                self.state().holds.insert(hold.clone(), entry);
                Err(EngineError::HeldForOwner(format!(
                    "the reply still contains a secret ({worst:?}); edit it before sending"
                )))
            }
            Ok(SendOutcome::Blocked(code)) => {
                self.state().holds.insert(hold.clone(), entry);
                Err(EngineError::Policy(code))
            }
            Err(e) => {
                self.state().holds.insert(hold.clone(), entry);
                Err(e)
            }
        }
    }

    /// Mutes the sender of a hold (grant muted ⇒ future messages silently dropped, G5) and
    /// declines the held request.
    pub async fn mute_sender(&self, caller: &Caller, hold: &HoldId) -> Result<(), EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "only a local human can mute".to_string(),
            ));
        }
        let grant_id = self
            .state()
            .holds
            .get(hold)
            .map(|h| h.held.get().grant.clone())
            .ok_or_else(|| EngineError::NotFound(format!("hold {hold}")))?;
        if let Some(mut grant) = self.inner.store.grant(&grant_id).await? {
            grant.muted = true;
            self.inner.store.put_grant(&grant).await?;
        }
        let code = self.state().holds.get(hold).map(|h| h.confirm_code.clone());
        self.decide(caller, hold, OwnerDecision::Decline, None, code.as_deref())
            .await
            .map(|_| ())
    }

    /// Confirm code shown on a hold's approval card (required for CLI decisions).
    #[must_use]
    pub fn hold_confirm_code(&self, hold: &HoldId) -> Option<String> {
        self.state().holds.get(hold).map(|h| h.confirm_code.clone())
    }

    /// Approval card for a pending hold.
    #[must_use]
    pub fn hold_card(&self, hold: &HoldId) -> Option<ApprovalCard> {
        self.state().holds.get(hold).map(|h| h.card.clone())
    }
}
