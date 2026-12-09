//! Inbound pipeline: header parse → sender key lookup (pinned, or directory for an in-flight
//! share redemption) → `crypto::open_envelope` (sole `Opened` mint) → durable
//! `Store::inbox_accept` → `Link::ack` (crash boundary 3) → `policy::evaluate_inbound`
//! (13-stage guard) → routing (auto-answer, hold, reply-to-asker, quiet note) — or the
//! cryptographic control path for receipts and `#fragment` share key pinning.

use agentchat_crypto::{Opened, open_envelope};
use agentchat_ipc_contract::InboxItem;
use agentchat_policy::{
    Cleared, GrantSnapshot, InboundContext, InboundDelivery, InboundVerdict, QuietNoteKind, Route,
    build_doorbell, build_quiet_note, evaluate_inbound, frame_for_model,
};
use agentchat_ports::{Accepted, Incoming};
use agentchat_protocol::{
    BodyKind, Control, DeviceAddr, DevicePublicKeys, EnvelopeBody, EnvelopeHeader, EnvelopeId,
    GrantId, Intent, ReasonCode, RepoPolicy, StatusUpdate, TaskState,
};

use crate::engine::{Direction, Engine, InboxEntry, Ticket};
use crate::tripwire;

/// What happened to one incoming envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboundOutcome {
    Processed,
    Duplicate,
    Dropped(&'static str),
    /// Not acknowledged; the link will redeliver (e.g. store unavailable).
    Retry,
}

fn needs_receipt(body: &EnvelopeBody) -> bool {
    !matches!(body.kind, BodyKind::Control(Control::Receipt { .. }))
}

impl Engine {
    /// Processes one envelope from any link (direct LAN or relay; identical bytes).
    pub async fn handle_incoming(&self, incoming: Incoming) -> InboundOutcome {
        let sealed = &incoming.envelope;
        let sealed_bytes = sealed
            .hdr
            .as_bytes()
            .len()
            .saturating_add(sealed.enc.as_bytes().len())
            .saturating_add(sealed.ct.as_bytes().len())
            .saturating_add(sealed.sig.as_bytes().len());
        if sealed_bytes > self.limits().max_envelope_bytes as usize {
            let _ = self.inner.link.ack(incoming.ack).await;
            return InboundOutcome::Dropped("envelope too large");
        }
        let Ok(header) = serde_json::from_slice::<EnvelopeHeader>(sealed.hdr.as_bytes()) else {
            let _ = self.inner.link.ack(incoming.ack).await;
            return InboundOutcome::Dropped("malformed header");
        };
        if &header.to != self.me() {
            let _ = self.inner.link.ack(incoming.ack).await;
            return InboundOutcome::Dropped("wrong recipient");
        }
        let pinned = match self.inner.store.get_pinned_device(&header.from).await {
            Ok(p) => p,
            Err(_) => return InboundOutcome::Retry,
        };
        let (sender_keys, sender_pinned) = match pinned {
            Some(p) if p.revoked => {
                let _ = self.inner.link.ack(incoming.ack).await;
                return InboundOutcome::Dropped("revoked sender");
            }
            Some(p) => (p.keys, true),
            None => match self.unpinned_sender_keys(&header.from).await {
                Some(keys) => (keys, false),
                None => {
                    let _ = self.inner.link.ack(incoming.ack).await;
                    return InboundOutcome::Dropped("unknown sender");
                }
            },
        };
        let opened = match open_envelope(
            sealed,
            &header.from,
            &sender_keys,
            self.me(),
            &self.inner.identity.keys,
        ) {
            Ok(o) => o,
            Err(_) => {
                let _ = self.inner.link.ack(incoming.ack).await;
                return InboundOutcome::Dropped("signature or decryption failure");
            }
        };
        let header = opened.header().clone();
        let accepted = match self
            .inner
            .store
            .inbox_accept(sealed, &header.id, self.now())
            .await
        {
            Ok(a) => a,
            Err(_) => return InboundOutcome::Retry,
        };
        // ACK only after the durable inbox commit (crash boundary 3).
        let _ = self.inner.link.ack(incoming.ack).await;
        let Ok(body) = serde_json::from_slice::<EnvelopeBody>(opened.body()) else {
            return InboundOutcome::Dropped("malformed body");
        };
        if accepted == Accepted::Duplicate {
            // G2: drop, but resend the receipt so the sender stops retrying.
            if sender_pinned && needs_receipt(&body) {
                self.send_receipt(&header.from, &header.grant, &body, &header.id)
                    .await;
            }
            return InboundOutcome::Duplicate;
        }
        if let BodyKind::Control(control) = &body.kind {
            if !self.fresh(&header) {
                return InboundOutcome::Dropped("stale control");
            }
            let outcome = self
                .handle_control(&opened, &body, control.clone(), sender_pinned)
                .await;
            if outcome == InboundOutcome::Processed
                && needs_receipt(&body)
                && self.is_pinned(&header.from).await
            {
                self.send_receipt(&header.from, &header.grant, &body, &header.id)
                    .await;
            }
            return outcome;
        }
        if !sender_pinned {
            return InboundOutcome::Dropped("content from unpinned sender");
        }
        self.send_receipt(&header.from, &header.grant, &body, &header.id)
            .await;
        self.handle_policy(opened, body).await;
        InboundOutcome::Processed
    }

    async fn is_pinned(&self, addr: &DeviceAddr) -> bool {
        matches!(self.inner.store.get_pinned_device(addr).await, Ok(Some(p)) if !p.revoked)
    }

    fn fresh(&self, header: &EnvelopeHeader) -> bool {
        let now = self.now();
        let skew = u64::from(self.limits().max_clock_skew_s);
        header.sent_at <= now.saturating_add_secs(skew)
            && now <= header.sent_at.saturating_add_secs(u64::from(header.ttl_s))
            && header.ttl_s <= self.limits().max_ttl_s
    }

    /// Keys for a not-yet-pinned sender: only consulted while an owner share link is open,
    /// fetched from the directory and later bound by the `#fragment` key-auth proof.
    async fn unpinned_sender_keys(&self, from: &DeviceAddr) -> Option<DevicePublicKeys> {
        if !self.has_open_owner_share().await {
            return None;
        }
        let devices = self.inner.directory.devices(&from.participant).await.ok()?;
        devices
            .into_iter()
            .find(|d| d.id == from.device && !d.revoked)
            .map(|d| d.keys)
    }

    pub(crate) async fn send_receipt(
        &self,
        to: &DeviceAddr,
        grant: &GrantId,
        body: &EnvelopeBody,
        of: &EnvelopeId,
    ) {
        let receipt = EnvelopeBody {
            thread: body.thread.clone(),
            task: body.task.clone(),
            seq: body.seq.saturating_add(1),
            hops: 0,
            target: body.target.clone(),
            binding_generation: body.binding_generation,
            kind: BodyKind::Control(Control::Receipt { of: of.clone() }),
        };
        let _ = self.send_body(to, grant, receipt, false).await;
    }

    pub(crate) async fn send_status(
        &self,
        to: &DeviceAddr,
        grant: &GrantId,
        request: &EnvelopeBody,
        state: TaskState,
        reason: Option<ReasonCode>,
    ) {
        let status = EnvelopeBody {
            thread: request.thread.clone(),
            task: request.task.clone(),
            seq: request.seq.saturating_add(1),
            hops: 0,
            target: request.target.clone(),
            binding_generation: request.binding_generation,
            kind: BodyKind::Status(StatusUpdate { state, reason }),
        };
        let _ = self.send_body(to, grant, status, false).await;
    }

    async fn handle_control(
        &self,
        opened: &Opened,
        body: &EnvelopeBody,
        control: Control,
        sender_pinned: bool,
    ) -> InboundOutcome {
        let header = opened.header();
        match control {
            Control::Receipt { of } if sender_pinned => {
                self.acknowledge(&of).await;
                InboundOutcome::Processed
            }
            Control::ShareRedeem {
                share,
                device_keys,
                proof,
            } => {
                match self
                    .owner_accept_redeem(header, body, &share, &device_keys, proof.as_bytes())
                    .await
                {
                    Ok(()) => InboundOutcome::Processed,
                    Err(e) => {
                        tracing::warn!(target: "agentchat::share", %e, "share redemption rejected");
                        InboundOutcome::Dropped("share redemption rejected")
                    }
                }
            }
            Control::ShareAccept {
                share,
                grant,
                session,
                proof,
            } if sender_pinned => {
                match self
                    .grantee_complete_share(header, &share, &grant, &session, proof.as_bytes())
                    .await
                {
                    Ok(()) => InboundOutcome::Processed,
                    Err(e) => {
                        tracing::warn!(target: "agentchat::share", %e, "share acceptance rejected");
                        InboundOutcome::Dropped("share acceptance rejected")
                    }
                }
            }
            Control::GrantRevoked { grant } if sender_pinned => {
                self.mark_received_revoked(grant).await;
                self.refresh_sessions_view().await;
                self.bump();
                InboundOutcome::Processed
            }
            _ => InboundOutcome::Dropped("control from unpinned sender"),
        }
    }

    /// Current grant as the policy must see it: clamped to the session's live mode and voided
    /// when the session was stopped, the target mismatches, or the grant expired.
    pub(crate) async fn effective_grant(
        &self,
        grant: &GrantId,
        body: &EnvelopeBody,
    ) -> Option<GrantSnapshot> {
        let mut g = self.inner.store.grant(grant).await.ok()??;
        if body.target.as_ref().is_some_and(|t| t != &g.session) {
            return None;
        }
        let session = self
            .inner
            .store
            .get_shared_session(&g.session)
            .await
            .ok()??;
        if session.stopped {
            return None;
        }
        if g.expires_at.is_some_and(|e| e <= self.now()) {
            return None;
        }
        g.mode = g.mode.min(session.mode);
        Some(g)
    }

    pub(crate) async fn repo_policy_for(
        &self,
        grant: Option<&GrantSnapshot>,
    ) -> Option<RepoPolicy> {
        let grant = grant?;
        let opener = self.inner.cfg.repo_opener.as_ref()?;
        let session = self
            .inner
            .store
            .get_shared_session(&grant.session)
            .await
            .ok()??;
        opener(&session).ok().and_then(|a| a.policy)
    }

    /// Builds the policy context. `force_hold` re-evaluates an already-cleared request with
    /// the owner-pause stage tripped so it lands as a MAC-persistable hold (engine escalation).
    pub(crate) async fn evaluate(
        &self,
        opened: &Opened,
        body: &EnvelopeBody,
        force_hold: bool,
    ) -> InboundVerdict {
        let header = opened.header();
        let now = self.now();
        let grant = self.effective_grant(&header.grant, body).await;
        let repo_policy = if matches!(body.kind, BodyKind::Request(_)) {
            self.repo_policy_for(grant.as_ref()).await
        } else {
            None
        };
        let sender_pinned = self.is_pinned(&header.from).await;
        let (paused, open_ticket, window, turns, repeats) = {
            let mut st = self.state();
            let open_ticket = st.tickets.get(&body.task).is_some_and(|t| {
                t.direction == Direction::Outbound && t.peer == header.from && t.is_open()
            });
            let window_start = now.saturating_sub_secs(u64::from(self.limits().rate_window_s));
            let window = st.rate.get_mut(&header.grant).map_or(0, |q| {
                while q.front().is_some_and(|t| *t < window_start) {
                    q.pop_front();
                }
                u32::try_from(q.len()).unwrap_or(u32::MAX)
            });
            let turns = st.thread_turns.get(&body.thread).copied().unwrap_or(0);
            let text = match &body.kind {
                BodyKind::Request(r) => r.text.clone(),
                _ => String::new(),
            };
            let repeats = st
                .repeats
                .get(&header.grant)
                .filter(|(last, _)| !text.is_empty() && *last == text)
                .map_or(0, |(_, n)| *n);
            (st.paused, open_ticket, window, turns, repeats)
        };
        let ctx = InboundContext {
            now,
            limits: self.limits(),
            already_seen: false,
            sender_pinned,
            grant: grant.as_ref(),
            matching_open_ticket: open_ticket,
            owner_paused: paused || force_hold,
            window_requests: if force_hold { 0 } else { window },
            budget_exceeded: false,
            thread_auto_turns: if force_hold { 0 } else { turns },
            identical_repeat_count: if force_hold { 0 } else { repeats },
            repo_policy: repo_policy.as_ref(),
        };
        evaluate_inbound(opened, body, &ctx)
    }

    /// After a restart the in-memory ticket table is empty; a reply/status for a still-open
    /// persisted task from the owner of the matching received share re-creates the ticket.
    async fn recover_outbound_ticket(&self, header: &EnvelopeHeader, body: &EnvelopeBody) {
        if !matches!(body.kind, BodyKind::Reply(_) | BodyKind::Status(_))
            || self.state().tickets.contains_key(&body.task)
        {
            return;
        }
        let Ok(Some((state, reason, _))) = self.inner.store.task_get(&body.task).await else {
            return;
        };
        if !matches!(
            state,
            TaskState::Submitted
                | TaskState::Working
                | TaskState::InputRequired
                | TaskState::AuthRequired
        ) {
            return;
        }
        let Some(target) = body.target.as_ref() else {
            return;
        };
        let Some(share) = self
            .inner
            .store
            .list_received_shares()
            .await
            .unwrap_or_default()
            .into_iter()
            .find(|r| &r.session == target && r.owner == header.from)
        else {
            return;
        };
        self.state().tickets.insert(
            body.task.clone(),
            Ticket {
                task: body.task.clone(),
                thread: body.thread.clone(),
                direction: Direction::Outbound,
                peer: header.from.clone(),
                grant: share.grant,
                session: Some(target.clone()),
                endpoint: None,
                intent: Intent::Ask,
                state,
                reason,
                reply_text: None,
                provenance: None,
                seq: body.seq,
                created_at: self.now(),
                waiting: 0,
                live_approved: false,
            },
        );
    }

    async fn handle_policy(&self, opened: Opened, body: EnvelopeBody) {
        let header = opened.header().clone();
        self.recover_outbound_ticket(&header, &body).await;
        let verdict = self.evaluate(&opened, &body, false).await;
        let receipt = match &verdict {
            InboundVerdict::Deliver(c) => c.receipt().clone(),
            InboundVerdict::Hold(c) => c.receipt().clone(),
            InboundVerdict::Reject { receipt, .. } | InboundVerdict::Drop { receipt } => {
                receipt.clone()
            }
        };
        let _ = self.inner.store.audit_append(&receipt).await;
        if let BodyKind::Request(req) = &body.kind {
            let now = self.now();
            let mut st = self.state();
            st.rate
                .entry(header.grant.clone())
                .or_default()
                .push_back(now);
            let entry = st
                .repeats
                .entry(header.grant.clone())
                .or_insert_with(|| (String::new(), 0));
            if entry.0 == req.text {
                entry.1 = entry.1.saturating_add(1);
            } else {
                *entry = (req.text.clone(), 1);
            }
        }
        match verdict {
            InboundVerdict::Deliver(delivery) => self.route_delivery(opened, delivery).await,
            InboundVerdict::Hold(held) => {
                self.open_inbound_ticket(&header, &body).await;
                self.register_hold(held, None, Vec::new(), None, Some(opened))
                    .await;
            }
            InboundVerdict::Reject {
                code, send_receipt, ..
            } => {
                if send_receipt && matches!(body.kind, BodyKind::Request(_)) {
                    self.send_status(
                        &header.from,
                        &header.grant,
                        &body,
                        TaskState::Rejected,
                        Some(code),
                    )
                    .await;
                }
                self.record_activity(
                    agentchat_server_contract::ActivityEventKind::BlockedByPolicy,
                    format!("Blocked an incoming message ({code:?})."),
                    None,
                    0,
                    Some(&header.from),
                    body.target.as_ref(),
                );
            }
            InboundVerdict::Drop { .. } => {}
        }
    }

    pub(crate) async fn open_inbound_ticket(&self, header: &EnvelopeHeader, body: &EnvelopeBody) {
        let BodyKind::Request(req) = &body.kind else {
            return;
        };
        let endpoint = match &body.target {
            Some(s) => self.session_record(s).await.ok().map(|r| r.endpoint),
            None => None,
        };
        let ticket = Ticket {
            task: body.task.clone(),
            thread: body.thread.clone(),
            direction: Direction::Inbound,
            peer: header.from.clone(),
            grant: header.grant.clone(),
            session: body.target.clone(),
            endpoint,
            intent: req.intent,
            state: TaskState::Working,
            reason: None,
            reply_text: None,
            provenance: None,
            seq: body.seq,
            created_at: self.now(),
            waiting: 0,
            live_approved: false,
        };
        let _ = self
            .inner
            .store
            .task_set(&body.task, TaskState::Working, None, None)
            .await;
        self.state().tickets.insert(body.task.clone(), ticket);
        self.bump();
    }

    async fn route_delivery(&self, opened: Opened, delivery: Cleared<InboundDelivery>) {
        let header = opened.header().clone();
        match delivery.get().route {
            Route::ReplyToAsker => self.on_reply(&delivery).await,
            Route::NoteNoWake => match delivery.get().body.kind.clone() {
                BodyKind::Status(status) => self.on_status(&delivery, status).await,
                BodyKind::Request(req) if req.intent == Intent::Inform => {
                    self.on_inform(&header, &delivery).await;
                }
                _ => {}
            },
            Route::AutoAnswer(mode) => {
                self.open_inbound_ticket(&header, &delivery.get().body)
                    .await;
                let chips = tripwire::scan(&delivery.get().sanitized_text);
                if chips.is_empty() {
                    self.dispatch_answer(delivery, Some(opened), mode).await;
                } else {
                    // Defense in depth behind policy G12: never auto-answer secret/action asks.
                    self.escalate(
                        &opened,
                        &delivery,
                        agentchat_policy::HoldReason::SensitiveContent,
                        chips,
                        None,
                    )
                    .await;
                }
            }
            // Unreachable from `evaluate_inbound` by construction (only `policy::release`).
            Route::LiveSession => {}
        }
    }

    async fn on_reply(&self, delivery: &Cleared<InboundDelivery>) {
        let d = delivery.get();
        let BodyKind::Reply(reply) = &d.body.kind else {
            return;
        };
        let task = d.body.task.clone();
        let (endpoint, waiting, thread_label) = {
            let mut st = self.state();
            let Some(t) = st.tickets.get_mut(&task) else {
                return;
            };
            t.state = TaskState::Completed;
            t.reason = None;
            t.reply_text = Some(d.sanitized_text.clone());
            t.provenance = Some(reply.provenance.clone());
            (t.endpoint.clone(), t.waiting, t.session.clone())
        };
        let _ = self
            .inner
            .store
            .task_set(&task, TaskState::Completed, None, Some(&d.sanitized_text))
            .await;
        self.bump();
        if waiting > 0 {
            // An `ask(wait_s)` call returns the reply inline; no wake needed.
            return;
        }
        let (from_display, _, trust_label) = self.peer_trust_label(&d.from).await;
        let label = self.received_title(thread_label.as_ref()).await;
        self.state().inbox.push(InboxEntry {
            endpoint: endpoint.clone(),
            item: InboxItem {
                ticket: task.clone(),
                thread: d.body.thread.clone(),
                from_display: from_display.clone(),
                intent: Intent::Inform,
                framed_text: frame_for_model(d, &from_display, trust_label),
                received_at: self.now(),
            },
            is_note: false,
        });
        if let Some(endpoint) = endpoint
            && let Some(bell) = build_doorbell(delivery, &from_display, &label)
        {
            let _ = self.ring_with_ledger(&task, &endpoint, bell).await;
        }
    }

    async fn received_title(
        &self,
        session: Option<&agentchat_protocol::SharedSessionId>,
    ) -> String {
        let Some(session) = session else {
            return "a shared session".to_string();
        };
        self.inner
            .store
            .list_received_shares()
            .await
            .unwrap_or_default()
            .into_iter()
            .find(|r| &r.session == session)
            .map_or_else(|| "a shared session".to_string(), |r| r.title)
    }

    async fn on_status(&self, delivery: &Cleared<InboundDelivery>, status: StatusUpdate) {
        let d = delivery.get();
        let task = d.body.task.clone();
        let known = {
            let mut st = self.state();
            match st.tickets.get_mut(&task) {
                Some(t)
                    if t.direction == Direction::Outbound && t.peer == d.from && t.is_open() =>
                {
                    t.state = status.state;
                    t.reason = status.reason;
                    true
                }
                _ => false,
            }
        };
        if known {
            let _ = self
                .inner
                .store
                .task_set(&task, status.state, status.reason, None)
                .await;
            self.bump();
        }
    }

    async fn on_inform(&self, header: &EnvelopeHeader, delivery: &Cleared<InboundDelivery>) {
        let d = delivery.get();
        let Some(session_id) = d.body.target.clone() else {
            return;
        };
        let Ok(session) = self.session_record(&session_id).await else {
            return;
        };
        let (from_display, _, trust_label) = self.peer_trust_label(&header.from).await;
        self.state().inbox.push(InboxEntry {
            endpoint: Some(session.endpoint.clone()),
            item: InboxItem {
                ticket: d.body.task.clone(),
                thread: d.body.thread.clone(),
                from_display: from_display.clone(),
                intent: Intent::Inform,
                framed_text: frame_for_model(d, &from_display, trust_label),
                received_at: self.now(),
            },
            is_note: true,
        });
        let note = build_quiet_note(
            delivery,
            QuietNoteKind::InformReceived,
            &from_display,
            &session.title,
        );
        let _ = self.inner.endpoints.note(&session.endpoint, note).await;
        self.bump();
    }
}
