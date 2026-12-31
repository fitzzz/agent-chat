//! Automatic answer jobs: selects the `ports::Answerer` for the cleared route's mode, runs it
//! under the per-device `answer_concurrency` budget, and enforces `BindingGeneration`
//! (GrantEpoch) cancellation — a mode narrowing or revocation cancels every in-flight job wider
//! than the new mode and re-dispatches the request under the narrower mode (or holds it).
//! Every draft goes through `policy::evaluate_outbound` via the outbound pipeline.

use std::sync::Arc;

use agentchat_connector_api::DeliveryOutcome;
use agentchat_crypto::Opened;
use agentchat_ipc_contract::InboxItem;
use agentchat_policy::{Cleared, HoldReason, InboundDelivery, QuietNoteKind, build_quiet_note};
use agentchat_ports::{
    AnswerError, AnswerOutcome, AnswerScope, Answerer, EndpointId, GrepMatch, RepoFile, RepoReader,
    SharedSessionRecord,
};
use agentchat_protocol::{
    AnsweredBy, AnsweringMode, BodyKind, ContentRef, EnvelopeBody, Intent, Provenance, ReasonCode,
    Reply, RepoPolicy, SharedSessionId, TaskState,
};
use agentchat_server_contract::ActivityEventKind;
use futures_util::future::BoxFuture;
use tokio_util::sync::CancellationToken;

use crate::RepoAccess;
use crate::engine::{
    AnswerJob, Engine, EngineError, InboxEntry, MAX_LABEL_CHARS, MAX_TRACKED_GRANTS,
    MAX_TRACKED_THREADS, sanitize_label,
};
use crate::pipeline::outbound::SendOutcome;

/// Mode 2 live-session snapshot budget requested from `Endpoints::context`.
pub const SESSION_CONTEXT_MAX_BYTES: usize = 64 * 1024;

/// Repository reader used when no repository is shared (Mode 1 then relies on notes only).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoRepo;

impl RepoReader for NoRepo {
    fn list<'a, 'b>(&'a self) -> BoxFuture<'b, Result<Vec<String>, AnswerError>>
    where
        'a: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn read<'a, 'p, 'b>(
        &'a self,
        rel_path: &'p str,
        _start_line: Option<u32>,
        _end_line: Option<u32>,
    ) -> BoxFuture<'b, Result<RepoFile, AnswerError>>
    where
        'a: 'b,
        'p: 'b,
        Self: 'b,
    {
        Box::pin(async move {
            Err(AnswerError::PathDenied(format!(
                "no repository shared: {rel_path}"
            )))
        })
    }

    fn grep<'a, 'q, 'b>(
        &'a self,
        _query: &'q str,
        _max_matches: usize,
    ) -> BoxFuture<'b, Result<Vec<GrepMatch>, AnswerError>>
    where
        'a: 'b,
        'q: 'b,
        Self: 'b,
    {
        Box::pin(async { Ok(Vec::new()) })
    }
}

impl Engine {
    /// Opens repository access for `session`, failing closed on policy/repo errors: if a
    /// `repo_opener` is configured for a session with a `repo_root` and fails to open, auto-answer
    /// is disabled (`AskMeFirst`) rather than silently dropping repo policy!
    pub(crate) fn repo_access(&self, session: &SharedSessionRecord) -> RepoAccess {
        let Some(opener) = &self.inner.cfg.repo_opener else {
            return RepoAccess {
                reader: Arc::new(NoRepo),
                policy: None,
            };
        };
        match opener(session) {
            Ok(access) => access,
            Err(err) => {
                tracing::warn!(
                    target: "agentchat::answer",
                    session = %session.id,
                    %err,
                    "repo_opener failed; failing closed to AskMeFirst"
                );
                let policy = session.repo_root.is_some().then(|| RepoPolicy {
                    disable_auto_answer: true,
                    max_mode: Some(AnsweringMode::AskMeFirst),
                    extra_denied_globs: Vec::new(),
                    max_action_policy: Some(agentchat_protocol::ActionPolicy::AskBeforeActions),
                    disable_attachments: true,
                    max_attachment_bytes: Some(0),
                    max_attachment_outbound_policy: Some(
                        agentchat_protocol::AttachmentOutboundPolicy::Disabled,
                    ),
                });
                RepoAccess {
                    reader: Arc::new(NoRepo),
                    policy,
                }
            }
        }
    }

    pub(crate) fn repo_policy_fail_closed(
        &self,
        session: &SharedSessionRecord,
    ) -> Option<RepoPolicy> {
        self.repo_access(session).policy
    }

    /// Cancels in-flight jobs for `session` wider than `keep_at_or_below` (all when `None`).
    pub(crate) fn cancel_jobs(
        &self,
        session: &SharedSessionId,
        keep_at_or_below: Option<AnsweringMode>,
    ) {
        let st = self.state();
        for job in st.jobs.values() {
            if &job.session == session && keep_at_or_below.is_none_or(|keep| job.mode > keep) {
                job.token.cancel();
            }
        }
    }

    /// Cancels in-flight jobs belonging to a specific revoked/disconnected grant (ES-23).
    pub(crate) fn cancel_jobs_for_grant(
        &self,
        grant: &agentchat_protocol::GrantId,
        peer: Option<&agentchat_protocol::DeviceAddr>,
    ) {
        let st = self.state();
        for job in st.jobs.values() {
            if &job.grant == grant && peer.is_none_or(|p| &job.peer == p) {
                job.token.cancel();
            }
        }
    }

    /// Checks whether a job for `delivery` is still authorized under the current ticket, grant,
    /// session mode, and repository policy clamp (ES-23, ES-71).
    async fn job_still_authorized(
        &self,
        delivery: &Cleared<InboundDelivery>,
        mode: AnsweringMode,
        owner_released: bool,
    ) -> Option<SharedSessionRecord> {
        let d = delivery.get();
        let ticket_open = self
            .state()
            .tickets
            .get(&d.body.task)
            .is_some_and(crate::engine::Ticket::is_open);
        if !ticket_open {
            return None;
        }
        let grant = self.effective_grant(&d.grant, &d.body).await?;
        if grant.revoked || grant.muted || grant.expires_at.is_some_and(|e| e <= self.now()) {
            return None;
        }
        let session_id = d.effective_target()?.clone();
        let session = self
            .inner
            .store
            .get_shared_session(&session_id)
            .await
            .ok()
            .flatten()?;
        if session.stopped {
            return None;
        }
        if !owner_released {
            let mut effective_mode = session.mode.min(grant.mode);
            if let Some(repo) = self.repo_policy_fail_closed(&session) {
                if repo.disable_auto_answer {
                    effective_mode = AnsweringMode::AskMeFirst;
                } else if let Some(cap) = repo.max_mode {
                    effective_mode = effective_mode.min(cap);
                }
            }
            if effective_mode < mode {
                return None;
            }
        }
        Some(session)
    }

    /// Number of in-flight automatic answer jobs.
    #[must_use]
    pub fn in_flight_jobs(&self) -> usize {
        self.state().jobs.len()
    }

    pub(crate) async fn dispatch_answer(
        &self,
        delivery: Cleared<InboundDelivery>,
        opened: Option<Opened>,
        mode: AnsweringMode,
    ) {
        let d = delivery.get();
        let owner_released = delivery.receipt().stages.iter().any(|s| {
            s.note
                .as_deref()
                .is_some_and(|n| n.starts_with("owner_release:"))
        });
        let Some(session_id) = d.effective_target().cloned() else {
            self.reject_request(&delivery, ReasonCode::PolicyDenied)
                .await;
            return;
        };
        let Ok(session) = self.session_record(&session_id).await else {
            self.reject_request(&delivery, ReasonCode::NotAuthorized)
                .await;
            return;
        };
        if session.stopped {
            self.reject_request(&delivery, ReasonCode::NotAuthorized)
                .await;
            return;
        }
        // Re-check effective authorization at registration (closes race when narrowing landed
        // between evaluate_inbound and dispatch_answer, ES-71).
        if self
            .job_still_authorized(&delivery, mode, owner_released)
            .await
            .is_none()
        {
            self.redispatch_after_narrowing(delivery, opened, mode)
                .await;
            return;
        }
        if let Some(repo_root) = session.repo_root.as_deref() {
            self.refresh_workspace_secrets(repo_root);
        }
        let answerer: Option<Arc<dyn Answerer>> = self
            .inner
            .answerers
            .iter()
            .find(|a| a.mode() == mode)
            .cloned();
        let Some(answerer) = answerer else {
            self.escalate_or_hold(
                opened.as_ref(),
                &delivery,
                HoldReason::AskMeFirstMode,
                vec![],
                None,
            )
            .await;
            return;
        };
        let token = CancellationToken::new();
        let now = self.now();
        {
            let mut st = self.state();
            st.jobs.insert(
                d.body.task.clone(),
                AnswerJob {
                    session: session_id.clone(),
                    grant: d.grant.clone(),
                    peer: d.from.clone(),
                    mode,
                    generation: session.binding_generation,
                    owner_released,
                    token: token.clone(),
                },
            );
            let window_start = now.saturating_sub_secs(u64::from(self.limits().rate_window_s));
            if !st.grant_auto_turns.contains_key(&d.grant)
                && st.grant_auto_turns.len() >= MAX_TRACKED_GRANTS
            {
                st.grant_auto_turns.retain(|_, q| {
                    while q.front().is_some_and(|t| *t < window_start) {
                        q.pop_front();
                    }
                    !q.is_empty()
                });
                if st.grant_auto_turns.len() >= MAX_TRACKED_GRANTS
                    && let Some(oldest) = st.grant_auto_turns.keys().next().cloned()
                {
                    st.grant_auto_turns.remove(&oldest);
                }
            }
            let q = st.grant_auto_turns.entry(d.grant.clone()).or_default();
            while q.front().is_some_and(|t| *t < window_start) {
                q.pop_front();
            }
            let cap = (self.limits().max_auto_round_trips_per_thread as usize + 8).max(32);
            if q.len() >= cap {
                q.pop_front();
            }
            q.push_back(now);
            let thread_key = (d.grant.clone(), d.body.thread.clone());
            if let Some(count) = st.thread_auto_turns.get_mut(&thread_key) {
                *count = count.saturating_add(1);
            } else {
                while st.thread_auto_turns.len() >= MAX_TRACKED_THREADS {
                    if let Some(oldest) = st.thread_auto_turns_order.pop_front() {
                        st.thread_auto_turns.remove(&oldest);
                    } else {
                        break;
                    }
                }
                st.thread_auto_turns.insert(thread_key.clone(), 1);
                st.thread_auto_turns_order.push_back(thread_key);
            }
        }
        let persist_engine = self.clone();
        self.inner.tasks.spawn(async move {
            persist_engine.persist_rate_state().await;
        });
        // Persist the authorized delivery so mid-answer restarts recover cleanly (ES-04).
        self.persist_pending_answer_job(&delivery).await;
        let engine = self.clone();
        self.inner.tasks.spawn(async move {
            engine
                .run_answer_job(
                    delivery,
                    opened,
                    mode,
                    session,
                    answerer,
                    token,
                    owner_released,
                )
                .await;
        });
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal job runner threading cleared delivery, session snapshot, and cancellation"
    )]
    async fn run_answer_job(
        &self,
        delivery: Cleared<InboundDelivery>,
        opened: Option<Opened>,
        mode: AnsweringMode,
        session: SharedSessionRecord,
        answerer: Arc<dyn Answerer>,
        token: CancellationToken,
        owner_released: bool,
    ) {
        let started = self.now();
        let task = delivery.get().body.task.clone();
        let permit = tokio::select! {
            biased;
            () = token.cancelled() => None,
            p = Arc::clone(&self.inner.answer_slots).acquire_owned() => p.ok(),
        };
        let result = match permit {
            None => None,
            Some(_permit) => {
                // Re-check ticket, grant, session mode, and repo clamp before spending tokens (ES-23, ES-71).
                let current_session = self
                    .job_still_authorized(&delivery, mode, owner_released)
                    .await;
                let pre_invalid = current_session.as_ref().is_none_or(|c| {
                    c.binding_generation != session.binding_generation
                        && c.shared_paths != session.shared_paths
                });
                if pre_invalid || token.is_cancelled() {
                    None
                } else {
                    let active_session = current_session.unwrap_or_else(|| session.clone());
                    let access = self.repo_access(&active_session);
                    let notes = self
                        .inner
                        .store
                        .notes_for_share(&active_session.id)
                        .await
                        .unwrap_or_default();
                    let context = if mode == AnsweringMode::ReadOnlySideHelper {
                        self.inner
                            .endpoints
                            .context(&active_session.endpoint, SESSION_CONTEXT_MAX_BYTES)
                            .await
                            .ok()
                    } else {
                        None
                    };
                    let scope = AnswerScope {
                        session: &active_session,
                        repo: access.reader,
                        notes: &notes,
                        session_context: context.as_ref(),
                        max_tool_calls: self.limits().side_helper_max_tool_calls,
                        now: started,
                    };
                    tokio::select! {
                        biased;
                        () = token.cancelled() => None,
                        r = answerer.answer(&delivery, scope) => Some(r),
                    }
                }
            }
        };
        self.state().jobs.remove(&task);
        // Recheck ticket, grant liveness, session mode, and generation before emitting any reply (ES-23, ES-71).
        let still_ok = !token.is_cancelled()
            && self
                .job_still_authorized(&delivery, mode, owner_released)
                .await
                .is_some_and(|c| {
                    !(c.binding_generation != session.binding_generation
                        && c.shared_paths != session.shared_paths)
                });
        match result {
            _ if !still_ok => {
                self.forget_pending_answer_job(&task).await;
                let grant_alive = self
                    .effective_grant(&delivery.get().grant, &delivery.get().body)
                    .await
                    .is_some_and(|g| {
                        !g.revoked && !g.muted && g.expires_at.is_none_or(|e| e > self.now())
                    });
                let ticket_open = self
                    .state()
                    .tickets
                    .get(&task)
                    .is_some_and(crate::engine::Ticket::is_open);
                if grant_alive && ticket_open {
                    self.redispatch_after_narrowing(delivery, opened, mode)
                        .await;
                } else if ticket_open {
                    self.reject_request(&delivery, ReasonCode::NotAuthorized)
                        .await;
                }
            }
            None => {
                self.forget_pending_answer_job(&task).await;
                self.redispatch_after_narrowing(delivery, opened, mode)
                    .await;
            }
            Some(Ok(AnswerOutcome::Draft {
                text,
                sources,
                emit_quiet_note,
            })) => {
                // `T-25` (`AST-038`): keep the pending answer job on transient send/store
                // errors so recovery can retry rather than silently stranding the asker.
                let settled = self
                    .send_auto_reply(
                        &delivery,
                        opened.as_ref(),
                        mode,
                        &session,
                        text,
                        sources,
                        emit_quiet_note,
                    )
                    .await;
                if settled {
                    self.forget_pending_answer_job(&task).await;
                }
            }
            Some(Ok(AnswerOutcome::AskOwner { reason, partial })) => {
                self.escalate_or_hold(opened.as_ref(), &delivery, reason, vec![], partial)
                    .await;
                self.forget_pending_answer_job(&task).await;
            }
            Some(Err(e)) => {
                tracing::warn!(target: "agentchat::answer", %e, "answerer failed; escalating");
                self.escalate_or_hold(
                    opened.as_ref(),
                    &delivery,
                    HoldReason::NeedsPrivateContext,
                    vec!["automatic answer unavailable".to_string()],
                    None,
                )
                .await;
                self.forget_pending_answer_job(&task).await;
            }
        }
    }

    fn redispatch_after_narrowing<'a>(
        &'a self,
        delivery: Cleared<InboundDelivery>,
        opened: Option<Opened>,
        old_mode: AnsweringMode,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let d = delivery.get();
            let grant = self.effective_grant(&d.grant, &d.body).await;
            let Some(grant) = grant
                .filter(|g| !g.revoked && !g.muted && g.expires_at.is_none_or(|e| e > self.now()))
            else {
                self.reject_request(&delivery, ReasonCode::NotAuthorized)
                    .await;
                return;
            };
            let mut new_mode = grant.mode.min(old_mode);
            if let Some(sid) = d.effective_target()
                && let Ok(sess) = self.session_record(sid).await
                && let Some(repo) = self.repo_policy_fail_closed(&sess)
            {
                if repo.disable_auto_answer {
                    new_mode = AnsweringMode::AskMeFirst;
                } else if let Some(cap) = repo.max_mode {
                    new_mode = new_mode.min(cap);
                }
            }
            if new_mode == AnsweringMode::AskMeFirst {
                self.escalate_or_hold(
                    opened.as_ref(),
                    &delivery,
                    HoldReason::AskMeFirstMode,
                    vec![],
                    None,
                )
                .await;
            } else {
                self.dispatch_answer(delivery, opened, new_mode).await;
            }
        })
    }

    pub(crate) async fn reject_request(
        &self,
        delivery: &Cleared<InboundDelivery>,
        code: ReasonCode,
    ) {
        let d = delivery.get();
        let _ = self
            .send_status(&d.from, &d.grant, &d.body, TaskState::Rejected, Some(code))
            .await;
        let _ = self
            .inner
            .store
            .task_set(&d.body.task, TaskState::Rejected, Some(code), None)
            .await;
        self.set_ticket_state(&d.body.task, TaskState::Rejected, Some(code));
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal pipeline step threading the cleared delivery and its answer"
    )]
    async fn send_auto_reply(
        &self,
        delivery: &Cleared<InboundDelivery>,
        opened: Option<&Opened>,
        mode: AnsweringMode,
        session: &SharedSessionRecord,
        text: String,
        mut sources: Vec<ContentRef>,
        emit_quiet_note: bool,
    ) -> bool {
        let d = delivery.get();
        sources.truncate(usize::from(self.limits().max_refs));
        let answered_by = if mode == AnsweringMode::ReadOnlySideHelper {
            AnsweredBy::SideHelper
        } else {
            AnsweredBy::SharedContext
        };
        let wire_task = self
            .bridge_receiver_to_asker(&d.body.task)
            .unwrap_or_else(|| d.body.task.clone());
        let body = EnvelopeBody {
            thread: d.body.thread.clone(),
            task: wire_task,
            seq: d.body.seq.saturating_add(1),
            hops: 0,
            target: d.body.target.clone(),
            binding_generation: session.binding_generation,
            kind: BodyKind::Reply(Reply {
                text: text.clone(),
                refs: sources.clone(),
                provenance: Provenance {
                    answered_by,
                    mode: Some(mode),
                    as_of: self.now(),
                    needs_owner: false,
                    redactions: 0,
                    binding_generation: session.binding_generation,
                    sources: sources.clone(),
                },
                author: None,
                attachments: Vec::new(),
            }),
        };
        match self.send_body(&d.from, &d.grant, body, false).await {
            Ok(SendOutcome::Sent {
                envelope,
                redactions,
                ..
            }) => {
                let ticket_snap = self.ticket(&d.body.task);
                self.remove_local_task_bridge(&d.body.task).await;
                let _ = self
                    .inner
                    .store
                    .task_set(&d.body.task, TaskState::Completed, None, None)
                    .await;
                self.set_ticket_state(&d.body.task, TaskState::Completed, None);
                // `F-08`: Record guest-side auto-reply `EnvelopeId` so replay never echoes it.
                if self.state().guest_rooms.contains_key(&d.grant) {
                    self.record_guest_room_seen_envelope(&d.grant, envelope.clone())
                        .await;
                }
                // `T-08` / `F-08`: Fan out host's automatic answer (`SharedContextOnly` /
                // `ReadOnlySideHelper`) to group bystanders with exact `reply_envelope`!
                if let Some(ref tk) = ticket_snap {
                    self.finalize_host_reply_fanout(
                        None,
                        tk,
                        crate::room::model::MessageParts {
                            text: &text,
                            refs: &sources,
                            attachments: &[],
                        },
                        &[],
                        Some(envelope),
                    )
                    .await;
                }
                let (from_display, _) = self.peer_display(&d.from).await;
                let safe_title =
                    sanitize_label(&session.title, MAX_LABEL_CHARS, "a shared session");
                self.record_activity(
                    ActivityEventKind::AutoAnswered,
                    format!("Your agent answered {from_display} on {safe_title}"),
                    Some(mode),
                    redactions,
                    Some(&d.from),
                    Some(&session.id),
                );
                if emit_quiet_note {
                    let note = build_quiet_note(
                        delivery,
                        QuietNoteKind::SideHelperAnswered,
                        &from_display,
                        &safe_title,
                    );
                    self.emit_quiet_note(&session.endpoint, delivery, &from_display, note)
                        .await;
                }
                true
            }
            Ok(SendOutcome::Held { worst }) => {
                self.escalate_or_hold(
                    opened,
                    delivery,
                    HoldReason::DraftNeedsReview,
                    vec![format!("draft contains a secret ({worst:?})")],
                    Some(text),
                )
                .await;
                true
            }
            Ok(SendOutcome::Blocked(code)) => {
                self.reject_request(delivery, code).await;
                true
            }
            Err(e) if matches!(e, EngineError::Internal(_) | EngineError::Unavailable(_)) => {
                tracing::warn!(
                    target: "agentchat::answer",
                    %e,
                    "auto-reply send failed transiently; retaining pending answer job for retry"
                );
                false
            }
            Err(e) => {
                tracing::warn!(target: "agentchat::answer", %e, "auto-reply send failed permanently");
                self.reject_request(delivery, ReasonCode::Unavailable).await;
                true
            }
        }
    }

    async fn emit_quiet_note(
        &self,
        endpoint: &EndpointId,
        delivery: &Cleared<InboundDelivery>,
        from_display: &str,
        note: Cleared<agentchat_policy::QuietNote>,
    ) {
        // Zero live interruption: a next-turn note, never a ring. If the harness did not
        // deliver the note natively (e.g. MCP pull-floor returns Queued), persist a daemon-authored
        // digest note in the inbox deduplicated by (endpoint, ticket, is_note) (ES-42).
        let rendered = note.get().render();
        let outcome = self.inner.endpoints.note(endpoint, note).await;
        if !matches!(outcome, Ok(DeliveryOutcome::Delivered { .. })) {
            let d = delivery.get();
            let added = {
                let mut st = self.state();
                let dup = st.inbox.iter().any(|e| {
                    e.is_note
                        && e.endpoint.as_ref() == Some(endpoint)
                        && e.item.ticket == d.body.task
                });
                if !dup {
                    st.inbox.push(InboxEntry {
                        endpoint: Some(endpoint.clone()),
                        item: InboxItem {
                            ticket: d.body.task.clone(),
                            thread: d.body.thread.clone(),
                            from_display: from_display.to_string(),
                            intent: Intent::Inform,
                            framed_text: rendered,
                            received_at: self.now(),
                            turns_remaining: None,
                            source: agentchat_policy::PeerOrigin::Peer,
                            from_device: None,
                            item_kind: Some(agentchat_policy::InboxItemKind::DaemonNotice),
                            room: None,
                            to: None,
                            participants: Vec::new(),
                            reply_expected: None,
                            private: false,
                            attachments: Vec::new(),
                        },
                        is_note: true,
                        human_only: false,
                        awaiting_hook_proof: false,
                        lease: None,
                        nudged: false,
                        last_ring_floor: false,
                        live_capability: None,
                        owner_approved: false,
                        peer: None,
                        session_closed_title: None,
                        origin_evidence: None,
                        peer_route_grant: None,
                        session: None,
                        seq: 0,
                        reply_optional: false,
                        quiet_ride_along: false,
                        room_session: None,
                        room_host: None,
                        private_room: None,
                        source_envelope_id: None,
                        explicit_read_only_clamp: false,
                        requeue_count: 0,
                    });
                    true
                } else {
                    false
                }
            };
            if added {
                self.persist_inbox().await;
            }
        }
        self.state().quiet_notes += 1;
        self.bump();
    }

    /// Persists an authorized answer job delivery (MAC'd under ClearanceKey) so daemon crashes
    /// mid-answer recover on startup instead of stranding the sender's ticket (ES-04).
    pub(crate) async fn persist_pending_answer_job(&self, delivery: &Cleared<InboundDelivery>) {
        let Some(record) =
            agentchat_policy::to_delivery_record(delivery, &self.inner.identity.clearance)
        else {
            return;
        };
        let task = delivery.get().body.task.clone();
        let _guard = self.inner.secrets_lock.lock().await;
        // `T-25` (`AST-051`): never overwrite the map with empty on a transient read error.
        let Ok(existing) =
            self.try_get_encrypted_secret::<std::collections::BTreeMap<
                agentchat_protocol::TaskId,
                agentchat_policy::DeliveryRecord,
            >>(
                "agentchat/pending-answer-jobs",
                b"agentchat/v1/pending-answers",
            )
            .await
        else {
            return;
        };
        let mut map = existing.unwrap_or_default();
        map.insert(task, record);
        let _ = self
            .put_encrypted_secret(
                "agentchat/pending-answer-jobs",
                b"agentchat/v1/pending-answers",
                &map,
            )
            .await;
    }

    pub(crate) async fn forget_pending_answer_job(&self, task: &agentchat_protocol::TaskId) {
        let _guard = self.inner.secrets_lock.lock().await;
        let Ok(Some(mut map)) =
            self.try_get_encrypted_secret::<std::collections::BTreeMap<
                agentchat_protocol::TaskId,
                agentchat_policy::DeliveryRecord,
            >>(
                "agentchat/pending-answer-jobs",
                b"agentchat/v1/pending-answers",
            )
            .await
        else {
            return;
        };
        if map.remove(task).is_some() {
            let _ = self
                .put_encrypted_secret(
                    "agentchat/pending-answer-jobs",
                    b"agentchat/v1/pending-answers",
                    &map,
                )
                .await;
        }
    }

    /// Re-validates and resumes (or holds) automatic answer jobs interrupted by a crash (ES-04).
    pub(crate) async fn resume_pending_answer_jobs(&self) -> usize {
        let records: std::collections::BTreeMap<
            agentchat_protocol::TaskId,
            agentchat_policy::DeliveryRecord,
        > = {
            let _guard = self.inner.secrets_lock.lock().await;
            match self
                .try_get_encrypted_secret(
                    "agentchat/pending-answer-jobs",
                    b"agentchat/v1/pending-answers",
                )
                .await
            {
                Ok(Some(map)) => map,
                Ok(None) | Err(_) => return 0,
            }
        };
        if records.is_empty() {
            return 0;
        }
        let mut resumed = 0usize;
        for (task, rec) in records {
            // Skip if the task already reached a terminal state (e.g. reply sent before crash).
            let terminal = self
                .inner
                .store
                .task_get(&task)
                .await
                .ok()
                .flatten()
                .is_some_and(|(state, _, _)| {
                    matches!(
                        state,
                        TaskState::Completed
                            | TaskState::Rejected
                            | TaskState::Canceled
                            | TaskState::Failed
                    )
                });
            if terminal {
                self.forget_pending_answer_job(&task).await;
                continue;
            }
            let Some(delivery) =
                agentchat_policy::restore_delivery(&rec, &self.inner.identity.clearance)
            else {
                self.forget_pending_answer_job(&task).await;
                continue;
            };
            let d = delivery.get();
            let mode = match d.route {
                agentchat_policy::Route::AutoAnswer(m) => m,
                _ => {
                    self.forget_pending_answer_job(&task).await;
                    continue;
                }
            };
            // Ensure the inbound ticket is hydrated in memory before dispatching.
            let my_keys = self.public_keys();
            let header = agentchat_protocol::EnvelopeHeader {
                v: agentchat_protocol::PROTOCOL_VERSION,
                id: d.envelope_id.clone(),
                from: d.from.clone(),
                to: self.me(),
                to_kem_key: my_keys.kem_key_id,
                grant: d.grant.clone(),
                sent_at: self.now(),
                ttl_s: 3_600,
                suite: my_keys.suite,
            };
            self.open_inbound_ticket(&header, &d.body, None).await;
            self.dispatch_answer(delivery, None, mode).await;
            resumed += 1;
        }
        resumed
    }
}
