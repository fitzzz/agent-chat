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
    Reply, SharedSessionId, TaskState,
};
use agentchat_server_contract::ActivityEventKind;
use futures_util::future::BoxFuture;
use tokio_util::sync::CancellationToken;

use crate::RepoAccess;
use crate::engine::{AnswerJob, Engine, InboxEntry};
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
    pub(crate) fn repo_access(&self, session: &SharedSessionRecord) -> RepoAccess {
        self.inner
            .cfg
            .repo_opener
            .as_ref()
            .and_then(|open| open(session).ok())
            .unwrap_or_else(|| RepoAccess {
                reader: Arc::new(NoRepo),
                policy: None,
            })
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
        let Some(session_id) = d.body.target.clone() else {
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
        {
            let mut st = self.state();
            st.jobs.insert(
                d.body.task.clone(),
                AnswerJob {
                    session: session_id.clone(),
                    mode,
                    generation: session.binding_generation,
                    token: token.clone(),
                },
            );
            *st.thread_turns.entry(d.body.thread.clone()).or_insert(0) += 1;
        }
        let engine = self.clone();
        self.inner.tasks.spawn(async move {
            engine
                .run_answer_job(delivery, opened, mode, session, answerer, token)
                .await;
        });
    }

    async fn run_answer_job(
        &self,
        delivery: Cleared<InboundDelivery>,
        opened: Option<Opened>,
        mode: AnsweringMode,
        session: SharedSessionRecord,
        answerer: Arc<dyn Answerer>,
        token: CancellationToken,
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
                // Re-check session generation before spending model tokens (closes brief race).
                let pre_current = self
                    .inner
                    .store
                    .get_shared_session(&session.id)
                    .await
                    .ok()
                    .flatten();
                let pre_narrowed = pre_current.as_ref().is_none_or(|c| {
                    c.stopped
                        || (c.binding_generation != session.binding_generation && c.mode < mode)
                });
                if pre_narrowed || token.is_cancelled() {
                    None
                } else {
                    let access = self.repo_access(&session);
                    let notes = self
                        .inner
                        .store
                        .notes_for_share(&session.id)
                        .await
                        .unwrap_or_default();
                    let context = if mode == AnsweringMode::ReadOnlySideHelper {
                        self.inner
                            .endpoints
                            .context(&session.endpoint, SESSION_CONTEXT_MAX_BYTES)
                            .await
                            .ok()
                    } else {
                        None
                    };
                    let scope = AnswerScope {
                        session: &session,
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
        // GrantEpoch check: a narrowing or revocation since the job started voids wider output.
        let current = self
            .inner
            .store
            .get_shared_session(&session.id)
            .await
            .ok()
            .flatten();
        let narrowed = current.as_ref().is_none_or(|c| {
            c.stopped || (c.binding_generation != session.binding_generation && c.mode < mode)
        });
        match result {
            _ if narrowed || token.is_cancelled() => {
                self.redispatch_after_narrowing(delivery, opened, mode)
                    .await;
            }
            None => {
                self.redispatch_after_narrowing(delivery, opened, mode)
                    .await
            }
            Some(Ok(AnswerOutcome::Draft {
                text,
                sources,
                emit_quiet_note,
            })) => {
                self.send_auto_reply(
                    &delivery,
                    opened.as_ref(),
                    mode,
                    &session,
                    text,
                    sources,
                    emit_quiet_note,
                )
                .await;
            }
            Some(Ok(AnswerOutcome::AskOwner { reason, partial })) => {
                self.escalate_or_hold(opened.as_ref(), &delivery, reason, vec![], partial)
                    .await;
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
            let Some(grant) = grant else {
                self.reject_request(&delivery, ReasonCode::NotAuthorized)
                    .await;
                return;
            };
            let new_mode = grant.mode.min(old_mode);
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
        self.send_status(&d.from, &d.grant, &d.body, TaskState::Rejected, Some(code))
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
    ) {
        let d = delivery.get();
        sources.truncate(usize::from(self.limits().max_refs));
        let answered_by = if mode == AnsweringMode::ReadOnlySideHelper {
            AnsweredBy::SideHelper
        } else {
            AnsweredBy::SharedContext
        };
        let body = EnvelopeBody {
            thread: d.body.thread.clone(),
            task: d.body.task.clone(),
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
                    sources,
                },
            }),
        };
        match self.send_body(&d.from, &d.grant, body, false).await {
            Ok(SendOutcome::Sent { redactions, .. }) => {
                let _ = self
                    .inner
                    .store
                    .task_set(&d.body.task, TaskState::Completed, None, None)
                    .await;
                self.set_ticket_state(&d.body.task, TaskState::Completed, None);
                let (from_display, _) = self.peer_display(&d.from).await;
                self.record_activity(
                    ActivityEventKind::AutoAnswered,
                    format!("Answered {from_display} automatically ({mode:?})."),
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
                        &session.title,
                    );
                    self.emit_quiet_note(&session.endpoint, delivery, &from_display, note)
                        .await;
                }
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
            }
            Ok(SendOutcome::Blocked(code)) => self.reject_request(delivery, code).await,
            Err(e) => {
                tracing::warn!(target: "agentchat::answer", %e, "auto-reply send failed");
                self.set_ticket_state(
                    &d.body.task,
                    TaskState::Failed,
                    Some(ReasonCode::Unavailable),
                );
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
        // Zero live interruption: a next-turn note, never a ring. If the harness cannot inject
        // quiet notes natively, fall back to an inbox digest note (PLAN.md §8).
        let rendered = note.get().render();
        let outcome = self.inner.endpoints.note(endpoint, note).await;
        if !matches!(
            outcome,
            Ok(DeliveryOutcome::Delivered { .. } | DeliveryOutcome::Queued)
        ) {
            let d = delivery.get();
            self.state().inbox.push(InboxEntry {
                endpoint: Some(endpoint.clone()),
                item: InboxItem {
                    ticket: d.body.task.clone(),
                    thread: d.body.thread.clone(),
                    from_display: from_display.to_string(),
                    intent: Intent::Inform,
                    framed_text: rendered,
                    received_at: self.now(),
                },
                is_note: true,
            });
        }
        self.state().quiet_notes += 1;
        self.bump();
    }
}
