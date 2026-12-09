//! MCP-facing ticket operations: `find_peer`, `ask` (with bounded `wait_s`), `reply` (live
//! session, owner-session-only + tainted-turn lease), `inbox` (framed untrusted items), `status`.
//! None of these accept a caller-supplied session: the caller's endpoint comes from the IPC
//! handshake (kernel PID binding, Law L9).

use agentchat_ipc_contract::{
    AskParams, AskResult, ClientKind, FindPeerResult, InboxParams, InboxResult, PeerSummary,
    ReplyParams, ReplyResult, TicketStatusParams, TicketStatusResult,
};
use agentchat_ports::ReceivedShareRecord;
use agentchat_protocol::{
    AnsweredBy, BodyKind, EnvelopeBody, Provenance, ReasonCode, Reply, Request, TaskState,
};

use crate::engine::{Caller, Direction, Engine, EngineError, StoredOutboundTicket, Ticket};
use crate::pipeline::outbound::SendOutcome;

/// Default number of inbox items returned.
pub const DEFAULT_INBOX_LIMIT: usize = 20;

/// RAII waiter registration ensuring `Ticket::waiting` is always decremented even on early return
/// or future cancellation.
struct WaitGuard<'a> {
    engine: &'a Engine,
    task: agentchat_protocol::TaskId,
}

impl<'a> WaitGuard<'a> {
    fn enter(engine: &'a Engine, task: &agentchat_protocol::TaskId) -> Self {
        if let Some(t) = engine.state().tickets.get_mut(task) {
            t.waiting = t.waiting.saturating_add(1);
        }
        Self {
            engine,
            task: task.clone(),
        }
    }
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        if let Some(t) = self.engine.state().tickets.get_mut(&self.task) {
            t.waiting = t.waiting.saturating_sub(1);
        }
    }
}

fn matches_peer(share: &ReceivedShareRecord, query: &str) -> bool {
    let q = query.trim().to_lowercase();
    !q.is_empty()
        && (share.title.to_lowercase() == q
            || share.owner_display.to_lowercase() == q
            || share.session.as_str() == query.trim()
            || share.share.as_str() == query.trim()
            || format!("{}/{}", share.owner_display, share.title).to_lowercase() == q)
}

impl Engine {
    /// `mcp.find_peer`: directory search (display data only). Includes self when the participant
    /// has at least one other active device linked so one person's machines can find each other.
    pub async fn find_peer(&self, query: &str) -> Result<FindPeerResult, EngineError> {
        let me = self.me();
        let found = self.inner.directory.find_participants(query).await?;
        Ok(FindPeerResult {
            peers: found
                .into_iter()
                .filter(|p| {
                    p.id != me.participant
                        || p.devices.iter().any(|d| d.id != me.device && !d.revoked)
                })
                .map(|p| PeerSummary {
                    participant: p.id,
                    handle: p.handle,
                    display_name: p.display_name,
                    online: p.online,
                })
                .collect(),
        })
    }

    async fn resolve_peer(&self, query: &str) -> Result<ReceivedShareRecord, EngineError> {
        let revoked = self.state().revoked_received.clone();
        self.inner
            .store
            .list_received_shares()
            .await?
            .into_iter()
            .rev()
            .filter(|s| !revoked.contains(&s.grant))
            .find(|s| matches_peer(s, query))
            .ok_or_else(|| {
                EngineError::NotFound(format!(
                    "no active shared session matches `{query}`; open a share link first"
                ))
            })
    }

    /// `mcp.ask`: sends a request to a shared session and optionally waits for the reply.
    pub async fn ask(&self, caller: &Caller, params: AskParams) -> Result<AskResult, EngineError> {
        let tainted = caller
            .endpoint
            .as_ref()
            .is_some_and(|ep| self.active_lease(ep).is_some());
        if tainted {
            // max_hops = 1 enforced bidirectionally: a turn approved on a peer's behalf cannot
            // fan out to a third party (A -> B -> C).
            return Err(EngineError::Forbidden(
                "ask is blocked during a tainted turn (max_hops = 1)".to_string(),
            ));
        }
        let share = self.resolve_peer(&params.peer).await?;
        let thread = params
            .thread
            .clone()
            .unwrap_or_else(|| self.inner.ids.thread());
        let task = self.inner.ids.task();
        let body = EnvelopeBody {
            thread: thread.clone(),
            task: task.clone(),
            seq: 0,
            hops: 0,
            target: Some(share.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Request(Request {
                intent: params.intent,
                text: params.text.clone(),
                refs: params.refs.clone(),
            }),
        };
        let wait_s = params
            .wait_s
            .unwrap_or(0)
            .min(self.limits().inbox_wait_max_s);
        {
            let mut st = self.state();
            let now = self.now();
            st.tickets.insert(
                task.clone(),
                Ticket {
                    task: task.clone(),
                    thread: thread.clone(),
                    direction: Direction::Outbound,
                    peer: share.owner.clone(),
                    grant: share.grant.clone(),
                    session: Some(share.session.clone()),
                    endpoint: caller.endpoint.clone(),
                    intent: params.intent,
                    state: TaskState::Submitted,
                    reason: None,
                    reply_text: None,
                    provenance: None,
                    seq: 0,
                    created_at: now,
                    waiting: 0,
                    live_approved: false,
                },
            );
            st.outbound_tickets.insert(
                task.clone(),
                StoredOutboundTicket {
                    thread: thread.clone(),
                    peer: share.owner.clone(),
                    grant: share.grant.clone(),
                    session: Some(share.session.clone()),
                    endpoint: caller.endpoint.clone(),
                    intent: params.intent,
                    created_at: now,
                },
            );
        }
        self.persist_outbound_tickets().await;
        // Register the inline waiter and persist `Submitted` BEFORE transmitting so a fast
        // concurrent reply neither rings a spurious doorbell nor gets overwritten by `Submitted`.
        let _wait_guard = (wait_s > 0).then(|| WaitGuard::enter(self, &task));
        let _ = self
            .inner
            .store
            .task_set(&task, TaskState::Submitted, None, None)
            .await;
        let outcome = self
            .send_body(&share.owner, &share.grant, body, tainted)
            .await;
        match outcome {
            Ok(SendOutcome::Sent { .. }) => {}
            Ok(SendOutcome::Held { .. }) => {
                // Our own outgoing text tripped the DLP scanner: never sent.
                self.state().outbound_tickets.remove(&task);
                self.persist_outbound_tickets().await;
                let _ = self
                    .inner
                    .store
                    .task_set(
                        &task,
                        TaskState::Rejected,
                        Some(ReasonCode::HeldForOwner),
                        None,
                    )
                    .await;
                self.set_ticket_state(&task, TaskState::Rejected, Some(ReasonCode::HeldForOwner));
                return Ok(AskResult {
                    ticket: task,
                    thread,
                    state: TaskState::Rejected,
                    reply_text: None,
                    provenance: None,
                    reason: Some(ReasonCode::HeldForOwner),
                });
            }
            Ok(SendOutcome::Blocked(code)) => {
                self.state().outbound_tickets.remove(&task);
                self.persist_outbound_tickets().await;
                let _ = self
                    .inner
                    .store
                    .task_set(&task, TaskState::Rejected, Some(code), None)
                    .await;
                self.set_ticket_state(&task, TaskState::Rejected, Some(code));
                return Ok(AskResult {
                    ticket: task,
                    thread,
                    state: TaskState::Rejected,
                    reply_text: None,
                    provenance: None,
                    reason: Some(code),
                });
            }
            Err(e) => {
                self.state().outbound_tickets.remove(&task);
                self.persist_outbound_tickets().await;
                let _ = self
                    .inner
                    .store
                    .task_set(
                        &task,
                        TaskState::Failed,
                        Some(ReasonCode::Unavailable),
                        None,
                    )
                    .await;
                self.set_ticket_state(&task, TaskState::Failed, Some(ReasonCode::Unavailable));
                return Err(e);
            }
        }
        let ticket = if wait_s > 0 {
            self.wait_settled(&task, u64::from(wait_s) * 1_000).await
        } else {
            self.ticket(&task)
        }
        .ok_or_else(|| EngineError::Internal("ticket vanished".to_string()))?;
        Ok(AskResult {
            ticket: task,
            thread,
            state: ticket.state,
            reply_text: ticket.reply_text,
            provenance: ticket.provenance,
            reason: ticket.reason,
        })
    }

    async fn wait_settled(
        &self,
        task: &agentchat_protocol::TaskId,
        timeout_ms: u64,
    ) -> Option<Ticket> {
        let settled = |e: &Self| {
            e.state()
                .tickets
                .get(task)
                .cloned()
                .filter(|t| !matches!(t.state, TaskState::Submitted | TaskState::Working))
        };
        self.wait_until(timeout_ms, settled)
            .await
            .or_else(|| self.ticket(task))
    }

    /// Waits until the ticket leaves `Submitted`/`Working`, up to `timeout_ms`.
    pub async fn wait_ticket(
        &self,
        task: &agentchat_protocol::TaskId,
        timeout_ms: u64,
    ) -> Option<Ticket> {
        let _guard = WaitGuard::enter(self, task);
        self.wait_settled(task, timeout_ms).await
    }

    /// `mcp.reply`: the owner's live session answers a ticket it was explicitly given.
    pub async fn reply(
        &self,
        caller: &Caller,
        params: ReplyParams,
    ) -> Result<ReplyResult, EngineError> {
        let ticket = self
            .ticket(&params.ticket)
            .filter(|t| t.direction == Direction::Inbound)
            .ok_or_else(|| EngineError::NotFound(format!("ticket {}", params.ticket)))?;
        if !ticket.is_open() {
            return Err(EngineError::Invalid("ticket is already closed".to_string()));
        }
        match caller.kind {
            ClientKind::McpShim => {
                let Some(ep) = caller.endpoint.as_ref() else {
                    return Err(EngineError::Forbidden(
                        "only the owner session the request was approved for may reply".to_string(),
                    ));
                };
                if !ticket.live_approved || caller.endpoint != ticket.endpoint {
                    return Err(EngineError::Forbidden(
                        "only the owner session the request was approved for may reply".to_string(),
                    ));
                }
                if let Some(lease) = self.active_lease(ep)
                    && lease.ticket != params.ticket
                {
                    return Err(EngineError::Forbidden(
                        "tainted turn may only reply to the approved ticket".to_string(),
                    ));
                }
            }
            _ if caller.is_local_human() => {}
            _ => return Err(EngineError::Forbidden("reply not permitted".to_string())),
        }
        let binding_generation = match &ticket.session {
            Some(s) => self
                .session_record(s)
                .await
                .map_or(0, |r| r.binding_generation),
            None => 0,
        };
        let tainted = caller
            .endpoint
            .as_ref()
            .is_some_and(|ep| self.active_lease(ep).is_some());
        let body = EnvelopeBody {
            thread: ticket.thread.clone(),
            task: ticket.task.clone(),
            seq: ticket.seq.saturating_add(1),
            hops: 0,
            target: ticket.session.clone(),
            binding_generation,
            kind: BodyKind::Reply(Reply {
                text: params.text,
                refs: params.refs,
                provenance: Provenance {
                    answered_by: if caller.kind == ClientKind::McpShim {
                        AnsweredBy::LiveSession
                    } else {
                        AnsweredBy::Human
                    },
                    mode: None,
                    as_of: self.now(),
                    needs_owner: false,
                    redactions: 0,
                    binding_generation,
                    sources: Vec::new(),
                },
            }),
        };
        match self
            .send_body(&ticket.peer, &ticket.grant, body, tainted)
            .await?
        {
            SendOutcome::Sent { redactions, .. } => {
                let mut lease_removed = false;
                if let Some(ep) = &ticket.endpoint {
                    let mut st = self.state();
                    if st.leases.get(ep).is_some_and(|l| l.ticket == ticket.task) {
                        st.leases.remove(ep);
                        lease_removed = true;
                    }
                }
                if lease_removed {
                    self.persist_leases().await;
                }
                let _ = self
                    .inner
                    .store
                    .task_set(&ticket.task, TaskState::Completed, None, None)
                    .await;
                self.set_ticket_state(&ticket.task, TaskState::Completed, None);
                Ok(ReplyResult {
                    ticket: ticket.task,
                    state: TaskState::Completed,
                    redactions,
                })
            }
            SendOutcome::Held { worst } => Err(EngineError::HeldForOwner(format!(
                "reply contains a secret ({worst:?}) and was not sent"
            ))),
            SendOutcome::Blocked(code) => Err(EngineError::Policy(code)),
        }
    }

    /// `mcp.inbox`: drains framed untrusted items addressed to the caller's PID-bound session
    /// (for `McpShim` and non-TTY `Cli`), or performs a non-destructive peek for interactive TTY
    /// `Cli` and local human surfaces.
    pub fn inbox(&self, caller: &Caller, params: &InboxParams) -> InboxResult {
        let limit = params
            .limit
            .map_or(DEFAULT_INBOX_LIMIT, |l| {
                usize::try_from(l).unwrap_or(DEFAULT_INBOX_LIMIT)
            })
            .clamp(1, 100);
        let scoped_drain = matches!(caller.kind, ClientKind::McpShim)
            || (caller.kind == ClientKind::Cli && !caller.tty);
        let mut st = self.state();
        if !scoped_drain {
            // Interactive TTY CLI / human surfaces peek without stealing items from agents.
            let items = st
                .inbox
                .iter()
                .filter(|entry| params.include_notes || !entry.is_note)
                .take(limit)
                .map(|entry| entry.item.clone())
                .collect();
            return InboxResult { items };
        }
        let mut items = Vec::new();
        let mut keep = Vec::new();
        for entry in st.inbox.drain(..) {
            let note_ok = params.include_notes || !entry.is_note;
            let visible = note_ok && caller.endpoint.is_some() && entry.endpoint == caller.endpoint;
            if visible && items.len() < limit {
                items.push(entry.item);
            } else {
                keep.push(entry);
            }
        }
        st.inbox = keep;
        InboxResult { items }
    }

    /// `mcp.status`: ticket state (`McpShim` and non-TTY `Cli` only see their own tickets).
    pub fn ticket_status(
        &self,
        caller: &Caller,
        params: &TicketStatusParams,
    ) -> Result<TicketStatusResult, EngineError> {
        let endpoint_scoped = matches!(caller.kind, ClientKind::McpShim)
            || (caller.kind == ClientKind::Cli && !caller.tty);
        let t = self
            .ticket(&params.ticket)
            .filter(|t| !endpoint_scoped || (t.endpoint.is_some() && t.endpoint == caller.endpoint))
            .ok_or_else(|| EngineError::NotFound(format!("ticket {}", params.ticket)))?;
        Ok(TicketStatusResult {
            ticket: t.task,
            thread: t.thread,
            state: t.state,
            reply_text: t.reply_text,
            provenance: t.provenance,
            reason: t.reason,
        })
    }
}
