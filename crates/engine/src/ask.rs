//! MCP-facing ticket operations: `find_peer`, `ask` (with bounded `wait_s`), `reply` (live
//! session, owner-session-only + tainted-turn lease), `inbox` (framed untrusted items), `status`.
//! None of these accept a caller-supplied session: the caller's endpoint comes from the IPC
//! handshake (kernel PID binding, Law L9).

use std::collections::{BTreeSet, HashMap, HashSet};

use agentchat_ipc_contract::{
    AskParams, AskResult, ClientKind, DeliveryId, FindPeerResult, InboxParams, InboxResult,
    PeerDeviceSummary, PeerSharedSessionSummary, PeerSummary, ReplyParams, ReplyResult,
    TicketStatusParams, TicketStatusResult, WakePath,
};
use agentchat_ports::ReceivedShareRecord;
use agentchat_protocol::{
    AnsweredBy, BodyKind, DeviceId, EnvelopeBody, ParticipantId, Provenance, ReasonCode, Reply,
    Request, SharedSessionId, TaskState, Timestamp,
};
use agentchat_server_contract::{DeviceRecord, DirectoryParticipant};

use crate::engine::{
    Caller, ConnId, Direction, Engine, EngineError, MAX_LABEL_CHARS, StoredOutboundTicket, Ticket,
    sanitize_label,
};
use crate::pipeline::outbound::SendOutcome;

/// Default number of inbox items returned.
pub const DEFAULT_INBOX_LIMIT: usize = 20;
/// Matches the server's `devices::ONLINE_WINDOW_MS` (90 s) for per-device online status.
const DEVICE_ONLINE_WINDOW_MS: u64 = 90_000;
/// Matches the server's `limits::DIRECTORY_LIMIT` for deciding whether a follow-up query is needed.
const DIRECTORY_PAGE_LIMIT: usize = 50;

/// RAII waiter registration ensuring `Ticket::waiting` is always decremented even on early return
/// or future cancellation.
pub(crate) struct WaitGuard<'a> {
    engine: &'a Engine,
    task: agentchat_protocol::TaskId,
}

impl<'a> WaitGuard<'a> {
    pub(crate) fn enter(engine: &'a Engine, task: &agentchat_protocol::TaskId) -> Self {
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

fn device_is_online(d: &DeviceRecord, participant_online: bool, now: Timestamp) -> bool {
    if d.revoked {
        return false;
    }
    if d.last_seen_at.0 > 0 {
        now.0.saturating_sub(d.last_seen_at.0) <= DEVICE_ONLINE_WINDOW_MS
    } else {
        participant_online
    }
}

fn matches_query(haystacks: &[String], query: &str) -> bool {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return true;
    }
    let lowered: Vec<String> = haystacks
        .iter()
        .filter(|h| !h.trim().is_empty())
        .map(|h| h.to_lowercase())
        .collect();
    if lowered.iter().any(|h| h.contains(&q)) {
        return true;
    }
    let tokens: Vec<&str> = q.split_whitespace().collect();
    !tokens.is_empty()
        && tokens
            .iter()
            .all(|tok| lowered.iter().any(|h| h.contains(tok)))
}

fn peer_haystacks(peer: &PeerSummary) -> Vec<String> {
    let mut out = vec![peer.handle.clone(), peer.display_name.clone()];
    for d in &peer.devices {
        out.push(d.name.clone());
        if !peer.handle.is_empty() {
            out.push(format!("{}/{}", peer.handle, d.name));
        }
        if !peer.display_name.is_empty() {
            out.push(format!("{}/{}", peer.display_name, d.name));
        }
    }
    for s in &peer.shared_sessions {
        out.push(s.title.clone());
        out.push(s.session.as_str().to_string());
        if !peer.handle.is_empty() {
            out.push(format!("{}/{}", peer.handle, s.title));
        }
        if !peer.display_name.is_empty() {
            out.push(format!("{}/{}", peer.display_name, s.title));
        }
        if let Some(dev) = &s.device {
            out.push(format!("{dev}/{}", s.title));
            if !peer.handle.is_empty() {
                out.push(format!("{}/{dev}/{}", peer.handle, s.title));
            }
        }
    }
    out
}

fn share_match_candidates(
    share: &ReceivedShareRecord,
    participant: Option<&DirectoryParticipant>,
    device_name: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let exact_ids = vec![
        share.session.as_str().to_string(),
        share.share.as_str().to_string(),
    ];
    let mut names = vec![share.title.clone(), share.owner_display.clone()];
    if !share.owner_display.is_empty() {
        names.push(format!("{}/{}", share.owner_display, share.title));
    }
    if let Some(p) = participant {
        if !p.handle.is_empty() {
            names.push(p.handle.clone());
            names.push(format!("{}/{}", p.handle, share.title));
        }
        if !p.display_name.is_empty() {
            names.push(p.display_name.clone());
            names.push(format!("{}/{}", p.display_name, share.title));
        }
    }
    if let Some(dev) = device_name
        && !dev.is_empty()
    {
        names.push(dev.to_string());
        names.push(format!("{dev}/{}", share.title));
        if !share.owner_display.is_empty() {
            names.push(format!("{}/{dev}", share.owner_display));
        }
        if let Some(p) = participant {
            if !p.handle.is_empty() {
                names.push(format!("{}/{dev}", p.handle));
                names.push(format!("{}/{dev}/{}", p.handle, share.title));
            }
            if !p.display_name.is_empty() {
                names.push(format!("{}/{dev}", p.display_name));
            }
        }
    }
    (exact_ids, names)
}

impl Engine {
    /// `mcp.find_peer`: directory search enriched with peer devices (computer names) and locally
    /// accepted shared sessions. Matches handle, display name, computer name, or shared session
    /// title (case-insensitive substring / token match; empty query `""` lists all known peers).
    /// Includes self when the participant has at least one other active device or accepted share.
    pub async fn find_peer(&self, query: &str) -> Result<FindPeerResult, EngineError> {
        let me = self.me();
        let now = self.now();
        let mut found = self.inner.directory.find_participants("").await?;
        let trimmed = query.trim();
        if !trimmed.is_empty()
            && trimmed.chars().count() <= 64
            && found.len() >= DIRECTORY_PAGE_LIMIT
            && let Ok(extra) = self.inner.directory.find_participants(trimmed).await
        {
            let mut seen: HashSet<ParticipantId> = found.iter().map(|p| p.id.clone()).collect();
            for p in extra {
                if seen.insert(p.id.clone()) {
                    found.push(p);
                }
            }
        }
        let revoked = self.state().revoked_received.clone();
        let received: Vec<ReceivedShareRecord> = self
            .inner
            .store
            .list_received_shares()
            .await?
            .into_iter()
            .filter(|s| !revoked.contains(&s.grant))
            .collect();

        let mut peers = Vec::new();
        let mut included_participants: HashSet<ParticipantId> = HashSet::new();
        for p in found {
            let is_self = p.id == me.participant;
            let device_names: HashMap<DeviceId, String> = p
                .devices
                .iter()
                .filter(|d| !d.revoked)
                .map(|d| (d.id.clone(), d.name.clone()))
                .collect();
            let devices: Vec<PeerDeviceSummary> = p
                .devices
                .iter()
                .filter(|d| !d.revoked && (!is_self || d.id != me.device))
                .map(|d| PeerDeviceSummary {
                    name: d.name.clone(),
                    os: d.os.clone(),
                    online: device_is_online(d, p.online, now),
                })
                .collect();
            let mut seen_sessions: BTreeSet<SharedSessionId> = BTreeSet::new();
            let shared_sessions: Vec<PeerSharedSessionSummary> = received
                .iter()
                .rev()
                .filter(|s| {
                    s.owner.participant == p.id
                        && (!is_self || s.owner.device != me.device)
                        && seen_sessions.insert(s.session.clone())
                })
                .map(|s| PeerSharedSessionSummary {
                    title: s.title.clone(),
                    device: device_names.get(&s.owner.device).cloned(),
                    session: s.session.clone(),
                })
                .collect();
            if is_self && devices.is_empty() && shared_sessions.is_empty() {
                continue;
            }
            let online = if is_self && !devices.is_empty() {
                devices.iter().any(|d| d.online)
            } else {
                p.online || devices.iter().any(|d| d.online)
            };
            included_participants.insert(p.id.clone());
            peers.push(PeerSummary {
                participant: p.id,
                handle: p.handle,
                display_name: p.display_name,
                online,
                devices,
                shared_sessions,
            });
        }

        // Also surface any accepted shared sessions whose owner isn't in the directory response.
        let mut fallback_by_owner: HashMap<ParticipantId, PeerSummary> = HashMap::new();
        for s in received.iter().rev() {
            if included_participants.contains(&s.owner.participant) {
                continue;
            }
            if s.owner.participant == me.participant && s.owner.device == me.device {
                continue;
            }
            let entry = fallback_by_owner
                .entry(s.owner.participant.clone())
                .or_insert_with(|| PeerSummary {
                    participant: s.owner.participant.clone(),
                    handle: String::new(),
                    display_name: s.owner_display.clone(),
                    online: false,
                    devices: Vec::new(),
                    shared_sessions: Vec::new(),
                });
            if !entry
                .shared_sessions
                .iter()
                .any(|existing| existing.session == s.session)
            {
                entry.shared_sessions.push(PeerSharedSessionSummary {
                    title: s.title.clone(),
                    device: None,
                    session: s.session.clone(),
                });
            }
        }
        peers.extend(fallback_by_owner.into_values());

        let matched = peers
            .into_iter()
            .filter(|peer| matches_query(&peer_haystacks(peer), query))
            .collect();
        Ok(FindPeerResult { peers: matched })
    }

    async fn resolve_peer(&self, query: &str) -> Result<ReceivedShareRecord, EngineError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Err(EngineError::NotFound(
                "no active shared session matches ``; open a share link first".to_string(),
            ));
        }
        let revoked = self.state().revoked_received.clone();
        let shares: Vec<ReceivedShareRecord> = self
            .inner
            .store
            .list_received_shares()
            .await?
            .into_iter()
            .rev()
            .filter(|s| !revoked.contains(&s.grant))
            .collect();
        if shares.is_empty() {
            return Err(EngineError::NotFound(format!(
                "no active shared session matches `{query}`; open a share link first"
            )));
        }
        let participants = self
            .inner
            .directory
            .find_participants("")
            .await
            .unwrap_or_default();
        let by_participant: HashMap<ParticipantId, &DirectoryParticipant> =
            participants.iter().map(|p| (p.id.clone(), p)).collect();
        let device_names: HashMap<DeviceId, &str> = participants
            .iter()
            .flat_map(|p| p.devices.iter())
            .filter(|d| !d.revoked)
            .map(|d| (d.id.clone(), d.name.as_str()))
            .collect();

        let q_lower = trimmed.to_lowercase();
        let enriched: Vec<(ReceivedShareRecord, Vec<String>, Vec<String>)> = shares
            .into_iter()
            .map(|s| {
                let participant = by_participant.get(&s.owner.participant).copied();
                let device_name = device_names.get(&s.owner.device).copied();
                let (exact_ids, names) = share_match_candidates(&s, participant, device_name);
                (s, exact_ids, names)
            })
            .collect();

        // Priority 1: exact match on session/share ID, computer name, title, handle, display name,
        // or compound (`handle/device`, `device/title`, `handle/title`).
        if let Some((share, _, _)) = enriched.iter().find(|(_, exact_ids, names)| {
            exact_ids.iter().any(|id| id == trimmed)
                || names.iter().any(|n| n.to_lowercase() == q_lower)
        }) {
            return Ok(share.clone());
        }

        // Priority 2: case-insensitive substring or multi-token match across the same fields.
        if let Some((share, _, _)) = enriched
            .into_iter()
            .find(|(_, _, names)| matches_query(names, trimmed))
        {
            return Ok(share);
        }

        Err(EngineError::NotFound(format!(
            "no active shared session matches `{query}`; open a share link first"
        )))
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
                let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                let has_active_interest = match caller.endpoint.as_ref() {
                    Some(ep) => self.has_active_interest(ep).await,
                    None => false,
                };
                return Ok(AskResult {
                    ticket: task,
                    thread,
                    state: TaskState::Rejected,
                    reply_text: None,
                    provenance: None,
                    reason: Some(ReasonCode::HeldForOwner),
                    wake,
                    has_active_interest,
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
                let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
                let has_active_interest = match caller.endpoint.as_ref() {
                    Some(ep) => self.has_active_interest(ep).await,
                    None => false,
                };
                return Ok(AskResult {
                    ticket: task,
                    thread,
                    state: TaskState::Rejected,
                    reply_text: None,
                    provenance: None,
                    reason: Some(code),
                    wake,
                    has_active_interest,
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
        let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
        let has_active_interest = match caller.endpoint.as_ref() {
            Some(ep) => self.has_active_interest(ep).await,
            None => false,
        };
        Ok(AskResult {
            ticket: task,
            thread,
            state: ticket.state,
            reply_text: ticket.reply_text,
            provenance: ticket.provenance,
            reason: ticket.reason,
            wake,
            has_active_interest,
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
                if caller.kind == ClientKind::McpShim {
                    let (peer_display, _) = self.peer_display(&ticket.peer).await;
                    let session_title = match &ticket.session {
                        Some(s) => match self.session_record(s).await {
                            Ok(r) => sanitize_label(&r.title, MAX_LABEL_CHARS, "a shared session"),
                            Err(_) => "a shared session".to_string(),
                        },
                        None => "a shared session".to_string(),
                    };
                    self.record_local_activity(
                        format!("Your agent answered {peer_display} on {session_title}"),
                        Some(peer_display),
                        None,
                        redactions,
                    );
                }
                let ep = caller.endpoint.as_ref().or(ticket.endpoint.as_ref());
                let wake = self.endpoint_wake_path(ep).await;
                let has_active_interest = match ep {
                    Some(ep) => self.has_active_interest(ep).await,
                    None => false,
                };
                Ok(ReplyResult {
                    ticket: ticket.task,
                    state: TaskState::Completed,
                    redactions,
                    wake,
                    has_active_interest,
                })
            }
            SendOutcome::Held { worst } => Err(EngineError::HeldForOwner(format!(
                "reply contains a secret ({worst:?}) and was not sent"
            ))),
            SendOutcome::Blocked(code) => Err(EngineError::Policy(code)),
        }
    }

    /// `mcp.inbox`: returns framed untrusted items addressed to the caller's PID-bound session
    /// (for `McpShim` and non-TTY `Cli`), or performs a non-destructive peek for interactive TTY
    /// `Cli` and local human surfaces.
    ///
    /// Enforces:
    /// - Optional `params.ticket` scoping (still scoped to `caller.endpoint`).
    /// - Lease-scoped drain: under an active `TaintedTurnLease`, `McpShim` sees ONLY the leased
    ///   ticket's items.
    /// - Skips entries currently leased by another in-flight IPC connection (`entry.lease.is_none()`).
    pub fn inbox(&self, caller: &Caller, params: &InboxParams) -> InboxResult {
        let limit = params
            .limit
            .map_or(DEFAULT_INBOX_LIMIT, |l| {
                usize::try_from(l).unwrap_or(DEFAULT_INBOX_LIMIT)
            })
            .clamp(1, 100);
        let scoped_drain = matches!(caller.kind, ClientKind::McpShim)
            || (caller.kind == ClientKind::Cli && !caller.tty);
        let active_lease_ticket = if matches!(caller.kind, ClientKind::McpShim) {
            caller
                .endpoint
                .as_ref()
                .and_then(|ep| self.active_lease(ep))
                .map(|l| l.ticket)
        } else {
            None
        };
        let mut st = self.state();
        if !scoped_drain {
            // Interactive TTY CLI / human surfaces peek without stealing items from agents.
            let items = st
                .inbox
                .iter()
                .filter(|entry| {
                    (params.include_notes || !entry.is_note)
                        && params
                            .ticket
                            .as_ref()
                            .is_none_or(|tk| entry.item.ticket == *tk)
                })
                .take(limit)
                .map(|entry| entry.item.clone())
                .collect();
            return InboxResult {
                items,
                wake: WakePath::NextTurn,
                has_active_interest: false,
            };
        }
        let mut items = Vec::new();
        let mut keep = Vec::with_capacity(st.inbox.len());
        for entry in std::mem::take(&mut st.inbox) {
            let note_ok = params.include_notes || !entry.is_note;
            let ticket_ok = params
                .ticket
                .as_ref()
                .is_none_or(|tk| entry.item.ticket == *tk);
            let lease_ok = active_lease_ticket
                .as_ref()
                .is_none_or(|tk| entry.item.ticket == *tk);
            let visible = note_ok
                && ticket_ok
                && lease_ok
                && entry.lease.is_none()
                && caller.endpoint.is_some()
                && entry.endpoint == caller.endpoint;
            if visible && items.len() < limit {
                items.push(entry.item);
            } else {
                keep.push(entry);
            }
        }
        let changed = !items.is_empty();
        st.inbox = keep;
        drop(st);
        if changed && tokio::runtime::Handle::try_current().is_ok() {
            let engine = self.clone();
            self.inner.tasks.spawn(async move {
                engine.persist_inbox().await;
            });
        }
        InboxResult {
            items,
            wake: WakePath::NextTurn,
            has_active_interest: false,
        }
    }

    /// IPC-backed `mcp.inbox` that leases matched entries to `conn` before writing the response
    /// frame so a broken socket never loses unread items. Caller commits with `Engine::ack` on
    /// write success or releases with `Engine::release_leases` on write failure.
    pub async fn inbox_leased(
        &self,
        caller: &Caller,
        conn: ConnId,
        params: &InboxParams,
    ) -> (InboxResult, Option<DeliveryId>) {
        let limit = params
            .limit
            .map_or(DEFAULT_INBOX_LIMIT, |l| {
                usize::try_from(l).unwrap_or(DEFAULT_INBOX_LIMIT)
            })
            .clamp(1, 100);
        let scoped_drain = matches!(caller.kind, ClientKind::McpShim)
            || (caller.kind == ClientKind::Cli && !caller.tty);
        let wake = self.endpoint_wake_path(caller.endpoint.as_ref()).await;
        let has_active_interest = match caller.endpoint.as_ref() {
            Some(ep) => self.has_active_interest(ep).await,
            None => false,
        };
        if !scoped_drain {
            let st = self.state();
            let items = st
                .inbox
                .iter()
                .filter(|entry| {
                    (params.include_notes || !entry.is_note)
                        && params
                            .ticket
                            .as_ref()
                            .is_none_or(|tk| entry.item.ticket == *tk)
                })
                .take(limit)
                .map(|entry| entry.item.clone())
                .collect();
            return (
                InboxResult {
                    items,
                    wake,
                    has_active_interest,
                },
                None,
            );
        }

        let active_lease_ticket = if matches!(caller.kind, ClientKind::McpShim) {
            caller
                .endpoint
                .as_ref()
                .and_then(|ep| self.active_lease(ep))
                .map(|l| l.ticket)
        } else {
            None
        };
        let delivery = self.next_delivery_id();
        let mut items = Vec::new();
        {
            let mut st = self.state();
            for entry in &mut st.inbox {
                if items.len() >= limit {
                    break;
                }
                let note_ok = params.include_notes || !entry.is_note;
                let ticket_ok = params
                    .ticket
                    .as_ref()
                    .is_none_or(|tk| entry.item.ticket == *tk);
                let lease_ok = active_lease_ticket
                    .as_ref()
                    .is_none_or(|tk| entry.item.ticket == *tk);
                let visible = note_ok
                    && ticket_ok
                    && lease_ok
                    && entry.lease.is_none()
                    && caller.endpoint.is_some()
                    && entry.endpoint == caller.endpoint;
                if visible {
                    entry.lease = Some((delivery.clone(), conn));
                    items.push(entry.item.clone());
                }
            }
        }
        let delivery_opt = (!items.is_empty()).then_some(delivery);
        (
            InboxResult {
                items,
                wake,
                has_active_interest,
            },
            delivery_opt,
        )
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
