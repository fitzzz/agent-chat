//! Live MCP wakeup (`mcp.wait`) and leased inbox confirmation (`mcp.ack`).
//!
//! Enforces:
//! - Attach-before-check level-triggered ordering (zero lost wakeups).
//! - Law L6 two-channel-class boundary: `ListenerKind::Channel` and `ListenerKind::HookRewake`
//!   ALWAYS receive `items: Vec::new()` and ONLY daemon-authored `Doorbell::render()` notices.
//! - Leased inbox delivery: items are leased to `(DeliveryId, ConnId)` until `mcp.ack`, and
//!   released immediately on connection drop or cancellation.
//! - Tainted-turn isolation: `mcp.wait` returns `WaitResult::Busy { ticket }` while an active
//!   `TaintedTurnLease` holds the endpoint; lease-scoped collection exposes ONLY the leased ticket.
//! - Zero zombie listeners: returns `WaitResult::Idle` when the endpoint has no active owner
//!   share and no open outbound ticket, and wakes immediately when the last share is revoked.

use std::time::Duration;

use agentchat_ipc_contract::{
    AckParams, CAP_DOORBELL_FALLBACK_V1, CAP_ROOM_V1, ClientKind, DeliveryId, InboxItem,
    ListenerKind, TicketStatusResult, WaitParams, WaitResult, WakeNotice,
};
use agentchat_platform_api::Pid;
use agentchat_policy::confine::ConfinePhase;
use agentchat_policy::{Doorbell, DoorbellKind, InboxItemKind, PeerOrigin, SafeLabel};
use agentchat_ports::ListenerWake;
use agentchat_protocol::Intent;
use futures_util::StreamExt as _;

use crate::ask::{HumanTurnGate, LeasedBatch, WaitGuard, preambles_for_items, preambles_for_reply};
use crate::engine::{Caller, ConnId, Direction, Engine, EngineError, InboxEntry};
use crate::human_turn::is_deferrable;
use crate::live::{LiveBatchState, live_entry_visible};

/// Legacy `DoorbellKind` variants known to `v0.116`/`v0.117` shims before `doorbell_fallback_v1`
/// negotiation (Invariant U3). Any future post-v0.117 variant MUST stay outside this set so
/// un-negotiated shims receive `DoorbellKind::NoteAvailable` while preserving `WakeNotice.text`.
#[must_use]
pub const fn is_legacy_v0117_doorbell_kind(kind: DoorbellKind) -> bool {
    matches!(
        kind,
        DoorbellKind::ReplyReady
            | DoorbellKind::ApprovedRequest
            | DoorbellKind::NoteAvailable
            | DoorbellKind::LiveQuestion
            | DoorbellKind::ActionApproved
            | DoorbellKind::SessionClosed
    )
}

/// Capability-gates a `DoorbellKind` for legacy shims that did not advertise
/// `doorbell_fallback_v1`.
#[must_use]
pub fn gate_doorbell_kind(
    kind: DoorbellKind,
    supports_fallback: bool,
    is_legacy: impl Fn(DoorbellKind) -> bool,
) -> DoorbellKind {
    if supports_fallback || is_legacy(kind) {
        kind
    } else {
        DoorbellKind::NoteAvailable
    }
}

/// Applies the `DoorbellKind` legacy emission gate to a `WakeNotice` while preserving `text`.
#[must_use]
pub fn gate_wake_notice(mut notice: WakeNotice, caller: &Caller) -> WakeNotice {
    notice.kind = gate_doorbell_kind(
        notice.kind,
        caller.has_capability(CAP_DOORBELL_FALLBACK_V1),
        is_legacy_v0117_doorbell_kind,
    );
    notice
}

/// Items collected for one wait response (plus optional ES-30 confinement rollback token).
type Collected = (
    DeliveryId,
    Vec<WakeNotice>,
    Vec<InboxItem>,
    Option<crate::live::ConfineRollback>,
);

/// Shared doorbell classification for queued `InboxEntry` items (used by `mcp.wait` and hooks).
///
/// Explicit precedence prevents historical `intent=inform` markers from shadowing an owner-approved
/// `Request`, and maps rescued pre-upgrade `InboxItemKind::Inform` notes and `DaemonNotice` items
/// to `DoorbellKind::NoteAvailable` rather than `ReplyReady`.
pub(crate) fn classify_inbox_doorbell(entry: &InboxEntry) -> (DoorbellKind, SafeLabel) {
    if let Some(ref title) = entry.session_closed_title {
        (DoorbellKind::SessionClosed, SafeLabel::new(title))
    } else if entry.is_note {
        (DoorbellKind::NoteAvailable, SafeLabel::new("inbox"))
    } else if entry.live_capability.is_some() {
        (DoorbellKind::LiveQuestion, SafeLabel::new("inbox"))
    } else {
        let kind = match entry.item.item_kind {
            Some(InboxItemKind::Request) => DoorbellKind::ApprovedRequest,
            Some(InboxItemKind::Reply) => DoorbellKind::ReplyReady,
            Some(InboxItemKind::Inform | InboxItemKind::DaemonNotice) => {
                DoorbellKind::NoteAvailable
            }
            None => {
                if entry.item.intent == Intent::Inform {
                    DoorbellKind::ReplyReady
                } else {
                    DoorbellKind::ApprovedRequest
                }
            }
        };
        (kind, SafeLabel::new("inbox"))
    }
}

fn notice_for_entry(entry: &InboxEntry, caller: Option<&Caller>) -> WakeNotice {
    let (mut kind, thread_label) = classify_inbox_doorbell(entry);
    // T-19: Legacy MCP shims lacking `CAP_ROOM_V1` receive `NoteAvailable` for optional room
    // messages so they don't misinterpret an optional room broadcast as a directed LiveQuestion.
    if entry.reply_optional
        && caller.is_some_and(|c| c.kind == ClientKind::McpShim && !c.has_capability(CAP_ROOM_V1))
    {
        kind = DoorbellKind::NoteAvailable;
    }
    let bell = Doorbell {
        kind,
        from: SafeLabel::new(&entry.item.from_display),
        thread_label,
        ticket: entry.item.ticket.clone(),
    };
    WakeNotice {
        kind,
        ticket: entry.item.ticket.clone(),
        text: bell.render(),
    }
}

/// RAII guard for a live MCP doorbell acceptance callback (`ListenerWake::Doorbell::accept`).
///
/// Calls `accept(false)` on drop unless [`WakeAcceptGuard::confirm_delivered`] is called after
/// the IPC response frame has been written and flushed to the shim socket.
pub(crate) struct WakeAcceptGuard {
    accept: Option<Box<dyn FnOnce(bool) + Send>>,
}

impl WakeAcceptGuard {
    fn new(accept: Box<dyn FnOnce(bool) + Send>) -> Self {
        Self {
            accept: Some(accept),
        }
    }

    pub(crate) fn confirm_delivered(&mut self) {
        if let Some(cb) = self.accept.take() {
            cb(true);
        }
    }
}

impl Drop for WakeAcceptGuard {
    fn drop(&mut self) {
        if let Some(cb) = self.accept.take() {
            cb(false);
        }
    }
}

/// RAII guard tracking an active `mcp.wait` waiter on `endpoint` so periodic dead-session
/// sweeping never closes an endpoint while a live wait is parked on it.
struct EndpointWaiterGuard {
    engine: Engine,
    endpoint: agentchat_ports::EndpointId,
}

impl EndpointWaiterGuard {
    fn enter(engine: &Engine, endpoint: &agentchat_ports::EndpointId) -> Self {
        engine.enter_endpoint_waiter(endpoint);
        Self {
            engine: engine.clone(),
            endpoint: endpoint.clone(),
        }
    }
}

impl Drop for EndpointWaiterGuard {
    fn drop(&mut self) {
        self.engine.leave_endpoint_waiter(&self.endpoint);
    }
}

impl Engine {
    /// `mcp.wait`: blocks until an inbox item, doorbell wake, settled ticket, share revocation,
    /// superseding listener, or timeout occurs on the caller's kernel-PID-bound endpoint.
    pub async fn wait(
        &self,
        caller: &Caller,
        conn: ConnId,
        peer: Option<Pid>,
        params: WaitParams,
    ) -> Result<(WaitResult, Option<DeliveryId>), EngineError> {
        let (res, delivery, mut guard, _rollback) =
            self.wait_with_accept(caller, conn, peer, params).await?;
        if let Some(g) = guard.as_mut() {
            g.confirm_delivered();
        }
        Ok((res, delivery))
    }

    pub(crate) async fn wait_with_accept(
        &self,
        caller: &Caller,
        conn: ConnId,
        peer: Option<Pid>,
        params: WaitParams,
    ) -> Result<
        (
            WaitResult,
            Option<DeliveryId>,
            Option<WakeAcceptGuard>,
            Option<crate::live::ConfineRollback>,
        ),
        EngineError,
    > {
        if !agentchat_ipc_contract::wait_listener_allowed(caller.kind, params.kind) {
            return Err(EngineError::Forbidden(
                "listener kind is not permitted for this IPC client".to_string(),
            ));
        }
        let ep = caller.endpoint.clone().ok_or_else(|| {
            EngineError::Forbidden("no calling session is bound to this connection".to_string())
        })?;
        self.record_session_anchor_for_peer(&ep, peer, None).await;
        let _waiter_guard = EndpointWaiterGuard::enter(self, &ep);
        let max_wait_s = params.max_wait_s.clamp(1, self.limits().listen_max_s);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(u64::from(max_wait_s));

        // Branch A: ticket-scoped wait (SEP-2663 `ask` Task).
        if let Some(tk) = params.ticket {
            let owns = self.ticket(&tk).is_some_and(|t| {
                t.direction == Direction::Outbound && t.endpoint.as_ref() == Some(&ep)
            });
            if !owns {
                return Err(EngineError::NotFound(format!("ticket {tk}")));
            }
            let _wg = if params.kind == ListenerKind::ToolResult {
                WaitGuard::enter(self, &tk)
            } else {
                WaitGuard::enter_notice(self, &tk)
            };
            loop {
                let notified = self.inner.progress.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if let Some(t) = self.ticket(&tk)
                    && !t.is_open()
                {
                    let delivery = self.next_delivery_id();
                    if params.kind == ListenerKind::ToolResult {
                        let mut st = self.state();
                        for entry in &mut st.inbox {
                            if entry.endpoint.as_ref() == Some(&ep)
                                && entry.item.ticket == tk
                                && entry.lease.is_none()
                            {
                                entry.lease = Some((delivery.clone(), conn));
                            }
                        }
                    }
                    let (reply_source, reply_from) =
                        if params.kind == ListenerKind::ToolResult && t.reply_text.is_some() {
                            let live_origin = self
                                .classify_origin(&t.peer, t.origin_evidence.as_ref())
                                .await;
                            let effective = t.reply_source.min(live_origin);
                            let from = if effective != t.reply_source || t.reply_from.is_none() {
                                Some(
                                    self.format_sender_label(
                                        effective,
                                        &t.peer,
                                        t.origin_evidence.as_ref(),
                                        Some(&t.grant),
                                        None,
                                    )
                                    .await
                                    .0,
                                )
                            } else {
                                t.reply_from.clone()
                            };
                            (effective, from)
                        } else {
                            (PeerOrigin::Peer, None)
                        };
                    let (room, to, participants) = self.room_meta_for_ticket(&t);
                    let private = t.room.is_private();
                    let recipient_passive_wake = self.ticket_recipient_passive_wake(&t);
                    let guidance = self.ticket_status_guidance(&t, recipient_passive_wake);
                    // Law L6 (ES-36, ES-63): never leak reply text or peer-authored provenance
                    // to prompt-authority channels/hooks.
                    let reply_text = (params.kind == ListenerKind::ToolResult)
                        .then_some(t.reply_text)
                        .flatten();
                    let (preamble_own, preamble_peer) =
                        preambles_for_reply(caller, reply_text.is_some(), reply_source, private);
                    self.arm_peer_widening_fence_for_reply(
                        caller,
                        reply_text.is_some(),
                        reply_source,
                    );
                    let (sent_attachments, reply_attachments, attachments_omitted_for) =
                        if params.kind == ListenerKind::ToolResult {
                            let sent = self
                                .state()
                                .ticket_sent_attachments
                                .get(&t.task)
                                .cloned()
                                .unwrap_or_default();
                            let reply_atts = self.reply_attachments_for_ticket(&t.task);
                            let omitted = self
                                .state()
                                .ticket_attachments_omitted_for
                                .get(&t.task)
                                .cloned()
                                .unwrap_or_default();
                            (sent, reply_atts, omitted)
                        } else {
                            (Vec::new(), Vec::new(), Vec::new())
                        };
                    let status = TicketStatusResult {
                        ticket: t.task,
                        thread: t.thread,
                        state: t.state,
                        reply_text,
                        provenance: (params.kind == ListenerKind::ToolResult)
                            .then_some(t.provenance)
                            .flatten(),
                        reason: t.reason,
                        reply_source,
                        reply_from,
                        guidance,
                        preamble_own: preamble_own.clone(),
                        preamble_peer: preamble_peer.clone(),
                        room,
                        to,
                        participants,
                        private,
                        recipient_passive_wake,
                        sent_attachments,
                        reply_attachments,
                        attachments_omitted_for,
                    };
                    let has_active_interest = self.has_active_interest(&ep).await;
                    return Ok((
                        WaitResult::Ready {
                            delivery: delivery.clone(),
                            notices: Vec::new(),
                            items: Vec::new(),
                            ticket: Some(Box::new(status)),
                            has_active_interest,
                            guidance: None,
                            preamble_own,
                            preamble_peer,
                        },
                        Some(delivery),
                        None,
                        None,
                    ));
                }
                if tokio::time::timeout_at(deadline, notified).await.is_err() {
                    return Ok((WaitResult::Timeout, None, None, None));
                }
            }
        }

        // Branch B: endpoint-wide live listener.
        self.maybe_release_expired_delegated_cooling(&ep).await;
        // In-place upgrade: a listening session pairs accepted links back (bidirectional).
        self.upgrade_unpaired_shares(&ep, None).await;
        if let Some(turn) = self.confined_turn(&ep)
            && turn.phase == ConfinePhase::Answering
        {
            let unreleased = self.state().inbox.iter().any(|e| {
                e.endpoint.as_ref() == Some(&ep)
                    && e.item.ticket == turn.ticket
                    && e.lease.is_none()
            });
            if !unreleased {
                return Ok((
                    WaitResult::Busy {
                        ticket: turn.ticket,
                    },
                    None,
                    None,
                    None,
                ));
            }
        }
        if let Some(lease) = self.active_lease(&ep) {
            return Ok((
                WaitResult::Busy {
                    ticket: lease.ticket,
                },
                None,
                None,
                None,
            ));
        }
        // Only now: a poll that is told `Busy` shows nothing about the turn it asks about, and
        // must not keep an abandoned one alive.
        self.settle_delegated_endpoint(&ep).await;

        let has_ready_now = self.has_eligible_inbox(&ep, params.kind, params.include_notes);
        if !has_ready_now && !self.has_active_interest(&ep).await {
            return Ok((WaitResult::Idle, None, None, None));
        }

        // Attach FIRST so any item arriving concurrently is either caught by the catchup scan
        // below or delivered directly to `listener.wakes` (zero lost wakeups).
        let mut listener = self
            .inner
            .endpoints
            .attach_listener(&ep, peer, params.kind)
            .await
            .map_err(|e| EngineError::Unavailable(e.to_string()))?;

        // Level-triggered loop: enable `progress.notified()` BEFORE scanning inbox so no
        // non-ringing progress notification (such as a terminal status `DaemonNotice`, ES-41)
        // can ever be missed between the scan and `tokio::select!`.
        loop {
            let notified = self.inner.progress.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if let Some((delivery, notices, mut items, confine_rollback)) = self
                .collect_ready_for_wait(
                    &ep,
                    conn,
                    params.kind,
                    params.include_notes,
                    None,
                    Some(caller),
                )
                .await
            {
                self.arm_peer_wake(&ep, None, true);
                let has_active_interest = self.has_active_interest(&ep).await;
                let notices = notices
                    .into_iter()
                    .map(|n| gate_wake_notice(n, caller))
                    .collect();
                self.refresh_inbox_item_attachments(&mut items);
                let (preamble_own, preamble_peer) = preambles_for_items(caller, &items);
                self.arm_peer_widening_fence_for_items(caller, &items);
                crate::room::gate_inbox_items_for_caller(caller, &mut items);
                let wait_guidance = (caller.kind == ClientKind::McpShim
                    && !caller.has_capability(agentchat_ipc_contract::CAP_ATTACHMENTS_V1)
                    && items.iter().any(|i| !i.attachments.is_empty()))
                .then(|| agentchat_policy::guidance::LEGACY_SHIM_ATTACHMENTS_GUIDANCE.to_string());
                return Ok((
                    WaitResult::Ready {
                        delivery: delivery.clone(),
                        notices,
                        items,
                        ticket: None,
                        has_active_interest,
                        guidance: wait_guidance,
                        preamble_own,
                        preamble_peer,
                    },
                    Some(delivery),
                    None,
                    confine_rollback,
                ));
            }

            if !self.has_eligible_inbox(&ep, params.kind, params.include_notes)
                && !self.has_active_interest(&ep).await
            {
                return Ok((WaitResult::Idle, None, None, None));
            }

            tokio::select! {
                wake = listener.wakes.next() => match wake {
                    Some(ListenerWake::Doorbell { bell, accept }) => {
                        // Wrap immediately so any cancellation before IPC write flushes sends `false`.
                        let mut guard = WakeAcceptGuard::new(accept);
                        if bell.get().kind == DoorbellKind::LiveQuestion
                            && self.state().holds_live_wake(&ep, self.now())
                        {
                            // The user started typing while this ring was on its way. Swallow it
                            // (a refusal would send it to the terminal instead) and keep waiting;
                            // the request opens after the user's turn.
                            guard.confirm_delivered();
                            listener = self
                                .inner
                                .endpoints
                                .attach_listener(&ep, peer, params.kind)
                                .await
                                .map_err(|e| EngineError::Unavailable(e.to_string()))?;
                            continue;
                        }
                        let (delivery, notices, mut items, confine_rollback) = match self
                            .collect_ready_for_wait(
                                &ep,
                                conn,
                                params.kind,
                                params.include_notes,
                                Some(bell.get()),
                                Some(caller),
                            )
                            .await
                        {
                            Some(found) => found,
                            None => {
                                let d = self.next_delivery_id();
                                let notice = WakeNotice {
                                    kind: bell.get().kind,
                                    ticket: bell.get().ticket.clone(),
                                    text: bell.get().render(),
                                };
                                (d, vec![notice], Vec::new(), None)
                            }
                        };
                        self.arm_peer_wake(&ep, None, true);
                        let has_active_interest = self.has_active_interest(&ep).await;
                        let notices = notices
                            .into_iter()
                            .map(|n| gate_wake_notice(n, caller))
                            .collect();
                        self.refresh_inbox_item_attachments(&mut items);
                        let (preamble_own, preamble_peer) = preambles_for_items(caller, &items);
                        self.arm_peer_widening_fence_for_items(caller, &items);
                        crate::room::gate_inbox_items_for_caller(caller, &mut items);
                        let wait_guidance = (caller.kind == ClientKind::McpShim
                            && !caller.has_capability(agentchat_ipc_contract::CAP_ATTACHMENTS_V1)
                            && items.iter().any(|i| !i.attachments.is_empty()))
                        .then(|| {
                            agentchat_policy::guidance::LEGACY_SHIM_ATTACHMENTS_GUIDANCE.to_string()
                        });
                        return Ok((
                            WaitResult::Ready {
                                delivery: delivery.clone(),
                                notices,
                                items,
                                ticket: None,
                                has_active_interest,
                                guidance: wait_guidance,
                                preamble_own,
                                preamble_peer,
                            },
                            Some(delivery),
                            Some(guard),
                            confine_rollback,
                        ));
                    }
                    Some(ListenerWake::Superseded) | None => {
                        return Ok((WaitResult::Superseded, None, None, None));
                    }
                },
                () = notified => {
                    // Loop back to rescan inbox with `include_notes` and recheck `Idle` (ES-41).
                },
                () = tokio::time::sleep_until(deadline) => {
                    return Ok((WaitResult::Timeout, None, None, None));
                }
            }
        }
    }

    fn has_eligible_inbox(
        &self,
        ep: &agentchat_ports::EndpointId,
        kind: ListenerKind,
        include_notes: bool,
    ) -> bool {
        let lease_ticket = self.active_lease(ep).map(|l| l.ticket);
        let filter = self.live_filter(ep);
        let guard_admits_live = self.guard_status(ep).admits_live();
        let me = self.me();
        let now = self.now();
        let st = self.state();
        let held = st.holds_live_wake(ep, now);
        let mut batch = LiveBatchState::default();
        st.inbox.iter().any(|entry| {
            entry.endpoint.as_ref() == Some(ep)
                && !(held && is_deferrable(entry))
                && entry.lease.is_none()
                && !entry.human_only
                && (!entry.awaiting_hook_proof || guard_admits_live)
                && !entry.quiet_ride_along
                && (include_notes || !entry.is_note)
                && (kind == ListenerKind::ToolResult || !entry.nudged)
                && lease_ticket
                    .as_ref()
                    .is_none_or(|tk| entry.item.ticket == *tk)
                && live_entry_visible(&filter, &me, &st, entry, &mut batch)
        })
    }

    async fn collect_ready_for_wait(
        &self,
        ep: &agentchat_ports::EndpointId,
        conn: ConnId,
        kind: ListenerKind,
        include_notes: bool,
        explicit_bell: Option<&Doorbell>,
        caller: Option<&Caller>,
    ) -> Option<Collected> {
        let delivery = self.next_delivery_id();
        if kind == ListenerKind::ToolResult {
            // Quiet ride-alongs never wake a parked listener on their own; once a waking entry
            // (or explicit doorbell) arrives, `collect_leased_inbox_batch` releases all ride-alongs
            // from the same room together with the waking entry in chronological order.
            if explicit_bell.is_none() && !self.has_eligible_inbox(ep, kind, include_notes) {
                return None;
            }
            let LeasedBatch {
                entries,
                items,
                confine_rollback,
                ..
            } = self
                .collect_leased_inbox_batch(
                    ep,
                    conn,
                    &delivery,
                    100,
                    include_notes,
                    None,
                    true,
                    320,
                    HumanTurnGate::Listener,
                )
                .await;
            let mut notices = Vec::new();
            if let Some(bell) = explicit_bell {
                notices.push(WakeNotice {
                    kind: bell.kind,
                    ticket: bell.ticket.clone(),
                    text: bell.render(),
                });
                return Some((delivery, notices, items, confine_rollback));
            }
            if entries.is_empty() {
                return None;
            }
            for entry in &entries {
                notices.push(notice_for_entry(entry, caller));
            }
            return Some((delivery, notices, items, confine_rollback));
        }

        // Law L6: Prompt-authority doors (`Channel` / `HookRewake`) receive ZERO peer items.
        let lease_ticket = self.active_lease(ep).map(|l| l.ticket);
        let filter = self.live_filter(ep);
        let guard_admits_live = self.guard_status(ep).admits_live();
        let me = self.me();
        let now = self.now();
        let mut notices = Vec::new();
        let mut batch = LiveBatchState::default();
        let mut matched_any = false;
        let max_frame = self.limits().ipc_max_frame_bytes;
        let byte_budget = max_frame.saturating_sub(4096).max(512);
        let mut used_bytes = 0usize;

        {
            let mut st = self.state();
            let held = st.holds_live_wake(ep, now);
            let mut matched_indices: Vec<usize> = Vec::new();
            for (idx, entry) in st.inbox.iter().enumerate() {
                if held && is_deferrable(entry) {
                    // Not nudged either: this listener still has to wake for it later.
                    continue;
                }
                if entry.endpoint.as_ref() != Some(ep)
                    || entry.lease.is_some()
                    || entry.human_only
                    || (entry.awaiting_hook_proof && !guard_admits_live)
                    || entry.quiet_ride_along
                {
                    continue;
                }
                if !include_notes && entry.is_note {
                    continue;
                }
                if let Some(ref leased_tk) = lease_ticket
                    && entry.item.ticket != *leased_tk
                {
                    continue;
                }
                if !live_entry_visible(&filter, &me, &st, entry, &mut batch) {
                    continue;
                }
                if explicit_bell.is_some() || !entry.nudged {
                    let notice = notice_for_entry(entry, caller);
                    let notice_bytes = serde_json::to_vec(&notice)
                        .map_or(0, |v| v.len())
                        .saturating_add(16);
                    if !notices.is_empty() && used_bytes.saturating_add(notice_bytes) > byte_budget
                    {
                        break;
                    }
                    matched_any = true;
                    matched_indices.push(idx);
                    if explicit_bell.is_none() {
                        used_bytes = used_bytes.saturating_add(notice_bytes);
                        notices.push(notice);
                    }
                }
            }
            for idx in matched_indices {
                st.inbox[idx].nudged = true;
            }
        }

        if let Some(bell) = explicit_bell {
            notices.push(WakeNotice {
                kind: bell.kind,
                ticket: bell.ticket.clone(),
                text: bell.render(),
            });
            return Some((delivery, notices, Vec::new(), None));
        }

        if matched_any {
            Some((delivery, notices, Vec::new(), None))
        } else {
            None
        }
    }

    /// `mcp.ack`: permanently deletes inbox entries leased to `(params.delivery, conn)` for the
    /// caller's endpoint and durably persists the remaining inbox (restoring entries on failure,
    /// ES-47).
    pub async fn ack(
        &self,
        caller: &Caller,
        conn: ConnId,
        params: &AckParams,
    ) -> Result<(), EngineError> {
        let ep = caller.endpoint.as_ref().ok_or_else(|| {
            EngineError::Forbidden("no calling session is bound to this connection".to_string())
        })?;
        let removed: Vec<InboxEntry> = {
            let mut st = self.state();
            let mut taken = Vec::new();
            let mut keep = Vec::with_capacity(st.inbox.len());
            for entry in std::mem::take(&mut st.inbox) {
                let matches = entry.endpoint.as_ref() == Some(ep)
                    && entry
                        .lease
                        .as_ref()
                        .is_some_and(|(d, c)| *d == params.delivery && *c == conn);
                if matches {
                    taken.push(entry);
                } else {
                    keep.push(entry);
                }
            }
            st.inbox = keep;
            taken
        };
        if !removed.is_empty() {
            if let Err(err) = self.persist_inbox_strict().await {
                // Restore unpersisted removals so a storage failure never silently drops or
                // diverges from durable state (ES-47).
                let mut st = self.state();
                for mut entry in removed {
                    entry.lease = None;
                    st.inbox.push(entry);
                }
                return Err(err);
            }
            // `F-10`: After draining a ticket-scoped item (e.g. `ReplyReady`), ring any remaining
            // unleased live item on an idle endpoint so it is never stranded.
            let should_ring_next = {
                let mut st = self.state();
                st.last_wake_ring_at.remove(ep);
                !st.turns.contains_key(ep)
                    && st.inbox.iter().any(|e| {
                        e.endpoint.as_ref() == Some(ep)
                            && e.live_capability.is_some()
                            && e.lease.is_none()
                            && !e.human_only
                            && !e.quiet_ride_along
                    })
            };
            if should_ring_next {
                self.ring_next_live(ep).await;
            }
        }
        Ok(())
    }

    /// Releases all in-flight inbox leases owned by `conn` (called on IPC disconnect / write error).
    pub fn release_leases(&self, conn: ConnId) {
        let mut st = self.state();
        for entry in &mut st.inbox {
            if entry.lease.as_ref().is_some_and(|(_, c)| *c == conn) {
                entry.lease = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use agentchat_ipc_contract::{AckParams, InboxItem, ListenerKind, WaitParams, WaitResult};
    use agentchat_platform_api::Pid;
    use agentchat_ports::{EndpointId, EndpointSummary, LinkKind, SharedSessionRecord, Store as _};
    use agentchat_protocol::{
        AnsweringMode, DeviceAddr, DeviceId, GrantId, Intent, ParticipantId, SharedSessionId,
        TaskId, TaskState, ThreadId, Timestamp,
    };
    use agentchat_testkit::{
        FakeClock, FakeDirectory, FakeEndpoints, InMemoryStore, SeededEntropy, SimNet,
        fake_daemon_platform,
    };

    use super::*;
    use crate::engine::{Direction, Ticket};
    use crate::identity::LocalIdentity;
    use crate::rng::IdGen;
    use crate::{DaemonConfig, DaemonParts};

    async fn test_engine() -> (Engine, EndpointId) {
        let ep = EndpointId("ep_mcp_test".into());
        let endpoints = Arc::new(FakeEndpoints::new(vec![EndpointSummary {
            id: ep.clone(),
            title: "test".into(),
            runs_in: "Antigravity".into(),
            connector_id: "mcp".into(),
            wakes_by_itself: false,
            cwd: None,
            repo_root: None,
        }]));
        let store = Arc::new(InMemoryStore::new());
        let net = SimNet::new();
        let clock: Arc<dyn agentchat_ports::Clock> = Arc::new(FakeClock::new(10_000));
        let entropy: Arc<dyn agentchat_ports::Entropy> = Arc::new(SeededEntropy::new(42));
        let ids = IdGen::new(Arc::clone(&clock), Arc::clone(&entropy));
        let platform = fake_daemon_platform(std::env::temp_dir().join("agentchat-wait-unit"));
        let identity = LocalIdentity::load_or_create(platform.secrets.as_ref(), &ids, "Alice")
            .await
            .unwrap();
        let link = Arc::new(net.attach(identity.me(), LinkKind::Relay));
        let engine = Engine::new(
            DaemonParts {
                store: Arc::clone(&store) as Arc<dyn agentchat_ports::Store>,
                link,
                directory: Arc::new(FakeDirectory::default()),
                endpoints,
                answerers: vec![],
                blobs: Arc::new(agentchat_ports::NoBlobStore),
                vault: Arc::new(agentchat_testkit::MemVault::new()),
                platform,
                clock,
                entropy,
            },
            DaemonConfig::default(),
            identity,
        );
        // Register an active shared session so `has_active_interest` is true.
        store
            .put_shared_session(&SharedSessionRecord {
                id: SharedSessionId::from_timestamp_and_random(1, [3; 10]),
                endpoint: ep.clone(),
                title: "test".into(),
                runs_in: "Antigravity".into(),
                mode: AnsweringMode::AskMeFirst,
                binding_generation: 0,
                shared_paths: vec![],
                repo_root: None,
                stopped: false,
                action_policy: None,
                is_grantee: false,
            })
            .await
            .unwrap();
        (engine, ep)
    }

    #[tokio::test]
    async fn attach_before_check_zero_lost_wakeups_1000_iterations() {
        let (engine, ep) = test_engine().await;
        let caller = Caller::mcp(ep.clone());

        for i in 0..1_000u32 {
            let eng_w = engine.clone();
            let eng_p = engine.clone();
            let c_w = caller.clone();
            let ep_p = ep.clone();
            let tk = TaskId::from_timestamp_and_random(u64::from(i) + 10, [1; 10]);
            let th = ThreadId::from_timestamp_and_random(1, [2; 10]);

            let wait_task = tokio::spawn(async move {
                eng_w
                    .wait(
                        &c_w,
                        ConnId(u64::from(i) + 1),
                        Some(Pid(500)),
                        WaitParams {
                            ticket: None,
                            kind: ListenerKind::ToolResult,
                            max_wait_s: 5,
                            include_notes: true,
                        },
                    )
                    .await
                    .unwrap()
            });
            let push_task = tokio::spawn(async move {
                eng_p.state().inbox.push(InboxEntry {
                    endpoint: Some(ep_p),
                    item: InboxItem {
                        ticket: tk,
                        thread: th,
                        from_display: "Bob".into(),
                        intent: Intent::Inform,
                        framed_text: format!("msg-{i}"),
                        received_at: Timestamp(10_000),
                        turns_remaining: None,
                        source: PeerOrigin::Peer,
                        from_device: None,
                        item_kind: Some(InboxItemKind::Inform),
                        room: None,
                        to: None,
                        participants: Vec::new(),
                        reply_expected: None,
                        private: false,
                        attachments: Vec::new(),
                    },
                    is_note: true,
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
                    human_only: false,
                    awaiting_hook_proof: false,
                    private_room: None,
                    source_envelope_id: None,
                    explicit_read_only_clamp: false,
                    requeue_count: 0,
                });
                eng_p.bump();
            });

            let (res, _) = tokio::time::timeout(Duration::from_secs(2), wait_task)
                .await
                .expect("zero lost wakeups across 1000 iterations")
                .unwrap();
            push_task.await.unwrap();
            match res {
                WaitResult::Ready {
                    delivery, items, ..
                } => {
                    assert_eq!(items.len(), 1);
                    engine
                        .ack(&caller, ConnId(u64::from(i) + 1), &AckParams { delivery })
                        .await
                        .unwrap();
                }
                other => panic!("iteration {i} unexpected wait result: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn mark_delivery_uncertain_preserves_completed_reply_text() {
        let (engine, ep) = test_engine().await;
        let tk = TaskId::from_timestamp_and_random(50, [9; 10]);
        let th = ThreadId::from_timestamp_and_random(50, [8; 10]);
        let peer = DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(2, [2; 10]),
            device: DeviceId::from_timestamp_and_random(2, [3; 10]),
        };
        engine.state().tickets.insert(
            tk.clone(),
            Ticket {
                task: tk.clone(),
                thread: th,
                direction: Direction::Outbound,
                peer,
                grant: GrantId::from_timestamp_and_random(2, [4; 10]),
                session: None,
                endpoint: Some(ep.clone()),
                intent: Intent::Ask,
                state: TaskState::Completed,
                reason: None,
                reply_text: Some("The answer is 42.".into()),
                provenance: None,
                reply_source: PeerOrigin::Peer,
                reply_from: None,
                origin_evidence: None,
                seq: 1,
                created_at: Timestamp(10_000),
                waiting: 0,
                content_waiters: 0,
                live_approved: false,
                room: crate::room::RoomTicketMeta::default(),
            },
        );
        engine
            .inner
            .store
            .task_set(&tk, TaskState::Completed, None, Some("The answer is 42."))
            .await
            .unwrap();

        engine.mark_delivery_uncertain(&tk).await;

        let t = engine.ticket(&tk).unwrap();
        assert_eq!(t.state, TaskState::DeliveryUncertain);
        assert_eq!(t.reply_text.as_deref(), Some("The answer is 42."));
        let (st, _, reply) = engine.inner.store.task_get(&tk).await.unwrap().unwrap();
        assert_eq!(st, TaskState::DeliveryUncertain);
        assert_eq!(reply.as_deref(), Some("The answer is 42."));
    }

    #[test]
    fn classify_inbox_doorbell_precedence_and_rescued_inform_mapping() {
        let base_entry =
            |intent: Intent, item_kind: Option<InboxItemKind>, is_note: bool| InboxEntry {
                endpoint: Some(EndpointId("ep-1".into())),
                item: InboxItem {
                    ticket: TaskId::from_timestamp_and_random(100, [1; 10]),
                    thread: ThreadId::from_timestamp_and_random(100, [2; 10]),
                    from_display: "Fitz".into(),
                    intent,
                    framed_text: "hello".into(),
                    received_at: Timestamp(100),
                    turns_remaining: None,
                    source: PeerOrigin::Peer,
                    from_device: None,
                    item_kind,
                    room: None,
                    to: None,
                    participants: Vec::new(),
                    reply_expected: None,
                    private: false,
                    attachments: Vec::new(),
                },
                is_note,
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
                human_only: false,
                awaiting_hook_proof: false,
                private_room: None,
                source_envelope_id: None,
                explicit_read_only_clamp: false,
                requeue_count: 0,
            };

        // Rescued pre-upgrade Inform note (`is_note: false`, `item_kind: Some(Inform)`) MUST map
        // to NoteAvailable rather than ReplyReady.
        let rescued = base_entry(Intent::Inform, Some(InboxItemKind::Inform), false);
        assert_eq!(
            classify_inbox_doorbell(&rescued).0,
            DoorbellKind::NoteAvailable
        );

        // Owner-approved Request wins even if a legacy item carried `intent: Inform`.
        let approved = base_entry(Intent::Inform, Some(InboxItemKind::Request), false);
        assert_eq!(
            classify_inbox_doorbell(&approved).0,
            DoorbellKind::ApprovedRequest
        );

        // DaemonNotice (both quiet and non-quiet) maps to NoteAvailable.
        let notice = base_entry(Intent::Inform, Some(InboxItemKind::DaemonNotice), false);
        assert_eq!(
            classify_inbox_doorbell(&notice).0,
            DoorbellKind::NoteAvailable
        );

        // Reply maps to ReplyReady.
        let reply = base_entry(Intent::Inform, Some(InboxItemKind::Reply), false);
        assert_eq!(classify_inbox_doorbell(&reply).0, DoorbellKind::ReplyReady);

        // Legacy missing `item_kind` keeps pre-v0.116 fallback.
        let legacy_reply = base_entry(Intent::Inform, None, false);
        assert_eq!(
            classify_inbox_doorbell(&legacy_reply).0,
            DoorbellKind::ReplyReady
        );
        let legacy_ask = base_entry(Intent::Ask, None, false);
        assert_eq!(
            classify_inbox_doorbell(&legacy_ask).0,
            DoorbellKind::ApprovedRequest
        );

        // SessionClosed takes top precedence.
        let mut closed = base_entry(Intent::Inform, Some(InboxItemKind::DaemonNotice), false);
        closed.session_closed_title = Some("work".into());
        assert_eq!(
            classify_inbox_doorbell(&closed).0,
            DoorbellKind::SessionClosed
        );
    }
}
