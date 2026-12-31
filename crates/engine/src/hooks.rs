//! Harness hook events (`ClientKind::Hook`):
//! - During a `TaintedTurnLease`, `PreToolUse` blocks shell egress, destructive git, and secret
//!   reads; `Stop` decrements `turns_left` and clears exhausted leases (never firing a nudge).
//! - Outside a lease, `SessionStart` / `UserPromptSubmit` / `PreInvocation` emit daemon-authored
//!   `Doorbell::render()` context lines for unread inbox items (Law L6: zero peer free text), and
//!   `Stop` fires a one-shot nudge per undelivered pull-floor ticket (`last_ring_floor && !nudged`).
//! - During a human turn, requests waiting for their own turn collapse into one static notice that
//!   names no peer, and `Stop` hands the endpoint over to them (ICR HUMAN-TURN-DEFER-001).

use agentchat_ipc_contract::{HookEventParams, WakePath};
use agentchat_platform_api::Pid;
use agentchat_policy::{Doorbell, SafeLabel, guidance};
use serde_json::{Value, json};

use crate::engine::{Caller, Engine, EngineError, InboxEntry};
use crate::human_turn::{
    PromptClass, classify_prompt, extract_prompt_input, is_deferrable, is_stop_continuation,
    is_stop_event,
};
use crate::tripwire::tainted_payload_block_reason;
use crate::wait::classify_inbox_doorbell;

pub(crate) fn doorbell_for_entry(entry: &InboxEntry) -> String {
    let (kind, thread_label) = classify_inbox_doorbell(entry);
    Doorbell {
        kind,
        from: SafeLabel::new(&entry.item.from_display),
        thread_label,
        ticket: entry.item.ticket.clone(),
    }
    .render()
}

impl Engine {
    /// `hook.event`: synchronous core handler for `PreToolUse`, `Stop`, and prompt-context hooks.
    pub fn hook_event(
        &self,
        caller: &Caller,
        params: &HookEventParams,
    ) -> Result<Value, EngineError> {
        let Some(endpoint) = caller.endpoint.as_ref() else {
            return Ok(json!({ "decision": "allow" }));
        };
        let event = params.event.to_ascii_lowercase();

        if let Some(lease) = self.active_lease(endpoint) {
            if event == "pretooluse" || event == "pre_tool_use" {
                if let Some(reason) = tainted_payload_block_reason(&params.payload) {
                    return Ok(json!({
                        "decision": "block",
                        "reason": reason,
                        "ticket": lease.ticket,
                    }));
                }
            } else if is_stop_event(&event) {
                let remaining = {
                    let mut st = self.state();
                    if let Some(active) = st.leases.get_mut(endpoint) {
                        active.turns_left = active.turns_left.saturating_sub(1);
                        let rem = active.turns_left;
                        if rem == 0 {
                            st.leases.remove(endpoint);
                        }
                        rem
                    } else {
                        0
                    }
                };
                if remaining == 0 {
                    self.clear_peer_widening_fence(endpoint);
                }
                if tokio::runtime::Handle::try_current().is_ok() {
                    let engine = self.clone();
                    self.inner.tasks.spawn(async move {
                        engine.persist_leases().await;
                    });
                }
                return Ok(json!({
                    "decision": "allow",
                    "tainted_ticket": lease.ticket,
                    "turns_left": remaining,
                }));
            }
            return Ok(json!({ "decision": "allow", "tainted_ticket": lease.ticket }));
        }

        // No active tainted-turn lease.
        let guard_enforced = self.guard_status(endpoint) == agentchat_policy::GuardStatus::Enforced;
        if is_stop_event(&event) {
            // The harness ignores a second continuation; keep the one nudge for a `Stop` that can
            // still use it.
            if is_stop_continuation(&params.payload) {
                self.clear_peer_widening_fence(endpoint);
                return Ok(json!({ "decision": "allow" }));
            }
            let nudge = {
                let mut st = self.state();
                let found = st.inbox.iter_mut().find(|entry| {
                    entry.endpoint.as_ref() == Some(endpoint)
                        && !entry.is_note
                        && !entry.human_only
                        && !entry.reply_optional
                        && (!entry.awaiting_hook_proof || guard_enforced)
                        && !entry.quiet_ride_along
                        && entry.lease.is_none()
                        && entry.last_ring_floor
                        && !entry.nudged
                });
                found.map(|entry| {
                    entry.nudged = true;
                    (entry.item.ticket.clone(), doorbell_for_entry(entry))
                })
            };
            if let Some((ticket, reason)) = nudge {
                if tokio::runtime::Handle::try_current().is_ok() {
                    let engine = self.clone();
                    self.inner.tasks.spawn(async move {
                        engine.persist_inbox().await;
                    });
                }
                return Ok(json!({
                    "decision": "block",
                    "reason": reason,
                    "ticket": ticket,
                }));
            }
            self.clear_peer_widening_fence(endpoint);
            return Ok(json!({ "decision": "allow" }));
        }

        if matches!(event.as_str(), "userpromptsubmit" | "user_prompt_submit") {
            let prompt_class =
                extract_prompt_input(&params.payload).map(|text| classify_prompt(&text));
            let is_daemon_or_machine = prompt_class.is_some_and(|c| {
                matches!(
                    c,
                    PromptClass::AgentChatWake | PromptClass::MachineNotification
                )
            });
            if !is_daemon_or_machine {
                self.clear_peer_widening_fence(endpoint);
            }
            if prompt_class.is_none_or(|c| c == PromptClass::Human) {
                self.clear_peer_influenced(endpoint);
            }
        }

        if matches!(
            event.as_str(),
            "sessionstart"
                | "session_start"
                | "userpromptsubmit"
                | "user_prompt_submit"
                | "preinvocation"
                | "pre_invocation"
        ) {
            let now = self.now();
            let lines: Vec<String> = {
                let st = self.state();
                let human_turn = st.human_turn_active(endpoint, now);
                let mut deferred_shown = false;
                st.inbox
                    .iter()
                    .filter(|entry| {
                        entry.endpoint.as_ref() == Some(endpoint)
                            && !entry.is_note
                            && !entry.human_only
                            && (!entry.awaiting_hook_proof || guard_enforced)
                            && !entry.quiet_ride_along
                            && entry.lease.is_none()
                    })
                    .filter_map(|entry| {
                        if human_turn && is_deferrable(entry) {
                            let first = !std::mem::replace(&mut deferred_shown, true);
                            return first
                                .then(|| guidance::HUMAN_TURN_HOOK_DEFER_NOTICE.to_string());
                        }
                        Some(doorbell_for_entry(entry))
                    })
                    .collect()
            };
            if !lines.is_empty() {
                return Ok(json!({
                    "decision": "allow",
                    "context": lines.join("\n"),
                }));
            }
        }

        Ok(json!({ "decision": "allow" }))
    }

    /// Async IPC entrypoint for `hook.event` without a kernel peer PID (unit tests / direct calls).
    pub async fn hook_event_async(
        &self,
        caller: &Caller,
        params: &HookEventParams,
    ) -> Result<Value, EngineError> {
        self.hook_event_inner(caller, None, false, params).await
    }

    /// Async IPC entrypoint for `hook.event` carrying the kernel-attested `peer_pid` so
    /// proof-of-hook heartbeats anchor to the live harness process `(pid, started_at_ms)` across
    /// daemon restarts, and adds daemon-authored wake-path hints on prompt hooks.
    pub async fn hook_event_from_peer(
        &self,
        caller: &Caller,
        peer_pid: Option<Pid>,
        params: &HookEventParams,
    ) -> Result<Value, EngineError> {
        self.hook_event_inner(caller, peer_pid, true, params).await
    }

    async fn hook_event_inner(
        &self,
        caller: &Caller,
        peer_pid: Option<Pid>,
        require_process_anchor: bool,
        params: &HookEventParams,
    ) -> Result<Value, EngineError> {
        let event = params.event.to_ascii_lowercase();
        if caller
            .endpoint
            .as_ref()
            .is_some_and(|ep| self.has_no_real_hooks(ep))
        {
            return Ok(json!({ "decision": "allow" }));
        }
        if matches!(event.as_str(), "sessionend" | "session_end") {
            if let Some(endpoint) = caller.endpoint.as_ref() {
                self.record_hook_conversation_only(
                    endpoint,
                    peer_pid,
                    require_process_anchor,
                    &params.harness,
                    &params.payload,
                )
                .await;
                if crate::live::is_host_managed_endpoint(endpoint) {
                    // Persistent host-managed endpoints (Paseo, Herdr, T3 Code) keep their
                    // shares and group room memberships across child harness recycles (`server
                    // restart`); only release active confinement and clear the exiting child PID
                    // anchor while `reap_dead_sessions` enforces the host-absence grace window.
                    self.on_host_child_recycle(endpoint).await;
                } else {
                    self.park_dead_endpoint(endpoint, "session_end_hook").await;
                }
            }
            return Ok(json!({ "decision": "allow" }));
        }
        if let Some(endpoint) = caller.endpoint.as_ref() {
            // A hook from this endpoint proves its session is live again and may carry a
            // verified conversation ID matching a parked session (`agy resume`, `claude --resume`,
            // `codex resume`).
            self.observe_hook_conversation_and_resume(
                endpoint,
                peer_pid,
                require_process_anchor,
                &params.harness,
                &params.payload,
            )
            .await;
        }
        if let Some(endpoint) = caller.endpoint.as_ref()
            && let Some(resp) = self
                .confined_hook_event(
                    endpoint,
                    peer_pid,
                    require_process_anchor,
                    &params.harness,
                    &event,
                    &params.payload,
                )
                .await
        {
            return Ok(resp);
        }
        let leased = if let Some(endpoint) = caller.endpoint.as_ref()
            && is_stop_event(&event)
        {
            let leased = self.active_lease(endpoint).is_some();
            if !leased
                && let Some(resp) = self.hand_over_human_turn(endpoint, &params.payload).await
            {
                if resp.get("decision").and_then(Value::as_str) != Some("block") {
                    self.clear_peer_widening_fence(endpoint);
                }
                return Ok(resp);
            }
            leased
        } else {
            false
        };
        let mut resp = self.hook_event(caller, params)?;
        let Some(endpoint) = caller.endpoint.as_ref() else {
            return Ok(resp);
        };
        if leased {
            self.hand_over_fenced_human_turn(endpoint);
        }
        let is_prompt_hook = matches!(
            event.as_str(),
            "sessionstart"
                | "session_start"
                | "userpromptsubmit"
                | "user_prompt_submit"
                | "preinvocation"
                | "pre_invocation"
        );
        if is_prompt_hook
            && resp.get("context").is_none()
            && self.active_lease(endpoint).is_none()
            && !self.is_human_turn_active(endpoint)
            && self.has_active_interest(endpoint).await
            && self.endpoint_wake_path(Some(endpoint)).await == WakePath::NextTurn
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert(
                "context".to_string(),
                json!("[agent-chat] This session has an active share or pending request; call `inbox` or `listen` to receive updates."),
            );
        }
        Ok(resp)
    }
}
