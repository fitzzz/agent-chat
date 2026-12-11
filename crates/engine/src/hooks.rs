//! Harness hook events (`ClientKind::Hook`):
//! - During a `TaintedTurnLease`, `PreToolUse` blocks shell egress, destructive git, and secret
//!   reads; `Stop` decrements `turns_left` and clears exhausted leases (never firing a nudge).
//! - Outside a lease, `SessionStart` / `UserPromptSubmit` / `PreInvocation` emit daemon-authored
//!   `Doorbell::render()` context lines for unread inbox items (Law L6: zero peer free text), and
//!   `Stop` fires a one-shot nudge per undelivered pull-floor ticket (`last_ring_floor && !nudged`).

use agentchat_ipc_contract::{HookEventParams, WakePath};
use agentchat_platform_api::Pid;
use agentchat_policy::{Doorbell, DoorbellKind, SafeLabel};
use agentchat_protocol::Intent;
use serde_json::{Value, json};

use crate::engine::{Caller, Engine, EngineError, InboxEntry};
use crate::tripwire::tainted_tool_block_reason;

fn doorbell_for_entry(entry: &InboxEntry) -> String {
    let (kind, thread_label) = if let Some(ref title) = entry.session_closed_title {
        (DoorbellKind::SessionClosed, SafeLabel::new(title))
    } else if entry.is_note {
        (DoorbellKind::NoteAvailable, SafeLabel::new("inbox"))
    } else if entry.live_capability.is_some() {
        (DoorbellKind::LiveQuestion, SafeLabel::new("inbox"))
    } else if entry.item.intent == Intent::Inform {
        (DoorbellKind::ReplyReady, SafeLabel::new("inbox"))
    } else {
        (DoorbellKind::ApprovedRequest, SafeLabel::new("inbox"))
    };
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
                let tool_text = params.payload.to_string();
                if let Some(reason) = tainted_tool_block_reason(&tool_text) {
                    return Ok(json!({
                        "decision": "block",
                        "reason": reason,
                        "ticket": lease.ticket,
                    }));
                }
            } else if event == "stop" || event == "turn_stop" || event == "turnstop" {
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
        if event == "stop" || event == "turn_stop" || event == "turnstop" {
            let nudge = {
                let mut st = self.state();
                let found = st.inbox.iter_mut().find(|entry| {
                    entry.endpoint.as_ref() == Some(endpoint)
                        && !entry.is_note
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
            return Ok(json!({ "decision": "allow" }));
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
            let lines: Vec<String> = {
                let st = self.state();
                st.inbox
                    .iter()
                    .filter(|entry| {
                        entry.endpoint.as_ref() == Some(endpoint)
                            && !entry.is_note
                            && entry.lease.is_none()
                    })
                    .map(doorbell_for_entry)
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
        if matches!(event.as_str(), "sessionend" | "session_end") {
            if let Some(endpoint) = caller.endpoint.as_ref() {
                self.auto_close_dead_endpoint(endpoint, "session_end_hook")
                    .await;
            }
            return Ok(json!({ "decision": "allow" }));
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
        let mut resp = self.hook_event(caller, params)?;
        let Some(endpoint) = caller.endpoint.as_ref() else {
            return Ok(resp);
        };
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
