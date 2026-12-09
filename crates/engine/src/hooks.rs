//! Harness hook events (`ClientKind::Hook`): during a `TaintedTurnLease` the owner's live
//! session may only answer the approved ticket — `PreToolUse` hooks block shell egress,
//! destructive git, and secret reads; `Stop` hooks decrement `turns_left` and clear exhausted
//! leases; outbound `ask`/`share_session`/`set_mode` are refused.

use agentchat_ipc_contract::HookEventParams;
use serde_json::{Value, json};

use crate::engine::{Caller, Engine, EngineError};
use crate::tripwire::tainted_tool_block_reason;

impl Engine {
    /// `hook.event`: returns `{ "decision": "allow" | "block", "reason"? }`.
    pub fn hook_event(
        &self,
        caller: &Caller,
        params: &HookEventParams,
    ) -> Result<Value, EngineError> {
        let Some(endpoint) = caller.endpoint.as_ref() else {
            return Ok(json!({ "decision": "allow" }));
        };
        let Some(lease) = self.active_lease(endpoint) else {
            return Ok(json!({ "decision": "allow" }));
        };
        let event = params.event.to_ascii_lowercase();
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
        Ok(json!({ "decision": "allow", "tainted_ticket": lease.ticket }))
    }
}
