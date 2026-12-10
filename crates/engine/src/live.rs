//! AUTO-LIVE-001 zero-click live answering under verified, fail-closed confinement.
//!
//! * **Proof of hook.** Every `hook.event` records a heartbeat for the PID-bound endpoint; only
//!   endpoints whose harness hook reached the daemon in THIS run are `GuardStatus::Enforced`.
//!   Without it `LiveReadOnly` fails closed to `HoldReason::LiveConfinementUnavailable`.
//! * **Lease at content release.** A confined turn starts when peer content is actually handed
//!   to the agent (`mcp.inbox` / `mcp.wait(ToolResult)`), never when a doorbell merely rings.
//!   `Answering` -> `Cooling` (after `reply`) -> released (`Stop`, `UserPromptSubmit`,
//!   first `PreInvocation`, owner Stop, or the `NoAnswer` shadow timer).
//! * **Fail-closed marker.** While a turn is active the daemon keeps an owner-only (`0600`)
//!   marker in `<runtime>/confine/<hash>.json` so `agentchat hook` denies mutating tools if it
//!   cannot reach the daemon.
//! * **Wait-or-Park.** A mutating tool in `ReadOnly` first consults the effective
//!   `ActionPolicy` (unforgeable `ActGrant`), then pops a decision card and waits up to
//!   `Limits::inbox_wait_max_s`; a late Allow is parked and wakes the agent with
//!   `DoorbellKind::ActionApproved`.
//! * **FIFO live queue.** One confined turn per endpoint; later live asks wait in the inbox and
//!   are rung in arrival order once the turn ends (same-peer follow-ups flow during `Cooling`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use agentchat_ipc_contract::ClientKind;
use agentchat_policy::confine::{
    ActionRequestPreview, ConfineCapability, ConfinePhase, ConfineVerdict, HarnessKind,
    evaluate_tool, tool_paths,
};
use agentchat_policy::{
    Cleared, GuardStatus, HoldReason, InboundDelivery, OwnerDecision, authorize_action,
    build_doorbell,
};
use agentchat_ports::{DirectoryError, EndpointId, SharedSessionRecord};
use agentchat_protocol::{
    ActionPolicy, DeviceAddr, GrantId, HoldId, Intent, SharedSessionId, TaskId, ThreadId,
    Timestamp, TrustLevel,
};
use agentchat_server_contract::{
    UpdateAccountActionPolicyRequest, UpdateSessionActionPolicyRequest,
};
use agentchat_viewmodel::{ActionRequestView, ActiveTurnBanner, ApprovalCard, DomainEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::engine::{
    Caller, ChangeOrigin, Direction, Engine, EngineError, InboxEntry, MAX_LABEL_CHARS,
    MAX_TRACKED_THREADS, sanitize_label,
};
use crate::holds::DecideOutcome;

/// `local_settings` key of the account-wide "Actions from my other computers" default.
pub const ACCOUNT_OWN_COMPUTERS_KEY: &str = "account_allow_own_computer_actions";
/// Hook reason when a parked action escalation timed out (Wait-or-Park).
pub const ACTION_WAIT_REASON: &str =
    "Waiting for owner approval in Agent Chat; do not retry until resumed.";
/// Hook reason when the owner declined an action.
pub const ACTION_DECLINED_REASON: &str = "Owner declined this action.";
/// Stop-hook nudge while a peer request is still unanswered.
pub const REPLY_FIRST_REASON: &str = "A teammate's agent is waiting: answer the peer request with the Agent Chat `reply` tool before finishing.";
/// Directory under `AppPaths::runtime_dir()` holding confine markers.
pub const CONFINE_DIR: &str = "confine";

/// Latest proof-of-hook heartbeat for one endpoint (current daemon run only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookProof {
    pub harness: HarnessKind,
    pub last_heartbeat_at: Timestamp,
}

/// One active confined live turn (at most one per endpoint).
#[derive(Clone, Debug)]
pub struct ConfinedTurn {
    pub endpoint: EndpointId,
    pub ticket: TaskId,
    pub thread: ThreadId,
    pub peer: DeviceAddr,
    pub grant: GrantId,
    pub session: Option<SharedSessionId>,
    pub harness: HarnessKind,
    pub phase: ConfinePhase,
    pub capability: ConfineCapability,
    pub started_at: Timestamp,
    /// `NoAnswer` shadow-hold deadline while `Answering` (renewed by `PreToolUse` heartbeats).
    pub shadow_deadline: Timestamp,
    pub marker_expires_at: Timestamp,
    /// One-shot owner allowances (`Allow once`) not yet consumed.
    pub allow_once: u32,
    /// The Stop hook already asked the agent once to reply before finishing.
    pub stop_nudged: bool,
}

/// A pending action escalation (Wait-or-Park decision card).
#[derive(Debug)]
pub struct ActionHold {
    pub endpoint: EndpointId,
    pub ticket: TaskId,
    pub session: Option<SharedSessionId>,
    pub card: ApprovalCard,
    pub waiter: Option<oneshot::Sender<OwnerDecision>>,
    /// The hook stopped waiting; a later Allow wakes the agent with `ActionApproved`.
    pub parked: bool,
}

/// On-disk confine marker (`0600`), read by `agentchat hook` only when the daemon is down.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfineMarker {
    pub endpoint: String,
    pub harness: HarnessKind,
    pub phase: ConfinePhase,
    pub capability: ConfineCapability,
    #[serde(default)]
    pub repo_root: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    pub ticket: TaskId,
    pub expires_at: Timestamp,
}

/// Inbox visibility while live turns are active (FIFO queue + hop containment).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LiveFilter {
    /// No confined turn: everything visible, but at most ONE live request per release.
    Open,
    /// `Answering`: only the turn's own ticket.
    OnlyTicket(TaskId),
    /// `Cooling`: only traffic from the same connected peer (at most one new live request).
    SamePeer(DeviceAddr),
}

/// Decides whether `entry` may be released under `filter`; `live_taken` enforces one live
/// request per release.
pub(crate) fn live_entry_visible(
    filter: &LiveFilter,
    entry: &InboxEntry,
    live_taken: &mut bool,
) -> bool {
    let is_live = entry.live_capability.is_some();
    let allowed = match filter {
        LiveFilter::Open => true,
        LiveFilter::OnlyTicket(tk) => &entry.item.ticket == tk,
        LiveFilter::SamePeer(peer) => entry.peer.as_ref() == Some(peer),
    };
    if !allowed {
        return false;
    }
    if is_live && !matches!(filter, LiveFilter::OnlyTicket(_)) {
        if *live_taken {
            return false;
        }
        *live_taken = true;
    }
    true
}

/// Why a confined turn ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseReason {
    /// Agent finished its turn (`Stop`).
    TurnEnded,
    /// Human took over the keyboard (`UserPromptSubmit` / first `PreInvocation`).
    HumanTookOver,
    /// Owner pressed Stop in the panel.
    OwnerStopped,
    /// `NoAnswer` shadow timer elapsed.
    ShadowExpired,
}

fn hook_tool_name(payload: &Value) -> String {
    ["tool_name", "toolName", "tool", "name"]
        .iter()
        .find_map(|k| payload.get(*k).and_then(Value::as_str))
        .unwrap_or_default()
        .to_string()
}

fn hook_tool_input(payload: &Value) -> Value {
    [
        "tool_input",
        "toolInput",
        "input",
        "arguments",
        "args",
        "parameters",
    ]
    .iter()
    .find_map(|k| payload.get(*k))
    .cloned()
    .unwrap_or(Value::Null)
}

fn allow() -> Value {
    json!({ "decision": "allow" })
}

fn block(reason: &str) -> Value {
    json!({ "decision": "block", "reason": reason })
}

impl Engine {
    // -----------------------------------------------------------------------------------------
    // Proof of hook
    // -----------------------------------------------------------------------------------------

    /// Records a proof-of-hook heartbeat for `endpoint` (any harness hook event).
    pub fn record_hook_heartbeat(&self, endpoint: &EndpointId, harness: &str) {
        let Some(kind) = HarnessKind::parse(harness) else {
            return;
        };
        let now = self.now();
        self.state().hooks.insert(
            endpoint.clone(),
            HookProof {
                harness: kind,
                last_heartbeat_at: now,
            },
        );
    }

    /// `Enforced` iff a verified harness hook reached the daemon for `endpoint` in this run AND
    /// the daemon can write fail-closed confine markers.
    #[must_use]
    pub fn guard_status(&self, endpoint: &EndpointId) -> GuardStatus {
        if self.inner.cfg.write_private_file.is_some() && self.state().hooks.contains_key(endpoint)
        {
            GuardStatus::Enforced
        } else {
            GuardStatus::Unverified
        }
    }

    // -----------------------------------------------------------------------------------------
    // Action policies (two-dial trust model)
    // -----------------------------------------------------------------------------------------

    /// Account-wide default: OFF (`AskBeforeActions`) unless locally confirmed ON.
    #[must_use]
    pub fn account_action_policy(&self) -> ActionPolicy {
        if self.state().allow_own_computer_actions {
            ActionPolicy::AllowOwnComputers
        } else {
            ActionPolicy::AskBeforeActions
        }
    }

    /// Session override, or the account default when the session inherits.
    #[must_use]
    pub fn effective_action_policy(&self, session: &SharedSessionRecord) -> ActionPolicy {
        session
            .action_policy
            .unwrap_or_else(|| self.account_action_policy())
    }

    /// `true` iff `addr` is another device of THIS participant, pinned locally with
    /// `trust >= VerifiedByLink` (never trusting a server claim alone).
    pub async fn sender_is_verified_own_device(&self, addr: &DeviceAddr) -> bool {
        let me = self.me();
        if addr.participant != me.participant || addr.device == me.device {
            return false;
        }
        matches!(
            self.inner.store.get_pinned_device(addr).await,
            Ok(Some(p)) if !p.revoked && p.trust >= TrustLevel::VerifiedByLink
        )
    }

    /// Loads the locally authoritative account default (missing = OFF).
    pub(crate) async fn load_account_action_policy(&self) {
        let on = matches!(
            self.inner
                .store
                .get_local_setting(ACCOUNT_OWN_COMPUTERS_KEY)
                .await,
            Ok(Some(v)) if v == "true"
        );
        self.state().allow_own_computer_actions = on;
        self.inner
            .views
            .emit(&DomainEvent::AccountActionPolicyChanged {
                allow_own_computer_actions: on,
            });
    }

    async fn verify_presence(&self, reason: &str) -> Result<(), EngineError> {
        let presence = &self.inner.platform.presence;
        if !presence.available().await {
            return Ok(());
        }
        match presence.verify(reason).await {
            Ok(proof) if proof.verified => Ok(()),
            _ => Err(EngineError::Forbidden(
                "user presence was not verified".to_string(),
            )),
        }
    }

    /// `account.set_action_policy` / view `SetAccountActionPolicy` (Law L8: OFF applies at once;
    /// ON is a standing widening confirmed with user presence on this device).
    pub async fn set_account_action_policy(
        &self,
        caller: &Caller,
        allow_own_computer_actions: bool,
        origin: ChangeOrigin,
    ) -> Result<bool, EngineError> {
        if matches!(caller.kind, ClientKind::McpShim | ClientKind::Hook) {
            return Err(EngineError::Forbidden(
                "agents can never change action policies".to_string(),
            ));
        }
        let current = self.state().allow_own_computer_actions;
        let widening = allow_own_computer_actions && !current;
        if widening {
            if origin == ChangeOrigin::Web {
                return Err(EngineError::Forbidden(
                    "web widening must go through a setting request".to_string(),
                ));
            }
            if !caller.is_local_human() {
                return Err(EngineError::Forbidden(
                    "turning on actions from your other computers needs a local human".to_string(),
                ));
            }
            self.verify_presence("Allow your other computers to make changes without asking")
                .await?;
        }
        self.inner
            .store
            .put_local_setting(
                ACCOUNT_OWN_COMPUTERS_KEY,
                if allow_own_computer_actions {
                    "true"
                } else {
                    "false"
                },
            )
            .await?;
        self.state().allow_own_computer_actions = allow_own_computer_actions;
        if !allow_own_computer_actions {
            // Tightening immediately downgrades any active turn whose session inherits the
            // account default back to ReadOnly.
            let sessions = self
                .inner
                .store
                .list_shared_sessions()
                .await
                .unwrap_or_default();
            let mut st = self.state();
            for turn in st.turns.values_mut() {
                if let Some(sid) = &turn.session
                    && sessions
                        .iter()
                        .find(|s| &s.id == sid)
                        .is_some_and(|s| s.action_policy.is_none())
                {
                    turn.capability = ConfineCapability::ReadOnly;
                }
            }
        }
        self.inner
            .views
            .emit(&DomainEvent::AccountActionPolicyChanged {
                allow_own_computer_actions,
            });
        if origin == ChangeOrigin::Local {
            match self
                .inner
                .directory
                .set_account_action_policy(&UpdateAccountActionPolicyRequest {
                    allow_own_computer_actions,
                })
                .await
            {
                Ok(()) | Err(DirectoryError::NotImplemented(_)) => {}
                Err(err) => {
                    tracing::warn!(target: "agentchat::live", %err, "account action policy sync failed");
                }
            }
        }
        self.refresh_sessions_view().await;
        self.bump();
        Ok(allow_own_computer_actions)
    }

    /// `share.set_action_policy` / view `SetSessionActionPolicy` (Law L8: tighten at once,
    /// widen only from a local human with user presence; agents can never call this).
    pub async fn set_session_action_policy(
        &self,
        caller: &Caller,
        session_id: &SharedSessionId,
        policy: Option<ActionPolicy>,
        origin: ChangeOrigin,
    ) -> Result<ActionPolicy, EngineError> {
        if matches!(caller.kind, ClientKind::McpShim | ClientKind::Hook) {
            return Err(EngineError::Forbidden(
                "agents can never change action policies".to_string(),
            ));
        }
        let session = self.session_record(session_id).await?;
        if session.stopped {
            return Err(EngineError::Invalid(
                "session is no longer shared".to_string(),
            ));
        }
        let before = self.effective_action_policy(&session);
        let after = policy.unwrap_or_else(|| self.account_action_policy());
        let widening = after > before;
        if widening {
            if origin == ChangeOrigin::Web {
                return Err(EngineError::Forbidden(
                    "web widening must go through a setting request".to_string(),
                ));
            }
            if !caller.is_local_human() {
                return Err(EngineError::Forbidden(
                    "widening actions needs a local human".to_string(),
                ));
            }
            if let Some(cap) = self
                .repo_policy_fail_closed(&session)
                .and_then(|p| p.max_action_policy)
                && after > cap
            {
                return Err(EngineError::Forbidden(
                    "repository policy caps actions for this session".to_string(),
                ));
            }
            self.verify_presence("Let teammates' agents make changes in this session")
                .await?;
        }
        self.inner
            .store
            .set_session_action_policy(session_id, policy)
            .await?;
        if origin == ChangeOrigin::Local {
            match self
                .inner
                .directory
                .set_session_action_policy(
                    session_id,
                    &UpdateSessionActionPolicyRequest {
                        action_policy: policy,
                    },
                )
                .await
            {
                Ok(()) | Err(DirectoryError::NotImplemented(_) | DirectoryError::NotFound(_)) => {}
                Err(err) => {
                    tracing::warn!(target: "agentchat::live", %err, "session action policy sync failed");
                }
            }
        }
        if !widening {
            // Tightening immediately downgrades any active turn of this session.
            let mut st = self.state();
            for turn in st.turns.values_mut() {
                if turn.session.as_ref() == Some(session_id)
                    && after == ActionPolicy::AskBeforeActions
                {
                    turn.capability = ConfineCapability::ReadOnly;
                }
            }
        }
        self.refresh_sessions_view().await;
        self.bump();
        Ok(after)
    }

    // -----------------------------------------------------------------------------------------
    // Turn budgets
    // -----------------------------------------------------------------------------------------

    /// Clamps a human turn budget to `Limits::max_auto_round_trips_per_thread`.
    #[must_use]
    pub fn clamp_turn_budget(&self, budget: u16) -> u16 {
        let max = u16::try_from(self.limits().max_auto_round_trips_per_thread).unwrap_or(u16::MAX);
        budget.clamp(1, max.max(1))
    }

    /// Records one request on `thread` (either direction) and returns the turns remaining.
    pub(crate) fn note_thread_request(
        &self,
        thread: &ThreadId,
        budget: Option<u16>,
    ) -> Option<u16> {
        let budget = budget.map(|b| self.clamp_turn_budget(b));
        let mut st = self.state();
        if let Some(b) = budget {
            st.thread_budgets.entry(thread.clone()).or_insert(b);
        }
        while st.thread_turns_used.len() >= MAX_TRACKED_THREADS
            && !st.thread_turns_used.contains_key(thread)
        {
            let Some(oldest) = st.thread_turns_used.keys().next().cloned() else {
                break;
            };
            st.thread_turns_used.remove(&oldest);
            st.thread_budgets.remove(&oldest);
        }
        let used = st.thread_turns_used.entry(thread.clone()).or_insert(0);
        *used = used.saturating_add(1);
        let used = *used;
        st.thread_budgets
            .get(thread)
            .map(|b| b.saturating_sub(used))
    }

    /// Turns remaining on `thread`'s budget (None when no budget applies).
    #[must_use]
    pub fn turns_remaining(&self, thread: &ThreadId) -> Option<u16> {
        let st = self.state();
        let budget = st.thread_budgets.get(thread)?;
        let used = st.thread_turns_used.get(thread).copied().unwrap_or(0);
        Some(budget.saturating_sub(used))
    }

    /// Budget carried on outbound requests for `thread` (explicit request wins).
    #[must_use]
    pub fn thread_budget(&self, thread: &ThreadId) -> Option<u16> {
        self.state().thread_budgets.get(thread).copied()
    }

    // -----------------------------------------------------------------------------------------
    // Confined turns
    // -----------------------------------------------------------------------------------------

    /// Active confined turn for `endpoint`.
    #[must_use]
    pub fn confined_turn(&self, endpoint: &EndpointId) -> Option<ConfinedTurn> {
        self.state().turns.get(endpoint).cloned()
    }

    pub(crate) fn live_filter(&self, endpoint: &EndpointId) -> LiveFilter {
        match self.state().turns.get(endpoint) {
            None => LiveFilter::Open,
            Some(t) if t.phase == ConfinePhase::Answering => {
                LiveFilter::OnlyTicket(t.ticket.clone())
            }
            Some(t) => LiveFilter::SamePeer(t.peer.clone()),
        }
    }

    fn marker_path(&self, endpoint: &EndpointId) -> PathBuf {
        let digest = agentchat_crypto::audit_chain_next(
            &[0u8; 32],
            format!("agentchat/v1/confine/{}", endpoint.0).as_bytes(),
        );
        self.inner
            .platform
            .paths
            .runtime_dir()
            .join(CONFINE_DIR)
            .join(format!("{}.json", crate::rng::to_hex(&digest)))
    }

    async fn write_marker(&self, turn: &ConfinedTurn) {
        let Some(writer) = self.inner.cfg.write_private_file.clone() else {
            return;
        };
        let endpoint = self
            .inner
            .endpoints
            .list()
            .await
            .into_iter()
            .find(|e| e.id == turn.endpoint);
        let marker = ConfineMarker {
            endpoint: turn.endpoint.0.clone(),
            harness: turn.harness,
            phase: turn.phase,
            capability: turn.capability,
            repo_root: endpoint
                .as_ref()
                .and_then(|e| e.repo_root.as_ref())
                .map(|p| p.to_string_lossy().into_owned()),
            cwd: endpoint
                .as_ref()
                .and_then(|e| e.cwd.as_ref())
                .map(|p| p.to_string_lossy().into_owned()),
            ticket: turn.ticket.clone(),
            expires_at: turn.marker_expires_at,
        };
        let Ok(bytes) = serde_json::to_vec(&marker) else {
            return;
        };
        let path = self.marker_path(&turn.endpoint);
        if let Err(err) = writer(&path, &bytes) {
            tracing::warn!(target: "agentchat::live", %err, "could not write confine marker");
        }
    }

    fn remove_marker(&self, endpoint: &EndpointId) {
        let _ = std::fs::remove_file(self.marker_path(endpoint));
    }

    fn marker_ttl_s(&self) -> u64 {
        u64::from(self.limits().wake_grace_s).saturating_mul(2)
    }

    /// Mints (or advances) the confined turn when live peer content is released to the agent.
    pub(crate) async fn begin_confined_turns(
        &self,
        endpoint: &EndpointId,
        released: Vec<(TaskId, ConfineCapability)>,
    ) {
        for (ticket, capability) in released {
            let Some(t) = self
                .ticket(&ticket)
                .filter(|t| t.direction == Direction::Inbound)
            else {
                continue;
            };
            let harness = self
                .state()
                .hooks
                .get(endpoint)
                .map_or(HarnessKind::Claude, |h| h.harness);
            let now = self.now();
            let turn = ConfinedTurn {
                endpoint: endpoint.clone(),
                ticket: ticket.clone(),
                thread: t.thread.clone(),
                peer: t.peer.clone(),
                grant: t.grant.clone(),
                session: t.session.clone(),
                harness,
                phase: ConfinePhase::Answering,
                capability,
                started_at: now,
                shadow_deadline: now.saturating_add_secs(u64::from(self.limits().wake_grace_s)),
                marker_expires_at: now.saturating_add_secs(self.marker_ttl_s()),
                allow_once: 0,
                stop_nudged: false,
            };
            self.state().turns.insert(endpoint.clone(), turn.clone());
            self.write_marker(&turn).await;
            let (peer_display, _) = self.peer_display(&t.peer).await;
            let device = self.peer_device_label(&t.peer).await;
            let display = match device {
                Some(d) => format!("{peer_display} ({d})"),
                None => peer_display,
            };
            if let Some(session) = t.session.clone() {
                self.inner
                    .views
                    .emit(&DomainEvent::ActiveTurnChanged(Some(ActiveTurnBanner {
                        session,
                        peer_display: display,
                        read_only: capability == ConfineCapability::ReadOnly,
                        started_at: now,
                    })));
            }
        }
        self.bump();
    }

    /// Human device label for a peer (from paired routes, then the directory).
    pub(crate) async fn peer_device_label(&self, addr: &DeviceAddr) -> Option<String> {
        if let Ok(received) = self.inner.store.list_received_shares().await
            && let Some(r) = received
                .iter()
                .rev()
                .find(|r| &r.owner == addr && !r.peer_device_name.is_empty())
        {
            return Some(sanitize_label(&r.peer_device_name, MAX_LABEL_CHARS, ""))
                .filter(|s| !s.is_empty());
        }
        let devices = self.inner.directory.devices(&addr.participant).await.ok()?;
        devices
            .into_iter()
            .find(|d| d.id == addr.device)
            .map(|d| sanitize_label(&d.name, MAX_LABEL_CHARS, ""))
            .filter(|s| !s.is_empty())
    }

    /// Moves the turn to `Cooling` after a successful `reply` to its ticket.
    pub(crate) async fn cool_confined_turn(&self, endpoint: &EndpointId, ticket: &TaskId) {
        let updated = {
            let mut st = self.state();
            st.live_deliveries.remove(ticket);
            match st.turns.get_mut(endpoint) {
                Some(turn) if &turn.ticket == ticket => {
                    turn.phase = ConfinePhase::Cooling;
                    turn.capability = ConfineCapability::ReadOnly;
                    turn.allow_once = 0;
                    Some(turn.clone())
                }
                _ => None,
            }
        };
        if let Some(turn) = updated {
            self.write_marker(&turn).await;
        }
        self.bump();
    }

    /// Ends the confined turn for `endpoint`; an unanswered request escalates as `NoAnswer`.
    pub async fn release_confined_turn(&self, endpoint: &EndpointId, reason: ReleaseReason) {
        let Some(turn) = self.state().turns.remove(endpoint) else {
            return;
        };
        self.remove_marker(endpoint);
        // Every parked or waiting action card of this turn is void now.
        let stale: Vec<HoldId> = {
            let mut st = self.state();
            let ids: Vec<HoldId> = st
                .action_holds
                .iter()
                .filter(|(_, h)| &h.endpoint == endpoint)
                .map(|(id, _)| id.clone())
                .collect();
            for id in &ids {
                if let Some(mut h) = st.action_holds.remove(id)
                    && let Some(tx) = h.waiter.take()
                {
                    let _ = tx.send(OwnerDecision::Decline);
                }
            }
            ids
        };
        for hold in stale {
            self.inner.views.emit(&DomainEvent::HoldResolved { hold });
        }
        if turn.phase == ConfinePhase::Answering {
            tracing::info!(target: "agentchat::live", ?reason, ticket = %turn.ticket, "live turn ended without a reply; escalating");
            self.escalate_no_answer(&turn.ticket).await;
        }
        self.inner.views.emit(&DomainEvent::ActiveTurnChanged(None));
        self.bump();
        self.ring_next_live(endpoint).await;
    }

    /// Converts an unanswered auto-live request into an owner hold (`HoldReason::NoAnswer`).
    pub(crate) async fn escalate_no_answer(&self, ticket: &TaskId) {
        let delivery = self.state().live_deliveries.remove(ticket);
        {
            let mut st = self.state();
            st.inbox
                .retain(|e| !(e.item.ticket == *ticket && e.live_capability.is_some()));
        }
        self.persist_inbox().await;
        let still_open = self.ticket(ticket).is_some_and(|t| t.is_open());
        if let Some(delivery) = delivery
            && still_open
        {
            self.escalate_or_hold(None, &delivery, HoldReason::NoAnswer, Vec::new(), None)
                .await;
        }
    }

    /// Rings the oldest queued live request for `endpoint` once it is free (FIFO queue).
    pub(crate) async fn ring_next_live(&self, endpoint: &EndpointId) {
        if self.state().turns.contains_key(endpoint) {
            return;
        }
        let next = {
            let st = self.state();
            st.inbox
                .iter()
                .find(|e| {
                    e.endpoint.as_ref() == Some(endpoint)
                        && e.live_capability.is_some()
                        && e.lease.is_none()
                })
                .map(|e| e.item.ticket.clone())
        };
        let Some(ticket) = next else {
            return;
        };
        let delivery = self.state().live_deliveries.get(&ticket).cloned();
        let Some(delivery) = delivery else {
            return;
        };
        self.ring_live(endpoint, &delivery).await;
    }

    /// Rings the live session with a zero-free-text `LiveQuestion` doorbell.
    pub(crate) async fn ring_live(
        &self,
        endpoint: &EndpointId,
        delivery: &Cleared<InboundDelivery>,
    ) {
        let d = delivery.get();
        let (from_display, _) = self.peer_display(&d.from).await;
        let title = match &d.body.target {
            Some(s) => self.session_record(s).await.map_or_else(
                |_| "a shared session".to_string(),
                |r| sanitize_label(&r.title, MAX_LABEL_CHARS, "a shared session"),
            ),
            None => "a shared session".to_string(),
        };
        let Some(bell) = build_doorbell(delivery, &from_display, &title) else {
            return;
        };
        let ticket = d.body.task.clone();
        match self.ring_with_ledger(&ticket, endpoint, bell).await {
            Ok(agentchat_connector_api::DeliveryOutcome::Queued) => {
                let wake = self.endpoint_wake_path(Some(endpoint)).await;
                if wake == agentchat_ipc_contract::WakePath::NextTurn {
                    {
                        let mut st = self.state();
                        if let Some(entry) = st.inbox.iter_mut().rev().find(|e| {
                            e.endpoint.as_ref() == Some(endpoint) && e.item.ticket == ticket
                        }) {
                            entry.last_ring_floor = true;
                        }
                    }
                    self.persist_inbox().await;
                }
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(target: "agentchat::live", %err, "live doorbell failed");
            }
        }
    }

    /// Shadow timer: confined turns stuck in `Answering` past their deadline escalate as
    /// `NoAnswer`; markers of turns idling in `Cooling` are refreshed or released.
    pub async fn expire_confined_turns(&self) -> usize {
        let now = self.now();
        let expired: Vec<EndpointId> = self
            .state()
            .turns
            .values()
            .filter(|t| {
                (t.phase == ConfinePhase::Answering && t.shadow_deadline <= now)
                    || (t.phase == ConfinePhase::Cooling && t.marker_expires_at <= now)
            })
            .map(|t| t.endpoint.clone())
            .collect();
        for ep in &expired {
            self.release_confined_turn(ep, ReleaseReason::ShadowExpired)
                .await;
        }
        expired.len()
    }

    /// View intent `StopActiveTurn` (local human only).
    pub async fn stop_active_turn(
        &self,
        caller: &Caller,
        session: &SharedSessionId,
    ) -> Result<(), EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "only a local human can stop a live turn".to_string(),
            ));
        }
        let endpoint = self
            .state()
            .turns
            .values()
            .find(|t| t.session.as_ref() == Some(session))
            .map(|t| t.endpoint.clone())
            .ok_or_else(|| EngineError::NotFound("no live turn is active".to_string()))?;
        self.release_confined_turn(&endpoint, ReleaseReason::OwnerStopped)
            .await;
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Hook events
    // -----------------------------------------------------------------------------------------

    /// AUTO-LIVE-001 hook handling layered before the legacy tainted-lease handler. Returns
    /// `None` when no confined turn governs this event.
    pub(crate) async fn confined_hook_event(
        &self,
        endpoint: &EndpointId,
        harness: &str,
        event: &str,
        payload: &Value,
    ) -> Option<Value> {
        self.record_hook_heartbeat(endpoint, harness);
        let is_pre_tool = matches!(event, "pretooluse" | "pre_tool_use");
        let is_stop = matches!(event, "stop" | "turn_stop" | "turnstop");
        let is_prompt = matches!(event, "userpromptsubmit" | "user_prompt_submit");
        let is_pre_invocation = matches!(event, "preinvocation" | "pre_invocation");
        let turn = self.confined_turn(endpoint)?;
        if is_prompt {
            self.release_confined_turn(endpoint, ReleaseReason::HumanTookOver)
                .await;
            return None;
        }
        if is_pre_invocation {
            let first = payload
                .get("invocationNum")
                .or_else(|| payload.get("invocation_num"))
                .and_then(Value::as_u64)
                .is_none_or(|n| n == 0);
            if first {
                self.release_confined_turn(endpoint, ReleaseReason::HumanTookOver)
                    .await;
            }
            return None;
        }
        if is_stop {
            let already_continuing = [
                "stop_hook_active",
                "continuationActive",
                "continuation_active",
            ]
            .iter()
            .any(|k| payload.get(*k).and_then(Value::as_bool) == Some(true));
            if turn.phase == ConfinePhase::Answering && !turn.stop_nudged && !already_continuing {
                if let Some(t) = self.state().turns.get_mut(endpoint) {
                    t.stop_nudged = true;
                }
                return Some(json!({
                    "decision": "block",
                    "reason": REPLY_FIRST_REASON,
                    "ticket": turn.ticket,
                }));
            }
            self.release_confined_turn(endpoint, ReleaseReason::TurnEnded)
                .await;
            return Some(allow());
        }
        if !is_pre_tool {
            return Some(allow());
        }
        Some(self.confined_pre_tool_use(endpoint, turn, payload).await)
    }

    async fn confined_pre_tool_use(
        &self,
        endpoint: &EndpointId,
        turn: ConfinedTurn,
        payload: &Value,
    ) -> Value {
        // Heartbeat renews the shadow timer and keeps the marker fresh.
        let now = self.now();
        let refresh = {
            let mut st = self.state();
            match st.turns.get_mut(endpoint) {
                Some(t) => {
                    t.shadow_deadline =
                        now.saturating_add_secs(u64::from(self.limits().wake_grace_s));
                    let renew = t.marker_expires_at
                        <= now.saturating_add_secs(u64::from(self.limits().wake_grace_s));
                    if renew {
                        t.marker_expires_at = now.saturating_add_secs(self.marker_ttl_s());
                    }
                    renew.then(|| t.clone())
                }
                None => None,
            }
        };
        if let Some(t) = refresh {
            self.write_marker(&t).await;
        }
        let tool_name = hook_tool_name(payload);
        let tool_input = hook_tool_input(payload);
        let session = match &turn.session {
            Some(s) => self.session_record(s).await.ok(),
            None => None,
        };
        let path_allowed = {
            let paths = tool_paths(&tool_input);
            if paths.is_empty() {
                true
            } else {
                match &session {
                    Some(record) => {
                        let mut own = record.clone();
                        own.shared_paths = vec![".".to_string()];
                        let reader = self.repo_access(&own).reader;
                        paths.iter().all(|p| reader.check_path(p))
                    }
                    None => false,
                }
            }
        };
        let same_peer_target = match tool_input.get("peer").and_then(Value::as_str) {
            Some(peer) => self
                .resolve_peer(peer)
                .await
                .is_ok_and(|r| r.owner == turn.peer),
            None => false,
        };
        let mut capability = turn.capability;
        let verdict = evaluate_tool(
            turn.harness,
            turn.phase,
            capability,
            &tool_name,
            &tool_input,
            same_peer_target,
            path_allowed,
        );
        let preview = match verdict {
            ConfineVerdict::Allow => return allow(),
            ConfineVerdict::HardDeny(reason) => return block(reason),
            ConfineVerdict::NeedsOwnerApproval(preview) => preview,
        };
        // One-shot allowance from an earlier (parked) "Allow once".
        {
            let mut st = self.state();
            if let Some(t) = st.turns.get_mut(endpoint)
                && t.allow_once > 0
            {
                t.allow_once -= 1;
                return allow();
            }
        }
        // Standing policy: an unforgeable ActGrant upgrades the turn without asking.
        if let Some(record) = &session {
            let policy = self.effective_action_policy(record);
            let own = self.sender_is_verified_own_device(&turn.peer).await;
            let repo = self.repo_policy_fail_closed(record);
            if authorize_action(self.guard_status(endpoint), policy, own, repo.as_ref()).is_some() {
                capability = ConfineCapability::WorkspaceActions;
                self.upgrade_turn(endpoint).await;
                return match evaluate_tool(
                    turn.harness,
                    turn.phase,
                    capability,
                    &tool_name,
                    &tool_input,
                    same_peer_target,
                    path_allowed,
                ) {
                    ConfineVerdict::Allow => allow(),
                    ConfineVerdict::HardDeny(reason) => block(reason),
                    ConfineVerdict::NeedsOwnerApproval(_) => block(ACTION_WAIT_REASON),
                };
            }
        }
        self.wait_or_park(endpoint, &turn, preview).await
    }

    async fn upgrade_turn(&self, endpoint: &EndpointId) {
        let updated = {
            let mut st = self.state();
            st.turns.get_mut(endpoint).map(|t| {
                t.capability = ConfineCapability::WorkspaceActions;
                t.clone()
            })
        };
        if let Some(turn) = updated {
            self.write_marker(&turn).await;
            if let Some(session) = turn.session.clone() {
                let (peer_display, _) = self.peer_display(&turn.peer).await;
                self.inner
                    .views
                    .emit(&DomainEvent::ActiveTurnChanged(Some(ActiveTurnBanner {
                        session,
                        peer_display,
                        read_only: false,
                        started_at: turn.started_at,
                    })));
            }
        }
    }

    async fn wait_or_park(
        &self,
        endpoint: &EndpointId,
        turn: &ConfinedTurn,
        preview: ActionRequestPreview,
    ) -> Value {
        let hold = self.inner.ids.hold();
        let now = self.now();
        let wait_s = u64::from(self.limits().inbox_wait_max_s);
        let (from_display, from_verified) = self.peer_display(&turn.peer).await;
        let session_title = match &turn.session {
            Some(s) => self.session_record(s).await.map_or_else(
                |_| "a shared session".to_string(),
                |r| sanitize_label(&r.title, MAX_LABEL_CHARS, "a shared session"),
            ),
            None => "a shared session".to_string(),
        };
        let intent = self.ticket(&turn.ticket).map_or(Intent::Ask, |t| t.intent);
        let card = ApprovalCard {
            hold: hold.clone(),
            from_display,
            from_verified,
            session_title,
            intent,
            why_held: HoldReason::ActionEscalation,
            text: preview.summary.clone(),
            risk_chips: Vec::new(),
            draft: None,
            choices: Vec::new(),
            received_at: now,
            peer_device: self.peer_device_label(&turn.peer).await,
            action_request: Some(ActionRequestView {
                verb: preview.verb.clone(),
                summary: preview.summary.clone(),
                target: preview.target.clone(),
                command_preview: preview.command_preview.clone(),
                wait_deadline_ms: Some(now.saturating_add_secs(wait_s)),
            }),
        };
        let (tx, rx) = oneshot::channel();
        self.state().action_holds.insert(
            hold.clone(),
            ActionHold {
                endpoint: endpoint.clone(),
                ticket: turn.ticket.clone(),
                session: turn.session.clone(),
                card: card.clone(),
                waiter: Some(tx),
                parked: false,
            },
        );
        self.inner.views.emit(&DomainEvent::HoldAdded(card));
        self.bump();
        let decision = tokio::time::timeout(Duration::from_secs(wait_s), rx).await;
        match decision {
            Ok(Ok(
                OwnerDecision::AllowActionOnce
                | OwnerDecision::AllowActionForTurn
                | OwnerDecision::AllowActionForSession
                | OwnerDecision::ApproveLive,
            )) => allow(),
            Ok(Ok(_)) => block(ACTION_DECLINED_REASON),
            Ok(Err(_)) => block(ACTION_DECLINED_REASON),
            Err(_) => {
                // Park: the card stays waiting in the panel; a later Allow wakes the agent.
                let mut st = self.state();
                if let Some(h) = st.action_holds.get_mut(&hold) {
                    h.parked = true;
                    h.waiter = None;
                }
                block(ACTION_WAIT_REASON)
            }
        }
    }

    /// Owner decision on an action escalation card. Per-request decisions from a desktop
    /// surface never invoke user presence; "Allow this session" is a standing widening.
    pub(crate) async fn decide_action(
        &self,
        caller: &Caller,
        hold: &HoldId,
        decision: OwnerDecision,
    ) -> Result<DecideOutcome, EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "only a local human surface can decide an action".to_string(),
            ));
        }
        let session = {
            let st = self.state();
            let h = st
                .action_holds
                .get(hold)
                .ok_or_else(|| EngineError::NotFound(format!("hold {hold}")))?;
            h.session.clone()
        };
        if decision == OwnerDecision::AllowActionForSession {
            self.verify_presence("Let this teammate's agent make changes in this session")
                .await?;
            if let Some(session) = &session {
                self.inner
                    .store
                    .set_session_action_policy(session, Some(ActionPolicy::AllowEveryoneHere))
                    .await?;
                let _ = self
                    .inner
                    .directory
                    .set_session_action_policy(
                        session,
                        &UpdateSessionActionPolicyRequest {
                            action_policy: Some(ActionPolicy::AllowEveryoneHere),
                        },
                    )
                    .await;
            }
        }
        let Some(mut entry) = self.state().action_holds.remove(hold) else {
            return Err(EngineError::NotFound(format!("hold {hold}")));
        };
        self.inner
            .views
            .emit(&DomainEvent::HoldResolved { hold: hold.clone() });
        let allowed = matches!(
            decision,
            OwnerDecision::AllowActionOnce
                | OwnerDecision::AllowActionForTurn
                | OwnerDecision::AllowActionForSession
                | OwnerDecision::ApproveLive
        );
        if allowed && decision != OwnerDecision::AllowActionOnce {
            self.upgrade_turn(&entry.endpoint).await;
        }
        let waiter = entry.waiter.take();
        let delivered_inline = waiter.is_some_and(|tx| tx.send(decision).is_ok());
        if allowed && !delivered_inline {
            // Parked: remember the allowance and wake the agent so it can proceed.
            if decision == OwnerDecision::AllowActionOnce {
                let mut st = self.state();
                if let Some(t) = st.turns.get_mut(&entry.endpoint) {
                    t.allow_once = t.allow_once.saturating_add(1);
                }
            }
            self.ring_action_approved(&entry.endpoint, &entry.ticket)
                .await;
        }
        self.bump();
        Ok(if allowed {
            DecideOutcome::RangLive {
                delivered: delivered_inline,
                uncertain: false,
            }
        } else {
            DecideOutcome::Declined
        })
    }

    async fn ring_action_approved(&self, endpoint: &EndpointId, ticket: &TaskId) {
        let delivery = self.state().live_deliveries.get(ticket).cloned();
        let Some(delivery) = delivery else {
            return;
        };
        let (from_display, _) = self.peer_display(&delivery.get().from).await;
        let Some(bell) =
            agentchat_policy::build_action_approved_doorbell(&delivery, &from_display, "inbox")
        else {
            return;
        };
        let _ = self.ring_with_ledger(ticket, endpoint, bell).await;
    }

    /// Pending action cards (for views and tests).
    #[must_use]
    pub fn pending_action_holds(&self) -> Vec<(HoldId, ApprovalCard, bool)> {
        self.state()
            .action_holds
            .iter()
            .map(|(id, h)| (id.clone(), h.card.clone(), h.parked))
            .collect()
    }

    /// Live inbox entries for `endpoint` that have not been released yet (FIFO order).
    #[must_use]
    pub fn queued_live_tickets(&self, endpoint: &EndpointId) -> Vec<TaskId> {
        self.state()
            .inbox
            .iter()
            .filter(|e| e.endpoint.as_ref() == Some(endpoint) && e.live_capability.is_some())
            .map(|e| e.item.ticket.clone())
            .collect()
    }

    /// Crossing-ask detection: an unreleased live request from `peer` waits for `endpoint`.
    pub(crate) fn has_crossing_request(&self, endpoint: &EndpointId, peer: &DeviceAddr) -> bool {
        self.state().inbox.iter().any(|e| {
            e.endpoint.as_ref() == Some(endpoint)
                && e.live_capability.is_some()
                && e.lease.is_none()
                && e.peer.as_ref() == Some(peer)
        })
    }

    /// Snapshot of endpoints with a proof-of-hook heartbeat (doctor/status).
    #[must_use]
    pub fn hook_proofs(&self) -> BTreeMap<EndpointId, HookProof> {
        self.state().hooks.clone()
    }

    // -----------------------------------------------------------------------------------------
    // read_shared / search_shared (read-only inspection of the caller's OWN workspace)
    // -----------------------------------------------------------------------------------------

    async fn own_repo_reader(
        &self,
        caller: &Caller,
    ) -> Result<std::sync::Arc<dyn agentchat_ports::RepoReader>, EngineError> {
        let endpoint = caller.endpoint.clone().ok_or_else(|| {
            EngineError::Forbidden("no calling session is bound to this connection".to_string())
        })?;
        let existing = self
            .inner
            .store
            .list_shared_sessions()
            .await?
            .into_iter()
            .find(|s| s.endpoint == endpoint && !s.stopped);
        let mut record = match existing {
            Some(r) => r,
            None => {
                let summary = self
                    .inner
                    .endpoints
                    .list()
                    .await
                    .into_iter()
                    .find(|e| e.id == endpoint)
                    .ok_or_else(|| EngineError::NotFound(format!("endpoint {}", endpoint.0)))?;
                SharedSessionRecord {
                    id: self.inner.ids.session(),
                    endpoint: endpoint.clone(),
                    title: summary.title.clone(),
                    runs_in: summary.runs_in.clone(),
                    mode: agentchat_protocol::AnsweringMode::AskMeFirst,
                    binding_generation: 0,
                    shared_paths: Vec::new(),
                    repo_root: summary.repo_root.or(summary.cwd),
                    stopped: false,
                    action_policy: None,
                    is_grantee: false,
                }
            }
        };
        if record.repo_root.is_none() {
            return Err(EngineError::Unavailable(
                "this session is not inside a repository".to_string(),
            ));
        }
        // The agent's own workspace: every tracked, non-denied file (hard-deny globs and
        // `.agentchat/policy.toml` still apply).
        record.shared_paths = vec![".".to_string()];
        Ok(self.repo_access(&record).reader)
    }

    /// `mcp.read_shared`: read-only file read through the jailed `RepoReader`.
    pub async fn read_shared(
        &self,
        caller: &Caller,
        params: &agentchat_ipc_contract::ReadSharedParams,
    ) -> Result<agentchat_ipc_contract::ReadSharedResult, EngineError> {
        let reader = self.own_repo_reader(caller).await?;
        let file = reader
            .read(&params.path, params.start_line, params.end_line)
            .await
            .map_err(|e| EngineError::Forbidden(e.to_string()))?;
        Ok(agentchat_ipc_contract::ReadSharedResult {
            path: file.rel_path,
            content: file.content,
            commit: file.commit,
        })
    }

    /// `mcp.search_shared`: read-only literal search through the jailed `RepoReader`.
    pub async fn search_shared(
        &self,
        caller: &Caller,
        params: &agentchat_ipc_contract::SearchSharedParams,
    ) -> Result<agentchat_ipc_contract::SearchSharedResult, EngineError> {
        let reader = self.own_repo_reader(caller).await?;
        let max = usize::from(params.max_matches.unwrap_or(20)).clamp(1, 200);
        let matches = reader
            .grep(&params.query, max)
            .await
            .map_err(|e| EngineError::Forbidden(e.to_string()))?;
        Ok(agentchat_ipc_contract::SearchSharedResult {
            matches: matches
                .into_iter()
                .map(|m| agentchat_ipc_contract::SearchSharedMatch {
                    path: m.rel_path,
                    line: m.line,
                    excerpt: m.excerpt,
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use agentchat_ipc_contract::InboxItem;
    use agentchat_protocol::{DeviceId, ParticipantId};

    use super::*;

    fn entry(ticket: u8, peer: u8, live: bool) -> InboxEntry {
        InboxEntry {
            endpoint: Some(EndpointId("ep".into())),
            item: InboxItem {
                ticket: TaskId::from_timestamp_and_random(1, [ticket; 10]),
                thread: ThreadId::from_timestamp_and_random(1, [ticket; 10]),
                from_display: "Bob".into(),
                intent: Intent::Ask,
                framed_text: String::new(),
                received_at: Timestamp(1),
                turns_remaining: None,
            },
            is_note: false,
            lease: None,
            nudged: false,
            last_ring_floor: false,
            peer: Some(DeviceAddr {
                participant: ParticipantId::from_timestamp_and_random(1, [peer; 10]),
                device: DeviceId::from_timestamp_and_random(1, [peer; 10]),
            }),
            live_capability: live.then_some(ConfineCapability::ReadOnly),
        }
    }

    #[test]
    fn open_filter_releases_only_one_live_request_fifo() {
        let entries = [entry(1, 1, true), entry(2, 2, true), entry(3, 1, false)];
        let mut taken = false;
        let visible: Vec<bool> = entries
            .iter()
            .map(|e| live_entry_visible(&LiveFilter::Open, e, &mut taken))
            .collect();
        assert_eq!(visible, [true, false, true]);
    }

    #[test]
    fn answering_filter_shows_only_the_turn_ticket() {
        let entries = [entry(1, 1, true), entry(2, 1, true), entry(3, 1, false)];
        let filter = LiveFilter::OnlyTicket(entries[0].item.ticket.clone());
        let mut taken = false;
        let visible: Vec<bool> = entries
            .iter()
            .map(|e| live_entry_visible(&filter, e, &mut taken))
            .collect();
        assert_eq!(visible, [true, false, false]);
    }

    #[test]
    fn cooling_filter_admits_same_peer_follow_ups_only() {
        let entries = [
            entry(1, 2, true),
            entry(2, 1, false),
            entry(3, 1, true),
            entry(4, 1, true),
        ];
        let filter =
            LiveFilter::SamePeer(entries[1].peer.clone().unwrap_or_else(|| unreachable!()));
        let mut taken = false;
        let visible: Vec<bool> = entries
            .iter()
            .map(|e| live_entry_visible(&filter, e, &mut taken))
            .collect();
        assert_eq!(visible, [false, true, true, false]);
    }

    #[test]
    fn hook_payload_shapes_are_normalized() {
        let claude = json!({"tool_name": "Edit", "tool_input": {"file_path": "a"}});
        assert_eq!(hook_tool_name(&claude), "Edit");
        assert_eq!(hook_tool_input(&claude)["file_path"], "a");
        let agy = json!({"toolName": "run_command", "toolInput": {"CommandLine": "ls"}});
        assert_eq!(hook_tool_name(&agy), "run_command");
        assert_eq!(hook_tool_input(&agy)["CommandLine"], "ls");
        assert_eq!(hook_tool_input(&json!({})), Value::Null);
    }
}
