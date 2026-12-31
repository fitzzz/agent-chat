//! Human-turn deferral (ICR HUMAN-TURN-DEFER-001).
//!
//! A turn the user typed stays the user's turn: unsolicited peer requests that would confine it
//! are held upstream (no doorbell, no `listen` wake, no `inbox` release) and open in their own
//! confined turn once it ends.
//!
//! * **Positive evidence only.** [`EndpointTurnOrigin`] starts as `Unknown`, which behaves exactly
//!   as if this module did not exist. Only a harness hook carrying a prompt the user typed enters
//!   `Human`. Managed bots, hookless harnesses, and restarted daemons stay `Unknown`.
//! * **Scheduling, never security.** The origin decides *when* a request opens. It can never
//!   weaken, shorten, or clear a `ConfinedTurn` or a `TaintedTurnLease`; an endpoint that has
//!   either is not in a deferring human turn at all.
//! * **No per-item flag.** Waiting work is derived from the unleased live entries in the inbox, so
//!   nothing can be stranded by a stale marker.
//! * **Bounded.** A turn whose `Stop` never arrives (Esc, crash, hook error) expires on its own.

use std::borrow::Cow;
use std::time::Duration;

use agentchat_connector_api::{DeliveryOutcome, RingMode};
use agentchat_ipc_contract::WakePath;
use agentchat_policy::confine::{ConfinePhase, HarnessKind, extract_hook_tool, is_read_tool};
use agentchat_policy::guidance;
use agentchat_ports::EndpointId;
use agentchat_protocol::Timestamp;
use serde_json::{Value, json};

use crate::engine::{Engine, InboxEntry, RingLedgerOutcome, State};
use crate::live::{BUSY_TOOL_GRACE_S, REPLY_FIRST_REASON, is_managed_bot_endpoint};

/// Pause between a human turn's `Stop` and the first wake, so the harness can go idle.
const POST_HUMAN_SETTLE_MS: u64 = 200;
/// Retry step while the harness is still busy or the user is typing.
const POST_HUMAN_RETRY_S: u64 = 2;
/// Retry step after [`POST_HUMAN_FAST_ATTEMPTS`] quick retries.
const POST_HUMAN_SLOW_RETRY_S: u64 = 10;
const POST_HUMAN_FAST_ATTEMPTS: u8 = 15;

/// Liveness of a verified human turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HumanTurnLease {
    pub started_at: Timestamp,
    /// Inactivity expiry: `Limits::wake_grace_s` after the latest hook, or `BUSY_TOOL_GRACE_S`
    /// after a non-read tool started.
    pub expires_at: Timestamp,
    pub harness: HarnessKind,
}

/// Who started the turn an endpoint is running. In memory only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum EndpointTurnOrigin {
    /// No positive evidence (idle, hookless, managed bot, or just after a daemon restart).
    #[default]
    Unknown,
    /// The user typed the prompt. Unsolicited confining peer requests wait.
    Human(HumanTurnLease),
    /// Agent Chat woke the agent.
    Peer { since: Timestamp },
}

/// A wake the daemon dispatched and expects to see come back as a prompt hook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPeerWake {
    pub armed_at: Timestamp,
    pub expires_at: Timestamp,
    /// Digest of the rendered doorbell, when one was typed into the harness.
    pub doorbell_digest: Option<[u8; 32]>,
    /// Woken through a parked `listen`, so the harness shows no new prompt text.
    pub via_listener: bool,
}

/// Wake owed to an endpoint whose human turn ended with peer requests waiting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PostHumanWake {
    pub next_attempt_at: Timestamp,
    pub attempts: u8,
    pub max_until: Timestamp,
    /// `Stop` just ran and the harness may still be closing its turn: parked listeners keep
    /// waiting until the first attempt.
    pub settling: bool,
    /// A ring for this entry is being dispatched right now.
    pub in_flight: bool,
    /// The turn that held these requests is no longer known (daemon restart, or it went quiet), so
    /// the next `Stop` hands over even without a human origin.
    pub owed_at_stop: bool,
}

/// What a harness reports as the prompt of the current turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PromptClass {
    /// Text authored by this daemon (a doorbell or a `Stop` continuation).
    AgentChatWake,
    /// Text authored by the harness itself (background task or schedule).
    MachineNotification,
    /// Text typed by one of the user's own local coordinators.
    AutomationRelay,
    Human,
}

fn text_field(payload: &Value, keys: &[&str]) -> Option<String> {
    let raw = keys.iter().find_map(|k| payload.get(*k))?;
    let text = match raw {
        Value::String(s) => s.trim(),
        Value::Object(map) => map
            .get("text")
            .or_else(|| map.get("content"))
            .and_then(Value::as_str)?
            .trim(),
        _ => return None,
    };
    (!text.is_empty()).then(|| text.to_string())
}

/// Antigravity's `lastUserInput`, present on every hook of a turn.
pub(crate) fn extract_last_user_input(payload: &Value) -> Option<String> {
    text_field(payload, &["lastUserInput", "last_user_input"])
}

/// The submitted prompt of a `UserPromptSubmit` hook (Claude Code and Codex send `prompt`).
pub(crate) fn extract_prompt_input(payload: &Value) -> Option<String> {
    extract_last_user_input(payload)
        .or_else(|| text_field(payload, &["prompt", "user_prompt", "message"]))
}

pub(crate) fn hash_user_input(text: &str) -> [u8; 32] {
    let mut material = Vec::with_capacity(32 + text.len());
    material.extend_from_slice(b"agentchat/v1/user-input\0");
    material.extend_from_slice(text.as_bytes());
    agentchat_crypto::audit_chain_next(&[0u8; 32], &material)
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &text[prefix.len()..])
}

/// Removes the envelopes harnesses and our own connectors put around a prompt:
/// `<USER_REQUEST>`, `<channel ...>`, and the Claude inbox line
/// `{"type":"message","from":"agent-chat","text":...}`.
fn unwrap_prompt(text: &str) -> Cow<'_, str> {
    let mut current: Cow<'_, str> = Cow::Borrowed(text.trim());
    // Envelopes nest at most this deep; anything deeper is not one of ours.
    for _ in 0..4 {
        let next = if let Some(rest) = strip_prefix_ignore_case(&current, "<USER_REQUEST>") {
            rest.trim_start().to_string()
        } else if let Some(rest) = strip_prefix_ignore_case(&current, "<channel")
            && rest.starts_with(|c: char| c == '>' || c.is_ascii_whitespace())
            && let Some((_, body)) = rest.split_once('>')
        {
            body.trim_start().to_string()
        } else if current.starts_with('{')
            && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&current)
            && map.get("type").and_then(Value::as_str) == Some("message")
            && map.get("from").and_then(Value::as_str) == Some("agent-chat")
            && let Some(inner) = map.get("text").and_then(Value::as_str)
        {
            inner.trim().to_string()
        } else {
            break;
        };
        current = Cow::Owned(next);
    }
    current
}

/// `true` when `paragraph` is one of our own wake lines (a doorbell or the reply-first reason).
fn is_wake_paragraph(paragraph: &str) -> bool {
    strip_prefix_ignore_case(paragraph, "[agent-chat]").is_some()
        || paragraph.starts_with(REPLY_FIRST_REASON)
}

/// `true` when every paragraph is one of our wake lines. A host that queues prompts may release
/// several at once joined by blank lines (Paseo's `formatBatch`), so a batch that carries the
/// owner's own prompt too is the owner's turn, never ours (#469). A paragraph that is only a
/// closing envelope tag (`</USER_REQUEST>`, `</channel>`) is not content.
fn is_agentchat_wake_batch(inner: &str) -> bool {
    let mut paragraphs = inner
        .split("\n\n")
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .filter(|p| !(p.starts_with("</") && p.ends_with('>') && !p.contains('\n')))
        .peekable();
    paragraphs.peek().is_some() && paragraphs.all(is_wake_paragraph)
}

pub(crate) fn classify_prompt(text: &str) -> PromptClass {
    let inner = unwrap_prompt(text);
    let has = |prefix: &str| strip_prefix_ignore_case(&inner, prefix).is_some();
    if is_wake_paragraph(&inner) {
        if is_agentchat_wake_batch(&inner) {
            PromptClass::AgentChatWake
        } else {
            PromptClass::Human
        }
    } else if has("<task-notification") || has("<scheduled-task") {
        PromptClass::MachineNotification
    } else if has("<hc ") || has("<oracle-chat") || has("<fleet:") || has("<swarm:") {
        PromptClass::AutomationRelay
    } else {
        PromptClass::Human
    }
}

/// `true` when this `Stop` already belongs to a turn a `Stop` hook continued; the harness ignores
/// a second block.
pub(crate) fn is_stop_continuation(payload: &Value) -> bool {
    [
        "stop_hook_active",
        "continuationActive",
        "continuation_active",
    ]
    .iter()
    .any(|k| payload.get(*k).and_then(Value::as_bool) == Some(true))
}

pub(crate) fn is_stop_event(event: &str) -> bool {
    matches!(event, "stop" | "turn_stop" | "turnstop")
}

/// `true` for the only entries a human turn holds back: unsolicited requests that would confine
/// it. Replies, daemon notices, and owner-approved requests always pass.
pub(crate) fn is_deferrable(entry: &InboxEntry) -> bool {
    entry.live_capability.is_some() && !entry.owner_approved
}

/// `true` when `entry` is a deferrable request on `ep` that would be released if asked for.
fn is_waiting_live(entry: &InboxEntry, ep: &EndpointId, guard_admits_live: bool) -> bool {
    is_deferrable(entry)
        && entry.endpoint.as_ref() == Some(ep)
        && entry.lease.is_none()
        && !entry.is_note
        && !entry.human_only
        && !entry.quiet_ride_along
        && (!entry.awaiting_hook_proof || guard_admits_live)
}

impl State {
    /// `true` while `ep` runs a verified human turn that nothing else already fences.
    pub(crate) fn human_turn_active(&self, ep: &EndpointId, now: Timestamp) -> bool {
        !is_managed_bot_endpoint(ep)
            && !self.turns.contains_key(ep)
            && !self
                .leases
                .get(ep)
                .is_some_and(|l| l.expires_at > now && l.turns_left > 0)
            && matches!(
                self.turn_origins.get(ep),
                Some(EndpointTurnOrigin::Human(lease)) if lease.expires_at > now
            )
    }

    /// `true` while nothing may wake `ep` for a deferrable request: during the human turn, and until
    /// the harness had a moment to close it. [`Engine::schedule_post_human_wake`] then wakes it for
    /// everything that arrived meanwhile.
    pub(crate) fn holds_live_wake(&self, ep: &EndpointId, now: Timestamp) -> bool {
        self.human_turn_active(ep, now) || self.post_human_wakes.get(ep).is_some_and(|w| w.settling)
    }

    /// Number of deferrable requests waiting on `ep`.
    pub(crate) fn waiting_live_count(&self, ep: &EndpointId, guard_admits_live: bool) -> u32 {
        let n = self
            .inbox
            .iter()
            .filter(|e| is_waiting_live(e, ep, guard_admits_live))
            .count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// Ends whatever turn `ep` was in. Returns `true` when it was the user's.
    pub(crate) fn end_turn_origin(&mut self, ep: &EndpointId) -> bool {
        self.pending_peer_wakes.remove(ep);
        matches!(
            self.turn_origins.remove(ep),
            Some(EndpointTurnOrigin::Human(_))
        )
    }

    /// Drops all turn scheduling state of an endpoint whose harness went away.
    pub(crate) fn forget_turn_origin(&mut self, ep: &EndpointId) {
        self.turn_origins.remove(ep);
        self.pending_peer_wakes.remove(ep);
        self.post_human_wakes.remove(ep);
    }

    fn enter_human_turn(&mut self, ep: &EndpointId, lease: HumanTurnLease) {
        self.pending_peer_wakes.remove(ep);
        self.post_human_wakes.remove(ep);
        self.turn_origins
            .insert(ep.clone(), EndpointTurnOrigin::Human(lease));
    }

    fn enter_peer_turn(&mut self, ep: &EndpointId, now: Timestamp) {
        self.pending_peer_wakes.remove(ep);
        self.post_human_wakes.remove(ep);
        self.turn_origins
            .insert(ep.clone(), EndpointTurnOrigin::Peer { since: now });
    }
}

impl Engine {
    /// `true` while `endpoint` runs a verified human turn, so unsolicited confining peer requests
    /// wait. Always `false` once a `ConfinedTurn` or `TaintedTurnLease` fences the endpoint.
    #[must_use]
    pub fn is_human_turn_active(&self, endpoint: &EndpointId) -> bool {
        let now = self.now();
        self.state().human_turn_active(endpoint, now)
    }

    /// Current turn origin of `endpoint`.
    #[must_use]
    pub fn turn_origin(&self, endpoint: &EndpointId) -> EndpointTurnOrigin {
        self.state()
            .turn_origins
            .get(endpoint)
            .cloned()
            .unwrap_or_default()
    }

    fn wake_grace_from(&self, now: Timestamp) -> Timestamp {
        now.saturating_add_secs(u64::from(self.limits().wake_grace_s))
    }

    /// Records who owns the turn this hook belongs to. Runs before anything else reacts to the
    /// hook, so a first-hook replay cannot ring into a brand-new human turn.
    ///
    /// Returns `true` when a `UserPromptSubmit` during a confined turn is not the user taking
    /// over, so the confinement must stay.
    pub(crate) fn observe_turn_origin(
        &self,
        endpoint: &EndpointId,
        harness: &str,
        event: &str,
        payload: &Value,
    ) -> bool {
        let Some(harness) = HarnessKind::parse(harness) else {
            return false;
        };
        let now = self.now();
        let human = || HumanTurnLease {
            started_at: now,
            expires_at: self.wake_grace_from(now),
            harness,
        };
        if matches!(event, "userpromptsubmit" | "user_prompt_submit") {
            let prompt = extract_prompt_input(payload);
            let mut st = self.state();
            let Some(text) = prompt else {
                self.renew_human_turn(&mut st, endpoint, now, None);
                return false;
            };
            let class = classify_prompt(&text);
            let digest = hash_user_input(&unwrap_prompt(&text));
            let from_us = class == PromptClass::AgentChatWake
                || st
                    .pending_peer_wakes
                    .get(endpoint)
                    .is_some_and(|w| w.expires_at > now && w.doorbell_digest == Some(digest));
            let machine = class == PromptClass::MachineNotification;
            let phase = st.turns.get(endpoint).map(|t| t.phase);
            let keeps_confinement = phase.is_some_and(|phase| {
                from_us
                    || machine
                    || (phase == ConfinePhase::Answering && class == PromptClass::AutomationRelay)
            });
            let already_human = matches!(
                st.turn_origins.get(endpoint),
                Some(EndpointTurnOrigin::Human(l)) if l.expires_at > now
            );
            if already_human {
                // A wake steered into the user's running turn never makes it a peer turn.
                self.renew_human_turn(&mut st, endpoint, now, None);
            } else if from_us {
                st.enter_peer_turn(endpoint, now);
            } else if !machine && !keeps_confinement {
                st.enter_human_turn(endpoint, human());
            }
            return keeps_confinement;
        }

        let current = extract_last_user_input(payload);
        let current_hash = current.as_deref().map(hash_user_input);
        let mut st = self.state();
        let previous_hash = match current_hash {
            Some(hash) => st.last_user_input_hashes.insert(endpoint.clone(), hash),
            None => None,
        };
        if is_stop_event(event) {
            return false;
        }
        let is_pre_invocation = matches!(event, "preinvocation" | "pre_invocation");
        let is_pre_tool = matches!(event, "pretooluse" | "pre_tool_use");
        let busy_tool = is_pre_tool && {
            let (tool, _) = extract_hook_tool(payload);
            !is_read_tool(harness, &tool)
        };
        if let (Some(text), Some(hash)) = (current.as_deref(), current_hash)
            && (is_pre_invocation || is_pre_tool)
        {
            let class = classify_prompt(text);
            let first = is_pre_invocation && is_first_invocation(payload);
            // A `listen` wake starts a new loop while `lastUserInput` still shows the user's
            // previous prompt, so an unchanged prompt right after our wake is not a new one.
            let expected_wake = first
                && previous_hash.is_none_or(|prev| prev == hash)
                && st
                    .pending_peer_wakes
                    .get(endpoint)
                    .is_some_and(|w| w.expires_at > now);
            let from_us = class == PromptClass::AgentChatWake || expected_wake;
            let new_prompt = match st.turns.get(endpoint) {
                None => {
                    is_pre_invocation && (first || previous_hash.is_some_and(|prev| prev != hash))
                }
                // Mirrors the takeover rules in `confined_hook_event`.
                Some(turn) => {
                    (turn.user_input_hash.is_some_and(|prev| prev != hash)
                        && (turn.phase == ConfinePhase::Cooling
                            || class != PromptClass::AutomationRelay))
                        || (first
                            && turn.phase == ConfinePhase::Cooling
                            && !turn.started_in_cooling)
                }
            };
            let already_human = matches!(
                st.turn_origins.get(endpoint),
                Some(EndpointTurnOrigin::Human(l)) if l.expires_at > now
            );
            let mut cleared_peer_influenced = false;
            if !already_human {
                if from_us && (first || new_prompt) {
                    st.enter_peer_turn(endpoint, now);
                } else if new_prompt && !from_us && class != PromptClass::MachineNotification {
                    st.enter_human_turn(endpoint, human());
                    if class == PromptClass::Human {
                        cleared_peer_influenced = st.peer_influenced_endpoints.remove(endpoint);
                    }
                }
            } else if new_prompt && !from_us && class == PromptClass::Human {
                cleared_peer_influenced = st.peer_influenced_endpoints.remove(endpoint);
            }
            self.renew_human_turn(&mut st, endpoint, now, busy_tool.then_some(harness));
            drop(st);
            if cleared_peer_influenced {
                self.spawn_persist_peer_influenced();
            }
            return false;
        }
        self.renew_human_turn(&mut st, endpoint, now, busy_tool.then_some(harness));
        false
    }

    /// Extends the running human turn; `busy` marks a tool that may run long without any hook.
    fn renew_human_turn(
        &self,
        st: &mut State,
        endpoint: &EndpointId,
        now: Timestamp,
        busy: Option<HarnessKind>,
    ) {
        if let Some(EndpointTurnOrigin::Human(lease)) = st.turn_origins.get_mut(endpoint) {
            let until = if busy.is_some() {
                now.saturating_add_secs(BUSY_TOOL_GRACE_S)
            } else {
                self.wake_grace_from(now)
            };
            lease.expires_at = lease.expires_at.max(until);
        }
    }

    /// Remembers that the daemon is about to wake `endpoint`, so the prompt hook that follows is
    /// not mistaken for the user. Never armed inside a human turn.
    pub(crate) fn arm_peer_wake(
        &self,
        endpoint: &EndpointId,
        doorbell_text: Option<&str>,
        via_listener: bool,
    ) {
        let now = self.now();
        let expires_at = self.wake_grace_from(now);
        let mut st = self.state();
        if is_managed_bot_endpoint(endpoint) || st.human_turn_active(endpoint, now) {
            return;
        }
        st.pending_peer_wakes.insert(
            endpoint.clone(),
            PendingPeerWake {
                armed_at: now,
                expires_at,
                doorbell_digest: doorbell_text.map(hash_user_input),
                via_listener,
            },
        );
    }

    /// Takes back a wake that never reached the harness.
    pub(crate) fn disarm_peer_wake(&self, endpoint: &EndpointId, doorbell_text: &str) {
        let digest = Some(hash_user_input(doorbell_text));
        let mut st = self.state();
        if st
            .pending_peer_wakes
            .get(endpoint)
            .is_some_and(|w| w.doorbell_digest == digest)
        {
            st.pending_peer_wakes.remove(endpoint);
        }
    }

    /// `Stop` on an endpoint without a confined turn or tainted lease. Hands a finished human turn
    /// over to the peer requests that waited for it. `None` when there is nothing to hand over.
    ///
    /// Never calls a connector: the harness is still busy until this hook returns.
    pub(crate) async fn hand_over_human_turn(
        &self,
        endpoint: &EndpointId,
        payload: &Value,
    ) -> Option<Value> {
        let wake = self.endpoint_wake_path(Some(endpoint)).await;
        let guard_admits_live = self.guard_status(endpoint).admits_live();
        let now = self.now();
        let (ticket, reason) = {
            let mut st = self.state();
            let was_human = st.end_turn_origin(endpoint);
            // The origin may have been lost, but the requests that turn held are still here.
            let owed = st
                .post_human_wakes
                .get(endpoint)
                .is_some_and(|w| w.owed_at_stop);
            if !was_human && !owed {
                return None;
            }
            st.post_human_wakes.remove(endpoint);
            if st.waiting_live_count(endpoint, guard_admits_live) == 0 {
                return None;
            }
            if wake != WakePath::NextTurn {
                drop(st);
                if wake == WakePath::Listening {
                    self.arm_peer_wake(endpoint, None, true);
                }
                self.schedule_post_human_wake(endpoint);
                return Some(json!({ "decision": "allow" }));
            }
            // No wake path exists, so continue this turn into the peer's. A harness ignores a
            // second continuation, so do not spend the item's one nudge on it.
            if is_stop_continuation(payload) {
                return None;
            }
            let entry = st
                .inbox
                .iter_mut()
                .find(|e| is_waiting_live(e, endpoint, guard_admits_live) && !e.nudged)?;
            entry.nudged = true;
            let nudge = (
                entry.item.ticket.clone(),
                format!(
                    "{} {}",
                    crate::hooks::doorbell_for_entry(entry),
                    guidance::STOP_CONTINUE_REPLY_SUFFIX
                ),
            );
            st.enter_peer_turn(endpoint, now);
            nudge
        };
        self.persist_inbox().await;
        Some(json!({ "decision": "block", "reason": reason, "ticket": ticket }))
    }

    /// Ends the origin of a turn that a `ConfinedTurn` or `TaintedTurnLease` fenced, scheduling the
    /// wake for requests that waited behind the user's part of it.
    pub(crate) fn hand_over_fenced_human_turn(&self, endpoint: &EndpointId) {
        let guard_admits_live = self.guard_status(endpoint).admits_live();
        let waiting = {
            let mut st = self.state();
            st.end_turn_origin(endpoint) && st.waiting_live_count(endpoint, guard_admits_live) > 0
        };
        if waiting {
            self.schedule_post_human_wake(endpoint);
        }
    }

    /// Owes `endpoint` a wake, attempted shortly after the current hook returns and retried on the
    /// engine tick while the harness is busy.
    pub(crate) fn schedule_post_human_wake(&self, endpoint: &EndpointId) {
        let now = self.now();
        self.state().post_human_wakes.insert(
            endpoint.clone(),
            PostHumanWake {
                next_attempt_at: Timestamp(now.as_millis().saturating_add(POST_HUMAN_SETTLE_MS)),
                attempts: 0,
                max_until: self.wake_grace_from(now),
                settling: true,
                in_flight: false,
                owed_at_stop: false,
            },
        );
        if tokio::runtime::Handle::try_current().is_ok() {
            let engine = self.clone();
            let ep = endpoint.clone();
            self.inner.tasks.spawn(async move {
                tokio::time::sleep(Duration::from_millis(POST_HUMAN_SETTLE_MS)).await;
                engine.attempt_post_human_wake(&ep, true).await;
            });
        }
    }

    /// Starts every due post-human wake. Rings run on their own tasks because a host may take up
    /// to a minute to accept one.
    pub async fn process_post_human_wakes(&self) {
        let now = self.now();
        let due: Vec<EndpointId> = self
            .state()
            .post_human_wakes
            .iter()
            .filter(|(_, w)| !w.in_flight && w.next_attempt_at <= now)
            .map(|(ep, _)| ep.clone())
            .collect();
        for ep in due {
            let engine = self.clone();
            self.inner.tasks.spawn(async move {
                engine.attempt_post_human_wake(&ep, false).await;
            });
        }
    }

    /// One wake attempt. `after_settle` is the attempt scheduled by `Stop` itself.
    async fn attempt_post_human_wake(&self, endpoint: &EndpointId, after_settle: bool) {
        let guard_admits_live = self.guard_status(endpoint).admits_live();
        // Also drops a lease that ran out, which would otherwise still block the ring below.
        let leased = self.active_lease(endpoint).is_some();
        let now = self.now();
        {
            let mut st = self.state();
            let Some(wake) = st.post_human_wakes.get(endpoint) else {
                return;
            };
            let due = if after_settle {
                wake.settling
            } else {
                wake.next_attempt_at <= now
            };
            if wake.in_flight || !due {
                return;
            }
            let timed_out = wake.max_until <= now;
            if st.human_turn_active(endpoint, now)
                || st.waiting_live_count(endpoint, guard_admits_live) == 0
            {
                st.post_human_wakes.remove(endpoint);
                drop(st);
                // Parked listeners skipped these requests while the turn settled.
                self.bump();
                return;
            }
            // Still fenced (its `Stop` is being processed): try again once it is released.
            let fenced = leased || st.turns.contains_key(endpoint);
            if let Some(wake) = st.post_human_wakes.get_mut(endpoint) {
                wake.settling = false;
                if timed_out {
                    // Busy for this long means a turn is still running. Its `Stop` hands over.
                    wake.next_attempt_at = Timestamp(u64::MAX);
                    wake.owed_at_stop = true;
                    return;
                }
                wake.next_attempt_at = now.saturating_add_secs(POST_HUMAN_RETRY_S);
                if fenced {
                    return;
                }
                wake.in_flight = true;
                wake.attempts = wake.attempts.saturating_add(1);
            }
            // The burst window belongs to the turn that just ended.
            st.last_wake_ring_at.remove(endpoint);
        }
        let outcome = self
            .ring_next_live_with_mode(endpoint, RingMode::IdleOnly)
            .await;
        let now = self.now();
        {
            let mut st = self.state();
            // A new prompt or `Stop` may have replaced this entry while the ring was running.
            if let Some(wake) = st
                .post_human_wakes
                .get_mut(endpoint)
                .filter(|w| w.in_flight)
            {
                if matches!(
                    outcome,
                    Some(RingLedgerOutcome::Outcome(DeliveryOutcome::Refused { .. }))
                ) {
                    wake.in_flight = false;
                    let step = if wake.attempts < POST_HUMAN_FAST_ATTEMPTS {
                        POST_HUMAN_RETRY_S
                    } else {
                        POST_HUMAN_SLOW_RETRY_S
                    };
                    wake.next_attempt_at = now.saturating_add_secs(step);
                } else {
                    st.post_human_wakes.remove(endpoint);
                }
            }
        }
        self.bump();
    }

    /// Ends human turns that went quiet without a `Stop` and owes their endpoints a wake. Returns
    /// how many expired.
    pub async fn expire_human_turns(&self) -> usize {
        let now = self.now();
        let expired: Vec<EndpointId> = {
            let st = self.state();
            st.turn_origins
                .iter()
                .filter(|(_, o)| {
                    matches!(o, EndpointTurnOrigin::Human(lease) if lease.expires_at <= now)
                })
                .map(|(ep, _)| ep.clone())
                .collect()
        };
        for ep in &expired {
            let guard_admits_live = self.guard_status(ep).admits_live();
            let waiting = {
                let mut st = self.state();
                // A hook may have renewed the turn since the scan above.
                let still_expired = matches!(
                    st.turn_origins.get(ep),
                    Some(EndpointTurnOrigin::Human(lease)) if lease.expires_at <= now
                );
                if !still_expired {
                    continue;
                }
                st.end_turn_origin(ep);
                st.last_wake_ring_at.remove(ep);
                st.waiting_live_count(ep, guard_admits_live) > 0
            };
            if waiting {
                self.owe_wake(ep, now);
            }
        }
        if !expired.is_empty() {
            self.bump();
        }
        expired.len()
    }

    /// After a daemon restart: endpoints with unread requests may be inside a human turn nobody
    /// remembers. Their next `Stop` hands over as usual; if none comes, wake them once later.
    pub(crate) fn owe_restored_wakes(&self) {
        let endpoints: Vec<EndpointId> = {
            let st = self.state();
            let mut eps: Vec<EndpointId> = st
                .inbox
                .iter()
                .filter_map(|e| e.endpoint.clone())
                .filter(|ep| !is_managed_bot_endpoint(ep) && !st.turns.contains_key(ep))
                .collect();
            eps.sort();
            eps.dedup();
            eps
        };
        let first_attempt = self.wake_grace_from(self.now());
        for ep in endpoints {
            let guard_admits_live = self.guard_status(&ep).admits_live();
            if guard_admits_live && self.state().waiting_live_count(&ep, guard_admits_live) > 0 {
                self.owe_wake(&ep, first_attempt);
            }
        }
    }

    fn owe_wake(&self, endpoint: &EndpointId, next_attempt_at: Timestamp) {
        let max_until = self.wake_grace_from(next_attempt_at);
        self.state().post_human_wakes.insert(
            endpoint.clone(),
            PostHumanWake {
                next_attempt_at,
                attempts: 0,
                max_until,
                settling: false,
                in_flight: false,
                owed_at_stop: true,
            },
        );
    }
}

/// `true` on the first model call of an Antigravity loop.
pub(crate) fn is_first_invocation(payload: &Value) -> bool {
    payload
        .get("invocationNum")
        .or_else(|| payload.get("invocation_num"))
        .and_then(Value::as_u64)
        .is_none_or(|n| n == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompts_are_classified_through_every_envelope() {
        let bell = "[agent-chat] message for your open session from Bob on x (ticket tk_1).";
        for wake in [
            bell.to_string(),
            format!("<USER_REQUEST>\n{bell}\n</USER_REQUEST>"),
            format!("<channel source=\"agent-chat\" kind=\"doorbell\">\n{bell}\n</channel>"),
            json!({ "type": "message", "from": "agent-chat", "text": bell }).to_string(),
            format!(
                "<USER_REQUEST>{}</USER_REQUEST>",
                bell.replace("agent-chat", "Agent-Chat")
            ),
            REPLY_FIRST_REASON.to_string(),
        ] {
            assert_eq!(classify_prompt(&wake), PromptClass::AgentChatWake, "{wake}");
        }
        for machine in [
            "<task-notification>\n<task-id>b1</task-id>",
            "<scheduled-task name=\"nightly\">",
        ] {
            assert_eq!(classify_prompt(machine), PromptClass::MachineNotification);
        }
        for relay in [
            "<hc from=\"t1\">check the build</hc>",
            "<oracle-chat id=\"1\">hi",
        ] {
            assert_eq!(classify_prompt(relay), PromptClass::AutomationRelay);
        }
        for human in [
            "Fix the build",
            "why did [agent-chat] ring?",
            "<channels are great>",
            "<channel source=\"telegram\">Fix the build</channel>",
            r#"{"type":"message","from":"someone","text":"[agent-chat] x"}"#,
            "{not json",
            "ü",
            "",
        ] {
            assert_eq!(classify_prompt(human), PromptClass::Human, "{human}");
        }
        // A host that releases queued prompts together (Paseo joins them with blank lines): only
        // a batch of nothing but our wakes is ours; one that carries the owner's prompt is theirs.
        let two = format!("{bell}\n\n{bell}");
        for wake in [
            two.clone(),
            format!("<USER_REQUEST>\n{two}\n</USER_REQUEST>"),
            format!("<USER_REQUEST>\n{bell}\n\n</USER_REQUEST>"),
            format!("{bell}\n\n{REPLY_FIRST_REASON}"),
        ] {
            assert_eq!(classify_prompt(&wake), PromptClass::AgentChatWake, "{wake}");
        }
        for human in [
            format!("{bell}\n\nFix the build"),
            format!("<USER_REQUEST>\n{bell}\n\nFix the build\n</USER_REQUEST>"),
            format!("{bell}\n\n<hc from=\"t1\">check</hc>"),
        ] {
            assert_eq!(classify_prompt(&human), PromptClass::Human, "{human}");
        }
    }

    #[test]
    fn live_wakes_are_held_only_by_an_unfenced_human_turn_or_while_it_closes() {
        let ep = EndpointId("ep_mcp_1".into());
        let bot = EndpointId("ep_grokbot_1".into());
        let now = Timestamp(10_000);
        let human = |until| {
            EndpointTurnOrigin::Human(HumanTurnLease {
                started_at: now,
                expires_at: Timestamp(until),
                harness: HarnessKind::Claude,
            })
        };
        let mut st = State::default();
        assert!(!st.holds_live_wake(&ep, now));
        for id in [&ep, &bot] {
            st.turn_origins.insert(id.clone(), human(20_000));
        }
        assert!(st.human_turn_active(&ep, now) && st.holds_live_wake(&ep, now));
        assert!(!st.human_turn_active(&ep, Timestamp(20_000)), "expired");
        assert!(!st.human_turn_active(&bot, now), "bots have no real hooks");

        // An owner-approved request already fences the turn.
        st.leases.insert(
            ep.clone(),
            crate::engine::TaintedTurnLease {
                endpoint: ep.clone(),
                ticket: agentchat_protocol::TaskId::from_timestamp_and_random(1, [1; 10]),
                expires_at: Timestamp(20_000),
                turns_left: 1,
            },
        );
        assert!(!st.human_turn_active(&ep, now));
        st.leases.clear();

        // `Stop` ran: no longer a human turn, but nothing wakes until it settled.
        assert!(st.end_turn_origin(&ep));
        assert!(!st.end_turn_origin(&ep));
        let mut wake = PostHumanWake {
            next_attempt_at: now,
            attempts: 0,
            max_until: Timestamp(20_000),
            settling: true,
            in_flight: false,
            owed_at_stop: false,
        };
        st.post_human_wakes.insert(ep.clone(), wake.clone());
        assert!(!st.human_turn_active(&ep, now) && st.holds_live_wake(&ep, now));
        wake.settling = false;
        st.post_human_wakes.insert(ep.clone(), wake);
        assert!(!st.holds_live_wake(&ep, now));
    }

    #[test]
    fn prompt_text_is_read_from_every_known_hook_shape() {
        for payload in [
            json!({ "prompt": " Fix it " }),
            json!({ "user_prompt": "Fix it" }),
            json!({ "message": { "content": "Fix it" } }),
            json!({ "lastUserInput": { "text": "Fix it" } }),
            json!({ "last_user_input": "Fix it" }),
        ] {
            assert_eq!(extract_prompt_input(&payload).as_deref(), Some("Fix it"));
        }
        assert_eq!(extract_prompt_input(&json!({ "prompt": "  " })), None);
        assert_eq!(extract_prompt_input(&Value::Null), None);
        // Only `UserPromptSubmit` carries `prompt`; other hooks must not read it.
        assert_eq!(extract_last_user_input(&json!({ "prompt": "x" })), None);
    }
}
