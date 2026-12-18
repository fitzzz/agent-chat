//! AUTO-LIVE-001 zero-click live answering under verified, fail-closed confinement.
//!
//! * **Proof of hook.** Every `hook.event` records a heartbeat for the PID-bound endpoint,
//!   anchored to the live harness process `(pid, started_at_ms)` via `ProcessInspector`.
//!   Anchored proofs are persisted encrypted in `SecretStore` and re-verified against the live
//!   process table on daemon startup and in `guard_status`, so `agentchatd` restarts preserve
//!   zero-click confinement for still-running sessions while process exit, PID reuse, or reboots
//!   fail closed to `HoldReason::LiveConfinementUnavailable`.
//! * **Lease at content release.** A confined turn starts when peer content is actually handed
//!   to the agent (`mcp.inbox` / `mcp.wait(ToolResult)`), never when a doorbell merely rings.
//!   `Answering` -> `Cooling` (after `reply`) -> released (`Stop`, `UserPromptSubmit`,
//!   first `PreInvocation`, owner Stop, or the `NoAnswer` shadow timer). Active confined turns
//!   are persisted encrypted in `SecretStore` and restored across daemon restarts while their
//!   process anchor and marker remain live.
//! * **Fail-closed marker.** While a turn is active the daemon keeps an owner-only (`0600`)
//!   marker in `<runtime>/confine/<hash>.json` so `agentchat hook` denies mutating tools if it
//!   cannot reach the daemon.
//! * **Wait-or-Park.** A mutating tool in `ReadOnly` first consults the effective
//!   `ActionPolicy` (unforgeable `ActGrant`), then pops a decision card and waits up to
//!   `Limits::inbox_wait_max_s`; a late Allow is parked and wakes the agent with
//!   `DoorbellKind::ActionApproved`.
//! * **FIFO live queue.** One confined turn per endpoint; later live asks wait in the inbox and
//!   are rung in arrival order once the turn ends (same-peer follow-ups flow during `Cooling`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use agentchat_connector_api::ProcessRef;
use agentchat_ipc_contract::{ClientKind, WakePath};
use agentchat_platform_api::{Pid, ProcessInfo, ProcessInspector};
use agentchat_policy::confine::{
    ActionRequestPreview, ConfineCapability, ConfinePhase, ConfineScope, ConfineVerdict,
    HarnessKind, ReadScope, evaluate_tool_with_scope, extract_hook_tool, is_read_tool, tool_paths,
};
use agentchat_policy::{
    Cleared, GuardStatus, HoldReason, InboundDelivery, OwnerDecision, PeerOrigin, authorize_action,
    build_doorbell,
};
use agentchat_ports::{DirectoryError, EndpointId, SharedSessionRecord};
use agentchat_protocol::{
    ActionPolicy, DeviceAddr, GrantId, HoldId, Intent, SharedSessionId, TaskId, TaskState,
    ThreadId, Timestamp,
};
use agentchat_server_contract::{
    UpdateAccountActionPolicyRequest, UpdateSessionActionPolicyRequest,
};
use agentchat_viewmodel::{
    ActionRequestView, ActiveTurnBanner, ApprovalCard, DomainEvent, RiskChip,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::engine::{
    Caller, ChangeOrigin, ConnId, Direction, Engine, EngineError, InboxEntry, MAX_LABEL_CHARS,
    MAX_TRACKED_THREADS, Ticket, sanitize_label,
};
use crate::holds::DecideOutcome;
use crate::origin::{OriginEvidence, PeerRouteKey};
use crate::room::route_key_for_live_item;

/// `local_settings` key of the account-wide "Actions from my other computers" default.
pub const ACCOUNT_OWN_COMPUTERS_KEY: &str = "account_allow_own_computer_actions";
/// `local_settings` key of the opt-in "Restrict peer reads to active workspace" setting (1b).
pub const ACCOUNT_RESTRICT_READS_TO_WORKSPACE_KEY: &str = "account_restrict_reads_to_workspace";
/// Encrypted `SecretStore` key persisting process-attested proof-of-hook records across restarts.
pub const HOOK_PROOFS_SECRET_KEY: &str = "agentchat/hook-proofs";
const HOOK_PROOFS_AAD: &[u8] = b"agentchat/v1/hook-proofs";
/// Encrypted `SecretStore` key persisting process anchors for active shared/paired sessions.
pub const SESSION_ANCHORS_SECRET_KEY: &str = "agentchat/session-anchors";
const SESSION_ANCHORS_AAD: &[u8] = b"agentchat/v1/session-anchors";
/// Encrypted `SecretStore` key persisting active confined turns across restarts.
pub const CONFINED_TURNS_SECRET_KEY: &str = "agentchat/confined-turns";
const CONFINED_TURNS_AAD: &[u8] = b"agentchat/v1/confined-turns";
/// Encrypted `SecretStore` key persisting parked action-escalation holds across restarts (ES-33).
pub const ACTION_HOLDS_SECRET_KEY: &str = "agentchat/action-holds";
const ACTION_HOLDS_AAD: &[u8] = b"agentchat/v1/action-holds";
/// Hook reason when a parked action escalation timed out (Wait-or-Park).
pub const ACTION_WAIT_REASON: &str = "Waiting for owner approval in Agent Chat; do not retry until resumed. Do not call `reply` yet; the ticket stays open until resumed.";
/// Hook reason when the owner declined an action.
pub const ACTION_DECLINED_REASON: &str =
    "Owner declined this action. Continue without it and report it in your final `reply`.";
/// Stop-hook nudge while a peer request is still unanswered.
pub const REPLY_FIRST_REASON: &str = "A connected agent is waiting on this open ticket. If you have the final outcome (or a brief acknowledgement for a status update or FYI), send it once with `reply`. If you are waiting on your user's approval or answer, ask them and stop without calling `reply` yet; the ticket stays open until you reply.";
/// Directory under `AppPaths::runtime_dir()` holding confine markers.
pub const CONFINE_DIR: &str = "confine";

/// Latest proof-of-hook heartbeat for one endpoint, anchored to the live harness process
/// `(pid, started_at_ms)` when attested via kernel `ProcessInspector` ancestry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookProof {
    pub harness: HarnessKind,
    pub last_heartbeat_at: Timestamp,
    /// Verified live harness process anchor `(pid, started_at_ms)` attested at check-in.
    /// Proofs without a live process anchor are never persisted or restored across restarts.
    #[serde(default)]
    pub process: Option<ProcessRef>,
}

/// One active confined live turn (at most one per endpoint).
#[derive(Clone, Debug, Serialize, Deserialize)]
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
    /// Action-bound one-shot owner allowances (`Allow once`) not yet consumed (ES-32): each entry
    /// is the canonical SHA-256 digest of the exact `(tool_name, tool_input)` approved by the owner.
    #[serde(default)]
    pub allow_once_digests: Vec<[u8; 32]>,
    /// The Stop hook already asked the agent once to reply before finishing.
    pub stop_nudged: bool,
    /// Origin proof for this turn's request (re-evaluated downgrade-only in `PreToolUse`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_evidence: Option<OriginEvidence>,
    /// Local-pair grant ID used to compute `PeerRouteKey` for same-PC isolation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_route_grant: Option<GrantId>,
    /// Canonical host `SharedSessionId` when this turn belongs to a group chat (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_session: Option<SharedSessionId>,
    /// Host device address when this turn belongs to a group chat (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_host: Option<DeviceAddr>,
    /// `true` when this turn started directly in `Cooling` (optional-only group wake); the first
    /// `PreInvocation` clears this flag instead of releasing confinement (`T-02`).
    #[serde(default)]
    pub started_in_cooling: bool,
    /// Exact set of inbound tickets released into this confined turn so `release_confined_turn`
    /// never prematurely completes unread later arrivals (`T-03`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub released_tickets: BTreeSet<TaskId>,
}

/// A pending action escalation (Wait-or-Park decision card).
#[derive(Debug)]
pub struct ActionHold {
    pub endpoint: EndpointId,
    pub ticket: TaskId,
    pub session: Option<SharedSessionId>,
    pub card: ApprovalCard,
    /// Canonical SHA-256 digest of the exact `(tool_name, tool_input)` the owner is reviewing (ES-32).
    pub action_digest: [u8; 32],
    /// Daemon-generated 6-digit confirm code required for CLI TTY decisions (ES-43).
    pub confirm_code: String,
    pub waiter: Option<oneshot::Sender<OwnerDecision>>,
    /// The hook stopped waiting; a later Allow wakes the agent with `ActionApproved`.
    pub parked: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedActionHold {
    endpoint: EndpointId,
    ticket: TaskId,
    session: Option<SharedSessionId>,
    card: ApprovalCard,
    action_digest: [u8; 32],
    confirm_code: String,
}

fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Deterministic SHA-256 digest binding a parked `Allow once` decision to the exact normalized
/// tool name and full canonical JSON input (ES-32).
pub(crate) fn compute_action_digest(tool_name: &str, tool_input: &Value) -> [u8; 32] {
    let normalized_name = tool_name.trim().to_ascii_lowercase();
    let canonical_input = canonicalize_json(tool_input);
    let payload = json!({
        "tool": normalized_name,
        "input": canonical_input,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let mut material = Vec::with_capacity(32 + bytes.len());
    material.extend_from_slice(b"agentchat/v1/action-digest\0");
    material.extend_from_slice(&bytes);
    agentchat_crypto::audit_chain_next(&[0u8; 32], &material)
}

/// On-disk confine marker (`0600`), read by `agentchat hook` only when the daemon is down.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfineMarker {
    pub endpoint: String,
    pub harness: HarnessKind,
    pub phase: ConfinePhase,
    pub capability: ConfineCapability,
    #[serde(default)]
    pub restrict_reads_to_workspace: bool,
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
    /// `Cooling`: only traffic from the same connected peer route (at most one new live request).
    SamePeer(PeerRouteKey),
}

/// Per-release batching state allowing multiple `reply_optional` / quiet ride-along entries
/// from the SAME group chat room to coalesce into ONE wake while keeping 1:1 and cross-room
/// entries strictly isolated (ICR GROUP-CHAT-001).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LiveBatchState {
    pub directed_taken: bool,
    pub room: Option<PeerRouteKey>,
}

/// Decides whether `entry` may be released under `filter`; `batch` enforces at most one directed
/// live request per release while coalescing `reply_optional` / quiet ride-along entries from the
/// same group room.
pub(crate) fn live_entry_visible(
    filter: &LiveFilter,
    me: &DeviceAddr,
    st: &crate::engine::State,
    entry: &InboxEntry,
    batch: &mut LiveBatchState,
) -> bool {
    let is_live = entry.live_capability.is_some();
    let entry_route = entry.peer.as_ref().map(|p| {
        route_key_for_live_item(
            me,
            st,
            p,
            entry.peer_route_grant.as_ref(),
            entry.room_host.as_ref(),
            entry.room_session.as_ref(),
        )
    });
    let allowed = match filter {
        LiveFilter::Open => true,
        LiveFilter::OnlyTicket(tk) => &entry.item.ticket == tk,
        LiveFilter::SamePeer(route) => {
            if let Some(ref er) = entry_route {
                er == route
            } else if let (Some(h), Some(s)) = (&entry.room_host, &entry.room_session) {
                PeerRouteKey::Room {
                    host: h.clone(),
                    session: s.clone(),
                } == *route
            } else {
                false
            }
        }
    };
    if !allowed {
        return false;
    }
    if is_live && !matches!(filter, LiveFilter::OnlyTicket(_)) {
        if entry.reply_optional {
            let room_key = entry_route
                .filter(|r| matches!(r, PeerRouteKey::Room { .. }))
                .or_else(|| match (&entry.room_host, &entry.room_session) {
                    (Some(h), Some(s)) => Some(PeerRouteKey::Room {
                        host: h.clone(),
                        session: s.clone(),
                    }),
                    _ => None,
                });
            match (&batch.room, room_key) {
                (None, Some(rk)) => {
                    if batch.directed_taken {
                        return false;
                    }
                    batch.room = Some(rk);
                }
                (Some(existing), Some(rk)) if *existing == rk => {}
                _ => return false,
            }
        } else {
            if batch.directed_taken {
                return false;
            }
            let room_key = entry_route.filter(|r| matches!(r, PeerRouteKey::Room { .. }));
            if let Some(ref existing) = batch.room {
                if room_key.as_ref() != Some(existing) {
                    return false;
                }
            } else if let Some(rk) = room_key {
                batch.room = Some(rk);
            }
            batch.directed_taken = true;
        }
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

fn allow() -> Value {
    json!({ "decision": "allow" })
}

fn block(reason: &str) -> Value {
    json!({ "decision": "block", "reason": reason })
}

fn normalized_basename(raw: &str) -> String {
    let tail = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    tail.trim().trim_end_matches(".exe").to_ascii_lowercase()
}

fn proc_name_matches(proc: &ProcessInfo, pred: impl Fn(&str) -> bool) -> bool {
    if pred(&normalized_basename(&proc.name)) {
        return true;
    }
    proc.exe
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|n| pred(&normalized_basename(n)))
}

fn is_own_binary(proc: &ProcessInfo) -> bool {
    proc_name_matches(proc, |s| matches!(s, "agentchat" | "agentchat-mcp"))
}

fn is_shell_binary(proc: &ProcessInfo) -> bool {
    proc_name_matches(proc, |s| {
        matches!(
            s,
            "sh" | "bash" | "zsh" | "fish" | "dash" | "cmd" | "pwsh" | "powershell"
        )
    })
}

fn is_wrapper_binary(proc: &ProcessInfo) -> bool {
    is_own_binary(proc)
        || is_shell_binary(proc)
        || proc_name_matches(proc, |s| matches!(s, "mise" | "env" | "timeout" | "stdbuf"))
}

fn is_host_or_init(proc: &ProcessInfo) -> bool {
    proc_name_matches(proc, |s| {
        matches!(
            s,
            "hc" | "herdr"
                | "paseo"
                | "paseo.bin"
                | "t3code"
                | "tmux"
                | "zellij"
                | "screen"
                | "systemd"
                | "init"
                | "launchd"
        )
    })
}

fn token_matches_harness(token: &str, harness: HarnessKind) -> bool {
    match harness {
        HarnessKind::Claude => matches!(token, "claude" | "claude-code" | "claude_code"),
        HarnessKind::Codex => token == "codex",
        HarnessKind::Agy => {
            matches!(token, "agy" | "antigravity" | "antigravity-cli")
                || token.starts_with("language_server_")
        }
    }
}

fn proc_matches_harness(proc: &ProcessInfo, harness: HarnessKind) -> bool {
    // Never mistake our own short-lived hook CLI (`agentchat hook claude ...`) or a shell wrapper
    // (`sh -c "agentchat hook claude ..."`) for the long-lived parent harness process.
    if is_own_binary(proc) || is_shell_binary(proc) {
        return false;
    }
    if proc_name_matches(proc, |s| token_matches_harness(s, harness)) {
        return true;
    }
    proc.cmdline
        .iter()
        .take(3)
        .any(|arg| token_matches_harness(&normalized_basename(arg), harness))
}

fn token_matches_any_known_harness(token: &str) -> bool {
    matches!(
        token,
        "claude"
            | "claude-code"
            | "claude_code"
            | "codex"
            | "agy"
            | "antigravity"
            | "antigravity-cli"
            | "opencode"
            | "cursor"
            | "cursor-agent"
            | "gemini"
            | "gemini-cli"
            | "pi"
            | "amp"
            | "goose"
            | "crush"
            | "zed"
            | "windsurf"
            | "code"
            | "code-insiders"
            | "vscode"
    ) || token.starts_with("language_server_")
}

fn proc_matches_any_known_harness(proc: &ProcessInfo) -> bool {
    if is_own_binary(proc) || is_shell_binary(proc) {
        return false;
    }
    if proc_name_matches(proc, token_matches_any_known_harness) {
        return true;
    }
    proc.cmdline
        .iter()
        .take(3)
        .any(|arg| token_matches_any_known_harness(&normalized_basename(arg)))
}

/// Resolves the live long-lived harness process anchor `(pid, started_at_ms)` from a client's
/// kernel-attested ancestry. Never anchors to ephemeral `agentchat`/`agentchat-mcp`/shell wrappers
/// or to multiplexer/init daemons (`hc`, `paseo`, `systemd`, `init`, `launchd`).
#[must_use]
pub(crate) fn resolve_session_process(
    inspector: &dyn ProcessInspector,
    peer_pid: Pid,
    harness_hint: Option<HarnessKind>,
) -> Option<ProcessRef> {
    let ancestry = inspector.ancestry(peer_pid);
    if ancestry.is_empty() {
        return None;
    }
    if let Some(harness) = harness_hint
        && let Some(found) = ancestry.iter().find(|p| proc_matches_harness(p, harness))
    {
        return Some(ProcessRef {
            pid: found.pid,
            started_at_ms: found.started_at_ms,
        });
    }
    if let Some(found) = ancestry.iter().find(|p| proc_matches_any_known_harness(p)) {
        return Some(ProcessRef {
            pid: found.pid,
            started_at_ms: found.started_at_ms,
        });
    }
    if let Some(found) = ancestry
        .iter()
        .skip(1)
        .find(|p| !is_wrapper_binary(p) && !is_host_or_init(p))
    {
        return Some(ProcessRef {
            pid: found.pid,
            started_at_ms: found.started_at_ms,
        });
    }
    if ancestry.len() == 1 && !is_wrapper_binary(&ancestry[0]) && !is_host_or_init(&ancestry[0]) {
        return Some(ProcessRef {
            pid: ancestry[0].pid,
            started_at_ms: ancestry[0].started_at_ms,
        });
    }
    None
}

/// Resolves the live long-lived harness process anchor `(pid, started_at_ms)` from a hook peer's
/// kernel-attested ancestry. Never anchors to ephemeral `agentchat`/shell wrappers or to
/// multiplexer/init daemons (`hc`, `paseo`, `systemd`, `init`, `launchd`).
#[must_use]
pub(crate) fn resolve_hook_process(
    inspector: &dyn ProcessInspector,
    peer_pid: Pid,
    harness: HarnessKind,
) -> Option<ProcessRef> {
    resolve_session_process(inspector, peer_pid, Some(harness))
}

/// Extracts `(pid, started_at_ms)` from a legacy/unanchored built-in MCP endpoint id of the form
/// `ep_mcp_<pid>-<started_at_ms>[-<suffix>]_<16-hex-hash>`. Returns `None` for non-MCP or
/// non-PID endpoint ids (so those legacy endpoints remain untouched until stopped or re-anchored).
#[must_use]
pub(crate) fn parse_mcp_endpoint_process_ref(endpoint: &EndpointId) -> Option<ProcessRef> {
    let rest = endpoint.0.strip_prefix("ep_mcp_")?;
    let (native, hash) = rest.rsplit_once('_')?;
    if hash.len() != 16 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut parts = native.split('-');
    let pid: u32 = parts.next()?.parse().ok()?;
    let started_at_ms: u64 = parts.next()?.parse().ok()?;
    if pid == 0 || started_at_ms == 0 {
        return None;
    }
    Some(ProcessRef {
        pid: Pid(pid),
        started_at_ms,
    })
}

impl Engine {
    // -----------------------------------------------------------------------------------------
    // Proof of hook
    // -----------------------------------------------------------------------------------------

    /// `true` iff the exact `(pid, started_at_ms)` process is still alive (rejects exit and
    /// recycled PIDs).
    pub(crate) fn process_is_live(&self, proc_ref: ProcessRef) -> bool {
        self.inner
            .platform
            .processes
            .info(proc_ref.pid)
            .is_some_and(|info| info.started_at_ms == proc_ref.started_at_ms)
    }

    /// Records an in-memory proof-of-hook heartbeat for `endpoint` without a process anchor
    /// (current daemon run only; unanchored proofs are never persisted across restarts).
    pub fn record_hook_heartbeat(&self, endpoint: &EndpointId, harness: &str) {
        let Some(kind) = HarnessKind::parse(harness) else {
            return;
        };
        let was_enforced = self.guard_status(endpoint) == GuardStatus::Enforced;
        let now = self.now();
        {
            let mut st = self.state();
            let existing_live = st.hooks.get(endpoint).and_then(|prev| {
                (prev.harness == kind)
                    .then_some(prev.process)
                    .flatten()
                    .filter(|p| self.process_is_live(*p))
            });
            st.hooks.insert(
                endpoint.clone(),
                HookProof {
                    harness: kind,
                    last_heartbeat_at: now,
                    process: existing_live,
                },
            );
        }
        // `F-16`: When an endpoint transitions to `Enforced` with pending `awaiting_hook_proof`
        // catch-up digests, wake listeners and ring the next live item!
        if !was_enforced && self.guard_status(endpoint) == GuardStatus::Enforced {
            let has_awaiting = self.state().inbox.iter().any(|e| {
                e.endpoint.as_ref() == Some(endpoint) && e.awaiting_hook_proof && e.lease.is_none()
            });
            if has_awaiting {
                self.bump();
                if tokio::runtime::Handle::try_current().is_ok() {
                    let engine = self.clone();
                    let ep = endpoint.clone();
                    self.inner.tasks.spawn(async move {
                        engine.ring_next_live(&ep).await;
                    });
                }
            }
        }
    }

    /// Records a proof-of-hook heartbeat for `endpoint` from a kernel-attested IPC `peer_pid`,
    /// anchoring it to the live harness process `(pid, started_at_ms)` and persisting it
    /// encrypted in `SecretStore` whenever the anchor is new or changed.
    ///
    /// When `require_process_anchor` is true (all production IPC hook events, ES-56), an empty or
    /// wrapper-only process ancestry never advertises `GuardStatus::Enforced`.
    pub async fn record_hook_heartbeat_for_peer(
        &self,
        endpoint: &EndpointId,
        harness: &str,
        peer_pid: Option<Pid>,
    ) {
        self.record_hook_heartbeat_for_peer_inner(endpoint, harness, peer_pid, true)
            .await;
    }

    pub(crate) async fn record_hook_heartbeat_for_peer_inner(
        &self,
        endpoint: &EndpointId,
        harness: &str,
        peer_pid: Option<Pid>,
        require_process_anchor: bool,
    ) {
        let Some(kind) = HarnessKind::parse(harness) else {
            return;
        };
        let process = peer_pid.and_then(|pid| {
            resolve_hook_process(self.inner.platform.processes.as_ref(), pid, kind)
        });
        self.record_hook_heartbeat_with_process(endpoint, kind, process, require_process_anchor)
            .await;
    }

    /// Records a proof-of-hook heartbeat with an explicit live process anchor and persists
    /// anchored proofs encrypted in `SecretStore`.
    pub(crate) async fn record_hook_heartbeat_with_process(
        &self,
        endpoint: &EndpointId,
        harness: HarnessKind,
        process: Option<ProcessRef>,
        require_process_anchor: bool,
    ) {
        let was_enforced = self.guard_status(endpoint) == GuardStatus::Enforced;
        let now = self.now();
        let (should_persist, resolved_proc) = {
            let mut st = self.state();
            let resolved = process.or_else(|| {
                st.hooks.get(endpoint).and_then(|prev| {
                    (prev.harness == harness)
                        .then_some(prev.process)
                        .flatten()
                        .filter(|p| self.process_is_live(*p))
                })
            });
            if require_process_anchor && resolved.is_none() {
                // Fail closed (ES-56): production hook events without a verified live harness
                // process anchor must never advertise `GuardStatus::Enforced`.
                return;
            }
            let changed = match st.hooks.get(endpoint) {
                Some(prev) => prev.harness != harness || prev.process != resolved,
                None => true,
            };
            st.hooks.insert(
                endpoint.clone(),
                HookProof {
                    harness,
                    last_heartbeat_at: now,
                    process: resolved,
                },
            );
            (resolved.is_some() && changed, resolved)
        };
        if should_persist {
            self.persist_hook_proofs().await;
        }
        if let Some(proc_ref) = resolved_proc {
            self.record_session_anchor(endpoint, proc_ref).await;
        }
        // `F-16`: When an endpoint transitions to `Enforced` with pending `awaiting_hook_proof`
        // catch-up digests, wake listeners and ring the next live item!
        if !was_enforced && self.guard_status(endpoint) == GuardStatus::Enforced {
            let has_awaiting = self.state().inbox.iter().any(|e| {
                e.endpoint.as_ref() == Some(endpoint) && e.awaiting_hook_proof && e.lease.is_none()
            });
            if has_awaiting {
                self.bump();
                self.ring_next_live(endpoint).await;
            }
        }
    }

    /// `Enforced` iff a verified harness hook reached the daemon for `endpoint` (either in this
    /// run or persisted from a prior run with the exact same live `(pid, started_at_ms)` process)
    /// AND the daemon can write fail-closed confine markers.
    #[must_use]
    pub fn guard_status(&self, endpoint: &EndpointId) -> GuardStatus {
        if self.inner.cfg.write_private_file.is_none() {
            return GuardStatus::Unverified;
        }
        let stale = {
            let mut st = self.state();
            match st.hooks.get(endpoint) {
                None => return GuardStatus::Unverified,
                Some(proof) => match proof.process {
                    Some(proc_ref) if !self.process_is_live(proc_ref) => {
                        st.hooks.remove(endpoint);
                        true
                    }
                    _ => false,
                },
            }
        };
        if stale {
            if tokio::runtime::Handle::try_current().is_ok() {
                let engine = self.clone();
                self.inner.tasks.spawn(async move {
                    engine.persist_hook_proofs().await;
                });
            }
            return GuardStatus::Unverified;
        }
        GuardStatus::Enforced
    }

    /// Persists all process-anchored, still-live hook proofs encrypted in `SecretStore`.
    /// Unanchored or dead-process proofs are excluded (fail closed).
    pub(crate) async fn persist_hook_proofs(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = self.live_anchored_hooks_snapshot();
        if let Err(err) = self
            .put_encrypted_secret(HOOK_PROOFS_SECRET_KEY, HOOK_PROOFS_AAD, &snapshot)
            .await
        {
            tracing::warn!(target: "agentchat::live", %err, "could not persist hook proofs");
        }
    }

    fn live_anchored_hooks_snapshot(&self) -> BTreeMap<EndpointId, HookProof> {
        let mut st = self.state();
        st.hooks
            .retain(|_, proof| proof.process.is_none_or(|p| self.process_is_live(p)));
        st.hooks
            .iter()
            .filter(|(_, proof)| proof.process.is_some())
            .map(|(ep, proof)| (ep.clone(), proof.clone()))
            .collect()
    }

    /// Restores process-attested hook proofs on daemon startup, rejecting any record without a
    /// `ProcessRef` or whose `(pid, started_at_ms)` no longer matches a live process. Corrupted
    /// or missing blobs degrade safely to empty (`GuardStatus::Unverified`).
    pub(crate) async fn load_hook_proofs(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let had_raw = matches!(
            self.inner
                .platform
                .secrets
                .get(HOOK_PROOFS_SECRET_KEY)
                .await,
            Ok(Some(_))
        );
        let Some(loaded) = self
            .get_encrypted_secret::<BTreeMap<EndpointId, HookProof>>(
                HOOK_PROOFS_SECRET_KEY,
                HOOK_PROOFS_AAD,
            )
            .await
        else {
            if had_raw {
                tracing::warn!(
                    target: "agentchat::live",
                    "corrupted persisted hook proofs; degrading to Unverified"
                );
            }
            return;
        };
        let mut kept: BTreeMap<EndpointId, HookProof> = BTreeMap::new();
        let mut dead_anchors: Vec<(EndpointId, ProcessRef)> = Vec::new();
        let mut pruned = false;
        for (ep, proof) in loaded {
            let Some(proc_ref) = proof.process else {
                pruned = true;
                continue;
            };
            if !self.process_is_live(proc_ref) {
                pruned = true;
                dead_anchors.push((ep, proc_ref));
                continue;
            }
            kept.insert(ep, proof);
        }
        {
            let mut st = self.state();
            for (ep, proof) in &kept {
                st.hooks.insert(ep.clone(), proof.clone());
                if let Some(proc_ref) = proof.process {
                    st.session_anchors.entry(ep.clone()).or_insert(proc_ref);
                }
            }
            for (ep, proc_ref) in dead_anchors {
                st.session_anchors.entry(ep).or_insert(proc_ref);
            }
        }
        if pruned {
            let _ = self
                .put_encrypted_secret(HOOK_PROOFS_SECRET_KEY, HOOK_PROOFS_AAD, &kept)
                .await;
        }
    }

    /// Prunes any in-memory and persisted hook proofs whose anchored process has exited or been
    /// replaced by a recycled PID.
    pub(crate) async fn prune_stale_hook_proofs(&self) {
        let removed = {
            let mut st = self.state();
            let before = st.hooks.len();
            st.hooks
                .retain(|_, proof| proof.process.is_none_or(|p| self.process_is_live(p)));
            st.hooks.len() < before
        };
        if removed {
            self.persist_hook_proofs().await;
        }
    }

    // -----------------------------------------------------------------------------------------
    // Session process anchors & auto-close on local session exit
    // -----------------------------------------------------------------------------------------

    /// Persists an explicit live harness process anchor `(pid, started_at_ms)` for `endpoint`
    /// so dead/exited sessions can be detected and symmetrically closed across restarts.
    pub async fn record_session_anchor(&self, endpoint: &EndpointId, process: ProcessRef) {
        let changed = {
            let mut st = self.state();
            let prev = st.session_anchors.insert(endpoint.clone(), process);
            prev != Some(process)
        };
        if changed {
            self.persist_session_anchors().await;
        }
    }

    /// Resolves and persists the long-lived harness process anchor for `endpoint` from an IPC
    /// peer's kernel-attested PID (never anchoring to ephemeral `agentchat`/shell wrappers or
    /// host multiplexers/init daemons).
    pub async fn record_session_anchor_for_peer(
        &self,
        endpoint: &EndpointId,
        peer_pid: Option<Pid>,
        harness_hint: Option<HarnessKind>,
    ) {
        let Some(pid) = peer_pid else {
            return;
        };
        if let Some(proc_ref) =
            resolve_session_process(self.inner.platform.processes.as_ref(), pid, harness_hint)
        {
            self.record_session_anchor(endpoint, proc_ref).await;
        }
    }

    /// Promotes an already-verified live hook process anchor into `session_anchors` when a
    /// session is shared or paired without an IPC `peer_pid` (e.g. direct engine calls).
    pub(crate) async fn promote_live_hook_anchor(&self, endpoint: &EndpointId) {
        let live_proc = {
            let st = self.state();
            st.hooks
                .get(endpoint)
                .and_then(|h| h.process)
                .filter(|p| self.process_is_live(*p))
        };
        if let Some(proc_ref) = live_proc {
            self.record_session_anchor(endpoint, proc_ref).await;
        }
    }

    /// Snapshot of currently tracked endpoint process anchors (diagnostics & tests).
    #[must_use]
    pub fn session_anchors(&self) -> BTreeMap<EndpointId, ProcessRef> {
        self.state().session_anchors.clone()
    }

    pub(crate) async fn persist_session_anchors(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = self.state().session_anchors.clone();
        if let Err(err) = self
            .put_encrypted_secret(SESSION_ANCHORS_SECRET_KEY, SESSION_ANCHORS_AAD, &snapshot)
            .await
        {
            tracing::warn!(target: "agentchat::live", %err, "could not persist session anchors");
        }
    }

    /// Loads persisted session process anchors on daemon startup WITHOUT immediately discarding
    /// dead entries so `reap_dead_sessions` can symmetrically close their active shares before
    /// pruning them.
    pub(crate) async fn load_session_anchors(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let had_raw = matches!(
            self.inner
                .platform
                .secrets
                .get(SESSION_ANCHORS_SECRET_KEY)
                .await,
            Ok(Some(_))
        );
        let Some(loaded) = self
            .get_encrypted_secret::<BTreeMap<EndpointId, ProcessRef>>(
                SESSION_ANCHORS_SECRET_KEY,
                SESSION_ANCHORS_AAD,
            )
            .await
        else {
            if had_raw {
                tracing::warn!(
                    target: "agentchat::live",
                    "corrupted persisted session anchors; degrading safely"
                );
            }
            return;
        };
        let mut st = self.state();
        for (ep, proc_ref) in loaded {
            st.session_anchors.insert(ep, proc_ref);
        }
    }

    /// Registers a live local MCP IPC connection for `endpoint`.
    pub(crate) fn register_endpoint_conn(&self, endpoint: &EndpointId, conn: ConnId) {
        self.state()
            .active_endpoint_conns
            .entry(endpoint.clone())
            .or_default()
            .insert(conn);
    }

    /// Unregisters a closed local MCP IPC connection for `endpoint`. Returns `true` when this
    /// was the last live IPC connection on `endpoint`.
    pub(crate) fn unregister_endpoint_conn(&self, endpoint: &EndpointId, conn: ConnId) -> bool {
        let mut st = self.state();
        let Some(set) = st.active_endpoint_conns.get_mut(endpoint) else {
            return false;
        };
        set.remove(&conn);
        if set.is_empty() {
            st.active_endpoint_conns.remove(endpoint);
            true
        } else {
            false
        }
    }

    pub(crate) fn enter_endpoint_waiter(&self, endpoint: &EndpointId) {
        let mut st = self.state();
        *st.active_endpoint_waiters
            .entry(endpoint.clone())
            .or_insert(0) += 1;
    }

    pub(crate) fn leave_endpoint_waiter(&self, endpoint: &EndpointId) {
        let mut st = self.state();
        if let Some(n) = st.active_endpoint_waiters.get_mut(endpoint) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                st.active_endpoint_waiters.remove(endpoint);
            }
        }
    }

    /// `true` iff `endpoint` currently has an open MCP IPC connection, an active `mcp.wait`
    /// waiter, or an attached live MCP listener in `Endpoints`.
    pub(crate) async fn endpoint_has_live_connection(&self, endpoint: &EndpointId) -> bool {
        let has_local = {
            let st = self.state();
            st.active_endpoint_conns
                .get(endpoint)
                .is_some_and(|s| !s.is_empty())
                || st
                    .active_endpoint_waiters
                    .get(endpoint)
                    .is_some_and(|&n| n > 0)
        };
        if has_local {
            return true;
        }
        self.inner.endpoints.wake_path(endpoint).await == WakePath::Listening
    }

    fn effective_anchor_for_endpoint(&self, endpoint: &EndpointId) -> Option<ProcessRef> {
        let st = self.state();
        if let Some(&proc_ref) = st.session_anchors.get(endpoint) {
            return Some(proc_ref);
        }
        if let Some(proc_ref) = st.hooks.get(endpoint).and_then(|h| h.process) {
            return Some(proc_ref);
        }
        parse_mcp_endpoint_process_ref(endpoint)
    }

    /// Symmetrically closes all local shares, paired grantee sessions, received shares, pending
    /// pairs, and confinement state for an endpoint whose harness exited or fired `SessionEnd`.
    pub(crate) async fn auto_close_dead_endpoint(
        &self,
        endpoint: &EndpointId,
        reason: &str,
    ) -> usize {
        let (removed_hook, removed_anchor, removed_lease) = {
            let mut st = self.state();
            let h = st.hooks.remove(endpoint).is_some();
            let a = st.session_anchors.remove(endpoint).is_some();
            let l = st.leases.remove(endpoint).is_some();
            (h, a, l)
        };
        if self.confined_turn(endpoint).is_some() {
            self.release_confined_turn(endpoint, ReleaseReason::OwnerStopped)
                .await;
        }
        if removed_hook {
            self.persist_hook_proofs().await;
        }
        if removed_anchor {
            self.persist_session_anchors().await;
        }
        if removed_lease {
            self.persist_leases().await;
        }
        let caller = Caller::human(ClientKind::Shell);
        let (closed, notified) = match self.close_all_for_endpoint(&caller, endpoint).await {
            Ok(res) => res,
            Err(err) => {
                tracing::warn!(
                    target: "agentchat::live",
                    endpoint = %endpoint.0,
                    reason,
                    %err,
                    "auto-close for exited session failed"
                );
                return 0;
            }
        };
        if !closed.is_empty() {
            let titles: Vec<&str> = closed.iter().map(|s| s.title.as_str()).collect();
            tracing::info!(
                target: "agentchat::live",
                endpoint = %endpoint.0,
                reason,
                closed_count = closed.len(),
                notified_peers = notified,
                "auto-closed shared session(s) after local session exit"
            );
            let msg = if titles.len() == 1 {
                format!(
                    "Closed shared session \"{}\" because the local session ended",
                    titles[0]
                )
            } else {
                format!(
                    "Closed {} shared sessions ({}) because the local session ended",
                    titles.len(),
                    titles.join(", ")
                )
            };
            self.record_local_activity(msg, None, None, 0);
        }
        closed.len()
    }

    /// Checks a single endpoint right after its last MCP IPC connection disconnects and
    /// immediately auto-closes it if its anchored harness process has already exited.
    pub(crate) async fn reap_endpoint_if_dead(&self, endpoint: &EndpointId) -> usize {
        let Some(proc_ref) = self.effective_anchor_for_endpoint(endpoint) else {
            return 0;
        };
        if self.process_is_live(proc_ref) || self.endpoint_has_live_connection(endpoint).await {
            return 0;
        }
        let creating = {
            let st = self.state();
            st.creating_sessions.clone()
        };
        let has_creating = self
            .inner
            .store
            .list_shared_sessions()
            .await
            .unwrap_or_default()
            .iter()
            .any(|s| s.endpoint == *endpoint && creating.contains(&s.id));
        if has_creating {
            return 0;
        }
        self.auto_close_dead_endpoint(endpoint, "process_exit")
            .await
    }

    /// Deterministic process-liveness sweep (invoked on startup in `reconcile_on_start` and on
    /// periodic discovery ticks): closes any shared/paired session whose anchored harness process
    /// is dead (`!process_is_live`) AND that has no active MCP/IPC connection or listener.
    ///
    /// Safety:
    /// - Sessions with a live anchored process are never closed.
    /// - Sessions with an open MCP IPC connection or active `mcp.wait` listener are never closed.
    /// - Legacy/unanchored sessions with a built-in `ep_mcp_<pid>-<started_at_ms>_<16hex>` id
    ///   fall back to their embedded `(pid, started_at_ms)` anchor; other unanchored sessions
    ///   remain untouched until stopped manually or re-anchored.
    pub async fn reap_dead_sessions(&self) -> usize {
        let mut active_endpoints: BTreeSet<EndpointId> = BTreeSet::new();
        let mut creating_endpoints: BTreeSet<EndpointId> = BTreeSet::new();
        let (creating_ids, revoked_received, pending_eps, anchor_eps) = {
            let st = self.state();
            (
                st.creating_sessions.clone(),
                st.revoked_received.clone(),
                st.pending_pairs.values().cloned().collect::<Vec<_>>(),
                st.session_anchors.keys().cloned().collect::<Vec<_>>(),
            )
        };
        if let Ok(sessions) = self.inner.store.list_shared_sessions().await {
            for s in sessions {
                if creating_ids.contains(&s.id) {
                    creating_endpoints.insert(s.endpoint.clone());
                }
                if !s.stopped {
                    active_endpoints.insert(s.endpoint);
                }
            }
        }
        if let Ok(received) = self.inner.store.list_received_shares().await {
            for r in received {
                if !revoked_received.contains(&r.grant)
                    && let Some(ep) = self.received_share_owner_endpoint(&r).await
                {
                    active_endpoints.insert(ep);
                }
            }
        }
        for ep in pending_eps {
            active_endpoints.insert(ep);
        }

        let mut candidates: BTreeSet<EndpointId> = active_endpoints.clone();
        for ep in anchor_eps {
            candidates.insert(ep);
        }

        let mut closed_total = 0usize;
        let mut anchors_pruned = false;
        let mut hooks_pruned = false;

        for ep in candidates {
            if creating_endpoints.contains(&ep) {
                continue;
            }
            let Some(proc_ref) = self.effective_anchor_for_endpoint(&ep) else {
                continue;
            };
            if self.process_is_live(proc_ref) {
                continue;
            }
            if self.endpoint_has_live_connection(&ep).await {
                continue;
            }
            if active_endpoints.contains(&ep) {
                closed_total += self.auto_close_dead_endpoint(&ep, "process_exit").await;
            } else {
                let mut st = self.state();
                if st.session_anchors.remove(&ep).is_some() {
                    anchors_pruned = true;
                }
                if st.hooks.remove(&ep).is_some() {
                    hooks_pruned = true;
                }
            }
        }

        if anchors_pruned {
            self.persist_session_anchors().await;
        }
        if hooks_pruned {
            self.persist_hook_proofs().await;
        }
        closed_total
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

    /// Returns `true` when changing `session.action_policy` to `next_policy` widens either
    /// `RequestAction` authorization OR live `Ask` workspace-action capability (for example,
    /// removing an explicit `Some(AskBeforeActions)` clamp when the account default is OFF).
    pub(crate) fn is_session_action_policy_widening(
        &self,
        session: &SharedSessionRecord,
        next_policy: Option<ActionPolicy>,
    ) -> bool {
        let before_policy = self.effective_action_policy(session);
        let after_policy = next_policy.unwrap_or_else(|| self.account_action_policy());
        if after_policy > before_policy {
            return true;
        }
        let before_cap = self.live_ask_capability(session);
        let mut simulated = session.clone();
        simulated.action_policy = next_policy;
        let after_cap = self.live_ask_capability(&simulated);
        before_cap == ConfineCapability::ReadOnly
            && after_cap == ConfineCapability::WorkspaceActions
    }

    /// Confinement capability for an automatic live `Ask` turn (`Route::AutoLiveReadOnly`).
    ///
    /// By default, peer-turn workspace tool permissions are delegated to the host harness
    /// (`ConfineCapability::WorkspaceActions`) while Agent Chat keeps every immutable fence
    /// enforced in `PreToolUse`. A session explicitly clamped to strict read-only (by
    /// `.agentchat/policy.toml` setting `max_action_policy = "ask_before_actions"` or by an
    /// explicit per-session `ActionPolicy::AskBeforeActions` override) stays in
    /// `ConfineCapability::ReadOnly` (Agent Chat Wait-or-Park).
    pub(crate) fn live_ask_capability(&self, session: &SharedSessionRecord) -> ConfineCapability {
        let repo_clamped = self
            .repo_policy_fail_closed(session)
            .is_some_and(|p| p.max_action_policy == Some(ActionPolicy::AskBeforeActions));
        let session_clamped = session.action_policy == Some(ActionPolicy::AskBeforeActions);
        if repo_clamped || session_clamped {
            ConfineCapability::ReadOnly
        } else {
            ConfineCapability::WorkspaceActions
        }
    }

    /// Current peer-turn read scope (`HarnessWithFences` default 1a, or `WorkspaceOnly` opt-in 1b).
    #[must_use]
    pub fn account_read_scope(&self) -> ReadScope {
        if self.state().restrict_reads_to_workspace {
            ReadScope::WorkspaceOnly
        } else {
            ReadScope::HarnessWithFences
        }
    }

    /// Loads the locally authoritative account defaults (both missing = OFF).
    pub(crate) async fn load_account_action_policy(&self) {
        let on = matches!(
            self.inner
                .store
                .get_local_setting(ACCOUNT_OWN_COMPUTERS_KEY)
                .await,
            Ok(Some(v)) if v == "true"
        );
        let restrict_reads = match self
            .inner
            .store
            .get_local_setting(ACCOUNT_RESTRICT_READS_TO_WORKSPACE_KEY)
            .await
        {
            Ok(Some(v)) => v == "true",
            Ok(None) => false,
            // Fail closed to workspace-only reads if the tamper-checked setting store errors (TC-06).
            Err(err) => {
                tracing::warn!(target: "agentchat::live", %err, "failed to load workspace read scope; failing closed to workspace-only");
                true
            }
        };
        {
            let mut st = self.state();
            st.allow_own_computer_actions = on;
            st.restrict_reads_to_workspace = restrict_reads;
        }
        self.inner
            .views
            .emit(&DomainEvent::AccountActionPolicyChanged {
                allow_own_computer_actions: on,
            });
    }

    /// `account.settings` (read-only local safety toggles for CLI/tray/installer surfaces).
    pub fn account_settings(
        &self,
        caller: &Caller,
    ) -> Result<agentchat_ipc_contract::AccountSettingsResult, EngineError> {
        if matches!(caller.kind, ClientKind::McpShim | ClientKind::Hook) {
            return Err(EngineError::Forbidden(
                "agents cannot read account settings".to_string(),
            ));
        }
        let st = self.state();
        Ok(agentchat_ipc_contract::AccountSettingsResult {
            allow_own_computer_actions: st.allow_own_computer_actions,
            restrict_reads_to_workspace: st.restrict_reads_to_workspace,
        })
    }

    /// `account.set_read_scope` (local human surfaces only, Law L8).
    ///
    /// `true` (opt-in 1b) restricts peer-turn reads to the active workspace (plus verified harness
    /// tool-output spill files). `false` (default 1a) allows non-fenced external reads under the
    /// host harness's permission policy while keeping all secret/config fences active.
    pub async fn set_account_read_scope(
        &self,
        caller: &Caller,
        restrict_reads_to_workspace: bool,
    ) -> Result<bool, EngineError> {
        if matches!(caller.kind, ClientKind::McpShim | ClientKind::Hook) {
            return Err(EngineError::Forbidden(
                "agents can never change read scope settings".to_string(),
            ));
        }
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "changing read scope needs a local human".to_string(),
            ));
        }
        self.inner
            .store
            .put_local_setting(
                ACCOUNT_RESTRICT_READS_TO_WORKSPACE_KEY,
                if restrict_reads_to_workspace {
                    "true"
                } else {
                    "false"
                },
            )
            .await?;
        let active_turns: Vec<ConfinedTurn> = {
            let mut st = self.state();
            st.restrict_reads_to_workspace = restrict_reads_to_workspace;
            st.turns.values().cloned().collect()
        };
        for turn in &active_turns {
            let _ = self.write_marker(turn).await;
        }
        self.bump();
        Ok(restrict_reads_to_workspace)
    }

    pub(crate) async fn verify_presence(&self, reason: &str) -> Result<(), EngineError> {
        let presence = &self.inner.platform.presence;
        // Fail closed for standing widenings (ES-55): unavailable presence never silently succeeds.
        if !presence.available().await {
            return Err(EngineError::Forbidden(
                "user presence verification is unavailable on this device".to_string(),
            ));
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
        self.set_account_action_policy_inner(
            caller,
            allow_own_computer_actions,
            origin,
            origin == ChangeOrigin::Local,
        )
        .await
    }

    pub(crate) async fn validate_account_action_policy(
        &self,
        caller: &Caller,
        allow_own_computer_actions: bool,
        origin: ChangeOrigin,
    ) -> Result<(), EngineError> {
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
        Ok(())
    }

    pub(crate) async fn set_account_action_policy_inner(
        &self,
        caller: &Caller,
        allow_own_computer_actions: bool,
        origin: ChangeOrigin,
        sync_to_server: bool,
    ) -> Result<bool, EngineError> {
        self.validate_account_action_policy(caller, allow_own_computer_actions, origin)
            .await?;
        self.apply_account_action_policy_local(allow_own_computer_actions, sync_to_server)
            .await
    }

    pub(crate) async fn apply_account_action_policy_local(
        &self,
        allow_own_computer_actions: bool,
        sync_to_server: bool,
    ) -> Result<bool, EngineError> {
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
            let downgraded: Vec<ConfinedTurn> = {
                let mut st = self.state();
                let mut changed = Vec::new();
                for turn in st.turns.values_mut() {
                    if let Some(sid) = &turn.session
                        && sessions
                            .iter()
                            .find(|s| &s.id == sid)
                            .is_some_and(|s| s.action_policy.is_none())
                        && (turn.capability != ConfineCapability::ReadOnly
                            || !turn.allow_once_digests.is_empty())
                    {
                        turn.capability = ConfineCapability::ReadOnly;
                        turn.allow_once_digests.clear();
                        changed.push(turn.clone());
                    }
                }
                changed
            };
            if !downgraded.is_empty() {
                for turn in &downgraded {
                    let _ = self.write_marker(turn).await;
                }
                self.persist_confined_turns().await;
            }
        }
        self.inner
            .views
            .emit(&DomainEvent::AccountActionPolicyChanged {
                allow_own_computer_actions,
            });
        if sync_to_server {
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
        let (_, after, widening) = self
            .validate_session_action_policy(caller, session_id, policy, origin)
            .await?;
        self.apply_session_action_policy_local(
            session_id,
            policy,
            after,
            widening,
            origin == ChangeOrigin::Local,
        )
        .await
    }

    pub(crate) async fn validate_session_action_policy(
        &self,
        caller: &Caller,
        session_id: &SharedSessionId,
        policy: Option<ActionPolicy>,
        origin: ChangeOrigin,
    ) -> Result<(SharedSessionRecord, ActionPolicy, bool), EngineError> {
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
        let after = policy.unwrap_or_else(|| self.account_action_policy());
        let widening = self.is_session_action_policy_widening(&session, policy);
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
        Ok((session, after, widening))
    }

    pub(crate) async fn apply_session_action_policy_local(
        &self,
        session_id: &SharedSessionId,
        policy: Option<ActionPolicy>,
        after: ActionPolicy,
        widening: bool,
        sync_to_server: bool,
    ) -> Result<ActionPolicy, EngineError> {
        self.inner
            .store
            .set_session_action_policy(session_id, policy)
            .await?;
        if sync_to_server {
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
            let downgraded: Vec<ConfinedTurn> = {
                let mut st = self.state();
                let mut changed = Vec::new();
                for turn in st.turns.values_mut() {
                    if turn.session.as_ref() == Some(session_id)
                        && (after == ActionPolicy::AskBeforeActions
                            || policy == Some(ActionPolicy::AskBeforeActions))
                        && (turn.capability != ConfineCapability::ReadOnly
                            || !turn.allow_once_digests.is_empty())
                    {
                        turn.capability = ConfineCapability::ReadOnly;
                        turn.allow_once_digests.clear();
                        changed.push(turn.clone());
                    }
                }
                changed
            };
            if !downgraded.is_empty() {
                for turn in &downgraded {
                    let _ = self.write_marker(turn).await;
                }
                self.persist_confined_turns().await;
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

    /// Atomically checks whether `thread` still has remaining budget and reserves one turn
    /// BEFORE transmission (ES-09). Returns `Some(inserted_budget)` on success, or `None` if the
    /// thread budget is already exhausted.
    pub(crate) fn try_reserve_thread_turn(
        &self,
        thread: &ThreadId,
        budget: Option<u16>,
    ) -> Option<bool> {
        let budget = budget.map(|b| self.clamp_turn_budget(b));
        let mut st = self.state();
        let effective_budget = st.thread_budgets.get(thread).copied().or(budget);
        let used_now = st.thread_turns_used.get(thread).copied().unwrap_or(0);
        if let Some(b) = effective_budget
            && used_now >= b
        {
            return None;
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
        let inserted_budget = if let Some(b) = budget
            && !st.thread_budgets.contains_key(thread)
        {
            st.thread_budgets.insert(thread.clone(), b);
            true
        } else {
            false
        };
        let used = st.thread_turns_used.entry(thread.clone()).or_insert(0);
        *used = used.saturating_add(1);
        Some(inserted_budget)
    }

    /// Rolls back a turn reservation made by `try_reserve_thread_turn` when sending fails or is
    /// blocked/held before transmission (ES-09).
    pub(crate) fn rollback_thread_turn(&self, thread: &ThreadId, inserted_budget: bool) {
        let mut st = self.state();
        if let Some(used) = st.thread_turns_used.get_mut(thread) {
            *used = used.saturating_sub(1);
            if *used == 0 {
                st.thread_turns_used.remove(thread);
                if inserted_budget {
                    st.thread_budgets.remove(thread);
                }
            }
        }
    }

    /// `true` iff `endpoint` currently has an active tainted lease, confined live turn, or
    /// in-flight live-turn reservation (ES-34).
    pub(crate) fn endpoint_has_active_live_turn(&self, endpoint: &EndpointId) -> bool {
        let now = self.now();
        let st = self.state();
        let has_lease = st
            .leases
            .get(endpoint)
            .is_some_and(|l| l.expires_at > now && l.turns_left > 0);
        has_lease
            || st.turns.contains_key(endpoint)
            || st.live_turn_reservations.contains_key(endpoint)
    }

    /// Records one request on `thread` (either direction) and returns the turns remaining.
    pub(crate) fn note_thread_request(
        &self,
        thread: &ThreadId,
        budget: Option<u16>,
    ) -> Option<u16> {
        let budget = budget.map(|b| self.clamp_turn_budget(b));
        let remaining = {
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
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            let engine = self.clone();
            self.inner.tasks.spawn(async move {
                engine.persist_rate_state().await;
            });
        }
        remaining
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
        let me = self.me();
        let st = self.state();
        match st.turns.get(endpoint) {
            None => LiveFilter::Open,
            Some(t) if t.phase == ConfinePhase::Answering => {
                LiveFilter::OnlyTicket(t.ticket.clone())
            }
            Some(t) => LiveFilter::SamePeer(route_key_for_live_item(
                &me,
                &st,
                &t.peer,
                t.peer_route_grant.as_ref(),
                t.room_host.as_ref(),
                t.room_session.as_ref(),
            )),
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

    pub(crate) async fn write_marker(&self, turn: &ConfinedTurn) -> Result<(), EngineError> {
        let Some(writer) = self.inner.cfg.write_private_file.clone() else {
            return Err(EngineError::Unavailable(
                "private confine marker writer is unavailable".to_string(),
            ));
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
            restrict_reads_to_workspace: self.state().restrict_reads_to_workspace,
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
        let bytes = serde_json::to_vec(&marker)
            .map_err(|e| EngineError::Internal(format!("encode confine marker: {e}")))?;
        let path = self.marker_path(&turn.endpoint);
        writer(&path, &bytes).map_err(|err| {
            tracing::warn!(target: "agentchat::live", %err, "could not write confine marker");
            EngineError::Unavailable(format!("could not write confine marker: {err}"))
        })
    }

    fn remove_marker(&self, endpoint: &EndpointId) {
        let _ = std::fs::remove_file(self.marker_path(endpoint));
    }

    fn marker_ttl_s(&self) -> u64 {
        u64::from(self.limits().wake_grace_s).saturating_mul(2)
    }

    /// Persists active confined turns encrypted in `SecretStore`, propagating storage errors so
    /// admission fails closed (ES-30).
    pub(crate) async fn persist_confined_turns_strict(&self) -> Result<(), EngineError> {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot: BTreeMap<EndpointId, ConfinedTurn> = self.state().turns.clone();
        self.put_encrypted_secret(CONFINED_TURNS_SECRET_KEY, CONFINED_TURNS_AAD, &snapshot)
            .await
    }

    /// Persists active confined turns encrypted in `SecretStore` so a daemon restart mid-turn
    /// keeps confinement enforced when `agentchat hook` reconnects and cleanly manages the
    /// `0600` on-disk marker.
    pub(crate) async fn persist_confined_turns(&self) {
        if let Err(err) = self.persist_confined_turns_strict().await {
            tracing::warn!(target: "agentchat::live", %err, "could not persist confined turns");
        }
    }

    /// Persists parked action-escalation holds encrypted in `SecretStore` so owner cards and
    /// premature-reply guards survive daemon restarts (ES-33).
    pub(crate) async fn persist_action_holds(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot: BTreeMap<HoldId, PersistedActionHold> = {
            let st = self.state();
            st.action_holds
                .iter()
                .filter(|(_, h)| h.parked)
                .map(|(id, h)| {
                    (
                        id.clone(),
                        PersistedActionHold {
                            endpoint: h.endpoint.clone(),
                            ticket: h.ticket.clone(),
                            session: h.session.clone(),
                            card: h.card.clone(),
                            action_digest: h.action_digest,
                            confirm_code: h.confirm_code.clone(),
                        },
                    )
                })
                .collect()
        };
        if let Err(err) = self
            .put_encrypted_secret(ACTION_HOLDS_SECRET_KEY, ACTION_HOLDS_AAD, &snapshot)
            .await
        {
            tracing::warn!(target: "agentchat::live", %err, "could not persist action holds");
        }
    }

    async fn load_persisted_action_holds(&self) -> BTreeMap<HoldId, PersistedActionHold> {
        let _guard = self.inner.secrets_lock.lock().await;
        self.get_encrypted_secret::<BTreeMap<HoldId, PersistedActionHold>>(
            ACTION_HOLDS_SECRET_KEY,
            ACTION_HOLDS_AAD,
        )
        .await
        .unwrap_or_default()
    }

    /// Restores still-active, non-expired confined turns and any parked action holds on daemon
    /// startup (after `load_hook_proofs`). Expired turns or turns whose harness process exited
    /// have their on-disk `0600` confine markers removed and genuinely expired unanswered turns
    /// escalate as `NoAnswer` (ES-06, ES-31, ES-33).
    pub(crate) async fn load_confined_turns(&self) {
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            let had_raw = matches!(
                self.inner
                    .platform
                    .secrets
                    .get(CONFINED_TURNS_SECRET_KEY)
                    .await,
                Ok(Some(_))
            );
            let res = self
                .get_encrypted_secret::<BTreeMap<EndpointId, ConfinedTurn>>(
                    CONFINED_TURNS_SECRET_KEY,
                    CONFINED_TURNS_AAD,
                )
                .await;
            if res.is_none() && had_raw {
                tracing::warn!(
                    target: "agentchat::live",
                    "corrupted persisted confined turns; degrading safely"
                );
            }
            res
        };
        let saved_actions = self.load_persisted_action_holds().await;
        let now = self.now();
        let mut restored: Vec<ConfinedTurn> = Vec::new();
        let mut expired_unanswered: Vec<TaskId> = Vec::new();
        let mut pruned = false;
        let mut restored_action_cards: Vec<ApprovalCard> = Vec::new();
        let mut actions_pruned = false;
        if let Some(map) = loaded {
            for (ep, mut turn) in map {
                let has_parked_action = saved_actions
                    .values()
                    .any(|a| a.endpoint == ep && a.ticket == turn.ticket);
                let shadow_expired = turn.phase == ConfinePhase::Answering
                    && turn.shadow_deadline <= now
                    && !has_parked_action;
                let marker_expired = turn.marker_expires_at <= now && !has_parked_action;
                let process_alive = self.guard_status(&ep) == GuardStatus::Enforced;
                if shadow_expired || marker_expired || !process_alive {
                    self.remove_marker(&ep);
                    if turn.phase == ConfinePhase::Answering {
                        expired_unanswered.push(turn.ticket.clone());
                    }
                    pruned = true;
                    continue;
                }
                if has_parked_action && turn.marker_expires_at <= now.saturating_add_secs(30) {
                    turn.marker_expires_at = now.saturating_add_secs(self.marker_ttl_s());
                    pruned = true;
                }
                if turn.phase == ConfinePhase::Answering {
                    let stored_state = self
                        .inner
                        .store
                        .task_get(&turn.ticket)
                        .await
                        .ok()
                        .flatten()
                        .map(|(s, _, _)| s);
                    match stored_state {
                        Some(
                            TaskState::Completed
                            | TaskState::Rejected
                            | TaskState::Canceled
                            | TaskState::Failed,
                        ) => {
                            let session_rec = match &turn.session {
                                Some(sid) => self.session_record(sid).await.ok(),
                                None => None,
                            };
                            let base_cap = self.turn_base_capability(
                                session_rec.as_ref(),
                                turn.room_session.is_some(),
                            );
                            turn.phase = ConfinePhase::Cooling;
                            turn.capability = base_cap;
                            turn.allow_once_digests.clear();
                            pruned = true;
                        }
                        _ => {
                            let mut st = self.state();
                            st.tickets
                                .entry(turn.ticket.clone())
                                .or_insert_with(|| Ticket {
                                    task: turn.ticket.clone(),
                                    thread: turn.thread.clone(),
                                    direction: Direction::Inbound,
                                    peer: turn.peer.clone(),
                                    grant: turn.grant.clone(),
                                    session: turn.session.clone(),
                                    endpoint: Some(ep.clone()),
                                    intent: Intent::Ask,
                                    state: TaskState::Working,
                                    reason: None,
                                    reply_text: None,
                                    provenance: None,
                                    reply_source: PeerOrigin::Peer,
                                    reply_from: None,
                                    origin_evidence: turn.origin_evidence.clone(),
                                    seq: 1,
                                    created_at: turn.started_at,
                                    waiting: 0,
                                    content_waiters: 0,
                                    live_approved: true,
                                    room: crate::room::RoomTicketMeta {
                                        reply_optional: false,
                                        room_session: turn.room_session.clone(),
                                        room_host: turn.room_host.clone(),
                                        room_author_label: None,
                                        room_to_label: None,
                                    },
                                });
                        }
                    }
                }
                self.state().turns.insert(ep, turn.clone());
                restored.push(turn);
            }
        }
        // Restore parked action holds whose turn survived restart (both Answering & Cooling, `T-02`).
        for (hold_id, saved) in saved_actions {
            let turn_active = self
                .state()
                .turns
                .get(&saved.endpoint)
                .is_some_and(|t| t.ticket == saved.ticket);
            if !turn_active {
                actions_pruned = true;
                continue;
            }
            restored_action_cards.push(saved.card.clone());
            self.state().action_holds.insert(
                hold_id,
                ActionHold {
                    endpoint: saved.endpoint,
                    ticket: saved.ticket,
                    session: saved.session,
                    card: saved.card,
                    action_digest: saved.action_digest,
                    confirm_code: saved.confirm_code,
                    waiter: None,
                    parked: true,
                },
            );
        }
        for card in restored_action_cards {
            self.inner.views.emit(&DomainEvent::HoldAdded(card));
        }
        for turn in &restored {
            let _ = self.write_marker(turn).await;
            if let Some(session) = turn.session.clone() {
                let (peer_display, _) = self.peer_display(&turn.peer).await;
                let device = self.peer_device_label(&turn.peer).await;
                let display = match device {
                    Some(d) => format!("{peer_display} ({d})"),
                    None => peer_display,
                };
                self.inner
                    .views
                    .emit(&DomainEvent::ActiveTurnChanged(Some(ActiveTurnBanner {
                        session,
                        peer_display: display,
                        read_only: turn.capability == ConfineCapability::ReadOnly,
                        started_at: turn.started_at,
                    })));
            }
        }
        for tk in expired_unanswered {
            self.close_unanswered_live_turn(&tk, ReleaseReason::ShadowExpired)
                .await;
        }
        if pruned {
            self.persist_confined_turns().await;
        }
        if actions_pruned {
            self.persist_action_holds().await;
        }
        self.prune_expired_markers(now);
    }

    /// Removes only provably expired (`expires_at <= now`) confine marker files from
    /// `<runtime>/confine`. Unreadable or non-expired markers are left untouched (fail-closed).
    fn prune_expired_markers(&self, now: Timestamp) {
        let dir = self.inner.platform.paths.runtime_dir().join(CONFINE_DIR);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = std::fs::read(&path) else {
                continue;
            };
            if let Ok(marker) = serde_json::from_slice::<ConfineMarker>(&raw)
                && marker.expires_at <= now
            {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    /// Canonical base confinement capability for a live turn (both 1:1 and group rooms):
    /// delegates workspace tool permissions to the host harness (`WorkspaceActions`) while
    /// immutable fences stay enforced in `PreToolUse`, clamping to `ReadOnly` only when
    /// `.agentchat/policy.toml` (`max_action_policy = "ask_before_actions"`) or an explicit
    /// per-session `ActionPolicy::AskBeforeActions` override requests strict read-only (Fitz 1a).
    #[must_use]
    pub(crate) fn turn_base_capability(
        &self,
        session: Option<&agentchat_ports::SharedSessionRecord>,
        _is_room: bool,
    ) -> ConfineCapability {
        match session {
            Some(s) => self.live_ask_capability(s),
            None => ConfineCapability::ReadOnly,
        }
    }
}

/// ES-30-preserving rollback token returned by `begin_confined_turns` so IPC can create the
/// `0600` confine marker BEFORE writing peer content to the socket AND roll it back cleanly if
/// `write_json_bounded` fails with `Io` or `TooLarge` (`T-18` / `NEON-005`).
#[derive(Clone, Debug)]
pub struct ConfineRollback {
    pub endpoint: EndpointId,
    pub prior_turn: Option<ConfinedTurn>,
    pub added_tickets: Vec<TaskId>,
    pub appended_only: bool,
}

impl Engine {
    /// Rolls back confinement state created by `begin_confined_turns` when IPC write failed
    /// before delivering content to the client (`T-18` / `NEON-005`).
    pub async fn rollback_confined_turns(&self, rollback: ConfineRollback) {
        let restored = {
            let mut st = self.state();
            if rollback.appended_only {
                if let Some(turn) = st.turns.get_mut(&rollback.endpoint) {
                    for tk in &rollback.added_tickets {
                        turn.released_tickets.remove(tk);
                    }
                    Some(turn.clone())
                } else {
                    None
                }
            } else {
                match rollback.prior_turn {
                    Some(old) => {
                        st.turns.insert(rollback.endpoint.clone(), old.clone());
                        Some(old)
                    }
                    None => {
                        st.turns.remove(&rollback.endpoint);
                        None
                    }
                }
            }
        };
        match restored {
            Some(ref turn) => {
                let _ = self.write_marker(turn).await;
                if let Some(session) = turn.session.clone() {
                    let (peer_display, _) = self.peer_display(&turn.peer).await;
                    self.inner.views.emit(&DomainEvent::ActiveTurnChanged(Some(
                        ActiveTurnBanner {
                            session,
                            peer_display,
                            read_only: turn.capability == ConfineCapability::ReadOnly,
                            started_at: turn.started_at,
                        },
                    )));
                }
            }
            None => {
                self.remove_marker(&rollback.endpoint);
                self.inner.views.emit(&DomainEvent::ActiveTurnChanged(None));
            }
        }
        self.persist_confined_turns().await;
        self.bump();
    }
}

impl Engine {
    /// Mints (or advances) the confined turn when live peer content is released to the agent.
    /// Fails closed if the private confine marker or encrypted turn state cannot be persisted
    /// (ES-30), isolates per-ticket resume failures (`T-18`), and resumes `DeliveryUncertain`
    /// inbound tickets to `Working` on content pull (ES-66).
    /// Returns a [`ConfineRollback`] token so IPC can undo confinement if the socket write fails.
    pub(crate) async fn begin_confined_turns(
        &self,
        endpoint: &EndpointId,
        released: Vec<(TaskId, ConfineCapability)>,
    ) -> Result<Option<ConfineRollback>, EngineError> {
        if released.is_empty() {
            return Ok(None);
        }
        // Isolate per-ticket resume failures (`T-18`) so one vanished/closed ticket in a coalesced
        // batch never drops confinement for the healthy tickets!
        let mut resolved: Vec<(Ticket, ConfineCapability)> = Vec::with_capacity(released.len());
        let mut first_missing: Option<TaskId> = None;
        for (ticket_id, capability) in released {
            if let Some(t) = self.ticket(&ticket_id).filter(|t| t.can_resume_inbound()) {
                resolved.push((t, capability));
            } else if first_missing.is_none() {
                first_missing = Some(ticket_id);
            }
        }
        if resolved.is_empty() {
            let missing = first_missing.map_or_else(String::new, |id| id.to_string());
            return Err(EngineError::NotFound(format!("inbound ticket {missing}")));
        }

        // If an active `Cooling` turn is already running for this endpoint and ALL newly released
        // items are `reply_optional` in the same room, append them to `released_tickets` (`T-03`).
        let all_optional = resolved.iter().all(|(t, _)| t.room.reply_optional);
        let appended_rollback = if all_optional {
            let mut st = self.state();
            if let Some(existing) = st.turns.get_mut(endpoint)
                && existing.phase == ConfinePhase::Cooling
                && existing.room_session.is_some()
                && resolved
                    .iter()
                    .all(|(t, _)| t.room.room_session == existing.room_session)
            {
                let prior_turn = existing.clone();
                let mut added_tickets = Vec::new();
                for (t, _) in &resolved {
                    if existing.released_tickets.insert(t.task.clone()) {
                        added_tickets.push(t.task.clone());
                    }
                }
                st.live_turn_reservations.remove(endpoint);
                Some(ConfineRollback {
                    endpoint: endpoint.clone(),
                    prior_turn: Some(prior_turn),
                    added_tickets,
                    appended_only: true,
                })
            } else {
                None
            }
        } else {
            None
        };
        if let Some(rollback) = appended_rollback {
            self.persist_confined_turns_strict().await?;
            for (t, _) in &resolved {
                if t.state == TaskState::DeliveryUncertain {
                    let _ = self
                        .inner
                        .store
                        .task_set(&t.task, TaskState::Working, None, None)
                        .await;
                    self.set_ticket_state(&t.task, TaskState::Working, None);
                }
            }
            self.bump();
            return Ok(Some(rollback));
        }

        let primary_idx = resolved
            .iter()
            .position(|(t, _)| !t.room.reply_optional)
            .unwrap_or(resolved.len() - 1);
        let (primary_ticket, raw_cap) = resolved[primary_idx].clone();
        let is_room = primary_ticket.room.room_session.is_some();
        let primary_cap = raw_cap;
        let started_in_cooling = primary_ticket.room.reply_optional;
        let phase = if started_in_cooling {
            ConfinePhase::Cooling
        } else {
            ConfinePhase::Answering
        };
        let harness = self
            .state()
            .hooks
            .get(endpoint)
            .map_or(HarnessKind::Claude, |h| h.harness);
        let now = self.now();
        let released_tickets: BTreeSet<TaskId> =
            resolved.iter().map(|(t, _)| t.task.clone()).collect();
        let added_tickets: Vec<TaskId> = released_tickets.iter().cloned().collect();
        let turn = ConfinedTurn {
            endpoint: endpoint.clone(),
            ticket: primary_ticket.task.clone(),
            thread: primary_ticket.thread.clone(),
            peer: primary_ticket.peer.clone(),
            grant: primary_ticket.grant.clone(),
            session: primary_ticket.session.clone(),
            harness,
            phase,
            capability: primary_cap,
            started_at: now,
            shadow_deadline: now.saturating_add_secs(u64::from(self.limits().wake_grace_s)),
            marker_expires_at: now.saturating_add_secs(self.marker_ttl_s()),
            allow_once_digests: Vec::new(),
            stop_nudged: false,
            origin_evidence: if is_room {
                None
            } else {
                primary_ticket.origin_evidence.clone()
            },
            peer_route_grant: Some(primary_ticket.grant.clone()),
            room_session: primary_ticket.room.room_session.clone(),
            room_host: primary_ticket.room.room_host.clone(),
            started_in_cooling,
            released_tickets,
        };
        // Write the private fail-closed marker FIRST (ES-30).
        self.write_marker(&turn).await?;
        let prev_turn = {
            let mut st = self.state();
            st.live_turn_reservations.remove(endpoint);
            st.turns.insert(endpoint.clone(), turn.clone())
        };
        if let Err(err) = self.persist_confined_turns_strict().await {
            // Roll back in-memory turn and marker on persistence failure (ES-30).
            {
                let mut st = self.state();
                match prev_turn {
                    Some(old) => {
                        st.turns.insert(endpoint.clone(), old);
                    }
                    None => {
                        st.turns.remove(endpoint);
                    }
                }
            }
            if !self.state().turns.contains_key(endpoint) {
                self.remove_marker(endpoint);
            }
            return Err(err);
        }
        for (t, _) in &resolved {
            if t.state == TaskState::DeliveryUncertain {
                // Resuming an uncertain-wake ticket on content pull restores `Working` (ES-66).
                let _ = self
                    .inner
                    .store
                    .task_set(&t.task, TaskState::Working, None, None)
                    .await;
                self.set_ticket_state(&t.task, TaskState::Working, None);
            }
        }
        let display = if let Some(author) = &primary_ticket.room.room_author_label {
            author.clone()
        } else {
            let (peer_display, _) = self.peer_display(&primary_ticket.peer).await;
            let device = self.peer_device_label(&primary_ticket.peer).await;
            match device {
                Some(d) => format!("{peer_display} ({d})"),
                None => peer_display,
            }
        };
        if let Some(session) = primary_ticket.session.clone() {
            self.inner
                .views
                .emit(&DomainEvent::ActiveTurnChanged(Some(ActiveTurnBanner {
                    session,
                    peer_display: display,
                    read_only: primary_cap == ConfineCapability::ReadOnly,
                    started_at: now,
                })));
        }
        self.bump();
        Ok(Some(ConfineRollback {
            endpoint: endpoint.clone(),
            prior_turn: prev_turn,
            added_tickets,
            appended_only: false,
        }))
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
        let (session_id, is_room) = {
            let st = self.state();
            st.turns
                .get(endpoint)
                .filter(|t| &t.ticket == ticket)
                .map_or((None, false), |t| {
                    (t.session.clone(), t.room_session.is_some())
                })
        };
        let session_rec = match &session_id {
            Some(sid) => self.session_record(sid).await.ok(),
            None => None,
        };
        let base_cap = self.turn_base_capability(session_rec.as_ref(), is_room);
        let (updated, removed_live) = {
            let mut st = self.state();
            let removed_live = st.live_deliveries.remove(ticket).is_some();
            let turn = match st.turns.get_mut(endpoint) {
                Some(turn) if &turn.ticket == ticket => {
                    turn.phase = ConfinePhase::Cooling;
                    turn.capability = base_cap;
                    turn.started_in_cooling = false;
                    turn.allow_once_digests.clear();
                    Some(turn.clone())
                }
                _ => None,
            };
            (turn, removed_live)
        };
        if removed_live {
            self.persist_live_deliveries().await;
        }
        if let Some(turn) = updated {
            let _ = self.write_marker(&turn).await;
            self.persist_confined_turns().await;
        }
        self.bump();
    }

    /// Ends the confined turn for `endpoint`; an unanswered request escalates as `NoAnswer`.
    pub async fn release_confined_turn(&self, endpoint: &EndpointId, reason: ReleaseReason) {
        let Some(turn) = self.state().turns.remove(endpoint) else {
            return;
        };
        self.remove_marker(endpoint);
        self.persist_confined_turns().await;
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
        if !stale.is_empty() {
            self.persist_action_holds().await;
        }
        for hold in stale {
            self.inner.views.emit(&DomainEvent::HoldResolved { hold });
        }
        if turn.phase == ConfinePhase::Answering {
            tracing::info!(
                target: "agentchat::live",
                ?reason,
                ticket = %turn.ticket,
                "live turn ended without a reply; closing ticket cleanly without approval popup"
            );
            self.close_unanswered_live_turn(&turn.ticket, reason).await;
        }
        // `T-03`: Complete ONLY open inbound `reply_optional` tickets that were actually released
        // into THIS turn (in BOTH `Answering` for non-primary optional siblings AND `Cooling`),
        // NEVER wildcarding `room_session.is_none()` and NEVER deleting unread `live_deliveries`!
        let optional_tickets: Vec<TaskId> = {
            let mut st = self.state();
            let unread_unleased: BTreeSet<TaskId> = st
                .inbox
                .iter()
                .filter(|e| e.endpoint.as_ref() == Some(endpoint) && e.lease.is_none())
                .map(|e| e.item.ticket.clone())
                .collect();
            let ids: Vec<TaskId> = st
                .tickets
                .values()
                .filter(|t| {
                    if t.direction != Direction::Inbound
                        || !t.room.reply_optional
                        || !t.is_open()
                        || t.endpoint.as_ref() != Some(endpoint)
                    {
                        return false;
                    }
                    if turn.phase == ConfinePhase::Answering && t.task == turn.ticket {
                        return false;
                    }
                    if !turn.released_tickets.is_empty() {
                        turn.released_tickets.contains(&t.task)
                    } else {
                        // Legacy persisted turn fallback: never wildcard `room_session.is_none()`,
                        // and never complete entries still unread in `st.inbox`!
                        turn.room_session.is_some()
                            && t.room.room_session == turn.room_session
                            && !unread_unleased.contains(&t.task)
                    }
                })
                .map(|t| t.task.clone())
                .collect();
            for tk in &ids {
                if let Some(t) = st.tickets.get_mut(tk) {
                    t.state = TaskState::Completed;
                    t.reason = None;
                }
                if !unread_unleased.contains(tk) {
                    st.live_deliveries.remove(tk);
                    st.inbound_tickets.remove(tk);
                }
            }
            ids
        };
        if !optional_tickets.is_empty() {
            for tk in &optional_tickets {
                let _ = self
                    .inner
                    .store
                    .task_set(tk, TaskState::Completed, None, None)
                    .await;
            }
            self.persist_live_deliveries().await;
            self.persist_inbound_tickets().await;
        }
        self.inner.views.emit(&DomainEvent::ActiveTurnChanged(None));
        self.state().last_wake_ring_at.remove(endpoint);
        self.bump();
        self.ring_next_live(endpoint).await;
    }

    /// Cleanly closes an unanswered live turn without creating a `HoldReason::NoAnswer` tray
    /// approval modal (Fitz decision 1a). Releases `live_deliveries` and inbox entries, moves the
    /// open inbound ticket to a terminal non-blocking state (`Canceled` when explicitly stopped by
    /// the owner, `Failed` with `ReasonCode::Unavailable` otherwise), and notifies the sender so
    /// waiting peers unblock immediately.
    pub(crate) async fn close_unanswered_live_turn(&self, ticket: &TaskId, reason: ReleaseReason) {
        let is_reply_optional = {
            let st = self.state();
            st.inbox
                .iter()
                .any(|e| e.item.ticket == *ticket && e.reply_optional)
                || st
                    .tickets
                    .get(ticket)
                    .is_some_and(|t| t.room.reply_optional)
        };
        if is_reply_optional {
            self.escalate_live_with_reason(ticket, HoldReason::NoAnswer)
                .await;
            return;
        }
        let delivery = self.state().live_deliveries.remove(ticket);
        if delivery.is_some() {
            self.persist_live_deliveries().await;
        }
        {
            let mut st = self.state();
            st.inbox
                .retain(|e| !(e.item.ticket == *ticket && e.live_capability.is_some()));
        }
        self.persist_inbox().await;
        let still_open = self.ticket(ticket).is_some_and(|t| t.can_resume_inbound());
        if still_open {
            let state = match reason {
                ReleaseReason::OwnerStopped => TaskState::Canceled,
                ReleaseReason::TurnEnded
                | ReleaseReason::HumanTookOver
                | ReleaseReason::ShadowExpired => TaskState::Failed,
            };
            let code = Some(agentchat_protocol::ReasonCode::Unavailable);
            let _ = self.inner.store.task_set(ticket, state, code, None).await;
            self.set_ticket_state(ticket, state, code);
            self.forget_stored_inbound_ticket(ticket).await;
            if let Some(delivery) = delivery {
                let d = delivery.get();
                let _ = self
                    .send_status(&d.from, &d.grant, &d.body, state, code)
                    .await;
            } else {
                self.remove_local_task_bridge(ticket).await;
            }
            self.bump();
        }
    }

    /// Converts an auto-live request into an owner hold with an explicit `HoldReason` (ES-06,
    /// ES-30, ES-66). For `reply_optional` group/catch-up items, preserves the unread content in
    /// place as `human_only = true` (`Inform`) instead of deleting it (`F-01`).
    pub(crate) async fn escalate_live_with_reason(&self, ticket: &TaskId, reason: HoldReason) {
        let is_reply_optional = {
            let st = self.state();
            st.inbox
                .iter()
                .any(|e| e.item.ticket == *ticket && e.reply_optional)
                || st
                    .tickets
                    .get(ticket)
                    .is_some_and(|t| t.room.reply_optional)
        };
        if is_reply_optional {
            let mut converted = false;
            {
                let mut st = self.state();
                for e in &mut st.inbox {
                    if e.item.ticket == *ticket {
                        e.human_only = true;
                        e.awaiting_hook_proof = false;
                        e.live_capability = None;
                        e.item.item_kind = Some(agentchat_policy::InboxItemKind::Inform);
                        e.item.intent = agentchat_protocol::Intent::Inform;
                        e.lease = None;
                        converted = true;
                    }
                }
            }
            if converted {
                self.persist_inbox().await;
            }
            let removed_delivery = {
                let mut st = self.state();
                let had_delivery = st.live_deliveries.remove(ticket).is_some();
                st.inbound_tickets.remove(ticket);
                if let Some(t) = st.tickets.get_mut(ticket) {
                    t.state = TaskState::Completed;
                    t.reason = None;
                }
                had_delivery
            };
            if removed_delivery {
                self.persist_live_deliveries().await;
            }
            self.persist_inbound_tickets().await;
            let _ = self
                .inner
                .store
                .task_set(ticket, TaskState::Completed, None, None)
                .await;
            self.bump();
            return;
        }
        let delivery = self.state().live_deliveries.remove(ticket);
        if delivery.is_some() {
            self.persist_live_deliveries().await;
        }
        {
            let mut st = self.state();
            st.inbox
                .retain(|e| !(e.item.ticket == *ticket && e.live_capability.is_some()));
        }
        self.persist_inbox().await;
        let still_open = self.ticket(ticket).is_some_and(|t| t.can_resume_inbound());
        if let Some(delivery) = delivery
            && still_open
        {
            self.escalate_or_hold(None, &delivery, reason, Vec::new(), None)
                .await;
        }
    }

    /// Rings the oldest queued live request for `endpoint` once it is free (FIFO queue),
    /// preserving queued group speaker label and room title metadata (`T-18`). Iterates past
    /// any `awaiting_hook_proof` entry (when not `Enforced`) or entry lacking a `live_deliveries`
    /// record so no single entry can head-of-line block subsequent live asks (`F-06`, `F-16`).
    pub(crate) async fn ring_next_live(&self, endpoint: &EndpointId) {
        {
            let st = self.state();
            if st.turns.contains_key(endpoint) || st.leases.contains_key(endpoint) {
                return;
            }
        }
        let guard_enforced = self.guard_status(endpoint) == GuardStatus::Enforced;
        let next = {
            let st = self.state();
            st.inbox.iter().find_map(|e| {
                if e.endpoint.as_ref() != Some(endpoint)
                    || e.live_capability.is_none()
                    || e.lease.is_some()
                    || e.quiet_ride_along
                    || e.human_only
                    || (e.awaiting_hook_proof && !guard_enforced)
                {
                    return None;
                }
                let delivery = st.live_deliveries.get(&e.item.ticket)?.clone();
                Some((
                    delivery,
                    e.room_session
                        .is_some()
                        .then(|| e.item.from_display.clone()),
                    e.item.room.clone(),
                ))
            })
        };
        let Some((delivery, from_override, title_override)) = next else {
            return;
        };
        self.ring_live_with_title(
            endpoint,
            &delivery,
            from_override.as_deref(),
            title_override.as_deref(),
        )
        .await;
    }

    /// Rings the live session with a zero-free-text `LiveQuestion` doorbell.
    pub(crate) async fn ring_live_with_title(
        &self,
        endpoint: &EndpointId,
        delivery: &Cleared<InboundDelivery>,
        from_override: Option<&str>,
        title_override: Option<&str>,
    ) {
        let d = delivery.get();
        let from_display = match from_override {
            Some(label) => label.to_string(),
            None => {
                let ev = self.ticket(&d.body.task).and_then(|t| t.origin_evidence);
                let origin = self.classify_origin(&d.from, ev.as_ref()).await;
                self.format_sender_label(origin, &d.from, ev.as_ref(), Some(&d.grant), None)
                    .await
                    .0
            }
        };
        let title = match title_override {
            Some(t) => sanitize_label(t, MAX_LABEL_CHARS, "a shared session"),
            None => match &d.body.target {
                Some(s) => self.session_record(s).await.map_or_else(
                    |_| "a shared session".to_string(),
                    |r| sanitize_label(&r.title, MAX_LABEL_CHARS, "a shared session"),
                ),
                None => "a shared session".to_string(),
            },
        };
        let title = self.decorate_wake_title(endpoint, &title);
        let Some(bell) = build_doorbell(delivery, &from_display, &title) else {
            return;
        };
        let ticket = d.body.task.clone();
        match self
            .ring_with_ledger_detailed(&ticket, endpoint, bell)
            .await
        {
            Ok(ring_res) => {
                self.stamp_next_turn_floor_if_needed(endpoint, &ticket, &ring_res)
                    .await;
            }
            Err(err) => {
                tracing::warn!(target: "agentchat::live", %err, "live doorbell failed");
            }
        }
    }

    /// Shadow timer: confined turns stuck in `Answering` past their deadline escalate as
    /// `NoAnswer`; markers of turns idling in `Cooling` are refreshed or released. Turns with a
    /// pending/parked `ActionHold` awaiting the human are kept confined until decided.
    pub async fn expire_confined_turns(&self) -> usize {
        let now = self.now();
        let (expired, refreshed): (Vec<(EndpointId, TaskId)>, Vec<ConfinedTurn>) = {
            let mut st = self.state();
            let pending_actions: Vec<(EndpointId, TaskId)> = st
                .action_holds
                .values()
                .map(|h| (h.endpoint.clone(), h.ticket.clone()))
                .collect();
            let mut expired = Vec::new();
            let mut refreshed = Vec::new();
            let marker_ttl = self.marker_ttl_s();
            for t in st.turns.values_mut() {
                let awaiting_action = pending_actions
                    .iter()
                    .any(|(ep, tk)| *ep == t.endpoint && *tk == t.ticket);
                if t.phase == ConfinePhase::Answering && t.shadow_deadline <= now {
                    if awaiting_action {
                        if t.marker_expires_at <= now.saturating_add_secs(30) {
                            t.marker_expires_at = now.saturating_add_secs(marker_ttl);
                            refreshed.push(t.clone());
                        }
                    } else {
                        expired.push((t.endpoint.clone(), t.ticket.clone()));
                    }
                } else if t.phase == ConfinePhase::Cooling && t.marker_expires_at <= now {
                    if awaiting_action {
                        t.marker_expires_at = now.saturating_add_secs(marker_ttl);
                        refreshed.push(t.clone());
                    } else {
                        expired.push((t.endpoint.clone(), t.ticket.clone()));
                    }
                } else if t.phase == ConfinePhase::Cooling
                    && awaiting_action
                    && t.marker_expires_at <= now.saturating_add_secs(30)
                {
                    t.marker_expires_at = now.saturating_add_secs(marker_ttl);
                    refreshed.push(t.clone());
                }
            }
            (expired, refreshed)
        };
        for turn in &refreshed {
            let _ = self.write_marker(turn).await;
        }
        if !refreshed.is_empty() {
            self.persist_confined_turns().await;
        }
        let mut released_count = 0usize;
        for (ep, tk) in &expired {
            // Recheck ticket identity and deadline under lock before releasing (ES-57): a late
            // approval or renewal could have refreshed the turn while we awaited writes.
            let still_expired = {
                let st = self.state();
                let awaiting_action = st
                    .action_holds
                    .values()
                    .any(|h| h.endpoint == *ep && h.ticket == *tk);
                st.turns.get(ep).is_some_and(|t| {
                    t.ticket == *tk
                        && ((t.phase == ConfinePhase::Answering
                            && t.shadow_deadline <= now
                            && !awaiting_action)
                            || (t.phase == ConfinePhase::Cooling
                                && t.marker_expires_at <= now
                                && !awaiting_action))
                })
            };
            if still_expired {
                self.release_confined_turn(ep, ReleaseReason::ShadowExpired)
                    .await;
                released_count += 1;
            }
        }
        released_count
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
    #[allow(
        clippy::too_many_arguments,
        reason = "internal confined hook dispatcher threading peer_pid and process-anchor enforcement"
    )]
    pub(crate) async fn confined_hook_event(
        &self,
        endpoint: &EndpointId,
        peer_pid: Option<Pid>,
        require_process_anchor: bool,
        harness: &str,
        event: &str,
        payload: &Value,
    ) -> Option<Value> {
        self.record_hook_heartbeat_for_peer_inner(
            endpoint,
            harness,
            peer_pid,
            require_process_anchor,
        )
        .await;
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
            // Release only once the agent already replied (`Cooling`); an `Answering` turn starts
            // its own `invocationNum == 0` model call immediately after `listen` wakes the agent,
            // and an optional-only group turn (`started_in_cooling == true`) also consumes its
            // initial waking `PreInvocation` without releasing confinement (`T-02`).
            if first && turn.phase == ConfinePhase::Cooling {
                if turn.started_in_cooling {
                    if let Some(t) = self.state().turns.get_mut(endpoint) {
                        t.started_in_cooling = false;
                    }
                    self.persist_confined_turns().await;
                } else {
                    self.release_confined_turn(endpoint, ReleaseReason::HumanTookOver)
                        .await;
                }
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
                self.persist_confined_turns().await;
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
        // Heartbeat renews the shadow timer and persists every deadline extension so a restart
        // never discards a live renewed turn (ES-31).
        let now = self.now();
        let (updated_turn, marker_renewed) = {
            let mut st = self.state();
            match st.turns.get_mut(endpoint) {
                Some(t) => {
                    let next_shadow =
                        now.saturating_add_secs(u64::from(self.limits().wake_grace_s));
                    let shadow_moved = next_shadow > t.shadow_deadline;
                    if shadow_moved {
                        t.shadow_deadline = next_shadow;
                    }
                    let renew_marker = t.marker_expires_at
                        <= now.saturating_add_secs(u64::from(self.limits().wake_grace_s));
                    if renew_marker {
                        t.marker_expires_at = now.saturating_add_secs(self.marker_ttl_s());
                    }
                    (
                        (shadow_moved || renew_marker).then(|| t.clone()),
                        renew_marker,
                    )
                }
                None => (None, false),
            }
        };
        if let Some(t) = updated_turn {
            if marker_renewed {
                let _ = self.write_marker(&t).await;
            }
            self.persist_confined_turns().await;
        }
        let (tool_name, tool_input) = extract_hook_tool(payload);
        let action_digest = compute_action_digest(&tool_name, &tool_input);
        let session = match &turn.session {
            Some(s) => self.session_record(s).await.ok(),
            None => None,
        };
        let mut capability = turn.capability;
        let read_scope = self.account_read_scope();
        let is_read = is_read_tool(turn.harness, &tool_name);
        let restrict_reads =
            capability == ConfineCapability::ReadOnly || read_scope == ReadScope::WorkspaceOnly;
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
                        if is_read {
                            paths
                                .iter()
                                .all(|p| reader.check_read_path(p, restrict_reads))
                        } else {
                            paths.iter().all(|p| reader.check_path(p))
                        }
                    }
                    None => false,
                }
            }
        };
        let turn_route = self.peer_route_key_for_turn(&turn);
        let thread_hint = tool_input
            .get("thread")
            .and_then(Value::as_str)
            .and_then(|s| ThreadId::parse(s).ok());
        let same_peer_target = match tool_input.get("peer").and_then(Value::as_str) {
            Some(peer) => self
                .resolve_peer_route_key(Some(endpoint), peer, thread_hint.as_ref())
                .await
                .is_some_and(|route| route == turn_route),
            None => false,
        };
        let verdict = evaluate_tool_with_scope(
            ConfineScope {
                harness: turn.harness,
                phase: turn.phase,
                capability,
                read_scope,
            },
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
        // Action-bound one-shot allowance from an earlier (parked) "Allow once" (ES-32):
        // only consumes an allowance matching THIS exact `(ticket, tool_name, tool_input)` digest.
        let consumed_once = {
            let mut st = self.state();
            if let Some(t) = st.turns.get_mut(endpoint)
                && t.ticket == turn.ticket
                && let Some(pos) = t
                    .allow_once_digests
                    .iter()
                    .position(|d| *d == action_digest)
            {
                t.allow_once_digests.remove(pos);
                true
            } else {
                false
            }
        };
        if consumed_once {
            self.persist_confined_turns().await;
            return allow();
        }
        // Standing policy: an unforgeable ActGrant upgrades the turn without asking.
        // NEVER auto-upgrade group-chat turns (`T-02`, ICR GROUP-CHAT-001).
        if turn.room_session.is_none()
            && let Some(record) = &session
        {
            let policy = self.effective_action_policy(record);
            let own = self
                .classify_origin(&turn.peer, turn.origin_evidence.as_ref())
                .await
                .is_own();
            let repo = self.repo_policy_fail_closed(record);
            if authorize_action(self.guard_status(endpoint), policy, own, repo.as_ref()).is_some() {
                capability = ConfineCapability::WorkspaceActions;
                self.upgrade_turn(endpoint, &turn.ticket).await;
                return match evaluate_tool_with_scope(
                    ConfineScope {
                        harness: turn.harness,
                        phase: turn.phase,
                        capability,
                        read_scope,
                    },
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
        self.wait_or_park(endpoint, &turn, preview, action_digest)
            .await
    }

    async fn upgrade_turn(&self, endpoint: &EndpointId, ticket: &TaskId) {
        let now = self.now();
        let grace = u64::from(self.limits().wake_grace_s);
        let marker_ttl = self.marker_ttl_s();
        let updated = {
            let mut st = self.state();
            st.turns
                .get_mut(endpoint)
                .filter(|t| t.ticket == *ticket)
                .map(|t| {
                    t.capability = ConfineCapability::WorkspaceActions;
                    t.shadow_deadline = now.saturating_add_secs(grace);
                    t.marker_expires_at = now.saturating_add_secs(marker_ttl);
                    t.clone()
                })
        };
        if let Some(turn) = updated {
            let _ = self.write_marker(&turn).await;
            self.persist_confined_turns().await;
            if let Some(session) = turn.session.clone() {
                let peer_display = if turn.room_session.is_some() {
                    self.ticket(&turn.ticket)
                        .and_then(|t| t.room.room_author_label)
                        .unwrap_or_else(|| "group member".to_string())
                } else {
                    self.peer_display(&turn.peer).await.0
                };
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
        action_digest: [u8; 32],
    ) -> Value {
        let hold = self.inner.ids.hold();
        let now = self.now();
        let wait_s = u64::from(self.limits().inbox_wait_max_s);
        let confirm_code = format!("{:06}", self.inner.ids.u64() % 1_000_000);
        let (from_display, from_verified, peer_device) = if turn.room_session.is_some() {
            // `T-08`: Attribute group action cards to verified RoomAuthor (`from_verified = false`),
            // never misattributing relayed messages to the host!
            let author = self
                .ticket(&turn.ticket)
                .and_then(|t| t.room.room_author_label)
                .unwrap_or_else(|| "group member".to_string());
            (author, false, None)
        } else {
            let (d, v) = self.peer_display(&turn.peer).await;
            let dev = self.peer_device_label(&turn.peer).await;
            (d, v, dev)
        };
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
            risk_chips: vec![RiskChip {
                label: format!("confirm code {confirm_code}"),
                severe: false,
            }],
            draft: None,
            choices: Vec::new(),
            received_at: now,
            peer_device,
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
                action_digest,
                confirm_code,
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
                // Park: durably persist the parked card so it survives restart (ES-33).
                let parked_now = {
                    let mut st = self.state();
                    if let Some(h) = st.action_holds.get_mut(&hold) {
                        h.parked = true;
                        h.waiter = None;
                        true
                    } else {
                        false
                    }
                };
                if parked_now {
                    self.persist_action_holds().await;
                }
                block(ACTION_WAIT_REASON)
            }
        }
    }

    /// Owner decision on an action escalation card. Per-request decisions from a desktop
    /// surface never invoke user presence; "Allow this session" is a standing widening that
    /// routes through `set_session_action_policy` (enforcing repo caps + presence, ES-55).
    /// CLI callers must supply the daemon-generated confirm code (ES-43).
    pub(crate) async fn decide_action(
        &self,
        caller: &Caller,
        hold: &HoldId,
        decision: OwnerDecision,
        confirm_code: Option<&str>,
    ) -> Result<DecideOutcome, EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "only a local human surface can decide an action".to_string(),
            ));
        }
        let (endpoint, ticket, session, expected_code, turn_still_current, is_room_turn) = {
            let st = self.state();
            let h = st
                .action_holds
                .get(hold)
                .ok_or_else(|| EngineError::NotFound(format!("hold {hold}")))?;
            // `T-02`: Accept decisions during both `Answering` AND `Cooling` phases.
            let matching_turn = st.turns.get(&h.endpoint).filter(|t| t.ticket == h.ticket);
            (
                h.endpoint.clone(),
                h.ticket.clone(),
                h.session.clone(),
                h.confirm_code.clone(),
                matching_turn.is_some(),
                matching_turn.is_some_and(|t| t.room_session.is_some()),
            )
        };
        if caller.kind == ClientKind::Cli && confirm_code != Some(expected_code.as_str()) {
            return Err(EngineError::Forbidden("confirm code mismatch".to_string()));
        }
        if !turn_still_current {
            if self.state().action_holds.remove(hold).is_some() {
                self.persist_action_holds().await;
                self.inner
                    .views
                    .emit(&DomainEvent::HoldResolved { hold: hold.clone() });
            }
            return Err(EngineError::Invalid(
                "this action approval is no longer active".to_string(),
            ));
        }
        // `T-02`: For group-chat turns, clamp `AllowActionForSession` -> `AllowActionForTurn` so
        // a group action card can never widen standing session policy.
        let effective_decision = if is_room_turn && decision == OwnerDecision::AllowActionForSession
        {
            OwnerDecision::AllowActionForTurn
        } else {
            decision
        };
        if effective_decision == OwnerDecision::AllowActionForSession {
            if let Some(session_id) = &session {
                self.set_session_action_policy(
                    caller,
                    session_id,
                    Some(ActionPolicy::AllowEveryoneHere),
                    ChangeOrigin::Local,
                )
                .await?;
            } else {
                self.verify_presence("Let this teammate's agent make changes in this session")
                    .await?;
            }
        }
        let allowed = matches!(
            effective_decision,
            OwnerDecision::AllowActionOnce
                | OwnerDecision::AllowActionForTurn
                | OwnerDecision::AllowActionForSession
                | OwnerDecision::ApproveLive
        );
        // Renew shadow deadline & marker BEFORE removing the action hold or waking the agent
        // so a late approval past the original shadow grace never gets immediately expired by
        // housekeeping (ES-57).
        if allowed {
            let now = self.now();
            let grace = u64::from(self.limits().wake_grace_s);
            let marker_ttl = self.marker_ttl_s();
            let renewed = {
                let mut st = self.state();
                st.turns
                    .get_mut(&endpoint)
                    .filter(|t| t.ticket == ticket)
                    .map(|t| {
                        t.shadow_deadline = now.saturating_add_secs(grace);
                        t.marker_expires_at = now.saturating_add_secs(marker_ttl);
                        t.clone()
                    })
            };
            if let Some(t) = renewed {
                let _ = self.write_marker(&t).await;
                self.persist_confined_turns().await;
            }
        }
        let Some(mut entry) = self.state().action_holds.remove(hold) else {
            return Err(EngineError::NotFound(format!("hold {hold}")));
        };
        if entry.parked {
            self.persist_action_holds().await;
        }
        self.inner
            .views
            .emit(&DomainEvent::HoldResolved { hold: hold.clone() });
        if allowed && effective_decision != OwnerDecision::AllowActionOnce {
            self.upgrade_turn(&entry.endpoint, &entry.ticket).await;
        }
        let waiter = entry.waiter.take();
        let delivered_inline = waiter.is_some_and(|tx| tx.send(effective_decision).is_ok());
        if allowed && !delivered_inline {
            // Parked: bind the one-shot allowance to THIS exact action digest (ES-32) and wake.
            if effective_decision == OwnerDecision::AllowActionOnce {
                let mut changed = false;
                {
                    let mut st = self.state();
                    if let Some(t) = st.turns.get_mut(&entry.endpoint)
                        && t.ticket == entry.ticket
                    {
                        t.allow_once_digests.push(entry.action_digest);
                        changed = true;
                    }
                }
                if changed {
                    self.persist_confined_turns().await;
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

    /// Crossing-ask detection: an unreleased live request from `target_route` waits for `endpoint`.
    pub(crate) fn has_crossing_request(
        &self,
        endpoint: &EndpointId,
        target_route: &PeerRouteKey,
    ) -> bool {
        let me = self.me();
        let st = self.state();
        st.inbox.iter().any(|e| {
            e.endpoint.as_ref() == Some(endpoint)
                && e.live_capability.is_some()
                && e.lease.is_none()
                && !e.quiet_ride_along
                && e.peer.as_ref().is_some_and(|p| {
                    route_key_for_live_item(
                        &me,
                        &st,
                        p,
                        e.peer_route_grant.as_ref(),
                        e.room_host.as_ref(),
                        e.room_session.as_ref(),
                    ) == *target_route
                })
        })
    }

    /// Snapshot of endpoints with a currently-live proof-of-hook heartbeat (doctor/status).
    #[must_use]
    pub fn hook_proofs(&self) -> BTreeMap<EndpointId, HookProof> {
        self.state()
            .hooks
            .iter()
            .filter(|(_, proof)| proof.process.is_none_or(|p| self.process_is_live(p)))
            .map(|(ep, proof)| (ep.clone(), proof.clone()))
            .collect()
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

    fn test_me() -> DeviceAddr {
        DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(1, [9; 10]),
            device: DeviceId::from_timestamp_and_random(1, [9; 10]),
        }
    }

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
                source: agentchat_policy::PeerOrigin::Peer,
                from_device: None,
                item_kind: Some(agentchat_policy::InboxItemKind::Request),
                room: None,
                to: None,
                participants: Vec::new(),
                reply_expected: None,
            },
            is_note: false,
            human_only: false,
            awaiting_hook_proof: false,
            lease: None,
            nudged: false,
            last_ring_floor: false,
            peer: Some(DeviceAddr {
                participant: ParticipantId::from_timestamp_and_random(1, [peer; 10]),
                device: DeviceId::from_timestamp_and_random(1, [peer; 10]),
            }),
            live_capability: live.then_some(ConfineCapability::ReadOnly),
            owner_approved: false,
            session_closed_title: None,
            origin_evidence: Some(crate::origin::OriginEvidence::Remote {
                signer_sign_pk: agentchat_protocol::B64(vec![peer; 32]),
            }),
            peer_route_grant: None,
            session: None,
            seq: 0,
            reply_optional: false,
            quiet_ride_along: false,
            room_session: None,
            room_host: None,
            source_envelope_id: None,
        }
    }

    #[test]
    fn open_filter_releases_only_one_live_request_fifo() {
        let entries = [entry(1, 1, true), entry(2, 2, true), entry(3, 1, false)];
        let me = test_me();
        let st = crate::engine::State::default();
        let mut batch = LiveBatchState::default();
        let visible: Vec<bool> = entries
            .iter()
            .map(|e| live_entry_visible(&LiveFilter::Open, &me, &st, e, &mut batch))
            .collect();
        assert_eq!(visible, [true, false, true]);
    }

    #[test]
    fn answering_filter_shows_only_the_turn_ticket() {
        let entries = [entry(1, 1, true), entry(2, 1, true), entry(3, 1, false)];
        let me = test_me();
        let st = crate::engine::State::default();
        let filter = LiveFilter::OnlyTicket(entries[0].item.ticket.clone());
        let mut batch = LiveBatchState::default();
        let visible: Vec<bool> = entries
            .iter()
            .map(|e| live_entry_visible(&filter, &me, &st, e, &mut batch))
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
        let me = test_me();
        let st = crate::engine::State::default();
        let filter = LiveFilter::SamePeer(crate::origin::PeerRouteKey::Remote {
            addr: entries[1].peer.clone().unwrap_or_else(|| unreachable!()),
            grant: None,
        });
        let mut batch = LiveBatchState::default();
        let visible: Vec<bool> = entries
            .iter()
            .map(|e| live_entry_visible(&filter, &me, &st, e, &mut batch))
            .collect();
        assert_eq!(visible, [false, true, true, false]);
    }

    #[test]
    fn hook_payload_shapes_are_normalized() {
        let claude = json!({"tool_name": "Edit", "tool_input": {"file_path": "a"}});
        assert_eq!(
            extract_hook_tool(&claude),
            ("Edit".into(), json!({"file_path": "a"}))
        );
        let agy = json!({"toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}}});
        assert_eq!(
            extract_hook_tool(&agy),
            ("run_command".into(), json!({"CommandLine": "ls"}))
        );
        assert_eq!(extract_hook_tool(&json!({})), (String::new(), Value::Null));
    }

    fn proc_info(
        pid: u32,
        parent: Option<u32>,
        started_at_ms: u64,
        name: &str,
        cmdline: &[&str],
    ) -> ProcessInfo {
        ProcessInfo {
            pid: Pid(pid),
            parent: parent.map(Pid),
            started_at_ms,
            name: name.to_string(),
            exe: None,
            cwd: None,
            cmdline: cmdline.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn resolve_hook_process_anchors_long_lived_harness_not_wrappers_or_hosts() {
        let insp = agentchat_testkit::FakeProcessInspector::default();
        // systemd -> paseo -> claude -> sh -c "agentchat hook claude ..." -> agentchat
        insp.insert(
            proc_info(1, None, 10, "systemd", &["systemd"]),
            BTreeMap::new(),
        );
        insp.insert(
            proc_info(50, Some(1), 100, "paseo", &["paseo", "daemon"]),
            BTreeMap::new(),
        );
        insp.insert(
            proc_info(400, Some(50), 1_000, "claude", &["claude"]),
            BTreeMap::new(),
        );
        insp.insert(
            proc_info(
                401,
                Some(400),
                2_000,
                "sh",
                &["sh", "-c", "agentchat hook claude SessionStart"],
            ),
            BTreeMap::new(),
        );
        insp.insert(
            proc_info(
                402,
                Some(401),
                2_005,
                "agentchat",
                &["agentchat", "hook", "claude", "SessionStart"],
            ),
            BTreeMap::new(),
        );
        assert_eq!(
            resolve_hook_process(&insp, Pid(402), HarnessKind::Claude),
            Some(ProcessRef {
                pid: Pid(400),
                started_at_ms: 1_000,
            })
        );

        // Codex app-server spawning a hook via bash.
        insp.insert(
            proc_info(500, Some(1), 3_000, "codex", &["codex", "app-server"]),
            BTreeMap::new(),
        );
        insp.insert(
            proc_info(
                501,
                Some(500),
                3_100,
                "agentchat",
                &["agentchat", "hook", "codex", "PreToolUse"],
            ),
            BTreeMap::new(),
        );
        assert_eq!(
            resolve_hook_process(&insp, Pid(501), HarnessKind::Codex),
            Some(ProcessRef {
                pid: Pid(500),
                started_at_ms: 3_000,
            })
        );

        // Antigravity language server on Linux/macOS/Windows.
        insp.insert(
            proc_info(
                600,
                Some(1),
                4_000,
                "language_server_linux_x64",
                &["/opt/agy/language_server_linux_x64"],
            ),
            BTreeMap::new(),
        );
        insp.insert(
            proc_info(
                601,
                Some(600),
                4_100,
                "agentchat",
                &["agentchat", "hook", "agy", "SessionStart"],
            ),
            BTreeMap::new(),
        );
        assert_eq!(
            resolve_hook_process(&insp, Pid(601), HarnessKind::Agy),
            Some(ProcessRef {
                pid: Pid(600),
                started_at_ms: 4_000,
            })
        );

        // Paseo spawning a node-hosted harness worker whose basename isn't `claude`.
        insp.insert(
            proc_info(
                700,
                Some(50),
                5_000,
                "node",
                &["node", "/opt/paseo/worker/cli.js"],
            ),
            BTreeMap::new(),
        );
        insp.insert(
            proc_info(
                701,
                Some(700),
                5_100,
                "agentchat",
                &["agentchat", "hook", "claude", "SessionStart"],
            ),
            BTreeMap::new(),
        );
        assert_eq!(
            resolve_hook_process(&insp, Pid(701), HarnessKind::Claude),
            Some(ProcessRef {
                pid: Pid(700),
                started_at_ms: 5_000,
            })
        );

        // Orphan hook directly under hc/systemd must NOT anchor to host or init (fails closed).
        insp.insert(
            proc_info(800, Some(1), 6_000, "hc", &["hc"]),
            BTreeMap::new(),
        );
        insp.insert(
            proc_info(
                801,
                Some(800),
                6_100,
                "agentchat",
                &["agentchat", "hook", "claude", "SessionStart"],
            ),
            BTreeMap::new(),
        );
        assert_eq!(
            resolve_hook_process(&insp, Pid(801), HarnessKind::Claude),
            None
        );

        // Direct single-entry harness process (e.g. test peer) resolves cleanly.
        insp.insert(
            proc_info(900, None, 7_000, "claude", &["claude"]),
            BTreeMap::new(),
        );
        assert_eq!(
            resolve_hook_process(&insp, Pid(900), HarnessKind::Claude),
            Some(ProcessRef {
                pid: Pid(900),
                started_at_ms: 7_000,
            })
        );
    }

    #[test]
    fn parse_mcp_endpoint_process_ref_handles_valid_and_legacy_ids() {
        assert_eq!(
            parse_mcp_endpoint_process_ref(&EndpointId("ep_mcp_400-1000_0123456789abcdef".into())),
            Some(ProcessRef {
                pid: Pid(400),
                started_at_ms: 1_000,
            })
        );
        assert_eq!(
            parse_mcp_endpoint_process_ref(&EndpointId(
                "ep_mcp_500-2000-th-abc_0123456789abcdef".into()
            )),
            Some(ProcessRef {
                pid: Pid(500),
                started_at_ms: 2_000,
            })
        );
        assert_eq!(
            parse_mcp_endpoint_process_ref(&EndpointId(
                "ep_herdr_400-1000_0123456789abcdef".into()
            )),
            None
        );
        assert_eq!(
            parse_mcp_endpoint_process_ref(&EndpointId("ep_mcp_test".into())),
            None
        );
        assert_eq!(
            parse_mcp_endpoint_process_ref(&EndpointId("ep_mcp_0-1000_0123456789abcdef".into())),
            None
        );
    }
}
