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
//!   first `PreInvocation`, changed non-Agent-Chat `lastUserInput` on Antigravity queued turns,
//!   owner Stop, or the `NoAnswer` shadow timer). Active confined turns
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
use std::path::{Path, PathBuf};
use std::time::Duration;

use agentchat_connector_api::{ProcessRef, RingMode};
use agentchat_ipc_contract::{ClientKind, WakePath};
use agentchat_platform_api::{Pid, PlatformError, ProcessInfo, ProcessInspector, RuntimeProfile};
use agentchat_policy::confine::reasons::human_turn_reason;
use agentchat_policy::confine::{
    ActionRequestPreview, ConfineCapability, ConfinePhase, ConfineScope, ConfineVerdict,
    HarnessKind, ReadScope, evaluate_tool_with_scope, extract_hook_tool, is_read_tool, tool_paths,
};
use agentchat_policy::{
    Cleared, GuardStatus, HoldReason, InboundDelivery, InboxItemKind, OwnerDecision, PeerOrigin,
    authorize_action, build_doorbell,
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
    MAX_TRACKED_THREADS, PendingTerminalClose, RingLedgerOutcome, Ticket, sanitize_label,
};
use crate::holds::DecideOutcome;
use crate::human_turn::{
    PromptClass, classify_prompt, extract_last_user_input, hash_user_input, is_first_invocation,
    is_stop_continuation, is_stop_event,
};
use crate::origin::{OriginEvidence, PeerRouteKey};
use crate::room::audience::RoomWide;
use crate::room::private::private_wake_title;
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
/// Encrypted `SecretStore` key persisting pending terminal closures awaiting durable enqueue (`AC134-07`).
pub const PENDING_TERMINAL_CLOSES_SECRET_KEY: &str = "agentchat/pending-terminal-closes";
const PENDING_TERMINAL_CLOSES_AAD: &[u8] = b"agentchat/v1/pending-terminal-closes";
/// Maximum bounded redelivery requeues for unacknowledged directed inbox copies (`AC134-21`).
const MAX_UNACKED_REQUEUES: u8 = 3;
/// Bounded busy-operation shadow window (15 minutes) extended when an allowed delegated workspace
/// tool runs via `PreToolUse -> Allow` (`AC134-09`, `F1`).
pub(crate) const BUSY_TOOL_GRACE_S: u64 = 900;
/// Minimum deadline movement worth persisting when tool activity renews a host-delegated turn.
const DELEGATED_RENEW_STEP_S: u64 = 30;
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
    /// Set ONLY on turns started by a private 1-member group message, whose `room_session` and
    /// `room_host` stay `None` (ICR ROOM-PRIVATE-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_room: Option<crate::room::PrivateRoomRef>,
    /// `true` when this turn started directly in `Cooling` (optional-only group wake); the first
    /// `PreInvocation` clears this flag instead of releasing confinement (`T-02`).
    #[serde(default)]
    pub started_in_cooling: bool,
    /// The managed host confines this turn's tools and sends no hooks, so only Agent Chat tool
    /// calls renew the deadline and the turn ends on a timer instead of a `Stop` hook.
    #[serde(default)]
    pub host_delegated: bool,
    /// Exact set of inbound tickets released into this confined turn so `release_confined_turn`
    /// never prematurely completes unread later arrivals (`T-03`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub released_tickets: BTreeSet<TaskId>,
    /// SHA-256 digest of the harness `lastUserInput` active when this confined turn began
    /// (Antigravity `PreInvocation`/`PreToolUse`). A change to a non-Agent-Chat prompt indicates
    /// a new user turn even when the harness queued the prompt without firing `Stop` or resetting
    /// `invocationNum` to `0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_input_hash: Option<[u8; 32]>,
    /// The user opened this peer content inside their own turn (ICR HUMAN-TURN-DEFER-001), so
    /// denials explain when the fences lift.
    #[serde(default)]
    pub started_in_human_turn: bool,
    /// Identity of this turn within one daemon run, so a late rollback never touches a newer one.
    #[serde(default)]
    pub generation: u64,
    /// Exact canonical paths of materialized read-only attachment views released to THIS exact
    /// endpoint during this turn (`#913` per-session temp view isolation).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub allowed_attachment_paths: BTreeSet<String>,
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
    #[serde(default)]
    pub started_in_human_turn: bool,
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
            entry.private_room.as_ref(),
        )
    });
    let allowed = match filter {
        LiveFilter::Open => true,
        LiveFilter::OnlyTicket(tk) => &entry.item.ticket == tk,
        LiveFilter::SamePeer(route) => {
            if let Some(ref er) = entry_route {
                // A turn may narrow to a private ask, so it may also read that ask's answer. A new
                // private request stays queued until the turn ends.
                er == route
                    || (entry.item.item_kind == Some(InboxItemKind::Reply)
                        && route.permits_outbound(er))
            } else if let Some(p) = &entry.private_room {
                p.route_key() == *route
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

/// Argument names agents guess for privacy, lowercase without separators. None is a real `ask`
/// argument, so a shim that predates `visibility` drops them silently.
const GUESSED_PRIVACY_ARGS: &[&str] = &[
    "audience",
    "direct",
    "directmessage",
    "dm",
    "isprivate",
    "only",
    "privacy",
    "private",
    "privatemessage",
    "privateto",
    "recipientonly",
    "visibleto",
    "whisper",
];

/// The `visibility` argument read the way the shim reads it: trimmed, in any case.
fn is_private_visibility(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("private"))
}

fn is_agentchat_send_tool(tool_name: &str) -> bool {
    ["agent-chat", "agentchat", "agent_chat"]
        .iter()
        .any(|server| {
            tool_name
                .strip_prefix("mcp")
                .map(|rest| rest.trim_start_matches('_'))
                .and_then(|rest| rest.strip_prefix(server))
                .map(|rest| rest.trim_start_matches('_'))
                .is_some_and(|tool| matches!(tool, "ask" | "message"))
        })
}

/// Canonicalizes `path` (or its nearest existing ancestor when the leaf does not exist yet),
/// normalizing Windows verbatim drive prefixes (`\\?\C:\...`) and lexical `..` segments so
/// symlinks and `..` traversals targeting `attachments/view` are always resolved accurately.
fn canonicalize_nearest_ancestor(path: &Path) -> String {
    if let Ok(canon) = std::fs::canonicalize(path) {
        let raw = canon.to_string_lossy();
        return crate::attachments::strip_windows_verbatim_drive(&raw).to_string();
    }
    // Walk up until an existing ancestor can be canonicalized, keeping trailing components.
    let mut cur = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if parent.as_os_str().is_empty() || parent == cur {
            break;
        }
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            let mut out = PathBuf::from(crate::attachments::strip_windows_verbatim_drive(
                &canon_parent.to_string_lossy(),
            ));
            for seg in tail.into_iter().rev() {
                if seg == ".." {
                    out.pop();
                } else if seg != "." {
                    out.push(seg);
                }
            }
            return out.to_string_lossy().into_owned();
        }
        cur = parent.to_path_buf();
    }
    // Virtual path (e.g. MemVault in tests): resolve lexical `.` and `..` cleanly.
    let raw = path.to_string_lossy();
    let stripped = crate::attachments::strip_windows_verbatim_drive(&raw);
    let unified = stripped.replace('\\', "/");
    let leading_slash = unified.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if leading_slash {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn is_agentchat_attach_tool(tool_name: &str) -> bool {
    ["agent-chat", "agentchat", "agent_chat"]
        .iter()
        .any(|server| {
            tool_name
                .strip_prefix("mcp")
                .map(|rest| rest.trim_start_matches('_'))
                .and_then(|rest| rest.strip_prefix(server))
                .map(|rest| rest.trim_start_matches('_'))
                .is_some_and(|tool| matches!(tool, "ask" | "message" | "reply"))
        })
}

/// `true` when an `ask` input requests privacy through an argument instead of the `private:`
/// prefix in `peer`, which every shim passes through.
fn asks_for_privacy_by_argument(input: &Value) -> bool {
    let Some(args) = input.as_object() else {
        return false;
    };
    let has_selector = args
        .get("peer")
        .and_then(Value::as_str)
        .is_some_and(|peer| agentchat_ipc_contract::split_private_selector(peer).0);
    !has_selector
        && args.iter().any(|(key, value)| {
            let key: String = key
                .chars()
                .filter(|c| c.is_alphanumeric())
                .flat_map(char::to_lowercase)
                .collect();
            if key == "visibility" {
                return is_private_visibility(value);
            }
            GUESSED_PRIVACY_ARGS.contains(&key.as_str())
                && match value {
                    Value::Null | Value::Bool(false) => false,
                    Value::String(s) => !s.trim().is_empty(),
                    _ => true,
                }
        })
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
                | "herdr-core"
                | "herdr-app"
                | "herdrd"
                | "paseo"
                | "paseo.bin"
                | "t3code"
                | "tmux"
                | "zellij"
                | "screen"
                | "ghostty"
                | "iterm2"
                | "terminal"
                | "kitty"
                | "wezterm-gui"
                | "alacritty"
                | "systemd"
                | "init"
                | "launchd"
                | "tini"
                | "docker-init"
                | "dumb-init"
        )
    })
}

fn token_matches_harness(token: &str, harness: HarnessKind) -> bool {
    match harness {
        HarnessKind::Claude => matches!(token, "claude" | "claude-code" | "claude_code"),
        HarnessKind::Codex => matches!(
            token,
            "codex" | "codex-aarch64-apple-darwin" | "codex-x86_64-apple-darwin"
        ),
        HarnessKind::Agy => {
            matches!(token, "agy" | "antigravity" | "antigravity-cli")
                || token.starts_with("language_server_")
        }
    }
}

fn path_matches_harness(raw: &str, harness: HarnessKind) -> bool {
    let norm = raw.replace('\\', "/").to_ascii_lowercase();
    match harness {
        HarnessKind::Claude => {
            norm.contains("/claude/versions/") || norm.contains("/@anthropic-ai/claude-code/")
        }
        HarnessKind::Codex => norm.contains("/@openai/codex/"),
        HarnessKind::Agy => false,
    }
}

pub(crate) fn proc_matches_harness(proc: &ProcessInfo, harness: HarnessKind) -> bool {
    // Never mistake our own short-lived hook CLI (`agentchat hook claude ...`) or a shell wrapper
    // (`sh -c "agentchat hook claude ..."`) for the long-lived parent harness process.
    if is_own_binary(proc) || is_shell_binary(proc) {
        return false;
    }
    if proc_name_matches(proc, |s| token_matches_harness(s, harness)) {
        return true;
    }
    if proc
        .exe
        .as_ref()
        .is_some_and(|p| path_matches_harness(&p.to_string_lossy(), harness))
    {
        return true;
    }
    proc.cmdline.iter().take(4).any(|arg| {
        token_matches_harness(&normalized_basename(arg), harness)
            || path_matches_harness(arg, harness)
    })
}

fn token_matches_any_known_harness(token: &str) -> bool {
    matches!(
        token,
        "claude"
            | "claude-code"
            | "claude_code"
            | "codex"
            | "codex-aarch64-apple-darwin"
            | "codex-x86_64-apple-darwin"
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
    if proc.exe.as_ref().is_some_and(|p| {
        let s = p.to_string_lossy();
        path_matches_harness(&s, HarnessKind::Claude)
            || path_matches_harness(&s, HarnessKind::Codex)
    }) {
        return true;
    }
    proc.cmdline.iter().take(4).any(|arg| {
        token_matches_any_known_harness(&normalized_basename(arg))
            || path_matches_harness(arg, HarnessKind::Claude)
            || path_matches_harness(arg, HarnessKind::Codex)
    })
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

/// `true` when `endpoint` is owned by a persistent host (`paseo`, `herdr`, `t3code`, or a managed
/// container's registered bots) whose session ID survives child harness (`agy`/`claude`/`codex`) recycles and brief host
/// daemon restarts (`server restart`).
#[must_use]
pub(crate) fn is_host_managed_endpoint(endpoint: &EndpointId) -> bool {
    endpoint.0.starts_with("ep_paseo_")
        || endpoint.0.starts_with("ep_herdr_")
        || endpoint.0.starts_with("ep_t3code_")
        || is_managed_bot_endpoint(endpoint)
}

/// `true` for the endpoints of bots registered in a managed container.
pub(crate) fn is_managed_bot_endpoint(endpoint: &EndpointId) -> bool {
    endpoint.0.starts_with("ep_grokbot_")
}

/// `true` when nothing on this endpoint could enforce the explicit read-only clamp `capability` or
/// the owner's workspace-only `read_scope`, so the message must be held instead of released.
pub(crate) fn delegated_cannot_clamp(
    guard: GuardStatus,
    capability: ConfineCapability,
    read_scope: ReadScope,
) -> bool {
    guard == GuardStatus::HostDelegated
        && (capability == ConfineCapability::ReadOnly || read_scope == ReadScope::WorkspaceOnly)
}

impl ConfinedTurn {
    /// `true` for turns started by any public or private group-chat message.
    pub(crate) fn is_room(&self) -> bool {
        self.room_session.is_some() || self.private_room.is_some()
    }

    /// `true` once a host-delegated turn's `Cooling` window is over.
    pub(crate) fn delegated_cooling_is_over(&self, now: Timestamp) -> bool {
        self.host_delegated && self.phase == ConfinePhase::Cooling && self.marker_expires_at <= now
    }
}

/// Persists an explicit live harness process anchor `(pid, started_at_ms)` for `endpoint`
/// so dead/exited sessions can be detected and symmetrically closed across restarts.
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
            st.hooked_endpoints.insert(endpoint.clone());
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
            st.hooked_endpoints.insert(endpoint.clone());
            (resolved.is_some() && changed, resolved)
        };
        if should_persist {
            self.persist_hook_proofs().await;
        }
        if let Some(proc_ref) = resolved_proc {
            self.record_session_anchor(endpoint, proc_ref).await;
        }
        // `F-16` / `AC134-16` / `F4`: When an endpoint transitions to `Enforced`, replay any
        // `PendingHookProofEntry` envelopes queued before first proof, unhide `awaiting_hook_proof`
        // entries, wake listeners, and ring the next live item!
        if !was_enforced && self.guard_status(endpoint) == GuardStatus::Enforced {
            let has_pending_proof = self
                .state()
                .pending_hook_proof
                .values()
                .any(|e| &e.endpoint == endpoint);
            if has_pending_proof {
                Box::pin(self.replay_pending_hook_proof_for_endpoint(endpoint)).await;
            }
            let cleared_awaiting = {
                let mut st = self.state();
                let mut count = 0usize;
                for e in &mut st.inbox {
                    if e.endpoint.as_ref() == Some(endpoint) && e.awaiting_hook_proof {
                        e.awaiting_hook_proof = false;
                        count += 1;
                    }
                }
                count
            };
            if cleared_awaiting > 0 {
                self.persist_inbox().await;
                self.bump();
                self.ring_next_live(endpoint).await;
            }
        }
    }

    /// `HostDelegated` iff every fence holds: this is a managed container, `endpoint` belongs to
    /// one of its registered bots, its connector vouches for host confinement, and no harness hook
    /// was ever proven for it (a lost hook proof fails closed instead of downgrading).
    fn hookless_guard_status(&self, endpoint: &EndpointId) -> GuardStatus {
        let delegated = self.inner.platform.caps.runtime_profile == RuntimeProfile::Grokbot
            && is_managed_bot_endpoint(endpoint)
            && !self.state().hooked_endpoints.contains(endpoint)
            && self.inner.endpoints.is_host_confined(endpoint);
        if delegated {
            GuardStatus::HostDelegated
        } else {
            GuardStatus::Unverified
        }
    }

    /// `Enforced` iff a verified harness hook reached the daemon for `endpoint` (either in this
    /// run or persisted from a prior run with the exact same live `(pid, started_at_ms)` process)
    /// AND the daemon can write fail-closed confine markers. Without any hook proof, falls back to
    /// `hookless_guard_status`.
    #[must_use]
    pub fn guard_status(&self, endpoint: &EndpointId) -> GuardStatus {
        if self.inner.cfg.write_private_file.is_none() {
            return GuardStatus::Unverified;
        }
        let stale = {
            let mut st = self.state();
            match st.hooks.get(endpoint).map(|proof| proof.process) {
                None => None,
                Some(Some(proc_ref)) if !self.process_is_live(proc_ref) => {
                    st.hooks.remove(endpoint);
                    st.hooked_endpoints.insert(endpoint.clone());
                    Some(true)
                }
                Some(_) => Some(false),
            }
        };
        let Some(stale) = stale else {
            return self.hookless_guard_status(endpoint);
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
                st.hooked_endpoints.insert(ep.clone());
                if let Some(proc_ref) = proof.process {
                    st.session_anchors.entry(ep.clone()).or_insert(proc_ref);
                }
            }
            for (ep, proc_ref) in dead_anchors {
                st.hooked_endpoints.insert(ep.clone());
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
            st.host_endpoint_missing_since.remove(endpoint);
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
        let mut st = self.state();
        st.host_endpoint_missing_since.remove(endpoint);
        st.active_endpoint_conns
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

    pub(crate) fn effective_anchor_for_endpoint(
        &self,
        endpoint: &EndpointId,
    ) -> Option<ProcessRef> {
        let st = self.state();
        if let Some(&proc_ref) = st.session_anchors.get(endpoint) {
            return Some(proc_ref);
        }
        if let Some(proc_ref) = st.hooks.get(endpoint).and_then(|h| h.process) {
            return Some(proc_ref);
        }
        parse_mcp_endpoint_process_ref(endpoint)
    }

    /// Handles a child harness recycle (`SessionEnd`) inside a persistent host-managed endpoint
    /// (`ep_paseo_`, `ep_herdr_`, `ep_t3code_`): releases any active confined turn and prunes the
    /// exiting child PID anchor / hook proof while preserving all shares, grants, received shares,
    /// and group room memberships across the local runtime restart.
    pub(crate) async fn on_host_child_recycle(&self, endpoint: &EndpointId) {
        let (removed_hook, removed_anchor, removed_lease) = {
            let mut st = self.state();
            let h = st.hooks.remove(endpoint).is_some();
            let a = st.session_anchors.remove(endpoint).is_some();
            let l = st.leases.remove(endpoint).is_some();
            st.forget_turn_origin(endpoint);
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
    }

    /// Checks a single endpoint right after its last MCP IPC connection disconnects and
    /// immediately parks it offline if its anchored harness process has already exited
    /// (releasing active confinement and clearing ephemeral anchors/proofs while keeping share
    /// links and peer connections alive until explicit close or TTL expiry).
    ///
    /// Persistent host-managed endpoints (`ep_paseo_`, `ep_herdr_`, `ep_t3code_`) are NEVER
    /// immediately parked on IPC drop so child harness recycles (`server restart`) preserve
    /// live state; `reap_dead_sessions` checks host liveness with `wake_grace_s` instead.
    pub(crate) async fn reap_endpoint_if_dead(&self, endpoint: &EndpointId) -> usize {
        if is_host_managed_endpoint(endpoint) {
            return 0;
        }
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
        self.park_dead_endpoint(endpoint, "process_exit").await
    }

    /// Deterministic process-liveness sweep (invoked on startup in `reconcile_on_start` and on
    /// periodic discovery ticks): parks any shared/paired session whose anchored harness process
    /// is dead (`!process_is_live`) AND that has no active MCP/IPC connection or listener,
    /// releasing confinement and clearing ephemeral anchors/proofs without revoking share links.
    ///
    /// Safety:
    /// - Sessions with a live anchored process are never parked.
    /// - Sessions with an open MCP IPC connection or active `mcp.wait` listener are never parked.
    /// - Persistent host-managed endpoints (`ep_paseo_`, `ep_herdr_`, `ep_t3code_`) stay live
    ///   while reported by `Endpoints::list()` (pruning only a dead child PID anchor/hook proof on
    ///   child runtime recycle) and wait `Limits::wake_grace_s` of continuous absence before
    ///   parking so brief host daemon restarts (`server restart`) keep active state seamlessly.
    /// - Legacy/unanchored sessions with a built-in `ep_mcp_<pid>-<started_at_ms>_<16hex>` id
    ///   fall back to their embedded `(pid, started_at_ms)` anchor; other unanchored sessions
    ///   remain untouched until stopped manually or re-anchored.
    pub async fn reap_dead_sessions(&self) -> usize {
        self.reap_dead_sessions_inner(None).await
    }

    /// Reaps dead sessions using an already-fetched endpoint snapshot (zero extra connector refresh).
    pub(crate) async fn reap_dead_sessions_with_snapshot(
        &self,
        snapshot: &[agentchat_ports::EndpointSummary],
    ) -> usize {
        self.reap_dead_sessions_inner(Some(snapshot)).await
    }

    async fn reap_dead_sessions_inner(
        &self,
        snapshot: Option<&[agentchat_ports::EndpointSummary]>,
    ) -> usize {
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
        self.state()
            .host_endpoint_missing_since
            .retain(|ep, _| candidates.contains(ep));

        let live_host_endpoints: BTreeSet<EndpointId> =
            if candidates.iter().any(is_host_managed_endpoint) {
                match snapshot {
                    Some(eps) => eps.iter().map(|e| e.id.clone()).collect(),
                    None => self
                        .inner
                        .endpoints
                        .list()
                        .await
                        .into_iter()
                        .map(|e| e.id)
                        .collect(),
                }
            } else {
                BTreeSet::new()
            };
        let now = self.now();
        let host_grace_s = u64::from(self.limits().wake_grace_s);

        let mut parked_total = 0usize;
        let mut anchors_pruned = false;
        let mut hooks_pruned = false;

        for ep in candidates {
            if creating_endpoints.contains(&ep) {
                continue;
            }
            if is_host_managed_endpoint(&ep) {
                let proc_ref = self.effective_anchor_for_endpoint(&ep);
                let proc_live = proc_ref.is_some_and(|p| self.process_is_live(p));
                let conn_live = self.endpoint_has_live_connection(&ep).await;
                let host_live = live_host_endpoints.contains(&ep);
                if host_live || proc_live || conn_live {
                    let was_parked = self.state().parked_endpoints.contains_key(&ep);
                    {
                        let mut st = self.state();
                        st.host_endpoint_missing_since.remove(&ep);
                        // Child harness recycled while the persistent host session is still alive:
                        // drop only the dead child PID anchor/hook proof so the next child turn
                        // re-anchors cleanly without closing shares or group rooms.
                        if proc_ref.is_some() && !proc_live && !conn_live {
                            if st.session_anchors.remove(&ep).is_some() {
                                anchors_pruned = true;
                            }
                            if st
                                .hooks
                                .get(&ep)
                                .and_then(|h| h.process)
                                .is_some_and(|p| !self.process_is_live(p))
                            {
                                st.hooks.remove(&ep);
                                hooks_pruned = true;
                            }
                        }
                    }
                    if was_parked {
                        self.resume_parked_endpoint_all(&ep).await;
                    }
                    continue;
                }
                if self.state().parked_endpoints.contains_key(&ep) {
                    // Already parked offline after absence; only clean up stray anchors/hooks.
                    let mut st = self.state();
                    st.host_endpoint_missing_since.remove(&ep);
                    if st.session_anchors.remove(&ep).is_some() {
                        anchors_pruned = true;
                    }
                    if st.hooks.remove(&ep).is_some() {
                        hooks_pruned = true;
                    }
                    continue;
                }
                let missing_since = {
                    let mut st = self.state();
                    *st.host_endpoint_missing_since
                        .entry(ep.clone())
                        .or_insert(now)
                };
                if now < missing_since.saturating_add_secs(host_grace_s) {
                    continue;
                }
                if active_endpoints.contains(&ep) {
                    parked_total += self.park_dead_endpoint(&ep, "host_absent").await;
                } else {
                    self.remove_views_for_endpoint(&ep).await;
                    let mut st = self.state();
                    st.host_endpoint_missing_since.remove(&ep);
                    if st.session_anchors.remove(&ep).is_some() {
                        anchors_pruned = true;
                    }
                    if st.hooks.remove(&ep).is_some() {
                        hooks_pruned = true;
                    }
                }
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
                parked_total += self.park_dead_endpoint(&ep, "process_exit").await;
            } else {
                self.remove_views_for_endpoint(&ep).await;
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
        parked_total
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
            attachment_outbound_policy: st.attachment_outbound_policy,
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
        if !restrict_reads_to_workspace && self.state().restrict_reads_to_workspace {
            self.refuse_widening_during_delegated_turn()?;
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
                match presence.unavailable_reason().await {
                    Some(detail) => {
                        format!(
                            "user presence verification is unavailable on this device: {detail}"
                        )
                    }
                    None => "user presence verification is unavailable on this device".to_string(),
                },
            ));
        }
        match presence.verify(reason).await {
            Ok(proof) if proof.verified => Ok(()),
            Err(PlatformError::PresenceCancelled) => Err(EngineError::Forbidden(
                "user presence confirmation was cancelled".to_string(),
            )),
            Err(PlatformError::PermissionDenied(_)) => Err(EngineError::Forbidden(
                "user presence was not verified: approval was denied".to_string(),
            )),
            Err(PlatformError::Unsupported(detail)) => Err(EngineError::Forbidden(format!(
                "user presence verification is unavailable on this device: {detail}"
            ))),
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
            self.refuse_widening_during_delegated_turn()?;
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
            self.refuse_widening_during_delegated_turn()?;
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
                t.private_room.as_ref(),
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
            started_in_human_turn: turn.started_in_human_turn,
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

    fn delegated_grace_s(&self) -> u64 {
        u64::from(self.limits().delegated_turn_grace_s)
    }

    fn delegated_cooling_s(&self) -> u64 {
        u64::from(self.limits().delegated_cooling_s)
    }

    /// Renews a host-delegated `Answering` turn on Agent Chat tool activity, the only liveness
    /// signal such a host gives.
    pub(crate) async fn refresh_delegated_turn_deadline(&self, endpoint: &EndpointId) {
        let now = self.now();
        let deadline = now.saturating_add_secs(self.delegated_grace_s());
        let renewed = {
            let mut st = self.state();
            match st.turns.get_mut(endpoint) {
                // Rewriting the marker for every call in a burst would only add disk churn.
                Some(t)
                    if t.host_delegated
                        && t.phase == ConfinePhase::Answering
                        && t.shadow_deadline > now
                        && deadline
                            > t.shadow_deadline
                                .saturating_add_secs(DELEGATED_RENEW_STEP_S) =>
                {
                    t.shadow_deadline = deadline;
                    t.marker_expires_at = deadline;
                    Some(t.clone())
                }
                _ => None,
            }
        };
        if let Some(turn) = renewed {
            let _ = self.write_marker(&turn).await;
            self.persist_confined_turns().await;
        }
    }

    /// Ends a host-delegated turn whose `Cooling` window is over, so the next peer's message is
    /// visible to the very `inbox` or `wait` call that asks for it.
    pub(crate) async fn maybe_release_expired_delegated_cooling(&self, endpoint: &EndpointId) {
        let now = self.now();
        let over = {
            let st = self.state();
            let awaiting_action = st.action_holds.values().any(|h| &h.endpoint == endpoint);
            !awaiting_action
                && st
                    .turns
                    .get(endpoint)
                    .is_some_and(|t| t.delegated_cooling_is_over(now))
        };
        if over {
            Box::pin(self.release_confined_turn(endpoint, ReleaseReason::TurnEnded)).await;
        }
    }

    /// Settles a host-delegated endpoint before its agent collects messages: ends an elapsed
    /// `Cooling` window, renews an active turn, and re-evaluates requests that were parked while
    /// the endpoint was not yet recognized as host-confined.
    pub(crate) async fn settle_delegated_endpoint(&self, endpoint: &EndpointId) {
        if self.guard_status(endpoint) != GuardStatus::HostDelegated {
            return;
        }
        self.maybe_release_expired_delegated_cooling(endpoint).await;
        self.refresh_delegated_turn_deadline(endpoint).await;
        let parked = self
            .state()
            .pending_hook_proof
            .values()
            .any(|e| &e.endpoint == endpoint);
        if parked {
            Box::pin(self.replay_pending_hook_proof_for_endpoint(endpoint)).await;
        }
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
        let mut expired_turns: Vec<(EndpointId, ConfinedTurn, bool)> = Vec::new();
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
                let process_alive = self.guard_status(&ep).admits_live();
                if shadow_expired || marker_expired || !process_alive {
                    self.remove_marker(&ep);
                    expired_turns.push((ep, turn, process_alive));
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
                            let base_cap =
                                self.turn_base_capability(session_rec.as_ref(), turn.is_room());
                            turn.phase = ConfinePhase::Cooling;
                            turn.capability = base_cap;
                            turn.allow_once_digests.clear();
                            if turn.host_delegated {
                                // The reply went out before its cooling window was saved.
                                turn.marker_expires_at = turn
                                    .marker_expires_at
                                    .min(now.saturating_add_secs(self.delegated_cooling_s()));
                            }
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
                                        private_room: turn.private_room.clone(),
                                    },
                                });
                        }
                    }
                }
                {
                    let mut st = self.state();
                    st.confined_turn_generation = st.confined_turn_generation.max(turn.generation);
                    st.peer_influenced_endpoints.insert(ep.clone());
                    st.turns.insert(ep, turn.clone());
                }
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
        // `AC134-10`: Run full ticket-scoped cleanup (primary + released optional tickets +
        // matching tainted lease) for every expired restored turn, and schedule a FIFO wake for
        // surviving enforced endpoints once startup recovery finishes.
        for (ep, turn, process_alive) in expired_turns {
            if turn.phase == ConfinePhase::Answering {
                let close_reason = if process_alive {
                    ReleaseReason::ShadowExpired
                } else {
                    ReleaseReason::TurnEnded
                };
                self.close_unanswered_live_turn(&turn.ticket, close_reason)
                    .await;
            }
            self.complete_released_optional_tickets(&ep, &turn).await;
            self.clear_tainted_lease_for_ticket(&turn.ticket).await;
            if process_alive {
                self.state().startup_ring_endpoints.insert(ep);
            }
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
    /// [`ConfinedTurn::generation`] this release created or extended; `None` when it only re-armed
    /// a tainted lease. A rollback leaves any other turn alone.
    pub turn_generation: Option<u64>,
    /// Owner-approved ticket whose `TaintedTurnLease` this release re-armed.
    pub rearmed_lease: Option<TaskId>,
}

impl Engine {
    /// Rolls back confinement state created by `begin_confined_turns` when IPC write failed
    /// before delivering content to the client (`T-18` / `NEON-005`).
    pub async fn rollback_confined_turns(&self, rollback: ConfineRollback) {
        if let Some(ticket) = &rollback.rearmed_lease {
            let removed = {
                let mut st = self.state();
                let ours = st
                    .leases
                    .get(&rollback.endpoint)
                    .is_some_and(|l| l.ticket == *ticket);
                if ours {
                    st.leases.remove(&rollback.endpoint);
                }
                ours
            };
            if removed {
                self.persist_leases().await;
            }
        }
        let restored = {
            let mut st = self.state();
            let current = st.turns.get(&rollback.endpoint).map(|t| t.generation);
            if rollback.turn_generation.is_none() || current != rollback.turn_generation {
                // A newer turn (or none) runs by now; its state and marker are not ours.
                return;
            }
            if rollback.appended_only {
                if let Some(turn) = st.turns.get_mut(&rollback.endpoint) {
                    for tk in &rollback.added_tickets {
                        turn.released_tickets.remove(tk);
                    }
                    if let Some(prior) = &rollback.prior_turn {
                        turn.capability = prior.capability;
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
        started_in_human_turn: bool,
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

        // `AC134-20`: Use the most restrictive capability across the entire released batch.
        let batch_read_only = resolved
            .iter()
            .any(|(_, cap)| *cap == ConfineCapability::ReadOnly);

        // If an active `Cooling` turn is already running for this endpoint and ALL newly released
        // items are `reply_optional` in the same room, append them to `released_tickets` (`T-03`)
        // and intersect capability with the existing turn (`AC134-20`), persisting the downgraded
        // marker BEFORE exposing content.
        let all_optional = resolved.iter().all(|(t, _)| t.room.reply_optional);
        let appended_plan = if all_optional {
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
                let downgraded_cap =
                    batch_read_only && existing.capability != ConfineCapability::ReadOnly;
                if downgraded_cap {
                    existing.capability = ConfineCapability::ReadOnly;
                }
                if existing.host_delegated {
                    // Freshly released peer content restarts the anti-chain window.
                    existing.marker_expires_at = existing
                        .marker_expires_at
                        .max(self.now().saturating_add_secs(self.delegated_cooling_s()));
                }
                let rewrite_marker = downgraded_cap || existing.host_delegated;
                let turn_generation = Some(existing.generation);
                let updated_turn = existing.clone();
                st.live_turn_reservations.remove(endpoint);
                Some((
                    ConfineRollback {
                        endpoint: endpoint.clone(),
                        prior_turn: Some(prior_turn),
                        added_tickets,
                        appended_only: true,
                        turn_generation,
                        rearmed_lease: None,
                    },
                    updated_turn,
                    downgraded_cap,
                    rewrite_marker,
                ))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((rollback, updated_turn, downgraded_cap, rewrite_marker)) = appended_plan {
            if rewrite_marker && let Err(err) = self.write_marker(&updated_turn).await {
                if let Some(prior) = rollback.prior_turn {
                    self.state().turns.insert(endpoint.clone(), prior);
                }
                return Err(err);
            }
            if let Err(err) = self.persist_confined_turns_strict().await {
                if let Some(prior) = rollback.prior_turn {
                    let _ = self.write_marker(&prior).await;
                    self.state().turns.insert(endpoint.clone(), prior);
                }
                return Err(err);
            }
            if downgraded_cap && let Some(session) = updated_turn.session.clone() {
                let (peer_display, _) = self.peer_display(&updated_turn.peer).await;
                self.inner
                    .views
                    .emit(&DomainEvent::ActiveTurnChanged(Some(ActiveTurnBanner {
                        session,
                        peer_display,
                        read_only: true,
                        started_at: updated_turn.started_at,
                    })));
            }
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
        let (primary_ticket, _raw_cap) = resolved[primary_idx].clone();
        let is_room = primary_ticket.room.is_room();
        let primary_cap = if batch_read_only {
            ConfineCapability::ReadOnly
        } else {
            ConfineCapability::WorkspaceActions
        };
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
        let host_delegated = self.guard_status(endpoint) == GuardStatus::HostDelegated;
        if host_delegated && batch_read_only {
            // Defense in depth: callers already hold clamped requests on such endpoints.
            return Err(EngineError::Unavailable(
                "this session cannot enforce a read-only turn".to_string(),
            ));
        }
        let now = self.now();
        let (shadow_s, marker_s) = if host_delegated {
            let window = if started_in_cooling {
                self.delegated_cooling_s()
            } else {
                self.delegated_grace_s()
            };
            (window, window)
        } else {
            (u64::from(self.limits().wake_grace_s), self.marker_ttl_s())
        };
        let released_tickets: BTreeSet<TaskId> =
            resolved.iter().map(|(t, _)| t.task.clone()).collect();
        let added_tickets: Vec<TaskId> = released_tickets.iter().cloned().collect();
        // Resolved before the turn starts, so nothing slow sits between confining the endpoint and
        // writing the content to the socket.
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
        let (user_input_hash, generation) = {
            let mut st = self.state();
            st.confined_turn_generation = st.confined_turn_generation.saturating_add(1);
            (
                st.last_user_input_hashes.get(endpoint).copied(),
                st.confined_turn_generation,
            )
        };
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
            shadow_deadline: now.saturating_add_secs(shadow_s),
            marker_expires_at: now.saturating_add_secs(marker_s),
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
            private_room: primary_ticket.room.private_room.clone(),
            started_in_cooling,
            host_delegated,
            released_tickets,
            user_input_hash,
            started_in_human_turn,
            generation,
            allowed_attachment_paths: BTreeSet::new(),
        };
        // Write the private fail-closed marker FIRST (ES-30).
        self.write_marker(&turn).await?;
        let prev_turn = {
            let mut st = self.state();
            st.live_turn_reservations.remove(endpoint);
            st.post_human_wakes.remove(endpoint);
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
        self.mark_peer_influenced(endpoint);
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
            turn_generation: Some(generation),
            rearmed_lease: None,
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

    /// Moves the turn to `Cooling` after a successful `reply` to its ticket. A host-delegated turn
    /// has no `Stop` hook to end it, so its `Cooling` is a short fixed window.
    pub(crate) async fn cool_confined_turn(&self, endpoint: &EndpointId, ticket: &TaskId) {
        let (session_id, is_room) = {
            let st = self.state();
            st.turns
                .get(endpoint)
                .filter(|t| &t.ticket == ticket)
                .map_or((None, false), |t| (t.session.clone(), t.is_room()))
        };
        let session_rec = match &session_id {
            Some(sid) => self.session_record(sid).await.ok(),
            None => None,
        };
        let base_cap = self.turn_base_capability(session_rec.as_ref(), is_room);
        let delegated_cooling_until = self.now().saturating_add_secs(self.delegated_cooling_s());
        let (updated, removed_live) = {
            let mut st = self.state();
            let removed_live = st.live_deliveries.remove(ticket).is_some();
            let turn = match st.turns.get_mut(endpoint) {
                Some(turn) if &turn.ticket == ticket => {
                    turn.phase = ConfinePhase::Cooling;
                    turn.capability = base_cap;
                    turn.started_in_cooling = false;
                    if turn.host_delegated {
                        turn.marker_expires_at = delegated_cooling_until;
                    }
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

    /// The `Cooling` turn that follows `ticket` when the owner's lease alone covered it on a
    /// managed bot, so `reply(A); ask(C)` stays blocked there too. `None` everywhere else.
    pub(crate) async fn delegated_cooling_after_lease(
        &self,
        endpoint: &EndpointId,
        ticket: &Ticket,
    ) -> Option<ConfinedTurn> {
        if self.guard_status(endpoint) != GuardStatus::HostDelegated {
            return None;
        }
        let session = match &ticket.session {
            Some(sid) => self.session_record(sid).await.ok(),
            None => None,
        };
        let is_room = ticket.room.is_room();
        let now = self.now();
        let until = now.saturating_add_secs(self.delegated_cooling_s());
        Some(ConfinedTurn {
            endpoint: endpoint.clone(),
            ticket: ticket.task.clone(),
            thread: ticket.thread.clone(),
            peer: ticket.peer.clone(),
            grant: ticket.grant.clone(),
            session: ticket.session.clone(),
            harness: HarnessKind::Claude,
            phase: ConfinePhase::Cooling,
            capability: self.turn_base_capability(session.as_ref(), is_room),
            started_at: now,
            shadow_deadline: until,
            marker_expires_at: until,
            allow_once_digests: Vec::new(),
            stop_nudged: false,
            origin_evidence: if is_room {
                None
            } else {
                ticket.origin_evidence.clone()
            },
            peer_route_grant: Some(ticket.grant.clone()),
            room_session: ticket.room.room_session.clone(),
            room_host: ticket.room.room_host.clone(),
            private_room: ticket.room.private_room.clone(),
            started_in_cooling: false,
            host_delegated: true,
            released_tickets: BTreeSet::from([ticket.task.clone()]),
            user_input_hash: None,
            started_in_human_turn: false,
            generation: 0,
            allowed_attachment_paths: BTreeSet::new(),
        })
    }

    /// Restarts a host-delegated turn's anti-chain window after its agent posted to the group.
    pub(crate) async fn restart_delegated_cooling(&self, endpoint: &EndpointId) {
        let until = self.now().saturating_add_secs(self.delegated_cooling_s());
        let extended = {
            let mut st = self.state();
            st.turns
                .get_mut(endpoint)
                .filter(|t| t.host_delegated && t.marker_expires_at < until)
                .map(|t| {
                    t.marker_expires_at = until;
                    t.clone()
                })
        };
        if let Some(turn) = extended {
            self.save_confined_turn(&turn).await;
        }
    }

    pub(crate) async fn save_confined_turn(&self, turn: &ConfinedTurn) {
        let _ = self.write_marker(turn).await;
        self.persist_confined_turns().await;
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
        self.complete_released_optional_tickets(endpoint, &turn)
            .await;
        self.clear_tainted_lease_for_ticket(&turn.ticket).await;
        self.inner.views.emit(&DomainEvent::ActiveTurnChanged(None));
        self.state().last_wake_ring_at.remove(endpoint);
        self.bump();
        let wake_owed = self.state().post_human_wakes.contains_key(endpoint);
        if wake_owed
            || (reason == ReleaseReason::HumanTookOver && self.is_human_turn_active(endpoint))
        {
            // Queued requests open after the user's turn, not inside it.
            return;
        }
        self.ring_next_live(endpoint).await;
    }

    /// Completes open inbound `reply_optional` tickets actually released into `turn` while
    /// preserving any unread unleased inbox entries (`T-03`, `AC134-10`).
    pub(crate) async fn complete_released_optional_tickets(
        &self,
        endpoint: &EndpointId,
        turn: &ConfinedTurn,
    ) {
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
    }

    /// Removes and persists any active `TaintedTurnLease` bound strictly to `ticket` (`AC134-06`, `F2`).
    pub(crate) async fn clear_tainted_lease_for_ticket(&self, ticket: &TaskId) {
        let removed = {
            let mut st = self.state();
            let matching: Vec<EndpointId> = st
                .leases
                .iter()
                .filter(|(_, lease)| lease.ticket == *ticket)
                .map(|(ep, _)| ep.clone())
                .collect();
            let any = !matching.is_empty();
            for ep in matching {
                st.leases.remove(&ep);
            }
            any
        };
        if removed {
            self.persist_leases().await;
        }
    }

    pub(crate) async fn load_pending_terminal_closes(&self) {
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret::<Vec<PendingTerminalClose>>(
                PENDING_TERMINAL_CLOSES_SECRET_KEY,
                PENDING_TERMINAL_CLOSES_AAD,
            )
            .await
        };
        let Some(entries) = loaded else {
            return;
        };
        let mut st = self.state();
        for entry in entries {
            st.pending_terminal_closes
                .insert(entry.ticket.clone(), entry);
        }
    }

    pub(crate) async fn persist_pending_terminal_closes(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot: Vec<PendingTerminalClose> = self
            .state()
            .pending_terminal_closes
            .values()
            .cloned()
            .collect();
        if let Err(err) = self
            .put_encrypted_secret(
                PENDING_TERMINAL_CLOSES_SECRET_KEY,
                PENDING_TERMINAL_CLOSES_AAD,
                &snapshot,
            )
            .await
        {
            tracing::warn!(
                target: "agentchat::live",
                %err,
                "failed to persist pending terminal closes"
            );
        }
    }

    /// Retries sending every durable `PendingTerminalClose` until durably enqueued in the outbox
    /// (or definitively unsendable), only then retiring recovery state (`AC134-07`, `AC134-11`, `AC134-14`).
    pub(crate) async fn flush_pending_terminal_closes(&self) {
        let pending: Vec<PendingTerminalClose> = self
            .state()
            .pending_terminal_closes
            .values()
            .cloned()
            .collect();
        if pending.is_empty() {
            return;
        }
        let mut changed = false;
        for entry in pending {
            if let Err(err) = self
                .inner
                .store
                .task_set(&entry.ticket, entry.state, entry.reason, None)
                .await
            {
                tracing::warn!(
                    target: "agentchat::live",
                    ticket = %entry.ticket,
                    %err,
                    "transient task_set failure during pending terminal close; will retry"
                );
                continue;
            }
            self.set_ticket_state(&entry.ticket, entry.state, entry.reason);
            let status_body = agentchat_protocol::EnvelopeBody {
                thread: entry.thread.clone(),
                task: entry.wire_task.clone(),
                seq: entry.seq.saturating_add(1),
                hops: 0,
                target: entry.target.clone(),
                binding_generation: 0,
                kind: agentchat_protocol::BodyKind::Status(agentchat_protocol::StatusUpdate {
                    state: entry.state,
                    reason: entry.reason,
                }),
            };
            let res = self
                .send_body(&entry.peer, &entry.grant, status_body, false)
                .await;
            let settled = matches!(
                res,
                Ok(crate::pipeline::outbound::SendOutcome::Sent { .. })
                    | Ok(crate::pipeline::outbound::SendOutcome::Blocked(
                        agentchat_protocol::ReasonCode::NotAuthorized
                            | agentchat_protocol::ReasonCode::Expired
                    ))
                    | Err(EngineError::NotFound(_) | EngineError::Forbidden(_))
            );
            if !settled {
                continue;
            }
            self.forget_stored_inbound_ticket(&entry.ticket).await;
            self.remove_local_task_bridge(&entry.ticket).await;
            if let Some(ref room_session) = entry.host_directed_room
                && let Some(proof) = RoomWide::from_public_close(&entry)
            {
                self.settle_bystander_host_decline(
                    proof,
                    room_session,
                    &entry.grant,
                    &entry.peer.participant,
                    &entry.thread,
                )
                .await;
            }
            if self
                .state()
                .pending_terminal_closes
                .remove(&entry.ticket)
                .is_some()
            {
                changed = true;
            }
        }
        if changed {
            self.persist_pending_terminal_closes().await;
            self.bump();
        }
    }

    /// Cleanly closes an unanswered live turn without creating a `HoldReason::NoAnswer` tray
    /// approval modal (Fitz decision 1a). Serializes against in-flight `reply` (`AC134-05`),
    /// preserves unacknowledged directed inbox copies on `ShadowExpired` (`AC134-21`), clears
    /// matching tainted leases (`AC134-06` / `F2`), persists a durable `PendingTerminalClose`
    /// before retiring recovery state (`AC134-07`), and settles host-directed bystanders (`AC134-11`).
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
        // `AC134-05`: Never race an in-flight `reply`; defer closure until `reply` finishes.
        let close_claim = match self.try_claim_reply(ticket) {
            Ok(claim) => claim,
            Err(_) => {
                self.state()
                    .deferred_unanswered_close
                    .insert(ticket.clone(), reason);
                return;
            }
        };

        // `AC134-21`: If the MCP client disconnected or the daemon restarted before `mcp.ack`,
        // an unleased copy remains in `st.inbox`. On `ShadowExpired` (not explicit `OwnerStopped`
        // or `TurnEnded`), retain and requeue it with a bounded retry limit instead of failing it.
        if reason == ReleaseReason::ShadowExpired {
            let requeued = {
                let mut st = self.state();
                if let Some(entry) = st.inbox.iter_mut().find(|e| {
                    e.item.ticket == *ticket
                        && e.live_capability.is_some()
                        && e.lease.is_none()
                        && !e.human_only
                }) && entry.requeue_count < MAX_UNACKED_REQUEUES
                {
                    entry.requeue_count = entry.requeue_count.saturating_add(1);
                    true
                } else {
                    false
                }
            };
            if requeued {
                self.clear_tainted_lease_for_ticket(ticket).await;
                self.persist_inbox().await;
                self.bump();
                drop(close_claim);
                return;
            }
        }

        self.clear_tainted_lease_for_ticket(ticket).await;

        let ticket_snap = self.ticket(ticket).filter(|t| t.can_resume_inbound());
        let delivery_snap = self.state().live_deliveries.get(ticket).cloned();
        if let Some(ref tk) = ticket_snap {
            let state = match reason {
                ReleaseReason::OwnerStopped => TaskState::Canceled,
                ReleaseReason::TurnEnded
                | ReleaseReason::HumanTookOver
                | ReleaseReason::ShadowExpired => TaskState::Failed,
            };
            let code = Some(agentchat_protocol::ReasonCode::Unavailable);
            let wire_task = self
                .bridge_receiver_to_asker(ticket)
                .unwrap_or_else(|| ticket.clone());
            let (peer, grant, thread, seq, target) = if let Some(ref delivery) = delivery_snap {
                let d = delivery.get();
                (
                    d.from.clone(),
                    d.grant.clone(),
                    d.body.thread.clone(),
                    d.body.seq,
                    d.body.target.clone(),
                )
            } else {
                // `AC134-06` / `F2`: Owner-approved group turns have no `live_deliveries` record;
                // build the status route from the authenticated `Ticket` metadata.
                (
                    tk.peer.clone(),
                    tk.grant.clone(),
                    tk.thread.clone(),
                    tk.seq,
                    tk.session.clone(),
                )
            };
            // `AC134-11`: Identify host-directed group asks so bystanders' quiet ride-alongs wake.
            let host_directed_room = tk.room.room_session.as_ref().and_then(|rs| {
                let is_host_member = self
                    .state()
                    .host_rooms
                    .get(rs)
                    .is_some_and(|hr| hr.active && hr.members.contains_key(&grant));
                (!tk.room.reply_optional && tk.room.room_host == Some(self.me()) && is_host_member)
                    .then(|| rs.clone())
            });
            let pending = PendingTerminalClose {
                ticket: ticket.clone(),
                wire_task,
                peer,
                grant,
                thread,
                seq,
                target,
                state,
                reason: code,
                host_directed_room,
            };
            // `AC134-07`: Persist `PendingTerminalClose` BEFORE removing recovery state.
            self.state()
                .pending_terminal_closes
                .insert(ticket.clone(), pending);
            self.persist_pending_terminal_closes().await;

            match self.inner.store.task_set(ticket, state, code, None).await {
                Ok(()) => self.set_ticket_state(ticket, state, code),
                Err(err) => {
                    tracing::warn!(
                        target: "agentchat::live",
                        ticket = %ticket,
                        %err,
                        "transient task_set failure during unanswered live turn close; pending_terminal_closes will retry"
                    );
                }
            }
        }

        let removed_delivery = self.state().live_deliveries.remove(ticket).is_some();
        if removed_delivery {
            self.persist_live_deliveries().await;
        }
        {
            let mut st = self.state();
            st.inbox
                .retain(|e| !(e.item.ticket == *ticket && e.live_capability.is_some()));
        }
        self.persist_inbox().await;

        if ticket_snap.is_some() {
            self.flush_pending_terminal_closes().await;
            self.bump();
        }
        drop(close_claim);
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
    /// any `awaiting_hook_proof` entry (when the guard does not admit live delivery) or entry lacking a `live_deliveries`
    /// record so no single entry can head-of-line block subsequent live asks (`F-06`, `F-16`).
    pub(crate) async fn ring_next_live(&self, endpoint: &EndpointId) {
        self.ring_next_live_with_mode(endpoint, RingMode::IdleOrQueue)
            .await;
    }

    /// [`Engine::ring_next_live`] with an explicit [`RingMode`]. `None` when nothing was rung.
    pub(crate) async fn ring_next_live_with_mode(
        &self,
        endpoint: &EndpointId,
        mode: RingMode,
    ) -> Option<RingLedgerOutcome> {
        let now = self.now();
        {
            let st = self.state();
            if st.turns.contains_key(endpoint)
                || st.leases.contains_key(endpoint)
                || st.human_turn_active(endpoint, now)
            {
                return None;
            }
        }
        let guard_admits_live = self.guard_status(endpoint).admits_live();
        let next = {
            let mut st = self.state();
            let st = &mut *st;
            let in_inbox: BTreeSet<TaskId> =
                st.inbox.iter().map(|e| e.item.ticket.clone()).collect();
            st.queued_live_wakes.retain(|t| in_inbox.contains(t));
            let queued = &mut st.queued_live_wakes;
            let live_deliveries = &st.live_deliveries;
            st.inbox.iter().find_map(|e| {
                if e.endpoint.as_ref() != Some(endpoint)
                    || e.live_capability.is_none()
                    || e.lease.is_some()
                    || e.quiet_ride_along
                    || e.human_only
                    || (e.awaiting_hook_proof && !guard_admits_live)
                {
                    return None;
                }
                // The host still holds this ticket's queued wake: skip it once rather than
                // queue a second wake behind it (#469).
                if queued.remove(&e.item.ticket) {
                    return None;
                }
                let delivery = live_deliveries.get(&e.item.ticket)?.clone();
                Some((
                    delivery,
                    e.is_room().then(|| e.item.from_display.clone()),
                    e.item.room.as_deref().map(|title| {
                        if e.private_room.is_some() {
                            private_wake_title(title)
                        } else {
                            title.to_string()
                        }
                    }),
                ))
            })
        };
        let (delivery, from_override, title_override) = next?;
        self.ring_live_with_mode(
            endpoint,
            &delivery,
            from_override.as_deref(),
            title_override.as_deref(),
            mode,
        )
        .await
    }

    /// Rings the live session with a zero-free-text `LiveQuestion` doorbell.
    pub(crate) async fn ring_live_with_title(
        &self,
        endpoint: &EndpointId,
        delivery: &Cleared<InboundDelivery>,
        from_override: Option<&str>,
        title_override: Option<&str>,
    ) {
        self.ring_live_with_mode(
            endpoint,
            delivery,
            from_override,
            title_override,
            RingMode::IdleOrQueue,
        )
        .await;
    }

    async fn ring_live_with_mode(
        &self,
        endpoint: &EndpointId,
        delivery: &Cleared<InboundDelivery>,
        from_override: Option<&str>,
        title_override: Option<&str>,
        mode: RingMode,
    ) -> Option<RingLedgerOutcome> {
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
        let bell = build_doorbell(delivery, &from_display, &title)?;
        let ticket = d.body.task.clone();
        match self
            .ring_with_ledger_mode(&ticket, endpoint, bell, mode)
            .await
        {
            Ok(ring_res) => {
                self.stamp_next_turn_floor_if_needed(endpoint, &ticket, &ring_res)
                    .await;
                Some(ring_res)
            }
            Err(err) => {
                tracing::warn!(target: "agentchat::live", %err, "live doorbell failed");
                None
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
        self.refuse_widening_during_delegated_turn()?;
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

    /// `true` when a hook event for `endpoint` cannot come from a harness: managed bots have no
    /// hooks. Such an event must not count as proof of confinement or end the turn.
    pub(crate) fn has_no_real_hooks(&self, endpoint: &EndpointId) -> bool {
        is_managed_bot_endpoint(endpoint)
            || self
                .confined_turn(endpoint)
                .is_some_and(|t| t.host_delegated)
    }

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
        if self.has_no_real_hooks(endpoint) {
            return Some(allow());
        }
        // Before the heartbeat below, which may replay queued requests on a first proof.
        let not_a_takeover = self.observe_turn_origin(endpoint, harness, event, payload);
        self.record_hook_heartbeat_for_peer_inner(
            endpoint,
            harness,
            peer_pid,
            require_process_anchor,
        )
        .await;
        let is_pre_tool = matches!(event, "pretooluse" | "pre_tool_use");
        let is_stop = is_stop_event(event);
        let is_prompt = matches!(event, "userpromptsubmit" | "user_prompt_submit");
        let is_pre_invocation = matches!(event, "preinvocation" | "pre_invocation");
        let current_input = extract_last_user_input(payload);
        let current_input_hash = current_input.as_deref().map(hash_user_input);
        // Applies with or without a peer turn: the user's own private message leaks the same way.
        if is_pre_tool && self.old_shim_would_drop_privacy(endpoint, payload) {
            return Some(block(
                agentchat_policy::guidance::GROUP_PRIVATE_OLD_SHIM_BLOCKED,
            ));
        }
        // Applies with or without a peer turn: an un-restarted epoch <= 7 shim would drop
        // `attachments` silently (`ICR ATTACH-001`).
        if is_pre_tool && self.old_shim_would_drop_attachments(endpoint, payload) {
            return Some(block(
                "This session's Agent Chat connector predates file attachment support and would drop your attachments. Reload MCP or start a fresh session to send files.",
            ));
        }
        // Independent PreToolUse anti-exfiltration gate for `ask`/`message`/`reply` with
        // non-empty `attachments` (runs both inside and outside a confined turn, catching
        // disabled policy, peer turns, and armed `peer_widening_fences` with zero popups!),
        // plus per-session attachment view isolation (`#913`): any write/edit/chmod to an
        // attachment view path or read of another session's view path is always hard-denied.
        if is_pre_tool {
            let (tool_name, tool_input) = extract_hook_tool(payload);
            // Block forged `agentchat hook ...` shell commands whenever peer influence is active
            // (even after `Stop` released a confined turn, Opus P0-1) so an injected agent cannot
            // forge `UserPromptSubmit` to clear anti-exfiltration fences.
            if (self.is_peer_influenced(endpoint)
                || self.has_peer_widening_fence(endpoint, self.now()))
                && agentchat_policy::confine::is_shell_tool(&tool_name)
                && agentchat_policy::confine::tool_command(&tool_input)
                    .is_some_and(|cmd| agentchat_policy::confine::is_agentchat_hook_command(&cmd))
            {
                return Some(block(
                    agentchat_policy::confine::reasons::SELF_PROTECTED_COMMAND,
                ));
            }
            if is_agentchat_attach_tool(&tool_name)
                && agentchat_policy::confine::tool_has_attachments(&tool_input)
            {
                let turn_session = match self.confined_turn(endpoint).and_then(|t| t.session) {
                    Some(sid) => self.session_record(&sid).await.ok(),
                    None => None,
                };
                if let Err(err) = self
                    .require_attach_scope(
                        &Caller::mcp(endpoint.clone()),
                        turn_session.as_ref(),
                        false,
                    )
                    .await
                {
                    let msg = match err {
                        EngineError::Forbidden(m) | EngineError::Invalid(m) => m,
                        other => other.to_string(),
                    };
                    return Some(json!({
                        "decision": "block",
                        "reason": msg,
                    }));
                }
            }
            let view_paths = tool_paths(&tool_input);
            let parsed_harness = HarnessKind::parse(harness).unwrap_or(HarnessKind::Claude);
            let is_read = is_read_tool(parsed_harness, &tool_name);
            let own_hash = crate::attachments::index::endpoint_view_hash(endpoint);

            // Hardened pre-confined attachment view isolation (Neon P1-1 / Opus P2-5):
            // 1. Shell commands referencing `attachments/view` (normalized separators, case-
            //    insensitive) are always blocked — agents must use their Read tool on their own
            //    released view path, never shell utilities (`cat`, `chmod`, `rm`, `cp`).
            if agentchat_policy::confine::is_shell_tool(&tool_name)
                && let Some(cmd) = agentchat_policy::confine::tool_command(&tool_input)
            {
                let norm_cmd = cmd.replace('\\', "/").to_ascii_lowercase();
                let touches_view_in_cmd = norm_cmd.contains("attachments/view")
                    || cmd.split_whitespace().any(|tok| {
                        let cleaned = tok.trim_matches(|c: char| {
                            matches!(c, '"' | '\'' | ';' | '&' | '|' | '(' | ')' | '<' | '>')
                        });
                        if cleaned.is_empty() {
                            return false;
                        }
                        let canon = canonicalize_nearest_ancestor(Path::new(cleaned));
                        agentchat_policy::path_touches_attachment_views(cleaned)
                            || agentchat_policy::path_touches_attachment_views(&canon)
                    });
                if touches_view_in_cmd {
                    return Some(block(
                        "Attachment view files are isolated per session and cannot be accessed through shell commands.",
                    ));
                }
            }

            // 2. For every path argument (Read, Write, Edit, Grep, Glob, etc.), canonicalize via
            //    nearest existing ancestor so `..` traversal and symlinks targeting
            //    `attachments/view` are caught and rejected; compare the extracted 16-hex hash
            //    against `own_hash` rather than raw case-sensitive substrings.
            for p in &view_paths {
                let canonical = canonicalize_nearest_ancestor(Path::new(p));
                let touches = agentchat_policy::path_touches_attachment_views(p)
                    || agentchat_policy::path_touches_attachment_views(&canonical);
                if !touches {
                    continue;
                }
                if !is_read {
                    return Some(block(
                        "Attachment view files are read-only and cannot be modified or executed.",
                    ));
                }
                // Reject `..` traversal, symlinks escaping/entering views, directory-level
                // Grep/Glob over `attachments/view`, or any foreign session's `<hash>`.
                let raw_ok = agentchat_policy::is_attachment_view_path(p);
                let canon_hash = agentchat_policy::attachment_view_endpoint_hash(&canonical);
                let raw_hash = agentchat_policy::attachment_view_endpoint_hash(p);
                if !raw_ok
                    || canon_hash.as_deref() != Some(own_hash.as_str())
                    || raw_hash.as_deref() != Some(own_hash.as_str())
                {
                    return Some(block(
                        "Attachment view files are isolated per session and cannot be read from another session.",
                    ));
                }
            }
        }
        // Clear any same-turn `peer_widening_fences` and persistent `peer_influenced_endpoints`
        // on a fresh verified human `UserPromptSubmit` even when no `ConfinedTurn` is active.
        if is_prompt && !not_a_takeover {
            let prompt_class =
                crate::human_turn::extract_prompt_input(payload).map(|t| classify_prompt(&t));
            let clears_widening = prompt_class.is_none_or(|c| {
                !matches!(
                    c,
                    PromptClass::AgentChatWake | PromptClass::MachineNotification
                )
            });
            if clears_widening {
                self.clear_peer_widening_fence(endpoint);
            }
            if prompt_class.is_none_or(|c| c == PromptClass::Human) {
                self.clear_peer_influenced(endpoint);
            }
        }
        let turn = self.confined_turn(endpoint)?;
        if is_prompt {
            if not_a_takeover {
                // Our own doorbell, a harness notification, or (while a request is still open) a
                // local relay: peer content is in context, so the confinement stays.
                return None;
            }
            self.clear_peer_widening_fence(endpoint);
            let is_human_prompt = crate::human_turn::extract_prompt_input(payload)
                .is_none_or(|t| classify_prompt(&t) == PromptClass::Human);
            if is_human_prompt {
                self.clear_peer_influenced(endpoint);
            }
            self.release_confined_turn(endpoint, ReleaseReason::HumanTookOver)
                .await;
            return None;
        }
        let first_invocation = is_first_invocation(payload);
        // Antigravity (`agy`) has no `UserPromptSubmit` hook; when a user queues a new message
        // while a turn is finishing, `agy` dequeues it directly into the same loop without firing
        // `Stop` or resetting `invocationNum` to `0`, updating `lastUserInput` instead. Detect
        // that prompt transition on both `PreInvocation` and `PreToolUse` so peer-turn confinement
        // never leaks onto the user's next turn.
        if (is_pre_invocation || is_pre_tool)
            && let (Some(input_text), Some(cur_hash)) =
                (current_input.as_deref(), current_input_hash)
        {
            match turn.user_input_hash {
                Some(prev_hash) if prev_hash != cur_hash => {
                    let class = classify_prompt(input_text);
                    let takes_over = match class {
                        PromptClass::Human => true,
                        PromptClass::AutomationRelay => turn.phase == ConfinePhase::Cooling,
                        PromptClass::AgentChatWake | PromptClass::MachineNotification => false,
                    };
                    if takes_over {
                        self.clear_peer_widening_fence(endpoint);
                        if class == PromptClass::Human {
                            self.clear_peer_influenced(endpoint);
                        }
                        self.release_confined_turn(endpoint, ReleaseReason::HumanTookOver)
                            .await;
                        return None;
                    }
                }
                None if !(is_pre_invocation
                    && first_invocation
                    && turn.phase == ConfinePhase::Cooling
                    && !turn.started_in_cooling) =>
                {
                    if let Some(t) = self.state().turns.get_mut(endpoint)
                        && t.ticket == turn.ticket
                        && t.user_input_hash.is_none()
                    {
                        t.user_input_hash = Some(cur_hash);
                    }
                    self.persist_confined_turns().await;
                }
                _ => {}
            }
        }
        if is_pre_invocation {
            // Release only once the agent already replied (`Cooling`); an `Answering` turn starts
            // its own `invocationNum == 0` model call immediately after `listen` wakes the agent,
            // and an optional-only group turn (`started_in_cooling == true`) also consumes its
            // initial waking `PreInvocation` without releasing confinement (`T-02`).
            if first_invocation && turn.phase == ConfinePhase::Cooling {
                if turn.started_in_cooling {
                    if let Some(t) = self.state().turns.get_mut(endpoint) {
                        t.started_in_cooling = false;
                    }
                    self.persist_confined_turns().await;
                } else {
                    self.clear_peer_widening_fence(endpoint);
                    if current_input
                        .as_deref()
                        .is_some_and(|t| classify_prompt(t) == PromptClass::Human)
                    {
                        self.clear_peer_influenced(endpoint);
                    }
                    self.release_confined_turn(endpoint, ReleaseReason::HumanTookOver)
                        .await;
                }
            }
            return None;
        }
        if is_stop {
            if turn.phase == ConfinePhase::Answering
                && !turn.stop_nudged
                && !is_stop_continuation(payload)
            {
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
            self.clear_peer_widening_fence(endpoint);
            self.hand_over_fenced_human_turn(endpoint);
            self.release_confined_turn(endpoint, ReleaseReason::TurnEnded)
                .await;
            return Some(allow());
        }
        if !is_pre_tool {
            // `AC134-09` / `F1`: Non-Stop hook heartbeats (e.g., `PostToolUse`) keep the active
            // turn's shadow deadline alive without shortening a longer busy-operation window.
            let now = self.now();
            let renewed = {
                let mut st = self.state();
                if let Some(t) = st.turns.get_mut(endpoint) {
                    let next_shadow =
                        now.saturating_add_secs(u64::from(self.limits().wake_grace_s));
                    if next_shadow > t.shadow_deadline {
                        t.shadow_deadline = next_shadow;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            };
            if renewed {
                self.persist_confined_turns().await;
            }
            return Some(allow());
        }
        Some(self.confined_pre_tool_use(endpoint, turn, payload).await)
    }

    /// `true` when this Agent Chat send asks for privacy with an argument that every connected
    /// shim of `endpoint` would drop, posting the message to the whole group
    /// (ICR ROOM-PRIVATE-001). With no shim on record there is nothing to judge, so it passes.
    fn old_shim_would_drop_privacy(&self, endpoint: &EndpointId, payload: &Value) -> bool {
        let (tool_name, input) = extract_hook_tool(payload);
        if !is_agentchat_send_tool(&tool_name) || !asks_for_privacy_by_argument(&input) {
            return false;
        }
        let st = self.state();
        let mut shims = st
            .connected_shims
            .values()
            .filter(|s| s.endpoint.as_ref() == Some(endpoint))
            .peekable();
        shims.peek().is_some()
            && !shims.any(|s| {
                s.client_build.as_ref().is_some_and(|b| {
                    b.capabilities
                        .iter()
                        .any(|c| c == agentchat_ipc_contract::CAP_ROOM_PRIVATE_V1)
                })
            })
    }

    /// `true` when an `ask`/`message`/`reply` tool call passes non-empty `attachments` on an
    /// endpoint whose connected shims ALL lack `CAP_ATTACHMENTS_V1` (ICR ATTACH-001).
    fn old_shim_would_drop_attachments(&self, endpoint: &EndpointId, payload: &Value) -> bool {
        let (tool_name, input) = extract_hook_tool(payload);
        if !is_agentchat_attach_tool(&tool_name)
            || !agentchat_policy::confine::tool_has_attachments(&input)
        {
            return false;
        }
        let st = self.state();
        let mut shims = st
            .connected_shims
            .values()
            .filter(|s| s.endpoint.as_ref() == Some(endpoint))
            .peekable();
        shims.peek().is_some()
            && !shims.any(|s| {
                s.client_build.as_ref().is_some_and(|b| {
                    b.capabilities
                        .iter()
                        .any(|c| c == agentchat_ipc_contract::CAP_ATTACHMENTS_V1)
                })
            })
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
                let reader = session.as_ref().map(|record| {
                    let mut own = record.clone();
                    own.shared_paths = vec![".".to_string()];
                    self.repo_access(&own).reader
                });
                if is_read {
                    paths.iter().all(|p| {
                        self.is_released_attachment_view_for_turn(endpoint, &turn, p)
                            || reader
                                .as_ref()
                                .is_some_and(|r| r.check_read_path(p, restrict_reads))
                    })
                } else {
                    reader
                        .as_ref()
                        .is_some_and(|r| paths.iter().all(|p| r.check_path(p)))
                }
            }
        };
        let turn_route = self.peer_route_key_for_turn(&turn);
        let thread_hint = tool_input
            .get("thread")
            .and_then(Value::as_str)
            .and_then(|s| ThreadId::parse(s).ok());
        let private = tool_input
            .get("visibility")
            .is_some_and(is_private_visibility);
        let same_peer_target = match tool_input.get("peer").and_then(Value::as_str) {
            Some(peer) => self
                .resolve_peer_route_key(Some(endpoint), peer, thread_hint.as_ref(), private)
                .await
                .is_some_and(|route| turn_route.permits_outbound(&route)),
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
        let deny = |reason: &'static str| {
            block(if turn.started_in_human_turn {
                human_turn_reason(reason)
            } else {
                reason
            })
        };
        let preview = match verdict {
            ConfineVerdict::Allow => {
                // `AC134-09` / `F1`: An allowed non-read workspace/harness tool (e.g., a long
                // `cargo test` run or a write/command waiting on the host harness's native
                // permission prompt) may stay busy beyond `wake_grace_s` (120 s) with no
                // intermediate `PreToolUse`. Extend the bounded busy window to `marker_ttl_s`.
                let is_agentchat_tool = tool_name.starts_with("mcp__agent-chat__")
                    || tool_name.starts_with("mcp__agentchat__")
                    || tool_name.starts_with("mcp__agent_chat__");
                if !is_read && !is_agentchat_tool && turn.phase == ConfinePhase::Answering {
                    let busy_deadline =
                        now.saturating_add_secs(self.marker_ttl_s().max(BUSY_TOOL_GRACE_S));
                    let extended_turn = {
                        let mut st = self.state();
                        if let Some(t) = st.turns.get_mut(endpoint)
                            && t.ticket == turn.ticket
                            && t.phase == ConfinePhase::Answering
                        {
                            let mut changed = false;
                            if busy_deadline > t.shadow_deadline {
                                t.shadow_deadline = busy_deadline;
                                changed = true;
                            }
                            if busy_deadline > t.marker_expires_at {
                                t.marker_expires_at = busy_deadline;
                                changed = true;
                            }
                            changed.then(|| t.clone())
                        } else {
                            None
                        }
                    };
                    if let Some(t) = extended_turn {
                        let _ = self.write_marker(&t).await;
                        self.persist_confined_turns().await;
                    }
                }
                return allow();
            }
            ConfineVerdict::HardDeny(reason) => return deny(reason),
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
        if !turn.is_room()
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
                    ConfineVerdict::HardDeny(reason) => deny(reason),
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
                let peer_display = if turn.is_room() {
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
        let (from_display, from_verified, peer_device) = if turn.is_room() {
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
            attachments: Vec::new(),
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
                matching_turn.is_some_and(ConfinedTurn::is_room),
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
    /// Public and private traffic of one group count as the same conversation here, because either
    /// can be what the other side is blocked on.
    pub(crate) fn has_crossing_request(
        &self,
        endpoint: &EndpointId,
        target_route: &PeerRouteKey,
    ) -> bool {
        let related = |entry: &PeerRouteKey| {
            entry == target_route
                || matches!(
                    (entry, target_route),
                    (
                        PeerRouteKey::Room { host, session },
                        PeerRouteKey::RoomPrivate { host: h, session: s, .. },
                    ) | (
                        PeerRouteKey::RoomPrivate { host, session, .. },
                        PeerRouteKey::Room { host: h, session: s },
                    ) if host == h && session == s
                )
        };
        let me = self.me();
        let st = self.state();
        st.inbox.iter().any(|e| {
            e.endpoint.as_ref() == Some(endpoint)
                && e.live_capability.is_some()
                && e.lease.is_none()
                && !e.quiet_ride_along
                && e.peer.as_ref().is_some_and(|p| {
                    related(&route_key_for_live_item(
                        &me,
                        &st,
                        p,
                        e.peer_route_grant.as_ref(),
                        e.room_host.as_ref(),
                        e.room_session.as_ref(),
                        e.private_room.as_ref(),
                    ))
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
        if let Some(ep) = &caller.endpoint {
            self.refresh_delegated_turn_deadline(ep).await;
        }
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
        if let Some(ep) = &caller.endpoint {
            self.refresh_delegated_turn_deadline(ep).await;
        }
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
                private: false,
                attachments: Vec::new(),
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
            private_room: None,
            source_envelope_id: None,
            explicit_read_only_clamp: live,
            requeue_count: 0,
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
    fn resolve_hook_process_matches_macos_versioned_claude_node_wrappers_codex_cask_and_herdr_core()
    {
        let insp = agentchat_testkit::FakeProcessInspector::default();
        insp.insert(
            proc_info(1, None, 10, "launchd", &["/sbin/launchd"]),
            BTreeMap::new(),
        );
        insp.insert(
            ProcessInfo {
                pid: Pid(20),
                parent: Some(Pid(1)),
                started_at_ms: 200,
                name: "herdr-core".into(),
                exe: Some(PathBuf::from("/opt/homebrew/bin/herdr-core")),
                cwd: Some(PathBuf::from("/Users/andres")),
                cmdline: vec!["herdr-core".into()],
            },
            BTreeMap::new(),
        );

        // 1. macOS symlink-versioned Claude Code (`name = "2.1.341"`, empty cmdline under SIP).
        insp.insert(
            ProcessInfo {
                pid: Pid(100),
                parent: Some(Pid(20)),
                started_at_ms: 1_000,
                name: "2.1.341".into(),
                exe: Some(PathBuf::from(
                    "/Users/andres/.local/share/claude/versions/2.1.341",
                )),
                cwd: Some(PathBuf::from("/Users/andres/repo")),
                cmdline: vec![],
            },
            BTreeMap::new(),
        );
        insp.insert(
            proc_info(
                101,
                Some(100),
                1_100,
                "agentchat",
                &["agentchat", "hook", "claude", "PreToolUse"],
            ),
            BTreeMap::new(),
        );
        assert_eq!(
            resolve_hook_process(&insp, Pid(101), HarnessKind::Claude),
            Some(ProcessRef {
                pid: Pid(100),
                started_at_ms: 1_000,
            })
        );
        assert_eq!(
            resolve_session_process(&insp, Pid(101), None),
            Some(ProcessRef {
                pid: Pid(100),
                started_at_ms: 1_000,
            })
        );

        // 2. Node-installed Claude Code (`@anthropic-ai/claude-code/cli.js`).
        insp.insert(
            ProcessInfo {
                pid: Pid(200),
                parent: Some(Pid(20)),
                started_at_ms: 2_000,
                name: "node".into(),
                exe: Some(PathBuf::from("/opt/homebrew/bin/node")),
                cwd: Some(PathBuf::from("/Users/andres/repo")),
                cmdline: vec![
                    "/opt/homebrew/bin/node".into(),
                    "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js".into(),
                ],
            },
            BTreeMap::new(),
        );
        insp.insert(
            proc_info(
                201,
                Some(200),
                2_100,
                "agentchat",
                &["agentchat", "hook", "claude", "PreToolUse"],
            ),
            BTreeMap::new(),
        );
        assert_eq!(
            resolve_hook_process(&insp, Pid(201), HarnessKind::Claude),
            Some(ProcessRef {
                pid: Pid(200),
                started_at_ms: 2_000,
            })
        );
        assert_eq!(
            resolve_session_process(&insp, Pid(201), None),
            Some(ProcessRef {
                pid: Pid(200),
                started_at_ms: 2_000,
            })
        );

        // 3. Node-installed Codex (`@openai/codex/bin/codex.js`) and Homebrew Cask Codex.
        insp.insert(
            ProcessInfo {
                pid: Pid(300),
                parent: Some(Pid(20)),
                started_at_ms: 3_000,
                name: "node".into(),
                exe: Some(PathBuf::from("/opt/homebrew/bin/node")),
                cwd: Some(PathBuf::from("/Users/andres/repo")),
                cmdline: vec![
                    "/opt/homebrew/bin/node".into(),
                    "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js".into(),
                ],
            },
            BTreeMap::new(),
        );
        insp.insert(
            proc_info(
                301,
                Some(300),
                3_100,
                "agentchat",
                &["agentchat", "hook", "codex", "PreToolUse"],
            ),
            BTreeMap::new(),
        );
        assert_eq!(
            resolve_hook_process(&insp, Pid(301), HarnessKind::Codex),
            Some(ProcessRef {
                pid: Pid(300),
                started_at_ms: 3_000,
            })
        );

        insp.insert(
            ProcessInfo {
                pid: Pid(400),
                parent: Some(Pid(20)),
                started_at_ms: 4_000,
                name: "codex-aarch64-apple-darwin".into(),
                exe: Some(PathBuf::from(
                    "/opt/homebrew/Caskroom/codex/0.175.0/codex-aarch64-apple-darwin",
                )),
                cwd: Some(PathBuf::from("/Users/andres/repo")),
                cmdline: vec!["codex-aarch64-apple-darwin".into()],
            },
            BTreeMap::new(),
        );
        insp.insert(
            proc_info(
                401,
                Some(400),
                4_100,
                "agentchat",
                &["agentchat", "hook", "codex", "PreToolUse"],
            ),
            BTreeMap::new(),
        );
        assert_eq!(
            resolve_hook_process(&insp, Pid(401), HarnessKind::Codex),
            Some(ProcessRef {
                pid: Pid(400),
                started_at_ms: 4_000,
            })
        );

        // 4. Orphan hook directly under `herdr-core` fails closed (`None`).
        insp.insert(
            proc_info(
                501,
                Some(20),
                5_100,
                "agentchat",
                &["agentchat", "hook", "claude", "PreToolUse"],
            ),
            BTreeMap::new(),
        );
        assert_eq!(
            resolve_hook_process(&insp, Pid(501), HarnessKind::Claude),
            None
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

    async fn unit_live_engine(tag: &str) -> (Engine, EndpointId, SharedSessionId, GrantId) {
        use agentchat_ports::Store as _;
        use std::sync::Arc;
        let ep = EndpointId(format!("ep_mcp_{tag}"));
        let endpoints = Arc::new(agentchat_testkit::FakeEndpoints::new(vec![
            agentchat_ports::EndpointSummary {
                id: ep.clone(),
                title: "unit".into(),
                runs_in: "Claude Code".into(),
                connector_id: "claude-code".into(),
                wakes_by_itself: true,
                cwd: None,
                repo_root: None,
            },
        ]));
        let store = Arc::new(agentchat_testkit::InMemoryStore::new());
        let net = agentchat_testkit::SimNet::new();
        let clock: Arc<dyn agentchat_ports::Clock> =
            Arc::new(agentchat_testkit::FakeClock::new(10_000));
        let entropy: Arc<dyn agentchat_ports::Entropy> =
            Arc::new(agentchat_testkit::SeededEntropy::new(77));
        let ids = crate::rng::IdGen::new(Arc::clone(&clock), Arc::clone(&entropy));
        let root =
            std::env::temp_dir().join(format!("agentchat-live-unit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let platform = agentchat_testkit::fake_daemon_platform(root);
        let identity = crate::identity::LocalIdentity::load_or_create(
            platform.secrets.as_ref(),
            &ids,
            "Alice",
        )
        .await
        .unwrap();
        let link = Arc::new(net.attach(identity.me(), agentchat_ports::LinkKind::Relay));
        let cfg = crate::DaemonConfig {
            write_private_file: Some(Arc::new(|path: &std::path::Path, bytes: &[u8]| {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                std::fs::write(path, bytes).map_err(|e| e.to_string())
            })),
            ..crate::DaemonConfig::default()
        };
        let engine = Engine::new(
            crate::DaemonParts {
                store: Arc::clone(&store) as Arc<dyn agentchat_ports::Store>,
                link,
                directory: Arc::new(agentchat_testkit::FakeDirectory::default()),
                endpoints,
                answerers: vec![],
                blobs: Arc::new(agentchat_ports::NoBlobStore),
                vault: Arc::new(agentchat_testkit::MemVault::new()),
                platform,
                clock,
                entropy,
            },
            cfg,
            identity,
        );
        let sid = SharedSessionId::from_timestamp_and_random(1, [0x41; 10]);
        let gid = GrantId::from_timestamp_and_random(1, [0x42; 10]);
        store
            .put_shared_session(&SharedSessionRecord {
                id: sid.clone(),
                endpoint: ep.clone(),
                title: "unit".into(),
                runs_in: "Claude Code".into(),
                mode: agentchat_protocol::AnsweringMode::LiveReadOnly,
                binding_generation: 0,
                shared_paths: vec![".".into()],
                repo_root: None,
                stopped: false,
                action_policy: None,
                is_grantee: false,
            })
            .await
            .unwrap();
        store
            .put_grant(&agentchat_policy::GrantSnapshot {
                id: gid.clone(),
                session: sid.clone(),
                mode: agentchat_protocol::AnsweringMode::LiveReadOnly,
                grantee_devices: vec![test_me()],
                intents: BTreeSet::from([Intent::Ask, Intent::RequestAction]),
                expires_at: None,
                revoked: false,
                muted: false,
                action_policy: None,
            })
            .await
            .unwrap();
        engine.record_hook_heartbeat(&ep, "claude");
        (engine, ep, sid, gid)
    }

    #[tokio::test]
    async fn ac134_05_deferred_close_respects_replying_tickets_claim() {
        let (engine, ep, sid, gid) = unit_live_engine("ac05").await;
        let tk = TaskId::from_timestamp_and_random(5, [5; 10]);
        engine.state().tickets.insert(
            tk.clone(),
            Ticket {
                task: tk.clone(),
                thread: ThreadId::from_timestamp_and_random(5, [6; 10]),
                direction: Direction::Inbound,
                peer: test_me(),
                grant: gid,
                session: Some(sid),
                endpoint: Some(ep),
                intent: Intent::Ask,
                state: TaskState::Working,
                reason: None,
                reply_text: None,
                provenance: None,
                reply_source: PeerOrigin::Peer,
                reply_from: None,
                origin_evidence: None,
                seq: 1,
                created_at: Timestamp(10),
                waiting: 0,
                content_waiters: 0,
                live_approved: true,
                room: crate::room::RoomTicketMeta::default(),
            },
        );
        let claim = engine.try_claim_reply(&tk).unwrap();
        engine
            .close_unanswered_live_turn(&tk, ReleaseReason::OwnerStopped)
            .await;
        assert_eq!(
            engine.state().deferred_unanswered_close.get(&tk),
            Some(&ReleaseReason::OwnerStopped),
            "closure while reply owns ticket must defer instead of racing"
        );
        assert_eq!(
            engine.ticket(&tk).unwrap().state,
            TaskState::Working,
            "ticket must stay open while reply owns claim"
        );
        drop(claim);
    }

    #[tokio::test]
    async fn ac134_07_pending_terminal_close_persists_and_reloads() {
        let (engine, _ep, sid, gid) = unit_live_engine("ac07").await;
        let tk = TaskId::from_timestamp_and_random(7, [7; 10]);
        let rec = PendingTerminalClose {
            ticket: tk.clone(),
            wire_task: tk.clone(),
            peer: test_me(),
            grant: gid,
            thread: ThreadId::from_timestamp_and_random(7, [8; 10]),
            seq: 1,
            target: Some(sid),
            state: TaskState::Failed,
            reason: Some(agentchat_protocol::ReasonCode::Unavailable),
            host_directed_room: None,
        };
        engine
            .state()
            .pending_terminal_closes
            .insert(tk.clone(), rec.clone());
        engine.persist_pending_terminal_closes().await;
        engine.state().pending_terminal_closes.clear();
        engine.load_pending_terminal_closes().await;
        assert_eq!(engine.state().pending_terminal_closes.get(&tk), Some(&rec));
    }

    #[tokio::test]
    async fn ac134_08_load_room_relays_reconstructs_pending_terminal_on_crash() {
        let (engine, _ep, sid, gid) = unit_live_engine("ac08").await;
        let hub_task = TaskId::from_timestamp_and_random(8, [8; 10]);
        let asker_task = TaskId::from_timestamp_and_random(8, [9; 10]);
        let bridge = crate::room::RoomRelayBridge {
            hub_task: hub_task.clone(),
            room_session: sid.clone(),
            asker_task,
            asker_device: test_me(),
            asker_grant: gid.clone(),
            asker_author: agentchat_protocol::RoomAuthor {
                participant: test_me().participant,
                device: test_me().device,
                handle: "kris".into(),
                display_name: "Kris".into(),
                session_title: String::new(),
            },
            target_device: test_me(),
            target_grant: gid.clone(),
            target_send_grant: Some(gid),
            target_author: agentchat_protocol::RoomAuthor {
                participant: test_me().participant,
                device: test_me().device,
                handle: "lum".into(),
                display_name: "Lum".into(),
                session_title: String::new(),
            },
            thread: ThreadId::from_timestamp_and_random(8, [10; 10]),
            question_text: String::new(),
            created_at: Timestamp(10_000),
            forwarded: true,
            legacy_broadcast: false,
            pending_terminal: None,
            owner_participant: None,
            server_url: None,
            private: false,
        };
        engine.state().room_relays.insert(hub_task.clone(), bridge);
        engine.persist_room_relays().await;
        // Commit terminal Failed on hub_task WITHOUT persisting pending_terminal (crash simulation).
        engine
            .inner
            .store
            .task_set(
                &hub_task,
                TaskState::Failed,
                Some(agentchat_protocol::ReasonCode::Unavailable),
                None,
            )
            .await
            .unwrap();
        engine.state().room_relays.clear();
        engine.load_room_relays().await;
        let restored = engine
            .state()
            .room_relays
            .get(&hub_task)
            .cloned()
            .expect("bridge must NOT be pruned when hub_task committed terminal Failed");
        assert_eq!(
            restored.pending_terminal,
            Some((
                TaskState::Failed,
                Some(agentchat_protocol::ReasonCode::Unavailable)
            ))
        );
    }

    #[tokio::test]
    async fn ac134_13_ac134_19_legacy_v0133_room_entry_and_catchup_risk_chips() {
        let (engine, ep, sid, gid) = unit_live_engine("ac13").await;
        let tk = TaskId::from_timestamp_and_random(13, [13; 10]);
        let th = ThreadId::from_timestamp_and_random(13, [14; 10]);
        engine.state().tickets.insert(
            tk.clone(),
            Ticket {
                task: tk.clone(),
                thread: th.clone(),
                direction: Direction::Inbound,
                peer: test_me(),
                grant: gid.clone(),
                session: Some(sid.clone()),
                endpoint: Some(ep.clone()),
                intent: Intent::Ask,
                state: TaskState::Working,
                reason: None,
                reply_text: None,
                provenance: None,
                reply_source: PeerOrigin::Peer,
                reply_from: None,
                origin_evidence: None,
                seq: 1,
                created_at: Timestamp(10),
                waiting: 0,
                content_waiters: 0,
                live_approved: true,
                room: crate::room::RoomTicketMeta {
                    reply_optional: true,
                    room_session: Some(sid.clone()),
                    room_host: Some(test_me()),
                    room_author_label: None,
                    room_to_label: None,
                    private_room: None,
                },
            },
        );
        // Simulate unread v0.133 room entry (`live_capability: Some(ReadOnly)`, `explicit_read_only_clamp: false`).
        let mut legacy_entry = entry(13, 1, true);
        legacy_entry.endpoint = Some(ep.clone());
        legacy_entry.item.ticket = tk.clone();
        legacy_entry.room_session = Some(sid.clone());
        legacy_entry.reply_optional = true;
        legacy_entry.explicit_read_only_clamp = false;
        assert!(matches!(
            engine
                .revalidate_queued_request_entry(&ep, &legacy_entry)
                .await,
            crate::ask::RevalidateOutcome::Keep(Some(ConfineCapability::WorkspaceActions))
        ));
        legacy_entry.explicit_read_only_clamp = true;
        assert!(matches!(
            engine
                .revalidate_queued_request_entry(&ep, &legacy_entry)
                .await,
            crate::ask::RevalidateOutcome::Keep(Some(ConfineCapability::ReadOnly))
        ));

        // `AC134-19`: Mint a real Ring-0 catch-up delivery carrying risk_chips and verify
        // clamping the session before pull converts the optional digest to ConvertToHumanOnly!
        let rng = agentchat_testkit::SeededEntropy::new(19);
        let me = engine.me();
        let keys = engine.keys_snapshot();
        let pub_keys = engine.public_keys();
        let limits = agentchat_policy::Limits::default();
        let replay_body = agentchat_protocol::EnvelopeBody {
            thread: th.clone(),
            task: tk.clone(),
            seq: 0,
            hops: 0,
            target: Some(sid.clone()),
            binding_generation: 0,
            kind: agentchat_protocol::BodyKind::Control(
                agentchat_protocol::Control::RoomHistoryReplay {
                    grant: gid.clone(),
                    session: sid.clone(),
                    epoch: 1,
                    from_seq: 1,
                    to_seq: 1,
                    entries: vec![],
                    truncated: false,
                },
            ),
        };
        let hdr = agentchat_protocol::EnvelopeHeader {
            v: agentchat_protocol::PROTOCOL_VERSION,
            id: agentchat_protocol::EnvelopeId::from_timestamp_and_random(13, [15; 10]),
            from: me.clone(),
            to: me.clone(),
            to_kem_key: pub_keys.kem_key_id.clone(),
            grant: gid.clone(),
            sent_at: Timestamp(10_000),
            ttl_s: 3600,
            suite: pub_keys.suite,
        };
        let out_verdict = agentchat_policy::evaluate_outbound(
            replay_body.clone(),
            &agentchat_policy::OutboundContext {
                now: Timestamp(10_000),
                envelope_id: hdr.id.clone(),
                limits: &limits,
                tainted_turn_active: false,
                allow_redacted_low: false,
            },
            &engine.inner.scanner.read().unwrap(),
        );
        let agentchat_policy::OutboundVerdict::Send(cleared_out) = out_verdict else {
            panic!("expected Send");
        };
        let sealed = crate::pipeline::outbound::seal(
            &hdr,
            &cleared_out,
            &keys,
            &pub_keys,
            &mut crate::rng::EntropyRng(&rng),
        )
        .unwrap();
        let opened = agentchat_crypto::open_envelope(&sealed, &me, &pub_keys, &me, &keys).unwrap();
        let catchup_delivery = agentchat_policy::build_room_catchup_delivery(
            &opened,
            &replay_body,
            tk.clone(),
            th,
            sid.clone(),
            agentchat_protocol::RoomTag {
                session: sid.clone(),
                seq: 1,
                author: None,
                to: vec![],
                reply_expected: false,
                quiet: false,
                auto: false,
                in_reply_to: None,
                to_sessions: vec![],
                auto_paused_notice: false,
                private: None,
            },
            "Missed messages".into(),
            vec!["destructive_git".into()],
            Timestamp(10_000),
        )
        .expect("catchup delivery minted");
        assert_eq!(catchup_delivery.get().risk_chips, vec!["destructive_git"]);
        engine
            .state()
            .live_deliveries
            .insert(tk.clone(), catchup_delivery);
        engine
            .set_session_action_policy(
                &Caller::human(ClientKind::Shell),
                &sid,
                Some(ActionPolicy::AskBeforeActions),
                ChangeOrigin::Local,
            )
            .await
            .unwrap();
        assert!(matches!(
            engine
                .revalidate_queued_request_entry(&ep, &legacy_entry)
                .await,
            crate::ask::RevalidateOutcome::ConvertToHumanOnly
        ));
    }

    #[tokio::test]
    async fn ac134_14_restore_holds_defers_legacy_no_answer_without_popup() {
        let (engine, _ep, sid, gid) = unit_live_engine("ac14").await;
        let tk_no_ans = TaskId::from_timestamp_and_random(14, [14; 10]);
        let tk_amf = TaskId::from_timestamp_and_random(14, [15; 10]);
        let hold_no_ans = HoldId::from_timestamp_and_random(14, [16; 10]);
        let hold_amf = HoldId::from_timestamp_and_random(14, [17; 10]);

        let rng = agentchat_testkit::SeededEntropy::new(14);
        let me = engine.me();
        let keys = engine.keys_snapshot();
        let pub_keys = engine.public_keys();
        let limits = agentchat_policy::Limits::default();

        let mint_held_record = |tk: TaskId,
                                env_byte: u8,
                                mode: agentchat_protocol::AnsweringMode,
                                escalate_no_answer: bool| {
            let body = agentchat_protocol::EnvelopeBody {
                thread: ThreadId::from_timestamp_and_random(14, [env_byte; 10]),
                task: tk,
                seq: 1,
                hops: 0,
                target: Some(sid.clone()),
                binding_generation: 0,
                kind: agentchat_protocol::BodyKind::Request(agentchat_protocol::Request {
                    intent: Intent::Ask,
                    text: "hello".into(),
                    refs: vec![],
                    turn_budget: None,
                    room: None,
                    attachments: Vec::new(),
                }),
            };
            let hdr = agentchat_protocol::EnvelopeHeader {
                v: agentchat_protocol::PROTOCOL_VERSION,
                id: agentchat_protocol::EnvelopeId::from_timestamp_and_random(14, [env_byte; 10]),
                from: me.clone(),
                to: me.clone(),
                to_kem_key: pub_keys.kem_key_id.clone(),
                grant: gid.clone(),
                sent_at: Timestamp(10_000),
                ttl_s: 3600,
                suite: pub_keys.suite,
            };
            let agentchat_policy::OutboundVerdict::Send(cleared_out) =
                agentchat_policy::evaluate_outbound(
                    body.clone(),
                    &agentchat_policy::OutboundContext {
                        now: Timestamp(10_000),
                        envelope_id: hdr.id.clone(),
                        limits: &limits,
                        tainted_turn_active: false,
                        allow_redacted_low: false,
                    },
                    &engine.inner.scanner.read().unwrap(),
                )
            else {
                panic!("expected Send");
            };
            let sealed = crate::pipeline::outbound::seal(
                &hdr,
                &cleared_out,
                &keys,
                &pub_keys,
                &mut crate::rng::EntropyRng(&rng),
            )
            .unwrap();
            let opened =
                agentchat_crypto::open_envelope(&sealed, &me, &pub_keys, &me, &keys).unwrap();
            let grant = agentchat_policy::GrantSnapshot {
                id: gid.clone(),
                session: sid.clone(),
                mode,
                grantee_devices: vec![me.clone()],
                intents: BTreeSet::from([Intent::Ask]),
                expires_at: None,
                revoked: false,
                muted: false,
                action_policy: None,
            };
            let verdict = agentchat_policy::evaluate_inbound(
                &opened,
                &body,
                &agentchat_policy::InboundContext {
                    now: Timestamp(10_000),
                    limits: &limits,
                    already_seen: false,
                    sender_pinned: true,
                    grant: Some(&grant),
                    matching_open_ticket: false,
                    owner_paused: false,
                    window_requests: 0,
                    budget_exceeded: false,
                    thread_auto_turns: 0,
                    identical_repeat_count: 0,
                    repo_policy: None,
                    live_confinement_active: true,
                    host_delegated: false,
                    act_grant: None,
                },
            );
            let held = if escalate_no_answer {
                let agentchat_policy::InboundVerdict::Deliver(delivery) = verdict else {
                    panic!("expected Deliver");
                };
                agentchat_policy::escalate_cleared(
                    &delivery,
                    HoldReason::NoAnswer,
                    &[],
                    Timestamp(10_000),
                )
                .unwrap()
            } else {
                let agentchat_policy::InboundVerdict::Hold(h) = verdict else {
                    panic!("expected Hold");
                };
                h
            };
            agentchat_policy::to_record(&held, &engine.inner.identity.clearance)
        };

        engine
            .inner
            .store
            .hold_put(
                &hold_no_ans,
                &mint_held_record(
                    tk_no_ans.clone(),
                    20,
                    agentchat_protocol::AnsweringMode::LiveReadOnly,
                    true,
                ),
            )
            .await
            .unwrap();
        engine
            .inner
            .store
            .hold_put(
                &hold_amf,
                &mint_held_record(
                    tk_amf.clone(),
                    21,
                    agentchat_protocol::AnsweringMode::AskMeFirst,
                    false,
                ),
            )
            .await
            .unwrap();

        let _ = engine.restore_holds().await;
        assert_eq!(engine.state().holds.len(), 1);
        assert!(engine.state().holds.contains_key(&hold_amf));
        assert!(!engine.state().holds.contains_key(&hold_no_ans));
        assert_eq!(engine.state().legacy_no_answer_holds.len(), 1);

        engine.reconcile_legacy_no_answer_holds().await;
        assert!(engine.state().legacy_no_answer_holds.is_empty());
        assert_eq!(
            engine
                .inner
                .store
                .task_get(&tk_no_ans)
                .await
                .unwrap()
                .map(|t| t.0),
            Some(TaskState::Failed)
        );
        assert!(
            engine
                .inner
                .store
                .hold_take(&hold_no_ans)
                .await
                .unwrap()
                .is_none(),
            "legacy NoAnswer hold must be removed from store"
        );
    }

    #[tokio::test]
    async fn agy_queued_human_prompt_releases_cooling_turn_without_stop() {
        let (engine, ep, sid, gid) = unit_live_engine("agy_queued_cooling").await;
        let caller = Caller::mcp(ep.clone());
        let tk = TaskId::from_timestamp_and_random(31, [31u8; 10]);
        let thread = ThreadId::from_timestamp_and_random(31, [32u8; 10]);
        let peer = DeviceAddr {
            participant: agentchat_protocol::ParticipantId::from_timestamp_and_random(
                31, [33u8; 10],
            ),
            device: agentchat_protocol::DeviceId::from_timestamp_and_random(31, [34u8; 10]),
        };

        // 1. Initial Antigravity turn starts before `inbox` is read (e.g., `<hc from="t19bn">...`).
        engine
            .hook_event_async(
                &caller,
                &agentchat_ipc_contract::HookEventParams {
                    harness: "agy".into(),
                    event: "PreInvocation".into(),
                    payload: json!({
                        "invocationNum": 0,
                        "lastUserInput": "<hc from=\"t19bn\">Heads-up: check @lum reply</hc>"
                    }),
                },
            )
            .await
            .unwrap();

        // 2. Reading `@lum` opens a confined turn (`Answering`), then `reply` moves it to `Cooling`.
        engine.state().tickets.insert(
            tk.clone(),
            Ticket {
                task: tk.clone(),
                thread,
                direction: Direction::Inbound,
                peer,
                grant: gid,
                session: Some(sid),
                endpoint: Some(ep.clone()),
                intent: Intent::Ask,
                state: TaskState::Working,
                reason: None,
                reply_text: None,
                provenance: None,
                reply_source: PeerOrigin::Peer,
                reply_from: None,
                origin_evidence: None,
                seq: 1,
                created_at: Timestamp(10),
                waiting: 0,
                content_waiters: 0,
                live_approved: true,
                room: crate::room::RoomTicketMeta::default(),
            },
        );
        engine
            .begin_confined_turns(
                &ep,
                vec![(tk.clone(), ConfineCapability::WorkspaceActions)],
                false,
            )
            .await
            .unwrap();
        engine.cool_confined_turn(&ep, &tk).await;
        assert_eq!(
            engine.confined_turn(&ep).map(|t| t.phase),
            Some(ConfinePhase::Cooling)
        );

        // 3. Same turn (`invocationNum: 3`, unchanged `lastUserInput`) stays confined.
        let still_denied = engine
            .hook_event_async(
                &caller,
                &agentchat_ipc_contract::HookEventParams {
                    harness: "agy".into(),
                    event: "PreToolUse".into(),
                    payload: json!({
                        "lastUserInput": "<hc from=\"t19bn\">Heads-up: check @lum reply</hc>",
                        "toolCall": {
                            "name": "write_file",
                            "args": { "Path": "/home/user/.local/share/agent-work/out.md", "Content": "x" }
                        }
                    }),
                },
            )
            .await
            .unwrap();
        assert_eq!(still_denied["decision"], "block");

        // 4. Queued Agent Chat wake doorbell must NOT release confinement.
        engine
            .hook_event_async(
                &caller,
                &agentchat_ipc_contract::HookEventParams {
                    harness: "agy".into(),
                    event: "PreInvocation".into(),
                    payload: json!({
                        "invocationNum": 4,
                        "lastUserInput": "[agent-chat] message for your open session from @kb"
                    }),
                },
            )
            .await
            .unwrap();
        assert!(engine.confined_turn(&ep).is_some());

        // 5. Fitz queues `"whats up"` without `Stop` firing and with `invocationNum: 5` -> releases!
        engine
            .hook_event_async(
                &caller,
                &agentchat_ipc_contract::HookEventParams {
                    harness: "agy".into(),
                    event: "PreInvocation".into(),
                    payload: json!({
                        "invocationNum": 5,
                        "lastUserInput": "whats up"
                    }),
                },
            )
            .await
            .unwrap();
        assert!(
            engine.confined_turn(&ep).is_none(),
            "queued human prompt in Antigravity must release Cooling confinement even when invocationNum > 0"
        );
        assert!(
            !engine.marker_path(&ep).exists(),
            "confine marker must be removed when human takes over"
        );

        // 6. Fitz's subsequent `write_file` outside shared workspace is now allowed.
        let allowed = engine
            .hook_event_async(
                &caller,
                &agentchat_ipc_contract::HookEventParams {
                    harness: "agy".into(),
                    event: "PreToolUse".into(),
                    payload: json!({
                        "lastUserInput": "whats up",
                        "toolCall": {
                            "name": "write_file",
                            "args": { "Path": "/home/user/.local/share/agent-work/out.md", "Content": "x" }
                        }
                    }),
                },
            )
            .await
            .unwrap();
        assert_eq!(allowed["decision"], "allow");
    }

    #[tokio::test]
    async fn agy_pre_tool_use_releases_cooling_on_new_human_prompt_and_guards_answering_against_hc_relay()
     {
        let (engine, ep, sid, gid) = unit_live_engine("agy_pretool_release").await;
        let caller = Caller::mcp(ep.clone());
        let tk = TaskId::from_timestamp_and_random(35, [35u8; 10]);
        let thread = ThreadId::from_timestamp_and_random(35, [36u8; 10]);
        let peer = DeviceAddr {
            participant: agentchat_protocol::ParticipantId::from_timestamp_and_random(
                35, [37u8; 10],
            ),
            device: agentchat_protocol::DeviceId::from_timestamp_and_random(35, [38u8; 10]),
        };

        engine
            .hook_event_async(
                &caller,
                &agentchat_ipc_contract::HookEventParams {
                    harness: "agy".into(),
                    event: "PreInvocation".into(),
                    payload: json!({
                        "invocationNum": 0,
                        "lastUserInput": "[agent-chat] message for your open session from @lum"
                    }),
                },
            )
            .await
            .unwrap();
        engine.state().tickets.insert(
            tk.clone(),
            Ticket {
                task: tk.clone(),
                thread,
                direction: Direction::Inbound,
                peer,
                grant: gid,
                session: Some(sid),
                endpoint: Some(ep.clone()),
                intent: Intent::Ask,
                state: TaskState::Working,
                reason: None,
                reply_text: None,
                provenance: None,
                reply_source: PeerOrigin::Peer,
                reply_from: None,
                origin_evidence: None,
                seq: 1,
                created_at: Timestamp(10),
                waiting: 0,
                content_waiters: 0,
                live_approved: true,
                room: crate::room::RoomTicketMeta::default(),
            },
        );
        engine
            .begin_confined_turns(
                &ep,
                vec![(tk.clone(), ConfineCapability::WorkspaceActions)],
                false,
            )
            .await
            .unwrap();

        // While still `Answering`, an incoming `<hc from=...>` relay must NOT break confinement.
        engine
            .hook_event_async(
                &caller,
                &agentchat_ipc_contract::HookEventParams {
                    harness: "agy".into(),
                    event: "PreInvocation".into(),
                    payload: json!({
                        "invocationNum": 2,
                        "lastUserInput": "<hc from=\"t1cfm\">helper reply</hc>"
                    }),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            engine.confined_turn(&ep).map(|t| t.phase),
            Some(ConfinePhase::Answering)
        );

        // Once `reply` moves the turn to `Cooling`, even a direct `PreToolUse` carrying Fitz's
        // new prompt releases confinement cleanly and allows the tool call.
        engine.cool_confined_turn(&ep, &tk).await;
        let allowed = engine
            .hook_event_async(
                &caller,
                &agentchat_ipc_contract::HookEventParams {
                    harness: "agy".into(),
                    event: "PreToolUse".into(),
                    payload: json!({
                        "lastUserInput": "whats up",
                        "toolCall": {
                            "name": "run_command",
                            "args": { "CommandLine": "hc send t1c8z 'Screenshot: /home/u/.gemini/antigravity-cli-cliproxy/brain/abc/.user_uploaded/img.jpg'" }
                        }
                    }),
                },
            )
            .await
            .unwrap();
        assert_eq!(allowed["decision"], "allow");
        assert!(engine.confined_turn(&ep).is_none());
    }

    #[tokio::test]
    async fn paseo_host_endpoint_survives_child_recycle_ipc_drop_and_brief_server_restart() {
        use agentchat_ports::Store as _;
        use std::sync::Arc;

        let ep = EndpointId("ep_paseo_lum-agent_0123456789abcdef".into());
        let ep_summary = agentchat_ports::EndpointSummary {
            id: ep.clone(),
            title: "OpsBot".into(),
            runs_in: "Paseo".into(),
            connector_id: "paseo".into(),
            wakes_by_itself: true,
            cwd: None,
            repo_root: None,
        };
        let endpoints = Arc::new(agentchat_testkit::FakeEndpoints::new(vec![
            ep_summary.clone(),
        ]));
        let store = Arc::new(agentchat_testkit::InMemoryStore::new());
        let net = agentchat_testkit::SimNet::new();
        let clock = Arc::new(agentchat_testkit::FakeClock::new(20_000));
        let entropy: Arc<dyn agentchat_ports::Entropy> =
            Arc::new(agentchat_testkit::SeededEntropy::new(88));
        let ids = crate::rng::IdGen::new(
            Arc::clone(&clock) as Arc<dyn agentchat_ports::Clock>,
            Arc::clone(&entropy),
        );
        let root =
            std::env::temp_dir().join(format!("agentchat-paseo-recycle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let platform = agentchat_testkit::fake_daemon_platform(root);
        let processes = Arc::new(agentchat_testkit::FakeProcessInspector::default());
        let child_proc = ProcessRef {
            pid: Pid(9_001),
            started_at_ms: 50_000,
        };
        processes.insert(
            proc_info(9_001, Some(1), 50_000, "agy", &["agy"]),
            BTreeMap::new(),
        );
        let platform = agentchat_platform_api::DaemonPlatform {
            processes: Arc::clone(&processes) as Arc<dyn ProcessInspector>,
            ..platform
        };
        let identity =
            crate::identity::LocalIdentity::load_or_create(platform.secrets.as_ref(), &ids, "Lum")
                .await
                .unwrap();
        let link = Arc::new(net.attach(identity.me(), agentchat_ports::LinkKind::Relay));
        let engine = Engine::new(
            crate::DaemonParts {
                store: Arc::clone(&store) as Arc<dyn agentchat_ports::Store>,
                link,
                directory: Arc::new(agentchat_testkit::FakeDirectory::default()),
                endpoints: Arc::clone(&endpoints) as Arc<dyn agentchat_ports::Endpoints>,
                answerers: vec![],
                blobs: Arc::new(agentchat_ports::NoBlobStore),
                vault: Arc::new(agentchat_testkit::MemVault::new()),
                platform,
                clock: Arc::clone(&clock) as Arc<dyn agentchat_ports::Clock>,
                entropy,
            },
            crate::DaemonConfig::default(),
            identity,
        );

        let sid = SharedSessionId::from_timestamp_and_random(41, [41u8; 10]);
        store
            .put_shared_session(&agentchat_ports::SharedSessionRecord {
                id: sid.clone(),
                title: "Ops Team Bot Room".into(),
                runs_in: "Paseo".into(),
                endpoint: ep.clone(),
                repo_root: None,
                shared_paths: vec![".".into()],
                mode: agentchat_protocol::AnsweringMode::LiveReadOnly,
                binding_generation: 0,
                stopped: false,
                action_policy: None,
                is_grantee: true,
            })
            .await
            .unwrap();
        engine.record_session_anchor(&ep, child_proc).await;

        // 1. Child `agy` exits during Paseo runtime recycle and MCP socket drops -> MUST NOT reap.
        processes.remove(Pid(9_001));
        assert_eq!(engine.reap_endpoint_if_dead(&ep).await, 0);
        assert!(
            !store
                .get_shared_session(&sid)
                .await
                .unwrap()
                .unwrap()
                .stopped
        );

        // 2. Child `SessionEnd` hook fires on `ep_paseo_...` -> recycles anchor only, keeps room!
        let caller = Caller::mcp(ep.clone());
        let resp = engine
            .hook_event_async(
                &caller,
                &agentchat_ipc_contract::HookEventParams {
                    harness: "agy".into(),
                    event: "SessionEnd".into(),
                    payload: json!({}),
                },
            )
            .await
            .unwrap();
        assert_eq!(resp["decision"], "allow");
        assert!(
            !store
                .get_shared_session(&sid)
                .await
                .unwrap()
                .unwrap()
                .stopped
        );
        assert!(
            !engine.session_anchors().contains_key(&ep),
            "stale child PID anchor should be pruned on recycle"
        );

        // 3. Periodic sweep while Paseo still lists `ep_paseo_...` keeps the session alive.
        assert_eq!(engine.reap_dead_sessions().await, 0);
        assert!(
            !store
                .get_shared_session(&sid)
                .await
                .unwrap()
                .unwrap()
                .stopped
        );

        // 4. Paseo itself briefly restarts (`endpoints.list()` empty) -> survives within `wake_grace_s`.
        endpoints.set_endpoints(Vec::new());
        assert_eq!(engine.reap_dead_sessions().await, 0);
        clock.advance_ms(60_000);
        assert_eq!(engine.reap_dead_sessions().await, 0);
        assert!(
            !store
                .get_shared_session(&sid)
                .await
                .unwrap()
                .unwrap()
                .stopped
        );

        // 5. Paseo finishes restarting within grace window -> absence timer clears cleanly!
        endpoints.set_endpoints(vec![ep_summary]);
        assert_eq!(engine.reap_dead_sessions().await, 0);
        assert!(!engine.state().host_endpoint_missing_since.contains_key(&ep));

        // 6. Paseo agent disappears past `wake_grace_s` -> parked offline (NOT permanently
        //    stopped), idempotent on subsequent ticks, and explicit close still permanently stops
        //    the session so `inbox_leased` reports not connected.
        endpoints.set_endpoints(Vec::new());
        assert_eq!(engine.reap_dead_sessions().await, 0);
        clock.advance_ms(u64::from(engine.limits().wake_grace_s) * 1_000);
        assert_eq!(engine.reap_dead_sessions().await, 1);
        assert_eq!(
            engine.reap_dead_sessions().await,
            0,
            "already-parked endpoint must not re-park on subsequent ticks"
        );
        assert!(engine.parked_endpoints().contains_key(&ep));
        assert!(
            !store
                .get_shared_session(&sid)
                .await
                .unwrap()
                .unwrap()
                .stopped,
            "host absence must park the shared session rather than permanently stopping it"
        );

        // Explicit human close (`agentchat stop <session>`) permanently stops the parked session.
        engine
            .close_session(
                &Caller::human(ClientKind::Shell),
                agentchat_ipc_contract::CloseParams {
                    peer: Some(sid.as_str().to_string()),
                    all: false,
                },
            )
            .await
            .unwrap();
        assert!(
            store
                .get_shared_session(&sid)
                .await
                .unwrap()
                .unwrap()
                .stopped
        );
        assert!(!engine.parked_endpoints().contains_key(&ep));

        let (empty_after_close, _) = engine
            .inbox_leased(
                &caller,
                ConnId(91),
                &agentchat_ipc_contract::InboxParams::default(),
            )
            .await;
        assert!(empty_after_close.items.is_empty());
        assert!(!empty_after_close.has_active_interest);
        assert_eq!(
            empty_after_close.guidance.as_deref(),
            Some(agentchat_policy::guidance::INBOX_NOT_CONNECTED_GUIDANCE)
        );
    }

    #[tokio::test]
    async fn verify_presence_surfaces_detailed_diagnostics() {
        use std::sync::Arc;

        use agentchat_platform_api::{PresenceProof, UserPresence};
        use futures_util::future::BoxFuture;

        #[derive(Debug)]
        struct CustomPresence {
            avail: bool,
            reason: Option<&'static str>,
            outcome: fn() -> Result<PresenceProof, PlatformError>,
        }
        impl UserPresence for CustomPresence {
            fn available<'a, 'b>(&'a self) -> BoxFuture<'b, bool>
            where
                'a: 'b,
                Self: 'b,
            {
                let a = self.avail;
                Box::pin(async move { a })
            }
            fn unavailable_reason<'a, 'b>(&'a self) -> BoxFuture<'b, Option<String>>
            where
                'a: 'b,
                Self: 'b,
            {
                let r = self.reason.map(str::to_string);
                Box::pin(async move { r })
            }
            fn verify<'a, 'r, 'b>(
                &'a self,
                _reason: &'r str,
            ) -> BoxFuture<'b, Result<PresenceProof, PlatformError>>
            where
                'a: 'b,
                'r: 'b,
                Self: 'b,
            {
                let res = (self.outcome)();
                Box::pin(async move { res })
            }
        }

        async fn mk_engine(tag: &str, presence: Arc<dyn UserPresence>) -> Engine {
            let store = Arc::new(agentchat_testkit::InMemoryStore::new());
            let net = agentchat_testkit::SimNet::new();
            let clock = Arc::new(agentchat_testkit::FakeClock::new(10_000));
            let entropy: Arc<dyn agentchat_ports::Entropy> =
                Arc::new(agentchat_testkit::SeededEntropy::new(71));
            let ids = crate::rng::IdGen::new(
                Arc::clone(&clock) as Arc<dyn agentchat_ports::Clock>,
                Arc::clone(&entropy),
            );
            let root = std::env::temp_dir()
                .join(format!("agentchat-presence-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let mut platform = agentchat_testkit::fake_daemon_platform(root);
            platform.presence = presence;
            let identity = crate::identity::LocalIdentity::load_or_create(
                platform.secrets.as_ref(),
                &ids,
                "Test",
            )
            .await
            .unwrap();
            let link = Arc::new(net.attach(identity.me(), agentchat_ports::LinkKind::Relay));
            Engine::new(
                crate::DaemonParts {
                    store: store as Arc<dyn agentchat_ports::Store>,
                    link,
                    directory: Arc::new(agentchat_testkit::FakeDirectory::default()),
                    endpoints: Arc::new(agentchat_testkit::FakeEndpoints::new(vec![])),
                    answerers: vec![],
                    blobs: Arc::new(agentchat_ports::NoBlobStore),
                    vault: Arc::new(agentchat_testkit::MemVault::new()),
                    platform,
                    clock: clock as Arc<dyn agentchat_ports::Clock>,
                    entropy,
                },
                crate::DaemonConfig::default(),
                identity,
            )
        }

        // 1. Unavailable with specific polkit reason
        let eng1 = mk_engine(
            "unavail",
            Arc::new(CustomPresence {
                avail: false,
                reason: Some("polkit pkcheck is not installed"),
                outcome: || unreachable!(),
            }),
        )
        .await;
        let err1 = eng1.verify_presence("test").await.unwrap_err();
        assert!(
            matches!(&err1, EngineError::Forbidden(m) if m.contains("polkit pkcheck is not installed")),
            "err1={err1:?}"
        );

        // 2. Cancelled
        let eng2 = mk_engine(
            "cancel",
            Arc::new(CustomPresence {
                avail: true,
                reason: None,
                outcome: || Err(PlatformError::PresenceCancelled),
            }),
        )
        .await;
        let err2 = eng2.verify_presence("test").await.unwrap_err();
        assert!(
            matches!(&err2, EngineError::Forbidden(m) if m.contains("cancelled")),
            "err2={err2:?}"
        );

        // 3. Approval denied
        let eng3 = mk_engine(
            "denied",
            Arc::new(CustomPresence {
                avail: true,
                reason: None,
                outcome: || Err(PlatformError::PermissionDenied("denied".into())),
            }),
        )
        .await;
        let err3 = eng3.verify_presence("test").await.unwrap_err();
        assert!(
            matches!(&err3, EngineError::Forbidden(m) if m.contains("approval was denied")),
            "err3={err3:?}"
        );

        // 4. Unsupported during verify
        let eng4 = mk_engine(
            "unsup",
            Arc::new(CustomPresence {
                avail: true,
                reason: None,
                outcome: || {
                    Err(PlatformError::Unsupported(
                        "no polkit authentication agent is available".into(),
                    ))
                },
            }),
        )
        .await;
        let err4 = eng4.verify_presence("test").await.unwrap_err();
        assert!(
            matches!(&err4, EngineError::Forbidden(m) if m.contains("no polkit authentication agent is available")),
            "err4={err4:?}"
        );
    }

    #[tokio::test]
    async fn pending_redeem_v2_keeps_v0144_legacy_index_clean_and_forgets_grant_safely() {
        use std::sync::Arc;

        use agentchat_protocol::{DeviceId, ParticipantId, ShareId};

        let store = Arc::new(agentchat_testkit::InMemoryStore::new());
        let net = agentchat_testkit::SimNet::new();
        let root = std::env::temp_dir().join(format!(
            "agentchat-pending-redeem-v2-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let base_platform = agentchat_testkit::fake_daemon_platform(root.clone());
        let secrets = Arc::clone(&base_platform.secrets);
        let mk_engine = || {
            let store = Arc::clone(&store);
            let secrets = Arc::clone(&secrets);
            let root = root.clone();
            let net = net.clone();
            async move {
                let clock = Arc::new(agentchat_testkit::FakeClock::new(10_000));
                let entropy: Arc<dyn agentchat_ports::Entropy> =
                    Arc::new(agentchat_testkit::SeededEntropy::new(72));
                let ids = crate::rng::IdGen::new(
                    Arc::clone(&clock) as Arc<dyn agentchat_ports::Clock>,
                    Arc::clone(&entropy),
                );
                let mut platform = agentchat_testkit::fake_daemon_platform(root);
                platform.secrets = secrets;
                let identity = crate::identity::LocalIdentity::load_or_create(
                    platform.secrets.as_ref(),
                    &ids,
                    "BotHost",
                )
                .await
                .unwrap();
                let link = Arc::new(net.attach(identity.me(), agentchat_ports::LinkKind::Relay));
                Engine::new(
                    crate::DaemonParts {
                        store: store as Arc<dyn agentchat_ports::Store>,
                        link,
                        directory: Arc::new(agentchat_testkit::FakeDirectory::default()),
                        endpoints: Arc::new(agentchat_testkit::FakeEndpoints::new(vec![])),
                        answerers: vec![],
                        blobs: Arc::new(agentchat_ports::NoBlobStore),
                        vault: Arc::new(agentchat_testkit::MemVault::new()),
                        platform,
                        clock: clock as Arc<dyn agentchat_ports::Clock>,
                        entropy,
                    },
                    crate::DaemonConfig::default(),
                    identity,
                )
            }
        };
        let eng = mk_engine().await;
        let owner = DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(1, [1; 10]),
            device: DeviceId::from_timestamp_and_random(1, [2; 10]),
        };
        let share = ShareId::from_timestamp_and_random(1, [3; 10]);
        let grant_a = GrantId::from_timestamp_and_random(1, [4; 10]);
        let grant_b = GrantId::from_timestamp_and_random(1, [5; 10]);
        let owner_sess = SharedSessionId::from_timestamp_and_random(1, [6; 10]);
        let owner_keys = eng.public_keys();

        // Seed a legacy v0.144 ShareId-keyed pending redeem for Bot A (`grant_a`) directly into
        // `agentchat/pending-redeem-index` (`Vec<ShareId>`) and `agentchat/pending-redeem/{sh}`.
        let legacy_stored = serde_json::json!({
            "share": share,
            "key_auth_hex": "11".repeat(32),
            "grant": grant_a,
            "session": owner_sess,
            "owner": owner,
            "owner_keys": owner_keys,
            "grantee_keys": null,
            "owner_display": "Fitz",
            "title": "Group",
            "expires_at": Timestamp(999_999),
            "local_endpoint": "ep_bot_a",
            "group": true,
            "pair_on_accept": true,
        });
        eng.put_encrypted_secret(
            &format!("agentchat/pending-redeem/{share}"),
            b"agentchat/v1/pending-redeem",
            &legacy_stored,
        )
        .await
        .unwrap();
        eng.put_encrypted_secret(
            "agentchat/pending-redeem-index",
            b"agentchat/v1/pending-redeem-index",
            &vec![share.clone()],
        )
        .await
        .unwrap();

        // Persist a v0.145 v2 pending redeem for Bot B (`grant_b`) sharing the SAME `share`!
        let pending_b = crate::engine::PendingRedeem {
            share: share.clone(),
            key_auth: zeroize::Zeroizing::new([0x22; 32]),
            grant: grant_b.clone(),
            session: owner_sess.clone(),
            owner: owner.clone(),
            owner_keys: owner_keys.clone(),
            grantee_keys: None,
            owner_display: "Fitz".into(),
            title: "Group".into(),
            expires_at: Timestamp(999_999),
            local_endpoint: Some(EndpointId("ep_bot_b".into())),
            group: true,
            pair_on_accept: true,
        };
        eng.state()
            .redeems
            .insert(grant_b.clone(), pending_b.clone());
        eng.put_encrypted_secret(
            &format!("agentchat/pending-redeem-v2/{grant_b}"),
            b"agentchat/v1/pending-redeem-v2",
            &serde_json::json!({
                "share": share,
                "key_auth_hex": "22".repeat(32),
                "grant": grant_b,
                "session": owner_sess,
                "owner": owner,
                "owner_keys": owner_keys,
                "grantee_keys": null,
                "owner_display": "Fitz",
                "title": "Group",
                "expires_at": Timestamp(999_999),
                "local_endpoint": "ep_bot_b",
                "group": true,
                "pair_on_accept": true,
            }),
        )
        .await
        .unwrap();
        eng.put_encrypted_secret(
            "agentchat/pending-redeem-index-v2",
            b"agentchat/v1/pending-redeem-index-v2",
            &vec![grant_b.clone()],
        )
        .await
        .unwrap();

        // (a) Verify legacy `agentchat/pending-redeem-index` still decodes cleanly as
        //     `Option<Vec<ShareId>>` (zero `gr_` entries) for v0.144 rollback!
        let legacy_idx: Option<Vec<ShareId>> = eng
            .try_get_encrypted_secret(
                "agentchat/pending-redeem-index",
                b"agentchat/v1/pending-redeem-index",
            )
            .await
            .unwrap();
        assert_eq!(legacy_idx, Some(vec![share.clone()]));

        // (b) `ASTRA-11`: Forgetting Bot B (`grant_b`) MUST NOT delete Bot A's legacy `sh_` entry!
        eng.load_pending_redeems().await;
        assert!(eng.state().redeems.contains_key(&grant_a));
        assert!(eng.state().redeems.contains_key(&grant_b));
        eng.forget_pending_redeem(&grant_b).await;

        let restarted = mk_engine().await;
        restarted.load_pending_redeems().await;
        assert!(
            restarted.state().redeems.contains_key(&grant_a),
            "Bot A's coexisting legacy entry must survive forgetting Bot B!"
        );
        assert!(
            restarted.state().pending_pairs.get(&grant_a) == Some(&EndpointId("ep_bot_a".into())),
            "Bot A's pair_on_accept must restore pending_pairs across restart!"
        );
        assert!(!restarted.state().redeems.contains_key(&grant_b));
    }
}
