#![forbid(unsafe_code)]

//! Frozen Ring-0 local NDJSON JSON-RPC 2.0 IPC contract & Law L9 capability matrix.
//!
//! Enforces zero caller-session parameters on all MCP tool request structs (`FindPeerParams`,
//! `ShareSessionParams`, `CloseSessionParams`, `AskParams`, `ReplyParams`, `InboxParams`,
//! `TicketStatusParams`, `ListenParams`, `ConnectParams`, `ReadSharedParams`, `SearchSharedParams`)
//! and live wake IPC params (`WaitParams`, `AckParams`). Action-policy changes are reserved for
//! local human surfaces: `McpShim` and `Hook` can never call `share.set_action_policy` or
//! `account.set_action_policy` (an agent can never widen its own permissions).

use std::collections::BTreeMap;

use agentchat_policy::{DoorbellKind, InboxItemKind, OwnerDecision, PeerOrigin};
use agentchat_protocol::{
    ActionPolicy, AnsweringMode, ContentRef, DeviceId, HoldId, Intent, ParticipantId, Provenance,
    ReasonCode, SharedSessionId, TaskId, TaskState, ThreadId, Timestamp,
};
use agentchat_viewmodel::{Screen, ViewIntent, ViewSnapshot};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const IPC_VERSION: u16 = 1;
pub const IPC_VERSION_MIN: u16 = 1;
pub const IPC_VERSION_MAX: u16 = 1;

/// Negotiated client capability: understands daemon-supplied `guidance` and `preamble_*` fields.
pub const CAP_DAEMON_GUIDANCE_V1: &str = "daemon_guidance_v1";
/// Negotiated client capability: supports description-only `mcp.guidance` refresh + `list_changed`.
pub const CAP_TOOL_CATALOG_V1: &str = "tool_catalog_v1";
/// Negotiated client capability: safely downgrades unknown future `DoorbellKind` variants locally.
pub const CAP_DOORBELL_FALLBACK_V1: &str = "doorbell_fallback_v1";
/// Negotiated client capability: handles `daemon.restarting` JSON-RPC notifications cleanly.
pub const CAP_RESTARTING_NOTIF_V1: &str = "restarting_notif_v1";

/// Caller identity class attested by local IPC handshake + OS peer credentials (Law L9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    McpShim,
    Cli,
    Shell,
    View,
    Popup,
    Hook,
}

impl ClientKind {
    #[must_use]
    pub const fn is_human_surface(self) -> bool {
        matches!(self, Self::Shell | Self::View | Self::Popup)
    }
}

/// Canonical JSON-RPC method names over local IPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
pub enum IpcMethod {
    #[serde(rename = "daemon.hello")]
    DaemonHello,
    #[serde(rename = "daemon.status")]
    DaemonStatus,
    #[serde(rename = "daemon.doctor")]
    DaemonDoctor,
    #[serde(rename = "view.subscribe")]
    ViewSubscribe,
    #[serde(rename = "view.dispatch")]
    ViewDispatch,
    #[serde(rename = "mcp.find_peer")]
    McpFindPeer,
    #[serde(rename = "mcp.share_session")]
    McpShareSession,
    #[serde(rename = "mcp.ask")]
    McpAsk,
    #[serde(rename = "mcp.reply")]
    McpReply,
    #[serde(rename = "mcp.inbox")]
    McpInbox,
    #[serde(rename = "mcp.status")]
    McpStatus,
    #[serde(rename = "mcp.wait")]
    McpWait,
    #[serde(rename = "mcp.ack")]
    McpAck,
    #[serde(rename = "share.open")]
    ShareOpen,
    #[serde(rename = "share.revoke")]
    ShareRevoke,
    #[serde(rename = "share.set_mode")]
    ShareSetMode,
    #[serde(rename = "approval.decide")]
    ApprovalDecide,
    #[serde(rename = "plugin.trust")]
    PluginTrust,
    #[serde(rename = "setup.set_server")]
    SetupSetServer,
    #[serde(rename = "setup.start_login")]
    SetupStartLogin,
    #[serde(rename = "setup.sign_out")]
    SetupSignOut,
    #[serde(rename = "hook.event")]
    HookEvent,
    #[serde(rename = "mcp.connect")]
    McpConnect,
    #[serde(rename = "mcp.read_shared")]
    McpReadShared,
    #[serde(rename = "mcp.search_shared")]
    McpSearchShared,
    #[serde(rename = "share.set_action_policy")]
    ShareSetActionPolicy,
    #[serde(rename = "account.set_action_policy")]
    AccountSetActionPolicy,
    #[serde(rename = "account.set_read_scope")]
    AccountSetReadScope,
    #[serde(rename = "account.settings")]
    AccountSettings,
    #[serde(rename = "mcp.close_session")]
    McpCloseSession,
    #[serde(rename = "device.list")]
    DeviceList,
    #[serde(rename = "device.confirm_own")]
    DeviceConfirmOwn,
    #[serde(rename = "device.forget_own")]
    DeviceForgetOwn,
    #[serde(rename = "mcp.guidance")]
    McpGuidance,
    #[serde(rename = "daemon.prepare_restart")]
    DaemonPrepareRestart,
    #[serde(rename = "daemon.shutdown")]
    DaemonShutdown,
}

/// Pure Law L9 capability check matching PLAN.md §4.7.
#[must_use]
pub const fn method_allowed(client: ClientKind, method: IpcMethod, is_tty: bool) -> bool {
    match method {
        IpcMethod::DaemonHello | IpcMethod::DaemonStatus => true,
        IpcMethod::DaemonDoctor => matches!(
            client,
            ClientKind::Cli | ClientKind::Shell | ClientKind::View | ClientKind::Popup
        ),
        IpcMethod::ViewSubscribe | IpcMethod::ViewDispatch => match client {
            ClientKind::Shell | ClientKind::View | ClientKind::Popup => true,
            ClientKind::Cli => is_tty,
            ClientKind::McpShim | ClientKind::Hook => false,
        },
        IpcMethod::McpFindPeer | IpcMethod::McpAsk | IpcMethod::McpInbox | IpcMethod::McpStatus => {
            matches!(client, ClientKind::McpShim | ClientKind::Cli)
        }
        IpcMethod::McpWait | IpcMethod::McpAck => {
            matches!(client, ClientKind::McpShim | ClientKind::Hook)
        }
        IpcMethod::McpShareSession => match client {
            ClientKind::McpShim | ClientKind::Shell | ClientKind::View | ClientKind::Popup => true,
            ClientKind::Cli => is_tty,
            ClientKind::Hook => false,
        },
        IpcMethod::McpReply => match client {
            ClientKind::McpShim | ClientKind::Popup => true,
            ClientKind::Cli => is_tty,
            ClientKind::Shell | ClientKind::View | ClientKind::Hook => false,
        },
        IpcMethod::ShareOpen | IpcMethod::ShareRevoke => !matches!(client, ClientKind::Hook),
        IpcMethod::ShareSetMode => match client {
            ClientKind::McpShim | ClientKind::Shell | ClientKind::View | ClientKind::Popup => true,
            ClientKind::Cli => is_tty,
            ClientKind::Hook => false,
        },
        IpcMethod::ApprovalDecide
        | IpcMethod::PluginTrust
        | IpcMethod::SetupSetServer
        | IpcMethod::SetupStartLogin
        | IpcMethod::SetupSignOut => match client {
            ClientKind::Shell | ClientKind::View | ClientKind::Popup => true,
            ClientKind::Cli => is_tty,
            ClientKind::McpShim | ClientKind::Hook => false,
        },
        IpcMethod::HookEvent => matches!(client, ClientKind::Hook),
        IpcMethod::McpConnect | IpcMethod::McpCloseSession => !matches!(client, ClientKind::Hook),
        IpcMethod::McpReadShared | IpcMethod::McpSearchShared => {
            matches!(client, ClientKind::McpShim)
        }
        IpcMethod::ShareSetActionPolicy
        | IpcMethod::AccountSetActionPolicy
        | IpcMethod::AccountSetReadScope => match client {
            ClientKind::Shell | ClientKind::View | ClientKind::Popup => true,
            ClientKind::Cli => is_tty,
            ClientKind::McpShim | ClientKind::Hook => false,
        },
        IpcMethod::DeviceList | IpcMethod::AccountSettings => matches!(
            client,
            ClientKind::Cli | ClientKind::Shell | ClientKind::View | ClientKind::Popup
        ),
        IpcMethod::DeviceConfirmOwn => match client {
            ClientKind::Shell | ClientKind::View | ClientKind::Popup => true,
            ClientKind::Cli => is_tty,
            ClientKind::McpShim | ClientKind::Hook => false,
        },
        IpcMethod::DeviceForgetOwn => matches!(
            client,
            ClientKind::Cli | ClientKind::Shell | ClientKind::View | ClientKind::Popup
        ),
        IpcMethod::McpGuidance => matches!(client, ClientKind::McpShim | ClientKind::Cli),
        IpcMethod::DaemonPrepareRestart | IpcMethod::DaemonShutdown => matches!(
            client,
            ClientKind::Cli | ClientKind::Shell | ClientKind::View | ClientKind::Popup
        ),
    }
}

/// Allowlisted environment markers captured by `agentchat-mcp` for `SessionGraph` binding.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ShimContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub markers: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: u64,
    pub method: String,
    #[serde(default)]
    #[ts(type = "unknown")]
    pub params: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(type = "unknown | null")]
    pub data: Option<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(type = "unknown | null")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct JsonRpcNotification {
    pub jsonrpc: String,
    pub method: String,
    #[ts(type = "unknown")]
    pub params: serde_json::Value,
}

/// Client build & negotiated capability metadata sent in `daemon.hello` (ICR SELF-UPDATE-001).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ClientBuildInfo {
    pub release: String,
    #[serde(default)]
    pub shim_epoch: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

/// Mechanical restart urgency for a connected MCP shim session (ICR SELF-UPDATE-001).
/// Unknown future variants deserialize cleanly to [`ShimRestartLevel::None`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum ShimRestartLevel {
    #[default]
    None,
    Recommended,
    Required,
}

impl<'de> Deserialize<'de> for ShimRestartLevel {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(match raw.as_str() {
            "recommended" => Self::Recommended,
            "required" => Self::Required,
            _ => Self::None,
        })
    }
}

/// Daemon build, boot identity, epoch policy, and guidance digest returned in `daemon.hello`
/// (ICR SELF-UPDATE-001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DaemonBuildInfo {
    pub release: String,
    pub boot_id: String,
    pub shim_epoch: u32,
    pub min_recommended_shim_epoch: u32,
    pub min_required_shim_epoch: u32,
    pub guidance_rev: String,
    #[serde(default)]
    pub restart_level: ShimRestartLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_reason: Option<String>,
}

/// Summary of one live connected MCP shim reported by `daemon.status` (ICR SELF-UPDATE-001).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ConnectedShimSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    #[serde(default)]
    pub shim_epoch: u32,
    #[serde(default)]
    pub stale: bool,
    #[serde(default)]
    pub restart_level: ShimRestartLevel,
}

/// Static Ring-0 daemon-authoritative guidance catalog returned by `mcp.guidance`
/// (ICR SELF-UPDATE-001; description-only tool overrides, zero schema/annotation mutation).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct GuidanceBundle {
    pub daemon_version: String,
    pub guidance_rev: String,
    pub reply_guidance: String,
    pub listen_hint: String,
    pub preamble_own_open: String,
    pub preamble_own_closed: String,
    pub preamble_peer_open: String,
    pub preamble_peer_closed: String,
    #[serde(default)]
    pub tool_descriptions: BTreeMap<String, String>,
}

/// Result of `daemon.prepare_restart` (ICR SELF-UPDATE-001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct PrepareRestartResult {
    pub ready: bool,
    pub active_confined_turns: u32,
    pub pending_holds: u32,
    pub active_waits: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Parameters for `daemon.shutdown` (ICR SELF-UPDATE-001).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DaemonShutdownParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_ms: Option<u32>,
}

/// Result of `daemon.shutdown` (ICR SELF-UPDATE-001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DaemonShutdownResult {
    pub accepted: bool,
    pub draining_ms: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct HelloParams {
    pub client: ClientKind,
    pub ipc_version: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_contract: Option<u16>,
    pub cookie: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub popup_token: Option<String>,
    #[serde(default)]
    pub tty: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shim: Option<ShimContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_build: Option<ClientBuildInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct HelloResult {
    pub ipc_version: u16,
    pub view_contract: u16,
    pub bound_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_build: Option<DaemonBuildInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DaemonStatusResult {
    pub running: bool,
    pub connected: bool,
    pub server_url: Option<String>,
    pub active_sessions: u32,
    pub pending_holds: u32,
    pub paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connected_shims: Vec<ConnectedShimSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ViewSubscribeParams {
    pub screens: Vec<Screen>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ViewDispatchParams {
    pub intent: ViewIntent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ViewSnapshotNotification {
    pub snapshot: ViewSnapshot,
}

// --- 6 MCP Tools (ZERO caller-session argument on any param struct — Law L9!) ---

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct FindPeerParams {
    pub query: String,
}

/// Active (non-revoked) computer/device linked to a participant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct PeerDeviceSummary {
    pub name: String,
    pub os: String,
    pub online: bool,
}

/// Accepted shared session belonging to a participant that this device can `ask`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct PeerSharedSessionSummary {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    pub session: SharedSessionId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct PeerSummary {
    pub participant: ParticipantId,
    pub handle: String,
    pub display_name: String,
    pub online: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<PeerDeviceSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_sessions: Vec<PeerSharedSessionSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct FindPeerResult {
    pub peers: Vec<PeerSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ShareSessionParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_participant: Option<ParticipantId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<AnsweringMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_s: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ShareSessionResult {
    pub session: SharedSessionId,
    pub share_url: String,
    pub mode: AnsweringMode,
    pub wakes_by_itself: bool,
    #[serde(default)]
    pub wake: WakePath,
    #[serde(default)]
    pub has_active_interest: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AskParams {
    pub peer: String,
    pub text: String,
    #[serde(default = "default_ask_intent")]
    pub intent: Intent,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread: Option<ThreadId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<ContentRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_s: Option<u32>,
    /// Optional shared turn budget for this conversation ("up to 15 turns between the two of
    /// you"), clamped to `Limits::max_auto_round_trips_per_thread`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_budget: Option<u16>,
}

const fn default_ask_intent() -> Intent {
    Intent::Ask
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AskResult {
    pub ticket: TaskId,
    pub thread: ThreadId,
    pub state: TaskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<ReasonCode>,
    #[serde(default)]
    pub wake: WakePath,
    #[serde(default)]
    pub has_active_interest: bool,
    /// Automatic turns left on this thread's budget (when a budget applies).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turns_remaining: Option<u16>,
    /// Receiver-attested origin tier of `reply_text` (defaults fail-closed to `Peer`).
    #[serde(default)]
    pub reply_source: PeerOrigin,
    /// Daemon-authored sender label for `reply_text`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preamble_own: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preamble_peer: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ReplyParams {
    pub ticket: TaskId,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<ContentRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ReplyResult {
    pub ticket: TaskId,
    pub state: TaskState,
    pub redactions: u32,
    #[serde(default)]
    pub wake: WakePath,
    #[serde(default)]
    pub has_active_interest: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct InboxParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default)]
    pub include_notes: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TaskId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct InboxItem {
    pub ticket: TaskId,
    pub thread: ThreadId,
    pub from_display: String,
    pub intent: Intent,
    /// Sanitized unframed peer text (framed once by `agentchat-mcp` via `frame_peer_message`).
    pub framed_text: String,
    pub received_at: Timestamp,
    /// Automatic turns left on this thread's budget (when a budget applies).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turns_remaining: Option<u16>,
    /// Receiver-attested origin tier (defaults fail-closed to `Peer`).
    #[serde(default)]
    pub source: PeerOrigin,
    /// Optional daemon-attested peer computer name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_device: Option<String>,
    /// Distinguishes inbound requests, async replies, peer informs, and daemon-authored notices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_kind: Option<InboxItemKind>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct InboxResult {
    pub items: Vec<InboxItem>,
    #[serde(default)]
    pub wake: WakePath,
    #[serde(default)]
    pub has_active_interest: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preamble_own: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preamble_peer: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct TicketStatusParams {
    pub ticket: TaskId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct TicketStatusResult {
    pub ticket: TaskId,
    pub thread: ThreadId,
    pub state: TaskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<ReasonCode>,
    /// Receiver-attested origin tier of `reply_text` (defaults fail-closed to `Peer`).
    #[serde(default)]
    pub reply_source: PeerOrigin,
    /// Daemon-authored sender label for `reply_text`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preamble_own: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preamble_peer: Option<String>,
}

// --- Live MCP Wakeup Types (ZERO caller-session args — Law L9!) ---

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema, TS,
)]
#[serde(rename_all = "snake_case")]
pub enum ListenerKind {
    /// Tool call held open by harness (SEP-2663 Task or client-backgrounded `listen`).
    ToolResult,
    /// Harness push channel (`notifications/claude/channel`). Daemon returns ZERO items (L6).
    Channel,
    /// Harness background hook process. Daemon returns ZERO items (L6).
    HookRewake,
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS,
)]
#[serde(rename_all = "snake_case")]
pub enum WakePath {
    /// Native agent or enclosing host door wakes this session without model action.
    Native,
    /// Live MCP listener is currently parked or waking this session.
    Listening,
    /// No active wake path; messages wait in inbox until next turn.
    #[default]
    NextTurn,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(transparent)]
pub struct DeliveryId(pub String);

/// Tool parameter struct for MCP `listen` tool — ZERO caller-session args (Law L9).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ListenParams {
    #[serde(default)]
    pub include_notes: bool,
}

/// IPC params for `mcp.wait` — ZERO caller-session args (Law L9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct WaitParams {
    /// Optional outbound ticket owned by the calling PID-bound endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TaskId>,
    pub kind: ListenerKind,
    /// Requested wait seconds; clamped by daemon to `Limits::listen_max_s`.
    pub max_wait_s: u32,
    #[serde(default)]
    pub include_notes: bool,
}

/// Daemon-authored wake line (`text` is strictly `Doorbell::render()`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct WakeNotice {
    pub kind: DoorbellKind,
    pub ticket: TaskId,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum WaitResult {
    /// Ready to deliver. For `ToolResult`, `items` remain leased until `mcp.ack`.
    /// For `Channel` / `HookRewake`, `items` is ALWAYS empty (Law L6).
    Ready {
        delivery: DeliveryId,
        notices: Vec<WakeNotice>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        items: Vec<InboxItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ticket: Option<Box<TicketStatusResult>>,
        #[serde(default)]
        has_active_interest: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guidance: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preamble_own: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preamble_peer: Option<String>,
    },
    /// `max_wait_s` elapsed with no event.
    Timeout,
    /// Endpoint has no active owner share and no open outbound ticket.
    Idle,
    /// Replaced by a newer listener of equal or higher priority.
    Superseded,
    /// Tainted-turn lease active; answer `ticket` with `reply` before listening again.
    Busy { ticket: TaskId },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AckParams {
    pub delivery: DeliveryId,
}

// --- Management / Human Surface / Hook Params ---

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ShareOpenParams {
    pub url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ShareRevokeParams {
    pub session: SharedSessionId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ShareSetModeParams {
    pub session: SharedSessionId,
    pub mode: AnsweringMode,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ApprovalDecideParams {
    pub hold: HoldId,
    pub decision: OwnerDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_reply: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_code: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct PluginTrustParams {
    pub publisher: String,
    pub sha256_hex: String,
}

// --- AUTO-LIVE-001: bidirectional connect, read-only shared repo tools, action policies ---

/// `connect` MCP tool / `mcp.connect`: opens a share link AND pairs this session back so both
/// sides can start conversations over one grant. ZERO caller-session args (Law L9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ConnectParams {
    pub url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ConnectResult {
    /// This device's paired local session (`S_B`).
    pub session: SharedSessionId,
    /// The owner's shared session (`S_A`).
    pub peer_session: SharedSessionId,
    pub peer_display: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_device: Option<String>,
    /// `true` once this side registered its paired session and sent `SessionConnect`.
    pub bidirectional: bool,
    /// Receiver-attested origin tier of the connected session (defaults fail-closed to `Peer`).
    #[serde(default)]
    pub peer_source: PeerOrigin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
}

/// `close_session` MCP tool params — ZERO caller-session args (Law L9).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct CloseSessionParams {
    /// Optional peer name, computer name, or shared session title to close/disconnect.
    /// Omit to close all active shares and connections for this session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
}

/// IPC params for `mcp.close_session` — ZERO caller-session args (Law L9).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct CloseParams {
    /// Optional peer name, computer name, session title, share ID, or session ID to close.
    /// Omit to close active shares and connections for the calling session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// Close every active share and peer connection on this computer (CLI / human surfaces only;
    /// refused for MCP agents under Law L9).
    #[serde(default)]
    pub all: bool,
}

/// One shared session or peer connection closed by `mcp.close_session`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ClosedSessionSummary {
    pub session: SharedSessionId,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_display: Option<String>,
    /// `owner` (stopped sharing your session) or `guest` (disconnected from a peer's session).
    pub role: String,
}

/// Result of `mcp.close_session` / `close_session` MCP tool.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct CloseSessionResult {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub closed_sessions: Vec<ClosedSessionSummary>,
    #[serde(default)]
    pub notified_peers: u32,
    pub summary: String,
    #[serde(default)]
    pub has_active_interest: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
}

/// `read_shared` MCP tool: read-only file read through the session's jailed `RepoReader`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ReadSharedParams {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ReadSharedResult {
    pub path: String,
    pub content: String,
    pub commit: String,
}

/// `search_shared` MCP tool: read-only literal search through the jailed `RepoReader`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct SearchSharedParams {
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_matches: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct SearchSharedMatch {
    pub path: String,
    pub line: u32,
    pub excerpt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct SearchSharedResult {
    pub matches: Vec<SearchSharedMatch>,
}

/// `share.set_action_policy` (local human surfaces only). `None` = inherit account default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ShareSetActionPolicyParams {
    pub session: SharedSessionId,
    pub policy: Option<ActionPolicy>,
}

/// `account.set_action_policy` (local human surfaces only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AccountSetActionPolicyParams {
    pub allow_own_computer_actions: bool,
}

/// `account.set_read_scope` (local human surfaces only).
///
/// `false` (default, 1a): delegate non-fenced external reads to the host harness's permission
/// policy while keeping hard fences on secrets, credentials, harness configs, and Agent Chat state.
/// `true` (opt-in, 1b): restrict peer-turn reads strictly to the active workspace (plus verified
/// harness tool-output spill files).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AccountSetReadScopeParams {
    pub restrict_reads_to_workspace: bool,
}

/// `account.settings` response (read-only account safety toggles on this computer).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AccountSettingsResult {
    pub allow_own_computer_actions: bool,
    pub restrict_reads_to_workspace: bool,
}

/// `device.confirm_own` (local human surfaces / TTY CLI only, Law L8 & L9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DeviceConfirmOwnParams {
    pub device: DeviceId,
    pub safety_number: String,
}

/// `device.forget_own` (local human surfaces / CLI only; tightens freely, never MCP/Hook).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DeviceForgetOwnParams {
    pub device: DeviceId,
}

/// Summary of another device under this account and its local own-computer confirmation state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct OwnDeviceSummary {
    pub device: DeviceId,
    pub name: String,
    pub os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_number: Option<String>,
    pub pinned: bool,
    pub confirmed: bool,
    pub online: bool,
    pub revoked: bool,
}

/// Result of `device.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DeviceListResult {
    pub this_device: DeviceId,
    pub this_device_name: String,
    pub this_safety_number: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<OwnDeviceSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct HookEventParams {
    pub harness: String,
    pub event: String,
    #[serde(default)]
    #[ts(type = "unknown")]
    pub payload: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_shim_cannot_approve_or_trust_plugins() {
        assert!(!method_allowed(
            ClientKind::McpShim,
            IpcMethod::ApprovalDecide,
            true
        ));
        assert!(!method_allowed(
            ClientKind::McpShim,
            IpcMethod::PluginTrust,
            true
        ));
        assert!(method_allowed(
            ClientKind::Popup,
            IpcMethod::ApprovalDecide,
            false
        ));
        assert!(!method_allowed(
            ClientKind::Cli,
            IpcMethod::ApprovalDecide,
            false
        ));
        assert!(method_allowed(
            ClientKind::Cli,
            IpcMethod::ApprovalDecide,
            true
        ));
    }

    #[test]
    fn mcp_wait_and_ack_allowed_only_for_mcp_shim_and_hook() {
        let all_clients = [
            ClientKind::McpShim,
            ClientKind::Cli,
            ClientKind::Shell,
            ClientKind::View,
            ClientKind::Popup,
            ClientKind::Hook,
        ];
        for method in [IpcMethod::McpWait, IpcMethod::McpAck] {
            for client in all_clients {
                let expected = matches!(client, ClientKind::McpShim | ClientKind::Hook);
                assert_eq!(
                    method_allowed(client, method, false),
                    expected,
                    "{client:?} non-tty {method:?}"
                );
                assert_eq!(
                    method_allowed(client, method, true),
                    expected,
                    "{client:?} tty {method:?}"
                );
            }
        }
    }

    const ALL_CLIENTS: [ClientKind; 6] = [
        ClientKind::McpShim,
        ClientKind::Cli,
        ClientKind::Shell,
        ClientKind::View,
        ClientKind::Popup,
        ClientKind::Hook,
    ];

    #[test]
    fn agents_and_hooks_can_never_change_action_policies() {
        for method in [
            IpcMethod::ShareSetActionPolicy,
            IpcMethod::AccountSetActionPolicy,
            IpcMethod::AccountSetReadScope,
        ] {
            for tty in [false, true] {
                assert!(!method_allowed(ClientKind::McpShim, method, tty));
                assert!(!method_allowed(ClientKind::Hook, method, tty));
                assert!(method_allowed(ClientKind::Shell, method, tty));
                assert!(method_allowed(ClientKind::View, method, tty));
                assert!(method_allowed(ClientKind::Popup, method, tty));
                assert_eq!(method_allowed(ClientKind::Cli, method, tty), tty);
            }
        }
    }

    #[test]
    fn connect_and_shared_repo_tools_capability_matrix() {
        for client in ALL_CLIENTS {
            for tty in [false, true] {
                assert_eq!(
                    method_allowed(client, IpcMethod::McpConnect, tty),
                    client != ClientKind::Hook,
                    "{client:?} connect"
                );
                assert_eq!(
                    method_allowed(client, IpcMethod::McpCloseSession, tty),
                    client != ClientKind::Hook,
                    "{client:?} close_session"
                );
                for m in [IpcMethod::McpReadShared, IpcMethod::McpSearchShared] {
                    assert_eq!(
                        method_allowed(client, m, tty),
                        client == ClientKind::McpShim,
                        "{client:?} {m:?}"
                    );
                }
            }
        }
        for (method, wire) in [
            (IpcMethod::McpConnect, "mcp.connect"),
            (IpcMethod::McpCloseSession, "mcp.close_session"),
            (IpcMethod::McpReadShared, "mcp.read_shared"),
            (IpcMethod::McpSearchShared, "mcp.search_shared"),
            (IpcMethod::ShareSetActionPolicy, "share.set_action_policy"),
            (
                IpcMethod::AccountSetActionPolicy,
                "account.set_action_policy",
            ),
        ] {
            assert_eq!(serde_json::to_value(method).unwrap(), wire);
        }
    }

    #[test]
    fn new_mcp_param_schemas_have_zero_caller_session_fields() {
        let forbidden = [
            "session",
            "endpoint",
            "caller",
            "pid",
            "from_session",
            "source_session",
            "endpoint_id",
            "my_session",
            "caller_session",
        ];
        for (name, schema) in [
            ("ConnectParams", schemars::schema_for!(ConnectParams)),
            (
                "CloseSessionParams",
                schemars::schema_for!(CloseSessionParams),
            ),
            ("CloseParams", schemars::schema_for!(CloseParams)),
            ("ReadSharedParams", schemars::schema_for!(ReadSharedParams)),
            (
                "SearchSharedParams",
                schemars::schema_for!(SearchSharedParams),
            ),
            ("AskParams", schemars::schema_for!(AskParams)),
        ] {
            let val = serde_json::to_value(schema).unwrap_or_default();
            if let Some(props) = val.get("properties").and_then(|v| v.as_object()) {
                for key in props.keys() {
                    assert!(
                        !forbidden.iter().any(|bad| key.eq_ignore_ascii_case(bad)),
                        "{name} must not carry caller-session field `{key}`"
                    );
                }
            }
        }
    }

    #[test]
    fn turn_budget_fields_are_optional_on_the_wire() {
        let ask: AskParams =
            serde_json::from_value(serde_json::json!({"peer": "bob", "text": "hi"})).unwrap();
        assert_eq!(ask.turn_budget, None);
        assert!(
            serde_json::to_value(&ask)
                .unwrap()
                .get("turn_budget")
                .is_none()
        );
        let item: InboxItem = serde_json::from_value(serde_json::json!({
            "ticket": TaskId::from_timestamp_and_random(1, [1; 10]),
            "thread": ThreadId::from_timestamp_and_random(1, [2; 10]),
            "from_display": "Bob",
            "intent": "ask",
            "framed_text": "x",
            "received_at": 1
        }))
        .unwrap();
        assert_eq!(item.turns_remaining, None);
    }

    #[test]
    fn live_wake_param_schemas_have_zero_caller_session_fields() {
        let forbidden = [
            "session",
            "endpoint",
            "caller",
            "pid",
            "from_session",
            "source_session",
            "endpoint_id",
        ];
        for (name, schema) in [
            ("WaitParams", schemars::schema_for!(WaitParams)),
            ("AckParams", schemars::schema_for!(AckParams)),
            ("ListenParams", schemars::schema_for!(ListenParams)),
        ] {
            let val = serde_json::to_value(schema).unwrap_or_default();
            if let Some(props) = val.get("properties").and_then(|v| v.as_object()) {
                for key in props.keys() {
                    let lower = key.to_ascii_lowercase();
                    assert!(
                        !forbidden.iter().any(|bad| lower == *bad),
                        "{name} must not carry caller-session field `{key}`"
                    );
                }
            }
        }
    }

    #[test]
    fn own_device_management_capability_matrix_and_lenient_defaults() {
        for client in ALL_CLIENTS {
            for tty in [false, true] {
                let is_human_ui = matches!(
                    client,
                    ClientKind::Shell | ClientKind::View | ClientKind::Popup
                );
                assert_eq!(
                    method_allowed(client, IpcMethod::DeviceList, tty),
                    is_human_ui || client == ClientKind::Cli,
                    "{client:?} tty={tty} DeviceList"
                );
                assert_eq!(
                    method_allowed(client, IpcMethod::DeviceConfirmOwn, tty),
                    is_human_ui || (client == ClientKind::Cli && tty),
                    "{client:?} tty={tty} DeviceConfirmOwn"
                );
                assert_eq!(
                    method_allowed(client, IpcMethod::DeviceForgetOwn, tty),
                    is_human_ui || client == ClientKind::Cli,
                    "{client:?} tty={tty} DeviceForgetOwn"
                );
            }
        }
        // Additive fields default fail-closed to Peer when omitted by an older daemon.
        let item: InboxItem = serde_json::from_value(serde_json::json!({
            "ticket": TaskId::from_timestamp_and_random(1, [3; 10]),
            "thread": ThreadId::from_timestamp_and_random(1, [4; 10]),
            "from_display": "Alice",
            "intent": "ask",
            "framed_text": "hello",
            "received_at": 42
        }))
        .unwrap();
        assert_eq!(item.source, PeerOrigin::Peer);
        assert_eq!(item.from_device, None);
        assert_eq!(item.item_kind, None);
    }

    #[test]
    fn wire_compat_ipc_version_lenient_serde_and_method_matrix() {
        assert_eq!(IPC_VERSION, 1);
        assert_eq!(IPC_VERSION_MIN, 1);
        assert_eq!(IPC_VERSION_MAX, 1);
        let src = include_str!("lib.rs");
        let forbidden_attr = concat!("deny_unknown", "_fields");
        assert!(
            !src.contains(forbidden_attr),
            "ipc-contract must never use serde {forbidden_attr}"
        );

        // Law L9 capability matrix for SELF-UPDATE-001 methods.
        for client in ALL_CLIENTS {
            for tty in [false, true] {
                assert_eq!(
                    method_allowed(client, IpcMethod::McpGuidance, tty),
                    matches!(client, ClientKind::McpShim | ClientKind::Cli),
                    "{client:?} tty={tty} McpGuidance"
                );
                let can_manage_restart = matches!(
                    client,
                    ClientKind::Cli | ClientKind::Shell | ClientKind::View | ClientKind::Popup
                );
                assert_eq!(
                    method_allowed(client, IpcMethod::DaemonPrepareRestart, tty),
                    can_manage_restart,
                    "{client:?} tty={tty} DaemonPrepareRestart"
                );
                assert_eq!(
                    method_allowed(client, IpcMethod::DaemonShutdown, tty),
                    can_manage_restart,
                    "{client:?} tty={tty} DaemonShutdown"
                );
                // Hard Law L9 check: McpShim and Hook can NEVER prepare or trigger daemon restart.
                assert!(!method_allowed(
                    ClientKind::McpShim,
                    IpcMethod::DaemonPrepareRestart,
                    tty
                ));
                assert!(!method_allowed(
                    ClientKind::McpShim,
                    IpcMethod::DaemonShutdown,
                    tty
                ));
                assert!(!method_allowed(
                    ClientKind::Hook,
                    IpcMethod::DaemonPrepareRestart,
                    tty
                ));
                assert!(!method_allowed(
                    ClientKind::Hook,
                    IpcMethod::DaemonShutdown,
                    tty
                ));
            }
        }
        assert_eq!(
            serde_json::to_value(IpcMethod::McpGuidance).unwrap(),
            "mcp.guidance"
        );
        assert_eq!(
            serde_json::to_value(IpcMethod::DaemonPrepareRestart).unwrap(),
            "daemon.prepare_restart"
        );
        assert_eq!(
            serde_json::to_value(IpcMethod::DaemonShutdown).unwrap(),
            "daemon.shutdown"
        );
    }

    #[test]
    fn wire_compat_v0116_v0117_round_trips_and_shim_restart_level_fallback() {
        // Unknown future ShimRestartLevel variant defaults cleanly to None.
        let unknown_level: ShimRestartLevel =
            serde_json::from_value(serde_json::json!("urgent_future_v99")).unwrap();
        assert_eq!(unknown_level, ShimRestartLevel::None);
        assert_eq!(
            serde_json::from_value::<ShimRestartLevel>(serde_json::json!("recommended")).unwrap(),
            ShimRestartLevel::Recommended
        );
        assert_eq!(
            serde_json::from_value::<ShimRestartLevel>(serde_json::json!("required")).unwrap(),
            ShimRestartLevel::Required
        );

        // Frozen v0.116/v0.117 HelloParams (no client_build, plus unknown future field ignored).
        let hello: HelloParams = serde_json::from_value(serde_json::json!({
            "client": "mcp_shim",
            "ipc_version": 1,
            "cookie": "ab".repeat(32),
            "future_v99_field": true
        }))
        .unwrap();
        assert_eq!(hello.client, ClientKind::McpShim);
        assert_eq!(hello.client_build, None);
        assert!(
            serde_json::to_value(&hello)
                .unwrap()
                .get("client_build")
                .is_none()
        );

        // Frozen v0.116/v0.117 HelloResult (no daemon_build).
        let hello_res: HelloResult = serde_json::from_value(serde_json::json!({
            "ipc_version": 1,
            "view_contract": 1,
            "bound_endpoint": "ep_mcp_1"
        }))
        .unwrap();
        assert_eq!(hello_res.daemon_build, None);

        // Frozen v0.116/v0.117 ReplyResult (no guidance) + v0.118+ with guidance.
        let tk = TaskId::from_timestamp_and_random(1, [7; 10]);
        let legacy_reply: ReplyResult = serde_json::from_value(serde_json::json!({
            "ticket": tk,
            "state": "completed",
            "redactions": 0,
            "wake": "listening",
            "has_active_interest": true
        }))
        .unwrap();
        assert_eq!(legacy_reply.guidance, None);
        assert!(
            serde_json::to_value(&legacy_reply)
                .unwrap()
                .get("guidance")
                .is_none()
        );

        // Frozen v0.116/v0.117 InboxResult (no guidance/preamble_*) + unknown future field ignored.
        let legacy_inbox: InboxResult = serde_json::from_value(serde_json::json!({
            "items": [],
            "wake": "next_turn",
            "has_active_interest": false,
            "future_v99_meta": {"a": 1}
        }))
        .unwrap();
        assert_eq!(legacy_inbox.guidance, None);
        assert_eq!(legacy_inbox.preamble_own, None);
        assert_eq!(legacy_inbox.preamble_peer, None);

        // Frozen v0.116/v0.117 DaemonStatusResult (no daemon_version/boot_id/connected_shims).
        let legacy_status: DaemonStatusResult = serde_json::from_value(serde_json::json!({
            "running": true,
            "connected": true,
            "server_url": "https://chat.example.com",
            "active_sessions": 1,
            "pending_holds": 0,
            "paused": false
        }))
        .unwrap();
        assert_eq!(legacy_status.daemon_version, None);
        assert_eq!(legacy_status.boot_id, None);
        assert!(legacy_status.connected_shims.is_empty());
    }
}
