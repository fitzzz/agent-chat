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
/// Negotiated client capability: shim omits retired `intent` from the `ask` MCP tool schema and
/// treats every peer send as a unified waking message (ICR MSG-UNIFY-001).
pub const CAP_MESSAGE_V1: &str = "message_v1";
/// Negotiated client capability: shim renders group-chat attributes (`room=`, `to=`,
/// `participants=`), reply-optional items, `ConnectResult`/`ShareSessionResult` rosters, and
/// `AskResult.posted_to` (ICR GROUP-CHAT-001).
pub const CAP_ROOM_V1: &str = "room_v1";
/// Client understands human-turn deferral (ICR HUMAN-TURN-DEFER-001): it can send
/// `InboxParams.now` and renders `InboxResult.deferred_count`. The daemon never defers an explicit
/// `inbox` read for a client that lacks this, so older shims are never locked out.
pub const CAP_INBOX_DEFER_V1: &str = "inbox_defer_v1";
pub use agentchat_protocol::{
    AttachmentId, AttachmentKind, AttachmentOutboundPolicy, CAP_ATTACHMENTS_V1,
    CAP_ROOM_HISTORY_V1, CAP_ROOM_LARGE_V1, CAP_ROOM_PRESENCE_V1, CAP_ROOM_PRIVATE_V1,
    CAP_TTL_7D_V1,
};

/// Canonical `AskParams.peer` prefix for a private 1-member group message
/// (ICR ROOM-PRIVATE-001). Privacy travels inside `peer` rather than in a new field so that an
/// older daemon, which would silently ignore an unknown field and post to everyone, instead fails
/// to resolve the target and sends nothing.
pub const PRIVATE_SELECTOR_PREFIX: &str = "private:";

fn strip_private_prefix(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let head = trimmed.get(..PRIVATE_SELECTOR_PREFIX.len())?;
    head.eq_ignore_ascii_case(PRIVATE_SELECTOR_PREFIX)
        .then(|| trimmed[PRIVATE_SELECTOR_PREFIX.len()..].trim())
}

/// Splits an `AskParams.peer` selector into `(is_private, selector_without_prefix)`, accepting
/// both `private:<member>` and `<room>/private:<member>` (case-insensitive).
#[must_use]
pub fn split_private_selector(raw: &str) -> (bool, String) {
    let trimmed = raw.trim();
    if let Some(member) = strip_private_prefix(trimmed) {
        return (true, member.to_string());
    }
    if let Some((room, member)) = trimmed.split_once('/')
        && let Some(member) = strip_private_prefix(member)
    {
        return (true, format!("{}/{member}", room.trim()));
    }
    (false, trimmed.to_string())
}

/// `true` when a comma- or slash-separated part of `raw` still starts with `private:` after
/// [`split_private_selector`] has removed a leading one (`Kris, private:Lum`,
/// `private:private:Kris`). The sender asked for privacy where it is not understood, so the
/// message must be refused rather than resolved.
#[must_use]
pub fn has_misplaced_private_selector(raw: &str) -> bool {
    split_private_selector(raw)
        .1
        .split([',', '/'])
        .any(|part| strip_private_prefix(part).is_some())
}

/// Canonicalizes any selector into `private:<selector>` (idempotent).
#[must_use]
pub fn to_private_selector(raw: &str) -> String {
    let (_, inner) = split_private_selector(raw);
    format!("{PRIVATE_SELECTOR_PREFIX}{inner}")
}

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
    #[serde(rename = "mcp.read_attachment")]
    McpReadAttachment,
    #[serde(rename = "attachments.list")]
    AttachmentsList,
    #[serde(rename = "attachments.open")]
    AttachmentsOpen,
    #[serde(rename = "attachments.export")]
    AttachmentsExport,
    #[serde(rename = "attachments.remove")]
    AttachmentsRemove,
    #[serde(rename = "attachments.revoke")]
    AttachmentsRevoke,
    #[serde(rename = "account.set_attachment_policy")]
    AccountSetAttachmentPolicy,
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
        IpcMethod::McpReadAttachment => matches!(client, ClientKind::McpShim | ClientKind::Cli),
        IpcMethod::AttachmentsList => matches!(
            client,
            ClientKind::Cli | ClientKind::Shell | ClientKind::View | ClientKind::Popup
        ),
        IpcMethod::AttachmentsOpen
        | IpcMethod::AttachmentsExport
        | IpcMethod::AttachmentsRemove
        | IpcMethod::AttachmentsRevoke
        | IpcMethod::AccountSetAttachmentPolicy => match client {
            ClientKind::Shell | ClientKind::View | ClientKind::Popup => true,
            ClientKind::Cli => is_tty,
            ClientKind::McpShim | ClientKind::Hook => false,
        },
    }
}

/// Pure Law L6 + L9 listener-kind capability check: `Hook` clients are doorbell-only and may
/// only open `ListenerKind::HookRewake` (never `ToolResult` peer-content delivery).
#[must_use]
pub const fn wait_listener_allowed(client: ClientKind, kind: ListenerKind) -> bool {
    match client {
        ClientKind::McpShim => true,
        ClientKind::Hook => matches!(kind, ListenerKind::HookRewake),
        ClientKind::Cli | ClientKind::Shell | ClientKind::View | ClientKind::Popup => false,
    }
}

/// Redacts `#fragment` secrets and sensitive query parameters from share/connect URLs for `Debug`.
fn redact_url_for_debug(url: &str) -> String {
    match url.find(['?', '#']) {
        Some(idx) => {
            let suffix = if url[idx..].contains('#') {
                "#[REDACTED]"
            } else {
                "?[REDACTED]"
            };
            format!("{}{suffix}", &url[..idx])
        }
        None => url.to_owned(),
    }
}

/// Rejects explicit `null` or blank strings when a caller supplies `peer`, while allowing the
/// field to be omitted (`#[serde(default)]` -> `None`) for intentional current-session close.
fn deserialize_nonblank_peer<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(serde::de::Error::custom(
            "peer selector cannot be empty or blank; omit `peer` to close the current session",
        ));
    }
    Ok(Some(trimmed.to_owned()))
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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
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

impl core::fmt::Debug for HelloParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HelloParams")
            .field("client", &self.client)
            .field("ipc_version", &self.ipc_version)
            .field("view_contract", &self.view_contract)
            .field("cookie", &"[REDACTED]")
            .field(
                "popup_token",
                &self.popup_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tty", &self.tty)
            .field("shim", &self.shim)
            .field("client_build", &self.client_build)
            .finish()
    }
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
    /// `true` iff this session does not wake automatically and reads messages only on its next
    /// turn. `PeerSummary.online` covers the computer, not the session.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive_wake: bool,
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

/// One connected member inside a group-chat roster surfaced over local IPC (ICR GROUP-CHAT-001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct GroupMemberSummary {
    pub participant: ParticipantId,
    #[serde(default)]
    pub handle: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_title: Option<String>,
    #[serde(default)]
    pub host: bool,
    #[serde(default)]
    pub is_self: bool,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub legacy: bool,
    /// Still in the group, but their agent session stopped unexpectedly (crash or restart);
    /// `online` is `false` while set, and they catch up when the session returns
    /// (ICR ROOM-PRESENCE-001).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disconnected: bool,
    /// `true` iff this member's daemon marks private group messages as private
    /// (ICR ROOM-PRIVATE-001). Members without it still receive private messages privately.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private_capable: bool,
    /// `true` iff this member's session does not wake automatically and reads messages only on
    /// its next turn.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive_wake: bool,
    /// `true` iff this member's daemon advertised `CAP_ATTACHMENTS_V1` (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub attachments_capable: bool,
}

/// Active group chat visible to the calling session (ICR GROUP-CHAT-001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct GroupChatSummary {
    pub session: SharedSessionId,
    pub title: String,
    pub host_display: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<GroupMemberSummary>,
    /// `true` iff this group chat can deliver private 1-member messages (ICR ROOM-PRIVATE-001).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private_messages: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct FindPeerResult {
    pub peers: Vec<PeerSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_chats: Vec<GroupChatSummary>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ShareSessionParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_participant: Option<ParticipantId>,
    /// Clear human-readable name for the shared session/topic (stored on the server and shown to
    /// recipients).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Optional answering mode override. Always omit unless the user explicitly asks for a
    /// specific mode; never pick `ask_me_first` (or any other mode) on your own. When omitted,
    /// the session opens in the default Auto-reply mode (`live_read_only`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<AnsweringMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_s: Option<u32>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_title: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<GroupMemberSummary>,
    #[serde(default)]
    pub group_capable: bool,
}

impl core::fmt::Debug for ShareSessionResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShareSessionResult")
            .field("session", &self.session)
            .field("share_url", &redact_url_for_debug(&self.share_url))
            .field("mode", &self.mode)
            .field("wakes_by_itself", &self.wakes_by_itself)
            .field("wake", &self.wake)
            .field("has_active_interest", &self.has_active_interest)
            .field("group_title", &self.group_title)
            .field("members", &self.members)
            .field("group_capable", &self.group_capable)
            .finish()
    }
}

/// One local file attachment input passed to `mcp.ask` or `mcp.reply` (ICR ATTACH-001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentInput {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
}

/// Lifecycle state of a received attachment. Hand-written lenient `Deserialize` maps unknown
/// future states to [`Self::Unavailable`] (Invariant U3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentState {
    Ready,
    Downloading,
    Deferred,
    Failed,
    Expired,
    Rejected,
    #[default]
    Unavailable,
}

impl AttachmentState {
    #[must_use]
    pub const fn as_token(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Downloading => "downloading",
            Self::Deferred => "deferred",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Rejected => "rejected",
            Self::Unavailable => "unavailable",
        }
    }
}

impl<'de> Deserialize<'de> for AttachmentState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(match raw.as_str() {
            "ready" => Self::Ready,
            "downloading" => Self::Downloading,
            "deferred" => Self::Deferred,
            "failed" => Self::Failed,
            "expired" => Self::Expired,
            "rejected" => Self::Rejected,
            _ => Self::Unavailable,
        })
    }
}

/// Lifecycle state of an outbound attachment send. Hand-written lenient `Deserialize` maps
/// unknown future states to [`Self::Failed`] (Invariant U3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentSendState {
    Uploading,
    Sent,
    Blocked,
    #[default]
    Failed,
}

impl<'de> Deserialize<'de> for AttachmentSendState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(match raw.as_str() {
            "uploading" => Self::Uploading,
            "sent" => Self::Sent,
            "blocked" => Self::Blocked,
            _ => Self::Failed,
        })
    }
}

/// Compact receiver-attested summary of one received attachment surfaced over local IPC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentSummary {
    pub id: AttachmentId,
    pub name: String,
    pub kind: AttachmentKind,
    pub mime: String,
    #[ts(type = "number")]
    pub size_bytes: u64,
    #[serde(default)]
    pub state: AttachmentState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dims: Option<(u32, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chips: Vec<String>,
}

/// Compact status of one outbound attachment surfaced on `AskResult`, `ReplyResult`, and
/// `TicketStatusResult`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct SentAttachmentSummary {
    pub id: AttachmentId,
    pub name: String,
    pub kind: AttachmentKind,
    #[ts(type = "number")]
    pub size_bytes: u64,
    #[serde(default)]
    pub state: AttachmentSendState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<ReasonCode>,
}

/// `read_attachment` MCP tool / `mcp.read_attachment` IPC params — ZERO caller-session args (Law L9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ReadAttachmentParams {
    pub id: AttachmentId,
    #[serde(default)]
    #[ts(type = "number")]
    pub offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u32>,
    #[serde(default)]
    pub as_file: bool,
}

/// Result of `mcp.read_attachment`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ReadAttachmentResult {
    pub attachment: AttachmentSummary,
    pub ticket: TaskId,
    pub from_display: String,
    #[serde(default)]
    pub source: PeerOrigin,
    /// Unframed sanitized UTF-8 page; framed ONCE locally by `agentchat-mcp` (Invariant U4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(type = "number | null")]
    pub next_offset: Option<u64>,
    #[serde(default)]
    pub eof: bool,
    /// Daemon-made zero-peer-byte `0400` view path (zero image base64 bytes cross 1 MiB IPC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
}

/// `attachments.list` params (CLI / local human surfaces).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentsListParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TaskId>,
    #[serde(default)]
    pub sent: bool,
}

/// One row returned by `attachments.list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentListEntry {
    pub attachment: AttachmentSummary,
    pub ticket: TaskId,
    pub from_display: String,
    pub received_at: Timestamp,
    #[serde(default)]
    pub outbound: bool,
}

/// Result of `attachments.list`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentsListResult {
    #[serde(default)]
    pub items: Vec<AttachmentListEntry>,
}

/// `attachments.open` params (local human TTY / GUI surfaces only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentsOpenParams {
    pub id: AttachmentId,
}

/// Result of `attachments.open`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentsOpenResult {
    pub id: AttachmentId,
    pub path: String,
    #[serde(default)]
    pub revealed_folder: bool,
}

/// `attachments.export` params (local human TTY / GUI surfaces only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentsExportParams {
    pub id: AttachmentId,
    pub dest: String,
    #[serde(default)]
    pub force: bool,
}

/// Result of `attachments.export`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentsExportResult {
    pub id: AttachmentId,
    pub path: String,
    #[ts(type = "number")]
    pub size_bytes: u64,
}

/// `attachments.remove` params (local human TTY / GUI surfaces only).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentsRemoveParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<AttachmentId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TaskId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub older_than_days: Option<u32>,
}

/// Result of `attachments.remove`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentsRemoveResult {
    pub removed_count: u32,
}

/// `attachments.revoke` params (local human TTY / GUI surfaces only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentsRevokeParams {
    pub ticket: TaskId,
}

/// Result of `attachments.revoke`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentsRevokeResult {
    pub revoked_count: u32,
}

/// `account.set_attachment_policy` params (local human surfaces only, Law L9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AccountSetAttachmentPolicyParams {
    pub policy: AttachmentOutboundPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AskParams {
    pub peer: String,
    pub text: String,
    // LEGACY-INFORM-COMPAT (L-011): retained in IPC v1 for older shims/CLI callers (ICR
    // MSG-UNIFY-001). Omitted from the epoch-2 MCP tool schema; `Intent::Inform` is canonicalized
    // to `Intent::Ask` on send and receive. Non-doc comment keeps generated JSON Schema identical.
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
    /// Optional push-only local file attachments (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentInput>,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if signature"
)]
const fn is_zero_u32(v: &u32) -> bool {
    *v == 0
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
    /// Addressed member labels when posted to a group chat (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub posted_to: Vec<String>,
    /// Group chat title when posted to a group chat (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_title: Option<String>,
    /// Addressed recipient label(s) in a group chat (e.g. `"everyone"`, `"@lum (Lum)"`, or own
    /// label on an inline reply) (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// Connected owner labels in the group chat (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub participants: Vec<String>,
    /// `true` iff this was a private 1-member group message: only that member can see it and
    /// their reply (ICR ROOM-PRIVATE-001).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    /// `true` iff the one addressed session does not wake automatically and reads this message
    /// only on its next turn. Never set on group broadcasts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recipient_passive_wake: bool,
    /// Status of outbound attachments sent with this `ask` (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sent_attachments: Vec<SentAttachmentSummary>,
    /// Attachments included on an inline `reply` returned by `ask(wait_s)` (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reply_attachments: Vec<AttachmentSummary>,
    /// Legacy group members for whom attachments were omitted because they predate
    /// `CAP_ATTACHMENTS_V1` (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments_omitted_for: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ReplyParams {
    pub ticket: TaskId,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<ContentRef>,
    /// Optional push-only local file attachments (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentInput>,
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
    /// `true` iff this reply answered a private 1-member group message and went only to its
    /// sender (ICR ROOM-PRIVATE-001).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    /// Status of outbound attachments sent with this `reply` (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sent_attachments: Vec<SentAttachmentSummary>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct InboxParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default)]
    pub include_notes: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<TaskId>,
    /// Read queued teammate requests during your user's current turn instead of waiting for their
    /// own turn. Set it only when your user explicitly asked to read messages now.
    #[serde(default)]
    pub now: bool,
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
    /// Group chat title when this item belongs to a group chat (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    /// Addressed recipient label(s) in a group chat (e.g. `"everyone"`, `"@lum (Lum)"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// Connected owner labels in the group chat (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub participants: Vec<String>,
    /// `Some(true)` = directed group ticket requiring `reply`; `Some(false)` = reply-optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_expected: Option<bool>,
    /// `true` iff only the sender and this session can see this group message
    /// (ICR ROOM-PRIVATE-001).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    /// Receiver-attested attachment summaries carried on this inbox item (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentSummary>,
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
    /// Unsolicited peer requests held until the active human turn ends (ICR
    /// HUMAN-TURN-DEFER-001). A count only: it carries no peer-authored text (Law L6).
    #[serde(default)]
    pub deferred_count: u32,
    /// Unread entries for this session that this call could not release (an open peer turn,
    /// unverified confinement, a pause, another reader, or the owner's review). A count only: it
    /// carries no peer-authored text (Law L6).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub withheld_count: u32,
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
    /// Group chat title when this ticket belongs to a group chat (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    /// Addressed recipient label(s) in a group chat (e.g. own label on a reply) (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// Connected owner labels in the group chat (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub participants: Vec<String>,
    /// `true` iff this ticket is a private 1-member group message (ICR ROOM-PRIVATE-001).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    /// `true` iff the one addressed session does not wake automatically and reads this message
    /// only on its next turn. Never set on group broadcasts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recipient_passive_wake: bool,
    /// Status of outbound attachments sent on this ticket (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sent_attachments: Vec<SentAttachmentSummary>,
    /// Attachments included on the peer's reply to this ticket (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reply_attachments: Vec<AttachmentSummary>,
    /// Legacy group members for whom attachments were omitted (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments_omitted_for: Vec<String>,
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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ShareOpenParams {
    pub url: String,
}

impl core::fmt::Debug for ShareOpenParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShareOpenParams")
            .field("url", &redact_url_for_debug(&self.url))
            .finish()
    }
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ConnectParams {
    pub url: String,
}

impl core::fmt::Debug for ConnectParams {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnectParams")
            .field("url", &redact_url_for_debug(&self.url))
            .finish()
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_title: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<GroupMemberSummary>,
    /// Whether the joined group chat can deliver private 1-member messages; absent outside a
    /// group chat (ICR ROOM-PRIVATE-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_private_messages: Option<bool>,
}

/// `close_session` MCP tool params — ZERO caller-session args (Law L9).
///
/// NOTE (U3 + TC-39): This struct stays free of serde unknown-field rejection attributes so
/// schemas remain additive, while [`parse_close_session_params`] rejects unknown keys, explicit
/// `null`, and blank selectors at the destructive tool/IPC dispatch boundary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct CloseSessionParams {
    /// Optional peer name, computer name, or shared session title to close/disconnect.
    /// Omit to close all active shares and connections for this session.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_nonblank_peer"
    )]
    pub peer: Option<String>,
}

/// IPC params for `mcp.close_session` — ZERO caller-session args (Law L9).
///
/// NOTE (U3 + TC-39): Validated via [`parse_close_params`] at the IPC dispatch boundary so
/// typo'd selector keys never silently degrade into a broad close-all.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct CloseParams {
    /// Optional peer name, computer name, session title, share ID, or session ID to close.
    /// Omit to close active shares and connections for the calling session.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_nonblank_peer"
    )]
    pub peer: Option<String>,
    /// Close every active share and peer connection on this computer (CLI / human surfaces only;
    /// refused for MCP agents under Law L9).
    #[serde(default)]
    pub all: bool,
}

/// Strict boundary validator for [`CloseSessionParams`] (TC-39 + U3): accepts only `{}` or
/// `{"peer": "<non-blank>"}`, rejecting unknown keys (e.g. `{"target": "alice"}`), explicit
/// `null`, and blank selectors so a typo never silently closes all active shares.
pub fn parse_close_session_params(value: &serde_json::Value) -> Result<CloseSessionParams, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "close_session params must be a JSON object".to_string())?;
    for key in obj.keys() {
        if key != "peer" {
            return Err(format!("unknown close_session field `{key}`"));
        }
    }
    serde_json::from_value(value.clone()).map_err(|e| e.to_string())
}

/// Strict boundary validator for [`CloseParams`] (TC-39 + U3): accepts only `peer` and `all`,
/// rejecting unknown keys, explicit `null`, and blank selectors before destructive dispatch.
pub fn parse_close_params(value: &serde_json::Value) -> Result<CloseParams, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "mcp.close_session params must be a JSON object".to_string())?;
    for key in obj.keys() {
        if key != "peer" && key != "all" {
            return Err(format!("unknown mcp.close_session field `{key}`"));
        }
    }
    serde_json::from_value(value.clone()).map_err(|e| e.to_string())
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
    /// Local outbound attachment policy (`AllowOwnComputerWorkspace` default, ICR ATTACH-001).
    #[serde(default)]
    pub attachment_outbound_policy: AttachmentOutboundPolicy,
}

/// Legacy `device.confirm_own` params (retained for `v0.117`/`v0.121` IPC compatibility;
/// active devices signed into your account are trusted automatically).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DeviceConfirmOwnParams {
    pub device: DeviceId,
    pub safety_number: String,
}

/// Legacy `device.forget_own` params (retained for `v0.117`/`v0.121` IPC compatibility;
/// active devices signed into your account are trusted automatically).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DeviceForgetOwnParams {
    pub device: DeviceId,
}

/// Summary of another device linked to this account.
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
    fn private_selector_split_and_canonicalize() {
        for (raw, private, inner) in [
            ("private:Kris", true, "Kris"),
            ("PRIVATE: Kris", true, "Kris"),
            ("  Private:  @kb (Kris)  ", true, "@kb (Kris)"),
            ("AOS/private:Kris", true, "AOS/Kris"),
            ("AOS / PRIVATE: Kris/kb", true, "AOS/Kris/kb"),
            ("private:AOS/Kris", true, "AOS/Kris"),
            ("private:", true, ""),
            ("Kris", false, "Kris"),
            ("  everyone ", false, "everyone"),
            ("Kris/kb", false, "Kris/kb"),
            ("privateer", false, "privateer"),
            ("private", false, "private"),
            ("Kris, private:Lum", false, "Kris, private:Lum"),
            ("prïvate:Kris", false, "prïvate:Kris"),
        ] {
            assert_eq!(
                split_private_selector(raw),
                (private, inner.to_string()),
                "{raw:?}"
            );
        }
        for raw in ["Kris", "private:Kris", "PRIVATE: Kris", " Kris "] {
            assert_eq!(to_private_selector(raw), "private:Kris", "{raw:?}");
        }
        assert_eq!(to_private_selector("AOS/private:Kris"), "private:AOS/Kris");
        assert_eq!(
            to_private_selector(&to_private_selector("AOS/Kris")),
            "private:AOS/Kris"
        );
    }

    #[test]
    fn misplaced_private_selector_is_detected() {
        for raw in [
            "Kris, private:Lum",
            "Kris,PRIVATE: Lum",
            "private:Kris, private:Lum",
            "private:private:Kris",
            "Kris/kb/private:Kris",
            "Ops/AOS/ Private:Kris",
            "AOS/Kris, private:Lum",
            "private:AOS/private:Kris",
        ] {
            assert!(has_misplaced_private_selector(raw), "{raw:?}");
        }
        for raw in [
            "Kris",
            "Kris, Lum",
            "private:Kris",
            "AOS/private:Kris",
            "private:AOS/Kris",
            "private:",
            "Kris private:Lum",
            "semiprivate:x/privateer",
            "",
        ] {
            assert!(!has_misplaced_private_selector(raw), "{raw:?}");
        }
    }

    #[test]
    fn room_private_response_fields_are_additive() {
        let id = |n: u8| [n; 10];
        // A v0.142 daemon's item parses as public, and a public item adds no key.
        let old = serde_json::json!({
            "ticket": TaskId::from_timestamp_and_random(1, id(1)),
            "thread": ThreadId::from_timestamp_and_random(1, id(2)),
            "from_display": "@kb (Kris)",
            "intent": "ask",
            "framed_text": "hi",
            "received_at": 1,
        });
        let mut item: InboxItem = serde_json::from_value(old).unwrap();
        assert!(!item.private);
        assert!(
            serde_json::to_value(&item)
                .unwrap()
                .get("private")
                .is_none()
        );
        item.private = true;
        let v = serde_json::to_value(&item).unwrap();
        assert_eq!(v["private"], true);
        assert_eq!(serde_json::from_value::<InboxItem>(v).unwrap(), item);

        let chat: GroupChatSummary = serde_json::from_value(serde_json::json!({
            "session": SharedSessionId::from_timestamp_and_random(1, id(3)),
            "title": "AOS",
            "host_display": "@fitz (Fitz)",
            "members": [{
                "participant": ParticipantId::from_timestamp_and_random(1, id(4)),
                "display_name": "Kris"
            }]
        }))
        .unwrap();
        assert!(!chat.private_messages);
        assert!(!chat.members[0].private_capable);
        let v = serde_json::to_value(&chat).unwrap();
        assert!(v.get("private_messages").is_none());
        assert!(v["members"][0].get("private_capable").is_none());

        // Privacy never travels as a request field that an older daemon would ignore.
        let params = AskParams {
            peer: to_private_selector("Kris"),
            text: "hi".into(),
            intent: Intent::Ask,
            thread: None,
            refs: Vec::new(),
            wait_s: None,
            turn_budget: None,
            attachments: Vec::new(),
        };
        assert_eq!(
            serde_json::to_value(&params).unwrap(),
            serde_json::json!({ "peer": "private:Kris", "text": "hi", "intent": "ask" })
        );
    }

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
    fn passive_wake_and_withheld_fields_are_omitted_by_default() {
        // Exact v0.145 results: every new field is absent, and decodes to its default.
        let inbox: InboxResult =
            serde_json::from_value(serde_json::json!({ "items": [], "deferred_count": 0 }))
                .unwrap();
        assert_eq!(inbox.withheld_count, 0);
        let v = serde_json::to_value(&inbox).unwrap();
        assert!(v.get("withheld_count").is_none());
        let withheld = InboxResult {
            withheld_count: 2,
            ..inbox
        };
        let v = serde_json::to_value(&withheld).unwrap();
        assert_eq!(v["withheld_count"], 2);
        assert_eq!(serde_json::from_value::<InboxResult>(v).unwrap(), withheld);

        let ticket = TaskId::from_timestamp_and_random(1, [1; 10]);
        let thread = ThreadId::from_timestamp_and_random(1, [2; 10]);
        let open = serde_json::json!({ "ticket": ticket, "thread": thread, "state": "submitted" });
        let ask: AskResult = serde_json::from_value(open.clone()).unwrap();
        let status: TicketStatusResult = serde_json::from_value(open).unwrap();
        assert!(!ask.recipient_passive_wake && !status.recipient_passive_wake);
        for v in [
            serde_json::to_value(&ask).unwrap(),
            serde_json::to_value(&status).unwrap(),
        ] {
            assert!(v.get("recipient_passive_wake").is_none());
        }

        let participant = ParticipantId::from_timestamp_and_random(1, [3; 10]);
        let member: GroupMemberSummary = serde_json::from_value(
            serde_json::json!({ "participant": participant, "display_name": "Kris" }),
        )
        .unwrap();
        let shared: PeerSharedSessionSummary = serde_json::from_value(serde_json::json!({
            "title": "crm",
            "session": SharedSessionId::from_timestamp_and_random(1, [4; 10])
        }))
        .unwrap();
        assert!(!member.passive_wake && !shared.passive_wake);
        for v in [
            serde_json::to_value(&member).unwrap(),
            serde_json::to_value(&shared).unwrap(),
        ] {
            assert!(v.get("passive_wake").is_none());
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
            ("FindPeerParams", schemars::schema_for!(FindPeerParams)),
            (
                "ShareSessionParams",
                schemars::schema_for!(ShareSessionParams),
            ),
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
            ("ReplyParams", schemars::schema_for!(ReplyParams)),
            ("InboxParams", schemars::schema_for!(InboxParams)),
            (
                "TicketStatusParams",
                schemars::schema_for!(TicketStatusParams),
            ),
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
    fn close_params_reject_unknown_fields_blank_and_explicit_null_while_allowing_empty_object() {
        // TC-39 + U3: empty object closes current session; malformed selectors must fail
        // at the destructive boundary without using serde unknown-field rejection attributes.
        let empty_val = serde_json::json!({});
        let empty_mcp = parse_close_session_params(&empty_val).unwrap();
        assert_eq!(empty_mcp.peer, None);
        let empty_ipc = parse_close_params(&empty_val).unwrap();
        assert_eq!(empty_ipc.peer, None);
        assert!(!empty_ipc.all);

        let named_val = serde_json::json!({"peer": " alice "});
        let named = parse_close_session_params(&named_val).unwrap();
        assert_eq!(named.peer.as_deref(), Some("alice"));

        for bad in [
            r#"{"target":"alice"}"#,
            r#"{"peer":""}"#,
            r#"{"peer":"   "}"#,
            r#"{"peer":null}"#,
            r#"{"peer":"alice","extra":1}"#,
        ] {
            let v: serde_json::Value = serde_json::from_str(bad).unwrap();
            assert!(
                parse_close_session_params(&v).is_err(),
                "parse_close_session_params should reject `{bad}`"
            );
            assert!(
                parse_close_params(&v).is_err(),
                "parse_close_params should reject `{bad}`"
            );
        }
    }

    #[test]
    fn debug_redacts_ipc_credentials_and_share_url_fragments() {
        // TC-63
        let hello = HelloParams {
            client: ClientKind::Popup,
            ipc_version: IPC_VERSION,
            view_contract: Some(1),
            cookie: "ipc_cookie_secret_sentinel".into(),
            popup_token: Some("popup_token_secret_sentinel".into()),
            tty: false,
            shim: None,
            client_build: None,
        };
        let h_dbg = format!("{hello:?}");
        let h_pretty = format!("{hello:#?}");
        assert!(!h_dbg.contains("ipc_cookie_secret_sentinel"));
        assert!(!h_pretty.contains("ipc_cookie_secret_sentinel"));
        assert!(!h_dbg.contains("popup_token_secret_sentinel"));
        assert!(h_dbg.contains("[REDACTED]"));

        let secret_url = "https://chat.test/s/sh_01?tok=qs_secret#k_fragment_secret";
        let open = ShareOpenParams {
            url: secret_url.into(),
        };
        let connect = ConnectParams {
            url: secret_url.into(),
        };
        let res = ShareSessionResult {
            session: SharedSessionId::from_timestamp_and_random(1, [5; 10]),
            share_url: secret_url.into(),
            mode: AnsweringMode::LiveReadOnly,
            wakes_by_itself: true,
            wake: WakePath::Listening,
            has_active_interest: true,
            guidance: None,
            group_title: None,
            members: Vec::new(),
            group_capable: true,
        };
        for dbg in [
            format!("{open:?}"),
            format!("{connect:?}"),
            format!("{res:?}"),
            format!("{res:#?}"),
        ] {
            assert!(!dbg.contains("k_fragment_secret"), "{dbg}");
            assert!(!dbg.contains("qs_secret"), "{dbg}");
            assert!(dbg.contains("https://chat.test/s/sh_01"), "{dbg}");
            assert!(dbg.contains("[REDACTED]"), "{dbg}");
        }
    }

    #[test]
    fn hook_clients_are_restricted_to_hook_rewake_listener_kind() {
        // TC-37
        assert!(wait_listener_allowed(
            ClientKind::Hook,
            ListenerKind::HookRewake
        ));
        assert!(!wait_listener_allowed(
            ClientKind::Hook,
            ListenerKind::ToolResult
        ));
        assert!(!wait_listener_allowed(
            ClientKind::Hook,
            ListenerKind::Channel
        ));
        assert!(wait_listener_allowed(
            ClientKind::McpShim,
            ListenerKind::ToolResult
        ));
        assert!(wait_listener_allowed(
            ClientKind::McpShim,
            ListenerKind::Channel
        ));
        assert!(wait_listener_allowed(
            ClientKind::McpShim,
            ListenerKind::HookRewake
        ));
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

    #[test]
    fn group_chat_ipc_additive_fields_default_and_roundtrip() {
        assert_eq!(CAP_ROOM_V1, "room_v1");

        let legacy_find: FindPeerResult =
            serde_json::from_value(serde_json::json!({"peers": []})).unwrap();
        assert!(legacy_find.group_chats.is_empty());
        assert!(
            serde_json::to_value(&legacy_find)
                .unwrap()
                .get("group_chats")
                .is_none()
        );

        let legacy_connect: ConnectResult = serde_json::from_value(serde_json::json!({
            "session": SharedSessionId::from_timestamp_and_random(1, [1; 10]),
            "peer_session": SharedSessionId::from_timestamp_and_random(1, [2; 10]),
            "peer_display": "Fitz",
            "bidirectional": true
        }))
        .unwrap();
        assert_eq!(legacy_connect.group_title, None);
        assert!(legacy_connect.members.is_empty());

        let legacy_share: ShareSessionResult = serde_json::from_value(serde_json::json!({
            "session": SharedSessionId::from_timestamp_and_random(1, [3; 10]),
            "share_url": "https://chat.test/s/sh_01#v=1&k=abc",
            "mode": "live_read_only",
            "wakes_by_itself": true
        }))
        .unwrap();
        assert_eq!(legacy_share.group_title, None);
        assert!(legacy_share.members.is_empty());
        assert!(!legacy_share.group_capable);

        let legacy_ask: AskResult = serde_json::from_value(serde_json::json!({
            "ticket": TaskId::from_timestamp_and_random(1, [4; 10]),
            "thread": ThreadId::from_timestamp_and_random(1, [5; 10]),
            "state": "completed"
        }))
        .unwrap();
        assert!(legacy_ask.posted_to.is_empty());
        assert_eq!(legacy_ask.room_title, None);
        assert!(
            serde_json::to_value(&legacy_ask)
                .unwrap()
                .get("posted_to")
                .is_none()
        );

        let item: InboxItem = serde_json::from_value(serde_json::json!({
            "ticket": TaskId::from_timestamp_and_random(1, [6; 10]),
            "thread": ThreadId::from_timestamp_and_random(1, [7; 10]),
            "from_display": "@fitz (Fitz)",
            "intent": "ask",
            "framed_text": "hello group",
            "received_at": 100,
            "room": "Business Automation Plan",
            "to": "everyone",
            "participants": ["@fitz (Fitz)", "@kb (Kris)", "@lum (Lum)"],
            "reply_expected": false
        }))
        .unwrap();
        assert_eq!(item.room.as_deref(), Some("Business Automation Plan"));
        assert_eq!(item.to.as_deref(), Some("everyone"));
        assert_eq!(item.participants.len(), 3);
        assert_eq!(item.reply_expected, Some(false));
    }

    #[test]
    fn attachment_ipc_methods_law_l9_and_additive_compat() {
        assert_eq!(CAP_ATTACHMENTS_V1, "attachments_v1");

        // Law L9 capability matrix for new attachment IPC methods.
        for client in ALL_CLIENTS {
            for tty in [false, true] {
                assert_eq!(
                    method_allowed(client, IpcMethod::McpReadAttachment, tty),
                    matches!(client, ClientKind::McpShim | ClientKind::Cli),
                    "{client:?} mcp.read_attachment"
                );
                assert_eq!(
                    method_allowed(client, IpcMethod::AttachmentsList, tty),
                    matches!(
                        client,
                        ClientKind::Cli | ClientKind::Shell | ClientKind::View | ClientKind::Popup
                    ),
                    "{client:?} attachments.list"
                );
                for human_only in [
                    IpcMethod::AttachmentsOpen,
                    IpcMethod::AttachmentsExport,
                    IpcMethod::AttachmentsRemove,
                    IpcMethod::AttachmentsRevoke,
                    IpcMethod::AccountSetAttachmentPolicy,
                ] {
                    let expected = match client {
                        ClientKind::Shell | ClientKind::View | ClientKind::Popup => true,
                        ClientKind::Cli => tty,
                        ClientKind::McpShim | ClientKind::Hook => false,
                    };
                    assert_eq!(
                        method_allowed(client, human_only, tty),
                        expected,
                        "{client:?} tty={tty} {human_only:?}"
                    );
                }
            }
        }

        // Lenient enum deserialization for forward compatibility.
        assert_eq!(
            serde_json::from_value::<AttachmentState>(serde_json::json!("future_state")).unwrap(),
            AttachmentState::Unavailable
        );
        assert_eq!(
            serde_json::from_value::<AttachmentSendState>(serde_json::json!("future_send"))
                .unwrap(),
            AttachmentSendState::Failed
        );

        // Legacy AccountSettingsResult without attachment_outbound_policy defaults to AllowOwnComputerWorkspace.
        let legacy_settings: AccountSettingsResult = serde_json::from_value(serde_json::json!({
            "allow_own_computer_actions": false,
            "restrict_reads_to_workspace": false
        }))
        .unwrap();
        assert_eq!(
            legacy_settings.attachment_outbound_policy,
            AttachmentOutboundPolicy::AllowOwnComputerWorkspace
        );
    }
}
