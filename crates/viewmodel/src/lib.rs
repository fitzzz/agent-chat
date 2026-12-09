#![forbid(unsafe_code)]

//! Frozen Ring-0 decoupled ViewModel & ViewIntent contracts (Law L5).
//!
//! Pure, deterministic, `wasm32-unknown-unknown` verified, JSON Schema + TS exportable.
//! Desktop tray, notifications, review TUI, CLI, and Round-2 UI winners all render
//! `ViewSnapshot` and emit `ViewIntent` / HMAC-bound `ActionToken`.

use agentchat_policy::{HoldReason, OwnerDecision};
use agentchat_protocol::{AnsweringMode, HoldId, Intent, SharedSessionId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const VIEW_CONTRACT_VERSION: u16 = 1;

/// HMAC(view_key, rev || target || intent) — rejects stale or forged UI clicks.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(transparent)]
pub struct ActionToken(pub String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum Screen {
    Tray,
    Setup,
    Sessions,
    Approvals,
    Activity,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ViewSnapshot {
    pub v: u16,
    pub rev: u64,
    #[serde(flatten)]
    pub state: ScreenState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
#[serde(tag = "screen", content = "state", rename_all = "snake_case")]
pub enum ScreenState {
    Tray(TrayView),
    Setup(SetupView),
    Sessions(SessionsView),
    Approvals(ApprovalsView),
    Activity(ActivityView),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum Tone {
    Idle,
    NeedsAttention,
    Paused,
    Offline,
    Problem,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Connected,
    DirectLan,
    RelayOnly,
    Reconnecting,
    Disconnected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum ActionStyle {
    Primary,
    Secondary,
    Danger,
    Subtle,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ActionButton {
    pub label: String,
    pub style: ActionStyle,
    pub token: ActionToken,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct RiskChip {
    pub label: String,
    pub severe: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ApprovalCard {
    pub hold: HoldId,
    pub from_display: String,
    pub from_verified: bool,
    pub session_title: String,
    pub intent: Intent,
    pub why_held: HoldReason,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_chips: Vec<RiskChip>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<String>,
    pub choices: Vec<ActionButton>,
    pub received_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct SharedState {
    pub session: SharedSessionId,
    pub mode: AnsweringMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_url: Option<String>,
    pub active_grants: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct SessionRow {
    pub key: String,
    pub title: String,
    pub runs_in: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared: Option<SharedState>,
    pub wakes_by_itself: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct SettingRequestBanner {
    pub request_id: String,
    pub summary: String,
    pub accept_token: ActionToken,
    pub decline_token: ActionToken,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct TrayView {
    pub headline: String,
    pub tone: Tone,
    pub waiting: Vec<ApprovalCard>,
    pub sessions: Vec<SessionRow>,
    pub paused: bool,
    pub connection: ConnectionState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setting_requests: Vec<SettingRequestBanner>,
    pub actions: Vec<ActionButton>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum SetupView {
    EnterServer {
        default_url: Option<String>,
        error: Option<String>,
    },
    ConfirmInBrowser {
        url: String,
        code: String,
    },
    Ready {
        account: String,
        server: String,
        device_fp: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct SessionsView {
    pub headline: String,
    pub sessions: Vec<SessionRow>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ApprovalsView {
    pub waiting: Vec<ApprovalCard>,
    pub empty_message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ActivityItem {
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_display: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<AnsweringMode>,
    pub redactions: u32,
    pub at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ActivityView {
    pub items: Vec<ActivityItem>,
    pub paused: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
#[serde(tag = "intent", rename_all = "snake_case")]
pub enum ViewIntent {
    InvokeToken {
        token: ActionToken,
    },
    SetServer {
        url: String,
    },
    StartSignIn,
    SignOut,
    Decide {
        hold: HoldId,
        decision: OwnerDecision,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        edited_reply: Option<String>,
    },
    MuteSender {
        hold: HoldId,
    },
    SetAnsweringMode {
        session: SharedSessionId,
        mode: AnsweringMode,
    },
    StopSharing {
        session: SharedSessionId,
    },
    SetPaused {
        paused: bool,
    },
    ConfirmServerRequest {
        request_id: String,
        accept: bool,
    },
    Open {
        screen: Screen,
    },
    OpenWeb {
        path: String,
    },
}

/// Pure domain events consumed by `agentchat-presenter` to maintain `ViewSnapshot` state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum DomainEvent {
    ConnectionChanged { state: ConnectionState },
    PausedChanged { paused: bool },
    SetupUpdated(SetupView),
    SessionsUpdated(Vec<SessionRow>),
    HoldAdded(ApprovalCard),
    HoldResolved { hold: HoldId },
    ActivityRecorded(ActivityItem),
    SettingRequestAdded { request_id: String, summary: String },
    SettingRequestResolved { request_id: String },
}
