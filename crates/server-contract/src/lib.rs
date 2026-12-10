#![forbid(unsafe_code)]

//! Frozen Ring-0 control-plane REST, raw WebSocket relay, SSE fallback, and Inertia web prop
//! contracts shared by `apps/server` (WP-6) and `crates/server-client` (WP-2).
//!
//! Enforces Law L7 (Server Blindness): zero message plaintext or `#fragment` secret fields.

use agentchat_protocol::{
    AnsweringMode, B64, DeviceId, DevicePublicKeys, EnvelopeId, GrantId, ParticipantId, ReasonCode,
    SealedEnvelope, ShareId, SharedSessionId, Timestamp,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const SERVER_API_VERSION: u16 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ServerInfo {
    pub api_version: u16,
    pub product_name: String,
    pub server_signing_key: B64,
    pub supports_ws_relay: bool,
    pub supports_sse_fallback: bool,
    pub max_envelope_bytes: u32,
    pub mailbox_ttl_s: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DeviceLoginStartRequest {
    pub device_name: String,
    pub os: String,
    pub device_keys: DevicePublicKeys,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DeviceLoginStartResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in_s: u32,
    pub interval_s: u32,
}

impl core::fmt::Debug for DeviceLoginStartResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceLoginStartResponse")
            .field("device_code", &"[REDACTED]")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("expires_in_s", &self.expires_in_s)
            .field("interval_s", &self.interval_s)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DeviceLoginPollRequest {
    pub device_code: String,
}

impl core::fmt::Debug for DeviceLoginPollRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceLoginPollRequest")
            .field("device_code", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DeviceLoginPollResponse {
    Pending,
    Expired,
    Denied,
    Approved {
        participant: ParticipantId,
        device: DeviceId,
        handle: String,
        display_name: String,
        bearer_token: String,
    },
}

impl core::fmt::Debug for DeviceLoginPollResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Pending => f.write_str("Pending"),
            Self::Expired => f.write_str("Expired"),
            Self::Denied => f.write_str("Denied"),
            Self::Approved {
                participant,
                device,
                handle,
                display_name,
                bearer_token: _,
            } => f
                .debug_struct("Approved")
                .field("participant", participant)
                .field("device", device)
                .field("handle", handle)
                .field("display_name", display_name)
                .field("bearer_token", &"[REDACTED]")
                .finish(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DirectoryParticipant {
    pub id: ParticipantId,
    pub handle: String,
    pub display_name: String,
    pub online: bool,
    pub devices: Vec<DeviceRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct DeviceRecord {
    pub id: DeviceId,
    pub name: String,
    pub os: String,
    pub keys: DevicePublicKeys,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_key: Option<B64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_candidates: Vec<String>,
    pub last_seen_at: Timestamp,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct UpdateDeviceKeysRequest {
    pub keys: DevicePublicKeys,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct SharePublicMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default)]
    pub wakes_by_itself: bool,
}

/// Carries sealed descriptor + `SHA-256(t_redeem)` verifier; NEVER carries `#fragment` secret `k`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct CreateShareRequest {
    pub shared_session: SharedSessionId,
    pub title: String,
    pub runs_in: String,
    pub answering_mode: AnsweringMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grantee: Option<ParticipantId>,
    pub sealed_descriptor: B64,
    pub redeem_verifier: B64,
    #[serde(default)]
    pub max_redemptions: u32,
    pub expires_at: Timestamp,
    #[serde(default)]
    pub public_meta: SharePublicMeta,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct RedeemShareRequest {
    pub redeem_token: B64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ShareRecord {
    pub id: ShareId,
    pub shared_session: SharedSessionId,
    pub owner: ParticipantId,
    pub owner_device: DeviceId,
    pub owner_display: String,
    pub owner_keys: DevicePublicKeys,
    pub sealed_descriptor: B64,
    pub answering_mode: AnsweringMode,
    pub expires_at: Timestamp,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct RedeemShareResponse {
    pub share: ShareRecord,
    pub grant_id: GrantId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ShareDescriptorResponse {
    pub share: ShareId,
    pub owner_display: String,
    pub sealed_descriptor: B64,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct PresenceUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_key: Option<B64>,
    #[serde(default)]
    pub direct_candidates: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct PeerPresence {
    pub participant: ParticipantId,
    pub device: DeviceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_key: Option<B64>,
    #[serde(default)]
    pub direct_candidates: Vec<String>,
    pub updated_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct MailboxPostRequest {
    pub envelope: SealedEnvelope,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum MailboxPostOutcome {
    Accepted { id: EnvelopeId, live: bool },
    Rejected { id: EnvelopeId, code: ReasonCode },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct MailboxEnvelopeItem {
    pub cursor: u64,
    pub envelope: SealedEnvelope,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct MailboxPage {
    pub items: Vec<MailboxEnvelopeItem>,
    pub head: u64,
    pub has_more: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct MailboxAckRequest {
    pub cursor: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum SettingRequestKind {
    WidenAnsweringMode,
    AllowIntent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum SettingRequestStatus {
    Pending,
    Accepted,
    Declined,
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct SettingRequestDto {
    pub id: String,
    pub device: DeviceId,
    pub kind: SettingRequestKind,
    #[ts(type = "unknown")]
    pub payload: serde_json::Value,
    pub status: SettingRequestStatus,
    pub created_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct SettingRequestAckRequest {
    pub accepted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct UpdateSessionModeRequest {
    pub mode: AnsweringMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum ActivityEventKind {
    AutoAnswered,
    HeldForOwner,
    OwnerApproved,
    OwnerDeclined,
    BlockedByPolicy,
    RedactedOutbound,
}

/// Strictly content-free enum/counter metadata for `/activity` and Mode 1 vs Mode 2 pilot comparison.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ActivityEventDto {
    pub kind: ActivityEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<ParticipantId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_session: Option<SharedSessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answering_mode: Option<AnsweringMode>,
    pub outcome: String,
    pub redactions: u32,
    pub duration_ms: u32,
    pub at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct SignedConnectorFeedDto {
    pub index_json: String,
    pub signature: B64,
}

/// Raw Axum WebSocket relay frames (`GET /relay/v1/ws`).
pub mod relay {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    #[serde(tag = "type", rename_all = "snake_case")]
    pub enum ClientFrame {
        Hello {
            device: DeviceId,
            token: String,
            resume_after: u64,
        },
        Prove {
            signature: B64,
        },
        Send {
            envelope: SealedEnvelope,
        },
        Ack {
            cursor: u64,
        },
        Presence {
            #[serde(default, skip_serializing_if = "Option::is_none")]
            transport_key: Option<B64>,
            #[serde(default)]
            direct_candidates: Vec<String>,
        },
        Ping,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    #[serde(tag = "type", rename_all = "snake_case")]
    pub enum ServerFrame {
        Challenge {
            nonce: B64,
        },
        Ready {
            head: u64,
        },
        Deliver {
            cursor: u64,
            envelope: SealedEnvelope,
        },
        Accepted {
            id: EnvelopeId,
            live: bool,
        },
        Rejected {
            id: EnvelopeId,
            code: ReasonCode,
        },
        Changed {
            what: String,
        },
        Pong,
    }
}

/// Native SSE mailbox stream fallback (`GET /api/v1/mailbox/stream`).
pub mod sse {
    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    #[serde(tag = "event", rename_all = "snake_case")]
    pub enum MailboxEvent {
        Deliver {
            cursor: u64,
            envelope: SealedEnvelope,
        },
        Available {
            head: u64,
        },
        Changed {
            what: String,
        },
    }
}

/// Inertia React/TS page props exported into `apps/server/resources/js/types/contracts.d.ts`.
pub mod web {
    use std::collections::BTreeMap;

    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct SessionPeerDto {
        pub participant: ParticipantId,
        pub display_name: String,
        pub handle: String,
        pub online: bool,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct SessionWebMetaDto {
        #[serde(default)]
        pub peers: Vec<SessionPeerDto>,
        #[serde(default)]
        pub answered_count: u32,
        #[serde(default)]
        pub needs_you_count: u32,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct ConnectorInfoDto {
        pub id: String,
        pub name: String,
        pub enabled: bool,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct DashboardPage {
        pub user_handle: String,
        pub user_name: String,
        pub active_sessions: u32,
        pub online_devices: u32,
        pub pending_setting_requests: u32,
        pub recent_activity: Vec<ActivityEventDto>,
        #[serde(default)]
        pub sessions: Vec<ManagedSessionDto>,
        #[serde(default)]
        pub session_meta: BTreeMap<String, SessionWebMetaDto>,
        #[serde(default)]
        pub server_url: String,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct PeoplePage {
        pub participants: Vec<DirectoryParticipant>,
        #[serde(default)]
        pub current_user_handle: String,
        #[serde(default)]
        pub shared_sessions_by_peer: BTreeMap<String, Vec<String>>,
        #[serde(default)]
        pub own_shared_session_count: u32,
        #[serde(default)]
        pub server_url: String,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct ManagedSessionDto {
        pub id: SharedSessionId,
        pub device_id: DeviceId,
        pub device_name: String,
        pub title: String,
        pub runs_in: String,
        pub answering_mode: AnsweringMode,
        pub wakes_by_itself: bool,
        pub active_grants: u32,
        pub pending_widening_request: Option<SettingRequestDto>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct SessionsPage {
        pub sessions: Vec<ManagedSessionDto>,
        #[serde(default)]
        pub user_name: String,
        #[serde(default)]
        pub session_meta: BTreeMap<String, SessionWebMetaDto>,
        #[serde(default)]
        pub server_url: String,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct ActivityPage {
        pub events: Vec<ActivityEventDto>,
        #[serde(default)]
        pub peer_names: BTreeMap<String, String>,
        #[serde(default)]
        pub session_titles: BTreeMap<String, String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct DevicesPage {
        pub devices: Vec<DeviceRecord>,
        #[serde(default)]
        pub server_url: String,
        #[serde(default)]
        pub peers: Vec<DirectoryParticipant>,
        #[serde(default)]
        pub connectors: Vec<ConnectorInfoDto>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct LinkDevicePage {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub prefilled_code: Option<String>,
        pub device_name: Option<String>,
        pub os: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub safety_number: Option<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct InstallCommand {
        pub os: String,
        pub label: String,
        pub command: String,
    }

    /// Zero-knowledge `/s/{share}` landing page props. NEVER includes `#fragment` secret `k`.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct ShareLandingPage {
        pub share_id: ShareId,
        pub server_url: String,
        pub owner_display: String,
        pub sealed_descriptor_b64: String,
        pub install_commands: Vec<InstallCommand>,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct InstallPage {
        pub server_url: String,
        pub install_commands: Vec<InstallCommand>,
    }

    const fn default_true() -> bool {
        true
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct SettingsPage {
        pub server_url: String,
        pub default_answering_mode: AnsweringMode,
        pub insecure_http_warning: bool,
        #[serde(default)]
        pub sessions: Vec<ManagedSessionDto>,
        #[serde(default = "default_true")]
        pub notifications_enabled: bool,
        #[serde(default = "default_true")]
        pub tray_count_enabled: bool,
        #[serde(default = "default_true")]
        pub start_at_login: bool,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_device_login_credentials() {
        let start = DeviceLoginStartResponse {
            device_code: "acdc_super_secret_device_code".into(),
            user_code: "BCDF-GHJK".into(),
            verification_uri: "https://chat.test/link".into(),
            expires_in_s: 600,
            interval_s: 5,
        };
        let start_dbg = format!("{start:?}");
        assert!(!start_dbg.contains("acdc_super_secret_device_code"));
        assert!(start_dbg.contains("[REDACTED]"));
        assert!(start_dbg.contains("BCDF-GHJK"));

        let poll_req = DeviceLoginPollRequest {
            device_code: "acdc_super_secret_device_code".into(),
        };
        let req_dbg = format!("{poll_req:?}");
        assert!(!req_dbg.contains("acdc_super_secret_device_code"));
        assert!(req_dbg.contains("[REDACTED]"));

        let poll_resp = DeviceLoginPollResponse::Approved {
            participant: ParticipantId::from_timestamp_and_random(1, [2; 10]),
            device: DeviceId::from_timestamp_and_random(1, [3; 10]),
            handle: "alice".into(),
            display_name: "Alice".into(),
            bearer_token: "acdt_super_secret_bearer_token".into(),
        };
        let resp_dbg = format!("{poll_resp:?}");
        assert!(!resp_dbg.contains("acdt_super_secret_bearer_token"));
        assert!(resp_dbg.contains("[REDACTED]"));
        assert!(resp_dbg.contains("alice"));
        assert_eq!(format!("{:?}", DeviceLoginPollResponse::Pending), "Pending");
        assert_eq!(format!("{:?}", DeviceLoginPollResponse::Expired), "Expired");
        assert_eq!(format!("{:?}", DeviceLoginPollResponse::Denied), "Denied");
    }

    #[test]
    fn link_device_page_safety_number_is_optional() {
        let without = web::LinkDevicePage {
            prefilled_code: None,
            device_name: None,
            os: None,
            safety_number: None,
        };
        let json = serde_json::to_value(&without).unwrap();
        assert!(json.get("safety_number").is_none());

        let with = web::LinkDevicePage {
            prefilled_code: Some("BCDF-GHJK".into()),
            device_name: Some("Laptop".into()),
            os: Some("linux".into()),
            safety_number: Some("123 456 789 012 345 678".into()),
        };
        let json = serde_json::to_value(&with).unwrap();
        assert_eq!(json["safety_number"], "123 456 789 012 345 678");
    }
}
