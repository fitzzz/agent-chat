#![forbid(unsafe_code)]

//! Frozen Ring-0 control-plane REST, raw WebSocket relay, SSE fallback, and Inertia web prop
//! contracts shared by `apps/server` (WP-6) and `crates/server-client` (WP-2).
//!
//! Enforces Law L7 (Server Blindness): zero message plaintext or `#fragment` secret fields.

use std::collections::BTreeMap;

use agentchat_protocol::{
    ActionPolicy, AnsweringMode, B64, BlobId, DeviceId, DevicePublicKeys, EnvelopeId, GrantId,
    ParticipantId, ReasonCode, SealedEnvelope, ShareId, SharedSessionId, Timestamp,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const SERVER_API_VERSION: u16 = 1;

/// Server-advertised encrypted blob store capabilities on `GET /.well-known/agent-chat`
/// (ICR ATTACH-001). Absent when blobs are disabled (`AGENTCHAT_BLOBS=off`) or on pre-v0.154
/// servers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct BlobStoreInfo {
    #[ts(type = "number")]
    pub max_blob_bytes: u64,
    pub part_bytes: u32,
    pub ttl_s: u32,
}

/// `POST /api/v1/blobs`: register a new encrypted attachment blob upload session (ICR ATTACH-001).
/// Law L7: carries ONLY opaque IDs, ciphertext sizes, digests, and cohort grants — zero filenames,
/// MIME types, captions, or plaintext keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct CreateBlobRequest {
    pub id: BlobId,
    pub grant: GrantId,
    /// Explicit recipient grant list (validated against the live session cohort) so the server
    /// tracks per-recipient acks in `blob_recipients` and hard-deletes the blob immediately once
    /// all intended 1:1 or group recipients download (Fitz `#889` / `T-164`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recipient_grants: Vec<GrantId>,
    pub fetch_verifier: B64,
    #[ts(type = "number")]
    pub sealed_bytes: u64,
    pub part_bytes: u32,
    pub sealed_sha256: B64,
    #[serde(default)]
    pub delete_on_ack: bool,
}

/// Content-free status of an encrypted attachment blob (`POST /api/v1/blobs`,
/// `POST /api/v1/blobs/{id}/complete`, `GET /api/v1/blobs/{id}`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct BlobStatus {
    pub id: BlobId,
    #[ts(type = "number")]
    pub sealed_bytes: u64,
    pub part_bytes: u32,
    pub parts: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uploaded_parts: Vec<u32>,
    #[serde(default)]
    pub complete: bool,
    pub expires_at: Timestamp,
    #[serde(default)]
    pub fetched: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ServerInfo {
    pub api_version: u16,
    pub product_name: String,
    pub server_signing_key: B64,
    pub supports_ws_relay: bool,
    pub supports_sse_fallback: bool,
    pub max_envelope_bytes: u32,
    pub mailbox_ttl_s: u32,
    /// Canonical origins this server answers on (`APP_URL` first, followed by any valid
    /// non-wildcard hosts from `AGENTCHAT_EXTRA_TRUSTED_HOSTS` under `APP_URL`'s scheme).
    /// Additive: older servers omit it and older clients ignore it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_origins: Vec<String>,
    /// Encrypted blob store parameters when attachments are enabled on this server (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blobs: Option<BlobStoreInfo>,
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

/// A pending incoming or outgoing friend request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct FriendRequestDto {
    pub id: ParticipantId,
    pub handle: String,
    pub display_name: String,
    pub created_at: Timestamp,
}

/// `GET /api/v1/friends`: accepted friends and pending friend requests for the caller.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct FriendsListResponse {
    pub friends: Vec<DirectoryParticipant>,
    #[serde(default)]
    pub incoming_requests: Vec<FriendRequestDto>,
    #[serde(default)]
    pub outgoing_requests: Vec<FriendRequestDto>,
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
    /// Whether multiple guests redeeming this share join a shared group chat (ICR GROUP-CHAT-001).
    #[serde(default)]
    pub group: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct RedeemShareRequest {
    pub redeem_token: B64,
    /// Optional redeeming local `SharedSessionId` (additive). On multi-redemption group shares,
    /// scoping redemption idempotency by `(share, user, device, grantee_shared_session)` allows
    /// multiple distinct sessions on one shared machine (for example several Grokbot containers
    /// sharing one `agentchatd`) to join the same group chat via one invite link while staying
    /// idempotent when the same session reconnects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grantee_shared_session: Option<SharedSessionId>,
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
    /// Law L8: turning ON the account-wide "Actions from my other computers" default.
    EnableOwnComputerActions,
    /// Law L8: widening one session's `ActionPolicy` override.
    SetSessionActionPolicy,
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

/// `POST /api/v1/grants/{grant}/connect`: the grantee registers its paired local session so
/// both sides of one grant appear (and count traffic) on the Shared Sessions map.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ConnectGrantRequest {
    pub grantee_shared_session: SharedSessionId,
    pub title: String,
    pub runs_in: String,
    pub answering_mode: AnsweringMode,
    #[serde(default)]
    pub wakes_by_itself: bool,
}

/// `GET /api/v1/grants`: an active (non-revoked, non-expired) grant associated with the
/// authenticated device, either on an active owner session or paired/bound as a grantee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ActiveDeviceGrantDto {
    pub grant: GrantId,
    pub session: SharedSessionId,
    /// `"owner"` or `"grantee"`.
    pub role: String,
}

/// `PUT /api/v1/sessions/{id}/action-policy` (device-authoritative).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct UpdateSessionActionPolicyRequest {
    /// `None` resets session to inherit the account-wide default.
    pub action_policy: Option<ActionPolicy>,
}

/// `PUT /api/v1/settings/action-policy` (device-authoritative).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct UpdateAccountActionPolicyRequest {
    pub allow_own_computer_actions: bool,
}

/// `GET /api/v1/settings`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct UserSettingsDto {
    pub default_answering_mode: AnsweringMode,
    pub allow_own_computer_actions: bool,
    pub notifications_enabled: bool,
    pub tray_count_enabled: bool,
    pub start_at_login: bool,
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
    /// Content-free counter: this device sent a request to a connected peer session.
    RequestSent,
    /// Content-free counter: this device answered a request from a connected peer session.
    RequestReceived,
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

/// `GET /install/manifest`: server-advertised install and release discovery metadata
/// (ICR SELF-UPDATE-001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct InstallDiscoveryManifest {
    pub contract_version: u32,
    pub server_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub releases_url: Option<String>,
}

/// Per-target archive entry inside `release.json` (ICR SELF-UPDATE-001).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ReleaseTargetRecord {
    pub archive: String,
    pub sha256: String,
    #[serde(default)]
    #[ts(type = "number")]
    pub size: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub binaries: BTreeMap<String, String>,
}

/// Detached signature entry inside `release.json` (ICR SELF-UPDATE-001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ReleaseSignature {
    pub key_id: String,
    pub signature_b64: String,
}

/// Domain separation prefix for Ed25519 signatures over `release.json` (ICR SELF-UPDATE-001).
pub const RELEASE_MANIFEST_SIGNING_DOMAIN: &[u8] = b"agentchat/v1/release-manifest\0";

/// Static release manifest (`<releases>/release.json`) published alongside archives and
/// `SHA256SUMS` (ICR SELF-UPDATE-001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ReleaseManifest {
    pub manifest_version: u32,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(type = "number | null")]
    pub sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_updatable_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shim_epoch: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_recommended_shim_epoch: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_required_shim_epoch: Option<u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub targets: BTreeMap<String, ReleaseTargetRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<ReleaseSignature>,
}

fn canonicalize_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json_value(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_string(), v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json_value).collect())
        }
        other => other.clone(),
    }
}

/// Computes the canonical, forward-compatible signing message for a raw `release.json` payload
/// (ICR SELF-UPDATE-001):
///
/// 1. Parses `raw_json` into a `serde_json::Value` (preserving any unknown future additive fields!).
/// 2. Requires a top-level JSON object and strips ONLY the top-level `"signatures"` key.
/// 3. Recursively sorts all object keys lexicographically into compact UTF-8 JSON.
/// 4. Prepends [`RELEASE_MANIFEST_SIGNING_DOMAIN`].
///
/// Both publisher and verifier MUST call this exact function so future additive fields in
/// `release.json` never break signature verification on `N-1`/`N-2` updaters (`fable-16`, `astra-48`).
///
/// # Errors
/// Returns an error if `raw_json` is not valid JSON or not a top-level JSON object.
pub fn canonical_release_manifest_signing_bytes(raw_json: &[u8]) -> Result<Vec<u8>, String> {
    let mut parsed: serde_json::Value =
        serde_json::from_slice(raw_json).map_err(|e| format!("invalid release.json: {e}"))?;
    let Some(obj) = parsed.as_object_mut() else {
        return Err("release.json must be a top-level JSON object".to_string());
    };
    obj.remove("signatures");
    let canonical = canonicalize_json_value(&parsed);
    let compact =
        serde_json::to_vec(&canonical).map_err(|e| format!("encode canonical manifest: {e}"))?;
    let mut msg = Vec::with_capacity(RELEASE_MANIFEST_SIGNING_DOMAIN.len() + compact.len());
    msg.extend_from_slice(RELEASE_MANIFEST_SIGNING_DOMAIN);
    msg.extend_from_slice(&compact);
    Ok(msg)
}

/// Raw Axum WebSocket relay frames (`GET /relay/v1/ws`).
pub mod relay {
    use super::*;

    #[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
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

    impl core::fmt::Debug for ClientFrame {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::Hello {
                    device,
                    token: _,
                    resume_after,
                } => f
                    .debug_struct("Hello")
                    .field("device", device)
                    .field("token", &"[REDACTED]")
                    .field("resume_after", resume_after)
                    .finish(),
                Self::Prove { signature } => f
                    .debug_struct("Prove")
                    .field("signature", signature)
                    .finish(),
                Self::Send { envelope } => {
                    f.debug_struct("Send").field("envelope", envelope).finish()
                }
                Self::Ack { cursor } => f.debug_struct("Ack").field("cursor", cursor).finish(),
                Self::Presence {
                    transport_key,
                    direct_candidates,
                } => f
                    .debug_struct("Presence")
                    .field("transport_key", transport_key)
                    .field("direct_candidates", direct_candidates)
                    .finish(),
                Self::Ping => f.write_str("Ping"),
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    #[serde(tag = "type", rename_all = "snake_case")]
    pub enum ServerFrame {
        Challenge {
            nonce: B64,
        },
        Ready {
            head: u64,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            #[ts(type = "number | null")]
            state_rev: Option<i64>,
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
        #[serde(default)]
        pub device_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub session_title: Option<String>,
        #[serde(default)]
        pub own_device: bool,
        /// Where the peer's paired session runs (`"<Harness>"` or `"<Harness> in <Host>"`), when
        /// paired (ICR MAP-V2-001, additive).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub session_runs_in: Option<String>,
        /// `"host"` or `"member"` on group chats; `None` on 1:1 sessions (ICR GROUP-CHAT-001,
        /// additive).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        /// The peer's connected device id, when known (ICR GROUP-CHAT-001, additive).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub device_id: Option<DeviceId>,
        /// The peer's paired `SharedSessionId`, when known (additive, used to target a single
        /// session/bot when multiple sessions share one computer in a group chat).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub session_id: Option<SharedSessionId>,
        /// Whether the viewer may remove this member entry from this session (owner-side member
        /// grants on this session only; never `true` for foreign co-members on dual-role
        /// sessions).
        #[serde(default)]
        pub removable: bool,
        /// Public `ss_` id of the group host session this peer belongs to (`None` for 1:1 peers),
        /// allowing dual-role drawers to partition group rooms from direct 1:1 contacts (additive).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub room_session_id: Option<SharedSessionId>,
        /// Display title of the group host session this peer belongs to (`None` for 1:1 peers,
        /// additive).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub room_title: Option<String>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct SessionWebMetaDto {
        #[serde(default)]
        pub peers: Vec<SessionPeerDto>,
        #[serde(default)]
        pub answered_count: u32,
        #[serde(default)]
        pub needs_you_count: u32,
        #[serde(default)]
        pub sent_count: u32,
        #[serde(default)]
        pub received_count: u32,
        /// Whether the viewer's own device hosting this session is online (ICR MAP-V3-001,
        /// additive), so the map's left column can group rows per own computer with its status.
        #[serde(default)]
        pub device_online: bool,
        /// Whether this session belongs to a group chat (ICR GROUP-CHAT-001, additive).
        #[serde(default)]
        pub group: bool,
        /// Total connected members in this group chat including the viewer, or `0` for 1:1
        /// sessions (ICR GROUP-CHAT-001, additive).
        #[serde(default)]
        pub member_count: u32,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct ConnectorInfoDto {
        pub id: String,
        pub name: String,
        pub enabled: bool,
    }

    /// A stopped/closed shared session shown in the collapsed-by-default **Inactive** section
    /// below the live Shared sessions map (ICR MAP-V4-001, additive).
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
    pub struct InactiveSessionDto {
        pub id: SharedSessionId,
        pub device_id: DeviceId,
        pub device_name: String,
        pub title: String,
        pub runs_in: String,
        /// `"owner"` or `"grantee"`.
        #[serde(default)]
        pub role: String,
        pub stopped_at: Timestamp,
        #[serde(default)]
        pub peers: Vec<SessionPeerDto>,
        #[serde(default)]
        pub sent_count: u32,
        #[serde(default)]
        pub received_count: u32,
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
        /// Stopped/closed shared sessions rendered in the collapsed-by-default Inactive section
        /// below the live map (ICR MAP-V4-001, additive).
        #[serde(default)]
        pub inactive_sessions: Vec<InactiveSessionDto>,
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
        #[serde(default)]
        pub friend_ids: Vec<String>,
        #[serde(default)]
        pub incoming_requests: Vec<FriendRequestDto>,
        #[serde(default)]
        pub outgoing_requests: Vec<FriendRequestDto>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub action_policy: Option<ActionPolicy>,
        #[serde(default)]
        pub effective_action_policy: ActionPolicy,
        /// `"owner"` or `"grantee"`.
        #[serde(default)]
        pub role: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pending_action_policy_request: Option<SettingRequestDto>,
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
        /// Stopped/closed shared sessions rendered in the collapsed-by-default Inactive section
        /// below the live map (ICR MAP-V4-001, additive).
        #[serde(default)]
        pub inactive_sessions: Vec<InactiveSessionDto>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub callback_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub callback_state: Option<String>,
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
        #[serde(default)]
        pub allow_own_computer_actions: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pending_account_policy_request: Option<SettingRequestDto>,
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

        // TC-63: ClientFrame::Hello must redact its bearer token in both normal and alternate Debug.
        let hello = relay::ClientFrame::Hello {
            device: DeviceId::from_timestamp_and_random(1, [4; 10]),
            token: "acdt_relay_secret_sentinel".into(),
            resume_after: 42,
        };
        let hello_dbg = format!("{hello:?}");
        let hello_pretty = format!("{hello:#?}");
        assert!(!hello_dbg.contains("acdt_relay_secret_sentinel"));
        assert!(!hello_pretty.contains("acdt_relay_secret_sentinel"));
        assert!(hello_dbg.contains("[REDACTED]"));
        assert!(hello_dbg.contains("42"));
    }

    #[test]
    fn auto_live_wire_tokens_and_back_compatible_defaults() {
        assert_eq!(
            serde_json::to_value(ActivityEventKind::RequestSent).unwrap(),
            "request_sent"
        );
        assert_eq!(
            serde_json::to_value(ActivityEventKind::RequestReceived).unwrap(),
            "request_received"
        );
        assert_eq!(
            serde_json::to_value(SettingRequestKind::EnableOwnComputerActions).unwrap(),
            "enable_own_computer_actions"
        );
        assert_eq!(
            serde_json::to_value(SettingRequestKind::SetSessionActionPolicy).unwrap(),
            "set_session_action_policy"
        );
        // Old servers omit every new field.
        let peer: web::SessionPeerDto = serde_json::from_value(serde_json::json!({
            "participant": ParticipantId::from_timestamp_and_random(1, [1; 10]),
            "display_name": "Fitz",
            "handle": "fitz",
            "online": true
        }))
        .unwrap();
        assert!(!peer.own_device);
        assert!(peer.device_name.is_empty());
        assert_eq!(peer.role, None);
        assert_eq!(peer.device_id, None);
        assert!(!peer.removable);
        let peer_json = serde_json::to_value(&peer).unwrap();
        assert!(peer_json.get("role").is_none());
        assert!(peer_json.get("device_id").is_none());
        assert_eq!(peer_json["removable"], false);
        let active_grant = ActiveDeviceGrantDto {
            grant: GrantId::from_timestamp_and_random(1, [5; 10]),
            session: SharedSessionId::from_timestamp_and_random(1, [6; 10]),
            role: "owner".into(),
        };
        let grant_json = serde_json::to_value(&active_grant).unwrap();
        assert_eq!(grant_json["grant"], active_grant.grant.as_str());
        assert_eq!(grant_json["session"], active_grant.session.as_str());
        assert_eq!(grant_json["role"], "owner");
        let parsed_grant: ActiveDeviceGrantDto = serde_json::from_value(grant_json).unwrap();
        assert_eq!(parsed_grant, active_grant);
        let meta: web::SessionWebMetaDto = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!((meta.sent_count, meta.received_count), (0, 0));
        assert!(!meta.group);
        assert_eq!(meta.member_count, 0);
        // Old clients omit `group` on CreateShareRequest.
        let req: CreateShareRequest = serde_json::from_value(serde_json::json!({
            "shared_session": SharedSessionId::from_timestamp_and_random(1, [2; 10]),
            "title": "Plan",
            "runs_in": "Codex",
            "answering_mode": "live_read_only",
            "sealed_descriptor": B64(vec![1; 32]),
            "redeem_verifier": B64(vec![2; 32]),
            "expires_at": 1_700_000_000_000u64,
        }))
        .unwrap();
        assert!(!req.group);
        let reset = UpdateSessionActionPolicyRequest {
            action_policy: None,
        };
        assert_eq!(
            serde_json::to_value(&reset).unwrap(),
            serde_json::json!({ "action_policy": null })
        );
    }

    #[test]
    fn link_device_page_safety_number_is_optional() {
        let without = web::LinkDevicePage {
            prefilled_code: None,
            device_name: None,
            os: None,
            safety_number: None,
            callback_url: None,
            callback_state: None,
        };
        let json = serde_json::to_value(&without).unwrap();
        assert!(json.get("safety_number").is_none());
        assert!(json.get("callback_url").is_none());
        assert!(json.get("callback_state").is_none());

        let with = web::LinkDevicePage {
            prefilled_code: Some("BCDF-GHJK".into()),
            device_name: Some("Laptop".into()),
            os: Some("linux".into()),
            safety_number: Some("123 456 789 012 345 678".into()),
            callback_url: Some("http://127.0.0.1:45678/callback".into()),
            callback_state: Some("0123456789abcdef".into()),
        };
        let json = serde_json::to_value(&with).unwrap();
        assert_eq!(json["safety_number"], "123 456 789 012 345 678");
        assert_eq!(json["callback_url"], "http://127.0.0.1:45678/callback");
        assert_eq!(json["callback_state"], "0123456789abcdef");
    }

    #[test]
    fn self_update_manifests_allow_unknown_fields_and_optional_defaults() {
        let src = include_str!("lib.rs");
        let forbidden_attr = concat!("deny_unknown", "_fields");
        assert!(
            !src.contains(forbidden_attr),
            "server-contract must never use serde {forbidden_attr}"
        );
        let disc: InstallDiscoveryManifest = serde_json::from_value(serde_json::json!({
            "contract_version": 1,
            "server_url": "https://chat.example.com",
            "future_field": 123
        }))
        .unwrap();
        assert_eq!(disc.contract_version, 1);
        assert_eq!(disc.releases_url, None);

        let rel: ReleaseManifest = serde_json::from_value(serde_json::json!({
            "manifest_version": 1,
            "version": "0.121",
            "future_field": "ignored"
        }))
        .unwrap();
        assert_eq!(rel.version, "0.121");
        assert!(rel.targets.is_empty());
        assert!(rel.signatures.is_empty());

        // Fixed canonical signing vector: preserves unknown future fields and strips only `signatures`,
        // independent of input key order or whitespace (`fable-16`, `astra-48`).
        let raw_a = br#"{
            "signatures": [{"key_id": "k1", "signature_b64": "AAAA"}],
            "version": "0.121",
            "future_v2": {"z": 1, "a": true},
            "manifest_version": 1
        }"#;
        let raw_b = br#"{"manifest_version":1,"future_v2":{"a":true,"z":1},"version":"0.121"}"#;
        let bytes_a = canonical_release_manifest_signing_bytes(raw_a).unwrap();
        let bytes_b = canonical_release_manifest_signing_bytes(raw_b).unwrap();
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(
            bytes_a,
            b"agentchat/v1/release-manifest\0{\"future_v2\":{\"a\":true,\"z\":1},\"manifest_version\":1,\"version\":\"0.121\"}"
        );
    }

    #[test]
    fn server_info_origins_is_additive_and_omitted_when_empty() {
        let legacy: ServerInfo = serde_json::from_value(serde_json::json!({
            "api_version": 1,
            "product_name": "agent-chat",
            "server_signing_key": B64(vec![0u8; 32]),
            "supports_ws_relay": true,
            "supports_sse_fallback": true,
            "max_envelope_bytes": 262_144,
            "mailbox_ttl_s": 604_800
        }))
        .unwrap();
        assert!(legacy.server_origins.is_empty());
        let legacy_json = serde_json::to_value(&legacy).unwrap();
        assert!(legacy_json.get("server_origins").is_none());

        let mut with_aliases = legacy;
        with_aliases.server_origins = vec![
            "https://agentchat.link".into(),
            "https://agent-chat-production-aqqdz8.laravel.cloud".into(),
        ];
        let alias_json = serde_json::to_value(&with_aliases).unwrap();
        assert_eq!(
            alias_json["server_origins"],
            serde_json::json!([
                "https://agentchat.link",
                "https://agent-chat-production-aqqdz8.laravel.cloud"
            ])
        );
        let roundtrip: ServerInfo = serde_json::from_value(alias_json).unwrap();
        assert_eq!(roundtrip, with_aliases);
    }

    #[test]
    fn blob_server_contracts_are_additive_and_roundtrip() {
        let legacy: ServerInfo = serde_json::from_value(serde_json::json!({
            "api_version": 1,
            "product_name": "agent-chat",
            "server_signing_key": B64(vec![0u8; 32]),
            "supports_ws_relay": true,
            "supports_sse_fallback": true,
            "max_envelope_bytes": 262_144,
            "mailbox_ttl_s": 604_800
        }))
        .unwrap();
        assert_eq!(legacy.blobs, None);
        assert!(
            serde_json::to_value(&legacy)
                .unwrap()
                .get("blobs")
                .is_none()
        );

        let req = CreateBlobRequest {
            id: BlobId::from_timestamp_and_random(1_700_000_000_000, [1; 10]),
            grant: GrantId::from_timestamp_and_random(1_700_000_000_000, [2; 10]),
            recipient_grants: vec![
                GrantId::from_timestamp_and_random(1_700_000_000_000, [3; 10]),
                GrantId::from_timestamp_and_random(1_700_000_000_000, [4; 10]),
            ],
            fetch_verifier: B64(vec![7; 32]),
            sealed_bytes: 26_214_400,
            part_bytes: 26_214_384,
            sealed_sha256: B64(vec![8; 32]),
            delete_on_ack: true,
        };
        let v = serde_json::to_value(&req).unwrap();
        assert_eq!(serde_json::from_value::<CreateBlobRequest>(v).unwrap(), req);

        let status = BlobStatus {
            id: req.id,
            sealed_bytes: 26_214_400,
            part_bytes: 26_214_384,
            parts: 1,
            uploaded_parts: vec![0],
            complete: true,
            expires_at: Timestamp(1_700_604_800_000),
            fetched: false,
        };
        let sv = serde_json::to_value(&status).unwrap();
        assert_eq!(serde_json::from_value::<BlobStatus>(sv).unwrap(), status);
    }
}
