#![forbid(unsafe_code)]

//! Frozen Ring-0 wire protocol types, prefixed Crockford-ULID identifiers, A2A-aligned
//! envelopes, answering modes, share links, and tighten-only repository policy types.

use core::fmt;
use core::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use ts_rs::TS;
use ulid::Ulid;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PROTOCOL_VERSION: u16 = 1;

/// Frozen wire domain strings — NEVER tied to `brand.toml` so rebranding never breaks signatures.
pub const WIRE_DOMAIN: &[u8] = b"agentchat/v1";
pub const LAN_ALPN_V1: &[u8] = b"agentchat/lan/1";

/// Negotiated peer-daemon capability: accepts 7-day (`604_800` s) envelope TTLs
/// (ICR ROOM-HISTORY-001). Peers without this token receive at most 72 h (`259_200` s).
pub const CAP_TTL_7D_V1: &str = "ttl_7d_v1";
/// Negotiated peer-daemon capability: supports `Control::RoomHistoryRequest` and
/// `Control::RoomHistoryReplay` (ICR ROOM-HISTORY-001). Never emitted without negotiation.
pub const CAP_ROOM_HISTORY_V1: &str = "room_history_v1";
/// Negotiated peer-daemon capability: understands `Control::RoomPresence` and
/// `RoomMember.disconnected` (ICR ROOM-PRESENCE-001), so a member whose local agent session
/// stopped unexpectedly stays in the group as disconnected instead of leaving it.
pub const CAP_ROOM_PRESENCE_V1: &str = "room_presence_v1";
/// Negotiated peer-daemon (and client) capability: understands private 1-member group messages
/// carried in `RoomTag.private` (ICR ROOM-PRIVATE-001). A guest never sends a private group
/// message to a host that did not advertise it.
pub const CAP_ROOM_PRIVATE_V1: &str = "room_private_v1";
/// Negotiated peer-daemon capability: accepts group-chat rosters larger than the legacy 8-member
/// cap (up to `Limits.room_max_members` = 32). Hosts cap `Control::RoomState.members` to 8 for
/// older peers lacking this capability so they never fail G4 validation.
pub const CAP_ROOM_LARGE_V1: &str = "room_large_v1";
/// Negotiated peer-daemon (and MCP shim) capability: understands push-only E2EE attachments
/// carried in `Request.attachments`, `Reply.attachments`, and `RoomHistoryEntry.attachments`
/// (ICR ATTACH-001).
pub const CAP_ATTACHMENTS_V1: &str = "attachments_v1";

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum IdError {
    #[error("expected prefix `{expected}_`, got `{actual}`")]
    WrongPrefix {
        expected: &'static str,
        actual: String,
    },
    #[error("invalid Crockford ULID payload in `{value}`")]
    InvalidUlid { value: String },
}

macro_rules! define_prefixed_id {
    ($name:ident, $prefix:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(
            Clone,
            Debug,
            PartialEq,
            Eq,
            PartialOrd,
            Ord,
            Hash,
            Serialize,
            Deserialize,
            JsonSchema,
            TS,
        )]
        #[serde(try_from = "String", into = "String")]
        #[ts(type = "string")]
        pub struct $name(String);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            pub fn parse(raw: &str) -> Result<Self, IdError> {
                let Some((prefix, rest)) = raw.split_once('_') else {
                    return Err(IdError::WrongPrefix {
                        expected: Self::PREFIX,
                        actual: raw.to_string(),
                    });
                };
                if prefix != Self::PREFIX {
                    return Err(IdError::WrongPrefix {
                        expected: Self::PREFIX,
                        actual: raw.to_string(),
                    });
                }
                if rest.len() != 26 || !rest.is_ascii() {
                    return Err(IdError::InvalidUlid {
                        value: raw.to_string(),
                    });
                }
                let parsed = Ulid::from_string(rest).map_err(|_| IdError::InvalidUlid {
                    value: raw.to_string(),
                })?;
                Ok(Self::from_ulid(parsed))
            }

            #[must_use]
            pub fn from_ulid(id: Ulid) -> Self {
                Self(format!("{}_{}", Self::PREFIX, id))
            }

            #[must_use]
            pub fn from_timestamp_and_random(timestamp_ms: u64, random_bytes: [u8; 10]) -> Self {
                let mut wide = [0u8; 16];
                wide[6..16].copy_from_slice(&random_bytes);
                let random = u128::from_be_bytes(wide);
                Self::from_ulid(Ulid::from_parts(timestamp_ms, random))
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            #[must_use]
            pub fn ulid(&self) -> Ulid {
                let rest = self.0.split_once('_').map_or("", |(_, suffix)| suffix);
                Ulid::from_string(rest).unwrap_or(Ulid::nil())
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(&value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = IdError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::parse(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

define_prefixed_id!(ParticipantId, "pt", "Participant identifier (`pt_<ULID>`).");
define_prefixed_id!(DeviceId, "dv", "Device identifier (`dv_<ULID>`).");
define_prefixed_id!(
    SharedSessionId,
    "ss",
    "Explicitly shared session identifier (`ss_<ULID>`)."
);
define_prefixed_id!(GrantId, "gr", "Peer grant identifier (`gr_<ULID>`).");
define_prefixed_id!(ShareId, "sh", "Share link identifier (`sh_<ULID>`).");
define_prefixed_id!(
    ThreadId,
    "th",
    "Conversation thread identifier (`th_<ULID>`, A2A contextId)."
);
define_prefixed_id!(
    TaskId,
    "tk",
    "Asynchronous ticket identifier (`tk_<ULID>`, A2A Task.id)."
);
define_prefixed_id!(
    EnvelopeId,
    "env",
    "Wire envelope identifier (`env_<ULID>`)."
);
define_prefixed_id!(
    HoldId,
    "hd",
    "Owner approval hold identifier (`hd_<ULID>`)."
);
define_prefixed_id!(
    NoteId,
    "nt",
    "Published shared note identifier (`nt_<ULID>`)."
);
define_prefixed_id!(
    KemKeyId,
    "kem",
    "Rotatable HPKE KEM key identifier (`kem_<ULID>`)."
);
define_prefixed_id!(
    AttachmentId,
    "at",
    "Per-message E2EE attachment identifier (`at_<ULID>`)."
);
define_prefixed_id!(
    BlobId,
    "bl",
    "Opaque server ciphertext blob identifier (`bl_<ULID>`)."
);

/// 32-byte per-file random secret carried ONLY inside E2EE envelopes (unpadded base64url in JSON).
/// `Debug` always prints `[REDACTED]`; zeroized on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS, Zeroize, ZeroizeOnDrop)]
#[serde(try_from = "String", into = "String")]
#[ts(type = "string")]
pub struct BlobSecret([u8; 32]);

impl BlobSecret {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    pub fn decode(raw: &str) -> Result<Self, B64Error> {
        let bytes = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|err| B64Error(err.to_string()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| B64Error("blob secret must be exactly 32 bytes".to_string()))?;
        Ok(Self(arr))
    }
}

impl fmt::Debug for BlobSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobSecret([REDACTED])")
    }
}

impl TryFrom<String> for BlobSecret {
    type Error = B64Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::decode(&value)
    }
}

impl From<BlobSecret> for String {
    fn from(value: BlobSecret) -> Self {
        value.encode()
    }
}

/// Coarse media category for an E2EE attachment (advisory on wire; receiver re-derives from
/// decrypted bytes). Hand-written lenient `Deserialize` maps unknown future tokens to `Other`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentKind {
    Text,
    Image,
    Pdf,
    Audio,
    Video,
    Office,
    #[default]
    Other,
}

impl AttachmentKind {
    #[must_use]
    pub const fn as_token(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Image => "image",
            Self::Pdf => "pdf",
            Self::Audio => "audio",
            Self::Video => "video",
            Self::Office => "office",
            Self::Other => "other",
        }
    }
}

impl<'de> Deserialize<'de> for AttachmentKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(match raw.as_str() {
            "text" => Self::Text,
            "image" => Self::Image,
            "pdf" => Self::Pdf,
            "audio" => Self::Audio,
            "video" => Self::Video,
            "office" => Self::Office,
            _ => Self::Other,
        })
    }
}

/// Outbound attachment policy (`Ord` == privilege order, Law L8; tighten-only remotely).
///
/// Default is [`Self::AllowOwnComputerWorkspace`] (Fitz `#890` / `#914`): clean human turns may
/// send files, and verified own-computer 1:1 peer turns may send git-tracked workspace files when
/// `ActionPolicy >= AllowOwnComputers`, while external teammates and group chats stay blocked
/// during peer turns. Flipping `#[default]` cleanly switches the default if policy changes.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
    TS,
)]
#[serde(rename_all = "snake_case")]
pub enum AttachmentOutboundPolicy {
    Disabled,
    HumanTurnOnly,
    #[default]
    AllowOwnComputerWorkspace,
}

/// E2EE attachment capability descriptor carried ONLY inside encrypted `Request`, `Reply`, or
/// `RoomHistoryEntry` bodies (ICR ATTACH-001). `Debug` redacts `secret`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct AttachmentRef {
    pub id: AttachmentId,
    pub blob: BlobId,
    pub secret: BlobSecret,
    pub name: String,
    pub mime: String,
    #[serde(default)]
    pub kind: AttachmentKind,
    #[ts(type = "number")]
    pub size: u64,
    #[ts(type = "number")]
    pub padded_size: u64,
    pub part_size: u32,
    pub sha256: B64,
    pub sealed_sha256: B64,
    pub expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dims: Option<(u32, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
}

impl fmt::Debug for AttachmentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentRef")
            .field("id", &self.id)
            .field("blob", &self.blob)
            .field("secret", &"[REDACTED]")
            .field("name", &self.name)
            .field("mime", &self.mime)
            .field("kind", &self.kind)
            .field("size", &self.size)
            .field("padded_size", &self.padded_size)
            .field("part_size", &self.part_size)
            .field("sha256", &self.sha256)
            .field("sealed_sha256", &self.sealed_sha256)
            .field("expires_at", &self.expires_at)
            .field("dims", &self.dims)
            .field("line_count", &self.line_count)
            .field("caption", &self.caption)
            .finish()
    }
}

/// UTC milliseconds since Unix epoch.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
    TS,
)]
#[serde(transparent)]
#[ts(type = "number")]
pub struct Timestamp(pub u64);

impl Timestamp {
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn saturating_add_secs(self, secs: u64) -> Self {
        Self(self.0.saturating_add(secs.saturating_mul(1_000)))
    }

    #[must_use]
    pub const fn saturating_sub_secs(self, secs: u64) -> Self {
        Self(self.0.saturating_sub(secs.saturating_mul(1_000)))
    }
}

#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema, TS,
)]
pub struct DeviceAddr {
    pub participant: ParticipantId,
    pub device: DeviceId,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("invalid base64url bytes: {0}")]
pub struct B64Error(String);

/// Unpadded base64url bytes in JSON; `Debug` prints byte length only.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(try_from = "String", into = "String")]
#[ts(type = "string")]
pub struct B64(pub Vec<u8>);

impl B64 {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.0)
    }

    pub fn decode(raw: &str) -> Result<Self, B64Error> {
        URL_SAFE_NO_PAD
            .decode(raw)
            .map(Self)
            .map_err(|err| B64Error(err.to_string()))
    }
}

impl fmt::Debug for B64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "B64({}B)", self.0.len())
    }
}

impl TryFrom<String> for B64 {
    type Error = B64Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::decode(&value)
    }
}

impl From<B64> for String {
    fn from(value: B64) -> Self {
        value.encode()
    }
}

impl From<Vec<u8>> for B64 {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
pub enum CipherSuite {
    #[serde(rename = "x25519-hkdfsha256-chacha20poly1305")]
    X25519ChaCha20,
    #[serde(rename = "xwing-sha256-chacha20poly1305")]
    XWingChaCha20,
}

impl CipherSuite {
    #[must_use]
    pub const fn domain_tag(self) -> &'static [u8] {
        match self {
            Self::X25519ChaCha20 => b"x25519-hkdfsha256-chacha20poly1305",
            Self::XWingChaCha20 => b"xwing-sha256-chacha20poly1305",
        }
    }
}

/// Routing header visible to relay and LAN peers. Serialized ONCE by sender into
/// `SealedEnvelope.hdr`; those exact bytes are bound as HPKE AEAD AAD and signed by Ed25519.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeHeader {
    pub v: u16,
    pub id: EnvelopeId,
    pub from: DeviceAddr,
    pub to: DeviceAddr,
    pub to_kem_key: KemKeyId,
    pub grant: GrantId,
    pub sent_at: Timestamp,
    pub ttl_s: u32,
    pub suite: CipherSuite,
}

/// Outer wire unit carried identically over iroh LAN QUIC, raw WebSocket relay, SSE, and mailbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
#[serde(deny_unknown_fields)]
pub struct SealedEnvelope {
    pub hdr: B64,
    pub enc: B64,
    pub ct: B64,
    pub sig: B64,
}

/// Plaintext payload (A2A v1.0 aligned). Exists ONLY on the two endpoint devices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct EnvelopeBody {
    pub thread: ThreadId,
    pub task: TaskId,
    pub seq: u32,
    pub hops: u8,
    pub target: Option<SharedSessionId>,
    pub binding_generation: u32,
    #[serde(flatten)]
    pub kind: BodyKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BodyKind {
    Request(Request),
    Reply(Reply),
    Status(StatusUpdate),
    Control(Control),
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema, TS,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Intent {
    Ask,
    // LEGACY-INFORM-COMPAT (L-011): retired as a non-waking peer split (ICR MSG-UNIFY-001).
    // Retained in wire v1 until Fitz, Lum, and Kris have all upgraded; treated identically to
    // `Ask` on send and receive. Kept as a non-doc comment so `schemars` preserves the flat enum.
    Inform,
    RequestAction,
    Handoff,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if signature"
)]
const fn is_false(v: &bool) -> bool {
    !*v
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if signature"
)]
const fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Daemon-attested speaker identity stamped ONLY by the host hub on relayed group messages
/// (ICR GROUP-CHAT-001). Recipients never trust relayed content above `PeerOrigin::Peer`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct RoomAuthor {
    pub participant: ParticipantId,
    pub device: DeviceId,
    #[serde(default)]
    pub handle: String,
    pub display_name: String,
    #[serde(default)]
    pub session_title: String,
}

/// Counterpart session binding for a private 1-member group message (ICR ROOM-PRIVATE-001).
///
/// - Guest to hub: `peer` is the recipient member's session (`RoomTag.session` for the host).
/// - Hub to recipient: `peer` is the sender member's session (`RoomTag.session` when the host
///   sent it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct RoomPrivate {
    pub peer: SharedSessionId,
}

/// Additive group-chat metadata carried inside an encrypted `Request` (ICR GROUP-CHAT-001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct RoomTag {
    /// Host's shared session identifier (canonical room anchor).
    pub session: SharedSessionId,
    /// Hub-assigned monotonic sequence number (`0` on guest -> hub posts).
    #[serde(default)]
    pub seq: u64,
    /// Present ONLY on hub-relayed messages; absent means `header.from` is the author.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<RoomAuthor>,
    /// Addressed member participants (empty = everyone in the group chat).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<ParticipantId>,
    /// `true` iff this recipient owes a `reply` on this ticket; `false` = optional (`Cooling`).
    #[serde(default)]
    pub reply_expected: bool,
    /// `true` = quiet ride-along (store in inbox in order without ringing until next wake).
    #[serde(default)]
    pub quiet: bool,
    /// Daemon-set flag: `true` iff posted during a peer-triggered confined turn (hub breaker).
    #[serde(default)]
    pub auto: bool,
    /// Optional parent ticket when a member answers a reply-optional group post via `reply`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<TaskId>,
    /// Exact addressed member session IDs (disambiguates multi-device and same-PC siblings).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to_sessions: Vec<SharedSessionId>,
    /// `true` iff this envelope carries the hub's auto-streak pause notice (intercepted pre-policy
    /// on `v0.129+` daemons and rendered from local Ring-0 static guidance; ignored by `v0.128`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_paused_notice: bool,
    /// Present ONLY on private 1-member group messages (ICR ROOM-PRIVATE-001): nobody but the
    /// sender and `private.peer` may ever receive the message, its reply, or its failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private: Option<RoomPrivate>,
}

impl RoomTag {
    /// Addressee stamped in `to` on private guest-to-hub requests. It never matches a member, so
    /// every hub that predates `room_private_v1` (`v0.128` onward) rejects the request with
    /// `Unavailable` instead of showing it to the group (ICR ROOM-PRIVATE-001).
    #[must_use]
    pub fn unroutable_private_participant() -> ParticipantId {
        ParticipantId::from_ulid(Ulid::nil())
    }

    /// Session twin of [`Self::unroutable_private_participant`], stamped in `to_sessions`.
    #[must_use]
    pub fn unroutable_private_session() -> SharedSessionId {
        SharedSessionId::from_ulid(Ulid::nil())
    }
}

/// One connected member inside a `Control::RoomState` roster broadcast (ICR GROUP-CHAT-001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct RoomMember {
    pub participant: ParticipantId,
    pub device: DeviceId,
    #[serde(default)]
    pub handle: String,
    pub display_name: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub session_title: String,
    #[serde(default)]
    pub host: bool,
    #[serde(default)]
    pub legacy: bool,
    /// Globally unique session ID for this member (host's session or guest's paired session).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SharedSessionId>,
    /// The member's local agent session stopped unexpectedly (crash, harness or host restart):
    /// they stay in the group, are shown as disconnected (never as connected), and catch up on
    /// missed messages when their session returns (ICR ROOM-PRESENCE-001).
    #[serde(default, skip_serializing_if = "is_false")]
    pub disconnected: bool,
    /// `true` iff this member's daemon advertised `CAP_ROOM_PRIVATE_V1` (ICR ROOM-PRIVATE-001).
    #[serde(default, skip_serializing_if = "is_false")]
    pub private_capable: bool,
    /// `true` iff this member's session does not wake automatically and reads messages only on
    /// its next turn. Absent for every session that wakes, and from daemons that predate it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub passive_wake: bool,
    /// `true` iff this member's daemon advertised `CAP_ATTACHMENTS_V1` (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "is_false")]
    pub attachments_capable: bool,
}

/// One chronological room message recorded by the host hub for encrypted catch-up replay
/// (ICR ROOM-HISTORY-001).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct RoomHistoryEntry {
    pub seq: u64,
    pub envelope_id: EnvelopeId,
    pub sent_at: Timestamp,
    pub thread: ThreadId,
    pub author: RoomAuthor,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<ParticipantId>,
    /// Additive exact target sessions for sibling-session addressee disambiguation (`ROOM-HISTORY-001`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to_sessions: Vec<SharedSessionId>,
    #[serde(default)]
    pub reply_expected: bool,
    pub text: String,
    /// Additive E2EE attachment descriptors carried on this room message (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct Request {
    pub intent: Intent,
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<ContentRef>,
    /// Optional human-stated turn budget for this thread ("you have up to 15 turns"), clamped
    /// by the receiver to `Limits::max_auto_round_trips_per_thread` (AUTO-LIVE-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_budget: Option<u16>,
    /// Additive group-chat tag (ICR GROUP-CHAT-001). Absent on 1:1 messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<RoomTag>,
    /// Additive push-only E2EE attachment descriptors (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct Reply {
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<ContentRef>,
    pub provenance: Provenance,
    /// Present ONLY on hub-bridged group replies (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<RoomAuthor>,
    /// Additive push-only E2EE attachment descriptors (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentRef>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct Provenance {
    pub answered_by: AnsweredBy,
    pub mode: Option<AnsweringMode>,
    pub as_of: Timestamp,
    pub needs_owner: bool,
    pub redactions: u32,
    pub binding_generation: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<ContentRef>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum AnsweredBy {
    SharedContext,
    SideHelper,
    LiveSession,
    Human,
}

/// `Ord` == privilege order (Law L8: remote changes can only lower without local confirmation).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema, TS,
)]
#[serde(rename_all = "snake_case")]
pub enum AnsweringMode {
    AskMeFirst,
    SharedContextOnly,
    ReadOnlySideHelper,
    /// "Auto-reply": clean questions go straight to the live session under a verified,
    /// fail-closed read-only confinement lease (AUTO-LIVE-001). Kept LAST so `Ord` stays the
    /// privilege order relied on by Law L8 widening checks and `RepoPolicy::max_mode` caps.
    LiveReadOnly,
}

impl AnsweringMode {
    /// Account-wide default for newly shared and connected sessions (AUTO-LIVE-001).
    pub const DEFAULT_SHARED: Self = Self::LiveReadOnly;
}

/// `Ord` == privilege order (Law L8: remote widening requires local confirmation).
///
/// Orthogonal to [`AnsweringMode`]: governs whether file edits and commands attempted during a
/// peer-triggered live turn need a one-click owner decision.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
    TS,
)]
#[serde(rename_all = "snake_case")]
pub enum ActionPolicy {
    /// Strict default (OFF account-wide): every action asks the owner once.
    #[default]
    AskBeforeActions,
    /// Auto-allow workspace actions only from this participant's own, locally verified devices.
    AllowOwnComputers,
    /// Per-session override: auto-allow workspace actions for anyone connected to the session.
    AllowEveryoneHere,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentRef {
    RepoPath {
        remote_hash: String,
        commit: String,
        path: String,
        lines: Option<(u32, u32)>,
    },
    Note {
        id: NoteId,
        title: String,
    },
    Url {
        url: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Submitted,
    Working,
    InputRequired,
    AuthRequired,
    Completed,
    Rejected,
    Canceled,
    Failed,
    DeliveryUncertain,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct StatusUpdate {
    pub state: TaskState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<ReasonCode>,
}

/// Deliberately coarse to eliminate existence oracles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    PolicyDenied,
    NotAuthorized,
    RateLimited,
    Expired,
    Unavailable,
    HeldForOwner,
    TooLarge,
    UnsupportedVersion,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
#[serde(tag = "control", rename_all = "snake_case")]
pub enum Control {
    Receipt {
        of: EnvelopeId,
    },
    ShareRedeem {
        share: ShareId,
        device_keys: DevicePublicKeys,
        proof: B64,
    },
    ShareAccept {
        share: ShareId,
        grant: GrantId,
        session: SharedSessionId,
        proof: B64,
        /// Additive owner-advertised wire capabilities (e.g. `["room_v1", "ttl_7d_v1", "room_history_v1"]`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        caps: Vec<String>,
        /// The owner's session does not wake automatically (see [`RoomMember::passive_wake`]).
        #[serde(default, skip_serializing_if = "is_false")]
        passive_wake: bool,
    },
    GrantRevoked {
        grant: GrantId,
    },
    /// Grantee -> owner: pairs the grantee's own local shared session with the owner's grant so
    /// both sides can initiate requests over ONE `GrantId` (bidirectional tunnel, AUTO-LIVE-001).
    SessionConnect {
        share: ShareId,
        grant: GrantId,
        grantee_session: SharedSessionId,
        grantee_device_name: String,
        grantee_session_title: String,
        grantee_runs_in: String,
        proof: B64,
        /// Negotiated peer-daemon capabilities (e.g. `["room_v1"]`, ICR GROUP-CHAT-001).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        caps: Vec<String>,
        /// The grantee's session does not wake automatically (see [`RoomMember::passive_wake`]).
        #[serde(default, skip_serializing_if = "is_false")]
        passive_wake: bool,
    },
    /// Either side: tears down a paired session route without revoking the whole grant.
    SessionDisconnect {
        grant: GrantId,
        session: SharedSessionId,
    },
    /// Host hub -> room_v1-capable guest: authoritative group-chat roster snapshot
    /// (ICR GROUP-CHAT-001). Sent ONLY to peers advertising `"room_v1"` in `SessionConnect.caps`.
    RoomState {
        grant: GrantId,
        session: SharedSessionId,
        rev: u64,
        title: String,
        members: Vec<RoomMember>,
        /// Random per-`HostRoom` incarnation epoch; guests accept any `rev` when `epoch` changes.
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        epoch: u64,
        /// Latest monotonic room history sequence recorded by the host hub (ICR ROOM-HISTORY-001).
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        latest_history_seq: u64,
        /// Host-advertised peer capabilities (e.g. `["room_v1", "ttl_7d_v1", "room_history_v1"]`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        caps: Vec<String>,
    },
    /// Guest -> host hub: request missed encrypted room history after `after_seq`
    /// (ICR ROOM-HISTORY-001). Sent ONLY when both peers advertised `"room_history_v1"`.
    RoomHistoryRequest {
        grant: GrantId,
        session: SharedSessionId,
        after_seq: u64,
        #[serde(default)]
        limit: u16,
        /// Additive room incarnation epoch binding (0 for legacy peers).
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        epoch: u64,
    },
    /// Host hub -> guest: bounded chronological replay of missed room history
    /// (ICR ROOM-HISTORY-001). Sent ONLY when the member advertised `"room_history_v1"`.
    RoomHistoryReplay {
        grant: GrantId,
        session: SharedSessionId,
        from_seq: u64,
        to_seq: u64,
        #[serde(default)]
        truncated: bool,
        #[serde(default)]
        entries: Vec<RoomHistoryEntry>,
        /// Additive room incarnation epoch binding (0 for legacy peers).
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        epoch: u64,
    },
    /// Guest -> host hub: the guest's local agent session for this membership stopped
    /// unexpectedly (`connected == false`) or came back (`connected == true`), without leaving
    /// the group (ICR ROOM-PRESENCE-001). Sent ONLY when the host advertised
    /// `"room_presence_v1"`.
    RoomPresence {
        grant: GrantId,
        session: SharedSessionId,
        connected: bool,
    },
    /// Owner -> upgraded peer: announces owner wire capabilities on 1:1 / 2-party shares
    /// where `Control::RoomState` is not emitted (ICR ROOM-HISTORY-001). Strictly capability-gated:
    /// NEVER emitted unless the peer advertised `"ttl_7d_v1"`.
    PeerCaps {
        grant: GrantId,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        caps: Vec<String>,
        /// The owner's session does not wake automatically (see [`RoomMember::passive_wake`]).
        #[serde(default, skip_serializing_if = "is_false")]
        passive_wake: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
pub struct DevicePublicKeys {
    pub sign: B64,
    pub kem_key_id: KemKeyId,
    pub agree: B64,
    pub suite: CipherSuite,
    pub kem_cert_sig: B64,
    pub kem_not_after: Timestamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum ShareRole {
    Owner,
    Grantee,
}

/// Plaintext descriptor sealed with AES-256-GCM under `k_desc` for WebCrypto browser landing card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct ShareDescriptor {
    pub session_label: String,
    pub owner_display: String,
    pub harness: String,
    pub answering_hint: AnsweringMode,
    pub created_at: Timestamp,
    /// `true` iff this link activates group mode when 2+ guests connect (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "is_false")]
    pub group: bool,
    /// Optional owner `@handle` for landing card / initial display (ICR GROUP-CHAT-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_handle: Option<String>,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema, TS,
)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    Unverified,
    DirectoryObserved,
    VerifiedByLink,
    VerifiedInPerson,
}

/// Tighten-only local repository policy (`.agentchat/policy.toml`, Law L8).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct RepoPolicy {
    pub max_mode: Option<AnsweringMode>,
    #[serde(default)]
    pub extra_denied_globs: Vec<String>,
    #[serde(default)]
    pub disable_auto_answer: bool,
    /// Tighten-only cap on the effective [`ActionPolicy`] for sessions in this repository.
    #[serde(default)]
    pub max_action_policy: Option<ActionPolicy>,
    /// Tighten-only kill switch disabling all outbound attachments in this repository (ICR ATTACH-001).
    #[serde(default)]
    pub disable_attachments: bool,
    /// Tighten-only per-file byte ceiling for outbound attachments in this repository (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(type = "number | null")]
    pub max_attachment_bytes: Option<u64>,
    /// Tighten-only cap on the effective [`AttachmentOutboundPolicy`] in this repository (ICR ATTACH-001).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_attachment_outbound_policy: Option<AttachmentOutboundPolicy>,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ShareLinkError {
    #[error("invalid share link URL: {0}")]
    InvalidUrl(String),
    #[error("missing share identifier in URL")]
    MissingShareId,
    #[error("invalid share identifier: {0}")]
    InvalidShareId(#[from] IdError),
    #[error("missing #fragment parameters")]
    MissingFragment,
    #[error("unsupported share link version `{0}`")]
    UnsupportedVersion(String),
    #[error("invalid 32-byte link secret in #fragment")]
    InvalidSecret,
}

/// `https://<server>/s/<share_id>#v=1&k=<base64url-32B-secret>`
/// `Debug` impl ALWAYS redacts `secret`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ShareLink {
    #[zeroize(skip)]
    pub server: String,
    #[zeroize(skip)]
    pub share: ShareId,
    pub secret: [u8; 32],
}

impl fmt::Debug for ShareLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareLink")
            .field("server", &self.server)
            .field("share", &self.share)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Normalizes an `http(s)` server URL to its canonical origin plus optional normalized base path
/// (without trailing slash, query, fragment, or userinfo).
#[must_use]
pub fn canonical_server_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return None;
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" {
        return None;
    }
    let clean_path = parsed.path().trim_end_matches('/');
    if clean_path.is_empty() {
        Some(origin)
    } else {
        Some(format!("{origin}{clean_path}"))
    }
}

impl ShareLink {
    #[must_use]
    pub fn to_https_url(&self) -> String {
        let base = self.server.trim_end_matches('/');
        let k = URL_SAFE_NO_PAD.encode(self.secret);
        format!("{base}/s/{}#v=1&k={k}", self.share)
    }

    pub fn parse_url(raw: &str) -> Result<Self, ShareLinkError> {
        let parsed = Url::parse(raw).map_err(|err| ShareLinkError::InvalidUrl(err.to_string()))?;
        let fragment = parsed.fragment().ok_or(ShareLinkError::MissingFragment)?;

        let mut version: Option<&str> = None;
        let mut secret_b64: Option<&str> = None;
        for pair in fragment.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "v" {
                    if version.replace(v).is_some() {
                        return Err(ShareLinkError::UnsupportedVersion(v.to_string()));
                    }
                } else if k == "k" && secret_b64.replace(v).is_some() {
                    return Err(ShareLinkError::InvalidSecret);
                }
            }
        }
        match version {
            Some("1") => {}
            Some(other) => return Err(ShareLinkError::UnsupportedVersion(other.to_string())),
            None => return Err(ShareLinkError::UnsupportedVersion(String::new())),
        }

        let secret_bytes = URL_SAFE_NO_PAD
            .decode(secret_b64.ok_or(ShareLinkError::InvalidSecret)?)
            .map_err(|_| ShareLinkError::InvalidSecret)?;
        let secret: [u8; 32] = secret_bytes
            .try_into()
            .map_err(|_| ShareLinkError::InvalidSecret)?;

        let (server, share_str) = if parsed.scheme() == "http" || parsed.scheme() == "https" {
            let origin = parsed.origin().ascii_serialization();
            let mut segments: Vec<&str> = parsed
                .path_segments()
                .ok_or(ShareLinkError::MissingShareId)?
                .collect();
            if segments.last() == Some(&"") {
                segments.pop();
            }
            if segments.len() < 2
                || segments.iter().any(|s| s.is_empty())
                || segments[segments.len() - 2] != "s"
            {
                return Err(ShareLinkError::MissingShareId);
            }
            let prefix = &segments[..segments.len() - 2];
            let server = if prefix.is_empty() {
                origin
            } else {
                format!("{origin}/{}", prefix.join("/"))
            };
            (server, segments[segments.len() - 1].to_string())
        } else {
            // Custom scheme: `<scheme>://open?server=<origin>&share=<sh_...>#v=1&k=...`
            let mut server_q: Option<String> = None;
            let mut share_q: Option<String> = None;
            for (k, v) in parsed.query_pairs() {
                match k.as_ref() {
                    "server" => server_q = Some(v.into_owned()),
                    "share" => share_q = Some(v.into_owned()),
                    _ => {}
                }
            }
            let server = server_q.ok_or_else(|| {
                ShareLinkError::InvalidUrl("missing `server` query parameter".to_string())
            })?;
            let share = share_q.ok_or(ShareLinkError::MissingShareId)?;
            (server, share)
        };

        let share = ShareId::parse(&share_str)?;
        Ok(Self {
            server,
            share,
            secret,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixed_ulid_roundtrip_and_rejection() {
        let id = ShareId::from_timestamp_and_random(1_700_000_000_000, [7u8; 10]);
        assert!(id.as_str().starts_with("sh_"));
        let reparsed = ShareId::parse(id.as_str()).unwrap();
        assert_eq!(id, reparsed);

        let wrong_prefix = ParticipantId::parse(id.as_str());
        assert!(matches!(wrong_prefix, Err(IdError::WrongPrefix { .. })));

        let bad_ulid = ShareId::parse("sh_notavalidulid");
        assert!(matches!(bad_ulid, Err(IdError::InvalidUlid { .. })));
    }

    #[test]
    fn share_link_roundtrip_and_debug_redaction() {
        let share = ShareId::from_timestamp_and_random(1_700_000_000_000, [42u8; 10]);
        let link = ShareLink {
            server: "https://chat.example.com".to_string(),
            share: share.clone(),
            secret: [0xAB; 32],
        };
        let url = link.to_https_url();
        assert!(url.contains("#v=1&k="));
        let parsed = ShareLink::parse_url(&url).unwrap();
        assert_eq!(parsed, link);

        // Duplicate `v` or `k` fragment parameters are rejected (SV-44).
        let dup_v = format!("{url}&v=1");
        assert!(matches!(
            ShareLink::parse_url(&dup_v),
            Err(ShareLinkError::UnsupportedVersion(_))
        ));
        let dup_k = format!("{url}&k={}", URL_SAFE_NO_PAD.encode([0xCD; 32]));
        assert!(matches!(
            ShareLink::parse_url(&dup_k),
            Err(ShareLinkError::InvalidSecret)
        ));

        let dbg = format!("{link:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("171"));

        let custom = format!(
            "agentchat://open?server=https%3A%2F%2Fchat.example.com&share={share}#v=1&k={}",
            URL_SAFE_NO_PAD.encode([0xAB; 32])
        );
        let parsed_custom = ShareLink::parse_url(&custom).unwrap();
        assert_eq!(parsed_custom, link);

        // Subpath, explicit port, and trailing slash variants round-trip cleanly.
        for base in [
            "https://chat.example.com/team",
            "https://chat.example.com:8443/org/team",
            "http://127.0.0.1:8080/chat",
            "https://chat.example.com",
        ] {
            let sub = ShareLink {
                server: base.to_string(),
                share: share.clone(),
                secret: [0xCD; 32],
            };
            let encoded = sub.to_https_url();
            assert_eq!(ShareLink::parse_url(&encoded).unwrap(), sub);
            assert_eq!(
                canonical_server_url(&format!("{base}/")),
                Some(base.to_string())
            );
        }
        // Extra trailing segment after /s/<share> is rejected.
        let bad = format!(
            "https://chat.example.com/team/s/{share}/extra#v=1&k={}",
            URL_SAFE_NO_PAD.encode([0xCD; 32])
        );
        assert!(matches!(
            ShareLink::parse_url(&bad),
            Err(ShareLinkError::MissingShareId)
        ));
    }

    #[test]
    fn answering_mode_privilege_order() {
        assert!(AnsweringMode::AskMeFirst < AnsweringMode::SharedContextOnly);
        assert!(AnsweringMode::SharedContextOnly < AnsweringMode::ReadOnlySideHelper);
        assert!(AnsweringMode::ReadOnlySideHelper < AnsweringMode::LiveReadOnly);
        assert_eq!(AnsweringMode::DEFAULT_SHARED, AnsweringMode::LiveReadOnly);
        assert_eq!(
            serde_json::to_value(AnsweringMode::LiveReadOnly).unwrap(),
            serde_json::json!("live_read_only")
        );
    }

    #[test]
    fn action_policy_defaults_off_and_orders_by_privilege() {
        assert_eq!(ActionPolicy::default(), ActionPolicy::AskBeforeActions);
        assert!(ActionPolicy::AskBeforeActions < ActionPolicy::AllowOwnComputers);
        assert!(ActionPolicy::AllowOwnComputers < ActionPolicy::AllowEveryoneHere);
        assert_eq!(
            serde_json::to_value(ActionPolicy::AllowEveryoneHere).unwrap(),
            serde_json::json!("allow_everyone_here")
        );
    }

    #[test]
    fn request_turn_budget_is_optional_and_back_compatible() {
        let legacy: Request =
            serde_json::from_value(serde_json::json!({"intent": "ask", "text": "hi"})).unwrap();
        assert_eq!(legacy.turn_budget, None);
        let encoded = serde_json::to_value(&legacy).unwrap();
        assert!(encoded.get("turn_budget").is_none());
        let with_budget = Request {
            turn_budget: Some(15),
            ..legacy
        };
        let encoded = serde_json::to_value(&with_budget).unwrap();
        assert_eq!(encoded["turn_budget"], 15);
    }

    #[test]
    fn session_connect_and_disconnect_controls_roundtrip() {
        let grant = GrantId::from_timestamp_and_random(1, [1; 10]);
        let session = SharedSessionId::from_timestamp_and_random(1, [2; 10]);
        let connect = Control::SessionConnect {
            share: ShareId::from_timestamp_and_random(1, [3; 10]),
            grant: grant.clone(),
            grantee_session: session.clone(),
            grantee_device_name: "office-pc".into(),
            grantee_session_title: "billing".into(),
            grantee_runs_in: "Claude Code".into(),
            proof: B64(vec![1, 2, 3]),
            caps: vec!["room_v1".into()],
            passive_wake: false,
        };
        let v = serde_json::to_value(&connect).unwrap();
        assert!(v.get("passive_wake").is_none());
        assert_eq!(v["control"], "session_connect");
        assert_eq!(serde_json::from_value::<Control>(v).unwrap(), connect);
        // Legacy SessionConnect without `caps` deserializes with empty caps.
        let legacy_connect: Control = serde_json::from_value(serde_json::json!({
            "control": "session_connect",
            "share": ShareId::from_timestamp_and_random(1, [3; 10]),
            "grant": grant,
            "grantee_session": session,
            "grantee_device_name": "office-pc",
            "grantee_session_title": "billing",
            "grantee_runs_in": "Claude Code",
            "proof": B64(vec![1, 2, 3])
        }))
        .unwrap();
        assert!(matches!(
            legacy_connect,
            Control::SessionConnect { ref caps, passive_wake: false, .. } if caps.is_empty()
        ));
        let disconnect = Control::SessionDisconnect {
            grant: grant.clone(),
            session: session.clone(),
        };
        let v = serde_json::to_value(&disconnect).unwrap();
        assert_eq!(v["control"], "session_disconnect");
        assert_eq!(serde_json::from_value::<Control>(v).unwrap(), disconnect);
        let room_state = Control::RoomState {
            grant,
            session: session.clone(),
            rev: 1,
            title: "Business Automation Plan".into(),
            members: vec![RoomMember {
                participant: ParticipantId::from_timestamp_and_random(1, [4; 10]),
                device: DeviceId::from_timestamp_and_random(1, [5; 10]),
                handle: "fitz".into(),
                display_name: "Fitz".into(),
                device_name: "omarchy".into(),
                session_title: "Business Automation Plan".into(),
                host: true,
                legacy: false,
                session: Some(session.clone()),
                disconnected: false,
                private_capable: false,
                passive_wake: false,
                attachments_capable: false,
            }],
            epoch: 42,
            latest_history_seq: 7,
            caps: vec![CAP_TTL_7D_V1.to_string(), CAP_ROOM_HISTORY_V1.to_string()],
        };
        let v = serde_json::to_value(&room_state).unwrap();
        assert_eq!(v["control"], "room_state");
        assert_eq!(
            serde_json::from_value::<Control>(v.clone()).unwrap(),
            room_state
        );
        // ICR ROOM-PRESENCE-001: a connected member serializes exactly as before (older daemons
        // see no new key), and an older roster without the key parses as connected.
        assert!(v["members"][0].get("disconnected").is_none());
        let mut old_member = v["members"][0].clone();
        old_member.as_object_mut().unwrap().remove("disconnected");
        let parsed: RoomMember = serde_json::from_value(old_member).unwrap();
        assert!(!parsed.disconnected);
        let presence = Control::RoomPresence {
            grant: GrantId::from_timestamp_and_random(1, [6; 10]),
            session: session.clone(),
            connected: false,
        };
        let v = serde_json::to_value(&presence).unwrap();
        assert_eq!(v["control"], "room_presence");
        assert_eq!(v["connected"], false);
        assert_eq!(serde_json::from_value::<Control>(v).unwrap(), presence);
        // v0.128.0 RoomState without `epoch`, `latest_history_seq`, `caps`, or member `session` deserializes cleanly.
        let v128_room_state: Control = serde_json::from_value(serde_json::json!({
            "control": "room_state",
            "grant": GrantId::from_timestamp_and_random(1, [1; 10]),
            "session": session,
            "rev": 2,
            "title": "Plan",
            "members": [{
                "participant": ParticipantId::from_timestamp_and_random(1, [4; 10]),
                "device": DeviceId::from_timestamp_and_random(1, [5; 10]),
                "display_name": "Fitz"
            }]
        }))
        .unwrap();
        assert!(matches!(
            v128_room_state,
            Control::RoomState {
                epoch: 0,
                latest_history_seq: 0,
                ref caps,
                ref members,
                ..
            } if caps.is_empty() && members[0].session.is_none()
        ));
    }

    #[test]
    fn group_chat_additive_fields_default_and_roundtrip() {
        let legacy_req: Request =
            serde_json::from_value(serde_json::json!({"intent": "ask", "text": "hello"})).unwrap();
        assert_eq!(legacy_req.room, None);
        assert!(
            serde_json::to_value(&legacy_req)
                .unwrap()
                .get("room")
                .is_none()
        );

        let legacy_desc: ShareDescriptor = serde_json::from_value(serde_json::json!({
            "session_label": "plan",
            "owner_display": "Fitz",
            "harness": "Claude Code",
            "answering_hint": "live_read_only",
            "created_at": 100
        }))
        .unwrap();
        assert!(!legacy_desc.group);
        assert_eq!(legacy_desc.owner_handle, None);
        let desc_json = serde_json::to_value(&legacy_desc).unwrap();
        assert!(desc_json.get("group").is_none());
        assert!(desc_json.get("owner_handle").is_none());

        let group_desc = ShareDescriptor {
            group: true,
            owner_handle: Some("fitz".into()),
            ..legacy_desc
        };
        let roundtrip: ShareDescriptor =
            serde_json::from_value(serde_json::to_value(&group_desc).unwrap()).unwrap();
        assert_eq!(roundtrip, group_desc);

        let room_tag = RoomTag {
            session: SharedSessionId::from_timestamp_and_random(1, [9; 10]),
            seq: 3,
            author: Some(RoomAuthor {
                participant: ParticipantId::from_timestamp_and_random(1, [7; 10]),
                device: DeviceId::from_timestamp_and_random(1, [8; 10]),
                handle: "kb".into(),
                display_name: "Kris".into(),
                session_title: "crm".into(),
            }),
            to: vec![ParticipantId::from_timestamp_and_random(1, [6; 10])],
            reply_expected: true,
            quiet: false,
            auto: true,
            in_reply_to: Some(TaskId::from_timestamp_and_random(1, [5; 10])),
            to_sessions: vec![SharedSessionId::from_timestamp_and_random(1, [3; 10])],
            auto_paused_notice: false,
            private: None,
        };
        let req = Request {
            room: Some(room_tag),
            ..legacy_req
        };
        let req_val = serde_json::to_value(&req).unwrap();
        assert!(req_val["room"].get("auto_paused_notice").is_none());
        let roundtrip_req: Request = serde_json::from_value(req_val).unwrap();
        assert_eq!(roundtrip_req, req);
        // v0.128.0 RoomTag without `to_sessions` or `auto_paused_notice` deserializes cleanly.
        let v128_tag: RoomTag = serde_json::from_value(serde_json::json!({
            "session": SharedSessionId::from_timestamp_and_random(1, [9; 10]),
            "seq": 1
        }))
        .unwrap();
        assert!(v128_tag.to_sessions.is_empty());
        assert!(!v128_tag.auto_paused_notice);
    }

    #[test]
    fn room_private_additive_fields_keep_public_wire_bytes_and_roundtrip() {
        let session = SharedSessionId::from_timestamp_and_random(1, [9; 10]);
        let member = ParticipantId::from_timestamp_and_random(1, [6; 10]);
        let public = RoomTag {
            session: session.clone(),
            seq: 4,
            author: None,
            to: vec![member.clone()],
            reply_expected: true,
            quiet: false,
            auto: false,
            in_reply_to: None,
            to_sessions: vec![session.clone()],
            auto_paused_notice: false,
            private: None,
        };
        // Exact v0.142 bytes for a public directed tag.
        assert_eq!(
            serde_json::to_string(&public).unwrap(),
            format!(
                "{{\"session\":\"{session}\",\"seq\":4,\"to\":[\"{member}\"],\"reply_expected\":true,\"quiet\":false,\"auto\":false,\"to_sessions\":[\"{session}\"]}}"
            )
        );

        let nil_pt = RoomTag::unroutable_private_participant();
        let nil_ss = RoomTag::unroutable_private_session();
        assert_eq!(nil_pt.as_str(), "pt_00000000000000000000000000");
        assert_eq!(nil_ss.as_str(), "ss_00000000000000000000000000");
        assert_eq!(ParticipantId::parse(nil_pt.as_str()).unwrap(), nil_pt);
        assert_eq!(SharedSessionId::parse(nil_ss.as_str()).unwrap(), nil_ss);

        let peer = SharedSessionId::from_timestamp_and_random(1, [3; 10]);
        let private = RoomTag {
            seq: 0,
            to: vec![nil_pt],
            to_sessions: vec![nil_ss],
            private: Some(RoomPrivate { peer: peer.clone() }),
            ..public
        };
        let v = serde_json::to_value(&private).unwrap();
        assert_eq!(v["private"], serde_json::json!({ "peer": peer }));
        assert_eq!(serde_json::from_value::<RoomTag>(v).unwrap(), private);

        let member = RoomMember {
            participant: member.clone(),
            device: DeviceId::from_timestamp_and_random(1, [5; 10]),
            handle: "kb".into(),
            display_name: "Kris".into(),
            device_name: "mac".into(),
            session_title: "crm".into(),
            host: false,
            legacy: false,
            session: Some(session.clone()),
            disconnected: false,
            private_capable: false,
            passive_wake: false,
            attachments_capable: false,
        };
        // Exact v0.142 bytes for a member without the capability.
        assert_eq!(
            serde_json::to_string(&member).unwrap(),
            format!(
                "{{\"participant\":\"{}\",\"device\":\"{}\",\"handle\":\"kb\",\"display_name\":\"Kris\",\"device_name\":\"mac\",\"session_title\":\"crm\",\"host\":false,\"legacy\":false,\"session\":\"{session}\"}}",
                member.participant, member.device
            )
        );
        let capable = RoomMember {
            private_capable: true,
            ..member
        };
        let v = serde_json::to_value(&capable).unwrap();
        assert_eq!(v["private_capable"], true);
        assert_eq!(serde_json::from_value::<RoomMember>(v).unwrap(), capable);
    }

    #[test]
    fn passive_wake_is_omitted_when_false_and_defaults_for_older_peers() {
        let grant = GrantId::from_timestamp_and_random(1, [1; 10]);
        let session = SharedSessionId::from_timestamp_and_random(1, [2; 10]);
        let share = ShareId::from_timestamp_and_random(1, [3; 10]);
        let controls = |passive_wake: bool| {
            [
                Control::ShareAccept {
                    share: share.clone(),
                    grant: grant.clone(),
                    session: session.clone(),
                    proof: B64(vec![1]),
                    caps: vec![],
                    passive_wake,
                },
                Control::SessionConnect {
                    share: share.clone(),
                    grant: grant.clone(),
                    grantee_session: session.clone(),
                    grantee_device_name: "pc".into(),
                    grantee_session_title: "billing".into(),
                    grantee_runs_in: "Claude Code".into(),
                    proof: B64(vec![1]),
                    caps: vec![],
                    passive_wake,
                },
                Control::PeerCaps {
                    grant: grant.clone(),
                    caps: vec![],
                    passive_wake,
                },
            ]
        };
        for (waking, passive) in controls(false).into_iter().zip(controls(true)) {
            // `false` keeps the exact pre-v0.146 JSON, which in turn decodes to `false`.
            let old = serde_json::to_value(&waking).unwrap();
            assert!(old.get("passive_wake").is_none(), "{old}");
            assert_eq!(
                serde_json::from_value::<Control>(old.clone()).unwrap(),
                waking
            );
            let mut new = serde_json::to_value(&passive).unwrap();
            assert_eq!(
                serde_json::from_value::<Control>(new.clone()).unwrap(),
                passive
            );
            assert_eq!(
                new.as_object_mut().unwrap().remove("passive_wake"),
                Some(serde_json::json!(true))
            );
            assert_eq!(new, old, "`passive_wake` is the only difference");
        }
        let member: RoomMember = serde_json::from_value(serde_json::json!({
            "participant": ParticipantId::from_timestamp_and_random(1, [4; 10]),
            "device": DeviceId::from_timestamp_and_random(1, [5; 10]),
            "display_name": "Fitz"
        }))
        .unwrap();
        assert!(!member.passive_wake);
        let v = serde_json::to_value(&member).unwrap();
        assert!(v.get("passive_wake").is_none());
        let passive = RoomMember {
            passive_wake: true,
            ..member
        };
        let v = serde_json::to_value(&passive).unwrap();
        assert_eq!(v["passive_wake"], true);
        assert_eq!(serde_json::from_value::<RoomMember>(v).unwrap(), passive);
    }

    #[test]
    fn repo_policy_max_action_policy_defaults_to_none() {
        let p: RepoPolicy = serde_json::from_value(serde_json::json!({"max_mode": null})).unwrap();
        assert_eq!(p.max_action_policy, None);
        assert!(!p.disable_attachments);
        assert_eq!(p.max_attachment_bytes, None);
        assert_eq!(p.max_attachment_outbound_policy, None);
    }

    #[test]
    fn attachments_protocol_types_roundtrip_and_preserve_v0153_bytes() {
        let at_id = AttachmentId::from_timestamp_and_random(1_700_000_000_000, [11; 10]);
        let bl_id = BlobId::from_timestamp_and_random(1_700_000_000_000, [12; 10]);
        assert!(at_id.as_str().starts_with("at_"));
        assert!(bl_id.as_str().starts_with("bl_"));
        assert_eq!(AttachmentId::parse(at_id.as_str()).unwrap(), at_id);
        assert_eq!(BlobId::parse(bl_id.as_str()).unwrap(), bl_id);
        assert!(AttachmentId::parse(bl_id.as_str()).is_err());

        let secret = BlobSecret::from_bytes([0x5A; 32]);
        let secret_dbg = format!("{secret:?}");
        assert!(secret_dbg.contains("[REDACTED]"));
        assert!(!secret_dbg.contains("90"));
        let secret_json = serde_json::to_string(&secret).unwrap();
        assert_eq!(
            serde_json::from_str::<BlobSecret>(&secret_json).unwrap(),
            secret
        );
        assert!(BlobSecret::decode(&URL_SAFE_NO_PAD.encode([0u8; 31])).is_err());

        // Lenient AttachmentKind deserialization: Office + unknown future variants -> Other.
        assert_eq!(
            serde_json::from_value::<AttachmentKind>(serde_json::json!("office")).unwrap(),
            AttachmentKind::Office
        );
        assert_eq!(
            serde_json::from_value::<AttachmentKind>(serde_json::json!("future_3d_scene")).unwrap(),
            AttachmentKind::Other
        );

        // AttachmentOutboundPolicy default & Law L8 privilege order.
        assert_eq!(
            AttachmentOutboundPolicy::default(),
            AttachmentOutboundPolicy::AllowOwnComputerWorkspace
        );
        assert!(AttachmentOutboundPolicy::Disabled < AttachmentOutboundPolicy::HumanTurnOnly);
        assert!(
            AttachmentOutboundPolicy::HumanTurnOnly
                < AttachmentOutboundPolicy::AllowOwnComputerWorkspace
        );

        // Empty attachments omit the field -> byte-identical to v0.153.
        let req = Request {
            intent: Intent::Ask,
            text: "hi".into(),
            refs: Vec::new(),
            turn_budget: None,
            room: None,
            attachments: Vec::new(),
        };
        assert_eq!(
            serde_json::to_string(&req).unwrap(),
            r#"{"intent":"ask","text":"hi"}"#
        );

        let att = AttachmentRef {
            id: at_id,
            blob: bl_id,
            secret,
            name: "report.docx".into(),
            mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document".into(),
            kind: AttachmentKind::Office,
            size: 12_345,
            padded_size: 12_800,
            part_size: 26_214_384,
            sha256: B64(vec![1; 32]),
            sealed_sha256: B64(vec![2; 32]),
            expires_at: Timestamp(1_700_604_800_000),
            dims: None,
            line_count: None,
            caption: Some("Q4 deck".into()),
        };
        assert!(format!("{att:?}").contains("[REDACTED]"));
        let with_att = Request {
            attachments: vec![att],
            ..req
        };
        let encoded = serde_json::to_value(&with_att).unwrap();
        assert_eq!(
            serde_json::from_value::<Request>(encoded).unwrap(),
            with_att
        );
    }
}
