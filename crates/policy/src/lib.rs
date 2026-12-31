#![forbid(unsafe_code)]

//! Ring-0 deterministic 13-stage Policy Guard, sanitizer, tripwires, outbound DLP gate,
//! and Derived Limits Ledger (WP-1).
//!
//! Enforces Law L6: `Cleared<T>` is constructible ONLY inside this crate, `Doorbell` and
//! `QuietNote` carry ZERO peer free-text fields, and `Route::LiveSession` is unreachable
//! from `evaluate_inbound` (obtainable solely via `release(..., OwnerDecision::ApproveLive)`):
//! the inbound pipeline can only express routes through the private `AutoRoute` enum,
//! which has no live-session variant.
//!
//! AUTO-LIVE-001 adds two CONFINED live routes reachable from `evaluate_inbound`:
//! `Route::AutoLiveReadOnly` (clean `Ask`, effective mode `LiveReadOnly`, verified
//! proof-of-hook confinement) and `Route::AutoLiveAct` (clean `RequestAction` carrying an
//! unforgeable [`ActGrant`] minted solely by [`authorize_action`]). Pure tool confinement for
//! those turns lives in [`confine`].
//!
//! Every decision carries a content-free [`Receipt`] whose stage notes are `&'static str`
//! constants (never peer text). Rejections expose only coarse [`ReasonCode`]s to the
//! sender (zero-oracle: every authorization failure is `NotAuthorized`).

pub mod attach;
pub mod confine;
pub mod guidance;
mod sanitize;
mod tripwires;

use core::fmt;
use std::collections::BTreeSet;

use agentchat_crypto::{DeviceSecret, Opened};
use agentchat_protocol::{
    ActionPolicy, AnsweringMode, BodyKind, ContentRef, Control, DeviceAddr, EnvelopeBody,
    EnvelopeHeader, EnvelopeId, GrantId, Intent, PROTOCOL_VERSION, Provenance, ReasonCode,
    RepoPolicy, Request, RoomTag, SharedSessionId, TaskId, Timestamp,
};
use agentchat_scanner::{FindingKind, Scanner, Severity};
use hmac::{Hmac, KeyInit, Mac as _};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use ts_rs::TS;
use unicode_normalization::UnicodeNormalization as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use attach::{
    ACTIVE_PDF_BLOCKED_MESSAGE, ARCHIVE_BLOCKED_MESSAGE, ATTACHMENTS_DISABLED_MESSAGE,
    AttachCaller, AttachFacts, AttachScope, AttachVerdict, AttachmentFrame, AttachmentLine,
    DENIED_PATH_MESSAGE, EMPTY_FILE_MESSAGE, ENCRYPTED_PDF_BLOCKED_MESSAGE,
    EXECUTABLE_BLOCKED_MESSAGE, FILE_TOO_LARGE_MESSAGE, IMAGE_DIMS_EXCEEDED_MESSAGE,
    IMAGE_DIMS_UNREADABLE_MESSAGE, MAX_ATTACHMENT_CAPTION_CHARS, MAX_BLOB_PARTS,
    OFFICE_MACRO_BLOCKED_MESSAGE, OutboundAttachment, OutboundAttachmentInput,
    SAFE_FILE_NAME_MAX_CHARS, SCOPE_DENIED_MESSAGE, SafeFileName,
    UNSUPPORTED_BINARY_BLOCKED_MESSAGE, attach_scope, attachment_view_endpoint_hash,
    clear_outbound_attachment, frame_attachment_list, frame_peer_attachment,
    is_attachment_view_path, path_touches_attachment_views,
};
pub use sanitize::{
    has_mixed_script_token, is_forbidden_code_point, normalize_nfc, removal_total, sanitize,
    sanitize_attachment_text,
};
pub use tripwires::{TRIPWIRES_TOML, risk_chips};

type HmacSha256 = Hmac<Sha256>;

/// LEGACY-INFORM-COMPAT (L-011): Request-only compatibility helper (ICR MSG-UNIFY-001).
///
/// Maps retired `Intent::Inform` to `Intent::Ask` while leaving every other intent (`Ask`,
/// `RequestAction`, `Handoff`, and any future variant) untouched so Law L8 action/handoff gates
/// can never be silently downgraded. Never apply this to stored grants or non-request inbox
/// markers (`Reply` / `DaemonNotice`).
#[must_use]
pub const fn canonical_request_intent(intent: Intent) -> Intent {
    match intent {
        Intent::Inform => Intent::Ask,
        other => other,
    }
}

/// Unforgeable custody token — private fields, ONLY constructible inside `agentchat-policy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cleared<T> {
    inner: T,
    receipt: Receipt,
}

impl<T> Cleared<T> {
    #[must_use]
    pub fn get(&self) -> &T {
        &self.inner
    }

    #[must_use]
    pub fn receipt(&self) -> &Receipt {
        &self.receipt
    }

    #[must_use]
    pub fn into_parts(self) -> (T, Receipt) {
        (self.inner, self.receipt)
    }

    fn mint(inner: T, receipt: Receipt) -> Self {
        Self { inner, receipt }
    }
}

/// Maximum length of a [`SafeLabel`] in characters.
pub const SAFE_LABEL_MAX_CHARS: usize = 60;

fn is_safe_label_base_char(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                ' ' | '.'
                    | '_'
                    | '\''
                    | '-'
                    | '@'
                    | '('
                    | ')'
                    | '&'
                    | '+'
                    | ':'
                    | '#'
                    | '~'
                    | '['
                    | ']'
                    | '?'
                    | '!'
                    | '/'
                    | '%'
                    | '='
                    | '*'
            )
    } else {
        !ch.is_control()
            && !sanitize::is_forbidden_code_point(ch)
            && !sanitize::is_pua_or_noncharacter(ch)
            && !sanitize::is_basic_vs(u32::from(ch))
            && ch != FRAME_OPEN_SENTINEL
            && ch != FRAME_CLOSE_SENTINEL
    }
}

/// Sanitized safe label for LLM wake prompts (`Doorbell`, `QuietNote`) and framed banners
/// (`from="..."`, `room="..."`, `participants="..."`). Preserves Unicode letters/numbers,
/// emojis/symbols/punctuation (including valid `U+FE00..=U+FE0F` variation selectors directly
/// after a visible base char), and safe everyday ASCII punctuation, while stripping terminal
/// escapes, controls/BiDi/tags/invisibles, PUA/noncharacters, `<`, `>`, `"`, `⟦`, `⟧`, `,`,
/// `` ` ``, `\`, `;`, `$`, and leading `/` or `!`. NFC-normalized, length-capped at 60 chars,
/// and iterated to a fixed point. Deserialization re-sanitizes, so a persisted or received
/// label can never smuggle free text past the constructor.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, JsonSchema, TS)]
#[serde(transparent)]
pub struct SafeLabel(String);

impl SafeLabel {
    #[must_use]
    pub fn new(raw: &str) -> Self {
        // Strip terminal escape sequences (with their payloads) first so ANSI/OSC bytes
        // like `31m` or OSC 52 payloads never survive as alphanumeric characters.
        let mut stripped = String::with_capacity(raw.len());
        let _ = sanitize::strip_escapes(raw, &mut stripped);
        // Filtering can bring composable characters together (e.g. Hangul jamo split by a
        // removed control) or expose leading `/` / `!` / orphan variation selectors, so iterate
        // filter+NFC to a fixed point (bounded).
        let mut current = Self::filter_once(&stripped);
        for _ in 0..8 {
            let next = Self::filter_once(&current);
            if next == current {
                break;
            }
            current = next;
        }
        if current.is_empty() {
            Self("unnamed".to_string())
        } else {
            Self(current)
        }
    }

    fn filter_once(raw: &str) -> String {
        let mut filtered = String::with_capacity(raw.len());
        for ch in raw.chars() {
            let ch = match ch {
                c if c.is_whitespace() => ' ',
                '\u{2018}' | '\u{2019}' => '\'',
                other => other,
            };
            if sanitize::is_basic_vs(u32::from(ch)) {
                let prev_ok = filtered
                    .chars()
                    .next_back()
                    .is_some_and(|p| !p.is_whitespace() && !sanitize::is_basic_vs(u32::from(p)));
                if prev_ok {
                    filtered.push(ch);
                }
            } else if is_safe_label_base_char(ch) {
                filtered.push(ch);
            }
        }
        let mut out = String::with_capacity(filtered.len());
        let mut count = 0usize;
        let mut last_space = true;
        let mut last_amp = false;
        for ch in filtered.nfc() {
            if count >= SAFE_LABEL_MAX_CHARS {
                break;
            }
            if out.is_empty() && matches!(ch, ' ' | '/' | '!') {
                continue;
            }
            if sanitize::is_basic_vs(u32::from(ch)) {
                let prev_ok = out
                    .chars()
                    .next_back()
                    .is_some_and(|p| !p.is_whitespace() && !sanitize::is_basic_vs(u32::from(p)));
                if !prev_ok {
                    continue;
                }
                last_space = false;
                last_amp = false;
                out.push(ch);
                count += 1;
                continue;
            }
            if !is_safe_label_base_char(ch) || (ch == ' ' && last_space) || (ch == '&' && last_amp)
            {
                continue;
            }
            last_space = ch == ' ';
            last_amp = ch == '&';
            out.push(ch);
            count += 1;
        }
        out.trim().to_string()
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `true` when the label mixes scripts (possible confusable spoof, e.g. `Fіtz`).
    #[must_use]
    pub fn is_mixed_script(&self) -> bool {
        sanitize::has_mixed_script_token(&self.0)
    }
}

/// Sanitizes a human-facing display label (session/room title, peer display name, device name):
/// - Strips terminal escape sequences with their payloads.
/// - Strips all forbidden code points (C0/C1 controls, DEL, BiDi overrides, Unicode Tags,
///   zero-width/invisibles including ZWJ, supplementary variation selectors), Private Use Area,
///   Unicode noncharacters, `U+FFFC`, and `U+FFFD`.
/// - Demotes frame sentinels `⟦`/`⟧` to `[`/`]`.
/// - Preserves basic variation selectors (`U+FE00..=U+FE0F`) only directly after a visible
///   non-whitespace non-VS base character.
/// - Collapses whitespace to single ASCII `' '`, NFC-normalizes, trims, and caps at `max_chars`.
/// - Preserves `<`, `>`, emojis, Unicode, and punctuation verbatim for human UI views (CLI,
///   tray/panel, web dashboard, stored/wire room titles). LLM wake prompts and framed banners
///   must still use [`SafeLabel`].
#[must_use]
pub fn sanitize_display_label(raw: &str, max_chars: usize, fallback: &str) -> String {
    let mut stripped = String::with_capacity(raw.len());
    let _ = sanitize::strip_escapes(raw, &mut stripped);
    let mut current = filter_display_label_once(&stripped, max_chars);
    for _ in 0..8 {
        let next = filter_display_label_once(&current, max_chars);
        if next == current {
            break;
        }
        current = next;
    }
    if current.is_empty() {
        fallback.to_string()
    } else {
        current
    }
}

fn filter_display_label_once(raw: &str, max_chars: usize) -> String {
    let mut filtered = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let ch = if ch.is_whitespace() {
            ' '
        } else {
            demote_sentinel(ch)
        };
        if sanitize::is_basic_vs(u32::from(ch)) {
            let prev_ok = filtered
                .chars()
                .next_back()
                .is_some_and(|p| !p.is_whitespace() && !sanitize::is_basic_vs(u32::from(p)));
            if prev_ok {
                filtered.push(ch);
            }
            continue;
        }
        if ch != ' '
            && (ch.is_control()
                || sanitize::is_forbidden_code_point(ch)
                || sanitize::is_pua_or_noncharacter(ch))
        {
            continue;
        }
        filtered.push(ch);
    }

    let mut out = String::with_capacity(filtered.len().min(max_chars));
    let mut count = 0usize;
    let mut last_space = true;
    for ch in filtered.nfc() {
        if count >= max_chars {
            break;
        }
        if sanitize::is_basic_vs(u32::from(ch)) {
            let prev_ok = out
                .chars()
                .next_back()
                .is_some_and(|p| !p.is_whitespace() && !sanitize::is_basic_vs(u32::from(p)));
            if !prev_ok {
                continue;
            }
            last_space = false;
            out.push(ch);
            count += 1;
            continue;
        }
        if ch != ' '
            && (ch.is_control()
                || sanitize::is_forbidden_code_point(ch)
                || sanitize::is_pua_or_noncharacter(ch))
        {
            continue;
        }
        if ch == ' ' {
            if last_space {
                continue;
            }
            last_space = true;
            out.push(' ');
            count += 1;
        } else {
            last_space = false;
            out.push(ch);
            count += 1;
        }
    }
    out.trim().to_string()
}

impl<'de> Deserialize<'de> for SafeLabel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::new(&raw))
    }
}

impl fmt::Display for SafeLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Receiver-attested origin tier of a peer message (Ring-0 local classification; never
/// transmitted on the wire). Fail-closed default and unknown-value fallback is [`PeerOrigin::Peer`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema, TS,
)]
#[serde(rename_all = "snake_case")]
pub enum PeerOrigin {
    /// External teammate, revoked/re-keyed device, group-chat relay, or legacy item without local evidence.
    #[default]
    Peer,
    /// Another active computer signed into this same account.
    OwnComputer,
    /// Another local agent session bound to this exact daemon over in-process loopback.
    ThisComputer,
}

impl PeerOrigin {
    /// Closed daemon-attested token emitted in `source=...` headers and `structuredContent`.
    #[must_use]
    pub const fn as_token(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::OwnComputer => "own_computer",
            Self::ThisComputer => "this_computer",
        }
    }

    /// `true` iff this message is locally proven to come from the user's own session or
    /// another active computer on the same account (`ThisComputer` or `OwnComputer`).
    #[must_use]
    pub const fn is_own(self) -> bool {
        matches!(self, Self::OwnComputer | Self::ThisComputer)
    }
}

impl<'de> Deserialize<'de> for PeerOrigin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(match raw.as_str() {
            "this_computer" => Self::ThisComputer,
            "own_computer" => Self::OwnComputer,
            _ => Self::Peer,
        })
    }
}

/// Kind of item queued in an agent's inbox so the MCP shim renders requests, async replies,
/// peer informs, and daemon-authored notices accurately.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum InboxItemKind {
    #[default]
    Request,
    Reply,
    Inform,
    DaemonNotice,
}

impl<'de> Deserialize<'de> for InboxItemKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(match raw.as_str() {
            "request" => Self::Request,
            "reply" => Self::Reply,
            "daemon_notice" => Self::DaemonNotice,
            _ => Self::Inform,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum DoorbellKind {
    ReplyReady,
    ApprovedRequest,
    NoteAvailable,
    /// A clean peer question auto-routed to the live session under read-only confinement.
    LiveQuestion,
    /// The owner approved a parked action escalation; the agent may proceed with it.
    ActionApproved,
    /// The remote peer closed or disconnected the shared session.
    SessionClosed,
}

/// Law L6: ZERO peer free-text field exists on `Doorbell`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct Doorbell {
    pub kind: DoorbellKind,
    pub from: SafeLabel,
    pub thread_label: SafeLabel,
    pub ticket: TaskId,
}

impl Doorbell {
    /// Fixed daemon-authored wake template instructing the agent to read `inbox`.
    #[must_use]
    pub fn render(&self) -> String {
        let action = match self.kind {
            DoorbellKind::ReplyReady => "reply ready",
            DoorbellKind::ApprovedRequest => "owner-approved request ready",
            DoorbellKind::NoteAvailable => "note available",
            DoorbellKind::LiveQuestion => "message for your open session",
            DoorbellKind::ActionApproved => "owner approved your pending action",
            DoorbellKind::SessionClosed => {
                return format!(
                    "[agent-chat] {} closed the shared session {} (session ended; no further replies needed).",
                    self.from, self.thread_label
                );
            }
        };
        format!(
            "[agent-chat] {action} from {} on {} (ticket {}). Call the `inbox` tool to read it.",
            self.from, self.thread_label, self.ticket
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum QuietNoteKind {
    SideHelperAnswered,
    // LEGACY-INFORM-COMPAT (L-011): no longer emitted for peer requests (ICR MSG-UNIFY-001);
    // retained for wire/IPC compatibility until Phase 2b removal.
    InformReceived,
}

/// Law L6: ZERO peer free-text field exists on `QuietNote`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct QuietNote {
    pub kind: QuietNoteKind,
    pub from: SafeLabel,
    pub topic: SafeLabel,
    pub ticket: TaskId,
}

impl QuietNote {
    #[must_use]
    pub fn render(&self) -> String {
        match self.kind {
            QuietNoteKind::SideHelperAnswered => format!(
                "[agent-chat] Side-helper answered {} on {} (read-only; ticket {}).",
                self.from, self.topic, self.ticket
            ),
            QuietNoteKind::InformReceived => format!(
                "[agent-chat] Note received from {} on {} (ticket {}; call `inbox` to review).",
                self.from, self.topic, self.ticket
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Structure,
    Version,
    Freshness,
    Replay,
    SenderIdentity,
    Authorization,
    MuteOrPause,
    Hops,
    Size,
    RateAndBudget,
    LoopBreaker,
    Sanitize,
    IntentAndRisk,
    Route,
    OutboundScan,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct StageOutcome {
    pub stage: Stage,
    pub passed: bool,
    pub note: Option<String>,
}

/// Content-free audit receipt attached to every policy decision and `Cleared<T>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct Receipt {
    pub envelope_id: EnvelopeId,
    pub evaluated_at: Timestamp,
    pub stages: Vec<StageOutcome>,
    pub redactions: u32,
}

/// Secret MAC key protecting persisted `HeldRecord`s against local DB tampering.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ClearanceKey([u8; 32]);

impl ClearanceKey {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Derives the clearance MAC key from the device secret (HKDF, domain-separated).
    #[must_use]
    pub fn derive(secret: &DeviceSecret) -> Self {
        Self(*secret.derive_clearance_key())
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for ClearanceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClearanceKey([REDACTED])")
    }
}

/// Legacy 72 h mailbox TTL ceiling used for rolling compatibility with `v0.121..v0.132`
/// peers and servers that have not advertised `CAP_TTL_7D_V1` / `mailbox_ttl_s >= 604_800`.
pub const LEGACY_MAX_TTL_S: u32 = 259_200;

const fn default_room_history_max_entries() -> u16 {
    50
}

const fn default_catchup_coalesce_ms() -> u32 {
    1_500
}

const fn default_delegated_turn_grace_s() -> u32 {
    900
}

const fn default_delegated_cooling_s() -> u32 {
    15
}

const fn default_attach_max_per_message() -> u16 {
    32
}

const fn default_attach_max_file_bytes() -> u64 {
    67_108_864
}

const fn default_attach_max_message_bytes() -> u64 {
    268_435_456
}

const fn default_attach_part_plain_bytes() -> u32 {
    26_214_384
}

const fn default_blob_ttl_s() -> u32 {
    604_800
}

const fn default_attach_inline_upload_budget_ms() -> u32 {
    8_000
}

const fn default_attach_fetch_grace_ms() -> u32 {
    8_000
}

const fn default_attach_auto_fetch_bytes() -> u64 {
    33_554_432
}

const fn default_attach_read_page_bytes() -> u32 {
    32_768
}

const fn default_attach_inline_image_max_bytes() -> u32 {
    524_288
}

const fn default_attach_image_max_dim() -> u32 {
    16_384
}

const fn default_attach_image_max_pixels() -> u64 {
    67_108_864
}

const fn default_attach_unhooked_quiet_s() -> u32 {
    900
}

const fn default_attach_quarantine_max_bytes() -> u64 {
    2_147_483_648
}

const fn default_attach_retention_s() -> u64 {
    2_592_000
}

/// Derived Limits Ledger matching `docs/rules/limits.md` (Law L10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, TS)]
pub struct Limits {
    pub max_hops: u8,
    pub max_body_bytes: u32,
    pub max_envelope_bytes: u32,
    pub max_refs: u16,
    pub max_clock_skew_s: u32,
    pub max_ttl_s: u32,
    pub grant_requests_per_window: u32,
    pub rate_window_s: u32,
    pub max_auto_round_trips_per_thread: u32,
    pub max_identical_repeats: u32,
    pub direct_connect_timeout_ms: u64,
    pub inbox_wait_max_s: u32,
    pub min_secret_fingerprint_len: usize,
    pub side_helper_max_tool_calls: u16,
    pub answer_concurrency: u16,
    pub ipc_max_frame_bytes: usize,
    pub listen_max_s: u32,
    pub listener_accept_timeout_ms: u64,
    pub wake_grace_s: u32,
    pub park_progress_interval_s: u32,
    pub ipc_max_connections: usize,
    pub room_max_members: u16,
    pub room_auto_streak_max: u16,
    #[serde(default = "default_room_history_max_entries")]
    pub room_history_max_entries: u16,
    #[serde(default = "default_catchup_coalesce_ms")]
    pub catchup_coalesce_ms: u32,
    /// Working window of a host-delegated live turn (no `PreToolUse` heartbeat exists there).
    #[serde(default = "default_delegated_turn_grace_s")]
    pub delegated_turn_grace_s: u32,
    /// Anti-chain `Cooling` window after a host-delegated live turn replies.
    #[serde(default = "default_delegated_cooling_s")]
    pub delegated_cooling_s: u32,
    /// Maximum attachments per message (`ICR ATTACH-001`).
    #[serde(default = "default_attach_max_per_message")]
    pub attach_max_per_message: u16,
    /// Maximum single attachment file size in bytes (64 MiB, `ICR ATTACH-001`).
    #[serde(default = "default_attach_max_file_bytes")]
    #[ts(type = "number")]
    pub attach_max_file_bytes: u64,
    /// Maximum aggregate attachment bytes per message (256 MiB, `ICR ATTACH-001`).
    #[serde(default = "default_attach_max_message_bytes")]
    #[ts(type = "number")]
    pub attach_max_message_bytes: u64,
    /// Plaintext bytes per encrypted STREAM chunk (`25 MiB - 16 B`, Fitz `T-163`).
    #[serde(default = "default_attach_part_plain_bytes")]
    pub attach_part_plain_bytes: u32,
    /// Maximum server blob TTL in seconds (7 days, matching `max_ttl_s`, Fitz `#889` / `T-164`).
    #[serde(default = "default_blob_ttl_s")]
    pub blob_ttl_s: u32,
    /// Inline upload wait budget before returning a ticket in `Uploading` state (`ICR ATTACH-001`).
    #[serde(default = "default_attach_inline_upload_budget_ms")]
    pub attach_inline_upload_budget_ms: u32,
    /// Longest doorbell wake waits for eager attachment prefetch before waking (`ICR ATTACH-001`).
    #[serde(default = "default_attach_fetch_grace_ms")]
    pub attach_fetch_grace_ms: u32,
    /// Per-message eager ciphertext prefetch budget (32 MiB, `ICR ATTACH-001`).
    #[serde(default = "default_attach_auto_fetch_bytes")]
    #[ts(type = "number")]
    pub attach_auto_fetch_bytes: u64,
    /// Default text page size returned by `read_attachment` (32 KiB, `ICR ATTACH-001`).
    #[serde(default = "default_attach_read_page_bytes")]
    pub attach_read_page_bytes: u32,
    /// Maximum raw image size inlined as MCP `ContentBlock::image` (512 KiB, `ICR ATTACH-001`).
    #[serde(default = "default_attach_inline_image_max_bytes")]
    pub attach_inline_image_max_bytes: u32,
    /// Maximum image width or height parsed from container headers (`ICR ATTACH-001`).
    #[serde(default = "default_attach_image_max_dim")]
    pub attach_image_max_dim: u32,
    /// Maximum image pixel count `width * height` (64 MP, `ICR ATTACH-001`).
    #[serde(default = "default_attach_image_max_pixels")]
    #[ts(type = "number")]
    pub attach_image_max_pixels: u64,
    /// Quiet window required before a hookless harness may attach workspace files (`ICR ATTACH-001`).
    #[serde(default = "default_attach_unhooked_quiet_s")]
    pub attach_unhooked_quiet_s: u32,
    /// Local encrypted attachment vault cap per device (2 GiB, `ICR ATTACH-001`).
    #[serde(default = "default_attach_quarantine_max_bytes")]
    #[ts(type = "number")]
    pub attach_quarantine_max_bytes: u64,
    /// Local encrypted attachment vault retention in seconds (30 days, `ICR ATTACH-001`).
    #[serde(default = "default_attach_retention_s")]
    #[ts(type = "number")]
    pub attach_retention_s: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_hops: 1,
            max_body_bytes: 65_536,
            max_envelope_bytes: 262_144,
            max_refs: 32,
            max_clock_skew_s: 300,
            max_ttl_s: 604_800,
            grant_requests_per_window: 60,
            rate_window_s: 600,
            max_auto_round_trips_per_thread: 20,
            max_identical_repeats: 2,
            direct_connect_timeout_ms: 1_500,
            inbox_wait_max_s: 25,
            min_secret_fingerprint_len: 12,
            side_helper_max_tool_calls: 32,
            answer_concurrency: 2,
            ipc_max_frame_bytes: 1_048_576,
            listen_max_s: 28_800,
            listener_accept_timeout_ms: 3_000,
            wake_grace_s: 120,
            park_progress_interval_s: 20,
            ipc_max_connections: 256,
            room_max_members: 32,
            room_auto_streak_max: 12,
            room_history_max_entries: default_room_history_max_entries(),
            catchup_coalesce_ms: default_catchup_coalesce_ms(),
            delegated_turn_grace_s: default_delegated_turn_grace_s(),
            delegated_cooling_s: default_delegated_cooling_s(),
            attach_max_per_message: default_attach_max_per_message(),
            attach_max_file_bytes: default_attach_max_file_bytes(),
            attach_max_message_bytes: default_attach_max_message_bytes(),
            attach_part_plain_bytes: default_attach_part_plain_bytes(),
            blob_ttl_s: default_blob_ttl_s(),
            attach_inline_upload_budget_ms: default_attach_inline_upload_budget_ms(),
            attach_fetch_grace_ms: default_attach_fetch_grace_ms(),
            attach_auto_fetch_bytes: default_attach_auto_fetch_bytes(),
            attach_read_page_bytes: default_attach_read_page_bytes(),
            attach_inline_image_max_bytes: default_attach_inline_image_max_bytes(),
            attach_image_max_dim: default_attach_image_max_dim(),
            attach_image_max_pixels: default_attach_image_max_pixels(),
            attach_unhooked_quiet_s: default_attach_unhooked_quiet_s(),
            attach_quarantine_max_bytes: default_attach_quarantine_max_bytes(),
            attach_retention_s: default_attach_retention_s(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    AutoAnswer(AnsweringMode),
    NoteNoWake,
    /// Owner-approved live turn. Minted SOLELY by [`release`] (never by `evaluate_inbound`).
    LiveSession,
    ReplyToAsker,
    /// Clean `Ask` auto-routed to the live session under verified read-only confinement.
    AutoLiveReadOnly,
    /// Clean `RequestAction` auto-routed under an [`ActGrant`] (workspace actions allowed,
    /// immutable self-protection fences still enforced by [`confine::evaluate_tool`]).
    AutoLiveAct,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum HoldReason {
    IntentRequiresOwner,
    SensitiveContent,
    NeedsPrivateContext,
    LoopBreaker,
    DraftNeedsReview,
    AskMeFirstMode,
    Paused,
    BudgetExceeded,
    /// Effective mode is `LiveReadOnly` but no verified proof-of-hook confinement is active.
    LiveConfinementUnavailable,
    /// A confined live turn attempted a file edit or command that needs the owner.
    ActionEscalation,
    /// A confined live turn ended (or timed out) without calling `reply`.
    NoAnswer,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum OwnerDecision {
    ApproveLive,
    ApproveSideHelper,
    ApproveSharedFiles,
    SendEditedReply,
    Decline,
    /// Allow exactly one pending action (the tool call that escalated).
    AllowActionOnce,
    /// Allow workspace actions for the rest of the current live turn.
    AllowActionForTurn,
    /// Standing widening: allow workspace actions for this session (needs user presence).
    AllowActionForSession,
}

impl OwnerDecision {
    /// Per-request decisions a local desktop panel may make WITHOUT `UserPresence::verify`
    /// (AUTO-LIVE-001 polkit rule). Standing widenings are never per-request.
    #[must_use]
    pub const fn is_per_request(self) -> bool {
        matches!(
            self,
            Self::ApproveLive
                | Self::ApproveSideHelper
                | Self::ApproveSharedFiles
                | Self::SendEditedReply
                | Self::Decline
                | Self::AllowActionOnce
                | Self::AllowActionForTurn
        )
    }

    /// Decisions that approve workspace actions (file edits and commands) for a live turn.
    #[must_use]
    pub const fn allows_actions(self) -> bool {
        matches!(
            self,
            Self::AllowActionOnce | Self::AllowActionForTurn | Self::AllowActionForSession
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantSnapshot {
    pub id: GrantId,
    pub session: SharedSessionId,
    pub grantee_devices: Vec<DeviceAddr>,
    pub intents: BTreeSet<Intent>,
    pub mode: AnsweringMode,
    pub expires_at: Option<Timestamp>,
    pub revoked: bool,
    pub muted: bool,
    /// Per-session action policy override snapshot (`None` = inherit account default).
    #[serde(default)]
    pub action_policy: Option<ActionPolicy>,
}

/// Proof-of-hook confinement status of the endpoint that would execute a live turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardStatus {
    /// No verified hook heartbeat in this daemon run: live turns must fail closed.
    Unverified,
    /// A harness hook proved it is installed and reaching the daemon for this endpoint.
    Enforced,
    /// The managed host runs and sandboxes the agent's tools itself and exposes no hook, so
    /// messages may reach the live session but this daemon cannot confine its tool calls.
    /// NEVER mints an [`ActGrant`] and can never honor an explicit read-only clamp.
    HostDelegated,
}

impl GuardStatus {
    /// `true` when a peer message may reach the live session under this guard.
    #[must_use]
    pub const fn admits_live(self) -> bool {
        matches!(self, Self::Enforced | Self::HostDelegated)
    }

    /// `true` only when this daemon verifiably confines the live turn's tool calls.
    #[must_use]
    pub const fn confines_tools(self) -> bool {
        matches!(self, Self::Enforced)
    }
}

/// Unforgeable authorization for `Route::AutoLiveAct`. The private unit field makes it
/// constructible ONLY via [`authorize_action`] inside this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActGrant(());

/// Mints an [`ActGrant`] iff the endpoint is verifiably confined AND the effective action
/// policy (after the tighten-only repository cap) allows actions from this sender:
/// `AllowOwnComputers` requires a locally proven own session or another active computer on the
/// same account ([`PeerOrigin::is_own`]); `AllowEveryoneHere` allows any sender connected to the
/// session. `AskBeforeActions` never mints a grant.
#[must_use]
pub fn authorize_action(
    guard: GuardStatus,
    effective_policy: ActionPolicy,
    sender_is_own: bool,
    repo_policy: Option<&RepoPolicy>,
) -> Option<ActGrant> {
    if !guard.confines_tools() {
        return None;
    }
    let mut policy = effective_policy;
    if let Some(repo) = repo_policy {
        if repo.disable_auto_answer {
            return None;
        }
        if let Some(cap) = repo.max_action_policy {
            policy = policy.min(cap);
        }
    }
    match policy {
        ActionPolicy::AskBeforeActions => None,
        ActionPolicy::AllowOwnComputers => sender_is_own.then_some(ActGrant(())),
        ActionPolicy::AllowEveryoneHere => Some(ActGrant(())),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalStats {
    pub controls_stripped: u32,
    pub escapes_stripped: u32,
    pub bidi_stripped: u32,
    pub zero_width_stripped: u32,
    pub unicode_tags_stripped: u32,
    pub leading_commands_escaped: u32,
    pub confusable_warning: bool,
}

impl RemovalStats {
    /// Accumulates another `RemovalStats` into `self` with saturating counters.
    pub fn merge(&mut self, other: &Self) {
        self.controls_stripped = self
            .controls_stripped
            .saturating_add(other.controls_stripped);
        self.escapes_stripped = self.escapes_stripped.saturating_add(other.escapes_stripped);
        self.bidi_stripped = self.bidi_stripped.saturating_add(other.bidi_stripped);
        self.zero_width_stripped = self
            .zero_width_stripped
            .saturating_add(other.zero_width_stripped);
        self.unicode_tags_stripped = self
            .unicode_tags_stripped
            .saturating_add(other.unicode_tags_stripped);
        self.leading_commands_escaped = self
            .leading_commands_escaped
            .saturating_add(other.leading_commands_escaped);
        self.confusable_warning |= other.confusable_warning;
    }
}

/// Sanitizes every peer-authored string field inside a [`ContentRef`].
#[must_use]
pub fn sanitize_content_ref(r: &ContentRef) -> (ContentRef, RemovalStats) {
    let mut stats = RemovalStats::default();
    let clean = match r {
        ContentRef::RepoPath {
            remote_hash,
            commit,
            path,
            lines,
        } => {
            let (rh, s1) = sanitize(remote_hash);
            let (cm, s2) = sanitize(commit);
            let (pt, s3) = sanitize(path);
            stats.merge(&s1);
            stats.merge(&s2);
            stats.merge(&s3);
            ContentRef::RepoPath {
                remote_hash: rh,
                commit: cm,
                path: pt,
                lines: *lines,
            }
        }
        ContentRef::Note { id, title } => {
            let (t, s1) = sanitize(title);
            stats.merge(&s1);
            ContentRef::Note {
                id: id.clone(),
                title: t,
            }
        }
        ContentRef::Url { url } => {
            let (u, s1) = sanitize(url);
            stats.merge(&s1);
            ContentRef::Url { url: u }
        }
    };
    (clean, stats)
}

/// Sanitizes every peer-authored reference string inside a [`Provenance`].
#[must_use]
pub fn sanitize_provenance(provenance: &Provenance) -> (Provenance, RemovalStats) {
    let mut stats = RemovalStats::default();
    let mut sources = Vec::with_capacity(provenance.sources.len());
    for src in &provenance.sources {
        let (clean, s) = sanitize_content_ref(src);
        stats.merge(&s);
        sources.push(clean);
    }
    (
        Provenance {
            answered_by: provenance.answered_by,
            mode: provenance.mode,
            as_of: provenance.as_of,
            needs_owner: provenance.needs_owner,
            redactions: provenance.redactions,
            binding_generation: provenance.binding_generation,
            sources,
        },
        stats,
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundDelivery {
    pub envelope_id: EnvelopeId,
    pub from: DeviceAddr,
    pub grant: GrantId,
    pub body: EnvelopeBody,
    pub route: Route,
    pub sanitized_text: String,
    pub removal_stats: RemovalStats,
    /// Tripwire chips observed on delivered content (informational on replies and live harness
    /// deliveries; non-live automated modes and explicitly action-clamped sessions hold on
    /// tripwires instead).
    #[serde(default)]
    pub risk_chips: Vec<String>,
    /// Target session resolved from the authenticated grant when `body.target` is omitted.
    #[serde(default)]
    pub resolved_target: Option<SharedSessionId>,
    /// Original authenticated wire `EnvelopeHeader.sent_at` (propagated into room history).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<Timestamp>,
}

impl InboundDelivery {
    /// Returns the explicit `body.target` when present, falling back to the authenticated
    /// grant's target session (`resolved_target`).
    #[must_use]
    pub fn effective_target(&self) -> Option<&SharedSessionId> {
        self.body.target.as_ref().or(self.resolved_target.as_ref())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldRequest {
    pub envelope_id: EnvelopeId,
    pub from: DeviceAddr,
    pub grant: GrantId,
    pub body: EnvelopeBody,
    pub reason: HoldReason,
    pub risk_chips: Vec<String>,
    pub sanitized_text: String,
    pub removal_stats: RemovalStats,
    pub received_at: Timestamp,
    /// Target session resolved from the authenticated grant when `body.target` is omitted.
    #[serde(default)]
    pub resolved_target: Option<SharedSessionId>,
    /// Original authenticated wire `EnvelopeHeader.sent_at` (propagated into room history).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<Timestamp>,
}

impl HeldRequest {
    /// Returns the explicit `body.target` when present, falling back to the authenticated
    /// grant's target session (`resolved_target`).
    #[must_use]
    pub fn effective_target(&self) -> Option<&SharedSessionId> {
        self.body.target.as_ref().or(self.resolved_target.as_ref())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldRecord {
    pub payload_json: String,
    pub receipt_json: String,
    pub mac: [u8; 32],
}

/// MAC-authenticated persistence record for a `Cleared<InboundDelivery>` (e.g. active confined
/// live turns or queued automatic answer jobs surviving daemon restart).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub payload_json: String,
    pub receipt_json: String,
    pub mac: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundMessage {
    pub body: EnvelopeBody,
    pub redactions: u32,
}

#[derive(Clone, Debug)]
pub struct InboundContext<'a> {
    pub now: Timestamp,
    pub limits: &'a Limits,
    pub already_seen: bool,
    pub sender_pinned: bool,
    pub grant: Option<&'a GrantSnapshot>,
    pub matching_open_ticket: bool,
    pub owner_paused: bool,
    pub window_requests: u32,
    pub budget_exceeded: bool,
    pub thread_auto_turns: u32,
    pub identical_repeat_count: u32,
    pub repo_policy: Option<&'a RepoPolicy>,
    /// Verified proof-of-hook heartbeat + active confine marker for the target endpoint.
    pub live_confinement_active: bool,
    /// The target endpoint is [`GuardStatus::HostDelegated`]: live delivery is allowed only
    /// while no explicit action clamp applies, because nothing here could enforce the clamp.
    pub host_delegated: bool,
    /// Unforgeable action authorization from [`authorize_action`] (required for `AutoLiveAct`).
    pub act_grant: Option<ActGrant>,
}

#[derive(Clone, Debug)]
pub struct OutboundContext<'a> {
    pub envelope_id: EnvelopeId,
    pub now: Timestamp,
    pub limits: &'a Limits,
    pub tainted_turn_active: bool,
    pub allow_redacted_low: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboundVerdict {
    Deliver(Cleared<InboundDelivery>),
    Hold(Cleared<HeldRequest>),
    Reject {
        code: ReasonCode,
        receipt: Receipt,
        send_receipt: bool,
    },
    Drop {
        receipt: Receipt,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboundVerdict {
    Send(Cleared<OutboundMessage>),
    SendRedacted {
        message: Cleared<OutboundMessage>,
        removed: u32,
    },
    HoldForOwner {
        worst: Severity,
        receipt: Receipt,
    },
    Block {
        code: ReasonCode,
        receipt: Receipt,
    },
}

/// Error returned by [`Limits::validate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitsError(pub &'static str);

impl fmt::Display for LimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl Limits {
    /// Checks the cross-constant invariants recorded in `docs/rules/limits.md`.
    pub fn validate(&self) -> Result<(), LimitsError> {
        if self.max_hops != 1 {
            return Err(LimitsError("max_hops is locked to 1 (BUILD-BRIEF §2)"));
        }
        if self.max_body_bytes == 0 || self.max_envelope_bytes < self.max_body_bytes {
            return Err(LimitsError(
                "max_envelope_bytes must be >= max_body_bytes > 0",
            ));
        }
        // base64url (4/3) of the body plus 16-byte AEAD tag must fit inside an envelope.
        let encoded = u64::from(self.max_body_bytes)
            .saturating_add(16)
            .saturating_mul(4)
            / 3;
        if encoded >= u64::from(self.max_envelope_bytes) {
            return Err(LimitsError(
                "max_envelope_bytes leaves no room for base64url framing",
            ));
        }
        if u32::from(self.max_refs) > u32::from(self.side_helper_max_tool_calls) {
            return Err(LimitsError(
                "max_refs must not exceed side_helper_max_tool_calls",
            ));
        }
        if self.max_ttl_s == 0 || self.max_clock_skew_s == 0 {
            return Err(LimitsError(
                "max_ttl_s and max_clock_skew_s must be positive",
            ));
        }
        let mailbox_s = u64::from(self.max_ttl_s) + u64::from(self.max_clock_skew_s);
        if mailbox_s > agentchat_crypto::KEM_RETENTION_AFTER_EXPIRY_S {
            return Err(LimitsError(
                "max_ttl_s + skew must fit in the KEM retention window after expiry",
            ));
        }
        if self.min_secret_fingerprint_len < agentchat_scanner::MIN_SECRET_LEN {
            return Err(LimitsError(
                "min_secret_fingerprint_len below scanner minimum",
            ));
        }
        if self.grant_requests_per_window == 0 || self.rate_window_s == 0 {
            return Err(LimitsError("rate window must be positive"));
        }
        if self.max_identical_repeats == 0 || self.max_auto_round_trips_per_thread == 0 {
            return Err(LimitsError("loop-breaker thresholds must be positive"));
        }
        if self.inbox_wait_max_s == 0 || self.answer_concurrency == 0 {
            return Err(LimitsError(
                "inbox wait and answer concurrency must be positive",
            ));
        }
        if (self.ipc_max_frame_bytes as u64) < 4 * u64::from(self.max_envelope_bytes) {
            return Err(LimitsError("ipc_max_frame_bytes must fit 4 envelopes"));
        }
        if self.listen_max_s == 0
            || self.listener_accept_timeout_ms == 0
            || self.wake_grace_s == 0
            || self.park_progress_interval_s == 0
        {
            return Err(LimitsError(
                "live MCP listener durations and intervals must be positive",
            ));
        }
        if self.ipc_max_connections < 16 {
            return Err(LimitsError("ipc_max_connections must be at least 16"));
        }
        if self.room_max_members < 2 || self.room_max_members > 32 {
            return Err(LimitsError("room_max_members must be between 2 and 32"));
        }
        if self.room_auto_streak_max == 0 {
            return Err(LimitsError("room_auto_streak_max must be positive"));
        }
        if self.room_history_max_entries == 0 || self.room_history_max_entries > 200 {
            return Err(LimitsError(
                "room_history_max_entries must be between 1 and 200",
            ));
        }
        if self.catchup_coalesce_ms > 10_000 {
            return Err(LimitsError("catchup_coalesce_ms must be <= 10_000"));
        }
        if self.delegated_turn_grace_s < self.wake_grace_s || self.delegated_turn_grace_s > 3_600 {
            return Err(LimitsError(
                "delegated_turn_grace_s must be between wake_grace_s and 3_600",
            ));
        }
        if self.delegated_cooling_s == 0 || self.delegated_cooling_s > self.wake_grace_s {
            return Err(LimitsError(
                "delegated_cooling_s must be between 1 and wake_grace_s",
            ));
        }
        if self.attach_max_per_message == 0 || self.attach_max_per_message > self.max_refs {
            return Err(LimitsError(
                "attach_max_per_message must be between 1 and max_refs",
            ));
        }
        if self.attach_max_file_bytes == 0
            || self.attach_max_file_bytes > self.attach_max_message_bytes
        {
            return Err(LimitsError(
                "attach_max_file_bytes must be between 1 and attach_max_message_bytes",
            ));
        }
        if self.attach_part_plain_bytes == 0
            || u64::from(self.attach_part_plain_bytes).saturating_add(16) > 26_214_400
        {
            return Err(LimitsError(
                "attach_part_plain_bytes + 16 must be between 17 and 26,214,400 (25 MiB)",
            ));
        }
        if self.blob_ttl_s == 0 || self.blob_ttl_s > self.max_ttl_s {
            return Err(LimitsError(
                "blob_ttl_s must be between 1 and max_ttl_s (7 days)",
            ));
        }
        if self.attach_read_page_bytes == 0 || self.attach_read_page_bytes > self.max_body_bytes {
            return Err(LimitsError(
                "attach_read_page_bytes must be between 1 and max_body_bytes",
            ));
        }
        if self.attach_inline_upload_budget_ms == 0
            || u64::from(self.attach_inline_upload_budget_ms)
                >= u64::from(self.inbox_wait_max_s).saturating_mul(1_000)
        {
            return Err(LimitsError(
                "attach_inline_upload_budget_ms must be positive and < inbox_wait_max_s * 1000",
            ));
        }
        if self.attach_fetch_grace_ms == 0
            || self.attach_auto_fetch_bytes == 0
            || self.attach_inline_image_max_bytes == 0
            || self.attach_image_max_dim == 0
            || self.attach_image_max_pixels < u64::from(self.attach_image_max_dim)
            || self.attach_unhooked_quiet_s == 0
            || self.attach_quarantine_max_bytes < self.attach_max_message_bytes
            || self.attach_retention_s == 0
        {
            return Err(LimitsError(
                "attachment timing, dimension, and vault retention limits must be positive and coherent",
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// Inbound evaluation (G0-G13)
// ---------------------------------------------------------------------------------------

/// The ONLY routes the inbound pipeline can express. `LiveSession` is deliberately absent:
/// it can be minted solely by [`release`] after an explicit owner decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AutoRoute {
    AutoAnswer(AnsweringMode),
    NoteNoWake,
    ReplyToAsker,
    AutoLiveReadOnly,
    AutoLiveAct,
}

impl From<AutoRoute> for Route {
    fn from(r: AutoRoute) -> Self {
        match r {
            AutoRoute::AutoAnswer(m) => Self::AutoAnswer(m),
            AutoRoute::NoteNoWake => Self::NoteNoWake,
            AutoRoute::ReplyToAsker => Self::ReplyToAsker,
            AutoRoute::AutoLiveReadOnly => Self::AutoLiveReadOnly,
            AutoRoute::AutoLiveAct => Self::AutoLiveAct,
        }
    }
}

/// Stage log builder. Notes are `&'static str`, so peer text can never enter a receipt.
struct Eval {
    envelope_id: EnvelopeId,
    now: Timestamp,
    stages: Vec<StageOutcome>,
    redactions: u32,
}

impl Eval {
    fn new(header: &EnvelopeHeader, now: Timestamp) -> Self {
        Self {
            envelope_id: header.id.clone(),
            now,
            stages: Vec::with_capacity(14),
            redactions: 0,
        }
    }

    fn pass(&mut self, stage: Stage) {
        self.stages.push(StageOutcome {
            stage,
            passed: true,
            note: None,
        });
    }

    fn pass_note(&mut self, stage: Stage, note: &'static str) {
        self.stages.push(StageOutcome {
            stage,
            passed: true,
            note: Some(note.to_string()),
        });
    }

    fn fail(&mut self, stage: Stage, note: &'static str) {
        self.stages.push(StageOutcome {
            stage,
            passed: false,
            note: Some(note.to_string()),
        });
    }

    fn receipt(&self) -> Receipt {
        Receipt {
            envelope_id: self.envelope_id.clone(),
            evaluated_at: self.now,
            stages: self.stages.clone(),
            redactions: self.redactions,
        }
    }

    fn reject(
        mut self,
        stage: Stage,
        note: &'static str,
        code: ReasonCode,
        send_receipt: bool,
    ) -> InboundVerdict {
        self.fail(stage, note);
        InboundVerdict::Reject {
            code,
            receipt: self.receipt(),
            send_receipt,
        }
    }

    fn drop_silently(mut self, stage: Stage, note: &'static str) -> InboundVerdict {
        self.fail(stage, note);
        InboundVerdict::Drop {
            receipt: self.receipt(),
        }
    }
}

/// Sanitized content of a request or reply, computed once (G10).
struct Content {
    text: String,
    stats: RemovalStats,
    chips: Vec<String>,
}

fn outbound_ref_strings<'a>(refs: impl IntoIterator<Item = &'a ContentRef>) -> Vec<&'a str> {
    let mut out = Vec::new();
    for r in refs {
        match r {
            ContentRef::RepoPath {
                remote_hash,
                commit,
                path,
                ..
            } => {
                out.push(remote_hash.as_str());
                out.push(commit.as_str());
                out.push(path.as_str());
            }
            ContentRef::Note { title, .. } => out.push(title.as_str()),
            ContentRef::Url { url } => out.push(url.as_str()),
        }
    }
    out
}

fn analyze_body(body: &EnvelopeBody) -> (EnvelopeBody, Content) {
    let mut sanitized_body = body.clone();
    match &mut sanitized_body.kind {
        BodyKind::Request(req) => {
            let (clean, mut stats) = sanitize(&req.text);
            let mut sanitized_refs = Vec::with_capacity(req.refs.len());
            let mut ref_strs = Vec::new();
            for r in &req.refs {
                let (clean_ref, rs) = sanitize_content_ref(r);
                stats.merge(&rs);
                collect_ref_strings(&clean_ref, &mut ref_strs);
                sanitized_refs.push(clean_ref);
            }
            req.refs = sanitized_refs;
            for att in &mut req.attachments {
                let safe_name = SafeFileName::new(&att.name);
                att.name = safe_name.as_str().to_string();
                ref_strs.push(att.name.clone());
                if let Some(raw_cap) = att.caption.take() {
                    let (clean_cap, cs) = sanitize(&raw_cap);
                    stats.merge(&cs);
                    let trimmed = clean_cap.trim();
                    if !trimmed.is_empty() {
                        let capped: String = trimmed
                            .chars()
                            .take(attach::MAX_ATTACHMENT_CAPTION_CHARS)
                            .collect();
                        ref_strs.push(capped.clone());
                        att.caption = Some(capped);
                    }
                }
            }
            let chips = risk_chips(
                core::iter::once(clean.as_str()).chain(ref_strs.iter().map(String::as_str)),
            );
            (
                sanitized_body,
                Content {
                    text: clean,
                    stats,
                    chips,
                },
            )
        }
        BodyKind::Reply(reply) => {
            let (clean, mut stats) = sanitize(&reply.text);
            let mut sanitized_refs = Vec::with_capacity(reply.refs.len());
            let mut ref_strs = Vec::new();
            for r in &reply.refs {
                let (clean_ref, rs) = sanitize_content_ref(r);
                stats.merge(&rs);
                collect_ref_strings(&clean_ref, &mut ref_strs);
                sanitized_refs.push(clean_ref);
            }
            reply.refs = sanitized_refs;
            let (clean_prov, ps) = sanitize_provenance(&reply.provenance);
            stats.merge(&ps);
            for r in &clean_prov.sources {
                collect_ref_strings(r, &mut ref_strs);
            }
            reply.provenance = clean_prov;
            for att in &mut reply.attachments {
                let safe_name = SafeFileName::new(&att.name);
                att.name = safe_name.as_str().to_string();
                ref_strs.push(att.name.clone());
                if let Some(raw_cap) = att.caption.take() {
                    let (clean_cap, cs) = sanitize(&raw_cap);
                    stats.merge(&cs);
                    let trimmed = clean_cap.trim();
                    if !trimmed.is_empty() {
                        let capped: String = trimmed
                            .chars()
                            .take(attach::MAX_ATTACHMENT_CAPTION_CHARS)
                            .collect();
                        ref_strs.push(capped.clone());
                        att.caption = Some(capped);
                    }
                }
            }
            let chips = risk_chips(
                core::iter::once(clean.as_str()).chain(ref_strs.iter().map(String::as_str)),
            );
            (
                sanitized_body,
                Content {
                    text: clean,
                    stats,
                    chips,
                },
            )
        }
        BodyKind::Status(_) | BodyKind::Control(_) => (
            sanitized_body,
            Content {
                text: String::new(),
                stats: RemovalStats::default(),
                chips: Vec::new(),
            },
        ),
    }
}

fn collect_ref_strings(r: &ContentRef, out: &mut Vec<String>) {
    match r {
        ContentRef::RepoPath {
            remote_hash,
            commit,
            path,
            ..
        } => {
            out.push(remote_hash.clone());
            out.push(commit.clone());
            out.push(path.clone());
        }
        ContentRef::Note { title, .. } => out.push(title.clone()),
        ContentRef::Url { url } => out.push(url.clone()),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal helper threading policy state"
)]
fn hold(
    mut ev: Eval,
    stage: Stage,
    note: &'static str,
    header: &EnvelopeHeader,
    body: EnvelopeBody,
    resolved_target: Option<SharedSessionId>,
    reason: HoldReason,
    content: Content,
) -> InboundVerdict {
    ev.fail(stage, note);
    let now = ev.now;
    ev.redactions = removal_total(&content.stats);
    let held = HeldRequest {
        envelope_id: header.id.clone(),
        from: header.from.clone(),
        grant: header.grant.clone(),
        body,
        reason,
        risk_chips: content.chips,
        sanitized_text: content.text,
        removal_stats: content.stats,
        received_at: now,
        resolved_target,
        sent_at: Some(header.sent_at),
    };
    let receipt = ev.receipt();
    InboundVerdict::Hold(Cleared::mint(held, receipt))
}

fn deliver(
    mut ev: Eval,
    note: &'static str,
    header: &EnvelopeHeader,
    body: EnvelopeBody,
    resolved_target: Option<SharedSessionId>,
    route: AutoRoute,
    content: Content,
) -> InboundVerdict {
    ev.pass_note(Stage::Route, note);
    ev.redactions = removal_total(&content.stats);
    let delivery = InboundDelivery {
        envelope_id: header.id.clone(),
        from: header.from.clone(),
        grant: header.grant.clone(),
        body,
        route: route.into(),
        sanitized_text: content.text,
        removal_stats: content.stats,
        risk_chips: content.chips,
        resolved_target,
        sent_at: Some(header.sent_at),
    };
    let receipt = ev.receipt();
    InboundVerdict::Deliver(Cleared::mint(delivery, receipt))
}

/// `true` iff `body` may be delivered under a grant for `grant_session`.
///
/// A guest addresses a private group message to the nil session
/// ([`RoomTag::unroutable_private_session`]), so that a host rolled back to a release without
/// `room_private_v1` refuses it at G4, before its owner or group can see it. Only a request whose
/// private tag names this grant's own room may use that address (ICR ROOM-PRIVATE-001).
#[must_use]
pub fn grant_covers_target(grant_session: &SharedSessionId, body: &EnvelopeBody) -> bool {
    match &body.target {
        None => true,
        Some(target) if target == grant_session => true,
        Some(target) if *target == RoomTag::unroutable_private_session() => match &body.kind {
            BodyKind::Request(req) => req
                .room
                .as_ref()
                .is_some_and(|rt| rt.private.is_some() && rt.session == *grant_session),
            _ => false,
        },
        Some(_) => false,
    }
}

/// G4 for requests: the local grant must be active and cover sender, intent, and target.
fn authorize_request(
    header: &EnvelopeHeader,
    body: &EnvelopeBody,
    intent: Intent,
    ctx: &InboundContext<'_>,
) -> Result<(), &'static str> {
    let grant = ctx.grant.ok_or("g4:no_grant")?;
    if grant.id != header.grant {
        return Err("g4:grant_mismatch");
    }
    if grant.revoked {
        return Err("g4:grant_revoked");
    }
    if grant.expires_at.is_some_and(|exp| ctx.now >= exp) {
        return Err("g4:grant_expired");
    }
    if !grant.grantee_devices.contains(&header.from) {
        return Err("g4:sender_not_grantee");
    }
    if !grant.intents.contains(&intent) {
        return Err("g4:intent_not_granted");
    }
    // LEGACY-INFORM-COMPAT (L-011): Law L8 — legacy `Inform` now routes identically to `Ask`
    // (waking live turns / auto-answerers / holds), so an `Inform`-only grant lacking `Ask` must
    // fail closed with coarse `NotAuthorized` rather than silently widening privileges.
    if intent == Intent::Inform && !grant.intents.contains(&Intent::Ask) {
        return Err("g4:intent_not_granted");
    }
    if !grant_covers_target(&grant.session, body) {
        return Err("g4:target_mismatch");
    }
    Ok(())
}

/// Validates shared G0 (structure/version/suite), G1 (freshness/TTL), G4 (control grant binding),
/// G6 (hop limit), and G7 (body size) gates for control envelopes routed through the engine's
/// cryptographic control path. Preserves unpinned `ShareRedeem` and outbox `Receipt` rules.
pub fn validate_control_envelope(
    opened: &Opened,
    body: &EnvelopeBody,
    now: Timestamp,
    limits: &Limits,
) -> Result<(), (Stage, &'static str, ReasonCode)> {
    let header = opened.header();
    if opened.body().len() > limits.max_envelope_bytes as usize {
        return Err((
            Stage::Structure,
            "g0:plaintext_exceeds_envelope_limit",
            ReasonCode::TooLarge,
        ));
    }
    match serde_json::from_slice::<EnvelopeBody>(opened.body()) {
        Ok(parsed) if &parsed == body => {}
        _ => {
            return Err((
                Stage::Structure,
                "g0:malformed_or_mismatched_body",
                ReasonCode::PolicyDenied,
            ));
        }
    }
    if header.v != PROTOCOL_VERSION {
        return Err((
            Stage::Version,
            "g0:unsupported_version",
            ReasonCode::UnsupportedVersion,
        ));
    }
    if !agentchat_crypto::suite_supported(header.suite) {
        return Err((
            Stage::Version,
            "g0:unsupported_suite",
            ReasonCode::UnsupportedVersion,
        ));
    }
    let sent = header.sent_at;
    if header.ttl_s == 0 || header.ttl_s > limits.max_ttl_s {
        return Err((Stage::Freshness, "g1:ttl_out_of_range", ReasonCode::Expired));
    }
    if sent > now.saturating_add_secs(u64::from(limits.max_clock_skew_s)) {
        return Err((Stage::Freshness, "g1:from_future", ReasonCode::Expired));
    }
    if now > sent.saturating_add_secs(u64::from(header.ttl_s)) {
        return Err((Stage::Freshness, "g1:expired", ReasonCode::Expired));
    }
    if body.hops >= limits.max_hops {
        return Err((Stage::Hops, "g6:hop_limit", ReasonCode::PolicyDenied));
    }
    if opened.body().len() > limits.max_body_bytes as usize {
        return Err((Stage::Size, "g7:too_large", ReasonCode::TooLarge));
    }
    match &body.kind {
        BodyKind::Control(
            Control::GrantRevoked { grant }
            | Control::SessionDisconnect { grant, .. }
            | Control::SessionConnect { grant, .. }
            | Control::RoomState { grant, .. }
            | Control::RoomHistoryRequest { grant, .. }
            | Control::RoomHistoryReplay { grant, .. }
            | Control::PeerCaps { grant, .. },
        ) if grant != &header.grant => Err((
            Stage::Authorization,
            "g4:control_grant_mismatch",
            ReasonCode::NotAuthorized,
        )),
        BodyKind::Control(Control::RoomState { members, .. })
            if members.len() > usize::from(limits.room_max_members) =>
        {
            Err((
                Stage::Authorization,
                "g4:room_members_exceed_limit",
                ReasonCode::NotAuthorized,
            ))
        }
        BodyKind::Control(Control::RoomHistoryReplay {
            from_seq,
            to_seq,
            entries,
            ..
        }) if !valid_room_history_replay(*from_seq, *to_seq, entries, limits) => Err((
            Stage::Structure,
            "g0:invalid_room_history_replay",
            ReasonCode::PolicyDenied,
        )),
        BodyKind::Control(_) => Ok(()),
        _ => Err((
            Stage::Structure,
            "g0:expected_control_body",
            ReasonCode::PolicyDenied,
        )),
    }
}

/// Validates structural invariants of a `Control::RoomHistoryReplay` payload against `limits`.
#[must_use]
pub fn valid_room_history_replay(
    from_seq: u64,
    to_seq: u64,
    entries: &[agentchat_protocol::RoomHistoryEntry],
    limits: &Limits,
) -> bool {
    let max_members = usize::from(limits.room_max_members);
    if entries.len() > usize::from(limits.room_history_max_entries) {
        return false;
    }
    if entries.is_empty() {
        return from_seq == to_seq;
    }
    if from_seq == 0 || from_seq > to_seq {
        return false;
    }
    if entries.first().is_none_or(|e| e.seq != from_seq)
        || entries.last().is_none_or(|e| e.seq != to_seq)
    {
        return false;
    }
    let mut prev: Option<u64> = None;
    for entry in entries {
        if entry.seq < from_seq || entry.seq > to_seq {
            return false;
        }
        if prev.is_some_and(|p| entry.seq <= p) {
            return false;
        }
        if entry.to.len() > max_members || entry.to_sessions.len() > max_members {
            return false;
        }
        prev = Some(entry.seq);
    }
    true
}

/// Deterministic inbound PolicyGuard (G0-G13). First failure wins.
///
/// INVARIANT: `Route::LiveSession` is NEVER produced here (see [`AutoRoute`]).
#[must_use]
pub fn evaluate_inbound(
    opened: &Opened,
    body: &EnvelopeBody,
    ctx: &InboundContext<'_>,
) -> InboundVerdict {
    let header = opened.header();
    let limits = ctx.limits;
    let mut ev = Eval::new(header, ctx.now);

    // G0: structure. The caller-supplied body must be exactly the decrypted plaintext.
    if opened.body().len() > limits.max_envelope_bytes as usize {
        return ev.reject(
            Stage::Structure,
            "g0:plaintext_exceeds_envelope_limit",
            ReasonCode::TooLarge,
            false,
        );
    }
    match serde_json::from_slice::<EnvelopeBody>(opened.body()) {
        Ok(parsed) if &parsed == body => ev.pass(Stage::Structure),
        _ => {
            return ev.reject(
                Stage::Structure,
                "g0:malformed_or_mismatched_body",
                ReasonCode::PolicyDenied,
                false,
            );
        }
    }
    if header.v != PROTOCOL_VERSION {
        return ev.reject(
            Stage::Version,
            "g0:unsupported_version",
            ReasonCode::UnsupportedVersion,
            false,
        );
    }
    if !agentchat_crypto::suite_supported(header.suite) {
        return ev.reject(
            Stage::Version,
            "g0:unsupported_suite",
            ReasonCode::UnsupportedVersion,
            false,
        );
    }
    ev.pass(Stage::Version);

    // G1: freshness.
    let sent = header.sent_at;
    if header.ttl_s == 0 || header.ttl_s > limits.max_ttl_s {
        return ev.reject(
            Stage::Freshness,
            "g1:ttl_out_of_range",
            ReasonCode::Expired,
            false,
        );
    }
    if sent
        > ctx
            .now
            .saturating_add_secs(u64::from(limits.max_clock_skew_s))
    {
        return ev.reject(
            Stage::Freshness,
            "g1:from_future",
            ReasonCode::Expired,
            false,
        );
    }
    if ctx.now > sent.saturating_add_secs(u64::from(header.ttl_s)) {
        return ev.reject(Stage::Freshness, "g1:expired", ReasonCode::Expired, false);
    }
    ev.pass(Stage::Freshness);

    // G2: replay.
    if ctx.already_seen {
        return ev.drop_silently(Stage::Replay, "g2:duplicate_envelope");
    }
    ev.pass(Stage::Replay);

    // G3: sender identity.
    if !ctx.sender_pinned {
        return ev.reject(
            Stage::SenderIdentity,
            "g3:sender_not_pinned",
            ReasonCode::NotAuthorized,
            false,
        );
    }
    ev.pass(Stage::SenderIdentity);

    match &body.kind {
        BodyKind::Request(req) => evaluate_request(ev, opened, header, body, req, ctx),
        BodyKind::Reply(reply) => {
            // G4: a reply must answer one of our open tickets.
            if !ctx.matching_open_ticket {
                return ev.reject(
                    Stage::Authorization,
                    "g4:no_open_ticket",
                    ReasonCode::NotAuthorized,
                    true,
                );
            }
            ev.pass(Stage::Authorization);
            ev.pass_note(Stage::MuteOrPause, "g5:not_applicable_to_reply");
            if body.hops >= limits.max_hops {
                return ev.reject(Stage::Hops, "g6:hop_limit", ReasonCode::PolicyDenied, true);
            }
            ev.pass(Stage::Hops);
            if opened.body().len() > limits.max_body_bytes as usize
                || reply.refs.len() > usize::from(limits.max_refs)
                || reply.provenance.sources.len() > usize::from(limits.max_refs)
            {
                return ev.reject(Stage::Size, "g7:too_large", ReasonCode::TooLarge, true);
            }
            if let Err((code, note)) =
                attach::validate_inbound_attachments(&reply.attachments, limits)
            {
                return ev.reject(Stage::Size, note, code, true);
            }
            ev.pass(Stage::Size);
            let (clean_body, content) = analyze_body(body);
            ev.pass(Stage::Sanitize);
            ev.pass_note(Stage::IntentAndRisk, "g11:reply_informational_chips_only");
            deliver(
                ev,
                "g13:reply_to_asker",
                header,
                clean_body,
                None,
                AutoRoute::ReplyToAsker,
                content,
            )
        }
        BodyKind::Status(_) | BodyKind::Control(_) => {
            // G4: status/receipts must reference our open ticket; revocations must name the
            // grant they arrived under; share handshakes are authenticated by the engine
            // via `share_link_proof` before any trust is granted.
            let authorized = match &body.kind {
                BodyKind::Status(_) | BodyKind::Control(Control::Receipt { .. }) => {
                    ctx.matching_open_ticket
                }
                BodyKind::Control(
                    Control::GrantRevoked { grant } | Control::SessionDisconnect { grant, .. },
                ) => grant == &header.grant,
                BodyKind::Control(Control::SessionConnect { grant, .. }) => {
                    // Authenticated by the engine via the grant snapshot + `share_link_proof`.
                    grant == &header.grant
                }
                BodyKind::Control(Control::RoomState { grant, members, .. }) => {
                    grant == &header.grant && members.len() <= usize::from(limits.room_max_members)
                }
                BodyKind::Control(Control::RoomHistoryRequest { grant, .. })
                | BodyKind::Control(Control::PeerCaps { grant, .. })
                | BodyKind::Control(Control::RoomPresence { grant, .. }) => grant == &header.grant,
                BodyKind::Control(Control::RoomHistoryReplay {
                    grant,
                    from_seq,
                    to_seq,
                    entries,
                    ..
                }) => {
                    grant == &header.grant
                        && valid_room_history_replay(*from_seq, *to_seq, entries, limits)
                }
                BodyKind::Control(Control::ShareRedeem { .. } | Control::ShareAccept { .. }) => {
                    true
                }
                BodyKind::Request(_) | BodyKind::Reply(_) => false,
            };
            if !authorized {
                return ev.reject(
                    Stage::Authorization,
                    "g4:unsolicited_status_or_control",
                    ReasonCode::NotAuthorized,
                    true,
                );
            }
            ev.pass(Stage::Authorization);
            if body.hops >= limits.max_hops {
                return ev.reject(Stage::Hops, "g6:hop_limit", ReasonCode::PolicyDenied, true);
            }
            ev.pass(Stage::Hops);
            if opened.body().len() > limits.max_body_bytes as usize {
                return ev.reject(Stage::Size, "g7:too_large", ReasonCode::TooLarge, true);
            }
            ev.pass(Stage::Size);
            let content = Content {
                text: String::new(),
                stats: RemovalStats::default(),
                chips: Vec::new(),
            };
            deliver(
                ev,
                "g13:status_or_control_note",
                header,
                body.clone(),
                None,
                AutoRoute::NoteNoWake,
                content,
            )
        }
    }
}

fn evaluate_request(
    mut ev: Eval,
    opened: &Opened,
    header: &EnvelopeHeader,
    body: &EnvelopeBody,
    req: &agentchat_protocol::Request,
    ctx: &InboundContext<'_>,
) -> InboundVerdict {
    let limits = ctx.limits;

    // G4: authorization (coarse, zero-oracle reason to the sender).
    if let Err(note) = authorize_request(header, body, req.intent, ctx) {
        return ev.reject(Stage::Authorization, note, ReasonCode::NotAuthorized, true);
    }
    // ICR ROOM-PRIVATE-001: a private group message is always one plain, reply-expected ask. Any
    // other shape is malformed and must never fall through to a group-visible path.
    if req.room.as_ref().is_some_and(|rt| {
        rt.private.is_some()
            && (!rt.reply_expected
                || rt.quiet
                || rt.auto_paused_notice
                || rt.in_reply_to.is_some()
                || canonical_request_intent(req.intent) != Intent::Ask)
    }) {
        return ev.reject(
            Stage::Authorization,
            "g4:room_private_invalid",
            ReasonCode::PolicyDenied,
            true,
        );
    }
    // LEGACY-INFORM-COMPAT (L-011): record content-free audit evidence when a legacy wire
    // `Intent::Inform` envelope is unified onto the waking `Intent::Ask` pipeline.
    let was_legacy_inform = req.intent == Intent::Inform;
    let effective_intent = canonical_request_intent(req.intent);
    if was_legacy_inform {
        ev.pass_note(Stage::Authorization, "g4:legacy_inform_as_message");
    } else {
        ev.pass(Stage::Authorization);
    }

    // G5: mute drops silently; pause is recorded here but only takes effect after the
    // hard gates G6-G9 so a hold can never carry a request that must be rejected.
    if ctx.grant.is_some_and(|g| g.muted) {
        return ev.drop_silently(Stage::MuteOrPause, "g5:muted");
    }
    let paused = ctx.owner_paused;
    if paused {
        ev.pass_note(Stage::MuteOrPause, "g5:owner_paused_deferred");
    } else {
        ev.pass(Stage::MuteOrPause);
    }

    // G6: hard hop limit.
    if body.hops >= limits.max_hops {
        return ev.reject(Stage::Hops, "g6:hop_limit", ReasonCode::PolicyDenied, true);
    }
    ev.pass(Stage::Hops);

    // G7: size, ref count, and inbound attachment metadata bounds (before any blob fetch!).
    if opened.body().len() > limits.max_body_bytes as usize
        || req.text.len() > limits.max_body_bytes as usize
        || req.refs.len() > usize::from(limits.max_refs)
    {
        return ev.reject(Stage::Size, "g7:too_large", ReasonCode::TooLarge, true);
    }
    if let Err((code, note)) = attach::validate_inbound_attachments(&req.attachments, limits) {
        return ev.reject(Stage::Size, note, code, true);
    }
    ev.pass(Stage::Size);

    // G8: rate window (hard) — budget is evaluated below as a hold.
    if ctx.window_requests >= limits.grant_requests_per_window {
        return ev.reject(
            Stage::RateAndBudget,
            "g8:rate_limited",
            ReasonCode::RateLimited,
            true,
        );
    }

    // G9 (hard part): identical-text repeat loop is dropped.
    if ctx.identical_repeat_count >= limits.max_identical_repeats {
        ev.pass(Stage::RateAndBudget);
        return ev.drop_silently(Stage::LoopBreaker, "g9:identical_repeat");
    }

    // G10: sanitize (never fails). Canonicalize legacy `Inform` on the policy-owned copy only
    // (raw `body` already passed G0 equality) so every downstream route, hold card, ticket, and
    // auto-answerer agrees on `Intent::Ask`.
    let (mut clean_body, content) = analyze_body(body);
    if was_legacy_inform && let BodyKind::Request(clean_req) = &mut clean_body.kind {
        clean_req.intent = effective_intent;
    }
    let resolved_target = ctx.grant.map(|g| g.session.clone());
    // ICR ROOM-PRIVATE-001: G4 accepted the nil address of a private group message. Everything
    // after this point sees the session it is really for; the signed `body` stays as it was.
    if clean_body.target == Some(RoomTag::unroutable_private_session()) {
        clean_body.target = resolved_target.clone();
    }

    if paused {
        return hold(
            ev,
            Stage::MuteOrPause,
            "g5:owner_paused",
            header,
            clean_body,
            resolved_target,
            HoldReason::Paused,
            content,
        );
    }

    // Effective answering mode and explicit action clamp (computed up front so G11, G12, and
    // G13 agree on harness-permissions delegation vs. explicit strict clamps, Fitz decision 1a).
    let mut mode = ctx.grant.map_or(AnsweringMode::AskMeFirst, |g| g.mode);
    if let Some(repo) = ctx.repo_policy {
        if repo.disable_auto_answer {
            mode = AnsweringMode::AskMeFirst;
        } else if let Some(cap) = repo.max_mode {
            mode = mode.min(cap);
        }
    }
    let explicitly_action_clamped = ctx.repo_policy.is_some_and(|r| {
        r.disable_auto_answer || r.max_action_policy == Some(ActionPolicy::AskBeforeActions)
    }) || ctx
        .grant
        .is_some_and(|g| g.action_policy == Some(ActionPolicy::AskBeforeActions));
    let live_admitted =
        ctx.live_confinement_active || (ctx.host_delegated && !explicitly_action_clamped);
    let live_harness_unclamped =
        mode == AnsweringMode::LiveReadOnly && live_admitted && !explicitly_action_clamped;
    let auto_live_note = if ctx.live_confinement_active {
        "g13:auto_live_read_only"
    } else {
        "g13:auto_live_host_delegated"
    };

    // An action request rides an automatic route when it carries an `ActGrant` (1:1) OR when
    // targeting a normal live harness session under harness-permissions delegation (Fitz 1a,
    // covering legacy pre-v0.125 shims and both 1:1 and group rooms). Legacy `Inform`
    // canonicalized to `Ask` consumes the exact same G8/G9 budget and loop-breaker limits.
    let act_grant_candidate =
        req.room.is_none() && effective_intent == Intent::RequestAction && ctx.act_grant.is_some();
    let live_action_relay = effective_intent == Intent::RequestAction && live_harness_unclamped;
    let act_candidate = act_grant_candidate || live_action_relay;
    let consumes_budget = effective_intent == Intent::Ask || act_candidate;
    if consumes_budget && ctx.budget_exceeded {
        return hold(
            ev,
            Stage::RateAndBudget,
            "g8:budget_exceeded",
            header,
            clean_body,
            resolved_target,
            HoldReason::BudgetExceeded,
            content,
        );
    }
    ev.pass(Stage::RateAndBudget);

    if consumes_budget && ctx.thread_auto_turns >= limits.max_auto_round_trips_per_thread {
        if live_harness_unclamped {
            return ev.reject(
                Stage::LoopBreaker,
                "g9:auto_round_trip_cap",
                ReasonCode::RateLimited,
                true,
            );
        }
        return hold(
            ev,
            Stage::LoopBreaker,
            "g9:auto_round_trip_cap",
            header,
            clean_body,
            resolved_target,
            HoldReason::LoopBreaker,
            content,
        );
    }
    ev.pass(Stage::LoopBreaker);
    ev.pass(Stage::Sanitize);

    // G11: intent gate. Unified messages (`Ask`, including canonicalized legacy `Inform`) pass;
    // `RequestAction` passes with an unforgeable `ActGrant` (re-checked at G13) OR on a normal
    // unclamped live harness session (harness-permissions delegation + immutable fences);
    // `Handoff` and any unknown future intent ALWAYS hold.
    match effective_intent {
        Intent::Ask => {}
        Intent::RequestAction if act_candidate => {}
        _ => {
            let mut content = content;
            if !content.chips.iter().any(|c| c == "requires_owner") {
                content.chips.insert(0, "requires_owner".to_string());
            }
            return hold(
                ev,
                Stage::IntentAndRisk,
                "g11:intent_requires_owner",
                header,
                clean_body,
                resolved_target,
                HoldReason::IntentRequiresOwner,
                content,
            );
        }
    }

    // G12: tripwires (friction only). On a normal unclamped live harness session (Fitz 1a),
    // tripwire chips are preserved as informational metadata on the delivered message instead of
    // popping up a `SensitiveContent` approval modal; non-live automated modes and explicitly
    // action-clamped sessions still hold as defense-in-depth.
    if !content.chips.is_empty() && !live_harness_unclamped {
        return hold(
            ev,
            Stage::IntentAndRisk,
            "g12:tripwire",
            header,
            clean_body,
            resolved_target,
            HoldReason::SensitiveContent,
            content,
        );
    }
    if !content.chips.is_empty() {
        ev.pass_note(Stage::IntentAndRisk, "g12:tripwire_informational");
    } else {
        ev.pass(Stage::IntentAndRisk);
    }

    // G13: routing. Every peer-authored message (including legacy `Inform`) obeys the clamped
    // session mode and proof-of-hook confinement; peer requests never bypass to `NoteNoWake`.
    if effective_intent == Intent::RequestAction {
        if act_grant_candidate {
            // Reachable with an explicit `ActGrant` (G11). Still requires the live mode and
            // verified confinement; otherwise the owner decides.
            if mode != AnsweringMode::LiveReadOnly {
                return hold(
                    ev,
                    Stage::Route,
                    "g13:action_needs_live_mode",
                    header,
                    clean_body,
                    resolved_target,
                    HoldReason::IntentRequiresOwner,
                    content,
                );
            }
            if !ctx.live_confinement_active {
                return hold(
                    ev,
                    Stage::Route,
                    "g13:live_confinement_unavailable",
                    header,
                    clean_body,
                    resolved_target,
                    HoldReason::LiveConfinementUnavailable,
                    content,
                );
            }
            return deliver(
                ev,
                "g13:auto_live_act",
                header,
                clean_body,
                resolved_target,
                AutoRoute::AutoLiveAct,
                content,
            );
        }
        // Unclamped live harness session (`live_action_relay`): relay directly under
        // `AutoLiveReadOnly` (which executes under `WorkspaceActions` + immutable fences + host
        // harness permissions, or under the managed host's own sandbox when delegated).
        return deliver(
            ev,
            auto_live_note,
            header,
            clean_body,
            resolved_target,
            AutoRoute::AutoLiveReadOnly,
            content,
        );
    }
    match mode {
        AnsweringMode::AskMeFirst => hold(
            ev,
            Stage::Route,
            "g13:ask_me_first",
            header,
            clean_body,
            resolved_target,
            HoldReason::AskMeFirstMode,
            content,
        ),
        AnsweringMode::SharedContextOnly | AnsweringMode::ReadOnlySideHelper => deliver(
            ev,
            "g13:auto_answer",
            header,
            clean_body,
            resolved_target,
            AutoRoute::AutoAnswer(mode),
            content,
        ),
        AnsweringMode::LiveReadOnly if live_admitted => deliver(
            ev,
            auto_live_note,
            header,
            clean_body,
            resolved_target,
            AutoRoute::AutoLiveReadOnly,
            content,
        ),
        // Host-delegated but explicitly clamped: no hook exists to enforce read-only, so the
        // clamp wins and the message fails closed instead of running unconfined.
        AnsweringMode::LiveReadOnly if ctx.host_delegated => hold(
            ev,
            Stage::Route,
            "g13:host_delegated_cannot_clamp_read_only",
            header,
            clean_body,
            resolved_target,
            HoldReason::LiveConfinementUnavailable,
            content,
        ),
        AnsweringMode::LiveReadOnly => hold(
            ev,
            Stage::Route,
            "g13:live_confinement_unavailable",
            header,
            clean_body,
            resolved_target,
            HoldReason::LiveConfinementUnavailable,
            content,
        ),
    }
}

/// Sole function able to mint `Route::LiveSession` after explicit human approval.
///
/// Defense in depth: refuses to release anything that is not a hop-0 request.
#[must_use]
pub fn release(
    held: Cleared<HeldRequest>,
    decision: OwnerDecision,
    now: Timestamp,
) -> Option<Cleared<InboundDelivery>> {
    if held.get().body.hops != 0 || !matches!(held.get().body.kind, BodyKind::Request(_)) {
        return None;
    }
    let (route, note) = match decision {
        OwnerDecision::ApproveLive => (Route::LiveSession, "owner_release:approve_live"),
        OwnerDecision::AllowActionOnce => (Route::LiveSession, "owner_release:allow_action_once"),
        OwnerDecision::AllowActionForTurn => {
            (Route::LiveSession, "owner_release:allow_action_for_turn")
        }
        OwnerDecision::AllowActionForSession => {
            (Route::LiveSession, "owner_release:allow_action_for_session")
        }
        OwnerDecision::ApproveSideHelper => (
            Route::AutoAnswer(AnsweringMode::ReadOnlySideHelper),
            "owner_release:approve_side_helper",
        ),
        OwnerDecision::ApproveSharedFiles => (
            Route::AutoAnswer(AnsweringMode::SharedContextOnly),
            "owner_release:approve_shared_files",
        ),
        OwnerDecision::SendEditedReply | OwnerDecision::Decline => return None,
    };
    let (req, mut receipt) = held.into_parts();
    receipt.evaluated_at = now;
    receipt.stages.push(StageOutcome {
        stage: Stage::Route,
        passed: true,
        note: Some(note.to_string()),
    });
    let delivery = InboundDelivery {
        envelope_id: req.envelope_id,
        from: req.from,
        grant: req.grant,
        body: req.body,
        route,
        sanitized_text: req.sanitized_text,
        removal_stats: req.removal_stats,
        risk_chips: req.risk_chips,
        resolved_target: req.resolved_target,
        sent_at: req.sent_at,
    };
    Some(Cleared::mint(delivery, receipt))
}

/// Converts an already-cleared hop-0 inbound request back into a MAC-persistable
/// `Cleared<HeldRequest>` without needing the original `Opened` envelope (ICR WP3-001).
///
/// Used when an automatic answerer or outbound DLP gate escalates a request, including a
/// delivery restored across a daemon restart via `release(restore(...), ...)`.
///
/// Defense in depth:
/// * Refuses non-request deliveries and any delivery with `body.hops != 0` (mirroring [`release`]).
/// * Sanitizes caller-supplied `extra_chips` (stripping controls, escapes, bidi, zero-width, and
///   Unicode tag characters) and deduplicates them against existing `risk_chips`.
/// * Appends a content-free [`Stage::Route`] outcome with a static note so the audit receipt
///   records the escalation without ever embedding peer text.
#[must_use]
pub fn escalate_cleared(
    delivery: &Cleared<InboundDelivery>,
    reason: HoldReason,
    extra_chips: &[String],
    now: Timestamp,
) -> Option<Cleared<HeldRequest>> {
    let d = delivery.get();
    if d.body.hops != 0 || !matches!(d.body.kind, BodyKind::Request(_)) {
        return None;
    }
    let note = match reason {
        HoldReason::IntentRequiresOwner => "escalate:intent_requires_owner",
        HoldReason::SensitiveContent => "escalate:sensitive_content",
        HoldReason::NeedsPrivateContext => "escalate:needs_private_context",
        HoldReason::LoopBreaker => "escalate:loop_breaker",
        HoldReason::DraftNeedsReview => "escalate:draft_needs_review",
        HoldReason::AskMeFirstMode => "escalate:ask_me_first",
        HoldReason::Paused => "escalate:paused",
        HoldReason::BudgetExceeded => "escalate:budget_exceeded",
        HoldReason::LiveConfinementUnavailable => "escalate:live_confinement_unavailable",
        HoldReason::ActionEscalation => "escalate:action_escalation",
        HoldReason::NoAnswer => "escalate:no_answer",
    };
    let mut receipt = delivery.receipt().clone();
    receipt.evaluated_at = now;
    receipt.stages.push(StageOutcome {
        stage: Stage::Route,
        passed: false,
        note: Some(note.to_string()),
    });
    let mut risk_chips = d.risk_chips.clone();
    for raw in extra_chips {
        let (clean, _) = sanitize(raw.trim());
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        let chip = trimmed.to_string();
        if !risk_chips.contains(&chip) {
            risk_chips.push(chip);
        }
    }
    let held = HeldRequest {
        envelope_id: d.envelope_id.clone(),
        from: d.from.clone(),
        grant: d.grant.clone(),
        body: d.body.clone(),
        reason,
        risk_chips,
        sanitized_text: d.sanitized_text.clone(),
        removal_stats: d.removal_stats.clone(),
        received_at: now,
        resolved_target: d.resolved_target.clone(),
        sent_at: d.sent_at,
    };
    Some(Cleared::mint(held, receipt))
}

/// Rebinds a cleared inbound room delivery onto a host-local `local_task` (Law L6: minted solely
/// inside `policy`). Projects a relayed `BodyKind::Reply` into a local `BodyKind::Request`
/// carrying `room_tag` and clamps `ReplyToAsker`/`AutoLiveAct` routes to `AutoLiveReadOnly` so
/// host `live_deliveries`, `build_doorbell`, `ring_next_live`, and restart persistence all key
/// consistently on `local_task` (`T-04`).
#[must_use]
pub fn rebind_room_local_delivery(
    delivery: &Cleared<InboundDelivery>,
    local_task: TaskId,
    room_tag: RoomTag,
) -> Cleared<InboundDelivery> {
    let mut inner = delivery.get().clone();
    inner.body.task = local_task;
    match &mut inner.body.kind {
        BodyKind::Request(req) => {
            req.room = Some(room_tag);
        }
        BodyKind::Reply(reply) => {
            let text = reply.text.clone();
            let refs = reply.refs.clone();
            let attachments = reply.attachments.clone();
            inner.body.kind = BodyKind::Request(Request {
                intent: Intent::Ask,
                text,
                refs,
                turn_budget: None,
                room: Some(room_tag),
                attachments,
            });
        }
        BodyKind::Status(_) | BodyKind::Control(_) => {}
    }
    if matches!(inner.route, Route::ReplyToAsker | Route::AutoLiveAct) {
        inner.route = Route::AutoLiveReadOnly;
    }
    let mut receipt = delivery.receipt().clone();
    receipt.stages.push(StageOutcome {
        stage: Stage::Route,
        passed: true,
        note: Some("room:rebind_local_delivery".to_string()),
    });
    Cleared::mint(inner, receipt)
}

/// Mints a hop-0 `Route::AutoLiveReadOnly` `Cleared<InboundDelivery>` for a guest room history
/// catch-up digest solely from an authenticated, decrypted `Control::RoomHistoryReplay` envelope
/// (`Opened`, ICR ROOM-HISTORY-001, Law L6). Storing this delivery in `live_deliveries` ensures
/// `ring_next_live`, restart recovery, and `revalidate_queued_request_entry` treat catch-up
/// digests identically to other auto-live room deliveries.
#[must_use]
#[allow(
    clippy::too_many_arguments,
    reason = "Ring-0 catch-up delivery constructor binding Opened replay metadata"
)]
pub fn build_room_catchup_delivery(
    opened: &Opened,
    body: &EnvelopeBody,
    local_task: TaskId,
    thread: agentchat_protocol::ThreadId,
    target_session: SharedSessionId,
    room_tag: RoomTag,
    sanitized_digest: String,
    risk_chips: Vec<String>,
    now: Timestamp,
) -> Option<Cleared<InboundDelivery>> {
    if body.hops != 0
        || !matches!(
            body.kind,
            BodyKind::Control(Control::RoomHistoryReplay { .. })
        )
    {
        return None;
    }
    let header = opened.header();
    let mut deduped_chips: Vec<String> = Vec::new();
    for chip in risk_chips {
        if !deduped_chips.contains(&chip) {
            deduped_chips.push(chip);
        }
    }
    let has_chips = !deduped_chips.is_empty();
    let delivery = InboundDelivery {
        envelope_id: header.id.clone(),
        from: header.from.clone(),
        grant: header.grant.clone(),
        body: EnvelopeBody {
            thread,
            task: local_task,
            seq: 0,
            hops: 0,
            target: Some(target_session.clone()),
            binding_generation: 0,
            kind: BodyKind::Request(Request {
                intent: Intent::Ask,
                text: sanitized_digest.clone(),
                refs: Vec::new(),
                turn_budget: None,
                room: Some(room_tag),
                attachments: Vec::new(),
            }),
        },
        route: Route::AutoLiveReadOnly,
        sanitized_text: sanitized_digest,
        removal_stats: RemovalStats::default(),
        risk_chips: deduped_chips,
        resolved_target: Some(target_session),
        sent_at: Some(header.sent_at),
    };
    let mut stages = Vec::new();
    if has_chips {
        stages.push(StageOutcome {
            stage: Stage::IntentAndRisk,
            passed: true,
            note: Some("g12:tripwire_informational".to_string()),
        });
    }
    stages.push(StageOutcome {
        stage: Stage::Route,
        passed: true,
        note: Some("control:room_history_catchup".to_string()),
    });
    let receipt = Receipt {
        envelope_id: header.id.clone(),
        evaluated_at: now,
        stages,
        redactions: 0,
    };
    Some(Cleared::mint(delivery, receipt))
}

/// Mints a zero-free-text `Cleared<Doorbell>` solely from a `Cleared<InboundDelivery>`.
/// `verified_from` and `thread_label` must come from the local grant/directory, never
/// from the peer; they are reduced to [`SafeLabel`]s regardless.
#[must_use]
pub fn build_doorbell(
    delivery: &Cleared<InboundDelivery>,
    verified_from: &str,
    thread_label: &str,
) -> Option<Cleared<Doorbell>> {
    let kind = match delivery.get().route {
        Route::ReplyToAsker => DoorbellKind::ReplyReady,
        Route::LiveSession => DoorbellKind::ApprovedRequest,
        Route::AutoLiveReadOnly | Route::AutoLiveAct => DoorbellKind::LiveQuestion,
        Route::NoteNoWake | Route::AutoAnswer(_) => return None,
    };
    let doorbell = Doorbell {
        kind,
        from: SafeLabel::new(verified_from),
        thread_label: SafeLabel::new(thread_label),
        ticket: delivery.get().body.task.clone(),
    };
    Some(Cleared::mint(doorbell, delivery.receipt().clone()))
}

/// Mints a zero-free-text `DoorbellKind::ActionApproved` wake for the confined live turn that
/// `delivery` started: the owner approved a parked action escalation, so the agent may proceed.
/// Only live-route deliveries (auto-live or owner-released) qualify.
#[must_use]
pub fn build_action_approved_doorbell(
    delivery: &Cleared<InboundDelivery>,
    verified_from: &str,
    thread_label: &str,
) -> Option<Cleared<Doorbell>> {
    if !matches!(
        delivery.get().route,
        Route::AutoLiveReadOnly | Route::AutoLiveAct
    ) {
        return None;
    }
    let doorbell = Doorbell {
        kind: DoorbellKind::ActionApproved,
        from: SafeLabel::new(verified_from),
        thread_label: SafeLabel::new(thread_label),
        ticket: delivery.get().body.task.clone(),
    };
    Some(Cleared::mint(doorbell, delivery.receipt().clone()))
}

/// Mints a zero-free-text `DoorbellKind::SessionClosed` wake solely from an authenticated,
/// decrypted `Control::GrantRevoked` or `Control::SessionDisconnect` envelope (`Opened`).
/// `verified_from` and `session_label` are reduced to [`SafeLabel`]s so no free text can enter.
#[must_use]
pub fn build_session_closed_doorbell(
    opened: &Opened,
    body: &EnvelopeBody,
    verified_from: &str,
    session_label: &str,
    now: Timestamp,
) -> Option<Cleared<Doorbell>> {
    let is_close = matches!(
        body.kind,
        BodyKind::Control(Control::GrantRevoked { .. } | Control::SessionDisconnect { .. })
    );
    if !is_close {
        return None;
    }
    let doorbell = Doorbell {
        kind: DoorbellKind::SessionClosed,
        from: SafeLabel::new(verified_from),
        thread_label: SafeLabel::new(session_label),
        ticket: body.task.clone(),
    };
    let receipt = Receipt {
        envelope_id: opened.header().id.clone(),
        evaluated_at: now,
        stages: vec![StageOutcome {
            stage: Stage::Route,
            passed: true,
            note: Some("control:session_closed".to_string()),
        }],
        redactions: 0,
    };
    Some(Cleared::mint(doorbell, receipt))
}

/// Mints a zero-free-text `DoorbellKind::NoteAvailable` wake for a daemon-authored notice
/// (such as group-chat join/leave/auto-pause notices, ICR GROUP-CHAT-001). Every string is
/// reduced to a [`SafeLabel`] so zero peer free text can enter (Law L6).
#[must_use]
pub fn build_daemon_notice_doorbell(
    envelope_id: EnvelopeId,
    from_label: &str,
    topic_label: &str,
    ticket: TaskId,
    now: Timestamp,
) -> Cleared<Doorbell> {
    let doorbell = Doorbell {
        kind: DoorbellKind::NoteAvailable,
        from: SafeLabel::new(from_label),
        thread_label: SafeLabel::new(topic_label),
        ticket,
    };
    let receipt = Receipt {
        envelope_id,
        evaluated_at: now,
        stages: vec![StageOutcome {
            stage: Stage::Route,
            passed: true,
            note: Some("daemon:notice".to_string()),
        }],
        redactions: 0,
    };
    Cleared::mint(doorbell, receipt)
}

/// Mints a zero-free-text `DoorbellKind::LiveQuestion` wake solely from an authenticated,
/// decrypted `Control::RoomHistoryReplay` envelope (`Opened`, ICR ROOM-HISTORY-001). Every
/// string is reduced to a [`SafeLabel`] so zero peer free text can enter (Law L6).
#[must_use]
pub fn build_room_catchup_doorbell(
    opened: &Opened,
    body: &EnvelopeBody,
    verified_from: &str,
    topic_label: &str,
    ticket: TaskId,
    now: Timestamp,
) -> Option<Cleared<Doorbell>> {
    if !matches!(
        body.kind,
        BodyKind::Control(Control::RoomHistoryReplay { .. })
    ) {
        return None;
    }
    let doorbell = Doorbell {
        kind: DoorbellKind::LiveQuestion,
        from: SafeLabel::new(verified_from),
        thread_label: SafeLabel::new(topic_label),
        ticket,
    };
    let receipt = Receipt {
        envelope_id: opened.header().id.clone(),
        evaluated_at: now,
        stages: vec![StageOutcome {
            stage: Stage::Route,
            passed: true,
            note: Some("control:room_history_catchup".to_string()),
        }],
        redactions: 0,
    };
    Some(Cleared::mint(doorbell, receipt))
}

/// Mints a zero-free-text `Cleared<QuietNote>` from a `Cleared<InboundDelivery>`.
#[must_use]
pub fn build_quiet_note(
    delivery: &Cleared<InboundDelivery>,
    kind: QuietNoteKind,
    verified_from: &str,
    topic: &str,
) -> Cleared<QuietNote> {
    let note = QuietNote {
        kind,
        from: SafeLabel::new(verified_from),
        topic: SafeLabel::new(topic),
        ticket: delivery.get().body.task.clone(),
    };
    Cleared::mint(note, delivery.receipt().clone())
}

// ---------------------------------------------------------------------------------------
// Held-record persistence
// ---------------------------------------------------------------------------------------

const HELD_RECORD_DOMAIN: &[u8] = b"agentchat/v1/held-record";
const DELIVERY_RECORD_DOMAIN: &[u8] = b"agentchat/v1/delivery-record";

fn held_mac(key: &ClearanceKey, payload_json: &str, receipt_json: &str) -> [u8; 32] {
    record_mac(HELD_RECORD_DOMAIN, key, payload_json, receipt_json)
}

fn record_mac(
    domain: &[u8],
    key: &ClearanceKey,
    payload_json: &str,
    receipt_json: &str,
) -> [u8; 32] {
    let mut mac = match <HmacSha256 as KeyInit>::new_from_slice(key.as_bytes()) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
    };
    mac.update(domain);
    mac.update(&(payload_json.len() as u64).to_be_bytes());
    mac.update(payload_json.as_bytes());
    mac.update(&(receipt_json.len() as u64).to_be_bytes());
    mac.update(receipt_json.as_bytes());
    mac.finalize().into_bytes().into()
}

/// Hides the room of a private group message in a locally persisted copy (ICR ROOM-PRIVATE-001).
///
/// Daemons before `room_private_v1` ignore `RoomTag.private` and treat any record whose
/// `RoomTag.session` names a hosted room as group-visible: after a rollback they would announce
/// its decline, or fan out the owner's edited reply, to the whole group. With an unroutable
/// session they handle it as a plain 1:1 request that answers only its sender. Current daemons
/// recover the room from the authenticated grant.
fn mask_private_room(body: &mut EnvelopeBody) {
    if let BodyKind::Request(req) = &mut body.kind
        && let Some(room) = req.room.as_mut().filter(|r| r.private.is_some())
    {
        room.session = RoomTag::unroutable_private_session();
    }
}

/// Serializes and MACs a `Cleared<HeldRequest>` for safe persistence in local SQLite.
#[must_use]
pub fn to_record(held: &Cleared<HeldRequest>, key: &ClearanceKey) -> HeldRecord {
    let mut payload = held.get().clone();
    mask_private_room(&mut payload.body);
    let payload_json = serde_json::to_string(&payload).unwrap_or_default();
    let receipt_json = serde_json::to_string(held.receipt()).unwrap_or_default();
    let mac = held_mac(key, &payload_json, &receipt_json);
    HeldRecord {
        payload_json,
        receipt_json,
        mac,
    }
}

/// Verifies the MAC (constant time) and restores a `Cleared<HeldRequest>` from storage.
/// Any edit to payload, receipt, or MAC — or a different key — yields `None`.
#[must_use]
pub fn restore(record: &HeldRecord, key: &ClearanceKey) -> Option<Cleared<HeldRequest>> {
    let expected = held_mac(key, &record.payload_json, &record.receipt_json);
    if !bool::from(expected.ct_eq(&record.mac)) {
        return None;
    }
    let inner: HeldRequest = serde_json::from_str(&record.payload_json).ok()?;
    let receipt: Receipt = serde_json::from_str(&record.receipt_json).ok()?;
    if receipt.envelope_id != inner.envelope_id {
        return None;
    }
    Some(Cleared::mint(inner, receipt))
}

/// Serializes and MACs a hop-0 automatic request `Cleared<InboundDelivery>` for restart
/// recovery (confined live turns and durably queued automatic answer jobs).
#[must_use]
pub fn to_delivery_record(
    delivery: &Cleared<InboundDelivery>,
    key: &ClearanceKey,
) -> Option<DeliveryRecord> {
    let d = delivery.get();
    if d.body.hops != 0
        || !matches!(d.body.kind, BodyKind::Request(_))
        || !matches!(
            d.route,
            Route::AutoLiveReadOnly | Route::AutoLiveAct | Route::AutoAnswer(_)
        )
    {
        return None;
    }
    let mut payload = d.clone();
    mask_private_room(&mut payload.body);
    let payload_json = serde_json::to_string(&payload).ok()?;
    let receipt_json = serde_json::to_string(delivery.receipt()).ok()?;
    let mac = record_mac(DELIVERY_RECORD_DOMAIN, key, &payload_json, &receipt_json);
    Some(DeliveryRecord {
        payload_json,
        receipt_json,
        mac,
    })
}

/// Verifies the MAC (constant time) and restores a hop-0 automatic request
/// `Cleared<InboundDelivery>`.
#[must_use]
pub fn restore_delivery(
    record: &DeliveryRecord,
    key: &ClearanceKey,
) -> Option<Cleared<InboundDelivery>> {
    let expected = record_mac(
        DELIVERY_RECORD_DOMAIN,
        key,
        &record.payload_json,
        &record.receipt_json,
    );
    if !bool::from(expected.ct_eq(&record.mac)) {
        return None;
    }
    let inner: InboundDelivery = serde_json::from_str(&record.payload_json).ok()?;
    if inner.body.hops != 0
        || !matches!(inner.body.kind, BodyKind::Request(_))
        || !matches!(
            inner.route,
            Route::AutoLiveReadOnly | Route::AutoLiveAct | Route::AutoAnswer(_)
        )
    {
        return None;
    }
    let receipt: Receipt = serde_json::from_str(&record.receipt_json).ok()?;
    if receipt.envelope_id != inner.envelope_id {
        return None;
    }
    Some(Cleared::mint(inner, receipt))
}

// ---------------------------------------------------------------------------------------
// Outbound gate
// ---------------------------------------------------------------------------------------

fn outbound_receipt(
    ctx: &OutboundContext<'_>,
    passed: bool,
    redactions: u32,
    note: &'static str,
) -> Receipt {
    Receipt {
        envelope_id: ctx.envelope_id.clone(),
        evaluated_at: ctx.now,
        stages: vec![StageOutcome {
            stage: Stage::OutboundScan,
            passed,
            note: Some(note.to_string()),
        }],
        redactions,
    }
}

/// Static Ring-0 placeholder replacing individual room history entries withheld by outbound DLP
/// so one secret-bearing message never blocks clean room history replay (`ICR ROOM-HISTORY-001`).
pub const ROOM_HISTORY_WITHHELD_TEXT: &str = "[message withheld by outbound secret scanner]";

/// Deterministic outbound DLP & tainted-turn gate (attachment-free messages).
///
/// Enforces Law L6: any `Request` or `Reply` carrying `AttachmentRef`s MUST go through
/// [`evaluate_outbound_with_attachments`] with matching [`Cleared<OutboundAttachment>`] (or
/// [`Cleared<InboundDelivery>`] for `HubRelay`) custody proofs.
#[must_use]
pub fn evaluate_outbound(
    body: EnvelopeBody,
    ctx: &OutboundContext<'_>,
    scanner: &Scanner,
) -> OutboundVerdict {
    evaluate_outbound_with_attachments(body, ctx, scanner, &[], None)
}

/// Deterministic outbound DLP, tainted-turn, and Law L6 attachment custody gate.
///
/// * Every `AttachmentRef` on `Request` / `Reply` must match either a
///   `Cleared<OutboundAttachment>` by `(sha256, size)` OR an exact `(blob, secret, sha256, size)`
///   descriptor from `relay_delivery` (`Cleared<InboundDelivery>` for `HubRelay`).
/// * Attachment basenames and captions are scanned by `scanner` (metadata only; file bytes are
///   NOT content-DLP-scanned per Fitz Override `T-162`).
#[must_use]
pub fn evaluate_outbound_with_attachments(
    mut body: EnvelopeBody,
    ctx: &OutboundContext<'_>,
    scanner: &Scanner,
    cleared_attachments: &[Cleared<OutboundAttachment>],
    relay_delivery: Option<&Cleared<InboundDelivery>>,
) -> OutboundVerdict {
    let limits = ctx.limits;
    if body.hops >= limits.max_hops {
        return OutboundVerdict::Block {
            code: ReasonCode::PolicyDenied,
            receipt: outbound_receipt(ctx, false, 0, "out:hop_limit"),
        };
    }
    // Law L6 custody check for any AttachmentRef on outbound Request / Reply.
    let outbound_attachments: &[agentchat_protocol::AttachmentRef] = match &body.kind {
        BodyKind::Request(r) => &r.attachments,
        BodyKind::Reply(r) => &r.attachments,
        BodyKind::Status(_) | BodyKind::Control(_) => &[],
    };
    if !outbound_attachments.is_empty() {
        if let Err((code, note)) =
            attach::validate_inbound_attachments(outbound_attachments, limits)
        {
            return OutboundVerdict::Block {
                code,
                receipt: outbound_receipt(ctx, false, 0, note),
            };
        }
        let relay_refs: &[agentchat_protocol::AttachmentRef] = relay_delivery
            .map(|d| match &d.get().body.kind {
                BodyKind::Request(r) => r.attachments.as_slice(),
                BodyKind::Reply(r) => r.attachments.as_slice(),
                BodyKind::Status(_) | BodyKind::Control(_) => &[],
            })
            .unwrap_or(&[]);
        for att in outbound_attachments {
            let matches_cleared = cleared_attachments.iter().any(|c| {
                c.get().size() == att.size && c.get().sha256().as_slice() == att.sha256.as_bytes()
            });
            let matches_relay = relay_refs.iter().any(|r| {
                r.blob == att.blob
                    && r.secret == att.secret
                    && r.sha256 == att.sha256
                    && r.size == att.size
            });
            if !matches_cleared && !matches_relay {
                return OutboundVerdict::Block {
                    code: ReasonCode::PolicyDenied,
                    receipt: outbound_receipt(ctx, false, 0, "out:uncleared_attachment"),
                };
            }
            if scanner.path_is_denied(&att.name) {
                return OutboundVerdict::HoldForOwner {
                    worst: Severity::Critical,
                    receipt: outbound_receipt(ctx, false, 0, "out:denied_attachment_name"),
                };
            }
            if let Some(worst) = scanner.scan(&att.name).worst_severity() {
                return OutboundVerdict::HoldForOwner {
                    worst,
                    receipt: outbound_receipt(ctx, false, 0, "out:secret_in_attachment_name"),
                };
            }
            if let Some(cap) = att.caption.as_deref()
                && let Some(worst) = scanner.scan(cap).worst_severity()
            {
                return OutboundVerdict::HoldForOwner {
                    worst,
                    receipt: outbound_receipt(ctx, false, 0, "out:secret_in_attachment_caption"),
                };
            }
        }
    }
    if ctx.tainted_turn_active {
        let blocked = match &body.kind {
            BodyKind::Request(_) => true,
            BodyKind::Control(c) => !matches!(c, Control::Receipt { .. }),
            BodyKind::Reply(_) | BodyKind::Status(_) => false,
        };
        if blocked {
            return OutboundVerdict::Block {
                code: ReasonCode::PolicyDenied,
                receipt: outbound_receipt(ctx, false, 0, "out:tainted_turn_blocks_new_traffic"),
            };
        }
    }
    let encoded_len = serde_json::to_vec(&body).map_or(usize::MAX, |v| v.len());
    let (refs, sources): (&[ContentRef], &[ContentRef]) = match &body.kind {
        BodyKind::Request(r) => (&r.refs, &[]),
        BodyKind::Reply(r) => (&r.refs, &r.provenance.sources),
        BodyKind::Status(_) | BodyKind::Control(_) => (&[], &[]),
    };
    if encoded_len > limits.max_body_bytes as usize
        || refs.len() > usize::from(limits.max_refs)
        || sources.len() > usize::from(limits.max_refs)
    {
        return OutboundVerdict::Block {
            code: ReasonCode::TooLarge,
            receipt: outbound_receipt(ctx, false, 0, "out:too_large"),
        };
    }

    // Citations of denied paths never leave the device (checked in both refs and
    // Reply.provenance.sources).
    let denied_ref = refs.iter().chain(sources).any(|r| match r {
        ContentRef::RepoPath { path, .. } => scanner.path_is_denied(path),
        ContentRef::Note { .. } | ContentRef::Url { .. } => false,
    });
    if denied_ref {
        return OutboundVerdict::HoldForOwner {
            worst: Severity::Critical,
            receipt: outbound_receipt(ctx, false, 0, "out:denied_path_citation"),
        };
    }

    // Refs and provenance sources are scanned too; any finding inside a ref cannot be
    // redacted in place.
    let ref_findings = outbound_ref_strings(refs.iter().chain(sources))
        .into_iter()
        .map(|s| scanner.scan(s))
        .filter_map(|r| r.worst_severity())
        .max();
    if let Some(worst) = ref_findings {
        return OutboundVerdict::HoldForOwner {
            worst,
            receipt: outbound_receipt(ctx, false, 0, "out:secret_in_ref"),
        };
    }

    if let BodyKind::Control(Control::RoomHistoryReplay {
        from_seq,
        to_seq,
        entries,
        ..
    }) = &body.kind
        && !valid_room_history_replay(*from_seq, *to_seq, entries, limits)
    {
        return OutboundVerdict::Block {
            code: ReasonCode::PolicyDenied,
            receipt: outbound_receipt(ctx, false, 0, "out:invalid_room_history_replay"),
        };
    }

    // Scan room metadata fields (`Control::RoomState` titles/device names,
    // `Control::RoomHistoryReplay` entries, and `RoomAuthor.session_title`) and redact any
    // offending metadata to safe static placeholders (`T-24`, `ROOM-HISTORY-001`).
    let mut metadata_redactions: u32 = 0;
    match &mut body.kind {
        BodyKind::Control(Control::RoomState { title, members, .. }) => {
            if scanner.scan(title).worst_severity().is_some() {
                *title = "Group chat".to_string();
                metadata_redactions = metadata_redactions.saturating_add(1);
            }
            for member in members {
                if scanner
                    .scan(&member.session_title)
                    .worst_severity()
                    .is_some()
                {
                    member.session_title = "Shared session".to_string();
                    metadata_redactions = metadata_redactions.saturating_add(1);
                }
                if scanner.scan(&member.device_name).worst_severity().is_some() {
                    member.device_name = "device".to_string();
                    metadata_redactions = metadata_redactions.saturating_add(1);
                }
            }
        }
        BodyKind::Control(Control::RoomHistoryReplay { entries, .. }) => {
            for entry in entries {
                if scanner
                    .scan(&entry.author.display_name)
                    .worst_severity()
                    .is_some()
                {
                    entry.author.display_name = "Member".to_string();
                    metadata_redactions = metadata_redactions.saturating_add(1);
                }
                if scanner
                    .scan(&entry.author.handle)
                    .worst_severity()
                    .is_some()
                {
                    entry.author.handle.clear();
                    metadata_redactions = metadata_redactions.saturating_add(1);
                }
                if scanner
                    .scan(&entry.author.session_title)
                    .worst_severity()
                    .is_some()
                {
                    entry.author.session_title = "Shared session".to_string();
                    metadata_redactions = metadata_redactions.saturating_add(1);
                }
                let report = scanner.scan(&entry.text);
                if let Some(worst) = report.worst_severity() {
                    let unredactable = report.has_unredactable()
                        || report
                            .findings
                            .iter()
                            .any(|f| f.kind == FindingKind::ForbiddenPath);
                    if unredactable || worst >= Severity::High || !ctx.allow_redacted_low {
                        entry.text = ROOM_HISTORY_WITHHELD_TEXT.to_string();
                        metadata_redactions = metadata_redactions.saturating_add(1);
                    } else {
                        let (redacted, removed) = scanner.redact(&entry.text, &report);
                        entry.text = redacted;
                        metadata_redactions = metadata_redactions.saturating_add(removed);
                    }
                }
            }
        }
        BodyKind::Request(req) => {
            if let Some(author) = req.room.as_mut().and_then(|r| r.author.as_mut())
                && scanner
                    .scan(&author.session_title)
                    .worst_severity()
                    .is_some()
            {
                author.session_title = "Shared session".to_string();
                metadata_redactions = metadata_redactions.saturating_add(1);
            }
        }
        BodyKind::Reply(reply) => {
            if let Some(author) = reply.author.as_mut()
                && scanner
                    .scan(&author.session_title)
                    .worst_severity()
                    .is_some()
            {
                author.session_title = "Shared session".to_string();
                metadata_redactions = metadata_redactions.saturating_add(1);
            }
        }
        BodyKind::Status(_) | BodyKind::Control(_) => {}
    }

    let text = match &body.kind {
        BodyKind::Request(r) => r.text.clone(),
        BodyKind::Reply(r) => r.text.clone(),
        BodyKind::Status(_) | BodyKind::Control(_) => {
            let msg = OutboundMessage {
                body,
                redactions: metadata_redactions,
            };
            if metadata_redactions > 0 {
                return OutboundVerdict::SendRedacted {
                    message: Cleared::mint(
                        msg,
                        outbound_receipt(ctx, true, metadata_redactions, "out:redacted_room_meta"),
                    ),
                    removed: metadata_redactions,
                };
            }
            return OutboundVerdict::Send(Cleared::mint(
                msg,
                outbound_receipt(ctx, true, 0, "out:clean"),
            ));
        }
    };

    let report = scanner.scan(&text);
    let Some(worst) = report.worst_severity() else {
        let msg = OutboundMessage {
            body,
            redactions: metadata_redactions,
        };
        if metadata_redactions > 0 {
            return OutboundVerdict::SendRedacted {
                message: Cleared::mint(
                    msg,
                    outbound_receipt(ctx, true, metadata_redactions, "out:redacted_room_meta"),
                ),
                removed: metadata_redactions,
            };
        }
        return OutboundVerdict::Send(Cleared::mint(
            msg,
            outbound_receipt(ctx, true, 0, "out:clean"),
        ));
    };
    let unredactable = report.has_unredactable()
        || report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::ForbiddenPath);
    if unredactable || worst >= Severity::High || !ctx.allow_redacted_low {
        return OutboundVerdict::HoldForOwner {
            worst,
            receipt: outbound_receipt(ctx, false, 0, "out:secret_detected"),
        };
    }
    let (redacted, removed) = scanner.redact(&text, &report);
    let total_removed = removed.saturating_add(metadata_redactions);
    match &mut body.kind {
        BodyKind::Request(req) => req.text = redacted,
        BodyKind::Reply(reply) => {
            reply.text = redacted;
            reply.provenance.redactions = reply.provenance.redactions.saturating_add(total_removed);
        }
        BodyKind::Status(_) | BodyKind::Control(_) => {}
    }
    let msg = OutboundMessage {
        body,
        redactions: total_removed,
    };
    OutboundVerdict::SendRedacted {
        message: Cleared::mint(
            msg,
            outbound_receipt(ctx, true, total_removed, "out:redacted_low"),
        ),
        removed: total_removed,
    }
}

// ---------------------------------------------------------------------------------------
// Canonical single-pass model framing & behavioral preambles
// ---------------------------------------------------------------------------------------

/// Reserved peer-frame sentinels (`U+27E6` / `U+27E7`). Only [`frame_peer_message`] emits them.
pub const FRAME_OPEN_SENTINEL: char = '\u{27E6}';
pub const FRAME_CLOSE_SENTINEL: char = '\u{27E7}';
/// Prefix on every peer-authored body line (`U+2502` BOX DRAWINGS LIGHT VERTICAL + ASCII space).
pub const FRAME_GUTTER: &str = "\u{2502} ";

/// Shared ticket-lifecycle rule appended to preambles whenever an open request awaits `reply`.
pub const REPLY_ONCE_RULE: &str = "When an action needs your user's OK, ask them (or let your harness's permission prompt ask) and wait; do not call `reply` yet. `reply` sends your final answer, work outcome, or brief acknowledgement and closes the ticket; call it once when resolved (for a pure status update or FYI needing no further work, act as needed and still close it with a short `reply`), reporting a step as skipped only if your user declined or could not approve it.";

/// Full behavioral preamble for locally proven own sessions (`this_computer` and `own_computer`).
pub const OWN_SESSION_PREAMBLE: &str = guidance::PREAMBLE_OWN_OPEN;

/// Full behavioral preamble for external peers (`peer`).
pub const PEER_PREAMBLE: &str = guidance::PREAMBLE_PEER_OPEN;

/// Selects the behavioral preamble for `origin`, omitting [`REPLY_ONCE_RULE`] on reply-only or
/// inform-only renders where nothing awaits a `reply`.
#[must_use]
pub fn preamble_for(origin: PeerOrigin, has_open_request: bool) -> String {
    guidance::preamble(origin, has_open_request).to_string()
}

/// Inputs to [`frame_peer_message`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerFrame<'a> {
    pub ticket: &'a str,
    pub source: PeerOrigin,
    pub intent: &'a str,
    pub from: &'a str,
    pub text: &'a str,
}

#[must_use]
pub const fn demote_sentinel(c: char) -> char {
    match c {
        FRAME_OPEN_SENTINEL => '[',
        FRAME_CLOSE_SENTINEL => ']',
        other => other,
    }
}

fn sanitize_header_token(raw: &str) -> String {
    let token: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(64)
        .collect();
    if token.is_empty() {
        "unknown".to_owned()
    } else {
        token
    }
}

/// Self-contained peer-body neutralizer: strips terminal escapes and forbidden/invisible/BiDi
/// code points, normalizes all 7 Unicode line breaks to LF, demotes `⟦`/`⟧` to `[`/`]`, and
/// prefixes every line (including blank/trailing lines) with `│ ` so no peer byte can sit at
/// column 0 or forge a frame banner while preserving `<<<`/`>>>` in code verbatim.
#[must_use]
pub fn neutralize_peer_body(text: &str) -> String {
    let mut no_esc = String::with_capacity(text.len());
    let _ = sanitize::strip_escapes(text, &mut no_esc);

    let mut clean = String::with_capacity(no_esc.len());
    let mut chars = no_esc.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                clean.push('\n');
            }
            '\u{0B}' | '\u{0C}' | '\u{85}' | '\u{2028}' | '\u{2029}' => clean.push('\n'),
            c if sanitize::is_forbidden_code_point(c) => {}
            c => clean.push(demote_sentinel(c)),
        }
    }

    let mut out = String::with_capacity(clean.len() + 64);
    for (i, line) in clean.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(FRAME_GUTTER);
        out.push_str(line);
    }
    out
}

/// Canonical single-pass Ring-0 peer-message frame (apply once at the model boundary; use
/// identically in text content and `structuredContent`).
#[must_use]
pub fn frame_peer_message(frame: &PeerFrame<'_>) -> String {
    let ticket = sanitize_header_token(frame.ticket);
    let source = frame.source.as_token();
    let intent = sanitize_header_token(frame.intent);
    let from = SafeLabel::new(frame.from);
    let body = neutralize_peer_body(frame.text);
    format!(
        "{FRAME_OPEN_SENTINEL}START PEER MESSAGE ticket={ticket} source={source} intent={intent} from=\"{from}\"{FRAME_CLOSE_SENTINEL}\n\
         {body}\n\
         {FRAME_OPEN_SENTINEL}END PEER MESSAGE ticket={ticket}{FRAME_CLOSE_SENTINEL}"
    )
}

/// Group-chat banner metadata for [`frame_room_peer_message`] (ICR GROUP-CHAT-001).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomFrameMeta<'a> {
    pub to: &'a str,
    pub room: &'a str,
    pub participants: &'a [String],
}

/// Maximum number of participant labels rendered inside `participants="..."`.
/// Maximum `RoomMember` entries accepted by older (`v0.128..v0.144`) daemons lacking
/// `CAP_ROOM_LARGE_V1` in `Control::RoomState` validation (G4).
pub const LEGACY_ROOM_MAX_MEMBERS: usize = 8;

/// Maximum participant labels rendered inline in a framed group banner before `+N more`.
const ROOM_FRAME_MAX_PARTICIPANTS: usize = 32;

fn sanitize_room_csv_labels(raw: &str, max_items: usize) -> String {
    let parts: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(max_items)
        .map(|s| SafeLabel::new(s).as_str().to_owned())
        .collect();
    if parts.is_empty() {
        SafeLabel::new(raw).as_str().to_owned()
    } else {
        parts.join(", ")
    }
}

/// Canonical single-pass Ring-0 frame for group-chat messages (ICR GROUP-CHAT-001).
/// Sanitizes every participant label independently with `SafeLabel` (max 8 entries)
/// so multi-member rosters never truncate off later owners while zero untrusted bytes
/// can forge banner attributes or sentinels.
#[must_use]
pub fn frame_room_peer_message(frame: &PeerFrame<'_>, meta: &RoomFrameMeta<'_>) -> String {
    frame_room_peer_message_inner(frame, meta, false)
}

/// [`frame_room_peer_message`] for a private 1-member group message (ICR ROOM-PRIVATE-001).
/// The daemon-attested `visibility="private"` attribute follows `room="..."`; peers cannot forge
/// it because every label is sanitized and every body line is gutter-prefixed. Callers pass only
/// the two parties in `meta.participants`.
#[must_use]
pub fn frame_private_room_peer_message(frame: &PeerFrame<'_>, meta: &RoomFrameMeta<'_>) -> String {
    frame_room_peer_message_inner(frame, meta, true)
}

fn frame_room_peer_message_inner(
    frame: &PeerFrame<'_>,
    meta: &RoomFrameMeta<'_>,
    private: bool,
) -> String {
    let visibility = if private {
        " visibility=\"private\""
    } else {
        ""
    };
    let ticket = sanitize_header_token(frame.ticket);
    let source = frame.source.as_token();
    let intent = sanitize_header_token(frame.intent);
    let from = SafeLabel::new(frame.from);
    let to = sanitize_room_csv_labels(meta.to, ROOM_FRAME_MAX_PARTICIPANTS);
    let room = SafeLabel::new(meta.room);
    let non_empty: Vec<&str> = meta
        .participants
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .collect();
    let total_participants = non_empty.len();
    let mut participants: Vec<String> = non_empty
        .into_iter()
        .take(ROOM_FRAME_MAX_PARTICIPANTS)
        .map(|p| SafeLabel::new(p).as_str().to_owned())
        .collect();
    if total_participants > ROOM_FRAME_MAX_PARTICIPANTS {
        let extra = total_participants - ROOM_FRAME_MAX_PARTICIPANTS;
        participants.push(format!("+{extra} more"));
    }
    let body = neutralize_peer_body(frame.text);
    if participants.is_empty() {
        format!(
            "{FRAME_OPEN_SENTINEL}START PEER MESSAGE ticket={ticket} source={source} intent={intent} from=\"{from}\" to=\"{to}\" room=\"{room}\"{visibility}{FRAME_CLOSE_SENTINEL}\n\
             {body}\n\
             {FRAME_OPEN_SENTINEL}END PEER MESSAGE ticket={ticket}{FRAME_CLOSE_SENTINEL}"
        )
    } else {
        let joined = participants.join(", ");
        format!(
            "{FRAME_OPEN_SENTINEL}START PEER MESSAGE ticket={ticket} source={source} intent={intent} from=\"{from}\" to=\"{to}\" room=\"{room}\"{visibility} participants=\"{joined}\"{FRAME_CLOSE_SENTINEL}\n\
             {body}\n\
             {FRAME_OPEN_SENTINEL}END PEER MESSAGE ticket={ticket}{FRAME_CLOSE_SENTINEL}"
        )
    }
}

fn clean_opt_label(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    let safe = SafeLabel::new(s);
    (safe.as_str() != "unnamed").then(|| safe.as_str().to_string())
}

/// Formats a participant identity for external peer labels: `@handle (Full Name)` when both
/// are present, `@handle` when only the handle is set, or the full name alone.
#[must_use]
pub fn format_participant_label(handle: &str, full_name: &str) -> Option<String> {
    let clean_handle = handle.trim().trim_start_matches('@').trim();
    let clean_name = full_name.trim();
    match (clean_handle.is_empty(), clean_name.is_empty()) {
        (false, false) => Some(format!("@{clean_handle} ({clean_name})")),
        (false, true) => Some(format!("@{clean_handle}")),
        (true, false) => Some(clean_name.to_string()),
        (true, true) => None,
    }
}

/// Formats a non-spoofable [`SafeLabel`] for the `from="..."` frame attribute and doorbells
/// using ` - ` separators preserved by [`SafeLabel`]. Enforces reserved-prefix guards on
/// external peers (`your `, `you `, or matching `own_display`).
#[must_use]
pub fn sender_label(
    origin: PeerOrigin,
    display: &str,
    device: Option<&str>,
    session_title: Option<&str>,
    own_display: &str,
    same_participant: bool,
) -> SafeLabel {
    let clean_display = clean_opt_label(Some(display));
    let clean_device = clean_opt_label(device);
    let clean_title = clean_opt_label(session_title);
    let clean_own = clean_opt_label(Some(own_display));

    match origin {
        PeerOrigin::ThisComputer => match clean_title {
            Some(title) => SafeLabel::new(&format!("your session {title} - this computer")),
            None => SafeLabel::new("your session - this computer"),
        },
        PeerOrigin::OwnComputer => {
            let dev = clean_device
                .as_deref()
                .or(clean_display.as_deref())
                .unwrap_or("other computer");
            match clean_title {
                Some(title) => SafeLabel::new(&format!("your session {title} - {dev}")),
                None => match clean_display.as_deref() {
                    Some(name) if !name.eq_ignore_ascii_case(dev) => {
                        SafeLabel::new(&format!("{name} - {dev}"))
                    }
                    _ => SafeLabel::new(&format!("your computer {dev}")),
                },
            }
        }
        PeerOrigin::Peer if same_participant => {
            let target = clean_device
                .as_deref()
                .or(clean_display.as_deref())
                .unwrap_or("other computer");
            SafeLabel::new(target)
        }
        PeerOrigin::Peer => {
            let base = match (clean_display.as_deref(), clean_device.as_deref()) {
                (Some(d), Some(dev)) if !d.eq_ignore_ascii_case(dev) => format!("{d} - {dev}"),
                (Some(d), _) => d.to_string(),
                (None, Some(dev)) => dev.to_string(),
                (None, None) => "peer".to_string(),
            };
            let candidate = SafeLabel::new(&base);
            let lower = candidate.as_str().to_lowercase();
            let spoofed_prefix = lower.starts_with("your ")
                || lower == "your"
                || lower.starts_with("you ")
                || lower == "you";
            let spoofed_own = clean_own.as_deref().is_some_and(|own| {
                let own_l = own.to_lowercase();
                lower == own_l || lower.starts_with(&format!("{own_l} - "))
            });
            if spoofed_prefix || spoofed_own {
                SafeLabel::new(&format!("peer {}", candidate.as_str()))
            } else {
                candidate
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doorbell_contains_no_peer_free_text() {
        let ticket = TaskId::from_timestamp_and_random(1_700_000_000_000, [1; 10]);
        let bell = Doorbell {
            kind: DoorbellKind::ReplyReady,
            from: SafeLabel::new("Lium\x1b[31m\x1b]52;c;ZXZpbA==\x07\u{202E}"),
            thread_label: SafeLabel::new("billing-api"),
            ticket,
        };
        assert_eq!(bell.from.as_str(), "Lium");
        let rendered = bell.render();
        assert!(rendered.contains("Lium"));
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains("31m"));
        assert!(!rendered.contains("ZXZpbA"));
        assert!(!rendered.contains('\u{202E}'));
    }

    #[test]
    fn sanitize_is_idempotent_on_baseline_inputs() {
        let raw = "hello\u{202E}\u{E0041}\u{200B}\x07world";
        let (once, stats) = sanitize(raw);
        let (twice, stats2) = sanitize(&once);
        assert_eq!(once, "helloworld");
        assert_eq!(twice, once);
        assert_eq!(stats.unicode_tags_stripped, 1);
        assert_eq!(stats.bidi_stripped, 1);
        assert_eq!(stats2, RemovalStats::default());
    }

    #[test]
    fn session_closed_doorbell_renders_safely_without_inbox_or_reply_prompt() {
        let ticket = TaskId::from_timestamp_and_random(1_700_000_000_000, [2; 10]);
        let bell = Doorbell {
            kind: DoorbellKind::SessionClosed,
            from: SafeLabel::new("Alice\x1b[31m\u{202E}"),
            thread_label: SafeLabel::new("billing-api\x07"),
            ticket,
        };
        let rendered = bell.render();
        assert!(rendered.starts_with("[agent-chat] "));
        assert!(rendered.contains("Alice closed the shared session billing-api"));
        assert!(!rendered.contains("Call the `inbox` tool"));
        assert!(!rendered.contains('\x1b'));
    }
}
