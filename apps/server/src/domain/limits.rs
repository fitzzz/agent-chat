//! Server-side numeric limits.
//!
//! The protocol limits mirror `agentchat_policy::Limits` (derived in `docs/rules/limits.md`); the
//! server may not depend on `policy` (Law L7 / Rule A8), so the values are restated here and
//! cross-checked by the server tests. Server-only limits are derived in
//! `docs/architecture/server.md`.

/// `max_envelope_bytes`: `max_body_bytes` + base64url overhead + signed header + headroom.
pub const MAX_ENVELOPE_BYTES: usize = 262_144;

/// `max_ttl_s`: 7-day encrypted offline mailbox window (`ROOM-HISTORY-001`; rolling compatibility
/// with `v0.121..v0.132` peers/servers clamps outbound envelopes to 72 h when unadvertised).
pub const MAILBOX_TTL_S: u32 = 604_800;

/// `max_clock_skew_s`: laptops waking from sleep before NTP sync.
pub const MAX_CLOCK_SKEW_S: u64 = 300;

/// `inbox_wait_max_s`: long-poll ceiling, below the shortest MCP tool timeout.
pub const LONG_POLL_MAX_S: u64 = 25;

/// RFC 8628 device code lifetime (10 minutes, the RFC's example and GitHub's default).
pub const DEVICE_LOGIN_TTL_S: u64 = 600;

/// RFC 8628 minimum polling interval (5 s, the RFC's default).
pub const DEVICE_LOGIN_INTERVAL_S: u32 = 5;

/// Per-device relay sends per window: 20x the per-grant policy cap (`grant_requests_per_window`
/// = 30) so a device with many grants is never throttled before its local Policy Guard is.
pub const RELAY_SENDS_PER_WINDOW: u32 = 600;

/// `rate_window_s`: 10-minute sliding rate window (`D-5`).
pub const RATE_WINDOW_S: u64 = 600;

/// Mailbox page size: 100 x 256 KiB worst case = 25 MiB, bounded per response.
pub const MAILBOX_PAGE_LIMIT: i64 = 100;

/// Directory search result cap (a single team per instance in v1).
pub const DIRECTORY_LIMIT: i64 = 50;

/// Maximum SSE stream lifetime before the client reconnects with its resume cursor.
pub const SSE_MAX_STREAM_S: u64 = 300;

/// Public descriptor fetches per client IP per minute (anti-enumeration for `/s/{share}`).
pub const DESCRIPTOR_FETCHES_PER_MINUTE: u32 = 30;

/// Device-login token polls per client IP per minute (12 devices polling every 5 s).
pub const DEVICE_LOGIN_POLLS_PER_MINUTE: u32 = 144;

/// Device-login starts per client IP per minute (a whole office enrolling at once, not a flood).
pub const DEVICE_LOGIN_STARTS_PER_MINUTE: u32 = 20;

/// Upper bound on free-form labels (device names, session titles).
pub const MAX_LABEL_CHARS: usize = 120;

/// Upper bound on short labels stored in 64-character columns (`runs_in`, `harness`).
pub const MAX_SHORT_LABEL_CHARS: usize = 64;

/// Upper bound on the sealed share descriptor (base64url of nonce + ciphertext + tag).
pub const MAX_SEALED_DESCRIPTOR_BYTES: usize = 8_192;

/// Upper bound on direct (LAN) candidates a device may advertise.
pub const MAX_DIRECT_CANDIDATES: usize = 16;

/// Per-recipient active mailbox byte quota (64 MiB).
pub const MAILBOX_MAX_BYTES_PER_RECIPIENT: i64 = 64 * 1024 * 1024;

/// Per-recipient active mailbox row quota.
pub const MAILBOX_MAX_ROWS_PER_RECIPIENT: i64 = 1_000;

/// Per-grant active mailbox byte quota (16 MiB).
pub const MAILBOX_MAX_BYTES_PER_GRANT: i64 = 16 * 1024 * 1024;

/// Failed dashboard login attempts per minute per canonical account identity.
pub const LOGIN_ATTEMPTS_PER_MINUTE_PER_ACCOUNT: u32 = 5;

/// Failed dashboard login attempts per minute per source IP (independent of account).
pub const LOGIN_ATTEMPTS_PER_MINUTE_PER_IP: u32 = 20;

/// Self-service account registration attempts per minute per source IP.
pub const REGISTER_ATTEMPTS_PER_MINUTE_PER_IP: u32 = 10;

/// Minimum password length (characters) for self-service account registration and updates.
pub const MIN_PASSWORD_LEN: usize = 12;

/// Maximum password length (UTF-8 bytes) accepted by bcrypt (`laravel::hash::MAX_PASSWORD_BYTES`).
pub const MAX_PASSWORD_BYTES: usize = 72;

/// Friend request submissions per minute per authenticated user (prevents handle enumeration).
pub const FRIEND_REQUESTS_PER_MINUTE_PER_USER: u32 = 20;

/// Friend request submissions per minute per source IP.
pub const FRIEND_REQUESTS_PER_MINUTE_PER_IP: u32 = 30;

/// Device-code verification (`/link`) attempts per minute per authenticated user.
pub const LINK_ATTEMPTS_PER_MINUTE_PER_USER: u32 = 10;

/// Device-code verification (`/link`) attempts per minute per source IP.
pub const LINK_ATTEMPTS_PER_MINUTE_PER_IP: u32 = 20;

/// WebSocket upgrade attempts on `/relay/v1/ws` per client IP per minute.
pub const WS_UPGRADES_PER_MINUTE_PER_IP: u32 = 60;

/// Maximum concurrent unauthenticated (pre-auth handshake) WebSocket sessions per server instance.
pub const WS_MAX_PREAUTH_SESSIONS: usize = 128;

// ---------------------------------------------------------------------------------------------
// Blind encrypted attachment blob store (`ICR ATTACH-001`)
// ---------------------------------------------------------------------------------------------

/// Maximum sealed size of a single encrypted blob part (`25 MiB` exact, matching
/// `agentchat_crypto::BLOB_PART_SEALED_MAX_BYTES`, Fitz `T-163`).
pub const BLOB_PART_MAX_BYTES: usize = 26_214_400;

/// Maximum total sealed size of a single attachment blob (`80 MiB` = 64 MiB + Padmé + tags).
pub const BLOB_MAX_SEALED_BYTES: u64 = 80 * 1024 * 1024;

/// Maximum number of parts accepted for one blob (bounds metadata rows while supporting small
/// test chunk sizes as well as 1 MiB / 25 MiB chunks).
pub const BLOB_MAX_PARTS: u32 = 1_024;

/// Maximum encrypted blob retention (`7 days`, matching `MAILBOX_TTL_S`, Fitz `#889` / `T-164`).
pub const BLOB_TTL_S: u32 = 604_800;

/// Maximum lifetime of an uncompleted multipart blob upload before hourly prune sweeps it (`24 h`).
pub const BLOB_INCOMPLETE_TTL_S: u64 = 86_400;

/// Per-device active encrypted blob byte quota (`2 GiB`).
pub const BLOB_QUOTA_BYTES_PER_DEVICE: i64 = 2 * 1024 * 1024 * 1024;

/// Per-grant active encrypted blob byte quota (`1 GiB`).
pub const BLOB_QUOTA_BYTES_PER_GRANT: i64 = 1024 * 1024 * 1024;

/// Per-device blob creation requests per `RATE_WINDOW_S` (10-minute sliding window).
pub const BLOB_CREATES_PER_WINDOW: u32 = 600;

/// Per-device blob part PUTs per `RATE_WINDOW_S` (10-minute sliding window).
pub const BLOB_PART_PUTS_PER_WINDOW: u32 = 2_400;

const _: () = assert!(BLOB_PART_MAX_BYTES == agentchat_crypto::BLOB_PART_SEALED_MAX_BYTES as usize);
const _: () = assert!(BLOB_TTL_S == MAILBOX_TTL_S);
