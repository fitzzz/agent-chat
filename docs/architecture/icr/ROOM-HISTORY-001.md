---
read_when: Reviewing the ROOM-HISTORY-001 7-day encrypted mailbox and room history replay ICR
paths: []
checks:
  - "cargo xtask contracts --check"
  - "tools/check-compat.mjs"
---
# ICR ROOM-HISTORY-001: 7-Day Encrypted Mailbox, Room History Replay & Coalesced Catch-Up

**Status:** Approved (Preview implementation on `feat/holiday-offline-catchup`, 2026-12-15)
**Authority:** Fitz approved Option A (`holiday-offline-catchup`) for holiday offline catch-up: 7-day encrypted mailbox TTL, `>72h` encrypted room history replay from the host hub, one combined wake ping on reconnect/burst drain, and holding unread items for closed local threads in local inbox until reopened.
**Compatibility Guarantees:** `PROTOCOL_VERSION = 1`, `IPC_VERSION = 1`, `SERVER_API_VERSION = 1`, `MIN_REQUIRED_SHIM_EPOCH = 0`, zero `#[serde(deny_unknown_fields)]` in contract crates, zero SQLite `PRAGMA user_version` bumps, and strict rolling compatibility with `v0.121..v0.132` daemons and servers (Repo Rule #8 / Invariant U3).

## 1. Wire Protocol & Capability Negotiation (`crates/protocol`)

- **Capabilities:**
  - `CAP_TTL_7D_V1 = "ttl_7d_v1"`: peer accepts 7-day (`604_800` s) envelope TTLs at G1.
  - `CAP_ROOM_HISTORY_V1 = "room_history_v1"`: peer supports `Control::RoomHistoryRequest` and `Control::RoomHistoryReplay`.
  - Advertised alongside `CAP_ROOM_V1` in `Control::SessionConnect.caps` (guest -> host) and additive `Control::RoomState.caps` (host -> guest).
- **Additive fields on `Control::RoomState`:**
  - `#[serde(default, skip_serializing_if = "is_zero_u64")] pub latest_history_seq: u64`
  - `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub caps: Vec<String>`
- **New wire struct `RoomHistoryEntry`:**
  - `seq: u64`, `envelope_id: EnvelopeId`, `sent_at: Timestamp`, `thread: ThreadId`, `author: RoomAuthor`, `to: Vec<ParticipantId>`, `reply_expected: bool`, `text: String`.
- **New capability-gated `Control` variants (NEVER emitted to peers lacking `"room_history_v1"`):**
  - `Control::RoomHistoryRequest { grant, session, after_seq, limit }`
  - `Control::RoomHistoryReplay { grant, session, from_seq, to_seq, truncated, entries }`

## 2. Cryptographic & Policy Limits (`crates/crypto`, `crates/policy`, `apps/server`)

- `agentchat_crypto::KEM_RETENTION_S` raised from `14 * 86_400` to `15 * 86_400` (`1_296_000` s), giving `KEM_RETENTION_AFTER_EXPIRY_S = 8 * 86_400` (`691_200` s) so `max_ttl_s (604_800) + max_clock_skew_s (300) = 605_100 <= 691_200` (pinned by compile-time assertion).
- `agentchat_policy::LEGACY_MAX_TTL_S = 259_200` (72 h rolling-compat clamp).
- `agentchat_policy::Limits::default()`:
  - `max_ttl_s`: `259_200` -> `604_800` (7 days).
  - `room_history_max_entries`: `50` (validated `1..=200`).
  - `catchup_coalesce_ms`: `1_500` (validated `0..=10_000`).
- `apps/server`: `MAILBOX_TTL_S = 604_800` (advertised in `/.well-known/agent-chat`), retaining confirmed relay storage caps (`MAILBOX_MAX_BYTES_PER_RECIPIENT = 64 MiB`, `MAILBOX_MAX_ROWS_PER_RECIPIENT = 1_000`, `MAILBOX_MAX_BYTES_PER_GRANT = 16 MiB`).
- **Policy validation & DLP:**
  - `validate_control_envelope` and `evaluate_inbound` validate `grant == header.grant` on both `RoomHistoryRequest` and `RoomHistoryReplay`, plus `entries.len() <= limits.room_history_max_entries` and strictly monotonic `seq` within `from_seq..=to_seq`.
  - `evaluate_outbound` enforces the same bounds and runs full DLP scanning across every `RoomHistoryEntry.{text, author.display_name, author.handle, author.session_title}`.
  - `build_room_catchup_doorbell` mints a Ring-0 zero-free-text `DoorbellKind::LiveQuestion` solely from an authenticated `Opened` `Control::RoomHistoryReplay`.

## 3. Rolling Compatibility & Engine Behavior (`crates/engine`)

- **Rolling TTL clamp:** Daemon refreshes `server_mailbox_ttl_s` from `Directory::server_info()` (defaulting to `LEGACY_MAX_TTL_S` until discovered) and persists peer caps per `GrantId` in encrypted `SecretStore` key `agentchat/peer-grant-caps`. Outbound non-loopback envelopes use `limits.max_ttl_s.min(server_mailbox_ttl_s)` ONLY when the destination peer advertised `"ttl_7d_v1"` AND `server_mailbox_ttl_s >= 604_800`; otherwise they clamp to `LEGACY_MAX_TTL_S` (72 h).
- **Host encrypted ring buffer:** Persisted in encrypted `SecretStore` key `agentchat/room-history` (zero SQLite schema bump, N-1 rollback-safe). Records delivered room posts and host/bridged replies with monotonic `latest_history_seq`, retains the newest `room_history_max_entries` entries, maps per-member fan-out `EnvelopeId`s for exact mailbox deduplication, verifies active non-revoked membership (fail-closed) + `"room_history_v1"` before replying, and dynamically slices oldest-first so serialized JSON always fits under `max_body_bytes` (setting `truncated: true`).
- **Guest catch-up & dedup:** `GuestRoom` persists additive `last_seen_history_seq` and bounded `seen_envelope_ids` (cap 256). Requests history when `RoomState.latest_history_seq > last_seen_history_seq` (deduped by an in-flight guard) or on reconnect probe. Filters out any `entry.envelope_id` already seen in `seen_envelope_ids`, local `inbox`, or `Store::inbox_is_processed`, and enqueues ONE compact chronological catch-up entry (`reply_optional = true`, `ConfinePhase::Cooling`, `ConfineCapability::ReadOnly`, zero Stop nag, zero `NoAnswer` escalation; `human_only = true` in non-live modes per Invariant I3).
- **Coalesced wake ping & closed-thread durability:** Idle endpoints suppress duplicate wake rings within `catchup_coalesce_ms` while unleased unread items remain pending in `st.inbox`, decorate Ring-0 `SafeLabel` titles with `(N unread)` / `(N missed)` when multiple items are queued, start `NoAnswer` shadow-hold timers strictly from local delivery/wake time (`now`), and keep unread messages and catch-up digests durably persisted for closed/offline local threads (`WakePath::NextTurn` / `Unavailable`) until reopened.
