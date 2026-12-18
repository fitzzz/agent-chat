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
  - Advertised alongside `CAP_ROOM_V1` in `Control::SessionConnect.caps` (guest -> host), additive `Control::ShareAccept.caps` (owner -> grantee), additive `Control::RoomState.caps` (host -> guest), and capability-gated `Control::PeerCaps` (owner -> upgraded 1:1 / 2-party peer advertising `ttl_7d_v1`).
- **Additive fields on `Control::RoomState` and `Control::ShareAccept`:**
  - `Control::RoomState`: `#[serde(default, skip_serializing_if = "is_zero_u64")] pub latest_history_seq: u64`, `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub caps: Vec<String>`
  - `Control::ShareAccept`: `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub caps: Vec<String>`
- **New wire struct `RoomHistoryEntry`:**
  - `seq: u64`, `envelope_id: EnvelopeId`, `sent_at: Timestamp`, `thread: ThreadId`, `author: RoomAuthor`, `to: Vec<ParticipantId>`, `to_sessions: Vec<SharedSessionId>` (additive), `reply_expected: bool`, `text: String`.
- **New capability-gated `Control` variants (NEVER emitted without peer negotiation):**
  - `Control::RoomHistoryRequest { grant, session, after_seq, limit, epoch }` (requires `"room_history_v1"`)
  - `Control::RoomHistoryReplay { grant, session, from_seq, to_seq, truncated, entries, epoch }` (requires `"room_history_v1"`)
  - `Control::PeerCaps { grant, caps }` (requires `"ttl_7d_v1"`)

## 2. Cryptographic & Policy Limits (`crates/crypto`, `crates/policy`, `apps/server`)

- `agentchat_crypto::KEM_ROTATION_S` raised from `7 * 86_400` to `14 * 86_400` (`1_209_600` s) with `KEM_ROTATION_LEAD_S = 7 * 86_400` (`604_800` s) so online devices still rotate every 7 days while guaranteeing >= 7 full days of valid certificate headroom when going offline; `KEM_RETENTION_S` raised to `22 * 86_400` (`1_900_800` s), giving `KEM_RETENTION_AFTER_EXPIRY_S = 8 * 86_400` (`691_200` s) so `max_ttl_s (604_800) + max_clock_skew_s (300) = 605_100 <= 691_200` (pinned by compile-time assertion).
- `agentchat_policy::LEGACY_MAX_TTL_S = 259_200` (72 h rolling-compat clamp).
- `agentchat_policy::Limits::default()`:
  - `max_ttl_s`: `259_200` -> `604_800` (7 days).
  - `room_history_max_entries`: `50` (validated `1..=200`).
  - `catchup_coalesce_ms`: `1_500` (validated `0..=10_000`).
- `apps/server`: `MAILBOX_TTL_S = 604_800` (advertised in `/.well-known/agent-chat`), retaining confirmed relay storage caps (`MAILBOX_MAX_BYTES_PER_RECIPIENT = 64 MiB`, `MAILBOX_MAX_ROWS_PER_RECIPIENT = 1_000`, `MAILBOX_MAX_BYTES_PER_GRANT = 16 MiB`).
- **Policy validation & DLP:**
  - `validate_control_envelope` and `evaluate_inbound` validate `grant == header.grant` on `RoomHistoryRequest`, `RoomHistoryReplay`, and `PeerCaps`, plus tight `valid_room_history_replay` bounds (`entries.is_empty()` requires `from_seq == to_seq`; non-empty requires exact first/last `seq` match, strictly monotonic `seq`, `entries.len() <= limits.room_history_max_entries`, and `to`/`to_sessions` bounded by `room_max_members`).
  - `evaluate_outbound` enforces the same bounds and runs full DLP scanning across every `RoomHistoryEntry.{text, author.display_name, author.handle, author.session_title}`, replacing individual High/Critical/unredactable entries with static Ring-0 placeholder `ROOM_HISTORY_WITHHELD_TEXT` so one secret-bearing message never blocks clean replay entries.
  - `build_room_catchup_delivery` and `build_room_catchup_doorbell` mint Ring-0 `Cleared<InboundDelivery>` (`Route::AutoLiveReadOnly`) and zero-free-text `DoorbellKind::LiveQuestion` solely from an authenticated `Opened` `Control::RoomHistoryReplay`.

## 3. Rolling Compatibility & Engine Behavior (`crates/engine`)

- **Rolling TTL clamp & rollback self-healing:** Daemon refreshes `server_mailbox_ttl_s` from `Directory::server_info()` (guarded by `server_info_generation` across server changes/reconnects, defaulting to `LEGACY_MAX_TTL_S` until discovered) and persists bounded peer caps per `GrantId` scoped to `(owner_participant, server_url)` in encrypted `SecretStore` key `agentchat/peer-grant-caps`. `reannounce_room_caps` (guest/grantee routes only, tracking `announced_wire_caps`) and `reannounce_host_room_caps` (host startup/reconnect legacy-readable `RoomState` probe) upgrade pre-existing `v0.128..v0.132` rooms and 1:1 shares regardless of whether guest or host upgrades first. Outbound non-loopback envelopes use `limits.max_ttl_s.min(server_mailbox_ttl_s)` ONLY when the destination peer advertised `"ttl_7d_v1"` AND `server_mailbox_ttl_s >= 604_800`; otherwise they clamp to `LEGACY_MAX_TTL_S` (72 h). Host rollback clears stale guest caps on empty `RoomState.caps`, and guest rollback clears caps via `detect_and_downgrade_rolled_back_guest` and `DeliveredLive`-only unreceipted 7-day silence detection (never triggering on `Queued` offline peers); re-upgraded guests self-heal on receiving a 72 h envelope from a 7-day-capable peer.
- **Host encrypted ring buffer:** Persisted atomically (entries + per-member `EnvelopeId`s + `(owner_participant, server_url)` scope) in encrypted `SecretStore` key `agentchat/room-history` (zero SQLite schema bump, degraded-read recovery guard preventing overwrite/empty-replay data loss, N-1 rollback-safe). Records delivered room posts and host/bridged/legacy-broadcast replies with original `sent_at` and monotonic `latest_history_seq`, retains the newest `room_history_max_entries` entries, enforces per-grant rate limits + fail-closed `audit_append` + active non-revoked membership + epoch binding + `"room_history_v1"` before replying, narrows outbox `is_control` strictly to teardown/ack controls so revoked/removed members never receive queued replays, and runs per-entry DLP withholding before dynamic oldest-first slicing under `max_body_bytes`.
- **Guest catch-up & dedup:** `GuestRoom` persists additive `last_seen_history_seq`, bounded `seen_envelope_ids` (cap 256), and bounded `replayed_envelope_ids` (cap 256) for replay-before-mailbox suppression of non-directed messages (including `AskMeFirst` duplicate holds) while keeping directed asks answerable. Requires an active `in_flight_history_requests` entry, epoch match, per-grant rate limit, fail-closed `audit_append`, and full PolicyGuard-equivalent checks (`paused`, `local_grant.muted`, `guest_room.muted_members`, `RepoPolicy`, `grant.mode.min(session.mode)`, and G12 `tripwire::scan` — informational on unclamped live harness sessions under `WorkspaceActions` per Fitz decision `1a`, keeping `human_only` when explicitly clamped to `ReadOnly`). Deduplicates against `seen_envelope_ids`, local `inbox`, and 7-day SQLite `Store::is_envelope_seen` (`seen_envelopes`), persists the digest strictly BEFORE advancing cursor/`seen_envelope_ids` (with rollback and crash-replay idempotence), mints Ring-0 `Cleared<InboundDelivery>` into `live_deliveries` using `turn_base_capability` (`WorkspaceActions` by default, `ReadOnly` when explicitly clamped), holds pre-hook-proof live-eligible digests behind `InboxEntry.awaiting_hook_proof` until `GuardStatus::Enforced`, and uses roster-verified speaker disambiguation + per-line addressee labels.
- **Coalesced wake ping & closed-thread durability:** Per-endpoint async ring lock (`endpoint_ring_locks`) + `catchup_coalesce_ms` window (stamped ONLY on `Delivered` / real `Queued`, bypassed on `ApprovedRequest`/`ActionApproved`/active `TaintedTurnLease`, excluding `is_note`/`awaiting_hook_proof`, never starving `LiveQuestion` behind `ReplyReady`, coalescing `emit_room_daemon_notice`, never setting `last_ring_floor` on `reply_optional` items while ensuring at most one directed ask per `WakePath::NextTurn` burst retains `last_ring_floor` for a single Stop nudge), decorating Ring-0 `SafeLabel` titles with `(N unread)` / `(N missed)`, starting unanswered-turn shadow timers strictly from local delivery/wake time (`now`) and closing expired unanswered turns cleanly (`TaskState::Failed` + `ReasonCode::Unavailable`, zero `HoldReason::NoAnswer` approval popup), and keeping unread messages and catch-up digests durably persisted for closed/offline local threads (`WakePath::NextTurn` / `Unavailable`) until reopened.
