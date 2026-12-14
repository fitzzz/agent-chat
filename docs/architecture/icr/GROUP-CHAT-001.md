---
read_when: Reviewing the GROUP-CHAT-001 group chat and multi-agent threads ICR
paths: []
checks:
  - "cargo xtask contracts --check"
  - "tools/check-compat.mjs"
---
# ICR: GROUP-CHAT-001 — Group Chat & Multi-Agent Threads

- **Status:** Applied (strictly additive, zero breaking changes, rolling-compatible across `v0.121..v0.126+`)
- **Versions:** `IPC_VERSION = 1` (unchanged), `PROTOCOL_VERSION = 1` (unchanged), `SERVER_API_VERSION = 1` (unchanged), `MIN_REQUIRED_SHIM_EPOCH = 0` (unchanged), `MIN_RECOMMENDED_SHIM_EPOCH = 1` (unchanged), `SHIM_EPOCH = 3` (bumped for `CAP_ROOM_V1` + updated `INSTRUCTIONS_*`).
- **Zero forced restarts & zero SQLite schema bump:** all room/relay state persists in encrypted `SecretStore` blobs (`agentchat/rooms`, `agentchat/room-relays`); `apps/server/src/domain/relation.rs` is untouched; zero new MCP tools or `IpcMethod` variants; zero new `DoorbellKind`/`InboxItemKind`/`WaitResult`/`WakePath` enum variants; zero trust-store widening on guests (Law L8).

## Rationale

Teammates working together on a single initiative (for example Fitz, Kris, and Lum planning business automation across heterogeneous harnesses) previously hit a 2-party ceiling on shared sessions, and agents had no shared roster naming every connected owner.

`GROUP-CHAT-001` makes a **group chat** an ordinary untargeted shared session that 2 or more guests joined through the same share link (`group = true`). The host's daemon (`agentchatd`, never the host's LLM agent) acts as a deterministic E2EE fan-out hub over existing pairwise HPKE + Ed25519 tunnels (`hops = 0`), bridges directed cross-member tickets via a two-`TaskId` bridge, maintains a daemon-attested owner roster (`@handle (Display Name)`), and bounds multi-agent chatter via reply-optional `Cooling` turns and a hub auto-streak breaker. Legacy `v0.121..v0.125` guest daemons and shims stay compatible and are tracked for retirement under Loop `L-012` in [human-in-the-loop.md](../../operations/human-in-the-loop.md).

## Additive Contract Diff

### `crates/protocol` (`PROTOCOL_VERSION = 1`)

- `EnvelopeHeader` and `SealedEnvelope` are **untouched**.
- Added `RoomAuthor`, `RoomTag`, and `RoomMember`.
- Additive `#[serde(default)]` fields on existing wire structs/variants:
  - `Request.room: Option<RoomTag>`
  - `Reply.author: Option<RoomAuthor>`
  - `Control::SessionConnect.caps: Vec<String>`
  - `Control::RoomState { grant, session, rev, title, members }` (emitted ONLY to peers advertising `"room_v1"` in `SessionConnect.caps`)
  - `ShareDescriptor.group: bool` and `ShareDescriptor.owner_handle: Option<String>`

### `crates/policy` (Ring 0)

- Added `Limits.room_max_members: u16` (default `8`, validated `2..=32`) and `Limits.room_auto_streak_max: u16` (default `12`, validated `>= 1`), synchronized with [limits.md](../../rules/limits.md).
- Extended `validate_control_envelope` for `Control::RoomState` (`grant == header.grant` and `members.len() <= room_max_members`) and `evaluate_request` so `req.room.is_some()` holds non-`Ask` intents (`RequestAction`/`Handoff` -> `HoldReason::IntentRequiresOwner`, never `AutoLiveAct`).
- Added `RoomFrameMeta` + `frame_room_peer_message(&PeerFrame, &RoomFrameMeta)` (keeping 1:1 `frame_peer_message` byte-identical), sanitizing every participant independently via `SafeLabel` (max 8 entries) and rendering `to="..." room="..." participants="..."`.
- Added static Ring-0 guidance constants (`PREAMBLE_GROUP_DIRECTED`, `PREAMBLE_GROUP_OPTIONAL`, `GROUP_POSTED_GUIDANCE`, `GROUP_HOST_OFFLINE_GUIDANCE`, `GROUP_AUTO_PAUSED_NOTICE`) hashed into `guidance_rev()`, and updated tool description copy.

### `crates/ipc-contract` (`IPC_VERSION = 1`, zero `deny_unknown_fields`)

- Added `pub const CAP_ROOM_V1: &str = "room_v1"`, `GroupMemberSummary`, and `GroupChatSummary`.
- Additive `#[serde(default)]` fields:
  - `InboxItem.{room, to, participants, reply_expected}`
  - `ConnectResult.{group_title, members}`
  - `ShareSessionResult.{group_title, members, group_capable}`
  - `FindPeerResult.group_chats`
  - `AskResult.{posted_to, room_title}`

### `crates/server-contract` (`SERVER_API_VERSION = 1`, zero `deny_unknown_fields`, Law L7 blind)

- `CreateShareRequest`: added `#[serde(default)] pub group: bool`.
- `web::SessionPeerDto`: added `#[serde(default, skip_serializing_if = "Option::is_none")] pub role: Option<String>` (`"host"` or `"member"` on group chats; `None` on 1:1 sessions).
- `web::SessionWebMetaDto`: added `#[serde(default)] pub group: bool` and `#[serde(default)] pub member_count: u32`.

### `crates/brand`

- Bumped `SHIM_EPOCH = 3` (adding `CAP_ROOM_V1` and group instructions). `MIN_RECOMMENDED_SHIM_EPOCH = 1` and `MIN_REQUIRED_SHIM_EPOCH = 0` stay untouched (`restart_level = none`).

### `apps/server` & Web Portal

- Portable migration `2026_12_14_000015_add_group_chat` adds `shared_sessions.group_chat BOOLEAN NOT NULL DEFAULT FALSE` (zero new tables, zero plaintext columns, verified by `tests/server_blindness.rs`).
- Multi-redemption shares (`max_redemptions > 1`) scope active-grant idempotency by `(share_id, grantee_user_id, grantee_device_id)` so a user connecting 2 computers gets distinct grants while preserving single-use device binding.
- Batched 3rd query in `shares::session_peers` and `shares::inactive_session_peers` (constant query count, zero N+1) returns sibling co-members ONLY when `s.group_chat = TRUE`; `shares::related_user_ids` includes active `group_chat = TRUE` co-members only; `Changed { what: "sessions" }` fans out to all active co-members on join, connect, leave, revoke, remove, and host stop.
- Added host-only `POST /sessions/{id}/members/{participant}/remove` tightening endpoint (Law L8).
- Updated `landing.js` to render `"<Owner> invited you to a group chat: <Title>"` + `"Others who open this link join the same chat."` client-side when decrypted `descriptor.group === true` (server stays blind).
- Updated `SharedSessionsMap.tsx` + `app.css` with a 4-column fan-out group block (`GROUP · N PEOPLE` Geist Mono caps pill, hairline fan-out bracket, up to 4 visible + `+N more`, `HOST` badge, `People in this chat (N)` drawer with `Remove` / `Leave chat` / `End chat for everyone`, and Inactive table listing up to 3 peer names + `+N`), keeping 1:1 sessions 100% visually unchanged.
