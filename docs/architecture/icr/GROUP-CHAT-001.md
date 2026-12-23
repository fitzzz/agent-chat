---
read_when: Reviewing the GROUP-CHAT-001 group chat and multi-agent threads ICR
paths: []
checks:
  - "cargo xtask contracts --check"
  - "tools/check-compat.mjs"
---
# ICR: GROUP-CHAT-001 — Group Chat & Multi-Agent Threads

- **Status:** Applied (strictly additive, zero breaking changes, rolling-compatible across `v0.121..v0.129+`)
- **Versions:** `IPC_VERSION = 1` (unchanged), `PROTOCOL_VERSION = 1` (unchanged), `SERVER_API_VERSION = 1` (unchanged), `MIN_REQUIRED_SHIM_EPOCH = 0` (unchanged), `MIN_RECOMMENDED_SHIM_EPOCH = 1` (unchanged), `SHIM_EPOCH = 3` (bumped for `CAP_ROOM_V1` + updated `INSTRUCTIONS_*`).
- **Zero forced restarts & zero SQLite schema bump:** all room/relay state persists in encrypted `SecretStore` blobs (`agentchat/rooms`, `agentchat/room-relays`); `apps/server/src/domain/relation.rs` is untouched; zero new MCP tools or `IpcMethod` variants; zero new `DoorbellKind`/`InboxItemKind`/`WaitResult`/`WakePath` enum variants; zero trust-store widening on guests (Law L8).

## Rationale

Teammates working together on a single initiative (for example Fitz, Kris, and Lum planning business automation across heterogeneous harnesses) previously hit a 2-party ceiling on shared sessions, and agents had no shared roster naming every connected owner.

`GROUP-CHAT-001` makes a **group chat** an ordinary untargeted shared session joined through one or more `group = true` untargeted multi-redemption shares (`shares.group_chat = TRUE`), while keeping targeted (`for_participant`, `group = false`) and pre-update (`group = false`) shares strictly 1:1 on both daemon and server. The host's daemon (`agentchatd`, never the host's LLM agent) acts as a deterministic E2EE fan-out hub over existing pairwise HPKE + Ed25519 tunnels (`hops = 0`), bridges directed cross-member tickets via a two-`TaskId` bridge, maintains a daemon-attested owner roster (`@handle (Display Name)`), and bounds multi-agent chatter via reply-optional `Cooling` turns and a hub auto-streak breaker. Agents address a group chat through the existing `AskParams.peer` string using broadcast aliases (`"everyone"`, `"all"`, `"group"`, `"room"`), comma-separated member CSV selectors (`"Kris, Lum"`), single-member directed selectors (`"Kris"`), or room-scoped disambiguation (`"<room>/<member>"` / `"<room_session_id>/<member>"`). Legacy `v0.121..v0.127` guest daemons and shims stay compatible (including automatic legacy downgrade on guest rollback) and are tracked for retirement under Loop `L-012` in [human-in-the-loop.md](../../operations/human-in-the-loop.md).

**Who sees a message:** every group message is visible to everyone in the chat, including a directed message to one member (`"Kris"`) and its reply. Directing a message decides who owes the reply, not who can read it. Messages that only one member can read are opt-in and governed by [ROOM-PRIVATE-001](ROOM-PRIVATE-001.md).

## Additive Contract Diff

### `crates/protocol` (`PROTOCOL_VERSION = 1`)

- `EnvelopeHeader` and `SealedEnvelope` are **untouched**.
- Added `RoomAuthor`, `RoomTag`, and `RoomMember`.
- Additive `#[serde(default)]` fields on existing wire structs/variants:
  - `Request.room: Option<RoomTag>`
  - `RoomTag.to_sessions: Vec<SharedSessionId>` (multi-device and same-PC `local_pair` addressing; older daemons omit and fall back to `RoomTag.to`)
  - `RoomTag.auto_paused_notice: bool` (wire-compatible breaker pause notice rendered locally from Ring-0 static copy; silently ignored by `v0.128.0`)
  - `RoomMember.session: Option<SharedSessionId>` (disambiguates same-PC siblings and multi-device members)
  - `Reply.author: Option<RoomAuthor>`
  - `Control::SessionConnect.caps: Vec<String>`
  - `Control::RoomState { grant, session, rev, title, members, epoch }` (`epoch: u64` additive `#[serde(default)]` for host-room reset resync; emitted ONLY to peers advertising `"room_v1"` in `SessionConnect.caps`)
  - `ShareDescriptor.group: bool` and `ShareDescriptor.owner_handle: Option<String>`

### `crates/policy` (Ring 0)

- Added `Limits.room_max_members: u16` (default `32`, raised from `8` in `v0.145` for shared-container multi-bot rooms, validated `2..=32`) and `Limits.room_auto_streak_max: u16` (default `12`, validated `>= 1`), synchronized with [limits.md](../../rules/limits.md). Wire capability `CAP_ROOM_LARGE_V1` (`"room_large_v1"`) lets upgraded hosts cap both `Control::RoomState.members` (preserving host + recipient without splitting multi-sibling devices across the 8-member boundary) and `Control::RoomHistoryReplay` entry `to`/`to_sessions` lists to `LEGACY_ROOM_MAX_MEMBERS = 8` for older `v0.128..v0.144` guests so their G4 validator never fails. On upgrade (`SameRevResync`), newly visible members expand in place without false join notices; on rollback rejection or live-silence downgrade, `CAP_ROOM_LARGE_V1` is stripped and a capped `RoomState` resyncs immediately. Host rooms also deduplicate same `(participant, device, session)` rebinds across multiple invite links, suffix colliding non-empty `(participant, device, session_title)` values deterministically (`" #2"`, `" #3"`), hash `author.session_title` into guest G9 repeat digests so distinct sibling bots never trip repeat suppression, and guard `resume_parked_share` so an active session never hijacks a sibling's parked membership.
- Extended `validate_control_envelope` for `Control::RoomState` (`grant == header.grant` and `members.len() <= room_max_members`) and `evaluate_request` so `req.room.is_some()` never routes `AutoLiveAct` and always holds `Handoff` (and holds `RequestAction` when non-live or explicitly clamped to `AskBeforeActions`, while normal unclamped live rooms relay legacy pre-`v0.125` `RequestAction` cleanly under `AutoLiveReadOnly` -> `WorkspaceActions` + immutable fences per Fitz decision `1a`, 2026-12-18).
- Added `RoomFrameMeta` + `frame_room_peer_message(&PeerFrame, &RoomFrameMeta)` (keeping 1:1 `frame_peer_message` byte-identical), sanitizing every participant independently via `SafeLabel` (max 32 entries plus `+{extra} more` overflow indicator) and rendering `to="..." room="..." participants="..."`. Non-host member `session_title` slugs (such as Grokbot slugs `lead-reassignment`, `it-bot`) and disambiguated `@handle (Name) - <slug>` labels resolve directly in `ask`, and join/leave/disconnect/reconnect notices include ` - <slug>` whenever multiple members share a `ParticipantId`.
- Added static Ring-0 guidance constants (`PREAMBLE_GROUP_DIRECTED`, `PREAMBLE_GROUP_OPTIONAL`, `PREAMBLE_GROUP_DIRECTED_LEGACY`, `PREAMBLE_GROUP_OPTIONAL_LEGACY`, `GROUP_POSTED_GUIDANCE`, `GROUP_HOST_OFFLINE_GUIDANCE`, `GROUP_AUTO_PAUSED_NOTICE`, `GROUP_EMPTY_ROOM_GUIDANCE`, `GROUP_TURN_BUDGET_DIRECTED_ONLY`) hashed into `guidance_rev()`, and updated tool description copy.

### `crates/ipc-contract` (`IPC_VERSION = 1`, zero `deny_unknown_fields`)

- Added `pub const CAP_ROOM_V1: &str = "room_v1"`, `GroupMemberSummary`, and `GroupChatSummary`.
- `AskParams.peer` remains a single `String` supporting 1:1 selectors, broadcast aliases (`"everyone"`/`"all"`/`"group"`/`"room"`), comma-separated member CSVs for reply-optional subset posts, and `<room>/<member>` disambiguation.
- Additive `#[serde(default)]` fields:
  - `InboxItem.{room, to, participants, reply_expected}`
  - `ConnectResult.{group_title, members}`
  - `ShareSessionResult.{group_title, members, group_capable}`
  - `FindPeerResult.group_chats`
  - `AskResult.{posted_to, room_title, to, participants}`
  - `TicketStatusResult.{room, to, participants}`

### `crates/viewmodel` (`VIEW_CONTRACT_VERSION = 1`)

- Additive `#[serde(default)]` fields on `SharedState`:
  - `SharedState.group_title: Option<String>` (authoritative active group chat title from `host_rooms`/`guest_rooms`)
  - `SharedState.group_member_count: u32` (authoritative member count including self; omitted when `0`, replacing peer-count guessing in tray and CLI)

### `crates/server-contract` (`SERVER_API_VERSION = 1`, zero `deny_unknown_fields`, Law L7 blind)

- `CreateShareRequest`: added `#[serde(default)] pub group: bool`.
- `RedeemShareRequest`: added additive `#[serde(default)] pub grantee_shared_session: Option<SharedSessionId>` so multiple distinct sessions/bots sharing one machine (for example Grokbot containers sharing one `agentchatd`) each receive their own `GrantId` from one reusable group share link while staying idempotent per `(share, user, device, session)`.
- `ActiveDeviceGrantDto { grant, session, role }`: batched active owner/grantee grant projection for `GET /api/v1/grants` (bidirectional web <-> daemon grant revocation sync with `DELETE /api/v1/grants/{grant}`).
- `web::SessionPeerDto`: added additive `#[serde(default, skip_serializing_if = "Option::is_none")] pub role: Option<String>` (`"host"` or `"member"` on group chats; `None` on 1:1 sessions), `#[serde(default, skip_serializing_if = "Option::is_none")] pub device_id: Option<DeviceId>`, `#[serde(default, skip_serializing_if = "Option::is_none")] pub session_id: Option<SharedSessionId>` (per-session removal on shared-machine bots), and `#[serde(default)] pub removable: bool` (strictly `true` for active owner-side group member grants on that session, including own-device guests, and `false` for hosts and foreign co-members on dual-role sessions).
- `web::SessionWebMetaDto`: added `#[serde(default)] pub group: bool` and `#[serde(default)] pub member_count: u32` (distinct `ParticipantId` count including viewer).

### `crates/brand`

- Bumped `SHIM_EPOCH = 3` (adding `CAP_ROOM_V1` and group instructions). `MIN_RECOMMENDED_SHIM_EPOCH = 1` and `MIN_REQUIRED_SHIM_EPOCH = 0` stay untouched (`restart_level = none`). Legacy shims without `CAP_ROOM_V1` receive static legacy group preambles and `DoorbellKind::NoteAvailable` downgrades for reply-optional group posts.

### `apps/server` & Web Portal

- Portable forward-only migrations `2026_12_14_000015_add_group_chat` (`shared_sessions.group_chat BOOLEAN NOT NULL DEFAULT FALSE`) and `2026_12_14_000016_add_share_group_chat` (`shares.group_chat BOOLEAN NOT NULL DEFAULT FALSE`, backfilling existing `v0.128.0` untargeted multi-redemption shares on `group_chat = TRUE` sessions) keep targeted 1:1 shares strictly isolated from group cohorts (zero new tables, zero plaintext columns, verified by `tests/server_blindness.rs`).
- `POST /api/v1/shares` rejects `group = true` when targeted (`grantee` present) or `max_redemptions == 1` (`422`) and persists `shares.group_chat`.
- Added `GET /api/v1/grants` (single batched query for active owner + grantee grants on the authenticated device) and `DELETE /api/v1/grants/{grant}` (owner or grantee Law L8 tightening revoking one grant, retiring orphaned grantee sessions, and bulk-notifying owner, grantee, and remaining co-members).
- Multi-redemption shares (`max_redemptions > 1`) scope active-grant idempotency by `(share_id, grantee_user_id, grantee_device_id)` with legacy `NULL`-device fallback + in-tx backfill so a user connecting 2 computers gets distinct grants while preserving single-use device binding; `POST /api/v1/grants/{grant}/connect` rejects `403` when a grant is already bound to a different `grantee_device_id` (while still permitting dual-role host+guest sessions); device revocation cleans up unpaired `grantee_device_id` grants too.
- Batched 3rd query in `shares::session_peers` and `shares::inactive_session_peers` (constant query count, zero N+1) returns sibling co-members ONLY when `s.group_chat = TRUE` and both shares have `shares.group_chat = TRUE` (requiring active non-revoked grantee devices on live views, and temporal grant overlap + `online: false` on inactive/historical views); `shares::related_user_ids` includes active share-scoped `group_chat = TRUE` co-members only; `GET /api/v1/presence` uses `shares::direct_grant_related_user_ids` so co-members never leak LAN `direct_candidates`; `POST /api/v1/activity` restricts non-owner co-grantee peer references to `group_chat = TRUE` sessions where both hold `shares.group_chat = TRUE` grants; `Changed { what: "sessions" }` fans out via `notify_users_bulk` (single batched device query) on join, connect, leave, revoke, remove, and host stop.
- Added host-only `POST /sessions/{id}/members/{participant}/remove` tightening endpoint (Law L8) accepting optional `device` and/or `session` query/form/JSON parameters to revoke a single session/bot or device's grant (defaulting to all grants of `participant` when omitted).
- Updated `landing.js` to render `"<Owner> invited you to a group chat: <Title>"` + `"Others who open this link join the same chat."` client-side when decrypted `descriptor.group === true` (server stays blind).
- Updated `SharedSessionsMap.tsx` + `app.css` with a 4-column fan-out group block (`GROUP · N PEOPLE` Geist Mono caps pill counting distinct participants, all-`own_device` groups classified under `MapGroup::OwnComputers`, hairline fan-out bracket, up to 4 visible + `+N more`, `HOST` badge, `People in this chat (N)` drawer with `(Own computer)` badge and per-device `Remove` gated on `peer.removable`, `Leave chat` / `Leave all connected chats` / `End chat for everyone`, mobile flex-column `.group-peer-subrow` stacking with grid-line resets, and Inactive table listing up to 3 peer names + `+N`), keeping 1:1 sessions 100% visually unchanged.
