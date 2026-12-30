---
read_when: Reviewing the ROOM-PRESENCE-001 accidental-disconnect group presence change
paths: []
checks:
  - "cargo xtask contracts --check"
---
# ICR: ROOM-PRESENCE-001 — Accidental Disconnects Stay in the Group

- **Status:** Applied (additive, zero breaking changes)
- **Decision:** Fitz, 2026-12-21, option a: *"just update some internal status that shows them as technical issue disconnect or something so they dont look connected when they arent, but that way they can still catch up to old messages"* (see [vision item 41](../../product/vision-and-preferences.md)).
- **Versions:** `PROTOCOL_VERSION = 1`, `IPC_VERSION = 1`, `MIN_REQUIRED_SHIM_EPOCH = 0` (all unchanged); no SQLite schema bump.

## Problem

When a guest's local agent session stopped without the person leaving (crash, harness MCP restart, Paseo/Herdr/T3 server restart, closed window), `auto_close_dead_endpoint` ran the symmetric close flow, revoking the grant. The group host then removed the member and announced `"<member> left"`, and the person had to be re-invited.

## Exact Changes

1. **`crates/protocol`** (wire, additive)
   - `CAP_ROOM_PRESENCE_V1 = "room_presence_v1"`, advertised in `local_wire_caps()` (`SessionConnect.caps` / `RoomState.caps`).
   - `RoomMember.disconnected: bool` (`#[serde(default, skip_serializing_if = "is_false")]`): connected members serialize exactly as before.
   - `Control::RoomPresence { grant, session, connected }`, guest to host, sent **only** when the host advertised `room_presence_v1` (older hosts never see it, trap T-U1). PolicyGuard G4 authorizes it like `RoomHistoryRequest` (`grant == header.grant`).
2. **`crates/ipc-contract`**: `GroupMemberSummary.disconnected: bool` (`#[serde(default)]`, omitted when `false`); `online` is `false` while it is set. Re-exports `CAP_ROOM_PRESENCE_V1`.
3. **`crates/engine`** (`room/presence.rs`, `resume.rs`)
   - **Park:** `park_dead_endpoint` (process exit, `SessionEnd`, host-absence grace expiry) releases confinement and clears ephemeral PID anchors/hook proofs/leases immediately, parks every remote `GuestRoom` membership bound to the endpoint (`State.parked_memberships`, encrypted `SecretStore` key `agentchat/parked-room-memberships`, sending `RoomPresence { connected: false }`), marks any hosted `HostRoom` with `host_disconnected_since` and broadcasts `RoomState` so guests see the host as disconnected without leaving the room, and records the endpoint in `State.parked_endpoints` (`agentchat/parked-endpoints`) so hosted shares, 1:1 sessions, and local pairs stay alive offline until resumed or explicitly closed.
   - **Host:** `HostRoomMember.disconnected_since` and `HostRoom.host_disconnected_since` are set or cleared, `rev` bumps, `RoomState` is broadcast, and the host/guests post `"<member> disconnected from \"<title>\" (their session stopped unexpectedly). They stay in the group and catch up on missed messages when they reconnect."` / `"<member> reconnected to \"<title>\"."`. Fan-out continues to the member's daemon so messages queue for catch-up. A fresh `SessionConnect` from a guest member also clears the flag.
   - **Resume, same endpoint:** an `agentchat-mcp` IPC handshake or any non-`SessionEnd` hook from the parked endpoint unparks all hosted/1:1/group sessions in place, broadcasts `RoomState` for resumed hosted rooms, sends `RoomPresence { connected: true }`, and probes room history.
   - **Resume, new endpoint:** kernel-attested conversation-ID matching (`agy resume`, `claude --resume`, `codex resume` via `resume.rs` + `agentchat/conversation-bindings`, workspace-scoped) transparently rebinds the entire parked endpoint onto the new process's endpoint; `connect` with a parked hosted share link or parked guest link also reclaims/rebinds without redeeming again, `Not Found`, duplicate members, or orphaned-grant collisions. Held requests replay immediately once the new endpoint proves hook confinement.
   - **Real leaves are unchanged:** `close_session`, `agentchat close` / `agentchat stop`, revocation, and expiry never park; `cleanup_closed_grant` and `prune_parked_if_empty` drop any parked entry.
4. **`apps/cli`**: `agentchat who` shows `DISCONNECTED (session stopped, catches up on return)`.

## Compatibility

- New guest + old host: no presence control is sent; the member stays in the room (no `left`) but the old host cannot show them as disconnected until it updates.
- Old guest + new host: old guests still close on session exit (the old behavior) and ignore the unknown `disconnected` key.
- Verified by `crates/engine/tests/group_chat.rs::{unexpected_session_stop_keeps_member_disconnected_and_same_session_catches_up, reconnecting_with_the_same_link_from_a_new_session_rebinds_without_a_second_member}` and the protocol round-trip test.
