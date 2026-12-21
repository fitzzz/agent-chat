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
3. **`crates/engine`** (`room/presence.rs`)
   - **Park:** `auto_close_dead_endpoint` (process exit, `SessionEnd`, host-absence grace expiry) first parks every remote `GuestRoom` membership bound to the endpoint (`State.parked_memberships`, encrypted `SecretStore` key `agentchat/parked-room-memberships`), sends `RoomPresence { connected: false }`, then runs `close_all_for_endpoint_keeping`, which leaves those grants' received shares and paired grantee sessions untouched. Everything else on the endpoint closes as before. Same-PC local pairs, 1:1 shares, and rooms the person hosts are unchanged.
   - **Host:** `HostRoomMember.disconnected_since` is set or cleared, `rev` bumps, `RoomState` is broadcast, and the host posts `"<member> disconnected from \"<title>\" (their session stopped unexpectedly). They stay in the group and catch up on missed messages when they reconnect."` / `"<member> reconnected to \"<title>\"."`. Guests derive the same notices from `RoomState` diffs. Fan-out continues to the member's daemon so messages queue for catch-up. A fresh `SessionConnect` from the member also clears the flag.
   - **Resume, same endpoint:** an `agentchat-mcp` IPC handshake or any non-`SessionEnd` hook from the parked endpoint unparks it, sends `RoomPresence { connected: true }`, and probes room history.
   - **Resume, new endpoint:** `connect` with the parked membership's link rebinds it (received share `local_endpoint`, paired grantee session endpoint, `GuestRoom.local_endpoint`, queued inbox entries, and `pending_hook_proof` holds) instead of redeeming again, so there is no duplicate member and no `joined` notice. Held requests replay immediately when the new endpoint already has hook proof.
   - **Real leaves are unchanged:** `close_session`, `agentchat close`, revocation, and expiry never park; `cleanup_closed_grant` drops any parked entry.
4. **`apps/cli`**: `agentchat who` shows `DISCONNECTED (session stopped, catches up on return)`.

## Compatibility

- New guest + old host: no presence control is sent; the member stays in the room (no `left`) but the old host cannot show them as disconnected until it updates.
- Old guest + new host: old guests still close on session exit (the old behavior) and ignore the unknown `disconnected` key.
- Verified by `crates/engine/tests/group_chat.rs::{unexpected_session_stop_keeps_member_disconnected_and_same_session_catches_up, reconnecting_with_the_same_link_from_a_new_session_rebinds_without_a_second_member}` and the protocol round-trip test.
