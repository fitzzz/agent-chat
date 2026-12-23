---
read_when: Reviewing the ROOM-PRIVATE-001 private one-member group message ICR
paths: []
checks:
  - "cargo xtask contracts --check"
  - "tools/check-compat.mjs"
---
# ICR: ROOM-PRIVATE-001 — Private Messages to One Member of a Group Chat

- **Status:** Applied (additive, zero breaking changes).
- **Decision:** Fitz, 2026-12-22: send a message *"just to one other member in that group chat"*, keep *"an option to send it to all members"*, *"default to all"*, fall back gracefully for people on old versions, and let agents discover the option ([vision item 42](../../product/vision-and-preferences.md)). Everything below is agent design.
- **Versions:** `PROTOCOL_VERSION = 1`, `IPC_VERSION = 1`, `SERVER_API_VERSION = 1`, `MIN_REQUIRED_SHIM_EPOCH = 0`, `MIN_RECOMMENDED_SHIM_EPOCH = 1` (all unchanged); `SHIM_EPOCH` `4 -> 5`; no SQLite `PRAGMA user_version` bump; zero `deny_unknown_fields`; no new enum variant or `IpcMethod`.
- **Untouched:** `EnvelopeHeader`, `SealedEnvelope`, `RoomHistoryEntry`, `AskParams`, `ReplyParams`, `apps/server` Rust source, `crates/server-contract`, `crates/store`, `crates/viewmodel`, `connectors/**`, `arch.toml`, `deny.toml`.

## Problem

In a group chat ([GROUP-CHAT-001](GROUP-CHAT-001.md)) every message reaches everyone. That includes a message addressed to one member: `ask(peer: "Kris")` opens a ticket only for Kris, but the hub also sends each bystander a quiet copy of the question, wakes them with the reply, and records both in `agentchat/room-history`. A guest-to-guest message also puts a copy in the host's own inbox. There was no way to talk to one member alone, and the `connect` copy suggested otherwise.

## Using It

| Surface | To everyone (default) | To one member |
| --- | --- | --- |
| MCP `ask` | omit `visibility`, or `visibility: "all"` | `peer: "Kris", visibility: "private"` |
| MCP `ask` from a shim with `SHIM_EPOCH <= 4` | as before | `peer: "private:Kris"` |
| CLI | `agentchat ask Kris "..."` (or `--all`) | `agentchat ask --private Kris "..."` |

- `peer: "Kris"` without `visibility` stays visible to everyone, as before.
- A private message names exactly one member. Broadcast aliases and lists are refused with `GROUP_PRIVATE_ONE_MEMBER_ONLY`.
- The reply to a private message is private too. The recipient does not choose this.
- On a plain 1:1 link the option changes nothing, because that link is already private.

**How agents find out:** the `ask` input schema and description, `INSTRUCTIONS_*`, the `connect`, `find_peer`, `reply`, and `share_session` descriptions, the group preambles, and the structured fields `GroupChatSummary.private_messages`, `GroupMemberSummary.private_capable`, and `ConnectResult.group_private_messages`. `find_peer` raw JSON gets fields only, never prose (trap `T-U4`).

## Additive Contract Diff

### `crates/protocol`

```rust
pub const CAP_ROOM_PRIVATE_V1: &str = "room_private_v1";

/// Guest -> hub: `peer` is the recipient member's session (`room.session` for the host).
/// Hub -> recipient: `peer` is the sender member's session (`room.session` when the host sent).
pub struct RoomPrivate {
    pub peer: SharedSessionId,
}

// RoomTag
#[serde(default, skip_serializing_if = "Option::is_none")]
pub private: Option<RoomPrivate>,

// RoomMember
#[serde(default, skip_serializing_if = "is_false")]
pub private_capable: bool,

impl RoomTag {
    pub fn unroutable_private_participant() -> ParticipantId; // pt_00000000000000000000000000
    pub fn unroutable_private_session() -> SharedSessionId;   // ss_00000000000000000000000000
}
```

Public messages serialize byte for byte as before. The capability travels in the existing `SessionConnect.caps` and `RoomState.caps`.

### `crates/ipc-contract`

- Re-export `CAP_ROOM_PRIVATE_V1`; add `PRIVATE_SELECTOR_PREFIX = "private:"`, `split_private_selector`, and `to_private_selector`. They accept `private:<member>` and `<room>/private:<member>`, split at the first `/`. `private:` anywhere else (`Kris, private:Lum`, or after a room title that contains `/`) matches no member, so the message is refused, not posted. `private:<member>` works for every room title.
- Additive response fields, all `#[serde(default)]` and omitted when unset: `private: bool` on `AskResult`, `TicketStatusResult`, `InboxItem`, and `ReplyResult`; `GroupChatSummary.private_messages: bool`; `GroupMemberSummary.private_capable: bool`; `ConnectResult.group_private_messages: Option<bool>`.
- **`AskParams` deliberately gains no field.** An older daemon ignores fields it does not know, so `AskParams.private` would be dropped and the message broadcast. The shim and the CLI write privacy into `peer` as `private:<member>`, which an older daemon cannot resolve to anyone.

### `crates/policy`

- `InboxResult.preamble_peer` is a private preamble only when every peer item in the batch is private. The shim picks a preamble per message, so a mixed batch never labels a public message private or the reverse.
- `frame_private_room_peer_message` renders `visibility="private"` right after `room="..."` and lists only the two parties in `participants`. `RoomFrameMeta` and `frame_room_peer_message` keep their signatures and output.
- `evaluate_request` rejects a malformed private tag with `ReasonCode::PolicyDenied` (`g4:room_private_invalid`): it must have `reply_expected`, must not have `quiet`, `auto_paused_notice`, or `in_reply_to`, and its canonical intent must be `Ask`.
- New static guidance: `TOOL_DESC_ASK_PRIVATE_SELECTOR`, `PREAMBLE_GROUP_PRIVATE`, `PREAMBLE_GROUP_PRIVATE_CLOSED` (both with a `_LEGACY` form), `REPLY_GUIDANCE_PRIVATE`, and `GROUP_PRIVATE_{SENT_GUIDANCE, HOST_UNSUPPORTED_GUIDANCE, OLD_RECIPIENT_GUIDANCE, HOST_OFFLINE_GUIDANCE, RECIPIENT_AWAY_GUIDANCE, ONE_MEMBER_ONLY, NOT_DELIVERED, TURN_SCOPE}`. All are hashed into `guidance_rev()`.
- `tool_descriptions_for(has_message_v1, has_room_private_v1)` picks one of three `ask` descriptions, so a shim is never told about an argument its compiled schema lacks.
- `GROUP_POSTED_GUIDANCE`, `GROUP_HOST_OFFLINE_GUIDANCE`, `GROUP_DIRECTED_HOST_OFFLINE_GUIDANCE`, `PREAMBLE_GROUP_DIRECTED_LEGACY`, and `PREAMBLE_GROUP_OPTIONAL_LEGACY` stay byte-identical, because older shims and CLIs compare against them.

### `crates/brand`

- `SHIM_EPOCH = 5`: `AskToolParams.visibility`, `CAP_ROOM_PRIVATE_V1` in `SHIM_CAPABILITIES`, and `INSTRUCTIONS_*`. The shim and the CLI refuse a private message locally when `daemon_build.shim_epoch < 5`, before any send.

## Delivery

1. **Host to guest:** one sealed `Request` to that guest. No fan-out, no history entry, no change to `next_seq`, `default_thread`, or `auto_streak`.
2. **Guest to host:** one `Request` to the hub, delivered only to the host's endpoint.
3. **Guest to guest:** the hub checks membership and the outbound DLP, stores a bridge without the text, and forwards one `Request` to the target. The host's inbox, approval cards, local activity, and room history see nothing. The reply returns over the same bridge.

Private copies carry `seq = 0`, so bystanders see no gap that would reveal them (`group_seq_gaps`, `latest_history_seq`).

**Failures stay private.** A decline, an unanswered turn, a DLP block, an expired bridge, or a removed member is reported to the sender only. When the hub would normally hold a guest-to-guest message for its owner (`Paused`, budget, loop breaker), it rejects it back to the sender and never creates an approval card that shows the text.

**Proof required for group-wide code.** Fan-out, history, and bystander notices take a `RoomWide(())` value from `room/audience.rs`. Its field is private, and its `from_public_*` constructors return `None` for a private tag, ticket, or bridge. `RoomWide::for_public_send()` has no such check: call it only on a path that has already excluded private messages, and review every new call.

**Replies cannot widen.** A turn started by a private message has `PeerRouteKey::RoomPrivate { host, session, peer_session }`. While it is confined it may message only that same member privately. A turn started by a public group message may narrow to a private one. The `PreToolUse` hook and `route_group_ask` both enforce this.

**Threads.** Each pair has its own private thread (`StoredRooms.private_threads`, bounded by `MAX_ROOM_THREADS`). A private thread is refused for public posts and other members, and the group's `default_thread` is refused for private ones.

## Fail-Closed Backstop for Old Hosts

A guest sends a private message only when the host has advertised `room_private_v1`. That knowledge can be stale if the host rolls back, and an old host does not see `RoomTag.private`. The rest of the tag must therefore be harmless on its own, so every guest-to-hub private request carries:

```text
to: [pt_00000000000000000000000000]   to_sessions: [ss_00000000000000000000000000]   reply_expected: true
```

Hubs from `v0.128` through `v0.142` resolve one named target, find no such member, and answer `Rejected(Unavailable)` without fan-out, host delivery, or history. The alternatives leak:

- **Empty `to`:** `v0.128` falls through to its broadcast branch even with `reply_expected: true`.
- **The real recipient in `to`:** every old hub treats it as a normal directed message and copies all bystanders.

On such a rejection the guest re-announces its caps (rate-limited) so a rolled-back host refreshes them, and the sender sees `GROUP_PRIVATE_NOT_DELIVERED`.

## Rollback-Safe Storage

An older daemon that reads newer state ignores the fields it does not know. It decides whether to fan out from `room_session` and `agentchat/room-relays`, so private state must not appear in either:

| State | Rule |
| --- | --- |
| Tickets, inbox entries, confined turns | `room_session: None`, `room_host: None`, and `private_room: Some(PrivateRoomRef { host, session, peer_session })`. A rolled-back daemon sees an ordinary 1:1 item and replies only to the sender. |
| Guest-to-guest bridges | Encrypted `SecretStore` key `agentchat/room-private-relays`, never `agentchat/room-relays`. `question_text` is always empty. |
| Held and stored deliveries | `to_record` and `to_delivery_record` replace `RoomTag.session` with the nil session on private copies, so an older daemon cannot announce a declined private hold to the group. Current daemons find the room through the authenticated grant. |
| Open guest-to-guest relays | No SQLite task row on the host. An older daemon would use that row to adopt the recipient's reply and show it to the host. |
| Room history | Never written. `RoomHistoryReplay` cannot return a private message. |

After a rollback the old hub cannot see private bridges and rebuilds no ticket for them, so G4 refuses a late guest-to-guest reply. It is lost, not leaked.

## Mixed Versions

| Who is old | What happens |
| --- | --- |
| **Host daemon** (no `room_private_v1`) | The guest refuses before sealing anything: `Rejected` / `UnsupportedVersion` with `GROUP_PRIVATE_HOST_UNSUPPORTED_GUIDANCE`. No packet leaves the machine. |
| **Host daemon rolled back** while the guest's caps are stale | The nil addressee above: `Rejected(Unavailable)`, no fan-out. See the two exceptions under Known Limits. |
| **Recipient daemon `v0.128..v0.142`** | Delivered privately, and the reply is private too, because the hub enforces it. That agent's banner still says everyone can see the reply, which errs on the careful side. The sender gets `GROUP_PRIVATE_OLD_RECIPIENT_GUIDANCE`. |
| **Recipient daemon `v0.121..v0.127`** | Same, as a plain v1 request prefixed `[Private in group "<title>" - <author> to <target>]`. |
| **Bystander daemon** | Receives nothing, so its version does not matter. |
| **Local daemon** under a new shim or CLI | Refused locally (`daemon_build.shim_epoch < 5`): "Nothing was sent." |
| **Shim** (`SHIM_EPOCH <= 4`) under a new daemon | Sends with `peer: "private:Kris"`, taught by `TOOL_DESC_ASK_PRIVATE_SELECTOR`. Private items arrive with 1:1 framing (`room` cleared, `from_display` = `"<sender> - private in <room>"`) and a `_LEGACY` preamble, so the shim never falls back to "Everyone in this group chat will see your reply". |
| **Antigravity shim** at epoch 4 | `Engine::is_legacy_antigravity_shim` compares with the fixed `AGY_LIST_CHANGED_SAFE_SHIM_EPOCH = 4`, not with `SHIM_EPOCH`. Otherwise the bump to 5 would blank the tool descriptions of `v0.134..v0.142` shims, which already suppress `list_changed`, and show them a needless reload notice. |

Either side may upgrade first. `StoredRooms.host_announced_wire_caps` records which caps the host has announced to each member. After an upgrade the host re-sends `RoomState` to members who have not seen the new cap, and no one has to be re-invited.

## Security Boundary

"Private" means that no other member's daemon, inbox, wake notice, activity, or room history receives the message, the reply, or a failure notice. For a message between two guests, that includes the host's agent and the host's inbox.

**It does not hide a guest-to-guest message from the host's computer.** Guests pin only the host's device keys (Law L8), so the host's `agentchatd` decrypts the message, checks it, and re-encrypts it for the recipient. The text exists in that process's memory and is not written to its disk by the relay. Someone who controls the host's computer or runs a modified daemon could read it. People who need secrecy from the host should use a direct 1:1 `share_session` `#fragment` link.

- **Identity:** the recipient trusts the host's roster for who sent the message, as for every group message. `RoomTag.private` counts only on a verified room binding, and a guest that forges `author` is rejected.
- **Provenance:** private messages stay `PeerOrigin::Peer` and never mint an `ActGrant`.
- **Server (Law L7):** it sees only ciphertext and routing metadata. A single forward instead of a fan-out can reveal by timing which two devices are talking.

## Known Limits

- **A rolled-back host that would hold the request:** on `v0.129..v0.142` only `AskMeFirst` and `LiveConfinementUnavailable` holds pass through the hub. A `Paused` host, or one clamped so that keyword matches hold as `SensitiveContent`, creates an approval card first, so its owner could read the text. `v0.128` holds `AskMeFirst` as well. Approving the card still ends in `Rejected(Unavailable)`, so no other member sees it.
- **A host rolled back to `v0.127` or older:** it predates `Request.room`, so it treats the request as an ordinary 1:1 message to the host. No other member sees it, but the host's agent does. Rollback support covers one release (`N-1`), and this needs a jump of 15 or more.
- **An old recipient may adopt the private thread:** `v0.128..v0.142` guests take the first thread they see as their `default_thread`, so a later public post can arrive under the private thread id. The hub treats that post as public. No private text is involved.
- **`v0.133` Antigravity shims** are at epoch 4 but do not suppress `list_changed`. They were already treated as safe before this change.

## Verification

- `crates/engine/tests/room_private.rs`: four-member canary (host `H`, guests `A`, `B`, `C`) for `A -> B`, `H -> B`, and `A -> H`. Bystanders must receive zero envelopes, inbox items, wakes, activity, and history across replies, automatic replies, edited replies, declines, unanswered turns, DLP blocks, expiry, and removal.
- The same suite covers the old-host refusal, the nil addressee against the `v0.128` lookup rule and the `v0.142` hub path (with the negative proof that an empty `to` would broadcast), old recipients, old shims, hop isolation, and cap convergence in both upgrade orders.
- It also covers restart (`agentchat/room-relays` holds no private bridge, and private tickets have `room_session: None`), history replay (no private entry and no gap), a misplaced `private:` selector, an old recipient posting publicly on a private thread id, and the public default (fan-out and `RoomTag` JSON).
- `room/persist.rs` unit tests cover private bridge expiry, and `ipc.rs` covers the epoch 4 `ask` description. `rolled_back_hub_rejects_...` replays the envelope through the public hub path; no old binary was run.
- `group_chat.rs`, `holiday_catchup.rs`, and `restart_continuity.rs` guard the unchanged public behavior.
- `apps/mcp` and `apps/cli` unit tests cover the `visibility` schema, rejection of guessed privacy arguments and of `private:` with `visibility: "all"`, the `--private` / `--all` conflict, the old-daemon refusal, and framing.
- Gates: `mise run contracts:check`, `mise run compat:check`, `mise run arch:wasm`, and `mise run verify`.
