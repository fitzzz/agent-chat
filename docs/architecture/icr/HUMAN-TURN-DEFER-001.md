---
read_when: Reviewing the HUMAN-TURN-DEFER-001 human-turn peer deferral change
paths: []
checks:
  - "cargo xtask contracts --check"
---
# ICR: HUMAN-TURN-DEFER-001 — Teammate Requests Wait for the User's Turn to End

- **Status:** Applied (additive, zero breaking changes)
- **Decision:** Agent operational decision implementing Fitz's #466 request; see [vision-and-preferences.md](../../product/vision-and-preferences.md).
- **Versions:** `IPC_VERSION = 1`, `PROTOCOL_VERSION = 1`, `MIN_REQUIRED_SHIM_EPOCH = 0`, `MIN_RECOMMENDED_SHIM_EPOCH = 1` (all unchanged); `SHIM_EPOCH` `4 -> 5`. No SQLite schema bump, no new `Limits` field, no new dependency.

## Problem

A teammate's request that arrived while the user's own turn was running was steered into that turn. Reading it confined the turn, so the user's own work hit peer-turn fences (paths outside the workspace, protected commands, messaging anyone else) halfway through.

## Behavior

1. While a **verified human turn** runs, unsolicited requests that would confine it are held: no doorbell, no `listen` wake, no `inbox` release. The prompt hook shows one static line that names nobody.
2. When the turn ends, each request opens in its own confined turn, in arrival order.
3. The user can still read now: `inbox` with `now=true` or a specific `ticket` releases the request under the same `ConfinedTurn` as always, and denials then explain that the fences lift when the turn finishes.
4. Never held: replies, daemon notices, owner-approved requests, inline `ask(wait_s)`, and ticket-scoped waits. They either never confine or were asked for.

Turn origin is **scheduling only**. It can never weaken, shorten, or clear a `ConfinedTurn` or `TaintedTurnLease`.

## Exact Changes

1. **`crates/ipc-contract`** (additive): `CAP_INBOX_DEFER_V1 = "inbox_defer_v1"`; `InboxParams.now: bool` and `InboxResult.deferred_count: u32`, both `#[serde(default)]`. `deferred_count` is a number so no peer-chosen text enters an unconfined turn. `contracts/ipc/inbox.schema.json` is now generated.
2. **`crates/brand`**: `SHIM_EPOCH = 5`. `Engine::is_legacy_antigravity_shim` is pinned to `< 4`, the epoch that shipped its fix, so healthy epoch-4 Antigravity shims are not told to restart.
3. **`crates/policy`**: static guidance strings, `TOOL_DESC_INBOX_LEGACY`, `tool_descriptions_for_caps`, and `reasons::human_turn_reason`. `agentchat hook` joined the protected subcommands: a confined agent could otherwise forge `UserPromptSubmit` and end its own confinement.
4. **`crates/engine`** (`human_turn.rs`): `EndpointTurnOrigin` (`Unknown | Human | Peer`), `PendingPeerWake`, and `PostHumanWake`, all in memory. State machine: [engine.md](../engine.md).
5. **`crates/connector-host`**: an `IdleOnly` ring is refused while the enclosing host terminal is `Busy`.
6. **`apps/mcp`, `apps/cli`**: advertise the capability, render the count instead of `No messages.`, put daemon advice ahead of peer text, and add `agentchat inbox --now`.

## Security Fixes Carried With It

- `UserPromptSubmit` no longer ends a confined turn when the prompt is our own doorbell, a harness notification (`<task-notification>`, `<scheduled-task>`), or, while a request is still open, a local relay.
- An owner-approved 1:1 request read after its `TaintedTurnLease` ended is released alone and re-fenced in the same step.
- A failed response rolls back only the turn it created (`ConfinedTurn.generation`), never a newer one, and content is dropped when the user took over before it was sent.
- `agentchat inbox` in a PTY inside a session with a human, confined, or tainted turn is treated as that session's agent; `tty` is only the client's claim.
- `reply` to a request that was never read is refused.
- A queued request whose grant or session disappeared closes its ticket (`Failed`, `Unavailable`) instead of leaving it open.

## Compatibility

| Pair | Result |
| --- | --- |
| New daemon + running epoch 1-4 shim | Doorbells, `listen`, and prompt hints are held by the daemon, so protection starts without a restart. The shim cannot send `now`, so its explicit `inbox` releases immediately under confinement: no lockout. It keeps the earlier `inbox` description. |
| Old daemon + epoch 5 shim | `now` is ignored, `deferred_count` defaults to `0`, and the shim shows the earlier `inbox` description. |
| Managed bots, hookless harnesses, Fleet and Swarm workers | Origin stays `Unknown`: unchanged. |

## Known Limits

- A harness that stops sending hooks for longer than `wake_grace_s` (120 s, or 900 s after a non-read tool started) loses the hold early. The next wake still waits for an idle terminal, except through a parked `listen`.
- A user who interrupts a turn without a `Stop` hook gets waiting requests only after that same window.

Verified by `crates/engine/tests/human_turn_deferral.rs`, `group_chat.rs`, `grokbot_delegated.rs`, and the `policy`, `connector-host`, `mcp`, and `cli` unit tests.
