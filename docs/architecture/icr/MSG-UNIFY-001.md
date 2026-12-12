---
read_when: Reviewing the MSG-UNIFY-001 unified peer messaging and inform retirement ICR
paths: []
checks:
  - "cargo xtask contracts --check"
  - "tools/check-compat.mjs"
---
# ICR: MSG-UNIFY-001 — Unified Waking Peer Messaging & `Intent::Inform` Retirement

- **Status:** Applied (zero breaking changes, rolling-compatible across `v0.116..v0.123`)
- **Versions:** `IPC_VERSION = 1` (unchanged), `PROTOCOL_VERSION = 1` (unchanged), `MIN_REQUIRED_SHIM_EPOCH = 0` (unchanged), `MIN_RECOMMENDED_SHIM_EPOCH = 1` (unchanged), `SHIM_EPOCH = 2` (bumped for `AskToolParams` MCP schema omitting `intent` + `CAP_MESSAGE_V1`)
- **Zero wire/schema churn:** `crates/protocol` wire shapes unchanged, `crates/ipc-contract` JSON schemas and `contracts.d.ts` byte-identical against `contracts/compat/v0.117/` and `contracts/compat/v0.121/`, `apps/server` unchanged, SQLite schema version unchanged.

## Rationale

On 2026-12-11, a staging-ready status update sent with `intent = "inform"` (`wait_s = 0`) was silently stored on Lum's Paseo session with `is_note: true`, skipped `endpoints.ring(...)` (Paseo has no non-waking note door), and was filtered out by default `inbox()` / `listen()` / hooks — stranding the update for over an hour. In addition, `Intent::Inform` was an Invariant I3 unconfined side door (`live_capability: None`, bypassing `AskMeFirst`, proof-of-hook confinement, hop containment, and G8/G9 budgets).

`MSG-UNIFY-001` retires `inform` as a non-waking peer split and unifies peer-authored messages onto one waking, confined, single-reply lifecycle while keeping full backwards compatibility with `v0.116..v0.123` daemons and already-running in-memory MCP shims until Fitz, Lum, and Kris have all upgraded (tracked under Loop `L-011` in [human-in-the-loop.md](../../operations/human-in-the-loop.md)).

## Additive Ring-0 / Engine / Shim Diff

### `crates/brand`

- Bumped `SHIM_EPOCH` from `1 -> 2` (corresponding to `AskToolParams` removing `intent` from the LLM-facing MCP schema and adding `CAP_MESSAGE_V1` in `SHIM_CAPABILITIES`).
- Kept `MIN_RECOMMENDED_SHIM_EPOCH = 1` and `MIN_REQUIRED_SHIM_EPOCH = 0` so already-open `v0.121..v0.123` shims stay at `restart_level = none` (daemon coercion + live `mcp.guidance` refresh handle them with zero restart nag).

### `crates/protocol` & `crates/ipc-contract`

- Zero serialized schema/enum changes (`Intent::Inform` and `AskParams.intent` remain intact for rolling compatibility, tagged with non-doc `// LEGACY-INFORM-COMPAT (L-011)` comments so `schemars` output stays byte-identical).
- Added `pub const CAP_MESSAGE_V1: &str = "message_v1"` in `crates/ipc-contract`.

### `crates/policy`

- Added `pub const fn canonical_request_intent(intent: Intent) -> Intent` mapping `Intent::Inform => Intent::Ask` and leaving all other variants untouched.
- **G4 dual authorization:** an incoming raw `Intent::Inform` passes G4 ONLY when `grant.intents` contains BOTH `Intent::Inform` AND `Intent::Ask` (rejecting synthetic `Inform`-only grants with `NotAuthorized` / `g4:intent_not_granted`), recording static audit note `"g4:legacy_inform_as_message"`.
- **Post-G0 canonicalization:** `clean_body` rewrites `Intent::Inform -> Intent::Ask` after G0 exact-body verification; `consumes_budget` (G8), loop-breaker (G9), G11, and G13 all key off `effective_intent`, and the `AutoRoute::NoteNoWake` bypass for `Intent::Inform` is deleted (`Route::NoteNoWake` handles `BodyKind::Status` and `Control` only).
- **Ring-0 static guidance (`guidance.rs`):** rewrote `TOOL_DESC_ASK`, `TOOL_DESC_REPLY`, `TOOL_DESC_LISTEN`, `TOOL_DESC_CONNECT`, `TOOL_DESC_SHARE_SESSION`, `REPLY_GUIDANCE`, and the four open/closed preambles (including explicit brief-ack rule for status updates/FYIs and explicit anti-ping-pong rule on closed replies); added `TOOL_DESC_ASK_LEGACY_INTENT` (served only to shims lacking `CAP_MESSAGE_V1`) and `INTENT_RETIRED_NOTICE`; reworded `Doorbell::render()` for `LiveQuestion` to `"message for your open session"`.
- **Confinement (`confine.rs`):** pre-wired `"ask" | "message"` in `evaluate_tool_with_scope` and `"message"` in `SAFE_AGENTCHAT_SUBCOMMANDS` so any optional future MCP tool rename is rollback-safe.

### `crates/engine` & `crates/answering`

- **Outbound (`ask.rs`):** `Engine::ask` canonicalizes `params.intent` via `canonical_request_intent` before sealing `Request` or recording `Ticket` / `StoredOutboundTicket`, increments content-free `legacy_inform_outbound`, and attaches `INTENT_RETIRED_NOTICE` to `AskResult.guidance`.
- **Inbound (`pipeline/inbound.rs`, `holds.rs`, `answering/src/modes.rs`):** deleted `Engine::on_inform` and the `Intent::Inform` arm of `Route::NoteNoWake`; `open_inbound_ticket`, `on_auto_live`, and `approve_live` store canonical `Intent::Ask` (`InboxItemKind::Request`, `is_note: false`); `handle_policy` increments `legacy_inform_inbound` on authorized legacy `Inform` requests and passes `held.get().body` when opening held tickets; `on_auto_live` prunes crash-boundary pre-upgrade `InboxItemKind::Inform` duplicates; `answering::modes::ask_text` accepts `Ask | Inform` for restored records.
- **Startup rescue & unified notice classification (`engine.rs`, `wait.rs`, `hooks.rs`):** `load_inbox` flips `is_note: true -> false` for persisted pre-upgrade `InboxItemKind::Inform` notes (without opening a ticket or ringing on startup) while keeping Mode 2 `SideHelperAnswered` `DaemonNotice` digests quiet (`is_note: true`); `classify_inbox_doorbell` maps rescued `Inform` and `DaemonNotice` items to `DoorbellKind::NoteAvailable`.
- **Per-caller guidance & doctor counters (`engine.rs`, `ipc.rs`, `doctor.rs`):** `Engine::guidance_bundle_for(&caller)` serves `TOOL_DESC_ASK_LEGACY_INTENT` when `!caller.has_capability(CAP_MESSAGE_V1)`; `DoctorReport` adds `#[serde(default)]` `legacy_inform_outbound` and `legacy_inform_inbound` counters to produce mechanical exit evidence for Loop `L-011`.

### `apps/mcp`

- Kept MCP tool identifier `ask` (preserving user permission allowlists, `v0.121..v0.123` compatibility, and zero restart nags) while replacing its LLM-facing `input_schema` with `AskToolParams` (omitting `intent`), advertising `CAP_MESSAGE_V1`, normalizing legacy `"inform" | "message"` arguments to `"ask"` while preserving explicit `"request_action" | "handoff"` (Law L8), rendering `intent=message` in `item_intent_token`, and skipping stale daemon `"ask"` description overrides when `daemon_build.shim_epoch < SHIM_EPOCH` (rollback guard).

## Transitional Markers (`LEGACY-INFORM-COMPAT (L-011)`)

Every compatibility hook carries `LEGACY-INFORM-COMPAT (L-011)` for clean two-phase retirement once Fitz, Lum, and Kris satisfy Loop `L-011`:
- **Phase 2a (no `H-011`):** delete `TOOL_DESC_ASK_LEGACY_INTENT`, `INTENT_RETIRED_NOTICE`, `guidance_bundle_for` legacy branch, shim rollback guard, `load_inbox` rescue, `suppress_inform_notice`, `QuietNoteKind::InformReceived`, `InboxItemKind::Inform` legacy render branches, and presenter `Intent::Inform` card arm.
- **Phase 2b (requires `H-011`):** snapshot a new compat baseline before removing `AskParams.intent` / `default_ask_intent` from `ipc-contract` (keeping `Intent::Inform` as a decode-only wire fallback or retiring it under a versioned protocol cutover).
