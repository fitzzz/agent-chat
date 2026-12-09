---
read_when: Reviewing Ring 0/1 contract additions for live cross-client 2-way MCP wakeup
paths: []
checks: []
---
# ICR LIVE-001: Live Cross-Client 2-Way MCP Wakeup & Leased Inbox

**Status:** Approved & Applied  
**Date:** 2026-12-09  
**Scope:** Ring 0 (`agentchat-policy`, `agentchat-ipc-contract`), Ring 1 (`agentchat-connector-api`, `agentchat-ports`), Ring 2 (`agentchat-testkit`), Ring 4 (`agentchat-xtask`)

## Rationale

Interactive coding harnesses (Antigravity, Claude Code, Codex, OpenCode, Cursor, Zed, Gemini CLI) already hold a live local 2-way `agentchat-mcp` <-> `agentchatd` connection. Spawning hidden headless ACP processes (`session/fork` / `session/resume` / `session/load`) against live conversations violates Invariant I1 ("No Hidden Turns") and fails to wake the user's visible terminal.

This ICR adds a minimal, additive Ring 0/1 surface so `agentchat-mcp` can hold a dedicated IPC #2 wake connection (`mcp.wait` / `mcp.ack`) backed by kernel-PID-attested `LiveListener` handles in `ConnectorHost`, with leased inbox delivery and honest `WakePath` reporting across every client harness.

## Exact Changes

1. **`crates/policy` (`Limits`):**
   - Add 5 derived limits (`listen_max_s = 28_800`, `listener_accept_timeout_ms = 3_000`, `wake_grace_s = 120`, `park_progress_interval_s = 20`, `ipc_max_connections = 256`) with bounds checks in `Limits::validate()` and derivation rows in `docs/rules/limits.md`.
2. **`crates/ipc-contract` (`IPC_VERSION` stays `1`):**
   - Add `IpcMethod::McpWait` (`"mcp.wait"`) and `IpcMethod::McpAck` (`"mcp.ack"`), allowed strictly for `ClientKind::McpShim | ClientKind::Hook`.
   - Add `ListenerKind`, `WakePath`, `DeliveryId`, `ListenParams`, `WaitParams`, `WakeNotice`, `WaitResult`, `AckParams` (zero caller-session / endpoint / pid parameters — Law L9).
   - Add backwards-compatible `#[serde(default)]` fields: `InboxParams.ticket`, and `wake: WakePath` + `has_active_interest: bool` on `ShareSessionResult`, `AskResult`, `ReplyResult`, `InboxResult`.
3. **`crates/connector-api`:**
   - Add `DoorKind::McpLive` for built-in Live MCP rungs (`mcp-live-listen`, `mcp-live-channel`).
4. **`crates/ports`:**
   - Add `ListenerId`, `ListenerWake` (Law L6: carries ONLY `Cleared<Doorbell>` or `Superseded`), and `LiveListener` (RAII detach on `Drop`).
   - Add additive default methods `Endpoints::attach_listener` and `Endpoints::wake_path` (preserving `Endpoints::ring` signature).
5. **`crates/testkit` & `xtask/src/contracts.rs`:**
   - Implement `attach_listener` / `wake_path` on `FakeEndpoints` and preserve stored `reply_text` on `InMemoryStore::task_set(..., None)`.
   - Export `contracts/ipc/{wait,wait-result,ack,listen}.schema.json` and regenerate `apps/server/resources/js/types/contracts.d.ts`.

## Mixed-Version Compatibility

`IPC_VERSION` remains `1`. All new result fields carry `#[serde(default)]`. A newer `agentchat-mcp` talking to an older `agentchatd` receives JSON-RPC `-32601` (`METHOD_NOT_FOUND`) on `mcp.wait` and degrades cleanly to inline mode.
