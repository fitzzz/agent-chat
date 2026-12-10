---
read_when: Reviewing AUDIT-001 Ring 0/1 additions (sync, prune, doctor)
paths: []
checks: []
---
# ICR AUDIT-001: Local Session Mode/Stop Sync, Store Housekeeping, and Daemon Doctor

**Status:** Approved & Applied
**Date:** 2026-12-09
**Scope:** Ring 0 (`agentchat-server-contract`, `agentchat-ipc-contract`), Ring 1 (`agentchat-ports`)

## Rationale

Full-repository audit revealed four gaps in the Ring 0/1 port and contract surface:
1. Local `SetAnsweringMode` widenings/tightenings had no `Directory` method or server device endpoint to push authoritative local changes to the server, causing `sync_server_sessions` to silently revert local widenings within 30 s.
2. Local `Stop sharing` (`Engine::revoke_share`) had no `Directory::stop_session` method to invoke `DELETE /api/v1/sessions/{id}`, leaving stopped sessions and active grants alive on the server after single-use share redemption or restart.
3. `SqliteStore::inbox_mark_processed` and `SqliteStore::prune` were implemented in `crates/store` but unreachable from `Engine` through `ports::Store`.
4. `Engine::doctor` (audit-chain verification, secret-store status, sandbox strength, answerer readiness, connector probes) was not exposed over local IPC (`daemon.doctor`), preventing `agentchat doctor` from reporting deep health checks.
5. `SettingsPage` needed additive persisted preference booleans for `/settings` (`notifications_enabled`, `tray_count_enabled`, `start_at_login`).

## Exact Changes

1. **`crates/server-contract`:**
   - Add `UpdateSessionModeRequest { mode: AnsweringMode }` for `PUT /api/v1/sessions/{id}/mode`.
   - Add `#[serde(default = "default_true")]` fields `notifications_enabled`, `tray_count_enabled`, and `start_at_login` on `web::SettingsPage`.
2. **`crates/ports`:**
   - Add additive default methods `Directory::set_session_mode` and `Directory::stop_session`.
   - Add additive default methods `Store::inbox_mark_processed` and `Store::prune`.
   - Add additive default method `WorkerRuntime::is_configured(&self) -> bool { true }` so `SharedContextAnswerer` and `SideHelperAnswerer` report `Readiness::Degraded` under `UnconfiguredRuntime`.
3. **`crates/ipc-contract` (`IPC_VERSION` stays `1`):**
   - Add `IpcMethod::DaemonDoctor` (`"daemon.doctor"`), allowed for `ClientKind::{Cli, Shell, View, Popup}` (and denied for `McpShim | Hook`).

## Mixed-Version Compatibility

`IPC_VERSION` remains `1`. All new `ports` trait methods carry safe default implementations, and all new `SettingsPage` fields default to `true` via `#[serde(default)]`.
