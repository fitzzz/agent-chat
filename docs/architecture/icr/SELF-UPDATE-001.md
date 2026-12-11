---
read_when: Reviewing the SELF-UPDATE-001 additive Ring-0 contract change
paths: []
checks:
  - "cargo xtask contracts --check"
  - "tools/check-compat.mjs"
---
# ICR: SELF-UPDATE-001 — Self-Update Manifests, Live Daemon-Authoritative Guidance & Restart Continuity

- **Status:** Locked for parallel WP-SELF-UPDATE-1..3 rollout (additive, zero breaking changes)
- **Versions:** `IPC_VERSION = 1` (unchanged, `IPC_VERSION_MIN = 1`, `IPC_VERSION_MAX = 1`), `PROTOCOL_VERSION = 1` (unchanged)
- **Zero breaking churn:** `crates/protocol` unchanged, Ring-1 `crates/ports` unchanged, zero `#[serde(deny_unknown_fields)]` in `crates/ipc-contract` or `crates/server-contract`, full direction-aware compatibility against `contracts/compat/v0.117/ipc/*.schema.json`.

## Rationale

1. Eliminate single-version desync across the five local binaries (`agentchat`, `agentchatd`, `agentchat-mcp`, `agentchat-tray`, `agentchat-install`) by compiling `apps/installer/version.txt` into Ring-0 `agentchat_brand::RELEASE_VERSION` alongside `SHIM_EPOCH` thresholds (`U1`, `U7`).
2. Move mutable agent-facing advisory prose (reply summary reminders, listen hints, preambles, restart advisories, and tool description copy) into Ring-0 static `&'static str` constants (`crates/policy/src/guidance.rs`) served authoritatively by `agentchatd` over additive `IPC_VERSION = 1` fields and `mcp.guidance` — reaching already-running `v0.100-v0.117` and `v0.118+` MCP shims without killing or `exec`-replacing harness-owned stdio processes (`U2`, `U4`, `U5`).
3. Harden confinement (`crates/policy/src/confine.rs`) against self-update tampering and global-flag CLI bypasses (`U8`).
4. Add graceful restart coordination (`daemon.prepare_restart`, `daemon.shutdown`, `daemon.restarting` notification) and connected-shim staleness reporting (`HelloParams.client_build`, `HelloResult.daemon_build`, `DaemonStatusResult.connected_shims`) for zero-drop live session continuity (`U6`, `U7`).
5. Standardize server discovery (`InstallDiscoveryManifest`, `GET /install/manifest`) and signed-ready release metadata (`ReleaseManifest`, `<releases>/release.json`) in `crates/server-contract` (`U8`, `U11`).

## Additive Ring-0 Diff

### `crates/brand`

- Added `crates/brand/build.rs` generating `pub const RELEASE_VERSION: &str` from `../../apps/installer/version.txt` (`cargo::rerun-if-changed`).
- Added `pub const SHIM_EPOCH: u32 = 1;`, `pub const MIN_RECOMMENDED_SHIM_EPOCH: u32 = 1;`, `pub const MIN_REQUIRED_SHIM_EPOCH: u32 = 0;`.

### `crates/policy`

- Added pure Ring-0 (`wasm32`-clean, zero em/en dashes, zero peer/network interpolation) `crates/policy/src/guidance.rs`: static `&'static str` catalog, deterministic `guidance_rev()` digest, and `tool_descriptions()`.
- Extended `crates/policy/src/confine.rs`: added `agentchat update`, `agentchat-update`, `agentchat-install`, `agentchat uninstall`, `agentchat daemon`, `agentchatd`, `agentchat-tray`, `install/unix`, `install.ps1`, and binary install paths (`.local/bin/agentchat*`, `Programs/agentchat`) to `PROTECTED_COMMAND_TOKENS` / `PROTECTED_SEQUENCES`, and replaced substring matching in `is_self_protected_command` with token-aware global-flag parsing so `agentchat --title x approve` and `agentchat --endpoint /tmp/s update` are hard-denied under every capability.

### `crates/ipc-contract`

- Kept `pub const IPC_VERSION: u16 = 1;`, added `IPC_VERSION_MIN = 1`, `IPC_VERSION_MAX = 1`. Zero `deny_unknown_fields`.
- Added `ClientBuildInfo { release: String, shim_epoch: u32, #[serde(default)] capabilities: Vec<String> }` and additive `HelloParams.client_build: Option<ClientBuildInfo>`.
- Added `ShimRestartLevel` (`None`, `Recommended`, `Required` with lenient `Deserialize` defaulting unknown variants to `None`).
- Added `DaemonBuildInfo { release: String, boot_id: String, shim_epoch: u32, min_recommended_shim_epoch: u32, min_required_shim_epoch: u32, guidance_rev: String, #[serde(default)] restart_level: ShimRestartLevel, #[serde(default, skip_serializing_if = "Option::is_none")] restart_reason: Option<String> }` and additive `HelloResult.daemon_build: Option<DaemonBuildInfo>`.
- Added `ConnectedShimSummary { #[serde(default, skip_serializing_if = "Option::is_none")] harness: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] release: Option<String>, #[serde(default)] shim_epoch: u32, #[serde(default)] stale: bool, #[serde(default)] restart_level: ShimRestartLevel }` and additive `DaemonStatusResult` fields: `daemon_version: Option<String>`, `boot_id: Option<String>`, `connected_shims: Vec<ConnectedShimSummary>`.
- Added `GuidanceBundle { daemon_version: String, guidance_rev: String, reply_guidance: String, listen_hint: String, preamble_own_open: String, preamble_own_closed: String, preamble_peer_open: String, preamble_peer_closed: String, #[serde(default)] tool_descriptions: BTreeMap<String, String> }`.
- Added `PrepareRestartResult { ready: bool, active_confined_turns: u32, pending_holds: u32, active_waits: u32, #[serde(default, skip_serializing_if = "Option::is_none")] detail: Option<String> }`.
- Added `DaemonShutdownParams { #[serde(default, skip_serializing_if = "Option::is_none")] reason: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] drain_ms: Option<u32> }` and `DaemonShutdownResult { accepted: bool, draining_ms: u32 }`.
- Added `IpcMethod` variants:
  - `McpGuidance` (`"mcp.guidance"`): allowed for `ClientKind::McpShim | ClientKind::Cli` (read-only, zero caller-session args, Law L9).
  - `DaemonPrepareRestart` (`"daemon.prepare_restart"`): allowed for `ClientKind::Cli | ClientKind::Shell | ClientKind::View | ClientKind::Popup` (forbidden for `McpShim | Hook`).
  - `DaemonShutdown` (`"daemon.shutdown"`): allowed for `ClientKind::Cli | ClientKind::Shell | ClientKind::View | ClientKind::Popup` (forbidden for `McpShim | Hook`).
- Added `#[serde(default, skip_serializing_if = "Option::is_none")]` fields:
  - `guidance: Option<String>` on `ReplyResult`, `InboxResult`, `AskResult`, `TicketStatusResult`, `ShareSessionResult`, `ConnectResult`, `CloseSessionResult`, and `WaitResult::Ready`.
  - `preamble_own: Option<String>` and `preamble_peer: Option<String>` on `InboxResult`, `WaitResult::Ready`, `AskResult`, and `TicketStatusResult`.
- Preserved framing invariant: `InboxItem.framed_text` and `reply_text` remain unframed sanitized peer text over `IPC_VERSION = 1`; `agentchat-mcp` always runs `frame_peer_message()` locally once. Legacy guidance is never attached to `find_peer` or `share_session` raw JSON.

### `crates/server-contract`

- Added `InstallDiscoveryManifest { contract_version: u32, server_url: String, #[serde(default, skip_serializing_if = "Option::is_none")] releases_url: Option<String> }` (`GET /install/manifest`).
- Added `ReleaseTargetRecord { archive: String, sha256: String, #[serde(default)] size: u64, #[serde(default)] binaries: BTreeMap<String, String> }`, `ReleaseSignature { key_id: String, signature_b64: String }`, and `ReleaseManifest { manifest_version: u32, version: String, #[serde(default, skip_serializing_if = "Option::is_none")] sequence: Option<u64>, #[serde(default, skip_serializing_if = "Option::is_none")] published_at: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] min_updatable_from: Option<String>, #[serde(default, skip_serializing_if = "Option::is_none")] shim_epoch: Option<u32>, #[serde(default, skip_serializing_if = "Option::is_none")] min_recommended_shim_epoch: Option<u32>, #[serde(default, skip_serializing_if = "Option::is_none")] min_required_shim_epoch: Option<u32>, #[serde(default)] targets: BTreeMap<String, ReleaseTargetRecord>, #[serde(default)] signatures: Vec<ReleaseSignature> }`.
- Extended `xtask/src/contracts.rs` to generate schemas for `HelloResult`, `ReplyResult`, `DaemonStatusResult`, `GuidanceBundle`, `InstallDiscoveryManifest`, and `ReleaseManifest` alongside updated `contracts/ipc/*.schema.json` and `apps/server/resources/js/types/contracts.d.ts`.
