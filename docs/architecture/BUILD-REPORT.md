---
read_when: Reviewing the completed build report, verification status, security triage, or UI handoff
paths: []
checks: []
---
# Agent Chat Build-Out Report

**Status:** Complete and verified on `main` (December 9, 2026).  
**License:** Apache-2.0 across all 40 workspace members and 728 resolved packages (OSI-permissive verified by `arch:check`).  
**Working Name:** `agent-chat` (centralized in `brand.toml` and verified by `cargo xtask brand check`).

## 1. Monorepo Structure and Cross-Platform Anti-Coupling Boundary

The repository is a single Cargo workspace (Rust edition 2024, `rustc 1.99`) organized into five strict dependency rings (`40` workspace members):

| Ring | Role | Workspace Members |
| --- | --- | --- |
| Ring 0 (Pure, `wasm32-unknown-unknown` verified) | Zero OS, I/O, clock, or network dependencies | `crates/brand`, `crates/protocol`, `crates/viewmodel`, `crates/ipc-contract`, `crates/server-contract`, `crates/crypto`, `crates/scanner`, `crates/policy`, `crates/presenter` (9 crates) |
| Ring 1 (Contracts and Ports) | Frozen trait interfaces between core and adapters | `crates/platform-api`, `crates/connector-api`, `crates/ports` (3 crates) |
| Ring 2 (Portable Core, Connectors, Views, Testkit) | OS-agnostic engine, storage, hybrid transport, answering, desktop shell, 8 connectors, and deterministic harnesses | `crates/testkit`, `crates/store`, `crates/transport`, `crates/transport-iroh`, `crates/server-client`, `crates/engine`, `crates/answering`, `crates/connector-host`, `crates/mock-model`, `crates/shell`, `connectors/mcp-baseline`, `connectors/herdr`, `connectors/paseo`, `connectors/t3code`, `connectors/claude-code`, `connectors/codex`, `connectors/opencode`, `connectors/acp` (18 crates) |
| Ring 3 (Peer OS Platform Crates) | Isolated platform implementations of `platform-api` | `crates/platform-portable`, `crates/platform-linux`, `crates/platform-macos`, `crates/platform-windows` (4 crates) |
| Ring 4 (Composition Roots, Server, Tooling) | Thin OS-selecting binaries, Laravel Rust control plane, and verification tooling | `apps/daemon` (`agentchatd`), `apps/tray` (`agentchat-tray`), `apps/cli` (`agentchat`), `apps/mcp` (`agentchat-mcp`), `apps/server` (`laravel-rust 0.3.0`), `xtask` (6 crates) |

### Verified Cross-Platform Boundary

- **Linux ships first (Omarchy Linux):** `crates/platform-linux` implements native StatusNotifierItem system tray (`ksni 0.3.8`), freedesktop desktop notifications (`zbus 5`), `SO_PEERCRED` Unix domain sockets, Secret Service keyring (`keyring-core` + `zbus-secret-service-keyring-store`), `bwrap` sandboxing, `systemd --user` lifecycle, `pkcheck` polkit presence, and Omarchy floating terminal launch.
- **First-class macOS and Windows stubs:** `crates/platform-macos` and `crates/platform-windows` implement the exact same `platform-api` traits over `HeadlessPlatform` with zero `#[cfg]` blocks, per-OS capability flags, private socket/pipe paths, and `platform_api::conformance` coverage on Linux CI.
- **Mechanical anti-coupling gates:** `tools/check-boundaries.mjs` and `cargo xtask arch-check` verify across all 3 target triples (`x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`) that zero Linux crates (`ksni`, `zbus`, `zbus-secret-service-keyring-store`, `dbus`, `nix`, `notify-rust`) leak outside `crates/platform-linux`, and `#[cfg(target_os = ...)]` wiring lives only in thin binary entrypoints (`apps/daemon/src/platform_select.rs`, `apps/tray/src/platform_select.rs`). All 9 Ring-0 crates compile cleanly to `wasm32-unknown-unknown`.

## 2. Capabilities Implemented and Verified

- **End-to-end encryption and identity:** HPKE (X25519 + ChaCha20-Poly1305), Ed25519 device signing, detached KEM certificate rotation with retention window, `#fragment` share-link sealing bound to `ShareId`, and cross-crate E2EE verification from browser WebCrypto (`landing.js`) through daemon and server.
- **Deterministic policy and DLP:** Outbound exact-value secret and path scanner, recipient-side `PolicyGuard` outside any LLM (`max_hops = 1`, terminal escape stripping, untrusted-peer framing, escalation receipts), and keyed HMAC-SHA256 tamper-evident audit chains in SQLite.
- **Hybrid transport and server control plane:** Local LAN P2P via `iroh` with `PeerAllowlist` plus encrypted WebSocket/SSE relay and offline ciphertext mailbox via `apps/server` (`laravel-rust 0.3.0`, PostgreSQL/SQLite, Valkey fan-in, RFC 8628 device login, Inertia/React management dashboard).
- **Dual answering modes:** Mode 1 (shared files and notes only, jailed `RepoReader` with shared byte budget and `.agentchat/policy.toml` deny globs) and Mode 2 (read-only side-helper path with transcript/note DLP redaction).
- **Open connector ecosystem:** `ConnectorHost` with process-tree `SessionGraph` deduplication, Ed25519-signed step-down compat feeds with persisted high-water mark, staged immutable process plugins, 8 connectors (Herdr, Paseo, T3 Code, Claude Code, Codex, OpenCode, ACP, universal MCP baseline), and `$0` `MockModel` live/replay contract harness.
- **Local apps and decoupled views:** `agentchatd`, `agentchat-tray` (with optional loopback `--ui-bridge`), `agentchat` CLI (`setup`, `status`, `sessions`, `share`, `open-url`, `connect`, `inbox`, `approve`, `review` TUI, `hook`, `doctor`, `dev serve-fixtures`), and `agentchat-mcp` stdio server (`find_peer`, `share_session`, `ask`, `reply`, `inbox`, `status`).

### Verification Results

All required verification gates passed on `main` after integrating all six fix packages (FP-1 through FP-6):

| Gate | Command | Result |
| --- | --- | --- |
| Formatting | `cargo fmt --check` | Pass (0 diffs across 40 crates) |
| Lints | `cargo clippy --workspace --all-targets -- -D warnings` | Pass (0 warnings, `unsafe_code = "forbid"`) |
| Workspace tests | `cargo test --workspace` | Pass: 614 passed, 0 failed, 1 ignored (`mock_bus_session` child re-exec helper) across 117 test suites |
| Nextest + doctests | `mise run test` | Pass (full nextest suite + all crate doctests) |
| Architecture and licenses | `mise run arch:check` | Pass (`check-boundaries`, `check-ownership --self-test`, `xtask arch-check --self-test`, `xtask arch-check` across 3 targets / 728 crates, `xtask brand check`) |
| WASM canary | `mise run arch:wasm` | Pass (all 9 Ring-0 crates compile for `wasm32-unknown-unknown`) |
| Contracts and fixtures | `mise run contracts:check` | Pass (JSON Schemas, `contracts.d.ts`, 15 ViewModel golden fixtures) |
| Docs hygiene | `mise run docs:build && mise run docs:check` | Pass (fresh `AGENTS.md` under 8 KB / 200 lines, valid front matter, zero broken links, zero `CLAUDE.md`) |
| Unified gate | `mise run verify` | Pass (exit code 0) |

## 3. Adversarial Review Triage Results

Independent verification against `main` confirmed that nearly all P0/P1 findings from the adversarial review (Fable 5.2 High, Astra 6.2 XHigh, and Sol 6.2 Max; note: the workflow prompt payload truncated inside Sol S03 so later Sol security items and Opus/Carbon reports were not present in the input) were real integration-seam defects where individually sound crates misaligned when wired together. All verified build-now fixes were merged cleanly via six disjoint fix packages (`FP-1` through `FP-6`).

### Bugs Fixed (Build-Now Integration and Reliability)

- **Share link protocol and first-time redeem (`FP-1`, `FP-2`):** Minted `ShareId` before sealing, bound descriptor HKDF salt and AAD to `ShareId` across engine, server, and `landing.js`, added public `Directory::get_share_descriptor` (`GET /api/v1/s/{share}/descriptor`), validated share origin against `server_url`, aligned redemption caps (`1` targeted vs `100` untargeted), and added a cross-crate E2E test covering pinned vectors and first-time redeem.
- **Daemon composition, enrollment, and sync (`FP-1`):** Loaded persisted `server_url`, `bearer_token`, and `DeviceId` on startup in `apps/daemon/src/compose.rs`, wired live `ServerClient`/`Directory` reconfiguration and mutable `LocalIdentity` without restart, fixed `WidenModePayload` (`#[serde(alias = "to")]`) and `snake_case` `ActivityEventKind`, sent `Control::GrantRevoked` before server revocation, implemented runtime KEM rotation with retry flags, and wired Mode 1 `repo_opener`, configurable model runtime, and LAN `PeerAllowlist`.
- **Relay, IPC, and store reliability (`FP-1`, `FP-2`, `FP-4`):** Fixed exact-row mailbox ACK deletion (`id = cursor`), contiguous client ACK watermarks, `Link::nack` retries, Valkey fan-in reconnect backoff, transactional share redemption and device-login minting, N+1 query batching on session routes, IPC framing cancellation safety, accept backoff, task supervision, atomic outbox expiry sweeping, housekeeping retention pruning, and crash recovery.
- **Shell, CLI, and MCP seams (`FP-3`):** Decoded `{ snapshots: [...] }` envelopes in `crates/shell` and `apps/cli`, fixed `agentchat setup --server` stale snapshot exit, aligned `approve` and `review` TUI to use the daemon-issued 6-digit confirmation code, removed shell snapshot-burst deadlocks via per-screen coalescing and bounded drop-oldest queues, and restricted MCP auto-retry to read-only methods (`DisconnectedUncertain` on mutating disconnects).
- **Connectors, platform, and CI gates (`FP-2`, `FP-5`, `FP-6`):** Fixed `EndpointId` collision handling on punctuation/Unicode, added end-to-end timeouts in `t3code` WebSocket doors, fixed `MockModel` live report evaluation, retained Linux notification IDs until D-Bus `CloseNotification` succeeds, guarded piped `install.sh`, fixed `mise.toml` `cargo-deny` failure swallowing, fixed `tools/check-ownership.mjs` wildcard escaping, strengthened Rule A12 `Link::send` AST/token detection in `xtask`, and expanded `.github/workflows/verify.yml` (web build, macOS/Windows crate tests, live PostgreSQL + Valkey job).

### Security Easy-Wins Built Right Now

- **Pre-proof pin protection and object ownership (`FP-1`):** Kept tentative owner keys inside encrypted persisted `PendingRedeem` records so opening a share link never overwrites existing, verified, or revoked peer pins; prevented grant overwrite/un-muting and enforced `GrantSnapshot.expires_at`; enforced sender ownership checks on `Control::Receipt` and `Control::GrantRevoked`.
- **Complete sign-out, strict URL parsing, and web tighten/stop sync (`FP-1`):** Cleared bearer credentials, live relay sessions, login polls, and enrolled identity on sign-out; restricted plain HTTP server URLs strictly to loopback (`127.0.0.1`, `::1`, `localhost`); synced server-side mode tighten/stop notices to the local daemon immediately.
- **Tainted-turn lease binding and hook CLI (`FP-1`, `FP-3`):** Enforced `lease.ticket == params.ticket`, serialized overlapping live approvals per endpoint, decremented `turns_left` on `HookEvent::Stop`, persisted leases/rate counters, and shipped `agentchat hook <harness> <event>` (`ClientKind::Hook`, exit code `2` on Claude Code `PreToolUse` blocks).
- **Local secrets, permissions, audit integrity, and repo fence (`FP-1`, `FP-4`, `FP-6`):** Enforced `0700`/`0600` permissions on state/data dirs, `ipc.cookie`, `agentchat.db`, `FileSecretStore`, and macOS sockets (moved out of `/tmp` into private per-user space); replaced hardcoded `same_user: true` in `PortableIpc` with real peer-UID verification failing closed; wired exact-value DLP secrets into Mode 1 and Mode 2; switched `SqliteStore` audit verification to keyed HMAC-SHA256 (`audit_head_mac`) failing closed on missing keys or audit append errors; enforced empty `shared_paths` as notes-only (zero files exposed), direct handle opens, and shared per-job byte budgets in `RepoReader`; preserved escalation audit receipts on restored holds; redacted `k_auth`, `device_code`, and `bearer_token` in `Debug`.
- **Server directory, relay, and auth hardening (`FP-2`):** Stripped LAN `direct_candidates` and `transport_key` from ungranted directory responses; enforced atomic per-recipient (64 MiB / 1000 rows) and per-grant (16 MiB) mailbox quotas; canonicalized dashboard login throttle identities with an independent source-IP bucket; rate-limited `/relay/v1/ws` upgrades and capped pre-auth WebSocket sessions; added pending login `safety_number` rendering on `LinkDevice.tsx`.
- **Connector host confinement (`FP-5`):** Blocked self-declared environment marker spoofing during MCP PID binding, failed closed on unknown or errored harness states in `ConnectorHost` and OpenCode, staged immutable plugin executables with fingerprint verification, and persisted compat-feed sequence numbers and step-downs across restarts with serialized updates.

### Bigger Future Security Build-Outs Tracked

All nine larger architectural security items are tracked in [human-in-the-loop.md](../operations/human-in-the-loop.md) (`SEC-FUT-01` through `SEC-FUT-09`) so none are lost:

- **`SEC-FUT-01` (P0):** IPC caller attestation and separation of human vs agent authority (`H-005`).
- **`SEC-FUT-02` (P1):** Per-harness structured capability allowlists for tainted live turns (`H-006`).
- **`SEC-FUT-03` (P1):** Out-of-band peer safety number verification and key-change blocking UX (`H-008`).
- **`SEC-FUT-04` (P1):** Mode 2 sandboxed CLI/ACP side-helper zero-network egress and context staging (`H-009`).
- **`SEC-FUT-05` (P1):** Embedded offline root signing keys and live signed compat-feed polling (`H-004`).
- **`SEC-FUT-06` (P1):** Cryptographically signed release archives and verified `install.sh`/`install.ps1` (`H-004`).
- **`SEC-FUT-07` (P1):** Durable daily model-budget reservation/accounting and spend caps (`H-010`).
- **`SEC-FUT-08` (P1):** Device-signed LAN presence advertisements via a Ring-0 wire contract ICR.
- **`SEC-FUT-09` (P1):** Native macOS `LOCAL_PEERCRED` and Windows Named Pipe DACL/SID peer authentication (post-v1 native platforms).

### Security Items Requiring an Oracle Decision from Fitz

Seven product/security trade-offs are reserved for Fitz in [human-in-the-loop.md](../operations/human-in-the-loop.md) (`H-004` through `H-010`):

| Topic Slug | Loop ID | Question for Fitz | Recommended Option |
| --- | --- | --- | --- |
| `ipc-human-approval-authority` | `H-005` | Require OS password or biometric prompt for local approvals? | **B:** OS presence for live runs, attested tray for the rest |
| `tainted-turn-tool-policy` | `H-006` | Limit agent tools to read-only during approved live teammate turns? | **B:** Read-only by default, override per click in tray |
| `agent-shared-paths-widening` | `H-007` | Require a local tray click when an agent widens shared files? | **A:** Click required to widen paths after initial share |
| `peer-key-change-policy` | `H-008` | Pause and confirm when a teammate's device key changes? | **A:** Stop and require safety-number confirmation |
| `side-helper-model-network-policy` | `H-009` | Allow Mode 2 side-helpers to call cloud models via a broker? | **A:** Zero-network sandbox plus daemon model broker |
| `signing-key-custody-and-releases` | `H-004` | How should we sign connector hot-patches and app releases? | **A:** Two offline keys, 1-of-2, shared across feeds and releases |
| `daily-model-budget-cap` | `H-010` | What daily spending guard should cap automatic answers? | **A:** Per-device daily cap, hold extra questions over limit |

### Dismissed Findings

Four non-blocking or out-of-scope review items were dismissed:

1. **`Fable-F28` (serial inbound envelope processing):** Serial processing inside `run_background_every` preserves strict state ordering for key pinning, share handshakes, and grant updates at single-user pilot throughput without introducing ordering races.
2. **`Fable-F35` (`plugin.trust` dead-code cleanup):** P3 cleanup only; third-party process plugins are not auto-loaded in v1, and executable fingerprint enforcement is already implemented in `FP-5`.
3. **`Sol-F34` (MCP baseline PID/start-time anchor):** Intentional fallback for unknown harnesses without a native connector; all 7 pilot harnesses have dedicated connector anchors.
4. **`Astra-S14-decision` (extra macOS/Windows native peer-auth Oracle prompt):** Fitz already locked Linux-first v1 in [BUILD-BRIEF.md](BUILD-BRIEF.md); safe portable/macOS hardening shipped in `FP-6` and full native peer-auth is tracked in `SEC-FUT-09`.

## 4. Finalized Round-2 UI Rollout (`FINAL-UI-SPEC.md`)

All user-facing web portal views (`apps/server/resources/`) and the local Omarchy approvals tray popover (`crates/shell/assets/`, served by `agentchat-tray --ui-bridge`) now implement Fitz's finalized Round-2 design over the decoupled contract layer (Law L5; details in [views.md](views.md) and [server.md](server.md)):

1. **Single font and calm monochrome shell (`apps/server`):** Bundled local **Inter Variable** (`apps/server/resources/fonts/InterVariable.woff2` and `/s-assets/InterVariable.woff2`) everywhere with zero monospace/Geist Mono, light `#ffffff` default, full-width responsive layout, anchored profile and workspace popovers, and zero `Share a session` page.
2. **All finalized web pages:** Map-only **Shared sessions** landing view (`/` and `/sessions`) with tight top spacing, edge counts (`N answered`), top-right blue `Needs you` corner pill, and right-hand per-session override drawer; **Activity** table in exact `Session -> What happened -> Teammate -> Status -> When` order with content-fit widths, uniform Inter font size, colored text-only status pills, relative `When`, and a strictly read-only detail drawer; **Team directory** with `You` badge, shared session counts, and invite drawer; multi-device **Devices** view with top device+server card, alphabetical 2-column plain-checkmark Connectors, and Peer connections; **Settings** with read-only `Company server` first, radio-card `Default answering mode` second, and comfortably spaced `Notifications and tray` switches third; and **Session invitation** (`/s/{share}` + `/install`) with `App installed | Need the app`, three direct OS download buttons, and a two-step read-only company server copy walkthrough.
3. **Local Omarchy Approvals tray popover (`crates/shell`):** `agentchat-tray --ui-bridge` serves the first-party Inter-only tray popover (`GET /` and `GET /tray`) with live SSE snapshots, zero request subtext, zero server URL beside `Open Web Portal`, inline `Reply`, and a right-aligned outlined `Decline` button matching `Reply`.
