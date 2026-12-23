---
read_when: Module boundaries, Laws L1-L12, or Invariants I1-I3/U1-U12
paths: []
checks:
  - "tools/check-boundaries.mjs"
---
# Architecture Guardrails

The monorepo architecture is locked in [PLAN.md](../architecture/PLAN.md) (40 Cargo workspace members across Rings 0–4, Rust Edition 2024, `rustc 1.99.1`, Apache-2.0 open-core).

## Twelve Enforced Architecture Laws (L1–L12)

1. **L1 — Zero OS Leakage in Shared Code:** OS-specific code lives strictly in `crates/platform-{linux,macos,windows}`. Platform selection exists ONLY in `apps/daemon/src/platform_select.rs` (`daemon` feature) and `apps/tray/src/platform_select.rs` (`desktop` feature). Zero Linux crates (`ksni`, `zbus`, `dbus`, `notify-rust`, `nix`, `wayland-*`, etc.) may enter any Ring 0–2 crate or `apps/{server,cli,mcp}`.
2. **L2 — Frozen Baseline Contracts:** Ring-0 contract crates (`brand`, `protocol`, `viewmodel`, `ipc-contract`, `server-contract`), all Ring-1 crates (`platform-api`, `connector-api`, `ports`), `crates/testkit`, `xtask`, and root manifests are frozen during parallel WP-1..WP-6 builds. Changes require an ICR under `docs/architecture/icr/`.
3. **L3 — Pure Functional Security & Presentation Core:** All 9 Ring-0 crates (`brand`, `protocol`, `viewmodel`, `ipc-contract`, `server-contract`, `crypto`, `scanner`, `policy`, `presenter`) perform zero I/O, zero async, zero ambient clock/RNG reads, and compile cleanly to `wasm32-unknown-unknown` (`mise run arch:wasm`).
4. **L4 — Ports-Only Engine:** `agentchat-engine` depends solely on Ring 0–1 crates (plus `crypto`, `scanner`, `policy`, `presenter`). It never imports `store`, `transport*`, `server-client`, `connector-host`, `connectors/*`, `answering`, `shell`, or `platform-*`.
5. **L5 — Interchangeable Views Over Process IPC:** Desktop tray, notifications, review TUI, CLI, and Round-2 UI winners are IPC clients rendering `ViewSnapshot` JSON and emitting `ViewIntent`/`ActionToken`. Web views render generated `contracts.d.ts` Inertia props. Zero business logic lives in any view.
6. **L6 — Type-Enforced Custody (`Opened`, `Cleared<T>`) & Doorbell-Not-Delivery:** Only `crypto::open_envelope` mints `Opened`. Only `policy` mints `Cleared<T>`. Peer free text never enters a live harness's user-authority door: `Connector::ring` accepts ONLY `Cleared<Doorbell>` (zero free-text field).
7. **L7 — Server Blindness (True E2EE & `#fragment` Isolation):** `apps/server` (`laravel-rust 0.3.0`) stores and routes ciphertext and coarse metadata only. Its allowed workspace dependencies are strictly `{brand, protocol, crypto, server-contract}`.
8. **L8 — Asymmetric Privilege (Tighten Freely, Widen Locally):** Remote compat feeds, `.agentchat/policy.toml`, and web settings can tighten or step down immediately, but never widen capabilities or switch a share to `ReadOnlySideHelper` without local human confirmation or a signed binary release. Both dials of ICR AUTO-LIVE-001 follow the same rule: `AnsweringMode` (`Ord` = privilege, `LiveReadOnly` last) and `ActionPolicy` (`AskBeforeActions` < `AllowOwnComputers` < `AllowEveryoneHere`); the account default "Actions from my other computers" is OFF and turning it (or a session override) wider needs one local confirmation with user presence. Narrow exception for `share_session`: a clean local human turn on a non-managed-bot desktop `McpShim` (zero active lease/confined/delegated turn and no post-peer widening fence armed in the current turn) may switch its own session's `AnsweringMode` (never `ReadOnlySideHelper` or wider `shared_paths`) when the user asks.
9. **L9 — IPC Authority Separation (`ClientKind` + `ipc.cookie`):** MCP shims (`ClientKind::McpShim`) bind strictly via kernel PID (`SO_PEERCRED`), accept zero caller-session arguments, and are hard-blocked from `approval.decide`, `plugin.trust`, `share.set_mode` widening, and `share_session` widening into `ReadOnlySideHelper`, wider `shared_paths`, or during/after any peer turn until a verified `Stop`/`UserPromptSubmit` turn boundary (or `delegated_cooling_s` on unhooked harnesses). `ClientKind::McpShim` and `ClientKind::Hook` can never call `share.set_action_policy` or `account.set_action_policy`: an agent can never widen its own permissions.
10. **L10 — Single Seal/Send Call Sites & Derived Limits:** `crypto::seal_envelope` is called solely from `crates/engine/src/pipeline/outbound.rs`; `Link::send` solely from `crates/transport/src/router.rs`. Every numeric limit lives in `policy::Limits` and is justified in [limits.md](limits.md).
11. **L11 — Schema-Driven Contract Freshness:** Committed schemas and TypeScript definitions in `contracts/` and `apps/server/resources/js/types/contracts.d.ts` are generated from Rust types and checked by `mise run contracts:check`.
12. **L12 — Autonomous Agent-Managed Repository:** Never hand-edit `AGENTS.md` or `.ai/rules/index.md`; zero `CLAUDE.md` or nested `AGENTS.md` anywhere; update governing docs in the same commit as code.

## Live Wakeup Invariants (I1–I3)

- **I1 — No Hidden Turns:** Never spawn a hidden second agent process (`session/resume`, `session/load`, `session/fork`, `thread/resume`, `--conversation`, `--resume`, `--continue`) against a user's live open conversation. Enforced statically by `cargo xtask arch-check` across `connectors/**` and `crates/connector-host/**` (narrow allowlist solely for Codex ephemeral read-only `thread/fork` in `connectors/codex/`).
- **I2 — Unified Live Door:** Live cross-client MCP wakeup (`McpSessionConnector` `id = "mcp"`, `mcp.wait` / `mcp.ack` on dedicated IPC #2) is integrated directly into `ConnectorHost`'s single 6-step delivery ladder alongside native agent and host doors, with per-endpoint serialization and truthful `WakePath` reporting.
- **I3 — Confined Live Turns (AUTO-LIVE-001):** A peer request reaches a live session without an owner click ONLY through `Route::AutoLiveReadOnly` / `Route::AutoLiveAct`, which require verified proof-of-hook confinement (`GuardStatus::Enforced`) and fail closed to a hold otherwise. The one narrow exception is a registered bot of a managed Grokbot container (`GuardStatus::HostDelegated`, ICR [GROKBOT-001](../architecture/icr/GROKBOT-001.md)): its host confines the tools, `Route::AutoLiveAct` stays unreachable, and explicit clamps still hold. The confined turn starts at content release, never at doorbell time; every tool call goes through `policy::confine::evaluate_tool` (structured read allowlists, zero shell regexes in `ReadOnly`, immutable self-protection fences in every capability), and `agentchat hook` fails closed under a live `0600` confine marker when the daemon is unreachable.

## Self-Update & Rolling Compatibility Invariants (U1–U12)

Self-update and mixed-version `agentchatd` / `agentchat-mcp` / `agentchat` rolling upgrades are governed by **Invariants U1–U12** in [self-update.md](self-update.md) (enforced statically by `mise run compat:check` and path traps in [self-update-compat.md](../../.ai/rules/self-update-compat.md)): single-version lockstep (`U1`), never killing or `exec`-replacing harness-owned `agentchat-mcp` (`U2`), additive-only `IPC_VERSION = 1` with zero `deny_unknown_fields` and capability-gated response enums (`U3`), daemon-authoritative Ring-0 static `&'static str` guidance with single-pass local `frame_peer_message()` (`U4`), description-only prompt-cache-safe tool refresh (`U5`), cookie-grace + ticket-recovery restart continuity (`U6`), mechanical `SHIM_EPOCH` 3-tier restart classification (`U7`), confinement/origin/SSRF supply-chain fences (`U8`), transactional `.agentchat-old/<tx_id>/` swap + health-gate rollback (`U9`), forward-only SQLite with pre-migration snapshot (`U10`), permanent legacy bootstrap/config-embedded interfaces (`U11`), and atomic CDN publish order + dev-test isolation (`U12`).

## Five-Ring Dependency DAG

Dependencies point strictly inward (`R4 -> R3/R2 -> R1 -> R0`):

- **Ring 0 (Pure, WASM32-verified):** `brand`, `protocol`, `viewmodel`, `ipc-contract`, `server-contract`, `crypto`, `scanner`, `policy`, `presenter`.
- **Ring 1 (Traits & Ports):** `platform-api`, `connector-api`, `ports`.
- **Ring 2 (Portable Core, Adapters & Connectors):** `testkit`, `store`, `transport`, `transport-iroh`, `server-client`, `engine`, `answering`, `connector-host` (including built-in Live MCP plane), `mock-model`, `shell`, `connectors/*` (8 isolated external crates with zero cross-connector deps).
- **Ring 3 (Peer OS Platform Crates):** `platform-portable`, `platform-linux`, `platform-macos`, `platform-windows`.
- **Ring 4 (Thin Composition Roots, Server & Tooling):** `apps/daemon` (`agentchatd`), `apps/tray` (`agentchat-tray`), `apps/cli` (`agentchat`), `apps/mcp` (`agentchat-mcp`), `apps/server` (`agentchat-server` / `[lib] name = "app"`), `xtask`.

See [boundaries.md](../architecture/boundaries.md) for the mechanical Rules A1–A14 enforced by `cargo xtask arch-check` and `tools/check-boundaries.mjs`.
