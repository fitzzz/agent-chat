---
read_when: Self-update, release packaging, rolling IPC compat, or MCP restarts
paths: []
checks:
  - "tools/check-compat.mjs"
---
# Self-Update, Rolling Backwards Compatibility & Live MCP Continuity

Canonical permanent governance guide for `agentchat update`, mixed-version `agentchat-mcp` / `agentchatd` / `agentchat` compatibility, daemon restart continuity, and release publishing. Keep this guide updated in the same commit as any change to self-update, release manifests, bootstrap scripts, `SHIM_EPOCH`, or Ring-0 IPC compatibility (Law L12).

See also [architecture.md](architecture.md) (Laws L1-L12, Invariants I1-I3), [contracts.md](../architecture/contracts.md) (ICR [SELF-UPDATE-001](../architecture/icr/SELF-UPDATE-001.md)), [harness-configs.md](harness-configs.md) (per-harness MCP reload ladder), [self-update-compat.md](../../.ai/rules/self-update-compat.md) (Traps `T-U1..T-U14`), and [human-in-the-loop.md](../operations/human-in-the-loop.md) (`C-006`, `H-011`, `L-008`, `L-009`, `SEC-FUT-06`).

## 1. Permanent Version-Skew Model

Self-update in `agent-chat` MUST assume **permanent version skew**, never a clean flag-day cutover. After any upgrade, five moving parts simultaneously run different versions:

1. `agentchat` CLI and `agentchat hook` execute the newly swapped binary on the very next command or tool hook.
2. `agentchatd` runs the new binary immediately after supervisor/daemon restart.
3. Already-open `agentchat-mcp` child processes remain at their launch binary for the lifetime of the host harness session (often days in Paseo `agy acp`, `codex app-server`, or long-lived Claude Code tabs).
4. Harness dotfiles (`.claude`, `.codex`, `.gemini`, Cursor, Zed, OpenCode) reflect whatever the last `agentchat clients apply` wrote.
5. Persisted local state (encrypted SQLite `PRAGMA user_version`, `SecretStore` blobs, and `confine/` markers) reflects whatever the previous daemon wrote.

## 2. Self-Update & Rolling Compatibility Invariants (`U1-U12`)

- **U1 (Single Version Lockstep):** `apps/installer/version.txt` is the sole release version source, compiled into Ring-0 `agentchat_brand::RELEASE_VERSION` (`crates/brand/build.rs`) and Go `//go:embed version.txt`. All five binaries (`agentchat`, `agentchatd`, `agentchat-mcp`, `agentchat-tray`, `agentchat-install`) print this exact version from `--version` (never Cargo's `0.1.0`).
- **U2 (Never Kill or `exec`-Replace Running `agentchat-mcp`):** Harnesses own the stdio pipe and SEP-2663 `TaskManager` handles. `agentchatd` and `agentchat-tray` are ours and restart cleanly through their supervisor; `agentchat-mcp` and `agentchat hook` are harness-owned and must never be killed or `exec`-replaced by the updater.
- **U3 (Additive `IPC_VERSION = 1` & Legacy Enum Emission Gate):** Never bump `IPC_VERSION` or `PROTOCOL_VERSION` without explicit human approval (`H-011`). Zero `#[serde(deny_unknown_fields)]` in `crates/ipc-contract` or `crates/server-contract`. Every new field uses `#[serde(default)]` (and `skip_serializing_if` where appropriate). New enum variants on daemon-to-client types (`DoorbellKind`, `WaitResult`, `TaskState`, `ReasonCode`, `WakePath`, `Intent`, `InboxItemKind`) MUST be capability-gated for older shims (e.g. `doorbell_fallback_v1`) and downgraded cleanly when un-negotiated.
- **U4 (Daemon-Authoritative Static Ring-0 Guidance & Single-Pass Local Framing):** Mutable agent-facing advisory prose (reply summary reminders, listen hints, preambles, restart advisories, tool description copy) lives strictly as `&'static str` constants in Ring-0 `crates/policy/src/guidance.rs` (zero peer interpolation, zero server/network/compat-feed text per Laws L6/L7/L8). `InboxItem.framed_text` and `reply_text` MUST remain unframed sanitized peer text over `IPC_VERSION = 1`; `agentchat-mcp` MUST ALWAYS execute compiled Ring-0 `frame_peer_message()` locally once (preventing double-framing on `v0.100-v0.117` shims and unframed peer text against `N-1` daemons). Never attach legacy guidance to `find_peer` or `share_session` raw JSON (where unframed peer-chosen names/titles sit alongside it). Render guidance in both `content[0].text` and `structuredContent`, falling back to compiled `fallback_copy.rs` only when the daemon omits it (never duplicating both on `v0.118+`).
- **U5 (Prompt-Cache-Safe Tool Metadata Refresh):** `mcp.guidance` may override ONLY `Tool.description` strings for already-compiled tool names — NEVER tool names, `input_schema` (Law L9), `ToolAnnotations`, or `_meta["antigravity/alwaysLoad"]` (Law L8). Emit `notifications/tools/list_changed` at most once per daemon boot and ONLY after `on_initialized` when the effective description hash (`guidance_rev`) actually changed.
- **U6 (Restart Continuity Across Live Sessions):** `Daemon::run` binds the IPC socket first, then rotates `ipc.cookie` while retaining the previous valid cookie for a 10-second startup grace window (accepted ONLY when OS peer credentials prove `same_user == true`). `reconcile_on_start` rebuilds outbound `st.tickets` (for parked SEP-2663 `ask` Tasks) and inbound `st.tickets` (for queued live questions awaiting release). `daemon.shutdown` drains in-flight inline `ask(wait_s)` (returning `Submitted` ticket) and broadcasts `daemon.restarting` before closing sockets. `agentchat hook` waits up to 3 seconds when `<state_dir>/locks/self-update.lock` is active before running fail-closed marker checks.
- **U7 (Mechanical Session Restart Classification & Honest UX):** `SHIM_EPOCH` in `crates/brand` bumps ONLY when a shim-side surface/ABI change (`tools_for_park`, `INSTRUCTIONS_*`, negotiated capabilities) changes its pinned surface-ABI hash. Three session states: `none`, `recommended`, `required` (Section 5). Silent legacy shims are detected via kernel-attested `ProcessInfo.started_at_ms < receipt.installed_at_ms` (and `(deleted)` / `.old` executable path), never via caller arguments (Law L9) or doorbells (Law L6).
- **U8 (Confinement & Supply-Chain Security):** `agentchat update`, `agentchat-update`, `agentchat-install`, `agentchat uninstall`, `agentchat daemon`, `agentchatd`, `agentchat-tray`, `install/unix`, `install.ps1`, binary install paths (`.local/bin/agentchat*`, `Programs/agentchat`), and global-flag CLI invocations (`agentchat --title x approve`, `agentchat --endpoint /tmp/s update`) are hard-denied under EVERY confinement capability in `crates/policy/src/confine.rs`. Mutating `agentchat update` refuses execution whenever a live or unreadable confine marker exists and requires an interactive TTY when overriding `--server`, `--releases`, `--from`, or `--bin-dir`. Release origin is pinned in `<state_dir>/install.json` (TOFU); remote `https://` discovery may NEVER redirect or resolve to loopback `http://` or `file://`. No unattended background auto-apply before offline-key Ed25519 release signing (`SEC-FUT-06` / `H-011`).
- **U9 (Transactional Cross-Platform Swap & Health-Gate Rollback):** Serialize under `<state_dir>/locks/self-update.lock`; refuse package-managed/read-only/split installs (`channel != script` or `/usr/bin`, `/nix/store`, Homebrew Cellar, cargo `target/` unless explicitly overridden with `--bin-dir`); recover incomplete `<state_dir>/update.journal`; pre-swap smoke-test `<staged> --version`; stage on the same filesystem; move every existing binary into unique `<bin_dir>/.agentchat-old/<tx_id>/` (preventing Windows multi-update `.exe` lock failures) before renaming all staged binaries in; verify restarted daemon via `daemon.status` (`running == true` and `daemon_version == target`); auto-rollback binaries (and pre-migration DB snapshot if created) on failure; support explicit `agentchat update --rollback`; GC unlocked `.agentchat-old/*` opportunistically; use async pipe-draining subprocess execution (zero `try_wait` pipe deadlocks); and version `UpdateReport` with independent `UPDATE_CONTRACT_VERSION = 1`.
- **U10 (Forward-Only Store & Persistent State Compatibility):** SQLite migrations are forward-only (`PRAGMA user_version`); before executing any schema upgrade, `apps/daemon/src/compose.rs` snapshots `store.db.pre-v<N>.bak` so health-gate rollback can restore compatibility. `SecretStore` encrypted blobs take additive `#[serde(default)]` fields only; never re-encode an existing key incompatibly.
- **U11 (Permanent Legacy Bootstrap & Frozen Config-Embedded Interfaces):** `/install/unix`, `/install.sh`, `/install.ps1`, `/install/manifest`, `SHA256SUMS`, `version.txt`, archive names, config-embedded MCP flags (`--park background`, `--claude-channel`), and hook argv (`agentchat hook <harness> <event>`) are permanent public APIs. `agentchat-mcp` warns to stderr and ignores unknown `--flags` so rollbacks never break sessions. Post-update client drift checks always preserve opt-in `--claude-channel` and apply only via `--apply-clients` using `clients plan --json` -> `clients apply --plan-stdin --yes` CAS.
- **U12 (Atomic CDN Publish Order & Dev-Test Isolation):** Always publish archives -> `SHA256SUMS` (and `.sig`) -> `release.json` -> `version.txt` / `latest` last. Tests and autonomous agents must NEVER run mutating `agentchat update` without an isolated `--bin-dir` + mock runner/FS and must NEVER restart Fitz's live `agentchatd` or `agentchat-tray`.

## 3. Old-Binary Compatibility Matrix

| Binary / State | Behavior During & After Update | Guarantee & Verification |
| --- | --- | --- |
| `v0.100-v0.115` `agentchat-mcp` (pre-`DaemonNotice`) | Sends no `client_build`; `call_reply` prints `value.to_string()`. | Additive `ReplyResult.guidance` delivers summary reminder live; 10 s cookie grace prevents `-32000` disconnect; `DoorbellKind` gated to legacy set; peer text stays unframed over IPC so shim frames once. |
| `v0.116` `agentchat-mcp` | Same as above + compiles `InboxItemKind::DaemonNotice`. | `ReplyResult.guidance` delivers summary reminder live in text + `structuredContent`; optional `DaemonNotice` reaches `inbox`/`listen`; kernel `started_at_ms` detects staleness. |
| `v0.117` `agentchat-mcp` | Hardcodes reply reminder after `value.to_string()`. | Concise non-contradictory `ReplyResult.guidance` (harmless legacy duplication until session restart); deduplicated cleanly once restarted on `v0.118+`. |
| `v0.118+` `agentchat-mcp` vs newer `agentchatd` (`N-2..N`) | Sends `client_build` + capabilities (`daemon_guidance_v1`, `tool_catalog_v1`, `doorbell_fallback_v1`, `restarting_notif_v1`). | Renders daemon `guidance`/`preamble_*` without duplication; refreshes tool descriptions on changed `guidance_rev` with debounced `list_changed`; tolerates unknown `--flags` and unknown future result shapes after mutations. |
| `v0.118+` `agentchat-mcp` vs old `<= v0.117` `agentchatd` (`--no-restart` / rollback) | Old daemon ignores `client_build`, omits `daemon_build` & `guidance`, returns `-32601` on `mcp.guidance`. | Silently falls back to compiled `fallback_copy.rs` (equality-tested against Ring-0 catalog) and keeps single-pass local `frame_peer_message()`. |
| Parked SEP-2663 `ask` Task / background `listen` / `--claude-channel` | IPC #2 reconnects across daemon restart; old `agentchatd` releases leases. | 10 s previous-cookie grace + tolerant `parse_wait_result` on `ProgressKeepalive` (`apps/mcp/src/wake.rs`) + `-32000` retry + rebuilt outbound/inbound `st.tickets` on `reconcile_on_start` + `CODEX_SESSION_MARKER` propagation on IPC #2. |
| In-flight inline `ask(wait_s)` or idle IPC #1 | Would otherwise fail with `DisconnectedUncertain`. | `daemon.shutdown` drains `ask(wait_s)` returning `Submitted` ticket + broadcasts `daemon.restarting` so `v0.118+` IPC #1 resets cleanly before the next mutating call. |
| Confined live turn + `agentchat hook` | Hook runs NEW binary immediately after swap; fails closed if daemon down. | `daemon.prepare_restart` checks active confined turns; `agentchat hook` waits up to 3 s while `self-update.lock` is active before fail-closed marker fallback; `load_inbox` restores inbound `Ticket` so confinement starts cleanly. |
| Windows `agentchat-mcp.exe` locked across 2+ updates | Running `.exe` can be renamed on same volume but cannot be unlinked/overwritten. | Per-tx `<bin_dir>/.agentchat-old/<tx_id>/<name>` quarantine + opportunistic GC on every update; verified with a Windows locked-image `FsOps` simulator. |
| Legacy `<= v0.117` CLI / `agentchat-update` / `install.ps1` / stopped self-hosted daemon | No `update` subcommand; `state_dir/server_url` missing on `v0.117`; old `install.ps1` skipped existing installs. | Server keeps `/install/unix`, `/install.sh`, `/install.ps1` permanently; `install.sh` checks tar traversal, writes receipt + `server_url`, rewrites `agentchat-update` to `agentchat update "$@" \|\| curl ... \| sh`; `install.ps1` upgrades existing installs with SHA-256 verification; updater reads legacy `agentchat-update` `SERVER=` before falling back (never silently crossing self-hosted -> public cloud). |

## 4. Update Transaction Phases (`agentchat update`)

1. **Pre-flight & Safety Gates (fail closed):**
   - `--check` is strictly read-only: zero child process spawns, zero file writes, zero restarts.
   - Mutating runs refuse if any live or unreadable confine marker exists under `<runtime_dir>/confine/`.
   - Overrides (`--server`, `--releases`, `--from`, `--bin-dir`) require an interactive TTY (or explicit `--yes` in non-confined automation); changing release origin away from pinned `<state_dir>/install.json` always requires explicit confirmation or `--releases`.
   - Acquire exclusive `<state_dir>/locks/self-update.lock` (`File::try_lock()`).
   - Refuse package-managed, read-only, or cargo `target/` install directories (`/usr/bin`, `/nix/store`, Homebrew Cellar, `channel != script`) unless `--bin-dir` explicitly overrides.
   - Inspect `<state_dir>/update.journal` and recover any prior incomplete swap before starting a new transaction.
2. **Discovery & Origin-Hardened Manifest Fetch:**
   - Server/releases precedence: `--from` > `--releases` > pinned `install.json` `releases_origin` > `--server` / `daemon.status` IPC / `<state_dir>/server_url` / legacy `<bin_dir>/agentchat-update` `SERVER=` > `AGENTCHAT_SERVER` > `Brand::CURRENT.default_server_url`. Failure on a configured self-hosted server MUST fail closed and never silently fall through to public cloud.
   - `GET /install/manifest` enforces `contract_version == 1`. Redirects use a custom policy (max 5 hops), forbidding HTTPS->HTTP downgrades and remote `https://` -> loopback `http://` or `file://` SSRF.
   - Prefer `<releases>/release.json` (with Ed25519 signature verifier hook under domain `agentchat/v1/release-manifest` ready for `SEC-FUT-06`), falling back to `version.txt` + `SHA256SUMS`. Missing `version.txt` reports `status: "unknown"` (never blindly `update_available: true`). Refuse downgrades unless `--allow-downgrade` is passed.
3. **Download, SHA-256 Verification & Allowlisted Extraction:**
   - Verify archive SHA-256 against `release.json` / `SHA256SUMS` before unpacking.
   - Pure-Rust extraction (`miniz_oxide`) rejects path traversal, UTF-8-invalid PAX headers, multi-member gzip expansion over 512 MiB, ZIP64 sentinels (`0xFFFF`/`0xFFFFFFFF`), LFH-vs-CD mismatches, Unix/DOS/NTFS symlinks/reparse points, and any file outside the 5-binary brand allowlist (`agentchat`, `agentchatd`, `agentchat-mcp`, `agentchat-install`, optional `agentchat-tray`).
4. **Same-FS Staging & Pre-Swap Smoke Gate:**
   - Stage into `<bin_dir>/.agentchat-stage-<pid>-<nonce>/` (same filesystem so renames are atomic).
   - Copy executable permissions from `current_exe()` (zero `std::os::` tokens, Rule A6).
   - Execute `<staged_agentchat> --version` and `<staged_agentchatd> --version` (3 s timeout, closed stdin) and assert both report the expected target release version before touching any live binary.
5. **Two-Phase Swap & Receipt:**
   - Record transaction in `<state_dir>/update.journal`.
   - Move every existing binary into `<bin_dir>/.agentchat-old/<tx_id>/<name>`, then rename every staged binary into `<bin_dir>/<name>`. On any error, atomically restore the entire previous set.
   - Write `<state_dir>/install.json` receipt (`channel`, `bin_dir`, `releases_origin`, `server_url`, `current`, `previous`, `installed_at_ms`, `binaries`), rewrite recognized legacy `<bin_dir>/agentchat-update` wrappers to `exec "<bin_dir>/agentchat" update "$@"`, and opportunistically GC unlocked older `.agentchat-old/*` directories.
6. **Supervisor-Aware Graceful Restart & Health Gate (unless `--no-restart`):**
   - Call `daemon.prepare_restart` + `daemon.shutdown` over JSON-RPC (`-32601` falls back cleanly for `<= v0.117` daemons).
   - On Linux, use `systemctl --user restart agentchatd` ONLY when the user unit's `ExecStart` matches the managed `bin_dir`; otherwise perform graceful shutdown + detached spawn. On macOS/Windows, use graceful `daemon.shutdown` + detached spawn (never blind `taskkill /F` unless graceful shutdown times out; never pretend uncreated LaunchAgent/Scheduled Task services restarted the daemon).
   - Poll `daemon.status` up to 10 s asserting `running == true` and `daemon_version == target` (gracefully reporting `restart_pending` for older daemons that omit `daemon_version`). On crash or health-gate failure, auto-rollback binaries (and pre-migration `store.db.pre-v<N>.bak` if created) and restart the previous daemon.
7. **Post-Update Client Drift Check & Report:**
   - Run read-only `clients list --json` + `clients plan --json` (preserving opt-in `--claude-channel`) using async pipe-draining `tokio::process::Command` (`wait_with_output`) and surface `config_drift`, `connected_shims`, `restart_advisory`, and `verification_level` in `UpdateReport` (`UPDATE_CONTRACT_VERSION = 1`).
   - Mutate harness configs ONLY when `--apply-clients` is passed, piping `clients plan --json` byte-for-byte into `clients apply --plan-stdin --yes --json` (CAS).

## 5. Three-Tier Session Restart Classification & Honest UX

`HelloResult.daemon_build.restart_level` (computed from `ClientBuildInfo.shim_epoch` vs `MIN_RECOMMENDED_SHIM_EPOCH` / `MIN_REQUIRED_SHIM_EPOCH`, plus kernel-attested `ProcessInfo.started_at_ms < install.json.installed_at_ms` for silent legacy shims) classifies every connected MCP session into exactly one tier:

| Tier | Condition | Behavior & User Notice |
| --- | --- | --- |
| `none` | Daemon-only fix, guidance/description refresh, or `shim_epoch >= MIN_RECOMMENDED_SHIM_EPOCH`. | Live immediately after daemon restart. Say nothing to the user; zero nag banners. |
| `recommended` | `MIN_REQUIRED_SHIM_EPOCH <= shim_epoch < MIN_RECOMMENDED_SHIM_EPOCH` (or legacy shim missing a non-breaking capability). | Session keeps working normally. Show a calm badge in `agentchat update`, `agentchat doctor`, tray, and web with the harness-specific reload command from [harness-configs.md](harness-configs.md). Never interrupt active turns. |
| `required` | `shim_epoch < MIN_REQUIRED_SHIM_EPOCH` (raising `MIN_REQUIRED_SHIM_EPOCH` requires human approval `H-011`). | Emit a calm one-time notice (`InboxItemKind::DaemonNotice` on `v0.116+` shims, plus `update`/`doctor`/tray/web) with the exact reload step for that harness. |

## 6. Release Process & Pre-Publish Rehearsal Checklist

Every release MUST complete these steps in exact order:

1. **Version Bump:** Increment `apps/installer/version.txt` by `+0.001` (`0.117` -> `0.118`, no leading `v`, single line). Confirm all 5 binaries build with identical `--version` output (`U1`).
2. **Compatibility & Full Verification Gate:**
   - Run `mise run compat:check` (`tools/check-compat.mjs --self-test` + frozen `v0.117` schema diff + zero `deny_unknown_fields` + `IPC_VERSION=1`/`PROTOCOL_VERSION=1` + `version.txt`).
   - Run `mise run verify` (all gates green, zero code/doc drift, `AGENTS.md` <= 8,000 bytes).
   - Check whether `SHIM_EPOCH` changed; raising `MIN_REQUIRED_SHIM_EPOCH`, bumping `IPC_VERSION` / `PROTOCOL_VERSION`, or enabling unattended auto-apply requires explicit Fitz sign-off (`H-011`).
3. **Isolated Local Rehearsal (never touch live `~/.local/bin` or live `agentchatd`):**
   - Rehearse `agentchat update --from <staging-dir> --bin-dir <tmp-bin> --no-restart --json` and `--rollback` against a throwaway directory, verifying `install.json`, `.agentchat-old/<tx_id>/`, and `--version` outputs.
4. **Atomic CDN / Release Publish Order (`U12`):**
   1. Upload platform archives (`agentchat-<os>-<arch>.tar.gz`, `agentchat-windows-<arch>.zip`).
   2. Upload `SHA256SUMS` (and detached signature `.sig` once `SEC-FUT-06` is active).
   3. Upload `release.json` (`ReleaseManifest`).
   4. Upload `version.txt` (and move `latest` pointer) **LAST** so no client ever observes a new version before its archives and checksums are live.
5. **Post-Publish Smoke Check:** Run read-only `agentchat update --check --json` against the published release origin and verify `status`, target version, and checksum metadata match.
