---
read_when: Harness configs, MCP/hook setup, reload ladder, doctor, or schemas
paths:
  - "apps/cli/src/clients.rs"
  - "apps/installer/**"
  - "connectors/upstream-schemas/**"
checks: []
---
# Harness Configuration, Hook & Schema Conventions

Canonical living guide for reading, validating, and mutating third-party AI harness configurations, lifecycle hooks, and ACP/host descriptors in Agent Chat. Keep this document updated in the same commit as any change to `apps/cli/src/clients.rs`, `apps/cli/src/hookwire.rs`, `apps/mcp/`, `connectors/*`, or [connectors/upstream-schemas/README.md](../../connectors/upstream-schemas/README.md) (Law L12).

See also [architecture.md](architecture.md) (Laws L1-L12), [self-update.md](self-update.md) (Invariants U1-U12, 3-tier session restart states), [boundaries.md](../architecture/boundaries.md) (Rules A1-A14), [connectors.md](../architecture/connectors.md), [connector-gotchas.md](../../.ai/rules/connector-gotchas.md), and [human-in-the-loop.md](../operations/human-in-the-loop.md) (`SEC-FUT-05`, `H-003`, `H-011`).

## 1. Prime Directive: Radical Honesty About Provenance & Version Sensitivity

1. **NEVER assume a harness config format, path, CLI flag, or hook wire schema is fixed or universal.** Harnesses ship daily (Antigravity shipped 24 releases in 30 days; Claude Code shipped 23+ patches in 5 weeks; OpenCode v2.5.1 broke v1 REST routes and changed its native MCP container key).
2. **Probe before assuming.** Before mutating a harness file or claiming a capability, probe the installed binary version (shim-safe) and inspect the existing file structure without logging secret values.
3. **Label every claim honestly with provenance:**
   - `verified_live`: Confirmed end-to-end against a real installed binary (hermetic round-trip write/read-back or live API/hook execution) on the stated OS and version.
   - `verified_binary`: Confirmed by inspecting a real installed binary (`--version`, `--help`, schema export, embedded docs/strings), without a full live round-trip.
   - `verified_docs`: Derived from upstream documentation or repository code only; not tested against a real binary on this OS.
   - `unverified`: Harness not installed or surface not exercised on the target OS. Must never be presented as verified in UI, docs, or `doctor`.
4. **Preserve what you do not own.** Unknown top-level keys, sibling MCP servers, other owners' hooks, user comments, trailing commas, key ordering, indentation, line endings, BOM state, symlinks, and file permissions belong to the user.
5. **Fail closed on unknown schemas.** If a file has a non-object root, unexpected container type, unsupported encoding (such as UTF-16), unparseable syntax, or an unrecognized newer major schema, refuse to mutate it, leave every byte untouched, and print an actionable diagnostic plus the exact manual snippet.

## 2. Harness & Host Matrix (Verified Versions, Provenance & Known Variations)

Last host verification: **2026-12-11 (Linux x86_64, Omarchy)** (including live `agy 1.5.24` Paseo `agy acp` dogfood verification). All macOS and Windows native runtime paths remain `unverified` until exercised on those OSes unless noted otherwise.

| System | Verified Version(s) | Provenance | Primary Config / Surface | Format & Mode | Env / Flag Overrides & Known Variations |
| --- | --- | --- | --- | --- | --- |
| Antigravity (`agy`) | `1.5.24` (`verified_live` inside Paseo `agy acp`, 2026-12-11); `1.5.27`, `1.5.28` (`verified_binary`, 2026-12-10) | `verified_live` (`1.5.24` Paseo `agy acp` MCP loading & upgrade recovery) / `verified_binary` (`1.5.28` config shape + changelog + CLI help) | Global MCP `~/.gemini/config/mcp_config.json`; hooks `~/.gemini/config/hooks.json` (owner-keyed `"agentchat"`); workspace `.agents/hooks.json` (`.agents/mcp_config.json` is `unverified`) | JSONC runtime (`//`, `/* */`, trailing commas) / strict JSON in `agy mcp` CLI; live mode `0600` | `--gemini-dir`, `--app-data-dir`, `ANTIGRAVITY_GEMINI_DIR`, `ANTIGRAVITY_CONFIG_REL_DIR`, `ANTIGRAVITY_APP_DATA_DIR`. Legacy pre-migration path `~/.gemini/antigravity/mcp_config.json` and legacy `"hooks"` wrapper. **Live-verified MCP & security version gates:** (1) `<=1.5.24` inside Paseo (`agy acp`) fails to load eager/`_meta["antigravity/alwaysLoad"]` MCP tools (`ask`, `close_session`, `inbox`, `reply`, `listen`) into either direct declarations (`mcp_agent-chat_*`) or `call_mcp_tool` (`Lazy:`): only non-eager tools load, and calling an eager tool fails with `tool <name> is not enabled for server agent-chat`; (2) editing `mcp_config.json` (including temporary `"eager": false` overrides) does NOT hot-reload eager tools into an already-running `agy` / `agy acp` process; fix is `agy update` (`>=1.5.27`), `agentchat clients apply --enable agy --yes`, and restarting/opening a fresh session; (3) `<1.5.25` blocks every matching tool call on hook error (`>=1.5.25` fails OPEN on non-zero exit/timeout/bad JSON); (4) `<1.5.27` silently allowed `PreToolUse` `deny` on tools without static permission resources (`>=1.5.27` enforces deny). Default hook timeout 30s. `agy mcp add` cannot express `timeoutSeconds`/`tools.listen`. |
| Claude Code (`claude`) | `2.1.341` | `verified_live` (`claude mcp add-json` hermetic) / `verified_binary` (flags, live shapes) | MCP `~/.claude.json` (`mcpServers`); hooks `~/.claude/settings.json` (`hooks`); workspace `.mcp.json`, `.claude/settings.local.json` | JSON; live mode `0600`; `~/.claude.json` is ~1.2 MB and actively rewritten by running sessions; `settings.json` frequently symlinked | `CLAUDE_CONFIG_DIR` relocates `.claude.json` and `settings.json`. Prefer `claude mcp add-json --scope user` or locked CAS surgical edit. `disableAllHooks` and `allowManagedHooksOnly` can silently disable user hooks. Project `.mcp.json` requires user approval (`Pending approval`). `--dangerously-load-development-channels` and SEP-2663 MCP Tasks GA remain version-sensitive (`unverified` long-term stability). |
| Codex (`codex`) | `0.175.0` | `verified_live` (`codex mcp` hermetic + `features list`) / `verified_binary` | MCP `$CODEX_HOME/config.toml` (`[mcp_servers.agent-chat]`); hooks `$CODEX_HOME/hooks.json`; workspace `.codex/{config.toml,hooks.json}` | TOML with `#` comments & inline tables (`0600`, frequently symlinked); JSON hooks (`0600`) | `CODEX_HOME` (users may maintain multiple Codex homes). `hooks` feature is `stable: true` in `0.175.0` (earlier versions feature-gated; cutoff `unverified`). `mcp_2026_07_28` and `non_prefixed_mcp_tool_names` are under development (`false` in `0.175.0`). **Critical:** `config.toml` stores positional trust hashes `hooks.state."<abs_hooks_path>:<event>:<group_idx>:<handler_idx>".trusted_hash`; always edit hooks in-place without shifting array indices. `PreToolUse` rejects `permissionDecision: "allow"|"ask"` and `updatedInput`. Prefer `codex mcp add/remove` or `toml_edit`. |
| OpenCode (`opencode`) | `2.5.1` (CLI + binary inspection) | `verified_live` (`opencode mcp add --global`, `debug paths`) / `verified_binary` (v2 routes, timeout) | Global `$XDG_CONFIG_HOME/opencode/{opencode.jsonc,opencode.json,config.json}` (highest precedence: `opencode.jsonc`); workspace `{opencode.jsonc,opencode.json,.opencode/opencode.jsonc}`; HTTP `opencode serve` | JSONC (`//`, `/* */`, trailing commas accepted via `jsonc-parser`); live mode `0644` | `OPENCODE_CONFIG`, `OPENCODE_CONFIG_DIR`, `OPENCODE_CONFIG_CONTENT`, `OPENCODE_CONFIG_PROJECT_DISABLE`. Uses XDG `~/.config/opencode` on Linux/macOS (Windows XDG behavior is `verified_binary` string, `unverified` on live Windows). **Critical 2.x changes:** (1) `opencode mcp add --global` writes `mcp.servers.<name>` (legacy `mcp.<name>` is normalized by a shim); (2) `McpLocalConfig.timeout` defaults to `5000` ms (kills 25s `ask` calls unless `"timeout": 60000`+ is set); (3) `opencode mcp` has `list|add|auth|logout` (NO `remove`); (4) `opencode serve` v2 removed `/doc`, `/session/status`, `prompt_async` and moved to `/openapi.json` & `/docs` + `/api/session/*`; (5) `opencode --version` opens its log file and fails if `XDG_DATA_HOME` is read-only. No hooks installed. |
| Cursor (`cursor` / `cursor-agent`) | `cursor-agent 2026.12.10-878bda3` (GUI `cursor` absent) | `verified_binary` (`cursor-agent` CLI) / `unverified` (Cursor IDE GUI & hooks) | MCP `~/.cursor/mcp.json` and `.cursor/mcp.json` (`mcpServers`); CLI config dir `$CURSOR_CONFIG_DIR` > `$XDG_CONFIG_HOME/cursor` > `~/.cursor` | JSONC (`jsonc-parser`) | Date-based version string (`YYYY.MM.DD-<sha>`): NOT semver. Detect both `cursor-agent` and `cursor`. CLI requires approval (`cursor-agent mcp enable agent-chat` or `--approve-mcps`). Cursor hooks use distinct events (`beforeSubmitPrompt`, `beforeShellExecution`, `beforeMCPExecution`, `afterFileEdit`, `stop` -> `followup_message`), NOT Claude's `PreToolUse`; do not install hooks until live-verified. |
| Zed (`zed` / `zeditor`) | None installed on host | `unverified` (all claims need live verification) | Linux/macOS `$XDG_CONFIG_HOME/zed/settings.json` (`~/.config/zed/settings.json`); Windows `%APPDATA%\Zed\settings.json`; workspace `.zed/settings.json` | JSONC (`//` comments and trailing commas by default) | Arch/Omarchy packages binary as `zeditor` (detect both `zed` and `zeditor`). `etcetera::choose_base_strategy().config_dir()` returns XDG on Linux/macOS and `%APPDATA%` on Windows, matching Zed. `context_servers` schema evolved across releases (nested `command: {path, args}` vs flat `source: "custom"` + `command`/`args`); inspect existing entries and refuse to clobber unrecognized shapes. |
| Gemini CLI (`gemini`) | `0.64.0` (direct mise install; PATH shim inactive) | `verified_binary` (`--help`, `mcp --help`, bundled docs) / `unverified` (live hook execution) | Global `$GEMINI_CLI_HOME/.gemini/settings.json` (`~/.gemini/settings.json`); workspace `.gemini/settings.json`; system `GEMINI_CLI_SYSTEM_SETTINGS_PATH` | JSONC (`//` comments accepted, trailing commas rejected in `0.64.0`) | **Completely separate from Antigravity (`agy`)** despite sharing `~/.gemini/`. NEVER alias `gemini` to `agy` hooks: Gemini CLI uses `BeforeTool`, `AfterTool`, `BeforeAgent`, `AfterAgent`, `BeforeModel`, `SessionStart`, `SessionEnd`. ACP flag changed from deprecated `--experimental-acp` to `--acp` in `0.64.0`. `gemini mcp add --scope user` keeps comments but writes `0644`. |
| Paseo (`paseo`) | `0.20.3` (Linux) | `verified_live` (Linux headless CLI) / `unverified` (macOS, Windows) | Host CLI only (no user config edits); `$PASEO_HOME/paseo.pid` (`~/.paseo`, `0700`) | JSON stdout; CLI args | Always canonicalize and prefer bundled headless `<appdir>/resources/bin/paseo` over Electron `AppRun` (gotcha G-C2). Pass `PASEO_HOME` in connector `CLI_ENV` allowlist so CLI and PID fallback target the same home. Use `ls -g --json` and `send --behavior steer --no-wait --json`. |
| Herdr (`hc` / `herdr`) | `hc 0.1.23` (`herdr 0.9.3-fast-api...`) | `verified_live` (`hc schema` OpenRPC 1.3.2) | Host OpenRPC over `HC_TERMINAL_SOCKET` (`HC_TERMINAL_ID` > `HERDR_PANE_ID`) | OpenRPC JSON | Key protocol compatibility on `hc` (`hello` version/methods), not legacy `herdr` prerelease banner. Do not pass `"if": "idle"` to `terminal.send` (gotcha G-C3). |
| T3 Code (`t3` / `t3code`) | None installed on host | `unverified` (`preview = true`, fixture-first) | Host loopback WS `ws://127.0.0.1:3773/ws` + `<state_dir>/t3code/token` + `T3CODE_THREAD_ID` | WebSocket JSON-RPC | Pending spike S-5 live verification. Binary vs connector naming (`t3` vs `t3code`) must stay reconciled once installed. |
| ACP Agents | `agy 1.5.28`, `gemini 0.64.0`, `opencode 2.5.1`, `crush 1.0.0`, `pi 1.9.0`; `goose`/`claude-code-acp` absent | Mixed (`verified_binary` for installed; `unverified` for absent & live handshakes) | `connectors/acp/connector.toml` + `agent-client-protocol 5.7.0` (`v1`) | JSON-RPC stdio | Verified flags: `agy acp --stdio`, `gemini --acp` (`--experimental-acp` deprecated), `opencode acp`. **Broken in shipping binaries:** `crush 1.0.0` has NO `acp` command; `pi 1.9.0` has NO `--acp` flag (use native `pi mcp` instead). |

### 2.1 Live Incident Record: Antigravity `<= 1.5.24` in Long-Lived Paseo (`agy acp`) Sessions

**Provenance:** `verified_live` (2026-12-11, Linux x86_64, Omarchy, `agy 1.5.24` running inside Paseo `agy acp` since Dec 4).

- **Failure mode (false-positive share, then messaging blackout):**
  1. Real users routinely keep many (e.g. 20) long-running agent sessions open in Paseo (`agy acp`), and the installer Go Live screen tells them to paste `"Share this session on Agent Chat."` into an open agent.
  2. Because `share_session` does not set `_meta["antigravity/alwaysLoad"]`, it hot-loaded via `call_mcp_tool` into the existing `agy 1.5.24` Paseo session and **succeeded**, returning a live share link (creating a false positive).
  3. When a teammate connected and sent a message, the wake hook fired cleanly, but all 5 eager/`_meta["antigravity/alwaysLoad"]` tools (`ask`, `close_session`, `inbox`, `reply`, `listen`) appeared in **neither** direct tool declarations (`mcp_agent-chat_*`) **nor** `Lazy:`, so `call_mcp_tool("agent-chat", "inbox")` failed with verbatim error: `tool inbox is not enabled for server agent-chat`.
  4. Editing `~/.gemini/config/mcp_config.json` (including temporary `"eager": false` overrides) did **not** hot-reload eager tools into the running `agy 1.5.24` ACP process.
- **Permanent MCP mitigation (Stated by Fitz, `p-17-agy-alwaysload-mcp-tools` -> Option A, 2026-12-11):** `agentchat-mcp` now sets `_meta["antigravity/alwaysLoad"] = true` ONLY on `listen` (so background wakeups stay active), while `ask`, `close_session`, `inbox`, and `reply` load on demand like `share_session` and `connect` (saving prompt tokens on non-Agent-Chat sessions and avoiding older Antigravity eager-tool drops).
- **Verified Paseo recovery procedure (do NOT tell users to close Paseo Desktop or abandon open sessions):**
  Verified against Paseo's `runAcpProvider` (`antigravity-provider/server/provider.ts`) and official Paseo docs (`https://paseo.sh/docs/supported-providers/antigravity.md`, `https://paseo.sh/docs/troubleshooting.md`):
  1. Run `agy update && agentchat clients apply --enable agy --yes` (upgrades `agy` to `>= 1.5.27` and overwrites any stale/temporary overrides back to the canonical `agent-chat` entry). On Linux systems where `agy` is installed system-wide in `/usr/bin` (e.g. Arch/Omarchy package), bare `agy update` fails with `Error: directory /usr/bin is not fully accessible (readable: true, writable: false)`; update via the OS package manager (`yay -S "$(pacman -Qqo /usr/bin/agy)"`) or `sudo agy update` instead.
  2. In Paseo: **Settings -> Providers -> Antigravity -> Refresh** (confirm the updated `agy` version in **Diagnostic report**).
  3. When no agents are mid-turn, run `paseo daemon restart` (or **Settings -> Host -> Daemon -> Restart daemon**); Paseo reconnects clients automatically and restores Antigravity conversation history via ACP `session/load` when chats reopen.

### 2.2 Per-Harness MCP Reload Ladder (After `agentchat update`)

Under [self-update.md](self-update.md) (`U2`, `U7`), `agentchat update` NEVER kills or `exec`-replaces running `agentchat-mcp` children. Most upgrades (`restart_level = none`) take effect live via the restarted `agentchatd`. When a session is reported as `recommended` or `required` (or after `--apply-clients`), use the least-disruptive verified reload step for that harness:

| Harness / Host | Reload Step to Spawn Fresh `agentchat-mcp` | Provenance |
| --- | --- | --- |
| **Antigravity (`agy`) standalone** | Open a fresh session or restart the `agy` process (editing `mcp_config.json` does not hot-reload eager tools into an active process). | `verified_live` (`1.5.24`, Linux) |
| **Antigravity inside Paseo (`agy acp`)** | Wait until no agents are mid-turn, then run `paseo daemon restart` (or **Settings -> Host -> Daemon -> Restart daemon**); Paseo restores sessions via ACP `session/load`. | `verified_live` (`paseo 0.20.3`, Linux) |
| **Claude Code (`claude`)** | Run `/mcp` inside the session and reconnect `agent-chat` (or restart the tab if `SHIM_EPOCH` changed startup flags). | `verified_docs` (`2.1.341`, live `/mcp` reconnect reload `unverified` across all OSes) |
| **Codex (`codex` / `codex app-server`)** | Restart the Codex session; if shared `codex app-server` owns `agentchat-mcp`, restart the Codex app-server / TUI when idle. | `verified_binary` (`0.175.0`, live hot-reload `unverified`) |
| **OpenCode (`opencode`)** | Restart the `opencode` TUI / `opencode serve` process so it spawns the updated `agentchat-mcp`. | `verified_docs` (`2.5.1`, live MCP hot-reload `unverified`) |
| **Cursor (`cursor` / `cursor-agent`)** | Toggle `agent-chat` off/on in **Settings -> MCP** (IDE) or start a new `cursor-agent` session (CLI). | `unverified` (GUI IDE absent on host) |
| **Zed (`zed` / `zeditor`)** | Restart the `agent-chat` context server in Zed's Assistant panel or restart Zed. | `unverified` (not installed on host) |
| **Gemini CLI (`gemini`)** | Restart the `gemini` CLI session (or run `/mcp refresh` if supported by the installed release). | `unverified` (live reload not exercised) |

Post-update drift checks in `agentchat update` run read-only `clients list --json` + `clients plan --json` (preserving opt-in `--claude-channel` whenever already configured), derive concise plain-English `change_reasons` shown beneath `! Clients`, and mutate harness configs via `clients apply --plan-stdin --yes --json` CAS ONLY when `--apply-clients` is explicitly passed or when a human confirms the interactive TTY inline `[Y/n]` prompt (non-TTY, `--json`, `--check`, and `--yes` never block on stdin; `U11`). Both `agentchat update` and `agentchat doctor` print the per-harness reload hint above whenever stale/outdated connected shims are detected. Any future value-bearing `agentchat-mcp` CLI flag written into harness configs MUST use `--flag=value` syntax so rolling back to an older `agentchat-mcp` binary warns and ignores the unknown flag without misparsing adjacent arguments (`U11`).

## 3. Safe Config Parsing & Mutation Rules (Mandatory Invariants)

Every config reader, planner, mutator, and diagnostic check MUST obey all 12 rules below:

1. **Single Parser Parity (`setup` == `doctor` == `--remove`):** One shared document loader returns an explicit classification (`Missing`, `Empty`, `Parsed`, `InvalidSyntax`, `UnsupportedEncoding`, `WrongRoot`, `DanglingSymlink`, `Unreadable`). `setup` and `doctor` must NEVER disagree on 0-byte files, whitespace-only files, UTF-8 BOMs, comments, or non-object roots.
2. **0-Byte, Whitespace, BOM, Encoding & EOL Handling:**
   - Treat 0-byte and whitespace-only files (after stripping optional UTF-8 BOM `\u{FEFF}`) identically as `Empty` (valid empty root for `setup`; non-error "not configured" in `doctor`).
   - Detect and reject UTF-16LE/BE (`0xFF 0xFE` / `0xFE 0xFF`) and invalid UTF-8 with an explicit encoding diagnostic; never transcode or overwrite.
   - Detect and preserve dominant line endings (`\r\n` vs `\n`), BOM presence, indentation style, and trailing newline state.
3. **Lossless Surgical JSONC Editing (No Whole-File `serde_json` Rewrite):**
   - Harnesses that accept JSONC (`agy` runtime, OpenCode, Cursor, Zed, Gemini CLI) legally contain `//` comments, `/* */` comments, and trailing commas.
   - Use span-preserving surgical edits touching ONLY Agent Chat's owned subtree so unrelated comments, formatting, key order, arbitrary-precision floats, and `\uXXXX` escapes stay byte-identical.
   - Explicitly enable `serde_json`'s `preserve_order` feature in `apps/cli/Cargo.toml` so map order never varies between standalone `-p agentchat-cli` and `--workspace` builds.
4. **Lossless TOML Editing (`toml_edit`):**
   - NEVER round-trip `~/.codex/config.toml` through `toml::Table` + `toml::to_string_pretty`. Always use `toml_edit::DocumentMut` to mutate only `doc["mcp_servers"]["agent-chat"]`, preserving `#` comments, section order, multi-line strings, and inline tables.
5. **Prefer Native Harness CLIs Where Verified:**
   - When a verified harness CLI cleanly owns locking/format/migrations (`claude mcp add-json --scope user`, `codex mcp add/remove`, `gemini mcp add/remove`, `opencode mcp add --global`), prefer delegating or matching its exact native schema. Fall back to surgical file edits only where the native CLI lacks required fields (such as `agy`'s `timeoutSeconds`/`tools.listen`) or is absent (hooks files, `opencode` removal).
6. **Symlink Preservation (Dotfiles, Stow, Chezmoi, Nix / Home-Manager):**
   - Inspect `std::fs::symlink_metadata` (`lstat`) before every read or write; never rely on `Path::exists()` alone.
   - Resolve symlink chains via `read_link` (bounded to 40 hops for cycle protection).
   - **Writable symlink:** create the temporary file in the **resolved target's parent directory** (same filesystem, no `EXDEV`), copy permissions, `sync_all()`, and `rename` onto the resolved target so the symlink stays intact. Surface `via symlink -> <target>` in the plan.
   - **Dangling symlink:** refuse with an explicit error; NEVER treat as `(new file)`.
   - **Read-only / Nix store target (`/nix/store/...`, `readonly`, unwritable parent):** refuse cleanly without breaking the symlink, and print the exact manual snippet for the user's dotfile/Nix source.
7. **Permissions & Secret Hygiene (Honoring Rule A6):**
   - Preserve exact permissions on replacement via portable `std::fs::metadata(&real_target)?.permissions()` + `std::fs::set_permissions(&tmp_path, perms)` BEFORE `rename` (zero `std::os::` tokens, compliant with Rule A6 in `apps/cli`). Existing `0600` configs MUST stay `0600`.
   - When future shared file-I/O moves behind a `platform-api` port (`platform-{linux,macos,windows}`), create brand-new secret-bearing config files atomically at `0600` (`O_CREAT | O_EXCL`) and refuse files owned by another UID.
   - **NEVER dump full file contents to stdout, stderr, logs, or `Debug` output.** `render_diff` and `--json` plans must emit ONLY redacted, subtree-scoped structural deltas covering Agent Chat's own keys/hooks.
8. **Atomicity, Concurrency, Locking & Backup Hygiene:**
   - Create temp files exclusively (`OpenOptions::new().write(true).create_new(true)`) with PID + counter + random hex nonce; call `file.sync_all()` before `rename`; clean up temp files on every error path.
   - Acquire a portable advisory lock (`std::fs::File::lock()`, stable since Rust 1.89) under `<state_dir>/locks/<sha256(real_path)>.lock` so dotfile repos stay clean.
   - Record `before_sha256` at plan time and verify compare-and-swap under the lock before commit; abort with a stale-plan conflict if a running harness (such as Claude Code mutating `~/.claude.json`) changed the file during review.
   - Store timestamped backups and transaction manifests under `<state_dir>/backups/<tx_id>/`, never as overwritten `<file>.bak` siblings inside `~` or Git dotfile directories. Roll back all earlier files in a multi-file transaction if a later file fails.
9. **In-Place Hook Updates & Exact `--remove` Inverse:**
   - Update Agent Chat hook objects IN PLACE at their existing array/group index (never `retain` + `push`, which shifts indices and invalidates Codex's positional `trusted_hash` entries).
   - `--remove` on an unconfigured or 0-byte file MUST perform zero filesystem writes (never insert empty `mcpServers: {}` or `hooks: {}`).
   - Remove ONLY Agent Chat's own hook command object inside a shared matcher group (never delete sibling user hooks); prune empty containers/files only when Agent Chat created them (tracked via `<state_dir>/harness-install.json`).
   - Derive owner markers and binary names from `Brand::CURRENT` (`brand.toml`), while still recognizing legacy `"agentchat"` / `"agent-chat"` entries during migration and removal.
   - Respect harness-native disable flags (`disabled: true`, `enabled: false`) instead of silently re-enabling them.
10. **Shim-Safe Detection & Version Probing:**
    - NEVER treat `which::which(bin).is_ok()` as proof of an installed harness (`mise`, `asdf`, `volta` shims exist on `PATH` even when inactive, e.g. `gemini` on this host exits 1).
    - Run `<bin> --version` with `Stdio::null()` stdin and a short timeout (2s). **Critical `mise` caveat:** do NOT scrub `HOME`/`XDG_STATE_HOME` when executing a `mise` shim/command-wrapper, or `mise` will fail with a config-trust error or hang on an interactive trust prompt.
    - Check all known binary aliases (`agy`/`antigravity`, `cursor`/`cursor-agent`, `zed`/`zeditor`) and honor all verified env overrides (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`, `CURSOR_CONFIG_DIR`, `OPENCODE_CONFIG`, `OPENCODE_CONFIG_DIR`, `ANTIGRAVITY_GEMINI_DIR`, `ANTIGRAVITY_CONFIG_REL_DIR`).
11. **Hook Runtime Fail-Safety & Cross-OS Quoting:**
    - Verified harnesses (`agy`, `claude`, `codex`) MUST ALWAYS exit `0` with harness-valid JSON, even on UTF-8 BOM, malformed JSON, or oversized stdin (checking live confine markers to fail closed during active peer turns and allow otherwise).
    - Set explicit hook handler timeouts safely above `HOOK_IPC_TIMEOUT` (28s), e.g. `timeout: 35` (agy defaults to 30s), while preserving any existing user-configured integer `timeout >= 35` on `agy`, `claude`, and `codex` (never lowering a higher user timeout).
    - Quote hook binary paths per `ctx.os` (POSIX single quotes `'...'` escaping `'` as `'\''` on Linux/macOS to prevent `$` and backtick expansion; safe Windows quoting on Windows; reject newlines/control characters).
12. **Doctor Intent & Cross-File Coherence:**
    - `doctor` must inspect ALL 7 harnesses using the shared parser, verify configured binary paths still exist on disk, check version-vs-schema compatibility (e.g. warn if `agy < 1.5.27`), and NEVER fail on an unconfigured harness simply because other tools wrote entries into `hooks.json` or after a clean `--remove`.

## 4. Architecture Rule: Charm Go Installer & Post-Install Editing

**Single source of truth in Rust; zero config logic in Go or shell (Law L5).**

- The **Charm Go installer** (`apps/installer/`, binary `agentchat-install`) and any post-install harness picker or tray configurator MUST be thin views over the installed `agentchat` binary's versioned JSON CLI:
  - `agentchat status --json`: current daemon/server/connection state plus `default_server_url` (exits 0 with `running: false` if daemon is not started yet).
  - `agentchat setup [--server <url>] [--no-browser] --json`: interactive TTY-on-stdin sign-in streaming flushed NDJSON events (`already_signed_in`, `connecting`, `browser_opened`, `signed_in`, `error`) and auto-starting `agentchatd`.
  - `agentchat settings show --json`, `agentchat settings own-computer-actions <on|off> --json`, and `agentchat settings workspace-only-reads <on|off> --json`: read and mutate the real local safety toggles (mutators require real stdin TTY under Law L9).
  - `agentchat clients list --json [--workspace]`: shim-safe detection, probed versions, provenance/schema match, symlink/mode/writable metadata, current install state.
  - `agentchat clients plan --enable <ids> --disable <ids> [--workspace] [--claude-channel] --json`: redacted subtree-only structural diff, `before_sha256`, symlink badges, Nix/read-only blockers + copyable manual snippets, per-edit version `warnings` + optional `fix_command`, post-install approval notices, and top-level `restart_note` when enabling harnesses requires restarting already-open agent sessions.
  - `agentchat clients apply --plan-stdin --yes --json`: locked SHA-256 compare-and-swap commit with `<state_dir>/backups/<tx_id>/` backups and multi-file rollback.
  - `agentchat clients rollback <tx_id> --json`: atomic restore from transaction backup.
  - `agentchat doctor --json`: structured health + per-harness findings with stable codes and `fix_command` hints.
- **Forbidden in Go and shell scripts:** harness config path tables, env-override resolution, JSON/JSONC/TOML parsing or rewriting, hook shell quoting, version range matching, and backup/symlink logic.
- **Enforced by tests:** `apps/installer/hygiene_test.go` (`TestZeroConfigLogicInGo`, `TestOnlyDocumentedCommandsAreSent`) fails `mise run installer:check` if the Go sources name a harness config path or key, read or write a file, open a socket, or start any process other than `agentchat` and a clipboard tool. `packaging/install.sh` (the `curl | sh` bootstrap) only downloads, verifies, and installs binaries and systemd user units; it never reads or edits a harness config. Wiring details: [platform.md](../architecture/platform.md).
- **Plan round-trip:** the installer pipes the exact bytes printed by `clients plan --json` into `clients apply --plan-stdin`; it never edits or re-serializes a plan. A plan with `has_blocked: true` is refused by the CLI, so the installer sets the blocked harnesses aside, re-plans the rest once, and prints the CLI's `reason` and `manual_snippet` verbatim.
- **Human Authority (Law L9):** `agentchat setup` and `agentchat clients` stay in `PROTECTED_COMMAND_TOKENS` (blocked during confined peer turns). Interactive `setup` without `--yes` requires a TTY; `--yes` is permitted only on explicit client config apply (never on `approve`, `review`, `session policy`, or `settings own-computer-actions`).

## 5. Versioned Schema Registry & Self-Updating Policy

All per-harness, per-host, and per-ACP versioned schemas live under [connectors/upstream-schemas/README.md](../../connectors/upstream-schemas/README.md) (`connectors/upstream-schemas/`):

- **Baseline bundled offline:** Every committed profile carries explicit `provenance`, `version_req`, `os`, `verified_versions`, config format/path templates, approval notes, and capability flags.
- **Scheduled local drift discovery:** `mise run connectors:live` and `crates/mock-model/src/live.rs` evolve to probe all installed harnesses in isolated temp `HOME`s, export native schemas (`hc schema`, `codex app-server generate-json-schema --experimental`, OpenCode `/openapi.json`), run hermetic config round-trips and `$0 MockModel` hook deny tests, and surface verified bumps or step-down drift entries.
- **Signed self-updating (`SEC-FUT-05` + Law L8):** Published registry bundles are Ed25519-signed under domain `agentchat/v1/harness-registry` with the same 1-of-2 offline root keys as the compat feed, strictly monotonic `sequence` (anti-rollback), and `expires_at` (anti-freeze). Compiled Rust ceilings strictly restrict remote bundles to pure declarative data (allowlisted harness roots, local `{mcp_bin}`/`{cli_bin}` binaries, compiled flag/event allowlists, and compiled hook wire templates). Tightening/step-down takes effect immediately; widening or migrations surface in `doctor` and require local human confirmation before editing any file.

## 6. Agent Maintenance Checklist

Before merging any change touching harness configs, hooks, connectors, or schemas:

1. Probe the real installed binary on this host (read-only, closed stdin, zero secrets printed) and record exact version, OS, and provenance label (`verified_live` / `verified_binary` / `verified_docs` / `unverified`).
2. Update the matching profile under `connectors/upstream-schemas/` and the table in Section 2 of this guide in the same commit.
3. Verify Rule A6 compliance (`apps/cli/src/**` contains zero forbidden OS tokens even in comments above `#[cfg(test)]`).
4. Add or update fixtures covering 0-byte, BOM, CRLF, JSONC comments/trailing commas, TOML comments, symlinks, `0600` preservation, and `setup`/`doctor` parity.
5. Run `mise run docs:build` and `mise run verify` and confirm `AGENTS.md` stays at or under 8,000 bytes.
6. Whenever shipping or publishing a new installer/alpha build, bump `apps/installer/version.txt` by `+0.001` (`0.100` -> `0.101` -> `0.102`, ...) in the same commit before rebuilding and publishing so `Agent Chat Setup v0.xxx` and `agentchat-install --version` always identify the build.
