---
read_when: Adding, debugging, or upgrading any harness/host connector, SessionGraph matching, hook adapter, or MCP client integration
paths:
  - "connectors/**"
  - "crates/connector-host/**"
  - "apps/mcp/**"
---
# Connector & Harness Integration Gotchas (Class-Level Checklist)

Real integration traps verified against live hosts and harnesses (`agy`, `claude`, `codex`, `herdr`, `paseo`, `t3code`, `opencode`, IDEs). Treat every item below as a **class of issue** to test against the real binary before calling any new or updated connector done.

## G-C1 · Missing Host PIDs & Shared-Daemon Ancestry Splits

- **Symptom:** Host listing APIs omit per-session OS PIDs, OR a shared local daemon spawns `agentchat-mcp` and hooks separately from the visible TUI/UI PID. `SessionGraph` splits one live session into two rows (an unshared host row + an unmerged `ep_mcp_` row), causing silent fallback to `mcp listen` or `NextTurn`.
- **Verified examples:**
  - **Paseo `0.20.3`:** `paseo ls -g --json` omits `pid`, so nested `agy`/`claude`/`codex` agents failed `host_in_ancestry`. Fixed by reading `$PASEO_HOME/paseo.pid` as fallback `ProcessRef` and adding `paseo.bin` to `is_host_daemon_name`.
  - **Paseo `0.20.3` background agents:** `paseo ls` hides background agents and agents in background workspaces unless `--background` (or `-a`) is passed (verified in the 0.20.3 CLI help and bundled code). A background agent therefore has no host row and its shim binds a disposable `ep_mcp_<pid>` endpoint, so a Paseo server restart that kills the child makes `reap_endpoint_if_dead` close every share and group-chat membership at once, and the group host announces the person as having left (inferred root cause of the 2026-12-21 `@kb left` reports from source plus the reporter's account; the remote endpoint kind was not observed directly). Fixed by listing with `ls -g --background --json` (legacy fallback on `unknown option`).
  - **Codex `0.175.0`:** `codex app-server` (not the `codex` TUI) spawns `agentchat-mcp` and hooks, and shares one MCP child across terminals. Fixed via `META_SHARED_PARENT_PID`/`STARTED_AT_MS` + kernel-attested `_meta.threadId` / hook `session_id` disambiguation.
- **Class fix / check for new hosts (T3 Code, IDEs, etc.):** Inspect live `/proc/<mcp_pid>` ancestry (`ps -o pid,ppid,comm,args`) from `agentchat-mcp` all the way up. Populate `DetectedSession.process` (via API PID or daemon PID file) or `shared_parent_*` metadata, and list Electron/wrapper daemon binary names in `crates/connector-host/src/mcp.rs::is_host_daemon_name`.

## G-C2 · Desktop/Electron CLI Wrappers Crashing Headless or Polluting Stdout

- **Symptom:** The binary on `PATH` is an Electron/AppImage GUI launcher (`AppRun`) that prints startup logs to stdout (breaking `serde_json::from_str`) and segfaults (`Missing X server or $DISPLAY`) when spawned by headless `agentchatd.service` (`NoNewPrivileges=yes`, scrubbed env).
- **Verified examples:** **Paseo `0.20.3`** (`~/.local/bin/paseo -> AppRun` dumped core on every poll and prefixed JSON stdout with `[desktop] app startup`).
- **Class fix / check:** Canonicalize the configured CLI binary and prefer bundled headless wrappers (`resources/bin/<cli>`) when present; strip leading non-JSON lines before parsing JSON stdout; always test the live binary under `setpriv --no-new-privs env -i PATH=... HOME=... LANG=...`.

## G-C3 · CWD-Scoped Listing, Blocking `send`, `if: idle` Mismatches & Steer-vs-Queue/Interrupt Defaults

- **Symptom:** `ls` defaults to the daemon's cwd (returning `[]` for all user workspaces); `send` blocks until turn completion (tripping `cli_timeout_ms` -> `DeliveryOutcome::Uncertain`), defaults to `interrupt` (aborting/replacing the active turn) for external callers, queues behind active turns instead of steering, or passes `if: "idle"` which rejects finished (`done`), working, and silent (`status: null`) terminals with `status_mismatch`.
- **Verified examples:**
  - **Herdr (`hc 0.1.23`):** `terminal.get` reports finished agent turns as `status.state = "done"`, ended-with-error turns as `"error"`, and silent terminals as `status = null`. Passing `"if": "idle"` to `terminal.send` rejects `done`, `working`, and silent terminals with `status_mismatch`, and mapping live `status: null` to `SessionState::Unknown` caused `ConnectorHost` Step-2 enclosing host guards to refuse silent terminals before `terminal.send` ran. Fixed by omitting `"if"`, steering `done`/`idle`/`working`/`silent` terminals directly via `terminal.send {force: false, timeout: 60}`, and mapping live `status: null`/`done`/`error` to `SessionState::Idle` (while `blocked` dialogs and human drafts stay refused).
  - **Paseo `0.20.3` / `0.13.2`:** Required `ls -g --json` (global across workspaces), top-level JSON array + `name`/`permission` mapping, and `send --behavior steer --no-wait --json` (without `PASEO_AGENT_ID`, external callers default to `interrupt`, while `--behavior queue` defers behind active turns instead of steering). Verified 2026-12-22 in Paseo's bundled code: an external caller is a *person* to Paseo, and when a person's steer is refused (Antigravity over ACP steers only while waiting on deferred background tools), Paseo **replaces** the running turn, cancelling the tool in flight (`Tool execution was canceled`). So every agent on a non-native-steer provider gets `--behavior queue`, idle or busy, since a turn can start between `ls` and `send`; `ls` reports `provider` as `<provider>/<model>`. Verified 2026-12-31 in upstream `getpaseo/paseo@v0.13.2` (`packages/cli/src/commands/agent/send.ts`): older Paseo releases only accepted `--behavior` choices `interrupt` and `steer` (no `queue`), causing Commander to exit 1 before contacting the Paseo daemon; `connectors/paseo` detects `argument 'queue' is invalid`, caches `legacy_no_queue` (cleared on `probe()` version change), falls back to `--behavior steer` ONLY when `SessionState::Idle`, and returns `Refused { Busy }` when busy so `#469` never interrupts an active turn. A person's steer also sweeps the owner's queued prompts into the turn and still replaces it if a native provider refuses that one steer, and a queued wake waits for the whole Antigravity turn, background tools included (Fitz #469).
  - **Codex `0.175.0`:** On `codex app-server`, `turn/start` natively starts idle turns AND steers already-active turns atomically (without `expectedTurnId` races or `thread/queue/add`'s queuing / `-32603` SQLite transaction-depth bug). Standalone `--no-daemon` and socketless Windows CLI sessions only expose `codex queue --disable daemon_auto_start --thread` (no `codex steer` CLI exists).
- **Class fix / check:** Verify workspace-global listing flags, explicit non-interrupting **steer** flags (default across all agent-chat interactions; never `interrupt` or `--force`), non-blocking return flags, and exact idle/done/silent status words against the real binary, plus live busy-steer, blocked-dialog, and unsent-draft preservation tests.

## G-C4 · Wire Framing, Nested Socket Paths & `SUN_LEN` Symlinks

- **Symptom:** Connector speaks raw NDJSON to a WebSocket endpoint, or looks at `<home>/app.sock` when the real app nests sockets or symlinks to `/tmp/...` to stay under the 108-byte Unix `SUN_LEN` limit.
- **Verified examples:** **Codex `0.175.0`** (`<CODEX_HOME>/app-server-control/app-server-control.sock` symlinked to `/tmp/codex-daemon-<uid>/<sha>`, speaking RFC 6455 WebSocket-over-UDS with `capabilities.experimentalApi = true` and transient `-32603` retry).
- **Class fix / check:** Canonicalize Unix socket paths before connect, never assume fixture wire shapes match shipping binaries without a live probe, and respect host-specific env overrides (`CODEX_HOME`, `PASEO_HOME`, etc.).

## G-C5 · Detached Lingering Threads, Ephemeral Helpers & Invariant I1 (No Hidden Turns)

- **Symptom:** Daemons keep closed-TUI sessions loaded for 60 s+ or expose internal ephemeral threads (title/summary generators). Ringing them fires invisible background turns the user never sees.
- **Verified examples:** **Codex `0.175.0`** (`thread/loaded/list` retains detached threads ~60 s and includes `ephemeral: true` threads; `readState.firstUnread` proved unreliable); legacy ACP `session/fork`/`session/resume`.
- **Class fix / check:** Filter `ephemeral` helper sessions; require a verified live visible UI/TUI process before waking; NEVER invoke resume/fork/load against interactive sessions (enforced by `cargo xtask arch-check`).

## G-C6 · Hook Schema Drift, Ephemeral Hook PID Self-Matching & Restart Amnesia

- **Symptom:** Harness hook payloads differ from assumptions (silently blocking or failing open), `resolve_anchor` matches the harness name inside `agentchat hook <harness>`'s own `argv`, hooks launched from a global config dir overwrite session titles (`"config"`), or in-memory hook proof is wiped when `agentchatd` restarts on updates (`Read-only lock unavailable`).
- **Verified examples:** **`agy 1.5.27+`** (`1.5.28` live-probed; `<1.5.27` silently allowed `PreToolUse` `deny` on tools without static permission resources; `toolCall.{name,args}` nesting, `call_mcp_tool`, `argv[2]` self-match, `PreInvocation(0)` releasing `Answering` early, global `~/.gemini/config` cwd; see [docs/rules/harness-configs.md](../../docs/rules/harness-configs.md)); in-memory `EngineState.hooks` lost on daemon restart.
- **Class fix / check:** Skip our own binary and shell wrappers in `resolve_anchor`; clear global config `shim.cwd` on hook connects; test real harness hook JSON payloads end-to-end; persist verified hook check-ins bound to `(pid, started_at_ms)`.

## G-C7 · MCP Capability Divergence & Shared-Process / Multi-Window Collisions

- **Symptom:** Harnesses differ in MCP push support (`agy` background `listen`, `claude` `2026-07-28` MCP Tasks vs opt-in legacy `--claude-channel`, `codex` no MCP Tasks yet), and multi-window IDEs or shared-MCP daemons route multiple conversations through one `agentchat-mcp` process.
- **Class fix / check:** Negotiate MCP capabilities per request; disambiguate shared-process callers strictly within kernel-attested ancestry (Law L9) using canonical `cwd` or runtime thread hints; report `WakePath` honestly.

## G-C8 · Dotfile Symlinks, Lossless Config Preservation, `0600` Mode & `mise` Shims

- **Symptom:** Atomic `rename` replaces a symlinked config file (`~/.claude/settings.json`, `~/.codex/config.toml` under Dotfiles/Stow/Nix) with a regular file or resets `0600` mode to `0644`; whole-file JSON/TOML serialization strips JSONC comments, UTF-8 BOMs, CRLF endings, or `#` TOML comments; 0-byte files fail `doctor` vs `setup`; shifting hook array indices invalidates Codex's positional `hooks.state."<abs_path>:<event>:<group_idx>:<handler_idx>".trusted_hash`; `which::which` misclassifies inactive `mise`/`asdf` shims as installed; or scrubbing `HOME`/`XDG_STATE_HOME` breaks `mise` shim trust during `--version` probes.
- **Class fix / check:** Follow [docs/rules/harness-configs.md](../../docs/rules/harness-configs.md) Section 3: use `lstat` + bounded symlink resolution and write temp files in the resolved target's parent directory while copying permissions (`0600` stays `0600`); preserve JSONC comments, BOM, 0-byte empty state, and TOML comments (`toml_edit`); update hook handlers in-place to preserve Codex `trusted_hash` indices; honor all verified `*HOME`/XDG/config env overrides; and run shim-safe `--version` probes with closed stdin while preserving `HOME`/`XDG_STATE_HOME` for `mise` shims.

## G-C9 · OpenCode v2 REST API Drift & `5000` ms Default MCP Timeout

- **Symptom:** OpenCode `2.5.1` removed v1 REST routes (`/doc`, `/session/status`, `POST /session/{id}/prompt_async`) in favor of v2 (`/openapi.json` and `/docs` + `/api/session`, `/api/session/active`, `POST /api/session/{id}/prompt`, `GET /api/session/{id}/message`), changed `opencode mcp add --global` to write `mcp.servers.<name>`, and defaults `McpLocalConfig.timeout` to `5000` ms (which kills 25 s `ask` calls unless `"timeout": 60000` or higher is configured).
- **Class fix / check:** Probe `GET /openapi.json` first with `GET /doc` fallback and fail closed to `ConnectorError::Drift` when required routes are absent for both generations; always configure `"timeout": 60000` (or higher) in OpenCode MCP local server entries; and check `opencode.jsonc` > `opencode.json` > `config.json` precedence.

## G-C10 · Daemon Restart Continuity, Long-Lived Stale Shims & Shared `WakeClient` Markers

- **Symptom:** Restarting `agentchatd` during an update drops parked `listen` / SEP-2663 `ask` Tasks (`-32000 invalid ipc cookie` during cookie rotation, strict `serde_json::from_value` panicking on unknown `DoorbellKind` in the `ProgressKeepalive` branch of `apps/mcp/src/wake.rs`, or missing outbound/inbound `st.tickets` after `reconcile_on_start`), fails the first mutating call on a stale idle IPC #1 socket with `DisconnectedUncertain`, omits `CODEX_SESSION_MARKER` on IPC #2 when `WakeClient` cloned `DaemonTarget` before `set_codex_session_hint`, or leaves long-lived `agentchat-mcp` processes running an old binary after `agentchat update` swaps files on disk.
- **Class fix / check:** Follow [docs/rules/self-update.md](../../docs/rules/self-update.md) (`U2`, `U4`, `U5`, `U6`, `U7`): NEVER kill or `exec`-replace harness-owned `agentchat-mcp` children; keep `Daemon::run` bind-first with a 10 s previous-cookie grace window (`same_user == true`), retry `-32000` on shim reconnects, use tolerant `parse_wait_result` on EVERY `wake.rs` branch, propagate active `CODEX_SESSION_MARKER` to `WakeClient`, invalidate idle IPC #1 on `daemon.restarting`, rebuild both outbound and inbound `st.tickets` on `reconcile_on_start`, keep `mcp.guidance` strictly description-only with once-per-boot hash-gated `notifications/tools/list_changed`, and warn+ignore unknown CLI `--flags` in `apps/mcp/src/profile.rs`.

## G-C11 · Shared-User Bots: Silent Fallback Sessions & Warnings for Healthy Callers

- **Symptom:** On a multi-bot Grokbot container, every `agentchat status`/`doctor` logged `not binding this process to a bot`, hiding real refusals. Separately, a shim that names a bot but is not recognized (renamed file) would get a fresh `ep_mcp_<pid>` session, which looks healthy and reads an empty inbox forever.
- **Class fix / check:** Tell "has no single bot, and needs none" (`BotClaim::UnscopedCli`, `DEBUG`) from "misconfigured" (`Refused`/`Failed`, `WARN` once per process and reason). A caller that claims an identity which cannot be honored binds to nothing, never to a fallback session. Recognize our binaries by file name without `(deleted)`/`.old`/`.bak`/`.tmp`, then by process name. Report a session that cannot wake itself as a problem with its fix command, not as a slower mode. See [GROKBOT-001](../../docs/architecture/icr/GROKBOT-001.md).
