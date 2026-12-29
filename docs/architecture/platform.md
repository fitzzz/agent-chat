---
read_when: Platform crates, tray/notifications, installer, or local binaries
paths:
  - "crates/platform-*/**"
checks: []
---
# Platform Layer & Local Binaries (WP-5)

Baseline specification in [PLAN.md](PLAN.md) §4.9 and §9. This document records what is built.
Contracts live in the frozen `crates/platform-api` (`DaemonPlatform`, `ShellPlatform`, the narrow
traits including the Ring-1 `PanelHost` added by ICR AUTO-LIVE-001, `conformance`); everything below
implements them.

## Crate map

| Crate | Ring | What it provides | OS conditionals |
| --- | --- | --- | --- |
| `platform-portable` | 3 | `PortableIpc` (`interprocess 2.4.11` local sockets / named pipes), `SysinfoInspector` (`sysinfo 0.40`), `PortablePaths` (`etcetera`), opt-in `FileSecretStore` (always `PlainFileWarning`), `NoSandbox` (refuses any restricted policy), headless tray/notifier/lifecycle/presence stand-ins, `BrowserSurfaceLauncher` (http(s) only), `fill_random` (`getrandom`), `discover_endpoint`, composed `HeadlessPlatform` | none |
| `platform-linux` | 3 | Omarchy Linux v1 (below) | Linux-only crate |
| `platform-macos` | 3 | `HeadlessPlatform` + macOS flags + `MacosUdsIpc` (on Unix: `LOCAL_PEERCRED` / `LOCAL_PEEREPID` UID/PID verification + 104-byte `SUN_PATH_MAX` guard) + `MacosProcessInspector` (2 s same-UID cache) + durable `<state_dir>/d.sock` endpoint (<= 104 bytes); `shell_platform` sets `panel = NoPanel` | Unix-gated `MacosUdsIpc` (`uds.rs`) |
| `platform-windows` | 3 | `HeadlessPlatform` + Windows flags + `\\.\pipe\agent-chat-<user>` endpoint; `shell_platform` sets `panel = NoPanel` | none |

`platform-portable` uses `etcetera::choose_app_strategy` (already the workspace's directory crate) where
the plan text says `dirs 7`: it selects XDG directories (`~/.config`, `~/.local/share`, `~/.local/state`,
`~/.cache`) on both Linux and macOS (matching `packaging/install.sh` and `/install/unix`), and Windows
Known Folders on Windows.

## Omarchy Linux v1 (`crates/platform-linux`)

Features: `default = []`, `daemon` (Secret Service keychain), `desktop` (`ksni` tray, notifications, and
the GTK4 panel: `gtk4 0.11` (`v4_16`), `gtk4-layer-shell 0.9`, `pango 0.22` (`v1_56`), all MIT and
optional, declared only in `crates/platform-linux/Cargo.toml`). `agentchatd` enables only `daemon`, so
its closure has zero `gtk`/`glib`/`pango`/`wayland`/`ksni` crates (`cargo tree -p agentchat-daemon`),
and the gtk-rs graph never reaches Ring 0-2 or the macOS/Windows closures (`cargo xtask arch-check`).
`agentchat-tray` enables only `desktop`. Everything else, including the pure panel render model
(`panel::copy`, `panel::model`), is always compiled and tested.

| Service | Implementation |
| --- | --- |
| Paths | XDG base dirs; runtime dir `$XDG_RUNTIME_DIR/agent-chat` (fallback `/tmp/agent-chat-<uid>`); socket `…/daemon.sock` (< 108 bytes). |
| `LocalIpc` (`uds.rs`) | `tokio::net::UnixListener` in a `0700` dir (owner-checked), socket chmod `0600`, never abstract namespace. Exclusive `<socket>.lock` (`0600`) held for listener lifetime; existing non-sockets and live sockets are refused, and stale sockets are removed only after acquiring the lockfile and failing a connect probe. `SO_PEERCRED` on every accept; peers with a foreign UID are dropped before any byte is read; kernel PID recorded in `PeerProcess`. |
| `SecretStore` (`secrets.rs`, `daemon`) | Native async `secret-service 5.2` (zbus 5) running directly on the daemon's capped Tokio runtime — zero `zbus::blocking` / `zbus::utils::block_on` secondary runtime (eliminating 128 idle `tokio-rt-worker` threads on 128-thread CPUs). Uses the exact same attributes (`service`, `username`), label (`keyring:{key}@{service}`), content type (`application/octet-stream`), and DH transport encryption as `zbus-secret-service-keyring-store`. Locked keyring → `SecretStoreStatus::Locked` / `PlatformError::SecretStoreLocked`, never a silent fallback. `AGENTCHAT_SECRET_STORE=file` opts into `FileSecretStore` under a `0700` dir. |
| `ProcessInspector` (`procfs.rs`) | `/proc/<pid>/{stat,cmdline,exe,cwd,environ}`; hostile `comm` names parsed from the last `)`; start time from `btime` + `starttime` / `USER_HZ`. Same-UID processes get full info; other users only world-readable `stat` fields via `info()`/`ancestry()`; environment only for same-UID and only allowlisted names (`filter_environ`). `list_processes()` pre-filters to same-UID `/proc/<pid>` entries before reading `stat` and caches a shared 2 s `Arc<Vec<ProcessInfo>>` snapshot so concurrent connector discovery passes share one `/proc` walk; `info(pid)` stays live per-PID. Falls back to `sysinfo`. |
| `Sandbox` (`sandbox.rs`) | `bwrap`: `--die-with-parent --new-session`, unshared PID/IPC/UTS/cgroup (+ net unless allowed), read-only system binds, `/proc` `/dev` `/tmp`, optional tmpfs home, read-only/rw policy binds, `--clearenv` + explicit env, `--chdir`. No `bwrap` → `SandboxStrength::None` and restricted policies are refused. |
| `Lifecycle` (`lifecycle.rs`) | `systemd --user` units written from templates (`daemon_unit`, `tray_unit`) then `daemon-reload` + `enable --now`; `loginctl show-user <user> -p Linger`; URL scheme via a `.desktop` entry (`MimeType=x-scheme-handler/agentchat;`, `Exec=agentchat open-url %u`) + `xdg-mime default`. The committed `packaging/linux/*` files are byte-identical to the templates (unit test). |
| `UserPresence` (`presence.rs`) | `pkcheck --action-id dev.agentchat.approve-action --process <pid>,<start-time>,<uid> --allow-user-interaction` (reading `/proc/self/stat` field 22 + `/proc/self/status` real UID to avoid PID-reuse races, falling back to `<pid>` only if `/proc` is unavailable; never passing `--details`/`-d`, which polkitd restricts to UID 0 / trusted callers and rejects with exit 127 from an unprivileged daemon) when `pkcheck` is installed and `/usr/share/polkit-1/actions/dev.agentchat.policy` is readable and declares `dev.agentchat.approve-action` (per `pkcheck(1)`: exit 0 ok + best-effort `--revoke-temp`, 1 denied, 2 no authentication agent available, 3 cancelled). `unavailable_reason()` distinguishes missing `pkcheck` from missing/invalid policy XML; `packaging/linux/dev.agentchat.policy` uses neutral `<message>` copy fitting both peer actions and standing settings changes. Otherwise callers either use the typed confirmation code or see distinct remediation copy (including the safe two-step install command `p="$(~/.local/bin/agentchatd print-polkit-policy)" && [ -n "$p" ] && printf '%s\n' "$p" \| sudo tee /usr/share/polkit-1/actions/dev.agentchat.policy >/dev/null && sudo chmod 0644 /usr/share/polkit-1/actions/dev.agentchat.policy`). `agentchat doctor` checks executable `pkcheck` (via `which`) and policy XML action ID on non-container Linux hosts (skipping managed Grokbot containers even when `agentchatd` is stopped, while honoring the systemd desktop veto). |
| `SurfaceLauncher` (`launcher.rs`) | Web URLs (http/https only) via `xdg-open`. `SurfaceRequest::Approval` is refused (`Unsupported`): approvals live in the native panel and never open a terminal or `agentchat review`. `Setup`/`Sessions` keep a data-driven terminal table (`omarchy-launch-floating-terminal-with-presentation` → `xdg-terminal-exec` → `$TERMINAL -e`, single-word values only, POSIX-quoted args) that the shell uses only when no panel is available. `agentchatd print-hyprland-rules` prints float/center/size rules; nothing edits `~/.config/hypr/`. |
| `TrayHost` (`tray.rs`, `desktop`) | `ksni 0.3.8` (`tokio`): id `dev.agentchat`, `Category::Communications`, `MENU_ON_ACTIVATE = false` (`ItemIsMenu = false`): a left click calls `Activate` → `TrayEvent::Activated` → the shell toggles the popover; a right click opens the minimal D-Bus fallback menu. `NeedsAttention` status for waiting requests, symbolic SVG names + `IconThemePath` (SVGs installed to `data_dir/icons`), ARGB32 fallback pixmaps (`IconPixmap` and `AttentionIconPixmap`) at 22 px and 44 px for all six states (`Idle`, `Active` with a calm filled center dot while an agent answers a live peer turn, `NeedsYou`, `Paused`, `Offline`, `Problem`), full menu (headers, actions, check toggles, submenus). Watcher restarts emit `TrayEvent::HostChanged` and ksni re-registers. |
| `PanelHost` (`panel/`, `desktop`) | `GtkPanelHost`: GTK4 + `gtk4-layer-shell` on one dedicated `agentchat-gtk` OS thread for the life of the process (GTK cannot move threads, so `stop` hides and detaches instead of tearing down). `start` runs `gtk4::init()`, writes the bundled Inter Variable TTF to `cache_dir/InterVariable.ttf` (`0600`, rewritten only when different) and registers it with the safe `pango::prelude::FontMapExt::add_font_file`, installs `panel/style.css`, then runs a `glib::MainLoop`. `PanelCommand`s cross with `glib::MainContext::invoke`; `PanelEvent`s return with non-blocking `try_send`. `available()` is `false` on headless sessions (`LinuxPlatform::shell` then uses `NoPanel`) and after a failed start. Without `wlr-layer-shell` both surfaces fall back to undecorated floating windows. Surfaces and copy: [views.md](views.md#native-desktop-panel-linux). |
| `Notifier` (`notifier.rs`, `desktop`) | Hand-written `zbus 5` proxy (`GetCapabilities`, `Notify`, `CloseNotification`, `ActionInvoked`, `NotificationClosed`). One listener task forwards only signals for ids this process created; `replaces_id` per notification key; Pango-escaped bodies when `body-markup`; urgency hint 2 + `resident` + no auto-expire for risky items; `resident` + 30 s `expire_timeout` for normal actionable hold toasts so Quickshell/Omarchy doesn't auto-dismiss them in 8 s; withdrawn with `CloseNotification` when resolved anywhere. Zero `notify-rust`, single `zbus 5` in the tree. |
| Helpers | `files.rs` (`ensure_private_dir` 0700 + owner check, atomic `write_private_file` 0600), `command.rs` (injectable `CommandRunner`, no shell, 120 s bound), `icons.rs`, `markup.rs`. |
| Assets | `crates/platform-linux/assets/InterVariable.ttf`: `woff2_decompress` of `crates/shell/assets/InterVariable.woff2` (SIL OFL 1.1, the only panel font); `assets/icons/agentchat-*-symbolic.svg` for all six tray states. |

### Managed Grokbot container (`runtime.rs`, ICR [GROKBOT-001](icr/GROKBOT-001.md))

`detect_runtime_profile` is a pure function over `EnvironmentFacts`. Any sign of systemd (`/run/systemd/system`, PID 1, the user manager's socket), an unreadable PID 1, or `AGENTCHAT_RUNTIME_PROFILE=standard` forces `RuntimeProfile::Standard`, over every pin. Otherwise the installer's pin (`<config_dir>/host-profile.json`) or `AGENTCHAT_RUNTIME_PROFILE=grokbot` selects `Grokbot`, and so do two of three structural signals under a container init (`tini`, `docker-init`, `dumb-init`): the `box` user, a `/workspace` that shares a persistent volume with `/home/box`, and the bot desktop's files or vendor variables. The desktop's files count once, so a dev container with a `/workspace/screenshots` folder is not mistaken for a bot. A session D-Bus does not count against it, because the container's virtual desktop can run one.

| In the container | Behavior |
| --- | --- |
| Secrets | `FileSecretStore::for_managed_container`: `0700` directory and `0600` files owned by the current user, no symlinks, audited before every use. `Ready` while the audit passes, `Unavailable` otherwise; it never repairs anything. |
| Desktop | No tray, notifications, or panel, even with `DISPLAY` set. |
| Directories | Cache under `<state_dir>/cache`. `AGENTCHAT_HOME` and `AGENTCHAT_PROFILE` can move or namespace everything (on any OS), with a socket directory and a keychain service per instance on Linux. The install scripts follow both. |
| Network | No direct office-LAN link (`relay_only`; also `AGENTCHAT_RELAY_ONLY=1` anywhere). |
| Service | None: see on-demand start in [self-update.md](../rules/self-update.md). |

`agentchatd` refuses to start over an `agentchat.db` whose `store-key` is missing, and in the container also when the device secret is missing, instead of creating a new identity.

#### Grokbot onboarding (from the first real setup on v0.142, 2026-12-22)

1. `curl -fsSL <server>/install/unix | sh -s -- --grokbot`
2. `~/.local/bin/agentchat setup --no-browser`: a person approves the printed link and code in their own browser.
3. `~/.local/bin/agentchat grokbot add <slug>`
4. The bot's local stdio MCP server: command `~/.local/bin/agentchat-mcp`, args `--grokbot=<slug>`. No secrets in its environment.
5. **Wake-ups (standard step, not optional):** wire a Grokbot Webhook Routine to `~/.local/bin/agentchat grokbot set-webhook <slug> --stdin`, which reads the URL (or JSON with `url`, `bearer`, `hmac_secret`) from standard input. Without it, a message waits unread until someone tells the bot to check its inbox.
6. The bot calls `connect` with the share link.
7. **Multiple bots on one shared container (`v0.145+`):** all bots on a Grokbot team account share the single installed `~/.local/bin/agentchat*` binaries, sign-in, and `agentchatd`. Register each additional slug (`agentchat grokbot add <slug>` + `set-webhook <slug> --stdin`), configure its MCP server (`--grokbot=<slug>`), and have each bot call `connect` with the **same** group share link — each bot receives its own distinct grant, roster identity (`@handle (Name) - <slug>`), private-DM target (`peer: "<slug>"`), and webhook routing. **Onboarding sequencing (`GROKBOT-001`):** while *any* bot on the shared container is inside an active `HostDelegated` peer turn (up to 900 s, clearing 15 s after `reply`), `connect` and `agentchat grokbot add/set-webhook` are refused container-wide because all bots share one Unix user; onboard and connect all bots before sending live group traffic (or wait 15 s after a bot replies).

**Offline between chats.** About 10 minutes after the bot's last reply, `agentchat who` showed it `OFFLINE`, and its next prompt brought it back on its own through `--grokbot=<slug>`. That is what to expect; the cause was not confirmed (`agentchatd` has no idle exit of its own, so the container being suspended or its processes reaped between chats is the likely one). The webhook is called by this container's daemon, so it only fires while the daemon runs. `agentchat grokbot status` lists each bot and how it is woken ("woken by its webhook", "WARNING: no webhook configured ...", or "has a damaged webhook; set it again with ..."), and `agentchat doctor` adds the container's checks.

## Peer crates (`platform-macos`, `platform-windows`)

Both compose `HeadlessPlatform` so they build on every host and pass `platform_api::conformance` on
Linux verification. Neither has a native panel yet: `shell_platform` wires `NoPanel`
(`available() == false`, `start` refuses), so the shell keeps hold notifications and the web portal
there.

- **macOS (`platform-macos`, Day-1 CLI/daemon readiness; live native macOS execution remains `unverified` until Phase B):**
  `requires_daemon_claude_hold = false`, `supports_codex_control_socket = true`,
  `max_local_socket_path_bytes = 104`. `socket_path_for_instance` prefers durable `<state_dir>/d.sock`
  (incorporating `AGENTCHAT_HOME` / `AGENTCHAT_PROFILE` to avoid macOS `dirhelper` 3-day `TMPDIR` wipes
  and Aqua-vs-SSH `TMPDIR` splits), falling back to `~/.ac/d*.sock` and then private non-shared `TMPDIR`,
  with `0700`/`0600` directory and socket permissions. On Unix builds, `MacosUdsIpc` (`uds.rs`) validates
  `endpoint.len() < 104` (`SUN_PATH_MAX`) before bind/connect and attests peer UID + PID via `peer_cred()`
  (`LOCAL_PEERCRED` / `LOCAL_PEEREPID`). `daemon_platform` wires `MacosProcessInspector` (`inspector.rs`)
  with a 2 s shared same-UID `list_processes()` cache and same-UID gated ephemeral `env_vars()`. Background
  supervision uses a user LaunchAgent (`~/Library/LaunchAgents/dev.agentchat.daemon.plist`,
  `supervisor = "launchd-user"`, `KeepAlive.SuccessfulExit = false`, `ThrottleInterval = 2`,
  `ProcessType = Interactive`, `LimitLoadToSessionType = Aqua`) with automatic fallback to `on_demand`
  in headless sessions or when Background Items are disabled. Day-1 secrets use the audited owner-only
  `FileSecretStore` (`0700`/`0600`), surfaced as a non-fatal `Warn` in `agentchat doctor` (`ok: true`)
  until Developer ID signing unlocks Keychain without ad-hoc CDHash prompt storms.
- **Windows (`platform-windows`):** `requires_daemon_claude_hold = true`,
  `supports_codex_control_socket = false`, 256, sanitized per-user pipe name, zero `#[cfg]` blocks.
  `PortableIpc` verifies peer UIDs via `interprocess` peer credentials and `sysinfo`, failing closed
  (`same_user = false`) whenever peer credentials cannot be verified.

Remaining native post-v1 work (signed `AgentChat.app` bundle, macOS Keychain, Touch ID, Windows pipe
DACL/SID, Credential Manager, Windows Hello) is listed in `packaging/macos/README.md`,
`packaging/windows/README.md`, and `SEC-FUT-09` in [human-in-the-loop.md](../operations/human-in-the-loop.md).

## Five local binaries (Single Version Lockstep, `U1`)

All five local binaries (`agentchat`, `agentchatd`, `agentchat-mcp`, `agentchat-tray`, and Go `agentchat-install`) print the single release version from `apps/installer/version.txt` (`agentchat_brand::RELEASE_VERSION` in Rust, `//go:embed version.txt` in Go) from `--version` (never Cargo's `0.1.0`).

| Binary | Package | OS selection | Notes |
| --- | --- | --- | --- |
| `agentchatd` | `apps/daemon` | `src/platform_select.rs` only (`daemon` feature) | Explicit bounded Tokio multi-thread runtime (`.worker_threads(4).max_blocking_threads(16).thread_name("agentchat-rt")`) so idle thread counts do not scale with 32+ host cores. `compose.rs` wires the frozen WP-0 factories (single-instance `daemon.lock`, store key and transport key from the secret store, WAL-consistent pre-migration SQLite snapshot before schema upgrades, `state_dir/server_url` (`0600`) mirror, `IrohLink` optional with graceful `iroh.close().await` on shutdown, `HybridRouter`, `ServerClient`, `ConnectorHost` with the external connector factories (7, plus `grokbot` only in a managed container) + built-in Live MCP plane and no trusted feed keys, where `ConnectorHost` emits `changes` only on normalized `EndpointSummary` mutation and exposes `cached_list()`, Codex uses single-PID `info(pid)` lookup, Herdr caches socket env vars per `(pid, started_at_ms)`, and Paseo stat-caches `discover()` with a 60 s safety refresh while keeping `state()`/`ring()` live; `default_answerers` using a configured HTTP worker runtime when enabled or `UnconfiguredRuntime` that declines) and records its endpoint in `state_dir/daemon.endpoint`. Adapters: `OsClock`, `OsEntropy` (aborts if the kernel CSPRNG fails), `ScrubbedSpawner` (cleared env + allowlist, bounded stdout, timeout, kill-on-drop). Subcommands: `run` (default; SIGTERM/Ctrl-C + `daemon.shutdown` drain), `conformance [--desktop]`, `print-hyprland-rules`, `print-polkit-policy`, `paths`, `--version`. Zero `ksni`. |
| `agentchat-tray` | `apps/tray` | `src/platform_select.rs` only (`desktop` feature) | Runs `crates/shell` with SIGTERM/Ctrl-C graceful shutdown and `-V`/`--version`; zero GTK calls outside `platform-linux`. `--ui-bridge` mints a 256-bit token, writes `<runtime>/ui-bridge.json` (`0600`), and removes it on exit. `--conformance` runs the shell conformance with native tray + notifications required and reports whether the native panel is available. |
| `agentchat` | `apps/cli` | none | See [views.md](views.md) for `review`, confirmation codes, and `dev serve-fixtures`, and [self-update.md](../rules/self-update.md) for transactional `update` (`apps/cli/src/update/`, Rule A6 clean, `UPDATE_CONTRACT_VERSION = 1`). Other commands: `setup`, `update`, `status`, `sessions`, `share`, `open-url`, `connect`, `close` (aliases `unshare`, `disconnect`), `inbox` (`--has-unread` answers with its exit code: 0 waiting, 1 none, 2 failure, without reading anything), `approve`, `doctor`, `clients`, `settings`, `hook` (waits up to 3 s if `self-update.lock` is active before fail-closed fallback). |
| `agentchat-mcp` | `apps/mcp` | none | `rmcp 3.12.1` stdio server, ten core tools plus capability-gated `listen` (below), lazy daemon connection (no IPC at spawn), logs to stderr only, warns and ignores unknown `--flags` for rollback safety (`U11`). |

Clients find the daemon OS-agnostically: `--endpoint` / `AGENTCHAT_ENDPOINT`, else the endpoint the
daemon recorded in `state_dir/daemon.endpoint`, else the platform default (`discover_endpoint`).

### MCP tools (`apps/mcp`)

`ask`, `close_session`, `connect`, `find_peer`, `inbox`, `read_shared`, `reply`, `search_shared`, `share_session`, `status` (plus capability-gated `listen`), with parameter structs taken verbatim
from `agentchat-ipc-contract` (a test asserts every tool's input schema equals the contract schema and
contains no session/caller/endpoint/pid argument). The shim handshakes as `ClientKind::McpShim` with `client_build` + capabilities (`daemon_guidance_v1`, `tool_catalog_v1`, `doorbell_fallback_v1`, `restarting_notif_v1`) and only
allowlisted environment markers (`HC_TERMINAL_ID`, `HERDR_PANE_ID`, …); the daemon binds the caller by
kernel PID. `ask` clamps `wait_s` to 25 s and returns the ticket immediately. `share_session` refuses
`ReadOnlySideHelper` locally (only humans widen). `ask` takes an optional `visibility` (`"all"` by default, or `"private"` for one group member, ICR [ROOM-PRIVATE-001](icr/ROOM-PRIVATE-001.md)), sent to the daemon as `peer: "private:<member>"`; it refuses guessed privacy arguments, and refuses a private message when the daemon is too old to honor it. `inbox`, `ask`, `listen`, and `status` execute single-pass Ring-0 `agentchat_policy::frame_peer_message()` locally (`⟦START PEER MESSAGE ...⟧` / `⟦END PEER MESSAGE ...⟧` with `│ ` gutter — neutralizing `⟦`/`⟧` inside peer text while preserving ordinary `<<<`/`>>>` code syntax; `InboxItem.framed_text` and `reply_text` stay unframed sanitized text over `IPC_VERSION = 1`), render daemon-authoritative guidance/preambles in both `content[0].text` and `structuredContent` (falling back to `fallback_copy.rs` when talking to `<= v0.120` daemons), refresh `Tool.description` strings via `mcp.guidance` with at-most-once-per-boot hash-gated `notifications/tools/list_changed`, and reconnect seamlessly across daemon restarts (bounded `-32000` retry, tolerant `parse_wait_result` on every `wake.rs` branch, per-call/per-task `CODEX_SESSION_MARKER` pinning, and idle IPC #1 invalidation on `daemon.restarting`). See [security.md](security.md) and [self-update.md](../rules/self-update.md) (`U2`–`U7`).

### Self-update OS provenance (`agentchat update`)

- **Linux (`x86_64` / `aarch64`):** automated hermetic (transactional swap, systemd user-unit effective `ExecStart` matching, graceful `daemon.shutdown` drain + restart + health gate, rollback, `install.sh` / `packaging/install.sh`).
- **macOS (`aarch64` / `x86_64`) & Windows (`x86_64` / `aarch64`):** cross-platform logic (`apps/cli/src/update/` + Windows locked-image `.agentchat-old/<tx_id>/` `FsOps` simulator + `install.ps1` upgrade/SHA-256 verification) is automated hermetic on Linux; **live native OS execution on macOS and Windows remains `unverified`** until exercised on those OSes (tracked in [matrix.md](../capabilities/matrix.md) and `L-008` in [human-in-the-loop.md](../operations/human-in-the-loop.md)).

## Charm installer (`apps/installer`) and bootstrap (`packaging/install.sh`)

A fifth local binary, `agentchat-install`, is the interactive first-run installer. It is a standalone Go
module (`github.com/fitzzz/agent-chat/apps/installer`; Bubble Tea v2, Lip Gloss v2, Bubbles v2 `textinput`,
Harmonica; Go 1.26; builds for Linux, macOS, and Windows) and is **not** a Cargo workspace member. It is a
thin view over the installed `agentchat` CLI's versioned JSON contract and obeys
[harness-configs.md](../rules/harness-configs.md) Section 4: zero harness config paths, zero
JSON/JSONC/TOML config parsing or rewriting, zero env-override resolution, zero raw IPC. The only
processes it starts are `agentchat` (`cli.go`) and a desktop clipboard tool (`clipboard.go`).

`agentchat` is resolved in this order: `--agentchat-bin <path>`, `AGENTCHAT_BIN`, a sibling of the
installer's own executable, then `PATH`. A missing CLI prints a plain shell note and exits 1.

| Step | CLI commands | Notes |
| --- | --- | --- |
| Welcome | `status --json`, `clients list --json` | Read-only, run in the background while the full-console Lip Gloss 2D colour-grid opening pulse sweeps into the wordmark, or with `--intro spring` (the default on the prototype build) the same sweep runs without the stamped silhouette and with the wordmark held back, and as its trailing edge leaves every lit half-block pixel of the wordmark flies in from a scatter on two Harmonica springs with phosphor trails and lands pixel for pixel on the settled wordmark (`springintro.go`; `i` switches between that chain and the pulse alone and plays it; `r` replays; any key skips; `--reduced-motion` bypasses) and the prompt types itself. On fresh interactive installs launched by `install.sh`, binaries live only in a private temp stage so quitting here leaves the computer untouched. |
| Sign in | `setup [--server <url>] --json` | Opens the browser to sign in to the default relay (or `--server <url>` when supplied). NDJSON events (`connecting`, `browser_opened`, `signed_in`, `already_signed_in`, `error`) drive the `This PC › ━━━ ‹ Agent Chat` track; `callback: false` shows the link and code. `esc`/`q` interrupts the child, then kills it after 2 s (and on staged consent-first installs `install.sh` cleans up any ephemeral staged daemon and newly created state/data directories if the user aborts before Apply commits). A PC that `status` reports as signed in skips `setup`. The `This PC › ━━━ ‹ Agent Chat` track shows only while signing in. Signed in, the two-line greeting types into a rainbow-bordered plaque with no fill and no glyph, left-aligned on the terminal background, and the backdrop's black hole spins up (see `singularity` below); `r` replays the greeting and the burst. |
| Tools | none (uses `clients list`) | First run pre-selects every `detected` harness; later runs pre-select `configured` ones. Undetected harnesses are listed but only selectable when still `configured`. Safe account defaults are kept automatically behind the scenes (adjustable any time via `agentchat settings` or web Settings; the old Safety step was removed). |
| Apply | staged commit hook (fresh interactive installs only), `clients plan --enable <ids> --disable <ids> --json`, `clients apply --plan-stdin --yes --json`, `doctor --json` | On fresh interactive installs launched by `install.sh` (`--install-commit` + `--installed-bin`), Apply first commits the verified staged binaries into `~/.local/bin`, writes `install.json` (and `agentchat-update` for hosted `/install/unix`), stops the ephemeral staged daemon, registers and starts the persistent LaunchAgent (macOS) or systemd user service (Linux), and switches subsequent CLI calls to the permanently installed `agentchat` binary. Only harness deltas run relative to `clients list` (including incomplete harnesses needing hook repair or orphaned hooks). The plan document is piped to `apply` byte-for-byte without trimming (bounded to 2 MiB with explicit overflow detection). Blocked (read-only/Nix) harnesses are set aside, the rest are re-planned once, and the CLI's `reason`, `path`, `manual_snippet`, and any companion skipped-edit notice are printed after exit. Only a confirmed pre-commit stale-plan CAS error is re-planned once (and never while quitting). `doctor` exits non-zero when unhealthy but its report still wins; all failed findings (uncapped in the receipt), deduplicated harness warnings (`PlanEdit.warnings` + `doctor` `severity: "warn"`, such as `agy < 1.5.27`), and post-apply approval notes (`PlanEdit.notes`, such as Cursor MCP enable or Codex `"Approve the Codex hooks the next time you launch it."`) show calmly with their `fix_command` on Apply and in the exit receipt. Non-fatal `secret_store` warnings (macOS owner-only file secret store pending Developer ID signing) stay strictly in `agentchat doctor` and are hidden in the installer so a healthy macOS setup finishes cleanly with `"Setup complete"`. When the CLI plan includes a `restart_note`, Apply and the exit receipt show `"Restart open agent sessions to load Agent Chat."` (mentioning Paseo daemon only when Paseo is detected) without crowding Go Live. There is no command preview line. A clean finish (no warning or failure rows) rests at 100% for 0.7 s, then moves on to Go Live by itself (`enter` moves on at once); with any note it waits for `enter`. |
| Ready | none | One `Next step` badge, the copyable prompt (`c`, click, OSC 52 + `wl-copy`/`pbcopy`/`xclip`, plus native terminal text highlighting with `MouseModeNone`), a 3-step tracker, and a looping two-terminal demo. Arriving, the headline shows first, Next Step (with its caption) slides up from below on a spring, and your terminal waits 0.5 s, then fades in from the background before it types. Its `👤` and `🤖` marks cannot be colour-blended, so whenever a terminal fades (in or out) they go faint through the middle of the fade and give way to blanks while the box is mostly faded, never hanging bright over a terminal that is not there yet. Agent replies stream in a word at a time (a little brisker than the typed lines); the finished exchange holds 4 s after the last reply has streamed, then both terminals, their contents and the braided braille bridge between them (a comet per message, the receiving border flashing as it lands) fade out together to the background at 60 fps, the area stays empty for 1 s, and the demo restarts. The prompt pill's quote marks are `th.mute`. No confetti: arriving opens a celebration in the backdrop (a cascade, burst or shockwave), and `r pulse` sends another (hidden with `--reduced-motion`). When doctor failed or zero harnesses are connected, Ready and the exit receipt qualify the state and point at recovery commands rather than claiming unconditional readiness. |

Stdin rules (Law L9): `setup` receives the installer's own terminal on stdin (`cmd.Stdin = os.Stdin`) while
stdout is a pipe, which is exactly what `require_interactive_tty(_, json_stdout = true)` in `apps/cli/src/ipc.rs`
accepts. Read-only commands get no stdin; `clients apply` gets the plan on a pipe. Every call has a timeout (30 s
reads, 45 s plan, 90 s install commit / apply, 60 s doctor, 15 min sign-in), and any document whose
`contract_version` is not `1` is refused with an "update Agent Chat" message.

Mutation honesty: on fresh interactive installs launched from `install.sh`, quitting before Apply leaves zero
binaries, zero LaunchAgent/systemd files, zero persistent state directories, and zero background daemons on disk.
On already-installed runs, quitting before Apply runs only the two read-only commands (plus `setup` if the person
chose to sign in). The shell summary keeps one grid shared with `packaging/install.sh` (two-space indent, mark,
ten-cell label, value): `✓ Ready` + `→ Next step` on completion, `· Closed  Nothing was changed. Run it again any time.`
on an untouched or uncommitted staged quit, and distinct lines when sign-in happened on an existing install or
Apply had started. `q` during a write (commit install or `clients apply`) waits for that command to finish. Flags:
`--demo` (a simulated backend that starts no process and touches nothing; the header shows a `demo` tag),
`--server <url>`, `--agentchat-bin`, `--reduced-motion`, `--light`/`--dark`, `--plain`,
`--backdrop auto|wave|singularity|loom|matrix`, `--intro pulse|spring`.
Without a terminal it prints a read-only report and the command to run. Zero em dashes anywhere.

Backdrops (prototype: `backdrop.go`, `singularity.go`, `loom.go`, `matrix.go`): behind every page a procedural ASCII
picture plays in generous empty space, after the Lip Gloss layout example's dim character field behind a dialog. There is
no artwork and no embedded asset; each picture is a pure function of one ribbon clock (seconds of drift, quickened on Go
Live) and a few Harmonica springs, cached per clock step and recomputed at most 20 times a second.

| Style | What it is | Celebration |
| --- | --- | --- |
| `wave` | Four twisting ribbons (sine centre lines, an even silk width the twist narrows but never pinches or balloons, specular ridge) on every other column from `-=+*#%@`, in the violet to pink half of the brand: `#5B45E0` edges, a `#9C8CFF` to `#D96BFF` body and `#D96BFF` to `#FF79B8` ridges (no coral or amber, which turn brown on a green terminal). A step change swells them and glides them to that step's pose. | Go Live: two more ribbons fade in, the rhythm quickens, a warm shimmer sweeps, and a shockwave ring rolls out from the page. |
| `singularity` | A faithful port of charm-lab's Singularity Sign-in black hole (fable-5-2-medium `singularity.go`): circular event-horizon shadow, a tilted accretion disk crossing in front of its lower half with the original log-spiral swirl, texture and `1 + 0.3 cos` Doppler beaming, the lensed photon ring, the ` .·:;+*x%#@` ramp in the hot palette (deep purple, violet, pink, orange, yellow, white) with its faint glow behind each glyph, and a twinkling starfield, turned by the original's Harmonica spin spring (integrated into the swirl phase rather than multiplying the clock, so it speeds up smoothly): 1.0 before sign-in, winding from 1.8 to 3.0 while the browser does its part, 5.0 for 3 s once signed in, then a lively 2.4. Motes spiral into the horizon as it spins (faster the faster it turns), flashing the ring as they cross. Where the original painted black it paints nothing (the shadow is the terminal background, glows blend from it), and on Sign in the page shifts down slightly when vertical room allows so the full hole (upper photon ring, shadow, and front disk) fits unclipped below the header halo. The hole has one fixed place per window (`singAnchor`), anchored to the fixed-height Sign in page (`signInRows`), so it never resizes or shifts: not between choosing, connecting and signed in, and not while it fades out as Tools arrives. | A fresh sign-in (and `r`) flashes the ring, sends the original's 140 outward motes and pulls 26 more in. |
| `loom` | The real harnesses (`claude`, `codex`, `cursor`, `gemini`, `opencode`, `zed`, `antigravity`), each wearing the two-cell `🤖` robot glyph on a slow squircle orbit hugging the page's clearing (about 18 columns and 8 rows outside it, capped at 48 by 17 cells, kept 3 rows clear of the header and key bar), following the Tools switches live with per-harness Harmonica connection springs: switching a harness off retracts its strands with a cool inward power-down ring and smoothly fades in the bypass arc, while switching one on extends glowing tendrils to link it with a warm outward wake-up ripple (without teleporting unrelated comets in flight). Active harnesses wear a pulsing halo, bright `🤖`, and crisp name, trading braille quadratic Bézier comets with tapering tails and triple landing ripples; dormant ones sit dimmed with no halo or traffic. Behind, faint nebula dust and dim drifting stars. A harness and its label show whole or not at all. No relay box, no made-up names. The orbit's centre and radii ride Harmonica springs (`orbitTo`), so changing page inside the loom (Tools, Apply) breathes the orbit, its harnesses and their tendrils to the new clearing the way a harness connects, instead of snapping in one frame; it snaps only on its first frame, after a resize, with `--reduced-motion`, and while it is not on screen, so it always fades in already settled at the page's own shape. | A step change bursts from one harness to three; Go Live freezes the outgoing Apply orbit in place while it fades out before the Matrix rain fades in, and `r` sends a burst from every switched-on harness. |
| `matrix` | A faithful port of charm-lab's Glyph Rain (opus-5-5-high `aurora.go` drawRain) with only the glyphs swapped: all 45 half-width katakana (U+FF71..U+FF9D), digits and `:."*+-<>\|_`, each one cell wide (tested). Streams on `x = i*2`, 6 to 24 long at 0.15 to 0.60 rows a frame, mutating `(seed + y*7 + int(t*4)*(k%3)) % len`, bold white heads, `#FF5FAF` to `#B04CD8` to `#6B50FF` tails fading towards the background, and the dim violet two-glyph wall shimmering with fbm. Each stream keeps its speed and length and takes a fresh seed per pass, so the rain is a pure function of the clock. | Arriving on Go Live (and `r`), a curtain of bright drops falls in from the top, opening from the middle, as the steady rain fades in. |

`auto` (the default) plays `wave` on Welcome, `singularity` on Sign in, `loom` on Tools and Apply, and `matrix`
on Go Live (faded in behind the arrival cascade). Whenever the picture changes (a step in `auto`, or `v`), the change
takes 1.6 s in two clean phases (`xfadeAlpha`), so two pictures never smear over each other: the old picture (glyphs,
glows, motes and stars alike) fades all the way out to the terminal's background by 42 %, the window rests empty for a
breath, and from 50 % the new one fades in, each cell at its own moment, the middle of the window first with a little
noise. An outgoing Singularity keeps its fixed place and an outgoing Loom its last orbit while they fade; with
`--reduced-motion` it switches at once. `v` cycles `auto`, `wave`, `singularity`, `loom`, `matrix` on any page,
`b` cycles strength (`subtle`, `medium`, `off`), and `f` cycles how the picture gives way to the page: `feathered`
(default; a distance field from each page line's text span, a row counting two columns, leaves nothing within 3 columns
or 1 row and tapers back to full strength by 13 columns, or 7 for the two ported shaders) or `framed` (the padded clearing with a faint
rounded hairline blended from the background, drawn only along the clearing's real edges; Go Live keeps a plain
clearing). All three keys are ignored while typing in the Self-hosted field. Every shade is blended from the terminal's
reported background. The picture runs full-bleed, from the top row to the bottom row: on the header and key bar only their own runs of text
(words a short gap apart run together) are kept clear, with the same 3-column margin, so rain falls past them. It only
ever writes glyphs into blank cells; every
other byte of the page, including styled blanks such as the prompt pill, is copied through in one pass with the page's
style restored after each glyph. When nothing else moves the 60 fps frame loop stops and a 20 fps `waveTickMsg` moves the
picture; with `--reduced-motion` or the backdrop off nothing ticks and each style rests on one pose.

### `packaging/install.sh`

POSIX `sh` bootstrap for `curl ... | sh` on Linux and macOS (`x86_64`, `aarch64`). It prints `🤖 Agent Chat`,
`✓ System`, `✓ Installer`, `✓ Verified sha256 ...`. On a fresh interactive install (TTY available, `--no-setup`
not passed, no existing install in `BIN_DIR`, non-managed host), it stays **consent-first**: it stages the
verified, quarantine-stripped binaries in a private `0700` temp directory (auto-cleaned on `EXIT`/`INT`/`TERM`)
with zero writes to `~/.local/bin`, zero LaunchAgent/systemd files, zero state/data/config directories, and zero
background daemons started, then launches the staged `agentchat-install` TUI first (`--install-commit` +
`--installed-bin`). Quitting before Apply stops any ephemeral staged daemon started during sign-in and removes any
newly created state/data/config directories so the machine stays 100% untouched. Only when the user commits in
Apply are the verified binaries promoted into `BIN_DIR`, `install.json` (+ `agentchat-update` on hosted
`/install/unix`) written, and the persistent LaunchAgent / systemd user service registered and started. On re-run
over an existing install, binaries upgrade in place; if the device is already signed in (`status --json`
`connected: true` or persisted store), the upgrade finishes cleanly, while an installed-but-unconfigured device
(e.g. after `--no-setup`) launches `agentchat-install` (or prints the exact setup command if non-TTY) instead of
silently exiting. With `--no-setup` or no terminal (CI, containers, managed hosts), scripted mode installs binaries
and services directly without requiring a TTY and prints the shell-quoted setup command when appropriate. Steps: validate `AGENTCHAT_RELEASES_URL`/`--releases` as `https://` or `file://` (enforcing
HTTPS-only redirects across `curl` and `wget`), detect Rosetta 2 Apple Silicon hosts on macOS (`hw.optional.arm64` /
`sysctl.proc_translated` -> `darwin-aarch64`), download `<releases>/agentchat-<os>-<arch>.tar.gz` and
`<releases>/SHA256SUMS`, verify the archive's SHA-256 before unpacking, refuse absolute paths, `..` traversal,
symlinks, hardlinks, and special archive entries, resolve each allowlisted regular binary uniquely (`agentchat`,
`agentchatd`, `agentchat-mcp`, `agentchat-install`, optional `agentchat-tray` skipped on Day-1 macOS), strip
`com.apple.quarantine` non-recursively on staged macOS binaries before first exec, acquire a per-`BIN_DIR` lock,
preflight destination paths, stage all binaries onto the destination filesystem and promote atomically with rollback
on failure. On Linux with a systemd user session it writes safely escaped `agentchatd.service`,
`agentchat-tray.service`, and `agentchat-url-handler.desktop`, surfacing any `daemon-reload`, daemon, optional tray,
or `xdg-mime` failure as an explicit warning. On macOS in an Aqua GUI session (unless `AGENTCHAT_NO_LAUNCHD=1`) it
writes an XML-escaped `~/Library/LaunchAgents/dev.agentchat.daemon.plist` matching
`packaging/macos/dev.agentchat.daemon.plist.template`, runs `launchctl bootout` + 3x `bootstrap` retry + `enable` +
`kickstart -k`, and falls back cleanly to `"supervisor": "on_demand"` + detached `agentchatd --daemonize` if
headless or `bootstrap` fails; when `BIN_DIR` is missing from `PATH` on macOS, it prints a copy-pasteable zsh
`PATH` command without editing `~/.zshrc`. Elsewhere the CLI starts `agentchatd` on first use. `--from <dir>`
verifies every resolved binary (including nested paths) when `SHA256SUMS` is present and rejects duplicates;
`--server <url>` is validated and passed through. The embedded unit, desktop, and LaunchAgent templates are kept
identical to `packaging/linux/*` and `packaging/macos/dev.agentchat.daemon.plist.template` by
`TestInstallScriptUnitsMatchPackaging` and `TestInstallScriptPlistMatchesPackaging`. The checksum proves integrity,
not authenticity: signed manifests remain `SEC-FUT-06`, and publishing the archives is `L-008` in
[human-in-the-loop.md](../operations/human-in-the-loop.md). The server-hosted `/install/unix` script
(`apps/server/resources/install/install.sh`) stays synchronized with `packaging/install.sh` on the archive, systemd,
LaunchAgent, Rosetta 2, quarantine, zsh `PATH` hint, and `agentchat-install` flow backed by `AGENTCHAT_RELEASES_URL`
(Cloudflare R2 CDN); note that Laravel Cloud's nginx front proxy returns `403` on `.sh` paths (`/install.sh`), so
`/install/unix` is the canonical public endpoint.

### Uninstall & Clean Reset Contract

When building `agentchat uninstall` (or wiping a test machine to a true first-run state), **every** surface below must
be cleaned — missing the OS keyring (or portable headless secret file) causes a freshly installed `agentchatd` to
silently resurrect the old device identity and skip sign-in. Inspect exact paths **before** removing binaries, and
never run `rm -rf` with wildcards like `agentchat*.service` or unguarded environment variables:

1. **Discover exact daemon paths (first, while `agentchatd` is still installed):** run `agentchatd paths` and note the
   printed `config_dir`, `data_dir`, `state_dir`, `cache_dir`, and `runtime_dir` (which honor custom `XDG_*` roots on
   Linux/macOS, including the `/tmp/agent-chat-<uid>` runtime fallback when `XDG_RUNTIME_DIR` is unset).
2. **Harness configs (global and per-workspace, while `agentchat` is still installed):**
   - Global: `agentchat clients apply --disable agy,claude,codex,opencode,cursor,zed,gemini --yes`
   - Each workspace where `--workspace` setup was previously run: `agentchat clients apply --workspace --disable agy,claude,codex,opencode,cursor,zed,gemini --yes`
   This removes owned entries cleanly without breaking dotfile symlinks or `0600` permissions.
3. **Background services & desktop integration:**
   - **Linux:** stop and disable `agentchatd.service` and `agentchat-tray.service`, then remove only the exact owned files under `${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/` (`agentchatd.service`, `agentchat-tray.service`), `${XDG_DATA_HOME:-$HOME/.local/share}/applications/agentchat-url-handler.desktop`, and the installed `agentchat-*-symbolic.svg` icons under `${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/scalable/status/`, followed by `systemctl --user daemon-reload`.
   - **macOS:** unload `launchctl bootout "gui/$(id -u)/dev.agentchat.daemon"` (if loaded) and remove `~/Library/LaunchAgents/dev.agentchat.daemon.plist`.
4. **SecretStore / OS keyring (CRITICAL):** secrets are stored under `Brand::CURRENT.reverse_dns` (`dev.agentchat` in
   `brand.toml`), **not** `agent-chat` or `agentchat`.
   - Linux Secret Service (`zbus-secret-service-keyring-store`): clear entries with `secret-tool clear service dev.agentchat`.
   - Portable / headless `FileSecretStore` (`AGENTCHAT_SECRET_STORE=file` or headless macOS/Windows v1): stored under `<state_dir>/secrets` (removed in step 6).
   - Native macOS Keychain / Windows Credential Manager (post-v1): clear entries under service `dev.agentchat`.
5. **Binaries & updater quarantine:** remove `agentchat`, `agentchatd`, `agentchat-mcp`, `agentchat-tray`,
   `agentchat-install`, `agentchat-update`, `.agentchat-update.lock`, and any `<bin_dir>/.agentchat-old/` or `<bin_dir>/.agentchat-stage-*`
   update directories from your install bin directory (`${AGENTCHAT_BIN_DIR:-$HOME/.local/bin}`, or `/usr/bin` for an
   Arch package via `pacman -R agent-chat`).
6. **Local state, config, data, cache, and runtime socket:** remove the exact `state_dir` (including `install.json`,
   `update.journal`, `server_url`, `daemon.endpoint`, `ipc.cookie`, `daemon.lock`, `locks/self-update.lock`), `data_dir`
   (including `agentchat.db`, `store.db.pre-v*.bak`, `store.snapshot.json`), `config_dir`, `cache_dir`, and `runtime_dir`
   paths reported by `agentchatd paths` in step 1 (only when non-empty and ending in `agent-chat` or `agent-chat-<uid>`).
7. **Upgrade hygiene (existing users — distinct from clean reset):** `agentchat update` and re-running `/install/unix`
   (or `/install.ps1` on Windows, or `packaging/install.sh`) are intentionally non-destructive — they verify SHA-256
   checksums, stage/swap the 5 binaries via `<bin_dir>/.agentchat-old/<tx_id>/`, write `<state_dir>/install.json` +
   `<state_dir>/server_url`, preserve the `service=dev.agentchat` keyring identity + idempotent harness configs, and
   gracefully restart `agentchatd` (or report `restart_pending` when a legacy/unowned daemon requires manual restart).
   Any long-lived agent session started prior to the upgrade keeps its existing in-memory `agentchat-mcp` child process
   (`U2`) and receives live guidance/restart continuity from the upgraded daemon until that session reloads (`U4`–`U7`).

### Installer verification

`mise run installer:check` (part of `mise run verify`) runs `gofmt -l`, `go vet ./...`, and `go test ./...` in
`apps/installer`. The tests re-execute the test binary as a fake `agentchat` and drive the real `cliBackend`
through every subprocess contract (argv, stdin kind, JSON, cancel), walk every screen frame-exact at `120x38` and
`80x24`, check that the backdrop never changes a page cell, the header, the key bar or the clearing (`backdrop_test.go`), check the Ready demo invariants (one `Next step`, link pasted in one frame, 18-22 s loop), run
`packaging/install.sh` against a stub `systemctl` in a throwaway `HOME`, and fail the build if config logic
(`TestZeroConfigLogicInGo`) or an em dash (`TestNoEmOrEnDashAnywhere`) appears. PTY and screenshot evidence stays
outside Git (`AGENTCHAT_SHOTS_DIR` must point outside the repo).

## Verification

- `platform_api::conformance`: `platform-portable/tests/conformance.rs` (Linux/macOS/Windows flavors),
  `platform-macos/tests/conformance.rs`, `platform-windows/tests/conformance.rs`, and
  `platform-linux/tests/desktop_dbus.rs`, which starts a private `dbus-daemon` (no service activation)
  with a fake `org.kde.StatusNotifierWatcher` and a fake `org.freedesktop.Notifications` server, re-runs
  itself inside that session, and drives the real ksni tray (registration, SNI properties, pixmaps,
  dbusmenu click, activation, icon update) and the real notifier (escaping, actions, `replaces_id`,
  foreign-signal filtering, withdrawal). Hosts without `dbus-daemon` print a notice instead. It asserts
  `ItemIsMenu = false` and that `Activate` emits `TrayEvent::Activated`.
- `platform-linux/tests/gtk_panel.rs` starts a private `gtk4-broadwayd` (GTK's HTML5 backend, so nothing
  appears on the developer's desktop) in a throwaway `XDG_RUNTIME_DIR`, re-executes itself with
  `GDK_BACKEND=broadway`, and drives the real widgets: Inter registration, the floating card (plain
  English, countdown, latest-token clicks, in-place `Allowed · continuing` then 1.2 s exit, inline
  reply as a typed `SendEditedReply`, `Later` parking, expired-wait parking), every popover section,
  both dials, setting confirmations, copy link, quick connect, footer, toggle/Escape bookkeeping, and
  `GtkPanelHost` start/send/stop across threads (broadway has no layer shell, so this also covers the
  floating-window fallback). Hosts without `gtk4-broadwayd` print a notice instead.
- Live desktop check on Omarchy: `mise run conformance:desktop` (builds fresh `agentchat-tray` sibling, then runs `agentchatd conformance --desktop`).

## Integration notes (Phase 4)

Adding these dependency edges changed `Cargo.lock` (no new external crates; every package was already
locked): `presenter → {agentchat-protocol, agentchat-policy}` (+ dev `serde_json`) so reducers can mint
typed decisions and golden tests can read JSON; `shell → agentchat-presenter` (+ dev `async-trait`);
`cli → {agentchat-shell, agentchat-presenter}` (reuse the IPC client and copy catalog);
`platform-portable → getrandom` (OS CSPRNG); `daemon → {agentchat-protocol, async-trait}` (to implement
`ports::Clock` / `SpawnPort` / `WorkerRuntime`). `tools/check-ownership.mjs` flags `Cargo.lock` for
this reason only.

AUTO-LIVE-001 (WP-3) added `platform-linux → {agentchat-viewmodel, agentchat-protocol,
agentchat-policy}` (Ring 3 → Ring 0) and the optional `desktop`-only gtk-rs graph (`gtk4`,
`gtk4-layer-shell`, `pango`, and their MIT/Apache-2.0 dependencies) to `Cargo.lock`, plus
`shell → agentchat-protocol` (+ dev `agentchat-policy`). Root `Cargo.toml`, `arch.toml`, and
`deny.toml` are unchanged.
