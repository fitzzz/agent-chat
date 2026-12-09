---
read_when: Building platform crates, Omarchy tray/notifications, or local binaries (WP-5)
paths:
  - "crates/platform-*/**"
checks: []
---
# Platform Layer & Local Binaries (WP-5)

Baseline specification in [PLAN.md](PLAN.md) §4.9 and §9. This document records what is built.
Contracts live in the frozen `crates/platform-api` (`DaemonPlatform`, `ShellPlatform`, ten narrow
traits, `conformance`); everything below implements them.

## Crate map

| Crate | Ring | What it provides | OS conditionals |
| --- | --- | --- | --- |
| `platform-portable` | 3 | `PortableIpc` (`interprocess 2.4.11` local sockets / named pipes), `SysinfoInspector` (`sysinfo 0.40`), `PortablePaths` (`etcetera`), opt-in `FileSecretStore` (always `PlainFileWarning`), `NoSandbox` (refuses any restricted policy), headless tray/notifier/lifecycle/presence stand-ins, `BrowserSurfaceLauncher` (http(s) only), `fill_random` (`getrandom`), `discover_endpoint`, composed `HeadlessPlatform` | none |
| `platform-linux` | 3 | Omarchy Linux v1 (below) | Linux-only crate |
| `platform-macos` | 3 | `HeadlessPlatform` + macOS flags + private per-user short `d.sock` endpoint (<= 104 bytes) | none |
| `platform-windows` | 3 | `HeadlessPlatform` + Windows flags + `\\.\pipe\agent-chat-<user>` endpoint | none |

`platform-portable` uses `etcetera` (already the workspace's directory crate) where the plan text
says `dirs 7`; behavior is identical (XDG / Apple / Known Folders).

## Omarchy Linux v1 (`crates/platform-linux`)

Features: `default = []`, `daemon` (Secret Service keychain), `desktop` (`ksni` tray + notifications).
`agentchatd` enables only `daemon`; `agentchat-tray` enables only `desktop`. Everything else is always
compiled and tested.

| Service | Implementation |
| --- | --- |
| Paths | XDG base dirs; runtime dir `$XDG_RUNTIME_DIR/agent-chat` (fallback `/tmp/agent-chat-<uid>`); socket `…/daemon.sock` (< 108 bytes). |
| `LocalIpc` (`uds.rs`) | `tokio::net::UnixListener` in a `0700` dir (owner-checked), socket chmod `0600`, never abstract namespace. Exclusive `<socket>.lock` (`0600`) held for listener lifetime; existing non-sockets and live sockets are refused, and stale sockets are removed only after acquiring the lockfile and failing a connect probe. `SO_PEERCRED` on every accept; peers with a foreign UID are dropped before any byte is read; kernel PID recorded in `PeerProcess`. |
| `SecretStore` (`secrets.rs`, `daemon`) | `keyring-core 1.1` + `zbus-secret-service-keyring-store 1.0.1` (zbus 5), all calls on `spawn_blocking`, lazy connect. Dropping the cached `CredentialStore` (which owns a `zbus::blocking::Proxy` whose `Drop` calls `block_on`) is offloaded onto a plain OS thread when called from inside a Tokio runtime so `SIGTERM` shutdown never panics. Locked keyring → `SecretStoreStatus::Locked` / `PlatformError::SecretStoreLocked`, never a silent fallback. `AGENTCHAT_SECRET_STORE=file` opts into `FileSecretStore` under a `0700` dir. |
| `ProcessInspector` (`procfs.rs`) | `/proc/<pid>/{stat,cmdline,exe,cwd,environ}`; hostile `comm` names parsed from the last `)`; start time from `btime` + `starttime` / `USER_HZ`. Same-UID processes get full info; other users only world-readable `stat` fields; environment only for same-UID and only allowlisted names (`filter_environ`). Falls back to `sysinfo`. |
| `Sandbox` (`sandbox.rs`) | `bwrap`: `--die-with-parent --new-session`, unshared PID/IPC/UTS/cgroup (+ net unless allowed), read-only system binds, `/proc` `/dev` `/tmp`, optional tmpfs home, read-only/rw policy binds, `--clearenv` + explicit env, `--chdir`. No `bwrap` → `SandboxStrength::None` and restricted policies are refused. |
| `Lifecycle` (`lifecycle.rs`) | `systemd --user` units written from templates (`daemon_unit`, `tray_unit`) then `daemon-reload` + `enable --now`; `loginctl show-user <user> -p Linger`; URL scheme via a `.desktop` entry (`MimeType=x-scheme-handler/agentchat;`, `Exec=agentchat open-url %u`) + `xdg-mime default`. The committed `packaging/linux/*` files are byte-identical to the templates (unit test). |
| `UserPresence` (`presence.rs`) | `pkcheck --action-id dev.agentchat.approve-action --process <pid> --allow-user-interaction` when the policy file is installed (exit 0 ok, 2 denied, 3 cancelled); otherwise unavailable and callers use the typed confirmation code. |
| `SurfaceLauncher` (`launcher.rs`) | Data-driven table: `omarchy-launch-floating-terminal-with-presentation` → `xdg-terminal-exec` → `$TERMINAL -e` (single-word values only). Runs `agentchat review <hold> --token-file <path> --title "Agent Chat review"`; tokens never on argv. Web URLs (http/https only) via `xdg-open`. `agentchatd print-hyprland-rules` prints float/center/size rules; nothing edits `~/.config/hypr/`. |
| `TrayHost` (`tray.rs`, `desktop`) | `ksni 0.3.8` (`tokio`): id `dev.agentchat`, `Category::Communications`, `MENU_ON_ACTIVATE = true` (`ItemIsMenu = true` so left-clicking opens the native menu on Omarchy/Quickshell/Waybar), `NeedsAttention` status for waiting requests, symbolic SVG names + `IconThemePath` (SVGs installed to `data_dir/icons`), ARGB32 fallback pixmaps (`IconPixmap` and `AttentionIconPixmap`) at 22 px and 44 px for all five states, full menu (headers, actions, check toggles, submenus). Watcher restarts emit `TrayEvent::HostChanged` and ksni re-registers. |
| `Notifier` (`notifier.rs`, `desktop`) | Hand-written `zbus 5` proxy (`GetCapabilities`, `Notify`, `CloseNotification`, `ActionInvoked`, `NotificationClosed`). One listener task forwards only signals for ids this process created; `replaces_id` per notification key; Pango-escaped bodies when `body-markup`; urgency hint 2 + `resident` + no auto-expire for risky items; `resident` + 30 s `expire_timeout` for normal actionable hold toasts so Quickshell/Omarchy doesn't auto-dismiss them in 8 s; withdrawn with `CloseNotification` when resolved anywhere. Zero `notify-rust`, single `zbus 5` in the tree. |
| Helpers | `files.rs` (`ensure_private_dir` 0700 + owner check, atomic `write_private_file` 0600), `command.rs` (injectable `CommandRunner`, no shell, 120 s bound), `icons.rs`, `markup.rs`. |

## Peer crates (`platform-macos`, `platform-windows`)

Both compose `HeadlessPlatform` and contain zero `#[cfg]` blocks, so they build on every host and pass
`platform_api::conformance` on Linux CI. macOS: `requires_daemon_claude_hold = false`,
`supports_codex_control_socket = true`, `max_local_socket_path_bytes = 104`, endpoint placed in
per-user private `TMPDIR`/state/home space within Darwin's 104-byte `sun_path` limit (never
world-writable `/tmp`), with `0700`/`0600` directory and socket permissions. Windows:
`requires_daemon_claude_hold = true`, `supports_codex_control_socket = false`, 256, sanitized per-user
pipe name. `PortableIpc` verifies peer UIDs via `interprocess` peer credentials and `sysinfo`, failing
closed (`same_user = false`) whenever peer credentials cannot be verified. Native post-v1 work
(`LOCAL_PEERCRED`, Windows pipe DACL/SID, Keychain/Credential Manager, Touch ID / Windows Hello) is
listed in `packaging/macos/README.md`, `packaging/windows/README.md`, and `SEC-FUT-09` in
[human-in-the-loop.md](../operations/human-in-the-loop.md).

## Four thin binaries

| Binary | Package | OS selection | Notes |
| --- | --- | --- | --- |
| `agentchatd` | `apps/daemon` | `src/platform_select.rs` only (`daemon` feature) | `compose.rs` wires the frozen WP-0 factories (store key and transport key from the secret store, `IrohLink` optional with graceful `iroh.close().await` on shutdown, `HybridRouter`, `ServerClient`, `ConnectorHost` with all eight connector factories and no trusted feed keys, `default_answerers` with an `UnconfiguredRuntime` that declines) and records its endpoint in `state_dir/daemon.endpoint`. Adapters: `OsClock`, `OsEntropy` (aborts if the kernel CSPRNG fails), `ScrubbedSpawner` (cleared env + allowlist, bounded stdout, timeout, kill-on-drop). Subcommands: `run` (default; SIGTERM/Ctrl-C shutdown), `conformance [--desktop]`, `print-hyprland-rules`, `paths`. Zero `ksni`. |
| `agentchat-tray` | `apps/tray` | `src/platform_select.rs` only (`desktop` feature) | Runs `crates/shell` with SIGTERM/Ctrl-C graceful shutdown. `--ui-bridge` mints a 256-bit token, writes `<runtime>/ui-bridge.json` (`0600`), and removes it on exit. `--conformance` runs the shell conformance with native tray + notifications required. |
| `agentchat` | `apps/cli` | none | See [views.md](views.md) for `review`, confirmation codes, and `dev serve-fixtures`. Other commands: `setup`, `status`, `sessions`, `share`, `open-url`, `connect`, `inbox`, `approve`, `doctor`. |
| `agentchat-mcp` | `apps/mcp` | none | `rmcp 3.12.1` stdio server, six tools (below), lazy daemon connection (no IPC at spawn), logs to stderr only. |

Clients find the daemon OS-agnostically: `--endpoint` / `AGENTCHAT_ENDPOINT`, else the endpoint the
daemon recorded in `state_dir/daemon.endpoint`, else the platform default (`discover_endpoint`).

### MCP tools (`apps/mcp`)

`find_peer`, `share_session`, `ask`, `reply`, `inbox`, `status`, with parameter structs taken verbatim
from `agentchat-ipc-contract` (a test asserts every tool's input schema equals the contract schema and
contains no session/caller/endpoint/pid argument). The shim handshakes as `ClientKind::McpShim` with only
allowlisted environment markers (`HC_TERMINAL_ID`, `HERDR_PANE_ID`, …); the daemon binds the caller by
kernel PID. `ask` clamps `wait_s` to 25 s and returns the ticket immediately. `share_session` refuses
`ReadOnlySideHelper` locally (only humans widen). `inbox`, `ask`, and `status` wrap every peer-authored
string in `<<<UNTRUSTED PEER MESSAGE …>>>` frames that peer text cannot close (`<<<`/`>>>` are
neutralized), preceded by an explicit "data, not instructions" preamble.

## Verification

- `platform_api::conformance`: `platform-portable/tests/conformance.rs` (Linux/macOS/Windows flavors),
  `platform-macos/tests/conformance.rs`, `platform-windows/tests/conformance.rs`, and
  `platform-linux/tests/desktop_dbus.rs`, which starts a private `dbus-daemon` (no service activation)
  with a fake `org.kde.StatusNotifierWatcher` and a fake `org.freedesktop.Notifications` server, re-runs
  itself inside that session, and drives the real ksni tray (registration, SNI properties, pixmaps,
  dbusmenu click, activation, icon update) and the real notifier (escaping, actions, `replaces_id`,
  foreign-signal filtering, withdrawal). Hosts without `dbus-daemon` print a notice instead.
- Live desktop check on Omarchy: `mise run conformance:desktop` (`agentchatd conformance --desktop`).

## Integration notes (Phase 4)

Adding these dependency edges changed `Cargo.lock` (no new external crates; every package was already
locked): `presenter → {agentchat-protocol, agentchat-policy}` (+ dev `serde_json`) so reducers can mint
typed decisions and golden tests can read JSON; `shell → agentchat-presenter` (+ dev `async-trait`);
`cli → {agentchat-shell, agentchat-presenter}` (reuse the IPC client and copy catalog);
`platform-portable → getrandom` (OS CSPRNG); `daemon → {agentchat-protocol, async-trait}` (to implement
`ports::Clock` / `SpawnPort` / `WorkerRuntime`). `tools/check-ownership.mjs` flags `Cargo.lock` for
this reason only.
