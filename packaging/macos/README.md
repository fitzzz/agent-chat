# macOS Packaging & Release Runbook

Day-1 macOS support ships the four core binaries (`agentchat`, `agentchatd`, `agentchat-mcp`,
`agentchat-install`), omitting the headless `agentchat-tray` until Phase 2's unified signed
`AgentChat.app` bundle lands.

> **Verification status:** Phase A code, plist templates, install script parity, and multi-target
> release scripts are tested via Linux unit tests and Darwin Go cross-compiles; live native macOS
> execution remains `unverified` until Phase B completes on macOS hardware.

## Day-1 Native Build & Signing (macOS Host)

Prerequisites on macOS (Apple Silicon `arm64` or Intel `x86_64`):
- Xcode Command Line Tools (`xcode-select -p`)
- Rust toolchain matching `rust-toolchain.toml` (`rustup target add x86_64-apple-darwin` if cross-compiling Intel on Apple Silicon)
- Go 1.26+ (or `mise`)

Build and stage a single Darwin target:

```bash
# Apple Silicon (default on arm64 Macs)
./packaging/build-release.sh --target darwin-aarch64 ./dist

# Optional Intel build
./packaging/build-release.sh --target darwin-x86_64 ./dist
```

What `build-release.sh` guarantees on `darwin-*`:
1. Exports `MACOSX_DEPLOYMENT_TARGET=12.0` (matching Go's minimum macOS 12.0 load command).
2. Builds `agentchat`, `agentchatd`, `agentchat-mcp`, and static Go `agentchat-install` (omitting `agentchat-tray` unless `--with-tray` is explicitly passed).
3. Signs every binary **before** hashing or archiving with `codesign --force --sign "${AGENTCHAT_CODESIGN_IDENTITY:--}" --identifier "dev.agentchat.<bin>"` (default `-` ad-hoc), verifies `codesign --verify --strict`, and asserts `lipo -archs` matches the target architecture.
4. Packs `agentchat-<target>.tar.gz` with `COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata` (falling back to `--format ustar`) and hard-fails if `tar -tzf` lists any `._*` AppleDouble or unexpected entry.
5. Writes `./dist/target-<target>.json` for fail-closed multi-target merging.

## Multi-Target Merge & Publish Order (Invariant U12)

Gather all per-target archives (`agentchat-linux-x86_64.tar.gz`, `agentchat-darwin-aarch64.tar.gz`,
etc.) and their `target-*.json` fragments into one directory, then merge fail-closed:

```bash
./packaging/merge-release.sh ./dist --require linux-x86_64,darwin-aarch64
```

`merge-release.sh` refuses to proceed if any required target is missing, any fragment version
disagrees with `apps/installer/version.txt`, any archive or member SHA-256 mismatches, or any
archive contains AppleDouble `._*` or unexpected entries.

Upload to the immutable versioned CDN prefix in strict `U12` order:
1. `agentchat-*.tar.gz` archives
2. `SHA256SUMS`
3. `release.json`
4. `version.txt` (and `latest` alias) **last**

## LaunchAgent & Quarantine Behavior

- **Canonical plist template:** `packaging/macos/dev.agentchat.daemon.plist.template` (kept identical
  to both `packaging/install.sh` and `apps/server/resources/install/install.sh` by
  `TestInstallScriptPlistMatchesPackaging`).
- **Installed path:** `~/Library/LaunchAgents/dev.agentchat.daemon.plist` (`Label = dev.agentchat.daemon`,
  `RunAtLoad = true`, `KeepAlive.SuccessfulExit = false`, `ThrottleInterval = 2`,
  `ProcessType = Interactive`, `LimitLoadToSessionType = Aqua`, enriched `PATH` including Homebrew
  and `~/.local/bin`, `StandardErrorPath = ~/.local/state/agent-chat/daemon.log`).
- **Supervisor fallback:** In GUI sessions (`launchctl print gui/$(id -u)` succeeds and
  `AGENTCHAT_NO_LAUNCHD != 1`), the installer records `"supervisor": "launchd-user"`, runs
  `launchctl bootout`, retries `launchctl bootstrap` up to 3 times (handling async `bootout`), and
  runs `enable` + `kickstart -k`. In headless SSH sessions, when `AGENTCHAT_NO_LAUNCHD=1`, or when
  `bootstrap` fails (e.g. Background Items disabled), the installer records `"supervisor": "on_demand"`
  and starts `agentchatd --daemonize` detached.
- **Quarantine hygiene:** Both install scripts and `agentchat update` strip `com.apple.quarantine`
  individually per binary (`xattr -d com.apple.quarantine <bin>`, never recursive `-r`) before first
  execution and never re-sign at install time (preserving receipt SHA-256 hashes).
- **Shell `PATH`:** Installers never edit `~/.zshrc`; if `~/.local/bin` is not on `PATH`, they print
  the exact copy-pasteable `echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc`
  command.
- **Socket & secrets (Day 1):** XDG directories (`~/.config/agent-chat`, `~/.local/state/agent-chat`),
  durable `<state_dir>/d.sock` (`< 104` bytes `SUN_PATH_MAX`, `0700`/`0600`, `LOCAL_PEERCRED` +
  `LOCAL_PEEREPID`), and audited owner-only `FileSecretStore` (`0700`/`0600`) surfaced as a non-fatal
  warning in `agentchat doctor`.

## Phase-2 Native Desktop Roadmap (Deferred Behind `H-003`)

Requires Apple Developer ID Application signing + `xcrun notarytool` notarization (`H-003` spend approval):
- Unified signed `AgentChat.app` bundle providing one stable code-signing identity across updates
- Menu bar `NSStatusItem` on OS thread 0 (keeping `#![forbid(unsafe_code)]` and Rule A3 daemon isolation)
- Native `UNUserNotificationCenter` interactive notifications
- `CFBundleURLTypes` / Apple Event `kAEGetURL` handler for `agentchat://` deep links
- Native `LocalAuthentication` Touch ID / Apple Watch / Login Password `UserPresence`
- macOS Keychain secret store with transparent read-through migration from Day-1 `FileSecretStore`
