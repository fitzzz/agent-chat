# macOS Packaging (Post-v1 Checklist)

Post-v1 native macOS packaging checklist (architecture, `MacosUdsIpc` with `LOCAL_PEERCRED` UID/PID verification on Unix, and `platform-macos` conformance are already live in v1):
- Signed `.app` bundle + notarization via `notarytool`
- `SMAppService` LaunchAgent registration for `agentchatd` and `agentchat-tray`
- `LSApplicationQueriesSchemes` / `CFBundleURLTypes` for `agentchat://`
- `NSStatusItem` (`objc2-app-kit`), `UNUserNotificationCenter`, `apple-native-keyring-store`, Touch ID `UserPresence`
- Verify `sun_path <= 104` bytes inside per-user private `TMPDIR` or state/home storage (never world-writable `/tmp`), with `0700` directory and `0600` socket permissions
