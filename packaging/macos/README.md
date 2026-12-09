# macOS Packaging (Post-v1 Checklist)

Post-v1 native macOS packaging checklist (architecture & `platform-macos` conformance already live in v1):
- Signed `.app` bundle + notarization via `notarytool`
- `SMAppService` LaunchAgent registration for `agentchatd` and `agentchat-tray`
- `LSApplicationQueriesSchemes` / `CFBundleURLTypes` for `agentchat://`
- `NSStatusItem` (`objc2-app-kit`), `UNUserNotificationCenter`, `apple-native-keyring-store`, `LOCAL_PEERCRED`, Touch ID `UserPresence`
- Verify `sun_path <= 104` bytes (`/tmp/ac-<uid>/d.sock`)
