# Windows Packaging (Post-v1 Checklist)

Post-v1 native Windows packaging checklist (architecture & `platform-windows` conformance + `requires_daemon_claude_hold` already live in v1):
- Per-user interactive logon scheduled task (**NEVER Session 0 Windows Service**)
- MSIX / code-signed installer + `agentchat://` protocol handler registry entry
- Named pipe with User-SID DACL + `PIPE_REJECT_REMOTE_CLIENTS` (`\\.\pipe\agent-chat-<user>`)
- `windows-native-keyring-store` (DPAPI), `Shell_NotifyIcon`, WinRT Toast notifications
- WSL2 `--wsl-subordinate` bridge & Windows 11 VM (`127.0.0.1:8006`) pilot verification
