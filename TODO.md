# Agent Chat Tracked TODOs

Tracked post-release roadmap items.

## Roadmap

### 1. Protocol Versioning & Capability Mismatch UX
- Core rolling compatibility (`IPC_VERSION = 1`, `PROTOCOL_VERSION = 1`, `agentchat update`, health-gate rollback, `mise run compat:check`) is shipped.
- Next: surface richer tray/web notifications when a newer peer uses an unsupported future capability, and ship offline-key Ed25519 release signing (`SEC-FUT-06`).

### 2. Surface Opt-In "Workspace-Only Peer Reads" in Web Settings, Tray & Installer
- Daemon IPC (`account.set_read_scope`) and CLI (`agentchat settings workspace-only-reads on|off`) are implemented.
- Next: expose the same opt-in toggle in Web Settings (`apps/server/resources/js/pages/Settings.tsx`) and the Linux tray panel alongside the Charm installer's Safety screen.

### 3. First-Class `agentchat uninstall`
- Build an official cross-platform uninstaller (`agentchat uninstall`) following the contract in `docs/architecture/platform.md`: strip harness configs safely, stop/remove user services and URL handlers, remove binaries and app directories, and purge OS keyring credentials under `Brand::CURRENT.reverse_dns`.
