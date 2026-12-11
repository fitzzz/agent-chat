# Agent Chat Tracked TODOs

Tracked product and release items captured from Fitz (strictly preserving human-stated provenance).

## First-Release & Post-Alpha Planning

### 1. Protocol Versioning, Graceful Backward Compatibility & Self-Update UX *(Stated by Fitz, 2026-12-10)*
Design and build as part of (or right alongside) the first real release:
- **Version negotiation & schema compatibility across all 4 surfaces:** wire schema, local daemon (`agentchatd`), MCP helper (`agentchat-mcp`), and backend relay server (`apps/server`).
- **Keep live sessions working across updates:** releasing an update (even one adding new capabilities or schema fields) must not break existing live Agent Chat sessions or force every user to upgrade immediately. Older and newer peers should continue chatting normally for everything both sides support.
- **Graceful capability/schema mismatch handling (example: newer peer sends an image to an older peer that doesn't support images yet):**
  - Keep the rest of the conversation working.
  - When an unsupported capability or schema element is hit:
    1. **Notify the receiving human** clearly (e.g., via system tray / desktop notification) that an unsupported protocol feature was received and an update is available.
    2. **Notify the sending agent** cleanly (when possible) about what wasn't supported vs. what the peer's schema *does* support, so the sending agent can adapt gracefully instead of failing silently or looping.
- **Open design discussion to run with Fitz before implementation:**
  - Exact UI/UX for both sides (sender and receiver, human and agent) when a version/capability mismatch occurs.
  - Exact self-update strategy (background download, non-disruptive restart preserving active sessions, rollback, and signed release archives — also linked to `SEC-FUT-06` and `L-007` in `docs/operations/human-in-the-loop.md`).

### 2. Retire Temporary Tailscale Alpha Server, Lum ACL & Office Reset Script (`L-007`) *(Stated by Fitz, 2026-12-10, updated 2026-12-11)*
- Public releases now serve from Laravel Cloud (`/install/unix` + Cloudflare R2 bucket `agent-chat-releases`).
- Once Lum and Fitz have each run `curl -fsSL https://agent-chat-production-aqqdz8.laravel.cloud/install/unix | sh` once (rewiring `agentchat-update` off Tailscale), we no longer need the Tailscale alpha path:
  - Remove `agentchat-alpha-dist.service` on Threadripper (via `console@workstation` / Dotfiles).
  - Remove Lum's temporary Tailscale ACL rule (`alex@example.com -> 192.0.2.10 tcp:8765`).
  - Remove the one-off `~/reset-agentchat.sh` on `office-pc`.
  - Retire local `~/.local/share/agent-work/agent-chat-alpha-dist/www/` once release CI (`L-008`) replaces local R2 publishing.

### 3. Surface Opt-In "Workspace-Only Peer Reads" (`1b`) in Web Settings, Tray & Charm Installer *(Stated by Fitz, 2026-12-10)*
- Daemon IPC (`account.set_read_scope`) and CLI (`agentchat settings workspace-only-reads on|off`) ship first with `1a` as default (`off`).
- Next: wire the same opt-in toggle into the Web Settings page (`apps/server/resources/js/pages/Settings.tsx` + user settings sync), the Linux tray panel, and the Charm installer's Safety screen so users can toggle strict workspace-only reads from every settings surface.

### 4. First-Class `agentchat uninstall` & Upgrade Migration Hygiene *(Stated by Fitz, 2026-12-11)*
- Build an official cross-platform uninstaller (`agentchat uninstall`) following the full contract documented in `docs/architecture/platform.md` ("Uninstall & Clean Reset Contract") so nothing lingers across reinstalls or upgrades:
  - Must strip harness configs via the hardened config engine (preserving symlinks and `0600` perms), stop/remove user services and URL handlers, remove binaries + state/config/data/runtime directories, **and** purge OS keyring credentials stored under `Brand::CURRENT.reverse_dns` (`service=dev.agentchat`, not `agent-chat`/`agentchat`).
  - Must also handle legacy upgrade leftovers cleanly (e.g., migrating old `agentchat-update` scripts or stale units/configs from older versions).
