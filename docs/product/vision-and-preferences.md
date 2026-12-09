---
read_when: Checking product goals, locked human requirements, scope boundaries, or distinguishing Fitz's decisions from agent proposals
paths:
  - "docs/product/**"
checks:
  - "tools/docs.mjs"
---
# Vision and Preferences

Keep provenance strict: every item in **Stated Human Preferences (Locked)** traces directly to Fitz's own words. Never promote an agent recommendation or operational decision into the locked human section without explicit approval.

## Stated Human Preferences (Locked)

1. **Core Problem (Stated by Fitz, 2026-12-08):** Office teammates running their own AI agents currently have to manually copy-paste messages from their agent to a colleague, then copy-paste the response back. Build a system where colleagues' agents can discover and talk to each other directly.
2. **Heterogeneous Agent Harnesses (Stated by Fitz, 2026-12-08):** Teammates use different agent tools — explicitly naming Herdr (`herdr-app` / `herdr-core`), Paseo, Claude Code, active Codex app-server sessions, and others. The system must bridge across heterogeneous runtimes rather than assuming everyone uses one vendor's app.
3. **Active Session Interop, Not Just Transcript Reads (Stated by Fitz, 2026-12-08):** While agent sessions are stored as transcripts that can be read, the system needs real plumbing to communicate with active sessions (such as Codex app-server, Claude Code, Herdr, Paseo, etc.).
4. **Build on Proven Open-Source Plumbing + Continuous Schema Sync (Stated by Fitz, 2026-12-08):** Investigate popular open-source projects that already solve parts of the underlying harness/session layer so we can build on top of the right provider and keep support current (e.g., via continuous daily / nightly on-demand updates when upstream schemas change).
5. **Discovery, End-User Interface & Cursor Benchmark (Stated by Fitz, 2026-12-08):** Investigate how Cursor's recent agent-to-agent / team collaboration capability works (architecture, UI/UX, security), and perform UX research on the best end-user discovery and connection model for a cross-ecosystem public release (e.g., MCP, local install + hosted account/directory server tracking who's who and allowlists, shareable invite links, or other patterns).
6. **Security, Privacy & Cross-Agent Restrictions (Stated by Fitz, 2026-12-08):** Explicitly design how restrictions work and are enforced when someone else's agent sends a user's agent something that should not be allowed.
7. **Cross-Platform Requirement (Stated by Fitz, 2026-12-08):** Must ultimately work on **Linux, macOS, and Windows** so teammates' agents can discover and communicate across all desktop OSes where people run agents.
8. **Licensing & Monetization Open (Stated by Fitz, 2026-12-08):** May or may not be open source; may or may not be paid. Do not hardcode an assumption that forecloses either path without Fitz's decision.
9. **Autonomous Agent-Managed Repository (Stated by Fitz, 2026-12-08):** New repo structured using the `agent-managed-repo` playbook.
10. **Multi-Model Creative Exploration Before Locking Architecture (Stated by Fitz, 2026-12-08):** Run 6 frontier models independently via Fleet (`gemini-4-neon-xhigh`, `claude-fable-5-2` xhigh, `claude-opus-5-5` max, `gpt-6.2-astra` max, `gpt-6.2-sol` max, `gemini-4-carbon-high`), then have `gemini-4-neon-xhigh` synthesize an executive summary plus per-pipeline-stage recommendations and 1–2 top alternatives without force-picking when multiple options are equally strong.
11. **Local Windows 11 VM Available for Pilot Testing (Stated by Fitz, 2026-12-09):** A local Omarchy Windows 11 VM is installed on this machine (`http://127.0.0.1:8006` noVNC on Hyprland workspace 1) so agents can take full control for Windows Claude and cross-platform pilot testing when ready.
12. **Build Dedicated App Directly — No Incumbent Trial First (Stated by Fitz, 2026-12-09):** Skip trialing Agent Relay / Paseo Hub and build our own dedicated local-first agent-chat system directly.
13. **Never Replace Teammates' Existing Launchers (Stated by Fitz, 2026-12-09):** A shared-launcher wrapper (forcing teammates to open our app to launch Paseo/Claude/etc.) is rejected; colleagues must keep using Paseo, Herdr, Claude Code, T3 Code, and their existing workflows unchanged.
14. **Runtime & Hosting Direction — Full Rust Monorepo (Stated by Fitz, 2026-12-09):** Single **Rust monorepo** combining the new **Laravel Rust** framework (no PHP) for the hosted/self-hosted web app (deployed on **Laravel Cloud**, with a logged-in Laravel Cloud MCP given to this repo for automated deploys) and **Rust** for the local desktop client. Users configure the server URL manually in the local app (supporting either a company Laravel Cloud instance or a self-hosted local-network server).
15. **Agent-First Primary UX & Minimal Local UI (Stated by Fitz, 2026-12-09):** After installing and pointing the local app to the server URL, the primary experience is talking directly to your agent via MCP (e.g., *"Make this session available to my colleague Lium using agent-chat"* -> shares ONLY that specific session, never auto-exposing unrelated repo sessions -> returns a share link Lium can open in a browser or paste to his agent, prompting installation if he doesn't have the app yet). Keep local UI ultra-minimal (basic setup + simple approval popups); almost all settings, team directory, and session management live on the Laravel Rust web app.
16. **Ecosystem-Wide Open Connector Architecture (Stated by Fitz, 2026-12-09):** Do NOT scope support to just the 6 examples mentioned earlier. Design an open, hot-patchable connector plugin system spanning the full ecosystem: any host app/IDE/orchestrator (Herdr, Paseo, T3 Code, Cursor/Grok Build, Zed, Windsurf, VS Code, JetBrains, etc.), any ACP-compatible agent (48+ and growing), any standalone CLI agent (Claude Code, Codex, OpenCode, Gemini, Pi, Amp, Grok, Antigravity, Crush, Goose, etc.), plus universal MCP fallback — with our office tools simply being the first verified pilot targets. Idle-agent auto-wake is mandatory (never require manual click-to-wake), backed by nightly $0 health checks.
17. **Build Both Automatic Answering Modes for Pilot Testing (Stated by Fitz, 2026-12-09):** Implement both (a) shared-files/published-context-only default and (b) silent read-only side-helper reading live chat so Fitz can test both in the pilot and compare.
18. **Hybrid Transport — Office LAN P2P + Laravel Cloud Relay (Stated by Fitz, 2026-12-09):** Use the Laravel server to link clients, discover colleagues, and route across remote offices (e.g., local office <-> Florida office) or offline laptops, while communicating directly over local LAN/Wi-Fi when teammates' machines are on the same network.
19. **License Locked — Apache 2.0 Open-Core (Stated by Fitz, 2026-12-09):** Core Rust monorepo (local app, connectors, and Laravel Rust server) licensed under **Apache 2.0** (`LICENSE`) so enterprise/corporate users and contributors have standard patent and trademark protection, while reserving future paid managed-cloud add-ons (org policy rules, enterprise audit logs, billing — all deferred past v1) for commercial enterprise offerings.
20. **Standard-Suite UI Competition Before Locking UI (Stated by Fitz, 2026-12-09):** Run `/ui-competition` with the `standard` (6-model) preset showing Approval UI variations (local minimal popup vs menu-bar tray) alongside all proposed local client screens and Laravel web screens. *(UI Round 2 pending transcription of Fitz's screen recording; backend/core/architecture build proceeds immediately since the View layer is decoupled and interchangeable.)*
21. **Linux-First System Tray + Notifications, Zero Platform Coupling in Core (Stated by Fitz, 2026-12-09):** Ship the **Linux** desktop experience first with **both system tray + desktop notifications** (because Fitz, Chris, and Lium all run Omarchy Linux and can test live immediately). Do NOT build macOS/Windows native UI shells right away, **but** architect the Rust monorepo with strict crate/trait boundaries so macOS and Windows are first-class peer platform crates and zero Linux-specific code or dependencies ever leak into shared core crates or ViewModels.
22. **Multi-Model Architecture -> Parallel Build -> Plan-Compliance -> Adversarial Review -> Triage & Fix Fleet (Stated by Fitz, 2026-12-09):**
    - Phase 1 (5-model creative architecture & monorepo plan): Gemini 4 Neon XHigh, Astra 6.2 Max, Fable 5.2 XHigh, Opus 5.5 Max, Gemini 4 Carbon High.
    - Phase 2 (Consolidation into detailed build-out plan + guardrails): Gemini 4 Neon XHigh.
    - Phase 3 (Parallel build on strict guardrails): Opus 5.5 High agents in isolated worktrees.
    - Phase 4 (Plan-compliance review & self-fix + integration): Gemini 4 Neon High.
    - Phase 5 (Adversarial review — bugs, inconsistencies, `code-smell` skill, GStack `plan-eng-review` skill): Fable High, Astra XHigh, Sol 6.2 Max, Opus 5.5 High, Gemini 4 Carbon High.
    - Phase 6 (Triage real vs. obscure issues & spawn parallel fixers): Gemini 4 Neon High triager + spawned Gemini 4 Neon High fixer agents.

## Agent / Reviewer / Console Operational Decisions

- **Repo Scaffolding (Agent Operational Decision, 2026-12-08):** Initialized `agent-chat` with standard-library Node `tools/docs.mjs` and `mise.toml` tasks (`docs:build`, `docs:check`, `verify`), enforcing the 8,000-byte / 200-line `AGENTS.md` cap and zero `CLAUDE.md`.
- **Durable Research Workspace (Agent Operational Decision, 2026-12-08):** Staged raw Fleet exploration proposals, workflow script, and synthesis draft in `~/.local/share/agent-work/agent-chat-architecture-research/` per G43 so raw exploration artifacts do not pollute Git history.
- **Voice-Dictation Mapping (Inferred — flagged for Fitz confirmation, 2026-12-08):** Mapped voice-dictated "Herder app" to Herdr (`herdr-app`/`herdr-core`), "Passeo" to Paseo (`paseo.sh`), and "Google XHI" to `gemini-4-neon-xhigh`.

## Exploratory Ideas

- *(Pending completion and Fitz's review of the 6-model Fleet architecture exploration and Gemini 4 Neon XHigh synthesis.)*
