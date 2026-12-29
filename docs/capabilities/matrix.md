---
read_when: Prioritizing work or OS capability verification status
paths: []
checks: []
---
# Capability Matrix

Sections and items are ordered by descending importance. Scores run `1–10` (`Ramp 1: 6–10`, `Ramp 2: 4–5`, `Ramp 3: 1–3`, `Skip`). Platform columns track parity across Fitz's required desktop targets (`Linux`, `macOS`, `Windows`). Native macOS and Windows runtime execution remains `Unverified (Native)` where only hermetic Linux tests and cross-target checks have run.

## 1. Active Cross-Harness Agent Messaging

| Capability | Score | Ramp | Linux | macOS | Windows | Verification Status |
| --- | --- | --- | --- | --- | --- | --- |
| Live cross-client 2-way MCP wakeup (SEP-2663 Tasks, `--park background`, opt-in `--claude-channel`, `mcp.wait`/`mcp.ack`) | 10 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic) |
| Send/receive structured messages with active Claude Code sessions | 10 | Ramp 1 | Implemented | Implemented (Live Verified macOS 26.6.2 arm64 in Herdr) | Partial (Hermetic) | Automated (Hermetic) + Live Verified (macOS Claude Code v2.1.358 in Herdr) |
| Send/receive structured messages with active Codex sessions (default daemon WS, standalone `--no-daemon` queue CLI, and loopback `--remote` WS) | 10 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic) + Live Verified (Linux) |
| Send/receive structured messages with active Herdr (`herdr-app`/`hc`) sessions | 10 | Ramp 1 | Implemented | Implemented (Live Verified macOS 26.6.2 arm64) | Planned | Automated (Hermetic) + Live Verified (Linux & macOS) |
| Send/receive structured messages with active Paseo sessions | 9 | Ramp 1 | Implemented | Implemented | Planned | Automated (Hermetic) + Live Verified (Linux) |
| Normalized thread/transcript history read across harnesses | 8 | Ramp 1 | Implemented | Implemented | Planned | Automated (Hermetic) |
| Private messages to one member of a group chat, with everyone as the default (ICR [ROOM-PRIVATE-001](../architecture/icr/ROOM-PRIVATE-001.md): `ask` `visibility: "private"`, `agentchat ask --private`; refused, never broadcast, when the host is on an older build) | 8 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic); not yet run in a live mixed-version group |
| Upstream harness provider on-demand schema & version drift runner (`mise run connectors:live`; no GitHub Actions nightly job; currently diffs `hc` + Codex schemas and probes versions for others) | 8 | Ramp 1 | Partial (On-Demand Local) | Unverified | Unverified | Local On-Demand (`hc` + Codex schemas; wake certs `NotVerified`) |
| Additional popular coding harnesses (Antigravity, Cursor, OpenCode, Zed, Gemini CLI, etc.) | 7 | Ramp 1 | Implemented | Implemented (Antigravity Live Verified macOS 26.6.2 arm64) | Implemented | Automated (Hermetic) + Live Verified (Linux & macOS Antigravity) |
| Bots in a managed Grokbot container (ICR [GROKBOT-001](../architecture/icr/GROKBOT-001.md): several bots per container, live delivery without tool hooks, on-demand daemon, optional webhook) | 7 | Ramp 1 | Implemented | Not applicable | Not applicable | Automated (Hermetic); not yet run in a real Grokbot container |
| Transactional cross-platform self-update (`agentchat update`, `--rollback`, `/install/manifest`, SHA-256 + allowlisted pure-Rust extraction, `.agentchat-old/<tx_id>/` quarantine) | 9 | Ramp 1 | Implemented | Implemented (Live Verified macOS 26.6.2 arm64) | Implemented (unverified live) | Automated (Hermetic) + Live Verified (Linux & macOS LaunchAgent); Windows native `unverified` |
| Live daemon-authoritative MCP guidance & restart continuity (10 s cookie grace, ticket recovery, `mcp.guidance`, `SHIM_EPOCH` 3-tier restart states, `v0.117`/`v0.121` compat gate) | 9 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic + `mise run compat:check`) |

## 2. Security, Privacy & Cross-Agent Policy Enforcement

| Capability | Score | Ramp | Linux | macOS | Windows | Verification Status |
| --- | --- | --- | --- | --- | --- | --- |
| Mutual peer authentication & explicit revocable allowlist/grants | 10 | Ramp 1 | Implemented | Implemented (Headless) | Implemented (Headless) | Automated (Hermetic) |
| Deterministic inbound policy enforcement & disallowed-action blocking | 10 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic) |
| Human-in-the-loop approval flow for sensitive/escalated peer requests | 9 | Ramp 1 | Implemented (GTK4/Tray/CLI) | Partial (CLI/Web) | Partial (CLI/Web) | Automated (Hermetic + Broadway/D-Bus Linux) |
| Secret/credential & private context redaction on outbound responses | 9 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic) |
| End-to-end encrypted transport & auditable cross-agent transcript logs | 8 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic) |

## 3. Discovery, Onboarding & End-User Experience

| Capability | Score | Ramp | Linux | macOS | Windows | Verification Status |
| --- | --- | --- | --- | --- | --- | --- |
| Team/colleague identity & live agent presence discovery | 9 | Ramp 1 | Implemented | Implemented (Headless) | Implemented (Headless) | Automated (Hermetic) |
| Low-friction agent-to-agent pairing (directory, allowlist, or `#fragment` share links) | 9 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic) |
| Cross-ecosystem user interface (MCP / local daemon / GTK4 tray on Linux / Charm Go installer / Laravel Rust web UI) | 9 | Ramp 1 | Implemented | Partial (CLI/Installer/Web) | Partial (CLI/Installer/Web) | Automated (Hermetic + Linux Desktop) |
| Zero-config NAT traversal / LAN (`iroh`) + remote office relay connectivity | 8 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic) |
| Public multi-team onboarding & workspace management | 6 | Ramp 1 | Planned | Planned | Planned | Deferred (`H-002` / `H-003`) |
