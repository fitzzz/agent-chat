---
read_when: Prioritizing work or OS capability verification status
paths: []
checks: []
---
# Capability Matrix

Sections and items are ordered by descending importance. Scores run `1–10` (`Ramp 1: 6–10`, `Ramp 2: 4–5`, `Ramp 3: 1–3`, `Skip`). Platform columns track parity across Fitz's required desktop targets (`Linux`, `macOS`, `Windows`).

## 1. Active Cross-Harness Agent Messaging

| Capability | Score | Ramp | Linux | macOS | Windows | Verification Status |
| --- | --- | --- | --- | --- | --- | --- |
| Live cross-client 2-way MCP wakeup (SEP-2663 Tasks, `--park background`, opt-in `--claude-channel`, `mcp.wait`/`mcp.ack`) | 10 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic) |
| Send/receive structured messages with active Claude Code sessions | 10 | Ramp 1 | Implemented | Implemented | Planned | Automated (Hermetic) |
| Send/receive structured messages with active Codex sessions (default daemon WS, standalone `--no-daemon` queue CLI, and loopback `--remote` WS) | 10 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic) + Live Verified (Linux) |
| Send/receive structured messages with active Herdr (`herdr-app`/`hc`) sessions | 10 | Ramp 1 | Implemented | Implemented | Planned | Automated (Hermetic) |
| Send/receive structured messages with active Paseo sessions | 9 | Ramp 1 | Implemented | Implemented | Planned | Automated (Hermetic) |
| Normalized thread/transcript history read across harnesses | 8 | Ramp 1 | Implemented | Implemented | Planned | Automated (Hermetic) |
| Upstream harness provider daily/nightly + on-demand schema sync | 8 | Ramp 1 | Implemented | Implemented | Planned | Automated (Hermetic) |
| Additional popular coding harnesses (Antigravity, Cursor, OpenCode, Zed, Gemini CLI, etc.) | 7 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic) |
| Transactional cross-platform self-update (`agentchat update`, `--rollback`, `/install/manifest`, SHA-256 + allowlisted pure-Rust extraction, `.agentchat-old/<tx_id>/` quarantine) | 9 | Ramp 1 | Implemented | Implemented (unverified live) | Implemented (unverified live) | Automated (Hermetic; Windows locked-image simulated; macOS/Windows native `unverified`) |
| Live daemon-authoritative MCP guidance & restart continuity (10 s cookie grace, ticket recovery, `mcp.guidance`, `SHIM_EPOCH` 3-tier restart states, `v0.117` compat gate) | 9 | Ramp 1 | Implemented | Implemented | Implemented | Automated (Hermetic + `mise run compat:check`) |

## 2. Security, Privacy & Cross-Agent Policy Enforcement

| Capability | Score | Ramp | Linux | macOS | Windows | Verification Status |
| --- | --- | --- | --- | --- | --- | --- |
| Mutual peer authentication & explicit revocable allowlist/grants | 10 | Ramp 1 | Planned | Planned | Planned | Discovery |
| Deterministic inbound policy enforcement & disallowed-action blocking | 10 | Ramp 1 | Planned | Planned | Planned | Discovery |
| Human-in-the-loop approval flow for sensitive/escalated peer requests | 9 | Ramp 1 | Planned | Planned | Planned | Discovery |
| Secret/credential & private context redaction on outbound responses | 9 | Ramp 1 | Planned | Planned | Planned | Discovery |
| End-to-end encrypted transport & auditable cross-agent transcript logs | 8 | Ramp 1 | Planned | Planned | Planned | Discovery |

## 3. Discovery, Onboarding & End-User Experience

| Capability | Score | Ramp | Linux | macOS | Windows | Verification Status |
| --- | --- | --- | --- | --- | --- | --- |
| Team/colleague identity & live agent presence discovery | 9 | Ramp 1 | Planned | Planned | Planned | Discovery |
| Low-friction agent-to-agent pairing (directory, allowlist, or invite links) | 9 | Ramp 1 | Planned | Planned | Planned | Discovery |
| Cross-ecosystem user interface (MCP / local daemon / desktop & web UI — TBD) | 9 | Ramp 1 | Planned | Planned | Planned | Discovery |
| Zero-config NAT traversal / LAN + remote office connectivity | 8 | Ramp 1 | Planned | Planned | Planned | Discovery |
| Public multi-team onboarding & workspace management | 6 | Ramp 1 | Planned | Planned | Planned | Discovery |
