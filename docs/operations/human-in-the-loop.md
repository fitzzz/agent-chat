---
read_when: Auditing operational bottlenecks, closing automatable loops, or checking reserved human-authority decisions
paths:
  - "docs/operations/**"
  - "mise.toml"
checks:
  - "tools/docs.mjs"
---
# Human-in-the-Loop Ledger ("The Loop")

Track every manual bottleneck so agents systematically automate operational work while reserving strategic, product, and release authority for Fitz.

## Open Loops (Automation Candidates)

| Loop ID | Area | Bottleneck | How to Close the Loop | Target Owner / Tool |
| --- | --- | --- | --- | --- |
| L-001 | Upstream Agent Harness Sync | Session/protocol schemas in upstream agent harnesses (Herdr, Paseo, Claude Code, Codex app-server, etc.) evolve frequently and could drift silently. | Build a scheduled nightly + on-demand upstream provider sync pipeline with automated schema diff detection, contract tests, and auto-opened PRs when schemas change. | Scheduled CI / repo sync runner (designing in architecture exploration) |
| L-002 | Cross-Platform Verification | Manually testing Linux, macOS, and Windows agent discovery/plumbing is slow and error-prone. | Wire automated cross-platform CI matrix (Linux, macOS, Windows) plus deterministic harness contract fixtures under `mise run verify`. Local Omarchy Windows 11 VM (`127.0.0.1:8006` noVNC, Hyprland workspace 1; installed by Fitz 2026-12-09) is available for autonomous Windows pilot and Phase-0 spike testing. | CI matrix + local Windows 11 VM + `mise run verify` |
| L-003 | Security Policy Regression | Cross-agent authorization and prompt-injection guardrails could regress silently during adapter changes. | Add deterministic adversarial policy-enforcement tests (blocked actions, redaction, untrusted peer payload fuzzing) into `mise run verify`. | Automated security test suite |

## Closed Loops (Autonomously Agent-Managed)

| Loop ID | Area | Autonomous Toolchain | Verification Gate |
| --- | --- | --- | --- |
| C-001 | Agent Entrypoint & Docs Hygiene | `mise run docs:build` regenerates `AGENTS.md` and `.ai/rules/index.md` from `.ai/` and `docs/` front matter. | `mise run docs:check` (verifies front matter, links, symlinks, 8 KB / 200-line `AGENTS.md` cap, zero `CLAUDE.md`, freshness) |

## Reserved Human-Authority Loops

| Loop ID | Decision | Human Authority | Agent Preparation / Relay | Turnaround Cost |
| --- | --- | --- | --- | --- |
| H-001 | Core Architecture, Upstream Foundation & UX Selection | Fitz | 6-model Fleet research run + Gemini 4 Neon XHigh synthesis presenting executive summary, recommended path, and strong alternatives per pipeline stage. | 1 review cycle |
| H-002 | Future Paid Enterprise Cloud Tier Timing (Core Locked: Apache 2.0) | Fitz | Keep all dependencies strictly OSI-permissive (`MIT` / `Apache-2.0` / `BSD`) via automated license audit; defer org policy rules, enterprise audit logs, and billing until post-pilot demand. | Per milestone |
| H-003 | Public Release, Production Infrastructure & Spend Approval | Fitz | Run deterministic `mise run verify`, security audit, and staging verification before asking for release approval. | Per release |
