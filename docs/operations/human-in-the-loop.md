---
read_when: Auditing open/closed loops or reserved human-authority decisions
paths: []
checks: []
---
# Human-in-the-Loop Ledger ("The Loop")

Track every manual bottleneck so agents systematically automate operational work while reserving strategic, product, and release authority for Fitz.

## Open Loops (Automation Candidates)

| Loop ID | Area | Bottleneck | How to Close the Loop | Target Owner / Tool |
| --- | --- | --- | --- | --- |
| L-001 | Upstream Agent Harness Sync | Session/protocol schemas in upstream agent harnesses evolve frequently and could drift silently. | Closing via Tier-1 replay in `mise run verify`, nightly `mise run connectors:live` against `$0 MockModel`, and Ed25519-signed step-down compat feeds (target `C-002`). | `.github/workflows/nightly-connectors.yml` + `agentchat-mock-model` |
| L-002 | Cross-Platform Verification | Manually testing Linux, macOS, and Windows agent discovery/plumbing is slow and error-prone. | Closing via 3-target `arch:check`, Ring-0 `arch:wasm`, 3-OS GitHub Actions (`verify.yml`), generic `platform-api` conformance suite, and local Windows 11 VM (`127.0.0.1:8006`) pilot verification (target `C-003`). | `verify.yml` + `platform-api::conformance` + `mise run verify` |
| L-003 | Security Policy Regression | Cross-agent authorization and prompt-injection guardrails could regress silently during adapter changes. | Closes (`C-004`) once WP-1's 120-case adversarial PolicyGuard/DLP corpus and property tests run inside `mise run verify`. | `agentchat-policy` + `agentchat-scanner` test suites |
| L-004 | Staging Laravel Cloud Deploys | Manual staging deploys slow pilot iteration. | Automate staging deploys via the repo's Laravel Cloud MCP after `mise run verify` passes; production release remains `H-003`. | Laravel Cloud MCP + `apps/server` |
| L-005 | Compat Feed Signing Automation | Manual signing of step-down compat feed updates adds latency on upstream breakages. | Automate nightly compat report generation; offline root key custody remains `H-004`. | `xtask` + nightly workflow |

## Closed Loops (Autonomously Agent-Managed)

| Loop ID | Area | Autonomous Toolchain | Verification Gate |
| --- | --- | --- | --- |
| C-001 | Agent Entrypoint & Docs Hygiene | `mise run docs:build` regenerates `AGENTS.md` and `.ai/rules/index.md` from `.ai/` and `docs/` front matter. | `mise run docs:check` (verifies front matter, links, symlinks, 8 KB / 200-line `AGENTS.md` cap, zero `CLAUDE.md`, freshness) |
| C-005 | Architecture Boundaries & OSI License Audit | `cargo xtask arch-check` + `tools/check-boundaries.mjs` + `mise run arch:wasm` enforce Laws L1–L12, Rules A1–A14, and banned-crate / OSI license allowlists on every build. | `mise run arch:check` + `mise run arch:wasm` inside `mise run verify` |

## Reserved Human-Authority Loops

| Loop ID | Decision | Human Authority | Agent Preparation / Relay | Turnaround Cost |
| --- | --- | --- | --- | --- |
| H-001 | Core Architecture, Upstream Foundation & UX Selection *(Resolved 2026-12-09)* | Fitz | Resolved via `VP-12..VP-22` and consolidated into [PLAN.md](../architecture/PLAN.md); six non-blocking tuning defaults (`D-1`..`D-6`) remain open for pilot adjustment. | Closed (tuning via `D-1`..`D-6`) |
| H-002 | Future Paid Enterprise Cloud Tier Timing (Core Locked: Apache 2.0) | Fitz | Keep all dependencies strictly OSI-permissive enumerated in `deny.toml` / `arch.toml` (`MIT`, `Apache-2.0`, `BSD-*`, `ISC`, `Unicode-3.0`, `CDLA-Permissive-2.0`, `0BSD`, `Zlib`, plus scoped `Unlicense` exception for `ksni` per `D-3`); defer org policy rules, enterprise audit logs, and billing until post-pilot demand. | Per milestone |
| H-003 | Public Release, Production Infrastructure & Spend Approval | Fitz | Run deterministic `mise run verify`, security audit, and staging verification before asking for release approval. | Per release |
| H-004 | Offline Root Signing Key Custody | Fitz | Keep offline root signing keys for compat feeds / releases under human custody (`D-6`). | Per key rotation |
