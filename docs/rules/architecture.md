---
read_when: Designing modules, adding dependencies, wiring adapters or UI frontends, or checking architectural boundaries
paths:
  - "docs/rules/architecture.md"
  - "docs/architecture/**"
  - "src/**"
  - "packages/**"
  - "crates/**"
checks:
  - "tools/docs.mjs"
---
# Architecture Guardrails

> **Status:** Pre-architecture discovery phase. Concrete language, protocol, upstream provider, and transport choices await Fitz's review of the 6-model Fleet synthesis (see `H-001` in [human-in-the-loop.md](../operations/human-in-the-loop.md)).

## Non-Negotiable Architectural Invariants

1. **Core Engine Decoupled from UI & Frontends:** Protocol framing, identity/authorization, Policy Guard, and Harness Adapters must live in a headless core engine cleanly separated from any desktop UI, web dashboard, CLI, or MCP wrapper.
2. **Adapter Isolation for Upstream Schema Drift:** Each external agent harness (Herdr, Paseo, Claude Code, Codex app-server, etc.) sits behind a versioned Harness Adapter port so nightly/on-demand upstream schema sync updates affect only isolated adapters and contract tests.
3. **Zero-Trust Cross-Agent Boundary:** Policy enforcement (authorization, capability restrictions, human approval gates, secret redaction) must execute deterministically outside the receiving LLM's context window—never rely solely on system prompt instructions to block disallowed requests.
4. **Cross-Platform First (Linux, macOS, Windows):** Never assume POSIX-only IPC (e.g., Unix domain sockets without Windows named-pipe/loopback equivalents), POSIX-only PTYs, or macOS/Linux-only config paths in the core engine.
5. **License & Monetization Optionality:** Track licenses of every adopted upstream library/provider explicitly so open-source, source-available, or commercial distribution remains Fitz's choice (`H-002`).
6. **No Arbitrary Magic Limits:** Derive rate limits, message size bounds, timeouts, and retention windows from verified protocol/platform/security constraints or explicit Fitz decisions.
