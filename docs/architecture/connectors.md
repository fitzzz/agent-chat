---
read_when: Implementing connectors, SessionGraph dedupe, compat feeds, or $0 MockModel tests (WP-4)
paths:
  - "connectors/**"
checks: []
---
# Open Connector Ecosystem & $0 Mock-Model Harness (WP-4)

Baseline specification in [PLAN.md](PLAN.md) §4.10 and §7. WP-4 implements and updates this document alongside `crates/connector-host`, `crates/mock-model`, and `connectors/*`.

- **SessionGraph:** OS-agnostic process-tree ancestry dedupe via `(pid, started_at_ms)`, `HC_TERMINAL_ID` precedence (ignoring bare `HERDR_ENV=1`), kernel-PID MCP binding.
- **8 Isolated Pilot Connectors:** `mcp-baseline`, `herdr`, `paseo`, `t3code`, `claude-code`, `codex`, `opencode`, `acp` — zero cross-connector deps (Rule A9), `Cleared<Doorbell>` only (Law L6).
- **Hot-Patch & $0 Contract Harness:** Lower-only signed compat feeds, ceiling-checked manifests, `connector-rpc` plugins, Axum `MockModel` Anthropic + OpenAI SSE server.
