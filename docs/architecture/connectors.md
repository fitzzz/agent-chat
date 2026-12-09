---
read_when: Implementing connectors, SessionGraph dedupe, compat feeds, or $0 MockModel tests (WP-4)
paths:
  - "connectors/**"
checks: []
---
# Open Connector Ecosystem & $0 Mock-Model Harness (WP-4)

Baseline specification: [PLAN.md](PLAN.md) §4.10 and §7. This document records what WP-4 actually implements in `crates/connector-host`, `crates/mock-model`, and `connectors/*`, and must change in the same commit as any of them.

## Invariants (enforced in code and tests)

- **Law L6 — Doorbell only.** `Connector::ring` takes `Cleared<Doorbell>`; every connector delegates to a crate-private `ring_doorbell(&Doorbell)` that sends ONLY `Doorbell::render()` (fixed daemon text + sanitized labels + ticket). `doorbell_only` tests in all 8 connectors ring a hostile-label doorbell and assert no injection syntax and the exact rendering reach the door. `note` likewise sends only `QuietNote::render()`.
- **Law L8 — compiled ceilings.** Each connector exports `CEILING`; `capability_ceiling()` returns it, never the manifest. Factories reject manifests above it (`CeilingExceeded`). `mcp-baseline` has no `WakeIdle` in its ceiling.
- **Rule A9.** Connectors depend only on `connector-api`, `policy`, and external crates. The shared Tier-1 harness is source-included in tests (see below), not a dependency. `agent-client-protocol` is used only by `connectors/acp` (Rule A7).
- **Never `--force`, never answer foreign approvals, never interrupt.** Herdr sends `"force": false` explicitly. The host `ScrubbedSpawner`, descriptor drivers, and plugin argv refuse `--force`. Codex ignores server→client approval requests. ACP answers permission requests on its own spawned sessions with `cancelled`. Busy sessions are only reached through a native queue (Paseo `--behavior queue`, T3 `queue_after_active`, Claude/OpenCode native queueing). Otherwise the connector refuses and the host falls to the pull floor.
- **Uncertain is terminal.** A timeout after a wake request is sent returns `DeliveryOutcome::Uncertain`. The host ladder never rings a second rung after `Uncertain`.

## `agentchat-connector-host`

| Module | Responsibility |
| --- | --- |
| `markers` | Allowlisted env markers read via `ProcessInspector::env_vars` from kernel-identified pids only. Precedence: non-empty `HC_TERMINAL_ID` → herdr-app/`hc`; else `HERDR_PANE_ID` → legacy Herdr; bare `HERDR_ENV=1` is ignored; then `PASEO_AGENT_ID`, `T3CODE_THREAD_ID`. Secrets are never in the allowlist. |
| `graph` | `SessionGraph::build`: drops sessions whose `(pid, started_at_ms)` no longer matches (PID reuse). Matches each agent to its closest host by (1) verified env marker, (2) host `foreground_pid` metadata, (3) ancestry walk with start-time check. Produces ONE `GraphEndpoint` per host+agent pair. Endpoint ids are deterministic and readable (`ep_<connector>_<native>`, no UUIDs). |
| `lib` (`ConnectorHost`) | Implements `ports::Endpoints`. Filters rungs by `supported_oses` and active compat step-downs. Ring algorithm: host guard first (Herdr `blocked` / human draft refuses before any rung), then the merged ladder; `Blocked`/`HumanDrafting` refusals stop the walk; `Uncertain` stops; `Unavailable`/`Drift` step down. The final floor is the honest MCP pull (`Queued`), or the last busy refusal in `IdleOnly` mode. Notes use `note_order` with an inbox-digest floor. `bind_client` uses only the kernel-attested peer pid and its ancestry; otherwise it binds a pull-only `mcp-baseline` endpoint (`wakes_by_itself = false`). |
| `compat` | Channel 1. `verify_feed` checks an Ed25519 detached signature (domain `agentchat/v1/compat-feed`) against any pinned key, a strictly increasing `sequence`, and `expires_at`. `step_down_for` disables rungs/connectors only for a known harness version inside the entry's range on the matching OS. Unknown versions are untouched unless the range is `*`. A newer feed without an entry restores the compiled baseline, never more. |
| `manifest` | Channel 2. A signed bundle (domain `agentchat/v1/connector-manifest`, signing canonical length-prefixed `manifest_toml` + `attestations` via `bundle_signing_payload`) must stay within the compiled capability ceiling and the door set of the compiled manifest, keep `runtime`/`role`, advance the version, and carry a contract attestation for every non-preview rung applicable to the current `(harness_version, os, rung)`. Swap → `probe()` → automatic rollback to the previous manifest and instance if the probe fails. |
| `plugin` | Channel 3. `connector-rpc` NDJSON JSON-RPC 2.0 over stdio, one spawn per call (`connector.initialize` + operation) through `SpawnPort`. Requires a publisher signature (domain `agentchat/v1/plugin-manifest`), a pinned executable fingerprint (domain-separated SHA-256 via `crypto::audit_chain_next`), and a human-confirmed ceiling. The plugin env is `SAFE_ENV` plus `params.env_passthrough`, minus every secret-looking name. A ring that times out returns `Uncertain`. |
| `spawn` | `ScrubbedSpawner` (production `SpawnPort`): argv vector, `env_clear` + scrubbed allowlist, capped stdout/stderr, timeout with kill, `--force` refusal. |
| `doors` | Layer-2 `DescriptorConnector` and generic drivers: `cli`, `host_rpc` (NDJSON over `LocalIpc`, server requests never answered), `http_api` (loopback-only HTTP/1.1), `hooks` (append-only note queue), `mcp_pull`. Ceiling: `DESCRIPTOR_CEILING` / `DESCRIPTOR_DOORS`. Templates expand only `{session}` and `{text}`. |

`SystemClock` is the only wall-clock read (the `clippy::disallowed_types` opt-out allowed by [boundaries.md](boundaries.md)). Tests inject `testkit::FakeClock` via `with_clock`.

## The 8 pilot connectors

| Crate | Role | Doors | Key behaviour |
| --- | --- | --- | --- |
| `mcp-baseline` | Agent | `mcp_pull` registry (`clients.list`, `notify.request`) | Pull-only floor. `ring` always returns `Queued` plus a desktop-notification request; a hung notifier cannot double-deliver. |
| `herdr` | Host | `hc` OpenRPC NDJSON over `LocalIpc` (socket from `HC_TERMINAL_SOCKET` of a live process, or `params.socket_path`) | `terminal.get` guard, then `terminal.send {force:false, if:"idle", timeout: draft_wait_s=60}`. Draft and blocked are refused. `terminal.label` pins shares (`pin_label`). `terminal.read` provides context. `hello` probes the required methods. |
| `paseo` | Host, single writer | `paseo` CLI via `SpawnPort` | Every wake is `send --behavior queue --json <agent> <doorbell>`, even when idle. Fixture-first, `preview` rung until spike S-5. |
| `t3code` | Host, single writer | Minimal RFC 6455 loopback WS (`ws_url`, optional local bearer from `<state_dir>/t3code/token`) | `orchestration.dispatchCommand` with `message.dispatch` and `dispatchMode.type = "queue_after_active"`. Worktree is reported as `repo_root`. `preview` rung. |
| `claude-code` | Agent | Inbox socket (`CLAUDE_CODE_MESSAGING_SOCKET`) + hooks state dir | Unix: tokenless `params.inbound_line`; the token is never read. Windows (`requires_daemon_claude_hold`): daemon-side hold first (only `reply_ready`/`approved_request` doorbells, idle sessions only), then `inbound_line_with_token`. Notes go to the `UserPromptSubmit` queue. Native ids are `pid@started_at_ms`. |
| `codex` | Agent | `codex app-server` control socket (JSON-RPC lite, `initialize`/`initialized` per connection) | `thread/loaded/list` + `thread/read` for discovery, `turn/start` to wake, `thread/inject_items` for notes, `thread/fork {ephemeral:true}` for read-only forks. `--no-daemon` processes and `!supports_codex_control_socket` platforms are reported with `wake_suppressed`, so the host routes through Herdr, hooks, or MCP. |
| `opencode` | Agent | `opencode serve` REST via `reqwest`, loopback only | `GET /doc` route check before every `prompt_async`; missing routes give `Drift`. Notes use `prompt_async` with `noReply: true`. Context comes from `GET /session/{id}/message`. |
| `acp` | Agent | ACP stdio (spawn-owned child, cleared env) + `proxy::ProxyTap` | `spawn_session` uses the 5.7 schema types (`InitializeRequest`, `NewSessionRequest`, `PromptRequest`). It refuses to spawn over a live TUI in the same cwd and points to `agentchat acp-proxy -- <cmd>`. `AcpProcessDoor` cancels permission requests and tracks dispatched prompt completion back to `Idle`. `ProxyTap` tracks editor↔agent turns and permissions and injects one doorbell prompt only when idle, swallowing its response. Agent descriptors live in `params.agents`. |

Each connector bundles `connector.toml` (`include_str!`) with hot-patchable `params` and `used_surface`. Rung ids: `mcp-pull`, `hc-openrpc`, `paseo-cli`, `t3code-ws`, `claude-inbox-socket` + `claude-hooks`, `codex-app-server`, `opencode-http`, `acp-stdio`.

## $0 contract harness (`agentchat-mock-model`)

- **`MockModel` server** (`server.rs`, Axum, loopback only): `POST /v1/messages` (JSON + SSE `tool_use`/text with `input_json_delta`), `POST /v1/responses` (SSE `response.*` events with sequence numbers), `POST /v1/chat/completions` (SSE chunks + `[DONE]`), `GET /v1/models`, `GET /__mock/requests`. Usage is always 0 tokens and `x-mock-cost-usd: 0.00`. Responses come from deterministic `Scenario` turns (`Scenario::inbox_then_reply` scripts `agentchat_inbox` → `agentchat_reply`).
- **Tier 1 — `FakeDoor` replay** (`replay.rs`, dependency-free): JSONL fixtures in `connectors/<id>/fixtures/`. Line 1 is the scenario header (`op`, `session`, `mode`, `env`, `expect`). Each further line is an ordered door exchange with a subset-matched `params` (`$ANY`, `$ABSENT`, `${DOORBELL}`, `${NOTE}`) and exactly one of `result` / `error` / `hang`. Every connector ships the 8 mandatory scenarios (`CONNECTOR_FIXTURES`): discover, idle wake, busy queue, draft refused, blocked refused, quiet note, drift, mid-call timeout → `Uncertain`. `mcp_reply_correlation` and `ancestry_dedup` are covered by `crates/connector-host/tests/session_graph.rs`. `connectors/conformance/harness.rs` is compiled into each connector's `#[cfg(test)]` module with `#[path]`. It provides `replay_door!` and `replay_target!`, runs every fixture, and fails on any unperformed, unexpected, or mismatched exchange. `agentchat-mock-model replay` and a unit test also gate fixture coverage for all 8 connectors.
- **Tier 2 — live** (`live.rs`, `mise run connectors:live`): finds real `hc`, `codex`, `claude`, `opencode`, `paseo`, `t3` binaries on `PATH` and runs them with a cleared environment, a temporary `HOME`, and `ANTHROPIC_BASE_URL`/`OPENAI_BASE_URL` pointed at `MockModel`. It diffs `hc schema` and `codex app-server generate-json-schema` against the methods the connectors use, and writes `target/contract/compat-report.json` with step-down-only `CompatEntry` suggestions pinned to the exact broken version (`=x.y.z`). The two wake certifications (auto-answer isolation, true live idle wake) are reported as `requires_daemon` until Phase-4 wiring of `agentchatd` + `agentchat-mcp`.

## Known limits (tracked for Phase 4 / spike S-5)

- Paseo CLI and T3 Code WS shapes are fixture-first assumptions (`preview` rungs) until spike S-5 records live traffic. The same applies to OpenCode's `permission`/`input` status words and Claude's inbox ack line (`params.ack_expected`).
- Claude hook state files (`<state_dir>/claude-code/sessions/<id>.json`) and the MCP client registry (`<state_dir>/mcp-baseline/clients.json`) are written by the daemon's hook and IPC handlers (WP-3/WP-5).
- `Connector::events()` returns an empty stream for all pilots. Discovery is pull-based through `ConnectorHost::refresh`, and `Endpoints::changes` emits on every graph diff.
