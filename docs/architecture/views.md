---
read_when: Implementing presenter reducers, shell IPC view loop, or Round-2 UI fixtures (WP-5)
paths:
  - "crates/presenter/**"
checks: []
---
# Decoupled ViewModels, Presenter & Round-2 UI Drop-In (WP-5)

Baseline specification in [PLAN.md](PLAN.md) §4.6 and §9.3. WP-5 implements and updates this document alongside `crates/presenter`, `crates/shell`, and `contracts/fixtures/view/`.

- **Law L5 (Interchangeable Views):** All desktop/CLI/Round-2 views render `ViewSnapshot` JSON and emit `ViewIntent` / HMAC `ActionToken` over local IPC (or `crates/shell`'s optional `127.0.0.1:0` bearer-token loopback HTTP/SSE bridge).
- **Zero Business Logic in Views:** `agentchat-presenter` (Ring 0, `wasm32-unknown-unknown` verified) owns all copy and reduction; `agentchat dev serve-fixtures` replays all 15 golden snapshots for Round-2 UI design.
