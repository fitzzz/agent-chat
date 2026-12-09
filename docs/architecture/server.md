---
read_when: Implementing the Laravel Rust web control plane, directory, or ciphertext relay (WP-6)
paths:
  - "apps/server/**"
checks: []
---
# Laravel Rust Control Plane & Ciphertext Relay (WP-6)

Baseline specification in [PLAN.md](PLAN.md) §10. WP-6 implements and updates this document alongside `apps/server` and `packaging/server`.

- **Framework:** `laravel-rust = "0.3.0"` with `[lib] name = "app"`, zero `CLAUDE.md` or nested `AGENTS.md`, portable Postgres (Laravel Cloud) + SQLite (self-hosted / tests) migrations sharing a single `libsqlite3-sys 0.40.0`.
- **Law L7 (Server Blindness):** Allowed workspace deps = `{brand, protocol, crypto, server-contract}`; stores zero plaintext or `#fragment` secrets; raw Axum WebSocket relay (`/relay/v1/ws`) + SSE/long-poll fallback + WebCrypto AES-256-GCM `/s/{share}` landing page.
