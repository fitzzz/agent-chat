---
read_when: Building E2EE crypto, PolicyGuard, or outbound DLP scanner (WP-1)
paths:
  - "crates/crypto/**"
checks: []
---
# Security Core (WP-1)

Baseline specification in [PLAN.md](PLAN.md) §4.3–§4.5 and §5. WP-1 implements and updates this document alongside `crates/crypto`, `crates/scanner`, and `crates/policy`.

- **Ring 0 purity (Law L3):** Zero I/O, zero async, `#![forbid(unsafe_code)]`, `wasm32-unknown-unknown` clean.
- **Type-enforced custody (Law L6):** `crypto::Opened`, `policy::Cleared<T>`, zero-free-text `Doorbell`/`QuietNote`/`SafeLabel`.
- **13-stage deterministic PolicyGuard (G0–G13)** + **Outbound DLP & git-tracked path scanner**.
