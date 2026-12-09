---
read_when: Building SQLite store, iroh LAN, WS/SSE relay, or HybridRouter (WP-2)
paths:
  - "crates/store/**"
checks: []
---
# Storage & Hybrid Transport (WP-2)

Baseline specification in [PLAN.md](PLAN.md) §6. WP-2 implements and updates this document alongside `crates/store`, `crates/transport`, `crates/transport-iroh`, and `crates/server-client`.

- **SQLite WAL Store:** `rusqlite 0.43.0` (`bundled`, single `libsqlite3-sys 0.40.0` shared with `laravel-rust-database`), XChaCha20-Poly1305 at-rest body/note encryption, `ring_attempts` crash ledger, SHA-256 audit hash-chain.
- **Quarantined `iroh 1.6.0` LAN Link:** `presets::Minimal`, `RelayMode::Disabled`, server-fed `MemoryLookup`, allowlist check before read.
- **Relay & Directory Client:** `reqwest 0.13` (`rustls-no-provider` + `ring`) + `tokio-tungstenite 0.30` raw WS (`/relay/v1/ws`) with automatic SSE + HTTPS long-poll fallback.
- **HybridRouter:** Single `Link::send` call site (`crates/transport/src/router.rs`, Law L10 / Rule A12), 1500 ms direct budget with instant relay failover.
