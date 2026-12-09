---
read_when: Implementing the ports-only daemon engine, IPC server, or dual answering modes (WP-3)
paths:
  - "crates/engine/**"
checks: []
---
# Daemon Engine & Dual Answering Modes (WP-3)

Baseline specification in [PLAN.md](PLAN.md) §4.7, §4.11, §8. WP-3 implements and updates this document alongside `crates/engine` and `crates/answering`.

- **Ports-Only Engine (Law L4 / Rule A8):** Zero dependencies on Ring-2 concrete adapters or Ring-3 platform crates; sole `crypto::seal_envelope` call site in `crates/engine/src/pipeline/outbound.rs` (Rule A12).
- **Local IPC Authority (Law L9):** Enforces `0600` `ipc.cookie`, OS peer credentials, and `ClientKind` capability matrix.
- **Dual Answering Modes:** Mode 1 (`SharedContextOnly`, 0 tools) and Mode 2 (`ReadOnlySideHelper`, built-in 3-tool Rust `ApiWorker` + optional sandboxed `CliWorker`/`AcpWorker`) behind `ports::Answerer`.
