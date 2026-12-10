---
name: add-connector
description: Add an isolated connector crate or manifest honoring Law L6 (Doorbell-only) and Rule A9.
---
# Adding a Connector

1. Read `docs/architecture/connectors.md`, `.ai/rules/connector-gotchas.md` (classes G-C1..G-C8), and `crates/connector-api/src/lib.rs`.
2. Decide layer: declarative `connector.toml` (`descriptor`), compiled built-in crate under `connectors/<id>/` (`builtin`), or out-of-process `connector-rpc` (`process`).
3. Enforce Law L6 (`ring` accepts ONLY `Cleared<Doorbell>`), never pass `--force`, never depend on another connector crate (Rule A9), and never import OS-specific crates (Rules A3/A6).
4. Add Tier-1 replay fixtures under `connectors/<id>/fixtures/` and verify `mise run verify` passes.
