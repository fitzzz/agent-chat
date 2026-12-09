---
name: change-contract
description: Evolve frozen Ring 0/1 contracts via ICRs and regenerate schemas and TypeScript definitions.
---
# Changing a Frozen Contract

1. Read `docs/architecture/contracts.md`.
2. During parallel WP-1..WP-6 execution, NEVER edit frozen Ring 0/1 crates directly; file `docs/architecture/icr/WP<n>-<NNN>-<slug>.md` and work behind a private crate-local shim until Phase-4 integration.
3. On integration or `main`, update the Rust contract type, run `cargo xtask contracts`, verify `mise run contracts:check`, and update governing docs in the same commit.
