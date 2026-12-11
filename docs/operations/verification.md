---
read_when: Verification gates, compat/ownership checks, or CI
paths:
  - "mise.toml"
checks:
  - "tools/docs.mjs"
  - "tools/check-ownership.mjs"
---
# Verification Gates & Diagnostics

`mise run verify` is the single repository verification gate (run locally; GitHub Actions workflows are intentionally not used in this repo). Every commit on `main` and every WP-1..WP-6 branch must pass it cleanly.

## Gate Breakdown

| Task | Command | What It Verifies |
| --- | --- | --- |
| `docs:check` | `node tools/docs.mjs check` | Front matter, code-span-safe relative links, symlinks, `.ai/autonomously-agent-repo.json` (`schema_version === 1`), `AGENTS.md` <= 8 KB / 200 lines, zero `CLAUDE.md`, zero `.github/workflows/`, freshness. |
| `compat:check` | `node tools/check-compat.mjs --self-test` + `node tools/check-compat.mjs` | Self-testing synthetic breaking-change checks + direction-aware IPC schema compatibility against frozen `contracts/compat/v0.117/ipc/*.schema.json`, zero `deny_unknown_fields` in `ipc-contract`/`server-contract`, frozen `IPC_VERSION = 1` & `PROTOCOL_VERSION = 1`, valid `apps/installer/version.txt`. See [self-update.md](../rules/self-update.md). |
| `fmt:check` | `cargo fmt --all -- --check` | Canonical workspace formatting (`rustfmt.toml`, pinned `1.99.1` via `rust-toolchain.toml`). |
| `arch:check` | `node tools/check-boundaries.mjs` + `cargo xtask arch-check --self-test` + `cargo xtask arch-check` + `cargo xtask brand check` | Rules A1–A14 across 3 target triples, zero Linux/desktop crate leakage, banned crates (`mcp_agent_mail`, `trufflehog`, `agentapi`, `notify-rust`, `openssl`), OSI licenses, single `libsqlite3-sys`, zero `CLAUDE.md`/nested `AGENTS.md`, `arch.toml`+`deny.toml` SHA-256 lock, `brand.toml` sync. |
| `arch:wasm` | `cargo check --locked --target wasm32-unknown-unknown -p ...` | All 9 Ring-0 crates compile cleanly for WASM32 (zero hidden OS/IO/async leakage). |
| `contracts:check` | `cargo xtask contracts --check` | Committed JSON Schemas (`contracts/**`) and TS `apps/server/resources/js/types/contracts.d.ts` match Rust contract crates. |
| `lint` | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Workspace lints (`unsafe_code`, `unwrap_used`, `expect_used`, `panic`, `todo`) + `clippy.toml` disallowed OS sockets/time/env APIs. |
| `test` | `cargo nextest run --workspace --locked --no-fail-fast` + `cargo test --workspace --locked --doc` | All workspace unit, integration, conformance, and doc tests. |
| `web:check` | `node tools/npm-licenses.mjs --check-web` | When `apps/server/node_modules` exists or `AGENTCHAT_REQUIRE_WEB=1`: TS typecheck, Vite build, and npm OSI license audit. |
| `installer:check` | `gofmt -l` + `go vet ./...` + `go test ./...` in `apps/installer` (Go 1.26 via `mise`) | Charm Go installer: fake-`agentchat` subprocess contract tests, frame-exact screens at `120x38`/`80x24`, `packaging/install.sh` behavior against stubs, zero config logic in Go, zero em dashes. See [platform.md](../architecture/platform.md). |
| `deny` | `cargo deny` (when installed; mandatory in CI) | Secondary RUSTSEC advisory, ban, and license verification via `deny.toml`. |

## Work-Package Ownership Gate

Parallel WP-1..WP-6 builders run:
```sh
node tools/check-ownership.mjs --wp WP-<n> --base main
```
This fails if any file changed relative to `main` falls outside that WP's exclusive `ownedPaths` (or `docs/architecture/icr/WP<n>-*.md`).
