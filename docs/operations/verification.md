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
| `docs:check` | `node tools/docs.mjs check` | Non-blank front matter, `checks:` target existence, code-span-safe relative links across guides/rules/skills/records/subindexes, symlinks, `.ai/autonomously-agent-repo.json` + mandatory deliverables, `AGENTS.md` <= 8 KB / 200 lines, zero `CLAUDE.md` / nested `AGENTS.md` (files or symlinks), zero `apps/server/.agents`, zero `.github/workflows/`, freshness (including `docs/index/*.md`). |
| `compat:check` | `node tools/check-compat.mjs --self-test` + `node tools/check-compat.mjs` | Self-testing synthetic breaking-change checks + direction-aware IPC/server schema compatibility against immutable baselines (`contracts/compat/v*/{ipc,server}/`), zero `deny_unknown_fields` in `ipc-contract`/`server-contract`, frozen `IPC_VERSION = 1`, `PROTOCOL_VERSION = 1`, `MIN_REQUIRED_SHIM_EPOCH = 0` (`H-011`), and strict `0.NNN` `apps/installer/version.txt`. See [self-update.md](../rules/self-update.md). |
| `fmt:check` | `cargo fmt --all -- --check` | Canonical workspace formatting (`rustfmt.toml`, pinned `1.99.1` via `rust-toolchain.toml`). |
| `arch:check` | `node tools/check-boundaries.mjs` + `node tools/check-ownership.mjs --self-test` + `cargo xtask arch-check --self-test` + `cargo xtask arch-check` + `cargo xtask brand check` | Rules A1–A14 across 3 target triples, zero Linux/desktop crate leakage (including GTK4/Pango/x11rb), banned crates (`mcp_agent_mail`, `trufflehog`, `agentapi`, `notify-rust`, `openssl`), reviewed OSI SPDX licenses and crates.io source provenance, zero submodules, single `libsqlite3-sys`, zero `CLAUDE.md`/nested `AGENTS.md` (including symlinks) or `apps/server/.agents`, `arch.toml`+`deny.toml` SHA-256 lock, `brand.toml` sync. |
| `arch:wasm` | `cargo check --locked --target wasm32-unknown-unknown -p ...` | All 9 Ring-0 crates compile cleanly for WASM32 (zero hidden OS/IO/async leakage). |
| `contracts:check` | `cargo xtask contracts --check` + `cargo test --locked -p agentchat-presenter --test golden` | Committed JSON Schemas (`contracts/**`), TS `apps/server/resources/js/types/contracts.d.ts`, and presenter ViewModel golden fixtures match Rust contract crates. |
| `lint` | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Workspace lints (`unsafe_code`, `unwrap_used`, `expect_used`, `panic`, `todo`) + `clippy.toml` disallowed OS sockets/time/env APIs. |
| `test` | `cargo nextest run --workspace --locked --no-fail-fast` + `cargo test --workspace --locked --doc` | All workspace unit, integration, conformance, SEO (`apps/server/tests/seo.rs`), and doc tests. |
| `web:check` | `node tools/npm-licenses.mjs --check-web` | Balanced SPDX parser self-test + full `apps/server/package-lock.json` OSI license audit; when `apps/server/node_modules` exists or `AGENTCHAT_REQUIRE_WEB=1`, also audits installed `node_modules` and requires + runs `typecheck` and `build`. |
| `installer:check` | `node ../../tools/check-gofmt.mjs` + `go vet ./...` + `go test ./...` in `apps/installer` (Go 1.26 via `mise`) | Charm Go installer: portable formatting check, fake-`agentchat` subprocess contract tests, frame-exact screens at `120x38`/`80x24`/`60x18`, `packaging/install.sh` behavior against stubs, zero config logic in Go, zero em dashes. See [platform.md](../architecture/platform.md). |
| `deny` | `cargo deny --all-features check advisories bans licenses sources` (when installed; set `AGENTCHAT_REQUIRE_DENY=1` to fail closed if unavailable) | Secondary RustSec advisory, ban, license, and source verification via `deny.toml` (requires network or cached RustSec advisory DB for `advisories`). |
| `seo:live` *(post-deploy)* | `node tools/check-seo-live.mjs` | Verifies live `https://agentchat.link` indexability (zero edge `X-Robots-Tag: noindex`, `200` on all `sitemap.xml` URLs, `/robots.txt`, `/llms.txt`, `/favicon.ico`) and `https://agent-chat-production-aqqdz8.laravel.cloud` dual-host `301`+`noindex` isolation while keeping legacy agent endpoints `200 OK`. |

## Work-Package Ownership Gate

Parallel WP-1..WP-6 builders run:
```sh
node tools/check-ownership.mjs --wp WP-<n> --base main
```
Uses NUL-delimited Git output (`--no-renames` and porcelain `-z`) so both source and destination of cross-package renames and special/non-ASCII filenames are checked faithfully. Fails if any changed file falls outside that WP's exclusive `ownedPaths` (plus `docs/architecture/icr/WP<n>-*.md`, and shared harness-config documentation `docs/rules/harness-configs.md` for WP-4/WP-5 plus `connectors/upstream-schemas/harnesses/**` for WP-5).
