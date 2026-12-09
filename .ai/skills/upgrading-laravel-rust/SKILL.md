---
name: upgrading-laravel-rust
description: Safely upgrade laravel-rust in apps/server while keeping [lib] name = "app" and zero CLAUDE.md.
---
# Upgrading `laravel-rust`

1. Keep `[lib] name = "app"` in `apps/server/Cargo.toml` and `build.rs` watching `database/migrations`.
2. Never commit any starter-kit `CLAUDE.md`, nested `AGENTS.md`, or `apps/server/.agents/` directory (enforced by Rule A14 and `mise run docs:check`).
3. Verify `laravel-rust-database`'s `rusqlite` version matches workspace `crates/store` so `Cargo.lock` contains a single `libsqlite3-sys` version.
4. Run `cargo nextest run --locked -p agentchat-server`, `cargo check --locked -p agentchat-server --no-default-features --features postgres,redis`, and `mise run verify`.
