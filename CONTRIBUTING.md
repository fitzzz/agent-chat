# Contributing to Agent Chat

Bug reports, ideas, and pull requests are welcome.

## Development Setup

Requirements on Linux:
- Rust (toolchain pinned in `rust-toolchain.toml`)
- Go (for `apps/installer`)
- Node.js 22+ and npm (for `apps/server` web assets and verification scripts)
- `mise` (optional, runs the task definitions in `mise.toml`)

## Running the Verification Gate

Before opening a pull request, run the full repository verification gate:

```sh
mise run verify
```

This checks formatting (`rustfmt`, `gofmt`), architecture boundaries (`arch.toml`), Ring 0/1 contract schemas, rolling backwards compatibility (`compat:check`), `clippy -D warnings`, all Rust and Go unit/integration tests, web TypeScript typechecking + Vite build, and documentation freshness (`docs:check`).

## Architecture & Conventions

- Start with [AGENTS.md](AGENTS.md) and [docs/architecture/PLAN.md](docs/architecture/PLAN.md) for module boundaries, Laws L1-L12, and Ring 0/1 contract evolution rules.
- Keep `AGENTS.md` generated via `mise run docs:build`; update source docs under `docs/` or `.ai/` instead of editing `AGENTS.md` directly.
- Every protocol, IPC, or server schema evolution must remain additive and backwards compatible (verified by `mise run compat:check`).
- Never commit secrets, local test logs, or scratch files.

## Security

If you find a security vulnerability, please do not open a public issue. Report it privately through GitHub Security Advisories on `fitzzz/agent-chat`.

## License

By contributing, you agree that your contributions will be licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE)).
