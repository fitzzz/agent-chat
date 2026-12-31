---
read_when: Checking Rules A1-A14, clippy allowlist, or arch/deny lock hash
paths:
  - "arch.toml"
checks: []
---
# Mechanical Architecture Boundaries & Policy Lock (Rules A1–A14)

`cargo xtask arch-check` and `tools/check-boundaries.mjs` enforce `arch.toml` and `deny.toml` across all 40 workspace members and all three target triples (`x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`).

## Tamper-Proof Lock (Rule A13)

`ARCH_LOCK_SHA256: 75228d71a734eec81f79a3c2905154d7ef3655e69dfda7190aa17274ca93f1e1`

Any intentional change to `arch.toml` or `deny.toml` must update this hash in the same commit. Parallel WP-1..WP-6 branches may never modify `arch.toml`, `deny.toml`, or this file.

## Enforced Rules Summary

- **A1:** Dependencies point inward (`ring(dep) <= ring(pkg)`).
- **A2:** Only `apps/daemon` (`daemon`) and `apps/tray` (`desktop`) depend on `platform-{linux,macos,windows}`.
- **A3–A4:** Zero Linux/desktop crates in Ring 0–2, `apps/{server,cli,mcp}`, `platform-portable`, or macOS/Windows closures; zero desktop/tray crates in `apps/daemon`.
- **A5:** Zero direct OS-binding crate dependencies (`libc`, `rustix`, `windows-sys`, `winapi`, `objc2`, `core-foundation`, `mio`) in Ring 0–2 or `apps/server`.
- **A6:** Source scan bans `cfg(target_os`, `cfg(unix`, `cfg(windows`, `std::os::`, `/proc/`, `XDG_RUNTIME_DIR`, `\\.\pipe\` outside `platform-{linux,macos,windows}` and the two `platform_select.rs` files.
- **A7:** Heavy crates quarantined: `iroh` (`transport-iroh`), `laravel-rust` (`apps/server`), `rusqlite` (`store` + `apps/server`), `rmcp` (`apps/mcp`), `agent-client-protocol` (`connectors/acp`), `ratatui`/`crossterm` (`apps/cli`), `ksni`/`zbus`/`zbus-secret-service-keyring-store` (`platform-linux`).
- **A8–A9:** `engine` ports-only; `server` workspace deps limited to `{brand, protocol, crypto, server-contract}`; connectors isolated from each other; views isolated from engine/store/transport/connectors.
- **A10:** Ring-0 purity (zero async/IO/clock deps or tokens; verified by `mise run arch:wasm`).
- **A11–A12:** Workspace lints inherited everywhere; sole `seal_envelope` call site in `crates/engine/src/pipeline/outbound.rs`, sole `seal_blob_part` call site in `crates/engine/src/attachments/outbound.rs`, and sole `Link::send` call site in `crates/transport/src/router.rs`.
- **A13–A14:** Policy SHA-256 lock + `--self-test`; OSI-permissive licenses (`ksni` scoped `Unlicense` exception `D-3`); banned crates (`mcp_agent_mail`, `trufflehog`, `agentapi`, `openssl`, `openssl-sys`, `native-tls`, `nucleo`, `notify-rust`); single `libsqlite3-sys`; zero `CLAUDE.md` or nested `AGENTS.md`.

## Clippy Allowlist (`allow_attributes_without_reason = "deny"`)

Every `#[allow(...)]` attribute must include an explicit `reason = "..."` string. Permitted narrow opt-outs:
- `clippy::disallowed_types` for `std::time::Instant` / `SystemTime` inside concrete Ring-2/3 adapters implementing `ports::Clock` or timing timeouts.
- `clippy::disallowed_types` for `tokio::net::UnixListener` / `UnixStream` strictly inside `crates/platform-{linux,macos}`.
