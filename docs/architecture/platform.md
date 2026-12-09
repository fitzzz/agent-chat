---
read_when: Building platform crates, Omarchy tray/notifications, or local binaries (WP-5)
paths:
  - "crates/platform-*/**"
checks: []
---
# Platform Layer & Local Binaries (WP-5)

Baseline specification in [PLAN.md](PLAN.md) §4.9 and §9. WP-5 implements and updates this document alongside `crates/platform-*` and `apps/{daemon,tray,cli,mcp}`.

- **Omarchy Linux v1 (`platform-linux`):** `ksni 0.3.8` SNI tray (`desktop` feature only), custom `zbus 5` `org.freedesktop.Notifications` proxy (zero `notify-rust`/`zbus 6`), `keyring-core` + `zbus-secret-service-keyring-store` (`rt-tokio-crypto-rust`), `SO_PEERCRED` UDS, `/proc` allowlisted inspector, `bwrap` sandbox, `systemd --user`, `pkcheck`.
- **Peer Crates (`platform-macos`, `platform-windows`):** Compile-checked, headless-functional over `platform-portable` with zero uncompiled `#[cfg]` stubs, passing `platform_api::conformance`.
- **Four Thin Binaries:** `agentchatd` (zero `ksni`), `agentchat-tray`, `agentchat` (zero OS `cfg`), `agentchat-mcp` (`rmcp 3.12.1`, zero OS `cfg`).
