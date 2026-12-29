---
read_when: Reviewing the OWN-PROVENANCE-001 additive Ring-0 contract change
paths: []
checks:
  - "cargo xtask contracts --check"
---
# ICR: OWN-PROVENANCE-001 — Receiver-Attested 3-Tier Provenance & Canonical Framing

- **Status:** Applied (additive, zero breaking changes; amended 2026-12-29 by Fitz `#763 = A` — own logged-in devices are trusted automatically without manual safety-number confirmation)
- **Versions:** `IPC_VERSION = 1` (unchanged), `PROTOCOL_VERSION = 1` (unchanged)
- **Zero churn:** `crates/protocol` unchanged, Ring-1 `crates/ports` unchanged, `apps/server` unchanged, SQLite schema version unchanged.

## Rationale

1. Distinguish locally proven own sessions (`this_computer` via in-process daemon loopback, `own_computer` via same-account non-revoked pinned Ed25519 signing key under Fitz `#763 = A`) from external peers, group-chat traffic, and revoked/re-keyed devices (`peer`, fail-closed default).
2. Unify peer-message framing into one Ring-0 single-pass formatter (`agentchat_policy::frame_peer_message`) using `⟦`/`⟧` sentinels and a per-line `│ ` gutter so double-framing is eliminated and code containing `<<<`/`>>>` is preserved verbatim.
3. Preserve mixed-version rolling upgrades: every new IPC field uses `#[serde(default)]`, `PeerOrigin`/`InboxItemKind` implement lenient deserialization falling back to fail-closed defaults on unknown future variants, and `device.confirm_own` / `device.forget_own` schemas remain intact as backwards-compatible shims for pre-`v0.148` CLIs.

## Additive Ring-0 Diff

### `crates/policy`

- Added `PeerOrigin { #[default] Peer, OwnComputer, ThisComputer }` with lenient `Deserialize` (`_ => Peer`), `as_token()`, and `is_own()`.
- Added `InboxItemKind { #[default] Request, Reply, Inform, DaemonNotice }` with lenient `Deserialize` (`_ => Inform`).
- Added `PeerFrame`, `neutralize_peer_body`, `frame_peer_message`, `sender_label`, `REPLY_ONCE_RULE`, `OWN_SESSION_PREAMBLE`, `PEER_PREAMBLE`, and `preamble_for`.
- Updated `Doorbell::render()` to drop `"as untrusted peer input"` (zero changes to `Doorbell` struct fields, Law L6 preserved).
- Removed `frame_for_model` after migrating all callers (`crates/engine`, `crates/answering`, `apps/mcp`) to single-pass `frame_peer_message`.
- Extended `confine.rs`: added `.mcp.json` and `.envrc` to `PROTECTED_SEQUENCES` / `PROTECTED_COMMAND_TOKENS`, and added `AGENTS.md`, `CLAUDE.md`, `GEMINI.md` write-only protection while keeping workspace reads allowed.

### `crates/ipc-contract`

- Additive `#[serde(default)]` fields on:
  - `InboxItem`: `source: PeerOrigin`, `from_device: Option<String>`, `item_kind: Option<InboxItemKind>`.
  - `AskResult`: `reply_source: PeerOrigin`, `reply_from: Option<String>`.
  - `TicketStatusResult`: `reply_source: PeerOrigin`, `reply_from: Option<String>`.
  - `ConnectResult`: `peer_source: PeerOrigin`.
- Added local-human-only IPC methods (`IpcMethod::{DeviceList, DeviceConfirmOwn, DeviceForgetOwn}`):
  - `device.list` (`Cli | Shell | View | Popup`; refused for `McpShim | Hook`) -> `DeviceListResult`.
  - `device.confirm_own` (`Shell | View | Popup`, or TTY `Cli`; refused for `McpShim | Hook`) with `DeviceConfirmOwnParams { device, safety_number }`.
  - `device.forget_own` (`Cli | Shell | View | Popup`; refused for `McpShim | Hook`) with `DeviceForgetOwnParams { device }`.
