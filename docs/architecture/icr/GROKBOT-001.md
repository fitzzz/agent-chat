---
read_when: Reviewing the GROKBOT-001 managed bot container support change
paths:
  - "connectors/grokbot/**"
checks:
  - "cargo xtask contracts --check"
---
# ICR: GROKBOT-001 — Bots in a Managed Grokbot Container

- **Status:** Applied (additive, zero breaking changes)
- **Versions:** `PROTOCOL_VERSION = 1`, `IPC_VERSION = 1`, `SHIM_EPOCH` and `MIN_REQUIRED_SHIM_EPOCH` unchanged; no change to `contracts/ipc`, `contracts/server`, `arch.toml`, `deny.toml`, `brand.toml`, or the SQLite schema.

## Problem

A Grokbot container runs `tini` instead of systemd, has no keychain, and holds several bots that share one user. Its harness runs and sandboxes tools itself and offers no `PreToolUse` hook. Before this change such a bot could not keep a daemon running, had no session of its own, and never received a live message, because every live turn needs proof of a hook (Invariant I3).

## Exact Changes

1. **Ring 0, `crates/policy`:** `GuardStatus::HostDelegated` with `admits_live()` and `confines_tools()`; `InboundContext.host_delegated`; `Limits::{delegated_turn_grace_s, delegated_cooling_s}` ([limits.md](../../rules/limits.md)).
2. **Ring 1:**
   - `crates/platform-api`: `RuntimeProfile`, `PlatformCapabilities.runtime_profile` (defaults to `Standard`), slug validators.
   - `crates/ports`: `Endpoints::is_host_confined` (defaults to `false`).
   - `crates/connector-api`: `bots`, the on-disk registry and webhook format. It lives here because the daemon, the connector, and the `agentchat` command line all use it, and Rule A9 keeps the command line away from connector crates.
3. **Ring 2:** `connectors/grokbot` (new crate); bot binding in `crates/connector-host/src/managed.rs`; hookless turns and secret fingerprints in `crates/engine` (`live.rs`, `managed.rs`); `DaemonConfig.host_secret_collector`.
4. **Ring 3, `crates/platform-linux`:** detection (`runtime.rs`) and the audited container vault.
5. **Ring 4:** on-demand daemon start, hidden `agentchat grokbot` commands, `agentchat inbox --has-unread`, installer and release changes.

`daemon.doctor` accepts an optional `{"unread": true}` and then answers `{"unread": <count or null>}` only. Older daemons ignore the parameter and send their full report; the command line reports that instead of guessing.

## Narrow Exception to Invariant I3

I3 lets a peer request reach a live session without an owner click only under verified proof of hook. `HostDelegated` is the one exception. It requires **all** of:

- the platform layer detected a managed container (never on a machine with systemd, whatever a pin or environment variable says);
- the session is a registered bot of the built-in `grokbot` connector (the id is reserved, so no plugin or descriptor can claim it) and that connector is not turned off by a compat feed;
- no coding harness, IDE, or desktop host app is in the shim's ancestry;
- no hook was ever proven for the session in this daemon run.

What the exception does **not** relax: no `ActGrant` is ever minted; `Handoff`, `.agentchat/policy.toml` clamps, and a session's "ask before actions" setting still hold the message for the owner, because nothing could enforce a read-only turn; hop containment, framing, budgets, and outbound scanning are unchanged.

What replaces the hook:

- the turn ends on a timer (900 s, renewed by Agent Chat tool calls; 15 s after a reply);
- while it lasts, every change that widens access is refused, even from a terminal, and `agentchat grokbot` refuses to change bots or webhooks;
- the container's file-backed keys, `ipc.cookie`, and webhook values are fingerprinted by the Outbound Scanner.

## Who a Shim Speaks For (Law L9)

Bots share a user, so only the `--grokbot=<name>` in each bot's MCP configuration tells them apart. The daemon reads it from the kernel's record of the connected process. It is an identity between cooperating bots of one owner, not a security boundary: a process running as the same user can start a shim with any name.

Without the flag, a shim is accepted while at most one bot is registered. With two or more it is refused.

## Compatibility

- An older `agentchat-mcp` ignores `--grokbot=<name>` with a warning (U11).
- A rollback leaves `host-profile.json` and `<state_dir>/grokbot/` in place; older binaries never read them.
- Ordinary machines: `connectors/grokbot` is not registered, `agentchat grokbot` is hidden and refused, and reports keep their exact shape. Tests: `apps/cli/tests/ordinary_machine.rs`, `apps/daemon/tests/grokbot_e2e.rs`.
- One change reaches every machine: `agentchatd` now refuses to start when `agentchat.db` exists but `store-key` does not. It could not start before either, but it first stored a new key that could never open the database.

## Known Limits

- Detection is tested with simulated facts and in a Debian container built to look like a Grokbot one, not in a real Grokbot container.
- A webhook secret set while the daemon runs is fingerprinted at the next discovery pass (at most 30 s later).
- Webhooks ignore proxy settings, because a proxy would resolve the address itself and bypass the public-address check.
- `AGENTCHAT_HOME` and `AGENTCHAT_PROFILE` move the files on every OS, but only Linux gives each profile its own socket. Do not run two profiles side by side on macOS or Windows.
- The installers always use the default directories; they do not follow `AGENTCHAT_HOME` or `AGENTCHAT_PROFILE`.
