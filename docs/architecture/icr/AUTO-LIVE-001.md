---
read_when: Reviewing ICR AUTO-LIVE-001
paths: []
checks: []
---
# ICR AUTO-LIVE-001: Zero-Click Live Answering, Two-Dial Trust, Confinement & Bidirectional Tunnels

**Status:** Approved & Applied (WP-1 `wp1-contracts-engine-cli`)  
**Date:** 2026-12-09  
**Scope:** Ring 0 (`protocol`, `policy`, `ipc-contract`, `server-contract`, `viewmodel`, `presenter`), Ring 1 (`ports`, `platform-api`), Ring 2 (`testkit`, `store`, `answering`, `server-client`, `engine`), Ring 3 (`platform-portable`), Ring 4 (`apps/daemon`, `apps/mcp`, `apps/cli`, `xtask`).

## Rationale

Teammates (and one person's own computers) want their open agents to exchange information with zero clicks while every file edit or command triggered by a peer still needs an explicit, one-click owner decision. The previous model offered only owner-approved live turns (`OwnerDecision::ApproveLive`) or automatic answerers, and a share link was one-directional (the owner could never start a conversation).

This ICR adds two orthogonal dials, a verified fail-closed confinement for peer-triggered live turns, Wait-or-Park action escalation, and symmetric tunnels over one `GrantId`. Law L6 custody is preserved: `Route::LiveSession` remains mintable only by `policy::release`.

## Exact Changes

1. **`crates/protocol`**
   - `AnsweringMode::LiveReadOnly` appended LAST (privilege order `AskMeFirst < SharedContextOnly < ReadOnlySideHelper < LiveReadOnly`); `AnsweringMode::DEFAULT_SHARED = LiveReadOnly`.
   - New `ActionPolicy { AskBeforeActions (default), AllowOwnComputers, AllowEveryoneHere }` (`Ord` = privilege).
   - `Request.turn_budget: Option<u16>` (`skip_serializing_if = None`).
   - `Control::SessionConnect { share, grant, grantee_session, grantee_device_name, grantee_session_title, grantee_runs_in, proof }` and `Control::SessionDisconnect { grant, session }`.
   - `RepoPolicy.max_action_policy: Option<ActionPolicy>` (tighten-only cap, `.agentchat/policy.toml` key `max_action_policy`).
2. **`crates/policy`**
   - `Limits`: `grant_requests_per_window 30 -> 60`, `max_auto_round_trips_per_thread 6 -> 20` (see `docs/rules/limits.md`).
   - `DoorbellKind::{LiveQuestion, ActionApproved}`; `Route::{AutoLiveReadOnly, AutoLiveAct}` (both reachable from `evaluate_inbound` through the private `AutoRoute`; `Route::LiveSession` is NOT); `HoldReason::{LiveConfinementUnavailable, ActionEscalation, NoAnswer}`; `OwnerDecision::{AllowActionOnce, AllowActionForTurn, AllowActionForSession}` (+ `is_per_request`, `allows_actions`).
   - `GrantSnapshot.action_policy: Option<ActionPolicy>` (`#[serde(default)]`).
   - `InboundContext.{live_confinement_active, act_grant}`; `GuardStatus { Unverified, Enforced }`; unforgeable `ActGrant(())` minted ONLY by `authorize_action(guard, effective_policy, sender_is_verified_own_device, repo_policy)`.
   - Routing: a clean `Ask` with effective mode `LiveReadOnly` routes `AutoLiveReadOnly` iff `live_confinement_active`, else holds `LiveConfinementUnavailable`. `RequestAction` passes G11 only with an `ActGrant` (then needs live mode + confinement -> `AutoLiveAct`); otherwise `IntentRequiresOwner`. `Handoff` always holds. Any tripwire chip holds `SensitiveContent`.
   - `release()` maps `AllowAction*` decisions to `Route::LiveSession` (owner-approved).
   - `build_action_approved_doorbell` (zero free text) for parked approvals.
   - New pure module `confine`: `HarnessKind`, `ConfinePhase`, `ConfineCapability`, `ActionRequestPreview`, `ConfineVerdict`, `evaluate_tool`, `is_self_protected_path`, `is_self_protected_command`, plus `tool_paths` / `tool_command` / `clean_preview` helpers.
3. **`crates/ipc-contract`** (`IPC_VERSION` stays `1`)
   - Methods `mcp.connect` (all but `Hook`), `mcp.read_shared` / `mcp.search_shared` (`McpShim` only), `share.set_action_policy` / `account.set_action_policy` (human surfaces + TTY CLI; **never** `McpShim` or `Hook`).
   - `ConnectParams/Result`, `ReadSharedParams/Result`, `SearchSharedParams/Match/Result`, `ShareSetActionPolicyParams`, `AccountSetActionPolicyParams` (zero caller-session fields, Law L9).
   - `AskParams.turn_budget`, `AskResult.turns_remaining`, `InboxItem.turns_remaining`.
4. **`crates/server-contract`**
   - `ActivityEventKind::{RequestSent, RequestReceived}`; `SettingRequestKind::{EnableOwnComputerActions, SetSessionActionPolicy}`.
   - `ConnectGrantRequest`, `UpdateSessionActionPolicyRequest`, `UpdateAccountActionPolicyRequest`, `UserSettingsDto`; additive `#[serde(default)]` web fields on `SessionPeerDto`, `SessionWebMetaDto`, `ManagedSessionDto`, `SettingsPage`.
5. **`crates/viewmodel` / `crates/presenter`**
   - `Tone::Active`, `ActionRequestView`, `ActiveTurnBanner`, `ApprovalCard.{peer_device, action_request}`, `SharedState.{action_policy, effective_action_policy, connected_peers, is_grantee}`, `TrayView.{active_turn, allow_own_computer_actions}`, `ViewIntent::{SetSessionActionPolicy, SetAccountActionPolicy, ConnectShareUrl, StopActiveTurn}`, `DomainEvent::{ActiveTurnChanged, AccountActionPolicyChanged}`.
   - Presenter copy: "My open agent", two-dial labels/descriptions, hold reason texts, `Allow` / `Allow once` / `Allow this session` / `Decline` / `Reply`, `Answering <peer> · Read-only`, zero em dashes in new and updated copy; tokens for `StopActiveTurn` and the account toggle. Fixtures grow to 17 (`approvals-action-request`, `tray-active-turn`).
6. **`crates/ports`**
   - `RepoReader::check_path` (default fails closed), `Directory::{connect_grant, set_session_action_policy, set_account_action_policy, fetch_user_settings}`, `Store::{set_session_action_policy, get_local_setting, put_local_setting, delete_received_share_by_grant}`, `ReceivedShareRecord.peer_device_name`, `SharedSessionRecord.{action_policy, is_grantee}`.
7. **`crates/platform-api` / `crates/platform-portable`**
   - `TrayIcon::Active`, `PanelCommand`, `PanelEvent`, `PanelHost`, `ShellPlatform.panel`; portable `NoPanel` (unavailable, never fails the shell). `platform-api` now depends on Ring-0 `agentchat-viewmodel`.
8. **`crates/store`** schema v3 (keyed, single transaction): `received_shares` re-keyed by `grant` (every v2 row decrypted under its share-bound AAD, re-sealed under a grant-bound AAD, atomic table swap), `peer_device_name` column (always `''`: the label stays sealed in `record_ct`), `shared_sessions.{action_policy, role}`, `local_settings`.
9. **`xtask`** exports the new TS declarations and JSON Schemas (`contracts/ipc/{connect,connect-result,read-shared,search-shared,share-set-action-policy,account-set-action-policy}.schema.json`, `contracts/server/{connect-grant,user-settings}.schema.json`). `apps/server/resources/js/types/contracts.d.ts` is owned by WP-2 and regenerated in Phase 4.

## Behavior Summary

- **Proof of hook:** any `hook.event` from a PID-bound endpoint records a heartbeat for this daemon run; `GuardStatus::Enforced` additionally requires the private marker writer.
- **Lease at content release:** a confined turn starts when `mcp.inbox` or `mcp.wait(ToolResult)` hands live peer content to the agent. `Answering` blocks `ask`; `reply` moves to `Cooling` (read-only, same-peer `ask` only); `Stop` (second, after one reply nudge), `UserPromptSubmit`, the first `PreInvocation`, owner Stop, or the 120 s shadow timer releases it. Unanswered turns escalate `HoldReason::NoAnswer`.
- **Marker:** `<runtime>/confine/<sha256(endpoint)>.json` (`0600`, `{endpoint, harness, phase, capability, repo_root, cwd, ticket, expires_at}`); `agentchat hook` denies mutating tools under a live marker when the daemon is unreachable.
- **Wait-or-Park:** a mutating tool first checks the effective action policy (`ActGrant`), then pops an `ActionEscalation` card and waits `Limits::inbox_wait_max_s` (25 s). Allow resolves inline; a timeout parks the card and denies with "Waiting for owner approval in Agent Chat; do not retry until resumed."; a later Allow rings `DoorbellKind::ActionApproved`.
- **Polkit rule:** per-request decisions from `Shell | View | Popup` never call `UserPresence::verify`; standing widenings (`AllowActionForSession`, turning the account default ON, widening a session policy) always do.
- **Tunnels:** `default_intents()` adds `RequestAction`; the grantee pairs back with `SessionConnect` (proof uses the persisted `k_auth`); `GrantRevoked` tears down both mirrors; `SessionDisconnect` removes one device's route. Existing accepted links upgrade in place on the next `ask` / `listen`.
- **Multi-turn:** G9 counts per `(grant, thread)` only; `turn_budget` is clamped to 20 and shared by both sides (`turns_remaining`); an exhausted budget holds as `LoopBreaker`. A crossing request from the same peer ends an inline `ask` wait early.
- **Counters:** outbound `ask` posts `RequestSent`, `reply` (agent or human) posts `RequestReceived`, both with the local paired `shared_session`.
- **Papercuts:** `agentchat doctor` decodes the internally tagged `SecretStoreStatus`; `Daemon::run` uses a biased supervisor (`supervise`) so SIGTERM always exits `0`, with a 3 s bounded drain.

## Verification

`cargo test -p agentchat-policy` (3 new 4,000-case properties + confine unit tests), `cargo test -p agentchat-engine --test auto_live` (13 end-to-end scenarios), store v2 -> v3 migration tests, CLI hook wire-shape and fail-closed marker tests, MCP tool schema tests, `mise run arch:wasm`, `cargo xtask arch-check`.
