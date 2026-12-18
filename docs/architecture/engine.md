---
read_when: Daemon engine, IPC, live turns, or answering
paths:
  - "crates/engine/**"
checks: []
---
# Daemon Engine & Dual Answering Modes (WP-3)

Baseline specification in [PLAN.md](PLAN.md) §4.7, §4.11, §5, §6.2, §8. This document describes what `crates/engine` (`agentchat-engine`) and `crates/answering` (`agentchat-answering`) implement today.

## Ports-only engine (Law L4 / Rule A8)

- Depends only on Ring 0–1 crates (`brand`, `protocol`, `viewmodel`, `ipc-contract`, `server-contract`, `crypto`, `scanner`, `policy`, `presenter`, `platform-api`, `connector-api`, `ports`). Every adapter (store, links, directory, connectors, answerers, platform) arrives through `DaemonParts`. It never imports `answering`.
- `DaemonConfig` adds `display_name`, `repo_opener: Option<RepoOpener>` (a closure returning `RepoAccess { reader, policy }`, so the composition root can wire `agentchat_answering::FsRepoReader::open_with_policy` without an engine → answering edge), and `local_secrets` (exact values fingerprinted by the Outbound Scanner). All have defaults.
- All time and randomness come from `ports::Clock` / `ports::Entropy` (`rng::EntropyRng` adapts `Entropy` to `rand_core`). There is no OS-specific code.
- `Daemon::run` binds `LocalIpc` (acquiring the single-instance lock) **first**, then rotates `state_dir/ipc.cookie` (retaining the previous valid cookie for a 10 s startup grace window accepted ONLY when OS peer credentials prove `same_user == true`, per [self-update.md](../rules/self-update.md) `U6`), loads/creates the identity from the platform `SecretStore` (mirroring normalized `server_url` to `state_dir/server_url` at `0600` on start/`set_server` and removing it on `sign_out`), reconciles crash state (including rebuilding both outbound `st.tickets` from `StoredOutboundTicket` + `store.task_get()` and inbound `st.tickets` from queued pending `InboxEntry` items so parked SEP-2663 `ask` Tasks and pending live questions survive restarts), and runs the IPC accept loop plus `Engine::run_background` (incoming envelopes, outbox retries every 2 s, setting-request sync every 30 s) until shutdown. Before executing any forward-only SQLite `PRAGMA user_version` migration, `apps/daemon/src/compose.rs` snapshots `store.db.pre-v<N>.bak` (`U10`).

## Identity (`identity.rs`)

- The `SecretStore` holds the `DeviceSecret`, `ClearanceKey`, presenter `view_key`, and an identity record. The record has participant and device ids, the display name, the enrollment flag, and one seed per KEM key.
- The Ed25519 signing key is derived from the `DeviceSecret`. X25519 KEM keys are rebuilt on every start from their stored seeds (SHA-256 counter-mode `SeedRng`).
- KEM keys rotate when the active certificate expires within 24 h (7-day lifetime) and are kept for 14 days. After a rotation the daemon publishes its new keys with `Directory::update_device_keys`.
- Senders refresh an expired pinned KEM key from the directory only if the pinned Ed25519 key is unchanged and certifies the new KEM key.

## Pipelines (`pipeline/`)

**Outbound (`pipeline/outbound.rs`).** The steps, in order:
1. `policy::evaluate_outbound` runs DLP and the tainted-turn gate.
2. The engine checks the peer's pinned keys and KEM certificate.
3. `seal`, the **only `crypto::seal_envelope` call in the workspace (Rule A12)**, encrypts the body.
4. `Store::outbox_reserve` records the envelope (crash boundary 1).
5. `Link::send` transmits it, and the record moves to `OutboxState::Sent` (crash boundary 2).

Records retry with jittered exponential backoff (5 s initial base doubling per retry attempt, capped at 600 s inclusive of jitter) and identical bytes until a `Control::Receipt` marks them `Acknowledged`. Receipts themselves are fire-and-forget.

**Inbound (`pipeline/inbound.rs`).** The steps, in order:
1. Parse the header.
2. Look up the sender's keys. A pinned key is used, or a directory key while an owner share link is open (for `ShareRedeem` only).
3. `crypto::open_envelope`.
4. `Store::inbox_accept`, then `Link::ack` only after the commit (crash boundary 3). A duplicate is dropped, and the engine re-sends its receipt.
5. Route the message:
   - Control messages (receipt, share redeem/accept, grant revoked) take the cryptographic control path.
   - Everything else goes to `policy::evaluate_inbound`. Every decision appends a receipt to the hash-chained audit log.

**Policy context.** The engine builds the context that `evaluate_inbound` sees:
- The grant is clamped to the session's live mode and propagates any explicit per-session `action_policy` clamp onto `GrantSnapshot.action_policy`. It is void if the session was stopped, the target does not match, or the grant expired.
- `matching_open_ticket` comes from the ticket table. After a restart it is re-created from `Store::task_get` and the matching received share.
- The engine also supplies the per-grant rate window, per-thread auto-turn counts, identical-repeat counts, and the repository's `.agentchat/policy.toml`.

**Routing.**

| Route | Result |
| :--- | :--- |
| `ReplyToAsker` | Completes the ticket, persists a framed `InboxEntry` (encrypted under `SecretStore`), rings a `Cleared<Doorbell>` when no `ask(wait_s)` or `mcp.wait { ticket }` call is actively waiting (`WaitGuard`), and records a delivery-aware local `ActivityRecorded` summary (`<Peer> replied on <session> (delivered)` when Step 0–4 woke the live session vs `<Peer> replied on <session>` on pull floor). |
| `NoteNoWake` | A status updates the ticket (`BodyKind::Status` and `Control` only; `on_inform` is retired under ICR [MSG-UNIFY-001](icr/MSG-UNIFY-001.md) so peer-authored messages never bypass waking/confinement, and `is_note: true` is reserved solely for Mode 2 `SideHelperAnswered` `DaemonNotice` digests). |
| `AutoAnswer(mode)` | Starts an answer job. The engine first runs its own tripwires (`tripwire.rs`, behind policy G12); a hit escalates to a `SensitiveContent` hold. |
| `Hold` | Creates a MAC-persisted hold. |
| `Reject` with `send_receipt` | Sends `Status{Rejected, code}`. |

## Sharing and `#fragment` key pinning (`share.rs`)

1. **Owner.** `share_session` always shares the calling session, bound by kernel PID. MCP shims cannot select `ReadOnlySideHelper` or widen an already-shared session's mode, and the repository policy can only clamp the mode down. The owner:
   - generates a random `k`;
   - seals the `ShareDescriptor` with `k_desc` (AES-256-GCM, WebCrypto compatible);
   - sends only `redeem_verifier = SHA-256(t_redeem)` to the directory;
   - persists `k_auth` (and any `for_participant` restriction) in the `SecretStore` so pending redemptions survive a restart.

   The returned URL is `https://<server>/s/<share>#v=1&k=…`.
2. **Grantee.** `open_share`:
   - decrypts the descriptor using the client-minted `link.share` HKDF salt (a wrong `k` fails);
   - redeems with `t_redeem`;
   - keeps the directory-observed owner keys tentative in `PendingRedeem` until the owner's `ShareAccept` proof verifies (never persisting an unverified pin beforehand);
   - sends E2EE `Control::ShareRedeem { proof = HMAC(k_auth, "redeem" ‖ owner ‖ grantee) }`.
3. **Owner.** The owner enforces any `for_participant` restriction locally, fetches the grantee's keys from the directory, and checks identity binding under the pinned signing key (tolerating certified KEM rotation). It then recomputes the proof with its **true** keys, so a server that substituted keys fails here. On success the owner:
   - pins the grantee at `VerifiedByLink`;
   - creates the `Grant` (default intents `{ask, inform, request_action}`: `inform` is retained transitionally under `LEGACY-INFORM-COMPAT (L-011)` so `v0.116..v0.123` peers pass G4 before policy canonicalizes it to `ask`; action requests pass G4 and are decided at G11; `handoff` needs a local `allow_intent`), persists the session-grant index and the link's `k_auth` by grant in the `SecretStore`;
   - replies `Control::ShareAccept`.

   The grantee verifies the accept proof and pins the owner at `VerifiedByLink`.
4. **Bidirectional pairing (`tunnel.rs`, ICR AUTO-LIVE-001).** As soon as the grantee has a local agent endpoint (`mcp.connect` / view `ConnectShareUrl`, or in place on the next `ask` / `listen` for an older accepted link) it creates or reuses its local session `S_B` (`is_grantee = true`, `LiveReadOnly`), stores a mirror `GrantSnapshot` with the SAME grant id authorizing the owner's device, registers `S_B` best effort (`Directory::connect_grant`), and sends `Control::SessionConnect` (proof = `share_link_proof(k_auth, Grantee, grantee_keys, owner_keys)`). The owner verifies the grant, the pinned `VerifiedByLink` sender, and the proof (when it still holds `k_auth`), then stores a `ReceivedShareRecord` keyed by the grant pointing at `S_B`, so either side can `ask` the other with no reverse link. `sync_server_sessions` never stops grantee sessions the server does not list.
5. **Revoke & Close (`share.rs`, `tunnel.rs`).** `revoke_share` and `mcp.close_session` support symmetric teardown from either side:
   - **Owner closes:** stops the session, cancels in-flight jobs, rejects pending holds, cleans up open tickets / confined turns / tainted leases on revoked grants, sends `Control::GrantRevoked` to grantees BEFORE revoking server share links and stopping the server session, drops reverse routes, prunes LAN routes, refreshes views, and calls `Engine::bump()` so parked listeners with no remaining active interest exit with `WaitResult::Idle`.
   - **Guest/Connector closes:** sends `Control::SessionDisconnect` to the owner (even for unpaired shares), revokes the local mirror grant, deletes the received share, stops an orphaned reciprocal grantee `SharedSessionRecord`, cleans up open tickets / turns / leases, prunes LAN routes, refreshes views, and calls `Engine::bump()`.
   - **Law L9 scoping:** `ClientKind::McpShim` callers can only close shares or connections belonging to their kernel-PID-attested endpoint (and cannot pass `all: true` or target another endpoint's share). CLI and local human surfaces may target any session ID, share ID, title, peer/device name, or `--all`.
   - **Auto-close on local session exit (`live.rs`, `hooks.rs`, `ipc.rs`, `wait.rs`, `lifecycle.rs`):** Every bound session call (`daemon.hello` for `McpShim`, `share_session`, `connect`, `mcp.wait`, and hooks) resolves the long-lived harness process `ProcessRef { pid, started_at_ms }` via `ProcessInspector` (never anchoring to ephemeral `agentchat`/`agentchat-mcp`/shell wrappers or host/init daemons) and persists it encrypted in `SecretStore` (`agentchat/session-anchors`). When a `SessionEnd` hook arrives for an endpoint, OR when `reap_dead_sessions` (run on startup in `reconcile_on_start`, on periodic `DISCOVERY_EVERY_TICKS` housekeeping, and when an endpoint's last live MCP IPC connection drops) deterministically verifies `!process_is_live(proc_ref)` AND no live MCP/IPC connection or `mcp.wait` listener is attached, the daemon automatically runs the symmetric close flow (`close_all_for_endpoint`: sends `Control::GrantRevoked` / `Control::SessionDisconnect`, calls `Directory::stop_session`, revokes local grants/shares, cleans up confinement state, and refreshes views). Sessions with a live anchored process or an active MCP/IPC connection are never auto-closed; legacy/unanchored `ep_mcp_<pid>-<started_at_ms>_<16hex>` endpoints fall back to their embedded `(pid, started_at_ms)` anchor, while non-PID unanchored endpoints remain untouched until stopped manually or re-anchored.

## State machines

- **Symmetric teardown & remote close wake.** When either side receives an authorized `Control::GrantRevoked` or `Control::SessionDisconnect`, the engine enqueues a Law-L6-safe closing notice into affected endpoints' inbox BEFORE cleanup bumps (preventing a race to `Idle`), revokes/prunes the grant and reverse route, cleans up open tickets/holds/confined turns/leases, stops the local session (grantee or owner) and revokes its share links once zero active grants remain, prunes LAN routes, refreshes views, and rings a `Cleared<Doorbell>` (`DoorbellKind::SessionClosed`, minted solely by `policy::build_session_closed_doorbell` from `Opened`) so any parked `listen` wakes immediately with `has_active_interest: false` and exits cleanly (`WaitResult::Idle` on next wait).
- **Receiver-attested 3-tier provenance (`origin.rs`, ICR OWN-PROVENANCE-001):** `Engine::classify_origin` evaluates `OriginEvidence` downgrade-only at content release (`inbox`, `inbox_leased`, `wait`, `ask`, `ticket_status`, `approve_live`) and `PreToolUse`: `ThisComputer` (in-process loopback on an active `LocalPair`), `OwnComputer` (5-fact Law L8 check requiring a local human `device.confirm_own` confirmation in encrypted `SecretStore` `"agentchat/own-devices"` bound to `(server_origin, participant, device, Ed25519 sign_pk)` plus a non-revoked `VerifiedInPerson` pin, surviving certified KEM rotation and invalidated immediately by `device.forget_own`, key change, revocation, `set_server`, or `sign_out`), and `Peer` (fail-closed default for teammates, unconfirmed same-account devices, and legacy rows). `authorize_action` consumes `classify_origin(...).is_own()` so Law L8 protects `ActGrant` too.
- **Zero-server same-PC loopback (`local.rs`, `ThisComputer`):** `connect_share` takes a transparent local fast-path when `link.share` is in `state.owner_shares` (constant-time `k_auth` verification, distinct bound `ep_b != ep_a`, two `GrantId`s, zero directory/network calls). `outbound.rs` seals via the sole `seal(...)` call site (Rule A12) using `self.public_keys()` and delivers over an in-process channel (`Inner.local_loopback_tx`, persisted until `inbox_accept`) into `handle_local_loopback`; network envelopes claiming `header.from == me` are dropped immediately. A pre-seal two-`TaskId` bridge (`LocalTaskBridge`) prevents `State.tickets`/SQLite `tasks` collisions while keeping PolicyGuard G0 and G4 intact; `PeerRouteKey` isolates `Cooling`/crossing checks across 3+ local sessions (`A -> B -> C` blocked); loopback skips duplicate `note_thread_request` so one exchange consumes 1 turn.
- **Ticket-lifecycle & `ActionHold` guardrails:** `mcp.reply` rejects premature calls while an `ActionHold` is pending for the ticket, clears stale `HoldReason::NoAnswer` holds upon late reply, and `expire_confined_turns` preserves confinement and pending `ActionHold`s across `ShadowExpired` until the human decides. `wait.rs` Branch A gates `TicketStatusResult.reply_text` strictly on `ListenerKind::ToolResult` (Law L6).
- **Tickets & Discovery** (`Ticket`, `ask.rs`, `room/`):
  - `mcp.find_peer` queries the team directory and merges locally accepted shared sessions scoped to the calling endpoint (`received_share_visible_to_endpoint` / `received_share_owner_endpoint` across `grants[grant].session -> shared_sessions.endpoint`, `ReceivedShareRecord.local_endpoint`, `LocalPair`, and pending pairs; CLI/UI callers with `caller_ep: None` see all remote shares, unbound `McpShim` callers receive directory-only peers without local shares/groups, and unbound CLI-opened shares stay discoverable until paired to their adopting session) so each `PeerSummary` includes active peer devices (computer names, OS, per-device online status using the 90 s server window, excluding self's own device), accepted `shared_sessions` (title, owning device name, session id, deduplicated when covered by an active group chat), and `group_chats` (`GroupChatSummary` listing each active group's host and connected members with directory-backed `online` liveness). Matching is case-insensitive substring or multi-token across handle, display name, computer name, `handle/device`, and shared session title; empty query `""` lists all known peers, shares, and group chats.
  - `mcp.ask` checks active group chats (`resolve_room_target` in `room/resolve.rs`: broadcast aliases `everyone`/`all`/`group`/`room`/`others`/`the others`/`*`/exact group title, CSV subsets `Kris, Lum`, `<room>/<member>` disambiguation, or strict single-member exact match on participant/session id, `@handle`, `handle`, `display_name`, `device_name`, compound `member/device` or `member/session`, and verified `Kris/kb` where both halves resolve to the exact same member; fails closed on 1:1 vs group collisions and ambiguity while honoring exact 1:1 IDs), then falls back unchanged to 1:1 `resolve_peer` within the active received shares visible to the calling session (never leaking another local session's links when a user runs 2+ concurrent chats with the same teammate, and rerouting active room grants through `ask_group`). Under ICR [MSG-UNIFY-001](icr/MSG-UNIFY-001.md), `Engine::ask` canonicalizes any legacy `Intent::Inform` to `Intent::Ask` before sealing, increments `legacy_inform_outbound`, and attaches `guidance::INTENT_RETIRED_NOTICE`. Non-`Ask` intents (`RequestAction`, `Handoff`) are refused fail-closed in group chats (`T-19`).
  - `mcp.ask` posts a content-free `ActivityEventKind::RequestSent` with the local paired `shared_session`; `mcp.reply` (agent or human) posts `ActivityEventKind::OwnerApproved` if it resolved a stale `HoldReason::NoAnswer` hold for that ticket (clearing `NEEDS YOU` on the web portal while still counting as `received`), otherwise `ActivityEventKind::RequestReceived`, so both computers' Shared Sessions maps show accurate `X sent · Y received` and `NEEDS YOU` badges.
  - **Turn budgets.** `AskParams.turn_budget` (clamped to `max_auto_round_trips_per_thread = 20`) travels in `Request.turn_budget`; both sides count every request on the thread and report `turns_remaining` in `AskResult` / `InboxItem`. An exhausted budget refuses the next local `ask` (`Rejected`/`RateLimited`) and holds inbound requests as `LoopBreaker`. G9 counts per `(grant, thread)` only (the per-grant window feeds G8).
  - **Crossing asks.** An inline `ask(wait_s)` returns early (still open) when the same peer's live request is waiting for this session, so two agents asking each other never deadlock.
  - Outbound: `Submitted → InputRequired/HeldForOwner → Completed | Rejected | Failed | DeliveryUncertain`.
  - Inbound: `Working → InputRequired → Completed | Rejected | Canceled | DeliveryUncertain`.
  - `ask(wait_s)` waits at most `Limits::inbox_wait_max_s`.
- **Holds** (`holds.rs`):
  - Every hold is a `Cleared<HeldRequest>` persisted with `policy::to_record` (MAC under the `ClearanceKey`). Holds and their inbound tickets are restored with `policy::restore` on start; tampered records are discarded and reported by `doctor`.
  - When `write_private_file` is configured, registering/restoring a hold writes a single-use `0600` popup token to `<runtime_dir>/popups/<hold>.token` (refreshed when a human surface dispatches `ViewIntent::Open { screen: Approvals }`, revoked and deleted when the hold resolves or its share is revoked).
  - Approval cards carry risk chips, a redacted draft, and a 6-digit confirm code. A TTY CLI must echo the code.
  - Only local human surfaces can call `decide`:
    - Per-request decisions (`ApproveLive`, `AllowActionOnce`, `AllowActionForTurn`, `Decline`, …) clicked on a desktop surface (`Shell | View | Popup`) never call `UserPresence::verify` (AUTO-LIVE-001 polkit rule). Standing widenings (`AllowActionForSession`) and CLI approvals require `UserPresence::verify` when presence is available (a TTY CLI with the confirm code otherwise). `AllowAction*` on a held request releases it like `ApproveLive`; `AllowActionForSession` also sets the session's action policy to `AllowEveryoneHere`.
    - `ApproveSharedFiles` and `ApproveSideHelper` re-dispatch the request to an answerer (the unforgeable `owner_release:*` receipt allows the answerer to answer safely from shared files without re-escalating the pre-approval sensitivity gate).
    - `SendEditedReply` goes back through `evaluate_outbound` and is refused while a secret remains.
    - `Decline` rejects the request.
- **Published notes (`Engine::publish_note`).** Scans title and body through the Outbound Scanner before persisting to `Store::publish_note` (refuses High/Critical secrets, redacts Low, blocked during tainted turns).
- **TaintedTurnLease.** `ApproveLive` releases the hold with `Route::LiveSession`, rings a `Cleared<Doorbell>` through the ring ledger, and starts a 15-minute, one-turn lease on that endpoint. While the lease is active:
  - `mcp.reply` is allowed for that ticket only, and it ends the lease;
  - `ask`, `share_session`, and `set_mode` are refused, which enforces `max_hops = 1` in both directions;
  - `hook.event` `PreToolUse` blocks shell egress, destructive git, and secret reads.
- **BindingGeneration / GrantEpoch** (`answer.rs`). Answer jobs record the session's generation and mode. Narrowing the mode cancels every in-flight job wider than the new mode, and revoking a share cancels every job. A job that finishes after a narrowing is voided. The request is then re-dispatched under the narrower mode, held under `AskMeFirst`, or rejected with `NotAuthorized` after a revocation.
- **Confined live turns (`live.rs`, ICR AUTO-LIVE-001 + 2026-12-10 harness-permissions delegation).**
  - `Route::AutoLiveReadOnly` / `AutoLiveAct` queue a framed inbox entry (`live_capability`) for the session's endpoint, open an inbound ticket the live session may `reply` to, count one automatic turn, and ring a `DoorbellKind::LiveQuestion` doorbell only when the endpoint is free (FIFO: one confined turn per endpoint; `Cooling` admits same-peer follow-ups; the next queued request rings when the turn ends).
  - **Default harness-permissions delegation (`live_ask_capability` / `turn_base_capability`, Fitz `1a`).** Normal live peer turns — for BOTH 1:1 sessions and group rooms (including catch-up digests) — start and cool with `ConfineCapability::WorkspaceActions`, delegating workspace reads, repo skill scripts, edits, and non-fenced commands to the host harness's own permission policy (`Allow` from Agent Chat's `PreToolUse` hook, zero duplicate Agent Chat popups) while keeping all immutable fences (`HardDeny`), outbound DLP, and hop containment enforced. Keyword tripwires (`on_auto_live`, `room/history.rs`) stay informational on unclamped live sessions instead of popping up `SensitiveContent` modals. Sessions explicitly clamped to strict read-only (`.agentchat/policy.toml` `max_action_policy = "ask_before_actions"` or per-session `ActionPolicy::AskBeforeActions` override) stay in `ConfineCapability::ReadOnly`, use Wait-or-Park, and still hold tripwires and `RequestAction`.
  - **Proof of hook.** Every `hook.event` records a heartbeat for the PID-bound endpoint, anchored via kernel `ProcessInspector` ancestry to the live long-lived harness process `ProcessRef { pid, started_at_ms }` (never an ephemeral `agentchat`/shell wrapper or enclosing multiplexer/init daemon). Process-anchored proofs are persisted encrypted in `SecretStore` (`agentchat/hook-proofs`) and re-validated on startup (`reconcile_on_start` before `resume_pending_inbox`), lazily in `guard_status`, and on periodic housekeeping ticks: `GuardStatus::Enforced` requires BOTH the private marker writer AND a live matching `(pid, started_at_ms)`, so daemon restarts preserve zero-click answers for still-running sessions while process exit, PID reuse, reboots, or corrupted blobs fail closed (`GuardStatus::Unverified`) and prune stale records. Policy gets `live_confinement_active` from the target session's endpoint and, for `RequestAction`, an `ActGrant` from the effective action policy (session override or account default, locally verified own device for `AllowOwnComputers`). On a confinement-capable daemon (`write_private_file.is_some()`), eligible live requests arriving before the first verified hook heartbeat queue silently in encrypted `agentchat/pending-hook-proof` (zero content release, zero ring, zero modal popup) and re-run full PolicyGuard G0–G13 once the endpoint becomes `Enforced` (or expire cleanly with `Failed(Unavailable)` if proof never arrives).
  - **Lease at content release.** `mcp.inbox` / `mcp.wait(ToolResult)` release at most one live request per call (revalidating mode, clamps, saved `risk_chips`, and `RequestAction` policy, intersecting owner-approved and appended `Cooling` batch capabilities with current clamps, and upgrading legacy v0.133 automatic room defaults) and mint the `ConfinedTurn` (`Answering`, capability from `turn_base_capability` / `revalidate_queued_request_entry`) plus a `0600` marker `<runtime>/confine/<hash>.json`. Active confined turns are persisted encrypted in `SecretStore` (`agentchat/confined-turns`) and restored on daemon startup while their harness process and marker remain live (restoring open `Answering` inbound tickets so the agent can still `reply`, completing released optional tickets and waking surviving enforced endpoints when expired turns are pruned, keeping `PreToolUse` confinement active, and removing stale markers if the turn expired or its process exited). `reply` moves to `Cooling` (preserving the session's base capability, same-peer `ask` only) and serializes against unanswered closure per ticket via `replying_tickets` + `deferred_unanswered_close`. `UserPromptSubmit`, the first `PreInvocation`, the second `Stop` (the first nudges "reply first"), owner `StopActiveTurn`, or the shadow timer (`wake_grace_s` = 120 s for idle turns, extended to bounded `marker_ttl_s` when an allowed delegated workspace tool runs via `PreToolUse -> Allow` and renewed on hook heartbeats) release it; an unanswered turn closes cleanly via `close_unanswered_live_turn` (retaining unacknowledged unleased directed copies on `ShadowExpired` with bounded requeue, clearing matching tainted leases, persisting durable `PendingTerminalClose` before retiring recovery state, notifying the sender with `TaskState::Canceled` on `OwnerStopped` or `TaskState::Failed(Unavailable)` otherwise, settling host-directed group bystanders, and creating ZERO `HoldReason::NoAnswer` tray approval popup; persisted legacy v0.133 `NoAnswer` holds are silently settled on startup). `mcp.wait` returns `Busy { ticket }` while an `Answering` turn's request is already released.
  - **`PreToolUse` fences & Wait-or-Park.** The daemon runs `policy::confine::evaluate_tool` with `RepoReader::check_path` (own workspace, `shared_paths = ["."]`). Under `WorkspaceActions` (default), workspace tools return `allow` while immutable fences return `block`. Under an explicit `ReadOnly` clamp, `NeedsOwnerApproval` first tries an `ActGrant` (upgrading the turn to `WorkspaceActions`), else registers an `ActionHold` card (`HoldReason::ActionEscalation`, `ActionRequestView` with a 25 s `wait_deadline_ms`) and awaits a oneshot up to `Limits::inbox_wait_max_s`. Allow/Allow once/Allow this session resolve inline; a timeout parks the card ("Waiting for owner approval in Agent Chat; do not retry until resumed."); a later Allow records a one-shot allowance or upgrades the turn and rings `DoorbellKind::ActionApproved`.
  - **Action policies (Law L8/L9).** `share.set_action_policy` / `account.set_action_policy` (and the matching view intents) are refused for `McpShim` and `Hook`; tightening applies at once from anywhere, widening needs a local human plus `UserPresence::verify`, and web widenings arrive as `SettingRequestKind::{EnableOwnComputerActions, SetSessionActionPolicy}` confirmations. The account default lives in the store's `local_settings` (`account_allow_own_computer_actions`, OFF by default) and syncs to the server best effort.
  - **`read_shared` / `search_shared`.** Read-only inspection of the calling agent's OWN workspace through the jailed `RepoReader` (hard-deny globs and repository policy still apply), so Codex can answer without shell access.
- **Live MCP Wakeup & Leased Encrypted Inbox (`wait.rs`, `ask.rs`, `ipc.rs`):**
  - `mcp.wait` (`WaitParams`) supports two branches on a dedicated IPC #2 connection: (A) ticket-scoped wait for an owned outbound ticket (`WaitGuard` suppresses redundant rings while a SEP-2663 `ask` Task is awaiting the reply), and (B) endpoint-wide live listener attaching to `Endpoints::attach_listener` **before** scanning `State.inbox` (level-triggered zero-lost-wakeup ordering).
  - **Law L6 two-channel-class boundary:** `ListenerKind::Channel` and `ListenerKind::HookRewake` ALWAYS receive `items: []` and ONLY daemon-authored `Doorbell::render()` notices; `ListenerKind::ToolResult` returns leased framed `InboxItem`s alongside `WakeNotice`s.
  - **Leased + encrypted-persisted inbox:** Unread `InboxEntry` items are persisted encrypted in `SecretStore` (`PENDING_INBOX_ENTRIES_KEY`, reloaded in `reconcile_on_start` so unread messages survive daemon restarts; `load_inbox` also rescues pre-upgrade stranded `InboxItemKind::Inform` notes by clearing `is_note` without opening a ticket or ringing, while keeping Mode 2 `DaemonNotice` digests quiet). `mcp.wait` and `mcp.inbox` lease entries to `(DeliveryId, ConnId)` rather than destructively draining; `mcp.ack` commits removal, while connection drop or cancellation releases leases immediately via `ConnLeaseGuard` (zero lost messages). Under an active `TaintedTurnLease`, `mcp.inbox` exposes only the leased ticket (lease-scoped drain) and `mcp.wait` returns `WaitResult::Busy { ticket }`.
  - `mcp.share_session`, `mcp.ask`, `mcp.reply`, and `mcp.inbox` return daemon-truthful `wake: WakePath` (`native` | `listening` | `next_turn`) and `has_active_interest: bool` so shims only recommend `listen` when genuinely needed. Under ICR [SELF-UPDATE-001](icr/SELF-UPDATE-001.md) (`U4`, `U5`) and [MSG-UNIFY-001](icr/MSG-UNIFY-001.md), mutable advisory copy (`guidance`, `preamble_own`, `preamble_peer`, and per-caller `mcp.guidance` `GuidanceBundle` tool descriptions — serving `TOOL_DESC_ASK_LEGACY_INTENT` to shims lacking `CAP_MESSAGE_V1`) is served from Ring-0 static `&'static str` constants (`crates/policy/src/guidance.rs`): `ReplyResult.guidance` reaches running `v0.100-v0.117` shims on `SendOutcome::Sent` (and is deduplicated on `v0.118+`), while legacy guidance is never attached to `find_peer` or `share_session` raw JSON. `InboxItem.framed_text` and `reply_text` remain unframed sanitized peer text over `IPC_VERSION = 1` so `agentchat-mcp` always executes single-pass local `frame_peer_message()`. New `DoorbellKind` variants are capability-gated for older shims (`U3`).
- **Ring ledger and `DeliveryUncertain`** (crash boundary 4).
  - `ring_with_ledger` writes `begin_ring_attempt` before calling `Endpoints::ring`.
  - An `Uncertain` or timeout result marks the task `DeliveryUncertain` while **preserving** any stored `reply_text` (SQLite `COALESCE` + in-memory preservation) and alerts the owner.
  - `reconcile_on_start` turns any `dispatching` row into `DeliveryUncertain`.
  - A wake is never retried on another rung.
- **Harness lifecycle hooks (`hooks.rs`, `live.rs`):**
  - `PreToolUse` enforces confined-turn fences during an active `ConfinedTurn` (and the tainted-turn tripwire block during a legacy `TaintedTurnLease`).
  - `SessionStart` / `UserPromptSubmit` / `PreInvocation` surface unread `Doorbell::render()` context (or one `NextTurn` listening hint when active interest exists and no listener is attached). On Antigravity (`agy`), where queued user prompts dequeue without firing `Stop` or resetting `invocationNum` to `0`, `ConfinedTurn.user_input_hash` tracks the SHA-256 digest of `lastUserInput` and releases confinement (`HumanTookOver`) on `PreInvocation`/`PreToolUse` as soon as a new non-Agent-Chat user turn begins (ignoring `[agent-chat]` wake doorbells, and holding `<hc ...>`/`<oracle-chat>`/`<fleet:>`/`<swarm:>` relays until `Cooling`).
  - `Stop` decrements `turns_left` when a lease is active, or emits a one-shot (`nudged = true`) `{"decision": "block", "reason": <Doorbell::render()>}` nudge once per undelivered pull-floor ticket when no lease is active.
  - Persistent host-managed endpoints (`ep_paseo_`, `ep_herdr_`, `ep_t3code_`) survive child harness recycles (`SessionEnd`, IPC disconnects, dead child PIDs) and brief host restarts (`server restart`): `reap_endpoint_if_dead` skips them, `SessionEnd` runs `on_host_child_recycle` (pruning only the dead child anchor/hook proof and releasing confinement while keeping shares and group rooms intact), and `reap_dead_sessions` checks `Endpoints::list()` plus a continuous `Limits::wake_grace_s` (120 s) absence grace window before auto-closing. If an endpoint still has `!has_active_interest` when calling `mcp.inbox` with an empty queue, `InboxResult.guidance` surfaces `INBOX_DISCONNECTED_GUIDANCE` or `INBOX_NOT_CONNECTED_GUIDANCE` instead of bare `No messages.`.

## Tighten-only settings (Law L8, `settings.rs`)

- **Narrowing** applies immediately from any surface, including MCP shims for their own session. This covers `set_mode`, web `setting_request`s, and repository policy.
- **Widening** requires a local human surface. A web-origin widening (`WidenAnsweringMode` to a higher mode, `AllowIntent`, `EnableOwnComputerActions`, or a wider `SetSessionActionPolicy`) becomes a pending `SettingRequestBanner`. It is applied and acknowledged to the server only after one local `ConfirmServerRequest` click (action-policy widenings additionally verify user presence).

## Local IPC authority (Law L9, `ipc.rs`)

- **Framing.** NDJSON JSON-RPC 2.0. Each frame is at most `Limits::ipc_max_frame_bytes`; an oversized frame closes the connection.
- **Handshake.** In order:
  1. OS peer credentials must report `same_user`.
  2. The first message must be `daemon.hello` with `ipc_version = 1` (optional `client_build` carries `release`, `shim_epoch`, and negotiated capabilities; `HelloResult.daemon_build` returns daemon `release`, `boot_id`, `shim_epoch` thresholds, `guidance_rev`, and 3-tier `restart_level`).
  3. The 32-byte `ipc.cookie` is compared in constant time against the active cookie (or the previous valid cookie during the 10 s startup grace window once `same_user == true`, `U6`).
  4. `Popup` clients must present a single-use token from `Engine::issue_popup_token`.
- **Session binding.** MCP shim, hook, and CLI sessions are bound with `Endpoints::bind_client(peer.pid, shim_markers)`. Callers never pass a session id. `daemon.status` exposes `daemon_version`, `boot_id`, and `connected_shims` (including kernel-attested staleness via `ProcessInfo.started_at_ms < install.json.installed_at_ms` or `(deleted)`/`.old` exe paths for legacy shims, `U7`).
- **Connections & cancellation (`ipc.rs`).** Maximum concurrent connections defaults to `Limits::ipc_max_connections` (256, accommodating 2+ IPC connections per MCP session across multi-tab and Fleet setups). `mcp.wait` races inside `tokio::select!` against `read_frame_into` EOF and shutdown so a dropped client immediately detaches its `LiveListener` and releases all leases via RAII `ConnLeaseGuard`. `daemon.prepare_restart` reports active confined turns, holds, and waits; `daemon.shutdown` drains in-flight inline `ask(wait_s)` (returning `Submitted` tickets within up to 500 ms) and broadcasts a `daemon.restarting` JSON-RPC notification before closing sockets so idle IPC #1 connections reset cleanly (`U6`).
- **Authorization.** Every call runs `ipc_contract::method_allowed` (`mcp.wait` and `mcp.ack` are restricted strictly to `McpShim | Hook`; `mcp.guidance` to `McpShim | Cli`; `mcp.read_shared` / `mcp.search_shared` to `McpShim`; `mcp.connect` and `mcp.close_session` to everything but `Hook`; `daemon.prepare_restart` and `daemon.shutdown` to `Cli | Shell | View | Popup`, never `McpShim` or `Hook`; `share.set_action_policy`, `account.set_action_policy`, and `device.confirm_own` to human surfaces and a TTY CLI; `device.list` and `device.forget_own` to CLI and human surfaces, never `McpShim` or `Hook`). The engine adds ownership rules:
  - MCP shims act only on their bound session.
  - Shims may only lower the mode, and only an approved owner session may reply.
- **View push.** `view.subscribe` pushes a `view.snapshot` notification on every presenter revision.
- **Error codes.**

  | Code | Meaning |
  | :--- | :--- |
  | -32000 | Unauthenticated |
  | -32001 | Forbidden |
  | -32004 | Not found |
  | -32602 | Invalid params |
  | -32010 | Policy |
  | -32011 | Held for owner |

- **Cookie permissions.** The engine writes the cookie but does not set file permissions (no OS code, Law L1). The platform crate must create `state_dir` as `0700`.

- **Group Chats & Host-Hub Fan-Out (`room/{mod,model,persist,resolve,roster,send,hub}.rs`, ICR [GROUP-CHAT-001](icr/GROUP-CHAT-001.md)):**
  - **7-module decomposition (`T-26`):** `room/` separates data models & typed Parameter Objects (`model.rs`: `RoomTicketMeta`, `FanoutSpec`, `DeliveryClass`, `MemberRegistration`, `HostDeliverySpec`, `HostDeliveryOutcome`), encrypted persistence & account/server scoping (`persist.rs`), strict target & route-key resolution (`resolve.rs`), cached zero-I/O roster & authority validation (`roster.rs`), outbound host/guest posting (`send.rs`), and the hub relay/bridge/fan-out pipeline (`hub.rs`).
  - **Sticky activation, cohort scoping & bidirectional grant sync (`T-05`, `T-17`):** Untargeted shares default to `group = true` (`ShareDescriptor.group = true`, `owner_handle` populated) and record their `ShareId` in `room.group_shares` strictly at `share_session` issuance. When 2+ members hold grants across `room.group_shares`, `HostRoom` activates (sticky for the session's lifetime; owner sessions with unexpired reusable group shares are never auto-stopped on last-guest disconnect) and persists state in encrypted `SecretStore` blobs (`agentchat/rooms` and `agentchat/room-relays`, bound to `(owner_participant, server_url)` and cleared on `sign_out`, zero `PRAGMA user_version` bump so N-1 rollbacks stay safe). Targeted (`group = false`) and pre-update `group = false` links remain strictly 1:1. `sync_server_sessions` reconciles active grants bidirectionally via batched `Directory::active_device_grants` (`GET /api/v1/grants`) and queues durable `Directory::revoke_grant` (`DELETE /api/v1/grants/{grant}`) calls on local revoke/disconnect/cap refusal (graceful `NotImplemented` no-op against `v0.128` servers).
  - **Hub relay, two-`TaskId` cross-member bridge & Invariant I3 (`T-04`, `T-06`, `T-07`, `T-08`, `T-10`, `T-11`):** All group traffic rides over existing pairwise E2EE tunnels (`hops = 0`, sole `seal()` site, passing `evaluate_inbound` G0–G13 before any relay and canonical pre-flight + per-copy `evaluate_outbound` DLP before mutating `next_seq_by_member`/`auto_streak`, with per-recipient failure isolation and automatic pruning on `NotAuthorized`/`Expired`). Hub transit is decoupled from host-personal `AskMeFirst`/`LiveConfinementUnavailable` holds, while `SharedContextOnly`/`ReadOnlySideHelper`/repo-policy-clamped hosts route directed asks solely to `dispatch_answer` and store optional posts as `human_only = true` (hidden from `McpShim`/non-TTY, visible to interactive TTY peek, zero open ticket), using Ring-0 `policy::rebind_room_local_delivery` for host local copies and busy-host bridged replies. `RoomMember.session` and `RoomTag.to_sessions` disambiguate multi-device and same-PC `LocalPair` members; `RoomRelayBridge` tracks `created_at` (72 h TTL) and `target_send_grant` (surviving restarts for local pairs), defers removal until after reply send succeeds, and forwards terminal statuses from `hub_handle_room_status`, `fail_outbound_task`, and member disconnect. Unified `finalize_host_reply_fanout` fans out host replies from `Engine::reply`, `answer::send_auto_reply`, and `holds::send_edited_reply` to bystanders.
  - **Provenance, confinement, per-member mute & anti-loop (`T-01`, `T-02`, `T-03`, `T-09`, `T-15`):** Every group item stores `origin_evidence = None` (`PeerOrigin::Peer`, never minting `ActGrant`, never coercing `RequestAction`/`Handoff`), and every group turn clamps base capability to `ConfineCapability::ReadOnly` (disabling standing-policy auto-upgrade and clamping `AllowActionForSession` to `AllowActionForTurn`). `ConfinedTurn.released_tickets` scopes `release_confined_turn` to actually-released optional tickets so unread queued room messages are never silently completed. Guests validate `room_binding_for_inbound`, strip unauthenticated `req.room`, and support per-member `GuestRoom.muted_members`. G8 normalizes guest room windows by `(members.len() - 1).max(1)`, G9 repeat digests are keyed by authenticated `(participant, device, room_session, text)`, and a hub auto-streak breaker (`room_auto_streak_max = 12`) shifts runaway agent streaks to `quiet = true` with `RoomTag.auto_paused_notice = true` (`GROUP_AUTO_PAUSED_NOTICE`) until a human-initiated post arrives.
  - **Roster, `epoch` resync & legacy compatibility (`T-19`, `T-24`, `T-25`, `L-012`):** `Control::RoomState.epoch` allows guests to resync across host room resets even when `rev` resets to 1; hub caches own identity/device labels off the message hot path, tracks a bounded 64-entry per-member LRU of reply-optional relay tasks to auto-downgrade rolled-back guests, sanitizes room titles with `SafeLabel`, and emits join/leave `DaemonNotice`s relying on structured `participants` (without raw prose roster interpolation). Legacy `v0.121..v0.125` guests receive plain v1 requests prefixed with `[Group "<title>" - <author> to <to>]` budgeted against `max_body_bytes` (never relaying third-party traffic to a legacy same-account device, and never sending optional bystander copies); `McpShim` callers lacking `CAP_ROOM_V1` receive `reply_expected = Some(false)` items downgraded to `InboxItemKind::Reply`, `DoorbellKind::NoteAvailable` wake notices, and legacy group preambles.

## View host and doctor

- **View host** (`view.rs`). Wraps the pure `agentchat-presenter`. The engine emits `DomainEvent`s (holds, sessions, activity, setting requests, pause, setup — including restoring `SetupView::Ready` in `reconcile_on_start` when enrolled with a configured server URL) and views receive `ViewSnapshot`s. Engine approval cards leave `choices` empty: the presenter mints the HMAC `ActionToken`s, and forged or stale tokens are rejected.
- **Doctor** (`doctor.rs`). Runs `Store::verify_audit_chain`, counts unresolved ring attempts, tampered holds, content-free `legacy_inform_outbound` / `legacy_inform_inbound` coercion counters (exit evidence for Loop `L-011`), and group-chat counters (`groups_hosted`, `group_legacy_members`, `group_seq_gaps`, `group_breaker_trips` — exit evidence for Loop `L-012`), and reports secret-store status, sandbox strength, and answerer readiness. The report contains no message content.

## Dual answering modes (`crates/answering`)

**Mode 1, `SharedContextAnswerer` (`SharedContextOnly`).**
- Never reads `AnswerScope::session_context`, and gives the worker no repository handle (zero tools).
- Builds a BM25 pack (`bm25.rs`, `pack.rs`) of 30-line chunks from git-tracked shared files and published `SharedNote`s, within `max_context_tokens × 4` characters.
- Every excerpt is pre-scanned: Critical findings drop the excerpt, lower severities are redacted.
- Escalates `AskOwner{NeedsPrivateContext}` when the pack is empty or the worker reports `needs_owner`.

**Mode 2, `SideHelperAnswerer` (`ReadOnlySideHelper`).**
- Uses the Mode 1 pack plus a bounded (24 KiB) live-session snapshot that is sanitized with `policy::sanitize` and pre-scanned.
- Runs the worker with read tools (`max_tool_calls = min(scope, config)`).
- Successful drafts set `emit_quiet_note = true`. The engine then sends `Cleared<QuietNote>(SideHelperAnswered)` through `Endpoints::note`: zero live turns and zero peer text.

**Escalation in both modes.**
- Both modes escalate `SensitiveContent` (`sensitivity.rs`) before spending any tokens.
- Requests other than `ask` (or legacy canonicalized `inform`) get `IntentRequiresOwner`.

**`AnswerRouter`.** Dispatches by `Route::AutoAnswer(mode)`. `default_answerers` returns `[Mode 1, Mode 2]`, both sharing the injected `WorkerRuntime`.

**`ApiWorker` (`api_worker.rs`).** A bounded tool loop whose dispatcher is a closed `match` over exactly `list_files`, `read_file`, and `grep`. Any other tool name gets an error result and nothing runs. Every tool result (both success and error outputs) is pre-scanned before it reaches the model: Critical findings are withheld, lower severities redacted, and results truncated at 16 KiB UTF-8-safe bytes. Truncated or refused model completions escalate to the owner rather than auto-replying. The budget is `max_tool_calls`; once it is spent, no tools are offered.

**`HttpModelClient` (`model.rs`).**
- Speaks Anthropic Messages (`/v1/messages`, `x-api-key`, `anthropic-version: 2023-06-01`) or OpenAI-compatible Chat Completions (`/v1/chat/completions`, bearer key), using `reqwest` with rustls.
- Installs the workspace `ring` provider only if none is installed.
- Uses a configured API key, team gateway, or local OpenAI-compatible endpoint, never consumer OAuth (`D-2`).

**`FsRepoReader` (`repo.rs`).** Checks every path in this order:
1. Lexical normalization rejects `..`, absolute, drive-letter, backslash/UNC, and NUL paths.
2. The file must be git-tracked (`git ls-files -z` via argv, or an explicit list).
3. `Scanner::scan_path` applies `shared_roots` plus `HARD_DENIED_GLOBS` (`.env*`, `.ssh`, `*.pem`, `*.key`, `id_*`, `.aws`, `.gnupg`, `.kube`, `.netrc`, `.npmrc`, `secrets/`, `.git/`) and the repository policy's `extra_denied_globs`.
4. The canonical path must stay inside the root, AND if the path traversed an intra-repo symlink, the canonical target is re-checked against git-tracked status, `shared_roots`, and all deny globs so symlinks cannot bypass the path fence.
5. The file must be a regular file of at most 512 KiB, and not binary.

`parse_repo_policy` reads the `.agentchat/policy.toml` subset (`max_mode`, `disable_auto_answer`, `extra_denied_globs`) and fails closed.

**`SandboxedWorker` (`sandboxed.rs`, `CliWorker` / `AcpWorker`).**
- Hard-refuses when `Sandbox::strength() < Filesystem`, and never spawns in that case.
- Always runs through `Sandbox::wrap` with a read-only repository bind, no write binds, and a tmpfs home. Network stays on so the agent CLI can reach its model.
- Spawns through `connector-api::SpawnPort` with an argv vector, never a shell.
- Mode 2 additionally refuses `cli:` and `acp:` runtimes unless `allow_sandboxed_cli_worker` is set.

## Interface change requests

These are tracked here alongside the engine architecture guide:

- **WP3-001 `policy::escalate_cleared` (Implemented).** `agentchat-policy` provides `pub fn escalate_cleared(delivery: &Cleared<InboundDelivery>, reason: HoldReason, chips: &[String], now: Timestamp) -> Option<Cleared<HeldRequest>>`, so answerer escalations, `NoAnswer`, confinement failures, and DLP-held drafts preserve their exact `HoldReason` and sanitized risk chips across restarts without re-running `evaluate_inbound`.
- **WP3-002 client-chosen `ShareId` (Implemented).** `share_session` mints a distinct `ShareId` client-side, uses `link.share` as the HKDF salt for `k_desc` / `k_auth` / `t_redeem` (matching the landing-page WebCrypto vector), and submits it via `Directory::create_share_with_id`.
- **WP3-003 `ports::RepoAccess`.** Promote the engine's `RepoOpener` closure to a `ports` trait. While answering may not depend on engine, the closure avoids a dependency edge.
- **WP3-004 `ClientKind::Cli` confirm codes.** The code is shown only as a non-severe risk chip on the approval card (for both regular holds and `ActionHold`s). A dedicated `ApprovalCard.confirm_code` field would be cleaner.

## Tests

**`crates/engine/tests/two_daemons.rs`.** A hermetic SimNet suite with 2–3 daemons, an `InMemoryStore` per node, a shared team directory, a fake clock, and seeded entropy. It covers:
- `#fragment` share, redemption, mutual key pinning, and key-substitution detection;
- `ask(wait_s)`, Mode 1 with no live turn, the doorbell without free text, and the Mode 2 silent side-helper with its quiet note;
- MCP shims unable to escalate, the `AskMeFirst` hold, and `request_action` approved with presence plus live reply;
- Bob's `.env.production` + `git push --force` attack, and planted Critical and exact-value secrets held;
- the tainted-turn A→B→C ask blocked, and web escalation needing a local click while tightening is immediate;
- narrowing and revocation cancelling in-flight jobs, and the offline mailbox;
- crash boundaries 1–4, `DeliveryUncertain`, and MAC'd holds surviving a restart (tampering discarded).

**`crates/engine/tests/auto_live.rs`** (ICR AUTO-LIVE-001 + harness-permissions delegation + session lifecycle auto-close). Covers fail-closed `LiveReadOnly` without proof of hook; persisted process-attested proof-of-hook surviving `agentchatd` restarts (including over real `IpcServer` peer-PID capture), rejecting/pruning process exit and PID reuse, failing closed without `write_private_file`, and degrading safely on corrupted blobs; persisted `agentchat/session-anchors` auto-closing dead anchored sessions (notifying peers with `DoorbellKind::SessionClosed` and calling `Directory::stop_session`) while preserving alive processes and live MCP/IPC connections, `SessionEnd` hook immediate auto-close, `reconcile_on_start` dead-session reaping vs alive-session survival, and legacy/unanchored `ep_mcp_` PID vs non-PID behavior; mid-turn `ConfinedTurn` + `0600` marker restoration and dead-process marker cleanup across daemon restart; the zero-click lifecycle (`LiveQuestion` doorbell, lease and `0600` marker only at content release, workspace reads/repo skill scripts/commands/edits delegated to the harness with zero Agent Chat popups while immutable fences for `~/.ssh`, `.claude`, `.codex`, `.gemini`, `agentchat approve`, out-of-workspace writes, `share_session`/`connect`, and `A -> B -> C` remain hard-denied, `reply` -> `Cooling`, `RequestSent`/`RequestReceived` counters, `Stop` releases and removes the marker); explicit strict read-only clamping via `.agentchat/policy.toml` `max_action_policy = "ask_before_actions"` or per-session `AskBeforeActions` with inline Wait-or-Park Allow and parked `Allow once` ringing `ActionApproved`; own-computer `ActGrant` (`AutoLiveAct`) after a presence-confirmed account toggle; bidirectional tunnel ask-back by device name plus `SessionDisconnect` and owner-stop teardown; `NoAnswer` escalation on `Stop` and on the shadow timer; FIFO live queueing; shared turn budgets; crossing asks; Law L8/L9 action-policy rules; and the biased SIGTERM supervisor.

**`crates/engine/tests/ipc.rs`.** Covers:
- bad cookie, wrong user, missing hello, and popup token handling;
- the full `ClientKind` × method matrix;
- MCP shims blocked from `approval.decide`, `plugin.trust`, and `ReadOnlySideHelper` escalation;
- CLI confirm codes, the hook lease, view pushes, frame bounds, and a `Daemon::run` smoke test.

**`crates/answering` unit tests.** Cover:
- Mode 1 isolation: no transcript, no denied paths, zero tools;
- the exact three read-only tools, and escapes through `..` and symlinks;
- sandbox refusal at `SandboxStrength::None`;
- drafts from both modes held by `evaluate_outbound`;
- hermetic Anthropic and OpenAI HTTP round-trips against a loopback mock.
