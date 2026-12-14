---
read_when: ICRs or Ring 0/1 contracts and schemas
paths:
  - "contracts/**"
checks:
  - "cargo xtask contracts --check"
---
# Frozen Contracts & Interface Change Request (ICR) Protocol

## Frozen Baseline Crates (Law L2)

During parallel WP-1..WP-6 execution, these crates are frozen on `main`:
- **Ring 0 Contracts:** `agentchat-brand`, `agentchat-protocol`, `agentchat-viewmodel`, `agentchat-ipc-contract`, `agentchat-server-contract`.
- **Ring 1 Ports & APIs:** `agentchat-platform-api`, `agentchat-connector-api`, `agentchat-ports`.
- **Ring 2 Doubles & Tooling:** `agentchat-testkit`, `agentchat-xtask`.

Generated schemas live in `contracts/{wire,ipc,server,view,connector}/` and `apps/server/resources/js/types/contracts.d.ts`, verified by `mise run contracts:check`. Immutable rolling-compatibility baseline snapshots live in `contracts/compat/v0.117/ipc/` and are checked direction-aware on every build by `mise run compat:check` (`tools/check-compat.mjs`, enforcing Invariant U3: zero `deny_unknown_fields`, additive-only `IPC_VERSION = 1` / `PROTOCOL_VERSION = 1`, no removed properties/enum values, no newly required fields).

## Applied ICRs

- **[LIVE-001](icr/LIVE-001-live-mcp-wakeup.md):** Additive Ring 0/1 live cross-client MCP wakeup contracts (`IpcMethod::{McpWait, McpAck}`, `ListenerKind`, `WakePath`, `DeliveryId`, `ListenParams`, `WaitParams`, `WakeNotice`, `WaitResult`, `AckParams`, `InboxParams.ticket`, `wake`/`has_active_interest` fields, `DoorKind::McpLive`, `Endpoints::{attach_listener, wake_path}`, and five `policy::Limits` entries) keeping `IPC_VERSION = 1`.
- **[AUTO-LIVE-001](icr/AUTO-LIVE-001.md):** Zero-click live answering and two-dial trust (`AnsweringMode::LiveReadOnly` appended last, `ActionPolicy`, `Request.turn_budget`, `Control::{SessionConnect, SessionDisconnect}`, `RepoPolicy.max_action_policy`), confined live routes (`Route::{AutoLiveReadOnly, AutoLiveAct}`, unforgeable `ActGrant`, `policy::confine`), new IPC methods (`mcp.connect`, `mcp.read_shared`, `mcp.search_shared`, `share.set_action_policy`, `account.set_action_policy`), server DTOs (`ConnectGrantRequest`, action-policy requests, `UserSettingsDto`, `RequestSent`/`RequestReceived`), view additions (`Tone::Active`, `ActionRequestView`, `ActiveTurnBanner`, new intents/events), `PanelHost` + `NoPanel`, new port defaults, and store schema v3. `IPC_VERSION` stays `1`.
- **[AUDIT-001](icr/AUDIT-001.md):** Additive Ring 0/1 session sync, store housekeeping, and daemon doctor contracts (`UpdateSessionModeRequest`, `SettingsPage` persisted preference booleans, `Directory::{set_session_mode, stop_session}`, `Store::{inbox_mark_processed, prune}`, `WorkerRuntime::is_configured`, and `IpcMethod::DaemonDoctor`) keeping `IPC_VERSION = 1`.
- **SESSION-CLOSE-001 (additive):** Symmetric two-way session close contracts (`DoorbellKind::SessionClosed` + `policy::build_session_closed_doorbell` minted solely from `Opened` `GrantRevoked` / `SessionDisconnect` envelopes; `IpcMethod::McpCloseSession` (`"mcp.close_session"`, allowed for all clients except `Hook`); `CloseSessionParams`, `CloseParams`, `ClosedSessionSummary`, `CloseSessionResult` with zero caller-session fields under Law L9; schemas `contracts/ipc/{close-session,close-session-result}.schema.json`) keeping `IPC_VERSION = 1`.
- **[OWN-PROVENANCE-001](icr/OWN-PROVENANCE-001.md) (additive):** Receiver-attested 3-tier provenance (`PeerOrigin`, `InboxItemKind`), canonical single-pass `frame_peer_message`, additive `#[serde(default)]` origin/kind fields on `InboxItem`/`AskResult`/`TicketStatusResult`/`ConnectResult`, and local-human-only `IpcMethod::{DeviceList, DeviceConfirmOwn, DeviceForgetOwn}` keeping `IPC_VERSION = 1` and `PROTOCOL_VERSION = 1`.
- **MAP-V2-001 (additive):** `SessionPeerDto.session_runs_in: Option<String>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`): where the peer's paired session runs, for the Shared sessions map's **Their session** column. Web-only Inertia prop; old payloads deserialize unchanged.
- **MAP-V3-001 (additive):** `SessionWebMetaDto.device_online: bool` (`#[serde(default)]`): whether the viewer's own device hosting the session is online, so the Shared sessions map groups its left column per own computer with an `ONLINE` / `OFFLINE` status. Loaded with one batched `devices::find_many` per page (zero N+1). Web-only Inertia prop; old payloads deserialize unchanged.
- **MAP-V4-001 (additive):** `web::InactiveSessionDto` and `#[serde(default)] pub inactive_sessions: Vec<InactiveSessionDto>` on `DashboardPage` and `SessionsPage`: returns the viewer's stopped/closed shared sessions (`stopped_at IS NOT NULL`) with historical peer, device, traffic, and `stopped_at` metadata (batched in constant query count via `shares::inactive_session_peers`, zero N+1) for the collapsed-by-default **Inactive** section below the live Shared sessions map. Web-only Inertia prop; old payloads deserialize unchanged.
- **[SELF-UPDATE-001](icr/SELF-UPDATE-001.md) (additive):** Single-source `agentchat_brand::{RELEASE_VERSION, SHIM_EPOCH, MIN_RECOMMENDED_SHIM_EPOCH, MIN_REQUIRED_SHIM_EPOCH}`; Ring-0 static `&'static str` guidance catalog (`crates/policy/src/guidance.rs`) + self-update confinement & global-flag hardening (`crates/policy/src/confine.rs`); additive `HelloParams.client_build`, `HelloResult.daemon_build`, `DaemonStatusResult.{daemon_version, boot_id, connected_shims}`, `GuidanceBundle`, `PrepareRestartResult`, `DaemonShutdown{Params,Result}`, `IpcMethod::{McpGuidance, DaemonPrepareRestart, DaemonShutdown}`, and `guidance`/`preamble_*` fields keeping `IPC_VERSION = 1`; plus server `InstallDiscoveryManifest` and `ReleaseManifest` DTOs.
- **[MSG-UNIFY-001](icr/MSG-UNIFY-001.md) (additive / zero-schema-churn):** Unified waking peer messaging retiring non-waking `Intent::Inform` without changing wire or IPC schemas (`IPC_VERSION = 1`, `PROTOCOL_VERSION = 1`, `MIN_REQUIRED_SHIM_EPOCH = 0`, `MIN_RECOMMENDED_SHIM_EPOCH = 1`, `SHIM_EPOCH = 2`); added `CAP_MESSAGE_V1`, `policy::canonical_request_intent`, dual G4 authorization + post-G0 canonicalization (closing the I3 side door), `AskToolParams` omitting `intent` from the MCP schema, per-caller `mcp.guidance` legacy copy, shim rollback guard, pre-upgrade inbox rescue, and `DoctorReport.{legacy_inform_outbound, legacy_inform_inbound}` exit counters for Loop `L-011`.
- **[GROUP-CHAT-001](icr/GROUP-CHAT-001.md) (additive / zero-forced-restart):** Host-hub multi-agent group chats over existing pairwise E2EE tunnels (`IPC_VERSION = 1`, `PROTOCOL_VERSION = 1`, `SERVER_API_VERSION = 1`, `MIN_REQUIRED_SHIM_EPOCH = 0`, `MIN_RECOMMENDED_SHIM_EPOCH = 1`, `SHIM_EPOCH = 3`); added wire `RoomAuthor`/`RoomTag`/`RoomMember`/`Control::RoomState` + additive `Request.room`/`Reply.author`/`SessionConnect.caps`/`ShareDescriptor.{group,owner_handle}`, Ring-0 `frame_room_peer_message` + `PREAMBLE_GROUP_{DIRECTED,OPTIONAL}` + `Limits.{room_max_members,room_auto_streak_max}`, IPC `CAP_ROOM_V1`/`GroupMemberSummary`/`GroupChatSummary` + additive fields on `InboxItem`/`ConnectResult`/`ShareSessionResult`/`FindPeerResult`/`AskResult`, and server `CreateShareRequest.group` + web `SessionPeerDto.role` + `SessionWebMetaDto.{group,member_count}`. Tracked for legacy guest compat cleanup in Loop `L-012`.

## Filing an ICR

If a parallel builder discovers a missing field, variant, or trait method in a frozen crate:
1. Do **not** edit frozen crates or root manifests on a WP branch.
2. Create `docs/architecture/icr/WP<n>-<NNN>-<slug>.md` stating the exact Rust diff, affected crates, and rationale.
3. Unblock locally behind a private shim inside your owned crate so `mise run verify` stays green.
4. Phase-4 integration applies approved ICRs centrally during merge.
