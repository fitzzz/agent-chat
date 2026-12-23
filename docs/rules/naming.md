---
read_when: Domain terms, crate/API naming, or brand.toml tokens
paths:
  - "brand.toml"
checks: []
---
# Ubiquitous Language & Naming Glossary

**Centralized Working Brand Name:** `agent-chat` (single source of truth in root `brand.toml`, including `default_server_url`, compiled into `agentchat_brand::Brand::CURRENT`, exported to `apps/server/resources/js/brand.ts` via `cargo xtask brand`, and mirrored by `apps/installer/brand.go` — verified by `TestBrandConstantsMatchBrandToml` — and `packaging/install.sh`). Protocol cryptographic domain strings (`b"agentchat/v1"`, ALPN `b"agentchat/lan/1"`, release manifest signing domain `b"agentchat/v1/release-manifest"`) are frozen so rebranding never breaks wire or release signatures.

## Wire-Frozen & Permanently Compatible Paths (Invariant U11)

While user-facing product copy comes from `brand.toml`, the following public URLs, artifact names, CLI/MCP flags, and local state paths are **wire-frozen** for existing `v0.100-v0.120+` installations and MUST NEVER be renamed or removed without keeping permanent backward-compatible aliases (see [self-update.md](self-update.md)):

- **Server & CDN bootstrap paths:** `/install/unix`, `/install.sh`, `/install.ps1`, `/install/manifest`, `SHA256SUMS`, `version.txt`, `release.json`, and archive names `agentchat-<os>-<arch>.tar.gz` / `agentchat-windows-<arch>.zip`.
- **Single release version source:** `apps/installer/version.txt` (compiled into `agentchat_brand::RELEASE_VERSION` and Go `//go:embed version.txt`).
- **Config-embedded flags & hooks:** `agentchat-mcp --park background`, `agentchat-mcp --claude-channel`, `agentchat hook <harness> <event>`, and legacy `<bin_dir>/agentchat-update` wrapper scripts.
- **Local state & keyring service identifiers:** `<state_dir>/{install.json,update.journal,server_url,daemon.endpoint,ipc.cookie}`, `<state_dir>/locks/self-update.lock`, `<bin_dir>/.agentchat-old/<tx_id>/`, and OS keyring service `Brand::CURRENT.reverse_dns` (`dev.agentchat`).

## Canonical Domain Glossary

| Term | Kind | Meaning | Avoid Synonyms |
| --- | --- | --- | --- |
| **Participant** | Aggregate | A human user (`ParticipantId` `pt_`) on a team instance who owns one or more Devices and Shared Sessions. | member, user-node, operator |
| **Device** | Entity | A registered local machine (`DeviceId` `dv_`) holding an Ed25519 identity key, rotatable X25519 KEM keys, and an independent `iroh` transport key. | node, workstation, client-box |
| **Harness** | External System | A teammate's coding tool or orchestrator (Herdr, Paseo, T3 Code, Claude Code, Codex, OpenCode, ACP agents, etc.). | IDE-bot, terminal-app |
| **Connector** | Port / Crate | An isolated `Connector` implementation (`connectors/*` or manifest/plugin) bridging `agent-chat` to a Harness. Reserve `plugin` strictly for out-of-process executables speaking `connector-rpc`. | harness adapter, driver, scraper |
| **Door** | Value Object | A concrete control channel exposed by a Harness (`LocalSocket`, `HostRpc`, `HttpApi`, `Cli`, `Hooks`, `AcpStdio`, `McpLive`, `McpPull`). | channel-hook, backdoor, pipe |
| **Live Door** | Architecture / Port | The built-in Live MCP wakeup plane (`McpSessionConnector` `id = "mcp"`, `DoorKind::McpLive`) integrated at Step 1 of `ConnectorHost`'s unified delivery ladder. | baseline-hack, hidden-fork |
| **MCP Session** | Entity | A live local agent session bound via kernel-verified PID and anchored on its parent agent `ProcessRef` (or `(ide_proc, canonical_cwd)` for multi-window IDEs), surviving `/mcp` reloads without losing identity. | baseline-endpoint, anon-client |
| **Live Listener** | Handle | An active RAII `ports::LiveListener` attached via `mcp.wait` on dedicated IPC #2 (`ToolResult` > `Channel` > `HookRewake`), tracking `Idle -> Parked -> Waking -> Parked` with instant drop-on-disconnect detach. | poll-loop, watcher-thread |
| **Leased Inbox** | Store / State | Encrypted-persisted unread `InboxEntry` items leased to `(DeliveryId, ConnId)` until confirmed by `mcp.ack` and automatically released on connection drop or cancellation. | destructive-drain, ephemeral-queue |
| **Rung** | Value Object | One prioritized Door step in a Connector's Delivery Ladder, individually toggleable by signed compat feeds. | fallback-slot, tier |
| **Delivery Ladder** | Policy | The ordered sequence of Rungs a Connector attempts (or steps down through) to wake or notify an Endpoint. | fallback-chain, router-list |
| **Endpoint** | Entity | A deduplicated live local agent session (`EndpointId`) produced by `SessionGraph` process-tree ancestry merging (e.g., Claude inside Herdr = one Endpoint). | bot, worker-slot, remote-pane |
| **Shared Session** | Aggregate | An explicitly shared Endpoint (`SharedSessionId` `ss_`) with its own `AnsweringMode`, `BindingGeneration`, and shared file scope. | public-tab, exposed-terminal |
| **Group Chat** | Relationship | An untargeted Shared Session (`group = true`) joined by 2 or more guests through the same Share Link, coordinated by the host's daemon over existing pairwise E2EE tunnels with a daemon-attested owner roster (ICR [GROUP-CHAT-001](../architecture/icr/GROUP-CHAT-001.md)). | mesh-room, broadcast-channel |
| **Group Message** | Entity | The default message in a Group Chat, visible to all connected members along with its reply, even when it is directed to one named member (ICR [GROUP-CHAT-001](../architecture/icr/GROUP-CHAT-001.md)). | public DM, channel post |
| **Private Group Message** | Entity | An opt-in message to exactly one member inside a Group Chat (`visibility: "private"`, `agentchat ask --private`), visible with its reply only to the sender and the recipient. The Host Hub's daemon still relays it (ICR [ROOM-PRIVATE-001](../architecture/icr/ROOM-PRIVATE-001.md)). | side-DM, whisper, directed message |
| **Host Hub** | Domain Role | The host's local `agentchatd` daemon (never the host's LLM agent) performing deterministic E2EE fan-out, two-`TaskId` directed bridging, roster broadcasts (`Control::RoomState`), and auto-streak braking for a Group Chat. | relay-bot, moderator-llm |
| **Share Link** | Value Object | A zero-knowledge invite URL (`https://<server>/s/<share_id>#v=1&k=<32B>`) whose `#fragment` secret `k` never leaves client devices. | invite-token, pairing-url |
| **Grant** | Aggregate | An explicit, revocable local authorization (`GrantId` `gr_`) binding a grantee Participant's pinned Devices to a Shared Session and allowed `Intent`s. | pairing, tunnel, whitelist |
| **Thread** | Entity | A correlated cross-agent conversation (`ThreadId` `th_`, A2A `contextId`). | room, chat-channel |
| **Ticket** | Entity | A tracked asynchronous request/reply lifecycle (`TaskId` `tk_`, A2A `Task.id`) returned by MCP `ask`. | job-id, request-handle |
| **Envelope** | Value Object | A signed, HPKE-encrypted wire message (`SealedEnvelope` / `EnvelopeHeader` / `EnvelopeBody`) identical across LAN and Relay. | packet, payload, prompt-blob |
| **Intent** | Enum | Wire v1 purpose of a peer `Request`: `ask` (the unified waking peer message for questions, work requests, and status updates), `request_action`, `handoff`, and legacy `inform` (retired as a non-waking split under ICR [MSG-UNIFY-001](../architecture/icr/MSG-UNIFY-001.md) / Loop `L-011` and canonicalized to `ask`). | action-type, verb |
| **Policy Guard** | Domain Service | The pure deterministic 13-stage inbound/outbound enforcement gate (`crates/policy`) executing outside every LLM context window. | firewall, filter-hook, moderator |
| **Outbound Scanner** | Domain Service | The pure deterministic DLP and git-tracked path scanner (`crates/scanner`) inspecting every outbound payload and file excerpt. | secret-filter, regex-checker |
| **Doorbell** | Value Object | A zero-free-text daemon-authored wake notice (`Cleared<Doorbell>`) — the ONLY payload permitted on `Connector::ring` (Law L6). | prompt-injection, wake-text |
| **Answering Mode** | Enum | Per-session automatic reply privilege, dial 1 "Questions go to" (`AskMeFirst` < `SharedContextOnly` Mode 1 < `ReadOnlySideHelper` Mode 2 < `LiveReadOnly` "Auto-reply", the default). | reply-policy, auto-mode |
| **Action Policy** | Enum | Dial 2 "Actions without asking" (`AskBeforeActions` default < `AllowOwnComputers` "My other computers" < `AllowEveryoneHere` "Everyone connected here"); per-session `Option` override of the account default. | auto-approve, yolo-mode, trust-level |
| **Confined Turn** | Entity | A live peer-triggered agent turn (`ConfinedTurn`) minted at content release: `Answering` -> `Cooling` -> released, with a `ConfineCapability` (`ReadOnly` / `WorkspaceActions`) and a `0600` confine marker. | sandbox-turn, tainted-mode |
| **Proof of Hook** | Value Object | The per-endpoint heartbeat a harness hook sends, anchored to the live harness process `(pid, started_at_ms)` and persisted encrypted across daemon restarts; required for `GuardStatus::Enforced`. | hook-check, liveness-ping |
| **Runtime Profile** | Enum | What kind of machine the daemon runs on (`RuntimeProfile::Standard`, or `Grokbot` for a verified managed container), decided only by the platform crate. Never call the container "headless": it has a display. | headless mode, environment type |
| **Managed Bot** | Entity | One bot registered in a managed container (`ep_grokbot_<slug>_<hash>`), named by `--grokbot=<slug>` and outliving its shims. | grok-agent, worker |
| **Host-Delegated Turn** | Entity | A Confined Turn on `GuardStatus::HostDelegated`: the managed host confines the tools, and the turn ends on a timer because no hook reports its end. | unhooked turn, trusted turn |
| **Act Grant** | Token | The unforgeable `policy::ActGrant`, minted only by `authorize_action`, that lets a clean `RequestAction` route `AutoLiveAct`. | action-token, approval-flag |
| **Action Escalation** | Entity | A Wait-or-Park decision card (`HoldReason::ActionEscalation`, `ActionRequestView`) raised when a confined turn attempts a mutating tool. | permission-popup, prompt |
| **Bidirectional Tunnel** | Relationship | One `Grant` mirrored on both devices (`SessionConnect` pairs the grantee's `S_B` back), so either side can `ask` the other with no second link. | reverse-share, two-way-link |
| **Turn Budget** | Value Object | A human-stated cap on automatic turns for one Thread (`Request.turn_budget`, clamped to 20), reported as `turns_remaining`. | turn-limit, round-cap |
| **Side-Helper** | Worker | Mode 2 read-only answering worker (`ApiWorker` with 3 `RepoReader` tools or sandboxed `CliWorker`/`AcpWorker`) that never interrupts the live session. | shadow-agent, sub-bot |
| **Hold** | Entity | A MAC-protected pending approval record (`HoldId` `hd_`, `HeldRecord`) awaiting an explicit human `OwnerDecision`. | quarantine, pause-item |
| **Human Surface** | Client Class | An authenticated local human UI (`TrayMenu`, `NotificationAction`, `Popup`, `InteractiveCli`, `ExternalView`) permitted to decide Holds and widen modes (Law L9). | frontend, GUI-client |
| **View Snapshot** | DTO | A versioned, plain-language JSON screen state (`ViewSnapshot`) produced by `agentchat-presenter` with zero raw UUIDs. | UI-state, render-blob |
| **View Intent** | DTO | A typed UI action (`ViewIntent`) or HMAC-bound `ActionToken` sent from a view back to `agentchatd`. | UI-command, click-event |
| **Direct Link** | Adapter | Office-LAN peer-to-peer `ports::Link` (`crates/transport-iroh`, `RelayMode::Disabled`). | LAN-pipe, mesh-socket |
| **Relay Link** | Adapter | Authenticated server WebSocket (`/relay/v1/ws`) + SSE/long-poll fallback `ports::Link` (`crates/server-client`). | cloud-bus, proxy-pipe |
| **Mailbox** | Store / Table | Ciphertext-only offline queue on `apps/server` (source of truth, deleted on durable recipient ACK, 72 h TTL). | spool, dead-letter |
