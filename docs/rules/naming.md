---
read_when: Introducing domain terms, naming crates/APIs, or checking brand.toml tokens
paths:
  - "brand.toml"
checks: []
---
# Ubiquitous Language & Naming Glossary

**Centralized Working Brand Name:** `agent-chat` (single source of truth in root `brand.toml`, compiled into `agentchat_brand::Brand::CURRENT` and exported to `apps/server/resources/js/brand.ts` via `cargo xtask brand`). Protocol cryptographic domain strings (`b"agentchat/v1"`, ALPN `b"agentchat/lan/1"`) are frozen in `crates/protocol` so rebranding never breaks wire signatures.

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
| **Share Link** | Value Object | A zero-knowledge invite URL (`https://<server>/s/<share_id>#v=1&k=<32B>`) whose `#fragment` secret `k` never leaves client devices. | invite-token, pairing-url |
| **Grant** | Aggregate | An explicit, revocable local authorization (`GrantId` `gr_`) binding a grantee Participant's pinned Devices to a Shared Session and allowed `Intent`s. | pairing, tunnel, whitelist |
| **Thread** | Entity | A correlated cross-agent conversation (`ThreadId` `th_`, A2A `contextId`). | room, chat-channel |
| **Ticket** | Entity | A tracked asynchronous request/reply lifecycle (`TaskId` `tk_`, A2A `Task.id`) returned by MCP `ask`. | job-id, request-handle |
| **Envelope** | Value Object | A signed, HPKE-encrypted wire message (`SealedEnvelope` / `EnvelopeHeader` / `EnvelopeBody`) identical across LAN and Relay. | packet, payload, prompt-blob |
| **Intent** | Enum | The explicit purpose of a peer `Request`: `ask`, `inform`, `request_action`, or `handoff`. | action-type, verb |
| **Policy Guard** | Domain Service | The pure deterministic 13-stage inbound/outbound enforcement gate (`crates/policy`) executing outside every LLM context window. | firewall, filter-hook, moderator |
| **Outbound Scanner** | Domain Service | The pure deterministic DLP and git-tracked path scanner (`crates/scanner`) inspecting every outbound payload and file excerpt. | secret-filter, regex-checker |
| **Doorbell** | Value Object | A zero-free-text daemon-authored wake notice (`Cleared<Doorbell>`) — the ONLY payload permitted on `Connector::ring` (Law L6). | prompt-injection, wake-text |
| **Answering Mode** | Enum | Per-session automatic reply privilege (`AskMeFirst` < `SharedContextOnly` Mode 1 < `ReadOnlySideHelper` Mode 2). | reply-policy, auto-mode |
| **Side-Helper** | Worker | Mode 2 read-only answering worker (`ApiWorker` with 3 `RepoReader` tools or sandboxed `CliWorker`/`AcpWorker`) that never interrupts the live session. | shadow-agent, sub-bot |
| **Hold** | Entity | A MAC-protected pending approval record (`HoldId` `hd_`, `HeldRecord`) awaiting an explicit human `OwnerDecision`. | quarantine, pause-item |
| **Human Surface** | Client Class | An authenticated local human UI (`TrayMenu`, `NotificationAction`, `Popup`, `InteractiveCli`, `ExternalView`) permitted to decide Holds and widen modes (Law L9). | frontend, GUI-client |
| **View Snapshot** | DTO | A versioned, plain-language JSON screen state (`ViewSnapshot`) produced by `agentchat-presenter` with zero raw UUIDs. | UI-state, render-blob |
| **View Intent** | DTO | A typed UI action (`ViewIntent`) or HMAC-bound `ActionToken` sent from a view back to `agentchatd`. | UI-command, click-event |
| **Direct Link** | Adapter | Office-LAN peer-to-peer `ports::Link` (`crates/transport-iroh`, `RelayMode::Disabled`). | LAN-pipe, mesh-socket |
| **Relay Link** | Adapter | Authenticated server WebSocket (`/relay/v1/ws`) + SSE/long-poll fallback `ports::Link` (`crates/server-client`). | cloud-bus, proxy-pipe |
| **Mailbox** | Store / Table | Ciphertext-only offline queue on `apps/server` (source of truth, deleted on durable recipient ACK, 72 h TTL). | spool, dead-letter |
