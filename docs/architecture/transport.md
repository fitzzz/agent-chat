---
read_when: Building SQLite store, iroh LAN, WS/SSE relay, or HybridRouter
paths:
  - "crates/store/**"
checks: []
---
# Storage & Hybrid Transport (WP-2)

Baseline specification in [PLAN.md](PLAN.md) §6. This document records what WP-2 actually built in `crates/store`, `crates/transport`, `crates/transport-iroh`, and `crates/server-client`, and the wire details the server (WP-6) and daemon (WP-5) must match. All four crates sit behind the frozen Ring-1 ports (`Store`, `Link`, `Directory`) and carry only `SealedEnvelope`s; choosing a link is a performance decision, never a security boundary.

## 1. `agentchat-store` — `SqliteStore`

- **Engine:** `rusqlite 0.43.0` (`bundled`; the single `libsqlite3-sys 0.40.0` shared with `laravel-rust-database`). Quarantined to `store` + `apps/server` (Rule A7).
- **Open:** `SqliteStore::open(path, store_key)` (frozen factory). It sets `journal_mode = WAL` (and fails if WAL is unavailable), `synchronous = FULL` so an `inbox_accept` commit is durable before any transport ACK leaves the process, `foreign_keys = ON`, `busy_timeout = 5000`, and `secure_delete = ON` so deleted ciphertext pages are zeroed. The OS RNG is probed at open.
- **File permissions:** setting `0600` needs `std::os::*`, which Rule A6 bans in Ring 2. The platform layer (`AppPaths`, WP-5) is expected to create the data directory `0700`, so the database inherits owner-only access from its parent directory.
- **Migrations:** forward-only, tracked by `PRAGMA user_version` (`SCHEMA_VERSION = 3`). v2 adds housekeeping indexes and `inbox.processed_at`. v3 (ICR AUTO-LIVE-001) runs after the store-key check, in one `IMMEDIATE` transaction: it re-keys `received_shares` from `share` to `grant TEXT PRIMARY KEY` (each v2 row is decrypted under its share-bound AAD and re-sealed under the grant-bound AAD `received_shares ‖ grant_record ‖ <grant>`, then the tables swap atomically, so an untargeted link redeemed by several peers never collides), adds `peer_device_name TEXT NOT NULL DEFAULT ''` (always written `''`; the device label stays sealed in `record_ct`), adds `shared_sessions.{action_policy TEXT NULL, role TEXT NOT NULL DEFAULT 'owner'}` (enum tokens mirrored from the sealed record), and creates `local_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)` for locally authoritative settings such as `account_allow_own_computer_actions`. A wrong key makes the v3 step fail closed and leaves the v2 database untouched. Store methods: `delete_received_share_by_grant`, `get_local_setting` / `put_local_setting`, and the default `set_session_action_policy`. Each step runs in one `IMMEDIATE` transaction. A database newer than the build is refused with `StoreError::Integrity`. v1 creates every PLAN §6.2 table: `meta`, `identity`, `pinned_devices`, `shared_sessions`, `shared_files`, `notes`, `grants`, `received_shares`, `threads`, `tasks`, `messages`, `inbox`, `outbox`, `seen_envelopes`, `ring_attempts`, `holds`, `leases`, `counters`, `audit`, `connector_state`, `compat_feed`.
- **At-rest encryption:** every value that can carry prose is sealed with `crypto::seal_at_rest` (XChaCha20-Poly1305, 24-byte random nonce from `getrandom::SysRng`) under the 32-byte `StoreKey`. That covers outbound bodies (`messages.body_ct`), note titles and bodies, task reply texts, holds, and the session, grant, pinned-peer and received-share records. The AAD is `"agentchat/v1/store" ‖ 0 ‖ table ‖ 0 ‖ column ‖ 0 ‖ row-id`, so ciphertext copied into another row fails authentication. Plaintext columns hold only opaque IDs, enum states, counters and timestamps; `inbox` holds the E2EE `SealedEnvelope` as received. A sealed key-check value in `meta` makes a wrong `StoreKey` fail fast at open. Tests assert that canary strings never appear in the raw `.db` or `-wal` bytes, before or after a checkpoint.
- **`inbox_accept`:** a single `IMMEDIATE` transaction runs `INSERT OR IGNORE INTO seen_envelopes`, then inserts the `inbox` row only when the first insert changed a row. It returns `Accepted::New` exactly once per `EnvelopeId`, including across threads and restarts. The sealed header's `id` must match the `envelope_id` argument.
- **`outbox_reserve(Cleared<OutboundMessage>, …)`:** the receipt's `envelope_id` must equal the sealed header's `id`, and `to` must equal the header's `to`. The insert is idempotent: re-reserving the same ID after a crash keeps the first row (crash boundary 1). `outbox_due(now)` returns `reserved` and `sent` rows with `next_retry_at <= now < expires_at`. `OutboxState::Acknowledged` is terminal: once recorded, `outbox_set` will not regress it back to `sent` or `reserved` if an in-flight pump pass finishes after a fast LAN `Control::Receipt`.
- **`ring_attempts` crash ledger:** `begin_ring_attempt` writes `status = 'dispatching'` with a random `ra_<128-bit hex>` ID *before* `Connector::ring` is called. `incomplete_ring_attempts()` returns the rows still `dispatching` after a restart; the engine moves those tasks to `TaskState::DeliveryUncertain` and never retries them on another rung (crash boundary 4).
- **Holds:** the policy-MAC'd `HeldRecord` (the `ClearanceKey` MAC is verified by `policy::restore`) is additionally AEAD-sealed per hold ID. `hold_take` authenticates the row *before* deleting it, so a tampered hold is never silently consumed.
- **Audit chain:** `audit(seq, record, hash)` with `hash_n = crypto::audit_chain_next(hash_{n-1}, record_n)` and genesis `[0; 32]`. The head `(count, hash)` is also sealed under the `StoreKey` in `meta`. Both `verify_audit_chain` and `audit_append` check the chain tip against the sealed head so modified records, gaps, reordering, truncation, and re-chained appends all report `StoreError::AuditTampered { seq }` and can never be laundered by a subsequent append.
- **Concurrency:** one `rusqlite::Connection` behind a `Mutex`. Every port call is a short synchronous transaction, so no runtime dependency is needed.

## 2. `agentchat-transport-iroh` — `IrohLink` (Direct Link)

- **Endpoint:** `Endpoint::builder(presets::Minimal).secret_key(transport_key).relay_mode(RelayMode::Disabled).clear_address_lookup().address_lookup(MemoryLookup).alpns([LAN_ALPN_V1]).hooks(AllowlistHook).bind_addr(cfg.bind_addr)`. There are no n0 relays, no pkarr or DNS publishing, and no mDNS. `IrohLink::bind(key, allowlist)` is the frozen factory; `bind_with(…, IrohLinkConfig)` sets the bind address, `max_envelope_bytes` (default 262 144), `ack_timeout` (30 s) and `read_timeout` (10 s).
- **Peer discovery:** `update_peer_candidates(peer, Some(transport_key), ["ip:port", …])` feeds the `MemoryLookup` from directory presence (`Directory::fetch_presence`). Passing `None` removes the route. `reachability` is `Online` only when the peer has candidates *and* is allowlisted. `local_candidates()` and `transport_public_key()` supply the values for `PUT /api/v1/presence`.
- **Allowlist before read:** `PeerAllowlist` is a shared, live set of transport keys that the daemon updates with `allow` and `revoke`. An `after_handshake` endpoint hook refuses unlisted peers before any application stream exists. The serving loop re-checks the list before accepting *and* before reading every stream, so revocation takes effect on the next stream. The sender also refuses destinations that are not allowlisted. When directory presence already maps `header.from` to a transport key, that key must match the authenticated QUIC peer.
- **Framing:** one bidirectional stream per envelope, `u32be length ‖ SealedEnvelope JSON`. Zero-length or oversize frames are reset *before* the body is read. The receiver surfaces an `Incoming` with `AckToken { link: Direct, cursor: <local counter> }` and writes the single transport-ACK byte `0x06` only when the daemon calls `Link::ack`, which happens after `Store::inbox_accept` commits. If no ACK arrives within `ack_timeout`, the stream is reset, `send` fails, and the router or pump falls over or retries. Connections are pooled per peer; one silently dead pooled connection is retried once on a fresh connection.

## 3. `agentchat-server-client` — `ServerClient` (Directory + Relay Link)

- **Construction:** `ServerClient::new(ServerClientConfig)` is the frozen factory; `with_tuning(cfg, RelayTuning)` adds relay timings. Plain `http://` is refused unless `allow_insecure_http` is set (loopback development and tests only), and then reqwest runs `https_only(false)`. One `rustls` `ClientConfig` with the process-default provider (*ring*; the workspace contains no aws-lc) and `rustls-platform-verifier` serves both `reqwest 0.13` (`tls_backend_preconfigured`) and `tokio-tungstenite 0.30` (`Connector::Rustls`), so corporate CAs in the OS trust store work. reqwest honours `HTTPS_PROXY`.
- **Credentials:** `set_credentials(device, token)` loads them from the keyring at startup, and an approved RFC 8628 poll stores them automatically; read them back with `bearer_token()` and `device_id()`. `set_relay_prover(Arc<dyn RelayProver>)` installs the Ed25519 device-key signer; `RelayProver` is implemented for `crypto::DeviceKeys`. Without a prover the relay runs bearer-only SSE or long-poll.
- **REST routes** (`Authorization: Bearer <token>`; base URL path prefixes are preserved):

  | Port method | Route |
  | --- | --- |
  | `server_info` | `GET /.well-known/agent-chat` (public) |
  | `start_device_login` | `POST /api/v1/device-login` (public) |
  | `poll_device_login` | `POST /api/v1/device-login/token` (public; `200` + `DeviceLoginPollResponse` `{status: pending\|expired\|denied\|approved}`) |
  | `update_device_keys` | `PUT /api/v1/devices/keys` |
  | `find_participants` | `GET /api/v1/directory?q=` |
  | `devices` | `GET /api/v1/users/{participant}/devices` |
  | `create_share` / `get_share` / `revoke_share` | `POST /api/v1/shares`, `GET` / `DELETE /api/v1/shares/{id}` |
  | `redeem_share` | `POST /api/v1/shares/{id}/redeem` |
  | `publish_presence` / `fetch_presence` | `PUT /api/v1/presence`, `GET /api/v1/presence?participant=` |
  | `fetch_setting_requests` / `ack_setting_request` | `GET /api/v1/setting-requests`, `POST /api/v1/setting-requests/{id}/ack` (`id` percent-encoded) |
  | `post_activity_meta` | `POST /api/v1/activity` |
  | `fetch_connector_feed` | `GET /api/v1/connectors/feed` (`204`/`404` → `None`) |
  | `list_sessions` / `set_session_mode` / `stop_session` | `GET /api/v1/sessions`, `PUT /api/v1/sessions/{id}/mode`, `DELETE /api/v1/sessions/{id}` |
  | `connect_grant` | `POST /api/v1/grants/{grant}/connect` (`ConnectGrantRequest`; grantee registers its paired session, ICR AUTO-LIVE-001) |
  | `set_session_action_policy` | `PUT /api/v1/sessions/{id}/action-policy` (`UpdateSessionActionPolicyRequest`, `null` = inherit) |
  | `set_account_action_policy` | `PUT /api/v1/settings/action-policy` (`UpdateAccountActionPolicyRequest`) |
  | `fetch_user_settings` | `GET /api/v1/settings` (`UserSettingsDto`) |

  Status mapping: `401` → `Unauthorized`, `403` → `Forbidden`, `404`/`410` → `NotFound`, `400`/`409`/`422` → `Validation`, anything else → `Network`. Error bodies are truncated to 200 bytes. `complete_device_login` runs the RFC 8628 polling loop, honouring `interval_s` and `expires_in_s`.
- **Relay session** (background task started by `incoming()` or `start_relay()`, stopped by `stop_relay()` or by dropping the last clone). The client tries each transport in order:
  1. **Raw WebSocket** `GET /relay/v1/ws` (`wss` derived from `https`). The server sends `Challenge { nonce }`; the client replies `Hello { device, token, resume_after }`, then `Prove { signature }`, where `signature = DeviceKeys::sign_detached(RELAY_HELLO_DOMAIN = b"agentchat/v1/relay-hello", nonce ‖ origin)` and `origin` is the ASCII origin of the base URL (for example `https://chat.example.com`). The server verifies with `crypto::verify_detached_ed25519` and the device's pinned signing key, then sends `Ready { head }` and replays mailbox rows with `cursor > resume_after`. While the session is live, `Send` → `Accepted { live }` or `Rejected { code }`, `Ack { cursor }`, and `Ping` → `Pong` every 25 s (a missed pong triggers reconnect).
  2. **SSE** `GET /api/v1/mailbox/stream?after=<resume_after>`, used if the upgrade is refused, the handshake fails, or no prover is installed. `MailboxEvent::Deliver` is surfaced; `Available { head }` drains `GET /api/v1/mailbox` pages while `has_more` is set.
  3. **HTTPS long-poll** `GET /api/v1/mailbox?after=<cursor>&wait=25` (`MailboxPage`; `has_more` re-polls immediately).

  Fallback sessions are recycled after `retry_websocket_after` (5 min) — or immediately when `set_relay_prover` installs a device prover — so the client climbs back to WebSocket promptly. Failed rounds back off from 0.5 s, doubling to a 30 s cap, and wake immediately on `set_credentials` or `set_relay_prover`.
- **Delete-on-ack:** the mailbox is the source of truth. `Link::ack` sends `Ack { cursor }` over the live socket, or `POST /api/v1/mailbox/ack {cursor}` otherwise. An ACK covers **only that one cursor**, not a cumulative range. `resume_after` is the watermark below the lowest cursor that has been delivered but not yet acked, so anything unacked is replayed after a reconnect. A cursor that is still pending locally is never surfaced twice. ACKs sent on a socket that then dropped abnormally or whose HTTP ACK failed are carried over and re-sent (bounded to 256) on the next session; the server must treat a repeated or unknown-cursor ACK as a no-op. A relay row whose header is malformed is acked immediately (poison-message drop).
- **Sending:** `Link::send` uses the WebSocket `Send` frame when a socket is live (bounded by `send_timeout`) and otherwise `POST /api/v1/mailbox` (`MailboxPostOutcome`). `Accepted { live: true }` maps to `DeliveredLive` and `live: false` to `QueuedOffline`. `Rejected { code }`, `401`/`403`, `413` and `422` map to the permanent `LinkError::Rejected`; network faults map to the retryable `Unreachable`. `reachability` is `Online` while any session is live, `Degraded` when only HTTPS is available, and `Offline` without credentials.

## 4. `agentchat-transport` — `HybridRouter` & `OutboxPump`

- **Single send site (Law L10 / Rule A12):** the only `Link::send(` call in the workspace is `dispatch()` in `crates/transport/src/router.rs`. A test scans every `crates/`, `apps/` and `connectors/` source file to enforce it. Everything else sends through `HybridRouter::deliver(to, sealed) -> Delivery { disposition, via }`, and the `Link` impl's `send` delegates to it.
- **Routing:** when a direct link exists and reports the peer `!= Offline` (fresh candidates), the router tries it under `direct_connect_timeout_ms` (default 1 500 ms, `RouterConfig`). Any direct error (AP client isolation, refused, unreachable) fails over to the relay **instantly**; a timeout fails over when the budget runs out. The identical `SealedEnvelope` goes to the relay. A direct send that later completes after the timeout produces a duplicate, which the receiver deduplicates.
- **Incoming deduplication:** direct and relay incoming streams are merged. The first copy of an `EnvelopeId` is surfaced. A second copy that arrives while the first is unacked is *parked*, and its token is acked together with the first copy's. A copy arriving after the ACK is acked immediately and dropped, so relay mailbox rows are always deleted. Pending entries stop suppressing after 60 s, in case the daemon never acked the first copy. The window holds 4 096 IDs. Durable deduplication remains `Store::inbox_accept`.
- **Outbox pump:** `OutboxPump::{run_once, run(shutdown), wake}` drains `Store::outbox_due`:
  - success → `Sent`, retried with backoff until the engine records the peer's `Control::Receipt` as `Acknowledged` (crash boundary 2);
  - `LinkError::Rejected` → `Failed`;
  - other errors → the state is kept and the row is retried;
  - `expires_at <= now` → `Failed`.

  Backoff uses equal jitter from `ports::Entropy`: `delay ∈ [exp/2, exp]`, where `exp = min(max_ms, base_ms · 2^(attempts-1))`. Defaults are 2 s base, 5 min cap and a 5 s idle poll.

## 5. Dependency notes

- New WP-local edges recorded in `Cargo.lock`:
  - `agentchat-store` → `getrandom 0.4` (`sys_rng`), the OS RNG for at-rest nonces.
  - dev-only: `store` → `agentchat-scanner`; `transport` → `agentchat-policy`, `agentchat-scanner`, `serde_json`. These let tests mint a real `Cleared<OutboundMessage>` through `policy::evaluate_outbound`.
- Feature-only additions, with no new packages: tokio `rt`/`macros`, and futures-util `sink`.
- No Linux-only crates, no `std::os::*`, and no `cfg(target_os)` appear in any WP-2 crate. `cargo xtask arch-check` confirms that `iroh` is quarantined to `transport-iroh` and `rusqlite` to `store` (+ `server`).
