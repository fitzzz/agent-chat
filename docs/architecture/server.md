---
read_when: Laravel Rust web control plane, directory, or relay
paths:
  - "apps/server/**"
checks: []
---
# Laravel Rust Control Plane & Ciphertext Relay (WP-6)

Baseline specification in [PLAN.md](PLAN.md) §10. This document describes what `apps/server` (`agentchat-server`, `[lib] name = "app"`) and `packaging/server` implement. Zero `CLAUDE.md` or nested `AGENTS.md`; the upgrade skill lives in `.ai/skills/upgrading-laravel-rust/`.

- **Framework:** `laravel-rust = "0.3.0"` (Axum 0.8 + Tokio). Portable Rust migrations run unchanged on SQLite (tests, self-host) and PostgreSQL (Laravel Cloud), sharing the single `libsqlite3-sys 0.40.0`.
- **Law L7 (Server Blindness):** workspace deps are exactly `{brand, protocol, crypto, server-contract}`. The server stores and routes ciphertext, public keys, hashes, and coarse metadata only. It never holds a key that opens an envelope and never sees the `#fragment` secret `k`.
- **No new crates:** everything is built from the dependencies already locked for this package (`laravel-rust`, `axum`, `tokio`, `sha2`, `hex`, `serde`, `serde_json`, `tracing`). Tokio's `net`/`io-util` features are enabled (no lockfile change).

## Module Map (`apps/server/src`)

| Module | Role |
| --- | --- |
| `domain/` | Pure rules with unit tests: `limits`, `secrets` (CSPRNG tokens via `laravel::str::random`, SHA-256 at rest, constant-time `SHA-256(t_redeem)` check, RFC 8628 user codes), `callback` (strict loopback-only HTTP callback + `state` validation preventing open redirects), `relation` (relay truth table), `settings` (tighten-only classification of both dials, new-account defaults `LiveReadOnly` + actions OFF, storage forms), `envelope` (size/TTL/skew), plus handle/email validators. |
| `store/` | Raw portable SQL (`db::query!`) per table. Row structs never select `token_hash`. Page loaders batch their lookups (zero N+1): `activity::recent` joins the peer and session public ids in its one query, `shares::session_peers` loads both active tunnel ends in two, and `shares::inactive_session_peers` loads historical peers for stopped sessions in two. |
| `http/guards.rs` | `DeviceTokens: RequestGuard` → `DeviceUser` (device + participant). |
| `http/extract.rs` | `ApiJson<T>` (strict DTO parse → `422`, `413` over 1 MiB) and `QueryParams`. |
| `http/handlers/api` | `/api/v1` device API (`policy` holds the Law L8 action-policy flows shared with the dashboard). |
| `http/handlers/web` | Inertia dashboard, `/s/{share}` landing, `/install/manifest`, `/install/unix`, `/install.sh`, `/install.ps1`. |
| `relay/` | `hub` (fan-out), `submit` (single intake pipeline), `session` (WebSocket protocol state machine), `ws` (Axum socket pump), `fallback` (POST/long-poll/SSE/ACK). |
| `identity.rs` | Server Ed25519 identity for `ServerInfo` (see ICR WP6-001). |
| `console/` | `mailbox:prune` (hourly schedule), `user:create`. |

## Ciphertext-Only Schema

All timestamps are `BIGINT` epoch milliseconds (portable, time-travel testable). Schema reflection (`tests/server_blindness.rs`) fails the build if any application column name suggests plaintext or secrets outside this allowlist: `devices.token_hash`, `device_logins.device_code_hash`, `device_logins.user_code_hash`, `shares.redeem_verifier_hex`, `shares.sealed_descriptor_b64`, `mailbox.sealed_json`, `users.password` (bcrypt).

| Table | Notes |
| --- | --- |
| `users` | `public_id` (`pt_`), `handle`, `name`, `email`, bcrypt `password`. No remember-token column: "remember me" cookies are disabled. |
| `user_settings` | Coarse per-user portal preferences (`default_answering_mode`, notification/tray booleans, `allow_own_computer_actions` default `false`, `updated_at`). No row means the defaults: `live_read_only` and actions OFF. |
| `devices` | Public key bundle (`sign_key`, `kem_key_id`, `agree_key`, `kem_suite`, `kem_cert_sig`, `kem_not_after`), `token_hash`, LAN presence hints, `last_seen_at`, `revoked_at`. |
| `device_logins` | RFC 8628: SHA-256 of `device_code` and `user_code`, public key bundle, status `pending → approved|denied → consumed`. |
| `shared_sessions` | Device-owned (`ss_` minted by the device), `answering_mode`, `action_policy` (`NULL` inherits the account default), `role` (`owner` shared through a link, `grantee` paired through a grant), `stopped_at`. |
| `shares` | Sealed descriptor + `SHA-256(t_redeem)` hex, `max_redemptions` (`0` ⇒ single-use, cap 100), lifetime ≤ 30 days. |
| `grants` | `gr_`, session, share, grantee, `muted`, `revoked_at`, 1-year expiry (revocation is the normal end), and the paired tunnel end `grantee_shared_session_id` / `grantee_device_id` (public `ss_` / `dv_` ids, indexed `idx_grants_grantee_session`). |
| `mailbox` | `id` = cursor, unique `envelope_id`, `sealed_json`, `expires_at` (≤ 72 h), `delivered_at`. |
| `setting_requests` | Widening web changes waiting for a local confirmation (Law L8): `widen_answering_mode`, `allow_intent`, `set_session_action_policy` (per session), `enable_own_computer_actions` (account-wide, `shared_session_id` `NULL`, one row per active device). |
| `activity` | Enum `kind` (including `request_sent` / `request_received`), counters, and an `outcome` restricted to `^[a-z0-9_]{1,32}$` so no free text can ride along. |
| `friends` | Opt-in public-network friendships (`user_low_id`, `user_high_id` unique pair, `requester_id`, `addressee_id`, `status`: `pending` \| `accepted`, timestamps). |

Migration `2026_12_10_000013_add_tunnels_and_action_policies` adds the tunnel and action-policy columns with `ALTER TABLE` only (SQLite adds them in place; constant defaults). Migration `2026_12_10_000014_create_friends_table` creates `friends` with portable SQLite/PostgreSQL DDL (`uniq_friends_pair` on `(user_low_id, user_high_id)`). `server_blindness` covers every table and column name.

Framework tables: `cache`/`cache_locks` (rate limits, scheduler locks) and `sessions` (dashboard logins).

## Routes

- **Bare (no session, no CSRF, no cookies):** `GET /up`, `GET /.well-known/agent-chat` (`ServerInfo`), `GET /relay/v1/ws`, `GET /s/{share}`, `GET /s-assets/{landing.js,landing.css,InterVariable.woff2}`, `GET /install/manifest` (`InstallDiscoveryManifest` `{contract_version: 1, server_url, releases_url}`, permanently supported per [self-update.md](../rules/self-update.md) `U11`), `GET /install/unix` (path-traversal-checked tar extraction, seeds `install.json` + `server_url`, rewrites `agentchat-update` to `agentchat update "$@" || curl -fsSL "$SERVER/install/unix" | sh`), `GET /install.sh`, `GET /install.ps1` (upgrades existing Windows installs in place with `SHA256SUMS` verification before `Expand-Archive`).
- **API (`/api/v1`, stateless).** Public: `POST /device-login` (20/min/IP), `POST /device-login/token` (144 polls/min/IP; RFC 8628 `slow_down` as `429`), `GET /s/{share}/descriptor` (30/min/IP, `no-store`, `no-referrer`). Device (`Authenticate::via::<DeviceTokens>()`): `GET /me`, `PUT /devices/keys` (KEM rotation; identity key immutable), `GET /directory?q=` and `GET /people?q=` (≤ 50, strictly scoped to self + active shared-session peers + accepted friends; never global strangers, no emails, no revoked devices, `LIKE` wildcards escaped), `GET /friends`, `POST /friends` (exact handle, rate-limited 20/min/user + 30/min/IP), `POST /friends/{handle}/accept`, `POST /friends/{handle}/decline`, `DELETE /friends/{handle}`, `GET /users/{id}/devices` (self, active session peer, or accepted friend only; `404` for strangers), `PUT|GET /presence` (only devices related through an active grant on a non-stopped session of a non-revoked device; honors `?participant=`), `POST /shares`, `GET /shares/{id}` (owner or grantee, else `404`), `POST /shares/{id}/redeem`, `DELETE /shares/{id}`, `POST /grants/{grant}/connect` (`ConnectGrantRequest`, `204`), `GET /sessions` (owned and paired grantee sessions with `action_policy`, `effective_action_policy`, `role`, `pending_action_policy_request`), `PUT /sessions/{id}/mode`, `PUT /sessions/{id}/action-policy` (`UpdateSessionActionPolicyRequest`), `DELETE /sessions/{id}`, `GET /settings` (`UserSettingsDto`), `PUT /settings/action-policy` (`UpdateAccountActionPolicyRequest`), `GET /setting-requests`, `POST /setting-requests/{id}/ack`, `POST /activity`, `GET /connectors/feed`, `POST /mailbox`, `GET /mailbox?after=&wait=`, `POST /mailbox/ack`, `GET /mailbox/stream?after=&max_s=`.
- **Web (session + CSRF + Inertia):** `/login`, `/register` (self-service email + password `>= 12` chars + handle + display name, 10/min/IP, honors `Redirect::intended`), `/logout`, `/`, `/people` & `/friends` (Friends + active session peers only, plus `POST /friends/request`, `POST /friends/{handle}/{accept,decline,remove}`), `/sessions` (+ `POST /sessions/{id}/mode`, `POST /sessions/{id}/action-policy`, `POST /sessions/{id}/stop`), `/activity`, `/devices` (+ `POST /devices/{id}/revoke`), `/link` (`GET ?code=&callback=&state=`, `POST` approve/deny; throttled 10/min/user + 20/min/IP; strict loopback-only `http://127.0.0.1:<port>/callback` or `http://[::1]:<port>/callback` redirect via `inertia::location`), `/install`, `/settings` (`GET` + `POST`, + `POST /settings/password`, + `POST /settings/action-policy`).

Bearer tokens are refused (`403`) over plain `http://` unless `AGENTCHAT_ALLOW_INSECURE_HTTP=1`, which also shows a dashboard warning banner.

## Device Sign-In (Browser Loopback Callback + RFC 8628 Fallback)

`POST /device-login` validates the name/os labels and the public key bundle (32-byte keys, X25519 suite, `crypto::verify_kem_cert`), stores only hashes, and returns `device_code`, `user_code` (`BCDF-GHJK`, 20-letter RFC alphabet), `verification_uri = <APP_URL>/link`, `expires_in_s = 600`, `interval_s = 5`. Interactive CLIs default to `Brand::CURRENT.default_server_url` (`https://agent-chat-production-aqqdz8.laravel.cloud`), bind an ephemeral `127.0.0.1:0` listener with a 32-byte hex `state` nonce, and open `/link?code=...&callback=http://127.0.0.1:<port>/callback&state=<nonce>` in the user's default browser. Unauthenticated users sign in or register at `/register` and return via `Redirect::intended` straight to `/link`. `domain::callback::validate_loopback_callback` permits ONLY `http://127.0.0.1:<port>/callback` or `http://[::1]:<port>/callback` with an explicit non-zero port and valid `state`, rejecting foreign hosts/schemes/userinfo with `422`. Upon approval/denial, the server redirects via `laravel::inertia::location` with only `state` and `status=approved|denied` (never bearer tokens in query strings). The daemon's authenticated RFC 8628 poll atomically claims the login (`approved → consumed`), creates the device, and receives the bearer token (`acdt_` + 48 alphanumerics) exactly once; later polls answer `expired`. Headless/SSH clients (`--no-browser`) continue using the manual code flow.

## Relay Intake Pipeline (`relay/submit.rs`)

The WebSocket `Send` frame and `POST /api/v1/mailbox` share one pipeline. Every policy outcome is a `MailboxPostOutcome`; denials use coarse `ReasonCode`s so callers cannot probe for grants or devices:

1. Wire size ≤ `max_envelope_bytes` (262,144) → `too_large`.
2. Per-device rate limit: 600 sends / 10 min (20× the per-grant policy cap) → `rate_limited`.
3. `crypto::verify_envelope` with the **authenticated** device's Ed25519 key → `not_authorized`.
4. `hdr.from` must be the authenticated device and participant → `not_authorized`.
5. `v == 1`, `0 < ttl_s ≤ 259,200`, `sent_at ≤ now + 300 s`, not already expired → `unsupported_version` / `policy_denied` / `expired`.
6. Recipient device + participant must match `hdr.to`; the grant named in `hdr.grant` must pass the relation check below.
7. Idempotent insert by `envelope_id` (same sender retry ⇒ `accepted`, `live: false`; another sender ⇒ `policy_denied`).
8. Hub wake for the recipient; `live` reports a connected recipient on this instance.

### Relation truth table (`domain/relation.rs`)

| Sender → recipient (grant active) | Result |
| --- | --- |
| grantee (any other device, including a same-user second device under a self-grant) → owner's sharing device | allowed (`muted` ⇒ `policy_denied`, stopped session ⇒ `unavailable`) |
| owner's sharing device → grantee (any other device) | allowed, even when muted or stopped (replies and `GrantRevoked` notices still flow) |
| owner's other device under another user's grant, strangers, same-device self-loops, grantee ↔ grantee | `not_authorized` |
| revoked device or grant | `not_authorized` |
| expired grant | `expired` (both directions) |

The authoritative 13-stage Policy Guard still runs on the recipient (L7): this check only stops spam and unrelated delivery.

## Raw WebSocket Relay (`GET /relay/v1/ws`)

`relay/session.rs` is a transport-independent state machine driven over channels; `relay/ws.rs` spawns it with `laravel::task::spawn` (keeping the application context) and pumps text frames.

1. Server → `Challenge { nonce }` (32 CSPRNG bytes).
2. Client → `Hello { device, token, resume_after }`, then `Prove { signature }` where `signature = Ed25519.sign(u32be(len(D)) || D || nonce || origin)` with `D = b"agentchat/v1/relay-hello"` (i.e. `DeviceKeys::sign_detached(D, nonce || origin)`, matching `PLAN.md` and `crates/server-client`; verified with `crypto::verify_detached_ed25519`). Both factors are required: the bearer token must belong to that exact device **and** the signature must verify under its identity key for the request's ASCII origin. Handshake timeout 15 s. Failures close with `1008`; protocol violations with `1002`.
3. Server → `Ready { head }`, then replays `Deliver { cursor, envelope }` for every pending row after `resume_after` (plus undelivered rows below it), subscribing to the hub *before* the replay.
4. `Send` → `Accepted`/`Rejected`; `Ack { cursor }` hard-deletes the single delivered row at `cursor`; `Presence` updates LAN hints; `Ping` → `Pong`.
5. Hub signals push `Deliver` (new mail) and `Changed { what }` (`grants`, `sessions`, `setting_requests`, `settings`); device revocation closes the socket with `1008`.

Frames are capped at `max_envelope_bytes + 16 KiB`; binary frames close with `1002`.

### Mailbox semantics

- The `mailbox` table is the source of truth; the hub only wakes waiters.
- `delivered_at` is set when a row is served (page, WebSocket, SSE). `ACK` deletes only the single row where `id = cursor` and `delivered_at IS NOT NULL`, and pages always include undelivered rows below the cursor. This closes the PostgreSQL sequence race where a lower `id` commits after a higher one has already been acknowledged.
- Rows past `expires_at` are never served and are hard-deleted by `mailbox:prune` (scheduled hourly, plus stale device logins after 24 h).

### Fallbacks

- `GET /api/v1/mailbox?after=&wait=` long-polls up to 25 s (`inbox_wait_max_s`), subscribing before the first read.
- `GET /api/v1/mailbox/stream?after=&max_s=` (native `laravel::http::sse::EventStream`): backlog as `deliver` events, an `available { head }` event, then live `deliver`/`changed` events until `max_s` (≤ 300 s); clients reconnect with their cursor.

### Hub

`Hub` is a container singleton wrapping a `tokio::sync::broadcast` channel (cheap clones share it) plus a per-device live-connection count. `AGENTCHAT_HUB=local` (default) fans out in process; `AGENTCHAT_HUB=redis` (requires `--features redis`) publishes `HubEvent` JSON on the Valkey channel `agentchat:hub`, and every instance runs a background fan-in that republishes locally. Lost notifications only cost latency.

## Shares and the `#fragment` Landing Page

- `POST /shares` validates labels, descriptor size (28 B – 8 KiB), a 32-byte verifier, lifetime ≤ 30 days, redemptions ≤ 100, and an optional grantee (including yourself for your other computers); it upserts the device-owned shared session (`403` if the id belongs to another device). The client may mint the share id itself (ICR WP6-002).
- `POST /shares/{id}/redeem` first checks `SHA-256(redeem_token)` against the stored verifier in constant time (`403`), then rejects the same device that created the share (`422`) and non-designated grantees (`403`), returns an existing grant idempotently, and otherwise atomically consumes a redemption (`410` when revoked, expired, or exhausted) and creates the grant.
- `DELETE /shares/{id}` (owner only, else `404`) revokes the link and every grant redeemed through it and pushes `Changed { what: "grants" }`.
- `GET /s/{share}` renders a standalone page with `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Frame-Options: DENY`, `nosniff`, `COOP same-origin`, and `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. It sets no cookies, embeds only `ShareLandingPage` props in a non-executable JSON block, and loads the first-party `resources/js/share/landing.js`, which:
  1. reads `#v=1&k=…`, stores it in `sessionStorage` (survives an install/sign-in detour), and strips it from the address bar;
  2. derives `k_desc` with WebCrypto HKDF-SHA256 (salt = share id, info = `agentchat/v1/share/descriptor`) and opens `nonce(12) || ct+tag` with AES-256-GCM (AAD = `agentchat/v1/share-descriptor/<share id>`);
  3. presents an **App installed | Need the app** switch: **Connect a session** (`agentchat://open?server=<origin>&share=<id>#v=1&k=<k>`, clearing `sessionStorage` on click) plus **Copy message for your agent**, or three direct OS download buttons (Linux / Omarchy, Windows, Mac) plus a copyable read-only company server address.
- `tests/fixtures/share_descriptor_vectors.json` pins two vectors produced by `agentchat_crypto` (vector 1 is byte-for-byte the WP-1 crypto unit-test vector); `tests/landing.rs` regenerates/compares them (`AGENTCHAT_UPDATE_VECTORS=1`) and `resources/js/share/landing.test.mjs` decrypts them with Node's WebCrypto through the served module.

## Bidirectional Tunnels (ICR `AUTO-LIVE-001`)

One `GrantId` carries traffic both ways (the relation table above already allows `owner -> grantee`), so a redeeming device only has to register its own end:

1. Party B redeems Party A's link (`S_A`) and receives `grant_id`.
2. Party B calls `POST /api/v1/grants/{grant}/connect` with its own paired session `S_B` (`grantee_shared_session`, `title`, `runs_in`, `answering_mode`, `wakes_by_itself`). Only a device of the grant's grantee may call it (`404` otherwise, never the owner's sharing device: `422`), the grant must be active on a live session (`410`), labels are validated (`422`), and an `ss_` id owned by another device is refused (`403`). The server upserts `S_B` (`role = 'grantee'` when new; an existing session keeps its role), sets `grants.grantee_shared_session_id` / `grantee_device_id`, retires a previously paired grantee-only session nothing else pairs to, and pushes `Changed { what: "sessions" }` to the owner device and to every device of the grantee. Repeating the call is idempotent.
3. Both ends now exist in `shared_sessions`, so each side's map lists its own session with the peer on the far end: the owner side reads the grantee, its connected device name, and `S_B`'s title and `runs_in`; the grantee side reads the owner, the owner device name, and `S_A`'s title and `runs_in` (`SessionPeerDto.session_title` / `session_runs_in`, both joined inside the two batched `shares::session_peers` queries, so zero N+1). `SessionPeerDto.own_device` marks a peer that is one of your own computers (same-account cross-device tunnels). `shared_sessions` stores no model column, so the map shows no model name.
4. **Symmetric disconnect:** stopping either end (dashboard **Stop sharing session** / **Disconnect session**, `DELETE /api/v1/sessions/{id}`, or revoking a device) revokes the grant and pushes `Changed { what: "grants" }` and `"sessions"` to the other end's devices.

**Viewer-relative counters & `NEEDS YOU` hold clearing.** Each daemon records `request_sent` (outbound ask) and `request_received` (answered inbound request, including `mcp.reply`) with its *own* session id. `activity::session_traffic_counts(user_id)` aggregates per `shared_sessions.id`, counting only events recorded by that session's own device: `sent_count = request_sent`, `received_count = request_received + auto_answered + owner_approved` (older rows keep counting). A grantee session also counts events its device tagged with the paired owner session (pre-tunnel daemons), which never double counts because the owner session only counts its own device. Both maps therefore show `X sent · Y received` (U+00B7) on the connecting wire. `activity::counts_for_sessions` folds activity events chronologically per session so `owner_approved`, `owner_declined`, or a subsequent `request_received` (late `mcp.reply` from older daemons) clears an open `held_for_owner` without earlier normal replies masking later holds.

## Law L8: Tighten Freely, Widen Locally

`POST /sessions/{id}/mode` classifies the change with `AnsweringMode`'s privilege order. A tightening (or **Stop sharing**) applies immediately, supersedes any pending widening, and pushes `Changed { what: "sessions" }`; the device sees it in `GET /api/v1/sessions`. A widening is never applied by the server: it queues a `WidenAnsweringMode` setting request (`{session, from, to}`), pushes `Changed { what: "setting_requests" }`, and only `POST /api/v1/setting-requests/{id}/ack {accepted: true}` from the owning device applies it (`409` once decided). A mode tightening supersedes only pending mode widenings; **Stop sharing** supersedes everything for that session.

### Dial 2: Actions (ICR `AUTO-LIVE-001`)

- **Account-wide "Actions from my other computers"** (`user_settings.allow_own_computer_actions`, OFF for every account). `POST /settings/action-policy {allow_own_computer_actions}`: OFF applies immediately, withdraws any pending request, and pushes `Changed { what: "settings" }` to every device. ON is never applied by the server: it queues one `enable_own_computer_actions` request (`{allow_own_computer_actions: true}`) on every active device (`409` with none) and counts once in the dashboard's pending total. The first device to accept applies it and expires the other copies; a decline withdraws every copy. The general `POST /settings` form cannot change it.
- **Per-session "Actions in this session"** (`shared_sessions.action_policy`: `ask_before_actions` < `allow_own_computers` < `allow_everyone_here`, or `NULL` = account default; `effective_action_policy` = override else `allow_own_computers` when the account flag is on, else `ask_before_actions`). `POST /sessions/{id}/action-policy {action_policy}` (a policy, or `default` to inherit) compares the *effective* policies: a change that does not widen applies at once (superseding pending action-policy requests and pushing `"sessions"`); a widening queues `set_session_action_policy` (`{session, from, to, action_policy, effective_from, effective_to}`) for the session's device, applied only on its ack.
- **Device authority:** `PUT /api/v1/sessions/{id}/action-policy` (owning device only, `404` otherwise, `409` once stopped) and `PUT /api/v1/settings/action-policy` write directly because the local human already confirmed on that device (the daemon refuses these from agents, Law L9). `GET /api/v1/settings` returns `UserSettingsDto`.

## Dashboard (Inertia React/TS)

`resources/js/pages/*.tsx` implement Fitz's finalized Round-2 monochrome UI over `agentchat_server_contract::web` DTOs typed by the generated `resources/js/types/contracts.d.ts` (plus `ids.d.ts`, ICR WP6-003), using two self-hosted fonts: **Inter Variable** for all text and **Geist Mono** (`resources/fonts/GeistMonoVariable.woff2`, SIL OFL 1.1, latin subset, zero third-party origins) only for the Shared sessions map's ALL CAPS metadata. Shared props (`app_name`, `user`, `insecure_http_warning`, `server_url`) come from `HandleInertiaRequests`. Pages cover the map-only Shared sessions view (`/` and `/sessions`, `components/SharedSessionsMap.tsx`): a mirrored four-column graph **Your agent | Your session | Their session | Connected to** drawn on one shared grid whose session rows are column subgrids, so both session cards share one width and every wire lands on the same column lines. The left column groups by **your own computer**: each computer hosting your sessions gets one owner node (your name, then the computer and `ONLINE` / `OFFLINE` from `SessionWebMetaDto.device_online`) centered on its rows, with one hairline bracket to them (a one-row computer connects straight across), the mirror of the right side; each row shows your session card (14 px semibold title, then the harness and host app parsed from `runs_in` as `[icon] Harness in [icon] Host` or `[icon] Harness`), a hairline wire with a centered pill (`X sent · Y received` (U+00B7), `Connected`, or a dashed `Link sent`; a narrow column stacks `sent` over `received` through a container query), and the paired card for **their** session (the peer's `session_title` when present and different from yours, plus their `session_runs_in` with icons, `+N more` when several peers share a session, `Session not paired yet` before the grantee pairs back, and a dashed **Waiting for teammate to join** placeholder for a link nobody joined). On the right, each recipient's rows (within one of your computers) merge through one hairline bracket into **one** recipient node centered on the group; a one-row group connects straight across. Teammates group per person and your own computers per device (`Fitz` with a `device · Online` subline). Row order comes from `dashboard::order_for_map`, which keeps both brackets contiguous with zero crossing wires: your computer hosting the session first (online computers first, then the computer whose busiest / newest row ranks first), then within it the band (sessions reaching a teammate, then tunnels between your own computers, then links nobody joined), then recipient groups ranked by their busiest / newest row, then within a group busiest wire `sent + received` first, newest, title, and id. Harness and host marks come from `components/BrandIcons.tsx` in their **official colors** (Antigravity's multi-color A, Claude terracotta, the Codex violet-to-blue gradient, the four-color Gemini sparkle, the pink Crush heart, Herdr's charcoal ram on its grey tile, Paseo's white mark on its black tile; Cursor, OpenCode, Pi, Goose, Zed and T3 Code are officially black and use `currentColor`), 24-unit SVGs rendered at 14 px, with every gradient / mask / filter id scoped per instance through `useId()` so repeated icons never collide; aliases resolve case- and space-insensitively with a first-word fallback, and unknown names use a generic terminal mark. Metadata renders in **Geist Mono ALL CAPS** at 10 px (harness + host rows in cards and the drawer, wire pills such as `9 SENT · 5 RECEIVED` / `CONNECTED` / `LINK SENT`, node sublines such as `OFFICE-PC · OFFLINE` / `INVITE PENDING`, the drawer's traffic line, and badges such as `+1 MORE` / `NEEDS YOU`). The harness + host row is regular weight in `--muted` grey (its `IN` quieter still) so it never competes with the 14 px semibold title, and each mark is lifted 0.5 px so its ink center sits on the cap-height center of the ALL CAPS text (measured at 4x in cards and the drawer). Every font size inside `.shared-map` is an even pixel value (10, 12, 14). The map keeps working at 1024 px with the sidebar open (slimmer minimum tracks below 1200 px) and stacks on phones (each of your computers heads its own section, each recipient heads its indented group, and each row stacks your card, the labelled connector, and their card). Stopped/closed sessions (`stopped_at IS NOT NULL`) stay off the live map and render in a collapsed-by-default **Inactive sessions** disclosure bar below the map (`DashboardPage.inactive_sessions` / `SessionsPage.inactive_sessions`, ICR `MAP-V4-001`, batched in constant query count via `shares::inactive_session_peers` + shared `activity::session_traffic_counts` and `devices::find_many`); expanding it displays a single-line four-column hairline table (**Session | Your agent | Connected to | Activity**) with Geist Mono ALL CAPS column headers, full-color `BrandIcons`, traffic, and relative closed time in even font sizes (10/12/14 px), and re-sharing/resuming a stopped session clears `stopped_at` so it automatically returns to the live map. Clicking either card opens the drawer with the two dials **Questions go to** (four modes, **Auto-reply** first and recommended) and **Actions in this session** with **Use account default**, pending-confirmation banners, `On <device>` labels for your own computers, the peer's paired session title and `runs_in`, and **Disconnect session** for grantee sessions), uniform-font Activity table with read-only detail drawer (`/activity`), Team directory with `You` badge (your own row is always listed and names each linked computer with its status once you have two or more) and invite drawer (`/people`), multi-device Devices view with top device/server card, check-only Connectors, and Peer connections (`/devices`), Settings with read-only Company server first, then default answering mode, then the **Actions from my other computers** switch (OFF by default, with a pending-confirmation banner) (`/settings`), and the two-step OS download Install walkthrough (`/install`). `npm run typecheck` runs `tsc` (strict, `checkJs`, no `skipLibCheck`) and the WebCrypto conformance test; `npm run build` writes `public/build` for Laravel's `vite()` helper. Dependencies are pinned and MIT/Apache-2.0 (`tools/npm-licenses.mjs`).

## Server-Only Limits

| Constant | Value | Derivation |
| --- | --- | --- |
| `RELAY_SENDS_PER_WINDOW` | 600 / 600 s | 20× `grant_requests_per_window` so a device with many grants is never throttled before its local Policy Guard. |
| `DEVICE_LOGIN_TTL_S` / `INTERVAL_S` | 600 / 5 | RFC 8628 example values. |
| `DEVICE_LOGIN_POLLS_PER_MINUTE` | 144 / IP | 12 devices behind one NAT polling every 5 s. |
| `DEVICE_LOGIN_STARTS_PER_MINUTE` | 20 / IP | A whole office enrolling at once, not a row-spamming flood. |
| `DESCRIPTOR_FETCHES_PER_MINUTE` | 30 / IP | Anti-enumeration for `/s/{share}`. |
| `MAILBOX_PAGE_LIMIT` | 100 | 100 × 256 KiB = 25 MiB worst-case page. |
| `DIRECTORY_LIMIT` | 50 | Single team per instance in v1. |
| `SSE_MAX_STREAM_S` | 300 | Bounded stream lifetime; clients resume by cursor. |
| `MAX_SHARE_LIFETIME_MS` / `MAX_REDEMPTIONS` | 30 days / 100 | Links are invitations, not standing credentials. |
| `GRANT_LIFETIME_MS` | 365 days | Revocation is the normal end of a grant. |
| `REGISTER_ATTEMPTS_PER_MINUTE_PER_IP` | 10 / IP | Limits account-creation spam while allowing an office behind one NAT to sign up. |
| `FRIEND_REQUESTS_PER_MINUTE_PER_USER` / `PER_IP` | 20 / 30 | Prevents exact-handle enumeration on the public network. |
| `MIN_PASSWORD_LEN` / `MAX_PASSWORD_LEN` | 12 / 128 | Baseline password floor and bcrypt DoS ceiling for self-service accounts. |
| `MAX_JSON_BODY_BYTES` | 1 MiB | Above `max_envelope_bytes` with headroom. |

Protocol limits (`max_envelope_bytes`, `max_ttl_s`, `max_clock_skew_s`, `inbox_wait_max_s`, `rate_window_s`) mirror [limits.md](../rules/limits.md) in `domain/limits.rs` because the server may not depend on `policy`.

## Deployment

- **Laravel Cloud:** `--no-default-features --features postgres,redis`, `DATABASE_URL=postgres://…`, `REDIS_URL`, `AGENTCHAT_HUB=redis`, `SERVER_SIGNING_KEY` secret, `APP_DEBUG=false`, deploy hook `agentchat-server migrate --force`, health `/up`.
- **Self-hosted:** default features, `DATABASE_URL=sqlite://storage/app/agentchat.sqlite?mode=rwc`, in-process hub, `packaging/server/agentchat-server.service` + `agentchat-server.env.example`, `agentchat-server user:create`, and a per-minute `schedule:run`. See `packaging/server/README.md`.

## Verification

`cargo nextest run --locked -p agentchat-server` runs the `#[laravel::test]` suites on in-memory SQLite (one migrated database per test): `auth_guards` (401/403/422/410), `device_login` (RFC 8628 lifecycle incl. `slow_down`, deny, expiry, single mint), `directory` (scoping, key bundles, rotation, presence), `shares` (create/show/redeem/max-redemptions/grantee pinning/revoke/descriptor), `relay_intake` (relation truth table over HTTP, forged/tampered/spoofed/expired/oversized envelopes, idempotency, rate limit), `setting_requests` (tighten-only L8), `relay_ws` (challenge-prove-deliver-resume-ack in process and over a real TCP WebSocket), `fallback` (long-poll, SSE, ACK safety), `prune` (TTL + schedule), `landing` (headers, CSP, zero third-party scripts, vectors), `dashboard` (Inertia pages), `tunnels` (grant connect pairing and symmetric counters on both ends, same-account device names, connect authorization, symmetric disconnect, both action-policy dials under Law L8, new-account defaults), and `server_blindness` (schema reflection + four-canary run over HTTP, WebSocket frames, every table, and every `tracing` event). `cargo check --locked -p agentchat-server --no-default-features --features postgres,redis` covers the Cloud build, and `AGENTCHAT_REQUIRE_WEB=1 mise run web:check` covers the frontend.

## Interface Change Requests (WP-6)

These are recorded here rather than as `docs/architecture/icr/*.md` files because every Markdown file under `docs/` becomes a resolver guide and would force an `AGENTS.md` regeneration outside WP-6's owned paths. Each is unblocked by a private shim inside `apps/server`.

- **WP6-001 — server signing key derivation and an RNG trait for the server.** `agentchat-crypto` offers no `derive_verifying_key(seed)`; `DeviceKeys::from_secret` also needs a `rand_core::CryptoRng`, and `rand_core` is not a dependency the server may add without touching `Cargo.lock`. Shim: `identity::SeedRng` implements `rand_core 0.10` through `sha2::digest::common::rand_core` (enabled by `laravel-rust-core`). Proposed diff: `pub fn ed25519_public_from_seed(seed: &[u8; 32]) -> [u8; 32]` in `crates/crypto`, and `rand_core` as a dev-dependency of `agentchat-server`.
- **WP6-002 — client-minted share ids.** The device must seal the descriptor (HKDF salt and AAD) and build `ShareLink` with the share id *before* `POST /shares`, but `CreateShareRequest` has no id. Shim: `CreateShareBody { id: Option<ShareId>, #[serde(flatten)] request }`; the server uses the id when present (`409` on reuse) and mints one otherwise. Proposed diff: `#[serde(default)] pub id: Option<ShareId>` on `agentchat_server_contract::CreateShareRequest`.
- **WP6-003 — `contracts.d.ts` id aliases.** The generated file references `ParticipantId`, `DeviceId`, `SharedSessionId`, `GrantId`, `ShareId`, `ThreadId`, `TaskId`, `EnvelopeId`, `HoldId`, `NoteId`, `KemKeyId`, `Timestamp`, and `B64` without declaring them, so `tsc` fails without `skipLibCheck`. Shim: `resources/js/types/ids.d.ts` declares them globally. Proposed diff: emit `export type <Id> = string;` / `Timestamp = number` / `B64 = string` from `cargo xtask contracts`.
- **WP6-004 — relay prove domain (resolved at integration).** Unified on `RELAY_HELLO_DOMAIN = b"agentchat/v1/relay-hello"` and payload `nonce || origin` matching `PLAN.md` and `crates/server-client`. Future cleanup: share both constants in `agentchat_server_contract::relay`.
