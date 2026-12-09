---
read_when: Implementing presenter reducers, shell IPC view loop, or Round-2 UI fixtures (WP-5)
paths:
  - "crates/presenter/**"
checks: []
---
# Decoupled ViewModels, Presenter & Round-2 UI Drop-In (WP-5)

Baseline specification in [PLAN.md](PLAN.md) §4.6 and §9.3. Law L5: every view (tray, notifications,
review TUI, CLI, Round-2 entries) renders `ViewSnapshot` JSON and sends back `ViewIntent`s or
presenter-minted `ActionToken`s. Views contain no business logic and invent no copy.

## Presenter (`crates/presenter`, Ring 0, wasm32-verified)

- `Presenter::new(brand, view_key)`, `reduce(&DomainEvent)`, `snapshot(Screen)`, `resolve_token(&ActionToken)`.
  No I/O, clock, or randomness: identical events always yield byte-identical snapshots.
- Five screens: `tray`, `setup`, `sessions`, `approvals`, `activity`. Waiting requests are ordered by
  arrival; activity keeps the newest 100.
- **Copy catalog (`copy.rs`)** owns every user-visible string: headlines, hold reasons, intent phrases,
  mode labels, choice labels, tray/notification labels. `humane_label` falls back to plain wording for
  empty or identifier-like values and scrubs identifier-like words (prefixed ULIDs, bare ULIDs, UUIDs,
  long hex) from copy; a golden test scans every fixture string outside opaque fields (`hold`, `session`,
  tokens, `request_id`, `key`, URLs, codes) for raw identifiers. Peer message text is quoted data: control
  characters stripped and length-capped, never rewritten.
- **Choices** are presenter-owned per request: `Send this draft` (when a draft exists), then for questions
  `Answer from shared files` / `Let a read-only helper answer` / `Pass to my session`, for informs
  `Pass to my session`, for action requests and handoffs only `Let my session do this`; always `Decline`
  and `Mute this sender`. Unverified senders or severe risk chips demote approve buttons from `primary`.
  Risk chips merge engine-provided chips with derived ones (unverified sender, action request, secrets,
  unshared files, loops, budget).
- **ActionTokens**: `v1.<rev>.<hex(HMAC-SHA256(view_key, "agentchat/view-token/v1" ‖ rev ‖ len ‖ label)[..16])>`,
  where the label names target and intent (`decide|<hold>|decline`). Every `reduce` advances `rev`, so a
  click rendered from an older snapshot is rejected; tokens are compared in constant time and only
  resolve to the exact intent they were minted for.

## Golden fixtures (`contracts/fixtures/view/*.json`)

Fifteen scenarios in `presenter::fixtures` (fixed public key `FIXTURE_VIEW_KEY`, reference time
2026-12-09T09:00Z) cover every screen: `tray-{idle,needs-you,offline,paused,setting-request}`,
`setup-{enter-server,confirm-in-browser,ready}`, `sessions-{empty,shared}`,
`approvals-{empty,risky-action,ask-with-draft}`, `activity-{recent,paused}`. `tests/golden.rs`
requires byte-identical output, exactly fifteen files, contract round-trips, zero raw identifiers in
copy, and stale-token rejection for every rendered token. Regenerate after an intentional change with
`AGENTCHAT_UPDATE_VIEW_FIXTURES=1 cargo nextest run -p agentchat-presenter --test golden`.

## Local IPC view protocol

NDJSON JSON-RPC 2.0 (one object per line, 1 MiB frames) over the daemon endpoint:

1. `daemon.hello` (`HelloParams`): `client` = `shell` | `view` | `popup` | `cli`, `cookie` = the 32-byte
   `state_dir/ipc.cookie` hex-encoded (a file already holding 64 hex characters is sent as-is),
   `popup_token` for review popups, `tty` for the CLI.
2. `view.subscribe` (`ViewSubscribeParams { screens }`): the daemon may return the current snapshots as
   an array result and then pushes `view.snapshot` notifications (`ViewSnapshotNotification`).
3. `view.dispatch` (`ViewDispatchParams { intent }`): `InvokeToken { token }` for presenter buttons, or
   typed intents (`SetAnsweringMode`, `StopSharing`, `SetServer`, …).

## Desktop shell (`crates/shell`)

`run_shell(ShellPlatform, ShellConfig, CancellationToken)` connects, handshakes as `shell`, subscribes
to `tray` and `activity` (all five screens when the bridge is on), and reconnects every 2 s while
showing an offline placeholder. `projection.rs` maps `TrayView` to `TrayModel` (header, up to five
request submenus with their choices and `Review…`, setting-request submenus, shared-session submenus
with mode toggles and `Stop sharing`, the presenter's tray actions, `Quit tray`) plus a menu-id →
target table. `alerts.rs` shows one notification per new hold (`Review`, `Decline`, and `Shared files
only` only for non-risky questions; risky ones are urgent), maps buttons to the hold's *current*
tokens, withdraws notifications for holds resolved anywhere, and emits non-urgent, content-free
desktop toasts for newly arrived replies (`<Peer> replied on <session>`) and completed agent answers
(`Your agent answered <Peer> on <session>`) without replaying historical items on subscribe or
reconnect. Tray hosts honor `ItemIsMenu` / `MENU_ON_ACTIVATE` so plain left-clicks open the native
tray menu; hosts that still emit `TrayEvent::Activated` dispatch `ViewIntent::OpenWeb { path: "/" }`
and open the web portal (or setup if unconfigured) instead of dumping terminal sessions. Dispatching
`ViewIntent::OpenWeb` (including the presenter's `"Open web dashboard"` token) opens the returned
`http(s)` URL in the browser. Dispatching `ViewIntent::Open` from presenter tray buttons
(`Sessions`, `Activity`, `Finish setup`, `Review requests`) opens the matching surface (`Sessions` →
`/sessions` in the web portal or local sessions fallback, `Activity` → `/activity`, `Setup` → local
setup, `Approvals` → review popup for the next waiting request). Clicking `Review…` (or a hold notification body) first dispatches
`ViewIntent::Open { screen: Approvals }` so the daemon refreshes the single-use `0600` popup token at
`runtime_dir/popups/<hold>.token` before launching `agentchat review` without a 6-digit code prompt;
without that file the CLI still falls back to TTY + confirmation code.

### Loopback View bridge (optional, `agentchat-tray --ui-bridge`)

`127.0.0.1:0` only; `Authorization: Bearer <64 hex chars>` (256-bit CSPRNG token, constant-time check)
and `Host` must be `127.0.0.1:<port>` or `localhost:<port>`; no CORS headers. The URL and token are
written to `<runtime>/ui-bridge.json` (`0600`) as `{"v":1,"url":…,"token":…}`.

| Route | Response |
| --- | --- |
| `GET /`, `GET /tray` | First-party Approvals tray popover (`assets/tray.html`), strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'`), Inter Variable only, no request subtext, no portal URL, right-aligned outlined Decline button |
| `GET /assets/{tray.css,tray.js,InterVariable.woff2}` | First-party tray popover assets (Host-checked, zero CORS) |
| `GET /v1/snapshot/{screen}` | latest `ViewSnapshot` (404 until one arrives) |
| `GET /v1/events` | `text/event-stream`: `event: snapshot` frames, current state first, keep-alive every 15 s |
| `POST /v1/dispatch` | body `{"intent": ViewIntent}` → `202 Accepted`, forwarded to the daemon |

## CLI review (`agentchat review`)

A ratatui view of `approvals`: ↑↓ picks a request, ←→ a choice, Enter asks for the confirmation code,
typing it sends the choice's token (`view.dispatch`) or `approval.decide` with `confirm_code`. It
refuses to run without a TTY. The code is the daemon-issued 6-digit random confirmation code carried on
`Screen::Approvals` (`ApprovalCard`), also submitted as `ApprovalDecideParams.confirm_code` by
`agentchat approve <hold> --decision …` to prove deliberate, interactive intent when OS presence via
polkit is unavailable. When a new snapshot arrives mid-confirmation the confirmation follows the same
hold and button with the new token, or is cancelled if the request was resolved elsewhere.

## Round-2 UI competition drop-in

1. `agentchat dev fixtures` lists the dataset; `agentchat dev serve-fixtures [--listen <endpoint>] [--interval-ms 4000]`
   serves it over real local IPC (any cookie; `view.dispatch` intents are printed, never acted on).
2. Point a view at it: `AGENTCHAT_ENDPOINT=<endpoint> AGENTCHAT_IPC_COOKIE=dev agentchat-tray --ui-bridge`
   (web views then read `ui-bridge.json`), or speak the IPC protocol above directly as `client: "view"`.
3. Render only snapshot fields; send only tokens from the snapshot or typed `ViewIntent`s.
4. Web dashboard entries replace only `apps/server/resources/js/pages/*.tsx` and `resources/css/app.css`
   against the generated `contracts.d.ts`.
