---
read_when: Implementing presenter reducers, shell IPC loop, or UI fixtures (WP-5)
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

`run_shell(ShellPlatform, ShellConfig, CancellationToken)` starts the tray, the notifier, and the
native panel (`platform.panel`, Ring-1 `PanelHost`, only when `available()`), connects, handshakes as
`shell`, subscribes to `tray` (all five screens when the bridge is on), and reconnects every 2 s while
showing an offline placeholder. Every click is a presenter token or a typed `ViewIntent`; the shell
never launches a terminal, `omarchy-launch-floating-terminal-with-presentation`, or `agentchat review`
for a GUI click or notification (`agentchat review` stays a headless SSH/TTY tool).

With a panel (`ShellPlatform.panel.available()` after a successful `start`):

- Each `Tray` snapshot is mirrored as `PanelCommand::UpdateTray(view)`. `panel::DecisionRouter` emits
  `ShowDecision(card)` once per newly waiting request (oldest first) and `HideDecision(hold)` when a
  request is resolved anywhere; a new revision of the same requests (fresh tokens) never re-pops a card.
- A left click (`TrayEvent::Activated`) sends `TogglePopover`. The right-click menu is the crisp
  fallback from `projection::minimal`: headline, `Open panel` (`ShowPopover`), `Pause sharing` /
  `Resume sharing` (`SetPaused`), `Open Web Portal` (`OpenWeb { path: "/" }`), `Quit tray`.
- `PanelEvent::Intent` (and menu/notification/bridge dispatches) run `view.dispatch` asynchronously off
  the `Shell::session` select loop with a 135 s interactive timeout (`INTERACTIVE_DISPATCH_TIMEOUT`,
  above Linux `pkcheck`'s 120 s `COMMAND_TIMEOUT`) so OS presence prompts never freeze snapshots, tray
  clicks, or quit (returned `http(s)` URLs open in the browser). Rejected or timed-out dispatches
  surface presenter-owned plain-English feedback instead of failing silently
  (`PanelCommand::ActionFailed` restores approval cards/drafts, `PanelCommand::DispatchFailed` shows
  inline selectable feedback on Law L8 setting confirmation cards or promotes to a dismissible popover
  banner when a setting card vanishes or for other actions, re-shows the popover if focus-loss hid it
  during an OS auth prompt, bumps a monotonic `render_nonce` so consecutive identical rejections still
  restore radio-dial state from the authoritative model, and distinguishes missing `pkcheck`, missing
  or invalid polkit policy XML with the safe two-step brand-derived install command, missing polkit
  authentication agent, cancellation, denial, and prompt timeouts; right-click menu/notification
  failures show a desktop notification). `OpenWeb(path)` resolves the portal URL through the daemon
  and opens it, `QuitRequested` quits, `CopyText` and `PopoverClosed` are informational (the host
  already used the system clipboard).
- Presenter `Open` buttons: `Approvals` and `Setup` show the popover, `Sessions` and `Activity` open
  `/sessions` and `/activity` in the web portal.
- When the daemon goes away the panel receives a calm offline view (`panel::offline_view`) and every
  floating card is withdrawn.

Without a panel (headless, macOS/Windows `NoPanel`, or a failed GTK start), `projection::full` keeps
the full menu (header, up to five request submenus with their choices and `Review…`, setting-request
submenus, shared-session submenus with mode toggles and `Stop sharing`, the presenter's tray actions,
`Quit tray`), `alerts.rs` shows one notification per new hold (`Review`, `Decline`, and `Shared files
only` only for non-risky questions; risky ones are urgent) bound to the hold's *current* tokens and
withdrawn when resolved, and `Review…`, notification bodies, and left clicks open the web portal.
`Setup`/`Sessions` may still use the platform's terminal table as the last fallback.

Routine reply and background-answer toasts are retired: a 15-turn agent-to-agent exchange produces
zero notifications; live progress shows as the `Active` tray icon and the popover's live-turn strip.

## Native desktop panel (Linux)

`crates/platform-linux/src/panel/` (feature `desktop`) implements `PanelHost` with GTK4 +
`gtk4-layer-shell` (threading and font loading: [platform.md](platform.md)). Pure parts are always
compiled and unit-tested: `panel::model` builds the render plan from `TrayView` / `ApprovalCard` and
resolves clicks to `PanelEvent`s; `panel::copy` holds the chrome copy. Models carry no tokens: a click
resolves the token for its choice from the latest card at click time, so snapshot churn never rebuilds
an open surface or drops a half-typed reply.

- **`TrayPopoverWindow`** (400 px, `Layer::Overlay`, anchored `Top`+`Right`, margins 6/12,
  `KeyboardMode::OnDemand`; clicking the tray icon, the header close button, or pressing Escape
  closes it and emits `PopoverClosed`, without blocking clicks on the rest of the desktop or
  dismissing on `follow_mouse` hover):
  1. Header: product name, calm status (`Ready`, `Answering…`, `Paused`, `Offline`, or the presenter
     headline when something needs you), and a `Sharing` switch (`SetPaused`).
  2. Live-turn strip (`view.active_turn`): `Answering <peer> · Harness permissions` (or `· Read-only`
     when explicitly clamped) with `Stop` (`StopActiveTurn`).
  3. Needs you: Law L8 setting confirmations (`Allow this change` / `Keep my setting` tokens) and every
     waiting request as a full inline card (all presenter choices, inline `Reply`, `.decline-right`).
  4. Shared sessions: title, harness, connected peers (`Fitz · office-pc`) or `Waiting for someone
     to connect`, `Copy link` (http(s) share links only; copies via the GDK clipboard and emits
     `CopyText`), and `Settings` expanding two dials: **Questions go to** (`Auto-reply`,
     `Read-only helper`, `Shared files only`, `Ask me first` → `SetAnsweringMode`) and **Actions
     without asking** (`Use account default (<effective>)`, `Ask me first`, `My other computers`,
     `Everyone connected here` → `SetSessionActionPolicy`), plus `Stop sharing` / `Disconnect`
     (grantee) → `StopSharing`.
  5. Quick connect: `Paste a share link…` + `Connect` (enabled only for http(s) links without
     whitespace, at most 2,048 characters) → `ConnectShareUrl`.
  6. Footer: `Open Web Portal` (`OpenWeb("/")`) and a subtle `Quit`.
- **`FloatingDecisionWindow`** (480 px, same anchoring, `KeyboardMode::None`): appears only for
  requests that need the owner, never steals focus, and is hidden while the popover is open (the
  popover lists the same requests). Up to three cards stack; more show `N more in the panel`. A card
  shows sender and device on line 1 (with `Later` right-aligned), full session name on line 2, one
  plain-English sentence (`Fitz's agent on office-pc wants to edit`) with any target path or
  command in a light framed box, the full untruncated message inside a scrollable formatted container
  (Pango-escaped paragraphs, headings, bullet/numbered lists, bold, and inline code chips; up to
  340 px tall floating / 240 px inline), plain-English risk chips (raw policy tags such as
  `requires_owner` or `destructive_git` are translated and deduplicated), and, while a live hook
  waits, a 25 s countdown (`Your agent is waiting · 18s`,
  `Limits::inbox_wait_max_s`). Buttons: primary (`Allow` or the presenter's primary), one secondary
  (`Allow once`), `Reply`, and right-aligned `.decline-right` `Decline`. A click shows the in-place
  confirmation (`Allowed · continuing`, `Declined`, `Reply sent`) and the card leaves after 1.2 s.
  `Reply` opens an inline entry and switches to `KeyboardMode::OnDemand` until send, cancel, Escape,
  or hide; sending dispatches `Decide { decision: SendEditedReply, edited_reply }`. `Later`, Escape,
  or an expired hook wait parks the card: the request keeps waiting in the popover, undecided.
- **Visual rules** (`panel/style.css`, guarded by tests): `#FFFFFF` surfaces, `#F7F7F7` subtle
  surfaces and hover, `#111111` ink and solid primary buttons, `#555555` muted ink, `#E5E5E5`
  hairlines, `#DC2626` only for decline text; 12 px window, 8 px card, 6 px button radii; tabular
  numbers; `font-family: "Inter", "Inter Variable", sans-serif;` only. Zero `Geist Mono`, zero
  `monospace`, zero em dashes, zero raw IDs, zero decorative status dots.

### Loopback View bridge (optional, `agentchat-tray --ui-bridge`)

`127.0.0.1:0` only; `Authorization: Bearer <64 hex chars>` (256-bit CSPRNG token, constant-time check)
and `Host` must be `127.0.0.1:<port>` or `localhost:<port>`; no CORS headers. The URL and token are
written to `<runtime>/ui-bridge.json` (`0600`) as `{"v":1,"url":…,"token":…}`.

| Route | Response |
| --- | --- |
| `GET /`, `GET /tray` | First-party tray fallback view (`assets/tray.html`), strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'`), Inter Variable only, no portal URL, right-aligned outlined Decline button; shows the live-turn strip with `Stop`, action previews (`<peer>'s agent on <device> wants to <verb>`, target or command, countdown, every presenter choice), and per-session `Questions go to` / `Actions without asking` dials with `Stop sharing` / `Disconnect` |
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
