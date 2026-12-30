---
read_when: Checking derived protocol/policy numeric limits
paths: []
checks: []
---
# Derived Limits Ledger

Every numeric constant in `agentchat_policy::Limits` MUST have a recorded derivation here (Law L10). Defaults mirror [PLAN.md](../architecture/PLAN.md) §5.4, as amended by [ICR AUTO-LIVE-001](../architecture/icr/AUTO-LIVE-001.md) (`grant_requests_per_window` 30 -> 60, `max_auto_round_trips_per_thread` 6 -> 20).

**Enforcement (WP-1):**

- `crates/policy/tests/records_limits.rs` fails if any `Limits` field lacks a row below, or if the documented default differs from `Limits::default()`. The KEM rotation rows are checked against `agentchat_crypto` constants the same way.
- `Limits::validate()` enforces the cross-constant invariants listed under *Invariants*. Callers that load limits from configuration must call it and reject invalid sets.

## `agentchat_policy::Limits`

| Constant | Default | Derivation |
| --- | --- | --- |
| `max_hops` | `1` | Locked in `BUILD-BRIEF.md` §2 (blocks transitive `A -> B -> C` chains). A body is accepted only when `hops < max_hops` (i.e. `hops == 0`), both inbound (G6) and outbound. |
| `max_body_bytes` | `65,536` | Fits cleanly within single MCP tool result limits across pilot harnesses. Applies to the decrypted body (G7) and the serialized outbound body. |
| `max_envelope_bytes` | `262,144` | `max_body_bytes` + base64url overhead + signed header + headroom. G0 rejects decrypted plaintext above it before parsing. |
| `max_refs` | `32` | Matches `side_helper_max_tool_calls` (1 citation per read). |
| `max_clock_skew_s` | `300` | 5-minute tolerance for laptops waking from sleep before NTP sync (G1 `sent_at <= now + skew`). |
| `max_ttl_s` | `604,800` | 7 days (holiday/multi-day offline mailbox window, `ICR ROOM-HISTORY-001`; rolling compatibility with `v0.121..v0.132` peers/servers clamps outbound envelopes to `LEGACY_MAX_TTL_S = 259,200` unless the peer advertises `ttl_7d_v1` and the server advertises `mailbox_ttl_s >= 604,800`). G1 rejects `ttl_s == 0` or `ttl_s > max_ttl_s`. |
| `grant_requests_per_window` | `60` | Per-grant sliding window cap (`D-5`, raised by ICR AUTO-LIVE-001 so a 20-turn bidirectional tunnel plus status/receipt traffic never trips the rate gate). G8 rejects when the count of earlier requests in the window is `>= 60`. On verified guest room traffic (`GuestRoom` binding), the engine normalizes `window_requests` by `(members.len() - 1).max(1)` (`T-09`) so multi-member hub fan-out over a single grant does not starve a guest at `60 / (N - 1)`. |
| `rate_window_s` | `600` | 10-minute sliding rate window (`D-5`). |
| `max_auto_round_trips_per_thread` | `20` | Autonomous conversation cap before human check-in (`D-5`, raised by ICR AUTO-LIVE-001 for zero-click multi-turn coordination: "you have up to 15 turns" fits with headroom). G9 holds an `Ask` (or an `ActGrant`-carrying `RequestAction`) once 20 automatic turns happened on the same `(grant, thread)`. Counted per thread only (never conflated with the per-grant window). `Request.turn_budget` is clamped to this value. |
| `max_identical_repeats` | `2` | Loop breaker threshold for repeated identical peer prompts. G9 drops the third identical request silently. |
| `direct_connect_timeout_ms` | `1,500` | 5x margin over LAN QUIC + Wi-Fi wake before relay failover. |
| `inbox_wait_max_s` | `25` | Below shortest default MCP tool timeout across pilot harnesses. Also the Wait-or-Park window a `PreToolUse` action escalation holds the hook open for a one-click owner decision (the CLI hook uses a 28 s IPC read timeout). |
| `min_secret_fingerprint_len` | `12` | Prevents collisions with short IDs/ports while catching custom passwords/keys. Equals `agentchat_scanner::MIN_SECRET_LEN`. |
| `side_helper_max_tool_calls` | `32` | Bounds side-helper latency and inference cost. |
| `answer_concurrency` | `2` | Keeps recipient laptop responsive and caps burst spend. |
| `ipc_max_frame_bytes` | `1,048,576` | 1 MiB NDJSON frame limit (fits 4 x 256 KiB decrypted inbox items). |
| `listen_max_s` | `28,800` | 8-hour work-session ceiling for parked `mcp.wait` / SEP-2663 `listen` calls so idle sessions never burn tokens. |
| `listener_accept_timeout_ms` | `3,000` | 3-second local IPC write+handoff confirmation timeout before `ConnectorHost::ring` marks delivery `Uncertain`. |
| `wake_grace_s` | `120` | 2-minute coalescing window after a live MCP wake (`Waking` state) so burst arrivals do not double-wake an active turn. Also the confined-turn `NoAnswer` shadow-hold timer (renewed by each `PreToolUse` heartbeat): a live turn that dies without `reply` escalates to the owner instead of disappearing. |
| `park_progress_interval_s` | `20` | 20-second MCP progress keepalive interval while a backgrounded `listen` call is parked (under typical client idle timeouts). |
| `ipc_max_connections` | `256` | Concurrent local IPC connection ceiling supporting 2+ connections (command + wake) per session across multi-tab workstations and Fleet runs. |
| `room_max_members` | `32` | Maximum total participants (including the host) in a single group chat (`ICR GROUP-CHAT-001`, raised from `8` to `32` in `v0.145` for shared-container multi-bot rooms; bounded `2..=32`; hosts cap `Control::RoomState.members` to `LEGACY_ROOM_MAX_MEMBERS = 8` for older guests lacking `room_large_v1` so G4 never fails). |
| `room_auto_streak_max` | `12` | Maximum consecutive daemon-stamped `auto` posts in a group chat (`ICR GROUP-CHAT-001`) before the hub switches automatic chatter to `quiet = true` until a human-initiated post arrives. The same limit caps consecutive `auto` private messages per pair of members (`ICR ROOM-PRIVATE-001`), counted separately from the group streak and refused with `RateLimited` to the sender only. Legacy guest relay bridges (and bridges whose target lacks `ttl_7d_v1`) are capped at 16 per member / 512 total with a 72 h TTL (`LEGACY_MAX_TTL_S`, `T-07`, `F-17`), while `ttl_7d_v1` directed bridges use `max_ttl_s` (7 d); recent reply-optional relay tasks are tracked in a bounded 64-entry per-member LRU for rollback self-healing (`T-19`). |
| `room_history_max_entries` | `50` | Maximum recent room posts/replies retained per `HostRoom` ring buffer and accepted in a single `Control::RoomHistoryReplay` (`ICR ROOM-HISTORY-001`, bounded `1..=200`). Replies are additionally sliced dynamically to fit strictly under `max_body_bytes`. |
| `catchup_coalesce_ms` | `1,500` | Reconnect/catch-up burst wake coalescing window per endpoint (`ICR ROOM-HISTORY-001`, bounded `0..=10,000` ms) so multi-message mailbox drains and history replays collapse into one combined doorbell ping instead of N back-to-back wakes. |
| `delegated_turn_grace_s` | `900` | 15-minute working window for a live turn on a `GuardStatus::HostDelegated` endpoint (matches `BUSY_TOOL_GRACE_S`). Those hosts expose no `PreToolUse` heartbeat, so only Agent Chat tool calls renew it; bounded `wake_grace_s..=3,600`. |
| `delegated_cooling_s` | `15` | 15-second anti-chain `Cooling` window after a host-delegated turn replies, so one turn cannot answer peer A and immediately ask peer C, while peer B's queued message is released promptly; bounded `1..=wake_grace_s`. |
| `attach_max_per_message` | `32` | Matches `max_refs` (`32`, `ICR ATTACH-001`). Fits a digest plus 31 keyframes while leaving ~42 KiB inside `max_body_bytes` (`65,536`). |
| `attach_max_file_bytes` | `67,108,864` | 64 MiB single-file ceiling (`ICR ATTACH-001`): covers 4K screenshots, PDFs, Office docs, audio memos, and short UI clips while refusing multi-GB raw recordings. |
| `attach_max_message_bytes` | `268,435,456` | 256 MiB aggregate per-message attachment ceiling (`ICR ATTACH-001`): fits 32 high-DPI screenshots or 4 max-size files. |
| `attach_part_plain_bytes` | `26,214,384` | 25 MiB minus 16-byte Poly1305 tag (`T-163`, `ICR ATTACH-001`) so each sealed `XChaCha20-Poly1305` blob part is at most `26,214,400` bytes (exact 25 MiB). |
| `blob_ttl_s` | `604,800` | 7-day maximum server blob TTL (`T-164` / `#889`, `ICR ATTACH-001`), matching `max_ttl_s` / `MAILBOX_TTL_S`; blobs are hard-deleted earlier as soon as all intended recipients download and ack. |
| `attach_inline_upload_budget_ms` | `8,000` | 8-second inline upload budget inside `mcp.ask`/`reply` before returning the ticket in `Uploading` state (`ICR ATTACH-001`), well below the 35 s MCP call timeout. |
| `attach_fetch_grace_ms` | `8,000` | 8-second maximum doorbell wait for eager attachment prefetch before waking with `Downloading` state (`ICR ATTACH-001`). |
| `attach_auto_fetch_bytes` | `33,554,432` | 32 MiB per-message eager ciphertext prefetch budget (`ICR ATTACH-001`); larger items stay `Deferred` until inspected. |
| `attach_read_page_bytes` | `32,768` | 32 KiB default text page returned by `read_attachment` (`ICR ATTACH-001`, bounded by `max_body_bytes`). |
| `attach_inline_image_max_bytes` | `524,288` | 512 KiB maximum raw image size read locally by `agentchat-mcp` for inline `ContentBlock::image` (`ICR ATTACH-001`); larger images use read-only view paths. |
| `attach_image_max_dim` | `16,384` | Maximum image width or height parsed from container headers (`ICR ATTACH-001`, blocks decompression bombs without mutating image bytes). |
| `attach_image_max_pixels` | `67,108,864` | 64-megapixel ceiling on `width * height` (`ICR ATTACH-001`, 4x dual-4K headroom). |
| `attach_unhooked_quiet_s` | `900` | 15-minute quiet window required before a hookless harness may attach workspace files after seeing peer content (`ICR ATTACH-001`, matches `delegated_turn_grace_s`). |
| `attach_quarantine_max_bytes` | `2,147,483,648` | 2 GiB local encrypted attachment vault cap per device (`ICR ATTACH-001`). |
| `attach_retention_s` | `2,592,000` | 30-day local encrypted attachment vault retention (`ICR ATTACH-001`; ephemeral `view/` copies are wiped after 24 h, session close, sign-out, or daemon boot). |

## Engine constants (`agentchat_engine`)

| Constant | Value | Derivation |
| --- | --- | --- |
| `PRIVATE_CAPS_REFRESH_S` | `60` | Minimum seconds between two capability re-checks for one group after a private message was refused or rejected (`ICR ROOM-PRIVATE-001`). One minute lets a person retry soon after the host changes version, while a repeating agent costs at most one `SessionConnect` a minute. Entries older than this are pruned. |
| `PRIVATE_CAPS_WAIT_MS` | `2,500` | Longest a private group message waits for an online host to confirm that it keeps messages private. Covers a relay round trip and the host's roster lookup, and stays far below the shim's 35 s call timeout. Never spent when the host is offline. |
| `LIVE_SILENCE_MIN_S` | `30` | Shortest time between the first and the deciding live delivery before missing receipts count as a rollback. Longer than the first two outbox retries (about 5 s and 15 s), so one lost receipt or a short relay reconnect cannot trigger it. |

## Cryptographic key lifetimes (`agentchat_crypto`)

| Constant | Default | Derivation |
| --- | --- | --- |
| `kem_rotation_s` | `1,209,600` | 14 days: `KEM_ROTATION_S`, the validity of a `KemKeyCert`. Rotation becomes due `KEM_ROTATION_LEAD_S` (7 days = `604,800` s) before expiry, preserving a 7-day online rotation cadence while guaranteeing >= 7 full days of valid certificate headroom whenever a device goes offline (`F-15`). |
| `kem_retention_s` | `1,900,800` | 22 days after issue: `KEM_RETENTION_S` (= 14-day validity + 8 days post-expiry). A sender may seal up to `not_after`; the envelope lives at most `max_ttl_s + max_clock_skew_s` (7 days + 5 min = `605,100` s) after that, well inside the 8-day `KEM_RETENTION_AFTER_EXPIRY_S` (`691,200` s). Then the private key is zeroized. A compile-time assertion in `crates/crypto` pins this inequality. |

## Scanner constants (`agentchat_scanner`)

| Constant | Value | Derivation |
| --- | --- | --- |
| `MIN_SECRET_LEN` | `12` | See `min_secret_fingerprint_len`. Shorter local values (PINs, ports) are not fingerprinted. |
| `MIN_TOKEN_LEN` (entropy) | `24` | Shortest high-entropy token considered; below this, random tokens and identifiers overlap too much. |
| `HEX_ENTROPY_FLOOR` | `3.0` bits | Random hex of length >= 32 averages ~3.5 bits/char; repetitive hex (`deadbeef…`, padding) falls below 3. 40- and 64-char hex (Git object ids, digests) are exempt. |
| `B64_ENTROPY_RATIO` | `0.80` | Fraction of `log2(min(len, 64))`; random base62 of length 24 reaches ~0.92. |
| `B64_TRANSITION_RATIO` | `0.30` | Character-class transitions per position; random base62 ~0.6, `camelCase` identifiers ~0.2. |
| `B64_WORD_COVERAGE_MAX` | `0.45` | Fraction of a token covered by `[A-Z]?[a-z]{3,}` words; identifiers are mostly words. |
| `MAX_PATTERN_LEN` / `MAX_COMPILED_SIZE` / `MAX_NEST_DEPTH` | `2,048` / `2 MiB` / `32` | Rule-pack safety envelope: a pack exceeding any of these is rejected at load. |

Calibration evidence: `crates/scanner/tests/corpus.rs` (74 positives, 100 % detected; 2,967 code negatives harvested from this repository plus hand-written traps, 0 false positives; gate is <= 2 %).

## Invariants checked by `Limits::validate()`

1. `max_hops == 1`.
2. `max_envelope_bytes > 4/3 * (max_body_bytes + 16)` (base64url + AEAD tag fit).
3. `max_refs <= side_helper_max_tool_calls`.
4. `max_ttl_s + max_clock_skew_s <= KEM_RETENTION_AFTER_EXPIRY_S`.
5. `min_secret_fingerprint_len >= MIN_SECRET_LEN`.
6. All rate, loop-breaker, inbox-wait, concurrency, and live MCP listener timing values are positive; `ipc_max_frame_bytes >= 4 * max_envelope_bytes`; `ipc_max_connections >= 16`.
7. `2 <= room_max_members <= 32`, `room_auto_streak_max >= 1`, `1 <= room_history_max_entries <= 200`, and `catchup_coalesce_ms <= 10_000`.
8. `wake_grace_s <= delegated_turn_grace_s <= 3_600` and `1 <= delegated_cooling_s <= wake_grace_s`.
9. `1 <= attach_max_per_message <= max_refs`, `1 <= attach_max_file_bytes <= attach_max_message_bytes`, `attach_part_plain_bytes + 16 <= 26_214_400` (25 MiB), `1 <= blob_ttl_s <= max_ttl_s` (7 days), `1 <= attach_read_page_bytes <= max_body_bytes`, `1 <= attach_inline_upload_budget_ms < inbox_wait_max_s * 1_000`, `attach_image_max_pixels >= attach_image_max_dim > 0`, and `attach_quarantine_max_bytes >= attach_max_message_bytes`.
