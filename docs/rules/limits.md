---
read_when: Checking derived protocol/policy numeric limits (WP-1)
paths: []
checks: []
---
# Derived Limits Ledger

Every numeric constant in `agentchat_policy::Limits` MUST have a recorded derivation here (Law L10). Initial defaults mirror [PLAN.md](../architecture/PLAN.md) §5.4 and are finalized with test coverage in WP-1.

| Constant | Default | Derivation |
| --- | --- | --- |
| `max_hops` | `1` | Locked in `BUILD-BRIEF.md` §2 (blocks transitive `A -> B -> C` chains). |
| `max_body_bytes` | `65,536` | Fits cleanly within single MCP tool result limits across pilot harnesses. |
| `max_envelope_bytes` | `262,144` | `max_body_bytes` + base64url overhead + signed header + headroom. |
| `max_refs` | `32` | Matches `side_helper_max_tool_calls` (1 citation per read). |
| `max_clock_skew_s` | `300` | 5-minute tolerance for laptops waking from sleep before NTP sync. |
| `max_ttl_s` | `259,200` | 72 hours (Friday-to-Monday offline mailbox window, `D-4`). |
| `grant_requests_per_window` | `30` | Pilot per-grant sliding window cap (`D-5`). |
| `rate_window_s` | `600` | 10-minute sliding rate window (`D-5`). |
| `max_auto_round_trips_per_thread` | `6` | Autonomous conversation cap before human check-in (`D-5`). |
| `max_identical_repeats` | `2` | Loop breaker threshold for repeated identical peer prompts. |
| `direct_connect_timeout_ms` | `1,500` | 5x margin over LAN QUIC + Wi-Fi wake before instant relay failover. |
| `inbox_wait_max_s` | `25` | Below shortest default MCP tool timeout across pilot harnesses. |
| `min_secret_fingerprint_len` | `12` | Prevents collisions with short IDs while catching custom passwords/keys. |
| `side_helper_max_tool_calls` | `32` | Bounds side-helper latency and inference cost. |
| `answer_concurrency` | `2` | Keeps recipient laptop responsive and caps burst spend. |
| `ipc_max_frame_bytes` | `1,048,576` | 1 MiB NDJSON frame limit (fits 4 x 256 KiB decrypted inbox items). |
