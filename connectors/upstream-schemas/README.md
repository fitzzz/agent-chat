# Upstream Harness, ACP & Host Config Schema Registry

Canonical versioned data registry for third-party AI harness config layouts, lifecycle hook surfaces, ACP agent invocation descriptors, and enclosing host contracts. See [docs/rules/harness-configs.md](../../docs/rules/harness-configs.md) for the governing rules and mandatory safe-mutation invariants.

## Directory Layout

```text
connectors/upstream-schemas/
  README.md                               # Format spec, provenance definitions, zero-secrets rule, update workflow
  registry.toml                           # schema_format = 1, sequence = 1, signing_domain, index of ids
  harnesses/
    agy/{harness.toml, profiles/1.5.27.toml, profiles/legacy-pre-1.5.27.toml, fixtures/}
    claude/{harness.toml, profiles/2.1.x.toml, fixtures/}
    codex/{harness.toml, profiles/0.175.x.toml, profiles/legacy-pre-hooks.toml, fixtures/}
    opencode/{harness.toml, profiles/2.5.x.toml, profiles/1.x-v1-rest.toml, fixtures/}
    cursor/{harness.toml, profiles/2026-cli.toml, fixtures/}
    zed/{harness.toml, profiles/unverified.toml, fixtures/}
    gemini/{harness.toml, profiles/0.64.x.toml, fixtures/}
  acp/
    protocol.toml                         # agent-client-protocol 5.7.0, ProtocolVersion v1, no-steer limit
    agents/{agy,gemini,opencode,claude-code-acp,goose,crush,pi}.toml
  hosts/
    herdr/{host.toml, profiles/hc-0.1.x.toml}
    paseo/{host.toml, profiles/0.20.x.toml}
    t3code/{host.toml, profiles/preview-unverified.toml}
```

## Declarative Schema Format (Zero Executable Code)

Every profile TOML is pure declarative data with typed sections:

- `[provenance]`: `status`, `verified_versions`, `verified_oses`, `verified_date`, and `evidence` (probe commands, schema export summaries, or changelog references).
- `[applies]`: `version_scheme` (`"semver"` | `"date_sha"` | `"prerelease_stripped"`), `version_req`, and `os` list.
- `[detection]`: binary aliases, shim-safe `--version` probe (`stdin = "null"`, `preserve_mise_home = true`, `timeout_ms = 2000`, `regex`), and env overrides in precedence order.
- `[[files]]`: role (`mcp` | `hooks` | `settings`), path templates per OS/scope (`user`, `workspace`), file priority order, format (`json` | `jsonc` | `jsonc_no_trailing_comma` | `toml`), `secret_bearing`, `default_mode`, `native_cli` templates, owned container pointer, owned template fields (strictly using `{mcp_bin}`, `{cli_bin}`, `{harness}`, `{event}`), `migrate_from` legacy cleanup rules, and native disable flags to respect.
- `[hooks]`: supported events, group layout (`claude_groups` | `agy_owner_keyed` | `gemini_native` | `cursor_native` | `none`), `preserve_array_index`, `timeout_s`, compiled `wire_profile` id (`agy_protojson_v1`, `claude_hso_v1`, `codex_hso_v1`, `none`), and security flags (`confinement_enforced`, `fails_open_on_error`, `requires_trust_review`).
- `[acp]`: per-agent versioned `command` and `args`, plus explicit `acp_supported = false` records with evidence when a binary ships without ACP support.
- `[follow_ups]`: human-facing approval or configuration notices.

## Provenance Definitions

Every entry must carry an honest `provenance.status` label:

| Label | Meaning |
| --- | --- |
| `verified_live` | Confirmed end-to-end against a real installed binary (hermetic round-trip write/read-back or live API/hook execution) on the stated OS and version. |
| `verified_binary` | Confirmed by inspecting a real installed binary (`--version`, `--help`, schema export, embedded changelog/strings) without a full live round-trip. |
| `verified_docs` | Derived from upstream documentation or repository source only; not tested against a real binary on the target OS. |
| `unverified` | Harness or surface was not installed or not exercised on the target OS. Never present as verified in UI, docs, or `doctor`. |

## Zero-Secrets Rule

NEVER commit real user config files, API keys, OAuth tokens, cookies, session transcripts, hostnames, or personal paths into this directory. Every file under `fixtures/` must be a minimal synthetic test fixture containing zero secrets.

## Runtime Version Resolution & Fail-Closed Guardrails

1. Probe installed binaries with closed stdin (`stdin = "null"`), 2 s timeout, and preserved `HOME`/`XDG_STATE_HOME` for `mise` shims. Normalize date-sha versions (`2026.12.10-878bda3`) and prerelease suffixes before matching.
2. **Verified match (`verified_live` / `verified_binary`):** Plan and apply normally; surface any capability caveat (such as `agy < 1.5.27` not enforcing `PreToolUse` deny on all tools).
3. **Legacy match with `migrate_from`:** Plan surgical migration of Agent Chat's own fragment only, with an explicit diff note.
4. **Newer minor/patch in same major:** Validate existing file parses and matches the expected container type, emit an advisory, prefer native CLI for MCP, and require confirmation before hook edits.
5. **Unknown major, `unverified` hook surface, or conflicting structure:** Refuse mutation cleanly, leave every byte untouched, and print the exact manual snippet.

## Signed Self-Updating & Compiled Law L8 Ceilings (`SEC-FUT-05`)

- **Offline baseline:** This registry compiles into local binaries so offline installs always function.
- **Signed remote updates:** Remote bundles (`harness-registry.json` + detached 64-byte Ed25519 `harness-registry.sig`, signing domain `agentchat/v1/harness-registry`) are verified with pinned offline root keys (`H-003`), strictly monotonic `sequence` (anti-rollback), and unexpired `expires_at` (anti-freeze). Zero user data is uploaded (Law L7).
- **Compiled Law L8 ceilings:** The Rust interpreter rejects any bundle attempting to target paths outside compiled per-harness root allowlists or containing `..`, set commands outside locally resolved `{mcp_bin}`/`{cli_bin}` or compiled flag/event allowlists, inject env vars/headers/credentials, add new harness IDs or native-CLI executables, or select an uncompiled hook wire profile.
- **Asymmetric activation:** Tighten-only updates (marking a version broken, surfacing a `doctor` warning, stepping down a rung) activate immediately. Widening or config migrations never silently mutate user files; they require explicit local human confirmation.

## Update Workflow

1. Probe the real installed binary on the target OS (read-only, closed stdin, zero secrets).
2. Update the matching profile under `harnesses/`, `acp/`, or `hosts/` and update the Section 2 matrix in [docs/rules/harness-configs.md](../../docs/rules/harness-configs.md) in the same commit.
3. Add or update synthetic edge-case fixtures where behavior changed.
4. Bump `sequence` in `registry.toml` when publishing a signed registry bundle update.
5. Run `mise run docs:build && mise run docs:check` and `cargo nextest run -p agentchat-connector-acp --locked` to validate all registry TOML files.
