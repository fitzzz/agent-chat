---
read_when: E2EE crypto, PolicyGuard, confinement, or DLP scanner
paths:
  - "crates/crypto/**"
checks: []
---
# Security Core (WP-1)

The baseline specification is [PLAN.md](PLAN.md) §4.3–§4.5 and §5. This document records what `crates/crypto`, `crates/scanner`, and `crates/policy` implement today, and where they differ from or extend the plan. Numeric constants and their derivations live in [limits.md](../rules/limits.md).

- **Ring 0 purity (Law L3):** zero I/O, zero async, no ambient clock or RNG. All randomness comes from a caller-supplied `CryptoRng` and all time from a caller-supplied `Timestamp`. All three crates use `#![forbid(unsafe_code)]` and are `wasm32-unknown-unknown` clean (`mise run arch:wasm`; `agentchat-crypto --features pq` is wasm-clean too).
- **Type-enforced custody (Law L6 — two channel classes):** only `crypto::open_envelope` mints `Opened`, and only `agentchat-policy` mints `Cleared<T>`. `Doorbell`, `QuietNote`, and `SafeLabel` carry no peer free text.
  - **User-authority doors** (`Connector::ring`, `ListenerKind::Channel` for `--claude-channel`, `ListenerKind::HookRewake`, and hook Stop/PreInvocation nudges) accept ONLY daemon-authored `Doorbell::render()` and receive ZERO `InboxItem`s.
  - **Framed tool-result channels** (`ListenerKind::ToolResult` on `ask` / `listen` and `mcp.inbox`) carry single-pass Ring-0 framed messages (`agentchat_policy::frame_peer_message` for 1:1 and `agentchat_policy::frame_room_peer_message` for group chats under ICR [GROUP-CHAT-001](icr/GROUP-CHAT-001.md): `⟦START PEER MESSAGE ticket=... source=... intent=... from="..." [to="..." room="..." participants="..."]⟧` / `⟦END PEER MESSAGE ticket=...⟧` with per-line `│ ` gutter, independent `SafeLabel` sanitization of up to 8 participant labels with `+{extra} more` overflow indicator when > 8, `agentchat_policy::frame_private_room_peer_message` adding `visibility="private"` after `room="..."` and listing only the two parties for private group messages, self-contained escape/BiDi/tag stripping, all 7 Unicode line breaks folded to LF, `⟦`/`⟧` demoted to `[`/`]` while preserving `<<<`/`>>>` in code verbatim), paired with static Ring-0 behavioral preambles (`OWN_SESSION_PREAMBLE` for `this_computer`/`own_computer`, `PEER_PREAMBLE` for 1:1 `peer`, `PREAMBLE_GROUP_DIRECTED` / `PREAMBLE_GROUP_OPTIONAL` and legacy-shim `PREAMBLE_GROUP_DIRECTED_LEGACY` / `PREAMBLE_GROUP_OPTIONAL_LEGACY` for group chats, `PREAMBLE_GROUP_PRIVATE` / `PREAMBLE_GROUP_PRIVATE_CLOSED` (and `_LEGACY` forms) for private group messages, omitting `REPLY_ONCE_RULE` on reply-only or reply-optional renders) and daemon-attested `"source"` in `structuredContent`. Mixed-tier batches group external `peer` items separately from own-session items; `InboxItemKind::DaemonNotice` items render unframed. Non-live group optional posts (`human_only = true`, Invariant I3) are excluded from `McpShim` and non-TTY callers. Ring-0 `policy::rebind_room_local_delivery` preserves Law L6 custody when rebinding host-local copies and busy-host bridged replies.
  - **Excluded MCP primitives:** MCP `elicitation`, MCP `sampling`, and `claude/channel/permission` are deliberately never advertised or invoked (preserving human-only approval authority under Laws L6/L8/L9).
- **Daemon-descendant refusal & fail-closed PID binding (Law L9):** `ConnectorHost::bind_client` refuses any shim whose process ancestry includes `agentchatd` itself (preventing Mode 2 workers or daemon-spawned helpers from binding an owner's live session) and fails closed (`None`) whenever kernel peer PID attestation is missing.
- **No Hidden Turns (Invariant I1) & Unified Live Door (Invariant I2):** Production connectors and `connector-host` are statically scanned by `cargo xtask arch-check` to forbid resuming/forking live user conversations (`session/resume`, `session/load`, `session/fork`, `thread/resume`, `--conversation`, `--resume`, `--continue`, with a narrow allowlist solely for Codex ephemeral read-only `thread/fork`). All live wakeups route through one unified 6-step ladder.

## 1. `agentchat-crypto`

### Envelopes: encrypt-bind-then-sign

1. `hdr = serde_json::to_vec(&header)`. The header is serialized once by the sender and carried verbatim (`SealedEnvelope.hdr`). It is never re-serialized.
2. RFC 9180 HPKE Base mode, `ChaCha20Poly1305` AEAD, `HkdfSha256` KDF. `info = "agentchat/v1/envelope/" || suite_tag` and `aad = hdr`.
   - KEM `X25519HkdfSha256` for `CipherSuite::X25519ChaCha20` (always available).
   - KEM `XWing` (hybrid ML-KEM-768 + X25519) for `CipherSuite::XWingChaCha20`, behind the `pq` feature (`hpke/mlkem`). `suite_supported()` reports what the build can do.
3. `sig = Ed25519(sk_identity, "agentchat/v1/envelope-signature" || u32be(len hdr) || hdr || u32be(len enc) || enc || SHA-256(ct))`. `verify_strict` is used throughout.

What each function checks:

- **`seal_envelope`** refuses unless:
  - `header.suite` equals the recipient's suite and the build supports it;
  - `header.to_kem_key` equals the recipient's certified key id;
  - the recipient's `KemKeyCert` signature verifies. This catches a directory or server swapping in its own KEM key.

  It is still the single production call site (`crates/engine/src/pipeline/outbound.rs`, Rule A12). Certificate expiry is checked by the caller with `verify_kem_cert(keys, now)`.
- **Protocol version:** crypto does not gate it. Policy stage G0 does, so a newer peer's `v = 2` envelope still opens and is then rejected with `UnsupportedVersion`.
- **`verify_envelope`** is server-safe: it needs no decryption key. It checks the signature, parses the header, and checks that `enc` has the suite's length (32 bytes for X25519, 1120 for X-Wing).
- **`open_envelope`** verifies the envelope, then checks `from == expected_sender` (`WrongSender`) and `to == me` (`WrongRecipient`). It then looks up the KEM key by id among the active and retained keys (`UnknownKemKey`), checks the key's suite matches, and decrypts.
- **Re-attribution:** Mallory re-signing Alice's ciphertext under her own `from` fails decryption with `Open`, because the header is the AAD. Re-signing the original header fails with `WrongSender` or `BadSignature`. Redirecting to another device fails with `Open`.

### Device keys and KEM certificates

- `DeviceSecret` (32 bytes, kept in the OS `SecretStore`) derives keys through HKDF-SHA256 with salt `agentchat/v1/device`:
  - the Ed25519 identity (`…/device/sign`);
  - `derive_store_key()` (`…/device/store`), the XChaCha20-Poly1305 at-rest key;
  - `derive_clearance_key()` (`…/device/clearance`), the `HeldRecord` MAC key, also available as `ClearanceKey::derive`;
  - `derive_audit_key()` (`…/device/audit`).
- **`KemKeyCert`:** an Ed25519 signature by the identity key over `"agentchat/v1/kem-cert" || lp(key_id) || lp(agree_pub) || lp(suite_tag) || u64be(not_after_ms)`, where `lp` means u32be length-prefixed.
- **Rotation:**
  - Each certificate is valid for `KEM_ROTATION_S` (14 days).
  - `rotation_due(now)` fires `KEM_ROTATION_LEAD_S` (7 days) before expiry, rotating every 7 days while online and guaranteeing >= 7 days of valid certificate headroom when going offline.
  - `rotate_kem` keeps the previous key for decryption.
  - `prune_retained_default(now)` zeroizes keys whose certificate expired more than `KEM_RETENTION_AFTER_EXPIRY_S` (8 days) ago, so each key is held for at most 22 days after issue (`KEM_RETENTION_S`).
- **Restoring keys:** `KemKeyPair::restore` re-derives the public key from the persisted secret, and `DeviceKeys::restore` rebuilds the bundle from the `DeviceSecret`.

### Three-key `#fragment` share links

From the link secret `k` and `share_id` (HKDF salt = `share_id`):

| Key | Info | Use |
| --- | --- | --- |
| `k_desc` | `agentchat/v1/share/descriptor` | AES-256-GCM over the `ShareDescriptor`, sealed as `nonce(12) ‖ ct ‖ tag`, with AAD `"agentchat/v1/share-descriptor/" ‖ share_id`. The browser decrypts it with WebCrypto `AES-GCM`. |
| `t_redeem` | `agentchat/v1/share/redeem` | The server stores only `SHA-256(t_redeem)` and checks a presented token in constant time with `verify_redeem_token`. |
| `k_auth` | `agentchat/v1/share/key-auth` | `share_link_proof(k_auth, role, owner, grantee)` = HMAC-SHA256 over `"agentchat/v1/share/proof"`, the role tag (`redeem` for the grantee, `accept` for the owner), and the length-prefixed `(sign, kem_key_id, agree, suite)` of both devices. |

`verify_share_link_proof` recomputes the proof with the verifier's true keys. This detects substitution of the owner, the grantee, or only a KEM key, and a proof made for one role never verifies as the other.

### Local primitives

- **`safety_number`:** 18 digits in 6 groups of 3. The fingerprint is `SHA-256("agentchat/v1/safety-number" ‖ 0u16 ‖ sign_pk)`, stretched with 5,200 iterations of `SHA-256(prev ‖ sign_pk)`. Each group is a 40-bit chunk mod 1000.
- **At-rest encryption:** `seal_at_rest` / `open_at_rest` use XChaCha20-Poly1305 with a random 192-bit nonce and caller-supplied AAD.
- **Audit chain:** `audit_chain_next(prev, rec) = SHA-256("agentchat/v1/audit-chain" ‖ prev ‖ u64be(len) ‖ rec)` starting from `AUDIT_CHAIN_GENESIS`. `audit_chain_verify` refolds the chain and compares in constant time.
- **Attachment blob encryption (`crates/crypto/src/blob.rs`, ICR [ATTACH-001](icr/ATTACH-001.md)):** Per-file random 32-byte `BlobSecret` (zero convergent encryption) derives `enc_key` (`agentchat/v1/blob/enc`), `fetch_token` (`agentchat/v1/blob/fetch`, server stores only `SHA-256(fetch_token)` verified in constant time via `verify_blob_fetch_token`), and 19-byte `nonce_prefix` (`agentchat/v1/blob/nonce`) via HKDF-SHA256 salted by `blob_id`. Plaintext is Padmé-padded (`padded_len`, `<= 12.5%` overhead) and sealed into STREAM `XChaCha20-Poly1305` chunks of up to `26,214,384` plaintext bytes (`25 MiB` sealed, `T-163`), binding `blob_id`, `padded_size`, `part_size`, part `index`, and `is_final` in both nonce and AAD.
- **`rand_core`** is re-exported so dependents can supply RNGs.

### Tests

| File | What it covers |
| --- | --- |
| `tests/envelope.rs` | Roundtrip; wrong recipient, sender, or keys; Mallory re-attribution; redirect; single-bit tamper across every byte of `hdr`, `enc`, `ct`, and `sig`; `KemKeyCert` expiry, agree-key substitution, and `not_after` extension; rotation and retention pruning; key restore; suite mismatch; X-Wing roundtrip under `pq`. |
| `tests/share_link.rs` | Key separation, the blind redeem check, descriptor AEAD binding, and role-bound MITM detection. |
| `tests/vectors.rs` | Frozen known-answer vectors: identity, sub-keys, certificate signature, safety number, all four share keys and both proofs, audit chain, at-rest ciphertext, and a full deterministic envelope transcript. Also an interop test that opens an envelope with raw `hpke` RFC 9180 Base-mode calls and verifies the Ed25519 transcript with `ed25519-dalek` alone. |
| `tests/properties.rs` | Seeded property tests: arbitrary body sizes, random mutation, truncation, or extension of any field, at-rest AAD and key binding, and audit-chain edit detection. |

## 2. `agentchat-scanner`

`Scanner::new(rule_pack_toml, secrets, paths, salt)` or `Scanner::with_default_rules(..)` builds a scanner. `scan()` returns findings sorted by position, each with a salted 8-byte fingerprint and never the raw bytes.

1. **Known formats.** The rule pack is `rules/secrets.toml`: 36 gitleaks-derived rules (MIT, attributed in `NOTICE`) covering AWS, GitHub, GitLab, Slack, Stripe, Anthropic, OpenAI, GCP, JWT, Laravel `APP_KEY`, DB/broker URIs with credentials, npm, PyPI, SendGrid, Twilio, Mailgun, Telegram, DigitalOcean, Shopify, Vault, Terraform, Hugging Face, Azure, age, Linear, Doppler, and two generic credential-assignment rules.
   - `PatternPack` compiles each rule with the Rust `regex` crate, which runs in linear time and rejects backreferences and look-around at parse time.
   - Load fails on size, nesting, or rule-count limits, unknown fields, duplicate ids, or a bad `secret_group`.
   - A case-insensitive Aho-Corasick keyword prefilter decides which rules run.
   - Per-rule validators: `min_entropy`, `require_alnum`, and `stopwords` for placeholders and loopback/default dev credentials.
   - Default severity is `High`; Anthropic, OpenAI, and age keys are `Critical`.
2. **Private keys.** PEM, OpenSSH, PGP, and PuTTY private-key blocks are `Critical`. A block without an END marker is redacted for up to 16 KiB.
3. **High-entropy tokens.** Hex or base64/base62 tokens of at least 24 characters are `Low`. `=` counts only as trailing padding. Git SHA-1 and SHA-256 hex is exempt, and word-heavy identifiers are filtered out by transition and word-coverage heuristics.
4. **Live-environment exact values.** `LocalSecret`s with `len >= MIN_SECRET_LEN` are held in `Zeroizing` buffers. Each value (and any password component of `scheme://user:pass@host` values) is indexed in these forms:
   - raw;
   - RFC 3986 percent-encoded and form-encoded, in upper and lower hex; plus a percent/form-decoded scan when `%` or `+` appears in the text so JS `encodeURIComponent`, Python `urllib.parse.quote`, mixed-case hex, and partial percent-encoding are all caught with exact span mapping;
   - base64 "stable cores" for all three byte alignments, in both standard and URL-safe alphabets, so a secret embedded anywhere in a larger blob such as `Basic base64(user:pass)` is still found.

   All forms are matched with one leftmost-longest Aho-Corasick automaton. Any hit is `Critical`, and `ScanReport::has_unredactable()` reports it so the hit is never auto-sent.
   - `parse_dotenv` (pure) and `is_secret_env_name` help the IO adapter choose which values to pass in.
5. **Path fence.** `check_path(PathCandidate { requested, resolved, is_git_tracked })` normalizes `\` to `/` and removes `.` and empty components. It rejects:
   - absolute, drive, UNC, and `~` paths, and any `..` component (`Escape`);
   - controls, NTFS `:` streams, reserved device names, 8.3 `~N` short names, and trailing dots or spaces (`Malformed`).

   It then applies the case-insensitive deny set: `DEFAULT_DENY_GLOBS` (the PLAN §5.3 list plus `.git/`, `.git-credentials`, `.pypirc`, `.docker/config.json`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `*.tfstate*`, `.htpasswd`, `kubeconfig*`) plus caller globs. Ancestor directories are checked too. Finally it requires containment in `shared_roots` and git tracking.
   - The adapter's symlink-resolved path must pass the same checks. A resolution outside the root or the shared roots is `SymlinkEscape`.
   - **Fail-closed:** empty `shared_roots` shares nothing; `"."` shares the whole repository.
   - `path_is_denied` is the syntactic check used for outbound citations.
6. **`redact`** merges overlapping spans into `[REDACTED]`. Redacted output rescans clean.
7. **Attachment media sniffing (`crates/scanner/src/media.rs`, ICR [ATTACH-001](icr/ATTACH-001.md)):** Pure magic-byte classification and header-only `image_dims` (PNG, JPEG, WebP, GIF; zero file mutation / zero EXIF stripping per `T-161`; zero content-byte secret DLP per `T-162`). Allows Microsoft Office documents (`.docx`/`.xlsx`/`.pptx` OOXML with container marker verification and `.doc`/`.xls`/`.ppt` OLE2) and SQLite databases (`SQLite format 3\0`, `#912`, while `agentchat.db` and credential paths remain blocked by path fences); hard-blocks raw archives (`.zip`, `.tar*`, `.gz`, `.7z`, `.rar`, `.xz`, `.zst`), native executables/installers, encrypted/active PDFs, and macro-enabled Office files (`DEFAULT_BLOCK_OFFICE_MACROS = true`); forces HTML/SVG/scripts to inert `ViewExt::Txt`. `DEFAULT_DENY_GLOBS` additionally fences `**/agent-chat/attachments/**` and `**/agentchat/attachments/**`.

**Corpus gate** (`tests/corpus.rs`): every positive is detected by its expected rule, every rule has a positive, redaction rescans clean, false positives are at most 2 % on code negatives (currently 0 of 2,967), and the live-env exact-match variants all block. Positive fixtures are stored with a `<<>>` split marker so no token-shaped literal is committed.

## 3. `agentchat-policy`

### Inbound PolicyGuard (`evaluate_inbound`)

The first failure wins, and every stage appends a `StageOutcome`. Stage notes are `&'static str` constants such as `g4:intent_not_granted`, so receipts never contain peer text.

| Stage | Implementation |
| --- | --- |
| **G0** | Plaintext larger than `max_envelope_bytes` → `Reject(TooLarge)`. The caller's `body` must equal `serde_json::from_slice(opened.body())`, otherwise `Reject(PolicyDenied)`; this stops a caller from evaluating one body and delivering another. `v != PROTOCOL_VERSION` or an unsupported suite → `Reject(UnsupportedVersion)`. None of these send a receipt. |
| **G1** | `Reject(Expired)`, no receipt, when `ttl_s == 0`, `ttl_s > max_ttl_s`, `sent_at > now + skew`, or `now > sent_at + ttl_s`. |
| **G2** | `already_seen` → `Drop`. |
| **G3** | `!sender_pinned` → `Reject(NotAuthorized)`, no receipt. |
| **G4** | **Requests:** the grant exists, its id equals `header.grant`, and it is not revoked or expired; the sender is in `grantee_devices`; the intent is in `grant.intents` (default grants carry `Ask`, `Inform`, `RequestAction`; `Handoff` is opt-in); **dual authorization for legacy `Inform` (ICR [MSG-UNIFY-001](icr/MSG-UNIFY-001.md)):** a raw wire `Inform` additionally requires `grant.intents.contains(&Ask)` so an `Inform`-only grant fails closed with `NotAuthorized` rather than escalating, and passing `Inform` records static note `g4:legacy_inform_as_message`; any `target` equals `grant.session`. **Replies and Status** need `matching_open_ticket`. **`Control::Receipt`** needs `matching_open_ticket`. **`GrantRevoked`**, **`SessionConnect`**, **`SessionDisconnect`**, and **`RoomState`** must name `header.grant` (and `RoomState` enforces `members.len() <= limits.room_max_members`; the engine verifies the grant, pinned sender, and `k_auth` proof). **`ShareRedeem` / `ShareAccept`** pass to the engine, which authenticates them with `verify_share_link_proof`. Every failure is `Reject(NotAuthorized)` with a receipt; the specific reason stays in the local note (zero-oracle). |
| **G5** | A muted grant → silent `Drop`. Owner pause → `Hold(Paused)`, but only after the hard gates G6–G9, so a hold never carries a request that must be rejected. Replies to the owner's own tickets are still delivered. |
| **G6** | `hops >= max_hops` → `Reject(PolicyDenied)`, for every body kind. |
| **G7** | Body, text, or ref count over the limits → `Reject(TooLarge)`. |
| **G8** | A full rate window (`grant_requests_per_window = 60`) → `Reject(RateLimited)`. Budget exceeded on an `Ask` or canonicalized legacy `Inform` → `Hold(BudgetExceeded)` (`Inform` no longer bypasses G8). |
| **G9** | `identical_repeat_count >= max_identical_repeats` → `Drop`. On an `Ask`, canonicalized legacy `Inform`, or an `ActGrant`-carrying `RequestAction`, `thread_auto_turns >= max_auto_round_trips_per_thread` (20, counted per `(grant, thread)` only; an exhausted human `turn_budget` counts as reaching the cap, while verified optional/quiet group copies stay outside directed budgets) → `Reject(RateLimited)` on unclamped live harness sessions (non-modal, zero `LoopBreaker` popup, loop prevention still enforced) and `Hold(LoopBreaker)` on non-live or explicitly clamped sessions. |
| **G10** | `sanitize` (below) runs on the text and on every ref string, and legacy `Intent::Inform` is canonicalized to `Intent::Ask` on the policy-owned `clean_body` (preserving the raw `Opened` body for G0 verification). It never fails, and `Receipt.redactions` records the removal total. |
| **G11** | Keyed off `effective_intent = canonical_request_intent(req.intent)`: `Ask` (including canonicalized legacy `Inform`) passes. `RequestAction` passes with an unforgeable `ActGrant` (minted solely by `authorize_action`: `GuardStatus::Enforced` AND (`AllowOwnComputers` with a same-account non-revoked own device or local loopback session OR `AllowEveryoneHere`), capped by `RepoPolicy.max_action_policy`) **or** on a normal unclamped live harness session (`mode == LiveReadOnly`, `live_confinement_active == true`, and NOT explicitly clamped by `RepoPolicy.disable_auto_answer`, `RepoPolicy.max_action_policy == AskBeforeActions`, or per-session `GrantSnapshot.action_policy == AskBeforeActions`, covering both 1:1 and group rooms for legacy pre-`v0.125` shims under Fitz decision `1a`). Non-live modes, explicitly clamped sessions, `Handoff`, and any unknown future intent ALWAYS hold as `Hold(IntentRequiresOwner)` with the `requires_owner` chip. Group-chat requests (`req.room.is_some()`, ICR [GROUP-CHAT-001](icr/GROUP-CHAT-001.md)) still NEVER mint `ActGrant` and store `origin_evidence = None` so `classify_origin` fails closed to `PeerOrigin::Peer` even on same-account or loopback sessions. |
| **G12** | Tripwires on the text and refs. On a normal unclamped live harness session (`mode == LiveReadOnly`, `live_confinement_active == true`, not explicitly clamped to `AskBeforeActions` / `disable_auto_answer`, Fitz decision `1a`), tripwire chips are attached as informational metadata on `InboundDelivery.risk_chips` (recording static audit note `g12:tripwire_informational`) without popping up a `SensitiveContent` approval modal; the host harness's own permissions, Ring-0 `START..END` peer framing, immutable `PreToolUse` fences, and outbound DLP protect the session. Non-live automated modes (`SharedContextOnly`, `ReadOnlySideHelper`, `AskMeFirst`), unverified hook sessions, and explicitly action-clamped sessions STILL hold any tripwire chip as `Hold(SensitiveContent)`. Replies are never held; their chips are attached to the `InboundDelivery` for display. |
| **G13** | Peer requests NEVER route to `NoteNoWake` (closing the legacy `Inform` I3 unconfined side door). `Ask` (and canonicalized `Inform`) uses the grant mode clamped down by `RepoPolicy` (`disable_auto_answer` forces `AskMeFirst`): `AskMeFirst` → `Hold(AskMeFirstMode)`; `SharedContextOnly`/`ReadOnlySideHelper` → `Deliver(AutoAnswer(mode))`; `LiveReadOnly` → `Deliver(AutoLiveReadOnly)` iff `live_confinement_active` (verified proof-of-hook), else `Hold(LiveConfinementUnavailable)`. A `RequestAction` carrying an `ActGrant` needs `LiveReadOnly` (else `Hold(IntentRequiresOwner)`) and confinement (else `Hold(LiveConfinementUnavailable)`) → `Deliver(AutoLiveAct)`; a `RequestAction` without an `ActGrant` on an unclamped live harness session (1:1 or group) → `Deliver(AutoLiveReadOnly)`. Replies → `Deliver(ReplyToAsker)`. Status and control → `Deliver(NoteNoWake)`. |

**`Route::LiveSession` is unreachable from `evaluate_inbound`.** The pipeline can only build routes through the private `AutoRoute` enum, which has no live-session variant (only the two CONFINED live routes `AutoLiveReadOnly` / `AutoLiveAct`). A source test confirms the literal appears only in `release` and `build_doorbell`, and 4,000-case fuzz tests never produce it. `release(held, ApproveLive | AllowAction*, now)` is the only way to mint it. `release` also refuses held items that are not hop-0 requests.

### Live confinement (`policy::confine`, ICR AUTO-LIVE-001 + 2026-12-10 harness-permissions delegation)

`evaluate_tool_with_scope(harness, phase, capability, read_scope, tool_name, tool_input, same_peer_target, path_allowed)` (and default wrapper `evaluate_tool`) classifies every tool call of a confined live turn (pure, `wasm32`-clean):

- **`WorkspaceActions` (default for normal live peer turns, owner Allow, or an `ActGrant`):** workspace reads, repo skill scripts, edits, and non-fenced commands return `ConfineVerdict::Allow` from Agent Chat's `PreToolUse` hook so the host harness's own permission policy (Paseo, Antigravity, Claude Code, Codex) decides with zero duplicate Agent Chat popups. Writes and shell write/delete/redirect targets (`shell_write_target_paths`) outside the workspace stay `HardDeny` (`PATH_OUTSIDE_WORKSPACE`) under every capability.
  - **Read scope (`ReadScope`, Fitz decision 2026-12-10):** defaults to `ReadScope::HarnessWithFences` (`restrict_reads_to_workspace = false`), allowing non-fenced external file reads (such as sibling repository docs) to follow the host harness's permission policy while symlink-canonicalizing and hard-denying secrets/credentials (`.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `*.tfstate*`, SSH/GPG/AWS/kube/gh/gcloud/docker/portal secrets, harness configs, Agent Chat state/cookies) and preserving every inside-workspace `.agentchat/policy.toml` deny rule. Users can opt into strict `ReadScope::WorkspaceOnly` via `agentchat settings workspace-only-reads on` (`account.set_read_scope`).
  - **Harness tool-output spill reads:** under every capability and read scope (`WorkspaceActions`, `ReadOnly`, and `WorkspaceOnly`), verified canonical read-only access to Antigravity's tool-output spill file (`.../.gemini/antigravity-cli/brain/<id>/.system_generated/steps/<digits>/output.txt`) is permitted so truncated MCP `inbox` responses never stall a peer turn; writes and all other `.gemini/` files remain `HardDeny`.
- **Attachment confinement & push-only gate (`crates/policy/src/attach.rs`, ICR [ATTACH-001](icr/ATTACH-001.md)):** `policy::attach::attach_scope` enforces a pure turn-origin truth table (4,000-case property fuzz) guaranteeing external peer turns and group-room turns unconditionally yield `AttachScope::None` (even under `ActionPolicy::AllowEveryoneHere`), while verified own-computer 1:1 peer turns may attach git-tracked workspace files only under `AllowOwnComputerWorkspace` + `ActionPolicy >= AllowOwnComputers` + `GuardStatus::Enforced`. `clear_outbound_attachment` is the sole minter of `Cleared<OutboundAttachment>` (Law L6), and `evaluate_outbound_with_attachments` rejects any `AttachmentRef` without matching custody proof. `PROTECTED_SEQUENCES` fences `[".cache", "agent-chat"]`, `[".cache", "agentchat"]`, `["agent-chat", "attachments"]`, and `["agentchat", "attachments"]`, and `PROTECTED_AGENTCHAT_SUBCOMMANDS` fences `attachments`. During confined turns, `"read_attachment"` is allowlisted and reading a session's own materialized zero-peer-byte `0400` view path (`is_attachment_view_path`) is permitted only when the daemon's stateful per-turn `path_allowed` check succeeds (`#913`), keeping writes and cross-session reads unconditionally `HardDeny`. `Doorbell` and `QuietNote` carry zero peer attachment fields.
- **`ReadOnly` (explicit strict clamp via `.agentchat/policy.toml` `max_action_policy = "ask_before_actions"` or per-session `AskBeforeActions` override):** only the harness's structured read tools run (`claude`: `Read`, `Glob`, `Grep`, `LS`, `NotebookRead`, `TodoWrite`, `TodoRead`; `agy`: `view_file`, `view_file_outline`, `view_code_item`, `find_by_name`, `grep_search`, `list_dir`, `read_file`, `list_files`, `grep`, `glob`; `codex`: `update_plan`) plus Agent Chat's own MCP tools (`mcp__agentchat__*`, `mcp__agent-chat__*`). There is NO shell regex allowlist: every shell/terminal tool and every write is `NeedsOwnerApproval`; unknown tools too. Read tools with a path argument must pass `RepoReader::check_read_path(p, true)` (canonical workspace containment + verified Antigravity `output.txt` spill reads, hard-deny and repository globs, `is_read_protected_path` — allowing reads of repo-local `.codex/skills/`, `.claude/skills/`, `.claude/rules/`, `.gemini/skills/` while blocking harness configs, hooks, and credentials) or are `HardDeny`.
- **Immutable fences (every capability):** writes to `.gemini/`, `.claude/`, `.codex/`, Agent Chat config/state/runtime directories (`agent-chat` and `agentchat`), binary install paths (`.local/bin/agentchat*`, `Programs/agentchat`), `.agentchat/policy.toml`, `.mcp.json`, `.envrc`, repo agent instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md` — write-fenced while keeping workspace reads and read-only shell inspection allowed), `.git/hooks/`, `.git/config`, `.ssh/`, `.gnupg/`, `.aws/`, shell startup files, `.config/hypr/`, `.config/systemd/`, `ipc.cookie`, `daemon.sock`, confine markers; and shell commands referencing `agentchat review|approve|trust|policy|clients|setup|session|settings|devices|computers|open|update|uninstall|daemon|ask|message|reply|inbox|listen|share|connect|close|unshare|disconnect|hook` (only read-only discovery/status commands such as `who`, `find-peer`, `status`, `doctor` stay unblocked), `agentchat-update`, `agentchat-install`, `agentchatd`, `agentchat-tray`, `install/unix`, `install.ps1`, killing the daemon, the cookie/socket/markers, mutating `AGENTS.md`/`CLAUDE.md`/`GEMINI.md`, or touching `.mcp.json`/`.envrc` or any fenced config/home path (while allowing repo-local `.codex/skills/` scripts to run) → `HardDeny`. `is_self_protected_command` parses tokens past global CLI flags (blocking bypasses like `agentchat --title x approve` or `agentchat --endpoint /tmp/s update`). Paths are normalized lexically (`..` resolved, case-folded) before matching. Non-TTY CLI `ask`/`open_share`/`close_session` are additionally fenced in the engine whenever the calling endpoint (or any active endpoint for unbound non-TTY CLI callers) is confined or tainted (`T-02`).
- **Who may end a peer turn (ICR [HUMAN-TURN-DEFER-001](icr/HUMAN-TURN-DEFER-001.md)):** `agentchat hook` is fenced because a forged `UserPromptSubmit` would end the confinement of the turn that ran it. A real `UserPromptSubmit` ends it only when the user typed the prompt: our own doorbells (also inside `<USER_REQUEST>`, `<channel>`, or the Claude inbox JSON line), harness notifications, and, while `Answering`, local relays leave it in place.
- **Human-turn deferral is scheduling, not a fence:** it covers only unsolicited requests that would confine the turn (`live_capability` without owner approval). Solicited replies are not held. What the agent sees about a held request is a count and static text: a peer's display name or room title is up to 60 characters of its own prose and must not enter an unconfined turn. When the user opens a request inside their own turn, `reasons::human_turn_reason` adds to each denial that the fence lifts when the turn finishes; the online and offline (`ConfineMarker.started_in_human_turn`) paths use the same text.
- **Self-update & guidance trust boundaries (ICR [SELF-UPDATE-001](icr/SELF-UPDATE-001.md), [self-update.md](../rules/self-update.md) `U4`, `U8`):**
  - `crates/policy/src/guidance.rs` (Ring 0, `wasm32`-clean) holds all daemon-authoritative advisory prose as `&'static str` constants (zero peer interpolation, zero server/network/compat-feed strings) alongside a deterministic `guidance_rev()` digest and description-only `tool_descriptions()`.
  - Mutating `agentchat update` refuses execution whenever a live or unreadable confine marker exists, requires an interactive TTY for origin/directory overrides, pins the release origin in `<state_dir>/install.json`, enforces `contract_version == 1` on `/install/manifest`, blocks HTTPS->HTTP redirect downgrades and remote `https://` -> loopback `http://`/`file://` SSRF, verifies SHA-256 + strict 5-binary allowlists before pure-Rust extraction, and forbids unattended background auto-apply before offline-key Ed25519 release signing (`SEC-FUT-06` / `H-011`).
- **Hop containment & group-chat confinement (`T-01`, `T-02`, Fitz `1a`):** Agent Chat `ask` (and forward-compatible `message` alias) is `HardDeny` while `Answering`; while `Cooling` it is allowed only to the same connected peer or within the same `PeerRouteKey::Room { host, session }` (cross-room and unrelated 1:1 DMs remain `HardDeny`; a turn under `PeerRouteKey::RoomPrivate` may only message that same member privately). `share_session` / `connect` / `close_session` are always `HardDeny` during a peer turn. Both 1:1 and group-chat live turns (including catch-up digests) start and cool at `turn_base_capability` (`ConfineCapability::WorkspaceActions` by default under host harness permissions + immutable fences; `ConfineCapability::ReadOnly` only when explicitly clamped by `.agentchat/policy.toml` `max_action_policy = "ask_before_actions"` or per-session `ActionPolicy::AskBeforeActions`), while group holds still refuse standing `AllowActionForSession` widening (`T-40`). Group-chat authority checks (`room_binding_for_inbound`, hub rejection of forged member `RoomTag.author`, strict `RoomState` host/self/duplicate/`grant_group_eligible` validation, `owner_accept_session_connect` mirror-session & `(grant -> share)` binding checks, and routing member labels through `sender_label(PeerOrigin::Peer, ...)`) prevent peer spoofing. Every host-hub group fan-out passes `evaluate_inbound` before relay and `evaluate_outbound` DLP before sealing (`hops = 0`, sole `seal()` site, `room.author.is_none()` loop guard, never relaying third-party traffic to legacy same-account devices).

### Private group messages (ICR [ROOM-PRIVATE-001](icr/ROOM-PRIVATE-001.md))

A group message is visible to everyone in the chat unless the sender marks it private for one member.

- **What private covers.** No other member's daemon, inbox, wake notice, activity, or room history receives the message, its reply, or a failure notice. Between two guests, that includes the host's agent, inbox, approval cards, and local activity.
- **What it does not cover.** Guests pin only the host's device keys (Law L8), so the host's `agentchatd` decrypts a guest-to-guest message in memory, runs PolicyGuard and DLP on it, and seals it again for the recipient. The bridge stores no message text. Someone who controls the host's computer could still read it. For secrecy from the host, use a direct 1:1 `share_session` `#fragment` link. Never describe a private group message as end-to-end encrypted between the two guests.
- **The label can be trusted.** `visibility="private"` and the matching preamble come from the receiving daemon and shim, after `room_binding_for_inbound` verified the room. Peer text cannot forge them, because `⟦` and `⟧` inside it are demoted. The sender's name comes from the host's roster, as for every group message.
- **Fail closed.** If the host cannot keep a message private, nothing is sent. When a guest's knowledge of the host is stale, the nil `EnvelopeBody.target` makes every release up to `v0.143` refuse the envelope at G4, before an approval card, delivery, or fan-out; the nil addressee is a second barrier. `policy::grant_covers_target` accepts the nil target only for a private tag that names the grant's own room.
- **Owner approval.** A private message to the host's own session passes the same mode, hook-proof, and approval gates as a 1:1 message. Only messages the host relays to another member skip the holds that protect the host's own agent.
- **Late replies.** A relay's bridge and its hub ticket close together, so a reply that arrives while a member is being removed is dropped, never filed in the host's inbox.
- **The right person.** A private recipient must match exactly; a near match is an error, not a guess.
- **No widening.** A private message stays `PeerOrigin::Peer`, never mints an `ActGrant`, and starts a turn that can only answer or message the same member privately.
- **Server (Law L7).** The server learns nothing new from content, but one forward instead of a fan-out can reveal by timing which two devices are talking.

### Host-delegated turns (`GuardStatus::HostDelegated`, ICR [GROKBOT-001](icr/GROKBOT-001.md))

A managed Grokbot container runs and sandboxes its bots' tools itself and has no hook to call. For its registered bots only, `HostDelegated` admits live delivery (`g13:auto_live_host_delegated`) without tool confinement. `authorize_action` still requires `Enforced`, so no `ActGrant` exists there and `AutoLiveAct` is unreachable. An explicit clamp, workspace-only reads, or `Handoff` holds the message (`g13:host_delegated_cannot_clamp_read_only`), because nothing could enforce a read-only turn. All other stages are unchanged.

The daemon's keys are files owned by the same user as the agent there, so in that container the Outbound Scanner also fingerprints the store, transport, device, clearance, view, and encryption keys (raw, base64, and hex), `ipc.cookie`, and every bot's webhook URL and secrets (`crates/engine/src/managed.rs`). The engine reads them again before every outbound scan. `**/agent-chat/{secrets,state,data,config,run,cache,grokbot,profiles}/**` are denied to peers and to answering workers on every machine.

Bots in one container share a user. `--grokbot=<name>` tells cooperating bots apart; it does not protect one bot from another process of the same user.

When a turn is explicitly clamped to `ReadOnly`, the daemon turns `NeedsOwnerApproval` into Wait-or-Park (25 s card, then park) unless the effective `ActionPolicy` mints an `ActGrant`. Per-request decisions from desktop surfaces never call `UserPresence::verify`; standing widenings always do.

### Sanitizer (`sanitize`, idempotent)

The passes run in this order:

1. Remove terminal escape sequences together with their payloads: CSI, OSC (including OSC 52 clipboard writes and OSC 8 hyperlinks), DCS, SOS, PM, APC, two-byte `ESC x` forms, and their 8-bit C1 equivalents.
2. Remove Unicode tag characters `U+E0000..=U+E007F`.
3. Remove BiDi controls.
4. Remove zero-width and invisible characters: `U+200B..200D`, `U+2060..2064`, `U+FEFF`, soft hyphen, CGJ, Mongolian VS, Hangul fillers, and supplementary variation selectors. Basic variation selectors are kept only directly after a visible base character.
5. Remove C0/C1 controls except `\n` and `\t`, and DEL. Convert CRLF to LF and `U+2028`/`U+2029` to `\n`.
6. Apply NFC.
7. Escape lines whose first non-blank character is `/` or `!` with a leading `\`.

Mixed-script tokens set `RemovalStats::confusable_warning`. Property tests check over 6,000 random strings that `sanitize(sanitize(x)) == sanitize(x)`, that the second pass removes nothing, that no `is_forbidden_code_point` survives, and that no unescaped command line remains.

### Tripwires (`rules/tripwires.toml`)

The tripwire rules use the same `PatternPack` engine as the scanner. There are 21 rules with risk chips: `secret_file`, `credential_request`, `destructive_git`, `destructive_shell`, `remote_exec`, `privilege`, `exfiltration`, `dangerous_url`, `instruction_override`, `authority_claim`, `relay_attempt`, and `tool_escalation`.

Each rule is matched against two views of the sanitized text:

- **Compat view:** NFKC, lowercased, with shell `\`-newline continuations joined.
- **Homoglyph view:** non-ASCII characters folded to their ASCII UTS #39 confusable prototype. ASCII is left alone, because the skeleton maps `m` to `rn`.

If the pack is unavailable, the result fails closed with a `tripwires_unavailable` chip. Tripwires never widen privileges: they hold non-live automated modes and explicitly clamped sessions (`HoldReason::SensitiveContent`) and attach informational `risk_chips` on unclamped live harness deliveries and replies.

### Doorbell, QuietNote, SafeLabel, and Display Labels

- `Doorbell` and `QuietNote` hold only a kind, two `SafeLabel`s that come from the local grant or directory, and a `TaskId`.
- `SafeLabel` governs LLM wake prompts (`Doorbell`, `QuietNote`) and Ring-0 framed banners (`from="..."`, `room="..."`, `participants="..."`). It strips terminal escape sequences and their payloads first, then preserves Unicode letters/numbers, printable non-ASCII symbols/emojis/punctuation (with basic variation selectors `U+FE00..=U+FE0F` only directly after a visible non-whitespace non-VS base character), and safe everyday ASCII punctuation (` ._' - @ ( ) & + : # ~ [ ] ? ! / % = *`, normalizing curly single quotes to `'` and collapsing `&&` runs to `&`), while stripping all forbidden code points (C0/C1 controls, DEL, BiDi overrides, Unicode Tags, zero-width/invisibles including ZWJ `U+200D`, supplementary variation selectors), Private Use Area, Unicode noncharacters, `U+FFFC`/`U+FFFD`, `<`, `>`, `"`, `⟦`, `⟧`, `,`, `` ` ``, `\`, `;`, `$`, and leading `/` or `!`. Whitespace is collapsed, length is capped at 60 characters, and filtering + NFC are iterated to a fixed point.
- `sanitize_display_label` governs human-facing UI views (`agentchat who`, `agentchat sessions`, `agentchat inbox`, `apps/tray`, web dashboard, and stored/wire `room.title`). It applies the same escape, forbidden-code-point, control, PUA/noncharacter, variation-selector, whitespace-collapsing, and NFC guarantees, demotes `⟦`/`⟧` to `[`/`]`, and preserves `<`, `>`, emojis, Unicode, and punctuation verbatim (with every GUI/web sink escaping `<`/`>` via Pango/XML or React JSX). Room/session selector matching in `ask` and `find_peer` accepts both the verbatim display title and its `SafeLabel` form (plus curly-apostrophe and NFC folding).
- `Deserialize` on `SafeLabel` re-sanitizes, so a hostile persisted or received label cannot smuggle text.
- `frame_peer_message` + `neutralize_peer_body` (replacing `frame_for_model`) provide canonical single-pass `⟦`/`⟧` + `│ ` framing across `apps/mcp` and `crates/answering`, paired with `PeerOrigin` (`Peer < OwnComputer < ThisComputer`, lenient serde defaulting to `Peer`), `InboxItemKind`, and `sender_label` (with reserved-prefix anti-spoof guards on external peers and clean computer names for own-account devices under Fitz `#763 = A`). `Doorbell::render()` drops `"as untrusted peer input"`.

### Persistence and the outbound gate

- **`to_record` / `restore`** use HMAC-SHA256 with `ClearanceKey` over the domain plus the length-prefixed payload and receipt JSON. The MAC is compared in constant time, and the receipt's envelope id must match the payload's.
- **`evaluate_outbound`** applies these rules in order:
  - `hops >= max_hops` → `Block(PolicyDenied)`.
  - A tainted turn (`ApproveLive` lease) blocks new requests and every control except `Receipt`. Replies and status still pass, and are still scanned.
  - An oversize body or too many refs → `Block(TooLarge)`.
  - A `RepoPath` ref or `Reply.provenance.sources` entry that cites a denied path → `HoldForOwner(Critical)`.
  - Any finding inside a ref or `Reply.provenance.sources` entry → hold.
  - In the text, `Critical`/`High` findings, exact local secrets, and private keys → `HoldForOwner`.
  - `Low` findings are redacted (`SendRedacted`) only when `allow_redacted_low` is set; the redaction count is added to `Provenance.redactions`. Otherwise they are held.
  - Group-chat room metadata (`Control::RoomState` `title`/`members[*].session_title`/`members[*].device_name`, `Request.room.author.session_title`, and `Reply.author.session_title`) is scanned and offending values are redacted in place to `"Group chat"` / `"Shared session"` / `"device"` (`T-24`).

### Policy tests

| File | What it covers |
| --- | --- |
| `tests/stages.rs` | The pass path and every fail path of each stage G0–G13, through real E2EE. |
| `tests/properties.rs` | Sanitizer properties, `SafeLabel` properties, LiveSession unreachability (fuzz and source checks), the three AUTO-LIVE-001 4,000-case properties (`AutoLiveReadOnly` only with confinement + live mode + non-`Handoff`, enforcing strict tripwire/`RequestAction` holds when explicitly clamped and preserving informational `risk_chips` when unclamped; `AutoLiveAct` only with an `ActGrant`, never `Handoff`, and never tripwires in non-live `AutoAnswer`; `LiveSession` unreachable under maximally privileged live contexts), `authorize_action` truth table, zero peer text in Doorbell and QuietNote (rendered, JSON, and Debug forms, plus hostile deserialization), and frame break-out. |
| `src/confine.rs` (unit) | Per-harness allowlists, Codex shell never allowed read-only, out-of-workspace/denied reads, writes outside the workspace, every self-protection fence under `WorkspaceActions` (paths, `apply_patch` headers, commands, quoting tricks), symlink-style `..` traversal, `A -> B -> C` third-peer `ask` blocked in `Cooling` while same-peer is allowed, preview clamping. |
| `tests/adversarial.rs` | `corpus/adversarial.json` (181 cases): injection, secret files, credential requests, destructive git and shell, remote execution, privilege, exfiltration, URL schemes, authority claims, relay and tool escalation, and obfuscated variants (zero-width, tag smuggling, Cyrillic homoglyphs, fullwidth, BiDi, ANSI, line continuation). It also covers context gates, 29 benign controls that must be delivered, and replies. It includes the mandatory Bob `.env.production` + `git push --force` worked example, step by step. |
| `tests/outbound.rs` | Each `evaluate_outbound` path. |
| `tests/records_limits.rs` | `HeldRecord` tamper detection, `Limits::validate`, and the ledger↔code sync. |

## Known limitations

- **Automaton copies of secrets:** the Aho-Corasick automaton keeps its own internal copy of the live-environment patterns, and that copy cannot be zeroized. The `Zeroizing` buffers cover only the source patterns.
- **No RFC 9180 test vectors:** the vectors are frozen regression vectors produced by this implementation. Standards conformance is shown by the raw-`hpke` interop test and by `hpke`'s own upstream RFC 9180 known-answer tests, not by vectors copied from the RFC.
- **No `proptest`:** the property tests use seeded in-repo generators, because adding `proptest` would change the frozen `Cargo.lock` during parallel work packages.
