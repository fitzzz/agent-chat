---
read_when: Reviewing the ATTACH-001 push-only E2EE attachments ICR
paths: []
checks:
  - "cargo xtask contracts --check"
  - "tools/check-compat.mjs"
---
# ICR: ATTACH-001 — Push-Only End-to-End Encrypted Attachments

- **Status:** Applied (WP0/WP1 Ring-0 Pure Core & Contracts; additive, zero breaking changes).
- **Decisions & Overrides (Fitz, 2026-12-30):**
  - Strictly one-way, push-only, end-to-end encrypted file and multimedia attachments with zero protocol pull primitives and zero modal approval popups (honoring Preference #40).
  - **Zero file mutation (`T-161`):** No EXIF/metadata stripping; user files transfer byte-for-byte intact. Keep header-only `image_dims` decompression-bomb checks (`<= 16,384 px`, `<= 64 MP`). No `keep_metadata` flags.
  - **Zero redundant content-byte secret DLP (`T-162`):** No content-byte secret scanning or PDF `/FlateDecode` inflation on attachment bytes; no `allow_low_entropy`, `dlp_rule`, or `dlp_line` fields. Keep pure Ring-0 turn-origin anti-exfiltration (`policy::attach::attach_scope`), immutable secret/Agent Chat path fences, and Law L6 `Cleared<OutboundAttachment>` custody.
  - **25 MiB encrypted chunks (`T-163`):** `attach_part_plain_bytes = 26,214,384` (`25 MiB - 16 B`) so every sealed `XChaCha20-Poly1305` chunk is `<= 26,214,400` B (`25 MiB` exact).
  - **7-day max server retention + delete-on-all-consumed (`T-164` / `#889`):** `blob_ttl_s = 604,800` (7 days, matching `max_ttl_s` / `MAILBOX_TTL_S`). `CreateBlobRequest.recipient_grants` lets the server track per-recipient acks in `blob_recipients` and hard-delete immediately once all intended 1:1 or group recipients download.
  - **Archive block & Office/SQLite allow (`T-167`, `T-168`, `#912`):** Hard-block raw archive formats (`.zip`, `.tar`, `.tar.gz`, `.tgz`, `.gz`, `.7z`, `.rar`, `.xz`, `.zst`) with an explicit plain-English agent-facing error message. Allow Microsoft Office documents (`.docx`, `.xlsx`, `.pptx` OOXML and `.doc`, `.xls`, `.ppt` OLE2) via `AttachmentKind::Office` and `ViewExt::{Docx,Xlsx,Pptx,Doc,Xls,Ppt}` while distinguishing OOXML from raw/renamed ZIPs and blocking macro-enabled Office formats (`.docm`, `.xlsm`, `.pptm`, `vbaProject.bin`) behind `DEFAULT_BLOCK_OFFICE_MACROS = true`. Allow SQLite files (`SQLite format 3\0`, `.sqlite`/`.sqlite3`/`.db`, `ViewExt::Sqlite`) while keeping `agentchat.db` and credential paths protected by path fences. Keep runnable executable/installer blocking, active/encrypted PDF blocking, and inert `.txt` handling for HTML/SVG/scripts.
  - **Per-session temp view isolation (`#913`):** Zero-peer-byte `0400` ephemeral views under `.../attachments/view/<16-hex>/<at_ULID>/<02d>.<closed_ext>`, confined per endpoint and turn.
  - **Default outbound policy (`#890` / `#914`):** `AttachmentOutboundPolicy::AllowOwnComputerWorkspace` (default ON; clean human turns send files, verified own-computer 1:1 peer turns may send git-tracked workspace files when `ActionPolicy >= AllowOwnComputers`, external teammates and group chats stay unconditionally blocked during peer turns). `AttachmentOutboundPolicy::Disabled` cleanly disables outbound sends.
- **Versions:** `PROTOCOL_VERSION = 1`, `IPC_VERSION = 1`, `SERVER_API_VERSION = 1`, `MIN_REQUIRED_SHIM_EPOCH = 0`, `MIN_RECOMMENDED_SHIM_EPOCH = 1` (all unchanged); `SHIM_EPOCH` `7 -> 8`; SQLite `SCHEMA_VERSION` stays `4` (lossless `N-1` rollback); compat baseline frozen at `contracts/compat/v0.153/{ipc,server,wire}/` with `tools/check-compat.mjs` covering `wire` alongside `ipc` and `server`; zero `deny_unknown_fields` on IPC/server structs; zero additions to existing response enums.

## Additive Contract Diff

### `crates/brand`

- `SHIM_EPOCH`: `7 -> 8`. `MIN_RECOMMENDED_SHIM_EPOCH = 1`, `MIN_REQUIRED_SHIM_EPOCH = 0`.

### `crates/protocol`

- `pub const CAP_ATTACHMENTS_V1: &str = "attachments_v1";`
- Prefixed IDs: `AttachmentId` (`at_<ULID>`), `BlobId` (`bl_<ULID>`).
- `BlobSecret([u8; 32])` (`Zeroize`, `ZeroizeOnDrop`, `[REDACTED]` `Debug`, unpadded base64url JSON).
- `AttachmentKind::{Text, Image, Pdf, Audio, Video, Office, Other}` (lenient `Deserialize` -> `Other`).
- `AttachmentOutboundPolicy::{Disabled, HumanTurnOnly, AllowOwnComputerWorkspace}` (`Ord` == privilege order, Law L8; `#[default]` = `AllowOwnComputerWorkspace`).
- `AttachmentRef` (carried ONLY inside E2EE `Request`, `Reply`, `RoomHistoryEntry`; `[REDACTED]` `Debug` for `secret`).
- Additive `#[serde(default, skip_serializing_if = ...)]` fields (omitted when empty/false -> byte-identical to `v0.153`):
  - `Request.attachments: Vec<AttachmentRef>`
  - `Reply.attachments: Vec<AttachmentRef>`
  - `RoomHistoryEntry.attachments: Vec<AttachmentRef>`
  - `RoomMember.attachments_capable: bool`
  - `RepoPolicy.{disable_attachments, max_attachment_bytes, max_attachment_outbound_policy}` (tighten-only, Law L8).
- `EnvelopeHeader` and `SealedEnvelope` remain untouched.

### `crates/crypto` (`src/blob.rs`)

- Pure, `wasm32-unknown-unknown` clean, zero new dependencies:
  - `BLOB_TAG_LEN = 16`, `BLOB_PART_PLAIN_BYTES_DEFAULT = 26_214_384`, `BLOB_PART_SEALED_MAX_BYTES = 26_214_400`.
  - `BlobKeys { enc_key, fetch_token, fetch_verifier, nonce_prefix }` (`Zeroize`, `ZeroizeOnDrop`, `[REDACTED]` `Debug`) and `BlobLayout { blob, padded_size, part_size }`.
  - `derive_blob_keys`, `padded_len` (Padmé), `blob_part_count`, `expected_sealed_len`, `expected_part_plain_len`, `seal_blob_part`, `open_blob_part`, `verify_blob_fetch_token`.

### `crates/scanner` (`src/media.rs`, `src/paths.rs`)

- `DEFAULT_DENY_GLOBS` expanded with `**/agent-chat/attachments/**` and `**/agentchat/attachments/**`.
- Pure `media.rs` (`wasm32-unknown-unknown` clean, zero external deps):
  - `DEFAULT_BLOCK_OFFICE_MACROS = true`, `ViewExt` (28 closed extensions including `Docx`/`Xlsx`/`Pptx`/`Doc`/`Xls`/`Ppt`/`Sqlite`), `BlockedMediaReason`, `Sniffed`, `PdfFlags`, `scan_pdf_flags`, `sniff_bytes`, `sniff_bytes_with_policy`, header-only `image_dims`.

### `crates/policy` (`src/{attach,confine,guidance,lib,sanitize}.rs`)

- `attach.rs`: `SafeFileName`, `AttachCaller`, `AttachScope`, `AttachFacts`, `attach_scope` (pure turn-origin anti-exfiltration truth table + 4,000-case property fuzz), `OutboundAttachment` + `AttachVerdict` + sole minter `clear_outbound_attachment` (Law L6), `frame_peer_attachment` (passes 1–6 via `sanitize_attachment_text`, keeping `.patch`/`.diff` byte-faithful), `frame_attachment_list` (unforgeable `⟦ATTACHMENT ...⟧` lines after `⟦END PEER MESSAGE⟧`), `is_attachment_view_path`, inbound G7 metadata validation (`validate_inbound_attachments`), and exact plain-English archive refusal message (`ARCHIVE_BLOCKED_MESSAGE`).
- `confine.rs`: `reasons::ATTACHMENTS_BLOCKED_IN_PEER_TURN`, `"read_attachment"` MCP tool allowlist, `tool_has_attachments`, `PROTECTED_SEQUENCES` expanded with `[".cache", "agent-chat"]`, `[".cache", "agentchat"]`, `["agent-chat", "attachments"]`, `["agentchat", "attachments"]`, `"attachments"` added to `PROTECTED_AGENTCHAT_SUBCOMMANDS`, and surgical `!(path_allowed && is_attachment_view_path(p))` read guard.
- `guidance.rs`: static `LEGACY_SHIM_ATTACHMENTS_GUIDANCE`, `ATTACHMENTS_DISABLED_GUIDANCE`, `ATTACHMENTS_PEER_TURN_BLOCKED_GUIDANCE`, `TOOL_DESC_READ_ATTACHMENT`.
- `lib.rs`: 15 additive attachment `Limits` fields + `Limits::validate()` invariants; Law L6 `evaluate_outbound_with_attachments` rejecting uncleared `AttachmentRef`s; `Doorbell` and `QuietNote` remain 100% untouched.

### `crates/server-contract`, `crates/ipc-contract`, `crates/viewmodel`, `crates/presenter`

- `server-contract`: `BlobStoreInfo`, additive `ServerInfo.blobs`, `CreateBlobRequest` (with `recipient_grants`), `BlobStatus`.
- `ipc-contract`: `AttachmentInput`, lenient `AttachmentState` & `AttachmentSendState`, `AttachmentSummary`, `SentAttachmentSummary`, `ReadAttachmentParams`, `ReadAttachmentResult`, management DTOs (`AttachmentsList*`, `AttachmentsOpen*`, `AttachmentsExport*`, `AttachmentsRemove*`, `AttachmentsRevoke*`, `AccountSetAttachmentPolicyParams`), additive fields on `AskParams`/`ReplyParams`/`InboxItem`/`AskResult`/`ReplyResult`/`TicketStatusResult`/`GroupMemberSummary`/`AccountSettingsResult`, and 7 new `IpcMethod`s (`mcp.read_attachment`, `attachments.{list,open,export,remove,revoke}`, `account.set_attachment_policy`) with Law L9 `method_allowed` rules.
- `viewmodel` / `presenter`: `AttachmentSummaryView`, additive `ApprovalCard.attachments`, sanitized in `Presenter::cards()`.

## Rolling Backwards Compatibility

- **Wire:** Empty `attachments` and `false` `attachments_capable` are omitted from JSON, keeping non-attachment wire bytes byte-identical to `v0.153`.
- **IPC:** Zero `deny_unknown_fields`, zero new variants on existing response enums, `MIN_REQUIRED_SHIM_EPOCH = 0`. Un-restarted shims (`SHIM_EPOCH <= 7`) receive static `LEGACY_SHIM_ATTACHMENTS_GUIDANCE` on `InboxResult.guidance` (Invariant U4) without forced restart.
- **Server:** `ServerInfo.blobs` is omitted when disabled or on pre-`v0.154` servers; older clients ignore it cleanly.
- **Storage:** SQLite `SCHEMA_VERSION` remains `4` (zero migration bump -> lossless `N-1` rollback).
