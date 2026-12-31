//! Outbound attachment preparation, anti-exfiltration scope gate, path fences, sniffing,
//! Law L6 custody clearing, and the workspace's **SOLE `crypto::seal_blob_part` call site**
//! (Rule A12, ICR ATTACH-001).
//!
//! Honors all Fitz overrides:
//! - Zero file mutation / zero EXIF stripping (`T-161`).
//! - Zero redundant content-byte secret DLP (`T-162`).
//! - 25 MiB encrypted parts (`T-163`).
//! - Raw archives blocked with `ARCHIVE_BLOCKED_MESSAGE`; Office & SQLite allowed (`T-167`, `T-168`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use agentchat_crypto::{
    BLOB_TAG_LEN, BlobLayout, blob_part_count, derive_blob_keys, expected_part_plain_len,
    padded_len,
};
use agentchat_ipc_contract::{
    AttachmentInput, AttachmentSendState, CAP_ATTACHMENTS_V1, ClientKind, SentAttachmentSummary,
};
use agentchat_policy::attach::{
    ATTACHMENTS_DISABLED_MESSAGE, AttachCaller, AttachFacts, AttachScope, AttachVerdict,
    DENIED_PATH_MESSAGE, OutboundAttachment, OutboundAttachmentInput, SCOPE_DENIED_MESSAGE,
    attach_scope, clear_outbound_attachment,
};
use agentchat_policy::confine::{is_external_read_protected_path, is_self_protected_path};
use agentchat_policy::{Cleared, GuardStatus};
use agentchat_ports::{SharedSessionRecord, VaultError};
use agentchat_protocol::{
    ActionPolicy, AttachmentKind, AttachmentOutboundPolicy, AttachmentRef, B64, BlobSecret,
    GrantId, RepoPolicy,
};
use agentchat_scanner::{
    BlockedMediaReason, PathPolicy, Scanner, image_dims, scan_pdf_flags, sniff_bytes,
};
use agentchat_server_contract::BlobStoreInfo;
use sha2::{Digest as _, Sha256};

use super::jobs::PendingBlobUpload;
use crate::engine::{Caller, Engine, EngineError, PRIVATE_CAPS_WAIT_MS};

/// Minimum interval between 1:1 `SessionConnect` capability refreshes before failing closed.
const ATTACH_CAPS_REFRESH_S: u64 = 60;

/// Prepared, policy-cleared, encrypted outbound attachments ready for upload (or already in the
/// local vault for same-PC `ThisComputer` loopback).
#[derive(Debug)]
pub(crate) struct PreparedOutboundAttachments {
    pub refs: Vec<AttachmentRef>,
    pub cleared: Vec<Cleared<OutboundAttachment>>,
    pub pending_blobs: Vec<PendingBlobUpload>,
    pub summaries: Vec<SentAttachmentSummary>,
}

/// Extracts the effective lowercase extension, preserving compound archive suffixes such as
/// `.tar.gz`, `.tar.xz`, `.tar.zst`, `.tar.bz2` so archive sniffing catches them deterministically.
fn extract_effective_ext(path: &Path) -> String {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return String::new();
    };
    let lower = name.to_ascii_lowercase();
    for compound in ["tar.gz", "tar.xz", "tar.zst", "tar.bz2"] {
        if lower.ends_with(&format!(".{compound}")) {
            return compound.to_string();
        }
    }
    path.extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default()
}

fn map_vault_stage_error(err: VaultError, max_file_bytes: u64) -> EngineError {
    match err {
        VaultError::EmptyFile => {
            EngineError::Invalid(agentchat_policy::attach::EMPTY_FILE_MESSAGE.to_string())
        }
        VaultError::TooLarge { .. } => {
            let _ = max_file_bytes;
            EngineError::Invalid(agentchat_policy::attach::FILE_TOO_LARGE_MESSAGE.to_string())
        }
        VaultError::InvalidPath(msg) => EngineError::Invalid(msg),
        VaultError::NotFound(msg) => {
            EngineError::NotFound(format!("attachment file not found: {msg}"))
        }
        VaultError::PermissionDenied(msg) => EngineError::Forbidden(msg),
        other => EngineError::Unavailable(format!("failed to stage attachment: {other}")),
    }
}

fn is_git_tracked(repo_root: &Path, target: &Path) -> bool {
    if !repo_root.join(".git").exists() {
        // Non-git workspace (e.g. hermetic temp workspace): workspace jail already enforced.
        return true;
    }
    let Ok(rel) = target.strip_prefix(repo_root) else {
        return false;
    };
    std::process::Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["ls-files", "--error-unmatch", "--"])
        .arg(rel)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Converts an absolute OS path (`/home/fitz/foo.md` or `C:\Users\fitz\foo.md`) into a
/// slash-separated relative form (`home/fitz/foo.md`) for [`Scanner::path_is_denied`], which
/// expects repo-relative paths and rejects leading `/` or drive prefixes. UNC paths (`\\...`,
/// `//...`) are rejected outright (`None`).
fn to_scanner_rel_path(candidate: &str) -> Option<String> {
    if candidate.is_empty()
        || candidate.starts_with("\\\\")
        || candidate.starts_with("//")
        || candidate.contains('\0')
    {
        return None;
    }
    let unified = candidate.replace('\\', "/");
    let bytes = unified.as_bytes();
    let stripped = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'/'
    {
        &unified[3..]
    } else if let Some(rest) = unified.strip_prefix('/') {
        rest
    } else {
        unified.as_str()
    };
    if stripped.is_empty() {
        return None;
    }
    Some(stripped.to_string())
}

fn path_denied_by_fences(
    raw: &str,
    canonical: &str,
    scanner: &Scanner,
    extra_scanner: Option<&Scanner>,
) -> bool {
    for candidate in [raw, canonical] {
        if is_self_protected_path(candidate) || is_external_read_protected_path(candidate) {
            return true;
        }
        let Some(rel) = to_scanner_rel_path(candidate) else {
            return true;
        };
        if scanner.path_is_denied(&rel) || extra_scanner.is_some_and(|s| s.path_is_denied(&rel)) {
            return true;
        }
    }
    false
}

impl Engine {
    /// Computes the Ring-0 [`AttachScope`] for `caller` independently of harness hooks.
    pub(crate) async fn evaluate_attach_scope(
        &self,
        caller: &Caller,
        session_hint: Option<&SharedSessionRecord>,
        target_is_room: bool,
    ) -> (AttachScope, Option<RepoPolicy>, Option<SharedSessionRecord>) {
        let now = self.now();
        let attach_caller = match caller.kind {
            ClientKind::Shell | ClientKind::View | ClientKind::Popup => {
                AttachCaller::LocalHumanSurface
            }
            ClientKind::Cli if caller.tty => AttachCaller::LocalHumanTtyCli,
            ClientKind::Cli => AttachCaller::NonTtyCli,
            ClientKind::McpShim => AttachCaller::McpShim,
            ClientKind::Hook => AttachCaller::Hook,
        };

        let resolved_session = if let Some(s) = session_hint {
            Some(s.clone())
        } else if let Some(ep) = caller.endpoint.as_ref() {
            self.inner
                .store
                .list_shared_sessions()
                .await
                .unwrap_or_default()
                .into_iter()
                .find(|s| !s.stopped && s.endpoint == *ep)
        } else {
            None
        };

        let repo_policy = resolved_session
            .as_ref()
            .and_then(|s| self.repo_policy_fail_closed(s));

        let effective_action_policy = match &resolved_session {
            Some(s) => self.effective_action_policy(s),
            None => {
                if self.state().allow_own_computer_actions {
                    ActionPolicy::AllowOwnComputers
                } else {
                    ActionPolicy::AskBeforeActions
                }
            }
        };

        let guard = match caller.endpoint.as_ref() {
            Some(ep) => self.guard_status(ep),
            None => GuardStatus::Unverified,
        };
        let confined_turn = caller
            .endpoint
            .as_ref()
            .and_then(|ep| self.confined_turn(ep));
        let in_confined_turn = confined_turn.is_some();
        let in_tainted_turn = caller
            .endpoint
            .as_ref()
            .is_some_and(|ep| self.active_lease(ep).is_some());
        let peer_widening_fence_armed = caller
            .endpoint
            .as_ref()
            .is_some_and(|ep| self.has_peer_widening_fence(ep, now));
        let has_active_delegated_turn = self.has_active_delegated_turn();
        let is_group_room_turn =
            target_is_room || confined_turn.as_ref().is_some_and(|t| t.is_room());

        let turn_origin = match &confined_turn {
            Some(turn) if !turn.is_room() => Some(
                self.classify_origin(&turn.peer, turn.origin_evidence.as_ref())
                    .await,
            ),
            _ => None,
        };

        let (outbound_policy, seconds_since_last_peer_content) = {
            let st = self.state();
            let secs = caller
                .endpoint
                .as_ref()
                .and_then(|ep| st.last_peer_content_at.get(ep).copied())
                .map(|ts| now.as_millis().saturating_sub(ts.as_millis()) / 1_000);
            (st.attachment_outbound_policy, secs)
        };

        let facts = AttachFacts {
            caller: attach_caller,
            guard,
            outbound_policy,
            repo_disable_attachments: repo_policy.as_ref().is_some_and(|r| r.disable_attachments),
            repo_max_outbound_policy: repo_policy
                .as_ref()
                .and_then(|r| r.max_attachment_outbound_policy),
            effective_action_policy,
            in_confined_turn,
            in_tainted_turn,
            peer_widening_fence_armed,
            has_active_delegated_turn,
            is_group_room_turn,
            turn_origin,
            seconds_since_last_peer_content,
            unhooked_quiet_s: self.limits().attach_unhooked_quiet_s,
        };
        (attach_scope(&facts), repo_policy, resolved_session)
    }

    /// Evaluates [`AttachScope`] and converts `AttachScope::None` into the exact plain-English
    /// `EngineError::Forbidden` message (`ATTACHMENTS_DISABLED_MESSAGE` or `SCOPE_DENIED_MESSAGE`).
    pub(crate) async fn require_attach_scope(
        &self,
        caller: &Caller,
        session_hint: Option<&SharedSessionRecord>,
        target_is_room: bool,
    ) -> Result<(AttachScope, Option<RepoPolicy>, Option<SharedSessionRecord>), EngineError> {
        let (scope, repo_policy, session) = self
            .evaluate_attach_scope(caller, session_hint, target_is_room)
            .await;
        if scope == AttachScope::None {
            let outbound_policy = self.state().attachment_outbound_policy;
            let disabled = outbound_policy == AttachmentOutboundPolicy::Disabled
                || repo_policy.as_ref().is_some_and(|r| {
                    r.disable_attachments
                        || r.max_attachment_outbound_policy
                            == Some(AttachmentOutboundPolicy::Disabled)
                });
            let msg = if disabled {
                ATTACHMENTS_DISABLED_MESSAGE
            } else {
                SCOPE_DENIED_MESSAGE
            };
            return Err(EngineError::Forbidden(msg.to_string()));
        }
        Ok((scope, repo_policy, session))
    }

    /// Checks whether the remote peer on `grant` advertises `CAP_ATTACHMENTS_V1`. Performs at most
    /// one 60 s-rate-limited `SessionConnect` capability refresh if stale before failing closed.
    pub(crate) async fn check_peer_attachments_cap(
        &self,
        grant: &GrantId,
        is_local_loopback: bool,
    ) -> Result<(), EngineError> {
        if is_local_loopback {
            return Ok(());
        }
        let has_cap = || {
            self.state()
                .peer_grant_caps
                .get(grant)
                .is_some_and(|c| c.contains(CAP_ATTACHMENTS_V1))
        };
        if has_cap() {
            return Ok(());
        }

        let now = self.now();
        let (should_refresh, start_rev) = {
            let mut st = self.state();
            let recently = st
                .attach_caps_refresh_at
                .get(grant)
                .is_some_and(|at| now < at.saturating_add_secs(ATTACH_CAPS_REFRESH_S));
            let rev = st.peer_grant_caps_rev.get(grant).copied().unwrap_or(0);
            if !recently {
                st.attach_caps_refresh_at.insert(grant.clone(), now);
                (true, rev)
            } else {
                (false, rev)
            }
        };

        if should_refresh {
            self.reannounce_room_caps_for_grant(grant).await;
            let _ = self
                .wait_until(PRIVATE_CAPS_WAIT_MS, |e| {
                    let st = e.state();
                    let new_rev = st.peer_grant_caps_rev.get(grant).copied().unwrap_or(0);
                    (new_rev != start_rev).then_some(())
                })
                .await;
            if has_cap() {
                return Ok(());
            }
        }

        Err(EngineError::Unavailable(
            "Peer's Agent Chat does not support file attachments yet; ask them to run `agentchat update`."
                .to_string(),
        ))
    }

    /// Checks whether the remote blob store is advertised before staging/uploading.
    /// Same-PC `ThisComputer` loopback bypasses the server blob store completely.
    pub(crate) async fn check_blob_store_available(
        &self,
        is_local_loopback: bool,
    ) -> Result<Option<BlobStoreInfo>, EngineError> {
        if is_local_loopback {
            return Ok(None);
        }
        let info = self.inner.blobs.info().await.ok_or_else(|| {
            EngineError::Unavailable(
                "Encrypted file attachments are not enabled on the connected server.".to_string(),
            )
        })?;
        Ok(Some(info))
    }

    /// Resolves a caller-supplied path against the calling endpoint's verified `EndpointSummary.cwd`.
    async fn resolve_attachment_path(
        &self,
        caller: &Caller,
        raw: &str,
    ) -> Result<PathBuf, EngineError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(EngineError::Invalid(
                "attachment path must not be empty".to_string(),
            ));
        }
        if trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
            || trimmed.starts_with("file://")
        {
            return Err(EngineError::Invalid(
                "attachment path must be a local file path, not a URL".to_string(),
            ));
        }
        let candidate = PathBuf::from(trimmed);
        if candidate.is_absolute() {
            return Ok(candidate);
        }
        if let Some(ep) = caller.endpoint.as_ref() {
            let summaries = self.inner.endpoints.cached_list().await;
            let cwd = summaries
                .into_iter()
                .find(|s| &s.id == ep)
                .and_then(|s| s.cwd);
            let cwd = match cwd {
                Some(c) => Some(c),
                None => self
                    .inner
                    .endpoints
                    .list()
                    .await
                    .into_iter()
                    .find(|s| &s.id == ep)
                    .and_then(|s| s.cwd),
            };
            if let Some(base) = cwd {
                return Ok(base.join(candidate));
            }
            return Err(EngineError::Invalid(
                "relative attachment path requires an active session working directory; pass an absolute path"
                    .to_string(),
            ));
        }
        if caller.kind == ClientKind::Cli
            && caller.tty
            && let Ok(cwd) = std::env::current_dir()
        {
            return Ok(cwd.join(candidate));
        }
        Err(EngineError::Invalid(
            "relative attachment path cannot be resolved without a working directory".to_string(),
        ))
    }

    /// Atomic batch preflight, staging, sniffing, Law L6 custody clearing, Padmé padding, and
    /// STREAM AEAD sealing (**SOLE `seal_blob_part` call site, Rule A12**).
    #[allow(
        clippy::too_many_arguments,
        reason = "outbound attachment preparation takes caller, inputs, scope, policy, session, blob info, and loopback flag"
    )]
    pub(crate) async fn prepare_outbound_attachments(
        &self,
        caller: &Caller,
        inputs: &[AttachmentInput],
        scope: AttachScope,
        repo_policy: Option<&RepoPolicy>,
        session_record: Option<&SharedSessionRecord>,
        blob_info: Option<&BlobStoreInfo>,
        is_local_loopback: bool,
    ) -> Result<PreparedOutboundAttachments, EngineError> {
        let limits = self.limits();
        if inputs.len() > usize::from(limits.attach_max_per_message) {
            return Err(EngineError::Invalid(format!(
                "too many attachments: maximum is {} files per message",
                limits.attach_max_per_message
            )));
        }

        let max_file_bytes = limits.attach_max_file_bytes.min(
            repo_policy
                .and_then(|r| r.max_attachment_bytes)
                .unwrap_or(u64::MAX),
        );
        let max_message_bytes = limits.attach_max_message_bytes;
        let outbound_policy = self.state().attachment_outbound_policy;
        let scanner = self.current_scanner();
        let extra_scanner = repo_policy.and_then(|rp| {
            if rp.extra_denied_globs.is_empty() {
                None
            } else {
                Scanner::with_default_rules(
                    &[],
                    PathPolicy {
                        shared_roots: Vec::new(),
                        deny_globs: rp.extra_denied_globs.clone(),
                    },
                    self.inner.identity.scanner_salt,
                )
                .ok()
            }
        });

        // Workspace jail preparation when `AttachScope::Workspace`.
        let workspace_root: Option<PathBuf> = if scope == AttachScope::Workspace {
            let from_session = session_record.and_then(|s| s.repo_root.clone());
            let from_ep = if from_session.is_none()
                && let Some(ep) = caller.endpoint.as_ref()
            {
                self.inner
                    .endpoints
                    .cached_list()
                    .await
                    .into_iter()
                    .find(|s| &s.id == ep)
                    .and_then(|s| s.repo_root.or(s.cwd))
            } else {
                None
            };
            let root = from_session.or(from_ep).ok_or_else(|| {
                EngineError::Forbidden(
                    "workspace-scoped attachment requires an active repository workspace"
                        .to_string(),
                )
            })?;
            Some(std::fs::canonicalize(&root).unwrap_or(root))
        } else {
            None
        };
        let workspace_reader = if scope == AttachScope::Workspace {
            session_record.map(|s| {
                let mut own = s.clone();
                own.shared_paths = vec![".".to_string()];
                self.repo_access(&own).reader
            })
        } else {
            None
        };

        // Phase 1: Atomic batch preflight — resolve, dedup, fence, stage, sniff, and clear ALL
        // files before sealing or touching the network.
        struct StagedCleared {
            staged: agentchat_ports::StagedFile,
            cleared: Cleared<OutboundAttachment>,
            view_ext: agentchat_scanner::ViewExt,
        }

        let mut seen_canonical: BTreeSet<PathBuf> = BTreeSet::new();
        let mut staged_items: Vec<StagedCleared> = Vec::with_capacity(inputs.len());
        let mut total_bytes: u64 = 0;
        let now = self.now();
        let dummy_env = self.inner.ids.envelope();

        for input in inputs {
            let resolved = self.resolve_attachment_path(caller, &input.path).await?;
            let canonical = std::fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());

            // Deduplicate identical canonical source paths within one send.
            if !seen_canonical.insert(canonical.clone()) {
                continue;
            }

            let raw_str = resolved.to_string_lossy();
            let canon_str = canonical.to_string_lossy();
            let path_denied =
                path_denied_by_fences(&raw_str, &canon_str, &scanner, extra_scanner.as_ref());
            if path_denied {
                return Err(EngineError::Forbidden(DENIED_PATH_MESSAGE.to_string()));
            }

            if scope == AttachScope::Workspace {
                let Some(root) = workspace_root.as_ref() else {
                    return Err(EngineError::Forbidden(SCOPE_DENIED_MESSAGE.to_string()));
                };
                let inside_root = canonical.starts_with(root);
                let reader_ok = workspace_reader
                    .as_ref()
                    .is_none_or(|r| r.check_path(&canon_str));
                let git_ok = is_git_tracked(root, &canonical);
                if !inside_root || !reader_ok || !git_ok {
                    return Err(EngineError::Forbidden(
                        "Only git-tracked files inside the active workspace may be attached in this scope."
                            .to_string(),
                    ));
                }
            }

            let staged = self
                .inner
                .vault
                .stage_source(&resolved, max_file_bytes)
                .await
                .map_err(|e| map_vault_stage_error(e, max_file_bytes))?;

            total_bytes = total_bytes.saturating_add(staged.size());
            if total_bytes > max_message_bytes {
                return Err(EngineError::Invalid(format!(
                    "combined attachment size exceeds the {} MiB per-message limit",
                    max_message_bytes / (1024 * 1024)
                )));
            }

            let ext = extract_effective_ext(&resolved);
            let head = staged.head();

            // Check UTF-8 & line count for text-sized files without mutating bytes (`T-161`).
            let (is_valid_utf8, line_count) =
                if staged.size() <= super::TEXT_UTF8_SCAN_MAX_BYTES && !head.contains(&0) {
                    if staged.size() <= head.len() as u64 {
                        match std::str::from_utf8(head) {
                            Ok(s) => (
                                true,
                                Some(u32::try_from(s.lines().count()).unwrap_or(u32::MAX)),
                            ),
                            Err(_) => (false, None),
                        }
                    } else {
                        // Read full bounded <= 8 MiB text to verify full UTF-8 and zero NULs.
                        let len = usize::try_from(staged.size()).unwrap_or(0);
                        match staged.read_range(0, len) {
                            Ok(full) if !full.contains(&0) => match std::str::from_utf8(&full) {
                                Ok(s) => (
                                    true,
                                    Some(u32::try_from(s.lines().count()).unwrap_or(u32::MAX)),
                                ),
                                Err(_) => (false, None),
                            },
                            _ => (false, None),
                        }
                    }
                } else {
                    (false, None)
                };

            let mut sniffed = sniff_bytes(head, &ext, is_valid_utf8);

            // For PDFs larger than the 64 KiB head, inspect the full staged document for
            // `/Encrypt` and active tokens (`/JS`, `/Launch`, `/OpenAction`, etc.).
            if !sniffed.forbidden
                && sniffed.kind == AttachmentKind::Pdf
                && staged.size() > head.len() as u64
            {
                let len = usize::try_from(staged.size()).unwrap_or(0);
                if let Ok(full_pdf) = staged.read_range(0, len) {
                    let flags = scan_pdf_flags(&full_pdf);
                    if flags.encrypted {
                        sniffed.forbidden = true;
                        sniffed.block_reason = Some(BlockedMediaReason::EncryptedPdf);
                        sniffed.pdf_encrypted = true;
                    } else if flags.active_content {
                        sniffed.forbidden = true;
                        sniffed.block_reason = Some(BlockedMediaReason::ActivePdf);
                        sniffed.pdf_active_content = true;
                    }
                }
            }

            let dims = if sniffed.kind == AttachmentKind::Image {
                image_dims(head)
            } else {
                None
            };

            let raw_name = resolved
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("attachment");

            // Scan filename & caption metadata with Outbound Scanner (zero content-byte DLP `T-162`).
            if scanner.path_is_denied(raw_name) || scanner.scan(raw_name).worst_severity().is_some()
            {
                return Err(EngineError::Forbidden(DENIED_PATH_MESSAGE.to_string()));
            }
            if let Some(cap) = input.caption.as_deref()
                && scanner.scan(cap).worst_severity().is_some()
            {
                return Err(EngineError::Invalid(
                    "attachment caption contains a secret and cannot be sent".to_string(),
                ));
            }

            let verdict = clear_outbound_attachment(&OutboundAttachmentInput {
                envelope_id: &dummy_env,
                now,
                scope,
                outbound_policy,
                raw_name,
                caption: input.caption.as_deref(),
                size: staged.size(),
                sha256: *staged.sha256(),
                sniffed,
                dims,
                line_count: if sniffed.kind == AttachmentKind::Text {
                    line_count
                } else {
                    None
                },
                limits,
                repo_policy,
                path_is_denied: false,
            });

            let cleared = match verdict {
                AttachVerdict::Clear(c) => c,
                AttachVerdict::Block { message, .. } => {
                    if message == ATTACHMENTS_DISABLED_MESSAGE
                        || message == SCOPE_DENIED_MESSAGE
                        || message == DENIED_PATH_MESSAGE
                    {
                        return Err(EngineError::Forbidden(message.to_string()));
                    }
                    return Err(EngineError::Invalid(message.to_string()));
                }
            };

            let view_ext = cleared.get().view_ext();
            staged_items.push(StagedCleared {
                staged,
                cleared,
                view_ext,
            });
        }

        // Phase 2: Derive BlobSecret + BlobKeys, Padmé-pad, and seal <= 25 MiB STREAM AEAD parts
        // via the workspace's SOLE `agentchat_crypto::seal_blob_part` call site (Rule A12!).
        let part_plain_bytes = match blob_info {
            Some(info) => limits
                .attach_part_plain_bytes
                .min(info.part_bytes.saturating_sub(BLOB_TAG_LEN as u32).max(1)),
            None => limits.attach_part_plain_bytes,
        };
        let ttl_s = blob_info.map_or(limits.blob_ttl_s, |i| i.ttl_s.min(limits.blob_ttl_s));
        let expires_at = now.saturating_add_secs(u64::from(ttl_s));

        let mut refs = Vec::with_capacity(staged_items.len());
        let mut cleared_out = Vec::with_capacity(staged_items.len());
        let mut pending_blobs = Vec::with_capacity(staged_items.len());
        let mut summaries = Vec::with_capacity(staged_items.len());

        for item in staged_items {
            let att_id = self.inner.ids.attachment();
            let blob_id = self.inner.ids.blob();
            let secret = BlobSecret::from_bytes(self.inner.ids.bytes32());
            let keys = derive_blob_keys(&secret, &blob_id);

            let plain_size = item.staged.size();
            let padded_size = padded_len(plain_size);
            let layout = BlobLayout {
                blob: blob_id.clone(),
                padded_size,
                part_size: part_plain_bytes,
            };
            let part_count = blob_part_count(&layout);

            let mut sealed_hasher = Sha256::new();
            let mut part_sha256s: Vec<B64> = Vec::with_capacity(part_count as usize);
            let mut loopback_parts: Vec<Vec<u8>> = if is_local_loopback {
                Vec::with_capacity(part_count as usize)
            } else {
                Vec::new()
            };

            for part_idx in 0..part_count {
                let expected_plain =
                    expected_part_plain_len(&layout, part_idx).ok_or_else(|| {
                        EngineError::Internal("blob part layout overflow".to_string())
                    })?;
                let offset = u64::from(part_idx).saturating_mul(u64::from(part_plain_bytes));
                let mut plain_chunk = if offset < plain_size {
                    let avail = plain_size.saturating_sub(offset).min(expected_plain as u64);
                    let len = usize::try_from(avail).map_err(|_| {
                        EngineError::Internal("blob chunk size overflow".to_string())
                    })?;
                    item.staged
                        .read_range(offset, len)
                        .map_err(|e| EngineError::Internal(format!("read staged chunk: {e}")))?
                } else {
                    Vec::new()
                };
                if plain_chunk.len() < expected_plain {
                    plain_chunk.resize(expected_plain, 0u8);
                }

                // SOLE authorized `seal_blob_part` call site in the workspace (Rule A12).
                let sealed_ct =
                    agentchat_crypto::seal_blob_part(&keys, &layout, part_idx, &plain_chunk)
                        .map_err(|e| EngineError::Internal(format!("seal blob part: {e}")))?;
                let part_digest: [u8; 32] = Sha256::digest(&sealed_ct).into();
                sealed_hasher.update(&sealed_ct);
                part_sha256s.push(B64(part_digest.to_vec()));

                if is_local_loopback {
                    loopback_parts.push(sealed_ct);
                } else {
                    self.inner
                        .vault
                        .save_outbound_part(&blob_id, part_idx, &sealed_ct)
                        .await
                        .map_err(|e| {
                            EngineError::Unavailable(format!("save outbound blob part: {e}"))
                        })?;
                }
            }

            if is_local_loopback {
                self.inner
                    .vault
                    .store_received_sealed(&att_id, &loopback_parts)
                    .await
                    .map_err(|e| {
                        EngineError::Unavailable(format!("store loopback sealed blob: {e}"))
                    })?;
            }

            let sealed_sha256: [u8; 32] = sealed_hasher.finalize().into();
            let cleared_meta = item.cleared.get();
            let att_ref = AttachmentRef {
                id: att_id.clone(),
                blob: blob_id.clone(),
                secret: secret.clone(),
                name: cleared_meta.name().as_str().to_string(),
                mime: cleared_meta.mime().to_string(),
                kind: cleared_meta.kind(),
                size: plain_size,
                padded_size,
                part_size: part_plain_bytes,
                sha256: B64(cleared_meta.sha256().to_vec()),
                sealed_sha256: B64(sealed_sha256.to_vec()),
                expires_at,
                dims: cleared_meta.dims(),
                line_count: cleared_meta.line_count(),
                caption: cleared_meta.caption().map(str::to_string),
            };
            let summary = SentAttachmentSummary {
                id: att_id.clone(),
                name: cleared_meta.name().as_str().to_string(),
                kind: cleared_meta.kind(),
                size_bytes: plain_size,
                state: if is_local_loopback {
                    AttachmentSendState::Sent
                } else {
                    AttachmentSendState::Uploading
                },
                reason: None,
            };
            pending_blobs.push(PendingBlobUpload {
                attachment_id: att_id,
                blob: blob_id,
                secret,
                name: cleared_meta.name().as_str().to_string(),
                kind: cleared_meta.kind(),
                mime: cleared_meta.mime().to_string(),
                view_ext: item.view_ext.as_str().to_string(),
                active_markup: cleared_meta.active_markup(),
                size: plain_size,
                padded_size,
                part_size: part_plain_bytes,
                part_count,
                sha256: B64(cleared_meta.sha256().to_vec()),
                sealed_sha256: B64(sealed_sha256.to_vec()),
                part_sha256s,
                dims: cleared_meta.dims(),
                line_count: cleared_meta.line_count(),
                caption: cleared_meta.caption().map(str::to_string),
                uploaded_parts: BTreeSet::new(),
                completed: false,
                expires_at,
            });
            refs.push(att_ref);
            cleared_out.push(item.cleared);
            summaries.push(summary);
        }

        // Verify serialized AttachmentRef metadata won't exceed max_body_bytes.
        let est_refs_bytes = serde_json::to_vec(&refs).map_or(usize::MAX, |v| v.len());
        if est_refs_bytes >= limits.max_body_bytes as usize {
            for b in &pending_blobs {
                let _ = self.inner.vault.delete_outbound_parts(&b.blob).await;
            }
            return Err(EngineError::Invalid(
                "attachment metadata exceeds envelope size limit; send fewer files per message"
                    .to_string(),
            ));
        }

        Ok(PreparedOutboundAttachments {
            refs,
            cleared: cleared_out,
            pending_blobs,
            summaries,
        })
    }
}
