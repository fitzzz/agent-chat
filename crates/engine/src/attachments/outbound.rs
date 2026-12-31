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

/// Validates UTF-8 and zero NUL bytes across the entire staged file in 256 KiB chunks (up to
/// `attach_max_file_bytes` = 64 MiB, Opus P1-6), counting lines identically to `str::lines()`.
fn validate_staged_utf8(staged: &agentchat_ports::StagedFile) -> (bool, Option<u32>) {
    const CHUNK_BYTES: usize = 256 * 1024;
    let total = staged.size();
    let head = staged.head();
    if total == 0 || head.contains(&0) {
        return (false, None);
    }
    if total <= head.len() as u64 {
        return match std::str::from_utf8(head) {
            Ok(s) => (
                true,
                Some(u32::try_from(s.lines().count()).unwrap_or(u32::MAX)),
            ),
            Err(_) => (false, None),
        };
    }

    let mut offset: u64 = 0;
    let mut carry: Vec<u8> = Vec::with_capacity(4);
    let mut newlines: u64 = 0;
    let mut last_byte: u8 = 0;

    while offset < total {
        let to_read = usize::try_from((total - offset).min(CHUNK_BYTES as u64)).unwrap_or(0);
        let Ok(chunk) = staged.read_range(offset, to_read) else {
            return (false, None);
        };
        if chunk.is_empty() || chunk.contains(&0) {
            return (false, None);
        }
        offset = offset.saturating_add(chunk.len() as u64);
        last_byte = *chunk.last().unwrap_or(&0);

        let slice_buf;
        let data: &[u8] = if carry.is_empty() {
            &chunk
        } else {
            let mut combined = Vec::with_capacity(carry.len() + chunk.len());
            combined.extend_from_slice(&carry);
            combined.extend_from_slice(&chunk);
            carry.clear();
            slice_buf = combined;
            &slice_buf
        };

        match std::str::from_utf8(data) {
            Ok(valid) => {
                newlines =
                    newlines.saturating_add(valid.bytes().filter(|&b| b == b'\n').count() as u64);
            }
            Err(err) => {
                if err.error_len().is_some() || offset >= total {
                    return (false, None);
                }
                let valid_len = err.valid_up_to();
                let valid = &data[..valid_len];
                newlines =
                    newlines.saturating_add(valid.iter().filter(|&&b| b == b'\n').count() as u64);
                carry.extend_from_slice(&data[valid_len..]);
            }
        }
    }
    if !carry.is_empty() {
        return (false, None);
    }
    let line_count = if last_byte == b'\n' {
        newlines
    } else {
        newlines.saturating_add(1)
    };
    (true, Some(u32::try_from(line_count).unwrap_or(u32::MAX)))
}

fn is_git_tracked(repo_root: &Path, target: &Path) -> bool {
    if !repo_root.join(".git").exists() {
        return false;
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

        let base_action_policy = match &resolved_session {
            Some(s) => self.effective_action_policy(s),
            None => {
                if self.state().allow_own_computer_actions {
                    ActionPolicy::AllowOwnComputers
                } else {
                    ActionPolicy::AskBeforeActions
                }
            }
        };
        // Law L8 / Opus P2-2: intersect with `.agentchat/policy.toml` `max_action_policy`.
        let effective_action_policy = repo_policy
            .as_ref()
            .and_then(|rp| rp.max_action_policy)
            .map_or(base_action_policy, |cap| base_action_policy.min(cap));

        let guard = match caller.endpoint.as_ref() {
            Some(ep) => self.guard_status(ep),
            None => GuardStatus::Unverified,
        };
        if guard == GuardStatus::HostDelegated
            && let Some(ep) = caller.endpoint.as_ref()
        {
            self.maybe_release_expired_delegated_cooling(ep).await;
        }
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
        let peer_influenced_since_human_prompt = caller
            .endpoint
            .as_ref()
            .is_some_and(|ep| self.is_peer_influenced(ep));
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
            peer_influenced_since_human_prompt,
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
            let canon_root = std::fs::canonicalize(&root).unwrap_or(root);
            let normalized_root =
                super::strip_windows_verbatim_drive(&canon_root.to_string_lossy()).to_string();
            Some(PathBuf::from(normalized_root))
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
            let canonical_raw =
                std::fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
            // Strip Windows verbatim drive prefix (`\\?\C:\...` -> `C:\...`) ONLY on the
            // canonicalized path (never on raw untrusted caller input — Opus P0-4 / Neon P0-1).
            let canonical = PathBuf::from(super::strip_windows_verbatim_drive(
                &canonical_raw.to_string_lossy(),
            ));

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

            // Capture opaque `(dev, ino)` identity of the vetted canonical path before opening
            // via Ring-1 `PrivateFs::path_file_identity` so any parent-directory symlink swap
            // between fence and open is caught (Law L1 / Opus P1-1).
            let pre_open_dev_ino = self.inner.platform.fs.path_file_identity(&canonical);

            // Stage from `&canonical` (NOT `&resolved`) to close parent-symlink TOCTOU (Opus P1-1).
            let staged = self
                .inner
                .vault
                .stage_source(&canonical, max_file_bytes)
                .await
                .map_err(|e| map_vault_stage_error(e, max_file_bytes))?;

            // Re-verify the opened handle's kernel identity against the fenced canonical path.
            let opened_id = staged.source_identity();
            if let (Some(expected), Some(actual)) = (pre_open_dev_ino, opened_id.dev_ino)
                && expected != actual
            {
                return Err(EngineError::Forbidden(DENIED_PATH_MESSAGE.to_string()));
            }
            if let Some(real_path) = opened_id.real_path.as_ref() {
                let real_norm = PathBuf::from(super::strip_windows_verbatim_drive(
                    &real_path.to_string_lossy(),
                ));
                let real_str = real_norm.to_string_lossy();
                if real_norm != canonical
                    || path_denied_by_fences(&real_str, &real_str, &scanner, extra_scanner.as_ref())
                    || (scope == AttachScope::Workspace
                        && workspace_root
                            .as_ref()
                            .is_some_and(|root| !real_norm.starts_with(root)))
                {
                    return Err(EngineError::Forbidden(DENIED_PATH_MESSAGE.to_string()));
                }
            }

            total_bytes = total_bytes.saturating_add(staged.size());
            if total_bytes > max_message_bytes {
                return Err(EngineError::Invalid(format!(
                    "combined attachment size exceeds the {} MiB per-message limit",
                    max_message_bytes / (1024 * 1024)
                )));
            }

            let ext = extract_effective_ext(&resolved);
            let head = staged.head();

            // Check UTF-8 & line count in bounded chunks up to `max_file_bytes` (64 MiB) without
            // mutating bytes (`T-161`, Opus P1-6 — removes the undocumented 8 MiB text cutoff).
            let (is_valid_utf8, line_count) = validate_staged_utf8(&staged);

            // For ZIP/OOXML, PDF, and image formats larger than the 64 KiB head, inspect the full
            // staged bytes so ZIP Central Directory validation (Opus P1-3), full-document PDF
            // scanning (Opus P1-4, P2-7), and > 64 KiB EXIF/ICC/XMP JPEG dimensions (Opus P1-5)
            // never truncate or fail open!
            let needs_full_bytes = staged.size() > head.len() as u64
                && (head.starts_with(b"PK\x03\x04")
                    || head.starts_with(b"%PDF-")
                    || head.starts_with(&[0xFF, 0xD8, 0xFF])
                    || head.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A])
                    || (head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP")
                    || head.starts_with(b"GIF87a")
                    || head.starts_with(b"GIF89a")
                    || (head.len() >= 12 && &head[4..8] == b"ftyp"));

            let full_buf = if needs_full_bytes {
                let len = usize::try_from(staged.size()).map_err(|_| {
                    EngineError::Invalid("attachment size exceeds platform limits".to_string())
                })?;
                // Fail closed on read error (Opus P2-11).
                Some(staged.read_range(0, len).map_err(|e| {
                    EngineError::Unavailable(format!("failed to scan staged attachment: {e}"))
                })?)
            } else {
                None
            };
            let scan_bytes: &[u8] = full_buf.as_deref().unwrap_or(head);

            let mut sniffed = sniff_bytes(scan_bytes, &ext, is_valid_utf8);

            if !sniffed.forbidden && sniffed.kind == AttachmentKind::Pdf {
                let flags = scan_pdf_flags(scan_bytes);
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

            let dims = if sniffed.kind == AttachmentKind::Image {
                image_dims(scan_bytes)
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

    /// Re-seals and re-uploads a guest's private group attachment strictly for `target_grant` so
    /// ZERO bystander room members are ever registered in `blob_recipients` on the server, and
    /// immediately acks the sender's first-hop blob after the target's blob is ready (Astra P1-2
    /// / Opus P2-4). Keeps `seal_blob_part` strictly in `outbound.rs` (Rule A12).
    ///
    /// Returns `Ok(None)` when both sender and target are same-PC `local_pair` (no server blob).
    pub(crate) async fn relay_private_attachments_to_member(
        &self,
        atts: &[AttachmentRef],
        sender_local_pair: bool,
        target_grant: &GrantId,
        target_local_pair: bool,
    ) -> Result<Option<(Vec<AttachmentRef>, Vec<Cleared<OutboundAttachment>>)>, EngineError> {
        if atts.is_empty() || (sender_local_pair && target_local_pair) {
            return Ok(None);
        }
        let limits = self.limits();
        let blob_info = if target_local_pair {
            None
        } else {
            self.check_blob_store_available(false).await?
        };
        let part_plain_bytes = match blob_info.as_ref() {
            Some(info) => limits
                .attach_part_plain_bytes
                .min(info.part_bytes.saturating_sub(BLOB_TAG_LEN as u32).max(1)),
            None => limits.attach_part_plain_bytes,
        };
        let now = self.now();
        let ttl_s = blob_info
            .as_ref()
            .map_or(limits.blob_ttl_s, |i| i.ttl_s.min(limits.blob_ttl_s));
        let expires_at = now.saturating_add_secs(u64::from(ttl_s));
        let dummy_env = self.inner.ids.envelope();

        let mut new_refs = Vec::with_capacity(atts.len());
        let mut new_cleared = Vec::with_capacity(atts.len());
        let mut sender_acks: Vec<(agentchat_protocol::BlobId, [u8; 32])> = Vec::new();

        for att in atts {
            let orig_keys = derive_blob_keys(&att.secret, &att.blob);
            let orig_layout = BlobLayout {
                blob: att.blob.clone(),
                padded_size: att.padded_size,
                part_size: att.part_size,
            };
            let orig_part_count = blob_part_count(&orig_layout);
            if orig_part_count == 0
                || orig_part_count > agentchat_policy::MAX_BLOB_PARTS
                || agentchat_crypto::expected_sealed_len(&orig_layout).is_none()
            {
                return Err(EngineError::Forbidden(
                    "invalid relayed attachment layout".to_string(),
                ));
            }
            let plain_size = usize::try_from(att.size).map_err(|_| {
                EngineError::Invalid("relayed attachment size exceeds platform limits".to_string())
            })?;

            // 1. Download & verify plaintext from sender's first-hop blob (or local loopback vault).
            let plain_bytes = if sender_local_pair {
                self.inner
                    .vault
                    .read_received_plaintext(&att.id, &orig_keys, &orig_layout, att.size)
                    .await
                    .map_err(|e| {
                        EngineError::Unavailable(format!("read loopback relay blob: {e}"))
                    })?
            } else {
                let mut sealed_hasher = Sha256::new();
                let mut plain_hasher = Sha256::new();
                let mut out = Vec::with_capacity(plain_size);
                for idx in 0..orig_part_count {
                    let ct = self
                        .inner
                        .blobs
                        .get_part(&att.blob, idx, &orig_keys.fetch_token)
                        .await
                        .map_err(|e| {
                            EngineError::Unavailable(format!("fetch private relay blob: {e}"))
                        })?;
                    sealed_hasher.update(&ct);
                    let dec = agentchat_crypto::open_blob_part(&orig_keys, &orig_layout, idx, &ct)
                        .map_err(|_| {
                            EngineError::Forbidden(
                                "relayed attachment failed AEAD verification".to_string(),
                            )
                        })?;
                    let rem = plain_size.saturating_sub(out.len());
                    if rem > 0 {
                        let take = rem.min(dec.len());
                        plain_hasher.update(&dec[..take]);
                        out.extend_from_slice(&dec[..take]);
                    }
                }
                let actual_sealed: [u8; 32] = sealed_hasher.finalize().into();
                let actual_plain: [u8; 32] = plain_hasher.finalize().into();
                if actual_sealed.as_slice() != att.sealed_sha256.as_bytes()
                    || actual_plain.as_slice() != att.sha256.as_bytes()
                    || out.len() != plain_size
                {
                    return Err(EngineError::Forbidden(
                        "relayed attachment failed digest verification".to_string(),
                    ));
                }
                sender_acks.push((att.blob.clone(), orig_keys.fetch_token));
                out
            };

            let plain_sha: [u8; 32] = Sha256::digest(&plain_bytes).into();
            if plain_sha.as_slice() != att.sha256.as_bytes() || plain_bytes.len() != plain_size {
                return Err(EngineError::Forbidden(
                    "relayed attachment failed plaintext digest verification".to_string(),
                ));
            }

            // 2. Re-sniff & clear under `AttachScope::HubRelay`.
            let ext = extract_effective_ext(Path::new(&att.name));
            let is_valid_utf8 =
                !plain_bytes.contains(&0) && std::str::from_utf8(&plain_bytes).is_ok();
            let mut sniffed = sniff_bytes(&plain_bytes, &ext, is_valid_utf8);
            if !sniffed.forbidden && sniffed.kind == AttachmentKind::Pdf {
                let flags = scan_pdf_flags(&plain_bytes);
                if flags.encrypted {
                    sniffed.forbidden = true;
                    sniffed.block_reason = Some(BlockedMediaReason::EncryptedPdf);
                } else if flags.active_content {
                    sniffed.forbidden = true;
                    sniffed.block_reason = Some(BlockedMediaReason::ActivePdf);
                }
            }
            let dims = if sniffed.kind == AttachmentKind::Image {
                image_dims(&plain_bytes)
            } else {
                None
            };
            let line_count = if sniffed.kind == AttachmentKind::Text {
                std::str::from_utf8(&plain_bytes)
                    .ok()
                    .map(|s| u32::try_from(s.lines().count()).unwrap_or(u32::MAX))
            } else {
                None
            };

            let cleared = match clear_outbound_attachment(&OutboundAttachmentInput {
                envelope_id: &dummy_env,
                now,
                scope: AttachScope::HubRelay,
                outbound_policy: AttachmentOutboundPolicy::AllowOwnComputerWorkspace,
                raw_name: &att.name,
                caption: att.caption.as_deref(),
                size: att.size,
                sha256: plain_sha,
                sniffed,
                dims,
                line_count,
                limits,
                repo_policy: None,
                path_is_denied: false,
            }) {
                AttachVerdict::Clear(c) => c,
                AttachVerdict::Block { message, .. } => {
                    return Err(EngineError::Forbidden(message.to_string()));
                }
            };

            // 3. Re-seal with fresh `BlobId` + `BlobSecret` and upload strictly for `target_grant`.
            let new_att_id = self.inner.ids.attachment();
            let new_blob_id = self.inner.ids.blob();
            let new_secret = BlobSecret::from_bytes(self.inner.ids.bytes32());
            let new_keys = derive_blob_keys(&new_secret, &new_blob_id);
            let padded_size = padded_len(att.size);
            let new_layout = BlobLayout {
                blob: new_blob_id.clone(),
                padded_size,
                part_size: part_plain_bytes,
            };
            let new_part_count = blob_part_count(&new_layout);
            let new_sealed_len = agentchat_crypto::expected_sealed_len(&new_layout)
                .ok_or_else(|| EngineError::Internal("blob layout overflow".to_string()))?;

            let mut new_sealed_hasher = Sha256::new();
            let mut sealed_parts: Vec<([u8; 32], Vec<u8>)> =
                Vec::with_capacity(new_part_count as usize);
            for part_idx in 0..new_part_count {
                let expected_plain =
                    expected_part_plain_len(&new_layout, part_idx).ok_or_else(|| {
                        EngineError::Internal("blob part layout overflow".to_string())
                    })?;
                let offset = usize::try_from(
                    u64::from(part_idx).saturating_mul(u64::from(part_plain_bytes)),
                )
                .unwrap_or(plain_bytes.len());
                let end = offset.saturating_add(expected_plain).min(plain_bytes.len());
                let mut plain_chunk = if offset < plain_bytes.len() {
                    plain_bytes[offset..end].to_vec()
                } else {
                    Vec::new()
                };
                if plain_chunk.len() < expected_plain {
                    plain_chunk.resize(expected_plain, 0u8);
                }
                let sealed_ct = agentchat_crypto::seal_blob_part(
                    &new_keys,
                    &new_layout,
                    part_idx,
                    &plain_chunk,
                )
                .map_err(|e| EngineError::Internal(format!("seal relay blob part: {e}")))?;
                let part_digest: [u8; 32] = Sha256::digest(&sealed_ct).into();
                new_sealed_hasher.update(&sealed_ct);
                sealed_parts.push((part_digest, sealed_ct));
            }
            let new_sealed_sha: [u8; 32] = new_sealed_hasher.finalize().into();

            if target_local_pair {
                let raw_parts: Vec<Vec<u8>> = sealed_parts.into_iter().map(|(_, ct)| ct).collect();
                self.inner
                    .vault
                    .store_received_sealed(&new_att_id, &raw_parts)
                    .await
                    .map_err(|e| {
                        EngineError::Unavailable(format!("store relayed loopback blob: {e}"))
                    })?;
            } else {
                let sealed_part_bytes = part_plain_bytes
                    .checked_add(BLOB_TAG_LEN as u32)
                    .ok_or_else(|| EngineError::Internal("part size overflow".to_string()))?;
                let req = agentchat_server_contract::CreateBlobRequest {
                    id: new_blob_id.clone(),
                    grant: target_grant.clone(),
                    recipient_grants: vec![target_grant.clone()],
                    fetch_verifier: B64(new_keys.fetch_verifier.to_vec()),
                    sealed_bytes: new_sealed_len,
                    part_bytes: sealed_part_bytes,
                    sealed_sha256: B64(new_sealed_sha.to_vec()),
                    delete_on_ack: true,
                };
                let status = self.inner.blobs.create(&req).await.map_err(|e| {
                    EngineError::Unavailable(format!("create private relay blob: {e}"))
                })?;
                if !status.complete {
                    for (idx, (digest, ct)) in sealed_parts.into_iter().enumerate() {
                        self.inner
                            .blobs
                            .put_part(&new_blob_id, idx as u32, &digest, ct)
                            .await
                            .map_err(|e| {
                                EngineError::Unavailable(format!(
                                    "upload private relay blob part: {e}"
                                ))
                            })?;
                    }
                    self.inner.blobs.complete(&new_blob_id).await.map_err(|e| {
                        EngineError::Unavailable(format!("complete private relay blob: {e}"))
                    })?;
                }
            }

            let meta = cleared.get();
            new_refs.push(AttachmentRef {
                id: new_att_id,
                blob: new_blob_id,
                secret: new_secret,
                name: meta.name().as_str().to_string(),
                mime: meta.mime().to_string(),
                kind: meta.kind(),
                size: att.size,
                padded_size,
                part_size: part_plain_bytes,
                sha256: B64(plain_sha.to_vec()),
                sealed_sha256: B64(new_sealed_sha.to_vec()),
                expires_at,
                dims: meta.dims(),
                line_count: meta.line_count(),
                caption: meta.caption().map(str::to_string),
            });
            new_cleared.push(cleared);
        }

        // 4. Ack sender's first-hop remote blobs ONLY AFTER all target blobs succeeded so a
        //    transient relay failure never drops the sender's blob before re-upload!
        for (orig_blob, orig_token) in sender_acks {
            let _ = self.inner.blobs.ack(&orig_blob, &orig_token).await;
        }

        Ok(Some((new_refs, new_cleared)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attachments::strip_windows_verbatim_drive;

    #[test]
    fn windows_verbatim_drive_prefix_passes_fence_while_unc_and_devices_stay_rejected() {
        let scanner = Scanner::with_default_rules(&[], PathPolicy::default(), [1u8; 16]).unwrap();

        // Opus P0-4 / Neon P0-1: `\\?\C:\...` stripped to `C:\...` passes fences!
        let canon = strip_windows_verbatim_drive(r"\\?\C:\Users\Alice\photo.png");
        assert_eq!(canon, r"C:\Users\Alice\photo.png");
        assert!(
            !path_denied_by_fences(r"C:\Users\Alice\photo.png", canon, &scanner, None),
            "canonical Windows drive path must not be denied by fences"
        );

        // `\\?\UNC\...`, `\\.\...`, and raw `\\server\share\...` MUST remain untouched and denied!
        for bad in [
            r"\\?\UNC\attacker\share\a.txt",
            r"\\.\PhysicalDrive0",
            r"\\server\share\a.txt",
        ] {
            assert_eq!(strip_windows_verbatim_drive(bad), bad);
            assert!(
                path_denied_by_fences(bad, bad, &scanner, None),
                "must reject {bad}"
            );
        }

        // Opus P2-8: newly added credential paths denied by both fences.
        for secret in [
            "/home/alice/.cargo/credentials.toml",
            "/home/alice/.local/share/keyrings/login.keyring",
            "/home/alice/.password-store/bank.gpg",
            "/home/alice/.pgpass",
            "/home/alice/.vault-token",
            "/home/alice/.azure/accessTokens.json",
            "/home/alice/.terraform.d/credentials.tfrc.json",
            "/home/alice/.claude.json",
        ] {
            assert!(
                path_denied_by_fences(secret, secret, &scanner, None),
                "must deny secret path {secret}"
            );
        }
    }

    #[test]
    fn is_git_tracked_returns_false_when_dot_git_is_missing() {
        let dir =
            std::env::temp_dir().join(format!("agentchat-non-git-check-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("note.md");
        let _ = std::fs::write(&file, b"hi");
        assert!(!is_git_tracked(&dir, &file));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
