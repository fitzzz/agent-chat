//! Push-only end-to-end encrypted attachments orchestration (`ICR ATTACH-001`).
//!
//! - [`index`]: encrypted `SecretStore("agentchat/attachments-v1")` metadata index & LRU pruning.
//! - [`jobs`]: persistent resumable upload jobs (`SecretStore("agentchat/attachment-jobs-v1")`).
//! - [`outbound`]: turn-origin anti-exfiltration gate, dual path fences, staging, sniffing, Law L6
//!   custody clearing, and the workspace's sole `seal_blob_part` call site (Rule A12).
//! - [`inbound`]: G7 validation, eager fetch within grace window, chunk AEAD + dual SHA-256
//!   verification, receiver re-sniffing, encrypted vault storage, and immediate `blobs.ack`.

pub mod inbound;
pub mod index;
pub mod jobs;
pub mod outbound;

use std::path::Path;

use agentchat_crypto::{BlobLayout, derive_blob_keys};
use agentchat_ipc_contract::{
    AttachmentSendState, AttachmentState, AttachmentSummary, AttachmentsExportParams,
    AttachmentsExportResult, AttachmentsListParams, AttachmentsListResult, AttachmentsOpenParams,
    AttachmentsOpenResult, AttachmentsRemoveParams, AttachmentsRemoveResult,
    AttachmentsRevokeParams, AttachmentsRevokeResult, ClientKind, ReadAttachmentParams,
    ReadAttachmentResult,
};
use agentchat_ports::{BlobError, EndpointId, VaultError};
use agentchat_protocol::{AttachmentKind, AttachmentOutboundPolicy};
use agentchat_scanner::ViewExt;

use self::index::{CLI_VIEW_HASH, endpoint_view_hash};
use crate::engine::{Caller, Engine, EngineError};

/// `SecretStore` key persisting the local human's outbound attachment policy setting.
pub const ATTACHMENT_POLICY_SECRET_KEY: &str = "agentchat/attachment-policy";

/// Strips the Windows verbatim drive prefix (`\\?\`) ONLY when immediately followed by an ASCII
/// drive letter and `:\` (e.g. `\\?\C:\Users\Alice\photo.png` -> `C:\Users\Alice\photo.png`).
/// NEVER strips `\\?\UNC\...`, `\\.\...`, or `\\server\share\...` (Opus P0-4 / Neon P0-1).
#[must_use]
pub fn strip_windows_verbatim_drive(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            return rest;
        }
    }
    path
}

/// Static notice appended to text for legacy group members lacking `CAP_ATTACHMENTS_V1`.
#[must_use]
pub(crate) fn legacy_omitted_attachments_notice(count: usize) -> String {
    format!("[{count} attachment(s) omitted -- run agentchat update to receive files]")
}

/// Appends the legacy attachment omission notice to `text` without duplicating if already empty.
#[must_use]
pub(crate) fn append_legacy_omitted_notice(text: &str, count: usize) -> String {
    if count == 0 {
        return text.to_string();
    }
    let notice = legacy_omitted_attachments_notice(count);
    if text.trim().is_empty() {
        notice
    } else {
        format!("{text}\n{notice}")
    }
}

/// Canonicalizes a materialized view path when it exists on the real OS filesystem, falling back
/// cleanly to the virtual path for in-memory `MemVault` test doubles. Strips Windows verbatim
/// drive prefixes (`\\?\C:\...` -> `C:\...`) while preserving `\\?\UNC\` / `\\.\` rejection.
pub(crate) fn canonicalize_view_path(path: &Path) -> String {
    let raw = std::fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned();
    strip_windows_verbatim_drive(&raw).to_string()
}

impl Engine {
    /// Loads the persisted local [`AttachmentOutboundPolicy`] (defaults to
    /// `AllowOwnComputerWorkspace` per Fitz `#890` / `#914`).
    pub(crate) async fn load_attachment_outbound_policy(&self) {
        let raw = self
            .inner
            .platform
            .secrets
            .get(ATTACHMENT_POLICY_SECRET_KEY)
            .await
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b.to_vec()).ok());
        let policy = match raw.as_deref().map(str::trim) {
            Some("disabled") => AttachmentOutboundPolicy::Disabled,
            Some("human_turn_only") => AttachmentOutboundPolicy::HumanTurnOnly,
            Some("allow_own_computer_workspace") | None => {
                AttachmentOutboundPolicy::AllowOwnComputerWorkspace
            }
            Some(_) => AttachmentOutboundPolicy::HumanTurnOnly,
        };
        self.state().attachment_outbound_policy = policy;
    }

    /// `account.set_attachment_policy` (local human surfaces only, Law L8/L9).
    pub async fn set_attachment_outbound_policy(
        &self,
        caller: &Caller,
        policy: AttachmentOutboundPolicy,
    ) -> Result<AttachmentOutboundPolicy, EngineError> {
        if matches!(caller.kind, ClientKind::McpShim | ClientKind::Hook) {
            return Err(EngineError::Forbidden(
                "agents cannot change outbound attachment policy".to_string(),
            ));
        }
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "changing outbound attachment policy needs a local human surface".to_string(),
            ));
        }
        let current = self.state().attachment_outbound_policy;
        if policy > current {
            self.refuse_widening_during_delegated_turn()?;
        }
        let token = match policy {
            AttachmentOutboundPolicy::Disabled => "disabled",
            AttachmentOutboundPolicy::HumanTurnOnly => "human_turn_only",
            AttachmentOutboundPolicy::AllowOwnComputerWorkspace => "allow_own_computer_workspace",
        };
        self.inner
            .platform
            .secrets
            .put(ATTACHMENT_POLICY_SECRET_KEY, token.as_bytes())
            .await
            .map_err(|e| EngineError::Unavailable(format!("persist attachment policy: {e}")))?;
        self.state().attachment_outbound_policy = policy;
        self.bump();
        Ok(policy)
    }

    /// Refreshes `items[*].attachments` with the latest states from `st.attachments_index`.
    pub(crate) fn refresh_inbox_item_attachments(
        &self,
        items: &mut [agentchat_ipc_contract::InboxItem],
    ) {
        let st = self.state();
        for item in items {
            for att in &mut item.attachments {
                if let Some(stored) = st.attachments_index.entries.get(&att.id) {
                    *att = stored.to_summary();
                }
            }
        }
    }

    /// Returns the latest reply attachment summaries for `task`.
    pub(crate) fn reply_attachments_for_ticket(
        &self,
        task: &agentchat_protocol::TaskId,
    ) -> Vec<AttachmentSummary> {
        let st = self.state();
        st.ticket_reply_attachments
            .get(task)
            .map(|list| {
                list.iter()
                    .map(|att| {
                        st.attachments_index
                            .entries
                            .get(&att.id)
                            .map_or_else(|| att.clone(), index::StoredAttachment::to_summary)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// `mcp.read_attachment`: verifies calling endpoint ownership, fetches on demand if deferred,
    /// streams paginated text in RAM (zero temp file unless `as_file: true`), or materializes a
    /// per-session `0400` zero-peer-byte view copy registered into `turn.allowed_attachment_paths`,
    /// and arms `peer_widening_fences` on any peer attachment read.
    pub async fn read_attachment(
        &self,
        caller: &Caller,
        params: &ReadAttachmentParams,
    ) -> Result<ReadAttachmentResult, EngineError> {
        let endpoint_scoped = matches!(caller.kind, ClientKind::McpShim)
            || (caller.kind == ClientKind::Cli && !caller.tty);
        if endpoint_scoped && caller.endpoint.is_none() {
            return Err(EngineError::Forbidden(
                "no calling session is bound to this connection".to_string(),
            ));
        }

        let initial = self
            .state()
            .attachments_index
            .entries
            .get(&params.id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound(format!("attachment {}", params.id)))?;

        // Law L9 ownership verification: an endpoint may ONLY read attachments belonging to its
        // own tickets/inbox items.
        if endpoint_scoped {
            let caller_ep = caller.endpoint.as_ref();
            let owned_by_entry =
                initial.endpoint.is_some() && initial.endpoint.as_ref() == caller_ep;
            let owned_by_ticket = self
                .ticket(&initial.ticket)
                .is_some_and(|t| t.endpoint.is_some() && t.endpoint.as_ref() == caller_ep);
            if !owned_by_entry && !owned_by_ticket {
                return Err(EngineError::NotFound(format!("attachment {}", params.id)));
            }
        }

        if initial.state == AttachmentState::Rejected {
            return Err(EngineError::Forbidden(
                "attachment was rejected by receiver verification and cannot be read".to_string(),
            ));
        }
        if initial.outbound && !initial.local_loopback {
            return Err(EngineError::Invalid(
                "Sent attachments are not cached locally after upload; open the original source file instead."
                    .to_string(),
            ));
        }

        let entry = if initial.state == AttachmentState::Ready {
            initial
        } else {
            self.fetch_and_verify_attachment(&params.id).await?
        };

        let now = self.now();
        {
            let mut st = self.state();
            if let Some(e) = st.attachments_index.entries.get_mut(&params.id) {
                e.last_accessed_at = now;
            }
        }

        let keys = derive_blob_keys(&entry.secret, &entry.blob);
        let layout = BlobLayout {
            blob: entry.blob.clone(),
            padded_size: entry.padded_size,
            part_size: entry.part_size,
        };

        let (text, next_offset, eof, view_path) =
            if entry.kind == AttachmentKind::Text && !params.as_file {
                let max_bytes = params
                    .max_bytes
                    .unwrap_or(self.limits().attach_read_page_bytes)
                    .clamp(1, 49_152);
                let (page, next_off, is_eof) = self
                    .inner
                    .vault
                    .read_text_page(
                        &entry.id,
                        &keys,
                        &layout,
                        entry.size,
                        params.offset,
                        max_bytes,
                    )
                    .await
                    .map_err(|e| EngineError::Unavailable(format!("read text attachment: {e}")))?;
                (Some(page), next_off, is_eof, None)
            } else {
                let ep_hash = caller
                    .endpoint
                    .as_ref()
                    .map_or_else(|| CLI_VIEW_HASH.to_string(), endpoint_view_hash);
                let view_ext = ViewExt::parse_ext(&entry.view_ext).unwrap_or(ViewExt::Txt);
                let path = self
                    .inner
                    .vault
                    .materialize_view(
                        &ep_hash,
                        &entry.id,
                        entry.ordinal,
                        view_ext,
                        &keys,
                        &layout,
                        entry.size,
                    )
                    .await
                    .map_err(|e| {
                        EngineError::Unavailable(format!("materialize attachment view: {e}"))
                    })?;
                let canonical = canonicalize_view_path(&path);
                let raw_str = path.to_string_lossy().into_owned();

                // Register exact canonical view path into THIS exact endpoint's active confined turn (`#913`).
                if let Some(ep) = caller.endpoint.as_ref() {
                    let updated_turn = {
                        let mut st = self.state();
                        if let Some(turn) = st.turns.get_mut(ep) {
                            turn.allowed_attachment_paths.insert(canonical.clone());
                            turn.allowed_attachment_paths.insert(raw_str);
                            true
                        } else {
                            false
                        }
                    };
                    if updated_turn {
                        self.persist_confined_turns().await;
                    }
                }
                (None, None, true, Some(canonical))
            };

        // Arm `peer_widening_fences` and persistent `peer_influenced_endpoints` whenever ANY
        // endpoint-bound caller reads a received attachment (NOT only `McpShim`, Opus P0-1) so
        // outbound attachments stay blocked until a verified human prompt arrives.
        if !entry.outbound
            && let Some(ep) = caller.endpoint.as_ref()
        {
            self.arm_peer_widening_fence(ep);
        }

        Ok(ReadAttachmentResult {
            attachment: entry.to_summary(),
            ticket: entry.ticket,
            from_display: entry.from_display,
            source: entry.source,
            text,
            next_offset,
            eof,
            view_path,
            guidance: None,
        })
    }

    /// `attachments.list`: lists received (default) or sent attachments, optionally filtered by ticket.
    pub fn attachments_list(
        &self,
        caller: &Caller,
        params: &AttachmentsListParams,
    ) -> Result<AttachmentsListResult, EngineError> {
        if matches!(caller.kind, ClientKind::McpShim | ClientKind::Hook) {
            return Err(EngineError::Forbidden(
                "attachments.list is restricted to local CLI and UI surfaces".to_string(),
            ));
        }
        let st = self.state();
        // Opus P2-9: when called by a non-TTY endpoint-bound CLI, restrict listing to that
        // session's own attachments so an agent cannot enumerate other sessions' metadata.
        let endpoint_filter = if !caller.tty {
            caller.endpoint.as_ref()
        } else {
            None
        };
        let mut items: Vec<_> = st
            .attachments_index
            .entries
            .values()
            .filter(|e| e.outbound == params.sent)
            .filter(|e| endpoint_filter.is_none_or(|ep| e.endpoint.as_ref() == Some(ep)))
            .filter(|e| params.ticket.as_ref().is_none_or(|tk| &e.ticket == tk))
            .map(index::StoredAttachment::to_list_entry)
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.received_at));
        Ok(AttachmentsListResult { items })
    }

    /// `attachments.open`: opens inert types via `ReceivedFiles::open_viewer`, and reveals the
    /// containing folder via `ReceivedFiles::reveal_in_folder` for active markup (HTML/SVG/scripts)
    /// or `type_mismatch` files.
    pub async fn attachments_open(
        &self,
        caller: &Caller,
        params: &AttachmentsOpenParams,
    ) -> Result<AttachmentsOpenResult, EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "attachments.open requires a local human surface".to_string(),
            ));
        }
        if let Some(existing) = self.state().attachments_index.entries.get(&params.id)
            && existing.outbound
            && !existing.local_loopback
        {
            return Err(EngineError::Invalid(
                "Sent attachments are not cached locally after upload; open the original source file instead."
                    .to_string(),
            ));
        }
        let entry = self.fetch_and_verify_attachment(&params.id).await?;
        let keys = derive_blob_keys(&entry.secret, &entry.blob);
        let layout = BlobLayout {
            blob: entry.blob.clone(),
            padded_size: entry.padded_size,
            part_size: entry.part_size,
        };
        let ep_hash = caller
            .endpoint
            .as_ref()
            .map_or_else(|| CLI_VIEW_HASH.to_string(), endpoint_view_hash);
        let view_ext = ViewExt::parse_ext(&entry.view_ext).unwrap_or(ViewExt::Txt);
        let view_path = self
            .inner
            .vault
            .materialize_view(
                &ep_hash,
                &entry.id,
                entry.ordinal,
                view_ext,
                &keys,
                &layout,
                entry.size,
            )
            .await
            .map_err(|e| EngineError::Unavailable(format!("materialize attachment view: {e}")))?;

        let reveal = entry.active_markup || entry.type_mismatch;
        if reveal {
            self.inner
                .platform
                .files
                .reveal_in_folder(&view_path)
                .await
                .map_err(|e| EngineError::Unavailable(format!("reveal attachment: {e}")))?;
        } else {
            self.inner
                .platform
                .files
                .open_viewer(&view_path)
                .await
                .map_err(|e| EngineError::Unavailable(format!("open attachment viewer: {e}")))?;
        }
        Ok(AttachmentsOpenResult {
            id: entry.id,
            path: view_path.to_string_lossy().into_owned(),
            revealed_folder: reveal,
        })
    }

    /// `attachments.export`: decrypts and writes a verified attachment to `params.dest` with OS
    /// quarantine markers applied by the vault.
    pub async fn attachments_export(
        &self,
        caller: &Caller,
        params: &AttachmentsExportParams,
    ) -> Result<AttachmentsExportResult, EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "attachments.export requires a local human surface".to_string(),
            ));
        }
        if let Some(existing) = self.state().attachments_index.entries.get(&params.id)
            && existing.outbound
            && !existing.local_loopback
        {
            return Err(EngineError::Invalid(
                "Sent attachments are not cached locally after upload; open the original source file instead."
                    .to_string(),
            ));
        }
        let entry = self.fetch_and_verify_attachment(&params.id).await?;
        let keys = derive_blob_keys(&entry.secret, &entry.blob);
        let layout = BlobLayout {
            blob: entry.blob.clone(),
            padded_size: entry.padded_size,
            part_size: entry.part_size,
        };
        let dest = Path::new(&params.dest);
        self.inner
            .vault
            .export_file(&entry.id, &keys, &layout, entry.size, dest, params.force)
            .await
            .map_err(|e| match e {
                VaultError::AlreadyExists(p) => EngineError::Invalid(format!(
                    "destination already exists: {p} (pass --force to overwrite)"
                )),
                VaultError::InvalidPath(p) => EngineError::Invalid(p),
                VaultError::PermissionDenied(p) => EngineError::Forbidden(p),
                other => EngineError::Unavailable(format!("export attachment failed: {other}")),
            })?;
        Ok(AttachmentsExportResult {
            id: entry.id,
            path: params.dest.clone(),
            size_bytes: entry.size,
        })
    }

    /// `attachments.remove`: deletes matching local vault files and encrypted index entries.
    pub async fn attachments_remove(
        &self,
        caller: &Caller,
        params: &AttachmentsRemoveParams,
    ) -> Result<AttachmentsRemoveResult, EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "attachments.remove requires a local human surface".to_string(),
            ));
        }
        if params.id.is_none() && params.ticket.is_none() && params.older_than_days.is_none() {
            return Err(EngineError::Invalid(
                "specify an attachment id, --ticket, or --older-than".to_string(),
            ));
        }
        let cutoff = params
            .older_than_days
            .map(|d| self.now().saturating_sub_secs(u64::from(d) * 86_400));
        let targets: Vec<_> = {
            let st = self.state();
            st.attachments_index
                .entries
                .values()
                .filter(|e| params.id.as_ref().is_none_or(|id| &e.id == id))
                .filter(|e| params.ticket.as_ref().is_none_or(|tk| &e.ticket == tk))
                .filter(|e| cutoff.is_none_or(|c| e.received_at <= c))
                .map(|e| e.id.clone())
                .collect()
        };
        for id in &targets {
            let _ = self.inner.vault.remove_local(id).await;
        }
        {
            let mut st = self.state();
            for id in &targets {
                st.attachments_index.entries.remove(id);
            }
        }
        if !targets.is_empty() {
            self.persist_attachments_index().await;
        }
        Ok(AttachmentsRemoveResult {
            removed_count: u32::try_from(targets.len()).unwrap_or(u32::MAX),
        })
    }

    /// `attachments.revoke`: cancels any in-flight upload job for `params.ticket` and deletes
    /// unfetched server blobs via `blobs.delete`.
    pub async fn attachments_revoke(
        &self,
        caller: &Caller,
        params: &AttachmentsRevokeParams,
    ) -> Result<AttachmentsRevokeResult, EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "attachments.revoke requires a local human surface".to_string(),
            ));
        }
        let mut revoked: u32 = 0;

        // 1. Cancel any pending upload job for this ticket and delete its outbound parts/blobs.
        let pending_job = {
            let mut st = self.state();
            if let Some(job) = st.attachment_jobs.get_mut(&params.ticket) {
                job.cancelled = true;
            }
            st.attachment_jobs.remove(&params.ticket)
        };
        if let Some(job) = pending_job {
            self.persist_attachment_jobs().await;
            for b in &job.blobs {
                let _ = self.inner.vault.delete_outbound_parts(&b.blob).await;
                let _ = self.inner.blobs.delete(&b.blob).await;
                revoked = revoked.saturating_add(1);
            }
            let summaries: Vec<_> = job
                .blobs
                .iter()
                .map(|b| b.to_sent_summary(AttachmentSendState::Failed, None))
                .collect();
            self.state()
                .ticket_sent_attachments
                .insert(params.ticket.clone(), summaries);
        }

        // 2. Delete any already-sent outbound blobs for this ticket from the server.
        let sent_blobs: Vec<_> = {
            let st = self.state();
            st.attachments_index
                .entries
                .values()
                .filter(|e| e.outbound && e.ticket == params.ticket && !e.local_loopback)
                .map(|e| e.blob.clone())
                .collect()
        };
        for blob_id in sent_blobs {
            match self.inner.blobs.delete(&blob_id).await {
                Ok(()) => {
                    revoked = revoked.saturating_add(1);
                }
                Err(BlobError::NotFound | BlobError::Unsupported) => {}
                Err(err) => {
                    tracing::warn!(target: "agentchat::attachments", %blob_id, %err, "blobs.delete failed during revoke");
                }
            }
        }

        Ok(AttachmentsRevokeResult {
            revoked_count: revoked,
        })
    }

    /// Stateful per-endpoint confinement check for `Engine::confined_pre_tool_use` (`#913`):
    /// returns `true` ONLY when `raw_path` structurally matches `is_attachment_view_path`,
    /// canonicalizes without traversal/symlink escape to an exact path in
    /// `turn.allowed_attachment_paths`, AND `turn.endpoint == *endpoint`.
    pub(crate) fn is_released_attachment_view_for_turn(
        &self,
        endpoint: &EndpointId,
        turn: &crate::live::ConfinedTurn,
        raw_path: &str,
    ) -> bool {
        if &turn.endpoint != endpoint || turn.allowed_attachment_paths.is_empty() {
            return false;
        }
        if !agentchat_policy::attach::is_attachment_view_path(raw_path) {
            return false;
        }
        let canonical = canonicalize_view_path(Path::new(raw_path));
        if !agentchat_policy::attach::is_attachment_view_path(&canonical) {
            return false;
        }
        turn.allowed_attachment_paths.contains(&canonical)
    }
}
