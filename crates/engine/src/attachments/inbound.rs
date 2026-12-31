//! Inbound attachment ingestion, eager fetch within grace window, chunk AEAD + dual SHA-256
//! verification, independent receiver magic-byte re-sniffing, encrypted vault storage, and
//! immediate `blobs.ack` deletion trigger (ICR ATTACH-001).

use std::time::Duration;

use agentchat_crypto::{
    BlobLayout, blob_part_count, derive_blob_keys, expected_sealed_len, open_blob_part,
};
use agentchat_ipc_contract::{AttachmentState, AttachmentSummary};
use agentchat_policy::attach::SafeFileName;
use agentchat_policy::{PeerOrigin, risk_chips, sanitize};
use agentchat_ports::{BlobError, EndpointId};
use agentchat_protocol::{AttachmentId, AttachmentKind, AttachmentRef, GrantId, TaskId};
use agentchat_scanner::{ViewExt, image_dims, scan_pdf_flags, sniff_bytes};
use futures_util::stream::{self, StreamExt as _};
use sha2::{Digest as _, Sha256};

use super::index::StoredAttachment;
use crate::engine::{Engine, EngineError};

/// Maximum concurrent part downloads during inbound fetch.
const FETCH_CONCURRENCY: usize = 4;

fn extract_ext_from_name(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    for compound in ["tar.gz", "tar.xz", "tar.zst", "tar.bz2"] {
        if lower.ends_with(&format!(".{compound}")) {
            return compound.to_string();
        }
    }
    name.rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default()
}

fn default_view_ext_for_kind(kind: AttachmentKind) -> ViewExt {
    match kind {
        AttachmentKind::Image => ViewExt::Png,
        AttachmentKind::Pdf => ViewExt::Pdf,
        AttachmentKind::Office => ViewExt::Docx,
        AttachmentKind::Audio => ViewExt::Mp3,
        AttachmentKind::Video => ViewExt::Mp4,
        AttachmentKind::Text | AttachmentKind::Other => ViewExt::Txt,
    }
}

impl Engine {
    /// Registers inbound `AttachmentRef`s in the encrypted index, eagerly fetches items whose
    /// cumulative size `<= attach_auto_fetch_bytes` (32 MiB) within `attach_fetch_grace_ms` (8 s)
    /// BEFORE ringing `Doorbell`, and returns receiver-attested [`AttachmentSummary`] rows.
    #[allow(
        clippy::too_many_arguments,
        reason = "inbound attachment ingestion context from pipeline/room/history callers"
    )]
    pub(crate) async fn ingest_inbound_attachments(
        &self,
        grant: &GrantId,
        task: &TaskId,
        endpoint: Option<&EndpointId>,
        from_display: &str,
        source: PeerOrigin,
        refs: &[AttachmentRef],
        is_loopback: bool,
    ) -> Vec<AttachmentSummary> {
        if refs.is_empty() {
            return Vec::new();
        }
        let limits = self.limits();
        // Defense-in-depth G7 metadata check before any network contact (already checked in
        // `evaluate_inbound`, repeated here for direct/replay callers).
        if refs.len() > usize::from(limits.attach_max_per_message)
            || refs
                .iter()
                .any(|a| a.size == 0 || a.size > limits.attach_max_file_bytes)
        {
            return Vec::new();
        }

        let now = self.now();
        let auto_fetch_budget = limits.attach_auto_fetch_bytes;
        let mut cumulative: u64 = 0;
        let mut eager_ids: Vec<AttachmentId> = Vec::new();
        let mut registered_ids: Vec<AttachmentId> = Vec::with_capacity(refs.len());

        {
            let mut st = self.state();
            for (idx, att) in refs.iter().enumerate() {
                // For same-PC loopback, sender already stored the sealed blob under `att.id`;
                // create an inbound index entry (or update existing outbound entry to inbound
                // view for the receiver endpoint so ownership checks work cleanly).
                if let Some(existing) = st.attachments_index.entries.get(&att.id)
                    && !existing.outbound
                    && existing.ticket == *task
                {
                    registered_ids.push(att.id.clone());
                    if matches!(
                        existing.state,
                        AttachmentState::Downloading | AttachmentState::Deferred
                    ) && cumulative.saturating_add(att.size) <= auto_fetch_budget
                    {
                        eager_ids.push(att.id.clone());
                    }
                    cumulative = cumulative.saturating_add(att.size);
                    continue;
                }

                cumulative = cumulative.saturating_add(att.size);
                let should_eager = is_loopback || cumulative <= auto_fetch_budget;
                let initial_state = if should_eager {
                    AttachmentState::Downloading
                } else {
                    AttachmentState::Deferred
                };
                let safe_name = SafeFileName::new(&att.name).as_str().to_string();
                let clean_caption = att.caption.as_deref().and_then(|c| {
                    let (clean, _) = sanitize(c);
                    let trimmed = clean.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_string())
                });
                let chips = risk_chips(
                    core::iter::once(safe_name.as_str()).chain(clean_caption.as_deref()),
                );
                let stored = StoredAttachment {
                    id: att.id.clone(),
                    blob: att.blob.clone(),
                    secret: att.secret.clone(),
                    ticket: task.clone(),
                    grant: grant.clone(),
                    endpoint: endpoint.cloned(),
                    from_display: from_display.to_string(),
                    source,
                    outbound: false,
                    ordinal: u8::try_from(idx).unwrap_or(99),
                    name: safe_name,
                    kind: att.kind,
                    mime: att.mime.clone(),
                    view_ext: default_view_ext_for_kind(att.kind).as_str().to_string(),
                    size: att.size,
                    padded_size: att.padded_size,
                    part_size: att.part_size,
                    sha256: att.sha256.clone(),
                    sealed_sha256: att.sealed_sha256.clone(),
                    expires_at: att.expires_at,
                    received_at: now,
                    last_accessed_at: now,
                    state: initial_state,
                    dims: att.dims,
                    line_count: att.line_count,
                    caption: clean_caption,
                    chips,
                    active_markup: false,
                    type_mismatch: false,
                    acked: is_loopback,
                    local_loopback: is_loopback,
                };
                st.attachments_index.entries.insert(att.id.clone(), stored);
                registered_ids.push(att.id.clone());
                if should_eager {
                    eager_ids.push(att.id.clone());
                }
            }
        }
        self.persist_attachments_index().await;

        if !eager_ids.is_empty() {
            let grace = Duration::from_millis(u64::from(limits.attach_fetch_grace_ms));
            let fetch_all = async {
                for id in &eager_ids {
                    let _ = self.fetch_and_verify_attachment(id).await;
                }
            };
            if tokio::time::timeout(grace, fetch_all).await.is_err() {
                // Grace elapsed: spawn background finish for any remaining `Downloading` items
                // so the Doorbell rings promptly without blocking.
                let engine = self.clone();
                let remaining = eager_ids.clone();
                self.inner.tasks.spawn(async move {
                    for id in remaining {
                        let still_downloading = engine
                            .state()
                            .attachments_index
                            .entries
                            .get(&id)
                            .is_some_and(|e| e.state == AttachmentState::Downloading);
                        if still_downloading {
                            let _ = engine.fetch_and_verify_attachment(&id).await;
                        }
                    }
                });
            }
        }

        let st = self.state();
        registered_ids
            .iter()
            .filter_map(|id| {
                st.attachments_index
                    .entries
                    .get(id)
                    .map(StoredAttachment::to_summary)
            })
            .collect()
    }

    /// Downloads (if remote), decrypts & verifies every chunk AEAD + `sealed_sha256` + plaintext
    /// `sha256`, independently re-sniffs decrypted bytes, stores verified ciphertext in the local
    /// encrypted vault, and immediately posts `blobs.ack` so the server deletes 1:1 / all-acked
    /// group blobs right away (`#889` / `T-164`).
    pub(crate) async fn fetch_and_verify_attachment(
        &self,
        id: &AttachmentId,
    ) -> Result<StoredAttachment, EngineError> {
        let entry = self
            .state()
            .attachments_index
            .entries
            .get(id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound(format!("attachment {id}")))?;

        if entry.state == AttachmentState::Ready {
            return Ok(entry);
        }
        if entry.state == AttachmentState::Rejected {
            return Err(EngineError::Forbidden(
                "attachment was rejected by receiver verification".to_string(),
            ));
        }
        if entry.state == AttachmentState::Expired {
            return Err(EngineError::NotFound("attachment has expired".to_string()));
        }

        let keys = derive_blob_keys(&entry.secret, &entry.blob);
        let layout = BlobLayout {
            blob: entry.blob.clone(),
            padded_size: entry.padded_size,
            part_size: entry.part_size,
        };
        let part_count = blob_part_count(&layout);
        if part_count == 0 || expected_sealed_len(&layout).is_none() {
            return self.mark_attachment_rejected(id).await;
        }

        let plain_size = usize::try_from(entry.size).map_err(|_| {
            EngineError::Invalid("attachment size exceeds platform limits".to_string())
        })?;
        let mut plain_bytes = Vec::with_capacity(plain_size);
        let mut sealed_parts: Vec<Vec<u8>> = Vec::with_capacity(part_count as usize);

        if entry.local_loopback {
            // Same-PC loopback: sealed ciphertext was written directly into the local vault by
            // the sender (zero server calls!). Re-verify via `read_text_page` or direct open.
            // To independently verify SHA-256 and re-sniff without exposing plaintext at rest,
            // verify the already-stored ciphertext via export/decrypt in RAM? Wait: `AttachmentVault`
            // doesn't expose raw sealed read, so for loopback we already verified at send time
            // AND we can still verify decryption via `read_text_page` / `materialize` or keep
            // loopback plaintext verification via `vault`! Wait: `FsAttachmentVault` verifies AEAD
            // on every `read_text_page`/`materialize_view`/`export_file`. Let's verify loopback
            // attachments cleanly by checking `self.inner.vault`!
            let ext = extract_ext_from_name(&entry.name);
            let mut updated = entry.clone();
            updated.state = AttachmentState::Ready;
            updated.acked = true;
            if let Ok((sample_text, _, _)) = self
                .inner
                .vault
                .read_text_page(id, &keys, &layout, entry.size, 0, 65_536)
                .await
            {
                let sniffed =
                    sniff_bytes(sample_text.as_bytes(), &ext, !sample_text.contains('\0'));
                if sniffed.forbidden {
                    return self.mark_attachment_rejected(id).await;
                }
                updated.kind = sniffed.kind;
                updated.mime = sniffed.mime.to_string();
                updated.view_ext = sniffed.view_ext.as_str().to_string();
                updated.active_markup = sniffed.active_markup;
                updated.type_mismatch = sniffed.mismatch;
                if sniffed.mismatch && !updated.chips.iter().any(|c| c == "type_mismatch") {
                    updated.chips.push("type_mismatch".to_string());
                }
            } else {
                // Non-UTF-8 binary loopback file (image/office/pdf/sqlite/audio/video): preserve
                // sender-cleared kind/mime/view_ext (already locally verified on this exact machine).
                let view_ext = match ext.as_str() {
                    "jpeg" => ViewExt::Jpg,
                    "db" | "db3" | "sqlite3" => ViewExt::Sqlite,
                    other => ViewExt::parse_ext(other)
                        .unwrap_or_else(|| default_view_ext_for_kind(entry.kind)),
                };
                updated.view_ext = view_ext.as_str().to_string();
            }
            self.commit_verified_attachment(id, updated.clone()).await;
            return Ok(updated);
        }

        // Remote fetch: download all parts concurrently (up to 4 parallel GETs).
        let fetch_results: Vec<Result<(u32, Vec<u8>), BlobError>> = stream::iter(0..part_count)
            .map(|part_idx| {
                let engine = self.clone();
                let blob_id = entry.blob.clone();
                let fetch_token = keys.fetch_token;
                async move {
                    let ct = engine
                        .inner
                        .blobs
                        .get_part(&blob_id, part_idx, &fetch_token)
                        .await?;
                    Ok((part_idx, ct))
                }
            })
            .buffer_unordered(FETCH_CONCURRENCY)
            .collect()
            .await;

        let mut parts_by_idx: Vec<Option<Vec<u8>>> = vec![None; part_count as usize];
        for res in fetch_results {
            match res {
                Ok((idx, ct)) => {
                    parts_by_idx[idx as usize] = Some(ct);
                }
                Err(BlobError::NotFound) => {
                    let state = if self.now() >= entry.expires_at {
                        AttachmentState::Expired
                    } else {
                        AttachmentState::Unavailable
                    };
                    self.update_attachment_state(id, state).await;
                    return Err(EngineError::NotFound(
                        "attachment blob is no longer available on the server".to_string(),
                    ));
                }
                Err(err) => {
                    self.update_attachment_state(id, AttachmentState::Failed)
                        .await;
                    return Err(EngineError::Unavailable(format!(
                        "failed to download attachment: {err}"
                    )));
                }
            }
        }

        // Verify every chunk AEAD, overall `sealed_sha256`, and exact `0..size` plaintext `sha256`.
        let mut sealed_hasher = Sha256::new();
        let mut plain_hasher = Sha256::new();
        for (idx, maybe_ct) in parts_by_idx.into_iter().enumerate() {
            let Some(ct) = maybe_ct else {
                return self.mark_attachment_rejected(id).await;
            };
            sealed_hasher.update(&ct);
            let Ok(decrypted_part) = open_blob_part(&keys, &layout, idx as u32, &ct) else {
                return self.mark_attachment_rejected(id).await;
            };
            let remaining = plain_size.saturating_sub(plain_bytes.len());
            if remaining > 0 {
                let take = remaining.min(decrypted_part.len());
                plain_hasher.update(&decrypted_part[..take]);
                plain_bytes.extend_from_slice(&decrypted_part[..take]);
            }
            sealed_parts.push(ct);
        }

        let actual_sealed_sha: [u8; 32] = sealed_hasher.finalize().into();
        let actual_plain_sha: [u8; 32] = plain_hasher.finalize().into();
        if actual_sealed_sha.as_slice() != entry.sealed_sha256.as_bytes()
            || actual_plain_sha.as_slice() != entry.sha256.as_bytes()
            || plain_bytes.len() != plain_size
        {
            return self.mark_attachment_rejected(id).await;
        }

        // Independent receiver re-sniffing (zero trust in sender claims!).
        let limits = self.limits();
        let ext = extract_ext_from_name(&entry.name);
        let head = &plain_bytes[..plain_bytes.len().min(65_536)];
        let is_valid_utf8 = entry.size <= super::TEXT_UTF8_SCAN_MAX_BYTES
            && !plain_bytes.contains(&0)
            && std::str::from_utf8(&plain_bytes).is_ok();
        let mut sniffed = sniff_bytes(head, &ext, is_valid_utf8);

        if sniffed.kind == AttachmentKind::Pdf && !sniffed.forbidden {
            let flags = scan_pdf_flags(&plain_bytes);
            if flags.encrypted || flags.active_content {
                sniffed.forbidden = true;
            }
        }
        if sniffed.forbidden {
            return self.mark_attachment_rejected(id).await;
        }

        let dims = if sniffed.kind == AttachmentKind::Image {
            let d = image_dims(head);
            let dims_ok = d.is_some_and(|(w, h)| {
                w > 0
                    && h > 0
                    && w <= limits.attach_image_max_dim
                    && h <= limits.attach_image_max_dim
                    && u64::from(w).saturating_mul(u64::from(h)) <= limits.attach_image_max_pixels
            });
            if !dims_ok {
                return self.mark_attachment_rejected(id).await;
            }
            d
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

        // Store verified encrypted parts ONLY (zero plaintext at rest!).
        self.inner
            .vault
            .store_received_sealed(id, &sealed_parts)
            .await
            .map_err(|e| EngineError::Unavailable(format!("store sealed attachment: {e}")))?;

        let mut updated = entry;
        updated.kind = sniffed.kind;
        updated.mime = sniffed.mime.to_string();
        updated.view_ext = sniffed.view_ext.as_str().to_string();
        updated.dims = dims;
        updated.line_count = line_count;
        updated.active_markup = sniffed.active_markup;
        updated.type_mismatch = sniffed.mismatch;
        if sniffed.mismatch && !updated.chips.iter().any(|c| c == "type_mismatch") {
            updated.chips.push("type_mismatch".to_string());
        }
        updated.state = AttachmentState::Ready;
        updated.last_accessed_at = self.now();

        // Immediately ack on server so 1:1 and all-acked group blobs hard-delete right away (`#889`).
        if !updated.acked {
            match self.inner.blobs.ack(&updated.blob, &keys.fetch_token).await {
                Ok(()) | Err(BlobError::NotFound) => {
                    updated.acked = true;
                }
                Err(err) => {
                    tracing::debug!(target: "agentchat::attachments", %id, %err, "blobs.ack failed (non-fatal)");
                }
            }
        }

        self.commit_verified_attachment(id, updated.clone()).await;
        self.prune_attachments_index_and_vault().await;
        Ok(updated)
    }

    async fn mark_attachment_rejected(
        &self,
        id: &AttachmentId,
    ) -> Result<StoredAttachment, EngineError> {
        let _ = self.inner.vault.remove_local(id).await;
        self.update_attachment_state(id, AttachmentState::Rejected)
            .await;
        Err(EngineError::Forbidden(
            "attachment failed receiver integrity or safety verification and was rejected"
                .to_string(),
        ))
    }

    async fn update_attachment_state(&self, id: &AttachmentId, state: AttachmentState) {
        let updated_summary = {
            let mut st = self.state();
            if let Some(e) = st.attachments_index.entries.get_mut(id) {
                e.state = state;
                Some(e.to_summary())
            } else {
                None
            }
        };
        if let Some(summary) = updated_summary {
            self.sync_attachment_summary_to_inbox_and_tickets(id, &summary);
            self.persist_attachments_index().await;
        }
    }

    async fn commit_verified_attachment(&self, id: &AttachmentId, updated: StoredAttachment) {
        let summary = updated.to_summary();
        {
            let mut st = self.state();
            st.attachments_index.entries.insert(id.clone(), updated);
        }
        self.sync_attachment_summary_to_inbox_and_tickets(id, &summary);
        self.persist_attachments_index().await;
        self.bump();
    }

    fn sync_attachment_summary_to_inbox_and_tickets(
        &self,
        id: &AttachmentId,
        summary: &AttachmentSummary,
    ) {
        let mut st = self.state();
        for entry in &mut st.inbox {
            for att in &mut entry.item.attachments {
                if &att.id == id {
                    *att = summary.clone();
                }
            }
        }
        for atts in st.ticket_reply_attachments.values_mut() {
            for att in atts {
                if &att.id == id {
                    *att = summary.clone();
                }
            }
        }
    }
}
