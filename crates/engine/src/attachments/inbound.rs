//! Inbound attachment ingestion, eager fetch within grace window, chunk AEAD + dual SHA-256
//! verification, independent receiver magic-byte re-sniffing, encrypted vault storage, and
//! durable commit-before-ack `blobs.ack` deletion trigger (ICR ATTACH-001).

use std::sync::Arc;
use std::time::Duration;

use agentchat_crypto::{
    BlobLayout, blob_part_count, derive_blob_keys, expected_sealed_len, open_blob_part,
};
use agentchat_ipc_contract::{AttachmentState, AttachmentSummary};
use agentchat_policy::attach::{MAX_BLOB_PARTS, SafeFileName};
use agentchat_policy::{PeerOrigin, demote_sentinel, risk_chips, sanitize};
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

fn sanitize_inbound_caption(raw: &str) -> Option<String> {
    let (clean, _) = sanitize(raw);
    let demoted: String = clean.trim().chars().map(demote_sentinel).collect();
    let trimmed = demoted.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Ensures an in-flight download entry is always removed and all waiters are woken even if the
/// task exits early or panics.
struct InFlightFetchGuard {
    engine: Engine,
    id: AttachmentId,
    notify: Arc<tokio::sync::Notify>,
}

impl Drop for InFlightFetchGuard {
    fn drop(&mut self) {
        self.engine
            .state()
            .in_flight_attachment_fetches
            .remove(&self.id);
        self.notify.notify_waiters();
    }
}

impl Engine {
    /// Registers inbound `AttachmentRef`s in the encrypted index under **receiver-minted local
    /// `AttachmentId`s** (never trusting sender-chosen wire IDs — Opus P0-2), eagerly fetches
    /// items whose cumulative size `<= attach_auto_fetch_bytes` (32 MiB) within
    /// `attach_fetch_grace_ms` (8 s) BEFORE ringing `Doorbell`, and returns receiver-attested
    /// [`AttachmentSummary`] rows.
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
            || refs.iter().any(|a| {
                a.size == 0
                    || a.size > limits.attach_max_file_bytes
                    || a.part_size == 0
                    || blob_part_count(&BlobLayout {
                        blob: a.blob.clone(),
                        padded_size: a.padded_size,
                        part_size: a.part_size,
                    }) > MAX_BLOB_PARTS
            })
        {
            return Vec::new();
        }

        let now = self.now();
        let auto_fetch_budget = limits.attach_auto_fetch_bytes;
        let mut cumulative: u64 = 0;
        let mut eager_ids: Vec<AttachmentId> = Vec::new();
        let mut registered_ids: Vec<AttachmentId> = Vec::with_capacity(refs.len());
        let mut loopback_copies: Vec<(AttachmentId, AttachmentId)> = Vec::new();

        {
            let mut st = self.state();
            for (idx, att) in refs.iter().enumerate() {
                // Idempotent replay lookup strictly scoped to the SAME `(grant, task, endpoint,
                // wire_id)` tuple — never colliding across sessions on the same PC or malicious
                // peers reusing another sender's wire `at_` ID (Opus P0-2).
                let existing_id = st
                    .attachments_index
                    .entries
                    .values()
                    .find(|e| {
                        !e.outbound
                            && e.grant == *grant
                            && e.ticket == *task
                            && e.endpoint.as_ref() == endpoint
                            && e.wire_id.as_ref() == Some(&att.id)
                    })
                    .map(|e| (e.id.clone(), e.state));
                if let Some((local_id, existing_state)) = existing_id {
                    registered_ids.push(local_id.clone());
                    if matches!(
                        existing_state,
                        AttachmentState::Downloading | AttachmentState::Deferred
                    ) && (is_loopback
                        || cumulative.saturating_add(att.size) <= auto_fetch_budget)
                    {
                        eager_ids.push(local_id);
                    }
                    cumulative = cumulative.saturating_add(att.size);
                    continue;
                }

                // Always mint a fresh receiver-owned local `AttachmentId`.
                let local_id = self.inner.ids.attachment();
                if is_loopback {
                    loopback_copies.push((att.id.clone(), local_id.clone()));
                }

                cumulative = cumulative.saturating_add(att.size);
                let should_eager = is_loopback || cumulative <= auto_fetch_budget;
                let initial_state = if should_eager {
                    AttachmentState::Downloading
                } else {
                    AttachmentState::Deferred
                };
                let safe_name = SafeFileName::new(&att.name).as_str().to_string();
                let clean_caption = att.caption.as_deref().and_then(sanitize_inbound_caption);
                let chips = risk_chips(
                    core::iter::once(safe_name.as_str()).chain(clean_caption.as_deref()),
                );
                let stored = StoredAttachment {
                    id: local_id.clone(),
                    wire_id: Some(att.id.clone()),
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
                st.attachments_index
                    .entries
                    .insert(local_id.clone(), stored);
                registered_ids.push(local_id.clone());
                if should_eager {
                    eager_ids.push(local_id);
                }
            }
        }
        // For same-PC loopback, isolate each receiving session's sealed copy under its own
        // receiver-minted `local_id` so sibling sessions and outbound entries never collide.
        for (wire_id, local_id) in loopback_copies {
            if let Err(err) = self
                .inner
                .vault
                .copy_received_sealed(&wire_id, &local_id)
                .await
            {
                tracing::warn!(
                    target: "agentchat::attachments",
                    %wire_id,
                    %local_id,
                    %err,
                    "failed to copy same-PC loopback sealed blob to local attachment ID"
                );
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
                // Grace elapsed: the active in-flight fetch keeps running uninterrupted inside its
                // own spawned task (Opus P0-3). Spawn a background coordinator to kick off any
                // remaining `Downloading` items (single-flight deduplicates automatically).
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

    /// Single-flight, non-cancellable inbound attachment download + verification + durable
    /// commit-before-ack (`Opus P0-3`). Calling futures (such as the 8 s `attach_fetch_grace_ms`
    /// timeout) can stop awaiting without cancelling the underlying download/commit/ack task.
    pub(crate) async fn fetch_and_verify_attachment(
        &self,
        id: &AttachmentId,
    ) -> Result<StoredAttachment, EngineError> {
        loop {
            let maybe_wait = {
                let mut st = self.state();
                if let Some(notify) = st.in_flight_attachment_fetches.get(id).cloned() {
                    Ok(notify)
                } else {
                    let Some(entry) = st.attachments_index.entries.get(id).cloned() else {
                        return Err(EngineError::NotFound(format!("attachment {id}")));
                    };
                    match entry.state {
                        AttachmentState::Ready => return Ok(entry),
                        AttachmentState::Rejected => {
                            return Err(EngineError::Forbidden(
                                "attachment was rejected by receiver verification".to_string(),
                            ));
                        }
                        AttachmentState::Expired => {
                            return Err(EngineError::NotFound(
                                "attachment has expired".to_string(),
                            ));
                        }
                        AttachmentState::Downloading
                        | AttachmentState::Deferred
                        | AttachmentState::Failed
                        | AttachmentState::Unavailable => {
                            let notify = Arc::new(tokio::sync::Notify::new());
                            st.in_flight_attachment_fetches
                                .insert(id.clone(), Arc::clone(&notify));
                            Err(notify)
                        }
                    }
                }
            };

            let notify = match maybe_wait {
                Ok(existing_notify) => existing_notify,
                Err(new_notify) => {
                    let engine = self.clone();
                    let task_id = id.clone();
                    let task_notify = Arc::clone(&new_notify);
                    self.inner.tasks.spawn(async move {
                        let _guard = InFlightFetchGuard {
                            engine: engine.clone(),
                            id: task_id.clone(),
                            notify: task_notify,
                        };
                        let _ = engine.fetch_and_verify_attachment_inner(&task_id).await;
                    });
                    new_notify
                }
            };

            // Register waiter before re-checking map so we cannot miss `notify_waiters()`.
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let still_running = self
                .state()
                .in_flight_attachment_fetches
                .get(id)
                .is_some_and(|n| Arc::ptr_eq(n, &notify));
            if still_running {
                notified.await;
            }

            let Some(entry) = self.state().attachments_index.entries.get(id).cloned() else {
                return Err(EngineError::NotFound(format!("attachment {id}")));
            };
            match entry.state {
                AttachmentState::Ready => return Ok(entry),
                AttachmentState::Rejected => {
                    return Err(EngineError::Forbidden(
                        "attachment failed receiver integrity or safety verification and was rejected"
                            .to_string(),
                    ));
                }
                AttachmentState::Expired => {
                    return Err(EngineError::NotFound("attachment has expired".to_string()));
                }
                AttachmentState::Unavailable => {
                    return Err(EngineError::NotFound(
                        "attachment blob is no longer available on the server".to_string(),
                    ));
                }
                AttachmentState::Failed => {
                    return Err(EngineError::Unavailable(
                        "failed to download attachment".to_string(),
                    ));
                }
                AttachmentState::Downloading | AttachmentState::Deferred => {
                    // Another concurrent caller may still be driving state transition; retry once.
                    continue;
                }
            }
        }
    }

    /// Core download, AEAD + dual SHA-256 verification, independent receiver re-sniffing, vault
    /// persistence, durable commit-before-ack, and server `blobs.ack`.
    async fn fetch_and_verify_attachment_inner(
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
        if part_count == 0 || part_count > MAX_BLOB_PARTS || expected_sealed_len(&layout).is_none()
        {
            return self.mark_attachment_rejected(id, None).await;
        }

        let plain_size = usize::try_from(entry.size).map_err(|_| {
            EngineError::Invalid("attachment size exceeds platform limits".to_string())
        })?;

        if entry.local_loopback {
            let plain_bytes = match self
                .inner
                .vault
                .read_received_plaintext(id, &keys, &layout, entry.size)
                .await
            {
                Ok(b) => b,
                Err(_) => return self.mark_attachment_rejected(id, None).await,
            };
            let actual_plain_sha: [u8; 32] = Sha256::digest(&plain_bytes).into();
            if actual_plain_sha.as_slice() != entry.sha256.as_bytes()
                || plain_bytes.len() != plain_size
            {
                return self.mark_attachment_rejected(id, None).await;
            }
            let Some(updated) = self.classify_verified_plaintext(entry, &plain_bytes) else {
                return self.mark_attachment_rejected(id, None).await;
            };
            self.commit_verified_attachment(id, updated.clone()).await;
            return Ok(updated);
        }

        // Remote fetch: download parts with bounded concurrency and abort IMMEDIATELY on first
        // error so a missing/corrupt blob never issues extra requests (Opus P1-2).
        let fetch_blob_id = entry.blob.clone();
        let mut part_stream = stream::iter(0..part_count)
            .map(|part_idx| {
                let engine = self.clone();
                let blob_id = fetch_blob_id.clone();
                let fetch_token = keys.fetch_token;
                async move {
                    let ct = engine
                        .inner
                        .blobs
                        .get_part(&blob_id, part_idx, &fetch_token)
                        .await?;
                    Ok::<(u32, Vec<u8>), BlobError>((part_idx, ct))
                }
            })
            .buffer_unordered(FETCH_CONCURRENCY);

        let mut parts_by_idx: Vec<Option<Vec<u8>>> = vec![None; part_count as usize];
        while let Some(res) = part_stream.next().await {
            match res {
                Ok((idx, ct)) => {
                    parts_by_idx[idx as usize] = Some(ct);
                }
                Err(BlobError::NotFound) => {
                    // Never downgrade `Ready` to `Unavailable`, and check if the local vault
                    // already has verified `.sealed` bytes before marking `Unavailable` (Opus P0-3).
                    if let Some(existing) = self.state().attachments_index.entries.get(id).cloned()
                        && existing.state == AttachmentState::Ready
                    {
                        return Ok(existing);
                    }
                    if let Ok(local_plain) = self
                        .inner
                        .vault
                        .read_received_plaintext(id, &keys, &layout, entry.size)
                        .await
                    {
                        let actual_plain_sha: [u8; 32] = Sha256::digest(&local_plain).into();
                        if actual_plain_sha.as_slice() == entry.sha256.as_bytes()
                            && local_plain.len() == plain_size
                            && let Some(mut recovered) =
                                self.classify_verified_plaintext(entry.clone(), &local_plain)
                        {
                            recovered.acked = true;
                            self.commit_verified_attachment(id, recovered.clone()).await;
                            return Ok(recovered);
                        }
                    }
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
                    if let Some(existing) = self.state().attachments_index.entries.get(id).cloned()
                        && existing.state == AttachmentState::Ready
                    {
                        return Ok(existing);
                    }
                    self.update_attachment_state(id, AttachmentState::Failed)
                        .await;
                    return Err(EngineError::Unavailable(format!(
                        "failed to download attachment: {err}"
                    )));
                }
            }
        }

        // Verify every chunk AEAD, overall `sealed_sha256`, and exact `0..size` plaintext `sha256`.
        let mut plain_bytes = Vec::with_capacity(plain_size);
        let mut sealed_parts: Vec<Vec<u8>> = Vec::with_capacity(part_count as usize);
        let mut sealed_hasher = Sha256::new();
        let mut plain_hasher = Sha256::new();
        for (idx, maybe_ct) in parts_by_idx.into_iter().enumerate() {
            let Some(ct) = maybe_ct else {
                return self.mark_attachment_rejected(id, None).await;
            };
            sealed_hasher.update(&ct);
            let Ok(decrypted_part) = open_blob_part(&keys, &layout, idx as u32, &ct) else {
                return self.mark_attachment_rejected(id, None).await;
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
            return self.mark_attachment_rejected(id, None).await;
        }

        // Independent receiver re-sniffing & safety checks (zero trust in sender claims!).
        let ack_ctx = (entry.blob.clone(), keys.fetch_token);
        let Some(mut updated) = self.classify_verified_plaintext(entry, &plain_bytes) else {
            // Astra P1-7: commit `Rejected, acked = false` FIRST, then STILL call `blobs.ack`
            // so the server deletes the discarded blob, then commit `acked = true`!
            return self.mark_attachment_rejected(id, Some(ack_ctx)).await;
        };

        // Opus P0-3 strict durability ordering:
        // 1. Write verified `.sealed` ciphertext to vault (zero plaintext at rest).
        self.inner
            .vault
            .store_received_sealed(id, &sealed_parts)
            .await
            .map_err(|e| EngineError::Unavailable(format!("store sealed attachment: {e}")))?;

        // 2. Commit `state = Ready, acked = false` to persisted `SecretStore` BEFORE calling ack!
        updated.state = AttachmentState::Ready;
        updated.acked = false;
        updated.last_accessed_at = self.now();
        self.commit_verified_attachment(id, updated.clone()).await;

        // 3. Call `blobs.ack` so server hard-deletes 1:1 / all-acked group blobs, then commit
        //    `acked = true` (leaving `acked = false` for startup/reconnect retry on failure).
        match self.inner.blobs.ack(&ack_ctx.0, &ack_ctx.1).await {
            Ok(()) | Err(BlobError::NotFound) => {
                updated.acked = true;
                self.mark_attachment_acked(id).await;
            }
            Err(err) => {
                tracing::debug!(
                    target: "agentchat::attachments",
                    %id,
                    %err,
                    "blobs.ack failed after durable Ready commit; will retry on reconnect"
                );
            }
        }

        self.prune_attachments_index_and_vault().await;
        Ok(updated)
    }

    /// Runs independent receiver media sniffing, full-file PDF / OOXML / image-dim safety checks,
    /// and line counting over verified `plain_bytes`. Returns `None` if forbidden/unsafe.
    fn classify_verified_plaintext(
        &self,
        mut entry: StoredAttachment,
        plain_bytes: &[u8],
    ) -> Option<StoredAttachment> {
        let limits = self.limits();
        let ext = extract_ext_from_name(&entry.name);
        let is_valid_utf8 = entry.size <= limits.attach_max_file_bytes
            && !plain_bytes.contains(&0)
            && std::str::from_utf8(plain_bytes).is_ok();
        let mut sniffed = sniff_bytes(plain_bytes, &ext, is_valid_utf8);

        if sniffed.kind == AttachmentKind::Pdf && !sniffed.forbidden {
            let flags = scan_pdf_flags(plain_bytes);
            if flags.encrypted || flags.active_content {
                sniffed.forbidden = true;
            }
        }
        if sniffed.forbidden {
            return None;
        }

        let dims = if sniffed.kind == AttachmentKind::Image {
            let d = image_dims(plain_bytes);
            let dims_required = !matches!(sniffed.view_ext.as_str(), "heic" | "avif");
            let dims_ok = match d {
                Some((w, h)) => {
                    w > 0
                        && h > 0
                        && w <= limits.attach_image_max_dim
                        && h <= limits.attach_image_max_dim
                        && u64::from(w).saturating_mul(u64::from(h))
                            <= limits.attach_image_max_pixels
                }
                None => !dims_required,
            };
            if !dims_ok {
                return None;
            }
            d
        } else {
            None
        };

        let line_count = if sniffed.kind == AttachmentKind::Text {
            std::str::from_utf8(plain_bytes)
                .ok()
                .map(|s| u32::try_from(s.lines().count()).unwrap_or(u32::MAX))
        } else {
            None
        };

        entry.kind = sniffed.kind;
        entry.mime = sniffed.mime.to_string();
        entry.view_ext = sniffed.view_ext.as_str().to_string();
        entry.dims = dims;
        entry.line_count = line_count;
        entry.active_markup = sniffed.active_markup;
        entry.type_mismatch = sniffed.mismatch;
        if sniffed.mismatch && !entry.chips.iter().any(|c| c == "type_mismatch") {
            entry.chips.push("type_mismatch".to_string());
        }
        entry.state = AttachmentState::Ready;
        entry.acked = entry.local_loopback;
        entry.last_accessed_at = self.now();
        Some(entry)
    }

    /// Startup & reconnect sweep retrying `blobs.ack` for any persisted `Ready` or `Rejected`
    /// inbound attachments whose `acked == false` (Opus P0-3 / P2-4 / Astra P1-7).
    pub(crate) fn retry_pending_attachment_acks(&self) {
        let pending: Vec<(AttachmentId, agentchat_protocol::BlobId, [u8; 32])> = {
            let st = self.state();
            st.attachments_index
                .entries
                .values()
                .filter(|e| {
                    !e.outbound
                        && !e.local_loopback
                        && !e.acked
                        && matches!(e.state, AttachmentState::Ready | AttachmentState::Rejected)
                })
                .map(|e| {
                    let keys = derive_blob_keys(&e.secret, &e.blob);
                    (e.id.clone(), e.blob.clone(), keys.fetch_token)
                })
                .collect()
        };
        if pending.is_empty() {
            return;
        }
        let engine = self.clone();
        self.inner.tasks.spawn(async move {
            let mut any_acked = false;
            for (id, blob_id, token) in pending {
                if engine.inner.shutdown.is_cancelled() {
                    break;
                }
                match engine.inner.blobs.ack(&blob_id, &token).await {
                    Ok(()) | Err(BlobError::NotFound) => {
                        let mut st = engine.state();
                        if let Some(e) = st.attachments_index.entries.get_mut(&id) {
                            e.acked = true;
                            any_acked = true;
                        }
                    }
                    Err(err) => {
                        tracing::debug!(
                            target: "agentchat::attachments",
                            %id,
                            %blob_id,
                            %err,
                            "pending blobs.ack retry failed; will retry on next reconnect"
                        );
                    }
                }
            }
            if any_acked {
                engine.persist_attachments_index().await;
            }
        });
    }

    async fn mark_attachment_acked(&self, id: &AttachmentId) {
        let changed = {
            let mut st = self.state();
            if let Some(e) = st.attachments_index.entries.get_mut(id) {
                e.acked = true;
                true
            } else {
                false
            }
        };
        if changed {
            self.persist_attachments_index().await;
        }
    }

    async fn mark_attachment_rejected(
        &self,
        id: &AttachmentId,
        ack_ctx: Option<(agentchat_protocol::BlobId, [u8; 32])>,
    ) -> Result<StoredAttachment, EngineError> {
        let _ = self.inner.vault.remove_local(id).await;
        {
            let mut st = self.state();
            if let Some(e) = st.attachments_index.entries.get_mut(id) {
                e.state = AttachmentState::Rejected;
                e.acked = ack_ctx.is_none() || e.local_loopback;
            }
        }
        let summary = self
            .state()
            .attachments_index
            .entries
            .get(id)
            .map(StoredAttachment::to_summary);
        if let Some(summary) = summary {
            self.sync_attachment_summary_to_inbox_and_tickets(id, &summary);
        }
        self.persist_attachments_index().await;

        if let Some((blob_id, token)) = ack_ctx {
            match self.inner.blobs.ack(&blob_id, &token).await {
                Ok(()) | Err(BlobError::NotFound) => {
                    self.mark_attachment_acked(id).await;
                }
                Err(err) => {
                    tracing::debug!(
                        target: "agentchat::attachments",
                        %id,
                        %blob_id,
                        %err,
                        "blobs.ack failed for rejected attachment; will retry on reconnect"
                    );
                }
            }
        }

        Err(EngineError::Forbidden(
            "attachment failed receiver integrity or safety verification and was rejected"
                .to_string(),
        ))
    }

    async fn update_attachment_state(&self, id: &AttachmentId, state: AttachmentState) {
        let updated_summary = {
            let mut st = self.state();
            if let Some(e) = st.attachments_index.entries.get_mut(id) {
                // Never downgrade an already-Ready attachment to Unavailable/Failed (Opus P0-3).
                if e.state == AttachmentState::Ready
                    && matches!(
                        state,
                        AttachmentState::Unavailable | AttachmentState::Failed
                    )
                {
                    return;
                }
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
