//! Persistent resumable outbound attachment upload jobs (`SecretStore("agentchat/attachment-jobs-v1")`),
//! stored strictly OUTSIDE SQLite `outbox` so N-1 rollback never transmits dangling envelopes
//! (ICR ATTACH-001).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use agentchat_crypto::{BLOB_TAG_LEN, BlobLayout, derive_blob_keys, expected_sealed_len};
use agentchat_ipc_contract::{AttachmentSendState, AttachmentState, SentAttachmentSummary};
use agentchat_policy::attach::{
    AttachScope, AttachVerdict, OutboundAttachment, OutboundAttachmentInput,
    clear_outbound_attachment,
};
use agentchat_policy::{Cleared, PeerOrigin};
use agentchat_ports::{BlobError, EndpointId};
use agentchat_protocol::{
    AttachmentId, AttachmentKind, AttachmentOutboundPolicy, AttachmentRef, B64, BlobId, BlobSecret,
    BodyKind, ContentRef, DeviceAddr, EnvelopeBody, GrantId, Intent, ParticipantId, ReasonCode,
    SharedSessionId, TaskId, TaskState, ThreadId, Timestamp,
};
use agentchat_scanner::{Sniffed, ViewExt};
use agentchat_server_contract::CreateBlobRequest;
use futures_util::stream::{self, StreamExt as _};
use serde::{Deserialize, Serialize};

use super::index::StoredAttachment;
use crate::engine::{Engine, EngineError};
use crate::pipeline::outbound::SendOutcome;
use crate::room::audience::RoomWide;
use crate::room::history::RoomHistoryRecordSpec;
use crate::room::model::{DeliveryClass, FanoutSpec, HostRoomMember, MessageParts};

/// Encrypted `SecretStore` key persisting in-flight outbound attachment upload jobs.
pub const ATTACHMENT_JOBS_KEY: &str = "agentchat/attachment-jobs-v1";
pub(crate) const ATTACHMENT_JOBS_AAD: &[u8] = b"agentchat/v1/attachment-jobs-v1";

/// Maximum concurrent part PUTs for small (<= 1 MiB) parts; larger parts upload 1 at a time so
/// slow uplinks do not split bandwidth (Opus P1-7).
const UPLOAD_CONCURRENCY: usize = 2;
const LARGE_PART_SEQUENTIAL_THRESHOLD_BYTES: u32 = 1_024 * 1_024;

/// One encrypted blob tracked inside a [`PendingUploadJob`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingBlobUpload {
    pub attachment_id: AttachmentId,
    pub blob: BlobId,
    pub secret: BlobSecret,
    pub name: String,
    pub kind: AttachmentKind,
    pub mime: String,
    pub view_ext: String,
    #[serde(default)]
    pub active_markup: bool,
    pub size: u64,
    pub padded_size: u64,
    pub part_size: u32,
    pub part_count: u32,
    pub sha256: B64,
    pub sealed_sha256: B64,
    pub part_sha256s: Vec<B64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dims: Option<(u32, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    #[serde(default)]
    pub uploaded_parts: BTreeSet<u32>,
    #[serde(default)]
    pub completed: bool,
    pub expires_at: Timestamp,
}

impl PendingBlobUpload {
    #[must_use]
    pub fn to_attachment_ref(&self) -> AttachmentRef {
        AttachmentRef {
            id: self.attachment_id.clone(),
            blob: self.blob.clone(),
            secret: self.secret.clone(),
            name: self.name.clone(),
            mime: self.mime.clone(),
            kind: self.kind,
            size: self.size,
            padded_size: self.padded_size,
            part_size: self.part_size,
            sha256: self.sha256.clone(),
            sealed_sha256: self.sealed_sha256.clone(),
            expires_at: self.expires_at,
            dims: self.dims,
            line_count: self.line_count,
            caption: self.caption.clone(),
        }
    }

    #[must_use]
    pub fn to_sent_summary(
        &self,
        state: AttachmentSendState,
        reason: Option<ReasonCode>,
    ) -> SentAttachmentSummary {
        SentAttachmentSummary {
            id: self.attachment_id.clone(),
            name: self.name.clone(),
            kind: self.kind,
            size_bytes: self.size,
            state,
            reason,
        }
    }
}

/// Destination envelope action executed ONLY after all blobs in a [`PendingUploadJob`] complete.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PendingUploadTarget {
    /// Standard 1:1 request or reply, or guest-to-host room request / private message.
    Envelope {
        to: DeviceAddr,
        grant: GrantId,
        body: EnvelopeBody,
        #[serde(default)]
        tainted_turn_active: bool,
        #[serde(default)]
        record_guest_seen: bool,
    },
    /// Host group broadcast / subset / optional reply fan-out (O(1) upload -> N members).
    HostGroupFanout {
        room_session: SharedSessionId,
        room_title: String,
        thread: ThreadId,
        to_participants: Vec<ParticipantId>,
        to_sessions: Vec<SharedSessionId>,
        to_label: String,
        text: String,
        refs: Vec<ContentRef>,
        intent: Intent,
        auto: bool,
        quiet: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        in_reply_to: Option<TaskId>,
    },
    /// Host directed group ask to one member + quiet bystander ride-along.
    HostGroupDirected {
        room_session: SharedSessionId,
        room_title: String,
        target_grant: GrantId,
        target_device: DeviceAddr,
        send_grant: GrantId,
        target_participant: ParticipantId,
        target_session: SharedSessionId,
        target_label: String,
        body: EnvelopeBody,
        text: String,
        refs: Vec<ContentRef>,
        intent: Intent,
        auto: bool,
    },
}

/// One resumable outbound attachment upload job persisted in `agentchat/attachment-jobs-v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUploadJob {
    pub task: TaskId,
    pub grant: GrantId,
    #[serde(default)]
    pub recipient_grants: Vec<GrantId>,
    #[serde(default)]
    pub delete_on_ack: bool,
    pub created_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<EndpointId>,
    pub blobs: Vec<PendingBlobUpload>,
    pub target: PendingUploadTarget,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_for: Vec<String>,
    #[serde(default)]
    pub cancelled: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StoredAttachmentJobs {
    #[serde(default)]
    jobs: BTreeMap<TaskId, PendingUploadJob>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_participant: Option<ParticipantId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_url: Option<String>,
}

/// Outcome of attempting an upload within the inline 8-second budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UploadRunOutcome {
    /// All blobs uploaded and the envelope was sealed & sent inline.
    Sent {
        outcome: SendOutcome,
        summaries: Vec<SentAttachmentSummary>,
    },
    /// Upload did not finish within `attach_inline_upload_budget_ms`; continuing reliably in background.
    UploadingInBackground {
        summaries: Vec<SentAttachmentSummary>,
    },
}

fn is_permanent_blob_error(err: &BlobError) -> bool {
    // Opus P2-10: treat `BlobError::Quota` (HTTP 429 rate-limit/quota) and `BlobError::Network`
    // (including HTTP 503 during rolling server deploys) as transient retries rather than
    // permanently aborting the upload job.
    matches!(
        err,
        BlobError::Unsupported
            | BlobError::Unauthorized
            | BlobError::TooLarge
            | BlobError::Conflict
    )
}

fn blob_error_to_reason(err: &BlobError) -> ReasonCode {
    match err {
        BlobError::TooLarge | BlobError::Quota => ReasonCode::TooLarge,
        BlobError::Unauthorized => ReasonCode::NotAuthorized,
        BlobError::Unsupported => ReasonCode::UnsupportedVersion,
        _ => ReasonCode::Unavailable,
    }
}

fn static_mime_for_kind(mime: &str) -> &'static str {
    match mime {
        "image/png" => "image/png",
        "image/jpeg" => "image/jpeg",
        "image/webp" => "image/webp",
        "image/gif" => "image/gif",
        "image/heic" => "image/heic",
        "image/avif" => "image/avif",
        "application/pdf" => "application/pdf",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        }
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => {
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        }
        "application/vnd.openxmlformats-officedocument.presentationml.presentation" => {
            "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        }
        "application/msword" => "application/msword",
        "application/vnd.ms-excel" => "application/vnd.ms-excel",
        "application/vnd.ms-powerpoint" => "application/vnd.ms-powerpoint",
        "application/vnd.sqlite3" => "application/vnd.sqlite3",
        "audio/mpeg" => "audio/mpeg",
        "audio/wav" => "audio/wav",
        "audio/ogg" => "audio/ogg",
        "audio/mp4" => "audio/mp4",
        "audio/flac" => "audio/flac",
        "video/mp4" => "video/mp4",
        "video/webm" => "video/webm",
        "text/markdown" => "text/markdown",
        "application/json" => "application/json",
        "text/csv" => "text/csv",
        "text/x-diff" => "text/x-diff",
        "application/toml" => "application/toml",
        "application/yaml" => "application/yaml",
        _ => "text/plain",
    }
}

impl Engine {
    /// Loads pending outbound attachment upload jobs on daemon startup.
    pub(crate) async fn load_attachment_jobs(&self) {
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret::<StoredAttachmentJobs>(
                ATTACHMENT_JOBS_KEY,
                ATTACHMENT_JOBS_AAD,
            )
            .await
        };
        let Some(stored) = loaded else {
            return;
        };
        let me = self.me();
        let current_server = self.state().server_url.clone();
        if stored
            .owner_participant
            .as_ref()
            .is_some_and(|p| p != &me.participant)
        {
            return;
        }
        if let (Some(a), Some(b)) = (&stored.server_url, &current_server)
            && a != b
        {
            return;
        }
        let mut st = self.state();
        for (task, job) in stored.jobs {
            if !job.cancelled {
                let summaries: Vec<SentAttachmentSummary> = job
                    .blobs
                    .iter()
                    .map(|b| b.to_sent_summary(AttachmentSendState::Uploading, None))
                    .collect();
                st.ticket_sent_attachments.insert(task.clone(), summaries);
                if !job.omitted_for.is_empty() {
                    st.ticket_attachments_omitted_for
                        .insert(task.clone(), job.omitted_for.clone());
                }
                st.attachment_jobs.insert(task, job);
            }
        }
    }

    /// Persists all pending outbound attachment upload jobs to `SecretStore("agentchat/attachment-jobs-v1")`.
    pub(crate) async fn persist_attachment_jobs(&self) {
        let snapshot = {
            let me = self.me();
            let st = self.state();
            StoredAttachmentJobs {
                jobs: st.attachment_jobs.clone(),
                owner_participant: Some(me.participant),
                server_url: st.server_url.clone(),
            }
        };
        let _guard = self.inner.secrets_lock.lock().await;
        if let Err(err) = self
            .put_encrypted_secret(ATTACHMENT_JOBS_KEY, ATTACHMENT_JOBS_AAD, &snapshot)
            .await
        {
            tracing::warn!(target: "agentchat::attachments", %err, "failed to persist attachment upload jobs");
        }
    }

    /// Persists `job`, attempts to complete all blob uploads within `attach_inline_upload_budget_ms`
    /// (8 s), and either finalizes inline or detaches to a background task returning `Uploading`.
    pub(crate) async fn submit_upload_job(
        &self,
        job: PendingUploadJob,
        cleared: Vec<Cleared<OutboundAttachment>>,
    ) -> Result<UploadRunOutcome, EngineError> {
        let task = job.task.clone();
        let uploading_summaries: Vec<SentAttachmentSummary> = job
            .blobs
            .iter()
            .map(|b| b.to_sent_summary(AttachmentSendState::Uploading, None))
            .collect();
        {
            let mut st = self.state();
            st.attachment_jobs.insert(task.clone(), job);
            st.ticket_sent_attachments
                .insert(task.clone(), uploading_summaries.clone());
        }
        self.persist_attachment_jobs().await;

        let budget_ms = u64::from(self.limits().attach_inline_upload_budget_ms);
        let upload_res = tokio::time::timeout(
            Duration::from_millis(budget_ms),
            self.upload_job_blobs(&task),
        )
        .await;

        match upload_res {
            Ok(Ok(())) => {
                let outcome = Box::pin(self.finalize_upload_job(&task, Some(cleared))).await?;
                let summaries = self
                    .state()
                    .ticket_sent_attachments
                    .get(&task)
                    .cloned()
                    .unwrap_or(uploading_summaries);
                Ok(UploadRunOutcome::Sent { outcome, summaries })
            }
            Ok(Err(err)) if is_permanent_blob_error(&err) => {
                let reason = blob_error_to_reason(&err);
                self.abort_upload_job(&task, reason).await;
                Err(EngineError::Unavailable(format!(
                    "attachment upload failed: {err}"
                )))
            }
            Ok(Err(_)) | Err(_) => {
                // Transient error or 8 s inline budget elapsed: return immediately with
                // `AttachmentSendState::Uploading` and finish reliably in the background!
                self.spawn_background_upload_job(task);
                Ok(UploadRunOutcome::UploadingInBackground {
                    summaries: uploading_summaries,
                })
            }
        }
    }

    /// Spawns a deduplicated background task that finishes uploading and finalizes `task`.
    pub(crate) fn spawn_background_upload_job(&self, task: TaskId) {
        {
            let mut st = self.state();
            if !st.attachment_jobs.contains_key(&task)
                || !st.active_upload_jobs.insert(task.clone())
            {
                return;
            }
        }
        let engine = self.clone();
        self.inner.tasks.spawn(async move {
            let mut attempt: u32 = 0;
            loop {
                if engine.inner.shutdown.is_cancelled() {
                    break;
                }
                let maybe_job = engine.state().attachment_jobs.get(&task).cloned();
                let Some(job_snap) = maybe_job else {
                    break;
                };
                if job_snap.cancelled {
                    break;
                }
                // Opus P1-7: enforce a terminal deadline at `blob.expires_at` so a job never
                // stays `Uploading` forever on an unreachable uplink.
                let now = engine.now();
                if job_snap.blobs.iter().any(|b| now >= b.expires_at) {
                    engine.abort_upload_job(&task, ReasonCode::Expired).await;
                    break;
                }
                match engine.upload_job_blobs(&task).await {
                    Ok(()) => {
                        // Astra P1-3: retry `finalize_upload_job` on transient relay errors
                        // instead of breaking out of the loop!
                        match engine.finalize_upload_job(&task, None).await {
                            Ok(_) => break,
                            Err(
                                EngineError::Forbidden(_)
                                | EngineError::Invalid(_)
                                | EngineError::NotFound(_),
                            ) => {
                                engine
                                    .abort_upload_job(&task, ReasonCode::NotAuthorized)
                                    .await;
                                break;
                            }
                            Err(err) => {
                                attempt = attempt.saturating_add(1);
                                tracing::debug!(
                                    target: "agentchat::attachments",
                                    %task,
                                    %err,
                                    attempt,
                                    "transient finalize_upload_job failure; retrying"
                                );
                                let delay_s = (1u64 << attempt.min(5)).min(30);
                                tokio::select! {
                                    () = engine.inner.shutdown.cancelled() => break,
                                    () = tokio::time::sleep(Duration::from_secs(delay_s)) => {}
                                }
                            }
                        }
                    }
                    Err(err) if is_permanent_blob_error(&err) => {
                        engine
                            .abort_upload_job(&task, blob_error_to_reason(&err))
                            .await;
                        break;
                    }
                    Err(err) => {
                        attempt = attempt.saturating_add(1);
                        tracing::debug!(target: "agentchat::attachments", %task, %err, attempt, "transient blob upload failure; retrying");
                        let delay_s = (1u64 << attempt.min(5)).min(30);
                        tokio::select! {
                            () = engine.inner.shutdown.cancelled() => break,
                            () = tokio::time::sleep(Duration::from_secs(delay_s)) => {}
                        }
                    }
                }
            }
            engine.state().active_upload_jobs.remove(&task);
        });
    }

    /// Resumes all persisted incomplete upload jobs (called on `reconcile_on_start` and reconnect).
    pub(crate) fn resume_pending_attachment_jobs(&self) {
        let tasks: Vec<TaskId> = self
            .state()
            .attachment_jobs
            .iter()
            .filter(|(_, j)| !j.cancelled)
            .map(|(tk, _)| tk.clone())
            .collect();
        for task in tasks {
            self.spawn_background_upload_job(task);
        }
    }

    /// Refreshes active room member grants and anchor grant for host group jobs before each
    /// `POST /blobs` attempt so a single departed/revoked member never fails the whole upload
    /// when other capable room members remain active (Astra P1-4).
    async fn refresh_host_group_job_grants(
        &self,
        task: &TaskId,
    ) -> Result<(GrantId, Vec<GrantId>, bool), BlobError> {
        let job = self
            .state()
            .attachment_jobs
            .get(task)
            .cloned()
            .ok_or(BlobError::NotFound)?;

        let (room_session, required_target) = match &job.target {
            PendingUploadTarget::HostGroupFanout { room_session, .. } => (room_session, None),
            PendingUploadTarget::HostGroupDirected {
                room_session,
                target_grant,
                ..
            } => (room_session, Some(target_grant)),
            PendingUploadTarget::Envelope { .. } => {
                return Ok((job.grant, job.recipient_grants, false));
            }
        };

        let (live_remotes, has_local_member) = {
            let st = self.state();
            let Some(hr) = st.host_rooms.get(room_session) else {
                return Err(BlobError::Unauthorized);
            };
            if let Some(tg) = required_target
                && !hr.members.contains_key(tg)
            {
                return Err(BlobError::Unauthorized);
            }
            let mut remotes = Vec::new();
            let mut has_local = false;
            for m in hr.members.values() {
                if !crate::room::roster::member_attachments_capable(&st, m) {
                    continue;
                }
                if m.local_pair {
                    has_local = true;
                } else {
                    remotes.push(m.grant.clone());
                }
            }
            (remotes, has_local)
        };

        if live_remotes.is_empty() {
            if has_local_member {
                // All remaining capable members are on this same PC — skip remote blob upload.
                return Ok((job.grant, Vec::new(), true));
            }
            return Err(BlobError::Unauthorized);
        }

        // Preserve any originally targeted subset that is still live; fall back to full live
        // remote cohort if all originally listed grants were replaced/rebound.
        let mut filtered: Vec<GrantId> = job
            .recipient_grants
            .iter()
            .filter(|g| live_remotes.contains(g))
            .cloned()
            .collect();
        if filtered.is_empty() {
            if required_target.is_some() {
                return Err(BlobError::Unauthorized);
            }
            filtered = live_remotes;
        }
        let anchor = if filtered.contains(&job.grant) {
            job.grant.clone()
        } else {
            filtered[0].clone()
        };

        if anchor != job.grant || filtered != job.recipient_grants {
            {
                let mut st = self.state();
                if let Some(j) = st.attachment_jobs.get_mut(task) {
                    j.grant = anchor.clone();
                    j.recipient_grants = filtered.clone();
                }
            }
            self.persist_attachment_jobs().await;
        }
        Ok((anchor, filtered, false))
    }

    /// Uploads all remaining parts and calls `complete` for every blob in `task`.
    async fn upload_job_blobs(&self, task: &TaskId) -> Result<(), BlobError> {
        let job = {
            let st = self.state();
            st.attachment_jobs.get(task).cloned()
        }
        .ok_or(BlobError::NotFound)?;
        if job.cancelled {
            return Err(BlobError::NotFound);
        }

        let (active_grant, active_recipients, skip_remote_upload) =
            self.refresh_host_group_job_grants(task).await?;
        if skip_remote_upload {
            return Ok(());
        }

        for blob_idx in 0..job.blobs.len() {
            let blob_entry = {
                let st = self.state();
                st.attachment_jobs
                    .get(task)
                    .and_then(|j| j.blobs.get(blob_idx))
                    .cloned()
            }
            .ok_or(BlobError::NotFound)?;
            if blob_entry.completed {
                continue;
            }
            let keys = derive_blob_keys(&blob_entry.secret, &blob_entry.blob);
            let layout = BlobLayout {
                blob: blob_entry.blob.clone(),
                padded_size: blob_entry.padded_size,
                part_size: blob_entry.part_size,
            };
            let sealed_bytes = expected_sealed_len(&layout).ok_or(BlobError::Conflict)?;
            let sealed_part_bytes = blob_entry
                .part_size
                .checked_add(BLOB_TAG_LEN as u32)
                .ok_or(BlobError::TooLarge)?;

            let req = CreateBlobRequest {
                id: blob_entry.blob.clone(),
                grant: active_grant.clone(),
                recipient_grants: active_recipients.clone(),
                fetch_verifier: B64(keys.fetch_verifier.to_vec()),
                sealed_bytes,
                part_bytes: sealed_part_bytes,
                sealed_sha256: blob_entry.sealed_sha256.clone(),
                delete_on_ack: job.delete_on_ack,
            };
            let status = self.inner.blobs.create(&req).await?;
            if status.complete {
                {
                    let mut st = self.state();
                    if let Some(b) = st
                        .attachment_jobs
                        .get_mut(task)
                        .and_then(|j| j.blobs.get_mut(blob_idx))
                    {
                        b.completed = true;
                        b.expires_at = status.expires_at;
                    }
                }
                self.persist_attachment_jobs().await;
                continue;
            }

            let server_uploaded: BTreeSet<u32> = status.uploaded_parts.into_iter().collect();
            let missing_parts: Vec<u32> = (0..blob_entry.part_count)
                .filter(|p| !server_uploaded.contains(p))
                .collect();

            // Upload > 1 MiB parts sequentially (1 at a time) so slow uplinks never split
            // bandwidth across concurrent 25 MiB PUTs (Opus P1-7).
            let concurrency = if blob_entry.part_size > LARGE_PART_SEQUENTIAL_THRESHOLD_BYTES {
                1
            } else {
                UPLOAD_CONCURRENCY
            };
            let blob_id = blob_entry.blob.clone();
            let part_hashes = blob_entry.part_sha256s.clone();
            let results: Vec<Result<u32, BlobError>> = stream::iter(missing_parts)
                .map(|part_idx| {
                    let engine = self.clone();
                    let blob_id = blob_id.clone();
                    let part_hash = part_hashes.get(part_idx as usize).cloned();
                    async move {
                        let bytes = engine
                            .inner
                            .vault
                            .load_outbound_part(&blob_id, part_idx)
                            .await
                            .map_err(|e| BlobError::Network(format!("load outbound part: {e}")))?;
                        let hash_bytes: [u8; 32] = part_hash
                            .and_then(|h| h.as_bytes().try_into().ok())
                            .ok_or(BlobError::Conflict)?;
                        engine
                            .inner
                            .blobs
                            .put_part(&blob_id, part_idx, &hash_bytes, bytes)
                            .await?;
                        Ok(part_idx)
                    }
                })
                .buffer_unordered(concurrency)
                .collect()
                .await;

            let mut first_err: Option<BlobError> = None;
            let mut newly_uploaded = Vec::new();
            for res in results {
                match res {
                    Ok(p) => newly_uploaded.push(p),
                    Err(e) if first_err.is_none() => first_err = Some(e),
                    Err(_) => {}
                }
            }
            if !newly_uploaded.is_empty() {
                {
                    let mut st = self.state();
                    if let Some(b) = st
                        .attachment_jobs
                        .get_mut(task)
                        .and_then(|j| j.blobs.get_mut(blob_idx))
                    {
                        for p in newly_uploaded {
                            b.uploaded_parts.insert(p);
                        }
                    }
                }
                self.persist_attachment_jobs().await;
            }
            if let Some(err) = first_err {
                return Err(err);
            }

            let completed_status = self.inner.blobs.complete(&blob_entry.blob).await?;
            {
                let mut st = self.state();
                if let Some(b) = st
                    .attachment_jobs
                    .get_mut(task)
                    .and_then(|j| j.blobs.get_mut(blob_idx))
                {
                    b.completed = true;
                    b.expires_at = completed_status.expires_at;
                }
            }
            self.persist_attachment_jobs().await;
        }
        Ok(())
    }

    /// Reconstructs Law L6 `Cleared<OutboundAttachment>` proofs for a persisted upload job resumed
    /// across a daemon restart (all files were already scope-gated, path-fenced, sniffed, and
    /// cleared at submission time; never re-opens the source file).
    fn re_clear_persisted_job_blobs(
        &self,
        job: &PendingUploadJob,
    ) -> Result<Vec<Cleared<OutboundAttachment>>, EngineError> {
        let now = self.now();
        let limits = self.limits();
        let dummy_env = self.inner.ids.envelope();
        let mut out = Vec::with_capacity(job.blobs.len());
        for b in &job.blobs {
            let sha256: [u8; 32] = b
                .sha256
                .as_bytes()
                .try_into()
                .map_err(|_| EngineError::Internal("corrupt persisted sha256".to_string()))?;
            let view_ext = ViewExt::parse_ext(&b.view_ext).unwrap_or(ViewExt::Txt);
            let sniffed = Sniffed {
                kind: b.kind,
                mime: static_mime_for_kind(&b.mime),
                view_ext,
                forbidden: false,
                block_reason: None,
                mismatch: false,
                active_markup: b.active_markup,
                pdf_active_content: false,
                pdf_encrypted: false,
            };
            match clear_outbound_attachment(&OutboundAttachmentInput {
                envelope_id: &dummy_env,
                now,
                scope: AttachScope::UserFiles,
                outbound_policy: AttachmentOutboundPolicy::AllowOwnComputerWorkspace,
                raw_name: &b.name,
                caption: b.caption.as_deref(),
                size: b.size,
                sha256,
                sniffed,
                dims: b.dims,
                line_count: b.line_count,
                limits,
                repo_policy: None,
                path_is_denied: false,
            }) {
                AttachVerdict::Clear(c) => out.push(c),
                AttachVerdict::Block { message, .. } => {
                    return Err(EngineError::Forbidden(message.to_string()));
                }
            }
        }
        Ok(out)
    }

    /// Rechecks grant validity, seals and sends the deferred envelope(s) with completed
    /// `AttachmentRef`s, deletes immutable outbound sealed parts, removes the job, and records
    /// outbound attachment entries in `attachments_index`.
    pub(crate) async fn finalize_upload_job(
        &self,
        task: &TaskId,
        inline_cleared: Option<Vec<Cleared<OutboundAttachment>>>,
    ) -> Result<SendOutcome, EngineError> {
        let Some(job) = self.state().attachment_jobs.get(task).cloned() else {
            return Err(EngineError::NotFound(format!("upload job {task}")));
        };
        if job.cancelled {
            for b in &job.blobs {
                let _ = self.inner.blobs.delete(&b.blob).await;
            }
            self.cleanup_upload_job(task, &job).await;
            return Ok(SendOutcome::Blocked(ReasonCode::NotAuthorized));
        }

        // Recheck grant validity before sealing & transmitting!
        let now = self.now();
        let grant_revoked = self.state().revoked_received.contains(&job.grant)
            || matches!(
                self.inner.store.grant(&job.grant).await,
                Ok(Some(g)) if g.revoked || g.expires_at.is_some_and(|e| e <= now)
            );
        if grant_revoked {
            self.abort_upload_job(task, ReasonCode::NotAuthorized).await;
            return Ok(SendOutcome::Blocked(ReasonCode::NotAuthorized));
        }

        let cleared = match inline_cleared {
            Some(c) => c,
            None => self.re_clear_persisted_job_blobs(&job)?,
        };
        let att_refs: Vec<AttachmentRef> = job
            .blobs
            .iter()
            .map(PendingBlobUpload::to_attachment_ref)
            .collect();

        let send_outcome = match &job.target {
            PendingUploadTarget::Envelope {
                to,
                grant,
                body,
                tainted_turn_active,
                record_guest_seen,
            } => {
                let mut final_body = body.clone();
                match &mut final_body.kind {
                    BodyKind::Request(r) => r.attachments = att_refs.clone(),
                    BodyKind::Reply(r) => r.attachments = att_refs.clone(),
                    BodyKind::Status(_) | BodyKind::Control(_) => {}
                }
                let res = self
                    .send_body_with_attachments(
                        to,
                        grant,
                        final_body,
                        *tainted_turn_active,
                        &cleared,
                        None,
                    )
                    .await?;
                if *record_guest_seen && let SendOutcome::Sent { ref envelope, .. } = res {
                    self.record_guest_room_seen_envelope(grant, envelope.clone())
                        .await;
                }
                res
            }
            PendingUploadTarget::HostGroupFanout {
                room_session,
                room_title,
                thread,
                to_participants,
                to_sessions,
                to_label,
                text,
                refs,
                intent,
                auto,
                quiet,
                in_reply_to,
            } => {
                let members: Vec<HostRoomMember> = self
                    .state()
                    .host_rooms
                    .get(room_session)
                    .map(|hr| hr.members.values().cloned().collect())
                    .unwrap_or_default();
                if members.iter().any(|m| m.local_pair) {
                    self.seed_local_loopback_vault_for_job(&job).await;
                }
                let host_author = self.own_room_author(room_title);
                let host_label = crate::room::format_member_label(
                    &host_author.handle,
                    &host_author.display_name,
                );
                let delivery_class = if *quiet {
                    DeliveryClass::QuietRideAlong
                } else {
                    DeliveryClass::Optional
                };
                match Box::pin(self.hub_fanout_members(FanoutSpec {
                    proof: RoomWide::for_public_send(),
                    room_session,
                    room_title,
                    thread,
                    author: None,
                    author_label: &host_label,
                    to_participants,
                    to_sessions,
                    to_label,
                    parts: MessageParts {
                        text,
                        refs,
                        attachments: &att_refs,
                    },
                    cleared_attachments: &cleared,
                    relay_delivery: None,
                    intent: *intent,
                    delivery_class,
                    auto: *auto,
                    in_reply_to: in_reply_to.clone(),
                    recipients: &members,
                    exclude_grant: None,
                    skip_legacy_recipients: false,
                }))
                .await
                {
                    Ok(report) if !report.delivered_grants.is_empty() => {
                        let hist_env = report
                            .delivered_envelopes
                            .first()
                            .map(|(_, e)| e.clone())
                            .unwrap_or_else(|| self.inner.ids.envelope());
                        let _ = self
                            .record_room_history_entry(RoomHistoryRecordSpec {
                                proof: RoomWide::for_public_send(),
                                room_session: room_session.clone(),
                                envelope_id: hist_env.clone(),
                                sent_at: self.now(),
                                thread: thread.clone(),
                                author: host_author,
                                to: to_participants.clone(),
                                to_sessions: to_sessions.clone(),
                                reply_expected: false,
                                text: text.clone(),
                                attachments: att_refs.clone(),
                                member_envelopes: report.delivered_envelopes,
                            })
                            .await;
                        self.set_ticket_state(task, TaskState::Completed, None);
                        let _ = self
                            .inner
                            .store
                            .task_set(task, TaskState::Completed, None, None)
                            .await;
                        SendOutcome::Sent {
                            envelope: hist_env,
                            redactions: 0,
                            delivered_live: true,
                        }
                    }
                    Ok(_) => SendOutcome::Blocked(ReasonCode::Unavailable),
                    Err(code) => SendOutcome::Blocked(code),
                }
            }
            PendingUploadTarget::HostGroupDirected {
                room_session,
                room_title,
                target_grant,
                target_device,
                send_grant,
                target_participant,
                target_session,
                target_label,
                body,
                text,
                refs,
                intent,
                auto,
            } => {
                let mut final_body = body.clone();
                if let BodyKind::Request(r) = &mut final_body.kind {
                    r.attachments = att_refs.clone();
                }
                if self
                    .state()
                    .host_rooms
                    .get(room_session)
                    .is_some_and(|hr| hr.members.values().any(|m| m.local_pair))
                {
                    self.seed_local_loopback_vault_for_job(&job).await;
                }
                let res = self
                    .send_body_with_attachments(
                        target_device,
                        send_grant,
                        final_body,
                        false,
                        &cleared,
                        None,
                    )
                    .await?;
                if let SendOutcome::Sent { ref envelope, .. } = res {
                    let advanced = {
                        let mut st = self.state();
                        if let Some(hr) = st.host_rooms.get_mut(room_session) {
                            let _ = hr.next_seq_for_member(target_grant);
                            true
                        } else {
                            false
                        }
                    };
                    if advanced {
                        self.persist_rooms().await;
                    }
                    let bystanders: Vec<HostRoomMember> = self
                        .state()
                        .host_rooms
                        .get(room_session)
                        .map(|hr| {
                            hr.members
                                .values()
                                .filter(|m| &m.grant != target_grant)
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default();
                    let host_author = self.own_room_author(room_title);
                    let host_label = crate::room::format_member_label(
                        &host_author.handle,
                        &host_author.display_name,
                    );
                    let bystander_report = self
                        .hub_fanout_members(FanoutSpec {
                            proof: RoomWide::for_public_send(),
                            room_session,
                            room_title,
                            thread: &body.thread,
                            author: None,
                            author_label: &host_label,
                            to_participants: std::slice::from_ref(target_participant),
                            to_sessions: std::slice::from_ref(target_session),
                            to_label: target_label,
                            parts: MessageParts {
                                text,
                                refs,
                                attachments: &att_refs,
                            },
                            cleared_attachments: &cleared,
                            relay_delivery: None,
                            intent: *intent,
                            delivery_class: DeliveryClass::QuietRideAlong,
                            auto: *auto,
                            in_reply_to: None,
                            recipients: &bystanders,
                            exclude_grant: None,
                            skip_legacy_recipients: false,
                        })
                        .await;
                    let mut delivered = vec![(target_grant.clone(), envelope.clone())];
                    if let Ok(rep) = bystander_report {
                        delivered.extend(rep.delivered_envelopes);
                    }
                    let _ = self
                        .record_room_history_entry(RoomHistoryRecordSpec {
                            proof: RoomWide::for_public_send(),
                            room_session: room_session.clone(),
                            envelope_id: envelope.clone(),
                            sent_at: self.now(),
                            thread: body.thread.clone(),
                            author: host_author,
                            to: vec![target_participant.clone()],
                            to_sessions: vec![target_session.clone()],
                            reply_expected: true,
                            text: text.clone(),
                            attachments: att_refs.clone(),
                            member_envelopes: delivered,
                        })
                        .await;
                }
                res
            }
        };

        let sent_ok = matches!(send_outcome, SendOutcome::Sent { .. });
        let (final_state, fail_reason) = match &send_outcome {
            SendOutcome::Sent { .. } => (AttachmentSendState::Sent, None),
            SendOutcome::Held { .. } => {
                (AttachmentSendState::Blocked, Some(ReasonCode::HeldForOwner))
            }
            SendOutcome::Blocked(code) => (AttachmentSendState::Blocked, Some(*code)),
        };

        let final_summaries: Vec<SentAttachmentSummary> = job
            .blobs
            .iter()
            .map(|b| b.to_sent_summary(final_state, fail_reason))
            .collect();

        // Astra P1-3: if finalization returned Held/Blocked, revoke every uploaded server blob
        // before removing the local upload job so no orphan ciphertext remains on the server.
        if !sent_ok {
            for b in &job.blobs {
                let _ = self.inner.blobs.delete(&b.blob).await;
            }
        }
        self.cleanup_upload_job(task, &job).await;
        {
            let mut st = self.state();
            st.ticket_sent_attachments
                .insert(task.clone(), final_summaries);
            if sent_ok {
                let now = self.now();
                let from_display = self.display_name();
                for (idx, b) in job.blobs.iter().enumerate() {
                    st.attachments_index.entries.insert(
                        b.attachment_id.clone(),
                        StoredAttachment {
                            id: b.attachment_id.clone(),
                            wire_id: None,
                            blob: b.blob.clone(),
                            secret: b.secret.clone(),
                            ticket: task.clone(),
                            grant: job.grant.clone(),
                            endpoint: job.endpoint.clone(),
                            from_display: from_display.clone(),
                            source: PeerOrigin::ThisComputer,
                            outbound: true,
                            ordinal: u8::try_from(idx).unwrap_or(99),
                            name: b.name.clone(),
                            kind: b.kind,
                            mime: b.mime.clone(),
                            view_ext: b.view_ext.clone(),
                            size: b.size,
                            padded_size: b.padded_size,
                            part_size: b.part_size,
                            sha256: b.sha256.clone(),
                            sealed_sha256: b.sealed_sha256.clone(),
                            expires_at: b.expires_at,
                            received_at: now,
                            last_accessed_at: now,
                            state: AttachmentState::Ready,
                            dims: b.dims,
                            line_count: b.line_count,
                            caption: b.caption.clone(),
                            chips: Vec::new(),
                            active_markup: b.active_markup,
                            type_mismatch: false,
                            acked: false,
                            local_loopback: false,
                        },
                    );
                }
            }
        }
        if sent_ok {
            self.persist_attachments_index().await;
        }
        self.bump();
        Ok(send_outcome)
    }

    /// Aborts a failed or revoked upload job, revokes any uploaded server blobs, cleans up
    /// outbound parts, and updates ticket state (Astra P1-3).
    pub(crate) async fn abort_upload_job(&self, task: &TaskId, reason: ReasonCode) {
        let Some(job) = self.state().attachment_jobs.get(task).cloned() else {
            return;
        };
        for b in &job.blobs {
            let _ = self.inner.blobs.delete(&b.blob).await;
        }
        let summaries: Vec<SentAttachmentSummary> = job
            .blobs
            .iter()
            .map(|b| b.to_sent_summary(AttachmentSendState::Failed, Some(reason)))
            .collect();
        self.cleanup_upload_job(task, &job).await;
        self.state()
            .ticket_sent_attachments
            .insert(task.clone(), summaries);
        self.set_ticket_state(task, TaskState::Failed, Some(reason));
        let _ = self
            .inner
            .store
            .task_set(task, TaskState::Failed, Some(reason), None)
            .await;
        self.bump();
    }

    async fn cleanup_upload_job(&self, task: &TaskId, job: &PendingUploadJob) {
        for b in &job.blobs {
            let _ = self.inner.vault.delete_outbound_parts(&b.blob).await;
        }
        self.state().attachment_jobs.remove(task);
        self.persist_attachment_jobs().await;
    }

    /// Records outbound attachments in `attachments_index` and `ticket_sent_attachments` for
    /// immediate same-PC loopback sends (which bypass upload jobs entirely).
    pub(crate) async fn record_loopback_sent_attachments(
        &self,
        task: &TaskId,
        grant: &GrantId,
        endpoint: Option<&EndpointId>,
        blobs: &[PendingBlobUpload],
    ) {
        let now = self.now();
        let from_display = self.display_name();
        let summaries: Vec<SentAttachmentSummary> = blobs
            .iter()
            .map(|b| b.to_sent_summary(AttachmentSendState::Sent, None))
            .collect();
        {
            let mut st = self.state();
            st.ticket_sent_attachments.insert(task.clone(), summaries);
            for (idx, b) in blobs.iter().enumerate() {
                st.attachments_index.entries.insert(
                    b.attachment_id.clone(),
                    StoredAttachment {
                        id: b.attachment_id.clone(),
                        wire_id: None,
                        blob: b.blob.clone(),
                        secret: b.secret.clone(),
                        ticket: task.clone(),
                        grant: grant.clone(),
                        endpoint: endpoint.cloned(),
                        from_display: from_display.clone(),
                        source: PeerOrigin::ThisComputer,
                        outbound: true,
                        ordinal: u8::try_from(idx).unwrap_or(99),
                        name: b.name.clone(),
                        kind: b.kind,
                        mime: b.mime.clone(),
                        view_ext: b.view_ext.clone(),
                        size: b.size,
                        padded_size: b.padded_size,
                        part_size: b.part_size,
                        sha256: b.sha256.clone(),
                        sealed_sha256: b.sealed_sha256.clone(),
                        expires_at: b.expires_at,
                        received_at: now,
                        last_accessed_at: now,
                        state: AttachmentState::Ready,
                        dims: b.dims,
                        line_count: b.line_count,
                        caption: b.caption.clone(),
                        chips: Vec::new(),
                        active_markup: b.active_markup,
                        type_mismatch: false,
                        acked: true,
                        local_loopback: true,
                    },
                );
            }
        }
        self.persist_attachments_index().await;
    }

    /// Copies outbound encrypted parts into the local received vault when a group room contains
    /// both same-PC (`local_pair`) and remote members so local recipients verify without hitting
    /// the remote blob store.
    async fn seed_local_loopback_vault_for_job(&self, job: &PendingUploadJob) {
        for blob in &job.blobs {
            let mut parts = Vec::with_capacity(blob.part_count as usize);
            let mut complete = true;
            for idx in 0..blob.part_count {
                match self.inner.vault.load_outbound_part(&blob.blob, idx).await {
                    Ok(bytes) => parts.push(bytes),
                    Err(_) => {
                        complete = false;
                        break;
                    }
                }
            }
            if complete {
                let _ = self
                    .inner
                    .vault
                    .store_received_sealed(&blob.attachment_id, &parts)
                    .await;
            }
        }
    }
}
