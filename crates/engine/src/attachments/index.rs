//! Encrypted local attachment metadata index (`SecretStore("agentchat/attachments-v1")`) and
//! LRU quota / retention management (zero SQLite schema bump, ICR ATTACH-001).

use std::collections::{BTreeMap, BTreeSet};

use agentchat_ipc_contract::{AttachmentListEntry, AttachmentState, AttachmentSummary};
use agentchat_policy::PeerOrigin;
use agentchat_ports::EndpointId;
use agentchat_protocol::{
    AttachmentId, AttachmentKind, B64, BlobId, BlobSecret, GrantId, ParticipantId, TaskId,
    Timestamp,
};
use agentchat_viewmodel::AttachmentSummaryView;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::engine::Engine;

/// Encrypted `SecretStore` key persisting local attachment metadata & `BlobSecret`s.
pub const ATTACHMENTS_INDEX_KEY: &str = "agentchat/attachments-v1";
pub(crate) const ATTACHMENTS_INDEX_AAD: &[u8] = b"agentchat/v1/attachments-v1";

/// Encrypted `SecretStore` key persisting per-endpoint peer-influenced anti-exfiltration markers.
pub const PEER_INFLUENCED_KEY: &str = "agentchat/peer-influenced-v1";
pub(crate) const PEER_INFLUENCED_AAD: &[u8] = b"agentchat/v1/peer-influenced-v1";

/// Ephemeral plaintext view TTL (24 hours, wiped sooner on session close / sign-out / boot).
pub const VIEW_TTL_S: u64 = 86_400;

/// Deterministic 16-lowercase-hex endpoint directory hash for isolated materialized views
/// (`.../attachments/view/<16-hex>/<at_ULID>/<02d>.<closed_ext>`, `#913`).
#[must_use]
pub fn endpoint_view_hash(endpoint: &EndpointId) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"agentchat/v1/endpoint-view\0");
    hasher.update(endpoint.0.as_bytes());
    let digest = hasher.finalize();
    crate::rng::to_hex(&digest[..8])
}

/// Fixed 16-lowercase-hex view hash used for unbound human CLI opens (`agentchat attachments open`).
pub const CLI_VIEW_HASH: &str = "0000000000000001";

/// One encrypted index record persisted inside `agentchat/attachments-v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAttachment {
    pub id: AttachmentId,
    /// Sender's original wire `AttachmentId` (non-key metadata only; local index, vault filename,
    /// and view paths are always keyed by the receiver-minted `id` — Opus P0-2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_id: Option<AttachmentId>,
    pub blob: BlobId,
    pub secret: BlobSecret,
    pub ticket: TaskId,
    pub grant: GrantId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<EndpointId>,
    pub from_display: String,
    #[serde(default)]
    pub source: PeerOrigin,
    #[serde(default)]
    pub outbound: bool,
    #[serde(default)]
    pub ordinal: u8,
    pub name: String,
    #[serde(default)]
    pub kind: AttachmentKind,
    pub mime: String,
    pub view_ext: String,
    pub size: u64,
    pub padded_size: u64,
    pub part_size: u32,
    pub sha256: B64,
    pub sealed_sha256: B64,
    pub expires_at: Timestamp,
    pub received_at: Timestamp,
    pub last_accessed_at: Timestamp,
    #[serde(default)]
    pub state: AttachmentState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dims: Option<(u32, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chips: Vec<String>,
    #[serde(default)]
    pub active_markup: bool,
    #[serde(default)]
    pub type_mismatch: bool,
    #[serde(default)]
    pub acked: bool,
    #[serde(default)]
    pub local_loopback: bool,
}

impl StoredAttachment {
    #[must_use]
    pub fn to_summary(&self) -> AttachmentSummary {
        AttachmentSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            kind: self.kind,
            mime: self.mime.clone(),
            size_bytes: self.size,
            state: self.state,
            dims: self.dims,
            line_count: self.line_count,
            caption: self.caption.clone(),
            chips: self.chips.clone(),
        }
    }

    #[must_use]
    pub fn to_list_entry(&self) -> AttachmentListEntry {
        AttachmentListEntry {
            attachment: self.to_summary(),
            ticket: self.ticket.clone(),
            from_display: self.from_display.clone(),
            received_at: self.received_at,
            outbound: self.outbound,
        }
    }

    #[must_use]
    pub fn to_view(&self) -> AttachmentSummaryView {
        AttachmentSummaryView {
            id: self.id.as_str().to_string(),
            name: self.name.clone(),
            kind: self.kind,
            mime: self.mime.clone(),
            size_bytes: self.size,
            dims: self.dims,
            caption: self.caption.clone(),
            chips: self.chips.clone(),
        }
    }
}

/// Encrypted attachment index stored in `SecretStore("agentchat/attachments-v1")`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentIndex {
    #[serde(default)]
    pub entries: BTreeMap<AttachmentId, StoredAttachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_participant: Option<ParticipantId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
}

impl Engine {
    /// Loads the encrypted attachment index on daemon startup (`Engine::reconcile_on_start`).
    pub(crate) async fn load_attachments_index(&self) {
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret::<AttachmentIndex>(
                ATTACHMENTS_INDEX_KEY,
                ATTACHMENTS_INDEX_AAD,
            )
            .await
        };
        let Some(index) = loaded else {
            return;
        };
        let me = self.me();
        let current_server = self.state().server_url.clone();
        let owner_mismatch = index
            .owner_participant
            .as_ref()
            .is_some_and(|p| p != &me.participant);
        let server_mismatch = match (&index.server_url, &current_server) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
        if owner_mismatch || server_mismatch {
            return;
        }
        self.state().attachments_index = index;
    }

    /// Persists the encrypted attachment index to `SecretStore("agentchat/attachments-v1")`.
    pub(crate) async fn persist_attachments_index(&self) {
        let snapshot = {
            let me = self.me();
            let mut st = self.state();
            st.attachments_index.owner_participant = Some(me.participant);
            st.attachments_index.server_url = st.server_url.clone();
            st.attachments_index.clone()
        };
        let _guard = self.inner.secrets_lock.lock().await;
        if let Err(err) = self
            .put_encrypted_secret(ATTACHMENTS_INDEX_KEY, ATTACHMENTS_INDEX_AAD, &snapshot)
            .await
        {
            tracing::warn!(target: "agentchat::attachments", %err, "failed to persist attachments index");
        }
    }

    /// Enforces `attach_retention_s` (30 d) and `attach_quarantine_max_bytes` (2 GiB, LRU
    /// evicting oldest accessed items while protecting unread inbox items), plus vault file GC.
    pub(crate) async fn prune_attachments_index_and_vault(&self) {
        let now = self.now();
        let limits = self.limits();
        let retention_s = limits.attach_retention_s;
        let max_bytes = limits.attach_quarantine_max_bytes;
        let cutoff = now.saturating_sub_secs(retention_s);

        let _ = self.inner.vault.prune(now, retention_s, VIEW_TTL_S).await;

        let to_remove: Vec<AttachmentId> = {
            let st = self.state();
            let unread_tickets: BTreeSet<TaskId> =
                st.inbox.iter().map(|e| e.item.ticket.clone()).collect();
            let mut remove_ids = Vec::new();
            let mut candidates: Vec<(Timestamp, u64, AttachmentId)> = Vec::new();
            let mut total_bytes: u64 = 0;

            for (id, entry) in &st.attachments_index.entries {
                if entry.received_at <= cutoff && !unread_tickets.contains(&entry.ticket) {
                    remove_ids.push(id.clone());
                    continue;
                }
                if entry.state == AttachmentState::Ready && !entry.outbound {
                    total_bytes = total_bytes.saturating_add(entry.padded_size);
                    if !unread_tickets.contains(&entry.ticket) {
                        candidates.push((entry.last_accessed_at, entry.padded_size, id.clone()));
                    }
                }
            }

            if total_bytes > max_bytes {
                candidates.sort_by_key(|(ts, _, _)| *ts);
                for (_, bytes, id) in candidates {
                    if total_bytes <= max_bytes {
                        break;
                    }
                    total_bytes = total_bytes.saturating_sub(bytes);
                    remove_ids.push(id);
                }
            }
            remove_ids
        };

        if to_remove.is_empty() {
            return;
        }
        for id in &to_remove {
            let _ = self.inner.vault.remove_local(id).await;
        }
        {
            let mut st = self.state();
            for id in &to_remove {
                st.attachments_index.entries.remove(id);
            }
        }
        self.persist_attachments_index().await;
    }

    /// Removes all materialized temp views for `endpoint` (called on session close / reap).
    pub(crate) async fn remove_views_for_endpoint(&self, endpoint: &EndpointId) {
        let hash = endpoint_view_hash(endpoint);
        let _ = self.inner.vault.remove_endpoint_views(&hash).await;
    }

    /// Clears all local attachment index entries, pending upload jobs, and materialized views on
    /// account sign-out or server origin switch.
    pub(crate) async fn clear_attachments_on_sign_out(&self) {
        let (local_ids, job_blobs) = {
            let mut st = self.state();
            let ids: Vec<AttachmentId> = st.attachments_index.entries.keys().cloned().collect();
            st.attachments_index = AttachmentIndex::default();
            let blobs: Vec<BlobId> = st
                .attachment_jobs
                .values()
                .flat_map(|j| j.blobs.iter().map(|b| b.blob.clone()))
                .collect();
            st.attachment_jobs.clear();
            st.active_upload_jobs.clear();
            st.ticket_sent_attachments.clear();
            st.ticket_reply_attachments.clear();
            st.ticket_attachments_omitted_for.clear();
            st.peer_influenced_endpoints.clear();
            (ids, blobs)
        };
        for id in &local_ids {
            let _ = self.inner.vault.remove_local(id).await;
        }
        for blob in &job_blobs {
            let _ = self.inner.vault.delete_outbound_parts(blob).await;
        }
        let _ = self.inner.vault.purge_staging_and_views().await;
        let _guard = self.inner.secrets_lock.lock().await;
        let _ = self
            .inner
            .platform
            .secrets
            .delete(ATTACHMENTS_INDEX_KEY)
            .await;
        let _ = self
            .inner
            .platform
            .secrets
            .delete(super::jobs::ATTACHMENT_JOBS_KEY)
            .await;
        let _ = self
            .inner
            .platform
            .secrets
            .delete(PEER_INFLUENCED_KEY)
            .await;
    }
}
