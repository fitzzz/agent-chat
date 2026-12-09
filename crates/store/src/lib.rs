#![forbid(unsafe_code)]

//! WP-2 SQLite WAL encrypted local store (quarantined `rusqlite 0.43.0` matching
//! `laravel-rust-database`'s single `libsqlite3-sys 0.40.0`).

use std::path::Path;

use agentchat_policy::{Cleared, GrantSnapshot, HeldRecord, OutboundMessage, Receipt};
use agentchat_ports::{
    Accepted, EndpointId, OutboxRecord, OutboxState, PinnedPeerDevice, ReceivedShareRecord,
    RingAttemptId, RingAttemptRecord, RingAttemptStatus, SharedNote, SharedSessionRecord, Store,
    StoreError,
};
use agentchat_protocol::{
    AnsweringMode, DeviceAddr, EnvelopeId, GrantId, HoldId, ReasonCode, SealedEnvelope,
    SharedSessionId, TaskId, TaskState, Timestamp,
};
use async_trait::async_trait;

#[derive(Debug)]
pub struct SqliteStore {
    _private: (),
}

impl SqliteStore {
    pub fn open(_path: &Path, _store_key: [u8; 32]) -> Result<Self, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }
}

#[async_trait]
impl Store for SqliteStore {
    async fn outbox_reserve(
        &self,
        _message: Cleared<OutboundMessage>,
        _to: &DeviceAddr,
        _sealed: &SealedEnvelope,
        _now: Timestamp,
        _expires_at: Timestamp,
    ) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn outbox_set(
        &self,
        _id: &EnvelopeId,
        _state: OutboxState,
        _attempts: u32,
        _next_retry_at: Timestamp,
    ) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn outbox_due(&self, _now: Timestamp) -> Result<Vec<OutboxRecord>, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn inbox_accept(
        &self,
        _sealed: &SealedEnvelope,
        _envelope_id: &EnvelopeId,
        _now: Timestamp,
    ) -> Result<Accepted, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn begin_ring_attempt(
        &self,
        _task: &TaskId,
        _endpoint: &EndpointId,
        _now: Timestamp,
    ) -> Result<RingAttemptId, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn finish_ring_attempt(
        &self,
        _attempt: &RingAttemptId,
        _status: RingAttemptStatus,
    ) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn incomplete_ring_attempts(&self) -> Result<Vec<RingAttemptRecord>, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn put_pinned_device(&self, _peer: &PinnedPeerDevice) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn get_pinned_device(
        &self,
        _addr: &DeviceAddr,
    ) -> Result<Option<PinnedPeerDevice>, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn put_shared_session(&self, _session: &SharedSessionRecord) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn get_shared_session(
        &self,
        _id: &SharedSessionId,
    ) -> Result<Option<SharedSessionRecord>, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn list_shared_sessions(&self) -> Result<Vec<SharedSessionRecord>, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn grant(&self, _id: &GrantId) -> Result<Option<GrantSnapshot>, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn put_grant(&self, _grant: &GrantSnapshot) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn revoke_grant(&self, _id: &GrantId) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn set_mode(
        &self,
        _session: &SharedSessionId,
        _mode: AnsweringMode,
    ) -> Result<u32, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn put_received_share(&self, _share: &ReceivedShareRecord) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn list_received_shares(&self) -> Result<Vec<ReceivedShareRecord>, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn hold_put(&self, _id: &HoldId, _record: &HeldRecord) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn hold_take(&self, _id: &HoldId) -> Result<Option<HeldRecord>, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn hold_list(&self) -> Result<Vec<(HoldId, HeldRecord)>, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn task_set(
        &self,
        _task: &TaskId,
        _state: TaskState,
        _reason: Option<ReasonCode>,
        _reply_text: Option<&str>,
    ) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn task_get(
        &self,
        _task: &TaskId,
    ) -> Result<Option<(TaskState, Option<ReasonCode>, Option<String>)>, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn publish_note(&self, _note: &SharedNote) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn notes_for_share(
        &self,
        _session: &SharedSessionId,
    ) -> Result<Vec<SharedNote>, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn audit_append(&self, _receipt: &Receipt) -> Result<[u8; 32], StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }

    async fn verify_audit_chain(&self) -> Result<u64, StoreError> {
        Err(StoreError::NotImplemented("WP-2"))
    }
}
