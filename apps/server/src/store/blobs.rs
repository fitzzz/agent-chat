//! Blind encrypted blob metadata persistence (`blobs`, `blob_parts`, `blob_recipients`) and
//! `laravel::storage` object backend (`LocalDisk` default / `LaravelCloudDisk` on Laravel Cloud).
//!
//! Enforces Law L7 (Server Blindness): stores ONLY opaque `bl_` IDs, SHA-256 fetch verifier,
//! ciphertext sizes/digests, cohort references, and per-recipient ack timestamps.

use agentchat_protocol::BlobId;
use agentchat_server_contract::{BlobStatus, BlobStoreInfo};
use laravel::config::filesystems::LocalDisk;
use laravel::db;
use laravel::storage::{Disk, StorageManager};

use crate::config::ServerSettings;
use crate::domain::limits::{
    BLOB_INCOMPLETE_TTL_S, BLOB_MAX_SEALED_BYTES, BLOB_PART_MAX_BYTES, BLOB_QUOTA_BYTES_PER_DEVICE,
    BLOB_QUOTA_BYTES_PER_GRANT, BLOB_TTL_S,
};
use crate::domain::{now_ms, to_ts};

/// Application singleton wrapping the configured encrypted blob storage disk (`None` when
/// disabled via `AGENTCHAT_BLOBS=off`).
#[derive(Clone, Debug)]
pub struct BlobStorage {
    disk: Option<Disk>,
}

impl BlobStorage {
    /// Resolves the blob storage disk from application config and `StorageManager`.
    ///
    /// Precedence when `AGENTCHAT_BLOBS` is enabled:
    /// 1. `AGENTCHAT_BLOB_DIR`: private unmounted `LocalDisk` at that directory.
    /// 2. `AGENTCHAT_BLOB_DISK`: named disk from `config.filesystems` (e.g. `blobs`, `s3`).
    /// 3. A configured `blobs` disk in `config.filesystems` (e.g. Laravel Cloud bucket).
    /// 4. Non-`local` default disk in `config.filesystems` (e.g. Laravel Cloud default bucket).
    /// 5. In `APP_ENV=testing`: isolated per-application `FakeDisk` temporary directory.
    /// 6. Self-hosted default: private unmounted `LocalDisk("storage/app/private/blobs")`.
    pub fn from_config(
        config: &laravel::config::Config,
        manager: &StorageManager,
    ) -> laravel::Result<Self> {
        let settings = config.section::<ServerSettings>();
        if !settings.blobs_enabled() {
            return Ok(Self { disk: None });
        }
        if let Some(dir) = settings
            .blob_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let disk = manager.build(LocalDisk::new(dir))?;
            return Ok(Self { disk: Some(disk) });
        }
        if let Some(name) = settings
            .blob_disk
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let disk = manager.disk(name)?;
            return Ok(Self { disk: Some(disk) });
        }
        if config.filesystems.disks.contains_key("blobs") {
            let disk = manager.disk("blobs")?;
            return Ok(Self { disk: Some(disk) });
        }
        if config.filesystems.default != "local" {
            let disk = manager.default_disk()?;
            return Ok(Self { disk: Some(disk) });
        }
        if config.app.env == laravel::config::app::Environment::Testing {
            let fake = manager.fake("local")?;
            return Ok(Self {
                disk: Some((*fake).clone()),
            });
        }
        let disk = manager.build(LocalDisk::new("storage/app/private/blobs"))?;
        Ok(Self { disk: Some(disk) })
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.disk.is_some()
    }

    #[must_use]
    pub const fn disk(&self) -> Option<&Disk> {
        self.disk.as_ref()
    }

    /// Capabilities advertised in `ServerInfo.blobs` when enabled, or `None` when disabled.
    #[must_use]
    pub fn store_info(&self) -> Option<BlobStoreInfo> {
        self.disk.as_ref().map(|_| BlobStoreInfo {
            max_blob_bytes: BLOB_MAX_SEALED_BYTES,
            part_bytes: u32::try_from(BLOB_PART_MAX_BYTES).unwrap_or(u32::MAX),
            ttl_s: BLOB_TTL_S,
        })
    }
}

/// Safe storage directory prefix for a validated `bl_` public ID.
#[must_use]
pub fn blob_dir(public_id: &str) -> String {
    format!("blobs/{public_id}")
}

/// Safe storage object key for a single encrypted part of a validated `bl_` public ID.
#[must_use]
pub fn part_key(public_id: &str, part_index: u32) -> String {
    format!("blobs/{public_id}/{part_index:06}.part")
}

/// Deletes all stored part objects for `public_ids` on `disk`, logging any transient I/O errors
/// without aborting already-committed database changes.
pub async fn delete_storage_on_disk(disk: &Disk, public_ids: &[String]) {
    for public_id in public_ids {
        if let Err(error) = disk.delete_directory(&blob_dir(public_id)).await {
            tracing::warn!(%error, blob = %public_id, "failed deleting blob storage directory");
        }
    }
}

/// Resolves `BlobStorage` from the active Laravel application context and purges storage objects
/// for `public_ids` (no-op if empty or blob storage is disabled).
pub async fn delete_storage_for_public_ids(public_ids: &[String]) {
    if public_ids.is_empty() {
        return;
    }
    match laravel::resolve::<BlobStorage>().await {
        Ok(storage) => {
            if let Some(disk) = storage.disk() {
                delete_storage_on_disk(disk, public_ids).await;
            }
        }
        Err(error) => {
            tracing::warn!(%error, "could not resolve BlobStorage to purge deleted blobs");
        }
    }
}

#[derive(Clone, Debug, db::FromRow)]
pub struct BlobRow {
    pub id: i64,
    pub public_id: String,
    pub uploader_device_id: i64,
    pub grant_id: Option<i64>,
    pub shared_session_id: i64,
    pub group_cohort: bool,
    pub expect_host_ack: bool,
    pub host_acked_at: Option<i64>,
    pub fetch_verifier_hex: String,
    pub sealed_bytes: i64,
    pub part_bytes: i32,
    pub part_count: i32,
    pub sealed_sha256_hex: String,
    pub delete_on_ack: bool,
    pub completed_at: Option<i64>,
    pub fetched_at: Option<i64>,
    pub expires_at: i64,
    pub created_at: i64,
}

impl BlobRow {
    pub fn blob_id(&self) -> laravel::Result<BlobId> {
        BlobId::parse(&self.public_id).map_err(|_| super::corrupt("blob id"))
    }

    #[must_use]
    pub fn sealed_bytes_u64(&self) -> u64 {
        u64::try_from(self.sealed_bytes).unwrap_or(0)
    }

    #[must_use]
    pub fn part_bytes_u32(&self) -> u32 {
        u32::try_from(self.part_bytes).unwrap_or(0)
    }

    #[must_use]
    pub fn part_count_u32(&self) -> u32 {
        u32::try_from(self.part_count).unwrap_or(0)
    }

    /// Exact expected byte length of encrypted part `part_index` (`0..part_count`).
    #[must_use]
    pub fn expected_part_len(&self, part_index: u32) -> Option<u64> {
        let part_count = self.part_count_u32();
        let part_bytes = u64::from(self.part_bytes_u32());
        let sealed_bytes = self.sealed_bytes_u64();
        if part_count == 0 || part_bytes == 0 || part_index >= part_count {
            return None;
        }
        if part_index + 1 < part_count {
            Some(part_bytes)
        } else {
            let before = u64::from(part_index).checked_mul(part_bytes)?;
            let rem = sealed_bytes.checked_sub(before)?;
            (rem > 0 && rem <= part_bytes).then_some(rem)
        }
    }

    pub fn status(&self, uploaded_parts: Vec<u32>) -> laravel::Result<BlobStatus> {
        Ok(BlobStatus {
            id: self.blob_id()?,
            sealed_bytes: self.sealed_bytes_u64(),
            part_bytes: self.part_bytes_u32(),
            parts: self.part_count_u32(),
            uploaded_parts,
            complete: self.completed_at.is_some(),
            expires_at: to_ts(self.expires_at),
            fetched: self.fetched_at.is_some(),
        })
    }
}

#[derive(Clone, Debug, db::FromRow)]
pub struct BlobPartRow {
    pub blob_id: i64,
    pub part_index: i32,
    pub sealed_bytes: i32,
    pub part_sha256_hex: String,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct NewBlob<'a> {
    pub public_id: &'a str,
    pub uploader_device_id: i64,
    pub grant_id: i64,
    pub shared_session_id: i64,
    pub group_cohort: bool,
    pub expect_host_ack: bool,
    pub fetch_verifier_hex: &'a str,
    pub sealed_bytes: i64,
    pub part_bytes: i32,
    pub part_count: i32,
    pub sealed_sha256_hex: &'a str,
    pub delete_on_ack: bool,
    pub recipient_grant_ids: &'a [i64],
    pub expires_at: i64,
}

#[derive(Clone, Debug)]
pub enum CreateBlobOutcome {
    Created(BlobRow),
    Existing(BlobRow, Vec<u32>),
    Conflict,
    QuotaExceeded,
}

pub async fn find_by_public_id(public_id: &str) -> laravel::Result<Option<BlobRow>> {
    db::query!(
        "SELECT id, public_id, uploader_device_id, grant_id, shared_session_id, group_cohort, \
         expect_host_ack, host_acked_at, fetch_verifier_hex, sealed_bytes, part_bytes, part_count, \
         sealed_sha256_hex, delete_on_ack, completed_at, fetched_at, expires_at, created_at \
         FROM blobs WHERE public_id = {public_id}"
    )
    .select_one_as()
    .await
}

pub async fn find(id: i64) -> laravel::Result<Option<BlobRow>> {
    db::query!(
        "SELECT id, public_id, uploader_device_id, grant_id, shared_session_id, group_cohort, \
         expect_host_ack, host_acked_at, fetch_verifier_hex, sealed_bytes, part_bytes, part_count, \
         sealed_sha256_hex, delete_on_ack, completed_at, fetched_at, expires_at, created_at \
         FROM blobs WHERE id = {id}"
    )
    .select_one_as()
    .await
}

pub async fn uploaded_part_indices(blob_id: i64) -> laravel::Result<Vec<u32>> {
    let rows = db::query!(
        "SELECT part_index FROM blob_parts WHERE blob_id = {blob_id} ORDER BY part_index"
    )
    .select_as::<i32>()
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|i| u32::try_from(i).ok())
        .collect())
}

pub async fn list_parts(blob_id: i64) -> laravel::Result<Vec<BlobPartRow>> {
    db::query!(
        "SELECT blob_id, part_index, sealed_bytes, part_sha256_hex, created_at \
         FROM blob_parts WHERE blob_id = {blob_id} ORDER BY part_index"
    )
    .select_as()
    .await
}

pub async fn find_part(blob_id: i64, part_index: i32) -> laravel::Result<Option<BlobPartRow>> {
    db::query!(
        "SELECT blob_id, part_index, sealed_bytes, part_sha256_hex, created_at \
         FROM blob_parts WHERE blob_id = {blob_id} AND part_index = {part_index}"
    )
    .select_one_as()
    .await
}

async fn recipient_grant_ids(blob_id: i64) -> laravel::Result<Vec<i64>> {
    db::query!("SELECT grant_id FROM blob_recipients WHERE blob_id = {blob_id} ORDER BY grant_id")
        .select_as::<i64>()
        .await
}

fn params_match(existing: &BlobRow, new: &NewBlob<'_>, existing_recipients: &[i64]) -> bool {
    let mut expected_recipients = new.recipient_grant_ids.to_vec();
    expected_recipients.sort_unstable();
    expected_recipients.dedup();
    existing.uploader_device_id == new.uploader_device_id
        && existing.grant_id == Some(new.grant_id)
        && existing.shared_session_id == new.shared_session_id
        && existing.group_cohort == new.group_cohort
        && existing.expect_host_ack == new.expect_host_ack
        && existing.fetch_verifier_hex == new.fetch_verifier_hex
        && existing.sealed_bytes == new.sealed_bytes
        && existing.part_bytes == new.part_bytes
        && existing.part_count == new.part_count
        && existing.sealed_sha256_hex == new.sealed_sha256_hex
        && existing.delete_on_ack == new.delete_on_ack
        && existing_recipients == expected_recipients.as_slice()
}

/// Fast-path idempotency check before consuming rate-limit budget.
pub async fn check_existing_create(
    new: &NewBlob<'_>,
    now: i64,
) -> laravel::Result<Option<CreateBlobOutcome>> {
    let Some(existing) = find_by_public_id(new.public_id).await? else {
        return Ok(None);
    };
    let existing_recipients = recipient_grant_ids(existing.id).await?;
    if now < existing.expires_at && params_match(&existing, new, &existing_recipients) {
        let parts = uploaded_part_indices(existing.id).await?;
        Ok(Some(CreateBlobOutcome::Existing(existing, parts)))
    } else {
        Ok(Some(CreateBlobOutcome::Conflict))
    }
}

/// Atomically creates a new blob and its `blob_recipients` rows while enforcing per-device and
/// per-grant active byte quotas, or returns idempotently on an exact retry.
pub async fn create_blob(new: &NewBlob<'_>) -> laravel::Result<CreateBlobOutcome> {
    let public_id = new.public_id;
    let uploader = new.uploader_device_id;
    let grant_id = new.grant_id;
    let session_id = new.shared_session_id;
    let group_cohort = new.group_cohort;
    let expect_host_ack = new.expect_host_ack;
    let verifier = new.fetch_verifier_hex;
    let sealed_bytes = new.sealed_bytes;
    let part_bytes = new.part_bytes;
    let part_count = new.part_count;
    let sealed_sha256 = new.sealed_sha256_hex;
    let delete_on_ack = new.delete_on_ack;
    let expires_at = new.expires_at;
    let max_device_bytes = BLOB_QUOTA_BYTES_PER_DEVICE;
    let max_grant_bytes = BLOB_QUOTA_BYTES_PER_GRANT;

    db::transaction(async |_tx| {
        // Serialize concurrent creates per uploader device and grant.
        db::query!("UPDATE devices SET last_seen_at = last_seen_at WHERE id = {uploader}")
            .update()
            .await?;
        db::query!("UPDATE grants SET muted = muted WHERE id = {grant_id}")
            .update()
            .await?;

        let now = now_ms();
        if let Some(existing) = find_by_public_id(public_id).await? {
            let existing_recipients = recipient_grant_ids(existing.id).await?;
            return if now < existing.expires_at && params_match(&existing, new, &existing_recipients)
            {
                let parts = uploaded_part_indices(existing.id).await?;
                Ok(CreateBlobOutcome::Existing(existing, parts))
            } else {
                Ok(CreateBlobOutcome::Conflict)
            };
        }

        let inserted = db::query!(
            "INSERT INTO blobs (public_id, uploader_device_id, grant_id, shared_session_id, \
             group_cohort, expect_host_ack, host_acked_at, fetch_verifier_hex, sealed_bytes, \
             part_bytes, part_count, sealed_sha256_hex, delete_on_ack, completed_at, fetched_at, \
             expires_at, created_at) \
             SELECT {public_id}, {uploader}, {grant_id}, {session_id}, {group_cohort}, \
                    {expect_host_ack}, NULL, {verifier}, {sealed_bytes}, {part_bytes}, \
                    {part_count}, {sealed_sha256}, {delete_on_ack}, NULL, NULL, {expires_at}, {now} \
             WHERE (SELECT COALESCE(SUM(sealed_bytes), 0) FROM blobs \
                    WHERE uploader_device_id = {uploader} AND expires_at > {now}) + {sealed_bytes} <= {max_device_bytes} \
               AND (SELECT COALESCE(SUM(sealed_bytes), 0) FROM blobs \
                    WHERE grant_id = {grant_id} AND expires_at > {now}) + {sealed_bytes} <= {max_grant_bytes} \
             RETURNING id"
        )
        .insert_returning_id()
        .await?;

        let Some(blob_pk) = inserted else {
            return Ok(CreateBlobOutcome::QuotaExceeded);
        };

        let mut recipients = new.recipient_grant_ids.to_vec();
        recipients.sort_unstable();
        recipients.dedup();
        for recipient_grant_id in recipients {
            db::query!(
                "INSERT INTO blob_recipients (blob_id, grant_id, acked_at) \
                 VALUES ({blob_pk}, {recipient_grant_id}, NULL)"
            )
            .insert()
            .await?;
        }

        let created = find(blob_pk)
            .await?
            .ok_or_else(|| laravel::abort_with(500, "inserted blob vanished"))?;
        Ok(CreateBlobOutcome::Created(created))
    })
    .await
}

/// Active, non-revoked, unexpired group grants on `session_id` (excluding revoked grantee devices).
pub async fn active_group_grant_ids(session_id: i64, now: i64) -> laravel::Result<Vec<i64>> {
    db::query!(
        "SELECT g.id FROM grants g \
         JOIN shared_sessions s ON s.id = g.shared_session_id \
         LEFT JOIN shares sh ON sh.id = g.share_id \
         LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
         WHERE g.shared_session_id = {session_id} \
           AND s.group_chat = TRUE AND s.stopped_at IS NULL \
           AND (sh.id IS NULL OR sh.group_chat = TRUE) \
           AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND (g.grantee_device_id IS NULL OR (gd.id IS NOT NULL AND gd.revoked_at IS NULL)) \
         ORDER BY g.id"
    )
    .select_as::<i64>()
    .await
}

/// Whether `user_id` / `device_public_id` holds an active recipient grant in `blob_recipients`
/// for `blob_id`.
pub async fn caller_recipient_grant_ids(
    blob_id: i64,
    user_id: i64,
    device_public_id: &str,
    now: i64,
) -> laravel::Result<Vec<i64>> {
    db::query!(
        "SELECT br.grant_id FROM blob_recipients br \
         JOIN grants g ON g.id = br.grant_id \
         LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
         WHERE br.blob_id = {blob_id} \
           AND g.grantee_user_id = {user_id} \
           AND g.revoked_at IS NULL AND g.expires_at > {now} \
           AND (g.grantee_device_id IS NULL OR g.grantee_device_id = {device_public_id}) \
           AND (g.grantee_device_id IS NULL OR (gd.id IS NOT NULL AND gd.revoked_at IS NULL)) \
         ORDER BY br.grant_id"
    )
    .select_as::<i64>()
    .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordPartOutcome {
    Recorded,
    AlreadyMatches,
    Conflict,
    NotFound,
}

/// Atomically records an uploaded blob part, verifying the blob is still active and incomplete.
pub async fn record_part(
    blob_id: i64,
    uploader_device_id: i64,
    part_index: i32,
    sealed_bytes: i32,
    part_sha256_hex: &str,
) -> laravel::Result<RecordPartOutcome> {
    let now = now_ms();
    db::transaction(async |_tx| {
        // Lock blob row so complete/delete/part puts serialize cleanly.
        let locked = db::query!(
            "UPDATE blobs SET expires_at = expires_at \
             WHERE id = {blob_id} AND uploader_device_id = {uploader_device_id}"
        )
        .update()
        .await?;
        if locked == 0 {
            return Ok(RecordPartOutcome::NotFound);
        }
        let Some(blob) = find(blob_id).await? else {
            return Ok(RecordPartOutcome::NotFound);
        };
        if now >= blob.expires_at {
            return Ok(RecordPartOutcome::NotFound);
        }
        if blob.completed_at.is_some() {
            return Ok(RecordPartOutcome::Conflict);
        }
        if let Some(existing) = find_part(blob_id, part_index).await? {
            return if existing.part_sha256_hex == part_sha256_hex
                && existing.sealed_bytes == sealed_bytes
            {
                Ok(RecordPartOutcome::AlreadyMatches)
            } else {
                Ok(RecordPartOutcome::Conflict)
            };
        }
        db::query!(
            "INSERT INTO blob_parts (blob_id, part_index, sealed_bytes, part_sha256_hex, created_at) \
             VALUES ({blob_id}, {part_index}, {sealed_bytes}, {part_sha256_hex}, {now})"
        )
        .insert()
        .await?;
        Ok(RecordPartOutcome::Recorded)
    })
    .await
}

/// Marks a blob as completed (idempotent). Returns `None` if the blob vanished or expired.
pub async fn mark_completed(
    blob_id: i64,
    uploader_device_id: i64,
) -> laravel::Result<Option<BlobRow>> {
    let now = now_ms();
    db::transaction(async |_tx| {
        let Some(blob) = find(blob_id).await? else {
            return Ok(None);
        };
        if blob.uploader_device_id != uploader_device_id || now >= blob.expires_at {
            return Ok(None);
        }
        if blob.completed_at.is_none() {
            db::query!(
                "UPDATE blobs SET completed_at = {now} \
                 WHERE id = {blob_id} AND completed_at IS NULL"
            )
            .update()
            .await?;
        }
        find(blob_id).await
    })
    .await
}

/// Counts how many active, non-revoked, unexpired recipient grants for `blob_id` have not acked.
async fn unacked_active_recipient_count_in_tx(blob_id: i64, now: i64) -> laravel::Result<i64> {
    Ok(db::query!(
        "SELECT COUNT(*) FROM blob_recipients br \
         JOIN grants g ON g.id = br.grant_id \
         LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
         WHERE br.blob_id = {blob_id} \
           AND br.acked_at IS NULL \
           AND g.revoked_at IS NULL \
           AND g.expires_at > {now} \
           AND (g.grantee_device_id IS NULL OR (gd.id IS NOT NULL AND gd.revoked_at IS NULL))"
    )
    .scalar::<i64>()
    .await?
    .unwrap_or(0))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AckOutcome {
    /// Blob was acked and remains stored for remaining unacked recipients (or `delete_on_ack = false`).
    Retained,
    /// Zero active unacked recipients remained and `delete_on_ack = true`; DB row was deleted and
    /// caller must purge storage objects for the returned `public_id`.
    Deleted(String),
    /// Blob was not found (e.g. already deleted by a concurrent final ack).
    NotFound,
}

/// Records an ack for `blob_id` inside a transaction and immediately deletes the DB row when
/// `delete_on_ack` is true and zero unacked active recipients remain.
pub async fn ack_and_maybe_delete(
    blob_id: i64,
    caller_device_id: i64,
    caller_is_session_host: bool,
    recipient_grant_pks: &[i64],
) -> laravel::Result<AckOutcome> {
    let now = now_ms();
    let grant_pks = recipient_grant_pks.to_vec();
    db::transaction(async |_tx| {
        // Lock the blob row first to serialize concurrent acks from multiple recipients.
        let locked = db::query!(
            "UPDATE blobs SET fetched_at = COALESCE(fetched_at, {now}) WHERE id = {blob_id}"
        )
        .update()
        .await?;
        if locked == 0 {
            return Ok(AckOutcome::NotFound);
        }
        let Some(blob) = find(blob_id).await? else {
            return Ok(AckOutcome::NotFound);
        };
        if now >= blob.expires_at || blob.completed_at.is_none() {
            return Ok(AckOutcome::NotFound);
        }

        let mut host_acked = blob.host_acked_at.is_some();
        if caller_device_id != blob.uploader_device_id {
            if !blob.group_cohort {
                db::query!(
                    "UPDATE blob_recipients SET acked_at = COALESCE(acked_at, {now}) \
                     WHERE blob_id = {blob_id}"
                )
                .update()
                .await?;
            } else {
                if caller_is_session_host && blob.expect_host_ack {
                    db::query!(
                        "UPDATE blobs SET host_acked_at = COALESCE(host_acked_at, {now}) \
                         WHERE id = {blob_id}"
                    )
                    .update()
                    .await?;
                    host_acked = true;
                }
                if !grant_pks.is_empty() {
                    db::query!(
                        "UPDATE blob_recipients SET acked_at = COALESCE(acked_at, {now}) \
                         WHERE blob_id = {blob_id} AND grant_id IN ({...grant_pks})"
                    )
                    .update()
                    .await?;
                }
            }
        }

        if blob.delete_on_ack {
            let unacked_grants = unacked_active_recipient_count_in_tx(blob_id, now).await?;
            let host_pending = blob.expect_host_ack && !host_acked;
            if unacked_grants == 0 && !host_pending {
                db::query!("DELETE FROM blobs WHERE id = {blob_id}")
                    .delete()
                    .await?;
                return Ok(AckOutcome::Deleted(blob.public_id));
            }
        }

        Ok(AckOutcome::Retained)
    })
    .await
}

/// Uploader-initiated revoke (`DELETE /api/v1/blobs/{id}`). Returns `Some(public_id)` if deleted.
pub async fn delete_by_uploader(
    public_id: &str,
    uploader_device_id: i64,
) -> laravel::Result<Option<String>> {
    db::transaction(async |_tx| {
        let Some(blob) = find_by_public_id(public_id).await? else {
            return Ok(None);
        };
        if blob.uploader_device_id != uploader_device_id {
            return Ok(None);
        }
        let id = blob.id;
        let deleted = db::query!("DELETE FROM blobs WHERE id = {id}")
            .delete()
            .await?;
        Ok((deleted > 0).then_some(blob.public_id))
    })
    .await
}

#[derive(Clone, Debug, db::FromRow)]
struct BlobCleanupRow {
    id: i64,
    public_id: String,
    expect_host_ack: bool,
    host_acked_at: Option<i64>,
    delete_on_ack: bool,
}

/// Cascade DB cleanup inside an existing transaction after `revoked_grant_ids` have been marked
/// `revoked_at = now`:
/// 1. Deletes all 1:1 (`group_cohort = FALSE`) blobs whose `grant_id` is in `revoked_grant_ids`.
/// 2. Removes `blob_recipients` rows for `revoked_grant_ids` on group blobs and immediately
///    deletes any group blob with `delete_on_ack = TRUE` that now has zero remaining active
///    unacked recipients (including host ack when `expect_host_ack = TRUE`).
///
/// Returns the deleted blobs' `public_id`s so the caller purges their storage objects after commit.
pub(crate) async fn cleanup_after_grants_revoked_in_tx(
    revoked_grant_ids: &[i64],
    now: i64,
) -> laravel::Result<Vec<String>> {
    if revoked_grant_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut deleted_public_ids = Vec::new();

    // 1. Delete all 1:1 blobs anchored to any revoked grant.
    let direct_blobs = db::query!(
        "SELECT id, public_id, expect_host_ack, host_acked_at, delete_on_ack FROM blobs \
         WHERE group_cohort = FALSE AND grant_id IN ({...revoked_grant_ids})"
    )
    .select_as::<BlobCleanupRow>()
    .await?;
    if !direct_blobs.is_empty() {
        let direct_ids: Vec<i64> = direct_blobs.iter().map(|b| b.id).collect();
        db::query!("DELETE FROM blobs WHERE id IN ({...direct_ids})")
            .delete()
            .await?;
        deleted_public_ids.extend(direct_blobs.into_iter().map(|b| b.public_id));
    }

    // 2. Find group blobs that referenced any revoked grant in `blob_recipients`.
    let candidate_group_blobs = db::query!(
        "SELECT DISTINCT b.id, b.public_id, b.expect_host_ack, b.host_acked_at, b.delete_on_ack \
         FROM blobs b \
         JOIN blob_recipients br ON br.blob_id = b.id \
         WHERE b.group_cohort = TRUE AND br.grant_id IN ({...revoked_grant_ids})"
    )
    .select_as::<BlobCleanupRow>()
    .await?;

    // Remove the revoked grants' recipient rows so they no longer count as recipients.
    db::query!("DELETE FROM blob_recipients WHERE grant_id IN ({...revoked_grant_ids})")
        .delete()
        .await?;

    let mut group_ids_to_delete = Vec::new();
    for blob in candidate_group_blobs {
        if !blob.delete_on_ack {
            continue;
        }
        let unacked = unacked_active_recipient_count_in_tx(blob.id, now).await?;
        let host_pending = blob.expect_host_ack && blob.host_acked_at.is_none();
        if unacked == 0 && !host_pending {
            group_ids_to_delete.push(blob.id);
            deleted_public_ids.push(blob.public_id);
        }
    }
    if !group_ids_to_delete.is_empty() {
        db::query!("DELETE FROM blobs WHERE id IN ({...group_ids_to_delete})")
            .delete()
            .await?;
    }

    deleted_public_ids.sort();
    deleted_public_ids.dedup();
    Ok(deleted_public_ids)
}

/// Cascade DB cleanup inside an existing transaction when shared session(s) are stopped:
/// deletes all blobs anchored to `session_ids` and returns their `public_id`s for post-commit
/// storage removal.
pub(crate) async fn cleanup_for_sessions_in_tx(
    session_ids: &[i64],
) -> laravel::Result<Vec<String>> {
    if session_ids.is_empty() {
        return Ok(Vec::new());
    }
    let rows = db::query!(
        "SELECT id, public_id, expect_host_ack, host_acked_at, delete_on_ack \
         FROM blobs WHERE shared_session_id IN ({...session_ids})"
    )
    .select_as::<BlobCleanupRow>()
    .await?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<i64> = rows.iter().map(|r| r.id).collect();
    db::query!("DELETE FROM blobs WHERE id IN ({...ids})")
        .delete()
        .await?;
    let mut out: Vec<String> = rows.into_iter().map(|r| r.public_id).collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// Sweeps expired blobs (`expires_at <= now`, 7-day ceiling) and stale incomplete uploads older
/// than 24 h (`completed_at IS NULL AND created_at <= now - 24 h`) from DB and storage.
pub async fn prune_expired_and_incomplete(now: i64) -> laravel::Result<u64> {
    let incomplete_ttl_ms = i64::try_from(BLOB_INCOMPLETE_TTL_S * 1_000).unwrap_or(86_400_000);
    let incomplete_cutoff = now.saturating_sub(incomplete_ttl_ms);

    let deleted_public_ids = db::transaction(async |_tx| {
        let expired = db::query!(
            "SELECT id, public_id, expect_host_ack, host_acked_at, delete_on_ack FROM blobs \
             WHERE expires_at <= {now} \
                OR (completed_at IS NULL AND created_at <= {incomplete_cutoff})"
        )
        .select_as::<BlobCleanupRow>()
        .await?;
        if expired.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<i64> = expired.iter().map(|r| r.id).collect();
        db::query!("DELETE FROM blobs WHERE id IN ({...ids})")
            .delete()
            .await?;
        Ok(expired.into_iter().map(|r| r.public_id).collect::<Vec<_>>())
    })
    .await?;

    let count = u64::try_from(deleted_public_ids.len()).unwrap_or(u64::MAX);
    delete_storage_for_public_ids(&deleted_public_ids).await;
    Ok(count)
}
