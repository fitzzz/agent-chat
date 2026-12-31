//! Blind encrypted blob metadata persistence (`blobs`, `blob_parts`, `blob_recipients`,
//! `blob_deletions`) and `laravel::storage` object backend (`LocalDisk` default /
//! `LaravelCloudDisk` on Laravel Cloud).
//!
//! Enforces Law L7 (Server Blindness): stores ONLY opaque `bl_` IDs, SHA-256 fetch verifier,
//! ciphertext sizes/digests, per-upload part nonces, cohort references, per-recipient ack
//! timestamps, and durable storage deletion tombstones.

use std::collections::HashMap;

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
use crate::domain::{now_ms, secrets, to_ts};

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

/// Generates a unique 20-char lowercase hex nonce (`80 bits` CSPRNG) for an immutable part upload.
pub fn generate_part_nonce() -> laravel::Result<String> {
    Ok(hex::encode(secrets::random_bytes10()?))
}

/// Safe immutable storage object key for a single encrypted part upload of a validated `bl_`
/// public ID. Including `part_nonce` prevents concurrent/late `PUT` requests from ever overwriting
/// a winning part object on either `LocalDisk` or S3/R2.
#[must_use]
pub fn part_key(public_id: &str, part_index: u32, part_nonce: &str) -> String {
    format!("blobs/{public_id}/{part_index:06}_{part_nonce}.part")
}

/// A durable storage deletion tombstone recorded inside the same DB transaction that deletes a
/// `blobs` row (or enqueued when cleaning up a losing/errored part object fails transiently).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingBlobDeletion {
    pub id: i64,
    pub public_id: String,
    pub part_keys: Vec<String>,
    pub delete_dir: bool,
}

#[derive(Clone, Debug, db::FromRow)]
struct BlobDeletionRow {
    id: i64,
    public_id: String,
    part_keys: String,
    delete_dir: bool,
}

impl From<BlobDeletionRow> for PendingBlobDeletion {
    fn from(row: BlobDeletionRow) -> Self {
        let part_keys = serde_json::from_str::<Vec<String>>(&row.part_keys).unwrap_or_default();
        Self {
            id: row.id,
            public_id: row.public_id,
            part_keys,
            delete_dir: row.delete_dir,
        }
    }
}

#[derive(Clone, Debug, db::FromRow)]
struct BlobPublicIdRow {
    id: i64,
    public_id: String,
}

#[derive(Clone, Debug, db::FromRow)]
struct BlobPartKeyRow {
    blob_id: i64,
    part_index: i32,
    part_nonce: String,
}

/// Captures exact `part_keys` for `blob_ids`, deletes those `blobs` rows (cascading `blob_parts`
/// and `blob_recipients`), and inserts durable `blob_deletions` tombstones inside the SAME
/// database transaction.
async fn enqueue_deletions_and_delete_blobs_in_tx(
    blob_ids: &[i64],
    now: i64,
) -> laravel::Result<Vec<PendingBlobDeletion>> {
    if blob_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut unique_ids = blob_ids.to_vec();
    unique_ids.sort_unstable();
    unique_ids.dedup();

    let blobs_to_delete =
        db::query!("SELECT id, public_id FROM blobs WHERE id IN ({...unique_ids}) ORDER BY id")
            .select_as::<BlobPublicIdRow>()
            .await?;
    if blobs_to_delete.is_empty() {
        return Ok(Vec::new());
    }

    let part_rows = db::query!(
        "SELECT blob_id, part_index, part_nonce FROM blob_parts \
         WHERE blob_id IN ({...unique_ids}) ORDER BY blob_id, part_index"
    )
    .select_as::<BlobPartKeyRow>()
    .await?;

    let mut parts_by_blob: HashMap<i64, Vec<(u32, String)>> = HashMap::new();
    for row in part_rows {
        if let Ok(idx) = u32::try_from(row.part_index) {
            parts_by_blob
                .entry(row.blob_id)
                .or_default()
                .push((idx, row.part_nonce));
        }
    }

    let actual_ids: Vec<i64> = blobs_to_delete.iter().map(|b| b.id).collect();
    db::query!("DELETE FROM blobs WHERE id IN ({...actual_ids})")
        .delete()
        .await?;

    let delete_dir = true;
    let mut pending = Vec::with_capacity(blobs_to_delete.len());
    for row in blobs_to_delete {
        let part_keys: Vec<String> = parts_by_blob
            .remove(&row.id)
            .unwrap_or_default()
            .into_iter()
            .map(|(idx, nonce)| part_key(&row.public_id, idx, &nonce))
            .collect();
        let part_keys_json = serde_json::to_string(&part_keys).unwrap_or_else(|_| "[]".to_owned());
        let public_id = &row.public_id;
        let deletion_id = db::query!(
            "INSERT INTO blob_deletions \
             (public_id, part_keys, delete_dir, created_at, attempts, last_error_at) \
             VALUES ({public_id}, {part_keys_json}, {delete_dir}, {now}, 0, NULL) \
             RETURNING id"
        )
        .insert_returning_id()
        .await?
        .ok_or_else(|| laravel::abort_with(500, "inserted blob_deletions row vanished"))?;
        pending.push(PendingBlobDeletion {
            id: deletion_id,
            public_id: row.public_id,
            part_keys,
            delete_dir,
        });
    }
    Ok(pending)
}

/// Records a durable single-object deletion tombstone when cleaning up a losing or errored
/// `put_part` temporary object fails transiently. `delete_dir` is `false` so retries never touch
/// the active blob's winning parts.
pub async fn enqueue_orphan_key_deletion(public_id: &str, key: &str) -> laravel::Result<()> {
    let now = now_ms();
    let part_keys_json = serde_json::to_string(&[key]).unwrap_or_else(|_| "[]".to_owned());
    let delete_dir = false;
    db::query!(
        "INSERT INTO blob_deletions \
         (public_id, part_keys, delete_dir, created_at, attempts, last_error_at) \
         VALUES ({public_id}, {part_keys_json}, {delete_dir}, {now}, 1, {now})"
    )
    .insert()
    .await?;
    Ok(())
}

/// Deletes stored part objects for `pending` tombstones on `disk`, removing each `blob_deletions`
/// row only after every listed key (and directory when `delete_dir = true`) is confirmed deleted
/// or already `NotFound`. Transient failures are logged loudly and retained for `mailbox:prune`.
pub async fn process_blob_deletions_on_disk(disk: &Disk, pending: &[PendingBlobDeletion]) -> u64 {
    let mut cleared = 0u64;
    for item in pending {
        let mut failed_error: Option<String> = None;
        for key in &item.part_keys {
            match disk.delete(key).await {
                Ok(()) => {}
                Err(error) if error.is::<laravel::storage::NotFound>() => {}
                Err(error) => {
                    failed_error = Some(format!("delete `{key}`: {error}"));
                    break;
                }
            }
        }
        if failed_error.is_none() && item.delete_dir {
            let dir = blob_dir(&item.public_id);
            match disk.delete_directory(&dir).await {
                Ok(()) => {}
                Err(error) if error.is::<laravel::storage::NotFound>() => {}
                Err(error) => {
                    failed_error = Some(format!("delete_directory `{dir}`: {error}"));
                }
            }
        }

        let deletion_id = item.id;
        if let Some(error) = failed_error {
            tracing::error!(
                deletion_id,
                blob = %item.public_id,
                %error,
                "failed deleting encrypted blob storage object; tombstone retained for retry"
            );
            let now = now_ms();
            if let Err(db_err) = db::query!(
                "UPDATE blob_deletions SET attempts = attempts + 1, last_error_at = {now} \
                 WHERE id = {deletion_id}"
            )
            .update()
            .await
            {
                tracing::error!(
                    deletion_id,
                    blob = %item.public_id,
                    error = %db_err,
                    "failed updating blob_deletions retry metadata"
                );
            }
        } else if let Err(db_err) =
            db::query!("DELETE FROM blob_deletions WHERE id = {deletion_id}")
                .delete()
                .await
        {
            tracing::error!(
                deletion_id,
                blob = %item.public_id,
                error = %db_err,
                "failed removing completed blob_deletions tombstone"
            );
        } else {
            cleared = cleared.saturating_add(1);
        }
    }
    cleared
}

/// Resolves `BlobStorage` from the active Laravel application context and processes `pending`
/// storage deletion tombstones (leaving rows intact for `mailbox:prune` on any transient error).
pub async fn process_blob_deletions(pending: &[PendingBlobDeletion]) {
    if pending.is_empty() {
        return;
    }
    match laravel::resolve::<BlobStorage>().await {
        Ok(storage) => {
            if let Some(disk) = storage.disk() {
                let _ = process_blob_deletions_on_disk(disk, pending).await;
            }
        }
        Err(error) => {
            tracing::error!(
                %error,
                count = pending.len(),
                "could not resolve BlobStorage to purge deleted blobs; tombstones retained for retry"
            );
        }
    }
}

/// Retries all durable `blob_deletions` tombstones against the configured `BlobStorage` disk.
/// Returns the number of tombstones confirmed deleted and removed.
pub async fn retry_pending_deletions() -> laravel::Result<u64> {
    let rows =
        db::query!("SELECT id, public_id, part_keys, delete_dir FROM blob_deletions ORDER BY id")
            .select_as::<BlobDeletionRow>()
            .await?;
    if rows.is_empty() {
        return Ok(0);
    }
    let pending: Vec<PendingBlobDeletion> = rows.into_iter().map(Into::into).collect();
    let storage = match laravel::resolve::<BlobStorage>().await {
        Ok(storage) => storage,
        Err(error) => {
            tracing::error!(
                %error,
                count = pending.len(),
                "could not resolve BlobStorage to retry pending blob deletions"
            );
            return Ok(0);
        }
    };
    let Some(disk) = storage.disk() else {
        return Ok(0);
    };
    Ok(process_blob_deletions_on_disk(disk, &pending).await)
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
    pub part_nonce: String,
    pub created_at: i64,
}

#[derive(Clone, Debug)]
pub struct NewBlob<'a> {
    pub public_id: &'a str,
    pub uploader_device_id: i64,
    pub grant_id: i64,
    pub shared_session_id: i64,
    pub group_cohort: bool,
    pub is_host: bool,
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
    NoActiveRecipients,
    Unauthorized,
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
        "SELECT blob_id, part_index, sealed_bytes, part_sha256_hex, part_nonce, created_at \
         FROM blob_parts WHERE blob_id = {blob_id} ORDER BY part_index"
    )
    .select_as()
    .await
}

pub async fn find_part(blob_id: i64, part_index: i32) -> laravel::Result<Option<BlobPartRow>> {
    db::query!(
        "SELECT blob_id, part_index, sealed_bytes, part_sha256_hex, part_nonce, created_at \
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

fn params_match(
    existing: &BlobRow,
    new: &NewBlob<'_>,
    resolved_grant_id: i64,
    existing_recipients: &[i64],
    expected_recipients: &[i64],
) -> bool {
    let grant_matches = if new.group_cohort && new.is_host {
        true
    } else {
        existing.grant_id == Some(resolved_grant_id)
    };
    existing.uploader_device_id == new.uploader_device_id
        && grant_matches
        && existing.shared_session_id == new.shared_session_id
        && existing.group_cohort == new.group_cohort
        && existing.expect_host_ack == new.expect_host_ack
        && existing.fetch_verifier_hex == new.fetch_verifier_hex
        && existing.sealed_bytes == new.sealed_bytes
        && existing.part_bytes == new.part_bytes
        && existing.part_count == new.part_count
        && existing.sealed_sha256_hex == new.sealed_sha256_hex
        && existing.delete_on_ack == new.delete_on_ack
        && existing_recipients == expected_recipients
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
    let mut expected_recipients = new.recipient_grant_ids.to_vec();
    expected_recipients.sort_unstable();
    expected_recipients.dedup();
    if now < existing.expires_at
        && params_match(
            &existing,
            new,
            new.grant_id,
            &existing_recipients,
            &expected_recipients,
        )
    {
        let parts = uploaded_part_indices(existing.id).await?;
        Ok(Some(CreateBlobOutcome::Existing(existing, parts)))
    } else {
        Ok(Some(CreateBlobOutcome::Conflict))
    }
}

/// Atomically creates a new blob and its `blob_recipients` rows while locking candidate grants,
/// revalidating/pruning revoked group cohort grants inside the transaction, and enforcing
/// per-device and per-grant active byte quotas, or returns idempotently on an exact retry.
pub async fn create_blob(new: &NewBlob<'_>) -> laravel::Result<CreateBlobOutcome> {
    let public_id = new.public_id;
    let uploader = new.uploader_device_id;
    let initial_grant_id = new.grant_id;
    let session_id = new.shared_session_id;
    let group_cohort = new.group_cohort;
    let is_host = new.is_host;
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

    let mut lock_grant_ids = Vec::with_capacity(new.recipient_grant_ids.len() + 1);
    lock_grant_ids.push(initial_grant_id);
    lock_grant_ids.extend_from_slice(new.recipient_grant_ids);
    lock_grant_ids.sort_unstable();
    lock_grant_ids.dedup();

    db::transaction(async |_tx| {
        // Serialize concurrent creates per uploader device and candidate grants (sorted order
        // avoids lock inversion with grant revocation transactions).
        db::query!("UPDATE devices SET last_seen_at = last_seen_at WHERE id = {uploader}")
            .update()
            .await?;
        if !lock_grant_ids.is_empty() {
            db::query!(
                "UPDATE grants SET muted = muted WHERE id IN ({...lock_grant_ids})"
            )
            .update()
            .await?;
        }

        let now = now_ms();
        let active_session = db::query!(
            "SELECT COUNT(*) FROM shared_sessions WHERE id = {session_id} AND stopped_at IS NULL"
        )
        .scalar::<i64>()
        .await?
        .unwrap_or(0);
        if active_session == 0 {
            return Ok(CreateBlobOutcome::Unauthorized);
        }

        let (grant_id, live_recipients) = if group_cohort {
            let active_cohort = active_group_grant_ids(session_id, now).await?;
            if !is_host && !active_cohort.contains(&initial_grant_id) {
                return Ok(CreateBlobOutcome::Unauthorized);
            }
            let mut filtered: Vec<i64> = new
                .recipient_grant_ids
                .iter()
                .copied()
                .filter(|id| active_cohort.contains(id))
                .collect();
            filtered.sort_unstable();
            filtered.dedup();
            if filtered.is_empty() && !expect_host_ack {
                return Ok(CreateBlobOutcome::NoActiveRecipients);
            }
            let anchor = if is_host && !active_cohort.contains(&initial_grant_id) {
                filtered[0]
            } else {
                initial_grant_id
            };
            (anchor, filtered)
        } else {
            let active_direct = db::query!(
                "SELECT COUNT(*) FROM grants g \
                 LEFT JOIN devices gd ON gd.public_id = g.grantee_device_id \
                 WHERE g.id = {initial_grant_id} \
                   AND g.revoked_at IS NULL AND g.expires_at > {now} \
                   AND (g.grantee_device_id IS NULL OR (gd.id IS NOT NULL AND gd.revoked_at IS NULL))"
            )
            .scalar::<i64>()
            .await?
            .unwrap_or(0);
            if active_direct == 0 {
                return Ok(CreateBlobOutcome::Unauthorized);
            }
            (initial_grant_id, vec![initial_grant_id])
        };

        if let Some(existing) = find_by_public_id(public_id).await? {
            let existing_recipients = recipient_grant_ids(existing.id).await?;
            return if now < existing.expires_at
                && params_match(
                    &existing,
                    new,
                    grant_id,
                    &existing_recipients,
                    &live_recipients,
                ) {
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

        for recipient_grant_id in live_recipients {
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

/// Atomically records an uploaded blob part with its immutable `part_nonce`, verifying the blob is
/// still active and incomplete. Because each `PUT` writes to a request-unique key, losing
/// concurrent `PUT`s never overwrite the winning object.
pub async fn record_part(
    blob_id: i64,
    uploader_device_id: i64,
    part_index: i32,
    sealed_bytes: i32,
    part_sha256_hex: &str,
    part_nonce: &str,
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
            "INSERT INTO blob_parts \
             (blob_id, part_index, sealed_bytes, part_sha256_hex, part_nonce, created_at) \
             VALUES ({blob_id}, {part_index}, {sealed_bytes}, {part_sha256_hex}, {part_nonce}, {now}) \
             ON CONFLICT(blob_id, part_index) DO NOTHING"
        )
        .insert()
        .await?;

        let Some(winner) = find_part(blob_id, part_index).await? else {
            return Ok(RecordPartOutcome::NotFound);
        };
        if winner.part_nonce == part_nonce {
            Ok(RecordPartOutcome::Recorded)
        } else if winner.part_sha256_hex == part_sha256_hex && winner.sealed_bytes == sealed_bytes {
            Ok(RecordPartOutcome::AlreadyMatches)
        } else {
            Ok(RecordPartOutcome::Conflict)
        }
    })
    .await
}

#[derive(Clone, Debug)]
pub enum MarkCompletedOutcome {
    Completed(BlobRow),
    Incomplete,
    NotFound,
}

/// Atomically marks a blob as completed under the blob row lock after confirming `blob_parts`
/// matches the exact `verified_parts` (`(part_index, part_nonce)`) that were hashed and
/// `COUNT(blob_parts) == part_count`.
pub async fn mark_completed(
    blob_id: i64,
    uploader_device_id: i64,
    verified_parts: &[(i32, String)],
) -> laravel::Result<MarkCompletedOutcome> {
    let now = now_ms();
    db::transaction(async |_tx| {
        let locked = db::query!(
            "UPDATE blobs SET expires_at = expires_at \
             WHERE id = {blob_id} AND uploader_device_id = {uploader_device_id}"
        )
        .update()
        .await?;
        if locked == 0 {
            return Ok(MarkCompletedOutcome::NotFound);
        }
        let Some(blob) = find(blob_id).await? else {
            return Ok(MarkCompletedOutcome::NotFound);
        };
        if now >= blob.expires_at {
            return Ok(MarkCompletedOutcome::NotFound);
        }
        if blob.completed_at.is_some() {
            return Ok(MarkCompletedOutcome::Completed(blob));
        }

        let db_parts = list_parts(blob_id).await?;
        let expected_count = usize::try_from(blob.part_count).unwrap_or(usize::MAX);
        if db_parts.len() != expected_count || db_parts.len() != verified_parts.len() {
            return Ok(MarkCompletedOutcome::Incomplete);
        }
        for (row, (idx, nonce)) in db_parts.iter().zip(verified_parts.iter()) {
            if row.part_index != *idx || row.part_nonce != *nonce {
                return Ok(MarkCompletedOutcome::Incomplete);
            }
        }

        db::query!(
            "UPDATE blobs SET completed_at = {now} \
             WHERE id = {blob_id} AND completed_at IS NULL"
        )
        .update()
        .await?;
        match find(blob_id).await? {
            Some(updated) => Ok(MarkCompletedOutcome::Completed(updated)),
            None => Ok(MarkCompletedOutcome::NotFound),
        }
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
    /// Blob was acked and remains stored for remaining unacked recipients.
    Retained,
    /// Zero active unacked recipients remained; DB row was deleted and a durable `blob_deletions`
    /// tombstone was recorded in the same transaction for immediate post-commit storage purge.
    Deleted(PendingBlobDeletion),
    /// Blob was not found (e.g. already deleted by a concurrent final ack).
    NotFound,
}

/// Records an ack for `blob_id` inside a transaction and immediately deletes the DB row (recording
/// a durable `blob_deletions` tombstone in the same transaction) when `delete_on_ack` is true and
/// zero unacked active recipients remain.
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
                let mut pending = enqueue_deletions_and_delete_blobs_in_tx(&[blob_id], now).await?;
                if let Some(tombstone) = pending.pop() {
                    return Ok(AckOutcome::Deleted(tombstone));
                }
                return Ok(AckOutcome::NotFound);
            }
        }

        Ok(AckOutcome::Retained)
    })
    .await
}

/// Uploader-initiated revoke (`DELETE /api/v1/blobs/{id}`). Records a durable `blob_deletions`
/// tombstone in the same transaction and returns it for immediate post-commit storage purge.
pub async fn delete_by_uploader(
    public_id: &str,
    uploader_device_id: i64,
) -> laravel::Result<Option<PendingBlobDeletion>> {
    let now = now_ms();
    db::transaction(async |_tx| {
        let Some(blob) = find_by_public_id(public_id).await? else {
            return Ok(None);
        };
        if blob.uploader_device_id != uploader_device_id {
            return Ok(None);
        }
        let mut pending = enqueue_deletions_and_delete_blobs_in_tx(&[blob.id], now).await?;
        Ok(pending.pop())
    })
    .await
}

#[derive(Clone, Debug, db::FromRow)]
struct GroupBlobCleanupRow {
    id: i64,
    uploader_device_id: i64,
    grant_id: Option<i64>,
    session_device_id: i64,
    expect_host_ack: bool,
    host_acked_at: Option<i64>,
    completed_at: Option<i64>,
    delete_on_ack: bool,
}

/// Cascade DB cleanup inside an existing transaction after `revoked_grant_ids` have been marked
/// `revoked_at = now`:
/// 1. Deletes all 1:1 (`group_cohort = FALSE`) blobs whose `grant_id` is in `revoked_grant_ids`.
/// 2. Finds group blobs referencing any revoked grant via EITHER `blob_recipients.grant_id` OR
///    `blobs.grant_id` (guest uploader's anchor grant). Removes revoked `blob_recipients` rows,
///    clears unreachable `expect_host_ack` when a guest uploader's anchor grant was revoked, and
///    immediately deletes any group blob with zero remaining active unacked recipients (or an
///    uncompletable incomplete upload from the revoked guest).
/// 3. Records durable `blob_deletions` tombstones in the same transaction and returns them for
///    immediate post-commit storage removal.
pub(crate) async fn cleanup_after_grants_revoked_in_tx(
    revoked_grant_ids: &[i64],
    now: i64,
) -> laravel::Result<Vec<PendingBlobDeletion>> {
    if revoked_grant_ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut pending = Vec::new();

    // 1. Delete all 1:1 blobs anchored to any revoked grant.
    let direct_ids = db::query!(
        "SELECT id FROM blobs \
         WHERE group_cohort = FALSE AND grant_id IN ({...revoked_grant_ids})"
    )
    .select_as::<i64>()
    .await?;
    if !direct_ids.is_empty() {
        pending.extend(enqueue_deletions_and_delete_blobs_in_tx(&direct_ids, now).await?);
    }

    // 2. Find group blobs that referenced any revoked grant in `blob_recipients` OR `blobs.grant_id`.
    let revoked_a = revoked_grant_ids;
    let revoked_b = revoked_grant_ids;
    let candidate_group_blobs = db::query!(
        "SELECT DISTINCT b.id, b.uploader_device_id, b.grant_id, \
                s.device_id AS session_device_id, \
                b.expect_host_ack, b.host_acked_at, b.completed_at, b.delete_on_ack \
         FROM blobs b \
         JOIN shared_sessions s ON s.id = b.shared_session_id \
         LEFT JOIN blob_recipients br ON br.blob_id = b.id \
         WHERE b.group_cohort = TRUE \
           AND (br.grant_id IN ({...revoked_a}) OR b.grant_id IN ({...revoked_b}))"
    )
    .select_as::<GroupBlobCleanupRow>()
    .await?;

    // Remove the revoked grants' recipient rows so they no longer count as recipients.
    db::query!("DELETE FROM blob_recipients WHERE grant_id IN ({...revoked_grant_ids})")
        .delete()
        .await?;

    let mut group_ids_to_delete = Vec::new();
    for blob in candidate_group_blobs {
        let guest_anchor_revoked = blob.uploader_device_id != blob.session_device_id
            && blob
                .grant_id
                .is_some_and(|gid| revoked_grant_ids.contains(&gid));

        if guest_anchor_revoked && blob.expect_host_ack && blob.host_acked_at.is_none() {
            let blob_id = blob.id;
            db::query!("UPDATE blobs SET expect_host_ack = FALSE WHERE id = {blob_id}")
                .update()
                .await?;
        }

        if guest_anchor_revoked && blob.completed_at.is_none() {
            group_ids_to_delete.push(blob.id);
            continue;
        }

        if !blob.delete_on_ack {
            continue;
        }
        let unacked = unacked_active_recipient_count_in_tx(blob.id, now).await?;
        let host_pending =
            blob.expect_host_ack && blob.host_acked_at.is_none() && !guest_anchor_revoked;
        if unacked == 0 && !host_pending {
            group_ids_to_delete.push(blob.id);
        }
    }
    if !group_ids_to_delete.is_empty() {
        pending.extend(enqueue_deletions_and_delete_blobs_in_tx(&group_ids_to_delete, now).await?);
    }

    Ok(pending)
}

/// Cascade DB cleanup inside an existing transaction when shared session(s) are stopped:
/// deletes all blobs anchored to `session_ids`, records durable `blob_deletions` tombstones, and
/// returns them for immediate post-commit storage removal.
pub(crate) async fn cleanup_for_sessions_in_tx(
    session_ids: &[i64],
    now: i64,
) -> laravel::Result<Vec<PendingBlobDeletion>> {
    if session_ids.is_empty() {
        return Ok(Vec::new());
    }
    let ids = db::query!("SELECT id FROM blobs WHERE shared_session_id IN ({...session_ids})")
        .select_as::<i64>()
        .await?;
    enqueue_deletions_and_delete_blobs_in_tx(&ids, now).await
}

/// Sweeps expired blobs (`expires_at <= now`, 7-day ceiling) and stale incomplete uploads older
/// than 24 h (`completed_at IS NULL AND created_at <= now - 24 h`) from DB into durable
/// `blob_deletions` tombstones, then retries ALL pending `blob_deletions` tombstones on storage.
pub async fn prune_expired_and_incomplete(now: i64) -> laravel::Result<u64> {
    let incomplete_ttl_ms = i64::try_from(BLOB_INCOMPLETE_TTL_S * 1_000).unwrap_or(86_400_000);
    let incomplete_cutoff = now.saturating_sub(incomplete_ttl_ms);

    let pruned_count = db::transaction(async |_tx| {
        let expired_ids = db::query!(
            "SELECT id FROM blobs \
             WHERE expires_at <= {now} \
                OR (completed_at IS NULL AND created_at <= {incomplete_cutoff})"
        )
        .select_as::<i64>()
        .await?;
        let pending = enqueue_deletions_and_delete_blobs_in_tx(&expired_ids, now).await?;
        Ok(u64::try_from(pending.len()).unwrap_or(u64::MAX))
    })
    .await?;

    let _ = retry_pending_deletions().await?;
    Ok(pruned_count)
}
