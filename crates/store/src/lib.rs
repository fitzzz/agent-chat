#![forbid(unsafe_code)]

//! WP-2 SQLite WAL encrypted local store (quarantined `rusqlite 0.43.0` matching
//! `laravel-rust-database`'s single `libsqlite3-sys 0.40.0`).
//!
//! * WAL journal, `synchronous = FULL` (an `inbox_accept` commit is durable before the
//!   transport ACK leaves the process), `foreign_keys = ON`, `busy_timeout = 5000`,
//!   `secure_delete = ON` (deleted ciphertext pages are zeroed).
//! * Every async [`Store`] trait method and housekeeping operation executes inside
//!   `tokio::task::spawn_blocking` so SQLite disk I/O and at-rest AEAD work never block
//!   Tokio runtime worker threads.
//! * Every prose-bearing value (outbound bodies, notes, reply texts, holds, session and peer
//!   labels, grants) is sealed with XChaCha20-Poly1305 (`crypto::seal_at_rest`) under the
//!   32-byte `StoreKey` with row-bound AAD, so swapping ciphertext between rows fails closed.
//! * `inbox_accept` deduplicates atomically on `EnvelopeId` inside one immediate transaction.
//! * `outbox_due` atomically sweeps expired `reserved`/`sent` rows (`expires_at <= now`) to
//!   [`OutboxState::Failed`] before returning due unexpired rows.
//! * [`SqliteStore::prune`] performs transactional housekeeping for processed/aged `inbox`
//!   rows, expired `seen_envelopes`, terminal `outbox` rows, and old `messages` rows (never
//!   touching active outbox messages or the append-only `audit` table).
//! * `ring_attempts` is the crash ledger used to surface `TaskState::DeliveryUncertain`.
//! * `audit` is a hash chain (`crypto::audit_chain_next` or keyed HMAC-SHA256
//!   `crypto::audit_chain_next_keyed` via [`SqliteStore::open_with_audit_key`]) whose head
//!   `(count, hash)` is sealed under `StoreKey` and, in keyed mode, additionally authenticated
//!   with `crypto::audit_head_mac` under `DeviceSecret::derive_audit_key`.

mod schema;
pub mod vault;

use core::fmt;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use agentchat_crypto::{
    audit_chain_next, audit_chain_next_keyed, audit_head_mac, open_at_rest, seal_at_rest,
    verify_audit_head_mac,
};
use agentchat_policy::{Cleared, GrantSnapshot, HeldRecord, Limits, OutboundMessage, Receipt};
use agentchat_ports::{
    Accepted, EndpointId, OutboxRecord, OutboxState, PinnedPeerDevice, ReceivedShareRecord,
    RingAttemptId, RingAttemptRecord, RingAttemptStatus, SharedNote, SharedSessionRecord, Store,
    StoreError,
};
use agentchat_protocol::{
    ActionPolicy, AnsweringMode, DeviceAddr, DeviceId, EnvelopeHeader, EnvelopeId, GrantId, HoldId,
    NoteId, ParticipantId, ReasonCode, SealedEnvelope, SharedSessionId, TaskId, TaskState,
    Timestamp,
};
use async_trait::async_trait;
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use schema::SCHEMA_VERSION;
pub use vault::FsAttachmentVault;

/// Metadata filename written next to `agentchat.db` before a forward schema migration
/// (`PRAGMA user_version < SCHEMA_VERSION`) so health-gate or `--rollback` recovery can
/// restore a WAL-consistent pre-migration snapshot (Invariants U9, U10).
pub const SNAPSHOT_METADATA_FILE: &str = "store.snapshot.json";

/// Durable pointer to a WAL-consistent SQLite `VACUUM INTO` snapshot taken immediately before
/// a forward schema migration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreMigrationSnapshotRecord {
    pub from_version: u32,
    pub to_version: u32,
    pub snapshot_file: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by_release: Option<String>,
}

const AAD_DOMAIN: &[u8] = b"agentchat/v1/store";
const KEY_CHECK_PLAINTEXT: &[u8] = b"agentchat/v1/store-key-check";
const META_KEY_CHECK: &str = "key_check";
const META_AUDIT_HEAD: &str = "audit_head";
const META_AUDIT_HEAD_MAC: &str = "audit_head_mac";
const META_AUDIT_KEYED_FROM: &str = "audit_keyed_from";
pub(crate) const META_LOCAL_SETTINGS_AUTH: &str = "local_settings_auth";
const LOCAL_SETTING_PREFIX: &str = "enc1:";
const BUSY_TIMEOUT: Duration = Duration::from_millis(5_000);
const MS_PER_DAY: u64 = 86_400 * 1_000;

type TaskStateRecord = (TaskState, Option<ReasonCode>, Option<String>);

/// Retention windows used by [`SqliteStore::prune`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrunePolicy {
    /// Retain processed `inbox` rows for this long after `processed_at` (default: `0` ms).
    pub processed_inbox_retention_ms: u64,
    /// Retain unprocessed `inbox` rows for this long after `received_at`
    /// (default: `max_ttl_s + 2 * max_clock_skew_s` = 605,400 s).
    pub unprocessed_inbox_retention_ms: u64,
    /// Retain `seen_envelopes` deduplication markers for at least the envelope freshness window
    /// so pruned IDs are guaranteed expired at policy stage G1
    /// (default: `max_ttl_s + 2 * max_clock_skew_s` = 605,400 s).
    pub seen_envelopes_retention_ms: u64,
    /// Retain terminal (`acknowledged`/`failed`) `outbox` rows for this long (default: 7 days).
    pub terminal_outbox_retention_ms: u64,
    /// Retain `messages` rows not referenced by an active `outbox` row for this long
    /// (default: 30 days).
    pub messages_retention_ms: u64,
}

impl Default for PrunePolicy {
    fn default() -> Self {
        let limits = Limits::default();
        let freshness_window_ms = u64::from(limits.max_ttl_s)
            .saturating_add(u64::from(limits.max_clock_skew_s).saturating_mul(2))
            .saturating_mul(1_000);
        Self {
            processed_inbox_retention_ms: 0,
            unprocessed_inbox_retention_ms: freshness_window_ms,
            seen_envelopes_retention_ms: freshness_window_ms,
            terminal_outbox_retention_ms: 7 * MS_PER_DAY,
            messages_retention_ms: 30 * MS_PER_DAY,
        }
    }
}

/// Counts of rows updated or deleted during a single [`SqliteStore::prune`] pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub outbox_expired: u64,
    pub inbox_pruned: u64,
    pub seen_envelopes_pruned: u64,
    pub outbox_pruned: u64,
    pub messages_pruned: u64,
}

pub(crate) fn sql_err(err: rusqlite::Error) -> StoreError {
    StoreError::Io(err.to_string())
}

fn json_err(err: serde_json::Error) -> StoreError {
    StoreError::Integrity(format!("record decode failed: {err}"))
}

fn ts_to_sql(ts: Timestamp) -> Result<i64, StoreError> {
    i64::try_from(ts.as_millis()).map_err(|_| StoreError::Integrity("timestamp overflow".into()))
}

fn ts_from_sql(raw: i64) -> Result<Timestamp, StoreError> {
    u64::try_from(raw)
        .map(Timestamp)
        .map_err(|_| StoreError::Integrity("negative timestamp".into()))
}

fn cutoff_sql(now: Timestamp, retention_ms: u64) -> Result<i64, StoreError> {
    ts_to_sql(Timestamp(now.as_millis().saturating_sub(retention_ms)))
}

/// Serializes a unit-like serde enum (`snake_case`) into its bare tag string.
fn enum_to_sql<T: Serialize>(value: &T) -> Result<String, StoreError> {
    match serde_json::to_value(value).map_err(json_err)? {
        serde_json::Value::String(s) => Ok(s),
        other => Err(StoreError::Integrity(format!(
            "expected unit enum tag, got {other}"
        ))),
    }
}

fn enum_from_sql<T: DeserializeOwned>(raw: &str) -> Result<T, StoreError> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned())).map_err(json_err)
}

fn outbox_state_to_sql(state: OutboxState) -> &'static str {
    match state {
        OutboxState::Reserved => "reserved",
        OutboxState::Sent => "sent",
        OutboxState::Acknowledged => "acknowledged",
        OutboxState::Failed => "failed",
    }
}

fn outbox_state_from_sql(raw: &str) -> Result<OutboxState, StoreError> {
    match raw {
        "reserved" => Ok(OutboxState::Reserved),
        "sent" => Ok(OutboxState::Sent),
        "acknowledged" => Ok(OutboxState::Acknowledged),
        "failed" => Ok(OutboxState::Failed),
        other => Err(StoreError::Integrity(format!(
            "unknown outbox state `{other}`"
        ))),
    }
}

fn ring_status_to_sql(status: RingAttemptStatus) -> &'static str {
    match status {
        RingAttemptStatus::Dispatching => "dispatching",
        RingAttemptStatus::Delivered => "delivered",
        RingAttemptStatus::Queued => "queued",
        RingAttemptStatus::Refused => "refused",
        RingAttemptStatus::Uncertain => "uncertain",
    }
}

fn ring_status_from_sql(raw: &str) -> Result<RingAttemptStatus, StoreError> {
    match raw {
        "dispatching" => Ok(RingAttemptStatus::Dispatching),
        "delivered" => Ok(RingAttemptStatus::Delivered),
        "queued" => Ok(RingAttemptStatus::Queued),
        "refused" => Ok(RingAttemptStatus::Refused),
        "uncertain" => Ok(RingAttemptStatus::Uncertain),
        other => Err(StoreError::Integrity(format!(
            "unknown ring status `{other}`"
        ))),
    }
}

fn parse_id<T, E: fmt::Display>(
    raw: &str,
    parse: impl FnOnce(&str) -> Result<T, E>,
) -> Result<T, StoreError> {
    parse(raw).map_err(|e| StoreError::Integrity(format!("corrupt identifier: {e}")))
}

fn header_of(sealed: &SealedEnvelope) -> Result<EnvelopeHeader, StoreError> {
    serde_json::from_slice(sealed.hdr.as_bytes())
        .map_err(|e| StoreError::Integrity(format!("sealed envelope header is malformed: {e}")))
}

/// Row-bound associated data: `domain || 0 || table || 0 || column || 0 || row-id`.
/// Grant-bound AAD for schema v3 `received_shares` rows.
pub(crate) fn received_share_aad(grant: &str) -> Vec<u8> {
    aad("received_shares", "grant_record", grant)
}

/// Session- and ID-bound AAD for schema v4 `notes` rows:
/// `domain || 0 || "notes" || 0 || column || 0 || session || 0 || id`.
pub(crate) fn note_aad(column: &str, session: &str, id: &str) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(AAD_DOMAIN.len() + 5 + column.len() + session.len() + id.len() + 4);
    out.extend_from_slice(AAD_DOMAIN);
    out.push(0);
    out.extend_from_slice(b"notes");
    out.push(0);
    out.extend_from_slice(column.as_bytes());
    out.push(0);
    out.extend_from_slice(session.as_bytes());
    out.push(0);
    out.extend_from_slice(id.as_bytes());
    out
}

pub(crate) fn seal_local_setting_value(
    at_rest: &AtRest,
    key: &str,
    value: &str,
) -> Result<String, StoreError> {
    let (ct, nonce) = at_rest.seal(&aad("local_settings", "value", key), value.as_bytes())?;
    let blob = join_nonce(&nonce, &ct);
    let mut encoded = String::with_capacity(LOCAL_SETTING_PREFIX.len() + blob.len() * 2);
    encoded.push_str(LOCAL_SETTING_PREFIX);
    for b in blob {
        encoded.push(char::from(HEX[usize::from(b >> 4)]));
        encoded.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    Ok(encoded)
}

fn decode_hex(s: &str) -> Result<Vec<u8>, StoreError> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(StoreError::Integrity(
            "sealed local setting has odd hex length".into(),
        ));
    }
    let nibble = |b: u8| -> Result<u8, StoreError> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(StoreError::Integrity(
                "sealed local setting contains invalid hex".into(),
            )),
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi, lo] in bytes.as_chunks::<2>().0 {
        out.push((nibble(hi)? << 4) | nibble(lo)?);
    }
    Ok(out)
}

fn open_local_setting_value(
    at_rest: &AtRest,
    key: &str,
    stored: &str,
) -> Result<String, StoreError> {
    let hex_part = stored.strip_prefix(LOCAL_SETTING_PREFIX).ok_or_else(|| {
        StoreError::Integrity(format!(
            "local setting `{key}` is not authenticated under StoreKey"
        ))
    })?;
    let blob = decode_hex(hex_part)?;
    let (nonce, ct) = split_nonce(&blob)?;
    at_rest.open_string(&aad("local_settings", "value", key), ct, nonce)
}

/// Plaintext `shared_sessions.action_policy` column token (enum tag only, never prose).
fn action_policy_token(policy: Option<ActionPolicy>) -> Option<&'static str> {
    policy.map(|p| match p {
        ActionPolicy::AskBeforeActions => "ask_before_actions",
        ActionPolicy::AllowOwnComputers => "allow_own_computers",
        ActionPolicy::AllowEveryoneHere => "allow_everyone_here",
    })
}

pub(crate) fn aad(table: &str, column: &str, row: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(AAD_DOMAIN.len() + table.len() + column.len() + row.len() + 3);
    out.extend_from_slice(AAD_DOMAIN);
    out.push(0);
    out.extend_from_slice(table.as_bytes());
    out.push(0);
    out.extend_from_slice(column.as_bytes());
    out.push(0);
    out.extend_from_slice(row.as_bytes());
    out
}

/// At-rest sealing helper bound to the 32-byte `StoreKey`.
pub(crate) struct AtRest {
    key: Zeroizing<[u8; 32]>,
}

impl AtRest {
    pub(crate) fn seal(
        &self,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), StoreError> {
        let mut rng = UnwrapErr(SysRng);
        let (ct, nonce) = seal_at_rest(&self.key, aad, plaintext, &mut rng)
            .map_err(|e| StoreError::Integrity(e.to_string()))?;
        Ok((ct, nonce.to_vec()))
    }

    pub(crate) fn open(
        &self,
        aad: &[u8],
        ct: &[u8],
        nonce: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let nonce: [u8; 24] = nonce
            .try_into()
            .map_err(|_| StoreError::Integrity("at-rest nonce has wrong length".into()))?;
        open_at_rest(&self.key, aad, ct, &nonce)
            .map(Zeroizing::new)
            .map_err(|_| StoreError::Integrity("at-rest ciphertext failed authentication".into()))
    }

    pub(crate) fn seal_json<T: Serialize>(
        &self,
        aad: &[u8],
        value: &T,
    ) -> Result<(Vec<u8>, Vec<u8>), StoreError> {
        let plaintext = Zeroizing::new(serde_json::to_vec(value).map_err(json_err)?);
        self.seal(aad, &plaintext)
    }

    pub(crate) fn open_json<T: DeserializeOwned>(
        &self,
        aad: &[u8],
        ct: &[u8],
        nonce: &[u8],
    ) -> Result<T, StoreError> {
        let plaintext = self.open(aad, ct, nonce)?;
        serde_json::from_slice(&plaintext).map_err(json_err)
    }

    fn open_string(&self, aad: &[u8], ct: &[u8], nonce: &[u8]) -> Result<String, StoreError> {
        let plaintext = self.open(aad, ct, nonce)?;
        String::from_utf8(plaintext.to_vec())
            .map_err(|_| StoreError::Integrity("decrypted text is not UTF-8".into()))
    }
}

struct SqliteInner {
    conn: Mutex<Connection>,
    at_rest: AtRest,
    audit_key: Option<Zeroizing<[u8; 32]>>,
    /// `PRAGMA data_version` captured after the last full audit-chain verification on this
    /// connection. Starts `None` on open so the first append verifies the full chain, and
    /// automatically re-verifies if any external connection modifies the database.
    audit_verified_data_version: Mutex<Option<i64>>,
}

/// Durable local SQLite store implementing [`agentchat_ports::Store`].
pub struct SqliteStore {
    inner: Arc<SqliteInner>,
}

impl fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteStore")
            .field("schema_version", &SCHEMA_VERSION)
            .field("store_key", &"[REDACTED]")
            .field("keyed_audit", &self.inner.audit_key.is_some())
            .finish()
    }
}

impl SqliteStore {
    /// Opens (creating if needed) the encrypted WAL database at `path` and applies migrations.
    ///
    /// Fails with [`StoreError::Integrity`] when `store_key` does not match the key the database
    /// was created with, and with [`StoreError::Io`] when the OS RNG is unavailable.
    pub fn open(path: &Path, store_key: [u8; 32]) -> Result<Self, StoreError> {
        Self::open_internal(path, store_key, None, None)
    }

    /// Opens the encrypted WAL database with an additional 32-byte `audit_key` (derived via
    /// `DeviceSecret::derive_audit_key`) so audit chain links use keyed HMAC-SHA256 and the
    /// audit head is verified with a keyed MAC in addition to `StoreKey` sealing.
    pub fn open_with_audit_key(
        path: &Path,
        store_key: [u8; 32],
        audit_key: [u8; 32],
    ) -> Result<Self, StoreError> {
        Self::open_internal(path, store_key, Some(Zeroizing::new(audit_key)), None)
    }

    /// Opens the encrypted WAL database with `audit_key`, tagging any pre-migration snapshot
    /// metadata with `release_version` for deterministic health-gate / `--rollback` recovery.
    pub fn open_for_release(
        path: &Path,
        store_key: [u8; 32],
        audit_key: [u8; 32],
        release_version: &str,
    ) -> Result<Self, StoreError> {
        Self::open_internal(
            path,
            store_key,
            Some(Zeroizing::new(audit_key)),
            Some(release_version),
        )
    }

    /// Restores a WAL-consistent pre-migration snapshot when `db_path` has a `PRAGMA user_version`
    /// newer than `max_schema_version` and a matching `store.snapshot.json` exists alongside it.
    ///
    /// Preserves the newer database (and any `-wal`/`-shm` sidecars) as `agentchat.db.failed-v<N>`
    /// so post-upgrade writes are never destroyed during explicit rollback (`astra-11`).
    ///
    /// Returns `Ok(Some(preserved_path))` if a snapshot was restored, or `Ok(None)` if not needed.
    pub fn restore_pre_migration_snapshot_if_newer(
        db_path: &Path,
        max_schema_version: u32,
    ) -> Result<Option<std::path::PathBuf>, StoreError> {
        let Some(data_dir) = db_path.parent() else {
            return Ok(None);
        };
        let meta_path = data_dir.join(SNAPSHOT_METADATA_FILE);
        let raw_meta = match std::fs::read_to_string(&meta_path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(StoreError::Io(format!("read {}: {e}", meta_path.display())));
            }
        };
        let rec: PreMigrationSnapshotRecord =
            serde_json::from_str(raw_meta.trim_start_matches('\u{feff}')).map_err(|e| {
                StoreError::Integrity(format!("corrupt {}: {e}", meta_path.display()))
            })?;
        if rec.snapshot_file.is_empty()
            || rec.snapshot_file.contains(['/', '\\'])
            || rec.snapshot_file.contains("..")
            || !rec.snapshot_file.starts_with("store.db.pre-v")
            || !rec.snapshot_file.ends_with(".bak")
        {
            return Err(StoreError::Integrity(format!(
                "unsafe snapshot filename in {}: {:?}",
                meta_path.display(),
                rec.snapshot_file
            )));
        }
        if !db_path.exists() {
            return Ok(None);
        }
        let current_v: u32 = {
            let conn = Connection::open(db_path).map_err(sql_err)?;
            conn.busy_timeout(BUSY_TIMEOUT).map_err(sql_err)?;
            conn.query_row("PRAGMA user_version", [], |row| row.get(0))
                .map_err(sql_err)?
        };
        if current_v <= max_schema_version
            || rec.from_version > max_schema_version
            || rec.to_version != current_v
        {
            return Ok(None);
        }
        let snap_path = data_dir.join(&rec.snapshot_file);
        if !snap_path.is_file() {
            return Err(StoreError::Io(format!(
                "pre-migration snapshot {} missing while restoring schema v{current_v} -> v{}",
                snap_path.display(),
                rec.from_version
            )));
        }
        let base_name = db_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("agentchat.db");
        let tmp_restore = data_dir.join(format!(".{base_name}.restore.tmp"));
        let _ = std::fs::remove_file(&tmp_restore);

        // Stage, fsync, and verify the snapshot BEFORE moving the live database or its sidecars
        // so any copy/corrupt/mismatch failure leaves `db_path` untouched (T-11 / AST-008).
        if let Err(e) = std::fs::copy(&snap_path, &tmp_restore) {
            let _ = std::fs::remove_file(&tmp_restore);
            return Err(StoreError::Io(format!(
                "copy snapshot {} to {}: {e}",
                snap_path.display(),
                tmp_restore.display()
            )));
        }
        if let Err(e) = std::fs::File::open(&tmp_restore).and_then(|f| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp_restore);
            return Err(StoreError::Io(format!(
                "fsync staged snapshot {}: {e}",
                tmp_restore.display()
            )));
        }
        let staged_v: u32 = {
            let open_res = Connection::open_with_flags(
                &tmp_restore,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .and_then(|conn| {
                conn.busy_timeout(BUSY_TIMEOUT)?;
                conn.query_row("PRAGMA user_version", [], |row| row.get(0))
            });
            match open_res {
                Ok(v) => v,
                Err(e) => {
                    let _ = std::fs::remove_file(&tmp_restore);
                    return Err(StoreError::Integrity(format!(
                        "staged pre-migration snapshot {} unreadable: {e}",
                        tmp_restore.display()
                    )));
                }
            }
        };
        if staged_v != rec.from_version {
            let _ = std::fs::remove_file(&tmp_restore);
            return Err(StoreError::Integrity(format!(
                "staged pre-migration snapshot {} has schema v{staged_v}, expected v{}",
                tmp_restore.display(),
                rec.from_version
            )));
        }

        let preserved = data_dir.join(format!("{base_name}.failed-v{current_v}"));
        let _ = std::fs::remove_file(&preserved);
        if let Err(e) = std::fs::rename(db_path, &preserved) {
            let _ = std::fs::remove_file(&tmp_restore);
            return Err(StoreError::Io(format!(
                "preserve {} to {}: {e}",
                db_path.display(),
                preserved.display()
            )));
        }
        let mut moved_sidecars: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
        for suffix in ["-wal", "-shm"] {
            let sidecar = data_dir.join(format!("{base_name}{suffix}"));
            if sidecar.exists() {
                let dst = data_dir.join(format!("{base_name}.failed-v{current_v}{suffix}"));
                let _ = std::fs::remove_file(&dst);
                if let Err(e) = std::fs::rename(&sidecar, &dst) {
                    // Compensate: move already-moved sidecars and main DB back.
                    for (orig, moved) in moved_sidecars.drain(..).rev() {
                        let _ = std::fs::rename(&moved, &orig);
                    }
                    let _ = std::fs::rename(&preserved, db_path);
                    let _ = std::fs::remove_file(&tmp_restore);
                    return Err(StoreError::Io(format!(
                        "preserve sidecar {} to {}: {e}",
                        sidecar.display(),
                        dst.display()
                    )));
                }
                moved_sidecars.push((sidecar, dst));
            }
        }
        if let Err(e) = std::fs::rename(&tmp_restore, db_path) {
            for (orig, moved) in moved_sidecars.into_iter().rev() {
                let _ = std::fs::rename(&moved, &orig);
            }
            let _ = std::fs::rename(&preserved, db_path);
            let _ = std::fs::remove_file(&tmp_restore);
            return Err(StoreError::Io(format!(
                "restore {} -> {}: {e}",
                tmp_restore.display(),
                db_path.display()
            )));
        }
        let _ = std::fs::remove_file(&meta_path);
        Ok(Some(preserved))
    }

    fn snapshot_before_migration(
        conn: &Connection,
        db_path: &Path,
        from_version: u32,
        to_version: u32,
        release_version: Option<&str>,
    ) -> Result<(), StoreError> {
        let Some(data_dir) = db_path.parent() else {
            return Ok(());
        };
        let snapshot_file = format!("store.db.pre-v{from_version}.bak");
        let tmp_path = data_dir.join(format!(".{snapshot_file}.tmp"));
        let final_path = data_dir.join(&snapshot_file);
        let _ = std::fs::remove_file(&tmp_path);
        // Checkpoint WAL first, then emit a self-contained WAL-consistent copy via VACUUM INTO.
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        let tmp_str = tmp_path.to_string_lossy().into_owned();
        conn.execute("VACUUM INTO ?1", [&tmp_str]).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            StoreError::Io(format!(
                "pre-migration SQLite snapshot to {} failed: {e}",
                tmp_path.display()
            ))
        })?;
        if let Ok(f) = std::fs::File::open(&tmp_path) {
            let _ = f.sync_all();
        }
        std::fs::rename(&tmp_path, &final_path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            StoreError::Io(format!(
                "commit pre-migration snapshot {}: {e}",
                final_path.display()
            ))
        })?;
        let record = PreMigrationSnapshotRecord {
            from_version,
            to_version,
            snapshot_file,
            created_by_release: release_version.map(str::to_string),
        };
        let meta_tmp = data_dir.join(format!(".{SNAPSHOT_METADATA_FILE}.tmp"));
        let meta_final = data_dir.join(SNAPSHOT_METADATA_FILE);
        let encoded = serde_json::to_vec_pretty(&record).map_err(json_err)?;
        std::fs::write(&meta_tmp, &encoded)
            .map_err(|e| StoreError::Io(format!("write {}: {e}", meta_tmp.display())))?;
        if let Ok(f) = std::fs::File::open(&meta_tmp) {
            let _ = f.sync_all();
        }
        std::fs::rename(&meta_tmp, &meta_final)
            .map_err(|e| StoreError::Io(format!("commit {}: {e}", meta_final.display())))?;
        Ok(())
    }

    fn open_internal(
        path: &Path,
        store_key: [u8; 32],
        audit_key: Option<Zeroizing<[u8; 32]>>,
        release_version: Option<&str>,
    ) -> Result<Self, StoreError> {
        // Fail fast (instead of at the first seal) when the OS RNG is unusable.
        let mut probe = [0u8; 8];
        getrandom::fill(&mut probe)
            .map_err(|e| StoreError::Io(format!("OS RNG unavailable: {e}")))?;

        let mut conn = Connection::open(path).map_err(sql_err)?;
        conn.busy_timeout(BUSY_TIMEOUT).map_err(sql_err)?;
        let mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
            .map_err(sql_err)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::Io(format!(
                "WAL journal unavailable (got `{mode}`)"
            )));
        }
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(sql_err)?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(sql_err)?;
        conn.pragma_update(None, "secure_delete", "ON")
            .map_err(sql_err)?;

        // Query actual `PRAGMA user_version` AFTER WAL replay. When a forward migration is about
        // to run, capture a WAL-consistent `VACUUM INTO` snapshot and abort on error (U9/U10).
        let on_disk_version: u32 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(sql_err)?;
        if on_disk_version > 0 && on_disk_version < SCHEMA_VERSION {
            Self::snapshot_before_migration(
                &conn,
                path,
                on_disk_version,
                SCHEMA_VERSION,
                release_version,
            )?;
        }

        schema::migrate(&mut conn, None, schema::PRE_KEY_VERSION)?;

        let inner = Arc::new(SqliteInner {
            conn: Mutex::new(conn),
            at_rest: AtRest {
                key: Zeroizing::new(store_key),
            },
            audit_key,
            audit_verified_data_version: Mutex::new(None),
        });
        inner.check_or_init_key()?;
        {
            let mut conn = inner.lock();
            schema::migrate(&mut conn, Some(&inner.at_rest), SCHEMA_VERSION)?;
        }
        inner.upgrade_legacy_audit_chain_if_needed()?;
        Ok(Self { inner })
    }

    async fn run_blocking<T, F>(&self, op: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&SqliteInner) -> Result<T, StoreError> + Send + 'static,
    {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || op(&inner))
            .await
            .map_err(|e| StoreError::Io(format!("sqlite blocking worker failed: {e}")))?
    }

    /// Current schema version recorded in `PRAGMA user_version`.
    pub fn schema_version(&self) -> Result<u32, StoreError> {
        self.inner
            .lock()
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(sql_err)
    }

    /// Returns the sealed envelope accepted into the inbox for `id`, if any.
    pub fn inbox_get(&self, id: &EnvelopeId) -> Result<Option<SealedEnvelope>, StoreError> {
        let raw: Option<String> = self
            .inner
            .lock()
            .query_row(
                "SELECT sealed_json FROM inbox WHERE envelope_id = ?1",
                params![id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        raw.map(|s| serde_json::from_str(&s).map_err(json_err))
            .transpose()
    }

    /// Marks an accepted inbox envelope as processed so the next housekeeping [`Self::prune`]
    /// pass can remove it while keeping its `seen_envelopes` replay marker intact.
    pub async fn inbox_mark_processed(
        &self,
        id: &EnvelopeId,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let id = id.clone();
        self.run_blocking(move |inner| inner.inbox_mark_processed(&id, now))
            .await
    }

    /// Decrypts the policy-cleared outbound message persisted by `outbox_reserve`.
    pub fn outbound_message(&self, id: &EnvelopeId) -> Result<Option<OutboundMessage>, StoreError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .inner
            .lock()
            .query_row(
                "SELECT body_ct, body_nonce FROM messages WHERE envelope_id = ?1 AND direction = 'out'",
                params![id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sql_err)?;
        row.map(|(ct, nonce)| {
            self.inner
                .at_rest
                .open_json(&aad("messages", "body", id.as_str()), &ct, &nonce)
        })
        .transpose()
    }

    /// Returns the current [`OutboxState`] of an outbox row, if present.
    pub fn outbox_state(&self, id: &EnvelopeId) -> Result<Option<OutboxState>, StoreError> {
        let raw: Option<String> = self
            .inner
            .lock()
            .query_row(
                "SELECT state FROM outbox WHERE envelope_id = ?1",
                params![id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        raw.as_deref().map(outbox_state_from_sql).transpose()
    }

    /// Forces a WAL checkpoint (used by `doctor` and by tests inspecting raw file bytes).
    pub fn checkpoint(&self) -> Result<(), StoreError> {
        self.inner
            .lock()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(sql_err)
    }

    /// Runs transactional housekeeping pruning off the Tokio runtime thread.
    pub async fn prune(
        &self,
        now: Timestamp,
        policy: &PrunePolicy,
    ) -> Result<PruneReport, StoreError> {
        let policy = *policy;
        self.run_blocking(move |inner| inner.prune(now, &policy))
            .await
    }

    /// Synchronous housekeeping pruning (for CLI/doctor tools or tests).
    pub fn prune_sync(
        &self,
        now: Timestamp,
        policy: &PrunePolicy,
    ) -> Result<PruneReport, StoreError> {
        self.inner.prune(now, policy)
    }

    /// Verifies a keyed audit chain and its keyed head MAC using an explicit `audit_key`
    /// derived from `DeviceSecret::derive_audit_key`.
    pub async fn verify_audit_chain_with_key(
        &self,
        audit_key: &[u8; 32],
    ) -> Result<u64, StoreError> {
        let key = Zeroizing::new(*audit_key);
        self.run_blocking(move |inner| inner.verify_audit_chain(Some(&key)))
            .await
    }

    /// Synchronous variant of [`SqliteStore::verify_audit_chain_with_key`].
    pub fn verify_audit_chain_with_key_sync(
        &self,
        audit_key: &[u8; 32],
    ) -> Result<u64, StoreError> {
        self.inner.verify_audit_chain(Some(audit_key))
    }

    fn random_id(prefix: &str) -> Result<String, StoreError> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)
            .map_err(|e| StoreError::Io(format!("OS RNG unavailable: {e}")))?;
        let mut out = String::with_capacity(prefix.len() + 33);
        out.push_str(prefix);
        out.push('_');
        for b in bytes {
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        Ok(out)
    }
}

impl SqliteInner {
    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn check_or_init_key(&self) -> Result<(), StoreError> {
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        let check_aad = aad("meta", "value", META_KEY_CHECK);
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![META_KEY_CHECK],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        match existing {
            Some(blob) => {
                let (nonce, ct) = split_nonce(&blob)?;
                let plaintext = self.at_rest.open(&check_aad, ct, nonce).map_err(|_| {
                    StoreError::Integrity("store key does not match this database".into())
                })?;
                if plaintext.as_slice() != KEY_CHECK_PLAINTEXT {
                    return Err(StoreError::Integrity("store key check mismatch".into()));
                }
                tx.commit().map_err(sql_err)
            }
            None => {
                let (ct, nonce) = self.at_rest.seal(&check_aad, KEY_CHECK_PLAINTEXT)?;
                tx.execute(
                    "INSERT INTO meta (key, value) VALUES (?1, ?2)",
                    params![META_KEY_CHECK, join_nonce(&nonce, &ct)],
                )
                .map_err(sql_err)?;
                tx.commit().map_err(sql_err)
            }
        }
    }

    fn read_audit_head(&self, conn: &Connection) -> Result<Option<(u64, [u8; 32])>, StoreError> {
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![META_AUDIT_HEAD],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        let Some(blob) = blob else {
            return Ok(None);
        };
        let (nonce, ct) = split_nonce(&blob)?;
        let plaintext = self
            .at_rest
            .open(&aad("meta", "value", META_AUDIT_HEAD), ct, nonce)?;
        let bytes: [u8; 40] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Integrity("audit head has wrong length".into()))?;
        let mut count = [0u8; 8];
        count.copy_from_slice(&bytes[..8]);
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[8..]);
        Ok(Some((u64::from_be_bytes(count), hash)))
    }

    fn write_audit_head(
        &self,
        conn: &Connection,
        count: u64,
        hash: &[u8; 32],
    ) -> Result<(), StoreError> {
        let mut plaintext = [0u8; 40];
        plaintext[..8].copy_from_slice(&count.to_be_bytes());
        plaintext[8..].copy_from_slice(hash);
        let (ct, nonce) = self
            .at_rest
            .seal(&aad("meta", "value", META_AUDIT_HEAD), &plaintext)?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![META_AUDIT_HEAD, join_nonce(&nonce, &ct)],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    fn read_audit_head_mac(&self, conn: &Connection) -> Result<Option<[u8; 32]>, StoreError> {
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![META_AUDIT_HEAD_MAC],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        let Some(blob) = blob else {
            return Ok(None);
        };
        let tag: [u8; 32] = blob
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Integrity("audit head MAC has wrong length".into()))?;
        Ok(Some(tag))
    }

    fn write_audit_head_mac(&self, conn: &Connection, tag: &[u8; 32]) -> Result<(), StoreError> {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![META_AUDIT_HEAD_MAC, tag.as_slice()],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    fn read_audit_keyed_from(&self, conn: &Connection) -> Result<Option<u64>, StoreError> {
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![META_AUDIT_KEYED_FROM],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        let Some(blob) = blob else {
            return Ok(None);
        };
        let (nonce, ct) = split_nonce(&blob)?;
        let plaintext =
            self.at_rest
                .open(&aad("meta", "value", META_AUDIT_KEYED_FROM), ct, nonce)?;
        let bytes: [u8; 8] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Integrity("audit keyed_from has wrong length".into()))?;
        Ok(Some(u64::from_be_bytes(bytes)))
    }

    fn write_audit_keyed_from(&self, conn: &Connection, seq: u64) -> Result<(), StoreError> {
        let (ct, nonce) = self.at_rest.seal(
            &aad("meta", "value", META_AUDIT_KEYED_FROM),
            &seq.to_be_bytes(),
        )?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![META_AUDIT_KEYED_FROM, join_nonce(&nonce, &ct)],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    /// Seamlessly upgrades an existing legacy unkeyed audit chain (`audit_head_mac` absent,
    /// `count > 0`) when the store is first opened with `audit_key`: verifies the existing unkeyed
    /// chain completely, records `audit_keyed_from = count + 1`, and seals `audit_head_mac` with
    /// `audit_key`. Already-tampered legacy chains fail closed.
    fn upgrade_legacy_audit_chain_if_needed(&self) -> Result<(), StoreError> {
        let Some(audit_key) = self.audit_key.as_deref() else {
            return Ok(());
        };
        let needs_upgrade = {
            let conn = self.lock();
            let has_mac = self.read_audit_head_mac(&conn)?.is_some();
            if has_mac {
                false
            } else {
                let count: i64 = conn
                    .query_row("SELECT COUNT(*) FROM audit", [], |row| row.get(0))
                    .map_err(sql_err)?;
                count > 0
            }
        };
        if !needs_upgrade {
            return Ok(());
        }
        // Fail closed if the pre-existing unkeyed chain was already tampered with.
        let count = self.verify_audit_chain(None)?;
        if count == 0 {
            return Ok(());
        }
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        if self.read_audit_head_mac(&tx)?.is_some() {
            return tx.commit().map_err(sql_err);
        }
        let Some((head_count, head_hash)) = self.read_audit_head(&tx)? else {
            return Err(StoreError::AuditTampered { seq: 1 });
        };
        if head_count != count {
            return Err(StoreError::AuditTampered {
                seq: count.min(head_count).saturating_add(1),
            });
        }
        self.write_audit_keyed_from(&tx, count.saturating_add(1))?;
        let tag = audit_head_mac(audit_key, count, &head_hash);
        self.write_audit_head_mac(&tx, &tag)?;
        tx.commit().map_err(sql_err)
    }

    fn load_session(
        &self,
        conn: &Connection,
        id: &SharedSessionId,
    ) -> Result<Option<SharedSessionRecord>, StoreError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT record_ct, record_nonce FROM shared_sessions WHERE id = ?1",
                params![id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sql_err)?;
        row.map(|(ct, nonce)| {
            self.at_rest
                .open_json(&aad("shared_sessions", "record", id.as_str()), &ct, &nonce)
        })
        .transpose()
    }

    fn save_session(
        &self,
        conn: &Connection,
        session: &SharedSessionRecord,
    ) -> Result<(), StoreError> {
        let (ct, nonce) = self.at_rest.seal_json(
            &aad("shared_sessions", "record", session.id.as_str()),
            session,
        )?;
        conn.execute(
            "INSERT INTO shared_sessions (id, record_ct, record_nonce, action_policy, role)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET record_ct = excluded.record_ct,
                                           record_nonce = excluded.record_nonce,
                                           action_policy = excluded.action_policy,
                                           role = excluded.role",
            params![
                session.id.as_str(),
                ct,
                nonce,
                action_policy_token(session.action_policy),
                if session.is_grantee {
                    "grantee"
                } else {
                    "owner"
                }
            ],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    fn save_grant(&self, conn: &Connection, grant: &GrantSnapshot) -> Result<(), StoreError> {
        let (ct, nonce) = self
            .at_rest
            .seal_json(&aad("grants", "record", grant.id.as_str()), grant)?;
        conn.execute(
            "INSERT INTO grants (id, session, record_ct, record_nonce) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET session = excluded.session,
                                           record_ct = excluded.record_ct,
                                           record_nonce = excluded.record_nonce",
            params![grant.id.as_str(), grant.session.as_str(), ct, nonce],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    fn load_grant(&self, conn: &Connection, id: &str) -> Result<Option<GrantSnapshot>, StoreError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT record_ct, record_nonce FROM grants WHERE id = ?1",
                params![id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sql_err)?;
        row.map(|(ct, nonce)| {
            self.at_rest
                .open_json(&aad("grants", "record", id), &ct, &nonce)
        })
        .transpose()
    }

    fn outbox_reserve(
        &self,
        message: &Cleared<OutboundMessage>,
        to: &DeviceAddr,
        sealed: &SealedEnvelope,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<(), StoreError> {
        let envelope_id = &message.receipt().envelope_id;
        let header = header_of(sealed)?;
        if &header.id != envelope_id {
            return Err(StoreError::Integrity(
                "sealed envelope id does not match the policy receipt".into(),
            ));
        }
        if &header.to != to {
            return Err(StoreError::Integrity(
                "sealed envelope recipient does not match the outbox destination".into(),
            ));
        }
        let (body_ct, body_nonce) = self.at_rest.seal_json(
            &aad("messages", "body", envelope_id.as_str()),
            message.get(),
        )?;
        let receipt_json = serde_json::to_string(message.receipt()).map_err(json_err)?;
        let sealed_json = serde_json::to_string(sealed).map_err(json_err)?;
        let now_sql = ts_to_sql(now)?;

        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        // Idempotent: re-reserving the identical EnvelopeId after a crash keeps the first row.
        tx.execute(
            "INSERT OR IGNORE INTO messages
                 (envelope_id, direction, created_at, body_ct, body_nonce, receipt_json)
             VALUES (?1, 'out', ?2, ?3, ?4, ?5)",
            params![
                envelope_id.as_str(),
                now_sql,
                body_ct,
                body_nonce,
                receipt_json
            ],
        )
        .map_err(sql_err)?;
        tx.execute(
            "INSERT OR IGNORE INTO outbox
                 (envelope_id, to_participant, to_device, sealed_json, state, attempts,
                  next_retry_at, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4, 'reserved', 0, ?5, ?6, ?5)",
            params![
                envelope_id.as_str(),
                to.participant.as_str(),
                to.device.as_str(),
                sealed_json,
                now_sql,
                ts_to_sql(expires_at)?,
            ],
        )
        .map_err(sql_err)?;
        tx.commit().map_err(sql_err)
    }

    fn outbox_set(
        &self,
        id: &EnvelopeId,
        state: OutboxState,
        attempts: u32,
        next_retry_at: Timestamp,
    ) -> Result<(), StoreError> {
        // `Acknowledged` is terminal; `Failed` may never regress back to `Reserved`/`Sent`
        // (an in-flight retry racing a permanent rejection or expiry must not revive a failed row).
        let changed = self
            .lock()
            .execute(
                "UPDATE outbox
                 SET state = CASE
                         WHEN state = 'acknowledged' THEN state
                         WHEN state = 'failed' AND ?2 IN ('reserved', 'sent') THEN state
                         ELSE ?2
                     END,
                     attempts = CASE
                         WHEN state = 'acknowledged' THEN attempts
                         WHEN state = 'failed' AND ?2 IN ('reserved', 'sent') THEN attempts
                         ELSE ?3
                     END,
                     next_retry_at = CASE
                         WHEN state = 'acknowledged' THEN next_retry_at
                         WHEN state = 'failed' AND ?2 IN ('reserved', 'sent') THEN next_retry_at
                         ELSE ?4
                     END
                 WHERE envelope_id = ?1",
                params![
                    id.as_str(),
                    outbox_state_to_sql(state),
                    i64::from(attempts),
                    ts_to_sql(next_retry_at)?
                ],
            )
            .map_err(sql_err)?;
        if changed == 0 {
            return Err(StoreError::NotFound(id.to_string()));
        }
        Ok(())
    }

    fn outbox_due(&self, now: Timestamp) -> Result<Vec<OutboxRecord>, StoreError> {
        let now_sql = ts_to_sql(now)?;
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        // Atomically transition expired `reserved`/`sent` rows to `failed` so they never
        // linger permanently filtered out by `expires_at > ?1`.
        tx.execute(
            "UPDATE outbox
             SET state = 'failed', next_retry_at = ?1
             WHERE state IN ('reserved', 'sent') AND expires_at <= ?1",
            params![now_sql],
        )
        .map_err(sql_err)?;
        type RawOutboxRow = (String, String, String, String, String, i64, i64, i64);
        let raw_rows: Vec<RawOutboxRow> = {
            let mut stmt = tx
                .prepare(
                    "SELECT envelope_id, to_participant, to_device, sealed_json, state, attempts,
                            next_retry_at, expires_at
                     FROM outbox
                     WHERE state IN ('reserved', 'sent') AND next_retry_at <= ?1 AND expires_at > ?1
                     ORDER BY next_retry_at, created_at, envelope_id",
                )
                .map_err(sql_err)?;
            let rows = stmt
                .query_map(params![now_sql], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                    ))
                })
                .map_err(sql_err)?;
            let mut collected = Vec::new();
            for row in rows {
                collected.push(row.map_err(sql_err)?);
            }
            collected
        };
        let mut out = Vec::with_capacity(raw_rows.len());
        let mut corrupt_ids = Vec::new();
        for (id, participant, device, sealed_json, state, attempts, next, expires) in raw_rows {
            let parsed: Result<OutboxRecord, StoreError> = (|| {
                let envelope_id = parse_id(&id, EnvelopeId::parse)?;
                let to = DeviceAddr {
                    participant: parse_id(&participant, ParticipantId::parse)?,
                    device: parse_id(&device, DeviceId::parse)?,
                };
                let sealed: SealedEnvelope =
                    serde_json::from_str(&sealed_json).map_err(json_err)?;
                let header = header_of(&sealed)?;
                if header.id != envelope_id || header.to != to {
                    return Err(StoreError::Integrity(
                        "outbox sealed header does not match stored columns".into(),
                    ));
                }
                Ok(OutboxRecord {
                    envelope_id,
                    to,
                    sealed,
                    state: outbox_state_from_sql(&state)?,
                    attempts: u32::try_from(attempts)
                        .map_err(|_| StoreError::Integrity("attempt counter overflow".into()))?,
                    next_retry_at: ts_from_sql(next)?,
                    expires_at: ts_from_sql(expires)?,
                })
            })();
            match parsed {
                Ok(rec) => out.push(rec),
                Err(_) => corrupt_ids.push(id),
            }
        }
        // Quarantine corrupt due rows as `failed` so one malformed row never stalls healthy
        // outbox retries or rolls back the expiry sweep.
        for bad_id in corrupt_ids {
            tx.execute(
                "UPDATE outbox SET state = 'failed', next_retry_at = ?1 WHERE envelope_id = ?2",
                params![now_sql, bad_id],
            )
            .map_err(sql_err)?;
        }
        tx.commit().map_err(sql_err)?;
        Ok(out)
    }

    fn inbox_accept(
        &self,
        sealed: &SealedEnvelope,
        envelope_id: &EnvelopeId,
        now: Timestamp,
    ) -> Result<Accepted, StoreError> {
        let header = header_of(sealed)?;
        if &header.id != envelope_id {
            return Err(StoreError::Integrity(
                "envelope id does not match the sealed header".into(),
            ));
        }
        let sealed_json = serde_json::to_string(sealed).map_err(json_err)?;
        let now_sql = ts_to_sql(now)?;
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO seen_envelopes (envelope_id, first_seen_at) VALUES (?1, ?2)",
                params![envelope_id.as_str(), now_sql],
            )
            .map_err(sql_err)?;
        if inserted == 0 {
            tx.commit().map_err(sql_err)?;
            return Ok(Accepted::Duplicate);
        }
        tx.execute(
            "INSERT INTO inbox (envelope_id, received_at, sealed_json) VALUES (?1, ?2, ?3)",
            params![envelope_id.as_str(), now_sql, sealed_json],
        )
        .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
        Ok(Accepted::New)
    }

    fn inbox_mark_processed(&self, id: &EnvelopeId, now: Timestamp) -> Result<bool, StoreError> {
        let changed = self
            .lock()
            .execute(
                "UPDATE inbox SET processed_at = ?2 WHERE envelope_id = ?1",
                params![id.as_str(), ts_to_sql(now)?],
            )
            .map_err(sql_err)?;
        Ok(changed > 0)
    }

    fn inbox_list_pending(
        &self,
    ) -> Result<Vec<(EnvelopeId, SealedEnvelope, Timestamp)>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT envelope_id, sealed_json, received_at
                 FROM inbox
                 WHERE processed_at IS NULL
                 ORDER BY received_at, envelope_id",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, sealed_json, received_at) = row.map_err(sql_err)?;
            let envelope_id = parse_id(&id, EnvelopeId::parse)?;
            let sealed: SealedEnvelope = serde_json::from_str(&sealed_json).map_err(json_err)?;
            let header = header_of(&sealed)?;
            if header.id != envelope_id {
                return Err(StoreError::Integrity(
                    "pending inbox envelope id does not match sealed header".into(),
                ));
            }
            out.push((envelope_id, sealed, ts_from_sql(received_at)?));
        }
        Ok(out)
    }

    fn inbox_is_processed(&self, id: &EnvelopeId) -> Result<Option<bool>, StoreError> {
        self.lock()
            .query_row(
                "SELECT processed_at IS NOT NULL FROM inbox WHERE envelope_id = ?1",
                params![id.as_str()],
                |row| row.get::<_, bool>(0),
            )
            .optional()
            .map_err(sql_err)
    }

    fn is_envelope_seen(&self, id: &EnvelopeId) -> Result<bool, StoreError> {
        let found: Option<i64> = self
            .lock()
            .query_row(
                "SELECT 1 FROM seen_envelopes WHERE envelope_id = ?1 LIMIT 1",
                params![id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        Ok(found.is_some())
    }

    fn prune(&self, now: Timestamp, policy: &PrunePolicy) -> Result<PruneReport, StoreError> {
        let now_sql = ts_to_sql(now)?;
        let processed_inbox_cutoff = cutoff_sql(now, policy.processed_inbox_retention_ms)?;
        let unprocessed_inbox_cutoff = cutoff_sql(now, policy.unprocessed_inbox_retention_ms)?;
        let seen_cutoff = cutoff_sql(now, policy.seen_envelopes_retention_ms)?;
        let outbox_cutoff = cutoff_sql(now, policy.terminal_outbox_retention_ms)?;
        let messages_cutoff = cutoff_sql(now, policy.messages_retention_ms)?;

        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;

        let outbox_expired = tx
            .execute(
                "UPDATE outbox
                 SET state = 'failed', next_retry_at = ?1
                 WHERE state IN ('reserved', 'sent') AND expires_at <= ?1",
                params![now_sql],
            )
            .map_err(sql_err)? as u64;

        let inbox_pruned = tx
            .execute(
                "DELETE FROM inbox
                 WHERE (processed_at IS NOT NULL AND processed_at <= ?1)
                    OR received_at <= ?2",
                params![processed_inbox_cutoff, unprocessed_inbox_cutoff],
            )
            .map_err(sql_err)? as u64;

        let seen_envelopes_pruned = tx
            .execute(
                "DELETE FROM seen_envelopes WHERE first_seen_at <= ?1",
                params![seen_cutoff],
            )
            .map_err(sql_err)? as u64;

        let outbox_pruned = tx
            .execute(
                "DELETE FROM outbox
                 WHERE state IN ('acknowledged', 'failed')
                   AND created_at <= ?1
                   AND next_retry_at <= ?1",
                params![outbox_cutoff],
            )
            .map_err(sql_err)? as u64;

        // Never delete a message that is still referenced by an active (`reserved`/`sent`) outbox row.
        let messages_pruned = tx
            .execute(
                "DELETE FROM messages
                 WHERE created_at <= ?1
                   AND NOT EXISTS (
                       SELECT 1 FROM outbox o
                       WHERE o.envelope_id = messages.envelope_id
                         AND o.state IN ('reserved', 'sent')
                   )",
                params![messages_cutoff],
            )
            .map_err(sql_err)? as u64;

        tx.commit().map_err(sql_err)?;
        Ok(PruneReport {
            outbox_expired,
            inbox_pruned,
            seen_envelopes_pruned,
            outbox_pruned,
            messages_pruned,
        })
    }

    fn begin_ring_attempt(
        &self,
        task: &TaskId,
        endpoint: &EndpointId,
        now: Timestamp,
    ) -> Result<RingAttemptId, StoreError> {
        let id = SqliteStore::random_id("ra")?;
        self.lock()
            .execute(
                "INSERT INTO ring_attempts (id, task, endpoint, status, started_at)
                 VALUES (?1, ?2, ?3, 'dispatching', ?4)",
                params![id, task.as_str(), endpoint.0, ts_to_sql(now)?],
            )
            .map_err(sql_err)?;
        Ok(RingAttemptId(id))
    }

    fn finish_ring_attempt(
        &self,
        attempt: &RingAttemptId,
        status: RingAttemptStatus,
    ) -> Result<(), StoreError> {
        let changed = self
            .lock()
            .execute(
                "UPDATE ring_attempts SET status = ?2 WHERE id = ?1",
                params![attempt.0, ring_status_to_sql(status)],
            )
            .map_err(sql_err)?;
        if changed == 0 {
            return Err(StoreError::NotFound(attempt.0.clone()));
        }
        Ok(())
    }

    fn incomplete_ring_attempts(&self) -> Result<Vec<RingAttemptRecord>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, task, endpoint, status, started_at FROM ring_attempts
                 WHERE status = 'dispatching' ORDER BY started_at, id",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, task, endpoint, status, started) = row.map_err(sql_err)?;
            out.push(RingAttemptRecord {
                id: RingAttemptId(id),
                task: parse_id(&task, TaskId::parse)?,
                endpoint: EndpointId(endpoint),
                status: ring_status_from_sql(&status)?,
                started_at: ts_from_sql(started)?,
            });
        }
        Ok(out)
    }

    fn put_pinned_device(&self, peer: &PinnedPeerDevice) -> Result<(), StoreError> {
        let row = format!("{}/{}", peer.addr.participant, peer.addr.device);
        let (ct, nonce) = self
            .at_rest
            .seal_json(&aad("pinned_devices", "record", &row), peer)?;
        self.lock()
            .execute(
                "INSERT INTO pinned_devices (participant, device, record_ct, record_nonce)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(participant, device) DO UPDATE SET record_ct = excluded.record_ct,
                                                                record_nonce = excluded.record_nonce",
                params![
                    peer.addr.participant.as_str(),
                    peer.addr.device.as_str(),
                    ct,
                    nonce
                ],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    fn get_pinned_device(&self, addr: &DeviceAddr) -> Result<Option<PinnedPeerDevice>, StoreError> {
        let row_id = format!("{}/{}", addr.participant, addr.device);
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .lock()
            .query_row(
                "SELECT record_ct, record_nonce FROM pinned_devices
                 WHERE participant = ?1 AND device = ?2",
                params![addr.participant.as_str(), addr.device.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sql_err)?;
        row.map(|(ct, nonce)| {
            self.at_rest
                .open_json(&aad("pinned_devices", "record", &row_id), &ct, &nonce)
        })
        .transpose()
    }

    fn put_shared_session(&self, session: &SharedSessionRecord) -> Result<(), StoreError> {
        let conn = self.lock();
        self.save_session(&conn, session)
    }

    fn get_shared_session(
        &self,
        id: &SharedSessionId,
    ) -> Result<Option<SharedSessionRecord>, StoreError> {
        let conn = self.lock();
        self.load_session(&conn, id)
    }

    fn list_shared_sessions(&self) -> Result<Vec<SharedSessionRecord>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT id, record_ct, record_nonce FROM shared_sessions ORDER BY id")
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ct, nonce) = row.map_err(sql_err)?;
            out.push(self.at_rest.open_json(
                &aad("shared_sessions", "record", &id),
                &ct,
                &nonce,
            )?);
        }
        Ok(out)
    }

    fn grant(&self, id: &GrantId) -> Result<Option<GrantSnapshot>, StoreError> {
        let conn = self.lock();
        self.load_grant(&conn, id.as_str())
    }

    fn list_grants(&self) -> Result<Vec<GrantSnapshot>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT id, session, record_ct, record_nonce FROM grants ORDER BY id")
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, session, ct, nonce) = row.map_err(sql_err)?;
            let grant: GrantSnapshot =
                self.at_rest
                    .open_json(&aad("grants", "record", &id), &ct, &nonce)?;
            if grant.id.as_str() != id || grant.session.as_str() != session {
                return Err(StoreError::Integrity(
                    "grant row columns do not match sealed record".into(),
                ));
            }
            out.push(grant);
        }
        Ok(out)
    }

    fn set_session_action_policy(
        &self,
        session: &SharedSessionId,
        policy: Option<ActionPolicy>,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        let mut record = self
            .load_session(&tx, session)?
            .ok_or_else(|| StoreError::NotFound(session.to_string()))?;
        if record.stopped {
            return Err(StoreError::Integrity(format!(
                "cannot update action policy for stopped session {session}"
            )));
        }
        record.action_policy = policy;
        self.save_session(&tx, &record)?;
        tx.commit().map_err(sql_err)
    }

    fn put_grant(&self, grant: &GrantSnapshot) -> Result<(), StoreError> {
        let conn = self.lock();
        self.save_grant(&conn, grant)
    }

    fn revoke_grant(&self, id: &GrantId) -> Result<(), StoreError> {
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        if let Some(mut grant) = self.load_grant(&tx, id.as_str())? {
            grant.revoked = true;
            self.save_grant(&tx, &grant)?;
        }
        tx.commit().map_err(sql_err)
    }

    fn set_mode(&self, session: &SharedSessionId, mode: AnsweringMode) -> Result<u32, StoreError> {
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        let mut record = self
            .load_session(&tx, session)?
            .ok_or_else(|| StoreError::NotFound(session.to_string()))?;
        record.mode = mode;
        record.binding_generation = record.binding_generation.saturating_add(1);
        let generation = record.binding_generation;
        self.save_session(&tx, &record)?;

        for gid in grant_ids_for(&tx, session)? {
            if let Some(mut grant) = self.load_grant(&tx, &gid)? {
                grant.mode = mode;
                self.save_grant(&tx, &grant)?;
            }
        }
        tx.commit().map_err(sql_err)?;
        Ok(generation)
    }

    fn put_received_share(&self, share: &ReceivedShareRecord) -> Result<(), StoreError> {
        let (ct, nonce) = self
            .at_rest
            .seal_json(&received_share_aad(share.grant.as_str()), share)?;
        self.lock()
            .execute(
                "INSERT INTO received_shares
                     (grant, share, created_at, peer_device_name, record_ct, record_nonce)
                 VALUES (?1, ?2, ?3, '', ?4, ?5)
                 ON CONFLICT(grant) DO UPDATE SET share = excluded.share,
                                                  created_at = excluded.created_at,
                                                  record_ct = excluded.record_ct,
                                                  record_nonce = excluded.record_nonce",
                params![
                    share.grant.as_str(),
                    share.share.as_str(),
                    ts_to_sql(share.created_at)?,
                    ct,
                    nonce
                ],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    fn delete_received_share_by_grant(&self, grant: &GrantId) -> Result<(), StoreError> {
        self.lock()
            .execute(
                "DELETE FROM received_shares WHERE grant = ?1",
                params![grant.as_str()],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    fn read_local_settings_manifest(
        &self,
        conn: &Connection,
    ) -> Result<BTreeMap<String, String>, StoreError> {
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![META_LOCAL_SETTINGS_AUTH],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        let blob = blob.ok_or_else(|| {
            StoreError::Integrity("authenticated local_settings manifest missing".into())
        })?;
        let (nonce, ct) = split_nonce(&blob)?;
        self.at_rest
            .open_json(&aad("meta", "value", META_LOCAL_SETTINGS_AUTH), ct, nonce)
    }

    fn write_local_settings_manifest(
        &self,
        conn: &Connection,
        manifest: &BTreeMap<String, String>,
    ) -> Result<(), StoreError> {
        let (ct, nonce) = self
            .at_rest
            .seal_json(&aad("meta", "value", META_LOCAL_SETTINGS_AUTH), manifest)?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![META_LOCAL_SETTINGS_AUTH, join_nonce(&nonce, &ct)],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    fn get_local_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let conn = self.lock();
        let manifest = self.read_local_settings_manifest(&conn)?;
        let stored: Option<String> = conn
            .query_row(
                "SELECT value FROM local_settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        match (manifest.get(key), stored) {
            (Some(expected), Some(raw)) => {
                let opened = open_local_setting_value(&self.at_rest, key, &raw)?;
                if opened != *expected {
                    return Err(StoreError::Integrity(format!(
                        "local setting `{key}` disagrees with authenticated manifest"
                    )));
                }
                Ok(Some(opened))
            }
            (None, None) => Ok(None),
            (Some(_), None) => Err(StoreError::Integrity(format!(
                "local setting `{key}` was deleted without updating manifest"
            ))),
            (None, Some(_)) => Err(StoreError::Integrity(format!(
                "unexpected unauthenticated local setting `{key}`"
            ))),
        }
    }

    fn put_local_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        let mut manifest = self.read_local_settings_manifest(&tx)?;
        let sealed = seal_local_setting_value(&self.at_rest, key, value)?;
        tx.execute(
            "INSERT INTO local_settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, sealed],
        )
        .map_err(sql_err)?;
        manifest.insert(key.to_owned(), value.to_owned());
        self.write_local_settings_manifest(&tx, &manifest)?;
        tx.commit().map_err(sql_err)
    }

    fn list_received_shares(&self) -> Result<Vec<ReceivedShareRecord>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT grant, record_ct, record_nonce FROM received_shares ORDER BY created_at, grant",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (grant, ct, nonce) = row.map_err(sql_err)?;
            let record: ReceivedShareRecord =
                self.at_rest
                    .open_json(&received_share_aad(&grant), &ct, &nonce)?;
            if record.grant.as_str() != grant {
                return Err(StoreError::Integrity(
                    "received share row does not match its sealed grant".to_string(),
                ));
            }
            out.push(record);
        }
        Ok(out)
    }

    fn hold_put(&self, id: &HoldId, record: &HeldRecord) -> Result<(), StoreError> {
        let (ct, nonce) = self
            .at_rest
            .seal_json(&aad("holds", "record", id.as_str()), record)?;
        self.lock()
            .execute(
                "INSERT INTO holds (id, record_ct, record_nonce) VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET record_ct = excluded.record_ct,
                                               record_nonce = excluded.record_nonce",
                params![id.as_str(), ct, nonce],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    fn hold_take(&self, id: &HoldId) -> Result<Option<HeldRecord>, StoreError> {
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        let row: Option<(Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT record_ct, record_nonce FROM holds WHERE id = ?1",
                params![id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sql_err)?;
        let Some((ct, nonce)) = row else {
            return Ok(None);
        };
        // Authenticate BEFORE deleting so a tampered row is never silently consumed.
        let record: HeldRecord =
            self.at_rest
                .open_json(&aad("holds", "record", id.as_str()), &ct, &nonce)?;
        tx.execute("DELETE FROM holds WHERE id = ?1", params![id.as_str()])
            .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
        Ok(Some(record))
    }

    fn hold_list_checked(&self) -> Result<(Vec<(HoldId, HeldRecord)>, u32), StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT id, record_ct, record_nonce FROM holds ORDER BY rowid")
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        let mut tampered: u32 = 0;
        for row in rows {
            let (id, ct, nonce) = row.map_err(sql_err)?;
            match (
                parse_id(&id, HoldId::parse),
                self.at_rest
                    .open_json::<HeldRecord>(&aad("holds", "record", &id), &ct, &nonce),
            ) {
                (Ok(hold_id), Ok(record)) => out.push((hold_id, record)),
                _ => tampered = tampered.saturating_add(1),
            }
        }
        Ok((out, tampered))
    }

    fn hold_list(&self) -> Result<Vec<(HoldId, HeldRecord)>, StoreError> {
        self.hold_list_checked().map(|(valid, _)| valid)
    }

    fn task_set(
        &self,
        task: &TaskId,
        state: TaskState,
        reason: Option<ReasonCode>,
        reply_text: Option<&str>,
    ) -> Result<(), StoreError> {
        let state_sql = enum_to_sql(&state)?;
        let reason_sql = reason.map(|r| enum_to_sql(&r)).transpose()?;
        let (reply_ct, reply_nonce) = match reply_text {
            Some(text) => {
                let (ct, nonce) = self
                    .at_rest
                    .seal(&aad("tasks", "reply", task.as_str()), text.as_bytes())?;
                (Some(ct), Some(nonce))
            }
            None => (None, None),
        };
        self.lock()
            .execute(
                "INSERT INTO tasks (id, state, reason, reply_ct, reply_nonce) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET state = excluded.state, reason = excluded.reason,
                                               reply_ct = COALESCE(excluded.reply_ct, tasks.reply_ct),
                                               reply_nonce = COALESCE(excluded.reply_nonce, tasks.reply_nonce)",
                params![task.as_str(), state_sql, reason_sql, reply_ct, reply_nonce],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    fn task_get(&self, task: &TaskId) -> Result<Option<TaskStateRecord>, StoreError> {
        type TaskRow = (String, Option<String>, Option<Vec<u8>>, Option<Vec<u8>>);
        let row: Option<TaskRow> = self
            .lock()
            .query_row(
                "SELECT state, reason, reply_ct, reply_nonce FROM tasks WHERE id = ?1",
                params![task.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(sql_err)?;
        let Some((state, reason, reply_ct, reply_nonce)) = row else {
            return Ok(None);
        };
        let reply = match (reply_ct, reply_nonce) {
            (Some(ct), Some(nonce)) => Some(self.at_rest.open_string(
                &aad("tasks", "reply", task.as_str()),
                &ct,
                &nonce,
            )?),
            (None, None) => None,
            _ => {
                return Err(StoreError::Integrity(
                    "task reply row is half-written".into(),
                ));
            }
        };
        Ok(Some((
            enum_from_sql(&state)?,
            reason.map(|r| enum_from_sql(&r)).transpose()?,
            reply,
        )))
    }

    fn publish_note(&self, note: &SharedNote) -> Result<(), StoreError> {
        let (title_ct, title_nonce) = self.at_rest.seal(
            &note_aad("title", note.session.as_str(), note.id.as_str()),
            note.title.as_bytes(),
        )?;
        let (body_ct, body_nonce) = self.at_rest.seal(
            &note_aad("body", note.session.as_str(), note.id.as_str()),
            note.body.as_bytes(),
        )?;
        self.lock()
            .execute(
                "INSERT INTO notes (id, session, created_at, title_ct, title_nonce, body_ct, body_nonce)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET session = excluded.session,
                     created_at = excluded.created_at, title_ct = excluded.title_ct,
                     title_nonce = excluded.title_nonce, body_ct = excluded.body_ct,
                     body_nonce = excluded.body_nonce",
                params![
                    note.id.as_str(),
                    note.session.as_str(),
                    ts_to_sql(note.created_at)?,
                    title_ct,
                    title_nonce,
                    body_ct,
                    body_nonce
                ],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    fn notes_for_share(&self, session: &SharedSessionId) -> Result<Vec<SharedNote>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, created_at, title_ct, title_nonce, body_ct, body_nonce FROM notes
                 WHERE session = ?1 ORDER BY created_at, id",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map(params![session.as_str()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, created, title_ct, title_nonce, body_ct, body_nonce) = row.map_err(sql_err)?;
            out.push(SharedNote {
                title: self.at_rest.open_string(
                    &note_aad("title", session.as_str(), &id),
                    &title_ct,
                    &title_nonce,
                )?,
                body: self.at_rest.open_string(
                    &note_aad("body", session.as_str(), &id),
                    &body_ct,
                    &body_nonce,
                )?,
                id: parse_id(&id, NoteId::parse)?,
                session: session.clone(),
                created_at: ts_from_sql(created)?,
            });
        }
        Ok(out)
    }

    fn audit_append(&self, receipt: &Receipt) -> Result<[u8; 32], StoreError> {
        let record = serde_json::to_vec(receipt).map_err(json_err)?;
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        // Verify full audit chain on first append after open and whenever any external connection
        // modified the database (`PRAGMA data_version` changed), so altered interior records or
        // missing interior rows fail closed immediately before new traffic is dispatched.
        let data_version: i64 = tx
            .pragma_query_value(None, "data_version", |row| row.get(0))
            .map_err(sql_err)?;
        let needs_full_verify = *self
            .audit_verified_data_version
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            != Some(data_version);
        if needs_full_verify {
            self.verify_audit_chain_on(&tx, self.audit_key.as_deref())?;
        }
        let last: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sql_err)?;
        let (prev_seq, prev_hash) = match last {
            Some((seq, hash)) => {
                let seq_u64 = u64::try_from(seq)
                    .ok()
                    .filter(|&s| s > 0)
                    .ok_or(StoreError::AuditTampered { seq: 1 })?;
                let hash_arr = <[u8; 32]>::try_from(hash.as_slice())
                    .map_err(|_| StoreError::AuditTampered { seq: seq_u64 })?;
                (seq_u64, hash_arr)
            }
            None => (0, [0u8; 32]),
        };
        // Refuse to append if the existing tip disagrees with the sealed head, so tampering
        // (truncation, table wipe, or unkeyed re-chaining) can never be laundered by an append.
        let sealed_head = self
            .read_audit_head(&tx)
            .map_err(|_| StoreError::AuditTampered {
                seq: prev_seq.saturating_add(1),
            })?;
        match sealed_head {
            None if prev_seq == 0 => {}
            None => return Err(StoreError::AuditTampered { seq: 1 }),
            Some((head_count, head_hash)) => {
                if head_count != prev_seq || head_hash != prev_hash {
                    return Err(StoreError::AuditTampered {
                        seq: prev_seq.min(head_count).saturating_add(1),
                    });
                }
            }
        }
        let head_mac = self
            .read_audit_head_mac(&tx)
            .map_err(|_| StoreError::AuditTampered {
                seq: prev_seq.max(1),
            })?;
        let next = match self.audit_key.as_deref() {
            Some(audit_key) => {
                match head_mac {
                    None if prev_seq == 0 => {}
                    Some(tag)
                        if prev_seq > 0
                            && verify_audit_head_mac(audit_key, prev_seq, &prev_hash, &tag) => {}
                    _ => {
                        return Err(StoreError::AuditTampered {
                            seq: prev_seq.max(1),
                        });
                    }
                }
                audit_chain_next_keyed(audit_key, &prev_hash, &record)
            }
            None => {
                // Fail closed if this database uses a keyed audit chain.
                if head_mac.is_some() {
                    return Err(StoreError::AuditTampered { seq: 1 });
                }
                audit_chain_next(&prev_hash, &record)
            }
        };
        let seq = prev_seq.saturating_add(1);
        let seq_sql =
            i64::try_from(seq).map_err(|_| StoreError::Integrity("audit seq overflow".into()))?;
        tx.execute(
            "INSERT INTO audit (seq, record, hash) VALUES (?1, ?2, ?3)",
            params![seq_sql, record, next.to_vec()],
        )
        .map_err(sql_err)?;
        self.write_audit_head(&tx, seq, &next)?;
        if let Some(audit_key) = self.audit_key.as_deref() {
            let tag = audit_head_mac(audit_key, seq, &next);
            self.write_audit_head_mac(&tx, &tag)?;
        }
        tx.commit().map_err(sql_err)?;
        *self
            .audit_verified_data_version
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(data_version);
        Ok(next)
    }

    fn verify_audit_chain(&self, audit_key: Option<&[u8; 32]>) -> Result<u64, StoreError> {
        let conn = self.lock();
        self.verify_audit_chain_on(&conn, audit_key)
    }

    fn verify_audit_chain_on(
        &self,
        conn: &Connection,
        audit_key: Option<&[u8; 32]>,
    ) -> Result<u64, StoreError> {
        let keyed_from = match audit_key {
            Some(_) => match self.read_audit_keyed_from(conn) {
                Ok(Some(0)) => return Err(StoreError::AuditTampered { seq: 1 }),
                Ok(Some(k)) => k,
                Ok(None) => 1,
                Err(_) => return Err(StoreError::AuditTampered { seq: 1 }),
            },
            None => u64::MAX,
        };
        let mut stmt = conn
            .prepare("SELECT seq, record, hash FROM audit ORDER BY seq")
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(sql_err)?;
        let mut prev = [0u8; 32];
        let mut count: u64 = 0;
        for row in rows {
            let (seq, record, hash) = row.map_err(sql_err)?;
            let expected_seq = count.saturating_add(1);
            if seq.unsigned_abs() != expected_seq || seq <= 0 {
                return Err(StoreError::AuditTampered { seq: expected_seq });
            }
            let expected = match audit_key {
                Some(key) if expected_seq >= keyed_from => {
                    audit_chain_next_keyed(key, &prev, &record)
                }
                _ => audit_chain_next(&prev, &record),
            };
            if hash.as_slice() != expected.as_slice() {
                return Err(StoreError::AuditTampered { seq: expected_seq });
            }
            prev = expected;
            count = expected_seq;
        }
        drop(stmt);
        if audit_key.is_some() && keyed_from > count.saturating_add(1) {
            return Err(StoreError::AuditTampered {
                seq: count.saturating_add(1),
            });
        }
        let head = self
            .read_audit_head(conn)
            .map_err(|_| StoreError::AuditTampered {
                seq: count.saturating_add(1),
            })?;
        match head {
            None if count == 0 => {}
            None => return Err(StoreError::AuditTampered { seq: 1 }),
            Some((head_count, head_hash)) => {
                if head_count != count || head_hash != prev {
                    // Truncated (rows missing) or re-chained (rows appended without the key).
                    return Err(StoreError::AuditTampered {
                        seq: count.min(head_count).saturating_add(1),
                    });
                }
            }
        }
        let head_mac = self
            .read_audit_head_mac(conn)
            .map_err(|_| StoreError::AuditTampered { seq: count.max(1) })?;
        match audit_key {
            Some(key) => match head_mac {
                None if count == 0 => Ok(0),
                Some(tag) if count > 0 && verify_audit_head_mac(key, count, &prev, &tag) => {
                    Ok(count)
                }
                _ => Err(StoreError::AuditTampered { seq: count.max(1) }),
            },
            None => {
                if head_mac.is_some() {
                    Err(StoreError::AuditTampered { seq: 1 })
                } else {
                    Ok(count)
                }
            }
        }
    }
}

fn grant_ids_for(conn: &Connection, session: &SharedSessionId) -> Result<Vec<String>, StoreError> {
    let mut stmt = conn
        .prepare("SELECT id FROM grants WHERE session = ?1 ORDER BY id")
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(params![session.as_str()], |row| row.get::<_, String>(0))
        .map_err(sql_err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
}

const HEX: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn join_nonce(nonce: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nonce.len() + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(ct);
    out
}

fn split_nonce(blob: &[u8]) -> Result<(&[u8], &[u8]), StoreError> {
    if blob.len() < 24 {
        return Err(StoreError::Integrity(
            "sealed meta value is truncated".into(),
        ));
    }
    Ok(blob.split_at(24))
}

#[async_trait]
impl Store for SqliteStore {
    async fn outbox_reserve(
        &self,
        message: Cleared<OutboundMessage>,
        to: &DeviceAddr,
        sealed: &SealedEnvelope,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> Result<(), StoreError> {
        let to = to.clone();
        let sealed = sealed.clone();
        self.run_blocking(move |inner| {
            inner.outbox_reserve(&message, &to, &sealed, now, expires_at)
        })
        .await
    }

    async fn outbox_set(
        &self,
        id: &EnvelopeId,
        state: OutboxState,
        attempts: u32,
        next_retry_at: Timestamp,
    ) -> Result<(), StoreError> {
        let id = id.clone();
        self.run_blocking(move |inner| inner.outbox_set(&id, state, attempts, next_retry_at))
            .await
    }

    async fn outbox_due(&self, now: Timestamp) -> Result<Vec<OutboxRecord>, StoreError> {
        self.run_blocking(move |inner| inner.outbox_due(now)).await
    }

    async fn inbox_accept(
        &self,
        sealed: &SealedEnvelope,
        envelope_id: &EnvelopeId,
        now: Timestamp,
    ) -> Result<Accepted, StoreError> {
        let sealed = sealed.clone();
        let envelope_id = envelope_id.clone();
        self.run_blocking(move |inner| inner.inbox_accept(&sealed, &envelope_id, now))
            .await
    }

    async fn inbox_mark_processed(
        &self,
        id: &EnvelopeId,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        Self::inbox_mark_processed(self, id, now).await
    }

    async fn inbox_list_pending(
        &self,
    ) -> Result<Vec<(EnvelopeId, SealedEnvelope, Timestamp)>, StoreError> {
        self.run_blocking(SqliteInner::inbox_list_pending).await
    }

    async fn inbox_is_processed(&self, id: &EnvelopeId) -> Result<Option<bool>, StoreError> {
        let id = id.clone();
        self.run_blocking(move |inner| inner.inbox_is_processed(&id))
            .await
    }

    async fn is_envelope_seen(&self, id: &EnvelopeId) -> Result<bool, StoreError> {
        let id = id.clone();
        self.run_blocking(move |inner| inner.is_envelope_seen(&id))
            .await
    }

    async fn prune(&self, now: Timestamp) -> Result<(), StoreError> {
        Self::prune(self, now, &PrunePolicy::default())
            .await
            .map(|_| ())
    }

    async fn begin_ring_attempt(
        &self,
        task: &TaskId,
        endpoint: &EndpointId,
        now: Timestamp,
    ) -> Result<RingAttemptId, StoreError> {
        let task = task.clone();
        let endpoint = endpoint.clone();
        self.run_blocking(move |inner| inner.begin_ring_attempt(&task, &endpoint, now))
            .await
    }

    async fn finish_ring_attempt(
        &self,
        attempt: &RingAttemptId,
        status: RingAttemptStatus,
    ) -> Result<(), StoreError> {
        let attempt = attempt.clone();
        self.run_blocking(move |inner| inner.finish_ring_attempt(&attempt, status))
            .await
    }

    async fn incomplete_ring_attempts(&self) -> Result<Vec<RingAttemptRecord>, StoreError> {
        self.run_blocking(SqliteInner::incomplete_ring_attempts)
            .await
    }

    async fn put_pinned_device(&self, peer: &PinnedPeerDevice) -> Result<(), StoreError> {
        let peer = peer.clone();
        self.run_blocking(move |inner| inner.put_pinned_device(&peer))
            .await
    }

    async fn get_pinned_device(
        &self,
        addr: &DeviceAddr,
    ) -> Result<Option<PinnedPeerDevice>, StoreError> {
        let addr = addr.clone();
        self.run_blocking(move |inner| inner.get_pinned_device(&addr))
            .await
    }

    async fn put_shared_session(&self, session: &SharedSessionRecord) -> Result<(), StoreError> {
        let session = session.clone();
        self.run_blocking(move |inner| inner.put_shared_session(&session))
            .await
    }

    async fn get_shared_session(
        &self,
        id: &SharedSessionId,
    ) -> Result<Option<SharedSessionRecord>, StoreError> {
        let id = id.clone();
        self.run_blocking(move |inner| inner.get_shared_session(&id))
            .await
    }

    async fn list_shared_sessions(&self) -> Result<Vec<SharedSessionRecord>, StoreError> {
        self.run_blocking(SqliteInner::list_shared_sessions).await
    }

    async fn grant(&self, id: &GrantId) -> Result<Option<GrantSnapshot>, StoreError> {
        let id = id.clone();
        self.run_blocking(move |inner| inner.grant(&id)).await
    }

    async fn list_grants(&self) -> Result<Vec<GrantSnapshot>, StoreError> {
        self.run_blocking(SqliteInner::list_grants).await
    }

    async fn put_grant(&self, grant: &GrantSnapshot) -> Result<(), StoreError> {
        let grant = grant.clone();
        self.run_blocking(move |inner| inner.put_grant(&grant))
            .await
    }

    async fn revoke_grant(&self, id: &GrantId) -> Result<(), StoreError> {
        let id = id.clone();
        self.run_blocking(move |inner| inner.revoke_grant(&id))
            .await
    }

    async fn set_mode(
        &self,
        session: &SharedSessionId,
        mode: AnsweringMode,
    ) -> Result<u32, StoreError> {
        let session = session.clone();
        self.run_blocking(move |inner| inner.set_mode(&session, mode))
            .await
    }

    async fn set_session_action_policy(
        &self,
        session: &SharedSessionId,
        policy: Option<ActionPolicy>,
    ) -> Result<(), StoreError> {
        let session = session.clone();
        self.run_blocking(move |inner| inner.set_session_action_policy(&session, policy))
            .await
    }

    async fn put_received_share(&self, share: &ReceivedShareRecord) -> Result<(), StoreError> {
        let share = share.clone();
        self.run_blocking(move |inner| inner.put_received_share(&share))
            .await
    }

    async fn list_received_shares(&self) -> Result<Vec<ReceivedShareRecord>, StoreError> {
        self.run_blocking(SqliteInner::list_received_shares).await
    }

    async fn delete_received_share_by_grant(&self, grant: &GrantId) -> Result<(), StoreError> {
        let grant = grant.clone();
        self.run_blocking(move |inner| inner.delete_received_share_by_grant(&grant))
            .await
    }

    async fn get_local_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let key = key.to_string();
        self.run_blocking(move |inner| inner.get_local_setting(&key))
            .await
    }

    async fn put_local_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let key = key.to_string();
        let value = value.to_string();
        self.run_blocking(move |inner| inner.put_local_setting(&key, &value))
            .await
    }

    async fn hold_put(&self, id: &HoldId, record: &HeldRecord) -> Result<(), StoreError> {
        let id = id.clone();
        let record = record.clone();
        self.run_blocking(move |inner| inner.hold_put(&id, &record))
            .await
    }

    async fn hold_take(&self, id: &HoldId) -> Result<Option<HeldRecord>, StoreError> {
        let id = id.clone();
        self.run_blocking(move |inner| inner.hold_take(&id)).await
    }

    async fn hold_list(&self) -> Result<Vec<(HoldId, HeldRecord)>, StoreError> {
        self.run_blocking(SqliteInner::hold_list).await
    }

    async fn hold_list_checked(&self) -> Result<(Vec<(HoldId, HeldRecord)>, u32), StoreError> {
        self.run_blocking(SqliteInner::hold_list_checked).await
    }

    async fn task_set(
        &self,
        task: &TaskId,
        state: TaskState,
        reason: Option<ReasonCode>,
        reply_text: Option<&str>,
    ) -> Result<(), StoreError> {
        let task = task.clone();
        let reply_text = reply_text.map(str::to_owned);
        self.run_blocking(move |inner| inner.task_set(&task, state, reason, reply_text.as_deref()))
            .await
    }

    async fn task_get(
        &self,
        task: &TaskId,
    ) -> Result<Option<(TaskState, Option<ReasonCode>, Option<String>)>, StoreError> {
        let task = task.clone();
        self.run_blocking(move |inner| inner.task_get(&task)).await
    }

    async fn publish_note(&self, note: &SharedNote) -> Result<(), StoreError> {
        let note = note.clone();
        self.run_blocking(move |inner| inner.publish_note(&note))
            .await
    }

    async fn notes_for_share(
        &self,
        session: &SharedSessionId,
    ) -> Result<Vec<SharedNote>, StoreError> {
        let session = session.clone();
        self.run_blocking(move |inner| inner.notes_for_share(&session))
            .await
    }

    async fn audit_append(&self, receipt: &Receipt) -> Result<[u8; 32], StoreError> {
        let receipt = receipt.clone();
        self.run_blocking(move |inner| inner.audit_append(&receipt))
            .await
    }

    async fn verify_audit_chain(&self) -> Result<u64, StoreError> {
        self.run_blocking(|inner| inner.verify_audit_chain(inner.audit_key.as_deref()))
            .await
    }
}

#[cfg(test)]
mod tests {
    use agentchat_protocol::ShareId;

    use super::*;

    fn addr(seed: u8) -> DeviceAddr {
        DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(1, [seed; 10]),
            device: DeviceId::from_timestamp_and_random(1, [seed.wrapping_add(1); 10]),
        }
    }

    fn received(
        share: &ShareId,
        grant_seed: u8,
        created: u64,
        device: &str,
    ) -> ReceivedShareRecord {
        ReceivedShareRecord {
            share: share.clone(),
            grant: GrantId::from_timestamp_and_random(1, [grant_seed; 10]),
            session: SharedSessionId::from_timestamp_and_random(1, [grant_seed; 10]),
            owner: addr(grant_seed),
            owner_display: format!("Peer {grant_seed}"),
            title: format!("CANARY-TITLE-{grant_seed}"),
            created_at: Timestamp(created),
            peer_device_name: device.to_string(),
            local_endpoint: None,
        }
    }

    /// Builds a schema-v2 database with v2-shaped (share-keyed, share-bound AAD) rows.
    fn build_v2(path: &Path, key: [u8; 32], rows: &[ReceivedShareRecord]) {
        let mut conn = Connection::open(path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        assert_eq!(schema::migrate(&mut conn, None, 2).unwrap(), 2);
        let inner = SqliteInner {
            conn: Mutex::new(conn),
            at_rest: AtRest {
                key: Zeroizing::new(key),
            },
            audit_key: None,
            audit_verified_data_version: Mutex::new(None),
        };
        inner.check_or_init_key().unwrap();
        for r in rows {
            let (ct, nonce) = inner
                .at_rest
                .seal_json(&aad("received_shares", "record", r.share.as_str()), r)
                .unwrap();
            inner
                .lock()
                .execute(
                    "INSERT INTO received_shares (share, created_at, record_ct, record_nonce)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        r.share.as_str(),
                        ts_to_sql(r.created_at).unwrap(),
                        ct,
                        nonce
                    ],
                )
                .unwrap();
        }
    }

    #[tokio::test]
    async fn v2_to_v3_rekeys_received_shares_by_grant_and_keeps_every_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v2.db");
        let key = [0x42; 32];
        let share_a = ShareId::from_timestamp_and_random(1, [0xA; 10]);
        let share_b = ShareId::from_timestamp_and_random(1, [0xB; 10]);
        let legacy = vec![received(&share_a, 1, 10, ""), received(&share_b, 2, 20, "")];
        build_v2(&path, key, &legacy);

        let store = SqliteStore::open(&path, key).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(SCHEMA_VERSION, 4);
        let migrated = store.list_received_shares().await.unwrap();
        assert_eq!(migrated, legacy, "every v2 row survives the table swap");

        // An untargeted link redeemed by a second peer under a NEW grant no longer collides.
        let second = received(&share_a, 3, 30, "office-pc");
        store.put_received_share(&second).await.unwrap();
        let all = store.list_received_shares().await.unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all.iter().filter(|r| r.share == share_a).count(), 2);
        assert_eq!(all[2].peer_device_name, "office-pc");

        // Upsert by grant (e.g. in-place SessionConnect upgrade) replaces, never duplicates.
        let mut upgraded = second.clone();
        upgraded.title = "billing-api".into();
        store.put_received_share(&upgraded).await.unwrap();
        let all = store.list_received_shares().await.unwrap();
        assert_eq!(all.len(), 3);
        assert!(all.iter().any(|r| r.title == "billing-api"));

        store
            .delete_received_share_by_grant(&second.grant)
            .await
            .unwrap();
        assert_eq!(store.list_received_shares().await.unwrap(), legacy);

        // Device labels stay sealed: the plaintext column is always empty.
        store.put_received_share(&second).await.unwrap();
        let plain: Vec<String> = {
            let conn = store.inner.lock();
            let mut stmt = conn
                .prepare("SELECT peer_device_name FROM received_shares")
                .unwrap();
            stmt.query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert!(plain.iter().all(String::is_empty));

        // Reopening is idempotent and preserves everything.
        drop(store);
        let reopened = SqliteStore::open(&path, key).unwrap();
        assert_eq!(reopened.list_received_shares().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn v3_migration_with_wrong_key_fails_closed_and_keeps_v2() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v2-wrong.db");
        let share = ShareId::from_timestamp_and_random(1, [0xC; 10]);
        build_v2(&path, [0x11; 32], &[received(&share, 4, 10, "")]);
        assert!(matches!(
            SqliteStore::open(&path, [0x22; 32]),
            Err(StoreError::Integrity(_))
        ));
        let store = SqliteStore::open(&path, [0x11; 32]).unwrap();
        assert_eq!(store.list_received_shares().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn local_settings_and_session_action_policy_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("v3.db"), [0x33; 32]).unwrap();
        assert_eq!(
            store
                .get_local_setting("account_allow_own_computer_actions")
                .await
                .unwrap(),
            None
        );
        store
            .put_local_setting("account_allow_own_computer_actions", "false")
            .await
            .unwrap();
        store
            .put_local_setting("account_allow_own_computer_actions", "true")
            .await
            .unwrap();
        assert_eq!(
            store
                .get_local_setting("account_allow_own_computer_actions")
                .await
                .unwrap()
                .as_deref(),
            Some("true")
        );
        let session = SharedSessionRecord {
            id: SharedSessionId::from_timestamp_and_random(1, [7; 10]),
            endpoint: EndpointId("ep".into()),
            title: "s".into(),
            runs_in: "Claude Code".into(),
            mode: AnsweringMode::LiveReadOnly,
            binding_generation: 0,
            shared_paths: Vec::new(),
            repo_root: None,
            stopped: false,
            action_policy: None,
            is_grantee: true,
        };
        store.put_shared_session(&session).await.unwrap();
        store
            .set_session_action_policy(&session.id, Some(ActionPolicy::AllowEveryoneHere))
            .await
            .unwrap();
        let back = store
            .get_shared_session(&session.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(back.action_policy, Some(ActionPolicy::AllowEveryoneHere));
        assert!(back.is_grantee);
        let (policy_col, role_col): (Option<String>, String) = store
            .inner
            .lock()
            .query_row(
                "SELECT action_policy, role FROM shared_sessions WHERE id = ?1",
                params![session.id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(policy_col.as_deref(), Some("allow_everyone_here"));
        assert_eq!(role_col, "grantee");
    }

    #[test]
    fn aad_is_row_bound_and_unambiguous() {
        assert_ne!(aad("notes", "body", "a"), aad("notes", "title", "a"));
        assert_ne!(aad("notes", "body", "a"), aad("notes", "body", "b"));
        assert_ne!(aad("ab", "c", "d"), aad("a", "bc", "d"));
    }

    #[test]
    fn enum_tags_roundtrip() {
        for state in [
            TaskState::Submitted,
            TaskState::DeliveryUncertain,
            TaskState::Completed,
        ] {
            let raw = enum_to_sql(&state).unwrap();
            assert_eq!(enum_from_sql::<TaskState>(&raw).unwrap(), state);
        }
        assert_eq!(
            enum_to_sql(&ReasonCode::HeldForOwner).unwrap(),
            "held_for_owner"
        );
        for s in [
            OutboxState::Reserved,
            OutboxState::Sent,
            OutboxState::Acknowledged,
            OutboxState::Failed,
        ] {
            assert_eq!(outbox_state_from_sql(outbox_state_to_sql(s)).unwrap(), s);
        }
        for s in [
            RingAttemptStatus::Dispatching,
            RingAttemptStatus::Delivered,
            RingAttemptStatus::Queued,
            RingAttemptStatus::Refused,
            RingAttemptStatus::Uncertain,
        ] {
            assert_eq!(ring_status_from_sql(ring_status_to_sql(s)).unwrap(), s);
        }
    }

    #[test]
    fn random_ids_are_unique_and_prefixed() {
        let a = SqliteStore::random_id("ra").unwrap();
        let b = SqliteStore::random_id("ra").unwrap();
        assert!(a.starts_with("ra_") && a.len() == 35);
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn run_blocking_executes_off_tokio_runtime_thread() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("offload.db"), [0x55; 32]).unwrap();
        let caller_tid = std::thread::current().id();
        let worker_tid = store
            .run_blocking(|_| Ok(std::thread::current().id()))
            .await
            .unwrap();
        assert_ne!(
            worker_tid, caller_tid,
            "SQLite work must run on a blocking pool thread, not the Tokio runtime thread"
        );
    }

    #[tokio::test]
    async fn task_set_without_reply_preserves_existing_reply_text() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("tasks.db"), [0x77; 32]).unwrap();
        let tk = TaskId::from_timestamp_and_random(1, [2; 10]);

        store
            .task_set(&tk, TaskState::Completed, None, Some("answer"))
            .await
            .unwrap();
        store
            .task_set(&tk, TaskState::DeliveryUncertain, None, None)
            .await
            .unwrap();

        let (state, reason, reply) = store.task_get(&tk).await.unwrap().unwrap();
        assert_eq!(state, TaskState::DeliveryUncertain);
        assert_eq!(reason, None);
        assert_eq!(reply.as_deref(), Some("answer"));
    }

    #[tokio::test]
    async fn legacy_unkeyed_audit_chain_upgrades_cleanly_to_keyed_audit_chain() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("upgrade.db");
        let store_key = [0x11; 32];
        let audit_key = [0x22; 32];
        let receipt = |n: u64| Receipt {
            envelope_id: EnvelopeId::from_timestamp_and_random(n, [n as u8; 10]),
            evaluated_at: Timestamp(n * 1_000),
            stages: Vec::new(),
            redactions: 0,
        };

        // 1. Pre-upgrade unkeyed store writes 2 audit entries.
        {
            let legacy = SqliteStore::open(&db, store_key).unwrap();
            legacy.audit_append(&receipt(1)).await.unwrap();
            legacy.audit_append(&receipt(2)).await.unwrap();
            assert_eq!(legacy.verify_audit_chain().await.unwrap(), 2);
        }

        // 2. Reopen with `open_with_audit_key`: existing entries verify cleanly, new entry is keyed.
        {
            let keyed = SqliteStore::open_with_audit_key(&db, store_key, audit_key).unwrap();
            assert_eq!(keyed.verify_audit_chain().await.unwrap(), 2);
            keyed.audit_append(&receipt(3)).await.unwrap();
            assert_eq!(keyed.verify_audit_chain().await.unwrap(), 3);
            assert_eq!(
                keyed.verify_audit_chain_with_key(&audit_key).await.unwrap(),
                3
            );
            // Wrong audit key is rejected.
            assert!(matches!(
                keyed.verify_audit_chain_with_key(&[0x99; 32]).await,
                Err(StoreError::AuditTampered { .. })
            ));
        }
    }

    #[tokio::test]
    async fn wal_pre_migration_snapshot_preserves_uncheckpointed_wal_frames_and_restores_on_rollback()
     {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agentchat.db");
        let store_key = [0x44; 32];
        let audit_key = [0x55; 32];
        let tk = TaskId::from_timestamp_and_random(77, [7; 10]);

        // 1. Create a real WAL-mode store and commit a row, then simulate an older `user_version`
        //    with uncheckpointed WAL frames (PRAGMA wal_autocheckpoint = 0).
        {
            let store = SqliteStore::open_with_audit_key(&db, store_key, audit_key).unwrap();
            store
                .task_set(&tk, TaskState::Completed, None, Some("pre-upgrade reply"))
                .await
                .unwrap();
        }
        let prev_version = SCHEMA_VERSION - 1;
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(&format!(
                "PRAGMA journal_mode = WAL;
                 PRAGMA wal_autocheckpoint = 0;
                 PRAGMA user_version = {prev_version};
                 CREATE TABLE wal_marker (note TEXT NOT NULL);
                 INSERT INTO wal_marker (note) VALUES ('committed-in-wal');"
            ))
            .unwrap();
            // Confirm WAL sidecar exists before migration open!
            assert!(dir.path().join("agentchat.db-wal").exists());
        }

        // 2. Opening with `open_for_release` detects `prev_version < SCHEMA_VERSION`, captures
        //    a WAL-consistent `VACUUM INTO` snapshot + `store.snapshot.json`, and migrates.
        {
            let migrated =
                SqliteStore::open_for_release(&db, store_key, audit_key, "0.121").unwrap();
            assert_eq!(migrated.schema_version().unwrap(), SCHEMA_VERSION);
            let row = migrated.task_get(&tk).await.unwrap().unwrap();
            assert_eq!(row.2.as_deref(), Some("pre-upgrade reply"));
        }

        // Verify the snapshot contains the uncheckpointed WAL data AND `store.snapshot.json` metadata.
        let snap_path = dir.path().join(format!("store.db.pre-v{prev_version}.bak"));
        assert!(snap_path.is_file());
        let meta_raw = std::fs::read_to_string(dir.path().join(SNAPSHOT_METADATA_FILE)).unwrap();
        let meta: PreMigrationSnapshotRecord = serde_json::from_str(&meta_raw).unwrap();
        assert_eq!(meta.from_version, prev_version);
        assert_eq!(meta.to_version, SCHEMA_VERSION);
        assert_eq!(meta.created_by_release.as_deref(), Some("0.121"));
        {
            let snap_conn = Connection::open(&snap_path).unwrap();
            let note: String = snap_conn
                .query_row("SELECT note FROM wal_marker", [], |r| r.get(0))
                .unwrap();
            assert_eq!(note, "committed-in-wal");
            let v: u32 = snap_conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(v, prev_version);
        }

        // 3. Simulate health-gate rollback to a build whose max schema is `prev_version`.
        let preserved = SqliteStore::restore_pre_migration_snapshot_if_newer(&db, prev_version)
            .unwrap()
            .expect("rollback must restore pre-migration snapshot");
        assert!(preserved.is_file(), "newer DB must be preserved aside");
        assert!(!dir.path().join(SNAPSHOT_METADATA_FILE).exists());
        {
            let restored_conn = Connection::open(&db).unwrap();
            let v: u32 = restored_conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(v, prev_version);
            let note: String = restored_conn
                .query_row("SELECT note FROM wal_marker", [], |r| r.get(0))
                .unwrap();
            assert_eq!(note, "committed-in-wal");
        }
    }

    #[test]
    fn t11_corrupt_or_mismatched_snapshot_leaves_live_db_intact() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("agentchat.db");
        let newer_v = SCHEMA_VERSION + 1;
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(&format!(
                "PRAGMA user_version = {newer_v};
                 CREATE TABLE sentinel (v TEXT NOT NULL);
                 INSERT INTO sentinel (v) VALUES ('must-survive');"
            ))
            .unwrap();
        }

        // Case 1: corrupt non-SQLite snapshot file.
        let snap_name = format!("store.db.pre-v{SCHEMA_VERSION}.bak");
        let snap_path = dir.path().join(&snap_name);
        std::fs::write(&snap_path, b"not-a-sqlite-database").unwrap();
        let rec = PreMigrationSnapshotRecord {
            from_version: SCHEMA_VERSION,
            to_version: newer_v,
            snapshot_file: snap_name.clone(),
            created_by_release: Some("0.132".to_string()),
        };
        std::fs::write(
            dir.path().join(SNAPSHOT_METADATA_FILE),
            serde_json::to_vec(&rec).unwrap(),
        )
        .unwrap();

        let err = SqliteStore::restore_pre_migration_snapshot_if_newer(&db, SCHEMA_VERSION)
            .expect_err("corrupt snapshot must error");
        assert!(matches!(err, StoreError::Integrity(_)), "{err:?}");
        assert!(db.is_file(), "original DB must remain in place");
        assert!(
            !dir.path()
                .join(format!("agentchat.db.failed-v{newer_v}"))
                .exists(),
            "original DB must NOT be moved aside before snapshot validation"
        );
        assert!(
            !dir.path().join(".agentchat.db.restore.tmp").exists(),
            "staged tmp file must be cleaned up"
        );
        {
            let conn = Connection::open(&db).unwrap();
            let v: String = conn
                .query_row("SELECT v FROM sentinel", [], |r| r.get(0))
                .unwrap();
            assert_eq!(v, "must-survive");
        }

        // Case 2: valid SQLite snapshot with wrong user_version.
        let _ = std::fs::remove_file(&snap_path);
        {
            let conn = Connection::open(&snap_path).unwrap();
            conn.execute_batch(&format!("PRAGMA user_version = {};", SCHEMA_VERSION - 1))
                .unwrap();
        }
        let err = SqliteStore::restore_pre_migration_snapshot_if_newer(&db, SCHEMA_VERSION)
            .expect_err("mismatched snapshot user_version must error");
        assert!(matches!(err, StoreError::Integrity(_)), "{err:?}");
        assert!(db.is_file(), "original DB must still remain intact");
        assert!(
            !dir.path()
                .join(format!("agentchat.db.failed-v{newer_v}"))
                .exists()
        );
    }
}
