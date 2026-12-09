#![forbid(unsafe_code)]

//! WP-2 SQLite WAL encrypted local store (quarantined `rusqlite 0.43.0` matching
//! `laravel-rust-database`'s single `libsqlite3-sys 0.40.0`).
//!
//! * WAL journal, `synchronous = FULL` (an `inbox_accept` commit is durable before the
//!   transport ACK leaves the process), `foreign_keys = ON`, `busy_timeout = 5000`,
//!   `secure_delete = ON` (deleted ciphertext pages are zeroed).
//! * Every prose-bearing value (outbound bodies, notes, reply texts, holds, session and peer
//!   labels, grants) is sealed with XChaCha20-Poly1305 (`crypto::seal_at_rest`) under the
//!   32-byte `StoreKey` with row-bound AAD, so swapping ciphertext between rows fails closed.
//! * `inbox_accept` deduplicates atomically on `EnvelopeId` inside one immediate transaction.
//! * `ring_attempts` is the crash ledger used to surface `TaskState::DeliveryUncertain`.
//! * `audit` is a SHA-256 hash chain (`crypto::audit_chain_next`) whose head (count + hash) is
//!   additionally sealed under the `StoreKey`, so truncation or re-chaining is detected too.

mod schema;

use core::fmt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use agentchat_crypto::{audit_chain_next, open_at_rest, seal_at_rest};
use agentchat_policy::{Cleared, GrantSnapshot, HeldRecord, OutboundMessage, Receipt};
use agentchat_ports::{
    Accepted, EndpointId, OutboxRecord, OutboxState, PinnedPeerDevice, ReceivedShareRecord,
    RingAttemptId, RingAttemptRecord, RingAttemptStatus, SharedNote, SharedSessionRecord, Store,
    StoreError,
};
use agentchat_protocol::{
    AnsweringMode, DeviceAddr, DeviceId, EnvelopeHeader, EnvelopeId, GrantId, HoldId, NoteId,
    ParticipantId, ReasonCode, SealedEnvelope, SharedSessionId, TaskId, TaskState, Timestamp,
};
use async_trait::async_trait;
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

pub use schema::SCHEMA_VERSION;

const AAD_DOMAIN: &[u8] = b"agentchat/v1/store";
const KEY_CHECK_PLAINTEXT: &[u8] = b"agentchat/v1/store-key-check";
const META_KEY_CHECK: &str = "key_check";
const META_AUDIT_HEAD: &str = "audit_head";
const BUSY_TIMEOUT: Duration = Duration::from_millis(5_000);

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
fn aad(table: &str, column: &str, row: &str) -> Vec<u8> {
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
struct AtRest {
    key: Zeroizing<[u8; 32]>,
}

impl AtRest {
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), StoreError> {
        let mut rng = UnwrapErr(SysRng);
        let (ct, nonce) = seal_at_rest(&self.key, aad, plaintext, &mut rng)
            .map_err(|e| StoreError::Integrity(e.to_string()))?;
        Ok((ct, nonce.to_vec()))
    }

    fn open(&self, aad: &[u8], ct: &[u8], nonce: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
        let nonce: [u8; 24] = nonce
            .try_into()
            .map_err(|_| StoreError::Integrity("at-rest nonce has wrong length".into()))?;
        open_at_rest(&self.key, aad, ct, &nonce)
            .map(Zeroizing::new)
            .map_err(|_| StoreError::Integrity("at-rest ciphertext failed authentication".into()))
    }

    fn seal_json<T: Serialize>(
        &self,
        aad: &[u8],
        value: &T,
    ) -> Result<(Vec<u8>, Vec<u8>), StoreError> {
        let plaintext = Zeroizing::new(serde_json::to_vec(value).map_err(json_err)?);
        self.seal(aad, &plaintext)
    }

    fn open_json<T: DeserializeOwned>(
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

/// Durable local SQLite store implementing [`agentchat_ports::Store`].
pub struct SqliteStore {
    conn: Mutex<Connection>,
    at_rest: AtRest,
}

impl fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteStore")
            .field("schema_version", &SCHEMA_VERSION)
            .field("store_key", &"[REDACTED]")
            .finish()
    }
}

impl SqliteStore {
    /// Opens (creating if needed) the encrypted WAL database at `path` and applies migrations.
    ///
    /// Fails with [`StoreError::Integrity`] when `store_key` does not match the key the database
    /// was created with, and with [`StoreError::Io`] when the OS RNG is unavailable.
    pub fn open(path: &Path, store_key: [u8; 32]) -> Result<Self, StoreError> {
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
        schema::migrate(&mut conn)?;

        let store = Self {
            conn: Mutex::new(conn),
            at_rest: AtRest {
                key: Zeroizing::new(store_key),
            },
        };
        store.check_or_init_key()?;
        Ok(store)
    }

    /// Current schema version recorded in `PRAGMA user_version`.
    pub fn schema_version(&self) -> Result<u32, StoreError> {
        self.lock()
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(sql_err)
    }

    /// Returns the sealed envelope accepted into the inbox for `id`, if any.
    pub fn inbox_get(&self, id: &EnvelopeId) -> Result<Option<SealedEnvelope>, StoreError> {
        let raw: Option<String> = self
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

    /// Decrypts the policy-cleared outbound message persisted by `outbox_reserve`.
    pub fn outbound_message(&self, id: &EnvelopeId) -> Result<Option<OutboundMessage>, StoreError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .lock()
            .query_row(
                "SELECT body_ct, body_nonce FROM messages WHERE envelope_id = ?1 AND direction = 'out'",
                params![id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(sql_err)?;
        row.map(|(ct, nonce)| {
            self.at_rest
                .open_json(&aad("messages", "body", id.as_str()), &ct, &nonce)
        })
        .transpose()
    }

    /// Forces a WAL checkpoint (used by `doctor` and by tests inspecting raw file bytes).
    pub fn checkpoint(&self) -> Result<(), StoreError> {
        self.lock()
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .map_err(sql_err)
    }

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
            "INSERT INTO shared_sessions (id, record_ct, record_nonce) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET record_ct = excluded.record_ct,
                                           record_nonce = excluded.record_nonce",
            params![session.id.as_str(), ct, nonce],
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

    /// Sync core of [`Store::outbox_reserve`].
    fn outbox_reserve_sync(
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

    fn inbox_accept_sync(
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

    fn outbox_due_sync(&self, now: Timestamp) -> Result<Vec<OutboxRecord>, StoreError> {
        let now_sql = ts_to_sql(now)?;
        let conn = self.lock();
        let mut stmt = conn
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
        let mut out = Vec::new();
        for row in rows {
            let (id, participant, device, sealed_json, state, attempts, next, expires) =
                row.map_err(sql_err)?;
            out.push(OutboxRecord {
                envelope_id: parse_id(&id, EnvelopeId::parse)?,
                to: DeviceAddr {
                    participant: parse_id(&participant, ParticipantId::parse)?,
                    device: parse_id(&device, DeviceId::parse)?,
                },
                sealed: serde_json::from_str(&sealed_json).map_err(json_err)?,
                state: outbox_state_from_sql(&state)?,
                attempts: u32::try_from(attempts)
                    .map_err(|_| StoreError::Integrity("attempt counter overflow".into()))?,
                next_retry_at: ts_from_sql(next)?,
                expires_at: ts_from_sql(expires)?,
            });
        }
        Ok(out)
    }

    fn audit_append_sync(&self, receipt: &Receipt) -> Result<[u8; 32], StoreError> {
        let record = serde_json::to_vec(receipt).map_err(json_err)?;
        let mut conn = self.lock();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql_err)?;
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
        let next = audit_chain_next(&prev_hash, &record);
        let seq = prev_seq.saturating_add(1);
        let seq_sql =
            i64::try_from(seq).map_err(|_| StoreError::Integrity("audit seq overflow".into()))?;
        tx.execute(
            "INSERT INTO audit (seq, record, hash) VALUES (?1, ?2, ?3)",
            params![seq_sql, record, next.to_vec()],
        )
        .map_err(sql_err)?;
        self.write_audit_head(&tx, seq, &next)?;
        tx.commit().map_err(sql_err)?;
        Ok(next)
    }

    fn verify_audit_chain_sync(&self) -> Result<u64, StoreError> {
        let conn = self.lock();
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
            let expected = audit_chain_next(&prev, &record);
            if hash.as_slice() != expected.as_slice() {
                return Err(StoreError::AuditTampered { seq: expected_seq });
            }
            prev = expected;
            count = expected_seq;
        }
        drop(stmt);
        let head = self
            .read_audit_head(&conn)
            .map_err(|_| StoreError::AuditTampered {
                seq: count.saturating_add(1),
            })?;
        match head {
            None if count == 0 => Ok(0),
            None => Err(StoreError::AuditTampered { seq: 1 }),
            Some((head_count, head_hash)) => {
                if head_count != count || head_hash != prev {
                    // Truncated (rows missing) or re-chained (rows appended without the key).
                    Err(StoreError::AuditTampered {
                        seq: count.min(head_count).saturating_add(1),
                    })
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

fn join_nonce(nonce: &[u8], ct: &[u8]) -> Vec<u8> {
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
        self.outbox_reserve_sync(&message, to, sealed, now, expires_at)
    }

    async fn outbox_set(
        &self,
        id: &EnvelopeId,
        state: OutboxState,
        attempts: u32,
        next_retry_at: Timestamp,
    ) -> Result<(), StoreError> {
        // `Acknowledged` is terminal: an in-flight pump pass that finishes after the peer's
        // `Control::Receipt` already landed must never regress the row back to `Sent`/`Reserved`.
        let changed = self
            .lock()
            .execute(
                "UPDATE outbox
                 SET state = CASE WHEN state = 'acknowledged' THEN state ELSE ?2 END,
                     attempts = CASE WHEN state = 'acknowledged' THEN attempts ELSE ?3 END,
                     next_retry_at = CASE WHEN state = 'acknowledged' THEN next_retry_at ELSE ?4 END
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

    async fn outbox_due(&self, now: Timestamp) -> Result<Vec<OutboxRecord>, StoreError> {
        self.outbox_due_sync(now)
    }

    async fn inbox_accept(
        &self,
        sealed: &SealedEnvelope,
        envelope_id: &EnvelopeId,
        now: Timestamp,
    ) -> Result<Accepted, StoreError> {
        self.inbox_accept_sync(sealed, envelope_id, now)
    }

    async fn begin_ring_attempt(
        &self,
        task: &TaskId,
        endpoint: &EndpointId,
        now: Timestamp,
    ) -> Result<RingAttemptId, StoreError> {
        let id = Self::random_id("ra")?;
        self.lock()
            .execute(
                "INSERT INTO ring_attempts (id, task, endpoint, status, started_at)
                 VALUES (?1, ?2, ?3, 'dispatching', ?4)",
                params![id, task.as_str(), endpoint.0, ts_to_sql(now)?],
            )
            .map_err(sql_err)?;
        Ok(RingAttemptId(id))
    }

    async fn finish_ring_attempt(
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

    async fn incomplete_ring_attempts(&self) -> Result<Vec<RingAttemptRecord>, StoreError> {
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

    async fn put_pinned_device(&self, peer: &PinnedPeerDevice) -> Result<(), StoreError> {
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

    async fn get_pinned_device(
        &self,
        addr: &DeviceAddr,
    ) -> Result<Option<PinnedPeerDevice>, StoreError> {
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

    async fn put_shared_session(&self, session: &SharedSessionRecord) -> Result<(), StoreError> {
        let conn = self.lock();
        self.save_session(&conn, session)
    }

    async fn get_shared_session(
        &self,
        id: &SharedSessionId,
    ) -> Result<Option<SharedSessionRecord>, StoreError> {
        let conn = self.lock();
        self.load_session(&conn, id)
    }

    async fn list_shared_sessions(&self) -> Result<Vec<SharedSessionRecord>, StoreError> {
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

    async fn grant(&self, id: &GrantId) -> Result<Option<GrantSnapshot>, StoreError> {
        let conn = self.lock();
        self.load_grant(&conn, id.as_str())
    }

    async fn put_grant(&self, grant: &GrantSnapshot) -> Result<(), StoreError> {
        let conn = self.lock();
        self.save_grant(&conn, grant)
    }

    async fn revoke_grant(&self, id: &GrantId) -> Result<(), StoreError> {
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

    async fn set_mode(
        &self,
        session: &SharedSessionId,
        mode: AnsweringMode,
    ) -> Result<u32, StoreError> {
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

    async fn put_received_share(&self, share: &ReceivedShareRecord) -> Result<(), StoreError> {
        let (ct, nonce) = self.at_rest.seal_json(
            &aad("received_shares", "record", share.share.as_str()),
            share,
        )?;
        self.lock()
            .execute(
                "INSERT INTO received_shares (share, created_at, record_ct, record_nonce)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(share) DO UPDATE SET created_at = excluded.created_at,
                                                  record_ct = excluded.record_ct,
                                                  record_nonce = excluded.record_nonce",
                params![
                    share.share.as_str(),
                    ts_to_sql(share.created_at)?,
                    ct,
                    nonce
                ],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    async fn list_received_shares(&self) -> Result<Vec<ReceivedShareRecord>, StoreError> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare(
                "SELECT share, record_ct, record_nonce FROM received_shares ORDER BY created_at, share",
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
            let (id, ct, nonce) = row.map_err(sql_err)?;
            out.push(self.at_rest.open_json(
                &aad("received_shares", "record", &id),
                &ct,
                &nonce,
            )?);
        }
        Ok(out)
    }

    async fn hold_put(&self, id: &HoldId, record: &HeldRecord) -> Result<(), StoreError> {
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

    async fn hold_take(&self, id: &HoldId) -> Result<Option<HeldRecord>, StoreError> {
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

    async fn hold_list(&self) -> Result<Vec<(HoldId, HeldRecord)>, StoreError> {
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
        for row in rows {
            let (id, ct, nonce) = row.map_err(sql_err)?;
            let record = self
                .at_rest
                .open_json(&aad("holds", "record", &id), &ct, &nonce)?;
            out.push((parse_id(&id, HoldId::parse)?, record));
        }
        Ok(out)
    }

    async fn task_set(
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
                                               reply_ct = excluded.reply_ct,
                                               reply_nonce = excluded.reply_nonce",
                params![task.as_str(), state_sql, reason_sql, reply_ct, reply_nonce],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    async fn task_get(
        &self,
        task: &TaskId,
    ) -> Result<Option<(TaskState, Option<ReasonCode>, Option<String>)>, StoreError> {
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

    async fn publish_note(&self, note: &SharedNote) -> Result<(), StoreError> {
        let (title_ct, title_nonce) = self.at_rest.seal(
            &aad("notes", "title", note.id.as_str()),
            note.title.as_bytes(),
        )?;
        let (body_ct, body_nonce) = self.at_rest.seal(
            &aad("notes", "body", note.id.as_str()),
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

    async fn notes_for_share(
        &self,
        session: &SharedSessionId,
    ) -> Result<Vec<SharedNote>, StoreError> {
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
                    &aad("notes", "title", &id),
                    &title_ct,
                    &title_nonce,
                )?,
                body: self.at_rest.open_string(
                    &aad("notes", "body", &id),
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

    async fn audit_append(&self, receipt: &Receipt) -> Result<[u8; 32], StoreError> {
        self.audit_append_sync(receipt)
    }

    async fn verify_audit_chain(&self) -> Result<u64, StoreError> {
        self.verify_audit_chain_sync()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
