//! Forward-only, versioned SQLite migrations tracked by `PRAGMA user_version`.
//!
//! Every column that can carry human or peer prose (`*_ct` / `*_nonce`) holds
//! XChaCha20-Poly1305 ciphertext under the `StoreKey`; plaintext columns carry only opaque
//! identifiers, enum states, counters, and timestamps (PLAN §6.2).

use rusqlite::Connection;

use crate::sql_err;
use agentchat_ports::StoreError;

/// Ordered migrations. Index `i` upgrades the schema from version `i` to `i + 1`.
const MIGRATIONS: &[&str] = &[
    // v1 — baseline schema (PLAN §6.2 table list).
    r"
    CREATE TABLE meta (
        key   TEXT PRIMARY KEY,
        value BLOB NOT NULL
    );
    CREATE TABLE identity (
        key         TEXT PRIMARY KEY,
        value_ct    BLOB NOT NULL,
        value_nonce BLOB NOT NULL
    );
    CREATE TABLE pinned_devices (
        participant  TEXT NOT NULL,
        device       TEXT NOT NULL,
        record_ct    BLOB NOT NULL,
        record_nonce BLOB NOT NULL,
        PRIMARY KEY (participant, device)
    );
    CREATE TABLE shared_sessions (
        id           TEXT PRIMARY KEY,
        record_ct    BLOB NOT NULL,
        record_nonce BLOB NOT NULL
    );
    CREATE TABLE shared_files (
        session    TEXT NOT NULL REFERENCES shared_sessions(id) ON DELETE CASCADE,
        path_ct    BLOB NOT NULL,
        path_nonce BLOB NOT NULL
    );
    CREATE TABLE notes (
        id          TEXT PRIMARY KEY,
        session     TEXT NOT NULL,
        created_at  INTEGER NOT NULL,
        title_ct    BLOB NOT NULL,
        title_nonce BLOB NOT NULL,
        body_ct     BLOB NOT NULL,
        body_nonce  BLOB NOT NULL
    );
    CREATE INDEX notes_by_session ON notes(session, created_at);
    CREATE TABLE grants (
        id           TEXT PRIMARY KEY,
        session      TEXT NOT NULL,
        record_ct    BLOB NOT NULL,
        record_nonce BLOB NOT NULL
    );
    CREATE INDEX grants_by_session ON grants(session);
    CREATE TABLE received_shares (
        share        TEXT PRIMARY KEY,
        created_at   INTEGER NOT NULL,
        record_ct    BLOB NOT NULL,
        record_nonce BLOB NOT NULL
    );
    CREATE TABLE threads (
        id           TEXT PRIMARY KEY,
        updated_at   INTEGER NOT NULL,
        record_ct    BLOB NOT NULL,
        record_nonce BLOB NOT NULL
    );
    CREATE TABLE tasks (
        id          TEXT PRIMARY KEY,
        state       TEXT NOT NULL,
        reason      TEXT,
        reply_ct    BLOB,
        reply_nonce BLOB
    );
    CREATE TABLE messages (
        envelope_id  TEXT PRIMARY KEY,
        direction    TEXT NOT NULL CHECK (direction IN ('in', 'out')),
        created_at   INTEGER NOT NULL,
        body_ct      BLOB NOT NULL,
        body_nonce   BLOB NOT NULL,
        receipt_json TEXT NOT NULL
    );
    CREATE TABLE inbox (
        envelope_id TEXT PRIMARY KEY,
        received_at INTEGER NOT NULL,
        sealed_json TEXT NOT NULL
    );
    CREATE TABLE outbox (
        envelope_id    TEXT PRIMARY KEY,
        to_participant TEXT NOT NULL,
        to_device      TEXT NOT NULL,
        sealed_json    TEXT NOT NULL,
        state          TEXT NOT NULL
            CHECK (state IN ('reserved', 'sent', 'acknowledged', 'failed')),
        attempts       INTEGER NOT NULL DEFAULT 0,
        next_retry_at  INTEGER NOT NULL,
        expires_at     INTEGER NOT NULL,
        created_at     INTEGER NOT NULL
    );
    CREATE INDEX outbox_due ON outbox(state, next_retry_at);
    CREATE TABLE seen_envelopes (
        envelope_id   TEXT PRIMARY KEY,
        first_seen_at INTEGER NOT NULL
    );
    CREATE TABLE ring_attempts (
        id         TEXT PRIMARY KEY,
        task       TEXT NOT NULL,
        endpoint   TEXT NOT NULL,
        status     TEXT NOT NULL
            CHECK (status IN ('dispatching', 'delivered', 'queued', 'refused', 'uncertain')),
        started_at INTEGER NOT NULL
    );
    CREATE INDEX ring_attempts_by_status ON ring_attempts(status);
    CREATE TABLE holds (
        id           TEXT PRIMARY KEY,
        record_ct    BLOB NOT NULL,
        record_nonce BLOB NOT NULL
    );
    CREATE TABLE leases (
        session      TEXT PRIMARY KEY,
        expires_at   INTEGER NOT NULL,
        record_ct    BLOB NOT NULL,
        record_nonce BLOB NOT NULL
    );
    CREATE TABLE counters (
        key   TEXT PRIMARY KEY,
        value INTEGER NOT NULL
    );
    CREATE TABLE audit (
        seq    INTEGER PRIMARY KEY,
        record BLOB NOT NULL,
        hash   BLOB NOT NULL CHECK (length(hash) = 32)
    );
    CREATE TABLE connector_state (
        connector    TEXT PRIMARY KEY,
        record_ct    BLOB NOT NULL,
        record_nonce BLOB NOT NULL
    );
    CREATE TABLE compat_feed (
        id         INTEGER PRIMARY KEY CHECK (id = 1),
        index_json TEXT NOT NULL,
        signature  BLOB NOT NULL,
        fetched_at INTEGER NOT NULL
    );
    ",
    // v2 — housekeeping pruning support: track processed inbox timestamps and index prune predicates.
    r"
    ALTER TABLE inbox ADD COLUMN processed_at INTEGER;
    CREATE INDEX IF NOT EXISTS inbox_received_at ON inbox(received_at);
    CREATE INDEX IF NOT EXISTS inbox_processed_at ON inbox(processed_at);
    CREATE INDEX IF NOT EXISTS seen_envelopes_first_seen ON seen_envelopes(first_seen_at);
    CREATE INDEX IF NOT EXISTS outbox_state_expires ON outbox(state, expires_at);
    CREATE INDEX IF NOT EXISTS messages_created_at ON messages(created_at);
    ",
];

/// Latest schema version produced by [`migrate`].
pub const SCHEMA_VERSION: u32 = MIGRATIONS.len() as u32;

/// Applies every pending migration inside one immediate transaction per step.
pub(crate) fn migrate(conn: &mut Connection) -> Result<u32, StoreError> {
    let current: u32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(sql_err)?;
    if current > SCHEMA_VERSION {
        return Err(StoreError::Integrity(format!(
            "database schema v{current} is newer than this build (v{SCHEMA_VERSION})"
        )));
    }
    for (idx, sql) in MIGRATIONS.iter().enumerate().skip(current as usize) {
        let next = u32::try_from(idx + 1).map_err(|e| StoreError::Io(e.to_string()))?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        tx.execute_batch(sql).map_err(sql_err)?;
        tx.pragma_update(None, "user_version", next)
            .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
    }
    Ok(SCHEMA_VERSION)
}
