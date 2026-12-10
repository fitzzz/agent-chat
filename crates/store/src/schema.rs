//! Forward-only, versioned SQLite migrations tracked by `PRAGMA user_version`.
//!
//! Every column that can carry human or peer prose (`*_ct` / `*_nonce`) holds
//! XChaCha20-Poly1305 ciphertext under the `StoreKey`; plaintext columns carry only opaque
//! identifiers, enum states, counters, and timestamps (PLAN §6.2).

use agentchat_ports::{ReceivedShareRecord, StoreError};
use rusqlite::{Connection, Transaction, params};

use crate::{AtRest, aad, received_share_aad, sql_err};

/// One forward migration step.
enum Step {
    /// Pure SQL (no key material needed).
    Sql(&'static str),
    /// v3 (ICR AUTO-LIVE-001): re-key `received_shares` by `grant` inside ONE immediate
    /// transaction (decrypt every v2 row under its share-bound AAD, re-seal under a grant-bound
    /// AAD, atomic table swap) and add the action-policy / role / local-settings schema.
    V3ReceivedSharesByGrant,
}

/// Last version reachable without the store key (key check runs before keyed steps).
pub(crate) const PRE_KEY_VERSION: u32 = 2;

/// Ordered migrations. Index `i` upgrades the schema from version `i` to `i + 1`.
const MIGRATIONS: &[Step] = &[
    Step::Sql(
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
    ),
    // v2 — housekeeping pruning support: track processed inbox timestamps and index prune predicates.
    Step::Sql(
        r"
    ALTER TABLE inbox ADD COLUMN processed_at INTEGER;
    CREATE INDEX IF NOT EXISTS inbox_received_at ON inbox(received_at);
    CREATE INDEX IF NOT EXISTS inbox_processed_at ON inbox(processed_at);
    CREATE INDEX IF NOT EXISTS seen_envelopes_first_seen ON seen_envelopes(first_seen_at);
    CREATE INDEX IF NOT EXISTS outbox_state_expires ON outbox(state, expires_at);
    CREATE INDEX IF NOT EXISTS messages_created_at ON messages(created_at);
    ",
    ),
    // v3 — bidirectional tunnels and action policies (ICR AUTO-LIVE-001).
    Step::V3ReceivedSharesByGrant,
];

/// SQL half of v3. `peer_device_name` is part of the frozen schema but always stores `''`:
/// the authoritative device label lives sealed inside `record_ct` because every
/// prose-bearing value stays encrypted at rest.
const V3_SCHEMA_SQL: &str = r"
    CREATE TABLE received_shares_v3 (
        grant            TEXT PRIMARY KEY,
        share            TEXT NOT NULL,
        created_at       INTEGER NOT NULL,
        peer_device_name TEXT NOT NULL DEFAULT '',
        record_ct        BLOB NOT NULL,
        record_nonce     BLOB NOT NULL
    );
    ALTER TABLE shared_sessions ADD COLUMN action_policy TEXT NULL;
    ALTER TABLE shared_sessions ADD COLUMN role TEXT NOT NULL DEFAULT 'owner';
    CREATE TABLE local_settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
";

const V3_SWAP_SQL: &str = r"
    DROP TABLE received_shares;
    ALTER TABLE received_shares_v3 RENAME TO received_shares;
    CREATE INDEX IF NOT EXISTS received_shares_by_share ON received_shares(share);
    CREATE INDEX IF NOT EXISTS received_shares_created_at ON received_shares(created_at);
";

fn v3_rekey(tx: &Transaction<'_>, at_rest: &AtRest) -> Result<(), StoreError> {
    tx.execute_batch(V3_SCHEMA_SQL).map_err(sql_err)?;
    let rows: Vec<(String, i64, Vec<u8>, Vec<u8>)> = {
        let mut stmt = tx
            .prepare(
                "SELECT share, created_at, record_ct, record_nonce FROM received_shares
                 ORDER BY created_at, share",
            )
            .map_err(sql_err)?;
        let mapped = stmt
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in mapped {
            out.push(row.map_err(sql_err)?);
        }
        out
    };
    for (share, created_at, ct, nonce) in rows {
        let record: ReceivedShareRecord =
            at_rest.open_json(&aad("received_shares", "record", &share), &ct, &nonce)?;
        if record.share.as_str() != share {
            return Err(StoreError::Integrity(
                "received share row does not match its sealed record".to_string(),
            ));
        }
        let (new_ct, new_nonce) =
            at_rest.seal_json(&received_share_aad(record.grant.as_str()), &record)?;
        tx.execute(
            "INSERT INTO received_shares_v3
                 (grant, share, created_at, peer_device_name, record_ct, record_nonce)
             VALUES (?1, ?2, ?3, '', ?4, ?5)
             ON CONFLICT(grant) DO UPDATE SET share = excluded.share,
                                              created_at = excluded.created_at,
                                              record_ct = excluded.record_ct,
                                              record_nonce = excluded.record_nonce",
            params![record.grant.as_str(), share, created_at, new_ct, new_nonce],
        )
        .map_err(sql_err)?;
    }
    tx.execute_batch(V3_SWAP_SQL).map_err(sql_err)?;
    Ok(())
}

/// Latest schema version produced by [`migrate`].
pub const SCHEMA_VERSION: u32 = MIGRATIONS.len() as u32;

/// Applies every pending migration up to `target` inside one immediate transaction per step.
/// Keyed steps require `at_rest` (callers verify the store key first).
pub(crate) fn migrate(
    conn: &mut Connection,
    at_rest: Option<&AtRest>,
    target: u32,
) -> Result<u32, StoreError> {
    let current: u32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(sql_err)?;
    if current > SCHEMA_VERSION {
        return Err(StoreError::Integrity(format!(
            "database schema v{current} is newer than this build (v{SCHEMA_VERSION})"
        )));
    }
    let target = target.min(SCHEMA_VERSION);
    for (idx, step) in MIGRATIONS
        .iter()
        .enumerate()
        .skip(current as usize)
        .take(target.saturating_sub(current) as usize)
    {
        let next = u32::try_from(idx + 1).map_err(|e| StoreError::Io(e.to_string()))?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(sql_err)?;
        match step {
            Step::Sql(sql) => tx.execute_batch(sql).map_err(sql_err)?,
            Step::V3ReceivedSharesByGrant => {
                let key = at_rest.ok_or_else(|| {
                    StoreError::Integrity("schema v3 migration needs the store key".to_string())
                })?;
                v3_rekey(&tx, key)?;
            }
        }
        tx.pragma_update(None, "user_version", next)
            .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
    }
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(sql_err)
}
