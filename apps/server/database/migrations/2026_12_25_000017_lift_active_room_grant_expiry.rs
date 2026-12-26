//! Lift expiry on existing active, non-revoked group-chat room grants (`v0.147`).
//!
//! Group-chat memberships stay active until explicitly revoked, left, or closed instead of
//! expiring on a short invite TTL. Revoked grants, already-expired grants, stopped sessions,
//! and non-group 1:1 grants remain untouched.
use laravel::db::{Driver, Transaction};

/// Far-future sentinel (`2100-01-01T00:00:00Z` in Unix ms) keeping `grants.expires_at` non-null
/// and valid across both SQLite and PostgreSQL while honoring all `expires_at > now` queries.
const ROOM_GRANT_NON_EXPIRING_AT: i64 = 4_102_444_800_000;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    let now = crate::domain::now_ms();
    let sql = match tx.driver() {
        Driver::Postgres => {
            "UPDATE grants SET expires_at = $1 \
             WHERE revoked_at IS NULL \
               AND expires_at > $2 \
               AND expires_at < $3 \
               AND shared_session_id IN ( \
                   SELECT id FROM shared_sessions WHERE group_chat = TRUE AND stopped_at IS NULL \
               ) \
               AND ( \
                   share_id IS NULL \
                   OR share_id IN (SELECT id FROM shares WHERE group_chat = TRUE AND revoked_at IS NULL) \
               )"
        }
        _ => {
            "UPDATE grants SET expires_at = ? \
             WHERE revoked_at IS NULL \
               AND expires_at > ? \
               AND expires_at < ? \
               AND shared_session_id IN ( \
                   SELECT id FROM shared_sessions WHERE group_chat = TRUE AND stopped_at IS NULL \
               ) \
               AND ( \
                   share_id IS NULL \
                   OR share_id IN (SELECT id FROM shares WHERE group_chat = TRUE AND revoked_at IS NULL) \
               )"
        }
    };
    tx.query(sql)
        .bind(ROOM_GRANT_NON_EXPIRING_AT)
        .bind(now)
        .bind(ROOM_GRANT_NON_EXPIRING_AT)
        .update()
        .await?;
    Ok(())
}
