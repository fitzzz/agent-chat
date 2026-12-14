//! Group-chat flag on shared sessions (ICR `GROUP-CHAT-001`).
//!
//! Coarse boolean metadata only: zero message plaintext or secrets (Law L7,
//! `tests/server_blindness.rs`). Pre-update sessions default to `false` so existing 2-party
//! sessions and multi-guest links stay isolated.
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("shared_sessions", |table| {
            table.boolean("group_chat").default(false);
        })
        .await
}
