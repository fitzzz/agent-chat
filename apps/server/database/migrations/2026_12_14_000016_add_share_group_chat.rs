//! Share-scoped group-chat flag on `shares` (ICR `GROUP-CHAT-001`, T-14).
//!
//! Coarse boolean metadata only: zero message plaintext or secrets (Law L7,
//! `tests/server_blindness.rs`). Keeps targeted 1:1 shares (`group_chat = FALSE`) strictly
//! isolated from a session's group cohort even when the same session also has group shares.
//! Backfills existing `v0.128.0` untargeted multi-redemption shares on `group_chat = TRUE`
//! sessions.
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("shares", |table| {
            table.boolean("group_chat").default(false);
        })
        .await?;
    tx.query(
        "UPDATE shares SET group_chat = TRUE \
         WHERE grantee_user_id IS NULL AND max_redemptions > 1 \
           AND shared_session_id IN (SELECT id FROM shared_sessions WHERE group_chat = TRUE)",
    )
    .update()
    .await?;
    Ok(())
}
