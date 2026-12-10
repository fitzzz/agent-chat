//! Bidirectional tunnels and two-dial action policies (ICR `AUTO-LIVE-001`).
//!
//! - `user_settings.allow_own_computer_actions`: account-wide "Actions from my other computers"
//!   default, OFF for every account (Law L8: turning it on waits for one local confirmation).
//! - `shared_sessions.action_policy`: optional per-session override (`NULL` inherits the account
//!   default); `shared_sessions.role`: `owner` (shared through a link) or `grantee` (the paired
//!   session a redeeming device registered through `POST /api/v1/grants/{grant}/connect`).
//! - `grants.grantee_shared_session_id` / `grants.grantee_device_id`: the public `ss_`/`dv_` ids of
//!   the grantee's paired session and device, so both ends of one grant show the same tunnel.
//!
//! Coarse metadata only: zero message plaintext or secrets (Law L7, `tests/server_blindness.rs`).
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("user_settings", |table| {
            table.boolean("allow_own_computer_actions").default(false);
        })
        .await?;
    tx.schema()
        .alter("shared_sessions", |table| {
            table.string("action_policy").length(32).nullable();
            table.string("role").length(16).default("owner");
        })
        .await?;
    tx.schema()
        .alter("grants", |table| {
            table
                .string("grantee_shared_session_id")
                .length(32)
                .nullable();
            table.string("grantee_device_id").length(32).nullable();
            table
                .index("grantee_shared_session_id")
                .name("idx_grants_grantee_session");
        })
        .await
}
