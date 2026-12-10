//! Opt-in friendships for ongoing session visibility on the public network (P-17/T-53).
//!
//! Coarse relationship metadata only: zero message plaintext or secrets (Law L7).
//! `user_low_id` / `user_high_id` enforce a single row per unordered user pair on both SQLite
//! and PostgreSQL, preventing concurrent mutual-request race duplicates.
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("friends", |table| {
            table.id();
            table
                .foreign_id("user_low_id")
                .references("users")
                .cascade_on_delete();
            table
                .foreign_id("user_high_id")
                .references("users")
                .cascade_on_delete();
            table
                .foreign_id("requester_id")
                .references("users")
                .cascade_on_delete();
            table
                .foreign_id("addressee_id")
                .references("users")
                .cascade_on_delete();
            table.string("status").length(16);
            table.big_integer("created_at");
            table.big_integer("updated_at");

            table
                .unique(["user_low_id", "user_high_id"])
                .name("uniq_friends_pair");
            table.index("addressee_id").name("idx_friends_addressee");
            table.index("requester_id").name("idx_friends_requester");
        })
        .await
}
