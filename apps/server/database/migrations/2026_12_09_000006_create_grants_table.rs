//! Coarse relation metadata for the relay's anti-abuse check. Authoritative policy stays local (L7).
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("grants", |table| {
            table.id();
            table.string("public_id").length(32).unique();
            table
                .foreign_id("shared_session_id")
                .constrained()
                .cascade_on_delete();
            table
                .foreign_id("share_id")
                .nullable()
                .constrained()
                .null_on_delete();
            table
                .foreign_id("grantee_user_id")
                .references("users")
                .cascade_on_delete();
            table.text("intents_json");
            table.big_integer("expires_at");
            table.big_integer("created_at");
            table.big_integer("revoked_at").nullable();
            table.boolean("muted").default(false);

            table.index(["grantee_user_id", "shared_session_id"]);
        })
        .await
}
