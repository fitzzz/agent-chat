//! Share links. Stores the AES-256-GCM sealed descriptor and SHA-256(t_redeem) verifier only:
//! the `#fragment` secret `k` never reaches the server.
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("shares", |table| {
            table.id();
            table.string("public_id").length(32).unique();
            table
                .foreign_id("shared_session_id")
                .constrained()
                .cascade_on_delete();
            table
                .foreign_id("owner_device_id")
                .references("devices")
                .cascade_on_delete();
            table
                .foreign_id("grantee_user_id")
                .nullable()
                .references("users")
                .cascade_on_delete();
            table.text("sealed_descriptor_b64");
            table.string("redeem_verifier_hex").length(64);
            table.big_integer("max_redemptions");
            table.big_integer("redeemed_count").default(0);
            table.string("harness").length(64).nullable();
            table.boolean("wakes_by_itself").default(false);
            table.big_integer("expires_at");
            table.big_integer("created_at");
            table.big_integer("revoked_at").nullable();
        })
        .await
}
