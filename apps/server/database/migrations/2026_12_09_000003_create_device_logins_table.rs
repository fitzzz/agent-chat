//! RFC 8628 device-code sign-in. Stores SHA-256(device_code) and SHA-256(user_code) only; the
//! bearer token is minted exactly once on the first successful poll and never persisted.
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("device_logins", |table| {
            table.id();
            table.string("device_code_hash").length(64).unique();
            table.string("user_code_hash").length(64).unique();
            table.text("bundle_json");
            table.string("device_name");
            table.string("os").length(32);
            table
                .foreign_id("user_id")
                .nullable()
                .constrained()
                .cascade_on_delete();
            table.string("status").length(16);
            table.big_integer("device_id").nullable();
            table.big_integer("last_polled_at").nullable();
            table.big_integer("expires_at");
            table.big_integer("created_at");
        })
        .await
}
