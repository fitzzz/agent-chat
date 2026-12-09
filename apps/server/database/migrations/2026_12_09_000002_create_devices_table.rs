//! Registered devices: PUBLIC keys only plus a SHA-256 bearer-token hash (never the raw token).
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("devices", |table| {
            table.id();
            table.string("public_id").length(32).unique();
            table
                .foreign_id("user_id")
                .constrained()
                .cascade_on_delete();
            table.string("name");
            table.string("os").length(32);
            table.string("sign_key").length(64);
            table.string("kem_key_id").length(40);
            table.string("agree_key").length(64);
            table.string("kem_suite").length(64);
            table.string("kem_cert_sig").length(128);
            table.big_integer("kem_not_after");
            table.string("token_hash").length(64).unique();
            table.string("transport_key").length(64).nullable();
            table.text("direct_candidates_json");
            table.big_integer("presence_at").nullable();
            table.big_integer("last_seen_at");
            table.big_integer("created_at");
            table.big_integer("revoked_at").nullable();
        })
        .await
}
