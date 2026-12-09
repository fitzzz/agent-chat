//! Participant directory (single team per instance in v1). Zero message plaintext.
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("users", |table| {
            table.id();
            table.string("public_id").length(32).unique();
            table.string("handle").length(64).unique();
            table.string("name");
            table.string("email").unique();
            table.string("password"); // bcrypt hash only
            table.big_integer("created_at");
        })
        .await
}
