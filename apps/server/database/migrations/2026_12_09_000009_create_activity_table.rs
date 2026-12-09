//! Strictly content-free enum/counter metadata powering `/activity`.
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("activity", |table| {
            table.id();
            table
                .foreign_id("user_id")
                .constrained()
                .cascade_on_delete();
            table
                .foreign_id("device_id")
                .constrained()
                .cascade_on_delete();
            table.string("kind").length(32);
            table.big_integer("peer_user_id").nullable();
            table.big_integer("shared_session_id").nullable();
            table.string("answering_mode").length(32).nullable();
            table.string("outcome").length(32);
            table.big_integer("redactions");
            table.big_integer("duration_ms");
            table.big_integer("at");

            table.index(["user_id", "at"]);
        })
        .await
}
