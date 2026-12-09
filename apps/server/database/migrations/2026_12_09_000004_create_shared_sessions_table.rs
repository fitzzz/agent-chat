//! Explicitly shared sessions (never lists unrelated local terminals).
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("shared_sessions", |table| {
            table.id();
            table.string("public_id").length(32).unique();
            table
                .foreign_id("device_id")
                .constrained()
                .cascade_on_delete();
            table.string("title");
            table.string("runs_in").length(64);
            table.string("answering_mode").length(32);
            table.boolean("wakes_by_itself").default(false);
            table.big_integer("created_at");
            table.big_integer("stopped_at").nullable();
        })
        .await
}
