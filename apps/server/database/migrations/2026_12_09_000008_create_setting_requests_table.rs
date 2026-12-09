//! Widening web setting changes wait here for one local human confirmation (Law L8).
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("setting_requests", |table| {
            table.id();
            table.string("public_id").length(32).unique();
            table
                .foreign_id("user_id")
                .constrained()
                .cascade_on_delete();
            table
                .foreign_id("device_id")
                .constrained()
                .cascade_on_delete();
            table
                .foreign_id("shared_session_id")
                .nullable()
                .constrained()
                .cascade_on_delete();
            table.string("kind").length(32);
            table.text("payload_json");
            table.string("status").length(16);
            table.big_integer("created_at");
            table.big_integer("decided_at").nullable();
        })
        .await
}
