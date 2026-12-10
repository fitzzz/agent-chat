//! Per-user web portal settings (default answering mode and notification/tray preferences).
//! Coarse metadata only — zero message plaintext or secrets (Law L7).
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("user_settings", |table| {
            table.id();
            table
                .foreign_id("user_id")
                .unique()
                .constrained()
                .cascade_on_delete();
            table.string("default_answering_mode").length(32);
            table.boolean("notifications_enabled");
            table.boolean("tray_count_enabled");
            table.boolean("start_at_login");
            table.big_integer("updated_at");
        })
        .await
}
