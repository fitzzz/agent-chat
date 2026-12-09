//! Ciphertext-only mailbox: the source of truth for relay delivery. Rows are hard-deleted on
//! recipient ACK and pruned hourly after their (<= 72 h) TTL. `delivered_at` makes ACKs safe
//! against PostgreSQL sequence values that commit out of order: an ACK only deletes rows the
//! recipient was actually sent, and undelivered rows below the cursor are still served.
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("mailbox", |table| {
            table.id();
            table.string("envelope_id").length(40).unique();
            table
                .foreign_id("to_device_id")
                .references("devices")
                .cascade_on_delete();
            table
                .foreign_id("from_device_id")
                .references("devices")
                .cascade_on_delete();
            table
                .foreign_id("grant_id")
                .references("grants")
                .cascade_on_delete();
            table.text("sealed_json");
            table.big_integer("size_bytes");
            table.big_integer("expires_at").index();
            table.big_integer("created_at");
            table.big_integer("delivered_at").nullable();

            table.index(["to_device_id", "id"]);
        })
        .await
}
