//! Blind encrypted blob store tables (`ATTACH-001`, Law L7): stores only opaque IDs,
//! SHA-256 fetch verifier, ciphertext sizes/digests, cohort references, per-recipient ack state,
//! and retention timestamps. Zero filenames, MIME types, captions, or plaintext keys.
use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("blobs", |table| {
            table.id();
            table.string("public_id").length(40).unique();
            table
                .foreign_id("uploader_device_id")
                .references("devices")
                .cascade_on_delete();
            table
                .foreign_id("grant_id")
                .nullable()
                .references("grants")
                .null_on_delete();
            table
                .foreign_id("shared_session_id")
                .references("shared_sessions")
                .cascade_on_delete();
            table.boolean("group_cohort").default(false);
            table.boolean("expect_host_ack").default(false);
            table.big_integer("host_acked_at").nullable();
            table.string("fetch_verifier_hex").length(64);
            table.big_integer("sealed_bytes");
            table.integer("part_bytes");
            table.integer("part_count");
            table.string("sealed_sha256_hex").length(64);
            table.boolean("delete_on_ack").default(true);
            table.big_integer("completed_at").nullable();
            table.big_integer("fetched_at").nullable();
            table.big_integer("expires_at").index();
            table.big_integer("created_at");

            table.index(["uploader_device_id", "created_at"]);
            table.index(["grant_id"]);
            table.index(["shared_session_id"]);
        })
        .await?;

    tx.schema()
        .create("blob_parts", |table| {
            table
                .foreign_id("blob_id")
                .references("blobs")
                .cascade_on_delete();
            table.integer("part_index");
            table.integer("sealed_bytes");
            table.string("part_sha256_hex").length(64);
            table.string("part_nonce").length(32);
            table.big_integer("created_at");

            table.primary(["blob_id", "part_index"]);
        })
        .await?;

    tx.schema()
        .create("blob_recipients", |table| {
            table
                .foreign_id("blob_id")
                .references("blobs")
                .cascade_on_delete();
            table
                .foreign_id("grant_id")
                .references("grants")
                .cascade_on_delete();
            table.big_integer("acked_at").nullable();

            table.primary(["blob_id", "grant_id"]);
            table.index(["grant_id"]);
        })
        .await?;

    tx.schema()
        .create("blob_deletions", |table| {
            table.id();
            table.string("public_id").length(40).index();
            table.text("part_keys");
            table.boolean("delete_dir").default(true);
            table.big_integer("created_at");
            table.integer("attempts").default(0);
            table.big_integer("last_error_at").nullable();
        })
        .await
}
