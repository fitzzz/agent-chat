//! Scheduled 72 h mailbox TTL pruning.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use laravel::testing::prelude::*;
use support::{pair, post_envelope, seal};

#[laravel::test]
async fn expired_envelopes_are_pruned_hourly(app: Application) {
    let p = pair(&app).await;
    let (short_id, short) = seal(&p.bob, &p.alice, &p.grant, b"short", 3_600, 100);
    let (long_id, long) = seal(&p.bob, &p.alice, &p.grant, b"long", 259_200, 101);
    post_envelope(&app, &p.bob, &short).await;
    post_envelope(&app, &p.bob, &long).await;

    app.command("mailbox:prune").await.assert_successful();
    app.assert_database_count("mailbox", 2).await;

    app.travel(2.hours());
    app.command("mailbox:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("Pruned 1 expired envelope(s)");
    app.assert_database_missing(
        "mailbox",
        serde_json::json!({ "envelope_id": short_id.as_str() }),
    )
    .await;
    app.assert_database_has(
        "mailbox",
        serde_json::json!({ "envelope_id": long_id.as_str() }),
    )
    .await;

    // Nothing outlives the 72 h ceiling, even unacknowledged.
    app.travel(71.hours());
    let (envelopes, _) = app::prune().await.unwrap();
    assert_eq!(envelopes, 1);
    app.assert_database_empty("mailbox").await;
}

#[laravel::test]
async fn expired_rows_are_never_served_before_pruning(app: Application) {
    let p = pair(&app).await;
    let (_, short) = seal(&p.bob, &p.alice, &p.grant, b"short", 60, 102);
    post_envelope(&app, &p.bob, &short).await;
    app.travel(2.minutes());
    app.get("/api/v1/mailbox?after=0")
        .token(&p.alice.token)
        .await
        .assert_json_count_at("items", 0);
    assert_eq!(
        app::store::mailbox::head(p.alice.device_pk).await.unwrap(),
        0
    );
}

#[laravel::test]
async fn the_prune_runs_on_the_hourly_schedule(app: Application) {
    app.command("schedule:list")
        .await
        .assert_successful()
        .assert_output_contains("mailbox:prune");
}
