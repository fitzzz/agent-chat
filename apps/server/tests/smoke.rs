#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

use laravel::testing::prelude::*;

#[laravel::test]
async fn health_endpoint_responds_ok(app: Application) {
    app.get("/up").await.assert_ok().assert_see("ok");
}

#[laravel::test]
async fn well_known_publishes_server_info(app: Application) {
    app.get("/.well-known/agent-chat")
        .await
        .assert_ok()
        .assert_json_path("api_version", 1)
        .assert_json_path("supports_ws_relay", true)
        .assert_json_path("max_envelope_bytes", 262_144)
        .assert_json_path("mailbox_ttl_s", 259_200);
}

#[laravel::test]
async fn migrations_run_and_tables_start_empty(app: Application) {
    app.assert_database_empty("mailbox").await;
    app.assert_database_empty("devices").await;
}
