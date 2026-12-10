//! 401 / 403 / 422 behaviour of the `DeviceTokens` guard and the API.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use agentchat_protocol::B64;
use laravel::testing::prelude::*;
use serde_json::json;
use support::{ShareOptions, create_share, enroll, pair, user};

fn https_only() -> Application {
    app::testing::configure()
        .with_env("AGENTCHAT_ALLOW_INSECURE_HTTP", "false")
        .with_env("APP_URL", "http://chat.test")
        .create()
}

#[laravel::test]
async fn device_routes_need_a_valid_bearer_token(app: Application) {
    let alice = user("alice").await;
    let device = enroll(&app, &alice, "laptop", 1).await;

    for path in [
        "/api/v1/me",
        "/api/v1/directory",
        "/api/v1/people",
        "/api/v1/friends",
        "/api/v1/mailbox",
        "/api/v1/setting-requests",
    ] {
        app.get(path)
            .header("accept", "application/json")
            .await
            .assert_unauthorized();
        app.get(path)
            .token("acdt_wrong")
            .await
            .assert_unauthorized();
    }
    app.post("/api/v1/mailbox")
        .json(json!({}))
        .await
        .assert_unauthorized();
    app.get("/api/v1/me").token(&device.token).await.assert_ok();
}

#[laravel::test]
async fn revoked_devices_lose_access_immediately(app: Application) {
    let alice = user("alice").await;
    let device = enroll(&app, &alice, "laptop", 1).await;
    app.post(format!("/devices/{}/revoke", device.id))
        .acting_as(&alice)
        .await
        .assert_redirect();
    app.get("/api/v1/me")
        .token(&device.token)
        .await
        .assert_unauthorized();
    // Another participant cannot revoke someone else's device.
    let mallory = user("mallory").await;
    let second = enroll(&app, &alice, "desktop", 2).await;
    app.post(format!("/devices/{}/revoke", second.id))
        .acting_as(&mallory)
        .await
        .assert_not_found();
    app.get("/api/v1/me").token(&second.token).await.assert_ok();
}

#[laravel::test(app = https_only)]
async fn bearer_tokens_are_refused_over_plain_http(app: Application) {
    let alice = user("alice").await;
    let device = {
        // Enrollment itself carries no bearer token, so it works; using the token does not.
        enroll(&app, &alice, "laptop", 1).await
    };
    app.get("/api/v1/me")
        .token(&device.token)
        .await
        .assert_forbidden();
    app.get("/relay/v1/ws").await.assert_forbidden();
}

#[laravel::test]
async fn malformed_bodies_are_unprocessable(app: Application) {
    let p = pair(&app).await;
    app.post("/api/v1/mailbox")
        .token(&p.alice.token)
        .json(json!({ "envelope": { "hdr": "!!" } }))
        .await
        .assert_unprocessable();
    app.post("/api/v1/shares")
        .token(&p.alice.token)
        .json(json!({ "title": "x" }))
        .await
        .assert_unprocessable();
    app.post("/api/v1/mailbox/ack")
        .token(&p.alice.token)
        .json(json!({ "cursor": -1 }))
        .await
        .assert_unprocessable();
    app.get("/api/v1/mailbox?after=abc")
        .token(&p.alice.token)
        .await
        .assert_unprocessable();
    app.post("/api/v1/activity")
        .token(&p.alice.token)
        .json(json!({
            "kind": "auto_answered",
            "outcome": "the plaintext answer leaked here",
            "redactions": 0,
            "duration_ms": 10,
            "at": 1,
        }))
        .await
        .assert_unprocessable();
    app.put("/api/v1/devices/keys")
        .token(&p.alice.token)
        .json(json!({ "keys": p.bob.public_keys() }))
        .await
        .assert_unprocessable();
    // Unrelated participants cannot post activity referencing another user's shared session.
    let carol_user = user("carol").await;
    let carol = enroll(&app, &carol_user, "carol-laptop", 8).await;
    app.post("/api/v1/activity")
        .token(&carol.token)
        .json(json!({
            "kind": "auto_answered",
            "shared_session": p.share.session,
            "outcome": "answered",
            "redactions": 0,
            "duration_ms": 10,
            "at": 1,
        }))
        .await
        .assert_unprocessable();
}

#[laravel::test]
async fn share_redemption_guards_return_403_and_410(app: Application) {
    let p = pair(&app).await;
    let carol_user = user("carol").await;
    let carol = enroll(&app, &carol_user, "carol-laptop", 9).await;
    let other = create_share(&app, &p.alice, ShareOptions::default(), 10).await;

    // Wrong token: 403 regardless of share state.
    app.post(format!("/api/v1/shares/{}/redeem", other.id))
        .token(&carol.token)
        .json(json!({ "redeem_token": B64(vec![0; 32]) }))
        .await
        .assert_forbidden();
    // Owners cannot redeem their own shares.
    app.post(format!("/api/v1/shares/{}/redeem", other.id))
        .token(&p.alice.token)
        .json(json!({ "redeem_token": B64(other.derived.redeem_token.to_vec()) }))
        .await
        .assert_unprocessable();
    // Exhausted single-use link (Bob already used `p.share`): 410 for Carol.
    app.post(format!("/api/v1/shares/{}/redeem", p.share.id))
        .token(&carol.token)
        .json(json!({ "redeem_token": B64(p.share.derived.redeem_token.to_vec()) }))
        .await
        .assert_status(410);
}
