//! RFC 8628 device-code sign-in lifecycle.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use app::domain::secrets::sha256_hex;
use app::store::logins;
use laravel::testing::prelude::*;
use serde_json::json;
use support::{device_keys, login_request, rng, user};

#[laravel::test]
async fn device_login_lifecycle_pending_slow_down_approve_once_then_consumed(app: Application) {
    let alice = user("alice").await;
    let keys = device_keys(&mut rng(1));

    let start = app
        .post("/api/v1/device-login")
        .json(login_request("alice-laptop", &keys.public_keys()))
        .await;
    start
        .assert_ok()
        .assert_json_path("verification_uri", "https://chat.test/link")
        .assert_json_path("expires_in_s", 600)
        .assert_json_path("interval_s", 5);
    let start = start.json();
    let device_code = start["device_code"].as_str().unwrap().to_owned();
    let user_code = start["user_code"].as_str().unwrap().to_owned();
    assert_eq!(user_code.len(), 9);

    // Only the SHA-256 of the device code is stored.
    app.assert_database_has(
        "device_logins",
        json!({ "device_code_hash": sha256_hex(&device_code) }),
    )
    .await;
    app.assert_database_missing("device_logins", json!({ "device_code_hash": device_code }))
        .await;

    let poll = || {
        app.post("/api/v1/device-login/token")
            .json(json!({ "device_code": device_code }))
    };
    poll()
        .await
        .assert_ok()
        .assert_json_path("status", "pending");
    // RFC 8628 §3.5: polling faster than the interval is `slow_down`.
    poll()
        .await
        .assert_status(429)
        .assert_json_path("error", "slow_down");

    // The human approves the code in the dashboard, seeing the pending device's safety number.
    let expected_safety_number = agentchat_crypto::safety_number(&keys.public_keys());
    app.get(format!(
        "/link?code={}",
        user_code.to_lowercase().replace('-', "")
    ))
    .acting_as(&alice)
    .await
    .assert_ok()
    .assert_inertia()
    .component("LinkDevice")
    .equals("prefilled_code", user_code.as_str())
    .equals("device_name", "alice-laptop")
    .equals("os", "linux")
    .equals("safety_number", expected_safety_number.as_str());
    app.get("/link")
        .acting_as(&alice)
        .await
        .assert_ok()
        .assert_inertia()
        .component("LinkDevice")
        .missing("safety_number");
    app.post("/link")
        .acting_as(&alice)
        .form([("code", user_code.as_str()), ("decision", "approve")])
        .await
        .assert_redirect_to("/devices?linking=1");

    app.travel(6.seconds());
    let approved = poll().await;
    approved
        .assert_ok()
        .assert_json_path("status", "approved")
        .assert_json_path("handle", "alice")
        .assert_json_path("participant", alice.public_id.as_str());
    let token = approved.json()["bearer_token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("acdt_"));

    // The token works, is stored only as a hash, and is never minted twice.
    app.get("/api/v1/me")
        .token(&token)
        .await
        .assert_ok()
        .assert_json_path("handle", "alice")
        .assert_json_count_at("devices", 1);
    app.assert_database_has("devices", json!({ "token_hash": sha256_hex(&token) }))
        .await;
    app.assert_database_missing("devices", json!({ "token_hash": token }))
        .await;
    app.travel(6.seconds());
    poll()
        .await
        .assert_ok()
        .assert_json_path("status", "expired");
    app.assert_database_count("devices", 1).await;
}

#[laravel::test]
async fn denied_and_expired_codes_never_mint_tokens(app: Application) {
    let alice = user("alice").await;
    let keys = device_keys(&mut rng(1));

    let denied = app
        .post("/api/v1/device-login")
        .json(login_request("mallory-box", &keys.public_keys()))
        .await
        .json();
    app.post("/link")
        .acting_as(&alice)
        .form([
            ("code", denied["user_code"].as_str().unwrap()),
            ("decision", "deny"),
        ])
        .await
        .assert_redirect();
    app.post("/api/v1/device-login/token")
        .json(json!({ "device_code": denied["device_code"] }))
        .await
        .assert_ok()
        .assert_json_path("status", "denied");

    let expired = app
        .post("/api/v1/device-login")
        .json(login_request("slow-box", &keys.public_keys()))
        .await
        .json();
    app.travel(11.minutes());
    // Approving an expired code fails validation...
    app.post("/link")
        .acting_as(&alice)
        .from("/link")
        .form([
            ("code", expired["user_code"].as_str().unwrap()),
            ("decision", "approve"),
        ])
        .await
        .assert_redirect_back_with_errors(&["code"]);
    // ...and polling it reports `expired`.
    app.post("/api/v1/device-login/token")
        .json(json!({ "device_code": expired["device_code"] }))
        .await
        .assert_ok()
        .assert_json_path("status", "expired");
    app.assert_database_empty("devices").await;

    app.post("/api/v1/device-login/token")
        .json(json!({ "device_code": "not-a-real-code" }))
        .await
        .assert_not_found();
}

#[laravel::test]
async fn device_login_validates_keys_and_labels(app: Application) {
    let mut keys = device_keys(&mut rng(1)).public_keys();
    app.post("/api/v1/device-login")
        .json(login_request("  ", &keys))
        .await
        .assert_unprocessable();
    app.post("/api/v1/device-login")
        .json(json!({ "device_name": "x", "os": "Linux!", "device_keys": keys }))
        .await
        .assert_unprocessable();
    keys.kem_cert_sig.0[0] ^= 1;
    app.post("/api/v1/device-login")
        .json(login_request("tampered-cert", &keys))
        .await
        .assert_unprocessable();
    app.post("/api/v1/device-login")
        .json(json!({ "device_name": "x" }))
        .await
        .assert_unprocessable();
    app.assert_database_empty("device_logins").await;
}

#[laravel::test]
async fn the_link_page_requires_a_dashboard_login(app: Application) {
    app.get("/link?code=BCDF-GHJK")
        .await
        .assert_redirect_to("/login");
    let pending = logins::find_by_user_code("BCDF-GHJK").await.unwrap();
    assert!(pending.is_none());
}

#[laravel::test]
async fn device_login_starts_are_throttled_per_ip(app: Application) {
    let keys = device_keys(&mut rng(1)).public_keys();
    for _ in 0..20 {
        app.post("/api/v1/device-login")
            .with_ip([203, 0, 113, 9])
            .json(login_request("box", &keys))
            .await
            .assert_ok();
    }
    app.post("/api/v1/device-login")
        .with_ip([203, 0, 113, 9])
        .json(login_request("box", &keys))
        .await
        .assert_too_many_requests();
    app.post("/api/v1/device-login")
        .with_ip([203, 0, 113, 10])
        .json(login_request("box", &keys))
        .await
        .assert_ok();
}

#[laravel::test]
async fn mint_device_rolls_back_claim_and_device_insert_on_failure(app: Application) {
    let alice = user("alice").await;
    let keys = device_keys(&mut rng(77));
    let start = app
        .post("/api/v1/device-login")
        .json(login_request("rollback-box", &keys.public_keys()))
        .await
        .json();
    let device_code = start["device_code"].as_str().unwrap().to_owned();
    let user_code = start["user_code"].as_str().unwrap().to_owned();

    app.post("/link")
        .acting_as(&alice)
        .form([("code", user_code.as_str()), ("decision", "approve")])
        .await
        .assert_redirect_to("/devices?linking=1");

    // Simulate a failure at the final step (`attach_device`) after `claim_approved` and `devices::insert`.
    laravel::db::default_connection()
        .unwrap()
        .query(
            "CREATE TEMP TRIGGER fail_attach_device \
             BEFORE UPDATE OF device_id ON device_logins \
             BEGIN SELECT RAISE(ABORT, 'simulated attach failure'); END",
        )
        .statement()
        .await
        .unwrap();

    app.post("/api/v1/device-login/token")
        .json(json!({ "device_code": device_code }))
        .await
        .assert_server_error();

    laravel::db::default_connection()
        .unwrap()
        .query("DROP TRIGGER fail_attach_device")
        .statement()
        .await
        .unwrap();

    // Both `claim_approved` and `devices::insert` must have rolled back cleanly.
    app.assert_database_has(
        "device_logins",
        json!({ "device_code_hash": sha256_hex(&device_code), "status": "approved" }),
    )
    .await;
    app.assert_database_empty("devices").await;

    // Retrying the poll now succeeds cleanly.
    app.post("/api/v1/device-login/token")
        .json(json!({ "device_code": device_code }))
        .await
        .assert_ok()
        .assert_json_path("status", "approved");
    app.assert_database_count("devices", 1).await;
}

#[laravel::test]
async fn link_device_code_verification_is_rate_limited(app: Application) {
    let alice = user("alice").await;
    for _ in 0..app::domain::limits::LINK_ATTEMPTS_PER_MINUTE_PER_USER {
        let resp = app
            .post("/link")
            .acting_as(&alice)
            .with_ip([198, 51, 100, 77])
            .from("/link")
            .form([("code", "BCDF-GHJK"), ("decision", "approve")])
            .await;
        // Invalid code returns validation redirect (302/422), never 429 before the limit.
        assert_ne!(resp.status(), 429);
    }
    app.post("/link")
        .acting_as(&alice)
        .with_ip([198, 51, 100, 77])
        .from("/link")
        .form([("code", "BCDF-GHJK"), ("decision", "approve")])
        .await
        .assert_too_many_requests();
}

#[laravel::test]
async fn ip_poll_throttle_returns_structured_slow_down_and_expired_certs_never_mint(
    app: Application,
) {
    use agentchat_crypto::{DeviceKeys, DeviceSecret};
    use agentchat_protocol::{KemKeyId, Timestamp};

    // 1. Per-IP poll throttle returns the same structured RFC 8628 `slow_down` JSON as early polls (SV-46).
    let ip = [198, 51, 100, 99];
    let key = "device-login-poll:198.51.100.99";
    let limit = laravel::rate_limit::Limit::per_minute(
        app::domain::limits::DEVICE_LOGIN_POLLS_PER_MINUTE,
    );
    for _ in 0..app::domain::limits::DEVICE_LOGIN_POLLS_PER_MINUTE {
        laravel::rate_limit::hit(key, limit).await.unwrap();
    }
    app.post("/api/v1/device-login/token")
        .with_ip(ip)
        .json(json!({ "device_code": "any-code" }))
        .await
        .assert_status(429)
        .assert_header("cache-control", "no-store")
        .assert_json_path("error", "slow_down")
        .assert_json_path("interval_s", 10);

    // 2. KEM certificate expiry > i64::MAX is rejected cleanly with 422 (SV-13).
    let mut r = rng(88);
    let now = support::now_ms();
    let overflow_keys = DeviceKeys::from_secret(
        &DeviceSecret::from_bytes(support::random32(&mut r)),
        KemKeyId::from_timestamp_and_random(now, support::random10(&mut r)),
        Timestamp(u64::MAX),
        &mut r,
    );
    app.post("/api/v1/device-login")
        .json(login_request("overflow-cert", &overflow_keys.public_keys()))
        .await
        .assert_unprocessable();

    // 3. A short-lived KEM cert that expires after approval cannot mint a device (SV-66).
    let alice = user("alice").await;
    let short_keys = DeviceKeys::from_secret(
        &DeviceSecret::from_bytes(support::random32(&mut r)),
        KemKeyId::from_timestamp_and_random(now, support::random10(&mut r)),
        Timestamp(now + 30_000),
        &mut r,
    );
    let start = app
        .post("/api/v1/device-login")
        .json(login_request("short-cert-box", &short_keys.public_keys()))
        .await
        .json();
    let device_code = start["device_code"].as_str().unwrap().to_owned();
    let user_code = start["user_code"].as_str().unwrap().to_owned();
    app.post("/link")
        .acting_as(&alice)
        .form([("code", user_code.as_str()), ("decision", "approve")])
        .await
        .assert_redirect();

    // Advance 60 seconds: login itself (600s) is not expired, but KEM cert (30s) IS expired!
    app.travel(60.seconds());
    app.post("/api/v1/device-login/token")
        .json(json!({ "device_code": device_code }))
        .await
        .assert_ok()
        .assert_json_path("status", "expired");
    app.assert_database_empty("devices").await;
}
