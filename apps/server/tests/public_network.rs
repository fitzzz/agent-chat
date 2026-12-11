//! Integration tests for the Public Network, Friends & Browser-Callback Auth Pivot:
//! - P-17/T-52: Self-service email/password registration (`/register`) + IP rate limit + intended redirect.
//! - P-17/T-53: Opt-in `friends` lifecycle (web + API), session-scoped visibility, zero global user leakage.
//! - P-17/T-51: Loopback-only browser callback on `/link` + open-redirect rejection.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use app::domain::limits::REGISTER_ATTEMPTS_PER_MINUTE_PER_IP;
use laravel::testing::prelude::*;
use serde_json::json;
use support::{ShareOptions, create_share, device_keys, enroll, login_request, redeem, rng, user};

const STRONG_PASSWORD: &str = "correct horse battery staple";
const GOOD_STATE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

// ---------------------------------------------------------------------------------------------
// P-17/T-52: Self-service registration
// ---------------------------------------------------------------------------------------------

#[laravel::test]
async fn self_service_registration_validates_creates_logs_in_and_honors_intended_redirect(
    app: Application,
) {
    app.get("/register")
        .await
        .assert_ok()
        .assert_inertia()
        .component("Register");

    // Short password rejected.
    app.post("/register")
        .from("/register")
        .form([
            ("name", "Ada Lovelace"),
            ("handle", "ada"),
            ("email", "ada@example.com"),
            ("password", "too-short"),
            ("password_confirmation", "too-short"),
        ])
        .await
        .assert_redirect_back_with_errors(&["password"])
        .assert_guest();

    // Password confirmation mismatch rejected.
    app.post("/register")
        .from("/register")
        .form([
            ("name", "Ada Lovelace"),
            ("handle", "ada"),
            ("email", "ada@example.com"),
            ("password", STRONG_PASSWORD),
            ("password_confirmation", "different strong password"),
        ])
        .await
        .assert_redirect_back_with_errors(&["password_confirmation"])
        .assert_guest();

    // Invalid handle rejected.
    app.post("/register")
        .from("/register")
        .form([
            ("name", "Ada Lovelace"),
            ("handle", "bad handle!"),
            ("email", "ada@example.com"),
            ("password", STRONG_PASSWORD),
            ("password_confirmation", STRONG_PASSWORD),
        ])
        .await
        .assert_redirect_back_with_errors(&["handle"])
        .assert_guest();

    // Invalid email rejected.
    app.post("/register")
        .from("/register")
        .form([
            ("name", "Ada Lovelace"),
            ("handle", "ada"),
            ("email", "not-an-email"),
            ("password", STRONG_PASSWORD),
            ("password_confirmation", STRONG_PASSWORD),
        ])
        .await
        .assert_redirect_back_with_errors(&["email"])
        .assert_guest();

    // Unauthenticated visit to `/link?code=...&callback=...&state=...` stores intended URL,
    // and registering lands straight back on `/link`!
    let keys = device_keys(&mut rng(101));
    let started = app
        .post("/api/v1/device-login")
        .json(login_request("ada-laptop", &keys.public_keys()))
        .await
        .json();
    let user_code = started["user_code"].as_str().unwrap();
    let intended_path = format!(
        "/link?code={user_code}&callback=http%3A%2F%2F127.0.0.1%3A45678%2Fcallback&state={GOOD_STATE}"
    );
    let guest_link = app.get(&intended_path).await;
    guest_link.assert_redirect_to("/login");

    let registered = app
        .post("/register")
        .with_cookies_from(&guest_link)
        .from("/register")
        .form([
            ("name", "Ada Lovelace"),
            ("handle", "ADA_Dev"),
            ("email", "ADA@Example.COM"),
            ("password", STRONG_PASSWORD),
            ("password_confirmation", STRONG_PASSWORD),
        ])
        .await;
    registered.assert_redirect_to(&intended_path);

    let ada = app::store::users::find_by_handle("ada_dev")
        .await
        .unwrap()
        .expect("registered user persisted with normalized handle");
    assert_eq!(ada.email, "ada@example.com");
    assert_eq!(ada.name, "Ada Lovelace");
    registered.assert_authenticated_as(&ada);

    // Log out, then verify duplicate handle and duplicate email are rejected cleanly.
    app.post("/logout")
        .with_cookies_from(&registered)
        .await
        .assert_redirect_to("/login");

    app.post("/register")
        .from("/register")
        .form([
            ("name", "Other Ada"),
            ("handle", "ada_dev"),
            ("email", "other@example.com"),
            ("password", STRONG_PASSWORD),
            ("password_confirmation", STRONG_PASSWORD),
        ])
        .await
        .assert_redirect_back_with_errors(&["handle"])
        .assert_guest();

    app.post("/register")
        .from("/register")
        .form([
            ("name", "Other Ada"),
            ("handle", "other_ada"),
            ("email", "ada@example.com"),
            ("password", STRONG_PASSWORD),
            ("password_confirmation", STRONG_PASSWORD),
        ])
        .await
        .assert_redirect_back_with_errors(&["email"])
        .assert_guest();
}

#[laravel::test]
async fn registration_is_rate_limited_per_ip(app: Application) {
    let ip = [198, 51, 100, 88];
    for i in 0..REGISTER_ATTEMPTS_PER_MINUTE_PER_IP {
        let handle = format!("user_{i}");
        let email = format!("user_{i}@example.com");
        app.post("/register")
            .with_ip(ip)
            .from("/register")
            .form([
                ("name", "Test User"),
                ("handle", handle.as_str()),
                ("email", email.as_str()),
                ("password", "short"),
                ("password_confirmation", "short"),
            ])
            .await
            .assert_redirect_back_with_errors(&["password"]);
    }
    app.post("/register")
        .with_ip(ip)
        .from("/register")
        .form([
            ("name", "Blocked User"),
            ("handle", "blocked_user"),
            ("email", "blocked@example.com"),
            ("password", STRONG_PASSWORD),
            ("password_confirmation", STRONG_PASSWORD),
        ])
        .await
        .assert_too_many_requests();
}

// ---------------------------------------------------------------------------------------------
// P-17/T-53: Friends CRUD & zero global user leakage
// ---------------------------------------------------------------------------------------------

#[laravel::test]
async fn strangers_never_leak_on_people_devices_activity_or_api(app: Application) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let carol_user = user("carol").await;
    let alice = enroll(&app, &alice_user, "alice-box", 1).await;
    let _bob = enroll(&app, &bob_user, "bob-box", 2).await;
    let _carol = enroll(&app, &carol_user, "carol-box", 3).await;

    // `/people` and `/friends` show ONLY Alice (never Bob or Carol).
    for path in ["/people", "/friends"] {
        let resp = app.get(path).acting_as(&alice_user).await;
        resp.assert_ok()
            .assert_inertia()
            .component("People")
            .has_count("participants", 1)
            .equals("participants.0.handle", "alice")
            .has_count("friend_ids", 0)
            .has_count("incoming_requests", 0)
            .has_count("outgoing_requests", 0);
        assert!(!resp.text().contains("bob-box") && !resp.text().contains("carol-box"));
    }

    // `/devices` shows zero peer connections for a fresh user.
    app.get("/devices")
        .acting_as(&alice_user)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Devices")
        .has_count("peers", 0);

    // `/activity` peer_names map stays empty when no events reference anyone (never dumps all users).
    let activity = app.get("/activity").acting_as(&alice_user).await;
    activity
        .assert_ok()
        .assert_inertia()
        .component("Activity")
        .equals("peer_names", json!({}));

    // `/api/v1/people` and `/api/v1/directory` return ONLY Alice.
    for path in ["/api/v1/people", "/api/v1/directory"] {
        app.get(path)
            .token(&alice.token)
            .await
            .assert_ok()
            .assert_json_count(1)
            .assert_json_path("0.handle", "alice");
    }
}

#[laravel::test]
async fn friends_lifecycle_web_and_api_and_session_scoped_visibility(app: Application) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let carol_user = user("carol").await;
    let alice = enroll(&app, &alice_user, "alice-laptop", 10).await;
    let bob = enroll(&app, &bob_user, "bob-laptop", 11).await;
    let _carol = enroll(&app, &carol_user, "carol-laptop", 12).await;

    // 1. Self-request and unknown handle fail cleanly on web and API.
    app.post("/friends/request")
        .acting_as(&alice_user)
        .from("/people")
        .form([("handle", "alice")])
        .await
        .assert_redirect_back_with_errors(&["handle"]);
    app.post("/friends/request")
        .acting_as(&alice_user)
        .from("/people")
        .form([("handle", "does_not_exist")])
        .await
        .assert_redirect_back_with_errors(&["handle"]);
    app.post("/api/v1/friends")
        .token(&alice.token)
        .json(json!({ "handle": "alice" }))
        .await
        .assert_unprocessable();
    app.post("/api/v1/friends")
        .token(&alice.token)
        .json(json!({ "handle": "ghost_user" }))
        .await
        .assert_not_found();

    // 2. Alice requests Bob by exact handle (accepting leading `@`).
    app.post("/friends/request")
        .acting_as(&alice_user)
        .from("/people")
        .form([("handle", "@BOB")])
        .await
        .assert_redirect();

    // Pending request appears in outgoing for Alice and incoming for Bob, NOT yet accepted.
    app.get("/people")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .has_count("participants", 1)
        .has_count("friend_ids", 0)
        .has_count("outgoing_requests", 1)
        .equals("outgoing_requests.0.handle", "bob");
    app.get("/people")
        .acting_as(&bob_user)
        .await
        .assert_inertia()
        .has_count("participants", 1)
        .has_count("incoming_requests", 1)
        .equals("incoming_requests.0.handle", "alice");

    // Pending request does NOT grant device-key visibility yet.
    app.get(format!("/api/v1/users/{}/devices", bob_user.public_id))
        .token(&alice.token)
        .await
        .assert_not_found();

    // 3. Bob declines via web.
    app.post("/friends/alice/decline")
        .acting_as(&bob_user)
        .from("/people")
        .await
        .assert_redirect();
    app.get("/api/v1/friends")
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count_at("friends", 0)
        .assert_json_count_at("outgoing_requests", 0);

    // 4. Alice requests Bob via API, Bob accepts via API.
    app.post("/api/v1/friends")
        .token(&alice.token)
        .json(json!({ "handle": "bob" }))
        .await
        .assert_ok()
        .assert_json_path("status", "pending");
    app.post("/api/v1/friends/alice/accept")
        .token(&bob.token)
        .await
        .assert_ok()
        .assert_json_path("status", "accepted");

    // Both now see each other on /people, /devices, /api/v1/people, /api/v1/friends (Carol still hidden!).
    app.get("/people")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .has_count("participants", 2)
        .has_count("friend_ids", 1)
        .equals("friend_ids.0", bob_user.public_id.as_str());
    app.get("/devices")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .has_count("peers", 1)
        .equals("peers.0.handle", "bob");
    app.get("/api/v1/friends")
        .token(&bob.token)
        .await
        .assert_ok()
        .assert_json_count_at("friends", 1)
        .assert_json_path("friends.0.handle", "alice");

    // 5. Alice removes Bob via API; visibility drops immediately.
    app.delete("/api/v1/friends/bob")
        .token(&alice.token)
        .await
        .assert_no_content();
    app.get("/api/v1/people")
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.handle", "alice");
    app.get(format!("/api/v1/users/{}/devices", bob_user.public_id))
        .token(&alice.token)
        .await
        .assert_not_found();

    // 6. Active shared session grants temporary visibility without friendship, then disappears on stop.
    let share = create_share(&app, &alice, ShareOptions::default(), 20).await;
    let _grant = redeem(&app, &bob, &share).await;
    app.get("/people")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .has_count("participants", 2)
        .has_count("friend_ids", 0);
    app.get("/api/v1/people")
        .token(&bob.token)
        .await
        .assert_ok()
        .assert_json_count(2);

    // Stop the session: non-friend Bob disappears again from Alice's views.
    app.post(format!("/sessions/{}/stop", share.session))
        .acting_as(&alice_user)
        .await
        .assert_redirect();
    app.get("/people")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .has_count("participants", 1)
        .equals("participants.0.handle", "alice");
}

// ---------------------------------------------------------------------------------------------
// P-17/T-51: Browser localhost callback login & open-redirect rejection
// ---------------------------------------------------------------------------------------------

#[laravel::test]
async fn link_with_valid_loopback_callback_redirects_without_leaking_tokens(app: Application) {
    let alice = user("alice").await;
    let keys = device_keys(&mut rng(30));

    let started = app
        .post("/api/v1/device-login")
        .json(login_request("alice-cli", &keys.public_keys()))
        .await
        .json();
    let user_code = started["user_code"].as_str().unwrap();
    let device_code = started["device_code"].as_str().unwrap();
    let callback = "http://127.0.0.1:49152/callback";

    // GET /link with valid callback populates callback props.
    app.get(format!(
        "/link?code={user_code}&callback=http%3A%2F%2F127.0.0.1%3A49152%2Fcallback&state={GOOD_STATE}"
    ))
    .acting_as(&alice)
    .await
    .assert_ok()
    .assert_inertia()
    .component("LinkDevice")
    .equals("prefilled_code", user_code)
    .equals("callback_url", callback)
    .equals("callback_state", GOOD_STATE);

    // POST /link approve redirects to exact loopback callback with state & status=approved (never bearer token).
    let expected_redirect = format!("{callback}?state={GOOD_STATE}&status=approved");
    let approved = app
        .post("/link")
        .acting_as(&alice)
        .form([
            ("code", user_code),
            ("decision", "approve"),
            ("callback", callback),
            ("state", GOOD_STATE),
        ])
        .await;
    approved.assert_redirect_to(&expected_redirect);
    let loc = approved.header("location").unwrap();
    assert!(!loc.contains("acdt_"));
    assert!(!loc.contains(device_code));

    // Device poll still claims the bearer token over the authenticated RFC 8628 channel.
    app.post("/api/v1/device-login/token")
        .json(json!({ "device_code": device_code }))
        .await
        .assert_ok()
        .assert_json_path("status", "approved")
        .assert_json_path("handle", "alice");

    // Inertia XHR POST /link returns 409 Conflict with X-Inertia-Location for cross-origin loopback redirect.
    let started_deny = app
        .post("/api/v1/device-login")
        .json(login_request("alice-cli-2", &keys.public_keys()))
        .await
        .json();
    let deny_code = started_deny["user_code"].as_str().unwrap();
    let ipv6_cb = "http://[::1]:54321/callback";
    let denied = app
        .post("/link")
        .acting_as(&alice)
        .header("x-inertia", "true")
        .form([
            ("code", deny_code),
            ("decision", "deny"),
            ("callback", ipv6_cb),
            ("state", GOOD_STATE),
        ])
        .await;
    denied.assert_status(409);
    assert_eq!(
        denied.header("x-inertia-location"),
        Some(format!("{ipv6_cb}?state={GOOD_STATE}&status=denied").as_str())
    );
}

#[laravel::test]
async fn link_rejects_non_loopback_and_malformed_callbacks_against_open_redirect(app: Application) {
    let alice = user("alice").await;
    let keys = device_keys(&mut rng(40));
    let started = app
        .post("/api/v1/device-login")
        .json(login_request("victim-box", &keys.public_keys()))
        .await
        .json();
    let user_code = started["user_code"].as_str().unwrap();

    let malicious_callbacks = [
        "https://evil.example/callback",
        "http://evil.example:45678/callback",
        "http://localhost:45678/callback",
        "http://127.0.0.1.evil.example:45678/callback",
        "http://127.0.0.1:45678@evil.example/callback",
        "http://127.0.0.1:45678/not-callback",
        "http://127.0.0.1:0/callback",
        "https://127.0.0.1:45678/callback",
        "javascript:alert(1)",
    ];

    for bad_cb in malicious_callbacks {
        app.get(format!(
            "/link?code={user_code}&callback={bad_cb}&state={GOOD_STATE}"
        ))
        .acting_as(&alice)
        .await
        .assert_unprocessable();

        app.post("/link")
            .acting_as(&alice)
            .form([
                ("code", user_code),
                ("decision", "approve"),
                ("callback", bad_cb),
                ("state", GOOD_STATE),
            ])
            .await
            .assert_unprocessable();
    }

    // Missing or malformed state is also rejected with 422.
    app.post("/link")
        .acting_as(&alice)
        .form([
            ("code", user_code),
            ("decision", "approve"),
            ("callback", "http://127.0.0.1:45678/callback"),
            ("state", "short"),
        ])
        .await
        .assert_unprocessable();

    // Pending device login was NEVER approved by any rejected request.
    let pending = app::store::logins::find_by_user_code(user_code)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.status, app::store::logins::PENDING);
}

#[laravel::test]
async fn activity_enforces_participant_scope_and_at_prefixed_friend_routes_work(app: Application) {
    let alice_user = user("alice").await;
    let stranger_user = app::store::users::create(
        "stranger",
        "Secret Stranger Name",
        "stranger@example.com",
        support::PASSWORD,
    )
    .await
    .unwrap();
    let alice = enroll(&app, &alice_user, "alice-box", 91).await;

    // Unrelated participant id is rejected with the exact same 422 as an unknown id (SV-21).
    app.post("/api/v1/activity")
        .token(&alice.token)
        .json(json!({
            "kind": "request_sent",
            "peer": stranger_user.public_id,
            "outcome": "sent",
            "redactions": 0,
            "duration_ms": 0,
            "at": support::now_ms(),
        }))
        .await
        .assert_unprocessable();

    // Even if a fabricated row existed in the DB, /activity never discloses unrelated display names.
    let now = i64::try_from(support::now_ms()).unwrap();
    let alice_uid = alice_user.id;
    let alice_dpk = alice.device_pk;
    let stranger_uid = stranger_user.id;
    laravel::db::query!(
        "INSERT INTO activity (user_id, device_id, kind, peer_user_id, outcome, redactions, duration_ms, at) \
         VALUES ({alice_uid}, {alice_dpk}, 'request_sent', {stranger_uid}, 'sent', 0, 0, {now})"
    )
    .insert()
    .await
    .unwrap();
    let page = app.get("/activity").acting_as(&alice_user).await;
    page.assert_ok();
    assert!(
        !page.text().contains("Secret Stranger Name"),
        "activity page leaked unrelated participant display name"
    );

    // `@`-prefixed friend routes work cleanly (supporting legacy handles safely, SV-26).
    let bob_user = user("bob.dev").await;
    app.post("/friends/request")
        .acting_as(&alice_user)
        .form([("handle", "bob.dev")])
        .await
        .assert_redirect();
    app.post("/friends/@alice/accept")
        .acting_as(&bob_user)
        .await
        .assert_redirect();
    app.post("/friends/@bob.dev/remove")
        .acting_as(&alice_user)
        .await
        .assert_redirect();
}
