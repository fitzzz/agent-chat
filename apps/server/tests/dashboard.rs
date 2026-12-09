//! Dashboard (Inertia) pages: sign-in, and every page renders its contract DTO props.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use laravel::testing::prelude::*;
use serde_json::json;
use support::{PASSWORD, ShareOptions, create_share, enroll, pair, user};

#[laravel::test]
async fn sign_in_by_email_or_handle_and_out(app: Application) {
    let alice = user("alice").await;
    app.get("/").await.assert_redirect_to("/login");
    app.get("/login").await.assert_inertia().component("Login");

    app.post("/login")
        .from("/login")
        .form([
            ("email", "alice@example.com"),
            ("password", "wrong password"),
        ])
        .await
        .assert_redirect_back_with_errors(&["email"])
        .assert_guest();
    let response = app
        .post("/login")
        .form([("email", "ALICE@example.com"), ("password", PASSWORD)])
        .await;
    response
        .assert_redirect_to("/")
        .assert_authenticated_as(&alice);
    app.post("/login")
        .form([("email", "alice"), ("password", PASSWORD)])
        .await
        .assert_authenticated_as(&alice);
    app.post("/logout")
        .acting_as(&alice)
        .await
        .assert_redirect_to("/login")
        .assert_guest();
}

#[laravel::test]
async fn every_page_renders_its_contract_props(app: Application) {
    let p = pair(&app).await;
    let alice = app::store::users::find(p.alice.user_pk)
        .await
        .unwrap()
        .unwrap();
    app.post("/api/v1/activity")
        .token(&p.alice.token)
        .json(json!({
            "kind": "held_for_owner",
            "peer": p.bob.participant,
            "shared_session": p.share.session,
            "answering_mode": "shared_context_only",
            "outcome": "held",
            "redactions": 2,
            "duration_ms": 1500,
            "at": support::now_ms(),
        }))
        .await
        .assert_no_content();

    app.get("/")
        .acting_as(&alice)
        .await
        .assert_inertia()
        .component("Dashboard")
        .equals("user_handle", "alice")
        .equals("active_sessions", 1)
        .equals("online_devices", 1)
        .equals("pending_setting_requests", 0)
        .equals("recent_activity.0.kind", "held_for_owner")
        .equals("recent_activity.0.redactions", 2)
        .equals("recent_activity.0.peer", p.bob.participant.as_str())
        .equals("app_name", "Agent Chat")
        .equals("insecure_http_warning", false);

    app.get("/people")
        .acting_as(&alice)
        .await
        .assert_inertia()
        .component("People")
        .has_count("participants", 2)
        .missing("participants.0.email");

    app.get("/sessions")
        .acting_as(&alice)
        .await
        .assert_inertia()
        .component("Sessions")
        .has_count("sessions", 1)
        .equals("sessions.0.id", p.share.session.as_str())
        .equals("sessions.0.active_grants", 1)
        .equals("sessions.0.device_name", "alice-laptop");

    app.get("/activity")
        .acting_as(&alice)
        .await
        .assert_inertia()
        .component("Activity")
        .has_count("events", 1);

    app.get("/devices")
        .acting_as(&alice)
        .await
        .assert_inertia()
        .component("Devices")
        .has_count("devices", 1)
        .equals("devices.0.name", "alice-laptop");

    app.get("/install")
        .acting_as(&alice)
        .await
        .assert_inertia()
        .component("Install")
        .equals("server_url", "https://chat.test")
        .has_count("install_commands", 3);

    app.get("/settings")
        .acting_as(&alice)
        .await
        .assert_inertia()
        .component("Settings")
        .equals("default_answering_mode", "ask_me_first");
}

#[laravel::test]
async fn stopping_a_share_from_the_dashboard_closes_grantee_requests(app: Application) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let bob = enroll(&app, &bob_user, "laptop", 2).await;
    let share = create_share(&app, &alice, ShareOptions::default(), 3).await;
    let grant = support::redeem(&app, &bob, &share).await;
    app.post(format!("/sessions/{}/stop", share.session))
        .acting_as(&alice_user)
        .await
        .assert_redirect();
    let (_, sealed) = support::seal(&bob, &alice, &grant, b"x", 60, 4);
    let outcome = support::post_envelope(&app, &bob, &sealed).await;
    assert_eq!(outcome["code"], "unavailable");
    app.get("/api/v1/sessions")
        .token(&alice.token)
        .await
        .assert_json_count(0);
}
