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
        .equals("default_answering_mode", "live_read_only")
        .equals("allow_own_computer_actions", false)
        .missing("pending_account_policy_request");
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

#[laravel::test]
async fn login_throttle_canonicalizes_identity_and_enforces_independent_ip_bucket(
    app: Application,
) {
    let _alice = user("alice").await;
    let _bob = user("bob").await;

    // 5 failed attempts using 5 distinct spellings/aliases of Alice's account all share one bucket.
    let aliases = [
        "alice",
        " ALICE ",
        "alice@example.com",
        " Alice@Example.COM ",
        "  alice  ",
    ];
    for alias in aliases {
        app.post("/login")
            .with_ip([198, 51, 100, 10])
            .from("/login")
            .form([("email", alias), ("password", "wrong password")])
            .await
            .assert_redirect_back_with_errors(&["email"]);
    }
    // 6th attempt — even with a different alias and the right password — is throttled (429).
    app.post("/login")
        .with_ip([198, 51, 100, 10])
        .from("/login")
        .form([("email", "ALICE@EXAMPLE.COM"), ("password", PASSWORD)])
        .await
        .assert_too_many_requests();

    // Independent source-IP bucket: spraying 20 different unknown accounts from one IP throttles it.
    let spray_ip = [198, 51, 100, 20];
    for i in 0..app::domain::limits::LOGIN_ATTEMPTS_PER_MINUTE_PER_IP {
        let email = format!("ghost-{i}@example.com");
        app.post("/login")
            .with_ip(spray_ip)
            .from("/login")
            .form([("email", email.as_str()), ("password", "wrong password")])
            .await
            .assert_redirect_back_with_errors(&["email"]);
    }
    // 21st attempt from the same IP — even for a valid account — is blocked by the IP bucket.
    app.post("/login")
        .with_ip(spray_ip)
        .from("/login")
        .form([("email", "bob"), ("password", PASSWORD)])
        .await
        .assert_too_many_requests();

    // A different IP can still log in as Bob cleanly.
    app.post("/login")
        .with_ip([198, 51, 100, 30])
        .form([("email", "bob"), ("password", PASSWORD)])
        .await
        .assert_redirect_to("/");
}

#[laravel::test]
async fn sessions_endpoints_batch_queries_without_n_plus_1(app: Application) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice_laptop = enroll(&app, &alice_user, "alice-laptop", 1).await;
    let alice_desktop = enroll(&app, &alice_user, "alice-desktop", 2).await;
    let bob = enroll(&app, &bob_user, "bob-laptop", 3).await;

    // Start with 1 session (with 1 active grant + 1 pending widening request).
    let s1 = create_share(
        &app,
        &alice_laptop,
        ShareOptions {
            mode: agentchat_protocol::AnsweringMode::AskMeFirst,
            ..ShareOptions::default()
        },
        10,
    )
    .await;
    let _g1 = support::redeem(&app, &bob, &s1).await;
    app.post(format!("/sessions/{}/mode", s1.session))
        .acting_as(&alice_user)
        .form([("mode", "shared_context_only")])
        .await
        .assert_redirect();

    let count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&count);
    laravel::db::default_connection().unwrap().listen(move |_| {
        counter.fetch_add(1, Ordering::Relaxed);
    });

    count.store(0, Ordering::Relaxed);
    app.get("/api/v1/sessions")
        .token(&alice_laptop.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.active_grants", 1)
        .assert_json_path("0.device_name", "alice-laptop")
        .assert_json_path("0.pending_widening_request.kind", "widen_answering_mode");
    let api_queries_for_one = count.load(Ordering::Relaxed);

    count.store(0, Ordering::Relaxed);
    app.get("/sessions")
        .acting_as(&alice_user)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Sessions")
        .has_count("sessions", 1);
    let web_queries_for_one = count.load(Ordering::Relaxed);

    // Add 5 more sessions across both devices (4 on laptop, 1 on desktop), each with a grant & widening.
    for i in 0u8..5 {
        let owner = if i < 4 { &alice_laptop } else { &alice_desktop };
        let share = create_share(
            &app,
            owner,
            ShareOptions {
                mode: agentchat_protocol::AnsweringMode::AskMeFirst,
                ..ShareOptions::default()
            },
            20 + i,
        )
        .await;
        let _grant = support::redeem(&app, &bob, &share).await;
        app.post(format!("/sessions/{}/mode", share.session))
            .acting_as(&alice_user)
            .form([("mode", "shared_context_only")])
            .await
            .assert_redirect();
    }

    count.store(0, Ordering::Relaxed);
    let api_many = app.get("/api/v1/sessions").token(&alice_laptop.token).await;
    api_many.assert_ok().assert_json_count(5);
    let api_queries_for_five = count.load(Ordering::Relaxed);
    assert_eq!(
        api_queries_for_five, api_queries_for_one,
        "GET /api/v1/sessions must execute a constant number of queries (no N+1)"
    );
    let items = api_many.json();
    for idx in 0..5 {
        assert_eq!(items[idx]["device_name"], "alice-laptop");
        assert_eq!(items[idx]["active_grants"], 1);
        assert_eq!(
            items[idx]["pending_widening_request"]["kind"],
            "widen_answering_mode"
        );
    }

    count.store(0, Ordering::Relaxed);
    app.get("/sessions")
        .acting_as(&alice_user)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Sessions")
        .has_count("sessions", 6)
        // The map orders rows by group, traffic, and recency (not creation order), so locate the
        // desktop session by device instead of by index.
        .satisfies("sessions", |sessions: Vec<serde_json::Value>| {
            let desktop: Vec<_> = sessions
                .iter()
                .filter(|s| s["device_name"] == "alice-desktop")
                .collect();
            desktop.len() == 1
                && desktop[0]["active_grants"] == 1
                && desktop[0]["pending_widening_request"]["kind"] == "widen_answering_mode"
        });
    let web_queries_for_six = count.load(Ordering::Relaxed);
    assert_eq!(
        web_queries_for_six, web_queries_for_one,
        "GET /sessions must execute a constant number of queries (no N+1)"
    );
}

#[laravel::test]
async fn stopping_session_and_revoking_device_close_shares_grants_and_lan_presence(
    app: Application,
) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice_laptop = enroll(&app, &alice_user, "alice-laptop", 10).await;
    let alice_desktop = enroll(&app, &alice_user, "alice-desktop", 11).await;
    let bob = enroll(&app, &bob_user, "bob-laptop", 12).await;

    // Publish LAN presence on Alice's desktop.
    app.put("/api/v1/presence")
        .token(&alice_desktop.token)
        .json(json!({
            "transport_key": agentchat_protocol::B64(vec![0x42; 32]),
            "direct_candidates": ["192.168.1.50:7777"],
        }))
        .await
        .assert_no_content();

    // 1. Share from laptop, redeem by Bob -> Bob sees Alice's desktop presence.
    let share1 = create_share(&app, &alice_laptop, ShareOptions::default(), 13).await;
    let _grant1 = support::redeem(&app, &bob, &share1).await;
    app.get("/api/v1/presence")
        .token(&bob.token)
        .await
        .assert_ok()
        .assert_json_count(1);

    // Stopping the session via device API revokes open shares/grants and hides LAN presence.
    app.delete(format!("/api/v1/sessions/{}", share1.session))
        .token(&alice_laptop.token)
        .await
        .assert_no_content();
    app.get("/api/v1/presence")
        .token(&bob.token)
        .await
        .assert_ok()
        .assert_json_count(0);

    // 2. Share a second session from laptop, redeem by Bob, then revoke alice_laptop.
    let share2 = create_share(&app, &alice_laptop, ShareOptions::default(), 14).await;
    let _grant2 = support::redeem(&app, &bob, &share2).await;
    app.get("/api/v1/presence")
        .token(&bob.token)
        .await
        .assert_ok()
        .assert_json_count(1);

    app.post(format!("/devices/{}/revoke", alice_laptop.id))
        .acting_as(&alice_user)
        .await
        .assert_redirect();

    // Revoking alice_laptop stops its sessions, closes its share descriptors, and revokes Bob's
    // visibility into alice_desktop's LAN presence.
    app.get("/sessions")
        .acting_as(&alice_user)
        .await
        .assert_ok()
        .assert_inertia()
        .has_count("sessions", 0);
    app.get(format!("/api/v1/s/{}/descriptor", share2.id))
        .await
        .assert_not_found();
    app.get("/api/v1/presence")
        .token(&bob.token)
        .await
        .assert_ok()
        .assert_json_count(0);
}

#[laravel::test]
async fn settings_page_persists_changes_across_reloads(app: Application) {
    let alice = user("alice").await;

    app.get("/settings")
        .acting_as(&alice)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Settings")
        .equals("default_answering_mode", "live_read_only")
        .equals("allow_own_computer_actions", false)
        .equals("notifications_enabled", true)
        .equals("tray_count_enabled", true)
        .equals("start_at_login", true);

    app.post("/settings")
        .acting_as(&alice)
        .from("/settings")
        .json(json!({
            "default_answering_mode": "shared_context_only",
            "notifications_enabled": false,
            "tray_count_enabled": true,
            "start_at_login": false,
            // Not a field of the general settings form: Law L8 keeps it on its own flow.
            "allow_own_computer_actions": true,
        }))
        .await
        .assert_redirect();

    app.get("/settings")
        .acting_as(&alice)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Settings")
        .equals("default_answering_mode", "shared_context_only")
        .equals("allow_own_computer_actions", false)
        .equals("notifications_enabled", false)
        .equals("tray_count_enabled", true)
        .equals("start_at_login", false);
}

#[laravel::test]
async fn settings_password_change_verifies_current_and_updates(app: Application) {
    let alice = user("alice-pw").await;

    // Wrong current password is rejected with a validation error.
    app.post("/settings/password")
        .acting_as(&alice)
        .from("/settings")
        .json(json!({
            "current_password": "wrong-password-1234",
            "new_password": "new-secure-password-1234",
            "new_password_confirmation": "new-secure-password-1234",
        }))
        .await
        .assert_unprocessable();

    // Short new password is rejected.
    app.post("/settings/password")
        .acting_as(&alice)
        .from("/settings")
        .json(json!({
            "current_password": support::PASSWORD,
            "new_password": "short",
            "new_password_confirmation": "short",
        }))
        .await
        .assert_unprocessable();

    // Valid current password + valid confirmation updates the hash.
    app.post("/settings/password")
        .acting_as(&alice)
        .from("/settings")
        .json(json!({
            "current_password": support::PASSWORD,
            "new_password": "brand-new-passphrase-2026",
            "new_password_confirmation": "brand-new-passphrase-2026",
        }))
        .await
        .assert_redirect();

    // Old password no longer verifies; new password verifies.
    let reloaded = app::store::users::find(alice.id).await.unwrap().unwrap();
    assert!(!laravel::hash::check(support::PASSWORD, reloaded.password.as_str()).await);
    assert!(laravel::hash::check("brand-new-passphrase-2026", reloaded.password.as_str()).await);
}
