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
    app.get("/")
        .await
        .assert_ok()
        .assert_see("Connect your team's agents in the same conversation.");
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
        .has_count("install_commands", 1);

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
    // 6th attempt - even with a different alias and the right password - is throttled (429).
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
    // 21st attempt from the same IP - even for a valid account - is blocked by the IP bucket.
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

/// Pairs `device`'s own session `S_B` back to `grant` (`POST /api/v1/grants/{grant}/connect`).
async fn connect_paired(
    app: &Application,
    device: &support::TestDevice,
    grant: &agentchat_protocol::GrantId,
    seed: u8,
    title: &str,
    runs_in: &str,
) -> agentchat_protocol::SharedSessionId {
    let session = agentchat_protocol::SharedSessionId::from_timestamp_and_random(
        support::now_ms(),
        support::random10(&mut support::rng(seed)),
    );
    app.post(format!("/api/v1/grants/{grant}/connect"))
        .token(&device.token)
        .json(json!({
            "grantee_shared_session": session,
            "title": title,
            "runs_in": runs_in,
            "answering_mode": "live_read_only",
            "wakes_by_itself": true,
        }))
        .await
        .assert_no_content();
    session
}

async fn record(
    app: &Application,
    device: &support::TestDevice,
    session: &agentchat_protocol::SharedSessionId,
    times: usize,
) {
    for _ in 0..times {
        app.post("/api/v1/activity")
            .token(&device.token)
            .json(json!({
                "kind": "request_sent",
                "shared_session": session,
                "answering_mode": "live_read_only",
                "outcome": "answered",
                "redactions": 0,
                "duration_ms": 10,
                "at": support::now_ms(),
            }))
            .await
            .assert_no_content();
    }
}

#[laravel::test]
async fn map_groups_rows_by_own_computer_and_recipient_and_carries_paired_session_runs_in(
    app: Application,
) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let fitz = user("fitz").await;
    let lum = user("lum").await;
    let threadripper = enroll(&app, &fitz, "workstation", 1).await;
    let office = enroll(&app, &fitz, "office-pc", 2).await;
    let lum_laptop = enroll(&app, &lum, "lum-laptop", 3).await;

    // One tunnel to Lum first, to measure the query count of a one-row map.
    let lum_one = create_share(&app, &threadripper, ShareOptions::default(), 10).await;
    let grant = support::redeem(&app, &lum_laptop, &lum_one).await;
    connect_paired(
        &app,
        &lum_laptop,
        &grant,
        40,
        "Nexus (Lum)",
        "Codex in T3 Code",
    )
    .await;
    record(&app, &threadripper, &lum_one.session, 3).await;

    let count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&count);
    laravel::db::default_connection().unwrap().listen(move |_| {
        counter.fetch_add(1, Ordering::Relaxed);
    });
    count.store(0, Ordering::Relaxed);
    app.get("/").acting_as(&fitz).await.assert_ok();
    let queries_for_one = count.load(Ordering::Relaxed);

    // A busier tunnel to Fitz's office computer is created between Lum's two rows, plus a quiet
    // second Lum row and a link nobody joined.
    let office_one = create_share(&app, &threadripper, ShareOptions::default(), 11).await;
    let grant = support::redeem(&app, &office, &office_one).await;
    let office_one_b = connect_paired(
        &app,
        &office,
        &grant,
        41,
        "Office one",
        "Antigravity in Herdr",
    )
    .await;
    record(&app, &threadripper, &office_one.session, 5).await;

    let lum_two = create_share(&app, &threadripper, ShareOptions::default(), 12).await;
    let grant = support::redeem(&app, &lum_laptop, &lum_two).await;
    connect_paired(
        &app,
        &lum_laptop,
        &grant,
        42,
        "Docs (Lum)",
        "Antigravity in Paseo",
    )
    .await;

    let office_two = create_share(&app, &threadripper, ShareOptions::default(), 13).await;
    let grant = support::redeem(&app, &office, &office_two).await;
    let office_two_b = connect_paired(&app, &office, &grant, 43, "Office two", "Codex").await;
    record(&app, &office, &office_two_b, 1).await;

    let waiting = create_share(&app, &threadripper, ShareOptions::default(), 14).await;

    count.store(0, Ordering::Relaxed);
    let response = app.get("/").acting_as(&fitz).await;
    let queries_for_many = count.load(Ordering::Relaxed);
    assert_eq!(
        queries_for_many, queries_for_one,
        "the map's paired-session metadata must load in a constant number of queries (no N+1)"
    );

    let lum_meta = |id: &agentchat_protocol::SharedSessionId| format!("session_meta.{id}");
    response
        .assert_inertia()
        .component("Dashboard")
        .has_count("sessions", 7)
        // Grouped by the computer hosting the session first (the threadripper's busiest row
        // outranks the office's), then within each computer: teammates (Lum's rows contiguous),
        // own computers, waiting.
        .equals("sessions.0.id", lum_one.session.as_str())
        .equals("sessions.1.id", lum_two.session.as_str())
        .equals("sessions.2.id", office_one.session.as_str())
        .equals("sessions.3.id", office_two.session.as_str())
        .equals("sessions.4.id", waiting.session.as_str())
        .equals("sessions.5.id", office_two_b.as_str())
        .equals("sessions.6.id", office_one_b.as_str())
        .equals("sessions.0.device_name", "workstation")
        .equals("sessions.5.device_name", "office-pc")
        // Both computers just talked to the server, so both host nodes read Online.
        .equals(
            format!("{}.device_online", lum_meta(&lum_one.session)).as_str(),
            true,
        )
        .equals(
            format!("{}.device_online", lum_meta(&office_two_b)).as_str(),
            true,
        )
        // Owner side reads the grantee's paired session title and runs_in.
        .equals(
            format!("{}.peers.0.session_title", lum_meta(&lum_one.session)).as_str(),
            "Nexus (Lum)",
        )
        .equals(
            format!("{}.peers.0.session_runs_in", lum_meta(&lum_one.session)).as_str(),
            "Codex in T3 Code",
        )
        .equals(
            format!("{}.peers.0.session_runs_in", lum_meta(&lum_two.session)).as_str(),
            "Antigravity in Paseo",
        )
        .equals(
            format!("{}.peers.0.session_runs_in", lum_meta(&office_one.session)).as_str(),
            "Antigravity in Herdr",
        )
        // Grantee side reads the owner session's title and runs_in.
        .equals(
            format!("{}.peers.0.session_title", lum_meta(&office_one_b)).as_str(),
            "Billing API refactor",
        )
        .equals(
            format!("{}.peers.0.session_runs_in", lum_meta(&office_one_b)).as_str(),
            "claude-code",
        )
        .equals(
            format!("{}.peers.0.device_name", lum_meta(&office_one_b)).as_str(),
            "workstation",
        )
        // A link nobody joined has no peer (and so no paired session fields).
        .has_count(format!("{}.peers", lum_meta(&waiting.session)).as_str(), 0);
}

#[laravel::test]
async fn stopped_sessions_move_to_inactive_with_zero_n_plus_1_and_reappear_when_reshared(
    app: Application,
) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let fitz = user("fitz-inactive").await;
    let lum = user("lum-inactive").await;
    let threadripper = enroll(&app, &fitz, "workstation", 50).await;
    let lum_laptop = enroll(&app, &lum, "lum-laptop", 51).await;

    // 1 active session + 1 stopped session (with paired peer + traffic) to baseline query count.
    let active_share = create_share(
        &app,
        &threadripper,
        ShareOptions {
            label: "Active workspace",
            ..ShareOptions::default()
        },
        60,
    )
    .await;
    let stopped_one = create_share(
        &app,
        &threadripper,
        ShareOptions {
            label: "Closed API session",
            ..ShareOptions::default()
        },
        61,
    )
    .await;
    let grant = support::redeem(&app, &lum_laptop, &stopped_one).await;
    connect_paired(
        &app,
        &lum_laptop,
        &grant,
        70,
        "Lum API review",
        "Codex in T3 Code",
    )
    .await;
    record(&app, &threadripper, &stopped_one.session, 2).await;
    app.delete(format!("/api/v1/sessions/{}", stopped_one.session))
        .token(&threadripper.token)
        .await
        .assert_no_content();

    let count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&count);
    laravel::db::default_connection().unwrap().listen(move |_| {
        counter.fetch_add(1, Ordering::Relaxed);
    });

    count.store(0, Ordering::Relaxed);
    app.get("/sessions")
        .acting_as(&fitz)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Sessions")
        .has_count("sessions", 1)
        .equals("sessions.0.id", active_share.session.as_str())
        .has_count("inactive_sessions", 1)
        .equals("inactive_sessions.0.id", stopped_one.session.as_str())
        .equals("inactive_sessions.0.title", "Billing API refactor")
        .equals("inactive_sessions.0.device_name", "workstation")
        .equals("inactive_sessions.0.sent_count", 2)
        .equals("inactive_sessions.0.received_count", 0)
        .equals("inactive_sessions.0.peers.0.display_name", "Lum-inactive")
        .equals("inactive_sessions.0.peers.0.device_name", "lum-laptop")
        .equals(
            "inactive_sessions.0.peers.0.session_runs_in",
            "Codex in T3 Code",
        );
    let queries_for_one_inactive = count.load(Ordering::Relaxed);

    // Add 4 more stopped sessions -> query count must stay strictly constant (zero N+1).
    for i in 0u8..4 {
        let extra = create_share(
            &app,
            &threadripper,
            ShareOptions {
                label: "Extra closed session",
                ..ShareOptions::default()
            },
            80 + i,
        )
        .await;
        let g = support::redeem(&app, &lum_laptop, &extra).await;
        connect_paired(&app, &lum_laptop, &g, 90 + i, "Lum extra", "Claude Code").await;
        app.delete(format!("/api/v1/sessions/{}", extra.session))
            .token(&threadripper.token)
            .await
            .assert_no_content();
    }

    count.store(0, Ordering::Relaxed);
    app.get("/sessions")
        .acting_as(&fitz)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Sessions")
        .has_count("sessions", 1)
        .has_count("inactive_sessions", 5);
    let queries_for_five_inactive = count.load(Ordering::Relaxed);
    assert_eq!(
        queries_for_five_inactive, queries_for_one_inactive,
        "GET /sessions with inactive sessions must execute a constant number of queries (no N+1)"
    );

    // Dashboard (`/`) also reports active_sessions = 1, live sessions = 1, inactive_sessions = 5.
    app.get("/")
        .acting_as(&fitz)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Dashboard")
        .equals("active_sessions", 1)
        .has_count("sessions", 1)
        .has_count("inactive_sessions", 5);

    // Re-sharing the stopped session resets `stopped_at = NULL`, moving it back to live `sessions`.
    app.post("/api/v1/shares")
        .token(&threadripper.token)
        .json(json!({
            "shared_session": stopped_one.session,
            "title": "Closed API session (resumed)",
            "runs_in": "Claude Code in Paseo",
            "answering_mode": "live_read_only",
            "sealed_descriptor": agentchat_protocol::B64(vec![0x55; 40]),
            "redeem_verifier": agentchat_protocol::B64(vec![0x66; 32]),
            "max_redemptions": 10,
            "expires_at": support::now_ms() + 3_600_000,
            "public_meta": { "harness": "Claude Code in Paseo", "wakes_by_itself": true },
        }))
        .await
        .assert_created();

    app.get("/sessions")
        .acting_as(&fitz)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Sessions")
        .has_count("sessions", 2)
        .has_count("inactive_sessions", 4);
}

#[laravel::test]
async fn flash_status_password_bounds_composite_connectors_and_linking_correlation(
    app: Application,
) {
    let alice = user("alice").await;
    let alice_dev = enroll(&app, &alice, "alice-box", 70).await;

    // 1. Redirect flash status is shared into Inertia props once and clears on next visit (SV-25).
    let saved = app
        .post("/settings")
        .acting_as(&alice)
        .from("/settings")
        .json(json!({ "default_answering_mode": "ask_me_first" }))
        .await;
    saved
        .assert_redirect()
        .assert_session_has("status", "Settings saved.");
    let followed = app
        .get("/settings")
        .acting_as(&alice)
        .with_cookies_from(&saved)
        .await;
    followed
        .assert_ok()
        .assert_inertia()
        .equals("flash.status", "Settings saved.");
    // Next visit in the same session clears the one-shot flash status.
    app.get("/settings")
        .acting_as(&alice)
        .with_cookies_from(&followed)
        .await
        .assert_ok()
        .assert_inertia()
        .equals("flash", serde_json::Value::Null);

    // 2. Password ceiling enforces bcrypt's 72-byte limit including multibyte UTF-8 (SV-27).
    let ok_72 = "a".repeat(72);
    let too_long_73 = "a".repeat(73);
    let too_long_utf8 = "\u{1F600}".repeat(19); // 19 chars, 76 bytes
    for bad in [&too_long_73, &too_long_utf8] {
        app.post("/settings/password")
            .acting_as(&alice)
            .from("/settings")
            .form([
                ("current_password", PASSWORD),
                ("new_password", bad.as_str()),
                ("new_password_confirmation", bad.as_str()),
            ])
            .await
            .assert_redirect_back_with_errors(&["new_password"]);
    }
    app.post("/settings/password")
        .acting_as(&alice)
        .from("/settings")
        .form([
            ("current_password", PASSWORD),
            ("new_password", ok_72.as_str()),
            ("new_password_confirmation", ok_72.as_str()),
        ])
        .await
        .assert_redirect()
        .assert_session_has("status", "Password updated.");

    // 3. users::create enforces valid email and dispatches login by identifier syntax (SV-67).
    assert!(
        app::store::users::create("bob", "Bob", "alice", PASSWORD)
            .await
            .is_err()
    );
    assert!(
        app::store::users::create("bob", "Bob", "", PASSWORD)
            .await
            .is_err()
    );
    assert!(
        app::store::users::create(".", "Dot", "dot@example.com", PASSWORD)
            .await
            .is_err()
    );
    assert!(
        app::store::users::create("..", "DotDot", "dotdot@example.com", PASSWORD)
            .await
            .is_err()
    );

    // 4. Connector catalog matches composite `"Codex in Herdr"` labels (SV-49).
    let (mut body, _) = support::share_request(&alice_dev, &ShareOptions::default(), 71);
    body["runs_in"] = json!("Codex in Herdr");
    app.post("/api/v1/shares")
        .token(&alice_dev.token)
        .json(body)
        .await
        .assert_created();
    let devices_page = app.get("/devices").acting_as(&alice).await;
    devices_page.assert_ok().assert_inertia().satisfies(
        "connectors",
        |connectors: Vec<serde_json::Value>| {
            connectors
                .iter()
                .any(|c| c["id"] == "codex" && c["enabled"] == true)
                && connectors
                    .iter()
                    .any(|c| c["id"] == "herdr" && c["enabled"] == true)
        },
    );

    // 5. Manual link approval correlates a device even if it finished minting BEFORE /devices loads (SV-48).
    let keys = support::device_keys(&mut support::rng(72));
    let start = app
        .post("/api/v1/device-login")
        .json(support::login_request("fast-box", &keys.public_keys()))
        .await
        .json();
    let user_code = start["user_code"].as_str().unwrap().to_owned();
    let device_code = start["device_code"].as_str().unwrap().to_owned();
    let approved = app
        .post("/link")
        .acting_as(&alice)
        .form([("code", user_code.as_str()), ("decision", "approve")])
        .await;
    approved.assert_redirect_to("/devices?linking=1");
    // Device finishes polling BEFORE browser fetches /devices?linking=1!
    let poll = app
        .post("/api/v1/device-login/token")
        .json(json!({ "device_code": device_code }))
        .await
        .json();
    let minted_id = poll["device"].as_str().unwrap().to_owned();
    app.get("/devices?linking=1")
        .acting_as(&alice)
        .with_cookies_from(&approved)
        .await
        .assert_ok()
        .assert_inertia()
        .equals("linking_device_id", minted_id.as_str());
}

#[laravel::test]
async fn group_chat_dashboard_props_are_symmetric_isolated_from_non_group_and_zero_n_plus_1(
    app: Application,
) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let fitz_user = user("fitz").await;
    let kris_user = user("kris").await;
    let lum_user = user("lum").await;
    let fitz = enroll(&app, &fitz_user, "fitz-threadripper", 80).await;
    let kris = enroll(&app, &kris_user, "kris-laptop", 81).await;
    let lum = enroll(&app, &lum_user, "lum-laptop", 82).await;

    // Helper to create a group-capable share (`group: true`).
    let create_group_share = |seed: u8, title: &str| {
        let (mut body, share) = support::share_request(
            &fitz,
            &ShareOptions {
                max_redemptions: 100,
                ..ShareOptions::default()
            },
            seed,
        );
        body["group"] = json!(true);
        body["title"] = json!(title);
        (body, share)
    };

    // 1. Group chat: Fitz, Kris, and Lum all join and connect their sessions.
    let (body, mut grp_share) = create_group_share(83, "Business Automation Plan");
    let res = app
        .post("/api/v1/shares")
        .token(&fitz.token)
        .json(body)
        .await;
    res.assert_created();
    grp_share.record = res.json();
    let g_kris = support::redeem(&app, &kris, &grp_share).await;
    let g_lum = support::redeem(&app, &lum, &grp_share).await;
    let s_kris = connect_paired(
        &app,
        &kris,
        &g_kris,
        84,
        "Kris Automation",
        "Codex in Herdr",
    )
    .await;
    let s_lum = connect_paired(
        &app,
        &lum,
        &g_lum,
        85,
        "Lum Automation",
        "Antigravity in Paseo",
    )
    .await;

    // 2. Legacy multi-guest share (`group: false`): Kris and Lum MUST stay isolated on the map!
    let ng_share = create_share(
        &app,
        &fitz,
        ShareOptions {
            max_redemptions: 10,
            ..ShareOptions::default()
        },
        86,
    )
    .await;
    let ng_kris = support::redeem(&app, &kris, &ng_share).await;
    let ng_lum = support::redeem(&app, &lum, &ng_share).await;
    let s_kris_ng = connect_paired(&app, &kris, &ng_kris, 87, "Kris 1:1", "Claude Code").await;
    let _s_lum_ng = connect_paired(&app, &lum, &ng_lum, 88, "Lum 1:1", "Codex").await;

    // Fitz (host) sees group=true, member_count=3, Kris+Lum with role="member";
    // non-group session has group=false, member_count=0, and NO role.
    let fitz_grp_meta = format!("session_meta.{}", grp_share.session);
    let fitz_ng_meta = format!("session_meta.{}", ng_share.session);
    app.get("/")
        .acting_as(&fitz_user)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Dashboard")
        .equals(format!("{fitz_grp_meta}.group").as_str(), true)
        .equals(format!("{fitz_grp_meta}.member_count").as_str(), 3)
        .has_count(format!("{fitz_grp_meta}.peers").as_str(), 2)
        .equals(
            format!("{fitz_grp_meta}.peers.0.display_name").as_str(),
            "Kris",
        )
        .equals(format!("{fitz_grp_meta}.peers.0.role").as_str(), "member")
        .equals(
            format!("{fitz_grp_meta}.peers.1.display_name").as_str(),
            "Lum",
        )
        .equals(format!("{fitz_grp_meta}.peers.1.role").as_str(), "member")
        .equals(format!("{fitz_ng_meta}.group").as_str(), false)
        .equals(format!("{fitz_ng_meta}.member_count").as_str(), 0)
        .missing(format!("{fitz_ng_meta}.peers.0.role").as_str());

    // Kris (guest) sees Fitz (role="host") FIRST and Lum (role="member") SECOND on the group;
    // on the non-group session Kris sees ONLY Fitz with NO role and ZERO Lum visibility!
    let kris_grp_meta = format!("session_meta.{s_kris}");
    let kris_ng_meta = format!("session_meta.{s_kris_ng}");
    app.get("/")
        .acting_as(&kris_user)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Dashboard")
        .equals(format!("{kris_grp_meta}.group").as_str(), true)
        .equals(format!("{kris_grp_meta}.member_count").as_str(), 3)
        .has_count(format!("{kris_grp_meta}.peers").as_str(), 2)
        .equals(
            format!("{kris_grp_meta}.peers.0.display_name").as_str(),
            "Fitz",
        )
        .equals(format!("{kris_grp_meta}.peers.0.role").as_str(), "host")
        .equals(
            format!("{kris_grp_meta}.peers.1.display_name").as_str(),
            "Lum",
        )
        .equals(format!("{kris_grp_meta}.peers.1.role").as_str(), "member")
        .equals(
            format!("{kris_grp_meta}.peers.1.session_runs_in").as_str(),
            "Antigravity in Paseo",
        )
        .equals(format!("{kris_ng_meta}.group").as_str(), false)
        .equals(format!("{kris_ng_meta}.member_count").as_str(), 0)
        .has_count(format!("{kris_ng_meta}.peers").as_str(), 1)
        .equals(
            format!("{kris_ng_meta}.peers.0.display_name").as_str(),
            "Fitz",
        )
        .missing(format!("{kris_ng_meta}.peers.0.role").as_str());

    // Lum (guest) sees Fitz (role="host") and Kris (role="member") symmetrically.
    let lum_grp_meta = format!("session_meta.{s_lum}");
    app.get("/")
        .acting_as(&lum_user)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Dashboard")
        .equals(format!("{lum_grp_meta}.group").as_str(), true)
        .equals(format!("{lum_grp_meta}.member_count").as_str(), 3)
        .has_count(format!("{lum_grp_meta}.peers").as_str(), 2)
        .equals(
            format!("{lum_grp_meta}.peers.0.display_name").as_str(),
            "Fitz",
        )
        .equals(format!("{lum_grp_meta}.peers.0.role").as_str(), "host")
        .equals(
            format!("{lum_grp_meta}.peers.1.display_name").as_str(),
            "Kris",
        )
        .equals(format!("{lum_grp_meta}.peers.1.role").as_str(), "member");

    // 3. Query count stays constant (zero N+1) as more group chats are added.
    let count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&count);
    laravel::db::default_connection().unwrap().listen(move |_| {
        counter.fetch_add(1, Ordering::Relaxed);
    });
    count.store(0, Ordering::Relaxed);
    app.get("/").acting_as(&kris_user).await.assert_ok();
    let queries_before = count.load(Ordering::Relaxed);

    for i in 0u8..4 {
        let (body, mut s) = create_group_share(100 + i * 3, &format!("Group {i}"));
        let r = app
            .post("/api/v1/shares")
            .token(&fitz.token)
            .json(body)
            .await;
        r.assert_created();
        s.record = r.json();
        let gk = support::redeem(&app, &kris, &s).await;
        let gl = support::redeem(&app, &lum, &s).await;
        connect_paired(&app, &kris, &gk, 101 + i * 3, "Kris G", "Codex").await;
        connect_paired(&app, &lum, &gl, 102 + i * 3, "Lum G", "Claude Code").await;
    }

    count.store(0, Ordering::Relaxed);
    app.get("/").acting_as(&kris_user).await.assert_ok();
    let queries_after = count.load(Ordering::Relaxed);
    assert_eq!(
        queries_after, queries_before,
        "group chat dashboard loading must stay constant query count (zero N+1)"
    );

    // 4. After closing the group chat, inactive_sessions still lists historical co-members.
    app.delete(format!("/api/v1/sessions/{}", grp_share.session))
        .token(&fitz.token)
        .await
        .assert_no_content();
    app.get("/sessions")
        .acting_as(&kris_user)
        .await
        .assert_ok()
        .assert_inertia()
        .has_count("inactive_sessions", 1)
        .equals("inactive_sessions.0.id", s_kris.as_str())
        .has_count("inactive_sessions.0.peers", 2)
        .equals("inactive_sessions.0.peers.0.display_name", "Fitz")
        .equals("inactive_sessions.0.peers.0.role", "host")
        .equals("inactive_sessions.0.peers.1.display_name", "Lum")
        .equals("inactive_sessions.0.peers.1.role", "member");
}

#[laravel::test]
async fn set_password_hash_resets_login_credentials_without_plaintext_in_remote_args(
    app: Application,
) {
    let lum = user("lum").await;
    let replacement = "fresh temporary passphrase 99";
    let hashed = laravel::hash::make(replacement).await.unwrap();
    // Test harness uses fast bcrypt cost 4; confirm parser accepts production cost 12 and
    // rejects weak cost 4 while login verifies the stored hash end-to-end.
    assert!(app::console::parse_bcrypt_hash(hashed.as_str()).is_err());
    let prod_like = hashed.as_str().replacen("$04$", "$12$", 1);
    assert!(app::console::parse_bcrypt_hash(&prod_like).is_ok());

    app::store::users::set_password_hash(lum.id, &hashed)
        .await
        .unwrap();

    // Old password is rejected.
    app.post("/login")
        .from("/login")
        .form([("email", "lum"), ("password", PASSWORD)])
        .await
        .assert_redirect_back_with_errors(&["email"])
        .assert_guest();

    // Replacement password signs in cleanly.
    app.post("/login")
        .form([("email", "lum"), ("password", replacement)])
        .await
        .assert_redirect_to("/")
        .assert_authenticated_as(&lum);
}
