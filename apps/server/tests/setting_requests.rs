//! Law L8: dashboard changes tighten immediately; widening waits for one local confirmation.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use laravel::testing::prelude::*;
use serde_json::json;
use support::{ShareOptions, create_share, enroll, user};

async fn session_mode(app: &Application, token: &str) -> String {
    app.get("/api/v1/sessions").token(token).await.json()[0]["answering_mode"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[laravel::test]
async fn tightening_applies_immediately_and_widening_queues_a_request(app: Application) {
    let alice_user = user("alice").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let share = create_share(&app, &alice, ShareOptions::default(), 10).await;
    let path = format!("/sessions/{}/mode", share.session);
    assert_eq!(
        session_mode(&app, &alice.token).await,
        "shared_context_only"
    );

    // Tighten: applied at once, nothing queued.
    app.post(&path)
        .acting_as(&alice_user)
        .form([("mode", "ask_me_first")])
        .await
        .assert_redirect()
        .assert_session_has("status", "Applied. The device picks it up right away.");
    assert_eq!(session_mode(&app, &alice.token).await, "ask_me_first");
    app.assert_database_empty("setting_requests").await;

    // Widen to Mode 2: NOT applied; a pending request waits for the device's human.
    app.post(&path)
        .acting_as(&alice_user)
        .form([("mode", "read_only_side_helper")])
        .await
        .assert_redirect()
        .assert_session_has(
            "status",
            "Sent to the device. Confirm it there to turn it on.",
        );
    assert_eq!(session_mode(&app, &alice.token).await, "ask_me_first");
    let pending = app
        .get("/api/v1/setting-requests")
        .token(&alice.token)
        .await;
    pending
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.kind", "widen_answering_mode")
        .assert_json_path("0.status", "pending")
        .assert_json_path("0.device", alice.id.as_str())
        .assert_json_path("0.payload.to", "read_only_side_helper")
        .assert_json_path("0.payload.from", "ask_me_first");
    let id = pending.json()[0]["id"].as_str().unwrap().to_owned();

    // The sessions page shows the pending request.
    app.get("/sessions")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .component("Sessions")
        .equals("sessions.0.answering_mode", "ask_me_first")
        .has("sessions.0.pending_widening_request");

    // The local human accepts on the device: now (and only now) the mode widens.
    app.post(format!("/api/v1/setting-requests/{id}/ack"))
        .token(&alice.token)
        .json(json!({ "accepted": true }))
        .await
        .assert_no_content();
    assert_eq!(
        session_mode(&app, &alice.token).await,
        "read_only_side_helper"
    );
    app.get("/api/v1/setting-requests")
        .token(&alice.token)
        .await
        .assert_json_count(0);
    // A decided request cannot be decided again.
    app.post(format!("/api/v1/setting-requests/{id}/ack"))
        .token(&alice.token)
        .json(json!({ "accepted": false }))
        .await
        .assert_status(409);
}

#[laravel::test]
async fn declined_or_superseded_widenings_never_apply(app: Application) {
    let alice_user = user("alice").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let share = create_share(
        &app,
        &alice,
        ShareOptions {
            mode: agentchat_protocol::AnsweringMode::AskMeFirst,
            ..ShareOptions::default()
        },
        10,
    )
    .await;
    let path = format!("/sessions/{}/mode", share.session);

    app.post(&path)
        .acting_as(&alice_user)
        .form([("mode", "shared_context_only")])
        .await
        .assert_redirect();
    let id = app
        .get("/api/v1/setting-requests")
        .token(&alice.token)
        .await
        .json()[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.post(format!("/api/v1/setting-requests/{id}/ack"))
        .token(&alice.token)
        .json(json!({ "accepted": false }))
        .await
        .assert_no_content();
    assert_eq!(session_mode(&app, &alice.token).await, "ask_me_first");

    // A widening, then a tighten of the same session: the stale widening expires.
    app.post(&path)
        .acting_as(&alice_user)
        .form([("mode", "read_only_side_helper")])
        .await
        .assert_redirect();
    let stale = app
        .get("/api/v1/setting-requests")
        .token(&alice.token)
        .await
        .json()[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Same mode as current: unchanged, but a fresh tighten (stop) supersedes the request.
    app.post(format!("/sessions/{}/mode", share.session))
        .acting_as(&alice_user)
        .form([("mode", "ask_me_first")])
        .await
        .assert_redirect();
    app.get("/api/v1/setting-requests")
        .token(&alice.token)
        .await
        .assert_json_count(1);
    laravel::db::query!("UPDATE shared_sessions SET answering_mode = 'shared_context_only'")
        .update()
        .await
        .unwrap();
    app.post(&path)
        .acting_as(&alice_user)
        .form([("mode", "ask_me_first")])
        .await
        .assert_redirect();
    app.get("/api/v1/setting-requests")
        .token(&alice.token)
        .await
        .assert_json_count(0);
    app.post(format!("/api/v1/setting-requests/{stale}/ack"))
        .token(&alice.token)
        .json(json!({ "accepted": true }))
        .await
        .assert_status(409);
    assert_eq!(session_mode(&app, &alice.token).await, "ask_me_first");
}

#[laravel::test]
async fn only_the_owner_can_change_or_acknowledge(app: Application) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let bob = enroll(&app, &bob_user, "laptop", 2).await;
    let share = create_share(&app, &alice, ShareOptions::default(), 10).await;
    let path = format!("/sessions/{}/mode", share.session);
    app.post(&path)
        .acting_as(&bob_user)
        .form([("mode", "ask_me_first")])
        .await
        .assert_not_found();
    app.post(&path)
        .acting_as(&alice_user)
        .form([("mode", "read_only_side_helper")])
        .await
        .assert_redirect();
    let id = app
        .get("/api/v1/setting-requests")
        .token(&alice.token)
        .await
        .json()[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.post(format!("/api/v1/setting-requests/{id}/ack"))
        .token(&bob.token)
        .json(json!({ "accepted": true }))
        .await
        .assert_not_found();
    app.post(&path)
        .acting_as(&alice_user)
        .form([("mode", "silent")])
        .await
        .assert_unprocessable();
    assert_eq!(
        session_mode(&app, &alice.token).await,
        "shared_context_only"
    );
}

#[laravel::test]
async fn stopping_a_session_or_revoking_a_device_supersedes_pending_widenings(app: Application) {
    let alice_user = user("alice").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let share = create_share(
        &app,
        &alice,
        ShareOptions {
            mode: agentchat_protocol::AnsweringMode::AskMeFirst,
            ..ShareOptions::default()
        },
        10,
    )
    .await;
    let mode_path = format!("/sessions/{}/mode", share.session);
    app.post(&mode_path)
        .acting_as(&alice_user)
        .form([("mode", "read_only_side_helper")])
        .await
        .assert_redirect();
    let req_id = app
        .get("/api/v1/setting-requests")
        .token(&alice.token)
        .await
        .json()[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Stop sharing supersedes the pending widening and blocks further mode mutations.
    app.post(format!("/sessions/{}/stop", share.session))
        .acting_as(&alice_user)
        .await
        .assert_redirect();
    app.get("/api/v1/setting-requests")
        .token(&alice.token)
        .await
        .assert_json_count(0);
    app.post(format!("/api/v1/setting-requests/{req_id}/ack"))
        .token(&alice.token)
        .json(json!({ "accepted": true }))
        .await
        .assert_status(409);
    app.post(&mode_path)
        .acting_as(&alice_user)
        .form([("mode", "read_only_side_helper")])
        .await
        .assert_status(409);

    // Revoking a device also clears its pending setting requests from the dashboard count.
    let second = create_share(
        &app,
        &alice,
        ShareOptions {
            mode: agentchat_protocol::AnsweringMode::AskMeFirst,
            ..ShareOptions::default()
        },
        11,
    )
    .await;
    app.post(format!("/sessions/{}/mode", second.session))
        .acting_as(&alice_user)
        .form([("mode", "read_only_side_helper")])
        .await
        .assert_redirect();
    app.get("/")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .equals("pending_setting_requests", 1);
    app.post(format!("/devices/{}/revoke", alice.id))
        .acting_as(&alice_user)
        .await
        .assert_redirect();
    app.get("/")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .equals("pending_setting_requests", 0);
}

#[laravel::test]
async fn owning_device_can_sync_local_mode_widening_and_expire_pending_requests(app: Application) {
    let alice_user = user("alice").await;
    let alice = enroll(&app, &alice_user, "laptop", 31).await;
    let share = create_share(
        &app,
        &alice,
        ShareOptions {
            mode: agentchat_protocol::AnsweringMode::AskMeFirst,
            ..ShareOptions::default()
        },
        32,
    )
    .await;

    // Web widening queues a pending request.
    app.post(format!("/sessions/{}/mode", share.session))
        .acting_as(&alice_user)
        .form([("mode", "shared_context_only")])
        .await
        .assert_redirect();
    app.get("/api/v1/setting-requests")
        .token(&alice.token)
        .await
        .assert_json_count(1);

    // Local device widens directly to ReadOnlySideHelper -> updates server and expires pending req.
    app.put(format!("/api/v1/sessions/{}/mode", share.session))
        .token(&alice.token)
        .json(json!({ "mode": "read_only_side_helper" }))
        .await
        .assert_no_content();

    app.get("/api/v1/sessions")
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_path("0.answering_mode", "read_only_side_helper");
    app.get("/api/v1/setting-requests")
        .token(&alice.token)
        .await
        .assert_json_count(0);
}
