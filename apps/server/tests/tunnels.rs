//! ICR `AUTO-LIVE-001` on the server: bidirectional tunnels on one grant
//! (`POST /api/v1/grants/{grant}/connect`), viewer-relative `sent` / `received` counters on both
//! ends, own-device peers, and the two Law L8 action-policy dials (account-wide "Actions from my
//! other computers" and the per-session override).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use agentchat_protocol::{GrantId, SharedSessionId};
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use support::{
    ShareOptions, TestDevice, create_share, enroll, now_ms, pair, random10, redeem, rng, user,
};

fn grantee_session_id(seed: u8) -> SharedSessionId {
    SharedSessionId::from_timestamp_and_random(now_ms(), random10(&mut rng(seed)))
}

async fn connect(
    app: &Application,
    device: &TestDevice,
    grant: &GrantId,
    session: &SharedSessionId,
    title: &str,
) -> laravel::testing::TestResponse {
    app.post(format!("/api/v1/grants/{grant}/connect"))
        .token(&device.token)
        .json(json!({
            "grantee_shared_session": session,
            "title": title,
            "runs_in": "codex",
            "answering_mode": "live_read_only",
            "wakes_by_itself": true,
        }))
        .await
}

async fn post_activity(
    app: &Application,
    device: &TestDevice,
    kind: &str,
    session: &SharedSessionId,
    times: usize,
) {
    for _ in 0..times {
        app.post("/api/v1/activity")
            .token(&device.token)
            .json(json!({
                "kind": kind,
                "shared_session": session,
                "answering_mode": "live_read_only",
                "outcome": "answered",
                "redactions": 0,
                "duration_ms": 10,
                "at": now_ms(),
            }))
            .await
            .assert_no_content();
    }
}

async fn api_settings(app: &Application, device: &TestDevice) -> Value {
    let response = app.get("/api/v1/settings").token(&device.token).await;
    response.assert_ok();
    response.json()
}

async fn pending(app: &Application, device: &TestDevice) -> Value {
    let response = app
        .get("/api/v1/setting-requests")
        .token(&device.token)
        .await;
    response.assert_ok();
    response.json()
}

async fn device_sessions(app: &Application, device: &TestDevice) -> Value {
    let response = app.get("/api/v1/sessions").token(&device.token).await;
    response.assert_ok();
    response.json()
}

#[laravel::test]
async fn new_accounts_default_to_live_read_only_with_actions_off(app: Application) {
    let alice_user = user("alice").await;
    let alice = enroll(&app, &alice_user, "workstation", 1).await;
    let settings = api_settings(&app, &alice).await;
    assert_eq!(settings["default_answering_mode"], "live_read_only");
    assert_eq!(settings["allow_own_computer_actions"], false);
    assert_eq!(settings["notifications_enabled"], true);

    let share = create_share(&app, &alice, ShareOptions::default(), 10).await;
    let sessions = device_sessions(&app, &alice).await;
    assert_eq!(sessions[0]["id"], share.session.as_str());
    assert_eq!(sessions[0]["role"], "owner");
    assert_eq!(sessions[0]["effective_action_policy"], "ask_before_actions");
    assert!(sessions[0].get("action_policy").is_none());
    assert!(sessions[0].get("pending_action_policy_request").is_none());
}

#[laravel::test]
async fn account_actions_toggle_widens_only_on_a_local_ack_and_tightens_immediately(
    app: Application,
) {
    let alice_user = user("alice").await;
    let desktop = enroll(&app, &alice_user, "workstation", 1).await;
    let laptop = enroll(&app, &alice_user, "office-pc", 2).await;

    // Turning it ON from the web never applies silently: one request per active computer.
    app.post("/settings/action-policy")
        .acting_as(&alice_user)
        .from("/settings")
        .json(json!({ "allow_own_computer_actions": true }))
        .await
        .assert_redirect()
        .assert_session_has(
            "status",
            "Sent to your computer. Confirm it there to turn it on.",
        );
    assert_eq!(
        api_settings(&app, &desktop).await["allow_own_computer_actions"],
        false
    );
    for device in [&desktop, &laptop] {
        let requests = pending(&app, device).await;
        assert_eq!(requests.as_array().unwrap().len(), 1);
        assert_eq!(requests[0]["kind"], "enable_own_computer_actions");
        assert_eq!(requests[0]["payload"]["allow_own_computer_actions"], true);
        assert_eq!(requests[0]["device"], device.id.as_str());
    }
    app.get("/settings")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .equals("allow_own_computer_actions", false)
        .equals(
            "pending_account_policy_request.kind",
            "enable_own_computer_actions",
        );
    // Fanned out to two computers, but it is one decision for the human.
    app.get("/")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .equals("pending_setting_requests", 1);

    // The laptop's human accepts: now (and only now) it turns on; the desktop's copy expires.
    let id = pending(&app, &laptop).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.post(format!("/api/v1/setting-requests/{id}/ack"))
        .token(&laptop.token)
        .json(json!({ "accepted": true }))
        .await
        .assert_no_content();
    assert_eq!(
        api_settings(&app, &desktop).await["allow_own_computer_actions"],
        true
    );
    assert_eq!(pending(&app, &desktop).await, json!([]));
    app.get("/settings")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .equals("allow_own_computer_actions", true)
        .missing("pending_account_policy_request");

    // Sessions inheriting the account default now allow own-computer actions.
    create_share(&app, &desktop, ShareOptions::default(), 20).await;
    assert_eq!(
        device_sessions(&app, &desktop).await[0]["effective_action_policy"],
        "allow_own_computers"
    );

    // Turning it OFF from the web is a tightening: immediate, nothing queued.
    app.post("/settings/action-policy")
        .acting_as(&alice_user)
        .json(json!({ "allow_own_computer_actions": false }))
        .await
        .assert_redirect()
        .assert_session_has("status", "Applied. Your computers pick it up right away.");
    assert_eq!(
        api_settings(&app, &laptop).await["allow_own_computer_actions"],
        false
    );
    assert_eq!(pending(&app, &laptop).await, json!([]));
    assert_eq!(
        device_sessions(&app, &desktop).await[0]["effective_action_policy"],
        "ask_before_actions"
    );

    // A declined request withdraws the copies on every computer.
    app.post("/settings/action-policy")
        .acting_as(&alice_user)
        .json(json!({ "allow_own_computer_actions": true }))
        .await
        .assert_redirect();
    let id = pending(&app, &desktop).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.post(format!("/api/v1/setting-requests/{id}/ack"))
        .token(&desktop.token)
        .json(json!({ "accepted": false }))
        .await
        .assert_no_content();
    assert_eq!(pending(&app, &laptop).await, json!([]));
    assert_eq!(
        api_settings(&app, &laptop).await["allow_own_computer_actions"],
        false
    );

    // Withdrawing a pending request from the web (turning it back off) also clears it.
    app.post("/settings/action-policy")
        .acting_as(&alice_user)
        .json(json!({ "allow_own_computer_actions": true }))
        .await
        .assert_redirect();
    app.post("/settings/action-policy")
        .acting_as(&alice_user)
        .json(json!({ "allow_own_computer_actions": false }))
        .await
        .assert_redirect()
        .assert_session_has("status", "Request withdrawn. It stays off.");
    assert_eq!(pending(&app, &desktop).await, json!([]));
    app.post("/settings/action-policy")
        .acting_as(&alice_user)
        .json(json!({ "allow_own_computer_actions": false }))
        .await
        .assert_redirect()
        .assert_session_has("status", "Nothing changed.");

    // The device is the local authority: it writes the flag directly (both directions).
    app.put("/api/v1/settings/action-policy")
        .token(&desktop.token)
        .json(json!({ "allow_own_computer_actions": true }))
        .await
        .assert_no_content();
    assert_eq!(
        api_settings(&app, &laptop).await["allow_own_computer_actions"],
        true
    );
    app.put("/api/v1/settings/action-policy")
        .token(&laptop.token)
        .json(json!({ "allow_own_computer_actions": false }))
        .await
        .assert_no_content();
    assert_eq!(
        api_settings(&app, &desktop).await["allow_own_computer_actions"],
        false
    );

    // Validation and authentication.
    app.post("/settings/action-policy")
        .acting_as(&alice_user)
        .json(json!({}))
        .await
        .assert_unprocessable();
    app.get("/api/v1/settings").await.assert_unauthorized();
    app.put("/api/v1/settings/action-policy")
        .token(&desktop.token)
        .json(json!({ "allow_own_computer_actions": "yes" }))
        .await
        .assert_unprocessable();
}

#[laravel::test]
async fn turning_actions_on_without_a_linked_computer_is_refused(app: Application) {
    let alice_user = user("alice").await;
    app.post("/settings/action-policy")
        .acting_as(&alice_user)
        .json(json!({ "allow_own_computer_actions": true }))
        .await
        .assert_status(409);
    app.assert_database_empty("setting_requests").await;
}

#[laravel::test]
async fn session_action_policy_tightens_immediately_and_widens_on_a_local_ack(app: Application) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice = enroll(&app, &alice_user, "workstation", 1).await;
    let bob = enroll(&app, &bob_user, "bob-laptop", 2).await;
    let share = create_share(&app, &alice, ShareOptions::default(), 10).await;
    let path = format!("/sessions/{}/action-policy", share.session);

    // Widen to "Everyone connected here": NOT applied; one request waits on the session's device.
    app.post(&path)
        .acting_as(&alice_user)
        .form([("action_policy", "allow_everyone_here")])
        .await
        .assert_redirect()
        .assert_session_has(
            "status",
            "Sent to your computer. Confirm it there to turn it on.",
        );
    let sessions = device_sessions(&app, &alice).await;
    assert!(sessions[0].get("action_policy").is_none());
    assert_eq!(sessions[0]["effective_action_policy"], "ask_before_actions");
    assert!(sessions[0]["pending_widening_request"].is_null());
    assert_eq!(
        sessions[0]["pending_action_policy_request"]["kind"],
        "set_session_action_policy"
    );
    let requests = pending(&app, &alice).await;
    assert_eq!(requests[0]["kind"], "set_session_action_policy");
    assert_eq!(requests[0]["payload"]["session"], share.session.as_str());
    assert!(
        requests[0]["payload"].get("to").is_none(),
        "canonical payload must not emit duplicate `to` key alongside `action_policy`"
    );
    assert_eq!(
        requests[0]["payload"]["action_policy"],
        "allow_everyone_here"
    );
    // Verify the exact engine serde schema (with `#[serde(alias = "to")]`) parses cleanly!
    #[derive(serde::Deserialize)]
    struct EngineSessionActionPolicyPayload {
        session: SharedSessionId,
        #[serde(alias = "policy", alias = "to", default)]
        action_policy: Option<agentchat_protocol::ActionPolicy>,
    }
    let engine_parsed: EngineSessionActionPolicyPayload =
        serde_json::from_value(requests[0]["payload"].clone()).unwrap();
    assert_eq!(engine_parsed.session, share.session);
    assert_eq!(
        engine_parsed.action_policy,
        Some(agentchat_protocol::ActionPolicy::AllowEveryoneHere)
    );
    assert!(requests[0]["payload"]["from"].is_null());
    assert_eq!(
        requests[0]["payload"]["effective_from"],
        "ask_before_actions"
    );
    app.get("/")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .equals(
            "sessions.0.pending_action_policy_request.kind",
            "set_session_action_policy",
        )
        .equals(
            format!("session_meta.{}.needs_you_count", share.session).as_str(),
            1,
        );

    // A mode tightening on the same session does not supersede the action-policy request.
    app.post(format!("/sessions/{}/mode", share.session))
        .acting_as(&alice_user)
        .form([("mode", "ask_me_first")])
        .await
        .assert_redirect();
    let id = pending(&app, &alice).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // The local human accepts: applied.
    app.post(format!("/api/v1/setting-requests/{id}/ack"))
        .token(&alice.token)
        .json(json!({ "accepted": true }))
        .await
        .assert_no_content();
    let sessions = device_sessions(&app, &alice).await;
    assert_eq!(sessions[0]["action_policy"], "allow_everyone_here");
    assert_eq!(
        sessions[0]["effective_action_policy"],
        "allow_everyone_here"
    );

    // Tighten to "Ask me first": immediate.
    app.post(&path)
        .acting_as(&alice_user)
        .form([("action_policy", "ask_before_actions")])
        .await
        .assert_redirect()
        .assert_session_has("status", "Applied. Your computers pick it up right away.");
    assert_eq!(
        device_sessions(&app, &alice).await[0]["action_policy"],
        "ask_before_actions"
    );
    assert_eq!(pending(&app, &alice).await, json!([]));

    // "Use account default" removes an explicit `ask_before_actions` confinement clamp, so even
    // while the account default is OFF it MUST queue a local confirmation (SV-28).
    app.post(&path)
        .acting_as(&alice_user)
        .form([("action_policy", "default")])
        .await
        .assert_redirect()
        .assert_session_has(
            "status",
            "Sent to your computer. Confirm it there to turn it on.",
        );
    assert_eq!(
        device_sessions(&app, &alice).await[0]["action_policy"],
        "ask_before_actions"
    );
    let default_reqs = pending(&app, &alice).await;
    assert_eq!(default_reqs.as_array().unwrap().len(), 1);
    let engine_null_parsed: EngineSessionActionPolicyPayload =
        serde_json::from_value(default_reqs[0]["payload"].clone()).unwrap();
    assert_eq!(engine_null_parsed.action_policy, None);
    let default_req_id = default_reqs[0]["id"].as_str().unwrap().to_owned();
    app.post(format!("/api/v1/setting-requests/{default_req_id}/ack"))
        .token(&alice.token)
        .json(json!({ "accepted": true }))
        .await
        .assert_no_content();
    assert!(
        device_sessions(&app, &alice).await[0]
            .get("action_policy")
            .is_none()
    );

    // A widening request is superseded by a later tightening of the same dial.
    app.post(&path)
        .acting_as(&alice_user)
        .form([("action_policy", "allow_own_computers")])
        .await
        .assert_redirect();
    let stale = pending(&app, &alice).await[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.post(&path)
        .acting_as(&alice_user)
        .form([("action_policy", "ask_before_actions")])
        .await
        .assert_redirect();
    app.post(format!("/api/v1/setting-requests/{stale}/ack"))
        .token(&alice.token)
        .json(json!({ "accepted": true }))
        .await
        .assert_status(409);
    assert_eq!(
        device_sessions(&app, &alice).await[0]["action_policy"],
        "ask_before_actions"
    );

    // The owning device writes its locally confirmed override directly.
    app.put(format!("/api/v1/sessions/{}/action-policy", share.session))
        .token(&alice.token)
        .json(json!({ "action_policy": "allow_own_computers" }))
        .await
        .assert_no_content();
    assert_eq!(
        device_sessions(&app, &alice).await[0]["effective_action_policy"],
        "allow_own_computers"
    );
    app.put(format!("/api/v1/sessions/{}/action-policy", share.session))
        .token(&alice.token)
        .json(json!({ "action_policy": null }))
        .await
        .assert_no_content();
    assert!(
        device_sessions(&app, &alice).await[0]
            .get("action_policy")
            .is_none()
    );

    // Only the owner: other participants and other devices get 404s; junk gets 422.
    app.post(&path)
        .acting_as(&bob_user)
        .form([("action_policy", "ask_before_actions")])
        .await
        .assert_not_found();
    app.put(format!("/api/v1/sessions/{}/action-policy", share.session))
        .token(&bob.token)
        .json(json!({ "action_policy": "allow_everyone_here" }))
        .await
        .assert_not_found();
    app.post(&path)
        .acting_as(&alice_user)
        .form([("action_policy", "allow_everything")])
        .await
        .assert_unprocessable();
    app.put(format!("/api/v1/sessions/{}/action-policy", share.session))
        .token(&alice.token)
        .json(json!({ "action_policy": "allow_everything" }))
        .await
        .assert_unprocessable();

    // Stopped sessions refuse further changes.
    app.post(format!("/sessions/{}/stop", share.session))
        .acting_as(&alice_user)
        .await
        .assert_redirect();
    app.post(&path)
        .acting_as(&alice_user)
        .form([("action_policy", "ask_before_actions")])
        .await
        .assert_status(409);
    app.put(format!("/api/v1/sessions/{}/action-policy", share.session))
        .token(&alice.token)
        .json(json!({ "action_policy": "ask_before_actions" }))
        .await
        .assert_status(409);
}

#[laravel::test]
async fn connecting_a_grant_pairs_both_ends_with_symmetric_counters(app: Application) {
    let p = pair(&app).await;
    let alice_user = app::store::users::find(p.alice.user_pk)
        .await
        .unwrap()
        .unwrap();
    let bob_user = app::store::users::find(p.bob.user_pk)
        .await
        .unwrap()
        .unwrap();
    let s_b = grantee_session_id(40);

    connect(&app, &p.bob, &p.grant, &s_b, "Billing API (Bob)")
        .await
        .assert_no_content();
    // Idempotent: connecting again refreshes the same pairing.
    connect(&app, &p.bob, &p.grant, &s_b, "Billing API (Bob)")
        .await
        .assert_no_content();

    // Bob's device now lists its paired grantee session.
    let bob_sessions = device_sessions(&app, &p.bob).await;
    assert_eq!(bob_sessions.as_array().unwrap().len(), 1);
    assert_eq!(bob_sessions[0]["id"], s_b.as_str());
    assert_eq!(bob_sessions[0]["role"], "grantee");
    assert_eq!(bob_sessions[0]["answering_mode"], "live_read_only");
    assert_eq!(bob_sessions[0]["active_grants"], 1);

    // Traffic: Alice asked twice and answered three times; Bob asked three times and answered
    // twice. Each side records against its own session.
    post_activity(&app, &p.alice, "request_sent", &p.share.session, 2).await;
    post_activity(&app, &p.alice, "request_received", &p.share.session, 2).await;
    post_activity(&app, &p.alice, "auto_answered", &p.share.session, 1).await;
    post_activity(&app, &p.bob, "request_sent", &s_b, 3).await;
    post_activity(&app, &p.bob, "request_received", &s_b, 2).await;

    let alice_meta = format!("session_meta.{}", p.share.session);
    app.get("/")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .component("Dashboard")
        .equals("sessions.0.role", "owner")
        .equals(format!("{alice_meta}.sent_count").as_str(), 2)
        .equals(format!("{alice_meta}.received_count").as_str(), 3)
        .equals(format!("{alice_meta}.answered_count").as_str(), 1)
        .has_count(format!("{alice_meta}.peers").as_str(), 1)
        .equals(format!("{alice_meta}.peers.0.display_name").as_str(), "Bob")
        .equals(
            format!("{alice_meta}.peers.0.device_name").as_str(),
            "bob-laptop",
        )
        .equals(
            format!("{alice_meta}.peers.0.session_title").as_str(),
            "Billing API (Bob)",
        )
        .equals(format!("{alice_meta}.peers.0.own_device").as_str(), false)
        .equals(format!("{alice_meta}.peers.0.online").as_str(), true);

    let bob_meta = format!("session_meta.{s_b}");
    app.get("/sessions")
        .acting_as(&bob_user)
        .await
        .assert_inertia()
        .component("Sessions")
        .has_count("sessions", 1)
        .equals("sessions.0.id", s_b.as_str())
        .equals("sessions.0.role", "grantee")
        .equals("sessions.0.title", "Billing API (Bob)")
        .equals(format!("{bob_meta}.sent_count").as_str(), 3)
        .equals(format!("{bob_meta}.received_count").as_str(), 2)
        .has_count(format!("{bob_meta}.peers").as_str(), 1)
        .equals(format!("{bob_meta}.peers.0.display_name").as_str(), "Alice")
        .equals(
            format!("{bob_meta}.peers.0.device_name").as_str(),
            "alice-laptop",
        )
        .equals(
            format!("{bob_meta}.peers.0.session_title").as_str(),
            "Billing API refactor",
        )
        .equals(format!("{bob_meta}.peers.0.own_device").as_str(), false);

    // People lists the tunnel from both sides.
    app.get("/people")
        .acting_as(&bob_user)
        .await
        .assert_inertia()
        .equals(
            format!("shared_sessions_by_peer.{}.0", p.alice.participant).as_str(),
            "Billing API (Bob)",
        );

    // Bob disconnects from the web: the grant is revoked for both ends.
    app.post(format!("/sessions/{s_b}/stop"))
        .acting_as(&bob_user)
        .await
        .assert_redirect()
        .assert_session_has("status", "Session disconnected.");
    app.get("/")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .equals("sessions.0.active_grants", 0)
        .has_count(format!("{alice_meta}.peers").as_str(), 0);
    let grant = app::store::shares::find_grant_by_public_id(p.grant.as_str())
        .await
        .unwrap()
        .unwrap();
    assert!(grant.revoked_at.is_some());
    connect(&app, &p.bob, &p.grant, &s_b, "Billing API (Bob)")
        .await
        .assert_status(410);
}

#[laravel::test]
async fn same_account_devices_show_device_names_on_both_ends(app: Application) {
    let fitz = user("fitz").await;
    let threadripper = enroll(&app, &fitz, "workstation", 1).await;
    let office = enroll(&app, &fitz, "office-pc", 2).await;
    let share = create_share(&app, &threadripper, ShareOptions::default(), 10).await;
    let grant = redeem(&app, &office, &share).await;
    let s_b = grantee_session_id(41);
    connect(&app, &office, &grant, &s_b, "Billing API on office")
        .await
        .assert_no_content();
    post_activity(&app, &threadripper, "request_sent", &share.session, 1).await;
    post_activity(&app, &office, "request_received", &s_b, 1).await;
    post_activity(&app, &office, "request_sent", &s_b, 4).await;

    let s_a_meta = format!("session_meta.{}", share.session);
    let s_b_meta = format!("session_meta.{s_b}");
    app.get("/")
        .acting_as(&fitz)
        .await
        .assert_inertia()
        .has_count("sessions", 2)
        .equals(format!("{s_a_meta}.peers.0.own_device").as_str(), true)
        .equals(
            format!("{s_a_meta}.peers.0.device_name").as_str(),
            "office-pc",
        )
        .equals(format!("{s_a_meta}.sent_count").as_str(), 1)
        .equals(format!("{s_a_meta}.received_count").as_str(), 0)
        .equals(format!("{s_b_meta}.peers.0.own_device").as_str(), true)
        .equals(
            format!("{s_b_meta}.peers.0.device_name").as_str(),
            "workstation",
        )
        .equals(format!("{s_b_meta}.sent_count").as_str(), 4)
        .equals(format!("{s_b_meta}.received_count").as_str(), 1);

    // People shows your own row with both computers.
    app.get("/people")
        .acting_as(&fitz)
        .await
        .assert_inertia()
        .has_count("participants", 1)
        .equals("participants.0.handle", "fitz")
        .has_count("participants.0.devices", 2);

    // The sharing device itself can never connect to its own session.
    connect(&app, &threadripper, &grant, &grantee_session_id(42), "Loop")
        .await
        .assert_unprocessable();
}

#[laravel::test]
async fn only_the_grantee_may_connect_a_live_grant(app: Application) {
    let p = pair(&app).await;
    let carol_user = user("carol").await;
    let carol = enroll(&app, &carol_user, "carol-laptop", 9).await;
    let s_b = grantee_session_id(43);

    // Strangers and unknown grants: 404 (no probing).
    connect(&app, &carol, &p.grant, &s_b, "Nope")
        .await
        .assert_not_found();
    let unknown = GrantId::from_timestamp_and_random(now_ms(), random10(&mut rng(44)));
    connect(&app, &p.bob, &unknown, &s_b, "Nope")
        .await
        .assert_not_found();
    // The owner's sharing device is not the grantee side.
    connect(&app, &p.alice, &p.grant, &s_b, "Nope")
        .await
        .assert_not_found();
    // A session id that belongs to another device cannot be hijacked.
    connect(&app, &p.bob, &p.grant, &p.share.session, "Hijack")
        .await
        .assert_forbidden();
    // Labels are validated.
    app.post(format!("/api/v1/grants/{}/connect", p.grant))
        .token(&p.bob.token)
        .json(json!({
            "grantee_shared_session": s_b,
            "title": "   ",
            "runs_in": "codex",
            "answering_mode": "live_read_only",
        }))
        .await
        .assert_unprocessable();
    app.post(format!("/api/v1/grants/{}/connect", p.grant))
        .json(json!({}))
        .await
        .assert_unauthorized();

    // Re-pairing to a new session retires the old grantee-only session.
    connect(&app, &p.bob, &p.grant, &s_b, "First")
        .await
        .assert_no_content();
    let s_b2 = grantee_session_id(45);
    connect(&app, &p.bob, &p.grant, &s_b2, "Second")
        .await
        .assert_no_content();
    let sessions = device_sessions(&app, &p.bob).await;
    assert_eq!(sessions.as_array().unwrap().len(), 1);
    assert_eq!(sessions[0]["id"], s_b2.as_str());

    // Once the owner stops sharing, connecting is gone.
    app.delete(format!("/api/v1/sessions/{}", p.share.session))
        .token(&p.alice.token)
        .await
        .assert_no_content();
    connect(&app, &p.bob, &p.grant, &s_b2, "Second")
        .await
        .assert_status(410);
}

#[laravel::test]
async fn revoking_the_grantee_device_disconnects_its_tunnels(app: Application) {
    let p = pair(&app).await;
    let alice_user = app::store::users::find(p.alice.user_pk)
        .await
        .unwrap()
        .unwrap();
    let bob_user = app::store::users::find(p.bob.user_pk)
        .await
        .unwrap()
        .unwrap();
    let s_b = grantee_session_id(46);
    connect(&app, &p.bob, &p.grant, &s_b, "Bob side")
        .await
        .assert_no_content();
    app.post(format!("/devices/{}/revoke", p.bob.id))
        .acting_as(&bob_user)
        .await
        .assert_redirect();
    app.get("/")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .equals("sessions.0.active_grants", 0);
}

#[laravel::test]
async fn two_pending_confirmations_and_repairing_retire_pending_requests(app: Application) {
    let p = pair(&app).await;
    let bob_user = app::store::users::find(p.bob.user_pk)
        .await
        .unwrap()
        .unwrap();
    let s_b = grantee_session_id(81);
    app.post(format!("/api/v1/grants/{}/connect", p.grant))
        .token(&p.bob.token)
        .json(json!({
            "grantee_shared_session": s_b,
            "title": "Bob First",
            "runs_in": "codex",
            "answering_mode": "ask_me_first",
            "wakes_by_itself": true,
        }))
        .await
        .assert_no_content();

    // Queue BOTH answering-mode widening AND action-policy widening on Bob's session (SV-58).
    app.post(format!("/sessions/{s_b}/mode"))
        .acting_as(&bob_user)
        .form([("mode", "live_read_only")])
        .await
        .assert_redirect();
    app.post(format!("/sessions/{s_b}/action-policy"))
        .acting_as(&bob_user)
        .form([("action_policy", "allow_everyone_here")])
        .await
        .assert_redirect();

    let bob_meta = format!("session_meta.{s_b}.needs_you_count");
    app.get("/")
        .acting_as(&bob_user)
        .await
        .assert_inertia()
        .equals("pending_setting_requests", 2)
        .equals(bob_meta.as_str(), 2);

    let reqs = pending(&app, &p.bob).await;
    assert_eq!(reqs.as_array().unwrap().len(), 2);
    let old_id_0 = reqs[0]["id"].as_str().unwrap().to_owned();
    let old_id_1 = reqs[1]["id"].as_str().unwrap().to_owned();

    // Re-pair the grant to a new session: old session retires and BOTH pending requests expire (SV-57).
    let s_b2 = grantee_session_id(82);
    connect(&app, &p.bob, &p.grant, &s_b2, "Bob Second")
        .await
        .assert_no_content();

    assert_eq!(pending(&app, &p.bob).await, json!([]));
    app.get("/")
        .acting_as(&bob_user)
        .await
        .assert_inertia()
        .equals("pending_setting_requests", 0);
    for old_id in [old_id_0, old_id_1] {
        app.post(format!("/api/v1/setting-requests/{old_id}/ack"))
            .token(&p.bob.token)
            .json(json!({ "accepted": true }))
            .await
            .assert_status(409);
    }

    // Owner revoking the share retires Bob's orphaned grantee session (SV-33).
    app.delete(format!("/api/v1/shares/{}", p.share.id))
        .token(&p.alice.token)
        .await
        .assert_no_content();
    assert_eq!(device_sessions(&app, &p.bob).await, json!([]));
}

#[laravel::test]
async fn peer_activity_cannot_distort_owners_hold_counters_and_distinct_peers_stay_separate(
    app: Application,
) {
    let p = pair(&app).await;
    let alice_user = app::store::users::find(p.alice.user_pk)
        .await
        .unwrap()
        .unwrap();
    let bob_user = app::store::users::find(p.bob.user_pk)
        .await
        .unwrap()
        .unwrap();

    // Grantee cannot post owner-side hold/approval events against owner's session (SV-22).
    app.post("/api/v1/activity")
        .token(&p.bob.token)
        .json(json!({
            "kind": "held_for_owner",
            "shared_session": p.share.session,
            "outcome": "held",
            "redactions": 0,
            "duration_ms": 0,
            "at": now_ms(),
        }))
        .await
        .assert_unprocessable();

    // Even if a grantee row existed in DB from an older version, counts_for_sessions ignores it.
    let owner_session = app::store::shares::find_session_by_public_id(p.share.session.as_str())
        .await
        .unwrap()
        .unwrap();
    let now = i64::try_from(now_ms()).unwrap();
    let bob_uid = bob_user.id;
    let bob_dpk = p.bob.device_pk;
    let owner_sid = owner_session.id;
    laravel::db::query!(
        "INSERT INTO activity (user_id, device_id, kind, shared_session_id, outcome, redactions, duration_ms, at) \
         VALUES ({bob_uid}, {bob_dpk}, 'held_for_owner', {owner_sid}, 'held', 0, 0, {now})"
    )
    .insert()
    .await
    .unwrap();

    let alice_meta = format!("session_meta.{}", p.share.session);
    app.get("/")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .equals(format!("{alice_meta}.needs_you_count").as_str(), 0);

    // Distinct peer sessions on the same device and same-named devices do not collapse (SV-24).
    let bob_same_name = enroll(&app, &bob_user, "bob-laptop", 88).await;
    let share2 = create_share(
        &app,
        &p.alice,
        ShareOptions {
            session: Some(p.share.session.clone()),
            ..ShareOptions::default()
        },
        89,
    )
    .await;
    let grant2 = redeem(&app, &bob_same_name, &share2).await;
    connect(
        &app,
        &p.bob,
        &p.grant,
        &grantee_session_id(90),
        "Bob Session 1",
    )
    .await
    .assert_no_content();
    connect(
        &app,
        &bob_same_name,
        &grant2,
        &grantee_session_id(91),
        "Bob Session 2",
    )
    .await
    .assert_no_content();
    app.get("/")
        .acting_as(&alice_user)
        .await
        .assert_inertia()
        .has_count(format!("{alice_meta}.peers").as_str(), 2);

    // Connect enforces the 64-char PostgreSQL column limit on `runs_in` (SV-12).
    app.post(format!("/api/v1/grants/{}/connect", p.grant))
        .token(&p.bob.token)
        .json(json!({
            "grantee_shared_session": grantee_session_id(92),
            "title": "Valid title",
            "runs_in": "x".repeat(65),
            "answering_mode": "live_read_only",
        }))
        .await
        .assert_unprocessable();
}

#[laravel::test]
async fn group_chat_host_remove_member_tightening_and_changed_sessions_fanout(app: Application) {
    use std::sync::Arc;

    use app::relay::hub::{Hub, Signal};

    let fitz_user = user("fitz").await;
    let kris_user = user("kris").await;
    let lum_user = user("lum").await;
    let fitz = enroll(&app, &fitz_user, "fitz-threadripper", 110).await;
    let kris = enroll(&app, &kris_user, "kris-laptop", 111).await;
    let lum = enroll(&app, &lum_user, "lum-laptop", 112).await;

    let hub: Arc<Hub> = laravel::resolve::<Hub>().await.unwrap().into();
    let mut rx = hub.subscribe();
    let drain_sessions_changed =
        |rx: &mut tokio::sync::broadcast::Receiver<app::relay::hub::HubEvent>| -> Vec<i64> {
            let mut devs = Vec::new();
            while let Ok(ev) = rx.try_recv() {
                if matches!(ev.signal, Signal::Changed { ref what } if what == "sessions") {
                    devs.push(ev.device);
                }
            }
            devs
        };

    // Host creates a group share (`group: true, max_redemptions: 100`).
    let (mut body, mut share) = support::share_request(
        &fitz,
        &ShareOptions {
            max_redemptions: 100,
            ..ShareOptions::default()
        },
        113,
    );
    body["group"] = json!(true);
    body["title"] = json!("Business Automation Plan");
    let created = app
        .post("/api/v1/shares")
        .token(&fitz.token)
        .json(body)
        .await;
    created.assert_created();
    share.record = created.json();

    // Kris joins and connects.
    let g_kris = redeem(&app, &kris, &share).await;
    let s_kris = grantee_session_id(114);
    connect(&app, &kris, &g_kris, &s_kris, "Kris Plan")
        .await
        .assert_no_content();
    let _ = drain_sessions_changed(&mut rx);

    // Lum joins and connects -> Changed { what: "sessions" } MUST fan out to Fitz AND Kris!
    let g_lum = redeem(&app, &lum, &share).await;
    let on_join = drain_sessions_changed(&mut rx);
    assert!(
        on_join.contains(&fitz.device_pk) && on_join.contains(&kris.device_pk),
        "redeeming a group share must fan out sessions refresh to host + existing co-members: {on_join:?}"
    );
    let s_lum = grantee_session_id(115);
    connect(&app, &lum, &g_lum, &s_lum, "Lum Plan")
        .await
        .assert_no_content();
    let on_connect = drain_sessions_changed(&mut rx);
    assert!(
        on_connect.contains(&fitz.device_pk)
            && on_connect.contains(&kris.device_pk)
            && on_connect.contains(&lum.device_pk),
        "connecting a group member must fan out sessions refresh to all members: {on_connect:?}"
    );

    // Guests CANNOT remove other members or the host (404).
    app.post(format!(
        "/sessions/{}/members/{}/remove",
        share.session, lum.participant
    ))
    .acting_as(&kris_user)
    .await
    .assert_not_found();
    app.post(format!(
        "/sessions/{s_kris}/members/{}/remove",
        lum.participant
    ))
    .acting_as(&kris_user)
    .await
    .assert_not_found();

    // Host removes Kris (tightening-only, applies immediately, notifies Fitz + Kris + Lum).
    let _ = drain_sessions_changed(&mut rx);
    app.post(format!(
        "/sessions/{}/members/{}/remove",
        share.session, kris.participant
    ))
    .acting_as(&fitz_user)
    .await
    .assert_redirect()
    .assert_session_has("status", "Removed Kris from the chat.");

    let on_remove = drain_sessions_changed(&mut rx);
    assert!(
        on_remove.contains(&fitz.device_pk)
            && on_remove.contains(&kris.device_pk)
            && on_remove.contains(&lum.device_pk),
        "removing a group member must fan out sessions refresh to host, removed member, and remaining co-members: {on_remove:?}"
    );

    // Kris's grant is revoked and orphaned grantee session retired; Lum remains connected.
    connect(&app, &kris, &g_kris, &s_kris, "Kris Plan")
        .await
        .assert_status(410);
    assert_eq!(device_sessions(&app, &kris).await, json!([]));
    assert_eq!(
        device_sessions(&app, &lum).await.as_array().unwrap().len(),
        1
    );
    let fitz_meta = format!("session_meta.{}", share.session);
    app.get("/")
        .acting_as(&fitz_user)
        .await
        .assert_ok()
        .assert_inertia()
        .equals(format!("{fitz_meta}.member_count").as_str(), 2)
        .has_count(format!("{fitz_meta}.peers").as_str(), 1)
        .equals(format!("{fitz_meta}.peers.0.display_name").as_str(), "Lum");

    // Re-add another member (Erin) to verify guest leave fans out to remaining co-members + host.
    let erin_user = user("erin").await;
    let erin = enroll(&app, &erin_user, "erin-laptop", 116).await;
    let g_erin = redeem(&app, &erin, &share).await;
    let s_erin = grantee_session_id(117);
    connect(&app, &erin, &g_erin, &s_erin, "Erin Plan")
        .await
        .assert_no_content();
    let _ = drain_sessions_changed(&mut rx);

    // Erin leaves via DELETE /api/v1/sessions/{s_erin} -> Fitz AND Lum both get Changed("sessions").
    app.delete(format!("/api/v1/sessions/{s_erin}"))
        .token(&erin.token)
        .await
        .assert_no_content();
    let on_leave = drain_sessions_changed(&mut rx);
    assert!(
        on_leave.contains(&fitz.device_pk) && on_leave.contains(&lum.device_pk),
        "guest leaving a group chat must fan out sessions refresh to host and remaining co-members: {on_leave:?}"
    );

    // Host stops the chat -> Lum gets Changed("sessions") and Lum's grantee session retires.
    let _ = drain_sessions_changed(&mut rx);
    app.delete(format!("/api/v1/sessions/{}", share.session))
        .token(&fitz.token)
        .await
        .assert_no_content();
    let on_host_stop = drain_sessions_changed(&mut rx);
    assert!(
        on_host_stop.contains(&lum.device_pk),
        "host stopping a group chat must notify remaining members: {on_host_stop:?}"
    );
    assert_eq!(device_sessions(&app, &lum).await, json!([]));
}
