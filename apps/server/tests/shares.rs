//! Explicit single-session shares: create, show, redeem, max redemptions, grantee pinning,
//! idempotent redemption, revoke, and the public ciphertext-only descriptor.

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
use support::{ShareOptions, create_share, enroll, redeem, share_request, user};

#[laravel::test]
async fn create_show_redeem_and_revoke(app: Application) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let carol_user = user("carol").await;
    let alice = enroll(&app, &alice_user, "alice-laptop", 1).await;
    let bob = enroll(&app, &bob_user, "bob-laptop", 2).await;
    let carol = enroll(&app, &carol_user, "carol-laptop", 3).await;

    let share = create_share(&app, &alice, ShareOptions::default(), 10).await;
    assert_eq!(share.record["id"], share.id.as_str());
    assert_eq!(share.record["owner"], alice.participant.as_str());
    assert_eq!(share.record["owner_device"], alice.id.as_str());
    assert_eq!(share.record["answering_mode"], "shared_context_only");
    assert_eq!(share.record["revoked"], false);
    // Only the SHA-256 verifier is stored, never the redeem token.
    app.assert_database_has(
        "shares",
        json!({ "public_id": share.id.as_str(), "redeem_verifier_hex": hex::encode(share.derived.redeem_verifier) }),
    )
    .await;

    // Not visible to unrelated participants (no existence oracle: 404).
    app.get(format!("/api/v1/shares/{}", share.id))
        .token(&carol.token)
        .await
        .assert_not_found();
    app.get(format!("/api/v1/shares/{}", share.id))
        .token(&alice.token)
        .await
        .assert_ok();

    let grant = redeem(&app, &bob, &share).await;
    // Redemption is idempotent for the same participant and does not consume another use.
    assert_eq!(redeem(&app, &bob, &share).await, grant);
    app.assert_database_has(
        "shares",
        json!({ "public_id": share.id.as_str(), "redeemed_count": 1 }),
    )
    .await;
    app.get(format!("/api/v1/shares/{}", share.id))
        .token(&bob.token)
        .await
        .assert_ok()
        .assert_json_path("owner_keys.sign", alice.public_keys().sign.encode());

    // Only the owner may revoke; revoking kills the link and every grant made through it.
    app.delete(format!("/api/v1/shares/{}", share.id))
        .token(&bob.token)
        .await
        .assert_not_found();
    app.delete(format!("/api/v1/shares/{}", share.id))
        .token(&alice.token)
        .await
        .assert_no_content();
    app.assert_database_missing(
        "grants",
        json!({ "public_id": grant.as_str(), "revoked_at": null }),
    )
    .await;
    app.post(format!("/api/v1/shares/{}/redeem", share.id))
        .token(&carol.token)
        .json(json!({ "redeem_token": B64(share.derived.redeem_token.to_vec()) }))
        .await
        .assert_status(410);
    app.get(format!("/api/v1/s/{}/descriptor", share.id))
        .await
        .assert_not_found();
}

#[laravel::test]
async fn max_redemptions_are_enforced_atomically(app: Application) {
    let owner_user = user("alice").await;
    let owner = enroll(&app, &owner_user, "alice-laptop", 1).await;
    let share = create_share(
        &app,
        &owner,
        ShareOptions {
            max_redemptions: 2,
            ..ShareOptions::default()
        },
        10,
    )
    .await;
    for (i, handle) in ["bob", "carol"].iter().enumerate() {
        let grantee_user = user(handle).await;
        let grantee = enroll(&app, &grantee_user, "laptop", 20 + u8::try_from(i).unwrap()).await;
        redeem(&app, &grantee, &share).await;
    }
    let dave_user = user("dave").await;
    let dave = enroll(&app, &dave_user, "laptop", 30).await;
    app.post(format!("/api/v1/shares/{}/redeem", share.id))
        .token(&dave.token)
        .json(json!({ "redeem_token": B64(share.derived.redeem_token.to_vec()) }))
        .await
        .assert_status(410);
    app.assert_database_count("grants", 2).await;
}

#[laravel::test]
async fn shares_pinned_to_a_grantee_reject_everyone_else(app: Application) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let mallory_user = user("mallory").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let bob = enroll(&app, &bob_user, "laptop", 2).await;
    let mallory = enroll(&app, &mallory_user, "laptop", 3).await;
    let share = create_share(
        &app,
        &alice,
        ShareOptions {
            grantee: Some(&bob.participant),
            ..ShareOptions::default()
        },
        10,
    )
    .await;
    // Even holding the full link, Mallory is refused and burns no redemption.
    app.post(format!("/api/v1/shares/{}/redeem", share.id))
        .token(&mallory.token)
        .json(json!({ "redeem_token": B64(share.derived.redeem_token.to_vec()) }))
        .await
        .assert_forbidden();
    redeem(&app, &bob, &share).await;
}

#[laravel::test]
async fn share_creation_validates_every_field(app: Application) {
    let alice_user = user("alice").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let bob_user = user("bob").await;
    let bob = enroll(&app, &bob_user, "laptop", 2).await;
    let (base, _) = share_request(&alice, &ShareOptions::default(), 10);

    let mut cases = Vec::new();
    for (field, value) in [
        ("title", json!("")),
        ("redeem_verifier", json!(B64(vec![1; 16]))),
        ("sealed_descriptor", json!(B64(vec![1; 8]))),
        ("expires_at", json!(1)),
        ("expires_at", json!(support::now_ms() + 31 * 86_400_000)),
        ("max_redemptions", json!(101)),
    ] {
        let mut body = base.clone();
        body[field] = value;
        cases.push((field, body));
    }
    for (field, body) in cases {
        app.post("/api/v1/shares")
            .token(&alice.token)
            .json(body)
            .await
            .assert_unprocessable();
        let _ = field;
    }
    // A session id that already belongs to another device is refused.
    let share = create_share(&app, &alice, ShareOptions::default(), 11).await;
    let (mut hijack, _) = share_request(&bob, &ShareOptions::default(), 12);
    hijack["shared_session"] = json!(share.session);
    app.post("/api/v1/shares")
        .token(&bob.token)
        .json(hijack)
        .await
        .assert_forbidden();
    // Reusing a client-minted share id conflicts.
    let (mut duplicate, _) = share_request(&alice, &ShareOptions::default(), 13);
    duplicate["id"] = json!(share.id);
    app.post("/api/v1/shares")
        .token(&alice.token)
        .json(duplicate)
        .await
        .assert_status(409);
}

#[laravel::test]
async fn same_user_second_device_can_redeem_and_relay_while_same_device_is_rejected(
    app: Application,
) {
    let alice_user = user("alice").await;
    let desktop = enroll(&app, &alice_user, "workstation", 1).await;
    let office = enroll(&app, &alice_user, "office-pc", 2).await;

    let share = create_share(
        &app,
        &desktop,
        ShareOptions {
            grantee: Some(&desktop.participant),
            ..ShareOptions::default()
        },
        10,
    )
    .await;

    // Same device cannot redeem its own share.
    app.post(format!("/api/v1/shares/{}/redeem", share.id))
        .token(&desktop.token)
        .json(json!({ "redeem_token": B64(share.derived.redeem_token.to_vec()) }))
        .await
        .assert_unprocessable();

    // Another computer owned by the same person CAN redeem and exchange envelopes both ways.
    let grant = redeem(&app, &office, &share).await;
    let (_, req) = support::seal(&office, &desktop, &grant, b"ping-office", 60, 11);
    assert_eq!(
        support::post_envelope(&app, &office, &req).await["outcome"],
        "accepted"
    );
    let (_, reply) = support::seal(&desktop, &office, &grant, b"pong-desktop", 60, 12);
    assert_eq!(
        support::post_envelope(&app, &desktop, &reply).await["outcome"],
        "accepted"
    );
}

#[laravel::test]
async fn the_public_descriptor_is_ciphertext_only_and_not_cacheable(app: Application) {
    let alice_user = user("alice").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let share = create_share(&app, &alice, ShareOptions::default(), 10).await;
    let response = app.get(format!("/api/v1/s/{}/descriptor", share.id)).await;
    response
        .assert_ok()
        .assert_header("cache-control", "no-store")
        .assert_header("referrer-policy", "no-referrer")
        .assert_json_path("share", share.id.as_str())
        .assert_json_path("owner_display", "Alice");
    let sealed = B64::decode(response.json()["sealed_descriptor"].as_str().unwrap()).unwrap();
    let opened = agentchat_crypto::open_share_descriptor(
        &share.derived.descriptor_aes_key,
        &share.id,
        sealed.as_bytes(),
    )
    .unwrap();
    let descriptor: agentchat_protocol::ShareDescriptor = serde_json::from_slice(&opened).unwrap();
    assert_eq!(descriptor.session_label, "billing-api");
    assert!(!response.text().contains("billing-api"));
}

#[laravel::test]
async fn stopped_session_or_revoked_owner_closes_share_links(app: Application) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let bob = enroll(&app, &bob_user, "laptop", 2).await;

    let stopped = create_share(&app, &alice, ShareOptions::default(), 10).await;
    app.delete(format!("/api/v1/sessions/{}", stopped.session))
        .token(&alice.token)
        .await
        .assert_no_content();
    app.get(format!("/s/{}", stopped.id))
        .await
        .assert_not_found();
    app.get(format!("/api/v1/s/{}/descriptor", stopped.id))
        .await
        .assert_not_found();
    app.post(format!("/api/v1/shares/{}/redeem", stopped.id))
        .token(&bob.token)
        .json(json!({ "redeem_token": B64(stopped.derived.redeem_token.to_vec()) }))
        .await
        .assert_status(410);

    let revoked = create_share(&app, &alice, ShareOptions::default(), 11).await;
    app.post(format!("/devices/{}/revoke", alice.id))
        .acting_as(&alice_user)
        .await
        .assert_redirect();
    app.get(format!("/s/{}", revoked.id))
        .await
        .assert_not_found();
    app.get(format!("/api/v1/s/{}/descriptor", revoked.id))
        .await
        .assert_not_found();
    app.post(format!("/api/v1/shares/{}/redeem", revoked.id))
        .token(&bob.token)
        .json(json!({ "redeem_token": B64(revoked.derived.redeem_token.to_vec()) }))
        .await
        .assert_status(410);
}

#[laravel::test]
async fn redeem_rolls_back_consumed_redemption_when_grant_insert_fails(app: Application) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice = enroll(&app, &alice_user, "laptop", 41).await;
    let bob = enroll(&app, &bob_user, "laptop", 42).await;
    let share = create_share(
        &app,
        &alice,
        ShareOptions {
            max_redemptions: 1,
            ..ShareOptions::default()
        },
        43,
    )
    .await;

    // Simulate a database error during `insert_grant` after `consume_redemption` runs.
    laravel::db::default_connection()
        .unwrap()
        .query(
            "CREATE TEMP TRIGGER fail_grant_insert \
             BEFORE INSERT ON grants \
             BEGIN SELECT RAISE(ABORT, 'simulated grant insert failure'); END",
        )
        .statement()
        .await
        .unwrap();

    app.post(format!("/api/v1/shares/{}/redeem", share.id))
        .token(&bob.token)
        .json(json!({ "redeem_token": B64(share.derived.redeem_token.to_vec()) }))
        .await
        .assert_server_error();

    laravel::db::default_connection()
        .unwrap()
        .query("DROP TRIGGER fail_grant_insert")
        .statement()
        .await
        .unwrap();

    // The redemption counter must NOT have been burned.
    app.assert_database_has(
        "shares",
        json!({ "public_id": share.id.as_str(), "redeemed_count": 0 }),
    )
    .await;
    app.assert_database_empty("grants").await;

    // Bob can now redeem the single-use share cleanly.
    let _grant = redeem(&app, &bob, &share).await;
    app.assert_database_has(
        "shares",
        json!({ "public_id": share.id.as_str(), "redeemed_count": 1 }),
    )
    .await;
}

#[laravel::test]
async fn rejected_duplicate_share_leaves_session_unchanged_and_enforces_64_char_labels(
    app: Application,
) {
    let alice_user = user("alice").await;
    let alice = enroll(&app, &alice_user, "laptop", 51).await;
    let original = create_share(&app, &alice, ShareOptions::default(), 52).await;

    // Stop the session first so we can verify a failed share creation does NOT reactivate or
    // overwrite its title/mode (SV-09).
    app.delete(format!("/api/v1/sessions/{}", original.session))
        .token(&alice.token)
        .await
        .assert_no_content();
    let stopped_before = app::store::shares::find_session_by_public_id(original.session.as_str())
        .await
        .unwrap()
        .unwrap();
    assert!(stopped_before.stopped_at.is_some());

    let (mut dup, _) = share_request(
        &alice,
        &ShareOptions {
            session: Some(original.session.clone()),
            ..ShareOptions::default()
        },
        53,
    );
    dup["id"] = json!(original.id);
    dup["title"] = json!("Hijacked Title");
    dup["answering_mode"] = json!("live_read_only");
    app.post("/api/v1/shares")
        .token(&alice.token)
        .json(dup)
        .await
        .assert_status(409);

    let stopped_after = app::store::shares::find_session_by_public_id(original.session.as_str())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stopped_after.stopped_at, stopped_before.stopped_at);
    assert_eq!(stopped_after.title, stopped_before.title);
    assert_eq!(stopped_after.answering_mode, stopped_before.answering_mode);

    // 64-character runs_in / harness pass; 65-character values fail with 422 before mutating DB (SV-12).
    let (mut ok64, _) = share_request(&alice, &ShareOptions::default(), 54);
    ok64["runs_in"] = json!("a".repeat(64));
    ok64["public_meta"]["harness"] = json!("é".repeat(64));
    app.post("/api/v1/shares")
        .token(&alice.token)
        .json(ok64)
        .await
        .assert_created();

    let (mut too_long_runs, _) = share_request(&alice, &ShareOptions::default(), 55);
    too_long_runs["runs_in"] = json!("a".repeat(65));
    app.post("/api/v1/shares")
        .token(&alice.token)
        .json(too_long_runs)
        .await
        .assert_unprocessable();

    let (mut too_long_harness, _) = share_request(&alice, &ShareOptions::default(), 56);
    too_long_harness["public_meta"]["harness"] = json!("é".repeat(65));
    app.post("/api/v1/shares")
        .token(&alice.token)
        .json(too_long_harness)
        .await
        .assert_unprocessable();
}

#[laravel::test]
async fn single_use_share_binds_to_first_redeeming_device_and_revocation_retry_cleans_children(
    app: Application,
) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice = enroll(&app, &alice_user, "alice-laptop", 60).await;
    let bob1 = enroll(&app, &bob_user, "bob-laptop", 61).await;
    let bob2 = enroll(&app, &bob_user, "bob-desktop", 62).await;

    let share = create_share(
        &app,
        &alice,
        ShareOptions {
            grantee: Some(&bob1.participant),
            max_redemptions: 1,
            ..ShareOptions::default()
        },
        63,
    )
    .await;

    let g1 = redeem(&app, &bob1, &share).await;
    // Same device retry is idempotent.
    assert_eq!(redeem(&app, &bob1, &share).await, g1);
    // Second device of the same grantee gets explicit 410 on a single-use share (SV-65).
    app.post(format!("/api/v1/shares/{}/redeem", share.id))
        .token(&bob2.token)
        .json(json!({ "redeem_token": B64(share.derived.redeem_token.to_vec()) }))
        .await
        .assert_status(410);

    // Simulate a partial device revocation (only devices.revoked_at set) and verify retry cleans up children (SV-07).
    assert!(
        app::store::devices::revoke(alice.device_pk, alice_user.id)
            .await
            .unwrap()
    );
    app.post(format!("/devices/{}/revoke", alice.id))
        .acting_as(&alice_user)
        .await
        .assert_redirect();
    app.assert_database_missing(
        "grants",
        json!({ "public_id": g1.as_str(), "revoked_at": null }),
    )
    .await;
    app.assert_database_missing(
        "shares",
        json!({ "public_id": share.id.as_str(), "revoked_at": null }),
    )
    .await;
}

#[laravel::test]
async fn reusable_group_share_grants_distinct_grants_per_device_for_same_user(app: Application) {
    let fitz_user = user("fitz").await;
    let kris_user = user("kris").await;
    let fitz = enroll(&app, &fitz_user, "fitz-desktop", 70).await;
    let kris_laptop = enroll(&app, &kris_user, "kris-laptop", 71).await;
    let kris_desktop = enroll(&app, &kris_user, "kris-desktop", 72).await;

    let (mut body, mut share) = share_request(
        &fitz,
        &ShareOptions {
            max_redemptions: 100,
            ..ShareOptions::default()
        },
        73,
    );
    body["group"] = json!(true);
    let created = app
        .post("/api/v1/shares")
        .token(&fitz.token)
        .json(body)
        .await;
    created.assert_created();
    share.record = created.json();

    // Device 1 redeems and gets grant g1; repeating on device 1 is idempotent.
    let g1 = redeem(&app, &kris_laptop, &share).await;
    assert_eq!(redeem(&app, &kris_laptop, &share).await, g1);
    app.assert_database_has(
        "shares",
        json!({ "public_id": share.id.as_str(), "redeemed_count": 1 }),
    )
    .await;

    // Device 2 of the same user gets a DISTINCT grant g2 (no collision with device 1).
    let g2 = redeem(&app, &kris_desktop, &share).await;
    assert_ne!(g1, g2);
    assert_eq!(redeem(&app, &kris_desktop, &share).await, g2);
    app.assert_database_has(
        "shares",
        json!({ "public_id": share.id.as_str(), "redeemed_count": 2 }),
    )
    .await;

    // Both devices can view the share and connect their own paired sessions without clobbering.
    for (dev, grant, seed, title) in [
        (&kris_laptop, &g1, 74u8, "Kris Laptop Plan"),
        (&kris_desktop, &g2, 75u8, "Kris Desktop Plan"),
    ] {
        app.get(format!("/api/v1/shares/{}", share.id))
            .token(&dev.token)
            .await
            .assert_ok();
        let ss = agentchat_protocol::SharedSessionId::from_timestamp_and_random(
            support::now_ms(),
            support::random10(&mut support::rng(seed)),
        );
        app.post(format!("/api/v1/grants/{grant}/connect"))
            .token(&dev.token)
            .json(json!({
                "grantee_shared_session": ss,
                "title": title,
                "runs_in": "Codex",
                "answering_mode": "live_read_only",
                "wakes_by_itself": true,
            }))
            .await
            .assert_no_content();
    }
    app.get("/api/v1/sessions")
        .token(&kris_laptop.token)
        .await
        .assert_ok()
        .assert_json_count(1);
    app.get("/api/v1/sessions")
        .token(&kris_desktop.token)
        .await
        .assert_ok()
        .assert_json_count(1);
}

async fn create_group_share(
    app: &Application,
    owner: &support::TestDevice,
    seed: u8,
) -> support::TestShare {
    let (mut body, share) = share_request(
        owner,
        &ShareOptions {
            max_redemptions: 10,
            ..ShareOptions::default()
        },
        seed,
    );
    body["group"] = json!(true);
    app.post("/api/v1/shares")
        .token(&owner.token)
        .json(body)
        .await
        .assert_created();
    share
}

#[laravel::test]
async fn group_share_redemption_grants_non_expiring_lifetime_while_invite_link_expires(
    app: Application,
) {
    let fitz_user = user("fitz").await;
    let lum_user = user("lum").await;
    let kris_user = user("kris").await;
    let fitz = enroll(&app, &fitz_user, "threadripper", 81).await;
    let lum = enroll(&app, &lum_user, "office", 82).await;
    let kris = enroll(&app, &kris_user, "kb-office", 83).await;

    let group_share = create_group_share(&app, &fitz, 84).await;
    let solo_share = create_share(
        &app,
        &fitz,
        ShareOptions {
            max_redemptions: 1,
            ..ShareOptions::default()
        },
        85,
    )
    .await;

    let group_grant_id = redeem(&app, &lum, &group_share).await;
    let solo_grant_id = redeem(&app, &kris, &solo_share).await;

    let group_grant = app::store::shares::find_grant_by_public_id(group_grant_id.as_str())
        .await
        .unwrap()
        .unwrap();
    let solo_grant = app::store::shares::find_grant_by_public_id(solo_grant_id.as_str())
        .await
        .unwrap()
        .unwrap();

    assert!(
        group_grant.expires_at >= app::store::shares::ROOM_GRANT_NON_EXPIRING_AT,
        "joined group-room grant must not inherit short invite TTL"
    );
    assert!(
        solo_grant.expires_at < app::store::shares::ROOM_GRANT_NON_EXPIRING_AT,
        "non-group 1:1 grant keeps standard GRANT_LIFETIME_MS"
    );

    // Expire the group invite link itself: new unredeemed callers are rejected with 410,
    // while Lum's already-joined grant remains active in GET /api/v1/grants!
    let past = i64::try_from(support::now_ms()).unwrap() - 10_000;
    let group_share_id = group_share.id.to_string();
    laravel::db::query!("UPDATE shares SET expires_at = {past} WHERE public_id = {group_share_id}")
        .update()
        .await
        .unwrap();

    app.post(format!("/api/v1/shares/{}/redeem", group_share.id))
        .token(&kris.token)
        .json(json!({ "redeem_token": B64(group_share.derived.redeem_token.to_vec()) }))
        .await
        .assert_status(410);

    let lum_grants_json = app
        .get("/api/v1/grants")
        .token(&lum.token)
        .await
        .assert_ok()
        .json();
    let lum_grants: Vec<agentchat_server_contract::ActiveDeviceGrantDto> =
        serde_json::from_value(lum_grants_json).unwrap();
    assert!(
        lum_grants.iter().any(|g| g.grant == group_grant_id),
        "joined group member grant stays active after invite link expires"
    );
}

#[laravel::test]
async fn migration_lifts_only_active_non_revoked_group_grants(app: Application) {
    let fitz_user = user("fitz").await;
    let lum_user = user("lum").await;
    let kris_user = user("kris").await;
    let bot_user = user("bot").await;
    let fitz = enroll(&app, &fitz_user, "threadripper", 91).await;
    let lum = enroll(&app, &lum_user, "office", 92).await;
    let kris = enroll(&app, &kris_user, "kb-office", 93).await;
    let bot = enroll(&app, &bot_user, "grokbot", 94).await;

    let group_share = create_group_share(&app, &fitz, 95).await;
    let solo_share = create_share(
        &app,
        &fitz,
        ShareOptions {
            max_redemptions: 1,
            ..ShareOptions::default()
        },
        96,
    )
    .await;

    let g_active = redeem(&app, &lum, &group_share).await;
    let g_expired = redeem(&app, &kris, &group_share).await;
    let g_revoked = redeem(&app, &bot, &group_share).await;
    let g_solo = redeem(&app, &lum, &solo_share).await;

    let now = i64::try_from(support::now_ms()).unwrap();
    let short_future = now + 3 * 86_400_000;
    let past = now - 60_000;
    let g_active_s = g_active.to_string();
    let g_expired_s = g_expired.to_string();
    let g_revoked_s = g_revoked.to_string();
    let g_solo_s = g_solo.to_string();
    laravel::db::query!(
        "UPDATE grants SET expires_at = {short_future} WHERE public_id IN ({g_active_s}, {g_revoked_s}, {g_solo_s})"
    )
    .update()
    .await
    .unwrap();
    laravel::db::query!("UPDATE grants SET expires_at = {past} WHERE public_id = {g_expired_s}")
        .update()
        .await
        .unwrap();
    laravel::db::query!("UPDATE grants SET revoked_at = {now} WHERE public_id = {g_revoked_s}")
        .update()
        .await
        .unwrap();

    // Run the exact migration SQL against the live test DB.
    let target = app::store::shares::ROOM_GRANT_NON_EXPIRING_AT;
    laravel::db::query!(
        "UPDATE grants SET expires_at = {target} \
         WHERE revoked_at IS NULL \
           AND expires_at > {now} \
           AND expires_at < {target} \
           AND shared_session_id IN ( \
               SELECT id FROM shared_sessions WHERE group_chat = TRUE AND stopped_at IS NULL \
           ) \
           AND ( \
               share_id IS NULL \
               OR share_id IN (SELECT id FROM shares WHERE group_chat = TRUE AND revoked_at IS NULL) \
           )"
    )
    .update()
    .await
    .unwrap();

    let after_active = app::store::shares::find_grant_by_public_id(g_active.as_str())
        .await
        .unwrap()
        .unwrap();
    let after_expired = app::store::shares::find_grant_by_public_id(g_expired.as_str())
        .await
        .unwrap()
        .unwrap();
    let after_revoked = app::store::shares::find_grant_by_public_id(g_revoked.as_str())
        .await
        .unwrap()
        .unwrap();
    let after_solo = app::store::shares::find_grant_by_public_id(g_solo.as_str())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        after_active.expires_at,
        app::store::shares::ROOM_GRANT_NON_EXPIRING_AT
    );
    assert_eq!(after_expired.expires_at, past);
    assert_eq!(after_revoked.expires_at, short_future);
    assert_eq!(after_solo.expires_at, short_future);
}
