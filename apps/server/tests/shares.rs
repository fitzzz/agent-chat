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
