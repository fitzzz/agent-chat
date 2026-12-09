//! The relay intake pipeline end to end over `POST /api/v1/mailbox`: signature verification,
//! sender binding, the relation truth table against real grants, timing, size, idempotency.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use agentchat_protocol::{B64, GrantId, SealedEnvelope};
use laravel::testing::prelude::*;
use serde_json::json;
use support::{TestDevice, enroll, pair, post_envelope, seal, user};

fn assert_rejected(outcome: &serde_json::Value, code: &str) {
    assert_eq!(outcome["outcome"], "rejected", "{outcome}");
    assert_eq!(outcome["code"], code, "{outcome}");
}

async fn send(
    app: &Application,
    from: &TestDevice,
    to: &TestDevice,
    grant: &GrantId,
    seed: u8,
) -> serde_json::Value {
    let (_, sealed) = seal(from, to, grant, b"ciphertext-only", 3_600, seed);
    post_envelope(app, from, &sealed).await
}

#[laravel::test]
async fn relation_truth_table_over_http(app: Application) {
    let p = pair(&app).await;
    let carol_user = user("carol").await;
    let carol = enroll(&app, &carol_user, "carol-laptop", 9).await;
    let alice_user = app::store::users::find(p.alice.user_pk)
        .await
        .unwrap()
        .unwrap();
    let alice_phone = enroll(&app, &alice_user, "alice-phone", 8).await;

    // Allowed: grantee -> owner device, owner device -> grantee.
    let accepted = send(&app, &p.bob, &p.alice, &p.grant, 20).await;
    assert_eq!(accepted["outcome"], "accepted", "{accepted}");
    assert_eq!(accepted["live"], false);
    assert_eq!(
        send(&app, &p.alice, &p.bob, &p.grant, 21).await["outcome"],
        "accepted"
    );

    // Denied: unrelated participants, the owner's other device, made-up grants.
    assert_rejected(
        &send(&app, &carol, &p.alice, &p.grant, 22).await,
        "not_authorized",
    );
    assert_rejected(
        &send(&app, &p.alice, &carol, &p.grant, 23).await,
        "not_authorized",
    );
    assert_rejected(
        &send(&app, &p.bob, &alice_phone, &p.grant, 24).await,
        "not_authorized",
    );
    assert_rejected(
        &send(&app, &alice_phone, &p.bob, &p.grant, 25).await,
        "not_authorized",
    );
    let fake = GrantId::from_timestamp_and_random(support::now_ms(), [9; 10]);
    assert_rejected(
        &send(&app, &p.bob, &p.alice, &fake, 26).await,
        "not_authorized",
    );

    // Muted grantee: requests stop, owner notices still flow.
    let grant = p.grant.as_str();
    laravel::db::query!("UPDATE grants SET muted = true WHERE public_id = {grant}")
        .update()
        .await
        .unwrap();
    assert_rejected(
        &send(&app, &p.bob, &p.alice, &p.grant, 27).await,
        "policy_denied",
    );
    assert_eq!(
        send(&app, &p.alice, &p.bob, &p.grant, 28).await["outcome"],
        "accepted"
    );

    // Revoked share => revoked grant => both directions closed.
    app.delete(format!("/api/v1/shares/{}", p.share.id))
        .token(&p.alice.token)
        .await
        .assert_no_content();
    assert_rejected(
        &send(&app, &p.bob, &p.alice, &p.grant, 29).await,
        "not_authorized",
    );
    assert_rejected(
        &send(&app, &p.alice, &p.bob, &p.grant, 30).await,
        "not_authorized",
    );
    app.assert_database_count("mailbox", 3).await;
}

#[laravel::test]
async fn forged_tampered_and_spoofed_envelopes_are_rejected(app: Application) {
    let p = pair(&app).await;

    // Bob signs, but Alice's token submits it: the sender must be the authenticated device.
    let (_, from_bob) = seal(&p.bob, &p.alice, &p.grant, b"x", 3_600, 40);
    assert_rejected(
        &post_envelope(&app, &p.alice, &from_bob).await,
        "not_authorized",
    );

    // Tampered ciphertext breaks the Ed25519 signature.
    let (_, mut tampered) = seal(&p.bob, &p.alice, &p.grant, b"x", 3_600, 41);
    tampered.ct.0[0] ^= 1;
    assert_rejected(
        &post_envelope(&app, &p.bob, &tampered).await,
        "not_authorized",
    );

    // Garbage header.
    let garbage = SealedEnvelope {
        hdr: B64(b"not json".to_vec()),
        enc: B64(vec![0; 32]),
        ct: B64(vec![0; 32]),
        sig: B64(vec![0; 64]),
    };
    assert_rejected(
        &post_envelope(&app, &p.bob, &garbage).await,
        "policy_denied",
    );

    // TTL beyond 72 h, already expired, and from the future.
    let (_, too_long) = seal(&p.bob, &p.alice, &p.grant, b"x", 259_201, 42);
    assert_rejected(
        &post_envelope(&app, &p.bob, &too_long).await,
        "policy_denied",
    );
    let (_, stale) = seal(&p.bob, &p.alice, &p.grant, b"x", 60, 43);
    app.travel(2.minutes());
    assert_rejected(&post_envelope(&app, &p.bob, &stale).await, "expired");
    app.travel_back();
    app.travel(10.minutes());
    let (_, future) = seal(&p.bob, &p.alice, &p.grant, b"x", 3_600, 44);
    app.travel_back();
    assert_rejected(&post_envelope(&app, &p.bob, &future).await, "policy_denied");

    // Over `max_envelope_bytes`.
    let (_, huge) = seal(&p.bob, &p.alice, &p.grant, &vec![0u8; 262_144], 3_600, 45);
    assert_rejected(&post_envelope(&app, &p.bob, &huge).await, "too_large");

    app.assert_database_empty("mailbox").await;
}

#[laravel::test]
async fn retries_are_idempotent_by_envelope_id(app: Application) {
    let p = pair(&app).await;
    let (id, sealed) = seal(&p.bob, &p.alice, &p.grant, b"x", 3_600, 50);
    let first = post_envelope(&app, &p.bob, &sealed).await;
    let second = post_envelope(&app, &p.bob, &sealed).await;
    assert_eq!(first["outcome"], "accepted");
    assert_eq!(second["outcome"], "accepted");
    assert_eq!(second["id"], id.as_str());
    app.assert_database_count("mailbox", 1).await;
    app.assert_database_has("mailbox", json!({ "envelope_id": id.as_str() }))
        .await;
}

#[laravel::test]
async fn sends_are_rate_limited_per_device(app: Application) {
    let p = pair(&app).await;
    let key = format!("relay-send:{}", p.bob.device_pk);
    let limit = laravel::rate_limit::Limit::per(600, 10.minutes());
    for _ in 0..600 {
        laravel::rate_limit::hit(&key, limit).await.unwrap();
    }
    assert_rejected(
        &send(&app, &p.bob, &p.alice, &p.grant, 60).await,
        "rate_limited",
    );
    // Other devices are unaffected.
    assert_eq!(
        send(&app, &p.alice, &p.bob, &p.grant, 61).await["outcome"],
        "accepted"
    );
}
