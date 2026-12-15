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

    // Revoked share => revoked grant => BOTH directions are rejected for new submissions (SV-29),
    // while already-queued rows committed before revocation stay in the mailbox for delivery.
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

    // TTL beyond 7 days, already expired, and from the future.
    let (_, too_long) = seal(&p.bob, &p.alice, &p.grant, b"x", 604_801, 42);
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
    // Retrying an already-stored envelope succeeds even when the device rate limit is exhausted (SV-41).
    let (retry_id, retry_env) = seal(&p.alice, &p.bob, &p.grant, b"already-accepted", 3_600, 62);
    assert_eq!(
        post_envelope(&app, &p.alice, &retry_env).await["outcome"],
        "accepted"
    );
    // Stored `size_bytes` equals the exact canonical serialized JSON byte length (SV-52).
    let expected_size = i64::try_from(serde_json::to_string(&retry_env).unwrap().len()).unwrap();
    let retry_id_str = retry_id.as_str();
    let stored_size: i64 =
        laravel::db::query!("SELECT size_bytes FROM mailbox WHERE envelope_id = {retry_id_str}")
            .scalar::<i64>()
            .await
            .unwrap()
            .unwrap();
    assert_eq!(stored_size, expected_size);

    let alice_key = format!("relay-send:{}", p.alice.device_pk);
    for _ in 0..600 {
        laravel::rate_limit::hit(&alice_key, limit).await.unwrap();
    }
    let retry_out = post_envelope(&app, &p.alice, &retry_env).await;
    assert_eq!(retry_out["outcome"], "accepted");
    assert_eq!(retry_out["id"], retry_id.as_str());
}

#[laravel::test]
async fn mailbox_enforces_per_grant_and_per_recipient_quotas_without_penalizing_retries(
    app: Application,
) {
    use app::domain::limits::{
        MAILBOX_MAX_BYTES_PER_GRANT, MAILBOX_MAX_BYTES_PER_RECIPIENT,
        MAILBOX_MAX_ROWS_PER_RECIPIENT,
    };

    let p = pair(&app).await;
    let carol_user = user("carol").await;
    let carol = enroll(&app, &carol_user, "carol-laptop", 62).await;
    let carol_share = support::create_share(
        &app,
        &p.alice,
        support::ShareOptions {
            session: Some(p.share.session.clone()),
            ..support::ShareOptions::default()
        },
        63,
    )
    .await;
    let carol_grant = support::redeem(&app, &carol, &carol_share).await;

    let bob_grant_row = app::store::shares::find_grant_by_public_id(p.grant.as_str())
        .await
        .unwrap()
        .unwrap();
    let carol_grant_row = app::store::shares::find_grant_by_public_id(carol_grant.as_str())
        .await
        .unwrap()
        .unwrap();

    // 1. Store one real envelope from Bob, then top up Bob's grant to the exact 16 MiB cap.
    let (retry_id, retry_env) = seal(&p.bob, &p.alice, &p.grant, b"retry-me", 3_600, 64);
    assert_eq!(
        post_envelope(&app, &p.bob, &retry_env).await["outcome"],
        "accepted"
    );
    let bob_grant_pk = bob_grant_row.id;
    let carol_grant_pk = carol_grant_row.id;
    let alice_pk = p.alice.device_pk;
    let carol_pk = carol.device_pk;
    let used: i64 = laravel::db::query!(
        "SELECT COALESCE(SUM(size_bytes), 0) FROM mailbox WHERE grant_id = {bob_grant_pk}"
    )
    .scalar::<i64>()
    .await
    .unwrap()
    .unwrap();
    let filler_bytes = MAILBOX_MAX_BYTES_PER_GRANT - used;
    let expires_at = i64::try_from(support::now_ms()).unwrap() + 3_600_000;
    let retry_json = serde_json::to_string(&retry_env).unwrap();
    assert_eq!(
        app::store::mailbox::insert(app::store::mailbox::NewItem {
            envelope_id: "ev_01J0000000000000000GRANT1",
            to_device_id: alice_pk,
            from_device_id: p.bob.device_pk,
            grant_id: bob_grant_pk,
            sealed_json: &retry_json,
            size_bytes: filler_bytes,
            expires_at,
        })
        .await
        .unwrap(),
        app::store::mailbox::Inserted::New(2)
    );

    // A new envelope on Bob's full grant is rejected as `rate_limited`.
    assert_rejected(
        &send(&app, &p.bob, &p.alice, &p.grant, 65).await,
        "rate_limited",
    );
    // An idempotent retry of the already-stored envelope succeeds and consumes zero extra quota.
    let retry_out = post_envelope(&app, &p.bob, &retry_env).await;
    assert_eq!(retry_out["outcome"], "accepted");
    assert_eq!(retry_out["id"], retry_id.as_str());

    // Carol's separate grant to Alice still works while Bob's grant is full.
    let (_, carol_env) = seal(&carol, &p.alice, &carol_grant, b"carol-ok", 3_600, 66);
    assert_eq!(
        post_envelope(&app, &carol, &carol_env).await["outcome"],
        "accepted"
    );

    // 2. Per-recipient 64 MiB byte quota: push Alice's total active mailbox bytes to 64 MiB.
    let total_used: i64 = laravel::db::query!(
        "SELECT COALESCE(SUM(size_bytes), 0) FROM mailbox WHERE to_device_id = {alice_pk}"
    )
    .scalar::<i64>()
    .await
    .unwrap()
    .unwrap();
    let remaining = MAILBOX_MAX_BYTES_PER_RECIPIENT - total_used;
    let now = i64::try_from(support::now_ms()).unwrap();
    let sealed_json = serde_json::to_string(&carol_env).unwrap();
    laravel::db::query!(
        "INSERT INTO mailbox (envelope_id, to_device_id, from_device_id, grant_id, sealed_json, \
         size_bytes, expires_at, created_at) VALUES ('ev_01J0000000000000000RECIP1', {alice_pk}, \
         {carol_pk}, {bob_grant_pk}, {sealed_json}, {remaining}, {expires_at}, {now})"
    )
    .insert()
    .await
    .unwrap();
    // Even though Carol's grant is well under 16 MiB, Alice's recipient byte quota is now full.
    assert_rejected(
        &send(&app, &carol, &p.alice, &carol_grant, 67).await,
        "rate_limited",
    );
    // Retrying Carol's already-stored envelope still succeeds.
    assert_eq!(
        post_envelope(&app, &carol, &carol_env).await["outcome"],
        "accepted"
    );

    // 3. Per-recipient row quota (1000 rows): clear mailbox, insert 1000 tiny rows, reject 1001st.
    laravel::db::query!("DELETE FROM mailbox")
        .delete()
        .await
        .unwrap();
    let (_, seed_env) = seal(&carol, &p.alice, &carol_grant, b"row0", 3_600, 68);
    assert_eq!(
        post_envelope(&app, &carol, &seed_env).await["outcome"],
        "accepted"
    );
    let seed_json = serde_json::to_string(&seed_env).unwrap();
    for i in 1..MAILBOX_MAX_ROWS_PER_RECIPIENT {
        let env_id = format!("ev_row_{i:020}");
        laravel::db::query!(
            "INSERT INTO mailbox (envelope_id, to_device_id, from_device_id, grant_id, sealed_json, \
             size_bytes, expires_at, created_at) VALUES ({env_id}, {alice_pk}, {carol_pk}, \
             {carol_grant_pk}, {seed_json}, 1, {expires_at}, {now})"
        )
        .insert()
        .await
        .unwrap();
    }
    assert_rejected(
        &send(&app, &carol, &p.alice, &carol_grant, 69).await,
        "rate_limited",
    );
    // Idempotent retry at the 1000-row ceiling still succeeds.
    assert_eq!(
        post_envelope(&app, &carol, &seed_env).await["outcome"],
        "accepted"
    );
}
