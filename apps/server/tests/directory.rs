//! Session- and friend-scoped directory visibility, device key bundle distribution, and presence
//! scoping (zero global user leakage on the public network, P-17/T-53).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use app::store::friends;
use laravel::testing::prelude::*;
use serde_json::json;
use support::{enroll, pair, user};

async fn befriend(a: i64, b: i64) {
    friends::send_request(a, b).await.unwrap();
    assert!(friends::accept(b, a).await.unwrap());
}

#[laravel::test]
async fn directory_search_scopes_to_self_friends_and_sessions_and_hides_strangers(
    app: Application,
) {
    let alice_user = user("alice").await;
    let alicia_user = user("alicia").await;
    let _stranger_bob = user("bob").await;
    let alice = enroll(&app, &alice_user, "alice-laptop", 1).await;
    let old = enroll(&app, &alice_user, "alice-old-desktop", 2).await;
    app.post(format!("/devices/{}/revoke", old.id))
        .acting_as(&alice_user)
        .await
        .assert_redirect();

    // Before befriending Alicia, Alice sees ONLY herself on both /api/v1/directory and /api/v1/people.
    app.get("/api/v1/directory?q=ALI")
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.handle", "alice");
    app.get("/api/v1/people")
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.handle", "alice");

    // Once Alice and Alicia are accepted friends, Alicia appears while stranger Bob remains hidden.
    befriend(alice_user.id, alicia_user.id).await;

    let response = app.get("/api/v1/directory?q=ALI").token(&alice.token).await;
    response
        .assert_ok()
        .assert_json_count(2)
        .assert_json_path("0.handle", "alice")
        .assert_json_path("1.handle", "alicia")
        .assert_json_count_at("0.devices", 1)
        .assert_json_path("0.devices.0.name", "alice-laptop")
        .assert_json_path("0.online", true);
    assert!(
        !response.text().contains("@example.com"),
        "emails must never leave the server"
    );
    assert!(
        !response.text().contains("token"),
        "token material must never leave the server"
    );

    // Active device names match directory search; revoked device names never match.
    app.get("/api/v1/directory?q=alice-laptop")
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.handle", "alice");
    app.get("/api/v1/directory?q=alice-old-desktop")
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count(0);

    // LIKE wildcards in the query are literals.
    app.get("/api/v1/directory?q=%25")
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count(0);
    // Unfiltered query still returns only self + friend (never stranger Bob).
    app.get("/api/v1/directory")
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count(2);
    app.get("/api/v1/people")
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count(2);
    app.get(format!("/api/v1/directory?q={}", "x".repeat(65)))
        .token(&alice.token)
        .await
        .assert_unprocessable();
}

#[laravel::test]
async fn device_key_bundles_are_scoped_to_visible_participants(app: Application) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let bob = enroll(&app, &bob_user, "laptop", 2).await;

    // Stranger cannot probe Bob's device keys.
    app.get(format!("/api/v1/users/{}/devices", bob_user.public_id))
        .token(&alice.token)
        .await
        .assert_not_found();

    // Self lookup always works.
    app.get(format!("/api/v1/users/{}/devices", alice_user.public_id))
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count(1);

    // After becoming accepted friends, Alice can fetch Bob's active device key bundle.
    befriend(alice_user.id, bob_user.id).await;
    app.get(format!("/api/v1/users/{}/devices", bob_user.public_id))
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.id", bob.id.as_str())
        .assert_json_path("0.keys.sign", bob.public_keys().sign.encode())
        .assert_json_path("0.keys.kem_key_id", bob.public_keys().kem_key_id.as_str());
    app.get("/api/v1/users/pt_01J00000000000000000000000/devices")
        .token(&alice.token)
        .await
        .assert_not_found();
}

#[laravel::test]
async fn key_rotation_keeps_the_identity_key(app: Application) {
    let alice_user = user("alice").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let mut keys = alice.keys.clone();
    let mut rng = support::rng(50);
    let now = support::now_ms();
    keys.rotate_kem(
        agentchat_protocol::KemKeyId::from_timestamp_and_random(now, support::random10(&mut rng)),
        agentchat_protocol::Timestamp(now + 7 * 86_400_000),
        agentchat_protocol::Timestamp(now),
        14 * 86_400_000,
        &mut rng,
    );
    app.put("/api/v1/devices/keys")
        .token(&alice.token)
        .json(json!({ "keys": keys.public_keys() }))
        .await
        .assert_no_content();
    app.get("/api/v1/me")
        .token(&alice.token)
        .await
        .assert_json_path(
            "devices.0.keys.kem_key_id",
            keys.public_keys().kem_key_id.as_str(),
        );
}

#[laravel::test]
async fn presence_is_shared_only_along_grants(app: Application) {
    let p = pair(&app).await;
    let carol_user = user("carol").await;
    let carol = enroll(&app, &carol_user, "laptop", 9).await;
    for device in [&p.alice, &p.bob, &carol] {
        app.put("/api/v1/presence")
            .token(&device.token)
            .json(json!({ "transport_key": agentchat_protocol::B64(vec![7; 32]), "direct_candidates": ["192.168.1.20:7777"] }))
            .await
            .assert_no_content();
    }
    app.get("/api/v1/presence")
        .token(&p.bob.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.device", p.alice.id.as_str())
        .assert_json_path("0.direct_candidates.0", "192.168.1.20:7777");
    app.get("/api/v1/presence")
        .token(&carol.token)
        .await
        .assert_ok()
        .assert_json_count(0);
    app.put("/api/v1/presence")
        .token(&carol.token)
        .json(json!({ "direct_candidates": vec!["x"; 17] }))
        .await
        .assert_unprocessable();
}

#[laravel::test]
async fn ungranted_directory_responses_strip_lan_candidates_and_transport_key(app: Application) {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice = enroll(&app, &alice_user, "alice-laptop", 11).await;
    let bob = enroll(&app, &bob_user, "bob-laptop", 12).await;

    // Befriend Alice and Bob (no session grant yet): directory/devices work, but LAN hints stay stripped.
    befriend(alice_user.id, bob_user.id).await;

    let transport_key = agentchat_protocol::B64(vec![0x5a; 32]);
    let candidate = "10.42.0.19:7777";
    app.put("/api/v1/presence")
        .token(&alice.token)
        .json(json!({
            "transport_key": transport_key,
            "direct_candidates": [candidate],
        }))
        .await
        .assert_no_content();

    // Without a grant, Bob cannot observe Alice's LAN routing hints on any directory or presence endpoint.
    let dir = app.get("/api/v1/directory?q=alice").token(&bob.token).await;
    dir.assert_ok();
    assert!(
        !dir.text().contains(candidate) && !dir.text().contains("transport_key"),
        "directory leaked LAN presence metadata: {}",
        dir.text()
    );

    let devices = app
        .get(format!("/api/v1/users/{}/devices", alice_user.public_id))
        .token(&bob.token)
        .await;
    devices.assert_ok();
    assert!(
        !devices.text().contains(candidate) && !devices.text().contains("transport_key"),
        "user devices endpoint leaked LAN presence metadata: {}",
        devices.text()
    );

    let people = app.get("/people").acting_as(&bob_user).await;
    people.assert_ok();
    assert!(
        !people.text().contains(candidate) && !people.text().contains("transport_key"),
        "/people leaked LAN presence metadata"
    );

    app.get("/api/v1/presence")
        .token(&bob.token)
        .await
        .assert_ok()
        .assert_json_count(0);

    // Once Bob holds an active grant with Alice, only the grant-checked presence endpoint exposes it.
    let share = support::create_share(&app, &alice, support::ShareOptions::default(), 13).await;
    let _grant = support::redeem(&app, &bob, &share).await;
    app.get("/api/v1/presence")
        .token(&bob.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.device", alice.id.as_str())
        .assert_json_path("0.transport_key", transport_key.encode())
        .assert_json_path("0.direct_candidates.0", candidate);

    // Directory still omits LAN routing metadata even after a grant exists.
    let dir_after = app.get("/api/v1/directory?q=alice").token(&bob.token).await;
    dir_after.assert_ok();
    assert!(!dir_after.text().contains(candidate) && !dir_after.text().contains("transport_key"));

    // `?participant=` filters to that exact related participant and hides unrelated ones.
    let carol_user = user("carol").await;
    let carol = enroll(&app, &carol_user, "carol-laptop", 14).await;
    app.put("/api/v1/presence")
        .token(&carol.token)
        .json(json!({
            "transport_key": agentchat_protocol::B64(vec![0x77; 32]),
            "direct_candidates": ["10.42.0.99:7777"],
        }))
        .await
        .assert_no_content();
    app.get(format!(
        "/api/v1/presence?participant={}",
        alice_user.public_id
    ))
    .token(&bob.token)
    .await
    .assert_ok()
    .assert_json_count(1)
    .assert_json_path("0.device", alice.id.as_str());
    app.get(format!(
        "/api/v1/presence?participant={}",
        carol_user.public_id
    ))
    .token(&bob.token)
    .await
    .assert_ok()
    .assert_json_count(0);
}

#[laravel::test]
async fn unicode_search_and_presence_expiry_and_batched_queries(app: Application) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. Non-ASCII uppercase display/device names match case-insensitively on SQLite (SV-64).
    let alice_user = user("alice").await;
    let elodie_user =
        app::store::users::create("elodie", "Élodie", "elodie@example.com", support::PASSWORD)
            .await
            .unwrap();
    let alice = enroll(&app, &alice_user, "alice-laptop", 21).await;
    let elodie = enroll(&app, &elodie_user, "Écran-Pro", 22).await;
    befriend(alice_user.id, elodie_user.id).await;

    app.get("/api/v1/directory?q=%C3%A9lodie")
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.handle", "elodie");
    app.get("/api/v1/directory?q=%C3%A9cran")
        .token(&alice.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.handle", "elodie");

    // 2. Stale LAN presence expires even while normal API traffic refreshes last_seen_at (SV-53).
    let share = support::create_share(&app, &alice, support::ShareOptions::default(), 23).await;
    let _grant = support::redeem(&app, &elodie, &share).await;
    app.put("/api/v1/presence")
        .token(&alice.token)
        .json(json!({
            "transport_key": agentchat_protocol::B64(vec![0x11; 32]),
            "direct_candidates": ["192.168.1.50:7777"],
        }))
        .await
        .assert_no_content();
    app.get("/api/v1/presence")
        .token(&elodie.token)
        .await
        .assert_ok()
        .assert_json_count(1);

    // Advance past PRESENCE_WINDOW_MS (90s), refresh Alice's last_seen_at via /api/v1/me,
    // and assert stale presence is no longer returned.
    app.travel(120.seconds());
    app.get("/api/v1/me").token(&alice.token).await.assert_ok();
    app.get("/api/v1/presence")
        .token(&elodie.token)
        .await
        .assert_ok()
        .assert_json_count(0);

    // 3. Directory, friends, people, and devices run in constant query count (zero N+1) (SV-50).
    let count_queries = async |path: &str, token: Option<&str>| -> usize {
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        laravel::db::listen(move |_| {
            counter.fetch_add(1, Ordering::Relaxed);
        });
        if let Some(tok) = token {
            app.get(path).token(tok).await.assert_ok();
        } else {
            app.get(path).acting_as(&alice_user).await.assert_ok();
        }
        count.load(Ordering::Relaxed)
    };
    let dir_small = count_queries("/api/v1/directory", Some(&alice.token)).await;
    let friends_small = count_queries("/api/v1/friends", Some(&alice.token)).await;
    let people_small = count_queries("/people", None).await;
    let devices_small = count_queries("/devices", None).await;

    for i in 0..12 {
        let u = user(&format!("peer{i}")).await;
        let _d = enroll(
            &app,
            &u,
            &format!("peer-box-{i}"),
            30 + u8::try_from(i).unwrap(),
        )
        .await;
        befriend(alice_user.id, u.id).await;
    }
    let dir_large = count_queries("/api/v1/directory", Some(&alice.token)).await;
    let friends_large = count_queries("/api/v1/friends", Some(&alice.token)).await;
    let people_large = count_queries("/people", None).await;
    let devices_large = count_queries("/devices", None).await;

    assert!(
        dir_large <= dir_small + 2,
        "directory query count grew with participants: {dir_small} -> {dir_large}"
    );
    assert!(
        friends_large <= friends_small + 2,
        "friends query count grew with participants: {friends_small} -> {friends_large}"
    );
    assert!(
        people_large <= people_small + 2,
        "people query count grew with participants: {people_small} -> {people_large}"
    );
    assert!(
        devices_large <= devices_small + 2,
        "devices query count grew with participants: {devices_small} -> {devices_large}"
    );
}

#[laravel::test]
async fn group_chat_co_members_see_each_other_only_when_group_chat_is_true(app: Application) {
    let fitz_user = user("fitz").await;
    let kris_user = user("kris").await;
    let lum_user = user("lum").await;
    let dave_user = user("dave").await;
    let fitz = enroll(&app, &fitz_user, "fitz-box", 50).await;
    let kris = enroll(&app, &kris_user, "kris-box", 51).await;
    let lum = enroll(&app, &lum_user, "lum-box", 52).await;
    let dave = enroll(&app, &dave_user, "dave-box", 53).await;

    for (dev, ip) in [
        (&fitz, "192.168.10.1:7777"),
        (&kris, "192.168.10.2:7777"),
        (&lum, "192.168.10.3:7777"),
        (&dave, "192.168.10.4:7777"),
    ] {
        app.put("/api/v1/presence")
            .token(&dev.token)
            .json(json!({
                "transport_key": agentchat_protocol::B64(vec![0x22; 32]),
                "direct_candidates": [ip],
            }))
            .await
            .assert_no_content();
    }

    // 1. Pre-update multi-guest share (`group: false`): Kris and Lum MUST NOT see each other.
    let non_group = support::create_share(
        &app,
        &fitz,
        support::ShareOptions {
            max_redemptions: 10,
            ..support::ShareOptions::default()
        },
        54,
    )
    .await;
    let _g_kris_ng = support::redeem(&app, &kris, &non_group).await;
    let _g_lum_ng = support::redeem(&app, &lum, &non_group).await;

    app.get("/api/v1/directory?q=lum")
        .token(&kris.token)
        .await
        .assert_ok()
        .assert_json_count(0);
    app.get(format!("/api/v1/users/{}/devices", lum_user.public_id))
        .token(&kris.token)
        .await
        .assert_not_found();
    app.get(format!(
        "/api/v1/presence?participant={}",
        lum_user.public_id
    ))
    .token(&kris.token)
    .await
    .assert_ok()
    .assert_json_count(0);

    // 2. Group share (`group: true`): Kris and Lum see each other while stranger Dave stays hidden.
    let (mut body, mut group_share) = support::share_request(
        &fitz,
        &support::ShareOptions {
            max_redemptions: 10,
            ..support::ShareOptions::default()
        },
        55,
    );
    body["group"] = json!(true);
    let created = app
        .post("/api/v1/shares")
        .token(&fitz.token)
        .json(body)
        .await;
    created.assert_created();
    group_share.record = created.json();
    let _g_kris_grp = support::redeem(&app, &kris, &group_share).await;
    let _g_lum_grp = support::redeem(&app, &lum, &group_share).await;

    // Kris sees Fitz + Lum in directory and devices; Dave stays invisible.
    // Presence is strictly scoped to direct grants so co-members never leak LAN direct_candidates
    // (`GC-13` / T-14): Kris cannot query Lum's presence without a direct grant, nor Dave's.
    app.get("/api/v1/directory?q=lum")
        .token(&kris.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.handle", "lum");
    app.get("/api/v1/directory?q=dave")
        .token(&kris.token)
        .await
        .assert_ok()
        .assert_json_count(0);
    app.get(format!("/api/v1/users/{}/devices", lum_user.public_id))
        .token(&kris.token)
        .await
        .assert_ok()
        .assert_json_count(1);
    app.get(format!("/api/v1/users/{}/devices", dave_user.public_id))
        .token(&kris.token)
        .await
        .assert_not_found();
    app.get(format!(
        "/api/v1/presence?participant={}",
        lum_user.public_id
    ))
    .token(&kris.token)
    .await
    .assert_ok()
    .assert_json_count(0);
    app.get(format!(
        "/api/v1/presence?participant={}",
        dave_user.public_id
    ))
    .token(&kris.token)
    .await
    .assert_ok()
    .assert_json_count(0);

    // Symmetry: Lum sees Kris; Dave sees nobody else.
    app.get("/api/v1/directory?q=kris")
        .token(&lum.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.handle", "kris");
    app.get("/api/v1/directory")
        .token(&dave.token)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.handle", "dave");

    // 3. Stopping the group session immediately revokes co-member visibility.
    app.delete(format!("/api/v1/sessions/{}", group_share.session))
        .token(&fitz.token)
        .await
        .assert_no_content();
    app.get("/api/v1/directory?q=lum")
        .token(&kris.token)
        .await
        .assert_ok()
        .assert_json_count(0);
    app.get(format!(
        "/api/v1/presence?participant={}",
        lum_user.public_id
    ))
    .token(&kris.token)
    .await
    .assert_ok()
    .assert_json_count(0);
}
