//! Regression tests for WP-FIX-3 (`T-05`, `T-14`, `T-23`):
//! - Bidirectional grant sync (`GET /api/v1/grants`, `DELETE /api/v1/grants/{grant}`)
//! - Historical temporal overlap + `online: false` on inactive session peers
//! - Share-scoped group cohort isolation (`shares.group_chat`) + `/presence` direct-grant scoping
//! - Non-group / targeted `POST /api/v1/activity` oracle closure
//! - `connect_grant` device binding (while keeping dual-role `ROLE_OWNER` sessions allowed)
//! - Legacy `NULL`-device grant backfill on `max_redemptions > 1` idempotent redeem
//! - Unpaired grant cleanup + co-member notifications on device revocation
//! - Dashboard distinct-participant `member_count`, per-device `Remove`, own-device `removable: true`,
//!   dual-role foreign co-member `removable: false`, and `notify_users_bulk` constant query count.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests fail loudly"
)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use agentchat_protocol::{AnsweringMode, B64, GrantId, SharedSessionId};
use agentchat_server_contract::{ActiveDeviceGrantDto, ActivityEventKind};
use app::relay::hub::{Hub, Signal};
use app::store::shares;
use laravel::db;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use support::{ShareOptions, TestDevice, TestShare, enroll, now_ms, random10, redeem, rng, user};

fn session_id(seed: u8) -> SharedSessionId {
    let mut r = rng(seed);
    SharedSessionId::from_timestamp_and_random(now_ms(), random10(&mut r))
}

async fn create_group_share(
    app: &Application,
    owner: &TestDevice,
    title: &str,
    session: Option<SharedSessionId>,
    seed: u8,
) -> TestShare {
    let (mut body, mut share) = support::share_request(
        owner,
        &ShareOptions {
            max_redemptions: 100,
            session,
            ..ShareOptions::default()
        },
        seed,
    );
    body["group"] = json!(true);
    body["title"] = json!(title);
    let created = app
        .post("/api/v1/shares")
        .token(&owner.token)
        .json(body)
        .await;
    created.assert_created();
    share.record = created.json();
    share
}

async fn connect(
    app: &Application,
    grantee: &TestDevice,
    grant: &GrantId,
    grantee_session: &SharedSessionId,
    title: &str,
) -> laravel::testing::TestResponse {
    app.post(format!("/api/v1/grants/{grant}/connect"))
        .token(&grantee.token)
        .json(json!({
            "grantee_shared_session": grantee_session,
            "title": title,
            "runs_in": "Codex",
            "answering_mode": AnsweringMode::LiveReadOnly,
            "wakes_by_itself": true,
        }))
        .await
}

async fn advertise_presence(app: &Application, dev: &TestDevice, ip: &str) {
    app.put("/api/v1/presence")
        .token(&dev.token)
        .json(json!({
            "transport_key": B64(vec![7u8; 32]),
            "direct_candidates": [ip],
        }))
        .await
        .assert_no_content();
}

// ---------------------------------------------------------------------------------------------
// (a) T-05: GET /api/v1/grants & DELETE /api/v1/grants/{grant}
// ---------------------------------------------------------------------------------------------

#[laravel::test]
async fn grants_sync_api_lists_and_revokes_owner_and_grantee_grants_with_authz(app: Application) {
    let fitz_user = user("fitz").await;
    let kris_user = user("kris").await;
    let lum_user = user("lum").await;
    let dave_user = user("dave").await;
    let fitz = enroll(&app, &fitz_user, "fitz-box", 10).await;
    let kris = enroll(&app, &kris_user, "kris-box", 11).await;
    let lum = enroll(&app, &lum_user, "lum-box", 12).await;
    let dave = enroll(&app, &dave_user, "dave-box", 13).await;

    let share = create_group_share(&app, &fitz, "Roadmap", None, 14).await;
    let g_kris = redeem(&app, &kris, &share).await;
    let g_lum = redeem(&app, &lum, &share).await;

    // Before `connect`, grantee's unpaired bound grant is still listed under its owner session.
    let kris_unpaired: Vec<ActiveDeviceGrantDto> = serde_json::from_value(
        app.get("/api/v1/grants")
            .token(&kris.token)
            .await
            .assert_ok()
            .json(),
    )
    .unwrap();
    assert_eq!(kris_unpaired.len(), 1);
    assert_eq!(kris_unpaired[0].grant, g_kris);
    assert_eq!(kris_unpaired[0].session, share.session);
    assert_eq!(kris_unpaired[0].role, "grantee");

    let s_kris = session_id(15);
    let s_lum = session_id(16);
    connect(&app, &kris, &g_kris, &s_kris, "Kris Roadmap")
        .await
        .assert_no_content();
    connect(&app, &lum, &g_lum, &s_lum, "Lum Roadmap")
        .await
        .assert_no_content();

    // After `connect`, owner sees both grants with role="owner" and grantee sees paired session.
    let fitz_grants: Vec<ActiveDeviceGrantDto> = serde_json::from_value(
        app.get("/api/v1/grants")
            .token(&fitz.token)
            .await
            .assert_ok()
            .json(),
    )
    .unwrap();
    assert_eq!(fitz_grants.len(), 2);
    assert!(
        fitz_grants
            .iter()
            .all(|g| g.role == "owner" && g.session == share.session)
    );

    let kris_grants: Vec<ActiveDeviceGrantDto> = serde_json::from_value(
        app.get("/api/v1/grants")
            .token(&kris.token)
            .await
            .assert_ok()
            .json(),
    )
    .unwrap();
    assert_eq!(kris_grants.len(), 1);
    assert_eq!(kris_grants[0].grant, g_kris);
    assert_eq!(kris_grants[0].session, s_kris);
    assert_eq!(kris_grants[0].role, "grantee");

    // Unrelated third party cannot revoke Kris's grant (404).
    app.delete(format!("/api/v1/grants/{g_kris}"))
        .token(&dave.token)
        .await
        .assert_not_found();

    // Co-member Lum also cannot revoke Kris's grant (404).
    app.delete(format!("/api/v1/grants/{g_kris}"))
        .token(&lum.token)
        .await
        .assert_not_found();

    let hub: Arc<Hub> = laravel::resolve::<Hub>().await.unwrap().into();
    let mut rx = hub.subscribe();

    // Owner revokes Kris's single grant -> retires Kris's orphaned session & notifies Fitz, Kris, Lum.
    app.delete(format!("/api/v1/grants/{g_kris}"))
        .token(&fitz.token)
        .await
        .assert_no_content();

    let mut notified_grants = Vec::new();
    let mut notified_sessions = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if let Signal::Changed { what } = ev.signal {
            if what == "grants" {
                notified_grants.push(ev.device);
            } else if what == "sessions" {
                notified_sessions.push(ev.device);
            }
        }
    }
    assert!(notified_grants.contains(&fitz.device_pk));
    assert!(notified_grants.contains(&kris.device_pk));
    assert!(notified_sessions.contains(&fitz.device_pk));
    assert!(notified_sessions.contains(&kris.device_pk));
    assert!(notified_sessions.contains(&lum.device_pk));

    // Kris has 0 active grants and 0 active sessions; Fitz still has Lum's grant.
    app.get("/api/v1/grants")
        .token(&kris.token)
        .await
        .assert_ok()
        .assert_json_count(0);
    app.get("/api/v1/sessions")
        .token(&kris.token)
        .await
        .assert_ok()
        .assert_json_count(0);
    let fitz_remaining: Vec<ActiveDeviceGrantDto> = serde_json::from_value(
        app.get("/api/v1/grants")
            .token(&fitz.token)
            .await
            .assert_ok()
            .json(),
    )
    .unwrap();
    assert_eq!(fitz_remaining.len(), 1);
    assert_eq!(fitz_remaining[0].grant, g_lum);

    // Grantee Lum revokes her own grant -> 204, retires Lum's session, idempotent on repeat.
    app.delete(format!("/api/v1/grants/{g_lum}"))
        .token(&lum.token)
        .await
        .assert_no_content();
    app.delete(format!("/api/v1/grants/{g_lum}"))
        .token(&lum.token)
        .await
        .assert_no_content();

    app.get("/api/v1/grants")
        .token(&fitz.token)
        .await
        .assert_ok()
        .assert_json_count(0);
    app.get("/api/v1/grants")
        .token(&lum.token)
        .await
        .assert_ok()
        .assert_json_count(0);
    app.get("/api/v1/sessions")
        .token(&lum.token)
        .await
        .assert_ok()
        .assert_json_count(0);
}

// ---------------------------------------------------------------------------------------------
// (b) T-14: Historical temporal overlap & online == false on inactive session peers
// ---------------------------------------------------------------------------------------------

#[laravel::test]
async fn removed_member_inactive_sessions_and_historical_peers_exclude_later_joiners_and_are_offline(
    app: Application,
) {
    let fitz_user = user("fitz").await;
    let kris_user = user("kris").await;
    let lum_user = user("lum").await;
    let fitz = enroll(&app, &fitz_user, "fitz-box", 20).await;
    let kris = enroll(&app, &kris_user, "kris-box", 21).await;
    let lum = enroll(&app, &lum_user, "lum-box", 22).await;

    let share = create_group_share(&app, &fitz, "Timeline Room", None, 23).await;
    let g_kris = redeem(&app, &kris, &share).await;
    let s_kris = session_id(24);
    connect(&app, &kris, &g_kris, &s_kris, "Kris Timeline")
        .await
        .assert_no_content();

    // Host removes Kris BEFORE Lum ever joins.
    app.post(format!(
        "/sessions/{}/members/{}/remove",
        share.session, kris.participant
    ))
    .acting_as(&fitz_user)
    .await
    .assert_redirect();

    // Ensure deterministic strict temporal separation: Kris [t-20_000, t-10_000], Lum starts at t.
    let now = i64::try_from(now_ms()).unwrap();
    let t_kris_start = now - 20_000;
    let t_kris_end = now - 10_000;
    let g_kris_str = g_kris.to_string();
    let s_kris_str = s_kris.to_string();
    db::query!(
        "UPDATE grants SET created_at = {t_kris_start}, revoked_at = {t_kris_end} \
         WHERE public_id = {g_kris_str}"
    )
    .update()
    .await
    .unwrap();
    db::query!(
        "UPDATE shared_sessions SET created_at = {t_kris_start}, stopped_at = {t_kris_end} \
         WHERE public_id = {s_kris_str}"
    )
    .update()
    .await
    .unwrap();

    // Lum joins AFTER Kris was removed.
    let g_lum = redeem(&app, &lum, &share).await;
    let s_lum = session_id(25);
    connect(&app, &lum, &g_lum, &s_lum, "Lum Timeline")
        .await
        .assert_no_content();

    // Kris's historical peers MUST include Fitz and MUST NOT include Lum.
    let kris_historical = shares::historical_grant_peer_ids(kris_user.id)
        .await
        .unwrap();
    assert!(kris_historical.contains(&fitz_user.id));
    assert!(
        !kris_historical.contains(&lum_user.id),
        "Kris removed before Lum joined must not see Lum in historical_grant_peer_ids: {kris_historical:?}"
    );

    // Kris's inactive_sessions on `/sessions` MUST include ONLY Fitz (with online == false), never Lum.
    app.get("/sessions")
        .acting_as(&kris_user)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Sessions")
        .has_count("inactive_sessions", 1)
        .equals("inactive_sessions.0.id", s_kris.as_str())
        .has_count("inactive_sessions.0.peers", 1)
        .equals("inactive_sessions.0.peers.0.display_name", "Fitz")
        .equals("inactive_sessions.0.peers.0.online", false)
        .equals("inactive_sessions.0.peers.0.removable", false);

    // Reverse symmetry: after Lum leaves, Lum MUST NOT see Kris (who left before Lum joined).
    app.delete(format!("/api/v1/grants/{g_lum}"))
        .token(&lum.token)
        .await
        .assert_no_content();
    let lum_historical = shares::historical_grant_peer_ids(lum_user.id)
        .await
        .unwrap();
    assert!(lum_historical.contains(&fitz_user.id));
    assert!(
        !lum_historical.contains(&kris_user.id),
        "Lum joined after Kris left must not see Kris in historical_grant_peer_ids: {lum_historical:?}"
    );
    app.get("/sessions")
        .acting_as(&lum_user)
        .await
        .assert_ok()
        .assert_inertia()
        .component("Sessions")
        .has_count("inactive_sessions", 1)
        .has_count("inactive_sessions.0.peers", 1)
        .equals("inactive_sessions.0.peers.0.display_name", "Fitz")
        .equals("inactive_sessions.0.peers.0.online", false);
}

// ---------------------------------------------------------------------------------------------
// (c) & (d) T-14: Share-scoped group cohort, /presence isolation, POST /shares 422 & /activity oracle
// ---------------------------------------------------------------------------------------------

#[laravel::test]
async fn targeted_guest_isolated_from_group_cohort_presence_excludes_co_members_and_activity_oracle_closed(
    app: Application,
) {
    let fitz_user = user("fitz").await;
    let kris_user = user("kris").await;
    let lum_user = user("lum").await;
    let dave_user = user("dave").await;
    let fitz = enroll(&app, &fitz_user, "fitz-box", 30).await;
    let kris = enroll(&app, &kris_user, "kris-box", 31).await;
    let lum = enroll(&app, &lum_user, "lum-box", 32).await;
    let dave = enroll(&app, &dave_user, "dave-box", 33).await;

    advertise_presence(&app, &fitz, "10.0.0.1:4000").await;
    advertise_presence(&app, &kris, "10.0.0.2:4000").await;
    advertise_presence(&app, &lum, "10.0.0.3:4000").await;
    advertise_presence(&app, &dave, "10.0.0.4:4000").await;

    // POST /shares rejects group=true when targeted OR max_redemptions == 1 (422).
    let (mut bad_targeted, _) = support::share_request(
        &fitz,
        &ShareOptions {
            grantee: Some(&dave.participant),
            max_redemptions: 10,
            ..ShareOptions::default()
        },
        34,
    );
    bad_targeted["group"] = json!(true);
    app.post("/api/v1/shares")
        .token(&fitz.token)
        .json(bad_targeted)
        .await
        .assert_status(422);

    let (mut bad_single, _) = support::share_request(
        &fitz,
        &ShareOptions {
            max_redemptions: 1,
            ..ShareOptions::default()
        },
        35,
    );
    bad_single["group"] = json!(true);
    app.post("/api/v1/shares")
        .token(&fitz.token)
        .json(bad_single)
        .await
        .assert_status(422);

    // Create a group share (`group: true`) on S AND a targeted 1:1 share (`group: false`) for Dave on the SAME S.
    let grp_share = create_group_share(&app, &fitz, "Mixed Session", None, 36).await;
    let targeted_share = support::create_share(
        &app,
        &fitz,
        ShareOptions {
            grantee: Some(&dave.participant),
            max_redemptions: 1,
            session: Some(grp_share.session.clone()),
            ..ShareOptions::default()
        },
        37,
    )
    .await;

    let g_kris = redeem(&app, &kris, &grp_share).await;
    let g_lum = redeem(&app, &lum, &grp_share).await;
    let g_dave = redeem(&app, &dave, &targeted_share).await;

    let s_kris = session_id(38);
    let s_lum = session_id(39);
    let s_dave = session_id(40);
    connect(&app, &kris, &g_kris, &s_kris, "Kris Mixed")
        .await
        .assert_no_content();
    connect(&app, &lum, &g_lum, &s_lum, "Lum Mixed")
        .await
        .assert_no_content();
    connect(&app, &dave, &g_dave, &s_dave, "Dave 1:1")
        .await
        .assert_no_content();

    // Dave (targeted 1:1 guest) sees ONLY Fitz in session_peers / related_user_ids / /presence.
    let dave_related = shares::related_user_ids(dave_user.id).await.unwrap();
    assert_eq!(dave_related, vec![fitz_user.id]);
    let dave_meta = format!("session_meta.{s_dave}");
    app.get("/sessions")
        .acting_as(&dave_user)
        .await
        .assert_ok()
        .assert_inertia()
        .equals(format!("{dave_meta}.group").as_str(), false)
        .has_count(format!("{dave_meta}.peers").as_str(), 1)
        .equals(format!("{dave_meta}.peers.0.display_name").as_str(), "Fitz");

    // Kris & Lum see each other + Fitz in related_user_ids & session_peers, NEVER Dave!
    let kris_related = shares::related_user_ids(kris_user.id).await.unwrap();
    assert!(kris_related.contains(&fitz_user.id));
    assert!(kris_related.contains(&lum_user.id));
    assert!(!kris_related.contains(&dave_user.id));

    let kris_meta = format!("session_meta.{s_kris}");
    app.get("/sessions")
        .acting_as(&kris_user)
        .await
        .assert_ok()
        .assert_inertia()
        .equals(format!("{kris_meta}.group").as_str(), true)
        .equals(format!("{kris_meta}.member_count").as_str(), 3)
        .has_count(format!("{kris_meta}.peers").as_str(), 2)
        .equals(format!("{kris_meta}.peers.0.display_name").as_str(), "Fitz")
        .equals(format!("{kris_meta}.peers.1.display_name").as_str(), "Lum");

    // Presence: Kris gets ONLY Fitz's LAN direct_candidates (NOT co-member Lum, NOT Dave).
    let kris_presence = app
        .get("/api/v1/presence")
        .token(&kris.token)
        .await
        .assert_ok()
        .json();
    let kris_presence_arr = kris_presence.as_array().unwrap();
    assert_eq!(kris_presence_arr.len(), 1);
    assert_eq!(kris_presence_arr[0]["device"], fitz.id.as_str());

    let dave_presence = app
        .get("/api/v1/presence")
        .token(&dave.token)
        .await
        .assert_ok()
        .json();
    let dave_presence_arr = dave_presence.as_array().unwrap();
    assert_eq!(dave_presence_arr.len(), 1);
    assert_eq!(dave_presence_arr[0]["device"], fitz.id.as_str());

    // Activity oracle: targeted guest Dave referencing group guest Kris returns 422;
    // group guest Kris referencing Dave returns 422; Kris referencing group co-member Lum returns 204!
    let activity_payload = |sid: &SharedSessionId, peer: &agentchat_protocol::ParticipantId| {
        json!({
            "kind": ActivityEventKind::RequestSent,
            "peer": peer,
            "shared_session": sid,
            "answering_mode": AnsweringMode::LiveReadOnly,
            "outcome": "completed",
            "redactions": 0,
            "duration_ms": 10,
            "at": now_ms(),
        })
    };
    app.post("/api/v1/activity")
        .token(&dave.token)
        .json(activity_payload(&grp_share.session, &kris.participant))
        .await
        .assert_status(422);
    app.post("/api/v1/activity")
        .token(&kris.token)
        .json(activity_payload(&grp_share.session, &dave.participant))
        .await
        .assert_status(422);
    app.post("/api/v1/activity")
        .token(&kris.token)
        .json(activity_payload(&grp_share.session, &lum.participant))
        .await
        .assert_no_content();

    // Non-group multi-redemption session: co-grantees cannot probe each other via POST /activity (422).
    let ng_share = support::create_share(
        &app,
        &fitz,
        ShareOptions {
            max_redemptions: 10,
            ..ShareOptions::default()
        },
        41,
    )
    .await;
    let _g_kris_ng = redeem(&app, &kris, &ng_share).await;
    let _g_dave_ng = redeem(&app, &dave, &ng_share).await;
    app.post("/api/v1/activity")
        .token(&dave.token)
        .json(activity_payload(&ng_share.session, &kris.participant))
        .await
        .assert_status(422);
}

// ---------------------------------------------------------------------------------------------
// (e) & (f) T-14: connect_grant device binding, dual-role ROLE_OWNER allowed & legacy NULL backfill
// ---------------------------------------------------------------------------------------------

#[laravel::test]
async fn connect_grant_enforces_device_binding_allows_dual_role_and_legacy_null_redeem_backfills(
    app: Application,
) {
    let fitz_user = user("fitz").await;
    let kris_user = user("kris").await;
    let fitz = enroll(&app, &fitz_user, "fitz-box", 50).await;
    let kris_a = enroll(&app, &kris_user, "kris-laptop", 51).await;
    let kris_b = enroll(&app, &kris_user, "kris-desktop", 52).await;

    let share = create_group_share(&app, &fitz, "Binding Room", None, 53).await;
    let g_kris_a = redeem(&app, &kris_a, &share).await;

    // Device B calling connect_grant on Device A's bound grant MUST fail with 403!
    let s_kris_b = session_id(54);
    connect(&app, &kris_b, &g_kris_a, &s_kris_b, "Hijack Attempt")
        .await
        .assert_status(403);

    // Dual-role check: kris_a ALREADY owns a ROLE_OWNER session; connecting g_kris_a onto it succeeds (204).
    let kris_own_share = create_group_share(&app, &kris_a, "Kris Hosted", None, 55).await;
    connect(
        &app,
        &kris_a,
        &g_kris_a,
        &kris_own_share.session,
        "Kris Dual Role",
    )
    .await
    .assert_no_content();
    let dual_row = shares::find_session_by_public_id(kris_own_share.session.as_str())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dual_row.role(), "owner");

    // Legacy NULL-device grant on max_redemptions > 1 re-redeems idempotently and backfills device.
    let share2 = create_group_share(&app, &fitz, "Legacy Null Room", None, 56).await;
    let g_legacy = redeem(&app, &kris_a, &share2).await;
    let g_legacy_str = g_legacy.to_string();
    db::query!("UPDATE grants SET grantee_device_id = NULL WHERE public_id = {g_legacy_str}")
        .update()
        .await
        .unwrap();

    let g_again = redeem(&app, &kris_a, &share2).await;
    assert_eq!(
        g_again, g_legacy,
        "legacy NULL-device grant must re-redeem idempotently"
    );
    let backfilled = shares::find_grant_by_public_id(&g_legacy_str)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        backfilled.grantee_device_id.as_deref(),
        Some(kris_a.id.as_str()),
        "re-redeeming legacy NULL-device grant must backfill grantee_device_id"
    );
    let share2_row = shares::find_share_by_public_id(share2.id.as_str())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        share2_row.redeemed_count, 1,
        "idempotent re-redeem must not consume an extra redemption slot"
    );

    // Now kris_b redeeming the same reusable share gets a distinct new grant!
    let g_kris_b = redeem(&app, &kris_b, &share2).await;
    assert_ne!(g_kris_b, g_legacy);
}

// ---------------------------------------------------------------------------------------------
// (g) T-14: Unpaired grant revoked + co-members notified on device revocation
// ---------------------------------------------------------------------------------------------

#[laravel::test]
async fn revoking_device_cleans_up_unpaired_grants_and_notifies_owner_and_co_members(
    app: Application,
) {
    let fitz_user = user("fitz").await;
    let kris_user = user("kris").await;
    let lum_user = user("lum").await;
    let fitz = enroll(&app, &fitz_user, "fitz-box", 60).await;
    let kris = enroll(&app, &kris_user, "kris-box", 61).await;
    let lum = enroll(&app, &lum_user, "lum-unpaired", 62).await;

    let share = create_group_share(&app, &fitz, "Revoke Cleanup", None, 63).await;
    let g_kris = redeem(&app, &kris, &share).await;
    connect(&app, &kris, &g_kris, &session_id(64), "Kris Room")
        .await
        .assert_no_content();

    // Lum redeems WITHOUT calling `connect` (unpaired grant bound to lum.id).
    let g_lum_unpaired = redeem(&app, &lum, &share).await;

    let hub: Arc<Hub> = laravel::resolve::<Hub>().await.unwrap().into();
    let mut rx = hub.subscribe();

    app.post(format!("/devices/{}/revoke", lum.id))
        .acting_as(&lum_user)
        .await
        .assert_redirect();

    let revoked = shares::find_grant_by_public_id(g_lum_unpaired.as_str())
        .await
        .unwrap()
        .unwrap();
    assert!(
        revoked.revoked_at.is_some(),
        "unpaired grant bound to revoked device must be revoked"
    );

    // Owner's GET /api/v1/grants excludes Lum's revoked unpaired grant.
    let fitz_grants: Vec<ActiveDeviceGrantDto> = serde_json::from_value(
        app.get("/api/v1/grants")
            .token(&fitz.token)
            .await
            .assert_ok()
            .json(),
    )
    .unwrap();
    assert_eq!(fitz_grants.len(), 1);
    assert_eq!(fitz_grants[0].grant, g_kris);

    let mut sessions_notified = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if matches!(ev.signal, Signal::Changed { ref what } if what == "sessions") {
            sessions_notified.push(ev.device);
        }
    }
    assert!(
        sessions_notified.contains(&fitz.device_pk),
        "owner must be notified when unpaired grantee device is revoked: {sessions_notified:?}"
    );
    assert!(
        sessions_notified.contains(&kris.device_pk),
        "group co-member must be notified when unpaired grantee device is revoked: {sessions_notified:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// (h) T-23: Dashboard distinct member_count, per-device Remove, own-device removable, dual-role safety
// ---------------------------------------------------------------------------------------------

#[laravel::test]
async fn dashboard_distinct_member_count_per_device_remove_own_device_and_dual_role_removable(
    app: Application,
) {
    let fitz_user = user("fitz").await;
    let kris_user = user("kris").await;
    let lum_user = user("lum").await;
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;

    let fitz_desktop = enroll(&app, &fitz_user, "fitz-desktop", 70).await;
    let fitz_laptop = enroll(&app, &fitz_user, "fitz-laptop", 71).await;
    let kris_a = enroll(&app, &kris_user, "kris-laptop", 72).await;
    let kris_b = enroll(&app, &kris_user, "kris-desktop", 73).await;
    let lum = enroll(&app, &lum_user, "lum-laptop", 74).await;
    let alice = enroll(&app, &alice_user, "alice-box", 75).await;
    let bob = enroll(&app, &bob_user, "bob-box", 76).await;

    // Fitz hosts S_fitz joined by: Fitz's own laptop, Kris on 2 devices, and Lum.
    let fitz_share = create_group_share(&app, &fitz_desktop, "Fitz Room", None, 77).await;
    let g_fitz_laptop = redeem(&app, &fitz_laptop, &fitz_share).await;
    let g_kris_a = redeem(&app, &kris_a, &fitz_share).await;
    let g_kris_b = redeem(&app, &kris_b, &fitz_share).await;
    let g_lum = redeem(&app, &lum, &fitz_share).await;

    connect(
        &app,
        &fitz_laptop,
        &g_fitz_laptop,
        &session_id(78),
        "Fitz Laptop",
    )
    .await
    .assert_no_content();
    connect(&app, &kris_a, &g_kris_a, &session_id(79), "Kris Laptop")
        .await
        .assert_no_content();
    connect(&app, &kris_b, &g_kris_b, &session_id(80), "Kris Desktop")
        .await
        .assert_no_content();
    connect(&app, &lum, &g_lum, &session_id(81), "Lum Room")
        .await
        .assert_no_content();

    // Check Fitz's /sessions: 4 peer rows (fitz-laptop, kris-a, kris-b, lum) but distinct member_count == 3!
    let page_before = app
        .get("/sessions")
        .acting_as(&fitz_user)
        .await
        .assert_ok()
        .assert_inertia();
    let meta_before = page_before
        .prop(&format!("session_meta.{}", fitz_share.session))
        .expect("fitz session meta present");
    assert_eq!(meta_before["group"], true);
    assert_eq!(
        meta_before["member_count"], 3,
        "member_count must count distinct participants (Fitz + Kris + Lum = 3), not device rows"
    );
    let peers_before = meta_before["peers"].as_array().unwrap();
    assert_eq!(peers_before.len(), 4);
    for peer in peers_before {
        assert_eq!(
            peer["removable"], true,
            "every owner-side group member (including own_device laptop) must have removable=true: {peer}"
        );
        assert!(peer["device_id"].as_str().is_some());
    }
    let own_peer = peers_before
        .iter()
        .find(|p| p["own_device"] == true)
        .expect("own-device guest present");
    assert_eq!(own_peer["device_id"], fitz_laptop.id.as_str());
    assert_eq!(own_peer["removable"], true);

    // Per-device Remove via JSON body: remove ONLY kris_a, leaving kris_b active!
    app.post(format!(
        "/sessions/{}/members/{}/remove",
        fitz_share.session, kris_a.participant
    ))
    .acting_as(&fitz_user)
    .json(json!({ "device": kris_a.id }))
    .await
    .assert_redirect();

    assert!(
        shares::find_grant_by_public_id(g_kris_a.as_str())
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert!(
        shares::find_grant_by_public_id(g_kris_b.as_str())
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none(),
        "per-device Remove must NOT revoke Kris's other device"
    );

    // Own-device guest Remove via query param: remove ONLY fitz_laptop!
    app.post(format!(
        "/sessions/{}/members/{}/remove?device={}",
        fitz_share.session, fitz_laptop.participant, fitz_laptop.id
    ))
    .acting_as(&fitz_user)
    .await
    .assert_redirect();
    assert!(
        shares::find_grant_by_public_id(g_fitz_laptop.as_str())
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );

    // Dual-role safety: Alice hosts another group room with Bob; Fitz joins Alice's room using S_fitz!
    let alice_share = create_group_share(&app, &alice, "Alice Room", None, 82).await;
    let g_bob_in_alice = redeem(&app, &bob, &alice_share).await;
    connect(&app, &bob, &g_bob_in_alice, &session_id(83), "Bob in Alice")
        .await
        .assert_no_content();
    let g_fitz_in_alice = redeem(&app, &fitz_desktop, &alice_share).await;
    connect(
        &app,
        &fitz_desktop,
        &g_fitz_in_alice,
        &fitz_share.session,
        "Fitz Dual-Role Room",
    )
    .await
    .assert_no_content();

    let page_dual = app
        .get("/sessions")
        .acting_as(&fitz_user)
        .await
        .assert_ok()
        .assert_inertia();
    let peers_dual = page_dual
        .prop(&format!("session_meta.{}.peers", fitz_share.session))
        .expect("dual-role session peers present")
        .as_array()
        .unwrap();
    let find_peer = |handle: &str| -> &Value {
        peers_dual
            .iter()
            .find(|p| p["handle"] == handle)
            .unwrap_or_else(|| panic!("missing peer {handle} in {peers_dual:?}"))
    };
    assert_eq!(find_peer("kris")["removable"], true);
    assert_eq!(
        find_peer("kris")["room_session_id"],
        fitz_share.session.as_str()
    );
    assert_eq!(find_peer("kris")["room_title"], "Fitz Dual-Role Room");
    assert_eq!(find_peer("lum")["removable"], true);
    assert_eq!(
        find_peer("lum")["room_session_id"],
        fitz_share.session.as_str()
    );
    assert_eq!(find_peer("alice")["role"], "host");
    assert_eq!(find_peer("alice")["removable"], false);
    assert_eq!(
        find_peer("alice")["room_session_id"],
        alice_share.session.as_str()
    );
    assert_eq!(find_peer("alice")["room_title"], "Alice Room");
    assert_eq!(find_peer("bob")["role"], "member");
    assert_eq!(
        find_peer("bob")["removable"],
        false,
        "foreign co-member on dual-role session MUST have removable == false"
    );
    assert_eq!(
        find_peer("bob")["room_session_id"],
        alice_share.session.as_str()
    );
    assert_eq!(find_peer("bob")["room_title"], "Alice Room");

    // Also add a targeted 1:1 share on Fitz's dual-role session to Dave (AST-032):
    // member_count must count ONLY Fitz's own room (Fitz + Kris + Lum = 3), excluding
    // foreign room peers (Alice, Bob) and direct 1:1 contacts (Dave).
    let dave_user = user("dave_dual").await;
    let dave = enroll(&app, &dave_user, "dave-box", 84).await;
    let dave_one_to_one = support::create_share(
        &app,
        &fitz_desktop,
        ShareOptions {
            session: Some(fitz_share.session.clone()),
            label: "Fitz Room",
            grantee: Some(&dave.participant),
            max_redemptions: 1,
            ..ShareOptions::default()
        },
        85,
    )
    .await;
    let g_dave = redeem(&app, &dave, &dave_one_to_one).await;
    connect(&app, &dave, &g_dave, &session_id(86), "Dave 1:1")
        .await
        .assert_no_content();

    let page_dual_1to1 = app
        .get("/sessions")
        .acting_as(&fitz_user)
        .await
        .assert_ok()
        .assert_inertia();
    let meta_dual = page_dual_1to1
        .prop(&format!("session_meta.{}", fitz_share.session))
        .expect("dual-role session meta present");
    assert_eq!(meta_dual["group"], true);
    assert_eq!(
        meta_dual["member_count"], 3,
        "own-room member_count must exclude foreign rooms (Alice/Bob) and 1:1 contacts (Dave): {meta_dual}"
    );
    let peers_dual_1to1 = meta_dual["peers"].as_array().unwrap();
    let dave_peer = peers_dual_1to1
        .iter()
        .find(|p| p["handle"] == "dave_dual")
        .expect("1:1 peer Dave present");
    assert!(dave_peer.get("role").is_none());
    assert!(dave_peer.get("room_session_id").is_none());
    assert!(dave_peer.get("room_title").is_none());
    assert_eq!(dave_peer["removable"], false);
}

// ---------------------------------------------------------------------------------------------
// (j) T-33 (CARBON-08): revoke_group_member isolates 1:1 grants & POST /api/v1/activity rejects
//     revoked grants (closing post-removal group roster oracle)
// ---------------------------------------------------------------------------------------------

#[laravel::test]
async fn revoke_group_member_preserves_targeted_1to1_grant_and_activity_rejects_revoked_members(
    app: Application,
) {
    let alice_user = user("host_c08").await;
    let bob_user = user("bob_c08").await;
    let carol_user = user("carol_c08").await;

    let alice = enroll(&app, &alice_user, "alice-box", 101).await;
    let bob = enroll(&app, &bob_user, "bob-box", 102).await;
    let carol = enroll(&app, &carol_user, "carol-box", 103).await;

    // Alice hosts a group session AND also creates a targeted 1:1 share on the SAME session for Bob.
    let group_share = create_group_share(&app, &alice, "Dual Group", None, 104).await;
    let direct_share = support::create_share(
        &app,
        &alice,
        ShareOptions {
            session: Some(group_share.session.clone()),
            label: "Dual Group",
            grantee: Some(&bob.participant),
            max_redemptions: 1,
            ..ShareOptions::default()
        },
        105,
    )
    .await;

    let g_bob_group = redeem(&app, &bob, &group_share).await;
    let g_bob_direct = redeem(&app, &bob, &direct_share).await;
    connect(&app, &bob, &g_bob_group, &session_id(106), "Bob Group")
        .await
        .assert_no_content();
    connect(&app, &bob, &g_bob_direct, &session_id(107), "Bob Direct")
        .await
        .assert_no_content();

    // Host removes Bob from the group chat: ONLY Bob's group grant may be revoked; 1:1 grant stays active.
    app.post(format!(
        "/sessions/{}/members/{}/remove",
        group_share.session, bob.participant
    ))
    .acting_as(&alice_user)
    .await
    .assert_redirect();

    assert!(
        shares::find_grant_by_public_id(g_bob_group.as_str())
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some(),
        "Bob's group grant must be revoked"
    );
    assert!(
        shares::find_grant_by_public_id(g_bob_direct.as_str())
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none(),
        "Bob's private targeted 1:1 grant on the same session MUST remain active"
    );

    // Carol joins the group AFTER Bob was removed from the group.
    let g_carol = redeem(&app, &carol, &group_share).await;
    connect(&app, &carol, &g_carol, &session_id(108), "Carol Group")
        .await
        .assert_no_content();

    // Even while Bob still holds his 1:1 grant on Alice's session, Bob must NOT be able to
    // reference Carol (a group member) via POST /api/v1/activity (no post-removal roster oracle).
    app.post("/api/v1/activity")
        .token(&bob.token)
        .json(json!({
            "kind": "request_sent",
            "at": 1_800_000_000_000_u64,
            "shared_session": group_share.session,
            "peer": carol.participant,
            "outcome": "completed",
        }))
        .await
        .assert_status(422);

    // Once Bob's 1:1 grant is also revoked, Bob cannot post ANY activity against Alice's session.
    app.delete(format!("/api/v1/grants/{g_bob_direct}"))
        .token(&alice.token)
        .await
        .assert_no_content();

    app.post("/api/v1/activity")
        .token(&bob.token)
        .json(json!({
            "kind": "request_sent",
            "at": 1_800_000_000_001_u64,
            "shared_session": group_share.session,
            "peer": alice.participant,
            "outcome": "completed",
        }))
        .await
        .assert_status(422);
}

// ---------------------------------------------------------------------------------------------
// (i) T-23: notify_users_bulk uses ONE batched device query and skips revoked devices
// ---------------------------------------------------------------------------------------------

#[laravel::test]
async fn notify_users_bulk_uses_single_batched_query_and_notifies_all_active_devices(
    app: Application,
) {
    let u1 = user("bulk1").await;
    let u2 = user("bulk2").await;
    let u3 = user("bulk3").await;
    let u4 = user("bulk4").await;

    let d1a = enroll(&app, &u1, "u1-a", 90).await;
    let d1b = enroll(&app, &u1, "u1-b", 91).await;
    let d2 = enroll(&app, &u2, "u2-a", 92).await;
    let d3 = enroll(&app, &u3, "u3-a", 93).await;
    let d4_revoked = enroll(&app, &u4, "u4-revoked", 94).await;
    app.post(format!("/devices/{}/revoke", d4_revoked.id))
        .acting_as(&u4)
        .await
        .assert_redirect();

    let hub: Arc<Hub> = laravel::resolve::<Hub>().await.unwrap().into();
    let mut rx = hub.subscribe();

    let query_count = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&query_count);
    db::default_connection().unwrap().listen(move |_| {
        counter.fetch_add(1, Ordering::Relaxed);
    });
    query_count.store(0, Ordering::Relaxed);

    // Pass duplicate user ids too to verify deduplication.
    app::http::support::notify_users_bulk(
        &hub,
        &[u1.id, u2.id, u3.id, u4.id, u2.id, u1.id],
        "sessions",
    )
    .await
    .unwrap();

    assert_eq!(
        query_count.load(Ordering::Relaxed),
        1,
        "notify_users_bulk must execute exactly ONE batched device query"
    );

    let mut notified = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        if matches!(ev.signal, Signal::Changed { ref what } if what == "sessions") {
            notified.push(ev.device);
        }
    }
    notified.sort_unstable();
    let mut expected = vec![d1a.device_pk, d1b.device_pk, d2.device_pk, d3.device_pk];
    expected.sort_unstable();
    assert_eq!(
        notified, expected,
        "every active device notified once, revoked device skipped"
    );
}

#[laravel::test]
async fn shared_device_multi_session_group_redeem_issues_distinct_grants_and_per_session_remove(
    app: Application,
) {
    let fitz_user = user("fitz_bots").await;
    let lum_user = user("lum_bots").await;
    let carol_user = user("carol_bots").await;

    let fitz = enroll(&app, &fitz_user, "fitz-host", 120).await;
    let lum_box = enroll(&app, &lum_user, "lum-grokbot-box", 121).await;
    let carol = enroll(&app, &carol_user, "carol-box", 122).await;

    let group_share = create_group_share(&app, &fitz, "Ops Team Bot Room", None, 123).await;

    let redeem_for_session = |dev: &TestDevice, ss: &SharedSessionId| {
        let app = app.clone();
        let share_id = group_share.id.clone();
        let token = dev.token.clone();
        let redeem_token = B64(group_share.derived.redeem_token.to_vec());
        let ss = ss.clone();
        async move {
            app.post(format!("/api/v1/shares/{share_id}/redeem"))
                .token(&token)
                .json(json!({
                    "redeem_token": redeem_token,
                    "grantee_shared_session": ss,
                }))
                .await
        }
    };

    let ss_it = session_id(124);
    let ss_lead = session_id(125);
    let ss_courts = session_id(126);

    // 1. First bot (`it-bot`) redeems with its local session id; re-redeeming is idempotent.
    let r_it_1 = redeem_for_session(&lum_box, &ss_it).await;
    r_it_1.assert_ok();
    let g_it: GrantId = r_it_1.json()["grant_id"].as_str().unwrap().parse().unwrap();

    let r_it_2 = redeem_for_session(&lum_box, &ss_it).await;
    r_it_2.assert_ok();
    let g_it_again: GrantId = r_it_2.json()["grant_id"].as_str().unwrap().parse().unwrap();
    assert_eq!(g_it, g_it_again, "same bot re-redeem must be idempotent");

    // 2. Sibling bots on the SAME container/device get distinct grants from the SAME invite link.
    let r_lead = redeem_for_session(&lum_box, &ss_lead).await;
    r_lead.assert_ok();
    let g_lead: GrantId = r_lead.json()["grant_id"].as_str().unwrap().parse().unwrap();
    assert_ne!(
        g_lead, g_it,
        "second bot on same device needs its own grant"
    );

    let r_courts = redeem_for_session(&lum_box, &ss_courts).await;
    r_courts.assert_ok();
    let g_courts: GrantId = r_courts.json()["grant_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_ne!(g_courts, g_it);
    assert_ne!(g_courts, g_lead);

    connect(&app, &lum_box, &g_it, &ss_it, "it-bot")
        .await
        .assert_no_content();
    connect(&app, &lum_box, &g_lead, &ss_lead, "lead-reassignment")
        .await
        .assert_no_content();
    connect(&app, &lum_box, &g_courts, &ss_courts, "courts-bot-1")
        .await
        .assert_no_content();

    // 3. Cross-device session hijacking on redeem must be refused (403).
    let hijack = redeem_for_session(&carol, &ss_it).await;
    hijack.assert_forbidden();

    // 4. Dashboard exposes all 3 bots with distinct `session_id`s and `removable: true`.
    let page = app
        .get("/sessions")
        .acting_as(&fitz_user)
        .await
        .assert_ok()
        .assert_inertia();
    let meta = page
        .prop(&format!("session_meta.{}", group_share.session))
        .expect("group session meta present");
    let peers = meta["peers"].as_array().unwrap();
    let bot_sessions: Vec<&str> = peers
        .iter()
        .filter_map(|p| p["session_id"].as_str())
        .collect();
    assert!(bot_sessions.contains(&ss_it.as_str()), "peers: {peers:?}");
    assert!(bot_sessions.contains(&ss_lead.as_str()), "peers: {peers:?}");
    assert!(
        bot_sessions.contains(&ss_courts.as_str()),
        "peers: {peers:?}"
    );
    assert!(
        peers.iter().all(|p| p["removable"] == true),
        "all 3 bots on owner session must be removable: {peers:?}"
    );

    // 5. Removing ONLY `lead-reassignment` via optional `session` leaves sibling bots active.
    app.post(format!(
        "/sessions/{}/members/{}/remove",
        group_share.session, lum_box.participant
    ))
    .acting_as(&fitz_user)
    .json(json!({
        "device": lum_box.id,
        "session": ss_lead,
    }))
    .await
    .assert_redirect();

    assert!(
        shares::find_grant_by_public_id(g_lead.as_str())
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some(),
        "lead-reassignment grant must be revoked"
    );
    assert!(
        shares::find_grant_by_public_id(g_it.as_str())
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none(),
        "it-bot grant on the same container must remain active"
    );
    assert!(
        shares::find_grant_by_public_id(g_courts.as_str())
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none(),
        "courts-bot-1 grant on the same container must remain active"
    );
}

// ---------------------------------------------------------------------------------------------
// FIX-A1: Pending/unconnected sibling group member removal & cross-device session spoof guard
// ---------------------------------------------------------------------------------------------

#[laravel::test]
async fn pending_unconnected_sibling_group_member_has_session_id_and_removes_without_revoking_connected_sibling(
    app: Application,
) {
    let fitz_user = user("fitz_pending").await;
    let lum_user = user("lum_pending").await;

    let fitz = enroll(&app, &fitz_user, "fitz-host", 130).await;
    let lum_box = enroll(&app, &lum_user, "lum-shared-box", 131).await;

    let group_share = create_group_share(&app, &fitz, "Shared Container Group", None, 132).await;

    let redeem_for_session = |dev: &TestDevice, ss: &SharedSessionId| {
        let app = app.clone();
        let share_id = group_share.id.clone();
        let token = dev.token.clone();
        let redeem_token = B64(group_share.derived.redeem_token.to_vec());
        let ss = ss.clone();
        async move {
            app.post(format!("/api/v1/shares/{share_id}/redeem"))
                .token(&token)
                .json(json!({
                    "redeem_token": redeem_token,
                    "grantee_shared_session": ss,
                }))
                .await
        }
    };

    let ss_bot1 = session_id(133);
    let ss_bot2 = session_id(134);
    let ss_bot3 = session_id(135);

    let r1 = redeem_for_session(&lum_box, &ss_bot1).await;
    r1.assert_ok();
    let g_bot1: GrantId = r1.json()["grant_id"].as_str().unwrap().parse().unwrap();

    let r2 = redeem_for_session(&lum_box, &ss_bot2).await;
    r2.assert_ok();
    let g_bot2: GrantId = r2.json()["grant_id"].as_str().unwrap().parse().unwrap();

    let r3 = redeem_for_session(&lum_box, &ss_bot3).await;
    r3.assert_ok();
    let g_bot3: GrantId = r3.json()["grant_id"].as_str().unwrap().parse().unwrap();

    // ONLY Bot 1 calls connect_grant; Bot 2 and Bot 3 stay pending/unconnected!
    connect(&app, &lum_box, &g_bot1, &ss_bot1, "bot-1")
        .await
        .assert_no_content();

    // Owner loads /sessions: all 3 bots must appear with distinct `session_id`s (never collapsed).
    let page = app
        .get("/sessions")
        .acting_as(&fitz_user)
        .await
        .assert_ok()
        .assert_inertia();
    let meta = page
        .prop(&format!("session_meta.{}", group_share.session))
        .expect("group session meta present");
    let peers = meta["peers"].as_array().unwrap();
    assert_eq!(
        peers.len(),
        3,
        "all 3 sibling bots (1 connected + 2 pending) must appear without collapsing: {peers:?}"
    );
    let peer_bot1 = peers
        .iter()
        .find(|p| p["session_id"] == ss_bot1.as_str())
        .expect("connected bot-1 present with session_id");
    assert_eq!(peer_bot1["session_title"], "bot-1");
    assert_eq!(peer_bot1["removable"], true);

    let peer_bot2 = peers
        .iter()
        .find(|p| p["session_id"] == ss_bot2.as_str())
        .expect("pending bot-2 present with session_id populated from grant");
    assert!(
        peer_bot2.get("session_title").is_none_or(Value::is_null),
        "pending bot-2 has not connected a shared_sessions row yet: {peer_bot2}"
    );
    assert_eq!(peer_bot2["device_id"], lum_box.id.as_str());
    assert_eq!(peer_bot2["removable"], true);

    let peer_bot3 = peers
        .iter()
        .find(|p| p["session_id"] == ss_bot3.as_str())
        .expect("pending bot-3 present with session_id populated from grant");
    assert_eq!(peer_bot3["removable"], true);

    // Owner removes ONLY pending Bot 2 via `{ device, session }`: Bot 2 is revoked, Bot 1 & Bot 3 stay active!
    app.post(format!(
        "/sessions/{}/members/{}/remove",
        group_share.session, lum_box.participant
    ))
    .acting_as(&fitz_user)
    .json(json!({
        "device": lum_box.id,
        "session": ss_bot2,
    }))
    .await
    .assert_redirect();

    assert!(
        shares::find_grant_by_public_id(g_bot2.as_str())
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some(),
        "pending bot-2 grant must be revoked"
    );
    assert!(
        shares::find_grant_by_public_id(g_bot1.as_str())
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none(),
        "connected bot-1 grant on the same container must stay active"
    );
    assert!(
        shares::find_grant_by_public_id(g_bot3.as_str())
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none(),
        "pending bot-3 grant on the same container must stay active"
    );
}

#[laravel::test]
async fn cross_device_redeem_with_pending_unconnected_session_id_is_rejected_with_403(
    app: Application,
) {
    let fitz_user = user("fitz_spoof").await;
    let lum_user = user("lum_spoof").await;
    let carol_user = user("carol_spoof").await;

    let fitz = enroll(&app, &fitz_user, "fitz-host", 140).await;
    let lum_box = enroll(&app, &lum_user, "lum-box", 141).await;
    let lum_laptop = enroll(&app, &lum_user, "lum-laptop", 142).await;
    let carol = enroll(&app, &carol_user, "carol-box", 143).await;

    let share_a = create_group_share(&app, &fitz, "Room A", None, 144).await;
    let share_b = create_group_share(&app, &fitz, "Room B", None, 145).await;

    let redeem_with = |share: &TestShare, dev: &TestDevice, ss: &SharedSessionId| {
        let app = app.clone();
        let share_id = share.id.clone();
        let token = dev.token.clone();
        let redeem_token = B64(share.derived.redeem_token.to_vec());
        let ss = ss.clone();
        async move {
            app.post(format!("/api/v1/shares/{share_id}/redeem"))
                .token(&token)
                .json(json!({
                    "redeem_token": redeem_token,
                    "grantee_shared_session": ss,
                }))
                .await
        }
    };

    let ss_bot2 = session_id(146);

    // Bot 2 on lum_box redeems share_a with ss_bot2 and does NOT call connect_grant yet.
    let r_bot2 = redeem_with(&share_a, &lum_box, &ss_bot2).await;
    r_bot2.assert_ok();
    let g_bot2: GrantId = r_bot2.json()["grant_id"].as_str().unwrap().parse().unwrap();

    // Another user (Carol) trying to spoof ss_bot2 on the same share OR another share gets 403!
    redeem_with(&share_a, &carol, &ss_bot2)
        .await
        .assert_forbidden();
    redeem_with(&share_b, &carol, &ss_bot2)
        .await
        .assert_forbidden();

    // Another device of the SAME user (lum_laptop) trying to spoof ss_bot2 before connect gets 403!
    redeem_with(&share_a, &lum_laptop, &ss_bot2)
        .await
        .assert_forbidden();

    // Another user holding a normal grant cannot hijack ss_bot2 via connect_grant before lum_box connects!
    let g_carol = redeem(&app, &carol, &share_a).await;
    connect(&app, &carol, &g_carol, &ss_bot2, "Hijacked Bot 2")
        .await
        .assert_forbidden();

    // Legitimate owner device (lum_box) re-redeeming with ss_bot2 stays idempotent and can connect!
    let r_bot2_retry = redeem_with(&share_a, &lum_box, &ss_bot2).await;
    r_bot2_retry.assert_ok();
    let g_bot2_retry: GrantId = r_bot2_retry.json()["grant_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(g_bot2_retry, g_bot2);

    connect(&app, &lum_box, &g_bot2, &ss_bot2, "Legit Bot 2")
        .await
        .assert_no_content();
}
