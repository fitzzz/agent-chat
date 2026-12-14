//! Shared helpers for the `agentchat-server` integration suites.
//!
//! Devices are enrolled through the real RFC 8628 HTTP flow with real `agentchat_crypto` keys,
//! and envelopes are sealed with `agentchat_crypto::seal_envelope` exactly as a daemon would.
#![allow(
    dead_code,
    reason = "each suite uses a different subset of the helpers"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration-test support code must fail loudly, like the #[test] bodies it serves"
)]

pub mod logs;

use agentchat_crypto::{
    DeviceKeys, DeviceSecret, ShareLinkDerived, derive_share_link_keys, seal_envelope,
    seal_share_descriptor,
};
use agentchat_protocol::{
    AnsweringMode, B64, CipherSuite, DeviceAddr, DeviceId, DevicePublicKeys, EnvelopeHeader,
    EnvelopeId, GrantId, KemKeyId, PROTOCOL_VERSION, ParticipantId, SealedEnvelope,
    ShareDescriptor, ShareId, SharedSessionId, Timestamp,
};
use app::identity::SeedRng;
use app::store::{logins, users};
use laravel::testing::prelude::*;
use serde_json::{Value, json};

pub const PASSWORD: &str = "correct horse battery staple";

/// A deterministic test RNG (SHA-256 counter mode) implementing `rand_core::CryptoRng`.
#[must_use]
pub fn rng(seed: u8) -> SeedRng {
    SeedRng::new([seed; 32])
}

pub fn random10(rng: &mut SeedRng) -> [u8; 10] {
    use sha2::digest::common::rand_core::TryRng as _;
    let mut out = [0u8; 10];
    rng.try_fill_bytes(&mut out).unwrap();
    out
}

pub fn random32(rng: &mut SeedRng) -> [u8; 32] {
    use sha2::digest::common::rand_core::TryRng as _;
    let mut out = [0u8; 32];
    rng.try_fill_bytes(&mut out).unwrap();
    out
}

pub fn now_ms() -> u64 {
    u64::try_from(laravel::now().timestamp().as_millisecond()).unwrap()
}

/// Fresh device keys whose KEM certificate is valid for 7 days from the test clock.
pub fn device_keys(rng: &mut SeedRng) -> DeviceKeys {
    let now = now_ms();
    let kem_id = KemKeyId::from_timestamp_and_random(now, random10(rng));
    DeviceKeys::from_secret(
        &DeviceSecret::from_bytes(random32(rng)),
        kem_id,
        Timestamp(now + 7 * 86_400_000),
        rng,
    )
}

/// An enrolled device with its bearer token and real key material.
pub struct TestDevice {
    pub keys: DeviceKeys,
    pub id: DeviceId,
    pub participant: ParticipantId,
    pub token: String,
    pub user_pk: i64,
    pub device_pk: i64,
}

impl TestDevice {
    pub fn addr(&self) -> DeviceAddr {
        DeviceAddr {
            participant: self.participant.clone(),
            device: self.id.clone(),
        }
    }

    pub fn public_keys(&self) -> DevicePublicKeys {
        self.keys.public_keys()
    }
}

/// Creates a participant who can sign in to the dashboard.
pub async fn user(handle: &str) -> users::UserRow {
    let name = format!("{}{}", handle[..1].to_uppercase(), &handle[1..]);
    users::create(handle, &name, &format!("{handle}@example.com"), PASSWORD)
        .await
        .unwrap()
}

pub fn login_request(name: &str, keys: &DevicePublicKeys) -> Value {
    json!({ "device_name": name, "os": "linux", "device_keys": keys })
}

/// Enrolls a device for `owner` through `POST /device-login` + approval + `POST /device-login/token`.
pub async fn enroll(app: &Application, owner: &users::UserRow, name: &str, seed: u8) -> TestDevice {
    let mut rng = rng(seed);
    let keys = device_keys(&mut rng);
    let start = app
        .post("/api/v1/device-login")
        .json(login_request(name, &keys.public_keys()))
        .await;
    start.assert_ok();
    let start = start.json();
    let login = logins::find_by_user_code(start["user_code"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(logins::decide(login.id, owner.id, true).await.unwrap());
    let poll = app
        .post("/api/v1/device-login/token")
        .json(json!({ "device_code": start["device_code"] }))
        .await;
    poll.assert_ok().assert_json_path("status", "approved");
    let poll = poll.json();
    let id = DeviceId::parse(poll["device"].as_str().unwrap()).unwrap();
    let device = app::store::devices::find_by_public_id(id.as_str())
        .await
        .unwrap()
        .unwrap();
    TestDevice {
        keys,
        id,
        participant: owner.participant().unwrap(),
        token: poll["bearer_token"].as_str().unwrap().to_owned(),
        user_pk: owner.id,
        device_pk: device.id,
    }
}

/// A share created through `POST /api/v1/shares`, with the `#fragment` secret kept client-side.
pub struct TestShare {
    pub id: ShareId,
    pub session: SharedSessionId,
    pub secret: [u8; 32],
    pub derived: ShareLinkDerived,
    pub record: Value,
}

pub struct ShareOptions<'a> {
    pub label: &'a str,
    pub grantee: Option<&'a ParticipantId>,
    pub max_redemptions: u32,
    pub mode: AnsweringMode,
    pub session: Option<SharedSessionId>,
}

impl Default for ShareOptions<'_> {
    fn default() -> Self {
        Self {
            label: "billing-api",
            grantee: None,
            max_redemptions: 1,
            mode: AnsweringMode::SharedContextOnly,
            session: None,
        }
    }
}

pub fn share_request(
    owner: &TestDevice,
    options: &ShareOptions<'_>,
    seed: u8,
) -> (Value, TestShare) {
    let mut rng = rng(seed);
    let now = now_ms();
    let id = ShareId::from_timestamp_and_random(now, random10(&mut rng));
    let session = options
        .session
        .clone()
        .unwrap_or_else(|| SharedSessionId::from_timestamp_and_random(now, random10(&mut rng)));
    let secret = random32(&mut rng);
    let derived = derive_share_link_keys(&secret, &id);
    let descriptor = ShareDescriptor {
        session_label: options.label.to_owned(),
        owner_display: "Owner".into(),
        harness: "claude-code".into(),
        answering_hint: options.mode,
        created_at: Timestamp(now),
        group: false,
        owner_handle: None,
    };
    let sealed = seal_share_descriptor(
        &derived.descriptor_aes_key,
        &id,
        &serde_json::to_vec(&descriptor).unwrap(),
        &mut rng,
    )
    .unwrap();
    let body = json!({
        "id": id,
        "shared_session": session,
        "title": "Billing API refactor",
        "runs_in": "claude-code",
        "answering_mode": options.mode,
        "grantee": options.grantee,
        "sealed_descriptor": B64(sealed),
        "redeem_verifier": B64(derived.redeem_verifier.to_vec()),
        "max_redemptions": options.max_redemptions,
        "expires_at": now + 86_400_000,
        "public_meta": { "harness": "claude-code", "wakes_by_itself": false },
    });
    let _ = owner;
    (
        body,
        TestShare {
            id,
            session,
            secret,
            derived,
            record: Value::Null,
        },
    )
}

/// Creates a share as `owner` and returns it with its client-side secrets.
pub async fn create_share(
    app: &Application,
    owner: &TestDevice,
    options: ShareOptions<'_>,
    seed: u8,
) -> TestShare {
    let (body, mut share) = share_request(owner, &options, seed);
    let response = app
        .post("/api/v1/shares")
        .token(&owner.token)
        .json(body)
        .await;
    response.assert_created();
    share.record = response.json();
    share
}

/// Redeems a share as `grantee`, returning the new grant id.
pub async fn redeem(app: &Application, grantee: &TestDevice, share: &TestShare) -> GrantId {
    let response = app
        .post(format!("/api/v1/shares/{}/redeem", share.id))
        .token(&grantee.token)
        .json(json!({ "redeem_token": B64(share.derived.redeem_token.to_vec()) }))
        .await;
    response.assert_ok();
    GrantId::parse(response.json()["grant_id"].as_str().unwrap()).unwrap()
}

/// Seals an envelope from `from` to `to` under `grant`, as a daemon's outbound pipeline would.
pub fn seal(
    from: &TestDevice,
    to: &TestDevice,
    grant: &GrantId,
    body: &[u8],
    ttl_s: u32,
    seed: u8,
) -> (EnvelopeId, SealedEnvelope) {
    let mut rng = rng(seed);
    let now = now_ms();
    let header = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: EnvelopeId::from_timestamp_and_random(now, random10(&mut rng)),
        from: from.addr(),
        to: to.addr(),
        to_kem_key: to.public_keys().kem_key_id,
        grant: grant.clone(),
        sent_at: Timestamp(now),
        ttl_s,
        suite: CipherSuite::X25519ChaCha20,
    };
    let sealed = seal_envelope(&header, body, &from.keys, &to.public_keys(), &mut rng).unwrap();
    (header.id, sealed)
}

/// Posts an envelope through `POST /api/v1/mailbox` and returns the outcome JSON.
pub async fn post_envelope(app: &Application, from: &TestDevice, sealed: &SealedEnvelope) -> Value {
    let response = app
        .post("/api/v1/mailbox")
        .token(&from.token)
        .json(json!({ "envelope": sealed }))
        .await;
    response.assert_ok();
    response.json()
}

/// Alice (owner) and Bob (grantee) with a redeemed share between them.
pub struct Pair {
    pub alice: TestDevice,
    pub bob: TestDevice,
    pub share: TestShare,
    pub grant: GrantId,
}

pub async fn pair(app: &Application) -> Pair {
    let alice_user = user("alice").await;
    let bob_user = user("bob").await;
    let alice = enroll(app, &alice_user, "alice-laptop", 1).await;
    let bob = enroll(app, &bob_user, "bob-laptop", 2).await;
    let share = create_share(app, &alice, ShareOptions::default(), 3).await;
    let grant = redeem(app, &bob, &share).await;
    Pair {
        alice,
        bob,
        share,
        grant,
    }
}
