//! Envelope security properties: roundtrip, wrong recipient, single-bit tamper, Mallory
//! header re-attribution, redirect, KEM certificate expiry/substitution, and rotation.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod common;

use agentchat_crypto::{
    CryptoError, DeviceKeys, KEM_RETENTION_AFTER_EXPIRY_S, KEM_ROTATION_S, open_envelope,
    seal_envelope, verify_detached_ed25519, verify_envelope, verify_kem_cert,
    verify_kem_cert_signature,
};
use agentchat_protocol::{B64, CipherSuite, KemKeyId, SealedEnvelope};
use common::{DeterministicRng, NOW, header, party};

const SUITE: CipherSuite = CipherSuite::X25519ChaCha20;

#[test]
fn roundtrip_and_header_parse() {
    let mut rng = DeterministicRng(1);
    let alice = party(1, SUITE, &mut rng);
    let bob = party(2, SUITE, &mut rng);
    let hdr = header(&alice, &bob, 1);
    let sealed = seal_envelope(
        &hdr,
        b"{\"q\":1}",
        &alice.keys,
        &bob.keys.public_keys(),
        &mut rng,
    )
    .unwrap();
    assert_eq!(
        verify_envelope(&sealed, &alice.keys.public_keys()).unwrap(),
        hdr
    );
    let opened = open_envelope(
        &sealed,
        &alice.addr,
        &alice.keys.public_keys(),
        &bob.addr,
        &bob.keys,
    )
    .unwrap();
    assert_eq!(opened.body(), b"{\"q\":1}");
    assert_eq!(opened.header(), &hdr);
    assert_eq!(opened.sender(), &alice.addr);
    // Header bytes are carried verbatim (serialized once; never re-serialized).
    assert_eq!(
        sealed.hdr.as_bytes(),
        serde_json::to_vec(&hdr).unwrap().as_slice()
    );
    // Debug never prints plaintext.
    assert!(!format!("{opened:?}").contains("\"q\""));
}

#[test]
fn wrong_recipient_cannot_open() {
    let mut rng = DeterministicRng(2);
    let alice = party(1, SUITE, &mut rng);
    let bob = party(2, SUITE, &mut rng);
    let carol = party(3, SUITE, &mut rng);
    let sealed = seal_envelope(
        &header(&alice, &bob, 1),
        b"hi",
        &alice.keys,
        &bob.keys.public_keys(),
        &mut rng,
    )
    .unwrap();
    // Carol, as herself, is not the addressee.
    assert_eq!(
        open_envelope(
            &sealed,
            &alice.addr,
            &alice.keys.public_keys(),
            &carol.addr,
            &carol.keys
        ),
        Err(CryptoError::WrongRecipient)
    );
    // Carol pretending to be Bob's address still lacks Bob's KEM key.
    assert_eq!(
        open_envelope(
            &sealed,
            &alice.addr,
            &alice.keys.public_keys(),
            &bob.addr,
            &carol.keys
        ),
        Err(CryptoError::UnknownKemKey)
    );
    // Wrong expected sender.
    assert_eq!(
        open_envelope(
            &sealed,
            &carol.addr,
            &alice.keys.public_keys(),
            &bob.addr,
            &bob.keys
        ),
        Err(CryptoError::WrongSender)
    );
    // Verified with the wrong sender keys.
    assert_eq!(
        verify_envelope(&sealed, &carol.keys.public_keys()),
        Err(CryptoError::BadSignature)
    );
}

#[test]
fn mallory_header_reattribution_fails_decryption() {
    let mut rng = DeterministicRng(3);
    let alice = party(1, SUITE, &mut rng);
    let bob = party(2, SUITE, &mut rng);
    let mallory = party(4, SUITE, &mut rng);
    let sealed = seal_envelope(
        &header(&alice, &bob, 1),
        b"secret plan",
        &alice.keys,
        &bob.keys.public_keys(),
        &mut rng,
    )
    .unwrap();

    // Mallory rewrites `from` to herself and re-signs Alice's ciphertext with her own key.
    let mut hdr = verify_envelope(&sealed, &alice.keys.public_keys()).unwrap();
    hdr.from = mallory.addr.clone();
    let forged_hdr = serde_json::to_vec(&hdr).unwrap();
    let forged = resign(&mallory, forged_hdr, &sealed);
    // The outer signature is valid for Mallory...
    assert!(verify_envelope(&forged, &mallory.keys.public_keys()).is_ok());
    // ...but the header is bound as HPKE AAD, so decryption fails.
    assert_eq!(
        open_envelope(
            &forged,
            &mallory.addr,
            &mallory.keys.public_keys(),
            &bob.addr,
            &bob.keys
        ),
        Err(CryptoError::Open)
    );

    // Mallory re-signs the ORIGINAL header bytes: the claimed sender is still Alice,
    // so binding to Mallory's identity fails and Alice's key rejects the signature.
    let resigned = resign(&mallory, sealed.hdr.0.clone(), &sealed);
    assert_eq!(
        open_envelope(
            &resigned,
            &mallory.addr,
            &mallory.keys.public_keys(),
            &bob.addr,
            &bob.keys
        ),
        Err(CryptoError::WrongSender)
    );
    assert_eq!(
        open_envelope(
            &resigned,
            &alice.addr,
            &alice.keys.public_keys(),
            &bob.addr,
            &bob.keys
        ),
        Err(CryptoError::BadSignature)
    );
}

#[test]
fn redirect_to_another_device_fails() {
    let mut rng = DeterministicRng(4);
    let alice = party(1, SUITE, &mut rng);
    let bob = party(2, SUITE, &mut rng);
    let carol = party(3, SUITE, &mut rng);
    let sealed = seal_envelope(
        &header(&alice, &bob, 1),
        b"for bob",
        &alice.keys,
        &bob.keys.public_keys(),
        &mut rng,
    )
    .unwrap();
    // A compromised relay cannot re-sign as Alice; even Alice's own key re-signing a
    // header redirected to Carol (to + to_kem_key) fails decryption at Carol.
    let mut hdr = verify_envelope(&sealed, &alice.keys.public_keys()).unwrap();
    hdr.to = carol.addr.clone();
    hdr.to_kem_key = carol.keys.public_keys().kem_key_id;
    let redirected = resign(&alice, serde_json::to_vec(&hdr).unwrap(), &sealed);
    assert_eq!(
        open_envelope(
            &redirected,
            &alice.addr,
            &alice.keys.public_keys(),
            &carol.addr,
            &carol.keys
        ),
        Err(CryptoError::Open)
    );
}

#[test]
fn every_single_bit_flip_is_rejected() {
    let mut rng = DeterministicRng(5);
    let alice = party(1, SUITE, &mut rng);
    let bob = party(2, SUITE, &mut rng);
    let sealed = seal_envelope(
        &header(&alice, &bob, 1),
        b"tamper me",
        &alice.keys,
        &bob.keys.public_keys(),
        &mut rng,
    )
    .unwrap();
    let fields: [fn(&mut SealedEnvelope) -> &mut Vec<u8>; 4] = [
        |s| &mut s.hdr.0,
        |s| &mut s.enc.0,
        |s| &mut s.ct.0,
        |s| &mut s.sig.0,
    ];
    let mut checked = 0;
    for field in fields {
        let len = field(&mut sealed.clone()).len();
        let exhaustive = len <= 64; // enc + sig: every bit; hdr + ct: every byte, rotating bit.
        for byte in 0..len {
            for bit in 0..8 {
                if !exhaustive && bit != byte % 8 {
                    continue;
                }
                let mut t = sealed.clone();
                field(&mut t)[byte] ^= 1 << bit;
                let res = open_envelope(
                    &t,
                    &alice.addr,
                    &alice.keys.public_keys(),
                    &bob.addr,
                    &bob.keys,
                );
                assert!(res.is_err(), "bit {bit} of byte {byte} accepted");
                checked += 1;
            }
        }
    }
    assert!(checked > 800, "checked {checked}");
}

#[test]
fn kem_cert_expiry_and_substitution() {
    let mut rng = DeterministicRng(6);
    let alice = party(1, SUITE, &mut rng);
    let bob = party(2, SUITE, &mut rng);
    let mallory = party(4, SUITE, &mut rng);
    let bob_pub = bob.keys.public_keys();
    verify_kem_cert(&bob_pub, NOW).unwrap();
    verify_kem_cert(&bob_pub, bob_pub.kem_not_after).unwrap();
    assert_eq!(
        verify_kem_cert(&bob_pub, NOW.saturating_add_secs(KEM_ROTATION_S + 1)),
        Err(CryptoError::UnknownKemKey)
    );
    // Directory substitutes Mallory's KEM key under Bob's identity.
    let mut swapped = bob_pub.clone();
    swapped.agree = mallory.keys.public_keys().agree;
    assert_eq!(
        verify_kem_cert_signature(&swapped),
        Err(CryptoError::BadSignature)
    );
    let mut hdr = header(&alice, &bob, 1);
    hdr.to_kem_key = swapped.kem_key_id.clone();
    assert_eq!(
        seal_envelope(&hdr, b"x", &alice.keys, &swapped, &mut rng),
        Err(CryptoError::BadSignature)
    );
    // Extending not_after invalidates the certificate.
    let mut extended = bob_pub.clone();
    extended.kem_not_after = NOW.saturating_add_secs(365 * 86_400);
    assert_eq!(
        verify_kem_cert(&extended, NOW),
        Err(CryptoError::BadSignature)
    );
    // Header naming a different KEM key than the recipient's certificate.
    let mut wrong_kem = header(&alice, &bob, 2);
    wrong_kem.to_kem_key = KemKeyId::from_timestamp_and_random(NOW.0, [0xEE; 10]);
    assert_eq!(
        seal_envelope(&wrong_kem, b"x", &alice.keys, &bob_pub, &mut rng),
        Err(CryptoError::UnknownKemKey)
    );
    // Crypto is version-agnostic: a future-version header seals and opens; policy G0
    // rejects it with `UnsupportedVersion`.
    let mut v2 = header(&alice, &bob, 3);
    v2.v = 2;
    let sealed = seal_envelope(&v2, b"x", &alice.keys, &bob_pub, &mut rng).unwrap();
    assert_eq!(
        verify_envelope(&sealed, &alice.keys.public_keys())
            .unwrap()
            .v,
        2
    );
}

#[test]
fn rotation_keeps_old_key_until_retention_then_drops_it() {
    let mut rng = DeterministicRng(7);
    let alice = party(1, SUITE, &mut rng);
    let mut bob = party(2, SUITE, &mut rng);
    let old_sealed = seal_envelope(
        &header(&alice, &bob, 1),
        b"old",
        &alice.keys,
        &bob.keys.public_keys(),
        &mut rng,
    )
    .unwrap();
    let old_not_after = bob.keys.active_kem().not_after;
    assert!(!bob.keys.rotation_due(NOW));
    assert!(bob.keys.rotation_due(old_not_after));
    bob.keys.rotate_kem(
        KemKeyId::from_timestamp_and_random(NOW.0 + 1, [0x77; 10]),
        old_not_after.saturating_add_secs(KEM_ROTATION_S),
        old_not_after,
        KEM_RETENTION_AFTER_EXPIRY_S * 1_000,
        &mut rng,
    );
    assert_eq!(bob.keys.retained_kems().len(), 1);
    assert_ne!(
        bob.keys.public_keys().kem_key_id,
        old_sealed_kem(&old_sealed, &alice)
    );
    // Old envelope still opens with the retained key.
    let opened = open_envelope(
        &old_sealed,
        &alice.addr,
        &alice.keys.public_keys(),
        &bob.addr,
        &bob.keys,
    )
    .unwrap();
    assert_eq!(opened.body(), b"old");
    // New envelopes go to the new key.
    let new_sealed = seal_envelope(
        &header(&alice, &bob, 2),
        b"new",
        &alice.keys,
        &bob.keys.public_keys(),
        &mut rng,
    )
    .unwrap();
    assert!(
        open_envelope(
            &new_sealed,
            &alice.addr,
            &alice.keys.public_keys(),
            &bob.addr,
            &bob.keys
        )
        .is_ok()
    );
    // After the retention window the old private key is gone.
    bob.keys
        .prune_retained_default(old_not_after.saturating_add_secs(KEM_RETENTION_AFTER_EXPIRY_S));
    assert_eq!(bob.keys.retained_kems().len(), 1, "still inside window");
    bob.keys.prune_retained_default(
        old_not_after.saturating_add_secs(KEM_RETENTION_AFTER_EXPIRY_S + 1),
    );
    assert!(bob.keys.retained_kems().is_empty());
    assert_eq!(
        open_envelope(
            &old_sealed,
            &alice.addr,
            &alice.keys.public_keys(),
            &bob.addr,
            &bob.keys
        ),
        Err(CryptoError::UnknownKemKey)
    );
}

#[test]
fn kem_14d_validity_with_7d_lead_guarantees_full_7d_offline_headroom() {
    let mut rng = DeterministicRng(70);
    let bob = party(2, SUITE, &mut rng);
    assert_eq!(KEM_ROTATION_S, 14 * 86_400);
    assert_eq!(agentchat_crypto::KEM_ROTATION_LEAD_S, 7 * 86_400);
    assert_eq!(agentchat_crypto::KEM_RETENTION_S, 22 * 86_400);
    assert_eq!(KEM_RETENTION_AFTER_EXPIRY_S, 8 * 86_400);

    // Just before online rotation fires (6 days 23 hours after issue), Bob goes offline for a
    // full 7-day holiday. His certificate MUST remain valid across all 7 offline days!
    let offline_start = NOW.saturating_add_secs(7 * 86_400 - 3_600);
    assert!(
        !bob.keys.rotation_due(offline_start),
        "rotation must not fire before 7d elapsed"
    );
    let holiday_day_7 = offline_start.saturating_add_secs(7 * 86_400);
    verify_kem_cert(&bob.keys.public_keys(), holiday_day_7)
        .expect("cert must remain valid for a full 7-day holiday after going offline");
    // At 7d elapsed, online rotation becomes due.
    assert!(bob.keys.rotation_due(NOW.saturating_add_secs(7 * 86_400)));
}

#[test]
fn restored_kem_keypair_matches_original() {
    let mut rng = DeterministicRng(8);
    let bob = party(2, SUITE, &mut rng);
    let k = bob.keys.active_kem();
    let restored = agentchat_crypto::KemKeyPair::restore(
        k.key_id.clone(),
        k.suite,
        *k.secret_bytes(),
        k.cert_sig,
        k.not_after,
    )
    .unwrap();
    assert_eq!(restored.public_bytes, k.public_bytes);
    assert!(!format!("{restored:?}").contains(&format!("{:?}", k.secret_bytes())));

    let bundle = DeviceKeys::restore(
        &agentchat_crypto::DeviceSecret::from_bytes([bob.seed; 32]),
        restored,
        vec![],
    );
    assert_eq!(bundle.public_keys(), bob.keys.public_keys());
}

#[test]
fn detached_ed25519_signatures_verify_and_reject_tamper() {
    let mut rng = DeterministicRng(13);
    let alice = party(1, SUITE, &mut rng);
    let bob = party(2, SUITE, &mut rng);
    let pubkey = alice.keys.signing_verifying_bytes();
    let domain = b"agentchat/v1/compat-feed";
    let payload = b"{\"sequence\":7}";
    let sig = alice.keys.sign_detached(domain, payload);

    verify_detached_ed25519(&pubkey, domain, payload, &sig).unwrap();
    assert_eq!(
        verify_detached_ed25519(&pubkey, b"agentchat/v1/other", payload, &sig),
        Err(CryptoError::BadSignature)
    );
    assert_eq!(
        verify_detached_ed25519(&pubkey, domain, b"{\"sequence\":8}", &sig),
        Err(CryptoError::BadSignature)
    );
    assert_eq!(
        verify_detached_ed25519(&bob.keys.signing_verifying_bytes(), domain, payload, &sig),
        Err(CryptoError::BadSignature)
    );
    let mut flipped = sig;
    flipped[0] ^= 0x01;
    assert_eq!(
        verify_detached_ed25519(&pubkey, domain, payload, &flipped),
        Err(CryptoError::BadSignature)
    );
    // Boundary separation: ("ab", "c") must not verify as ("a", "bc").
    let sig_ab_c = alice.keys.sign_detached(b"ab", b"c");
    assert_eq!(
        verify_detached_ed25519(&pubkey, b"a", b"bc", &sig_ab_c),
        Err(CryptoError::BadSignature)
    );
    // Invalid Ed25519 public-key encoding (y = 2 has no square root mod p, i.e. not on curve).
    let mut bad_pk = [0u8; 32];
    bad_pk[0] = 2;
    assert_eq!(
        verify_detached_ed25519(&bad_pk, domain, payload, &sig),
        Err(CryptoError::Malformed)
    );
}

#[test]
fn unsupported_or_mismatched_suite_is_refused() {
    let mut rng = DeterministicRng(9);
    let alice = party(1, SUITE, &mut rng);
    let bob = party(2, SUITE, &mut rng);
    let mut hdr = header(&alice, &bob, 1);
    hdr.suite = CipherSuite::XWingChaCha20;
    assert_eq!(
        seal_envelope(&hdr, b"x", &alice.keys, &bob.keys.public_keys(), &mut rng),
        Err(CryptoError::Seal)
    );
}

#[cfg(feature = "pq")]
#[test]
fn xwing_post_quantum_roundtrip_and_tamper() {
    let mut rng = DeterministicRng(10);
    let alice = party(1, CipherSuite::XWingChaCha20, &mut rng);
    let bob = party(2, CipherSuite::XWingChaCha20, &mut rng);
    let bob_pub = bob.keys.public_keys();
    assert_eq!(bob_pub.suite, CipherSuite::XWingChaCha20);
    assert_eq!(bob_pub.agree.as_bytes().len(), 1_216);
    verify_kem_cert(&bob_pub, NOW).unwrap();
    let hdr = header(&alice, &bob, 1);
    let sealed = seal_envelope(&hdr, b"pq body", &alice.keys, &bob_pub, &mut rng).unwrap();
    assert_eq!(sealed.enc.as_bytes().len(), agentchat_crypto::XWING_ENC_LEN);
    let opened = open_envelope(
        &sealed,
        &alice.addr,
        &alice.keys.public_keys(),
        &bob.addr,
        &bob.keys,
    )
    .unwrap();
    assert_eq!(opened.body(), b"pq body");
    let mut t = sealed.clone();
    t.ct.0[0] ^= 1;
    assert!(
        open_envelope(
            &t,
            &alice.addr,
            &alice.keys.public_keys(),
            &bob.addr,
            &bob.keys
        )
        .is_err()
    );
    let k = bob.keys.active_kem();
    let restored = agentchat_crypto::KemKeyPair::restore(
        k.key_id.clone(),
        k.suite,
        *k.secret_bytes(),
        k.cert_sig,
        k.not_after,
    )
    .unwrap();
    assert_eq!(restored.public_bytes, k.public_bytes);
}

fn old_sealed_kem(sealed: &SealedEnvelope, alice: &common::Party) -> KemKeyId {
    verify_envelope(sealed, &alice.keys.public_keys())
        .unwrap()
        .to_kem_key
}

/// Re-signs `(hdr, enc, ct)` with `signer`'s identity key, mimicking the wire format.
/// The test re-derives the Ed25519 identity from the fixture secret (no signing oracle
/// exists in the public API) and checks it matches the published key.
fn resign(signer: &common::Party, hdr: Vec<u8>, sealed: &SealedEnvelope) -> SealedEnvelope {
    use ed25519_dalek::{Signer as _, SigningKey};
    use sha2::{Digest as _, Sha256};
    let hk = hkdf::Hkdf::<Sha256>::new(Some(b"agentchat/v1/device"), &[signer.seed; 32]);
    let mut seed = [0u8; 32];
    hk.expand(b"agentchat/v1/device/sign", &mut seed).unwrap();
    let sk = SigningKey::from_bytes(&seed);
    assert_eq!(
        sk.verifying_key().to_bytes(),
        signer.keys.signing_verifying_bytes()
    );
    let mut msg = b"agentchat/v1/envelope-signature".to_vec();
    msg.extend_from_slice(&(hdr.len() as u32).to_be_bytes());
    msg.extend_from_slice(&hdr);
    msg.extend_from_slice(&(sealed.enc.0.len() as u32).to_be_bytes());
    msg.extend_from_slice(&sealed.enc.0);
    msg.extend_from_slice(&Sha256::digest(&sealed.ct.0));
    SealedEnvelope {
        hdr: B64(hdr),
        enc: sealed.enc.clone(),
        ct: sealed.ct.clone(),
        sig: B64(sk.sign(&msg).to_bytes().to_vec()),
    }
}
