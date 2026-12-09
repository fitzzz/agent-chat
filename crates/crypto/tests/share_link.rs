//! Three-key `#fragment` share-link protocol: key separation, redeem verifier, WebCrypto
//! descriptor AEAD, and role-bound mutual key-authentication proofs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod common;

use agentchat_crypto::{
    CryptoError, derive_share_link_keys, open_share_descriptor, proofs_match,
    seal_share_descriptor, share_link_proof, verify_redeem_token, verify_share_link_proof,
};
use agentchat_protocol::{CipherSuite, ShareId, ShareRole};
use common::{DeterministicRng, NOW, party};

fn share(n: u8) -> ShareId {
    ShareId::from_timestamp_and_random(NOW.0, [n; 10])
}

#[test]
fn three_keys_are_distinct_deterministic_and_share_bound() {
    let k = [0x42; 32];
    let a = derive_share_link_keys(&k, &share(1));
    let b = derive_share_link_keys(&k, &share(1));
    assert_eq!(a, b);
    let keys = [
        a.descriptor_aes_key,
        a.redeem_token,
        a.redeem_verifier,
        a.key_auth_key,
    ];
    for i in 0..keys.len() {
        for j in (i + 1)..keys.len() {
            assert_ne!(keys[i], keys[j]);
        }
    }
    let other_share = derive_share_link_keys(&k, &share(2));
    assert_ne!(a.descriptor_aes_key, other_share.descriptor_aes_key);
    assert_ne!(a.key_auth_key, other_share.key_auth_key);
    let other_secret = derive_share_link_keys(&[0x43; 32], &share(1));
    assert_ne!(a.redeem_token, other_secret.redeem_token);
    assert_eq!(format!("{a:?}"), "ShareLinkDerived([REDACTED])");
}

#[test]
fn server_redeem_check_is_blind_to_k() {
    let d = derive_share_link_keys(&[7; 32], &share(1));
    assert!(verify_redeem_token(&d.redeem_verifier, &d.redeem_token));
    assert!(!verify_redeem_token(&d.redeem_verifier, &d.key_auth_key));
    assert!(!verify_redeem_token(&d.redeem_verifier, &d.redeem_verifier));
    assert!(!verify_redeem_token(&d.redeem_verifier, b""));
}

#[test]
fn descriptor_aead_is_key_and_share_bound() {
    let mut rng = DeterministicRng(11);
    let d = derive_share_link_keys(&[9; 32], &share(1));
    let pt = br#"{"session_label":"billing-api","owner_display":"Fitz"}"#;
    let sealed = seal_share_descriptor(&d.descriptor_aes_key, &share(1), pt, &mut rng).unwrap();
    assert_eq!(sealed.len(), 12 + pt.len() + 16);
    assert_eq!(
        open_share_descriptor(&d.descriptor_aes_key, &share(1), &sealed).unwrap(),
        pt
    );
    assert_eq!(
        open_share_descriptor(&d.key_auth_key, &share(1), &sealed),
        Err(CryptoError::Open)
    );
    assert_eq!(
        open_share_descriptor(&d.descriptor_aes_key, &share(2), &sealed),
        Err(CryptoError::Open)
    );
    let mut t = sealed.clone();
    t[20] ^= 0x80;
    assert_eq!(
        open_share_descriptor(&d.descriptor_aes_key, &share(1), &t),
        Err(CryptoError::Open)
    );
    assert_eq!(
        open_share_descriptor(&d.descriptor_aes_key, &share(1), &sealed[..27]),
        Err(CryptoError::Malformed)
    );
}

#[test]
fn role_bound_mutual_key_authentication() {
    let mut rng = DeterministicRng(12);
    let owner = party(1, CipherSuite::X25519ChaCha20, &mut rng)
        .keys
        .public_keys();
    let grantee = party(2, CipherSuite::X25519ChaCha20, &mut rng)
        .keys
        .public_keys();
    let mitm = party(3, CipherSuite::X25519ChaCha20, &mut rng)
        .keys
        .public_keys();
    let d = derive_share_link_keys(&[5; 32], &share(1));

    let redeem = share_link_proof(&d.key_auth_key, ShareRole::Grantee, &owner, &grantee);
    let accept = share_link_proof(&d.key_auth_key, ShareRole::Owner, &owner, &grantee);
    assert_ne!(redeem, accept, "roles are domain-separated");
    // Owner verifies the grantee's redeem proof with its own TRUE keys.
    assert!(verify_share_link_proof(
        &d.key_auth_key,
        ShareRole::Grantee,
        &owner,
        &grantee,
        &redeem
    ));
    // A redeem proof can never be replayed as an accept proof (or vice versa).
    assert!(!verify_share_link_proof(
        &d.key_auth_key,
        ShareRole::Owner,
        &owner,
        &grantee,
        &redeem
    ));
    assert!(!verify_share_link_proof(
        &d.key_auth_key,
        ShareRole::Grantee,
        &owner,
        &grantee,
        &accept
    ));
    // Server MITM substitutes its own key for the owner (grantee computes over mitm keys).
    let mitm_redeem = share_link_proof(&d.key_auth_key, ShareRole::Grantee, &mitm, &grantee);
    assert!(!verify_share_link_proof(
        &d.key_auth_key,
        ShareRole::Grantee,
        &owner,
        &grantee,
        &mitm_redeem
    ));
    // ...or for the grantee.
    let mitm_grantee = share_link_proof(&d.key_auth_key, ShareRole::Grantee, &owner, &mitm);
    assert!(!verify_share_link_proof(
        &d.key_auth_key,
        ShareRole::Grantee,
        &owner,
        &grantee,
        &mitm_grantee
    ));
    // Swapping only the KEM key (same identity) is also detected.
    let mut swapped = grantee.clone();
    swapped.agree = mitm.agree.clone();
    let swapped_proof = share_link_proof(&d.key_auth_key, ShareRole::Grantee, &owner, &swapped);
    assert!(!proofs_match(&swapped_proof, &redeem));
    // Without k (server knows only verifier and t_redeem) the proof cannot be forged.
    let forged = share_link_proof(&d.redeem_token, ShareRole::Grantee, &owner, &grantee);
    assert!(!verify_share_link_proof(
        &d.key_auth_key,
        ShareRole::Grantee,
        &owner,
        &grantee,
        &forged
    ));
    // Truncated proofs never match.
    assert!(!verify_share_link_proof(
        &d.key_auth_key,
        ShareRole::Grantee,
        &owner,
        &grantee,
        &redeem[..31]
    ));
}
