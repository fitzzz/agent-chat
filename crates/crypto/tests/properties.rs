//! Seeded randomized property tests (deterministic, no external property-test crate:
//! the workspace lockfile is frozen during parallel work packages).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod common;

use agentchat_crypto::{
    AUDIT_CHAIN_GENESIS, DeviceSecret, audit_chain_next, audit_chain_next_keyed,
    audit_chain_verify, audit_chain_verify_keyed, audit_head_mac, open_at_rest, open_envelope,
    seal_at_rest, seal_envelope, verify_audit_head_mac,
};
use agentchat_protocol::CipherSuite;
use common::{DeterministicRng, header, party};

const CASES: usize = 48;

#[test]
fn envelope_roundtrip_for_arbitrary_bodies() {
    let mut rng = DeterministicRng(0xA11CE);
    let alice = party(1, CipherSuite::X25519ChaCha20, &mut rng);
    let bob = party(2, CipherSuite::X25519ChaCha20, &mut rng);
    for case in 0..CASES {
        let len = match case {
            0 => 0,
            1 => 1,
            2 => 65_536,
            _ => rng.below(4_096),
        };
        let body = rng.bytes(len);
        let sealed = seal_envelope(
            &header(&alice, &bob, case as u8),
            &body,
            &alice.keys,
            &bob.keys.public_keys(),
            &mut rng,
        )
        .unwrap();
        let opened = open_envelope(
            &sealed,
            &alice.addr,
            &alice.keys.public_keys(),
            &bob.addr,
            &bob.keys,
        )
        .unwrap();
        assert_eq!(opened.body(), body.as_slice(), "case {case}");
        // Ciphertext never contains a long plaintext run verbatim.
        if len >= 32 {
            assert!(!sealed.ct.0.windows(32).any(|w| w == &body[..32]));
        }
    }
}

#[test]
fn random_envelope_mutations_never_open() {
    let mut rng = DeterministicRng(0xBAD);
    let alice = party(1, CipherSuite::X25519ChaCha20, &mut rng);
    let bob = party(2, CipherSuite::X25519ChaCha20, &mut rng);
    let sealed = seal_envelope(
        &header(&alice, &bob, 1),
        b"payload",
        &alice.keys,
        &bob.keys.public_keys(),
        &mut rng,
    )
    .unwrap();
    for case in 0..(CASES * 4) {
        let mut t = sealed.clone();
        let field = match rng.below(4) {
            0 => &mut t.hdr.0,
            1 => &mut t.enc.0,
            2 => &mut t.ct.0,
            _ => &mut t.sig.0,
        };
        match rng.below(3) {
            0 => {
                let i = rng.below(field.len());
                field[i] ^= 1 << rng.below(8);
            }
            1 => {
                let keep = rng.below(field.len());
                field.truncate(keep);
            }
            _ => field.push(rng.below(256) as u8),
        }
        assert!(
            open_envelope(
                &t,
                &alice.addr,
                &alice.keys.public_keys(),
                &bob.addr,
                &bob.keys
            )
            .is_err(),
            "mutation case {case} accepted"
        );
    }
}

#[test]
fn at_rest_roundtrip_and_aad_binding() {
    let mut rng = DeterministicRng(0x5EED);
    for case in 0..CASES {
        let key: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let aad_len = rng.below(64);
        let aad = rng.bytes(aad_len);
        let pt_len = rng.below(2_048);
        let pt = rng.bytes(pt_len);
        let (ct, nonce) = seal_at_rest(&key, &aad, &pt, &mut rng).unwrap();
        assert_eq!(
            open_at_rest(&key, &aad, &ct, &nonce).unwrap(),
            pt,
            "case {case}"
        );
        let mut other_aad = aad.clone();
        other_aad.push(0);
        assert!(open_at_rest(&key, &other_aad, &ct, &nonce).is_err());
        let mut bad = ct.clone();
        let i = rng.below(bad.len());
        bad[i] ^= 0x01;
        assert!(open_at_rest(&key, &aad, &bad, &nonce).is_err());
        let mut other_key = key;
        other_key[0] ^= 1;
        assert!(open_at_rest(&other_key, &aad, &ct, &nonce).is_err());
    }
}

#[test]
fn audit_chain_detects_any_edit() {
    let mut rng = DeterministicRng(0xC4A1);
    for case in 0..CASES {
        let n = 1 + rng.below(12);
        let records: Vec<Vec<u8>> = (0..n)
            .map(|_| {
                let l = rng.below(40);
                rng.bytes(l)
            })
            .collect();
        let head = records
            .iter()
            .fold(AUDIT_CHAIN_GENESIS, |h, r| audit_chain_next(&h, r));
        assert!(audit_chain_verify(
            &AUDIT_CHAIN_GENESIS,
            records.iter().map(Vec::as_slice),
            &head
        ));
        // Drop one record.
        let mut dropped = records.clone();
        dropped.remove(rng.below(n));
        assert!(
            !audit_chain_verify(
                &AUDIT_CHAIN_GENESIS,
                dropped.iter().map(Vec::as_slice),
                &head
            ),
            "case {case}"
        );
        // Modify one record.
        let mut modified = records.clone();
        let i = rng.below(n);
        modified[i].push(0xFF);
        assert!(!audit_chain_verify(
            &AUDIT_CHAIN_GENESIS,
            modified.iter().map(Vec::as_slice),
            &head
        ));
        // Reorder (when distinct).
        if n >= 2 && records[0] != records[1] {
            let mut swapped = records.clone();
            swapped.swap(0, 1);
            assert!(!audit_chain_verify(
                &AUDIT_CHAIN_GENESIS,
                swapped.iter().map(Vec::as_slice),
                &head
            ));
        }
        // Record-boundary shifting ("ab","c" vs "a","bc") is detected by length framing.
        assert_ne!(
            audit_chain_next(&audit_chain_next(&AUDIT_CHAIN_GENESIS, b"ab"), b"c"),
            audit_chain_next(&audit_chain_next(&AUDIT_CHAIN_GENESIS, b"a"), b"bc")
        );
    }
}

#[test]
fn keyed_audit_chain_and_head_mac_detect_edits_and_wrong_key() {
    let mut rng = DeterministicRng(0xA0D17);
    for case in 0..CASES {
        let secret = DeviceSecret::generate(&mut rng);
        let key = secret.derive_audit_key();
        let other_key = DeviceSecret::generate(&mut rng).derive_audit_key();
        let n = 1 + rng.below(12);
        let records: Vec<Vec<u8>> = (0..n)
            .map(|_| {
                let l = rng.below(40);
                rng.bytes(l)
            })
            .collect();
        let head = records.iter().fold(AUDIT_CHAIN_GENESIS, |h, r| {
            audit_chain_next_keyed(&key, &h, r)
        });
        assert!(
            audit_chain_verify_keyed(
                &key,
                &AUDIT_CHAIN_GENESIS,
                records.iter().map(Vec::as_slice),
                &head
            ),
            "case {case}"
        );
        // Distinct from unkeyed SHA-256 chain.
        let unkeyed_head = records
            .iter()
            .fold(AUDIT_CHAIN_GENESIS, |h, r| audit_chain_next(&h, r));
        assert_ne!(head, unkeyed_head);
        // Wrong audit key fails verification.
        assert!(!audit_chain_verify_keyed(
            &other_key,
            &AUDIT_CHAIN_GENESIS,
            records.iter().map(Vec::as_slice),
            &head
        ));
        // Dropping or modifying a record fails verification.
        let mut modified = records.clone();
        let i = rng.below(n);
        modified[i].push(0xAA);
        assert!(!audit_chain_verify_keyed(
            &key,
            &AUDIT_CHAIN_GENESIS,
            modified.iter().map(Vec::as_slice),
            &head
        ));
        // Head MAC binds both count and head hash to the audit key.
        let count = n as u64;
        let tag = audit_head_mac(&key, count, &head);
        assert!(verify_audit_head_mac(&key, count, &head, &tag));
        assert!(!verify_audit_head_mac(&other_key, count, &head, &tag));
        assert!(!verify_audit_head_mac(&key, count + 1, &head, &tag));
        let mut flipped_head = head;
        flipped_head[0] ^= 1;
        assert!(!verify_audit_head_mac(&key, count, &flipped_head, &tag));
        let mut flipped_tag = tag;
        flipped_tag[31] ^= 1;
        assert!(!verify_audit_head_mac(&key, count, &head, &flipped_tag));
        assert!(!verify_audit_head_mac(&key, count, &head, &tag[..31]));
    }
}
