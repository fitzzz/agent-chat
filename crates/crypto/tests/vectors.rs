//! Frozen known-answer vectors. Any change to a domain string, KDF label, wire framing,
//! or algorithm choice breaks these and must be treated as a protocol version change.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod common;

use agentchat_crypto::{
    AUDIT_CHAIN_GENESIS, DeviceSecret, audit_chain_next, derive_share_link_keys, open_at_rest,
    open_envelope, safety_number, seal_at_rest, seal_envelope, share_link_proof,
};
use agentchat_protocol::{CipherSuite, ShareId, ShareRole};
use common::{DeterministicRng, NOW, header, hex, party};
use sha2::{Digest as _, Sha256};

macro_rules! kat {
    ($name:expr, $actual:expr, $expected:expr) => {{
        let actual: String = $actual;
        println!("KAT {} = {}", $name, actual);
        assert_eq!(actual, $expected, "KAT `{}` drifted", $name);
    }};
}

#[test]
fn identity_and_subkey_derivation() {
    let mut rng = DeterministicRng(100);
    // Frozen KAT uses a fixed 7-day `not_after` input timestamp so `kem_cert_sig` pins the
    // exact Ed25519 domain/framing independent of `KEM_ROTATION_S` policy lifetime tuning.
    let s = DeviceSecret::from_bytes([1; 32]);
    let alice_keys = agentchat_crypto::DeviceKeys::from_secret_with_suite(
        &s,
        CipherSuite::X25519ChaCha20,
        agentchat_protocol::KemKeyId::from_timestamp_and_random(NOW.0, [1; 10]),
        NOW.saturating_add_secs(7 * 86_400),
        &mut rng,
    )
    .unwrap();
    kat!(
        "identity.sign[0x01]",
        hex(&alice_keys.signing_verifying_bytes()),
        "ee0f2a290a86b4ef6e09f200cd4c879d765828941acca3b2ec5f56697946a0eb"
    );
    kat!(
        "safety_number[0x01]",
        safety_number(&alice_keys.public_keys()),
        "497 889 561 831 108 514"
    );
    kat!(
        "store_key[0x01]",
        hex(s.derive_store_key().as_slice()),
        "66cf859c04b52c15ee04b30365ff7a72a9763bb1861addccbd94b7b86dbb3356"
    );
    kat!(
        "clearance_key[0x01]",
        hex(s.derive_clearance_key().as_slice()),
        "c5319b6b9c38d8aad0ab0ff7299aad07852bb31e62025e89e6b41e3b9550c5f5"
    );
    kat!(
        "audit_key[0x01]",
        hex(s.derive_audit_key().as_slice()),
        "8ff230bb02afb06c2d0c811876874ee6212622625773210d75cc6dc9ec7b4d2a"
    );
    kat!(
        "kem_cert_sig[0x01]",
        hex(&alice_keys.active_kem().cert_sig),
        "c59cda9e2099d50bde12ab693506fab46300ef2b958da920ee3d0c319c6b8cd743b57b71a700acfae3e46cc87c0d2a7bc7d6fb47aff491191e65d676a6561a08"
    );
}

#[test]
fn share_link_derivation_and_proofs() {
    let share = ShareId::from_timestamp_and_random(NOW.0, [9; 10]);
    let d = derive_share_link_keys(&[0x42; 32], &share);
    kat!(
        "share.k_desc",
        hex(&d.descriptor_aes_key),
        "182f922dd990deb748bb523dbd77a4b124dc0b1e8e04413bd76863bd4232ab39"
    );
    kat!(
        "share.t_redeem",
        hex(&d.redeem_token),
        "f68257f751ab96e932e3d5000b0aa2da8c25d2ef01e0cb2fbf50f775c8dae4cb"
    );
    kat!(
        "share.verifier",
        hex(&d.redeem_verifier),
        "6741b5db004102e015e77de12acf37b70f9b13e33e8c0bc4308e0aa7d7996bf4"
    );
    kat!(
        "share.k_auth",
        hex(&d.key_auth_key),
        "c68d98665651e802e293d0c899dc06f1c738594d04d4df855885f0b93eb24533"
    );
    let mut rng = DeterministicRng(101);
    let owner = party(1, CipherSuite::X25519ChaCha20, &mut rng)
        .keys
        .public_keys();
    let grantee = party(2, CipherSuite::X25519ChaCha20, &mut rng)
        .keys
        .public_keys();
    kat!(
        "share.proof.redeem",
        hex(&share_link_proof(
            &d.key_auth_key,
            ShareRole::Grantee,
            &owner,
            &grantee
        )),
        "1ffeb38f61baa7f30b17fe864c4e905beb1615ce84c03ed72bff3fc5395b6995"
    );
    kat!(
        "share.proof.accept",
        hex(&share_link_proof(
            &d.key_auth_key,
            ShareRole::Owner,
            &owner,
            &grantee
        )),
        "27ff391bda4ce800cc346b0c3cb89f74143e22703ea90a946445ec9b2634ec19"
    );
}

#[test]
fn audit_chain_and_at_rest() {
    let mut head = AUDIT_CHAIN_GENESIS;
    for rec in [&b"a"[..], b"b", b"c"] {
        head = audit_chain_next(&head, rec);
    }
    kat!(
        "audit_chain[a,b,c]",
        hex(&head),
        "a0abeb77fdb3ef2ccdcd491942fc4619d96bfe5f4469b3adcd104839cfbad3ac"
    );
    let mut rng = DeterministicRng(99);
    let (ct, nonce) = seal_at_rest(&[7; 32], b"aad", b"local-body", &mut rng).unwrap();
    kat!(
        "at_rest.nonce",
        hex(&nonce),
        "776158d118022a768aae6afc4ae827354fd2399436e676b3"
    );
    kat!(
        "at_rest.ct",
        hex(&ct),
        "b97169628e16e61816ac4d630ce5b5947f84e0bb3eb101a9e00d"
    );
    assert_eq!(
        open_at_rest(&[7; 32], b"aad", &ct, &nonce).unwrap(),
        b"local-body"
    );
}

#[test]
fn deterministic_envelope_transcript() {
    let mut rng = DeterministicRng(1234);
    let alice = party(1, CipherSuite::X25519ChaCha20, &mut rng);
    let bob = party(2, CipherSuite::X25519ChaCha20, &mut rng);
    let hdr = header(&alice, &bob, 1);
    let sealed = seal_envelope(
        &hdr,
        b"{\"kat\":true}",
        &alice.keys,
        &bob.keys.public_keys(),
        &mut rng,
    )
    .unwrap();
    kat!(
        "envelope.hdr",
        String::from_utf8(sealed.hdr.0.clone()).unwrap(),
        r#"{"v":1,"id":"env_01KC06GS00040G2081040G2081","from":{"participant":"pt_01KC06GS00040G000000000000","device":"dv_01KC06GS000410000000000000"},"to":{"participant":"pt_01KC06GS00080G000000000000","device":"dv_01KC06GS000810000000000000"},"to_kem_key":"kem_01KC06GS00081040G2081040G2","grant":"gr_01KC06GS00NANANANANANANANA","sent_at":1765238400000,"ttl_s":3600,"suite":"x25519-hkdfsha256-chacha20poly1305"}"#
    );
    kat!(
        "envelope.enc",
        hex(sealed.enc.as_bytes()),
        "6068dc4891df172de8a88ea0e6e3e79cc9dcd4c90911f585c7430dc15d9a515f"
    );
    kat!(
        "envelope.ct",
        hex(sealed.ct.as_bytes()),
        "9dd2069468a8cdf6fb61c6ee7349d8c2bb7023fed6112e7043f68f92"
    );
    kat!(
        "envelope.sig",
        hex(sealed.sig.as_bytes()),
        "3b6227316758b941e277e8026c00c1464054e381e6cbbeac74b150a0a194a3df482224576271ddff1a7fd1a829c0f69bcacdb48fff996d679e18b3330ee4410d"
    );
    kat!(
        "envelope.json.sha256",
        hex(&Sha256::digest(serde_json::to_vec(&sealed).unwrap())),
        "a00e12cf1749ea11e88606be35920ab6a0f429860e6bd99c0be88ee7002f6331"
    );
    let opened = open_envelope(
        &sealed,
        &alice.addr,
        &alice.keys.public_keys(),
        &bob.addr,
        &bob.keys,
    )
    .unwrap();
    assert_eq!(opened.body(), b"{\"kat\":true}");
}

/// The envelope is plain RFC 9180 HPKE Base mode: a third-party implementation that
/// knows only `info = "agentchat/v1/envelope/" || suite_tag` and `aad = hdr` opens it,
/// and the signature is plain Ed25519 over the documented transcript.
#[test]
fn envelope_is_standard_rfc9180_base_mode_and_ed25519() {
    use ed25519_dalek::{Signature, VerifyingKey};
    use hpke::{Deserializable as _, Kem as _};
    let mut rng = DeterministicRng(4321);
    let alice = party(1, CipherSuite::X25519ChaCha20, &mut rng);
    let bob = party(2, CipherSuite::X25519ChaCha20, &mut rng);
    let hdr = header(&alice, &bob, 1);
    let sealed = seal_envelope(
        &hdr,
        b"interop",
        &alice.keys,
        &bob.keys.public_keys(),
        &mut rng,
    )
    .unwrap();

    type K = hpke::kem::X25519HkdfSha256;
    let sk =
        <K as hpke::Kem>::PrivateKey::from_bytes(bob.keys.active_kem().secret_bytes()).unwrap();
    assert_eq!(
        hpke::Serializable::to_bytes(&K::sk_to_pk(&sk)).to_vec(),
        bob.keys.active_kem().public_bytes
    );
    let enc = <K as hpke::Kem>::EncappedKey::from_bytes(sealed.enc.as_bytes()).unwrap();
    let mut info = b"agentchat/v1/envelope/".to_vec();
    info.extend_from_slice(b"x25519-hkdfsha256-chacha20poly1305");
    let pt = hpke::single_shot_open::<hpke::aead::ChaCha20Poly1305, hpke::kdf::HkdfSha256, K>(
        &hpke::OpModeR::Base,
        &sk,
        &enc,
        &info,
        sealed.ct.as_bytes(),
        sealed.hdr.as_bytes(),
    )
    .unwrap();
    assert_eq!(pt, b"interop");

    let mut msg = b"agentchat/v1/envelope-signature".to_vec();
    msg.extend_from_slice(&(sealed.hdr.0.len() as u32).to_be_bytes());
    msg.extend_from_slice(&sealed.hdr.0);
    msg.extend_from_slice(&(sealed.enc.0.len() as u32).to_be_bytes());
    msg.extend_from_slice(&sealed.enc.0);
    msg.extend_from_slice(&Sha256::digest(&sealed.ct.0));
    let vk = VerifyingKey::from_bytes(&alice.keys.signing_verifying_bytes()).unwrap();
    vk.verify_strict(&msg, &Signature::from_slice(sealed.sig.as_bytes()).unwrap())
        .unwrap();
}

#[test]
fn safety_number_shape() {
    let mut rng = DeterministicRng(5);
    for seed in 1..=20u8 {
        let p = party(seed, CipherSuite::X25519ChaCha20, &mut rng);
        let sn = safety_number(&p.keys.public_keys());
        let groups: Vec<&str> = sn.split(' ').collect();
        assert_eq!(groups.len(), 6);
        assert!(
            groups
                .iter()
                .all(|g| g.len() == 3 && g.bytes().all(|b| b.is_ascii_digit()))
        );
        assert_eq!(sn.chars().filter(char::is_ascii_digit).count(), 18);
    }
}

#[test]
fn blob_encryption_known_answer_vectors() {
    use agentchat_crypto::{
        BLOB_PART_PLAIN_BYTES_DEFAULT, BLOB_PART_SEALED_MAX_BYTES, BlobLayout, blob_part_count,
        derive_blob_keys, expected_sealed_len, open_blob_part, padded_len, seal_blob_part,
        verify_blob_fetch_token,
    };
    use agentchat_protocol::{BlobId, BlobSecret};

    let blob = BlobId::from_timestamp_and_random(NOW.0, [0x33; 10]);
    let secret = BlobSecret::from_bytes([0x55; 32]);
    let keys = derive_blob_keys(&secret, &blob);
    assert!(verify_blob_fetch_token(
        &keys.fetch_verifier,
        &keys.fetch_token
    ));
    assert_eq!(BLOB_PART_PLAIN_BYTES_DEFAULT, 26_214_384);
    assert_eq!(BLOB_PART_SEALED_MAX_BYTES, 26_214_400);

    // 1. Single-part vector using the canonical 25 MiB chunk size (`T-163`) on a 19-byte payload
    //    padded by Padmé to 20 bytes.
    let plain_bytes = b"hello attachment v1";
    let padded_size = padded_len(plain_bytes.len() as u64);
    assert_eq!(padded_size, 20);
    let mut padded_plain = plain_bytes.to_vec();
    padded_plain.resize(padded_size as usize, 0);

    let layout = BlobLayout {
        blob: blob.clone(),
        padded_size,
        part_size: BLOB_PART_PLAIN_BYTES_DEFAULT,
    };
    assert_eq!(blob_part_count(&layout), 1);
    assert_eq!(expected_sealed_len(&layout), Some(36));

    let ct0 = seal_blob_part(&keys, &layout, 0, &padded_plain).unwrap();
    assert_eq!(
        open_blob_part(&keys, &layout, 0, &ct0).unwrap(),
        padded_plain
    );

    // 2. Two-part STREAM vector (`part_size = 16`, `padded_size = 24`: part 0 non-final, part 1 final).
    let layout2 = BlobLayout {
        blob,
        padded_size: 24,
        part_size: 16,
    };
    assert_eq!(blob_part_count(&layout2), 2);
    assert_eq!(expected_sealed_len(&layout2), Some(56));
    let m0 = seal_blob_part(&keys, &layout2, 0, b"0123456789abcdef").unwrap();
    let m1 = seal_blob_part(&keys, &layout2, 1, b"ghij\0\0\0\0").unwrap();
    assert_eq!(
        open_blob_part(&keys, &layout2, 0, &m0).unwrap(),
        b"0123456789abcdef"
    );
    assert_eq!(
        open_blob_part(&keys, &layout2, 1, &m1).unwrap(),
        b"ghij\0\0\0\0"
    );

    kat!(
        "blob.id",
        layout2.blob.as_str().to_string(),
        "bl_01KC06GS006CSK6CSK6CSK6CSK"
    );
    kat!(
        "blob.enc_key",
        hex(&keys.enc_key),
        "7ac6a51dd45f1c422377c034df7b9b8115032ed8bd99744a8399fdded921d0eb"
    );
    kat!(
        "blob.fetch_token",
        hex(&keys.fetch_token),
        "973afbe62716df010a2d3cd5240bf5a1928cc20e51ffe168bb3610b2faa5fecd"
    );
    kat!(
        "blob.fetch_verifier",
        hex(&keys.fetch_verifier),
        "9dd4af9e313ca3245ab170ca78f73980af60658a8e9d4046a08cccad8bc6341a"
    );
    kat!(
        "blob.nonce_prefix",
        hex(&keys.nonce_prefix),
        "e398eb4158f43087ceaf1870bc39aa4302470a"
    );
    kat!(
        "blob.single.ct0",
        hex(&ct0),
        "1d5e8bf119a863a422b74d714d8975690dd64bee10d52d989fb6b43bc22b963525ff7be9"
    );
    kat!(
        "blob.multi.ct0",
        hex(&m0),
        "32f93a7ebe8d930b5662cee2802d3e8d79aea48641c787adaddd14e952743d1d"
    );
    kat!(
        "blob.multi.ct1",
        hex(&m1),
        "4050dd5d7e2d9c62be2fe41ba6ea06c27c5c47a6905cec01"
    );
}
