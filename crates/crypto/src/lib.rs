#![forbid(unsafe_code)]

//! Ring-0 pure cryptography core (WP-0 compile baseline; hardened with PQ, full vectors,
//! and property tests in WP-1).
//!
//! Enforces Law L3 (zero I/O, zero async, `wasm32-unknown-unknown` verified) and Law L6
//! (`Opened` has private fields constructible solely by `open_envelope`).

use core::fmt;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use agentchat_protocol::{
    B64, CipherSuite, DeviceAddr, DevicePublicKeys, EnvelopeHeader, KemKeyId, SealedEnvelope,
    ShareId, ShareRole, Timestamp,
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use hpke::aead::ChaCha20Poly1305 as HpkeChaCha;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable as _, Kem as _, OpModeR, OpModeS, Serializable as _};
use rand_core::CryptoRng;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

const ENVELOPE_INFO_PREFIX: &[u8] = b"agentchat/v1/envelope/";
const ENVELOPE_SIG_DOMAIN: &[u8] = b"agentchat/v1/envelope-signature";
const KEM_CERT_DOMAIN: &[u8] = b"agentchat/v1/kem-cert";
const DEVICE_SIGN_INFO: &[u8] = b"agentchat/v1/device/sign";
const SHARE_DESC_INFO: &[u8] = b"agentchat/v1/share/descriptor";
const SHARE_REDEEM_INFO: &[u8] = b"agentchat/v1/share/redeem";
const SHARE_AUTH_INFO: &[u8] = b"agentchat/v1/share/key-auth";
const SHARE_DESC_AAD_PREFIX: &[u8] = b"agentchat/v1/share-descriptor/";
const AUDIT_CHAIN_DOMAIN: &[u8] = b"agentchat/v1/audit-chain";

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("malformed cryptographic input")]
    Malformed,
    #[error("signature verification failed")]
    BadSignature,
    #[error("invalid or malformed envelope header")]
    BadHeader,
    #[error("envelope recipient does not match local device")]
    WrongRecipient,
    #[error("envelope sender does not match expected peer")]
    WrongSender,
    #[error("unknown or expired KEM key")]
    UnknownKemKey,
    #[error("decryption failed")]
    Open,
    #[error("encryption failed")]
    Seal,
}

/// Private fields: ONLY `open_envelope` constructs `Opened`, proving origin and decryption (Law L6).
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    header: EnvelopeHeader,
    body: Vec<u8>,
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened")
            .field("header", &self.header)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl Opened {
    #[must_use]
    pub fn header(&self) -> &EnvelopeHeader {
        &self.header
    }

    #[must_use]
    pub fn sender(&self) -> &DeviceAddr {
        &self.header.from
    }

    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

/// 32-byte master device secret (stored in OS `SecretStore`). Always redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct DeviceSecret([u8; 32]);

impl DeviceSecret {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for DeviceSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceSecret([REDACTED])")
    }
}

/// Rotatable X25519 HPKE KEM keypair signed by the device's Ed25519 identity key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KemKeyPair {
    #[zeroize(skip)]
    pub key_id: KemKeyId,
    #[zeroize(skip)]
    pub suite: CipherSuite,
    secret_bytes: [u8; 32],
    #[zeroize(skip)]
    pub public_bytes: [u8; 32],
    #[zeroize(skip)]
    pub cert_sig: [u8; 64],
    #[zeroize(skip)]
    pub not_after: Timestamp,
}

impl fmt::Debug for KemKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemKeyPair")
            .field("key_id", &self.key_id)
            .field("suite", &self.suite)
            .field("not_after", &self.not_after)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl KemKeyPair {
    #[must_use]
    pub fn generate(
        key_id: KemKeyId,
        not_after: Timestamp,
        signing_key: &SigningKey,
        rng: &mut impl CryptoRng,
    ) -> Self {
        let (sk, pk) = X25519HkdfSha256::gen_keypair_with_rng(rng);
        let sk_bytes: [u8; 32] = sk.to_bytes().into();
        let pk_bytes: [u8; 32] = pk.to_bytes().into();
        let cert_msg = kem_cert_message(&key_id, &pk_bytes, CipherSuite::X25519ChaCha20, not_after);
        let sig = signing_key.sign(&cert_msg).to_bytes();
        Self {
            key_id,
            suite: CipherSuite::X25519ChaCha20,
            secret_bytes: sk_bytes,
            public_bytes: pk_bytes,
            cert_sig: sig,
            not_after,
        }
    }

    #[must_use]
    pub const fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret_bytes
    }
}

/// Full local device cryptographic key bundle: Ed25519 signing identity + active & retained KEM keys.
#[derive(Clone)]
pub struct DeviceKeys {
    signing: SigningKey,
    active_kem: KemKeyPair,
    retained_kems: Vec<KemKeyPair>,
}

impl fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceKeys")
            .field("active_kem", &self.active_kem.key_id)
            .field("retained_count", &self.retained_kems.len())
            .finish()
    }
}

impl DeviceKeys {
    #[must_use]
    pub fn from_secret(
        secret: &DeviceSecret,
        initial_kem_id: KemKeyId,
        not_after: Timestamp,
        rng: &mut impl CryptoRng,
    ) -> Self {
        let signing = derive_signing_key(secret);
        let active_kem = KemKeyPair::generate(initial_kem_id, not_after, &signing, rng);
        Self {
            signing,
            active_kem,
            retained_kems: Vec::new(),
        }
    }

    #[must_use]
    pub fn from_parts(
        signing_seed: [u8; 32],
        active_kem: KemKeyPair,
        retained_kems: Vec<KemKeyPair>,
    ) -> Self {
        Self {
            signing: SigningKey::from_bytes(&signing_seed),
            active_kem,
            retained_kems,
        }
    }

    #[must_use]
    pub fn public_keys(&self) -> DevicePublicKeys {
        DevicePublicKeys {
            sign: B64(self.signing.verifying_key().to_bytes().to_vec()),
            kem_key_id: self.active_kem.key_id.clone(),
            agree: B64(self.active_kem.public_bytes.to_vec()),
            suite: self.active_kem.suite,
            kem_cert_sig: B64(self.active_kem.cert_sig.to_vec()),
            kem_not_after: self.active_kem.not_after,
        }
    }

    #[must_use]
    pub fn signing_verifying_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    #[must_use]
    pub fn active_kem(&self) -> &KemKeyPair {
        &self.active_kem
    }

    #[must_use]
    pub fn retained_kems(&self) -> &[KemKeyPair] {
        &self.retained_kems
    }

    pub fn rotate_kem(
        &mut self,
        new_kem_id: KemKeyId,
        new_not_after: Timestamp,
        now: Timestamp,
        retention_ms: u64,
        rng: &mut impl CryptoRng,
    ) {
        let next = KemKeyPair::generate(new_kem_id, new_not_after, &self.signing, rng);
        let old = core::mem::replace(&mut self.active_kem, next);
        self.retained_kems.push(old);
        self.retained_kems
            .retain(|k| now.as_millis().saturating_sub(k.not_after.as_millis()) <= retention_ms);
    }

    #[must_use]
    pub fn sign_detached(&self, domain: &[u8], payload: &[u8]) -> [u8; 64] {
        let msg = detached_sig_input(domain, payload);
        self.signing.sign(&msg).to_bytes()
    }

    fn find_kem(&self, id: &KemKeyId) -> Option<&KemKeyPair> {
        if &self.active_kem.key_id == id {
            return Some(&self.active_kem);
        }
        self.retained_kems.iter().find(|k| &k.key_id == id)
    }
}

/// Three domain-separated keys derived from a `#fragment` share secret `k` and `ShareId`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ShareLinkDerived {
    pub descriptor_aes_key: [u8; 32],
    pub redeem_token: [u8; 32],
    pub redeem_verifier: [u8; 32],
    pub key_auth_key: [u8; 32],
}

impl fmt::Debug for ShareLinkDerived {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShareLinkDerived([REDACTED])")
    }
}

fn derive_signing_key(secret: &DeviceSecret) -> SigningKey {
    let hk = Hkdf::<Sha256>::new(Some(b"agentchat/v1/device"), secret.as_bytes());
    let mut seed = [0u8; 32];
    let _ = hk.expand(DEVICE_SIGN_INFO, &mut seed);
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    key
}

fn kem_cert_message(
    key_id: &KemKeyId,
    agree_pub: &[u8],
    suite: CipherSuite,
    not_after: Timestamp,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(KEM_CERT_DOMAIN);
    let id_bytes = key_id.as_str().as_bytes();
    out.extend_from_slice(&(id_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(&(agree_pub.len() as u32).to_be_bytes());
    out.extend_from_slice(agree_pub);
    let suite_bytes = suite.domain_tag();
    out.extend_from_slice(&(suite_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(suite_bytes);
    out.extend_from_slice(&not_after.as_millis().to_be_bytes());
    out
}

fn envelope_sig_input(hdr: &[u8], enc: &[u8], ct: &[u8]) -> Vec<u8> {
    let ct_hash = Sha256::digest(ct);
    let mut out = Vec::with_capacity(ENVELOPE_SIG_DOMAIN.len() + 8 + hdr.len() + enc.len() + 32);
    out.extend_from_slice(ENVELOPE_SIG_DOMAIN);
    out.extend_from_slice(&(hdr.len() as u32).to_be_bytes());
    out.extend_from_slice(hdr);
    out.extend_from_slice(&(enc.len() as u32).to_be_bytes());
    out.extend_from_slice(enc);
    out.extend_from_slice(&ct_hash);
    out
}

fn detached_sig_input(domain: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 4 + payload.len());
    out.extend_from_slice(&(domain.len() as u32).to_be_bytes());
    out.extend_from_slice(domain);
    out.extend_from_slice(payload);
    out
}

fn envelope_hpke_info(suite: CipherSuite) -> Vec<u8> {
    let tag = suite.domain_tag();
    let mut out = Vec::with_capacity(ENVELOPE_INFO_PREFIX.len() + tag.len());
    out.extend_from_slice(ENVELOPE_INFO_PREFIX);
    out.extend_from_slice(tag);
    out
}

/// Encrypt-bind-then-sign over once-serialized `hdr` bytes (zero JCS canonicalization drift).
pub fn seal_envelope(
    header: &EnvelopeHeader,
    body: &[u8],
    sender: &DeviceKeys,
    recipient: &DevicePublicKeys,
    rng: &mut impl CryptoRng,
) -> Result<SealedEnvelope, CryptoError> {
    if header.suite != CipherSuite::X25519ChaCha20 {
        return Err(CryptoError::Seal);
    }
    if header.to_kem_key != recipient.kem_key_id {
        return Err(CryptoError::UnknownKemKey);
    }
    let pk_recip =
        <X25519HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(recipient.agree.as_bytes())
            .map_err(|_| CryptoError::Malformed)?;

    let hdr = serde_json::to_vec(header).map_err(|_| CryptoError::BadHeader)?;
    let info = envelope_hpke_info(header.suite);
    let (encapped, ct) =
        hpke::single_shot_seal_with_rng::<HpkeChaCha, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &pk_recip,
            &info,
            body,
            &hdr,
            rng,
        )
        .map_err(|_| CryptoError::Seal)?;

    let enc = encapped.to_bytes().to_vec();
    let sig_msg = envelope_sig_input(&hdr, &enc, &ct);
    let sig = sender.signing.sign(&sig_msg).to_bytes().to_vec();

    Ok(SealedEnvelope {
        hdr: B64(hdr),
        enc: B64(enc),
        ct: B64(ct),
        sig: B64(sig),
    })
}

/// Verifies outer Ed25519 signature and parses `EnvelopeHeader` without needing decryption keys.
/// Runs identically on the blind relay server and recipient devices.
pub fn verify_envelope(
    sealed: &SealedEnvelope,
    sender_keys: &DevicePublicKeys,
) -> Result<EnvelopeHeader, CryptoError> {
    let vk_bytes: [u8; 32] = sender_keys
        .sign
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::Malformed)?;
    let vk = VerifyingKey::from_bytes(&vk_bytes).map_err(|_| CryptoError::Malformed)?;
    let sig =
        Signature::from_slice(sealed.sig.as_bytes()).map_err(|_| CryptoError::BadSignature)?;
    let sig_msg = envelope_sig_input(
        sealed.hdr.as_bytes(),
        sealed.enc.as_bytes(),
        sealed.ct.as_bytes(),
    );
    vk.verify_strict(&sig_msg, &sig)
        .map_err(|_| CryptoError::BadSignature)?;
    serde_json::from_slice::<EnvelopeHeader>(sealed.hdr.as_bytes())
        .map_err(|_| CryptoError::BadHeader)
}

/// Verifies that `keys.sign` certified `(kem_key_id, agree, suite, kem_not_after)` and is unexpired.
pub fn verify_kem_cert(keys: &DevicePublicKeys, now: Timestamp) -> Result<(), CryptoError> {
    if now > keys.kem_not_after {
        return Err(CryptoError::UnknownKemKey);
    }
    let vk_bytes: [u8; 32] = keys
        .sign
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::Malformed)?;
    let vk = VerifyingKey::from_bytes(&vk_bytes).map_err(|_| CryptoError::Malformed)?;
    let sig = Signature::from_slice(keys.kem_cert_sig.as_bytes())
        .map_err(|_| CryptoError::BadSignature)?;
    let msg = kem_cert_message(
        &keys.kem_key_id,
        keys.agree.as_bytes(),
        keys.suite,
        keys.kem_not_after,
    );
    vk.verify_strict(&msg, &sig)
        .map_err(|_| CryptoError::BadSignature)
}

/// Sole constructor of `Opened`: verifies sender signature, sender/recipient binding, and decrypts.
pub fn open_envelope(
    sealed: &SealedEnvelope,
    expected_sender: &DeviceAddr,
    sender_keys: &DevicePublicKeys,
    me: &DeviceAddr,
    my_keys: &DeviceKeys,
) -> Result<Opened, CryptoError> {
    let header = verify_envelope(sealed, sender_keys)?;
    if &header.from != expected_sender {
        return Err(CryptoError::WrongSender);
    }
    if &header.to != me {
        return Err(CryptoError::WrongRecipient);
    }
    if header.suite != CipherSuite::X25519ChaCha20 {
        return Err(CryptoError::Open);
    }
    let kem = my_keys
        .find_kem(&header.to_kem_key)
        .ok_or(CryptoError::UnknownKemKey)?;
    let sk_recip = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(&kem.secret_bytes)
        .map_err(|_| CryptoError::Open)?;
    let encapped = <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(sealed.enc.as_bytes())
        .map_err(|_| CryptoError::Malformed)?;
    let info = envelope_hpke_info(header.suite);
    let body = hpke::single_shot_open::<HpkeChaCha, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &sk_recip,
        &encapped,
        &info,
        sealed.ct.as_bytes(),
        sealed.hdr.as_bytes(),
    )
    .map_err(|_| CryptoError::Open)?;

    Ok(Opened { header, body })
}

/// Derives `k_desc`, `t_redeem`, `SHA-256(t_redeem)`, and `k_auth` from `#fragment` secret `k`.
#[must_use]
pub fn derive_share_link_keys(secret: &[u8; 32], share: &ShareId) -> ShareLinkDerived {
    let hk = Hkdf::<Sha256>::new(Some(share.as_str().as_bytes()), secret);
    let mut descriptor_aes_key = [0u8; 32];
    let mut redeem_token = [0u8; 32];
    let mut key_auth_key = [0u8; 32];
    let _ = hk.expand(SHARE_DESC_INFO, &mut descriptor_aes_key);
    let _ = hk.expand(SHARE_REDEEM_INFO, &mut redeem_token);
    let _ = hk.expand(SHARE_AUTH_INFO, &mut key_auth_key);
    let redeem_verifier: [u8; 32] = Sha256::digest(redeem_token).into();
    ShareLinkDerived {
        descriptor_aes_key,
        redeem_token,
        redeem_verifier,
        key_auth_key,
    }
}

/// Seals a `ShareDescriptor` for WebCrypto AES-256-GCM decryption: returns `nonce(12) || ct+tag`.
pub fn seal_share_descriptor(
    aes_key: &[u8; 32],
    share: &ShareId,
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new(&(*aes_key).into());
    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut nonce_bytes);
    let mut aad = Vec::with_capacity(SHARE_DESC_AAD_PREFIX.len() + share.as_str().len());
    aad.extend_from_slice(SHARE_DESC_AAD_PREFIX);
    aad.extend_from_slice(share.as_str().as_bytes());
    let ct = cipher
        .encrypt(
            &nonce_bytes.into(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Seal)?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens a WebCrypto-compatible `nonce(12) || ct+tag` share descriptor.
pub fn open_share_descriptor(
    aes_key: &[u8; 32],
    share: &ShareId,
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < 12 + 16 {
        return Err(CryptoError::Malformed);
    }
    let (nonce_slice, ct) = sealed.split_at(12);
    let nonce_bytes: [u8; 12] = nonce_slice.try_into().map_err(|_| CryptoError::Malformed)?;
    let cipher = Aes256Gcm::new(&(*aes_key).into());
    let mut aad = Vec::with_capacity(SHARE_DESC_AAD_PREFIX.len() + share.as_str().len());
    aad.extend_from_slice(SHARE_DESC_AAD_PREFIX);
    aad.extend_from_slice(share.as_str().as_bytes());
    cipher
        .decrypt(&nonce_bytes.into(), Payload { msg: ct, aad: &aad })
        .map_err(|_| CryptoError::Open)
}

/// Mutual key authentication HMAC binding owner & grantee keys to `#fragment` `k_auth`.
#[must_use]
pub fn share_link_proof(
    key_auth: &[u8; 32],
    role: ShareRole,
    owner: &DevicePublicKeys,
    grantee: &DevicePublicKeys,
) -> [u8; 32] {
    let mut mac = match HmacSha256::new_from_slice(key_auth) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
    };
    let role_tag: &[u8] = match role {
        ShareRole::Owner => b"accept",
        ShareRole::Grantee => b"redeem",
    };
    mac.update(role_tag);
    mac.update(owner.sign.as_bytes());
    mac.update(owner.agree.as_bytes());
    mac.update(grantee.sign.as_bytes());
    mac.update(grantee.agree.as_bytes());
    mac.finalize().into_bytes().into()
}

/// Constant-time proof equality comparison.
#[must_use]
pub fn proofs_match(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Verifies a detached domain-separated Ed25519 signature (used for compat feeds and WS auth).
pub fn verify_detached_ed25519(
    pubkey: &[u8; 32],
    domain: &[u8],
    payload: &[u8],
    sig: &[u8; 64],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| CryptoError::Malformed)?;
    let signature = Signature::from_bytes(sig);
    let msg = detached_sig_input(domain, payload);
    vk.verify_strict(&msg, &signature)
        .map_err(|_| CryptoError::BadSignature)
}

/// Computes an 18-digit human-readable safety number (`"123 456 789 012 345 678"`).
#[must_use]
pub fn safety_number(keys: &DevicePublicKeys) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"agentchat/v1/safety-number");
    hasher.update(keys.sign.as_bytes());
    let digest = hasher.finalize();
    let mut groups = Vec::with_capacity(6);
    for chunk in digest[..12].as_chunks::<2>().0 {
        let val = u16::from_be_bytes([chunk[0], chunk[1]]) % 1_000;
        groups.push(format!("{val:03}"));
    }
    groups.join(" ")
}

/// Computes the next SHA-256 hash-chain link over an audit record.
#[must_use]
pub fn audit_chain_next(previous: &[u8; 32], record: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_CHAIN_DOMAIN);
    hasher.update(previous);
    hasher.update((record.len() as u64).to_be_bytes());
    hasher.update(record);
    hasher.finalize().into()
}

/// Encrypts local data at rest with XChaCha20-Poly1305.
pub fn seal_at_rest(
    key: &[u8; 32],
    aad: &[u8],
    pt: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<(Vec<u8>, [u8; 24]), CryptoError> {
    let cipher = XChaCha20Poly1305::new(&(*key).into());
    let mut nonce_bytes = [0u8; 24];
    rng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(&nonce, Payload { msg: pt, aad })
        .map_err(|_| CryptoError::Seal)?;
    Ok((ct, nonce_bytes))
}

/// Decrypts local data at rest with XChaCha20-Poly1305.
pub fn open_at_rest(
    key: &[u8; 32],
    aad: &[u8],
    ct: &[u8],
    nonce: &[u8; 24],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(&(*key).into());
    let xnonce = XNonce::from(*nonce);
    cipher
        .decrypt(&xnonce, Payload { msg: ct, aad })
        .map_err(|_| CryptoError::Open)
}

#[cfg(test)]
mod tests {
    use core::convert::Infallible;

    use agentchat_protocol::{DeviceId, EnvelopeId, GrantId, ParticipantId};
    use rand_core::{TryCryptoRng, TryRng};

    use super::*;

    struct DeterministicRng(u64);

    impl TryRng for DeterministicRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok((self.try_next_u64()? >> 32) as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            Ok(x)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(8) {
                let bytes = self.try_next_u64()?.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl TryCryptoRng for DeterministicRng {}

    #[test]
    fn seal_verify_open_roundtrip_and_tamper_rejection() {
        let mut rng = DeterministicRng(0x1234_5678_9ABC_DEF1);
        let now = Timestamp(1_700_000_000_000);
        let not_after = now.saturating_add_secs(7 * 86_400);

        let alice_keys = DeviceKeys::from_secret(
            &DeviceSecret::generate(&mut rng),
            KemKeyId::from_timestamp_and_random(now.0, [1; 10]),
            not_after,
            &mut rng,
        );
        let bob_keys = DeviceKeys::from_secret(
            &DeviceSecret::generate(&mut rng),
            KemKeyId::from_timestamp_and_random(now.0, [2; 10]),
            not_after,
            &mut rng,
        );
        verify_kem_cert(&alice_keys.public_keys(), now).unwrap();
        verify_kem_cert(&bob_keys.public_keys(), now).unwrap();

        let alice_addr = DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(now.0, [3; 10]),
            device: DeviceId::from_timestamp_and_random(now.0, [4; 10]),
        };
        let bob_addr = DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(now.0, [5; 10]),
            device: DeviceId::from_timestamp_and_random(now.0, [6; 10]),
        };

        let header = EnvelopeHeader {
            v: 1,
            id: EnvelopeId::from_timestamp_and_random(now.0, [7; 10]),
            from: alice_addr.clone(),
            to: bob_addr.clone(),
            to_kem_key: bob_keys.public_keys().kem_key_id,
            grant: GrantId::from_timestamp_and_random(now.0, [8; 10]),
            sent_at: now,
            ttl_s: 3600,
            suite: CipherSuite::X25519ChaCha20,
        };

        let pt = b"{\"hello\":\"world\"}";
        let sealed =
            seal_envelope(&header, pt, &alice_keys, &bob_keys.public_keys(), &mut rng).unwrap();
        let verified = verify_envelope(&sealed, &alice_keys.public_keys()).unwrap();
        assert_eq!(verified, header);

        let opened = open_envelope(
            &sealed,
            &alice_addr,
            &alice_keys.public_keys(),
            &bob_addr,
            &bob_keys,
        )
        .unwrap();
        assert_eq!(opened.body(), pt);

        let mut tampered = sealed.clone();
        tampered.ct.0[0] ^= 0x01;
        assert_eq!(
            verify_envelope(&tampered, &alice_keys.public_keys()),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn share_descriptor_and_at_rest_roundtrip() {
        let mut rng = DeterministicRng(0xCAFE_BABE_1234_5678);
        let share = ShareId::from_timestamp_and_random(1_700_000_000_000, [9; 10]);
        let secret = [0x42; 32];
        let derived = derive_share_link_keys(&secret, &share);
        let sealed = seal_share_descriptor(
            &derived.descriptor_aes_key,
            &share,
            b"billing-api",
            &mut rng,
        )
        .unwrap();
        let opened = open_share_descriptor(&derived.descriptor_aes_key, &share, &sealed).unwrap();
        assert_eq!(opened, b"billing-api");

        let (ct, nonce) = seal_at_rest(&secret, b"aad", b"local-body", &mut rng).unwrap();
        let pt = open_at_rest(&secret, b"aad", &ct, &nonce).unwrap();
        assert_eq!(pt, b"local-body");
    }
}
