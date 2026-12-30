#![forbid(unsafe_code)]

//! Ring-0 pure cryptography core (WP-1).
//!
//! * **Envelopes:** RFC 9180 HPKE Base mode (`X25519HkdfSha256` / `HkdfSha256` /
//!   `ChaCha20Poly1305`; X-Wing hybrid post-quantum KEM behind the `pq` feature) with
//!   *encrypt-bind-then-sign*: the header is serialized exactly once, bound as HPKE AAD,
//!   and signed together with `enc` and `SHA-256(ct)` by the sender's Ed25519 identity.
//! * **KEM key certificates:** rotatable KEM keys ([`KEM_ROTATION_S`] validity, private
//!   halves retained for [`KEM_RETENTION_S`] after issue) certified by the identity key.
//! * **Share links:** three HKDF keys from the `#fragment` secret (`k_desc` AES-256-GCM
//!   descriptor key for WebCrypto, `t_redeem` + `SHA-256` verifier, `k_auth` HMAC key for
//!   role-bound mutual key authentication).
//! * **Local:** 18-digit safety numbers, XChaCha20-Poly1305 at-rest AEAD, SHA-256 and
//!   keyed HMAC-SHA256 audit hash chains, and HKDF sub-keys for the store, clearance MAC,
//!   and audit MAC.
//!
//! Enforces Law L3 (zero I/O, zero async, no ambient clock or RNG: every random value
//! comes from a caller-supplied `CryptoRng`, every time from a caller-supplied
//! `Timestamp`; `wasm32-unknown-unknown` verified) and Law L6 (`Opened` has private
//! fields constructible solely by [`open_envelope`]).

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
use hpke::{Deserializable as _, OpModeR, OpModeS, Serializable as _};
use rand_core::CryptoRng;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub mod blob;

pub use blob::{
    BLOB_PART_PLAIN_BYTES_DEFAULT, BLOB_PART_SEALED_MAX_BYTES, BLOB_TAG_LEN, BlobKeys, BlobLayout,
    blob_part_count, derive_blob_keys, expected_part_plain_len, expected_sealed_len,
    open_blob_part, padded_len, seal_blob_part, verify_blob_fetch_token,
};

/// Re-exported so dependents (and their tests) can supply RNGs without a direct dependency.
pub use rand_core;

type HmacSha256 = Hmac<Sha256>;

const ENVELOPE_INFO_PREFIX: &[u8] = b"agentchat/v1/envelope/";
const ENVELOPE_SIG_DOMAIN: &[u8] = b"agentchat/v1/envelope-signature";
const KEM_CERT_DOMAIN: &[u8] = b"agentchat/v1/kem-cert";
const DEVICE_SALT: &[u8] = b"agentchat/v1/device";
const DEVICE_SIGN_INFO: &[u8] = b"agentchat/v1/device/sign";
const DEVICE_STORE_INFO: &[u8] = b"agentchat/v1/device/store";
const DEVICE_CLEARANCE_INFO: &[u8] = b"agentchat/v1/device/clearance";
const DEVICE_AUDIT_INFO: &[u8] = b"agentchat/v1/device/audit";
const SHARE_DESC_INFO: &[u8] = b"agentchat/v1/share/descriptor";
const SHARE_REDEEM_INFO: &[u8] = b"agentchat/v1/share/redeem";
const SHARE_AUTH_INFO: &[u8] = b"agentchat/v1/share/key-auth";
const SHARE_PROOF_DOMAIN: &[u8] = b"agentchat/v1/share/proof";
const SHARE_DESC_AAD_PREFIX: &[u8] = b"agentchat/v1/share-descriptor/";
const AUDIT_CHAIN_DOMAIN: &[u8] = b"agentchat/v1/audit-chain";
const AUDIT_CHAIN_KEYED_DOMAIN: &[u8] = b"agentchat/v1/audit-chain-mac";
const AUDIT_HEAD_MAC_DOMAIN: &[u8] = b"agentchat/v1/audit-head-mac";
const SAFETY_NUMBER_DOMAIN: &[u8] = b"agentchat/v1/safety-number";

/// KEM certificate validity: 14 days (`1_209_600` s). With `KEM_ROTATION_LEAD_S = 7` days,
/// an online device rotates every 7 days while guaranteeing >= 7 full days of valid certificate
/// headroom whenever a user goes offline for a holiday.
pub const KEM_ROTATION_S: u64 = 14 * 86_400;
/// KEM private keys are kept for 22 days after issue (= `KEM_ROTATION_S` + 8 days), which
/// covers the 7-day mailbox TTL plus clock skew for every envelope sealed to a still-valid
/// certificate, then dropped (zeroized).
pub const KEM_RETENTION_S: u64 = 22 * 86_400;
/// Retention after certificate expiry (`KEM_RETENTION_S - KEM_ROTATION_S` = 8 days = 691,200 s).
pub const KEM_RETENTION_AFTER_EXPIRY_S: u64 = KEM_RETENTION_S - KEM_ROTATION_S;
// Every envelope sealed to a still-valid certificate (7-day mailbox TTL + 5 min skew = 605,100 s
// <= 691,200 s, see docs/rules/limits.md) must remain decryptable until its retained key is dropped.
const _: () = assert!(KEM_ROTATION_S + 604_800 + 300 <= KEM_RETENTION_S);

/// Rotation becomes due this long before the active certificate expires (7 days, preserving a
/// 7-day rotation cadence while guaranteeing >= 7 days of remaining certificate validity).
pub const KEM_ROTATION_LEAD_S: u64 = 7 * 86_400;
/// Number of SHA-256 iterations stretching the safety-number fingerprint.
pub const SAFETY_NUMBER_ITERATIONS: u32 = 5_200;
/// Genesis link of every audit hash chain.
pub const AUDIT_CHAIN_GENESIS: [u8; 32] = [0u8; 32];
/// Encapsulated-key length of the X25519 suite.
pub const X25519_ENC_LEN: usize = 32;
/// Encapsulated-key length of the X-Wing suite.
pub const XWING_ENC_LEN: usize = 1_120;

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

/// Whether this build can seal/open envelopes for `suite`.
#[must_use]
pub const fn suite_supported(suite: CipherSuite) -> bool {
    match suite {
        CipherSuite::X25519ChaCha20 => true,
        CipherSuite::XWingChaCha20 => cfg!(feature = "pq"),
    }
}

const fn enc_len(suite: CipherSuite) -> usize {
    match suite {
        CipherSuite::X25519ChaCha20 => X25519_ENC_LEN,
        CipherSuite::XWingChaCha20 => XWING_ENC_LEN,
    }
}

// ---------------------------------------------------------------------------------------
// HPKE suite dispatch
// ---------------------------------------------------------------------------------------

fn kem_generate_with<K: hpke::Kem>(
    rng: &mut impl CryptoRng,
) -> Result<([u8; 32], Vec<u8>), CryptoError> {
    let (sk, pk) = K::gen_keypair_with_rng(rng);
    let sk_bytes = Zeroizing::new(sk.to_bytes().to_vec());
    let secret: [u8; 32] = sk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::Malformed)?;
    Ok((secret, pk.to_bytes().to_vec()))
}

fn kem_public_with<K: hpke::Kem>(secret: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
    let sk = K::PrivateKey::from_bytes(secret).map_err(|_| CryptoError::Malformed)?;
    Ok(K::sk_to_pk(&sk).to_bytes().to_vec())
}

fn hpke_seal_with<K: hpke::Kem>(
    pk: &[u8],
    info: &[u8],
    pt: &[u8],
    aad: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let pk = K::PublicKey::from_bytes(pk).map_err(|_| CryptoError::Malformed)?;
    let (enc, ct) = hpke::single_shot_seal_with_rng::<HpkeChaCha, HkdfSha256, K>(
        &OpModeS::Base,
        &pk,
        info,
        pt,
        aad,
        rng,
    )
    .map_err(|_| CryptoError::Seal)?;
    Ok((enc.to_bytes().to_vec(), ct))
}

fn hpke_open_with<K: hpke::Kem>(
    secret: &[u8; 32],
    enc: &[u8],
    info: &[u8],
    ct: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let sk = K::PrivateKey::from_bytes(secret).map_err(|_| CryptoError::Open)?;
    let enc = K::EncappedKey::from_bytes(enc).map_err(|_| CryptoError::Malformed)?;
    hpke::single_shot_open::<HpkeChaCha, HkdfSha256, K>(&OpModeR::Base, &sk, &enc, info, ct, aad)
        .map_err(|_| CryptoError::Open)
}

fn kem_generate(
    suite: CipherSuite,
    rng: &mut impl CryptoRng,
) -> Result<([u8; 32], Vec<u8>), CryptoError> {
    match suite {
        CipherSuite::X25519ChaCha20 => kem_generate_with::<X25519HkdfSha256>(rng),
        #[cfg(feature = "pq")]
        CipherSuite::XWingChaCha20 => kem_generate_with::<hpke::kem::XWing>(rng),
        #[cfg(not(feature = "pq"))]
        CipherSuite::XWingChaCha20 => Err(CryptoError::Seal),
    }
}

fn kem_public(suite: CipherSuite, secret: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
    match suite {
        CipherSuite::X25519ChaCha20 => kem_public_with::<X25519HkdfSha256>(secret),
        #[cfg(feature = "pq")]
        CipherSuite::XWingChaCha20 => kem_public_with::<hpke::kem::XWing>(secret),
        #[cfg(not(feature = "pq"))]
        CipherSuite::XWingChaCha20 => Err(CryptoError::Malformed),
    }
}

fn hpke_seal(
    suite: CipherSuite,
    pk: &[u8],
    info: &[u8],
    pt: &[u8],
    aad: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    match suite {
        CipherSuite::X25519ChaCha20 => hpke_seal_with::<X25519HkdfSha256>(pk, info, pt, aad, rng),
        #[cfg(feature = "pq")]
        CipherSuite::XWingChaCha20 => hpke_seal_with::<hpke::kem::XWing>(pk, info, pt, aad, rng),
        #[cfg(not(feature = "pq"))]
        CipherSuite::XWingChaCha20 => {
            let _ = (pk, info, pt, aad, rng);
            Err(CryptoError::Seal)
        }
    }
}

fn hpke_open(
    suite: CipherSuite,
    secret: &[u8; 32],
    enc: &[u8],
    info: &[u8],
    ct: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match suite {
        CipherSuite::X25519ChaCha20 => {
            hpke_open_with::<X25519HkdfSha256>(secret, enc, info, ct, aad)
        }
        #[cfg(feature = "pq")]
        CipherSuite::XWingChaCha20 => {
            hpke_open_with::<hpke::kem::XWing>(secret, enc, info, ct, aad)
        }
        #[cfg(not(feature = "pq"))]
        CipherSuite::XWingChaCha20 => {
            let _ = (secret, enc, info, ct, aad);
            Err(CryptoError::Open)
        }
    }
}

// ---------------------------------------------------------------------------------------
// Custody type
// ---------------------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------------------
// Device secrets & keys
// ---------------------------------------------------------------------------------------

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

    /// `StoreKey`: XChaCha20-Poly1305 key encrypting local message bodies at rest.
    #[must_use]
    pub fn derive_store_key(&self) -> Zeroizing<[u8; 32]> {
        self.derive(DEVICE_STORE_INFO)
    }

    /// `ClearanceKey` material: HMAC key protecting persisted `HeldRecord`s.
    #[must_use]
    pub fn derive_clearance_key(&self) -> Zeroizing<[u8; 32]> {
        self.derive(DEVICE_CLEARANCE_INFO)
    }

    /// Signs a domain-separated payload with this device's derived Ed25519 identity key.
    ///
    /// Produces the exact same signature as [`DeviceKeys::sign_detached`] derived from
    /// this secret, without needing a KEM keypair.
    #[must_use]
    pub fn sign_detached(&self, domain: &[u8], payload: &[u8]) -> [u8; 64] {
        let signing = derive_signing_key(self);
        let msg = detached_sig_input(domain, payload);
        signing.sign(&msg).to_bytes()
    }

    /// Key for keyed audit-record digests.
    #[must_use]
    pub fn derive_audit_key(&self) -> Zeroizing<[u8; 32]> {
        self.derive(DEVICE_AUDIT_INFO)
    }

    fn derive(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(Some(DEVICE_SALT), &self.0);
        let mut out = Zeroizing::new([0u8; 32]);
        // 32 bytes is always a valid HKDF-SHA256 output length.
        let _ = hk.expand(info, out.as_mut_slice());
        out
    }
}

impl fmt::Debug for DeviceSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceSecret([REDACTED])")
    }
}

/// Rotatable HPKE KEM keypair signed by the device's Ed25519 identity key (`KemKeyCert`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KemKeyPair {
    #[zeroize(skip)]
    pub key_id: KemKeyId,
    #[zeroize(skip)]
    pub suite: CipherSuite,
    secret_bytes: [u8; 32],
    #[zeroize(skip)]
    pub public_bytes: Vec<u8>,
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
    /// Generates an X25519 KEM keypair and certifies it.
    #[must_use]
    pub fn generate(
        key_id: KemKeyId,
        not_after: Timestamp,
        signing_key: &SigningKey,
        rng: &mut impl CryptoRng,
    ) -> Self {
        let (secret, public) = match kem_generate(CipherSuite::X25519ChaCha20, rng) {
            Ok(pair) => pair,
            Err(_) => unreachable!("X25519 key generation is infallible"),
        };
        Self::certify(
            key_id,
            CipherSuite::X25519ChaCha20,
            secret,
            public,
            not_after,
            signing_key,
        )
    }

    /// Generates a KEM keypair for `suite` (X-Wing requires the `pq` feature).
    pub fn generate_for_suite(
        suite: CipherSuite,
        key_id: KemKeyId,
        not_after: Timestamp,
        signing_key: &SigningKey,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, CryptoError> {
        let (secret, public) = kem_generate(suite, rng)?;
        Ok(Self::certify(
            key_id,
            suite,
            secret,
            public,
            not_after,
            signing_key,
        ))
    }

    /// Restores a persisted keypair, re-deriving the public key from the secret.
    pub fn restore(
        key_id: KemKeyId,
        suite: CipherSuite,
        secret: [u8; 32],
        cert_sig: [u8; 64],
        not_after: Timestamp,
    ) -> Result<Self, CryptoError> {
        let public_bytes = kem_public(suite, &secret)?;
        Ok(Self {
            key_id,
            suite,
            secret_bytes: secret,
            public_bytes,
            cert_sig,
            not_after,
        })
    }

    fn certify(
        key_id: KemKeyId,
        suite: CipherSuite,
        secret_bytes: [u8; 32],
        public_bytes: Vec<u8>,
        not_after: Timestamp,
        signing_key: &SigningKey,
    ) -> Self {
        let cert_msg = kem_cert_message(&key_id, &public_bytes, suite, not_after);
        let cert_sig = signing_key.sign(&cert_msg).to_bytes();
        Self {
            key_id,
            suite,
            secret_bytes,
            public_bytes,
            cert_sig,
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
    /// Derives the identity from `secret` and generates an initial X25519 KEM key.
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

    /// Like [`DeviceKeys::from_secret`] for an explicit KEM suite.
    pub fn from_secret_with_suite(
        secret: &DeviceSecret,
        suite: CipherSuite,
        initial_kem_id: KemKeyId,
        not_after: Timestamp,
        rng: &mut impl CryptoRng,
    ) -> Result<Self, CryptoError> {
        let signing = derive_signing_key(secret);
        let active_kem =
            KemKeyPair::generate_for_suite(suite, initial_kem_id, not_after, &signing, rng)?;
        Ok(Self {
            signing,
            active_kem,
            retained_kems: Vec::new(),
        })
    }

    /// Restores a key bundle from the device secret and persisted KEM keypairs.
    #[must_use]
    pub fn restore(
        secret: &DeviceSecret,
        active_kem: KemKeyPair,
        retained_kems: Vec<KemKeyPair>,
    ) -> Self {
        Self {
            signing: derive_signing_key(secret),
            active_kem,
            retained_kems,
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
        self.public_keys_for(&self.active_kem)
    }

    /// Returns the public key bundle corresponding to a specific active or retained KEM key id.
    #[must_use]
    pub fn public_keys_for_kem(&self, id: &KemKeyId) -> Option<DevicePublicKeys> {
        self.find_kem(id).map(|k| self.public_keys_for(k))
    }

    /// Returns public key bundles for the active KEM and all retained KEMs (active first).
    #[must_use]
    pub fn all_public_keys(&self) -> Vec<DevicePublicKeys> {
        let mut out = Vec::with_capacity(1 + self.retained_kems.len());
        out.push(self.public_keys_for(&self.active_kem));
        for kem in self.retained_kems.iter().rev() {
            out.push(self.public_keys_for(kem));
        }
        out
    }

    fn public_keys_for(&self, kem: &KemKeyPair) -> DevicePublicKeys {
        DevicePublicKeys {
            sign: B64(self.signing.verifying_key().to_bytes().to_vec()),
            kem_key_id: kem.key_id.clone(),
            agree: B64(kem.public_bytes.clone()),
            suite: kem.suite,
            kem_cert_sig: B64(kem.cert_sig.to_vec()),
            kem_not_after: kem.not_after,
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

    /// `true` once the active certificate is within [`KEM_ROTATION_LEAD_S`] of expiry.
    #[must_use]
    pub fn rotation_due(&self, now: Timestamp) -> bool {
        now >= self
            .active_kem
            .not_after
            .saturating_sub_secs(KEM_ROTATION_LEAD_S)
    }

    /// Replaces the active KEM key (same suite) and keeps the previous one for
    /// decryption, dropping retained keys whose certificate expired more than
    /// `retention_ms` before `now`.
    pub fn rotate_kem(
        &mut self,
        new_kem_id: KemKeyId,
        new_not_after: Timestamp,
        now: Timestamp,
        retention_ms: u64,
        rng: &mut impl CryptoRng,
    ) {
        let suite = self.active_kem.suite;
        let next = match KemKeyPair::generate_for_suite(
            suite,
            new_kem_id.clone(),
            new_not_after,
            &self.signing,
            rng,
        ) {
            Ok(k) => k,
            // The active suite was generated by this build, so it is supported.
            Err(_) => KemKeyPair::generate(new_kem_id, new_not_after, &self.signing, rng),
        };
        let old = core::mem::replace(&mut self.active_kem, next);
        self.retained_kems.push(old);
        self.prune_retained(now, retention_ms);
    }

    /// Drops (zeroizes) retained keys whose certificate expired more than `retention_ms` ago.
    pub fn prune_retained(&mut self, now: Timestamp, retention_ms: u64) {
        self.retained_kems
            .retain(|k| now.as_millis().saturating_sub(k.not_after.as_millis()) <= retention_ms);
    }

    /// [`DeviceKeys::prune_retained`] with the default [`KEM_RETENTION_AFTER_EXPIRY_S`].
    pub fn prune_retained_default(&mut self, now: Timestamp) {
        self.prune_retained(now, KEM_RETENTION_AFTER_EXPIRY_S.saturating_mul(1_000));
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
    let hk = Hkdf::<Sha256>::new(Some(DEVICE_SALT), secret.as_bytes());
    let mut seed = Zeroizing::new([0u8; 32]);
    let _ = hk.expand(DEVICE_SIGN_INFO, seed.as_mut_slice());
    SigningKey::from_bytes(&seed)
}

fn put_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn kem_cert_message(
    key_id: &KemKeyId,
    agree_pub: &[u8],
    suite: CipherSuite,
    not_after: Timestamp,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + agree_pub.len());
    out.extend_from_slice(KEM_CERT_DOMAIN);
    put_len_prefixed(&mut out, key_id.as_str().as_bytes());
    put_len_prefixed(&mut out, agree_pub);
    put_len_prefixed(&mut out, suite.domain_tag());
    out.extend_from_slice(&not_after.as_millis().to_be_bytes());
    out
}

fn envelope_sig_input(hdr: &[u8], enc: &[u8], ct: &[u8]) -> Vec<u8> {
    let ct_hash = Sha256::digest(ct);
    let mut out = Vec::with_capacity(ENVELOPE_SIG_DOMAIN.len() + 8 + hdr.len() + enc.len() + 32);
    out.extend_from_slice(ENVELOPE_SIG_DOMAIN);
    put_len_prefixed(&mut out, hdr);
    put_len_prefixed(&mut out, enc);
    out.extend_from_slice(&ct_hash);
    out
}

fn detached_sig_input(domain: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 4 + payload.len());
    put_len_prefixed(&mut out, domain);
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

fn verifying_key(keys: &DevicePublicKeys) -> Result<VerifyingKey, CryptoError> {
    let vk_bytes: [u8; 32] = keys
        .sign
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::Malformed)?;
    VerifyingKey::from_bytes(&vk_bytes).map_err(|_| CryptoError::Malformed)
}

/// Verifies the `KemKeyCert` signature only (no expiry), i.e. that `keys.sign`
/// certified `(kem_key_id, agree, suite, kem_not_after)`. Detects directory/server
/// substitution of the KEM public key.
pub fn verify_kem_cert_signature(keys: &DevicePublicKeys) -> Result<(), CryptoError> {
    let vk = verifying_key(keys)?;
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

/// Verifies that `keys.sign` certified `(kem_key_id, agree, suite, kem_not_after)` and is unexpired.
pub fn verify_kem_cert(keys: &DevicePublicKeys, now: Timestamp) -> Result<(), CryptoError> {
    if now > keys.kem_not_after {
        return Err(CryptoError::UnknownKemKey);
    }
    verify_kem_cert_signature(keys)
}

/// Encrypt-bind-then-sign over once-serialized `hdr` bytes (zero JCS canonicalization drift).
///
/// Refuses to seal unless the header names the recipient's certified KEM key and suite
/// and the recipient's `KemKeyCert` signature verifies. The protocol version is not
/// gated here (crypto is version-agnostic); recipients gate it in policy stage G0. Expiry is checked by the caller
/// with [`verify_kem_cert`] (this crate never reads a clock).
pub fn seal_envelope(
    header: &EnvelopeHeader,
    body: &[u8],
    sender: &DeviceKeys,
    recipient: &DevicePublicKeys,
    rng: &mut impl CryptoRng,
) -> Result<SealedEnvelope, CryptoError> {
    if header.suite != recipient.suite || !suite_supported(header.suite) {
        return Err(CryptoError::Seal);
    }
    if header.to_kem_key != recipient.kem_key_id {
        return Err(CryptoError::UnknownKemKey);
    }
    verify_kem_cert_signature(recipient)?;

    let hdr = serde_json::to_vec(header).map_err(|_| CryptoError::BadHeader)?;
    let info = envelope_hpke_info(header.suite);
    let (enc, ct) = hpke_seal(
        header.suite,
        recipient.agree.as_bytes(),
        &info,
        body,
        &hdr,
        rng,
    )?;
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
    let vk = verifying_key(sender_keys)?;
    let sig =
        Signature::from_slice(sealed.sig.as_bytes()).map_err(|_| CryptoError::BadSignature)?;
    let sig_msg = envelope_sig_input(
        sealed.hdr.as_bytes(),
        sealed.enc.as_bytes(),
        sealed.ct.as_bytes(),
    );
    vk.verify_strict(&sig_msg, &sig)
        .map_err(|_| CryptoError::BadSignature)?;
    let header = serde_json::from_slice::<EnvelopeHeader>(sealed.hdr.as_bytes())
        .map_err(|_| CryptoError::BadHeader)?;
    if sealed.enc.as_bytes().len() != enc_len(header.suite) {
        return Err(CryptoError::Malformed);
    }
    Ok(header)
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
    if !suite_supported(header.suite) {
        return Err(CryptoError::Open);
    }
    let kem = my_keys
        .find_kem(&header.to_kem_key)
        .ok_or(CryptoError::UnknownKemKey)?;
    if kem.suite != header.suite {
        return Err(CryptoError::Open);
    }
    let info = envelope_hpke_info(header.suite);
    let body = hpke_open(
        header.suite,
        &kem.secret_bytes,
        sealed.enc.as_bytes(),
        &info,
        sealed.ct.as_bytes(),
        sealed.hdr.as_bytes(),
    )?;
    Ok(Opened { header, body })
}

// ---------------------------------------------------------------------------------------
// Share links (#fragment)
// ---------------------------------------------------------------------------------------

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

/// Server-side constant-time check of a presented redeem token against the stored verifier.
#[must_use]
pub fn verify_redeem_token(verifier: &[u8; 32], presented_token: &[u8]) -> bool {
    let digest: [u8; 32] = Sha256::digest(presented_token).into();
    digest.ct_eq(verifier).into()
}

fn share_descriptor_aad(share: &ShareId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SHARE_DESC_AAD_PREFIX.len() + share.as_str().len());
    aad.extend_from_slice(SHARE_DESC_AAD_PREFIX);
    aad.extend_from_slice(share.as_str().as_bytes());
    aad
}

/// Seals a `ShareDescriptor` for WebCrypto AES-256-GCM decryption: returns `nonce(12) || ct+tag`.
/// The browser decrypts with `crypto.subtle.decrypt({name: "AES-GCM", iv: nonce,
/// additionalData: "agentchat/v1/share-descriptor/" + share_id}, k_desc, ct)`.
pub fn seal_share_descriptor(
    aes_key: &[u8; 32],
    share: &ShareId,
    plaintext: &[u8],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new(&(*aes_key).into());
    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut nonce_bytes);
    let aad = share_descriptor_aad(share);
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
    let aad = share_descriptor_aad(share);
    cipher
        .decrypt(&nonce_bytes.into(), Payload { msg: ct, aad: &aad })
        .map_err(|_| CryptoError::Open)
}

fn put_device_keys(mac: &mut HmacSha256, keys: &DevicePublicKeys) {
    for field in [
        keys.sign.as_bytes(),
        keys.kem_key_id.as_str().as_bytes(),
        keys.agree.as_bytes(),
        keys.suite.domain_tag(),
    ] {
        let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
        mac.update(&len.to_be_bytes());
        mac.update(field);
    }
}

/// Mutual key-authentication HMAC binding owner & grantee keys to `#fragment` `k_auth`.
/// The role tag (`"redeem"` for the grantee, `"accept"` for the owner) makes the two
/// directions non-interchangeable; all fields are length-prefixed.
#[must_use]
pub fn share_link_proof(
    key_auth: &[u8; 32],
    role: ShareRole,
    owner: &DevicePublicKeys,
    grantee: &DevicePublicKeys,
) -> [u8; 32] {
    let mut mac = match <HmacSha256 as hmac::KeyInit>::new_from_slice(key_auth) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
    };
    let role_tag: &[u8] = match role {
        ShareRole::Owner => b"accept",
        ShareRole::Grantee => b"redeem",
    };
    mac.update(SHARE_PROOF_DOMAIN);
    mac.update(&[u8::try_from(role_tag.len()).unwrap_or(u8::MAX)]);
    mac.update(role_tag);
    put_device_keys(&mut mac, owner);
    put_device_keys(&mut mac, grantee);
    mac.finalize().into_bytes().into()
}

/// Recomputes the expected proof for `role` and compares it in constant time.
#[must_use]
pub fn verify_share_link_proof(
    key_auth: &[u8; 32],
    role: ShareRole,
    owner: &DevicePublicKeys,
    grantee: &DevicePublicKeys,
    presented: &[u8],
) -> bool {
    let expected = share_link_proof(key_auth, role, owner, grantee);
    proofs_match(&expected, presented)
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

// ---------------------------------------------------------------------------------------
// Local integrity & confidentiality
// ---------------------------------------------------------------------------------------

/// Computes an 18-digit human-readable safety number (`"123 456 789 012 345 678"`) for a
/// device identity key. The fingerprint is stretched with [`SAFETY_NUMBER_ITERATIONS`]
/// SHA-256 rounds; each 3-digit group is a 40-bit chunk reduced mod 1000 (bias < 2^-30).
#[must_use]
pub fn safety_number(keys: &DevicePublicKeys) -> String {
    let sign = keys.sign.as_bytes();
    let mut digest: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(SAFETY_NUMBER_DOMAIN);
        h.update(0u16.to_be_bytes());
        h.update(sign);
        h.finalize().into()
    };
    for _ in 1..SAFETY_NUMBER_ITERATIONS {
        let mut h = Sha256::new();
        h.update(digest);
        h.update(sign);
        digest = h.finalize().into();
    }
    let mut groups = Vec::with_capacity(6);
    for chunk in digest.as_chunks::<5>().0.iter().take(6) {
        let mut wide = [0u8; 8];
        for (dst, src) in wide.iter_mut().skip(3).zip(chunk) {
            *dst = *src;
        }
        groups.push(format!("{:03}", u64::from_be_bytes(wide) % 1_000));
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

/// Folds `records` from `genesis` and checks the result against `expected_head` in
/// constant time. Any inserted, removed, reordered, or modified record changes the head.
#[must_use]
pub fn audit_chain_verify<'a>(
    genesis: &[u8; 32],
    records: impl IntoIterator<Item = &'a [u8]>,
    expected_head: &[u8; 32],
) -> bool {
    let head = records
        .into_iter()
        .fold(*genesis, |prev, rec| audit_chain_next(&prev, rec));
    head.ct_eq(expected_head).into()
}

/// Computes the next keyed HMAC-SHA256 audit-chain link over an audit record using a key
/// derived via [`DeviceSecret::derive_audit_key`].
#[must_use]
pub fn audit_chain_next_keyed(
    audit_key: &[u8; 32],
    previous: &[u8; 32],
    record: &[u8],
) -> [u8; 32] {
    let mut mac = match <HmacSha256 as hmac::KeyInit>::new_from_slice(audit_key) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
    };
    mac.update(AUDIT_CHAIN_KEYED_DOMAIN);
    mac.update(previous);
    mac.update(&(record.len() as u64).to_be_bytes());
    mac.update(record);
    mac.finalize().into_bytes().into()
}

/// Folds `records` from `genesis` with [`audit_chain_next_keyed`] and checks the result
/// against `expected_head` in constant time. Any edit, reorder, deletion, insertion, or
/// wrong audit key fails verification.
#[must_use]
pub fn audit_chain_verify_keyed<'a>(
    audit_key: &[u8; 32],
    genesis: &[u8; 32],
    records: impl IntoIterator<Item = &'a [u8]>,
    expected_head: &[u8; 32],
) -> bool {
    let head = records.into_iter().fold(*genesis, |prev, rec| {
        audit_chain_next_keyed(audit_key, &prev, rec)
    });
    head.ct_eq(expected_head).into()
}

/// Computes a keyed HMAC-SHA256 authenticator over an audit chain head `(count, head_hash)`
/// using a key derived via [`DeviceSecret::derive_audit_key`].
#[must_use]
pub fn audit_head_mac(audit_key: &[u8; 32], count: u64, head_hash: &[u8; 32]) -> [u8; 32] {
    let mut mac = match <HmacSha256 as hmac::KeyInit>::new_from_slice(audit_key) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC-SHA256 accepts any key length"),
    };
    mac.update(AUDIT_HEAD_MAC_DOMAIN);
    mac.update(&count.to_be_bytes());
    mac.update(head_hash);
    mac.finalize().into_bytes().into()
}

/// Constant-time verification of an [`audit_head_mac`] tag.
#[must_use]
pub fn verify_audit_head_mac(
    audit_key: &[u8; 32],
    count: u64,
    head_hash: &[u8; 32],
    tag: &[u8],
) -> bool {
    let expected = audit_head_mac(audit_key, count, head_hash);
    proofs_match(&expected, tag)
}

/// Encrypts local data at rest with XChaCha20-Poly1305 (random 192-bit nonce).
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
    use super::*;

    #[test]
    fn length_prefixing_is_injective() {
        let a = envelope_sig_input(b"ab", b"c", b"");
        let b = envelope_sig_input(b"a", b"bc", b"");
        assert_ne!(a, b);
        assert_ne!(
            detached_sig_input(b"ab", b"c"),
            detached_sig_input(b"a", b"bc")
        );
    }

    #[test]
    fn rotation_constants_cover_mailbox_window() {
        assert_eq!(KEM_RETENTION_AFTER_EXPIRY_S, 8 * 86_400);
    }

    #[test]
    fn suite_support_matches_features() {
        assert!(suite_supported(CipherSuite::X25519ChaCha20));
        assert_eq!(
            suite_supported(CipherSuite::XWingChaCha20),
            cfg!(feature = "pq")
        );
    }
}
