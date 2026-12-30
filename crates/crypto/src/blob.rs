//! Pure Ring-0 STREAM chunked AEAD encryption, HKDF key schedule, and Padmé length padding
//! for push-only E2EE attachments (ICR ATTACH-001).
//!
//! Zero I/O, zero async, zero ambient clock/RNG (`wasm32-unknown-unknown` clean, Law L3).

use core::fmt;

use agentchat_protocol::{BlobId, BlobSecret};
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::CryptoError;

/// Poly1305 authentication tag overhead per encrypted blob part.
pub const BLOB_TAG_LEN: usize = 16;

/// Default plaintext chunk size (`25 MiB - 16 B`, Fitz Override `T-163`), so every sealed
/// `XChaCha20-Poly1305` part is at most `26_214_400` bytes (exact `25 MiB`).
pub const BLOB_PART_PLAIN_BYTES_DEFAULT: u32 = 26_214_384;

/// Maximum sealed size of a single encrypted blob part (`25 MiB` exact).
pub const BLOB_PART_SEALED_MAX_BYTES: u32 = 26_214_400;

const _: () =
    assert!(BLOB_PART_PLAIN_BYTES_DEFAULT + BLOB_TAG_LEN as u32 == BLOB_PART_SEALED_MAX_BYTES);

const BLOB_ENC_INFO: &[u8] = b"agentchat/v1/blob/enc";
const BLOB_FETCH_INFO: &[u8] = b"agentchat/v1/blob/fetch";
const BLOB_NONCE_INFO: &[u8] = b"agentchat/v1/blob/nonce";
const BLOB_CHUNK_AAD_PREFIX: &[u8] = b"agentchat/v1/blob-chunk\0";

/// HKDF-SHA256 derived keys for one encrypted attachment blob.
/// `Debug` always prints `[REDACTED]`; zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct BlobKeys {
    pub enc_key: [u8; 32],
    pub fetch_token: [u8; 32],
    pub fetch_verifier: [u8; 32],
    pub nonce_prefix: [u8; 19],
}

impl fmt::Debug for BlobKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobKeys([REDACTED])")
    }
}

/// Chunking geometry bound into every part's AEAD associated data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobLayout {
    pub blob: BlobId,
    pub padded_size: u64,
    pub part_size: u32,
}

/// Derives `enc_key`, `fetch_token`, `fetch_verifier = SHA-256(fetch_token)`, and `nonce_prefix`
/// from the per-file random `BlobSecret` and `BlobId` (HKDF salt = ASCII `blob_id`).
#[must_use]
pub fn derive_blob_keys(secret: &BlobSecret, blob: &BlobId) -> BlobKeys {
    let hk = Hkdf::<Sha256>::new(Some(blob.as_str().as_bytes()), secret.as_bytes());
    let mut enc_key = [0u8; 32];
    let mut fetch_token = [0u8; 32];
    let mut nonce_prefix = [0u8; 19];
    let _ = hk.expand(BLOB_ENC_INFO, &mut enc_key);
    let _ = hk.expand(BLOB_FETCH_INFO, &mut fetch_token);
    let _ = hk.expand(BLOB_NONCE_INFO, &mut nonce_prefix);
    let fetch_verifier: [u8; 32] = Sha256::digest(fetch_token).into();
    BlobKeys {
        enc_key,
        fetch_token,
        fetch_verifier,
        nonce_prefix,
    }
}

/// Padmé length padding (PURBs, Nikitin et al. 2019): rounds `plain_len` up to the next Padmé
/// bucket with at most ~12% overhead, hiding exact file sizes from blind relays and object stores.
///
/// Properties: `padded_len(0) == 0`, `padded_len(n) >= n`, monotonic, and idempotent.
#[must_use]
pub const fn padded_len(plain_len: u64) -> u64 {
    if plain_len <= 1 {
        return plain_len;
    }
    let e = 63 - plain_len.leading_zeros();
    let s = (31 - e.leading_zeros()) + 1;
    let last_bits = e.saturating_sub(s);
    if last_bits == 0 {
        return plain_len;
    }
    let bit_mask = (1u64 << last_bits) - 1;
    plain_len.saturating_add(bit_mask) & !bit_mask
}

/// Number of STREAM parts required to hold `layout.padded_size` in chunks of `layout.part_size`.
/// Returns `0` for degenerate layouts (`padded_size == 0` or `part_size == 0`).
#[must_use]
pub fn blob_part_count(layout: &BlobLayout) -> u32 {
    if layout.padded_size == 0 || layout.part_size == 0 {
        return 0;
    }
    let parts = layout.padded_size.div_ceil(u64::from(layout.part_size));
    u32::try_from(parts).unwrap_or(u32::MAX)
}

/// Exact expected total sealed ciphertext byte length (`padded_size + part_count * 16`).
/// Returns `None` if the layout is degenerate or overflows `u32` part indices / `u64` bytes.
#[must_use]
pub fn expected_sealed_len(layout: &BlobLayout) -> Option<u64> {
    if layout.padded_size == 0 || layout.part_size == 0 {
        return None;
    }
    let parts = layout.padded_size.div_ceil(u64::from(layout.part_size));
    let _parts_u32 = u32::try_from(parts).ok()?;
    let overhead = parts.checked_mul(BLOB_TAG_LEN as u64)?;
    layout.padded_size.checked_add(overhead)
}

/// Exact expected plaintext length for part `index` (`0..part_count`).
#[must_use]
pub fn expected_part_plain_len(layout: &BlobLayout, index: u32) -> Option<usize> {
    if layout.padded_size == 0 || layout.part_size == 0 {
        return None;
    }
    let parts = layout.padded_size.div_ceil(u64::from(layout.part_size));
    let part_count = u32::try_from(parts).ok()?;
    if index >= part_count {
        return None;
    }
    let len_u64 = if index + 1 < part_count {
        u64::from(layout.part_size)
    } else {
        let before = u64::from(index).checked_mul(u64::from(layout.part_size))?;
        layout.padded_size.checked_sub(before)?
    };
    if len_u64 == 0 {
        return None;
    }
    usize::try_from(len_u64).ok()
}

fn part_nonce(keys: &BlobKeys, index: u32, is_final: u8) -> XNonce {
    let mut nonce = [0u8; 24];
    nonce[..19].copy_from_slice(&keys.nonce_prefix);
    nonce[19..23].copy_from_slice(&index.to_be_bytes());
    nonce[23] = is_final;
    nonce.into()
}

fn part_aad(layout: &BlobLayout, index: u32, is_final: u8) -> Result<Vec<u8>, CryptoError> {
    let id_bytes = layout.blob.as_str().as_bytes();
    let id_len = u16::try_from(id_bytes.len()).map_err(|_| CryptoError::Malformed)?;
    let mut aad =
        Vec::with_capacity(BLOB_CHUNK_AAD_PREFIX.len() + 2 + id_bytes.len() + 8 + 4 + 4 + 1);
    aad.extend_from_slice(BLOB_CHUNK_AAD_PREFIX);
    aad.extend_from_slice(&id_len.to_be_bytes());
    aad.extend_from_slice(id_bytes);
    aad.extend_from_slice(&layout.padded_size.to_be_bytes());
    aad.extend_from_slice(&layout.part_size.to_be_bytes());
    aad.extend_from_slice(&index.to_be_bytes());
    aad.push(is_final);
    Ok(aad)
}

/// Seals a single STREAM chunk `index` with `XChaCha20-Poly1305`.
///
/// The caller must supply the exact chunk length expected by `layout` (including Padmé zero-padding
/// on the final chunk).
pub fn seal_blob_part(
    keys: &BlobKeys,
    layout: &BlobLayout,
    index: u32,
    plain: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let expected = expected_part_plain_len(layout, index).ok_or(CryptoError::Malformed)?;
    if plain.len() != expected {
        return Err(CryptoError::Malformed);
    }
    let part_count = blob_part_count(layout);
    let is_final = u8::from(index + 1 == part_count);
    let nonce = part_nonce(keys, index, is_final);
    let aad = part_aad(layout, index, is_final)?;
    let cipher = XChaCha20Poly1305::new(&keys.enc_key.into());
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plain,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Seal)
}

/// Authenticates and decrypts a single STREAM chunk `index` with `XChaCha20-Poly1305`.
pub fn open_blob_part(
    keys: &BlobKeys,
    layout: &BlobLayout,
    index: u32,
    ct: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let expected_plain = expected_part_plain_len(layout, index).ok_or(CryptoError::Malformed)?;
    let expected_ct = expected_plain
        .checked_add(BLOB_TAG_LEN)
        .ok_or(CryptoError::Malformed)?;
    if ct.len() != expected_ct {
        return Err(CryptoError::Open);
    }
    let part_count = blob_part_count(layout);
    let is_final = u8::from(index + 1 == part_count);
    let nonce = part_nonce(keys, index, is_final);
    let aad = part_aad(layout, index, is_final)?;
    let cipher = XChaCha20Poly1305::new(&keys.enc_key.into());
    cipher
        .decrypt(&nonce, Payload { msg: ct, aad: &aad })
        .map_err(|_| CryptoError::Open)
}

/// Server-side constant-time check of a presented `X-Agentchat-Blob-Token` against the stored
/// `fetch_verifier = SHA-256(fetch_token)`.
#[must_use]
pub fn verify_blob_fetch_token(verifier: &[u8; 32], presented: &[u8]) -> bool {
    let digest: [u8; 32] = Sha256::digest(presented).into();
    digest.ct_eq(verifier).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_blob_id(byte: u8) -> BlobId {
        BlobId::from_timestamp_and_random(1_767_116_800_000, [byte; 10])
    }

    #[test]
    fn padme_monotonic_idempotent_and_bounded_overhead() {
        assert_eq!(padded_len(0), 0);
        assert_eq!(padded_len(1), 1);
        assert_eq!(padded_len(2), 2);
        assert_eq!(padded_len(7), 7);
        assert_eq!(padded_len(9), 10);
        assert_eq!(padded_len(15), 16);
        assert_eq!(padded_len(16), 16);
        assert_eq!(padded_len(1_000), 1_024);
        assert_eq!(padded_len(67_108_863), 67_108_864);
        assert_eq!(padded_len(67_108_864), 67_108_864);

        let mut prev = 0u64;
        for sample in [
            1u64, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 33, 255, 256, 257, 1_023, 1_024, 1_025,
            65_535, 65_536, 1_048_575, 1_048_576, 1_048_577, 26_214_384, 26_214_400, 33_554_433,
            67_108_864,
        ] {
            let p = padded_len(sample);
            assert!(p >= sample, "padded_len({sample}) = {p} < {sample}");
            assert!(p >= prev, "non-monotonic at {sample}: {p} < {prev}");
            assert_eq!(padded_len(p), p, "not idempotent at {sample} -> {p}");
            // Padmé worst-case overhead is strictly <= 12.5% for all sizes.
            if sample >= 16 {
                assert!(
                    (p - sample) * 8 <= sample,
                    "overhead > 12.5% at {sample}: padded={p}"
                );
            }
            prev = p;
        }
    }

    #[test]
    fn layout_25mib_chunk_arithmetic() {
        let blob = test_blob_id(1);
        // 64 MiB exact file -> 3 parts under 25 MiB - 16 B chunk size (26_214_384).
        let layout_64m = BlobLayout {
            blob: blob.clone(),
            padded_size: padded_len(67_108_864),
            part_size: BLOB_PART_PLAIN_BYTES_DEFAULT,
        };
        assert_eq!(blob_part_count(&layout_64m), 3);
        assert_eq!(
            expected_sealed_len(&layout_64m),
            Some(67_108_864 + 3 * BLOB_TAG_LEN as u64)
        );
        assert_eq!(
            expected_part_plain_len(&layout_64m, 0),
            Some(BLOB_PART_PLAIN_BYTES_DEFAULT as usize)
        );
        assert_eq!(
            expected_part_plain_len(&layout_64m, 1),
            Some(BLOB_PART_PLAIN_BYTES_DEFAULT as usize)
        );
        assert_eq!(
            expected_part_plain_len(&layout_64m, 2),
            Some((67_108_864 - 2 * u64::from(BLOB_PART_PLAIN_BYTES_DEFAULT)) as usize)
        );
        assert_eq!(expected_part_plain_len(&layout_64m, 3), None);

        // Single full part sealed size equals exact 25 MiB (26_214_400 B).
        let layout_one_full = BlobLayout {
            blob,
            padded_size: u64::from(BLOB_PART_PLAIN_BYTES_DEFAULT),
            part_size: BLOB_PART_PLAIN_BYTES_DEFAULT,
        };
        assert_eq!(blob_part_count(&layout_one_full), 1);
        assert_eq!(
            expected_sealed_len(&layout_one_full),
            Some(u64::from(BLOB_PART_SEALED_MAX_BYTES))
        );
    }

    #[test]
    fn seal_open_roundtrip_and_tamper_resistance() {
        let blob = test_blob_id(7);
        let secret = BlobSecret::from_bytes([0x42; 32]);
        let keys = derive_blob_keys(&secret, &blob);
        assert_eq!(format!("{keys:?}"), "BlobKeys([REDACTED])");
        assert!(verify_blob_fetch_token(
            &keys.fetch_verifier,
            &keys.fetch_token
        ));
        let mut wrong_tok = keys.fetch_token;
        wrong_tok[0] ^= 1;
        assert!(!verify_blob_fetch_token(&keys.fetch_verifier, &wrong_tok));

        // 2-part small layout (part_size = 64, padded_size = 96 -> part 0 = 64B, part 1 = 32B).
        let layout = BlobLayout {
            blob: blob.clone(),
            padded_size: 96,
            part_size: 64,
        };
        let p0 = vec![0xAA; 64];
        let p1 = vec![0xBB; 32];
        let c0 = seal_blob_part(&keys, &layout, 0, &p0).unwrap();
        let c1 = seal_blob_part(&keys, &layout, 1, &p1).unwrap();
        assert_eq!(c0.len(), 64 + BLOB_TAG_LEN);
        assert_eq!(c1.len(), 32 + BLOB_TAG_LEN);
        assert_eq!(open_blob_part(&keys, &layout, 0, &c0).unwrap(), p0);
        assert_eq!(open_blob_part(&keys, &layout, 1, &c1).unwrap(), p1);

        // Single-bit flip fails authentication.
        let mut flipped = c0.clone();
        flipped[10] ^= 0x01;
        assert!(open_blob_part(&keys, &layout, 0, &flipped).is_err());

        // Reorder (open part 0 ciphertext as part 1, or vice versa) fails.
        assert!(open_blob_part(&keys, &layout, 1, &c0).is_err());
        assert!(open_blob_part(&keys, &layout, 0, &c1).is_err());

        // Truncation or extension fails.
        assert!(open_blob_part(&keys, &layout, 0, &c0[..c0.len() - 1]).is_err());
        let mut extended = c0.clone();
        extended.push(0);
        assert!(open_blob_part(&keys, &layout, 0, &extended).is_err());

        // Wrong blob id / padded_size / part_size fails (AAD binding).
        let wrong_blob = BlobLayout {
            blob: test_blob_id(8),
            ..layout.clone()
        };
        assert!(open_blob_part(&keys, &wrong_blob, 0, &c0).is_err());
        let wrong_size = BlobLayout {
            padded_size: 97,
            ..layout.clone()
        };
        assert!(open_blob_part(&keys, &wrong_size, 0, &c0).is_err());

        // Truncating a 2-part stream into a 1-part stream (is_final flag flip) fails.
        let truncated_stream = BlobLayout {
            blob,
            padded_size: 64,
            part_size: 64,
        };
        assert!(open_blob_part(&keys, &truncated_stream, 0, &c0).is_err());
    }
}
