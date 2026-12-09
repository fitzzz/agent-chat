//! Server-side secret material: bearer tokens, device codes, RFC 8628 user codes, identifiers,
//! and the hashes the database stores instead of them.
//!
//! Randomness comes from the operating system CSPRNG through `laravel::str::random`
//! (`getrandom`, which aborts the request rather than degrade if the OS RNG fails), so no extra
//! RNG dependency enters the server (Rule A8).

use agentchat_crypto::proofs_match;
use sha2::{Digest as _, Sha256};

/// RFC 8628 §6.1 recommends a case-insensitive alphabet without vowels or look-alike characters.
const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
/// Bytes at or above the largest multiple of 20 would bias the first characters.
const USER_CODE_BYTE_LIMIT: u8 = 240;
pub const USER_CODE_LEN: usize = 8;

/// Prefix that makes leaked device tokens recognisable to secret scanners.
pub const BEARER_TOKEN_PREFIX: &str = "acdt_";

#[allow(
    clippy::unnecessary_wraps,
    reason = "callers stay fallible if the RNG becomes fallible"
)]
fn random_alnum(len: usize) -> laravel::Result<String> {
    Ok(laravel::str::random(len))
}

/// 32 uniformly distributed random bytes (SHA-256 over 64 alphanumerics, ~381 bits of entropy).
pub fn random_bytes32() -> laravel::Result<[u8; 32]> {
    Ok(Sha256::digest(random_alnum(64)?.as_bytes()).into())
}

/// 10 random bytes for the ULID random component.
pub fn random_bytes10() -> laravel::Result<[u8; 10]> {
    let wide = random_bytes32()?;
    let mut out = [0u8; 10];
    out.copy_from_slice(&wide[..10]);
    Ok(out)
}

/// A fresh device bearer token (~285 bits). Only its SHA-256 hash is ever stored.
pub fn new_bearer_token() -> laravel::Result<String> {
    Ok(format!("{BEARER_TOKEN_PREFIX}{}", random_alnum(48)?))
}

/// A fresh RFC 8628 `device_code` (~256 bits). Only its SHA-256 hash is ever stored.
pub fn new_device_code() -> laravel::Result<String> {
    random_alnum(43)
}

/// A fresh RFC 8628 `user_code`, formatted `BCDF-GHJK` (20^8 ≈ 2^34.6 codes, 10 min lifetime).
pub fn new_user_code() -> laravel::Result<String> {
    let mut code = String::with_capacity(USER_CODE_LEN + 1);
    while code.len() < USER_CODE_LEN + 1 {
        for byte in random_bytes32()? {
            if code.len() == USER_CODE_LEN + 1 {
                break;
            }
            if byte >= USER_CODE_BYTE_LIMIT {
                continue;
            }
            if code.len() == USER_CODE_LEN / 2 {
                code.push('-');
            }
            code.push(char::from(USER_CODE_ALPHABET[usize::from(byte % 20)]));
        }
    }
    Ok(code)
}

/// Normalizes what a human typed (`bcdf ghjk`, `BCDF-GHJK`) into the stored `BCDF-GHJK` form.
#[must_use]
pub fn normalize_user_code(input: &str) -> Option<String> {
    let chars: String = input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if chars.len() != USER_CODE_LEN || !chars.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)) {
        return None;
    }
    let (left, right) = chars.split_at(USER_CODE_LEN / 2);
    Some(format!("{left}-{right}"))
}

/// Lowercase hex SHA-256, used for bearer tokens and device codes at rest.
#[must_use]
pub fn sha256_hex(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// Constant-time check of a share `redeem_token` against the stored `SHA-256(t_redeem)` hex.
#[must_use]
pub fn redeem_token_matches(redeem_token: &[u8], verifier_hex: &str) -> bool {
    let Ok(expected) = hex::decode(verifier_hex) else {
        return false;
    };
    let actual: [u8; 32] = Sha256::digest(redeem_token).into();
    expected.len() == 32 && proofs_match(&actual, &expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_codes_normalize_case_and_separators() {
        assert_eq!(
            normalize_user_code("bcdf ghjk").as_deref(),
            Some("BCDF-GHJK")
        );
        assert_eq!(
            normalize_user_code("BCDF-GHJK").as_deref(),
            Some("BCDF-GHJK")
        );
        assert_eq!(normalize_user_code("BCDF-GHJ"), None);
        assert_eq!(
            normalize_user_code("ABCD-EFGH"),
            None,
            "vowels are not in the alphabet"
        );
    }

    #[test]
    fn redeem_verifier_is_sha256_of_token_in_constant_time() {
        let token = [7u8; 32];
        let verifier = hex::encode(Sha256::digest(token));
        assert!(redeem_token_matches(&token, &verifier));
        assert!(!redeem_token_matches(&[8u8; 32], &verifier));
        assert!(!redeem_token_matches(&token, "not-hex"));
        assert!(!redeem_token_matches(&token, "abcd"));
    }

    #[test]
    fn hashes_are_lowercase_hex_sha256() {
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
