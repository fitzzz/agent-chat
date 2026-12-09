//! Operating-system CSPRNG access (`getrandom`), for hosts that must mint keys or bearer tokens.

use agentchat_platform_api::PlatformError;

/// Fills `buf` from the OS cryptographically secure random source.
///
/// # Errors
/// Returns [`PlatformError::Unsupported`] when the OS source is unavailable.
pub fn fill_random(buf: &mut [u8]) -> Result<(), PlatformError> {
    getrandom::fill(buf).map_err(|e| PlatformError::Unsupported(format!("OS random source: {e}")))
}

/// 32 fresh random bytes.
///
/// # Errors
/// Same as [`fill_random`].
pub fn random_32() -> Result<[u8; 32], PlatformError> {
    let mut out = [0u8; 32];
    fill_random(&mut out)?;
    Ok(out)
}

/// Lowercase hex encoding (no external dependency needed for this tiny helper).
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_bytes_differ_and_hex_encodes() {
        let a = random_32().unwrap();
        let b = random_32().unwrap();
        assert_ne!(a, b);
        assert_eq!(to_hex(&[0x00, 0xab, 0xff]), "00abff");
    }
}
