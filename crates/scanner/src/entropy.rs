//! Shannon-entropy token scanner for unknown-format high-entropy credentials.

use core::ops::Range;

/// Minimum candidate token length (bytes).
pub const MIN_TOKEN_LEN: usize = 24;
/// Maximum candidate token length considered (longer runs are chunked logically by the floor).
pub const MAX_TOKEN_LEN: usize = 512;
/// Minimum entropy (bits/char) for an all-hex token.
pub const HEX_ENTROPY_FLOOR: f64 = 3.0;
/// Minimum fraction of the length-bounded maximum entropy for base64/base62 tokens.
pub const B64_ENTROPY_RATIO: f64 = 0.80;
/// Minimum fraction of adjacent character-class transitions for base64/base62 tokens.
/// Natural identifiers (`camelCase`, `snake_case`, words) transition rarely; random
/// base62 transitions on roughly 60 % of positions.
pub const B64_TRANSITION_RATIO: f64 = 0.30;
/// Maximum fraction of a base64/base62 token covered by word-like runs (`[A-Z]?[a-z]{3,}`)
/// before it is treated as a natural-language identifier (`parseUtf8StringFromBuffer`).
pub const B64_WORD_COVERAGE_MAX: f64 = 0.45;

/// Fraction of bytes inside word-like runs: an optional capital followed by at least
/// three lowercase letters.
fn word_coverage(tok: &[u8]) -> f64 {
    let mut covered = 0usize;
    let mut i = 0usize;
    while i < tok.len() {
        let start = i;
        if tok.get(i).is_some_and(u8::is_ascii_uppercase) {
            i += 1;
        }
        let lower_start = i;
        while tok.get(i).is_some_and(u8::is_ascii_lowercase) {
            i += 1;
        }
        if i - lower_start >= 3 {
            covered += i - start;
        }
        if i == start {
            i += 1;
        }
    }
    covered as f64 / tok.len().max(1) as f64
}

/// Shannon entropy in bits per byte.
#[must_use]
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        if let Some(slot) = counts.get_mut(usize::from(b)) {
            *slot = slot.saturating_add(1);
        }
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / len;
            -p * p.log2()
        })
        .sum()
}

const fn is_token_byte(b: u8) -> bool {
    // `=` is only base64 padding: it never joins two tokens (`KEY=value` splits).
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-')
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Lower,
    Upper,
    Digit,
    Symbol,
}

const fn class_of(b: u8) -> Class {
    if b.is_ascii_lowercase() {
        Class::Lower
    } else if b.is_ascii_uppercase() {
        Class::Upper
    } else if b.is_ascii_digit() {
        Class::Digit
    } else {
        Class::Symbol
    }
}

fn looks_random_hex(tok: &[u8]) -> bool {
    // 40 / 64 hex = Git SHA-1 / SHA-256 object ids and content digests: never flagged.
    if tok.len() < 32 || tok.len() == 40 || tok.len() == 64 {
        return false;
    }
    let has_digit = tok.iter().any(u8::is_ascii_digit);
    let has_alpha = tok.iter().any(u8::is_ascii_alphabetic);
    has_digit && has_alpha && shannon_entropy(tok) >= HEX_ENTROPY_FLOOR
}

fn looks_random_b64(tok: &[u8]) -> bool {
    let core: Vec<u8> = tok.iter().copied().filter(|&b| b != b'=').collect();
    if core.len() < MIN_TOKEN_LEN {
        return false;
    }
    let has_lower = core.iter().any(u8::is_ascii_lowercase);
    let has_upper = core.iter().any(u8::is_ascii_uppercase);
    let has_digit = core.iter().any(u8::is_ascii_digit);
    if !(has_lower && has_upper && has_digit) {
        return false;
    }
    // Path-like or dotted tokens with several separators are identifiers, not secrets.
    let separators = core
        .iter()
        .filter(|&&b| b == b'/' || b == b'-' || b == b'_')
        .count();
    if separators * 6 > core.len() {
        return false;
    }
    let transitions = core
        .windows(2)
        .filter(|w| match w {
            [a, b] => class_of(*a) != class_of(*b),
            _ => false,
        })
        .count();
    let ratio = transitions as f64 / (core.len() - 1) as f64;
    if ratio < B64_TRANSITION_RATIO || word_coverage(&core) > B64_WORD_COVERAGE_MAX {
        return false;
    }
    let max = (core.len().min(64) as f64).log2();
    shannon_entropy(&core) >= B64_ENTROPY_RATIO * max
}

/// Returns spans of high-entropy tokens (hex or base64/base62 charset).
#[must_use]
pub fn high_entropy_spans(text: &str) -> Vec<Range<usize>> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes.get(i).copied().is_some_and(is_token_byte) {
            i += 1;
            continue;
        }
        let start = i;
        while bytes.get(i).copied().is_some_and(is_token_byte) {
            i += 1;
        }
        let mut pad = 0;
        while pad < 2 && bytes.get(i) == Some(&b'=') {
            i += 1;
            pad += 1;
        }
        // Trim decorative leading/trailing separators.
        let mut s = start;
        let mut e = i;
        while s < e && matches!(bytes.get(s), Some(b'-' | b'_' | b'/' | b'+' | b'=')) {
            s += 1;
        }
        while e > s && matches!(bytes.get(e - 1), Some(b'-' | b'_' | b'/' | b'+')) {
            e -= 1;
        }
        let len = e - s;
        if !(MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&len) {
            continue;
        }
        let Some(tok) = bytes.get(s..e) else { continue };
        let is_hex = tok.iter().all(u8::is_ascii_hexdigit);
        let flagged = if is_hex {
            looks_random_hex(tok)
        } else {
            looks_random_b64(tok)
        };
        if flagged {
            out.push(s..e);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_basics() {
        assert!(shannon_entropy(b"").abs() < f64::EPSILON);
        assert!(shannon_entropy(b"aaaa").abs() < f64::EPSILON);
        assert!((shannon_entropy(b"abcd") - 2.0).abs() < 1e-9);
    }

    #[test]
    fn flags_random_tokens_not_identifiers_or_shas() {
        assert_eq!(
            high_entropy_spans("token Zq8vR2kLmP4xT9wB7nC3yH6dF1gJ5s end").len(),
            1
        );
        assert!(high_entropy_spans("fn parseUtf8StringFromBufferQuickly() {}").is_empty());
        assert!(high_entropy_spans("MAX_BODY_BYTES_LIMIT_2024_DEFAULT").is_empty());
        assert!(high_entropy_spans("commit 9fceb02d0ae598e95dc970b74767f19372d61af8").is_empty());
        assert!(
            high_entropy_spans("8f4e2b9c1d7a3f6e0b5c9d2a7e4f1b8c3d6a9e2f").is_empty(),
            "40-hex"
        );
        assert_eq!(
            high_entropy_spans("key 8f4e2b9c1d7a3f6e0b5c9d2a7e4f1b8c end").len(),
            1,
            "32-hex"
        );
        assert!(high_entropy_spans("src/components/UserProfile2/index").is_empty());
        assert!(high_entropy_spans("export NODE_OPTIONS=--max-old-space-size=4096").is_empty());
        assert_eq!(
            high_entropy_spans("x=Zq8vR2kLmP4xT9wB7nC3yH6dF1gJ5s== y").len(),
            1,
            "padded base64"
        );
    }
}
