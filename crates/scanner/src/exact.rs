//! Live-environment exact-value fingerprinter.
//!
//! Indexes local secret values (session env vars with credential-like names and every
//! workspace `.env*` value) in `Zeroizing` memory together with their URL-encoded and
//! base64-encoded forms, and matches them with a single leftmost-longest Aho-Corasick
//! automaton. Any hit is `Severity::Critical`.
//!
//! Base64 matching is alignment-independent: a secret embedded at any byte offset of a
//! larger base64 blob (e.g. `Authorization: Basic base64(user:secret)`) is found through
//! the three "stable core" encodings (prefix offsets 0, 1, 2 mod 3) in both the standard
//! and URL-safe alphabets.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use crate::{LocalSecret, RulePackError};

/// How a secret appeared in the scanned text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Encoding {
    Raw,
    UrlEncoded,
    Base64,
}

impl Encoding {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::UrlEncoded => "url",
            Self::Base64 => "base64",
        }
    }
}

pub(crate) struct ExactIndex {
    automaton: Option<AhoCorasick>,
    /// Pattern index -> (secret index, encoding).
    owners: Vec<(usize, Encoding)>,
    labels: Vec<String>,
    /// Retained only so the secret material is wiped on drop; matching uses `automaton`.
    patterns: Vec<Zeroizing<Vec<u8>>>,
}

impl core::fmt::Debug for ExactIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExactIndex")
            .field("secrets", &self.labels.len())
            .field("patterns", &self.patterns.len())
            .finish()
    }
}

pub(crate) struct ExactHit {
    pub secret: usize,
    pub encoding: Encoding,
    pub start: usize,
    pub end: usize,
}

impl ExactIndex {
    pub(crate) fn build(
        secrets: &[LocalSecret<'_>],
        min_len: usize,
    ) -> Result<Self, RulePackError> {
        let mut patterns: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let mut owners = Vec::new();
        let mut labels = Vec::new();
        for secret in secrets {
            let value = trim_ascii(secret.value);
            if value.len() < min_len {
                continue;
            }
            let idx = labels.len();
            labels.push(secret.label.to_string());
            let mut push = |bytes: Zeroizing<Vec<u8>>, enc: Encoding| {
                if bytes.len() >= min_len
                    && !patterns.iter().any(|p| p.as_slice() == bytes.as_slice())
                {
                    patterns.push(bytes);
                    owners.push((idx, enc));
                }
            };
            let mut index_value = |v: &[u8]| {
                push(Zeroizing::new(v.to_vec()), Encoding::Raw);
                for upper in [true, false] {
                    let enc = percent_encode(v, upper, false);
                    if enc.as_slice() != v {
                        push(enc, Encoding::UrlEncoded);
                    }
                    let form = percent_encode(v, upper, true);
                    if form.as_slice() != v {
                        push(form, Encoding::UrlEncoded);
                    }
                }
                for core in base64_cores(v) {
                    push(core, Encoding::Base64);
                }
            };
            index_value(value);
            // Credentials embedded in a connection URI (`scheme://user:PASS@host`).
            if let Some(pass) = uri_password(value)
                && pass.len() >= min_len
            {
                index_value(pass);
            }
        }
        let automaton = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(patterns.iter().map(|p| p.as_slice()))
                    .map_err(|err| RulePackError::InvalidToml(err.to_string()))?,
            )
        };
        Ok(Self {
            automaton,
            owners,
            labels,
            patterns,
        })
    }

    pub(crate) fn label(&self, secret: usize) -> &str {
        self.labels.get(secret).map_or("unknown", String::as_str)
    }

    pub(crate) fn secret_count(&self) -> usize {
        self.labels.len()
    }

    pub(crate) fn find(&self, text: &str) -> Vec<ExactHit> {
        let Some(ac) = &self.automaton else {
            return Vec::new();
        };
        let bytes = text.as_bytes();
        let mut hits: Vec<ExactHit> = ac
            .find_iter(bytes)
            .filter_map(|m| {
                let &(secret, encoding) = self.owners.get(m.pattern().as_usize())?;
                Some(ExactHit {
                    secret,
                    encoding,
                    start: m.start(),
                    end: m.end(),
                })
            })
            .collect();

        // Catch any URL/percent-encoding dialect (JS encodeURIComponent, Python quote,
        // mixed-case hex, partial/over-encoded ASCII, or form `+`) by scanning decoded
        // views against raw patterns and mapping spans back to `text`.
        let has_pct = bytes.contains(&b'%');
        let has_plus = bytes.contains(&b'+');
        if has_pct || has_plus {
            for form in [false, true] {
                if form && !has_plus {
                    continue;
                }
                if !form && !has_pct {
                    continue;
                }
                let (decoded, map) = decode_percent_with_map(bytes, form);
                for m in ac.find_iter(&decoded) {
                    let Some(&(secret, Encoding::Raw)) = self.owners.get(m.pattern().as_usize())
                    else {
                        continue;
                    };
                    let Some(&(orig_start, _)) = map.get(m.start()) else {
                        continue;
                    };
                    let Some(&(_, orig_end)) = m.end().checked_sub(1).and_then(|i| map.get(i))
                    else {
                        continue;
                    };
                    // Skip spans where nothing inside the span was actually percent/form-decoded
                    // (the raw pass already caught those).
                    if bytes.get(orig_start..orig_end) == decoded.get(m.start()..m.end()) {
                        continue;
                    }
                    if !hits
                        .iter()
                        .any(|h| h.secret == secret && h.start == orig_start && h.end == orig_end)
                    {
                        hits.push(ExactHit {
                            secret,
                            encoding: Encoding::UrlEncoded,
                            start: orig_start,
                            end: orig_end,
                        });
                    }
                }
            }
        }

        hits
    }
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_percent_with_map(bytes: &[u8], form: bool) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut map = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'%')
            && let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(hi), Some(lo)) = (hex_val(h1), hex_val(h2))
        {
            decoded.push((hi << 4) | lo);
            map.push((i, i + 3));
            i += 3;
            continue;
        }
        if form && bytes.get(i) == Some(&b'+') {
            decoded.push(b' ');
            map.push((i, i + 1));
            i += 1;
            continue;
        }
        if let Some(&b) = bytes.get(i) {
            decoded.push(b);
            map.push((i, i + 1));
        }
        i += 1;
    }
    (decoded, map)
}

fn trim_ascii(v: &[u8]) -> &[u8] {
    v.trim_ascii()
}

/// RFC 3986 percent-encoding of everything outside the unreserved set. With `form`,
/// spaces become `+` (application/x-www-form-urlencoded).
fn percent_encode(value: &[u8], upper: bool, form: bool) -> Zeroizing<Vec<u8>> {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let table = if upper { UPPER } else { LOWER };
    let mut out = Zeroizing::new(Vec::with_capacity(value.len() * 3));
    for &b in value {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else if form && b == b' ' {
            out.push(b'+');
        } else {
            out.push(b'%');
            out.push(table.get(usize::from(b >> 4)).copied().unwrap_or(b'0'));
            out.push(table.get(usize::from(b & 0x0F)).copied().unwrap_or(b'0'));
        }
    }
    out
}

/// Stable base64 substrings of `value` for each of the three byte alignments, in both
/// standard and URL-safe alphabets. Characters influenced by neighbouring bytes are
/// dropped so the core matches wherever the secret sits inside a larger encoded blob.
fn base64_cores(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut out: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    for offset in 0..3usize {
        let mut padded = Zeroizing::new(vec![0u8; offset]);
        padded.extend_from_slice(value);
        let total_bits = padded.len() * 8;
        let start_char = (offset * 8).div_ceil(6);
        let end_char = total_bits / 6;
        if end_char <= start_char {
            continue;
        }
        for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
            let encoded = Zeroizing::new(engine.encode(padded.as_slice()));
            if let Some(core) = encoded.as_bytes().get(start_char..end_char)
                && !out.iter().any(|existing| existing.as_slice() == core)
            {
                out.push(Zeroizing::new(core.to_vec()));
            }
        }
    }
    out
}

fn uri_password(value: &[u8]) -> Option<&[u8]> {
    let s = core::str::from_utf8(value).ok()?;
    let (_, rest) = s.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (userinfo, _) = authority.rsplit_once('@')?;
    let (_, pass) = userinfo.split_once(':')?;
    if pass.is_empty() {
        None
    } else {
        Some(pass.as_bytes())
    }
}

/// Returns `true` for environment variable names whose values must be fingerprinted
/// (`*_KEY`, `*_TOKEN`, `*_SECRET`, `*PASS*`, `*CREDENTIAL*`, `*DATABASE_URL*`,
/// `*REDIS_URL*`, plus common equivalents), case-insensitively.
#[must_use]
pub fn is_secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let suffixes = ["_KEY", "_TOKEN", "_SECRET", "_PAT", "_DSN"];
    let contains = [
        "PASS",
        "CREDENTIAL",
        "DATABASE_URL",
        "REDIS_URL",
        "SECRET",
        "PRIVATE_KEY",
        "API_KEY",
        "ACCESS_KEY",
        "AUTH_TOKEN",
        "WEBHOOK_URL",
    ];
    upper == "TOKEN"
        || upper == "SECRET"
        || suffixes.iter().any(|s| upper.ends_with(s))
        || contains.iter().any(|c| upper.contains(c))
}

/// A parsed `.env*` assignment. The value is kept in `Zeroizing` memory.
#[derive(Clone)]
pub struct DotenvEntry {
    pub key: String,
    pub value: Zeroizing<String>,
}

impl core::fmt::Debug for DotenvEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DotenvEntry")
            .field("key", &self.key)
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// Pure `.env` parser (the IO adapter reads the file; this never touches the disk).
/// Supports `KEY=value`, `export KEY=value`, single/double quotes, `\n` escapes in
/// double quotes, multi-line double-quoted values, and trailing `# comments` on
/// unquoted values.
#[must_use]
pub fn parse_dotenv(contents: &str) -> Vec<DotenvEntry> {
    let mut out = Vec::new();
    let mut lines = contents.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let trimmed = trimmed
            .strip_prefix("export")
            .filter(|rest| rest.starts_with([' ', '\t']))
            .map_or(trimmed, str::trim_start);
        let Some((key, raw)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
        {
            continue;
        }
        let raw = raw.trim_start();
        let value = if let Some(rest) = raw.strip_prefix('"') {
            let mut buf = Zeroizing::new(String::new());
            let mut current: &str = rest;
            loop {
                if let Some(end) = find_unescaped_quote(current) {
                    buf.push_str(current.get(..end).unwrap_or_default());
                    break;
                }
                buf.push_str(current);
                match lines.next() {
                    Some(next) => {
                        buf.push('\n');
                        current = next;
                    }
                    None => break,
                }
            }
            Zeroizing::new(unescape_double(&buf))
        } else if let Some(rest) = raw.strip_prefix('\'') {
            let mut buf = Zeroizing::new(String::new());
            let mut current: &str = rest;
            loop {
                if let Some(end) = current.find('\'') {
                    buf.push_str(current.get(..end).unwrap_or_default());
                    break;
                }
                buf.push_str(current);
                match lines.next() {
                    Some(next) => {
                        buf.push('\n');
                        current = next;
                    }
                    None => break,
                }
            }
            buf
        } else {
            let comment_pos = raw.find(" #").into_iter().chain(raw.find("\t#")).min();
            let v = match comment_pos {
                Some(pos) => raw.get(..pos).unwrap_or_default(),
                None => raw,
            };
            Zeroizing::new(v.trim().to_string())
        };
        out.push(DotenvEntry {
            key: key.to_string(),
            value,
        });
    }
    out
}

fn find_unescaped_quote(s: &str) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            return Some(i);
        }
    }
    None
}

fn unescape_double(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_cores_match_any_alignment() {
        let secret = b"office-password-2024!";
        let cores = base64_cores(secret);
        for prefix in [&b""[..], b"u", b"us", b"user:", b"ab"] {
            let mut blob = prefix.to_vec();
            blob.extend_from_slice(secret);
            blob.extend_from_slice(b"@tail");
            let enc = base64::engine::general_purpose::STANDARD.encode(&blob);
            assert!(
                cores
                    .iter()
                    .any(|c| enc.as_bytes().windows(c.len()).any(|w| w == c.as_slice())),
                "prefix {prefix:?}"
            );
        }
    }

    #[test]
    fn dotenv_parsing() {
        let src = "# c\nexport DB_PASSWORD=\"multi\\nline\"\nexport\tTAB_KEY=val\t# tab comment\nAPI_KEY='single quoted'\nSINGLE_ML='line1\nline2'\nPLAIN=value # comment\nML=\"a\nb\"\nbad line\n";
        let entries = parse_dotenv(src);
        let get = |k: &str| {
            entries
                .iter()
                .find(|e| e.key == k)
                .map(|e| e.value.as_str().to_string())
        };
        assert_eq!(get("DB_PASSWORD").as_deref(), Some("multi\nline"));
        assert_eq!(get("TAB_KEY").as_deref(), Some("val"));
        assert_eq!(get("API_KEY").as_deref(), Some("single quoted"));
        assert_eq!(get("SINGLE_ML").as_deref(), Some("line1\nline2"));
        assert_eq!(get("PLAIN").as_deref(), Some("value"));
        assert_eq!(get("ML").as_deref(), Some("a\nb"));
        assert_eq!(entries.len(), 6);
    }

    #[test]
    fn env_name_classifier() {
        for n in [
            "STRIPE_SECRET",
            "GITHUB_TOKEN",
            "DB_PASSWORD",
            "AWS_SECRET_ACCESS_KEY",
            "DATABASE_URL",
            "REDIS_URL",
            "my_api_key",
            "GCP_CREDENTIALS",
        ] {
            assert!(is_secret_env_name(n), "{n}");
        }
        for n in ["PATH", "HOME", "LANG", "TERM", "EDITOR", "RUST_LOG"] {
            assert!(!is_secret_env_name(n), "{n}");
        }
    }

    #[test]
    fn uri_password_extraction() {
        assert_eq!(
            uri_password(b"postgres://app:s3cr3t-pa55word@db:5432/x"),
            Some(&b"s3cr3t-pa55word"[..])
        );
        assert_eq!(uri_password(b"https://example.com/x"), None);
    }
}
