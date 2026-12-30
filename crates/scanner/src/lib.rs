#![forbid(unsafe_code)]

//! Ring-0 deterministic outbound DLP & git-tracked path scanner (WP-1).
//!
//! Five detectors run on every outbound `ask`, `reply`, `publish_note`, and every
//! `RepoReader` excerpt before it reaches a model prompt or the wire:
//!
//! 1. **Known-format rule pack** (`rules/secrets.toml`, gitleaks-derived, MIT): an
//!    Aho-Corasick keyword prefilter gating linear-time `regex` rules ([`PatternPack`]).
//! 2. **PEM / OpenSSH / PGP / PuTTY private-key blocks** (`Severity::Critical`).
//! 3. **Shannon-entropy tokens** (hex & base64/base62, `>= 24` chars, Git object ids
//!    exempt) (`Severity::Low`).
//! 4. **Live-environment exact values** (raw, URL-encoded, base64 at any alignment) held
//!    in `Zeroizing` memory and matched with Aho-Corasick (`Severity::Critical`).
//! 5. **Path fence**: git-tracked + shared-root containment + hard deny globs
//!    ([`Scanner::check_path`]).
//!
//! The crate performs zero I/O; the platform layer reads env vars and `.env*` files and
//! passes their values in as [`LocalSecret`]s (see [`parse_dotenv`],
//! [`is_secret_env_name`]).

mod entropy;
mod exact;
pub mod media;
mod pack;
mod paths;

use core::ops::Range;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

pub use entropy::{high_entropy_spans, shannon_entropy};
pub use exact::{DotenvEntry, Encoding, is_secret_env_name, parse_dotenv};
pub use media::{
    BlockedMediaReason, DEFAULT_BLOCK_OFFICE_MACROS, PdfFlags, Sniffed, ViewExt, image_dims,
    scan_pdf_flags, sniff_bytes, sniff_bytes_with_policy,
};
pub use pack::{PatternHit, PatternPack, PatternRule};
pub use paths::{DEFAULT_DENY_GLOBS, PathCandidate, PathDenied};

/// Minimum length of a local secret value that is fingerprinted (mirrors
/// `agentchat_policy::Limits::min_secret_fingerprint_len`; see `docs/rules/limits.md`).
pub const MIN_SECRET_LEN: usize = 12;

/// Placeholder written in place of every redacted span.
pub const REDACTION_MARKER: &str = "[REDACTED]";

/// Maximum bytes a single PEM block span may cover when no END marker is present.
const PEM_UNTERMINATED_SPAN: usize = 16_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    High,
    Critical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    KnownFormat,
    PrivateKeyBlock,
    HighEntropy,
    ExactLocalSecret,
    ForbiddenPath,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub kind: FindingKind,
    pub severity: Severity,
    pub span: Range<usize>,
    /// Salted fingerprint of matched span; NEVER stores raw secret bytes.
    pub fingerprint: [u8; 8],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanReport {
    pub findings: Vec<Finding>,
}

impl ScanReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    #[must_use]
    pub fn worst_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    /// `true` when any finding must never leave the device, even after redaction
    /// (exact local secrets and private-key blocks).
    #[must_use]
    pub fn has_unredactable(&self) -> bool {
        self.findings.iter().any(|f| {
            matches!(
                f.kind,
                FindingKind::ExactLocalSecret | FindingKind::PrivateKeyBlock
            )
        })
    }
}

#[derive(Clone, Copy)]
pub struct LocalSecret<'a> {
    pub label: &'a str,
    pub value: &'a [u8],
}

impl core::fmt::Debug for LocalSecret<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LocalSecret")
            .field("label", &self.label)
            .field("value_len", &self.value.len())
            .finish()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathPolicy {
    /// Repository-relative roots that may be read. Empty = nothing is shared
    /// (fail-closed); `"."` shares the whole repository.
    pub shared_roots: Vec<String>,
    /// Extra deny globs (e.g. `RepoPolicy.extra_denied_globs`), added to
    /// [`DEFAULT_DENY_GLOBS`].
    pub deny_globs: Vec<String>,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum RulePackError {
    #[error("invalid rule pack TOML: {0}")]
    InvalidToml(String),
    #[error("invalid regex in rule `{rule}`: {message}")]
    InvalidRegex { rule: String, message: String },
    #[error("invalid path glob `{glob}`: {message}")]
    InvalidGlob { glob: String, message: String },
}

#[derive(Debug)]
pub struct Scanner {
    salt: [u8; 16],
    pack: PatternPack,
    pem_begin: Regex,
    pem_end: Regex,
    exact: exact::ExactIndex,
    fence: paths::PathFence,
}

impl Scanner {
    /// The embedded, gitleaks-derived known-format rule pack.
    #[must_use]
    pub const fn default_rules_toml() -> &'static str {
        include_str!("../rules/secrets.toml")
    }

    /// Builds a scanner from an explicit rule pack, local secret values, and path policy.
    pub fn new(
        rule_pack_toml: &str,
        secrets: &[LocalSecret<'_>],
        paths: PathPolicy,
        salt: [u8; 16],
    ) -> Result<Self, RulePackError> {
        let pack = PatternPack::from_toml(rule_pack_toml)?;
        let pem_begin = Regex::new(
            r"-----BEGIN[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File-[0-9]+:",
        )
        .map_err(|err| RulePackError::InvalidRegex {
            rule: "pem-private-key".to_string(),
            message: err.to_string(),
        })?;
        let pem_end =
            Regex::new(r"-----END[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----|Private-MAC: [0-9a-fA-F]+")
                .map_err(|err| RulePackError::InvalidRegex {
                    rule: "pem-private-key".to_string(),
                    message: err.to_string(),
                })?;
        let exact = exact::ExactIndex::build(secrets, MIN_SECRET_LEN)?;
        let fence = paths::PathFence::new(&paths.shared_roots, &paths.deny_globs)?;
        Ok(Self {
            salt,
            pack,
            pem_begin,
            pem_end,
            exact,
            fence,
        })
    }

    /// Builds a scanner using [`Scanner::default_rules_toml`].
    pub fn with_default_rules(
        secrets: &[LocalSecret<'_>],
        paths: PathPolicy,
        salt: [u8; 16],
    ) -> Result<Self, RulePackError> {
        Self::new(Self::default_rules_toml(), secrets, paths, salt)
    }

    /// Number of indexed local secret values.
    #[must_use]
    pub fn local_secret_count(&self) -> usize {
        self.exact.secret_count()
    }

    /// The compiled known-format rule pack.
    #[must_use]
    pub fn rule_pack(&self) -> &PatternPack {
        &self.pack
    }

    /// Runs all text detectors. Findings are sorted by span start; raw secret bytes are
    /// never stored (only salted 8-byte fingerprints).
    #[must_use]
    pub fn scan(&self, text: &str) -> ScanReport {
        let mut findings: Vec<Finding> = Vec::new();

        // (2) Private-key blocks.
        let mut cursor = 0usize;
        while let Some(begin) = text.get(cursor..).and_then(|t| self.pem_begin.find(t)) {
            let start = cursor + begin.start();
            let after = cursor + begin.end();
            let end = text
                .get(after..)
                .and_then(|t| self.pem_end.find(t))
                .map_or_else(
                    || floor_char_boundary(text, after.saturating_add(PEM_UNTERMINATED_SPAN)),
                    |m| after + m.end(),
                );
            findings.push(self.finding(
                "pem-private-key",
                FindingKind::PrivateKeyBlock,
                Severity::Critical,
                text,
                start..end,
            ));
            cursor = end.max(after);
        }

        // (1) Known formats.
        for hit in self.pack.find_all(text) {
            if let Some(rule) = self.pack.rule(hit.rule) {
                findings.push(self.finding(
                    &rule.id,
                    FindingKind::KnownFormat,
                    rule.severity,
                    text,
                    hit.span,
                ));
            }
        }

        // (4) Exact local values.
        for hit in self.exact.find(text) {
            let span = widen_to_char_boundaries(text, hit.start..hit.end);
            let rule = format!(
                "local_secret:{}:{}",
                self.exact.label(hit.secret),
                hit.encoding.as_str()
            );
            findings.push(self.finding(
                &rule,
                FindingKind::ExactLocalSecret,
                Severity::Critical,
                text,
                span,
            ));
        }

        // (3) Entropy tokens not already covered.
        for span in high_entropy_spans(text) {
            let covered = findings
                .iter()
                .any(|f| f.span.start < span.end && span.start < f.span.end);
            if !covered {
                findings.push(self.finding(
                    "high-entropy-token",
                    FindingKind::HighEntropy,
                    Severity::Low,
                    text,
                    span,
                ));
            }
        }

        findings.sort_by(|a, b| {
            a.span
                .start
                .cmp(&b.span.start)
                .then(b.severity.cmp(&a.severity))
                .then(a.rule.cmp(&b.rule))
        });
        findings.dedup_by(|a, b| a.rule == b.rule && a.span == b.span);
        ScanReport { findings }
    }

    /// Legacy string-error path check for an un-symlinked, repository-relative path.
    pub fn scan_path(&self, rel_path: &str, is_git_tracked: bool) -> Result<(), String> {
        self.check_path(&PathCandidate {
            requested: rel_path,
            resolved: None,
            is_git_tracked,
        })
        .map(|_| ())
        .map_err(|denied| denied.as_str().to_string())
    }

    /// Full path-fence decision; returns the normalized repository-relative path.
    pub fn check_path(&self, candidate: &PathCandidate<'_>) -> Result<String, PathDenied> {
        self.fence.check(candidate)
    }

    /// Syntactic deny-glob check (no tracking/containment), used for outbound citations.
    #[must_use]
    pub fn path_is_denied(&self, path: &str) -> bool {
        self.fence.is_denied(path)
    }

    /// Replaces every finding span (overlaps merged) with [`REDACTION_MARKER`].
    /// Returns the redacted text and the number of merged spans removed.
    #[must_use]
    pub fn redact(&self, text: &str, report: &ScanReport) -> (String, u32) {
        let mut spans: Vec<Range<usize>> = report
            .findings
            .iter()
            .filter(|f| f.span.start < f.span.end && f.span.end <= text.len())
            .map(|f| widen_to_char_boundaries(text, f.span.clone()))
            .collect();
        if spans.is_empty() {
            return (text.to_string(), 0);
        }
        spans.sort_by_key(|r| r.start);
        let mut merged: Vec<Range<usize>> = Vec::with_capacity(spans.len());
        for span in spans {
            match merged.last_mut() {
                Some(last) if span.start <= last.end => last.end = last.end.max(span.end),
                _ => merged.push(span),
            }
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for span in &merged {
            out.push_str(text.get(cursor..span.start).unwrap_or_default());
            out.push_str(REDACTION_MARKER);
            cursor = span.end;
        }
        out.push_str(text.get(cursor..).unwrap_or_default());
        (out, u32::try_from(merged.len()).unwrap_or(u32::MAX))
    }

    fn finding(
        &self,
        rule: &str,
        kind: FindingKind,
        severity: Severity,
        text: &str,
        span: Range<usize>,
    ) -> Finding {
        let bytes = text.as_bytes().get(span.clone()).unwrap_or_default();
        Finding {
            rule: rule.to_string(),
            kind,
            severity,
            fingerprint: self.fingerprint(bytes),
            span,
        }
    }

    fn fingerprint(&self, bytes: &[u8]) -> [u8; 8] {
        let mut hasher = Sha256::new();
        hasher.update(b"agentchat/v1/scanner-fingerprint");
        hasher.update(self.salt);
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut out = [0u8; 8];
        for (dst, src) in out.iter_mut().zip(digest.iter()) {
            *dst = *src;
        }
        out
    }
}

fn floor_char_boundary(text: &str, idx: usize) -> usize {
    let mut i = idx.min(text.len());
    while i > 0 && !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn widen_to_char_boundaries(text: &str, span: Range<usize>) -> Range<usize> {
    let mut start = span.start.min(text.len());
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = span.end.min(text.len());
    while end < text.len() && !text.is_char_boundary(end) {
        end += 1;
    }
    start..end
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scanner(secrets: &[LocalSecret<'_>]) -> Scanner {
        Scanner::with_default_rules(
            secrets,
            PathPolicy {
                shared_roots: vec!["src".to_string()],
                deny_globs: vec![],
            },
            [1u8; 16],
        )
        .unwrap()
    }

    #[test]
    fn default_pack_loads() {
        let s = scanner(&[]);
        assert!(s.rule_pack().rules().len() >= 30);
    }

    #[test]
    fn exact_secret_raw_url_base64_are_critical() {
        let secret = b"super secret/office+password";
        let s = scanner(&[LocalSecret {
            label: "DB_PASS",
            value: secret,
        }]);
        assert_eq!(s.local_secret_count(), 1);
        let raw = s.scan("use super secret/office+password here");
        assert_eq!(raw.worst_severity(), Some(Severity::Critical));
        assert!(raw.has_unredactable());
        let url = s.scan("https://x.test/?p=super%20secret%2Foffice%2Bpassword&q=1");
        assert_eq!(url.worst_severity(), Some(Severity::Critical));
        let form = s.scan("p=super+secret%2foffice%2bpassword");
        assert_eq!(form.worst_severity(), Some(Severity::Critical));
        use base64::Engine as _;
        let b64 =
            base64::engine::general_purpose::STANDARD.encode(b"admin:super secret/office+password");
        let rep = s.scan(&format!("Authorization: Basic {b64}"));
        assert_eq!(rep.worst_severity(), Some(Severity::Critical));
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule == "local_secret:DB_PASS:base64")
        );
        let short = scanner(&[LocalSecret {
            label: "PIN",
            value: b"1234",
        }]);
        assert_eq!(short.local_secret_count(), 0);
    }

    #[test]
    fn pem_blocks_terminated_and_truncated() {
        let s = scanner(&[]);
        let text = "a\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\nz";
        let rep = s.scan(text);
        let f = rep
            .findings
            .iter()
            .find(|f| f.kind == FindingKind::PrivateKeyBlock)
            .unwrap();
        assert!(text[f.span.clone()].ends_with("-----END OPENSSH PRIVATE KEY-----"));
        let trunc = s.scan("-----BEGIN RSA PRIVATE KEY-----\nMIIEow");
        assert_eq!(trunc.worst_severity(), Some(Severity::Critical));
        let (red, n) = s.redact(text, &rep);
        assert_eq!(n, 1);
        assert_eq!(red, "a\n[REDACTED]\nz");
    }

    #[test]
    fn redact_merges_overlaps_and_is_rescan_clean() {
        let s = scanner(&[LocalSecret {
            label: "K",
            value: b"abcdefghijklmnop",
        }]);
        let report = ScanReport {
            findings: vec![
                Finding {
                    rule: "a".into(),
                    kind: FindingKind::KnownFormat,
                    severity: Severity::High,
                    span: 0..10,
                    fingerprint: [0; 8],
                },
                Finding {
                    rule: "b".into(),
                    kind: FindingKind::KnownFormat,
                    severity: Severity::High,
                    span: 5..20,
                    fingerprint: [0; 8],
                },
            ],
        };
        let text = "0123456789abcdefghijXYZ";
        let (out, n) = s.redact(text, &report);
        assert_eq!(out, "[REDACTED]XYZ");
        assert_eq!(n, 1);
        let text2 = "key abcdefghijklmnop end";
        let rep2 = s.scan(text2);
        let (out2, _) = s.redact(text2, &rep2);
        assert!(s.scan(&out2).is_clean());
    }

    #[test]
    fn fingerprints_are_salted_and_never_raw() {
        let a = Scanner::with_default_rules(&[], PathPolicy::default(), [1; 16]).unwrap();
        let b = Scanner::with_default_rules(&[], PathPolicy::default(), [2; 16]).unwrap();
        let t = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----";
        let fa = a.scan(t).findings[0].fingerprint;
        let fb = b.scan(t).findings[0].fingerprint;
        assert_ne!(fa, fb);
        let dbg = format!("{:?}", a.scan(t));
        assert!(!dbg.contains("AAAA"));
    }

    #[test]
    fn legacy_scan_path() {
        let s = scanner(&[]);
        assert!(s.scan_path("src/lib.rs", true).is_ok());
        assert!(s.scan_path("src/.env.production", true).is_err());
        assert!(s.scan_path("../etc/passwd", true).is_err());
        assert!(s.scan_path("src/lib.rs", false).is_err());
        assert!(s.path_is_denied(".env.production"));
        assert!(s.path_is_denied("../x"));
        assert!(!s.path_is_denied("src/lib.rs"));
    }
}
