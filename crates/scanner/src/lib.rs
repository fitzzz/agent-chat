#![forbid(unsafe_code)]

//! Ring-0 deterministic outbound DLP & git-tracked path scanner (WP-0 compile baseline;
//! WP-1 adds the complete gitleaks-derived rule pack, entropy engine, exact-value
//! URL/base64 live-env fingerprinting, and corpus verification).

use core::ops::Range;

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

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
    pub shared_roots: Vec<String>,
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
    paths: PathPolicy,
    deny_set: GlobSet,
    exact_secrets: Vec<(String, Zeroizing<Vec<u8>>)>,
}

impl Scanner {
    /// Minimal WP-0 baseline rule pack (WP-1 replaces with full `rules/secrets.toml`).
    #[must_use]
    pub const fn default_rules_toml() -> &'static str {
        ""
    }

    pub fn new(
        _rule_pack_toml: &str,
        secrets: &[LocalSecret<'_>],
        paths: PathPolicy,
        salt: [u8; 16],
    ) -> Result<Self, RulePackError> {
        let mut builder = GlobSetBuilder::new();
        for pat in &paths.deny_globs {
            let glob = Glob::new(pat).map_err(|err| RulePackError::InvalidGlob {
                glob: pat.clone(),
                message: err.to_string(),
            })?;
            builder.add(glob);
        }
        let deny_set = builder.build().map_err(|err| RulePackError::InvalidGlob {
            glob: "<set>".to_string(),
            message: err.to_string(),
        })?;
        let exact_secrets = secrets
            .iter()
            .filter(|s| s.value.len() >= 12)
            .map(|s| (s.label.to_string(), Zeroizing::new(s.value.to_vec())))
            .collect();
        Ok(Self {
            salt,
            paths,
            deny_set,
            exact_secrets,
        })
    }

    #[must_use]
    pub fn scan(&self, text: &str) -> ScanReport {
        let mut findings = Vec::new();
        if let Some(start) = text.find("-----BEGIN ")
            && let Some(end_rel) = text[start..].find("PRIVATE KEY-----")
        {
            let end = start + end_rel + "PRIVATE KEY-----".len();
            findings.push(Finding {
                rule: "pem_private_key".to_string(),
                kind: FindingKind::PrivateKeyBlock,
                severity: Severity::Critical,
                span: start..end,
                fingerprint: self.fingerprint(&text.as_bytes()[start..end]),
            });
        }
        for (label, secret) in &self.exact_secrets {
            if let Ok(secret_str) = core::str::from_utf8(secret.as_slice())
                && let Some(pos) = text.find(secret_str)
            {
                let span = pos..(pos + secret_str.len());
                findings.push(Finding {
                    rule: format!("local_secret:{label}"),
                    kind: FindingKind::ExactLocalSecret,
                    severity: Severity::Critical,
                    span,
                    fingerprint: self.fingerprint(secret.as_slice()),
                });
            }
        }
        ScanReport { findings }
    }

    pub fn scan_path(&self, rel_path: &str, is_git_tracked: bool) -> Result<(), String> {
        if !is_git_tracked {
            return Err("path is not git-tracked".to_string());
        }
        if rel_path.starts_with('/')
            || rel_path.starts_with('\\')
            || rel_path.contains("..")
            || rel_path.contains('\0')
        {
            return Err("path escapes shared root".to_string());
        }
        if self.deny_set.is_match(rel_path) {
            return Err(format!("path denied by policy: {rel_path}"));
        }
        if !self.paths.shared_roots.is_empty()
            && !self
                .paths
                .shared_roots
                .iter()
                .any(|root| rel_path == root || rel_path.starts_with(&format!("{root}/")))
        {
            return Err("path is outside shared_roots".to_string());
        }
        Ok(())
    }

    #[must_use]
    pub fn redact(&self, text: &str, report: &ScanReport) -> (String, u32) {
        if report.findings.is_empty() {
            return (text.to_string(), 0);
        }
        let mut spans: Vec<Range<usize>> = report.findings.iter().map(|f| f.span.clone()).collect();
        spans.sort_by_key(|r| r.start);
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        let mut count = 0u32;
        for span in spans {
            if span.start >= cursor
                && span.end <= text.len()
                && text.is_char_boundary(span.start)
                && text.is_char_boundary(span.end)
            {
                out.push_str(&text[cursor..span.start]);
                out.push_str("[REDACTED]");
                cursor = span.end;
                count = count.saturating_add(1);
            }
        }
        out.push_str(&text[cursor..]);
        (out, count)
    }

    fn fingerprint(&self, bytes: &[u8]) -> [u8; 8] {
        let mut hasher = Sha256::new();
        hasher.update(self.salt);
        hasher.update(bytes);
        let digest = hasher.finalize();
        let mut out = [0u8; 8];
        out.copy_from_slice(&digest[..8]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_scanner_detects_exact_secret_and_forbidden_path() {
        let secret = b"super-secret-office-password";
        let scanner = Scanner::new(
            Scanner::default_rules_toml(),
            &[LocalSecret {
                label: "DB_PASS",
                value: secret,
            }],
            PathPolicy {
                shared_roots: vec!["src".to_string()],
                deny_globs: vec!["**/.env*".to_string()],
            },
            [1u8; 16],
        )
        .unwrap();

        let report = scanner.scan("use super-secret-office-password here");
        assert_eq!(report.worst_severity(), Some(Severity::Critical));
        assert!(scanner.scan_path("src/lib.rs", true).is_ok());
        assert!(scanner.scan_path("src/.env.production", true).is_err());
        assert!(scanner.scan_path("../etc/passwd", true).is_err());
    }
}
