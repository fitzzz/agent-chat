//! Linear-time pattern pack engine shared by the outbound secret rule pack
//! (`rules/secrets.toml`) and the inbound policy tripwires (`agentchat-policy`).
//!
//! Every rule is compiled with the Rust `regex` crate (finite automata: matching is
//! guaranteed `O(m * n)`; backreferences and look-around are rejected by the parser) and
//! with explicit program-size and nesting limits. A single case-insensitive Aho-Corasick
//! automaton over all rule keywords acts as a prefilter so that a rule's regex only runs
//! when one of its keywords occurs in the haystack.

use core::ops::Range;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;

use crate::{RulePackError, Severity, entropy::shannon_entropy};

/// Hard cap on a single rule's source length.
pub const MAX_PATTERN_LEN: usize = 2_048;
/// Hard cap on a compiled rule program (bytes).
pub const MAX_COMPILED_SIZE: usize = 1 << 21;
/// Hard cap on regex nesting depth.
pub const MAX_NEST_DEPTH: u32 = 32;
/// Hard cap on the number of rules in one pack.
pub const MAX_RULES: usize = 512;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPack {
    version: u32,
    #[serde(default, rename = "rule")]
    rules: Vec<RawRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    #[serde(default)]
    description: String,
    regex: String,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    severity: Option<Severity>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    secret_group: Option<usize>,
    #[serde(default)]
    min_entropy: Option<f64>,
    #[serde(default)]
    require_alnum: bool,
    #[serde(default)]
    stopwords: Vec<String>,
}

/// One compiled rule of a [`PatternPack`].
#[derive(Debug, Clone)]
pub struct PatternRule {
    pub id: String,
    pub description: String,
    pub severity: Severity,
    /// Free-form classification tag (policy tripwires use it as the risk-chip id).
    pub tag: Option<String>,
    regex: Regex,
    has_keywords: bool,
    secret_group: Option<usize>,
    min_entropy: Option<f64>,
    require_alnum: bool,
    stopwords: Vec<String>,
}

/// A rule hit: index of the rule in the pack and the byte span of the secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatternHit {
    pub rule: usize,
    pub span: Range<usize>,
}

/// Compiled, immutable, linear-time pattern pack.
#[derive(Debug, Clone)]
pub struct PatternPack {
    rules: Vec<PatternRule>,
    prefilter: Option<AhoCorasick>,
    /// Keyword pattern index -> rule index.
    keyword_owner: Vec<usize>,
}

impl PatternPack {
    /// Parses and compiles a TOML rule pack, rejecting anything outside the linear-time
    /// safety envelope (oversized/over-nested patterns, unknown fields, duplicate ids).
    pub fn from_toml(src: &str) -> Result<Self, RulePackError> {
        let raw: RawPack =
            toml::from_str(src).map_err(|err| RulePackError::InvalidToml(err.to_string()))?;
        if raw.version != 1 {
            return Err(RulePackError::InvalidToml(format!(
                "unsupported rule pack version {}",
                raw.version
            )));
        }
        if raw.rules.len() > MAX_RULES {
            return Err(RulePackError::InvalidToml(format!(
                "rule pack has {} rules (max {MAX_RULES})",
                raw.rules.len()
            )));
        }
        let mut rules = Vec::with_capacity(raw.rules.len());
        let mut keywords: Vec<String> = Vec::new();
        let mut keyword_owner = Vec::new();
        let mut seen_ids = std::collections::BTreeSet::new();
        for (idx, rule) in raw.rules.into_iter().enumerate() {
            if rule.id.is_empty() || !seen_ids.insert(rule.id.clone()) {
                return Err(RulePackError::InvalidToml(format!(
                    "rule #{idx} has an empty or duplicate id `{}`",
                    rule.id
                )));
            }
            let regex = compile_linear(&rule.id, &rule.regex)?;
            if let Some(group) = rule.secret_group
                && group >= regex.captures_len()
            {
                return Err(RulePackError::InvalidRegex {
                    rule: rule.id,
                    message: format!("secret_group {group} does not exist"),
                });
            }
            for kw in &rule.keywords {
                if kw.is_empty() {
                    return Err(RulePackError::InvalidToml(format!(
                        "rule `{}` has an empty keyword",
                        rule.id
                    )));
                }
                keywords.push(kw.clone());
                keyword_owner.push(idx);
            }
            rules.push(PatternRule {
                description: rule.description,
                severity: rule.severity.unwrap_or(Severity::High),
                tag: rule.tag,
                regex,
                has_keywords: !rule.keywords.is_empty(),
                secret_group: rule.secret_group,
                min_entropy: rule.min_entropy,
                require_alnum: rule.require_alnum,
                stopwords: rule
                    .stopwords
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
                id: rule.id,
            });
        }
        let prefilter = if keywords.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::Standard)
                    .build(&keywords)
                    .map_err(|err| RulePackError::InvalidToml(err.to_string()))?,
            )
        };
        Ok(Self {
            rules,
            prefilter,
            keyword_owner,
        })
    }

    #[must_use]
    pub fn rules(&self) -> &[PatternRule] {
        &self.rules
    }

    #[must_use]
    pub fn rule(&self, idx: usize) -> Option<&PatternRule> {
        self.rules.get(idx)
    }

    /// Indices of rules whose prefilter keywords occur in `text` (plus keyword-less rules).
    fn candidates(&self, text: &str) -> Vec<bool> {
        let mut active: Vec<bool> = self.rules.iter().map(|r| !r.has_keywords).collect();
        if let Some(ac) = &self.prefilter {
            for m in ac.find_overlapping_iter(text) {
                if let Some(&owner) = self.keyword_owner.get(m.pattern().as_usize())
                    && let Some(slot) = active.get_mut(owner)
                {
                    *slot = true;
                }
            }
        }
        active
    }

    /// Runs every candidate rule and returns validated hits in rule order.
    #[must_use]
    pub fn find_all(&self, text: &str) -> Vec<PatternHit> {
        let active = self.candidates(text);
        let mut hits = Vec::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            if !active.get(idx).copied().unwrap_or(false) {
                continue;
            }
            for caps in rule.regex.captures_iter(text) {
                let m = match rule.secret_group {
                    Some(g) => caps.get(g),
                    None => caps.get(0),
                };
                let Some(m) = m else { continue };
                if rule.accepts(m.as_str()) {
                    hits.push(PatternHit {
                        rule: idx,
                        span: m.range(),
                    });
                }
            }
        }
        hits
    }

    /// Returns `true` if any rule matches (short-circuits).
    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        let active = self.candidates(text);
        self.rules.iter().enumerate().any(|(idx, rule)| {
            active.get(idx).copied().unwrap_or(false)
                && rule.regex.captures_iter(text).any(|caps| {
                    let m = match rule.secret_group {
                        Some(g) => caps.get(g),
                        None => caps.get(0),
                    };
                    m.is_some_and(|m| rule.accepts(m.as_str()))
                })
        })
    }
}

impl PatternRule {
    fn accepts(&self, secret: &str) -> bool {
        if secret.is_empty() {
            return false;
        }
        if !self.stopwords.is_empty() {
            let lower = secret.to_ascii_lowercase();
            if self.stopwords.iter().any(|w| lower.contains(w.as_str())) {
                return false;
            }
        }
        if self.require_alnum
            && !(secret.bytes().any(|b| b.is_ascii_digit())
                && secret.bytes().any(|b| b.is_ascii_alphabetic()))
        {
            return false;
        }
        if let Some(min) = self.min_entropy
            && shannon_entropy(secret.as_bytes()) < min
        {
            return false;
        }
        true
    }
}

fn compile_linear(id: &str, pattern: &str) -> Result<Regex, RulePackError> {
    if pattern.is_empty() || pattern.len() > MAX_PATTERN_LEN {
        return Err(RulePackError::InvalidRegex {
            rule: id.to_string(),
            message: format!("pattern length must be 1..={MAX_PATTERN_LEN}"),
        });
    }
    RegexBuilder::new(pattern)
        .size_limit(MAX_COMPILED_SIZE)
        .dfa_size_limit(MAX_COMPILED_SIZE)
        .nest_limit(MAX_NEST_DEPTH)
        .build()
        .map_err(|err| RulePackError::InvalidRegex {
            rule: id.to_string(),
            message: err.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_linear_constructs_and_bad_schema() {
        let backref = "version = 1\n[[rule]]\nid = \"x\"\nregex = '''(a)\\1'''\n";
        assert!(matches!(
            PatternPack::from_toml(backref),
            Err(RulePackError::InvalidRegex { .. })
        ));
        let lookahead = "version = 1\n[[rule]]\nid = \"x\"\nregex = '''a(?=b)'''\n";
        assert!(matches!(
            PatternPack::from_toml(lookahead),
            Err(RulePackError::InvalidRegex { .. })
        ));
        let huge = "version = 1\n[[rule]]\nid = \"x\"\nregex = '''(\\w{1000}){1000}'''\n";
        assert!(matches!(
            PatternPack::from_toml(huge),
            Err(RulePackError::InvalidRegex { .. })
        ));
        let dup =
            "version = 1\n[[rule]]\nid = \"x\"\nregex = 'a'\n[[rule]]\nid = \"x\"\nregex = 'b'\n";
        assert!(PatternPack::from_toml(dup).is_err());
        let unknown = "version = 1\n[[rule]]\nid = \"x\"\nregex = 'a'\nbogus = 1\n";
        assert!(PatternPack::from_toml(unknown).is_err());
        let bad_group = "version = 1\n[[rule]]\nid = \"x\"\nregex = 'a'\nsecret_group = 2\n";
        assert!(PatternPack::from_toml(bad_group).is_err());
        assert!(PatternPack::from_toml("version = 2\n").is_err());
    }

    #[test]
    fn prefilter_gates_rules_and_validators_apply() {
        let src = r#"
version = 1
[[rule]]
id = "kw"
regex = '''tok_([a-z0-9]{8})'''
keywords = ["TOK_"]
secret_group = 1
require_alnum = true
stopwords = ["aaaa"]
"#;
        let pack = PatternPack::from_toml(src).unwrap();
        assert_eq!(pack.find_all("x tok_ab12cd34 y").len(), 1);
        assert_eq!(pack.find_all("x tok_abcdefgh y").len(), 0, "require_alnum");
        assert_eq!(pack.find_all("x tok_aaaa1234 y").len(), 0, "stopword");
        assert!(pack.is_match("tok_zz99zz99"));
        assert!(
            !pack.is_match("TOK_zz99zz99"),
            "regex itself stays case-sensitive"
        );
        assert!(!pack.is_match("nothing here"));
    }
}
