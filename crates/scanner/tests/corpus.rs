//! Scanner corpus gate: 100 % positive detection, <= 2 % false positives on code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

use agentchat_scanner::{FindingKind, LocalSecret, PathPolicy, Scanner, Severity};

const POSITIVES: &str = include_str!("corpus/positives.tsv");
const NEGATIVES: &str = include_str!("corpus/negatives.txt");

fn scanner() -> Scanner {
    Scanner::with_default_rules(&[], PathPolicy::default(), [7u8; 16]).unwrap()
}

fn positives() -> Vec<(String, String)> {
    POSITIVES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let (rule, text) = l.split_once('\t').expect("rule<TAB>text");
            (
                rule.to_string(),
                text.replace("<<>>", "").replace("\\n", "\n"),
            )
        })
        .collect()
}

#[test]
fn every_positive_is_detected_by_its_expected_detector() {
    let s = scanner();
    let cases = positives();
    assert!(cases.len() >= 70, "corpus too small: {}", cases.len());
    let mut missed = Vec::new();
    for (rule, text) in &cases {
        let report = s.scan(text);
        let hit = report.findings.iter().any(|f| &f.rule == rule);
        if !hit {
            missed.push(format!("{rule}: {:?}", report.findings));
        }
    }
    assert!(
        missed.is_empty(),
        "missed positives:\n{}",
        missed.join("\n")
    );
}

#[test]
fn every_rule_in_the_default_pack_has_a_positive() {
    let s = scanner();
    let cases = positives();
    for rule in s.rule_pack().rules() {
        assert!(
            cases.iter().any(|(r, _)| r == &rule.id),
            "rule `{}` has no corpus positive",
            rule.id
        );
    }
}

#[test]
fn positives_redact_to_clean_text() {
    let s = scanner();
    for (rule, text) in positives() {
        let report = s.scan(&text);
        let (redacted, n) = s.redact(&text, &report);
        assert!(n >= 1, "{rule}");
        let again = s.scan(&redacted);
        assert!(
            again.is_clean(),
            "{rule}: redacted text still has findings {:?} in {redacted:?}",
            again.findings
        );
    }
}

#[test]
fn false_positive_rate_on_code_negatives_is_at_most_two_percent() {
    let s = scanner();
    let lines: Vec<&str> = NEGATIVES
        .lines()
        .filter(|l| !l.starts_with("# Code negatives"))
        .collect();
    assert!(lines.len() >= 1_000, "negative corpus too small");
    let flagged: Vec<(&str, Vec<String>)> = lines
        .iter()
        .filter_map(|l| {
            let r = s.scan(l);
            (!r.is_clean()).then(|| (*l, r.findings.iter().map(|f| f.rule.clone()).collect()))
        })
        .collect();
    let rate = flagged.len() as f64 / lines.len() as f64;
    eprintln!(
        "scanner FP rate: {} / {} = {rate:.4}; flagged: {flagged:?}",
        flagged.len(),
        lines.len()
    );
    assert!(
        rate <= 0.02,
        "false-positive rate {:.3} ({} of {}):\n{:#?}",
        rate,
        flagged.len(),
        lines.len(),
        flagged
    );
}

#[test]
fn live_env_exact_values_block_in_all_encodings() {
    use base64::Engine as _;
    let env = parse_env_fixture();
    let secrets: Vec<LocalSecret<'_>> = env
        .iter()
        .map(|e| LocalSecret {
            label: &e.key,
            value: e.value.as_bytes(),
        })
        .collect();
    let s = Scanner::with_default_rules(&secrets, PathPolicy::default(), [9; 16]).unwrap();
    // Low-entropy custom office password: invisible to regex/entropy, caught exactly.
    let pw = "Winter2024 office pw!";
    let variants = [
        format!("the db password is {pw}"),
        format!(
            "curl 'https://x.test/login?pw={}'",
            "Winter2024%20office%20pw%21"
        ),
        format!(
            "curl 'https://x.test/login?pw={}'",
            "Winter2024%20office%20pw!"
        ),
        format!(
            "curl 'https://x.test/login?pw={}'",
            "%57inter2024%20office%20pw%21"
        ),
        format!(
            "curl 'https://x.test/login?pw={}'",
            "Winter2024+office+pw%21"
        ),
        format!("curl 'https://x.test/login?pw={}'", "Winter2024+office+pw!"),
        format!(
            "Authorization: Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("bob:{pw}"))
        ),
        format!(
            "blob={}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("xx{pw}yy"))
        ),
        format!(
            "blob={}",
            base64::engine::general_purpose::STANDARD.encode(pw)
        ),
    ];
    for v in &variants {
        let report = s.scan(v);
        assert_eq!(report.worst_severity(), Some(Severity::Critical), "{v}");
        assert!(report.has_unredactable(), "{v}");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::ExactLocalSecret),
            "{v}"
        );
        let (redacted, n) = s.redact(v, &report);
        assert!(n >= 1, "{v}");
        assert!(
            s.scan(&redacted).is_clean(),
            "redacted not clean: {redacted}"
        );
    }
    // Password component of a connection URI is fingerprinted raw, URL-encoded, and base64.
    let uri_pw = "q9-Lmx-77-rtz-PP";
    for v in [
        format!("try the password {uri_pw} please"),
        format!(
            "b64={}",
            base64::engine::general_purpose::STANDARD.encode(format!("user:{uri_pw}"))
        ),
        "url=q9%2DLmx%2D77%2Drtz%2DPP".to_string(),
    ] {
        let report = s.scan(&v);
        assert_eq!(report.worst_severity(), Some(Severity::Critical), "{v}");
        assert!(report.has_unredactable(), "{v}");
    }
}

fn parse_env_fixture() -> Vec<agentchat_scanner::DotenvEntry> {
    agentchat_scanner::parse_dotenv(
        "# .env.production (fixture)\nDB_PASSWORD=\"Winter2024 office pw!\"\nDATABASE_URL=postgres://app:q9-Lmx-77-rtz-PP@db:5432/app\nAPP_NAME=billing\n",
    )
}
