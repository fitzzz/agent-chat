//! Golden contract: every scenario in `agentchat_presenter::fixtures` must render byte-identical
//! JSON to the committed `contracts/fixtures/view/<name>.json`.
//!
//! Regenerate after an intentional copy or reducer change with:
//! `AGENTCHAT_UPDATE_VIEW_FIXTURES=1 cargo nextest run -p agentchat-presenter --test golden`

#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "golden test helpers fail loudly on broken fixtures"
)]

use std::path::PathBuf;

use agentchat_presenter::copy::looks_like_raw_id;
use agentchat_presenter::fixtures::scenarios;
use agentchat_viewmodel::{ActionToken, ScreenState, ViewSnapshot};
use serde_json::Value;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts/fixtures/view")
}

fn render_json(snapshot: &ViewSnapshot) -> String {
    let mut text = serde_json::to_string_pretty(snapshot).expect("snapshot serializes");
    text.push('\n');
    text
}

#[test]
fn committed_fixtures_match_presenter_output() {
    let dir = fixture_dir();
    let update = std::env::var("AGENTCHAT_UPDATE_VIEW_FIXTURES").is_ok_and(|v| v == "1");
    let mut mismatched = Vec::new();
    for scenario in scenarios() {
        let path = dir.join(format!("{}.json", scenario.name));
        let rendered = render_json(&scenario.render());
        if update {
            std::fs::create_dir_all(&dir).expect("create fixture dir");
            std::fs::write(&path, &rendered).expect("write fixture");
            continue;
        }
        let committed = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing fixture {}: {e}", path.display()));
        if committed != rendered {
            mismatched.push(scenario.name);
        }
    }
    assert!(
        mismatched.is_empty(),
        "view fixtures drifted from presenter output: {mismatched:?} \
         (rerun with AGENTCHAT_UPDATE_VIEW_FIXTURES=1 if the change is intentional)"
    );
}

#[test]
fn fixture_directory_holds_exactly_the_seventeen_scenarios() {
    let mut on_disk: Vec<String> = std::fs::read_dir(fixture_dir())
        .expect("fixture dir exists")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".json"))
        .collect();
    on_disk.sort();
    let mut expected: Vec<String> = scenarios()
        .iter()
        .map(|s| format!("{}.json", s.name))
        .collect();
    expected.sort();
    assert_eq!(on_disk.len(), 17);
    assert_eq!(on_disk, expected);
}

#[test]
fn fixtures_round_trip_through_the_view_contract() {
    for scenario in scenarios() {
        let path = fixture_dir().join(format!("{}.json", scenario.name));
        let text = std::fs::read_to_string(&path).expect("fixture readable");
        let parsed: ViewSnapshot = serde_json::from_str(&text).expect("fixture parses");
        assert_eq!(parsed, scenario.render(), "{}", scenario.name);
        assert_eq!(parsed.v, agentchat_viewmodel::VIEW_CONTRACT_VERSION);
    }
}

/// Fields that legitimately carry machine identifiers or opaque values (never shown as copy).
const OPAQUE_FIELDS: &[&str] = &[
    "hold",
    "session",
    "token",
    "accept_token",
    "decline_token",
    "request_id",
    "key",
    "share_url",
    "url",
    "server",
    "default_url",
    "code",
    "device_fp",
];

fn collect_copy(value: &Value, field: Option<&str>, out: &mut Vec<String>) {
    match value {
        Value::String(s) if field.is_none_or(|f| !OPAQUE_FIELDS.contains(&f)) => {
            out.push(s.clone());
        }
        Value::Array(items) => items.iter().for_each(|v| collect_copy(v, field, out)),
        Value::Object(map) => map
            .iter()
            .for_each(|(k, v)| collect_copy(v, Some(k.as_str()), out)),
        _ => {}
    }
}

#[test]
fn fixtures_contain_zero_raw_identifiers_in_copy() {
    for scenario in scenarios() {
        let value = serde_json::to_value(scenario.render()).expect("to value");
        let mut copy = Vec::new();
        collect_copy(&value, None, &mut copy);
        for text in copy {
            for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
                assert!(
                    !looks_like_raw_id(word),
                    "{}: raw identifier `{word}` in copy `{text}`",
                    scenario.name
                );
            }
        }
    }
}

#[test]
fn fixture_tokens_resolve_only_at_their_revision() {
    for scenario in scenarios() {
        let mut presenter = scenario.presenter();
        let snapshot = presenter.snapshot(scenario.screen);
        let tokens: Vec<ActionToken> = match &snapshot.state {
            ScreenState::Tray(t) => t
                .actions
                .iter()
                .map(|a| a.token.clone())
                .chain(
                    t.waiting
                        .iter()
                        .flat_map(|c| c.choices.iter().map(|b| b.token.clone())),
                )
                .chain(
                    t.setting_requests
                        .iter()
                        .flat_map(|s| [s.accept_token.clone(), s.decline_token.clone()]),
                )
                .collect(),
            ScreenState::Approvals(a) => a
                .waiting
                .iter()
                .flat_map(|c| c.choices.iter().map(|b| b.token.clone()))
                .collect(),
            _ => Vec::new(),
        };
        for token in &tokens {
            assert!(
                presenter.resolve_token(token).is_some(),
                "{}",
                scenario.name
            );
        }
        presenter.reduce(&agentchat_viewmodel::DomainEvent::PausedChanged { paused: false });
        for token in &tokens {
            assert!(
                presenter.resolve_token(token).is_none(),
                "{}: stale token accepted",
                scenario.name
            );
        }
    }
}
