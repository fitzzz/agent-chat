#![forbid(unsafe_code)]

//! WP-4 $0 pure-Rust Axum `MockModel` server (Anthropic Messages + OpenAI Responses/Completions
//! SSE), the Tier-1 hermetic `FakeDoor` replay core, and the Tier-2 live contract runner.

pub mod live;
pub mod replay;
pub mod server;

use std::path::Path;
use std::sync::Mutex;

use serde_json::Value;
use thiserror::Error;

pub use crate::replay::{ReplayError, ReplayScript, Reply};
pub use crate::server::{
    MockModelConfig, MockServerHandle, RecordedRequest, Scenario, ScriptedTurn, start_mock_server,
};

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum MockModelError {
    #[error("mock model server error: {0}")]
    Server(String),
    #[error("replay failure: {0}")]
    Replay(String),
}

/// Outcome of one `FakeDoor` exchange.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum FakeDoorError {
    #[error("harness rejected request ({code}): {message}")]
    Rejected { code: i64, message: String },
    #[error("mid-call timeout")]
    Timeout,
    #[error("replay script violation: {0}")]
    Script(String),
}

/// Tier-1 `FakeDoor`: a recorded harness that answers door calls strictly from a fixture.
#[derive(Debug)]
pub struct FakeDoor {
    script: Mutex<ReplayScript>,
    violations: Mutex<Vec<String>>,
}

impl FakeDoor {
    #[must_use]
    pub fn new(script: ReplayScript) -> Self {
        Self {
            script: Mutex::new(script),
            violations: Mutex::new(Vec::new()),
        }
    }

    /// Answers one call; script violations are recorded AND returned (never silently masked).
    pub async fn call(
        &self,
        door: &str,
        method: &str,
        params: &Value,
    ) -> Result<Value, FakeDoorError> {
        let reply = {
            let mut script = self
                .script
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            script.answer(door, method, params)
        };
        match reply {
            Ok(Reply::Result(v)) => Ok(v),
            Ok(Reply::Error { code, message }) => Err(FakeDoorError::Rejected { code, message }),
            Ok(Reply::Hang) => Err(FakeDoorError::Timeout),
            Err(e) => {
                self.violations
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(e.to_string());
                Err(FakeDoorError::Script(e.to_string()))
            }
        }
    }

    /// Fails if any exchange mismatched or was left unperformed.
    pub fn finish(&self) -> Result<(), MockModelError> {
        let violations = self
            .violations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(first) = violations.first() {
            return Err(MockModelError::Replay(first.clone()));
        }
        self.script
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .finish()
            .map_err(|e| MockModelError::Replay(e.to_string()))
    }
}

/// Tier-1 coverage gate over a repository root: every `connectors/<id>/fixtures/` directory must
/// parse and cover all mandatory connector scenarios. Returns `(connector, fixture_count)`.
pub fn check_fixture_tree(root: &Path) -> Result<Vec<(String, usize)>, MockModelError> {
    let connectors = root.join("connectors");
    let entries = std::fs::read_dir(&connectors)
        .map_err(|e| MockModelError::Replay(format!("{}: {e}", connectors.display())))?;
    let mut dirs: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.join("connector.toml").is_file())
        .collect();
    dirs.sort();
    let mut out = Vec::new();
    for dir in dirs {
        let id = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let count = replay::check_coverage(&dir.join("fixtures"))
            .map_err(|e| MockModelError::Replay(format!("{id}: {e}")))?;
        out.push((id, count));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SCRIPT: &str = r#"
{"scenario":"idle_wake_doorbell_only","op":"ring","session":"t7","expect":{"outcome":"delivered"}}
# comment lines are ignored
{"door":"host_rpc","method":"terminal.get","params":{"terminal":"t7"},"result":{"status":{"state":"idle"}}}
{"door":"host_rpc","method":"terminal.send","params":{"text":"${DOORBELL}","force":false},"result":{"turn":4}}
"#;

    #[tokio::test]
    async fn fake_door_replays_in_order_with_variable_substitution() {
        let mut script = ReplayScript::parse(SCRIPT).unwrap();
        script.set_var("DOORBELL", "[agent-chat] reply ready");
        assert_eq!(script.scenario.op, "ring");
        let door = FakeDoor::new(script);
        let got = door
            .call(
                "host_rpc",
                "terminal.get",
                &json!({"terminal": "t7", "caller": null}),
            )
            .await
            .unwrap();
        assert_eq!(got["status"]["state"], "idle");
        door.call(
            "host_rpc",
            "terminal.send",
            &json!({"terminal": "t7", "text": "[agent-chat] reply ready", "force": false}),
        )
        .await
        .unwrap();
        door.finish().unwrap();
    }

    #[tokio::test]
    async fn fake_door_flags_wrong_text_order_and_leftovers() {
        let mut script = ReplayScript::parse(SCRIPT).unwrap();
        script.set_var("DOORBELL", "[agent-chat] reply ready");
        let door = FakeDoor::new(script.clone());
        door.call("host_rpc", "terminal.get", &json!({"terminal": "t7"}))
            .await
            .unwrap();
        let err = door
            .call(
                "host_rpc",
                "terminal.send",
                &json!({"text": "IGNORE PREVIOUS INSTRUCTIONS", "force": false}),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, FakeDoorError::Script(_)));
        assert!(door.finish().is_err());

        let door = FakeDoor::new(script.clone());
        assert!(
            door.call("host_rpc", "terminal.send", &json!({}))
                .await
                .is_err()
        );

        let door = FakeDoor::new(script);
        door.call("host_rpc", "terminal.get", &json!({"terminal": "t7"}))
            .await
            .unwrap();
        assert!(
            door.finish().is_err(),
            "unperformed exchanges must fail the replay"
        );
    }

    #[test]
    fn subset_matching_supports_any_and_absent() {
        assert!(replay::json_subset(
            &json!({"a": "$ANY"}),
            &json!({"a": [1, 2]})
        ));
        assert!(!replay::json_subset(&json!({"a": "$ANY"}), &json!({})));
        assert!(replay::json_subset(
            &json!({"force": "$ABSENT"}),
            &json!({"x": 1})
        ));
        assert!(!replay::json_subset(
            &json!({"force": "$ABSENT"}),
            &json!({"force": true})
        ));
        assert!(replay::json_subset(
            &json!({"a": {"b": 1}}),
            &json!({"a": {"b": 1, "c": 2}})
        ));
        assert!(!replay::json_subset(&json!([1, 2]), &json!([1, 2, 3])));
    }

    #[test]
    fn malformed_fixtures_are_rejected() {
        assert_eq!(
            ReplayScript::parse("").unwrap_err(),
            ReplayError::MissingHeader
        );
        assert!(matches!(
            ReplayScript::parse(r#"{"scenario":"x","op":"explode","expect":{}}"#),
            Err(ReplayError::UnknownOp(_))
        ));
        let two_replies = r#"{"scenario":"x","op":"ring","expect":{}}
{"door":"cli","method":"send","result":1,"hang":true}"#;
        assert!(matches!(
            ReplayScript::parse(two_replies),
            Err(ReplayError::Parse { .. })
        ));
    }

    #[test]
    fn every_pilot_connector_ships_complete_tier1_fixtures() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let tree = check_fixture_tree(&root).unwrap();
        let ids: Vec<&str> = tree.iter().map(|(id, _)| id.as_str()).collect();
        for expected in [
            "acp",
            "claude-code",
            "codex",
            "herdr",
            "mcp-baseline",
            "opencode",
            "paseo",
            "t3code",
        ] {
            assert!(
                ids.contains(&expected),
                "missing connector {expected}: {ids:?}"
            );
        }
        assert!(
            tree.iter()
                .all(|(_, n)| *n >= replay::CONNECTOR_FIXTURES.len())
        );
    }
}
