//! Tier-1 hermetic replay core (`FakeDoor` scripts).
//!
//! This module is intentionally dependency-free beyond `serde_json` + `std` so that every
//! isolated connector crate can compile it into its own test harness (via
//! `connectors/conformance/harness.rs`) without adding a workspace dependency edge
//! (Rule A9 keeps connectors free of each other and of `agentchat-mock-model`).
//!
//! # Fixture format (`connectors/<id>/fixtures/<scenario>.jsonl`)
//!
//! Line 1 is the scenario header:
//! `{"scenario":"idle_wake_doorbell_only","op":"ring","session":"t7","expect":{"outcome":"delivered"}}`
//!
//! Every following non-blank line (lines starting with `#` or `//` are comments) is one
//! recorded door exchange the connector MUST perform, in order:
//! `{"door":"host_rpc","method":"terminal.send","params":{"text":"${DOORBELL}","force":false},"result":{"turn":42}}`
//!
//! A reply is exactly one of `"result"`, `"error":{"code":..,"message":..}`, or `"hang":true`
//! (a mid-call timeout). Expected `params` are matched as a JSON *subset* of the actual params;
//! the string `"$ANY"` matches any present value, `"$ABSENT"` requires the key to be missing, and
//! `${VAR}` placeholders are substituted from variables registered with
//! [`ReplayScript::set_var`] (for example the exact rendered Doorbell text).

use core::fmt;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

/// The nine mandatory Tier-1 probes from PLAN §7.4. Connector-level fixtures cover the
/// first seven (plus the Drift/Uncertain split); `mcp_reply_correlation` and
/// `ancestry_dedup` are exercised by `agentchat-connector-host` SessionGraph tests.
pub const MANDATORY_PROBES: [&str; 9] = [
    "discover",
    "idle_wake_doorbell_only",
    "busy_queue_no_interrupt",
    "draft_collision_refused",
    "blocked_refused_no_force",
    "quiet_note_no_wake",
    "mcp_reply_correlation",
    "ancestry_dedup",
    "drift_and_uncertain_handling",
];

/// Scenario files every pilot connector MUST ship under `connectors/<id>/fixtures/`.
pub const CONNECTOR_FIXTURES: [&str; 8] = [
    "discover",
    "idle_wake_doorbell_only",
    "busy_queue_no_interrupt",
    "draft_collision_refused",
    "blocked_refused_no_force",
    "quiet_note_no_wake",
    "drift_unknown_shape",
    "uncertain_mid_call_timeout",
];

/// Operations a scenario may drive against a connector.
pub const KNOWN_OPS: [&str; 6] = ["probe", "discover", "state", "ring", "note", "context"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayError {
    Parse {
        line: usize,
        detail: String,
    },
    MissingHeader,
    UnknownOp(String),
    Unexpected {
        index: usize,
        detail: String,
    },
    Exhausted {
        door: String,
        method: String,
    },
    Unconsumed {
        remaining: usize,
        next_method: String,
    },
    OutcomeMismatch {
        expected: String,
        actual: String,
    },
    Io(String),
    Coverage(String),
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse { line, detail } => write!(f, "fixture line {line}: {detail}"),
            Self::MissingHeader => f.write_str("fixture has no scenario header line"),
            Self::UnknownOp(op) => write!(f, "unknown scenario op `{op}`"),
            Self::Unexpected { index, detail } => {
                write!(f, "exchange #{index} mismatch: {detail}")
            }
            Self::Exhausted { door, method } => {
                write!(
                    f,
                    "unscripted call {door}:{method} after all exchanges were consumed"
                )
            }
            Self::Unconsumed {
                remaining,
                next_method,
            } => write!(
                f,
                "{remaining} scripted exchange(s) never performed (next: {next_method})"
            ),
            Self::OutcomeMismatch { expected, actual } => {
                write!(f, "outcome mismatch: expected {expected}, got {actual}")
            }
            Self::Io(detail) => write!(f, "fixture I/O error: {detail}"),
            Self::Coverage(detail) => write!(f, "fixture coverage gap: {detail}"),
        }
    }
}

impl std::error::Error for ReplayError {}

/// Scripted reply for one exchange.
#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    Result(Value),
    Error {
        code: i64,
        message: String,
    },
    /// The harness accepted the request but never answered (mid-call timeout).
    Hang,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Exchange {
    pub door: String,
    pub method: String,
    pub params: Option<Value>,
    pub reply: Reply,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Observed {
    pub door: String,
    pub method: String,
    pub params: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Scenario {
    pub name: String,
    pub op: String,
    pub session: Option<String>,
    pub mode: Option<String>,
    pub expect: Value,
    /// Optional per-scenario connector environment overrides (e.g. `{"os":"windows"}`).
    pub env: Value,
}

#[derive(Clone, Debug)]
pub struct ReplayScript {
    pub scenario: Scenario,
    exchanges: Vec<Exchange>,
    cursor: usize,
    observed: Vec<Observed>,
    vars: BTreeMap<String, String>,
}

impl ReplayScript {
    /// Parses a JSONL fixture.
    pub fn parse(src: &str) -> Result<Self, ReplayError> {
        let mut scenario: Option<Scenario> = None;
        let mut exchanges = Vec::new();
        for (idx, raw) in src.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            let value: Value = serde_json::from_str(line).map_err(|e| ReplayError::Parse {
                line: line_no,
                detail: e.to_string(),
            })?;
            if scenario.is_none() {
                scenario = Some(parse_header(&value, line_no)?);
            } else {
                exchanges.push(parse_exchange(&value, line_no)?);
            }
        }
        let scenario = scenario.ok_or(ReplayError::MissingHeader)?;
        Ok(Self {
            scenario,
            exchanges,
            cursor: 0,
            observed: Vec::new(),
            vars: BTreeMap::new(),
        })
    }

    /// Registers a `${NAME}` substitution used when matching expected params.
    pub fn set_var(&mut self, name: &str, value: impl Into<String>) {
        self.vars.insert(name.to_string(), value.into());
    }

    #[must_use]
    pub fn exchanges(&self) -> &[Exchange] {
        &self.exchanges
    }

    #[must_use]
    pub fn observed(&self) -> &[Observed] {
        &self.observed
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.exchanges.len().saturating_sub(self.cursor)
    }

    /// Answers the next scripted exchange, verifying door, method, and params subset.
    pub fn answer(
        &mut self,
        door: &str,
        method: &str,
        params: &Value,
    ) -> Result<Reply, ReplayError> {
        self.observed.push(Observed {
            door: door.to_string(),
            method: method.to_string(),
            params: params.clone(),
        });
        let index = self.cursor;
        let Some(exchange) = self.exchanges.get(index) else {
            return Err(ReplayError::Exhausted {
                door: door.to_string(),
                method: method.to_string(),
            });
        };
        if exchange.door != door || exchange.method != method {
            return Err(ReplayError::Unexpected {
                index,
                detail: format!(
                    "expected {}:{}, connector called {door}:{method}",
                    exchange.door, exchange.method
                ),
            });
        }
        if let Some(expected) = &exchange.params {
            let expected = substitute(expected, &self.vars);
            if let Err(path) = subset_at(&expected, params, String::new()) {
                return Err(ReplayError::Unexpected {
                    index,
                    detail: format!(
                        "params mismatch at `{path}`: expected {expected}, got {params}"
                    ),
                });
            }
        }
        self.cursor += 1;
        Ok(exchange.reply.clone())
    }

    /// Fails if the connector skipped scripted exchanges.
    pub fn finish(&self) -> Result<(), ReplayError> {
        match self.exchanges.get(self.cursor) {
            None => Ok(()),
            Some(next) => Err(ReplayError::Unconsumed {
                remaining: self.remaining(),
                next_method: next.method.clone(),
            }),
        }
    }

    /// Compares the connector's actual JSON-encoded outcome against the header `expect`.
    pub fn verify_outcome(&self, actual: &Value) -> Result<(), ReplayError> {
        let expected = substitute(&self.scenario.expect, &self.vars);
        subset_at(&expected, actual, String::new()).map_err(|_| ReplayError::OutcomeMismatch {
            expected: expected.to_string(),
            actual: actual.to_string(),
        })
    }
}

/// Returns `true` when `expected` is a JSON subset of `actual` (with `$ANY` / `$ABSENT`).
#[must_use]
pub fn json_subset(expected: &Value, actual: &Value) -> bool {
    subset_at(expected, actual, String::new()).is_ok()
}

fn subset_at(expected: &Value, actual: &Value, path: String) -> Result<(), String> {
    match expected {
        Value::String(s) if s == "$ANY" => Ok(()),
        Value::Object(exp) => {
            let Value::Object(act) = actual else {
                return Err(path);
            };
            for (key, exp_val) in exp {
                let child = format!("{path}/{key}");
                match (exp_val, act.get(key)) {
                    (Value::String(s), None) if s == "$ABSENT" => {}
                    (Value::String(s), Some(_)) if s == "$ABSENT" => return Err(child),
                    (_, None) => return Err(child),
                    (e, Some(a)) => subset_at(e, a, child)?,
                }
            }
            Ok(())
        }
        Value::Array(exp) => {
            let Value::Array(act) = actual else {
                return Err(path);
            };
            if exp.len() != act.len() {
                return Err(format!("{path}[len]"));
            }
            for (i, (e, a)) in exp.iter().zip(act.iter()).enumerate() {
                subset_at(e, a, format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        other => {
            if other == actual {
                Ok(())
            } else {
                Err(path)
            }
        }
    }
}

fn substitute(value: &Value, vars: &BTreeMap<String, String>) -> Value {
    match value {
        Value::String(s) if s.contains("${") => {
            let mut out = s.clone();
            for (name, val) in vars {
                out = out.replace(&format!("${{{name}}}"), val);
            }
            Value::String(out)
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), substitute(v, vars)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(|v| substitute(v, vars)).collect()),
        other => other.clone(),
    }
}

fn str_field(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_string)
}

fn parse_header(value: &Value, line: usize) -> Result<Scenario, ReplayError> {
    let name = str_field(value, "scenario").ok_or(ReplayError::MissingHeader)?;
    let op = str_field(value, "op").ok_or_else(|| ReplayError::Parse {
        line,
        detail: "header is missing `op`".to_string(),
    })?;
    if !KNOWN_OPS.contains(&op.as_str()) {
        return Err(ReplayError::UnknownOp(op));
    }
    let expect = value
        .get("expect")
        .cloned()
        .ok_or_else(|| ReplayError::Parse {
            line,
            detail: "header is missing `expect`".to_string(),
        })?;
    Ok(Scenario {
        name,
        op,
        session: str_field(value, "session"),
        mode: str_field(value, "mode"),
        expect,
        env: value.get("env").cloned().unwrap_or(Value::Null),
    })
}

fn parse_exchange(value: &Value, line: usize) -> Result<Exchange, ReplayError> {
    let parse_err = |detail: &str| ReplayError::Parse {
        line,
        detail: detail.to_string(),
    };
    let door = str_field(value, "door").ok_or_else(|| parse_err("exchange is missing `door`"))?;
    let method =
        str_field(value, "method").ok_or_else(|| parse_err("exchange is missing `method`"))?;
    let has_result = value.get("result").is_some();
    let has_error = value.get("error").is_some();
    let hang = value.get("hang").and_then(Value::as_bool).unwrap_or(false);
    let reply = match (has_result, has_error, hang) {
        (true, false, false) => Reply::Result(value.get("result").cloned().unwrap_or(Value::Null)),
        (false, true, false) => {
            let err = value.get("error").cloned().unwrap_or(Value::Null);
            Reply::Error {
                code: err.get("code").and_then(Value::as_i64).unwrap_or(-32_000),
                message: str_field(&err, "message").unwrap_or_default(),
            }
        }
        (false, false, true) => Reply::Hang,
        _ => {
            return Err(parse_err(
                "exchange needs exactly one of `result`, `error`, or `hang: true`",
            ));
        }
    };
    Ok(Exchange {
        door,
        method,
        params: value.get("params").cloned(),
        reply,
    })
}

/// Loads every `*.jsonl` fixture in `dir`, sorted by file name.
pub fn load_dir(dir: &Path) -> Result<Vec<(String, ReplayScript)>, ReplayError> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| ReplayError::Io(format!("{}: {e}", dir.display())))?;
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "jsonl"))
        .collect();
    paths.sort();
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let src = std::fs::read_to_string(&path)
            .map_err(|e| ReplayError::Io(format!("{}: {e}", path.display())))?;
        let script = ReplayScript::parse(&src).map_err(|e| match e {
            ReplayError::Parse { line, detail } => ReplayError::Parse {
                line,
                detail: format!("{}: {detail}", path.display()),
            },
            other => other,
        })?;
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        out.push((stem, script));
    }
    Ok(out)
}

/// Verifies a connector fixture directory covers every mandatory connector scenario and that
/// each file's header names the scenario matching its file stem.
pub fn check_coverage(dir: &Path) -> Result<usize, ReplayError> {
    let scripts = load_dir(dir)?;
    for required in CONNECTOR_FIXTURES {
        if !scripts.iter().any(|(stem, _)| stem == required) {
            return Err(ReplayError::Coverage(format!(
                "{} is missing `{required}.jsonl`",
                dir.display()
            )));
        }
    }
    for (stem, script) in &scripts {
        if &script.scenario.name != stem {
            return Err(ReplayError::Coverage(format!(
                "{}/{stem}.jsonl declares scenario `{}`",
                dir.display(),
                script.scenario.name
            )));
        }
    }
    Ok(scripts.len())
}
