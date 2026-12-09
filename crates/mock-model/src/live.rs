//! Tier-2 live nightly / on-demand contract runner (`mise run connectors:live`).
//!
//! Launches the REAL upstream harness binaries found on `PATH` in an isolated temporary `HOME`
//! with a cleared environment (no real credentials), pointed solely at a local `MockModel`, and
//! verifies the upstream surface each pilot connector relies on (`hc schema` OpenRPC methods,
//! `codex app-server generate-json-schema` request methods, version banners). Broken surfaces
//! produce step-down-only compat entry suggestions for exactly that harness version.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static LIVE_RUN_COUNTER: AtomicU64 = AtomicU64::new(0);

use agentchat_connector_api::CompatEntry;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::process::Command;

use crate::MockModelError;
use crate::server::{MockModelConfig, Scenario, start_mock_server};

/// How a harness's upstream surface is verified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SurfaceCheck {
    VersionOnly,
    /// `hc schema` prints an OpenRPC document; every method must be listed.
    HcSchema {
        methods: Vec<String>,
    },
    /// `codex app-server generate-json-schema --out <dir>` writes `ClientRequest.json`.
    CodexSchema {
        methods: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessSpec {
    pub connector_id: String,
    pub rung_id: String,
    pub binary: String,
    pub version_args: Vec<String>,
    pub surface: SurfaceCheck,
}

/// The pilot harnesses exercised by default.
#[must_use]
pub fn default_harnesses() -> Vec<HarnessSpec> {
    let strings = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    vec![
        HarnessSpec {
            connector_id: "herdr".to_string(),
            rung_id: "hc-openrpc".to_string(),
            binary: "hc".to_string(),
            version_args: strings(&["--version"]),
            surface: SurfaceCheck::HcSchema {
                methods: strings(&[
                    "hello",
                    "rpc.discover",
                    "terminal.list",
                    "terminal.get",
                    "terminal.send",
                    "terminal.label",
                    "terminal.read",
                    "events.subscribe",
                ]),
            },
        },
        HarnessSpec {
            connector_id: "codex".to_string(),
            rung_id: "codex-app-server".to_string(),
            binary: "codex".to_string(),
            version_args: strings(&["--version"]),
            surface: SurfaceCheck::CodexSchema {
                methods: strings(&[
                    "initialize",
                    "thread/loaded/list",
                    "thread/read",
                    "turn/start",
                    "thread/inject_items",
                    "thread/fork",
                ]),
            },
        },
        HarnessSpec {
            connector_id: "claude-code".to_string(),
            rung_id: "claude-inbox-socket".to_string(),
            binary: "claude".to_string(),
            version_args: strings(&["--version"]),
            surface: SurfaceCheck::VersionOnly,
        },
        HarnessSpec {
            connector_id: "opencode".to_string(),
            rung_id: "opencode-http".to_string(),
            binary: "opencode".to_string(),
            version_args: strings(&["--version"]),
            surface: SurfaceCheck::VersionOnly,
        },
        HarnessSpec {
            connector_id: "paseo".to_string(),
            rung_id: "paseo-cli".to_string(),
            binary: "paseo".to_string(),
            version_args: strings(&["--version"]),
            surface: SurfaceCheck::VersionOnly,
        },
        HarnessSpec {
            connector_id: "t3code".to_string(),
            rung_id: "t3code-ws".to_string(),
            binary: "t3".to_string(),
            version_args: strings(&["--version"]),
            surface: SurfaceCheck::VersionOnly,
        },
    ]
}

/// Explicit tri-state verification outcome (`pass`, `fail`, `not_verified`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Pass,
    Fail,
    #[default]
    NotVerified,
}

impl core::fmt::Display for VerificationStatus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Pass => f.write_str("pass"),
            Self::Fail => f.write_str("fail"),
            Self::NotVerified => f.write_str("not_verified"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessResult {
    pub connector_id: String,
    pub binary: String,
    pub found: bool,
    pub status: VerificationStatus,
    pub version: Option<String>,
    pub surface_ok: Option<bool>,
    pub missing: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certification {
    pub name: String,
    pub status: VerificationStatus,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LiveReport {
    pub runner: String,
    pub overall_status: VerificationStatus,
    pub mock_base_url: String,
    pub llm_cost_usd: f64,
    pub results: Vec<HarnessResult>,
    pub certifications: Vec<Certification>,
    pub suggested_compat_entries: Vec<CompatEntry>,
}

impl LiveReport {
    /// Computes the aggregate verification status across all harness checks and certifications.
    #[must_use]
    pub fn compute_overall_status(
        results: &[HarnessResult],
        certifications: &[Certification],
        suggested_compat_entries: &[CompatEntry],
    ) -> VerificationStatus {
        if !suggested_compat_entries.is_empty()
            || results.iter().any(|r| r.status == VerificationStatus::Fail)
            || certifications
                .iter()
                .any(|c| c.status == VerificationStatus::Fail)
        {
            return VerificationStatus::Fail;
        }
        if results.is_empty()
            || results
                .iter()
                .any(|r| r.status == VerificationStatus::NotVerified)
            || certifications
                .iter()
                .any(|c| c.status == VerificationStatus::NotVerified)
        {
            return VerificationStatus::NotVerified;
        }
        VerificationStatus::Pass
    }

    /// Evaluates the report for CLI/CI exit gating.
    ///
    /// Always fails on any `Fail` result or suggested step-down compat entry. When `strict` is
    /// true (nightly CI gating), any `NotVerified` harness check or certification also fails.
    pub fn evaluate(&self, strict: bool) -> Result<(), String> {
        let mut problems = Vec::new();
        for r in &self.results {
            if r.status == VerificationStatus::Fail {
                problems.push(format!("harness `{}` failed", r.connector_id));
            }
        }
        for c in &self.certifications {
            if c.status == VerificationStatus::Fail {
                problems.push(format!("certification `{}` failed", c.name));
            }
        }
        if !self.suggested_compat_entries.is_empty() {
            problems.push(format!(
                "{} step-down compat entr(y/ies) suggested",
                self.suggested_compat_entries.len()
            ));
        }
        if !problems.is_empty() {
            return Err(problems.join("; "));
        }
        if strict {
            let mut unverified = Vec::new();
            for r in &self.results {
                if r.status == VerificationStatus::NotVerified {
                    unverified.push(format!("harness `{}`", r.connector_id));
                }
            }
            for c in &self.certifications {
                if c.status == VerificationStatus::NotVerified {
                    unverified.push(format!("certification `{}`", c.name));
                }
            }
            if !unverified.is_empty() {
                return Err(format!(
                    "strict mode failed: not_verified: {}",
                    unverified.join(", ")
                ));
            }
            if self.results.is_empty() {
                return Err("strict mode failed: no harnesses verified".to_string());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct LiveConfig {
    pub harnesses: Vec<HarnessSpec>,
    pub timeout_ms: u64,
    /// `PATH` used to locate harness binaries (defaults to the caller's `PATH`).
    pub search_path: Option<std::ffi::OsString>,
}

impl Default for LiveConfig {
    fn default() -> Self {
        Self {
            harnesses: default_harnesses(),
            timeout_ms: 20_000,
            search_path: std::env::var_os("PATH"),
        }
    }
}

/// Locates `binary` on a `PATH`-style list (`.exe` suffix tried too, without OS branching).
#[must_use]
pub fn find_on_path(binary: &str, search_path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let paths = search_path?;
    for dir in std::env::split_paths(paths) {
        for candidate in [dir.join(binary), dir.join(format!("{binary}.exe"))] {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

struct Isolated {
    home: PathBuf,
    path: Option<std::ffi::OsString>,
    mock_url: String,
}

impl Isolated {
    fn command(&self, program: &Path, args: &[String]) -> Command {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env_clear()
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("LANG", "C.UTF-8")
            .env("TERM", "dumb")
            .env("NO_COLOR", "1")
            .env("ANTHROPIC_BASE_URL", &self.mock_url)
            .env("OPENAI_BASE_URL", format!("{}/v1", self.mock_url))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(path) = &self.path {
            cmd.env("PATH", path);
        }
        cmd
    }

    async fn run(
        &self,
        program: &Path,
        args: &[String],
        timeout_ms: u64,
    ) -> Result<(i32, String), String> {
        let child = self.command(program, args).output();
        match tokio::time::timeout(Duration::from_millis(timeout_ms), child).await {
            Err(_) => Err(format!("timed out after {timeout_ms} ms")),
            Ok(Err(e)) => Err(e.to_string()),
            Ok(Ok(out)) => Ok((
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )),
        }
    }
}

fn openrpc_methods(doc: &Value) -> Vec<String> {
    doc.get("methods")
        .and_then(Value::as_array)
        .map(|ms| {
            ms.iter()
                .filter_map(|m| m.get("name").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn codex_methods(client_request_schema: &Value) -> Vec<String> {
    client_request_schema
        .get("oneOf")
        .and_then(Value::as_array)
        .map(|variants| {
            variants
                .iter()
                .filter_map(|v| v.pointer("/properties/method/enum"))
                .filter_map(Value::as_array)
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Returns the required methods missing from `available`.
#[must_use]
pub fn missing_methods(required: &[String], available: &[String]) -> Vec<String> {
    required
        .iter()
        .filter(|m| !available.contains(m))
        .cloned()
        .collect()
}

/// Builds a step-down-only compat entry pinned to exactly one harness version.
pub fn step_down_entry(
    connector_id: &str,
    rung_id: &str,
    version: &semverish::Version,
    reason: &str,
) -> Result<CompatEntry, MockModelError> {
    serde_json::from_value(json!({
        "connector_id": connector_id,
        "version_req": format!("={version}"),
        "rung_id": rung_id,
        "action": "disable_rung",
        "reason": reason,
    }))
    .map_err(|e| MockModelError::Server(e.to_string()))
}

/// Minimal version extraction (avoids a semver dependency in this crate).
pub mod semverish {
    use core::fmt;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Version(pub u64, pub u64, pub u64);

    impl fmt::Display for Version {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}.{}.{}", self.0, self.1, self.2)
        }
    }

    /// First `MAJOR.MINOR.PATCH` token in a version banner.
    #[must_use]
    pub fn extract(raw: &str) -> Option<Version> {
        raw.split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == ',')
            .map(|t| t.trim_start_matches('v'))
            .find_map(|t| {
                let core = t.split(['-', '+']).next()?;
                let mut parts = core.split('.');
                let a = parts.next()?.parse().ok()?;
                let b = parts.next()?.parse().ok()?;
                let c = parts.next()?.parse().ok()?;
                parts.next().is_none().then_some(Version(a, b, c))
            })
    }
}

async fn check_harness(spec: &HarnessSpec, iso: &Isolated, cfg: &LiveConfig) -> HarnessResult {
    let mut result = HarnessResult {
        connector_id: spec.connector_id.clone(),
        binary: spec.binary.clone(),
        ..HarnessResult::default()
    };
    let Some(program) = find_on_path(&spec.binary, cfg.search_path.as_deref()) else {
        result.status = VerificationStatus::NotVerified;
        result
            .notes
            .push("not installed; skipped (fixture-first)".to_string());
        return result;
    };
    result.found = true;
    let version_ok = match iso.run(&program, &spec.version_args, cfg.timeout_ms).await {
        Ok((0, out)) => {
            result.version = out.lines().next().map(|l| l.trim().to_string());
            true
        }
        Ok((code, _)) => {
            result.notes.push(format!("version exited {code}"));
            false
        }
        Err(e) => {
            result.notes.push(format!("version failed: {e}"));
            false
        }
    };
    match &spec.surface {
        SurfaceCheck::VersionOnly => {
            if version_ok {
                result.status = VerificationStatus::NotVerified;
                result
                    .notes
                    .push("version checked only; upstream surface not verified".to_string());
            } else {
                result.status = VerificationStatus::Fail;
            }
        }
        SurfaceCheck::HcSchema { methods } => {
            match iso
                .run(&program, &["schema".to_string()], cfg.timeout_ms)
                .await
            {
                Ok((0, out)) => match serde_json::from_str::<Value>(&out) {
                    Ok(doc) => {
                        result.missing = missing_methods(methods, &openrpc_methods(&doc));
                        let ok = result.missing.is_empty();
                        result.surface_ok = Some(ok);
                        result.status = if ok && version_ok {
                            VerificationStatus::Pass
                        } else {
                            VerificationStatus::Fail
                        };
                    }
                    Err(e) => {
                        result.surface_ok = Some(false);
                        result.status = VerificationStatus::Fail;
                        result.notes.push(format!("hc schema is not JSON: {e}"));
                    }
                },
                Ok((code, _)) => {
                    result.surface_ok = Some(false);
                    result.status = VerificationStatus::Fail;
                    result.notes.push(format!("hc schema exited {code}"));
                }
                Err(e) => {
                    result.surface_ok = Some(false);
                    result.status = VerificationStatus::Fail;
                    result.notes.push(format!("hc schema failed: {e}"));
                }
            }
        }
        SurfaceCheck::CodexSchema { methods } => {
            let out_dir = iso.home.join("codex-schema");
            let args = vec![
                "app-server".to_string(),
                "generate-json-schema".to_string(),
                "--out".to_string(),
                out_dir.to_string_lossy().into_owned(),
            ];
            match iso.run(&program, &args, cfg.timeout_ms).await {
                Ok((0, _)) => {
                    match std::fs::read_to_string(out_dir.join("ClientRequest.json"))
                        .ok()
                        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    {
                        Some(doc) => {
                            result.missing = missing_methods(methods, &codex_methods(&doc));
                            let ok = result.missing.is_empty();
                            result.surface_ok = Some(ok);
                            result.status = if ok && version_ok {
                                VerificationStatus::Pass
                            } else {
                                VerificationStatus::Fail
                            };
                        }
                        None => {
                            result.surface_ok = Some(false);
                            result.status = VerificationStatus::Fail;
                            result
                                .notes
                                .push("ClientRequest.json missing or invalid".to_string());
                        }
                    }
                }
                Ok((code, _)) => {
                    result.surface_ok = Some(false);
                    result.status = VerificationStatus::Fail;
                    result
                        .notes
                        .push(format!("schema generation exited {code}"));
                }
                Err(e) => {
                    result.surface_ok = Some(false);
                    result.status = VerificationStatus::Fail;
                    result.notes.push(format!("schema generation failed: {e}"));
                }
            }
        }
    }
    result
}

/// Runs the Tier-2 contract pass. Never touches real credentials; LLM spend is always $0.
pub async fn run_live(cfg: LiveConfig) -> Result<LiveReport, MockModelError> {
    let server = start_mock_server(MockModelConfig {
        bind_addr: String::new(),
        scenario: Scenario::inbox_then_reply(),
    })
    .await?;
    let run_id = LIVE_RUN_COUNTER.fetch_add(1, Ordering::SeqCst);
    let home = std::env::temp_dir().join(format!("agentchat-live-{}-{run_id}", std::process::id()));
    std::fs::create_dir_all(home.join(".config"))
        .map_err(|e| MockModelError::Server(e.to_string()))?;
    let iso = Isolated {
        home: home.clone(),
        path: cfg.search_path.clone(),
        mock_url: server.base_url(),
    };
    let mut results = Vec::new();
    let mut suggested = Vec::new();
    for spec in &cfg.harnesses {
        let result = check_harness(spec, &iso, &cfg).await;
        if result.surface_ok == Some(false)
            && let Some(v) = result.version.as_deref().and_then(semverish::extract)
        {
            let detail = if result.missing.is_empty() {
                result.notes.join("; ")
            } else {
                format!("missing {}", result.missing.join(", "))
            };
            suggested.push(step_down_entry(
                &spec.connector_id,
                &spec.rung_id,
                &v,
                &format!("live contract: {detail}"),
            )?);
        }
        results.push(result);
    }
    let certifications = vec![
        Certification {
            name: "auto_answer_isolation".to_string(),
            status: VerificationStatus::NotVerified,
            detail: "not executed by standalone mock-model runner: Mode 1/2 answers with 0 owner turns require two-daemon E2E (agentchatd + agentchat-mcp) against MockModel".to_string(),
        },
        Certification {
            name: "true_live_idle_wake".to_string(),
            status: VerificationStatus::NotVerified,
            detail: "not executed by standalone mock-model runner: Doorbell -> real turn -> agentchat_inbox + agentchat_reply requires agentchatd + agentchat-mcp wiring against Scenario::inbox_then_reply".to_string(),
        },
    ];
    let overall_status = LiveReport::compute_overall_status(&results, &certifications, &suggested);
    let report = LiveReport {
        runner: "agentchat-mock-model live".to_string(),
        overall_status,
        mock_base_url: server.base_url(),
        llm_cost_usd: 0.0,
        results,
        certifications,
        suggested_compat_entries: suggested,
    };
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&home);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_extraction_from_banners() {
        assert_eq!(
            semverish::extract("hc 0.1.23"),
            Some(semverish::Version(0, 1, 23))
        );
        assert_eq!(
            semverish::extract("2.1.340 (Claude Code)"),
            Some(semverish::Version(2, 1, 340))
        );
        assert_eq!(
            semverish::extract("opencode v2.5.0-beta.1"),
            Some(semverish::Version(2, 5, 0))
        );
        assert_eq!(semverish::extract("nothing here"), None);
    }

    #[test]
    fn surface_diff_and_step_down_entry() {
        let doc = json!({"methods": [{"name": "hello"}, {"name": "terminal.list"}]});
        let missing = missing_methods(
            &["hello".to_string(), "terminal.send".to_string()],
            &openrpc_methods(&doc),
        );
        assert_eq!(missing, vec!["terminal.send".to_string()]);
        let entry =
            step_down_entry("herdr", "hc-openrpc", &semverish::Version(0, 1, 23), "x").unwrap();
        assert_eq!(entry.rung_id.as_deref(), Some("hc-openrpc"));
        assert!(entry.version_req.matches(&"0.1.23".parse().unwrap()));
        assert!(!entry.version_req.matches(&"0.1.24".parse().unwrap()));
    }

    #[test]
    fn codex_client_request_methods_are_read() {
        let doc = json!({"oneOf": [
            {"properties": {"method": {"enum": ["turn/start"]}}},
            {"properties": {"method": {"enum": ["thread/inject_items"]}}},
        ]});
        assert_eq!(
            codex_methods(&doc),
            vec!["turn/start", "thread/inject_items"]
        );
    }

    #[tokio::test]
    async fn live_run_skips_missing_binaries_honestly_at_zero_cost() {
        let cfg = LiveConfig {
            harnesses: default_harnesses(),
            timeout_ms: 2_000,
            search_path: Some(std::ffi::OsString::from("")),
        };
        let report = run_live(cfg).await.unwrap();
        assert!(report.llm_cost_usd.abs() < f64::EPSILON);
        assert_eq!(report.results.len(), 6);
        assert!(report.results.iter().all(|r| !r.found));
        assert!(
            report
                .results
                .iter()
                .all(|r| r.status == VerificationStatus::NotVerified)
        );
        assert!(
            report
                .certifications
                .iter()
                .all(|c| c.status == VerificationStatus::NotVerified)
        );
        let serialized = serde_json::to_value(&report).unwrap();
        assert_eq!(serialized["overall_status"], "not_verified");
        assert_eq!(serialized["certifications"][0]["status"], "not_verified");
        assert_eq!(serialized["certifications"][1]["status"], "not_verified");
        assert_eq!(report.overall_status, VerificationStatus::NotVerified);
        assert!(report.evaluate(false).is_ok());
        assert!(report.evaluate(true).is_err());
        assert!(report.suggested_compat_entries.is_empty());
        assert!(report.mock_base_url.starts_with("http://127.0.0.1:"));
    }

    #[test]
    fn evaluate_distinguishes_pass_fail_and_strict_not_verified() {
        let pass_harness = HarnessResult {
            connector_id: "herdr".to_string(),
            binary: "hc".to_string(),
            found: true,
            status: VerificationStatus::Pass,
            version: Some("hc 0.1.24".to_string()),
            surface_ok: Some(true),
            missing: Vec::new(),
            notes: Vec::new(),
        };
        let pass_cert = Certification {
            name: "true_live_idle_wake".to_string(),
            status: VerificationStatus::Pass,
            detail: "verified".to_string(),
        };
        let not_verified_cert = Certification {
            name: "auto_answer_isolation".to_string(),
            status: VerificationStatus::NotVerified,
            detail: "requires daemon".to_string(),
        };
        let fail_harness = HarnessResult {
            status: VerificationStatus::Fail,
            surface_ok: Some(false),
            missing: vec!["terminal.send".to_string()],
            ..pass_harness.clone()
        };

        // All pass -> pass in both default and strict mode.
        let all_pass = LiveReport {
            runner: "test".to_string(),
            overall_status: LiveReport::compute_overall_status(
                std::slice::from_ref(&pass_harness),
                std::slice::from_ref(&pass_cert),
                &[],
            ),
            mock_base_url: "http://127.0.0.1:1".to_string(),
            llm_cost_usd: 0.0,
            results: vec![pass_harness.clone()],
            certifications: vec![pass_cert.clone()],
            suggested_compat_entries: Vec::new(),
        };
        assert_eq!(all_pass.overall_status, VerificationStatus::Pass);
        assert!(all_pass.evaluate(false).is_ok());
        assert!(all_pass.evaluate(true).is_ok());

        // Pass + not_verified -> non-strict succeeds, strict fails.
        let partial = LiveReport {
            overall_status: LiveReport::compute_overall_status(
                std::slice::from_ref(&pass_harness),
                &[pass_cert.clone(), not_verified_cert.clone()],
                &[],
            ),
            certifications: vec![pass_cert.clone(), not_verified_cert],
            ..all_pass.clone()
        };
        assert_eq!(partial.overall_status, VerificationStatus::NotVerified);
        assert!(partial.evaluate(false).is_ok());
        let strict_err = partial.evaluate(true).unwrap_err();
        assert!(strict_err.contains("not_verified"), "{strict_err}");
        assert!(strict_err.contains("auto_answer_isolation"), "{strict_err}");

        // Any failure -> fails in both default and strict mode.
        let failed = LiveReport {
            overall_status: LiveReport::compute_overall_status(
                std::slice::from_ref(&fail_harness),
                std::slice::from_ref(&pass_cert),
                &[],
            ),
            results: vec![fail_harness],
            ..all_pass
        };
        assert_eq!(failed.overall_status, VerificationStatus::Fail);
        assert!(failed.evaluate(false).is_err());
        assert!(failed.evaluate(true).is_err());
    }
}
