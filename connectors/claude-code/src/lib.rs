#![forbid(unsafe_code)]

//! WP-4 Claude Code agent connector.
//!
//! **Cross-OS hold parity.** On Unix (`!platform.requires_daemon_claude_hold`) the connector
//! writes to Claude's per-session inbox socket WITHOUT `CLAUDE_CODE_MESSAGING_TOKEN` — it never
//! even reads the token — so Claude's native `crossSessionInbound` accept/hold/refuse prompt
//! stays enforced. On Windows (`requires_daemon_claude_hold == true`) the pipe requires the
//! token, which bypasses Claude's native hold, so the connector enforces the hold DAEMON-SIDE
//! before any pipe write: only owner-approved / own-ticket doorbell kinds may pass, and never
//! into a blocked or drafting session. The wire line shape lives in the hot-patchable
//! `params.inbound_line` template. Quiet notes go through the `UserPromptSubmit` hook queue.

mod door;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorEvent,
    ConnectorFactory, ConnectorManifest, ConnectorRole, ContextExcerpt, DeliveryOutcome,
    DetectedSession, IntegrationPlan, IntegrationStep, NativeSessionId, ProbeReport, ProcessRef,
    RingMode, RingOptions, RungProbe, SessionContext, SessionState,
};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Map, Value, json};

use crate::door::{Door, DoorError, HooksDirDoor, InboxSocketDoor};

pub const CONNECTOR_ID: &str = "claude-code";
pub const SOCKET_RUNG: &str = "claude-inbox-socket";
pub const HOOKS_RUNG: &str = "claude-hooks";
/// Inbox socket path exported by Claude Code (safe to read on every OS).
pub const SOCKET_ENV: &str = "CLAUDE_CODE_MESSAGING_SOCKET";
/// Pipe token — read ONLY when `requires_daemon_claude_hold` (Windows).
pub const TOKEN_ENV: &str = "CLAUDE_CODE_MESSAGING_TOKEN";
const MANIFEST_TOML: &str = include_str!("../connector.toml");
const DEFAULT_LINE: &str = r#"{"type":"message","from":"agent-chat","text":"${text}"}"#;
const DEFAULT_TOKEN_LINE: &str =
    r#"{"type":"message","from":"agent-chat","token":"${token}","text":"${text}"}"#;

/// Compiled capability ceiling (Law L8).
pub const CEILING: [Capability; 6] = [
    Capability::Discover,
    Capability::ReportState,
    Capability::WakeIdle,
    Capability::NoteNoWake,
    Capability::CorrelateReply,
    Capability::ReadContext,
];

pub struct ClaudeCodeConnector {
    manifest: ConnectorManifest,
    env: ConnectorEnv,
    socket: Arc<dyn Door>,
    hooks: Arc<dyn Door>,
}

impl core::fmt::Debug for ClaudeCodeConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClaudeCodeConnector")
            .finish_non_exhaustive()
    }
}

fn map_err(e: DoorError) -> ConnectorError {
    match e {
        DoorError::Rejected { code, message } => {
            ConnectorError::Unavailable(format!("claude refused ({code}): {message}"))
        }
        DoorError::Timeout | DoorError::Uncertain(_) => ConnectorError::Timeout,
        DoorError::Unreachable(m) => ConnectorError::Unavailable(m),
        DoorError::Drift(m) => ConnectorError::Drift(m),
    }
}

/// JSON-escapes `value` for embedding inside a JSON string template.
fn json_escape(value: &str) -> String {
    let quoted = Value::String(value.to_string()).to_string();
    quoted[1..quoted.len() - 1].to_string()
}

/// Renders the hot-patchable inbound line template (`${text}`, `${token}` only) in a single
/// pass so placeholder strings inside `text` or `token` can never be double-substituted.
#[must_use]
pub fn render_line(template: &str, text: &str, token: Option<&str>) -> String {
    let escaped_text = json_escape(text);
    let escaped_token = token.map(json_escape);
    let mut out = String::with_capacity(template.len() + escaped_text.len());
    let mut rest = template;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("${text}") {
            out.push_str(&escaped_text);
            rest = after;
        } else if let Some(after) = rest.strip_prefix("${token}")
            && let Some(tok) = &escaped_token
        {
            out.push_str(tok);
            rest = after;
        } else {
            let Some(ch) = rest.chars().next() else {
                break;
            };
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

fn parse_state(raw: &str) -> SessionState {
    serde_json::from_value(Value::String(raw.to_string())).unwrap_or(SessionState::Unknown)
}

fn normalized_basename(raw: &str) -> String {
    let tail = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    tail.trim().trim_end_matches(".exe").to_ascii_lowercase()
}

fn is_claude_name(name: &str) -> bool {
    matches!(name, "claude" | "claude-code")
}

fn is_claude_process(name: &str, exe: Option<&std::path::Path>, cmdline: &[String]) -> bool {
    let argv0 = cmdline.first().map(String::as_str).unwrap_or_default();
    let norm_argv0 = argv0.replace('\\', "/").to_ascii_lowercase();
    let norm_exe = exe
        .map(|p| p.to_string_lossy().replace('\\', "/").to_ascii_lowercase())
        .unwrap_or_default();
    // Exclude macOS Claude Desktop GUI app bundles (e.g. /Applications/Claude.app/Contents/MacOS/Claude)
    // and their Electron helper processes — those are never Claude Code CLI sessions.
    if norm_exe.contains(".app/contents/") || norm_argv0.contains(".app/contents/") {
        return false;
    }
    if is_claude_name(&normalized_basename(name)) {
        return true;
    }
    let argv0_base = normalized_basename(argv0);
    if is_claude_name(&argv0_base) {
        return true;
    }
    if norm_argv0.contains("/claude/versions/") || norm_exe.contains("/claude/versions/") {
        return true;
    }
    if matches!(argv0_base.as_str(), "node" | "bun" | "deno") {
        for arg in cmdline.iter().skip(1).take(3) {
            let norm_arg = arg.replace('\\', "/").to_ascii_lowercase();
            if norm_arg.contains("/@anthropic-ai/claude-code/")
                || is_claude_name(&normalized_basename(arg))
            {
                return true;
            }
        }
    }
    false
}

impl ClaudeCodeConnector {
    fn with_doors(
        manifest: ConnectorManifest,
        env: ConnectorEnv,
        socket: Arc<dyn Door>,
        hooks: Arc<dyn Door>,
    ) -> Self {
        Self {
            manifest,
            env,
            socket,
            hooks,
        }
    }

    fn rung(&self, id: &str) -> bool {
        self.manifest.rungs.iter().any(|r| r.id == id)
    }

    fn param<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        self.manifest
            .params
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or(default)
    }

    fn daemon_hold(&self) -> bool {
        self.env.platform.requires_daemon_claude_hold
    }

    fn claude_processes(&self) -> Vec<ProcessRef> {
        self.env
            .processes
            .list_processes()
            .into_iter()
            .filter(|p| is_claude_process(&p.name, p.exe.as_deref(), &p.cmdline))
            .map(|p| ProcessRef {
                pid: p.pid,
                started_at_ms: p.started_at_ms,
            })
            .collect()
    }

    /// `pid@started_at_ms` -> live process (PID reuse rejected).
    fn process_of(&self, session: &NativeSessionId) -> Result<ProcessRef, ConnectorError> {
        let (pid, started) = session
            .0
            .split_once('@')
            .and_then(|(p, s)| Some((p.parse::<u32>().ok()?, s.parse::<u64>().ok()?)))
            .ok_or_else(|| ConnectorError::SessionNotFound(session.0.clone()))?;
        self.claude_processes()
            .into_iter()
            .find(|p| p.pid.0 == pid && p.started_at_ms == started)
            .ok_or_else(|| ConnectorError::SessionNotFound(session.0.clone()))
    }

    fn env_var(&self, process: ProcessRef, name: &str) -> Option<String> {
        self.env
            .processes
            .env_vars(process.pid, &[name])
            .into_iter()
            .find(|(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| v.as_str().to_string())
    }

    async fn hook_state(
        &self,
        session: &NativeSessionId,
    ) -> Result<(SessionState, Value), ConnectorError> {
        let v = self
            .hooks
            .call("state.read", json!({ "session": session.0 }))
            .await
            .map_err(map_err)?;
        let state = v
            .get("state")
            .and_then(Value::as_str)
            .ok_or_else(|| ConnectorError::Drift("hook state lacks `state`".to_string()))?;
        Ok((parse_state(state), v))
    }

    /// Daemon-side hold (Windows only): owner-approved or own-ticket doorbells only.
    fn daemon_hold_allows(&self, doorbell: &Doorbell) -> bool {
        let kind = serde_json::to_value(doorbell.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        self.manifest
            .params
            .get("windows_hold_allow_kinds")
            .and_then(Value::as_array)
            .map_or_else(
                || matches!(kind.as_str(), "reply_ready" | "approved_request"),
                |kinds| kinds.iter().filter_map(Value::as_str).any(|k| k == kind),
            )
    }

    pub(crate) async fn ring_doorbell(
        &self,
        session: &NativeSessionId,
        doorbell: &Doorbell,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        if !self.rung(SOCKET_RUNG) {
            return Err(ConnectorError::Unavailable(format!(
                "rung `{SOCKET_RUNG}` disabled"
            )));
        }
        let process = self.process_of(session)?;
        let socket = self.env_var(process, SOCKET_ENV).ok_or_else(|| {
            ConnectorError::Unavailable("session exports no inbox socket".to_string())
        })?;
        let (state, _) = self.hook_state(session).await?;
        match state {
            SessionState::Blocked | SessionState::HumanDrafting => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            // No readable hook state means nothing showed the session idle: an `IdleOnly` wake
            // is not owed (#469).
            SessionState::Busy | SessionState::Unknown if options.mode == RingMode::IdleOnly => {
                return Ok(DeliveryOutcome::Refused { state });
            }
            _ => {}
        }
        let line = if self.daemon_hold() {
            // Windows: the token bypasses Claude's native hold, so enforce the security hold
            // daemon-side FIRST (only approved/own-ticket doorbells pass; blocked/drafting/unknown
            // states fail closed, while busy sessions deliver directly under default steer mode).
            if !self.daemon_hold_allows(doorbell) {
                return Ok(DeliveryOutcome::Refused {
                    state: SessionState::Blocked,
                });
            }
            if state == SessionState::Unknown {
                return Ok(DeliveryOutcome::Refused { state });
            }
            let token = self
                .env_var(process, TOKEN_ENV)
                .ok_or_else(|| ConnectorError::Unavailable("pipe token unavailable".to_string()))?;
            render_line(
                self.param("inbound_line_with_token", DEFAULT_TOKEN_LINE),
                &doorbell.render(),
                Some(&token),
            )
        } else {
            // Unix: tokenless, so Claude's native crossSessionInbound prompt stays in force.
            render_line(
                self.param("inbound_line", DEFAULT_LINE),
                &doorbell.render(),
                None,
            )
        };
        match self
            .socket
            .call("inbound", json!({ "socket": socket, "line": line }))
            .await
        {
            Ok(v) => Ok(match v.get("status").and_then(Value::as_str) {
                Some("accepted" | "written") => DeliveryOutcome::Delivered { native_turn: None },
                Some("held") => DeliveryOutcome::Queued,
                Some("refused") => DeliveryOutcome::Refused {
                    state: SessionState::Blocked,
                },
                _ => DeliveryOutcome::Uncertain,
            }),
            Err(DoorError::Timeout | DoorError::Uncertain(_)) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => Err(map_err(e)),
        }
    }

    pub(crate) async fn note_plain(
        &self,
        session: &NativeSessionId,
        note: &QuietNote,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        if !self.rung(HOOKS_RUNG) {
            return Err(ConnectorError::Unavailable(format!(
                "rung `{HOOKS_RUNG}` disabled"
            )));
        }
        self.hooks
            .call(
                "note.queue",
                json!({ "session": session.0, "text": note.render() }),
            )
            .await
            .map_err(map_err)?;
        Ok(DeliveryOutcome::Queued)
    }
}

#[async_trait]
impl Connector for ClaudeCodeConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        CEILING.into_iter().collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let procs = self.claude_processes();
        let with_socket = procs
            .iter()
            .filter(|p| self.env_var(**p, SOCKET_ENV).is_some())
            .count();
        Ok(ProbeReport {
            connector_id: CONNECTOR_ID.to_string(),
            harness_version: None,
            available: true,
            rungs: self
                .manifest
                .rungs
                .iter()
                .map(|r| RungProbe {
                    rung_id: r.id.clone(),
                    available: r.id != SOCKET_RUNG || with_socket > 0 || procs.is_empty(),
                    detail: Some(format!(
                        "{} claude session(s), {with_socket} with inbox socket",
                        procs.len()
                    )),
                })
                .collect(),
        })
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        let mut out = Vec::new();
        for process in self.claude_processes() {
            let native = NativeSessionId(format!("{}@{}", process.pid.0, process.started_at_ms));
            let (state, hook) = match self.hook_state(&native).await {
                Ok(v) => v,
                Err(ConnectorError::Drift(m)) => return Err(ConnectorError::Drift(m)),
                Err(_) => (SessionState::Unknown, Value::Null),
            };
            let mut metadata = Map::new();
            let socket = self.env_var(process, SOCKET_ENV);
            if let Some(s) = &socket {
                metadata.insert("inbox_socket".to_string(), json!(s));
            }
            if socket.is_none() || (self.daemon_hold() && state == SessionState::Unknown) {
                metadata.insert("wake_suppressed".to_string(), json!(true));
            }
            let info = self.env.processes.info(process.pid);
            out.push(DetectedSession {
                title: hook
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("Claude Code")
                    .to_string(),
                native_id: native,
                connector_id: CONNECTOR_ID.to_string(),
                role: ConnectorRole::Agent,
                state,
                process: Some(process),
                cwd: info.and_then(|i| i.cwd),
                repo_root: None,
                harness_version: None,
                metadata,
            });
        }
        Ok(out)
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        self.process_of(session)?;
        Ok(self.hook_state(session).await?.0)
    }

    async fn ring(
        &self,
        session: &NativeSessionId,
        doorbell: Cleared<Doorbell>,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.ring_doorbell(session, doorbell.get(), options).await
    }

    async fn note(
        &self,
        session: &NativeSessionId,
        note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.note_plain(session, note.get()).await
    }

    async fn context(
        &self,
        session: &NativeSessionId,
        max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        let v = self
            .hooks
            .call(
                "transcript.tail",
                json!({ "session": session.0, "max_bytes": max_bytes }),
            )
            .await
            .map_err(map_err)?;
        let text = v
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| ConnectorError::Drift("transcript tail lacks `text`".to_string()))?;
        let mut start = text.len().saturating_sub(max_bytes);
        while !text.is_char_boundary(start) {
            start += 1;
        }
        Ok(SessionContext {
            excerpts: vec![ContextExcerpt {
                source: format!("claude-code:{}", session.0),
                content: text[start..].to_string(),
            }],
            truncated: start > 0 || v.get("truncated").and_then(Value::as_bool) == Some(true),
            ..SessionContext::default()
        })
    }

    fn events(&self) -> BoxStream<'static, ConnectorEvent> {
        Box::pin(stream::empty())
    }

    async fn integration_plan(&self) -> Result<IntegrationPlan, ConnectorError> {
        Ok(IntegrationPlan {
            connector_id: CONNECTOR_ID.to_string(),
            already_configured: false,
            steps: ["SessionStart", "UserPromptSubmit", "PreToolUse", "Stop"]
                .into_iter()
                .map(|hook| IntegrationStep {
                    description: format!(
                        "Register the `agentchat hook claude {hook}` command hook in ~/.claude/settings.json"
                    ),
                    target_path: Some(PathBuf::from("~/.claude/settings.json")),
                    reversible: true,
                })
                .collect(),
        })
    }

    async fn apply_integration(&self, _plan: &IntegrationPlan) -> Result<(), ConnectorError> {
        Err(ConnectorError::Unavailable(
            "hook registration is applied by the CLI `setup` flow with explicit consent"
                .to_string(),
        ))
    }
}

pub fn bundled_manifest() -> Result<ConnectorManifest, ConnectorError> {
    toml::from_str(MANIFEST_TOML).map_err(|e| ConnectorError::InvalidManifest(e.to_string()))
}

fn fallback_manifest() -> ConnectorManifest {
    ConnectorManifest {
        schema: agentchat_connector_api::CONNECTOR_MANIFEST_SCHEMA,
        id: CONNECTOR_ID.to_string(),
        name: "Claude Code".to_string(),
        version: semver::Version::new(0, 1, 0),
        role: ConnectorRole::Agent,
        detect: Vec::new(),
        max_capabilities: CEILING.into_iter().collect(),
        rungs: Vec::new(),
        runtime: agentchat_connector_api::Runtime::Builtin,
        params: Map::new(),
        used_surface: agentchat_connector_api::UsedSurface::default(),
    }
}

fn validate(manifest: &ConnectorManifest) -> Result<(), ConnectorError> {
    if manifest.id != CONNECTOR_ID {
        return Err(ConnectorError::InvalidManifest(format!(
            "manifest id `{}`",
            manifest.id
        )));
    }
    let ceiling: BTreeSet<Capability> = CEILING.into_iter().collect();
    if !manifest.max_capabilities.is_subset(&ceiling) {
        return Err(ConnectorError::CeilingExceeded(
            "claude-code manifest exceeds ceiling".to_string(),
        ));
    }
    for (key, needs_token) in [("inbound_line", false), ("inbound_line_with_token", true)] {
        if let Some(t) = manifest.params.get(key).and_then(Value::as_str)
            && (!t.contains("${text}") || (t.contains("${token}") != needs_token))
        {
            return Err(ConnectorError::InvalidManifest(format!(
                "bad `{key}` template"
            )));
        }
    }
    Ok(())
}

#[derive(Debug)]
struct Factory;

impl ConnectorFactory for Factory {
    fn default_manifest(&self) -> ConnectorManifest {
        bundled_manifest().unwrap_or_else(|_| fallback_manifest())
    }

    fn create(
        &self,
        manifest: ConnectorManifest,
        env: ConnectorEnv,
    ) -> Result<Arc<dyn Connector>, ConnectorError> {
        validate(&manifest)?;
        let socket = InboxSocketDoor {
            env: env.clone(),
            timeout_ms: manifest
                .params
                .get("ack_timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(3_000),
            ack_expected: manifest
                .params
                .get("ack_expected")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        };
        let hooks = HooksDirDoor {
            root: env.state_dir.join("claude-code"),
        };
        Ok(Arc::new(ClaudeCodeConnector::with_doors(
            manifest,
            env,
            Arc::new(socket),
            Arc::new(hooks),
        )))
    }
}

/// Frozen WP-0 factory entry point.
#[must_use]
pub fn factory() -> Box<dyn ConnectorFactory> {
    Box::new(Factory)
}

#[cfg(test)]
#[path = "../../conformance/harness.rs"]
#[macro_use]
mod harness;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use agentchat_testkit::FakeSpawner;
    use serde_json::json;

    use super::*;
    use crate::harness::replay::ReplayScript;
    use crate::harness::{
        Replay, assert_doorbell_only, doorbell, hostile_doorbell, run_all, run_one,
    };

    replay_door!();
    replay_target!(ClaudeCodeConnector);

    fn build(
        replay: Replay,
        scenario: &crate::harness::replay::Scenario,
    ) -> Box<dyn crate::harness::Target> {
        let (env, _) = crate::harness::env(&scenario.env, Arc::new(FakeSpawner::default()));
        Box::new(ClaudeCodeConnector::with_doors(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
            Arc::new(ReplayDoor::new(replay, "hooks")),
        ))
    }

    fn proc_env(os_windows: bool) -> Value {
        json!({
            "os": if os_windows { "windows" } else { "linux" },
            "requires_daemon_claude_hold": os_windows,
            "processes": [{
                "pid": 300, "started_at_ms": 3000, "name": "claude", "cmdline": ["claude"],
                "env": {
                    "CLAUDE_CODE_MESSAGING_SOCKET": "/run/claude-300.sock",
                    "CLAUDE_CODE_MESSAGING_TOKEN": "tok-SECRET-300"
                }
            }]
        })
    }

    #[tokio::test]
    async fn tier1_replay_conformance() {
        assert!(run_all(env!("CARGO_MANIFEST_DIR"), build).await >= 8);
    }

    #[tokio::test]
    async fn doorbell_only() {
        let bell = hostile_doorbell();
        let (out, observed) = run_one(
            env!("CARGO_MANIFEST_DIR"),
            "idle_wake_doorbell_only",
            &bell,
            build,
        )
        .await;
        assert_eq!(out["outcome"], "delivered");
        assert_doorbell_only(&observed, &bell);
    }

    #[tokio::test]
    async fn no_token_on_unix() {
        let (_, observed) = run_one(
            env!("CARGO_MANIFEST_DIR"),
            "idle_wake_doorbell_only",
            &doorbell(),
            build,
        )
        .await;
        let inbound = observed.iter().find(|c| c.method == "inbound").unwrap();
        let line = inbound.params["line"].as_str().unwrap();
        assert!(
            !line.contains("tok-SECRET-300"),
            "Unix must never send the pipe token"
        );
        assert!(
            !line.contains("token"),
            "Unix inbound line has no token field: {line}"
        );
        let parsed: Value = serde_json::from_str(line).unwrap();
        assert_eq!(parsed["text"], doorbell().render());
        // Discovery never surfaces the token either.
        let (out, _) = run_one(env!("CARGO_MANIFEST_DIR"), "discover", &doorbell(), build).await;
        assert!(!out.to_string().contains("tok-SECRET-300"));
    }

    #[tokio::test]
    async fn windows_daemon_hold() {
        let script = |extra: &str| {
            ReplayScript::parse(&format!(
                "{{\"scenario\":\"x\",\"op\":\"ring\",\"expect\":{{}}}}\n{{\"door\":\"hooks\",\"method\":\"state.read\",\"params\":{{\"session\":\"300@3000\"}},\"result\":{{\"state\":\"idle\"}}}}\n{extra}"
            ))
            .unwrap()
        };
        let connector = |replay: &Replay| {
            let (env, _) = crate::harness::env(&proc_env(true), Arc::new(FakeSpawner::default()));
            ClaudeCodeConnector::with_doors(
                bundled_manifest().unwrap(),
                env,
                Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
                Arc::new(ReplayDoor::new(replay.clone(), "hooks")),
            )
        };
        let s = NativeSessionId("300@3000".to_string());

        // A doorbell kind that is neither an own-ticket reply nor owner-approved is HELD
        // daemon-side: zero pipe writes.
        let replay = Replay::new(script(""));
        let c = connector(&replay);
        let note_bell: Doorbell = serde_json::from_value(json!({
            "kind": "note_available", "from": "Lium", "thread_label": "billing-api",
            "ticket": crate::harness::TICKET,
        }))
        .unwrap();
        let out = c
            .ring_doorbell(&s, &note_bell, RingOptions::default())
            .await
            .unwrap();
        assert_eq!(
            out,
            DeliveryOutcome::Refused {
                state: SessionState::Blocked
            }
        );
        replay.check(&json!({})).unwrap();
        assert!(replay.observed().iter().all(|o| o.method != "inbound"));

        // An owner-approved / reply doorbell passes the daemon hold and carries the token.
        let replay = Replay::new(script(
            r#"{"door":"local_socket","method":"inbound","params":{"socket":"/run/claude-300.sock","line":"$ANY"},"result":{"status":"accepted"}}"#,
        ));
        let c = connector(&replay);
        let out = c
            .ring_doorbell(&s, &doorbell(), RingOptions::default())
            .await
            .unwrap();
        assert_eq!(out, DeliveryOutcome::Delivered { native_turn: None });
        let line = replay.observed().last().unwrap().params["line"]
            .as_str()
            .unwrap()
            .to_string();
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["token"], "tok-SECRET-300");
        assert_eq!(parsed["text"], doorbell().render());

        // Busy sessions deliver directly on Windows under default steer mode when the daemon hold
        // allows the doorbell kind (while explicit IdleOnly and unknown state still refuse).
        let replay = Replay::new(
            ReplayScript::parse(
                r#"{"scenario":"x","op":"ring","expect":{}}
{"door":"hooks","method":"state.read","params":{"session":"300@3000"},"result":{"state":"busy"}}
{"door":"local_socket","method":"inbound","params":{"socket":"/run/claude-300.sock","line":"$ANY"},"result":{"status":"accepted"}}"#,
            )
            .unwrap(),
        );
        let c = connector(&replay);
        let out = c
            .ring_doorbell(&s, &doorbell(), RingOptions::default())
            .await
            .unwrap();
        assert_eq!(out, DeliveryOutcome::Delivered { native_turn: None });

        let replay = Replay::new(
            ReplayScript::parse(
                "{\"scenario\":\"x\",\"op\":\"ring\",\"expect\":{}}\n{\"door\":\"hooks\",\"method\":\"state.read\",\"params\":{\"session\":\"300@3000\"},\"result\":{\"state\":\"busy\"}}",
            )
            .unwrap(),
        );
        let c = connector(&replay);
        let out = c
            .ring_doorbell(
                &s,
                &doorbell(),
                RingOptions {
                    mode: RingMode::IdleOnly,
                    ..RingOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            DeliveryOutcome::Refused {
                state: SessionState::Busy
            }
        );
    }

    #[tokio::test]
    async fn inbound_line_template_is_hot_patchable() {
        let mut m = bundled_manifest().unwrap();
        m.params.insert(
            "inbound_line".to_string(),
            json!(r#"{"kind":"peer_doorbell","body":"${text}","v":2}"#),
        );
        validate(&m).unwrap();
        m.params.insert(
            "inbound_line".to_string(),
            json!(r#"{"token":"${token}","body":"${text}"}"#),
        );
        assert!(
            validate(&m).is_err(),
            "unix template may not reference the token"
        );
        assert_eq!(
            render_line(r#"{"t":"${text}"}"#, "a \"quoted\" \\ line", None),
            r#"{"t":"a \"quoted\" \\ line"}"#
        );
        // Single-pass: `${token}` inside `text` must never expand to the secret token.
        assert_eq!(
            render_line(
                r#"{"text":"${text}","token":"${token}"}"#,
                "literal ${token}",
                Some("SECRET")
            ),
            r#"{"text":"literal ${token}","token":"SECRET"}"#
        );
    }

    #[tokio::test]
    async fn pid_reuse_is_session_not_found() {
        let (env, _) = crate::harness::env(&proc_env(false), Arc::new(FakeSpawner::default()));
        let replay = Replay::new(
            ReplayScript::parse(r#"{"scenario":"x","op":"ring","expect":{}}"#).unwrap(),
        );
        let c = ClaudeCodeConnector::with_doors(
            bundled_manifest().unwrap(),
            env,
            Arc::new(ReplayDoor::new(replay.clone(), "local_socket")),
            Arc::new(ReplayDoor::new(replay.clone(), "hooks")),
        );
        let stale = NativeSessionId("300@1".to_string());
        assert!(matches!(
            c.ring_doorbell(&stale, &doorbell(), RingOptions::default())
                .await,
            Err(ConnectorError::SessionNotFound(_))
        ));
        assert!(replay.observed().is_empty());
    }

    #[tokio::test]
    async fn hooks_dir_door_round_trip() {
        let root =
            std::env::temp_dir().join(format!("agentchat-claude-hooks-{}", std::process::id()));
        let door = HooksDirDoor { root: root.clone() };
        std::fs::create_dir_all(root.join("sessions")).unwrap();
        let transcript = root.join("t.jsonl");
        std::fs::write(&transcript, "line-1\nline-2\n").unwrap();
        std::fs::write(
            root.join("sessions/300@3000.json"),
            json!({"state": "idle", "transcript_path": transcript}).to_string(),
        )
        .unwrap();
        assert_eq!(
            door.call("state.read", json!({"session": "300@3000"}))
                .await
                .unwrap()["state"],
            "idle"
        );
        assert_eq!(
            door.call("state.read", json!({"session": "9@9"}))
                .await
                .unwrap()["state"],
            "unknown"
        );
        door.call(
            "note.queue",
            json!({"session": "300@3000", "text": "[agent-chat] note"}),
        )
        .await
        .unwrap();
        let queued = std::fs::read_to_string(root.join("notes/300@3000.ndjson")).unwrap();
        assert!(queued.contains("[agent-chat] note"));
        let tail = door
            .call(
                "transcript.tail",
                json!({"session": "300@3000", "max_bytes": 7}),
            )
            .await
            .unwrap();
        assert_eq!(tail["text"], "line-2\n");
        assert!(
            door.call("state.read", json!({"session": "../../etc"}))
                .await
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bundled_manifest_parses_within_ceiling() {
        validate(&bundled_manifest().unwrap()).unwrap();
    }

    #[test]
    fn macos_versioned_symlink_and_node_claude_processes_are_detected() {
        use std::path::Path;

        // macOS native symlinked binary where sysinfo sets `name = "2.1.341"`.
        assert!(is_claude_process(
            "2.1.341",
            Some(Path::new(
                "/Users/andres/.local/share/claude/versions/2.1.341"
            )),
            &["claude".to_string()],
        ));
        // Full versioned path directly in argv0 even without `exe`.
        assert!(is_claude_process(
            "2.1.341",
            None,
            &["/Users/andres/.local/share/claude/versions/2.1.341".to_string()],
        ));
        // Empty cmdline (SIP / hardened runtime) with versioned `exe`.
        assert!(is_claude_process(
            "2.1.341",
            Some(Path::new(
                "/Users/andres/.local/share/claude/versions/2.1.341"
            )),
            &[],
        ));
        // Bare `argv0 = "claude"` when `name` differs.
        assert!(is_claude_process("2.1.341", None, &["claude".to_string()],));
        // Homebrew npm Node wrapper.
        assert!(is_claude_process(
            "node",
            Some(Path::new("/opt/homebrew/bin/node")),
            &[
                "/opt/homebrew/bin/node".to_string(),
                "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js".to_string(),
            ],
        ));
        // Bun / Deno wrapper pointing to a claude binary.
        assert!(is_claude_process(
            "bun",
            None,
            &[
                "bun".to_string(),
                "--smol".to_string(),
                "/usr/local/bin/claude-code".to_string(),
            ],
        ));
        // Unrelated processes and our own hook CLI are never mistaken for Claude Code.
        assert!(!is_claude_process(
            "node",
            Some(Path::new("/opt/homebrew/bin/node")),
            &["node".to_string(), "/opt/app/server.js".to_string()],
        ));
        assert!(!is_claude_process(
            "agentchat",
            Some(Path::new("/Users/andres/.local/bin/agentchat")),
            &[
                "agentchat".to_string(),
                "hook".to_string(),
                "claude".to_string(),
                "PreToolUse".to_string(),
            ],
        ));
        // Claude Desktop macOS Electron app must never be mistaken for a Claude Code CLI session.
        assert!(!is_claude_process(
            "Claude",
            Some(Path::new("/Applications/Claude.app/Contents/MacOS/Claude")),
            &["/Applications/Claude.app/Contents/MacOS/Claude".to_string()],
        ));
    }
}
