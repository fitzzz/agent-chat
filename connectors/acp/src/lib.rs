#![forbid(unsafe_code)]

//! WP-4 shared ACP connector — the ONLY crate allowed to depend on the quarantined
//! `agent-client-protocol = "5.7.0"` (Rule A7).
//!
//! - **Spawn-owned sessions**: [`AcpConnector::spawn_session`] starts an agent from a
//!   `params.agents` descriptor (Gemini CLI, Claude Code ACP, Goose, ...), performs
//!   `initialize` + `session/new`, and rings sessions it owns. It REFUSES to spawn a second
//!   stdio process over an agent TUI already running in the same directory — those are reached
//!   through `agentchat acp-proxy -- <cmd>` (see [`proxy::ProxyTap`]) or via resumable ACP
//!   session discovery below.
//! - **Resumable ACP sessions** (`discover_existing = true`, e.g. Antigravity `agy acp --stdio`):
//!   discovers live interactive sessions via ACP `session/list` matched to running processes by
//!   explicit session flag or `(cwd, updatedAt)`. Only owner-approved incoming requests
//!   (`DoorbellKind::ApprovedRequest`) wake a dedicated per-turn ACP child (`initialize` ->
//!   optional `authenticate` -> `session/fork` when supported else `session/resume` / `session/load`
//!   -> `session/prompt`, closing forked sessions cleanly on `stopReason`) whose child PID is
//!   published as `wake_pid` so its MCP shim binds to the same kernel-attested `EndpointId`.
//!   Replies and quiet notes (`ReplyReady` / `NoteAvailable`) return `DeliveryOutcome::Queued`
//!   without spawning a background child so they are never stolen from the user's open TUI.
//! - Doorbells are ACP `session/prompt` text blocks carrying ONLY the daemon-authored rendering.
//! - Agent permission requests on daemon-spawned ACP sessions are answered `cancelled`; never approved.

mod door;
pub mod proxy;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use agent_client_protocol::schema::ProtocolVersion;
use agent_client_protocol::v1::schema::{
    AGENT_METHOD_NAMES, ContentBlock, InitializeRequest, NewSessionRequest, PromptRequest,
};
use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorEvent,
    ConnectorFactory, ConnectorManifest, ConnectorRole, DeliveryOutcome, DetectedSession,
    IntegrationPlan, NativeSessionId, ProbeReport, ProcessRef, RingOptions, RungProbe,
    SessionContext, SessionState,
};
use agentchat_policy::{Cleared, Doorbell, DoorbellKind, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Map, Value, json};

use crate::door::{AcpProcessDoor, Door, DoorError, OnPromptDone};

pub const CONNECTOR_ID: &str = "acp";
pub const RUNG_ID: &str = "acp-stdio";
const MANIFEST_TOML: &str = include_str!("../connector.toml");
/// Small grace window (5 s) when matching a bare interactive process's start time against an
/// ACP session's `updatedAt` timestamp so newly opened sessions never steal stale conversations.
const FRESH_SESSION_GRACE_MS: u64 = 5_000;
/// Threshold distinguishing real Unix-epoch milliseconds (> year 2001) from synthetic test clocks.
const REAL_EPOCH_MS_FLOOR: u64 = 1_000_000_000_000;

/// Compiled capability ceiling (Law L8).
pub const CEILING: [Capability; 4] = [
    Capability::Discover,
    Capability::ReportState,
    Capability::WakeIdle,
    Capability::CorrelateReply,
];

/// One agent descriptor from `params.agents` (reused by the 40+ ACP agents).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentDescriptor {
    pub name: String,
    pub display_name: Option<String>,
    pub command: String,
    pub args: Vec<String>,
    pub env_passthrough: Vec<String>,
    pub auth_method: Option<String>,
    pub process_names: Vec<String>,
    pub discover_existing: bool,
}

impl AgentDescriptor {
    fn display_label(&self) -> &str {
        self.display_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.name)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AcpCapabilities {
    supports_list: bool,
    supports_fork: bool,
    supports_close: bool,
    supports_resume: bool,
    supports_load: bool,
}

struct Owned {
    agent: String,
    cwd: PathBuf,
    state: SessionState,
    door: Arc<dyn Door>,
}

struct DiscoveryClient {
    door: Arc<AcpProcessDoor>,
    caps: AcpCapabilities,
}

#[derive(Clone, Debug)]
struct DiscoveredSession {
    agent: String,
    display_name: String,
    raw_session_id: String,
    cwd: PathBuf,
    title: String,
    supports_fork: bool,
    supports_close: bool,
    supports_resume: bool,
    supports_load: bool,
}

#[derive(Clone, Debug)]
struct ListedSession {
    session_id: String,
    cwd: PathBuf,
    title: Option<String>,
    updated_at_ms: Option<u64>,
}

#[derive(Clone, Debug)]
struct LiveProc {
    process: ProcessRef,
    name: String,
    cwd: Option<PathBuf>,
    cmdline: Vec<String>,
}

struct DiscoverSnapshot<'a> {
    all_procs: &'a [LiveProc],
    active_ring_pids: &'a BTreeMap<String, Option<u32>>,
    home: Option<&'a Path>,
}

struct ActiveRing {
    child_pid: Option<u32>,
    door: Arc<AcpProcessDoor>,
    forked_session_id: Option<String>,
    supports_close: bool,
}

pub struct AcpConnector {
    manifest: ConnectorManifest,
    env: ConnectorEnv,
    owned: Mutex<BTreeMap<String, Owned>>,
    discovery_doors: tokio::sync::Mutex<BTreeMap<String, DiscoveryClient>>,
    discovered: Mutex<BTreeMap<String, DiscoveredSession>>,
    active_rings: Arc<Mutex<BTreeMap<String, ActiveRing>>>,
}

impl core::fmt::Debug for AcpConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AcpConnector").finish_non_exhaustive()
    }
}

fn map_err(e: DoorError) -> ConnectorError {
    match e {
        DoorError::Rejected { code, message } => {
            ConnectorError::Unavailable(format!("ACP agent error {code}: {message}"))
        }
        DoorError::Timeout => ConnectorError::Timeout,
        DoorError::Unreachable(m) => ConnectorError::Unavailable(m),
        DoorError::Drift(m) => ConnectorError::Drift(m),
    }
}

fn json_err(e: serde_json::Error) -> ConnectorError {
    ConnectorError::Io(e.to_string())
}

fn native_key(agent: &str, raw_session_id: &str) -> String {
    format!("{agent}:{raw_session_id}")
}

fn cmdline_is_acp_server(cmdline: &[String]) -> bool {
    cmdline.iter().skip(1).any(|arg| {
        matches!(
            arg.as_str(),
            "acp" | "--acp" | "--experimental-acp" | "acp-proxy"
        )
    })
}

fn extract_session_id_from_cmdline(cmdline: &[String]) -> Option<String> {
    let mut iter = cmdline.iter().skip(1);
    while let Some(arg) = iter.next() {
        for prefix in ["--conversation=", "--resume=", "--session="] {
            if let Some(rest) = arg.strip_prefix(prefix)
                && !rest.is_empty()
            {
                return Some(rest.to_string());
            }
        }
        if matches!(
            arg.as_str(),
            "--conversation" | "--resume" | "-r" | "--session"
        ) && let Some(val) = iter.next()
            && !val.is_empty()
            && !val.starts_with('-')
        {
            return Some(val.clone());
        }
    }
    None
}

fn proc_matches_descriptor(proc_name: &str, desc: &AgentDescriptor) -> bool {
    let norm = proc_name
        .trim()
        .trim_end_matches(".exe")
        .to_ascii_lowercase();
    if desc.process_names.is_empty() {
        let cmd_base = Path::new(&desc.command)
            .file_name()
            .map(|n| {
                n.to_string_lossy()
                    .trim_end_matches(".exe")
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();
        !cmd_base.is_empty() && norm == cmd_base
    } else {
        desc.process_names
            .iter()
            .any(|p| norm == p.trim_end_matches(".exe").to_ascii_lowercase())
    }
}

/// Parses an RFC 3339 timestamp (e.g. `2026-12-09T21:45:51Z`, optional fractional seconds and
/// `±HH:MM` offset) into Unix epoch milliseconds without extra dependencies.
fn parse_rfc3339_ms(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.len() < 20 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let minute: i64 = s.get(14..16)?.parse().ok()?;
    let second: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let rest = s.get(19..)?;
    let (millis, tz) = if let Some(after_dot) = rest.strip_prefix('.') {
        let digit_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        let frac = after_dot.get(..digit_len)?;
        let mut ms = 0u64;
        for (i, b) in frac.bytes().take(3).enumerate() {
            let mult = match i {
                0 => 100,
                1 => 10,
                _ => 1,
            };
            ms += u64::from(b - b'0') * mult;
        }
        (ms, after_dot.get(digit_len..)?)
    } else {
        (0u64, rest)
    };
    let tz_offset_secs: i64 = if tz.eq_ignore_ascii_case("z") {
        0
    } else if tz.len() == 6 && tz.as_bytes()[3] == b':' {
        let sign = match tz.as_bytes()[0] {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        let tzh: i64 = tz.get(1..3)?.parse().ok()?;
        let tzm: i64 = tz.get(4..6)?.parse().ok()?;
        sign * (tzh * 3600 + tzm * 60)
    } else {
        return None;
    };
    // Howard Hinnant's civil-from-days inverse (days since 1970-01-01).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second - tz_offset_secs;
    u64::try_from(secs)
        .ok()?
        .checked_mul(1_000)?
        .checked_add(millis)
}

fn nice_session_title(
    raw_title: Option<&str>,
    cwd: &Path,
    home: Option<&Path>,
    display_name: &str,
) -> String {
    if let Some(title) = raw_title.map(str::trim).filter(|t| !t.is_empty()) {
        return title.to_string();
    }
    if home != Some(cwd)
        && let Some(name) = cwd
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
    {
        return name;
    }
    display_name.to_string()
}

fn parse_listed_sessions(val: &Value) -> Vec<ListedSession> {
    let Some(items) = val.get("sessions").and_then(Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let session_id = item.get("sessionId")?.as_str()?.trim();
            if session_id.is_empty() {
                return None;
            }
            let cwd = item
                .get("cwd")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let title = item
                .get("title")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_string);
            let updated_at_ms = item
                .get("updatedAt")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339_ms);
            Some(ListedSession {
                session_id: session_id.to_string(),
                cwd,
                title,
                updated_at_ms,
            })
        })
        .collect()
}

async fn init_and_auth(
    door: &dyn Door,
    auth_method: Option<&str>,
) -> Result<AcpCapabilities, ConnectorError> {
    let init = door
        .call(
            AGENT_METHOD_NAMES.initialize,
            serde_json::to_value(InitializeRequest::new(ProtocolVersion::V1)).map_err(json_err)?,
        )
        .await
        .map_err(map_err)?;
    if init.get("protocolVersion").is_none() {
        return Err(ConnectorError::Drift(
            "initialize result lacks protocolVersion".to_string(),
        ));
    }
    if let Some(method) = auth_method.filter(|m| !m.is_empty()) {
        let _ = door
            .call("authenticate", json!({ "methodId": method }))
            .await
            .map_err(map_err)?;
    }
    let agent_caps = init.get("agentCapabilities");
    let session_caps = agent_caps.and_then(|c| c.get("sessionCapabilities"));
    let supports_list = session_caps.and_then(|c| c.get("list")).is_some();
    let supports_fork = session_caps.and_then(|c| c.get("fork")).is_some();
    let supports_close = session_caps.and_then(|c| c.get("close")).is_some();
    let supports_resume = session_caps.and_then(|c| c.get("resume")).is_some();
    let supports_load = agent_caps
        .and_then(|c| c.get("loadSession"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || session_caps.and_then(|c| c.get("load")).is_some();
    Ok(AcpCapabilities {
        supports_list,
        supports_fork,
        supports_close,
        supports_resume,
        supports_load,
    })
}

impl AcpConnector {
    fn new(manifest: ConnectorManifest, env: ConnectorEnv) -> Self {
        Self {
            manifest,
            env,
            owned: Mutex::new(BTreeMap::new()),
            discovery_doors: tokio::sync::Mutex::new(BTreeMap::new()),
            discovered: Mutex::new(BTreeMap::new()),
            active_rings: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Owned>> {
        self.owned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock_discovered(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, DiscoveredSession>> {
        self.discovered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock_active_rings(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, ActiveRing>> {
        self.active_rings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn rpc_timeout_ms(&self) -> u64 {
        self.manifest
            .params
            .get("rpc_timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(10_000)
    }

    fn require_rung(&self) -> Result<(), ConnectorError> {
        if self.manifest.rungs.iter().any(|r| r.id == RUNG_ID) {
            Ok(())
        } else {
            Err(ConnectorError::Unavailable(format!(
                "rung `{RUNG_ID}` disabled"
            )))
        }
    }

    /// Agent descriptors from `params.agents`.
    #[must_use]
    pub fn agents(&self) -> Vec<AgentDescriptor> {
        let strings = |v: Option<&Value>| -> Vec<String> {
            v.and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let shared_passthrough = strings(self.manifest.params.get("env_passthrough"));
        self.manifest
            .params
            .get("agents")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|a| {
                        let mut passthrough = shared_passthrough.clone();
                        passthrough.extend(strings(a.get("env_passthrough")));
                        Some(AgentDescriptor {
                            name: a.get("name")?.as_str()?.to_string(),
                            display_name: a
                                .get("display_name")
                                .and_then(Value::as_str)
                                .map(str::to_string),
                            command: a.get("command")?.as_str()?.to_string(),
                            args: strings(a.get("args")),
                            env_passthrough: passthrough,
                            auth_method: a
                                .get("auth_method")
                                .and_then(Value::as_str)
                                .map(str::to_string),
                            process_names: strings(a.get("process_names")),
                            discover_existing: a
                                .get("discover_existing")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn door_of(
        &self,
        session: &NativeSessionId,
    ) -> Result<(Arc<dyn Door>, SessionState), ConnectorError> {
        self.lock()
            .get(&session.0)
            .map(|o| (o.door.clone(), o.door.live_state().unwrap_or(o.state)))
            .ok_or_else(|| {
                ConnectorError::SessionNotFound(format!("{} is not spawn-owned", session.0))
            })
    }

    fn set_state(&self, session: &NativeSessionId, state: SessionState) {
        if let Some(o) = self.lock().get_mut(&session.0) {
            o.state = state;
        }
    }

    /// Refuses to double-spawn over a live TUI of the same agent in the same directory.
    fn live_tui_in(&self, command: &str, cwd: &Path) -> bool {
        let base = Path::new(command)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.env.processes.list_processes().iter().any(|p| {
            p.name == base && p.cwd.as_deref() == Some(cwd) && !cmdline_is_acp_server(&p.cmdline)
        })
    }

    /// Registers an owned session over an already-initialized door.
    async fn adopt(
        &self,
        agent: &str,
        cwd: &Path,
        door: Arc<dyn Door>,
    ) -> Result<NativeSessionId, ConnectorError> {
        let _ = init_and_auth(&*door, None).await?;
        let created = door
            .call(
                AGENT_METHOD_NAMES.session_new,
                serde_json::to_value(NewSessionRequest::new(cwd.to_path_buf()))
                    .map_err(json_err)?,
            )
            .await
            .map_err(map_err)?;
        let sid = created
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| ConnectorError::Drift("session/new result lacks sessionId".to_string()))?
            .to_string();
        self.lock().insert(
            sid.clone(),
            Owned {
                agent: agent.to_string(),
                cwd: cwd.to_path_buf(),
                state: SessionState::Idle,
                door,
            },
        );
        Ok(NativeSessionId(sid))
    }

    /// Spawns a NEW owned ACP session for `agent` in `cwd`.
    pub async fn spawn_session(
        &self,
        agent: &str,
        cwd: &Path,
    ) -> Result<NativeSessionId, ConnectorError> {
        self.require_rung()?;
        let desc = self
            .agents()
            .into_iter()
            .find(|a| a.name == agent)
            .ok_or_else(|| {
                ConnectorError::Unavailable(format!("no ACP descriptor for `{agent}`"))
            })?;
        if self.live_tui_in(&desc.command, cwd) {
            return Err(ConnectorError::Unavailable(format!(
                "`{}` is already running in {}; wrap it with `agentchat acp-proxy -- {}` instead of spawning a second process",
                desc.command,
                cwd.display(),
                desc.command
            )));
        }
        let door = AcpProcessDoor::spawn(
            &desc.command,
            &desc.args,
            cwd,
            &desc.env_passthrough,
            self.rpc_timeout_ms(),
        )
        .map_err(map_err)?;
        self.adopt(&desc.name, cwd, Arc::new(door)).await
    }

    async fn query_discovered_sessions(
        &self,
        desc: &AgentDescriptor,
        spawn_cwd: &Path,
    ) -> Option<(AcpCapabilities, Vec<ListedSession>)> {
        let mut doors = self.discovery_doors.lock().await;
        let needs_spawn = doors.get(&desc.name).is_none_or(|c| c.door.is_closed());
        if needs_spawn {
            doors.remove(&desc.name);
            let door = AcpProcessDoor::spawn(
                &desc.command,
                &desc.args,
                spawn_cwd,
                &desc.env_passthrough,
                self.rpc_timeout_ms(),
            )
            .ok()?;
            let door = Arc::new(door);
            let caps = init_and_auth(&*door, desc.auth_method.as_deref())
                .await
                .ok()?;
            doors.insert(desc.name.clone(), DiscoveryClient { door, caps });
        }
        let (door, caps) = {
            let client = doors.get(&desc.name)?;
            if !client.caps.supports_list
                || (!client.caps.supports_fork
                    && !client.caps.supports_resume
                    && !client.caps.supports_load)
            {
                return None;
            }
            (Arc::clone(&client.door), client.caps)
        };
        drop(doors);
        match door.call("session/list", json!({})).await {
            Ok(val) => Some((caps, parse_listed_sessions(&val))),
            Err(_) => {
                // Drop a broken discovery door so the next refresh starts cleanly.
                let mut doors = self.discovery_doors.lock().await;
                if let Some(old) = doors.remove(&desc.name) {
                    tokio::spawn(async move {
                        old.door.close_gracefully().await;
                    });
                }
                None
            }
        }
    }

    fn match_listed_to_processes(
        &self,
        desc: &AgentDescriptor,
        caps: AcpCapabilities,
        listed: &[ListedSession],
        matching_procs: &[&LiveProc],
        snap: &DiscoverSnapshot<'_>,
    ) -> Vec<DetectedSession> {
        let mut claimed_ids: BTreeSet<String> = BTreeSet::new();
        let mut matched: Vec<(Option<ProcessRef>, &ListedSession)> = Vec::new();
        let mut unmatched_procs: Vec<&LiveProc> = Vec::new();

        // Pass 1: exact session ID passed on the command line (e.g. `--conversation <uuid>`).
        for &proc in matching_procs {
            if let Some(explicit_id) = extract_session_id_from_cmdline(&proc.cmdline)
                && let Some(item) = listed.iter().find(|s| s.session_id == explicit_id)
                && claimed_ids.insert(item.session_id.clone())
            {
                matched.push((Some(proc.process), item));
            } else {
                unmatched_procs.push(proc);
            }
        }

        // Pass 2: bare interactive processes (no explicit `--conversation` flag). Sort newest
        // processes first and match the newest unclaimed session in the same `cwd` updated at or
        // after the process started so a fresh bare process never steals yesterday's thread.
        unmatched_procs.sort_by_key(|a| std::cmp::Reverse(a.process.started_at_ms));
        for proc in unmatched_procs {
            let Some(proc_cwd) = proc.cwd.as_deref() else {
                continue;
            };
            let found = listed.iter().find(|s| {
                if claimed_ids.contains(&s.session_id) || s.cwd.as_path() != proc_cwd {
                    return false;
                }
                match s.updated_at_ms {
                    Some(updated_ms) if proc.process.started_at_ms >= REAL_EPOCH_MS_FLOOR => {
                        updated_ms.saturating_add(FRESH_SESSION_GRACE_MS)
                            >= proc.process.started_at_ms
                    }
                    _ => true,
                }
            });
            if let Some(item) = found
                && claimed_ids.insert(item.session_id.clone())
            {
                matched.push((Some(proc.process), item));
            }
        }

        let display_name = desc.display_label().to_string();
        let mut emitted = Vec::new();
        let mut emitted_keys = BTreeSet::new();
        {
            let mut store = self.lock_discovered();
            for (proc_ref, item) in matched {
                let key = native_key(&desc.name, &item.session_id);
                let title =
                    nice_session_title(item.title.as_deref(), &item.cwd, snap.home, &display_name);
                let disc = DiscoveredSession {
                    agent: desc.name.clone(),
                    display_name: display_name.clone(),
                    raw_session_id: item.session_id.clone(),
                    cwd: item.cwd.clone(),
                    title: title.clone(),
                    supports_fork: caps.supports_fork,
                    supports_close: caps.supports_close,
                    supports_resume: caps.supports_resume,
                    supports_load: caps.supports_load,
                };
                store.insert(key.clone(), disc);

                let wake_pid = snap.active_ring_pids.get(&key).copied().flatten();
                let is_ringing = snap.active_ring_pids.contains_key(&key);
                let mut metadata = Map::new();
                metadata.insert("agent".to_string(), json!(desc.name));
                metadata.insert("agent_display".to_string(), json!(display_name));
                metadata.insert("acp_resumable".to_string(), json!(true));
                metadata.insert("acp_session_id".to_string(), json!(item.session_id));
                if let Some(pid) = wake_pid {
                    metadata.insert("wake_pid".to_string(), json!(pid));
                }
                emitted_keys.insert(key.clone());
                emitted.push(DetectedSession {
                    native_id: NativeSessionId(key),
                    title,
                    connector_id: CONNECTOR_ID.to_string(),
                    role: ConnectorRole::Agent,
                    state: if is_ringing {
                        SessionState::Busy
                    } else {
                        SessionState::Idle
                    },
                    process: proc_ref,
                    cwd: Some(item.cwd.clone()),
                    repo_root: None,
                    harness_version: None,
                    metadata,
                });
            }

            // Keep any currently-waking session visible even if its interactive TUI exited
            // mid-turn so the waking ACP child's MCP shim still binds to the same endpoint.
            for (key, wake_pid_opt) in snap.active_ring_pids {
                if emitted_keys.contains(key) {
                    continue;
                }
                let Some(disc) = store.get(key) else {
                    continue;
                };
                if disc.agent != desc.name {
                    continue;
                }
                let wake_ref = wake_pid_opt.and_then(|wp| {
                    snap.all_procs
                        .iter()
                        .find(|p| p.process.pid.0 == wp)
                        .map(|p| p.process)
                });
                let mut metadata = Map::new();
                metadata.insert("agent".to_string(), json!(disc.agent));
                metadata.insert("agent_display".to_string(), json!(disc.display_name));
                metadata.insert("acp_resumable".to_string(), json!(true));
                metadata.insert("acp_session_id".to_string(), json!(disc.raw_session_id));
                if let Some(pid) = wake_pid_opt {
                    metadata.insert("wake_pid".to_string(), json!(pid));
                }
                emitted.push(DetectedSession {
                    native_id: NativeSessionId(key.clone()),
                    title: disc.title.clone(),
                    connector_id: CONNECTOR_ID.to_string(),
                    role: ConnectorRole::Agent,
                    state: SessionState::Busy,
                    process: wake_ref,
                    cwd: Some(disc.cwd.clone()),
                    repo_root: None,
                    harness_version: None,
                    metadata,
                });
            }
        }
        emitted
    }

    async fn ring_discovered_on_door(
        &self,
        key: &str,
        disc: &DiscoveredSession,
        auth_method: Option<&str>,
        door: Arc<AcpProcessDoor>,
        doorbell: &Doorbell,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        let caps = match init_and_auth(&*door, auth_method).await {
            Ok(c) => c,
            Err(e) => {
                self.cleanup_active_ring(key).await;
                return Err(e);
            }
        };
        let session_params = json!({
            "sessionId": disc.raw_session_id,
            "cwd": disc.cwd,
            "mcpServers": [],
        });
        let prompt_session_id = if caps.supports_fork || disc.supports_fork {
            let forked = match door.call("session/fork", session_params).await {
                Ok(v) => v,
                Err(e) => {
                    self.cleanup_active_ring(key).await;
                    return Err(map_err(e));
                }
            };
            let Some(forked_id) = forked
                .get("sessionId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                self.cleanup_active_ring(key).await;
                return Err(ConnectorError::Drift(
                    "session/fork result lacks sessionId".to_string(),
                ));
            };
            let forked_id = forked_id.to_string();
            if let Some(ring) = self.lock_active_rings().get_mut(key) {
                ring.forked_session_id = Some(forked_id.clone());
                ring.supports_close = caps.supports_close || disc.supports_close;
            }
            forked_id
        } else {
            let resume_method = if caps.supports_resume || disc.supports_resume {
                "session/resume"
            } else if caps.supports_load || disc.supports_load {
                "session/load"
            } else {
                self.cleanup_active_ring(key).await;
                return Err(ConnectorError::Unavailable(
                    "ACP agent supports neither session/fork, session/resume, nor session/load"
                        .to_string(),
                ));
            };
            if let Err(e) = door.call(resume_method, session_params).await {
                self.cleanup_active_ring(key).await;
                return Err(map_err(e));
            }
            disc.raw_session_id.clone()
        };
        let req = PromptRequest::new(
            prompt_session_id,
            vec![ContentBlock::from(doorbell.render())],
        );
        let params = serde_json::to_value(&req).map_err(json_err)?;
        match door.call(AGENT_METHOD_NAMES.session_prompt, params).await {
            Ok(v) if v.get("stopReason").is_some() => {
                self.cleanup_active_ring(key).await;
                Ok(DeliveryOutcome::Delivered { native_turn: None })
            }
            Ok(v) if v.get("dispatched").is_some() => {
                Ok(DeliveryOutcome::Delivered { native_turn: None })
            }
            Ok(_) => Ok(DeliveryOutcome::Uncertain),
            Err(DoorError::Timeout) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => {
                self.cleanup_active_ring(key).await;
                Err(map_err(e))
            }
        }
    }

    async fn close_active_ring(ring: ActiveRing) {
        if ring.supports_close
            && let Some(fsid) = ring.forked_session_id
        {
            let _ = ring
                .door
                .call("session/close", json!({ "sessionId": fsid }))
                .await;
        }
        ring.door.close_gracefully().await;
    }

    async fn cleanup_active_ring(&self, key: &str) {
        let removed = self.lock_active_rings().remove(key);
        if let Some(ring) = removed {
            Self::close_active_ring(ring).await;
        }
    }

    fn make_ring_done_hook(&self, key: String) -> OnPromptDone {
        let active_rings = Arc::clone(&self.active_rings);
        Arc::new(move || {
            let removed = active_rings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&key);
            if let Some(ring) = removed {
                tokio::spawn(async move {
                    Self::close_active_ring(ring).await;
                });
            }
        })
    }

    pub(crate) async fn ring_doorbell(
        &self,
        session: &NativeSessionId,
        doorbell: &Doorbell,
        _options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.require_rung()?;
        if let Ok((door, state)) = self.door_of(session) {
            if state != SessionState::Idle {
                // ACP has no queue-behind-turn: busy/blocked/drafting sessions are never prompted.
                return Ok(DeliveryOutcome::Refused { state });
            }
            let req = PromptRequest::new(
                session.0.clone(),
                vec![ContentBlock::from(doorbell.render())],
            );
            self.set_state(session, SessionState::Busy);
            let params = serde_json::to_value(&req).map_err(json_err)?;
            return match door.call(AGENT_METHOD_NAMES.session_prompt, params).await {
                Ok(v) if v.get("stopReason").is_some() => {
                    self.set_state(session, SessionState::Idle);
                    Ok(DeliveryOutcome::Delivered { native_turn: None })
                }
                Ok(v) if v.get("dispatched").is_some() => {
                    Ok(DeliveryOutcome::Delivered { native_turn: None })
                }
                Ok(_) => Ok(DeliveryOutcome::Uncertain),
                Err(DoorError::Timeout) => Ok(DeliveryOutcome::Uncertain),
                Err(e) => {
                    self.set_state(session, SessionState::Idle);
                    Err(map_err(e))
                }
            };
        }

        // Resumable discovered ACP session (`<agent>:<raw_session_id>`).
        let mut disc = self.lock_discovered().get(&session.0).cloned();
        if disc.is_none() && session.0.contains(':') {
            let _ = self.discover().await;
            disc = self.lock_discovered().get(&session.0).cloned();
        }
        let Some(disc) = disc else {
            return Err(ConnectorError::SessionNotFound(format!(
                "{} is not spawn-owned or discovered via ACP",
                session.0
            )));
        };
        if doorbell.kind != DoorbellKind::ApprovedRequest {
            // Never spawn a hidden background ACP child over a live interactive TUI for replies or
            // notes: doing so would drain `inbox` into a closed background pipe and steal the reply
            // from the user's open terminal. Queue it in `inbox` instead.
            return Ok(DeliveryOutcome::Queued);
        }
        if self.lock_active_rings().contains_key(&session.0) {
            return Ok(DeliveryOutcome::Refused {
                state: SessionState::Busy,
            });
        }
        let desc = self
            .agents()
            .into_iter()
            .find(|a| a.name == disc.agent)
            .ok_or_else(|| {
                ConnectorError::Unavailable(format!("no ACP descriptor for `{}`", disc.agent))
            })?;
        let spawn_cwd = if disc.cwd.is_dir() {
            disc.cwd.clone()
        } else {
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
        };
        let on_done = self.make_ring_done_hook(session.0.clone());
        let door = Arc::new(
            AcpProcessDoor::spawn_with_hook(
                &desc.command,
                &desc.args,
                &spawn_cwd,
                &desc.env_passthrough,
                self.rpc_timeout_ms(),
                Some(on_done),
            )
            .map_err(map_err)?,
        );
        self.lock_active_rings().insert(
            session.0.clone(),
            ActiveRing {
                child_pid: door.child_pid(),
                door: Arc::clone(&door),
                forked_session_id: None,
                supports_close: false,
            },
        );
        self.ring_discovered_on_door(
            &session.0,
            &disc,
            desc.auth_method.as_deref(),
            door,
            doorbell,
        )
        .await
    }

    pub(crate) async fn note_plain(
        &self,
        _session: &NativeSessionId,
        _note: &QuietNote,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        Err(ConnectorError::Unavailable(
            "ACP has no non-waking note door".to_string(),
        ))
    }
}

#[async_trait]
impl Connector for AcpConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        CEILING.into_iter().collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let doors: Vec<Arc<dyn Door>> = self.lock().values().map(|o| o.door.clone()).collect();
        for door in doors {
            let init = door
                .call(
                    AGENT_METHOD_NAMES.initialize,
                    serde_json::to_value(InitializeRequest::new(ProtocolVersion::V1))
                        .map_err(json_err)?,
                )
                .await
                .map_err(map_err)?;
            if init.get("protocolVersion").is_none() {
                return Err(ConnectorError::Drift(
                    "initialize result lacks protocolVersion".to_string(),
                ));
            }
        }
        let agents = self.agents();
        Ok(ProbeReport {
            connector_id: CONNECTOR_ID.to_string(),
            harness_version: Some("agent-client-protocol 5.7.0".to_string()),
            available: !agents.is_empty(),
            rungs: self
                .manifest
                .rungs
                .iter()
                .map(|r| RungProbe {
                    rung_id: r.id.clone(),
                    available: !agents.is_empty(),
                    detail: Some(format!("{} ACP agent descriptor(s)", agents.len())),
                })
                .collect(),
        })
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        let mut sessions: Vec<DetectedSession> = self
            .lock()
            .iter()
            .map(|(id, o)| {
                let mut metadata = Map::new();
                metadata.insert("agent".to_string(), json!(o.agent));
                metadata.insert("spawn_owned".to_string(), json!(true));
                DetectedSession {
                    native_id: NativeSessionId(id.clone()),
                    title: o.agent.clone(),
                    connector_id: CONNECTOR_ID.to_string(),
                    role: ConnectorRole::Agent,
                    state: o.door.live_state().unwrap_or(o.state),
                    process: None,
                    cwd: Some(o.cwd.clone()),
                    repo_root: None,
                    harness_version: None,
                    metadata,
                }
            })
            .collect();

        let discoverable: Vec<AgentDescriptor> = self
            .agents()
            .into_iter()
            .filter(|a| a.discover_existing)
            .collect();
        if discoverable.is_empty() {
            return Ok(sessions);
        }

        let all_procs: Vec<LiveProc> = self
            .env
            .processes
            .list_processes()
            .into_iter()
            .map(|p| LiveProc {
                process: ProcessRef {
                    pid: p.pid,
                    started_at_ms: p.started_at_ms,
                },
                name: p.name,
                cwd: p.cwd,
                cmdline: p.cmdline,
            })
            .collect();
        let active_ring_pids: BTreeMap<String, Option<u32>> = self
            .lock_active_rings()
            .iter()
            .map(|(k, r)| (k.clone(), r.child_pid))
            .collect();
        let own_ring_pid_set: BTreeSet<u32> =
            active_ring_pids.values().flatten().copied().collect();
        let own_discovery_pids: BTreeSet<u32> = self
            .discovery_doors
            .lock()
            .await
            .values()
            .filter_map(|c| c.door.child_pid())
            .collect();
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);

        for desc in &discoverable {
            let matching_procs: Vec<&LiveProc> = all_procs
                .iter()
                .filter(|p| {
                    proc_matches_descriptor(&p.name, desc)
                        && !own_discovery_pids.contains(&p.process.pid.0)
                        && !own_ring_pid_set.contains(&p.process.pid.0)
                        && !cmdline_is_acp_server(&p.cmdline)
                })
                .collect();
            let prefix = format!("{}:", desc.name);
            let has_active_ring = active_ring_pids.keys().any(|k| k.starts_with(&prefix));
            if matching_procs.is_empty() && !has_active_ring {
                // No live processes for this agent: release any idle discovery child.
                if let Some(old) = self.discovery_doors.lock().await.remove(&desc.name) {
                    tokio::spawn(async move {
                        old.door.close_gracefully().await;
                    });
                }
                continue;
            }
            let spawn_cwd = matching_procs
                .iter()
                .find_map(|p| p.cwd.clone().filter(|d| d.is_dir()))
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));
            if let Some((caps, listed)) = self.query_discovered_sessions(desc, &spawn_cwd).await {
                let snap = DiscoverSnapshot {
                    all_procs: &all_procs,
                    active_ring_pids: &active_ring_pids,
                    home: home.as_deref(),
                };
                sessions.extend(self.match_listed_to_processes(
                    desc,
                    caps,
                    &listed,
                    &matching_procs,
                    &snap,
                ));
            }
        }
        Ok(sessions)
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        if let Ok((_, st)) = self.door_of(session) {
            return Ok(st);
        }
        if self.lock_active_rings().contains_key(&session.0) {
            return Ok(SessionState::Busy);
        }
        if self.lock_discovered().contains_key(&session.0) {
            return Ok(SessionState::Idle);
        }
        Err(ConnectorError::SessionNotFound(format!(
            "{} is not spawn-owned or discovered via ACP",
            session.0
        )))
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
        _session: &NativeSessionId,
        _max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        Err(ConnectorError::Unavailable(
            "ACP sessions expose no read-only transcript".to_string(),
        ))
    }

    fn events(&self) -> BoxStream<'static, ConnectorEvent> {
        Box::pin(stream::empty())
    }

    async fn integration_plan(&self) -> Result<IntegrationPlan, ConnectorError> {
        Ok(IntegrationPlan {
            connector_id: CONNECTOR_ID.to_string(),
            already_configured: true,
            steps: Vec::new(),
        })
    }

    async fn apply_integration(&self, _plan: &IntegrationPlan) -> Result<(), ConnectorError> {
        Ok(())
    }
}

pub fn bundled_manifest() -> Result<ConnectorManifest, ConnectorError> {
    toml::from_str(MANIFEST_TOML).map_err(|e| ConnectorError::InvalidManifest(e.to_string()))
}

fn fallback_manifest() -> ConnectorManifest {
    ConnectorManifest {
        schema: agentchat_connector_api::CONNECTOR_MANIFEST_SCHEMA,
        id: CONNECTOR_ID.to_string(),
        name: "Shared ACP".to_string(),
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
            "acp manifest exceeds ceiling".to_string(),
        ));
    }
    if let Some(agents) = manifest.params.get("agents").and_then(Value::as_array) {
        for agent in agents {
            if let Some(args) = agent.get("args").and_then(Value::as_array)
                && args
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|a| a == "--force" || a.starts_with("--force="))
            {
                return Err(ConnectorError::InvalidManifest(
                    "`--force` is never allowed in ACP agent descriptors".to_string(),
                ));
            }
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
        Ok(Arc::new(AcpConnector::new(manifest, env)))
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
    use crate::harness::{
        Replay, assert_doorbell_only, doorbell, hostile_doorbell, run_all, run_one,
    };
    use crate::proxy::ProxyTap;

    replay_door!();
    replay_target!(AcpConnector);

    /// Builds a connector whose pre-owned sessions (`env.acp_sessions`) share one replay door.
    fn build(
        replay: Replay,
        scenario: &crate::harness::replay::Scenario,
    ) -> Box<dyn crate::harness::Target> {
        let (env, _) = crate::harness::env(&scenario.env, Arc::new(FakeSpawner::default()));
        let c = AcpConnector::new(bundled_manifest().unwrap(), env);
        let door: Arc<dyn Door> = Arc::new(ReplayDoor::new(replay, "acp_stdio"));
        for s in scenario
            .env
            .get("acp_sessions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
        {
            c.lock().insert(
                s["id"].as_str().unwrap().to_string(),
                Owned {
                    agent: s["agent"].as_str().unwrap().to_string(),
                    cwd: PathBuf::from(s["cwd"].as_str().unwrap()),
                    state: serde_json::from_value(s.get("state").cloned().unwrap_or(json!("idle")))
                        .unwrap(),
                    door: door.clone(),
                },
            );
        }
        Box::new(c)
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
    async fn spawn_owned_session_handshake_and_no_double_spawn() {
        let (env, _) = crate::harness::env(
            &json!({"processes": [{"pid": 7, "started_at_ms": 70, "name": "gemini", "cwd": "/work/live", "cmdline": ["gemini"]}]}),
            Arc::new(FakeSpawner::default()),
        );
        let c = AcpConnector::new(bundled_manifest().unwrap(), env);
        // A live Gemini TUI already runs in /work/live: never spawn a second stdio process.
        let err = c
            .spawn_session("gemini", Path::new("/work/live"))
            .await
            .unwrap_err();
        assert!(matches!(err, ConnectorError::Unavailable(ref m) if m.contains("acp-proxy")));
        assert!(
            c.spawn_session("no-such-agent", Path::new("/work"))
                .await
                .is_err()
        );

        // Handshake through the real ACP 5.7 schema types.
        let replay = Replay::new(crate::harness::replay::ReplayScript::parse(
            r#"{"scenario":"x","op":"discover","expect":{}}
{"door":"acp_stdio","method":"initialize","params":{"protocolVersion":1},"result":{"protocolVersion":1,"agentCapabilities":{}}}
{"door":"acp_stdio","method":"session/new","params":{"cwd":"/work/new","mcpServers":[]},"result":{"sessionId":"sess-9"}}"#,
        ).unwrap());
        let sid = c
            .adopt(
                "gemini",
                Path::new("/work/new"),
                Arc::new(ReplayDoor::new(replay.clone(), "acp_stdio")),
            )
            .await
            .unwrap();
        assert_eq!(sid.0, "sess-9");
        replay.check(&json!({})).unwrap();
        let found = Connector::discover(&c).await.unwrap();
        assert_eq!(found[0].metadata["spawn_owned"], true);
        // Sessions the connector does not own are never rung.
        assert!(matches!(
            c.ring_doorbell(
                &NativeSessionId("foreign".into()),
                &doorbell(),
                RingOptions::default()
            )
            .await,
            Err(ConnectorError::SessionNotFound(_))
        ));
    }

    #[test]
    fn proxy_tap_tracks_turns_permissions_and_injects_only_when_idle() {
        let mut tap = ProxyTap::new();
        tap.client_to_agent(r#"{"jsonrpc":"2.0","id":1,"method":"session/new","params":{"cwd":"/w","mcpServers":[]}}"#);
        assert!(tap.agent_to_client(r#"{"jsonrpc":"2.0","id":1,"result":{"sessionId":"s1"}}"#));
        assert_eq!(tap.state("s1"), Some(SessionState::Idle));
        tap.client_to_agent(r#"{"jsonrpc":"2.0","id":2,"method":"session/prompt","params":{"sessionId":"s1","prompt":[]}}"#);
        assert_eq!(tap.state("s1"), Some(SessionState::Busy));
        assert!(
            tap.doorbell_line("s1", &doorbell()).is_none(),
            "never inject into a busy turn"
        );
        assert!(tap.agent_to_client(r#"{"jsonrpc":"2.0","id":"p1","method":"session/request_permission","params":{"sessionId":"s1"}}"#));
        assert_eq!(tap.state("s1"), Some(SessionState::Blocked));
        tap.client_to_agent(r#"{"jsonrpc":"2.0","id":"p1","result":{"outcome":{"outcome":"selected","optionId":"allow"}}}"#);
        assert!(
            tap.agent_to_client(r#"{"jsonrpc":"2.0","id":2,"result":{"stopReason":"end_turn"}}"#)
        );
        assert_eq!(tap.state("s1"), Some(SessionState::Idle));

        let line = tap.doorbell_line("s1", &doorbell()).unwrap();
        let msg: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(msg["method"], "session/prompt");
        assert_eq!(msg["params"]["prompt"][0]["text"], doorbell().render());
        assert_eq!(tap.state("s1"), Some(SessionState::Busy));
        let id = msg["id"].as_str().unwrap();
        // The injected prompt's response is swallowed (the editor never asked for it).
        assert!(!tap.agent_to_client(&format!(
            r#"{{"jsonrpc":"2.0","id":"{id}","result":{{"stopReason":"end_turn"}}}}"#
        )));
        assert_eq!(tap.state("s1"), Some(SessionState::Idle));
        assert!(tap.doorbell_line("unknown", &doorbell()).is_none());
    }

    #[test]
    fn agent_env_passthrough_drops_secrets() {
        let allowed = door::env_allowlist(&[
            "GEMINI_API_KEY".into(),
            "ACME_HOME".into(),
            "OPENAI_API_KEY".into(),
        ]);
        assert!(allowed.contains(&"PATH".to_string()));
        assert!(allowed.contains(&"ACME_HOME".to_string()));
        assert!(!allowed.iter().any(|n| n.contains("API_KEY")));
    }

    #[test]
    fn bundled_manifest_lists_reusable_agent_descriptors() {
        let m = bundled_manifest().unwrap();
        validate(&m).unwrap();
        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c = AcpConnector::new(m, env);
        let names: Vec<String> = c.agents().into_iter().map(|a| a.name).collect();
        assert!(names.contains(&"gemini".to_string()));
        assert!(names.len() >= 5);
    }

    #[tokio::test]
    async fn process_door_cancels_permissions_and_returns_to_idle_after_dispatched_prompt() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

        let (client_to_agent_w, client_to_agent_r) = tokio::io::duplex(8192);
        let (agent_to_client_w, agent_to_client_r) = tokio::io::duplex(8192);
        let door = Arc::new(AcpProcessDoor::from_io(
            agent_to_client_r,
            client_to_agent_w,
            2_000,
        ));

        let fake_agent = tokio::spawn(async move {
            let mut lines = BufReader::new(client_to_agent_r).lines();
            let mut w = agent_to_client_w;
            // 1. initialize
            let init: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(init["method"], "initialize");
            let id = init["id"].as_u64().unwrap();
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":1}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // 2. session/new
            let new_s: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(new_s["method"], "session/new");
            let id = new_s["id"].as_u64().unwrap();
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc":"2.0","id":id,"result":{"sessionId":"s-live"}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // 3. session/prompt -> agent asks for permission & unknown client method, expects
            //    cancelled + -32601, then finishes the turn.
            let prompt: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(prompt["method"], "session/prompt");
            let prompt_id = prompt["id"].as_u64().unwrap();
            w.write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":\"perm-1\",\"method\":\"session/request_permission\",\"params\":{\"sessionId\":\"s-live\"}}\n",
            )
            .await
            .unwrap();
            w.write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":\"fs-1\",\"method\":\"fs/write_text_file\",\"params\":{}}\n",
            )
            .await
            .unwrap();
            w.flush().await.unwrap();
            let r1: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            let r2: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(r1["id"], "perm-1");
            assert_eq!(r1["result"]["outcome"]["outcome"], "cancelled");
            assert_eq!(r2["id"], "fs-1");
            assert_eq!(r2["error"]["code"], -32601);
            // Finish the prompt turn so the connector returns to Idle.
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc":"2.0","id":prompt_id,"result":{"stopReason":"end_turn"}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            w.flush().await.unwrap();
        });

        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c = AcpConnector::new(bundled_manifest().unwrap(), env);
        let sid = c
            .adopt("gemini", Path::new("/work/live"), door)
            .await
            .unwrap();
        assert_eq!(
            Connector::state(&c, &sid).await.unwrap(),
            SessionState::Idle
        );
        let outcome = c
            .ring_doorbell(&sid, &doorbell(), RingOptions::default())
            .await
            .unwrap();
        assert_eq!(outcome, DeliveryOutcome::Delivered { native_turn: None });
        fake_agent.await.unwrap();
        // Give the reader task a turn to process the final response line.
        for _ in 0..20 {
            if Connector::state(&c, &sid).await.unwrap() == SessionState::Idle {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            Connector::state(&c, &sid).await.unwrap(),
            SessionState::Idle,
            "spawn-owned ACP session must return to Idle once the prompt response arrives"
        );
    }

    #[test]
    fn rfc3339_parser_and_cmdline_helpers() {
        // 2026-12-09T21:45:51Z
        let utc = parse_rfc3339_ms("2026-12-09T21:45:51Z").unwrap();
        let offset = parse_rfc3339_ms("2026-12-09T16:45:51-05:00").unwrap();
        assert_eq!(utc, offset);
        let frac = parse_rfc3339_ms("2026-12-09T21:45:51.250Z").unwrap();
        assert_eq!(frac, utc + 250);
        assert!(parse_rfc3339_ms("not-a-timestamp").is_none());

        assert_eq!(
            extract_session_id_from_cmdline(&[
                "agy".into(),
                "--conversation".into(),
                "uuid-123".into()
            ]),
            Some("uuid-123".into())
        );
        assert_eq!(
            extract_session_id_from_cmdline(&["agy".into(), "--conversation=uuid-456".into()]),
            Some("uuid-456".into())
        );
        assert_eq!(extract_session_id_from_cmdline(&["agy".into()]), None);
        assert!(cmdline_is_acp_server(&[
            "agy".into(),
            "acp".into(),
            "--stdio".into()
        ]));
        assert!(!cmdline_is_acp_server(&["agy".into()]));
        assert_eq!(
            nice_session_title(
                None,
                Path::new("/home/fitz"),
                Some(Path::new("/home/fitz")),
                "Antigravity"
            ),
            "Antigravity"
        );
        assert_eq!(
            nice_session_title(
                None,
                Path::new("/work/agent-chat"),
                Some(Path::new("/home/fitz")),
                "Antigravity"
            ),
            "agent-chat"
        );
        assert_eq!(
            nice_session_title(
                Some("API v2 Webhook Update"),
                Path::new("/home/fitz"),
                Some(Path::new("/home/fitz")),
                "Antigravity"
            ),
            "API v2 Webhook Update"
        );
    }

    #[tokio::test]
    async fn resumable_acp_discovery_and_per_turn_wake_flow() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

        let fresh_ts = "2026-12-09T21:46:00Z";
        let fresh_ms = parse_rfc3339_ms(fresh_ts).unwrap();
        let old_ts = "2026-12-08T10:00:00Z";

        let (env, _) = crate::harness::env(
            &json!({
                "processes": [
                    {
                        "pid": 100,
                        "started_at_ms": fresh_ms - 60_000,
                        "name": "agy",
                        "cwd": "/work/app",
                        "cmdline": ["agy", "--conversation", "conv-explicit"]
                    },
                    {
                        "pid": 200,
                        "started_at_ms": fresh_ms - 1_000,
                        "name": "agy",
                        "cwd": "/home/fitz",
                        "cmdline": ["agy"]
                    },
                    {
                        "pid": 300,
                        "started_at_ms": fresh_ms + 60_000,
                        "name": "agy",
                        "cwd": "/work/empty",
                        "cmdline": ["agy"]
                    },
                    {
                        "pid": 400,
                        "started_at_ms": fresh_ms,
                        "name": "agy",
                        "cwd": "/home/fitz",
                        "cmdline": ["agy", "acp", "--stdio"]
                    }
                ]
            }),
            Arc::new(FakeSpawner::default()),
        );
        let c = AcpConnector::new(bundled_manifest().unwrap(), env);
        let desc = c
            .agents()
            .into_iter()
            .find(|a| a.name == "antigravity")
            .expect("bundled manifest must include antigravity descriptor");
        assert!(desc.discover_existing);
        assert_eq!(desc.auth_method.as_deref(), Some("oauth-personal"));
        assert!(
            desc.env_passthrough.iter().any(|k| k == "XDG_RUNTIME_DIR"),
            "shared env_passthrough should include XDG_RUNTIME_DIR"
        );

        let listed = parse_listed_sessions(&json!({
            "sessions": [
                {"sessionId": "conv-fresh", "cwd": "/home/fitz", "title": "Office Ping", "updatedAt": fresh_ts},
                {"sessionId": "conv-stale-empty", "cwd": "/work/empty", "title": "Yesterday", "updatedAt": old_ts},
                {"sessionId": "conv-explicit", "cwd": "/work/app", "title": "Billing Refactor", "updatedAt": old_ts}
            ]
        }));
        let all_procs: Vec<LiveProc> = c
            .env
            .processes
            .list_processes()
            .into_iter()
            .map(|p| LiveProc {
                process: ProcessRef {
                    pid: p.pid,
                    started_at_ms: p.started_at_ms,
                },
                name: p.name,
                cwd: p.cwd,
                cmdline: p.cmdline,
            })
            .collect();
        let matching: Vec<&LiveProc> = all_procs
            .iter()
            .filter(|p| {
                proc_matches_descriptor(&p.name, &desc) && !cmdline_is_acp_server(&p.cmdline)
            })
            .collect();
        // pid 400 (`agy acp --stdio`) must never be treated as a user TUI.
        assert_eq!(matching.len(), 3);

        let caps = AcpCapabilities {
            supports_list: true,
            supports_fork: false,
            supports_close: false,
            supports_resume: true,
            supports_load: true,
        };
        let empty_rings = BTreeMap::new();
        let snap = DiscoverSnapshot {
            all_procs: &all_procs,
            active_ring_pids: &empty_rings,
            home: Some(Path::new("/home/fitz")),
        };
        let detected = c.match_listed_to_processes(&desc, caps, &listed, &matching, &snap);
        // pid 100 matched conv-explicit via --conversation even though old_ts;
        // pid 200 matched conv-fresh via cwd + updatedAt >= started_at_ms;
        // pid 300 did NOT steal yesterday's conv-stale-empty!
        assert_eq!(detected.len(), 2, "detected={detected:?}");
        let by_id: BTreeMap<&str, &DetectedSession> = detected
            .iter()
            .map(|s| (s.native_id.0.as_str(), s))
            .collect();
        let exp = by_id["antigravity:conv-explicit"];
        assert_eq!(exp.title, "Billing Refactor");
        assert_eq!(exp.process.unwrap().pid.0, 100);
        assert_eq!(exp.metadata["agent_display"], "Antigravity");

        let bare = by_id["antigravity:conv-fresh"];
        assert_eq!(bare.title, "Office Ping");
        assert_eq!(bare.process.unwrap().pid.0, 200);

        // Now drive a real per-turn `initialize -> authenticate -> session/resume -> session/prompt`
        // wake over duplex streams, verifying doorbell-only text and automatic active_ring cleanup!
        let (c2a_w, c2a_r) = tokio::io::duplex(8192);
        let (a2c_w, a2c_r) = tokio::io::duplex(8192);
        let key = "antigravity:conv-fresh".to_string();
        let on_done = c.make_ring_done_hook(key.clone());
        let door = Arc::new(AcpProcessDoor::from_io_with_hook(
            a2c_r,
            c2a_w,
            2_000,
            Some(on_done),
        ));
        let bell = hostile_doorbell();
        let expected_bell = bell.render();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        let fake_agy = tokio::spawn(async move {
            let mut lines = BufReader::new(c2a_r).lines();
            let mut w = a2c_w;
            // 1. initialize
            let req: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(req["method"], "initialize");
            w.write_all(
                format!(
                    "{}\n",
                    json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": {
                            "protocolVersion": 1,
                            "agentCapabilities": {"sessionCapabilities": {"list": {}, "resume": {}}}
                        }
                    })
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // 2. authenticate
            let req: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(req["method"], "authenticate");
            assert_eq!(req["params"]["methodId"], "oauth-personal");
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc": "2.0", "id": req["id"], "result": {}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // 3. session/resume
            let req: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(req["method"], "session/resume");
            assert_eq!(req["params"]["sessionId"], "conv-fresh");
            assert_eq!(req["params"]["cwd"], "/home/fitz");
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc": "2.0", "id": req["id"], "result": {"sessionId": "conv-fresh"}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // 4. session/prompt
            let req: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(req["method"], "session/prompt");
            assert_eq!(req["params"]["sessionId"], "conv-fresh");
            assert_eq!(req["params"]["prompt"][0]["text"], expected_bell);
            let prompt_id = req["id"].clone();
            let _ = release_rx.await;
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "end_turn"}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            w.flush().await.unwrap();
        });

        let disc = c.lock_discovered().get(&key).cloned().unwrap();
        c.lock_active_rings().insert(
            key.clone(),
            ActiveRing {
                child_pid: Some(400),
                door: Arc::clone(&door),
                forked_session_id: None,
                supports_close: false,
            },
        );
        let outcome = c
            .ring_discovered_on_door(
                &key,
                &disc,
                desc.auth_method.as_deref(),
                Arc::clone(&door),
                &bell,
            )
            .await
            .unwrap();
        assert_eq!(outcome, DeliveryOutcome::Delivered { native_turn: None });
        // While prompt is in flight, session is Busy and advertises wake_pid = 400!
        assert_eq!(
            Connector::state(&c, &NativeSessionId(key.clone()))
                .await
                .unwrap(),
            SessionState::Busy
        );
        let mut ring_map = BTreeMap::new();
        ring_map.insert(key.clone(), Some(400));
        let ring_snap = DiscoverSnapshot {
            all_procs: &all_procs,
            active_ring_pids: &ring_map,
            home: Some(Path::new("/home/fitz")),
        };
        let during = c.match_listed_to_processes(&desc, caps, &listed, &matching, &ring_snap);
        let waking = during.iter().find(|s| s.native_id.0 == key).unwrap();
        assert_eq!(waking.state, SessionState::Busy);
        assert_eq!(waking.metadata["wake_pid"], 400);

        // Concurrent ring while busy must refuse cleanly.
        assert_eq!(
            c.ring_doorbell(&NativeSessionId(key.clone()), &bell, RingOptions::default())
                .await
                .unwrap(),
            DeliveryOutcome::Refused {
                state: SessionState::Busy
            }
        );

        // Finish turn -> active_ring clears automatically -> Idle again.
        let _ = release_tx.send(());
        fake_agy.await.unwrap();
        for _ in 0..30 {
            if Connector::state(&c, &NativeSessionId(key.clone()))
                .await
                .unwrap()
                == SessionState::Idle
            {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            Connector::state(&c, &NativeSessionId(key)).await.unwrap(),
            SessionState::Idle
        );
    }

    #[tokio::test]
    async fn discovered_acp_queues_replies_and_uses_session_fork_plus_close_for_approved_requests()
    {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

        let (env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        let c = AcpConnector::new(bundled_manifest().unwrap(), env);
        let key = "antigravity:conv-parent".to_string();
        c.lock_discovered().insert(
            key.clone(),
            DiscoveredSession {
                agent: "antigravity".into(),
                display_name: "Antigravity".into(),
                raw_session_id: "conv-parent".into(),
                cwd: PathBuf::from("/work/agent-chat"),
                title: "Live TUI".into(),
                supports_fork: true,
                supports_close: true,
                supports_resume: true,
                supports_load: true,
            },
        );

        // 1. ReplyReady and NoteAvailable MUST queue without spawning a background child.
        let reply_bell = doorbell();
        assert_eq!(reply_bell.kind, DoorbellKind::ReplyReady);
        assert_eq!(
            c.ring_doorbell(
                &NativeSessionId(key.clone()),
                &reply_bell,
                RingOptions::default()
            )
            .await
            .unwrap(),
            DeliveryOutcome::Queued
        );
        let mut note_bell = reply_bell.clone();
        note_bell.kind = DoorbellKind::NoteAvailable;
        assert_eq!(
            c.ring_doorbell(
                &NativeSessionId(key.clone()),
                &note_bell,
                RingOptions::default()
            )
            .await
            .unwrap(),
            DeliveryOutcome::Queued
        );
        assert!(c.lock_active_rings().is_empty());

        // 2. ApprovedRequest when `fork` + `close` are advertised forks the parent session,
        //    prompts ONLY the forked session id, and closes the fork on stopReason.
        let (c2a_w, c2a_r) = tokio::io::duplex(8192);
        let (a2c_w, a2c_r) = tokio::io::duplex(8192);
        let on_done = c.make_ring_done_hook(key.clone());
        let door = Arc::new(AcpProcessDoor::from_io_with_hook(
            a2c_r,
            c2a_w,
            2_000,
            Some(on_done),
        ));
        let approved_bell = hostile_doorbell();
        assert_eq!(approved_bell.kind, DoorbellKind::ApprovedRequest);
        let expected_bell = approved_bell.render();
        let (close_seen_tx, close_seen_rx) = tokio::sync::oneshot::channel::<String>();

        let fake_agy = tokio::spawn(async move {
            let mut lines = BufReader::new(c2a_r).lines();
            let mut w = a2c_w;
            // initialize
            let req: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(req["method"], "initialize");
            w.write_all(
                format!(
                    "{}\n",
                    json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": {
                            "protocolVersion": 1,
                            "agentCapabilities": {
                                "sessionCapabilities": {"list": {}, "fork": {}, "close": {}, "resume": {}}
                            }
                        }
                    })
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // authenticate
            let req: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(req["method"], "authenticate");
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc": "2.0", "id": req["id"], "result": {}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // session/fork (NOT session/resume!)
            let req: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(req["method"], "session/fork");
            assert_eq!(req["params"]["sessionId"], "conv-parent");
            assert_eq!(req["params"]["cwd"], "/work/agent-chat");
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc": "2.0", "id": req["id"], "result": {"sessionId": "conv-fork-42"}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // session/prompt targets the forked sessionId
            let req: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(req["method"], "session/prompt");
            assert_eq!(req["params"]["sessionId"], "conv-fork-42");
            assert_eq!(req["params"]["prompt"][0]["text"], expected_bell);
            let prompt_id = req["id"].clone();
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc": "2.0", "id": prompt_id, "result": {"stopReason": "end_turn"}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            w.flush().await.unwrap();
            // session/close cleans up the forked session id
            let req: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(req["method"], "session/close");
            let closed_sid = req["params"]["sessionId"].as_str().unwrap().to_string();
            w.write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc": "2.0", "id": req["id"], "result": {}})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            w.flush().await.unwrap();
            let _ = close_seen_tx.send(closed_sid);
        });

        let disc = c.lock_discovered().get(&key).cloned().unwrap();
        c.lock_active_rings().insert(
            key.clone(),
            ActiveRing {
                child_pid: Some(402),
                door: Arc::clone(&door),
                forked_session_id: None,
                supports_close: false,
            },
        );
        let outcome = c
            .ring_discovered_on_door(
                &key,
                &disc,
                Some("oauth-personal"),
                Arc::clone(&door),
                &approved_bell,
            )
            .await
            .unwrap();
        assert_eq!(outcome, DeliveryOutcome::Delivered { native_turn: None });

        let closed_sid = tokio::time::timeout(std::time::Duration::from_secs(2), close_seen_rx)
            .await
            .expect("session/close must be sent for forked turn")
            .unwrap();
        assert_eq!(closed_sid, "conv-fork-42");
        fake_agy.await.unwrap();
        assert_eq!(
            Connector::state(&c, &NativeSessionId(key)).await.unwrap(),
            SessionState::Idle
        );
    }
}
