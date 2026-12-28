//! Built-in Live MCP session connector (`id = "mcp"`).
//!
//! Replaces the dead `connectors/mcp-baseline` crate and leaking `ConnectorHost.baseline` map.
//! Anchors interactive MCP sessions on their kernel-attested parent agent process (or
//! `(ide_proc, canonical_cwd)` for multi-window GUI IDEs), enforces Law L9 daemon-descendant
//! refusal, and verifies Claude Code `--channels` / `--dangerously-load-development-channels`
//! launch flags before allowing `ListenerKind::Channel`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorError, ConnectorEvent, ConnectorManifest,
    ConnectorRole, DeliveryOutcome, DetectedSession, DoorKind, IntegrationPlan, NativeSessionId,
    ProbeReport, ProcessRef, RingOptions, RungProbe, RungSpec, Runtime, SessionContext,
    SessionState, UsedSurface,
};
use agentchat_ipc_contract::ShimContext;
use agentchat_platform_api::{Pid, ProcessInfo, ProcessInspector};
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use semver::Version;
use serde_json::{Map, json};

use crate::graph::{META_AGENT_DISPLAY, META_THREAD_ID, endpoint_id};
use crate::listeners::Listeners;

pub const MCP_CONNECTOR_ID: &str = "mcp";
/// Internal `ShimContext.markers` key carrying Codex's runtime-supplied thread UUID (consulted
/// ONLY among endpoints whose `codex app-server` or `codex` TUI process is already kernel-attested
/// via `SO_PEERCRED` ancestry — Law L9).
pub const CODEX_SESSION_MARKER: &str = "CODEX_SESSION_ID";
pub const RUNG_LIVE_LISTEN: &str = "mcp-live-listen";
pub const RUNG_LIVE_CHANNEL: &str = "mcp-live-channel";
pub const RUNG_PULL: &str = "mcp-pull";

pub const MCP_CEILING: [Capability; 5] = [
    Capability::Discover,
    Capability::WakeIdle,
    Capability::QueueBehindTurn,
    Capability::NoteNoWake,
    Capability::CorrelateReply,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct McpAnchor {
    pub(crate) native_id: NativeSessionId,
    pub(crate) anchor_proc: ProcessRef,
    pub(crate) runs_in: String,
    pub(crate) cwd: Option<PathBuf>,
    pub(crate) title: String,
    pub(crate) thread_hint: Option<String>,
}

#[must_use]
pub(crate) fn mcp_manifest() -> ConnectorManifest {
    let live_caps: BTreeSet<Capability> = [
        Capability::Discover,
        Capability::WakeIdle,
        Capability::QueueBehindTurn,
        Capability::CorrelateReply,
    ]
    .into_iter()
    .collect();
    let pull_caps: BTreeSet<Capability> = [
        Capability::Discover,
        Capability::NoteNoWake,
        Capability::CorrelateReply,
    ]
    .into_iter()
    .collect();
    ConnectorManifest {
        schema: agentchat_connector_api::CONNECTOR_MANIFEST_SCHEMA,
        id: MCP_CONNECTOR_ID.to_string(),
        name: "MCP".to_string(),
        version: Version::new(0, 1, 0),
        role: ConnectorRole::Agent,
        detect: Vec::new(),
        max_capabilities: MCP_CEILING.into_iter().collect(),
        rungs: vec![
            RungSpec {
                id: RUNG_LIVE_LISTEN.to_string(),
                door: DoorKind::McpLive,
                priority: 5,
                capabilities: live_caps.clone(),
                preview: false,
                supported_oses: Vec::new(),
            },
            RungSpec {
                id: RUNG_LIVE_CHANNEL.to_string(),
                door: DoorKind::McpLive,
                priority: 6,
                capabilities: live_caps,
                preview: true,
                supported_oses: Vec::new(),
            },
            RungSpec {
                id: RUNG_PULL.to_string(),
                door: DoorKind::McpPull,
                priority: 100,
                capabilities: pull_caps,
                preview: false,
                supported_oses: Vec::new(),
            },
        ],
        runtime: Runtime::Builtin,
        params: Map::new(),
        used_surface: UsedSurface::default(),
    }
}

pub(crate) fn known_agent_label(token: &str) -> Option<&'static str> {
    let lower = token.trim().trim_end_matches(".exe").to_ascii_lowercase();
    match lower.as_str() {
        "agy" | "antigravity" | "antigravity-cli" => Some("Antigravity"),
        name if name.starts_with("language_server_") => Some("Antigravity"),
        "claude" | "claude-code" | "claude_code" => Some("Claude Code"),
        "codex" | "codex-aarch64-apple-darwin" | "codex-x86_64-apple-darwin" => Some("Codex"),
        "opencode" => Some("OpenCode"),
        "cursor" | "cursor-agent" => Some("Cursor"),
        "gemini" | "gemini-cli" => Some("Gemini CLI"),
        "pi" => Some("Pi"),
        "amp" => Some("Amp"),
        "goose" => Some("Goose"),
        "crush" => Some("Crush"),
        "zed" => Some("Zed"),
        "windsurf" => Some("Windsurf"),
        "code" | "code-insiders" | "vscode" => Some("VS Code"),
        _ => None,
    }
}

fn is_multi_window_ide(label: &str) -> bool {
    matches!(label, "Cursor" | "Zed" | "Windsurf" | "VS Code")
}

fn is_codex_app_server(proc: &ProcessInfo) -> bool {
    label_of_proc(proc) == Some("Codex") && proc.cmdline.iter().any(|a| a == "app-server")
}

fn is_codex_client_tui(proc: &ProcessInfo) -> bool {
    label_of_proc(proc) == Some("Codex")
        && !proc
            .cmdline
            .iter()
            .any(|a| matches!(a.as_str(), "app-server" | "queue"))
}

#[must_use]
pub(crate) fn valid_codex_session_id(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let len = trimmed.len();
    ((8..=128).contains(&len)
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then_some(trimmed)
}

static CODEX_HOOK_WRITE_LOCK: Mutex<()> = Mutex::new(());
static CODEX_HOOK_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn is_codex_hook_caller(proc: &ProcessInfo) -> bool {
    is_own_binary(proc)
        && proc.cmdline.iter().any(|a| a == "hook")
        && proc.cmdline.iter().any(|a| a.eq_ignore_ascii_case("codex"))
}

/// Persists a kernel-attested `(pid, started_at_ms) -> thread_id` mapping for standalone
/// `--no-daemon` or Windows Codex hooks whose direct ancestor IS the live Codex TUI process.
/// Only actual `agentchat hook codex` invocations under a live Codex TUI may write or update it;
/// updates are serialized and use exclusive private temporary files to prevent races.
pub(crate) fn record_codex_hook_session(
    state_dir: &Path,
    inspector: &dyn ProcessInspector,
    peer_pid: Pid,
    shim: &ShimContext,
) -> bool {
    let Some(tid) = shim
        .markers
        .get(CODEX_SESSION_MARKER)
        .and_then(|s| valid_codex_session_id(s))
    else {
        return false;
    };
    let ancestry = inspector.ancestry(peer_pid);
    if !ancestry.first().is_some_and(is_codex_hook_caller) {
        return false;
    }
    let Some(tui) = ancestry.iter().find(|p| is_codex_client_tui(p)) else {
        return false;
    };
    let _write_guard = CODEX_HOOK_WRITE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = state_dir.join("codex").join("sessions");
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let target = dir.join(format!("{}-{}.json", tui.pid.0, tui.started_at_ms));
    let payload = json!({
        "pid": tui.pid.0,
        "started_at_ms": tui.started_at_ms,
        "thread_id": tid,
        "cwd": shim.cwd.as_deref().or_else(|| tui.cwd.as_deref().and_then(Path::to_str)),
    })
    .to_string();
    if let Ok(existing) = std::fs::read_to_string(&target) {
        if existing == payload {
            return false;
        }
        // Reject conflicting thread IDs for an already-attested live TUI process.
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&existing)
            && let Some(prev_tid) = val.get("thread_id").and_then(serde_json::Value::as_str)
            && prev_tid != tid
        {
            return false;
        }
    }
    let seq = CODEX_HOOK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".{}-{}-{}-{seq}.tmp",
        tui.pid.0,
        tui.started_at_ms,
        std::process::id()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    let write_ok = (|| -> std::io::Result<()> {
        let mut file = opts.open(&tmp)?;
        file.write_all(payload.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if write_ok.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    if std::fs::rename(&tmp, &target).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    true
}

fn is_host_or_init(proc: &ProcessInfo) -> bool {
    let matches_host = |raw: &str| {
        matches!(
            raw.trim()
                .trim_end_matches(".exe")
                .to_ascii_lowercase()
                .as_str(),
            "hc" | "herdr"
                | "herdr-core"
                | "herdr-app"
                | "herdrd"
                | "paseo"
                | "paseo.bin"
                | "t3code"
                | "tmux"
                | "zellij"
                | "screen"
                | "ghostty"
                | "iterm2"
                | "terminal"
                | "kitty"
                | "wezterm-gui"
                | "alacritty"
                | "systemd"
                | "init"
                | "launchd"
                | "tini"
                | "docker-init"
                | "dumb-init"
        )
    };
    if matches_host(&proc.name) {
        return true;
    }
    proc.exe
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(matches_host)
}

fn is_own_binary(proc: &ProcessInfo) -> bool {
    let name_matches = |raw: &str| {
        matches!(
            raw.trim()
                .trim_end_matches(".exe")
                .to_ascii_lowercase()
                .as_str(),
            "agentchat" | "agentchat-mcp"
        )
    };
    if name_matches(&proc.name) {
        return true;
    }
    proc.exe
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(name_matches)
}

fn is_shell_binary(proc: &ProcessInfo) -> bool {
    let lower = proc
        .name
        .trim()
        .trim_end_matches(".exe")
        .to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "sh" | "bash" | "zsh" | "fish" | "dash" | "cmd" | "pwsh" | "powershell"
    )
}

fn is_shim_or_wrapper(proc: &ProcessInfo) -> bool {
    if is_own_binary(proc) || is_shell_binary(proc) {
        return true;
    }
    let lower = proc
        .name
        .trim()
        .trim_end_matches(".exe")
        .to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "mise" | "node" | "npx" | "uvx" | "env" | "timeout" | "stdbuf"
    )
}

fn label_of_proc(proc: &ProcessInfo) -> Option<&'static str> {
    // Never mistake our own CLI/MCP shim (`agentchat hook agy ...`) or a shell command string
    // (`sh -c "... agentchat hook agy ..."`) for the parent agent process.
    if is_own_binary(proc) || is_shell_binary(proc) {
        return None;
    }
    if let Some(label) = known_agent_label(&proc.name) {
        return Some(label);
    }
    if let Some(exe) = proc.exe.as_ref() {
        let norm_exe = exe
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        if norm_exe.contains("/claude/versions/") {
            return Some("Claude Code");
        }
        if let Some(exe_name) = exe.file_name().and_then(|n| n.to_str())
            && let Some(label) = known_agent_label(exe_name)
        {
            return Some(label);
        }
    }
    for arg in proc.cmdline.iter().take(4) {
        let norm = arg.replace('\\', "/").to_ascii_lowercase();
        if norm.contains("/@anthropic-ai/claude-code/") || norm.contains("/claude/versions/") {
            return Some("Claude Code");
        }
        if norm.contains("/@openai/codex/") {
            return Some("Codex");
        }
        let base = arg.rsplit(['/', '\\']).next().unwrap_or(arg);
        if let Some(label) = known_agent_label(base) {
            return Some(label);
        }
    }
    None
}

/// `true` when a known coding harness or IDE is anywhere in `ancestry`.
pub(crate) fn has_known_agent_ancestor(ancestry: &[ProcessInfo]) -> bool {
    ancestry.iter().any(|p| label_of_proc(p).is_some())
}

pub(crate) fn detect_mcp_client_name(ancestry: &[ProcessInfo]) -> String {
    for proc in ancestry {
        if let Some(label) = label_of_proc(proc) {
            return label.to_string();
        }
    }
    "MCP client".to_string()
}

pub(crate) fn mcp_session_title(cwd: Option<&Path>, home: Option<&Path>, runs_in: &str) -> String {
    if let Some(dir) = cwd {
        let is_home = home.is_some_and(|h| h == dir);
        if !is_home
            && let Some(name) = dir.file_name().map(|n| n.to_string_lossy().into_owned())
            && !name.is_empty()
        {
            return name;
        }
    }
    if runs_in == "MCP client" {
        "MCP session".to_string()
    } else {
        format!("{runs_in} session")
    }
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn short_cwd_hash(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let digest = agentchat_crypto::audit_chain_next(&[0u8; 32], raw.as_bytes());
    let mut out = String::with_capacity(12);
    for b in &digest[..6] {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Returns `true` if `self_proc` (`agentchatd`) appears anywhere in `ancestry`.
pub(crate) fn is_daemon_descendant(
    ancestry: &[ProcessInfo],
    self_proc: Option<ProcessRef>,
) -> bool {
    let Some(daemon) = self_proc else {
        return false;
    };
    ancestry
        .iter()
        .any(|p| p.pid == daemon.pid && p.started_at_ms == daemon.started_at_ms)
}

/// Resolves a kernel-attested MCP session anchor from `peer_pid` and `shim`.
///
/// Returns `None` if `peer_pid` has no live kernel process info OR descends from `self_proc`
/// (`agentchatd` — Law L9 daemon-descendant refusal).
pub(crate) fn resolve_anchor(
    inspector: &dyn ProcessInspector,
    peer_pid: Pid,
    shim: &ShimContext,
    self_proc: Option<ProcessRef>,
) -> Option<McpAnchor> {
    let ancestry = inspector.ancestry(peer_pid);
    if ancestry.is_empty() || is_daemon_descendant(&ancestry, self_proc) {
        return None;
    }

    let raw_cwd = shim
        .cwd
        .as_ref()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            // Prefer the non-wrapper agent's cwd so hooks launched from `~/.gemini/config` never
            // clobber the session's workspace cwd or title.
            ancestry
                .iter()
                .find(|p| !is_shim_or_wrapper(p))
                .and_then(|p| p.cwd.clone())
        })
        .or_else(|| ancestry.iter().find_map(|p| p.cwd.clone()));
    let cwd = raw_cwd.as_deref().map(canonical_or_raw);

    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);

    // Walk ancestry past `agentchat-mcp` and thin wrappers to find the first known agent/IDE
    // (`label_of_proc` skips our own binaries and shells while checking wrapper cmdlines such as
    // `node /path/to/claude` or `node /path/to/codex`).
    let known_match = ancestry
        .iter()
        .find_map(|proc| label_of_proc(proc).map(|label| (proc, label)));

    let (anchor_proc, runs_in, native_str, thread_hint) = if let Some((proc, label)) = known_match {
        let pref = ProcessRef {
            pid: proc.pid,
            started_at_ms: proc.started_at_ms,
        };
        let codex_server = is_codex_app_server(proc);
        if is_multi_window_ide(label) || codex_server {
            let codex_tid = codex_server
                .then(|| {
                    shim.markers
                        .get(CODEX_SESSION_MARKER)
                        .and_then(|s| valid_codex_session_id(s))
                        .map(str::to_string)
                })
                .flatten();
            let suffix = if let Some(ref tid) = codex_tid {
                format!("th-{tid}")
            } else if let Some(dir) = cwd.as_deref() {
                short_cwd_hash(dir)
            } else {
                format!("shim-{}-{}", ancestry[0].pid.0, ancestry[0].started_at_ms)
            };
            (
                pref,
                label.to_string(),
                format!("{}-{}-{suffix}", pref.pid.0, pref.started_at_ms),
                codex_tid,
            )
        } else {
            (
                pref,
                label.to_string(),
                format!("{}-{}", pref.pid.0, pref.started_at_ms),
                None,
            )
        }
    } else {
        // Unknown MCP client: anchor on direct non-wrapper, non-host parent if present,
        // else the shim itself (never steal an enclosing multiplexer host PID like `hc`).
        let fallback = ancestry
            .iter()
            .skip(1)
            .find(|p| !is_shim_or_wrapper(p) && !is_host_or_init(p))
            .unwrap_or(&ancestry[0]);
        let pref = ProcessRef {
            pid: fallback.pid,
            started_at_ms: fallback.started_at_ms,
        };
        let runs_in = detect_mcp_client_name(&ancestry);
        (
            pref,
            runs_in,
            format!("{}-{}", pref.pid.0, pref.started_at_ms),
            None,
        )
    };

    let title = mcp_session_title(cwd.as_deref(), home.as_deref(), &runs_in);
    Some(McpAnchor {
        native_id: NativeSessionId(native_str),
        anchor_proc,
        runs_in,
        cwd,
        title,
        thread_hint,
    })
}

/// Verifies via kernel `ProcessInspector` that a `claude` ancestor carries `--channels` or
/// `--dangerously-load-development-channels` referencing `agent-chat` / `agentchat`.
pub(crate) fn verify_claude_channel_cmdline(
    inspector: &dyn ProcessInspector,
    peer_pid: Pid,
) -> bool {
    let ancestry = inspector.ancestry(peer_pid);
    for proc in &ancestry {
        if label_of_proc(proc) != Some("Claude Code") {
            continue;
        }
        let mut expecting_value = false;
        for arg in proc.cmdline.iter().skip(1) {
            if let Some(val) = arg
                .strip_prefix("--channels=")
                .or_else(|| arg.strip_prefix("--dangerously-load-development-channels="))
            {
                if channel_spec_names_agentchat(val) {
                    return true;
                }
                expecting_value = false;
                continue;
            }
            if arg == "--channels" || arg == "--dangerously-load-development-channels" {
                expecting_value = true;
                continue;
            }
            if expecting_value {
                if arg.starts_with('-') {
                    expecting_value = false;
                } else if channel_spec_names_agentchat(arg) {
                    return true;
                }
            }
        }
    }
    false
}

fn channel_spec_names_agentchat(raw: &str) -> bool {
    for part in raw.split(',') {
        let token = part.trim().to_ascii_lowercase();
        if token == "agent-chat"
            || token == "agentchat"
            || token == "server:agent-chat"
            || token == "server:agentchat"
            || token.starts_with("plugin:agent-chat@")
            || token.starts_with("plugin:agentchat@")
        {
            return true;
        }
    }
    false
}

/// Built-in connector representing live MCP-attached sessions inside `ConnectorHost`.
pub(crate) struct McpSessionConnector {
    manifest: ConnectorManifest,
    processes: Arc<dyn ProcessInspector>,
    listeners: Arc<Listeners>,
    anchors: Mutex<BTreeMap<NativeSessionId, McpAnchor>>,
    pull_enabled: AtomicBool,
    live_listen_enabled: AtomicBool,
    live_channel_enabled: AtomicBool,
}

impl core::fmt::Debug for McpSessionConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("McpSessionConnector")
            .field("anchors", &self.lock().len())
            .finish()
    }
}

impl McpSessionConnector {
    pub(crate) fn new(
        manifest: ConnectorManifest,
        processes: Arc<dyn ProcessInspector>,
        listeners: Arc<Listeners>,
    ) -> Self {
        let pull_enabled = manifest.rungs.iter().any(|r| r.id == RUNG_PULL);
        let live_listen_enabled = manifest.rungs.iter().any(|r| r.id == RUNG_LIVE_LISTEN);
        let live_channel_enabled = manifest.rungs.iter().any(|r| r.id == RUNG_LIVE_CHANNEL);
        Self {
            manifest,
            processes,
            listeners,
            anchors: Mutex::new(BTreeMap::new()),
            pull_enabled: AtomicBool::new(pull_enabled),
            live_listen_enabled: AtomicBool::new(live_listen_enabled),
            live_channel_enabled: AtomicBool::new(live_channel_enabled),
        }
    }

    pub(crate) fn sync_effective_rungs(&self, effective: &ConnectorManifest) {
        self.pull_enabled.store(
            effective.rungs.iter().any(|r| r.id == RUNG_PULL),
            Ordering::Release,
        );
        self.live_listen_enabled.store(
            effective.rungs.iter().any(|r| r.id == RUNG_LIVE_LISTEN),
            Ordering::Release,
        );
        self.live_channel_enabled.store(
            effective.rungs.iter().any(|r| r.id == RUNG_LIVE_CHANNEL),
            Ordering::Release,
        );
    }

    pub(crate) fn pull_enabled(&self) -> bool {
        self.pull_enabled.load(Ordering::Acquire)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<NativeSessionId, McpAnchor>> {
        self.anchors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers or refreshes an anchor. Returns `true` if the set of anchors changed.
    /// When `explicit_cwd` is `false` (for example a transient `agentchat hook` invocation with
    /// no explicit `ShimContext.cwd`), an already-known session's `cwd` and `title` are preserved.
    pub(crate) fn register_anchor(&self, mut anchor: McpAnchor, explicit_cwd: bool) -> bool {
        let mut guard = self.lock();
        if let Some(existing) = guard.get(&anchor.native_id)
            && !explicit_cwd
            && existing.cwd.is_some()
        {
            anchor.cwd = existing.cwd.clone();
            anchor.title = existing.title.clone();
        }
        let prev = guard.insert(anchor.native_id.clone(), anchor.clone());
        prev.as_ref() != Some(&anchor)
    }

    pub(crate) fn has_anchor(&self, native_id: &NativeSessionId) -> bool {
        self.lock().contains_key(native_id)
    }
}

#[async_trait]
impl Connector for McpSessionConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        MCP_CEILING.into_iter().collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        Ok(ProbeReport {
            connector_id: MCP_CONNECTOR_ID.to_string(),
            harness_version: None,
            available: true,
            rungs: self
                .manifest
                .rungs
                .iter()
                .map(|r| RungProbe {
                    rung_id: r.id.clone(),
                    available: true,
                    detail: None,
                })
                .collect(),
        })
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        let mut guard = self.lock();
        guard.retain(|native_id, anchor| {
            let live = self
                .processes
                .info(anchor.anchor_proc.pid)
                .is_some_and(|info| info.started_at_ms == anchor.anchor_proc.started_at_ms);
            if live {
                return true;
            }
            let ep = endpoint_id(MCP_CONNECTOR_ID, &native_id.0);
            self.listeners.is_active(&ep)
        });

        let pull_enabled = self.pull_enabled();
        let any_live_enabled = self.live_listen_enabled.load(Ordering::Acquire)
            || self.live_channel_enabled.load(Ordering::Acquire);
        let sessions = guard
            .values()
            .filter(|anchor| {
                if pull_enabled {
                    return true;
                }
                if !any_live_enabled {
                    return false;
                }
                let ep = endpoint_id(MCP_CONNECTOR_ID, &anchor.native_id.0);
                self.listeners.is_active(&ep)
            })
            .map(|anchor| {
                let mut metadata = Map::new();
                metadata.insert(META_AGENT_DISPLAY.to_string(), json!(anchor.runs_in));
                if let Some(ref tid) = anchor.thread_hint {
                    metadata.insert(META_THREAD_ID.to_string(), json!(tid));
                }
                DetectedSession {
                    native_id: anchor.native_id.clone(),
                    title: anchor.title.clone(),
                    connector_id: MCP_CONNECTOR_ID.to_string(),
                    role: ConnectorRole::Agent,
                    state: SessionState::Idle,
                    process: Some(anchor.anchor_proc),
                    cwd: anchor.cwd.clone(),
                    repo_root: anchor.cwd.as_deref().and_then(crate::resolve_git_repo_root),
                    harness_version: None,
                    metadata,
                }
            })
            .collect();
        Ok(sessions)
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        if self.has_anchor(session) {
            Ok(SessionState::Idle)
        } else {
            Err(ConnectorError::SessionNotFound(session.0.clone()))
        }
    }

    async fn ring(
        &self,
        _session: &NativeSessionId,
        _doorbell: Cleared<Doorbell>,
        _options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        if !self.pull_enabled() {
            return Err(ConnectorError::Unavailable(
                "mcp-pull rung disabled by compat feed".to_string(),
            ));
        }
        // Live MCP delivery happens at Step 1 of `ConnectorHost::ring`; this connector's
        // fallback is the honest pull floor.
        Ok(DeliveryOutcome::Queued)
    }

    async fn note(
        &self,
        _session: &NativeSessionId,
        _note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        if !self.pull_enabled() {
            return Err(ConnectorError::Unavailable(
                "mcp-pull rung disabled by compat feed".to_string(),
            ));
        }
        Ok(DeliveryOutcome::Queued)
    }

    async fn context(
        &self,
        _session: &NativeSessionId,
        _max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        Err(ConnectorError::Unavailable(
            "MCP session exposes no direct transcript".to_string(),
        ))
    }

    fn events(&self) -> BoxStream<'static, ConnectorEvent> {
        Box::pin(stream::empty())
    }

    async fn integration_plan(&self) -> Result<IntegrationPlan, ConnectorError> {
        Ok(IntegrationPlan {
            connector_id: MCP_CONNECTOR_ID.to_string(),
            already_configured: true,
            steps: Vec::new(),
        })
    }

    async fn apply_integration(&self, _plan: &IntegrationPlan) -> Result<(), ConnectorError> {
        Ok(())
    }
}

#[cfg(test)]
mod mcp_session_naming_tests {
    use std::path::{Path, PathBuf};

    use agentchat_platform_api::{Pid, ProcessInfo};

    use super::{detect_mcp_client_name, mcp_session_title};

    #[test]
    fn detects_antigravity_from_ancestry_and_avoids_home_username_title() {
        let ancestry = vec![
            ProcessInfo {
                pid: Pid(10),
                parent: Some(Pid(9)),
                started_at_ms: 1,
                name: "agentchat-mcp".into(),
                exe: Some(PathBuf::from("/home/alice/.local/bin/agentchat-mcp")),
                cwd: Some(PathBuf::from("/home/alice")),
                cmdline: vec!["agentchat-mcp".into()],
            },
            ProcessInfo {
                pid: Pid(9),
                parent: Some(Pid(1)),
                started_at_ms: 1,
                name: "agy".into(),
                exe: Some(PathBuf::from("/usr/local/bin/agy")),
                cwd: Some(PathBuf::from("/home/alice")),
                cmdline: vec!["agy".into()],
            },
        ];
        let runs_in = detect_mcp_client_name(&ancestry);
        assert_eq!(runs_in, "Antigravity");
        assert_eq!(
            mcp_session_title(
                Some(Path::new("/home/alice")),
                Some(Path::new("/home/alice")),
                &runs_in,
            ),
            "Antigravity session"
        );
        assert_eq!(
            mcp_session_title(
                Some(Path::new("/home/alice/work/app")),
                Some(Path::new("/home/alice")),
                &runs_in,
            ),
            "app"
        );
    }

    #[test]
    fn falls_back_to_mcp_client_when_unknown() {
        assert_eq!(detect_mcp_client_name(&[]), "MCP client");
        assert_eq!(
            mcp_session_title(
                Some(Path::new("/home/alice")),
                Some(Path::new("/home/alice")),
                "MCP client",
            ),
            "MCP session"
        );
    }

    #[test]
    fn resolve_anchor_detects_wrapper_cmdline_and_skips_own_shell_hooks() {
        let inspector = agentchat_testkit::FakeProcessInspector::default();
        for p in [
            ProcessInfo {
                pid: Pid(500),
                parent: Some(Pid(400)),
                started_at_ms: 500,
                name: "agentchat-mcp".into(),
                exe: Some(PathBuf::from("/usr/local/bin/agentchat-mcp")),
                cwd: Some(PathBuf::from("/work/app")),
                cmdline: vec!["agentchat-mcp".into()],
            },
            ProcessInfo {
                pid: Pid(400),
                parent: Some(Pid(300)),
                started_at_ms: 400,
                name: "sh".into(),
                exe: Some(PathBuf::from("/bin/sh")),
                cwd: Some(PathBuf::from("/work/app")),
                cmdline: vec!["sh".into(), "-c".into(), "agentchat hook claude".into()],
            },
            ProcessInfo {
                pid: Pid(300),
                parent: Some(Pid(1)),
                started_at_ms: 300,
                name: "node".into(),
                exe: Some(PathBuf::from("/usr/bin/node")),
                cwd: Some(PathBuf::from("/work/app")),
                cmdline: vec!["node".into(), "/opt/bin/claude".into()],
            },
        ] {
            inspector.insert(p, std::collections::BTreeMap::new());
        }
        let anchor = super::resolve_anchor(
            &inspector,
            Pid(500),
            &agentchat_ipc_contract::ShimContext::default(),
            None,
        )
        .expect("anchor resolved");
        assert_eq!(anchor.anchor_proc.pid, Pid(300));
        assert_eq!(anchor.runs_in, "Claude Code");
    }

    #[test]
    fn every_alias_the_engine_treats_as_a_harness_has_a_label() {
        for (name, label) in [
            ("claude", "Claude Code"),
            ("claude_code", "Claude Code"),
            ("codex-aarch64-apple-darwin", "Codex"),
            ("codex-x86_64-apple-darwin", "Codex"),
            ("language_server_linux_x64", "Antigravity"),
            ("language_server_linux_arm64", "Antigravity"),
            ("language_server_windows_x64.exe", "Antigravity"),
        ] {
            assert_eq!(super::known_agent_label(name), Some(label), "{name}");
        }
        assert_eq!(super::known_agent_label("language-server"), None);
    }

    #[test]
    fn resolve_anchor_handles_macos_claude_versions_node_wrappers_codex_cask_and_herdr_core() {
        use std::collections::BTreeMap;

        // 1. macOS symlink-versioned Claude Code with empty cmdline (SIP/hardened runtime).
        let inspector = agentchat_testkit::FakeProcessInspector::default();
        for p in [
            ProcessInfo {
                pid: Pid(10),
                parent: Some(Pid(1)),
                started_at_ms: 10,
                name: "herdr-core".into(),
                exe: Some(PathBuf::from("/opt/homebrew/bin/herdr-core")),
                cwd: Some(PathBuf::from("/Users/andres")),
                cmdline: vec!["herdr-core".into()],
            },
            ProcessInfo {
                pid: Pid(20),
                parent: Some(Pid(10)),
                started_at_ms: 20,
                name: "2.1.341".into(),
                exe: Some(PathBuf::from(
                    "/Users/andres/.local/share/claude/versions/2.1.341",
                )),
                cwd: Some(PathBuf::from("/Users/andres/repo")),
                cmdline: vec![],
            },
            ProcessInfo {
                pid: Pid(30),
                parent: Some(Pid(20)),
                started_at_ms: 30,
                name: "agentchat-mcp".into(),
                exe: Some(PathBuf::from("/Users/andres/.local/bin/agentchat-mcp")),
                cwd: Some(PathBuf::from("/Users/andres/repo")),
                cmdline: vec!["agentchat-mcp".into()],
            },
        ] {
            inspector.insert(p, BTreeMap::new());
        }
        let claude_anchor = super::resolve_anchor(
            &inspector,
            Pid(30),
            &agentchat_ipc_contract::ShimContext::default(),
            None,
        )
        .expect("versioned claude anchor");
        assert_eq!(claude_anchor.anchor_proc.pid, Pid(20));
        assert_eq!(claude_anchor.runs_in, "Claude Code");

        // 2. Node-installed Claude Code (`@anthropic-ai/claude-code/cli.js`) anchors to the node PID.
        for p in [
            ProcessInfo {
                pid: Pid(120),
                parent: Some(Pid(10)),
                started_at_ms: 120,
                name: "node".into(),
                exe: Some(PathBuf::from("/opt/homebrew/bin/node")),
                cwd: Some(PathBuf::from("/Users/andres/repo")),
                cmdline: vec![
                    "/opt/homebrew/bin/node".into(),
                    "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js".into(),
                ],
            },
            ProcessInfo {
                pid: Pid(130),
                parent: Some(Pid(120)),
                started_at_ms: 130,
                name: "agentchat-mcp".into(),
                exe: Some(PathBuf::from("/Users/andres/.local/bin/agentchat-mcp")),
                cwd: Some(PathBuf::from("/Users/andres/repo")),
                cmdline: vec!["agentchat-mcp".into()],
            },
        ] {
            inspector.insert(p, BTreeMap::new());
        }
        let npm_claude = super::resolve_anchor(
            &inspector,
            Pid(130),
            &agentchat_ipc_contract::ShimContext::default(),
            None,
        )
        .expect("npm claude anchor");
        assert_eq!(npm_claude.anchor_proc.pid, Pid(120));
        assert_eq!(npm_claude.runs_in, "Claude Code");

        // 3. Node-installed Codex (`@openai/codex/bin/codex.js`) and Homebrew Cask Codex.
        for p in [
            ProcessInfo {
                pid: Pid(220),
                parent: Some(Pid(10)),
                started_at_ms: 220,
                name: "node".into(),
                exe: Some(PathBuf::from("/opt/homebrew/bin/node")),
                cwd: Some(PathBuf::from("/Users/andres/repo")),
                cmdline: vec![
                    "/opt/homebrew/bin/node".into(),
                    "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js".into(),
                ],
            },
            ProcessInfo {
                pid: Pid(230),
                parent: Some(Pid(220)),
                started_at_ms: 230,
                name: "agentchat-mcp".into(),
                exe: Some(PathBuf::from("/Users/andres/.local/bin/agentchat-mcp")),
                cwd: Some(PathBuf::from("/Users/andres/repo")),
                cmdline: vec!["agentchat-mcp".into()],
            },
            ProcessInfo {
                pid: Pid(320),
                parent: Some(Pid(10)),
                started_at_ms: 320,
                name: "codex-aarch64-apple-darwin".into(),
                exe: Some(PathBuf::from(
                    "/opt/homebrew/Caskroom/codex/0.175.0/codex-aarch64-apple-darwin",
                )),
                cwd: Some(PathBuf::from("/Users/andres/repo")),
                cmdline: vec!["codex-aarch64-apple-darwin".into()],
            },
            ProcessInfo {
                pid: Pid(330),
                parent: Some(Pid(320)),
                started_at_ms: 330,
                name: "agentchat-mcp".into(),
                exe: Some(PathBuf::from("/Users/andres/.local/bin/agentchat-mcp")),
                cwd: Some(PathBuf::from("/Users/andres/repo")),
                cmdline: vec!["agentchat-mcp".into()],
            },
        ] {
            inspector.insert(p, BTreeMap::new());
        }
        let npm_codex = super::resolve_anchor(
            &inspector,
            Pid(230),
            &agentchat_ipc_contract::ShimContext::default(),
            None,
        )
        .expect("npm codex anchor");
        assert_eq!(npm_codex.anchor_proc.pid, Pid(220));
        assert_eq!(npm_codex.runs_in, "Codex");

        let cask_codex = super::resolve_anchor(
            &inspector,
            Pid(330),
            &agentchat_ipc_contract::ShimContext::default(),
            None,
        )
        .expect("cask codex anchor");
        assert_eq!(cask_codex.anchor_proc.pid, Pid(320));
        assert_eq!(cask_codex.runs_in, "Codex");

        // 4. Unknown MCP client directly under `herdr-core` / `ghostty` never steals the host PID.
        for (host_pid, host_name, shim_pid) in [(410, "herdr-core", 420), (430, "ghostty", 440)] {
            inspector.insert(
                ProcessInfo {
                    pid: Pid(host_pid),
                    parent: Some(Pid(1)),
                    started_at_ms: u64::from(host_pid),
                    name: host_name.into(),
                    exe: None,
                    cwd: None,
                    cmdline: vec![host_name.into()],
                },
                BTreeMap::new(),
            );
            inspector.insert(
                ProcessInfo {
                    pid: Pid(shim_pid),
                    parent: Some(Pid(host_pid)),
                    started_at_ms: u64::from(shim_pid),
                    name: "agentchat-mcp".into(),
                    exe: None,
                    cwd: None,
                    cmdline: vec!["agentchat-mcp".into()],
                },
                BTreeMap::new(),
            );
            let fallback = super::resolve_anchor(
                &inspector,
                Pid(shim_pid),
                &agentchat_ipc_contract::ShimContext::default(),
                None,
            )
            .expect("fallback anchor");
            assert_eq!(fallback.anchor_proc.pid, Pid(shim_pid), "{host_name}");
        }
    }
}
