//! Connecting to `agentchatd` as an interactive CLI, a one-time review popup, or a harness hook.

use std::collections::BTreeMap;
use std::io::{IsTerminal as _, Read as _};
use std::path::{Path, PathBuf};

use agentchat_brand::Brand;
use agentchat_ipc_contract::{
    CAP_ATTACHMENTS_V1, CAP_INBOX_DEFER_V1, CAP_MESSAGE_V1, CAP_ROOM_PRIVATE_V1, CAP_ROOM_V1,
    ClientBuildInfo, ClientKind, HelloParams, HelloResult, IPC_VERSION, ShimContext,
};
use agentchat_platform_api::{AppPaths as _, RuntimeProfile};
use agentchat_platform_portable::{
    PortableIpc, PortablePaths, clean_daemon_env, discover_endpoint,
};
use agentchat_shell::client::{DaemonClient, read_cookie};
use agentchat_viewmodel::VIEW_CONTRACT_VERSION;

use crate::CliError;
use crate::grokbot::is_hinted;
use crate::update::manifest::{InstallReceipt, SUPERVISOR_LAUNCHD_USER, SUPERVISOR_ON_DEMAND};

/// `agentchat hook` IPC read timeout: longer than `Limits::inbox_wait_max_s` (25 s Wait-or-Park).
pub const HOOK_IPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(28);
/// Total end-to-end budget for one `agentchat hook` invocation (connect + hello + `hook.event`),
/// strictly below the 35 s harness hook timeout so fail-closed output is always emitted on time.
pub const HOOK_TOTAL_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
/// Maximum size of a one-time popup token file written under `<runtime_dir>/popups`.
const MAX_POPUP_TOKEN_BYTES: u64 = 256;

/// Maximum time `agentchat hook` waits for a restarting daemon while `self-update.lock` is held
/// before falling back to its fail-closed local confine marker check (Invariant U6).
pub const HOOK_UPDATE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(3);
const HOOK_UPDATE_LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// Allowlisted host environment markers forwarded to the daemon's `SessionGraph`.
pub const MARKER_ALLOWLIST: &[&str] = &[
    "HC_TERMINAL_ID",
    "HERDR_PANE_ID",
    "HERDR_ENV",
    "PASEO_AGENT_ID",
    "T3CODE_THREAD_ID",
];

/// Captures working directory and allowlisted environment markers for `SessionGraph` binding.
#[must_use]
pub fn shim_context(lookup: impl Fn(&str) -> Option<String>, cwd: Option<String>) -> ShimContext {
    let markers: BTreeMap<String, String> = MARKER_ALLOWLIST
        .iter()
        .filter_map(|name| lookup(name).map(|v| ((*name).to_string(), v)))
        .filter(|(_, v)| !v.is_empty() && v.len() <= 256)
        .collect();
    ShimContext { cwd, markers }
}

fn process_shim_context() -> ShimContext {
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    shim_context(|k| std::env::var(k).ok(), cwd)
}

/// Where and how to reach the daemon.
#[derive(Clone, Debug)]
pub struct Target {
    pub paths: PortablePaths,
    pub endpoint: String,
    pub cookie: Option<String>,
    /// `true` when the caller explicitly passed `--endpoint` / `AGENTCHAT_ENDPOINT` so auto-start
    /// never silently spawns or switches to the default daemon endpoint.
    pub explicit_endpoint: bool,
}

impl Target {
    /// # Errors
    /// The home directory cannot be determined.
    pub fn resolve(endpoint: Option<&str>) -> Result<Self, CliError> {
        let brand = Brand::CURRENT;
        let paths = PortablePaths::for_brand(&brand).map_err(|e| CliError::Usage(e.to_string()))?;
        let explicit_endpoint = endpoint.is_some_and(|e| !e.trim().is_empty());
        let endpoint = discover_endpoint(&paths, endpoint);
        let cookie = std::env::var(brand.env_var("IPC_COOKIE")).ok();
        Ok(Self {
            paths,
            endpoint,
            cookie,
            explicit_endpoint,
        })
    }

    /// Re-discovers the live daemon endpoint (from `state_dir/daemon.endpoint`) unless the caller
    /// pinned an explicit `--endpoint` override.
    #[must_use]
    pub fn refreshed_endpoint(&self) -> Self {
        let endpoint = if self.explicit_endpoint {
            self.endpoint.clone()
        } else {
            discover_endpoint(&self.paths, None)
        };
        Self {
            paths: self.paths.clone(),
            endpoint,
            cookie: self.cookie.clone(),
            explicit_endpoint: self.explicit_endpoint,
        }
    }
}

/// Both stdin and stdout are a terminal (a human is at the keyboard).
#[must_use]
pub fn is_tty() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// `true` when stdin is a real interactive terminal (used by `--json` commands invoked by the
/// interactive Charm installer where stdin stays attached to the human's TTY while stdout is piped).
#[must_use]
pub fn is_stdin_tty() -> bool {
    std::io::stdin().is_terminal()
}

/// Refuses to continue unless a human is at an interactive terminal.
///
/// # Errors
/// `NeedsTty` when stdin or stdout is redirected.
pub fn require_tty(what: &str) -> Result<(), CliError> {
    if is_tty() {
        Ok(())
    } else {
        Err(CliError::NeedsTty(what.to_string()))
    }
}

/// Refuses to continue unless a human is at an interactive terminal. When `json_stdout` is `true`,
/// stdout may be piped (for example to `agentchat-install`), while stdin MUST still be a real TTY.
///
/// # Errors
/// `NeedsTty` when the required interactive terminal is absent.
pub fn require_interactive_tty(what: &str, json_stdout: bool) -> Result<(), CliError> {
    if (json_stdout && is_stdin_tty()) || is_tty() {
        Ok(())
    } else {
        Err(CliError::NeedsTty(what.to_string()))
    }
}

async fn connect_and_cookie(target: &Target) -> Result<(DaemonClient, String), CliError> {
    let client = DaemonClient::connect(&PortableIpc, &target.endpoint)
        .await
        .map_err(|e| CliError::Daemon(format!("{e} (is agentchatd running?)")))?;
    let cookie = match &target.cookie {
        Some(c) => c.clone(),
        None => {
            read_cookie(&target.paths.state_dir()).map_err(|e| CliError::Daemon(e.to_string()))?
        }
    };
    Ok((client, cookie))
}

enum ConnectAttemptError {
    /// Transport/cookie missing — daemon is not running yet (eligible for auto-start when no
    /// explicit `--endpoint` override was provided).
    Unreachable(CliError),
    /// Connected to a live daemon but handshake/auth was rejected — never auto-start another daemon.
    Rejected(CliError),
}

impl ConnectAttemptError {
    fn into_cli(self) -> CliError {
        match self {
            Self::Unreachable(e) | Self::Rejected(e) => e,
        }
    }
}

/// Build & capability metadata advertised by `agentchat` CLI on `daemon.hello` (ICRs GROUP-CHAT-001
/// and ROOM-PRIVATE-001).
#[must_use]
pub fn cli_client_build() -> ClientBuildInfo {
    ClientBuildInfo {
        release: agentchat_brand::RELEASE_VERSION.to_string(),
        shim_epoch: agentchat_brand::SHIM_EPOCH,
        capabilities: [
            CAP_MESSAGE_V1,
            CAP_ROOM_V1,
            CAP_INBOX_DEFER_V1,
            CAP_ROOM_PRIVATE_V1,
            CAP_ATTACHMENTS_V1,
        ]
        .map(str::to_string)
        .to_vec(),
    }
}

/// Computes the `HelloParams.tty` handshake bit from terminal attachment and `--json` mode.
#[must_use]
pub(crate) fn hello_tty_flag(stdin_tty: bool, stdout_tty: bool, json_stdout: bool) -> bool {
    (stdin_tty && stdout_tty) || (json_stdout && stdin_tty)
}

async fn connect_attempt_with_json_tty(
    target: &Target,
    popup_token: Option<String>,
    json_stdout: bool,
) -> Result<(DaemonClient, HelloResult), ConnectAttemptError> {
    let (client, cookie) = connect_and_cookie(target)
        .await
        .map_err(ConnectAttemptError::Unreachable)?;
    let client_kind = if popup_token.is_some() {
        ClientKind::Popup
    } else {
        ClientKind::Cli
    };
    let hello = client
        .hello_with(&HelloParams {
            client: client_kind,
            ipc_version: IPC_VERSION,
            view_contract: Some(VIEW_CONTRACT_VERSION),
            cookie,
            popup_token,
            tty: hello_tty_flag(is_stdin_tty(), std::io::stdout().is_terminal(), json_stdout),
            shim: (client_kind == ClientKind::Cli).then(process_shim_context),
            client_build: Some(cli_client_build()),
        })
        .await
        .map_err(|e| match e {
            agentchat_shell::ShellError::Rejected { .. } => {
                ConnectAttemptError::Rejected(CliError::Daemon(e.to_string()))
            }
            other => ConnectAttemptError::Unreachable(CliError::Daemon(other.to_string())),
        })?;
    Ok((client, hello))
}

/// Connects and handshakes with a daemon that is already running; never starts one. For the
/// updater, which stops and restarts the daemon itself.
///
/// # Errors
/// Daemon unreachable or handshake refused.
pub async fn connect_existing(target: &Target) -> Result<DaemonClient, CliError> {
    connect_attempt_with_json_tty(target, None, false)
        .await
        .map(|(client, _)| client)
        .map_err(ConnectAttemptError::into_cli)
}

/// Connects and handshakes, starting the daemon first where the install starts it on demand. A
/// popup token switches the client kind to `Popup`.
///
/// # Errors
/// Daemon unreachable or handshake refused.
pub async fn connect(
    target: &Target,
    popup_token: Option<String>,
) -> Result<DaemonClient, CliError> {
    connect_with_json_tty(target, popup_token, false).await
}

/// Like [`connect`], also returning the daemon's `HelloResult` so the caller can check what the
/// daemon behind this very connection supports before sending it anything.
///
/// # Errors
/// Daemon unreachable or handshake refused.
pub async fn connect_with_hello(
    target: &Target,
    popup_token: Option<String>,
) -> Result<(DaemonClient, HelloResult), CliError> {
    connect_with(target, popup_token, false, &resolve_daemon_bin()).await
}

/// Like [`connect_with_hello`], treating stdin-only TTY as interactive when `json_stdout` is
/// `true` so piped `--json` attachment commands satisfy Law L9 TTY handshake checks.
///
/// # Errors
/// Daemon unreachable or handshake refused.
pub async fn connect_with_hello_json_tty(
    target: &Target,
    popup_token: Option<String>,
    json_stdout: bool,
) -> Result<(DaemonClient, HelloResult), CliError> {
    connect_with(target, popup_token, json_stdout, &resolve_daemon_bin()).await
}

/// Like [`connect`], treating stdin-only TTY as interactive when `json_stdout` is `true`.
///
/// # Errors
/// Daemon unreachable or handshake refused.
pub async fn connect_with_json_tty(
    target: &Target,
    popup_token: Option<String>,
    json_stdout: bool,
) -> Result<DaemonClient, CliError> {
    connect_with(target, popup_token, json_stdout, &resolve_daemon_bin())
        .await
        .map(|(client, _)| client)
}

async fn connect_with(
    target: &Target,
    popup_token: Option<String>,
    json_stdout: bool,
    daemon_bin: &Path,
) -> Result<(DaemonClient, HelloResult), CliError> {
    // Only the daemon that issued a popup token knows it, so starting another one is no use.
    if popup_token.is_none() && !target.explicit_endpoint && starts_on_demand(&target.paths) {
        return connect_or_start_with(target, None, json_stdout, daemon_bin).await;
    }
    connect_attempt_with_json_tty(target, popup_token, json_stdout)
        .await
        .map_err(ConnectAttemptError::into_cli)
}

pub(crate) fn resolve_daemon_bin() -> std::path::PathBuf {
    let bin_name = format!(
        "{}{}",
        Brand::CURRENT.bin_daemon,
        std::env::consts::EXE_SUFFIX
    );
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(&bin_name);
        if sibling.is_file() {
            return sibling;
        }
    }
    std::path::PathBuf::from(bin_name)
}

/// While this file exists in `state_dir`, nothing starts `agentchatd` automatically.
const DAEMON_DISABLED_FILE: &str = "daemon.disabled";

/// How long `agentchatd --daemonize` may take to hand over to the detached daemon.
const DAEMONIZE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn should_autostart_for_os(
    supervisor: Option<&str>,
    host_profile: Option<RuntimeProfile>,
    os: &str,
) -> bool {
    if host_profile == Some(RuntimeProfile::Grokbot) {
        return true;
    }
    match supervisor {
        Some(SUPERVISOR_ON_DEMAND | SUPERVISOR_LAUNCHD_USER) => true,
        None if os == "macos" => true,
        _ => false,
    }
}

/// Whether this install starts `agentchatd` automatically when it is needed.
fn starts_on_demand(paths: &PortablePaths) -> bool {
    let supervisor = InstallReceipt::supervisor(&paths.state_dir());
    should_autostart_for_os(
        supervisor.as_deref(),
        paths.read_host_profile_pin(),
        std::env::consts::OS,
    )
}

/// Whether `agentchatd` must not see this session's keys and tokens: it is started by whichever
/// session needs it first and then serves all of them. Elsewhere it inherits the caller's
/// environment, as it always has.
fn wants_clean_env(paths: &PortablePaths) -> bool {
    starts_on_demand(paths) || is_hinted(paths)
}

/// Applies [`clean_daemon_env`] where [`wants_clean_env`] says so.
pub fn clean_env_if_on_demand(cmd: &mut std::process::Command) {
    if PortablePaths::for_brand(&Brand::CURRENT).is_ok_and(|paths| wants_clean_env(&paths)) {
        clean_daemon_env(cmd);
    }
}

/// What to do about a daemon that is not running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StartDecision {
    Spawn,
    /// `agentchat update` is swapping binaries and restarts the daemon itself.
    WaitForUpdate,
    /// The user turned automatic starts off.
    Disabled,
}

fn start_decision(state_dir: &Path) -> StartDecision {
    if state_dir.join(DAEMON_DISABLED_FILE).exists() {
        StartDecision::Disabled
    } else if self_update_lock_active(state_dir) {
        StartDecision::WaitForUpdate
    } else {
        StartDecision::Spawn
    }
}

/// Claims the start across every process of this user, with the lock the MCP shims use. `Err(())`
/// means someone else is starting the daemon right now. `Ok(None)` means there is no state
/// directory to coordinate in yet, where the daemon's own single-instance lock settles any race.
fn claim_start(state_dir: &Path) -> Result<Option<std::fs::File>, ()> {
    let locks = state_dir.join("locks");
    if !state_dir.is_dir() || std::fs::create_dir_all(&locks).is_err() {
        return Ok(None);
    }
    let Ok(file) = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(locks.join("daemon-start.lock"))
    else {
        return Ok(None);
    };
    match file.try_lock() {
        Err(std::fs::TryLockError::WouldBlock) => Err(()),
        _ => Ok(Some(file)),
    }
}

/// Starts `daemon_bin` detached through `--daemonize`, falling back to a plain spawn for
/// daemons older than v0.121, which reject that flag.
async fn spawn_daemon(daemon_bin: &Path, clean_env: bool) {
    let command = |args: &[&str]| {
        let mut cmd = std::process::Command::new(daemon_bin);
        if clean_env {
            clean_daemon_env(&mut cmd);
        }
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        cmd
    };
    let mut daemonize = tokio::process::Command::from(command(&["--daemonize"]));
    let detached = match tokio::time::timeout(DAEMONIZE_TIMEOUT, daemonize.status()).await {
        Ok(status) => status.is_ok_and(|s| s.success()),
        // Still running after all this time: it is a daemon already.
        Err(_) => true,
    };
    if !detached {
        let _ = command(&[]).spawn();
    }
}

/// Connects to `agentchatd`, automatically spawning a sibling `agentchatd` binary in the
/// background if the daemon is not running yet (used by `setup` and `open-url`/`connect`).
///
/// # Errors
/// Daemon could not be started or remained unreachable after startup backoff.
pub async fn connect_or_start(
    target: &Target,
    popup_token: Option<String>,
) -> Result<DaemonClient, CliError> {
    connect_or_start_with_json_tty(target, popup_token, false).await
}

/// Like [`connect_or_start`], treating stdin-only TTY as interactive when `json_stdout` is `true`.
///
/// When `target.explicit_endpoint` is set, never spawns a default daemon or switches away from the
/// explicitly requested endpoint. Never spawns while `agentchat update` holds its lock (that
/// restarts the daemon itself) or while `<state_dir>/daemon.disabled` exists. When a live daemon
/// rejects handshake/auth, surfaces that error immediately instead of spawning a second daemon.
///
/// # Errors
/// Daemon could not be started or remained unreachable after startup backoff.
pub async fn connect_or_start_with_json_tty(
    target: &Target,
    popup_token: Option<String>,
    json_stdout: bool,
) -> Result<DaemonClient, CliError> {
    connect_or_start_with(target, popup_token, json_stdout, &resolve_daemon_bin())
        .await
        .map(|(client, _)| client)
}

async fn connect_or_start_with(
    target: &Target,
    popup_token: Option<String>,
    json_stdout: bool,
    daemon_bin: &Path,
) -> Result<(DaemonClient, HelloResult), CliError> {
    match connect_attempt_with_json_tty(target, popup_token.clone(), json_stdout).await {
        Ok(connected) => return Ok(connected),
        Err(ConnectAttemptError::Rejected(err)) => return Err(err),
        Err(ConnectAttemptError::Unreachable(err)) => {
            if target.explicit_endpoint {
                return Err(err);
            }
        }
    }

    let state_dir = target.paths.state_dir();
    // Held until the daemon listens, so other processes wait for it instead of starting more.
    let _claim = match start_decision(&state_dir) {
        StartDecision::Spawn => match claim_start(&state_dir) {
            Ok(claim) => {
                spawn_daemon(daemon_bin, wants_clean_env(&target.paths)).await;
                claim
            }
            Err(()) => None,
        },
        StartDecision::WaitForUpdate => None,
        StartDecision::Disabled => {
            return Err(CliError::Daemon(format!(
                "{} is not running and automatic start is turned off (delete {} to turn it back on)",
                Brand::CURRENT.bin_daemon,
                state_dir.join(DAEMON_DISABLED_FILE).display()
            )));
        }
    };

    let mut last_err = None;
    for _ in 0..30 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let refreshed = Target {
            paths: target.paths.clone(),
            endpoint: discover_endpoint(&target.paths, None),
            cookie: target.cookie.clone(),
            explicit_endpoint: false,
        };
        match connect_attempt_with_json_tty(&refreshed, popup_token.clone(), json_stdout).await {
            Ok(connected) => return Ok(connected),
            Err(ConnectAttemptError::Rejected(err)) => return Err(err),
            Err(ConnectAttemptError::Unreachable(e)) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        CliError::Daemon(format!(
            "timed out waiting for {} to start",
            daemon_bin.display()
        ))
    }))
}

/// Builds the `ShimContext` sent in `daemon.hello` for a harness lifecycle hook.
///
/// Most harnesses invoke hooks from their global config directory (e.g. `~/.gemini/config` on agy),
/// so `cwd` stays `None` and the daemon resolves the parent agent's workspace cwd. Codex hooks
/// supply the exact workspace `cwd` and `session_id` (thread UUID) on stdin JSON, which are
/// forwarded for kernel-attested `codex app-server` disambiguation and `--no-daemon` binding.
#[must_use]
pub fn hook_shim_context(
    mut base: ShimContext,
    harness: &str,
    payload: &serde_json::Value,
) -> ShimContext {
    base.cwd = None;
    if harness.eq_ignore_ascii_case("codex") {
        if let Some(cwd) = payload
            .get("cwd")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            base.cwd = Some(cwd.to_string());
        }
        if let Some(sid) = payload
            .get("session_id")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| {
                (8..=128).contains(&s.len())
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            base.markers
                .insert("CODEX_SESSION_ID".to_string(), sid.to_string());
        }
    }
    base
}

/// Returns `true` iff `<state_dir>/locks/self-update.lock` exists and is currently held
/// exclusively by an in-progress `agentchat update`.
///
/// Uses a non-blocking shared lock probe so hooks never steal the exclusive lock from a
/// concurrent `agentchat update` invocation.
#[must_use]
pub fn self_update_lock_active(state_dir: &std::path::Path) -> bool {
    let lock_path = state_dir.join("locks").join("self-update.lock");
    let Ok(file) = std::fs::OpenOptions::new().read(true).open(&lock_path) else {
        return false;
    };
    matches!(
        file.try_lock_shared(),
        Err(std::fs::TryLockError::WouldBlock)
    )
}

async fn connect_hook_once(
    target: &Target,
    harness: &str,
    payload: &serde_json::Value,
    handshake_deadline: tokio::time::Instant,
    op_deadline: tokio::time::Instant,
) -> Result<(DaemonClient, Option<String>), CliError> {
    let remaining = handshake_deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(CliError::Daemon(
            "hook deadline exceeded before connect".into(),
        ));
    }
    let (client, cookie) = tokio::time::timeout(remaining, connect_and_cookie(target))
        .await
        .map_err(|_| CliError::Daemon("hook connect timed out".into()))??;
    let remaining = handshake_deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(CliError::Daemon(
            "hook deadline exceeded before hello".into(),
        ));
    }
    let client = client.with_request_timeout(remaining.min(HOOK_IPC_TIMEOUT));
    let shim = hook_shim_context(process_shim_context(), harness, payload);
    let hello = tokio::time::timeout(
        remaining,
        client.hello_with(&HelloParams {
            client: ClientKind::Hook,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie,
            popup_token: None,
            tty: false,
            shim: Some(shim),
            client_build: Some(cli_client_build()),
        }),
    )
    .await
    .map_err(|_| CliError::Daemon("hook handshake timed out".into()))?
    .map_err(|e| CliError::Daemon(e.to_string()))?;
    let op_remaining = op_deadline.saturating_duration_since(tokio::time::Instant::now());
    if op_remaining.is_zero() {
        return Err(CliError::Daemon(
            "hook deadline exceeded after hello".into(),
        ));
    }
    let client = client.with_request_timeout(op_remaining.min(HOOK_IPC_TIMEOUT));
    Ok((client, hello.bound_endpoint))
}

/// Connects and handshakes as `ClientKind::Hook` for harness lifecycle callbacks within a single
/// overall `deadline`, returning the client (already capped to the remaining budget) and the
/// daemon's `bound_endpoint`.
///
/// When `<state_dir>/locks/self-update.lock` is actively held by an in-progress self-update,
/// caps the entire connect+hello+retry handshake window to [`HOOK_UPDATE_LOCK_WAIT`] (3 s) and
/// re-discovers the daemon endpoint/cookie between retries so a restarting daemon finishes
/// binding cleanly before the hook falls back to fail-closed local marker checks (Invariant U6).
///
/// # Errors
/// Daemon unreachable, handshake refused, or deadline exceeded.
pub async fn connect_hook_for(
    target: &Target,
    harness: &str,
    payload: &serde_json::Value,
    deadline: tokio::time::Instant,
) -> Result<(DaemonClient, Option<String>), CliError> {
    let lock_active_initial = self_update_lock_active(&target.paths.state_dir());
    let wait_deadline = deadline.min(tokio::time::Instant::now() + HOOK_UPDATE_LOCK_WAIT);
    let initial_handshake_deadline = if lock_active_initial {
        wait_deadline
    } else {
        deadline
    };

    match connect_hook_once(
        target,
        harness,
        payload,
        initial_handshake_deadline,
        deadline,
    )
    .await
    {
        Ok(res) => Ok(res),
        Err(first_err) => {
            if !lock_active_initial && !self_update_lock_active(&target.paths.state_dir()) {
                return Err(first_err);
            }
            let mut last_err = first_err;
            while tokio::time::Instant::now() < wait_deadline {
                let remaining =
                    wait_deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                tokio::time::sleep(HOOK_UPDATE_LOCK_POLL.min(remaining)).await;
                if tokio::time::Instant::now() >= wait_deadline {
                    break;
                }
                let refreshed = target.refreshed_endpoint();
                match connect_hook_once(&refreshed, harness, payload, wait_deadline, deadline).await
                {
                    Ok(res) => return Ok(res),
                    Err(e) => last_err = e,
                }
            }
            Err(last_err)
        }
    }
}

/// Validates and reads a one-time popup token file WITHOUT deleting it yet.
///
/// Enforces that `path` is a non-symlink regular file (`<= 256` bytes) whose canonical location
/// lives inside `<runtime_dir>/popups` and whose trimmed contents are a 64-char hex token.
/// Callers must remove the returned canonical path only after `connect()` succeeds so a failed
/// connection does not destroy the token and an attacker-supplied `--token-file` can never cause
/// arbitrary file deletion.
///
/// # Errors
/// Returns `CliError::Usage` if `path` is outside `<runtime_dir>/popups`, is a symlink, or does
/// not contain a valid popup token.
pub fn read_validated_popup_token(
    target: &Target,
    path: Option<&Path>,
) -> Result<Option<(String, PathBuf)>, CliError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::Usage(format!(
                "cannot inspect popup token file {}: {e}",
                path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CliError::Usage(
            "popup token file must be a regular file, not a symlink or directory".into(),
        ));
    }
    if meta.len() > MAX_POPUP_TOKEN_BYTES {
        return Err(CliError::Usage("popup token file is too large".into()));
    }
    let popups_dir = target.paths.runtime_dir().join("popups");
    let canon_dir = std::fs::canonicalize(&popups_dir).map_err(|_| {
        CliError::Usage(format!(
            "popup token file must live inside {}",
            popups_dir.display()
        ))
    })?;
    let canon_path = std::fs::canonicalize(path).map_err(|e| {
        CliError::Usage(format!(
            "cannot resolve popup token file {}: {e}",
            path.display()
        ))
    })?;
    if !canon_path.starts_with(&canon_dir) || canon_path == canon_dir {
        return Err(CliError::Usage(format!(
            "refusing popup token file outside {}",
            canon_dir.display()
        )));
    }
    let file = std::fs::File::open(&canon_path).map_err(|e| {
        CliError::Usage(format!(
            "cannot read popup token file {}: {e}",
            canon_path.display()
        ))
    })?;
    let mut raw = Vec::new();
    file.take(MAX_POPUP_TOKEN_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| CliError::Usage(format!("cannot read popup token file: {e}")))?;
    if raw.len() as u64 > MAX_POPUP_TOKEN_BYTES {
        return Err(CliError::Usage("popup token file is too large".into()));
    }
    let text = String::from_utf8(raw)
        .map_err(|_| CliError::Usage("popup token file is not valid UTF-8".into()))?;
    let token = text.trim().to_string();
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliError::Usage(
            "popup token file does not contain a valid 64-hex-character token".into(),
        ));
    }
    Ok(Some((token, canon_path)))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn hook_shim_context_forwards_codex_cwd_and_session_id_only() {
        let base = ShimContext {
            cwd: Some("/home/u/.gemini/config".into()),
            markers: BTreeMap::new(),
        };
        let agy = hook_shim_context(
            base.clone(),
            "agy",
            &json!({"cwd": "/work/repo", "session_id": "01a26122-aaaa-7000-8000-000000000001"}),
        );
        assert_eq!(agy.cwd, None);
        assert!(agy.markers.is_empty());

        let codex = hook_shim_context(
            base.clone(),
            "codex",
            &json!({"cwd": "/work/repo", "session_id": "01a26122-aaaa-7000-8000-000000000001"}),
        );
        assert_eq!(codex.cwd.as_deref(), Some("/work/repo"));
        assert_eq!(
            codex.markers.get("CODEX_SESSION_ID").map(String::as_str),
            Some("01a26122-aaaa-7000-8000-000000000001")
        );

        let bad = hook_shim_context(
            base,
            "codex",
            &json!({"cwd": "", "session_id": "../bad/id"}),
        );
        assert_eq!(bad.cwd, None);
        assert!(!bad.markers.contains_key("CODEX_SESSION_ID"));
    }

    #[test]
    fn popup_token_validation_refuses_outside_paths_symlinks_and_preserves_file_on_read() {
        let root =
            std::env::temp_dir().join(format!("agentchat-popup-token-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let paths = PortablePaths::rooted(&root);
        let popups = paths.runtime_dir().join("popups");
        std::fs::create_dir_all(&popups).unwrap();
        let target = Target {
            paths,
            endpoint: root.join("daemon.sock").to_string_lossy().into_owned(),
            cookie: Some("00".repeat(32)),
            explicit_endpoint: true,
        };

        let outside = root.join("victim.txt");
        let valid_hex = "a".repeat(64);
        std::fs::write(&outside, &valid_hex).unwrap();
        assert!(read_validated_popup_token(&target, Some(&outside)).is_err());
        assert!(outside.exists(), "outside file must never be deleted");

        let valid_path = popups.join("tok.txt");
        std::fs::write(&valid_path, format!("{valid_hex}\n")).unwrap();
        let (tok, resolved) = read_validated_popup_token(&target, Some(&valid_path))
            .unwrap()
            .unwrap();
        assert_eq!(tok, valid_hex);
        assert!(
            resolved.exists(),
            "token file must not be deleted before connect"
        );

        #[cfg(unix)]
        {
            let link = popups.join("link.txt");
            std::os::unix::fs::symlink(&valid_path, &link).unwrap();
            assert!(read_validated_popup_token(&target, Some(&link)).is_err());
        }

        let bad_hex = popups.join("bad.txt");
        std::fs::write(&bad_hex, "not-a-hex-token").unwrap();
        assert!(read_validated_popup_token(&target, Some(&bad_hex)).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn connect_or_start_with_explicit_endpoint_does_not_fall_back_or_spawn() {
        let root =
            std::env::temp_dir().join(format!("agentchat-explicit-ep-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let target = Target {
            paths: PortablePaths::rooted(&root),
            endpoint: root.join("nonexistent.sock").to_string_lossy().into_owned(),
            cookie: Some("00".repeat(32)),
            explicit_endpoint: true,
        };
        let started = tokio::time::Instant::now();
        let err = connect_or_start(&target, None).await.unwrap_err();
        assert!(matches!(err, CliError::Daemon(_)));
        // Must fail immediately instead of sleeping 3 seconds polling the default endpoint.
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn self_update_lock_detection_distinguishes_held_vs_idle_lock() {
        let dir =
            std::env::temp_dir().join(format!("agentchat-cli-lock-detect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let locks_dir = dir.join("locks");
        std::fs::create_dir_all(&locks_dir).unwrap();
        assert!(!self_update_lock_active(&dir));

        let lock_path = locks_dir.join("self-update.lock");
        let held = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        held.try_lock().unwrap();
        assert!(self_update_lock_active(&dir));
        drop(held);
        assert!(!self_update_lock_active(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn start_decision_respects_opt_out_and_running_update() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(start_decision(dir.path()), StartDecision::Spawn);

        std::fs::create_dir_all(dir.path().join("locks")).unwrap();
        let lock = std::fs::File::create(dir.path().join("locks/self-update.lock")).unwrap();
        assert_eq!(start_decision(dir.path()), StartDecision::Spawn);
        lock.try_lock().unwrap();
        assert_eq!(start_decision(dir.path()), StartDecision::WaitForUpdate);

        std::fs::write(dir.path().join(DAEMON_DISABLED_FILE), "").unwrap();
        assert_eq!(start_decision(dir.path()), StartDecision::Disabled);
    }

    #[tokio::test]
    async fn a_disabled_daemon_is_reported_at_once_instead_of_started() {
        let dir = tempfile::tempdir().unwrap();
        let paths = PortablePaths::rooted(dir.path());
        std::fs::create_dir_all(paths.state_dir()).unwrap();
        std::fs::write(paths.state_dir().join(DAEMON_DISABLED_FILE), "").unwrap();
        let target = Target {
            endpoint: paths.daemon_socket_name(),
            paths,
            cookie: Some("00".repeat(32)),
            explicit_endpoint: false,
        };
        let started = tokio::time::Instant::now();
        let err = connect_or_start(&target, None).await.unwrap_err();
        assert!(err.to_string().contains("daemon.disabled"), "{err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn on_demand_is_recognized_from_receipt_or_host_profile() {
        let dir = tempfile::tempdir().unwrap();
        let paths = PortablePaths::rooted(dir.path());
        std::fs::create_dir_all(paths.state_dir()).unwrap();
        std::fs::create_dir_all(paths.config_dir()).unwrap();
        assert_eq!(starts_on_demand(&paths), std::env::consts::OS == "macos");
        let receipt = InstallReceipt::path(&paths.state_dir());
        std::fs::write(&receipt, r#"{"supervisor":"systemd-user"}"#).unwrap();
        assert!(!starts_on_demand(&paths));
        std::fs::write(&receipt, r#"{"supervisor":"on_demand"}"#).unwrap();
        assert!(starts_on_demand(&paths));
        std::fs::write(&receipt, r#"{"supervisor":"launchd-user"}"#).unwrap();
        assert!(starts_on_demand(&paths));

        // Explicit OS matrix (covers macOS dev builds with no receipt + launchd-user self-heal).
        assert!(!should_autostart_for_os(None, None, "linux"));
        assert!(should_autostart_for_os(None, None, "macos"));
        assert!(!should_autostart_for_os(
            Some("systemd-user"),
            None,
            "macos"
        ));
        assert!(should_autostart_for_os(
            Some(SUPERVISOR_LAUNCHD_USER),
            None,
            "macos"
        ));
        assert!(should_autostart_for_os(
            Some(SUPERVISOR_LAUNCHD_USER),
            None,
            "linux"
        ));
        assert!(should_autostart_for_os(
            Some(SUPERVISOR_ON_DEMAND),
            None,
            "linux"
        ));
        assert!(should_autostart_for_os(
            Some("systemd-user"),
            Some(RuntimeProfile::Grokbot),
            "linux"
        ));

        std::fs::write(&receipt, r#"{"supervisor":"systemd-user"}"#).unwrap();
        for (pin, want) in [
            ("{}", false),
            (r#"{"runtime_profile":"standard"}"#, false),
            (r#"{"runtime_profile":"grokbot"}"#, true),
        ] {
            std::fs::write(paths.host_profile_path(), pin).unwrap();
            assert_eq!(starts_on_demand(&paths), want, "{pin}");
        }
    }

    /// A stopped daemon whose binary is a script that logs its arguments and environment to
    /// `spawns.log`, exiting with `daemonize_exit` under `--daemonize`.
    #[cfg(unix)]
    fn stopped_daemon(
        root: &Path,
        supervisor: &str,
        daemonize_exit: i32,
    ) -> (Target, PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;

        let paths = PortablePaths::rooted(root);
        std::fs::create_dir_all(paths.state_dir()).unwrap();
        std::fs::write(
            InstallReceipt::path(&paths.state_dir()),
            format!(r#"{{"supervisor":"{supervisor}"}}"#),
        )
        .unwrap();
        let (bin, log) = (root.join("agentchatd"), root.join("spawns.log"));
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\n{{ echo \"start ${{1:-plain}}\"; env; }} >> '{}'\n[ $# -eq 0 ] || exit {daemonize_exit}\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let target = Target {
            endpoint: paths.daemon_socket_name(),
            paths,
            cookie: Some("00".repeat(32)),
            explicit_endpoint: false,
        };
        (target, bin, log)
    }

    #[cfg(unix)]
    fn starts(log: &Path) -> usize {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.starts_with("start "))
            .count()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_starts_a_stopped_daemon_only_where_it_runs_on_demand() {
        let started = async |supervisor: &str, prepare: &dyn Fn(&mut Target)| {
            let dir = tempfile::tempdir().unwrap();
            let (mut target, bin, log) = stopped_daemon(dir.path(), supervisor, 0);
            prepare(&mut target);
            connect_with(&target, None, false, &bin).await.unwrap_err();
            starts(&log)
        };
        let nothing = |_: &mut Target| {};
        let disabled = |t: &mut Target| {
            std::fs::write(t.paths.state_dir().join(DAEMON_DISABLED_FILE), "").unwrap();
        };
        let explicit = |t: &mut Target| t.explicit_endpoint = true;
        let (on_demand, launchd, standard, disabled, launchd_disabled, explicit) = tokio::join!(
            started(SUPERVISOR_ON_DEMAND, &nothing),
            started(SUPERVISOR_LAUNCHD_USER, &nothing),
            started("systemd-user", &nothing),
            started(SUPERVISOR_ON_DEMAND, &disabled),
            started(SUPERVISOR_LAUNCHD_USER, &disabled),
            started(SUPERVISOR_ON_DEMAND, &explicit),
        );
        assert_eq!(
            (
                on_demand,
                launchd,
                standard,
                disabled,
                launchd_disabled,
                explicit
            ),
            (1, 1, 0, 0, 0, 0)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_waits_while_an_update_or_another_process_starts_the_daemon() {
        for name in ["self-update.lock", "daemon-start.lock"] {
            let dir = tempfile::tempdir().unwrap();
            let (target, bin, log) = stopped_daemon(dir.path(), SUPERVISOR_ON_DEMAND, 0);
            let locks = target.paths.state_dir().join("locks");
            std::fs::create_dir_all(&locks).unwrap();
            let lock = std::fs::File::create(locks.join(name)).unwrap();
            lock.try_lock().unwrap();
            connect_with(&target, None, false, &bin).await.unwrap_err();
            assert_eq!(starts(&log), 0, "{name}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_on_demand_daemon_never_sees_the_callers_other_variables() {
        // Cargo sets this for every test, so it stands in for a session's own key.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let dir = tempfile::tempdir().unwrap();
        let (_, bin, log) = stopped_daemon(dir.path(), SUPERVISOR_ON_DEMAND, 2);
        for (clean, want) in [(true, 0), (false, 2)] {
            let _ = std::fs::remove_file(&log);
            spawn_daemon(&bin, clean).await;
            // `env` prints after the start line, so wait for the plain start's whole block.
            let mut seen = String::new();
            for _ in 0..200 {
                seen = std::fs::read_to_string(&log).unwrap_or_default();
                if seen.matches("\nPATH=").count() == 2 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            seen = std::fs::read_to_string(&log).unwrap_or(seen);
            assert_eq!(starts(&log), 2, "--daemonize, then the plain fallback");
            assert_eq!(seen.matches("CARGO_MANIFEST_DIR=").count(), want, "{seen}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn daemonize_is_preferred_with_a_legacy_fallback() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        for (name, daemonize_exit, want) in [
            ("new", 0, "--daemonize\n"),
            ("legacy", 2, "--daemonize\nplain\n"),
        ] {
            let bin = dir.path().join(name);
            let log = dir.path().join(format!("{name}.log"));
            std::fs::write(
                &bin,
                format!(
                    "#!/bin/sh\necho \"${{1:-plain}}\" >> '{}'\n[ $# -eq 0 ] || exit {daemonize_exit}\n",
                    log.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            spawn_daemon(&bin, false).await;
            let mut got = String::new();
            for _ in 0..200 {
                got = std::fs::read_to_string(&log).unwrap_or_default();
                if got == want {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(got, want, "{name}");
        }
    }

    #[tokio::test]
    async fn cli_handshake_advertises_room_capabilities_in_client_build() {
        use agentchat_platform_api::LocalIpc as _;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

        let build = cli_client_build();
        assert_eq!(build.shim_epoch, agentchat_brand::SHIM_EPOCH);
        assert!(build.capabilities.iter().any(|c| c == CAP_ROOM_V1));
        assert!(build.capabilities.iter().any(|c| c == CAP_MESSAGE_V1));
        assert!(build.capabilities.iter().any(|c| c == "room_private_v1"));
        assert!(build.capabilities.iter().any(|c| c == CAP_INBOX_DEFER_V1));

        let dir = tempfile::tempdir().unwrap();
        let endpoint = dir
            .path()
            .join("daemon.sock")
            .to_string_lossy()
            .into_owned();
        let listener = PortableIpc.bind(&endpoint).await.unwrap();
        let server = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(conn.stream);
            let mut lines = BufReader::new(r).lines();
            let line = lines.next_line().await.unwrap().unwrap();
            let req: serde_json::Value = serde_json::from_str(&line).unwrap();
            let resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {
                    "ipc_version": 1,
                    "view_contract": 1,
                    "daemon_build": {
                        "release": "0.143",
                        "boot_id": "boot",
                        "shim_epoch": 5,
                        "min_recommended_shim_epoch": 1,
                        "min_required_shim_epoch": 0,
                        "guidance_rev": "rev"
                    }
                }
            });
            w.write_all(format!("{resp}\n").as_bytes()).await.unwrap();
            w.flush().await.unwrap();
            req
        });

        let target = Target {
            paths: PortablePaths::rooted(dir.path()),
            endpoint,
            cookie: Some("aa".repeat(32)),
            explicit_endpoint: true,
        };
        let (_client, result) = connect_with_hello(&target, None).await.unwrap();
        assert_eq!(result.daemon_build.map(|b| b.shim_epoch), Some(5));
        let hello = server.await.unwrap();
        assert_eq!(hello["method"], "daemon.hello");
        let caps = hello["params"]["client_build"]["capabilities"]
            .as_array()
            .expect("client_build.capabilities");
        assert!(
            caps.iter().any(|c| c == CAP_ROOM_V1),
            "CLI handshake must advertise CAP_ROOM_V1: {caps:?}"
        );
        assert!(
            caps.iter().any(|c| c == CAP_ROOM_PRIVATE_V1),
            "CLI handshake must advertise CAP_ROOM_PRIVATE_V1: {caps:?}"
        );
        assert_eq!(
            hello["params"]["client_build"]["shim_epoch"],
            agentchat_brand::SHIM_EPOCH
        );
    }

    #[tokio::test]
    async fn connect_with_hello_json_tty_exposes_handshake_and_piped_json_tty_semantics() {
        use agentchat_platform_api::LocalIpc as _;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

        assert!(!hello_tty_flag(false, false, false));
        assert!(!hello_tty_flag(false, false, true));
        assert!(!hello_tty_flag(false, true, true));
        assert!(!hello_tty_flag(true, false, false));
        assert!(hello_tty_flag(true, false, true));
        assert!(hello_tty_flag(true, true, false));
        assert!(hello_tty_flag(true, true, true));

        let dir = tempfile::tempdir().unwrap();
        let endpoint = dir
            .path()
            .join("hello-json-tty.sock")
            .to_string_lossy()
            .into_owned();
        let listener = PortableIpc.bind(&endpoint).await.unwrap();
        let server = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(conn.stream);
            let mut lines = BufReader::new(r).lines();
            let line = lines.next_line().await.unwrap().unwrap();
            let req: serde_json::Value = serde_json::from_str(&line).unwrap();
            let resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {
                    "ipc_version": 1,
                    "view_contract": 1,
                    "daemon_build": {
                        "release": agentchat_brand::RELEASE_VERSION,
                        "boot_id": "boot-json-tty",
                        "shim_epoch": 8,
                        "min_recommended_shim_epoch": 1,
                        "min_required_shim_epoch": 0,
                        "guidance_rev": "rev"
                    }
                }
            });
            w.write_all(format!("{resp}\n").as_bytes()).await.unwrap();
            w.flush().await.unwrap();
            req
        });

        let target = Target {
            paths: PortablePaths::rooted(dir.path()),
            endpoint,
            cookie: Some("bb".repeat(32)),
            explicit_endpoint: true,
        };
        let (_client, result) = connect_with_hello_json_tty(&target, None, true)
            .await
            .unwrap();
        assert_eq!(result.daemon_build.map(|b| b.shim_epoch), Some(8));
        let hello = server.await.unwrap();
        assert_eq!(hello["method"], "daemon.hello");
        assert_eq!(
            hello["params"]["tty"],
            serde_json::Value::Bool(hello_tty_flag(
                is_stdin_tty(),
                std::io::stdout().is_terminal(),
                true
            ))
        );
        let caps = hello["params"]["client_build"]["capabilities"]
            .as_array()
            .expect("client_build.capabilities");
        assert!(
            caps.iter().any(|c| c == CAP_ATTACHMENTS_V1),
            "CLI handshake must advertise CAP_ATTACHMENTS_V1: {caps:?}"
        );
    }
}
