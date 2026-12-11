//! Connecting to `agentchatd` as an interactive CLI, a one-time review popup, or a harness hook.

use std::collections::BTreeMap;
use std::io::IsTerminal as _;

use agentchat_brand::Brand;
use agentchat_ipc_contract::{ClientKind, HelloParams, IPC_VERSION, ShimContext};
use agentchat_platform_api::AppPaths as _;
use agentchat_platform_portable::{PortableIpc, PortablePaths, discover_endpoint};
use agentchat_shell::client::{DaemonClient, read_cookie};
use agentchat_viewmodel::VIEW_CONTRACT_VERSION;

use crate::CliError;

/// `agentchat hook` IPC read timeout: longer than `Limits::inbox_wait_max_s` (25 s Wait-or-Park).
pub const HOOK_IPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(28);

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
}

impl Target {
    /// # Errors
    /// The home directory cannot be determined.
    pub fn resolve(endpoint: Option<&str>) -> Result<Self, CliError> {
        let brand = Brand::CURRENT;
        let paths = PortablePaths::for_brand(&brand).map_err(|e| CliError::Usage(e.to_string()))?;
        let endpoint = discover_endpoint(&paths, endpoint);
        let cookie = std::env::var(brand.env_var("IPC_COOKIE")).ok();
        Ok(Self {
            paths,
            endpoint,
            cookie,
        })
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

/// Connects and handshakes. A popup token switches the client kind to `Popup`.
///
/// # Errors
/// Daemon unreachable or handshake refused.
pub async fn connect(
    target: &Target,
    popup_token: Option<String>,
) -> Result<DaemonClient, CliError> {
    connect_with_json_tty(target, popup_token, false).await
}

/// Connects and handshakes, treating stdin-only TTY as interactive when `json_stdout` is `true`.
///
/// # Errors
/// Daemon unreachable or handshake refused.
pub async fn connect_with_json_tty(
    target: &Target,
    popup_token: Option<String>,
    json_stdout: bool,
) -> Result<DaemonClient, CliError> {
    let (client, cookie) = connect_and_cookie(target).await?;
    let client_kind = if popup_token.is_some() {
        ClientKind::Popup
    } else {
        ClientKind::Cli
    };
    client
        .hello_with(&HelloParams {
            client: client_kind,
            ipc_version: IPC_VERSION,
            view_contract: Some(VIEW_CONTRACT_VERSION),
            cookie,
            popup_token,
            tty: is_tty() || (json_stdout && is_stdin_tty()),
            shim: (client_kind == ClientKind::Cli).then(process_shim_context),
            client_build: None,
        })
        .await
        .map_err(|e| CliError::Daemon(e.to_string()))?;
    Ok(client)
}

fn resolve_daemon_bin() -> std::path::PathBuf {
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
/// # Errors
/// Daemon could not be started or remained unreachable after startup backoff.
pub async fn connect_or_start_with_json_tty(
    target: &Target,
    popup_token: Option<String>,
    json_stdout: bool,
) -> Result<DaemonClient, CliError> {
    match connect_with_json_tty(target, popup_token.clone(), json_stdout).await {
        Ok(client) => return Ok(client),
        Err(CliError::Daemon(_)) => {}
        Err(other) => return Err(other),
    }

    let daemon_bin = resolve_daemon_bin();
    let _ = std::process::Command::new(&daemon_bin)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();

    let mut last_err = None;
    for _ in 0..30 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let refreshed = Target {
            paths: target.paths.clone(),
            endpoint: discover_endpoint(&target.paths, None),
            cookie: target.cookie.clone(),
        };
        match connect_with_json_tty(&refreshed, popup_token.clone(), json_stdout).await {
            Ok(client) => return Ok(client),
            Err(e) => last_err = Some(e),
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
#[must_use]
pub fn self_update_lock_active(state_dir: &std::path::Path) -> bool {
    let lock_path = state_dir.join("locks").join("self-update.lock");
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
    else {
        return false;
    };
    matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock))
}

async fn connect_hook_once(
    target: &Target,
    harness: &str,
    payload: &serde_json::Value,
) -> Result<DaemonClient, CliError> {
    let (client, cookie) = connect_and_cookie(target).await?;
    // Covers the daemon's 25 s Wait-or-Park action escalation plus IPC slack.
    let client = client.with_request_timeout(HOOK_IPC_TIMEOUT);
    let shim = hook_shim_context(process_shim_context(), harness, payload);
    client
        .hello_with(&HelloParams {
            client: ClientKind::Hook,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie,
            popup_token: None,
            tty: false,
            shim: Some(shim),
            client_build: None,
        })
        .await
        .map_err(|e| CliError::Daemon(e.to_string()))?;
    Ok(client)
}

/// Connects and handshakes as `ClientKind::Hook` for harness lifecycle callbacks.
///
/// If the initial connect fails while `state_dir/locks/self-update.lock` is actively held by an
/// in-progress self-update, retries briefly (up to [`HOOK_UPDATE_LOCK_WAIT`]) so the restarted
/// daemon can finish binding before falling back to the hook's fail-closed marker check.
///
/// # Errors
/// Daemon unreachable or handshake refused.
pub async fn connect_hook_for(
    target: &Target,
    harness: &str,
    payload: &serde_json::Value,
) -> Result<DaemonClient, CliError> {
    match connect_hook_once(target, harness, payload).await {
        Ok(client) => Ok(client),
        Err(first_err) => {
            if !self_update_lock_active(&target.paths.state_dir()) {
                return Err(first_err);
            }
            let deadline = tokio::time::Instant::now() + HOOK_UPDATE_LOCK_WAIT;
            let mut last_err = first_err;
            while tokio::time::Instant::now() < deadline {
                tokio::time::sleep(HOOK_UPDATE_LOCK_POLL).await;
                let refreshed = Target {
                    paths: target.paths.clone(),
                    endpoint: target.endpoint.clone(),
                    cookie: target.cookie.clone(),
                };
                match connect_hook_once(&refreshed, harness, payload).await {
                    Ok(client) => return Ok(client),
                    Err(e) => last_err = e,
                }
            }
            Err(last_err)
        }
    }
}

/// Reads and deletes a one-time popup token file (absent file = no token).
#[must_use]
pub fn take_popup_token(path: Option<&std::path::Path>) -> Option<String> {
    let path = path?;
    let token = std::fs::read_to_string(path).ok()?;
    let _ = std::fs::remove_file(path);
    let token = token.trim().to_string();
    (!token.is_empty()).then_some(token)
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
}
