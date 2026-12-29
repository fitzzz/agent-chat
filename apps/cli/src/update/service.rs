//! Async pipe-draining subprocess execution, supervisor-aware graceful daemon restart,
//! and post-restart `daemon.status` health gate.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::time::Duration;

use agentchat_brand::Brand;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt as _;

use crate::CliError;
use crate::ipc::{Target, connect_existing};
use crate::update::manifest::{InstallReceipt, ReleaseVersion, SUPERVISOR_ON_DEMAND};
use crate::update::report::{ConnectedShimReport, RestartAdvisory};
use crate::update::swap::canonicalize_install_path;
use crate::update::{PlatformTarget, SUBPROCESS_TIMEOUT};

/// Outcome of running an external command with bounded timeout and concurrent pipe draining.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutcome {
    pub available: bool,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Boxed future alias for async traits without external proc-macro dependencies.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Injectable async subprocess runner (prevents pipe deadlocks via `tokio::process::Command`).
pub trait CommandRunner: Send + Sync {
    /// Runs `program` with `args`, optional `stdin_bytes`, and a hard `timeout`.
    fn run<'a>(
        &'a self,
        program: &'a str,
        args: &'a [&'a str],
        stdin_bytes: Option<&'a [u8]>,
        timeout: Duration,
    ) -> BoxFuture<'a, CommandOutcome>;

    /// Spawns a detached background process (stdin/stdout/stderr redirected to null).
    ///
    /// # Errors
    /// Returns an error description if spawning fails.
    fn spawn_detached(&self, program: &Path) -> Result<(), String>;
}

/// Real async subprocess runner backed by `tokio::process::Command::wait_with_output`.
#[derive(Clone, Copy, Debug, Default)]
pub struct RealCommandRunner;

impl CommandRunner for RealCommandRunner {
    fn run<'a>(
        &'a self,
        program: &'a str,
        args: &'a [&'a str],
        stdin_bytes: Option<&'a [u8]>,
        timeout: Duration,
    ) -> BoxFuture<'a, CommandOutcome> {
        let program = program.to_string();
        let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let stdin_owned = stdin_bytes.map(<[u8]>::to_vec);
        Box::pin(async move {
            run_command_async(&program, &args, stdin_owned.as_deref(), timeout).await
        })
    }

    fn spawn_detached(&self, program: &Path) -> Result<(), String> {
        // Prefer `agentchatd --daemonize`, which uses the daemon's Rule-A6 allowlisted
        // `platform_select::spawn_detached` to place the daemon in its own process group /
        // detached Windows console (`fable-08`). Fall back to direct spawn ONLY when rolling back
        // to a legacy `<= v0.120` daemon that rejects `--daemonize`.
        let command = || {
            let mut cmd = std::process::Command::new(program);
            crate::ipc::clean_env_if_on_demand(&mut cmd);
            cmd
        };
        if let Ok(status) = command()
            .arg("--daemonize")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            && status.success()
        {
            return Ok(());
        }
        command()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("spawn {}: {e}", program.display()))
    }
}

/// Executes `program` asynchronously, concurrently draining stdout and stderr pipes so outputs
/// larger than OS pipe buffers (64 KiB+) never deadlock, and killing the child on timeout.
pub async fn run_command_async(
    program: &str,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> CommandOutcome {
    let resolved = match which::which(program) {
        Ok(p) => p,
        Err(_) => {
            let direct = Path::new(program);
            if direct.is_file() {
                direct.to_path_buf()
            } else {
                return CommandOutcome {
                    available: false,
                    success: false,
                    stdout: String::new(),
                    stderr: String::new(),
                };
            }
        }
    };

    let mut cmd = tokio::process::Command::new(&resolved);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return CommandOutcome {
                available: false,
                success: false,
                stdout: String::new(),
                stderr: e.to_string(),
            };
        }
    };

    let stdin_task = if let Some(bytes) = stdin_bytes {
        let payload = bytes.to_vec();
        child.stdin.take().map(|mut stdin| {
            tokio::spawn(async move {
                let _ = stdin.write_all(&payload).await;
                let _ = stdin.shutdown().await;
            })
        })
    } else {
        None
    };

    let wait_res = tokio::time::timeout(timeout, child.wait_with_output()).await;
    if let Some(handle) = stdin_task {
        handle.abort();
    }

    match wait_res {
        Ok(Ok(out)) => CommandOutcome {
            available: true,
            success: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        },
        Ok(Err(e)) => CommandOutcome {
            available: true,
            success: false,
            stdout: String::new(),
            stderr: e.to_string(),
        },
        Err(_) => CommandOutcome {
            available: true,
            success: false,
            stdout: String::new(),
            stderr: format!("timed out after {}s", timeout.as_secs()),
        },
    }
}

/// Raw JSON-RPC error wrapper for graceful `-32601` fallback against `<= v0.117` daemons.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcError {
    MethodNotFound,
    Unavailable(String),
    Other(String),
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MethodNotFound => f.write_str("method not found (-32601)"),
            Self::Unavailable(m) | Self::Other(m) => f.write_str(m),
        }
    }
}

/// Injectable IPC interface to `agentchatd` using wire-compatible `serde_json::Value` payloads.
pub trait DaemonRpc: Send + Sync {
    fn status(&self) -> BoxFuture<'_, Result<Value, RpcError>>;
    fn prepare_restart(&self) -> BoxFuture<'_, Result<Value, RpcError>>;
    fn shutdown(&self, reason: &str, drain_ms: u32) -> BoxFuture<'_, Result<Value, RpcError>>;
}

/// Real `DaemonRpc` backed by `crate::ipc::connect_existing`: it never starts a daemon.
#[derive(Clone, Debug)]
pub struct IpcDaemonRpc {
    target: Target,
}

impl IpcDaemonRpc {
    #[must_use]
    pub fn new(target: &Target) -> Self {
        Self {
            target: target.clone(),
        }
    }

    async fn call(&self, method: &str, params: &Value) -> Result<Value, RpcError> {
        // Re-read `state_dir/daemon.endpoint` on every call so restarts with rotated endpoints
        // are picked up seamlessly (`carbon-06`).
        let refreshed = self.target.refreshed_endpoint();
        let client = connect_existing(&refreshed)
            .await
            .map_err(|e| RpcError::Unavailable(e.to_string()))?;
        client
            .request::<Value, Value>(method, params)
            .await
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("-32601") || msg.to_ascii_lowercase().contains("method not found") {
                    RpcError::MethodNotFound
                } else {
                    RpcError::Other(msg)
                }
            })
    }
}

impl DaemonRpc for IpcDaemonRpc {
    fn status(&self) -> BoxFuture<'_, Result<Value, RpcError>> {
        Box::pin(async move { self.call("daemon.status", &json!({})).await })
    }

    fn prepare_restart(&self) -> BoxFuture<'_, Result<Value, RpcError>> {
        Box::pin(async move { self.call("daemon.prepare_restart", &json!({})).await })
    }

    fn shutdown(&self, reason: &str, drain_ms: u32) -> BoxFuture<'_, Result<Value, RpcError>> {
        let reason = reason.to_string();
        Box::pin(async move {
            self.call(
                "daemon.shutdown",
                &json!({ "reason": reason, "drain_ms": drain_ms }),
            )
            .await
        })
    }
}

/// Snapshot of daemon state captured before swapping binaries.
#[derive(Clone, Debug, Default)]
pub struct PreUpdateDaemonState {
    pub running: bool,
    pub boot_id: Option<String>,
    pub connected_shims: Vec<ConnectedShimReport>,
}

/// Probes the running daemon (read-only) and, for mutating updates, checks `daemon.prepare_restart`
/// for active confined turns. Active confined turns are NEVER bypassed by `--force` (`fable-20`, `astra-27`).
///
/// # Errors
/// Refuses restart-requiring updates when `daemon.prepare_restart` reports active confined turns
/// (or non-ready without `--force`).
pub async fn preflight_daemon(
    rpc: &dyn DaemonRpc,
    will_restart: bool,
    force: bool,
    notes: &mut Vec<String>,
) -> Result<PreUpdateDaemonState, CliError> {
    let Ok(status) = rpc.status().await else {
        return Ok(PreUpdateDaemonState::default());
    };
    let state = PreUpdateDaemonState {
        running: true,
        boot_id: status
            .get("boot_id")
            .and_then(Value::as_str)
            .map(str::to_string),
        connected_shims: parse_connected_shims(&status),
    };

    if will_restart {
        match rpc.prepare_restart().await {
            Ok(prep) => {
                let active_confined = prep
                    .get("active_confined_turns")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let ready = prep.get("ready").and_then(Value::as_bool).unwrap_or(true);
                if active_confined > 0 {
                    return Err(CliError::Daemon(format!(
                        "refusing to update while {active_confined} confined peer turn(s) are active (wait for the turn to finish or pass --no-restart)"
                    )));
                }
                if !ready && !force {
                    let detail = prep
                        .get("detail")
                        .and_then(Value::as_str)
                        .unwrap_or("daemon is busy");
                    return Err(CliError::Daemon(format!(
                        "daemon is not ready to restart: {detail} (wait or pass --no-restart)"
                    )));
                }
            }
            Err(RpcError::MethodNotFound) => {
                notes.push(
                    "Running daemon predates `daemon.prepare_restart`; using legacy restart path."
                        .to_string(),
                );
            }
            Err(RpcError::Unavailable(_)) => {}
            Err(RpcError::Other(err)) => {
                notes.push(format!("`daemon.prepare_restart` returned: {err}"));
            }
        }
    }

    Ok(state)
}

/// Parses `connected_shims` from a `daemon.status` JSON payload (missing on `<= v0.117`).
#[must_use]
pub fn parse_connected_shims(status: &Value) -> Vec<ConnectedShimReport> {
    let Some(arr) = status.get("connected_shims").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .map(|item| ConnectedShimReport {
            harness: item
                .get("harness")
                .and_then(Value::as_str)
                .map(str::to_string),
            release: item
                .get("release")
                .and_then(Value::as_str)
                .map(str::to_string),
            shim_epoch: item
                .get("shim_epoch")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0),
            stale: item.get("stale").and_then(Value::as_bool).unwrap_or(false),
            restart_level: item
                .get("restart_level")
                .and_then(Value::as_str)
                .unwrap_or("none")
                .to_string(),
        })
        .collect()
}

/// Merges pre-swap connected shims (all now stale after a binary swap) with any shims observed
/// immediately after daemon restart so still-reconnecting sessions are never under-counted (`astra-31`).
#[must_use]
pub fn merge_observed_shims(
    pre_shims: &[ConnectedShimReport],
    post_shims: &[ConnectedShimReport],
) -> Vec<ConnectedShimReport> {
    if post_shims.is_empty() {
        return pre_shims
            .iter()
            .cloned()
            .map(|mut s| {
                s.stale = true;
                s
            })
            .collect();
    }
    let mut merged = post_shims.to_vec();
    for pre in pre_shims {
        let already_counted = merged.iter().any(|p| {
            p.harness == pre.harness && p.release == pre.release && p.shim_epoch == pre.shim_epoch
        });
        if !already_counted {
            let mut s = pre.clone();
            s.stale = true;
            merged.push(s);
        }
    }
    merged
}

/// Computes the 3-tier session restart advisory authoritatively from daemon-reported
/// `restart_level` (`none` / `recommended` / `required`) with per-harness reload hints
/// (`fable-14`, `astra-31`, `astra-32`, `carbon-12`).
///
/// Never inflates `restart_level == "none"` to `"recommended"` merely because a same-epoch shim
/// is running an older release binary (same-epoch shims stay live via daemon-served guidance!).
#[must_use]
pub fn build_restart_advisory(
    shims: &[ConnectedShimReport],
    applied: bool,
    brand: &Brand,
) -> RestartAdvisory {
    if shims.is_empty() {
        return RestartAdvisory {
            level: "none".to_string(),
            stale_shim_count: 0,
            message: if applied {
                Some(format!(
                    "Open agent sessions stay live and will load the new {} on their next restart.",
                    brand.bin_mcp
                ))
            } else {
                None
            },
        };
    }

    let stale_count = shims
        .iter()
        .filter(|s| s.stale || s.restart_level != "none")
        .count();
    let has_required = shims.iter().any(|s| s.restart_level == "required");
    let has_recommended = shims.iter().any(|s| s.restart_level == "recommended");
    let sample_harness = shims
        .iter()
        .find(|s| s.restart_level == "required")
        .or_else(|| shims.iter().find(|s| s.restart_level == "recommended"))
        .or_else(|| shims.iter().find(|s| s.stale))
        .and_then(|s| s.harness.as_deref());
    let hint = agentchat_policy::guidance::harness_reload_hint(sample_harness);

    if has_required {
        RestartAdvisory {
            level: "required".to_string(),
            stale_shim_count: stale_count,
            message: Some(format!(
                "{stale_count} open agent session(s) must be restarted to match this daemon release. {hint}"
            )),
        }
    } else if has_recommended {
        RestartAdvisory {
            level: "recommended".to_string(),
            stale_shim_count: stale_count,
            message: Some(format!(
                "{stale_count} open agent session(s) are running a legacy {} (restart recommended to enable live guidance refresh). {hint}",
                brand.bin_mcp
            )),
        }
    } else {
        RestartAdvisory {
            level: "none".to_string(),
            stale_shim_count: stale_count,
            message: if stale_count > 0 {
                Some(format!(
                    "{stale_count} open agent session(s) stay live with fresh guidance and will load the new {} on their next restart.",
                    brand.bin_mcp
                ))
            } else {
                None
            },
        }
    }
}

/// Extracts the effective `ExecStart=` binary paths from `systemctl --user cat` output, honoring
/// systemd drop-in reset semantics (`ExecStart=` with empty value clears all earlier entries,
/// `astra-14`).
#[must_use]
/// Parses the first argument token from a systemd `ExecStart=` value, honoring prefix modifiers
/// (`-`, `@`, `+`, `!`, `:`), single/double quotes (paths with spaces), and backslash escapes.
fn parse_systemd_first_token(rhs: &str) -> String {
    let s = rhs
        .trim_start_matches(['-', '@', '+', '!', ':'])
        .trim_start();
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::new();
    if first == '"' || first == '\'' {
        let quote = first;
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if c == quote {
                break;
            } else {
                out.push(c);
            }
        }
    } else {
        if first == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(first);
        }
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else if c.is_whitespace() {
                break;
            } else {
                out.push(c);
            }
        }
    }
    out
}

/// Expands leading `%h/` (without touching escaped `%%h/`) and unescapes systemd `%%` -> `%`.
fn expand_systemd_specifiers(token: &str, home_dir: Option<&str>) -> PathBuf {
    if let Some(tail) = token.strip_prefix("%h/")
        && let Some(home) = home_dir
    {
        return PathBuf::from(home).join(tail.replace("%%", "%"));
    }
    PathBuf::from(token.replace("%%", "%"))
}

pub fn effective_systemd_exec_starts(unit_text: &str, home_dir: Option<&str>) -> Vec<PathBuf> {
    let mut effective: Vec<PathBuf> = Vec::new();
    for line in unit_text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("ExecStart=") else {
            continue;
        };
        let rhs = rest.trim();
        if rhs.is_empty() {
            effective.clear();
            continue;
        }
        let cmd_token = parse_systemd_first_token(rhs);
        if cmd_token.is_empty() {
            continue;
        }
        effective.push(expand_systemd_specifiers(&cmd_token, home_dir));
    }
    effective
}

/// Whether a systemd user manager answers for this user.
///
/// Always `false`, without running anything, when the install receipt beside `daemon_lock`
/// (`<state_dir>/daemon.lock`) says `agentchatd` is started on demand. `systemctl` can be
/// installed yet have no manager to talk to, so its presence alone proves nothing.
async fn systemd_user_available(runner: &dyn CommandRunner, daemon_lock: Option<&Path>) -> bool {
    let on_demand = daemon_lock
        .and_then(Path::parent)
        .and_then(InstallReceipt::supervisor)
        .is_some_and(|s| s == SUPERVISOR_ON_DEMAND);
    if on_demand {
        return false;
    }
    let env_check = runner
        .run(
            "systemctl",
            &["--user", "show-environment"],
            None,
            SUBPROCESS_TIMEOUT,
        )
        .await;
    env_check.available && env_check.success
}

/// Verifies whether a systemd user unit's EFFECTIVE `ExecStart=` points to `expected_bin` (`astra-14`).
#[must_use]
pub fn systemd_unit_owns_binary(
    unit_text: &str,
    expected_bin: &Path,
    home_dir: Option<&str>,
) -> bool {
    let expected_canon = canonicalize_install_path(expected_bin);
    effective_systemd_exec_starts(unit_text, home_dir)
        .into_iter()
        .any(|p| canonicalize_install_path(&p) == expected_canon)
}

/// Verifies whether `launchctl print` output points to `expected_bin` via structured `program =`
/// or `arguments = { ... }` parsing (never loose substring matching, `astra-14`).
#[must_use]
pub fn launchd_print_owns_binary(print_stdout: &str, expected_bin: &Path) -> bool {
    let expected_canon = canonicalize_install_path(expected_bin);
    let mut in_arguments = false;
    for line in print_stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("program =") {
            let candidate = rest.trim().trim_matches('"');
            if !candidate.is_empty()
                && canonicalize_install_path(Path::new(candidate)) == expected_canon
            {
                return true;
            }
        }
        if trimmed.starts_with("arguments = {") {
            in_arguments = true;
            continue;
        }
        if in_arguments {
            if trimmed == "}" {
                in_arguments = false;
                continue;
            }
            let candidate = trimmed.trim_matches('"');
            if !candidate.is_empty()
                && canonicalize_install_path(Path::new(candidate)) == expected_canon
            {
                return true;
            }
            // Only the first entry in `arguments = { ... }` is argv[0] (the executable).
            in_arguments = false;
        }
    }
    false
}

/// Preflight check detecting split installs where systemd/launchd supervises a DIFFERENT
/// `agentchatd` path than `bin_dir/agentchatd` (`fable-09`, `astra-14`).
///
/// # Errors
/// Returns `CliError::Usage` if a service supervisor owns a different binary path.
pub async fn check_split_install_supervisor(
    bin_dir: &Path,
    platform: PlatformTarget,
    brand: &Brand,
    runner: &dyn CommandRunner,
    state_dir: &Path,
) -> Result<(), CliError> {
    let daemon_exe = format!("{}{}", brand.bin_daemon, platform.exe_suffix);
    let daemon_path = bin_dir.join(&daemon_exe);
    let home_dir = std::env::var("HOME").ok();

    match platform.os {
        "linux" => {
            let daemon_unit = format!("{}.service", brand.bin_daemon);
            if systemd_user_available(runner, Some(&state_dir.join("daemon.lock"))).await {
                let unit_cat = runner
                    .run(
                        "systemctl",
                        &["--user", "cat", &daemon_unit],
                        None,
                        SUBPROCESS_TIMEOUT,
                    )
                    .await;
                if unit_cat.success
                    && !effective_systemd_exec_starts(&unit_cat.stdout, home_dir.as_deref())
                        .is_empty()
                    && !systemd_unit_owns_binary(
                        &unit_cat.stdout,
                        &daemon_path,
                        home_dir.as_deref(),
                    )
                {
                    return Err(CliError::Usage(format!(
                        "split install detected: systemd unit `{daemon_unit}` points to a different binary than {} (pass `--bin-dir` matching the unit or `--no-restart`)",
                        daemon_path.display()
                    )));
                }
            }
        }
        "darwin" => {
            let uid_out = runner.run("id", &["-u"], None, SUBPROCESS_TIMEOUT).await;
            if uid_out.available && uid_out.success {
                let uid = uid_out.stdout.trim();
                if !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()) {
                    let target_spec = format!("gui/{uid}/{}.daemon", brand.reverse_dns);
                    let check = runner
                        .run(
                            "launchctl",
                            &["print", &target_spec],
                            None,
                            SUBPROCESS_TIMEOUT,
                        )
                        .await;
                    if check.success
                        && check.stdout.contains("program =")
                        && !launchd_print_owns_binary(&check.stdout, &daemon_path)
                    {
                        return Err(CliError::Usage(format!(
                            "split install detected: LaunchAgent `{target_spec}` points to a different binary than {} (pass `--bin-dir` matching the LaunchAgent or `--no-restart`)",
                            daemon_path.display()
                        )));
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Typed outcome for restarting `agentchatd` (`astra-12`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaemonRestartOutcome {
    NotRunning,
    Restarted,
    RestartPending(String),
    Failed(String),
}

/// Complete typed result of [`restart_services`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceRestartResult {
    pub restarted: Vec<String>,
    pub restart_pending: Vec<String>,
    pub daemon_outcome: Option<DaemonRestartOutcome>,
}

/// Typed outcome for requesting graceful `daemon.shutdown` and waiting for drain + lock release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ShutdownDrainOutcome {
    Exited,
    TimedOut,
    MethodNotFound,
    Unavailable(String),
    Other(String),
}

fn daemon_lock_released(lock_path: &Path) -> bool {
    if !lock_path.is_file() {
        return true;
    }
    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)
    else {
        return true;
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            true
        }
        Err(std::fs::TryLockError::WouldBlock) => false,
        Err(_) => true,
    }
}

/// Requests graceful `daemon.shutdown` and waits for the pre-shutdown drain + process exit (and
/// optional `daemon.lock` release) BEFORE supervisor/unmanaged restart (`carbon-06`, `fable-09`,
/// `astra-14`, `AST-052`).
pub(crate) async fn request_shutdown_and_wait_drain_with_grace(
    rpc: &dyn DaemonRpc,
    daemon_lock: Option<&Path>,
    extra_grace: Duration,
) -> ShutdownDrainOutcome {
    let val = match rpc.shutdown("self-update", 500).await {
        Ok(v) => v,
        Err(RpcError::MethodNotFound) => return ShutdownDrainOutcome::MethodNotFound,
        Err(RpcError::Unavailable(m)) => {
            if let Some(lock_path) = daemon_lock {
                let deadline = tokio::time::Instant::now() + extra_grace;
                loop {
                    if daemon_lock_released(lock_path) {
                        return ShutdownDrainOutcome::Unavailable(m);
                    }
                    if tokio::time::Instant::now() >= deadline {
                        return ShutdownDrainOutcome::TimedOut;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            return ShutdownDrainOutcome::Unavailable(m);
        }
        Err(RpcError::Other(m)) => return ShutdownDrainOutcome::Other(m),
    };
    let draining_ms = val
        .get("draining_ms")
        .and_then(Value::as_u64)
        .unwrap_or(500)
        .min(5_000);
    let deadline = tokio::time::Instant::now() + Duration::from_millis(draining_ms) + extra_grace;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if rpc.status().await.is_err() {
            if let Some(lock_path) = daemon_lock {
                if daemon_lock_released(lock_path) {
                    return ShutdownDrainOutcome::Exited;
                }
            } else {
                return ShutdownDrainOutcome::Exited;
            }
        }
    }
    ShutdownDrainOutcome::TimedOut
}

async fn request_shutdown_and_wait_drain(
    rpc: &dyn DaemonRpc,
    daemon_lock: Option<&Path>,
) -> ShutdownDrainOutcome {
    request_shutdown_and_wait_drain_with_grace(rpc, daemon_lock, Duration::from_millis(3_500)).await
}

/// Stops a running daemon cleanly prior to SQLite pre-migration snapshot restoration & rollback.
#[allow(dead_code, reason = "kept as lockless convenience wrapper")]
pub async fn stop_daemon_gracefully(
    bin_dir: &Path,
    platform: PlatformTarget,
    brand: &Brand,
    runner: &dyn CommandRunner,
    rpc: &dyn DaemonRpc,
) {
    stop_daemon_gracefully_with_lock(bin_dir, platform, brand, runner, rpc, None).await;
}

/// Stops a running daemon cleanly, verifying optional `daemon.lock` release.
pub async fn stop_daemon_gracefully_with_lock(
    bin_dir: &Path,
    platform: PlatformTarget,
    brand: &Brand,
    runner: &dyn CommandRunner,
    rpc: &dyn DaemonRpc,
    daemon_lock: Option<&Path>,
) {
    if matches!(
        request_shutdown_and_wait_drain(rpc, daemon_lock).await,
        ShutdownDrainOutcome::Exited | ShutdownDrainOutcome::Unavailable(_)
    ) {
        return;
    }
    let daemon_exe = format!("{}{}", brand.bin_daemon, platform.exe_suffix);
    let daemon_path = bin_dir.join(&daemon_exe);
    let home_dir = std::env::var("HOME").ok();
    if platform.os == "linux" && systemd_user_available(runner, daemon_lock).await {
        let daemon_unit = format!("{}.service", brand.bin_daemon);
        let unit_cat = runner
            .run(
                "systemctl",
                &["--user", "cat", &daemon_unit],
                None,
                SUBPROCESS_TIMEOUT,
            )
            .await;
        if unit_cat.success
            && systemd_unit_owns_binary(&unit_cat.stdout, &daemon_path, home_dir.as_deref())
        {
            let _ = runner
                .run(
                    "systemctl",
                    &["--user", "stop", &daemon_unit],
                    None,
                    SUBPROCESS_TIMEOUT,
                )
                .await;
        }
    } else if platform.os == "darwin" {
        let uid_out = runner.run("id", &["-u"], None, SUBPROCESS_TIMEOUT).await;
        if uid_out.available && uid_out.success {
            let uid = uid_out.stdout.trim();
            if !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()) {
                let target_spec = format!("gui/{uid}/{}.daemon", brand.reverse_dns);
                let check = runner
                    .run(
                        "launchctl",
                        &["print", &target_spec],
                        None,
                        SUBPROCESS_TIMEOUT,
                    )
                    .await;
                if check.success && launchd_print_owns_binary(&check.stdout, &daemon_path) {
                    let _ = runner
                        .run(
                            "launchctl",
                            &["kill", "SIGTERM", &target_spec],
                            None,
                            SUBPROCESS_TIMEOUT,
                        )
                        .await;
                    if let Some(lock_path) = daemon_lock {
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                        while !daemon_lock_released(lock_path)
                            && tokio::time::Instant::now() < deadline
                        {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    }
}

/// Whether automatic daemon starts have been explicitly disabled via `<state_dir>/daemon.disabled`.
#[must_use]
pub fn daemon_disabled(state_dir: &Path) -> bool {
    state_dir.join("daemon.disabled").exists()
}

fn daemon_disabled_for_lock(daemon_lock: Option<&Path>) -> bool {
    daemon_lock
        .and_then(Path::parent)
        .is_some_and(daemon_disabled)
}

/// Restarts `agentchatd` (and `agentchat-tray` when supervised) gracefully without blind
/// `taskkill /F`, starting `agentchatd` when stopped unless `<state_dir>/daemon.disabled` exists,
/// waiting for graceful drain before kicking supervisors, and refusing to fall through on split
/// installs (`fable-07`, `fable-09`, `astra-12`, `astra-14`, `carbon-06`).
#[cfg(test)]
#[allow(
    clippy::too_many_arguments,
    reason = "service restart takes explicit platform, brand, pre-state, and injectable runner/RPC adapters"
)]
pub async fn restart_services(
    bin_dir: &Path,
    platform: PlatformTarget,
    brand: &Brand,
    installed_binaries: &[String],
    pre_state: &PreUpdateDaemonState,
    notes: &mut Vec<String>,
    runner: &dyn CommandRunner,
    rpc: &dyn DaemonRpc,
) -> ServiceRestartResult {
    restart_services_with_lock(
        bin_dir,
        platform,
        brand,
        installed_binaries,
        pre_state,
        notes,
        runner,
        rpc,
        None,
    )
    .await
}

/// Restarts `agentchatd` (and `agentchat-tray` when supervised) gracefully, checking optional
/// `daemon.lock` release before unmanaged restarts (`AST-052`).
#[allow(
    clippy::too_many_arguments,
    reason = "service restart takes explicit platform, brand, pre-state, lock path, and injectable runner/RPC adapters"
)]
pub async fn restart_services_with_lock(
    bin_dir: &Path,
    platform: PlatformTarget,
    brand: &Brand,
    installed_binaries: &[String],
    pre_state: &PreUpdateDaemonState,
    notes: &mut Vec<String>,
    runner: &dyn CommandRunner,
    rpc: &dyn DaemonRpc,
    daemon_lock: Option<&Path>,
) -> ServiceRestartResult {
    let mut result = ServiceRestartResult::default();
    let daemon_exe = format!("{}{}", brand.bin_daemon, platform.exe_suffix);
    let tray_exe = format!("{}{}", brand.bin_tray, platform.exe_suffix);
    let daemon_path = bin_dir.join(&daemon_exe);
    let tray_path = bin_dir.join(&tray_exe);
    let has_daemon = installed_binaries.iter().any(|b| b == &daemon_exe);
    let has_tray = installed_binaries.iter().any(|b| b == &tray_exe);
    let home_dir = std::env::var("HOME").ok();
    let disabled = daemon_disabled_for_lock(daemon_lock);
    let should_ensure_daemon = has_daemon && (pre_state.running || !disabled);

    if has_daemon && !pre_state.running && disabled {
        result.daemon_outcome = Some(DaemonRestartOutcome::NotRunning);
        if let Some(state_dir) = daemon_lock.and_then(Path::parent) {
            notes.push(format!(
                "Skipped starting {} because {} exists.",
                brand.bin_daemon,
                state_dir.join("daemon.disabled").display()
            ));
        }
    }

    match platform.os {
        "linux" => {
            let daemon_unit = format!("{}.service", brand.bin_daemon);
            let tray_unit = format!("{}.service", brand.bin_tray);
            let mut daemon_handled_by_systemd = false;
            if systemd_user_available(runner, daemon_lock).await {
                if should_ensure_daemon {
                    let unit_cat = runner
                        .run(
                            "systemctl",
                            &["--user", "cat", &daemon_unit],
                            None,
                            SUBPROCESS_TIMEOUT,
                        )
                        .await;
                    if unit_cat.success
                        && systemd_unit_owns_binary(
                            &unit_cat.stdout,
                            &daemon_path,
                            home_dir.as_deref(),
                        )
                    {
                        daemon_handled_by_systemd = true;
                        if pre_state.running {
                            let _ = request_shutdown_and_wait_drain(rpc, daemon_lock).await;
                        }
                        let res = runner
                            .run(
                                "systemctl",
                                &["--user", "restart", &daemon_unit],
                                None,
                                SUBPROCESS_TIMEOUT,
                            )
                            .await;
                        if res.success {
                            result.restarted.push(brand.bin_daemon.to_string());
                            result.daemon_outcome = Some(DaemonRestartOutcome::Restarted);
                        } else {
                            let action = if pre_state.running {
                                "restart"
                            } else {
                                "start"
                            };
                            let msg = format!(
                                "Could not {action} {daemon_unit} (check with `systemctl --user status {daemon_unit}`)."
                            );
                            notes.push(msg.clone());
                            result.restart_pending.push(brand.bin_daemon.to_string());
                            result.daemon_outcome = Some(DaemonRestartOutcome::Failed(msg));
                        }
                    } else if unit_cat.success
                        && !effective_systemd_exec_starts(&unit_cat.stdout, home_dir.as_deref())
                            .is_empty()
                    {
                        // Split install: NEVER fall through to unmanaged restart (`fable-09`).
                        daemon_handled_by_systemd = true;
                        let msg = format!(
                            "Skipped `systemctl --user restart {daemon_unit}` because ExecStart does not point to {}.",
                            daemon_path.display()
                        );
                        notes.push(msg.clone());
                        result.restart_pending.push(brand.bin_daemon.to_string());
                        result.daemon_outcome = Some(DaemonRestartOutcome::RestartPending(msg));
                    }
                }

                if has_tray {
                    let tray_active = runner
                        .run(
                            "systemctl",
                            &["--user", "is-active", "--quiet", &tray_unit],
                            None,
                            SUBPROCESS_TIMEOUT,
                        )
                        .await;
                    if tray_active.success {
                        let tray_cat = runner
                            .run(
                                "systemctl",
                                &["--user", "cat", &tray_unit],
                                None,
                                SUBPROCESS_TIMEOUT,
                            )
                            .await;
                        if tray_cat.success
                            && systemd_unit_owns_binary(
                                &tray_cat.stdout,
                                &tray_path,
                                home_dir.as_deref(),
                            )
                        {
                            let res = runner
                                .run(
                                    "systemctl",
                                    &["--user", "restart", &tray_unit],
                                    None,
                                    SUBPROCESS_TIMEOUT,
                                )
                                .await;
                            if res.success {
                                result.restarted.push(brand.bin_tray.to_string());
                            } else {
                                notes.push(format!(
                                    "Could not restart {tray_unit} (check with `systemctl --user status {tray_unit}`)."
                                ));
                                result.restart_pending.push(brand.bin_tray.to_string());
                            }
                        }
                    }
                }
            }

            if !daemon_handled_by_systemd && should_ensure_daemon {
                ensure_unmanaged_daemon(
                    &daemon_path,
                    brand,
                    pre_state.running,
                    notes,
                    runner,
                    rpc,
                    daemon_lock,
                    &mut result,
                )
                .await;
            }
        }
        "darwin" => {
            let mut daemon_handled_by_launchd = false;
            let uid_out = runner.run("id", &["-u"], None, SUBPROCESS_TIMEOUT).await;
            if uid_out.available && uid_out.success {
                let uid = uid_out.stdout.trim();
                if !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()) {
                    for (suffix, bin_name, expected_path, should_restart) in [
                        (
                            "daemon",
                            brand.bin_daemon,
                            &daemon_path,
                            should_ensure_daemon,
                        ),
                        ("tray", brand.bin_tray, &tray_path, has_tray),
                    ] {
                        if !should_restart {
                            continue;
                        }
                        let target_spec = format!("gui/{uid}/{}.{suffix}", brand.reverse_dns);
                        let check = runner
                            .run(
                                "launchctl",
                                &["print", &target_spec],
                                None,
                                SUBPROCESS_TIMEOUT,
                            )
                            .await;
                        if check.success && launchd_print_owns_binary(&check.stdout, expected_path)
                        {
                            if bin_name == brand.bin_tray
                                && !check.stdout.contains("state = running")
                            {
                                continue;
                            }
                            if bin_name == brand.bin_daemon {
                                daemon_handled_by_launchd = true;
                                if pre_state.running {
                                    let _ = request_shutdown_and_wait_drain(rpc, daemon_lock).await;
                                }
                            }
                            let res = runner
                                .run(
                                    "launchctl",
                                    &["kickstart", "-k", &target_spec],
                                    None,
                                    SUBPROCESS_TIMEOUT,
                                )
                                .await;
                            if res.success {
                                result.restarted.push(bin_name.to_string());
                                if bin_name == brand.bin_daemon {
                                    result.daemon_outcome = Some(DaemonRestartOutcome::Restarted);
                                }
                            } else {
                                let msg = format!("Could not restart LaunchAgent {target_spec}.");
                                notes.push(msg.clone());
                                result.restart_pending.push(bin_name.to_string());
                                if bin_name == brand.bin_daemon {
                                    result.daemon_outcome = Some(DaemonRestartOutcome::Failed(msg));
                                }
                            }
                        } else if check.success
                            && bin_name == brand.bin_daemon
                            && check.stdout.contains("program =")
                        {
                            daemon_handled_by_launchd = true;
                            let msg = format!(
                                "Skipped `launchctl kickstart {target_spec}` because program does not point to {}.",
                                expected_path.display()
                            );
                            notes.push(msg.clone());
                            result.restart_pending.push(bin_name.to_string());
                            result.daemon_outcome = Some(DaemonRestartOutcome::RestartPending(msg));
                        }
                    }
                }
            }

            if !daemon_handled_by_launchd && should_ensure_daemon {
                ensure_unmanaged_daemon(
                    &daemon_path,
                    brand,
                    pre_state.running,
                    notes,
                    runner,
                    rpc,
                    daemon_lock,
                    &mut result,
                )
                .await;
            }
        }
        "windows" if should_ensure_daemon => {
            ensure_unmanaged_daemon(
                &daemon_path,
                brand,
                pre_state.running,
                notes,
                runner,
                rpc,
                daemon_lock,
                &mut result,
            )
            .await;
        }
        _ => {}
    }

    result
}

#[allow(
    clippy::too_many_arguments,
    reason = "unmanaged start/restart mirrors service-manager helper arguments"
)]
async fn ensure_unmanaged_daemon(
    daemon_path: &Path,
    brand: &Brand,
    was_running: bool,
    notes: &mut Vec<String>,
    runner: &dyn CommandRunner,
    rpc: &dyn DaemonRpc,
    daemon_lock: Option<&Path>,
    result: &mut ServiceRestartResult,
) {
    ensure_unmanaged_daemon_with_grace(
        daemon_path,
        brand,
        was_running,
        notes,
        runner,
        rpc,
        daemon_lock,
        Duration::from_millis(3_500),
        result,
    )
    .await;
}

#[cfg(test)]
#[allow(
    clippy::too_many_arguments,
    reason = "injectable grace duration allows fast deterministic timeout tests"
)]
pub(crate) async fn restart_unmanaged_daemon_with_grace(
    daemon_path: &Path,
    brand: &Brand,
    notes: &mut Vec<String>,
    runner: &dyn CommandRunner,
    rpc: &dyn DaemonRpc,
    daemon_lock: Option<&Path>,
    extra_grace: Duration,
    result: &mut ServiceRestartResult,
) {
    ensure_unmanaged_daemon_with_grace(
        daemon_path,
        brand,
        true,
        notes,
        runner,
        rpc,
        daemon_lock,
        extra_grace,
        result,
    )
    .await;
}

#[allow(
    clippy::too_many_arguments,
    reason = "injectable grace duration allows fast deterministic timeout tests"
)]
pub(crate) async fn ensure_unmanaged_daemon_with_grace(
    daemon_path: &Path,
    brand: &Brand,
    was_running: bool,
    notes: &mut Vec<String>,
    runner: &dyn CommandRunner,
    rpc: &dyn DaemonRpc,
    daemon_lock: Option<&Path>,
    extra_grace: Duration,
    result: &mut ServiceRestartResult,
) {
    if was_running {
        match request_shutdown_and_wait_drain_with_grace(rpc, daemon_lock, extra_grace).await {
            ShutdownDrainOutcome::Exited | ShutdownDrainOutcome::Unavailable(_) => {}
            ShutdownDrainOutcome::MethodNotFound => {
                // Older <= v0.120 daemon does not implement `daemon.shutdown`. Never blind-kill via
                // `taskkill /IM`; mark `restart_pending` with calm instructions (`fable-07`, `fable-09`).
                let msg = format!(
                    "Running {} predates `daemon.shutdown`; stop and restart it manually to load the update.",
                    brand.bin_daemon
                );
                notes.push(msg.clone());
                result.restart_pending.push(brand.bin_daemon.to_string());
                result.daemon_outcome = Some(DaemonRestartOutcome::RestartPending(msg));
                return;
            }
            ShutdownDrainOutcome::TimedOut => {
                let msg = format!(
                    "Running {} did not finish shutting down within the drain window; restart it manually to load the update.",
                    brand.bin_daemon
                );
                notes.push(msg.clone());
                result.restart_pending.push(brand.bin_daemon.to_string());
                result.daemon_outcome = Some(DaemonRestartOutcome::RestartPending(msg));
                return;
            }
            ShutdownDrainOutcome::Other(err) => {
                let msg = format!(
                    "`daemon.shutdown` returned an error ({err}); restart {} manually to load the update.",
                    brand.bin_daemon
                );
                notes.push(msg.clone());
                result.restart_pending.push(brand.bin_daemon.to_string());
                result.daemon_outcome = Some(DaemonRestartOutcome::RestartPending(msg));
                return;
            }
        }
    } else if let Some(lock_path) = daemon_lock {
        let deadline = tokio::time::Instant::now() + extra_grace;
        while !daemon_lock_released(lock_path) {
            if tokio::time::Instant::now() >= deadline {
                let msg = format!(
                    "Existing {} still holds its instance lock; restart it manually to load the update.",
                    brand.bin_daemon
                );
                notes.push(msg.clone());
                result.restart_pending.push(brand.bin_daemon.to_string());
                result.daemon_outcome = Some(DaemonRestartOutcome::RestartPending(msg));
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    match runner.spawn_detached(daemon_path) {
        Ok(()) => {
            result.restarted.push(brand.bin_daemon.to_string());
            result.daemon_outcome = Some(DaemonRestartOutcome::Restarted);
        }
        Err(err) => {
            let msg = format!("Could not start updated daemon: {err}");
            notes.push(msg.clone());
            result.restart_pending.push(brand.bin_daemon.to_string());
            result.daemon_outcome = Some(DaemonRestartOutcome::Failed(msg));
        }
    }
}

/// Outcome of the post-restart daemon health gate.
#[derive(Clone, Debug)]
pub struct HealthGateOutcome {
    pub healthy: bool,
    pub restart_pending: bool,
    pub connected_shims: Vec<ConnectedShimReport>,
    pub detail: Option<String>,
}

/// Polls `daemon.status` under ONE monotonic wall-clock deadline (`astra-13`) to confirm the new
/// binary is `running == true`, reports a new `boot_id`, and matches `expected_version` via
/// structured [`ReleaseVersion::parse`] (`fable-07`, `fable-22`).
pub async fn verify_daemon_health_gate(
    rpc: &dyn DaemonRpc,
    expected_version: Option<&str>,
    previous_boot_id: Option<&str>,
    timeout: Duration,
    poll_interval: Duration,
) -> HealthGateOutcome {
    let deadline = tokio::time::Instant::now() + timeout;
    let expected_parsed = expected_version.and_then(|v| ReleaseVersion::parse(v).ok());
    let mut last_detail = "daemon did not respond to `daemon.status`".to_string();
    let mut attempt = 0usize;

    loop {
        let now = tokio::time::Instant::now();
        if attempt > 0 {
            if now >= deadline {
                break;
            }
            let sleep_for = poll_interval.min(deadline.saturating_duration_since(now));
            tokio::time::sleep(sleep_for).await;
            if tokio::time::Instant::now() >= deadline {
                break;
            }
        }
        attempt += 1;

        let call_res = tokio::time::timeout_at(deadline, rpc.status()).await;
        let status = match call_res {
            Ok(Ok(status)) => status,
            Ok(Err(err)) => {
                last_detail = err.to_string();
                continue;
            }
            Err(_) => {
                last_detail = format!(
                    "timed out waiting for `daemon.status` after {}s",
                    timeout.as_secs()
                );
                break;
            }
        };

        // Verify `running == true` explicitly (`astra-13`).
        let is_running = status
            .get("running")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if !is_running {
            last_detail = "daemon reported `running: false`".to_string();
            continue;
        }

        let reported_ver = status
            .get("daemon_version")
            .and_then(Value::as_str)
            .map(str::to_string);
        let reported_boot = status.get("boot_id").and_then(Value::as_str);

        if let (Some(prev), Some(curr)) = (previous_boot_id, reported_boot)
            && prev == curr
        {
            last_detail = format!("daemon is still on previous boot_id `{prev}`");
            continue;
        }

        if let Some(ref want) = expected_parsed {
            match reported_ver.as_deref() {
                Some(got_raw) => match ReleaseVersion::parse(got_raw) {
                    Ok(got) if &got == want => {}
                    Ok(got) => {
                        last_detail = format!(
                            "restarted daemon reported version `{}` instead of expected `{}`",
                            got.as_str(),
                            want.as_str()
                        );
                        continue;
                    }
                    Err(_) => {
                        last_detail =
                            format!("restarted daemon reported unparseable version `{got_raw}`");
                        continue;
                    }
                },
                None => {
                    // Older/legacy daemon didn't advertise `daemon_version` (cannot prove new boot
                    // took over if we expected a versioned v0.121+ daemon, `fable-07`, `astra-13`).
                    let v121 = ReleaseVersion::parse("0.121").ok();
                    if v121.as_ref().is_some_and(|min| want >= min) {
                        return HealthGateOutcome {
                            healthy: true,
                            restart_pending: true,
                            connected_shims: parse_connected_shims(&status),
                            detail: Some(
                                "running daemon does not report `daemon_version`; restart it manually to verify the update"
                                    .to_string(),
                            ),
                        };
                    }
                }
            }
        }

        return HealthGateOutcome {
            healthy: true,
            restart_pending: false,
            connected_shims: parse_connected_shims(&status),
            detail: None,
        };
    }

    HealthGateOutcome {
        healthy: false,
        restart_pending: false,
        connected_shims: Vec::new(),
        detail: Some(last_detail),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::update::ArchiveFormat;

    const LINUX: PlatformTarget = PlatformTarget {
        os: "linux",
        arch: "x86_64",
        exe_suffix: "",
        format: ArchiveFormat::TarGz,
    };

    /// Records every command; `systemctl` answers with `systemd_up`.
    struct Recorder {
        systemd_up: bool,
        ran: Mutex<Vec<String>>,
        spawned: Mutex<Vec<PathBuf>>,
    }

    impl Recorder {
        fn new(systemd_up: bool) -> Self {
            Self {
                systemd_up,
                ran: Mutex::new(Vec::new()),
                spawned: Mutex::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for Recorder {
        fn run<'a>(
            &'a self,
            program: &'a str,
            args: &'a [&'a str],
            _stdin_bytes: Option<&'a [u8]>,
            _timeout: Duration,
        ) -> BoxFuture<'a, CommandOutcome> {
            self.ran
                .lock()
                .unwrap()
                .push(format!("{program} {}", args.join(" ")));
            let out = CommandOutcome {
                available: true,
                success: self.systemd_up,
                stdout: String::new(),
                stderr: String::new(),
            };
            Box::pin(async move { out })
        }

        fn spawn_detached(&self, program: &Path) -> Result<(), String> {
            self.spawned.lock().unwrap().push(program.to_path_buf());
            Ok(())
        }
    }

    /// A daemon that already stopped (`stops: true`) or that refuses to shut down cleanly.
    struct StubRpc {
        stops: bool,
    }

    impl DaemonRpc for StubRpc {
        fn status(&self) -> BoxFuture<'_, Result<Value, RpcError>> {
            Box::pin(async { Err(RpcError::Unavailable("down".into())) })
        }
        fn prepare_restart(&self) -> BoxFuture<'_, Result<Value, RpcError>> {
            Box::pin(async { Err(RpcError::MethodNotFound) })
        }
        fn shutdown(&self, _: &str, _: u32) -> BoxFuture<'_, Result<Value, RpcError>> {
            let err = if self.stops {
                RpcError::Unavailable("down".into())
            } else {
                RpcError::MethodNotFound
            };
            Box::pin(async move { Err(err) })
        }
    }

    fn state_dir(supervisor: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let body = format!(r#"{{"supervisor":"{supervisor}"}}"#);
        std::fs::write(InstallReceipt::path(dir.path()), body).unwrap();
        dir
    }

    async fn restart(runner: &Recorder, state: &Path) -> ServiceRestartResult {
        let brand = Brand::CURRENT;
        restart_services_with_lock(
            Path::new("/opt/bin"),
            LINUX,
            &brand,
            &[brand.bin_daemon.to_string(), brand.bin_tray.to_string()],
            &PreUpdateDaemonState {
                running: true,
                ..Default::default()
            },
            &mut Vec::new(),
            runner,
            &StubRpc { stops: true },
            Some(&state.join("daemon.lock")),
        )
        .await
    }

    fn assert_unmanaged_restart(runner: &Recorder, result: &ServiceRestartResult) {
        let daemon = Path::new("/opt/bin").join(Brand::CURRENT.bin_daemon);
        assert_eq!(*runner.spawned.lock().unwrap(), [daemon]);
        assert_eq!(result.daemon_outcome, Some(DaemonRestartOutcome::Restarted));
        assert_eq!(result.restarted, [Brand::CURRENT.bin_daemon]);
        assert!(result.restart_pending.is_empty());
    }

    #[tokio::test]
    async fn on_demand_installs_never_ask_systemctl() {
        let state = state_dir(SUPERVISOR_ON_DEMAND);
        let runner = Recorder::new(true);
        let result = restart(&runner, state.path()).await;
        assert_unmanaged_restart(&runner, &result);

        stop_daemon_gracefully_with_lock(
            Path::new("/opt/bin"),
            LINUX,
            &Brand::CURRENT,
            &runner,
            &StubRpc { stops: false },
            Some(&state.path().join("daemon.lock")),
        )
        .await;
        check_split_install_supervisor(
            Path::new("/opt/bin"),
            LINUX,
            &Brand::CURRENT,
            &runner,
            state.path(),
        )
        .await
        .unwrap();
        assert!(runner.ran.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_dead_systemctl_is_asked_once_then_left_alone() {
        let state = state_dir("systemd-user");
        let runner = Recorder::new(false);
        let result = restart(&runner, state.path()).await;
        assert_unmanaged_restart(&runner, &result);
        assert_eq!(
            *runner.ran.lock().unwrap(),
            ["systemctl --user show-environment"]
        );
    }

    #[tokio::test]
    async fn a_live_systemd_is_still_consulted() {
        let state = state_dir("systemd-user");
        let runner = Recorder::new(true);
        restart(&runner, state.path()).await;
        let ran = runner.ran.lock().unwrap();
        assert!(ran.iter().any(|c| c.contains("cat agentchatd.service")));
    }

    const DARWIN: PlatformTarget = PlatformTarget {
        os: "darwin",
        arch: "aarch64",
        exe_suffix: "",
        format: ArchiveFormat::TarGz,
    };

    /// Fake `launchctl`/`id` runner with configurable `launchctl print` payloads.
    struct DarwinRecorder {
        daemon_print: String,
        tray_print: String,
        ran: Mutex<Vec<String>>,
        spawned: Mutex<Vec<PathBuf>>,
    }

    impl CommandRunner for DarwinRecorder {
        fn run<'a>(
            &'a self,
            program: &'a str,
            args: &'a [&'a str],
            _stdin_bytes: Option<&'a [u8]>,
            _timeout: Duration,
        ) -> BoxFuture<'a, CommandOutcome> {
            let line = format!("{program} {}", args.join(" "));
            self.ran.lock().unwrap().push(line);
            let out = match (program, args) {
                ("id", ["-u"]) => CommandOutcome {
                    available: true,
                    success: true,
                    stdout: "501\n".to_string(),
                    stderr: String::new(),
                },
                ("launchctl", ["print", target]) if target.ends_with(".daemon") => CommandOutcome {
                    available: true,
                    success: !self.daemon_print.is_empty(),
                    stdout: self.daemon_print.clone(),
                    stderr: String::new(),
                },
                ("launchctl", ["print", target]) if target.ends_with(".tray") => CommandOutcome {
                    available: true,
                    success: !self.tray_print.is_empty(),
                    stdout: self.tray_print.clone(),
                    stderr: String::new(),
                },
                ("launchctl", ["kill", "SIGTERM", _]) | ("launchctl", ["kickstart", "-k", _]) => {
                    CommandOutcome {
                        available: true,
                        success: true,
                        stdout: String::new(),
                        stderr: String::new(),
                    }
                }
                _ => CommandOutcome {
                    available: true,
                    success: false,
                    stdout: String::new(),
                    stderr: String::new(),
                },
            };
            Box::pin(async move { out })
        }

        fn spawn_detached(&self, program: &Path) -> Result<(), String> {
            self.spawned.lock().unwrap().push(program.to_path_buf());
            Ok(())
        }
    }

    #[tokio::test]
    async fn darwin_stop_daemon_gracefully_sends_launchctl_kill_sigterm_when_owned() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let daemon_bin = bin_dir.join(Brand::CURRENT.bin_daemon);
        std::fs::write(&daemon_bin, b"").unwrap();
        let lock_path = dir.path().join("daemon.lock");
        std::fs::write(&lock_path, b"").unwrap();

        let owned = DarwinRecorder {
            daemon_print: format!("state = running\nprogram = {}\n", daemon_bin.display()),
            tray_print: String::new(),
            ran: Mutex::new(Vec::new()),
            spawned: Mutex::new(Vec::new()),
        };
        stop_daemon_gracefully_with_lock(
            &bin_dir,
            DARWIN,
            &Brand::CURRENT,
            &owned,
            &StubRpc { stops: false },
            Some(&lock_path),
        )
        .await;
        let expected_spec = format!("gui/501/{}.daemon", Brand::CURRENT.reverse_dns);
        assert_eq!(
            *owned.ran.lock().unwrap(),
            vec![
                "id -u".to_string(),
                format!("launchctl print {expected_spec}"),
                format!("launchctl kill SIGTERM {expected_spec}"),
            ]
        );

        // Split install: LaunchAgent points to another path -> must NOT send SIGTERM.
        let foreign = DarwinRecorder {
            daemon_print: "state = running\nprogram = /other/bin/agentchatd\n".to_string(),
            tray_print: String::new(),
            ran: Mutex::new(Vec::new()),
            spawned: Mutex::new(Vec::new()),
        };
        stop_daemon_gracefully_with_lock(
            &bin_dir,
            DARWIN,
            &Brand::CURRENT,
            &foreign,
            &StubRpc { stops: false },
            Some(&lock_path),
        )
        .await;
        let ran = foreign.ran.lock().unwrap();
        assert!(!ran.iter().any(|c| c.contains("launchctl kill")), "{ran:?}");
    }

    #[tokio::test]
    async fn darwin_restart_skips_inert_tray_and_restarts_only_running_tray() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let daemon_bin = bin_dir.join(Brand::CURRENT.bin_daemon);
        let tray_bin = bin_dir.join(Brand::CURRENT.bin_tray);
        std::fs::write(&daemon_bin, b"").unwrap();
        std::fs::write(&tray_bin, b"").unwrap();
        let brand = Brand::CURRENT;
        let installed = vec![brand.bin_daemon.to_string(), brand.bin_tray.to_string()];

        // Stopped/inert tray (`state = not running`) must NOT be kickstarted.
        let stopped_tray = DarwinRecorder {
            daemon_print: format!("state = running\nprogram = {}\n", daemon_bin.display()),
            tray_print: format!("state = not running\nprogram = {}\n", tray_bin.display()),
            ran: Mutex::new(Vec::new()),
            spawned: Mutex::new(Vec::new()),
        };
        let res = restart_services_with_lock(
            &bin_dir,
            DARWIN,
            &brand,
            &installed,
            &PreUpdateDaemonState {
                running: true,
                ..Default::default()
            },
            &mut Vec::new(),
            &stopped_tray,
            &StubRpc { stops: true },
            None,
        )
        .await;
        assert_eq!(res.restarted, vec![brand.bin_daemon]);
        assert_eq!(res.daemon_outcome, Some(DaemonRestartOutcome::Restarted));
        let ran = stopped_tray.ran.lock().unwrap().clone();
        assert!(
            ran.iter().any(|c| c
                == &format!(
                    "launchctl kickstart -k gui/501/{}.daemon",
                    brand.reverse_dns
                )),
            "{ran:?}"
        );
        assert!(
            !ran.iter()
                .any(|c| c.contains(".tray") && c.contains("kickstart")),
            "must not kickstart stopped macOS tray: {ran:?}"
        );

        // Running tray (`state = running`) IS kickstarted.
        let running_tray = DarwinRecorder {
            daemon_print: format!("state = running\nprogram = {}\n", daemon_bin.display()),
            tray_print: format!("state = running\nprogram = {}\n", tray_bin.display()),
            ran: Mutex::new(Vec::new()),
            spawned: Mutex::new(Vec::new()),
        };
        let res2 = restart_services_with_lock(
            &bin_dir,
            DARWIN,
            &brand,
            &installed,
            &PreUpdateDaemonState {
                running: true,
                ..Default::default()
            },
            &mut Vec::new(),
            &running_tray,
            &StubRpc { stops: true },
            None,
        )
        .await;
        assert_eq!(res2.restarted, vec![brand.bin_daemon, brand.bin_tray]);
        let ran2 = running_tray.ran.lock().unwrap();
        assert!(
            ran2.iter()
                .any(|c| c == &format!("launchctl kickstart -k gui/501/{}.tray", brand.reverse_dns)),
            "{ran2:?}"
        );
    }

    #[tokio::test]
    async fn stopped_on_demand_container_daemon_is_started_without_systemctl() {
        let state = state_dir(SUPERVISOR_ON_DEMAND);
        let runner = Recorder::new(true);
        let brand = Brand::CURRENT;
        let mut notes = Vec::new();
        let result = restart_services_with_lock(
            Path::new("/opt/bin"),
            LINUX,
            &brand,
            &[brand.bin_daemon.to_string()],
            &PreUpdateDaemonState::default(),
            &mut notes,
            &runner,
            &StubRpc { stops: false },
            Some(&state.path().join("daemon.lock")),
        )
        .await;
        assert_unmanaged_restart(&runner, &result);
        assert!(runner.ran.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn stopped_systemd_daemon_is_started_via_systemctl_when_unit_owns_binary() {
        struct SystemdRecorder {
            ran: Mutex<Vec<String>>,
            spawned: Mutex<Vec<PathBuf>>,
            unit_stdout: String,
        }
        impl CommandRunner for SystemdRecorder {
            fn run<'a>(
                &'a self,
                program: &'a str,
                args: &'a [&'a str],
                _stdin_bytes: Option<&'a [u8]>,
                _timeout: Duration,
            ) -> BoxFuture<'a, CommandOutcome> {
                self.ran
                    .lock()
                    .unwrap()
                    .push(format!("{program} {}", args.join(" ")));
                let stdout = if args == ["--user", "cat", "agentchatd.service"] {
                    self.unit_stdout.clone()
                } else {
                    String::new()
                };
                let out = CommandOutcome {
                    available: true,
                    success: true,
                    stdout,
                    stderr: String::new(),
                };
                Box::pin(async move { out })
            }
            fn spawn_detached(&self, program: &Path) -> Result<(), String> {
                self.spawned.lock().unwrap().push(program.to_path_buf());
                Ok(())
            }
        }

        let state = state_dir("systemd-user");
        let runner = SystemdRecorder {
            ran: Mutex::new(Vec::new()),
            spawned: Mutex::new(Vec::new()),
            unit_stdout: "ExecStart=/opt/bin/agentchatd\n".into(),
        };
        let brand = Brand::CURRENT;
        let mut notes = Vec::new();
        let result = restart_services_with_lock(
            Path::new("/opt/bin"),
            LINUX,
            &brand,
            &[brand.bin_daemon.to_string()],
            &PreUpdateDaemonState::default(),
            &mut notes,
            &runner,
            &StubRpc { stops: false },
            Some(&state.path().join("daemon.lock")),
        )
        .await;
        assert_eq!(result.daemon_outcome, Some(DaemonRestartOutcome::Restarted));
        assert_eq!(result.restarted, [brand.bin_daemon]);
        assert!(result.restart_pending.is_empty());
        assert!(runner.spawned.lock().unwrap().is_empty());
        assert!(
            runner
                .ran
                .lock()
                .unwrap()
                .iter()
                .any(|c| c == "systemctl --user restart agentchatd.service")
        );
    }

    #[tokio::test]
    async fn stopped_daemon_respects_daemon_disabled_marker() {
        let state = state_dir(SUPERVISOR_ON_DEMAND);
        std::fs::write(state.path().join("daemon.disabled"), "").unwrap();
        let runner = Recorder::new(false);
        let brand = Brand::CURRENT;
        let mut notes = Vec::new();
        let result = restart_services_with_lock(
            Path::new("/opt/bin"),
            LINUX,
            &brand,
            &[brand.bin_daemon.to_string()],
            &PreUpdateDaemonState::default(),
            &mut notes,
            &runner,
            &StubRpc { stops: true },
            Some(&state.path().join("daemon.lock")),
        )
        .await;
        assert_eq!(
            result.daemon_outcome,
            Some(DaemonRestartOutcome::NotRunning)
        );
        assert!(result.restarted.is_empty());
        assert!(result.restart_pending.is_empty());
        assert!(runner.spawned.lock().unwrap().is_empty());
        assert!(notes.iter().any(|n| n.contains("daemon.disabled")));
    }

    #[tokio::test]
    async fn stopped_daemon_refuses_duplicate_spawn_when_lock_is_still_held() {
        let state = state_dir(SUPERVISOR_ON_DEMAND);
        let lock_path = state.path().join("daemon.lock");
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        lock_file.try_lock().unwrap();

        let runner = Recorder::new(false);
        let mut notes = Vec::new();
        let mut res = ServiceRestartResult::default();
        ensure_unmanaged_daemon_with_grace(
            Path::new("/opt/bin/agentchatd"),
            &Brand::CURRENT,
            false,
            &mut notes,
            &runner,
            &StubRpc { stops: false },
            Some(&lock_path),
            Duration::from_millis(60),
            &mut res,
        )
        .await;
        assert!(matches!(
            res.daemon_outcome,
            Some(DaemonRestartOutcome::RestartPending(_))
        ));
        assert!(runner.spawned.lock().unwrap().is_empty());
        drop(lock_file);
    }

    #[tokio::test]
    async fn stopped_windows_daemon_is_started_on_update() {
        let win = PlatformTarget::from_env_consts("windows", "x86_64").unwrap();
        let state = state_dir("manual");
        let runner = Recorder::new(false);
        let brand = Brand::CURRENT;
        let mut notes = Vec::new();
        let result = restart_services_with_lock(
            Path::new("C:\\agentchat"),
            win,
            &brand,
            &[format!("{}.exe", brand.bin_daemon)],
            &PreUpdateDaemonState::default(),
            &mut notes,
            &runner,
            &StubRpc { stops: false },
            Some(&state.path().join("daemon.lock")),
        )
        .await;
        assert_eq!(result.daemon_outcome, Some(DaemonRestartOutcome::Restarted));
        assert_eq!(result.restarted, [brand.bin_daemon]);
        assert_eq!(
            *runner.spawned.lock().unwrap(),
            [Path::new("C:\\agentchat").join(format!("{}.exe", brand.bin_daemon))]
        );
    }
}
