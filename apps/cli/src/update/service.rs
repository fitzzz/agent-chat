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
use crate::ipc::{Target, connect};
use crate::update::manifest::ReleaseVersion;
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
        if let Ok(status) = std::process::Command::new(program)
            .arg("--daemonize")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            && status.success()
        {
            return Ok(());
        }
        std::process::Command::new(program)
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

/// Real `DaemonRpc` backed by `crate::ipc::connect` (strictly read-only on `status`: never spawns).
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
        let client = connect(&refreshed, None)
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
        let cmd_token = rhs
            .trim_start_matches(['-', '@', '+', '!', ':'])
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches('"');
        if cmd_token.is_empty() {
            continue;
        }
        let expanded = if let Some(tail) = cmd_token.strip_prefix("%h/")
            && let Some(home) = home_dir
        {
            PathBuf::from(home).join(tail)
        } else {
            PathBuf::from(cmd_token)
        };
        effective.push(expanded);
    }
    effective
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
) -> Result<(), CliError> {
    let daemon_exe = format!("{}{}", brand.bin_daemon, platform.exe_suffix);
    let daemon_path = bin_dir.join(&daemon_exe);
    let home_dir = std::env::var("HOME").ok();

    match platform.os {
        "linux" => {
            let daemon_unit = format!("{}.service", brand.bin_daemon);
            let env_check = runner
                .run(
                    "systemctl",
                    &["--user", "show-environment"],
                    None,
                    SUBPROCESS_TIMEOUT,
                )
                .await;
            if env_check.available && env_check.success {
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

/// Requests graceful `daemon.shutdown` and waits for the pre-shutdown drain + process exit
/// BEFORE supervisor/unmanaged restart (`carbon-06`, `fable-09`, `astra-14`).
async fn request_shutdown_and_wait_drain(rpc: &dyn DaemonRpc) -> Result<(), RpcError> {
    let val = rpc.shutdown("self-update", 500).await?;
    let draining_ms = val
        .get("draining_ms")
        .and_then(Value::as_u64)
        .unwrap_or(500)
        .min(5_000);
    // Wait for the drain window + up to 3.5s clean exit before kicking supervisor or spawning.
    let deadline =
        tokio::time::Instant::now() + Duration::from_millis(draining_ms.saturating_add(3_500));
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if rpc.status().await.is_err() {
            break;
        }
    }
    Ok(())
}

/// Stops a running daemon cleanly prior to SQLite pre-migration snapshot restoration & rollback.
pub async fn stop_daemon_gracefully(
    bin_dir: &Path,
    platform: PlatformTarget,
    brand: &Brand,
    runner: &dyn CommandRunner,
    rpc: &dyn DaemonRpc,
) {
    if request_shutdown_and_wait_drain(rpc).await.is_ok() {
        return;
    }
    let daemon_exe = format!("{}{}", brand.bin_daemon, platform.exe_suffix);
    let daemon_path = bin_dir.join(&daemon_exe);
    let home_dir = std::env::var("HOME").ok();
    if platform.os == "linux" {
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
    }
}

/// Restarts `agentchatd` (and `agentchat-tray` when supervised) gracefully without blind
/// `taskkill /F`, never starting a stopped daemon, waiting for graceful drain before kicking
/// supervisors, and refusing to fall through on split installs (`fable-07`, `fable-09`,
/// `astra-12`, `astra-14`, `carbon-06`).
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
    let mut result = ServiceRestartResult::default();
    let daemon_exe = format!("{}{}", brand.bin_daemon, platform.exe_suffix);
    let tray_exe = format!("{}{}", brand.bin_tray, platform.exe_suffix);
    let daemon_path = bin_dir.join(&daemon_exe);
    let tray_path = bin_dir.join(&tray_exe);
    let has_daemon = installed_binaries.iter().any(|b| b == &daemon_exe);
    let has_tray = installed_binaries.iter().any(|b| b == &tray_exe);
    let home_dir = std::env::var("HOME").ok();

    if has_daemon && !pre_state.running {
        result.daemon_outcome = Some(DaemonRestartOutcome::NotRunning);
    }

    match platform.os {
        "linux" => {
            let daemon_unit = format!("{}.service", brand.bin_daemon);
            let tray_unit = format!("{}.service", brand.bin_tray);
            let env_check = runner
                .run(
                    "systemctl",
                    &["--user", "show-environment"],
                    None,
                    SUBPROCESS_TIMEOUT,
                )
                .await;

            let mut daemon_handled_by_systemd = false;
            if env_check.available && env_check.success {
                if has_daemon && pre_state.running {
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
                        let _ = request_shutdown_and_wait_drain(rpc).await;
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
                            let msg = format!(
                                "Could not restart {daemon_unit} (check with `systemctl --user status {daemon_unit}`)."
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

            if !daemon_handled_by_systemd && has_daemon && pre_state.running {
                restart_unmanaged_daemon(&daemon_path, brand, notes, runner, rpc, &mut result)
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
                            has_daemon && pre_state.running,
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
                            if bin_name == brand.bin_daemon {
                                daemon_handled_by_launchd = true;
                                let _ = request_shutdown_and_wait_drain(rpc).await;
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

            if !daemon_handled_by_launchd && has_daemon && pre_state.running {
                restart_unmanaged_daemon(&daemon_path, brand, notes, runner, rpc, &mut result)
                    .await;
            }
        }
        "windows" if has_daemon && pre_state.running => {
            restart_unmanaged_daemon(&daemon_path, brand, notes, runner, rpc, &mut result).await;
        }
        _ => {}
    }

    result
}

async fn restart_unmanaged_daemon(
    daemon_path: &Path,
    brand: &Brand,
    notes: &mut Vec<String>,
    runner: &dyn CommandRunner,
    rpc: &dyn DaemonRpc,
    result: &mut ServiceRestartResult,
) {
    match request_shutdown_and_wait_drain(rpc).await {
        Ok(()) => {}
        Err(RpcError::MethodNotFound) => {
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
        Err(RpcError::Unavailable(_)) => {}
        Err(RpcError::Other(err)) => {
            notes.push(format!("`daemon.shutdown` returned an error: {err}"));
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
