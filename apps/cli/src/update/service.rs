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
use crate::update::report::{ConnectedShimReport, RestartAdvisory};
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
        let client = connect(&self.target, None)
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
/// for active confined turns.
///
/// # Errors
/// Refuses restart-requiring updates when `daemon.prepare_restart` reports active confined turns
/// and `force` is `false`.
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
                if active_confined > 0 && !force {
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

/// Computes the 3-tier session restart advisory from observed connected shims.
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

    if has_required {
        RestartAdvisory {
            level: "required".to_string(),
            stale_shim_count: stale_count,
            message: Some(format!(
                "{stale_count} open agent session(s) must be restarted to match this daemon release."
            )),
        }
    } else if has_recommended || stale_count > 0 {
        RestartAdvisory {
            level: "recommended".to_string(),
            stale_shim_count: stale_count,
            message: Some(format!(
                "{stale_count} open agent session(s) are running an older {} (live guidance stays active; restart sessions when convenient).",
                brand.bin_mcp
            )),
        }
    } else {
        RestartAdvisory {
            level: "none".to_string(),
            stale_shim_count: 0,
            message: None,
        }
    }
}

/// Verifies whether a systemd user unit's `ExecStart=` points to `expected_bin`.
#[must_use]
pub fn systemd_unit_owns_binary(
    unit_text: &str,
    expected_bin: &Path,
    home_dir: Option<&str>,
) -> bool {
    let expected_canon =
        std::fs::canonicalize(expected_bin).unwrap_or_else(|_| expected_bin.to_path_buf());
    for line in unit_text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("ExecStart=") else {
            continue;
        };
        let cmd_token = rest
            .trim()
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
        let expanded_canon = std::fs::canonicalize(&expanded).unwrap_or(expanded);
        if expanded_canon == expected_canon {
            return true;
        }
    }
    false
}

/// Restarts `agentchatd` (and `agentchat-tray` when supervised) gracefully without blind `taskkill /F`
/// or unverified service targets.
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
) -> Vec<String> {
    let mut restarted = Vec::new();
    let daemon_exe = format!("{}{}", brand.bin_daemon, platform.exe_suffix);
    let tray_exe = format!("{}{}", brand.bin_tray, platform.exe_suffix);
    let daemon_path = bin_dir.join(&daemon_exe);
    let tray_path = bin_dir.join(&tray_exe);
    let has_daemon = installed_binaries.iter().any(|b| b == &daemon_exe);
    let home_dir = std::env::var("HOME").ok();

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

            let mut daemon_restarted_by_systemd = false;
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
                    && systemd_unit_owns_binary(&unit_cat.stdout, &daemon_path, home_dir.as_deref())
                {
                    if pre_state.running {
                        let _ = rpc.shutdown("self-update", 500).await;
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
                        restarted.push(brand.bin_daemon.to_string());
                        daemon_restarted_by_systemd = true;
                    } else {
                        notes.push(format!(
                            "Could not restart {daemon_unit} (check with `systemctl --user status {daemon_unit}`)."
                        ));
                    }
                } else if unit_cat.success {
                    notes.push(format!(
                        "Skipped `systemctl --user restart {daemon_unit}` because ExecStart does not point to {}.",
                        daemon_path.display()
                    ));
                }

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
                            restarted.push(brand.bin_tray.to_string());
                        } else {
                            notes.push(format!(
                                "Could not restart {tray_unit} (check with `systemctl --user status {tray_unit}`)."
                            ));
                        }
                    }
                }
            }

            if !daemon_restarted_by_systemd && has_daemon && pre_state.running {
                restart_unmanaged_daemon(
                    &daemon_path,
                    brand,
                    platform,
                    notes,
                    runner,
                    rpc,
                    &mut restarted,
                )
                .await;
            }
        }
        "darwin" => {
            let mut daemon_restarted_by_launchd = false;
            let uid_out = runner.run("id", &["-u"], None, SUBPROCESS_TIMEOUT).await;
            if uid_out.available && uid_out.success {
                let uid = uid_out.stdout.trim();
                if !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()) {
                    for (suffix, bin_name, expected_path) in [
                        ("daemon", brand.bin_daemon, &daemon_path),
                        ("tray", brand.bin_tray, &tray_path),
                    ] {
                        let target_spec = format!("gui/{uid}/{}.{suffix}", brand.reverse_dns);
                        let check = runner
                            .run(
                                "launchctl",
                                &["print", &target_spec],
                                None,
                                SUBPROCESS_TIMEOUT,
                            )
                            .await;
                        if check.success
                            && check
                                .stdout
                                .contains(&expected_path.to_string_lossy().into_owned())
                        {
                            if bin_name == brand.bin_daemon && pre_state.running {
                                let _ = rpc.shutdown("self-update", 500).await;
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
                                restarted.push(bin_name.to_string());
                                if bin_name == brand.bin_daemon {
                                    daemon_restarted_by_launchd = true;
                                }
                            } else {
                                notes.push(format!("Could not restart LaunchAgent {target_spec}."));
                            }
                        }
                    }
                }
            }

            if !daemon_restarted_by_launchd && has_daemon && pre_state.running {
                restart_unmanaged_daemon(
                    &daemon_path,
                    brand,
                    platform,
                    notes,
                    runner,
                    rpc,
                    &mut restarted,
                )
                .await;
            }
        }
        "windows" if has_daemon && pre_state.running => {
            restart_unmanaged_daemon(
                &daemon_path,
                brand,
                platform,
                notes,
                runner,
                rpc,
                &mut restarted,
            )
            .await;
        }
        _ => {}
    }

    restarted
}

async fn restart_unmanaged_daemon(
    daemon_path: &Path,
    brand: &Brand,
    platform: PlatformTarget,
    notes: &mut Vec<String>,
    runner: &dyn CommandRunner,
    rpc: &dyn DaemonRpc,
    restarted: &mut Vec<String>,
) {
    let shutdown_res = rpc.shutdown("self-update", 500).await;
    match shutdown_res {
        Ok(_) => {
            // Wait briefly for the old daemon to exit cleanly and release its IPC socket.
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if rpc.status().await.is_err() {
                    break;
                }
            }
        }
        Err(RpcError::MethodNotFound) => {
            // Older <= v0.117 daemon does not implement `daemon.shutdown`.
            if platform.os == "windows" {
                let daemon_exe = format!("{}{}", brand.bin_daemon, platform.exe_suffix);
                // Try graceful termination before any fallback.
                let graceful = runner
                    .run("taskkill", &["/IM", &daemon_exe], None, SUBPROCESS_TIMEOUT)
                    .await;
                if !graceful.success {
                    notes.push(format!(
                        "Could not gracefully stop older {daemon_exe}; restart it manually to load the update."
                    ));
                    return;
                }
            } else {
                notes.push(format!(
                    "Running {} predates `daemon.shutdown`; stop and restart it manually if not supervised.",
                    brand.bin_daemon
                ));
                return;
            }
        }
        Err(RpcError::Unavailable(_)) => {}
        Err(RpcError::Other(err)) => {
            notes.push(format!("`daemon.shutdown` returned an error: {err}"));
        }
    }

    match runner.spawn_detached(daemon_path) {
        Ok(()) => restarted.push(brand.bin_daemon.to_string()),
        Err(err) => notes.push(format!("Could not start updated daemon: {err}")),
    }
}

/// Outcome of the post-restart daemon health gate.
#[derive(Clone, Debug)]
pub struct HealthGateOutcome {
    pub healthy: bool,
    pub connected_shims: Vec<ConnectedShimReport>,
    pub detail: Option<String>,
}

/// Polls `daemon.status` after restarting `agentchatd` to confirm the new binary is healthy and
/// reports the expected version (when the daemon exposes `daemon_version`).
pub async fn verify_daemon_health_gate(
    rpc: &dyn DaemonRpc,
    expected_version: Option<&str>,
    previous_boot_id: Option<&str>,
    timeout: Duration,
    poll_interval: Duration,
) -> HealthGateOutcome {
    let max_polls = (timeout.as_millis() / poll_interval.as_millis().max(1)).max(1);
    let mut last_detail = "daemon did not respond to `daemon.status`".to_string();

    for attempt in 0..max_polls {
        if attempt > 0 {
            tokio::time::sleep(poll_interval).await;
        }
        match rpc.status().await {
            Ok(status) => {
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

                if let (Some(want), Some(got)) = (expected_version, reported_ver.as_deref()) {
                    let want_clean = want.trim_start_matches(['v', 'V']);
                    let got_clean = got.trim_start_matches(['v', 'V']);
                    if got_clean != want_clean {
                        last_detail = format!(
                            "restarted daemon reported version `{got_clean}` instead of expected `{want_clean}`"
                        );
                        continue;
                    }
                }

                return HealthGateOutcome {
                    healthy: true,
                    connected_shims: parse_connected_shims(&status),
                    detail: None,
                };
            }
            Err(err) => {
                last_detail = err.to_string();
            }
        }
    }

    HealthGateOutcome {
        healthy: false,
        connected_shims: Vec::new(),
        detail: Some(last_detail),
    }
}
