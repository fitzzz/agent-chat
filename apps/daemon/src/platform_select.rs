//! The ONLY place `agentchatd` chooses an operating system (`daemon` feature crates; zero tray or
//! notification crates are linked into the daemon).

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use agentchat_brand::Brand;
use agentchat_platform_api::daemon_env::{CLEAN_ENV_REQUEST, RUNTIME_DIR_HANDOFF, daemon_env};
use agentchat_platform_api::{DaemonPlatform, PlatformError};

#[cfg(target_os = "linux")]
use agentchat_platform_linux as os;
#[cfg(target_os = "macos")]
use agentchat_platform_macos as os;
#[cfg(target_os = "windows")]
use agentchat_platform_windows as os;

pub fn select_daemon_platform(brand: &Brand) -> Result<DaemonPlatform, PlatformError> {
    os::daemon_platform(brand)
}

pub fn fill_random(buf: &mut [u8]) -> Result<(), PlatformError> {
    os::fill_random(buf)
}

pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), PlatformError> {
    os::write_private_file(path, contents)
}

/// Normalizes a hostname returned by macOS `scutil` or `hostname -s`, trimming whitespace and
/// any trailing `.local` mDNS suffix.
#[cfg_attr(
    not(target_os = "macos"),
    allow(
        dead_code,
        reason = "unit-tested on all platforms; invoked at runtime on macOS"
    )
)]
fn clean_macos_hostname(raw: &str) -> Option<String> {
    let line = raw.lines().map(str::trim).find(|l| !l.is_empty())?;
    let stripped = if line.len() >= 6 && line[line.len() - 6..].eq_ignore_ascii_case(".local") {
        line[..line.len() - 6].trim()
    } else {
        line
    };
    let normalized = stripped.replace(['\u{2018}', '\u{2019}'], "'");
    (!normalized.is_empty()).then_some(normalized)
}

#[cfg(target_os = "macos")]
fn run_bounded_output(
    program: &str,
    args: &[&str],
    max_wait_ms: u64,
) -> Option<std::process::Output> {
    let mut child = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let step_ms = 10_u64;
    let steps = (max_wait_ms / step_ms).max(1);
    for _ in 0..steps {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().ok(),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(step_ms)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

/// Reads the OS-native hostname when available on Unix (Linux `/proc`/`/etc/hostname`, macOS
/// `scutil` / `hostname -s`).
#[must_use]
pub fn os_hostname() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        const PROBES: &[(&str, &[&str])] = &[
            ("/usr/sbin/scutil", &["--get", "ComputerName"]),
            ("/usr/sbin/scutil", &["--get", "LocalHostName"]),
            ("/bin/hostname", &["-s"]),
        ];
        for (program, args) in PROBES {
            if let Some(out) = run_bounded_output(program, args, 1_500)
                && out.status.success()
                && let Some(name) = clean_macos_hostname(&String::from_utf8_lossy(&out.stdout))
            {
                return Some(name);
            }
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        #[cfg(target_os = "linux")]
        let paths: &[&str] = &["/proc/sys/kernel/hostname", "/etc/hostname"];
        #[cfg(all(unix, not(target_os = "linux")))]
        let paths: &[&str] = &["/etc/hostname"];
        #[cfg(not(unix))]
        let paths: &[&str] = &[];

        for path in paths {
            if let Ok(raw) = std::fs::read_to_string(path) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        None
    }
}

/// Creates `dir` (and parents) with owner-only (`0700` on Unix) permissions, refusing symlinks
/// or directories owned by another user.
pub fn ensure_private_dir(dir: &Path) -> Result<(), PlatformError> {
    #[cfg(target_os = "macos")]
    {
        agentchat_platform_macos::ensure_private_dir(dir)
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(meta) = std::fs::symlink_metadata(dir)
            && (meta.file_type().is_symlink() || !meta.is_dir())
        {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must be a real directory, not a symlink",
                dir.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::fs::{DirBuilder, Permissions};
            use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| {
                    PlatformError::Io(format!("create private dir {}: {e}", dir.display()))
                })?;
            let meta = std::fs::symlink_metadata(dir)
                .map_err(|e| PlatformError::Io(format!("lstat {}: {e}", dir.display())))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(PlatformError::PermissionDenied(format!(
                    "{} must be a real directory, not a symlink",
                    dir.display()
                )));
            }
            #[cfg(target_os = "linux")]
            if let Some(uid) = agentchat_platform_linux::files::current_euid()
                && meta.uid() != uid
            {
                return Err(PlatformError::PermissionDenied(format!(
                    "{} is owned by uid {}, not {uid}",
                    dir.display(),
                    meta.uid()
                )));
            }
            if meta.permissions().mode() & 0o777 != 0o700 {
                std::fs::set_permissions(dir, Permissions::from_mode(0o700))
                    .map_err(|e| PlatformError::Io(format!("chmod {}: {e}", dir.display())))?;
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(dir).map_err(|e| {
                PlatformError::Io(format!("create private dir {}: {e}", dir.display()))
            })
        }
    }
}

/// Atomically creates an empty owner-only (`0600` on Unix) file if it does not yet exist,
/// without ever truncating an existing file or following a symlink.
pub fn create_private_file_if_missing(path: &Path) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    match opts.open(path) {
        Ok(_file) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = std::fs::symlink_metadata(path)
                .map_err(|err| PlatformError::Io(format!("lstat {}: {err}", path.display())))?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(PlatformError::PermissionDenied(format!(
                    "{} must be a regular file, not a symlink",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(e) => Err(PlatformError::Io(format!(
            "create private file {}: {e}",
            path.display()
        ))),
    }
}

/// Enforces owner-only (`0600` on Unix) permissions on `path` and any SQLite `-wal`/`-shm`
/// sidecar files alongside it, refusing symlinks and non-regular files.
pub fn restrict_private_file(path: &Path) -> Result<(), PlatformError> {
    let mut targets = vec![path.to_path_buf()];
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        targets.push(path.with_file_name(format!("{name}-wal")));
        targets.push(path.with_file_name(format!("{name}-shm")));
    }
    for target in targets {
        let meta = match std::fs::symlink_metadata(&target) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(PlatformError::Io(format!(
                    "lstat {}: {e}",
                    target.display()
                )));
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must be a regular file, not a symlink",
                target.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::fs::Permissions;
            use std::os::unix::fs::PermissionsExt as _;

            let file = std::fs::OpenOptions::new()
                .read(true)
                .open(&target)
                .map_err(|e| PlatformError::Io(format!("open {}: {e}", target.display())))?;
            file.set_permissions(Permissions::from_mode(0o600))
                .map_err(|e| PlatformError::Io(format!("fchmod {}: {e}", target.display())))?;
        }
    }
    Ok(())
}

/// Hyprland window rules for review popups (Linux desktops only).
pub fn hyprland_rules(brand: &Brand) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        Some(agentchat_platform_linux::launcher::hyprland_rules(brand))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = brand;
        None
    }
}

/// Polkit policy XML for Linux approval presence checks (Linux only).
pub fn polkit_policy(brand: &Brand) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        Some(agentchat_platform_linux::presence::polkit_policy(brand))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = brand;
        None
    }
}

/// Resolves when the service manager asks the daemon to stop (SIGTERM on Unix, Ctrl-C everywhere).
///
/// On Unix, `SIGHUP` is registered and silently drained so detached/on-demand daemons without
/// `/usr/bin/setsid` survive terminal or tab closure.
pub async fn terminate_requested() {
    #[cfg(unix)]
    {
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            loop {
                tokio::select! {
                    _ = term.recv() => return,
                    _ = tokio::signal::ctrl_c() => return,
                    res = async {
                        if let Some(sig) = hup.as_mut() {
                            sig.recv().await
                        } else {
                            None
                        }
                    }, if hup.is_some() => {
                        if res.is_none() {
                            hup = None;
                        } else {
                            tracing::debug!("ignoring SIGHUP in daemon");
                        }
                    }
                }
            }
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg_attr(
    not(target_os = "macos"),
    allow(
        dead_code,
        reason = "unit-tested on all platforms; invoked at runtime on macOS"
    )
)]
fn canonicalize_path_best_effort(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Verifies whether `launchctl print` output points to `expected_bin` via structured `program =`
/// or the first entry of `arguments = { ... }`.
#[cfg_attr(
    not(target_os = "macos"),
    allow(
        dead_code,
        reason = "unit-tested on all platforms; invoked at runtime on macOS"
    )
)]
fn launchd_print_owns_binary(print_stdout: &str, expected_bin: &Path) -> bool {
    let expected_canon = canonicalize_path_best_effort(expected_bin);
    let mut in_arguments = false;
    for line in print_stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("program =") {
            let candidate = rest.trim().trim_matches('"');
            if !candidate.is_empty()
                && canonicalize_path_best_effort(Path::new(candidate)) == expected_canon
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
                && canonicalize_path_best_effort(Path::new(candidate)) == expected_canon
            {
                return true;
            }
            // Only the first entry in `arguments = { ... }` is argv[0] (the executable).
            in_arguments = false;
        }
    }
    false
}

/// On macOS, if the user's `launchd` LaunchAgent is loaded and owns `daemon_exe`, kickstarts it
/// instead of spawning a detached child that would inherit the caller's Seatbelt sandbox or
/// minimal environment.
///
/// Returns `None` on non-macOS or when no matching LaunchAgent is loaded. Returns `Some(Err(...))`
/// if a matching LaunchAgent is loaded but `launchctl kickstart` fails, preventing a rival
/// sandboxed daemon from being spawned.
#[must_use]
pub fn try_kickstart_macos_launchd(
    brand: &Brand,
    daemon_exe: &Path,
) -> Option<Result<(), PlatformError>> {
    #[cfg(target_os = "macos")]
    {
        let uid_out = run_bounded_output("/usr/bin/id", &["-u"], 2_000)?;
        if !uid_out.status.success() {
            return None;
        }
        let uid = String::from_utf8_lossy(&uid_out.stdout).trim().to_string();
        if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let target_spec = format!("gui/{uid}/{}.daemon", brand.reverse_dns);
        let print_out = run_bounded_output("/bin/launchctl", &["print", &target_spec], 3_000)?;
        if !print_out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&print_out.stdout);
        if !launchd_print_owns_binary(&stdout, daemon_exe) {
            return None;
        }
        let Some(kick_out) =
            run_bounded_output("/bin/launchctl", &["kickstart", &target_spec], 5_000)
        else {
            return Some(Err(PlatformError::Io(format!(
                "launchctl kickstart {target_spec} timed out or failed to execute"
            ))));
        };
        if kick_out.status.success() {
            Some(Ok(()))
        } else {
            let detail = String::from_utf8_lossy(&kick_out.stderr).trim().to_string();
            Some(Err(PlatformError::Io(format!(
                "launchctl kickstart {target_spec} failed{}",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            ))))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (brand, daemon_exe);
        None
    }
}

/// Appends standard macOS user and Homebrew directories missing from `existing`, preserving
/// existing `PATH` entry order without duplicates.
#[cfg_attr(
    not(target_os = "macos"),
    allow(
        dead_code,
        reason = "unit-tested on all platforms; invoked at runtime on macOS"
    )
)]
fn merge_macos_path_entries(existing: Option<&OsStr>, home: Option<&Path>) -> Option<OsString> {
    let mut entries: Vec<PathBuf> = existing
        .map(std::env::split_paths)
        .into_iter()
        .flatten()
        .filter(|p| !p.as_os_str().is_empty())
        .collect();
    let mut extras: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/opt/homebrew/sbin"),
        PathBuf::from("/usr/local/bin"),
    ];
    if let Some(home_dir) = home.filter(|p| !p.as_os_str().is_empty()) {
        extras.push(home_dir.join(".local/bin"));
        extras.push(home_dir.join(".local/share/mise/shims"));
        extras.push(home_dir.join(".cargo/bin"));
    }
    let mut added = false;
    for extra in extras {
        if !entries.iter().any(|p| p == &extra) {
            entries.push(extra);
            added = true;
        }
    }
    if !added {
        return existing.map(OsStr::to_os_string);
    }
    std::env::join_paths(&entries).ok()
}

/// Augments `PATH` for spawned connector helpers under macOS `launchd`'s minimal environment.
/// On non-macOS platforms, returns `existing` unchanged.
#[must_use]
pub fn augment_spawn_path(existing: Option<OsString>) -> Option<OsString> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        merge_macos_path_entries(existing.as_deref(), home.as_deref())
    }
    #[cfg(not(target_os = "macos"))]
    {
        existing
    }
}

/// Per-user runtime directory; the platform layer reads the socket location and systemd from it.
const RUNTIME_DIR: &str = "XDG_RUNTIME_DIR";

/// Replaces `cmd`'s environment with the part of the one `lookup` reads that a daemon may keep.
fn scrub_daemon_env(
    cmd: &mut std::process::Command,
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) {
    let runtime = [RUNTIME_DIR, RUNTIME_DIR_HANDOFF]
        .into_iter()
        .find_map(|name| lookup(name).filter(|v| !v.is_empty()));
    cmd.env_clear().envs(daemon_env(lookup));
    if let Some(dir) = runtime {
        cmd.env(RUNTIME_DIR, dir);
    }
}

/// Largest stderr log kept across daemon starts; a bigger file is replaced by an empty one.
pub const MAX_DETACHED_LOG_BYTES: u64 = 2 * 1024 * 1024;

/// util-linux (or BusyBox) `setsid`, used to start the daemon as leader of its own session.
#[cfg(unix)]
const SETSID_BIN: &str = "/usr/bin/setsid";

/// Opens `path` for appending as an owner-only (`0600` on Unix) regular file, replacing it with a
/// new one when it has grown past [`MAX_DETACHED_LOG_BYTES`]. Refuses symlinks, special files, and
/// files that also have another name. Runs before the instance lock, so it never truncates a file
/// that someone else may be using.
fn open_bounded_private_log(path: &Path) -> Result<std::fs::File, PlatformError> {
    let file = open_private_log(path)?;
    let len = file
        .metadata()
        .map_err(|e| PlatformError::Io(format!("stat log {}: {e}", path.display())))?
        .len();
    if len <= MAX_DETACHED_LOG_BYTES {
        return Ok(file);
    }
    // Windows cannot replace a file that is still open.
    drop(file);
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(PlatformError::Io(format!(
                "rotate log {}: {e}",
                path.display()
            )));
        }
        _ => {}
    }
    open_private_log(path)
}

fn open_private_log(path: &Path) -> Result<std::fs::File, PlatformError> {
    create_private_file_if_missing(path)?;
    let file = std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(|e| PlatformError::Io(format!("open log {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        // Judge the opened file itself; the path may have changed since it was checked.
        let meta = file
            .metadata()
            .map_err(|e| PlatformError::Io(format!("stat log {}: {e}", path.display())))?;
        if !meta.file_type().is_file() || meta.nlink() > 1 {
            return Err(PlatformError::PermissionDenied(format!(
                "{} must be a regular file with a single name",
                path.display()
            )));
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| PlatformError::Io(format!("chmod log {}: {e}", path.display())))?;
    }
    Ok(file)
}

/// Builds the detached launch command. On Unix the child becomes a session leader through
/// `setsid` when that binary exists, and otherwise leads its own process group. `setsid` execs
/// in place (the child is never a group leader here), so the reported PID stays the daemon's.
#[cfg(unix)]
fn detached_command(program: &Path, args: &[String], setsid: &Path) -> std::process::Command {
    use std::os::unix::process::CommandExt as _;

    if setsid.is_file() {
        let mut cmd = std::process::Command::new(setsid);
        cmd.arg("--").arg(program).args(args);
        cmd
    } else {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args).process_group(0);
        cmd
    }
}

#[cfg(not(unix))]
fn detached_command(program: &Path, args: &[String]) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
    cmd
}

fn spawn_detached_command(
    mut cmd: std::process::Command,
    program: &Path,
    log_path: Option<&Path>,
) -> Result<u32, PlatformError> {
    // `setsid` would only report a missing program after we stopped watching it.
    if program.is_absolute() && !program.is_file() {
        return Err(PlatformError::Io(format!(
            "spawn detached {}: no such file",
            program.display()
        )));
    }
    // An unusable log file never keeps the daemon from starting.
    let stderr = log_path
        .and_then(|path| match open_bounded_private_log(path) {
            Ok(file) => Some(std::process::Stdio::from(file)),
            Err(e) => {
                tracing::warn!(error = %e, "daemon log is unavailable; continuing without it");
                None
            }
        })
        .unwrap_or_else(std::process::Stdio::null);
    let child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(stderr)
        .spawn()
        .map_err(|e| PlatformError::Io(format!("spawn detached {}: {e}", program.display())))?;
    Ok(child.id())
}

/// Spawns `program` detached from the caller's session / console with null stdin and stdout, so
/// an unmanaged daemon survives parent exit, terminal close, and Ctrl-C (`fable-08`). Stderr is
/// appended to the bounded owner-only `log_path` when given, and discarded otherwise. The
/// environment is inherited unless [`CLEAN_ENV_REQUEST`] is set.
pub fn spawn_detached_with_log(
    program: &Path,
    args: &[String],
    log_path: Option<&Path>,
) -> Result<u32, PlatformError> {
    #[cfg(unix)]
    let mut cmd = detached_command(program, args, Path::new(SETSID_BIN));
    #[cfg(not(unix))]
    let mut cmd = detached_command(program, args);
    if std::env::var_os(CLEAN_ENV_REQUEST).is_some() {
        scrub_daemon_env(&mut cmd, |name| std::env::var_os(name));
    }
    spawn_detached_command(cmd, program, log_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hyprland_rules_are_linux_only() {
        let rules = hyprland_rules(&Brand::CURRENT);
        assert_eq!(rules.is_some(), cfg!(target_os = "linux"));
    }

    #[test]
    fn polkit_policy_is_linux_only() {
        let policy = polkit_policy(&Brand::CURRENT);
        assert_eq!(policy.is_some(), cfg!(target_os = "linux"));
        if let Some(xml) = policy {
            assert!(xml.contains("dev.agentchat.approve-action"));
            assert!(xml.contains("<allow_active>auth_self</allow_active>"));
        }
    }

    #[test]
    fn private_dir_and_file_restrict_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "agentchatd-priv-test-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("main")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        ensure_private_dir(&dir).unwrap();
        let file = dir.join("agentchat.db");
        std::fs::write(&file, b"db").unwrap();
        restrict_private_file(&file).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn on_demand_daemon_env_leaves_credentials_behind() {
        let mut cmd = std::process::Command::new("unused");
        cmd.env("LEFTOVER", "x");
        scrub_daemon_env(&mut cmd, |name| {
            let value = match name {
                "HOME" => "/home/box",
                "PATH" => "/usr/bin",
                "LANG" => "",
                "AGENTCHAT_SERVER" => "https://chat.example.com",
                "AGENTCHAT_IPC_COOKIE" | "AGENTCHAT_MODEL_API_KEY" | "XAI_API_KEY" => "secret",
                "HTTPS_PROXY" => "http://user:secret@proxy:8080",
                "HTTP_PROXY" => "http://proxy:8080",
                "XAI_BOT_ID" => "bot-secret",
                "AGENTCHAT_DAEMON_RUNTIME_DIR" => "/run/user/7",
                _ => return None,
            };
            Some(value.into())
        });
        let env: std::collections::BTreeMap<String, String> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v?.to_str()?.to_string())))
            .collect();
        let want = [
            ("AGENTCHAT_SERVER", "https://chat.example.com"),
            ("HOME", "/home/box"),
            ("HTTP_PROXY", "http://proxy:8080"),
            ("PATH", "/usr/bin"),
            ("XAI_BOT_ID", "1"),
            ("XDG_RUNTIME_DIR", "/run/user/7"),
        ];
        assert_eq!(
            env,
            want.map(|(k, v)| (k.to_string(), v.to_string())).into()
        );
    }

    /// Unique throwaway directory, removed on drop.
    struct TestDir(std::path::PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("agentchatd-{label}-test-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Waits for the detached shell to record its own `pid pgid sid`.
    #[cfg(unix)]
    fn wait_for_ids(file: &Path) -> Vec<u32> {
        for _ in 0..200 {
            let text = std::fs::read_to_string(file).unwrap_or_default();
            if text.ends_with('\n') {
                return text
                    .split_whitespace()
                    .map(|n| n.parse().unwrap())
                    .collect();
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        panic!("the detached shell never wrote {}", file.display());
    }

    #[cfg(unix)]
    fn ids_script(file: &Path) -> Vec<String> {
        // BSD/macOS `ps -o sess=` prints a hex kernel pointer instead of a numeric SID;
        // only request `sess=` on Linux where it is a decimal session ID.
        let cmd = if cfg!(target_os = "linux") {
            format!(
                "echo $$ $(ps -o pgid= -p $$) $(ps -o sess= -p $$) > '{}'",
                file.display()
            )
        } else {
            format!("echo $$ $(ps -o pgid= -p $$) > '{}'", file.display())
        };
        vec!["-c".to_string(), cmd]
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "run by spawning_tests_pass_in_their_own_process"]
    fn spawning_spawn_detached_makes_child_a_process_group_and_session_leader() {
        let dir = TestDir::new("session");
        let ids_file = dir.path().join("ids.txt");
        let child_pid =
            spawn_detached_with_log(Path::new("/bin/sh"), &ids_script(&ids_file), None).unwrap();
        let ids = wait_for_ids(&ids_file);
        assert_eq!(ids[0], child_pid, "the reported PID must be the program's");
        assert_eq!(ids[1], child_pid, "child must lead its own process group");
        if cfg!(target_os = "linux") && Path::new(SETSID_BIN).is_file() {
            assert_eq!(ids[2], child_pid, "child must lead its own session");
        }
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "run by spawning_tests_pass_in_their_own_process"]
    fn spawning_detach_falls_back_to_a_process_group_without_setsid() {
        let dir = TestDir::new("fallback");
        let ids_file = dir.path().join("ids.txt");
        let sh = Path::new("/bin/sh");
        let cmd = detached_command(sh, &ids_script(&ids_file), &dir.path().join("no-setsid"));
        let child_pid = spawn_detached_command(cmd, sh, None).unwrap();
        let ids = wait_for_ids(&ids_file);
        assert_eq!(ids[..2], [child_pid, child_pid]);
    }

    #[test]
    fn spawn_detached_reports_a_missing_program() {
        let dir = TestDir::new("missing");
        assert!(spawn_detached_with_log(&dir.path().join("missing"), &[], None).is_err());
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "run by spawning_tests_pass_in_their_own_process"]
    fn spawning_detached_log_is_private_bounded_and_never_follows_symlinks() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TestDir::new("log");
        let log = dir.path().join("state").join("daemon.log");
        let args = ["-c".to_string(), "echo first-line >&2".to_string()];
        let sh = Path::new("/bin/sh");
        spawn_detached_with_log(sh, &args, Some(&log)).unwrap();
        for _ in 0..200 {
            if std::fs::metadata(&log).is_ok_and(|m| m.len() > 0) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "first-line\n");
        let mode = std::fs::metadata(&log).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        // Loose permissions are tightened and a small log is kept.
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(open_bounded_private_log(&log).unwrap());
        let meta = std::fs::metadata(&log).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.len(), 11);

        // Exactly at the limit is kept; one byte past it starts a new owner-only file.
        let file = std::fs::OpenOptions::new().write(true).open(&log).unwrap();
        file.set_len(MAX_DETACHED_LOG_BYTES).unwrap();
        drop(open_bounded_private_log(&log).unwrap());
        assert_eq!(
            std::fs::metadata(&log).unwrap().len(),
            MAX_DETACHED_LOG_BYTES
        );
        file.set_len(MAX_DETACHED_LOG_BYTES + 1).unwrap();
        drop(open_bounded_private_log(&log).unwrap());
        let meta = std::fs::metadata(&log).unwrap();
        assert_eq!(meta.len(), 0);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            file.metadata().unwrap().len(),
            MAX_DETACHED_LOG_BYTES + 1,
            "a running daemon's log is replaced, never truncated"
        );

        // A symlinked log is refused, its target stays untouched, and the program still starts.
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        let link = dir.path().join("state").join("link.log");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(open_bounded_private_log(&link).is_err());
        assert!(spawn_detached_with_log(sh, &args, Some(&link)).is_ok());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
    }

    #[cfg(unix)]
    #[test]
    fn a_hard_linked_log_is_refused_and_its_other_name_stays_untouched() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TestDir::new("log-link");
        let state = dir.path().join("state");
        ensure_private_dir(&state).unwrap();
        let victim = dir.path().join("victim");
        let file = std::fs::File::create(&victim).unwrap();
        file.set_len(MAX_DETACHED_LOG_BYTES + 1).unwrap();
        file.set_permissions(std::fs::Permissions::from_mode(0o644))
            .unwrap();
        let log = state.join("daemon.log");
        std::fs::hard_link(&victim, &log).unwrap();
        assert!(matches!(
            open_bounded_private_log(&log),
            Err(PlatformError::PermissionDenied(_))
        ));
        let meta = std::fs::metadata(&victim).unwrap();
        assert_eq!(meta.len(), MAX_DETACHED_LOG_BYTES + 1);
        assert_eq!(meta.permissions().mode() & 0o777, 0o644);
        assert!(log.exists());
    }

    #[test]
    fn clean_macos_hostname_trims_and_strips_dot_local() {
        assert_eq!(
            clean_macos_hostname("  Fitz's MacBook Pro \n"),
            Some("Fitz's MacBook Pro".to_string())
        );
        assert_eq!(
            clean_macos_hostname("Chillz\u{2019}s MacBook Pro\n"),
            Some("Chillz's MacBook Pro".to_string())
        );
        assert_eq!(
            clean_macos_hostname("Andress-MacBook-Pro.local\n"),
            Some("Andress-MacBook-Pro".to_string())
        );
        assert_eq!(
            clean_macos_hostname("studio.LOCAL"),
            Some("studio".to_string())
        );
        assert_eq!(clean_macos_hostname("   \n\t "), None);
        assert_eq!(clean_macos_hostname(".local"), None);
    }

    #[test]
    fn launchd_print_owns_binary_matches_program_and_first_argument_only() {
        let exe = Path::new("/Users/alice/.local/bin/agentchatd");

        let by_program = r#"
gui/501/dev.agentchat.daemon = {
    state = running
    program = /Users/alice/.local/bin/agentchatd
}
"#;
        assert!(launchd_print_owns_binary(by_program, exe));

        let by_arguments = r#"
gui/501/dev.agentchat.daemon = {
    arguments = {
        "/Users/alice/.local/bin/agentchatd"
        "--server"
        "https://chat.example.com"
    }
}
"#;
        assert!(launchd_print_owns_binary(by_arguments, exe));

        // Second argument mentioning the binary must NOT be treated as argv[0].
        let wrong_argv0 = r#"
gui/501/dev.agentchat.daemon = {
    arguments = {
        /bin/sh
        /Users/alice/.local/bin/agentchatd
    }
}
"#;
        assert!(!launchd_print_owns_binary(wrong_argv0, exe));

        // Different install path (split install) must not match.
        let split_install = r#"
gui/501/dev.agentchat.daemon = {
    program = /opt/other/bin/agentchatd
}
"#;
        assert!(!launchd_print_owns_binary(split_install, exe));
        assert!(!launchd_print_owns_binary("", exe));
    }

    #[test]
    fn merge_macos_path_entries_appends_missing_dirs_in_order_and_dedupes() {
        let home = Path::new("/Users/alice");
        let existing = OsString::from("/usr/bin:/bin:/opt/homebrew/bin:/usr/sbin");
        let merged = merge_macos_path_entries(Some(&existing), Some(home)).unwrap();
        let parts: Vec<PathBuf> = std::env::split_paths(&merged).collect();
        assert_eq!(
            parts,
            vec![
                PathBuf::from("/usr/bin"),
                PathBuf::from("/bin"),
                PathBuf::from("/opt/homebrew/bin"),
                PathBuf::from("/usr/sbin"),
                PathBuf::from("/opt/homebrew/sbin"),
                PathBuf::from("/usr/local/bin"),
                PathBuf::from("/Users/alice/.local/bin"),
                PathBuf::from("/Users/alice/.local/share/mise/shims"),
                PathBuf::from("/Users/alice/.cargo/bin"),
            ]
        );

        // When all entries are already present, existing value is returned unchanged.
        let unchanged = merge_macos_path_entries(Some(&merged), Some(home)).unwrap();
        assert_eq!(unchanged, merged);

        // Works when PATH is unset.
        let from_none = merge_macos_path_entries(None, Some(home)).unwrap();
        let none_parts: Vec<PathBuf> = std::env::split_paths(&from_none).collect();
        assert_eq!(
            none_parts.first(),
            Some(&PathBuf::from("/opt/homebrew/bin"))
        );
        assert!(none_parts.contains(&PathBuf::from("/Users/alice/.local/bin")));
    }

    /// A child holds copies of our open files from fork until exec. Forking next to the
    /// instance-lock tests of this binary can therefore keep a lock alive after they release it,
    /// so the tests that spawn run apart from them, behind a single fork.
    #[cfg(unix)]
    #[test]
    fn spawning_tests_pass_in_their_own_process() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--test-threads=1",
                "platform_select::tests::spawning_",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("3 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
