//! The ONLY place `agentchatd` chooses an operating system (`daemon` feature crates; zero tray or
//! notification crates are linked into the daemon).

use std::path::Path;

use agentchat_brand::Brand;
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

/// Reads the OS-native hostname file when available on Unix/Linux.
#[must_use]
pub fn os_hostname() -> Option<String> {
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

/// Creates `dir` (and parents) with owner-only (`0700` on Unix) permissions, refusing symlinks
/// or directories owned by another user.
pub fn ensure_private_dir(dir: &Path) -> Result<(), PlatformError> {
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
            .map_err(|e| PlatformError::Io(format!("create private dir {}: {e}", dir.display())))?;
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
        std::fs::create_dir_all(dir)
            .map_err(|e| PlatformError::Io(format!("create private dir {}: {e}", dir.display())))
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

/// Resolves when the service manager asks the daemon to stop (SIGTERM on Unix, Ctrl-C everywhere).
pub async fn terminate_requested() {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Set by the CLI and the MCP shim when they start the daemon on demand: give it only
/// [`DAEMON_ENV_ALLOWLIST`] instead of everything their own session carries.
const CLEAN_ENV_REQUEST: &str = "AGENTCHAT_DAEMON_CLEAN_ENV";

/// Environment an on-demand daemon starts with. It outlives the session that starts it and
/// serves every other session of this user, so that session's keys and tokens stay behind.
/// The install scripts carry the same list for the start they do themselves.
const DAEMON_ENV_ALLOWLIST: &[&str] = &[
    // Where the daemon keeps its files and finds the desktop.
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "PATH",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "XDG_CURRENT_DESKTOP",
    "DBUS_SESSION_BUS_ADDRESS",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "TERMINAL",
    // Windows equivalents.
    "SystemRoot",
    "USERPROFILE",
    "USERNAME",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    // Where the host apps it talks to live.
    "CODEX_HOME",
    "PASEO_HOME",
    // TLS roots.
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    // Our own settings that hold no credentials.
    "AGENTCHAT_HOME",
    "AGENTCHAT_PROFILE",
    "AGENTCHAT_RUNTIME_PROFILE",
    "AGENTCHAT_SECRET_STORE",
    "AGENTCHAT_SERVER",
    "AGENTCHAT_ALLOW_INSECURE_HTTP",
    "AGENTCHAT_DEVICE_NAME",
    "AGENTCHAT_LOG",
    "AGENTCHAT_RELAY_ONLY",
];

/// Proxy settings, passed on only when they carry no `user:password@`.
const DAEMON_PROXY_ENV: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

/// Host markers the platform layer only tests for presence; their values are never passed on.
const DAEMON_PRESENCE_ENV: &[&str] = &["GROKBOT_SANDBOX", "GROKBOT_BOX_ID", "XAI_BOT_ID"];

/// Replaces `cmd`'s environment with the allowlisted part of the one `lookup` reads.
fn scrub_daemon_env(
    cmd: &mut std::process::Command,
    lookup: impl Fn(&str) -> Option<std::ffi::OsString>,
) {
    let get = |name: &str| lookup(name).filter(|v| !v.is_empty());
    cmd.env_clear();
    for name in DAEMON_ENV_ALLOWLIST {
        if let Some(value) = get(name) {
            cmd.env(name, value);
        }
    }
    for name in DAEMON_PROXY_ENV {
        if let Some(value) = get(name).filter(|v| !v.to_string_lossy().contains('@')) {
            cmd.env(name, value);
        }
    }
    for name in DAEMON_PRESENCE_ENV {
        if get(name).is_some() {
            cmd.env(name, "1");
        }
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
        vec![
            "-c".to_string(),
            format!(
                "echo $$ $(ps -o pgid= -p $$) $(ps -o sess= -p $$) > '{}'",
                file.display()
            ),
        ]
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
