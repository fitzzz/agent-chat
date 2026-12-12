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

/// Spawns `program` detached from the caller's process group / console with null stdio so an
/// unmanaged daemon restart survives parent CLI exit, terminal close, and Ctrl-C (`fable-08`).
pub fn spawn_detached(program: &Path, args: &[String]) -> Result<u32, PlatformError> {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
    let child = cmd
        .spawn()
        .map_err(|e| PlatformError::Io(format!("spawn detached {}: {e}", program.display())))?;
    Ok(child.id())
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

    #[cfg(unix)]
    #[test]
    fn spawn_detached_places_child_in_its_own_process_group() {
        let dir =
            std::env::temp_dir().join(format!("agentchatd-detach-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out_file = dir.join("pgid.txt");
        let script = format!("ps -o pgid= -p $$ > {}", out_file.display());
        let child_pid = spawn_detached(Path::new("/bin/sh"), &["-c".to_string(), script]).unwrap();
        // Wait briefly for the detached shell to write its PGID.
        for _ in 0..40 {
            if out_file.exists()
                && !std::fs::read_to_string(&out_file)
                    .unwrap_or_default()
                    .trim()
                    .is_empty()
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let child_pgid: u32 = std::fs::read_to_string(&out_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(
            child_pgid, child_pid,
            "detached child must be leader of its own process group (pgid == pid)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
