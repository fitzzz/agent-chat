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

/// Creates `dir` (and parents) with owner-only (`0700` on Unix) permissions.
pub fn ensure_private_dir(dir: &Path) -> Result<(), PlatformError> {
    #[cfg(unix)]
    {
        use std::fs::{DirBuilder, Permissions};
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| PlatformError::Io(format!("create private dir {}: {e}", dir.display())))?;
        let meta = std::fs::metadata(dir)
            .map_err(|e| PlatformError::Io(format!("stat {}: {e}", dir.display())))?;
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

/// Enforces owner-only (`0600` on Unix) permissions on `path` and any SQLite `-wal`/`-shm`
/// sidecar files alongside it.
pub fn restrict_private_file(path: &Path) -> Result<(), PlatformError> {
    #[cfg(unix)]
    {
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt as _;

        let mut targets = vec![path.to_path_buf()];
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            targets.push(path.with_file_name(format!("{name}-wal")));
            targets.push(path.with_file_name(format!("{name}-shm")));
        }
        for target in targets {
            if target.exists() {
                std::fs::set_permissions(&target, Permissions::from_mode(0o600))
                    .map_err(|e| PlatformError::Io(format!("chmod {}: {e}", target.display())))?;
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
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
}
