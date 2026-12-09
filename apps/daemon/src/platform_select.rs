//! The ONLY place `agentchatd` chooses an operating system (`daemon` feature crates; zero tray or
//! notification crates are linked into the daemon).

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

pub fn write_private_file(path: &std::path::Path, contents: &[u8]) -> Result<(), PlatformError> {
    os::write_private_file(path, contents)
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
}
