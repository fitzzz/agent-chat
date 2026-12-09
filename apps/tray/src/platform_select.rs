//! The ONLY place `agentchat-tray` chooses an operating system (`desktop` feature crates).

use agentchat_brand::Brand;
use agentchat_platform_api::{PlatformError, ShellPlatform};

#[cfg(target_os = "linux")]
use agentchat_platform_linux as os;
#[cfg(target_os = "macos")]
use agentchat_platform_macos as os;
#[cfg(target_os = "windows")]
use agentchat_platform_windows as os;

pub fn select_shell_platform(brand: &Brand) -> Result<ShellPlatform, PlatformError> {
    os::shell_platform(brand)
}

pub fn fill_random(buf: &mut [u8]) -> Result<(), PlatformError> {
    os::fill_random(buf)
}

pub fn write_private_file(path: &std::path::Path, contents: &[u8]) -> Result<(), PlatformError> {
    os::write_private_file(path, contents)
}

/// Resolves when the service manager asks the tray to stop (SIGTERM on Unix, Ctrl-C everywhere).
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
