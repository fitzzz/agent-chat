#![forbid(unsafe_code)]

//! WP-5 portable cross-OS platform adapters (`interprocess 2.4.11`, `sysinfo 0.40`, `etcetera 0.11`,
//! `FileSecretStore`, `NoSandbox`, `HeadlessPlatform`) shared by `platform-{linux,macos,windows}`,
//! `apps/cli`, and `apps/mcp`.

use agentchat_brand::Brand;
use agentchat_platform_api::{DaemonPlatform, Os, PlatformError, ShellPlatform};

pub fn headless_daemon_platform(_brand: &Brand, _os: Os) -> Result<DaemonPlatform, PlatformError> {
    Err(PlatformError::NotImplemented("WP-5"))
}

pub fn headless_shell_platform(_brand: &Brand, _os: Os) -> Result<ShellPlatform, PlatformError> {
    Err(PlatformError::NotImplemented("WP-5"))
}
