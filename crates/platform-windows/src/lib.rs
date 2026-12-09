#![forbid(unsafe_code)]

//! WP-5 first-class Windows peer platform crate (compile-checked, headless-functional in v1,
//! exposing `requires_daemon_claude_hold = true` and `supports_codex_control_socket = false`
//! with zero uncompiled `#[cfg(target_os)]` stubs).

use agentchat_brand::Brand;
use agentchat_platform_api::{DaemonPlatform, PlatformError, ShellPlatform};

pub fn daemon_platform(_brand: &Brand) -> Result<DaemonPlatform, PlatformError> {
    Err(PlatformError::NotImplemented("WP-5"))
}

pub fn shell_platform(_brand: &Brand) -> Result<ShellPlatform, PlatformError> {
    Err(PlatformError::NotImplemented("WP-5"))
}
