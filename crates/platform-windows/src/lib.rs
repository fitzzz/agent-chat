#![forbid(unsafe_code)]

//! First-class Windows peer platform crate.
//!
//! v1 is compile-checked and headless-functional: it composes `platform-portable` (named pipes
//! through `interprocess`) and contains zero target-OS conditionals. What makes it Windows-specific
//! is data:
//! - the daemon endpoint is the per-user named pipe `\\.\pipe\agent-chat-<user>`;
//! - `requires_daemon_claude_hold = true`: Claude Code's messaging pipe needs a token the daemon
//!   holds, so connectors never ring it tokenless;
//! - `supports_codex_control_socket = false`: native Windows Codex has no control socket.
//!
//! Post-v1 native hooks (see `packaging/windows/README.md`): user-SID DACL +
//! `PIPE_REJECT_REMOTE_CLIENTS`, DPAPI keyring store, per-user logon task (never a Session 0
//! service), `Shell_NotifyIcon`, WinRT toasts, WSL2 subordinate bridge.

pub mod fs;

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_brand::Brand;
use agentchat_platform_api::{
    DaemonPlatform, Os, PlatformCapabilities, PlatformError, ShellPlatform,
};
use agentchat_platform_portable::{HeadlessPlatform, PortablePaths, headless_capabilities};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Named-pipe namespace prefix.
pub const PIPE_PREFIX: &str = r"\\.\pipe\";
/// Windows named pipe names are limited to 256 characters.
pub const MAX_PIPE_NAME: usize = 256;

/// Windows capability flags.
#[must_use]
pub fn capabilities() -> PlatformCapabilities {
    headless_capabilities(Os::Windows)
}

/// `\\.\pipe\<product>-<user>`, with the user name reduced to `[A-Za-z0-9_-]` (max 64 chars).
#[must_use]
pub fn pipe_name(brand: &Brand, user: Option<&str>) -> String {
    let clean: String = user
        .unwrap_or("user")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    let clean = if clean.is_empty() {
        "user".to_string()
    } else {
        clean
    };
    format!("{PIPE_PREFIX}{}-{clean}", brand.product_name)
}

/// The composed Windows platform (portable parts plus Windows naming and flags).
///
/// # Errors
/// Fails when the user profile directory cannot be determined.
pub fn platform(brand: &Brand) -> Result<HeadlessPlatform, PlatformError> {
    let user = std::env::var("USERNAME").ok();
    let paths =
        PortablePaths::for_brand(brand)?.with_socket_name(pipe_name(brand, user.as_deref()));
    Ok(HeadlessPlatform::from_parts(capabilities(), paths)
        .with_secret_writer(Arc::new(write_private_file))
        .with_private_fs(Arc::new(fs::WindowsPrivateFs))
        .with_received_files(Arc::new(fs::WindowsReceivedFiles)))
}

/// # Errors
/// Fails when the user profile directory cannot be determined.
pub fn daemon_platform(brand: &Brand) -> Result<DaemonPlatform, PlatformError> {
    Ok(platform(brand)?.daemon())
}

/// # Errors
/// Fails when the user profile directory cannot be determined.
pub fn shell_platform(brand: &Brand) -> Result<ShellPlatform, PlatformError> {
    let mut shell = platform(brand)?.shell();
    // No native panel on Windows yet: holds use notifications and the web portal.
    shell.panel = Arc::new(agentchat_platform_portable::NoPanel);
    Ok(shell)
}

/// Fills `buf` from the OS CSPRNG (`ProcessPrng` via `getrandom`).
///
/// # Errors
/// Returns `Unsupported` if the OS source is unavailable.
pub fn fill_random(buf: &mut [u8]) -> Result<(), PlatformError> {
    agentchat_platform_portable::fill_random(buf)
}

fn unique_tmp_path(path: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let stem = path
        .file_name()
        .map_or_else(|| "file".to_string(), |n| n.to_string_lossy().into_owned());
    let name = format!(".{stem}.tmp.{}.{seq}", std::process::id());
    match path.parent() {
        Some(parent) => parent.join(name),
        None => PathBuf::from(name),
    }
}

/// Atomically writes a runtime or secret file inside the per-user profile (inherits the profile's
/// user-only ACL on Windows, and enforces `0700`/`0600` when exercised on Unix).
///
/// # Errors
/// Propagates I/O failures.
pub fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent() {
        #[cfg(unix)]
        {
            use std::fs::{DirBuilder, Permissions};
            use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| PlatformError::Io(e.to_string()))?;
            std::fs::set_permissions(parent, Permissions::from_mode(0o700))
                .map_err(|e| PlatformError::Io(e.to_string()))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir_all(parent).map_err(|e| PlatformError::Io(e.to_string()))?;
        }
    }
    let tmp = unique_tmp_path(path);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| PlatformError::Io(e.to_string()))?;
    if let Err(e) = file.write_all(contents).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(PlatformError::Io(e.to_string()));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(PlatformError::Io(e.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use agentchat_platform_api::AppPaths as _;

    use super::*;

    #[test]
    fn windows_capability_contract() {
        let caps = capabilities();
        assert_eq!(caps.os, Os::Windows);
        assert!(caps.requires_daemon_claude_hold);
        assert!(!caps.supports_codex_control_socket);
        assert_eq!(caps.max_local_socket_path_bytes, MAX_PIPE_NAME);
    }

    #[test]
    fn pipe_names_are_per_user_and_sanitized() {
        let name = pipe_name(&Brand::CURRENT, Some("Alice Smith\\evil"));
        assert_eq!(name, r"\\.\pipe\agent-chat-Alice_Smith_evil");
        assert_eq!(
            pipe_name(&Brand::CURRENT, None),
            r"\\.\pipe\agent-chat-user"
        );
        assert_eq!(
            pipe_name(&Brand::CURRENT, Some("")),
            r"\\.\pipe\agent-chat-user"
        );
        assert!(pipe_name(&Brand::CURRENT, Some(&"x".repeat(500))).len() <= MAX_PIPE_NAME);
    }

    #[test]
    fn real_platform_uses_pipe_endpoint() {
        let p = platform(&Brand::CURRENT).unwrap();
        assert!(p.paths().daemon_socket_name().starts_with(PIPE_PREFIX));
        assert!(daemon_platform(&Brand::CURRENT).is_ok());
        assert!(shell_platform(&Brand::CURRENT).is_ok());
    }
}
