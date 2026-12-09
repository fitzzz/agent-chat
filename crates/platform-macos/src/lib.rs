#![forbid(unsafe_code)]

//! First-class macOS peer platform crate.
//!
//! v1 is compile-checked and headless-functional: it composes `platform-portable` and contains
//! zero target-OS conditionals, so it builds and passes `platform_api::conformance` on every CI
//! host. What makes it macOS-specific is data, not cfg blocks:
//! - the daemon endpoint is a short `/tmp/ac-<user>/d.sock` path, because Darwin's `sun_path`
//!   holds only 104 bytes and per-user Library paths routinely exceed that;
//! - capability flags: no daemon-held Claude token, Codex control socket supported.
//!
//! Post-v1 native hooks (see `packaging/macos/README.md`): `NSStatusItem` tray,
//! `UNUserNotificationCenter`, Keychain secret store, `SMAppService` login item, `LOCAL_PEERCRED`,
//! Touch ID user presence.

use agentchat_brand::Brand;
use agentchat_platform_api::{
    DaemonPlatform, Os, PlatformCapabilities, PlatformError, ShellPlatform,
};
use agentchat_platform_portable::{HeadlessPlatform, PortablePaths, headless_capabilities};

/// Darwin `sockaddr_un.sun_path` capacity (including the trailing NUL).
pub const SUN_PATH_MAX: usize = 104;
/// Budget we hold ourselves to, leaving generous headroom under [`SUN_PATH_MAX`].
pub const SOCKET_PATH_BUDGET: usize = 64;

/// macOS capability flags.
#[must_use]
pub fn capabilities() -> PlatformCapabilities {
    headless_capabilities(Os::Macos)
}

/// Short per-user tag for socket directories: the sanitized user name, else a stable hash of the
/// home directory. Always 1..=16 ASCII alphanumerics.
#[must_use]
pub fn user_tag(user: Option<&str>, home: &str) -> String {
    let clean: String = user
        .unwrap_or_default()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(16)
        .collect();
    if clean.is_empty() {
        // FNV-1a: stable, dependency-free, and only used to keep users apart.
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in home.bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("{hash:016x}")
    } else {
        clean
    }
}

/// The daemon endpoint: `/tmp/ac-<tag>/d.sock` (at most 32 bytes).
#[must_use]
pub fn socket_path(tag: &str) -> String {
    format!("/tmp/ac-{tag}/d.sock")
}

fn current_user_tag(paths: &PortablePaths) -> String {
    use agentchat_platform_api::AppPaths as _;
    let user = std::env::var("USER").ok();
    user_tag(user.as_deref(), &paths.data_dir().to_string_lossy())
}

/// The composed macOS platform (portable parts plus macOS naming and flags).
///
/// # Errors
/// Fails when the home directory cannot be determined.
pub fn platform(brand: &Brand) -> Result<HeadlessPlatform, PlatformError> {
    let paths = PortablePaths::for_brand(brand)?;
    let tag = current_user_tag(&paths);
    let paths = paths.with_socket_name(socket_path(&tag));
    Ok(HeadlessPlatform::from_parts(capabilities(), paths))
}

/// # Errors
/// Fails when the home directory cannot be determined.
pub fn daemon_platform(brand: &Brand) -> Result<DaemonPlatform, PlatformError> {
    Ok(platform(brand)?.daemon())
}

/// # Errors
/// Fails when the home directory cannot be determined.
pub fn shell_platform(brand: &Brand) -> Result<ShellPlatform, PlatformError> {
    Ok(platform(brand)?.shell())
}

/// Fills `buf` from the OS CSPRNG.
///
/// # Errors
/// Returns `Unsupported` if the OS source is unavailable.
pub fn fill_random(buf: &mut [u8]) -> Result<(), PlatformError> {
    agentchat_platform_portable::fill_random(buf)
}

/// Writes a private runtime file. v1 relies on the per-user directory; post-v1 sets `0600`
/// through the native layer.
///
/// # Errors
/// Propagates I/O failures.
pub fn write_private_file(path: &std::path::Path, contents: &[u8]) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| PlatformError::Io(e.to_string()))?;
    }
    std::fs::write(path, contents).map_err(|e| PlatformError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use agentchat_platform_api::AppPaths as _;

    use super::*;

    #[test]
    fn socket_path_fits_darwin_sun_path_with_headroom() {
        for (user, home) in [
            (Some("alice"), "/Users/alice"),
            (Some("a.very-long_user.name.with.dots.and.more"), "/Users/x"),
            (
                None,
                "/Users/someone/with/a/very/long/home/directory/path/that/keeps/going",
            ),
            (Some("ü-ñ"), "/Users/unicode"),
        ] {
            let path = socket_path(&user_tag(user, home));
            assert!(
                path.len() <= SOCKET_PATH_BUDGET,
                "{path} is {} bytes",
                path.len()
            );
            assert!(path.len() < SUN_PATH_MAX);
            assert!(path.is_ascii());
        }
    }

    #[test]
    fn real_platform_uses_short_socket_and_mac_flags() {
        let p = platform(&Brand::CURRENT).unwrap();
        let socket = p.paths().daemon_socket_name();
        assert!(socket.len() <= SOCKET_PATH_BUDGET, "{socket}");
        assert!(socket.starts_with("/tmp/ac-"));
        let caps = p.caps();
        assert_eq!(caps.os, Os::Macos);
        assert_eq!(caps.max_local_socket_path_bytes, SUN_PATH_MAX);
        assert!(!caps.requires_daemon_claude_hold);
        assert!(caps.supports_codex_control_socket);
        assert!(daemon_platform(&Brand::CURRENT).is_ok());
        assert!(shell_platform(&Brand::CURRENT).is_ok());
    }

    #[test]
    fn distinct_users_get_distinct_sockets() {
        assert_ne!(user_tag(Some("alice"), "/a"), user_tag(Some("bob"), "/b"));
        assert_ne!(user_tag(None, "/Users/a"), user_tag(None, "/Users/b"));
    }
}
