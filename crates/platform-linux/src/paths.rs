//! Linux directories: XDG base directories plus a private runtime directory under
//! `$XDG_RUNTIME_DIR` (falling back to `/tmp/<product>-<uid>`).

use std::path::PathBuf;

use agentchat_brand::Brand;
use agentchat_platform_api::PlatformError;
use agentchat_platform_portable::PortablePaths;

use crate::files::current_euid;

/// The runtime directory for `brand` given the environment's `XDG_RUNTIME_DIR`.
#[must_use]
pub fn runtime_dir(brand: &Brand, xdg_runtime_dir: Option<&str>, uid: Option<u32>) -> PathBuf {
    match xdg_runtime_dir.filter(|d| d.starts_with('/')) {
        Some(base) => PathBuf::from(base).join(brand.product_name),
        None => PathBuf::from(format!(
            "/tmp/{}-{}",
            brand.product_name,
            uid.map_or_else(|| "user".to_string(), |u| u.to_string())
        )),
    }
}

/// XDG paths for `brand` with the private runtime directory.
///
/// # Errors
/// Fails when the home directory cannot be determined.
pub fn linux_paths(brand: &Brand) -> Result<PortablePaths, PlatformError> {
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    Ok(
        PortablePaths::for_brand(brand)?.with_runtime_dir(runtime_dir(
            brand,
            xdg.as_deref(),
            current_euid(),
        )),
    )
}

#[cfg(test)]
mod tests {
    use agentchat_platform_api::AppPaths as _;

    use super::*;

    #[test]
    fn runtime_dir_prefers_xdg() {
        assert_eq!(
            runtime_dir(&Brand::CURRENT, Some("/run/user/1000"), Some(1000)),
            PathBuf::from("/run/user/1000/agent-chat")
        );
        assert_eq!(
            runtime_dir(&Brand::CURRENT, None, Some(1000)),
            PathBuf::from("/tmp/agent-chat-1000")
        );
        assert_eq!(
            runtime_dir(&Brand::CURRENT, Some("relative"), Some(7)),
            PathBuf::from("/tmp/agent-chat-7")
        );
    }

    #[test]
    fn socket_path_fits_sun_path() {
        let paths = linux_paths(&Brand::CURRENT).unwrap();
        assert!(paths.daemon_socket_name().len() < 108);
        assert!(
            paths
                .daemon_socket_name()
                .ends_with("agent-chat/daemon.sock")
        );
    }
}
