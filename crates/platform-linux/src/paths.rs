//! Linux directories: XDG base directories plus a private runtime directory under
//! `$XDG_RUNTIME_DIR` (falling back to `/tmp/<product>-<uid>`).

use std::path::PathBuf;

use agentchat_brand::Brand;
use agentchat_platform_api::{AppPaths as _, PlatformError, RuntimeProfile};
use agentchat_platform_portable::PortablePaths;
use agentchat_platform_portable::caps::LINUX_MAX_SOCKET_PATH;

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

/// Appends `suffix` (if any) to the runtime directory of a relocated or profiled instance, falling
/// back to `/tmp` when the socket path would not fit `sun_path`.
fn instance_runtime_dir(
    brand: &Brand,
    base: PathBuf,
    suffix: Option<&str>,
    uid: Option<u32>,
) -> PathBuf {
    let with_suffix = |dir: PathBuf| {
        let mut name = dir.into_os_string();
        name.push(suffix.unwrap_or_default());
        PathBuf::from(name)
    };
    let dir = with_suffix(base);
    if dir.join("daemon.sock").as_os_str().len() < LINUX_MAX_SOCKET_PATH {
        dir
    } else {
        with_suffix(runtime_dir(brand, None, uid))
    }
}

/// Adjusts `paths` for a detected runtime profile: a managed container's native cache directory
/// is not durable, so caches live beside the state there. `Standard` is returned unchanged.
#[must_use]
pub fn for_runtime_profile(paths: PortablePaths, profile: RuntimeProfile) -> PortablePaths {
    match profile {
        RuntimeProfile::Standard => paths,
        RuntimeProfile::Grokbot => {
            let cache = paths.state_dir().join("cache");
            paths.with_cache_dir(cache)
        }
    }
}

/// XDG paths for `brand` with the private runtime directory.
///
/// # Errors
/// Fails when the home directory cannot be determined.
pub fn linux_paths(brand: &Brand) -> Result<PortablePaths, PlatformError> {
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    let paths = PortablePaths::for_brand(brand)?;
    let uid = current_euid();
    let runtime = instance_runtime_dir(
        brand,
        runtime_dir(brand, xdg.as_deref(), uid),
        paths.instance_suffix(),
        uid,
    );
    Ok(paths.with_runtime_dir(runtime))
}

#[cfg(test)]
mod tests {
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
    fn instance_runtime_dir_is_distinct_and_always_fits_sun_path() {
        let brand = &Brand::CURRENT;
        let base = runtime_dir(brand, Some("/run/user/1000"), Some(1000));
        assert_eq!(
            instance_runtime_dir(brand, base.clone(), None, Some(1000)),
            base
        );
        assert_eq!(
            instance_runtime_dir(brand, base, Some("-p-work"), Some(1000)),
            PathBuf::from("/run/user/1000/agent-chat-p-work")
        );
        let slug = "a".repeat(32);
        let long = PathBuf::from(format!("/run/{}/agent-chat", "x".repeat(80)));
        assert_eq!(
            instance_runtime_dir(brand, long.clone(), None, Some(1000)),
            PathBuf::from("/tmp/agent-chat-1000"),
            "the default instance must fit too"
        );
        let dir = instance_runtime_dir(
            brand,
            long,
            Some(&format!("-p-{slug}.h-0123abcd")),
            Some(u32::MAX),
        );
        assert!(dir.starts_with("/tmp"));
        assert!(dir.join("daemon.sock").as_os_str().len() < 108);
    }

    #[test]
    fn only_the_managed_container_moves_its_cache() {
        let paths = PortablePaths::rooted(std::path::Path::new("/r"));
        assert_eq!(
            for_runtime_profile(paths.clone(), RuntimeProfile::Standard),
            paths
        );
        assert_eq!(
            for_runtime_profile(paths, RuntimeProfile::Grokbot).cache_dir(),
            PathBuf::from("/r/state/cache")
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
