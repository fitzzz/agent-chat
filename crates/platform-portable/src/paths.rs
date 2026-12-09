//! Per-user application directories (`etcetera`), with an optional endpoint override for OSes
//! whose socket naming differs from `runtime_dir/daemon.sock`.

use std::path::{Path, PathBuf};

use agentchat_brand::Brand;
use agentchat_platform_api::{AppPaths, PlatformError};
use etcetera::app_strategy::{AppStrategy as _, AppStrategyArgs, choose_app_strategy};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortablePaths {
    config: PathBuf,
    data: PathBuf,
    state: PathBuf,
    cache: PathBuf,
    runtime: PathBuf,
    socket_name: Option<String>,
}

impl PortablePaths {
    /// Native per-user directories for `brand` (XDG on Linux, Apple and Windows conventions
    /// elsewhere). Platforms without a runtime directory use `state_dir/run`.
    ///
    /// # Errors
    /// Fails when the home directory cannot be determined.
    pub fn for_brand(brand: &Brand) -> Result<Self, PlatformError> {
        let (tld, author) = brand
            .reverse_dns
            .split_once('.')
            .unwrap_or(("dev", brand.slug));
        let strategy = choose_app_strategy(AppStrategyArgs {
            top_level_domain: tld.to_string(),
            author: author.to_string(),
            app_name: brand.product_name.to_string(),
        })
        .map_err(|e| PlatformError::NotFound(format!("home directory: {e}")))?;
        let data = strategy.data_dir();
        let state = strategy.state_dir().unwrap_or_else(|| data.join("state"));
        let runtime = strategy.runtime_dir().unwrap_or_else(|| state.join("run"));
        Ok(Self {
            config: strategy.config_dir(),
            data,
            cache: strategy.cache_dir(),
            state,
            runtime,
            socket_name: None,
        })
    }

    /// Every directory under one root (tests, portable installs, `serve-fixtures`).
    #[must_use]
    pub fn rooted(root: &Path) -> Self {
        Self {
            config: root.join("config"),
            data: root.join("data"),
            state: root.join("state"),
            cache: root.join("cache"),
            runtime: root.join("run"),
            socket_name: None,
        }
    }

    /// Replaces the runtime directory (for example a per-user `0700` directory on Unix).
    #[must_use]
    pub fn with_runtime_dir(mut self, runtime: PathBuf) -> Self {
        self.runtime = runtime;
        self
    }

    /// Replaces the daemon endpoint name (macOS short socket path, Windows pipe name).
    #[must_use]
    pub fn with_socket_name(mut self, name: impl Into<String>) -> Self {
        self.socket_name = Some(name.into());
        self
    }
}

impl AppPaths for PortablePaths {
    fn config_dir(&self) -> PathBuf {
        self.config.clone()
    }
    fn data_dir(&self) -> PathBuf {
        self.data.clone()
    }
    fn state_dir(&self) -> PathBuf {
        self.state.clone()
    }
    fn cache_dir(&self) -> PathBuf {
        self.cache.clone()
    }
    fn runtime_dir(&self) -> PathBuf {
        self.runtime.clone()
    }
    fn daemon_socket_name(&self) -> String {
        self.socket_name.clone().unwrap_or_else(|| {
            self.runtime
                .join("daemon.sock")
                .to_string_lossy()
                .into_owned()
        })
    }
}

/// File in `state_dir` where `agentchatd` records the endpoint it listens on, so OS-agnostic
/// clients (`agentchat`, `agentchat-mcp`) never compute OS-specific socket or pipe names.
pub const ENDPOINT_FILE: &str = "daemon.endpoint";

/// The daemon endpoint a client should dial: an explicit override, else the endpoint recorded by
/// the running daemon, else the platform default.
#[must_use]
pub fn discover_endpoint(paths: &dyn AppPaths, explicit: Option<&str>) -> String {
    if let Some(e) = explicit.map(str::trim).filter(|e| !e.is_empty()) {
        return e.to_string();
    }
    std::fs::read_to_string(paths.state_dir().join(ENDPOINT_FILE))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains('\n'))
        .unwrap_or_else(|| paths.daemon_socket_name())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_discovery_order() {
        let dir = tempfile::tempdir().unwrap();
        let p = PortablePaths::rooted(dir.path());
        assert_eq!(discover_endpoint(&p, None), p.daemon_socket_name());
        std::fs::create_dir_all(p.state_dir()).unwrap();
        std::fs::write(p.state_dir().join(ENDPOINT_FILE), "/run/x/daemon.sock\n").unwrap();
        assert_eq!(discover_endpoint(&p, None), "/run/x/daemon.sock");
        assert_eq!(discover_endpoint(&p, Some("custom")), "custom");
        assert_eq!(discover_endpoint(&p, Some("  ")), "/run/x/daemon.sock");
    }

    #[test]
    fn rooted_layout_and_override() {
        let p = PortablePaths::rooted(Path::new("/r"));
        assert_eq!(p.state_dir(), PathBuf::from("/r/state"));
        assert!(p.daemon_socket_name().ends_with("daemon.sock"));
        let p = p.with_socket_name("pipe-name");
        assert_eq!(p.daemon_socket_name(), "pipe-name");
    }

    #[test]
    fn brand_paths_resolve() {
        let p = PortablePaths::for_brand(&Brand::CURRENT).unwrap();
        assert!(p.config_dir().to_string_lossy().contains("agent-chat"));
    }
}
