#![forbid(unsafe_code)]

//! Portable cross-OS platform adapters shared by `platform-{linux,macos,windows}`, `apps/cli`,
//! and `apps/mcp`: `interprocess 2.4.11` local IPC, `sysinfo 0.40` process inspection,
//! `etcetera` per-user directories, an opt-in plain-file secret store, the honest no-sandbox
//! fallback, headless desktop stand-ins, and the composed [`HeadlessPlatform`].
//!
//! Zero target-OS conditionals: every item here compiles and behaves the same on Linux, macOS,
//! and Windows.

pub mod caps;
pub mod desktop;
pub mod entropy;
pub mod inspector;
pub mod ipc;
pub mod paths;
pub mod sandbox;
pub mod secrets;

use std::path::Path;
use std::sync::Arc;

use agentchat_brand::Brand;
use agentchat_platform_api::{
    AppPaths as _, DaemonPlatform, Os, PlatformCapabilities, PlatformError, ShellPlatform,
};

pub use crate::caps::headless_capabilities;
pub use crate::desktop::{
    BrowserSurfaceLauncher, HeadlessLifecycle, NoPresence, UnsupportedNotifier, UnsupportedTray,
};
pub use crate::entropy::{fill_random, random_32, to_hex};
pub use crate::inspector::SysinfoInspector;
pub use crate::ipc::PortableIpc;
pub use crate::paths::{ENDPOINT_FILE, PortablePaths, discover_endpoint};
pub use crate::sandbox::NoSandbox;
pub use crate::secrets::FileSecretStore;

/// A complete, headless-functional platform built only from portable parts.
#[derive(Clone, Debug)]
pub struct HeadlessPlatform {
    caps: PlatformCapabilities,
    paths: PortablePaths,
}

impl HeadlessPlatform {
    /// Real per-user directories for `brand`, with `os`'s capability flags.
    ///
    /// # Errors
    /// Fails when the home directory cannot be determined.
    pub fn new(brand: &Brand, os: Os) -> Result<Self, PlatformError> {
        Ok(Self::from_parts(
            headless_capabilities(os),
            PortablePaths::for_brand(brand)?,
        ))
    }

    /// Everything under `root` (tests and fixture servers).
    #[must_use]
    pub fn rooted(os: Os, root: &Path) -> Self {
        Self::from_parts(headless_capabilities(os), PortablePaths::rooted(root))
    }

    #[must_use]
    pub fn from_parts(caps: PlatformCapabilities, paths: PortablePaths) -> Self {
        Self { caps, paths }
    }

    #[must_use]
    pub fn caps(&self) -> &PlatformCapabilities {
        &self.caps
    }

    #[must_use]
    pub fn paths(&self) -> &PortablePaths {
        &self.paths
    }

    #[must_use]
    pub fn daemon(&self) -> DaemonPlatform {
        DaemonPlatform {
            caps: self.caps.clone(),
            paths: Arc::new(self.paths.clone()),
            ipc: Arc::new(PortableIpc),
            secrets: Arc::new(FileSecretStore::new(self.paths.state_dir().join("secrets"))),
            processes: Arc::new(SysinfoInspector::new()),
            sandbox: Arc::new(NoSandbox),
            lifecycle: Arc::new(HeadlessLifecycle),
            presence: Arc::new(NoPresence),
        }
    }

    #[must_use]
    pub fn shell(&self) -> ShellPlatform {
        ShellPlatform {
            caps: self.caps.clone(),
            paths: Arc::new(self.paths.clone()),
            ipc: Arc::new(PortableIpc),
            tray: Arc::new(UnsupportedTray),
            notifier: Arc::new(UnsupportedNotifier),
            surfaces: Arc::new(BrowserSurfaceLauncher),
            lifecycle: Arc::new(HeadlessLifecycle),
        }
    }
}

/// Headless daemon bundle for `os` with real per-user directories.
///
/// # Errors
/// Fails when the home directory cannot be determined.
pub fn headless_daemon_platform(brand: &Brand, os: Os) -> Result<DaemonPlatform, PlatformError> {
    Ok(HeadlessPlatform::new(brand, os)?.daemon())
}

/// Headless shell bundle for `os` with real per-user directories.
///
/// # Errors
/// Fails when the home directory cannot be determined.
pub fn headless_shell_platform(brand: &Brand, os: Os) -> Result<ShellPlatform, PlatformError> {
    Ok(HeadlessPlatform::new(brand, os)?.shell())
}
