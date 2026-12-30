#![forbid(unsafe_code)]

//! Portable cross-OS platform adapters shared by `platform-{linux,macos,windows}`, `apps/cli`,
//! and `apps/mcp`: `interprocess 2.4.11` local IPC, `sysinfo 0.40` process inspection,
//! `etcetera` per-user directories, an opt-in plain-file secret store, the honest no-sandbox
//! fallback, headless desktop stand-ins, and the composed [`HeadlessPlatform`].
//!
//! Zero target-OS conditionals: every item here compiles and behaves the same on Linux, macOS,
//! and Windows.

pub mod caps;
pub mod daemon_env;
pub mod desktop;
pub mod entropy;
pub mod fs;
pub mod inspector;
pub mod ipc;
pub mod paths;
pub mod sandbox;
pub mod secrets;

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use agentchat_brand::Brand;
use agentchat_platform_api::{
    AppPaths as _, DaemonPlatform, LocalIpc, Os, PlatformCapabilities, PlatformError, PrivateFs,
    ReceivedFiles, ShellPlatform,
};

pub use crate::caps::headless_capabilities;
pub use crate::daemon_env::clean_daemon_env;
pub use crate::desktop::{
    BrowserSurfaceLauncher, HeadlessLifecycle, NoPanel, NoPresence, UnsupportedNotifier,
    UnsupportedTray,
};
pub use crate::entropy::{fill_random, random_32, to_hex};
pub use crate::fs::{PortablePrivateFs, PortableReceivedFiles, validate_safe_file_path};
pub use crate::inspector::SysinfoInspector;
pub use crate::ipc::{HardenedPortableIpc, PathHook, PortableIpc, current_user_id};
pub use crate::paths::{ENDPOINT_FILE, PortablePaths, discover_endpoint, host_profile_pin_at};
pub use crate::sandbox::NoSandbox;
pub use crate::secrets::{FileSecretStore, PrivateFileWriter};

/// A complete, headless-functional platform built only from portable parts (with optional
/// OS-injected filesystem permission hooks).
#[derive(Clone)]
pub struct HeadlessPlatform {
    caps: PlatformCapabilities,
    paths: PortablePaths,
    secret_writer: Option<PrivateFileWriter>,
    ipc_prepare_dir: Option<PathHook>,
    ipc_harden_socket: Option<PathHook>,
    private_fs: Option<Arc<dyn PrivateFs>>,
    received_files: Option<Arc<dyn ReceivedFiles>>,
}

impl fmt::Debug for HeadlessPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeadlessPlatform")
            .field("caps", &self.caps)
            .field("paths", &self.paths)
            .field("has_secret_writer", &self.secret_writer.is_some())
            .field("has_ipc_hooks", &self.ipc_prepare_dir.is_some())
            .field("has_private_fs", &self.private_fs.is_some())
            .field("has_received_files", &self.received_files.is_some())
            .finish()
    }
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
        Self {
            caps,
            paths,
            secret_writer: None,
            ipc_prepare_dir: None,
            ipc_harden_socket: None,
            private_fs: None,
            received_files: None,
        }
    }

    /// Configures an OS-specific owner-only writer for [`FileSecretStore`].
    #[must_use]
    pub fn with_secret_writer(mut self, writer: PrivateFileWriter) -> Self {
        self.secret_writer = Some(writer);
        self
    }

    /// Configures OS-specific directory/socket permission hooks for local IPC.
    #[must_use]
    pub fn with_ipc_hooks(mut self, prepare_dir: PathHook, harden_socket: PathHook) -> Self {
        self.ipc_prepare_dir = Some(prepare_dir);
        self.ipc_harden_socket = Some(harden_socket);
        self
    }

    /// Installs an OS-specific [`PrivateFs`] implementation.
    #[must_use]
    pub fn with_private_fs(mut self, fs: Arc<dyn PrivateFs>) -> Self {
        self.private_fs = Some(fs);
        self
    }

    /// Installs an OS-specific [`ReceivedFiles`] implementation.
    #[must_use]
    pub fn with_received_files(mut self, files: Arc<dyn ReceivedFiles>) -> Self {
        self.received_files = Some(files);
        self
    }

    #[must_use]
    pub fn caps(&self) -> &PlatformCapabilities {
        &self.caps
    }

    #[must_use]
    pub fn paths(&self) -> &PortablePaths {
        &self.paths
    }

    fn ipc(&self) -> Arc<dyn LocalIpc> {
        if self.ipc_prepare_dir.is_some() || self.ipc_harden_socket.is_some() {
            Arc::new(HardenedPortableIpc::new(
                self.ipc_prepare_dir.clone(),
                self.ipc_harden_socket.clone(),
            ))
        } else {
            Arc::new(PortableIpc)
        }
    }

    fn secret_store(&self) -> Arc<FileSecretStore> {
        let dir = self.paths.state_dir().join("secrets");
        match &self.secret_writer {
            Some(writer) => Arc::new(FileSecretStore::with_private_writer(
                dir,
                Arc::clone(writer),
            )),
            None => Arc::new(FileSecretStore::new(dir)),
        }
    }

    #[must_use]
    pub fn daemon(&self) -> DaemonPlatform {
        DaemonPlatform {
            caps: self.caps.clone(),
            paths: Arc::new(self.paths.clone()),
            ipc: self.ipc(),
            secrets: self.secret_store(),
            processes: Arc::new(SysinfoInspector::new()),
            sandbox: Arc::new(NoSandbox),
            lifecycle: Arc::new(HeadlessLifecycle),
            presence: Arc::new(NoPresence),
            fs: self
                .private_fs
                .clone()
                .unwrap_or_else(|| Arc::new(PortablePrivateFs)),
            files: self
                .received_files
                .clone()
                .unwrap_or_else(|| Arc::new(PortableReceivedFiles)),
        }
    }

    #[must_use]
    pub fn shell(&self) -> ShellPlatform {
        ShellPlatform {
            caps: self.caps.clone(),
            paths: Arc::new(self.paths.clone()),
            ipc: self.ipc(),
            tray: Arc::new(UnsupportedTray),
            notifier: Arc::new(UnsupportedNotifier),
            surfaces: Arc::new(BrowserSurfaceLauncher),
            lifecycle: Arc::new(HeadlessLifecycle),
            panel: Arc::new(NoPanel),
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
