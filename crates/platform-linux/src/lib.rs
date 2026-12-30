#![forbid(unsafe_code)]

//! Omarchy Linux v1 platform.
//!
//! Always compiled (no optional dependencies): `0700`/`0600` Unix-socket IPC with `SO_PEERCRED`,
//! the `/proc` inspector, `bwrap` sandbox, `systemd --user` lifecycle with linger, `pkcheck`
//! presence, the surface launcher (web via `xdg-open`; never a terminal for approvals),
//! private-file helpers, tray icon assets, and the pure panel render model (`panel::model`).
//!
//! Feature `daemon`: Secret Service keychain (native async `secret-service` on `zbus 5`).
//! Feature `desktop`: `ksni` StatusNotifierItem tray, the `zbus 5` notification client, and the
//! GTK4 + `gtk4-layer-shell` desktop panel (`panel::GtkPanelHost`).
//! `agentchatd` enables only `daemon` (zero tray or GTK crates); `agentchat-tray` enables `desktop`.

pub mod command;
pub mod files;
pub mod icons;
pub mod launcher;
pub mod lifecycle;
pub mod markup;
#[cfg(feature = "desktop")]
pub mod notifier;
pub mod panel;
pub mod paths;
pub mod presence;
pub mod procfs;
pub mod runtime;
pub mod sandbox;
#[cfg(feature = "daemon")]
pub mod secrets;
#[cfg(feature = "desktop")]
pub mod tray;
pub mod uds;

use std::path::PathBuf;
use std::sync::Arc;

use agentchat_brand::Brand;
use agentchat_platform_api::{
    AppPaths as _, DaemonPlatform, Os, PlatformCapabilities, PlatformError, RuntimeProfile,
    SecretStore, ShellPlatform,
};
use agentchat_platform_portable::{FileSecretStore, PortablePaths, headless_capabilities};

use crate::command::{CommandRunner, SystemRunner};
use crate::launcher::{TerminalLauncher, default_terminals};
use crate::lifecycle::SystemdLifecycle;
use crate::presence::PkcheckPresence;
use crate::procfs::ProcInspector;
use crate::sandbox::BwrapSandbox;
use crate::uds::UdsIpc;

pub use crate::files::{fill_random, write_private_file};

/// Where daemon secrets live.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretBackend {
    /// Secret Service keychain (requires the `daemon` feature).
    Keyring,
    /// Explicit opt-in plain files (headless SSH boxes); always reported as a warning.
    File(PathBuf),
    /// Audited owner-only files in a managed single-user container, which has no keychain.
    ManagedContainerFile(PathBuf),
}

/// Picks the secret backend. `requested` is the explicit `<PREFIX>SECRET_STORE` choice.
/// Managed containers store their vault in `data_dir` beside `agentchat.db` so an ephemeral
/// `XDG_STATE_HOME` cannot orphan the encrypted database.
fn select_secret_backend(
    profile: RuntimeProfile,
    requested: Option<&str>,
    has_keyring: bool,
    standard_dir: PathBuf,
    managed_dir: PathBuf,
) -> SecretBackend {
    match (profile, requested) {
        (RuntimeProfile::Grokbot, Some("keyring")) if has_keyring => SecretBackend::Keyring,
        (RuntimeProfile::Grokbot, _) => SecretBackend::ManagedContainerFile(managed_dir),
        (RuntimeProfile::Standard, Some("file")) => SecretBackend::File(standard_dir),
        (RuntimeProfile::Standard, _) if has_keyring => SecretBackend::Keyring,
        (RuntimeProfile::Standard, _) => SecretBackend::File(standard_dir),
    }
}

/// Copies audited `*.secret` files from `legacy_dir` (`<state_dir>/secrets`) into `target_dir`
/// (`<data_dir>/secrets`) on first upgrade so existing Grokbot containers keep their identity,
/// database key, and tokens without re-pairing (leaving `legacy_dir` untouched for rollback).
fn migrate_legacy_managed_secrets(
    legacy_dir: &std::path::Path,
    target_dir: &std::path::Path,
) -> Result<usize, PlatformError> {
    if legacy_dir == target_dir {
        return Ok(0);
    }
    let has_target_secrets = match std::fs::symlink_metadata(target_dir) {
        Ok(meta) if meta.file_type().is_dir() => std::fs::read_dir(target_dir)
            .map_err(|e| PlatformError::Io(format!("read {}: {e}", target_dir.display())))?
            .filter_map(Result::ok)
            .any(|entry| entry.path().extension().is_some_and(|ext| ext == "secret")),
        Ok(_) => return Ok(0),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(PlatformError::Io(format!(
                "inspect {}: {e}",
                target_dir.display()
            )));
        }
    };
    if has_target_secrets {
        return Ok(0);
    }
    match std::fs::symlink_metadata(legacy_dir) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(PlatformError::Io(format!(
                "inspect {}: {e}",
                legacy_dir.display()
            )));
        }
    }
    // Never silently migrate a tampered or symlinked legacy directory.
    runtime::audit_private_secret_dir(legacy_dir)?;
    let mut pending = Vec::new();
    for entry in std::fs::read_dir(legacy_dir)
        .map_err(|e| PlatformError::Io(format!("read {}: {e}", legacy_dir.display())))?
    {
        let entry =
            entry.map_err(|e| PlatformError::Io(format!("read {}: {e}", legacy_dir.display())))?;
        let path = entry.path();
        if path.extension().is_some_and(|ext| ext == "secret") {
            let bytes = std::fs::read(&path)
                .map_err(|e| PlatformError::Io(format!("read {}: {e}", path.display())))?;
            pending.push((entry.file_name(), bytes));
        }
    }
    if pending.is_empty() {
        return Ok(0);
    }
    if matches!(
        std::fs::symlink_metadata(target_dir),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        files::ensure_private_dir(target_dir)?;
    } else {
        runtime::audit_private_secret_dir(target_dir)?;
    }
    for (file_name, bytes) in &pending {
        files::write_private_file(&target_dir.join(file_name), bytes)?;
    }
    runtime::audit_private_secret_dir(target_dir)?;
    Ok(pending.len())
}

/// Keychain service holding this instance's secrets. A relocated or profiled instance is a separate
/// device, so it must not read or overwrite the default one's keys.
#[cfg_attr(
    not(feature = "daemon"),
    allow(dead_code, reason = "only the daemon build opens the keychain")
)]
fn keyring_service_name(brand: &Brand, paths: &PortablePaths) -> String {
    format!(
        "{}{}",
        brand.reverse_dns,
        paths.instance_suffix().unwrap_or_default()
    )
}

/// The desktop environment as seen through the session's environment variables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionEnv {
    pub current_desktop: Option<String>,
    pub wayland_display: Option<String>,
    pub x11_display: Option<String>,
    pub session_bus: bool,
}

impl SessionEnv {
    #[must_use]
    pub fn from_process() -> Self {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let runtime_bus =
            var("XDG_RUNTIME_DIR").is_some_and(|d| std::path::Path::new(&d).join("bus").exists());
        Self {
            current_desktop: var("XDG_CURRENT_DESKTOP"),
            wayland_display: var("WAYLAND_DISPLAY"),
            x11_display: var("DISPLAY"),
            session_bus: var("DBUS_SESSION_BUS_ADDRESS").is_some() || runtime_bus,
        }
    }
}

/// Linux capability flags for a session environment.
#[must_use]
pub fn capabilities(env: &SessionEnv) -> PlatformCapabilities {
    let graphical = env.wayland_display.is_some() || env.x11_display.is_some();
    let desktop_features = cfg!(feature = "desktop") && env.session_bus;
    PlatformCapabilities {
        desktop: env.current_desktop.clone(),
        headless: !graphical,
        has_native_tray: desktop_features,
        has_notification_actions: desktop_features,
        ..headless_capabilities(Os::Linux)
    }
}

/// Applies `profile` to `caps`. A managed container's virtual display belongs to the agent, not
/// to a person, so it gets no tray, notification, or panel surface.
#[must_use]
pub fn with_runtime_profile(
    caps: PlatformCapabilities,
    profile: RuntimeProfile,
) -> PlatformCapabilities {
    match profile {
        RuntimeProfile::Standard => caps,
        RuntimeProfile::Grokbot => PlatformCapabilities {
            has_native_tray: false,
            has_notification_actions: false,
            runtime_profile: profile,
            ..caps
        },
    }
}

/// Builder for the Linux platform bundles.
#[derive(Clone)]
pub struct LinuxPlatform {
    brand: Brand,
    caps: PlatformCapabilities,
    paths: PortablePaths,
    secrets: SecretBackend,
    runner: Arc<dyn CommandRunner>,
    proc_root: PathBuf,
}

impl std::fmt::Debug for LinuxPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxPlatform")
            .field("caps", &self.caps)
            .field("paths", &self.paths)
            .field("secrets", &self.secrets)
            .finish_non_exhaustive()
    }
}

impl LinuxPlatform {
    /// Real XDG directories and the current session environment. Secrets use the keychain when
    /// the `daemon` feature is built, unless `<PREFIX>SECRET_STORE=file` opts into plain files.
    /// A detected managed container uses audited owner-only files instead.
    ///
    /// # Errors
    /// Fails when the home directory cannot be determined.
    pub fn new(brand: &Brand) -> Result<Self, PlatformError> {
        let paths = paths::linux_paths(brand)?;
        let profile =
            runtime::detect_runtime_profile(&runtime::probe_environment_facts(brand, &paths));
        let paths = paths::for_runtime_profile(paths, profile);
        let requested = std::env::var(brand.env_var("SECRET_STORE")).ok();
        let secrets = select_secret_backend(
            profile,
            requested.as_deref(),
            cfg!(feature = "daemon"),
            paths.state_dir().join("secrets"),
            paths.data_dir().join("secrets"),
        );
        Ok(Self {
            brand: *brand,
            caps: with_runtime_profile(capabilities(&SessionEnv::from_process()), profile),
            paths,
            secrets,
            runner: Arc::new(SystemRunner),
            proc_root: PathBuf::from("/proc"),
        })
    }

    #[must_use]
    pub fn with_paths(mut self, paths: PortablePaths) -> Self {
        self.paths = paths;
        self
    }

    #[must_use]
    pub fn with_secrets(mut self, secrets: SecretBackend) -> Self {
        self.secrets = secrets;
        self
    }

    #[must_use]
    pub fn with_capabilities(mut self, caps: PlatformCapabilities) -> Self {
        self.caps = caps;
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

    fn home(&self) -> PathBuf {
        std::env::var_os("HOME").map_or_else(|| self.paths.data_dir(), PathBuf::from)
    }

    fn bin_dir() -> PathBuf {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("/usr/bin"))
    }

    fn lifecycle(&self) -> SystemdLifecycle {
        let home = self.home();
        let config_home =
            std::env::var_os("XDG_CONFIG_HOME").map_or_else(|| home.join(".config"), PathBuf::from);
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .map_or_else(|| home.join(".local/share"), PathBuf::from);
        let user = std::env::var("USER").unwrap_or_else(|_| {
            files::current_euid().map_or_else(|| "0".to_string(), |u| u.to_string())
        });
        SystemdLifecycle::new(
            self.brand,
            Arc::clone(&self.runner),
            config_home,
            data_home,
            user,
            Self::bin_dir(),
        )
    }

    fn secret_store(&self) -> Arc<dyn SecretStore> {
        match &self.secrets {
            #[cfg(feature = "daemon")]
            SecretBackend::Keyring => Arc::new(secrets::KeyringSecretStore::new(
                keyring_service_name(&self.brand, &self.paths),
            )),
            #[cfg(not(feature = "daemon"))]
            SecretBackend::Keyring => {
                let dir = self.paths.state_dir().join("secrets");
                if let Err(e) = files::ensure_private_dir(&dir) {
                    tracing::warn!(error = %e, "could not prepare private secret directory");
                }
                Arc::new(FileSecretStore::with_private_writer(
                    dir,
                    Arc::new(files::write_private_file),
                ))
            }
            SecretBackend::File(dir) => {
                if let Err(e) = files::ensure_private_dir(dir) {
                    tracing::warn!(error = %e, "could not prepare private secret directory");
                }
                Arc::new(FileSecretStore::with_private_writer(
                    dir.clone(),
                    Arc::new(files::write_private_file),
                ))
            }
            SecretBackend::ManagedContainerFile(dir) => {
                // Migrate legacy `<state_dir>/secrets` files into `<data_dir>/secrets` once so
                // existing Grokbot containers keep their identity and DB key across upgrades.
                let legacy_dir = self.paths.state_dir().join("secrets");
                match migrate_legacy_managed_secrets(&legacy_dir, dir) {
                    Ok(0) => {}
                    Ok(count) => {
                        tracing::info!(
                            count,
                            from = %legacy_dir.display(),
                            to = %dir.display(),
                            "migrated legacy managed-container secrets beside database"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = %e,
                            from = %legacy_dir.display(),
                            to = %dir.display(),
                            "could not migrate legacy managed-container secrets"
                        );
                    }
                }
                // Create a missing vault, but never repair an existing one: the audit must see
                // (and refuse) loosened permissions or a swapped directory.
                if matches!(
                    std::fs::symlink_metadata(dir),
                    Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
                ) && let Err(e) = files::ensure_private_dir(dir)
                {
                    tracing::warn!(error = %e, "could not prepare private secret directory");
                }
                Arc::new(FileSecretStore::for_managed_container(
                    dir.clone(),
                    Arc::new(files::write_private_file),
                    Arc::new(runtime::audit_private_secret_dir),
                ))
            }
        }
    }

    /// The daemon bundle (no desktop or tray services).
    ///
    /// # Errors
    /// Fails when the current UID cannot be determined.
    pub fn daemon(&self) -> Result<DaemonPlatform, PlatformError> {
        let bwrap = self.runner.find("bwrap");
        Ok(DaemonPlatform {
            caps: self.caps.clone(),
            paths: Arc::new(self.paths.clone()),
            ipc: Arc::new(UdsIpc::new()?),
            secrets: self.secret_store(),
            processes: Arc::new(ProcInspector::with_root(
                self.proc_root.clone(),
                files::current_euid(),
            )),
            sandbox: Arc::new(BwrapSandbox::new(bwrap, self.home())),
            lifecycle: Arc::new(self.lifecycle()),
            presence: Arc::new(PkcheckPresence::new(
                &self.brand,
                PathBuf::from("/usr/share/polkit-1/actions"),
                Arc::clone(&self.runner),
            )),
            fs: Arc::new(files::LinuxPrivateFs),
            files: Arc::new(files::LinuxReceivedFiles::new(Arc::clone(&self.runner))),
        })
    }

    /// The desktop shell bundle (tray, notifications, and the GTK panel with the `desktop`
    /// feature).
    ///
    /// # Errors
    /// Fails when the current UID cannot be determined.
    pub fn shell(&self) -> Result<ShellPlatform, PlatformError> {
        let terminal = std::env::var("TERMINAL").ok();
        let cli = Self::bin_dir()
            .join(self.brand.bin_cli)
            .to_string_lossy()
            .into_owned();
        Ok(ShellPlatform {
            caps: self.caps.clone(),
            paths: Arc::new(self.paths.clone()),
            ipc: Arc::new(UdsIpc::new()?),
            tray: self.tray_host(),
            notifier: self.notifier(),
            surfaces: Arc::new(TerminalLauncher::new(
                self.brand,
                cli,
                default_terminals(terminal.as_deref()),
                Arc::clone(&self.runner),
            )),
            lifecycle: Arc::new(self.lifecycle()),
            panel: self.panel_host(),
        })
    }

    /// The native GTK panel on graphical sessions; `NoPanel` without a display or in a managed
    /// container.
    #[cfg(feature = "desktop")]
    fn panel_host(&self) -> Arc<dyn agentchat_platform_api::PanelHost> {
        if self.caps.headless || self.caps.runtime_profile == RuntimeProfile::Grokbot {
            Arc::new(agentchat_platform_portable::NoPanel)
        } else {
            Arc::new(panel::GtkPanelHost::new(
                self.brand,
                true,
                self.paths.cache_dir(),
            ))
        }
    }

    #[cfg(not(feature = "desktop"))]
    fn panel_host(&self) -> Arc<dyn agentchat_platform_api::PanelHost> {
        Arc::new(agentchat_platform_portable::NoPanel)
    }

    #[cfg(feature = "desktop")]
    fn tray_host(&self) -> Arc<dyn agentchat_platform_api::TrayHost> {
        let theme = self.paths.data_dir().join("icons");
        let theme_path = match icons::install_icon_theme(&self.brand, &theme) {
            Ok(()) => theme.to_string_lossy().into_owned(),
            Err(e) => {
                tracing::warn!(error = %e, "tray icons not installed; using pixmaps only");
                String::new()
            }
        };
        Arc::new(tray::KsniTrayHost::new(self.brand, theme_path))
    }

    #[cfg(not(feature = "desktop"))]
    fn tray_host(&self) -> Arc<dyn agentchat_platform_api::TrayHost> {
        Arc::new(agentchat_platform_portable::UnsupportedTray)
    }

    #[cfg(feature = "desktop")]
    fn notifier(&self) -> Arc<dyn agentchat_platform_api::Notifier> {
        Arc::new(notifier::FreedesktopNotifier::new(self.brand))
    }

    #[cfg(not(feature = "desktop"))]
    fn notifier(&self) -> Arc<dyn agentchat_platform_api::Notifier> {
        Arc::new(agentchat_platform_portable::UnsupportedNotifier)
    }
}

/// Frozen WP-0 factory: the Linux daemon bundle.
///
/// # Errors
/// Fails when the home directory or current UID cannot be determined.
pub fn daemon_platform(brand: &Brand) -> Result<DaemonPlatform, PlatformError> {
    LinuxPlatform::new(brand)?.daemon()
}

/// Frozen WP-0 factory: the Linux desktop shell bundle.
///
/// # Errors
/// Fails when the home directory or current UID cannot be determined.
pub fn shell_platform(brand: &Brand) -> Result<ShellPlatform, PlatformError> {
    LinuxPlatform::new(brand)?.shell()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_instance_has_its_own_keychain_service() {
        let brand = &Brand::CURRENT;
        let service = |home: Option<&str>, profile: Option<&str>| {
            keyring_service_name(
                brand,
                &PortablePaths::with_overrides(brand, home, profile).unwrap(),
            )
        };
        assert_eq!(service(None, None), "dev.agentchat");
        assert_eq!(service(None, Some("work")), "dev.agentchat-p-work");
        let relocated = service(Some("/workspace"), None);
        assert!(relocated.starts_with("dev.agentchat.h-"), "{relocated}");
        assert_ne!(relocated, service(Some("/workspace"), Some("work")));
    }

    #[test]
    fn capabilities_follow_session() {
        let headless = capabilities(&SessionEnv::default());
        assert_eq!(headless.os, Os::Linux);
        assert!(headless.headless);
        assert!(!headless.has_native_tray);
        assert!(!headless.requires_daemon_claude_hold);
        assert!(headless.supports_codex_control_socket);
        assert_eq!(headless.max_local_socket_path_bytes, 108);
        let desktop = capabilities(&SessionEnv {
            current_desktop: Some("Hyprland".into()),
            wayland_display: Some("wayland-1".into()),
            x11_display: None,
            session_bus: true,
        });
        assert!(!desktop.headless);
        assert_eq!(desktop.desktop.as_deref(), Some("Hyprland"));
        assert_eq!(desktop.has_native_tray, cfg!(feature = "desktop"));
    }

    #[test]
    fn managed_container_with_a_display_and_session_bus_gets_no_desktop_surfaces() {
        let env = SessionEnv {
            current_desktop: Some("XFCE".into()),
            wayland_display: None,
            x11_display: Some(":0".into()),
            session_bus: true,
        };
        let caps = with_runtime_profile(capabilities(&env), RuntimeProfile::Grokbot);
        assert_eq!(caps.runtime_profile, RuntimeProfile::Grokbot);
        assert!(!caps.headless);
        assert!(!caps.has_native_tray && !caps.has_notification_actions);
        let shell = LinuxPlatform::new(&Brand::CURRENT)
            .unwrap()
            .with_capabilities(caps)
            .shell()
            .unwrap();
        assert!(!shell.panel.available());
        assert_eq!(
            with_runtime_profile(capabilities(&env), RuntimeProfile::Standard),
            capabilities(&env)
        );
    }

    #[test]
    fn secret_backend_selection() {
        use RuntimeProfile::{Grokbot, Standard};
        let state_dir = PathBuf::from("/s");
        let data_dir = PathBuf::from("/d");
        let pick = |profile, requested, keyring| {
            select_secret_backend(
                profile,
                requested,
                keyring,
                state_dir.clone(),
                data_dir.clone(),
            )
        };
        // Ordinary Linux is unchanged: keychain unless plain files are requested explicitly.
        assert_eq!(pick(Standard, None, true), SecretBackend::Keyring);
        assert_eq!(
            pick(Standard, Some("keyring"), true),
            SecretBackend::Keyring
        );
        assert_eq!(
            pick(Standard, Some("file"), true),
            SecretBackend::File(state_dir.clone())
        );
        assert_eq!(
            pick(Standard, None, false),
            SecretBackend::File(state_dir.clone())
        );
        for requested in [None, Some("file")] {
            assert_eq!(
                pick(Grokbot, requested, true),
                SecretBackend::ManagedContainerFile(data_dir.clone())
            );
        }
        assert_eq!(pick(Grokbot, Some("keyring"), true), SecretBackend::Keyring);
    }

    #[tokio::test]
    async fn managed_container_migrates_legacy_state_secrets_into_data_dir() {
        use std::os::unix::fs::PermissionsExt as _;

        use agentchat_platform_api::SecretStoreStatus;

        let root = tempfile::tempdir().unwrap();
        let paths = PortablePaths::rooted(root.path());
        let legacy_dir = paths.state_dir().join("secrets");
        let data_secrets = paths.data_dir().join("secrets");

        // Seed legacy v0.149-style secrets under `<state_dir>/secrets`.
        files::ensure_private_dir(&legacy_dir).unwrap();
        let legacy_store = FileSecretStore::for_managed_container(
            legacy_dir.clone(),
            Arc::new(files::write_private_file),
            Arc::new(runtime::audit_private_secret_dir),
        );
        legacy_store.put("store-key", &[0x5a; 32]).await.unwrap();
        legacy_store
            .put("agentchat/device-secret", &[0x7b; 32])
            .await
            .unwrap();

        // Booting with the v0.150 data_dir vault migrates keys automatically while keeping the
        // legacy copies intact for rollback safety.
        let platform = LinuxPlatform::new(&Brand::CURRENT)
            .unwrap()
            .with_paths(paths.clone())
            .with_secrets(SecretBackend::ManagedContainerFile(data_secrets.clone()));
        let daemon = platform.daemon().unwrap();
        assert_eq!(daemon.secrets.status().await, SecretStoreStatus::Ready);
        assert_eq!(
            daemon
                .secrets
                .get("store-key")
                .await
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some([0x5a; 32].as_slice())
        );
        assert_eq!(
            daemon
                .secrets
                .get("agentchat/device-secret")
                .await
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some([0x7b; 32].as_slice())
        );

        // Even if the container wipes `state_dir` completely, `data_dir/secrets` survives!
        std::fs::remove_dir_all(paths.state_dir()).unwrap();
        let daemon_after_wipe = platform.daemon().unwrap();
        assert_eq!(
            daemon_after_wipe.secrets.status().await,
            SecretStoreStatus::Ready
        );
        assert_eq!(
            daemon_after_wipe
                .secrets
                .get("store-key")
                .await
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some([0x5a; 32].as_slice())
        );

        // Tampered legacy directory is refused and never silently migrated.
        let tampered_root = tempfile::tempdir().unwrap();
        let tampered_paths = PortablePaths::rooted(tampered_root.path());
        let bad_legacy = tampered_paths.state_dir().join("secrets");
        files::ensure_private_dir(&bad_legacy).unwrap();
        files::write_private_file(&bad_legacy.join("73746f72652d6b6579.secret"), &[1; 32]).unwrap();
        std::fs::set_permissions(&bad_legacy, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            migrate_legacy_managed_secrets(&bad_legacy, &tampered_paths.data_dir().join("secrets"))
                .is_err()
        );
    }

    #[tokio::test]
    async fn managed_container_vault_is_ready_until_tampered_with() {
        use std::os::unix::fs::PermissionsExt as _;

        use agentchat_platform_api::SecretStoreStatus;

        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("state/secrets");
        let platform = LinuxPlatform::new(&Brand::CURRENT)
            .unwrap()
            .with_paths(PortablePaths::rooted(root.path()))
            .with_secrets(SecretBackend::ManagedContainerFile(dir.clone()));
        let daemon = platform.daemon().unwrap();
        assert_eq!(daemon.secrets.status().await, SecretStoreStatus::Ready);
        daemon.secrets.put("device_secret", b"s").await.unwrap();
        assert_eq!(daemon.secrets.status().await, SecretStoreStatus::Ready);

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A restart must not quietly repair the evidence.
        let daemon = platform.daemon().unwrap();
        assert!(matches!(
            daemon.secrets.status().await,
            SecretStoreStatus::Unavailable { .. }
        ));
        assert!(daemon.secrets.get("device_secret").await.is_err());

        let plain = platform
            .with_secrets(SecretBackend::File(root.path().join("plain")))
            .daemon()
            .unwrap();
        assert!(matches!(
            plain.secrets.status().await,
            SecretStoreStatus::PlainFileWarning { .. }
        ));
    }

    #[test]
    fn factories_build() {
        assert!(daemon_platform(&Brand::CURRENT).is_ok());
        assert!(shell_platform(&Brand::CURRENT).is_ok());
    }

    #[test]
    fn headless_shell_gets_no_panel() {
        let shell = LinuxPlatform::new(&Brand::CURRENT)
            .unwrap()
            .with_capabilities(capabilities(&SessionEnv::default()))
            .shell()
            .unwrap();
        assert!(!shell.panel.available());
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn graphical_shell_gets_the_gtk_panel() {
        let shell = LinuxPlatform::new(&Brand::CURRENT)
            .unwrap()
            .with_capabilities(capabilities(&SessionEnv {
                current_desktop: Some("Hyprland".into()),
                wayland_display: Some("wayland-1".into()),
                x11_display: None,
                session_bus: true,
            }))
            .shell()
            .unwrap();
        // Not started yet, so it reports the graphical session it was built for.
        assert!(shell.panel.available());
    }

    #[tokio::test]
    async fn file_secret_store_enforces_0700_dir_and_0600_files() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let secret_dir = root.path().join("secrets");
        let daemon = LinuxPlatform::new(&Brand::CURRENT)
            .unwrap()
            .with_paths(PortablePaths::rooted(root.path()))
            .with_secrets(SecretBackend::File(secret_dir.clone()))
            .daemon()
            .unwrap();
        daemon
            .secrets
            .put("device_secret", b"top-secret")
            .await
            .unwrap();
        assert_eq!(
            std::fs::metadata(&secret_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let entry = std::fs::read_dir(&secret_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(
            entry.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
