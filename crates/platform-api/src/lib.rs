#![forbid(unsafe_code)]

//! Frozen Ring-1 OS platform abstraction traits, capability flags, narrow
//! `DaemonPlatform` / `ShellPlatform` bundles, and generic conformance test suite.

use core::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agentchat_protocol::HoldId;
use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

pub mod daemon_env;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Os {
    Linux,
    Macos,
    Windows,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct Pid(pub u32);

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum PlatformError {
    #[error("platform capability unsupported: {0}")]
    Unsupported(String),
    #[error("secret store is locked")]
    SecretStoreLocked,
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("I/O error: {0}")]
    Io(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("user presence verification cancelled")]
    PresenceCancelled,
    #[error("not yet implemented ({0})")]
    NotImplemented(&'static str),
}

/// Host environment profile. Everything except a verified managed Grokbot container is
/// [`RuntimeProfile::Standard`]; only the platform crate's detector ever sets anything else.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeProfile {
    #[default]
    Standard,
    Grokbot,
}

/// Longest accepted bot or profile slug.
pub const MAX_SLUG_LEN: usize = 32;

fn valid_slug(raw: &str, extra: &[u8]) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() <= MAX_SLUG_LEN
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || extra.contains(b))
}

/// Accepts `^[a-z0-9][a-z0-9-]{0,31}$`.
///
/// # Errors
/// Returns a static explanation when `raw` is not a valid bot slug.
pub fn validate_bot_slug(raw: &str) -> Result<&str, &'static str> {
    if valid_slug(raw, b"-") {
        Ok(raw)
    } else {
        Err(
            "bot name must be 1-32 lowercase letters, digits, or hyphens, starting with a letter or digit",
        )
    }
}

/// Accepts `^[a-z0-9][a-z0-9_-]{0,31}$`.
///
/// # Errors
/// Returns a static explanation when `raw` is not a valid profile slug.
pub fn validate_profile_slug(raw: &str) -> Result<&str, &'static str> {
    if valid_slug(raw, b"-_") {
        Ok(raw)
    } else {
        Err(
            "profile name must be 1-32 lowercase letters, digits, hyphens, or underscores, starting with a letter or digit",
        )
    }
}

/// Cross-platform capability flags driving OS-agnostic branching without target-OS conditionals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PlatformCapabilities {
    pub os: Os,
    pub desktop: Option<String>,
    pub headless: bool,
    pub has_native_tray: bool,
    pub has_notification_actions: bool,
    /// `true` on Windows (mandatory pipe token!); `false` on Unix.
    pub requires_daemon_claude_hold: bool,
    /// `true` on Linux/macOS; `false` on native Windows.
    pub supports_codex_control_socket: bool,
    /// 108 Linux, 104 macOS, 256 Windows.
    pub max_local_socket_path_bytes: usize,
    #[serde(default)]
    pub runtime_profile: RuntimeProfile,
}

// --- 1. AppPaths ---

pub trait AppPaths: Send + Sync {
    fn config_dir(&self) -> PathBuf;
    fn data_dir(&self) -> PathBuf;
    fn state_dir(&self) -> PathBuf;
    fn cache_dir(&self) -> PathBuf;
    fn runtime_dir(&self) -> PathBuf;

    fn daemon_socket_name(&self) -> String {
        self.runtime_dir()
            .join("daemon.sock")
            .to_string_lossy()
            .into_owned()
    }
}

// --- 2. LocalIpc ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PeerProcess {
    pub pid: Option<Pid>,
    pub same_user: bool,
}

pub trait IpcStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> IpcStream for T {}

pub struct IpcConnection {
    pub stream: Box<dyn IpcStream>,
    pub peer: PeerProcess,
}

impl fmt::Debug for IpcConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpcConnection")
            .field("peer", &self.peer)
            .finish()
    }
}

#[async_trait]
pub trait IpcListener: Send + Sync {
    fn endpoint_name(&self) -> &str;
    async fn accept(&self) -> Result<IpcConnection, PlatformError>;
}

#[async_trait]
pub trait LocalIpc: Send + Sync {
    async fn bind(&self, endpoint: &str) -> Result<Box<dyn IpcListener>, PlatformError>;
    async fn connect(&self, endpoint: &str) -> Result<Box<dyn IpcStream>, PlatformError>;
}

// --- 3. SecretStore ---

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SecretStoreStatus {
    Ready,
    Locked,
    PlainFileWarning { path: String },
    Unavailable { reason: String },
}

#[async_trait]
pub trait SecretStore: Send + Sync {
    async fn status(&self) -> SecretStoreStatus;
    async fn get(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError>;
    async fn put(&self, key: &str, value: &[u8]) -> Result<(), PlatformError>;
    async fn delete(&self, key: &str) -> Result<(), PlatformError>;
}

// --- 4. ProcessInspector ---

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: Pid,
    pub parent: Option<Pid>,
    pub started_at_ms: u64,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub cmdline: Vec<String>,
}

pub trait ProcessInspector: Send + Sync {
    fn info(&self, pid: Pid) -> Option<ProcessInfo>;
    fn ancestry(&self, pid: Pid) -> Vec<ProcessInfo>;
    fn list_processes(&self) -> Vec<ProcessInfo>;
    /// Extracts ONLY caller-allowlisted env variable names (never full `env::vars()`).
    fn env_vars(&self, pid: Pid, allowlist: &[&str]) -> Vec<(String, Zeroizing<String>)>;
}

// --- 5. Sandbox ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxStrength {
    None,
    Filesystem,
    Full,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxedCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub ro_binds: Vec<PathBuf>,
    pub rw_binds: Vec<PathBuf>,
    pub allow_network: bool,
    pub tmpfs_home: bool,
}

pub trait Sandbox: Send + Sync {
    fn strength(&self) -> SandboxStrength;
    fn wrap(
        &self,
        command: SandboxedCommand,
        policy: &SandboxPolicy,
    ) -> Result<SandboxedCommand, PlatformError>;
}

// --- 6. TrayHost ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayIcon {
    Idle,
    NeedsYou,
    Paused,
    Offline,
    Problem,
    /// An agent is answering a live peer turn (calm active indicator).
    Active,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrayMenuItem {
    Header {
        label: String,
    },
    Separator,
    Action {
        id: String,
        label: String,
        enabled: bool,
    },
    Toggle {
        id: String,
        label: String,
        checked: bool,
        enabled: bool,
    },
    Submenu {
        label: String,
        items: Vec<TrayMenuItem>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayModel {
    pub icon: TrayIcon,
    pub tooltip: String,
    pub items: Vec<TrayMenuItem>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum TrayEvent {
    Activated,
    MenuAction { id: String },
    HostChanged,
    QuitRequested,
}

#[async_trait]
pub trait TrayHost: Send + Sync {
    async fn start(
        &self,
        initial: TrayModel,
        events: mpsc::Sender<TrayEvent>,
    ) -> Result<(), PlatformError>;
    async fn apply(&self, model: TrayModel) -> Result<(), PlatformError>;
    async fn stop(&self) -> Result<(), PlatformError>;
}

// --- 7. Notifier ---

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifierCapabilities {
    pub actions: bool,
    pub persistence: bool,
    pub markup: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationAction {
    pub id: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    pub key: String,
    pub title: String,
    pub body: String,
    pub urgent: bool,
    pub actions: Vec<NotificationAction>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum NotificationEvent {
    ActionInvoked {
        key: String,
        action_id: String,
    },
    Closed {
        key: String,
    },
    /// Notification service changed owner or restarted; callers should drop cached notification
    /// tracking and re-post any still-active alerts.
    ServiceReset,
}

#[async_trait]
pub trait Notifier: Send + Sync {
    async fn capabilities(&self) -> NotifierCapabilities;
    async fn start(&self, events: mpsc::Sender<NotificationEvent>) -> Result<(), PlatformError>;
    async fn show(&self, notification: Notification) -> Result<(), PlatformError>;
    async fn dismiss(&self, key: &str) -> Result<(), PlatformError>;
}

// --- 8. SurfaceLauncher ---

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "surface", rename_all = "snake_case")]
pub enum SurfaceRequest {
    Setup,
    Approval { hold: HoldId, token_path: PathBuf },
    Sessions,
    Web { url: String },
}

#[async_trait]
pub trait SurfaceLauncher: Send + Sync {
    async fn open(&self, request: SurfaceRequest) -> Result<(), PlatformError>;
}

// --- 9. Lifecycle ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutostartStatus {
    Enabled,
    Disabled,
    Unsupported,
}

#[async_trait]
pub trait Lifecycle: Send + Sync {
    async fn autostart_status(&self) -> Result<AutostartStatus, PlatformError>;
    async fn set_autostart(&self, enabled: bool) -> Result<(), PlatformError>;
    async fn register_url_scheme(&self, scheme: &str) -> Result<(), PlatformError>;
    async fn survives_logout(&self) -> bool;
}

// --- 10. UserPresence ---

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceProof {
    pub method: String,
    pub verified: bool,
}

#[async_trait]
pub trait UserPresence: Send + Sync {
    async fn available(&self) -> bool;
    /// Optional machine-independent static diagnostic describing why `available()` returned
    /// `false` (e.g. missing `pkcheck` vs missing/invalid polkit policy file).
    async fn unavailable_reason(&self) -> Option<String> {
        None
    }
    async fn verify(&self, reason: &str) -> Result<PresenceProof, PlatformError>;
}

// --- 11. PanelHost (native desktop popover + floating decision card) ---

/// Commands the OS-agnostic shell sends to a native desktop panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PanelCommand {
    UpdateTray(agentchat_viewmodel::TrayView),
    TogglePopover,
    ShowPopover,
    HidePopover,
    ShowDecision(agentchat_viewmodel::ApprovalCard),
    HideDecision(HoldId),
    /// The shell failed to deliver an action for `hold` to the daemon; restore the editable card
    /// (and any reply draft) and display `message` for retry.
    ActionFailed {
        hold: HoldId,
        message: String,
    },
    /// The shell failed to deliver a non-hold panel action (such as a Law L8 setting
    /// confirmation, policy dial change, or share-link connect); display `message` visibly in the
    /// popover (scoped to `setting_request_id` when applicable, or as a panel-wide error notice).
    DispatchFailed {
        setting_request_id: Option<String>,
        message: String,
    },
}

/// Events a native desktop panel reports back to the shell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PanelEvent {
    Intent(agentchat_viewmodel::ViewIntent),
    CopyText(String),
    OpenWeb(String),
    QuitRequested,
    PopoverClosed,
}

/// Native desktop panel surface (Linux GTK4 layer-shell; `NoPanel` elsewhere or headless).
#[async_trait]
pub trait PanelHost: Send + Sync {
    /// `false` when no native panel can be shown (headless, unsupported desktop).
    fn available(&self) -> bool;
    async fn start(&self, events: mpsc::Sender<PanelEvent>) -> Result<(), PlatformError>;
    async fn send(&self, cmd: PanelCommand) -> Result<(), PlatformError>;
    async fn stop(&self) -> Result<(), PlatformError>;
}

// --- 12. PrivateFs (TOCTOU-safe regular-file opening & owner-only private directories) ---

/// OS-specific private filesystem primitives used by the encrypted local attachment vault
/// (ICR ATTACH-001; keeps all OS flags, UID checks, and Windows DACLs strictly in Ring 3).
pub trait PrivateFs: Send + Sync {
    /// Opens an existing regular file without following symlinks/reparse points and without
    /// blocking on FIFOs (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `fstat().is_file()` on Unix;
    /// rejects UNC/device paths, `FILE_FLAG_OPEN_REPARSE_POINT` + disk file check on Windows).
    fn open_regular_nofollow(&self, path: &Path) -> Result<std::fs::File, PlatformError>;

    /// Creates `dir` (and parents) with owner-only permissions (`0700` + UID check on Unix;
    /// current user token SID DACL on Windows — never `S-1-5-32-544`), refusing symlinks.
    fn ensure_private_dir(&self, dir: &Path) -> Result<(), PlatformError>;

    /// Atomically writes a read-only quarantined file (`0400` on Unix; `FILE_ATTRIBUTE_READONLY`
    /// on Windows) inside an owner-only parent directory, optionally stamping the OS untrusted
    /// download marker (`com.apple.quarantine` on macOS, NTFS `Zone.Identifier` on Windows,
    /// non-executable `0400` on Linux).
    fn write_readonly_quarantine_file(
        &self,
        path: &Path,
        bytes: &[u8],
        mark_untrusted: bool,
    ) -> Result<(), PlatformError>;

    /// Removes `path` if it exists (clearing read-only attributes on Windows when needed),
    /// treating missing files as `Ok(())`.
    fn remove_file_if_exists(&self, path: &Path) -> Result<(), PlatformError>;

    /// Resolves the opened regular file handle's kernel-verified canonical path and/or opaque
    /// inode identity `(dev, ino)` when supported by the OS, allowing callers to detect
    /// concurrent parent-directory symlink swaps between path fencing and opening.
    fn opened_file_identity(&self, _file: &std::fs::File) -> (Option<PathBuf>, Option<(u64, u64)>) {
        (None, None)
    }

    /// Captures the pre-open opaque inode identity `(dev, ino)` of `path` without following a
    /// final symlink when supported by the OS.
    fn path_file_identity(&self, _path: &Path) -> Option<(u64, u64)> {
        None
    }

    /// Creates a new owner-only read/write file at `path` (`0600` on Unix; inherits owner-only
    /// DACL on Windows) failing if `path` already exists. Used for ephemeral staging snapshots.
    fn create_private_file(&self, path: &Path) -> Result<std::fs::File, PlatformError> {
        if let Some(parent) = path.parent() {
            self.ensure_private_dir(parent)?;
        }
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| PlatformError::Io(format!("create {}: {e}", path.display())))
    }
}

// --- 13. ReceivedFiles (OS viewer launch, folder reveal, and untrusted download markers) ---

/// OS-specific received-file actions and quarantine markers (ICR ATTACH-001).
#[async_trait]
pub trait ReceivedFiles: Send + Sync {
    /// Opens an inert materialized attachment in the OS default viewer (`xdg-open`, `open`,
    /// `ShellExecuteW`).
    async fn open_viewer(&self, path: &Path) -> Result<(), PlatformError>;

    /// Reveals `path` in the OS file manager without executing or rendering it (`open -R`,
    /// `explorer.exe /select,`, Linux parent-folder reveal).
    async fn reveal_in_folder(&self, path: &Path) -> Result<(), PlatformError>;

    /// Applies the OS untrusted-file marker (`com.apple.quarantine` on macOS, NTFS
    /// `Zone.Identifier` ADS on Windows, non-executable `0400` on Linux).
    fn apply_untrusted_marker(&self, path: &Path) -> Result<(), PlatformError>;
}

// --- Narrow Bundles (Rule A2 / Law L1) ---

/// What `apps/daemon` receives — ZERO desktop/tray dependencies.
#[derive(Clone)]
pub struct DaemonPlatform {
    pub caps: PlatformCapabilities,
    pub paths: Arc<dyn AppPaths>,
    pub ipc: Arc<dyn LocalIpc>,
    pub secrets: Arc<dyn SecretStore>,
    pub processes: Arc<dyn ProcessInspector>,
    pub sandbox: Arc<dyn Sandbox>,
    pub lifecycle: Arc<dyn Lifecycle>,
    pub presence: Arc<dyn UserPresence>,
    pub fs: Arc<dyn PrivateFs>,
    pub files: Arc<dyn ReceivedFiles>,
}

impl fmt::Debug for DaemonPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonPlatform")
            .field("caps", &self.caps)
            .finish()
    }
}

/// What `apps/tray` receives — desktop shell over local IPC.
#[derive(Clone)]
pub struct ShellPlatform {
    pub caps: PlatformCapabilities,
    pub paths: Arc<dyn AppPaths>,
    pub ipc: Arc<dyn LocalIpc>,
    pub tray: Arc<dyn TrayHost>,
    pub notifier: Arc<dyn Notifier>,
    pub surfaces: Arc<dyn SurfaceLauncher>,
    pub lifecycle: Arc<dyn Lifecycle>,
    pub panel: Arc<dyn PanelHost>,
}

impl fmt::Debug for ShellPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShellPlatform")
            .field("caps", &self.caps)
            .field("panel_available", &self.panel.available())
            .finish()
    }
}

#[cfg(feature = "conformance")]
pub mod conformance {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    static PROBE_SEQ: AtomicU64 = AtomicU64::new(1);
    const CONFORMANCE_IPC_TIMEOUT: Duration = Duration::from_secs(10);

    #[derive(Clone, Debug)]
    pub struct Expectations {
        pub require_native_tray: bool,
        pub require_notifications: bool,
        pub require_sandbox: SandboxStrength,
        pub ipc_endpoint: String,
    }

    impl Expectations {
        #[must_use]
        pub fn headless(ipc_endpoint: impl Into<String>) -> Self {
            Self {
                require_native_tray: false,
                require_notifications: false,
                require_sandbox: SandboxStrength::None,
                ipc_endpoint: ipc_endpoint.into(),
            }
        }
    }

    pub async fn daemon_platform_conforms(
        platform: &DaemonPlatform,
        exp: &Expectations,
    ) -> Result<(), String> {
        let sock_name = platform.paths.daemon_socket_name();
        if sock_name.len() > platform.caps.max_local_socket_path_bytes {
            return Err(format!(
                "daemon socket path length {} exceeds OS cap {}",
                sock_name.len(),
                platform.caps.max_local_socket_path_bytes
            ));
        }

        if platform.sandbox.strength() < exp.require_sandbox {
            return Err(format!(
                "sandbox strength {:?} below required {:?}",
                platform.sandbox.strength(),
                exp.require_sandbox
            ));
        }

        // SecretStore round-trip with unique per-run key and guaranteed cleanup on every path.
        let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let key = format!("agentchat_conformance_probe_{}_{seq}", std::process::id());
        platform
            .secrets
            .put(&key, b"conformance-secret-value")
            .await
            .map_err(|e| format!("secrets.put failed: {e}"))?;
        let get_res = platform
            .secrets
            .get(&key)
            .await
            .map_err(|e| format!("secrets.get failed: {e}"));
        let del_res = platform
            .secrets
            .delete(&key)
            .await
            .map_err(|e| format!("secrets.delete failed: {e}"));
        let got = get_res?;
        del_res?;
        if got.as_deref().map(Vec::as_slice) != Some(b"conformance-secret-value".as_slice()) {
            return Err("secrets.get did not return stored value".to_string());
        }

        // LocalIpc bind/connect/echo round-trip (bounded timeout + fail-fast try_join!).
        let listener = platform
            .ipc
            .bind(&exp.ipc_endpoint)
            .await
            .map_err(|e| format!("ipc.bind failed: {e}"))?;
        let endpoint = listener.endpoint_name().to_string();
        let ipc_client = Arc::clone(&platform.ipc);
        let client_fut = async move {
            let mut stream = ipc_client
                .connect(&endpoint)
                .await
                .map_err(|e| format!("ipc.connect failed: {e}"))?;
            stream
                .write_all(b"ping")
                .await
                .map_err(|e| format!("ipc write failed: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("ipc flush failed: {e}"))?;
            let mut buf = [0u8; 4];
            stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| format!("ipc read failed: {e}"))?;
            if &buf != b"pong" {
                return Err("unexpected IPC echo response".to_string());
            }
            Ok::<(), String>(())
        };
        let server_fut = async move {
            let mut conn = listener
                .accept()
                .await
                .map_err(|e| format!("ipc.accept failed: {e}"))?;
            if !conn.peer.same_user {
                return Err("expected same_user == true on local IPC connection".to_string());
            }
            let mut buf = [0u8; 4];
            conn.stream
                .read_exact(&mut buf)
                .await
                .map_err(|e| format!("server read failed: {e}"))?;
            if &buf != b"ping" {
                return Err("unexpected IPC request bytes".to_string());
            }
            conn.stream
                .write_all(b"pong")
                .await
                .map_err(|e| format!("server write failed: {e}"))?;
            conn.stream
                .flush()
                .await
                .map_err(|e| format!("server flush failed: {e}"))?;
            Ok::<(), String>(())
        };
        tokio::time::timeout(CONFORMANCE_IPC_TIMEOUT, async {
            tokio::try_join!(server_fut, client_fut)
        })
        .await
        .map_err(|_| "IPC conformance round-trip timed out".to_string())??;

        Ok(())
    }

    pub async fn shell_platform_conforms(
        platform: &ShellPlatform,
        exp: &Expectations,
    ) -> Result<(), String> {
        if exp.require_native_tray && !platform.caps.has_native_tray {
            return Err("expected native tray capability".to_string());
        }
        let (tray_tx, _tray_rx) = mpsc::channel(8);
        let start_res = platform
            .tray
            .start(
                TrayModel {
                    icon: TrayIcon::Idle,
                    tooltip: "agent-chat conformance".to_string(),
                    items: vec![TrayMenuItem::Header {
                        label: "Ready".to_string(),
                    }],
                },
                tray_tx,
            )
            .await;
        if exp.require_native_tray {
            start_res.map_err(|e| format!("tray.start failed: {e}"))?;
            platform
                .tray
                .stop()
                .await
                .map_err(|e| format!("tray.stop failed: {e}"))?;
        }
        if exp.require_notifications {
            let (notif_tx, _notif_rx) = mpsc::channel(8);
            platform
                .notifier
                .start(notif_tx)
                .await
                .map_err(|e| format!("notifier.start failed: {e}"))?;
            platform
                .notifier
                .show(Notification {
                    key: "conformance".to_string(),
                    title: "Conformance".to_string(),
                    body: "Test notification".to_string(),
                    urgent: false,
                    actions: Vec::new(),
                })
                .await
                .map_err(|e| format!("notifier.show failed: {e}"))?;
            platform
                .notifier
                .dismiss("conformance")
                .await
                .map_err(|e| format!("notifier.dismiss failed: {e}"))?;
        }
        Ok(())
    }
}
