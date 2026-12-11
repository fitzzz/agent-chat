//! Portable local IPC over `interprocess` local sockets: Unix-domain sockets on Unix-like
//! systems, named pipes on Windows.
//!
//! Endpoints that look like paths (contain `/` or `\`) are filesystem names; anything else is a
//! namespaced name. Peer user identity is checked against the current process via `interprocess`
//! peer credentials (kernel UID on Unix/macOS; peer PID ownership via `sysinfo` on Windows),
//! failing closed (`same_user: false`) whenever verification is unavailable or mismatched. OS
//! crates can layer directory/socket permission hooks via [`HardenedPortableIpc`].

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;

use agentchat_platform_api::{
    IpcConnection, IpcListener, IpcStream, LocalIpc, PeerProcess, Pid, PlatformError,
};
use async_trait::async_trait;
use interprocess::local_socket::tokio::prelude::*;
use interprocess::local_socket::tokio::{Listener, Stream};
use interprocess::local_socket::{
    GenericFilePath, GenericNamespaced, ListenerOptions, Name, PeerCreds,
};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// Callback injected by an OS crate to prepare a socket's parent directory (e.g. `0700` + owner
/// check) or tighten a bound socket file (e.g. `0600`) without putting OS conditionals in
/// `platform-portable`.
pub type PathHook = Arc<dyn Fn(&Path) -> Result<(), PlatformError> + Send + Sync>;

fn is_path_like(endpoint: &str) -> bool {
    endpoint.contains('/') || endpoint.contains('\\')
}

/// Returns `true` for OS device-namespace endpoints (e.g. named pipes) that do not live in a
/// regular filesystem directory and must never undergo directory creation, unlink, or chmod.
fn is_device_namespace(endpoint: &str) -> bool {
    endpoint.starts_with(r"\\.\")
        || endpoint.starts_with(r"\\?\")
        || endpoint.starts_with("//./")
        || endpoint.starts_with("//?/")
}

fn is_fs_socket_path(endpoint: &str) -> bool {
    is_path_like(endpoint) && !is_device_namespace(endpoint)
}

fn to_name(endpoint: &str) -> io::Result<Name<'static>> {
    if is_path_like(endpoint) {
        endpoint
            .to_fs_name::<GenericFilePath>()
            .map(Name::into_owned)
    } else {
        endpoint
            .to_ns_name::<GenericNamespaced>()
            .map(Name::into_owned)
    }
}

fn io_err(context: &str, e: &io::Error) -> PlatformError {
    match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            PlatformError::NotFound(format!("{context}: {e}"))
        }
        io::ErrorKind::PermissionDenied => {
            PlatformError::PermissionDenied(format!("{context}: {e}"))
        }
        _ => PlatformError::Io(format!("{context}: {e}")),
    }
}

fn process_user_id_with(system: &mut System, pid: u32) -> Option<String> {
    let target = sysinfo::Pid::from_u32(pid);
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::nothing().with_user(UpdateKind::Always),
    );
    let proc_info = system.process(target)?;
    proc_info
        .effective_user_id()
        .or_else(|| proc_info.user_id())
        .map(|uid| format!("{}", **uid))
}

/// Cross-platform user identifier for the current process (decimal UID on Unix/macOS, SID string
/// on Windows).
#[must_use]
pub fn current_user_id() -> Option<String> {
    let mut system = System::new().ok()?;
    process_user_id_with(&mut system, std::process::id())
}

fn process_user_id(pid: u32) -> Option<String> {
    let mut system = System::new().ok()?;
    process_user_id_with(&mut system, pid)
}

/// Extracts the kernel effective UID from `interprocess::local_socket::PeerCreds` on Unix/macOS
/// without target-OS conditionals in `platform-portable` (Rule A6).
fn parse_euid_from_debug(debug: &str) -> Option<u32> {
    let rest = debug.split_once("euid: Some(")?.1;
    let digits = rest.split_once(')')?.0;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn extract_peer_euid(creds: &PeerCreds) -> Option<u32> {
    parse_euid_from_debug(&format!("{creds:?}"))
}

fn verify_peer_same_user(creds: Option<&PeerCreds>, expected_user_id: Option<&str>) -> bool {
    let (Some(creds), Some(expected)) = (creds, expected_user_id) else {
        return false;
    };
    // 1. Direct kernel effective UID from SO_PEERCRED (Linux) / LOCAL_PEERCRED (macOS): race-free
    //    and works on Darwin even when `xucred` omits the peer PID.
    if let Some(peer_euid) = extract_peer_euid(creds) {
        return peer_euid.to_string() == expected;
    }
    // 2. Peer PID owner lookup (Windows named pipes expose PID via GetNamedPipeClientProcessId,
    //    and sysinfo resolves the Windows SID cross-platform).
    if let Some(peer_pid) = creds.pid().and_then(|p| u32::try_from(p).ok())
        && let Some(peer_uid) = process_user_id(peer_pid)
    {
        return peer_uid == expected;
    }
    // Fail closed when peer user identity cannot be verified.
    false
}

/// `interprocess`-backed [`LocalIpc`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PortableIpc;

/// [`PortableIpc`] with OS-injected filesystem permission hooks (e.g. `0700` socket directory and
/// `0600` socket file on Unix/macOS).
#[derive(Clone, Default)]
pub struct HardenedPortableIpc {
    prepare_dir: Option<PathHook>,
    harden_socket: Option<PathHook>,
    expected_user_override: Option<String>,
}

impl fmt::Debug for HardenedPortableIpc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HardenedPortableIpc")
            .field("has_prepare_dir", &self.prepare_dir.is_some())
            .field("has_harden_socket", &self.harden_socket.is_some())
            .finish()
    }
}

impl HardenedPortableIpc {
    #[must_use]
    pub fn new(prepare_dir: Option<PathHook>, harden_socket: Option<PathHook>) -> Self {
        Self {
            prepare_dir,
            harden_socket,
            expected_user_override: None,
        }
    }

    #[cfg(test)]
    fn with_expected_user(expected_user: impl Into<String>) -> Self {
        Self {
            prepare_dir: None,
            harden_socket: None,
            expected_user_override: Some(expected_user.into()),
        }
    }
}

fn listen(endpoint: &str) -> io::Result<Listener> {
    ListenerOptions::new()
        .name(to_name(endpoint)?)
        .create_tokio()
}

async fn bind_with_hooks(
    endpoint: &str,
    prepare_dir: Option<&PathHook>,
    harden_socket: Option<&PathHook>,
    expected_user_override: Option<&str>,
) -> Result<Box<dyn IpcListener>, PlatformError> {
    let fs_socket = is_fs_socket_path(endpoint);
    if fs_socket && let Some(parent) = Path::new(endpoint).parent() {
        if let Some(hook) = prepare_dir {
            hook(parent)?;
        } else {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| io_err("create endpoint directory", &e))?;
        }
    }
    let listener = match listen(endpoint) {
        Ok(l) => l,
        Err(e) if e.kind() == io::ErrorKind::AddrInUse && fs_socket => {
            // Never unlink regular files, directories, or symlinks — only a stale socket node.
            let meta = tokio::fs::symlink_metadata(endpoint)
                .await
                .map_err(|err| io_err("inspect existing endpoint", &err))?;
            let ft = meta.file_type();
            if ft.is_symlink() || ft.is_file() || ft.is_dir() {
                return Err(PlatformError::PermissionDenied(format!(
                    "refusing to unlink non-socket path at {endpoint}"
                )));
            }
            // Only reclaim a stale socket file after proving nobody answers on it.
            if Stream::connect(to_name(endpoint).map_err(|e| io_err("endpoint", &e))?)
                .await
                .is_ok()
            {
                return Err(PlatformError::Io(format!(
                    "another process is already listening on {endpoint}"
                )));
            }
            tokio::fs::remove_file(endpoint)
                .await
                .map_err(|e| io_err("remove stale endpoint", &e))?;
            listen(endpoint).map_err(|e| io_err("bind", &e))?
        }
        Err(e) => return Err(io_err("bind", &e)),
    };
    if fs_socket && let Some(hook) = harden_socket {
        hook(Path::new(endpoint))?;
    }
    let expected_user_id = expected_user_override
        .map(str::to_string)
        .or_else(current_user_id);
    Ok(Box::new(PortableListener {
        endpoint: endpoint.to_string(),
        listener,
        expected_user_id,
    }))
}

async fn connect_endpoint(endpoint: &str) -> Result<Box<dyn IpcStream>, PlatformError> {
    let name = to_name(endpoint).map_err(|e| io_err("endpoint", &e))?;
    let stream = Stream::connect(name)
        .await
        .map_err(|e| io_err("connect", &e))?;
    Ok(Box::new(stream))
}

#[async_trait]
impl LocalIpc for PortableIpc {
    async fn bind(&self, endpoint: &str) -> Result<Box<dyn IpcListener>, PlatformError> {
        bind_with_hooks(endpoint, None, None, None).await
    }

    async fn connect(&self, endpoint: &str) -> Result<Box<dyn IpcStream>, PlatformError> {
        connect_endpoint(endpoint).await
    }
}

#[async_trait]
impl LocalIpc for HardenedPortableIpc {
    async fn bind(&self, endpoint: &str) -> Result<Box<dyn IpcListener>, PlatformError> {
        bind_with_hooks(
            endpoint,
            self.prepare_dir.as_ref(),
            self.harden_socket.as_ref(),
            self.expected_user_override.as_deref(),
        )
        .await
    }

    async fn connect(&self, endpoint: &str) -> Result<Box<dyn IpcStream>, PlatformError> {
        connect_endpoint(endpoint).await
    }
}

struct PortableListener {
    endpoint: String,
    listener: Listener,
    expected_user_id: Option<String>,
}

#[async_trait]
impl IpcListener for PortableListener {
    fn endpoint_name(&self) -> &str {
        &self.endpoint
    }

    async fn accept(&self) -> Result<IpcConnection, PlatformError> {
        let stream = self
            .listener
            .accept()
            .await
            .map_err(|e| io_err("accept", &e))?;
        let creds = stream.peer_creds().ok();
        let pid = creds
            .as_ref()
            .and_then(PeerCreds::pid)
            .and_then(|p| u32::try_from(p).ok())
            .map(Pid);
        let same_user = verify_peer_same_user(creds.as_ref(), self.expected_user_id.as_deref());
        Ok(IpcConnection {
            stream: Box::new(stream),
            peer: PeerProcess { pid, same_user },
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[tokio::test]
    async fn bind_connect_echo_and_stale_reclaim() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = dir.path().join("t.sock").to_string_lossy().into_owned();
        let ipc = PortableIpc;
        let listener = ipc.bind(&endpoint).await.unwrap();
        let client = async {
            let mut s = ipc.connect(&endpoint).await.unwrap();
            s.write_all(b"hi").await.unwrap();
            let mut buf = [0u8; 2];
            s.read_exact(&mut buf).await.unwrap();
            buf
        };
        let server = async {
            let mut conn = listener.accept().await.unwrap();
            assert!(conn.peer.same_user, "same-process peer must verify");
            let mut buf = [0u8; 2];
            conn.stream.read_exact(&mut buf).await.unwrap();
            conn.stream.write_all(b"ok").await.unwrap();
        };
        let (got, ()) = tokio::join!(client, server);
        assert_eq!(&got, b"ok");
        // A second bind while the first is live must fail instead of stealing the socket.
        assert!(ipc.bind(&endpoint).await.is_err());
        drop(listener);
        // Rebinding after the listener is gone works (stale file reclaimed or already removed).
        let _again = ipc.bind(&endpoint).await.unwrap();
    }

    #[tokio::test]
    async fn mismatched_expected_user_sets_same_user_false() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = dir.path().join("m.sock").to_string_lossy().into_owned();
        let ipc = HardenedPortableIpc::with_expected_user("unlikely-foreign-user-4294967294");
        let listener = ipc.bind(&endpoint).await.unwrap();
        let (accepted, client) = tokio::join!(listener.accept(), ipc.connect(&endpoint));
        let _client = client.unwrap();
        let conn = accepted.unwrap();
        assert!(
            !conn.peer.same_user,
            "PortableIpc must not fake same_user: true when peer UID does not match"
        );
    }

    #[test]
    fn parse_euid_handles_linux_macos_windows_and_malformed_formats() {
        assert_eq!(
            parse_euid_from_debug("PeerCreds { euid: Some(1000), egid: Some(1000), pid: Some(7) }"),
            Some(1000)
        );
        assert_eq!(
            parse_euid_from_debug("PeerCreds { euid: Some(501), egid: Some(20) }"),
            Some(501)
        );
        assert_eq!(
            parse_euid_from_debug("PeerCreds { euid: Some(0), egid: Some(0) }"),
            Some(0)
        );
        assert_eq!(
            parse_euid_from_debug("PeerCreds { euid: None, egid: None }"),
            None
        );
        assert_eq!(parse_euid_from_debug("PeerCreds { pid: 42 }"), None);
        assert_eq!(parse_euid_from_debug("PeerCreds { euid: Some() }"), None);
        assert_eq!(parse_euid_from_debug("PeerCreds { euid: Some(-1) }"), None);
    }

    #[test]
    fn verify_peer_fails_closed_when_creds_or_expected_missing() {
        assert!(!verify_peer_same_user(None, Some("1000")));
        assert!(!verify_peer_same_user(None, None));
        assert!(current_user_id().is_some());
    }

    #[tokio::test]
    async fn connect_to_missing_endpoint_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = dir.path().join("none.sock").to_string_lossy().into_owned();
        let err = PortableIpc.connect(&endpoint).await.err().unwrap();
        assert!(matches!(err, PlatformError::NotFound(_)), "{err:?}");
    }

    #[tokio::test]
    async fn bind_refuses_to_unlink_regular_file_at_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("important.dat");
        std::fs::write(&victim, b"keep-me").unwrap();
        let endpoint = victim.to_string_lossy().into_owned();
        let err = PortableIpc.bind(&endpoint).await.err().unwrap();
        assert!(matches!(err, PlatformError::PermissionDenied(_)), "{err:?}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep-me");
    }
}
