//! Unix-domain-socket local IPC for macOS with kernel peer UID and PID attestation
//! (`getpeereid` + `LOCAL_PEEREPID` via `tokio::net::UnixStream::peer_cred()`).
//!
//! Unlike `interprocess::local_socket::PeerCreds` (whose `xucred` backend returns `pid() == None`
//! on Darwin), `tokio::net::UnixStream::peer_cred()` retrieves BOTH `uid()` and `Some(pid)` with
//! zero `unsafe` in our workspace.
#![allow(
    clippy::disallowed_types,
    reason = "platform-macos uses tokio UDS peer_cred for LOCAL_PEEREPID kernel PID attestation (boundaries.md)"
)]

use std::fs::{File, OpenOptions, Permissions, TryLockError};
use std::os::unix::fs::{FileTypeExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use agentchat_platform_api::{
    IpcConnection, IpcListener, IpcStream, LocalIpc, PeerProcess, Pid, PlatformError,
};
use agentchat_platform_portable::current_user_id;
use async_trait::async_trait;
use tokio::net::{UnixListener, UnixStream};

use crate::ensure_private_dir;

fn io(context: &str, e: &std::io::Error) -> PlatformError {
    match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
            PlatformError::NotFound(format!("{context}: {e}"))
        }
        std::io::ErrorKind::PermissionDenied => {
            PlatformError::PermissionDenied(format!("{context}: {e}"))
        }
        _ => PlatformError::Io(format!("{context}: {e}")),
    }
}

fn current_euid() -> Option<u32> {
    current_user_id().and_then(|s| s.parse::<u32>().ok())
}

#[derive(Clone, Debug)]
pub struct MacosUdsIpc {
    expected_uid: u32,
}

impl MacosUdsIpc {
    /// Accepts only peers running as the current effective user.
    ///
    /// # Errors
    /// Fails if the current UID cannot be determined.
    pub fn new() -> Result<Self, PlatformError> {
        let expected_uid = current_euid()
            .ok_or_else(|| PlatformError::Io("cannot determine current uid".to_string()))?;
        Ok(Self { expected_uid })
    }

    /// Accepts only peers running as `uid` (tests).
    #[must_use]
    pub const fn for_uid(uid: u32) -> Self {
        Self { expected_uid: uid }
    }
}

fn validate_endpoint(endpoint: &str) -> Result<(), PlatformError> {
    if endpoint.is_empty() || endpoint.contains('\0') {
        return Err(PlatformError::PermissionDenied(
            "abstract namespace or empty socket paths are forbidden".to_string(),
        ));
    }
    if endpoint.len() >= crate::SUN_PATH_MAX {
        return Err(PlatformError::Io(format!(
            "socket path exceeds Darwin's {}-byte sun_path limit ({} bytes): {endpoint}",
            crate::SUN_PATH_MAX,
            endpoint.len()
        )));
    }
    Ok(())
}

#[async_trait]
impl LocalIpc for MacosUdsIpc {
    async fn bind(&self, endpoint: &str) -> Result<Box<dyn IpcListener>, PlatformError> {
        validate_endpoint(endpoint)?;
        let path = PathBuf::from(endpoint);
        let parent = path
            .parent()
            .ok_or_else(|| PlatformError::Io(format!("{endpoint} has no parent directory")))?;
        ensure_private_dir(parent)?;
        let mut lock_name = path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let lock_path = PathBuf::from(lock_name);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| io("open socket lockfile", &e))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(PlatformError::Io(format!(
                    "another process is already listening on {endpoint}"
                )));
            }
            Err(TryLockError::Error(e)) => return Err(io("lock socket lockfile", &e)),
        }
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if !meta.file_type().is_socket() {
                return Err(PlatformError::PermissionDenied(format!(
                    "{endpoint} exists and is not a socket"
                )));
            }
            if UnixStream::connect(&path).await.is_ok() {
                return Err(PlatformError::Io(format!(
                    "another process is already listening on {endpoint}"
                )));
            }
            std::fs::remove_file(&path).map_err(|e| io("remove stale socket", &e))?;
        }
        let listener = UnixListener::bind(&path).map_err(|e| io("bind", &e))?;
        std::fs::set_permissions(&path, Permissions::from_mode(0o600))
            .map_err(|e| io("chmod socket", &e))?;
        Ok(Box::new(MacosUdsListener {
            endpoint: endpoint.to_string(),
            path,
            listener,
            expected_uid: self.expected_uid,
            _lock: lock,
        }))
    }

    async fn connect(&self, endpoint: &str) -> Result<Box<dyn IpcStream>, PlatformError> {
        validate_endpoint(endpoint)?;
        let stream = UnixStream::connect(Path::new(endpoint))
            .await
            .map_err(|e| io("connect", &e))?;
        Ok(Box::new(stream))
    }
}

struct MacosUdsListener {
    endpoint: String,
    path: PathBuf,
    listener: UnixListener,
    expected_uid: u32,
    _lock: File,
}

impl Drop for MacosUdsListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[async_trait]
impl IpcListener for MacosUdsListener {
    fn endpoint_name(&self) -> &str {
        &self.endpoint
    }

    async fn accept(&self) -> Result<IpcConnection, PlatformError> {
        loop {
            let (stream, _) = self.listener.accept().await.map_err(|e| io("accept", &e))?;
            let cred = match stream.peer_cred() {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "dropping IPC peer without credentials");
                    continue;
                }
            };
            if cred.uid() != self.expected_uid {
                tracing::warn!(peer_uid = cred.uid(), "dropping IPC peer from another user");
                continue;
            }
            let pid = cred.pid().and_then(|p| u32::try_from(p).ok()).map(Pid);
            return Ok(IpcConnection {
                stream: Box::new(stream),
                peer: PeerProcess {
                    pid,
                    same_user: true,
                },
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[tokio::test]
    async fn private_socket_with_kernel_pid() {
        let root = tempfile::tempdir().unwrap();
        let endpoint = root.path().join("rt/d.sock");
        let endpoint = endpoint.to_string_lossy().into_owned();
        let ipc = MacosUdsIpc::new().unwrap();
        let listener = ipc.bind(&endpoint).await.unwrap();
        let meta = std::fs::metadata(&endpoint).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::metadata(root.path().join("rt")).unwrap().mode() & 0o777,
            0o700
        );
        let (server, client) = tokio::join!(listener.accept(), ipc.connect(&endpoint));
        let mut conn = server.unwrap();
        let mut client = client.unwrap();
        assert_eq!(conn.peer.pid, Some(Pid(std::process::id())));
        assert!(conn.peer.same_user);
        client.write_all(b"x").await.unwrap();
        let mut b = [0u8; 1];
        conn.stream.read_exact(&mut b).await.unwrap();
        assert!(ipc.bind(&endpoint).await.is_err());
        drop(listener);
        assert!(!Path::new(&endpoint).exists());
        let _again = ipc.bind(&endpoint).await.unwrap();
    }

    #[tokio::test]
    async fn foreign_uid_peers_are_dropped() {
        let root = tempfile::tempdir().unwrap();
        let endpoint = root.path().join("d.sock").to_string_lossy().into_owned();
        let me = current_euid().unwrap();
        let strict = MacosUdsIpc::for_uid(me.wrapping_add(1));
        let listener = strict.bind(&endpoint).await.unwrap();
        let _client = strict.connect(&endpoint).await.unwrap();
        let accepted =
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept()).await;
        assert!(
            accepted.is_err(),
            "peer with another uid must never be accepted"
        );
    }

    #[tokio::test]
    async fn rejects_endpoints_exceeding_darwin_sun_path_max() {
        let root = tempfile::tempdir().unwrap();
        let ipc = MacosUdsIpc::new().unwrap();

        // Exact 104-byte ASCII path (SUN_PATH_MAX includes NUL, so 104 bytes is too long).
        let base = format!("{}/", root.path().display());
        let pad_len = crate::SUN_PATH_MAX.saturating_sub(base.len());
        let ascii_long = format!("{base}{}", "a".repeat(pad_len));
        assert_eq!(ascii_long.len(), crate::SUN_PATH_MAX);
        let bind_err = ipc.bind(&ascii_long).await.err().unwrap();
        assert!(
            bind_err.to_string().contains("sun_path limit"),
            "unexpected bind error: {bind_err}"
        );
        assert!(
            !Path::new(&format!("{ascii_long}.lock")).exists(),
            "bind must reject oversized endpoints before creating lockfiles"
        );
        let connect_err = ipc.connect(&ascii_long).await.err().unwrap();
        assert!(
            connect_err.to_string().contains("sun_path limit"),
            "unexpected connect error: {connect_err}"
        );

        // Multibyte UTF-8 path: fewer than 104 chars, but >= 104 UTF-8 bytes.
        // Use a fixed short prefix so long macOS $TMPDIR paths do not push char count >= 104.
        let utf8_long = format!("/tmp/ac/{}", "é".repeat(50));
        assert!(utf8_long.chars().count() < crate::SUN_PATH_MAX);
        assert!(utf8_long.len() >= crate::SUN_PATH_MAX);
        assert!(
            ipc.bind(&utf8_long)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("sun_path limit")
        );
        assert!(
            ipc.connect(&utf8_long)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("sun_path limit")
        );
    }
}
