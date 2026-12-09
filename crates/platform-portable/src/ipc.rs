//! Portable local IPC over `interprocess` local sockets: Unix-domain sockets on Unix-like
//! systems, named pipes on Windows.
//!
//! Endpoints that look like paths (contain `/` or `\`) are filesystem names; anything else is a
//! namespaced name. Access control is the responsibility of the endpoint's location (a per-user
//! directory or a per-user pipe name); OS-native peer-UID checks live in the OS crates.

use std::io;

use agentchat_platform_api::{
    IpcConnection, IpcListener, IpcStream, LocalIpc, PeerProcess, Pid, PlatformError,
};
use async_trait::async_trait;
use interprocess::local_socket::tokio::prelude::*;
use interprocess::local_socket::tokio::{Listener, Stream};
use interprocess::local_socket::{GenericFilePath, GenericNamespaced, ListenerOptions, Name};

fn is_path_like(endpoint: &str) -> bool {
    endpoint.contains('/') || endpoint.contains('\\')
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

/// `interprocess`-backed [`LocalIpc`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PortableIpc;

impl PortableIpc {
    fn listen(endpoint: &str) -> io::Result<Listener> {
        ListenerOptions::new()
            .name(to_name(endpoint)?)
            .create_tokio()
    }
}

#[async_trait]
impl LocalIpc for PortableIpc {
    async fn bind(&self, endpoint: &str) -> Result<Box<dyn IpcListener>, PlatformError> {
        if let Some(parent) = std::path::Path::new(endpoint)
            .parent()
            .filter(|_| is_path_like(endpoint))
        {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| io_err("create endpoint directory", &e))?;
        }
        let listener = match Self::listen(endpoint) {
            Ok(l) => l,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && is_path_like(endpoint) => {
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
                Self::listen(endpoint).map_err(|e| io_err("bind", &e))?
            }
            Err(e) => return Err(io_err("bind", &e)),
        };
        Ok(Box::new(PortableListener {
            endpoint: endpoint.to_string(),
            listener,
        }))
    }

    async fn connect(&self, endpoint: &str) -> Result<Box<dyn IpcStream>, PlatformError> {
        let name = to_name(endpoint).map_err(|e| io_err("endpoint", &e))?;
        let stream = Stream::connect(name)
            .await
            .map_err(|e| io_err("connect", &e))?;
        Ok(Box::new(stream))
    }
}

struct PortableListener {
    endpoint: String,
    listener: Listener,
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
        let pid = stream
            .peer_creds()
            .ok()
            .and_then(|c| c.pid())
            .and_then(|p| u32::try_from(p).ok())
            .map(Pid);
        Ok(IpcConnection {
            stream: Box::new(stream),
            // The endpoint lives in a per-user location; kernel UID checks are layered on by the
            // OS crates where available.
            peer: PeerProcess {
                pid,
                same_user: true,
            },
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
            assert!(conn.peer.pid.is_some());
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
    async fn connect_to_missing_endpoint_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = dir.path().join("none.sock").to_string_lossy().into_owned();
        let err = PortableIpc.connect(&endpoint).await.err().unwrap();
        assert!(matches!(err, PlatformError::NotFound(_)), "{err:?}");
    }
}
