//! Explicit opt-in plain-file secret store for headless boxes without an OS keychain.
//!
//! Opened with [`FileSecretStore::new`] or [`FileSecretStore::with_private_writer`] it always
//! reports [`SecretStoreStatus::PlainFileWarning`] so `doctor`, the tray, and the web
//! dashboard can keep the weaker storage visible. OS platform crates inject a [`PrivateFileWriter`]
//! so secret directories (`0700`) and secret files (`0600`) are created with owner-only
//! permissions while keeping `platform-portable` free of OS conditionals (Rule A6).

use std::fmt;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_platform_api::{PlatformError, SecretStore, SecretStoreStatus};
use async_trait::async_trait;
use zeroize::Zeroizing;

use crate::entropy::{random_32, to_hex};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Callback injected by an OS crate to write a secret file atomically with owner-only permissions
/// (`0700` parent directory and `0600` file on Unix/macOS).
pub type PrivateFileWriter = Arc<dyn Fn(&Path, &[u8]) -> Result<(), PlatformError> + Send + Sync>;

/// Callback injected by an OS crate that verifies a secret directory and everything in it is
/// private to the current user (owner, modes, no symlinks) without repairing anything.
pub type SecretDirAuditor = Arc<dyn Fn(&Path) -> Result<(), PlatformError> + Send + Sync>;

#[derive(Clone)]
pub struct FileSecretStore {
    dir: PathBuf,
    writer: Option<PrivateFileWriter>,
    auditor: Option<SecretDirAuditor>,
}

impl fmt::Debug for FileSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSecretStore")
            .field("dir", &self.dir)
            .field("has_private_writer", &self.writer.is_some())
            .field("audited", &self.auditor.is_some())
            .finish()
    }
}

impl FileSecretStore {
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            writer: None,
            auditor: None,
        }
    }

    /// Creates a file secret store that delegates every write to an OS-specific owner-only file
    /// writer (`0700` directory + `0600` atomic file on Unix/macOS).
    #[must_use]
    pub fn with_private_writer(dir: PathBuf, writer: PrivateFileWriter) -> Self {
        Self {
            dir,
            writer: Some(writer),
            auditor: None,
        }
    }

    /// File store for a managed single-user container that has no OS keychain by design. The
    /// directory is audited before every use: `Ready` while the audit passes, otherwise
    /// `Unavailable`, and every read, write, and delete is refused until it is fixed.
    #[must_use]
    pub fn for_managed_container(
        dir: PathBuf,
        writer: PrivateFileWriter,
        auditor: SecretDirAuditor,
    ) -> Self {
        Self {
            dir,
            writer: Some(writer),
            auditor: Some(auditor),
        }
    }

    fn audit(&self) -> Result<(), PlatformError> {
        self.auditor
            .as_ref()
            .map_or(Ok(()), |audit| audit(&self.dir))
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path_for(&self, key: &str) -> Result<PathBuf, PlatformError> {
        if key.is_empty() || key.len() > 200 {
            return Err(PlatformError::PermissionDenied(
                "secret key must be 1..=200 bytes".to_string(),
            ));
        }
        // Hex-encoding the key makes path traversal impossible regardless of its contents.
        Ok(self.dir.join(format!("{}.secret", to_hex(key.as_bytes()))))
    }
}

fn io(context: &str, e: &std::io::Error) -> PlatformError {
    PlatformError::Io(format!("{context}: {e}"))
}

#[async_trait]
impl SecretStore for FileSecretStore {
    async fn status(&self) -> SecretStoreStatus {
        if self.auditor.is_some() {
            return match self.audit() {
                Ok(()) => SecretStoreStatus::Ready,
                Err(e) => SecretStoreStatus::Unavailable {
                    reason: e.to_string(),
                },
            };
        }
        SecretStoreStatus::PlainFileWarning {
            path: self.dir.to_string_lossy().into_owned(),
        }
    }

    async fn get(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        let path = self.path_for(key)?;
        self.audit()?;
        match tokio::fs::symlink_metadata(&path).await {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(PlatformError::PermissionDenied(format!(
                    "secret file {} must be a regular file, not a symlink",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io("inspect secret", &e)),
        }
        match tokio::fs::read(&path).await {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io("read secret", &e)),
        }
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<(), PlatformError> {
        let path = self.path_for(key)?;
        self.audit()?;
        if let Some(writer) = &self.writer {
            return writer(&path, value);
        }
        if let Ok(meta) = std::fs::symlink_metadata(&self.dir)
            && (meta.file_type().is_symlink() || !meta.is_dir())
        {
            return Err(PlatformError::PermissionDenied(format!(
                "secret directory {} must be a real directory, not a symlink",
                self.dir.display()
            )));
        }
        tokio::fs::create_dir_all(&self.dir)
            .await
            .map_err(|e| io("create secret directory", &e))?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = to_hex(&random_32()?[..8]);
        let tmp = self
            .dir
            .join(format!(".secret.tmp.{}.{seq}.{nonce}", std::process::id()));
        let write_res = (|| -> std::io::Result<()> {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            file.write_all(value)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(io("write secret", &e));
        }
        if let Err(e) = tokio::fs::rename(&tmp, &path).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(io("commit secret", &e));
        }
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), PlatformError> {
        let path = self.path_for(key)?;
        self.audit()?;
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io("delete secret", &e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[tokio::test]
    async fn round_trip_and_traversal_safe() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileSecretStore::new(dir.path().join("s"));
        assert!(matches!(
            store.status().await,
            SecretStoreStatus::PlainFileWarning { .. }
        ));
        assert_eq!(store.get("../../etc/passwd").await.unwrap(), None);
        store.put("../../escape", b"v1").await.unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        assert_eq!(
            store
                .get("../../escape")
                .await
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(b"v1".as_slice())
        );
        store.put("../../escape", b"v2").await.unwrap();
        assert_eq!(
            store
                .get("../../escape")
                .await
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(b"v2".as_slice())
        );
        store.delete("../../escape").await.unwrap();
        store.delete("../../escape").await.unwrap();
        assert_eq!(store.get("../../escape").await.unwrap(), None);
        assert!(store.put("", b"x").await.is_err());
    }

    #[tokio::test]
    async fn managed_container_store_is_ready_only_while_the_audit_passes() {
        use std::sync::atomic::AtomicBool;

        let dir = tempfile::tempdir().unwrap();
        let healthy = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&healthy);
        let store = FileSecretStore::for_managed_container(
            dir.path().to_path_buf(),
            Arc::new(|path, bytes| std::fs::write(path, bytes).map_err(|e| io("write", &e))),
            Arc::new(move |_| {
                if flag.load(Ordering::SeqCst) {
                    Ok(())
                } else {
                    Err(PlatformError::PermissionDenied("tampered".to_string()))
                }
            }),
        );
        assert_eq!(store.status().await, SecretStoreStatus::Ready);
        store.put("k", b"v").await.unwrap();
        healthy.store(false, Ordering::SeqCst);
        assert!(matches!(
            store.status().await,
            SecretStoreStatus::Unavailable { .. }
        ));
        assert!(store.get("k").await.is_err());
        assert!(store.put("k", b"w").await.is_err());
        assert!(store.delete("k").await.is_err());
        healthy.store(true, Ordering::SeqCst);
        assert_eq!(
            store.get("k").await.unwrap().as_deref().map(Vec::as_slice),
            Some(b"v".as_slice())
        );
    }

    #[tokio::test]
    async fn private_writer_is_used_for_every_put() {
        let dir = tempfile::tempdir().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);
        let store = FileSecretStore::with_private_writer(
            dir.path().join("priv"),
            Arc::new(move |path, bytes| {
                calls_cb.fetch_add(1, Ordering::SeqCst);
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| io("mkdir", &e))?;
                }
                std::fs::write(path, bytes).map_err(|e| io("write", &e))
            }),
        );
        store.put("token", b"secret-bytes").await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            store
                .get("token")
                .await
                .unwrap()
                .as_deref()
                .map(Vec::as_slice),
            Some(b"secret-bytes".as_slice())
        );
    }
}
