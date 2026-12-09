//! Explicit opt-in plain-file secret store for headless boxes without an OS keychain.
//!
//! It always reports [`SecretStoreStatus::PlainFileWarning`] so `doctor`, the tray, and the web
//! dashboard can keep the weaker storage visible.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_platform_api::{PlatformError, SecretStore, SecretStoreStatus};
use async_trait::async_trait;
use zeroize::Zeroizing;

use crate::entropy::to_hex;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
pub struct FileSecretStore {
    dir: PathBuf,
}

impl FileSecretStore {
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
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
        SecretStoreStatus::PlainFileWarning {
            path: self.dir.to_string_lossy().into_owned(),
        }
    }

    async fn get(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        let path = self.path_for(key)?;
        match tokio::fs::read(&path).await {
            Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io("read secret", &e)),
        }
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<(), PlatformError> {
        let path = self.path_for(key)?;
        tokio::fs::create_dir_all(&self.dir)
            .await
            .map_err(|e| io("create secret directory", &e))?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .dir
            .join(format!(".secret.tmp.{}.{seq}", std::process::id()));
        if let Err(e) = tokio::fs::write(&tmp, value).await {
            let _ = tokio::fs::remove_file(&tmp).await;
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
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io("delete secret", &e)),
        }
    }
}

#[cfg(test)]
mod tests {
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
}
