//! OS keychain via `keyring-core` + `zbus-secret-service-keyring-store` (Secret Service on
//! `zbus 5`; verified with gnome-keyring). A locked keyring is reported as
//! `SecretStoreStatus::Locked`, never silently replaced by a weaker store.

use std::sync::{Arc, Mutex};

use agentchat_platform_api::{PlatformError, SecretStore, SecretStoreStatus};
use async_trait::async_trait;
use keyring_core::{CredentialStore, Entry, Error as KeyringError};
use zeroize::Zeroizing;

/// Maps keyring errors onto the platform contract.
#[must_use]
pub fn map_error(e: &KeyringError) -> PlatformError {
    match e {
        KeyringError::NoStorageAccess(_) => PlatformError::SecretStoreLocked,
        KeyringError::NoEntry => PlatformError::NotFound("secret".to_string()),
        other => PlatformError::Io(format!("secret service: {other}")),
    }
}

/// Maps the result of a status probe onto `SecretStoreStatus`.
#[must_use]
pub fn status_from_probe(result: &Result<(), KeyringError>) -> SecretStoreStatus {
    match result {
        Ok(()) | Err(KeyringError::NoEntry) => SecretStoreStatus::Ready,
        Err(KeyringError::NoStorageAccess(_)) => SecretStoreStatus::Locked,
        Err(other) => SecretStoreStatus::Unavailable {
            reason: other.to_string(),
        },
    }
}

/// Drops a cached blocking value on a plain OS thread when dropped on a Tokio runtime thread.
///
/// `zbus::blocking` proxies (used inside `zbus-secret-service-keyring-store`) call
/// `zbus::utils::block_on` in their `Drop` impl, which panics with
/// `Cannot start a runtime from within a runtime` if dropped during Tokio runtime shutdown.
fn drop_off_tokio<T: Send + 'static>(value: T) {
    if tokio::runtime::Handle::try_current().is_ok() {
        let _ = std::thread::Builder::new()
            .name("agentchat-keyring-drop".to_string())
            .spawn(move || drop(value))
            .and_then(|handle| {
                handle
                    .join()
                    .map_err(|_| std::io::Error::other("keyring drop thread panicked"))
            });
    } else {
        drop(value);
    }
}

struct CachedKeyringStore {
    inner: Mutex<Option<Arc<CredentialStore>>>,
}

impl Drop for CachedKeyringStore {
    fn drop(&mut self) {
        if let Some(store) = self.inner.get_mut().ok().and_then(Option::take) {
            drop_off_tokio(store);
        }
    }
}

#[derive(Clone)]
pub struct KeyringSecretStore {
    service: String,
    store: Arc<CachedKeyringStore>,
}

impl std::fmt::Debug for KeyringSecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringSecretStore")
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

impl KeyringSecretStore {
    /// Secrets are stored under service name `service` (the brand's reverse-DNS id).
    #[must_use]
    pub fn new(service: String) -> Self {
        Self {
            service,
            store: Arc::new(CachedKeyringStore {
                inner: Mutex::new(None),
            }),
        }
    }

    /// Runs a blocking keyring operation off the async runtime, connecting lazily.
    async fn with_entry<R, F>(&self, key: &str, op: F) -> Result<R, KeyringError>
    where
        R: Send + 'static,
        F: FnOnce(&Entry) -> Result<R, KeyringError> + Send + 'static,
    {
        let service = self.service.clone();
        let key = key.to_string();
        let slot = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            let res = {
                let store = {
                    let mut guard = slot.inner.lock().map_err(|_| {
                        KeyringError::NoStorageAccess("keyring mutex poisoned".into())
                    })?;
                    if let Some(store) = guard.as_ref() {
                        Arc::clone(store)
                    } else {
                        let store: Arc<CredentialStore> =
                            zbus_secret_service_keyring_store::Store::new()?;
                        *guard = Some(Arc::clone(&store));
                        store
                    }
                };
                let entry = Entry::new_in_store(&store, &service, &key)?;
                op(&entry)
            };
            // Drop `slot` AFTER `entry` and `store` so `CachedKeyringStore::drop` owns the final
            // reference and always moves the `zbus::blocking` teardown off Tokio threads.
            drop(slot);
            res
        })
        .await
        .map_err(|e| KeyringError::NoStorageAccess(format!("keyring task: {e}").into()))?
    }
}

#[async_trait]
impl SecretStore for KeyringSecretStore {
    async fn status(&self) -> SecretStoreStatus {
        let probe = self
            .with_entry("status-probe", |e| e.get_secret().map(drop))
            .await;
        status_from_probe(&probe)
    }

    async fn get(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        match self.with_entry(key, Entry::get_secret).await {
            Ok(v) => Ok(Some(Zeroizing::new(v))),
            Err(KeyringError::NoEntry) => Ok(None),
            Err(e) => Err(map_error(&e)),
        }
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<(), PlatformError> {
        let value = Zeroizing::new(value.to_vec());
        self.with_entry(key, move |e| e.set_secret(&value))
            .await
            .map_err(|e| map_error(&e))
    }

    async fn delete(&self, key: &str) -> Result<(), PlatformError> {
        match self.with_entry(key, Entry::delete_credential).await {
            Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
            Err(e) => Err(map_error(&e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_keyring_is_reported_honestly() {
        let locked = KeyringError::NoStorageAccess("locked".into());
        assert_eq!(status_from_probe(&Err(locked)), SecretStoreStatus::Locked);
        assert_eq!(
            status_from_probe(&Err(KeyringError::NoEntry)),
            SecretStoreStatus::Ready
        );
        assert!(matches!(
            status_from_probe(&Err(KeyringError::PlatformFailure("dbus down".into()))),
            SecretStoreStatus::Unavailable { .. }
        ));
        assert_eq!(
            map_error(&KeyringError::NoStorageAccess("x".into())),
            PlatformError::SecretStoreLocked
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn drop_off_tokio_runs_blocking_destructor_outside_tokio_runtime() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct Probe {
            ran_outside_tokio: Arc<AtomicBool>,
        }
        impl Drop for Probe {
            fn drop(&mut self) {
                if tokio::runtime::Handle::try_current().is_err() {
                    // Prove starting a nested runtime (like `zbus::utils::block_on`) succeeds.
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap();
                    rt.block_on(async {});
                    self.ran_outside_tokio.store(true, Ordering::SeqCst);
                }
            }
        }

        let flag = Arc::new(AtomicBool::new(false));
        drop_off_tokio(Probe {
            ran_outside_tokio: Arc::clone(&flag),
        });
        assert!(
            flag.load(Ordering::SeqCst),
            "destructor must execute on a plain OS thread outside any Tokio runtime"
        );
    }
}
