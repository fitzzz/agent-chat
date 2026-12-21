//! OS keychain via native async `secret-service` (Secret Service on `zbus 5`; verified with
//! gnome-keyring and KDE Wallet).
//!
//! Using async `secret-service` directly on the daemon's capped Tokio runtime avoids
//! `zbus::blocking` / `zbus::utils::block_on`, which otherwise spawns a second uncapped
//! `Builder::new_multi_thread()` Tokio runtime (128 extra idle `tokio-rt-worker` threads on a
//! 128-thread CPU). Stored items use the exact same attributes (`service`, `username`), label
//! (`keyring:{key}@{service}`), content type (`application/octet-stream`), and DH transport
//! encryption as `zbus-secret-service-keyring-store`, preserving 100% compatibility with existing
//! keyring entries.
//!
//! A locked keyring is reported as `SecretStoreStatus::Locked`, never silently replaced by a
//! weaker store.

use std::collections::HashMap;
use std::sync::Arc;

use agentchat_platform_api::{PlatformError, SecretStore, SecretStoreStatus};
use async_trait::async_trait;
use secret_service::{EncryptionType, Error as SsError, SecretService};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

const CONTENT_TYPE: &str = "application/octet-stream";

#[derive(Debug)]
enum StoreOpError {
    Locked,
    Unavailable(String),
}

fn classify_ss_error(err: SsError) -> StoreOpError {
    match err {
        SsError::Locked | SsError::Prompt | SsError::PromptDisconnected | SsError::NoResult => {
            StoreOpError::Locked
        }
        other => StoreOpError::Unavailable(other.to_string()),
    }
}

/// Maps Secret Service errors onto the platform contract.
#[must_use]
pub fn map_error(e: &SsError) -> PlatformError {
    match e {
        SsError::Locked | SsError::Prompt | SsError::PromptDisconnected | SsError::NoResult => {
            PlatformError::SecretStoreLocked
        }
        other => PlatformError::Io(format!("secret service: {other}")),
    }
}

/// Maps the result of a status probe onto `SecretStoreStatus`.
#[must_use]
pub fn status_from_probe(result: &Result<(), SsError>) -> SecretStoreStatus {
    match result {
        Ok(()) => SecretStoreStatus::Ready,
        Err(
            SsError::Locked | SsError::Prompt | SsError::PromptDisconnected | SsError::NoResult,
        ) => SecretStoreStatus::Locked,
        Err(other) => SecretStoreStatus::Unavailable {
            reason: other.to_string(),
        },
    }
}

fn op_error_to_platform(err: StoreOpError) -> PlatformError {
    match err {
        StoreOpError::Locked => PlatformError::SecretStoreLocked,
        StoreOpError::Unavailable(reason) => PlatformError::Io(format!("secret service: {reason}")),
    }
}

fn op_result_to_status(
    result: &Result<Option<Zeroizing<Vec<u8>>>, StoreOpError>,
) -> SecretStoreStatus {
    match result {
        Ok(_) => SecretStoreStatus::Ready,
        Err(StoreOpError::Locked) => SecretStoreStatus::Locked,
        Err(StoreOpError::Unavailable(reason)) => SecretStoreStatus::Unavailable {
            reason: reason.clone(),
        },
    }
}

fn is_bus_transport_error(err: &SsError) -> bool {
    matches!(err, SsError::Zbus(_) | SsError::Unavailable)
}

#[derive(Clone)]
pub struct KeyringSecretStore {
    service: String,
    conn: Arc<Mutex<Option<SecretService<'static>>>>,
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
            conn: Arc::new(Mutex::new(None)),
        }
    }

    fn search_attrs<'a>(&'a self, key: &'a str) -> HashMap<&'a str, &'a str> {
        let mut attrs = HashMap::with_capacity(2);
        attrs.insert("service", self.service.as_str());
        attrs.insert("username", key);
        attrs
    }

    fn item_label(&self, key: &str) -> String {
        format!("keyring:{key}@{}", self.service)
    }

    async fn get_inner(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, StoreOpError> {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            let ss = SecretService::connect(EncryptionType::Dh)
                .await
                .map_err(classify_ss_error)?;
            *guard = Some(ss);
        }
        let Some(ss) = guard.as_ref() else {
            return Err(StoreOpError::Unavailable(
                "secret service connection missing".to_string(),
            ));
        };
        let attrs = self.search_attrs(key);
        let search = match ss.search_items(attrs).await {
            Ok(s) => s,
            Err(err) => {
                if is_bus_transport_error(&err) {
                    *guard = None;
                }
                return Err(classify_ss_error(err));
            }
        };
        if !search.locked.is_empty() {
            let refs: Vec<&secret_service::Item<'_>> = search.locked.iter().collect();
            if let Err(err) = ss.unlock_all(&refs).await {
                if is_bus_transport_error(&err) {
                    *guard = None;
                }
                return Err(classify_ss_error(err));
            }
        }
        let Some(item) = search.unlocked.into_iter().chain(search.locked).next() else {
            return Ok(None);
        };
        let secret = match item.get_secret().await {
            Ok(bytes) => bytes,
            Err(err) => {
                if is_bus_transport_error(&err) {
                    *guard = None;
                }
                return Err(classify_ss_error(err));
            }
        };
        Ok(Some(Zeroizing::new(secret)))
    }

    async fn put_inner(&self, key: &str, value: &[u8]) -> Result<(), StoreOpError> {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            let ss = SecretService::connect(EncryptionType::Dh)
                .await
                .map_err(classify_ss_error)?;
            *guard = Some(ss);
        }
        let Some(ss) = guard.as_ref() else {
            return Err(StoreOpError::Unavailable(
                "secret service connection missing".to_string(),
            ));
        };
        let attrs = self.search_attrs(key);
        let search = match ss.search_items(attrs.clone()).await {
            Ok(s) => s,
            Err(err) => {
                if is_bus_transport_error(&err) {
                    *guard = None;
                }
                return Err(classify_ss_error(err));
            }
        };
        if !search.locked.is_empty() {
            let refs: Vec<&secret_service::Item<'_>> = search.locked.iter().collect();
            if let Err(err) = ss.unlock_all(&refs).await {
                if is_bus_transport_error(&err) {
                    *guard = None;
                }
                return Err(classify_ss_error(err));
            }
        }
        if let Some(item) = search.unlocked.into_iter().chain(search.locked).next() {
            if let Err(err) = item.set_secret(value, CONTENT_TYPE).await {
                if is_bus_transport_error(&err) {
                    *guard = None;
                }
                return Err(classify_ss_error(err));
            }
            return Ok(());
        }
        let collection = match ss.get_default_collection().await {
            Ok(c) => c,
            Err(err) => {
                if is_bus_transport_error(&err) {
                    *guard = None;
                }
                return Err(classify_ss_error(err));
            }
        };
        match collection.is_locked().await {
            Ok(true) => {
                if let Err(err) = collection.unlock().await {
                    if is_bus_transport_error(&err) {
                        *guard = None;
                    }
                    return Err(classify_ss_error(err));
                }
            }
            Ok(false) => {}
            Err(err) => {
                if is_bus_transport_error(&err) {
                    *guard = None;
                }
                return Err(classify_ss_error(err));
            }
        }
        let label = self.item_label(key);
        if let Err(err) = collection
            .create_item(&label, attrs, value, true, CONTENT_TYPE)
            .await
        {
            if is_bus_transport_error(&err) {
                *guard = None;
            }
            return Err(classify_ss_error(err));
        }
        Ok(())
    }

    async fn delete_inner(&self, key: &str) -> Result<(), StoreOpError> {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            let ss = SecretService::connect(EncryptionType::Dh)
                .await
                .map_err(classify_ss_error)?;
            *guard = Some(ss);
        }
        let Some(ss) = guard.as_ref() else {
            return Err(StoreOpError::Unavailable(
                "secret service connection missing".to_string(),
            ));
        };
        let attrs = self.search_attrs(key);
        let search = match ss.search_items(attrs).await {
            Ok(s) => s,
            Err(err) => {
                if is_bus_transport_error(&err) {
                    *guard = None;
                }
                return Err(classify_ss_error(err));
            }
        };
        if !search.locked.is_empty() {
            let refs: Vec<&secret_service::Item<'_>> = search.locked.iter().collect();
            if let Err(err) = ss.unlock_all(&refs).await {
                if is_bus_transport_error(&err) {
                    *guard = None;
                }
                return Err(classify_ss_error(err));
            }
        }
        for item in search.unlocked.into_iter().chain(search.locked) {
            if let Err(err) = item.delete().await {
                if is_bus_transport_error(&err) {
                    *guard = None;
                }
                return Err(classify_ss_error(err));
            }
        }
        Ok(())
    }
}

#[async_trait]
impl SecretStore for KeyringSecretStore {
    async fn status(&self) -> SecretStoreStatus {
        let probe = self.get_inner("status-probe").await;
        op_result_to_status(&probe)
    }

    async fn get(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> {
        self.get_inner(key).await.map_err(op_error_to_platform)
    }

    async fn put(&self, key: &str, value: &[u8]) -> Result<(), PlatformError> {
        self.put_inner(key, value)
            .await
            .map_err(op_error_to_platform)
    }

    async fn delete(&self, key: &str) -> Result<(), PlatformError> {
        self.delete_inner(key).await.map_err(op_error_to_platform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_keyring_is_reported_honestly() {
        assert_eq!(
            status_from_probe(&Err(SsError::Locked)),
            SecretStoreStatus::Locked
        );
        assert_eq!(
            status_from_probe(&Err(SsError::Prompt)),
            SecretStoreStatus::Locked
        );
        assert_eq!(status_from_probe(&Ok(())), SecretStoreStatus::Ready);
        assert!(matches!(
            status_from_probe(&Err(SsError::Unavailable)),
            SecretStoreStatus::Unavailable { .. }
        ));
        assert_eq!(
            map_error(&SsError::Locked),
            PlatformError::SecretStoreLocked
        );
        assert_eq!(op_result_to_status(&Ok(None)), SecretStoreStatus::Ready);
        assert_eq!(
            op_result_to_status(&Err(StoreOpError::Locked)),
            SecretStoreStatus::Locked
        );
    }

    #[test]
    fn item_attributes_and_label_match_keyring_convention() {
        let store = KeyringSecretStore::new("dev.agentchat".into());
        let attrs = store.search_attrs("agentchat/identity");
        assert_eq!(attrs.get("service"), Some(&"dev.agentchat"));
        assert_eq!(attrs.get("username"), Some(&"agentchat/identity"));
        assert_eq!(
            store.item_label("agentchat/identity"),
            "keyring:agentchat/identity@dev.agentchat"
        );
    }
}
