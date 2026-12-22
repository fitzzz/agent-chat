//! Local device identity: Ed25519 signing key (derived from the `DeviceSecret`), rotatable X25519
//! KEM keys (7-day validity, 7-day post-expiry retention = 14 days total, re-derived from
//! persisted seeds), the `ClearanceKey` that MACs persisted holds, and the presenter `view_key`.
//! All key material lives in the platform `SecretStore` (OS keyring); nothing secret touches the
//! SQLite store.

use core::fmt;
use std::sync::RwLock;

use agentchat_crypto::{DeviceKeys, DeviceSecret};
pub use agentchat_crypto::{
    KEM_RETENTION_AFTER_EXPIRY_S, KEM_RETENTION_S, KEM_ROTATION_LEAD_S, KEM_ROTATION_S,
};
use agentchat_platform_api::SecretStore;
use agentchat_policy::ClearanceKey;
use agentchat_protocol::{
    DeviceAddr, DeviceId, DevicePublicKeys, KemKeyId, ParticipantId, Timestamp,
    canonical_server_url,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::DaemonError;
use crate::rng::{IdGen, SeedRng, from_hex, to_hex};

/// Rotate when the active KEM certificate expires within this window.
pub const KEM_ROTATE_AHEAD_S: u64 = KEM_ROTATION_LEAD_S;

pub(crate) const KEY_IDENTITY: &str = "agentchat/identity";
pub(crate) const KEY_DEVICE_SECRET: &str = "agentchat/device-secret";
pub(crate) const KEY_CLEARANCE: &str = "agentchat/clearance-key";
pub(crate) const KEY_VIEW: &str = "agentchat/view-key";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredKem {
    id: KemKeyId,
    not_after: Timestamp,
    seed_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredIdentity {
    participant: ParticipantId,
    device: DeviceId,
    display_name: String,
    enrolled: bool,
    #[serde(default)]
    enrolled_server: Option<String>,
    #[serde(default)]
    keys_unpublished: bool,
    kems: Vec<StoredKem>,
}

struct MutableIdentity {
    me: DeviceAddr,
    display_name: String,
    enrolled: bool,
    enrolled_server: Option<String>,
    keys: DeviceKeys,
    keys_unpublished: bool,
    /// Earliest timestamp (ms) at which a non-active persisted KEM entry in `KEY_IDENTITY`
    /// becomes eligible for pruning (`not_after + retention_ms`), cached in memory so
    /// `prune_expired_kems()` avoids unconditional keyring IPC when nothing needs pruning.
    next_persisted_kem_prune_at: Option<Timestamp>,
}

/// The daemon's own cryptographic identity (live-updatable for enrollment, sign-out, and runtime
/// KEM rotation without restarting the daemon).
pub struct LocalIdentity {
    inner: RwLock<MutableIdentity>,
    /// Serializes read-modify-write mutations to `KEY_IDENTITY` so concurrent KEM rotation,
    /// publication, enrollment, and sign-out can never overwrite each other.
    persist_lock: AsyncMutex<()>,
    device_secret: Zeroizing<[u8; 32]>,
    pub clearance: ClearanceKey,
    pub view_key: Zeroizing<[u8; 32]>,
    pub scanner_salt: [u8; 16],
    /// True when `load_or_create` rotated the KEM key or persisted keys are still unpublished.
    pub rotated: bool,
}

impl fmt::Debug for LocalIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("LocalIdentity")
            .field("me", &guard.me)
            .field("display_name", &guard.display_name)
            .field("keys", &guard.keys)
            .field("enrolled", &guard.enrolled)
            .field("keys_unpublished", &guard.keys_unpublished)
            .finish_non_exhaustive()
    }
}

fn salt_from(view_key: &[u8; 32]) -> [u8; 16] {
    let digest = agentchat_crypto::audit_chain_next(view_key, b"agentchat/v1/engine/scanner-salt");
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&digest[..16]);
    salt
}

fn retention_after_expiry_ms() -> u64 {
    KEM_RETENTION_AFTER_EXPIRY_S.saturating_mul(1_000)
}

fn earliest_persisted_prune_at(kems: &[StoredKem]) -> Option<Timestamp> {
    // Active KEM is `kems.last()` and is never pruned; only older retained KEMs can expire out.
    let retained = kems.get(..kems.len().saturating_sub(1))?;
    retained
        .iter()
        .map(|k| {
            k.not_after
                .saturating_add_secs(KEM_RETENTION_AFTER_EXPIRY_S)
        })
        .min()
}

impl LocalIdentity {
    /// Fresh in-memory identity (tests and first run).
    #[must_use]
    pub fn generate(me: DeviceAddr, display_name: &str, ids: &IdGen) -> Self {
        let now = ids.now();
        let secret_bytes = ids.bytes32();
        let secret = DeviceSecret::from_bytes(secret_bytes);
        let mut seed_rng = SeedRng::new(ids.bytes32());
        let keys = DeviceKeys::from_secret(
            &secret,
            ids.kem(),
            now.saturating_add_secs(KEM_ROTATION_S),
            &mut seed_rng,
        );
        let view_key = ids.bytes32();
        Self {
            inner: RwLock::new(MutableIdentity {
                me,
                display_name: display_name.to_string(),
                enrolled: false,
                enrolled_server: None,
                keys,
                keys_unpublished: false,
                next_persisted_kem_prune_at: None,
            }),
            persist_lock: AsyncMutex::new(()),
            device_secret: Zeroizing::new(secret_bytes),
            clearance: ClearanceKey::from_bytes(ids.bytes32()),
            scanner_salt: salt_from(&view_key),
            view_key: Zeroizing::new(view_key),
            rotated: false,
        }
    }

    #[must_use]
    pub fn me(&self) -> DeviceAddr {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .me
            .clone()
    }

    #[must_use]
    pub fn display_name(&self) -> String {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .display_name
            .clone()
    }

    #[must_use]
    pub fn is_enrolled(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .enrolled
    }

    #[must_use]
    pub fn enrolled_server(&self) -> Option<String> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .enrolled_server
            .clone()
    }

    /// Reads the enrolled `DeviceId` from `SecretStore` only if its recorded server origin
    /// matches `expected_server` (preventing credential reuse across team server switches).
    pub async fn load_enrolled_device_for_server(
        secrets: &dyn SecretStore,
        expected_server: Option<&str>,
    ) -> Result<Option<DeviceId>, DaemonError> {
        let Some(raw) = secrets
            .get(KEY_IDENTITY)
            .await
            .map_err(|e| DaemonError::Config(format!("secret store: {e}")))?
        else {
            return Ok(None);
        };
        let stored: StoredIdentity = serde_json::from_slice(&raw)
            .map_err(|e| DaemonError::Config(format!("corrupt identity record: {e}")))?;
        if !stored.enrolled {
            return Ok(None);
        }
        if let (Some(bound), Some(expected)) = (
            stored
                .enrolled_server
                .as_deref()
                .and_then(canonical_server_url),
            expected_server.and_then(canonical_server_url),
        ) && bound != expected
        {
            return Ok(None);
        }
        Ok(Some(stored.device))
    }

    #[must_use]
    pub fn keys_unpublished(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys_unpublished
    }

    #[must_use]
    pub fn public_keys(&self) -> DevicePublicKeys {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys
            .public_keys()
    }

    /// Snapshot of the current key bundle (active + retained KEMs) for sealing/opening envelopes.
    #[must_use]
    pub fn keys_snapshot(&self) -> DeviceKeys {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys
            .clone()
    }

    /// Reads the enrolled `DeviceId` from `SecretStore` (if this device was previously enrolled).
    pub async fn load_enrolled_device(
        secrets: &dyn SecretStore,
    ) -> Result<Option<DeviceId>, DaemonError> {
        let Some(raw) = secrets
            .get(KEY_IDENTITY)
            .await
            .map_err(|e| DaemonError::Config(format!("secret store: {e}")))?
        else {
            return Ok(None);
        };
        let stored: StoredIdentity = serde_json::from_slice(&raw)
            .map_err(|e| DaemonError::Config(format!("corrupt identity record: {e}")))?;
        Ok(stored.enrolled.then_some(stored.device))
    }

    /// Loads the persisted identity from the `SecretStore`, creating it on first run and
    /// rotating the KEM key when it is about to expire.
    pub async fn load_or_create(
        secrets: &dyn SecretStore,
        ids: &IdGen,
        default_display_name: &str,
    ) -> Result<Self, DaemonError> {
        let now = ids.now();
        let parse_key32 = |name: &str,
                           raw: Option<Zeroizing<Vec<u8>>>|
         -> Result<Option<[u8; 32]>, DaemonError> {
            match raw {
                None => Ok(None),
                Some(v) => <[u8; 32]>::try_from(v.as_slice())
                    .map(Some)
                    .map_err(|_| {
                        DaemonError::Config(format!(
                            "{name} in secret store is malformed (expected 32 bytes); refusing to replace it"
                        ))
                    }),
            }
        };
        let secret_err = |e: agentchat_platform_api::PlatformError| {
            DaemonError::Config(format!("secret store: {e}"))
        };

        let device_secret = match parse_key32(
            KEY_DEVICE_SECRET,
            secrets.get(KEY_DEVICE_SECRET).await.map_err(secret_err)?,
        )? {
            Some(s) => s,
            None => {
                let s = ids.bytes32();
                secrets
                    .put(KEY_DEVICE_SECRET, &s)
                    .await
                    .map_err(secret_err)?;
                s
            }
        };
        let clearance = match parse_key32(
            KEY_CLEARANCE,
            secrets.get(KEY_CLEARANCE).await.map_err(secret_err)?,
        )? {
            Some(s) => s,
            None => {
                let s = ids.bytes32();
                secrets.put(KEY_CLEARANCE, &s).await.map_err(secret_err)?;
                s
            }
        };
        let view_key =
            match parse_key32(KEY_VIEW, secrets.get(KEY_VIEW).await.map_err(secret_err)?)? {
                Some(s) => s,
                None => {
                    let s = ids.bytes32();
                    secrets.put(KEY_VIEW, &s).await.map_err(secret_err)?;
                    s
                }
            };
        let mut stored: StoredIdentity =
            match secrets.get(KEY_IDENTITY).await.map_err(secret_err)? {
                Some(raw) => serde_json::from_slice(&raw)
                    .map_err(|e| DaemonError::Config(format!("corrupt identity record: {e}")))?,
                None => StoredIdentity {
                    participant: ParticipantId::from_timestamp_and_random(
                        now.as_millis(),
                        ids.random10(),
                    ),
                    device: DeviceId::from_timestamp_and_random(now.as_millis(), ids.random10()),
                    display_name: default_display_name.to_string(),
                    enrolled: false,
                    enrolled_server: None,
                    keys_unpublished: false,
                    kems: Vec::new(),
                },
            };
        let mut rotated = false;
        let needs_rotation = stored
            .kems
            .last()
            .is_none_or(|k| now >= k.not_after.saturating_sub_secs(KEM_ROTATION_LEAD_S));
        if needs_rotation {
            stored.kems.push(StoredKem {
                id: ids.kem(),
                not_after: now.saturating_add_secs(KEM_ROTATION_S),
                seed_hex: to_hex(&ids.bytes32()),
            });
            stored.keys_unpublished = true;
            rotated = true;
        }
        // Drop KEMs whose post-expiry retention window has fully elapsed.
        let retention_ms = retention_after_expiry_ms();
        stored
            .kems
            .retain(|k| now.as_millis().saturating_sub(k.not_after.as_millis()) <= retention_ms);
        let next_persisted_kem_prune_at = earliest_persisted_prune_at(&stored.kems);
        let keys = rebuild_keys(&device_secret, &stored.kems, now)?;
        let json = serde_json::to_vec(&stored)
            .map_err(|e| DaemonError::Config(format!("identity encode: {e}")))?;
        secrets.put(KEY_IDENTITY, &json).await.map_err(secret_err)?;
        Ok(Self {
            inner: RwLock::new(MutableIdentity {
                me: DeviceAddr {
                    participant: stored.participant,
                    device: stored.device,
                },
                display_name: stored.display_name,
                enrolled: stored.enrolled,
                enrolled_server: stored.enrolled_server,
                keys,
                keys_unpublished: stored.keys_unpublished,
                next_persisted_kem_prune_at,
            }),
            persist_lock: AsyncMutex::new(()),
            device_secret: Zeroizing::new(device_secret),
            clearance: ClearanceKey::from_bytes(clearance),
            scanner_salt: salt_from(&view_key),
            view_key: Zeroizing::new(view_key),
            rotated,
        })
    }

    /// Rotates the active KEM key at runtime if within [`KEM_ROTATION_LEAD_S`] of expiry,
    /// persisting the new seed and marking `keys_unpublished = true` until published.
    pub async fn rotate_kem_if_due(
        &self,
        secrets: &dyn SecretStore,
        ids: &IdGen,
    ) -> Result<bool, DaemonError> {
        let _persist = self.persist_lock.lock().await;
        let now = ids.now();
        let due = self
            .inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys
            .rotation_due(now);
        if !due {
            return Ok(false);
        }
        let secret_err = |e: agentchat_platform_api::PlatformError| {
            DaemonError::Config(format!("secret store: {e}"))
        };
        let new_kem_id = ids.kem();
        let new_not_after = now.saturating_add_secs(KEM_ROTATION_S);
        let new_seed = ids.bytes32();
        let retention_ms = retention_after_expiry_ms();

        // Update persisted record if initialized in SecretStore.
        if let Some(raw) = secrets.get(KEY_IDENTITY).await.map_err(secret_err)? {
            let mut stored: StoredIdentity = serde_json::from_slice(&raw)
                .map_err(|e| DaemonError::Config(format!("corrupt identity record: {e}")))?;
            stored.kems.push(StoredKem {
                id: new_kem_id.clone(),
                not_after: new_not_after,
                seed_hex: to_hex(&new_seed),
            });
            stored.keys_unpublished = true;
            stored.kems.retain(|k| {
                now.as_millis().saturating_sub(k.not_after.as_millis()) <= retention_ms
            });
            let json = serde_json::to_vec(&stored)
                .map_err(|e| DaemonError::Config(format!("identity encode: {e}")))?;
            secrets.put(KEY_IDENTITY, &json).await.map_err(secret_err)?;
            let next_prune = earliest_persisted_prune_at(&stored.kems);
            let rebuilt = rebuild_keys(&self.device_secret, &stored.kems, now)?;
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            guard.keys = rebuilt;
            guard.keys_unpublished = true;
            guard.next_persisted_kem_prune_at = next_prune;
        } else {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            guard.keys.rotate_kem(
                new_kem_id,
                new_not_after,
                now,
                retention_ms,
                &mut SeedRng::new(new_seed),
            );
            guard.keys_unpublished = true;
            guard.next_persisted_kem_prune_at = guard
                .keys
                .retained_kems()
                .iter()
                .map(|k| {
                    k.not_after
                        .saturating_add_secs(KEM_RETENTION_AFTER_EXPIRY_S)
                })
                .min();
        }
        Ok(true)
    }

    /// Independently prunes retained KEM seeds whose post-expiry retention window has elapsed
    /// (so long-running daemons drop old KEM seeds promptly at day 14 without waiting for the
    /// next rotation). Persists only when the retained set actually changes.
    pub async fn prune_expired_kems(
        &self,
        secrets: &dyn SecretStore,
        now: Timestamp,
    ) -> Result<bool, DaemonError> {
        let retention_ms = retention_after_expiry_ms();
        let (needs_in_memory_prune, needs_persisted_prune) = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            let mem =
                guard.keys.retained_kems().iter().any(|k| {
                    now.as_millis().saturating_sub(k.not_after.as_millis()) > retention_ms
                });
            let persisted = guard
                .next_persisted_kem_prune_at
                .is_some_and(|at| now.as_millis() > at.as_millis());
            (mem, persisted)
        };
        // Fast path: return BEFORE touching `secrets.get(KEY_IDENTITY)` so idle ticks perform
        // zero OS keyring / D-Bus IPC when no retained KEM has passed its retention deadline.
        if !needs_in_memory_prune && !needs_persisted_prune {
            return Ok(false);
        }
        let _persist = self.persist_lock.lock().await;
        let secret_err = |e: agentchat_platform_api::PlatformError| {
            DaemonError::Config(format!("secret store: {e}"))
        };
        if let Some(raw) = secrets.get(KEY_IDENTITY).await.map_err(secret_err)? {
            let mut stored: StoredIdentity = serde_json::from_slice(&raw)
                .map_err(|e| DaemonError::Config(format!("corrupt identity record: {e}")))?;
            let before = stored.kems.len();
            let active_id = stored.kems.last().map(|k| k.id.clone());
            stored.kems.retain(|k| {
                Some(&k.id) == active_id.as_ref()
                    || now.as_millis().saturating_sub(k.not_after.as_millis()) <= retention_ms
            });
            let pruned_store = stored.kems.len() < before;
            if pruned_store {
                let json = serde_json::to_vec(&stored)
                    .map_err(|e| DaemonError::Config(format!("identity encode: {e}")))?;
                secrets.put(KEY_IDENTITY, &json).await.map_err(secret_err)?;
            }
            let next_prune = earliest_persisted_prune_at(&stored.kems);
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            guard.next_persisted_kem_prune_at = next_prune;
            if pruned_store || needs_in_memory_prune {
                guard.keys.prune_retained(now, retention_ms);
                return Ok(true);
            }
            return Ok(false);
        }
        if needs_in_memory_prune {
            let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
            guard.keys.prune_retained(now, retention_ms);
            guard.next_persisted_kem_prune_at = None;
            return Ok(true);
        }
        Ok(false)
    }

    /// Clears the persisted `keys_unpublished` retry flag once `Directory::update_device_keys`
    /// succeeds.
    pub async fn mark_keys_published(&self, secrets: &dyn SecretStore) -> Result<(), DaemonError> {
        let active_kem = self.public_keys().kem_key_id;
        self.mark_keys_published_for(secrets, &active_kem).await
    }

    /// Clears `keys_unpublished` ONLY if `published_kem` is still the active KEM key (so a
    /// concurrent rotation that happened while publishing is never masked as published).
    pub async fn mark_keys_published_for(
        &self,
        secrets: &dyn SecretStore,
        published_kem: &KemKeyId,
    ) -> Result<(), DaemonError> {
        let _persist = self.persist_lock.lock().await;
        let current_kem = self.public_keys().kem_key_id;
        if &current_kem != published_kem {
            return Ok(());
        }
        if let Some(raw) = secrets
            .get(KEY_IDENTITY)
            .await
            .map_err(|e| DaemonError::Config(e.to_string()))?
        {
            let mut stored: StoredIdentity = serde_json::from_slice(&raw)
                .map_err(|e| DaemonError::Config(format!("corrupt identity record: {e}")))?;
            if stored.kems.last().map(|k| &k.id) != Some(published_kem) {
                return Ok(());
            }
            if stored.keys_unpublished {
                stored.keys_unpublished = false;
                let json =
                    serde_json::to_vec(&stored).map_err(|e| DaemonError::Config(e.to_string()))?;
                secrets
                    .put(KEY_IDENTITY, &json)
                    .await
                    .map_err(|e| DaemonError::Config(e.to_string()))?;
            }
        }
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if &guard.keys.active_kem().key_id == published_kem {
            guard.keys_unpublished = false;
        }
        Ok(())
    }

    /// Persists server-assigned participant/device ids after RFC 8628 device login approval
    /// and updates the live in-memory identity immediately (no restart required).
    pub async fn apply_enrollment(
        &self,
        secrets: &dyn SecretStore,
        participant: ParticipantId,
        device: DeviceId,
        display_name: &str,
    ) -> Result<(), DaemonError> {
        self.apply_enrollment_for_server(secrets, participant, device, display_name, None)
            .await
    }

    /// Persists enrollment bound to a specific canonical server URL.
    pub async fn apply_enrollment_for_server(
        &self,
        secrets: &dyn SecretStore,
        participant: ParticipantId,
        device: DeviceId,
        display_name: &str,
        server_url: Option<&str>,
    ) -> Result<(), DaemonError> {
        let _persist = self.persist_lock.lock().await;
        let bound_server = server_url.and_then(canonical_server_url);
        Self::persist_enrollment_inner(
            secrets,
            participant.clone(),
            device.clone(),
            display_name,
            bound_server.clone(),
        )
        .await?;
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.me = DeviceAddr {
            participant,
            device,
        };
        guard.display_name = display_name.to_string();
        guard.enrolled = true;
        guard.enrolled_server = bound_server;
        Ok(())
    }

    /// Clears enrolled state on sign-out both in `SecretStore` and in memory.
    pub async fn clear_enrollment(&self, secrets: &dyn SecretStore) -> Result<(), DaemonError> {
        let _persist = self.persist_lock.lock().await;
        if let Some(raw) = secrets
            .get(KEY_IDENTITY)
            .await
            .map_err(|e| DaemonError::Config(e.to_string()))?
        {
            let mut stored: StoredIdentity = serde_json::from_slice(&raw)
                .map_err(|e| DaemonError::Config(format!("corrupt identity record: {e}")))?;
            if stored.enrolled || stored.enrolled_server.is_some() {
                stored.enrolled = false;
                stored.enrolled_server = None;
                let json =
                    serde_json::to_vec(&stored).map_err(|e| DaemonError::Config(e.to_string()))?;
                secrets
                    .put(KEY_IDENTITY, &json)
                    .await
                    .map_err(|e| DaemonError::Config(e.to_string()))?;
            }
        }
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.enrolled = false;
        guard.enrolled_server = None;
        Ok(())
    }

    /// Clears in-memory enrollment only (e.g. startup server-URL override mismatch without
    /// destroying the previously stored server's enrollment record).
    pub fn mark_unenrolled_in_memory(&self) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.enrolled = false;
    }

    /// Persists server-assigned participant/device ids after RFC 8628 device login approval.
    pub async fn persist_enrollment(
        secrets: &dyn SecretStore,
        participant: ParticipantId,
        device: DeviceId,
        display_name: &str,
    ) -> Result<(), DaemonError> {
        Self::persist_enrollment_inner(secrets, participant, device, display_name, None).await
    }

    async fn persist_enrollment_inner(
        secrets: &dyn SecretStore,
        participant: ParticipantId,
        device: DeviceId,
        display_name: &str,
        enrolled_server: Option<String>,
    ) -> Result<(), DaemonError> {
        let raw = secrets
            .get(KEY_IDENTITY)
            .await
            .map_err(|e| DaemonError::Config(e.to_string()))?
            .ok_or_else(|| DaemonError::Config("identity not initialised".to_string()))?;
        let mut stored: StoredIdentity = serde_json::from_slice(&raw)
            .map_err(|e| DaemonError::Config(format!("corrupt identity record: {e}")))?;
        stored.participant = participant;
        stored.device = device;
        stored.display_name = display_name.to_string();
        stored.enrolled = true;
        stored.enrolled_server = enrolled_server;
        let json = serde_json::to_vec(&stored).map_err(|e| DaemonError::Config(e.to_string()))?;
        secrets
            .put(KEY_IDENTITY, &json)
            .await
            .map_err(|e| DaemonError::Config(e.to_string()))
    }
}

fn rebuild_keys(
    device_secret: &[u8; 32],
    kems: &[StoredKem],
    now: Timestamp,
) -> Result<DeviceKeys, DaemonError> {
    let seed_of = |k: &StoredKem| -> Result<[u8; 32], DaemonError> {
        from_hex(&k.seed_hex)
            .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
            .ok_or_else(|| DaemonError::Config("corrupt KEM seed".to_string()))
    };
    let (first, rest) = kems
        .split_first()
        .ok_or_else(|| DaemonError::Config("no KEM key available".to_string()))?;
    let secret = DeviceSecret::from_bytes(*device_secret);
    let mut keys = DeviceKeys::from_secret(
        &secret,
        first.id.clone(),
        first.not_after,
        &mut SeedRng::new(seed_of(first)?),
    );
    let retention_ms = retention_after_expiry_ms();
    for kem in rest {
        keys.rotate_kem(
            kem.id.clone(),
            kem.not_after,
            now,
            retention_ms,
            &mut SeedRng::new(seed_of(kem)?),
        );
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use agentchat_testkit::{FakeClock, FakeSecretStore, SeededEntropy};

    use super::*;

    #[tokio::test]
    async fn identity_is_stable_across_restarts_and_rotates_kem() {
        let clock = Arc::new(FakeClock::new(1_700_000_000_000));
        let ids = IdGen::new(clock.clone(), Arc::new(SeededEntropy::new(5)));
        let secrets = FakeSecretStore::default();
        let first = LocalIdentity::load_or_create(&secrets, &ids, "Fitz")
            .await
            .unwrap();
        assert!(first.rotated);
        assert!(first.keys_unpublished());
        first.mark_keys_published(&secrets).await.unwrap();
        assert!(!first.keys_unpublished());

        let again = LocalIdentity::load_or_create(&secrets, &ids, "Fitz")
            .await
            .unwrap();
        assert!(!again.rotated);
        assert!(!again.keys_unpublished());
        assert_eq!(first.me(), again.me());
        assert_eq!(first.public_keys(), again.public_keys());
        assert_eq!(first.clearance.as_bytes(), again.clearance.as_bytes());

        // Runtime rotation triggers when within KEM_ROTATION_LEAD_S of expiry.
        clock.advance_ms((KEM_ROTATION_S - 3_600) * 1_000);
        assert!(again.rotate_kem_if_due(&secrets, &ids).await.unwrap());
        assert!(again.keys_unpublished());
        assert_ne!(
            again.public_keys().kem_key_id,
            first.public_keys().kem_key_id
        );
        assert_eq!(again.public_keys().sign, first.public_keys().sign);
        assert_eq!(
            again.keys_snapshot().retained_kems().len(),
            1,
            "old KEM retained for mailbox drain"
        );

        // Reloading preserves the runtime-rotated key and unpublished retry flag.
        let reloaded = LocalIdentity::load_or_create(&secrets, &ids, "Fitz")
            .await
            .unwrap();
        assert!(!reloaded.rotated);
        assert!(reloaded.keys_unpublished());
        assert_eq!(reloaded.public_keys(), again.public_keys());
        assert!(!format!("{reloaded:?}").contains("clearance"));
    }

    #[tokio::test]
    async fn enrollment_and_sign_out_update_live_identity_and_secret_store() {
        let clock = Arc::new(FakeClock::new(1_700_000_000_000));
        let ids = IdGen::new(clock, Arc::new(SeededEntropy::new(11)));
        let secrets = FakeSecretStore::default();
        let ident = LocalIdentity::load_or_create(&secrets, &ids, "Initial")
            .await
            .unwrap();
        assert!(!ident.is_enrolled());
        assert_eq!(
            LocalIdentity::load_enrolled_device(&secrets).await.unwrap(),
            None
        );
        let p = ParticipantId::from_timestamp_and_random(1_700_000_000_000, [1; 10]);
        let d = DeviceId::from_timestamp_and_random(1_700_000_000_000, [2; 10]);
        ident
            .apply_enrollment(&secrets, p.clone(), d.clone(), "Alice")
            .await
            .unwrap();
        assert!(ident.is_enrolled());
        assert_eq!(ident.me().participant, p);
        assert_eq!(ident.me().device, d);
        assert_eq!(ident.display_name(), "Alice");
        assert_eq!(
            LocalIdentity::load_enrolled_device(&secrets).await.unwrap(),
            Some(d)
        );
        ident.clear_enrollment(&secrets).await.unwrap();
        assert!(!ident.is_enrolled());
        assert_eq!(
            LocalIdentity::load_enrolled_device(&secrets).await.unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn prune_expired_kems_skips_secret_store_get_when_nothing_needs_pruning() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use agentchat_platform_api::{PlatformError, SecretStoreStatus};
        use futures_util::future::BoxFuture;

        #[derive(Default)]
        struct CountingSecrets {
            inner: FakeSecretStore,
            gets: AtomicUsize,
        }

        impl SecretStore for CountingSecrets {
            fn status<'a, 'b>(&'a self) -> BoxFuture<'b, SecretStoreStatus>
            where
                'a: 'b,
                Self: 'b,
            {
                self.inner.status()
            }
            fn get<'a, 'k, 'b>(
                &'a self,
                key: &'k str,
            ) -> BoxFuture<'b, Result<Option<Zeroizing<Vec<u8>>>, PlatformError>>
            where
                'a: 'b,
                'k: 'b,
                Self: 'b,
            {
                self.gets.fetch_add(1, Ordering::SeqCst);
                self.inner.get(key)
            }
            fn put<'a, 'k, 'v, 'b>(
                &'a self,
                key: &'k str,
                value: &'v [u8],
            ) -> BoxFuture<'b, Result<(), PlatformError>>
            where
                'a: 'b,
                'k: 'b,
                'v: 'b,
                Self: 'b,
            {
                self.inner.put(key, value)
            }
            fn delete<'a, 'k, 'b>(
                &'a self,
                key: &'k str,
            ) -> BoxFuture<'b, Result<(), PlatformError>>
            where
                'a: 'b,
                'k: 'b,
                Self: 'b,
            {
                self.inner.delete(key)
            }
        }

        let clock = Arc::new(FakeClock::new(1_700_000_000_000));
        let ids = IdGen::new(clock.clone(), Arc::new(SeededEntropy::new(17)));
        let secrets = CountingSecrets::default();
        let ident = LocalIdentity::load_or_create(&secrets, &ids, "Fitz")
            .await
            .unwrap();
        secrets.gets.store(0, Ordering::SeqCst);

        // Fresh single KEM: prune_expired_kems must do ZERO SecretStore::get() calls.
        assert!(!ident.prune_expired_kems(&secrets, ids.now()).await.unwrap());
        assert_eq!(
            secrets.gets.load(Ordering::SeqCst),
            0,
            "idle prune_expired_kems must not call secrets.get() (no D-Bus keyring IPC)"
        );

        // Rotate once so there is a retained KEM, still within its retention window.
        clock.advance_ms((KEM_ROTATION_S - 3_600) * 1_000);
        assert!(ident.rotate_kem_if_due(&secrets, &ids).await.unwrap());
        assert_eq!(ident.keys_snapshot().retained_kems().len(), 1);
        secrets.gets.store(0, Ordering::SeqCst);

        assert!(!ident.prune_expired_kems(&secrets, ids.now()).await.unwrap());
        assert_eq!(
            secrets.gets.load(Ordering::SeqCst),
            0,
            "unexpired retained KEM must still do zero secrets.get() calls"
        );

        // Advance past retention window -> now prunes both persisted & in-memory KEM.
        clock.advance_ms((KEM_RETENTION_AFTER_EXPIRY_S + 7_200) * 1_000);
        assert!(ident.prune_expired_kems(&secrets, ids.now()).await.unwrap());
        assert_eq!(secrets.gets.load(Ordering::SeqCst), 1);
        assert_eq!(ident.keys_snapshot().retained_kems().len(), 0);

        // Subsequent calls return to zero secrets.get() calls.
        secrets.gets.store(0, Ordering::SeqCst);
        assert!(!ident.prune_expired_kems(&secrets, ids.now()).await.unwrap());
        assert_eq!(secrets.gets.load(Ordering::SeqCst), 0);
    }
}
