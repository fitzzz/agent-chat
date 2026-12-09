//! Local device identity: Ed25519 signing key (derived from the `DeviceSecret`), rotatable X25519
//! KEM keys (7-day rotation, 14-day retention, re-derived from persisted seeds), the
//! `ClearanceKey` that MACs persisted holds, and the presenter `view_key`. All key material lives
//! in the platform `SecretStore` (OS keyring); nothing secret touches the SQLite store.

use core::fmt;

use agentchat_crypto::{DeviceKeys, DeviceSecret};
use agentchat_platform_api::SecretStore;
use agentchat_policy::ClearanceKey;
use agentchat_protocol::{DeviceAddr, DeviceId, KemKeyId, ParticipantId, Timestamp};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::DaemonError;
use crate::rng::{IdGen, SeedRng, from_hex, to_hex};

/// KEM rotation period (`kem_rotation_s`, limits.md).
pub const KEM_ROTATION_S: u64 = 7 * 86_400;
/// KEM private-key retention (`kem_retention_s`, limits.md).
pub const KEM_RETENTION_S: u64 = 14 * 86_400;
/// Rotate when the active KEM certificate expires within this window.
pub const KEM_ROTATE_AHEAD_S: u64 = 86_400;

const KEY_IDENTITY: &str = "agentchat/identity";
const KEY_DEVICE_SECRET: &str = "agentchat/device-secret";
const KEY_CLEARANCE: &str = "agentchat/clearance-key";
const KEY_VIEW: &str = "agentchat/view-key";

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
    kems: Vec<StoredKem>,
}

/// The daemon's own cryptographic identity.
pub struct LocalIdentity {
    pub me: DeviceAddr,
    pub display_name: String,
    pub keys: DeviceKeys,
    pub clearance: ClearanceKey,
    pub view_key: Zeroizing<[u8; 32]>,
    pub scanner_salt: [u8; 16],
    pub enrolled: bool,
    /// True when `load_or_create` rotated the KEM key (caller should publish new public keys).
    pub rotated: bool,
}

impl fmt::Debug for LocalIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalIdentity")
            .field("me", &self.me)
            .field("display_name", &self.display_name)
            .field("keys", &self.keys)
            .field("enrolled", &self.enrolled)
            .finish_non_exhaustive()
    }
}

fn salt_from(view_key: &[u8; 32]) -> [u8; 16] {
    let digest = agentchat_crypto::audit_chain_next(view_key, b"agentchat/v1/engine/scanner-salt");
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&digest[..16]);
    salt
}

impl LocalIdentity {
    /// Fresh in-memory identity (tests and first run).
    #[must_use]
    pub fn generate(me: DeviceAddr, display_name: &str, ids: &IdGen) -> Self {
        let now = ids.now();
        let secret = DeviceSecret::from_bytes(ids.bytes32());
        let mut seed_rng = SeedRng::new(ids.bytes32());
        let keys = DeviceKeys::from_secret(
            &secret,
            ids.kem(),
            now.saturating_add_secs(KEM_ROTATION_S),
            &mut seed_rng,
        );
        let view_key = ids.bytes32();
        Self {
            me,
            display_name: display_name.to_string(),
            keys,
            clearance: ClearanceKey::from_bytes(ids.bytes32()),
            scanner_salt: salt_from(&view_key),
            view_key: Zeroizing::new(view_key),
            enrolled: false,
            rotated: false,
        }
    }

    /// Loads the persisted identity from the `SecretStore`, creating it on first run and
    /// rotating the KEM key when it is about to expire.
    pub async fn load_or_create(
        secrets: &dyn SecretStore,
        ids: &IdGen,
        default_display_name: &str,
    ) -> Result<Self, DaemonError> {
        let now = ids.now();
        let get32 = |raw: Option<Zeroizing<Vec<u8>>>| -> Option<[u8; 32]> {
            raw.and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
        };
        let secret_err = |e: agentchat_platform_api::PlatformError| {
            DaemonError::Config(format!("secret store: {e}"))
        };

        let device_secret = match get32(secrets.get(KEY_DEVICE_SECRET).await.map_err(secret_err)?) {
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
        let clearance = match get32(secrets.get(KEY_CLEARANCE).await.map_err(secret_err)?) {
            Some(s) => s,
            None => {
                let s = ids.bytes32();
                secrets.put(KEY_CLEARANCE, &s).await.map_err(secret_err)?;
                s
            }
        };
        let view_key = match get32(secrets.get(KEY_VIEW).await.map_err(secret_err)?) {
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
                    kems: Vec::new(),
                },
            };
        let mut rotated = false;
        let needs_rotation = stored
            .kems
            .last()
            .is_none_or(|k| k.not_after <= now.saturating_add_secs(KEM_ROTATE_AHEAD_S));
        if needs_rotation {
            stored.kems.push(StoredKem {
                id: ids.kem(),
                not_after: now.saturating_add_secs(KEM_ROTATION_S),
                seed_hex: to_hex(&ids.bytes32()),
            });
            rotated = true;
        }
        // Drop KEMs whose retention window has fully elapsed (secure deletion of old seeds).
        stored.kems.retain(|k| {
            now.as_millis().saturating_sub(k.not_after.as_millis()) <= KEM_RETENTION_S * 1_000
        });
        let keys = rebuild_keys(&device_secret, &stored.kems, now)?;
        let json = serde_json::to_vec(&stored)
            .map_err(|e| DaemonError::Config(format!("identity encode: {e}")))?;
        secrets.put(KEY_IDENTITY, &json).await.map_err(secret_err)?;
        Ok(Self {
            me: DeviceAddr {
                participant: stored.participant,
                device: stored.device,
            },
            display_name: stored.display_name,
            keys,
            clearance: ClearanceKey::from_bytes(clearance),
            scanner_salt: salt_from(&view_key),
            view_key: Zeroizing::new(view_key),
            enrolled: stored.enrolled,
            rotated,
        })
    }

    /// Persists server-assigned participant/device ids after RFC 8628 device login approval.
    pub async fn persist_enrollment(
        secrets: &dyn SecretStore,
        participant: ParticipantId,
        device: DeviceId,
        display_name: &str,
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
    for kem in rest {
        keys.rotate_kem(
            kem.id.clone(),
            kem.not_after,
            now,
            KEM_RETENTION_S * 1_000,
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
        let again = LocalIdentity::load_or_create(&secrets, &ids, "Fitz")
            .await
            .unwrap();
        assert!(!again.rotated);
        assert_eq!(first.me, again.me);
        assert_eq!(first.keys.public_keys(), again.keys.public_keys());
        assert_eq!(first.clearance.as_bytes(), again.clearance.as_bytes());

        clock.advance_ms((KEM_ROTATION_S - 3_600) * 1_000);
        let rotated = LocalIdentity::load_or_create(&secrets, &ids, "Fitz")
            .await
            .unwrap();
        assert!(rotated.rotated);
        assert_ne!(
            rotated.keys.public_keys().kem_key_id,
            first.keys.public_keys().kem_key_id
        );
        assert_eq!(
            rotated.keys.public_keys().sign,
            first.keys.public_keys().sign
        );
        assert_eq!(
            rotated.keys.retained_kems().len(),
            1,
            "old KEM retained for mailbox drain"
        );
        assert!(!format!("{rotated:?}").contains("clearance"));
    }
}
