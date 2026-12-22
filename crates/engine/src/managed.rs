//! Managed-container additions: outbound fingerprints of secrets the agent itself could read, and
//! the read-only unread count behind `agentchat inbox --has-unread`.
//!
//! In a managed container the daemon's keys are files owned by the same user as the agent, with no
//! keychain between them. Fingerprinting them keeps a copied key from leaving in a message.

use agentchat_ipc_contract::ClientKind;
use agentchat_platform_api::RuntimeProfile;
use zeroize::Zeroizing;

use crate::NamedSecret;
use crate::cookie::IpcCookie;
use crate::engine::{Caller, Engine, InboxEntry};
use crate::identity::KEY_IDENTITY;
use crate::live::{LiveBatchState, live_entry_visible};
use crate::rng::{from_hex, to_hex};

/// Raw 32-byte keys in the secret store. The first two belong to the composition root.
const BINARY_KEYS: [&str; 5] = [
    "store-key",
    "transport-key",
    crate::identity::KEY_DEVICE_SECRET,
    crate::identity::KEY_CLEARANCE,
    crate::identity::KEY_VIEW,
];
/// Text credentials in the secret store.
const TEXT_KEYS: [&str; 1] = ["agentchat/bearer-token"];

/// The forms in which a binary key can appear in a message. The scanner derives base64 itself.
fn binary_forms(label: &str, raw: &[u8]) -> Vec<NamedSecret> {
    let hex = to_hex(raw);
    vec![
        NamedSecret::new(label, raw.to_vec()),
        NamedSecret::new(format!("{label}:HEX"), hex.to_uppercase().into_bytes()),
        NamedSecret::new(format!("{label}:hex"), hex.into_bytes()),
    ]
}

/// [`binary_forms`] of a key stored as hex.
fn hex_key_forms(label: &str, hex: &str) -> Vec<NamedSecret> {
    from_hex(hex).map(Zeroizing::new).map_or_else(
        || vec![NamedSecret::new(label, hex.as_bytes().to_vec())],
        |raw| binary_forms(label, &raw),
    )
}

/// Every `seed_hex` in the identity record (one per retained encryption key).
fn identity_seeds(raw: &[u8]) -> Vec<NamedSecret> {
    let Ok(record) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    record
        .get("kems")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|kem| {
            let id = kem.get("id")?.as_str()?;
            let seed = kem.get("seed_hex")?.as_str()?;
            Some(hex_key_forms(&format!("managed:seed:{id}"), seed))
        })
        .flatten()
        .collect()
}

impl Engine {
    fn in_managed_container(&self) -> bool {
        self.inner.platform.caps.runtime_profile == RuntimeProfile::Grokbot
    }

    /// Fingerprints the cookie that opens this daemon's socket. Does nothing outside a managed
    /// container.
    pub fn fingerprint_ipc_cookie(&self, cookie: &IpcCookie) {
        if self.in_managed_container() {
            self.upsert_local_secrets(hex_key_forms("managed:ipc_cookie", &cookie.to_hex()));
        }
    }

    /// Fingerprints the container's file-backed keys and the host's own secrets. Cheap when nothing
    /// changed; does nothing outside a managed container.
    pub async fn refresh_managed_secrets(&self) {
        if !self.in_managed_container() {
            return;
        }
        let mut found = self
            .inner
            .cfg
            .host_secret_collector
            .as_ref()
            .map(|collect| collect())
            .unwrap_or_default();
        let secrets = &self.inner.platform.secrets;
        let read = async |key: &str| -> Option<Zeroizing<Vec<u8>>> {
            secrets.get(key).await.ok().flatten()
        };
        for key in BINARY_KEYS {
            if let Some(raw) = read(key).await {
                found.extend(binary_forms(&format!("managed:{key}"), &raw));
            }
        }
        for key in TEXT_KEYS {
            if let Some(raw) = read(key).await {
                found.push(NamedSecret::new(format!("managed:{key}"), raw.to_vec()));
            }
        }
        if let Some(raw) = read(KEY_IDENTITY).await {
            found.extend(identity_seeds(&raw));
        }
        self.upsert_local_secrets(found);
    }

    /// Messages that `inbox` would hand `caller` now, or `None` when it is not bound to a session.
    /// A person at a terminal who names no session sees every one. Never leases or marks anything.
    #[must_use]
    pub fn unread_count(&self, caller: &Caller) -> Option<usize> {
        let owner = caller.kind != ClientKind::Cli || caller.tty;
        if caller.endpoint.is_none() && !owner {
            return None;
        }
        let waiting: Vec<_> = {
            let st = self.state();
            if st.paused {
                return Some(0);
            }
            st.inbox
                .iter()
                .filter(|e| {
                    e.lease.is_none()
                        && !e.human_only
                        && !e.is_note
                        && !e.quiet_ride_along
                        && (caller.endpoint.is_none() || e.endpoint == caller.endpoint)
                })
                .cloned()
                .collect()
        };
        Some(waiting.iter().filter(|e| self.is_collectable(e)).count())
    }

    /// `false` while the guard, the owner's lease, or the turn being answered keeps `entry` from
    /// its agent.
    fn is_collectable(&self, entry: &InboxEntry) -> bool {
        let Some(ep) = &entry.endpoint else {
            return !entry.awaiting_hook_proof;
        };
        if entry.awaiting_hook_proof && !self.guard_status(ep).admits_live() {
            return false;
        }
        if self
            .active_lease(ep)
            .is_some_and(|lease| lease.ticket != entry.item.ticket)
        {
            return false;
        }
        let now = self.now();
        // `inbox` itself ends an elapsed cooling window.
        if self
            .confined_turn(ep)
            .is_some_and(|t| t.delegated_cooling_is_over(now))
        {
            return true;
        }
        let filter = self.live_filter(ep);
        live_entry_visible(
            &filter,
            &self.me(),
            &self.state(),
            entry,
            &mut LiveBatchState::default(),
        )
    }
}
