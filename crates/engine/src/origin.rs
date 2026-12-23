//! Receiver-attested 3-tier provenance classification (`PeerOrigin`) and Law L8 local
//! own-computer confirmation (`OwnDeviceConfirmation` persisted encrypted in `SecretStore`).
//!
//! `origin.rs` is the sole producer of [`PeerOrigin`] in the daemon:
//! - [`PeerOrigin::ThisComputer`]: another distinct local `EndpointId` bound to this daemon,
//!   verified via in-process loopback and active `LocalPair` membership.
//! - [`PeerOrigin::OwnComputer`]: another device under this account whose exact 32-byte Ed25519
//!   signing key matches BOTH a current non-revoked `TrustLevel::VerifiedInPerson` pin AND an
//!   encrypted local [`OwnDeviceConfirmation`] scoped to `(server_origin, participant, device, sign_pk)`.
//! - [`PeerOrigin::Peer`]: fail-closed default for external teammates, unconfirmed same-account
//!   devices, revoked or re-keyed devices, and legacy rows lacking local evidence.

use std::collections::{BTreeMap, BTreeSet};

use agentchat_crypto::{proofs_match, safety_number, verify_kem_cert};
use agentchat_ipc_contract::{ClientKind, DeviceListResult, InboxItem, OwnDeviceSummary};
use agentchat_policy::confine::ConfineCapability;
use agentchat_policy::{InboxItemKind, PeerOrigin, sender_label};
use agentchat_ports::{EndpointId, PinnedPeerDevice};
use agentchat_protocol::{
    B64, DeviceAddr, DeviceId, GrantId, HoldId, ParticipantId, SharedSessionId, Timestamp,
    TrustLevel,
};
use agentchat_viewmodel::{ActiveTurnBanner, DomainEvent};
use serde::{Deserialize, Serialize};

use crate::engine::{Caller, Engine, EngineError, InboxEntry, MAX_LABEL_CHARS, sanitize_label};
use crate::share::canonical_origin;

/// Encrypted `SecretStore` key persisting locally confirmed own computers across restarts.
pub const OWN_DEVICES_SECRET_KEY: &str = "agentchat/own-devices";
const OWN_DEVICES_AAD: &[u8] = b"agentchat/v1/own-devices";
const HOLD_ORIGIN_AAD: &[u8] = b"agentchat/v1/hold-origin";

/// Local cryptographic / structural proof captured at envelope acceptance and re-evaluated
/// downgrade-only at content release. Never transmitted on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OriginEvidence {
    LocalLoopback {
        grant: GrantId,
        from_endpoint: EndpointId,
    },
    Remote {
        signer_sign_pk: B64,
    },
}

/// Local-only confirmation binding one of the user's other computers to its exact 32-byte
/// Ed25519 signing key under the current server origin and enrolled participant (Law L8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnDeviceConfirmation {
    pub server_origin: String,
    pub participant: ParticipantId,
    pub device: DeviceId,
    pub sign_pk: B64,
    pub confirmed_name: String,
    pub confirmed_at: Timestamp,
}

/// Route key isolating 1:1 remote grants, same-PC local pairs (`A <-> B` vs `B <-> C`), and
/// group-chat rooms under `Cooling`, `LiveFilter::SamePeer`, `same_peer_target`,
/// `has_crossing_request`, and `on_auto_live` (ICR GROUP-CHAT-001).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum PeerRouteKey {
    Remote {
        addr: DeviceAddr,
        grant: Option<GrantId>,
    },
    Local(GrantId),
    Room {
        host: DeviceAddr,
        session: SharedSessionId,
    },
    /// One private pair inside a group chat (ICR ROOM-PRIVATE-001).
    RoomPrivate {
        host: DeviceAddr,
        session: SharedSessionId,
        peer_session: SharedSessionId,
    },
}

impl PeerRouteKey {
    /// Whether a confined turn on this route may send to `target` (`max_hops = 1`): the same
    /// route, or narrowing from a group message to one private pair of that same group. A turn
    /// started by a private message can never widen to the group or to another member.
    #[must_use]
    pub(crate) fn permits_outbound(&self, target: &Self) -> bool {
        self == target
            || matches!(
                (self, target),
                (
                    Self::Room { host, session },
                    Self::RoomPrivate { host: h, session: s, .. },
                ) if host == h && session == s
            )
    }

    /// Static reason shown when [`Self::permits_outbound`] refuses, overriding `default` for
    /// turns started by a private message.
    #[must_use]
    pub(crate) fn scope_error(&self, default: &str) -> EngineError {
        EngineError::Forbidden(
            if matches!(self, Self::RoomPrivate { .. }) {
                agentchat_policy::guidance::GROUP_PRIVATE_TURN_SCOPE
            } else {
                default
            }
            .to_string(),
        )
    }
}

fn hold_origin_key(hold: &HoldId) -> String {
    format!("agentchat/hold-origin/{hold}")
}

/// Normalizes an 18-digit safety number (ignoring spaces and hyphens) into 18 ASCII digit bytes.
pub(crate) fn normalize_safety_number(raw: &str) -> Option<[u8; 18]> {
    let mut digits = [0u8; 18];
    let mut len = 0usize;
    for b in raw.bytes() {
        if b.is_ascii_whitespace() || b == b'-' {
            continue;
        }
        if !b.is_ascii_digit() || len >= 18 {
            return None;
        }
        digits[len] = b;
        len += 1;
    }
    (len == 18).then_some(digits)
}

fn safety_numbers_match(provided: &str, expected: &str) -> bool {
    let Some(a) = normalize_safety_number(provided) else {
        return false;
    };
    let Some(b) = normalize_safety_number(expected) else {
        return false;
    };
    proofs_match(&a, &b)
}

impl Engine {
    /// Canonical server origin for scoping `OwnDeviceConfirmation` (empty string when unset).
    pub(crate) fn canonical_server_origin(&self) -> String {
        self.state()
            .server_url
            .as_deref()
            .map(|u| canonical_origin(u).unwrap_or_else(|| u.trim().to_ascii_lowercase()))
            .unwrap_or_default()
    }

    pub(crate) async fn load_own_devices(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let Some(map) = self
            .get_encrypted_secret::<BTreeMap<DeviceId, OwnDeviceConfirmation>>(
                OWN_DEVICES_SECRET_KEY,
                OWN_DEVICES_AAD,
            )
            .await
        else {
            return;
        };
        self.state().own_devices = map;
    }

    pub(crate) async fn persist_own_devices(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = self.state().own_devices.clone();
        let _ = self
            .put_encrypted_secret(OWN_DEVICES_SECRET_KEY, OWN_DEVICES_AAD, &snapshot)
            .await;
    }

    pub(crate) async fn clear_own_devices(&self) {
        self.state().own_devices.clear();
        self.persist_own_devices().await;
    }

    pub(crate) async fn prune_own_devices_for_current_server(&self) {
        let origin = self.canonical_server_origin();
        let changed = {
            let mut st = self.state();
            let before = st.own_devices.len();
            st.own_devices.retain(|_, rec| rec.server_origin == origin);
            st.own_devices.len() != before
        };
        if changed {
            self.persist_own_devices().await;
        }
    }

    pub(crate) async fn persist_hold_origin(
        &self,
        hold: &HoldId,
        evidence: Option<&OriginEvidence>,
    ) {
        let _guard = self.inner.secrets_lock.lock().await;
        let key = hold_origin_key(hold);
        match evidence {
            Some(ev) => {
                let _ = self.put_encrypted_secret(&key, HOLD_ORIGIN_AAD, ev).await;
            }
            None => {
                let _ = self.inner.platform.secrets.delete(&key).await;
            }
        }
    }

    pub(crate) async fn load_hold_origin(&self, hold: &HoldId) -> Option<OriginEvidence> {
        let _guard = self.inner.secrets_lock.lock().await;
        self.get_encrypted_secret(&hold_origin_key(hold), HOLD_ORIGIN_AAD)
            .await
    }

    /// Full 5-fact Law L8 verification that `addr` + `opened_sign_pk` is a locally confirmed own
    /// computer: same participant, distinct device, matching server origin & participant,
    /// current non-revoked `VerifiedInPerson` pin, and constant-time Ed25519 signing key match.
    pub(crate) async fn is_confirmed_own_device(
        &self,
        addr: &DeviceAddr,
        opened_sign_pk: &[u8],
    ) -> bool {
        if opened_sign_pk.is_empty() {
            return false;
        }
        let me = self.me();
        if addr.participant != me.participant || addr.device == me.device {
            return false;
        }
        let origin = self.canonical_server_origin();
        let Some(rec) = self.state().own_devices.get(&addr.device).cloned() else {
            return false;
        };
        if rec.server_origin != origin
            || rec.participant != me.participant
            || rec.device != addr.device
        {
            return false;
        }
        let Ok(Some(pin)) = self.inner.store.get_pinned_device(addr).await else {
            return false;
        };
        if pin.revoked || pin.trust != TrustLevel::VerifiedInPerson {
            return false;
        }
        let matches_pin = proofs_match(opened_sign_pk, pin.keys.sign.as_bytes());
        let matches_rec = proofs_match(opened_sign_pk, rec.sign_pk.as_bytes());
        matches_pin && matches_rec
    }

    /// Synchronous in-memory check (used by sync `Engine::inbox` fallback).
    pub(crate) fn is_confirmed_own_device_cached(
        &self,
        addr: &DeviceAddr,
        opened_sign_pk: &[u8],
    ) -> bool {
        if opened_sign_pk.is_empty() {
            return false;
        }
        let me = self.me();
        if addr.participant != me.participant || addr.device == me.device {
            return false;
        }
        let origin = self.canonical_server_origin();
        let st = self.state();
        let Some(rec) = st.own_devices.get(&addr.device) else {
            return false;
        };
        if rec.server_origin != origin
            || rec.participant != me.participant
            || rec.device != addr.device
        {
            return false;
        }
        proofs_match(opened_sign_pk, rec.sign_pk.as_bytes())
    }

    /// Receiver-attested origin classification (fail-closed default: `PeerOrigin::Peer`).
    pub async fn classify_origin(
        &self,
        addr: &DeviceAddr,
        evidence: Option<&OriginEvidence>,
    ) -> PeerOrigin {
        match evidence {
            None => PeerOrigin::Peer,
            Some(OriginEvidence::LocalLoopback {
                grant,
                from_endpoint,
            }) => {
                if *addr == self.me() && self.local_pair_has_endpoint(grant, from_endpoint) {
                    PeerOrigin::ThisComputer
                } else {
                    PeerOrigin::Peer
                }
            }
            Some(OriginEvidence::Remote { signer_sign_pk }) => {
                if self
                    .is_confirmed_own_device(addr, signer_sign_pk.as_bytes())
                    .await
                {
                    PeerOrigin::OwnComputer
                } else {
                    PeerOrigin::Peer
                }
            }
        }
    }

    /// Synchronous cached classification (downgrade-safe for sync `Engine::inbox`).
    pub(crate) fn classify_origin_cached(
        &self,
        addr: &DeviceAddr,
        evidence: Option<&OriginEvidence>,
    ) -> PeerOrigin {
        match evidence {
            None => PeerOrigin::Peer,
            Some(OriginEvidence::LocalLoopback {
                grant,
                from_endpoint,
            }) => {
                if *addr == self.me() && self.local_pair_has_endpoint(grant, from_endpoint) {
                    PeerOrigin::ThisComputer
                } else {
                    PeerOrigin::Peer
                }
            }
            Some(OriginEvidence::Remote { signer_sign_pk }) => {
                if self.is_confirmed_own_device_cached(addr, signer_sign_pk.as_bytes()) {
                    PeerOrigin::OwnComputer
                } else {
                    PeerOrigin::Peer
                }
            }
        }
    }

    /// Computes the non-spoofable `(from_display, from_device)` label for a classified message.
    pub(crate) async fn format_sender_label(
        &self,
        origin: PeerOrigin,
        addr: &DeviceAddr,
        evidence: Option<&OriginEvidence>,
        grant: Option<&GrantId>,
        session_title: Option<&str>,
    ) -> (String, Option<String>) {
        let own_display = self.display_name();
        let same_participant = addr.participant == self.me().participant;
        match origin {
            PeerOrigin::ThisComputer => {
                let mut resolved_title = session_title.map(str::to_string);
                if resolved_title.is_none()
                    && let Some(OriginEvidence::LocalLoopback {
                        grant: g,
                        from_endpoint,
                    }) = evidence
                    && let Some(sid) = self.local_pair_session_for_endpoint(g, from_endpoint)
                    && let Ok(rec) = self.session_record(&sid).await
                {
                    resolved_title = Some(rec.title);
                }
                let label = sender_label(
                    PeerOrigin::ThisComputer,
                    &own_display,
                    Some("this computer"),
                    resolved_title.as_deref(),
                    &own_display,
                    true,
                );
                (
                    label.as_str().to_string(),
                    Some("this computer".to_string()),
                )
            }
            PeerOrigin::OwnComputer => {
                let confirmed_dev = self
                    .state()
                    .own_devices
                    .get(&addr.device)
                    .map(|r| r.confirmed_name.clone());
                let dev_label = confirmed_dev
                    .or(self.peer_device_label(addr).await)
                    .filter(|s| !s.is_empty());
                let mut resolved_title = session_title.map(str::to_string);
                if resolved_title.is_none()
                    && let Some(g) = grant
                    && let Ok(received) = self.inner.store.list_received_shares().await
                    && let Some(r) = received
                        .iter()
                        .rev()
                        .find(|r| &r.grant == g && &r.owner == addr)
                {
                    resolved_title = Some(r.title.clone());
                }
                let label = sender_label(
                    PeerOrigin::OwnComputer,
                    &own_display,
                    dev_label.as_deref(),
                    resolved_title.as_deref(),
                    &own_display,
                    true,
                );
                (label.as_str().to_string(), dev_label)
            }
            PeerOrigin::Peer => {
                let participant_label = if same_participant {
                    None
                } else {
                    self.peer_participant_label(&addr.participant).await
                };
                let (pinned_display, _) = self.peer_display(addr).await;
                let dev_label = self.peer_device_label(addr).await;
                let (display, device_for_label) = match participant_label {
                    Some(p) => (p, None),
                    None => (pinned_display, dev_label.as_deref()),
                };
                let label = sender_label(
                    PeerOrigin::Peer,
                    &display,
                    device_for_label,
                    None,
                    &own_display,
                    same_participant,
                );
                (label.as_str().to_string(), dev_label)
            }
        }
    }

    /// Resolves `@handle (Full Name)` for an external participant from the directory.
    pub(crate) async fn peer_participant_label(
        &self,
        participant: &agentchat_protocol::ParticipantId,
    ) -> Option<String> {
        let people = self.inner.directory.find_participants("").await.ok()?;
        let person = people.into_iter().find(|p| &p.id == participant)?;
        agentchat_policy::format_participant_label(&person.handle, &person.display_name)
    }

    /// Re-evaluates origin downgrade-only at async content release (`inbox_leased`, `wait`).
    pub(crate) async fn reclassify_inbox_entry(&self, entry: &InboxEntry) -> InboxItem {
        let mut item = entry.item.clone();
        if item.item_kind == Some(InboxItemKind::DaemonNotice) {
            return item;
        }
        // Group-chat traffic is ALWAYS fail-closed `PeerOrigin::Peer` (ICR GROUP-CHAT-001).
        if entry.is_room() || item.room.is_some() {
            item.source = PeerOrigin::Peer;
            return item;
        }
        let current = match &entry.peer {
            Some(peer) => {
                self.classify_origin(peer, entry.origin_evidence.as_ref())
                    .await
            }
            None => PeerOrigin::Peer,
        };
        let effective = item.source.min(current);
        if effective != item.source {
            item.source = effective;
            if let Some(peer) = &entry.peer {
                let (from_display, from_device) = self
                    .format_sender_label(
                        effective,
                        peer,
                        entry.origin_evidence.as_ref(),
                        entry.peer_route_grant.as_ref(),
                        None,
                    )
                    .await;
                item.from_display = from_display;
                item.from_device = from_device;
            }
        }
        item
    }

    /// Re-evaluates origin downgrade-only synchronously for `Engine::inbox`.
    pub(crate) fn reclassify_inbox_entry_sync(&self, entry: &InboxEntry) -> InboxItem {
        let mut item = entry.item.clone();
        if item.item_kind == Some(InboxItemKind::DaemonNotice) {
            return item;
        }
        // Group-chat traffic is ALWAYS fail-closed `PeerOrigin::Peer` (ICR GROUP-CHAT-001).
        if entry.is_room() || item.room.is_some() {
            item.source = PeerOrigin::Peer;
            return item;
        }
        let current = match &entry.peer {
            Some(peer) => self.classify_origin_cached(peer, entry.origin_evidence.as_ref()),
            None => PeerOrigin::Peer,
        };
        let effective = item.source.min(current);
        if effective != item.source {
            item.source = effective;
            if let Some(peer) = &entry.peer {
                let same_participant = peer.participant == self.me().participant;
                let label = sender_label(
                    effective,
                    &item.from_display,
                    item.from_device.as_deref(),
                    None,
                    &self.display_name(),
                    same_participant,
                );
                item.from_display = label.as_str().to_string();
            }
        }
        item
    }

    /// `device.list`: lists this computer (with its safety number) and all known devices on the
    /// same account along with their local own-computer confirmation state.
    pub async fn list_own_devices(&self, caller: &Caller) -> Result<DeviceListResult, EngineError> {
        if matches!(caller.kind, ClientKind::McpShim | ClientKind::Hook) {
            return Err(EngineError::Forbidden(
                "agents cannot inspect own-device confirmations".to_string(),
            ));
        }
        let me = self.me();
        let this_device_name = self.display_device_name().await;
        let this_safety_number = safety_number(&self.public_keys());
        let dir_devices = self
            .inner
            .directory
            .devices(&me.participant)
            .await
            .unwrap_or_default();
        let mut candidate_ids: BTreeSet<DeviceId> = BTreeSet::new();
        let mut dir_map = BTreeMap::new();
        for d in dir_devices {
            if d.id != me.device {
                candidate_ids.insert(d.id.clone());
                dir_map.insert(d.id.clone(), d);
            }
        }
        let own_snapshot = self.state().own_devices.clone();
        for id in own_snapshot.keys() {
            if *id != me.device {
                candidate_ids.insert(id.clone());
            }
        }
        if let Ok(received) = self.inner.store.list_received_shares().await {
            for r in received {
                if r.owner.participant == me.participant && r.owner.device != me.device {
                    candidate_ids.insert(r.owner.device);
                }
            }
        }
        if let Ok(grants) = self.inner.store.list_grants().await {
            for g in grants {
                for d in g.grantee_devices {
                    if d.participant == me.participant && d.device != me.device {
                        candidate_ids.insert(d.device);
                    }
                }
            }
        }

        let now = self.now();
        let mut devices = Vec::with_capacity(candidate_ids.len());
        for id in candidate_ids {
            let addr = DeviceAddr {
                participant: me.participant.clone(),
                device: id.clone(),
            };
            let pin = self
                .inner
                .store
                .get_pinned_device(&addr)
                .await
                .ok()
                .flatten();
            let dir = dir_map.get(&id);
            let rec = own_snapshot.get(&id);
            let revoked = pin.as_ref().is_some_and(|p| p.revoked) || dir.is_some_and(|d| d.revoked);
            let pinned = pin.as_ref().is_some_and(|p| !p.revoked);
            let (confirmed, fp) = match &pin {
                Some(p) if !p.revoked => {
                    let ok = self
                        .is_confirmed_own_device(&addr, p.keys.sign.as_bytes())
                        .await;
                    (ok, Some(safety_number(&p.keys)))
                }
                _ => (false, dir.map(|d| safety_number(&d.keys))),
            };
            let name = dir
                .map(|d| d.name.clone())
                .or_else(|| rec.map(|r| r.confirmed_name.clone()))
                .or_else(|| pin.as_ref().map(|p| p.display_name.clone()))
                .unwrap_or_else(|| id.to_string());
            let os = dir.map(|d| d.os.clone()).unwrap_or_default();
            let online = dir.is_some_and(|d| {
                !d.revoked
                    && d.last_seen_at.0 > 0
                    && now.0.saturating_sub(d.last_seen_at.0) <= 5 * 60 * 1_000
            });
            devices.push(OwnDeviceSummary {
                device: id,
                name: sanitize_label(&name, MAX_LABEL_CHARS, "unnamed"),
                os,
                safety_number: fp,
                pinned,
                confirmed,
                online,
                revoked,
            });
        }
        Ok(DeviceListResult {
            this_device: me.device,
            this_device_name,
            this_safety_number,
            devices,
        })
    }

    /// `device.confirm_own`: local-human-only confirmation binding another computer of this
    /// account to its exact Ed25519 signing key after verifying its 18-digit safety number
    /// and user presence (Law L8 & L9).
    pub async fn confirm_own_device(
        &self,
        caller: &Caller,
        device: &DeviceId,
        provided_safety_number: &str,
    ) -> Result<OwnDeviceSummary, EngineError> {
        if matches!(caller.kind, ClientKind::McpShim | ClientKind::Hook) {
            return Err(EngineError::Forbidden(
                "agents cannot confirm own computers".to_string(),
            ));
        }
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "confirming an own computer needs an interactive local human".to_string(),
            ));
        }
        let me = self.me();
        if *device == me.device {
            return Err(EngineError::Invalid(
                "this computer is already your local device".to_string(),
            ));
        }
        if normalize_safety_number(provided_safety_number).is_none() {
            return Err(EngineError::Invalid(
                "safety_number must be 18 digits (for example `123 456 789 012 345 678`)"
                    .to_string(),
            ));
        }
        self.verify_presence("Confirm this computer as your own device")
            .await?;

        let addr = DeviceAddr {
            participant: me.participant.clone(),
            device: device.clone(),
        };
        let now = self.now();
        let existing_pin = self.inner.store.get_pinned_device(&addr).await?;
        let dir_device = self
            .inner
            .directory
            .devices(&me.participant)
            .await
            .ok()
            .and_then(|list| list.into_iter().find(|d| d.id == *device));

        let (mut pin, dev_name, os) = match existing_pin {
            Some(pin) => {
                if pin.revoked {
                    return Err(EngineError::Forbidden(
                        "this device is revoked and cannot be confirmed".to_string(),
                    ));
                }
                let expected_sn = safety_number(&pin.keys);
                if !safety_numbers_match(provided_safety_number, &expected_sn) {
                    return Err(EngineError::Forbidden(
                        "safety number does not match the pinned key for this device".to_string(),
                    ));
                }
                let name = dir_device
                    .as_ref()
                    .map(|d| d.name.clone())
                    .or(self.peer_device_label(&addr).await)
                    .unwrap_or_else(|| pin.display_name.clone());
                let os = dir_device
                    .as_ref()
                    .map(|d| d.os.clone())
                    .unwrap_or_default();
                (pin, name, os)
            }
            None => {
                let dev = dir_device.ok_or_else(|| {
                    EngineError::NotFound(format!("device {device} not found on your account"))
                })?;
                if dev.revoked {
                    return Err(EngineError::Forbidden(
                        "this device is revoked and cannot be confirmed".to_string(),
                    ));
                }
                verify_kem_cert(&dev.keys, now)?;
                let expected_sn = safety_number(&dev.keys);
                if !safety_numbers_match(provided_safety_number, &expected_sn) {
                    return Err(EngineError::Forbidden(
                        "safety number does not match this device's key".to_string(),
                    ));
                }
                let name = sanitize_label(&dev.name, MAX_LABEL_CHARS, "other computer");
                let pin = PinnedPeerDevice {
                    addr: addr.clone(),
                    keys: dev.keys,
                    trust: TrustLevel::VerifiedInPerson,
                    display_name: name.clone(),
                    revoked: false,
                };
                (pin, name, dev.os)
            }
        };

        pin.trust = TrustLevel::VerifiedInPerson;
        self.inner.store.put_pinned_device(&pin).await?;

        let confirmed_name = sanitize_label(&dev_name, MAX_LABEL_CHARS, "other computer");
        let fp = safety_number(&pin.keys);
        let rec = OwnDeviceConfirmation {
            server_origin: self.canonical_server_origin(),
            participant: me.participant,
            device: device.clone(),
            sign_pk: pin.keys.sign.clone(),
            confirmed_name: confirmed_name.clone(),
            confirmed_at: now,
        };
        self.state().own_devices.insert(device.clone(), rec);
        self.persist_own_devices().await;
        self.record_local_activity(
            format!("Confirmed {confirmed_name} as one of your own computers"),
            Some(confirmed_name.clone()),
            None,
            0,
        );
        self.bump();
        Ok(OwnDeviceSummary {
            device: device.clone(),
            name: confirmed_name,
            os,
            safety_number: Some(fp),
            pinned: true,
            confirmed: true,
            online: true,
            revoked: false,
        })
    }

    /// `device.forget_own`: immediately removes own-computer confirmation for `device`
    /// (tightening applies freely from CLI/human surfaces, never MCP/Hook), drops `VerifiedInPerson`
    /// back to `VerifiedByLink`, and downgrades any active `AllowOwnComputers`-upgraded turn from
    /// that device back to `ReadOnly`.
    pub async fn forget_own_device(
        &self,
        caller: &Caller,
        device: &DeviceId,
    ) -> Result<(), EngineError> {
        if matches!(caller.kind, ClientKind::McpShim | ClientKind::Hook) {
            return Err(EngineError::Forbidden(
                "agents cannot modify own-device confirmations".to_string(),
            ));
        }
        let me = self.me();
        let addr = DeviceAddr {
            participant: me.participant,
            device: device.clone(),
        };
        let removed = self.state().own_devices.remove(device);
        self.persist_own_devices().await;
        if let Ok(Some(mut pin)) = self.inner.store.get_pinned_device(&addr).await
            && pin.trust == TrustLevel::VerifiedInPerson
        {
            pin.trust = TrustLevel::VerifiedByLink;
            let _ = self.inner.store.put_pinned_device(&pin).await;
        }
        self.downgrade_confined_turns_for_device(&addr).await;
        if let Some(rec) = removed {
            self.record_local_activity(
                format!(
                    "Removed own-computer confirmation for {} (now treated as external peer)",
                    rec.confirmed_name
                ),
                Some(rec.confirmed_name),
                None,
                0,
            );
        }
        self.bump();
        Ok(())
    }

    async fn downgrade_confined_turns_for_device(&self, addr: &DeviceAddr) {
        let downgraded: Vec<crate::live::ConfinedTurn> = {
            let mut st = self.state();
            let mut out = Vec::new();
            for turn in st.turns.values_mut() {
                if turn.peer == *addr && turn.capability == ConfineCapability::WorkspaceActions {
                    turn.capability = ConfineCapability::ReadOnly;
                    out.push(turn.clone());
                }
            }
            out
        };
        if downgraded.is_empty() {
            return;
        }
        for turn in &downgraded {
            let _ = self.write_marker(turn).await;
            if let Some(session) = turn.session.clone() {
                let (peer_display, _) = self.peer_display(&turn.peer).await;
                self.inner
                    .views
                    .emit(&DomainEvent::ActiveTurnChanged(Some(ActiveTurnBanner {
                        session,
                        peer_display,
                        read_only: true,
                        started_at: turn.started_at,
                    })));
            }
        }
        self.persist_confined_turns().await;
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;

    #[test]
    fn private_routes_narrow_from_their_room_and_never_widen() {
        let host = |n: u8| DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(1, [n; 10]),
            device: DeviceId::from_timestamp_and_random(1, [n; 10]),
        };
        let sid = |n: u8| SharedSessionId::from_timestamp_and_random(1, [n; 10]);
        let room = |h: u8, s: u8| PeerRouteKey::Room {
            host: host(h),
            session: sid(s),
        };
        let pair = |h: u8, s: u8, p: u8| PeerRouteKey::RoomPrivate {
            host: host(h),
            session: sid(s),
            peer_session: sid(p),
        };
        let remote = PeerRouteKey::Remote {
            addr: host(1),
            grant: None,
        };
        assert!(room(1, 1).permits_outbound(&room(1, 1)));
        assert!(room(1, 1).permits_outbound(&pair(1, 1, 5)));
        assert!(pair(1, 1, 5).permits_outbound(&pair(1, 1, 5)));
        for (from, to) in [
            (pair(1, 1, 5), room(1, 1)),
            (pair(1, 1, 5), pair(1, 1, 6)),
            (pair(1, 1, 5), remote.clone()),
            (room(1, 1), room(1, 2)),
            (room(1, 1), pair(1, 2, 5)),
            (room(1, 1), pair(2, 1, 5)),
            (room(1, 1), remote.clone()),
            (remote.clone(), pair(1, 1, 5)),
        ] {
            assert!(!from.permits_outbound(&to), "{from:?} -> {to:?}");
        }
    }
}
