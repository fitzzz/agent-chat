//! Receiver-attested 3-tier provenance classification (`PeerOrigin`).
//!
//! `origin.rs` is the sole producer of [`PeerOrigin`] in the daemon:
//! - [`PeerOrigin::ThisComputer`]: another distinct local `EndpointId` bound to this daemon,
//!   verified via in-process loopback and active `LocalPair` membership.
//! - [`PeerOrigin::OwnComputer`]: another active (non-revoked) computer signed into this same
//!   account (`addr.participant == me.participant && addr.device != me.device`) whose verified
//!   Ed25519 signing key matches its pinned device record. Trusted automatically without manual
//!   safety-number confirmation (Fitz decision `#763 = A`, 2026-12-29).
//! - [`PeerOrigin::Peer`]: fail-closed default for external teammates, group-chat traffic,
//!   revoked or re-keyed devices, and legacy rows lacking local evidence.

use std::collections::{BTreeMap, BTreeSet};

use agentchat_crypto::{proofs_match, safety_number};
use agentchat_ipc_contract::{ClientKind, DeviceListResult, InboxItem, OwnDeviceSummary};
use agentchat_policy::{InboxItemKind, PeerOrigin, sender_label};
use agentchat_ports::EndpointId;
use agentchat_protocol::{B64, DeviceAddr, DeviceId, GrantId, HoldId, SharedSessionId};
use serde::{Deserialize, Serialize};

use crate::engine::{Caller, Engine, EngineError, InboxEntry, MAX_LABEL_CHARS, sanitize_label};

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

impl Engine {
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

    /// Verifies that `addr` + `opened_sign_pk` is another active (non-revoked) computer signed
    /// into this same account whose Ed25519 signing key matches its pinned device record.
    pub(crate) async fn is_own_device(&self, addr: &DeviceAddr, opened_sign_pk: &[u8]) -> bool {
        if opened_sign_pk.is_empty() {
            return false;
        }
        let me = self.me();
        if addr.participant != me.participant || addr.device == me.device {
            return false;
        }
        let Ok(Some(pin)) = self.inner.store.get_pinned_device(addr).await else {
            return false;
        };
        if pin.revoked {
            return false;
        }
        proofs_match(opened_sign_pk, pin.keys.sign.as_bytes())
    }

    /// Synchronous in-memory check (downgrade-safe fallback for sync `Engine::inbox` /
    /// `Engine::ticket_status` where `source` was already attested asynchronously).
    pub(crate) fn is_own_device_cached(&self, addr: &DeviceAddr, opened_sign_pk: &[u8]) -> bool {
        if opened_sign_pk.is_empty() {
            return false;
        }
        let me = self.me();
        addr.participant == me.participant && addr.device != me.device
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
                if self.is_own_device(addr, signer_sign_pk.as_bytes()).await {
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
                if self.is_own_device_cached(addr, signer_sign_pk.as_bytes()) {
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
                let dev_label = match self.peer_device_label(addr).await.filter(|s| !s.is_empty()) {
                    Some(label) => Some(label),
                    None => self
                        .inner
                        .store
                        .get_pinned_device(addr)
                        .await
                        .ok()
                        .flatten()
                        .map(|p| sanitize_label(&p.display_name, MAX_LABEL_CHARS, ""))
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(&own_display)),
                };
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

    /// `device.list`: lists this computer and all other linked computers on this account.
    /// Every non-revoked own-account device reports `confirmed: true` automatically.
    pub async fn list_own_devices(&self, caller: &Caller) -> Result<DeviceListResult, EngineError> {
        if matches!(caller.kind, ClientKind::McpShim | ClientKind::Hook) {
            return Err(EngineError::Forbidden(
                "agents cannot inspect linked devices".to_string(),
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
            let revoked = pin.as_ref().is_some_and(|p| p.revoked) || dir.is_some_and(|d| d.revoked);
            let pinned = pin.as_ref().is_some_and(|p| !p.revoked);
            let fp = pin
                .as_ref()
                .filter(|p| !p.revoked)
                .map(|p| safety_number(&p.keys))
                .or_else(|| dir.map(|d| safety_number(&d.keys)));
            let name = dir
                .map(|d| d.name.clone())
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
                confirmed: !revoked,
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

    /// Backwards-compatibility shim for legacy pre-`v0.148` CLIs calling `device.confirm_own`.
    /// Active devices signed into this account are already trusted automatically.
    pub(crate) async fn compat_confirm_own_device(
        &self,
        caller: &Caller,
        device: &DeviceId,
    ) -> Result<OwnDeviceSummary, EngineError> {
        if matches!(caller.kind, ClientKind::McpShim | ClientKind::Hook) {
            return Err(EngineError::Forbidden(
                "agents cannot manage linked devices".to_string(),
            ));
        }
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "managing linked devices requires an interactive local human".to_string(),
            ));
        }
        if *device == self.me().device {
            return Err(EngineError::Invalid(
                "this computer is already your local device".to_string(),
            ));
        }
        let list = self.list_own_devices(caller).await?;
        let summary = list
            .devices
            .into_iter()
            .find(|d| d.device == *device)
            .ok_or_else(|| {
                EngineError::NotFound(format!("device {device} not found on your account"))
            })?;
        if summary.revoked {
            return Err(EngineError::Forbidden("this device is revoked".to_string()));
        }
        Ok(summary)
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;

    #[test]
    fn private_routes_narrow_from_their_room_and_never_widen() {
        let host = |n: u8| DeviceAddr {
            participant: agentchat_protocol::ParticipantId::from_timestamp_and_random(1, [n; 10]),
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
