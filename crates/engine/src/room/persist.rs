//! Encrypted SecretStore persistence, startup pruning, TTL sweeping, and sign-out isolation
//! for group-chat rooms and relay bridges (`T-05`, `T-07`, `T-10`, `T-11`, `T-12`, `T-18`, `T-19`).

use std::collections::{BTreeMap, BTreeSet};

use agentchat_policy::PeerOrigin;
use agentchat_protocol::{
    BodyKind, Control, EnvelopeBody, GrantId, Intent, ParticipantId, ReasonCode, RoomTag, ShareId,
    SharedSessionId, TaskId, TaskState, Timestamp,
};
use agentchat_server_contract::ConnectGrantRequest;

use super::model::{
    MAX_LEGACY_BRIDGES_PER_MEMBER, MAX_LEGACY_BRIDGES_TOTAL, MAX_ROOM_THREADS, PrivateRoomRef,
    RoomRelayBridge, RoomTicketMeta, StoredRooms,
};
use super::{
    PEER_GRANT_CAPS_AAD, PEER_GRANT_CAPS_SECRET_KEY, ROOM_HISTORY_AAD, ROOM_HISTORY_SECRET_KEY,
    ROOM_PRIVATE_RELAYS_AAD, ROOM_PRIVATE_RELAYS_SECRET_KEY, ROOM_RELAYS_AAD,
    ROOM_RELAYS_SECRET_KEY, ROOMS_AAD, ROOMS_SECRET_KEY,
};
use crate::engine::{Direction, Engine, EngineError, Ticket};
use crate::pipeline::outbound::SendOutcome;

/// Decision from the per-grant reconnect probe backoff ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GrantProbeDecision {
    Send,
    Backoff,
    NeedsReconcile,
}

/// Encrypted `SecretStore` key persisting accepted-but-unpaired grant expiries (`T-12`).
pub const GRANT_EXPIRIES_SECRET_KEY: &str = "agentchat/grant-expiries";
const GRANT_EXPIRIES_AAD: &[u8] = b"agentchat/v1/grant-expiries";

/// Encrypted `SecretStore` key persisting owner-side `(GrantId -> ShareId)` redemption map (`T-01`).
pub const GRANT_SHARES_SECRET_KEY: &str = "agentchat/grant-shares";
const GRANT_SHARES_AAD: &[u8] = b"agentchat/v1/grant-shares";

/// Encrypted `SecretStore` key persisting grantee-side `(GrantId -> group_eligible)` map (`T-01`).
pub const GRANT_GROUP_ELIGIBLE_SECRET_KEY: &str = "agentchat/grant-group-eligible";
const GRANT_GROUP_ELIGIBLE_AAD: &[u8] = b"agentchat/v1/grant-group-eligible";

/// Encrypted `SecretStore` key persisting grants known to be paired on the server (`T-05`).
pub const SERVER_PAIRED_GRANTS_SECRET_KEY: &str = "agentchat/server-paired-grants";
const SERVER_PAIRED_GRANTS_AAD: &[u8] = b"agentchat/v1/server-paired-grants";

/// Encrypted `SecretStore` key persisting pending server `DELETE /api/v1/grants/{grant}` retries (`T-05`).
pub const PENDING_GRANT_REVOKES_SECRET_KEY: &str = "agentchat/pending-grant-revokes";
const PENDING_GRANT_REVOKES_AAD: &[u8] = b"agentchat/v1/pending-grant-revokes";

/// Encrypted `SecretStore` key persisting pending server `POST /api/v1/grants/{grant}/connect` retries (`T-18`).
pub const PENDING_SERVER_CONNECTS_SECRET_KEY: &str = "agentchat/pending-server-connects";

/// Encrypted `SecretStore` key persisting grantee-side reconnect probe backoff ledger.
pub const GRANT_PROBE_LEDGER_SECRET_KEY: &str = "agentchat/grant-probe-ledger";
const GRANT_PROBE_LEDGER_AAD: &[u8] = b"agentchat/v1/grant-probe-ledger";

/// Maximum unanswered reconnect probe attempts before reconciling against `GET /api/v1/grants`
/// and locally retiring any grant absent from the server's active set.
pub(crate) const GRANT_PROBE_MAX_ATTEMPTS: u8 = 5;

/// Exponential backoff delay (seconds) after `attempts` unanswered probes: `5m -> 30m -> 2h -> 24h`.
pub(crate) const fn grant_probe_backoff_s(attempts: u8) -> u64 {
    match attempts {
        0 => 0,
        1 => 5 * 60,
        2 => 30 * 60,
        3 => 2 * 3_600,
        _ => 24 * 3_600,
    }
}
const PENDING_SERVER_CONNECTS_AAD: &[u8] = b"agentchat/v1/pending-server-connects";

/// Maximum capability tokens retained per grant in `peer_grant_caps` (`F-12`).
const MAX_PEER_CAPS_PER_GRANT: usize = 32;
/// Maximum byte length of a single capability token (`F-12`).
const MAX_PEER_CAP_TOKEN_BYTES: usize = 64;

/// Filters and bounds wire capability tokens (`[a-z0-9_.:-]`, `1..=64` bytes, max 32/grant) (`F-12`).
pub(crate) fn sanitize_wire_caps<'a>(caps: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for raw in caps {
        if out.len() >= MAX_PEER_CAPS_PER_GRANT {
            break;
        }
        if raw.is_empty() || raw.len() > MAX_PEER_CAP_TOKEN_BYTES {
            continue;
        }
        if !raw.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-')
        }) {
            continue;
        }
        out.insert(raw.to_string());
    }
    out
}

/// Encrypted `SecretStore` payload for `agentchat/peer-grant-caps` with account/server scope (`NEON-10`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct StoredPeerGrantCaps {
    /// Required key so `StoredPeerGrantCapsWire::Scoped` never falsely matches a legacy raw `GrantId` map.
    caps: BTreeMap<GrantId, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_participant: Option<ParticipantId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_url: Option<String>,
    /// Grants whose peer session does not wake automatically.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    passive_wake: BTreeSet<GrantId>,
    /// Local endpoints peers were last told do not wake automatically.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    announced_passive_wake: BTreeSet<agentchat_ports::EndpointId>,
}

/// Backward-compatible reader accepting both scoped [`StoredPeerGrantCaps`] and legacy raw maps.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(untagged)]
enum StoredPeerGrantCapsWire {
    Scoped(StoredPeerGrantCaps),
    Legacy(BTreeMap<GrantId, BTreeSet<String>>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReannounceOutcome {
    Skipped,
    DeliveredLive,
    Attempted,
    RelayRejected,
}

const fn relay_secret(private: bool) -> (&'static str, &'static [u8]) {
    if private {
        (ROOM_PRIVATE_RELAYS_SECRET_KEY, ROOM_PRIVATE_RELAYS_AAD)
    } else {
        (ROOM_RELAYS_SECRET_KEY, ROOM_RELAYS_AAD)
    }
}

/// Lookups across public and private relay bridges, whose `hub_task` keys never collide.
impl crate::engine::State {
    /// Drops everything learned about the peer behind a closed `grant`. Returns `true` when the
    /// persisted part changed.
    pub(crate) fn forget_peer_caps(&mut self, grant: &GrantId) -> bool {
        self.peer_grant_caps_rev.remove(grant);
        self.peer_grant_modern_evidence.remove(grant);
        self.boot_ttl_heal_sent.remove(grant);
        let caps = self.peer_grant_caps.remove(grant).is_some();
        let passive = self.peer_passive_wake.remove(grant);
        caps || passive
    }

    pub(crate) fn relays(&self) -> impl Iterator<Item = (&TaskId, &RoomRelayBridge)> {
        self.room_relays.iter().chain(&self.room_private_relays)
    }

    pub(crate) fn relay(&self, hub_task: &TaskId) -> Option<&RoomRelayBridge> {
        self.room_relays
            .get(hub_task)
            .or_else(|| self.room_private_relays.get(hub_task))
    }

    fn relay_mut(&mut self, hub_task: &TaskId) -> Option<&mut RoomRelayBridge> {
        match self.room_relays.get_mut(hub_task) {
            Some(b) => Some(b),
            None => self.room_private_relays.get_mut(hub_task),
        }
    }

    fn close_hub_ticket(
        &mut self,
        hub_task: &TaskId,
        state: TaskState,
        reason: Option<ReasonCode>,
    ) {
        if let Some(t) = self.tickets.get_mut(hub_task) {
            t.state = state;
            t.reason = reason;
        }
    }

    /// Removes a relay whose outcome needs no further report, together with its open hub ticket.
    ///
    /// The two always change in one step: a hub ticket left open without its bridge would let a
    /// late private reply be filed as an answer to the host itself (ICR ROOM-PRIVATE-001).
    pub(crate) fn close_relay(
        &mut self,
        hub_task: &TaskId,
        state: TaskState,
        reason: Option<ReasonCode>,
    ) -> Option<RoomRelayBridge> {
        let removed = self
            .room_relays
            .remove(hub_task)
            .or_else(|| self.room_private_relays.remove(hub_task))?;
        self.close_hub_ticket(hub_task, state, reason);
        Some(removed)
    }

    /// Records how a relay ended and closes its hub ticket in the same step, keeping the bridge
    /// until its asker has been told. An outcome recorded earlier wins. `None` when no such relay
    /// exists any more.
    pub(crate) fn mark_relay_terminal(
        &mut self,
        hub_task: &TaskId,
        state: TaskState,
        reason: Option<ReasonCode>,
    ) -> Option<RoomRelayBridge> {
        let bridge = self.relay_mut(hub_task)?;
        let (state, reason) = *bridge.pending_terminal.get_or_insert((state, reason));
        let bridge = bridge.clone();
        self.close_hub_ticket(hub_task, state, reason);
        Some(bridge)
    }
}

impl Engine {
    fn room_relay_bridge_ttl_s(
        &self,
        bridge: &RoomRelayBridge,
        peer_grant_caps: &BTreeMap<GrantId, BTreeSet<String>>,
    ) -> u64 {
        let legacy_ttl = u64::from(agentchat_policy::LEGACY_MAX_TTL_S);
        if bridge.legacy_broadcast {
            return legacy_ttl;
        }
        let target_supports_7d = peer_grant_caps
            .get(&bridge.target_grant)
            .is_some_and(|caps| caps.contains(agentchat_protocol::CAP_TTL_7D_V1));
        if target_supports_7d {
            u64::from(self.limits().max_ttl_s)
        } else {
            legacy_ttl
        }
    }

    fn room_scope_matches(
        &self,
        owner_participant: Option<&ParticipantId>,
        server_url: Option<&str>,
    ) -> bool {
        let my_participant = self.me().participant;
        if let Some(owner) = owner_participant
            && owner != &my_participant
        {
            return false;
        }
        let current_server = self.state().server_url.clone();
        if let (Some(saved_url), Some(cur_url)) = (server_url, current_server.as_deref())
            && !saved_url.is_empty()
            && !cur_url.is_empty()
            && saved_url != cur_url
        {
            return false;
        }
        true
    }

    pub(crate) async fn load_rooms(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let Some(mut stored) = self
            .get_encrypted_secret::<StoredRooms>(ROOMS_SECRET_KEY, ROOMS_AAD)
            .await
        else {
            return;
        };
        if !self.room_scope_matches(
            stored.owner_participant.as_ref(),
            stored.server_url.as_deref(),
        ) {
            tracing::warn!(
                target: "agentchat::room",
                "discarding persisted rooms belonging to a different account or server"
            );
            return;
        }
        // Assign a fresh non-zero epoch to legacy v0.128.0 rooms whose epoch defaulted to 0 (`T-19`).
        for room in stored.host_rooms.values_mut() {
            if room.epoch == 0 {
                room.epoch = self.next_room_epoch();
            }
            room.group_capable = true;
            // Ensure existing active rooms have their members' shares tracked in group_shares.
            if room.active {
                for m in room.members.values() {
                    if let Some(sh) = &m.share {
                        room.group_shares.insert(sh.clone());
                    }
                }
            }
        }
        let mut st = self.state();
        st.host_rooms = stored.host_rooms;
        st.guest_rooms = stored.guest_rooms;
        st.announced_room_caps = stored.announced_room_caps;
        st.announced_wire_caps = stored.announced_wire_caps;
        st.host_announced_wire_caps = stored.host_announced_wire_caps;
        st.private_threads_order = stored
            .private_threads
            .keys()
            .take(MAX_ROOM_THREADS)
            .cloned()
            .collect();
        st.private_threads = stored
            .private_threads
            .into_iter()
            .take(MAX_ROOM_THREADS)
            .collect();
        st.room_threads.clear();
        st.room_threads_order.clear();
        for (th, target) in stored.room_threads.into_iter().take(MAX_ROOM_THREADS) {
            st.room_threads_order.push_back(th.clone());
            st.room_threads.insert(th, target);
        }
    }

    pub(crate) async fn persist_rooms(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let me_participant = self.me().participant;
        let snapshot = {
            let st = self.state();
            StoredRooms {
                host_rooms: st.host_rooms.clone(),
                guest_rooms: st.guest_rooms.clone(),
                announced_room_caps: st.announced_room_caps.clone(),
                announced_wire_caps: st.announced_wire_caps.clone(),
                owner_participant: Some(me_participant),
                server_url: st.server_url.clone(),
                room_threads: st.room_threads.clone(),
                private_threads: st.private_threads.clone(),
                host_announced_wire_caps: st.host_announced_wire_caps.clone(),
            }
        };
        if let Err(err) = self
            .put_encrypted_secret(ROOMS_SECRET_KEY, ROOMS_AAD, &snapshot)
            .await
        {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist group rooms");
        }
    }

    /// Loads public and private relay bridges from their separate `SecretStore` keys.
    pub(crate) async fn load_room_relays(&self) {
        self.load_relays(false).await;
        self.load_relays(true).await;
    }

    async fn load_relays(&self, private: bool) {
        let (key, aad) = relay_secret(private);
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret::<BTreeMap<TaskId, RoomRelayBridge>>(key, aad)
                .await
        };
        if let Some(loaded) = loaded
            && self.merge_loaded_relays(private, loaded).await
        {
            self.persist_relays(private).await;
        }
    }

    /// Adds stored relays that are in scope and not in memory yet, rebuilding their hub tickets.
    /// Returns `true` when the result differs from what was stored.
    async fn merge_loaded_relays(
        &self,
        private: bool,
        loaded: BTreeMap<TaskId, RoomRelayBridge>,
    ) -> bool {
        let now = self.now();
        let peer_caps_snap = self.state().peer_grant_caps.clone();
        let me = self.me();
        let mut pruned = false;

        for (hub_task, mut bridge) in loaded {
            if self.state().relay(&hub_task).is_some() {
                continue;
            }
            bridge.private = private;
            if !self.room_scope_matches(
                bridge.owner_participant.as_ref(),
                bridge.server_url.as_deref(),
            ) {
                pruned = true;
                continue;
            }
            // `T-08` (`AST-064`), `T-24` (`AST-037`), `F-17`: Expire `legacy_broadcast` and
            // non-`ttl_7d_v1` bridges at `LEGACY_MAX_TTL_S` (72 h); only non-legacy `ttl_7d_v1`
            // bridges use `max_ttl_s` (7 d).
            let bridge_ttl_s = self.room_relay_bridge_ttl_s(&bridge, &peer_caps_snap);
            if bridge.pending_terminal.is_none() {
                if bridge.created_at.as_millis() > 0
                    && now > bridge.created_at.saturating_add_secs(bridge_ttl_s)
                {
                    if bridge.legacy_broadcast {
                        pruned = true;
                        continue;
                    }
                    bridge.pending_terminal =
                        Some((TaskState::Rejected, Some(ReasonCode::Expired)));
                    pruned = true;
                } else if let Ok(Some((state, reason, _))) =
                    self.inner.store.task_get(&hub_task).await
                    && matches!(
                        state,
                        TaskState::Completed
                            | TaskState::Rejected
                            | TaskState::Canceled
                            | TaskState::Failed
                    )
                {
                    if bridge.legacy_broadcast || state == TaskState::Completed {
                        pruned = true;
                        continue;
                    }
                    // `AC134-08`: Reconstruct pending terminal failure/cancel/rejection from the
                    // committed hub task row so a crash right after `task_set` never loses the
                    // status between the two group task IDs.
                    bridge.pending_terminal = Some((state, reason));
                    pruned = true;
                }
            }
            // Never carry peer plaintext forward (`T-07`, `T-26`).
            bridge.question_text.clear();
            let mut st = self.state();
            let asker_session = st
                .host_rooms
                .get(&bridge.room_session)
                .and_then(|r| r.members.get(&bridge.asker_grant))
                .map(|m| m.session.clone());
            let (target_session, send_grant) = {
                let member = st
                    .host_rooms
                    .get(&bridge.room_session)
                    .and_then(|r| r.members.get(&bridge.target_grant));
                let session = member.map(|m| m.session.clone());
                let grant = bridge
                    .target_send_grant
                    .clone()
                    .or_else(|| member.map(|m| m.send_grant().clone()))
                    .unwrap_or_else(|| bridge.target_grant.clone());
                (session, grant)
            };
            bridge.target_send_grant = Some(send_grant.clone());
            // Rebuild matching outbound hub ticket so PolicyGuard G4 accepts Reply/Status(hub_task)
            // after a hub daemon restart (including local-pair bridges via `send_grant`, `T-11`).
            st.tickets
                .entry(hub_task.clone())
                .or_insert_with(|| Ticket {
                    task: hub_task.clone(),
                    thread: bridge.thread.clone(),
                    direction: Direction::Outbound,
                    peer: bridge.target_device.clone(),
                    grant: send_grant,
                    session: target_session.clone(),
                    endpoint: None,
                    intent: Intent::Ask,
                    state: TaskState::Submitted,
                    reason: None,
                    reply_text: None,
                    provenance: None,
                    reply_source: PeerOrigin::Peer,
                    reply_from: None,
                    origin_evidence: None,
                    seq: 0,
                    created_at: if bridge.created_at.as_millis() > 0 {
                        bridge.created_at
                    } else {
                        now
                    },
                    waiting: 0,
                    content_waiters: 0,
                    live_approved: false,
                    room: if private {
                        RoomTicketMeta {
                            private_room: Some(PrivateRoomRef {
                                host: me.clone(),
                                session: bridge.room_session.clone(),
                                peer_session: target_session
                                    .unwrap_or_else(RoomTag::unroutable_private_session),
                                self_session: asker_session,
                            }),
                            ..RoomTicketMeta::default()
                        }
                    } else {
                        RoomTicketMeta {
                            reply_optional: false,
                            room_session: Some(bridge.room_session.clone()),
                            room_host: Some(me.clone()),
                            room_author_label: None,
                            room_to_label: None,
                            private_room: None,
                        }
                    },
                });
            // A relay that already ended waits only for its asker to be told.
            if let Some((state, reason)) = bridge.pending_terminal {
                st.close_hub_ticket(&hub_task, state, reason);
            }
            if private {
                st.room_private_relays.insert(hub_task, bridge);
            } else {
                st.room_relays.insert(hub_task, bridge);
            }
        }
        pruned
    }

    /// Retries a relay store that could not be read earlier and merges what it holds. Until that
    /// succeeds the store must not be overwritten: private relays exist nowhere else. The caller
    /// holds `secrets_lock`.
    async fn recover_degraded_relays_locked(&self, private: bool) -> Result<bool, EngineError> {
        let (key, aad) = relay_secret(private);
        if !self.state().degraded_recovery_keys.contains(key) {
            return Ok(false);
        }
        if let Some(stored) = self
            .try_get_encrypted_secret::<BTreeMap<TaskId, RoomRelayBridge>>(key, aad)
            .await?
        {
            let _ = self.merge_loaded_relays(private, stored).await;
        }
        self.state().degraded_recovery_keys.remove(key);
        Ok(true)
    }

    pub(crate) async fn persist_room_relays(&self) {
        if let Err(err) = self.persist_room_relays_strict().await {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist group room relays");
        }
    }

    pub(crate) async fn persist_room_relays_strict(&self) -> Result<(), EngineError> {
        self.persist_relays_strict(false).await
    }

    pub(crate) async fn persist_room_private_relays(&self) {
        if let Err(err) = self.persist_room_private_relays_strict().await {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist private group relays");
        }
    }

    pub(crate) async fn persist_room_private_relays_strict(&self) -> Result<(), EngineError> {
        self.persist_relays_strict(true).await
    }

    /// Persists the relay map that `bridge` belongs to.
    pub(crate) async fn persist_relays_of(&self, bridge: &RoomRelayBridge) {
        self.persist_relays(bridge.private).await;
    }

    async fn persist_relays(&self, private: bool) {
        if private {
            self.persist_room_private_relays().await;
        } else {
            self.persist_room_relays().await;
        }
    }

    async fn persist_relays_strict(&self, private: bool) -> Result<(), EngineError> {
        let (key, aad) = relay_secret(private);
        let _guard = self.inner.secrets_lock.lock().await;
        self.recover_degraded_relays_locked(private).await?;
        let snapshot: BTreeMap<TaskId, RoomRelayBridge> = {
            let st = self.state();
            let map = if private {
                &st.room_private_relays
            } else {
                &st.room_relays
            };
            // Never let a private bridge reach the key older daemons read.
            map.iter()
                .filter(|(_, b)| b.private == private)
                .map(|(k, b)| (k.clone(), b.clone()))
                .collect()
        };
        self.put_encrypted_secret(key, aad, &snapshot).await
    }

    /// Enforces `MAX_LEGACY_BRIDGES_PER_MEMBER` (16) and `MAX_LEGACY_BRIDGES_TOTAL` (512) before
    /// inserting a new `legacy_broadcast` bridge (`T-07`).
    pub(crate) fn enforce_legacy_bridge_cap(&self, member_grant: &GrantId) {
        let mut st = self.state();
        let mut member_legacy: Vec<(Timestamp, TaskId)> = st
            .room_relays
            .iter()
            .filter(|(_, b)| b.legacy_broadcast && b.target_grant == *member_grant)
            .map(|(tk, b)| (b.created_at, tk.clone()))
            .collect();
        member_legacy.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        while member_legacy.len() >= MAX_LEGACY_BRIDGES_PER_MEMBER {
            let (_, oldest) = member_legacy.remove(0);
            st.room_relays.remove(&oldest);
            if let Some(t) = st.tickets.get_mut(&oldest) {
                t.state = TaskState::Rejected;
                t.reason = Some(ReasonCode::Expired);
            }
        }
        let mut all_legacy: Vec<(Timestamp, TaskId)> = st
            .room_relays
            .iter()
            .filter(|(_, b)| b.legacy_broadcast)
            .map(|(tk, b)| (b.created_at, tk.clone()))
            .collect();
        all_legacy.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        while all_legacy.len() >= MAX_LEGACY_BRIDGES_TOTAL {
            let (_, oldest) = all_legacy.remove(0);
            st.room_relays.remove(&oldest);
            if let Some(t) = st.tickets.get_mut(&oldest) {
                t.state = TaskState::Rejected;
                t.reason = Some(ReasonCode::Expired);
            }
        }
    }

    /// Resumes any `RoomRelayBridge`s with `pending_terminal.is_some()` (from transient
    /// `outbox_reserve` failure or offline expiry), deleting each bridge only after
    /// `forward_bridge_terminal_status` durably queues the status to the asker (`T-08`, `T-24`).
    pub(crate) async fn resume_pending_room_relays(&self) {
        for private in [false, true] {
            let recovered = {
                let _guard = self.inner.secrets_lock.lock().await;
                self.recover_degraded_relays_locked(private).await
            };
            match recovered {
                Ok(false) => {}
                Ok(true) => self.persist_relays(private).await,
                Err(err) => {
                    tracing::debug!(target: "agentchat::room", %err, private, "group relays are still unreadable");
                }
            }
        }
        let pending: Vec<(TaskId, RoomRelayBridge, TaskState, Option<ReasonCode>)> = {
            let mut st = self.state();
            let pending: Vec<_> = st
                .relays()
                .filter_map(|(tk, b)| {
                    b.pending_terminal
                        .map(|(state, reason)| (tk.clone(), b.clone(), state, reason))
                })
                .collect();
            for (tk, _, state, reason) in &pending {
                st.close_hub_ticket(tk, *state, *reason);
            }
            pending
        };
        if pending.is_empty() {
            return;
        }
        let mut removed = [false; 2];
        for (hub_task, bridge, state, reason) in pending {
            let _ = self
                .inner
                .store
                .task_set(&hub_task, state, reason, None)
                .await;
            if bridge.legacy_broadcast {
                if self.state().close_relay(&hub_task, state, reason).is_some() {
                    removed[usize::from(bridge.private)] = true;
                }
                continue;
            }
            let settled = self
                .forward_bridge_terminal_status(&bridge, state, reason)
                .await;
            if settled {
                if self.state().close_relay(&hub_task, state, reason).is_some() {
                    removed[usize::from(bridge.private)] = true;
                }
                if state != TaskState::Completed {
                    self.settle_bridge_failure(&bridge).await;
                }
            }
        }
        for private in [false, true] {
            if removed[usize::from(private)] {
                self.persist_relays(private).await;
                self.bump();
            }
        }
    }

    /// Sweeps expired `RoomRelayBridge`s (`LEGACY_MAX_TTL_S` for legacy-broadcast / non-`ttl_7d_v1`
    /// targets, `max_ttl_s` for `ttl_7d_v1` directed targets, `F-17`), failing their `hub_task`
    /// and notifying remote askers (`T-07`, `T-08` / `AST-064`). Called from `prune_terminal_tickets` / tick.
    pub(crate) async fn sweep_expired_room_relays(&self) {
        let now = self.now();
        let mut legacy_expired: Vec<TaskId> = Vec::new();
        let mut marked_pending = false;
        let mut marked_private = false;
        {
            let mut st = self.state();
            let keys: Vec<TaskId> = st
                .relays()
                .filter(|(_, b)| {
                    let bridge_ttl_s = self.room_relay_bridge_ttl_s(b, &st.peer_grant_caps);
                    b.pending_terminal.is_none()
                        && b.created_at.as_millis() > 0
                        && now > b.created_at.saturating_add_secs(bridge_ttl_s)
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys {
                if st.relay(&k).is_some_and(|b| b.legacy_broadcast) {
                    st.close_relay(&k, TaskState::Rejected, Some(ReasonCode::Expired));
                    legacy_expired.push(k);
                } else if let Some(b) =
                    st.mark_relay_terminal(&k, TaskState::Rejected, Some(ReasonCode::Expired))
                {
                    marked_pending = true;
                    marked_private |= b.private;
                }
            }
        }
        if !legacy_expired.is_empty() || marked_pending {
            self.persist_room_relays().await;
        }
        if marked_private {
            self.persist_room_private_relays().await;
        }
        for tk in legacy_expired {
            let _ = self
                .inner
                .store
                .task_set(&tk, TaskState::Rejected, Some(ReasonCode::Expired), None)
                .await;
        }
        if marked_pending {
            self.resume_pending_room_relays().await;
        }
    }

    /// Prunes `HostRoomMember`s and `GuestRoom`s whose underlying grant is revoked/expired/missing
    /// or whose `local_pair` vanished, bumping `rev` and broadcasting updated `RoomState` (`T-10`).
    /// Startup upgrade migration (`v0.147`): clears legacy invite-TTL `expires_at` deadlines on
    /// currently-active, non-revoked group-room grants (both host-side and guest-side) BEFORE
    /// `prune_stale_rooms_and_members` runs, so existing live room members never hit a silent
    /// 7-day cliff after upgrading. Already-expired (`exp <= now`) or revoked grants are NEVER
    /// resurrected and continue straight into pruning.
    pub(crate) async fn lift_active_room_grant_expiries(&self) {
        let now = self.now();
        let host_snapshot: Vec<(SharedSessionId, Vec<(GrantId, bool)>)> = {
            let st = self.state();
            st.host_rooms
                .iter()
                .map(|(sid, room)| {
                    let members = room
                        .members
                        .iter()
                        .map(|(g, m)| (g.clone(), m.local_pair))
                        .collect();
                    (sid.clone(), members)
                })
                .collect()
        };
        let mut expiries_dirty = false;
        for (sid, members) in host_snapshot {
            let session_live = matches!(
                self.session_record(&sid).await,
                Ok(s) if !s.stopped
            );
            if !session_live {
                continue;
            }
            for (grant, is_local_pair) in members {
                if is_local_pair {
                    continue;
                }
                if let Ok(Some(mut g)) = self.inner.store.grant(&grant).await
                    && !g.revoked
                    && g.expires_at.is_some_and(|exp| exp > now)
                {
                    g.expires_at = None;
                    let _ = self.inner.store.put_grant(&g).await;
                    if self.state().grant_expiries.remove(&grant).is_some() {
                        expiries_dirty = true;
                    }
                }
            }
        }

        let guest_snapshot: Vec<(GrantId, bool)> = {
            let me = self.me();
            let st = self.state();
            st.guest_rooms
                .iter()
                .filter(|(g, _)| !st.revoked_received.contains(*g))
                .map(|(g, gr)| (g.clone(), gr.host == me))
                .collect()
        };
        for (grant, is_local) in guest_snapshot {
            if is_local {
                continue;
            }
            let cached_expired = self
                .state()
                .grant_expiries
                .get(&grant)
                .is_some_and(|exp| *exp <= now);
            if cached_expired {
                continue;
            }
            if let Ok(Some(mut g)) = self.inner.store.grant(&grant).await
                && !g.revoked
                && g.expires_at.is_none_or(|exp| exp > now)
            {
                if g.expires_at.is_some() {
                    g.expires_at = None;
                    let _ = self.inner.store.put_grant(&g).await;
                }
                if self.state().grant_expiries.remove(&grant).is_some() {
                    expiries_dirty = true;
                }
            }
        }

        if expiries_dirty {
            self.persist_grant_expiries().await;
        }
    }

    pub(crate) async fn prune_stale_rooms_and_members(&self) {
        let now = self.now();
        let host_snapshot: Vec<(SharedSessionId, Vec<(GrantId, bool)>)> = {
            let st = self.state();
            st.host_rooms
                .iter()
                .map(|(sid, hr)| {
                    (
                        sid.clone(),
                        hr.members
                            .values()
                            .map(|m| (m.grant.clone(), m.local_pair))
                            .collect(),
                    )
                })
                .collect()
        };
        let mut stale_host_grants: Vec<GrantId> = Vec::new();
        for (sid, members) in host_snapshot {
            // `T-24` (`AST-048`): Only close a host room when its session is definitively stopped
            // or `NotFound`; defer pruning on transient store errors!
            let session_stopped = match self.session_record(&sid).await {
                Ok(s) => s.stopped,
                Err(EngineError::NotFound(_)) => true,
                Err(_) => false,
            };
            if session_stopped {
                self.host_room_close(&sid).await;
                continue;
            }
            for (grant, is_local_pair) in members {
                let stale = if is_local_pair {
                    !self.state().local_pairs.contains_key(&grant)
                } else {
                    match self.inner.store.grant(&grant).await {
                        Ok(Some(g)) => g.revoked || g.expires_at.is_some_and(|exp| exp <= now),
                        Ok(None) => true,
                        Err(_) => false,
                    }
                };
                if stale {
                    stale_host_grants.push(grant);
                }
            }
        }
        for grant in stale_host_grants {
            let _ = self.host_room_remove_member(&grant).await;
        }

        let guest_snapshot: Vec<(GrantId, bool)> = {
            let me = self.me();
            let st = self.state();
            st.guest_rooms
                .iter()
                .map(|(g, gr)| (g.clone(), gr.host == me))
                .collect()
        };
        let mut stale_guest_grants: Vec<GrantId> = Vec::new();
        for (grant, is_local) in guest_snapshot {
            let stale = if self.state().revoked_received.contains(&grant)
                || self
                    .state()
                    .grant_expiries
                    .get(&grant)
                    .is_some_and(|exp| *exp <= now)
            {
                true
            } else if is_local {
                !self.state().local_pairs.contains_key(&grant)
            } else {
                match self.inner.store.grant(&grant).await {
                    Ok(Some(g)) => g.revoked || g.expires_at.is_some_and(|exp| exp <= now),
                    Ok(None) => true,
                    Err(_) => false,
                }
            };
            if stale {
                stale_guest_grants.push(grant);
            }
        }
        if !stale_guest_grants.is_empty() {
            {
                let mut st = self.state();
                for g in &stale_guest_grants {
                    st.guest_rooms.remove(g);
                }
            }
            self.persist_rooms().await;
        }
        // Deduplicate any duplicate `GuestRoom` entries targeting the same
        // `(host, host_session, local_endpoint)` (e.g. after a v0.146 reconnect left both an old
        // and new grant in `guest_rooms`), retaining strictly the newest grant ID (`ULID` max).
        let duplicate_guest_grants: Vec<GrantId> = {
            let st = self.state();
            let mut newest_by_room: BTreeMap<
                (
                    agentchat_protocol::DeviceAddr,
                    SharedSessionId,
                    agentchat_ports::EndpointId,
                ),
                GrantId,
            > = BTreeMap::new();
            for (g, r) in &st.guest_rooms {
                let key = (
                    r.host.clone(),
                    r.host_session.clone(),
                    r.local_endpoint.clone(),
                );
                newest_by_room
                    .entry(key)
                    .and_modify(|cur| {
                        if *g > *cur {
                            *cur = g.clone();
                        }
                    })
                    .or_insert_with(|| g.clone());
            }
            st.guest_rooms
                .iter()
                .filter(|(g, r)| {
                    let key = (
                        r.host.clone(),
                        r.host_session.clone(),
                        r.local_endpoint.clone(),
                    );
                    newest_by_room.get(&key) != Some(*g)
                })
                .map(|(g, _)| g.clone())
                .collect()
        };
        if !duplicate_guest_grants.is_empty() {
            {
                let mut st = self.state();
                for g in &duplicate_guest_grants {
                    st.guest_rooms.remove(g);
                    st.grant_expiries.remove(g);
                    st.in_flight_history_requests.remove(g);
                }
            }
            for g in duplicate_guest_grants {
                self.mark_received_revoked(g).await;
            }
            self.persist_rooms().await;
            self.persist_grant_expiries().await;
        }

        // `F-12`: Prune stale/closed grants from `peer_grant_caps`, `in_flight_history_requests`,
        // `announced_wire_caps`, and `announced_room_caps`.
        let cap_grants: Vec<GrantId> = {
            let st = self.state();
            st.peer_grant_caps
                .keys()
                .chain(st.in_flight_history_requests.keys())
                .chain(&st.peer_passive_wake)
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        };
        if !cap_grants.is_empty() {
            let received_active: BTreeSet<GrantId> =
                match self.inner.store.list_received_shares().await {
                    Ok(list) => {
                        let mut set = BTreeSet::new();
                        for rec in list {
                            if !self.is_received_share_expired(&rec, now).await {
                                set.insert(rec.grant);
                            }
                        }
                        set
                    }
                    Err(_) => {
                        // Defer pruning on transient store error.
                        return;
                    }
                };
            let mut stale_cap_grants = Vec::new();
            for g in cap_grants {
                let in_local_pair = {
                    let st = self.state();
                    st.local_pairs.contains_key(&g)
                        || st.local_pairs.values().any(|p| p.grant_a_to_b == g)
                };
                if in_local_pair {
                    continue;
                }
                if self.state().revoked_received.contains(&g) {
                    stale_cap_grants.push(g);
                    continue;
                }
                let grant_live = match self.inner.store.grant(&g).await {
                    Ok(Some(rec)) => !rec.revoked && rec.expires_at.is_none_or(|exp| exp > now),
                    Ok(None) => false,
                    Err(_) => true, // defer on transient store error
                };
                if !grant_live && !received_active.contains(&g) {
                    stale_cap_grants.push(g);
                }
            }
            if !stale_cap_grants.is_empty() {
                let (caps_changed, rooms_changed) = {
                    let mut st = self.state();
                    let mut cc = false;
                    let mut rc = false;
                    for g in &stale_cap_grants {
                        if st.forget_peer_caps(g) {
                            cc = true;
                        }
                        st.in_flight_history_requests.remove(g);
                        st.private_caps_refresh_at.remove(g);
                        st.private_caps_refresh_live.remove(g);
                        if st.announced_wire_caps.remove(g).is_some() {
                            rc = true;
                        }
                        if st.host_announced_wire_caps.remove(g).is_some() {
                            rc = true;
                        }
                        if st.announced_room_caps.remove(g) {
                            rc = true;
                        }
                    }
                    (cc, rc)
                };
                if caps_changed {
                    self.persist_peer_grant_caps().await;
                }
                if rooms_changed {
                    self.persist_rooms().await;
                }
            }
        }
    }

    /// Sends one `Control::SessionConnect` advertising `local_wire_caps()` for a single active
    /// remote guest `ReceivedShareRecord` (never for an owner's reverse route).
    pub(crate) async fn send_session_connect_reannounce(
        &self,
        record: &agentchat_ports::ReceivedShareRecord,
        now: Timestamp,
    ) -> ReannounceOutcome {
        let me = self.me();
        if record.owner == me {
            return ReannounceOutcome::Skipped;
        }
        let is_revoked_or_owner_reverse = {
            let st = self.state();
            st.revoked_received.contains(&record.grant)
                // A parked membership (its session went away by accident) is not connected: a
                // capability refresh must not tell the host it reconnected. Resuming it removes
                // the parked entry first (#469).
                || st.parked_memberships.contains_key(&record.grant)
                || st.grant_shares.contains_key(&record.grant)
                || st.owner_shares.contains_key(&record.share)
                || st
                    .host_rooms
                    .values()
                    .any(|hr| hr.members.contains_key(&record.grant))
        };
        if is_revoked_or_owner_reverse || self.is_received_share_expired(record, now).await {
            return ReannounceOutcome::Skipped;
        }
        let Ok(Some(local_grant)) = self.inner.store.grant(&record.grant).await else {
            return ReannounceOutcome::Skipped;
        };
        if local_grant.revoked {
            return ReannounceOutcome::Skipped;
        }
        let Ok(Some(local_session)) = self
            .inner
            .store
            .get_shared_session(&local_grant.session)
            .await
        else {
            return ReannounceOutcome::Skipped;
        };
        // `T-24` (`AST-046`): Allow dual-role endpoints (hosting a share with
        // `is_grantee == false` while also holding a matching active `ReceivedShare`).
        if local_session.stopped
            || self
                .state()
                .parked_endpoints
                .contains_key(&local_session.endpoint)
        {
            return ReannounceOutcome::Skipped;
        }
        let Ok(Some(owner_pin)) = self.inner.store.get_pinned_device(&record.owner).await else {
            return ReannounceOutcome::Skipped;
        };
        if owner_pin.revoked {
            return ReannounceOutcome::Skipped;
        }
        let proof = match self.load_grant_key(&record.grant).await {
            Some(key) => agentchat_crypto::share_link_proof(
                &key,
                agentchat_protocol::ShareRole::Grantee,
                &self.public_keys(),
                &owner_pin.keys,
            )
            .to_vec(),
            None => Vec::new(),
        };
        let passive_wake = self.current_passive_wake(&local_session.endpoint).await;
        let body = EnvelopeBody {
            thread: self.inner.ids.thread(),
            task: self.inner.ids.task(),
            seq: 0,
            hops: 0,
            target: Some(record.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Control(Control::SessionConnect {
                share: record.share.clone(),
                grant: record.grant.clone(),
                grantee_session: local_session.id.clone(),
                grantee_device_name: self.display_device_name().await,
                grantee_session_title: local_session.title.clone(),
                grantee_runs_in: local_session.runs_in.clone(),
                proof: agentchat_protocol::B64(proof),
                caps: crate::room::local_wire_caps(),
                passive_wake,
            }),
        };
        match self
            .send_body(&record.owner, &record.grant, body, false)
            .await
        {
            Ok(SendOutcome::Sent {
                delivered_live: true,
                ..
            }) => ReannounceOutcome::DeliveredLive,
            Ok(SendOutcome::Blocked(ReasonCode::NotAuthorized | ReasonCode::Expired)) => {
                ReannounceOutcome::RelayRejected
            }
            _ => ReannounceOutcome::Attempted,
        }
    }

    /// Immediately re-announces `local_wire_caps()` for a single active remote guest grant (used
    /// when a host upgrades from `v0.132` -> `v0.133` after the guest already upgraded, `F-04`).
    ///
    /// Skipped while the membership is parked: `SessionConnect` tells the host the session is
    /// back. Resuming it re-announces. Also skipped right after `refresh_host_private_caps`, whose
    /// announcement the host has just received; its answer must not trigger a second one.
    pub(crate) async fn reannounce_room_caps_for_grant(&self, grant: &GrantId) {
        let now = self.now();
        {
            let st = self.state();
            if st.parked_memberships.contains_key(grant)
                || super::private::recently_refreshed(&st, grant, now)
            {
                return;
            }
        }
        self.announce_room_caps_now(grant).await;
    }

    /// Returns `true` iff the announcement reached an online host.
    pub(super) async fn announce_room_caps_now(&self, grant: &GrantId) -> bool {
        let now = self.now();
        let Ok(received) = self.inner.store.list_received_shares().await else {
            return false;
        };
        let Some(record) = received.into_iter().find(|r| &r.grant == grant) else {
            return false;
        };
        let delivered = self.send_session_connect_reannounce(&record, now).await
            == ReannounceOutcome::DeliveredLive;
        if delivered {
            let target_caps: BTreeSet<String> =
                crate::room::local_wire_caps().into_iter().collect();
            {
                let mut st = self.state();
                st.announced_room_caps.insert(grant.clone());
                st.boot_announced_wire_caps.insert(grant.clone());
                st.announced_wire_caps
                    .entry(grant.clone())
                    .or_default()
                    .extend(target_caps);
            }
            self.persist_rooms().await;
        }
        delivered
    }

    /// Startup/reconnect `Control::SessionConnect` re-announcement with `local_wire_caps()` for
    /// active remote guest `ReceivedShareRecord`s (skipping owner reverse routes!), handling:
    /// - pre-existing `v0.128..v0.132` upgraded rooms & 1:1 shares (`announced_wire_caps` incomplete);
    /// - guest-upgraded-first / host-rolled-back-then-re-upgraded (`peer_grant_caps` lacks `ttl_7d_v1`);
    /// - guest rooms whose host has not confirmed `room_private_v1` (once per daemon start, so
    ///   state saved by a daemon that dropped the capability by mistake recovers);
    /// - guest-rolled-back-then-re-upgraded (re-announces once per daemon start, `F-04` / `F-05`).
    ///
    /// Reconnect probes are gated by the per-grant exponential backoff ledger (`5m -> 30m -> 2h ->
    /// 24h`) with a 5-strike cap that reconciles against `GET /api/v1/grants` and locally retires
    /// dead/revoked grants so WS reconnects never cause a `SessionConnect` storm.
    pub(crate) async fn reannounce_room_caps(&self, on_reconnect: bool) {
        let now = self.now();
        let target_caps: BTreeSet<String> = crate::room::local_wire_caps().into_iter().collect();
        let me = self.me();
        let (guest_grants, announced_wire, boot_announced, peer_caps, revoked_received) = {
            let st = self.state();
            (
                st.guest_rooms
                    .iter()
                    .filter(|(_, room)| room.host != me)
                    .map(|(grant, _)| grant.clone())
                    .collect::<BTreeSet<GrantId>>(),
                st.announced_wire_caps.clone(),
                st.boot_announced_wire_caps.clone(),
                st.peer_grant_caps.clone(),
                st.revoked_received.clone(),
            )
        };
        let Ok(received) = self.inner.store.list_received_shares().await else {
            return;
        };
        let mut newly_announced = Vec::new();
        let mut reconcile_candidates = Vec::new();
        let mut ledger_dirty = false;
        for record in received {
            if revoked_received.contains(&record.grant) {
                continue;
            }
            let announced_ok = announced_wire
                .get(&record.grant)
                .is_some_and(|c| target_caps.is_subset(c));
            let peer_has_ttl_7d = peer_caps
                .get(&record.grant)
                .is_some_and(|c| c.contains(agentchat_protocol::CAP_TTL_7D_V1));
            let boot_sent = boot_announced.contains(&record.grant);
            let host_lacks_private = guest_grants.contains(&record.grant)
                && !peer_caps
                    .get(&record.grant)
                    .is_some_and(|c| c.contains(agentchat_protocol::CAP_ROOM_PRIVATE_V1));
            let should_send = !announced_ok
                || (!peer_has_ttl_7d && (on_reconnect || !boot_sent))
                || (host_lacks_private && !boot_sent);
            if !should_send {
                continue;
            }
            match self.check_grant_probe_allowed(&record.grant, now) {
                GrantProbeDecision::Send => {
                    match self.send_session_connect_reannounce(&record, now).await {
                        ReannounceOutcome::Skipped => {}
                        ReannounceOutcome::DeliveredLive => {
                            newly_announced.push(record.grant.clone());
                            if self.record_grant_probe_attempt(&record.grant, now) {
                                ledger_dirty = true;
                            }
                        }
                        ReannounceOutcome::Attempted => {
                            if self.record_grant_probe_attempt(&record.grant, now) {
                                ledger_dirty = true;
                            }
                        }
                        ReannounceOutcome::RelayRejected => {
                            if self.record_grant_probe_attempt(&record.grant, now) {
                                ledger_dirty = true;
                            }
                            reconcile_candidates.push(record.grant.clone());
                        }
                    }
                }
                GrantProbeDecision::Backoff => {}
                GrantProbeDecision::NeedsReconcile => {
                    reconcile_candidates.push(record.grant.clone());
                }
            }
        }
        if !newly_announced.is_empty() {
            {
                let mut st = self.state();
                for g in newly_announced {
                    st.announced_room_caps.insert(g.clone());
                    st.boot_announced_wire_caps.insert(g.clone());
                    st.announced_wire_caps
                        .entry(g)
                        .or_default()
                        .extend(target_caps.iter().cloned());
                }
            }
            self.persist_rooms().await;
        }
        if ledger_dirty {
            self.persist_grant_probe_ledger().await;
        }
        if !reconcile_candidates.is_empty() {
            self.reconcile_unanswered_grants(&reconcile_candidates, now)
                .await;
        }
    }

    pub(crate) async fn load_grant_probe_ledger(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if let Some(map) = self
            .get_encrypted_secret::<BTreeMap<GrantId, crate::engine::GrantProbeLedgerEntry>>(
                GRANT_PROBE_LEDGER_SECRET_KEY,
                GRANT_PROBE_LEDGER_AAD,
            )
            .await
        {
            let mut st = self.state();
            for (g, entry) in map {
                st.grant_probe_ledger.entry(g).or_insert(entry);
            }
        }
    }

    pub(crate) async fn persist_grant_probe_ledger(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = self.state().grant_probe_ledger.clone();
        if snapshot.is_empty() {
            let _ = self
                .inner
                .platform
                .secrets
                .delete(GRANT_PROBE_LEDGER_SECRET_KEY)
                .await;
            return;
        }
        let _ = self
            .put_encrypted_secret(
                GRANT_PROBE_LEDGER_SECRET_KEY,
                GRANT_PROBE_LEDGER_AAD,
                &snapshot,
            )
            .await;
    }

    /// Resets a grant's reconnect probe backoff ledger once the peer answers (e.g. `Receipt`,
    /// `PeerCaps`, `RoomState`, `RoomHistoryReplay`, `ShareAccept`).
    pub(crate) async fn clear_grant_probe_ledger(&self, grant: &GrantId) {
        let removed = self.state().grant_probe_ledger.remove(grant).is_some();
        if removed {
            self.persist_grant_probe_ledger().await;
        }
    }

    pub(crate) fn check_grant_probe_allowed(
        &self,
        grant: &GrantId,
        now: Timestamp,
    ) -> GrantProbeDecision {
        let st = self.state();
        let Some(entry) = st.grant_probe_ledger.get(grant) else {
            return GrantProbeDecision::Send;
        };
        if entry.attempts >= GRANT_PROBE_MAX_ATTEMPTS {
            if now >= entry.next_allowed_at {
                GrantProbeDecision::NeedsReconcile
            } else {
                GrantProbeDecision::Backoff
            }
        } else if now < entry.next_allowed_at {
            GrantProbeDecision::Backoff
        } else {
            GrantProbeDecision::Send
        }
    }

    /// Records one outbound reconnect probe attempt and advances its exponential backoff window.
    pub(crate) fn record_grant_probe_attempt(&self, grant: &GrantId, now: Timestamp) -> bool {
        let mut st = self.state();
        if st.grant_probe_ledger.len() >= crate::engine::MAX_TRACKED_GRANTS
            && !st.grant_probe_ledger.contains_key(grant)
            && let Some(oldest) = st
                .grant_probe_ledger
                .iter()
                .min_by_key(|(_, e)| e.next_allowed_at)
                .map(|(k, _)| k.clone())
        {
            st.grant_probe_ledger.remove(&oldest);
        }
        let entry = st.grant_probe_ledger.entry(grant.clone()).or_default();
        entry.attempts = entry.attempts.saturating_add(1);
        let delay_s = grant_probe_backoff_s(entry.attempts);
        // Once the 5-strike cap is reached, allow immediate server grant reconciliation on the
        // next check (which then sets a 24h floor if still active, or retires the grant locally).
        entry.next_allowed_at = if entry.attempts >= GRANT_PROBE_MAX_ATTEMPTS {
            now
        } else {
            now.saturating_add_secs(delay_s)
        };
        true
    }

    /// Reconciles grants that reached `GRANT_PROBE_MAX_ATTEMPTS` unanswered probes against the
    /// server's authoritative active grant set (`GET /api/v1/grants`, with `get_share` fallback
    /// for pre-v0.129 servers) and locally retires any grant absent from the active set.
    pub(crate) async fn reconcile_unanswered_grants(&self, grants: &[GrantId], now: Timestamp) {
        if grants.is_empty() {
            return;
        }
        let mut to_retire: Vec<GrantId> = Vec::new();
        let mut still_active: Vec<GrantId> = Vec::new();
        match self.inner.directory.active_device_grants().await {
            Ok(active) => {
                let active_set: BTreeSet<GrantId> = active.into_iter().map(|g| g.grant).collect();
                for grant in grants {
                    if active_set.contains(grant) {
                        still_active.push(grant.clone());
                    } else {
                        to_retire.push(grant.clone());
                    }
                }
            }
            Err(
                agentchat_ports::DirectoryError::NotImplemented(_)
                | agentchat_ports::DirectoryError::NotFound(_),
            ) => {
                // Legacy pre-v0.129 server without `/api/v1/grants`: probe each share directly.
                let received = self
                    .inner
                    .store
                    .list_received_shares()
                    .await
                    .unwrap_or_default();
                for grant in grants {
                    let Some(rec) = received.iter().find(|r| &r.grant == grant) else {
                        to_retire.push(grant.clone());
                        continue;
                    };
                    match self.inner.directory.get_share(&rec.share).await {
                        Ok(share) if share.revoked || share.expires_at <= now => {
                            to_retire.push(grant.clone());
                        }
                        Err(
                            agentchat_ports::DirectoryError::NotFound(_)
                            | agentchat_ports::DirectoryError::Forbidden(_),
                        ) => {
                            to_retire.push(grant.clone());
                        }
                        _ => still_active.push(grant.clone()),
                    }
                }
            }
            Err(_) => {
                // Transient network error: back off 30 minutes before retrying reconciliation.
                let retry_at = now.saturating_add_secs(30 * 60);
                {
                    let mut st = self.state();
                    for grant in grants {
                        if let Some(entry) = st.grant_probe_ledger.get_mut(grant) {
                            entry.next_allowed_at = retry_at;
                        }
                    }
                }
                self.persist_grant_probe_ledger().await;
                return;
            }
        }

        if !still_active.is_empty() {
            let quiet_until = now.saturating_add_secs(24 * 3_600);
            let mut st = self.state();
            for grant in &still_active {
                if let Some(entry) = st.grant_probe_ledger.get_mut(grant) {
                    entry.next_allowed_at = quiet_until;
                }
            }
        }
        if !to_retire.is_empty() {
            let received = self
                .inner
                .store
                .list_received_shares()
                .await
                .unwrap_or_default();
            let mut gone_peers = BTreeSet::new();
            for grant in &to_retire {
                let peer = received
                    .iter()
                    .find(|r| &r.grant == grant)
                    .map(|r| r.owner.clone());
                self.mark_received_revoked(grant.clone()).await;
                let _ = self.inner.store.delete_received_share_by_grant(grant).await;
                self.cleanup_closed_grant(grant, peer.as_ref()).await;
                self.forget_guest_room(grant).await;
                if let Some(p) = peer {
                    self.teardown_mirrored_grant(&p, grant).await;
                    gone_peers.insert(p);
                }
            }
            if !gone_peers.is_empty() {
                self.prune_revoked_peer_routes(&gone_peers).await;
            }
            self.refresh_sessions_view().await;
        }
        self.persist_grant_probe_ledger().await;
    }

    /// Host side: on startup or reconnect, unicasts a legacy-readable `Control::RoomState` (same
    /// `rev`, carrying `local_wire_caps()`) with zero roster change to active non-legacy room
    /// members that either:
    /// - were never sent this daemon's current capabilities (`host_announced_wire_caps`), so a
    ///   host upgrade reaches members that upgraded first (`ICR ROOM-PRIVATE-001`); or
    /// - have not advertised `CAP_ROOM_HISTORY_V1` themselves (`F-04` / `ASTRA-01`).
    pub(crate) async fn reannounce_host_room_caps(&self, on_reconnect: bool) {
        let current: BTreeSet<String> = crate::room::local_wire_caps().into_iter().collect();
        let targets: Vec<(super::HostRoom, super::HostRoomMember)> = {
            let st = self.state();
            let mut out = Vec::new();
            for hr in st.host_rooms.values() {
                if !hr.active {
                    continue;
                }
                for m in hr.members.values() {
                    if m.legacy || m.local_pair {
                        continue;
                    }
                    let peer_has_hist = st
                        .peer_grant_caps
                        .get(&m.grant)
                        .is_some_and(|c| c.contains(agentchat_protocol::CAP_ROOM_HISTORY_V1));
                    let announced = st
                        .host_announced_wire_caps
                        .get(&m.grant)
                        .is_some_and(|c| current.is_subset(c));
                    if peer_has_hist && announced {
                        continue;
                    }
                    if !on_reconnect && st.boot_probed_host_room_members.contains(&m.grant) {
                        continue;
                    }
                    out.push((hr.clone(), m.clone()));
                }
            }
            out
        };
        for (room, member) in targets {
            let roster = self.host_room_roster_members(&room);
            self.unicast_room_state(&room, &member, &roster).await;
            self.state()
                .boot_probed_host_room_members
                .insert(member.grant.clone());
        }
    }

    // --- Auxiliary encrypted SecretStore maps (zero SQLite schema bump) ---

    pub(crate) async fn load_grant_expiries(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if let Some(map) = self
            .get_encrypted_secret::<BTreeMap<GrantId, Timestamp>>(
                GRANT_EXPIRIES_SECRET_KEY,
                GRANT_EXPIRIES_AAD,
            )
            .await
        {
            let mut st = self.state();
            for (g, exp) in map {
                st.grant_expiries.entry(g).or_insert(exp);
            }
        }
    }

    pub(crate) async fn persist_grant_expiries(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snap = self.state().grant_expiries.clone();
        if let Err(err) = self
            .put_encrypted_secret(GRANT_EXPIRIES_SECRET_KEY, GRANT_EXPIRIES_AAD, &snap)
            .await
        {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist grant expiries");
        }
    }

    pub(crate) async fn load_grant_shares(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if let Some(map) = self
            .get_encrypted_secret::<BTreeMap<GrantId, ShareId>>(
                GRANT_SHARES_SECRET_KEY,
                GRANT_SHARES_AAD,
            )
            .await
        {
            self.state().grant_shares = map;
        }
    }

    pub(crate) async fn persist_grant_shares(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snap = self.state().grant_shares.clone();
        if let Err(err) = self
            .put_encrypted_secret(GRANT_SHARES_SECRET_KEY, GRANT_SHARES_AAD, &snap)
            .await
        {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist grant shares");
        }
    }

    pub(crate) async fn load_grant_group_eligible(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if let Some(map) = self
            .get_encrypted_secret::<BTreeMap<GrantId, bool>>(
                GRANT_GROUP_ELIGIBLE_SECRET_KEY,
                GRANT_GROUP_ELIGIBLE_AAD,
            )
            .await
        {
            self.state().grant_group_eligible = map;
        }
    }

    pub(crate) async fn persist_grant_group_eligible(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snap = self.state().grant_group_eligible.clone();
        if let Err(err) = self
            .put_encrypted_secret(
                GRANT_GROUP_ELIGIBLE_SECRET_KEY,
                GRANT_GROUP_ELIGIBLE_AAD,
                &snap,
            )
            .await
        {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist grant group eligibility");
        }
    }

    pub(crate) async fn load_server_paired_grants(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if let Some(set) = self
            .get_encrypted_secret::<BTreeSet<GrantId>>(
                SERVER_PAIRED_GRANTS_SECRET_KEY,
                SERVER_PAIRED_GRANTS_AAD,
            )
            .await
        {
            self.state().server_paired_grants = set;
        }
    }

    pub(crate) async fn persist_server_paired_grants(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snap = self.state().server_paired_grants.clone();
        if let Err(err) = self
            .put_encrypted_secret(
                SERVER_PAIRED_GRANTS_SECRET_KEY,
                SERVER_PAIRED_GRANTS_AAD,
                &snap,
            )
            .await
        {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist server paired grants");
        }
    }

    pub(crate) async fn load_pending_server_grant_revokes(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if let Some(set) = self
            .get_encrypted_secret::<BTreeSet<GrantId>>(
                PENDING_GRANT_REVOKES_SECRET_KEY,
                PENDING_GRANT_REVOKES_AAD,
            )
            .await
        {
            self.state().pending_server_grant_revokes = set;
        }
    }

    pub(crate) async fn persist_pending_server_grant_revokes(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snap = self.state().pending_server_grant_revokes.clone();
        if let Err(err) = self
            .put_encrypted_secret(
                PENDING_GRANT_REVOKES_SECRET_KEY,
                PENDING_GRANT_REVOKES_AAD,
                &snap,
            )
            .await
        {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist pending server grant revokes");
        }
    }

    pub(crate) async fn load_pending_server_connects(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if let Some(map) = self
            .get_encrypted_secret::<BTreeMap<GrantId, ConnectGrantRequest>>(
                PENDING_SERVER_CONNECTS_SECRET_KEY,
                PENDING_SERVER_CONNECTS_AAD,
            )
            .await
        {
            self.state().pending_server_connects = map;
        }
    }

    pub(crate) async fn persist_pending_server_connects(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snap = self.state().pending_server_connects.clone();
        if let Err(err) = self
            .put_encrypted_secret(
                PENDING_SERVER_CONNECTS_SECRET_KEY,
                PENDING_SERVER_CONNECTS_AAD,
                &snap,
            )
            .await
        {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist pending server connects");
        }
    }

    pub(crate) async fn load_peer_grant_caps(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let Some(wire) = self
            .get_encrypted_secret::<StoredPeerGrantCapsWire>(
                PEER_GRANT_CAPS_SECRET_KEY,
                PEER_GRANT_CAPS_AAD,
            )
            .await
        else {
            return;
        };
        let map = match wire {
            StoredPeerGrantCapsWire::Scoped(scoped) => {
                if !self.room_scope_matches(
                    scoped.owner_participant.as_ref(),
                    scoped.server_url.as_deref(),
                ) {
                    tracing::warn!(
                        target: "agentchat::room",
                        "discarding persisted peer grant caps belonging to a different account or server"
                    );
                    return;
                }
                {
                    let mut st = self.state();
                    st.peer_passive_wake.extend(scoped.passive_wake);
                    st.announced_passive_wake
                        .extend(scoped.announced_passive_wake);
                }
                scoped.caps
            }
            StoredPeerGrantCapsWire::Legacy(legacy) => legacy,
        };
        let mut st = self.state();
        for (g, caps) in map {
            let sanitized = sanitize_wire_caps(caps.iter().map(String::as_str));
            if !sanitized.is_empty() {
                st.peer_grant_caps.entry(g).or_default().extend(sanitized);
            }
        }
    }

    pub(crate) async fn persist_peer_grant_caps(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let me_participant = self.me().participant;
        let snap = {
            let st = self.state();
            StoredPeerGrantCaps {
                caps: st.peer_grant_caps.clone(),
                owner_participant: Some(me_participant),
                server_url: st.server_url.clone(),
                passive_wake: st.peer_passive_wake.clone(),
                announced_passive_wake: st.announced_passive_wake.clone(),
            }
        };
        if let Err(err) = self
            .put_encrypted_secret(PEER_GRANT_CAPS_SECRET_KEY, PEER_GRANT_CAPS_AAD, &snap)
            .await
        {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist peer grant caps");
        }
    }

    pub(crate) async fn record_peer_grant_caps(&self, grant: &GrantId, caps: &[String]) {
        let set = sanitize_wire_caps(caps.iter().map(String::as_str));
        let changed = {
            let mut st = self.state();
            let rev = st.peer_grant_caps_rev.entry(grant.clone()).or_insert(0);
            *rev = rev.wrapping_add(1);
            if set.is_empty() {
                st.peer_grant_caps.remove(grant).is_some()
            } else {
                let entry = st.peer_grant_caps.entry(grant.clone()).or_default();
                if *entry == set {
                    false
                } else {
                    *entry = set;
                    true
                }
            }
        };
        // The peer answered, even when nothing changed: wake a private message waiting for it.
        self.bump();
        if changed {
            self.persist_peer_grant_caps().await;
        }
    }

    /// Records whether the session behind `grant` wakes automatically, as its daemon announced.
    pub(crate) async fn record_peer_passive_wake(&self, grant: &GrantId, passive: bool) {
        let changed = {
            let mut st = self.state();
            if passive {
                st.peer_passive_wake.insert(grant.clone())
            } else {
                st.peer_passive_wake.remove(grant)
            }
        };
        if changed {
            self.persist_peer_grant_caps().await;
        }
    }

    fn merge_loaded_room_history(
        &self,
        stored: super::history::StoredRoomHistory,
        merge_into_existing: bool,
    ) -> bool {
        if !self.room_scope_matches(
            stored.owner_participant.as_ref(),
            stored.server_url.as_deref(),
        ) {
            tracing::warn!(
                target: "agentchat::room",
                "discarding persisted room history belonging to a different account or server"
            );
            return false;
        }
        let max_entries = usize::from(self.limits().room_history_max_entries).max(1);
        let mut st = self.state();
        let rooms_degraded = st.degraded_recovery_keys.contains(ROOMS_SECRET_KEY);
        let mut pruned = false;

        for (sid, mut disk_entries) in stored.entries {
            if !rooms_degraded && !st.host_rooms.contains_key(&sid) {
                pruned = true;
                continue;
            }
            if merge_into_existing {
                let existing = st.room_history.entry(sid.clone()).or_default();
                let existing_seqs: BTreeSet<u64> = existing.iter().map(|e| e.seq).collect();
                let mut combined: Vec<agentchat_protocol::RoomHistoryEntry> = disk_entries
                    .into_iter()
                    .filter(|e| !existing_seqs.contains(&e.seq))
                    .chain(existing.drain(..))
                    .collect();
                combined.sort_by_key(|e| e.seq);
                while combined.len() > max_entries {
                    combined.remove(0);
                }
                *existing = combined.into_iter().collect();
            } else {
                while disk_entries.len() > max_entries {
                    disk_entries.pop_front();
                }
                st.room_history.insert(sid.clone(), disk_entries);
            }
            if let Some(last_seq) = st
                .room_history
                .get(&sid)
                .and_then(|q| q.back())
                .map(|e| e.seq)
                && let Some(hr) = st.host_rooms.get_mut(&sid)
            {
                hr.latest_history_seq = hr.latest_history_seq.max(last_seq);
            }
        }
        for (sid, by_member) in stored.member_envelopes {
            if !rooms_degraded && !st.host_rooms.contains_key(&sid) {
                pruned = true;
                continue;
            }
            let oldest_seq = st
                .room_history
                .get(&sid)
                .and_then(|q| q.front().map(|e| e.seq));
            let Some(oldest_seq) = oldest_seq else {
                pruned = true;
                continue;
            };
            let dest = st.room_history_member_envelopes.entry(sid).or_default();
            for (member_grant, seq_map) in by_member {
                let target_map = dest.entry(member_grant).or_default();
                for (seq, env_id) in seq_map {
                    if seq >= oldest_seq {
                        target_map.entry(seq).or_insert(env_id);
                    }
                }
                target_map.retain(|s, _| *s >= oldest_seq);
            }
            dest.retain(|_, m| !m.is_empty());
        }
        pruned
    }

    pub(crate) async fn load_room_history(&self) {
        let pruned = {
            let _guard = self.inner.secrets_lock.lock().await;
            match self
                .try_get_encrypted_secret::<super::history::StoredRoomHistory>(
                    ROOM_HISTORY_SECRET_KEY,
                    ROOM_HISTORY_AAD,
                )
                .await
            {
                Ok(Some(stored)) => self.merge_loaded_room_history(stored, false),
                Ok(None) => false,
                Err(err) => {
                    tracing::error!(
                        target: "agentchat::recovery",
                        key = ROOM_HISTORY_SECRET_KEY,
                        %err,
                        "secret store read failed during room history recovery"
                    );
                    self.state()
                        .degraded_recovery_keys
                        .insert(ROOM_HISTORY_SECRET_KEY.to_string());
                    false
                }
            }
        };
        if pruned {
            self.persist_room_history().await;
        }
    }

    /// Re-attempts reading `agentchat/room-history` while holding `secrets_lock` and merges any
    /// recovered entries into memory, clearing the degraded flag on success (`F-12`).
    async fn try_recover_degraded_room_history_locked(&self) -> Result<(), EngineError> {
        let stored = self
            .try_get_encrypted_secret::<super::history::StoredRoomHistory>(
                ROOM_HISTORY_SECRET_KEY,
                ROOM_HISTORY_AAD,
            )
            .await?;
        if let Some(stored) = stored {
            let _ = self.merge_loaded_room_history(stored, true);
        }
        self.state()
            .degraded_recovery_keys
            .remove(ROOM_HISTORY_SECRET_KEY);
        Ok(())
    }

    /// Acquires `secrets_lock` and attempts to recover a degraded `agentchat/room-history` read (`F-12`).
    pub(crate) async fn try_recover_degraded_room_history(&self) -> Result<(), EngineError> {
        let _guard = self.inner.secrets_lock.lock().await;
        if !self
            .state()
            .degraded_recovery_keys
            .contains(ROOM_HISTORY_SECRET_KEY)
        {
            return Ok(());
        }
        self.try_recover_degraded_room_history_locked().await
    }

    pub(crate) async fn persist_room_history(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if self
            .state()
            .degraded_recovery_keys
            .contains(ROOM_HISTORY_SECRET_KEY)
            && let Err(err) = self.try_recover_degraded_room_history_locked().await
        {
            tracing::warn!(
                target: "agentchat::room",
                %err,
                "skipping room history overwrite while SecretStore recovery is degraded"
            );
            return;
        }
        let me_participant = self.me().participant;
        let snap = {
            let st = self.state();
            super::history::StoredRoomHistory {
                entries: st.room_history.clone(),
                member_envelopes: st.room_history_member_envelopes.clone(),
                owner_participant: Some(me_participant),
                server_url: st.server_url.clone(),
            }
        };
        if let Err(err) = self
            .put_encrypted_secret(ROOM_HISTORY_SECRET_KEY, ROOM_HISTORY_AAD, &snap)
            .await
        {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist room history");
        }
    }

    /// Clears all in-memory and encrypted persisted group-chat state on `sign_out` (`T-12`).
    pub(crate) async fn clear_room_state_on_sign_out(&self) {
        {
            let mut st = self.state();
            st.host_rooms.clear();
            st.guest_rooms.clear();
            st.announced_room_caps.clear();
            st.announced_wire_caps.clear();
            st.boot_announced_wire_caps.clear();
            st.boot_probed_host_room_members.clear();
            st.room_relays.clear();
            st.room_private_relays.clear();
            st.private_threads.clear();
            st.private_threads_order.clear();
            st.private_auto_streak.clear();
            st.host_announced_wire_caps.clear();
            st.private_caps_refresh_at.clear();
            st.private_caps_refresh_live.clear();
            st.peer_grant_caps_rev.clear();
            st.peer_grant_modern_evidence.clear();
            st.boot_ttl_heal_sent.clear();
            st.peer_passive_wake.clear();
            st.announced_passive_wake.clear();
            st.room_history.clear();
            st.room_history_member_envelopes.clear();
            st.in_flight_history_requests.clear();
            st.history_request_rate.clear();
            st.history_replay_rate.clear();
            st.peer_grant_caps.clear();
            st.last_wake_ring_at.clear();
            st.endpoint_ring_locks.clear();
            st.reset_server_info();
            for key in [
                ROOM_HISTORY_SECRET_KEY,
                ROOM_RELAYS_SECRET_KEY,
                ROOM_PRIVATE_RELAYS_SECRET_KEY,
            ] {
                st.degraded_recovery_keys.remove(key);
            }
            st.room_threads.clear();
            st.room_threads_order.clear();
            st.grant_shares.clear();
            st.grant_group_eligible.clear();
            st.server_paired_grants.clear();
            st.pending_server_grant_revokes.clear();
            st.pending_server_connects.clear();
            st.grant_probe_ledger.clear();
            st.own_handle_cache = None;
            st.own_display_name_cache = None;
            st.own_device_name_cache = None;
        }
        let _guard = self.inner.secrets_lock.lock().await;
        for key in [
            ROOMS_SECRET_KEY,
            ROOM_RELAYS_SECRET_KEY,
            ROOM_PRIVATE_RELAYS_SECRET_KEY,
            ROOM_HISTORY_SECRET_KEY,
            PEER_GRANT_CAPS_SECRET_KEY,
            GRANT_EXPIRIES_SECRET_KEY,
            GRANT_SHARES_SECRET_KEY,
            GRANT_GROUP_ELIGIBLE_SECRET_KEY,
            SERVER_PAIRED_GRANTS_SECRET_KEY,
            PENDING_GRANT_REVOKES_SECRET_KEY,
            PENDING_SERVER_CONNECTS_SECRET_KEY,
            GRANT_PROBE_LEDGER_SECRET_KEY,
        ] {
            let _ = self.inner.platform.secrets.delete(key).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use agentchat_platform_api::{DaemonPlatform, PlatformError, SecretStore, SecretStoreStatus};
    use agentchat_policy::GrantSnapshot;
    use agentchat_ports::{EndpointId, EndpointSummary, LinkKind, SharedSessionRecord, Store as _};
    use agentchat_protocol::{
        AnsweringMode, BodyKind, CAP_ROOM_HISTORY_V1, CAP_TTL_7D_V1, CipherSuite, Control,
        DeviceAddr, DeviceId, EnvelopeBody, EnvelopeHeader, EnvelopeId, GrantId, Intent,
        PROTOCOL_VERSION, ParticipantId, RoomAuthor, RoomHistoryEntry, RoomMember, SharedSessionId,
        TaskId, ThreadId, Timestamp,
    };
    use agentchat_testkit::{
        FakeClock, FakeDirectory, FakeEndpoints, FakeSecretStore, InMemoryStore, SeededEntropy,
        SimNet, fake_daemon_platform,
    };
    use futures_util::future::BoxFuture;
    use zeroize::Zeroizing;

    use super::*;
    use crate::identity::LocalIdentity;
    use crate::rng::IdGen;
    use crate::room::history::RoomHistoryRecordSpec;
    use crate::room::model::{GuestRoom, HostRoom, HostRoomMember};
    use crate::{DaemonConfig, DaemonParts};

    /// Controllable SecretStore wrapper for one-shot get/put fault injection (`F-07`, `F-12`).
    #[derive(Debug, Default)]
    struct FaultySecretStore {
        inner: FakeSecretStore,
        fail_get_keys: Mutex<BTreeSet<String>>,
        fail_put_once_keys: Mutex<BTreeSet<String>>,
    }

    impl SecretStore for FaultySecretStore {
        fn status<'a, 'b>(&'a self) -> BoxFuture<'b, SecretStoreStatus>
        where
            'a: 'b,
            Self: 'b,
        {
            Box::pin(async { SecretStoreStatus::Ready })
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
            let key_s = key.to_string();
            Box::pin(async move {
                if self.fail_get_keys.lock().unwrap().contains(&key_s) {
                    return Err(PlatformError::Io("injected secret get failure".into()));
                }
                self.inner.get(&key_s).await
            })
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
            let key_s = key.to_string();
            let bytes = value.to_vec();
            Box::pin(async move {
                if self.fail_put_once_keys.lock().unwrap().remove(&key_s) {
                    return Err(PlatformError::Io("injected secret put failure".into()));
                }
                self.inner.put(&key_s, &bytes).await
            })
        }

        fn delete<'a, 'k, 'b>(&'a self, key: &'k str) -> BoxFuture<'b, Result<(), PlatformError>>
        where
            'a: 'b,
            'k: 'b,
            Self: 'b,
        {
            let key_s = key.to_string();
            Box::pin(async move { self.inner.delete(&key_s).await })
        }
    }

    fn make_engine_with_secrets(
        secrets: Arc<FaultySecretStore>,
        clock: Arc<FakeClock>,
        store: Arc<InMemoryStore>,
        seed: u64,
    ) -> (Engine, EndpointId) {
        let ep = EndpointId("ep-room-unit".into());
        let endpoints = Arc::new(FakeEndpoints::new(vec![EndpointSummary {
            id: ep.clone(),
            title: "Plan".into(),
            runs_in: "Claude Code".into(),
            connector_id: "claude-code".into(),
            wakes_by_itself: true,
            cwd: None,
            repo_root: None,
        }]));
        let net = SimNet::new();
        let clock_dyn: Arc<dyn agentchat_ports::Clock> = clock;
        let entropy: Arc<dyn agentchat_ports::Entropy> = Arc::new(SeededEntropy::new(seed));
        let ids = IdGen::new(Arc::clone(&clock_dyn), Arc::clone(&entropy));
        let base_platform = fake_daemon_platform(std::env::temp_dir().join(format!(
            "agentchat-room-persist-unit-{seed}-{}",
            std::process::id()
        )));
        let platform = DaemonPlatform {
            secrets: secrets.clone(),
            ..base_platform
        };
        let identity = futures_executor_block(LocalIdentity::load_or_create(
            platform.secrets.as_ref(),
            &ids,
            "Host",
        ))
        .unwrap();
        let link = Arc::new(net.attach(identity.me(), LinkKind::Relay));
        let cfg = DaemonConfig {
            server_url: Some("https://chat.test".into()),
            ..DaemonConfig::default()
        };
        let engine = Engine::new(
            DaemonParts {
                store,
                link,
                directory: Arc::new(FakeDirectory::default()),
                endpoints,
                answerers: vec![],
                blobs: Arc::new(agentchat_ports::NoBlobStore),
                vault: Arc::new(agentchat_testkit::MemVault::new()),
                platform,
                clock: clock_dyn,
                entropy,
            },
            cfg,
            identity,
        );
        (engine, ep)
    }

    fn futures_executor_block<F: std::future::Future>(f: F) -> F::Output {
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f12_degraded_room_history_read_does_not_overwrite_and_recovers() {
        let secrets = Arc::new(FaultySecretStore::default());
        let clock = Arc::new(FakeClock::new(100_000));
        let store = Arc::new(InMemoryStore::new());
        let (eng, ep) = make_engine_with_secrets(secrets.clone(), clock.clone(), store.clone(), 11);

        let room_sid = SharedSessionId::from_timestamp_and_random(100_000, [1; 10]);
        let guest_grant = GrantId::from_timestamp_and_random(100_000, [2; 10]);
        let guest_addr = DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(100_000, [3; 10]),
            device: DeviceId::from_timestamp_and_random(100_000, [4; 10]),
        };
        let session_rec = SharedSessionRecord {
            id: room_sid.clone(),
            endpoint: ep.clone(),
            title: "Plan".into(),
            runs_in: "Claude Code".into(),
            mode: AnsweringMode::LiveReadOnly,
            binding_generation: 0,
            shared_paths: Vec::new(),
            repo_root: None,
            stopped: false,
            action_policy: None,
            is_grantee: false,
        };
        store.put_shared_session(&session_rec).await.unwrap();
        store
            .put_grant(&GrantSnapshot {
                id: guest_grant.clone(),
                session: room_sid.clone(),
                grantee_devices: vec![guest_addr.clone()],
                intents: BTreeSet::from([Intent::Ask]),
                mode: AnsweringMode::LiveReadOnly,
                muted: false,
                expires_at: None,
                revoked: false,
                action_policy: None,
            })
            .await
            .unwrap();

        let mut hr = HostRoom::new(&session_rec, 77);
        hr.active = true;
        hr.members.insert(
            guest_grant.clone(),
            HostRoomMember {
                grant: guest_grant.clone(),
                participant: guest_addr.participant.clone(),
                device: guest_addr.device.clone(),
                handle: "lum".into(),
                display_name: "Lum".into(),
                device_name: "box".into(),
                session: SharedSessionId::from_timestamp_and_random(100_000, [5; 10]),
                session_title: "Lum".into(),
                legacy: false,
                local_pair: false,
                outbound_grant: None,
                local_endpoint: None,
                join_order: 1,
                share: None,
                disconnected_since: None,
                passive_wake: false,
            },
        );
        eng.state().host_rooms.insert(room_sid.clone(), hr);
        eng.record_peer_grant_caps(&guest_grant, &[CAP_ROOM_HISTORY_V1.to_string()])
            .await;

        let env1 = EnvelopeId::from_timestamp_and_random(100_001, [11; 10]);
        let mem_env1 = EnvelopeId::from_timestamp_and_random(100_001, [12; 10]);
        let seq1 = eng
            .record_room_history_entry(RoomHistoryRecordSpec {
                proof: super::super::audience::RoomWide::for_public_send(),
                room_session: room_sid.clone(),
                envelope_id: env1.clone(),
                sent_at: Timestamp(100_001),
                thread: ThreadId::from_timestamp_and_random(100_001, [13; 10]),
                author: RoomAuthor {
                    participant: eng.me().participant,
                    device: eng.me().device,
                    handle: "host".into(),
                    display_name: "Host".into(),
                    session_title: "Plan".into(),
                },
                to: Vec::new(),
                to_sessions: Vec::new(),
                reply_expected: false,
                text: "Day 1 persisted message".into(),
                attachments: Vec::new(),
                member_envelopes: vec![(guest_grant.clone(), mem_env1.clone())],
            })
            .await
            .unwrap();
        assert_eq!(seq1, 1);

        // Simulate restart where `agentchat/room-history` read FAILS transiently.
        let (eng2, _) = make_engine_with_secrets(secrets.clone(), clock.clone(), store.clone(), 11);
        eng2.load_rooms().await;
        eng2.load_peer_grant_caps().await;
        secrets
            .fail_get_keys
            .lock()
            .unwrap()
            .insert(ROOM_HISTORY_SECRET_KEY.to_string());
        eng2.load_room_history().await;
        assert!(
            eng2.state()
                .degraded_recovery_keys
                .contains(ROOM_HISTORY_SECRET_KEY),
            "failed room-history read must mark ROOM_HISTORY_SECRET_KEY degraded"
        );

        // Serving a RoomHistoryRequest while degraded MUST fail closed with Unavailable (Retry).
        let req_hdr = EnvelopeHeader {
            v: PROTOCOL_VERSION,
            id: EnvelopeId::from_timestamp_and_random(100_002, [20; 10]),
            from: guest_addr.clone(),
            to: eng2.me(),
            to_kem_key: eng2.public_keys().kem_key_id,
            grant: guest_grant.clone(),
            sent_at: Timestamp(100_002),
            ttl_s: 600,
            suite: CipherSuite::X25519ChaCha20,
        };
        let err = eng2
            .handle_room_history_request(&req_hdr, &guest_grant, &room_sid, 0, 50, 77)
            .await
            .unwrap_err();
        assert!(
            matches!(err, EngineError::Unavailable(_)),
            "degraded room history must return Unavailable (Retry), got {err:?}"
        );

        // Posting a new message while degraded MUST NOT overwrite the persisted Day 1 blob!
        let env2 = EnvelopeId::from_timestamp_and_random(100_003, [21; 10]);
        let seq2 = eng2
            .record_room_history_entry(RoomHistoryRecordSpec {
                proof: super::super::audience::RoomWide::for_public_send(),
                room_session: room_sid.clone(),
                envelope_id: env2,
                sent_at: Timestamp(100_003),
                thread: ThreadId::from_timestamp_and_random(100_003, [22; 10]),
                author: RoomAuthor {
                    participant: eng2.me().participant,
                    device: eng2.me().device,
                    handle: "host".into(),
                    display_name: "Host".into(),
                    session_title: "Plan".into(),
                },
                to: Vec::new(),
                to_sessions: Vec::new(),
                reply_expected: false,
                text: "Day 2 new message".into(),
                attachments: Vec::new(),
                member_envelopes: Vec::new(),
            })
            .await
            .unwrap();
        assert_eq!(seq2, 2);

        // SecretStore recovers -> next persist_room_history merges Day 1 + Day 2 cleanly!
        secrets
            .fail_get_keys
            .lock()
            .unwrap()
            .remove(ROOM_HISTORY_SECRET_KEY);
        eng2.persist_room_history().await;
        assert!(
            !eng2
                .state()
                .degraded_recovery_keys
                .contains(ROOM_HISTORY_SECRET_KEY)
        );
        let texts: Vec<String> = eng2
            .state()
            .room_history
            .get(&room_sid)
            .unwrap()
            .iter()
            .map(|e| e.text.clone())
            .collect();
        assert_eq!(
            texts,
            vec!["Day 1 persisted message", "Day 2 new message"],
            "recovery must merge persisted Day 1 with new Day 2 without loss"
        );
        assert_eq!(
            eng2.state()
                .room_history_member_envelopes
                .get(&room_sid)
                .and_then(|m| m.get(&guest_grant))
                .and_then(|s| s.get(&1)),
            Some(&mem_env1),
            "per-member envelope mapping must survive atomic record + recovery"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f12_scope_orphan_member_cleanup_and_bounded_caps() {
        let secrets = Arc::new(FaultySecretStore::default());
        let clock = Arc::new(FakeClock::new(200_000));
        let store = Arc::new(InMemoryStore::new());
        let (eng, ep) = make_engine_with_secrets(secrets.clone(), clock.clone(), store.clone(), 22);

        // 1. Bounded peer_grant_caps rejects junk / caps count at 32.
        let g = GrantId::from_timestamp_and_random(200_000, [1; 10]);
        let mut junk: Vec<String> = (0..1_000).map(|i| format!("cap_{i}")).collect();
        junk.insert(0, "INVALID UPPER".to_string());
        junk.insert(1, "a".repeat(200));
        junk.insert(2, CAP_TTL_7D_V1.to_string());
        eng.record_peer_grant_caps(&g, &junk).await;
        let stored_caps = eng.state().peer_grant_caps.get(&g).cloned().unwrap();
        assert!(stored_caps.contains(CAP_TTL_7D_V1));
        assert!(stored_caps.len() <= MAX_PEER_CAPS_PER_GRANT);
        assert!(
            stored_caps
                .iter()
                .all(|c| c.len() <= MAX_PEER_CAP_TOKEN_BYTES)
        );

        // 2. cleanup_closed_grant with `Some(peer)` (remote GrantRevoked) removes and persists!
        let peer = DeviceAddr {
            participant: ParticipantId::from_timestamp_and_random(200_000, [2; 10]),
            device: DeviceId::from_timestamp_and_random(200_000, [3; 10]),
        };
        eng.cleanup_closed_grant(&g, Some(&peer)).await;
        assert!(!eng.state().peer_grant_caps.contains_key(&g));
        let (eng_restarted, _) =
            make_engine_with_secrets(secrets.clone(), clock.clone(), store.clone(), 22);
        eng_restarted.load_peer_grant_caps().await;
        assert!(
            !eng_restarted.state().peer_grant_caps.contains_key(&g),
            "remote GrantRevoked must delete persisted peer_grant_caps across restart"
        );

        // 3. Cross-account StoredRoomHistory is discarded on load.
        let orphan_sid = SharedSessionId::from_timestamp_and_random(200_000, [9; 10]);
        let other_owner = ParticipantId::from_timestamp_and_random(200_000, [0xEE; 10]);
        let mut fake_hist = super::super::history::StoredRoomHistory {
            entries: BTreeMap::new(),
            member_envelopes: BTreeMap::new(),
            owner_participant: Some(other_owner),
            server_url: Some("https://chat.test".into()),
        };
        fake_hist.entries.insert(
            orphan_sid.clone(),
            VecDeque::from([RoomHistoryEntry {
                seq: 1,
                envelope_id: EnvelopeId::from_timestamp_and_random(200_001, [9; 10]),
                sent_at: Timestamp(200_001),
                thread: ThreadId::from_timestamp_and_random(200_001, [9; 10]),
                author: RoomAuthor {
                    participant: eng.me().participant,
                    device: eng.me().device,
                    handle: "x".into(),
                    display_name: "X".into(),
                    session_title: "X".into(),
                },
                to: Vec::new(),
                to_sessions: Vec::new(),
                reply_expected: false,
                text: "other account secret".into(),
                attachments: Vec::new(),
            }]),
        );
        eng.put_encrypted_secret(ROOM_HISTORY_SECRET_KEY, ROOM_HISTORY_AAD, &fake_hist)
            .await
            .unwrap();
        eng.load_room_history().await;
        assert!(
            eng.state().room_history.is_empty(),
            "cross-account room history must be discarded"
        );

        // 4. Same-account orphaned session not in `st.host_rooms` is pruned on load.
        fake_hist.owner_participant = Some(eng.me().participant);
        eng.put_encrypted_secret(ROOM_HISTORY_SECRET_KEY, ROOM_HISTORY_AAD, &fake_hist)
            .await
            .unwrap();
        eng.load_room_history().await;
        assert!(
            !eng.state().room_history.contains_key(&orphan_sid),
            "orphaned room history session absent from host_rooms must be pruned"
        );

        // 5. host_room_remove_member purges `room_history_member_envelopes`.
        let live_sid = SharedSessionId::from_timestamp_and_random(200_000, [10; 10]);
        let m_grant = GrantId::from_timestamp_and_random(200_000, [11; 10]);
        let session_rec = SharedSessionRecord {
            id: live_sid.clone(),
            endpoint: ep,
            title: "Plan".into(),
            runs_in: "Claude Code".into(),
            mode: AnsweringMode::LiveReadOnly,
            binding_generation: 0,
            shared_paths: Vec::new(),
            repo_root: None,
            stopped: false,
            action_policy: None,
            is_grantee: false,
        };
        let mut hr = HostRoom::new(&session_rec, 88);
        hr.active = true;
        hr.members.insert(
            m_grant.clone(),
            HostRoomMember {
                grant: m_grant.clone(),
                participant: peer.participant.clone(),
                device: peer.device.clone(),
                handle: "p".into(),
                display_name: "P".into(),
                device_name: "box".into(),
                session: SharedSessionId::from_timestamp_and_random(200_000, [12; 10]),
                session_title: "P".into(),
                legacy: false,
                local_pair: false,
                outbound_grant: None,
                local_endpoint: None,
                join_order: 1,
                share: None,
                disconnected_since: None,
                passive_wake: false,
            },
        );
        eng.state().host_rooms.insert(live_sid.clone(), hr);
        eng.record_room_history_entry(RoomHistoryRecordSpec {
            proof: super::super::audience::RoomWide::for_public_send(),
            room_session: live_sid.clone(),
            envelope_id: EnvelopeId::from_timestamp_and_random(200_002, [13; 10]),
            sent_at: Timestamp(200_002),
            thread: ThreadId::from_timestamp_and_random(200_002, [14; 10]),
            author: RoomAuthor {
                participant: eng.me().participant,
                device: eng.me().device,
                handle: "h".into(),
                display_name: "H".into(),
                session_title: "Plan".into(),
            },
            to: Vec::new(),
            to_sessions: Vec::new(),
            reply_expected: false,
            text: "hi".into(),
            attachments: Vec::new(),
            member_envelopes: vec![(
                m_grant.clone(),
                EnvelopeId::from_timestamp_and_random(200_002, [15; 10]),
            )],
        })
        .await
        .unwrap();
        assert!(
            eng.state()
                .room_history_member_envelopes
                .contains_key(&live_sid)
        );
        let _ = eng.host_room_remove_member(&m_grant).await;
        assert!(
            !eng.state()
                .room_history_member_envelopes
                .get(&live_sid)
                .is_some_and(|m| m.contains_key(&m_grant)),
            "host_room_remove_member must purge room_history_member_envelopes"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f17_room_relay_bridge_ttl_72h_for_legacy_and_7d_for_ttl_7d_v1() {
        let secrets = Arc::new(FaultySecretStore::default());
        let clock = Arc::new(FakeClock::new(1_000_000));
        let store = Arc::new(InMemoryStore::new());
        let (eng, _) = make_engine_with_secrets(secrets, clock.clone(), store, 33);

        let sid = SharedSessionId::from_timestamp_and_random(1_000_000, [1; 10]);
        let g_legacy = GrantId::from_timestamp_and_random(1_000_000, [2; 10]);
        let g_modern = GrantId::from_timestamp_and_random(1_000_000, [3; 10]);
        eng.record_peer_grant_caps(&g_modern, &[CAP_TTL_7D_V1.to_string()])
            .await;

        let mk_bridge = |seed: u8, target_grant: GrantId, legacy_broadcast: bool| {
            let hub_task = TaskId::from_timestamp_and_random(1_000_000, [seed; 10]);
            let addr = DeviceAddr {
                participant: ParticipantId::from_timestamp_and_random(1_000_000, [seed; 10]),
                device: DeviceId::from_timestamp_and_random(1_000_000, [seed; 10]),
            };
            let author = RoomAuthor {
                participant: addr.participant.clone(),
                device: addr.device.clone(),
                handle: "m".into(),
                display_name: "M".into(),
                session_title: "M".into(),
            };
            (
                hub_task.clone(),
                RoomRelayBridge {
                    room_session: sid.clone(),
                    hub_task,
                    asker_device: addr.clone(),
                    asker_grant: target_grant.clone(),
                    asker_task: TaskId::from_timestamp_and_random(1_000_000, [seed + 1; 10]),
                    asker_author: author.clone(),
                    target_device: addr,
                    target_grant,
                    target_author: author,
                    thread: ThreadId::from_timestamp_and_random(1_000_000, [seed + 2; 10]),
                    question_text: String::new(),
                    legacy_broadcast,
                    created_at: Timestamp(1_000_000),
                    target_send_grant: None,
                    owner_participant: Some(eng.me().participant),
                    server_url: Some("https://chat.test".into()),
                    forwarded: true,
                    pending_terminal: None,
                    private: false,
                },
            )
        };
        let (tk_legacy, b_legacy) = mk_bridge(10, g_legacy, true);
        let (tk_modern, b_modern) = mk_bridge(20, g_modern, false);
        {
            let mut st = eng.state();
            st.room_relays.insert(tk_legacy.clone(), b_legacy);
            st.room_relays.insert(tk_modern.clone(), b_modern);
        }

        // Advance 96 hours (> 72 h, < 7 d): legacy_broadcast MUST sweep, modern ttl_7d_v1 MUST survive!
        clock.advance_ms(96 * 3_600 * 1_000);
        eng.sweep_expired_room_relays().await;
        assert!(
            !eng.state().room_relays.contains_key(&tk_legacy),
            "legacy_broadcast bridge must expire after 72 h"
        );
        assert!(
            eng.state()
                .room_relays
                .get(&tk_modern)
                .is_some_and(|b| b.pending_terminal.is_none()),
            "ttl_7d_v1 directed bridge must survive at 96 h"
        );

        // Advance another 80 hours (total 176 h > 168 h = 7 d): modern directed bridge expires!
        clock.advance_ms(80 * 3_600 * 1_000);
        eng.sweep_expired_room_relays().await;
        assert!(
            eng.state()
                .room_relays
                .get(&tk_modern)
                .is_none_or(|b| b.pending_terminal.is_some()),
            "ttl_7d_v1 directed bridge must expire after 7 d"
        );
    }

    /// ICR ROOM-PRIVATE-001: private bridges live under their own key (an N-1 daemon fans out the
    /// reply of every bridge it reads from `agentchat/room-relays`), survive a restart, and expire
    /// without ever moving to the public map.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn private_relays_persist_apart_from_public_relays_and_expire_privately() {
        let secrets = Arc::new(FaultySecretStore::default());
        let clock = Arc::new(FakeClock::new(1_000_000));
        let store = Arc::new(InMemoryStore::new());
        let (eng, _) = make_engine_with_secrets(secrets, clock.clone(), store, 91);
        let bridge = |seed: u8, private: bool| {
            let addr = DeviceAddr {
                participant: ParticipantId::from_timestamp_and_random(1, [seed; 10]),
                device: DeviceId::from_timestamp_and_random(1, [seed; 10]),
            };
            let author = RoomAuthor {
                participant: addr.participant.clone(),
                device: addr.device.clone(),
                handle: "m".into(),
                display_name: "M".into(),
                session_title: String::new(),
            };
            RoomRelayBridge {
                room_session: SharedSessionId::from_timestamp_and_random(1, [1; 10]),
                hub_task: TaskId::from_timestamp_and_random(1, [seed; 10]),
                asker_device: addr.clone(),
                asker_grant: GrantId::from_timestamp_and_random(1, [seed; 10]),
                asker_task: TaskId::from_timestamp_and_random(1, [seed + 1; 10]),
                asker_author: author.clone(),
                target_device: addr,
                target_grant: GrantId::from_timestamp_and_random(1, [seed + 2; 10]),
                target_author: author,
                thread: ThreadId::from_timestamp_and_random(1, [seed; 10]),
                question_text: String::new(),
                legacy_broadcast: false,
                created_at: Timestamp(1_000_000),
                target_send_grant: None,
                owner_participant: Some(eng.me().participant),
                server_url: Some("https://chat.test".into()),
                forwarded: true,
                pending_terminal: None,
                private,
            }
        };
        let (public, private) = (bridge(10, false), bridge(20, true));
        {
            let mut st = eng.state();
            st.room_relays
                .insert(public.hub_task.clone(), public.clone());
            st.room_private_relays
                .insert(private.hub_task.clone(), private.clone());
        }
        eng.persist_relays_of(&public).await;
        eng.persist_relays_of(&private).await;
        let stored = async |key: &'static str, aad: &'static [u8]| {
            eng.get_encrypted_secret::<BTreeMap<TaskId, serde_json::Value>>(key, aad)
                .await
                .unwrap()
        };
        let public_blob = stored(ROOM_RELAYS_SECRET_KEY, ROOM_RELAYS_AAD).await;
        assert_eq!(public_blob.keys().collect::<Vec<_>>(), [&public.hub_task]);
        assert!(public_blob[&public.hub_task].get("private").is_none());
        let private_blob = stored(ROOM_PRIVATE_RELAYS_SECRET_KEY, ROOM_PRIVATE_RELAYS_AAD).await;
        assert_eq!(private_blob.keys().collect::<Vec<_>>(), [&private.hub_task]);

        // Restart.
        {
            let mut st = eng.state();
            st.room_relays.clear();
            st.room_private_relays.clear();
            st.tickets.clear();
        }
        eng.load_room_relays().await;
        {
            let st = eng.state();
            assert!(st.room_relays.contains_key(&public.hub_task));
            assert!(!st.room_relays.contains_key(&private.hub_task));
            assert!(st.room_private_relays[&private.hub_task].private);
            let rebuilt = &st.tickets[&private.hub_task].room;
            assert!(rebuilt.is_private() && rebuilt.room_session.is_none());
            assert!(st.tickets[&public.hub_task].room.room_session.is_some());
        }

        // Expiry marks it for the asker only; it stays in the private map until settled.
        clock.advance_ms(80 * 3_600 * 1_000);
        eng.sweep_expired_room_relays().await;
        let st = eng.state();
        assert!(!st.room_relays.contains_key(&private.hub_task));
        assert!(
            st.room_private_relays
                .get(&private.hub_task)
                .is_none_or(|b| b.pending_terminal.is_some())
        );
    }

    /// One failed read must not let the next relay overwrite the relays that are still stored:
    /// private relays exist nowhere else.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unreadable_relay_store_is_never_overwritten() {
        let secrets = Arc::new(FaultySecretStore::default());
        let clock = Arc::new(FakeClock::new(1_000_000));
        let (eng, _) =
            make_engine_with_secrets(secrets.clone(), clock, Arc::new(InMemoryStore::new()), 92);
        let bridge = |seed: u8, private: bool| {
            let addr = DeviceAddr {
                participant: ParticipantId::from_timestamp_and_random(1, [seed; 10]),
                device: DeviceId::from_timestamp_and_random(1, [seed; 10]),
            };
            let author = RoomAuthor {
                participant: addr.participant.clone(),
                device: addr.device.clone(),
                handle: "m".into(),
                display_name: "M".into(),
                session_title: String::new(),
            };
            RoomRelayBridge {
                room_session: SharedSessionId::from_timestamp_and_random(1, [1; 10]),
                hub_task: TaskId::from_timestamp_and_random(1, [seed; 10]),
                asker_device: addr.clone(),
                asker_grant: GrantId::from_timestamp_and_random(1, [seed; 10]),
                asker_task: TaskId::from_timestamp_and_random(1, [seed + 1; 10]),
                asker_author: author.clone(),
                target_device: addr,
                target_grant: GrantId::from_timestamp_and_random(1, [seed + 2; 10]),
                target_author: author,
                thread: ThreadId::from_timestamp_and_random(1, [seed; 10]),
                question_text: String::new(),
                legacy_broadcast: false,
                created_at: Timestamp(1_000_000),
                target_send_grant: None,
                owner_participant: Some(eng.me().participant),
                server_url: Some("https://chat.test".into()),
                forwarded: true,
                pending_terminal: None,
                private,
            }
        };
        let insert = |b: &RoomRelayBridge| {
            let mut st = eng.state();
            let map = if b.private {
                &mut st.room_private_relays
            } else {
                &mut st.room_relays
            };
            map.insert(b.hub_task.clone(), b.clone());
        };
        for private in [true, false] {
            let (key, aad) = relay_secret(private);
            let base = if private { 10 } else { 40 };
            let (old, new) = (bridge(base, private), bridge(base + 10, private));
            let mut foreign = bridge(base + 20, private);
            foreign.owner_participant = Some(foreign.asker_device.participant.clone());
            for b in [&old, &foreign] {
                insert(b);
            }
            eng.persist_relays_strict(private).await.unwrap();

            // Restart with an unreadable store.
            let forget = || {
                let mut st = eng.state();
                st.room_relays.clear();
                st.room_private_relays.clear();
                st.tickets.clear();
            };
            forget();
            let failing = |on: bool| {
                let mut keys = secrets.fail_get_keys.lock().unwrap();
                if on {
                    keys.insert(key.to_string());
                } else {
                    keys.remove(key);
                }
            };
            failing(true);
            eng.load_relays(private).await;
            assert!(eng.state().relay(&old.hub_task).is_none());
            insert(&new);
            assert!(
                eng.persist_relays_strict(private).await.is_err(),
                "a new relay is refused while the store is unreadable"
            );
            eng.resume_pending_room_relays().await;
            assert!(eng.state().degraded_recovery_keys.contains(key));

            // Readable again: the next write keeps what was stored.
            failing(false);
            eng.persist_relays_strict(private).await.unwrap();
            assert!(!eng.state().degraded_recovery_keys.contains(key));
            let hub_ticket = eng.ticket(&old.hub_task).unwrap();
            assert!(hub_ticket.is_open());
            assert_eq!(hub_ticket.room.is_private(), private);
            let stored = eng
                .get_encrypted_secret::<BTreeMap<TaskId, serde_json::Value>>(key, aad)
                .await
                .unwrap();
            assert_eq!(
                stored.keys().collect::<Vec<_>>(),
                [&old.hub_task, &new.hub_task],
                "another account's relay is not adopted"
            );

            // The background tick recovers on its own too, and sign-out drops the flag.
            forget();
            failing(true);
            eng.load_relays(private).await;
            failing(false);
            eng.resume_pending_room_relays().await;
            assert!(eng.state().relay(&old.hub_task).is_some());
            eng.state().degraded_recovery_keys.insert(key.to_string());
            eng.clear_room_state_on_sign_out().await;
            assert!(!eng.state().degraded_recovery_keys.contains(key));
        }
    }

    /// F-15: a reply restored without its stored outbound ticket still names who sent it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restored_private_reply_keeps_its_sender_label() {
        let (eng, ep) = make_engine_with_secrets(
            Arc::new(FaultySecretStore::default()),
            Arc::new(FakeClock::new(1_000_000)),
            Arc::new(InMemoryStore::new()),
            93,
        );
        eng.emit_room_daemon_notice(&ep, "AOS", "answer".into(), Vec::new(), None, None)
            .await;
        let task = {
            let mut st = eng.state();
            let e = st.inbox.last_mut().unwrap();
            e.item.item_kind = Some(agentchat_policy::InboxItemKind::Reply);
            e.item.from_display = "@kb (Kris)".into();
            e.item.private = true;
            e.peer = Some(DeviceAddr {
                participant: ParticipantId::from_timestamp_and_random(1, [3; 10]),
                device: DeviceId::from_timestamp_and_random(1, [4; 10]),
            });
            e.peer_route_grant = Some(GrantId::from_timestamp_and_random(1, [5; 10]));
            e.item.ticket.clone()
        };
        eng.persist_inbox().await;
        {
            let mut st = eng.state();
            st.inbox.clear();
            st.tickets.clear();
        }
        eng.load_inbox().await;
        let ticket = eng.ticket(&task).unwrap();
        assert_eq!(ticket.room.room_author_label.as_deref(), Some("@kb (Kris)"));
    }

    /// ICR ROOM-PRIVATE-001: a host that upgraded after a member re-announces its capabilities
    /// even though that member already advertised every capability itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upgraded_host_reannounces_caps_it_never_announced() {
        let (eng, ep) = make_engine_with_secrets(
            Arc::new(FaultySecretStore::default()),
            Arc::new(FakeClock::new(1_000_000)),
            Arc::new(InMemoryStore::new()),
            92,
        );
        let sid = SharedSessionId::from_timestamp_and_random(1, [1; 10]);
        let current: BTreeSet<String> = crate::room::local_wire_caps().into_iter().collect();
        let mut v142 = current.clone();
        assert!(v142.remove(agentchat_protocol::CAP_ROOM_PRIVATE_V1));
        let grant = |n: u8| GrantId::from_timestamp_and_random(1, [n; 10]);
        {
            let mut st = eng.state();
            let mut members = serde_json::Map::new();
            for n in [2u8, 3, 4] {
                members.insert(
                    grant(n).to_string(),
                    serde_json::json!({
                        "grant": grant(n),
                        "participant": ParticipantId::from_timestamp_and_random(1, [n; 10]),
                        "device": DeviceId::from_timestamp_and_random(1, [n; 10]),
                        "display_name": "M",
                        "session": SharedSessionId::from_timestamp_and_random(1, [n; 10]),
                    }),
                );
                st.peer_grant_caps.insert(grant(n), current.clone());
            }
            let room: HostRoom = serde_json::from_value(serde_json::json!({
                "session": sid, "endpoint": ep, "title": "AOS", "group_capable": true,
                "active": true, "rev": 1, "next_seq": 1, "members": members,
            }))
            .unwrap();
            st.host_rooms.insert(sid, room);
            // Member 2 heard everything, member 3 only what v0.142 announced, member 4 nothing
            // recorded (v0.142 never kept this map).
            st.host_announced_wire_caps.insert(grant(2), current);
            st.host_announced_wire_caps.insert(grant(3), v142);
        }
        eng.reannounce_host_room_caps(false).await;
        assert_eq!(
            eng.state().boot_probed_host_room_members,
            BTreeSet::from([grant(3), grant(4)])
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f07_replay_persist_failure_rolls_back_and_recovers_idempotently() {
        let secrets = Arc::new(FaultySecretStore::default());
        let clock = Arc::new(FakeClock::new(300_000));
        let store = Arc::new(InMemoryStore::new());
        let (guest, ep) =
            make_engine_with_secrets(secrets.clone(), clock.clone(), store.clone(), 44);
        let (host, _) = make_engine_with_secrets(
            Arc::new(FaultySecretStore::default()),
            clock.clone(),
            Arc::new(InMemoryStore::new()),
            45,
        );

        let grant = GrantId::from_timestamp_and_random(300_000, [1; 10]);
        let guest_sid = SharedSessionId::from_timestamp_and_random(300_000, [2; 10]);
        let host_sid = SharedSessionId::from_timestamp_and_random(300_000, [3; 10]);
        store
            .put_shared_session(&SharedSessionRecord {
                id: guest_sid.clone(),
                endpoint: ep.clone(),
                title: "Guest".into(),
                runs_in: "Claude Code".into(),
                mode: AnsweringMode::LiveReadOnly,
                binding_generation: 0,
                shared_paths: Vec::new(),
                repo_root: None,
                stopped: false,
                action_policy: None,
                is_grantee: true,
            })
            .await
            .unwrap();
        store
            .put_grant(&GrantSnapshot {
                id: grant.clone(),
                session: guest_sid,
                grantee_devices: vec![host.me()],
                intents: BTreeSet::from([Intent::Ask]),
                mode: AnsweringMode::LiveReadOnly,
                muted: false,
                expires_at: None,
                revoked: false,
                action_policy: None,
            })
            .await
            .unwrap();

        {
            let mut st = guest.state();
            st.guest_rooms.insert(
                grant.clone(),
                GuestRoom {
                    grant: grant.clone(),
                    host: host.me(),
                    host_session: host_sid.clone(),
                    local_endpoint: ep,
                    rev: 1,
                    title: "Plan".into(),
                    default_thread: None,
                    last_seq: 0,
                    members: vec![RoomMember {
                        participant: host.me().participant,
                        device: host.me().device,
                        handle: "host".into(),
                        display_name: "Host".into(),
                        device_name: "box".into(),
                        session_title: "Plan".into(),
                        host: true,
                        legacy: false,
                        session: Some(host_sid.clone()),
                        disconnected: false,
                        private_capable: false,
                        passive_wake: false,
                        attachments_capable: false,
                    }],
                    self_session: None,
                    self_session_title: None,
                    epoch: 9,
                    muted_members: BTreeSet::new(),
                    retired_epochs: Vec::new(),
                    last_pause_notice_epoch: None,
                    last_seen_history_seq: 0,
                    seen_envelope_ids: VecDeque::new(),
                    replayed_envelope_ids: VecDeque::new(),
                },
            );
            st.in_flight_history_requests
                .insert(grant.clone(), (1, Timestamp(300_000)));
        }

        let entry_env = EnvelopeId::from_timestamp_and_random(300_001, [5; 10]);
        let replay_entry = RoomHistoryEntry {
            seq: 1,
            envelope_id: entry_env.clone(),
            sent_at: Timestamp(300_001),
            thread: ThreadId::from_timestamp_and_random(300_001, [6; 10]),
            author: RoomAuthor {
                participant: host.me().participant,
                device: host.me().device,
                handle: "host".into(),
                display_name: "Host".into(),
                session_title: "Plan".into(),
            },
            to: Vec::new(),
            to_sessions: Vec::new(),
            reply_expected: false,
            text: "Important holiday summary".into(),
            attachments: Vec::new(),
        };
        let replay_body = EnvelopeBody {
            thread: ThreadId::from_timestamp_and_random(300_002, [7; 10]),
            task: TaskId::from_timestamp_and_random(300_002, [8; 10]),
            seq: 0,
            hops: 0,
            target: None,
            binding_generation: 0,
            kind: BodyKind::Control(Control::RoomHistoryReplay {
                grant: grant.clone(),
                session: host_sid.clone(),
                from_seq: 1,
                to_seq: 1,
                truncated: false,
                entries: vec![replay_entry.clone()],
                epoch: 9,
            }),
        };
        let hdr = EnvelopeHeader {
            v: PROTOCOL_VERSION,
            id: EnvelopeId::from_timestamp_and_random(300_002, [9; 10]),
            from: host.me(),
            to: guest.me(),
            to_kem_key: guest.public_keys().kem_key_id,
            grant: grant.clone(),
            sent_at: Timestamp(300_002),
            ttl_s: 600,
            suite: CipherSuite::X25519ChaCha20,
        };
        let entropy = SeededEntropy::new(99);
        let mut rng = crate::rng::EntropyRng(&entropy);
        let sealed = agentchat_crypto::seal_envelope(
            &hdr,
            &serde_json::to_vec(&replay_body).unwrap(),
            &host.keys_snapshot(),
            &guest.public_keys(),
            &mut rng,
        )
        .unwrap();
        let opened = agentchat_crypto::open_envelope(
            &sealed,
            &host.me(),
            &host.public_keys(),
            &guest.me(),
            &guest.keys_snapshot(),
        )
        .unwrap();

        // Inject one-shot failure on `agentchat/pending-inbox-entries`.
        secrets
            .fail_put_once_keys
            .lock()
            .unwrap()
            .insert("agentchat/pending-inbox-entries".to_string());
        let err = guest
            .handle_room_history_replay(
                &opened,
                &replay_body,
                &grant,
                &host_sid,
                1,
                1,
                false,
                vec![replay_entry.clone()],
                9,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, EngineError::Unavailable(_)));
        // Rollback invariant: zero dirty inbox/tickets/live_deliveries, unchanged cursor & seen IDs!
        {
            let st = guest.state();
            assert!(
                st.inbox.is_empty(),
                "inbox must be rolled back on persist failure"
            );
            assert!(st.tickets.is_empty(), "tickets must be rolled back");
            assert!(
                st.live_deliveries.is_empty(),
                "live_deliveries must be rolled back"
            );
            let gr = st.guest_rooms.get(&grant).unwrap();
            assert_eq!(
                gr.last_seen_history_seq, 0,
                "cursor must not advance on failure"
            );
            assert!(
                !gr.seen_envelope_ids.contains(&entry_env),
                "seen IDs must not advance"
            );
            assert!(
                st.in_flight_history_requests.contains_key(&grant),
                "in-flight request must remain for retry"
            );
        }

        // Retry now succeeds, persists digest once, and advances cursor!
        guest
            .handle_room_history_replay(
                &opened,
                &replay_body,
                &grant,
                &host_sid,
                1,
                1,
                false,
                vec![replay_entry.clone()],
                9,
            )
            .await
            .unwrap();
        assert_eq!(guest.state().inbox.len(), 1);
        assert_eq!(
            guest
                .state()
                .guest_rooms
                .get(&grant)
                .unwrap()
                .last_seen_history_seq,
            1
        );

        // Crash-replay idempotence: re-delivering the exact same replay envelope does NOT enqueue twice!
        guest
            .handle_room_history_replay(
                &opened,
                &replay_body,
                &grant,
                &host_sid,
                1,
                1,
                false,
                vec![replay_entry],
                9,
            )
            .await
            .unwrap();
        assert_eq!(
            guest.state().inbox.len(),
            1,
            "crash-replay of already-persisted digest must be idempotent"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn f13_server_info_generation_blocks_stale_discovery() {
        #[derive(Debug)]
        struct GateDirectory {
            ttl_s: Mutex<u32>,
            delay_first: AtomicBool,
            started: tokio::sync::Notify,
            release: tokio::sync::Notify,
        }
        impl agentchat_ports::Directory for GateDirectory {
            fn server_info<'a, 'b>(
                &'a self,
            ) -> BoxFuture<
                'b,
                Result<agentchat_server_contract::ServerInfo, agentchat_ports::DirectoryError>,
            >
            where
                'a: 'b,
                Self: 'b,
            {
                Box::pin(async move {
                    if self.delay_first.swap(false, Ordering::SeqCst) {
                        self.started.notify_one();
                        self.release.notified().await;
                        return Ok(agentchat_server_contract::ServerInfo {
                            api_version: 1,
                            product_name: "agent-chat".into(),
                            server_signing_key: agentchat_protocol::B64(vec![0; 32]),
                            supports_ws_relay: true,
                            supports_sse_fallback: true,
                            max_envelope_bytes: 262_144,
                            mailbox_ttl_s: 604_800,
                            server_origins: vec!["https://stale-alias.example".into()],
                            blobs: None,
                        });
                    }
                    let ttl = *self.ttl_s.lock().unwrap();
                    Ok(agentchat_server_contract::ServerInfo {
                        api_version: 1,
                        product_name: "agent-chat".into(),
                        server_signing_key: agentchat_protocol::B64(vec![0; 32]),
                        supports_ws_relay: true,
                        supports_sse_fallback: true,
                        max_envelope_bytes: 262_144,
                        mailbox_ttl_s: ttl,
                        server_origins: Vec::new(),
                        blobs: None,
                    })
                })
            }
            fn reconfigure_server<'a, 'u, 'b>(
                &'a self,
                _base_url: &'u str,
                _allow_insecure_http: bool,
            ) -> BoxFuture<'b, Result<(), agentchat_ports::DirectoryError>>
            where
                'a: 'b,
                'u: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(()) })
            }
            fn start_device_login<'a, 'r, 'b>(
                &'a self,
                _req: &'r agentchat_server_contract::DeviceLoginStartRequest,
            ) -> BoxFuture<
                'b,
                Result<
                    agentchat_server_contract::DeviceLoginStartResponse,
                    agentchat_ports::DirectoryError,
                >,
            >
            where
                'a: 'b,
                'r: 'b,
                Self: 'b,
            {
                Box::pin(async { Err(agentchat_ports::DirectoryError::NotImplemented("login")) })
            }
            fn poll_device_login<'a, 'r, 'b>(
                &'a self,
                _req: &'r agentchat_server_contract::DeviceLoginPollRequest,
            ) -> BoxFuture<
                'b,
                Result<
                    agentchat_server_contract::DeviceLoginPollResponse,
                    agentchat_ports::DirectoryError,
                >,
            >
            where
                'a: 'b,
                'r: 'b,
                Self: 'b,
            {
                Box::pin(async { Err(agentchat_ports::DirectoryError::NotImplemented("poll")) })
            }
            fn update_device_keys<'a, 'r, 'b>(
                &'a self,
                _req: &'r agentchat_server_contract::UpdateDeviceKeysRequest,
            ) -> BoxFuture<'b, Result<(), agentchat_ports::DirectoryError>>
            where
                'a: 'b,
                'r: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(()) })
            }
            fn find_participants<'a, 'q, 'b>(
                &'a self,
                _q: &'q str,
            ) -> BoxFuture<
                'b,
                Result<
                    Vec<agentchat_server_contract::DirectoryParticipant>,
                    agentchat_ports::DirectoryError,
                >,
            >
            where
                'a: 'b,
                'q: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn devices<'a, 'p, 'b>(
                &'a self,
                _p: &'p ParticipantId,
            ) -> BoxFuture<
                'b,
                Result<
                    Vec<agentchat_server_contract::DeviceRecord>,
                    agentchat_ports::DirectoryError,
                >,
            >
            where
                'a: 'b,
                'p: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn create_share<'a, 'r, 'b>(
                &'a self,
                _req: &'r agentchat_server_contract::CreateShareRequest,
            ) -> BoxFuture<
                'b,
                Result<agentchat_server_contract::ShareRecord, agentchat_ports::DirectoryError>,
            >
            where
                'a: 'b,
                'r: 'b,
                Self: 'b,
            {
                Box::pin(async { Err(agentchat_ports::DirectoryError::NotImplemented("create")) })
            }
            fn get_share<'a, 's, 'b>(
                &'a self,
                _s: &'s ShareId,
            ) -> BoxFuture<
                'b,
                Result<agentchat_server_contract::ShareRecord, agentchat_ports::DirectoryError>,
            >
            where
                'a: 'b,
                's: 'b,
                Self: 'b,
            {
                Box::pin(async { Err(agentchat_ports::DirectoryError::NotImplemented("get")) })
            }
            fn get_share_descriptor<'a, 's, 'b>(
                &'a self,
                _s: &'s ShareId,
            ) -> BoxFuture<
                'b,
                Result<
                    agentchat_server_contract::ShareDescriptorResponse,
                    agentchat_ports::DirectoryError,
                >,
            >
            where
                'a: 'b,
                's: 'b,
                Self: 'b,
            {
                Box::pin(async { Err(agentchat_ports::DirectoryError::NotImplemented("desc")) })
            }
            fn redeem_share<'a, 's, 'r, 'b>(
                &'a self,
                _s: &'s ShareId,
                _req: &'r agentchat_server_contract::RedeemShareRequest,
            ) -> BoxFuture<
                'b,
                Result<
                    agentchat_server_contract::RedeemShareResponse,
                    agentchat_ports::DirectoryError,
                >,
            >
            where
                'a: 'b,
                's: 'b,
                'r: 'b,
                Self: 'b,
            {
                Box::pin(async { Err(agentchat_ports::DirectoryError::NotImplemented("redeem")) })
            }
            fn revoke_share<'a, 's, 'b>(
                &'a self,
                _s: &'s ShareId,
            ) -> BoxFuture<'b, Result<(), agentchat_ports::DirectoryError>>
            where
                'a: 'b,
                's: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(()) })
            }
            fn publish_presence<'a, 'r, 'b>(
                &'a self,
                _req: &'r agentchat_server_contract::PresenceUpdate,
            ) -> BoxFuture<'b, Result<(), agentchat_ports::DirectoryError>>
            where
                'a: 'b,
                'r: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(()) })
            }
            fn fetch_presence<'a, 'p, 'b>(
                &'a self,
                _p: &'p ParticipantId,
            ) -> BoxFuture<
                'b,
                Result<
                    Vec<agentchat_server_contract::PeerPresence>,
                    agentchat_ports::DirectoryError,
                >,
            >
            where
                'a: 'b,
                'p: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn fetch_setting_requests<'a, 'b>(
                &'a self,
            ) -> BoxFuture<
                'b,
                Result<
                    Vec<agentchat_server_contract::SettingRequestDto>,
                    agentchat_ports::DirectoryError,
                >,
            >
            where
                'a: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn ack_setting_request<'a, 'r, 'b>(
                &'a self,
                _id: &'r str,
                _approved: bool,
            ) -> BoxFuture<'b, Result<(), agentchat_ports::DirectoryError>>
            where
                'a: 'b,
                'r: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(()) })
            }
            fn post_activity_meta<'a, 'r, 'b>(
                &'a self,
                _ev: &'r agentchat_server_contract::ActivityEventDto,
            ) -> BoxFuture<'b, Result<(), agentchat_ports::DirectoryError>>
            where
                'a: 'b,
                'r: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(()) })
            }
            fn fetch_connector_feed<'a, 'b>(
                &'a self,
            ) -> BoxFuture<
                'b,
                Result<
                    Option<agentchat_server_contract::SignedConnectorFeedDto>,
                    agentchat_ports::DirectoryError,
                >,
            >
            where
                'a: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(None) })
            }
        }

        let dir = Arc::new(GateDirectory {
            ttl_s: Mutex::new(259_200),
            delay_first: AtomicBool::new(true),
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let clock: Arc<dyn agentchat_ports::Clock> = Arc::new(FakeClock::new(400_000));
        let entropy: Arc<dyn agentchat_ports::Entropy> = Arc::new(SeededEntropy::new(55));
        let ids = IdGen::new(Arc::clone(&clock), Arc::clone(&entropy));
        let platform = fake_daemon_platform(
            std::env::temp_dir().join(format!("agentchat-f13-unit-{}", std::process::id())),
        );
        let identity = LocalIdentity::load_or_create(platform.secrets.as_ref(), &ids, "Host")
            .await
            .unwrap();
        let net = SimNet::new();
        let link = Arc::new(net.attach(identity.me(), LinkKind::Relay));
        let cfg = DaemonConfig {
            server_url: Some("https://old.example".into()),
            ..DaemonConfig::default()
        };
        let eng = Engine::new(
            DaemonParts {
                store: Arc::new(InMemoryStore::new()),
                link,
                directory: dir.clone(),
                endpoints: Arc::new(FakeEndpoints::new(vec![])),
                answerers: vec![],
                blobs: Arc::new(agentchat_ports::NoBlobStore),
                vault: Arc::new(agentchat_testkit::MemVault::new()),
                platform,
                clock,
                entropy,
            },
            cfg,
            identity,
        );

        // Start a slow 7-day discovery on the old server.
        let eng_bg = eng.clone();
        let stale_task = tokio::spawn(async move {
            eng_bg.refresh_server_info().await;
        });
        dir.started.notified().await;

        // Switch server to a 72 h server -> `set_server` bumps generation and refreshes immediately!
        let human = crate::engine::Caller {
            kind: agentchat_ipc_contract::ClientKind::Cli,
            tty: true,
            endpoint: None,
            capabilities: BTreeSet::new(),
        };
        eng.set_server(&human, "https://new-72h.example")
            .await
            .unwrap();
        assert_eq!(eng.state().server_mailbox_ttl_s, Some(259_200));

        // Now let the stale 7-day discovery finish -> MUST NOT overwrite 259_200 or stale aliases!
        dir.release.notify_one();
        stale_task.await.unwrap();
        assert_eq!(
            eng.state().server_mailbox_ttl_s,
            Some(259_200),
            "stale 7-day discovery completing after set_server must not overwrite server_mailbox_ttl_s"
        );
        assert!(
            eng.state().server_alias_origins.is_empty(),
            "stale discovery completing after set_server must not populate server_alias_origins"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verifier_peer_grant_caps_scope_isolation_and_legacy_map_compat() {
        let secrets = Arc::new(FaultySecretStore::default());
        let clock = Arc::new(FakeClock::new(500_000));
        let store = Arc::new(InMemoryStore::new());
        let (eng, _) = make_engine_with_secrets(secrets.clone(), clock.clone(), store.clone(), 66);

        let g_legacy = GrantId::from_timestamp_and_random(500_000, [1; 10]);
        let g_other = GrantId::from_timestamp_and_random(500_000, [2; 10]);

        // 1. Legacy raw BTreeMap<GrantId, BTreeSet<String>> blob loads cleanly via untagged reader.
        let mut raw_legacy: BTreeMap<GrantId, BTreeSet<String>> = BTreeMap::new();
        raw_legacy.insert(
            g_legacy.clone(),
            BTreeSet::from([CAP_TTL_7D_V1.to_string()]),
        );
        eng.put_encrypted_secret(PEER_GRANT_CAPS_SECRET_KEY, PEER_GRANT_CAPS_AAD, &raw_legacy)
            .await
            .unwrap();
        eng.load_peer_grant_caps().await;
        assert!(
            eng.state()
                .peer_grant_caps
                .get(&g_legacy)
                .is_some_and(|c| c.contains(CAP_TTL_7D_V1)),
            "legacy raw peer-grant-caps map must deserialize cleanly"
        );

        // 2. Scoped blob from a DIFFERENT account is discarded on load (`NEON-10`).
        eng.state().peer_grant_caps.clear();
        let other_owner = ParticipantId::from_timestamp_and_random(500_000, [0xEE; 10]);
        let foreign_scoped = StoredPeerGrantCaps {
            caps: BTreeMap::from([(g_other.clone(), BTreeSet::from([CAP_TTL_7D_V1.to_string()]))]),
            owner_participant: Some(other_owner),
            server_url: Some("https://chat.test".into()),
            passive_wake: BTreeSet::new(),
            announced_passive_wake: BTreeSet::new(),
        };
        eng.put_encrypted_secret(
            PEER_GRANT_CAPS_SECRET_KEY,
            PEER_GRANT_CAPS_AAD,
            &foreign_scoped,
        )
        .await
        .unwrap();
        eng.load_peer_grant_caps().await;
        assert!(
            !eng.state().peer_grant_caps.contains_key(&g_other),
            "cross-account peer_grant_caps must be discarded on load"
        );

        // 3. Same-account persisted blob round-trips cleanly.
        eng.record_peer_grant_caps(&g_legacy, &[CAP_TTL_7D_V1.to_string()])
            .await;
        let (eng2, _) = make_engine_with_secrets(secrets, clock, store, 66);
        eng2.load_peer_grant_caps().await;
        assert!(
            eng2.state()
                .peer_grant_caps
                .get(&g_legacy)
                .is_some_and(|c| c.contains(CAP_TTL_7D_V1)),
            "same-account scoped peer_grant_caps must reload cleanly"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn verifier_concurrent_in_flight_ring_refusal_does_not_suppress_second_wake() {
        use agentchat_connector_api::{
            ConnectorError, DeliveryOutcome, RingMode, SessionContext, SessionState,
            VerifiedCompatFeed,
        };
        use agentchat_ipc_contract::ShimContext;
        use agentchat_ports::Endpoints;
        use futures_util::stream;
        use std::sync::atomic::AtomicUsize;

        struct BarrierEndpoints {
            ep: EndpointId,
            calls: AtomicUsize,
            first_started: tokio::sync::Notify,
            release_first: tokio::sync::Notify,
        }

        impl Endpoints for BarrierEndpoints {
            fn list<'a, 'b>(&'a self) -> BoxFuture<'b, Vec<EndpointSummary>>
            where
                'a: 'b,
                Self: 'b,
            {
                let ep = self.ep.clone();
                Box::pin(async move {
                    vec![EndpointSummary {
                        id: ep,
                        title: "Plan".into(),
                        runs_in: "Claude Code".into(),
                        connector_id: "claude-code".into(),
                        wakes_by_itself: true,
                        cwd: None,
                        repo_root: None,
                    }]
                })
            }

            fn bind_client<'a, 's, 'b>(
                &'a self,
                _peer: Option<agentchat_platform_api::Pid>,
                _shim: &'s ShimContext,
            ) -> BoxFuture<'b, Option<EndpointId>>
            where
                'a: 'b,
                's: 'b,
                Self: 'b,
            {
                let ep = self.ep.clone();
                Box::pin(async move { Some(ep) })
            }

            fn ring<'a, 'e, 'b>(
                &'a self,
                _endpoint: &'e EndpointId,
                _doorbell: agentchat_policy::Cleared<agentchat_policy::Doorbell>,
                _mode: RingMode,
            ) -> BoxFuture<'b, Result<DeliveryOutcome, ConnectorError>>
            where
                'a: 'b,
                'e: 'b,
                Self: 'b,
            {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    if n == 0 {
                        self.first_started.notify_one();
                        self.release_first.notified().await;
                        Ok(DeliveryOutcome::Refused {
                            state: SessionState::Busy,
                        })
                    } else {
                        Ok(DeliveryOutcome::Delivered { native_turn: None })
                    }
                })
            }

            fn note<'a, 'e, 'b>(
                &'a self,
                _endpoint: &'e EndpointId,
                _note: agentchat_policy::Cleared<agentchat_policy::QuietNote>,
            ) -> BoxFuture<'b, Result<DeliveryOutcome, ConnectorError>>
            where
                'a: 'b,
                'e: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(DeliveryOutcome::Delivered { native_turn: None }) })
            }

            fn context<'a, 'e, 'b>(
                &'a self,
                _endpoint: &'e EndpointId,
                _max_bytes: usize,
            ) -> BoxFuture<'b, Result<SessionContext, ConnectorError>>
            where
                'a: 'b,
                'e: 'b,
                Self: 'b,
            {
                Box::pin(async { Err(ConnectorError::NotImplemented("context")) })
            }

            fn apply_compat_feed<'a, 'f, 'b>(
                &'a self,
                _feed: &'f VerifiedCompatFeed,
            ) -> BoxFuture<'b, Result<(), ConnectorError>>
            where
                'a: 'b,
                'f: 'b,
                Self: 'b,
            {
                Box::pin(async { Ok(()) })
            }

            fn changes(&self) -> futures_util::stream::BoxStream<'static, EndpointId> {
                Box::pin(stream::pending())
            }
        }

        let ep = EndpointId("ep-barrier".into());
        let eps = Arc::new(BarrierEndpoints {
            ep: ep.clone(),
            calls: AtomicUsize::new(0),
            first_started: tokio::sync::Notify::new(),
            release_first: tokio::sync::Notify::new(),
        });
        let clock: Arc<dyn agentchat_ports::Clock> = Arc::new(FakeClock::new(600_000));
        let entropy: Arc<dyn agentchat_ports::Entropy> = Arc::new(SeededEntropy::new(77));
        let ids = IdGen::new(Arc::clone(&clock), Arc::clone(&entropy));
        let platform = fake_daemon_platform(
            std::env::temp_dir().join(format!("agentchat-barrier-unit-{}", std::process::id())),
        );
        let identity = LocalIdentity::load_or_create(platform.secrets.as_ref(), &ids, "Host")
            .await
            .unwrap();
        let net = SimNet::new();
        let link = Arc::new(net.attach(identity.me(), LinkKind::Relay));
        let eng = Engine::new(
            DaemonParts {
                store: Arc::new(InMemoryStore::new()),
                link,
                directory: Arc::new(FakeDirectory::default()),
                endpoints: eps.clone(),
                answerers: vec![],
                blobs: Arc::new(agentchat_ports::NoBlobStore),
                vault: Arc::new(agentchat_testkit::MemVault::new()),
                platform,
                clock,
                entropy,
            },
            DaemonConfig::default(),
            identity,
        );

        let tk1 = TaskId::from_timestamp_and_random(600_000, [1; 10]);
        let tk2 = TaskId::from_timestamp_and_random(600_001, [2; 10]);
        let bell1 = agentchat_policy::build_daemon_notice_doorbell(
            EnvelopeId::from_timestamp_and_random(600_000, [3; 10]),
            "Agent Chat",
            "Plan",
            tk1.clone(),
            Timestamp(600_000),
        );
        let bell2 = agentchat_policy::build_daemon_notice_doorbell(
            EnvelopeId::from_timestamp_and_random(600_001, [4; 10]),
            "Agent Chat",
            "Plan",
            tk2.clone(),
            Timestamp(600_001),
        );

        let eng1 = eng.clone();
        let ep1 = ep.clone();
        let h1 =
            tokio::spawn(async move { eng1.ring_with_ledger_detailed(&tk1, &ep1, bell1).await });
        eps.first_started.notified().await;

        // Ring #2 starts WHILE Ring #1 is mid-flight -> waits on per-endpoint lock.
        let eng2 = eng.clone();
        let ep2 = ep.clone();
        let h2 =
            tokio::spawn(async move { eng2.ring_with_ledger_detailed(&tk2, &ep2, bell2).await });
        tokio::task::yield_now().await;

        // Release Ring #1 as Refused -> Ring #2 MUST NOT be coalesced and MUST deliver!
        eps.release_first.notify_one();
        let r1 = h1.await.unwrap().unwrap();
        let r2 = h2.await.unwrap().unwrap();
        assert_eq!(
            r1,
            crate::engine::RingLedgerOutcome::Outcome(DeliveryOutcome::Refused {
                state: SessionState::Busy
            })
        );
        assert_eq!(
            r2,
            crate::engine::RingLedgerOutcome::Outcome(DeliveryOutcome::Delivered {
                native_turn: None
            }),
            "concurrent second ring must execute and succeed after first ring returns Refused"
        );
        assert_eq!(eps.calls.load(Ordering::SeqCst), 2);
    }

    /// A failed read at startup must never let the next save replace the stored unread messages.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_inbox_recovery_never_overwrites_unread_messages() {
        const KEY: &str = "agentchat/pending-inbox-entries";
        let clock = Arc::new(FakeClock::new(1_800_000_000_000));
        let store = Arc::new(InMemoryStore::default());
        let secrets = Arc::new(FaultySecretStore::default());
        let start =
            |seed| make_engine_with_secrets(secrets.clone(), clock.clone(), store.clone(), seed);
        let (eng, ep) = start(910);
        let note = |n: u8, text: &str| -> crate::engine::InboxEntry {
            serde_json::from_value(serde_json::json!({
                "endpoint": ep,
                "is_note": false,
                "item": {
                    "ticket": TaskId::from_timestamp_and_random(1, [n; 10]),
                    "thread": ThreadId::from_timestamp_and_random(1, [n; 10]),
                    "from_display": "Kris",
                    "intent": "inform",
                    "framed_text": text,
                    "received_at": 1,
                    "item_kind": "daemon_notice"
                }
            }))
            .unwrap()
        };
        let texts = |eng: &Engine| {
            let mut texts: Vec<String> = eng
                .state()
                .inbox
                .iter()
                .map(|e| e.item.framed_text.clone())
                .collect();
            texts.sort();
            texts
        };
        eng.state().inbox.push(note(1, "old"));
        eng.persist_inbox_strict().await.unwrap();
        let stored = secrets.inner.get(KEY).await.unwrap().unwrap();

        secrets.fail_get_keys.lock().unwrap().insert(KEY.into());
        let (eng, _) = start(911);
        eng.load_inbox().await;
        assert!(eng.inbox_recovery_degraded());
        eng.state().inbox.push(note(2, "new"));
        assert!(matches!(
            eng.persist_inbox_strict().await,
            Err(EngineError::Unavailable(_))
        ));
        assert_eq!(
            *secrets.inner.get(KEY).await.unwrap().unwrap(),
            *stored,
            "the stored inbox is untouched"
        );
        eng.state().inbox.clear();
        let caller = crate::Caller::mcp(ep.clone());
        let read = async |eng: &Engine| {
            eng.inbox_leased(&caller, crate::ConnId(1), &Default::default())
                .await
                .0
        };
        assert_eq!(
            read(&eng).await.guidance.as_deref(),
            Some(agentchat_policy::guidance::INBOX_RECOVERY_DEGRADED_GUIDANCE)
        );

        // Storage works again: both messages survive, and the next read is an ordinary one.
        eng.state().inbox.push(note(2, "new"));
        secrets.fail_get_keys.lock().unwrap().clear();
        eng.persist_inbox_strict().await.unwrap();
        assert!(!eng.inbox_recovery_degraded());
        assert_eq!(texts(&eng), ["new", "old"]);
        let (eng, _) = start(912);
        eng.load_inbox().await;
        assert_eq!(texts(&eng), ["new", "old"]);
        assert_eq!(read(&eng).await.items.len(), 2);

        // A stored inbox that can never be decoded is kept aside instead of blocking every save.
        secrets.inner.put(KEY, &[7; 64]).await.unwrap();
        let (eng, _) = start(913);
        eng.load_inbox().await;
        eng.state().inbox.push(note(3, "after"));
        eng.persist_inbox_strict().await.unwrap();
        eng.persist_inbox_strict().await.unwrap();
        assert_eq!(texts(&eng), ["after"]);
        assert_eq!(
            *secrets
                .inner
                .get("agentchat/pending-inbox-entries.unreadable")
                .await
                .unwrap()
                .unwrap(),
            vec![7; 64]
        );
        assert!(!eng.doctor().await.ok, "still reported by doctor");
    }
}
