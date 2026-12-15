//! Encrypted SecretStore persistence, startup pruning, TTL sweeping, and sign-out isolation
//! for group-chat rooms and relay bridges (`T-05`, `T-07`, `T-10`, `T-11`, `T-12`, `T-18`, `T-19`).

use std::collections::{BTreeMap, BTreeSet};

use agentchat_policy::PeerOrigin;
use agentchat_protocol::{
    BodyKind, Control, EnvelopeBody, GrantId, Intent, ParticipantId, ReasonCode, ShareId,
    SharedSessionId, TaskId, TaskState, Timestamp,
};
use agentchat_server_contract::ConnectGrantRequest;

use super::model::{
    MAX_LEGACY_BRIDGES_PER_MEMBER, MAX_LEGACY_BRIDGES_TOTAL, MAX_ROOM_THREADS, RoomRelayBridge,
    RoomTicketMeta, StoredRooms,
};
use super::{
    PEER_GRANT_CAPS_AAD, PEER_GRANT_CAPS_SECRET_KEY, ROOM_HISTORY_AAD, ROOM_HISTORY_SECRET_KEY,
    ROOM_RELAYS_AAD, ROOM_RELAYS_SECRET_KEY, ROOMS_AAD, ROOMS_SECRET_KEY,
};
use crate::engine::{Direction, Engine, EngineError, Ticket};
use crate::pipeline::outbound::SendOutcome;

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
const PENDING_SERVER_CONNECTS_AAD: &[u8] = b"agentchat/v1/pending-server-connects";

impl Engine {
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
                owner_participant: Some(me_participant),
                server_url: st.server_url.clone(),
                room_threads: st.room_threads.clone(),
            }
        };
        if let Err(err) = self
            .put_encrypted_secret(ROOMS_SECRET_KEY, ROOMS_AAD, &snapshot)
            .await
        {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist group rooms");
        }
    }

    pub(crate) async fn load_room_relays(&self) {
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret::<BTreeMap<TaskId, RoomRelayBridge>>(
                ROOM_RELAYS_SECRET_KEY,
                ROOM_RELAYS_AAD,
            )
            .await
        };
        let Some(loaded) = loaded else {
            return;
        };
        let now = self.now();
        let max_ttl_s = u64::from(self.limits().max_ttl_s);
        let me = self.me();
        let mut pruned = false;

        for (hub_task, mut bridge) in loaded {
            if !self.room_scope_matches(
                bridge.owner_participant.as_ref(),
                bridge.server_url.as_deref(),
            ) {
                pruned = true;
                continue;
            }
            // `T-08` (`AST-064`) & `T-24` (`AST-037`): Keep bridges with `pending_terminal`
            // intact so `resume_pending_room_relays` durably forwards their terminal status to
            // the asker before deleting them. Convert same-scope offline-expired non-legacy
            // bridges into `pending_terminal = Some((Rejected, Some(Expired)))` so askers are
            // notified instead of hanging forever!
            if bridge.pending_terminal.is_none() {
                if bridge.created_at.as_millis() > 0
                    && now > bridge.created_at.saturating_add_secs(max_ttl_s)
                {
                    if bridge.legacy_broadcast {
                        pruned = true;
                        continue;
                    }
                    bridge.pending_terminal =
                        Some((TaskState::Rejected, Some(ReasonCode::Expired)));
                    pruned = true;
                } else if let Ok(Some((state, _, _))) = self.inner.store.task_get(&hub_task).await
                    && matches!(
                        state,
                        TaskState::Completed
                            | TaskState::Rejected
                            | TaskState::Canceled
                            | TaskState::Failed
                    )
                {
                    pruned = true;
                    continue;
                }
            }
            // Never carry peer plaintext forward (`T-07`, `T-26`).
            bridge.question_text.clear();
            let mut st = self.state();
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
                    session: target_session,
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
                    room: RoomTicketMeta {
                        reply_optional: false,
                        room_session: Some(bridge.room_session.clone()),
                        room_host: Some(me.clone()),
                        room_author_label: None,
                        room_to_label: None,
                    },
                });
            st.room_relays.insert(hub_task, bridge);
        }
        if pruned {
            self.persist_room_relays().await;
        }
    }

    pub(crate) async fn persist_room_relays(&self) {
        if let Err(err) = self.persist_room_relays_strict().await {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist group room relays");
        }
    }

    pub(crate) async fn persist_room_relays_strict(&self) -> Result<(), EngineError> {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = self.state().room_relays.clone();
        self.put_encrypted_secret(ROOM_RELAYS_SECRET_KEY, ROOM_RELAYS_AAD, &snapshot)
            .await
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
        let pending: Vec<(TaskId, RoomRelayBridge, TaskState, Option<ReasonCode>)> = {
            let st = self.state();
            st.room_relays
                .iter()
                .filter_map(|(tk, b)| {
                    b.pending_terminal
                        .map(|(state, reason)| (tk.clone(), b.clone(), state, reason))
                })
                .collect()
        };
        if pending.is_empty() {
            return;
        }
        let mut removed_any = false;
        for (hub_task, bridge, state, reason) in pending {
            self.set_ticket_state(&hub_task, state, reason);
            let _ = self
                .inner
                .store
                .task_set(&hub_task, state, reason, None)
                .await;
            if bridge.legacy_broadcast {
                if self.state().room_relays.remove(&hub_task).is_some() {
                    removed_any = true;
                }
                continue;
            }
            let settled = self
                .forward_bridge_terminal_status(&bridge, state, reason)
                .await;
            if settled {
                if self.state().room_relays.remove(&hub_task).is_some() {
                    removed_any = true;
                }
                if state != TaskState::Completed {
                    self.settle_bystander_bridge_failure(&bridge).await;
                }
            }
        }
        if removed_any {
            self.persist_room_relays().await;
            self.bump();
        }
    }

    /// Sweeps expired `RoomRelayBridge`s (`> max_ttl_s`), failing their `hub_task` and notifying
    /// remote askers (`T-07`, `T-08` / `AST-064`). Called from `prune_terminal_tickets` / tick.
    pub(crate) async fn sweep_expired_room_relays(&self) {
        let now = self.now();
        let max_ttl_s = u64::from(self.limits().max_ttl_s);
        let mut legacy_expired: Vec<TaskId> = Vec::new();
        let mut marked_pending = false;
        {
            let mut st = self.state();
            let keys: Vec<TaskId> = st
                .room_relays
                .iter()
                .filter(|(_, b)| {
                    b.pending_terminal.is_none()
                        && b.created_at.as_millis() > 0
                        && now > b.created_at.saturating_add_secs(max_ttl_s)
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys {
                if let Some(b) = st.room_relays.get_mut(&k) {
                    if b.legacy_broadcast {
                        legacy_expired.push(k);
                    } else {
                        b.pending_terminal = Some((TaskState::Rejected, Some(ReasonCode::Expired)));
                        marked_pending = true;
                    }
                }
            }
            for k in &legacy_expired {
                st.room_relays.remove(k);
            }
        }
        if !legacy_expired.is_empty() || marked_pending {
            self.persist_room_relays().await;
        }
        for tk in legacy_expired {
            self.set_ticket_state(&tk, TaskState::Rejected, Some(ReasonCode::Expired));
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
            let stale = if self.state().revoked_received.contains(&grant) {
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
    }

    /// Startup `Control::SessionConnect` re-announcement with `caps: ["room_v1"]` for active
    /// paired received shares that do not yet have a `GuestRoom`, retrying until `SendOutcome::Sent`
    /// (`T-19`).
    pub(crate) async fn reannounce_room_caps(&self) {
        let me = self.me();
        let now = self.now();
        let (revoked, announced, guest_room_grants) = {
            let st = self.state();
            (
                st.revoked_received.clone(),
                st.announced_room_caps.clone(),
                st.guest_rooms.keys().cloned().collect::<BTreeSet<_>>(),
            )
        };
        let Ok(received) = self.inner.store.list_received_shares().await else {
            return;
        };
        let mut newly_announced = Vec::new();
        for record in received {
            let group_eligible = self
                .state()
                .grant_group_eligible
                .get(&record.grant)
                .copied();
            // Skip shares explicitly known to be non-group links (`T-01`).
            if group_eligible == Some(false) {
                continue;
            }
            // `T-35` (`AST-063`): Re-announce `CAP_ROOM_V1` for active received shares lacking a
            // `GuestRoom` whenever `SessionConnect` has not yet been confirmed `delivered_live`
            // (including prior `WillRetry` sends), while never spamming non-group 1:1 shares or
            // already-confirmed announcements.
            if record.owner == me
                || revoked.contains(&record.grant)
                || announced.contains(&record.grant)
                || guest_room_grants.contains(&record.grant)
                || self.is_received_share_expired(&record, now).await
            {
                continue;
            }
            let Ok(Some(local_grant)) = self.inner.store.grant(&record.grant).await else {
                continue;
            };
            if local_grant.revoked {
                continue;
            }
            let Ok(Some(local_session)) = self
                .inner
                .store
                .get_shared_session(&local_grant.session)
                .await
            else {
                continue;
            };
            // `T-24` (`AST-046`): Allow dual-role endpoints (hosting a share with
            // `is_grantee == false` while also holding a matching active `ReceivedShare`).
            if local_session.stopped {
                continue;
            }
            let Ok(Some(owner_pin)) = self.inner.store.get_pinned_device(&record.owner).await
            else {
                continue;
            };
            if owner_pin.revoked {
                continue;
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
                }),
            };
            if matches!(
                self.send_body(&record.owner, &record.grant, body, false)
                    .await,
                Ok(SendOutcome::Sent {
                    delivered_live: true,
                    ..
                })
            ) {
                newly_announced.push(record.grant);
            }
        }
        if !newly_announced.is_empty() {
            {
                let mut st = self.state();
                for g in newly_announced {
                    st.announced_room_caps.insert(g);
                }
            }
            self.persist_rooms().await;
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
        if let Some(map) = self
            .get_encrypted_secret::<BTreeMap<GrantId, BTreeSet<String>>>(
                PEER_GRANT_CAPS_SECRET_KEY,
                PEER_GRANT_CAPS_AAD,
            )
            .await
        {
            let mut st = self.state();
            for (g, caps) in map {
                st.peer_grant_caps.entry(g).or_default().extend(caps);
            }
        }
    }

    pub(crate) async fn persist_peer_grant_caps(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snap = self.state().peer_grant_caps.clone();
        if let Err(err) = self
            .put_encrypted_secret(PEER_GRANT_CAPS_SECRET_KEY, PEER_GRANT_CAPS_AAD, &snap)
            .await
        {
            tracing::warn!(target: "agentchat::room", %err, "failed to persist peer grant caps");
        }
    }

    pub(crate) async fn record_peer_grant_caps(&self, grant: &GrantId, caps: &[String]) {
        let changed = {
            let mut st = self.state();
            let set: BTreeSet<String> = caps.iter().cloned().collect();
            let entry = st.peer_grant_caps.entry(grant.clone()).or_default();
            if *entry == set {
                false
            } else {
                *entry = set;
                true
            }
        };
        if changed {
            self.persist_peer_grant_caps().await;
        }
    }

    pub(crate) async fn load_room_history(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if let Some(stored) = self
            .get_encrypted_secret::<super::history::StoredRoomHistory>(
                ROOM_HISTORY_SECRET_KEY,
                ROOM_HISTORY_AAD,
            )
            .await
        {
            let max_entries = usize::from(self.limits().room_history_max_entries).max(1);
            let mut st = self.state();
            for (sid, mut entries) in stored.entries {
                while entries.len() > max_entries {
                    entries.pop_front();
                }
                if let Some(last_seq) = entries.back().map(|e| e.seq)
                    && let Some(hr) = st.host_rooms.get_mut(&sid)
                {
                    hr.latest_history_seq = hr.latest_history_seq.max(last_seq);
                }
                st.room_history.insert(sid, entries);
            }
            st.room_history_member_envelopes = stored.member_envelopes;
        }
    }

    pub(crate) async fn persist_room_history(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snap = {
            let st = self.state();
            super::history::StoredRoomHistory {
                entries: st.room_history.clone(),
                member_envelopes: st.room_history_member_envelopes.clone(),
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
            st.room_relays.clear();
            st.room_history.clear();
            st.room_history_member_envelopes.clear();
            st.in_flight_history_requests.clear();
            st.peer_grant_caps.clear();
            st.last_wake_ring_at.clear();
            st.server_mailbox_ttl_s = None;
            st.room_threads.clear();
            st.room_threads_order.clear();
            st.grant_shares.clear();
            st.grant_group_eligible.clear();
            st.server_paired_grants.clear();
            st.pending_server_grant_revokes.clear();
            st.pending_server_connects.clear();
            st.own_handle_cache = None;
            st.own_display_name_cache = None;
            st.own_device_name_cache = None;
        }
        let _guard = self.inner.secrets_lock.lock().await;
        for key in [
            ROOMS_SECRET_KEY,
            ROOM_RELAYS_SECRET_KEY,
            ROOM_HISTORY_SECRET_KEY,
            PEER_GRANT_CAPS_SECRET_KEY,
            GRANT_EXPIRIES_SECRET_KEY,
            GRANT_SHARES_SECRET_KEY,
            GRANT_GROUP_ELIGIBLE_SECRET_KEY,
            SERVER_PAIRED_GRANTS_SECRET_KEY,
            PENDING_GRANT_REVOKES_SECRET_KEY,
            PENDING_SERVER_CONNECTS_SECRET_KEY,
        ] {
            let _ = self.inner.platform.secrets.delete(key).await;
        }
    }
}
