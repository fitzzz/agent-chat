//! Group-chat presence across accidental disconnects (ICR ROOM-PRESENCE-001).
//!
//! When a guest's local agent session stops without the person choosing to leave (a crash, a
//! harness restarting its MCP server, a Paseo/Herdr/T3 server restart, a closed window), the
//! guest daemon **parks** each remote group-chat membership bound to that endpoint instead of
//! closing it: the grant, received share, paired grantee session, and `GuestRoom` all stay, and
//! the host is told the member is disconnected (`Control::RoomPresence { connected: false }`,
//! sent only to hosts advertising `"room_presence_v1"`). The host keeps the member in the room,
//! shows them as disconnected (never as connected), and keeps fanning messages out to their
//! daemon so they queue for catch-up. When the session returns, on the same endpoint
//! (persistent host endpoints) or by reconnecting with the same link from a new endpoint, the
//! membership resumes, the host is told it is connected again, and missed history is requested.
//!
//! Explicit leaves (`close_session`, `agentchat close`, revocations) never park: they still
//! leave the group with the usual notice.

use std::collections::{BTreeMap, BTreeSet};

use agentchat_ipc_contract::ConnectResult;
use agentchat_policy::{PeerOrigin, SafeLabel};
use agentchat_ports::EndpointId;
use agentchat_protocol::{
    BodyKind, CAP_ROOM_PRESENCE_V1, Control, EnvelopeBody, EnvelopeHeader, GrantId, ShareId,
    SharedSessionId, TaskId, Timestamp,
};
use serde::{Deserialize, Serialize};

use super::roster_participant_labels;
use crate::engine::{Engine, EngineError};

/// Encrypted `SecretStore` key persisting parked guest memberships across daemon restarts.
pub const PARKED_MEMBERSHIPS_SECRET_KEY: &str = "agentchat/parked-room-memberships";
const PARKED_MEMBERSHIPS_AAD: &[u8] = b"agentchat/v1/parked-room-memberships";

/// One remote group-chat membership kept alive while its local agent session is down.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkedMembership {
    /// The endpoint whose session stopped; the membership resumes when it comes back.
    pub endpoint: EndpointId,
    pub since: Timestamp,
}

/// Room notice shown when members' sessions stop unexpectedly (host and guests use the same copy).
#[must_use]
pub(crate) fn disconnected_notice(who: &str, title: &SafeLabel) -> String {
    format!(
        "[agent-chat] {who} disconnected from \"{title}\" (their session stopped unexpectedly). \
         They stay in the group and catch up on missed messages when they reconnect."
    )
}

/// Room notice shown when disconnected members' sessions come back.
#[must_use]
pub(crate) fn reconnected_notice(who: &str, title: &SafeLabel) -> String {
    format!("[agent-chat] {who} reconnected to \"{title}\".")
}

impl Engine {
    /// Remote group-chat memberships (never same-PC local pairs) bound to `endpoint`.
    fn remote_group_grants_on(&self, endpoint: &EndpointId) -> Vec<GrantId> {
        let me = self.me();
        let st = self.state();
        st.guest_rooms
            .iter()
            .filter(|(grant, room)| {
                room.local_endpoint == *endpoint
                    && room.host != me
                    && !st.revoked_received.contains(*grant)
            })
            .map(|(grant, _)| grant.clone())
            .collect()
    }

    /// Guest side, on an unexpected session stop: parks every remote group-chat membership bound
    /// to `endpoint` and tells each newly parked room's host the member is disconnected.
    ///
    /// Returns every parked grant on `endpoint` (new and previously parked).
    pub(crate) async fn park_group_memberships(&self, endpoint: &EndpointId) -> BTreeSet<GrantId> {
        let grants = self.remote_group_grants_on(endpoint);
        if grants.is_empty() {
            return BTreeSet::new();
        }
        let now = self.now();
        let newly_parked: Vec<GrantId> = {
            let mut st = self.state();
            grants
                .iter()
                .filter(|grant| {
                    st.parked_memberships
                        .insert(
                            (*grant).clone(),
                            ParkedMembership {
                                endpoint: endpoint.clone(),
                                since: now,
                            },
                        )
                        .is_none()
                })
                .cloned()
                .collect()
        };
        if !newly_parked.is_empty() {
            self.persist_parked_memberships().await;
            for grant in &newly_parked {
                self.send_room_presence(grant, false).await;
            }
            tracing::info!(
                target: "agentchat::room",
                endpoint = %endpoint.0,
                parked = newly_parked.len(),
                "kept group chat membership(s) after the local session stopped"
            );
        }
        grants.into_iter().collect()
    }

    /// Resumes every remote group-chat membership parked on `endpoint` once that same endpoint is
    /// live again (called from [`Engine::resume_parked_endpoint_all`]).
    pub(crate) async fn resume_parked_group_memberships(&self, endpoint: &EndpointId) {
        let resumed: Vec<GrantId> = {
            let mut st = self.state();
            if !st
                .parked_memberships
                .values()
                .any(|p| p.endpoint == *endpoint)
            {
                return;
            }
            let grants: Vec<GrantId> = st
                .parked_memberships
                .iter()
                .filter(|(_, p)| p.endpoint == *endpoint)
                .map(|(g, _)| g.clone())
                .collect();
            for grant in &grants {
                st.parked_memberships.remove(grant);
            }
            st.disconnected_endpoints.remove(endpoint);
            grants
        };
        self.persist_parked_memberships().await;
        for grant in &resumed {
            self.send_room_presence(grant, true).await;
            self.reannounce_room_caps_for_grant(grant).await;
            self.maybe_request_room_history(grant, 0, true).await;
        }
        tracing::info!(
            target: "agentchat::room",
            endpoint = %endpoint.0,
            resumed = resumed.len(),
            "resumed group chat membership(s) after the local session came back"
        );
    }

    /// `connect` from a NEW endpoint with the link of a parked membership OR parked 1:1 received
    /// share: rebinds the existing connection (received share, paired session, room, queued
    /// messages) to `new_endpoint` instead of redeeming the link again or hitting an
    /// orphaned-grant collision. `None` when nothing is parked for `share`.
    pub(crate) async fn resume_parked_share(
        &self,
        share: &ShareId,
        new_endpoint: &EndpointId,
    ) -> Result<Option<ConnectResult>, EngineError> {
        let (parked_grants, parked_eps) = {
            let st = self.state();
            (st.parked_memberships.clone(), st.parked_endpoints.clone())
        };
        if parked_grants.is_empty() && parked_eps.is_empty() {
            return Ok(None);
        }
        let new_is_bot = crate::live::is_managed_bot_endpoint(new_endpoint);
        let received = self.inner.store.list_received_shares().await?;
        let revoked = self.state().revoked_received.clone();
        // Resolve the parked endpoint for a received share (either via `parked_memberships` for
        // remote group rooms, OR via `parked_endpoints` for parked 1:1 guest connections).
        let mut parked_owner_by_grant: BTreeMap<GrantId, EndpointId> = BTreeMap::new();
        for r in &received {
            if &r.share != share || revoked.contains(&r.grant) {
                continue;
            }
            if let Some(p) = parked_grants.get(&r.grant) {
                parked_owner_by_grant.insert(r.grant.clone(), p.endpoint.clone());
            } else if let Some(ep) = self.received_share_owner_endpoint(r).await
                && parked_eps.contains_key(&ep)
            {
                parked_owner_by_grant.insert(r.grant.clone(), ep);
            }
        }
        if parked_owner_by_grant.is_empty() {
            return Ok(None);
        }
        // `FIX-C11` (`OPUS-08`): Prefer an exact parked membership belonging to `new_endpoint`.
        // Otherwise, if `new_endpoint` ALREADY holds an active (unparked) membership for `share`,
        // return `Ok(None)` so it never hijacks a sibling session's parked grant!
        let exact_match = received.iter().find(|r| {
            &r.share == share
                && !revoked.contains(&r.grant)
                && parked_owner_by_grant
                    .get(&r.grant)
                    .is_some_and(|ep| ep == new_endpoint)
        });
        let mut record = if let Some(exact) = exact_match {
            exact.clone()
        } else {
            let mut caller_has_active_membership = false;
            for r in &received {
                if &r.share == share
                    && !revoked.contains(&r.grant)
                    && !parked_owner_by_grant.contains_key(&r.grant)
                    && self.received_share_owner_endpoint(r).await.as_ref() == Some(new_endpoint)
                {
                    caller_has_active_membership = true;
                    break;
                }
            }
            if caller_has_active_membership {
                return Ok(None);
            }
            let Some(found) = received.into_iter().find(|r| {
                if &r.share != share || revoked.contains(&r.grant) {
                    return false;
                }
                let Some(parked_ep) = parked_owner_by_grant.get(&r.grant) else {
                    return false;
                };
                // Managed bots on a shared container have distinct identities per slug: a new
                // bot joining the room MUST NOT hijack a parked sibling bot's membership.
                if new_is_bot || crate::live::is_managed_bot_endpoint(parked_ep) {
                    parked_ep == new_endpoint
                } else {
                    true
                }
            }) else {
                return Ok(None);
            };
            found
        };
        let grant = record.grant.clone();
        let is_group_parked = parked_grants.contains_key(&grant);
        let old_endpoint = parked_owner_by_grant[&grant].clone();
        let paired_session = match self.inner.store.grant(&grant).await {
            Ok(Some(g)) => Some(g.session),
            _ => None,
        };
        let mut inbox_moved = false;
        if old_endpoint != *new_endpoint {
            if let Some(sid) = &paired_session
                && let Ok(Some(mut paired)) = self.inner.store.get_shared_session(sid).await
                && paired.endpoint == old_endpoint
            {
                paired.endpoint = new_endpoint.clone();
                self.inner.store.put_shared_session(&paired).await?;
            }
            record.local_endpoint = Some(new_endpoint.clone());
            self.inner.store.put_received_share(&record).await?;
            let mut st = self.state();
            if let Some(room) = st.guest_rooms.get_mut(&grant) {
                room.local_endpoint = new_endpoint.clone();
            }
            // Messages that arrived while the session was down move with the membership/share.
            let room_key = st
                .guest_rooms
                .get(&grant)
                .map(|r| (r.host.clone(), r.host_session.clone()));
            for entry in &mut st.inbox {
                let same_room = room_key.as_ref().is_some_and(|(host, session)| {
                    entry
                        .room_ref()
                        .is_some_and(|(h, s)| h == Some(host) && s == session)
                });
                let same_1to1 = entry.peer_route_grant.as_ref() == Some(&grant)
                    || entry.session.as_ref() == Some(&record.session);
                if entry.endpoint.as_ref() == Some(&old_endpoint)
                    && (same_room
                        || same_1to1
                        || (paired_session.is_some() && entry.session == paired_session))
                {
                    entry.endpoint = Some(new_endpoint.clone());
                    inbox_moved = true;
                }
            }
            // So do the tickets behind them: only a ticket's own endpoint may `reply`, and answers
            // to questions asked before the restart must reach the new session. Other shares on
            // the old endpoint are matched by grant and stay where they are.
            for t in st.tickets.values_mut() {
                if t.grant == grant
                    && t.endpoint.as_ref() == Some(&old_endpoint)
                    && (t.is_open() || t.can_resume_inbound())
                {
                    t.endpoint = Some(new_endpoint.clone());
                }
            }
            let settled: BTreeSet<TaskId> = st
                .tickets
                .iter()
                .filter(|(_, t)| !(t.is_open() || t.can_resume_inbound()))
                .map(|(task, _)| task.clone())
                .collect();
            for (task, t) in &mut st.inbound_tickets {
                if t.grant == grant
                    && t.endpoint.as_ref() == Some(&old_endpoint)
                    && !settled.contains(task)
                {
                    t.endpoint = Some(new_endpoint.clone());
                }
            }
            for (task, t) in &mut st.outbound_tickets {
                if t.grant == grant
                    && t.endpoint.as_ref() == Some(&old_endpoint)
                    && !settled.contains(task)
                {
                    t.endpoint = Some(new_endpoint.clone());
                }
            }
            // Requests held for hook proof while the session was down follow it too.
            for entry in st.pending_hook_proof.values_mut() {
                if entry.endpoint == old_endpoint && paired_session.as_ref() == Some(&entry.session)
                {
                    entry.endpoint = new_endpoint.clone();
                }
            }
        }
        self.persist_rooms().await;
        self.persist_inbox().await;
        self.persist_inbound_tickets().await;
        self.persist_outbound_tickets().await;
        let _ = self.persist_pending_hook_proof().await;
        if self.guard_status(new_endpoint).admits_live() {
            self.replay_pending_hook_proof_for_endpoint(new_endpoint)
                .await;
        }
        {
            let mut st = self.state();
            st.parked_memberships.remove(&grant);
            st.parked_endpoints.remove(new_endpoint);
        }
        self.persist_parked_memberships().await;
        self.prune_parked_if_empty(&old_endpoint).await;
        if inbox_moved && self.guard_status(new_endpoint).admits_live() {
            self.ring_next_live(new_endpoint).await;
        }
        if is_group_parked {
            self.send_room_presence(&grant, true).await;
            // Skipped while parked. After the presence update, so the host announces the return once.
            self.reannounce_room_caps_for_grant(&grant).await;
            self.maybe_request_room_history(&grant, 0, true).await;
        }
        self.refresh_sessions_view().await;

        let peer_device = self.peer_device_label(&record.owner).await;
        let (group_title, members) = self.group_roster_for_grant(&grant).await;
        Ok(Some(ConnectResult {
            session: paired_session.unwrap_or_else(|| record.session.clone()),
            peer_session: record.session,
            peer_display: record.owner_display,
            peer_device,
            bidirectional: true,
            peer_source: PeerOrigin::Peer,
            guidance: None,
            group_private_messages: self.group_private_messages(&grant, group_title.as_ref()),
            group_title,
            members,
        }))
    }

    /// Guest side: tells the room host this membership's session is down or back. Strictly
    /// capability-gated: older hosts never receive `Control::RoomPresence`.
    pub(crate) async fn send_room_presence(&self, grant: &GrantId, connected: bool) {
        let spec = {
            let st = self.state();
            let host_supports = st
                .peer_grant_caps
                .get(grant)
                .is_some_and(|caps| caps.contains(CAP_ROOM_PRESENCE_V1));
            if !host_supports {
                return;
            }
            st.guest_rooms
                .get(grant)
                .map(|room| (room.host.clone(), room.host_session.clone()))
        };
        let Some((host, host_session)) = spec else {
            return;
        };
        let body = EnvelopeBody {
            thread: self.inner.ids.thread(),
            task: self.inner.ids.task(),
            seq: 0,
            hops: 0,
            target: Some(host_session.clone()),
            binding_generation: 0,
            kind: BodyKind::Control(Control::RoomPresence {
                grant: grant.clone(),
                session: host_session,
                connected,
            }),
        };
        if let Err(err) = self.send_body(&host, grant, body, false).await {
            tracing::warn!(target: "agentchat::room", %err, connected, "room presence send failed");
        }
    }

    /// Host side: applies an authenticated `Control::RoomPresence` from a room member. Unknown
    /// rooms or members are ignored (the member may already have been removed).
    pub(crate) async fn handle_room_presence(
        &self,
        header: &EnvelopeHeader,
        grant: &GrantId,
        session: &SharedSessionId,
        connected: bool,
    ) -> Result<(), EngineError> {
        let now = self.now();
        let changed = {
            let mut st = self.state();
            let Some(room) = st.host_rooms.get_mut(session) else {
                return Ok(());
            };
            let Some(member) = room.members.get_mut(grant) else {
                return Ok(());
            };
            if member.device_addr() != header.from {
                return Err(EngineError::Forbidden(
                    "room_presence sender is not this member's device".to_string(),
                ));
            }
            let next = if connected {
                None
            } else {
                Some(member.disconnected_since.unwrap_or(now))
            };
            if member.disconnected_since.is_some() == next.is_some() {
                None
            } else {
                member.disconnected_since = next;
                let member_snap = member.clone();
                let active = room.active;
                if active {
                    room.rev = room.rev.saturating_add(1);
                }
                Some((room.clone(), member_snap, active))
            }
        };
        let Some((room, member_snap, active)) = changed else {
            return Ok(());
        };
        self.persist_rooms().await;
        if !active {
            return Ok(());
        }
        let roster = self.host_room_roster_members(&room);
        let label = super::format_host_member_in_roster(&member_snap, &roster);
        self.broadcast_room_state(&room, &roster, None).await;
        let safe_title = SafeLabel::new(&room.title);
        let text = if connected {
            reconnected_notice(&label, &safe_title)
        } else {
            disconnected_notice(&label, &safe_title)
        };
        self.emit_room_daemon_notice(
            &room.endpoint,
            &room.title,
            text,
            roster_participant_labels(&roster),
            Some(room.session.clone()),
            Some(self.me()),
        )
        .await;
        Ok(())
    }

    /// Drops a parked entry when its grant really ends (explicit leave, revocation, expiry).
    pub(crate) async fn forget_parked_membership(&self, grant: &GrantId) {
        if self.state().parked_memberships.remove(grant).is_some() {
            self.persist_parked_memberships().await;
        }
    }

    pub(crate) async fn persist_parked_memberships(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = self.state().parked_memberships.clone();
        if let Err(err) = self
            .put_encrypted_secret(
                PARKED_MEMBERSHIPS_SECRET_KEY,
                PARKED_MEMBERSHIPS_AAD,
                &snapshot,
            )
            .await
        {
            tracing::warn!(target: "agentchat::room", %err, "could not persist parked memberships");
        }
    }

    pub(crate) async fn load_parked_memberships(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if let Some(loaded) = self
            .get_encrypted_secret::<BTreeMap<GrantId, ParkedMembership>>(
                PARKED_MEMBERSHIPS_SECRET_KEY,
                PARKED_MEMBERSHIPS_AAD,
            )
            .await
        {
            self.state().parked_memberships = loaded;
        }
    }
}
