//! Zero-server same-PC loopback (`PeerOrigin::ThisComputer`): transparent local pairing,
//! pre-seal two-`TaskId` bridge, crash-safe in-process loopback channel, route-keyed isolation,
//! and symmetric local teardown.
//!
//! Security & architectural invariants:
//! - Never pins `self.me()` in `pinned_devices` and never queries `Directory` for `self.me()`.
//! - Uses the workspace's SOLE `seal(...)` call site in `pipeline/outbound.rs` (Rule A12) and
//!   the sole `crypto::open_envelope` mint in `pipeline/inbound.rs`.
//! - Runs the full outbound DLP/tainted-turn gate AND the full 13-stage inbound Policy Guard
//!   (including G12 tripwires, sanitizer, audit chain, and proof-of-hook confinement).
//! - Allocates two distinct `GrantId`s (`grant_b_to_a`, `grant_a_to_b`) and two distinct
//!   `TaskId`s per request (`tk_out` on asker, `tk_in` on receiver) so `State.tickets` and
//!   SQLite `tasks` NEVER collide and PolicyGuard G0 + G4 pass cleanly.

use std::collections::BTreeSet;

use agentchat_crypto::{derive_share_link_keys, proofs_match};
use agentchat_ipc_contract::ConnectResult;
use agentchat_policy::{GrantSnapshot, PeerOrigin};
use agentchat_ports::{EndpointId, ReceivedShareRecord};
use agentchat_protocol::{
    BodyKind, Control, DeviceAddr, EnvelopeBody, EnvelopeId, GrantId, SealedEnvelope, ShareId,
    ShareLink, SharedSessionId, TaskId,
};
use serde::{Deserialize, Serialize};

use crate::engine::{Caller, Engine, EngineError};
use crate::origin::PeerRouteKey;
use crate::share::default_intents;

/// Encrypted `SecretStore` key persisting active same-PC local pairs across restarts.
pub const LOCAL_PAIRS_SECRET_KEY: &str = "agentchat/local-pairs";
const LOCAL_PAIRS_AAD: &[u8] = b"agentchat/v1/local-pairs";
/// Encrypted `SecretStore` key persisting active two-`TaskId` loopback bridges across restarts.
pub const LOCAL_TASK_BRIDGES_SECRET_KEY: &str = "agentchat/local-task-bridges";
const LOCAL_TASK_BRIDGES_AAD: &[u8] = b"agentchat/v1/local-task-bridges";
const PENDING_LOOPBACK_INDEX_KEY: &str = "agentchat/pending-loopback-index";
const PENDING_LOOPBACK_INDEX_AAD: &[u8] = b"agentchat/v1/pending-loopback-index";
const PENDING_LOOPBACK_AAD: &[u8] = b"agentchat/v1/pending-loopback";

/// Two-grant local pair connecting two distinct endpoints (`ep_a != ep_b`) on this daemon.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPair {
    pub share: ShareId,
    /// Authorizes `ep_b` to message `session_a` (`B -> A`).
    pub grant_b_to_a: GrantId,
    pub session_a: SharedSessionId,
    pub ep_a: EndpointId,
    /// Authorizes `ep_a` to message `session_b` (`A -> B`).
    pub grant_a_to_b: GrantId,
    pub session_b: SharedSessionId,
    pub ep_b: EndpointId,
}

impl LocalPair {
    #[must_use]
    pub fn contains_grant(&self, grant: &GrantId) -> bool {
        self.grant_b_to_a == *grant || self.grant_a_to_b == *grant
    }

    #[must_use]
    pub fn counterpart_grant(&self, grant: &GrantId) -> Option<GrantId> {
        if self.grant_b_to_a == *grant {
            Some(self.grant_a_to_b.clone())
        } else if self.grant_a_to_b == *grant {
            Some(self.grant_b_to_a.clone())
        } else {
            None
        }
    }

    #[must_use]
    pub fn has_endpoint(&self, ep: &EndpointId) -> bool {
        self.ep_a == *ep || self.ep_b == *ep
    }
}

/// Pre-seal two-`TaskId` bridge preventing `State.tickets` & SQLite `tasks` PK collisions on
/// same-PC loopback while keeping PolicyGuard G0 (`header`/`body` signature) and G4 intact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalTaskBridge {
    pub asker_task: TaskId,
    pub receiver_task: TaskId,
    pub asker_endpoint: EndpointId,
    pub receiver_endpoint: EndpointId,
    pub request_grant: GrantId,
    pub reply_grant: GrantId,
}

/// Sealed loopback envelope delivered over the in-process channel (persisted until `inbox_accept`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoopbackEnvelope {
    pub envelope_id: EnvelopeId,
    pub sealed: SealedEnvelope,
    pub from_endpoint: EndpointId,
}

impl Engine {
    pub(crate) async fn load_local_pairs(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let Some(pairs) = self
            .get_encrypted_secret::<Vec<LocalPair>>(LOCAL_PAIRS_SECRET_KEY, LOCAL_PAIRS_AAD)
            .await
        else {
            return;
        };
        let mut st = self.state();
        for pair in pairs {
            st.local_pairs.insert(pair.grant_b_to_a.clone(), pair);
        }
    }

    pub(crate) async fn persist_local_pairs(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let list: Vec<LocalPair> = self.state().local_pairs.values().cloned().collect();
        let _ = self
            .put_encrypted_secret(LOCAL_PAIRS_SECRET_KEY, LOCAL_PAIRS_AAD, &list)
            .await;
    }

    pub(crate) async fn load_local_task_bridges(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let Some(bridges) = self
            .get_encrypted_secret::<Vec<LocalTaskBridge>>(
                LOCAL_TASK_BRIDGES_SECRET_KEY,
                LOCAL_TASK_BRIDGES_AAD,
            )
            .await
        else {
            return;
        };
        let mut st = self.state();
        for b in bridges {
            st.local_task_bridges.insert(b.receiver_task.clone(), b);
        }
    }

    pub(crate) async fn persist_local_task_bridges(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let list: Vec<LocalTaskBridge> =
            self.state().local_task_bridges.values().cloned().collect();
        let _ = self
            .put_encrypted_secret(LOCAL_TASK_BRIDGES_SECRET_KEY, LOCAL_TASK_BRIDGES_AAD, &list)
            .await;
    }

    pub(crate) async fn record_pending_loopback(
        &self,
        env: &LoopbackEnvelope,
    ) -> Result<(), EngineError> {
        let _guard = self.inner.secrets_lock.lock().await;
        let key = format!("agentchat/pending-loopback/{}", env.envelope_id);
        self.put_encrypted_secret(&key, PENDING_LOOPBACK_AAD, env)
            .await?;
        // `T-25` (`AST-051`): fail closed on transient index read error rather than wiping
        // existing queued loopback IDs.
        let mut index: Vec<EnvelopeId> = self
            .try_get_encrypted_secret(PENDING_LOOPBACK_INDEX_KEY, PENDING_LOOPBACK_INDEX_AAD)
            .await?
            .unwrap_or_default();
        if !index.contains(&env.envelope_id) {
            index.push(env.envelope_id.clone());
        }
        self.put_encrypted_secret(
            PENDING_LOOPBACK_INDEX_KEY,
            PENDING_LOOPBACK_INDEX_AAD,
            &index,
        )
        .await?;
        self.state()
            .pending_loopback_ids
            .insert(env.envelope_id.clone());
        Ok(())
    }

    pub(crate) async fn clear_pending_loopback(&self, envelope_id: &EnvelopeId) {
        self.state().pending_loopback_ids.remove(envelope_id);
        let _guard = self.inner.secrets_lock.lock().await;
        let _ = self
            .inner
            .platform
            .secrets
            .delete(&format!("agentchat/pending-loopback/{envelope_id}"))
            .await;
        let Ok(Some(mut index)) = self
            .try_get_encrypted_secret::<Vec<EnvelopeId>>(
                PENDING_LOOPBACK_INDEX_KEY,
                PENDING_LOOPBACK_INDEX_AAD,
            )
            .await
        else {
            return;
        };
        index.retain(|id| id != envelope_id);
        let _ = self
            .put_encrypted_secret(
                PENDING_LOOPBACK_INDEX_KEY,
                PENDING_LOOPBACK_INDEX_AAD,
                &index,
            )
            .await;
    }

    pub(crate) async fn resume_pending_loopback(&self) -> usize {
        let index: Vec<EnvelopeId> = {
            let _guard = self.inner.secrets_lock.lock().await;
            match self
                .try_get_encrypted_secret(PENDING_LOOPBACK_INDEX_KEY, PENDING_LOOPBACK_INDEX_AAD)
                .await
            {
                Ok(Some(idx)) => idx,
                Ok(None) | Err(_) => return 0,
            }
        };
        // `T-25` (`AST-040`): rehydrate `pending_loopback_ids` on startup so any entry that
        // transiently returns `Retry` stays tracked for subsequent `tick()` retries.
        {
            let mut st = self.state();
            for id in &index {
                st.pending_loopback_ids.insert(id.clone());
            }
        }
        let mut resumed = 0usize;
        for id in index {
            let env_res: Result<Option<LoopbackEnvelope>, EngineError> = {
                let _guard = self.inner.secrets_lock.lock().await;
                self.try_get_encrypted_secret(
                    &format!("agentchat/pending-loopback/{id}"),
                    PENDING_LOOPBACK_AAD,
                )
                .await
            };
            let env = match env_res {
                Ok(Some(env)) => env,
                Ok(None) => {
                    self.clear_pending_loopback(&id).await;
                    continue;
                }
                Err(_) => continue,
            };
            let outcome = self.handle_local_loopback_inner(env, true).await;
            if outcome == crate::pipeline::inbound::InboundOutcome::Processed {
                resumed += 1;
            }
        }
        resumed
    }

    /// `true` iff `grant` belongs to an active same-PC [`LocalPair`].
    #[must_use]
    pub fn is_local_pair_grant(&self, grant: &GrantId) -> bool {
        self.state()
            .local_pairs
            .values()
            .any(|p| p.contains_grant(grant))
    }

    pub(crate) fn local_pair_by_grant(&self, grant: &GrantId) -> Option<LocalPair> {
        self.state()
            .local_pairs
            .values()
            .find(|p| p.contains_grant(grant))
            .cloned()
    }

    pub(crate) fn local_pair_has_endpoint(&self, grant: &GrantId, ep: &EndpointId) -> bool {
        self.local_pair_by_grant(grant)
            .is_some_and(|p| p.has_endpoint(ep))
    }

    pub(crate) fn local_pair_session_for_endpoint(
        &self,
        grant: &GrantId,
        ep: &EndpointId,
    ) -> Option<SharedSessionId> {
        let pair = self.local_pair_by_grant(grant)?;
        if pair.ep_a == *ep {
            Some(pair.session_a)
        } else if pair.ep_b == *ep {
            Some(pair.session_b)
        } else {
            None
        }
    }

    /// Determines the sending local endpoint for a loopback envelope on `grant`.
    pub(crate) fn local_pair_sender_endpoint(
        &self,
        grant: &GrantId,
        kind: &BodyKind,
    ) -> Option<EndpointId> {
        let pair = self.local_pair_by_grant(grant)?;
        match kind {
            BodyKind::Request(_) => {
                if *grant == pair.grant_b_to_a {
                    Some(pair.ep_b)
                } else {
                    Some(pair.ep_a)
                }
            }
            BodyKind::Reply(_) | BodyKind::Status(_) => {
                if *grant == pair.grant_b_to_a {
                    Some(pair.ep_a)
                } else {
                    Some(pair.ep_b)
                }
            }
            BodyKind::Control(Control::SessionDisconnect { session, .. }) => {
                if *session == pair.session_a {
                    Some(pair.ep_a)
                } else {
                    Some(pair.ep_b)
                }
            }
            BodyKind::Control(_) => {
                if *grant == pair.grant_b_to_a {
                    Some(pair.ep_a)
                } else {
                    Some(pair.ep_b)
                }
            }
        }
    }

    /// Computes the canonical route key for hop containment, Cooling, and crossing checks.
    pub(crate) fn peer_route_key(
        &self,
        addr: &DeviceAddr,
        grant: Option<&GrantId>,
    ) -> PeerRouteKey {
        let me = self.me();
        let st = self.state();
        crate::room::route_key_with_rooms(&me, &st, addr, grant, None, None)
    }

    /// Enforces endpoint scoping on received shares:
    /// - Same-PC local pairs (`share.owner == self.me()`): strictly scoped to the paired
    ///   endpoints (`A` sees only `B`, `B` sees only `A`, third session `C` sees neither).
    /// - Remote shares (`share.owner != self.me()`): CLI/human callers (`caller_ep == None`) see
    ///   all shares; MCP callers (`caller_ep == Some(ep)`) see only shares owned by `ep` (via
    ///   their paired grant/session, `local_endpoint`, or pending pair) plus truly unbound
    ///   CLI-opened shares (`None`) so a session can adopt and pair them.
    pub(crate) async fn received_share_visible_to_endpoint(
        &self,
        share: &ReceivedShareRecord,
        caller_ep: Option<&EndpointId>,
    ) -> bool {
        if share.owner != self.me() {
            let Some(ep) = caller_ep else {
                return true;
            };
            return match self.received_share_owner_endpoint(share).await {
                Some(owner_ep) => owner_ep == *ep,
                None => true,
            };
        }
        let Some(ep) = caller_ep else {
            return false;
        };
        let Some(pair) = self.local_pair_by_grant(&share.grant) else {
            return false;
        };
        if share.grant == pair.grant_b_to_a {
            *ep == pair.ep_b
        } else if share.grant == pair.grant_a_to_b {
            *ep == pair.ep_a
        } else {
            false
        }
    }

    pub(crate) async fn register_local_task_bridge(&self, bridge: LocalTaskBridge) {
        self.state()
            .local_task_bridges
            .insert(bridge.receiver_task.clone(), bridge);
        self.persist_local_task_bridges().await;
    }

    /// Translates a receiver's inbound loopback `TaskId` back to the asker's outbound `TaskId`
    /// BEFORE sealing a `Reply` or `Status` envelope.
    pub(crate) fn bridge_receiver_to_asker(&self, receiver_task: &TaskId) -> Option<TaskId> {
        self.state()
            .local_task_bridges
            .get(receiver_task)
            .map(|b| b.asker_task.clone())
    }

    pub(crate) async fn remove_local_task_bridge(&self, receiver_task: &TaskId) {
        let removed = self
            .state()
            .local_task_bridges
            .remove(receiver_task)
            .is_some();
        if removed {
            self.persist_local_task_bridges().await;
        }
    }

    /// Transparent zero-server local pairing when `connect_share` receives a URL whose share ID
    /// is an active `OwnerShare` on THIS daemon. Returns `Ok(None)` when the URL belongs to a
    /// remote daemon so `connect_share` proceeds with normal `open_share`.
    pub(crate) async fn connect_local(
        &self,
        caller: &Caller,
        link: &ShareLink,
    ) -> Result<Option<ConnectResult>, EngineError> {
        let _pair_guard = self.inner.pair_lock.lock().await;
        let now = self.now();
        let owner_share = self
            .state()
            .owner_shares
            .get(&link.share)
            .cloned()
            .filter(|s| s.expires_at > now);
        let Some(owner_share) = owner_share else {
            return Ok(None);
        };

        let derived = derive_share_link_keys(&link.secret, &link.share);
        if !proofs_match(&derived.key_auth_key, owner_share.key_auth.as_slice()) {
            return Err(EngineError::Invalid(
                "share link secret does not match".to_string(),
            ));
        }
        if owner_share
            .for_participant
            .as_ref()
            .is_some_and(|expected| expected != &self.me().participant)
        {
            return Err(EngineError::Forbidden(
                "share link is restricted to a different participant".to_string(),
            ));
        }

        let ep_b = caller.endpoint.clone().ok_or_else(|| {
            EngineError::Forbidden(
                "connecting to another session on this computer requires a bound agent session"
                    .to_string(),
            )
        })?;
        let session_a = self.session_record(&owner_share.session).await?;
        if session_a.stopped {
            return Err(EngineError::Forbidden(
                "session is no longer shared".to_string(),
            ));
        }
        if ep_b == session_a.endpoint {
            return Err(EngineError::Invalid(
                "cannot connect a session to itself".to_string(),
            ));
        }

        // Reconnect-by-link fallback for a parked hosted share: if the original hosting endpoint
        // exited implicitly and is parked offline (with the share link still alive), reclaiming
        // it with the valid `#k` link secret rebinds the parked hosted session onto `ep_b`
        // instead of creating a dead same-PC local pair.
        let host_is_parked = self
            .state()
            .parked_endpoints
            .contains_key(&session_a.endpoint)
            && !crate::live::is_managed_bot_endpoint(&ep_b)
            && !crate::live::is_managed_bot_endpoint(&session_a.endpoint);
        if host_is_parked {
            self.rebind_parked_endpoint_locked(&session_a.endpoint, &ep_b)
                .await?;
            let host_room_opt = self
                .state()
                .host_rooms
                .get(&session_a.id)
                .filter(|r| r.active)
                .cloned();
            let (group_title, members, group_private_messages) = if let Some(room) = host_room_opt {
                let members = self.host_room_member_summaries(&room, None).await;
                let private_enabled = members.iter().any(|m| !m.is_self && m.private_capable);
                (Some(room.title), members, Some(private_enabled))
            } else {
                (None, Vec::new(), None)
            };
            let peer_display = self
                .grants_for_session(&session_a.id)
                .await
                .into_iter()
                .next();
            let mut peer_name = self.display_name();
            let mut peer_device = None;
            if let Some(grant_id) = peer_display
                && let Ok(Some(g)) = self.inner.store.grant(&grant_id).await
                && let Some(dev) = g.grantee_devices.first()
            {
                let (disp, _) = self.peer_display(dev).await;
                peer_name = disp;
                peer_device = self.peer_device_label(dev).await;
            }
            return Ok(Some(ConnectResult {
                session: session_a.id.clone(),
                peer_session: session_a.id,
                peer_display: peer_name,
                peer_device,
                bidirectional: true,
                peer_source: PeerOrigin::ThisComputer,
                guidance: None,
                group_title,
                members,
                group_private_messages,
            }));
        }

        let session_b = self.ensure_local_session(&ep_b).await?;

        // Idempotent reuse when these two sessions are already paired locally on the SAME link
        // (or same 1:1 non-group pairing). When connecting via a distinct group share link, do NOT
        // silently collapse onto an unrelated prior 1:1 pair (`T-11`).
        let existing_pair = {
            let st = self.state();
            st.local_pairs
                .values()
                .find(|p| {
                    if owner_share.group {
                        p.share == link.share && p.ep_a == session_a.endpoint && p.ep_b == ep_b
                    } else {
                        (p.session_a == session_a.id && p.session_b == session_b.id)
                            || (p.session_a == session_b.id && p.session_b == session_a.id)
                    }
                })
                .cloned()
        };
        if let Some(existing) = existing_pair {
            let (my_sid, peer_sid) = if existing.ep_b == ep_b {
                (existing.session_b, existing.session_a)
            } else {
                (existing.session_a, existing.session_b)
            };
            let (group_title, members) = self.group_roster_for_grant(&existing.grant_b_to_a).await;
            return Ok(Some(ConnectResult {
                session: my_sid,
                peer_session: peer_sid,
                peer_display: self.display_name(),
                peer_device: Some("this computer".to_string()),
                bidirectional: true,
                peer_source: PeerOrigin::ThisComputer,
                guidance: None,
                group_private_messages: self
                    .group_private_messages(&existing.grant_b_to_a, group_title.as_ref()),
                group_title,
                members,
            }));
        }

        let me = self.me();
        let grant_b_to_a = self.inner.ids.grant();
        let grant_a_to_b = self.inner.ids.grant();
        if owner_share.group {
            self.host_room_can_accept_member(&session_a.id, &grant_b_to_a)
                .await?;
            self.ensure_host_room_for_share(&session_a, &link.share, true)
                .await;
        }

        let snap_b_to_a = GrantSnapshot {
            id: grant_b_to_a.clone(),
            session: session_a.id.clone(),
            grantee_devices: vec![me.clone()],
            intents: default_intents(),
            mode: session_a.mode.min(owner_share.mode),
            expires_at: Some(owner_share.expires_at),
            revoked: false,
            muted: false,
            action_policy: None,
        };
        let snap_a_to_b = GrantSnapshot {
            id: grant_a_to_b.clone(),
            session: session_b.id.clone(),
            grantee_devices: vec![me.clone()],
            intents: default_intents(),
            mode: session_b.mode,
            expires_at: Some(owner_share.expires_at),
            revoked: false,
            muted: false,
            action_policy: None,
        };

        self.inner.store.put_grant(&snap_b_to_a).await?;
        self.inner.store.put_grant(&snap_a_to_b).await?;

        let display_name = self.display_name();
        let rec_b_to_a = ReceivedShareRecord {
            share: link.share.clone(),
            grant: grant_b_to_a.clone(),
            session: session_a.id.clone(),
            owner: me.clone(),
            owner_display: display_name.clone(),
            title: session_a.title.clone(),
            created_at: now,
            peer_device_name: "this computer".to_string(),
            local_endpoint: Some(ep_b.clone()),
        };
        let rec_a_to_b = ReceivedShareRecord {
            share: link.share.clone(),
            grant: grant_a_to_b.clone(),
            session: session_b.id.clone(),
            owner: me,
            owner_display: display_name.clone(),
            title: session_b.title.clone(),
            created_at: now,
            peer_device_name: "this computer".to_string(),
            local_endpoint: Some(session_a.endpoint.clone()),
        };
        self.inner.store.put_received_share(&rec_b_to_a).await?;
        self.inner.store.put_received_share(&rec_a_to_b).await?;

        let pair = LocalPair {
            share: link.share.clone(),
            grant_b_to_a: grant_b_to_a.clone(),
            session_a: session_a.id.clone(),
            ep_a: session_a.endpoint.clone(),
            grant_a_to_b: grant_a_to_b.clone(),
            session_b: session_b.id.clone(),
            ep_b: ep_b.clone(),
        };
        {
            let mut st = self.state();
            st.local_pairs.insert(pair.grant_b_to_a.clone(), pair);
            st.session_grants
                .entry(session_a.id.clone())
                .or_default()
                .insert(grant_b_to_a.clone());
            st.session_grants
                .entry(session_b.id.clone())
                .or_default()
                .insert(grant_a_to_b.clone());
            st.revoked_received.remove(&grant_b_to_a);
            st.revoked_received.remove(&grant_a_to_b);
        }
        self.persist_local_pairs().await;
        self.persist_session_grants_fallback().await;
        if owner_share.group {
            self.host_room_register_member(crate::room::MemberRegistration {
                owner_session: &session_a,
                share: &link.share,
                grant: &grant_b_to_a,
                peer: &self.me(),
                pinned_display: &display_name,
                device_name: "this computer",
                member_session: &session_b.id,
                session_title: &session_b.title,
                legacy: false,
                local_pair: true,
                outbound_grant: Some(grant_a_to_b.clone()),
                local_endpoint: Some(ep_b),
                private_caps_changed: false,
                large_caps_changed: false,
                attachments_caps_changed: false,
            })
            .await;
        }
        if owner_share.single_use {
            self.forget_owner_share(&link.share).await;
        }
        self.refresh_sessions_view().await;
        self.bump();
        let (group_title, members) = self.group_roster_for_grant(&grant_b_to_a).await;
        Ok(Some(ConnectResult {
            session: session_b.id,
            peer_session: session_a.id,
            peer_display: display_name,
            peer_device: Some("this computer".to_string()),
            bidirectional: true,
            peer_source: PeerOrigin::ThisComputer,
            guidance: None,
            group_private_messages: self
                .group_private_messages(&grant_b_to_a, group_title.as_ref()),
            group_title,
            members,
        }))
    }

    /// Symmetrically tears down a same-PC `LocalPair`: sends a self-sealed loopback
    /// `Control::SessionDisconnect` so the sibling endpoint gets `DoorbellKind::SessionClosed`,
    /// revokes both grants, deletes both received shares, and stops an orphaned grantee session.
    pub(crate) async fn teardown_local_pair(
        &self,
        grant: &GrantId,
        initiator_ep: Option<&EndpointId>,
    ) -> Result<bool, EngineError> {
        let Some(pair) = self.local_pair_by_grant(grant) else {
            return Ok(false);
        };
        let initiator_is_a = match initiator_ep {
            Some(ep) if *ep == pair.ep_a => true,
            Some(ep) if *ep == pair.ep_b => false,
            _ => *grant == pair.grant_b_to_a,
        };
        let (notify_grant, target_session, initiator_session) = if initiator_is_a {
            (
                pair.grant_a_to_b.clone(),
                pair.session_b.clone(),
                pair.session_a.clone(),
            )
        } else {
            (
                pair.grant_b_to_a.clone(),
                pair.session_a.clone(),
                pair.session_b.clone(),
            )
        };

        let in_active_group = self
            .state()
            .host_rooms
            .values()
            .any(|r| r.active && r.members.contains_key(&pair.grant_b_to_a));
        // Seal & enqueue loopback SessionDisconnect BEFORE removing `pair` so `send_body`
        // accepts `notify_grant` and seals it via the sole `seal(...)` call site.
        // When a local-pair member leaves an active group, `host_room_remove_member` emits the
        // group-leave DaemonNotice instead of a 1:1 `SessionClosed` notice on the host.
        if initiator_is_a || !in_active_group {
            let disconnect_body = EnvelopeBody {
                thread: self.inner.ids.thread(),
                task: self.inner.ids.task(),
                seq: 0,
                hops: 0,
                target: Some(target_session.clone()),
                binding_generation: 0,
                kind: BodyKind::Control(Control::SessionDisconnect {
                    grant: notify_grant.clone(),
                    session: initiator_session.clone(),
                }),
            };
            let _ = self
                .send_body(&self.me(), &notify_grant, disconnect_body, false)
                .await;
        }

        {
            let mut st = self.state();
            st.local_pairs.remove(&pair.grant_b_to_a);
            st.local_task_bridges.retain(|_, b| {
                b.request_grant != pair.grant_b_to_a
                    && b.request_grant != pair.grant_a_to_b
                    && b.reply_grant != pair.grant_b_to_a
                    && b.reply_grant != pair.grant_a_to_b
            });
            if let Some(set) = st.session_grants.get_mut(&pair.session_a) {
                set.remove(&pair.grant_b_to_a);
            }
            if let Some(set) = st.session_grants.get_mut(&pair.session_b) {
                set.remove(&pair.grant_a_to_b);
            }
        }
        self.persist_local_pairs().await;
        self.persist_local_task_bridges().await;
        self.persist_session_grants_fallback().await;

        for g in [&pair.grant_b_to_a, &pair.grant_a_to_b] {
            let _ = self.inner.store.revoke_grant(g).await;
            let _ = self.inner.store.delete_received_share_by_grant(g).await;
            self.mark_received_revoked(g.clone()).await;
            self.cleanup_closed_grant(g, None).await;
        }
        let _ = self.host_room_remove_member(&pair.grant_b_to_a).await;
        self.forget_guest_room(&pair.grant_b_to_a).await;
        self.stop_orphaned_grantee_session(&pair.session_b).await;
        self.refresh_sessions_view().await;
        self.bump();
        Ok(true)
    }

    /// Handles an inbound self-sealed loopback `Control::SessionDisconnect`: enqueues a
    /// `DaemonNotice` closing note and rings the sibling endpoint with `DoorbellKind::SessionClosed`.
    pub(crate) async fn handle_local_session_disconnect(
        &self,
        opened: &agentchat_crypto::Opened,
        body: &EnvelopeBody,
        _grant: &GrantId,
        initiator_session: &SharedSessionId,
        from_endpoint: &EndpointId,
    ) -> Result<(), EngineError> {
        let Some(target_session_id) = body.target.as_ref() else {
            return Ok(());
        };
        let target_session = self.session_record(target_session_id).await?;
        if target_session.endpoint == *from_endpoint {
            return Ok(());
        }
        let initiator_title = self
            .session_record(initiator_session)
            .await
            .ok()
            .map(|s| s.title);
        let from_label = agentchat_policy::sender_label(
            PeerOrigin::ThisComputer,
            &self.display_name(),
            Some("this computer"),
            initiator_title.as_deref(),
            &self.display_name(),
            true,
        );
        let mut endpoints = BTreeSet::new();
        endpoints.insert(target_session.endpoint.clone());
        self.enqueue_session_closed_notice(
            &endpoints,
            &self.me(),
            from_label.as_str(),
            &target_session.title,
            body,
        )
        .await;
        let bell = agentchat_policy::build_session_closed_doorbell(
            opened,
            body,
            from_label.as_str(),
            &target_session.title,
            self.now(),
        );
        self.ring_session_closed_notice(
            &endpoints,
            from_label.as_str(),
            &target_session.title,
            bell,
        )
        .await;
        Ok(())
    }
}
