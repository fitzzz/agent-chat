//! Inbound pipeline: header parse → sender key lookup (pinned, pending redeem, or directory for
//! an in-flight share redemption) → `crypto::open_envelope` (sole `Opened` mint) → durable
//! `Store::inbox_accept` → persist pending-inbox marker → `Link::ack` (crash boundary 3) →
//! `policy::evaluate_inbound` (13-stage guard) → fail-closed `audit_append` → routing
//! (auto-answer, hold, reply-to-asker, quiet note) — or the cryptographic control path for
//! authorized receipts, authorized revocations, and `#fragment` share key pinning.

use std::collections::BTreeSet;

use agentchat_crypto::{Opened, open_envelope};
use agentchat_ipc_contract::InboxItem;
use agentchat_policy::confine::ConfineCapability;
use agentchat_policy::{
    Cleared, GrantSnapshot, GuardStatus, InboundContext, InboundDelivery, InboundVerdict,
    InboxItemKind, PeerOrigin, Route, authorize_action, build_doorbell,
    build_session_closed_doorbell, canonical_request_intent, evaluate_inbound,
};
use agentchat_ports::{Accepted, DirectoryError, Incoming};
use agentchat_protocol::{
    BodyKind, Control, DeviceAddr, DevicePublicKeys, EnvelopeBody, EnvelopeHeader, EnvelopeId,
    GrantId, Intent, ReasonCode, RepoPolicy, SealedEnvelope, StatusUpdate, TaskState,
};
use serde::{Deserialize, Serialize};

use crate::engine::{
    Direction, Engine, InboxEntry, MAX_LABEL_CHARS, MAX_TRACKED_GRANTS, MAX_TRACKED_THREADS,
    Ticket, sanitize_label,
};
use crate::local::LoopbackEnvelope;
use crate::origin::OriginEvidence;
use crate::tripwire;

const PENDING_INBOX_INDEX_KEY: &str = "agentchat/pending-inbox-index";

/// What happened to one incoming envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboundOutcome {
    Processed,
    Duplicate,
    Dropped(&'static str),
    /// Not acknowledged; the link will redeliver (e.g. store or directory unavailable).
    Retry,
}

enum SenderLookup {
    Found(DevicePublicKeys),
    NotFound,
    Retry,
}

#[derive(Serialize, Deserialize)]
struct PendingInboxRow {
    envelope_id: EnvelopeId,
    sealed: SealedEnvelope,
    sender_pinned: bool,
}

fn needs_receipt(body: &EnvelopeBody) -> bool {
    !matches!(body.kind, BodyKind::Control(Control::Receipt { .. }))
}

impl Engine {
    /// Processes one envelope from any link (direct LAN or relay; identical bytes).
    pub async fn handle_incoming(&self, incoming: Incoming) -> InboundOutcome {
        let sealed = &incoming.envelope;
        let sealed_bytes = sealed
            .hdr
            .as_bytes()
            .len()
            .saturating_add(sealed.enc.as_bytes().len())
            .saturating_add(sealed.ct.as_bytes().len())
            .saturating_add(sealed.sig.as_bytes().len());
        if sealed_bytes > self.limits().max_envelope_bytes as usize {
            let _ = self.inner.link.ack(incoming.ack).await;
            return InboundOutcome::Dropped("envelope too large");
        }
        let Ok(header) = serde_json::from_slice::<EnvelopeHeader>(sealed.hdr.as_bytes()) else {
            let _ = self.inner.link.ack(incoming.ack).await;
            return InboundOutcome::Dropped("malformed header");
        };
        let me = self.me();
        if header.to != me {
            let _ = self.inner.link.ack(incoming.ack).await;
            return InboundOutcome::Dropped("wrong recipient");
        }
        // Hard anti-spoof fence: never accept self-addressed envelopes from any network link.
        if header.from == me || header.from.device == me.device {
            let _ = self.inner.link.ack(incoming.ack).await;
            return InboundOutcome::Dropped("self-addressed wire envelope");
        }
        let pinned = match self.inner.store.get_pinned_device(&header.from).await {
            Ok(p) => p,
            Err(_) => {
                let _ = self.inner.link.nack(incoming.ack).await;
                return InboundOutcome::Retry;
            }
        };
        let (sender_keys, sender_pinned) = match pinned {
            Some(p) if p.revoked => {
                let _ = self.inner.link.ack(incoming.ack).await;
                return InboundOutcome::Dropped("revoked sender");
            }
            Some(p) => (p.keys, true),
            None => match self.unpinned_sender_keys(&header.from).await {
                SenderLookup::Found(keys) => (keys, false),
                SenderLookup::NotFound => {
                    let _ = self.inner.link.ack(incoming.ack).await;
                    return InboundOutcome::Dropped("unknown sender");
                }
                SenderLookup::Retry => {
                    let _ = self.inner.link.nack(incoming.ack).await;
                    return InboundOutcome::Retry;
                }
            },
        };
        let evidence = OriginEvidence::Remote {
            signer_sign_pk: sender_keys.sign.clone(),
        };
        let my_keys = self.keys_snapshot();
        let opened = match open_envelope(sealed, &header.from, &sender_keys, &me, &my_keys) {
            Ok(o) => o,
            Err(_) => {
                let _ = self.inner.link.ack(incoming.ack).await;
                return InboundOutcome::Dropped("signature or decryption failure");
            }
        };
        let header = opened.header().clone();
        // Record pending-inbox BEFORE `inbox_accept` so a crash or SecretStore write failure
        // can never leave a seen-but-unrouted envelope that deduplication permanently drops (ES-01).
        if self
            .record_pending_inbox(&header.id, sealed, sender_pinned)
            .await
            .is_err()
        {
            let _ = self.inner.link.nack(incoming.ack).await;
            return InboundOutcome::Retry;
        }
        let mut ack_token = Some(incoming.ack);
        let accepted = match self
            .inner
            .store
            .inbox_accept(sealed, &header.id, self.now())
            .await
        {
            Ok(a) => a,
            Err(_) => {
                self.clear_pending_inbox(&header.id).await;
                if let Some(tok) = ack_token.take() {
                    let _ = self.inner.link.nack(tok).await;
                }
                return InboundOutcome::Retry;
            }
        };
        if accepted == Accepted::Duplicate {
            if let Some(tok) = ack_token.take() {
                let _ = self.inner.link.ack(tok).await;
            }
            let already_pending = self.state().pending_inbox_ids.contains(&header.id);
            if !already_pending {
                self.clear_pending_inbox(&header.id).await;
                let Ok(body) = serde_json::from_slice::<EnvelopeBody>(opened.body()) else {
                    return InboundOutcome::Duplicate;
                };
                // G2: drop, but resend the receipt so the sender stops retrying.
                if sender_pinned && needs_receipt(&body) {
                    self.send_receipt(&header.from, &header.grant, &body, &header.id)
                        .await;
                }
                return InboundOutcome::Duplicate;
            }
        }
        self.state().pending_inbox_ids.insert(header.id.clone());
        // ACK only after durable inbox acceptance + crash-recovery marker (crash boundary 3).
        if let Some(tok) = ack_token.take() {
            let _ = self.inner.link.ack(tok).await;
        }

        let outcome = self
            .process_accepted_envelope(opened, sender_pinned, evidence)
            .await;
        if outcome != InboundOutcome::Retry {
            self.clear_pending_inbox(&header.id).await;
            let _ = self
                .inner
                .store
                .inbox_mark_processed(&header.id, self.now())
                .await;
        }
        outcome
    }

    /// Processes one in-process same-PC loopback envelope sealed with this device's own keys.
    pub(crate) async fn handle_local_loopback(&self, envelope: LoopbackEnvelope) -> InboundOutcome {
        self.handle_local_loopback_inner(envelope, false).await
    }

    pub(crate) async fn handle_local_loopback_inner(
        &self,
        envelope: LoopbackEnvelope,
        resumed: bool,
    ) -> InboundOutcome {
        let sealed = &envelope.sealed;
        let Ok(header) = serde_json::from_slice::<EnvelopeHeader>(sealed.hdr.as_bytes()) else {
            self.clear_pending_loopback(&envelope.envelope_id).await;
            return InboundOutcome::Dropped("malformed loopback header");
        };
        let me = self.me();
        if header.to != me || header.from != me {
            self.clear_pending_loopback(&envelope.envelope_id).await;
            return InboundOutcome::Dropped("invalid loopback addressing");
        }
        let my_pub = self.public_keys();
        let my_keys = self.keys_snapshot();
        let Ok(opened) = open_envelope(sealed, &me, &my_pub, &me, &my_keys) else {
            self.clear_pending_loopback(&envelope.envelope_id).await;
            return InboundOutcome::Dropped("loopback signature or decryption failure");
        };
        let header = opened.header().clone();
        let accepted = match self
            .inner
            .store
            .inbox_accept(sealed, &header.id, self.now())
            .await
        {
            Ok(a) => a,
            Err(_) => return InboundOutcome::Retry,
        };
        if accepted == Accepted::Duplicate && !resumed {
            self.clear_pending_loopback(&envelope.envelope_id).await;
            return InboundOutcome::Duplicate;
        }
        let Ok(body) = serde_json::from_slice::<EnvelopeBody>(opened.body()) else {
            self.clear_pending_loopback(&envelope.envelope_id).await;
            return InboundOutcome::Dropped("malformed loopback body");
        };
        if let BodyKind::Control(Control::SessionDisconnect { grant, session }) = &body.kind {
            let outcome = match self
                .handle_local_session_disconnect(
                    &opened,
                    &body,
                    grant,
                    session,
                    &envelope.from_endpoint,
                )
                .await
            {
                Ok(()) => InboundOutcome::Processed,
                Err(_) => InboundOutcome::Dropped("local session disconnect rejected"),
            };
            self.clear_pending_loopback(&envelope.envelope_id).await;
            let _ = self
                .inner
                .store
                .inbox_mark_processed(&header.id, self.now())
                .await;
            return outcome;
        }
        if !self.local_pair_has_endpoint(&header.grant, &envelope.from_endpoint) {
            self.clear_pending_loopback(&envelope.envelope_id).await;
            return InboundOutcome::Dropped("inactive local pair");
        }
        let evidence = OriginEvidence::LocalLoopback {
            grant: header.grant.clone(),
            from_endpoint: envelope.from_endpoint,
        };
        let outcome = self.handle_policy(opened, body, evidence).await;
        if outcome != InboundOutcome::Retry {
            self.clear_pending_loopback(&envelope.envelope_id).await;
            let _ = self
                .inner
                .store
                .inbox_mark_processed(&header.id, self.now())
                .await;
        }
        outcome
    }

    async fn process_accepted_envelope(
        &self,
        opened: Opened,
        sender_pinned: bool,
        evidence: OriginEvidence,
    ) -> InboundOutcome {
        let header = opened.header().clone();
        let Ok(body) = serde_json::from_slice::<EnvelopeBody>(opened.body()) else {
            return InboundOutcome::Dropped("malformed body");
        };
        if let BodyKind::Control(control) = &body.kind {
            if let Err((_, note, _)) = agentchat_policy::validate_control_envelope(
                &opened,
                &body,
                self.now(),
                self.limits(),
            ) {
                return InboundOutcome::Dropped(note);
            }
            let outcome = self
                .handle_control(&opened, &body, control.clone(), sender_pinned)
                .await;
            if outcome == InboundOutcome::Processed
                && needs_receipt(&body)
                && self.is_pinned(&header.from).await
            {
                self.send_receipt(&header.from, &header.grant, &body, &header.id)
                    .await;
            }
            return outcome;
        }
        if !sender_pinned {
            return InboundOutcome::Dropped("content from unpinned sender");
        }
        self.send_receipt(&header.from, &header.grant, &body, &header.id)
            .await;
        self.handle_policy(opened, body, evidence).await
    }

    async fn record_pending_inbox(
        &self,
        envelope_id: &EnvelopeId,
        sealed: &SealedEnvelope,
        sender_pinned: bool,
    ) -> Result<(), crate::engine::EngineError> {
        let _guard = self.inner.secrets_lock.lock().await;
        let row = PendingInboxRow {
            envelope_id: envelope_id.clone(),
            sealed: sealed.clone(),
            sender_pinned,
        };
        let key = format!("agentchat/pending-inbox/{envelope_id}");
        self.put_encrypted_secret(&key, b"agentchat/v1/pending-inbox", &row)
            .await?;
        let mut index: Vec<EnvelopeId> = self
            .get_encrypted_secret(PENDING_INBOX_INDEX_KEY, b"agentchat/v1/pending-inbox-index")
            .await
            .unwrap_or_default();
        if !index.contains(envelope_id) {
            index.push(envelope_id.clone());
        }
        self.put_encrypted_secret(
            PENDING_INBOX_INDEX_KEY,
            b"agentchat/v1/pending-inbox-index",
            &index,
        )
        .await
    }

    async fn clear_pending_inbox(&self, envelope_id: &EnvelopeId) {
        self.state().pending_inbox_ids.remove(envelope_id);
        let _guard = self.inner.secrets_lock.lock().await;
        let _ = self
            .inner
            .platform
            .secrets
            .delete(&format!("agentchat/pending-inbox/{envelope_id}"))
            .await;
        let mut index: Vec<EnvelopeId> = self
            .get_encrypted_secret(PENDING_INBOX_INDEX_KEY, b"agentchat/v1/pending-inbox-index")
            .await
            .unwrap_or_default();
        index.retain(|id| id != envelope_id);
        let _ = self
            .put_encrypted_secret(
                PENDING_INBOX_INDEX_KEY,
                b"agentchat/v1/pending-inbox-index",
                &index,
            )
            .await;
    }

    /// Resumes any accepted-but-unprocessed inbox envelopes that were interrupted by a crash
    /// after `inbox_accept` + `link.ack` and before routing finished.
    pub(crate) async fn resume_pending_inbox(&self) -> usize {
        let index: Vec<EnvelopeId> = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret(PENDING_INBOX_INDEX_KEY, b"agentchat/v1/pending-inbox-index")
                .await
                .unwrap_or_default()
        };
        let mut resumed = 0usize;
        for envelope_id in index {
            let row: Option<PendingInboxRow> = {
                let _guard = self.inner.secrets_lock.lock().await;
                self.get_encrypted_secret(
                    &format!("agentchat/pending-inbox/{envelope_id}"),
                    b"agentchat/v1/pending-inbox",
                )
                .await
            };
            let Some(row) = row else {
                self.clear_pending_inbox(&envelope_id).await;
                continue;
            };
            let Ok(header) = serde_json::from_slice::<EnvelopeHeader>(row.sealed.hdr.as_bytes())
            else {
                self.clear_pending_inbox(&envelope_id).await;
                continue;
            };
            let me = self.me();
            if header.to != me || header.from == me || header.from.device == me.device {
                self.clear_pending_inbox(&envelope_id).await;
                continue;
            }
            let (sender_keys, sender_pinned) =
                match self.inner.store.get_pinned_device(&header.from).await {
                    Ok(Some(p)) if p.revoked => {
                        self.clear_pending_inbox(&envelope_id).await;
                        continue;
                    }
                    Ok(Some(p)) => (p.keys, true),
                    Ok(None) => match self.unpinned_sender_keys(&header.from).await {
                        SenderLookup::Found(keys) => (keys, false),
                        SenderLookup::NotFound => {
                            self.clear_pending_inbox(&envelope_id).await;
                            continue;
                        }
                        SenderLookup::Retry => continue,
                    },
                    Err(_) => continue,
                };
            let evidence = OriginEvidence::Remote {
                signer_sign_pk: sender_keys.sign.clone(),
            };
            let my_keys = self.keys_snapshot();
            let Ok(opened) = open_envelope(&row.sealed, &header.from, &sender_keys, &me, &my_keys)
            else {
                self.clear_pending_inbox(&envelope_id).await;
                continue;
            };
            let outcome = self
                .process_accepted_envelope(opened, sender_pinned || row.sender_pinned, evidence)
                .await;
            if outcome != InboundOutcome::Retry {
                self.clear_pending_inbox(&envelope_id).await;
                let _ = self
                    .inner
                    .store
                    .inbox_mark_processed(&envelope_id, self.now())
                    .await;
                if outcome == InboundOutcome::Processed {
                    resumed += 1;
                }
            }
        }
        resumed
    }

    async fn is_pinned(&self, addr: &DeviceAddr) -> bool {
        matches!(self.inner.store.get_pinned_device(addr).await, Ok(Some(p)) if !p.revoked)
    }

    /// Keys for a not-yet-pinned sender:
    /// 1. Pending grantee redemption (`PendingRedeem.owner_keys` for incoming `ShareAccept`), or
    /// 2. Directory lookup while an owner share link is open (later bound by `#fragment` proof).
    ///
    /// Distinguishes transient directory outages (`Retry`) from missing/revoked devices (`NotFound`).
    async fn unpinned_sender_keys(&self, from: &DeviceAddr) -> SenderLookup {
        if from.device == self.me().device {
            return SenderLookup::NotFound;
        }
        if let Some(keys) = self.pending_redeem_keys_for_owner(from) {
            return SenderLookup::Found(keys);
        }
        if !self.has_open_owner_share().await {
            return SenderLookup::NotFound;
        }
        match self.inner.directory.devices(&from.participant).await {
            Ok(devices) => match devices
                .into_iter()
                .find(|d| d.id == from.device && !d.revoked)
                .map(|d| d.keys)
            {
                Some(keys) => SenderLookup::Found(keys),
                None => SenderLookup::NotFound,
            },
            Err(
                DirectoryError::NotFound(_)
                | DirectoryError::Forbidden(_)
                | DirectoryError::Validation(_),
            ) => SenderLookup::NotFound,
            Err(
                DirectoryError::Network(_)
                | DirectoryError::Unauthorized
                | DirectoryError::NotImplemented(_),
            ) => SenderLookup::Retry,
        }
    }

    pub(crate) async fn send_receipt(
        &self,
        to: &DeviceAddr,
        grant: &GrantId,
        body: &EnvelopeBody,
        of: &EnvelopeId,
    ) {
        let receipt = EnvelopeBody {
            thread: body.thread.clone(),
            task: body.task.clone(),
            seq: body.seq.saturating_add(1),
            hops: 0,
            target: body.target.clone(),
            binding_generation: body.binding_generation,
            kind: BodyKind::Control(Control::Receipt { of: of.clone() }),
        };
        let _ = self.send_body(to, grant, receipt, false).await;
    }

    pub(crate) async fn send_status(
        &self,
        to: &DeviceAddr,
        grant: &GrantId,
        request: &EnvelopeBody,
        state: TaskState,
        reason: Option<ReasonCode>,
    ) {
        let wire_task = self
            .bridge_receiver_to_asker(&request.task)
            .unwrap_or_else(|| request.task.clone());
        let status = EnvelopeBody {
            thread: request.thread.clone(),
            task: wire_task,
            seq: request.seq.saturating_add(1),
            hops: 0,
            target: request.target.clone(),
            binding_generation: request.binding_generation,
            kind: BodyKind::Status(StatusUpdate { state, reason }),
        };
        let _ = self.send_body(to, grant, status, false).await;
        if matches!(
            state,
            TaskState::Completed | TaskState::Rejected | TaskState::Canceled | TaskState::Failed
        ) {
            self.remove_local_task_bridge(&request.task).await;
        }
    }

    async fn handle_control(
        &self,
        opened: &Opened,
        body: &EnvelopeBody,
        control: Control,
        sender_pinned: bool,
    ) -> InboundOutcome {
        let header = opened.header();
        match control {
            Control::Receipt { of } if sender_pinned => {
                // Authorize by object ownership: only the addressee of `of` may ACK it.
                if !self.outbox_addressed_to(&of, &header.from) {
                    tracing::warn!(
                        target: "agentchat::inbound",
                        envelope = %of,
                        from = %header.from.device,
                        "dropping unauthorized Control::Receipt from non-recipient"
                    );
                    return InboundOutcome::Dropped("receipt sender mismatch");
                }
                self.acknowledge(&of).await;
                InboundOutcome::Processed
            }
            Control::ShareRedeem {
                share,
                device_keys,
                proof,
            } => {
                match self
                    .owner_accept_redeem(header, body, &share, &device_keys, proof.as_bytes())
                    .await
                {
                    Ok(()) => InboundOutcome::Processed,
                    Err(
                        e @ (crate::engine::EngineError::Unavailable(_)
                        | crate::engine::EngineError::Internal(_)),
                    ) => {
                        tracing::warn!(target: "agentchat::share", %e, "transient share redemption failure; retrying");
                        InboundOutcome::Retry
                    }
                    Err(e) => {
                        tracing::warn!(target: "agentchat::share", %e, "share redemption rejected");
                        InboundOutcome::Dropped("share redemption rejected")
                    }
                }
            }
            Control::ShareAccept {
                share,
                grant,
                session,
                proof,
            } => {
                // Owner may not be pinned yet (pre-proof keys stay solely in PendingRedeem);
                // `grantee_complete_share` verifies the HMAC proof bound to `pending.owner_keys`.
                match self
                    .grantee_complete_share(header, &share, &grant, &session, proof.as_bytes())
                    .await
                {
                    Ok(()) => InboundOutcome::Processed,
                    Err(
                        e @ (crate::engine::EngineError::Unavailable(_)
                        | crate::engine::EngineError::Internal(_)),
                    ) => {
                        tracing::warn!(target: "agentchat::share", %e, "transient share acceptance failure; retrying");
                        InboundOutcome::Retry
                    }
                    Err(e) => {
                        tracing::warn!(target: "agentchat::share", %e, "share acceptance rejected");
                        InboundOutcome::Dropped("share acceptance rejected")
                    }
                }
            }
            Control::GrantRevoked { grant } if sender_pinned => {
                // Authorize by object ownership: only the owner of a received share with `grant`
                // (or, for a paired tunnel, the peer our mirror grant authorizes) may revoke it.
                let received_route = self
                    .inner
                    .store
                    .list_received_shares()
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .find(|r| r.grant == grant && r.owner == header.from);
                let local_grant = self
                    .inner
                    .store
                    .grant(&grant)
                    .await
                    .ok()
                    .flatten()
                    .filter(|g| g.grantee_devices.contains(&header.from));
                if received_route.is_none() && local_grant.is_none() {
                    tracing::warn!(
                        target: "agentchat::inbound",
                        %grant,
                        from = %header.from.device,
                        "dropping unauthorized Control::GrantRevoked from non-owner"
                    );
                    return InboundOutcome::Dropped("grant revocation not authorized by owner");
                }
                let local_session = match &local_grant {
                    Some(g) => self
                        .inner
                        .store
                        .get_shared_session(&g.session)
                        .await
                        .ok()
                        .flatten(),
                    None => None,
                };
                let (peer_display, _) = self.peer_display(&header.from).await;
                let peer_display = if peer_display == "Unknown sender" {
                    received_route
                        .as_ref()
                        .map(|r| r.owner_display.clone())
                        .unwrap_or(peer_display)
                } else {
                    peer_display
                };
                let session_title = received_route
                    .as_ref()
                    .map(|r| r.title.clone())
                    .or_else(|| local_session.as_ref().map(|s| s.title.clone()))
                    .unwrap_or_else(|| "a shared session".to_string());
                let mut affected_endpoints = BTreeSet::new();
                if let Some(s) = &local_session {
                    affected_endpoints.insert(s.endpoint.clone());
                }
                {
                    let mut st = self.state();
                    if let Some(r) = &received_route
                        && let Some(ep) = st.pending_pairs.remove(&r.share)
                    {
                        affected_endpoints.insert(ep);
                    }
                    for t in st.tickets.values() {
                        if t.grant == grant
                            && t.is_open()
                            && let Some(ep) = &t.endpoint
                        {
                            affected_endpoints.insert(ep.clone());
                        }
                    }
                }
                // Enqueue closing notice BEFORE teardown so any parked listener never races to `Idle`.
                self.enqueue_session_closed_notice(
                    &affected_endpoints,
                    &header.from,
                    &peer_display,
                    &session_title,
                    body,
                )
                .await;
                if received_route.is_some() {
                    self.mark_received_revoked(grant.clone()).await;
                }
                self.cleanup_closed_grant(&grant, Some(&header.from)).await;
                self.forget_guest_room(&grant).await;
                let _ = self.host_room_remove_member(&grant).await;
                self.teardown_mirrored_grant(&header.from, &grant).await;
                let mut gone = BTreeSet::new();
                gone.insert(header.from.clone());
                self.prune_revoked_peer_routes(&gone).await;
                self.refresh_sessions_view().await;
                let bell = build_session_closed_doorbell(
                    opened,
                    body,
                    &peer_display,
                    &session_title,
                    self.now(),
                );
                self.ring_session_closed_notice(
                    &affected_endpoints,
                    &peer_display,
                    &session_title,
                    bell,
                )
                .await;
                InboundOutcome::Processed
            }
            Control::SessionConnect {
                share,
                grant,
                grantee_session,
                grantee_device_name,
                grantee_session_title,
                grantee_runs_in,
                proof,
                caps,
            } if sender_pinned => {
                match self
                    .owner_accept_session_connect(
                        header,
                        &share,
                        &grant,
                        &grantee_session,
                        &grantee_device_name,
                        &grantee_session_title,
                        &grantee_runs_in,
                        proof.as_bytes(),
                        &caps,
                    )
                    .await
                {
                    Ok(()) => InboundOutcome::Processed,
                    Err(e) => {
                        tracing::warn!(target: "agentchat::tunnel", %e, "session connect rejected");
                        InboundOutcome::Dropped("session connect rejected")
                    }
                }
            }
            Control::SessionDisconnect { grant, session } if sender_pinned => {
                match self
                    .handle_session_disconnect(opened, body, &grant, &session)
                    .await
                {
                    Ok(()) => InboundOutcome::Processed,
                    Err(e) => {
                        tracing::warn!(target: "agentchat::tunnel", %e, "session disconnect rejected");
                        InboundOutcome::Dropped("session disconnect rejected")
                    }
                }
            }
            Control::RoomState {
                grant,
                session,
                rev,
                title,
                members,
            } if sender_pinned => {
                match self
                    .handle_room_state(header, &grant, &session, rev, &title, members)
                    .await
                {
                    Ok(()) => InboundOutcome::Processed,
                    Err(e) => {
                        tracing::warn!(target: "agentchat::room", %e, "room state rejected");
                        InboundOutcome::Dropped("room state rejected")
                    }
                }
            }
            _ => InboundOutcome::Dropped("control from unpinned sender"),
        }
    }

    /// Current grant as the policy must see it: clamped to the session's live mode and voided
    /// when the session was stopped, the target mismatches, or the grant expired.
    pub(crate) async fn effective_grant(
        &self,
        grant: &GrantId,
        body: &EnvelopeBody,
    ) -> Option<GrantSnapshot> {
        let mut g = self.inner.store.grant(grant).await.ok()??;
        if body.target.as_ref().is_some_and(|t| t != &g.session) {
            return None;
        }
        let session = self
            .inner
            .store
            .get_shared_session(&g.session)
            .await
            .ok()??;
        if session.stopped {
            return None;
        }
        if g.expires_at.is_some_and(|e| e <= self.now()) {
            return None;
        }
        g.mode = g.mode.min(session.mode);
        Some(g)
    }

    pub(crate) async fn repo_policy_for(
        &self,
        grant: Option<&GrantSnapshot>,
    ) -> Option<RepoPolicy> {
        let grant = grant?;
        let session = self
            .inner
            .store
            .get_shared_session(&grant.session)
            .await
            .ok()??;
        self.repo_policy_fail_closed(&session)
    }

    /// Builds the policy context. `force_hold` re-evaluates an already-cleared request with
    /// the owner-pause stage tripped so it lands as a MAC-persistable hold (engine escalation).
    pub(crate) async fn evaluate(
        &self,
        opened: &Opened,
        body: &EnvelopeBody,
        force_hold: bool,
        evidence: &OriginEvidence,
    ) -> InboundVerdict {
        let header = opened.header();
        let now = self.now();
        let grant = self.effective_grant(&header.grant, body).await;
        let repo_policy = if matches!(body.kind, BodyKind::Request(_)) {
            self.repo_policy_for(grant.as_ref()).await
        } else {
            None
        };
        let sender_pinned = match evidence {
            OriginEvidence::LocalLoopback { .. } => true,
            OriginEvidence::Remote { .. } => self.is_pinned(&header.from).await,
        };
        let req_digest = match &body.kind {
            BodyKind::Request(r) if !r.text.is_empty() => {
                Some(self.request_repeat_digest(header, r))
            }
            _ => None,
        };
        let is_loopback = matches!(evidence, OriginEvidence::LocalLoopback { .. });
        let (paused, open_ticket, window, turns, repeats) = {
            let mut st = self.state();
            let open_ticket = st
                .tickets
                .get(&body.task)
                .is_some_and(|t| ticket_matches_response(t, header, body));
            let window_start = now.saturating_sub_secs(u64::from(self.limits().rate_window_s));
            let window = st.rate.get_mut(&header.grant).map_or(0, |q| {
                while q.front().is_some_and(|t| *t < window_start) {
                    q.pop_front();
                }
                u32::try_from(q.len()).unwrap_or(u32::MAX)
            });
            let grant_window_turns = st.grant_auto_turns.get_mut(&header.grant).map_or(0, |q| {
                while q.front().is_some_and(|t| *t < window_start) {
                    q.pop_front();
                }
                u32::try_from(q.len()).unwrap_or(u32::MAX)
            });
            let _ = grant_window_turns;
            let per_thread_turns = st
                .thread_auto_turns
                .get(&(header.grant.clone(), body.thread.clone()))
                .copied()
                .unwrap_or(0);
            // Per-thread only (AUTO-LIVE-001): the per-grant window feeds G8, never G9. A human
            // turn budget that ran out trips the loop breaker exactly like the hard cap.
            // For same-PC loopback, the sender already atomically pre-charged the current request
            // into `thread_turns_used`, so the final permitted turn has `used == budget` (ES-09).
            let budget_spent = st.thread_budgets.get(&body.thread).is_some_and(|b| {
                let used = st.thread_turns_used.get(&body.thread).copied().unwrap_or(0);
                if is_loopback { used > *b } else { used >= *b }
            });
            let turns = if budget_spent {
                per_thread_turns.max(self.limits().max_auto_round_trips_per_thread)
            } else {
                per_thread_turns
            };
            let repeats = req_digest.map_or(0, |digest| {
                st.repeats
                    .get(&header.grant)
                    .filter(|(last, _)| *last == digest)
                    .map_or(0, |(_, n)| *n)
            });
            (st.paused, open_ticket, window, turns, repeats)
        };
        let (live_confinement_active, act_grant) = self
            .live_context(
                grant.as_ref(),
                body,
                &header.from,
                evidence,
                repo_policy.as_ref(),
            )
            .await;
        let ctx = InboundContext {
            now,
            limits: self.limits(),
            already_seen: false,
            sender_pinned,
            grant: grant.as_ref(),
            matching_open_ticket: open_ticket,
            owner_paused: paused || force_hold,
            window_requests: if force_hold { 0 } else { window },
            budget_exceeded: false,
            thread_auto_turns: if force_hold { 0 } else { turns },
            identical_repeat_count: if force_hold { 0 } else { repeats },
            repo_policy: repo_policy.as_ref(),
            live_confinement_active,
            act_grant,
        };
        evaluate_inbound(opened, body, &ctx)
    }

    /// Proof-of-hook confinement for the target session's endpoint and, for action requests,
    /// the unforgeable `ActGrant` from the effective action policy.
    async fn live_context(
        &self,
        grant: Option<&GrantSnapshot>,
        body: &EnvelopeBody,
        from: &DeviceAddr,
        evidence: &OriginEvidence,
        repo_policy: Option<&RepoPolicy>,
    ) -> (bool, Option<agentchat_policy::ActGrant>) {
        let BodyKind::Request(req) = &body.kind else {
            return (false, None);
        };
        let Some(g) = grant else {
            return (false, None);
        };
        let Ok(Some(session)) = self.inner.store.get_shared_session(&g.session).await else {
            return (false, None);
        };
        let guard = self.guard_status(&session.endpoint);
        let active = guard == GuardStatus::Enforced;
        // Fail-closed: NEVER mint an ActGrant for any group-chat request (ICR GROUP-CHAT-001).
        if req.room.is_some() || req.intent != Intent::RequestAction {
            return (active, None);
        }
        let policy = g
            .action_policy
            .unwrap_or_else(|| self.effective_action_policy(&session));
        let own = self.classify_origin(from, Some(evidence)).await.is_own();
        (active, authorize_action(guard, policy, own, repo_policy))
    }

    /// After a restart the in-memory ticket table is empty; a reply/status for a still-open
    /// persisted task from the owner of the matching received share re-creates the ticket,
    /// restoring its persisted asker `endpoint` so the original session is rung and notified.
    async fn recover_outbound_ticket(&self, header: &EnvelopeHeader, body: &EnvelopeBody) {
        if !matches!(body.kind, BodyKind::Reply(_) | BodyKind::Status(_))
            || self.state().tickets.contains_key(&body.task)
        {
            return;
        }
        let Ok(Some((state, reason, _))) = self.inner.store.task_get(&body.task).await else {
            return;
        };
        if !matches!(
            state,
            TaskState::Submitted
                | TaskState::Working
                | TaskState::InputRequired
                | TaskState::AuthRequired
        ) {
            return;
        }
        let persisted = self.state().outbound_tickets.get(&body.task).cloned();
        if let Some(stored) = persisted {
            // Strict correlation against persisted outbound metadata (ES-65): never fall through
            // to a different share if saved ownership metadata disagrees.
            let matches_stored = stored.peer == header.from
                && stored.grant == header.grant
                && stored.thread == body.thread
                && stored.session.as_ref().is_none_or(|expected| {
                    body.target.as_ref().is_none_or(|actual| actual == expected)
                });
            if !matches_stored {
                return;
            }
            self.state().tickets.insert(
                body.task.clone(),
                Ticket {
                    task: body.task.clone(),
                    thread: stored.thread,
                    direction: Direction::Outbound,
                    peer: stored.peer,
                    grant: stored.grant,
                    session: stored.session,
                    endpoint: stored.endpoint,
                    intent: stored.intent,
                    state,
                    reason,
                    reply_text: None,
                    provenance: None,
                    reply_source: PeerOrigin::Peer,
                    reply_from: None,
                    origin_evidence: None,
                    seq: body.seq,
                    created_at: stored.created_at,
                    waiting: 0,
                    content_waiters: 0,
                    live_approved: false,
                    reply_optional: false,
                    room_session: None,
                    room_host: None,
                    room_author_label: None,
                },
            );
            return;
        }
        let Some(target) = body.target.as_ref() else {
            return;
        };
        let Some(share) = self
            .inner
            .store
            .list_received_shares()
            .await
            .unwrap_or_default()
            .into_iter()
            .find(|r| r.grant == header.grant && &r.session == target && r.owner == header.from)
        else {
            return;
        };
        self.state().tickets.insert(
            body.task.clone(),
            Ticket {
                task: body.task.clone(),
                thread: body.thread.clone(),
                direction: Direction::Outbound,
                peer: header.from.clone(),
                grant: share.grant,
                session: Some(target.clone()),
                endpoint: None,
                intent: Intent::Ask,
                state,
                reason,
                reply_text: None,
                provenance: None,
                reply_source: PeerOrigin::Peer,
                reply_from: None,
                origin_evidence: None,
                seq: body.seq,
                created_at: self.now(),
                waiting: 0,
                content_waiters: 0,
                live_approved: false,
                reply_optional: false,
                room_session: None,
                room_host: None,
                room_author_label: None,
            },
        );
    }

    async fn handle_policy(
        &self,
        opened: Opened,
        body: EnvelopeBody,
        evidence: OriginEvidence,
    ) -> InboundOutcome {
        let header = opened.header().clone();
        self.recover_outbound_ticket(&header, &body).await;
        let has_valid_grant = if matches!(body.kind, BodyKind::Request(_)) {
            self.effective_grant(&header.grant, &body).await.is_some()
        } else {
            false
        };
        let verdict = self.evaluate(&opened, &body, false, &evidence).await;
        let receipt = match &verdict {
            InboundVerdict::Deliver(c) => c.receipt().clone(),
            InboundVerdict::Hold(c) => c.receipt().clone(),
            InboundVerdict::Reject { receipt, .. } | InboundVerdict::Drop { receipt } => {
                receipt.clone()
            }
        };
        // Fail closed if the tamper-evident audit log cannot record this inbound verdict.
        if let Err(err) = self.inner.store.audit_append(&receipt).await {
            tracing::error!(
                target: "agentchat::inbound",
                %err,
                envelope = %header.id,
                "audit_append failed; failing closed without routing message"
            );
            return InboundOutcome::Retry;
        }
        // Allocate per-grant rate & repeat digest state ONLY for valid grants, with bounded eviction.
        if has_valid_grant && let BodyKind::Request(req) = &body.kind {
            let now = self.now();
            let window_start = now.saturating_sub_secs(u64::from(self.limits().rate_window_s));
            let digest = self.request_repeat_digest(&header, req);
            let rate_cap = (self.limits().grant_requests_per_window as usize + 8).max(64);
            {
                let mut st = self.state();
                if !st.rate.contains_key(&header.grant) && st.rate.len() >= MAX_TRACKED_GRANTS {
                    st.rate.retain(|_, q| {
                        while q.front().is_some_and(|t| *t < window_start) {
                            q.pop_front();
                        }
                        !q.is_empty()
                    });
                    if st.rate.len() >= MAX_TRACKED_GRANTS
                        && let Some(oldest) = st.rate.keys().next().cloned()
                    {
                        st.rate.remove(&oldest);
                    }
                }
                let q = st.rate.entry(header.grant.clone()).or_default();
                while q.front().is_some_and(|t| *t < window_start) {
                    q.pop_front();
                }
                if q.len() >= rate_cap {
                    q.pop_front();
                }
                q.push_back(now);

                if !st.repeats.contains_key(&header.grant)
                    && st.repeats.len() >= MAX_TRACKED_GRANTS
                    && let Some(oldest) = st.repeats.keys().next().cloned()
                {
                    st.repeats.remove(&oldest);
                }
                let entry = st
                    .repeats
                    .entry(header.grant.clone())
                    .or_insert_with(|| ([0u8; 32], 0));
                if entry.1 > 0 && entry.0 == digest {
                    entry.1 = entry.1.saturating_add(1);
                } else {
                    *entry = (digest, 1);
                }
            }
            self.persist_rate_state().await;
        }
        let raw_legacy_inform = matches!(
            &body.kind,
            BodyKind::Request(req) if req.intent == Intent::Inform
        );
        match verdict {
            InboundVerdict::Deliver(delivery) => {
                if raw_legacy_inform {
                    let mut st = self.state();
                    st.legacy_inform_inbound = st.legacy_inform_inbound.saturating_add(1);
                }
                if !self.route_delivery(opened, delivery, evidence).await {
                    return InboundOutcome::Retry;
                }
            }
            InboundVerdict::Hold(held) => {
                if raw_legacy_inform {
                    let mut st = self.state();
                    st.legacy_inform_inbound = st.legacy_inform_inbound.saturating_add(1);
                }
                let is_room_req = matches!(
                    &held.get().body.kind,
                    BodyKind::Request(r) if r.room.is_some()
                );
                let effective_evidence = (!is_room_req).then_some(evidence);
                self.open_inbound_ticket(&header, &held.get().body, effective_evidence.clone())
                    .await;
                if self
                    .register_hold(
                        held,
                        None,
                        Vec::new(),
                        None,
                        Some(opened),
                        effective_evidence,
                    )
                    .await
                    .is_err()
                {
                    return InboundOutcome::Retry;
                }
            }
            InboundVerdict::Reject {
                code, send_receipt, ..
            } => {
                if send_receipt && matches!(body.kind, BodyKind::Request(_)) {
                    self.send_status(
                        &header.from,
                        &header.grant,
                        &body,
                        TaskState::Rejected,
                        Some(code),
                    )
                    .await;
                }
                self.record_activity(
                    agentchat_server_contract::ActivityEventKind::BlockedByPolicy,
                    format!("Blocked an incoming message ({code:?})."),
                    None,
                    0,
                    Some(&header.from),
                    body.target.as_ref(),
                );
            }
            InboundVerdict::Drop { .. } => {}
        }
        InboundOutcome::Processed
    }

    pub(crate) async fn open_inbound_ticket(
        &self,
        header: &EnvelopeHeader,
        body: &EnvelopeBody,
        origin_evidence: Option<OriginEvidence>,
    ) {
        let BodyKind::Request(req) = &body.kind else {
            return;
        };
        let resolved_session = match &body.target {
            Some(s) => Some(s.clone()),
            None => self
                .inner
                .store
                .grant(&header.grant)
                .await
                .ok()
                .flatten()
                .map(|g| g.session),
        };
        let endpoint = match &resolved_session {
            Some(s) => self.session_record(s).await.ok().map(|r| r.endpoint),
            None => None,
        };
        let (reply_optional, room_session) = match &req.room {
            Some(rt) => (!rt.reply_expected, Some(rt.session.clone())),
            None => (false, None),
        };
        let effective_evidence = if req.room.is_some() {
            None
        } else {
            origin_evidence
        };
        let ticket = Ticket {
            task: body.task.clone(),
            thread: body.thread.clone(),
            direction: Direction::Inbound,
            peer: header.from.clone(),
            grant: header.grant.clone(),
            session: resolved_session,
            endpoint,
            intent: canonical_request_intent(req.intent),
            state: TaskState::Working,
            reason: None,
            reply_text: None,
            provenance: None,
            reply_source: PeerOrigin::Peer,
            reply_from: None,
            origin_evidence: effective_evidence,
            seq: body.seq,
            created_at: self.now(),
            waiting: 0,
            content_waiters: 0,
            live_approved: false,
            reply_optional,
            room_session,
            room_host: None,
            room_author_label: None,
        };
        let _ = self
            .inner
            .store
            .task_set(&body.task, TaskState::Working, None, None)
            .await;
        self.state().tickets.insert(body.task.clone(), ticket);
        self.bump();
    }

    async fn route_delivery(
        &self,
        opened: Opened,
        delivery: Cleared<InboundDelivery>,
        evidence: OriginEvidence,
    ) -> bool {
        let header = opened.header().clone();
        let is_loopback = matches!(evidence, OriginEvidence::LocalLoopback { .. });
        match delivery.get().route {
            Route::ReplyToAsker => self.on_reply(&header, &delivery, evidence).await,
            Route::NoteNoWake => match delivery.get().body.kind.clone() {
                BodyKind::Status(status) => self.on_status(&header, &delivery, status).await,
                _ => true,
            },
            Route::AutoAnswer(mode) => {
                if let Some(ok) = self.hub_handle_room_request(&opened, &delivery).await {
                    return ok;
                }
                if let BodyKind::Request(req) = &delivery.get().body.kind
                    && let Some(room_tag) = &req.room
                    && !room_tag.reply_expected
                {
                    // Non-live answering modes (`SharedContextOnly` / `ReadOnlySideHelper`)
                    // never auto-answer a `reply_optional` group post: store it quietly in inbox.
                    if let Some(sid) = delivery.get().effective_target().cloned()
                        && let Ok(session) = self.session_record(&sid).await
                        && !session.stopped
                    {
                        let (room_title, from_label, to_label, participants, host_addr) = self
                            .guest_room_inbound_meta(
                                &header,
                                &delivery.get().body.thread,
                                room_tag,
                            );
                        self.state().inbox.push(InboxEntry {
                            endpoint: Some(session.endpoint),
                            item: InboxItem {
                                ticket: delivery.get().body.task.clone(),
                                thread: delivery.get().body.thread.clone(),
                                from_display: from_label,
                                intent: Intent::Ask,
                                framed_text: delivery.get().sanitized_text.clone(),
                                received_at: self.now(),
                                turns_remaining: None,
                                source: PeerOrigin::Peer,
                                from_device: None,
                                item_kind: Some(InboxItemKind::Request),
                                room: Some(room_title),
                                to: Some(to_label),
                                participants,
                                reply_expected: Some(false),
                            },
                            is_note: false,
                            lease: None,
                            nudged: false,
                            last_ring_floor: false,
                            peer: Some(header.from.clone()),
                            live_capability: None,
                            session_closed_title: None,
                            origin_evidence: None,
                            peer_route_grant: Some(header.grant.clone()),
                            session: Some(sid),
                            seq: delivery.get().body.seq,
                            reply_optional: true,
                            quiet_ride_along: room_tag.quiet,
                            room_session: Some(room_tag.session.clone()),
                            room_host: Some(host_addr),
                        });
                        self.persist_inbox().await;
                        self.bump();
                    }
                    return true;
                }
                let is_room_req = matches!(
                    &delivery.get().body.kind,
                    BodyKind::Request(r) if r.room.is_some()
                );
                let eff_ev = (!is_room_req).then(|| evidence.clone());
                self.open_inbound_ticket(&header, &delivery.get().body, eff_ev)
                    .await;
                if !is_loopback && let BodyKind::Request(req) = &delivery.get().body.kind {
                    self.note_thread_request(&delivery.get().body.thread, req.turn_budget);
                }
                let chips = tripwire::scan(&delivery.get().sanitized_text);
                if chips.is_empty() {
                    self.dispatch_answer(delivery, Some(opened), mode).await;
                } else {
                    // Defense in depth behind policy G12: never auto-answer secret/action asks.
                    self.escalate(
                        &opened,
                        &delivery,
                        agentchat_policy::HoldReason::SensitiveContent,
                        chips,
                        None,
                    )
                    .await;
                }
                true
            }
            Route::AutoLiveReadOnly => {
                if let Some(ok) = self.hub_handle_room_request(&opened, &delivery).await {
                    return ok;
                }
                self.on_auto_live(&opened, delivery, false, evidence).await
            }
            Route::AutoLiveAct => {
                if let Some(ok) = self.hub_handle_room_request(&opened, &delivery).await {
                    return ok;
                }
                self.on_auto_live(&opened, delivery, true, evidence).await
            }
            // Unreachable from `evaluate_inbound` by construction (only `policy::release`).
            Route::LiveSession => true,
        }
    }

    /// Counts one automatic turn on `(grant, thread)` (G9 loop breaker input, bounded maps).
    pub(crate) fn count_auto_turn(&self, grant: &GrantId, thread: &agentchat_protocol::ThreadId) {
        let now = self.now();
        let window_start = now.saturating_sub_secs(u64::from(self.limits().rate_window_s));
        let mut st = self.state();
        if !st.grant_auto_turns.contains_key(grant)
            && st.grant_auto_turns.len() >= MAX_TRACKED_GRANTS
            && let Some(oldest) = st.grant_auto_turns.keys().next().cloned()
        {
            st.grant_auto_turns.remove(&oldest);
        }
        let cap = (self.limits().max_auto_round_trips_per_thread as usize + 8).max(32);
        let q = st.grant_auto_turns.entry(grant.clone()).or_default();
        while q.front().is_some_and(|t| *t < window_start) {
            q.pop_front();
        }
        if q.len() >= cap {
            q.pop_front();
        }
        q.push_back(now);
        let key = (grant.clone(), thread.clone());
        if let Some(count) = st.thread_auto_turns.get_mut(&key) {
            *count = count.saturating_add(1);
        } else {
            while st.thread_auto_turns.len() >= MAX_TRACKED_THREADS {
                if let Some(oldest) = st.thread_auto_turns_order.pop_front() {
                    st.thread_auto_turns.remove(&oldest);
                } else {
                    break;
                }
            }
            st.thread_auto_turns.insert(key.clone(), 1);
            st.thread_auto_turns_order.push_back(key);
        }
    }

    /// `Route::AutoLiveReadOnly` / `Route::AutoLiveAct`: queue the sanitized request for the live
    /// session and ring it (FIFO: only when no other confined turn is running there).
    async fn on_auto_live(
        &self,
        opened: &Opened,
        delivery: Cleared<InboundDelivery>,
        act_grant_authorized: bool,
        evidence: OriginEvidence,
    ) -> bool {
        let header = opened.header().clone();
        let d = delivery.get().clone();
        let is_loopback = matches!(evidence, OriginEvidence::LocalLoopback { .. });
        let BodyKind::Request(req) = &d.body.kind else {
            return true;
        };
        let is_room_msg = req.room.is_some();
        // Defense in depth behind policy G12: never auto-route secret/action asks.
        let chips = tripwire::scan(&d.sanitized_text);
        if !chips.is_empty() {
            let eff_ev = (!is_room_msg).then_some(evidence);
            self.open_inbound_ticket(&header, &d.body, eff_ev).await;
            self.escalate(
                opened,
                &delivery,
                agentchat_policy::HoldReason::SensitiveContent,
                chips,
                None,
            )
            .await;
            return true;
        }
        let Some(session_id) = d.effective_target().cloned() else {
            self.reject_request(&delivery, ReasonCode::PolicyDenied)
                .await;
            return true;
        };
        let Ok(session) = self.session_record(&session_id).await else {
            self.reject_request(&delivery, ReasonCode::NotAuthorized)
                .await;
            return true;
        };
        if session.stopped {
            self.reject_request(&delivery, ReasonCode::NotAuthorized)
                .await;
            return true;
        }
        // Convert hub auto-streak pause notice delivered over `Request` into a clean `DaemonNotice`.
        if let Some(room_tag) = &req.room
            && room_tag.author.is_none()
            && !room_tag.reply_expected
            && d.sanitized_text == agentchat_policy::guidance::GROUP_AUTO_PAUSED_NOTICE
        {
            let (room_title, _, _, participants, host_addr) =
                self.guest_room_inbound_meta(&header, &d.body.thread, room_tag);
            self.emit_room_daemon_notice(
                &session.endpoint,
                &room_title,
                agentchat_policy::guidance::GROUP_AUTO_PAUSED_NOTICE.to_string(),
                participants,
                Some(room_tag.session.clone()),
                Some(host_addr),
            )
            .await;
            return true;
        }
        let capability = if is_room_msg {
            ConfineCapability::ReadOnly
        } else if act_grant_authorized {
            ConfineCapability::WorkspaceActions
        } else {
            self.live_ask_capability(&session)
        };
        let room_meta = req.room.as_ref().map(|rt| {
            let (room_title, from_label, to_label, participants, host_addr) =
                self.guest_room_inbound_meta(&header, &d.body.thread, rt);
            (
                rt.clone(),
                room_title,
                from_label,
                to_label,
                participants,
                host_addr,
            )
        });
        let was_uncertain = self.state().uncertain_ring_tasks.contains(&d.body.task);
        let existing_inbox = self.state().inbox.iter().any(|e| {
            e.item.ticket == d.body.task
                && e.endpoint.as_ref() == Some(&session.endpoint)
                && (e.live_capability.is_some() || e.item.item_kind == Some(InboxItemKind::Request))
        });
        let effective_evidence = (!is_room_msg).then(|| evidence.clone());
        self.open_inbound_ticket(&header, &d.body, effective_evidence.clone())
            .await;
        let stored_ticket = {
            let mut st = self.state();
            if let Some(t) = st.tickets.get_mut(&d.body.task) {
                t.live_approved = true;
                t.endpoint = Some(session.endpoint.clone());
                t.session = Some(session_id.clone());
                if let Some((ref rt, _, ref from_label, _, _, ref host_addr)) = room_meta {
                    t.reply_optional = !rt.reply_expected;
                    t.room_session = Some(rt.session.clone());
                    t.room_host = Some(host_addr.clone());
                    t.room_author_label = Some(from_label.clone());
                    t.origin_evidence = None;
                }
                if was_uncertain {
                    t.state = TaskState::DeliveryUncertain;
                }
                Some(t.clone())
            } else {
                None
            }
        };
        if let Some(t) = &stored_ticket {
            self.record_stored_inbound_ticket(t).await;
        }
        if !existing_inbox {
            self.count_auto_turn(&d.grant, &d.body.thread);
            let turns_remaining = if is_loopback {
                self.turns_remaining(&d.body.thread)
            } else {
                self.note_thread_request(&d.body.thread, req.turn_budget)
            };
            let (
                source,
                from_display,
                from_device,
                room_title,
                to_label,
                participants,
                reply_expected,
                quiet_ride_along,
                room_session,
                room_host,
            ) = if let Some((
                ref rt,
                ref title,
                ref from_label,
                ref to_lbl,
                ref parts,
                ref host_addr,
            )) = room_meta
            {
                (
                    PeerOrigin::Peer,
                    from_label.clone(),
                    None,
                    Some(title.clone()),
                    Some(to_lbl.clone()),
                    parts.clone(),
                    Some(rt.reply_expected),
                    rt.quiet,
                    Some(rt.session.clone()),
                    Some(host_addr.clone()),
                )
            } else {
                let source = self.classify_origin(&d.from, Some(&evidence)).await;
                let (from_display, from_device) = self
                    .format_sender_label(source, &d.from, Some(&evidence), Some(&d.grant), None)
                    .await;
                (
                    source,
                    from_display,
                    from_device,
                    None,
                    None,
                    Vec::new(),
                    None,
                    false,
                    None,
                    None,
                )
            };
            let reply_optional = reply_expected == Some(false);
            {
                let mut st = self.state();
                // LEGACY-INFORM-COMPAT (L-011): if a pre-upgrade crash committed a closed
                // `InboxItemKind::Inform` note before marking the envelope processed, replace it
                // cleanly with this live Request entry rather than leaving a duplicate note.
                st.inbox.retain(|e| {
                    !(e.item.ticket == d.body.task
                        && e.endpoint.as_ref() == Some(&session.endpoint)
                        && e.item.item_kind == Some(InboxItemKind::Inform))
                });
                st.live_deliveries
                    .insert(d.body.task.clone(), delivery.clone());
                st.inbox.push(InboxEntry {
                    endpoint: Some(session.endpoint.clone()),
                    item: InboxItem {
                        ticket: d.body.task.clone(),
                        thread: d.body.thread.clone(),
                        from_display: from_display.clone(),
                        intent: canonical_request_intent(req.intent),
                        framed_text: d.sanitized_text.clone(),
                        received_at: self.now(),
                        turns_remaining,
                        source,
                        from_device,
                        item_kind: Some(InboxItemKind::Request),
                        room: room_title,
                        to: to_label,
                        participants,
                        reply_expected,
                    },
                    is_note: false,
                    lease: None,
                    nudged: false,
                    last_ring_floor: false,
                    peer: Some(d.from.clone()),
                    live_capability: Some(capability),
                    session_closed_title: None,
                    origin_evidence: effective_evidence,
                    peer_route_grant: Some(d.grant.clone()),
                    session: Some(session.id.clone()),
                    seq: d.body.seq,
                    reply_optional,
                    quiet_ride_along,
                    room_session: room_session.clone(),
                    room_host: room_host.clone(),
                });
            }
            if self.persist_inbox_strict().await.is_err() {
                self.state().inbox.retain(|e| e.item.ticket != d.body.task);
                return false;
            }
            self.persist_live_deliveries().await;
            let persist_engine = self.clone();
            self.inner.tasks.spawn(async move {
                persist_engine.persist_rate_state().await;
            });
            let title = sanitize_label(&session.title, MAX_LABEL_CHARS, "a shared session");
            self.record_local_activity(
                format!("{from_display} messaged your open agent on {title}"),
                Some(from_display.clone()),
                Some(agentchat_protocol::AnsweringMode::LiveReadOnly),
                0,
            );
            if !was_uncertain && !quiet_ride_along {
                let incoming_route = match (room_host, room_session) {
                    (Some(host), Some(rs)) => {
                        crate::origin::PeerRouteKey::Room { host, session: rs }
                    }
                    _ => self.peer_route_key(&d.from, Some(&d.grant)),
                };
                let busy = match self.confined_turn(&session.endpoint) {
                    None => false,
                    Some(turn) => {
                        let turn_route = self.peer_route_key_for_turn(&turn);
                        !(turn.phase == agentchat_policy::confine::ConfinePhase::Cooling
                            && turn_route == incoming_route)
                    }
                };
                if !busy {
                    self.ring_live(&session.endpoint, &delivery, Some(&from_display))
                        .await;
                }
            }
        } else {
            self.state()
                .live_deliveries
                .insert(d.body.task.clone(), delivery.clone());
            self.persist_live_deliveries().await;
        }
        self.bump();
        true
    }

    async fn on_reply(
        &self,
        header: &EnvelopeHeader,
        delivery: &Cleared<InboundDelivery>,
        evidence: OriginEvidence,
    ) -> bool {
        let d = delivery.get();
        let BodyKind::Reply(reply) = &d.body.kind else {
            return true;
        };
        if let Some(ok) = self.hub_handle_room_reply(header, delivery).await {
            return ok;
        }
        let task = d.body.task.clone();
        let ticket_room_info = self.ticket(&task).and_then(|t| {
            t.room_session
                .clone()
                .map(|rs| (rs, t.room_host.clone(), t.room_author_label.clone()))
        });
        let is_room_reply = reply.author.is_some() || ticket_room_info.is_some();
        let (source, from_display, from_device, effective_evidence, room_title, participants) =
            if is_room_reply {
                let gr_meta = self.state().guest_rooms.get(&d.grant).cloned();
                let hr_meta = ticket_room_info
                    .as_ref()
                    .and_then(|(rs, _, _)| self.state().host_rooms.get(rs).cloned());
                let from_label = if let Some(author) = &reply.author {
                    crate::room::format_member_label(&author.handle, &author.display_name)
                } else if let Some((_, _, Some(label))) = &ticket_room_info {
                    label.clone()
                } else if let Some(ref gr) = gr_meta {
                    gr.members
                        .iter()
                        .find(|m| m.host)
                        .map(|m| crate::room::format_member_label(&m.handle, &m.display_name))
                        .unwrap_or_else(|| "host".to_string())
                } else {
                    self.format_sender_label(PeerOrigin::Peer, &d.from, None, Some(&d.grant), None)
                        .await
                        .0
                };
                let (r_title, parts) = if let Some(ref gr) = gr_meta {
                    (
                        Some(gr.title.clone()),
                        crate::room::roster_participant_labels(&gr.members),
                    )
                } else if let Some(ref hr) = hr_meta {
                    let roster = self.host_room_roster_members(hr).await;
                    (
                        Some(hr.title.clone()),
                        crate::room::roster_participant_labels(&roster),
                    )
                } else {
                    (None, Vec::new())
                };
                (PeerOrigin::Peer, from_label, None, None, r_title, parts)
            } else {
                let source = self.classify_origin(&d.from, Some(&evidence)).await;
                let (from_display, from_device) = self
                    .format_sender_label(source, &d.from, Some(&evidence), Some(&d.grant), None)
                    .await;
                (
                    source,
                    from_display,
                    from_device,
                    Some(evidence),
                    None,
                    Vec::new(),
                )
            };
        let (endpoint, content_waiters, thread_label) = {
            let mut st = self.state();
            let Some(t) = st
                .tickets
                .get_mut(&task)
                .filter(|t| ticket_matches_response(t, header, &d.body))
            else {
                return true;
            };
            t.state = TaskState::Completed;
            t.reason = None;
            t.reply_text = Some(d.sanitized_text.clone());
            t.provenance = Some(reply.provenance.clone());
            t.reply_source = source;
            t.reply_from = Some(from_display.clone());
            t.origin_evidence = effective_evidence.clone();
            let res = (t.endpoint.clone(), t.content_waiters, t.session.clone());
            // Keep outbound_tickets entry until terminal retention pruning so a parked
            // SEP-2663 `ask` Task reconnecting right after a restart can still retrieve the
            // terminal outcome instead of `NotFound` (astra-21).
            res
        };
        let turns_remaining = self.turns_remaining(&d.body.thread);
        let already_in_inbox = self
            .state()
            .inbox
            .iter()
            .any(|e| e.item.ticket == task && e.item.item_kind == Some(InboxItemKind::Reply));
        // Always persist the unread reply in the encrypted inbox BEFORE waking waiters so a
        // dropped IPC write, timeout, or notice-only waiter can never lose the reply (ES-36, ES-47).
        if !already_in_inbox {
            self.state().inbox.push(InboxEntry {
                endpoint: endpoint.clone(),
                item: InboxItem {
                    ticket: task.clone(),
                    thread: d.body.thread.clone(),
                    from_display: from_display.clone(),
                    intent: Intent::Inform,
                    framed_text: d.sanitized_text.clone(),
                    received_at: self.now(),
                    turns_remaining,
                    source,
                    from_device,
                    item_kind: Some(InboxItemKind::Reply),
                    room: room_title,
                    to: None,
                    participants,
                    reply_expected: None,
                },
                is_note: false,
                lease: None,
                nudged: false,
                last_ring_floor: false,
                peer: Some(d.from.clone()),
                live_capability: None,
                session_closed_title: None,
                origin_evidence: effective_evidence,
                peer_route_grant: Some(d.grant.clone()),
                session: None,
                seq: 0,
                reply_optional: false,
                quiet_ride_along: false,
                room_session: ticket_room_info.as_ref().map(|(rs, _, _)| rs.clone()),
                room_host: ticket_room_info.and_then(|(_, rh, _)| rh),
            });
            if self.persist_inbox_strict().await.is_err() {
                self.state().inbox.retain(|e| {
                    !(e.item.ticket == task && e.item.item_kind == Some(InboxItemKind::Reply))
                });
                return false;
            }
        }
        self.persist_outbound_tickets().await;
        let _ = self
            .inner
            .store
            .task_set(&task, TaskState::Completed, None, Some(&d.sanitized_text))
            .await;
        self.bump();
        let label = self.received_title(thread_label.as_ref()).await;
        if content_waiters > 0 {
            self.record_local_activity(
                format!("{from_display} replied on {label} (delivered)"),
                Some(from_display),
                reply.provenance.mode,
                reply.provenance.redactions,
            );
            return true;
        }
        let mut delivered_live = false;
        if let Some(ref ep) = endpoint
            && !self.state().uncertain_ring_tasks.contains(&task)
            && let Some(bell) = build_doorbell(delivery, &from_display, &label)
            && let Ok(outcome) = self.ring_with_ledger(&task, ep, bell).await
        {
            delivered_live = matches!(
                outcome,
                agentchat_connector_api::DeliveryOutcome::Delivered { .. }
            );
            let wake = self.endpoint_wake_path(Some(ep)).await;
            if outcome == agentchat_connector_api::DeliveryOutcome::Queued
                && wake == agentchat_ipc_contract::WakePath::NextTurn
            {
                {
                    let mut st = self.state();
                    if let Some(entry) = st
                        .inbox
                        .iter_mut()
                        .rev()
                        .find(|e| e.endpoint.as_ref() == Some(ep) && e.item.ticket == task)
                    {
                        entry.last_ring_floor = true;
                    }
                }
                self.persist_inbox().await;
            }
        }
        let summary = if delivered_live {
            format!("{from_display} replied on {label} (delivered)")
        } else {
            format!("{from_display} replied on {label}")
        };
        self.record_local_activity(
            summary,
            Some(from_display),
            reply.provenance.mode,
            reply.provenance.redactions,
        );
        true
    }

    async fn received_title(
        &self,
        session: Option<&agentchat_protocol::SharedSessionId>,
    ) -> String {
        let Some(session) = session else {
            return "a shared session".to_string();
        };
        self.inner
            .store
            .list_received_shares()
            .await
            .unwrap_or_default()
            .into_iter()
            .find(|r| &r.session == session)
            .map_or_else(
                || "a shared session".to_string(),
                |r| sanitize_label(&r.title, MAX_LABEL_CHARS, "a shared session"),
            )
    }

    async fn on_status(
        &self,
        header: &EnvelopeHeader,
        delivery: &Cleared<InboundDelivery>,
        status: StatusUpdate,
    ) -> bool {
        let d = delivery.get();
        let task = d.body.task.clone();
        let (known, terminal, wake_info) = {
            let mut st = self.state();
            match st.tickets.get_mut(&task) {
                Some(t) if ticket_matches_response(t, header, &d.body) => {
                    t.state = status.state;
                    t.reason = status.reason;
                    let is_terminal = !t.is_open();
                    // LEGACY-INFORM-COMPAT (L-011): retained for in-flight pre-upgrade outbound
                    // `Inform` tickets settled by an older peer's `on_inform` `Status::Completed`.
                    // Also suppress spurious `DaemonNotice` on `Status::Completed` settling an
                    // outbound group broadcast (`reply_optional == true`).
                    let suppress_completed_notice = (t.intent == Intent::Inform
                        || (t.reply_optional && t.room_session.is_some()))
                        && status.state == TaskState::Completed;
                    let wake = if is_terminal && t.waiting == 0 && !suppress_completed_notice {
                        Some((t.endpoint.clone(), t.session.clone()))
                    } else {
                        None
                    };
                    // Retain outbound_tickets until retention pruning so parked waiters
                    // reconnecting across a restart observe terminal status instead of NotFound.
                    (true, is_terminal, wake)
                }
                _ => (false, false, None),
            }
        };
        if terminal {
            self.persist_outbound_tickets().await;
        }
        if known {
            let _ = self
                .inner
                .store
                .task_set(&task, status.state, status.reason, None)
                .await;
            self.bump();
        }
        if let Some((endpoint, _session)) = wake_info {
            let (from_display, _, _trust_label) = self.peer_trust_label(&d.from).await;
            let detail = match status.reason {
                Some(r) => format!("Request {:?} ({r:?})", status.state),
                None => format!("Request {:?}", status.state),
            };
            let turns_remaining = self.turns_remaining(&d.body.thread);
            self.state().inbox.push(InboxEntry {
                endpoint: endpoint.clone(),
                item: InboxItem {
                    ticket: task.clone(),
                    thread: d.body.thread.clone(),
                    from_display,
                    intent: Intent::Inform,
                    framed_text: detail,
                    received_at: self.now(),
                    turns_remaining,
                    source: PeerOrigin::Peer,
                    from_device: None,
                    item_kind: Some(InboxItemKind::DaemonNotice),
                    room: None,
                    to: None,
                    participants: Vec::new(),
                    reply_expected: None,
                },
                is_note: false,
                lease: None,
                nudged: false,
                last_ring_floor: false,
                peer: Some(d.from.clone()),
                live_capability: None,
                session_closed_title: None,
                origin_evidence: None,
                peer_route_grant: None,
                session: None,
                seq: 0,
                reply_optional: false,
                quiet_ride_along: false,
                room_session: None,
                room_host: None,
            });
            if self.persist_inbox_strict().await.is_err() {
                self.state().inbox.retain(|e| {
                    !(e.item.ticket == task
                        && e.item.item_kind == Some(InboxItemKind::DaemonNotice))
                });
                return false;
            }
            self.bump();
        }
        true
    }
}

/// Shared response correlation check binding an inbound `Reply` or `Status` to the original
/// outbound ticket's direction, peer device, grant, thread, and target session (ES-65).
fn ticket_matches_response(t: &Ticket, header: &EnvelopeHeader, body: &EnvelopeBody) -> bool {
    t.direction == Direction::Outbound
        && t.peer == header.from
        && t.grant == header.grant
        && t.thread == body.thread
        && t.session
            .as_ref()
            .is_none_or(|expected| body.target.as_ref().is_none_or(|actual| actual == expected))
        && t.is_open()
}
