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
    ActionPolicy, BodyKind, Control, DeviceAddr, DevicePublicKeys, EnvelopeBody, EnvelopeHeader,
    EnvelopeId, GrantId, Intent, ReasonCode, RepoPolicy, RoomTag, SealedEnvelope, StatusUpdate,
    TaskState,
};
use serde::{Deserialize, Serialize};

use crate::engine::{
    Direction, Engine, InboxEntry, MAX_LABEL_CHARS, MAX_TRACKED_GRANTS, MAX_TRACKED_THREADS,
    PendingHookProofEntry, Ticket, sanitize_label,
};
use crate::local::LoopbackEnvelope;
use crate::origin::OriginEvidence;
use crate::room::audience::RoomWide;
use crate::room::private::{
    PrivateIntake, ThreadClaim, private_failure_guidance, private_wake_title,
};
use crate::tripwire;

const PENDING_INBOX_INDEX_KEY: &str = "agentchat/pending-inbox-index";
const PENDING_HOOK_PROOF_KEY: &str = "agentchat/pending-hook-proof";
const PENDING_HOOK_PROOF_AAD: &[u8] = b"agentchat/v1/pending-hook-proof";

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
            let already_pending = self.state().pending_inbox_ids.contains(&header.id);
            if !already_pending {
                // `T-25` (`AST-062`): Only resend a receipt for a Duplicate when SQLite confirms
                // the envelope is NOT still pending (`processed_at IS NULL` -> `Ok(Some(false))`).
                // `Ok(None)` occurs for stores without `inbox_is_processed` (default impl) or
                // pruned historical rows still in `seen_envelopes`.
                match self.inner.store.inbox_is_processed(&header.id).await {
                    Ok(Some(true) | None) => {
                        if let Some(tok) = ack_token.take() {
                            let _ = self.inner.link.ack(tok).await;
                        }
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
                    Ok(Some(false)) => {
                        // Previously accepted into SQLite `inbox` with `processed_at IS NULL`
                        // (transient Retry) — fall through to re-process instead of acking!
                    }
                    Err(_) => {
                        if let Some(tok) = ack_token.take() {
                            let _ = self.inner.link.nack(tok).await;
                        }
                        return InboundOutcome::Retry;
                    }
                }
            }
        }
        self.state().pending_inbox_ids.insert(header.id.clone());
        // ACK only after durable inbox acceptance + crash-recovery marker (crash boundary 3).
        if let Some(tok) = ack_token.take() {
            let _ = self.inner.link.ack(tok).await;
        }

        let outcome = self
            .process_accepted_envelope(opened, sender_pinned, evidence, Some(sealed))
            .await;
        if outcome != InboundOutcome::Retry
            && self
                .inner
                .store
                .inbox_mark_processed(&header.id, self.now())
                .await
                .is_ok()
        {
            self.clear_pending_inbox(&header.id).await;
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
        let outcome = self
            .handle_policy(opened, body, evidence, Some(sealed), false)
            .await;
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
        sealed: Option<&SealedEnvelope>,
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
            if outcome == InboundOutcome::Processed && sender_pinned {
                Box::pin(self.note_modern_ttl(&header)).await;
            }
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
        let is_loopback = matches!(evidence, OriginEvidence::LocalLoopback { .. });
        let is_private = match &body.kind {
            BodyKind::Request(req) => req.room.as_ref().is_some_and(|tag| tag.private.is_some()),
            BodyKind::Reply(_) => self
                .state()
                .tickets
                .get(&body.task)
                .is_some_and(|t| t.room.is_private() && t.grant == header.grant),
            _ => false,
        };
        let outcome = self
            .handle_policy(opened, body, evidence, sealed, false)
            .await;
        if outcome == InboundOutcome::Processed && !is_loopback {
            Box::pin(self.note_modern_ttl(&header)).await;
            // A host that delivers private messages supports them. Ask it to confirm instead of
            // inferring the capability from the message (ICR ROOM-PRIVATE-001).
            let me = self.me();
            if is_private && !Self::guest_room_private_ready(&self.state(), &me, &header.grant) {
                Box::pin(self.refresh_host_private_caps(&header.grant)).await;
            }
        }
        // `F-05` rollback re-upgrade self-heal: if a `CAP_TTL_7D_V1`-capable host/owner sent us a
        // 72 h envelope while the server supports 7 d, the host likely downgraded our caps while we
        // were rolled back to `v0.132`. Re-announce our `local_wire_caps()` once per boot so the
        // host immediately restores 7 d TTL and room history replay!
        if outcome == InboundOutcome::Processed
            && !is_loopback
            && header.ttl_s <= agentchat_policy::LEGACY_MAX_TTL_S
        {
            let should_refresh = {
                let mut st = self.state();
                let server_7d = st.server_mailbox_ttl_s.is_some_and(|t| t >= 604_800);
                let peer_7d = st
                    .peer_grant_caps
                    .get(&header.grant)
                    .is_some_and(|c| c.contains(agentchat_protocol::CAP_TTL_7D_V1));
                if server_7d && peer_7d && !st.boot_announced_wire_caps.contains(&header.grant) {
                    st.boot_announced_wire_caps.insert(header.grant.clone());
                    true
                } else {
                    false
                }
            };
            if should_refresh {
                self.reannounce_room_caps_for_grant(&header.grant).await;
            }
        }
        outcome
    }

    /// Records that the peer behind a processed `>72h` envelope handles that lifetime. When this
    /// daemon has lost the matching capability, re-announces itself once per run so the peer
    /// answers with its current ones.
    async fn note_modern_ttl(&self, header: &EnvelopeHeader) {
        if header.ttl_s <= agentchat_policy::LEGACY_MAX_TTL_S {
            return;
        }
        let now = self.now();
        let heal = {
            let mut st = self.state();
            if st.peer_grant_modern_evidence.len() >= crate::engine::MAX_TRACKED_GRANTS
                && !st.peer_grant_modern_evidence.contains_key(&header.grant)
            {
                st.peer_grant_modern_evidence.pop_first();
            }
            st.peer_grant_modern_evidence
                .insert(header.grant.clone(), now);
            let lost = st
                .peer_grant_caps
                .get(&header.grant)
                .is_none_or(|c| !c.contains(agentchat_protocol::CAP_TTL_7D_V1));
            lost && st.boot_ttl_heal_sent.insert(header.grant.clone())
        };
        if heal {
            self.reannounce_room_caps_for_grant(&header.grant).await;
        }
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
        // `T-25` (`AST-051`): Use fallible `try_get_encrypted_secret` so transient store read
        // errors propagate instead of overwriting the index with an empty list!
        let mut index: Vec<EnvelopeId> = self
            .try_get_encrypted_secret(PENDING_INBOX_INDEX_KEY, b"agentchat/v1/pending-inbox-index")
            .await?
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
        let Ok(Some(mut index)) = self
            .try_get_encrypted_secret::<Vec<EnvelopeId>>(
                PENDING_INBOX_INDEX_KEY,
                b"agentchat/v1/pending-inbox-index",
            )
            .await
        else {
            return;
        };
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
    /// after `record_pending_inbox` / `inbox_accept` + `link.ack` and before routing finished.
    pub(crate) async fn resume_pending_inbox(&self) -> usize {
        let index: Vec<EnvelopeId> = {
            let _guard = self.inner.secrets_lock.lock().await;
            match self
                .try_get_encrypted_secret(
                    PENDING_INBOX_INDEX_KEY,
                    b"agentchat/v1/pending-inbox-index",
                )
                .await
            {
                Ok(Some(list)) => list,
                Ok(None) => return 0,
                Err(err) => {
                    tracing::warn!(target: "agentchat::recovery", %err, "deferring pending-inbox resume on transient secret read error");
                    return 0;
                }
            }
        };
        // `T-25` (`AST-040`): Rehydrate `st.pending_inbox_ids` up front so periodic ticks retry
        // any entries that stay pending across transient failures!
        if !index.is_empty() {
            let mut st = self.state();
            for id in &index {
                st.pending_inbox_ids.insert(id.clone());
            }
        }
        let mut resumed = 0usize;
        for envelope_id in index {
            let row: PendingInboxRow = {
                let _guard = self.inner.secrets_lock.lock().await;
                match self
                    .try_get_encrypted_secret(
                        &format!("agentchat/pending-inbox/{envelope_id}"),
                        b"agentchat/v1/pending-inbox",
                    )
                    .await
                {
                    Ok(Some(row)) => row,
                    Ok(None) => {
                        drop(_guard);
                        self.clear_pending_inbox(&envelope_id).await;
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!(target: "agentchat::recovery", %envelope_id, %err, "deferring pending-inbox entry on transient read error");
                        continue;
                    }
                }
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
            // `T-25` (`AST-039`): Check `inbox_is_processed` and ensure `inbox_accept` has
            // recorded `seen_envelopes` BEFORE calling `process_accepted_envelope` so a crash
            // between `record_pending_inbox` and `inbox_accept` can never process an envelope twice!
            match self.inner.store.inbox_is_processed(&envelope_id).await {
                Ok(Some(true)) => {
                    if (sender_pinned || row.sender_pinned)
                        && let Ok(body) = serde_json::from_slice::<EnvelopeBody>(opened.body())
                        && needs_receipt(&body)
                    {
                        self.send_receipt(&header.from, &header.grant, &body, &header.id)
                            .await;
                    }
                    self.clear_pending_inbox(&envelope_id).await;
                    continue;
                }
                Ok(Some(false) | None) => {
                    if self
                        .inner
                        .store
                        .inbox_accept(&row.sealed, &envelope_id, self.now())
                        .await
                        .is_err()
                    {
                        continue;
                    }
                }
                Err(_) => continue,
            }
            let outcome = self
                .process_accepted_envelope(
                    opened,
                    sender_pinned || row.sender_pinned,
                    evidence,
                    Some(&row.sealed),
                )
                .await;
            if outcome != InboundOutcome::Retry
                && self
                    .inner
                    .store
                    .inbox_mark_processed(&envelope_id, self.now())
                    .await
                    .is_ok()
            {
                self.clear_pending_inbox(&envelope_id).await;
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
    ) -> Result<crate::pipeline::outbound::SendOutcome, crate::engine::EngineError> {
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
        let res = self.send_body(to, grant, status, false).await;
        let settled = matches!(
            res,
            Ok(crate::pipeline::outbound::SendOutcome::Sent { .. })
                | Ok(crate::pipeline::outbound::SendOutcome::Blocked(
                    ReasonCode::NotAuthorized | ReasonCode::Expired
                ))
        );
        if settled
            && matches!(
                state,
                TaskState::Completed
                    | TaskState::Rejected
                    | TaskState::Canceled
                    | TaskState::Failed
            )
        {
            self.remove_local_task_bridge(&request.task).await;
        }
        res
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
                self.acknowledge(&of, &header.grant).await;
                self.clear_grant_probe_ledger(&header.grant).await;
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
                caps,
                passive_wake,
            } => {
                // Owner may not be pinned yet (pre-proof keys stay solely in PendingRedeem);
                // `grantee_complete_share` verifies the HMAC proof bound to `pending.owner_keys`.
                match self
                    .grantee_complete_share(
                        header,
                        &share,
                        &grant,
                        &session,
                        proof.as_bytes(),
                        &caps,
                    )
                    .await
                {
                    Ok(()) => {
                        self.record_peer_passive_wake(&grant, passive_wake).await;
                        InboundOutcome::Processed
                    }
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
                        && let Some(ep) = st.pending_pairs.remove(&r.grant)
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
                // Check whether this revocation is one guest leaving an active group chat we host
                // (`T-17` / FABLE-26). If so, `host_room_remove_member` emits the group-leave
                // `DaemonNotice` with remaining roster instead of a duplicate 1:1 `SessionClosed`.
                let is_active_host_room_member = self.is_active_host_room_member(&grant);
                if !is_active_host_room_member {
                    // Enqueue closing notice BEFORE teardown so any parked listener never races to `Idle`.
                    self.enqueue_session_closed_notice(
                        &affected_endpoints,
                        &header.from,
                        &peer_display,
                        &session_title,
                        body,
                    )
                    .await;
                }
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
                if !is_active_host_room_member {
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
                }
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
                passive_wake,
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
                        passive_wake,
                    )
                    .await
                {
                    Ok(()) => InboundOutcome::Processed,
                    Err(
                        crate::engine::EngineError::Internal(_)
                        | crate::engine::EngineError::Unavailable(_),
                    ) => InboundOutcome::Retry,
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
                    Err(
                        crate::engine::EngineError::Internal(_)
                        | crate::engine::EngineError::Unavailable(_),
                    ) => InboundOutcome::Retry,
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
                epoch,
                latest_history_seq,
                caps,
            } if sender_pinned => {
                match self
                    .handle_room_state(crate::room::roster::InboundRoomState {
                        header,
                        grant: &grant,
                        session: &session,
                        rev,
                        epoch,
                        latest_history_seq,
                        caps: &caps,
                        title: &title,
                        members,
                    })
                    .await
                {
                    Ok(()) => {
                        self.clear_grant_probe_ledger(&grant).await;
                        InboundOutcome::Processed
                    }
                    Err(
                        crate::engine::EngineError::Internal(_)
                        | crate::engine::EngineError::Unavailable(_),
                    ) => InboundOutcome::Retry,
                    Err(e) => {
                        tracing::warn!(target: "agentchat::room", %e, "room state rejected");
                        InboundOutcome::Dropped("room state rejected")
                    }
                }
            }
            Control::RoomHistoryRequest {
                grant,
                session,
                after_seq,
                limit,
                epoch,
            } if sender_pinned => {
                match self
                    .handle_room_history_request(header, &grant, &session, after_seq, limit, epoch)
                    .await
                {
                    Ok(()) => InboundOutcome::Processed,
                    Err(
                        crate::engine::EngineError::Internal(_)
                        | crate::engine::EngineError::Unavailable(_),
                    ) => InboundOutcome::Retry,
                    Err(e) => {
                        tracing::warn!(target: "agentchat::room", %e, "room history request rejected");
                        InboundOutcome::Dropped("room history request rejected")
                    }
                }
            }
            Control::RoomPresence {
                grant,
                session,
                connected,
            } if sender_pinned => {
                match self
                    .handle_room_presence(header, &grant, &session, connected)
                    .await
                {
                    Ok(()) => InboundOutcome::Processed,
                    Err(
                        crate::engine::EngineError::Internal(_)
                        | crate::engine::EngineError::Unavailable(_),
                    ) => InboundOutcome::Retry,
                    Err(e) => {
                        tracing::warn!(target: "agentchat::room", %e, "room presence rejected");
                        InboundOutcome::Dropped("room presence rejected")
                    }
                }
            }
            Control::RoomHistoryReplay {
                grant,
                session,
                from_seq,
                to_seq,
                truncated,
                entries,
                epoch,
            } if sender_pinned => {
                match self
                    .handle_room_history_replay(
                        opened, body, &grant, &session, from_seq, to_seq, truncated, entries, epoch,
                    )
                    .await
                {
                    Ok(()) => {
                        self.clear_grant_probe_ledger(&grant).await;
                        InboundOutcome::Processed
                    }
                    Err(
                        crate::engine::EngineError::Internal(_)
                        | crate::engine::EngineError::Unavailable(_),
                    ) => InboundOutcome::Retry,
                    Err(e) => {
                        tracing::warn!(target: "agentchat::room", %e, "room history replay rejected");
                        InboundOutcome::Dropped("room history replay rejected")
                    }
                }
            }
            Control::PeerCaps {
                grant,
                caps,
                passive_wake,
            } if sender_pinned => {
                if grant != header.grant || self.state().revoked_received.contains(&grant) {
                    return InboundOutcome::Dropped("peer caps grant mismatch or revoked");
                }
                let now = self.now();
                let mut authorized = false;
                if let Ok(received) = self.inner.store.list_received_shares().await {
                    for r in &received {
                        if r.grant == grant
                            && r.owner == header.from
                            && !self.is_received_share_expired(r, now).await
                        {
                            authorized = true;
                            break;
                        }
                    }
                }
                if !authorized {
                    authorized = self
                        .inner
                        .store
                        .grant(&grant)
                        .await
                        .ok()
                        .flatten()
                        .is_some_and(|g| {
                            !g.revoked
                                && g.expires_at.is_none_or(|exp| exp > now)
                                && g.grantee_devices.contains(&header.from)
                        });
                }
                if !authorized {
                    InboundOutcome::Dropped("peer caps unauthorized")
                } else {
                    self.record_peer_grant_caps(&grant, &caps).await;
                    self.record_peer_passive_wake(&grant, passive_wake).await;
                    self.clear_grant_probe_ledger(&grant).await;
                    InboundOutcome::Processed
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
        if !agentchat_policy::grant_covers_target(&g.session, body) {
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
        g.action_policy = match (g.action_policy, session.action_policy) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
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
    async fn evaluate_inner(
        &self,
        opened: &Opened,
        body: &EnvelopeBody,
        force_hold: bool,
        evidence: &OriginEvidence,
        is_hook_proof_replay: bool,
    ) -> InboundVerdict {
        let header = opened.header();
        let now = self.now();
        let mut grant = self.effective_grant(&header.grant, body).await;
        // `T-08` / `T-09`: Check verified guest room binding once for per-member mute & G8/G9 normalization.
        let verified_guest_room = match &body.kind {
            BodyKind::Request(req) => req.room.as_ref().and_then(|rt| {
                self.room_binding_for_inbound(header, &rt.session)
                    .map(|gk| (gk, rt))
            }),
            _ => None,
        };
        if let Some((ref gk, rt)) = verified_guest_room {
            let speaker_pid = rt
                .author
                .as_ref()
                .map_or(&header.from.participant, |a| &a.participant);
            if self
                .state()
                .guest_rooms
                .get(gk)
                .is_some_and(|gr| gr.muted_members.contains(speaker_pid))
                && let Some(g) = grant.as_mut()
            {
                g.muted = true;
            }
        }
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
            let raw_window = st.rate.get_mut(&header.grant).map_or(0, |q| {
                while q.front().is_some_and(|t| *t < window_start) {
                    q.pop_front();
                }
                u32::try_from(q.len()).unwrap_or(u32::MAX)
            });
            // `T-09`: Normalize G8 rate window on verified guest room traffic by `(members - 1).max(1)`.
            let window = if let Some((ref gk, _)) = verified_guest_room
                && let Some(gr) = st.guest_rooms.get(gk)
            {
                let other_members =
                    u32::try_from(gr.members.len().saturating_sub(1).max(1)).unwrap_or(1);
                raw_window / other_members
            } else {
                raw_window
            };
            let grant_window_turns = st.grant_auto_turns.get_mut(&header.grant).map_or(0, |q| {
                while q.front().is_some_and(|t| *t < window_start) {
                    q.pop_front();
                }
                u32::try_from(q.len()).unwrap_or(u32::MAX)
            });
            let _ = grant_window_turns;
            // `T-09` & `AC134-15`: G9 loop-breaker handling for verified guest & hub room traffic.
            let mut is_optional_or_quiet_room = false;
            let per_thread_turns = if let Some((_, rt)) = verified_guest_room {
                if !rt.reply_expected || rt.quiet {
                    is_optional_or_quiet_room = true;
                    0
                } else {
                    let speaker_pid = rt.author.as_ref().map_or_else(
                        || header.from.participant.clone(),
                        |a| a.participant.clone(),
                    );
                    let key = (header.grant.clone(), body.thread.clone(), speaker_pid);
                    if !rt.auto {
                        st.room_directed_auto_turns.remove(&key);
                        st.room_directed_auto_turns_order.retain(|k| k != &key);
                        0
                    } else {
                        st.room_directed_auto_turns.get(&key).copied().unwrap_or(0)
                    }
                }
            } else if let BodyKind::Request(req) = &body.kind
                && let Some(rt) = &req.room
                && st
                    .host_rooms
                    .get(&rt.session)
                    .is_some_and(|hr| hr.active && hr.members.contains_key(&header.grant))
            {
                if !rt.reply_expected || rt.quiet {
                    is_optional_or_quiet_room = true;
                    if !rt.auto {
                        let key = (header.grant.clone(), body.thread.clone());
                        st.thread_auto_turns.remove(&key);
                        st.thread_auto_turns_order.retain(|k| k != &key);
                    }
                    0
                } else if !rt.auto {
                    let key = (header.grant.clone(), body.thread.clone());
                    st.thread_auto_turns.remove(&key);
                    st.thread_auto_turns_order.retain(|k| k != &key);
                    0
                } else {
                    st.thread_auto_turns
                        .get(&(header.grant.clone(), body.thread.clone()))
                        .copied()
                        .unwrap_or(0)
                }
            } else {
                st.thread_auto_turns
                    .get(&(header.grant.clone(), body.thread.clone()))
                    .copied()
                    .unwrap_or(0)
            };
            // Per-thread only (AUTO-LIVE-001): the per-grant window feeds G8, never G9. A human
            // turn budget that ran out trips the loop breaker exactly like the hard cap.
            // `AC134-15`: Verified optional/quiet room copies stay outside directed turn budgets.
            let budget_spent = !is_optional_or_quiet_room
                && st.thread_budgets.get(&body.thread).is_some_and(|b| {
                    let used = st.thread_turns_used.get(&body.thread).copied().unwrap_or(0);
                    if is_loopback { used > *b } else { used >= *b }
                });
            let turns = if budget_spent {
                per_thread_turns.max(self.limits().max_auto_round_trips_per_thread)
            } else {
                per_thread_turns
            };
            let repeats = if is_hook_proof_replay {
                0
            } else {
                req_digest.map_or(0, |digest| {
                    st.repeats
                        .get(&header.grant)
                        .filter(|(last, _)| *last == digest)
                        .map_or(0, |(_, n)| *n)
                })
            };
            (st.paused, open_ticket, window, turns, repeats)
        };
        let (live_confinement_active, host_delegated, act_grant) = self
            .live_context(
                grant.as_ref(),
                body,
                &header.from,
                evidence,
                repo_policy.as_ref(),
            )
            .await;
        // Without hooks nobody can keep reads inside the workspace, so the owner's setting is a
        // clamp this session cannot honor.
        let repo_policy = if host_delegated
            && self.account_read_scope() == agentchat_policy::confine::ReadScope::WorkspaceOnly
        {
            Some(RepoPolicy {
                max_action_policy: Some(ActionPolicy::AskBeforeActions),
                ..repo_policy.unwrap_or_default()
            })
        } else {
            repo_policy
        };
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
            host_delegated,
            act_grant,
        };
        evaluate_inbound(opened, body, &ctx)
    }

    /// Proof-of-hook confinement for the target session's endpoint, whether its managed host
    /// confines tools instead, and, for action requests, the unforgeable `ActGrant` from the
    /// effective action policy.
    async fn live_context(
        &self,
        grant: Option<&GrantSnapshot>,
        body: &EnvelopeBody,
        from: &DeviceAddr,
        evidence: &OriginEvidence,
        repo_policy: Option<&RepoPolicy>,
    ) -> (bool, bool, Option<agentchat_policy::ActGrant>) {
        let BodyKind::Request(req) = &body.kind else {
            return (false, false, None);
        };
        let Some(g) = grant else {
            return (false, false, None);
        };
        let Ok(Some(session)) = self.inner.store.get_shared_session(&g.session).await else {
            return (false, false, None);
        };
        let guard = self.guard_status(&session.endpoint);
        let active = guard.confines_tools();
        let delegated = guard == GuardStatus::HostDelegated;
        // Fail-closed: NEVER mint an ActGrant for any group-chat request or active room grant
        // (even when `req.room.is_none()`, `T-13`, ICR GROUP-CHAT-001).
        if req.room.is_some()
            || self.is_grant_in_active_room(&g.id)
            || req.intent != Intent::RequestAction
        {
            return (active, delegated, None);
        }
        let policy = g
            .action_policy
            .unwrap_or_else(|| self.effective_action_policy(&session));
        let own = self.classify_origin(from, Some(evidence)).await.is_own();
        (
            active,
            delegated,
            authorize_action(guard, policy, own, repo_policy),
        )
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
                && response_target_matches(stored.session.as_ref(), &stored.room, body);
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
                    room: stored.room,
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
                room: crate::room::RoomTicketMeta::default(),
            },
        );
    }

    async fn handle_policy(
        &self,
        opened: Opened,
        body: EnvelopeBody,
        evidence: OriginEvidence,
        sealed: Option<&SealedEnvelope>,
        is_hook_proof_replay: bool,
    ) -> InboundOutcome {
        let header = opened.header().clone();
        self.recover_outbound_ticket(&header, &body).await;
        let effective_grant = if matches!(body.kind, BodyKind::Request(_)) {
            self.effective_grant(&header.grant, &body).await
        } else {
            None
        };
        let has_valid_grant = effective_grant.is_some();

        // `T-15` & `T-35` (`FABLE-13`, `OPUS-05`): Intercept hub auto-streak pause notice
        // (`RoomTag.auto_paused_notice` or v0.128 static string) from a verified `GuestRoom` host
        // AFTER header/TTL validation, per-grant rate accounting, fail-closed `audit_append`, and
        // per-room epoch/non-auto debounce.
        if has_valid_grant
            && let BodyKind::Request(req) = &body.kind
            && let Some(rt) = &req.room
            && rt.author.is_none()
            && !rt.reply_expected
            && (rt.auto_paused_notice
                || req.text == agentchat_policy::guidance::GROUP_AUTO_PAUSED_NOTICE
                || req.text == agentchat_policy::guidance::GROUP_AUTO_PAUSED_NOTICE_V0128)
            && let Some(gk) = self.room_binding_for_inbound(&header, &rt.session)
        {
            let now = self.now();
            if let Err((_, note, _)) =
                agentchat_policy::validate_control_envelope(&opened, &body, now, self.limits())
            {
                return InboundOutcome::Dropped(note);
            }
            let sender_ok = matches!(evidence, OriginEvidence::LocalLoopback { .. })
                || self.is_pinned(&header.from).await;
            if sender_ok
                && let Some(g) = effective_grant.as_ref()
                && !g.muted
                && let Ok(session) = self.session_record(&g.session).await
                && !session.stopped
            {
                let rate_limited = {
                    let window_start =
                        now.saturating_sub_secs(u64::from(self.limits().rate_window_s));
                    let max_per_window = self.limits().grant_requests_per_window as usize;
                    let mut st = self.state();
                    let q = st.rate.entry(header.grant.clone()).or_default();
                    while q.front().is_some_and(|t| *t < window_start) {
                        q.pop_front();
                    }
                    if q.len() >= max_per_window {
                        true
                    } else {
                        q.push_back(now);
                        false
                    }
                };
                if rate_limited {
                    return InboundOutcome::Dropped("guest auto_paused_notice rate limited");
                }
                let receipt = agentchat_policy::Receipt {
                    envelope_id: header.id.clone(),
                    evaluated_at: now,
                    stages: Vec::new(),
                    redactions: 0,
                };
                if let Err(err) = self.inner.store.audit_append(&receipt).await {
                    tracing::error!(
                        target: "agentchat::inbound",
                        %err,
                        envelope = %header.id,
                        "audit_append failed on auto_paused_notice; failing closed"
                    );
                    return InboundOutcome::Retry;
                }
                let should_emit = {
                    let mut st = self.state();
                    if let Some(gr) = st.guest_rooms.get_mut(&gk) {
                        if gr.last_pause_notice_epoch == Some(gr.epoch) {
                            false
                        } else {
                            gr.last_pause_notice_epoch = Some(gr.epoch);
                            true
                        }
                    } else {
                        false
                    }
                };
                if !should_emit {
                    return InboundOutcome::Processed;
                }
                let (room_title, _, _, participants, host_addr, _) =
                    self.guest_room_inbound_meta(&header, &body.thread, rt);
                self.persist_rooms().await;
                self.emit_room_daemon_notice(
                    &session.endpoint,
                    &room_title,
                    agentchat_policy::guidance::GROUP_AUTO_PAUSED_NOTICE.to_string(),
                    participants,
                    Some(rt.session.clone()),
                    Some(host_addr),
                )
                .await;
                return InboundOutcome::Processed;
            }
        }

        let verdict = self
            .evaluate_inner(&opened, &body, false, &evidence, is_hook_proof_replay)
            .await;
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
        if !is_hook_proof_replay
            && has_valid_grant
            && let BodyKind::Request(req) = &body.kind
        {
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
        // ICR ROOM-PRIVATE-001: decide who a private group message is for before anything can be
        // shown, held, or relayed.
        let private_intake = match &body.kind {
            BodyKind::Request(req) => req.room.as_ref().and_then(|rt| {
                let private = rt.private.as_ref()?;
                Some(self.classify_private_intake(&header, rt, &private.peer))
            }),
            _ => None,
        };
        let verdict = match private_intake {
            None | Some(PrivateIntake::Own) => verdict,
            Some(intake) => match self.gate_private_transit(verdict, intake) {
                Ok(verdict) => verdict,
                Err(code) => {
                    let _ = self
                        .send_status(
                            &header.from,
                            &header.grant,
                            &body,
                            TaskState::Rejected,
                            Some(code),
                        )
                        .await;
                    return InboundOutcome::Processed;
                }
            },
        };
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
                // `T-08`: Hub transit decoupling — if an active `HostRoom` member sent a non-host-
                // directed room request (broadcast, subset, or member-directed) and the ONLY hold
                // reason is host-personal (`AskMeFirstMode` or `LiveConfinementUnavailable`, NOT
                // `Paused`/`SensitiveContent`), relay to co-members immediately and hold/record
                // ONLY the host's local copy!
                // A private message to this host's own session is not transit: it takes the normal
                // hold and hook-proof paths below. `gate_private_transit` already released the
                // private messages this host only relays.
                let decouple_hub_transit = private_intake.is_none()
                    && matches!(
                        held.get().reason,
                        agentchat_policy::HoldReason::AskMeFirstMode
                            | agentchat_policy::HoldReason::LiveConfinementUnavailable
                    )
                    && match &held.get().body.kind {
                        BodyKind::Request(req) => req.room.as_ref().is_some_and(|rt| {
                            let me = self.me();
                            let is_hub_member =
                                self.state().host_rooms.get(&rt.session).is_some_and(|hr| {
                                    hr.active && hr.members.contains_key(&header.grant)
                                });
                            let is_host_directed = rt.private.as_ref().map_or_else(
                                || {
                                    rt.reply_expected
                                        && (rt.to_sessions.first() == Some(&rt.session)
                                            || (rt.to_sessions.is_empty()
                                                && rt.to.len() == 1
                                                && rt.to[0] == me.participant))
                                },
                                |p| p.peer == rt.session,
                            );
                            is_hub_member && !is_host_directed
                        }),
                        _ => false,
                    };
                if decouple_hub_transit
                    && let Some(delivery) = agentchat_policy::release(
                        held.clone(),
                        agentchat_policy::OwnerDecision::ApproveLive,
                        self.now(),
                    )
                    && let Some(ok) = self.hub_handle_room_request(&delivery, false).await
                {
                    return if ok {
                        InboundOutcome::Processed
                    } else {
                        InboundOutcome::Retry
                    };
                }
                // `F-08`: Suppress duplicate hold if a `RoomHistoryReplay` digest already surfaced
                // this non-directed guest room post before the 7-day mailbox copy arrived (e.g., in
                // `AskMeFirst` or `paused` mode), while keeping directed asks (`reply_expected`) held.
                if let BodyKind::Request(req) = &held.get().body.kind
                    && let Some(room_tag) = &req.room
                    && !room_tag.reply_expected
                    && self
                        .room_binding_for_inbound(&header, &room_tag.session)
                        .is_some()
                    && self.guest_room_already_replayed(&header.grant, &header.id)
                {
                    let (_, _, _, _, _, needs_persist) =
                        self.guest_room_inbound_meta(&header, &held.get().body.thread, room_tag);
                    if needs_persist {
                        self.persist_rooms().await;
                    }
                    return InboundOutcome::Processed;
                }
                let is_verified_room_req = match &held.get().body.kind {
                    BodyKind::Request(r) => r.room.as_ref().is_some_and(|rt| {
                        self.room_binding_for_inbound(&header, &rt.session)
                            .is_some()
                            || self.state().host_rooms.get(&rt.session).is_some_and(|hr| {
                                hr.active && hr.members.contains_key(&header.grant)
                            })
                    }),
                    _ => false,
                };
                let effective_evidence = (!is_verified_room_req).then_some(evidence.clone());
                // `AC134-16` / `F4`: On a confinement-capable daemon, a live request arriving
                // before the endpoint's first verified hook heartbeat (including keyword-bearing
                // asks on an unclamped live session) queues silently in encrypted `pending_hook_proof`
                // with zero modal popup and zero content release, then reruns full PolicyGuard once
                // the endpoint becomes `Enforced`!
                if !is_hook_proof_replay
                    && self.inner.cfg.write_private_file.is_some()
                    && let Some(raw_sealed) = sealed
                    && let Some(ref grant_snap) = effective_grant
                    && !self.state().paused
                    && let Ok(session_rec) = self.session_record(&grant_snap.session).await
                    && !session_rec.stopped
                    && !self.guard_status(&session_rec.endpoint).admits_live()
                {
                    let repo = self.repo_policy_fail_closed(&session_rec);
                    let mut eff_mode = grant_snap.mode.min(session_rec.mode);
                    if let Some(ref p) = repo {
                        if p.disable_auto_answer {
                            eff_mode = agentchat_protocol::AnsweringMode::AskMeFirst;
                        } else if let Some(cap) = p.max_mode {
                            eff_mode = eff_mode.min(cap);
                        }
                    }
                    let explicitly_clamped =
                        self.live_ask_capability(&session_rec) == ConfineCapability::ReadOnly;
                    let defer_for_hook_proof = eff_mode
                        == agentchat_protocol::AnsweringMode::LiveReadOnly
                        && (held.get().reason
                            == agentchat_policy::HoldReason::LiveConfinementUnavailable
                            || (!explicitly_clamped
                                && held.get().reason
                                    == agentchat_policy::HoldReason::SensitiveContent));
                    if defer_for_hook_proof {
                        let now = self.now();
                        let ttl_s = u64::from(header.ttl_s.max(60));
                        let entry = PendingHookProofEntry {
                            task: held.get().body.task.clone(),
                            endpoint: session_rec.endpoint.clone(),
                            session: session_rec.id.clone(),
                            sealed: raw_sealed.clone(),
                            origin_evidence: effective_evidence.clone(),
                            received_at: now,
                            expires_at: now.saturating_add_secs(ttl_s),
                        };
                        self.open_inbound_ticket(
                            &header,
                            &held.get().body,
                            effective_evidence.clone(),
                        )
                        .await;
                        {
                            let mut st = self.state();
                            st.pending_hook_proof.insert(entry.task.clone(), entry);
                        }
                        if self.persist_pending_hook_proof().await.is_err() {
                            self.state()
                                .pending_hook_proof
                                .remove(&held.get().body.task);
                            return InboundOutcome::Retry;
                        }
                        let _ = self
                            .send_status(
                                &header.from,
                                &header.grant,
                                &held.get().body,
                                TaskState::Working,
                                None,
                            )
                            .await;
                        self.bump();
                        return InboundOutcome::Processed;
                    }
                }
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
                    let _ = self
                        .send_status(
                            &header.from,
                            &header.grant,
                            &body,
                            TaskState::Rejected,
                            Some(code),
                        )
                        .await;
                }
                // `T-16`: Skip recording noisy `BlockedByPolicy` activity for late/unsolicited `Status` frames.
                // A private message this host only relays never shows in its own activity either.
                if !matches!(body.kind, BodyKind::Status(_))
                    && private_intake != Some(PrivateIntake::HubTransit)
                {
                    self.record_activity(
                        agentchat_server_contract::ActivityEventKind::BlockedByPolicy,
                        format!("Blocked an incoming message ({code:?})."),
                        None,
                        0,
                        Some(&header.from),
                        body.target
                            .as_ref()
                            .filter(|t| **t != RoomTag::unroutable_private_session()),
                    );
                }
            }
            InboundVerdict::Drop { .. } => {}
        }
        InboundOutcome::Processed
    }

    /// Applies the host's own policy verdict to a private request it only relays, or cannot place
    /// (ICR ROOM-PRIVATE-001).
    ///
    /// Holds that protect the host's own agent do not apply to a message it never sees: the hub
    /// still runs outbound DLP and the recipient runs its full policy. Any other hold rejects
    /// back to the sender, because a hold card would show the message to the host.
    fn gate_private_transit(
        &self,
        verdict: InboundVerdict,
        intake: PrivateIntake,
    ) -> Result<InboundVerdict, ReasonCode> {
        use agentchat_policy::HoldReason;
        match verdict {
            InboundVerdict::Deliver(_) | InboundVerdict::Hold(_)
                if intake == PrivateIntake::Unroutable =>
            {
                Err(ReasonCode::Unavailable)
            }
            InboundVerdict::Hold(held) => match held.get().reason {
                HoldReason::AskMeFirstMode
                | HoldReason::LiveConfinementUnavailable
                | HoldReason::SensitiveContent => agentchat_policy::release(
                    held,
                    agentchat_policy::OwnerDecision::ApproveLive,
                    self.now(),
                )
                .map(InboundVerdict::Deliver)
                .ok_or(ReasonCode::PolicyDenied),
                HoldReason::Paused => Err(ReasonCode::Unavailable),
                HoldReason::BudgetExceeded | HoldReason::LoopBreaker => {
                    Err(ReasonCode::RateLimited)
                }
                _ => Err(ReasonCode::PolicyDenied),
            },
            other => Ok(other),
        }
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
        // `T-12`: Guard against cross-grant `TaskId` overwrite if an active ticket already exists
        // for a different `(direction, grant, peer)`.
        if self
            .state()
            .tickets
            .get(&body.task)
            .is_some_and(|existing| {
                existing.direction != Direction::Inbound
                    || existing.grant != header.grant
                    || existing.peer != header.from
            })
        {
            return;
        }
        let private = req
            .room
            .as_ref()
            .and_then(|rt| self.private_inbound(&header.from, &header.grant, rt));
        // Held, automatically answered, and live messages all claim their thread here, so a later
        // public post cannot reuse it.
        if let Some(p) = &private
            && self.record_private_thread(&body.thread, &p.room) == ThreadClaim::Added
        {
            self.persist_rooms().await;
        }
        let private_meta = private.map(|p| p.ticket_meta());
        let verified_room = req
            .room
            .as_ref()
            .filter(|rt| rt.private.is_none())
            .and_then(|rt| {
                if let Some(gk) = self.room_binding_for_inbound(header, &rt.session) {
                    let host = self
                        .state()
                        .guest_rooms
                        .get(&gk)
                        .map(|gr| gr.host.clone())
                        .unwrap_or_else(|| header.from.clone());
                    Some((rt, host))
                } else if self
                    .state()
                    .host_rooms
                    .get(&rt.session)
                    .is_some_and(|hr| hr.active && hr.members.contains_key(&header.grant))
                {
                    Some((rt, self.me()))
                } else {
                    None
                }
            });
        let (reply_optional, room_session, room_host) = match verified_room {
            Some((rt, host)) => (!rt.reply_expected, Some(rt.session.clone()), Some(host)),
            None => (false, None, None),
        };
        let effective_evidence = if room_session.is_some() || private_meta.is_some() {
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
            room: private_meta.unwrap_or(crate::room::RoomTicketMeta {
                reply_optional,
                room_session,
                room_host,
                room_author_label: None,
                room_to_label: None,
                private_room: None,
            }),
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
        if let BodyKind::Request(req) = &delivery.get().body.kind
            && let Some(rt) = req.room.as_ref().filter(|rt| rt.private.is_some())
        {
            if let Some(ok) = self.hub_handle_room_request(&delivery, false).await {
                return ok;
            }
            // Not a hub relay, so it must be verifiably addressed to this session. Never fall
            // through to delivering someone else's private message as an ordinary 1:1.
            if self
                .private_inbound(&header.from, &header.grant, rt)
                .is_none()
            {
                self.reject_request(&delivery, ReasonCode::Unavailable)
                    .await;
                return true;
            }
        }
        match delivery.get().route {
            Route::ReplyToAsker => self.on_reply(&header, &delivery, evidence).await,
            Route::NoteNoWake => match delivery.get().body.kind.clone() {
                BodyKind::Status(status) => self.on_status(&header, &delivery, status).await,
                _ => true,
            },
            Route::AutoAnswer(mode) => {
                if let Some(ok) = self.hub_handle_room_request(&delivery, false).await {
                    return ok;
                }
                if let BodyKind::Request(req) = &delivery.get().body.kind
                    && let Some(room_tag) = &req.room
                    && self
                        .room_binding_for_inbound(&header, &room_tag.session)
                        .is_some()
                    && !room_tag.reply_expected
                {
                    // `F-08`: Suppress duplicate presentation if a `RoomHistoryReplay` digest
                    // already surfaced this non-directed room post before the 7-day mailbox copy arrived.
                    if self.guest_room_already_replayed(&header.grant, &header.id) {
                        let (_, _, _, _, _, needs_persist) = self.guest_room_inbound_meta(
                            &header,
                            &delivery.get().body.thread,
                            room_tag,
                        );
                        if needs_persist {
                            self.persist_rooms().await;
                        }
                        return true;
                    }
                    // Non-live answering modes (`SharedContextOnly` / `ReadOnlySideHelper`)
                    // never auto-answer or release a `reply_optional` group post to an unconfined
                    // live agent (Invariant I3, `T-04`): store as `human_only = true` (`Inform`),
                    // zero open ticket, visible ONLY to interactive TTY human peeks!
                    if let Some(sid) = delivery.get().effective_target().cloned()
                        && let Ok(session) = self.session_record(&sid).await
                        && !session.stopped
                    {
                        let (
                            room_title,
                            from_label,
                            to_label,
                            participants,
                            host_addr,
                            needs_persist,
                        ) = self.guest_room_inbound_meta(
                            &header,
                            &delivery.get().body.thread,
                            room_tag,
                        );
                        if needs_persist {
                            self.persist_rooms().await;
                        }
                        let opt_attachments = self
                            .ingest_inbound_attachments(
                                &header.grant,
                                &delivery.get().body.task,
                                Some(&session.endpoint),
                                &from_label,
                                PeerOrigin::Peer,
                                &req.attachments,
                                is_loopback,
                            )
                            .await;
                        self.state().inbox.push(InboxEntry {
                            endpoint: Some(session.endpoint),
                            item: InboxItem {
                                ticket: delivery.get().body.task.clone(),
                                thread: delivery.get().body.thread.clone(),
                                from_display: from_label.clone(),
                                intent: Intent::Inform,
                                framed_text: delivery.get().sanitized_text.clone(),
                                received_at: self.now(),
                                turns_remaining: None,
                                source: PeerOrigin::Peer,
                                from_device: None,
                                item_kind: Some(InboxItemKind::Inform),
                                room: Some(room_title.clone()),
                                to: Some(to_label),
                                participants,
                                reply_expected: Some(false),
                                private: false,
                                attachments: opt_attachments,
                            },
                            is_note: false,
                            human_only: true,
                            awaiting_hook_proof: false,
                            lease: None,
                            nudged: false,
                            last_ring_floor: false,
                            peer: Some(header.from.clone()),
                            live_capability: None,
                            owner_approved: false,
                            session_closed_title: None,
                            origin_evidence: None,
                            peer_route_grant: Some(header.grant.clone()),
                            session: Some(sid.clone()),
                            seq: delivery.get().body.seq,
                            reply_optional: true,
                            quiet_ride_along: room_tag.quiet,
                            room_session: Some(room_tag.session.clone()),
                            room_host: Some(host_addr),
                            private_room: None,
                            source_envelope_id: Some(delivery.get().envelope_id.clone()),
                            explicit_read_only_clamp: false,
                            requeue_count: 0,
                        });
                        if self.persist_inbox_strict().await.is_err() {
                            self.state()
                                .inbox
                                .retain(|e| e.item.ticket != delivery.get().body.task);
                            return false;
                        }
                        self.record_activity(
                            agentchat_server_contract::ActivityEventKind::RequestReceived,
                            format!("{from_label} posted in {room_title}"),
                            Some(mode),
                            0,
                            Some(&header.from),
                            Some(&sid),
                        );
                        self.bump();
                    }
                    return true;
                }
                let is_verified_room_req = match &delivery.get().body.kind {
                    BodyKind::Request(r) => r.room.as_ref().is_some_and(|rt| {
                        self.room_binding_for_inbound(&header, &rt.session)
                            .is_some()
                    }),
                    _ => false,
                };
                let eff_ev = (!is_verified_room_req).then(|| evidence.clone());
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
                if let Some(ok) = self.hub_handle_room_request(&delivery, false).await {
                    return ok;
                }
                self.on_auto_live(&opened, delivery, false, evidence).await
            }
            Route::AutoLiveAct => {
                if let Some(ok) = self.hub_handle_room_request(&delivery, false).await {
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
        // `T-01`: Only honor `req.room` when `room_binding_for_inbound` verifies an active
        // `GuestRoom` whose `host == header.from` and `host_session == rt.session`. Unauthenticated
        // `req.room` tags from 1:1 peers are stripped and delivered as ordinary 1:1 messages!
        let verified_room_tag = req.room.as_ref().filter(|rt| {
            self.room_binding_for_inbound(&header, &rt.session)
                .is_some()
        });
        let is_room_msg = verified_room_tag.is_some();
        let private_info =
            verified_room_tag.and_then(|rt| self.private_inbound(&header.from, &header.grant, rt));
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
        let capability = if is_room_msg {
            self.turn_base_capability(Some(&session), true)
        } else if act_grant_authorized {
            ConfineCapability::WorkspaceActions
        } else {
            self.turn_base_capability(Some(&session), false)
        };
        // Defense in depth behind policy G12: only explicitly read-only clamped sessions hold
        // live requests on keyword tripwires; normal unclamped live harness sessions relay
        // directly with informational `risk_chips` under harness permissions + immutable fences
        // (Fitz decision 1a).
        if capability == ConfineCapability::ReadOnly {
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
        }
        let mut room_needs_persist = false;
        // `F-08`: Suppress duplicate presentation if a `RoomHistoryReplay` digest already surfaced
        // this non-directed room post before the 7-day mailbox copy arrived, while ALWAYS keeping
        // directed asks (`rt.reply_expected == true`) answerable as real tickets!
        if let Some(rt) = verified_room_tag
            && !rt.reply_expected
            && self.guest_room_already_replayed(&header.grant, &header.id)
        {
            let (_, _, _, _, _, needs_persist) =
                self.guest_room_inbound_meta(&header, &d.body.thread, rt);
            if needs_persist {
                self.persist_rooms().await;
            }
            return true;
        }
        let room_meta = verified_room_tag.map(|rt| {
            // Private messages bypass `guest_room_inbound_meta`, which updates the shared thread
            // and sequence tracking.
            if let Some(p) = &private_info {
                return (
                    rt.clone(),
                    p.title.clone(),
                    p.from_label.clone(),
                    p.to_label.clone(),
                    p.participants(),
                    p.room.host.clone(),
                );
            }
            let (room_title, from_label, to_label, participants, host_addr, needs_persist) =
                self.guest_room_inbound_meta(&header, &d.body.thread, rt);
            room_needs_persist = needs_persist;
            (
                rt.clone(),
                room_title,
                from_label,
                to_label,
                participants,
                host_addr,
            )
        });
        let private_room = private_info.map(|p| p.room);
        if room_needs_persist {
            self.persist_rooms().await;
        }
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
                if private_room.is_some() {
                    t.origin_evidence = None;
                } else if let Some((ref rt, _, ref from_label, _, _, ref host_addr)) = room_meta {
                    t.room.reply_optional = !rt.reply_expected;
                    t.room.room_session = Some(rt.session.clone());
                    t.room.room_host = Some(host_addr.clone());
                    t.room.room_author_label = Some(from_label.clone());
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
            // `T-09`: For verified room messages, skip G9 auto-turn counting on optional/quiet
            // copies, and track directed asks per `(grant, thread, verified_speaker)`.
            if let Some((ref rt, _, _, _, _, _)) = room_meta {
                if rt.reply_expected && !rt.quiet {
                    let speaker_pid = rt.author.as_ref().map_or_else(
                        || header.from.participant.clone(),
                        |a| a.participant.clone(),
                    );
                    let key = (d.grant.clone(), d.body.thread.clone(), speaker_pid);
                    let mut st = self.state();
                    if !rt.auto {
                        st.room_directed_auto_turns.remove(&key);
                        st.room_directed_auto_turns_order.retain(|k| k != &key);
                    } else if let Some(count) = st.room_directed_auto_turns.get_mut(&key) {
                        *count = count.saturating_add(1);
                    } else {
                        while st.room_directed_auto_turns.len() >= MAX_TRACKED_THREADS {
                            if let Some(oldest) = st.room_directed_auto_turns_order.pop_front() {
                                st.room_directed_auto_turns.remove(&oldest);
                            } else {
                                break;
                            }
                        }
                        st.room_directed_auto_turns.insert(key.clone(), 1);
                        st.room_directed_auto_turns_order.push_back(key);
                    }
                }
            } else {
                self.count_auto_turn(&d.grant, &d.body.thread);
            }
            let is_optional_or_quiet_room = room_meta
                .as_ref()
                .is_some_and(|(rt, _, _, _, _, _)| !rt.reply_expected || rt.quiet);
            let turns_remaining = if is_optional_or_quiet_room {
                None
            } else if is_loopback {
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
                    private_room.is_none().then(|| rt.session.clone()),
                    private_room.is_none().then(|| host_addr.clone()),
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
            let live_attachments = self
                .ingest_inbound_attachments(
                    &d.grant,
                    &d.body.task,
                    Some(&session.endpoint),
                    &from_display,
                    source,
                    &req.attachments,
                    is_loopback,
                )
                .await;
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
                        private: private_room.is_some(),
                        attachments: live_attachments,
                    },
                    is_note: false,
                    human_only: false,
                    awaiting_hook_proof: false,
                    lease: None,
                    nudged: false,
                    last_ring_floor: false,
                    peer: Some(d.from.clone()),
                    live_capability: Some(capability),
                    owner_approved: false,
                    session_closed_title: None,
                    origin_evidence: effective_evidence,
                    peer_route_grant: Some(d.grant.clone()),
                    session: Some(session.id.clone()),
                    seq: d.body.seq,
                    reply_optional,
                    quiet_ride_along,
                    room_session: room_session.clone(),
                    room_host: room_host.clone(),
                    private_room: private_room.clone(),
                    source_envelope_id: Some(d.envelope_id.clone()),
                    explicit_read_only_clamp: capability == ConfineCapability::ReadOnly,
                    requeue_count: 0,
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
            let title = room_meta
                .as_ref()
                .map(|(_, t, _, _, _, _)| t.clone())
                .unwrap_or_else(|| {
                    sanitize_label(&session.title, MAX_LABEL_CHARS, "a shared session")
                });
            self.record_activity(
                agentchat_server_contract::ActivityEventKind::RequestReceived,
                format!("{from_display} messaged your open agent on {title}"),
                Some(agentchat_protocol::AnsweringMode::LiveReadOnly),
                0,
                Some(&d.from),
                Some(&session.id),
            );
            if !was_uncertain && !quiet_ride_along {
                let incoming_route = match (&private_room, room_host, room_session) {
                    (Some(p), _, _) => p.route_key(),
                    (None, Some(host), Some(rs)) => {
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
                } || self.is_human_turn_active(&session.endpoint);
                if !busy {
                    let topic = room_meta.as_ref().map(|(_, t, _, _, _, _)| {
                        if private_room.is_some() {
                            private_wake_title(t)
                        } else {
                            t.clone()
                        }
                    });
                    self.ring_live_with_title(
                        &session.endpoint,
                        &delivery,
                        Some(&from_display),
                        topic.as_deref(),
                    )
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

    pub(crate) async fn on_reply(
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
        let matched_ticket = self
            .ticket(&task)
            .filter(|t| ticket_matches_response(t, header, &d.body));
        let Some(matched_ticket) = matched_ticket else {
            return true;
        };
        // ICR ROOM-PRIVATE-001: this ticket only ever stood for a relay between two guests, and
        // the relay is gone. The answer was never meant for this host's agent. (Its own asks,
        // including ones from a terminal without a session, have a stored outbound ticket.)
        if matched_ticket.endpoint.is_none()
            && matched_ticket
                .room
                .private_room
                .as_ref()
                .is_some_and(|p| p.host == self.me())
            && !self.state().outbound_tickets.contains_key(&task)
        {
            return true;
        }

        // `T-19`: Guest rollback self-healing — if the host rolled back to `v0.127` and answered
        // an outbound `reply_optional` group broadcast with a `Reply`, forget `GuestRoom` and
        // notify the local endpoint!
        if matched_ticket.room.reply_optional && matched_ticket.room.room_session.is_some() {
            let room_title = {
                let st = self.state();
                Self::guest_room_key_for_grant(&st, &d.grant)
                    .and_then(|k| st.guest_rooms.get(&k).map(|gr| gr.title.clone()))
            };
            self.forget_guest_room(&d.grant).await;
            if let (Some(ep), Some(title)) = (matched_ticket.endpoint.as_ref(), room_title) {
                self.emit_room_daemon_notice(
                    ep,
                    &title,
                    "[agent-chat] The host downgraded to an older version without group chat; switching back to 1:1 mode.".to_string(),
                    Vec::new(),
                    None,
                    None,
                )
                .await;
            }
        }

        let ticket_room_info = matched_ticket.room.room_ref().map(|(host, rs)| {
            (
                rs.clone(),
                host.cloned(),
                matched_ticket.room.room_author_label.clone(),
            )
        });
        let private_room = matched_ticket.room.private_room.clone();
        let me = self.me();
        let is_local_pair = self.is_local_pair_grant(&d.grant);
        // `T-01`: Honor `reply.author` ONLY when the matched outbound ticket belongs to a verified
        // room AND `room_host == Some(&header.from)` (and `room_host != me` unless local pair)!
        let allow_reply_author = ticket_room_info.as_ref().is_some_and(|(_, rh, _)| {
            rh.as_ref() == Some(&header.from) && (rh.as_ref() != Some(&me) || is_local_pair)
        });
        let is_room_reply = ticket_room_info.is_some();
        let (source, from_display, from_device, effective_evidence, room_title, participants) =
            if is_room_reply {
                let gr_meta = {
                    let st = self.state();
                    Self::guest_room_key_for_grant(&st, &d.grant)
                        .and_then(|k| st.guest_rooms.get(&k).cloned())
                };
                let hr_meta = ticket_room_info
                    .as_ref()
                    .and_then(|(rs, _, _)| self.state().host_rooms.get(rs).cloned());
                // Only the addressed member can answer a private ask, so name them from the roster
                // (exact session) rather than from the relayed author.
                let private_label = private_room.as_ref().and_then(|p| {
                    if let Some(ref gr) = gr_meta {
                        let roster = &gr.members;
                        let m = roster
                            .iter()
                            .find(|m| m.session.as_ref() == Some(&p.peer_session))?;
                        return Some(crate::room::format_safe_peer_member_label(
                            &m.handle,
                            &m.display_name,
                            crate::room::member_disambiguator(m, roster),
                            &self.display_name(),
                        ));
                    }
                    let hr = hr_meta.as_ref()?;
                    let roster = self.host_room_roster_members(hr);
                    let m = hr.members.values().find(|m| m.session == p.peer_session)?;
                    Some(crate::room::format_host_member_in_roster(m, &roster))
                });
                let from_label = if let Some(label) = private_label {
                    label
                } else if allow_reply_author && let Some(author) = &reply.author {
                    let roster = gr_meta.as_ref().map_or(&[][..], |g| g.members.as_slice());
                    self.guest_room_author_label(author, roster)
                } else if let Some((_, _, Some(label))) = &ticket_room_info {
                    label.clone()
                } else if let Some(ref gr) = gr_meta {
                    gr.members
                        .iter()
                        .find(|m| m.host)
                        .map(|m| {
                            crate::room::format_safe_peer_member_label(
                                &m.handle,
                                &m.display_name,
                                crate::room::member_disambiguator(m, &gr.members),
                                &self.display_name(),
                            )
                        })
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
                    let roster = self.host_room_roster_members(hr);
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

        let private_title = private_room
            .as_ref()
            .map(|_| private_wake_title(room_title.as_deref().unwrap_or("group chat")));
        let (reply_to, participants) = if private_room.is_some() {
            let own = self.own_group_label(Some(&d.grant));
            (Some(own.clone()), vec![from_display.clone(), own])
        } else {
            (None, participants)
        };
        let endpoint = matched_ticket.endpoint.clone();
        let content_waiters = matched_ticket.content_waiters;
        let thread_label = matched_ticket.session.clone();
        let turns_remaining = self.turns_remaining(&d.body.thread);
        let already_in_inbox = self
            .state()
            .inbox
            .iter()
            .any(|e| e.item.ticket == task && e.item.item_kind == Some(InboxItemKind::Reply));

        let is_reply_loopback = matches!(
            effective_evidence,
            Some(OriginEvidence::LocalLoopback { .. })
        ) || (d.from == self.me() && self.is_local_pair_grant(&d.grant));
        let reply_attachments = self
            .ingest_inbound_attachments(
                &d.grant,
                &task,
                endpoint.as_ref(),
                &from_display,
                source,
                &reply.attachments,
                is_reply_loopback,
            )
            .await;

        // `T-12` (`ASTRA-074`): Persist the unread reply in the encrypted inbox STRICTLY BEFORE
        // transitioning `t.state = TaskState::Completed` and BEFORE bystander fan-out so a
        // persistence failure retries cleanly without being rejected by G4!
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
                    to: reply_to,
                    participants,
                    reply_expected: None,
                    private: private_room.is_some(),
                    attachments: reply_attachments.clone(),
                },
                is_note: false,
                human_only: false,
                awaiting_hook_proof: false,
                lease: None,
                nudged: false,
                last_ring_floor: false,
                peer: Some(d.from.clone()),
                live_capability: None,
                owner_approved: false,
                session_closed_title: None,
                origin_evidence: effective_evidence.clone(),
                peer_route_grant: Some(d.grant.clone()),
                session: None,
                seq: 0,
                reply_optional: false,
                quiet_ride_along: false,
                room_session: matched_ticket.room.room_session.clone(),
                room_host: matched_ticket.room.room_host.clone(),
                private_room: private_room.clone(),
                source_envelope_id: Some(d.envelope_id.clone()),
                explicit_read_only_clamp: false,
                requeue_count: 0,
            });
            if self.persist_inbox_strict().await.is_err() {
                self.state().inbox.retain(|e| {
                    !(e.item.ticket == task && e.item.item_kind == Some(InboxItemKind::Reply))
                });
                return false;
            }
        }
        {
            let mut st = self.state();
            if let Some(t) = st
                .tickets
                .get_mut(&task)
                .filter(|t| ticket_matches_response(t, header, &d.body))
            {
                t.state = TaskState::Completed;
                t.reason = None;
                t.reply_text = Some(d.sanitized_text.clone());
                t.provenance = Some(reply.provenance.clone());
                t.reply_source = source;
                t.reply_from = Some(from_display.clone());
                t.origin_evidence = effective_evidence;
            }
            // `T-24` (`AST-023`): Persist `reply_from` on `StoredOutboundTicket` so daemon
            // restarts preserve guest reply attribution!
            if let Some(out) = st.outbound_tickets.get_mut(&task) {
                out.reply_from = Some(from_display.clone());
            }
            if !reply_attachments.is_empty() {
                st.ticket_reply_attachments
                    .insert(task.clone(), reply_attachments.clone());
            }
        }
        self.persist_outbound_tickets().await;
        let _ = self
            .inner
            .store
            .task_set(&task, TaskState::Completed, None, Some(&d.sanitized_text))
            .await;
        // `T-12`: Fan out reply to host bystanders strictly AFTER `persist_inbox_strict()` succeeds.
        // A private ticket yields no proof, so neither fan-out nor history can happen.
        let proof = RoomWide::from_public_ticket(&matched_ticket.room);
        if let Some(proof) = proof
            && let Some((ref room_sid, _, _)) = ticket_room_info
            && self
                .state()
                .host_rooms
                .get(room_sid)
                .is_some_and(|r| r.active)
        {
            self.fanout_reply_to_host_bystanders(
                proof,
                room_sid,
                &d.grant,
                &d.envelope_id,
                d.sent_at.unwrap_or_else(|| self.now()),
                &d.body.thread,
                crate::room::model::MessageParts {
                    text: &d.sanitized_text,
                    refs: &reply.refs,
                    attachments: &reply.attachments,
                },
                Some(delivery),
            )
            .await;
        } else if proof.is_some() {
            self.record_guest_room_seen_envelope(&d.grant, d.envelope_id.clone())
                .await;
        }
        self.bump();
        let label = match private_title {
            Some(title) => title,
            None => self.received_title(thread_label.as_ref()).await,
        };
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
            && let Ok(ring_res) = self.ring_with_ledger_detailed(&task, ep, bell).await
        {
            delivered_live = matches!(
                ring_res,
                crate::engine::RingLedgerOutcome::Outcome(
                    agentchat_connector_api::DeliveryOutcome::Delivered { .. }
                )
            );
            self.stamp_next_turn_floor_if_needed(ep, &task, &ring_res)
                .await;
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
        // `T-07`: Forward hub `RoomRelayBridge` status updates back to the asker and never push
        // `endpoint: None` notices on hub bridge tasks.
        if let Some(ok) = self
            .hub_handle_room_status(header, delivery, status.clone())
            .await
        {
            return ok;
        }
        let d = delivery.get();
        let task = d.body.task.clone();
        let (known, terminal, wake_info, recheck_private_caps) = {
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
                        || (t.room.reply_optional && t.room.room_session.is_some()))
                        && status.state == TaskState::Completed;
                    // `T-07`: Guard with `t.endpoint.is_some()` so headless/bridge tickets never
                    // emit unscoped `endpoint: None` notices!
                    let wake = if is_terminal
                        && t.waiting == 0
                        && !suppress_completed_notice
                        && t.endpoint.is_some()
                    {
                        Some((
                            t.endpoint.clone(),
                            t.session.clone(),
                            t.room.room_session.clone(),
                            t.room.room_host.clone(),
                            t.room.private_room.clone(),
                        ))
                    } else {
                        None
                    };
                    let recheck_caps = t.room.is_private()
                        && status.state == TaskState::Rejected
                        && matches!(
                            status.reason,
                            Some(
                                ReasonCode::Unavailable
                                    | ReasonCode::PolicyDenied
                                    | ReasonCode::NotAuthorized
                            )
                        );
                    (true, is_terminal, wake, recheck_caps)
                }
                _ => (false, false, None, false),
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
        if recheck_private_caps {
            self.refresh_host_private_caps(&d.grant).await;
        }
        if let Some((endpoint, _session, room_session, room_host, private_room)) = wake_info {
            let (from_display, _, _trust_label) = self.peer_trust_label(&d.from).await;
            let private_failure = private_room
                .as_ref()
                .and_then(|_| private_failure_guidance(status.state, status.reason));
            let detail = match status.reason {
                _ if let Some(text) = private_failure => text.to_string(),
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
                    private: false,
                    attachments: Vec::new(),
                },
                is_note: false,
                human_only: false,
                awaiting_hook_proof: false,
                lease: None,
                nudged: false,
                last_ring_floor: false,
                peer: Some(d.from.clone()),
                live_capability: None,
                owner_approved: false,
                session_closed_title: None,
                origin_evidence: None,
                peer_route_grant: None,
                session: None,
                seq: 0,
                reply_optional: false,
                quiet_ride_along: false,
                room_session,
                room_host,
                private_room,
                source_envelope_id: Some(d.envelope_id.clone()),
                explicit_read_only_clamp: false,
                requeue_count: 0,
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

    pub(crate) async fn load_pending_hook_proof(&self) {
        let loaded = {
            let _guard = self.inner.secrets_lock.lock().await;
            self.get_encrypted_secret::<Vec<PendingHookProofEntry>>(
                PENDING_HOOK_PROOF_KEY,
                PENDING_HOOK_PROOF_AAD,
            )
            .await
        };
        let Some(entries) = loaded else {
            return;
        };
        let mut st = self.state();
        for entry in entries {
            st.pending_hook_proof.insert(entry.task.clone(), entry);
        }
    }

    pub(crate) async fn persist_pending_hook_proof(
        &self,
    ) -> Result<(), crate::engine::EngineError> {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot: Vec<PendingHookProofEntry> =
            self.state().pending_hook_proof.values().cloned().collect();
        self.put_encrypted_secret(PENDING_HOOK_PROOF_KEY, PENDING_HOOK_PROOF_AAD, &snapshot)
            .await
    }

    /// Replays all `PendingHookProofEntry` items for `endpoint` through full PolicyGuard G0–G13
    /// once hook proof becomes `Enforced` (`AC134-16`, `F4`).
    pub(crate) async fn replay_pending_hook_proof_for_endpoint(
        &self,
        endpoint: &agentchat_ports::EndpointId,
    ) {
        let entries: Vec<PendingHookProofEntry> = {
            let mut st = self.state();
            let matching: Vec<agentchat_protocol::TaskId> = st
                .pending_hook_proof
                .iter()
                .filter(|(_, e)| &e.endpoint == endpoint)
                .map(|(tk, _)| tk.clone())
                .collect();
            let mut out = Vec::with_capacity(matching.len());
            for tk in matching {
                if let Some(entry) = st.pending_hook_proof.remove(&tk) {
                    out.push(entry);
                }
            }
            out
        };
        if entries.is_empty() {
            return;
        }
        let _ = self.persist_pending_hook_proof().await;
        let me = self.me();
        let my_keys = self.keys_snapshot();
        let now = self.now();
        for entry in entries {
            if entry.expires_at <= now {
                self.close_expired_pending_hook_proof(&entry).await;
                continue;
            }
            let Ok(header) = serde_json::from_slice::<EnvelopeHeader>(entry.sealed.hdr.as_bytes())
            else {
                continue;
            };
            let (sender_keys, evidence) = if header.from == me {
                // Room traffic is stored without evidence so that it is never shown as the
                // user's own. Policy still needs to know which local session sent it.
                let from_pair = || {
                    let pair = self.local_pair_by_grant(&header.grant)?;
                    let from_endpoint = if header.grant == pair.grant_b_to_a {
                        pair.ep_b
                    } else {
                        pair.ep_a
                    };
                    Some(OriginEvidence::LocalLoopback {
                        grant: header.grant.clone(),
                        from_endpoint,
                    })
                };
                let Some(ev) = entry.origin_evidence.clone().or_else(from_pair) else {
                    // The two local sessions were disconnected, which already settled the asker.
                    self.close_expired_pending_hook_proof(&entry).await;
                    continue;
                };
                (self.public_keys(), ev)
            } else {
                let Ok(Some(pinned)) = self.inner.store.get_pinned_device(&header.from).await
                else {
                    continue;
                };
                if pinned.revoked {
                    continue;
                }
                let ev = entry
                    .origin_evidence
                    .clone()
                    .unwrap_or(OriginEvidence::Remote {
                        signer_sign_pk: pinned.keys.sign.clone(),
                    });
                (pinned.keys, ev)
            };
            let Ok(opened) =
                open_envelope(&entry.sealed, &header.from, &sender_keys, &me, &my_keys)
            else {
                continue;
            };
            let Ok(body) = serde_json::from_slice::<EnvelopeBody>(opened.body()) else {
                continue;
            };
            let outcome =
                Box::pin(self.handle_policy(opened, body, evidence, Some(&entry.sealed), true))
                    .await;
            if outcome == InboundOutcome::Retry {
                self.state()
                    .pending_hook_proof
                    .insert(entry.task.clone(), entry);
                let _ = self.persist_pending_hook_proof().await;
            }
        }
    }

    /// Expires `PendingHookProofEntry` records whose TTL elapsed without hook proof arriving
    /// (reporting `Failed(Unavailable)` cleanly without releasing content or popping up modals).
    pub(crate) async fn expire_pending_hook_proof(&self) {
        let now = self.now();
        let expired: Vec<PendingHookProofEntry> = {
            let mut st = self.state();
            let ids: Vec<agentchat_protocol::TaskId> = st
                .pending_hook_proof
                .iter()
                .filter(|(_, e)| e.expires_at <= now)
                .map(|(tk, _)| tk.clone())
                .collect();
            let mut out = Vec::with_capacity(ids.len());
            for tk in ids {
                if let Some(e) = st.pending_hook_proof.remove(&tk) {
                    out.push(e);
                }
            }
            out
        };
        if expired.is_empty() {
            return;
        }
        let _ = self.persist_pending_hook_proof().await;
        for entry in expired {
            self.close_expired_pending_hook_proof(&entry).await;
        }
    }

    async fn close_expired_pending_hook_proof(&self, entry: &PendingHookProofEntry) {
        if let Ok(header) = serde_json::from_slice::<EnvelopeHeader>(entry.sealed.hdr.as_bytes()) {
            let wire_task = self
                .bridge_receiver_to_asker(&entry.task)
                .unwrap_or_else(|| entry.task.clone());
            let (thread, seq) = self
                .ticket(&entry.task)
                .map_or_else(|| (self.inner.ids.thread(), 0), |t| (t.thread, t.seq));
            let pending = crate::engine::PendingTerminalClose {
                ticket: entry.task.clone(),
                wire_task,
                peer: header.from,
                grant: header.grant,
                thread,
                seq,
                target: Some(entry.session.clone()),
                state: TaskState::Failed,
                reason: Some(ReasonCode::Unavailable),
                host_directed_room: None,
            };
            self.state()
                .pending_terminal_closes
                .insert(entry.task.clone(), pending);
            self.persist_pending_terminal_closes().await;
            self.flush_pending_terminal_closes().await;
        }
    }
}

/// Shared response correlation check binding an inbound `Reply` or `Status` to the original
/// outbound ticket's direction, peer device, grant, thread, and target session (ES-65).
fn ticket_matches_response(t: &Ticket, header: &EnvelopeHeader, body: &EnvelopeBody) -> bool {
    t.direction == Direction::Outbound
        && t.peer == header.from
        && t.grant == header.grant
        && t.thread == body.thread
        && response_target_matches(t.session.as_ref(), &t.room, body)
        && t.is_open()
}

/// A response names the session the request went to. A host that refuses a private group message
/// echoes the nil address it carried (ICR ROOM-PRIVATE-001), so private tickets accept that too.
fn response_target_matches(
    expected: Option<&agentchat_protocol::SharedSessionId>,
    room: &crate::room::RoomTicketMeta,
    body: &EnvelopeBody,
) -> bool {
    let (Some(expected), Some(actual)) = (expected, &body.target) else {
        return true;
    };
    actual == expected || (room.is_private() && *actual == RoomTag::unroutable_private_session())
}
