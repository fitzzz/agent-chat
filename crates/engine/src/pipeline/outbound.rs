//! Outbound pipeline: `policy::evaluate_outbound` (DLP + tainted-turn gate) → pinned-key /
//! KEM-certificate check (or tentative `PendingRedeem` keys solely for `Control::ShareRedeem`) →
//! **the workspace's only `crypto::seal_envelope` call** (Rule A12) → durable
//! `Store::outbox_reserve` (crash boundary 1) → `Link::send` → `OutboxState::Sent`
//! (crash boundary 2, retried with jittered backoff until a `Control::Receipt` arrives or
//! terminal rejection / expiry).

use agentchat_crypto::{CryptoError, DeviceKeys};
use agentchat_policy::{
    Cleared, InboundDelivery, LEGACY_MAX_TTL_S, OutboundAttachment, OutboundContext,
    OutboundMessage, OutboundVerdict, evaluate_outbound_with_attachments,
};
use agentchat_ports::{LinkError, OutboxState, PinnedPeerDevice};
use agentchat_protocol::{
    BodyKind, CAP_TTL_7D_V1, Control, DeviceAddr, DevicePublicKeys, EnvelopeBody, EnvelopeHeader,
    EnvelopeId, GrantId, PROTOCOL_VERSION, ReasonCode, SealedEnvelope, Timestamp,
};
use agentchat_scanner::Severity;
use rand_core::CryptoRng;

use crate::engine::{
    Engine, EngineError, LIVE_SILENCE_MIN_S, OutboxMeta, RETRY_BASE_S, RETRY_MAX_S,
};
use crate::local::LoopbackEnvelope;
use crate::rng::EntropyRng;

/// Sole authorized `crypto::seal_envelope` call site across the entire workspace (Law L10 / Rule A12).
pub fn seal(
    header: &EnvelopeHeader,
    cleared: &Cleared<OutboundMessage>,
    sender: &DeviceKeys,
    recipient: &DevicePublicKeys,
    rng: &mut impl CryptoRng,
) -> Result<SealedEnvelope, CryptoError> {
    let body_bytes = serde_json::to_vec(&cleared.get().body).map_err(|_| CryptoError::Seal)?;
    agentchat_crypto::seal_envelope(header, &body_bytes, sender, recipient, rng)
}

/// Result of pushing one body through the outbound pipeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendOutcome {
    Sent {
        envelope: EnvelopeId,
        redactions: u32,
        delivered_live: bool,
    },
    Held {
        worst: Severity,
    },
    Blocked(ReasonCode),
}

enum TransmitOutcome {
    Delivered { live: bool },
    Rejected(ReasonCode),
    WillRetry,
}

/// Maximum outbox retries transmitted in one bounded background tick (`T-36` / `AST-027`).
pub const MAX_OUTBOX_RETRY_BATCH: usize = 16;

/// Jittered exponential backoff for outbox retries (5 s base doubling, capped at 600 s).
#[must_use]
pub fn backoff_secs(attempts: u32, jitter: u64) -> u64 {
    let shift = attempts.saturating_sub(1).min(7);
    let exp = RETRY_BASE_S.saturating_mul(1u64 << shift);
    let base = exp.min(RETRY_MAX_S);
    let spread = (base / 5).max(1);
    (base - spread / 2 + jitter % spread).min(RETRY_MAX_S)
}

impl Engine {
    /// Computes the rolling-compatible outbound envelope TTL for `grant` (`ICR ROOM-HISTORY-001`):
    /// uses up to 7 days (`limits.max_ttl_s.min(server_mailbox_ttl_s)`) ONLY when the peer
    /// advertised `CAP_TTL_7D_V1` AND the connected server advertised `mailbox_ttl_s >= 604_800`;
    /// otherwise clamps to `LEGACY_MAX_TTL_S` (72 h) so legacy `v0.121..v0.132` peers and servers
    /// never reject envelopes at G1.
    pub(crate) fn effective_outbound_ttl_s(&self, grant: &GrantId, is_loopback: bool) -> u32 {
        let max_ttl = self.limits().max_ttl_s;
        if is_loopback {
            return max_ttl;
        }
        let (server_ttl, peer_supports_7d) = {
            let st = self.state();
            let server_ttl = st.server_mailbox_ttl_s.unwrap_or(LEGACY_MAX_TTL_S);
            let peer_supports_7d = st
                .peer_grant_caps
                .get(grant)
                .is_some_and(|caps| caps.contains(CAP_TTL_7D_V1));
            (server_ttl, peer_supports_7d)
        };
        if peer_supports_7d && server_ttl >= 604_800 {
            max_ttl.min(server_ttl)
        } else {
            LEGACY_MAX_TTL_S.min(max_ttl).min(server_ttl)
        }
    }

    /// Runs `body` through the full outbound pipeline toward a pinned peer device (or tentative
    /// `PendingRedeem` owner keys solely for `Control::ShareRedeem`).
    pub(crate) async fn send_body(
        &self,
        to: &DeviceAddr,
        grant: &GrantId,
        body: EnvelopeBody,
        tainted_turn_active: bool,
    ) -> Result<SendOutcome, EngineError> {
        self.send_body_with_attachments(to, grant, body, tainted_turn_active, &[], None)
            .await
    }

    /// Runs `body` (optionally carrying cleared outbound or hub-relayed `AttachmentRef`s) through
    /// the full outbound pipeline and Law L6 custody check.
    pub(crate) async fn send_body_with_attachments(
        &self,
        to: &DeviceAddr,
        grant: &GrantId,
        body: EnvelopeBody,
        tainted_turn_active: bool,
        cleared_attachments: &[Cleared<OutboundAttachment>],
        relay_delivery: Option<&Cleared<InboundDelivery>>,
    ) -> Result<SendOutcome, EngineError> {
        let now = self.now();
        let envelope_id = self.inner.ids.envelope();
        let ref_count = match &body.kind {
            BodyKind::Request(r) => r.refs.len(),
            BodyKind::Reply(r) => r.refs.len(),
            BodyKind::Status(_) | BodyKind::Control(_) => 0,
        };
        if ref_count > usize::from(self.limits().max_refs) {
            return Ok(SendOutcome::Blocked(ReasonCode::TooLarge));
        }
        let needs_receipt = !matches!(body.kind, BodyKind::Control(Control::Receipt { .. }));
        // `F-02`: Narrow `is_control` strictly to teardown/ack controls so content-bearing
        // `RoomHistoryReplay` and `RoomState` envelopes are NEVER transmitted after revocation.
        let is_control = matches!(
            body.kind,
            BodyKind::Control(
                Control::GrantRevoked { .. }
                    | Control::SessionDisconnect { .. }
                    | Control::Receipt { .. }
            )
        );
        let room_session = match &body.kind {
            BodyKind::Control(
                Control::RoomHistoryReplay { session, .. } | Control::RoomState { session, .. },
            ) => Some(session.clone()),
            _ => None,
        };
        // A peer of the same version always receipts exactly these kinds when it processes them.
        let silence_eligible = matches!(
            body.kind,
            BodyKind::Request(_)
                | BodyKind::Reply(_)
                | BodyKind::Status(_)
                | BodyKind::Control(Control::RoomState { .. } | Control::RoomHistoryReplay { .. })
        );
        let request_task = matches!(body.kind, BodyKind::Request(_)).then(|| body.task.clone());
        let pending_redeem_share = match &body.kind {
            BodyKind::Control(Control::ShareRedeem { share, .. }) => Some(share.clone()),
            _ => None,
        };
        if !is_control {
            // A webhook written a moment ago must already be recognized.
            self.refresh_managed_secrets().await;
        }
        let scanner = self.current_scanner();
        let verdict = evaluate_outbound_with_attachments(
            body,
            &OutboundContext {
                envelope_id: envelope_id.clone(),
                now,
                limits: self.limits(),
                tainted_turn_active,
                allow_redacted_low: true,
            },
            &scanner,
            cleared_attachments,
            relay_delivery,
        );
        let (cleared, redactions) = match verdict {
            OutboundVerdict::Send(c) => (c, 0),
            OutboundVerdict::SendRedacted { message, removed } => (message, removed),
            OutboundVerdict::HoldForOwner { worst, receipt } => {
                // Fail closed if the audit trail cannot record the decision.
                self.inner.store.audit_append(&receipt).await?;
                return Ok(SendOutcome::Held { worst });
            }
            OutboundVerdict::Block { code, receipt } => {
                self.inner.store.audit_append(&receipt).await?;
                return Ok(SendOutcome::Blocked(code));
            }
        };
        let serialized_len = serde_json::to_vec(&cleared.get().body)
            .map(|b| b.len())
            .unwrap_or(usize::MAX);
        if serialized_len > self.limits().max_body_bytes as usize {
            return Ok(SendOutcome::Blocked(ReasonCode::TooLarge));
        }
        // Fail closed on audit_append errors BEFORE sealing or transmitting.
        self.inner.store.audit_append(cleared.receipt()).await?;

        let me = self.me();
        let is_local_loopback = *to == me;
        let loopback_from_endpoint = if is_local_loopback {
            if !self.is_local_pair_grant(grant) {
                return Ok(SendOutcome::Blocked(ReasonCode::NotAuthorized));
            }
            let Some(ep) = self.local_pair_sender_endpoint(grant, &cleared.get().body.kind) else {
                return Ok(SendOutcome::Blocked(ReasonCode::NotAuthorized));
            };
            Some(ep)
        } else {
            None
        };

        let recipient = if is_local_loopback {
            // Never pin `self.me()` in `pinned_devices` or query `Directory` for `self.me()`.
            self.public_keys()
        } else {
            match self.inner.store.get_pinned_device(to).await? {
                Some(pinned) => {
                    if pinned.revoked {
                        return Ok(SendOutcome::Blocked(ReasonCode::NotAuthorized));
                    }
                    if let Some(share) = &pending_redeem_share
                        && let Some(pending_keys) =
                            self.pending_redeem_keys_for_grant(to, grant, share)
                        && pending_keys.sign != pinned.keys.sign
                    {
                        // Seal ShareRedeem to the tentative PendingRedeem keys (already vetted against
                        // verified/revoked pins in `open_share`) without touching the store pin.
                        agentchat_crypto::verify_kem_cert(&pending_keys, now)?;
                        pending_keys
                    } else {
                        self.fresh_peer_keys(pinned).await?
                    }
                }
                None => {
                    let Some(share) = &pending_redeem_share else {
                        return Err(EngineError::NotFound(format!(
                            "no pinned keys for {}",
                            to.device
                        )));
                    };
                    let keys = self
                        .pending_redeem_keys_for_grant(to, grant, share)
                        .ok_or_else(|| {
                            EngineError::NotFound(format!("no pending keys for {}", to.device))
                        })?;
                    agentchat_crypto::verify_kem_cert(&keys, now)?;
                    keys
                }
            }
        };

        let ttl_s = self.effective_outbound_ttl_s(grant, loopback_from_endpoint.is_some());
        let header = EnvelopeHeader {
            v: PROTOCOL_VERSION,
            id: envelope_id.clone(),
            from: me,
            to: to.clone(),
            to_kem_key: recipient.kem_key_id.clone(),
            grant: grant.clone(),
            sent_at: now,
            ttl_s,
            suite: recipient.suite,
        };
        let sender_keys = self.keys_snapshot();
        let sealed = seal(
            &header,
            &cleared,
            &sender_keys,
            &recipient,
            &mut EntropyRng(self.inner.entropy.as_ref()),
        )?;

        if let Some(from_endpoint) = loopback_from_endpoint {
            let env = LoopbackEnvelope {
                envelope_id: envelope_id.clone(),
                sealed,
                from_endpoint,
            };
            self.record_pending_loopback(&env).await?;
            let _ = self.inner.local_loopback_tx.send(env);
            return Ok(SendOutcome::Sent {
                envelope: envelope_id,
                redactions,
                delivered_live: true,
            });
        }
        let expires_at = now.saturating_add_secs(u64::from(ttl_s));
        self.state().outbox_meta.insert(
            envelope_id.clone(),
            OutboxMeta {
                to: to.clone(),
                requires_receipt: needs_receipt,
                expires_at,
                task: request_task,
                is_control,
                room_session,
                sealed_ttl_s: ttl_s,
                live_unreceipted_attempts: 0,
                first_live_at: None,
                live_downgraded: false,
                silence_eligible,
            },
        );
        self.persist_outbox_meta().await;
        self.inner
            .store
            .outbox_reserve(cleared, to, &sealed, now, expires_at)
            .await?;
        match self
            .transmit(
                &envelope_id,
                to,
                &sealed,
                OutboxState::Reserved,
                1,
                needs_receipt,
                now,
            )
            .await
        {
            TransmitOutcome::Delivered { live } => Ok(SendOutcome::Sent {
                envelope: envelope_id,
                redactions,
                delivered_live: live,
            }),
            TransmitOutcome::Rejected(code) => Ok(SendOutcome::Blocked(code)),
            TransmitOutcome::WillRetry => Ok(SendOutcome::Sent {
                envelope: envelope_id,
                redactions,
                delivered_live: false,
            }),
        }
    }

    /// Sends a fresh legacy-capped `Control::RoomState` after downgrading `CAP_ROOM_LARGE_V1` on a
    /// host room exceeding `LEGACY_ROOM_MAX_MEMBERS` so rolled-back guests heal immediately
    /// (`FIX-C7` / `NEON-05` / `ASTRA-10`). Boxed to keep `send_body`/`transmit` future frames tiny.
    #[inline(never)]
    fn maybe_resync_downgraded_large_room_guest<'a>(
        &'a self,
        room_session: &'a agentchat_protocol::SharedSessionId,
        grant: &'a GrantId,
    ) -> futures_util::future::BoxFuture<'a, ()> {
        Box::pin(async move {
            let target = {
                let st = self.state();
                st.host_rooms.get(room_session).and_then(|room| {
                    if !room.active
                        || room.members.len() < agentchat_policy::LEGACY_ROOM_MAX_MEMBERS
                    {
                        return None;
                    }
                    let member = room.members.get(grant)?.clone();
                    Some((room.clone(), member))
                })
            };
            if let Some((room, member)) = target {
                let roster = self.host_room_roster_members(&room);
                self.unicast_room_state(&room, &member, &roster).await;
            }
        })
    }

    /// Single consolidated transmission + retry state transition used by both `send_body` and
    /// `retry_outbox`. Permanent `LinkError::Rejected` transitions directly to `OutboxState::Failed`.
    #[allow(
        clippy::too_many_arguments,
        reason = "shared outbox transmission step for send_body and retry_outbox"
    )]
    async fn transmit(
        &self,
        id: &EnvelopeId,
        to: &DeviceAddr,
        sealed: &SealedEnvelope,
        current_state: OutboxState,
        attempts: u32,
        needs_receipt: bool,
        now: Timestamp,
    ) -> TransmitOutcome {
        let jitter = self.inner.ids.u64();
        let next = now.saturating_add_secs(backoff_secs(attempts, jitter));
        match self.inner.link.send(to, sealed).await {
            Ok(disposition) => {
                // Receipts are fire-and-forget; everything else stays `Sent` until acknowledged.
                let is_live = disposition == agentchat_ports::Disposition::DeliveredLive;
                let state = if needs_receipt {
                    if is_live {
                        Box::pin(self.note_live_transmission(id, sealed, attempts, now)).await;
                    }
                    OutboxState::Sent
                } else {
                    self.state().outbox_meta.remove(id);
                    self.persist_outbox_meta().await;
                    OutboxState::Acknowledged
                };
                let _ = self.inner.store.outbox_set(id, state, attempts, next).await;
                TransmitOutcome::Delivered { live: is_live }
            }
            Err(LinkError::Rejected(code)) => {
                tracing::info!(
                    target: "agentchat::outbound",
                    envelope = %id,
                    ?code,
                    "envelope permanently rejected; marking outbox Failed"
                );
                let removed = self.state().outbox_meta.remove(id);
                self.persist_outbox_meta().await;
                let _ = self
                    .inner
                    .store
                    .outbox_set(id, OutboxState::Failed, attempts, now)
                    .await;
                if matches!(code, ReasonCode::PolicyDenied | ReasonCode::Unavailable)
                    && let Ok(hdr) = serde_json::from_slice::<EnvelopeHeader>(sealed.hdr.as_bytes())
                {
                    let removed_large = {
                        let mut st = self.state();
                        if let Some(caps) = st.peer_grant_caps.get_mut(&hdr.grant) {
                            let r = caps.remove(agentchat_ipc_contract::CAP_ROOM_LARGE_V1);
                            if caps.is_empty() {
                                st.peer_grant_caps.remove(&hdr.grant);
                            }
                            r
                        } else {
                            false
                        }
                    };
                    if removed_large {
                        self.persist_peer_grant_caps().await;
                        if let Some(ref room_sid) =
                            removed.as_ref().and_then(|m| m.room_session.clone())
                        {
                            self.maybe_resync_downgraded_large_room_guest(room_sid, &hdr.grant)
                                .await;
                        }
                    }
                }
                if let Some(task) = removed.and_then(|m| m.task) {
                    self.fail_outbound_task(&task, agentchat_protocol::TaskState::Rejected, code)
                        .await;
                }
                TransmitOutcome::Rejected(code)
            }
            Err(err) => {
                tracing::debug!(target: "agentchat::outbound", %err, "send failed; will retry");
                let _ = self
                    .inner
                    .store
                    .outbox_set(id, current_state, attempts, next)
                    .await;
                TransmitOutcome::WillRetry
            }
        }
    }

    /// `F-05` / `FIX-C7` live-silence downgrade after one `DeliveredLive` transmission.
    ///
    /// Counts only `DeliveredLive` (the peer is demonstrably online), never `Queued` for offline
    /// peers. A peer that leaves a `>72h` or room-state/history envelope unreceipted across two
    /// live deliveries at least [`LIVE_SILENCE_MIN_S`] apart, with no newer proof that it handles
    /// `>72h` envelopes, was rolled back: its `peer_grant_caps` drop to the legacy set, once per
    /// envelope, and a capped `RoomState` is resent if needed.
    ///
    /// Never touches `CAP_ROOM_PRIVATE_V1`: a rolled-back host already refuses private messages,
    /// and the peer's own `RoomState` / `PeerCaps` stays the only authority for it (ICR
    /// ROOM-PRIVATE-001).
    async fn note_live_transmission(
        &self,
        id: &EnvelopeId,
        sealed: &SealedEnvelope,
        attempts: u32,
        now: Timestamp,
    ) {
        struct Downgrade {
            grant: GrantId,
            ttl: bool,
            room_session: Option<agentchat_protocol::SharedSessionId>,
            elapsed_ms: u64,
            caps_rev: u64,
        }
        let downgrade = {
            let mut st = self.state();
            let Some(meta) = st.outbox_meta.get_mut(id) else {
                return;
            };
            let is_modern_ttl = meta.sealed_ttl_s > agentchat_policy::LEGACY_MAX_TTL_S;
            if !meta.silence_eligible || !(is_modern_ttl || meta.room_session.is_some()) {
                return;
            }
            let first = *meta.first_live_at.get_or_insert(now);
            meta.live_unreceipted_attempts = meta.live_unreceipted_attempts.saturating_add(1);
            let elapsed_ms = now.0.saturating_sub(first.0);
            let silent = !meta.live_downgraded
                && meta.live_unreceipted_attempts >= 2
                && elapsed_ms >= LIVE_SILENCE_MIN_S * 1_000;
            let room_session = meta.room_session.clone();
            let grant = silent
                .then(|| serde_json::from_slice::<EnvelopeHeader>(sealed.hdr.as_bytes()).ok())
                .flatten()
                .map(|h| h.grant)
                .filter(|grant| {
                    st.peer_grant_modern_evidence
                        .get(grant)
                        .is_none_or(|at| *at <= first)
                });
            grant.map(|grant| {
                if let Some(meta) = st.outbox_meta.get_mut(id) {
                    meta.live_downgraded = true;
                }
                Downgrade {
                    ttl: is_modern_ttl,
                    room_session,
                    elapsed_ms,
                    caps_rev: st.peer_grant_caps_rev.get(&grant).copied().unwrap_or(0),
                    grant,
                }
            })
        };
        self.persist_outbox_meta().await;
        let Some(d) = downgrade else {
            return;
        };
        let (removed_ttl, removed_large) = {
            let mut st = self.state();
            // The peer may have receipted this envelope or sent its capabilities meanwhile.
            if !st.outbox_meta.contains_key(id)
                || st.peer_grant_caps_rev.get(&d.grant).copied().unwrap_or(0) != d.caps_rev
            {
                return;
            }
            let Some(caps) = st.peer_grant_caps.get_mut(&d.grant) else {
                return;
            };
            let removed_large = caps.remove(agentchat_ipc_contract::CAP_ROOM_LARGE_V1);
            let removed_ttl = d.ttl && {
                let ttl = caps.remove(CAP_TTL_7D_V1);
                let history = caps.remove(agentchat_protocol::CAP_ROOM_HISTORY_V1);
                ttl || history
            };
            if caps.is_empty() {
                st.peer_grant_caps.remove(&d.grant);
            }
            (removed_ttl, removed_large)
        };
        if !(removed_ttl || removed_large) {
            return;
        }
        tracing::info!(
            target: "agentchat::outbound",
            grant = %d.grant,
            envelope = %id,
            attempts,
            elapsed_ms = d.elapsed_ms,
            removed_ttl,
            removed_large,
            "live-silence downgraded peer capabilities"
        );
        self.persist_peer_grant_caps().await;
        if removed_large && let Some(room_sid) = &d.room_session {
            self.maybe_resync_downgraded_large_room_guest(room_sid, &d.grant)
                .await;
        }
    }

    async fn fail_outbound_task(
        &self,
        task: &agentchat_protocol::TaskId,
        state: agentchat_protocol::TaskState,
        reason: ReasonCode,
    ) {
        let updated = {
            let mut st = self.state();
            let removed_stored = st.outbound_tickets.remove(task).is_some();
            let mut changed = removed_stored;
            if let Some(t) = st.tickets.get_mut(task)
                && t.direction == crate::engine::Direction::Outbound
                && t.is_open()
            {
                t.state = state;
                t.reason = Some(reason);
                changed = true;
            }
            changed
        };
        if updated {
            self.persist_outbound_tickets().await;
            let _ = self
                .inner
                .store
                .task_set(task, state, Some(reason), None)
                .await;
            self.bump();
        }
        // `T-07`: Also fail & forward any hub `RoomRelayBridge` keyed by this `hub_task`.
        Box::pin(self.fail_room_relay_for_hub_task(task, state, reason)).await;
    }

    /// Re-sends due `Reserved`/`Sent` outbox records (bounded by `MAX_OUTBOX_RETRY_BATCH` per
    /// tick and checking shutdown cancellation between transmits so a retry backlog never starves
    /// shutdown or confined-turn expiry, `T-36`). Expired records (`expires_at <= now`) fail with
    /// `ReasonCode::Expired`, and ALL non-control envelopes (`Request`, `Reply`, `Status`) for
    /// revoked grants are dropped with `ReasonCode::NotAuthorized` (`T-02`).
    pub async fn retry_outbox(&self) -> usize {
        self.retry_outbox_bounded(MAX_OUTBOX_RETRY_BATCH).await
    }

    /// Bounded variant of [`Engine::retry_outbox`] transmitting at most `max_batch` due envelopes
    /// per call while honoring `self.inner.shutdown.is_cancelled()`.
    pub async fn retry_outbox_bounded(&self, max_batch: usize) -> usize {
        self.flush_pending_terminal_closes().await;
        self.expire_pending_hook_proof().await;
        let now = self.now();
        let mut expired_tasks: Vec<agentchat_protocol::TaskId> = Vec::new();
        let mut revoked_tasks: Vec<agentchat_protocol::TaskId> = Vec::new();
        let mut pruned_meta = false;
        let due = self.inner.store.outbox_due(now).await.unwrap_or_default();
        let mut sent = 0;
        for rec in due {
            if self.inner.shutdown.is_cancelled() {
                break;
            }
            if rec.expires_at <= now {
                if let Some(meta) = self.state().outbox_meta.remove(&rec.envelope_id) {
                    pruned_meta = true;
                    if let Some(task) = meta.task {
                        expired_tasks.push(task);
                    }
                }
                let _ = self
                    .inner
                    .store
                    .outbox_set(&rec.envelope_id, OutboxState::Failed, rec.attempts, now)
                    .await;
                continue;
            }
            // `T-02` (`CARBON-05`) & `F-02`: Drop ALL queued non-teardown envelopes (`Request`,
            // `Reply`, `Status`, `RoomHistoryReplay`, `RoomState`) whose grant is now revoked OR
            // whose recipient was removed from the host room! Only teardown/ack controls
            // (`GrantRevoked`, `SessionDisconnect`, `Receipt`) set `meta.is_control == true`.
            if let Ok(hdr) = serde_json::from_slice::<agentchat_protocol::EnvelopeHeader>(
                rec.sealed.hdr.as_bytes(),
            ) {
                let grant_revoked = self.state().revoked_received.contains(&hdr.grant)
                    || matches!(
                        self.inner.store.grant(&hdr.grant).await,
                        Ok(Some(g)) if g.revoked
                    );
                let (is_non_control_data, removed_from_room) = {
                    let st = self.state();
                    let meta = st.outbox_meta.get(&rec.envelope_id);
                    let non_control = meta.is_none_or(|m| !m.is_control);
                    let not_room_member =
                        meta.and_then(|m| m.room_session.as_ref())
                            .is_some_and(|sid| {
                                st.host_rooms.get(sid).is_none_or(|hr| {
                                    !hr.active
                                        || (!hr.members.contains_key(&hdr.grant)
                                            && !hr.members.values().any(|m| {
                                                m.outbound_grant.as_ref() == Some(&hdr.grant)
                                            }))
                                })
                            });
                    (non_control, not_room_member)
                };
                if (grant_revoked || removed_from_room) && is_non_control_data {
                    if let Some(meta) = self.state().outbox_meta.remove(&rec.envelope_id) {
                        pruned_meta = true;
                        if let Some(task) = meta.task {
                            revoked_tasks.push(task);
                        }
                    }
                    let _ = self
                        .inner
                        .store
                        .outbox_set(&rec.envelope_id, OutboxState::Failed, rec.attempts, now)
                        .await;
                    continue;
                }
            }
            if sent >= max_batch {
                break;
            }
            let attempts = rec.attempts.saturating_add(1);
            let needs_receipt = self
                .state()
                .outbox_meta
                .get(&rec.envelope_id)
                .is_none_or(|m| m.requires_receipt);
            self.transmit(
                &rec.envelope_id,
                &rec.to,
                &rec.sealed,
                rec.state,
                attempts,
                needs_receipt,
                now,
            )
            .await;
            sent += 1;
        }
        // Also sweep expired outbox_meta entries that SqliteStore::outbox_due already marked
        // Failed before returning due rows (ES-12, T-25 / AST-025).
        {
            let mut st = self.state();
            let expired_ids: Vec<EnvelopeId> = st
                .outbox_meta
                .iter()
                .filter(|(_, m)| m.expires_at <= now)
                .map(|(id, _)| id.clone())
                .collect();
            for id in expired_ids {
                if let Some(meta) = st.outbox_meta.remove(&id) {
                    pruned_meta = true;
                    if let Some(task) = meta.task {
                        expired_tasks.push(task);
                    }
                }
            }
        }
        if pruned_meta {
            self.persist_outbox_meta().await;
        }
        for task in revoked_tasks {
            self.fail_outbound_task(
                &task,
                agentchat_protocol::TaskState::Rejected,
                ReasonCode::NotAuthorized,
            )
            .await;
        }
        for task in expired_tasks {
            self.fail_outbound_task(
                &task,
                agentchat_protocol::TaskState::Failed,
                ReasonCode::Expired,
            )
            .await;
        }
        sent
    }

    /// Returns whether `of` is an outstanding outbox envelope addressed to `sender`.
    pub(crate) fn outbox_addressed_to(&self, of: &EnvelopeId, sender: &DeviceAddr) -> bool {
        self.state()
            .outbox_meta
            .get(of)
            .is_some_and(|m| &m.to == sender)
    }

    /// Marks an outbox envelope acknowledged after verifying the peer's `Control::Receipt`.
    /// Commits `OutboxState::Acknowledged` in SQLite FIRST before pruning `outbox_meta` so a
    /// transient store failure never strands future receipt verification (`T-25` / `AST-026`).
    pub(crate) async fn acknowledge(&self, of: &EnvelopeId, grant: &GrantId) {
        if let Err(err) = self
            .inner
            .store
            .outbox_set(of, OutboxState::Acknowledged, 0, self.now())
            .await
        {
            tracing::warn!(
                target: "agentchat::outbound",
                envelope = %of,
                %err,
                "failed to commit outbox acknowledgement; keeping outbox_meta for retry"
            );
            return;
        }
        let now = self.now();
        let removed = {
            let mut st = self.state();
            let removed = st.outbox_meta.remove(of);
            if removed
                .as_ref()
                .is_some_and(|m| m.sealed_ttl_s > LEGACY_MAX_TTL_S)
            {
                st.peer_grant_modern_evidence.insert(grant.clone(), now);
            }
            removed.is_some()
        };
        if removed {
            self.persist_outbox_meta().await;
        }
    }

    /// Ensures the pinned peer's KEM certificate is valid; when it expired (peer rotated), the
    /// rotated keys are re-fetched from the directory and accepted ONLY if the Ed25519 identity
    /// key is unchanged and certifies the new KEM key.
    pub(crate) async fn fresh_peer_keys(
        &self,
        mut pinned: PinnedPeerDevice,
    ) -> Result<DevicePublicKeys, EngineError> {
        let now = self.now();
        if agentchat_crypto::verify_kem_cert(&pinned.keys, now).is_ok() {
            return Ok(pinned.keys);
        }
        let devices = self
            .inner
            .directory
            .devices(&pinned.addr.participant)
            .await?;
        let rotated = devices
            .into_iter()
            .find(|d| d.id == pinned.addr.device && !d.revoked && d.keys.sign == pinned.keys.sign)
            .map(|d| d.keys)
            .ok_or_else(|| EngineError::Unavailable("peer KEM key expired".to_string()))?;
        agentchat_crypto::verify_kem_cert(&rotated, now)?;
        pinned.keys = rotated.clone();
        self.inner.store.put_pinned_device(&pinned).await?;
        Ok(rotated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        let a = backoff_secs(1, 0);
        let b = backoff_secs(3, 0);
        let c = backoff_secs(30, 0);
        assert!(a < b);
        assert!(a <= RETRY_BASE_S);
        assert!(c <= RETRY_MAX_S);
        // Sweep jitter values at saturation: delay must NEVER exceed RETRY_MAX_S (ES-13).
        for j in 0..200 {
            assert!(backoff_secs(30, j) <= RETRY_MAX_S);
        }
        assert!(backoff_secs(1, 1_000_000) <= RETRY_BASE_S + RETRY_BASE_S / 5);
    }
}
