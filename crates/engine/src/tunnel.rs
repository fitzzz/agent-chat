//! AUTO-LIVE-001 symmetric bidirectional tunnels over ONE `GrantId`.
//!
//! The owner (`A`) shares `S_A`; the grantee (`B`) redeems the link and, as soon as it has a
//! local agent endpoint, pairs back:
//!
//! 1. `B` creates or reuses its local session `S_B` (`is_grantee = true`, `LiveReadOnly`) and a
//!    local `GrantSnapshot` with the SAME grant id authorizing `A`'s device for
//!    `{Ask, Inform, RequestAction}`,
//! 2. registers `S_B` with the server (`POST /api/v1/grants/{grant}/connect`, best effort), and
//! 3. sends `Control::SessionConnect` (proof = `share_link_proof(k_auth, Grantee, B, A)`, the
//!    argument order swapped vs `ShareRedeem` for domain separation) to `A`.
//!
//! `A` verifies the grant, the pinned sender, and the proof (when it still holds the link's
//! `k_auth`), then stores a `ReceivedShareRecord` keyed by the grant pointing at `S_B`, so `A`
//! can immediately `ask` `B` with zero reverse share link. Existing accepted links are upgraded
//! in place on the next `ask` / `listen`. Either side can tear down symmetrically:
//! `Control::GrantRevoked` ends the grant on both ends, `Control::SessionDisconnect` removes one
//! device's paired route.

use std::collections::BTreeSet;

use agentchat_connector_api::RingMode;
use agentchat_crypto::{Opened, proofs_match, share_link_proof};
use agentchat_ipc_contract::{CAP_ROOM_V1, ConnectResult, InboxItem};
use agentchat_policy::{
    Cleared, Doorbell, GrantSnapshot, InboxItemKind, PeerOrigin, build_session_closed_doorbell,
};
use agentchat_ports::{
    DirectoryError, EndpointId, EndpointSummary, ReceivedShareRecord, SharedSessionRecord,
};
use agentchat_protocol::{
    AnsweringMode, B64, BodyKind, Control, DeviceAddr, EnvelopeBody, EnvelopeHeader, GrantId,
    Intent, ReasonCode, ShareId, ShareLink, ShareRole, SharedSessionId, TaskState, TrustLevel,
};
use agentchat_server_contract::ConnectGrantRequest;
use agentchat_viewmodel::DomainEvent;
use zeroize::Zeroizing;

use crate::engine::{Caller, Engine, EngineError, InboxEntry, MAX_LABEL_CHARS, sanitize_label};
use crate::live::ReleaseReason;
use crate::pipeline::outbound::SendOutcome;
use crate::share::default_intents;

const GRANT_KEY_AAD: &[u8] = b"agentchat/v1/grant-key";
/// How long `connect` waits for the owner's `ShareAccept` before pairing later.
pub const CONNECT_ACCEPT_WAIT_MS: u64 = 10_000;

fn grant_key_name(grant: &GrantId) -> String {
    format!("agentchat/grant-key/{grant}")
}

/// Clean human title for a session derived from its repository or folder name (skipping `$HOME`).
#[must_use]
pub fn derive_session_title(endpoint: &EndpointSummary) -> String {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from);
    let from_path = endpoint
        .repo_root
        .as_ref()
        .or(endpoint.cwd.as_ref())
        // Several bots can work in one directory; their names tell them apart.
        .filter(|_| !crate::live::is_managed_bot_endpoint(&endpoint.id))
        .filter(|p| !home.as_deref().is_some_and(|h| h == p.as_path()))
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(|n| sanitize_label(n, MAX_LABEL_CHARS, ""))
        .filter(|n| !n.is_empty());
    from_path.unwrap_or_else(|| sanitize_label(&endpoint.title, MAX_LABEL_CHARS, "Shared session"))
}

impl Engine {
    /// Persists the link's `k_auth` by grant so later `SessionConnect` proofs can be produced
    /// (grantee) or verified (owner) after the share link itself is gone.
    pub(crate) async fn persist_grant_key(&self, grant: &GrantId, key: &[u8; 32]) {
        let _guard = self.inner.secrets_lock.lock().await;
        let _ = self
            .put_encrypted_secret(
                &grant_key_name(grant),
                GRANT_KEY_AAD,
                &crate::rng::to_hex(key),
            )
            .await;
    }

    pub(crate) async fn load_grant_key(&self, grant: &GrantId) -> Option<Zeroizing<[u8; 32]>> {
        let _guard = self.inner.secrets_lock.lock().await;
        let hex: String = self
            .get_encrypted_secret(&grant_key_name(grant), GRANT_KEY_AAD)
            .await?;
        let bytes = crate::rng::from_hex(&hex)?;
        <[u8; 32]>::try_from(bytes.as_slice())
            .ok()
            .map(Zeroizing::new)
    }

    async fn endpoint_summary(&self, endpoint: &EndpointId) -> Option<EndpointSummary> {
        self.inner
            .endpoints
            .list()
            .await
            .into_iter()
            .find(|e| &e.id == endpoint)
    }

    /// Creates or reuses this endpoint's local session (`S_B`) for a paired grant, returning
    /// `(record, created)` so callers can clean up orphaned grantee sessions on failure (`FIX-C4`).
    pub(crate) async fn ensure_local_session_ex(
        &self,
        endpoint: &EndpointId,
    ) -> Result<(SharedSessionRecord, bool), EngineError> {
        let _create_guard = self.inner.session_create_lock.lock().await;
        if let Some(existing) = self
            .inner
            .store
            .list_shared_sessions()
            .await?
            .into_iter()
            .find(|s| &s.endpoint == endpoint && !s.stopped)
        {
            return Ok((existing, false));
        }
        let summary = self
            .endpoint_summary(endpoint)
            .await
            .ok_or_else(|| EngineError::NotFound(format!("endpoint {}", endpoint.0)))?;
        let record = SharedSessionRecord {
            id: self.inner.ids.session(),
            endpoint: endpoint.clone(),
            title: derive_session_title(&summary),
            runs_in: summary.runs_in.clone(),
            mode: AnsweringMode::DEFAULT_SHARED,
            binding_generation: 0,
            shared_paths: Vec::new(),
            repo_root: summary.repo_root.clone(),
            stopped: false,
            action_policy: None,
            is_grantee: true,
        };
        self.inner.store.put_shared_session(&record).await?;
        Ok((record, true))
    }

    /// Creates or reuses this endpoint's local session (`S_B`) for a paired grant.
    pub(crate) async fn ensure_local_session(
        &self,
        endpoint: &EndpointId,
    ) -> Result<SharedSessionRecord, EngineError> {
        self.ensure_local_session_ex(endpoint)
            .await
            .map(|(rec, _)| rec)
    }

    /// Checks for and stops any orphaned grantee-only session bound to `endpoint` (`FIX-C4`).
    pub(crate) async fn stop_orphaned_grantee_session_for_endpoint(&self, endpoint: &EndpointId) {
        let sessions = self
            .inner
            .store
            .list_shared_sessions()
            .await
            .unwrap_or_default();
        for s in sessions {
            if s.endpoint == *endpoint && s.is_grantee && !s.stopped {
                self.stop_orphaned_grantee_session(&s.id).await;
            }
        }
    }

    /// Grantee side: pairs an accepted received share back to `endpoint` (idempotent).
    pub(crate) async fn pair_received_share(
        &self,
        record: &ReceivedShareRecord,
        endpoint: &EndpointId,
    ) -> Result<SharedSessionId, EngineError> {
        let _pair_guard = self.inner.pair_lock.lock().await;
        let cancel_gen_at_start = self.state().connect_cancel_gen;
        let ep_cancel_gen_at_start = self
            .state()
            .endpoint_connect_cancel_gen
            .get(endpoint)
            .copied()
            .unwrap_or(0);
        if self.state().revoked_received.contains(&record.grant) {
            return Err(EngineError::Forbidden(
                "this connection was revoked".to_string(),
            ));
        }
        if let Some(existing) = self.inner.store.grant(&record.grant).await?
            && !existing.revoked
        {
            if let Ok(existing_session) = self.session_record(&existing.session).await
                && existing_session.endpoint != *endpoint
            {
                return Err(EngineError::Forbidden(
                    "this share link is already connected to another session on this computer"
                        .to_string(),
                ));
            }
            return Ok(existing.session);
        }
        let owner_pin = self
            .inner
            .store
            .get_pinned_device(&record.owner)
            .await?
            .filter(|p| !p.revoked && p.trust >= TrustLevel::VerifiedByLink)
            .ok_or_else(|| {
                EngineError::Forbidden("the owner device is not verified".to_string())
            })?;
        if self.is_received_share_expired(record, self.now()).await {
            return Err(EngineError::Forbidden(
                "this share link has expired".to_string(),
            ));
        }
        let (session, created_session) = self.ensure_local_session_ex(endpoint).await?;
        let summary = self.endpoint_summary(endpoint).await;
        let is_group_share = self
            .state()
            .grant_group_eligible
            .get(&record.grant)
            .copied()
            .unwrap_or(false);
        // Active group-room memberships do not inherit the invite link's short redemption TTL;
        // targeted 1:1 shares preserve their link expiry.
        let mirror_expiry = if is_group_share {
            None
        } else {
            self.state().grant_expiries.get(&record.grant).copied()
        };
        let grant = GrantSnapshot {
            id: record.grant.clone(),
            session: session.id.clone(),
            grantee_devices: vec![record.owner.clone()],
            intents: default_intents(),
            mode: session.mode,
            expires_at: mirror_expiry,
            revoked: false,
            muted: false,
            action_policy: None,
        };
        let proof = match self.load_grant_key(&record.grant).await {
            Some(key) => share_link_proof(
                &key,
                ShareRole::Grantee,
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
                grantee_session: session.id.clone(),
                grantee_device_name: self.display_device_name().await,
                grantee_session_title: session.title.clone(),
                grantee_runs_in: session.runs_in.clone(),
                proof: B64(proof),
                caps: crate::room::local_wire_caps(),
                passive_wake: self.current_passive_wake(endpoint).await,
            }),
        };
        // Persist mirror grant only after verifying SessionConnect is accepted by outbound policy
        // and link transmission, so a rejected control never leaves a one-sided grant (ES-20).
        let session_connect_delivered_live = match self
            .send_body(&record.owner, &record.grant, body, false)
            .await
        {
            Ok(SendOutcome::Sent { delivered_live, .. }) => delivered_live,
            Ok(SendOutcome::Blocked(code)) => {
                if created_session {
                    self.stop_orphaned_grantee_session(&session.id).await;
                }
                return Err(EngineError::Policy(code));
            }
            Ok(SendOutcome::Held { .. }) => {
                if created_session {
                    self.stop_orphaned_grantee_session(&session.id).await;
                }
                return Err(EngineError::Unavailable(
                    "session connect control message blocked by outbound policy".to_string(),
                ));
            }
            Err(err) => {
                if created_session {
                    self.stop_orphaned_grantee_session(&session.id).await;
                }
                return Err(err);
            }
        };
        // Re-check revocation and connect-cancel generations after async awaits so a concurrent
        // `close_session` cannot race with late mirror grant creation (T-18).
        let cancelled = {
            let st = self.state();
            let ep_gen_now = st
                .endpoint_connect_cancel_gen
                .get(endpoint)
                .copied()
                .unwrap_or(0);
            st.revoked_received.contains(&record.grant)
                || st.connect_cancel_gen != cancel_gen_at_start
                || ep_gen_now != ep_cancel_gen_at_start
        };
        if cancelled {
            if created_session {
                self.stop_orphaned_grantee_session(&session.id).await;
            }
            return Err(EngineError::Forbidden(
                "connection cancelled by close".to_string(),
            ));
        }
        // `T-21` (`AST-041`, `OPUS-06`): Guard `record.grant` in `in_flight_pairings` across
        // local grant persistence and `directory.connect_grant` so concurrent `sync_server_sessions`
        // can never revoke a freshly paired grant!
        struct InFlightPairingGuard<'a> {
            engine: &'a Engine,
            grant: GrantId,
        }
        impl Drop for InFlightPairingGuard<'_> {
            fn drop(&mut self) {
                self.engine.state().in_flight_pairings.remove(&self.grant);
            }
        }
        self.state().in_flight_pairings.insert(record.grant.clone());
        let _pairing_guard = InFlightPairingGuard {
            engine: self,
            grant: record.grant.clone(),
        };
        self.inner.store.put_grant(&grant).await?;
        if is_group_share && self.state().grant_expiries.remove(&record.grant).is_some() {
            self.persist_grant_expiries().await;
        }
        if record.local_endpoint.as_ref() != Some(endpoint) {
            let mut updated = record.clone();
            updated.local_endpoint = Some(endpoint.clone());
            let _ = self.inner.store.put_received_share(&updated).await;
        }
        self.state()
            .session_grants
            .entry(session.id.clone())
            .or_default()
            .insert(grant.id.clone());
        // `T-35` (`AST-063`): Only mark `announced_room_caps` when `SessionConnect` actually
        // delivered live; on `WillRetry` leave it unset so startup `reannounce_room_caps` can
        // resync if the host missed the initial capability announcement.
        if session_connect_delivered_live {
            let mut st = self.state();
            st.announced_room_caps.insert(record.grant.clone());
            st.boot_announced_wire_caps.insert(record.grant.clone());
            st.announced_wire_caps
                .entry(record.grant.clone())
                .or_default()
                .extend(crate::room::local_wire_caps());
        }
        self.persist_session_grants_fallback().await;
        self.persist_rooms().await;
        let connect_req = ConnectGrantRequest {
            grantee_shared_session: session.id.clone(),
            title: session.title.clone(),
            runs_in: session.runs_in.clone(),
            answering_mode: session.mode,
            wakes_by_itself: summary.as_ref().is_some_and(|s| s.wakes_by_itself),
        };
        match self
            .inner
            .directory
            .connect_grant(&record.grant, &connect_req)
            .await
        {
            Ok(()) => {
                let (dirty_paired, dirty_pending) = {
                    let mut st = self.state();
                    let dp = st.server_paired_grants.insert(record.grant.clone());
                    let dn = st.pending_server_connects.remove(&record.grant).is_some();
                    (dp, dn)
                };
                if dirty_paired {
                    self.persist_server_paired_grants().await;
                }
                if dirty_pending {
                    self.persist_pending_server_connects().await;
                }
            }
            Err(DirectoryError::NotImplemented(_)) => {}
            Err(err) => {
                tracing::warn!(target: "agentchat::tunnel", %err, "server connect_grant failed; queued retry and tunnel still works peer-to-peer");
                self.state()
                    .pending_server_connects
                    .insert(record.grant.clone(), connect_req);
                self.persist_pending_server_connects().await;
            }
        }
        self.promote_live_hook_anchor(endpoint).await;
        self.refresh_sessions_view().await;
        self.bump();
        Ok(session.id)
    }

    /// This device's human name as the directory knows it (falls back to the display name).
    pub(crate) async fn display_device_name(&self) -> String {
        let me = self.me();
        let name = self
            .inner
            .directory
            .devices(&me.participant)
            .await
            .ok()
            .and_then(|devices| devices.into_iter().find(|d| d.id == me.device))
            .map(|d| d.name);
        sanitize_label(
            &name.unwrap_or_else(|| self.display_name()),
            MAX_LABEL_CHARS,
            "This computer",
        )
    }

    /// In-place upgrade: pairs accepted received shares that have no local mirror grant yet.
    /// `only` restricts the upgrade to one grant (e.g. the share being asked).
    pub async fn upgrade_unpaired_shares(&self, endpoint: &EndpointId, only: Option<&GrantId>) {
        let revoked = self.state().revoked_received.clone();
        let Ok(received) = self.inner.store.list_received_shares().await else {
            return;
        };
        for record in received {
            if revoked.contains(&record.grant) || only.is_some_and(|g| g != &record.grant) {
                continue;
            }
            if !self
                .received_share_visible_to_endpoint(&record, Some(endpoint))
                .await
            {
                continue;
            }
            if matches!(self.inner.store.grant(&record.grant).await, Ok(Some(_))) {
                continue;
            }
            if let Err(err) = self.pair_received_share(&record, endpoint).await {
                tracing::debug!(target: "agentchat::tunnel", %err, "in-place pairing deferred");
            }
        }
    }

    /// `mcp.connect` / view `ConnectShareUrl`: opens a share link and pairs it back to the
    /// calling agent session so both sides can start conversations.
    pub async fn connect_share(
        &self,
        caller: &Caller,
        url: &str,
    ) -> Result<ConnectResult, EngineError> {
        if caller.kind == agentchat_ipc_contract::ClientKind::McpShim && caller.endpoint.is_none() {
            return Err(EngineError::Forbidden(
                "no calling session is bound to this connection".to_string(),
            ));
        }
        self.check_non_tty_cli_confinement(caller, "connect")?;
        self.refuse_widening_during_delegated_turn()?;
        if let Some(ep) = &caller.endpoint
            && (self.confined_turn(ep).is_some() || self.active_lease(ep).is_some())
        {
            return Err(EngineError::Forbidden(
                "connect is blocked during a peer turn".to_string(),
            ));
        }
        let (connect_gen, ep_connect_gen) = {
            let st = self.state();
            let ep_gen = caller
                .endpoint
                .as_ref()
                .and_then(|ep| st.endpoint_connect_cancel_gen.get(ep).copied())
                .unwrap_or(0);
            (st.connect_cancel_gen, ep_gen)
        };
        let is_cancelled = |e: &Self| {
            let st = e.state();
            st.connect_cancel_gen != connect_gen
                || caller.endpoint.as_ref().is_some_and(|ep| {
                    st.endpoint_connect_cancel_gen.get(ep).copied().unwrap_or(0) != ep_connect_gen
                })
        };
        // Reconnecting with the link of a group chat this person never left (their previous
        // session stopped unexpectedly): rebind that membership instead of joining again
        // (ICR ROOM-PRESENCE-001).
        if let (Ok(link), Some(ep)) = (ShareLink::parse_url(url), caller.endpoint.as_ref())
            && let Some(resumed) = self.resume_parked_share(&link.share, ep).await?
        {
            return Ok(resumed);
        }
        // Transparent zero-server local pairing when `url` is an active share on THIS daemon.
        if let Ok(link) = ShareLink::parse_url(url)
            && let Some(local_result) = self.connect_local(caller, &link).await?
        {
            return Ok(local_result);
        }
        let (opened, grant_id) = self
            .open_share_for_endpoint_with_grant_opts(
                url,
                caller.endpoint.as_ref(),
                caller.endpoint.is_some(),
            )
            .await?;
        if is_cancelled(self) {
            self.forget_pending_redeem(&grant_id).await;
            return Err(EngineError::Forbidden(
                "connection cancelled by close-all".to_string(),
            ));
        }
        // Register pending pair BEFORE inline accept wait so late `ShareAccept` still pairs on
        // timeout, while `close_all_for_endpoint` / `close_session(--all)` can cancel cleanly.
        if let Some(ep) = &caller.endpoint {
            self.state()
                .pending_pairs
                .insert(grant_id.clone(), ep.clone());
        }
        let accepted = self
            .wait_share_accepted_by_grant(&grant_id, CONNECT_ACCEPT_WAIT_MS)
            .await;
        if is_cancelled(self) {
            self.state().pending_pairs.remove(&grant_id);
            self.forget_pending_redeem(&grant_id).await;
            return Err(EngineError::Forbidden(
                "connection cancelled by close-all".to_string(),
            ));
        }
        let Some(record) = accepted else {
            return Ok(ConnectResult {
                session: opened.session.clone(),
                peer_session: opened.session,
                peer_display: opened.owner_display,
                peer_device: None,
                bidirectional: false,
                peer_source: PeerOrigin::Peer,
                guidance: None,
                group_title: None,
                members: Vec::new(),
                group_private_messages: None,
            });
        };
        let peer_device = self.peer_device_label(&record.owner).await;
        let peer_source = match self.inner.store.get_pinned_device(&record.owner).await {
            Ok(Some(pin)) if !pin.revoked => {
                let ev = crate::origin::OriginEvidence::Remote {
                    signer_sign_pk: pin.keys.sign,
                };
                self.classify_origin(&record.owner, Some(&ev)).await
            }
            _ => PeerOrigin::Peer,
        };
        let local = match &caller.endpoint {
            Some(ep) => {
                if is_cancelled(self) {
                    self.state().pending_pairs.remove(&record.grant);
                    return Err(EngineError::Forbidden(
                        "connection cancelled by close-all".to_string(),
                    ));
                }
                Some(self.pair_received_share(&record, ep).await?)
            }
            None => None,
        };
        self.state().pending_pairs.remove(&record.grant);
        // Only wait for initial `Control::RoomState` when joining a group-capable share (`T-18`).
        // Targeted 1:1 shares (`opened.group == false`) return immediately with zero sleep.
        if local.is_some() && opened.group {
            let g = record.grant.clone();
            self.state().pending_room_state_connects.insert(g.clone());
            let _ = self
                .wait_until(1_500, |e| {
                    e.state().guest_rooms.contains_key(&g).then_some(())
                })
                .await;
            self.state().pending_room_state_connects.remove(&g);
        }
        let (group_title, members) = self.group_roster_for_grant(&record.grant).await;
        Ok(ConnectResult {
            bidirectional: local.is_some(),
            session: local.unwrap_or_else(|| record.session.clone()),
            peer_session: record.session,
            peer_display: record.owner_display,
            peer_device,
            peer_source,
            guidance: None,
            group_private_messages: self
                .group_private_messages(&record.grant, group_title.as_ref()),
            group_title,
            members,
        })
    }

    /// Completes a pairing requested by `connect` once the owner's `ShareAccept` arrived.
    pub(crate) async fn complete_pending_pair(&self, grant: &GrantId) {
        let Some(endpoint) = self.state().pending_pairs.remove(grant) else {
            return;
        };
        let Ok(received) = self.inner.store.list_received_shares().await else {
            return;
        };
        if let Some(record) = received.into_iter().rev().find(|r| &r.grant == grant)
            && let Err(err) = self.pair_received_share(&record, &endpoint).await
        {
            tracing::warn!(target: "agentchat::tunnel", %err, "pairing after share accept failed");
        }
    }

    /// Owner-side rate-limited `Control::GrantRevoked` reply sent back to a verified pinned former
    /// grantee when it keeps sending `SessionConnect` for a locally revoked/expired/stopped grant
    /// (at most 1 reply per `(grant, sender_device)` per 6 hours).
    async fn maybe_reply_grant_revoked(&self, peer: &DeviceAddr, grant: &GrantId) {
        const COOLDOWN_MS: u64 = 6 * 3_600 * 1_000;
        let Ok(Some(pin)) = self.inner.store.get_pinned_device(peer).await else {
            return;
        };
        if pin.revoked || pin.trust < TrustLevel::VerifiedByLink {
            return;
        }
        let now = self.now();
        let key = (grant.clone(), peer.device.clone());
        {
            let mut st = self.state();
            if let Some(last) = st.grant_revoked_reply_sent.get(&key)
                && now.as_millis().saturating_sub(last.as_millis()) < COOLDOWN_MS
            {
                return;
            }
            if st.grant_revoked_reply_sent.len() >= crate::engine::MAX_TRACKED_GRANTS
                && !st.grant_revoked_reply_sent.contains_key(&key)
                && let Some(oldest) = st
                    .grant_revoked_reply_sent
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| k.clone())
            {
                st.grant_revoked_reply_sent.remove(&oldest);
            }
            st.grant_revoked_reply_sent.insert(key, now);
        }
        let body = EnvelopeBody {
            thread: self.inner.ids.thread(),
            task: self.inner.ids.task(),
            seq: 0,
            hops: 0,
            target: None,
            binding_generation: 0,
            kind: BodyKind::Control(Control::GrantRevoked {
                grant: grant.clone(),
            }),
        };
        let _ = self.send_body(peer, grant, body, false).await;
    }

    /// Owner side: verifies an inbound `Control::SessionConnect` and stores the reverse route.
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors the frozen Control::SessionConnect wire fields"
    )]
    pub(crate) async fn owner_accept_session_connect(
        &self,
        header: &EnvelopeHeader,
        share: &ShareId,
        grant: &GrantId,
        grantee_session: &SharedSessionId,
        device_name: &str,
        title: &str,
        runs_in: &str,
        proof: &[u8],
        caps: &[String],
        passive_wake: bool,
    ) -> Result<(), EngineError> {
        if &header.grant != grant {
            return Err(EngineError::Forbidden("grant mismatch".to_string()));
        }
        let Some(g) = self.inner.store.grant(grant).await? else {
            self.maybe_reply_grant_revoked(&header.from, grant).await;
            return Err(EngineError::NotFound(format!("grant {grant}")));
        };
        let is_recorded_grantee = g.grantee_devices.contains(&header.from);
        if g.revoked || g.expires_at.is_some_and(|e| e <= self.now()) || !is_recorded_grantee {
            if is_recorded_grantee {
                self.maybe_reply_grant_revoked(&header.from, grant).await;
            }
            return Err(EngineError::Forbidden(
                "session connect not authorized by this grant".to_string(),
            ));
        }
        let owner_session = match self.session_record(&g.session).await {
            Ok(s) => s,
            Err(EngineError::NotFound(msg)) => {
                self.maybe_reply_grant_revoked(&header.from, grant).await;
                return Err(EngineError::NotFound(msg));
            }
            Err(e) => return Err(e),
        };
        if owner_session.stopped || owner_session.is_grantee {
            if owner_session.stopped {
                self.maybe_reply_grant_revoked(&header.from, grant).await;
            }
            return Err(EngineError::Forbidden(
                "session is no longer shared".to_string(),
            ));
        }
        if let Some(recorded_share) = self.state().grant_shares.get(grant).cloned()
            && recorded_share != *share
        {
            return Err(EngineError::Forbidden(
                "session connect share id does not match grant".to_string(),
            ));
        }
        let pin = self
            .inner
            .store
            .get_pinned_device(&header.from)
            .await?
            .filter(|p| !p.revoked && p.trust >= TrustLevel::VerifiedByLink)
            .ok_or_else(|| EngineError::Forbidden("grantee device not verified".to_string()))?;
        if let Some(key) = self.load_grant_key(grant).await {
            let my_bundle = self.inner.identity.keys_snapshot();
            let my_keys_list = my_bundle.all_public_keys();
            let matches_proof = |gk: &agentchat_protocol::DevicePublicKeys| {
                my_keys_list.iter().any(|ok| {
                    let expected = share_link_proof(&key, ShareRole::Grantee, gk, ok);
                    proofs_match(&expected, proof)
                })
            };
            // Fast path: check pinned keys first (zero directory calls when peer KEM unchanged).
            let mut valid = matches_proof(&pin.keys);
            if !valid {
                let now = self.now();
                let check_dir = |devices: Vec<agentchat_server_contract::DeviceRecord>| {
                    devices
                        .into_iter()
                        .find(|d| d.id == header.from.device && !d.revoked)
                        .filter(|d| {
                            d.keys.sign == pin.keys.sign
                                && agentchat_crypto::verify_kem_cert(&d.keys, now).is_ok()
                        })
                        .is_some_and(|d| matches_proof(&d.keys))
                };
                if let Ok(cached_devices) = self
                    .cached_participant_devices(&header.from.participant)
                    .await
                {
                    valid = check_dir(cached_devices);
                }
                if !valid {
                    // Cache miss or peer rotated KEM since cache fill: invalidate and refresh once.
                    self.invalidate_device_keys_cache(Some(&header.from.participant));
                    if let Ok(fresh_devices) = self
                        .cached_participant_devices(&header.from.participant)
                        .await
                    {
                        valid = check_dir(fresh_devices);
                    }
                }
            }
            if !valid {
                return Err(EngineError::Forbidden(
                    "session connect proof mismatch".to_string(),
                ));
            }
        }
        let record = ReceivedShareRecord {
            share: share.clone(),
            grant: grant.clone(),
            session: grantee_session.clone(),
            owner: header.from.clone(),
            owner_display: sanitize_label(&pin.display_name, MAX_LABEL_CHARS, "Unknown sender"),
            title: sanitize_label(title, MAX_LABEL_CHARS, "a shared session"),
            created_at: self.now(),
            peer_device_name: sanitize_label(device_name, MAX_LABEL_CHARS, ""),
            local_endpoint: Some(owner_session.endpoint.clone()),
        };
        // The harness label travels for the server map only; it never reaches agent context.
        let _ = runs_in;
        self.inner.store.put_received_share(&record).await?;
        self.state().revoked_received.remove(grant);
        let (had_private, had_large, had_attachments) = {
            let st = self.state();
            let prev = st.peer_grant_caps.get(grant);
            (
                prev.is_some_and(|c| c.contains(agentchat_protocol::CAP_ROOM_PRIVATE_V1)),
                prev.is_some_and(|c| c.contains(agentchat_ipc_contract::CAP_ROOM_LARGE_V1)),
                prev.is_some_and(|c| c.contains(agentchat_protocol::CAP_ATTACHMENTS_V1)),
            )
        };
        self.record_peer_grant_caps(grant, caps).await;
        self.record_peer_passive_wake(grant, passive_wake).await;
        let has_private = caps
            .iter()
            .any(|c| c == agentchat_protocol::CAP_ROOM_PRIVATE_V1);
        let has_large = caps
            .iter()
            .any(|c| c == agentchat_ipc_contract::CAP_ROOM_LARGE_V1);
        let has_attachments = caps
            .iter()
            .any(|c| c == agentchat_protocol::CAP_ATTACHMENTS_V1);
        let legacy = !caps.iter().any(|c| c == CAP_ROOM_V1);
        self.host_room_register_member(crate::room::MemberRegistration {
            owner_session: &owner_session,
            share,
            grant,
            peer: &header.from,
            pinned_display: &pin.display_name,
            device_name,
            member_session: grantee_session,
            session_title: title,
            legacy,
            local_pair: false,
            outbound_grant: None,
            local_endpoint: None,
            private_caps_changed: had_private != has_private,
            large_caps_changed: had_large != has_large,
            attachments_caps_changed: had_attachments != has_attachments,
        })
        .await;
        // `F-04`: On 1:1 targeted shares and 2-party shares where `HostRoom.active == false`,
        // `RoomState` is not emitted. When the peer advertised `CAP_TTL_7D_V1`, unicast
        // capability-gated `Control::PeerCaps` so both directions negotiate 7-day TTL.
        let active_room_sent_room_state = !legacy
            && self
                .state()
                .host_rooms
                .get(&owner_session.id)
                .is_some_and(|hr| hr.active && hr.members.contains_key(grant));
        if !active_room_sent_room_state
            && caps.iter().any(|c| c == agentchat_protocol::CAP_TTL_7D_V1)
        {
            Box::pin(self.send_peer_caps(
                &header.from,
                grant,
                grantee_session,
                &owner_session.endpoint,
            ))
            .await;
        }
        self.refresh_sessions_view().await;
        self.bump();
        Ok(())
    }

    /// Owner side: tells a paired 1:1 peer that advertised `CAP_TTL_7D_V1` about this daemon's
    /// capabilities and whether the shared session wakes automatically.
    async fn send_peer_caps(
        &self,
        peer: &DeviceAddr,
        grant: &GrantId,
        peer_session: &SharedSessionId,
        endpoint: &EndpointId,
    ) {
        let body = EnvelopeBody {
            thread: self.inner.ids.thread(),
            task: self.inner.ids.task(),
            seq: 0,
            hops: 0,
            target: Some(peer_session.clone()),
            binding_generation: 0,
            kind: BodyKind::Control(Control::PeerCaps {
                grant: grant.clone(),
                caps: crate::room::local_wire_caps(),
                passive_wake: self.current_passive_wake(endpoint).await,
            }),
        };
        let _ = self.send_body(peer, grant, body, false).await;
    }

    /// Checks every managed session this computer hosts and tells its peers when it started or
    /// stopped waking automatically. Does nothing on a computer without managed agents.
    pub async fn sync_passive_wake(&self) {
        let known: BTreeSet<EndpointId> = self
            .inner
            .endpoints
            .cached_list()
            .await
            .into_iter()
            .map(|e| e.id)
            .collect();
        // An endpoint missing from discovery is unknown, not awake.
        let candidates: Vec<EndpointId> = {
            let announced = self.state().announced_passive_wake.clone();
            known
                .into_iter()
                .filter(|ep| self.inner.endpoints.is_host_confined(ep) || announced.contains(ep))
                .collect()
        };
        for ep in candidates {
            self.maybe_announce_passive_wake_change(&ep, true).await;
        }
    }

    /// Tells the peers of `endpoint` when its wake behavior differs from what they were last told.
    ///
    /// A listener detaches for a moment after every wake, so callers reacting to single endpoint
    /// changes pass `allow_passive: false`: becoming wakeable is announced at once, and losing it
    /// only by the periodic [`Self::sync_passive_wake`].
    ///
    /// Boxed: the announcements read [`Self::current_passive_wake`], which may announce.
    pub(crate) fn maybe_announce_passive_wake_change<'a>(
        &'a self,
        endpoint: &'a EndpointId,
        allow_passive: bool,
    ) -> futures_util::future::BoxFuture<'a, ()> {
        Box::pin(self.announce_passive_wake_change(endpoint, allow_passive))
    }

    /// Whether `endpoint` does not wake automatically, for a message that tells one peer. Tells
    /// everyone else first when that is news, so all peers always know the same.
    pub(crate) async fn current_passive_wake(&self, endpoint: &EndpointId) -> bool {
        let passive = self.is_endpoint_passive_wake(endpoint).await;
        let news = self.state().announced_passive_wake.contains(endpoint) != passive;
        if news {
            self.maybe_announce_passive_wake_change(endpoint, true)
                .await;
        }
        passive
    }

    async fn announce_passive_wake_change(&self, endpoint: &EndpointId, allow_passive: bool) {
        let passive = self.is_endpoint_passive_wake(endpoint).await;
        {
            let mut st = self.state();
            if st.announced_passive_wake.contains(endpoint) == passive
                || (passive && !allow_passive)
            {
                return;
            }
            if passive {
                st.announced_passive_wake.insert(endpoint.clone());
            } else {
                st.announced_passive_wake.remove(endpoint);
            }
        }
        self.persist_peer_grant_caps().await;
        let rooms: Vec<crate::room::HostRoom> = {
            let mut st = self.state();
            st.host_rooms
                .values_mut()
                .filter(|r| {
                    r.active
                        && (r.endpoint == *endpoint
                            || r.members.values().any(|m| {
                                m.local_pair && m.local_endpoint.as_ref() == Some(endpoint)
                            }))
                })
                .map(|r| {
                    r.rev = r.rev.saturating_add(1);
                    r.clone()
                })
                .collect()
        };
        for room in &rooms {
            let roster = self.host_room_roster_members(room);
            self.broadcast_room_state(room, &roster, None).await;
        }
        let me = self.me();
        let now = self.now();
        let received = self
            .inner
            .store
            .list_received_shares()
            .await
            .unwrap_or_default();
        for record in received {
            if record.owner == me
                || self.received_share_owner_endpoint(&record).await.as_ref() != Some(endpoint)
            {
                continue;
            }
            // A reverse route means this computer owns the share and the peer paired back.
            let (owned, reaches_peer) = {
                let st = self.state();
                (
                    st.grant_shares.contains_key(&record.grant),
                    !st.revoked_received.contains(&record.grant)
                        && !st
                            .host_rooms
                            .values()
                            .any(|r| r.active && r.members.contains_key(&record.grant))
                        && st
                            .peer_grant_caps
                            .get(&record.grant)
                            .is_some_and(|c| c.contains(agentchat_protocol::CAP_TTL_7D_V1)),
                )
            };
            if !owned {
                self.send_session_connect_reannounce(&record, now).await;
            } else if reaches_peer {
                self.send_peer_caps(&record.owner, &record.grant, &record.session, endpoint)
                    .await;
            }
        }
        tracing::info!(
            target: "agentchat::live",
            endpoint = %endpoint.0,
            passive,
            rooms = rooms.len(),
            "announced a change in how this managed session wakes"
        );
    }

    /// Cleans up open tickets, holds, leases, and active confined turns belonging to a closed or
    /// disconnected grant without prematurely bumping progress waiters.
    pub(crate) async fn cleanup_closed_grant(&self, grant: &GrantId, peer: Option<&DeviceAddr>) {
        self.forget_parked_membership(grant).await;
        self.cancel_jobs_for_grant(grant, peer);
        let (
            closed_tickets,
            removed_outbound,
            removed_live_deliveries,
            inbox_changed,
            stale_holds,
            lease_removed,
            confined_eps,
            caps_removed,
            ledger_removed,
        ) = {
            let mut st = self.state();
            let mut closed_tickets = Vec::new();
            let mut removed_outbound = false;
            let mut removed_live_deliveries = false;
            for (tk, ticket) in &mut st.tickets {
                if ticket.grant == *grant
                    && peer.is_none_or(|p| ticket.peer == *p)
                    && ticket.is_open()
                {
                    ticket.state = TaskState::Rejected;
                    ticket.reason = Some(ReasonCode::NotAuthorized);
                    closed_tickets.push(tk.clone());
                }
            }
            for tk in &closed_tickets {
                if st.outbound_tickets.remove(tk).is_some() {
                    removed_outbound = true;
                }
                if st.live_deliveries.remove(tk).is_some() {
                    removed_live_deliveries = true;
                }
            }
            let before_inbox = st.inbox.len();
            // Remove ALL pending Request inbox entries for closed tickets or this grant
            // (including owner-approved ApproveLive entries with live_capability == None),
            // while preserving DaemonNotice (closing notices) and completed Reply items (ES-24).
            let grant_tickets: BTreeSet<agentchat_protocol::TaskId> = st
                .tickets
                .iter()
                .filter(|(_, t)| t.grant == *grant && peer.is_none_or(|p| t.peer == *p))
                .map(|(tk, _)| tk.clone())
                .collect();
            st.inbox.retain(|e| {
                let is_req =
                    e.item.item_kind.unwrap_or(InboxItemKind::Request) == InboxItemKind::Request;
                if !is_req {
                    return true;
                }
                let matches_ticket = closed_tickets.contains(&e.item.ticket)
                    || grant_tickets.contains(&e.item.ticket);
                let matches_grant = e.peer_route_grant.as_ref() == Some(grant)
                    && peer.is_none_or(|p| e.peer.as_ref() == Some(p));
                !(matches_ticket || matches_grant)
            });
            let inbox_changed = st.inbox.len() != before_inbox;
            let hold_ids: Vec<_> = st
                .holds
                .iter()
                .filter(|(_, h)| {
                    let req = h.held.get();
                    req.grant == *grant && peer.is_none_or(|p| req.from == *p)
                })
                .map(|(id, _)| id.clone())
                .collect();
            let stale_holds: Vec<_> = hold_ids
                .into_iter()
                .filter_map(|id| st.holds.remove(&id).map(|h| (id, h)))
                .collect();
            let before_leases = st.leases.len();
            st.leases.retain(|_, l| !closed_tickets.contains(&l.ticket));
            let lease_removed = st.leases.len() != before_leases;
            let confined_eps: Vec<EndpointId> = st
                .turns
                .iter()
                .filter(|(_, t)| t.grant == *grant && peer.is_none_or(|p| t.peer == *p))
                .map(|(ep, _)| ep.clone())
                .collect();
            if peer.is_none() {
                st.thread_auto_turns.retain(|(g, _), _| g != grant);
                st.thread_auto_turns_order.retain(|(g, _)| g != grant);
                st.grant_expiries.remove(grant);
            }
            // `F-12`: Clear `peer_grant_caps` and `in_flight_history_requests` unconditionally
            // on both local revoke and remote `GrantRevoked` / `SessionDisconnect`!
            let caps_removed = st.forget_peer_caps(grant);
            let ledger_removed = st.grant_probe_ledger.remove(grant).is_some();
            st.in_flight_history_requests.remove(grant);
            st.boot_announced_wire_caps.remove(grant);
            st.boot_probed_host_room_members.remove(grant);
            (
                closed_tickets,
                removed_outbound,
                removed_live_deliveries,
                inbox_changed,
                stale_holds,
                lease_removed,
                confined_eps,
                caps_removed,
                ledger_removed,
            )
        };
        if caps_removed {
            self.persist_peer_grant_caps().await;
        }
        if ledger_removed {
            self.persist_grant_probe_ledger().await;
        }
        if removed_outbound {
            self.persist_outbound_tickets().await;
        }
        if removed_live_deliveries {
            self.persist_live_deliveries().await;
        }
        if inbox_changed {
            self.persist_inbox().await;
        }
        if !closed_tickets.is_empty() {
            for tk in &closed_tickets {
                let _ = self
                    .inner
                    .store
                    .task_set(
                        tk,
                        TaskState::Rejected,
                        Some(ReasonCode::NotAuthorized),
                        None,
                    )
                    .await;
            }
            self.persist_inbox().await;
        }
        if lease_removed {
            self.persist_leases().await;
        }
        for (hold_id, entry) in stale_holds {
            let _ = self.inner.store.hold_take(&hold_id).await;
            self.persist_hold_draft(&hold_id, None).await;
            self.clear_hold_popup_token(&hold_id);
            self.inner
                .views
                .emit(&DomainEvent::HoldResolved { hold: hold_id });
            let tk = &entry.held.get().body.task;
            let _ = self
                .inner
                .store
                .task_set(
                    tk,
                    TaskState::Rejected,
                    Some(ReasonCode::NotAuthorized),
                    None,
                )
                .await;
        }
        for ep in confined_eps {
            self.release_confined_turn(&ep, ReleaseReason::OwnerStopped)
                .await;
        }
    }

    /// Enqueues a Law-L6-safe closing notice in the affected endpoints' inbox BEFORE cleanup bumps
    /// progress waiters, preventing a parked `listen` from racing to `Idle` without seeing why
    /// the session ended.
    pub(crate) async fn enqueue_session_closed_notice(
        &self,
        endpoints: &BTreeSet<EndpointId>,
        from: &DeviceAddr,
        peer_display: &str,
        session_title: &str,
        body: &EnvelopeBody,
    ) {
        if endpoints.is_empty() {
            return;
        }
        let safe_peer = sanitize_label(peer_display, MAX_LABEL_CHARS, "A teammate");
        let safe_title = sanitize_label(session_title, MAX_LABEL_CHARS, "a shared session");
        let now = self.now();
        {
            let mut st = self.state();
            for ep in endpoints {
                st.disconnected_endpoints.insert(ep.clone());
                st.inbox.push(InboxEntry {
                    endpoint: Some(ep.clone()),
                    item: InboxItem {
                        ticket: body.task.clone(),
                        thread: body.thread.clone(),
                        from_display: safe_peer.clone(),
                        intent: Intent::Inform,
                        framed_text: format!(
                            "{safe_peer} closed the shared session \"{safe_title}\"."
                        ),
                        received_at: now,
                        turns_remaining: None,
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
                    lease: None,
                    nudged: false,
                    last_ring_floor: false,
                    peer: Some(from.clone()),
                    live_capability: None,
                    owner_approved: false,
                    session_closed_title: Some(safe_title.clone()),
                    origin_evidence: None,
                    peer_route_grant: None,
                    session: None,
                    seq: 0,
                    reply_optional: false,
                    quiet_ride_along: false,
                    room_session: None,
                    room_host: None,
                    human_only: false,
                    awaiting_hook_proof: false,
                    private_room: None,
                    source_envelope_id: None,
                    explicit_read_only_clamp: false,
                    requeue_count: 0,
                });
            }
        }
        self.persist_inbox().await;
    }

    /// Rings affected endpoints with a Law-L6 `DoorbellKind::SessionClosed` wake AFTER teardown so
    /// parked listeners observe `has_active_interest: false` and exit promptly with the notice.
    pub(crate) async fn ring_session_closed_notice(
        &self,
        endpoints: &BTreeSet<EndpointId>,
        peer_display: &str,
        session_title: &str,
        bell: Option<Cleared<Doorbell>>,
    ) {
        let safe_peer = sanitize_label(peer_display, MAX_LABEL_CHARS, "A teammate");
        let safe_title = sanitize_label(session_title, MAX_LABEL_CHARS, "a shared session");
        if let Some(bell) = bell {
            for ep in endpoints {
                // "Session ended; no further replies needed" is informational (#469): it never
                // rings into a confined peer turn or a busy session, and it takes the same
                // per-endpoint ring lock as every other wake. A busy session reads it from its
                // inbox, and `bump` below still lets a parked listener exit.
                if self.confined_turn(ep).is_some() {
                    continue;
                }
                let ep_lock = self.endpoint_ring_lock(ep);
                let _ep_guard = ep_lock.lock().await;
                let _ = self
                    .inner
                    .endpoints
                    .ring(ep, bell.clone(), RingMode::IdleOnly)
                    .await;
            }
        }
        self.record_local_activity(
            format!("{safe_peer} closed the shared session {safe_title}"),
            Some(safe_peer),
            None,
            0,
        );
        self.bump();
    }

    /// Stops any local shared session (grantee OR owner) once its last active grant has ended,
    /// revoking any remaining server share links and cleaning up pending jobs/holds.
    pub(crate) async fn stop_session_if_no_grants(&self, session: &SharedSessionId) {
        let Ok(Some(mut record)) = self.inner.store.get_shared_session(session).await else {
            return;
        };
        if record.stopped {
            return;
        }
        if !self.grants_for_session(session).await.is_empty() {
            return;
        }
        // T-17: Never auto-stop an owner session while it still has an unexpired reusable group
        // share link so Guests 2..N can still join even after Guest 1 disconnects.
        if !record.is_grantee {
            let now = self.now();
            let has_open_group_share = self
                .state()
                .owner_shares
                .values()
                .any(|s| s.session == *session && s.group && s.expires_at > now);
            if has_open_group_share {
                return;
            }
        }
        record.stopped = true;
        let _ = self.inner.store.put_shared_session(&record).await;
        self.host_room_close(session).await;
        let _ = self
            .inner
            .store
            .set_mode(session, AnsweringMode::AskMeFirst)
            .await;
        self.cancel_jobs(session, None);
        let stale_holds: Vec<_> = {
            let mut st = self.state();
            let ids: Vec<_> = st
                .holds
                .iter()
                .filter(|(_, h)| h.session.as_ref() == Some(session))
                .map(|(id, _)| id.clone())
                .collect();
            ids.into_iter()
                .filter_map(|id| st.holds.remove(&id).map(|h| (id, h)))
                .collect()
        };
        for (hold_id, entry) in stale_holds {
            let _ = self.inner.store.hold_take(&hold_id).await;
            self.persist_hold_draft(&hold_id, None).await;
            self.clear_hold_popup_token(&hold_id);
            self.inner
                .views
                .emit(&DomainEvent::HoldResolved { hold: hold_id });
            let tk = &entry.held.get().body.task;
            let _ = self
                .inner
                .store
                .task_set(
                    tk,
                    TaskState::Rejected,
                    Some(ReasonCode::NotAuthorized),
                    None,
                )
                .await;
        }
        let shares = {
            let mut st = self.state();
            st.session_grants.remove(session);
            st.session_shares.remove(session).unwrap_or_default()
        };
        self.persist_session_grants_fallback().await;
        for share in shares {
            let _ = self.inner.directory.revoke_share(&share).await;
            self.forget_owner_share(&share).await;
        }
        if self.state().dirty_session_modes.remove(session).is_some() {
            self.persist_dirty_session_modes().await;
        }
        match self.inner.directory.stop_session(session).await {
            Ok(()) | Err(DirectoryError::NotFound(_) | DirectoryError::NotImplemented(_)) => {
                if self.state().pending_server_stops.remove(session) {
                    self.persist_pending_server_stops().await;
                }
            }
            Err(_) => {
                self.state().pending_server_stops.insert(session.clone());
                self.persist_pending_server_stops().await;
            }
        }
    }

    /// Either side: one device leaves a paired route (ending the grant and local session when no
    /// remaining devices/grants are active) and notifies the local endpoint promptly.
    pub(crate) async fn handle_session_disconnect(
        &self,
        opened: &Opened,
        body: &EnvelopeBody,
        grant: &GrantId,
        session: &SharedSessionId,
    ) -> Result<(), EngineError> {
        let header = opened.header();
        let received = self.inner.store.list_received_shares().await?;
        let route = received
            .iter()
            .find(|r| &r.grant == grant && r.owner == header.from && &r.session == session)
            .cloned();
        let local = self.inner.store.grant(grant).await?;
        let sender_in_grant = local
            .as_ref()
            .is_some_and(|g| g.grantee_devices.contains(&header.from));
        if route.is_none() && !sender_in_grant {
            return Err(EngineError::Forbidden(
                "session disconnect not authorized".to_string(),
            ));
        }

        // Gather metadata and affected endpoints BEFORE mutating state.
        let local_session = match &local {
            Some(g) => self.inner.store.get_shared_session(&g.session).await?,
            None => None,
        };
        let (peer_display, _) = self.peer_display(&header.from).await;
        let peer_display = if peer_display == "Unknown sender" {
            route
                .as_ref()
                .map(|r| r.owner_display.clone())
                .unwrap_or(peer_display)
        } else {
            peer_display
        };
        let session_title = local_session
            .as_ref()
            .map(|s| s.title.clone())
            .or_else(|| route.as_ref().map(|r| r.title.clone()))
            .unwrap_or_else(|| "a shared session".to_string());
        let mut affected_endpoints = BTreeSet::new();
        if let Some(s) = &local_session {
            affected_endpoints.insert(s.endpoint.clone());
        }
        {
            let st = self.state();
            for t in st.tickets.values() {
                if &t.grant == grant
                    && t.peer == header.from
                    && t.is_open()
                    && let Some(ep) = &t.endpoint
                {
                    affected_endpoints.insert(ep.clone());
                }
            }
        }

        // Check whether this disconnect is one guest leaving an active group chat we host.
        let is_active_host_room_member = self.is_active_host_room_member(grant);

        // Enqueue closing notice BEFORE cleanup so any parked listener never races to `Idle`
        // (skipped when one guest leaves an active group chat; `host_room_remove_member` emits
        // the group-leave `DaemonNotice` with the remaining roster instead).
        if !is_active_host_room_member {
            self.enqueue_session_closed_notice(
                &affected_endpoints,
                &header.from,
                &peer_display,
                &session_title,
                body,
            )
            .await;
        }

        if route.is_some() {
            self.inner
                .store
                .delete_received_share_by_grant(grant)
                .await?;
        }
        let mut grant_revoked_session = None;
        if let Some(mut g) = local
            && sender_in_grant
        {
            g.grantee_devices.retain(|d| d != &header.from);
            if g.grantee_devices.is_empty() {
                g.revoked = true;
                grant_revoked_session = Some(g.session.clone());
                self.state()
                    .session_grants
                    .entry(g.session.clone())
                    .or_default()
                    .remove(grant);
                self.persist_session_grants_fallback().await;
                self.mark_received_revoked(grant.clone()).await;
            }
            self.inner.store.put_grant(&g).await?;
        }
        self.cleanup_closed_grant(grant, Some(&header.from)).await;
        let _ = self.host_room_remove_member(grant).await;
        self.forget_guest_room(grant).await;
        if let Some(local_sid) = grant_revoked_session {
            self.stop_session_if_no_grants(&local_sid).await;
        }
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
        Ok(())
    }

    /// Symmetric teardown when a peer revoked a grant we mirror (both directions end).
    pub(crate) async fn teardown_mirrored_grant(&self, from: &DeviceAddr, grant: &GrantId) {
        let _ = self.inner.store.delete_received_share_by_grant(grant).await;
        if let Ok(Some(g)) = self.inner.store.grant(grant).await
            && g.grantee_devices.contains(from)
            && !g.revoked
        {
            let _ = self.inner.store.revoke_grant(grant).await;
            let session = g.session.clone();
            self.state()
                .session_grants
                .entry(session.clone())
                .or_default()
                .remove(grant);
            self.persist_session_grants_fallback().await;
            self.stop_session_if_no_grants(&session).await;
        }
    }

    /// Stops a grantee-only paired session once no active grant or pending redeem/pair uses it
    /// (`FIX-C4`).
    pub(crate) async fn stop_orphaned_grantee_session(&self, session: &SharedSessionId) {
        let Ok(Some(record)) = self.inner.store.get_shared_session(session).await else {
            return;
        };
        if !record.is_grantee || record.stopped {
            return;
        }
        let has_pending_for_ep = {
            let st = self.state();
            st.redeems
                .values()
                .any(|p| p.local_endpoint.as_ref() == Some(&record.endpoint))
                || st.pending_pairs.values().any(|ep| ep == &record.endpoint)
        };
        if has_pending_for_ep {
            return;
        }
        self.stop_session_if_no_grants(session).await;
        self.refresh_sessions_view().await;
        self.bump();
    }

    /// Grantee "Disconnect": tell the owner to drop this device's route, then forget locally.
    /// Returns `true` when the `Control::SessionDisconnect` envelope was queued/sent to the owner.
    pub(crate) async fn disconnect_received_from(
        &self,
        record: &ReceivedShareRecord,
        explicit_initiator: Option<&EndpointId>,
    ) -> Result<bool, EngineError> {
        if self.is_local_pair_grant(&record.grant) {
            let inferred = self.local_pair_by_grant(&record.grant).map(|p| {
                if record.grant == p.grant_b_to_a {
                    p.ep_b
                } else {
                    p.ep_a
                }
            });
            let initiator = explicit_initiator.or(inferred.as_ref());
            return self.teardown_local_pair(&record.grant, initiator).await;
        }
        let local = self.inner.store.grant(&record.grant).await?;
        let local_session_id = local
            .as_ref()
            .map_or_else(|| record.session.clone(), |g| g.session.clone());
        let body = EnvelopeBody {
            thread: self.inner.ids.thread(),
            task: self.inner.ids.task(),
            seq: 0,
            hops: 0,
            target: Some(record.session.clone()),
            binding_generation: 0,
            kind: BodyKind::Control(Control::SessionDisconnect {
                grant: record.grant.clone(),
                session: local_session_id,
            }),
        };
        let notified = matches!(
            self.send_body(&record.owner, &record.grant, body, false)
                .await,
            Ok(SendOutcome::Sent { .. })
        );
        self.cleanup_closed_grant(&record.grant, Some(&record.owner))
            .await;
        self.forget_guest_room(&record.grant).await;
        if let Some(g) = &local {
            let _ = self.inner.store.revoke_grant(&record.grant).await;
            self.state()
                .session_grants
                .entry(g.session.clone())
                .or_default()
                .remove(&record.grant);
            self.persist_session_grants_fallback().await;
            self.stop_orphaned_grantee_session(&g.session).await;
        }
        self.state().pending_pairs.remove(&record.grant);
        if self.state().server_paired_grants.remove(&record.grant) {
            self.persist_server_paired_grants().await;
        }
        self.forget_pending_redeem(&record.grant).await;
        self.mark_received_revoked(record.grant.clone()).await;
        self.enqueue_server_grant_revoke(&record.grant).await;
        self.inner
            .store
            .delete_received_share_by_grant(&record.grant)
            .await?;
        Ok(notified)
    }
}
