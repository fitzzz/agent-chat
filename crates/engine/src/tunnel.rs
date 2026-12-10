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

use agentchat_crypto::{proofs_match, share_link_proof};
use agentchat_ipc_contract::ConnectResult;
use agentchat_policy::GrantSnapshot;
use agentchat_ports::{
    DirectoryError, EndpointId, EndpointSummary, ReceivedShareRecord, SharedSessionRecord,
};
use agentchat_protocol::{
    AnsweringMode, B64, BodyKind, Control, DeviceAddr, EnvelopeBody, EnvelopeHeader, GrantId,
    ShareId, ShareRole, SharedSessionId, TrustLevel,
};
use agentchat_server_contract::ConnectGrantRequest;
use zeroize::Zeroizing;

use crate::engine::{Caller, Engine, EngineError, MAX_LABEL_CHARS, sanitize_label};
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

    /// Creates or reuses this endpoint's local session (`S_B`) for a paired grant.
    async fn ensure_local_session(
        &self,
        endpoint: &EndpointId,
    ) -> Result<SharedSessionRecord, EngineError> {
        if let Some(existing) = self
            .inner
            .store
            .list_shared_sessions()
            .await?
            .into_iter()
            .find(|s| &s.endpoint == endpoint && !s.stopped)
        {
            return Ok(existing);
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
        Ok(record)
    }

    /// Grantee side: pairs an accepted received share back to `endpoint` (idempotent).
    pub(crate) async fn pair_received_share(
        &self,
        record: &ReceivedShareRecord,
        endpoint: &EndpointId,
    ) -> Result<SharedSessionId, EngineError> {
        let _pair_guard = self.inner.pair_lock.lock().await;
        if self.state().revoked_received.contains(&record.grant) {
            return Err(EngineError::Forbidden(
                "this connection was revoked".to_string(),
            ));
        }
        if let Some(existing) = self.inner.store.grant(&record.grant).await? {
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
        let session = self.ensure_local_session(endpoint).await?;
        let summary = self.endpoint_summary(endpoint).await;
        let grant = GrantSnapshot {
            id: record.grant.clone(),
            session: session.id.clone(),
            grantee_devices: vec![record.owner.clone()],
            intents: default_intents(),
            mode: session.mode,
            expires_at: None,
            revoked: false,
            muted: false,
            action_policy: None,
        };
        self.inner.store.put_grant(&grant).await?;
        self.state()
            .session_grants
            .entry(session.id.clone())
            .or_default()
            .insert(grant.id.clone());
        self.persist_session_grants_fallback().await;
        match self
            .inner
            .directory
            .connect_grant(
                &record.grant,
                &ConnectGrantRequest {
                    grantee_shared_session: session.id.clone(),
                    title: session.title.clone(),
                    runs_in: session.runs_in.clone(),
                    answering_mode: session.mode,
                    wakes_by_itself: summary.as_ref().is_some_and(|s| s.wakes_by_itself),
                },
            )
            .await
        {
            Ok(()) | Err(DirectoryError::NotImplemented(_)) => {}
            Err(err) => {
                tracing::warn!(target: "agentchat::tunnel", %err, "server connect_grant failed; tunnel still works peer-to-peer");
            }
        }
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
            }),
        };
        self.send_body(&record.owner, &record.grant, body, false)
            .await?;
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
        if let Some(ep) = &caller.endpoint
            && self.confined_turn(ep).is_some()
        {
            return Err(EngineError::Forbidden(
                "connect is blocked during a peer turn".to_string(),
            ));
        }
        let opened = self.open_share(url).await?;
        let accepted = self
            .wait_share_accepted(&opened.share, CONNECT_ACCEPT_WAIT_MS)
            .await;
        let Some(record) = accepted else {
            // Only register a deferred pair if `ShareAccept` did not arrive within the inline wait,
            // preventing a concurrent race between `complete_pending_pair` and `connect_share`.
            if let Some(ep) = &caller.endpoint {
                self.state()
                    .pending_pairs
                    .insert(opened.share.clone(), ep.clone());
            }
            return Ok(ConnectResult {
                session: opened.session.clone(),
                peer_session: opened.session,
                peer_display: opened.owner_display,
                peer_device: None,
                bidirectional: false,
            });
        };
        let peer_device = self.peer_device_label(&record.owner).await;
        let local = match &caller.endpoint {
            Some(ep) => Some(self.pair_received_share(&record, ep).await?),
            None => None,
        };
        self.state().pending_pairs.remove(&record.share);
        Ok(ConnectResult {
            bidirectional: local.is_some(),
            session: local.unwrap_or_else(|| record.session.clone()),
            peer_session: record.session,
            peer_display: record.owner_display,
            peer_device,
        })
    }

    /// Completes a pairing requested by `connect` once the owner's `ShareAccept` arrived.
    pub(crate) async fn complete_pending_pair(&self, share: &ShareId) {
        let Some(endpoint) = self.state().pending_pairs.remove(share) else {
            return;
        };
        let Ok(received) = self.inner.store.list_received_shares().await else {
            return;
        };
        if let Some(record) = received.into_iter().rev().find(|r| &r.share == share)
            && let Err(err) = self.pair_received_share(&record, &endpoint).await
        {
            tracing::warn!(target: "agentchat::tunnel", %err, "pairing after share accept failed");
        }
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
    ) -> Result<(), EngineError> {
        if &header.grant != grant {
            return Err(EngineError::Forbidden("grant mismatch".to_string()));
        }
        let g = self
            .inner
            .store
            .grant(grant)
            .await?
            .ok_or_else(|| EngineError::NotFound(format!("grant {grant}")))?;
        if g.revoked
            || g.expires_at.is_some_and(|e| e <= self.now())
            || !g.grantee_devices.contains(&header.from)
        {
            return Err(EngineError::Forbidden(
                "session connect not authorized by this grant".to_string(),
            ));
        }
        let owner_session = self.session_record(&g.session).await?;
        if owner_session.stopped {
            return Err(EngineError::Forbidden(
                "session is no longer shared".to_string(),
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
            let expected =
                share_link_proof(&key, ShareRole::Grantee, &pin.keys, &self.public_keys());
            if !proofs_match(&expected, proof) {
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
        };
        // The harness label travels for the server map only; it never reaches agent context.
        let _ = runs_in;
        self.inner.store.put_received_share(&record).await?;
        self.state().revoked_received.remove(grant);
        self.refresh_sessions_view().await;
        self.bump();
        Ok(())
    }

    /// Either side: one device leaves a paired route without ending the whole grant.
    pub(crate) async fn handle_session_disconnect(
        &self,
        header: &EnvelopeHeader,
        grant: &GrantId,
        session: &SharedSessionId,
    ) -> Result<(), EngineError> {
        let received = self.inner.store.list_received_shares().await?;
        let route = received
            .iter()
            .find(|r| &r.grant == grant && r.owner == header.from && &r.session == session);
        let local = self.inner.store.grant(grant).await?;
        let sender_in_grant = local
            .as_ref()
            .is_some_and(|g| g.grantee_devices.contains(&header.from));
        if route.is_none() && !sender_in_grant {
            return Err(EngineError::Forbidden(
                "session disconnect not authorized".to_string(),
            ));
        }
        if route.is_some() {
            self.inner
                .store
                .delete_received_share_by_grant(grant)
                .await?;
        }
        if let Some(mut g) = local
            && sender_in_grant
        {
            g.grantee_devices.retain(|d| d != &header.from);
            if g.grantee_devices.is_empty() {
                g.revoked = true;
            }
            self.inner.store.put_grant(&g).await?;
        }
        let mut gone = BTreeSet::new();
        gone.insert(header.from.clone());
        self.prune_revoked_peer_routes(&gone).await;
        self.refresh_sessions_view().await;
        self.bump();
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
            self.stop_orphaned_grantee_session(&session).await;
        }
    }

    /// Stops a grantee-only paired session once no active grant uses it.
    pub(crate) async fn stop_orphaned_grantee_session(&self, session: &SharedSessionId) {
        let Ok(Some(mut record)) = self.inner.store.get_shared_session(session).await else {
            return;
        };
        if !record.is_grantee || record.stopped {
            return;
        }
        if !self.grants_for_session(session).await.is_empty() {
            return;
        }
        record.stopped = true;
        let _ = self.inner.store.put_shared_session(&record).await;
        match self.inner.directory.stop_session(session).await {
            Ok(()) | Err(DirectoryError::NotFound(_) | DirectoryError::NotImplemented(_)) => {}
            Err(_) => {
                self.state().pending_server_stops.insert(session.clone());
                self.persist_pending_server_stops().await;
            }
        }
    }

    /// Grantee "Disconnect": tell the owner to drop this device's route, then forget locally.
    pub(crate) async fn disconnect_received(
        &self,
        record: &ReceivedShareRecord,
    ) -> Result<(), EngineError> {
        let local = self.inner.store.grant(&record.grant).await?;
        if let Some(g) = &local {
            let body = EnvelopeBody {
                thread: self.inner.ids.thread(),
                task: self.inner.ids.task(),
                seq: 0,
                hops: 0,
                target: Some(record.session.clone()),
                binding_generation: 0,
                kind: BodyKind::Control(Control::SessionDisconnect {
                    grant: record.grant.clone(),
                    session: g.session.clone(),
                }),
            };
            let _ = self
                .send_body(&record.owner, &record.grant, body, false)
                .await;
            let _ = self.inner.store.revoke_grant(&record.grant).await;
            self.state()
                .session_grants
                .entry(g.session.clone())
                .or_default()
                .remove(&record.grant);
            self.persist_session_grants_fallback().await;
            self.stop_orphaned_grantee_session(&g.session).await;
        }
        self.mark_received_revoked(record.grant.clone()).await;
        self.inner
            .store
            .delete_received_share_by_grant(&record.grant)
            .await?;
        Ok(())
    }
}
