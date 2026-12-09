//! Explicit single-session sharing and the three-key `#fragment` protocol:
//!
//! 1. Owner `share_session`: random 32-byte `k`; `k_desc` seals the `ShareDescriptor`
//!    (WebCrypto AES-256-GCM), the server stores only `SHA-256(t_redeem)`; `k` lives solely in the
//!    returned `#fragment` URL.
//! 2. Grantee `open_share`: decrypts the descriptor (proves `k`), redeems with `t_redeem`, pins the
//!    directory-observed owner keys, and sends E2EE `Control::ShareRedeem { proof =
//!    HMAC(k_auth, "redeem" || owner_keys || grantee_keys) }`.
//! 3. Owner recomputes the proof with its TRUE keys and the directory's grantee keys (a server
//!    key substitution fails here), pins the grantee `VerifiedByLink`, creates the `Grant`, and
//!    replies `Control::ShareAccept { proof = HMAC(k_auth, "accept" || …) }`; the grantee verifies
//!    and upgrades the owner pin to `VerifiedByLink`.
//!
//! HKDF salt: the owner must seal the descriptor before the server assigns a `ShareId`, so both
//! sides derive with `ShareId::from_ulid(shared_session.ulid())` (see ICR `WP3-002`).

use std::collections::{BTreeMap, BTreeSet};

use agentchat_crypto::{
    derive_share_link_keys, open_share_descriptor, proofs_match, seal_share_descriptor,
    share_link_proof, verify_kem_cert,
};
use agentchat_ipc_contract::{ShareSessionParams, ShareSessionResult};
use agentchat_policy::GrantSnapshot;
use agentchat_ports::{PinnedPeerDevice, ReceivedShareRecord, SharedSessionRecord};
use agentchat_protocol::{
    AnsweringMode, B64, BodyKind, Control, DevicePublicKeys, EnvelopeBody, EnvelopeHeader, GrantId,
    Intent, ParticipantId, ReasonCode, ShareDescriptor, ShareId, ShareLink, ShareRole,
    SharedSessionId, TaskState, Timestamp, TrustLevel,
};
use agentchat_server_contract::{CreateShareRequest, RedeemShareRequest, SharePublicMeta};
use agentchat_viewmodel::DomainEvent;
use serde::{Deserialize, Serialize};

use crate::engine::{Caller, Engine, EngineError, OwnerShare, PendingRedeem};
use crate::rng::{EntropyRng, from_hex, to_hex};

/// Default share-link lifetime.
pub const DEFAULT_SHARE_TTL_S: u32 = 7 * 86_400;
const SHARE_INDEX_KEY: &str = "agentchat/share-index";
const SESSION_GRANTS_KEY: &str = "agentchat/session-grants";
const REVOKED_RECEIVED_KEY: &str = "agentchat/revoked-received";

/// Result of opening a `#fragment` share link on the grantee device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenShareResult {
    pub share: ShareId,
    pub session: SharedSessionId,
    pub title: String,
    pub owner_display: String,
    pub harness: String,
    pub answering_hint: AnsweringMode,
    /// `pending` until the owner's `ShareAccept` arrives, then `verified`.
    pub state: String,
}

#[derive(Serialize, Deserialize)]
struct StoredOwnerShare {
    session: SharedSessionId,
    key_auth_hex: String,
    mode: AnsweringMode,
    expires_at: Timestamp,
    single_use: bool,
    #[serde(default)]
    for_participant: Option<ParticipantId>,
}

/// HKDF salt shared by owner and grantee (see module docs / ICR WP3-002).
#[must_use]
pub fn share_salt(session: &SharedSessionId) -> ShareId {
    ShareId::from_ulid(session.ulid())
}

/// Default intents granted on redemption (request_action/handoff need a local widening).
#[must_use]
pub fn default_intents() -> BTreeSet<Intent> {
    [Intent::Ask, Intent::Inform].into_iter().collect()
}

impl Engine {
    /// `mcp.share_session`: shares the CALLING session (bound by kernel PID) — never another.
    pub async fn share_session(
        &self,
        caller: &Caller,
        params: ShareSessionParams,
    ) -> Result<ShareSessionResult, EngineError> {
        let endpoint_id = caller.endpoint.clone().ok_or_else(|| {
            EngineError::Forbidden("no calling session is bound to this connection".to_string())
        })?;
        if self.active_lease(&endpoint_id).is_some() {
            return Err(EngineError::Forbidden(
                "share_session is blocked during a tainted turn".to_string(),
            ));
        }
        let endpoint = self
            .inner
            .endpoints
            .list()
            .await
            .into_iter()
            .find(|e| e.id == endpoint_id)
            .ok_or_else(|| EngineError::NotFound(format!("endpoint {}", endpoint_id.0)))?;
        let now = self.now();
        let existing = self
            .inner
            .store
            .list_shared_sessions()
            .await?
            .into_iter()
            .find(|s| s.endpoint == endpoint_id && !s.stopped);
        let prev_mode = existing.as_ref().map(|s| s.mode);
        let requested = match (params.mode, prev_mode) {
            (Some(m), _) => m,
            (None, Some(cur)) => cur,
            (None, None) => AnsweringMode::SharedContextOnly,
        };
        if !caller.is_local_human()
            && ((requested == AnsweringMode::ReadOnlySideHelper
                && prev_mode != Some(AnsweringMode::ReadOnlySideHelper))
                || prev_mode.is_some_and(|cur| requested > cur))
        {
            return Err(EngineError::Forbidden(
                "agents cannot select ReadOnlySideHelper or widen the answering mode; widen from the tray or a local prompt"
                    .to_string(),
            ));
        }
        let mut session = existing.unwrap_or_else(|| SharedSessionRecord {
            id: self.inner.ids.session(),
            endpoint: endpoint_id.clone(),
            title: params
                .title
                .clone()
                .unwrap_or_else(|| endpoint.title.clone()),
            runs_in: endpoint.runs_in.clone(),
            mode: requested,
            binding_generation: 0,
            shared_paths: params.shared_paths.clone(),
            repo_root: endpoint.repo_root.clone(),
            stopped: false,
        });
        if let Some(title) = &params.title {
            session.title.clone_from(title);
        }
        if !params.shared_paths.is_empty() {
            session.shared_paths.clone_from(&params.shared_paths);
        }
        // Repository policy can only clamp downward.
        let mut mode = requested;
        if let Some(opener) = &self.inner.cfg.repo_opener
            && let Ok(access) = opener(&session)
            && let Some(policy) = access.policy
        {
            if policy.disable_auto_answer {
                mode = AnsweringMode::AskMeFirst;
            } else if let Some(cap) = policy.max_mode {
                mode = mode.min(cap);
            }
        }
        let narrowed = prev_mode.is_some_and(|cur| mode < cur);
        session.mode = mode;
        self.inner.store.put_shared_session(&session).await?;
        if narrowed {
            let _ = self.inner.store.set_mode(&session.id, mode).await;
            self.cancel_jobs(&session.id, Some(mode));
        }

        let mut k = [0u8; 32];
        self.inner.entropy.fill(&mut k);
        let salt = share_salt(&session.id);
        let derived = derive_share_link_keys(&k, &salt);
        let descriptor = ShareDescriptor {
            session_label: session.title.clone(),
            owner_display: self.inner.identity.display_name.clone(),
            harness: session.runs_in.clone(),
            answering_hint: mode,
            created_at: now,
        };
        let plaintext = serde_json::to_vec(&descriptor)
            .map_err(|e| EngineError::Internal(format!("descriptor encode: {e}")))?;
        let sealed_descriptor = seal_share_descriptor(
            &derived.descriptor_aes_key,
            &salt,
            &plaintext,
            &mut EntropyRng(self.inner.entropy.as_ref()),
        )?;
        let ttl = params.ttl_s.unwrap_or(DEFAULT_SHARE_TTL_S);
        let expires_at = now.saturating_add_secs(u64::from(ttl));
        let single_use = params.for_participant.is_some();
        let record = self
            .inner
            .directory
            .create_share(&CreateShareRequest {
                shared_session: session.id.clone(),
                title: session.title.clone(),
                runs_in: session.runs_in.clone(),
                answering_mode: mode,
                grantee: params.for_participant.clone(),
                sealed_descriptor: B64(sealed_descriptor),
                redeem_verifier: B64(derived.redeem_verifier.to_vec()),
                max_redemptions: u32::from(single_use),
                expires_at,
                public_meta: SharePublicMeta {
                    harness: Some(session.runs_in.clone()),
                    wakes_by_itself: endpoint.wakes_by_itself,
                },
            })
            .await?;
        let owner_share = OwnerShare {
            share: record.id.clone(),
            session: session.id.clone(),
            key_auth: derived.key_auth_key,
            mode,
            expires_at,
            single_use,
            for_participant: params.for_participant.clone(),
        };
        self.persist_owner_share(&owner_share).await;
        {
            let mut st = self.state();
            st.owner_shares.insert(record.id.clone(), owner_share);
            st.session_shares
                .entry(session.id.clone())
                .or_default()
                .insert(record.id.clone());
        }
        let server = self
            .state()
            .server_url
            .clone()
            .unwrap_or_else(|| "https://agent-chat.invalid".to_string());
        let link = ShareLink {
            server,
            share: record.id,
            secret: k,
        };
        k = [0u8; 32];
        let _ = k;
        self.refresh_sessions_view().await;
        Ok(ShareSessionResult {
            session: session.id,
            share_url: link.to_https_url(),
            mode,
            wakes_by_itself: endpoint.wakes_by_itself,
        })
    }

    async fn persist_owner_share(&self, share: &OwnerShare) {
        let secrets = &self.inner.platform.secrets;
        let stored = StoredOwnerShare {
            session: share.session.clone(),
            key_auth_hex: to_hex(&share.key_auth),
            mode: share.mode,
            expires_at: share.expires_at,
            single_use: share.single_use,
            for_participant: share.for_participant.clone(),
        };
        if let Ok(json) = serde_json::to_vec(&stored) {
            let _ = secrets
                .put(&format!("agentchat/share/{}", share.share), &json)
                .await;
        }
        let mut index: Vec<ShareId> = match secrets.get(SHARE_INDEX_KEY).await {
            Ok(Some(raw)) => serde_json::from_slice(&raw).unwrap_or_default(),
            _ => Vec::new(),
        };
        if !index.contains(&share.share) {
            index.push(share.share.clone());
        }
        if let Ok(json) = serde_json::to_vec(&index) {
            let _ = secrets.put(SHARE_INDEX_KEY, &json).await;
        }
    }

    /// Reloads unexpired open owner shares from the `SecretStore` after a restart.
    pub(crate) async fn load_owner_shares(&self) {
        let secrets = &self.inner.platform.secrets;
        let index: Vec<ShareId> = match secrets.get(SHARE_INDEX_KEY).await {
            Ok(Some(raw)) => serde_json::from_slice(&raw).unwrap_or_default(),
            _ => Vec::new(),
        };
        let now = self.now();
        for share in index {
            let Ok(Some(raw)) = secrets.get(&format!("agentchat/share/{share}")).await else {
                continue;
            };
            let Ok(stored) = serde_json::from_slice::<StoredOwnerShare>(&raw) else {
                continue;
            };
            let Some(key_auth) = from_hex(&stored.key_auth_hex)
                .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
            else {
                continue;
            };
            if stored.expires_at <= now {
                continue;
            }
            let mut st = self.state();
            st.session_shares
                .entry(stored.session.clone())
                .or_default()
                .insert(share.clone());
            st.owner_shares.insert(
                share.clone(),
                OwnerShare {
                    share,
                    session: stored.session,
                    key_auth,
                    mode: stored.mode,
                    expires_at: stored.expires_at,
                    single_use: stored.single_use,
                    for_participant: stored.for_participant,
                },
            );
        }
    }

    pub(crate) async fn persist_session_grants(&self) {
        let map: BTreeMap<SharedSessionId, Vec<GrantId>> = self
            .state()
            .session_grants
            .iter()
            .map(|(s, gs)| (s.clone(), gs.iter().cloned().collect()))
            .collect();
        if let Ok(json) = serde_json::to_vec(&map) {
            let _ = self
                .inner
                .platform
                .secrets
                .put(SESSION_GRANTS_KEY, &json)
                .await;
        }
    }

    pub(crate) async fn load_session_grants(&self) {
        let Ok(Some(raw)) = self.inner.platform.secrets.get(SESSION_GRANTS_KEY).await else {
            return;
        };
        let Ok(map) = serde_json::from_slice::<BTreeMap<SharedSessionId, Vec<GrantId>>>(&raw)
        else {
            return;
        };
        let mut st = self.state();
        for (session, grants) in map {
            let entry = st.session_grants.entry(session).or_default();
            for g in grants {
                entry.insert(g);
            }
        }
    }

    pub(crate) async fn mark_received_revoked(&self, grant: GrantId) {
        let list: Vec<GrantId> = {
            let mut st = self.state();
            st.revoked_received.insert(grant);
            st.revoked_received.iter().cloned().collect()
        };
        if let Ok(json) = serde_json::to_vec(&list) {
            let _ = self
                .inner
                .platform
                .secrets
                .put(REVOKED_RECEIVED_KEY, &json)
                .await;
        }
    }

    pub(crate) async fn load_revoked_received(&self) {
        let Ok(Some(raw)) = self.inner.platform.secrets.get(REVOKED_RECEIVED_KEY).await else {
            return;
        };
        let Ok(list) = serde_json::from_slice::<Vec<GrantId>>(&raw) else {
            return;
        };
        let mut st = self.state();
        for g in list {
            st.revoked_received.insert(g);
        }
    }

    async fn forget_owner_share(&self, share: &ShareId) {
        self.state().owner_shares.remove(share);
        let _ = self
            .inner
            .platform
            .secrets
            .delete(&format!("agentchat/share/{share}"))
            .await;
    }

    pub(crate) async fn has_open_owner_share(&self) -> bool {
        let now = self.now();
        self.state()
            .owner_shares
            .values()
            .any(|s| s.expires_at > now)
    }

    /// `share.open`: grantee side of the `#fragment` flow.
    pub async fn open_share(&self, url: &str) -> Result<OpenShareResult, EngineError> {
        let link = ShareLink::parse_url(url).map_err(|e| EngineError::Invalid(e.to_string()))?;
        let record = self.inner.directory.get_share(&link.share).await?;
        let now = self.now();
        if record.revoked || record.expires_at <= now {
            return Err(EngineError::Forbidden(
                "this share link is no longer active".to_string(),
            ));
        }
        let salt = share_salt(&record.shared_session);
        let derived = derive_share_link_keys(&link.secret, &salt);
        let plaintext = open_share_descriptor(
            &derived.descriptor_aes_key,
            &salt,
            record.sealed_descriptor.as_bytes(),
        )
        .map_err(|_| EngineError::Invalid("share link secret does not match".to_string()))?;
        let descriptor: ShareDescriptor = serde_json::from_slice(&plaintext)
            .map_err(|e| EngineError::Invalid(format!("descriptor: {e}")))?;
        let redeemed = self
            .inner
            .directory
            .redeem_share(
                &link.share,
                &RedeemShareRequest {
                    redeem_token: B64(derived.redeem_token.to_vec()),
                },
            )
            .await?;
        let owner = agentchat_protocol::DeviceAddr {
            participant: redeemed.share.owner.clone(),
            device: redeemed.share.owner_device.clone(),
        };
        if &owner == self.me() {
            return Err(EngineError::Invalid(
                "you cannot redeem your own share".to_string(),
            ));
        }
        let owner_keys = redeemed.share.owner_keys.clone();
        verify_kem_cert(&owner_keys, now)?;
        // Directory-observed pin; upgraded to VerifiedByLink only after the owner's proof.
        let existing = self.inner.store.get_pinned_device(&owner).await?;
        let trust = existing
            .as_ref()
            .filter(|p| p.keys.sign == owner_keys.sign)
            .map_or(TrustLevel::DirectoryObserved, |p| {
                p.trust.max(TrustLevel::DirectoryObserved)
            });
        self.inner
            .store
            .put_pinned_device(&PinnedPeerDevice {
                addr: owner.clone(),
                keys: owner_keys.clone(),
                trust,
                display_name: descriptor.owner_display.clone(),
                revoked: false,
            })
            .await?;
        let my_keys = self.public_keys();
        let proof = share_link_proof(
            &derived.key_auth_key,
            ShareRole::Grantee,
            &owner_keys,
            &my_keys,
        );
        self.state().redeems.insert(
            link.share.clone(),
            PendingRedeem {
                share: link.share.clone(),
                key_auth: derived.key_auth_key,
                grant: redeemed.grant_id.clone(),
                session: record.shared_session.clone(),
                owner: owner.clone(),
                owner_keys,
                owner_display: descriptor.owner_display.clone(),
                title: descriptor.session_label.clone(),
            },
        );
        let body = EnvelopeBody {
            thread: self.inner.ids.thread(),
            task: self.inner.ids.task(),
            seq: 0,
            hops: 0,
            target: Some(record.shared_session.clone()),
            binding_generation: 0,
            kind: BodyKind::Control(Control::ShareRedeem {
                share: link.share.clone(),
                device_keys: my_keys,
                proof: B64(proof.to_vec()),
            }),
        };
        self.send_body(&owner, &redeemed.grant_id, body, false)
            .await?;
        Ok(OpenShareResult {
            share: link.share.clone(),
            session: record.shared_session,
            title: descriptor.session_label,
            owner_display: descriptor.owner_display,
            harness: descriptor.harness,
            answering_hint: descriptor.answering_hint,
            state: "pending".to_string(),
        })
    }

    /// Waits (bounded) until the owner's `ShareAccept` completes mutual key pinning.
    pub async fn wait_share_accepted(
        &self,
        share: &ShareId,
        timeout_ms: u64,
    ) -> Option<ReceivedShareRecord> {
        let share = share.clone();
        let store = std::sync::Arc::clone(&self.inner.store);
        let pending = |e: &Self| (!e.state().redeems.contains_key(&share)).then_some(());
        self.wait_until(timeout_ms, pending).await?;
        store
            .list_received_shares()
            .await
            .ok()?
            .into_iter()
            .rev()
            .find(|r| r.share == share)
    }

    /// Owner side: verifies `ShareRedeem`, pins the grantee `VerifiedByLink`, creates the grant.
    pub(crate) async fn owner_accept_redeem(
        &self,
        header: &EnvelopeHeader,
        body: &EnvelopeBody,
        share: &ShareId,
        claimed_keys: &DevicePublicKeys,
        proof: &[u8],
    ) -> Result<(), EngineError> {
        let now = self.now();
        let owner_share = self
            .state()
            .owner_shares
            .get(share)
            .cloned()
            .filter(|s| s.expires_at > now)
            .ok_or_else(|| EngineError::NotFound(format!("open share {share}")))?;
        if body.target.as_ref() != Some(&owner_share.session) {
            return Err(EngineError::Invalid("share/session mismatch".to_string()));
        }
        if owner_share
            .for_participant
            .as_ref()
            .is_some_and(|expected| expected != &header.from.participant)
        {
            return Err(EngineError::Forbidden(
                "share link is restricted to a different participant".to_string(),
            ));
        }
        let devices = self
            .inner
            .directory
            .devices(&header.from.participant)
            .await?;
        let device = devices
            .into_iter()
            .find(|d| d.id == header.from.device && !d.revoked)
            .ok_or_else(|| EngineError::NotFound("grantee device".to_string()))?;
        if device.keys != *claimed_keys {
            return Err(EngineError::Forbidden(
                "grantee keys differ from the directory record".to_string(),
            ));
        }
        verify_kem_cert(claimed_keys, now)?;
        let me = self.public_keys();
        let expected =
            share_link_proof(&owner_share.key_auth, ShareRole::Grantee, &me, claimed_keys);
        if !proofs_match(&expected, proof) {
            return Err(EngineError::Forbidden(
                "share key-auth proof mismatch (possible key substitution)".to_string(),
            ));
        }
        self.inner
            .store
            .put_pinned_device(&PinnedPeerDevice {
                addr: header.from.clone(),
                keys: claimed_keys.clone(),
                trust: TrustLevel::VerifiedByLink,
                display_name: device.name.clone(),
                revoked: false,
            })
            .await?;
        let session = self.session_record(&owner_share.session).await?;
        let grant = GrantSnapshot {
            id: header.grant.clone(),
            session: owner_share.session.clone(),
            grantee_devices: vec![header.from.clone()],
            intents: default_intents(),
            mode: session.mode,
            expires_at: None,
            revoked: false,
            muted: false,
        };
        self.inner.store.put_grant(&grant).await?;
        self.state()
            .session_grants
            .entry(owner_share.session.clone())
            .or_default()
            .insert(grant.id.clone());
        self.persist_session_grants().await;
        if owner_share.single_use {
            self.forget_owner_share(share).await;
        }
        let accept_proof =
            share_link_proof(&owner_share.key_auth, ShareRole::Owner, &me, claimed_keys);
        let accept = EnvelopeBody {
            thread: body.thread.clone(),
            task: body.task.clone(),
            seq: body.seq.saturating_add(1),
            hops: 0,
            target: Some(owner_share.session.clone()),
            binding_generation: session.binding_generation,
            kind: BodyKind::Control(Control::ShareAccept {
                share: share.clone(),
                grant: grant.id.clone(),
                session: owner_share.session.clone(),
                proof: B64(accept_proof.to_vec()),
            }),
        };
        self.send_body(&header.from, &grant.id, accept, false)
            .await?;
        self.refresh_sessions_view().await;
        self.bump();
        Ok(())
    }

    /// Grantee side: verifies the owner's `ShareAccept` proof and pins it `VerifiedByLink`.
    pub(crate) async fn grantee_complete_share(
        &self,
        header: &EnvelopeHeader,
        share: &ShareId,
        grant: &GrantId,
        session: &SharedSessionId,
        proof: &[u8],
    ) -> Result<(), EngineError> {
        let pending = self
            .state()
            .redeems
            .get(share)
            .cloned()
            .ok_or_else(|| EngineError::NotFound(format!("pending redemption {share}")))?;
        if header.from != pending.owner || grant != &pending.grant || session != &pending.session {
            return Err(EngineError::Forbidden(
                "share acceptance does not match".to_string(),
            ));
        }
        let me = self.public_keys();
        let expected = share_link_proof(
            &pending.key_auth,
            ShareRole::Owner,
            &pending.owner_keys,
            &me,
        );
        if !proofs_match(&expected, proof) {
            return Err(EngineError::Forbidden(
                "owner key-auth proof mismatch (possible key substitution)".to_string(),
            ));
        }
        self.inner
            .store
            .put_pinned_device(&PinnedPeerDevice {
                addr: pending.owner.clone(),
                keys: pending.owner_keys.clone(),
                trust: TrustLevel::VerifiedByLink,
                display_name: pending.owner_display.clone(),
                revoked: false,
            })
            .await?;
        self.inner
            .store
            .put_received_share(&ReceivedShareRecord {
                share: share.clone(),
                grant: grant.clone(),
                session: session.clone(),
                owner: pending.owner.clone(),
                owner_display: pending.owner_display.clone(),
                title: pending.title.clone(),
                created_at: self.now(),
            })
            .await?;
        self.state().redeems.remove(share);
        self.refresh_sessions_view().await;
        self.bump();
        Ok(())
    }

    /// `share.revoke`: stops sharing an owned session (revokes every grant, cancels in-flight
    /// answers, revokes server share links) or forgets a received share.
    pub async fn revoke_share(
        &self,
        caller: &Caller,
        session_id: &SharedSessionId,
    ) -> Result<(), EngineError> {
        if let Some(mut session) = self.inner.store.get_shared_session(session_id).await? {
            if caller.kind == agentchat_ipc_contract::ClientKind::McpShim
                && caller.endpoint.as_ref() != Some(&session.endpoint)
            {
                return Err(EngineError::Forbidden(
                    "agents may only stop sharing their own session".to_string(),
                ));
            }
            session.stopped = true;
            self.inner.store.put_shared_session(&session).await?;
            let _ = self
                .inner
                .store
                .set_mode(session_id, AnsweringMode::AskMeFirst)
                .await;
            self.cancel_jobs(session_id, None);
            let stale_holds: Vec<_> = {
                let mut st = self.state();
                let ids: Vec<_> = st
                    .holds
                    .iter()
                    .filter(|(_, h)| h.session.as_ref() == Some(session_id))
                    .map(|(id, _)| id.clone())
                    .collect();
                ids.into_iter()
                    .filter_map(|id| st.holds.remove(&id).map(|entry| (id, entry)))
                    .collect()
            };
            for (hold_id, entry) in stale_holds {
                let _ = self.inner.store.hold_take(&hold_id).await;
                self.inner
                    .views
                    .emit(&DomainEvent::HoldResolved { hold: hold_id });
                let h = entry.held.get();
                self.send_status(
                    &h.from,
                    &h.grant,
                    &h.body,
                    TaskState::Rejected,
                    Some(ReasonCode::NotAuthorized),
                )
                .await;
                let _ = self
                    .inner
                    .store
                    .task_set(
                        &h.body.task,
                        TaskState::Rejected,
                        Some(ReasonCode::NotAuthorized),
                        None,
                    )
                    .await;
                self.set_ticket_state(
                    &h.body.task,
                    TaskState::Rejected,
                    Some(ReasonCode::NotAuthorized),
                );
            }
            let (grants, shares) = {
                let mut st = self.state();
                (
                    st.session_grants.remove(session_id).unwrap_or_default(),
                    st.session_shares.remove(session_id).unwrap_or_default(),
                )
            };
            self.persist_session_grants().await;
            for share in shares {
                let _ = self.inner.directory.revoke_share(&share).await;
                self.forget_owner_share(&share).await;
            }
            for grant_id in grants {
                let snapshot = self.inner.store.grant(&grant_id).await.ok().flatten();
                let _ = self.inner.store.revoke_grant(&grant_id).await;
                if let Some(g) = snapshot {
                    for device in &g.grantee_devices {
                        let body = EnvelopeBody {
                            thread: self.inner.ids.thread(),
                            task: self.inner.ids.task(),
                            seq: 0,
                            hops: 0,
                            target: Some(session_id.clone()),
                            binding_generation: session.binding_generation,
                            kind: BodyKind::Control(Control::GrantRevoked {
                                grant: grant_id.clone(),
                            }),
                        };
                        let _ = self.send_body(device, &grant_id, body, false).await;
                    }
                }
            }
            self.refresh_sessions_view().await;
            self.bump();
            return Ok(());
        }
        let received = self
            .inner
            .store
            .list_received_shares()
            .await?
            .into_iter()
            .find(|r| &r.session == session_id)
            .ok_or_else(|| EngineError::NotFound(format!("session {session_id}")))?;
        self.mark_received_revoked(received.grant).await;
        self.bump();
        Ok(())
    }
}
