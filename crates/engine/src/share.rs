//! Explicit single-session sharing and the three-key `#fragment` protocol:
//!
//! 1. Owner `share_session`: mints `ShareId` + random 32-byte `k`; derives `k_desc`, `t_redeem`,
//!    `SHA-256(t_redeem)`, and `k_auth` bound to `ShareId` (matching browser `landing.js`);
//!    seals the `ShareDescriptor` (WebCrypto AES-256-GCM under AAD
//!    `"agentchat/v1/share-descriptor/" + share_id`); uploads the client-minted `ShareId` via
//!    `Directory::create_share_with_id`. `k` lives solely in the returned `#fragment` URL.
//! 2. Grantee `open_share`: validates the link's server origin against the configured server,
//!    fetches and decrypts the public ciphertext descriptor (`GET /api/v1/s/{share}/descriptor`)
//!    BEFORE redeeming, redeems with `t_redeem`, keeps tentative owner keys solely in a
//!    persisted `PendingRedeem` (never overwriting any existing device pin pre-proof), and sends
//!    E2EE `Control::ShareRedeem { proof = HMAC(k_auth, "redeem" || owner_keys || grantee_keys) }`.
//! 3. Owner recomputes the proof with its TRUE keys and the directory's grantee keys (a server
//!    key substitution fails here), pins the grantee `VerifiedByLink`, creates or updates the
//!    `Grant` (never clearing `muted` or colliding an existing `GrantId`, always binding
//!    `expires_at`), and replies `Control::ShareAccept { proof = HMAC(k_auth, "accept" || …) }`.
//! 4. Grantee verifies `ShareAccept`, pins the owner `VerifiedByLink` (preserving higher trust),
//!    and clears the persisted `PendingRedeem`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use agentchat_crypto::{
    derive_share_link_keys, open_share_descriptor, proofs_match, seal_share_descriptor,
    share_link_proof, verify_kem_cert,
};
use agentchat_ipc_contract::{
    ClientKind, CloseParams, CloseSessionResult, ClosedSessionSummary, ShareSessionParams,
    ShareSessionResult, WakePath,
};
use agentchat_policy::GrantSnapshot;
use agentchat_ports::{
    EndpointId, PinnedPeerDevice, ReceivedShareRecord, SharedSessionRecord, StoreError,
};
use agentchat_protocol::{
    AnsweringMode, B64, BodyKind, Control, DeviceAddr, DeviceId, DevicePublicKeys, EnvelopeBody,
    EnvelopeHeader, GrantId, Intent, ParticipantId, ReasonCode, ShareDescriptor, ShareId,
    ShareLink, ShareRole, SharedSessionId, TaskState, Timestamp, TrustLevel,
};
use agentchat_server_contract::{
    CreateShareRequest, DirectoryParticipant, RedeemShareRequest, SharePublicMeta,
};
use agentchat_viewmodel::DomainEvent;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ask::{matches_query, share_match_candidates};
use crate::engine::{
    Caller, Engine, EngineError, MAX_LABEL_CHARS, OwnerShare, PendingRedeem, sanitize_label,
};
use crate::pipeline::outbound::SendOutcome;
use crate::rng::{EntropyRng, from_hex, to_hex};

/// Default share-link lifetime.
pub const DEFAULT_SHARE_TTL_S: u32 = 7 * 86_400;
/// Redemption cap for untargeted links (matches server `MAX_REDEMPTIONS`).
pub const UNTARGETED_MAX_REDEMPTIONS: u32 = 100;

const SHARE_INDEX_KEY: &str = "agentchat/share-index";
/// Legacy v0.121..v0.144 pending-redeem index: MUST remain strictly `Vec<ShareId>` forever so
/// rolling back to v0.144 never breaks `connect` (`FIX-C2`).
const PENDING_REDEEM_INDEX_KEY: &str = "agentchat/pending-redeem-index";
/// Additive v2 pending-redeem index keyed by `GrantId` (`Vec<GrantId>`) for shared-device
/// multi-session/bot group connects (`FIX-C2`).
const PENDING_REDEEM_INDEX_V2_KEY: &str = "agentchat/pending-redeem-index-v2";
const PENDING_REDEEM_INDEX_V2_AAD: &[u8] = b"agentchat/v1/pending-redeem-index-v2";
const PENDING_REDEEM_V2_PREFIX: &str = "agentchat/pending-redeem-v2/";
const PENDING_REDEEM_V2_AAD: &[u8] = b"agentchat/v1/pending-redeem-v2";
const SESSION_GRANTS_FALLBACK_KEY: &str = "agentchat/session-grants";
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
    /// `true` when the opened share descriptor is group-capable (`T-18`).
    #[serde(default)]
    pub group: bool,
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
    #[serde(default)]
    group: bool,
}

#[derive(Serialize, Deserialize)]
struct StoredPendingRedeem {
    share: ShareId,
    key_auth_hex: String,
    grant: GrantId,
    session: SharedSessionId,
    owner: DeviceAddr,
    owner_keys: DevicePublicKeys,
    #[serde(default)]
    grantee_keys: Option<DevicePublicKeys>,
    owner_display: String,
    title: String,
    expires_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_endpoint: Option<EndpointId>,
    #[serde(default)]
    group: bool,
    #[serde(default)]
    pair_on_accept: bool,
}

fn normalize_shared_root(raw: &str) -> Option<String> {
    let trimmed = raw.trim().replace('\\', "/");
    let stripped = trimmed.trim_start_matches("./").trim_end_matches('/');
    if stripped.is_empty() || stripped == "." {
        return (!trimmed.is_empty()).then(|| ".".to_string());
    }
    if stripped.starts_with('/') || stripped.split('/').any(|c| c == ".." || c == ".") {
        return None;
    }
    Some(stripped.to_string())
}

fn root_covers(existing: &str, candidate: &str) -> bool {
    existing == "."
        || existing == candidate
        || candidate
            .strip_prefix(existing)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns `true` when `next` grants access to any folder not already covered by `prev`.
fn shared_paths_widened(prev: &[String], next: &[String]) -> bool {
    let prev_norm: Vec<String> = prev
        .iter()
        .filter_map(|p| normalize_shared_root(p))
        .collect();
    for cand in next {
        let Some(c_norm) = normalize_shared_root(cand) else {
            return true;
        };
        if !prev_norm.iter().any(|old| root_covers(old, &c_norm)) {
            return true;
        }
    }
    false
}

/// Default intents granted on redemption. `RequestAction` passes G4 and is decided at G11
/// (held for the owner unless an unforgeable `ActGrant` authorizes it); `Handoff` stays
/// opt-in and always needs the owner.
#[must_use]
pub fn default_intents() -> BTreeSet<Intent> {
    // LEGACY-INFORM-COMPAT (L-011): keep `Intent::Inform` in default grants during the rolling
    // transition so older daemons sending raw `Inform` pass G4 dual-authorization until Fitz, Lum,
    // and Kris have all upgraded.
    [Intent::Ask, Intent::Inform, Intent::RequestAction]
        .into_iter()
        .collect()
}

/// Normalizes a server URL to its canonical ASCII origin plus optional base path
/// (`scheme://host[:port][/prefix]`) using `agentchat_protocol::canonical_server_url`.
pub(crate) fn canonical_origin(raw: &str) -> Option<String> {
    agentchat_protocol::canonical_server_url(raw)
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
        self.check_non_tty_cli_confinement(caller, "share_session")?;
        if self.active_lease(&endpoint_id).is_some() || self.confined_turn(&endpoint_id).is_some() {
            return Err(EngineError::Forbidden(
                "share_session is blocked during a tainted or peer-triggered turn".to_string(),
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
        let _create_guard = self.inner.session_create_lock.lock().await;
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
            (None, None) => AnsweringMode::DEFAULT_SHARED,
        };
        if requested == AnsweringMode::ReadOnlySideHelper
            && prev_mode != Some(AnsweringMode::ReadOnlySideHelper)
        {
            if !caller.is_local_human() {
                return Err(EngineError::Forbidden(
                    "agents cannot select ReadOnlySideHelper; widen from the tray or a local prompt"
                        .to_string(),
                ));
            }
            self.refuse_widening_during_delegated_turn()?;
        } else if prev_mode.is_some_and(|cur| requested > cur) {
            // Clean local human turns (never peer/confined/tainted turns, never post-peer turns
            // before a turn boundary, and never managed bot endpoints) may change this session's
            // mode when the user explicitly asks (for example switching `AskMeFirst` back to
            // `LiveReadOnly` / Auto-reply).
            let clean_human_mcp_turn = caller.kind == ClientKind::McpShim
                && !crate::live::is_managed_bot_endpoint(&endpoint_id)
                && !self.has_peer_widening_fence(&endpoint_id, now);
            if !caller.is_local_human() && !clean_human_mcp_turn {
                return Err(EngineError::Forbidden(
                    "agents cannot widen the answering mode; widen from the tray or a local prompt"
                        .to_string(),
                ));
            }
            self.refuse_widening_during_delegated_turn()?;
        }
        let existed = existing.is_some();
        let existed_as_owner = existing.as_ref().is_some_and(|s| !s.is_grantee);
        let prev_paths = existing
            .as_ref()
            .map(|s| s.shared_paths.clone())
            .unwrap_or_default();
        let paths_changed = existed_as_owner
            && !params.shared_paths.is_empty()
            && params.shared_paths != prev_paths;
        if paths_changed && shared_paths_widened(&prev_paths, &params.shared_paths) {
            if !caller.is_local_human() {
                return Err(EngineError::Forbidden(
                    "agents cannot widen shared folders on an existing session; widen from a local prompt"
                        .to_string(),
                ));
            }
            self.refuse_widening_during_delegated_turn()?;
        }
        let mut session = existing.unwrap_or_else(|| SharedSessionRecord {
            id: self.inner.ids.session(),
            endpoint: endpoint_id.clone(),
            title: params
                .title
                .clone()
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| crate::tunnel::derive_session_title(&endpoint)),
            runs_in: endpoint.runs_in.clone(),
            mode: requested,
            binding_generation: 0,
            shared_paths: params.shared_paths.clone(),
            repo_root: endpoint.repo_root.clone(),
            stopped: false,
            action_policy: None,
            is_grantee: false,
        });
        if let Some(title) = &params.title {
            session.title.clone_from(title);
        }
        if !params.shared_paths.is_empty() {
            session.shared_paths.clone_from(&params.shared_paths);
        }
        session.is_grantee = false;
        if let Some(repo_root) = session.repo_root.as_deref() {
            self.refresh_workspace_secrets(repo_root);
        }
        // Repository policy can only clamp downward (and fails closed on policy/repo errors).
        let mut mode = requested;
        if let Some(policy) = self.repo_policy_fail_closed(&session) {
            if policy.disable_auto_answer {
                mode = AnsweringMode::AskMeFirst;
            } else if let Some(cap) = policy.max_mode {
                mode = mode.min(cap);
            }
        }
        let narrowed = prev_mode.is_some_and(|cur| mode < cur);
        let mode_changed = prev_mode.is_some_and(|cur| mode != cur);
        session.mode = mode;

        // Guard against concurrent `sync_server_sessions` falsely revoking a session mid-creation,
        // and avoid persisting session or folder/mode mutations until the server accepts the share.
        struct CreatingSessionGuard<'a> {
            engine: &'a Engine,
            session_id: SharedSessionId,
        }
        impl Drop for CreatingSessionGuard<'_> {
            fn drop(&mut self) {
                self.engine
                    .state()
                    .creating_sessions
                    .remove(&self.session_id);
            }
        }
        self.state().creating_sessions.insert(session.id.clone());
        let _creating_guard = CreatingSessionGuard {
            engine: self,
            session_id: session.id.clone(),
        };

        // Mint ShareId BEFORE sealing so HKDF salt and AES-GCM AAD bind directly to ShareId
        // (matching browser landing.js and server CreateShareBody.id).
        let share_id = self.inner.ids.share();
        let mut k = Zeroizing::new([0u8; 32]);
        self.inner.entropy.fill(k.as_mut_slice());
        let derived = derive_share_link_keys(&k, &share_id);
        let ttl = params.ttl_s.unwrap_or(DEFAULT_SHARE_TTL_S);
        let expires_at = now.saturating_add_secs(u64::from(ttl));
        let single_use = params.for_participant.is_some();
        let group = !single_use;
        let owner_handle = self.own_handle().await;
        let descriptor = ShareDescriptor {
            session_label: session.title.clone(),
            owner_display: self.display_name(),
            harness: session.runs_in.clone(),
            answering_hint: mode,
            created_at: now,
            group,
            owner_handle,
        };
        let plaintext = serde_json::to_vec(&descriptor)
            .map_err(|e| EngineError::Internal(format!("descriptor encode: {e}")))?;
        let sealed_descriptor = seal_share_descriptor(
            &derived.descriptor_aes_key,
            &share_id,
            &plaintext,
            &mut EntropyRng(self.inner.entropy.as_ref()),
        )?;
        let max_redemptions = if single_use {
            1
        } else {
            UNTARGETED_MAX_REDEMPTIONS
        };
        let record = self
            .inner
            .directory
            .create_share_with_id(
                Some(&share_id),
                &CreateShareRequest {
                    shared_session: session.id.clone(),
                    title: session.title.clone(),
                    runs_in: session.runs_in.clone(),
                    answering_mode: mode,
                    grantee: params.for_participant.clone(),
                    sealed_descriptor: B64(sealed_descriptor),
                    redeem_verifier: B64(derived.redeem_verifier.to_vec()),
                    max_redemptions,
                    expires_at,
                    public_meta: SharePublicMeta {
                        harness: Some(session.runs_in.clone()),
                        wakes_by_itself: endpoint.wakes_by_itself,
                    },
                    group: !single_use,
                },
            )
            .await?;
        if record.id != share_id {
            return Err(EngineError::Unavailable(
                "server ignored client-minted share id; refusing to issue undecryptable link"
                    .to_string(),
            ));
        }
        let effective_expiry = expires_at.min(record.expires_at);
        let owner_share = OwnerShare {
            share: record.id.clone(),
            session: session.id.clone(),
            key_auth: Zeroizing::new(derived.key_auth_key),
            mode,
            expires_at: effective_expiry,
            single_use,
            for_participant: params.for_participant.clone(),
            group,
        };
        // Persist owner share proof BEFORE mutating local session or returning the URL; compensate
        // at the directory if SecretStore persistence fails (ES-48).
        if let Err(err) = self.persist_owner_share(&owner_share).await {
            let _ = self.inner.directory.revoke_share(&record.id).await;
            return Err(err);
        }
        if paths_changed && !mode_changed {
            session.binding_generation = session.binding_generation.saturating_add(1);
        }
        self.inner.store.put_shared_session(&session).await?;
        if existed && mode_changed {
            // Apply mode transition across existing grants and bump binding_generation (ES-70).
            self.inner.store.set_mode(&session.id, mode).await?;
            if narrowed {
                self.cancel_jobs(&session.id, Some(mode));
            }
            self.sync_owner_shares_and_settings_for_mode(&session.id, mode)
                .await;
        } else if paths_changed {
            // Cancel in-flight jobs that may have used a wider folder set.
            self.cancel_jobs(&session.id, None);
        }
        let cleared_dirty = {
            let mut st = self.state();
            let d = st.dirty_session_modes.remove(&session.id).is_some();
            let s = st.pending_server_stops.remove(&session.id);
            (d, s)
        };
        if cleared_dirty.0 {
            self.persist_dirty_session_modes().await;
        }
        if cleared_dirty.1 {
            self.persist_pending_server_stops().await;
        }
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
            share: record.id.clone(),
            secret: *k,
        };
        self.ensure_host_room_for_share(&session, &record.id, group)
            .await;
        self.promote_live_hook_anchor(&endpoint_id).await;
        self.refresh_sessions_view().await;
        let wake = self.endpoint_wake_path(Some(&endpoint_id)).await;
        let wakes_by_itself = wake != WakePath::NextTurn || endpoint.wakes_by_itself;
        let (group_title, members) = if group {
            self.group_roster_for_host_session(&session.id).await
        } else {
            (None, Vec::new())
        };
        Ok(ShareSessionResult {
            session: session.id,
            share_url: link.to_https_url(),
            mode,
            wakes_by_itself,
            wake,
            has_active_interest: true,
            guidance: None,
            group_title,
            members,
            group_capable: group,
        })
    }

    pub(crate) async fn persist_owner_share(&self, share: &OwnerShare) -> Result<(), EngineError> {
        let _guard = self.inner.secrets_lock.lock().await;
        let secrets = &self.inner.platform.secrets;
        let stored = StoredOwnerShare {
            session: share.session.clone(),
            key_auth_hex: to_hex(share.key_auth.as_slice()),
            mode: share.mode,
            expires_at: share.expires_at,
            single_use: share.single_use,
            for_participant: share.for_participant.clone(),
            group: share.group,
        };
        let mut index: Vec<ShareId> = match secrets
            .get(SHARE_INDEX_KEY)
            .await
            .map_err(|e| EngineError::Unavailable(format!("read share index: {e}")))?
        {
            None => Vec::new(),
            Some(raw) => serde_json::from_slice(&raw)
                .map_err(|e| EngineError::Unavailable(format!("corrupt share index: {e}")))?,
        };
        // `T-36` (`CARBON-10`): Encrypt `StoredOwnerShare` (which holds `key_auth_hex`) at rest!
        let key = format!("agentchat/share/{}", share.share);
        self.put_encrypted_secret(&key, b"agentchat/v1/owner-share", &stored)
            .await?;
        if !index.contains(&share.share) {
            index.push(share.share.clone());
            let index_json = serde_json::to_vec(&index)
                .map_err(|e| EngineError::Internal(format!("encode share index: {e}")))?;
            if let Err(e) = secrets.put(SHARE_INDEX_KEY, &index_json).await {
                let _ = secrets.delete(&key).await;
                return Err(EngineError::Unavailable(format!(
                    "persist share index: {e}"
                )));
            }
        }
        Ok(())
    }

    /// Reloads unexpired open owner shares from the `SecretStore` after a restart, trying
    /// encrypted `StoredOwnerShare` first with graceful fallback to legacy plaintext JSON
    /// (`T-36` / `CARBON-10`) and pruning expired/missing keys from `SecretStore` and index.
    pub(crate) async fn load_owner_shares(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let secrets = &self.inner.platform.secrets;
        let index: Vec<ShareId> = match secrets.get(SHARE_INDEX_KEY).await {
            Ok(Some(raw)) => serde_json::from_slice(&raw).unwrap_or_default(),
            _ => Vec::new(),
        };
        let now = self.now();
        let mut kept_index: Vec<ShareId> = Vec::with_capacity(index.len());
        let mut dirty_index = false;
        for share in index {
            let key = format!("agentchat/share/{share}");
            let (stored, was_legacy_plaintext) = match self
                .try_get_encrypted_secret::<StoredOwnerShare>(&key, b"agentchat/v1/owner-share")
                .await
            {
                Ok(Some(s)) => (s, false),
                Ok(None) => {
                    dirty_index = true;
                    continue;
                }
                Err(_) => {
                    // Graceful rolling-upgrade fallback for pre-patch plaintext JSON blobs.
                    match secrets.get(&key).await {
                        Ok(Some(raw)) => match serde_json::from_slice::<StoredOwnerShare>(&raw) {
                            Ok(s) => (s, true),
                            Err(_) => {
                                let _ = secrets.delete(&key).await;
                                dirty_index = true;
                                continue;
                            }
                        },
                        Ok(None) => {
                            dirty_index = true;
                            continue;
                        }
                        Err(_) => {
                            // Transient SecretStore read failure: keep index entry intact.
                            kept_index.push(share);
                            continue;
                        }
                    }
                }
            };
            let Some(key_auth) = from_hex(&stored.key_auth_hex)
                .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
            else {
                let _ = secrets.delete(&key).await;
                dirty_index = true;
                continue;
            };
            if stored.expires_at <= now {
                let _ = secrets.delete(&key).await;
                dirty_index = true;
                continue;
            }
            if was_legacy_plaintext {
                let _ = self
                    .put_encrypted_secret(&key, b"agentchat/v1/owner-share", &stored)
                    .await;
            }
            kept_index.push(share.clone());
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
                    key_auth: Zeroizing::new(key_auth),
                    mode: stored.mode,
                    expires_at: stored.expires_at,
                    single_use: stored.single_use,
                    for_participant: stored.for_participant,
                    group: stored.group,
                },
            );
        }
        if dirty_index && let Ok(json) = serde_json::to_vec(&kept_index) {
            let _ = secrets.put(SHARE_INDEX_KEY, &json).await;
        }
    }

    async fn persist_pending_redeem(&self, pending: &PendingRedeem) -> Result<(), EngineError> {
        let _guard = self.inner.secrets_lock.lock().await;
        let stored = StoredPendingRedeem {
            share: pending.share.clone(),
            key_auth_hex: to_hex(pending.key_auth.as_slice()),
            grant: pending.grant.clone(),
            session: pending.session.clone(),
            owner: pending.owner.clone(),
            owner_keys: pending.owner_keys.clone(),
            grantee_keys: pending.grantee_keys.clone(),
            owner_display: pending.owner_display.clone(),
            title: pending.title.clone(),
            expires_at: pending.expires_at,
            local_endpoint: pending.local_endpoint.clone(),
            group: pending.group,
            pair_on_accept: pending.pair_on_accept,
        };
        // Write exclusively to the additive v2 GrantId-keyed index, leaving legacy
        // `PENDING_REDEEM_INDEX_KEY` strictly `Vec<ShareId>` for N-1 v0.144 rollback (`FIX-C2`).
        let key = format!("{PENDING_REDEEM_V2_PREFIX}{}", pending.grant);
        self.put_encrypted_secret(&key, PENDING_REDEEM_V2_AAD, &stored)
            .await?;
        let mut index: Vec<GrantId> = self
            .try_get_encrypted_secret(PENDING_REDEEM_INDEX_V2_KEY, PENDING_REDEEM_INDEX_V2_AAD)
            .await?
            .unwrap_or_default();
        if !index.contains(&pending.grant) {
            index.push(pending.grant.clone());
        }
        self.put_encrypted_secret(
            PENDING_REDEEM_INDEX_V2_KEY,
            PENDING_REDEEM_INDEX_V2_AAD,
            &index,
        )
        .await
    }

    pub(crate) async fn forget_pending_redeem(&self, grant: &GrantId) {
        let removed = self.state().redeems.remove(grant);
        let removed_share = removed.as_ref().map(|p| p.share.clone());
        let removed_ep = removed.and_then(|p| p.local_endpoint);
        {
            let _guard = self.inner.secrets_lock.lock().await;
            // 1. Remove from additive v2 GrantId-keyed store.
            let _ = self
                .inner
                .platform
                .secrets
                .delete(&format!("{PENDING_REDEEM_V2_PREFIX}{grant}"))
                .await;
            if let Ok(Some(mut v2_index)) = self
                .try_get_encrypted_secret::<Vec<GrantId>>(
                    PENDING_REDEEM_INDEX_V2_KEY,
                    PENDING_REDEEM_INDEX_V2_AAD,
                )
                .await
            {
                let before = v2_index.len();
                v2_index.retain(|g| g != grant);
                if v2_index.len() != before {
                    let _ = self
                        .put_encrypted_secret(
                            PENDING_REDEEM_INDEX_V2_KEY,
                            PENDING_REDEEM_INDEX_V2_AAD,
                            &v2_index,
                        )
                        .await;
                }
            }

            // 2. Grant-verified cleanup of legacy `ShareId`-keyed store (`ASTRA-11`): ONLY remove
            //    a legacy `sh_` entry after confirming its stored `.grant == *grant`, so forgetting
            //    Bot B can never delete Bot A's coexisting legacy entry for the same `ShareId`!
            if let Ok(Some(mut legacy_index)) = self
                .try_get_encrypted_secret::<Vec<ShareId>>(
                    PENDING_REDEEM_INDEX_KEY,
                    b"agentchat/v1/pending-redeem-index",
                )
                .await
            {
                let candidates: Vec<ShareId> = match &removed_share {
                    Some(sh) if legacy_index.contains(sh) => vec![sh.clone()],
                    Some(_) => Vec::new(),
                    None => legacy_index.clone(),
                };
                let mut to_remove: Vec<ShareId> = Vec::new();
                for sh in candidates {
                    let legacy_key = format!("agentchat/pending-redeem/{sh}");
                    if let Ok(Some(stored)) = self
                        .try_get_encrypted_secret::<StoredPendingRedeem>(
                            &legacy_key,
                            b"agentchat/v1/pending-redeem",
                        )
                        .await
                        && &stored.grant == grant
                    {
                        let _ = self.inner.platform.secrets.delete(&legacy_key).await;
                        to_remove.push(sh);
                    }
                }
                if !to_remove.is_empty() {
                    legacy_index.retain(|sh| !to_remove.contains(sh));
                    let _ = self
                        .put_encrypted_secret(
                            PENDING_REDEEM_INDEX_KEY,
                            b"agentchat/v1/pending-redeem-index",
                            &legacy_index,
                        )
                        .await;
                }
            }
        }
        if let Some(ep) = removed_ep {
            self.stop_orphaned_grantee_session_for_endpoint(&ep).await;
        }
    }

    /// Reloads unexpired grantee-side pending redemptions from `SecretStore` after a restart,
    /// merging both the legacy `ShareId`-keyed index (`PENDING_REDEEM_INDEX_KEY`, kept strictly
    /// `Vec<ShareId>` for N-1 v0.144 rollback) and the additive v2 `GrantId`-keyed index
    /// (`PENDING_REDEEM_INDEX_V2_KEY`, winning on duplicate `GrantId`), restoring persisted
    /// `pair_on_accept` into `st.pending_pairs`, and pruning expired/corrupt entries (`FIX-C2`,
    /// `FIX-C4`, `FIX-C5`).
    pub(crate) async fn load_pending_redeems(&self) {
        let now = self.now();
        let mut expired_endpoints: BTreeSet<EndpointId> = BTreeSet::new();
        {
            let _guard = self.inner.secrets_lock.lock().await;

            // 1. Load legacy `Vec<ShareId>` index first so v2 entries overwrite duplicates.
            if let Ok(Some(legacy_index)) = self
                .try_get_encrypted_secret::<Vec<ShareId>>(
                    PENDING_REDEEM_INDEX_KEY,
                    b"agentchat/v1/pending-redeem-index",
                )
                .await
            {
                let mut kept_legacy: Vec<ShareId> = Vec::with_capacity(legacy_index.len());
                let mut dirty_legacy = false;
                for share_id in legacy_index {
                    let key = format!("agentchat/pending-redeem/{share_id}");
                    let stored = match self
                        .try_get_encrypted_secret::<StoredPendingRedeem>(
                            &key,
                            b"agentchat/v1/pending-redeem",
                        )
                        .await
                    {
                        Ok(Some(s)) => s,
                        Ok(None) => {
                            dirty_legacy = true;
                            continue;
                        }
                        Err(EngineError::Internal(_)) => {
                            let _ = self.inner.platform.secrets.delete(&key).await;
                            dirty_legacy = true;
                            continue;
                        }
                        Err(_) => {
                            kept_legacy.push(share_id);
                            continue;
                        }
                    };
                    if stored.expires_at <= now {
                        if let Some(ep) = stored.local_endpoint {
                            expired_endpoints.insert(ep);
                        }
                        let _ = self.inner.platform.secrets.delete(&key).await;
                        dirty_legacy = true;
                        continue;
                    }
                    let Some(key_auth) = from_hex(&stored.key_auth_hex)
                        .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
                    else {
                        let _ = self.inner.platform.secrets.delete(&key).await;
                        dirty_legacy = true;
                        continue;
                    };
                    kept_legacy.push(share_id);
                    let mut st = self.state();
                    if stored.pair_on_accept
                        && let Some(ref ep) = stored.local_endpoint
                    {
                        st.pending_pairs.insert(stored.grant.clone(), ep.clone());
                    }
                    st.redeems.insert(
                        stored.grant.clone(),
                        PendingRedeem {
                            share: stored.share,
                            key_auth: Zeroizing::new(key_auth),
                            grant: stored.grant,
                            session: stored.session,
                            owner: stored.owner,
                            owner_keys: stored.owner_keys,
                            grantee_keys: stored.grantee_keys,
                            owner_display: stored.owner_display,
                            title: stored.title,
                            expires_at: stored.expires_at,
                            local_endpoint: stored.local_endpoint,
                            group: stored.group,
                            pair_on_accept: stored.pair_on_accept,
                        },
                    );
                }
                if dirty_legacy {
                    let _ = self
                        .put_encrypted_secret(
                            PENDING_REDEEM_INDEX_KEY,
                            b"agentchat/v1/pending-redeem-index",
                            &kept_legacy,
                        )
                        .await;
                }
            }

            // 2. Load additive v2 `Vec<GrantId>` index (preferring v2 if duplicated).
            if let Ok(Some(v2_index)) = self
                .try_get_encrypted_secret::<Vec<GrantId>>(
                    PENDING_REDEEM_INDEX_V2_KEY,
                    PENDING_REDEEM_INDEX_V2_AAD,
                )
                .await
            {
                let mut kept_v2: Vec<GrantId> = Vec::with_capacity(v2_index.len());
                let mut dirty_v2 = false;
                for grant_id in v2_index {
                    let key = format!("{PENDING_REDEEM_V2_PREFIX}{grant_id}");
                    let stored = match self
                        .try_get_encrypted_secret::<StoredPendingRedeem>(
                            &key,
                            PENDING_REDEEM_V2_AAD,
                        )
                        .await
                    {
                        Ok(Some(s)) => s,
                        Ok(None) => {
                            dirty_v2 = true;
                            continue;
                        }
                        Err(EngineError::Internal(_)) => {
                            let _ = self.inner.platform.secrets.delete(&key).await;
                            dirty_v2 = true;
                            continue;
                        }
                        Err(_) => {
                            kept_v2.push(grant_id);
                            continue;
                        }
                    };
                    if stored.expires_at <= now {
                        if let Some(ep) = stored.local_endpoint {
                            expired_endpoints.insert(ep);
                        }
                        let _ = self.inner.platform.secrets.delete(&key).await;
                        dirty_v2 = true;
                        continue;
                    }
                    let Some(key_auth) = from_hex(&stored.key_auth_hex)
                        .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
                    else {
                        let _ = self.inner.platform.secrets.delete(&key).await;
                        dirty_v2 = true;
                        continue;
                    };
                    kept_v2.push(grant_id);
                    let mut st = self.state();
                    if stored.pair_on_accept
                        && let Some(ref ep) = stored.local_endpoint
                    {
                        st.pending_pairs.insert(stored.grant.clone(), ep.clone());
                    }
                    st.redeems.insert(
                        stored.grant.clone(),
                        PendingRedeem {
                            share: stored.share,
                            key_auth: Zeroizing::new(key_auth),
                            grant: stored.grant,
                            session: stored.session,
                            owner: stored.owner,
                            owner_keys: stored.owner_keys,
                            grantee_keys: stored.grantee_keys,
                            owner_display: stored.owner_display,
                            title: stored.title,
                            expires_at: stored.expires_at,
                            local_endpoint: stored.local_endpoint,
                            group: stored.group,
                            pair_on_accept: stored.pair_on_accept,
                        },
                    );
                }
                if dirty_v2 {
                    let _ = self
                        .put_encrypted_secret(
                            PENDING_REDEEM_INDEX_V2_KEY,
                            PENDING_REDEEM_INDEX_V2_AAD,
                            &kept_v2,
                        )
                        .await;
                }
            }
        }
        for ep in expired_endpoints {
            self.stop_orphaned_grantee_session_for_endpoint(&ep).await;
        }
    }

    /// Clears all owner shares, pending redeems (both v2 and legacy), and pending pairs in memory
    /// and `SecretStore` during `sign_out` / `set_server` origin change (`T-22` / `CARBON-03`).
    pub(crate) async fn clear_shares_and_redeems_on_teardown(&self) {
        let (share_ids, redeem_grants, redeem_shares) = {
            let mut st = self.state();
            let sids: Vec<ShareId> = st.owner_shares.keys().cloned().collect();
            let rgrants: Vec<GrantId> = st.redeems.keys().cloned().collect();
            let rshares: Vec<ShareId> = st.redeems.values().map(|p| p.share.clone()).collect();
            st.owner_shares.clear();
            st.session_shares.clear();
            st.redeems.clear();
            st.pending_pairs.clear();
            (sids, rgrants, rshares)
        };
        let _guard = self.inner.secrets_lock.lock().await;
        let secrets = &self.inner.platform.secrets;
        let mut all_shares = share_ids;
        if let Ok(Some(raw)) = secrets.get(SHARE_INDEX_KEY).await
            && let Ok(persisted) = serde_json::from_slice::<Vec<ShareId>>(&raw)
        {
            for id in persisted {
                if !all_shares.contains(&id) {
                    all_shares.push(id);
                }
            }
        }
        for id in all_shares {
            let _ = secrets.delete(&format!("agentchat/share/{id}")).await;
        }
        let _ = secrets.delete(SHARE_INDEX_KEY).await;

        // Clear v2 GrantId-keyed pending redeems.
        let mut all_v2_grants = redeem_grants;
        if let Ok(Some(persisted)) = self
            .try_get_encrypted_secret::<Vec<GrantId>>(
                PENDING_REDEEM_INDEX_V2_KEY,
                PENDING_REDEEM_INDEX_V2_AAD,
            )
            .await
        {
            for g in persisted {
                if !all_v2_grants.contains(&g) {
                    all_v2_grants.push(g);
                }
            }
        }
        for g in all_v2_grants {
            let _ = secrets
                .delete(&format!("{PENDING_REDEEM_V2_PREFIX}{g}"))
                .await;
        }
        let _ = secrets.delete(PENDING_REDEEM_INDEX_V2_KEY).await;

        // Clear legacy ShareId-keyed pending redeems.
        let mut all_legacy_shares = redeem_shares;
        if let Ok(Some(persisted)) = self
            .try_get_encrypted_secret::<Vec<ShareId>>(
                PENDING_REDEEM_INDEX_KEY,
                b"agentchat/v1/pending-redeem-index",
            )
            .await
        {
            for sh in persisted {
                if !all_legacy_shares.contains(&sh) {
                    all_legacy_shares.push(sh);
                }
            }
        }
        for sh in all_legacy_shares {
            let _ = secrets
                .delete(&format!("agentchat/pending-redeem/{sh}"))
                .await;
        }
        let _ = secrets.delete(PENDING_REDEEM_INDEX_KEY).await;
    }

    /// Looks up tentative owner keys for an outbound `Control::ShareRedeem` before the owner is
    /// pinned in `Store`.
    pub(crate) fn pending_redeem_keys_for_grant(
        &self,
        owner: &DeviceAddr,
        grant: &GrantId,
        share: &ShareId,
    ) -> Option<DevicePublicKeys> {
        let now = self.now();
        self.state()
            .redeems
            .get(grant)
            .filter(|p| &p.owner == owner && &p.share == share && p.expires_at > now)
            .map(|p| p.owner_keys.clone())
    }

    /// Looks up tentative owner keys for an inbound `Control::ShareAccept` from an owner whose
    /// pin has not yet been committed to `Store`.
    pub(crate) fn pending_redeem_keys_for_owner(
        &self,
        owner: &DeviceAddr,
    ) -> Option<DevicePublicKeys> {
        let now = self.now();
        self.state()
            .redeems
            .values()
            .find(|p| &p.owner == owner && p.expires_at > now)
            .map(|p| p.owner_keys.clone())
    }

    /// Derives the active (non-revoked, unexpired) `session -> grants` map directly from
    /// `Store::list_grants`, falling back to store-validated state if a concrete store does not
    /// implement `list_grants`.
    pub(crate) async fn active_grants_by_session(
        &self,
    ) -> BTreeMap<SharedSessionId, BTreeSet<GrantId>> {
        let now = self.now();
        match self.inner.store.list_grants().await {
            Ok(all) => {
                let mut map: BTreeMap<SharedSessionId, BTreeSet<GrantId>> = BTreeMap::new();
                for g in all {
                    if !g.revoked && g.expires_at.is_none_or(|e| e > now) {
                        map.entry(g.session).or_default().insert(g.id);
                    }
                }
                self.state().session_grants = map.clone();
                map
            }
            Err(StoreError::NotImplemented(_)) => {
                let cached = self.state().session_grants.clone();
                let mut verified: BTreeMap<SharedSessionId, BTreeSet<GrantId>> = BTreeMap::new();
                for (session, ids) in cached {
                    for id in ids {
                        if let Ok(Some(g)) = self.inner.store.grant(&id).await
                            && !g.revoked
                            && g.expires_at.is_none_or(|e| e > now)
                        {
                            verified.entry(session.clone()).or_default().insert(id);
                        }
                    }
                }
                self.state().session_grants = verified.clone();
                verified
            }
            Err(_) => self.state().session_grants.clone(),
        }
    }

    pub(crate) async fn grants_for_session(
        &self,
        session_id: &SharedSessionId,
    ) -> BTreeSet<GrantId> {
        self.active_grants_by_session()
            .await
            .remove(session_id)
            .unwrap_or_default()
    }

    pub(crate) async fn persist_session_grants_fallback(&self) {
        // Only write fallback index when Store::list_grants is unavailable.
        if !matches!(
            self.inner.store.list_grants().await,
            Err(StoreError::NotImplemented(_))
        ) {
            return;
        }
        let _guard = self.inner.secrets_lock.lock().await;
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
                .put(SESSION_GRANTS_FALLBACK_KEY, &json)
                .await;
        }
    }

    pub(crate) async fn load_session_grants(&self) {
        match self.inner.store.list_grants().await {
            Ok(_) => {
                let _ = self.active_grants_by_session().await;
            }
            Err(StoreError::NotImplemented(_)) => {
                let _guard = self.inner.secrets_lock.lock().await;
                let Ok(Some(raw)) = self
                    .inner
                    .platform
                    .secrets
                    .get(SESSION_GRANTS_FALLBACK_KEY)
                    .await
                else {
                    return;
                };
                let Ok(map) =
                    serde_json::from_slice::<BTreeMap<SharedSessionId, Vec<GrantId>>>(&raw)
                else {
                    return;
                };
                drop(_guard);
                let now = self.now();
                let mut verified: BTreeMap<SharedSessionId, BTreeSet<GrantId>> = BTreeMap::new();
                for (session, grants) in map {
                    for id in grants {
                        if let Ok(Some(g)) = self.inner.store.grant(&id).await
                            && !g.revoked
                            && g.expires_at.is_none_or(|e| e > now)
                        {
                            verified.entry(session.clone()).or_default().insert(id);
                        }
                    }
                }
                self.state().session_grants = verified;
            }
            Err(_) => {}
        }
    }

    pub(crate) async fn mark_received_revoked(&self, grant: GrantId) {
        let _guard = self.inner.secrets_lock.lock().await;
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
        let _guard = self.inner.secrets_lock.lock().await;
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

    pub(crate) async fn forget_owner_share(&self, share: &ShareId) {
        self.state().owner_shares.remove(share);
        let _guard = self.inner.secrets_lock.lock().await;
        let _ = self
            .inner
            .platform
            .secrets
            .delete(&format!("agentchat/share/{share}"))
            .await;
        if let Ok(Some(raw)) = self.inner.platform.secrets.get(SHARE_INDEX_KEY).await
            && let Ok(mut index) = serde_json::from_slice::<Vec<ShareId>>(&raw)
        {
            index.retain(|s| s != share);
            if let Ok(json) = serde_json::to_vec(&index) {
                let _ = self
                    .inner
                    .platform
                    .secrets
                    .put(SHARE_INDEX_KEY, &json)
                    .await;
            }
        }
    }

    pub(crate) async fn has_open_owner_share(&self) -> bool {
        let now = self.now();
        self.state()
            .owner_shares
            .values()
            .any(|s| s.expires_at > now)
    }

    /// Applies an authoritative presence lookup result for one already-pinned peer.
    pub(crate) async fn apply_pinned_peer_presence(
        &self,
        peer: &DeviceAddr,
        presence: Option<&agentchat_server_contract::PeerPresence>,
    ) {
        let Ok(Some(pinned)) = self.inner.store.get_pinned_device(peer).await else {
            return;
        };
        if pinned.revoked {
            let _ = self.inner.link.revoke_peer(peer).await;
            return;
        }
        let Some(p) = presence else {
            // Authoritative empty/absent presence clears stale direct LAN candidates (TC-26).
            let _ = self
                .inner
                .link
                .update_peer_candidates(peer, None, &[])
                .await;
            return;
        };
        if let Some(key) = &p.transport_key {
            let _ = self.inner.link.allow_peer(peer, key.as_bytes()).await;
            let _ = self
                .inner
                .link
                .update_peer_candidates(peer, Some(key.as_bytes()), &p.direct_candidates)
                .await;
        } else {
            let _ = self
                .inner
                .link
                .update_peer_candidates(peer, None, &[])
                .await;
        }
    }

    /// Best-effort LAN presence sync for an already-pinned peer: admits the peer's transport key
    /// into the LAN allowlist and refreshes its direct address candidates.
    pub(crate) async fn sync_pinned_peer_presence(&self, peer: &DeviceAddr) {
        let Ok(Some(pinned)) = self.inner.store.get_pinned_device(peer).await else {
            return;
        };
        if pinned.revoked {
            let _ = self.inner.link.revoke_peer(peer).await;
            return;
        }
        let Ok(presences) = self.inner.directory.fetch_presence(&peer.participant).await else {
            return;
        };
        let found = presences.iter().find(|p| p.device == peer.device);
        self.apply_pinned_peer_presence(peer, found).await;
    }

    /// `share.open`: grantee side of the `#fragment` flow.
    pub async fn open_share(&self, url: &str) -> Result<OpenShareResult, EngineError> {
        self.open_share_for_endpoint(url, None).await
    }

    /// `share.open` with caller confinement enforcement (`T-02`).
    pub async fn open_share_for_caller(
        &self,
        caller: &Caller,
        url: &str,
    ) -> Result<OpenShareResult, EngineError> {
        self.check_non_tty_cli_confinement(caller, "open_share")?;
        self.refuse_widening_during_delegated_turn()?;
        if let Some(ep) = &caller.endpoint
            && (self.confined_turn(ep).is_some() || self.active_lease(ep).is_some())
        {
            return Err(EngineError::Forbidden(
                "open_share is blocked during a peer turn".to_string(),
            ));
        }
        self.open_share_for_endpoint(url, caller.endpoint.as_ref())
            .await
    }

    pub(crate) async fn open_share_for_endpoint(
        &self,
        url: &str,
        local_endpoint: Option<&EndpointId>,
    ) -> Result<OpenShareResult, EngineError> {
        self.open_share_for_endpoint_with_grant(url, local_endpoint)
            .await
            .map(|(res, _)| res)
    }

    pub(crate) async fn open_share_for_endpoint_with_grant(
        &self,
        url: &str,
        local_endpoint: Option<&EndpointId>,
    ) -> Result<(OpenShareResult, GrantId), EngineError> {
        self.open_share_for_endpoint_with_grant_opts(url, local_endpoint, false)
            .await
    }

    pub(crate) async fn open_share_for_endpoint_with_grant_opts(
        &self,
        url: &str,
        local_endpoint: Option<&EndpointId>,
        pair_on_accept: bool,
    ) -> Result<(OpenShareResult, GrantId), EngineError> {
        let link = ShareLink::parse_url(url).map_err(|e| EngineError::Invalid(e.to_string()))?;
        let configured_server = self.state().server_url.clone().ok_or_else(|| {
            EngineError::Unavailable("no team server is configured on this device".to_string())
        })?;
        let configured_origin = canonical_origin(&configured_server)
            .ok_or_else(|| EngineError::Invalid("configured server URL is invalid".to_string()))?;
        let link_origin = canonical_origin(&link.server)
            .ok_or_else(|| EngineError::Invalid("share link server URL is invalid".to_string()))?;
        if configured_origin != link_origin {
            return Err(EngineError::Forbidden(
                "share link belongs to a different server than the one this device is signed into"
                    .to_string(),
            ));
        }

        // Fetch and decrypt the public ciphertext-only descriptor BEFORE redeeming so a wrong
        // `#fragment` secret fails locally and first-time grantees never hit the owner-only 404.
        let desc_resp = self
            .inner
            .directory
            .get_share_descriptor(&link.share)
            .await?;
        let now = self.now();
        if desc_resp.share != link.share || desc_resp.expires_at <= now {
            return Err(EngineError::Forbidden(
                "this share link is no longer active".to_string(),
            ));
        }
        let derived = derive_share_link_keys(&link.secret, &link.share);
        let plaintext = open_share_descriptor(
            &derived.descriptor_aes_key,
            &link.share,
            desc_resp.sealed_descriptor.as_bytes(),
        )
        .map_err(|_| EngineError::Invalid("share link secret does not match".to_string()))?;
        let descriptor: ShareDescriptor = serde_json::from_slice(&plaintext)
            .map_err(|e| EngineError::Invalid(format!("descriptor: {e}")))?;

        // For group shares redeemed by a specific local session, allocate/reuse its local
        // `SharedSessionId` ahead of redemption so the server can issue one distinct grant per
        // session on a shared machine (while staying idempotent for the same session). Track
        // `created_session` so any failure cleans up the orphaned grantee session (`FIX-C4`).
        let (grantee_shared_session, created_session) = match (descriptor.group, local_endpoint) {
            (true, Some(ep)) => {
                let (rec, created) = self.ensure_local_session_ex(ep).await?;
                (Some(rec.id.clone()), created.then_some(rec.id))
            }
            _ => (None, None),
        };

        let result = self
            .complete_open_share_redeem(
                &link,
                &desc_resp,
                &derived,
                descriptor,
                local_endpoint,
                pair_on_accept,
                grantee_shared_session,
                now,
            )
            .await;
        if result.is_err()
            && let Some(sid) = created_session
        {
            self.stop_orphaned_grantee_session(&sid).await;
        }
        result
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal helper wrapping redeem cleanup for newly-created grantee sessions"
    )]
    async fn complete_open_share_redeem(
        &self,
        link: &ShareLink,
        desc_resp: &agentchat_server_contract::ShareDescriptorResponse,
        derived: &agentchat_crypto::ShareLinkDerived,
        descriptor: ShareDescriptor,
        local_endpoint: Option<&EndpointId>,
        pair_on_accept: bool,
        grantee_shared_session: Option<SharedSessionId>,
        now: Timestamp,
    ) -> Result<(OpenShareResult, GrantId), EngineError> {
        let redeemed = self
            .inner
            .directory
            .redeem_share(
                &link.share,
                &RedeemShareRequest {
                    redeem_token: B64(derived.redeem_token.to_vec()),
                    grantee_shared_session,
                },
            )
            .await?;
        if redeemed.share.id != link.share
            || redeemed.share.revoked
            || redeemed.share.expires_at <= now
        {
            return Err(EngineError::Forbidden(
                "this share link is no longer active".to_string(),
            ));
        }
        if redeemed.share.sealed_descriptor != desc_resp.sealed_descriptor {
            return Err(EngineError::Forbidden(
                "server returned a different descriptor on redemption".to_string(),
            ));
        }

        // Atomic grant-ownership check BEFORE mutating `st.redeems`, `st.pending_pairs`, or
        // sending `Control::ShareRedeem` (`FIX-C3` / `ASTRA-03` / `NEON-09`): protects an already
        // connecting or connected session on this device when a legacy pre-v0.145 server ignores
        // `grantee_shared_session` and returns the same `GrantId`.
        if let Some(ep) = local_endpoint {
            let grant_owned_by_other = {
                let st = self.state();
                st.redeems
                    .get(&redeemed.grant_id)
                    .is_some_and(|p| p.local_endpoint.as_ref().is_some_and(|other| other != ep))
                    || st
                        .pending_pairs
                        .get(&redeemed.grant_id)
                        .is_some_and(|other| other != ep)
            } || self
                .inner
                .store
                .list_received_shares()
                .await?
                .into_iter()
                .any(|r| {
                    r.grant == redeemed.grant_id
                        && r.local_endpoint.as_ref().is_some_and(|other| other != ep)
                })
                || match self.inner.store.grant(&redeemed.grant_id).await? {
                    Some(g) if !g.revoked => self
                        .session_record(&g.session)
                        .await
                        .ok()
                        .is_some_and(|s| !s.stopped && s.endpoint != *ep),
                    _ => false,
                };
            if grant_owned_by_other {
                let msg = if descriptor.group {
                    "this share link is already connected to another session on this computer; upgrade the team server to connect multiple sessions on one device to the same group chat"
                } else {
                    "this share link is already connected to another session on this computer"
                };
                return Err(EngineError::Forbidden(msg.to_string()));
            }
        }

        let owner = DeviceAddr {
            participant: redeemed.share.owner.clone(),
            device: redeemed.share.owner_device.clone(),
        };
        if owner == self.me() {
            return Err(EngineError::Invalid(
                "you cannot redeem your own share".to_string(),
            ));
        }
        let owner_keys = redeemed.share.owner_keys.clone();
        verify_kem_cert(&owner_keys, now)?;

        // Never overwrite an existing pinned device key (especially verified or revoked pins)
        // before `ShareAccept` cryptographically proves key possession!
        if let Some(existing) = self.inner.store.get_pinned_device(&owner).await? {
            if existing.revoked {
                return Err(EngineError::Forbidden(
                    "peer device is revoked; refusing to open share".to_string(),
                ));
            }
            if existing.trust >= TrustLevel::VerifiedByLink && existing.keys.sign != owner_keys.sign
            {
                return Err(EngineError::Forbidden(
                    "server returned a different identity key for an already-verified peer"
                        .to_string(),
                ));
            }
        }

        let owner_display =
            sanitize_label(&descriptor.owner_display, MAX_LABEL_CHARS, "Unknown sender");
        let session_label = sanitize_label(
            &descriptor.session_label,
            MAX_LABEL_CHARS,
            "a shared session",
        );

        let my_keys = self.public_keys();
        let proof = share_link_proof(
            &derived.key_auth_key,
            ShareRole::Grantee,
            &owner_keys,
            &my_keys,
        );
        let pending = PendingRedeem {
            share: link.share.clone(),
            key_auth: Zeroizing::new(derived.key_auth_key),
            grant: redeemed.grant_id.clone(),
            session: redeemed.share.shared_session.clone(),
            owner: owner.clone(),
            owner_keys,
            grantee_keys: Some(my_keys.clone()),
            owner_display: owner_display.clone(),
            title: session_label.clone(),
            expires_at: redeemed.share.expires_at,
            local_endpoint: local_endpoint.cloned(),
            group: descriptor.group,
            pair_on_accept,
        };
        let grant_id = redeemed.grant_id.clone();
        self.persist_pending_redeem(&pending).await?;
        self.state().redeems.insert(grant_id.clone(), pending);

        let body = EnvelopeBody {
            thread: self.inner.ids.thread(),
            task: self.inner.ids.task(),
            seq: 0,
            hops: 0,
            target: Some(redeemed.share.shared_session.clone()),
            binding_generation: 0,
            kind: BodyKind::Control(Control::ShareRedeem {
                share: link.share.clone(),
                device_keys: my_keys,
                proof: B64(proof.to_vec()),
            }),
        };
        match self.send_body(&owner, &grant_id, body, false).await {
            Ok(SendOutcome::Sent { .. }) => {}
            Ok(SendOutcome::Blocked(code)) => {
                self.forget_pending_redeem(&grant_id).await;
                return Err(EngineError::Policy(code));
            }
            Ok(SendOutcome::Held { .. }) => {
                self.forget_pending_redeem(&grant_id).await;
                return Err(EngineError::Unavailable(
                    "share redeem control message was blocked by outbound policy".to_string(),
                ));
            }
            Err(err) => {
                self.forget_pending_redeem(&grant_id).await;
                return Err(err);
            }
        }
        Ok((
            OpenShareResult {
                share: link.share.clone(),
                session: redeemed.share.shared_session,
                title: session_label,
                owner_display,
                harness: descriptor.harness,
                answering_hint: descriptor.answering_hint,
                state: "pending".to_string(),
                group: descriptor.group,
            },
            grant_id,
        ))
    }

    /// Waits (bounded) until the owner's `ShareAccept` for `grant` completes mutual key pinning.
    pub async fn wait_share_accepted_by_grant(
        &self,
        grant: &GrantId,
        timeout_ms: u64,
    ) -> Option<ReceivedShareRecord> {
        let grant = grant.clone();
        let store = std::sync::Arc::clone(&self.inner.store);
        let pending = |e: &Self| (!e.state().redeems.contains_key(&grant)).then_some(());
        self.wait_until(timeout_ms, pending).await?;
        store
            .list_received_shares()
            .await
            .ok()?
            .into_iter()
            .rev()
            .find(|r| r.grant == grant)
    }

    /// Waits (bounded) until the owner's `ShareAccept` completes mutual key pinning.
    pub async fn wait_share_accepted(
        &self,
        share: &ShareId,
        timeout_ms: u64,
    ) -> Option<ReceivedShareRecord> {
        let share = share.clone();
        let store = std::sync::Arc::clone(&self.inner.store);
        let pending =
            |e: &Self| (!e.state().redeems.values().any(|p| p.share == share)).then_some(());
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
        let _pair_guard = self.inner.pair_lock.lock().await;
        // `T-21` (`AST-041`, `OPUS-06`): Protect `header.grant` from concurrent `sync_server_sessions`
        // revocation while the owner finishes accepting and recording the grant.
        struct InFlightRedeemGuard<'a> {
            engine: &'a Engine,
            grant: GrantId,
        }
        impl Drop for InFlightRedeemGuard<'_> {
            fn drop(&mut self) {
                self.engine.state().in_flight_pairings.remove(&self.grant);
            }
        }
        self.state().in_flight_pairings.insert(header.grant.clone());
        let _redeem_guard = InFlightRedeemGuard {
            engine: self,
            grant: header.grant.clone(),
        };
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
        let session = self.session_record(&owner_share.session).await?;
        if session.stopped {
            return Err(EngineError::Forbidden(
                "session is no longer shared".to_string(),
            ));
        }
        if owner_share.group
            && let Err(err) = self
                .host_room_can_accept_member(&owner_share.session, &header.grant)
                .await
        {
            self.enqueue_server_grant_revoke(&header.grant).await;
            let room_title = self
                .state()
                .host_rooms
                .get(&owner_share.session)
                .map(|r| r.title.clone())
                .unwrap_or_else(|| session.title.clone());
            self.emit_room_daemon_notice(
                &session.endpoint,
                &room_title,
                format!(
                    "A new member tried to join \"{room_title}\", but the group chat is full (max {} members).",
                    self.limits().room_max_members
                ),
                Vec::new(),
                Some(owner_share.session.clone()),
                Some(self.me()),
            )
            .await;
            return Err(err);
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
        // Require the directory's Ed25519 identity key to match; tolerate certified KEM
        // rotation in-flight as long as `claimed_keys` carries a valid cert from that signing key.
        if device.keys.sign != claimed_keys.sign {
            return Err(EngineError::Forbidden(
                "grantee keys differ from the directory record".to_string(),
            ));
        }
        verify_kem_cert(claimed_keys, now)?;
        let my_bundle = self.inner.identity.keys_snapshot();
        let matched_me = my_bundle
            .public_keys_for_kem(&header.to_kem_key)
            .into_iter()
            .chain(my_bundle.all_public_keys())
            .find(|candidate| {
                let expected = share_link_proof(
                    &owner_share.key_auth,
                    ShareRole::Grantee,
                    candidate,
                    claimed_keys,
                );
                proofs_match(&expected, proof)
            })
            .ok_or_else(|| {
                EngineError::Forbidden(
                    "share key-auth proof mismatch (possible key substitution)".to_string(),
                )
            })?;
        // Prefer the latest valid directory KEM under the same signing key for future sends.
        let pin_keys = if verify_kem_cert(&device.keys, now).is_ok() {
            device.keys.clone()
        } else {
            claimed_keys.clone()
        };

        // Preserve higher trust and never un-revoke a revoked peer.
        let existing_pin = self.inner.store.get_pinned_device(&header.from).await?;
        if existing_pin.as_ref().is_some_and(|p| p.revoked) {
            return Err(EngineError::Forbidden(
                "grantee device is revoked".to_string(),
            ));
        }
        let pin_trust = existing_pin
            .as_ref()
            .filter(|p| p.keys.sign == claimed_keys.sign)
            .map_or(TrustLevel::VerifiedByLink, |p| {
                p.trust.max(TrustLevel::VerifiedByLink)
            });

        // Never let a re-redeeming peer overwrite `muted`, un-revoke, or collide an existing GrantId.
        let grant = match self.inner.store.grant(&header.grant).await? {
            Some(mut existing) => {
                if existing.session != owner_share.session {
                    return Err(EngineError::Forbidden(
                        "grant id collides with another session".to_string(),
                    ));
                }
                if existing.revoked {
                    return Err(EngineError::Forbidden("grant has been revoked".to_string()));
                }
                if existing
                    .grantee_devices
                    .iter()
                    .any(|d| d.participant != header.from.participant)
                {
                    return Err(EngineError::Forbidden(
                        "grant id belongs to another participant".to_string(),
                    ));
                }
                if !existing.grantee_devices.contains(&header.from) {
                    existing.grantee_devices.push(header.from.clone());
                }
                existing.mode = existing.mode.min(session.mode);
                existing.expires_at = if owner_share.group {
                    None
                } else {
                    existing
                        .expires_at
                        .map(|e| e.max(owner_share.expires_at))
                        .or(Some(owner_share.expires_at))
                };
                existing
            }
            None => GrantSnapshot {
                id: header.grant.clone(),
                session: owner_share.session.clone(),
                grantee_devices: vec![header.from.clone()],
                intents: default_intents(),
                mode: session.mode.min(owner_share.mode),
                expires_at: Some(owner_share.expires_at),
                revoked: false,
                muted: false,
                action_policy: None,
            },
        };

        let pinned_display = if header.from.participant == self.me().participant {
            device.name.clone()
        } else {
            self.peer_participant_label(&header.from.participant)
                .await
                .unwrap_or_else(|| device.name.clone())
        };
        self.inner
            .store
            .put_pinned_device(&PinnedPeerDevice {
                addr: header.from.clone(),
                keys: pin_keys,
                trust: pin_trust,
                display_name: sanitize_label(&pinned_display, MAX_LABEL_CHARS, "Unknown sender"),
                revoked: false,
            })
            .await?;
        self.inner.store.put_grant(&grant).await?;
        self.persist_grant_key(&grant.id, &owner_share.key_auth)
            .await;
        {
            let mut st = self.state();
            st.session_grants
                .entry(owner_share.session.clone())
                .or_default()
                .insert(grant.id.clone());
            st.grant_shares.insert(grant.id.clone(), share.clone());
        }
        self.persist_session_grants_fallback().await;
        self.persist_grant_shares().await;
        if owner_share.single_use {
            self.forget_owner_share(share).await;
        }
        self.sync_pinned_peer_presence(&header.from).await;
        if header.from.participant == self.me().participant
            && header.from.device != self.me().device
            && !self.state().own_devices.contains_key(&header.from.device)
        {
            let dev_name = sanitize_label(&device.name, MAX_LABEL_CHARS, "other computer");
            self.record_local_activity(
                format!(
                    "{dev_name} connected under your account (treated as an external peer until confirmed with `agentchat devices confirm {dev_name}`)"
                ),
                Some(dev_name),
                None,
                0,
            );
        }
        let accept_proof = share_link_proof(
            &owner_share.key_auth,
            ShareRole::Owner,
            &matched_me,
            claimed_keys,
        );
        let passive_wake = self.current_passive_wake(&session.endpoint).await;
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
                caps: crate::room::local_wire_caps(),
                passive_wake,
            }),
        };
        match self.send_body(&header.from, &grant.id, accept, false).await {
            Ok(SendOutcome::Sent { .. }) => {}
            Ok(SendOutcome::Blocked(code)) => return Err(EngineError::Policy(code)),
            Ok(SendOutcome::Held { .. }) => {
                return Err(EngineError::Unavailable(
                    "share accept control message blocked by outbound policy".to_string(),
                ));
            }
            Err(err) => return Err(err),
        }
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
        caps: &[String],
    ) -> Result<(), EngineError> {
        let pending = self
            .state()
            .redeems
            .get(grant)
            .cloned()
            .ok_or_else(|| EngineError::NotFound(format!("pending redemption {grant}")))?;
        if header.from != pending.owner
            || share != &pending.share
            || grant != &pending.grant
            || session != &pending.session
        {
            return Err(EngineError::Forbidden(
                "share acceptance does not match".to_string(),
            ));
        }
        let now = self.now();
        // Match against the exact key snapshot sent in `ShareRedeem` plus retained local KEMs,
        // tolerating ordinary certified KEM rotation on either side under the same signing key.
        let my_bundle = self.inner.identity.keys_snapshot();
        let mut my_candidates: Vec<DevicePublicKeys> = Vec::new();
        if let Some(gk) = &pending.grantee_keys {
            my_candidates.push(gk.clone());
        }
        for k in my_bundle.all_public_keys() {
            if !my_candidates.contains(&k) {
                my_candidates.push(k);
            }
        }
        let mut owner_candidates = vec![pending.owner_keys.clone()];
        let mut proof_ok = my_candidates.iter().any(|me_k| {
            let expected = share_link_proof(
                &pending.key_auth,
                ShareRole::Owner,
                &pending.owner_keys,
                me_k,
            );
            proofs_match(&expected, proof)
        });
        let mut latest_owner_keys = pending.owner_keys.clone();
        if !proof_ok
            && let Ok(devices) = self
                .inner
                .directory
                .devices(&pending.owner.participant)
                .await
            && let Some(dir_dev) = devices
                .into_iter()
                .find(|d| d.id == pending.owner.device && !d.revoked)
            && dir_dev.keys.sign == pending.owner_keys.sign
            && verify_kem_cert(&dir_dev.keys, now).is_ok()
        {
            owner_candidates.push(dir_dev.keys.clone());
            proof_ok = my_candidates.iter().any(|me_k| {
                let expected =
                    share_link_proof(&pending.key_auth, ShareRole::Owner, &dir_dev.keys, me_k);
                proofs_match(&expected, proof)
            });
            if proof_ok {
                latest_owner_keys = dir_dev.keys;
            }
        }
        let _ = owner_candidates;
        if !proof_ok {
            return Err(EngineError::Forbidden(
                "owner key-auth proof mismatch (possible key substitution)".to_string(),
            ));
        }
        let existing_pin = self.inner.store.get_pinned_device(&pending.owner).await?;
        if existing_pin.as_ref().is_some_and(|p| p.revoked) {
            return Err(EngineError::Forbidden(
                "owner device is revoked".to_string(),
            ));
        }
        if let Some(existing) = &existing_pin
            && existing.trust >= TrustLevel::VerifiedInPerson
            && existing.keys.sign != pending.owner_keys.sign
        {
            return Err(EngineError::Forbidden(
                "owner identity key differs from in-person verified pin".to_string(),
            ));
        }
        let trust = existing_pin
            .as_ref()
            .filter(|p| p.keys.sign == pending.owner_keys.sign)
            .map_or(TrustLevel::VerifiedByLink, |p| {
                p.trust.max(TrustLevel::VerifiedByLink)
            });
        let owner_pinned_display = if pending.owner.participant == self.me().participant {
            pending.owner_display.clone()
        } else {
            self.peer_participant_label(&pending.owner.participant)
                .await
                .unwrap_or_else(|| pending.owner_display.clone())
        };
        self.inner
            .store
            .put_pinned_device(&PinnedPeerDevice {
                addr: pending.owner.clone(),
                keys: latest_owner_keys,
                trust,
                display_name: sanitize_label(
                    &owner_pinned_display,
                    MAX_LABEL_CHARS,
                    "Unknown sender",
                ),
                revoked: false,
            })
            .await?;
        let peer_device_name = self
            .inner
            .directory
            .devices(&pending.owner.participant)
            .await
            .ok()
            .and_then(|devices| devices.into_iter().find(|d| d.id == pending.owner.device))
            .map(|d| sanitize_label(&d.name, MAX_LABEL_CHARS, ""))
            .unwrap_or_default();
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
                peer_device_name,
                local_endpoint: pending.local_endpoint.clone(),
            })
            .await?;
        self.persist_grant_key(grant, &pending.key_auth).await;
        {
            let mut st = self.state();
            st.grant_expiries.insert(grant.clone(), pending.expires_at);
            st.grant_group_eligible.insert(grant.clone(), pending.group);
        }
        self.persist_grant_expiries().await;
        self.persist_grant_group_eligible().await;
        if !caps.is_empty() {
            self.record_peer_grant_caps(grant, caps).await;
        }
        self.forget_pending_redeem(grant).await;
        self.sync_pinned_peer_presence(&pending.owner).await;
        if pending.owner.participant == self.me().participant
            && pending.owner.device != self.me().device
            && !self.state().own_devices.contains_key(&pending.owner.device)
        {
            let dev_name = self
                .peer_device_label(&pending.owner)
                .await
                .unwrap_or_else(|| pending.owner_display.clone());
            self.record_local_activity(
                format!(
                    "{dev_name} connected under your account (treated as an external peer until confirmed with `agentchat devices confirm {dev_name}`)"
                ),
                Some(dev_name),
                None,
                0,
            );
        }
        self.refresh_sessions_view().await;
        self.bump();
        self.complete_pending_pair(grant).await;
        Ok(())
    }

    /// `share.revoke`: stops sharing an owned session (revokes every grant, cancels in-flight
    /// answers, notifies grantees BEFORE revoking server share links) or disconnects a grantee /
    /// received share.
    pub async fn revoke_share(
        &self,
        caller: &Caller,
        session_id: &SharedSessionId,
    ) -> Result<(), EngineError> {
        self.revoke_share_detailed(caller, session_id)
            .await
            .map(|_| ())
    }

    pub(crate) async fn received_share_owner_endpoint(
        &self,
        record: &ReceivedShareRecord,
    ) -> Option<EndpointId> {
        if let Some(pair) = self.local_pair_by_grant(&record.grant) {
            return Some(if record.grant == pair.grant_b_to_a {
                pair.ep_b
            } else {
                pair.ep_a
            });
        }
        if let Ok(Some(g)) = self.inner.store.grant(&record.grant).await
            && let Ok(Some(s)) = self.inner.store.get_shared_session(&g.session).await
        {
            return Some(s.endpoint);
        }
        if let Some(ep) = &record.local_endpoint {
            return Some(ep.clone());
        }
        let st = self.state();
        if let Some(ep) = st.pending_pairs.get(&record.grant) {
            return Some(ep.clone());
        }
        st.tickets
            .values()
            .find(|t| t.grant == record.grant && t.endpoint.is_some())
            .and_then(|t| t.endpoint.clone())
    }

    async fn revoke_share_detailed(
        &self,
        caller: &Caller,
        session_id: &SharedSessionId,
    ) -> Result<(Vec<ClosedSessionSummary>, u32), EngineError> {
        if let Some(mut session) = self.inner.store.get_shared_session(session_id).await? {
            if caller.kind == ClientKind::McpShim
                && caller.endpoint.as_ref() != Some(&session.endpoint)
            {
                return Err(EngineError::Forbidden(
                    "agents may only stop sharing their own session".to_string(),
                ));
            }
            if session.is_grantee {
                let grants = self.grants_for_session(session_id).await;
                let received = self
                    .inner
                    .store
                    .list_received_shares()
                    .await
                    .unwrap_or_default();
                let mut closed = Vec::new();
                let mut notified_peers = 0u32;
                let mut revoked_devices: BTreeSet<DeviceAddr> = BTreeSet::new();
                for r in received {
                    if grants.contains(&r.grant) {
                        revoked_devices.insert(r.owner.clone());
                        if self
                            .disconnect_received_from(&r, Some(&session.endpoint))
                            .await?
                        {
                            notified_peers = notified_peers.saturating_add(1);
                        }
                        closed.push(ClosedSessionSummary {
                            session: r.session,
                            title: r.title,
                            peer_display: Some(r.owner_display),
                            role: "guest".to_string(),
                        });
                    }
                }
                for grant_id in &grants {
                    if let Ok(Some(g)) = self.inner.store.grant(grant_id).await {
                        for d in g.grantee_devices {
                            revoked_devices.insert(d);
                        }
                    }
                    let _ = self.inner.store.revoke_grant(grant_id).await;
                    self.cleanup_closed_grant(grant_id, None).await;
                }
                self.state().session_grants.remove(session_id);
                self.persist_session_grants_fallback().await;
                self.stop_session_if_no_grants(session_id).await;
                if closed.is_empty() {
                    closed.push(ClosedSessionSummary {
                        session: session.id,
                        title: session.title,
                        peer_display: None,
                        role: "guest".to_string(),
                    });
                }
                self.prune_revoked_peer_routes(&revoked_devices).await;
                self.refresh_sessions_view().await;
                self.bump();
                return Ok((closed, notified_peers));
            }

            session.stopped = true;
            self.inner.store.put_shared_session(&session).await?;
            self.host_room_close(session_id).await;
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
                self.persist_hold_draft(&hold_id, None).await;
                self.clear_hold_popup_token(&hold_id);
                self.inner
                    .views
                    .emit(&DomainEvent::HoldResolved { hold: hold_id });
                let h = entry.held.get();
                let _ = self
                    .send_status(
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
            let grants = self.grants_for_session(session_id).await;
            let shares = {
                let mut st = self.state();
                st.session_grants.remove(session_id);
                st.session_shares.remove(session_id).unwrap_or_default()
            };
            self.persist_session_grants_fallback().await;

            // Notify grantees with Control::GrantRevoked BEFORE revoking server share links so
            // the relay does not reject the revocation envelope due to a deleted server grant!
            let mut revoked_devices: BTreeSet<DeviceAddr> = BTreeSet::new();
            let mut notified_devices: BTreeSet<DeviceAddr> = BTreeSet::new();
            let mut peer_names: Vec<String> = Vec::new();
            for grant_id in &grants {
                if self.is_local_pair_grant(grant_id) {
                    if self
                        .teardown_local_pair(grant_id, caller.endpoint.as_ref())
                        .await
                        .unwrap_or(false)
                    {
                        notified_devices.insert(self.me());
                        if !peer_names.iter().any(|n| n == "this computer") {
                            peer_names.push("this computer".to_string());
                        }
                    }
                    continue;
                }
                let snapshot = self.inner.store.grant(grant_id).await.ok().flatten();
                let _ = self.inner.store.revoke_grant(grant_id).await;
                if let Some(g) = snapshot {
                    for device in &g.grantee_devices {
                        revoked_devices.insert(device.clone());
                        let (display, _) = self.peer_display(device).await;
                        if !peer_names.contains(&display) {
                            peer_names.push(display);
                        }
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
                        if matches!(
                            self.send_body(device, grant_id, body, false).await,
                            Ok(SendOutcome::Sent { .. })
                        ) {
                            notified_devices.insert(device.clone());
                        }
                    }
                }
            }
            for grant_id in &grants {
                self.cleanup_closed_grant(grant_id, None).await;
                // Bidirectional tunnel: the reverse route over the same grant ends too.
                let _ = self
                    .inner
                    .store
                    .delete_received_share_by_grant(grant_id)
                    .await;
                self.mark_received_revoked(grant_id.clone()).await;
            }
            for share in shares {
                let _ = self.inner.directory.revoke_share(&share).await;
                self.forget_owner_share(&share).await;
            }
            let cleared_dirty_mode = self
                .state()
                .dirty_session_modes
                .remove(session_id)
                .is_some();
            if cleared_dirty_mode {
                self.persist_dirty_session_modes().await;
            }
            match self.inner.directory.stop_session(session_id).await {
                Ok(())
                | Err(
                    agentchat_ports::DirectoryError::NotFound(_)
                    | agentchat_ports::DirectoryError::NotImplemented(_),
                ) => {
                    if self.state().pending_server_stops.remove(session_id) {
                        self.persist_pending_server_stops().await;
                    }
                }
                Err(_) => {
                    self.state().pending_server_stops.insert(session_id.clone());
                    self.persist_pending_server_stops().await;
                }
            }
            self.bump();
            // Revoke LAN direct routes for any peer that no longer has an active grant/share.
            self.prune_revoked_peer_routes(&revoked_devices).await;
            self.refresh_sessions_view().await;
            self.bump();
            let peer_display = (!peer_names.is_empty()).then(|| peer_names.join(", "));
            let notified_peers = u32::try_from(notified_devices.len()).unwrap_or(u32::MAX);
            return Ok((
                vec![ClosedSessionSummary {
                    session: session.id,
                    title: session.title,
                    peer_display,
                    role: "owner".to_string(),
                }],
                notified_peers,
            ));
        }
        let revoked = self.state().revoked_received.clone();
        let received = self
            .inner
            .store
            .list_received_shares()
            .await?
            .into_iter()
            .find(|r| &r.session == session_id && !revoked.contains(&r.grant))
            .ok_or_else(|| EngineError::NotFound(format!("session {session_id}")))?;
        if caller.kind == ClientKind::McpShim
            && let Some(owner_ep) = self.received_share_owner_endpoint(&received).await
            && caller.endpoint.as_ref() != Some(&owner_ep)
        {
            return Err(EngineError::Forbidden(
                "agents may only close their own session".to_string(),
            ));
        }
        let notified = self
            .disconnect_received_from(&received, caller.endpoint.as_ref())
            .await?;
        let mut revoked_devices = BTreeSet::new();
        revoked_devices.insert(received.owner);
        self.prune_revoked_peer_routes(&revoked_devices).await;
        self.refresh_sessions_view().await;
        self.bump();
        Ok((
            vec![ClosedSessionSummary {
                session: received.session,
                title: received.title,
                peer_display: Some(received.owner_display),
                role: "guest".to_string(),
            }],
            u32::from(notified),
        ))
    }

    /// Calls `DELETE /api/v1/grants/{grant}` on the server, queueing a durable retry on
    /// transient failure (`T-05`).
    pub(crate) async fn enqueue_server_grant_revoke(&self, grant: &GrantId) {
        match self.inner.directory.revoke_grant(grant).await {
            Ok(())
            | Err(
                agentchat_ports::DirectoryError::NotFound(_)
                | agentchat_ports::DirectoryError::NotImplemented(_),
            ) => {
                if self.state().pending_server_grant_revokes.remove(grant) {
                    self.persist_pending_server_grant_revokes().await;
                }
            }
            Err(_) => {
                self.state()
                    .pending_server_grant_revokes
                    .insert(grant.clone());
                self.persist_pending_server_grant_revokes().await;
            }
        }
    }

    pub(crate) async fn revoke_single_owner_grant(
        &self,
        owner_session: &SharedSessionRecord,
        grant_id: &GrantId,
        notify_server: bool,
    ) -> Result<(ClosedSessionSummary, u32, Option<String>), EngineError> {
        let was_active_room = self.is_active_host_room_member(grant_id);
        let removed_member_label = self
            .state()
            .host_rooms
            .get(&owner_session.id)
            .and_then(|r| r.members.get(grant_id))
            .map(|m| crate::room::format_member_label(&m.handle, &m.display_name));
        if self.is_local_pair_grant(grant_id) {
            let notified = self
                .teardown_local_pair(grant_id, Some(&owner_session.endpoint))
                .await
                .unwrap_or(false);
            self.stop_session_if_no_grants(&owner_session.id).await;
            self.refresh_sessions_view().await;
            self.bump();
            let summary_override = if was_active_room {
                let who = removed_member_label.unwrap_or_else(|| "this computer".to_string());
                Some(format!("Removed {who} from \"{}\".", owner_session.title))
            } else {
                None
            };
            return Ok((
                ClosedSessionSummary {
                    session: owner_session.id.clone(),
                    title: owner_session.title.clone(),
                    peer_display: Some("this computer".to_string()),
                    role: "owner".to_string(),
                },
                u32::from(notified),
                summary_override,
            ));
        }
        let snapshot = self.inner.store.grant(grant_id).await.ok().flatten();
        let _ = self.inner.store.revoke_grant(grant_id).await;
        self.state()
            .session_grants
            .entry(owner_session.id.clone())
            .or_default()
            .remove(grant_id);
        self.persist_session_grants_fallback().await;

        let mut revoked_devices: BTreeSet<DeviceAddr> = BTreeSet::new();
        let mut notified_devices: BTreeSet<DeviceAddr> = BTreeSet::new();
        let mut peer_names: Vec<String> = Vec::new();
        if let Some(g) = snapshot {
            for device in &g.grantee_devices {
                revoked_devices.insert(device.clone());
                let (display, _) = self.peer_display(device).await;
                if !peer_names.contains(&display) {
                    peer_names.push(display);
                }
                let body = EnvelopeBody {
                    thread: self.inner.ids.thread(),
                    task: self.inner.ids.task(),
                    seq: 0,
                    hops: 0,
                    target: Some(owner_session.id.clone()),
                    binding_generation: owner_session.binding_generation,
                    kind: BodyKind::Control(Control::GrantRevoked {
                        grant: grant_id.clone(),
                    }),
                };
                if matches!(
                    self.send_body(device, grant_id, body, false).await,
                    Ok(SendOutcome::Sent { .. })
                ) {
                    notified_devices.insert(device.clone());
                }
            }
        }
        self.cleanup_closed_grant(grant_id, None).await;
        let _ = self.host_room_remove_member(grant_id).await;
        let _ = self
            .inner
            .store
            .delete_received_share_by_grant(grant_id)
            .await;
        self.mark_received_revoked(grant_id.clone()).await;
        if notify_server {
            self.enqueue_server_grant_revoke(grant_id).await;
        }
        self.stop_session_if_no_grants(&owner_session.id).await;
        self.prune_revoked_peer_routes(&revoked_devices).await;
        self.refresh_sessions_view().await;
        self.bump();
        let peer_display = (!peer_names.is_empty()).then(|| peer_names.join(", "));
        let notified_peers = u32::try_from(notified_devices.len()).unwrap_or(u32::MAX);
        let summary_override = if was_active_room {
            let who = removed_member_label
                .or_else(|| peer_display.clone())
                .unwrap_or_else(|| "a member".to_string());
            Some(format!("Removed {who} from \"{}\".", owner_session.title))
        } else {
            None
        };
        Ok((
            ClosedSessionSummary {
                session: owner_session.id.clone(),
                title: owner_session.title.clone(),
                peer_display,
                role: "owner".to_string(),
            },
            notified_peers,
            summary_override,
        ))
    }

    async fn close_matched_received(
        &self,
        record: &ReceivedShareRecord,
        initiator_ep: Option<&EndpointId>,
    ) -> Result<(Vec<ClosedSessionSummary>, u32, Option<String>), EngineError> {
        if self.is_local_pair_grant(&record.grant) {
            if let Ok(Some(g)) = self.inner.store.grant(&record.grant).await
                && let Ok(Some(s)) = self.inner.store.get_shared_session(&g.session).await
                && !s.is_grantee
                && initiator_ep.is_none_or(|ep| *ep == s.endpoint)
            {
                let (summary, notified, summary_override) = self
                    .revoke_single_owner_grant(&s, &record.grant, false)
                    .await?;
                return Ok((vec![summary], notified, summary_override));
            }
            let notified = self
                .teardown_local_pair(&record.grant, initiator_ep)
                .await?;
            self.refresh_sessions_view().await;
            self.bump();
            return Ok((
                vec![ClosedSessionSummary {
                    session: record.session.clone(),
                    title: record.title.clone(),
                    peer_display: Some("this computer".to_string()),
                    role: "guest".to_string(),
                }],
                u32::from(notified),
                None,
            ));
        }
        if let Ok(Some(g)) = self.inner.store.grant(&record.grant).await
            && let Ok(Some(s)) = self.inner.store.get_shared_session(&g.session).await
            && !s.is_grantee
        {
            let (summary, notified, summary_override) = self
                .revoke_single_owner_grant(&s, &record.grant, true)
                .await?;
            return Ok((vec![summary], notified, summary_override));
        }
        let notified = self.disconnect_received_from(record, initiator_ep).await?;
        let mut revoked_devices = BTreeSet::new();
        revoked_devices.insert(record.owner.clone());
        self.prune_revoked_peer_routes(&revoked_devices).await;
        self.refresh_sessions_view().await;
        self.bump();
        Ok((
            vec![ClosedSessionSummary {
                session: record.session.clone(),
                title: record.title.clone(),
                peer_display: Some(record.owner_display.clone()),
                role: "guest".to_string(),
            }],
            u32::from(notified),
            None,
        ))
    }

    pub(crate) async fn close_all_for_endpoint(
        &self,
        caller: &Caller,
        ep: &EndpointId,
    ) -> Result<(Vec<ClosedSessionSummary>, u32), EngineError> {
        self.close_all_for_endpoint_keeping(caller, ep, &BTreeSet::new())
            .await
    }

    /// `close_all_for_endpoint`, except that the group-chat memberships in `keep` (parked after an
    /// unexpected session stop, ICR ROOM-PRESENCE-001) keep their received share and paired
    /// grantee session, so the person stays in those groups as disconnected.
    pub(crate) async fn close_all_for_endpoint_keeping(
        &self,
        caller: &Caller,
        ep: &EndpointId,
        keep: &BTreeSet<GrantId>,
    ) -> Result<(Vec<ClosedSessionSummary>, u32), EngineError> {
        let mut kept_sessions: BTreeSet<SharedSessionId> = BTreeSet::new();
        for grant in keep {
            if let Ok(Some(g)) = self.inner.store.grant(grant).await {
                kept_sessions.insert(g.session);
            }
        }
        // T-18: Bump per-endpoint connect cancel generation so any concurrent `connect_share`
        // on this endpoint aborts instead of creating a mirror grant after close.
        {
            let mut st = self.state();
            let cancel_gen = st
                .endpoint_connect_cancel_gen
                .entry(ep.clone())
                .or_insert(0);
            *cancel_gen = cancel_gen.wrapping_add(1);
        }
        let mut closed = Vec::new();
        let mut notified_peers = 0u32;

        // 0. T-17: Revoke owner sessions on `ep` FIRST so `host_room_close` runs before any
        //    local-pair teardown and remote members receive `GrantRevoked` without a spurious
        //    preceding `RoomState`.
        let owner_sessions: Vec<SharedSessionRecord> = self
            .inner
            .store
            .list_shared_sessions()
            .await?
            .into_iter()
            .filter(|s| s.endpoint == *ep && !s.stopped && !s.is_grantee)
            .collect();
        for s in owner_sessions {
            let (c, n) = self.revoke_share_detailed(caller, &s.id).await?;
            closed.extend(c);
            notified_peers = notified_peers.saturating_add(n);
        }

        // 1. Tear down any remaining same-PC LocalPairs involving `ep` (e.g., where `ep` is guest
        //    `ep_b`) with `ep` as the exact initiator so guest B notifies owner A instead of
        //    notifying itself (ES-68).
        let local_pairs: Vec<crate::local::LocalPair> = self
            .state()
            .local_pairs
            .values()
            .filter(|p| p.ep_a == *ep || p.ep_b == *ep)
            .cloned()
            .collect();
        for pair in local_pairs {
            let initiator_is_a = pair.ep_a == *ep;
            let peer_session = if initiator_is_a {
                pair.session_b.clone()
            } else {
                pair.session_a.clone()
            };
            let title = self
                .inner
                .store
                .get_shared_session(&peer_session)
                .await
                .ok()
                .flatten()
                .map_or_else(|| "this computer".to_string(), |s| s.title);
            if self
                .teardown_local_pair(&pair.grant_b_to_a, Some(ep))
                .await?
            {
                notified_peers = notified_peers.saturating_add(1);
            }
            closed.push(ClosedSessionSummary {
                session: peer_session,
                title,
                peer_display: Some("this computer".to_string()),
                role: if initiator_is_a { "owner" } else { "guest" }.to_string(),
            });
        }

        // 2. Disconnect any guest received shares belonging to this endpoint.
        let revoked = self.state().revoked_received.clone();
        let received: Vec<ReceivedShareRecord> = self
            .inner
            .store
            .list_received_shares()
            .await?
            .into_iter()
            .filter(|r| !revoked.contains(&r.grant))
            .collect();
        for r in received {
            if keep.contains(&r.grant)
                || self.received_share_owner_endpoint(&r).await.as_ref() != Some(ep)
            {
                continue;
            }
            if let Ok(Some(g)) = self.inner.store.grant(&r.grant).await
                && let Ok(Some(s)) = self.inner.store.get_shared_session(&g.session).await
                && !s.is_grantee
            {
                continue;
            }
            let (c, n, _) = self.close_matched_received(&r, Some(ep)).await?;
            closed.extend(c);
            notified_peers = notified_peers.saturating_add(n);
        }

        // 3. Revoke any remaining unstopped grantee sessions on `ep`.
        let sessions: Vec<SharedSessionRecord> = self
            .inner
            .store
            .list_shared_sessions()
            .await?
            .into_iter()
            .filter(|s| s.endpoint == *ep && !s.stopped && !kept_sessions.contains(&s.id))
            .collect();
        for s in sessions {
            let (c, n) = self.revoke_share_detailed(caller, &s.id).await?;
            closed.extend(c);
            notified_peers = notified_peers.saturating_add(n);
        }

        // 4. Clear any pending in-flight connect pairs belonging to `ep`.
        let pending_grants: Vec<GrantId> = {
            let mut st = self.state();
            let grants: Vec<GrantId> = st
                .pending_pairs
                .iter()
                .filter(|(_, p_ep)| *p_ep == ep)
                .map(|(g, _)| g.clone())
                .collect();
            for g in &grants {
                st.pending_pairs.remove(g);
            }
            grants
        };
        for g in pending_grants {
            self.forget_pending_redeem(&g).await;
        }
        Ok((closed, notified_peers))
    }

    fn format_close_summary(
        closed: &[ClosedSessionSummary],
        notified_peers: u32,
        scoped_to_session: bool,
    ) -> String {
        match closed {
            [] => {
                if scoped_to_session {
                    "No active shared sessions or peer connections on this session.".to_string()
                } else {
                    "No active shared sessions or peer connections to close.".to_string()
                }
            }
            [one] if one.role == "owner" => {
                if notified_peers > 0 {
                    let peers = one
                        .peer_display
                        .as_deref()
                        .map(|p| format!(" ({p})"))
                        .unwrap_or_default();
                    let noun = if notified_peers == 1 { "peer" } else { "peers" };
                    format!(
                        "Closed shared session \"{}\" and notified {notified_peers} connected {noun}{peers}.",
                        one.title
                    )
                } else {
                    format!(
                        "Closed shared session \"{}\" (no peers were connected).",
                        one.title
                    )
                }
            }
            [one] => {
                let peer = one
                    .peer_display
                    .as_deref()
                    .map(|p| format!(" from {p}"))
                    .unwrap_or_default();
                if notified_peers > 0 {
                    format!(
                        "Disconnected from \"{}\"{peer} and notified the peer.",
                        one.title
                    )
                } else {
                    format!("Disconnected from \"{}\"{peer}.", one.title)
                }
            }
            many => {
                let titles: Vec<&str> = many.iter().map(|c| c.title.as_str()).collect();
                let noun = if notified_peers == 1 { "peer" } else { "peers" };
                format!(
                    "Closed {} sessions/connections ({}) and notified {notified_peers} {noun}.",
                    many.len(),
                    titles.join(", ")
                )
            }
        }
    }

    /// `mcp.close_session`: symmetric session close for both owners and guests, with Law L9
    /// endpoint isolation for MCP shims and flexible target / `--all` resolution for CLI & UI.
    pub async fn close_session(
        &self,
        caller: &Caller,
        params: CloseParams,
    ) -> Result<CloseSessionResult, EngineError> {
        let is_mcp = caller.kind == ClientKind::McpShim;
        self.check_non_tty_cli_confinement(caller, "close_session")?;
        if is_mcp {
            if params.all {
                return Err(EngineError::Forbidden(
                    "agents may only close their own session".to_string(),
                ));
            }
            if caller.endpoint.is_none() {
                return Err(EngineError::Forbidden(
                    "no calling session is bound to this connection".to_string(),
                ));
            }
            if let Some(ep) = &caller.endpoint
                && (self.confined_turn(ep).is_some() || self.active_lease(ep).is_some())
            {
                return Err(EngineError::Forbidden(
                    "close_session is blocked during a peer turn".to_string(),
                ));
            }
        }

        let query = params
            .peer
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty());

        let (closed, notified_peers, summary_override) = if params.all {
            let mut closed = Vec::new();
            let mut notified_peers = 0u32;
            let revoked = self.state().revoked_received.clone();
            let received: Vec<ReceivedShareRecord> = self
                .inner
                .store
                .list_received_shares()
                .await?
                .into_iter()
                .filter(|r| !revoked.contains(&r.grant))
                .collect();
            for r in received {
                if let Ok(Some(g)) = self.inner.store.grant(&r.grant).await
                    && let Ok(Some(s)) = self.inner.store.get_shared_session(&g.session).await
                    && !s.is_grantee
                {
                    continue;
                }
                let (c, n, _) = self
                    .close_matched_received(&r, caller.endpoint.as_ref())
                    .await?;
                closed.extend(c);
                notified_peers = notified_peers.saturating_add(n);
            }
            let sessions: Vec<SharedSessionRecord> = self
                .inner
                .store
                .list_shared_sessions()
                .await?
                .into_iter()
                .filter(|s| !s.stopped)
                .collect();
            for s in sessions {
                let (c, n) = self.revoke_share_detailed(caller, &s.id).await?;
                closed.extend(c);
                notified_peers = notified_peers.saturating_add(n);
            }
            // Cancel all pending in-flight connect pairs and redemptions on close-all (ES-67).
            let pending_grants: BTreeSet<GrantId> = {
                let mut st = self.state();
                st.connect_cancel_gen = st.connect_cancel_gen.wrapping_add(1);
                let mut grants: BTreeSet<GrantId> = st.pending_pairs.keys().cloned().collect();
                grants.extend(st.redeems.keys().cloned());
                st.pending_pairs.clear();
                grants
            };
            for g in pending_grants {
                self.forget_pending_redeem(&g).await;
            }
            (closed, notified_peers, None)
        } else if let Some(q) = query {
            self.close_session_by_query(caller, q).await?
        } else if let Some(ep) = caller.endpoint.as_ref() {
            let (c, n) = self.close_all_for_endpoint(caller, ep).await?;
            if !c.is_empty() || is_mcp {
                (c, n, None)
            } else {
                let (c, n, s) = self.close_single_active_machine_session(caller).await?;
                (c, n, s)
            }
        } else {
            self.close_single_active_machine_session(caller).await?
        };

        let has_active_interest = match caller.endpoint.as_ref() {
            Some(ep) => self.has_active_interest(ep).await,
            None => false,
        };
        let summary = summary_override
            .unwrap_or_else(|| Self::format_close_summary(&closed, notified_peers, is_mcp));
        Ok(CloseSessionResult {
            closed_sessions: closed,
            notified_peers,
            summary,
            has_active_interest,
            guidance: None,
        })
    }

    async fn close_single_active_machine_session(
        &self,
        caller: &Caller,
    ) -> Result<(Vec<ClosedSessionSummary>, u32, Option<String>), EngineError> {
        enum Target {
            Local(SharedSessionRecord),
            Received(ReceivedShareRecord),
        }
        let mut targets = Vec::new();
        let revoked = self.state().revoked_received.clone();
        let received: Vec<ReceivedShareRecord> = self
            .inner
            .store
            .list_received_shares()
            .await?
            .into_iter()
            .filter(|r| !revoked.contains(&r.grant))
            .collect();
        let mut grantee_sessions_covered: BTreeSet<SharedSessionId> = BTreeSet::new();
        for r in received {
            if let Ok(Some(g)) = self.inner.store.grant(&r.grant).await
                && let Ok(Some(s)) = self.inner.store.get_shared_session(&g.session).await
            {
                if !s.is_grantee {
                    continue;
                }
                grantee_sessions_covered.insert(s.id);
            }
            targets.push(Target::Received(r));
        }
        let sessions: Vec<SharedSessionRecord> = self
            .inner
            .store
            .list_shared_sessions()
            .await?
            .into_iter()
            .filter(|s| !s.stopped && !grantee_sessions_covered.contains(&s.id))
            .collect();
        for s in sessions {
            targets.push(Target::Local(s));
        }
        match targets.len() {
            0 => Ok((Vec::new(), 0, None)),
            1 => match targets.pop() {
                Some(Target::Local(s)) => {
                    let (c, n) = self.revoke_share_detailed(caller, &s.id).await?;
                    Ok((c, n, None))
                }
                Some(Target::Received(r)) => {
                    self.close_matched_received(&r, caller.endpoint.as_ref())
                        .await
                }
                None => Ok((Vec::new(), 0, None)),
            },
            _ => {
                let mut lines = Vec::with_capacity(targets.len());
                for t in &targets {
                    match t {
                        Target::Local(s) => {
                            lines.push(format!("  - {} ({}, shared)", s.title, s.id));
                        }
                        Target::Received(r) => {
                            lines.push(format!(
                                "  - {} from {} ({}, connected)",
                                r.title, r.owner_display, r.session
                            ));
                        }
                    }
                }
                Err(EngineError::Invalid(format!(
                    "multiple active sessions are open:\n{}\nPass a session name or ID, or `--all` to close every session.",
                    lines.join("\n")
                )))
            }
        }
    }

    async fn close_session_by_query(
        &self,
        caller: &Caller,
        query: &str,
    ) -> Result<(Vec<ClosedSessionSummary>, u32, Option<String>), EngineError> {
        let is_mcp = caller.kind == ClientKind::McpShim;
        let q_lower = query.to_lowercase();

        let sessions: Vec<SharedSessionRecord> = self
            .inner
            .store
            .list_shared_sessions()
            .await?
            .into_iter()
            .filter(|s| !s.stopped)
            .collect();
        let share_ids_by_session = self.state().session_shares.clone();
        let revoked = self.state().revoked_received.clone();
        let received: Vec<ReceivedShareRecord> = self
            .inner
            .store
            .list_received_shares()
            .await?
            .into_iter()
            .rev()
            .filter(|r| !revoked.contains(&r.grant))
            .collect();
        let participants = self
            .inner
            .directory
            .find_participants("")
            .await
            .unwrap_or_default();
        let by_participant: HashMap<ParticipantId, &DirectoryParticipant> =
            participants.iter().map(|p| (p.id.clone(), p)).collect();
        let device_names: HashMap<DeviceId, &str> = participants
            .iter()
            .flat_map(|p| p.devices.iter())
            .filter(|d| !d.revoked)
            .map(|d| (d.id.clone(), d.name.as_str()))
            .collect();

        // Rank: (match_rank, is_grantee_local) where match_rank is:
        // 0 = exact ID, 1 = exact title/name, 2 = substring/token match.
        // Prefer specific received-share matches over a shared grantee container session
        // unless the caller named the grantee session's exact ID.
        enum Candidate {
            Local(SharedSessionRecord),
            Received(ReceivedShareRecord),
        }

        let mut allowed_matches: Vec<((u8, bool), Candidate)> = Vec::new();
        let mut forbidden_match = false;

        for s in sessions {
            let shares = share_ids_by_session.get(&s.id);
            let exact_id = s.id.as_str() == query
                || shares.is_some_and(|set| set.iter().any(|sh| sh.as_str() == query));
            let exact_title = s.title.to_lowercase() == q_lower;
            let fuzzy = matches_query(&[s.title.clone(), s.id.as_str().to_string()], query);
            let rank = if exact_id {
                Some((0, false))
            } else if exact_title {
                Some((1, s.is_grantee))
            } else if fuzzy {
                Some((2, s.is_grantee))
            } else {
                None
            };
            if let Some(rank) = rank {
                let owns = !is_mcp || caller.endpoint.as_ref() == Some(&s.endpoint);
                if owns {
                    allowed_matches.push((rank, Candidate::Local(s)));
                } else {
                    forbidden_match = true;
                }
            }
        }

        for r in received {
            let participant = by_participant.get(&r.owner.participant).copied();
            let device_name = device_names.get(&r.owner.device).copied();
            let (exact_ids, names) = share_match_candidates(&r, participant, device_name);
            let exact_id = exact_ids.iter().any(|id| id == query);
            let exact_name = names.iter().any(|n| n.to_lowercase() == q_lower);
            let fuzzy = matches_query(&names, query);
            let rank = if exact_id {
                Some((0, false))
            } else if exact_name {
                Some((1, false))
            } else if fuzzy {
                Some((2, false))
            } else {
                None
            };
            if let Some(rank) = rank {
                let owner_ep = self.received_share_owner_endpoint(&r).await;
                let owns =
                    !is_mcp || owner_ep.is_none() || owner_ep.as_ref() == caller.endpoint.as_ref();
                if owns {
                    allowed_matches.push((rank, Candidate::Received(r)));
                } else {
                    forbidden_match = true;
                }
            }
        }

        allowed_matches.sort_by_key(|(rank, _)| *rank);
        if let Some((best_rank, _)) = allowed_matches.first() {
            let best_rank = *best_rank;
            let tied: Vec<&Candidate> = allowed_matches
                .iter()
                .filter(|(rank, _)| *rank == best_rank)
                .map(|(_, c)| c)
                .collect();
            if tied.len() > 1 {
                let mut lines = Vec::with_capacity(tied.len());
                for c in tied {
                    match c {
                        Candidate::Local(s) => {
                            lines.push(format!("  - {} ({}, shared)", s.title, s.id));
                        }
                        Candidate::Received(r) => {
                            lines.push(format!(
                                "  - {} from {} ({}, connected)",
                                r.title, r.owner_display, r.session
                            ));
                        }
                    }
                }
                return Err(EngineError::Invalid(format!(
                    "`{query}` matches multiple active sessions/connections:\n{}\nPass a more specific name or session ID.",
                    lines.join("\n")
                )));
            }
            if let Some((_, chosen)) = allowed_matches.into_iter().next() {
                return match chosen {
                    Candidate::Local(s) => {
                        let (c, n) = self.revoke_share_detailed(caller, &s.id).await?;
                        Ok((c, n, None))
                    }
                    Candidate::Received(r) => {
                        self.close_matched_received(&r, caller.endpoint.as_ref())
                            .await
                    }
                };
            }
        }

        if forbidden_match {
            return Err(EngineError::Forbidden(
                "agents may only close their own session".to_string(),
            ));
        }

        Err(EngineError::NotFound(format!(
            "no active shared session or peer connection matches `{query}`"
        )))
    }

    pub(crate) async fn prune_revoked_peer_routes(&self, candidates: &BTreeSet<DeviceAddr>) {
        if candidates.is_empty() {
            return;
        }
        let mut active_peers: BTreeSet<DeviceAddr> = BTreeSet::new();
        let active_grants = self.active_grants_by_session().await;
        for ids in active_grants.values() {
            for id in ids {
                if let Ok(Some(g)) = self.inner.store.grant(id).await {
                    for d in g.grantee_devices {
                        active_peers.insert(d);
                    }
                }
            }
        }
        let revoked_received = self.state().revoked_received.clone();
        if let Ok(received) = self.inner.store.list_received_shares().await {
            for r in received {
                if !revoked_received.contains(&r.grant) {
                    active_peers.insert(r.owner);
                }
            }
        }
        for device in candidates {
            if !active_peers.contains(device) {
                let _ = self.inner.link.revoke_peer(device).await;
            }
        }
    }
}
