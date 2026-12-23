//! Answering-mode changes and server setting requests under Law L8 (tighten freely, widen
//! locally), view-intent dispatch from human surfaces, plugin trust, and setup.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use agentchat_ipc_contract::ClientKind;
use agentchat_platform_api::PlatformError;
use agentchat_policy::OwnerDecision;
use agentchat_ports::DirectoryError;
use agentchat_protocol::{AnsweringMode, Intent, SharedSessionId};
use agentchat_server_contract::{
    DeviceLoginStartRequest, DeviceLoginStartResponse, SettingRequestKind, SettingRequestStatus,
};
use agentchat_viewmodel::{ConnectionState, DomainEvent, SetupView, ViewIntent};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::engine::{Caller, ChangeOrigin, Engine, EngineError, PendingSetting};
use crate::share::canonical_origin;

/// Result of a mode change request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum ModeChange {
    Applied {
        mode: AnsweringMode,
        binding_generation: u32,
    },
    /// Widening from the web: waits for one local click (setting request id).
    AwaitingLocalConfirmation { request_id: String },
}

#[derive(Debug)]
struct WidenModePayload {
    session: SharedSessionId,
    mode: AnsweringMode,
}

impl<'de> Deserialize<'de> for WidenModePayload {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            session: SharedSessionId,
            #[serde(default)]
            mode: Option<AnsweringMode>,
            #[serde(default)]
            to: Option<AnsweringMode>,
        }
        let raw = Raw::deserialize(deserializer)?;
        let mode = match (raw.mode, raw.to) {
            (Some(m), Some(t)) if m == t => m,
            (Some(_), Some(_)) => {
                return Err(serde::de::Error::custom(
                    "conflicting `mode` and `to` fields in widen mode payload",
                ));
            }
            (Some(m), None) | (None, Some(m)) => m,
            (None, None) => return Err(serde::de::Error::missing_field("mode")),
        };
        Ok(Self {
            session: raw.session,
            mode,
        })
    }
}

#[derive(Debug, Deserialize)]
struct AllowIntentPayload {
    session: SharedSessionId,
    intent: Intent,
}

#[derive(Debug)]
struct SessionActionPolicyPayload {
    session: SharedSessionId,
    action_policy: Option<agentchat_protocol::ActionPolicy>,
}

impl<'de> Deserialize<'de> for SessionActionPolicyPayload {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            session: SharedSessionId,
            #[serde(default)]
            action_policy: Option<Value>,
            #[serde(default)]
            policy: Option<Value>,
            #[serde(default)]
            to: Option<Value>,
        }
        let raw = Raw::deserialize(deserializer)?;
        let parse_val = |v: Value| -> Result<Option<agentchat_protocol::ActionPolicy>, D::Error> {
            if v.is_null() {
                Ok(None)
            } else {
                serde_json::from_value(v)
                    .map(Some)
                    .map_err(serde::de::Error::custom)
            }
        };
        let mut resolved: Option<Option<agentchat_protocol::ActionPolicy>> = None;
        for candidate in [raw.action_policy, raw.policy, raw.to]
            .into_iter()
            .flatten()
        {
            let parsed = parse_val(candidate)?;
            if let Some(prev) = resolved {
                if prev != parsed {
                    return Err(serde::de::Error::custom(
                        "conflicting action_policy/policy/to fields",
                    ));
                }
            } else {
                resolved = Some(parsed);
            }
        }
        Ok(Self {
            session: raw.session,
            action_policy: resolved.flatten(),
        })
    }
}

/// Validates and normalizes a team server URL.
///
/// Allows `https://` for any valid host, and `http://` ONLY for exact loopback hosts
/// (`localhost`, `127.0.0.1`, `::1`). Rejects prefix bypasses like `http://localhost.evil.example`,
/// userinfo credentials (`@`), queries, fragments, backslashes, and control characters.
/// Returns `(normalized_url, is_loopback_http)`.
pub(crate) fn validate_server_url(raw: &str) -> Result<(String, bool), EngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '?' | '#' | '\\'))
    {
        return Err(EngineError::Invalid("invalid server URL".to_string()));
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(EngineError::Invalid(
            "server URL must include scheme (https://)".to_string(),
        ));
    };
    let scheme_lc = scheme.to_ascii_lowercase();
    if scheme_lc != "https" && scheme_lc != "http" {
        return Err(EngineError::Invalid(
            "server URL must use https".to_string(),
        ));
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err(EngineError::Invalid("server URL needs a host".to_string()));
    }
    // Parse host and optional port strictly.
    let (host, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_str, tail)) = after_open.split_once(']') else {
            return Err(EngineError::Invalid("unterminated IPv6 host".to_string()));
        };
        let port = match tail {
            "" => None,
            t => match t.strip_prefix(':') {
                Some(p) if !p.is_empty() => Some(p),
                _ => return Err(EngineError::Invalid("invalid host/port".to_string())),
            },
        };
        (ipv6_str, port)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => {
                if p.is_empty() || p.contains(':') {
                    return Err(EngineError::Invalid("invalid port".to_string()));
                }
                (h, Some(p))
            }
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(EngineError::Invalid("server URL needs a host".to_string()));
    }
    if let Some(p) = port_str {
        let port: u16 = p
            .parse()
            .map_err(|_| EngineError::Invalid("invalid port".to_string()))?;
        if port == 0 {
            return Err(EngineError::Invalid("port must be non-zero".to_string()));
        }
    }
    let is_loopback = if authority.starts_with('[') {
        let ip: Ipv6Addr = host
            .parse()
            .map_err(|_| EngineError::Invalid("invalid IPv6 address".to_string()))?;
        ip == Ipv6Addr::LOCALHOST
    } else if let Ok(ip) = host.parse::<Ipv4Addr>() {
        ip == Ipv4Addr::LOCALHOST
    } else {
        // Strict DNS hostname validation: labels of ASCII alphanumeric/hyphen.
        let valid_dns = host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        if !valid_dns {
            return Err(EngineError::Invalid("invalid server host".to_string()));
        }
        host.eq_ignore_ascii_case("localhost")
    };

    if scheme_lc == "http" && !is_loopback {
        return Err(EngineError::Invalid(
            "server URL must use https (http is only allowed for loopback hosts 127.0.0.1, ::1, or localhost)"
                .to_string(),
        ));
    }

    // Reject path traversal segments.
    if path.split('/').any(|seg| seg == "." || seg == "..") {
        return Err(EngineError::Invalid("invalid server URL path".to_string()));
    }

    // Cross-validate with `url::Url` via `ShareLink::parse_url` (origin canonicalization).
    let origin = canonical_origin(&format!("{scheme_lc}://{authority}"))
        .ok_or_else(|| EngineError::Invalid("invalid server URL".to_string()))?;
    let clean_path = path.trim_end_matches('/');
    let normalized = format!("{origin}{clean_path}");
    Ok((normalized, scheme_lc == "http"))
}

pub(crate) const fn human_mode_label(mode: AnsweringMode) -> &'static str {
    match mode {
        AnsweringMode::LiveReadOnly => "Auto-reply",
        AnsweringMode::AskMeFirst => "Ask me first",
        AnsweringMode::SharedContextOnly => "Shared files only",
        AnsweringMode::ReadOnlySideHelper => "Silent side-helper",
    }
}

impl Engine {
    /// `share.set_mode` / view `SetAnsweringMode`. Narrowing applies immediately from anywhere
    /// and cancels wider in-flight jobs (BindingGeneration); widening requires local authority.
    pub async fn set_mode(
        &self,
        caller: &Caller,
        session_id: &SharedSessionId,
        mode: AnsweringMode,
        origin: ChangeOrigin,
    ) -> Result<ModeChange, EngineError> {
        let session = self
            .validate_set_mode(caller, session_id, mode, origin)
            .await?;
        self.apply_set_mode_local(&session, mode, origin == ChangeOrigin::Local)
            .await
    }

    async fn validate_set_mode(
        &self,
        caller: &Caller,
        session_id: &SharedSessionId,
        mode: AnsweringMode,
        origin: ChangeOrigin,
    ) -> Result<agentchat_ports::SharedSessionRecord, EngineError> {
        let session = self.session_record(session_id).await?;
        if session.stopped {
            return Err(EngineError::Invalid(
                "session is no longer shared".to_string(),
            ));
        }
        let widening = mode > session.mode;
        if caller.kind == ClientKind::McpShim {
            if caller.endpoint.as_ref() != Some(&session.endpoint) {
                return Err(EngineError::Forbidden(
                    "agents may only change their own session".to_string(),
                ));
            }
            if caller
                .endpoint
                .as_ref()
                .is_some_and(|ep| self.active_lease(ep).is_some())
            {
                return Err(EngineError::Forbidden(
                    "set_mode is blocked during a tainted turn".to_string(),
                ));
            }
            if widening {
                return Err(EngineError::Forbidden(
                    "agents can only lower the answering mode".to_string(),
                ));
            }
        } else if widening && !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "widening needs a local human surface".to_string(),
            ));
        }
        if widening {
            self.refuse_widening_during_delegated_turn()?;
        }
        if widening && origin == ChangeOrigin::Web {
            return Err(EngineError::Forbidden(
                "web widening must go through a setting request".to_string(),
            ));
        }
        if widening && let Some(policy) = self.repo_policy_fail_closed(&session) {
            if policy.disable_auto_answer && mode > AnsweringMode::AskMeFirst {
                return Err(EngineError::Forbidden(
                    "repository policy disables automatic answers".to_string(),
                ));
            }
            if policy.max_mode.is_some_and(|cap| mode > cap) {
                return Err(EngineError::Forbidden(
                    "repository policy caps the answering mode".to_string(),
                ));
            }
        }
        Ok(session)
    }

    /// Updates and re-persists all active `owner_shares` for `session_id` to `mode` and resolves
    /// any pending local `WidenMode` setting requests whose target mode is now `<= mode`
    /// (`FIX-C12` / `NEON-08` / `ASTRA-13`).
    pub(crate) async fn sync_owner_shares_and_settings_for_mode(
        &self,
        session_id: &SharedSessionId,
        mode: AnsweringMode,
    ) {
        let (updated_shares, resolved_setting_ids) = {
            let mut st = self.state();
            let mut updated_shares = Vec::new();
            for share in st.owner_shares.values_mut() {
                if &share.session == session_id && share.mode != mode {
                    share.mode = mode;
                    updated_shares.push(share.clone());
                }
            }
            let resolved_ids: Vec<String> = st
                .settings
                .iter()
                .filter_map(|(id, pending)| match pending {
                    PendingSetting::WidenMode {
                        session,
                        mode: target,
                    } if session == session_id && *target <= mode => Some(id.clone()),
                    _ => None,
                })
                .collect();
            for id in &resolved_ids {
                st.settings.remove(id);
            }
            (updated_shares, resolved_ids)
        };
        for share in &updated_shares {
            if let Err(err) = self.persist_owner_share(share).await {
                tracing::warn!(
                    target: "agentchat::settings",
                    share = %share.share,
                    %err,
                    "failed to re-persist owner share mode after mode transition"
                );
            }
        }
        for request_id in resolved_setting_ids {
            let _ = self
                .inner
                .directory
                .ack_setting_request(&request_id, true)
                .await;
            self.inner
                .views
                .emit(&DomainEvent::SettingRequestResolved { request_id });
        }
    }

    async fn apply_set_mode_local(
        &self,
        session: &agentchat_ports::SharedSessionRecord,
        mode: AnsweringMode,
        sync_to_server: bool,
    ) -> Result<ModeChange, EngineError> {
        let session_id = &session.id;
        let generation = self.inner.store.set_mode(session_id, mode).await?;
        if mode < session.mode {
            self.cancel_jobs(session_id, Some(mode));
        }
        self.sync_owner_shares_and_settings_for_mode(session_id, mode)
            .await;
        if sync_to_server {
            match self
                .inner
                .directory
                .set_session_mode(session_id, mode)
                .await
            {
                Ok(())
                | Err(
                    DirectoryError::NotImplemented(_)
                    | DirectoryError::NotFound(_)
                    | DirectoryError::Forbidden(_)
                    | DirectoryError::Validation(_),
                ) => {
                    if self
                        .state()
                        .dirty_session_modes
                        .remove(session_id)
                        .is_some()
                    {
                        self.persist_dirty_session_modes().await;
                    }
                }
                Err(_) => {
                    self.state()
                        .dirty_session_modes
                        .insert(session_id.clone(), mode);
                    self.persist_dirty_session_modes().await;
                }
            }
        } else if self
            .state()
            .dirty_session_modes
            .remove(session_id)
            .is_some()
        {
            self.persist_dirty_session_modes().await;
        }
        self.refresh_sessions_view().await;
        self.bump();
        Ok(ModeChange::Applied {
            mode,
            binding_generation: generation,
        })
    }

    /// Widens a session's grants to accept `intent` (local human only; such requests are still
    /// always held for the owner by policy G11).
    pub async fn allow_intent(
        &self,
        caller: &Caller,
        session_id: &SharedSessionId,
        intent: Intent,
    ) -> Result<u32, EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "allowing new intents needs a local human surface".to_string(),
            ));
        }
        self.refuse_widening_during_delegated_turn()?;
        let grants = self.grants_for_session(session_id).await;
        let mut changed = 0;
        for id in grants {
            if let Some(mut grant) = self.inner.store.grant(&id).await?
                && grant.intents.insert(intent)
            {
                self.inner.store.put_grant(&grant).await?;
                changed += 1;
            }
        }
        Ok(changed)
    }

    /// Syncs server-side session tightenings and stops (`GET /api/v1/sessions`) immediately onto
    /// local daemon state under Law L8: lower modes and stopped sessions apply immediately;
    /// server-side higher modes are NEVER applied automatically. Pending local mode updates and
    /// local session stops are flushed first so local human authority is never silently reverted.
    pub async fn sync_server_sessions(&self) -> Result<usize, EngineError> {
        // 1. Flush any locally stopped sessions whose server DELETE failed while offline.
        let pending_stops: Vec<SharedSessionId> =
            self.state().pending_server_stops.iter().cloned().collect();
        let mut stops_changed = false;
        for sid in pending_stops {
            match self.inner.directory.stop_session(&sid).await {
                Ok(())
                | Err(
                    DirectoryError::NotFound(_)
                    | DirectoryError::NotImplemented(_)
                    | DirectoryError::Forbidden(_),
                ) => {
                    if self.state().pending_server_stops.remove(&sid) {
                        stops_changed = true;
                    }
                }
                Err(_) => {}
            }
        }
        if stops_changed {
            self.persist_pending_server_stops().await;
        }

        // 2. Flush any locally changed modes whose server PUT failed while offline.
        let dirty_snapshot: Vec<(SharedSessionId, AnsweringMode)> = self
            .state()
            .dirty_session_modes
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        let mut dirty_changed = false;
        for (sid, mode) in dirty_snapshot {
            match self.inner.directory.set_session_mode(&sid, mode).await {
                Ok(())
                | Err(
                    DirectoryError::NotFound(_)
                    | DirectoryError::NotImplemented(_)
                    | DirectoryError::Forbidden(_)
                    | DirectoryError::Validation(_),
                ) => {
                    if self.state().dirty_session_modes.get(&sid).copied() == Some(mode) {
                        self.state().dirty_session_modes.remove(&sid);
                        dirty_changed = true;
                    }
                }
                Err(DirectoryError::Network(msg)) if msg.contains("409") => {
                    if self.state().dirty_session_modes.remove(&sid).is_some() {
                        dirty_changed = true;
                    }
                }
                Err(_) => {}
            }
        }
        if dirty_changed {
            self.persist_dirty_session_modes().await;
        }

        // 2a. T-05 / T-18: Flush queued server grant revocations and failed `connect_grant` calls.
        let pending_revokes: Vec<agentchat_protocol::GrantId> = self
            .state()
            .pending_server_grant_revokes
            .iter()
            .cloned()
            .collect();
        let mut revokes_changed = false;
        for g in pending_revokes {
            match self.inner.directory.revoke_grant(&g).await {
                Ok(()) | Err(DirectoryError::NotFound(_) | DirectoryError::NotImplemented(_)) => {
                    if self.state().pending_server_grant_revokes.remove(&g) {
                        revokes_changed = true;
                    }
                }
                Err(_) => {}
            }
        }
        if revokes_changed {
            self.persist_pending_server_grant_revokes().await;
        }

        let pending_connects: Vec<(
            agentchat_protocol::GrantId,
            agentchat_server_contract::ConnectGrantRequest,
        )> = self
            .state()
            .pending_server_connects
            .iter()
            .map(|(g, req)| (g.clone(), req.clone()))
            .collect();
        let mut connects_changed = false;
        let mut paired_changed = false;
        for (g, req) in pending_connects {
            if self.state().revoked_received.contains(&g) {
                if self.state().pending_server_connects.remove(&g).is_some() {
                    connects_changed = true;
                }
                continue;
            }
            match self.inner.directory.connect_grant(&g, &req).await {
                Ok(()) => {
                    let mut st = self.state();
                    if st.pending_server_connects.remove(&g).is_some() {
                        connects_changed = true;
                    }
                    if st.server_paired_grants.insert(g) {
                        paired_changed = true;
                    }
                }
                Err(
                    DirectoryError::NotFound(_)
                    | DirectoryError::NotImplemented(_)
                    | DirectoryError::Forbidden(_),
                ) => {
                    if self.state().pending_server_connects.remove(&g).is_some() {
                        connects_changed = true;
                    }
                }
                Err(_) => {}
            }
        }
        if connects_changed {
            self.persist_pending_server_connects().await;
        }
        if paired_changed {
            self.persist_server_paired_grants().await;
        }

        let system = Caller::human(ClientKind::Shell);
        let mut applied = 0usize;

        // 2b. Sync account-wide tightening from the server (Law L8: OFF applies at once;
        //     ON is NEVER pulled automatically without a local confirmation on this device).
        if self.state().allow_own_computer_actions
            && let Ok(user_settings) = self.inner.directory.fetch_user_settings().await
            && !user_settings.allow_own_computer_actions
            && self
                .set_account_action_policy(&system, false, ChangeOrigin::Web)
                .await
                .is_ok()
        {
            applied += 1;
        }

        // 3. Snapshot local sessions & in-flight creations BEFORE calling `list_sessions()` so a
        //    brand-new share created concurrently is never misclassified as stopped on the server.
        let local_sessions = self.inner.store.list_shared_sessions().await?;
        let creating_before = self.state().creating_sessions.clone();
        let server_sessions = match self.inner.directory.list_sessions().await {
            Ok(list) => list,
            Err(DirectoryError::NotImplemented(_)) => return Ok(applied),
            Err(err) => return Err(err.into()),
        };
        let my_device = self.me().device;
        let server_map: BTreeMap<
            SharedSessionId,
            (AnsweringMode, Option<agentchat_protocol::ActionPolicy>),
        > = server_sessions
            .into_iter()
            .filter(|s| s.device_id == my_device)
            .map(|s| (s.id, (s.answering_mode, s.action_policy)))
            .collect();
        for local in local_sessions {
            if local.stopped
                || creating_before.contains(&local.id)
                || self.state().creating_sessions.contains(&local.id)
            {
                continue;
            }
            match server_map.get(&local.id) {
                // Grantee-side paired sessions are registered best effort; a server that does
                // not list them must never stop a working peer-to-peer tunnel.
                None if local.is_grantee => {}
                Some(&(server_mode, server_action_policy)) => {
                    let has_unflushed_local_mode =
                        self.state().dirty_session_modes.contains_key(&local.id);
                    if !has_unflushed_local_mode
                        && server_mode < local.mode
                        && self
                            .set_mode(&system, &local.id, server_mode, ChangeOrigin::Web)
                            .await
                            .is_ok()
                    {
                        applied += 1;
                    }
                    if server_action_policy != local.action_policy
                        && !self.is_session_action_policy_widening(&local, server_action_policy)
                        && self
                            .set_session_action_policy(
                                &system,
                                &local.id,
                                server_action_policy,
                                ChangeOrigin::Web,
                            )
                            .await
                            .is_ok()
                    {
                        applied += 1;
                    }
                }
                None => {
                    // Session was stopped on the web control plane: stop locally immediately.
                    if self.revoke_share(&system, &local.id).await.is_ok() {
                        applied += 1;
                    }
                }
            }
        }
        // 4. T-05 & T-21 (`AST-041`, `OPUS-06`): Bidirectional grant revocation sync via batched
        //    `GET /api/v1/grants`. Snapshot local owner grants, server-paired grants, and in-flight
        //    pairings BEFORE the network call so concurrent redeems or legacy grantee pairings are
        //    never revoked by a stale `active_device_grants()` response!
        //    Older servers return `NotImplemented` (404/405) -> graceful no-op (Repo Rule #8).
        let owner_grants_before = self.active_grants_by_session().await;
        let (paired_before, in_flight_before) = {
            let st = self.state();
            (
                st.server_paired_grants.clone(),
                st.in_flight_pairings.clone(),
            )
        };
        match self.inner.directory.active_device_grants().await {
            Ok(server_grants) => {
                let server_grant_ids: BTreeSet<agentchat_protocol::GrantId> =
                    server_grants.iter().map(|g| g.grant.clone()).collect();
                let mut backfilled_paired = false;
                let in_flight_now = {
                    let mut st = self.state();
                    for sg in &server_grants {
                        if sg.role == "grantee" && st.server_paired_grants.insert(sg.grant.clone())
                        {
                            backfilled_paired = true;
                        }
                    }
                    st.in_flight_pairings.clone()
                };
                if backfilled_paired {
                    self.persist_server_paired_grants().await;
                }

                // Owner side: prune active non-local-pair grants on active owner sessions that
                // already existed BEFORE the fetch, are not in-flight, and are no longer present
                // on the server (skipping sessions currently being created).
                let active_by_session = self.active_grants_by_session().await;
                let fresh_sessions = self
                    .inner
                    .store
                    .list_shared_sessions()
                    .await
                    .unwrap_or_default();
                for local in fresh_sessions {
                    if local.stopped
                        || local.is_grantee
                        || creating_before.contains(&local.id)
                        || self.state().creating_sessions.contains(&local.id)
                    {
                        continue;
                    }
                    let Some(grants_now) = active_by_session.get(&local.id) else {
                        continue;
                    };
                    let Some(grants_before) = owner_grants_before.get(&local.id) else {
                        continue;
                    };
                    for grant_id in grants_now {
                        if !grants_before.contains(grant_id)
                            || in_flight_before.contains(grant_id)
                            || in_flight_now.contains(grant_id)
                            || self.is_local_pair_grant(grant_id)
                            || server_grant_ids.contains(grant_id)
                        {
                            continue;
                        }
                        if self
                            .revoke_single_owner_grant(&local, grant_id, false)
                            .await
                            .is_ok()
                        {
                            applied += 1;
                        }
                    }
                }

                // Grantee side: any grant previously paired with the server BEFORE the fetch
                // (`paired_before`) that is not in-flight and has disappeared from
                // `active_device_grants` was revoked on the server/web.
                let paired_now = self.state().server_paired_grants.clone();
                let paired_snapshot: Vec<agentchat_protocol::GrantId> = paired_before
                    .into_iter()
                    .filter(|g| paired_now.contains(g))
                    .collect();
                let mut paired_dirty = false;
                let received_all = self
                    .inner
                    .store
                    .list_received_shares()
                    .await
                    .unwrap_or_default();
                for grant_id in paired_snapshot {
                    if in_flight_before.contains(&grant_id)
                        || in_flight_now.contains(&grant_id)
                        || self.is_local_pair_grant(&grant_id)
                        || server_grant_ids.contains(&grant_id)
                    {
                        continue;
                    }
                    let route = received_all.iter().find(|r| r.grant == grant_id).cloned();
                    let local_grant = self.inner.store.grant(&grant_id).await.ok().flatten();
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
                    let mut affected_endpoints = BTreeSet::new();
                    if let Some(s) = &local_session {
                        affected_endpoints.insert(s.endpoint.clone());
                    }
                    let from_addr = route.as_ref().map(|r| r.owner.clone()).or_else(|| {
                        local_grant
                            .as_ref()
                            .and_then(|g| g.grantee_devices.first().cloned())
                    });
                    let peer_display = route
                        .as_ref()
                        .map(|r| r.owner_display.clone())
                        .unwrap_or_else(|| "A teammate".to_string());
                    let session_title = route
                        .as_ref()
                        .map(|r| r.title.clone())
                        .or_else(|| local_session.as_ref().map(|s| s.title.clone()))
                        .unwrap_or_else(|| "a shared session".to_string());
                    if let Some(ref from) = from_addr {
                        let synth_body = agentchat_protocol::EnvelopeBody {
                            thread: self.inner.ids.thread(),
                            task: self.inner.ids.task(),
                            seq: 0,
                            hops: 0,
                            target: local_session.as_ref().map(|s| s.id.clone()),
                            binding_generation: 0,
                            kind: agentchat_protocol::BodyKind::Control(
                                agentchat_protocol::Control::GrantRevoked {
                                    grant: grant_id.clone(),
                                },
                            ),
                        };
                        self.enqueue_session_closed_notice(
                            &affected_endpoints,
                            from,
                            &peer_display,
                            &session_title,
                            &synth_body,
                        )
                        .await;
                    }
                    self.mark_received_revoked(grant_id.clone()).await;
                    self.cleanup_closed_grant(&grant_id, None).await;
                    self.forget_guest_room(&grant_id).await;
                    let _ = self
                        .inner
                        .store
                        .delete_received_share_by_grant(&grant_id)
                        .await;
                    if let Some(g) = &local_grant {
                        let _ = self.inner.store.revoke_grant(&grant_id).await;
                        self.state()
                            .session_grants
                            .entry(g.session.clone())
                            .or_default()
                            .remove(&grant_id);
                        self.persist_session_grants_fallback().await;
                        self.stop_session_if_no_grants(&g.session).await;
                    }
                    if let Some(ref from) = from_addr {
                        let mut gone = BTreeSet::new();
                        gone.insert(from.clone());
                        self.prune_revoked_peer_routes(&gone).await;
                    }
                    if self.state().server_paired_grants.remove(&grant_id) {
                        paired_dirty = true;
                    }
                    self.refresh_sessions_view().await;
                    self.bump();
                    applied += 1;
                }
                if paired_dirty {
                    self.persist_server_paired_grants().await;
                }
            }
            Err(DirectoryError::NotImplemented(_)) => {}
            Err(err) => {
                tracing::debug!(target: "agentchat::settings", %err, "active_device_grants sync skipped");
            }
        }
        Ok(applied)
    }

    /// Pulls pending web setting requests: tightening applies immediately; widening becomes a
    /// local confirmation banner and is NOT applied until a human clicks; requests that were
    /// canceled/expired on the server are reconciled out of local view state.
    pub async fn sync_setting_requests(&self) -> Result<usize, EngineError> {
        let requests = self.inner.directory.fetch_setting_requests().await?;
        let my_device = self.me().device;
        let pending_ids: BTreeSet<String> = requests
            .iter()
            .filter(|r| r.status == SettingRequestStatus::Pending && r.device == my_device)
            .map(|r| r.id.clone())
            .collect();

        // Reconcile canceled / expired / remotely-resolved requests out of local view state.
        let stale: Vec<String> = {
            let mut st = self.state();
            let stale: Vec<String> = st
                .settings
                .keys()
                .filter(|id| !pending_ids.contains(*id))
                .cloned()
                .collect();
            for id in &stale {
                st.settings.remove(id);
            }
            stale
        };
        for request_id in stale {
            self.inner
                .views
                .emit(&DomainEvent::SettingRequestResolved { request_id });
        }

        let mut handled = 0;
        for req in requests {
            if req.status != SettingRequestStatus::Pending || req.device != my_device {
                continue;
            }
            if self.state().settings.contains_key(&req.id) {
                continue;
            }
            match req.kind {
                SettingRequestKind::WidenAnsweringMode => {
                    let Ok(payload) =
                        serde_json::from_value::<WidenModePayload>(req.payload.clone())
                    else {
                        let _ = self
                            .inner
                            .directory
                            .ack_setting_request(&req.id, false)
                            .await;
                        continue;
                    };
                    let Some(session) = self
                        .session_record(&payload.session)
                        .await
                        .ok()
                        .filter(|s| !s.stopped)
                    else {
                        let _ = self
                            .inner
                            .directory
                            .ack_setting_request(&req.id, false)
                            .await;
                        continue;
                    };
                    if payload.mode <= session.mode {
                        let system = Caller::human(ClientKind::Shell);
                        let ok = self
                            .set_mode(&system, &payload.session, payload.mode, ChangeOrigin::Web)
                            .await
                            .is_ok();
                        let _ = self.inner.directory.ack_setting_request(&req.id, ok).await;
                    } else {
                        self.queue_setting(
                            &req.id,
                            PendingSetting::WidenMode {
                                session: payload.session,
                                mode: payload.mode,
                            },
                            format!(
                                "Web request: let {} answer in {}",
                                session.title,
                                human_mode_label(payload.mode)
                            ),
                        );
                    }
                }
                SettingRequestKind::EnableOwnComputerActions => {
                    if self.state().allow_own_computer_actions {
                        let _ = self
                            .inner
                            .directory
                            .ack_setting_request(&req.id, true)
                            .await;
                        continue;
                    }
                    self.queue_setting(
                        &req.id,
                        PendingSetting::EnableOwnComputerActions,
                        "Web request: let your other computers make changes without asking"
                            .to_string(),
                    );
                }
                SettingRequestKind::SetSessionActionPolicy => {
                    let Ok(payload) =
                        serde_json::from_value::<SessionActionPolicyPayload>(req.payload.clone())
                    else {
                        let _ = self
                            .inner
                            .directory
                            .ack_setting_request(&req.id, false)
                            .await;
                        continue;
                    };
                    let Some(session) = self
                        .session_record(&payload.session)
                        .await
                        .ok()
                        .filter(|s| !s.stopped)
                    else {
                        let _ = self
                            .inner
                            .directory
                            .ack_setting_request(&req.id, false)
                            .await;
                        continue;
                    };
                    if !self.is_session_action_policy_widening(&session, payload.action_policy) {
                        let system = Caller::human(ClientKind::Shell);
                        let ok = self
                            .set_session_action_policy(
                                &system,
                                &payload.session,
                                payload.action_policy,
                                ChangeOrigin::Web,
                            )
                            .await
                            .is_ok();
                        let _ = self.inner.directory.ack_setting_request(&req.id, ok).await;
                    } else {
                        self.queue_setting(
                            &req.id,
                            PendingSetting::SetSessionActionPolicy {
                                session: payload.session,
                                policy: payload.action_policy,
                            },
                            format!(
                                "Web request: let teammates' agents make changes in {}",
                                session.title
                            ),
                        );
                    }
                }
                SettingRequestKind::AllowIntent => {
                    let Ok(payload) =
                        serde_json::from_value::<AllowIntentPayload>(req.payload.clone())
                    else {
                        let _ = self
                            .inner
                            .directory
                            .ack_setting_request(&req.id, false)
                            .await;
                        continue;
                    };
                    let Some(session) = self
                        .session_record(&payload.session)
                        .await
                        .ok()
                        .filter(|s| !s.stopped)
                    else {
                        let _ = self
                            .inner
                            .directory
                            .ack_setting_request(&req.id, false)
                            .await;
                        continue;
                    };
                    self.queue_setting(
                        &req.id,
                        PendingSetting::AllowIntent {
                            session: payload.session,
                            intent: payload.intent,
                        },
                        format!(
                            "Web request: allow {:?} requests on {}",
                            payload.intent, session.title
                        ),
                    );
                }
            }
            handled += 1;
        }
        Ok(handled)
    }

    fn queue_setting(&self, id: &str, pending: PendingSetting, summary: String) {
        self.state().settings.insert(id.to_string(), pending);
        self.inner.views.emit(&DomainEvent::SettingRequestAdded {
            request_id: id.to_string(),
            summary,
        });
        self.bump();
    }

    /// The single local click that accepts or declines a web widening request.
    ///
    /// Validates local authority and presence first, acknowledges the pending server request
    /// BEFORE mutating local state (without echoing a direct setter that would expire the
    /// pending row with 409), and rejects superseded requests without reapplying stale values.
    pub async fn confirm_setting_request(
        &self,
        caller: &Caller,
        request_id: &str,
        accept: bool,
    ) -> Result<(), EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "setting requests need a local human confirmation".to_string(),
            ));
        }
        if accept {
            self.refuse_widening_during_delegated_turn()?;
        }
        let pending = self
            .state()
            .settings
            .remove(request_id)
            .ok_or_else(|| EngineError::NotFound(format!("setting request {request_id}")))?;
        if !accept {
            match self
                .inner
                .directory
                .ack_setting_request(request_id, false)
                .await
            {
                Ok(())
                | Err(
                    DirectoryError::NotImplemented(_)
                    | DirectoryError::NotFound(_)
                    | DirectoryError::Validation(_)
                    | DirectoryError::Forbidden(_),
                ) => {
                    self.inner.views.emit(&DomainEvent::SettingRequestResolved {
                        request_id: request_id.to_string(),
                    });
                    self.bump();
                    return Ok(());
                }
                Err(err) => {
                    // Transient ACK error: restore pending banner so the user can retry.
                    self.state()
                        .settings
                        .insert(request_id.to_string(), pending);
                    return Err(EngineError::from(err));
                }
            }
        }

        // Validate local preconditions (authority, repo caps, user presence) BEFORE ACKing server.
        enum Validated {
            WidenMode {
                session: agentchat_ports::SharedSessionRecord,
                mode: AnsweringMode,
            },
            AllowIntent {
                session: SharedSessionId,
                intent: Intent,
            },
            EnableOwnComputerActions,
            SetSessionActionPolicy {
                session_id: SharedSessionId,
                policy: Option<agentchat_protocol::ActionPolicy>,
                after: agentchat_protocol::ActionPolicy,
                widening: bool,
            },
        }
        let validated = match pending.clone() {
            PendingSetting::WidenMode { session, mode } => {
                match self
                    .validate_set_mode(caller, &session, mode, ChangeOrigin::Local)
                    .await
                {
                    Ok(rec) => Validated::WidenMode { session: rec, mode },
                    Err(err) => {
                        let _ = self
                            .inner
                            .directory
                            .ack_setting_request(request_id, false)
                            .await;
                        self.inner.views.emit(&DomainEvent::SettingRequestResolved {
                            request_id: request_id.to_string(),
                        });
                        self.bump();
                        return Err(err);
                    }
                }
            }
            PendingSetting::AllowIntent { session, intent } => {
                match self.session_record(&session).await {
                    Ok(rec) if !rec.stopped => Validated::AllowIntent { session, intent },
                    Ok(_) => {
                        let _ = self
                            .inner
                            .directory
                            .ack_setting_request(request_id, false)
                            .await;
                        self.inner.views.emit(&DomainEvent::SettingRequestResolved {
                            request_id: request_id.to_string(),
                        });
                        self.bump();
                        return Err(EngineError::Invalid(
                            "session is no longer shared".to_string(),
                        ));
                    }
                    Err(err) => {
                        let _ = self
                            .inner
                            .directory
                            .ack_setting_request(request_id, false)
                            .await;
                        self.inner.views.emit(&DomainEvent::SettingRequestResolved {
                            request_id: request_id.to_string(),
                        });
                        self.bump();
                        return Err(err);
                    }
                }
            }
            PendingSetting::EnableOwnComputerActions => {
                match self
                    .validate_account_action_policy(caller, true, ChangeOrigin::Local)
                    .await
                {
                    Ok(()) => Validated::EnableOwnComputerActions,
                    Err(err) => {
                        self.state()
                            .settings
                            .insert(request_id.to_string(), pending);
                        return Err(err);
                    }
                }
            }
            PendingSetting::SetSessionActionPolicy { session, policy } => {
                match self
                    .validate_session_action_policy(caller, &session, policy, ChangeOrigin::Local)
                    .await
                {
                    Ok((_, after, widening)) => Validated::SetSessionActionPolicy {
                        session_id: session,
                        policy,
                        after,
                        widening,
                    },
                    Err(err) => {
                        self.state()
                            .settings
                            .insert(request_id.to_string(), pending);
                        return Err(err);
                    }
                }
            }
        };

        // Acknowledge the server request FIRST so the server validates pending state and applies
        // the change atomically without being expired by a direct local setter echo.
        match self
            .inner
            .directory
            .ack_setting_request(request_id, true)
            .await
        {
            Ok(()) | Err(DirectoryError::NotImplemented(_)) => {}
            Err(
                err @ (DirectoryError::NotFound(_)
                | DirectoryError::Validation(_)
                | DirectoryError::Forbidden(_)),
            ) => {
                // Request was superseded, canceled, or expired on the server: never apply stale value.
                self.inner.views.emit(&DomainEvent::SettingRequestResolved {
                    request_id: request_id.to_string(),
                });
                self.bump();
                return Err(EngineError::from(err));
            }
            Err(err) => {
                // Transient failure: keep banner so the human can retry once connected.
                self.state()
                    .settings
                    .insert(request_id.to_string(), pending);
                return Err(EngineError::from(err));
            }
        }

        let apply_result = match validated {
            Validated::WidenMode { session, mode } => self
                .apply_set_mode_local(&session, mode, false)
                .await
                .map(|_| ()),
            Validated::AllowIntent { session, intent } => self
                .allow_intent(caller, &session, intent)
                .await
                .map(|_| ()),
            Validated::EnableOwnComputerActions => self
                .apply_account_action_policy_local(true, false)
                .await
                .map(|_| ()),
            Validated::SetSessionActionPolicy {
                session_id,
                policy,
                after,
                widening,
            } => self
                .apply_session_action_policy_local(&session_id, policy, after, widening, false)
                .await
                .map(|_| ()),
        };
        self.inner.views.emit(&DomainEvent::SettingRequestResolved {
            request_id: request_id.to_string(),
        });
        self.bump();
        apply_result
    }

    /// `view.dispatch`: typed intents from interchangeable views (zero business logic in views).
    pub async fn dispatch_view_intent(
        &self,
        caller: &Caller,
        intent: ViewIntent,
    ) -> Result<Value, EngineError> {
        let intent = match intent {
            ViewIntent::InvokeToken { token } => {
                self.inner.views.resolve_token(&token).ok_or_else(|| {
                    EngineError::Forbidden("stale or forged action token".to_string())
                })?
            }
            other => other,
        };
        let ok = Value::Bool(true);
        match intent {
            ViewIntent::InvokeToken { .. } => Err(EngineError::Invalid("nested token".to_string())),
            ViewIntent::Decide {
                hold,
                decision,
                edited_reply,
            } => {
                if decision != OwnerDecision::Decline {
                    self.refuse_widening_during_delegated_turn()?;
                }
                let code = self.hold_confirm_code(&hold);
                let out = self
                    .decide(
                        caller,
                        &hold,
                        decision,
                        edited_reply,
                        code.as_deref().filter(|_| caller.kind != ClientKind::Cli),
                    )
                    .await?;
                serde_json::to_value(out).map_err(|e| EngineError::Internal(e.to_string()))
            }
            ViewIntent::MuteSender { hold } => self.mute_sender(caller, &hold).await.map(|()| ok),
            ViewIntent::SetAnsweringMode { session, mode } => {
                let change = self
                    .set_mode(caller, &session, mode, ChangeOrigin::Local)
                    .await?;
                serde_json::to_value(change).map_err(|e| EngineError::Internal(e.to_string()))
            }
            ViewIntent::StopSharing { session } => {
                self.revoke_share(caller, &session).await.map(|()| ok)
            }
            ViewIntent::SetPaused { paused } => {
                if !paused && self.state().paused {
                    self.refuse_widening_during_delegated_turn()?;
                }
                self.set_paused(paused);
                Ok(ok)
            }
            ViewIntent::ConfirmServerRequest { request_id, accept } => self
                .confirm_setting_request(caller, &request_id, accept)
                .await
                .map(|()| ok),
            ViewIntent::SetServer { url } => self.set_server(caller, &url).await.map(|()| ok),
            ViewIntent::StartSignIn => {
                let started = self.start_login(caller).await?;
                serde_json::to_value(serde_json::json!({
                    "url": started.verification_uri,
                    "code": started.user_code,
                }))
                .map_err(|e| EngineError::Internal(e.to_string()))
            }
            ViewIntent::SignOut => self.sign_out(caller).await.map(|()| ok),
            ViewIntent::Open { screen } => {
                if screen == agentchat_viewmodel::Screen::Approvals
                    && caller.kind.is_human_surface()
                {
                    let holds: Vec<_> = self.state().holds.keys().cloned().collect();
                    for hold_id in holds {
                        self.write_hold_popup_token(&hold_id);
                    }
                }
                serde_json::to_value(self.inner.views.snapshot(screen))
                    .map_err(|e| EngineError::Internal(e.to_string()))
            }
            ViewIntent::OpenWeb { path } => {
                let base = self.state().server_url.clone().unwrap_or_default();
                Ok(serde_json::json!({ "url": format!("{}{}", base.trim_end_matches('/'), path) }))
            }
            ViewIntent::SetSessionActionPolicy { session, policy } => {
                let effective = self
                    .set_session_action_policy(caller, &session, policy, ChangeOrigin::Local)
                    .await?;
                serde_json::to_value(effective).map_err(|e| EngineError::Internal(e.to_string()))
            }
            ViewIntent::SetAccountActionPolicy {
                allow_own_computer_actions,
            } => self
                .set_account_action_policy(caller, allow_own_computer_actions, ChangeOrigin::Local)
                .await
                .map(Value::Bool),
            ViewIntent::ConnectShareUrl { url } => {
                if !caller.is_local_human() {
                    return Err(EngineError::Forbidden(
                        "connecting from a view needs a local human".to_string(),
                    ));
                }
                self.refuse_widening_during_delegated_turn()?;
                let result = self.connect_share(caller, &url).await?;
                serde_json::to_value(result).map_err(|e| EngineError::Internal(e.to_string()))
            }
            ViewIntent::StopActiveTurn { session } => {
                self.stop_active_turn(caller, &session).await.map(|()| ok)
            }
        }
    }

    /// `plugin.trust`: pins a publisher key + executable digest (local human only).
    pub async fn trust_plugin(
        &self,
        caller: &Caller,
        publisher: &str,
        sha256_hex: &str,
    ) -> Result<(), EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "plugin trust needs a local human".to_string(),
            ));
        }
        self.refuse_widening_during_delegated_turn()?;
        let digest = crate::rng::from_hex(sha256_hex)
            .filter(|d| d.len() == 32)
            .ok_or_else(|| {
                EngineError::Invalid("sha256_hex must be 32 bytes of hex".to_string())
            })?;
        if publisher.trim().is_empty() || publisher.len() > 128 {
            return Err(EngineError::Invalid("invalid publisher".to_string()));
        }
        self.inner
            .platform
            .secrets
            .put(&format!("agentchat/plugin-trust/{publisher}"), &digest)
            .await
            .map_err(|e| EngineError::Unavailable(e.to_string()))
    }

    /// Setup needs a local human, or a first-time managed container
    /// ([`Engine::allows_non_tty_grokbot_setup`]) driven through the CLI.
    fn authorize_setup(&self, caller: &Caller) -> Result<(), EngineError> {
        self.refuse_widening_during_delegated_turn()?;
        if caller.is_local_human()
            || (caller.kind == ClientKind::Cli && self.allows_non_tty_grokbot_setup())
        {
            Ok(())
        } else {
            Err(EngineError::Forbidden(
                "setup needs a local human".to_string(),
            ))
        }
    }

    /// `setup.set_server`: validates strictly, clears prior-origin credentials when switching
    /// servers, reconfigures `Directory` live, and persists to `SecretStore`.
    pub async fn set_server(&self, caller: &Caller, url: &str) -> Result<(), EngineError> {
        // Before anything is decided: a sign-in that finishes while this waits must be seen, or a
        // first-time setup without a terminal would wipe the enrollment it was never allowed to
        // change.
        let _auth = self.inner.auth_lock.lock().await;
        self.authorize_setup(caller)?;
        let (normalized, is_loopback_http) = validate_server_url(url)?;
        let prev_origin = self
            .state()
            .server_url
            .as_deref()
            .and_then(canonical_origin);
        let enrolled_origin = self
            .inner
            .identity
            .enrolled_server()
            .as_deref()
            .and_then(canonical_origin);
        let new_origin = canonical_origin(&normalized);
        let origin_changed = prev_origin != new_origin
            || (self.is_enrolled() && enrolled_origin.is_some() && enrolled_origin != new_origin)
            || (self.is_enrolled() && prev_origin.is_none());

        // Cancel any in-flight login poll.
        {
            let mut st = self.state();
            if let Some(tok) = st.login_poll_cancel.take() {
                tok.cancel();
            }
            st.login_generation = st.login_generation.wrapping_add(1);
            st.server_mailbox_ttl_s = None;
            st.server_info_generation = st.server_info_generation.wrapping_add(1);
        }
        self.clear_sync_caches();

        let has_saved_bearer = self
            .inner
            .platform
            .secrets
            .get("agentchat/bearer-token")
            .await
            .ok()
            .flatten()
            .is_some();
        if origin_changed {
            // `T-22` (`CARBON-03`): Always tear down old-origin LAN peers, group rooms,
            // pending server queues, dirty sync state, shares/redeems, and pending setting banners
            // BEFORE switching to the new server origin so zero Server A state leaks to Server B!
            if self.is_enrolled() || has_saved_bearer {
                self.inner.directory.clear_credentials().await?;
                match self
                    .inner
                    .platform
                    .secrets
                    .delete("agentchat/bearer-token")
                    .await
                {
                    Ok(()) | Err(PlatformError::NotFound(_)) => {}
                    Err(e) => {
                        return Err(EngineError::Unavailable(format!(
                            "delete bearer token: {e}"
                        )));
                    }
                }
                let _ = self
                    .inner
                    .platform
                    .secrets
                    .delete("agentchat/bearer-origin")
                    .await;
                self.remove_local_secret("daemon:bearer_token");
                self.inner
                    .identity
                    .clear_enrollment(self.inner.platform.secrets.as_ref())
                    .await
                    .map_err(|e| EngineError::Unavailable(e.to_string()))?;
            }
            self.teardown_account_and_server_scope().await;
            self.state().connection = Some(ConnectionState::Disconnected);
            self.inner.views.emit(&DomainEvent::ConnectionChanged {
                state: ConnectionState::Disconnected,
            });
        }

        self.inner
            .directory
            .reconfigure_server(&normalized, is_loopback_http)
            .await?;
        self.inner
            .platform
            .secrets
            .put("agentchat/server-url", normalized.as_bytes())
            .await
            .map_err(|e| EngineError::Unavailable(format!("persist server url: {e}")))?;
        let _ = self
            .inner
            .platform
            .secrets
            .delete("agentchat/signed-out")
            .await;
        {
            let mut st = self.state();
            st.server_url = Some(normalized.clone());
            // `F-13`: Clear cached server TTL and bump generation so any stale in-flight discovery
            // cannot overwrite the new server's TTL, then immediately refresh discovery.
            st.server_mailbox_ttl_s = None;
            st.server_info_generation = st.server_info_generation.wrapping_add(1);
        }
        self.clear_sync_caches();
        self.write_server_url_mirror(&normalized);
        self.prune_own_devices_for_current_server().await;
        self.refresh_server_info().await;
        self.inner
            .views
            .emit(&DomainEvent::SetupUpdated(SetupView::EnterServer {
                default_url: Some(normalized),
                error: None,
            }));
        Ok(())
    }

    /// `setup.start_login`: RFC 8628 device login; polls in the background and persists the
    /// approved enrollment + bearer token in the `SecretStore`, taking effect immediately.
    pub async fn start_login(
        &self,
        caller: &Caller,
    ) -> Result<DeviceLoginStartResponse, EngineError> {
        self.authorize_setup(caller)?;
        // Register cancellation token and bump generation BEFORE awaiting start_device_login
        // so a concurrent sign_out or set_server cancels this login attempt deterministically.
        let poll_cancel = CancellationToken::new();
        let (login_gen, login_server) = {
            let mut st = self.state();
            if let Some(prev) = st.login_poll_cancel.take() {
                prev.cancel();
            }
            st.login_generation = st.login_generation.wrapping_add(1);
            st.server_mailbox_ttl_s = None;
            st.server_info_generation = st.server_info_generation.wrapping_add(1);
            st.login_poll_cancel = Some(poll_cancel.clone());
            (st.login_generation, st.server_url.clone())
        };
        let started = self
            .inner
            .directory
            .start_device_login(&DeviceLoginStartRequest {
                device_name: self.display_name(),
                os: format!("{:?}", self.inner.platform.caps.os).to_lowercase(),
                device_keys: self.public_keys(),
            })
            .await?;
        if poll_cancel.is_cancelled() || self.state().login_generation != login_gen {
            return Err(EngineError::Unavailable(
                "sign-in was cancelled before confirmation".to_string(),
            ));
        }
        self.inner
            .views
            .emit(&DomainEvent::SetupUpdated(SetupView::ConfirmInBrowser {
                url: started.verification_uri.clone(),
                code: started.user_code.clone(),
            }));
        let engine = self.clone();
        let device_code = started.device_code.clone();
        let interval = u64::from(started.interval_s.max(1));
        let attempts = u64::from(started.expires_in_s) / interval;
        self.inner.tasks.spawn(async move {
            engine
                .poll_login(
                    device_code,
                    interval,
                    attempts,
                    poll_cancel,
                    login_gen,
                    login_server,
                )
                .await;
        });
        Ok(started)
    }

    async fn poll_login(
        &self,
        device_code: String,
        interval_s: u64,
        attempts: u64,
        cancel: CancellationToken,
        login_gen: u64,
        login_server: Option<String>,
    ) {
        use agentchat_server_contract::{DeviceLoginPollRequest, DeviceLoginPollResponse};
        let mut current_interval_s = interval_s.max(1);
        let max_total = std::time::Duration::from_secs(
            current_interval_s.saturating_mul(attempts.max(1)).max(1),
        );
        let deadline = tokio::time::Instant::now() + max_total;
        for _ in 0..attempts.max(1) {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let wait = std::time::Duration::from_secs(current_interval_s)
                .min(deadline.saturating_duration_since(now));
            tokio::select! {
                () = self.inner.shutdown.cancelled() => return,
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
            }
            if self.inner.shutdown.is_cancelled()
                || cancel.is_cancelled()
                || self.state().login_generation != login_gen
            {
                return;
            }
            let resp = self
                .inner
                .directory
                .poll_device_login_hinted(&DeviceLoginPollRequest {
                    device_code: device_code.clone(),
                })
                .await;
            if cancel.is_cancelled() || self.state().login_generation != login_gen {
                return;
            }
            match resp {
                Ok((DeviceLoginPollResponse::Pending, hint_s)) => {
                    if let Some(next_s) = hint_s {
                        current_interval_s = current_interval_s.max(u64::from(next_s)).clamp(1, 60);
                    }
                }
                Err(_) => {}
                Ok((DeviceLoginPollResponse::Expired | DeviceLoginPollResponse::Denied, _)) => {
                    self.inner
                        .views
                        .emit(&DomainEvent::SetupUpdated(SetupView::EnterServer {
                            default_url: self.state().server_url.clone(),
                            error: Some("Sign-in was not completed.".to_string()),
                        }));
                    return;
                }
                Ok((
                    DeviceLoginPollResponse::Approved {
                        participant,
                        device,
                        display_name,
                        bearer_token,
                        ..
                    },
                    _,
                )) => {
                    // Serialize credential commit against concurrent sign_out / set_server.
                    let _auth = self.inner.auth_lock.lock().await;
                    if self.inner.shutdown.is_cancelled()
                        || cancel.is_cancelled()
                        || self.state().login_generation != login_gen
                    {
                        return;
                    }
                    let secrets = &self.inner.platform.secrets;
                    let persisted = async {
                        secrets
                            .put("agentchat/bearer-token", bearer_token.as_bytes())
                            .await
                            .map_err(|e| format!("save bearer token: {e}"))?;
                        if let Some(origin) = login_server.as_deref().and_then(canonical_origin) {
                            secrets
                                .put("agentchat/bearer-origin", origin.as_bytes())
                                .await
                                .map_err(|e| format!("save bearer origin: {e}"))?;
                        }
                        self.inner
                            .identity
                            .apply_enrollment_for_server(
                                secrets.as_ref(),
                                participant,
                                device.clone(),
                                &display_name,
                                login_server.as_deref(),
                            )
                            .await
                            .map_err(|e| format!("save enrollment: {e}"))?;
                        self.inner
                            .directory
                            .set_credentials(device, &bearer_token)
                            .await
                            .map_err(|e| format!("apply credentials: {e}"))?;
                        let _ = secrets.delete("agentchat/signed-out").await;
                        if let Some(url) = login_server
                            .as_deref()
                            .filter(|u| !u.trim().is_empty() && !u.contains("unconfigured.invalid"))
                        {
                            self.write_server_url_mirror(url);
                        }
                        Ok::<(), String>(())
                    }
                    .await;
                    match persisted {
                        Ok(()) => {
                            if bearer_token.len() >= agentchat_scanner::MIN_SECRET_LEN {
                                self.upsert_local_secrets(vec![crate::NamedSecret::new(
                                    "daemon:bearer_token",
                                    bearer_token.as_bytes().to_vec(),
                                )]);
                            }
                            self.publish_device_keys().await;
                            self.refresh_server_info().await;
                            self.inner
                                .views
                                .emit(&DomainEvent::SetupUpdated(SetupView::Ready {
                                    account: display_name,
                                    server: self.state().server_url.clone().unwrap_or_default(),
                                    device_fp: agentchat_crypto::safety_number(&self.public_keys()),
                                }));
                            self.bump();
                        }
                        Err(err) => {
                            tracing::error!(target: "agentchat::setup", %err, "enrollment persistence failed");
                            let _ = self.inner.directory.clear_credentials().await;
                            let _ = secrets.delete("agentchat/bearer-token").await;
                            let _ = secrets.delete("agentchat/bearer-origin").await;
                            self.inner.views.emit(&DomainEvent::SetupUpdated(
                                SetupView::EnterServer {
                                    default_url: self.state().server_url.clone(),
                                    error: Some(format!("Failed to save sign-in: {err}")),
                                },
                            ));
                        }
                    }
                    return;
                }
            }
        }
        // Polling deadline reached without approval: return setup to a retryable state.
        if !self.inner.shutdown.is_cancelled()
            && !cancel.is_cancelled()
            && self.state().login_generation == login_gen
        {
            self.inner
                .views
                .emit(&DomainEvent::SetupUpdated(SetupView::EnterServer {
                    default_url: self.state().server_url.clone(),
                    error: Some("Sign-in timed out. Please try again.".to_string()),
                }));
            self.bump();
        }
    }

    /// Unified account- and server-scope teardown called by BOTH `sign_out` and `set_server`
    /// (when `origin_changed` is true) so zero LAN peers, group rooms, pending server queues,
    /// dirty sync state, shares/redeems, or pending web setting banners ever leak across accounts
    /// or server origins (`T-22` / `CARBON-03`).
    pub(crate) async fn teardown_account_and_server_scope(&self) {
        let _ = self.inner.link.revoke_all_peers().await;
        self.clear_own_devices().await;
        self.clear_room_state_on_sign_out().await;
        self.clear_shares_and_redeems_on_teardown().await;
        let cleared_setting_ids: Vec<String> = {
            let mut st = self.state();
            st.dirty_session_modes.clear();
            st.pending_server_stops.clear();
            let ids: Vec<String> = st.settings.keys().cloned().collect();
            st.settings.clear();
            ids
        };
        {
            let _guard = self.inner.secrets_lock.lock().await;
            let _ = self
                .inner
                .platform
                .secrets
                .delete("agentchat/dirty-session-modes")
                .await;
            let _ = self
                .inner
                .platform
                .secrets
                .delete("agentchat/pending-server-stops")
                .await;
        }
        for request_id in cleared_setting_ids {
            self.inner
                .views
                .emit(&DomainEvent::SettingRequestResolved { request_id });
        }
    }

    /// `setup.sign_out`: complete sign-out teardown — cancels active login polls, clears
    /// in-memory `ServerClient` credentials and disconnects/resets the live relay session,
    /// deletes the persisted bearer token, and clears enrolled state before emitting `EnterServer`.
    pub async fn sign_out(&self, caller: &Caller) -> Result<(), EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "setup needs a local human".to_string(),
            ));
        }
        // 1. Cancel any active login poll and invalidate its generation BEFORE locking auth_lock.
        {
            let mut st = self.state();
            if let Some(tok) = st.login_poll_cancel.take() {
                tok.cancel();
            }
            st.login_generation = st.login_generation.wrapping_add(1);
            st.server_mailbox_ttl_s = None;
            st.server_info_generation = st.server_info_generation.wrapping_add(1);
        }
        self.clear_sync_caches();
        let _auth = self.inner.auth_lock.lock().await;
        // 2. Clear ServerClient in-memory bearer credentials and disconnect/reset live relay session.
        self.inner.directory.clear_credentials().await?;
        // 3. Delete persisted bearer token (propagate non-NotFound errors).
        match self
            .inner
            .platform
            .secrets
            .delete("agentchat/bearer-token")
            .await
        {
            Ok(()) | Err(PlatformError::NotFound(_)) => {}
            Err(e) => {
                return Err(EngineError::Unavailable(format!(
                    "delete bearer token: {e}"
                )));
            }
        }
        let _ = self
            .inner
            .platform
            .secrets
            .delete("agentchat/bearer-origin")
            .await;
        self.remove_local_secret("daemon:bearer_token");
        // 4. Unified account/server teardown: LAN peers, own devices, rooms, shares/redeems,
        //    dirty sync queues, and pending setting requests (`T-22`).
        self.teardown_account_and_server_scope().await;
        let _ = self
            .inner
            .platform
            .secrets
            .put("agentchat/signed-out", b"1")
            .await;
        self.remove_server_url_mirror();
        self.inner
            .identity
            .clear_enrollment(self.inner.platform.secrets.as_ref())
            .await
            .map_err(|e| EngineError::Unavailable(e.to_string()))?;
        // 5. Update connection state before emitting EnterServer.
        self.state().connection = Some(ConnectionState::Disconnected);
        self.inner.views.emit(&DomainEvent::ConnectionChanged {
            state: ConnectionState::Disconnected,
        });
        self.inner
            .views
            .emit(&DomainEvent::SetupUpdated(SetupView::EnterServer {
                default_url: self.state().server_url.clone(),
                error: None,
            }));
        self.bump();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_server_url_validation_blocks_loopback_prefix_bypasses() {
        assert_eq!(
            validate_server_url("https://chat.example.com/").unwrap(),
            ("https://chat.example.com".to_string(), false)
        );
        assert_eq!(
            validate_server_url("https://chat.example.com/team-a/").unwrap(),
            ("https://chat.example.com/team-a".to_string(), false)
        );
        assert_eq!(
            validate_server_url("http://localhost:8080").unwrap(),
            ("http://localhost:8080".to_string(), true)
        );
        assert_eq!(
            validate_server_url("http://127.0.0.1:8080").unwrap(),
            ("http://127.0.0.1:8080".to_string(), true)
        );
        assert_eq!(
            validate_server_url("http://[::1]:8080").unwrap(),
            ("http://[::1]:8080".to_string(), true)
        );
        for bad in [
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
            "http://127.0.0.2:8080",
            "http://[::1].evil.example",
            "http://localhost@evil.example",
            "https://user:pass@chat.example.com",
            "http://chat.example.com",
            "ftp://chat.example.com",
            "https://chat.example.com?foo=bar",
            "https://chat.example.com#frag",
            "https://chat.example.com/../etc",
            "https://chat.example.com\\evil",
            "https://chat.example.com:0",
            "",
        ] {
            assert!(
                validate_server_url(bad).is_err(),
                "expected URL `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn widen_mode_payload_accepts_both_to_and_mode() {
        let session = SharedSessionId::from_timestamp_and_random(1_700_000_000_000, [1; 10]);
        let with_to: WidenModePayload = serde_json::from_value(serde_json::json!({
            "session": session,
            "from": "ask_me_first",
            "to": "read_only_side_helper",
        }))
        .unwrap();
        assert_eq!(with_to.mode, AnsweringMode::ReadOnlySideHelper);

        let with_mode: WidenModePayload = serde_json::from_value(serde_json::json!({
            "session": session,
            "mode": "shared_context_only",
        }))
        .unwrap();
        assert_eq!(with_mode.mode, AnsweringMode::SharedContextOnly);
    }

    /// A first-time managed container: no terminal needed until someone has signed in.
    async fn fresh_container(tag: &str) -> Engine {
        use std::sync::Arc;
        let clock: Arc<dyn agentchat_ports::Clock> =
            Arc::new(agentchat_testkit::FakeClock::new(10_000));
        let entropy: Arc<dyn agentchat_ports::Entropy> =
            Arc::new(agentchat_testkit::SeededEntropy::new(78));
        let ids = crate::rng::IdGen::new(Arc::clone(&clock), Arc::clone(&entropy));
        let root = std::env::temp_dir().join(format!(
            "agentchat-settings-unit-{tag}-{}",
            std::process::id()
        ));
        let mut platform = agentchat_testkit::fake_daemon_platform(root);
        platform.caps.runtime_profile = agentchat_platform_api::RuntimeProfile::Grokbot;
        let identity = crate::identity::LocalIdentity::load_or_create(
            platform.secrets.as_ref(),
            &ids,
            "Grokbot",
        )
        .await
        .unwrap();
        let link = agentchat_testkit::SimNet::new()
            .attach(identity.me(), agentchat_ports::LinkKind::Relay);
        Engine::new(
            crate::DaemonParts {
                store: Arc::new(agentchat_testkit::InMemoryStore::new()),
                link: Arc::new(link),
                directory: Arc::new(agentchat_testkit::FakeDirectory::default()),
                endpoints: Arc::new(agentchat_testkit::FakeEndpoints::new(Vec::new())),
                answerers: Vec::new(),
                platform,
                clock,
                entropy,
            },
            crate::DaemonConfig::default(),
            identity,
        )
    }

    #[tokio::test]
    async fn a_sign_in_that_finishes_first_locks_out_unattended_setup() {
        let engine = fresh_container("race").await;
        let cli = Caller {
            kind: ClientKind::Cli,
            tty: false,
            endpoint: None,
            capabilities: std::collections::BTreeSet::new(),
        };
        engine.set_server(&cli, "https://chat.test").await.unwrap();

        // `poll_login` holds the lock while it saves the approved sign-in.
        let commit = engine.inner.auth_lock.lock().await;
        let waiting = tokio::spawn({
            let (engine, cli) = (engine.clone(), cli.clone());
            async move { engine.set_server(&cli, "https://elsewhere.test").await }
        });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let generation = engine.state().login_generation;
        let secrets = engine.inner.platform.secrets.as_ref();
        secrets
            .put("agentchat/bearer-token", b"token-0123456789")
            .await
            .unwrap();
        let me = engine.me();
        engine
            .inner
            .identity
            .apply_enrollment_for_server(
                secrets,
                me.participant,
                me.device,
                "Grokbot",
                Some("https://chat.test"),
            )
            .await
            .unwrap();
        drop(commit);

        let res = waiting.await.unwrap();
        assert!(matches!(res, Err(EngineError::Forbidden(_))), "{res:?}");
        assert!(engine.is_enrolled());
        assert!(
            secrets
                .get("agentchat/bearer-token")
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(engine.state().login_generation, generation);
        assert_eq!(
            engine.state().server_url.as_deref(),
            Some("https://chat.test")
        );
    }

    #[test]
    fn human_mode_label_formats_every_answering_mode_for_humans() {
        assert_eq!(human_mode_label(AnsweringMode::LiveReadOnly), "Auto-reply");
        assert_eq!(human_mode_label(AnsweringMode::AskMeFirst), "Ask me first");
        assert_eq!(
            human_mode_label(AnsweringMode::SharedContextOnly),
            "Shared files only"
        );
        assert_eq!(
            human_mode_label(AnsweringMode::ReadOnlySideHelper),
            "Silent side-helper"
        );
    }
}
