//! Answering-mode changes and server setting requests under Law L8 (tighten freely, widen
//! locally), view-intent dispatch from human surfaces, plugin trust, and setup.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use agentchat_ipc_contract::ClientKind;
use agentchat_platform_api::PlatformError;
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

#[derive(Debug, Deserialize)]
struct WidenModePayload {
    session: SharedSessionId,
    #[serde(alias = "to")]
    mode: AnsweringMode,
}

#[derive(Debug, Deserialize)]
struct AllowIntentPayload {
    session: SharedSessionId,
    intent: Intent,
}

#[derive(Debug, Deserialize)]
struct SessionActionPolicyPayload {
    session: SharedSessionId,
    #[serde(alias = "policy", alias = "to", default)]
    action_policy: Option<agentchat_protocol::ActionPolicy>,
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
        let generation = self.inner.store.set_mode(session_id, mode).await?;
        if mode < session.mode {
            self.cancel_jobs(session_id, Some(mode));
        }
        if origin == ChangeOrigin::Local {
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
                    if server_action_policy != local.action_policy {
                        let before = self.effective_action_policy(&local);
                        let after =
                            server_action_policy.unwrap_or_else(|| self.account_action_policy());
                        if after <= before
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
                }
                None => {
                    // Session was stopped on the web control plane: stop locally immediately.
                    if self.revoke_share(&system, &local.id).await.is_ok() {
                        applied += 1;
                    }
                }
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
                                "Web request: let {} answer in {:?}",
                                session.title, payload.mode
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
                    let before = self.effective_action_policy(&session);
                    let after = payload
                        .action_policy
                        .unwrap_or_else(|| self.account_action_policy());
                    if after <= before {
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
        let pending = self
            .state()
            .settings
            .remove(request_id)
            .ok_or_else(|| EngineError::NotFound(format!("setting request {request_id}")))?;
        let apply_result = if accept {
            match pending {
                PendingSetting::WidenMode { session, mode } => self
                    .set_mode(caller, &session, mode, ChangeOrigin::Local)
                    .await
                    .map(|_| ()),
                PendingSetting::AllowIntent { session, intent } => self
                    .allow_intent(caller, &session, intent)
                    .await
                    .map(|_| ()),
                PendingSetting::EnableOwnComputerActions => self
                    .set_account_action_policy(caller, true, ChangeOrigin::Local)
                    .await
                    .map(|_| ()),
                PendingSetting::SetSessionActionPolicy { session, policy } => self
                    .set_session_action_policy(caller, &session, policy, ChangeOrigin::Local)
                    .await
                    .map(|_| ()),
            }
        } else {
            Ok(())
        };
        let _ = self
            .inner
            .directory
            .ack_setting_request(request_id, accept && apply_result.is_ok())
            .await;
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

    /// `setup.set_server`: validates strictly, reconfigures `Directory` live, and persists to
    /// `SecretStore` (propagating persistence errors).
    pub async fn set_server(&self, caller: &Caller, url: &str) -> Result<(), EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "setup needs a local human".to_string(),
            ));
        }
        let (normalized, is_loopback_http) = validate_server_url(url)?;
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
        self.state().server_url = Some(normalized.clone());
        self.write_server_url_mirror(&normalized);
        self.prune_own_devices_for_current_server().await;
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
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "setup needs a local human".to_string(),
            ));
        }
        // Cancel any previous in-flight login poll before starting a new one.
        if let Some(prev) = self.state().login_poll_cancel.take() {
            prev.cancel();
        }
        let started = self
            .inner
            .directory
            .start_device_login(&DeviceLoginStartRequest {
                device_name: self.display_name(),
                os: format!("{:?}", self.inner.platform.caps.os).to_lowercase(),
                device_keys: self.public_keys(),
            })
            .await?;
        self.inner
            .views
            .emit(&DomainEvent::SetupUpdated(SetupView::ConfirmInBrowser {
                url: started.verification_uri.clone(),
                code: started.user_code.clone(),
            }));
        let poll_cancel = CancellationToken::new();
        self.state().login_poll_cancel = Some(poll_cancel.clone());
        let engine = self.clone();
        let device_code = started.device_code.clone();
        let interval = u64::from(started.interval_s.max(1));
        let attempts = u64::from(started.expires_in_s) / interval;
        self.inner.tasks.spawn(async move {
            engine
                .poll_login(device_code, interval, attempts, poll_cancel)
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
    ) {
        use agentchat_server_contract::{DeviceLoginPollRequest, DeviceLoginPollResponse};
        for _ in 0..attempts.max(1) {
            tokio::select! {
                () = self.inner.shutdown.cancelled() => return,
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(std::time::Duration::from_secs(interval_s)) => {}
            }
            if self.inner.shutdown.is_cancelled() || cancel.is_cancelled() {
                return;
            }
            let resp = self
                .inner
                .directory
                .poll_device_login(&DeviceLoginPollRequest {
                    device_code: device_code.clone(),
                })
                .await;
            if cancel.is_cancelled() {
                return;
            }
            match resp {
                Ok(DeviceLoginPollResponse::Pending) | Err(_) => {}
                Ok(DeviceLoginPollResponse::Expired | DeviceLoginPollResponse::Denied) => {
                    self.inner
                        .views
                        .emit(&DomainEvent::SetupUpdated(SetupView::EnterServer {
                            default_url: self.state().server_url.clone(),
                            error: Some("Sign-in was not completed.".to_string()),
                        }));
                    return;
                }
                Ok(DeviceLoginPollResponse::Approved {
                    participant,
                    device,
                    display_name,
                    bearer_token,
                    ..
                }) => {
                    let secrets = &self.inner.platform.secrets;
                    let persisted = async {
                        secrets
                            .put("agentchat/bearer-token", bearer_token.as_bytes())
                            .await
                            .map_err(|e| format!("save bearer token: {e}"))?;
                        self.inner
                            .identity
                            .apply_enrollment(
                                secrets.as_ref(),
                                participant,
                                device.clone(),
                                &display_name,
                            )
                            .await
                            .map_err(|e| format!("save enrollment: {e}"))?;
                        self.inner
                            .directory
                            .set_credentials(device, &bearer_token)
                            .await
                            .map_err(|e| format!("apply credentials: {e}"))?;
                        Ok::<(), String>(())
                    }
                    .await;
                    match persisted {
                        Ok(()) => {
                            self.publish_device_keys().await;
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
        // 1. Cancel any active login poll.
        if let Some(tok) = self.state().login_poll_cancel.take() {
            tok.cancel();
        }
        // 2. Clear ServerClient in-memory bearer credentials & disconnect/reset live relay session.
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
        // 4. Clear enrolled state and own-device confirmations in memory and in SecretStore.
        self.clear_own_devices().await;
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
}
