//! Answering-mode changes and server setting requests under Law L8 (tighten freely, widen
//! locally), view-intent dispatch from human surfaces, plugin trust, and setup.

use agentchat_ipc_contract::ClientKind;
use agentchat_protocol::{AnsweringMode, Intent, SharedSessionId};
use agentchat_server_contract::{
    DeviceLoginStartRequest, DeviceLoginStartResponse, SettingRequestKind, SettingRequestStatus,
};
use agentchat_viewmodel::{DomainEvent, SetupView, ViewIntent};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::engine::{Caller, ChangeOrigin, Engine, EngineError, PendingSetting};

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
    mode: AnsweringMode,
}

#[derive(Debug, Deserialize)]
struct AllowIntentPayload {
    session: SharedSessionId,
    intent: Intent,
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
        if widening {
            let access = self.repo_access(&session);
            if let Some(policy) = access.policy {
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
        }
        let generation = self.inner.store.set_mode(session_id, mode).await?;
        if mode < session.mode {
            self.cancel_jobs(session_id, Some(mode));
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
        let grants = self
            .state()
            .session_grants
            .get(session_id)
            .cloned()
            .unwrap_or_default();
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

    /// Pulls pending web setting requests: tightening applies immediately; widening becomes a
    /// local confirmation banner and is NOT applied until a human clicks.
    pub async fn sync_setting_requests(&self) -> Result<usize, EngineError> {
        let requests = self.inner.directory.fetch_setting_requests().await?;
        let mut handled = 0;
        for req in requests {
            if req.status != SettingRequestStatus::Pending || req.device != self.me().device {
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
            ViewIntent::Open { screen } => serde_json::to_value(self.inner.views.snapshot(screen))
                .map_err(|e| EngineError::Internal(e.to_string())),
            ViewIntent::OpenWeb { path } => {
                let base = self.state().server_url.clone().unwrap_or_default();
                Ok(serde_json::json!({ "url": format!("{}{}", base.trim_end_matches('/'), path) }))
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

    /// `setup.set_server`.
    pub async fn set_server(&self, caller: &Caller, url: &str) -> Result<(), EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "setup needs a local human".to_string(),
            ));
        }
        let parsed = url.trim();
        if !(parsed.starts_with("https://")
            || parsed.starts_with("http://127.0.0.1")
            || parsed.starts_with("http://localhost"))
        {
            return Err(EngineError::Invalid(
                "server URL must use https".to_string(),
            ));
        }
        self.state().server_url = Some(parsed.trim_end_matches('/').to_string());
        let _ = self
            .inner
            .platform
            .secrets
            .put("agentchat/server-url", parsed.as_bytes())
            .await;
        self.inner
            .views
            .emit(&DomainEvent::SetupUpdated(SetupView::EnterServer {
                default_url: Some(parsed.to_string()),
                error: None,
            }));
        Ok(())
    }

    /// `setup.start_login`: RFC 8628 device login; polls in the background and persists the
    /// approved enrollment + bearer token in the `SecretStore`.
    pub async fn start_login(
        &self,
        caller: &Caller,
    ) -> Result<DeviceLoginStartResponse, EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "setup needs a local human".to_string(),
            ));
        }
        let started = self
            .inner
            .directory
            .start_device_login(&DeviceLoginStartRequest {
                device_name: self.inner.identity.display_name.clone(),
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
        let engine = self.clone();
        let device_code = started.device_code.clone();
        let interval = u64::from(started.interval_s.max(1));
        let attempts = u64::from(started.expires_in_s) / interval;
        self.inner.tasks.spawn(async move {
            engine.poll_login(device_code, interval, attempts).await;
        });
        Ok(started)
    }

    async fn poll_login(&self, device_code: String, interval_s: u64, attempts: u64) {
        use agentchat_server_contract::{DeviceLoginPollRequest, DeviceLoginPollResponse};
        for _ in 0..attempts.max(1) {
            if self.inner.shutdown.is_cancelled() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_secs(interval_s)).await;
            let resp = self
                .inner
                .directory
                .poll_device_login(&DeviceLoginPollRequest {
                    device_code: device_code.clone(),
                })
                .await;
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
                    let _ = secrets
                        .put("agentchat/bearer-token", bearer_token.as_bytes())
                        .await;
                    let _ = crate::identity::LocalIdentity::persist_enrollment(
                        secrets.as_ref(),
                        participant,
                        device,
                        &display_name,
                    )
                    .await;
                    self.inner
                        .views
                        .emit(&DomainEvent::SetupUpdated(SetupView::Ready {
                            account: display_name,
                            server: self.state().server_url.clone().unwrap_or_default(),
                            device_fp: agentchat_crypto::safety_number(&self.public_keys()),
                        }));
                    return;
                }
            }
        }
    }

    /// `setup.sign_out`: forgets the bearer token (keys stay; re-login re-binds the device).
    pub async fn sign_out(&self, caller: &Caller) -> Result<(), EngineError> {
        if !caller.is_local_human() {
            return Err(EngineError::Forbidden(
                "setup needs a local human".to_string(),
            ));
        }
        let _ = self
            .inner
            .platform
            .secrets
            .delete("agentchat/bearer-token")
            .await;
        self.inner
            .views
            .emit(&DomainEvent::SetupUpdated(SetupView::EnterServer {
                default_url: self.state().server_url.clone(),
                error: None,
            }));
        Ok(())
    }
}
