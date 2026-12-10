//! Dedicated IPC #2 wake client (`mcp.wait` / `mcp.ack`) and optional Claude Channel pump.
//!
//! Keeping long-lived `mcp.wait` calls on their own local IPC connection prevents blocking normal
//! request/response MCP tools (`ask`, `reply`, `inbox`, `status`, `find_peer`, `share_session`)
//! and guarantees that dropping a cancelled wait closes IPC #2 immediately, detaching the daemon's
//! `LiveListener` and releasing any un-acked inbox leases.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};
use std::sync::Arc;
use std::time::Duration;

use agentchat_ipc_contract::{AckParams, DeliveryId, ListenerKind, WaitParams, WaitResult};
use agentchat_policy::Limits;
use rmcp::model::{
    CustomNotification, ProgressNotificationParam, ProgressToken, ServerNotification,
};
use rmcp::service::{Peer, RoleServer};
use serde::Serialize;
use serde_json::json;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::daemon::{DaemonError, DaemonTarget, DedicatedConnection};

/// Spec backoff schedule on daemon disconnect/restart (milliseconds).
pub const DEFAULT_BACKOFF_MS: &[u64] = &[250, 500, 1_000, 2_000, 5_000];

/// Progress keepalive handle for backgrounded MCP tool calls (`--park background`).
#[derive(Clone)]
pub struct ProgressKeepalive {
    pub peer: Peer<RoleServer>,
    pub token: ProgressToken,
    pub message: String,
}

impl std::fmt::Debug for ProgressKeepalive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProgressKeepalive")
            .field("message", &self.message)
            .finish_non_exhaustive()
    }
}

/// Outcome of a completed `mcp.wait` round trip, retaining the exact IPC #2 connection so
/// `mcp.ack` runs on the same connection that holds the inbox lease.
pub struct WaitOutcome {
    pub result: WaitResult,
    conn: Option<DedicatedConnection>,
}

impl std::fmt::Debug for WaitOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WaitOutcome")
            .field("result", &self.result)
            .finish_non_exhaustive()
    }
}

impl WaitOutcome {
    /// Confirm delivery of a `WaitResult::Ready` on the exact IPC #2 connection that leased it.
    pub async fn ack(mut self, delivery: DeliveryId) {
        if let Some(mut conn) = self.conn.take()
            && let Err(e) = conn.call("mcp.ack", &AckParams { delivery }).await
        {
            tracing::debug!(error = %e, "mcp.ack failed on wake connection");
        }
    }
}

/// Error returned by [`WakeClient::wait_loop`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaitLoopError {
    Cancelled,
    Daemon(DaemonError),
}

/// Dedicated IPC #2 client for `mcp.wait` and `mcp.ack`.
#[derive(Clone)]
pub struct WakeClient {
    target: DaemonTarget,
    backoff_ms: &'static [u64],
    progress_interval_s: u32,
}

impl std::fmt::Debug for WakeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WakeClient")
            .field("target", &self.target)
            .field("progress_interval_s", &self.progress_interval_s)
            .finish_non_exhaustive()
    }
}

fn jittered_delay(base_ms: u64, attempt: usize) -> Duration {
    if base_ms <= 4 {
        return Duration::from_millis(base_ms);
    }
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_usize(attempt);
    let jitter_span = (base_ms / 4).max(1);
    let jitter = hasher.finish() % jitter_span;
    Duration::from_millis(base_ms.saturating_add(jitter))
}

fn parse_wait_result(mut val: serde_json::Value) -> Result<WaitResult, serde_json::Error> {
    match serde_json::from_value::<WaitResult>(val.clone()) {
        Ok(res) => Ok(res),
        Err(_) => {
            if let Some(notices) = val
                .get_mut("notices")
                .and_then(serde_json::Value::as_array_mut)
            {
                for notice in notices {
                    if let Some(obj) = notice.as_object_mut()
                        && let Some(kind) = obj.get("kind").cloned()
                        && serde_json::from_value::<agentchat_policy::DoorbellKind>(kind).is_err()
                    {
                        obj.insert("kind".to_string(), json!("note_available"));
                    }
                }
            }
            serde_json::from_value(val)
        }
    }
}

fn enum_name<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(ToString::to_string))
        .unwrap_or_default()
}

impl WakeClient {
    #[must_use]
    pub fn new(target: DaemonTarget) -> Self {
        Self {
            target,
            backoff_ms: DEFAULT_BACKOFF_MS,
            progress_interval_s: Limits::default().park_progress_interval_s,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_backoff_ms(mut self, backoff_ms: &'static [u64]) -> Self {
        self.backoff_ms = backoff_ms;
        self
    }

    async fn sleep_backoff(&self, attempt: usize, cancel: &CancellationToken) -> bool {
        let idx = attempt.min(self.backoff_ms.len().saturating_sub(1));
        let base = self.backoff_ms.get(idx).copied().unwrap_or(250);
        let delay = jittered_delay(base, attempt);
        tokio::select! {
            () = cancel.cancelled() => false,
            () = tokio::time::sleep(delay) => true,
        }
    }

    async fn wait_once(
        conn: &mut DedicatedConnection,
        params: &WaitParams,
        cancel: &CancellationToken,
        progress: Option<&ProgressKeepalive>,
        progress_interval_s: u32,
    ) -> Result<WaitResult, WaitLoopError> {
        let wait_fut = conn.call("mcp.wait", params);
        tokio::pin!(wait_fut);

        if let Some(keepalive) = progress {
            let period = Duration::from_secs(u64::from(progress_interval_s.max(1)));
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate tick at t = 0.
            let _ = ticker.tick().await;
            let mut count: u32 = 0;
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(WaitLoopError::Cancelled);
                    }
                    res = &mut wait_fut => {
                        let val = res.map_err(WaitLoopError::Daemon)?;
                        let parsed: WaitResult = serde_json::from_value(val)
                            .map_err(|e| WaitLoopError::Daemon(DaemonError::Protocol(e.to_string())))?;
                        return Ok(parsed);
                    }
                    _ = ticker.tick() => {
                        count = count.saturating_add(1);
                        let param = ProgressNotificationParam::new(
                            keepalive.token.clone(),
                            f64::from(count),
                        )
                        .with_message(keepalive.message.clone());
                        if let Err(e) = keepalive.peer.notify_progress(param).await {
                            tracing::debug!(error = %e, "failed to send MCP progress keepalive");
                        }
                    }
                }
            }
        }

        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(WaitLoopError::Cancelled),
            res = &mut wait_fut => {
                let val = res.map_err(WaitLoopError::Daemon)?;
                parse_wait_result(val)
                    .map_err(|e| WaitLoopError::Daemon(DaemonError::Protocol(e.to_string())))
            }
        }
    }

    /// Runs `mcp.wait` on a dedicated IPC #2 connection, transparently reconnecting with jittered
    /// exponential backoff if `agentchatd` restarts mid-wait.
    ///
    /// # Errors
    /// - [`WaitLoopError::Cancelled`] when `cancel` is triggered (connection is dropped immediately
    ///   without acking).
    /// - [`WaitLoopError::Daemon`] on non-retryable daemon errors (`Unsupported` / `Rejected`).
    pub async fn wait_loop(
        &self,
        params: WaitParams,
        cancel: CancellationToken,
        progress: Option<ProgressKeepalive>,
    ) -> Result<WaitOutcome, WaitLoopError> {
        let mut attempt: usize = 0;
        loop {
            if cancel.is_cancelled() {
                return Err(WaitLoopError::Cancelled);
            }
            let open_res = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(WaitLoopError::Cancelled),
                res = DedicatedConnection::open(&self.target) => res,
            };
            let mut conn = match open_res {
                Ok(c) => {
                    attempt = 0;
                    c
                }
                Err(err @ (DaemonError::Unsupported(_) | DaemonError::Rejected { .. })) => {
                    return Err(WaitLoopError::Daemon(err));
                }
                Err(e) => {
                    tracing::debug!(attempt, error = %e, "wake IPC #2 connect failed; backing off");
                    if !self.sleep_backoff(attempt, &cancel).await {
                        return Err(WaitLoopError::Cancelled);
                    }
                    attempt = attempt.saturating_add(1);
                    continue;
                }
            };

            match Self::wait_once(
                &mut conn,
                &params,
                &cancel,
                progress.as_ref(),
                self.progress_interval_s,
            )
            .await
            {
                Ok(result) => {
                    return Ok(WaitOutcome {
                        result,
                        conn: Some(conn),
                    });
                }
                Err(WaitLoopError::Cancelled) => {
                    drop(conn);
                    return Err(WaitLoopError::Cancelled);
                }
                Err(WaitLoopError::Daemon(
                    err @ (DaemonError::Unsupported(_)
                    | DaemonError::Rejected { .. }
                    | DaemonError::Protocol(_)),
                )) => {
                    return Err(WaitLoopError::Daemon(err));
                }
                Err(WaitLoopError::Daemon(e)) => {
                    drop(conn);
                    tracing::debug!(attempt, error = %e, "wake IPC #2 dropped mid-wait; reconnecting");
                    if !self.sleep_backoff(attempt, &cancel).await {
                        return Err(WaitLoopError::Cancelled);
                    }
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }
}

/// Optional opt-in Claude Code Channel pump (`--claude-channel`).
///
/// Law L6: forwards ONLY daemon-authored `WakeNotice` doorbells (`notice.text == Doorbell::render()`)
/// and ticket/kind metadata — NEVER peer-authored message bodies or `items`.
pub fn spawn_channel_pump(
    wake: WakeClient,
    peer: Peer<RoleServer>,
    activity_notify: Arc<Notify>,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let max_wait_s = Limits::default().listen_max_s;
        let idle_poll = Duration::from_secs(2);
        let mut conn: Option<DedicatedConnection> = None;
        let mut attempt: usize = 0;

        loop {
            if cancel.is_cancelled() {
                break;
            }
            if conn.is_none() {
                let open_res = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = DedicatedConnection::open(&wake.target) => res,
                };
                match open_res {
                    Ok(c) => {
                        attempt = 0;
                        conn = Some(c);
                    }
                    Err(DaemonError::Unsupported(m)) => {
                        tracing::warn!(%m, "daemon does not support mcp.wait; stopping claude channel pump");
                        break;
                    }
                    Err(e) => {
                        tracing::debug!(attempt, error = %e, "claude channel IPC #2 connect failed");
                        if !wake.sleep_backoff(attempt, &cancel).await {
                            break;
                        }
                        attempt = attempt.saturating_add(1);
                        continue;
                    }
                }
            }

            let params = WaitParams {
                ticket: None,
                kind: ListenerKind::Channel,
                max_wait_s,
                include_notes: false,
            };
            let Some(c) = conn.as_mut() else { continue };
            let res =
                WakeClient::wait_once(c, &params, &cancel, None, wake.progress_interval_s).await;
            match res {
                Ok(WaitResult::Ready {
                    delivery, notices, ..
                }) => {
                    let mut send_ok = true;
                    for notice in notices {
                        let notif =
                            ServerNotification::CustomNotification(CustomNotification::new(
                                "notifications/claude/channel",
                                Some(json!({
                                    "content": notice.text,
                                    "meta": {
                                        "ticket": notice.ticket.as_str(),
                                        "kind": enum_name(&notice.kind),
                                    }
                                })),
                            ));
                        if let Err(e) = peer.send_notification(notif).await {
                            tracing::debug!(error = %e, "claude channel peer notification failed; stopping pump");
                            send_ok = false;
                            break;
                        }
                    }
                    if !send_ok {
                        break;
                    }
                    if let Err(e) = c.call("mcp.ack", &AckParams { delivery }).await {
                        tracing::debug!(error = %e, "claude channel mcp.ack failed");
                        conn = None;
                    }
                }
                Ok(WaitResult::Timeout) => {}
                Ok(WaitResult::Idle | WaitResult::Busy { .. } | WaitResult::Superseded) => {
                    let notified = activity_notify.notified();
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => break,
                        () = notified => {}
                        () = tokio::time::sleep(idle_poll) => {}
                    }
                }
                Err(WaitLoopError::Cancelled) => break,
                Err(WaitLoopError::Daemon(DaemonError::Unsupported(m))) => {
                    tracing::warn!(%m, "daemon does not support mcp.wait; stopping claude channel pump");
                    break;
                }
                Err(WaitLoopError::Daemon(DaemonError::Rejected { code, message })) => {
                    tracing::debug!(code, %message, "claude channel mcp.wait rejected; backing off");
                    if !wake.sleep_backoff(attempt, &cancel).await {
                        break;
                    }
                    attempt = attempt.saturating_add(1);
                }
                Err(WaitLoopError::Daemon(e)) => {
                    tracing::debug!(attempt, error = %e, "claude channel IPC #2 dropped; reconnecting");
                    conn = None;
                    if !wake.sleep_backoff(attempt, &cancel).await {
                        break;
                    }
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use agentchat_ipc_contract::WaitResult;
    use agentchat_policy::DoorbellKind;
    use serde_json::json;

    use super::parse_wait_result;

    #[test]
    fn unknown_future_doorbell_kind_falls_back_to_note_available() {
        let raw = json!({
            "outcome": "ready",
            "delivery": "dlv_01M9GN5W27RNDNE43DV95STY6P",
            "notices": [{
                "kind": "future_notice_v99",
                "ticket": "tk_01M9GN5W27RNDNE43DV95STY6P",
                "text": "[agent-chat] Peer closed the session."
            }],
            "items": [],
            "has_active_interest": false
        });
        let parsed = parse_wait_result(raw).expect("unknown doorbell kind must decode cleanly");
        match parsed {
            WaitResult::Ready {
                notices,
                has_active_interest,
                ..
            } => {
                assert!(!has_active_interest);
                assert_eq!(notices.len(), 1);
                assert_eq!(notices[0].kind, DoorbellKind::NoteAvailable);
                assert!(notices[0].text.contains("closed the session"));
            }
            other => panic!("expected Ready, got {other:?}"),
        }
    }
}
