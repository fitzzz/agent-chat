//! Dedicated IPC #2 wake client (`mcp.wait` / `mcp.ack`) and optional Claude Channel pump.
//!
//! Keeping long-lived `mcp.wait` calls on their own local IPC connection prevents blocking normal
//! request/response MCP tools (`ask`, `reply`, `inbox`, `status`, `find_peer`, `share_session`)
//! and guarantees that dropping a cancelled wait closes IPC #2 immediately, detaching the daemon's
//! `LiveListener` and releasing any un-acked inbox leases.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use agentchat_ipc_contract::{
    AckParams, DaemonBuildInfo, DeliveryId, ListenerKind, WaitParams, WaitResult,
};
use agentchat_policy::Limits;
use rmcp::model::{
    CustomNotification, ProgressNotificationParam, ProgressToken, ServerNotification,
};
use rmcp::service::{Peer, RoleServer};
use serde::Serialize;
use serde_json::json;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::daemon::{
    ACK_TIMEOUT, CONNECT_TIMEOUT, DAEMON_RESTARTING_CODE, DaemonError, DaemonTarget,
    DedicatedConnection,
};

/// Spec backoff schedule on daemon disconnect/restart (milliseconds).
pub const DEFAULT_BACKOFF_MS: &[u64] = &[250, 500, 1_000, 2_000, 5_000];

/// Maximum duration to keep retrying `-32000` cookie rejection during a single reconnect episode
/// (`COOKIE_GRACE_S = 10 s` + margin) before surfacing a permanent auth failure (`fable-15`).
const DEFAULT_COOKIE_RETRY_BUDGET: Duration = Duration::from_secs(15);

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
    /// Raw JSON `"ticket"` object returned alongside `WaitResult::Ready` so additive group
    /// reply metadata (`room`/`room_title`, `to`, `participants`) survives typed decoding.
    pub raw_ticket: Option<serde_json::Value>,
    /// Raw JSON `"items"` array returned alongside `WaitResult::Ready` so additive per-item
    /// metadata (`private`, ICR ROOM-PRIVATE-001) survives typed decoding.
    pub raw_items: Option<serde_json::Value>,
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
            && let Err(e) = conn
                .call_with_timeout("mcp.ack", &AckParams { delivery }, ACK_TIMEOUT)
                .await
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
    daemon_build: Option<Arc<StdMutex<Option<DaemonBuildInfo>>>>,
    boot_notify: Option<Arc<Notify>>,
    backoff_ms: &'static [u64],
    progress_interval_s: u32,
    cookie_retry_budget: Duration,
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

/// Typed `mcp.wait` result plus the raw JSON parts whose additive fields typed decoding drops.
struct DecodedWait {
    result: WaitResult,
    raw_ticket: Option<serde_json::Value>,
    raw_items: Option<serde_json::Value>,
}

fn decode_wait(val: serde_json::Value) -> Result<DecodedWait, WaitLoopError> {
    let raw_ticket = val.get("ticket").filter(|v| !v.is_null()).cloned();
    let raw_items = val.get("items").filter(|v| v.is_array()).cloned();
    let result = parse_wait_result(val)
        .map_err(|e| WaitLoopError::Daemon(DaemonError::Protocol(e.to_string())))?;
    Ok(DecodedWait {
        result,
        raw_ticket,
        raw_items,
    })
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
            daemon_build: None,
            boot_notify: None,
            backoff_ms: DEFAULT_BACKOFF_MS,
            progress_interval_s: Limits::default().park_progress_interval_s,
            cookie_retry_budget: DEFAULT_COOKIE_RETRY_BUDGET,
        }
    }

    /// Attaches a shared `DaemonBuildInfo` sink + notify handle so IPC #2 reconnects also drive
    /// daemon-authoritative guidance catalog refresh (`astra-29`).
    #[must_use]
    pub fn with_build_observer(
        mut self,
        daemon_build: Arc<StdMutex<Option<DaemonBuildInfo>>>,
        boot_notify: Arc<Notify>,
    ) -> Self {
        self.daemon_build = Some(daemon_build);
        self.boot_notify = Some(boot_notify);
        self
    }

    /// Returns a cloned [`WakeClient`] pinned to an immutable per-call target with the given
    /// optional Codex runtime thread hint applied.
    #[must_use]
    pub fn for_codex_session(&self, codex_session_id: Option<&str>) -> Self {
        Self {
            target: self.target.with_codex_session_hint(codex_session_id),
            daemon_build: self.daemon_build.clone(),
            boot_notify: self.boot_notify.clone(),
            backoff_ms: self.backoff_ms,
            progress_interval_s: self.progress_interval_s,
            cookie_retry_budget: self.cookie_retry_budget,
        }
    }

    fn observe_daemon_build(&self, build: Option<DaemonBuildInfo>) {
        let changed = if let Some(slot) = &self.daemon_build {
            let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
            let old_key = guard
                .as_ref()
                .map(|b| (b.boot_id.clone(), b.guidance_rev.clone()));
            let new_key = build
                .as_ref()
                .map(|b| (b.boot_id.clone(), b.guidance_rev.clone()));
            *guard = build;
            old_key != new_key
        } else {
            false
        };
        if changed && let Some(notify) = &self.boot_notify {
            notify.notify_one();
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_backoff_ms(mut self, backoff_ms: &'static [u64]) -> Self {
        self.backoff_ms = backoff_ms;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_cookie_retry_budget(mut self, budget: Duration) -> Self {
        self.cookie_retry_budget = budget;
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

    async fn sleep_backoff_until(
        &self,
        attempt: usize,
        cancel: &CancellationToken,
        deadline: tokio::time::Instant,
    ) -> SleepBackoffOutcome {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return SleepBackoffOutcome::DeadlineElapsed;
        }
        let idx = attempt.min(self.backoff_ms.len().saturating_sub(1));
        let base = self.backoff_ms.get(idx).copied().unwrap_or(250);
        let delay = jittered_delay(base, attempt);
        let remaining = deadline.saturating_duration_since(now);
        if delay >= remaining {
            tokio::select! {
                () = cancel.cancelled() => SleepBackoffOutcome::Cancelled,
                () = tokio::time::sleep_until(deadline) => SleepBackoffOutcome::DeadlineElapsed,
            }
        } else {
            tokio::select! {
                () = cancel.cancelled() => SleepBackoffOutcome::Cancelled,
                () = tokio::time::sleep(delay) => SleepBackoffOutcome::Ready,
            }
        }
    }

    async fn wait_once(
        conn: &mut DedicatedConnection,
        params: &WaitParams,
        cancel: &CancellationToken,
        progress: Option<&ProgressKeepalive>,
        progress_interval_s: u32,
    ) -> Result<DecodedWait, WaitLoopError> {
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
                        return decode_wait(val);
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
                decode_wait(val)
            }
        }
    }

    /// Runs `mcp.wait` on a dedicated IPC #2 connection, transparently reconnecting with jittered
    /// exponential backoff if `agentchatd` restarts mid-wait, bounded by one overall monotonic
    /// deadline derived from `params.max_wait_s`.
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
        let total_window = Duration::from_secs(u64::from(params.max_wait_s.max(1)));
        let deadline = tokio::time::Instant::now() + total_window;
        let mut expected_endpoint: Option<String> = None;
        let mut attempt: usize = 0;
        let mut first_cookie_reject: Option<tokio::time::Instant> = None;
        loop {
            if cancel.is_cancelled() {
                return Err(WaitLoopError::Cancelled);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(WaitOutcome {
                    result: WaitResult::Timeout,
                    raw_ticket: None,
                    raw_items: None,
                    conn: None,
                });
            }
            let open_timeout = remaining.min(CONNECT_TIMEOUT);
            let open_res = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(WaitLoopError::Cancelled),
                res = DedicatedConnection::open_with_timeout(&self.target, open_timeout) => res,
            };
            let mut conn = match open_res {
                Ok(c) => {
                    attempt = 0;
                    first_cookie_reject = None;
                    self.observe_daemon_build(c.daemon_build().cloned());
                    c
                }
                Err(DaemonError::Rejected {
                    code: -32000,
                    message,
                }) => {
                    let now = tokio::time::Instant::now();
                    let started = *first_cookie_reject.get_or_insert(now);
                    if now.saturating_duration_since(started) >= self.cookie_retry_budget {
                        return Err(WaitLoopError::Daemon(DaemonError::Rejected {
                            code: -32000,
                            message: format!(
                                "{message} (cookie path: {})",
                                self.target.cookie_path.display()
                            ),
                        }));
                    }
                    tracing::debug!(attempt, %message, "wake IPC #2 hit transient -32000 cookie race; backing off");
                    let cookie_deadline = deadline.min(started + self.cookie_retry_budget);
                    match self
                        .sleep_backoff_until(attempt, &cancel, cookie_deadline)
                        .await
                    {
                        SleepBackoffOutcome::Ready => {
                            attempt = attempt.saturating_add(1);
                            continue;
                        }
                        SleepBackoffOutcome::Cancelled => return Err(WaitLoopError::Cancelled),
                        SleepBackoffOutcome::DeadlineElapsed => {
                            if tokio::time::Instant::now() >= deadline {
                                return Ok(WaitOutcome {
                                    result: WaitResult::Timeout,
                                    raw_ticket: None,
                                    raw_items: None,
                                    conn: None,
                                });
                            }
                            return Err(WaitLoopError::Daemon(DaemonError::Rejected {
                                code: -32000,
                                message: format!(
                                    "{message} (cookie path: {})",
                                    self.target.cookie_path.display()
                                ),
                            }));
                        }
                    }
                }
                Err(err @ (DaemonError::Unsupported(_) | DaemonError::Rejected { .. })) => {
                    return Err(WaitLoopError::Daemon(err));
                }
                Err(e) => {
                    tracing::debug!(attempt, error = %e, "wake IPC #2 connect failed; backing off");
                    match self.sleep_backoff_until(attempt, &cancel, deadline).await {
                        SleepBackoffOutcome::Ready => {
                            attempt = attempt.saturating_add(1);
                            continue;
                        }
                        SleepBackoffOutcome::Cancelled => return Err(WaitLoopError::Cancelled),
                        SleepBackoffOutcome::DeadlineElapsed => {
                            return Ok(WaitOutcome {
                                result: WaitResult::Timeout,
                                raw_ticket: None,
                                raw_items: None,
                                conn: None,
                            });
                        }
                    }
                }
            };

            let Some(bound) = conn.bound_endpoint().map(ToString::to_string) else {
                return Err(WaitLoopError::Daemon(DaemonError::Rejected {
                    code: -32001,
                    message: "wake connection is not bound to an active agent endpoint".into(),
                }));
            };
            if let Some(expected) = &expected_endpoint {
                if expected != &bound {
                    return Err(WaitLoopError::Daemon(DaemonError::Rejected {
                        code: -32001,
                        message: format!(
                            "wake reconnect bound to a different endpoint ({bound} != {expected})"
                        ),
                    }));
                }
            } else {
                expected_endpoint = Some(bound);
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(WaitOutcome {
                    result: WaitResult::Timeout,
                    raw_ticket: None,
                    raw_items: None,
                    conn: None,
                });
            }
            let mut attempt_params = params.clone();
            let rem_secs = remaining
                .as_secs()
                .saturating_add(u64::from(remaining.subsec_nanos() > 0));
            attempt_params.max_wait_s = u32::try_from(rem_secs)
                .unwrap_or(u32::MAX)
                .clamp(1, params.max_wait_s.max(1));

            let wait_res = tokio::select! {
                biased;
                () = cancel.cancelled() => Err(WaitLoopError::Cancelled),
                () = tokio::time::sleep_until(deadline) => Ok(DecodedWait {
                    result: WaitResult::Timeout,
                    raw_ticket: None,
                    raw_items: None,
                }),
                res = Self::wait_once(
                    &mut conn,
                    &attempt_params,
                    &cancel,
                    progress.as_ref(),
                    self.progress_interval_s,
                ) => res,
            };

            match wait_res {
                Ok(DecodedWait {
                    result: WaitResult::Timeout,
                    ..
                }) => {
                    return Ok(WaitOutcome {
                        result: WaitResult::Timeout,
                        raw_ticket: None,
                        raw_items: None,
                        conn: None,
                    });
                }
                Ok(DecodedWait {
                    result,
                    raw_ticket,
                    raw_items,
                }) => {
                    return Ok(WaitOutcome {
                        result,
                        raw_ticket,
                        raw_items,
                        conn: Some(conn),
                    });
                }
                Err(WaitLoopError::Cancelled) => {
                    drop(conn);
                    return Err(WaitLoopError::Cancelled);
                }
                Err(WaitLoopError::Daemon(DaemonError::Rejected {
                    code: DAEMON_RESTARTING_CODE,
                    message,
                })) => {
                    drop(conn);
                    tracing::debug!(attempt, %message, "wake IPC #2 rejected pre-dispatch during restart drain (-32050); reconnecting");
                    match self.sleep_backoff_until(attempt, &cancel, deadline).await {
                        SleepBackoffOutcome::Ready => {
                            attempt = attempt.saturating_add(1);
                        }
                        SleepBackoffOutcome::Cancelled => return Err(WaitLoopError::Cancelled),
                        SleepBackoffOutcome::DeadlineElapsed => {
                            return Ok(WaitOutcome {
                                result: WaitResult::Timeout,
                                raw_ticket: None,
                                raw_items: None,
                                conn: None,
                            });
                        }
                    }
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
                    match self.sleep_backoff_until(attempt, &cancel, deadline).await {
                        SleepBackoffOutcome::Ready => {
                            attempt = attempt.saturating_add(1);
                        }
                        SleepBackoffOutcome::Cancelled => return Err(WaitLoopError::Cancelled),
                        SleepBackoffOutcome::DeadlineElapsed => {
                            return Ok(WaitOutcome {
                                result: WaitResult::Timeout,
                                raw_ticket: None,
                                raw_items: None,
                                conn: None,
                            });
                        }
                    }
                }
            }
        }
    }
}

enum SleepBackoffOutcome {
    Ready,
    Cancelled,
    DeadlineElapsed,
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
                        if c.bound_endpoint().is_none() {
                            tracing::debug!(
                                attempt,
                                "claude channel IPC #2 handshake returned unbound endpoint; retrying"
                            );
                            drop(c);
                            if !wake.sleep_backoff(attempt, &cancel).await {
                                break;
                            }
                            attempt = attempt.saturating_add(1);
                            continue;
                        }
                        attempt = 0;
                        wake.observe_daemon_build(c.daemon_build().cloned());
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
                Ok(DecodedWait {
                    result:
                        WaitResult::Ready {
                            delivery, notices, ..
                        },
                    ..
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
                    if let Err(e) = c
                        .call_with_timeout("mcp.ack", &AckParams { delivery }, ACK_TIMEOUT)
                        .await
                    {
                        tracing::debug!(error = %e, "claude channel mcp.ack failed");
                        conn = None;
                    }
                }
                Ok(DecodedWait {
                    result: WaitResult::Timeout,
                    ..
                }) => {}
                Ok(DecodedWait {
                    result: WaitResult::Idle | WaitResult::Busy { .. } | WaitResult::Superseded,
                    ..
                }) => {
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
                    if code == -32001 || code == DAEMON_RESTARTING_CODE {
                        conn = None;
                    }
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
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use agentchat_ipc_contract::{ListenerKind, ShimContext, WaitParams, WaitResult};
    use agentchat_platform_api::LocalIpc as _;
    use agentchat_platform_portable::PortableIpc;
    use agentchat_policy::DoorbellKind;
    use serde_json::json;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio_util::sync::CancellationToken;

    use super::{WaitLoopError, WakeClient, parse_wait_result};
    use crate::daemon::{CODEX_SESSION_MARKER, DaemonError, DaemonTarget};

    fn temp_target(label: &str) -> (std::path::PathBuf, DaemonTarget) {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentchat-mcp-wake-{label}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let endpoint = dir.join("d.sock").to_string_lossy().into_owned();
        let cookie_path = dir.join("ipc.cookie");
        std::fs::write(&cookie_path, "aa".repeat(32)).unwrap();
        let target = DaemonTarget {
            ipc: Arc::new(PortableIpc),
            endpoint,
            endpoint_file: None,
            cookie_path,
            shim: ShimContext::default(),
        };
        (dir, target)
    }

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

    #[tokio::test]
    async fn wait_loop_respects_overall_deadline_when_daemon_unavailable_or_dropping() {
        let (dir, target) = temp_target("deadline-down");
        // Missing socket: wait_loop must return Timeout at the overall deadline, not retry forever.
        let wake = WakeClient::new(target.clone()).with_backoff_ms(&[20]);
        let params = WaitParams {
            ticket: None,
            kind: ListenerKind::ToolResult,
            max_wait_s: 1,
            include_notes: false,
        };
        let started = tokio::time::Instant::now();
        let outcome = wake
            .wait_loop(params.clone(), CancellationToken::new(), None)
            .await
            .unwrap();
        assert!(matches!(outcome.result, WaitResult::Timeout));
        assert!(started.elapsed() < Duration::from_secs(3));

        // Repeated hello + immediate drop must also honor overall deadline and reject endpoint change.
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let server = tokio::spawn(async move {
            let mut n = 0usize;
            while let Ok(conn) = listener.accept().await {
                n += 1;
                let (r, mut w) = tokio::io::split(conn.stream);
                let mut lines = BufReader::new(r).lines();
                let Some(hello_raw) = lines.next_line().await.ok().flatten() else {
                    continue;
                };
                let hello: serde_json::Value = serde_json::from_str(&hello_raw).unwrap();
                let ep = if n == 1 { "ep_a" } else { "ep_b" };
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": hello["id"],
                    "result": { "ipc_version": 1, "view_contract": 1, "bound_endpoint": ep }
                });
                let _ = w.write_all(format!("{resp}\n").as_bytes()).await;
                let _ = w.flush().await;
                // Read mcp.wait then drop to force reconnect on connection 1.
                let _ = lines.next_line().await;
                if n >= 2 {
                    break;
                }
            }
        });
        let err = wake
            .wait_loop(params, CancellationToken::new(), None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, WaitLoopError::Daemon(DaemonError::Rejected { .. })),
            "expected endpoint mismatch rejection, got {err:?}"
        );
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn for_codex_session_pins_thread_hint_across_wait_reconnect() {
        let (dir, target) = temp_target("codex-wait");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            for attempt in 0..2 {
                let conn = listener.accept().await.unwrap();
                let (r, mut w) = tokio::io::split(conn.stream);
                let mut lines = BufReader::new(r).lines();
                let hello: serde_json::Value =
                    serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                seen.push(
                    hello["params"]["shim"]["markers"][CODEX_SESSION_MARKER]
                        .as_str()
                        .unwrap()
                        .to_string(),
                );
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": hello["id"],
                    "result": { "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_codex_a" }
                });
                w.write_all(format!("{resp}\n").as_bytes()).await.unwrap();
                w.flush().await.unwrap();
                let wait_req: serde_json::Value =
                    serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                if attempt == 0 {
                    // Drop to force reconnect.
                    drop((lines, w));
                } else {
                    let wait_resp = json!({
                        "jsonrpc": "2.0",
                        "id": wait_req["id"],
                        "result": { "outcome": "idle" }
                    });
                    w.write_all(format!("{wait_resp}\n").as_bytes())
                        .await
                        .unwrap();
                    w.flush().await.unwrap();
                }
            }
            seen
        });

        let base = WakeClient::new(target).with_backoff_ms(&[10]);
        let pinned = base.for_codex_session(Some("01a26122-aaaa-7000-8000-000000000001"));
        let outcome = pinned
            .wait_loop(
                WaitParams {
                    ticket: None,
                    kind: ListenerKind::ToolResult,
                    max_wait_s: 5,
                    include_notes: false,
                },
                CancellationToken::new(),
                None,
            )
            .await
            .unwrap();
        assert!(matches!(outcome.result, WaitResult::Idle));
        let seen = server.await.unwrap();
        assert_eq!(
            seen,
            vec![
                "01a26122-aaaa-7000-8000-000000000001",
                "01a26122-aaaa-7000-8000-000000000001"
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wait_loop_retries_32000_cookie_rejection_and_propagates_codex_hint() {
        let (dir, target) = temp_target("cookie-codex");
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let cookie_path = target.cookie_path.clone();

        let base = WakeClient::new(target).with_backoff_ms(&[5]);
        let wake = base.for_codex_session(Some("01a26122-cccc-7000-8000-000000000003"));

        let server = tokio::spawn(async move {
            // Reject first 4 attempts with -32000 so both DedicatedConnection::open's inner
            // retries AND WakeClient::wait_loop's outer -32000 retry path are exercised!
            for attempt in 0..4usize {
                let conn = listener.accept().await.unwrap();
                let (r, mut w) = tokio::io::split(conn.stream);
                let mut lines = BufReader::new(r).lines();
                let hello: serde_json::Value =
                    serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                assert_eq!(
                    hello["params"]["shim"]["markers"][CODEX_SESSION_MARKER],
                    "01a26122-cccc-7000-8000-000000000003"
                );
                if attempt == 3 {
                    std::fs::write(&cookie_path, "cc".repeat(32)).unwrap();
                }
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": hello["id"],
                    "error": { "code": -32000, "message": "invalid ipc cookie" }
                });
                w.write_all(format!("{err}\n").as_bytes()).await.unwrap();
                w.flush().await.unwrap();
            }

            // 5th attempt succeeds with the rotated cookie and returns Idle.
            let conn = listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(conn.stream);
            let mut lines = BufReader::new(r).lines();
            let hello: serde_json::Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(hello["params"]["cookie"], "cc".repeat(32));
            assert_eq!(
                hello["params"]["shim"]["markers"][CODEX_SESSION_MARKER],
                "01a26122-cccc-7000-8000-000000000003"
            );
            let ok_hello = json!({
                "jsonrpc": "2.0",
                "id": hello["id"],
                "result": { "ipc_version": 1, "view_contract": 1, "bound_endpoint": "ep_codex_c" }
            });
            w.write_all(format!("{ok_hello}\n").as_bytes())
                .await
                .unwrap();
            w.flush().await.unwrap();

            let wait: serde_json::Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(wait["method"], "mcp.wait");
            let ok_wait = json!({
                "jsonrpc": "2.0",
                "id": wait["id"],
                "result": { "outcome": "idle" }
            });
            w.write_all(format!("{ok_wait}\n").as_bytes())
                .await
                .unwrap();
            w.flush().await.unwrap();
        });

        let outcome = wake
            .wait_loop(
                WaitParams {
                    ticket: None,
                    kind: ListenerKind::ToolResult,
                    max_wait_s: 5,
                    include_notes: false,
                },
                CancellationToken::new(),
                None,
            )
            .await
            .expect("wait_loop must survive -32000 cookie rotation race");
        assert_eq!(outcome.result, WaitResult::Idle);
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wait_loop_gives_up_on_permanent_32000_cookie_rejection_within_budget() {
        let (dir, target) = temp_target("cookie-perm-reject");
        let expected_cookie_display = target.cookie_path.display().to_string();
        let listener = PortableIpc.bind(&target.endpoint).await.unwrap();
        let cancel_srv = CancellationToken::new();
        let cancel_srv_task = cancel_srv.clone();
        let server = tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = cancel_srv_task.cancelled() => break,
                    acc = listener.accept() => {
                        let Ok(conn) = acc else { break };
                        let (r, mut w) = tokio::io::split(conn.stream);
                        let mut lines = BufReader::new(r).lines();
                        if let Ok(Some(line)) = lines.next_line().await
                            && let Ok(hello) = serde_json::from_str::<serde_json::Value>(&line)
                        {
                            let err = json!({
                                "jsonrpc": "2.0",
                                "id": hello["id"],
                                "error": { "code": -32000, "message": "invalid ipc cookie" }
                            });
                            let _ = w.write_all(format!("{err}\n").as_bytes()).await;
                            let _ = w.flush().await;
                        }
                    }
                }
            }
        });

        let wake = WakeClient::new(target)
            .with_backoff_ms(&[10])
            .with_cookie_retry_budget(Duration::from_millis(250));
        let started = tokio::time::Instant::now();
        let err = wake
            .wait_loop(
                WaitParams {
                    ticket: None,
                    kind: ListenerKind::ToolResult,
                    max_wait_s: 10,
                    include_notes: false,
                },
                CancellationToken::new(),
                None,
            )
            .await
            .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "permanent -32000 must fail within bounded retry budget"
        );
        match err {
            WaitLoopError::Daemon(DaemonError::Rejected { code, message }) => {
                assert_eq!(code, -32000);
                assert!(
                    message.contains(&expected_cookie_display),
                    "error should include cookie path: {message}"
                );
            }
            other => panic!("expected Rejected(-32000), got {other:?}"),
        }
        cancel_srv.cancel();
        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
