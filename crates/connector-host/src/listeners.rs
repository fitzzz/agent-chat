//! Live MCP listener registry and `Idle -> Parked -> Waking -> Parked` wake state machine.
//!
//! Enforces:
//! - Kind priority: `ToolResult > Channel > HookRewake`.
//! - ABA-safe detach via monotonic `ListenerId`.
//! - Burst coalescing while `Waking` with single grace-expiry fallback callback.
//! - Zero double-ring on `Offer::Uncertain`.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_connector_api::RingMode;
use agentchat_ipc_contract::ListenerKind;
use agentchat_policy::{Cleared, Doorbell};
use agentchat_ports::{Clock, EndpointId, ListenerId, ListenerWake, LiveListener};
use agentchat_protocol::Timestamp;
use futures_util::stream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Offer {
    Delivered,
    Coalesced,
    None,
    Gone,
    Uncertain,
}

enum WakeState {
    Parked {
        id: ListenerId,
        kind: ListenerKind,
        tx: mpsc::Sender<ListenerWake>,
    },
    Waking {
        #[allow(
            dead_code,
            reason = "retained for diagnostics and wake-state inspection"
        )]
        since: Timestamp,
        retained_bell: Option<(Cleared<Doorbell>, RingMode)>,
        grace_handle: Option<AbortHandle>,
    },
}

const fn kind_priority(kind: ListenerKind) -> u8 {
    match kind {
        ListenerKind::ToolResult => 3,
        ListenerKind::Channel => 2,
        ListenerKind::HookRewake => 1,
    }
}

pub(crate) struct Listeners {
    clock: Arc<dyn Clock>,
    grace_duration: Duration,
    next_id: AtomicU64,
    states: Arc<Mutex<BTreeMap<EndpointId, WakeState>>>,
}

impl core::fmt::Debug for Listeners {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let count = self.lock().len();
        f.debug_struct("Listeners")
            .field("active", &count)
            .field("grace_duration", &self.grace_duration)
            .finish()
    }
}

impl Drop for Listeners {
    fn drop(&mut self) {
        let mut states = self.lock();
        for state in states.values_mut() {
            if let WakeState::Waking { grace_handle, .. } = state
                && let Some(h) = grace_handle.take()
            {
                h.abort();
            }
        }
    }
}

impl Listeners {
    pub(crate) fn new(clock: Arc<dyn Clock>, grace_duration: Duration) -> Self {
        Self {
            clock,
            grace_duration,
            next_id: AtomicU64::new(1),
            states: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<EndpointId, WakeState>> {
        self.states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn is_active(&self, endpoint: &EndpointId) -> bool {
        self.lock().contains_key(endpoint)
    }

    pub(crate) fn parked_kind(&self, endpoint: &EndpointId) -> Option<ListenerKind> {
        match self.lock().get(endpoint) {
            Some(WakeState::Parked { kind, .. }) => Some(*kind),
            _ => None,
        }
    }

    /// Retires parked listeners matching `should_retire`, notifying them with `Superseded` and
    /// removing them from the active table (used when a compat feed disables a live MCP rung).
    pub(crate) fn retire_where(
        &self,
        should_retire: impl Fn(ListenerKind) -> bool,
        on_state_change: Arc<dyn Fn(EndpointId) + Send + Sync>,
    ) {
        let retired: Vec<(
            EndpointId,
            Option<mpsc::Sender<ListenerWake>>,
            Option<AbortHandle>,
        )> = {
            let mut states = self.lock();
            let keys: Vec<EndpointId> = states
                .iter()
                .filter_map(|(ep, st)| match st {
                    WakeState::Parked { kind, .. } if should_retire(*kind) => Some(ep.clone()),
                    WakeState::Waking { .. }
                        if should_retire(ListenerKind::ToolResult)
                            && should_retire(ListenerKind::Channel) =>
                    {
                        Some(ep.clone())
                    }
                    _ => None,
                })
                .collect();
            let mut out = Vec::with_capacity(keys.len());
            for ep in keys {
                if let Some(prev) = states.remove(&ep) {
                    match prev {
                        WakeState::Parked { tx, .. } => out.push((ep, Some(tx), None)),
                        WakeState::Waking { grace_handle, .. } => {
                            out.push((ep, None, grace_handle))
                        }
                    }
                }
            }
            out
        };
        for (ep, tx, handle) in retired {
            if let Some(tx) = tx {
                let _ = tx.try_send(ListenerWake::Superseded);
            }
            if let Some(h) = handle {
                h.abort();
            }
            on_state_change(ep);
        }
    }

    /// Attaches a live listener for `endpoint`.
    ///
    /// A newer listener of equal or higher priority supersedes the previous parked listener.
    /// A lower-priority listener receives `ListenerWake::Superseded` immediately without
    /// displacing the higher-priority listener.
    pub(crate) fn attach(
        &self,
        endpoint: EndpointId,
        kind: ListenerKind,
        on_state_change: Arc<dyn Fn(EndpointId) + Send + Sync>,
    ) -> LiveListener {
        let id = ListenerId(self.next_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = mpsc::channel(4);

        let rejected_lower_priority = {
            let mut states = self.lock();
            match states.get(&endpoint) {
                Some(WakeState::Parked {
                    kind: existing_kind,
                    ..
                }) if kind_priority(kind) < kind_priority(*existing_kind) => true,
                _ => {
                    if let Some(prev) = states.insert(
                        endpoint.clone(),
                        WakeState::Parked {
                            id,
                            kind,
                            tx: tx.clone(),
                        },
                    ) {
                        match prev {
                            WakeState::Parked { tx: old_tx, .. } => {
                                let _ = old_tx.try_send(ListenerWake::Superseded);
                            }
                            WakeState::Waking {
                                mut grace_handle, ..
                            } => {
                                if let Some(h) = grace_handle.take() {
                                    h.abort();
                                }
                            }
                        }
                    }
                    false
                }
            }
        };

        if rejected_lower_priority {
            let _ = tx.try_send(ListenerWake::Superseded);
            drop(tx);
            let wakes = Box::pin(stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|item| (item, rx))
            }));
            return LiveListener::new(id, wakes, || {});
        }

        on_state_change(endpoint.clone());

        let states = Arc::clone(&self.states);
        let ep_for_drop = endpoint;
        let on_drop_change = on_state_change;
        let wakes = Box::pin(stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        }));
        LiveListener::new(id, wakes, move || {
            let removed = {
                let mut guard = states
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if matches!(
                    guard.get(&ep_for_drop),
                    Some(WakeState::Parked { id: cur, .. }) if *cur == id
                ) {
                    guard.remove(&ep_for_drop);
                    true
                } else {
                    false
                }
            };
            if removed {
                on_drop_change(ep_for_drop);
            }
        })
    }

    /// Offers `bell` to the active listener for `endpoint`.
    ///
    /// Caller must hold the per-endpoint ring mutex so concurrent rings do not race.
    pub(crate) async fn offer(
        &self,
        endpoint: &EndpointId,
        bell: Cleared<Doorbell>,
        mode: RingMode,
        accept_timeout: Duration,
        on_state_change: Arc<dyn Fn(EndpointId) + Send + Sync>,
        on_grace_expire: impl FnOnce(EndpointId, Cleared<Doorbell>, RingMode) + Send + 'static,
    ) -> Offer {
        let parked_tx = {
            let mut states = self.lock();
            match states.get_mut(endpoint) {
                None => return Offer::None,
                Some(WakeState::Waking { retained_bell, .. }) => {
                    // A retained real wake (`IdleOrQueue`) is never replaced by an informational
                    // `IdleOnly` notice: the notice would inherit the stronger mode and the real
                    // request's ticket would be lost. Any other arrival takes the newest place.
                    let keep_real_wake = mode == RingMode::IdleOnly
                        && matches!(retained_bell, Some((_, RingMode::IdleOrQueue)));
                    if !keep_real_wake {
                        *retained_bell = Some((bell, mode));
                    }
                    return Offer::Coalesced;
                }
                // A channel listener pushes into a session that may be mid-turn, so an `IdleOnly`
                // notice is left to the state-checking steps instead. A `listen` tool result
                // (`ToolResult`) only reaches an agent that is waiting, so it still takes it.
                Some(WakeState::Parked {
                    kind: ListenerKind::Channel,
                    ..
                }) if mode == RingMode::IdleOnly => return Offer::None,
                Some(WakeState::Parked { .. }) => match states.remove(endpoint) {
                    Some(WakeState::Parked { tx, .. }) => tx,
                    _ => return Offer::None,
                },
            }
        };

        let (ack_tx, ack_rx) = oneshot::channel::<bool>();
        let send_res = parked_tx.try_send(ListenerWake::Doorbell {
            bell,
            accept: Box::new(move |accepted| {
                let _ = ack_tx.send(accepted);
            }),
        });
        if send_res.is_err() {
            on_state_change(endpoint.clone());
            return Offer::Gone;
        }

        match tokio::time::timeout(accept_timeout, ack_rx).await {
            Ok(Ok(true)) => {
                // Transition to Waking only if the client has not already re-parked.
                let mut states = self.lock();
                if !states.contains_key(endpoint) {
                    let grace = self.grace_duration;
                    let ep_owned = endpoint.clone();
                    let states_ref = Arc::clone(&self.states);
                    let on_change = Arc::clone(&on_state_change);
                    let handle = tokio::spawn(async move {
                        tokio::time::sleep(grace).await;
                        let expired_bell = {
                            let mut guard = states_ref
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            match guard.get(&ep_owned) {
                                Some(WakeState::Waking { .. }) => match guard.remove(&ep_owned) {
                                    Some(WakeState::Waking { retained_bell, .. }) => {
                                        Some(retained_bell)
                                    }
                                    _ => None,
                                },
                                _ => None,
                            }
                        };
                        if let Some(maybe_bell) = expired_bell {
                            on_change(ep_owned.clone());
                            if let Some((retained, retained_mode)) = maybe_bell {
                                on_grace_expire(ep_owned, retained, retained_mode);
                            }
                        }
                    })
                    .abort_handle();
                    states.insert(
                        endpoint.clone(),
                        WakeState::Waking {
                            since: self.clock.now(),
                            retained_bell: None,
                            grace_handle: Some(handle),
                        },
                    );
                }
                Offer::Delivered
            }
            Ok(Ok(false)) => {
                on_state_change(endpoint.clone());
                Offer::Gone
            }
            Ok(Err(_)) | Err(_) => {
                on_state_change(endpoint.clone());
                Offer::Uncertain
            }
        }
    }
}
