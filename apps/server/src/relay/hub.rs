//! Live fan-out of mailbox and settings notifications to connected devices.
//!
//! The `mailbox` table is always the source of truth: the hub only *wakes* WebSocket, SSE, and
//! long-poll waiters so they re-read it. A missed notification therefore costs latency, never a
//! message. Self-hosted instances use an in-process `tokio::sync::broadcast` channel; Laravel
//! Cloud instances (`AGENTCHAT_HUB=redis`, `--features redis`) publish through Valkey pub/sub so
//! every instance's local subscribers wake.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};

use crate::domain::limits::WS_MAX_PREAUTH_SESSIONS;

/// A notification for one device (by primary key).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubEvent {
    pub device: i64,
    pub signal: Signal,
}

/// What changed for the device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "signal", rename_all = "snake_case")]
pub enum Signal {
    /// New mailbox rows are available up to `head`.
    Mailbox { head: u64 },
    /// Server-side state the device mirrors changed (`grants`, `sessions`, `setting_requests`).
    Changed { what: String },
    /// The device was revoked: live connections must close.
    Revoked,
}

/// The Valkey channel every instance subscribes to.
pub const REDIS_CHANNEL: &str = "agentchat:hub";

const CAPACITY: usize = 1_024;

/// The process-wide hub, registered as a container singleton. Clones share one channel.
#[derive(Clone, Debug)]
pub struct Hub {
    local: broadcast::Sender<HubEvent>,
    connections: Arc<Mutex<HashMap<i64, usize>>>,
    preauth_permits: Arc<Semaphore>,
    remote: bool,
}

impl Default for Hub {
    fn default() -> Self {
        Self::local()
    }
}

/// Keeps a device counted as live-connected until dropped.
#[derive(Debug)]
pub struct Connection {
    hub: Arc<Hub>,
    device: i64,
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut connections = self
            .hub
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = connections.get_mut(&self.device) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                connections.remove(&self.device);
            }
        }
    }
}

impl Hub {
    /// An in-process hub (self-hosted single binary, and tests).
    #[must_use]
    pub fn local() -> Self {
        let (local, _) = broadcast::channel(CAPACITY);
        Self {
            local,
            connections: Arc::new(Mutex::new(HashMap::new())),
            preauth_permits: Arc::new(Semaphore::new(WS_MAX_PREAUTH_SESSIONS)),
            remote: false,
        }
    }

    /// Acquires one pre-auth WebSocket handshake slot, or `None` when the concurrency cap is full.
    #[must_use]
    pub fn try_acquire_preauth(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.preauth_permits).try_acquire_owned().ok()
    }

    /// A hub that publishes through Valkey; [`Hub::deliver_local`] receives the fan-in.
    #[must_use]
    pub fn remote() -> Self {
        Self {
            remote: true,
            ..Self::local()
        }
    }

    #[must_use]
    pub fn is_remote(&self) -> bool {
        self.remote
    }

    /// Subscribes to every event; callers filter by their device.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<HubEvent> {
        self.local.subscribe()
    }

    /// Registers a live (WebSocket/SSE) connection for a device on this instance.
    #[must_use]
    pub fn connect(self: &Arc<Self>, device: i64) -> Connection {
        *self
            .connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(device)
            .or_insert(0) += 1;
        Connection {
            hub: Arc::clone(self),
            device,
        }
    }

    /// Whether a device has a live connection on this instance.
    #[must_use]
    pub fn is_connected(&self, device: i64) -> bool {
        self.connections
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&device)
            .is_some_and(|count| *count > 0)
    }

    /// Wakes local subscribers (no-op when nobody listens).
    pub fn deliver_local(&self, event: HubEvent) {
        let _ = self.local.send(event);
    }

    /// Publishes an event to every instance's subscribers.
    pub async fn notify(&self, event: HubEvent) {
        if self.remote {
            #[cfg(feature = "redis")]
            {
                match laravel::redis::default_connection() {
                    Ok(connection) => {
                        if let Err(error) = connection.publish(REDIS_CHANNEL, &event).await {
                            tracing::warn!(%error, "hub publish failed; delivering locally");
                            self.deliver_local(event);
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "hub has no redis connection; delivering locally");
                        self.deliver_local(event);
                    }
                }
                return;
            }
        }
        self.deliver_local(event);
    }
}

#[cfg(any(feature = "redis", test))]
const FAN_IN_INITIAL_BACKOFF: std::time::Duration = std::time::Duration::from_secs(1);

#[cfg(any(feature = "redis", test))]
const FAN_IN_MAX_BACKOFF: std::time::Duration = std::time::Duration::from_secs(30);

#[cfg(any(feature = "redis", test))]
fn next_fan_in_backoff(current: std::time::Duration) -> std::time::Duration {
    current
        .saturating_mul(2)
        .clamp(FAN_IN_INITIAL_BACKOFF, FAN_IN_MAX_BACKOFF)
}

/// Runs the Valkey fan-in loop: every instance republishes hub events to its local subscribers.
///
/// Transient Valkey connection or subscription errors are retried with bounded exponential backoff
/// so a momentary outage never permanently terminates cross-instance fan-in.
#[cfg(feature = "redis")]
pub async fn run_redis_fan_in(hub: Hub) -> laravel::Result<()> {
    use laravel::stream::StreamExt as _;

    let mut backoff = FAN_IN_INITIAL_BACKOFF;
    loop {
        let connection = match laravel::redis::default_connection() {
            Ok(connection) => connection,
            Err(error) => {
                tracing::warn!(
                    %error,
                    retry_s = backoff.as_secs(),
                    "hub could not get redis connection; retrying"
                );
                laravel::task::sleep(backoff).await;
                backoff = next_fan_in_backoff(backoff);
                continue;
            }
        };
        let mut messages = match connection.subscribe(REDIS_CHANNEL).await {
            Ok(messages) => {
                backoff = FAN_IN_INITIAL_BACKOFF;
                messages
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    retry_s = backoff.as_secs(),
                    "hub subscribe failed; retrying"
                );
                laravel::task::sleep(backoff).await;
                backoff = next_fan_in_backoff(backoff);
                continue;
            }
        };
        while let Some(message) = messages.next().await {
            match message.json::<HubEvent>() {
                Ok(event) => hub.deliver_local(event),
                Err(error) => tracing::warn!(%error, "ignoring malformed hub event"),
            }
        }
        tracing::warn!(
            retry_s = backoff.as_secs(),
            "hub subscription ended; resubscribing"
        );
        laravel::task::sleep(backoff).await;
        backoff = next_fan_in_backoff(backoff);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_hub_fans_out_and_tracks_connections() {
        let hub = Arc::new(Hub::local());
        let mut rx = hub.subscribe();
        assert!(!hub.is_connected(7));
        let conn = hub.connect(7);
        let second = hub.connect(7);
        assert!(hub.is_connected(7));
        drop(conn);
        assert!(hub.is_connected(7));
        drop(second);
        assert!(!hub.is_connected(7));

        let event = HubEvent {
            device: 7,
            signal: Signal::Mailbox { head: 3 },
        };
        hub.notify(event.clone()).await;
        assert_eq!(rx.recv().await.unwrap(), event);
    }

    #[test]
    fn hub_events_roundtrip_as_json() {
        let event = HubEvent {
            device: 1,
            signal: Signal::Changed {
                what: "grants".into(),
            },
        };
        let json = serde_json::to_string(&event).unwrap();
        assert_eq!(serde_json::from_str::<HubEvent>(&json).unwrap(), event);
    }

    #[test]
    fn fan_in_backoff_grows_and_caps() {
        let mut backoff = FAN_IN_INITIAL_BACKOFF;
        let expected = [2, 4, 8, 16, 30, 30];
        for secs in expected {
            backoff = next_fan_in_backoff(backoff);
            assert_eq!(backoff, std::time::Duration::from_secs(secs));
        }
    }
}
