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
    /// Hub transport resynchronized (e.g. Redis fan-in reconnected): reconcile against the DB.
    Resync,
}

/// Prefix for the Valkey pub/sub channel; suffixed with a deployment-specific namespace.
pub const REDIS_CHANNEL_PREFIX: &str = "agentchat:hub";

const CAPACITY: usize = 1_024;

/// Wire envelope published on Redis pub/sub carrying deployment namespace and originating
/// process id so independent deployments never collide and local deliveries are not duplicated.
#[cfg(any(feature = "redis", test))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WireHubEvent {
    namespace: String,
    origin: String,
    event: HubEvent,
}

/// Derives a stable, deployment-specific Redis namespace from explicit config or `APP_URL` + key.
#[must_use]
pub fn derive_namespace(explicit: Option<&str>, app_url: &str, key_material: &str) -> String {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let cleaned: String = raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .take(64)
            .collect();
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    let material = format!("{app_url}\0{key_material}");
    let digest = crate::domain::secrets::sha256_hex(&material);
    digest[..16].to_owned()
}

/// The process-wide hub, registered as a container singleton. Clones share one channel.
#[derive(Clone, Debug)]
pub struct Hub {
    local: broadcast::Sender<HubEvent>,
    connections: Arc<Mutex<HashMap<i64, usize>>>,
    preauth_permits: Arc<Semaphore>,
    remote: bool,
    namespace: String,
    #[cfg_attr(
        not(any(feature = "redis", test)),
        allow(
            dead_code,
            reason = "instance_id is used for redis fan-in deduplication"
        )
    )]
    instance_id: String,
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
        let instance_id = crate::domain::secrets::random_bytes10()
            .map(hex::encode)
            .unwrap_or_else(|_| "local".to_owned());
        Self {
            local,
            connections: Arc::new(Mutex::new(HashMap::new())),
            preauth_permits: Arc::new(Semaphore::new(WS_MAX_PREAUTH_SESSIONS)),
            remote: false,
            namespace: "local".to_owned(),
            instance_id,
        }
    }

    /// Acquires one pre-auth WebSocket handshake slot, or `None` when the concurrency cap is full.
    #[must_use]
    pub fn try_acquire_preauth(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.preauth_permits).try_acquire_owned().ok()
    }

    /// A hub that publishes through Valkey under a deployment-specific namespace;
    /// [`Hub::deliver_local`] receives local wakes and cross-instance fan-in.
    #[must_use]
    pub fn remote_with_namespace(namespace: String) -> Self {
        Self {
            remote: true,
            namespace,
            ..Self::local()
        }
    }

    /// A hub that publishes through Valkey under the default `"default"` namespace.
    #[must_use]
    pub fn remote() -> Self {
        Self::remote_with_namespace("default".to_owned())
    }

    /// The namespaced Redis channel this hub publishes and subscribes on.
    #[must_use]
    pub fn redis_channel(&self) -> String {
        format!("{REDIS_CHANNEL_PREFIX}:{}", self.namespace)
    }

    /// The deployment namespace validated on inbound Redis events.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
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

    /// Broadcasts a resync signal to all local live streams (e.g. after Redis resubscription).
    pub fn resync_local(&self) {
        self.deliver_local(HubEvent {
            device: 0,
            signal: Signal::Resync,
        });
    }

    /// Applies an inbound wire event received from Redis fan-in, ignoring foreign namespaces and
    /// events already delivered locally by this instance.
    #[cfg(any(feature = "redis", test))]
    fn handle_wire_event(&self, wire: WireHubEvent) {
        if wire.namespace != self.namespace {
            tracing::warn!(
                expected = %self.namespace,
                got = %wire.namespace,
                "ignoring hub event for foreign deployment namespace"
            );
            return;
        }
        if wire.origin == self.instance_id {
            return;
        }
        self.deliver_local(wire.event);
    }

    /// Publishes an event to every instance's subscribers.
    ///
    /// Local delivery always happens immediately (independent of Redis availability); remote
    /// publication wakes peer instances, and our own fan-in deduplicates by `instance_id`.
    pub async fn notify(&self, event: HubEvent) {
        self.deliver_local(event.clone());
        if self.remote {
            #[cfg(feature = "redis")]
            {
                let channel = self.redis_channel();
                let wire = WireHubEvent {
                    namespace: self.namespace.clone(),
                    origin: self.instance_id.clone(),
                    event,
                };
                match laravel::redis::default_connection() {
                    Ok(connection) => {
                        if let Err(error) = connection.publish(&channel, &wire).await {
                            tracing::warn!(%error, "hub publish failed; local delivery already sent");
                        }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "hub has no redis connection; local delivery already sent");
                    }
                }
            }
        }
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
        let channel = hub.redis_channel();
        let mut messages = match connection.subscribe(&channel).await {
            Ok(messages) => {
                backoff = FAN_IN_INITIAL_BACKOFF;
                // Trigger a coalesced resync for all local streams after (re)subscribing so any
                // mailbox/revocation events missed during a Redis disconnect are reconciled.
                hub.resync_local();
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
            match message.json::<WireHubEvent>() {
                Ok(wire) => hub.handle_wire_event(wire),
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

    #[tokio::test]
    async fn hub_isolates_deployment_namespaces_and_deduplicates_self_origin() {
        let ns_a = derive_namespace(None, "https://a.example.com", "key-a");
        let ns_b = derive_namespace(None, "https://b.example.com", "key-b");
        assert_ne!(ns_a, ns_b);
        assert_eq!(
            derive_namespace(Some("prod-eu"), "https://a.example.com", "key-a"),
            "prod-eu"
        );

        let hub_a = Hub::remote_with_namespace(ns_a.clone());
        let hub_b = Hub::remote_with_namespace(ns_b.clone());
        assert_ne!(hub_a.redis_channel(), hub_b.redis_channel());

        let mut rx_a = hub_a.subscribe();
        // Foreign namespace event must be ignored.
        hub_a.handle_wire_event(WireHubEvent {
            namespace: ns_b,
            origin: "other-replica".to_owned(),
            event: HubEvent {
                device: 42,
                signal: Signal::Revoked,
            },
        });
        // Same-origin echo must be ignored (already delivered locally).
        hub_a.handle_wire_event(WireHubEvent {
            namespace: ns_a.clone(),
            origin: hub_a.instance_id.clone(),
            event: HubEvent {
                device: 42,
                signal: Signal::Changed {
                    what: "sessions".into(),
                },
            },
        });
        // Matching namespace from a peer replica is delivered.
        let peer_event = HubEvent {
            device: 42,
            signal: Signal::Mailbox { head: 9 },
        };
        hub_a.handle_wire_event(WireHubEvent {
            namespace: ns_a,
            origin: "peer-replica".to_owned(),
            event: peer_event.clone(),
        });
        assert_eq!(rx_a.try_recv().unwrap(), peer_event);
        assert!(rx_a.try_recv().is_err());
    }
}
