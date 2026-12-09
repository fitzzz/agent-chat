//! Daemon lifecycle: crash reconciliation on start (the four non-transactional boundaries),
//! the background loop (incoming envelopes, outbox retries, setting-request sync), and key
//! publication after KEM rotation.

use std::time::Duration;

use agentchat_ports::RingAttemptStatus;
use agentchat_server_contract::UpdateDeviceKeysRequest;
use futures_util::StreamExt as _;
use tokio_util::sync::CancellationToken;

use crate::engine::Engine;

/// Outbox retry / housekeeping tick.
pub const TICK_MS: u64 = 2_000;
/// Setting-request sync period (in ticks).
pub const SETTINGS_EVERY_TICKS: u64 = 15;

/// What `reconcile_on_start` repaired.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reconciliation {
    pub uncertain_rings: usize,
    pub restored_holds: usize,
    pub tampered_holds: u32,
    pub resent_envelopes: usize,
}

impl Engine {
    /// Crash recovery: (4) any ring stuck in `dispatching` becomes `DeliveryUncertain` and is
    /// NEVER retried on another rung; MAC-verified holds are restored; open owner shares are
    /// reloaded; (1)/(2) due outbox envelopes are re-sent with their identical `EnvelopeId`.
    pub async fn reconcile_on_start(&self) -> Reconciliation {
        let mut report = Reconciliation::default();
        if let Ok(stuck) = self.inner.store.incomplete_ring_attempts().await {
            for attempt in stuck {
                let _ = self
                    .inner
                    .store
                    .finish_ring_attempt(&attempt.id, RingAttemptStatus::Uncertain)
                    .await;
                self.mark_delivery_uncertain(&attempt.task).await;
                report.uncertain_rings += 1;
            }
        }
        let before = self.state().holds.len();
        report.tampered_holds = self.restore_holds().await;
        report.restored_holds = self.state().holds.len().saturating_sub(before);
        self.load_owner_shares().await;
        self.load_session_grants().await;
        self.load_revoked_received().await;
        if let Ok(Some(url)) = self
            .inner
            .platform
            .secrets
            .get("agentchat/server-url")
            .await
            && let Ok(url) = String::from_utf8(url.to_vec())
        {
            self.state().server_url.get_or_insert(url);
        }
        report.resent_envelopes = self.retry_outbox().await;
        self.refresh_sessions_view().await;
        report
    }

    /// Publishes rotated device keys to the directory (best effort).
    pub async fn publish_device_keys(&self) {
        let _ = self
            .inner
            .directory
            .update_device_keys(&UpdateDeviceKeysRequest {
                keys: self.public_keys(),
            })
            .await;
    }

    /// Background loop: drains incoming envelopes, retries the outbox, syncs setting requests.
    pub async fn run_background(self, shutdown: CancellationToken) {
        self.run_background_every(shutdown, Duration::from_millis(TICK_MS))
            .await;
    }

    /// [`Engine::run_background`] with an explicit housekeeping period (tests use a long period
    /// to drive retries deterministically).
    pub async fn run_background_every(self, shutdown: CancellationToken, period: Duration) {
        let mut incoming = self.inner.link.incoming();
        let mut changes = self.inner.endpoints.changes();
        let mut changes_open = true;
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        let mut n: u64 = 0;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = self.inner.shutdown.cancelled() => break,
                item = incoming.next() => match item {
                    Some(env) => { let _ = self.handle_incoming(env).await; }
                    None => break,
                },
                item = changes.next(), if changes_open => match item {
                    Some(_) => self.refresh_sessions_view().await,
                    None => changes_open = false,
                },
                _ = tick.tick() => {
                    n = n.wrapping_add(1);
                    self.retry_outbox().await;
                    if n % SETTINGS_EVERY_TICKS == 1 {
                        let _ = self.sync_setting_requests().await;
                    }
                }
            }
        }
    }
}
