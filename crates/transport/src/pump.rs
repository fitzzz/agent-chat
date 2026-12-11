//! Jittered-retry outbox pump: drains `Store::outbox_due` through [`HybridRouter::deliver`].
//!
//! Crash boundaries (PLAN §6.2):
//! 1. `Reserved` rows (reserved, never sent) are sent on the next tick with the identical
//!    `EnvelopeId`.
//! 2. `Sent` rows stay due with exponential, jittered backoff until the engine records the
//!    peer's `Control::Receipt` (`OutboxState::Acknowledged`) or the row expires; the peer
//!    deduplicates and re-sends its receipt.

use core::fmt;
use std::sync::Arc;
use std::time::Duration;

use agentchat_ports::{
    Clock, Disposition, Entropy, LinkError, LinkKind, OutboxState, Store, StoreError,
};
use agentchat_protocol::{EnvelopeId, ReasonCode, Timestamp};
use tokio::sync::Notify;

use crate::router::HybridRouter;

/// Exponential backoff with "equal jitter": `delay ∈ [exp/2, exp]`, `exp = min(max, base·2ⁿ⁻¹)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    pub base_ms: u64,
    pub max_ms: u64,
    /// Idle poll interval of [`OutboxPump::run`] when nothing wakes it.
    pub poll_interval_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            base_ms: 2_000,
            max_ms: 300_000,
            poll_interval_ms: 5_000,
        }
    }
}

impl RetryPolicy {
    /// Backoff before attempt `attempts + 1`, jittered by `entropy`.
    #[must_use]
    pub fn backoff_ms(&self, attempts: u32, entropy: &dyn Entropy) -> u64 {
        let shift = attempts.saturating_sub(1).min(32);
        let exp = self
            .base_ms
            .saturating_mul(1u64 << shift)
            .min(self.max_ms)
            .max(1);
        let half = exp / 2;
        let mut bytes = [0u8; 8];
        entropy.fill(&mut bytes);
        half + u64::from_le_bytes(bytes) % (exp - half + 1)
    }
}

/// What one pump pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PumpReport {
    pub delivered: Vec<(EnvelopeId, LinkKind, Disposition)>,
    pub retrying: Vec<EnvelopeId>,
    pub failed: Vec<EnvelopeId>,
}

/// Drives the durable outbox through the [`HybridRouter`].
pub struct OutboxPump {
    store: Arc<dyn Store>,
    router: Arc<HybridRouter>,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
    policy: RetryPolicy,
    wake: Notify,
}

impl fmt::Debug for OutboxPump {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboxPump")
            .field("router", &self.router)
            .field("policy", &self.policy)
            .finish()
    }
}

fn after(now: Timestamp, ms: u64) -> Timestamp {
    Timestamp(now.as_millis().saturating_add(ms))
}

impl OutboxPump {
    #[must_use]
    pub fn new(
        store: Arc<dyn Store>,
        router: Arc<HybridRouter>,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
        policy: RetryPolicy,
    ) -> Self {
        Self {
            store,
            router,
            clock,
            entropy,
            policy,
            wake: Notify::new(),
        }
    }

    /// Wakes [`OutboxPump::run`] immediately (call right after `Store::outbox_reserve`).
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// One pass over every due outbox row.
    pub async fn run_once(&self) -> Result<PumpReport, StoreError> {
        let now = self.clock.now();
        let mut report = PumpReport::default();
        for rec in self.store.outbox_due(now).await? {
            let item_now = self.clock.now();
            if rec.expires_at <= item_now {
                self.store
                    .outbox_set(
                        &rec.envelope_id,
                        OutboxState::Failed,
                        rec.attempts,
                        item_now,
                    )
                    .await?;
                report.failed.push(rec.envelope_id);
                continue;
            }
            let attempts = rec.attempts.saturating_add(1);
            let outcome = self.router.deliver(&rec.to, &rec.sealed).await;
            let finished_at = self.clock.now();
            let retry_at = after(
                finished_at,
                self.policy.backoff_ms(attempts, self.entropy.as_ref()),
            );
            match outcome {
                Ok(delivery) => {
                    // Stay due (as `Sent`) until the engine records the peer's receipt.
                    self.store
                        .outbox_set(&rec.envelope_id, OutboxState::Sent, attempts, retry_at)
                        .await?;
                    report
                        .delivered
                        .push((rec.envelope_id, delivery.via, delivery.disposition));
                }
                Err(LinkError::Rejected(ReasonCode::RateLimited)) => {
                    tracing::debug!(envelope = %rec.envelope_id, "relay temporarily rate limited; will retry within TTL");
                    self.store
                        .outbox_set(&rec.envelope_id, rec.state, attempts, retry_at)
                        .await?;
                    report.retrying.push(rec.envelope_id);
                }
                Err(LinkError::Rejected(code)) => {
                    tracing::info!(?code, envelope = %rec.envelope_id, "relay rejected envelope permanently");
                    self.store
                        .outbox_set(&rec.envelope_id, OutboxState::Failed, attempts, finished_at)
                        .await?;
                    report.failed.push(rec.envelope_id);
                }
                Err(err) => {
                    tracing::debug!(error = %err, envelope = %rec.envelope_id, "send failed; will retry");
                    self.store
                        .outbox_set(&rec.envelope_id, rec.state, attempts, retry_at)
                        .await?;
                    report.retrying.push(rec.envelope_id);
                }
            }
        }
        Ok(report)
    }

    /// Runs until `shutdown` resolves, ticking on [`OutboxPump::wake`] or the poll interval.
    pub async fn run(&self, shutdown: impl Future<Output = ()>) {
        let mut shutdown = core::pin::pin!(shutdown);
        loop {
            if let Err(err) = self.run_once().await {
                tracing::warn!(error = %err, "outbox pump pass failed");
            }
            tokio::select! {
                () = &mut shutdown => return,
                () = self.wake.notified() => {}
                () = tokio::time::sleep(Duration::from_millis(self.policy.poll_interval_ms)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedEntropy(u8);

    impl Entropy for FixedEntropy {
        fn fill(&self, dst: &mut [u8]) {
            dst.fill(self.0);
        }
    }

    #[test]
    fn backoff_is_exponential_bounded_and_jittered() {
        let policy = RetryPolicy {
            base_ms: 1_000,
            max_ms: 10_000,
            poll_interval_ms: 1,
        };
        for attempts in 1..=40 {
            for seed in [0u8, 7, 255] {
                let d = policy.backoff_ms(attempts, &FixedEntropy(seed));
                let exp = (1_000u64 << (attempts - 1).min(32)).min(10_000);
                assert!(d >= exp / 2 && d <= exp, "attempt {attempts}: {d} vs {exp}");
            }
        }
        assert_ne!(
            policy.backoff_ms(3, &FixedEntropy(1)),
            policy.backoff_ms(3, &FixedEntropy(2))
        );
    }
}
