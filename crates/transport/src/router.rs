//! `HybridRouter`: direct office-LAN fast path with instant relay failover, plus
//! cross-link incoming deduplication.
//!
//! This file is the ONLY place in the workspace allowed to call `Link::send` (Law L10 /
//! Rule A12, enforced by `cargo xtask arch-check`). Everything else — including the outbox
//! pump — sends through [`HybridRouter::deliver`].

use core::fmt;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_connector_api::BoxStream;
use agentchat_ports::{
    AckToken, Clock, Disposition, Incoming, Link, LinkError, LinkKind, Reachability,
};
use agentchat_protocol::{DeviceAddr, EnvelopeId, SealedEnvelope, Timestamp};
use async_trait::async_trait;
use futures_util::{StreamExt as _, stream};

/// Envelope ids remembered for cross-link duplicate suppression.
const DEDUP_CAPACITY: usize = 4_096;
/// Maximum parked duplicate tokens remembered per pending `EnvelopeId`.
const MAX_PARKED_PER_ENVELOPE: usize = 16;
/// A first copy that is never acked (daemon failed before `inbox_accept`) stops suppressing
/// later copies after this long, so a relay re-delivery can still reach the daemon.
const PENDING_DEDUP_TTL_MS: u64 = 60_000;
/// Short suppression window after transport ACK to coalesce concurrent direct+relay failover
/// duplicates while still letting later sender outbox retries reach the engine's durable
/// duplicate receipt-resend path if an end-to-end receipt was lost.
const ACKED_DEDUP_TTL_MS: u64 = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterConfig {
    pub direct_connect_timeout_ms: u64,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            direct_connect_timeout_ms: 1_500,
        }
    }
}

/// Result of one routed delivery: the link's disposition and which link carried it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub disposition: Disposition,
    pub via: LinkKind,
}

/// The sole `Link::send` call site (Rule A12).
async fn dispatch(
    link: &dyn Link,
    to: &DeviceAddr,
    envelope: &SealedEnvelope,
) -> Result<Disposition, LinkError> {
    Link::send(link, to, envelope).await
}

#[derive(Debug)]
enum Seen {
    /// First copy surfaced, not yet acked; duplicate tokens are parked here.
    Pending {
        since: Timestamp,
        parked: Vec<AckToken>,
    },
    /// First copy durably accepted and acked; immediate duplicates within `ACKED_DEDUP_TTL_MS`
    /// are acked on arrival, while later sender retries resurface to allow receipt recovery.
    Acked { at: Timestamp },
}

#[derive(Debug, Default)]
struct DedupWindow {
    next_gen: u64,
    entries: HashMap<EnvelopeId, (u64, Seen)>,
    order: VecDeque<(u64, EnvelopeId)>,
}

enum Verdict {
    Surface { release_parked: Vec<AckToken> },
    Park,
    AckNow,
}

impl DedupWindow {
    fn observe(&mut self, token: &AckToken, now: Timestamp) -> Verdict {
        match self.entries.get_mut(&token.envelope_id) {
            None => {
                let evicted = self.insert(
                    token.envelope_id.clone(),
                    Seen::Pending {
                        since: now,
                        parked: Vec::new(),
                    },
                );
                Verdict::Surface {
                    release_parked: evicted,
                }
            }
            Some((_, Seen::Acked { at })) => {
                if now.as_millis().saturating_sub(at.as_millis()) > ACKED_DEDUP_TTL_MS {
                    let evicted = self.insert(
                        token.envelope_id.clone(),
                        Seen::Pending {
                            since: now,
                            parked: Vec::new(),
                        },
                    );
                    Verdict::Surface {
                        release_parked: evicted,
                    }
                } else {
                    Verdict::AckNow
                }
            }
            Some((_, Seen::Pending { since, parked })) => {
                if now.as_millis().saturating_sub(since.as_millis()) > PENDING_DEDUP_TTL_MS {
                    *since = now;
                    let stale_parked = std::mem::take(parked);
                    Verdict::Surface {
                        release_parked: stale_parked,
                    }
                } else {
                    if !parked.contains(token) && parked.len() < MAX_PARKED_PER_ENVELOPE {
                        parked.push(token.clone());
                    }
                    Verdict::Park
                }
            }
        }
    }

    /// Marks `id` acked at `now` and returns any parked duplicate tokens that now need acking.
    fn acked(&mut self, id: &EnvelopeId, now: Timestamp) -> Vec<AckToken> {
        if let Some((_, entry)) = self.entries.get_mut(id) {
            return match std::mem::replace(entry, Seen::Acked { at: now }) {
                Seen::Pending { parked, .. } => parked,
                Seen::Acked { .. } => Vec::new(),
            };
        }
        let _ = self.insert(id.clone(), Seen::Acked { at: now });
        Vec::new()
    }

    /// Releases a `Pending` entry on `nack` so a redelivery is immediately surfaced, returning
    /// any parked duplicate tokens that should also be released.
    fn nacked(&mut self, id: &EnvelopeId) -> Vec<AckToken> {
        if matches!(self.entries.get(id), Some((_, Seen::Pending { .. })))
            && let Some((_, Seen::Pending { parked, .. })) = self.entries.remove(id)
        {
            return parked;
        }
        Vec::new()
    }

    fn insert(&mut self, id: EnvelopeId, seen: Seen) -> Vec<AckToken> {
        self.next_gen = self.next_gen.wrapping_add(1);
        let generation = self.next_gen;
        let mut released = Vec::new();
        if let Some((_, Seen::Pending { parked, .. })) =
            self.entries.insert(id.clone(), (generation, seen))
        {
            released.extend(parked);
        }
        self.order.push_back((generation, id));
        released.extend(self.evict());
        released
    }

    fn evict(&mut self) -> Vec<AckToken> {
        let mut released = Vec::new();
        while self.entries.len() > DEDUP_CAPACITY || self.order.len() > DEDUP_CAPACITY * 2 {
            let Some((old_gen, old_id)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&old_id)
                .is_some_and(|(current_gen, _)| *current_gen == old_gen)
                && let Some((_, Seen::Pending { parked, .. })) = self.entries.remove(&old_id)
            {
                released.extend(parked);
            }
        }
        released
    }
}

#[derive(Clone)]
struct Links {
    direct: Option<Arc<dyn Link>>,
    relay: Arc<dyn Link>,
}

impl Links {
    async fn ack_on(&self, token: AckToken) -> Result<(), LinkError> {
        match (token.link, &self.direct) {
            (LinkKind::Direct, Some(direct)) => direct.ack(token).await,
            (LinkKind::Direct, None) => Err(LinkError::Io("no direct link configured".into())),
            (LinkKind::Relay, _) => self.relay.ack(token).await,
        }
    }

    async fn nack_on(&self, token: AckToken) -> Result<(), LinkError> {
        match (token.link, &self.direct) {
            (LinkKind::Direct, Some(direct)) => direct.nack(token).await,
            (LinkKind::Direct, None) => Err(LinkError::Io("no direct link configured".into())),
            (LinkKind::Relay, _) => self.relay.nack(token).await,
        }
    }
}

/// Hybrid LAN + relay [`Link`]: tries the direct link when it reports fresh candidates within
/// `direct_connect_timeout_ms`, then immediately sends the identical `SealedEnvelope` via the
/// relay. Receivers deduplicate on `EnvelopeId` (here in-memory, and durably in
/// `Store::inbox_accept`).
pub struct HybridRouter {
    links: Links,
    cfg: RouterConfig,
    clock: Arc<dyn Clock>,
    dedup: Arc<Mutex<DedupWindow>>,
}

impl fmt::Debug for HybridRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridRouter")
            .field("has_direct", &self.links.direct.is_some())
            .field("cfg", &self.cfg)
            .finish()
    }
}

impl HybridRouter {
    #[must_use]
    pub fn new(
        direct: Option<Arc<dyn Link>>,
        relay: Arc<dyn Link>,
        cfg: RouterConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            links: Links { direct, relay },
            cfg,
            clock,
            dedup: Arc::new(Mutex::new(DedupWindow::default())),
        }
    }

    #[must_use]
    pub fn config(&self) -> &RouterConfig {
        &self.cfg
    }

    /// Routes one sealed envelope: direct first (bounded by the budget), relay on any direct
    /// failure, timeout, or when no fresh direct candidates exist.
    pub async fn deliver(
        &self,
        to: &DeviceAddr,
        envelope: &SealedEnvelope,
    ) -> Result<Delivery, LinkError> {
        if let Some(direct) = &self.links.direct
            && direct.reachability(to).await != Reachability::Offline
        {
            let budget = Duration::from_millis(self.cfg.direct_connect_timeout_ms);
            match tokio::time::timeout(budget, dispatch(direct.as_ref(), to, envelope)).await {
                Ok(Ok(disposition)) => {
                    return Ok(Delivery {
                        disposition,
                        via: LinkKind::Direct,
                    });
                }
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, "direct link failed; failing over to relay");
                }
                Err(_) => {
                    tracing::debug!(
                        budget_ms = self.cfg.direct_connect_timeout_ms,
                        "direct link budget exhausted; failing over to relay"
                    );
                }
            }
        }
        let disposition = dispatch(self.links.relay.as_ref(), to, envelope).await?;
        Ok(Delivery {
            disposition,
            via: LinkKind::Relay,
        })
    }
}

#[async_trait]
impl Link for HybridRouter {
    fn kind(&self) -> LinkKind {
        LinkKind::Relay
    }

    async fn reachability(&self, peer: &DeviceAddr) -> Reachability {
        if let Some(direct) = &self.links.direct
            && direct.reachability(peer).await == Reachability::Online
        {
            return Reachability::Online;
        }
        self.links.relay.reachability(peer).await
    }

    async fn send(
        &self,
        to: &DeviceAddr,
        envelope: &SealedEnvelope,
    ) -> Result<Disposition, LinkError> {
        self.deliver(to, envelope).await.map(|d| d.disposition)
    }

    fn incoming(&self) -> BoxStream<'static, Incoming> {
        let relay = self.links.relay.incoming();
        let merged: BoxStream<'static, Incoming> = match &self.links.direct {
            Some(direct) => Box::pin(stream::select(direct.incoming(), relay)),
            None => relay,
        };
        let dedup = Arc::clone(&self.dedup);
        let clock = Arc::clone(&self.clock);
        let links = self.links.clone();
        Box::pin(merged.filter_map(move |item| {
            let dedup = Arc::clone(&dedup);
            let clock = Arc::clone(&clock);
            let links = links.clone();
            async move {
                let verdict = dedup
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .observe(&item.ack, clock.now());
                match verdict {
                    Verdict::Surface { release_parked } => {
                        for stale in release_parked {
                            if let Err(err) = links.nack_on(stale).await {
                                tracing::debug!(error = %err, "failed to release stale parked token");
                            }
                        }
                        Some(item)
                    }
                    Verdict::Park => None,
                    Verdict::AckNow => {
                        if let Err(err) = links.ack_on(item.ack).await {
                            tracing::debug!(error = %err, "failed to ack duplicate delivery");
                        }
                        None
                    }
                }
            }
        }))
    }

    async fn ack(&self, token: AckToken) -> Result<(), LinkError> {
        let id = token.envelope_id.clone();
        // Commit local acceptance state and drain all parked tokens independently of whether
        // the network ACK call succeeds (the link owns carry-over retry for failed HTTP ACKs).
        let parked = self
            .dedup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .acked(&id, self.clock.now());
        let first_res = self.links.ack_on(token).await;
        for dup in parked {
            if let Err(err) = self.links.ack_on(dup).await {
                tracing::debug!(error = %err, "failed to ack parked duplicate");
            }
        }
        first_res
    }

    async fn nack(&self, token: AckToken) -> Result<(), LinkError> {
        let id = token.envelope_id.clone();
        let parked = self
            .dedup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .nacked(&id);
        let first = self.links.nack_on(token).await;
        for dup in parked {
            if let Err(err) = self.links.nack_on(dup).await {
                tracing::debug!(error = %err, "failed to nack parked duplicate");
            }
        }
        first
    }

    fn change_notices(&self) -> Option<BoxStream<'static, String>> {
        self.links.relay.change_notices()
    }

    fn liveness(&self) -> Option<BoxStream<'static, Reachability>> {
        self.links.relay.liveness()
    }

    async fn is_connected(&self) -> bool {
        self.links.relay.is_connected().await
    }

    async fn publish_presence(
        &self,
        transport_key: Option<&[u8]>,
        candidates: &[String],
    ) -> Result<bool, LinkError> {
        self.links
            .relay
            .publish_presence(transport_key, candidates)
            .await
    }

    fn is_push_capable(&self) -> bool {
        self.links.relay.is_push_capable()
    }

    fn relay_state_rev(&self) -> Option<i64> {
        self.links.relay.relay_state_rev()
    }

    fn local_presence(&self) -> Option<(Vec<u8>, Vec<String>)> {
        self.links
            .direct
            .as_ref()
            .and_then(|direct| direct.local_presence())
    }

    async fn allow_peer(&self, peer: &DeviceAddr, transport_key: &[u8]) -> Result<(), LinkError> {
        if let Some(direct) = &self.links.direct {
            direct.allow_peer(peer, transport_key).await?;
        }
        self.links.relay.allow_peer(peer, transport_key).await
    }

    async fn revoke_peer(&self, peer: &DeviceAddr) -> Result<(), LinkError> {
        let direct = match &self.links.direct {
            Some(direct) => direct.revoke_peer(peer).await,
            None => Ok(()),
        };
        self.links.relay.revoke_peer(peer).await?;
        direct
    }

    async fn revoke_all_peers(&self) -> Result<(), LinkError> {
        let direct = match &self.links.direct {
            Some(direct) => direct.revoke_all_peers().await,
            None => Ok(()),
        };
        self.links.relay.revoke_all_peers().await?;
        direct
    }

    async fn update_peer_candidates(
        &self,
        peer: &DeviceAddr,
        transport_key: Option<&[u8]>,
        candidates: &[String],
    ) -> Result<(), LinkError> {
        let direct = match &self.links.direct {
            Some(direct) => {
                direct
                    .update_peer_candidates(peer, transport_key, candidates)
                    .await
            }
            None => Ok(()),
        };
        self.links
            .relay
            .update_peer_candidates(peer, transport_key, candidates)
            .await?;
        direct
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(seed: u8, link: LinkKind, cursor: u64) -> AckToken {
        AckToken {
            link,
            cursor,
            envelope_id: EnvelopeId::from_timestamp_and_random(1, [seed; 10]),
        }
    }

    #[test]
    fn dedup_window_parks_then_releases_and_acks_late_duplicates() {
        let mut w = DedupWindow::default();
        let first = token(1, LinkKind::Direct, 1);
        let dup = token(1, LinkKind::Relay, 7);
        assert!(matches!(
            w.observe(&first, Timestamp(0)),
            Verdict::Surface { .. }
        ));
        assert!(matches!(w.observe(&dup, Timestamp(10)), Verdict::Park));
        assert_eq!(
            w.acked(&first.envelope_id, Timestamp(15)),
            vec![dup.clone()]
        );
        assert!(matches!(w.observe(&dup, Timestamp(20)), Verdict::AckNow));
        // After ACKED_DEDUP_TTL_MS, a retry resurfaces so the engine can re-send a lost receipt.
        assert!(matches!(
            w.observe(&dup, Timestamp(15 + ACKED_DEDUP_TTL_MS + 1)),
            Verdict::Surface { .. }
        ));
    }

    #[test]
    fn dedup_window_resurfaces_stale_unacked_copies_and_is_bounded() {
        let mut w = DedupWindow::default();
        let first = token(2, LinkKind::Relay, 1);
        assert!(matches!(
            w.observe(&first, Timestamp(0)),
            Verdict::Surface { .. }
        ));
        assert!(matches!(
            w.observe(&first, Timestamp(PENDING_DEDUP_TTL_MS + 1)),
            Verdict::Surface { .. }
        ));
        for n in 0..(DEDUP_CAPACITY + 10) {
            let id = EnvelopeId::from_timestamp_and_random(n as u64 + 10, [3; 10]);
            w.acked(&id, Timestamp(n as u64));
        }
        assert!(w.entries.len() <= DEDUP_CAPACITY);
        assert!(w.order.len() <= DEDUP_CAPACITY * 2);
    }

    #[test]
    fn dedup_window_nacked_entry_at_capacity_does_not_self_evict_on_redelivery() {
        let mut w = DedupWindow::default();
        let e0_relay = token(9, LinkKind::Relay, 1);
        let e0_direct = token(9, LinkKind::Direct, 2);

        // Observe E0 then nack it (leaving its stale generation at the front of `order`).
        assert!(matches!(
            w.observe(&e0_relay, Timestamp(0)),
            Verdict::Surface { .. }
        ));
        assert!(w.nacked(&e0_relay.envelope_id).is_empty());

        // Fill DEDUP_CAPACITY - 1 distinct IDs so `order.len() == DEDUP_CAPACITY` with E0 at front.
        for n in 0..(DEDUP_CAPACITY - 1) {
            let id = EnvelopeId::from_timestamp_and_random(n as u64 + 100, [5; 10]);
            w.acked(&id, Timestamp(n as u64));
        }

        // Re-observing E0 from Relay must NOT self-evict, so Direct's copy is parked.
        assert!(matches!(
            w.observe(&e0_relay, Timestamp(10)),
            Verdict::Surface { .. }
        ));
        assert!(matches!(
            w.observe(&e0_direct, Timestamp(11)),
            Verdict::Park
        ));
    }
}
