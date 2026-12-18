//! Daemon lifecycle: crash reconciliation on start (the four non-transactional boundaries),
//! the background loop (incoming envelopes, relay liveness & change notices, outbox retries,
//! server session & setting-request sync, runtime KEM rotation, LAN presence), and key
//! publication after KEM rotation.

use std::collections::BTreeSet;
use std::time::Duration;

use agentchat_ports::{Reachability, RingAttemptStatus};
use agentchat_protocol::{B64, DeviceAddr};
use agentchat_server_contract::{PresenceUpdate, UpdateDeviceKeysRequest};
use agentchat_viewmodel::{ConnectionState, DomainEvent, SetupView};
use futures_util::StreamExt as _;
use tokio_util::sync::CancellationToken;

use crate::engine::Engine;

/// Outbox retry / housekeeping tick.
pub const TICK_MS: u64 = 2_000;
/// Local pull-based connector discovery refresh period (in ticks = 6 s at default TICK_MS).
pub const DISCOVERY_EVERY_TICKS: u64 = 3;
/// Setting-request, server-session & peer LAN presence sync period (in ticks = 30 s).
pub const SETTINGS_EVERY_TICKS: u64 = 15;
/// Local SQLite housekeeping prune period (in ticks = 10 min at default TICK_MS).
pub const PRUNE_EVERY_TICKS: u64 = 300;

/// What `reconcile_on_start` repaired.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reconciliation {
    pub uncertain_rings: usize,
    pub restored_holds: usize,
    pub tampered_holds: u32,
    pub resumed_envelopes: usize,
    pub resent_envelopes: usize,
}

fn reachability_to_connection(reach: Reachability) -> ConnectionState {
    match reach {
        Reachability::Online => ConnectionState::Connected,
        Reachability::Degraded => ConnectionState::Reconnecting,
        Reachability::Offline => ConnectionState::Disconnected,
    }
}

impl Engine {
    /// Crash recovery: (4) any ring stuck in `dispatching` becomes `DeliveryUncertain` and is
    /// NEVER retried on another rung; MAC-verified holds are restored; open owner shares,
    /// pending redeems, tainted leases, rate counters, outbox metadata, and outbound tickets
    /// are reloaded; (3) unprocessed inbox rows are resumed; (1)/(2) due outbox envelopes are
    /// re-sent with their identical `EnvelopeId`.
    pub async fn reconcile_on_start(&self) -> Reconciliation {
        let mut report = Reconciliation::default();
        if let Ok(stuck) = self.inner.store.incomplete_ring_attempts().await {
            for attempt in stuck {
                let _ = self
                    .inner
                    .store
                    .finish_ring_attempt(&attempt.id, RingAttemptStatus::Uncertain)
                    .await;
                self.state()
                    .uncertain_ring_tasks
                    .insert(attempt.task.clone());
                self.mark_delivery_uncertain(&attempt.task).await;
                report.uncertain_rings += 1;
            }
        }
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
        self.load_own_devices().await;
        self.load_local_pairs().await;
        self.load_local_task_bridges().await;
        self.load_grant_expiries().await;
        self.load_grant_shares().await;
        self.load_grant_group_eligible().await;
        self.load_peer_grant_caps().await;
        self.load_server_paired_grants().await;
        self.load_pending_server_grant_revokes().await;
        self.load_pending_server_connects().await;
        self.load_rooms().await;
        self.load_room_history().await;
        self.load_room_relays().await;
        let before = self.state().holds.len();
        report.tampered_holds = self.restore_holds().await;
        report.restored_holds = self.state().holds.len().saturating_sub(before);
        self.load_owner_shares().await;
        self.load_pending_redeems().await;
        self.load_session_grants().await;
        self.load_revoked_received().await;
        // Phase 1: Complete full state hydration BEFORE any side-effectful cleanup (`T-06` / `AST-061`)
        // so `prune_stale_rooms_and_members` never persists an empty inbox or outbox_meta!
        self.load_leases().await;
        self.load_rate_state().await;
        self.load_outbox_meta().await;
        self.load_outbound_tickets().await;
        self.load_inbound_tickets().await;
        self.load_live_deliveries().await;
        self.load_inbox().await;
        self.load_dirty_session_sync().await;
        self.load_account_action_policy().await;
        self.load_session_anchors().await;
        self.load_hook_proofs().await;
        self.load_pending_terminal_closes().await;
        self.load_pending_hook_proof().await;
        self.load_confined_turns().await;
        // Phase 2: Side-effectful startup pruning & reconciliation after full hydration.
        self.reconcile_legacy_no_answer_holds().await;
        self.prune_stale_rooms_and_members().await;
        self.reap_dead_sessions().await;
        self.expire_pending_hook_proof().await;
        let _ = self.inner.store.prune(self.now()).await;
        let server_url = self.state().server_url.clone();
        // Verify stored enrollment/bearer origin matches the active server URL (ES-14).
        let current_origin = server_url
            .as_deref()
            .and_then(crate::share::canonical_origin);
        let bound_origin = self
            .inner
            .identity
            .enrolled_server()
            .as_deref()
            .and_then(crate::share::canonical_origin);
        let bearer_origin = self
            .inner
            .platform
            .secrets
            .get("agentchat/bearer-origin")
            .await
            .ok()
            .flatten()
            .and_then(|raw| String::from_utf8(raw.to_vec()).ok())
            .as_deref()
            .and_then(crate::share::canonical_origin);
        let origin_mismatch = current_origin.is_some()
            && ((bound_origin.is_some() && bound_origin != current_origin)
                || (bearer_origin.is_some() && bearer_origin != current_origin));
        if origin_mismatch {
            let _ = self.inner.directory.clear_credentials().await;
            self.inner.identity.mark_unenrolled_in_memory();
            self.remove_server_url_mirror();
        }
        let is_signed_out = self
            .inner
            .platform
            .secrets
            .get("agentchat/signed-out")
            .await
            .ok()
            .flatten()
            .is_some();
        if is_signed_out && !self.is_enrolled() {
            self.remove_server_url_mirror();
        } else if let Some(ref server) = server_url
            && !server.trim().is_empty()
            && !server.contains("unconfigured.invalid")
        {
            self.write_server_url_mirror(server);
        }
        if self.is_enrolled()
            && let Some(server) = server_url
        {
            self.inner
                .views
                .emit(&DomainEvent::SetupUpdated(SetupView::Ready {
                    account: self.display_name(),
                    server,
                    device_fp: agentchat_crypto::safety_number(&self.public_keys()),
                }));
        } else if let Some(server) = server_url {
            self.inner
                .views
                .emit(&DomainEvent::SetupUpdated(SetupView::EnterServer {
                    default_url: Some(server),
                    error: None,
                }));
        }
        self.refresh_server_info().await;
        report.resumed_envelopes = self.resume_pending_inbox().await;
        report.resumed_envelopes += self.resume_pending_loopback().await;
        report.resumed_envelopes += self.resume_pending_answer_jobs().await;
        self.resume_pending_room_relays().await;
        self.flush_pending_terminal_closes().await;
        report.resent_envelopes = self.retry_outbox().await;
        // `AC134-10`: Schedule a FIFO wake for surviving enforced endpoints whose expired restored
        // turns were cleaned up during startup recovery.
        let ring_eps: Vec<agentchat_ports::EndpointId> =
            std::mem::take(&mut self.state().startup_ring_endpoints)
                .into_iter()
                .collect();
        for ep in ring_eps {
            if self.guard_status(&ep) == agentchat_policy::GuardStatus::Enforced {
                self.ring_next_live(&ep).await;
            }
        }
        self.refresh_own_identity_cache().await;
        self.reannounce_room_caps(false).await;
        self.reannounce_host_room_caps(false).await;
        if self.inner.identity.rotated || self.inner.identity.keys_unpublished() {
            self.publish_device_keys().await;
        }
        self.publish_local_presence().await;
        self.sync_active_peer_presences().await;
        self.refresh_sessions_view().await;
        report
    }

    /// Refreshes the connected server's advertised `mailbox_ttl_s` from `/.well-known/agent-chat`
    /// (`ICR ROOM-HISTORY-001`). Keeps the conservative 72 h fallback until discovered and guards
    /// against stale in-flight completions across server/origin changes via `server_info_generation` (`F-13`).
    pub async fn refresh_server_info(&self) {
        let generation = self.state().server_info_generation;
        if let Ok(info) = self.inner.directory.server_info().await
            && info.mailbox_ttl_s > 0
        {
            let mut st = self.state();
            if st.server_info_generation == generation {
                st.server_mailbox_ttl_s = Some(info.mailbox_ttl_s);
            }
        }
    }

    /// Publishes device keys to the directory; clears the persisted `keys_unpublished` retry flag
    /// ONLY when publication succeeds for the exact active KEM generation.
    pub async fn publish_device_keys(&self) {
        let keys = self.public_keys();
        let published_kem = keys.kem_key_id.clone();
        if self
            .inner
            .directory
            .update_device_keys(&UpdateDeviceKeysRequest { keys })
            .await
            .is_ok()
        {
            let _ = self
                .inner
                .identity
                .mark_keys_published_for(self.inner.platform.secrets.as_ref(), &published_kem)
                .await;
        }
    }

    /// Checks whether runtime KEM rotation is due (within `KEM_ROTATION_LEAD_S` of expiry),
    /// independently prunes retained KEM seeds whose 14-day retention window has elapsed, and
    /// publishes updated device keys if rotated or previously unpublished.
    pub async fn maybe_rotate_kem(&self) -> bool {
        let rotated = match self
            .inner
            .identity
            .rotate_kem_if_due(self.inner.platform.secrets.as_ref(), &self.inner.ids)
            .await
        {
            Ok(r) => r,
            Err(err) => {
                tracing::warn!(target: "agentchat::identity", %err, "runtime KEM rotation failed");
                false
            }
        };
        if let Err(err) = self
            .inner
            .identity
            .prune_expired_kems(self.inner.platform.secrets.as_ref(), self.now())
            .await
        {
            tracing::warn!(target: "agentchat::identity", %err, "retained KEM pruning failed");
        }
        if rotated || self.inner.identity.keys_unpublished() {
            self.publish_device_keys().await;
        }
        rotated
    }

    /// Publishes this device's LAN transport key and direct candidates to the directory (best effort).
    pub(crate) async fn publish_local_presence(&self) {
        let Some((transport_key, direct_candidates)) = self.inner.link.local_presence() else {
            return;
        };
        let _ = self
            .inner
            .directory
            .publish_presence(&PresenceUpdate {
                transport_key: Some(B64(transport_key)),
                direct_candidates,
            })
            .await;
    }

    /// Admits and refreshes LAN presence routes for all pinned peers holding an active grant or share.
    pub(crate) async fn sync_active_peer_presences(&self) {
        let mut peers: BTreeSet<DeviceAddr> = BTreeSet::new();
        let active_grants = self.active_grants_by_session().await;
        for ids in active_grants.values() {
            for id in ids {
                if let Ok(Some(g)) = self.inner.store.grant(id).await {
                    for d in g.grantee_devices {
                        peers.insert(d);
                    }
                }
            }
        }
        let revoked_received = self.state().revoked_received.clone();
        if let Ok(received) = self.inner.store.list_received_shares().await {
            for r in received {
                if !revoked_received.contains(&r.grant) {
                    peers.insert(r.owner);
                }
            }
        }
        for peer in peers {
            self.sync_pinned_peer_presence(&peer).await;
        }
    }

    fn apply_connection_state(&self, next: ConnectionState) -> bool {
        let mut st = self.state();
        let changed = st.connection != Some(next);
        st.connection = Some(next);
        drop(st);
        if changed {
            self.inner
                .views
                .emit(&DomainEvent::ConnectionChanged { state: next });
            self.bump();
        }
        changed
    }

    /// Background loop: drains incoming envelopes, handles relay liveness & change notices,
    /// retries the outbox, rotates KEM keys, and syncs server sessions & setting requests.
    pub async fn run_background(self, shutdown: CancellationToken) {
        self.run_background_every(shutdown, Duration::from_millis(TICK_MS))
            .await;
    }

    /// [`Engine::run_background`] with an explicit housekeeping period (tests use a long period
    /// to drive retries deterministically).
    pub async fn run_background_every(self, shutdown: CancellationToken, period: Duration) {
        let mut incoming = self.inner.link.incoming();
        let mut loopback_rx = self
            .inner
            .local_loopback_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let mut changes = self.inner.endpoints.changes();
        let mut changes_open = true;
        let mut link_changes = self.inner.link.change_notices();
        let mut liveness = self.inner.link.liveness();
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        let mut n: u64 = 0;
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = self.inner.shutdown.cancelled() => break,
                env = async {
                    match loopback_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if loopback_rx.is_some() => match env {
                    Some(env) => { let _ = self.handle_local_loopback(env).await; }
                    None => loopback_rx = None,
                },
                item = incoming.next() => match item {
                    Some(env) => { let _ = self.handle_incoming(env).await; }
                    None => break,
                },
                item = changes.next(), if changes_open => match item {
                    Some(_) => self.refresh_sessions_view().await,
                    None => changes_open = false,
                },
                notice = async {
                    match link_changes.as_mut() {
                        Some(stream) => stream.next().await,
                        None => std::future::pending().await,
                    }
                }, if link_changes.is_some() => match notice {
                    Some(_) => {
                        let _ = self.sync_server_sessions().await;
                        let _ = self.sync_setting_requests().await;
                    }
                    None => link_changes = None,
                },
                reach = async {
                    match liveness.as_mut() {
                        Some(stream) => stream.next().await,
                        None => std::future::pending().await,
                    }
                }, if liveness.is_some() => match reach {
                    Some(reach) => {
                        let next = reachability_to_connection(reach);
                        let changed = self.apply_connection_state(next);
                        if changed && next == ConnectionState::Connected {
                            // `F-13`: Reset cached server TTL and bump generation before discovery
                            // so an in-place relay downgrade safely falls back to 72 h on failure.
                            {
                                let mut st = self.state();
                                st.server_mailbox_ttl_s = None;
                                st.server_info_generation =
                                    st.server_info_generation.wrapping_add(1);
                            }
                            self.refresh_server_info().await;
                            let _ = self.sync_server_sessions().await;
                            let _ = self.sync_setting_requests().await;
                            self.publish_local_presence().await;
                            self.sync_active_peer_presences().await;
                            if self.inner.identity.keys_unpublished() {
                                self.publish_device_keys().await;
                            }
                            self.expire_confined_turns().await;
                            self.resume_pending_room_relays().await;
                            self.retry_outbox().await;
                            if !self.state().pending_inbox_ids.is_empty() {
                                let _ = self.resume_pending_inbox().await;
                            }
                            if !self.state().pending_loopback_ids.is_empty() {
                                let _ = self.resume_pending_loopback().await;
                            }
                            self.reannounce_room_caps(true).await;
                            self.reannounce_host_room_caps(true).await;
                            self.request_room_history_catchup_all().await;
                        }
                    }
                    None => liveness = None,
                },
                _ = tick.tick() => {
                    n = n.wrapping_add(1);
                    self.expire_confined_turns().await;
                    self.resume_pending_room_relays().await;
                    self.retry_outbox().await;
                    if !self.state().pending_inbox_ids.is_empty() {
                        let _ = self.resume_pending_inbox().await;
                    }
                    if !self.state().pending_loopback_ids.is_empty() {
                        let _ = self.resume_pending_loopback().await;
                    }
                    let _ = self.maybe_rotate_kem().await;
                    if n % DISCOVERY_EVERY_TICKS == 1 {
                        self.prune_stale_hook_proofs().await;
                        self.reap_dead_sessions().await;
                        self.refresh_sessions_view().await;
                    }
                    if n % SETTINGS_EVERY_TICKS == 1 {
                        self.refresh_server_info().await;
                        self.refresh_own_identity_cache().await;
                        let _ = self.sync_server_sessions().await;
                        let _ = self.sync_setting_requests().await;
                        self.publish_local_presence().await;
                        self.sync_active_peer_presences().await;
                    }
                    if n.is_multiple_of(PRUNE_EVERY_TICKS) {
                        let _ = self.inner.store.prune(self.now()).await;
                        self.sweep_expired_room_relays().await;
                        self.prune_terminal_tickets();
                    }
                }
            }
        }
        if let Some(rx) = loopback_rx {
            *self
                .inner
                .local_loopback_rx
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(rx);
        }
    }
}
