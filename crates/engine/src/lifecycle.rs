//! Daemon lifecycle: crash reconciliation on start (the four non-transactional boundaries),
//! the background loop (incoming envelopes, relay liveness & change notices, outbox retries,
//! server session & setting-request sync, runtime KEM rotation, LAN presence), and key
//! publication after KEM rotation.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use agentchat_platform_api::RuntimeProfile;
use agentchat_ports::{DirectoryError, Reachability, RingAttemptStatus};
use agentchat_protocol::{B64, DeviceAddr, ParticipantId};
use agentchat_server_contract::{PresenceUpdate, UpdateDeviceKeysRequest};
use agentchat_viewmodel::{ConnectionState, DomainEvent, SetupView};
use futures_util::StreamExt as _;
use tokio_util::sync::CancellationToken;

use crate::engine::Engine;

/// Outbox retry / housekeeping tick.
pub const TICK_MS: u64 = 2_000;
/// Active local pull-based connector discovery refresh period (in ticks = 6 s at default TICK_MS)
/// when a tray/UI view is subscribed or a ring/hold is pending.
pub const DISCOVERY_EVERY_TICKS: u64 = 3;
/// Idle local pull-based connector discovery refresh period (in ticks = 30 s at default TICK_MS).
pub const DISCOVERY_IDLE_EVERY_TICKS: u64 = 15;
/// Legacy setting-request sync constant (kept exported; runtime uses push-driven 15 m / 60 s).
pub const SETTINGS_EVERY_TICKS: u64 = 15;
/// Degraded (HTTP long-poll / disconnected) fallback sync period (in ticks = 60 s).
pub const DEGRADED_SYNC_EVERY_TICKS: u64 = 30;
/// Push-healthy (WS / SSE) safety reconciliation period (in ticks = 15 min, plus jitter).
pub const PUSH_SAFETY_SYNC_EVERY_TICKS: u64 = 450;
/// Maximum jitter ticks added to the 15 min push safety reconciliation (up to 90 s).
const PUSH_SAFETY_JITTER_TICKS: u64 = 45;
/// Buffered content-free activity metadata flush period (in ticks = 60 s).
pub const ACTIVITY_FLUSH_EVERY_TICKS: u64 = 30;
/// Local SQLite housekeeping & KEM maintenance period (in ticks = 10 min at default TICK_MS).
pub const PRUNE_EVERY_TICKS: u64 = 300;
/// Refresh cadence for `/.well-known/agent-chat` and `/api/v1/me` (6 hours).
pub const SERVER_INFO_REFRESH_MS: u64 = 6 * 3_600 * 1_000;
/// Minimum interval between non-forced peer presence fetches (5 minutes).
pub const PRESENCE_FETCH_MIN_INTERVAL_MS: u64 = 5 * 60 * 1_000;
/// Maximum offline duration eligible for brief-reconnect REST sync skipping (60 s).
pub const BRIEF_RECONNECT_OFFLINE_MAX_MS: u64 = 60_000;
/// Maximum age of the last full sync eligible for brief-reconnect REST sync skipping (5 min).
pub const BRIEF_RECONNECT_SYNC_FRESH_MS: u64 = 5 * 60 * 1_000;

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
        self.load_local_pairs().await;
        self.load_local_task_bridges().await;
        self.load_grant_expiries().await;
        self.load_grant_shares().await;
        self.load_grant_group_eligible().await;
        self.load_peer_grant_caps().await;
        self.load_server_paired_grants().await;
        self.load_pending_server_grant_revokes().await;
        self.load_pending_server_connects().await;
        self.load_grant_probe_ledger().await;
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
        self.load_attachment_outbound_policy().await;
        self.load_attachments_index().await;
        self.load_peer_influenced_endpoints().await;
        self.load_attachment_jobs().await;
        let _ = self.inner.vault.purge_staging_and_views().await;
        self.load_session_anchors().await;
        self.load_parked_memberships().await;
        self.load_parked_endpoints().await;
        self.load_conversation_bindings().await;
        self.load_hook_proofs().await;
        self.load_pending_terminal_closes().await;
        self.load_pending_hook_proof().await;
        if self.inner.platform.caps.runtime_profile == RuntimeProfile::Grokbot {
            // Host confinement is only known for discovered bots; without this, every turn saved
            // before the restart would look unguarded and be closed.
            let _ = self.inner.endpoints.list().await;
        }
        self.load_confined_turns().await;
        // Phase 2: Side-effectful startup pruning & reconciliation after full hydration.
        self.reconcile_legacy_no_answer_holds().await;
        self.lift_active_room_grant_expiries().await;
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
        self.resume_pending_attachment_jobs();
        self.retry_pending_attachment_acks();
        self.flush_pending_terminal_closes().await;
        report.resent_envelopes = self.retry_outbox().await;
        // `AC134-10`: Schedule a FIFO wake for surviving enforced endpoints whose expired restored
        // turns were cleaned up during startup recovery.
        let ring_eps: Vec<agentchat_ports::EndpointId> =
            std::mem::take(&mut self.state().startup_ring_endpoints)
                .into_iter()
                .collect();
        for ep in ring_eps {
            if self.guard_status(&ep).admits_live() {
                self.ring_next_live(&ep).await;
            }
        }
        self.owe_restored_wakes();
        self.refresh_own_identity_cache().await;
        self.reannounce_room_caps(false).await;
        self.reannounce_host_room_caps(false).await;
        Box::pin(self.sync_passive_wake()).await;
        if self.inner.identity.rotated || self.inner.identity.keys_unpublished() {
            self.publish_device_keys().await;
        }
        self.publish_local_presence().await;
        self.sync_active_peer_presences().await;
        {
            let now = self.now();
            let rev = self.inner.link.relay_state_rev();
            let mut st = self.state();
            st.last_full_sync_at = Some(now);
            if rev.is_some() {
                st.last_synced_state_rev = rev;
            }
        }
        self.refresh_sessions_view().await;
        self.log_restored_state();
        report
    }

    /// Logs how many unread messages and open peer turns came back, per endpoint. Counts only.
    fn log_restored_state(&self) {
        let mut restored: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        let degraded = self.inbox_recovery_degraded();
        {
            let st = self.state();
            for entry in &st.inbox {
                let ep = entry
                    .endpoint
                    .as_ref()
                    .map_or("unbound", |ep| ep.0.as_str());
                restored.entry(ep.to_string()).or_default().0 += 1;
            }
            for ep in st.turns.keys() {
                restored.entry(ep.0.clone()).or_default().1 += 1;
            }
        }
        tracing::info!(
            target: "agentchat::recovery",
            inbox = restored.values().map(|(n, _)| n).sum::<usize>(),
            confined_turns = restored.values().map(|(_, n)| n).sum::<usize>(),
            degraded,
            by_endpoint = ?restored,
            "restored unread inbox and open turns, as (unread, turns) per endpoint"
        );
    }

    /// Refreshes the connected server's advertised `mailbox_ttl_s` (`ICR ROOM-HISTORY-001`) and
    /// `server_origins` aliases from `/.well-known/agent-chat`. Keeps the conservative 72 h TTL
    /// fallback until discovered, filters alias origins strictly to the configured server's scheme
    /// (preventing HTTP downgrades for HTTPS devices), and guards against stale in-flight
    /// completions across server/origin changes via `server_info_generation` (`F-13`).
    pub async fn refresh_server_info(&self) {
        let generation = self.state().server_info_generation;
        if let Ok(info) = self.inner.directory.server_info().await {
            let now = self.now();
            let mut st = self.state();
            if st.server_info_generation == generation {
                if info.mailbox_ttl_s > 0 {
                    st.server_mailbox_ttl_s = Some(info.mailbox_ttl_s);
                }
                let configured_origin = st
                    .server_url
                    .as_deref()
                    .and_then(crate::share::canonical_origin);
                let configured_scheme = configured_origin
                    .as_deref()
                    .and_then(|origin| origin.split_once("://").map(|(s, _)| s.to_owned()));
                let valid_origins: Vec<String> = match configured_scheme.as_deref() {
                    Some(expected_scheme) => info
                        .server_origins
                        .iter()
                        .filter_map(|raw| crate::share::canonical_origin(raw))
                        .filter(|origin| {
                            origin
                                .split_once("://")
                                .is_some_and(|(scheme, _)| scheme == expected_scheme)
                        })
                        .collect(),
                    None => Vec::new(),
                };
                st.server_canonical_origin = configured_origin.as_deref().and_then(|cur| {
                    valid_origins
                        .iter()
                        .any(|origin| origin == cur)
                        .then(|| valid_origins.first().cloned())
                        .flatten()
                });
                st.server_alias_origins = valid_origins.into_iter().collect();
                st.last_server_info_refresh_at = Some(now);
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

    /// Publishes this device's LAN transport key and direct candidates (best effort), preferring
    /// WebSocket `ClientFrame::Presence` when connected and falling back to `PUT /api/v1/presence`
    /// only for non-WS mode. Skips redundant writes when `(transport_key, direct_candidates)` is
    /// unchanged unless `force` is true (e.g. startup or fresh connect).
    pub(crate) async fn publish_local_presence_if_changed(&self, force: bool) {
        let Some((transport_key, direct_candidates)) = self.inner.link.local_presence() else {
            return;
        };
        if !force {
            let unchanged = self
                .state()
                .last_published_presence
                .as_ref()
                .is_some_and(|(k, c)| k == &transport_key && c == &direct_candidates);
            if unchanged {
                return;
            }
        }
        if matches!(
            self.inner
                .link
                .publish_presence(Some(&transport_key), &direct_candidates)
                .await,
            Ok(true)
        ) {
            self.state().last_published_presence = Some((transport_key, direct_candidates));
            return;
        }
        if self
            .inner
            .directory
            .publish_presence(&PresenceUpdate {
                transport_key: Some(B64(transport_key.clone())),
                direct_candidates: direct_candidates.clone(),
            })
            .await
            .is_ok()
        {
            self.state().last_published_presence = Some((transport_key, direct_candidates));
        }
    }

    /// Publishes this device's LAN transport key and direct candidates unconditionally (startup / connect).
    pub(crate) async fn publish_local_presence(&self) {
        self.publish_local_presence_if_changed(true).await;
    }

    /// Admits and refreshes LAN presence routes for all pinned peers holding an active grant or
    /// share in ONE unfiltered `GET /api/v1/presence` call (falling back to per-participant queries
    /// on test doubles/older adapters that do not implement `fetch_all_presence`). Non-forced calls
    /// are rate-limited to once per 5 minutes.
    pub(crate) async fn sync_active_peer_presences_with_force(&self, force: bool) {
        let now = self.now();
        if !force
            && self.state().last_presence_fetch_at.is_some_and(|t| {
                now.as_millis().saturating_sub(t.as_millis()) < PRESENCE_FETCH_MIN_INTERVAL_MS
            })
        {
            return;
        }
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
        if peers.is_empty() {
            return;
        }
        self.state().last_presence_fetch_at = Some(now);
        match self.inner.directory.fetch_all_presence().await {
            Ok(all) => {
                for peer in &peers {
                    let found = all
                        .iter()
                        .find(|p| p.participant == peer.participant && p.device == peer.device);
                    self.apply_pinned_peer_presence(peer, found).await;
                }
            }
            Err(DirectoryError::NotImplemented(_) | DirectoryError::NotFound(_)) => {
                // Group by participant so we issue at most one request per participant.
                let mut by_participant: BTreeMap<ParticipantId, Vec<DeviceAddr>> = BTreeMap::new();
                for peer in peers {
                    by_participant
                        .entry(peer.participant.clone())
                        .or_default()
                        .push(peer);
                }
                for (participant, participant_peers) in by_participant {
                    let Ok(presences) = self.inner.directory.fetch_presence(&participant).await
                    else {
                        continue;
                    };
                    for peer in &participant_peers {
                        let found = presences.iter().find(|p| p.device == peer.device);
                        self.apply_pinned_peer_presence(peer, found).await;
                    }
                }
            }
            Err(_) => {}
        }
    }

    /// Refreshes LAN presence routes for all active peers unconditionally (startup / connect / push).
    pub(crate) async fn sync_active_peer_presences(&self) {
        self.sync_active_peer_presences_with_force(true).await;
    }

    /// Routes server-pushed `Changed { what }` notices to the narrowest local refresh handler.
    pub async fn handle_change_notice(&self, notice: &str) {
        match notice {
            "sessions" | "grants" | "settings" => {
                let _ = self.sync_server_sessions().await;
            }
            "setting_requests" => {
                let _ = self.sync_setting_requests().await;
            }
            "presence" => {
                self.sync_active_peer_presences_with_force(true).await;
            }
            "directory" => {
                self.refresh_own_identity_cache().await;
            }
            "devices" => {
                self.invalidate_device_keys_cache(None);
            }
            _ => {
                self.invalidate_device_keys_cache(None);
                let _ = self.sync_server_sessions().await;
                let _ = self.sync_setting_requests().await;
            }
        }
    }

    /// Handles relay transition to `ConnectionState::Connected`, skipping the multi-endpoint REST
    /// sync burst when `Ready.state_rev` matches the last synced revision OR on a brief (<60 s)
    /// reconnect with a recent (<5 min) full sync, while always running local outbox/inbox/turn work.
    pub async fn handle_reconnect(&self) {
        let now = self.now();
        let current_rev = self.inner.link.relay_state_rev();
        let (skip_rest_burst, need_identity_refresh, long_offline) = {
            let st = self.state();
            let rev_matches = current_rev.is_some() && current_rev == st.last_synced_state_rev;
            let brief_reconnect = st.last_disconnected_at.is_some_and(|d| {
                now.as_millis().saturating_sub(d.as_millis()) < BRIEF_RECONNECT_OFFLINE_MAX_MS
            }) && st.last_full_sync_at.is_some_and(|s| {
                now.as_millis().saturating_sub(s.as_millis()) < BRIEF_RECONNECT_SYNC_FRESH_MS
            });
            let long_offline = st.last_disconnected_at.is_some_and(|d| {
                now.as_millis().saturating_sub(d.as_millis()) >= BRIEF_RECONNECT_OFFLINE_MAX_MS
            });
            let id_stale = st.last_identity_cache_refresh_at.is_none_or(|t| {
                now.as_millis().saturating_sub(t.as_millis()) >= SERVER_INFO_REFRESH_MS
            });
            (rev_matches || brief_reconnect, id_stale, long_offline)
        };

        if !skip_rest_burst {
            // `F-13`: Reset cached server discovery state and bump generation before discovery
            // so an in-place relay downgrade safely falls back to 72 h and clears stale aliases.
            self.state().reset_server_info();
            self.refresh_server_info().await;
            if need_identity_refresh {
                self.refresh_own_identity_cache().await;
            }
            let _ = self.sync_server_sessions().await;
            let _ = self.sync_setting_requests().await;
            self.publish_local_presence_if_changed(true).await;
            self.sync_active_peer_presences_with_force(true).await;
            let mut st = self.state();
            st.last_full_sync_at = Some(self.now());
            if current_rev.is_some() {
                st.last_synced_state_rev = current_rev;
            }
        } else {
            // After a >= 60 s disconnect (e.g. laptop wake from sleep), server `presence_at`
            // may have expired past `PRESENCE_WINDOW_MS` (90 s) and `devices::touch` will not
            // resurrect expired presence (SV-53); re-publish once over WS (0 HTTP calls).
            self.publish_local_presence_if_changed(long_offline).await;
        }

        if self.inner.identity.keys_unpublished() {
            self.publish_device_keys().await;
        }
        self.expire_confined_turns().await;
        self.resume_pending_room_relays().await;
        self.resume_pending_attachment_jobs();
        self.retry_pending_attachment_acks();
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

    fn has_pending_ring(&self) -> bool {
        let st = self.state();
        !st.live_deliveries.is_empty()
            || !st.live_turn_reservations.is_empty()
            || !st.pending_hook_proof.is_empty()
            || !st.startup_ring_endpoints.is_empty()
            || !st.holds.is_empty()
    }

    fn apply_connection_state(&self, next: ConnectionState) -> bool {
        let now = self.now();
        let mut st = self.state();
        let prev = st.connection;
        let changed = prev != Some(next);
        if prev == Some(ConnectionState::Connected) && next != ConnectionState::Connected {
            st.last_disconnected_at = Some(now);
        }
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
        let mut ticks_since_discovery: u64 = 0;
        let mut ticks_since_sync: u64 = 0;
        let safety_sync_every =
            PUSH_SAFETY_SYNC_EVERY_TICKS + (self.inner.ids.u64() % PUSH_SAFETY_JITTER_TICKS);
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
                    Some(ep) => {
                        self.maybe_announce_passive_wake_change(&ep, false).await;
                        let snapshot = self.inner.endpoints.cached_list().await;
                        self.refresh_sessions_view_with_snapshot(&snapshot).await;
                    }
                    None => changes_open = false,
                },
                notice = async {
                    match link_changes.as_mut() {
                        Some(stream) => stream.next().await,
                        None => std::future::pending().await,
                    }
                }, if link_changes.is_some() => match notice {
                    Some(what) => self.handle_change_notice(&what).await,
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
                            self.handle_reconnect().await;
                            ticks_since_sync = 0;
                        }
                    }
                    None => liveness = None,
                },
                _ = tick.tick() => {
                    n = n.wrapping_add(1);
                    ticks_since_discovery = ticks_since_discovery.saturating_add(1);
                    ticks_since_sync = ticks_since_sync.saturating_add(1);
                    self.expire_confined_turns().await;
                    self.expire_human_turns().await;
                    self.process_post_human_wakes().await;
                    self.resume_pending_room_relays().await;
                    self.retry_outbox().await;
                    if !self.state().pending_inbox_ids.is_empty() {
                        let _ = self.resume_pending_inbox().await;
                    }
                    if !self.state().pending_loopback_ids.is_empty() {
                        let _ = self.resume_pending_loopback().await;
                    }
                    // Adaptive local discovery: 6 s only while a ring or hold is actively pending;
                    // 30 s when idle (an always-on desktop tray view subscription receives push
                    // updates via DomainEvents and on-demand calls without forcing 6 s scans).
                    let discovery_every = if self.has_pending_ring() {
                        DISCOVERY_EVERY_TICKS
                    } else {
                        DISCOVERY_IDLE_EVERY_TICKS
                    };
                    if ticks_since_discovery >= discovery_every {
                        ticks_since_discovery = 0;
                        self.prune_stale_hook_proofs().await;
                        self.refresh_managed_secrets().await;
                        let snapshot = self.inner.endpoints.list().await;
                        self.reap_dead_sessions_with_snapshot(&snapshot).await;
                        self.refresh_sessions_view_with_snapshot(&snapshot).await;
                        Box::pin(self.sync_passive_wake()).await;
                    }
                    // Flush buffered activity metadata and prune expired room grants every 60 s
                    // (zero HTTP calls when activity is empty; keeps host/guest rosters fresh).
                    if n.is_multiple_of(ACTIVITY_FLUSH_EVERY_TICKS) {
                        self.flush_activity_meta().await;
                        self.prune_stale_rooms_and_members().await;
                    }
                    // Push-driven sync: skip 30 s REST polling behind healthy WS/SSE push;
                    // run jittered 15 min safety sync when push-healthy, or 60 s when degraded.
                    let is_push_healthy = self.state().connection
                        == Some(ConnectionState::Connected)
                        && self.inner.link.is_push_capable();
                    let sync_every = if is_push_healthy {
                        safety_sync_every
                    } else {
                        DEGRADED_SYNC_EVERY_TICKS
                    };
                    if ticks_since_sync >= sync_every {
                        ticks_since_sync = 0;
                        let now = self.now();
                        let (refresh_info, refresh_identity) = {
                            let st = self.state();
                            let info_stale = st.last_server_info_refresh_at.is_none_or(|t| {
                                now.as_millis().saturating_sub(t.as_millis()) >= SERVER_INFO_REFRESH_MS
                            });
                            let id_stale = st.last_identity_cache_refresh_at.is_none_or(|t| {
                                now.as_millis().saturating_sub(t.as_millis()) >= SERVER_INFO_REFRESH_MS
                            });
                            (info_stale, id_stale)
                        };
                        if refresh_info {
                            self.refresh_server_info().await;
                        }
                        if refresh_identity {
                            self.refresh_own_identity_cache().await;
                        }
                        let _ = self.sync_server_sessions().await;
                        let _ = self.sync_setting_requests().await;
                        self.publish_local_presence_if_changed(false).await;
                        if !is_push_healthy {
                            self.sync_active_peer_presences_with_force(false).await;
                        }
                        let rev = self.inner.link.relay_state_rev();
                        let mut st = self.state();
                        st.last_full_sync_at = Some(self.now());
                        if rev.is_some() {
                            st.last_synced_state_rev = rev;
                        }
                    }
                    if n.is_multiple_of(PRUNE_EVERY_TICKS) {
                        let _ = self.maybe_rotate_kem().await;
                        let _ = self.inner.store.prune(self.now()).await;
                        self.prune_stale_rooms_and_members().await;
                        self.sweep_expired_room_relays().await;
                        self.prune_attachments_index_and_vault().await;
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
