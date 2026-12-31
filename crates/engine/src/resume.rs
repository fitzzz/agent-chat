//! Durable session parking & kernel-attested conversation-ID resume.
//!
//! Distinguishes **explicit human close** (`close_session`, `agentchat close`/`stop`, tray Stop,
//! explicit revoke) from **unintentional/implicit process exit** (harness exit, `SessionEnd` hook,
//! closed Herdr/Paseo/T3 tab, laptop sleep/reboot):
//!
//! - On implicit exit, [`Engine::park_dead_endpoint`] IMMEDIATELY releases active confined turns
//!   (`ReleaseReason::OwnerStopped`) and clears ephemeral PID anchors, hook proofs, and tainted
//!   leases (zero stale confinement or PID-reuse risk), then **parks** all active shared sessions
//!   (hosted 1:1, hosted group rooms, guest 1:1, guest group rooms, local pairs) instead of
//!   revoking share links on the server or kicking out peers.
//! - Hosted group rooms mark `HostRoom.host_disconnected_since` and broadcast `Control::RoomState`
//!   (reusing ICR ROOM-PRESENCE-001) so peers see a calm offline notice and stay connected.
//! - When the user resumes the same conversation (`agy resume`, `claude --resume`, `codex resume`),
//!   kernel-attested conversation identity (Law L9: `ProcessInspector` env/cmdline/ancestry and
//!   harness-verified hook payloads — NEVER caller-supplied MCP tool arguments) transparently
//!   rebinds the parked endpoint's sessions, rooms, grants, tickets, inbox, and pending hook-proof
//!   queue onto the resumed process's live endpoint, guarded by workspace-root parity.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use agentchat_ipc_contract::ShimContext;
use agentchat_platform_api::{Pid, ProcessInfo, ProcessInspector};
use agentchat_policy::confine::HarnessKind;
use agentchat_ports::EndpointId;
use agentchat_protocol::{GrantId, TaskId, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::engine::{Engine, EngineError};
use crate::live::{
    ReleaseReason, is_host_managed_endpoint, is_managed_bot_endpoint, proc_matches_harness,
    resolve_hook_process,
};

/// Encrypted `SecretStore` key persisting parked endpoints across daemon restarts.
pub const PARKED_ENDPOINTS_SECRET_KEY: &str = "agentchat/parked-endpoints";
const PARKED_ENDPOINTS_AAD: &[u8] = b"agentchat/v1/parked-endpoints";

/// Encrypted `SecretStore` key persisting live verified conversation bindings across restarts.
pub const CONVERSATION_BINDINGS_SECRET_KEY: &str = "agentchat/conversation-bindings";
const CONVERSATION_BINDINGS_AAD: &[u8] = b"agentchat/v1/conversation-bindings";

/// Kernel-attested conversation identity scoped by harness kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationKey {
    pub harness: HarnessKind,
    pub id: String,
}

/// Verified conversation + workspace metadata observed on a live endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationBinding {
    pub conversation: ConversationKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<PathBuf>,
    pub updated_at: Timestamp,
}

/// An endpoint whose harness process exited implicitly while its shared sessions stay alive
/// (offline / parked) until resumed or explicitly closed by the human.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkedEndpoint {
    pub since: Timestamp,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<ConversationKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<PathBuf>,
}

/// Validates a harness conversation/session/thread token: 8..=128 ASCII alphanumeric, `-`, or `_`
/// characters, never starting with `-` (so CLI flags are never mistaken for IDs).
#[must_use]
pub(crate) fn valid_conversation_id(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let len = trimmed.len();
    ((8..=128).contains(&len)
        && !trimmed.starts_with('-')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then_some(trimmed)
}

fn harness_env_var(harness: HarnessKind) -> &'static str {
    match harness {
        HarnessKind::Agy => "ANTIGRAVITY_CONVERSATION_ID",
        HarnessKind::Claude => "CLAUDE_CODE_SESSION_ID",
        HarnessKind::Codex => "CODEX_THREAD_ID",
    }
}

fn detect_harness_in_proc(proc: &ProcessInfo) -> Option<HarnessKind> {
    [HarnessKind::Agy, HarnessKind::Claude, HarnessKind::Codex]
        .into_iter()
        .find(|&kind| proc_matches_harness(proc, kind))
}

/// Extracts a conversation/session/thread ID from a kernel-inspected harness process's `cmdline`.
#[must_use]
pub(crate) fn extract_cmdline_conversation(
    harness: HarnessKind,
    cmdline: &[String],
) -> Option<String> {
    let args = cmdline.get(1..)?;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match harness {
            HarnessKind::Agy => {
                for prefix in ["--conversation=", "--resume=", "-r="] {
                    if let Some(val) = arg.strip_prefix(prefix)
                        && let Some(valid) = valid_conversation_id(val)
                    {
                        return Some(valid.to_string());
                    }
                }
                if matches!(arg, "--conversation" | "--resume" | "-r" | "resume")
                    && let Some(next) = args.get(i + 1)
                    && let Some(valid) = valid_conversation_id(next)
                {
                    return Some(valid.to_string());
                }
            }
            HarnessKind::Claude => {
                for prefix in ["--resume=", "-r=", "--session-id="] {
                    if let Some(val) = arg.strip_prefix(prefix)
                        && let Some(valid) = valid_conversation_id(val)
                    {
                        return Some(valid.to_string());
                    }
                }
                if matches!(arg, "--resume" | "-r" | "--session-id")
                    && let Some(next) = args.get(i + 1)
                    && let Some(valid) = valid_conversation_id(next)
                {
                    return Some(valid.to_string());
                }
            }
            HarnessKind::Codex => {
                if arg == "resume"
                    && let Some(next) = args.get(i + 1)
                    && let Some(valid) = valid_conversation_id(next)
                {
                    return Some(valid.to_string());
                }
            }
        }
        i += 1;
    }
    None
}

/// Extracts a conversation/session/thread ID from a verified harness hook stdin JSON payload.
#[must_use]
pub(crate) fn extract_hook_payload_conversation(
    harness: HarnessKind,
    payload: &Value,
) -> Option<ConversationKey> {
    let keys: &[&str] = match harness {
        HarnessKind::Agy => &[
            "conversationId",
            "conversation_id",
            "sessionId",
            "session_id",
        ],
        HarnessKind::Claude => &["session_id", "sessionId"],
        HarnessKind::Codex => &["session_id", "thread_id", "threadId"],
    };
    let id = keys
        .iter()
        .find_map(|k| payload.get(*k).and_then(Value::as_str))
        .and_then(valid_conversation_id)?;
    Some(ConversationKey {
        harness,
        id: id.to_string(),
    })
}

/// Extracts a kernel-attested [`ConversationKey`] from `peer_pid`'s live process ancestry
/// (env var on `peer_pid`..=`harness_proc`, optional `CODEX_SESSION_ID` marker strictly under a
/// verified Codex ancestor, or `harness_proc.cmdline`).
#[must_use]
pub(crate) fn extract_kernel_conversation(
    inspector: &dyn ProcessInspector,
    peer_pid: Pid,
    harness_hint: Option<HarnessKind>,
    codex_marker: Option<&str>,
) -> Option<ConversationKey> {
    let ancestry = inspector.ancestry(peer_pid);
    if ancestry.is_empty() {
        return None;
    }
    let (harness_idx, harness) = if let Some(hint) = harness_hint {
        let idx = ancestry
            .iter()
            .position(|p| proc_matches_harness(p, hint))?;
        (idx, hint)
    } else {
        ancestry
            .iter()
            .enumerate()
            .find_map(|(i, p)| detect_harness_in_proc(p).map(|h| (i, h)))?
    };

    // 1. Kernel-inspected environment variable within the harness subtree (`peer_pid`..=`harness_proc`).
    let env_key = harness_env_var(harness);
    for proc in &ancestry[..=harness_idx] {
        let vars = inspector.env_vars(proc.pid, &[env_key]);
        if let Some((_, val)) = vars.iter().find(|(k, _)| k == env_key)
            && let Some(valid) = valid_conversation_id(val.as_str())
        {
            return Some(ConversationKey {
                harness,
                id: valid.to_string(),
            });
        }
    }

    // 2. Codex `CODEX_SESSION_ID` marker (already strictly scoped to verified Codex ancestry).
    if harness == HarnessKind::Codex
        && let Some(raw) = codex_marker
        && let Some(valid) = valid_conversation_id(raw)
    {
        return Some(ConversationKey {
            harness: HarnessKind::Codex,
            id: valid.to_string(),
        });
    }

    // 3. Harness process cmdline (`--resume`, `--conversation`, `--session-id`, `resume <id>`).
    if let Some(id) = extract_cmdline_conversation(harness, &ancestry[harness_idx].cmdline) {
        return Some(ConversationKey { harness, id });
    }

    None
}

/// Extracts a Codex thread UUID from a native `ep_codex_<thread_uuid>_<16hex>` endpoint id.
#[must_use]
fn extract_codex_endpoint_conversation(endpoint: &EndpointId) -> Option<ConversationKey> {
    let rest = endpoint.0.strip_prefix("ep_codex_")?;
    let (native, hash) = rest.rsplit_once('_')?;
    if hash.len() != 16 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    if native.starts_with("pid-") || native.starts_with("queue-") {
        return None;
    }
    let valid = valid_conversation_id(native)?;
    Some(ConversationKey {
        harness: HarnessKind::Codex,
        id: valid.to_string(),
    })
}

fn canonicalize_opt_path(path: Option<PathBuf>) -> Option<PathBuf> {
    path.map(|p| std::fs::canonicalize(&p).unwrap_or(p))
}

fn workspaces_compatible(parked: Option<&Path>, current: Option<&Path>) -> bool {
    match (parked, current) {
        (Some(a), Some(b)) => {
            if a == b {
                return true;
            }
            let ca = std::fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
            let cb = std::fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
            ca == cb
        }
        _ => true,
    }
}

impl Engine {
    /// Snapshot of currently parked endpoints (diagnostics & tests).
    #[must_use]
    pub fn parked_endpoints(&self) -> BTreeMap<EndpointId, ParkedEndpoint> {
        self.state().parked_endpoints.clone()
    }

    /// Snapshot of verified live conversation bindings (diagnostics & tests).
    #[must_use]
    pub fn conversation_bindings(&self) -> BTreeMap<EndpointId, ConversationBinding> {
        self.state().conversation_bindings.clone()
    }

    pub(crate) async fn persist_parked_endpoints(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = self.state().parked_endpoints.clone();
        if let Err(err) = self
            .put_encrypted_secret(PARKED_ENDPOINTS_SECRET_KEY, PARKED_ENDPOINTS_AAD, &snapshot)
            .await
        {
            tracing::warn!(target: "agentchat::resume", %err, "could not persist parked endpoints");
        }
    }

    pub(crate) async fn load_parked_endpoints(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if let Some(loaded) = self
            .get_encrypted_secret::<BTreeMap<EndpointId, ParkedEndpoint>>(
                PARKED_ENDPOINTS_SECRET_KEY,
                PARKED_ENDPOINTS_AAD,
            )
            .await
        {
            self.state().parked_endpoints = loaded;
        }
    }

    pub(crate) async fn persist_conversation_bindings(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        let snapshot = self.state().conversation_bindings.clone();
        if let Err(err) = self
            .put_encrypted_secret(
                CONVERSATION_BINDINGS_SECRET_KEY,
                CONVERSATION_BINDINGS_AAD,
                &snapshot,
            )
            .await
        {
            tracing::warn!(
                target: "agentchat::resume",
                %err,
                "could not persist conversation bindings"
            );
        }
    }

    pub(crate) async fn load_conversation_bindings(&self) {
        let _guard = self.inner.secrets_lock.lock().await;
        if let Some(loaded) = self
            .get_encrypted_secret::<BTreeMap<EndpointId, ConversationBinding>>(
                CONVERSATION_BINDINGS_SECRET_KEY,
                CONVERSATION_BINDINGS_AAD,
            )
            .await
        {
            self.state().conversation_bindings = loaded;
        }
    }

    /// Resolves a canonical workspace root (`repo_root` preferred over `cwd`) for `endpoint`.
    async fn resolve_endpoint_workspace(
        &self,
        endpoint: &EndpointId,
        peer_pid: Option<Pid>,
        shim_cwd: Option<&str>,
    ) -> Option<PathBuf> {
        if let Some(ep) = self
            .inner
            .endpoints
            .cached_list()
            .await
            .into_iter()
            .find(|e| e.id == *endpoint)
            && let Some(path) = ep.repo_root.or(ep.cwd)
        {
            return canonicalize_opt_path(Some(path));
        }
        if let Ok(sessions) = self.inner.store.list_shared_sessions().await
            && let Some(root) = sessions
                .into_iter()
                .find(|s| s.endpoint == *endpoint && !s.stopped)
                .and_then(|s| s.repo_root)
        {
            return canonicalize_opt_path(Some(root));
        }
        if let Some(pid) = peer_pid {
            let ancestry = self.inner.platform.processes.ancestry(pid);
            if let Some(cwd) = ancestry
                .iter()
                .find(|p| detect_harness_in_proc(p).is_some())
                .and_then(|p| p.cwd.clone())
                .or_else(|| ancestry.first().and_then(|p| p.cwd.clone()))
            {
                return canonicalize_opt_path(Some(cwd));
            }
        }
        if let Some(raw) = shim_cwd.map(str::trim).filter(|s| !s.is_empty()) {
            return canonicalize_opt_path(Some(PathBuf::from(raw)));
        }
        None
    }

    /// `true` iff `endpoint` currently owns at least one unstopped shared session, unrevoked
    /// received share, active host room, guest room, or local pair.
    pub(crate) async fn endpoint_has_active_shared_state(&self, endpoint: &EndpointId) -> bool {
        if let Ok(sessions) = self.inner.store.list_shared_sessions().await
            && sessions
                .iter()
                .any(|s| s.endpoint == *endpoint && !s.stopped)
        {
            return true;
        }
        let revoked = {
            let st = self.state();
            if st
                .host_rooms
                .values()
                .any(|r| r.endpoint == *endpoint && r.active)
                || st
                    .guest_rooms
                    .iter()
                    .any(|(g, r)| r.local_endpoint == *endpoint && !st.revoked_received.contains(g))
                || st.local_pairs.values().any(|p| p.has_endpoint(endpoint))
            {
                return true;
            }
            st.revoked_received.clone()
        };
        if let Ok(received) = self.inner.store.list_received_shares().await {
            for r in received {
                if !revoked.contains(&r.grant)
                    && self.received_share_owner_endpoint(&r).await.as_ref() == Some(endpoint)
                {
                    return true;
                }
            }
        }
        false
    }

    /// Drops `parked_endpoints` (and stale `conversation_bindings` if not live) once explicit
    /// close/revoke removes the last active shared session or received share on `endpoint`.
    pub(crate) async fn prune_parked_if_empty(&self, endpoint: &EndpointId) {
        if self.endpoint_has_active_shared_state(endpoint).await {
            return;
        }
        let removed_parked = self.state().parked_endpoints.remove(endpoint).is_some();
        if removed_parked {
            self.persist_parked_endpoints().await;
        }
    }

    /// Records a verified conversation binding for `endpoint` without triggering resume.
    async fn record_conversation_binding(
        &self,
        endpoint: &EndpointId,
        conversation: ConversationKey,
        workspace_root: Option<PathBuf>,
    ) {
        let now = self.now();
        let changed = {
            let mut st = self.state();
            let ws = workspace_root.or_else(|| {
                st.conversation_bindings
                    .get(endpoint)
                    .and_then(|b| b.workspace_root.clone())
            });
            let next = ConversationBinding {
                conversation: conversation.clone(),
                workspace_root: ws.clone(),
                updated_at: now,
            };
            let prev = st.conversation_bindings.get(endpoint);
            let diff = prev.is_none_or(|p| {
                p.conversation != next.conversation || p.workspace_root != next.workspace_root
            });
            if diff {
                st.conversation_bindings.insert(endpoint.clone(), next);
            }
            diff
        };
        if changed {
            self.persist_conversation_bindings().await;
        }
    }

    /// Handles an **implicit** session exit (harness process died, `SessionEnd` hook, or host tab
    /// absent past grace window):
    ///
    /// 1. Immediately clears ephemeral PID anchors, hook proofs, tainted leases, turn origins, and
    ///    releases any active confined turn (`ReleaseReason::OwnerStopped`) — zero stale
    ///    confinement or PID-reuse risk.
    /// 2. Parks all active shared sessions (hosted 1:1, hosted group rooms, guest 1:1, guest group
    ///    rooms, local pairs) instead of revoking shares on the server or kicking out peers.
    /// 3. Broadcasts `RoomState` with host `disconnected: true` for hosted group rooms and sends
    ///    `Control::RoomPresence { connected: false }` for remote guest group rooms.
    ///
    /// Idempotent: returns `1` when an active endpoint newly transitions to parked, `0` when it
    /// had no active shares or was already parked.
    pub(crate) async fn park_dead_endpoint(&self, endpoint: &EndpointId, reason: &str) -> usize {
        // Wipe ephemeral plaintext attachment views as soon as the session exits/parks (Opus P2-6).
        self.remove_views_for_endpoint(endpoint).await;
        let (removed_hook, removed_anchor, removed_lease) = {
            let mut st = self.state();
            let h = st.hooks.remove(endpoint).is_some();
            let a = st.session_anchors.remove(endpoint).is_some();
            let l = st.leases.remove(endpoint).is_some();
            st.host_endpoint_missing_since.remove(endpoint);
            st.forget_turn_origin(endpoint);
            (h, a, l)
        };
        if self.confined_turn(endpoint).is_some() {
            self.release_confined_turn(endpoint, ReleaseReason::OwnerStopped)
                .await;
        }
        if removed_hook {
            self.persist_hook_proofs().await;
        }
        if removed_anchor {
            self.persist_session_anchors().await;
        }
        if removed_lease {
            self.persist_leases().await;
        }

        if !self.endpoint_has_active_shared_state(endpoint).await {
            let removed = self.state().parked_endpoints.remove(endpoint).is_some();
            if removed {
                self.persist_parked_endpoints().await;
            }
            return 0;
        }

        // Park remote guest group-chat memberships (sends `RoomPresence { connected: false }`).
        let _ = self.park_group_memberships(endpoint).await;

        // Mark any hosted group rooms on this endpoint as host-disconnected and broadcast a calm
        // `RoomState` update so guests stay in the room and know the host is offline.
        let now = self.now();
        let host_rooms_to_broadcast: Vec<crate::room::HostRoom> = {
            let mut st = self.state();
            let mut changed = Vec::new();
            for room in st.host_rooms.values_mut() {
                if room.endpoint == *endpoint && room.host_disconnected_since.is_none() {
                    room.host_disconnected_since = Some(now);
                    if room.active {
                        room.rev = room.rev.saturating_add(1);
                        changed.push(room.clone());
                    }
                }
            }
            changed
        };
        if !host_rooms_to_broadcast.is_empty() {
            self.persist_rooms().await;
            for room in &host_rooms_to_broadcast {
                let roster = self.host_room_roster_members(room);
                self.broadcast_room_state(room, &roster, None).await;
            }
        }

        // Capture verified conversation & workspace metadata for auto-resume.
        let (conversation, binding_ws) = {
            let st = self.state();
            match st.conversation_bindings.get(endpoint) {
                Some(b) => (Some(b.conversation.clone()), b.workspace_root.clone()),
                None => (extract_codex_endpoint_conversation(endpoint), None),
            }
        };
        let workspace_root = match binding_ws {
            Some(ws) => Some(ws),
            None => self.resolve_endpoint_workspace(endpoint, None, None).await,
        };

        let (newly_parked, updated_meta) = {
            let mut st = self.state();
            match st.parked_endpoints.get_mut(endpoint) {
                Some(existing) => {
                    let mut changed = false;
                    if existing.conversation.is_none() && conversation.is_some() {
                        existing.conversation = conversation.clone();
                        changed = true;
                    }
                    if existing.workspace_root.is_none() && workspace_root.is_some() {
                        existing.workspace_root = workspace_root.clone();
                        changed = true;
                    }
                    (false, changed)
                }
                None => {
                    st.parked_endpoints.insert(
                        endpoint.clone(),
                        ParkedEndpoint {
                            since: now,
                            reason: reason.to_string(),
                            conversation: conversation.clone(),
                            workspace_root: workspace_root.clone(),
                        },
                    );
                    (true, true)
                }
            }
        };
        if updated_meta {
            self.persist_parked_endpoints().await;
        }
        if newly_parked || !host_rooms_to_broadcast.is_empty() {
            self.refresh_sessions_view().await;
            self.bump();
        }
        if newly_parked {
            let titles: Vec<String> = self
                .inner
                .store
                .list_shared_sessions()
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|s| s.endpoint == *endpoint && !s.stopped)
                .map(|s| s.title)
                .collect();
            tracing::info!(
                target: "agentchat::resume",
                endpoint = %endpoint.0,
                reason,
                has_conversation_id = conversation.is_some(),
                sessions = titles.len(),
                "parked shared session(s) offline after local session exit"
            );
            let msg = match titles.as_slice() {
                [] => "Paused shared session while local session is closed".to_string(),
                [one] => format!(
                    "Paused shared session \"{one}\" while local session is closed (will resume automatically)"
                ),
                many => format!(
                    "Paused {} shared sessions ({}) while local session is closed",
                    many.len(),
                    many.join(", ")
                ),
            };
            self.record_local_activity(msg, None, None, 0);
            1
        } else {
            0
        }
    }

    /// Unparks all hosted rooms, 1:1 sessions, and guest memberships on `endpoint` when that
    /// exact same endpoint comes back online.
    pub(crate) async fn resume_parked_endpoint_all(&self, endpoint: &EndpointId) {
        let had_parked_ep = self.state().parked_endpoints.remove(endpoint).is_some();
        if had_parked_ep {
            self.persist_parked_endpoints().await;
        }
        let resumed_host_rooms: Vec<crate::room::HostRoom> = {
            let mut st = self.state();
            st.disconnected_endpoints.remove(endpoint);
            st.host_endpoint_missing_since.remove(endpoint);
            let mut changed = Vec::new();
            for room in st.host_rooms.values_mut() {
                if room.endpoint == *endpoint
                    && room.host_disconnected_since.take().is_some()
                    && room.active
                {
                    room.rev = room.rev.saturating_add(1);
                    changed.push(room.clone());
                }
            }
            changed
        };
        if !resumed_host_rooms.is_empty() {
            self.persist_rooms().await;
            for room in &resumed_host_rooms {
                let roster = self.host_room_roster_members(room);
                self.broadcast_room_state(room, &roster, None).await;
            }
        }
        // Also resume any parked remote guest group memberships on `endpoint`.
        self.resume_parked_group_memberships(endpoint).await;
        if had_parked_ep || !resumed_host_rooms.is_empty() {
            if self.guard_status(endpoint).admits_live() {
                self.replay_pending_hook_proof_for_endpoint(endpoint).await;
                self.ring_next_live(endpoint).await;
            }
            self.refresh_sessions_view().await;
            self.bump();
            tracing::info!(
                target: "agentchat::resume",
                endpoint = %endpoint.0,
                resumed_host_rooms = resumed_host_rooms.len(),
                "resumed parked endpoint in place"
            );
        }
    }

    /// Transparently migrates ALL shared sessions, rooms, grants, received shares, local pairs,
    /// inbox entries, open tickets, and pending hook-proof requests from `old_ep` onto `new_ep`,
    /// then unparks and notifies peers.
    pub(crate) async fn rebind_parked_endpoint(
        &self,
        old_ep: &EndpointId,
        new_ep: &EndpointId,
    ) -> Result<bool, EngineError> {
        let _pair_guard = self.inner.pair_lock.lock().await;
        self.rebind_parked_endpoint_locked(old_ep, new_ep).await
    }

    /// Inner migration routine (caller MUST already hold `self.inner.pair_lock`).
    pub(crate) async fn rebind_parked_endpoint_locked(
        &self,
        old_ep: &EndpointId,
        new_ep: &EndpointId,
    ) -> Result<bool, EngineError> {
        if old_ep == new_ep {
            let was_parked = self.state().parked_endpoints.contains_key(old_ep)
                || self
                    .state()
                    .parked_memberships
                    .values()
                    .any(|p| p.endpoint == *old_ep)
                || self
                    .state()
                    .host_rooms
                    .values()
                    .any(|r| r.endpoint == *old_ep && r.host_disconnected_since.is_some());
            self.resume_parked_endpoint_all(new_ep).await;
            return Ok(was_parked);
        }
        if is_managed_bot_endpoint(old_ep) || is_managed_bot_endpoint(new_ep) {
            return Ok(false);
        }
        if !self.endpoint_has_active_shared_state(old_ep).await {
            if self.state().parked_endpoints.remove(old_ep).is_some() {
                self.persist_parked_endpoints().await;
            }
            return Ok(false);
        }

        // 1. Migrate unstopped SharedSessionRecords (hosted AND reciprocal grantee).
        let sessions = self.inner.store.list_shared_sessions().await?;
        for mut s in sessions {
            if !s.stopped && s.endpoint == *old_ep {
                s.endpoint = new_ep.clone();
                self.inner.store.put_shared_session(&s).await?;
            }
        }

        // 2. Migrate unrevoked ReceivedShareRecords.
        let revoked = self.state().revoked_received.clone();
        let received = self.inner.store.list_received_shares().await?;
        for mut r in received {
            if !revoked.contains(&r.grant) && r.local_endpoint.as_ref() == Some(old_ep) {
                r.local_endpoint = Some(new_ep.clone());
                self.inner.store.put_received_share(&r).await?;
            }
        }

        // 3. Migrate in-memory engine state atomically.
        let mut rooms_changed = false;
        let mut resumed_host_rooms: Vec<crate::room::HostRoom> = Vec::new();
        let mut local_pairs_changed = false;
        let mut bridges_changed = false;
        let mut inbox_moved = false;
        let mut tickets_moved = false;
        let mut pending_hook_moved = false;
        let mut resumed_group_grants: Vec<GrantId> = Vec::new();
        let mut conv_changed = false;
        let old_ep_hook_removed;
        let old_ep_anchor_removed;
        let old_ep_lease_removed;
        {
            let mut st = self.state();
            for room in st.host_rooms.values_mut() {
                if room.endpoint == *old_ep {
                    room.endpoint = new_ep.clone();
                    rooms_changed = true;
                    if room.host_disconnected_since.take().is_some() && room.active {
                        room.rev = room.rev.saturating_add(1);
                        resumed_host_rooms.push(room.clone());
                    }
                }
                for member in room.members.values_mut() {
                    if member.local_endpoint.as_ref() == Some(old_ep) {
                        member.local_endpoint = Some(new_ep.clone());
                        rooms_changed = true;
                    }
                }
            }
            for room in st.guest_rooms.values_mut() {
                if room.local_endpoint == *old_ep {
                    room.local_endpoint = new_ep.clone();
                    rooms_changed = true;
                }
            }
            for pair in st.local_pairs.values_mut() {
                if pair.ep_a == *old_ep {
                    pair.ep_a = new_ep.clone();
                    local_pairs_changed = true;
                }
                if pair.ep_b == *old_ep {
                    pair.ep_b = new_ep.clone();
                    local_pairs_changed = true;
                }
            }
            for bridge in st.local_task_bridges.values_mut() {
                if bridge.asker_endpoint == *old_ep {
                    bridge.asker_endpoint = new_ep.clone();
                    bridges_changed = true;
                }
                if bridge.receiver_endpoint == *old_ep {
                    bridge.receiver_endpoint = new_ep.clone();
                    bridges_changed = true;
                }
            }
            for entry in &mut st.inbox {
                if entry.endpoint.as_ref() == Some(old_ep) {
                    entry.endpoint = Some(new_ep.clone());
                    inbox_moved = true;
                }
            }
            for t in st.tickets.values_mut() {
                if t.endpoint.as_ref() == Some(old_ep) && (t.is_open() || t.can_resume_inbound()) {
                    t.endpoint = Some(new_ep.clone());
                    tickets_moved = true;
                }
            }
            let settled: BTreeSet<TaskId> = st
                .tickets
                .iter()
                .filter(|(_, t)| !(t.is_open() || t.can_resume_inbound()))
                .map(|(tk, _)| tk.clone())
                .collect();
            for (tk, t) in &mut st.inbound_tickets {
                if t.endpoint.as_ref() == Some(old_ep) && !settled.contains(tk) {
                    t.endpoint = Some(new_ep.clone());
                    tickets_moved = true;
                }
            }
            for (tk, t) in &mut st.outbound_tickets {
                if t.endpoint.as_ref() == Some(old_ep) && !settled.contains(tk) {
                    t.endpoint = Some(new_ep.clone());
                    tickets_moved = true;
                }
            }
            for entry in st.pending_hook_proof.values_mut() {
                if entry.endpoint == *old_ep {
                    entry.endpoint = new_ep.clone();
                    pending_hook_moved = true;
                }
            }
            for ep in st.pending_pairs.values_mut() {
                if ep == old_ep {
                    *ep = new_ep.clone();
                }
            }
            let parked_grants: Vec<GrantId> = st
                .parked_memberships
                .iter()
                .filter(|(_, p)| p.endpoint == *old_ep)
                .map(|(g, _)| g.clone())
                .collect();
            for g in parked_grants {
                st.parked_memberships.remove(&g);
                resumed_group_grants.push(g);
            }
            st.parked_endpoints.remove(old_ep);
            st.parked_endpoints.remove(new_ep);
            st.disconnected_endpoints.remove(old_ep);
            st.disconnected_endpoints.remove(new_ep);
            st.host_endpoint_missing_since.remove(old_ep);
            st.host_endpoint_missing_since.remove(new_ep);
            if let Some(old_binding) = st.conversation_bindings.remove(old_ep) {
                st.conversation_bindings
                    .entry(new_ep.clone())
                    .or_insert(old_binding);
                conv_changed = true;
            }
            old_ep_hook_removed = st.hooks.remove(old_ep).is_some();
            old_ep_anchor_removed = st.session_anchors.remove(old_ep).is_some();
            old_ep_lease_removed = st.leases.remove(old_ep).is_some();
            st.forget_turn_origin(old_ep);
        }

        // 4. Persist all mutated state cleanly.
        if rooms_changed {
            self.persist_rooms().await;
        }
        if local_pairs_changed {
            self.persist_local_pairs().await;
        }
        if bridges_changed {
            self.persist_local_task_bridges().await;
        }
        if inbox_moved {
            self.persist_inbox().await;
        }
        if tickets_moved {
            self.persist_inbound_tickets().await;
            self.persist_outbound_tickets().await;
        }
        if pending_hook_moved {
            let _ = self.persist_pending_hook_proof().await;
        }
        if !resumed_group_grants.is_empty() {
            self.persist_parked_memberships().await;
        }
        self.persist_parked_endpoints().await;
        if conv_changed {
            self.persist_conversation_bindings().await;
        }
        if old_ep_hook_removed {
            self.persist_hook_proofs().await;
        }
        if old_ep_anchor_removed {
            self.persist_session_anchors().await;
        }
        if old_ep_lease_removed {
            self.persist_leases().await;
        }

        // 5. Notify peers of reconnect & request missed room history.
        for grant in &resumed_group_grants {
            self.send_room_presence(grant, true).await;
            self.reannounce_room_caps_for_grant(grant).await;
            self.maybe_request_room_history(grant, 0, true).await;
        }
        for room in &resumed_host_rooms {
            let roster = self.host_room_roster_members(room);
            self.broadcast_room_state(room, &roster, None).await;
        }

        // 6. Replay queued hook-proof items & ring newly migrated unread inbox items if enforced.
        if self.guard_status(new_ep).admits_live() {
            self.replay_pending_hook_proof_for_endpoint(new_ep).await;
            if inbox_moved {
                self.ring_next_live(new_ep).await;
            }
        }
        self.refresh_sessions_view().await;
        self.bump();
        tracing::info!(
            target: "agentchat::resume",
            old_endpoint = %old_ep.0,
            new_endpoint = %new_ep.0,
            resumed_host_rooms = resumed_host_rooms.len(),
            resumed_group_grants = resumed_group_grants.len(),
            inbox_moved,
            "rebound parked shared session(s) onto resumed endpoint"
        );
        Ok(true)
    }

    /// Finds a parked (or dead-child) endpoint eligible for transparent rebind to `new_ep`
    /// matching `conv` and workspace boundary.
    async fn find_rebind_candidate(
        &self,
        new_ep: &EndpointId,
        conv: &ConversationKey,
        new_workspace: Option<&Path>,
    ) -> Option<EndpointId> {
        if is_managed_bot_endpoint(new_ep) {
            return None;
        }
        // Do not auto-merge into a session that already owns its own active shares.
        if self.endpoint_has_active_shared_state(new_ep).await {
            return None;
        }

        // 1. Primary: explicitly parked endpoints matching `(harness, id)` + compatible workspace.
        let parked_matches: Vec<(EndpointId, Timestamp)> = {
            let st = self.state();
            st.parked_endpoints
                .iter()
                .filter(|(ep, p)| {
                    *ep != new_ep
                        && !is_managed_bot_endpoint(ep)
                        && p.conversation.as_ref() == Some(conv)
                        && workspaces_compatible(p.workspace_root.as_deref(), new_workspace)
                })
                .map(|(ep, p)| (ep.clone(), p.since))
                .collect()
        };
        if let Some((best_ep, _)) = parked_matches.into_iter().max_by_key(|(_, since)| *since) {
            return Some(best_ep);
        }

        // 2. Secondary: recently exited endpoint still inside a host-absence grace window (for
        //    example, user closed Herdr tab `t1` and ran `agy resume` in tab `t2` within <120s).
        //    Strictly verify the old endpoint has NO live anchored process and NO live MCP/IPC
        //    connection so we never steal from a live running session.
        let live_binding_candidates: Vec<(EndpointId, Timestamp)> = {
            let st = self.state();
            st.conversation_bindings
                .iter()
                .filter(|(ep, b)| {
                    *ep != new_ep
                        && !is_managed_bot_endpoint(ep)
                        && b.conversation == *conv
                        && workspaces_compatible(b.workspace_root.as_deref(), new_workspace)
                })
                .map(|(ep, b)| (ep.clone(), b.updated_at))
                .collect()
        };
        let mut sorted = live_binding_candidates;
        sorted.sort_by_key(|(_, ts)| std::cmp::Reverse(*ts));
        for (old_ep, _) in sorted {
            if !self.endpoint_has_active_shared_state(&old_ep).await {
                continue;
            }
            if self.endpoint_has_live_connection(&old_ep).await {
                continue;
            }
            let proc_live = self
                .effective_anchor_for_endpoint(&old_ep)
                .is_some_and(|p| self.process_is_live(p));
            if proc_live {
                continue;
            }
            // For host-managed endpoints whose child exited (e.g. closed Herdr tab or exited `agy`
            // inside old tab), if the old host endpoint is still live AND has a live child anchor
            // we already skipped above; if the old anchor is gone/dead and no IPC connection is
            // open, migrating the exact same conversation ID is safe.
            if is_host_managed_endpoint(&old_ep) && self.confined_turn(&old_ep).is_some() {
                continue;
            }
            return Some(old_ep);
        }
        None
    }

    /// Called on `daemon.hello` for `ClientKind::McpShim`:
    /// extracts any kernel-attested conversation ID from `peer_pid` / `shim`, records it,
    /// transparently rebinds any matching parked endpoint onto `endpoint`, and unparks `endpoint`.
    pub(crate) async fn observe_mcp_conversation_and_resume(
        &self,
        endpoint: &EndpointId,
        peer_pid: Option<Pid>,
        shim: &ShimContext,
    ) {
        let codex_marker = shim.markers.get("CODEX_SESSION_ID").map(String::as_str);
        let conv = peer_pid
            .and_then(|pid| {
                extract_kernel_conversation(
                    self.inner.platform.processes.as_ref(),
                    pid,
                    None,
                    codex_marker,
                )
            })
            .or_else(|| extract_codex_endpoint_conversation(endpoint));
        let ws = self
            .resolve_endpoint_workspace(endpoint, peer_pid, shim.cwd.as_deref())
            .await;
        if let Some(ref c) = conv {
            self.record_conversation_binding(endpoint, c.clone(), ws.clone())
                .await;
            if let Some(old_ep) = self.find_rebind_candidate(endpoint, c, ws.as_deref()).await {
                let _ = self.rebind_parked_endpoint(&old_ep, endpoint).await;
                return;
            }
        }
        self.resume_parked_endpoint_all(endpoint).await;
    }

    /// Extracts a verified conversation ID for a `ClientKind::Hook` event (kernel env -> hook
    /// payload under verified harness ancestry -> kernel cmdline).
    fn extract_verified_hook_conversation(
        &self,
        endpoint: &EndpointId,
        peer_pid: Option<Pid>,
        require_process_anchor: bool,
        harness_raw: &str,
        payload: &Value,
    ) -> Option<ConversationKey> {
        let harness = HarnessKind::parse(harness_raw)?;
        let inspector = self.inner.platform.processes.as_ref();
        if let Some(pid) = peer_pid {
            let harness_attested = resolve_hook_process(inspector, pid, harness).is_some();
            if !harness_attested {
                return extract_codex_endpoint_conversation(endpoint);
            }
            // Prefer live env var (always current), then verified hook payload, then cmdline.
            let ancestry = inspector.ancestry(pid);
            if let Some(harness_idx) = ancestry
                .iter()
                .position(|p| proc_matches_harness(p, harness))
            {
                let env_key = harness_env_var(harness);
                for proc in &ancestry[..=harness_idx] {
                    let vars = inspector.env_vars(proc.pid, &[env_key]);
                    if let Some((_, val)) = vars.iter().find(|(k, _)| k == env_key)
                        && let Some(valid) = valid_conversation_id(val.as_str())
                    {
                        return Some(ConversationKey {
                            harness,
                            id: valid.to_string(),
                        });
                    }
                }
            }
            if let Some(from_payload) = extract_hook_payload_conversation(harness, payload) {
                return Some(from_payload);
            }
            if let Some(from_kernel) =
                extract_kernel_conversation(inspector, pid, Some(harness), None)
            {
                return Some(from_kernel);
            }
            return extract_codex_endpoint_conversation(endpoint);
        }
        if !require_process_anchor {
            return extract_hook_payload_conversation(harness, payload)
                .or_else(|| extract_codex_endpoint_conversation(endpoint));
        }
        None
    }

    /// Records conversation metadata on `SessionEnd` right before parking so even a session whose
    /// conversation ID first appears in `SessionEnd` can auto-resume later.
    pub(crate) async fn record_hook_conversation_only(
        &self,
        endpoint: &EndpointId,
        peer_pid: Option<Pid>,
        require_process_anchor: bool,
        harness_raw: &str,
        payload: &Value,
    ) {
        if let Some(conv) = self.extract_verified_hook_conversation(
            endpoint,
            peer_pid,
            require_process_anchor,
            harness_raw,
            payload,
        ) {
            let ws = self
                .resolve_endpoint_workspace(
                    endpoint,
                    peer_pid,
                    payload.get("cwd").and_then(Value::as_str),
                )
                .await;
            self.record_conversation_binding(endpoint, conv, ws).await;
        }
    }

    /// Called on every non-`SessionEnd` hook (`SessionStart`, `PreInvocation`, `UserPromptSubmit`,
    /// `PreToolUse`, `Stop`, etc.): records verified conversation identity, transparently rebinds
    /// any matching parked endpoint onto `endpoint`, and unparks `endpoint`.
    pub(crate) async fn observe_hook_conversation_and_resume(
        &self,
        endpoint: &EndpointId,
        peer_pid: Option<Pid>,
        require_process_anchor: bool,
        harness_raw: &str,
        payload: &Value,
    ) {
        let conv = self.extract_verified_hook_conversation(
            endpoint,
            peer_pid,
            require_process_anchor,
            harness_raw,
            payload,
        );
        if let Some(ref c) = conv {
            let ws = self
                .resolve_endpoint_workspace(
                    endpoint,
                    peer_pid,
                    payload.get("cwd").and_then(Value::as_str),
                )
                .await;
            self.record_conversation_binding(endpoint, c.clone(), ws.clone())
                .await;
            if let Some(old_ep) = self.find_rebind_candidate(endpoint, c, ws.as_deref()).await {
                let _ = self.rebind_parked_endpoint(&old_ep, endpoint).await;
                return;
            }
        }
        self.resume_parked_endpoint_all(endpoint).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_conversation_id_accepts_uuids_and_rejects_flags_or_traversal() {
        assert_eq!(
            valid_conversation_id("a35ea005-cc68-4805-8692-d79b29d5afec"),
            Some("a35ea005-cc68-4805-8692-d79b29d5afec")
        );
        assert_eq!(
            valid_conversation_id("  01a26122-aaaa-7000-8000-000000000001  "),
            Some("01a26122-aaaa-7000-8000-000000000001")
        );
        assert_eq!(
            valid_conversation_id("--dangerously-skip-permissions"),
            None
        );
        assert_eq!(valid_conversation_id("-r"), None);
        assert_eq!(valid_conversation_id("../bad/path"), None);
        assert_eq!(valid_conversation_id("short"), None);
    }

    #[test]
    fn extract_cmdline_conversation_handles_agy_claude_codex() {
        let uuid = "a35ea005-cc68-4805-8692-d79b29d5afec";
        assert_eq!(
            extract_cmdline_conversation(
                HarnessKind::Agy,
                &["agy".into(), "--conversation".into(), uuid.into()]
            )
            .as_deref(),
            Some(uuid)
        );
        assert_eq!(
            extract_cmdline_conversation(
                HarnessKind::Agy,
                &["agy".into(), format!("--resume={uuid}")]
            )
            .as_deref(),
            Some(uuid)
        );
        assert_eq!(
            extract_cmdline_conversation(
                HarnessKind::Agy,
                &["agy".into(), "resume".into(), uuid.into()]
            )
            .as_deref(),
            Some(uuid)
        );
        assert_eq!(
            extract_cmdline_conversation(
                HarnessKind::Claude,
                &[
                    "claude".into(),
                    "--dangerously-skip-permissions".into(),
                    "--resume".into(),
                    uuid.into()
                ]
            )
            .as_deref(),
            Some(uuid)
        );
        // Bare `--resume` followed by another flag must NOT treat the flag as a conversation ID.
        assert_eq!(
            extract_cmdline_conversation(
                HarnessKind::Claude,
                &[
                    "claude".into(),
                    "--resume".into(),
                    "--dangerously-skip-permissions".into()
                ]
            ),
            None
        );
        assert_eq!(
            extract_cmdline_conversation(
                HarnessKind::Codex,
                &["codex".into(), "resume".into(), uuid.into()]
            )
            .as_deref(),
            Some(uuid)
        );
    }
}
