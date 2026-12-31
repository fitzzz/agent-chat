//! Encrypted host room history ring buffer and guest catch-up replay (`ICR ROOM-HISTORY-001`,
//! `"room_history_v1"`).
//!
//! Architecture invariants:
//! - Zero SQLite schema bump: persisted encrypted in `SecretStore` key `agentchat/room-history`.
//! - Strictly capability-gated: `Control::RoomHistoryRequest` and `Control::RoomHistoryReplay`
//!   are NEVER emitted to peers lacking `"room_history_v1"` in `SessionConnect.caps`/`RoomState.caps`.
//! - Fail-closed authorization: host verifies active, non-revoked `HostRoomMember` membership,
//!   per-grant rate limits, and fail-closed `audit_append`; guest verifies active `GuestRoom` host
//!   binding, epoch, active in-flight request, paused/muted/RepoPolicy/G12 tripwires, and
//!   deduplicates against the 7-day mailbox (`seen_envelopes`).
//! - Confinement (Invariant I3): catch-up summaries enter live sessions strictly under
//!   `reply_optional = true` (`ConfinePhase::Cooling`, `ConfineCapability::ReadOnly`, zero Stop
//!   nag, zero `NoAnswer` escalation) backed by a Ring-0 `Cleared<InboundDelivery>`, stay
//!   invisible while `awaiting_hook_proof` until `GuardStatus::Enforced`, and stay
//!   `human_only = true` in non-live/paused/tripwired modes.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use agentchat_ipc_contract::InboxItem;
use agentchat_policy::confine::ConfineCapability;
use agentchat_policy::{
    InboxItemKind, PeerOrigin, ROOM_HISTORY_WITHHELD_TEXT, Receipt, SafeLabel, Stage, StageOutcome,
    build_room_catchup_delivery, build_room_catchup_doorbell, sanitize,
};
use agentchat_protocol::{
    AnsweringMode, AttachmentRef, BodyKind, CAP_ATTACHMENTS_V1, CAP_ROOM_HISTORY_V1, Control,
    EnvelopeBody, EnvelopeHeader, EnvelopeId, GrantId, Intent, ParticipantId, ReasonCode,
    RoomAuthor, RoomHistoryEntry, RoomTag, SharedSessionId, TaskState, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};

use super::{
    ROOM_HISTORY_SECRET_KEY, format_safe_peer_member_label, resolve_to_label,
    roster_participant_labels,
};
use crate::engine::{
    Direction, Engine, EngineError, InboxEntry, MAX_LABEL_CHARS, MAX_TRACKED_GRANTS, Ticket,
    sanitize_label,
};
use crate::live::delegated_cannot_clamp;
use crate::origin::PeerRouteKey;

/// Per-entry stored text cap (bytes) so host history stays bounded in memory/SecretStore while
/// preserving full normal room messages and allowing dynamic replay byte-budget slicing.
pub(crate) const MAX_HISTORY_ENTRY_TEXT_BYTES: usize = 16_384;

/// Cooldown before a guest re-issues an identical in-flight `Control::RoomHistoryRequest`.
pub(crate) const HISTORY_REQUEST_DEDUP_WINDOW_MS: u64 = 30_000;

/// Maximum acceptance window for an incoming `Control::RoomHistoryReplay` matching an active
/// `in_flight_history_requests` entry (`F-03`).
const HISTORY_REPLAY_ACCEPT_WINDOW_MS: u64 = 2 * HISTORY_REQUEST_DEDUP_WINDOW_MS;

/// Short per-grant burst window and cap for room history request/replay anti-amplification (`F-03`).
const HISTORY_BURST_WINDOW_MS: u64 = 5_000;
const HISTORY_BURST_MAX_PER_WINDOW: usize = 4;

/// Maximum unleased catch-up digests retained per `(endpoint, room_session)` in `st.inbox` (`F-03`).
const MAX_UNREAD_CATCHUP_DIGESTS_PER_ROOM: usize = 8;

/// Encrypted `SecretStore` payload for `agentchat/room-history`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredRoomHistory {
    #[serde(default)]
    pub entries: BTreeMap<SharedSessionId, VecDeque<RoomHistoryEntry>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_envelopes: BTreeMap<SharedSessionId, BTreeMap<GrantId, BTreeMap<u64, EnvelopeId>>>,
    /// Bound account participant for cross-account sign-out isolation (`F-12`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_participant: Option<ParticipantId>,
    /// Bound canonical server URL for cross-server sign-out isolation (`F-12`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
}

/// Typed Parameter Object for recording a delivered room post or reply in the host ring buffer.
pub(crate) struct RoomHistoryRecordSpec {
    /// Proof that this message is not private (`ICR ROOM-PRIVATE-001`): history is replayed to
    /// every member.
    pub proof: super::audience::RoomWide,
    pub room_session: SharedSessionId,
    pub envelope_id: EnvelopeId,
    pub sent_at: Timestamp,
    pub thread: ThreadId,
    pub author: RoomAuthor,
    pub to: Vec<ParticipantId>,
    pub to_sessions: Vec<SharedSessionId>,
    pub reply_expected: bool,
    pub text: String,
    pub attachments: Vec<AttachmentRef>,
    pub member_envelopes: Vec<(GrantId, EnvelopeId)>,
}

fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let suffix = "... [truncated]";
    let budget = max_bytes.saturating_sub(suffix.len());
    let mut end = 0usize;
    for (idx, ch) in raw.char_indices() {
        let next = idx + ch.len_utf8();
        if next > budget {
            break;
        }
        end = next;
    }
    let mut out = String::with_capacity(end + suffix.len());
    out.push_str(&raw[..end]);
    out.push_str(suffix);
    out
}

/// Formats a UTC Unix millisecond timestamp as `YYYY-MM-DDTHH:MM:SSZ` without external crates.
fn format_utc_timestamp(ts: Timestamp) -> String {
    let total_secs = ts.as_millis() / 1_000;
    let days_since_epoch = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    // Howard Hinnant's civil-from-days algorithm (Gregorian calendar).
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Bounded per-grant sliding-window + short-burst rate limiter (`F-03`).
/// Returns `true` when permitted (recording `now`), `false` when rate-limited.
fn check_history_rate_limit(
    map: &mut BTreeMap<GrantId, VecDeque<Timestamp>>,
    grant: &GrantId,
    now: Timestamp,
    rate_window_s: u32,
    max_per_window: usize,
) -> bool {
    let window_start = now.saturating_sub_secs(u64::from(rate_window_s));
    let burst_start = Timestamp(now.as_millis().saturating_sub(HISTORY_BURST_WINDOW_MS));
    if !map.contains_key(grant) && map.len() >= MAX_TRACKED_GRANTS {
        map.retain(|_, q| {
            while q.front().is_some_and(|t| *t < window_start) {
                q.pop_front();
            }
            !q.is_empty()
        });
        if map.len() >= MAX_TRACKED_GRANTS
            && let Some(oldest) = map.keys().next().cloned()
        {
            map.remove(&oldest);
        }
    }
    let q = map.entry(grant.clone()).or_default();
    while q.front().is_some_and(|t| *t < window_start) {
        q.pop_front();
    }
    let burst_count = q.iter().rev().take_while(|t| **t >= burst_start).count();
    if q.len() >= max_per_window || burst_count >= HISTORY_BURST_MAX_PER_WINDOW {
        return false;
    }
    q.push_back(now);
    true
}

/// Caps a cloned `RoomHistoryEntry`'s `to` / `to_sessions` lists to `LEGACY_ROOM_MAX_MEMBERS` (8)
/// for older (`v0.133..v0.144`) guests lacking `CAP_ROOM_LARGE_V1` so their G4
/// `valid_room_history_replay` check never rejects the batch (`FIX-C8`). Preserves aligned
/// `(participant, session)` pairs and keeps the requesting guest's own participant/session first
/// when present, without mutating stored host history or turning a non-empty subset into an empty
/// `everyone` list.
fn cap_history_entry_for_legacy_guest(
    entry: &mut RoomHistoryEntry,
    guest_participant: &ParticipantId,
    guest_session: &SharedSessionId,
) {
    let cap = agentchat_policy::LEGACY_ROOM_MAX_MEMBERS;
    if entry.to.len() <= cap && entry.to_sessions.len() <= cap {
        return;
    }
    if entry.to.len() == entry.to_sessions.len() {
        let mut pairs: Vec<(ParticipantId, SharedSessionId)> = entry
            .to
            .drain(..)
            .zip(entry.to_sessions.drain(..))
            .collect();
        let mut ordered: Vec<(ParticipantId, SharedSessionId)> = Vec::with_capacity(cap);
        for pair in pairs.iter().filter(|(_, s)| s == guest_session) {
            if ordered.len() < cap {
                ordered.push(pair.clone());
            }
        }
        for pair in pairs
            .iter()
            .filter(|(p, s)| s != guest_session && p == guest_participant)
        {
            if ordered.len() < cap {
                ordered.push(pair.clone());
            }
        }
        for pair in pairs
            .drain(..)
            .filter(|(p, s)| s != guest_session && p != guest_participant)
        {
            if ordered.len() >= cap {
                break;
            }
            ordered.push(pair);
        }
        for (p, s) in ordered {
            entry.to.push(p);
            entry.to_sessions.push(s);
        }
        return;
    }
    if entry.to.len() > cap {
        let mut ordered: Vec<ParticipantId> = Vec::with_capacity(cap);
        if entry.to.iter().any(|p| p == guest_participant) {
            ordered.push(guest_participant.clone());
        }
        for p in entry.to.drain(..) {
            if ordered.len() >= cap {
                break;
            }
            if &p == guest_participant && ordered.first() == Some(guest_participant) {
                continue;
            }
            ordered.push(p);
        }
        entry.to = ordered;
    }
    if entry.to_sessions.len() > cap {
        let mut ordered: Vec<SharedSessionId> = Vec::with_capacity(cap);
        if entry.to_sessions.iter().any(|s| s == guest_session) {
            ordered.push(guest_session.clone());
        }
        for s in entry.to_sessions.drain(..) {
            if ordered.len() >= cap {
                break;
            }
            if &s == guest_session && ordered.first() == Some(guest_session) {
                continue;
            }
            ordered.push(s);
        }
        entry.to_sessions = ordered;
    }
}

impl Engine {
    /// Atomically appends one delivered room post or reply AND its per-member fan-out
    /// `EnvelopeId`s to the host room's bounded encrypted ring buffer under one lock and one
    /// `persist_room_history()` call (`F-12`), applying defense-in-depth outbound DLP (`F-09`).
    pub(crate) async fn record_room_history_entry(
        &self,
        spec: RoomHistoryRecordSpec,
    ) -> Option<u64> {
        let _: super::audience::RoomWide = spec.proof;
        let max_entries = usize::from(self.limits().room_history_max_entries).max(1);
        let raw_text = truncate_utf8_bytes(&spec.text, MAX_HISTORY_ENTRY_TEXT_BYTES);
        // Defense-in-depth DLP (`F-09`): never persist raw High/Critical/unredactable secrets
        // in `agentchat/room-history`.
        let scanner = self.current_scanner();
        let report = scanner.scan(&raw_text);
        let text = if let Some(worst) = report.worst_severity() {
            let unredactable = report.has_unredactable()
                || report
                    .findings
                    .iter()
                    .any(|f| f.kind == agentchat_scanner::FindingKind::ForbiddenPath);
            if unredactable || worst >= agentchat_scanner::Severity::High {
                ROOM_HISTORY_WITHHELD_TEXT.to_string()
            } else {
                scanner.redact(&raw_text, &report).0
            }
        } else {
            raw_text
        };
        let seq = {
            let mut st = self.state();
            let hr = st.host_rooms.get_mut(&spec.room_session)?;
            if !hr.active {
                return None;
            }
            let next_seq = hr.latest_history_seq.saturating_add(1);
            hr.latest_history_seq = next_seq;
            let q = st
                .room_history
                .entry(spec.room_session.clone())
                .or_default();
            q.push_back(RoomHistoryEntry {
                seq: next_seq,
                envelope_id: spec.envelope_id,
                sent_at: spec.sent_at,
                thread: spec.thread,
                author: spec.author,
                to: spec.to,
                to_sessions: spec.to_sessions,
                reply_expected: spec.reply_expected,
                text,
                attachments: spec.attachments,
            });
            while q.len() > max_entries {
                q.pop_front();
            }
            let oldest_seq = q.front().map_or(next_seq, |e| e.seq);
            let by_member = st
                .room_history_member_envelopes
                .entry(spec.room_session.clone())
                .or_default();
            for (member_grant, env_id) in spec.member_envelopes {
                by_member
                    .entry(member_grant)
                    .or_default()
                    .insert(next_seq, env_id);
            }
            for map in by_member.values_mut() {
                map.retain(|s, _| *s >= oldest_seq);
            }
            by_member.retain(|_, map| !map.is_empty());
            if by_member.is_empty() {
                st.room_history_member_envelopes.remove(&spec.room_session);
            }
            next_seq
        };
        self.persist_rooms().await;
        self.persist_room_history().await;
        Some(seq)
    }

    /// Records a room `EnvelopeId` observed by a guest (inbound live/mailbox or own outbound
    /// post/reply) so a subsequent `Control::RoomHistoryReplay` never duplicates it.
    pub(crate) async fn record_guest_room_seen_envelope(
        &self,
        grant: &GrantId,
        envelope_id: EnvelopeId,
    ) {
        let changed = {
            let mut st = self.state();
            st.guest_rooms
                .get_mut(grant)
                .is_some_and(|gr| gr.record_seen_envelope(envelope_id))
        };
        if changed {
            self.persist_rooms().await;
        }
    }

    /// Returns `true` iff `envelope_id` was already presented to the guest via a non-directed
    /// `Control::RoomHistoryReplay` digest (`F-08` replay-before-mailbox deduplication).
    pub(crate) fn guest_room_already_replayed(
        &self,
        grant: &GrantId,
        envelope_id: &EnvelopeId,
    ) -> bool {
        let st = self.state();
        Self::guest_room_key_for_grant(&st, grant)
            .and_then(|gk| st.guest_rooms.get(&gk))
            .is_some_and(|gr| gr.replayed_envelope_ids.contains(envelope_id))
    }

    /// Host side: handles an authenticated `Control::RoomHistoryRequest` from an active
    /// `room_history_v1`-capable room member (strictly fail-closed for removed/revoked members,
    /// rate-limited, fail-closed `audit_append`, epoch-bound, and degraded-read safe).
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors the Control::RoomHistoryRequest wire fields"
    )]
    pub(crate) async fn handle_room_history_request(
        &self,
        header: &EnvelopeHeader,
        grant: &GrantId,
        session: &SharedSessionId,
        after_seq: u64,
        limit: u16,
        epoch: u64,
    ) -> Result<(), EngineError> {
        if &header.grant != grant {
            return Err(EngineError::Forbidden(
                "room_history_request grant mismatch".to_string(),
            ));
        }
        // Degraded-read recovery guard (`F-12`): attempt re-hydration before serving history so
        // an unreadable SecretStore blob never returns an empty replay that skips guest cursors.
        if self
            .state()
            .degraded_recovery_keys
            .contains(ROOM_HISTORY_SECRET_KEY)
            && self.try_recover_degraded_room_history().await.is_err()
        {
            return Err(EngineError::Unavailable(
                "room history temporarily unreadable".to_string(),
            ));
        }
        let now = self.now();
        let g = self
            .inner
            .store
            .grant(grant)
            .await?
            .filter(|g| {
                !g.revoked
                    && g.expires_at.is_none_or(|e| e > now)
                    && g.grantee_devices.contains(&header.from)
            })
            .ok_or_else(|| {
                EngineError::Forbidden(
                    "room_history_request grant is missing, revoked, or expired".to_string(),
                )
            })?;
        let owner_session = self.session_record(&g.session).await?;
        if owner_session.stopped || owner_session.is_grantee || owner_session.id != *session {
            return Err(EngineError::Forbidden(
                "room_history_request target session is inactive or mismatched".to_string(),
            ));
        }

        // Per-grant rate limit + fail-closed audit receipt (`F-03`) BEFORE mutating/sending.
        let allowed = {
            let limits = self.limits();
            let mut st = self.state();
            check_history_rate_limit(
                &mut st.history_request_rate,
                grant,
                now,
                limits.rate_window_s,
                limits.grant_requests_per_window as usize,
            )
        };
        let audit_receipt = Receipt {
            envelope_id: header.id.clone(),
            evaluated_at: now,
            stages: vec![StageOutcome {
                stage: Stage::RateAndBudget,
                passed: allowed,
                note: Some(if allowed {
                    "control:room_history_request".to_string()
                } else {
                    "g8:room_history_request_rate_limited".to_string()
                }),
            }],
            redactions: 0,
        };
        self.inner
            .store
            .audit_append(&audit_receipt)
            .await
            .map_err(|e| EngineError::Unavailable(format!("audit append failed: {e}")))?;
        if !allowed {
            return Err(EngineError::Policy(ReasonCode::RateLimited));
        }

        let max_entries = usize::from(self.limits().room_history_max_entries).max(1);
        let cap = if limit == 0 {
            max_entries
        } else {
            usize::from(limit).min(max_entries)
        };

        let (
            member_participant,
            member_session,
            has_large_cap,
            has_attachments_cap,
            mut entries,
            mut truncated,
            latest_seq,
            room_epoch,
        ) = {
            let st = self.state();
            let hr = st
                .host_rooms
                .get(session)
                .filter(|hr| hr.active)
                .ok_or_else(|| {
                    EngineError::Forbidden("room_history_request for inactive room".to_string())
                })?;
            // Epoch binding (`F-11`): reject mismatched non-zero epochs.
            if epoch != 0 && epoch != hr.epoch {
                return Err(EngineError::Forbidden(
                    "room_history_request epoch mismatch".to_string(),
                ));
            }
            let member = hr.members.get(grant).ok_or_else(|| {
                EngineError::Forbidden(
                    "room_history_request sender is not an active room member".to_string(),
                )
            })?;
            if member.legacy || member.device_addr() != header.from {
                return Err(EngineError::Forbidden(
                    "room_history_request sender identity or capability mismatch".to_string(),
                ));
            }
            let grant_caps = st.peer_grant_caps.get(grant);
            let has_history_cap = grant_caps.is_some_and(|caps| caps.contains(CAP_ROOM_HISTORY_V1));
            if !has_history_cap {
                return Err(EngineError::Forbidden(
                    "room_history_request peer did not advertise room_history_v1".to_string(),
                ));
            }
            let has_large_cap = grant_caps
                .is_some_and(|caps| caps.contains(agentchat_ipc_contract::CAP_ROOM_LARGE_V1));
            let has_attachments_cap =
                grant_caps.is_some_and(|caps| caps.contains(CAP_ATTACHMENTS_V1));
            let member_envs = st
                .room_history_member_envelopes
                .get(session)
                .and_then(|m| m.get(grant));
            let ring = st.room_history.get(session);
            let oldest_retained = ring.and_then(|q| q.front().map(|e| e.seq));
            let mut matched: Vec<RoomHistoryEntry> = ring
                .into_iter()
                .flat_map(|q| q.iter())
                .filter(|e| e.seq > after_seq)
                .cloned()
                .map(|mut e| {
                    if let Some(env_id) = member_envs.and_then(|m| m.get(&e.seq)) {
                        e.envelope_id = env_id.clone();
                    }
                    e
                })
                .collect();
            let mut trunc =
                oldest_retained.is_some_and(|oldest| oldest > after_seq.saturating_add(1));
            if matched.len() > cap {
                let drop_count = matched.len() - cap;
                matched.drain(..drop_count);
                trunc = true;
            }
            (
                member.participant.clone(),
                member.session.clone(),
                has_large_cap,
                has_attachments_cap,
                matched,
                trunc,
                hr.latest_history_seq,
                hr.epoch,
            )
        };

        if !has_large_cap {
            for entry in &mut entries {
                cap_history_entry_for_legacy_guest(entry, &member_participant, &member_session);
            }
        }
        if !has_attachments_cap {
            for entry in &mut entries {
                if !entry.attachments.is_empty() {
                    let count = entry.attachments.len();
                    entry.attachments.clear();
                    entry.text =
                        crate::attachments::append_legacy_omitted_notice(&entry.text, count);
                }
            }
        }

        // Defense-in-depth DLP pre-scan BEFORE `max_body_bytes` sizing (`F-09` / `CARBON-06`):
        // ensures entries newly matching `local_secrets` after recording are withheld/redacted
        // before slicing so `evaluate_outbound` can never expand the payload past `max_body_bytes`.
        let scanner = self.current_scanner();
        for entry in &mut entries {
            if scanner
                .scan(&entry.author.display_name)
                .worst_severity()
                .is_some()
            {
                entry.author.display_name = "Member".to_string();
            }
            if scanner
                .scan(&entry.author.handle)
                .worst_severity()
                .is_some()
            {
                entry.author.handle.clear();
            }
            if scanner
                .scan(&entry.author.session_title)
                .worst_severity()
                .is_some()
            {
                entry.author.session_title = "Shared session".to_string();
            }
            let report = scanner.scan(&entry.text);
            if let Some(worst) = report.worst_severity() {
                let unredactable = report.has_unredactable()
                    || report
                        .findings
                        .iter()
                        .any(|f| f.kind == agentchat_scanner::FindingKind::ForbiddenPath);
                if unredactable || worst >= agentchat_scanner::Severity::High {
                    entry.text = ROOM_HISTORY_WITHHELD_TEXT.to_string();
                    entry.attachments.clear();
                } else {
                    entry.text = scanner.redact(&entry.text, &report).0;
                }
            }
        }

        let max_body_bytes = self.limits().max_body_bytes as usize;
        let thread = self.inner.ids.thread();
        let task = self.inner.ids.task();

        let build_body = |entries: &[RoomHistoryEntry], truncated: bool| -> EnvelopeBody {
            let (from_seq, to_seq) = match (entries.first(), entries.last()) {
                (Some(first), Some(last)) => (first.seq, last.seq),
                _ => (latest_seq, latest_seq),
            };
            EnvelopeBody {
                thread: thread.clone(),
                task: task.clone(),
                seq: 0,
                hops: 0,
                target: Some(member_session.clone()),
                binding_generation: 0,
                kind: BodyKind::Control(Control::RoomHistoryReplay {
                    grant: grant.clone(),
                    session: session.clone(),
                    from_seq,
                    to_seq,
                    truncated,
                    entries: entries.to_vec(),
                    epoch: room_epoch,
                }),
            }
        };

        // Dynamically trim oldest entries so the serialized replay ALWAYS fits under `max_body_bytes`.
        let mut body = build_body(&entries, truncated);
        while entries.len() > 1
            && serde_json::to_vec(&body).map_or(usize::MAX, |v| v.len()) > max_body_bytes
        {
            entries.remove(0);
            truncated = true;
            body = build_body(&entries, truncated);
        }
        if entries.len() == 1
            && serde_json::to_vec(&body).map_or(usize::MAX, |v| v.len()) > max_body_bytes
        {
            truncated = true;
            let mut budget = entries[0].text.len();
            while budget > 64 {
                budget = (budget * 3) / 4;
                entries[0].text = truncate_utf8_bytes(&entries[0].text, budget);
                body = build_body(&entries, truncated);
                if serde_json::to_vec(&body).map_or(usize::MAX, |v| v.len()) <= max_body_bytes {
                    break;
                }
            }
        }

        match self.send_body(&header.from, grant, body, false).await? {
            crate::pipeline::outbound::SendOutcome::Sent { .. } => Ok(()),
            crate::pipeline::outbound::SendOutcome::Blocked(ReasonCode::RateLimited) => Err(
                EngineError::Unavailable("room history replay rate-limited".to_string()),
            ),
            crate::pipeline::outbound::SendOutcome::Blocked(code) => {
                tracing::warn!(
                    target: "agentchat::room",
                    %grant,
                    ?code,
                    "room history replay blocked by outbound policy"
                );
                Ok(())
            }
            crate::pipeline::outbound::SendOutcome::Held { worst } => {
                tracing::warn!(
                    target: "agentchat::room",
                    %grant,
                    ?worst,
                    "room history replay held by outbound policy"
                );
                Ok(())
            }
        }
    }

    /// Guest side: sends one bounded `Control::RoomHistoryRequest` when the host advertised
    /// `"room_history_v1"` and either `latest_history_seq > last_seen_history_seq` or `force_probe`
    /// is set (reconnect catch-up probe). Guarded by `in_flight_history_requests`.
    pub(crate) async fn maybe_request_room_history(
        &self,
        grant: &GrantId,
        latest_history_seq: u64,
        force_probe: bool,
    ) {
        let now = self.now();
        let req_spec = {
            let mut st = self.state();
            if st.revoked_received.contains(grant) {
                return;
            }
            let Some(gr) = st.guest_rooms.get(grant).cloned() else {
                return;
            };
            // Same-PC local pairs stay synchronized in-process; only remote guests use wire replay.
            if gr.host == self.me() {
                return;
            }
            let host_supports_history = st
                .peer_grant_caps
                .get(grant)
                .is_some_and(|caps| caps.contains(CAP_ROOM_HISTORY_V1));
            if !host_supports_history {
                return;
            }
            if !force_probe && latest_history_seq <= gr.last_seen_history_seq {
                return;
            }
            let target_seq = latest_history_seq.max(gr.last_seen_history_seq.saturating_add(1));
            if let Some(&(in_flight_target, sent_at)) = st.in_flight_history_requests.get(grant)
                && in_flight_target >= target_seq
                && now.as_millis().saturating_sub(sent_at.as_millis())
                    < HISTORY_REQUEST_DEDUP_WINDOW_MS
            {
                return;
            }
            st.in_flight_history_requests
                .insert(grant.clone(), (target_seq, now));
            Some((gr.host, gr.host_session, gr.last_seen_history_seq, gr.epoch))
        };
        let Some((host, host_session, after_seq, epoch)) = req_spec else {
            return;
        };
        let body = EnvelopeBody {
            thread: self.inner.ids.thread(),
            task: self.inner.ids.task(),
            seq: 0,
            hops: 0,
            target: Some(host_session.clone()),
            binding_generation: 0,
            kind: BodyKind::Control(Control::RoomHistoryRequest {
                grant: grant.clone(),
                session: host_session,
                after_seq,
                limit: self.limits().room_history_max_entries,
                epoch,
            }),
        };
        if !matches!(
            self.send_body(&host, grant, body, false).await,
            Ok(crate::pipeline::outbound::SendOutcome::Sent { .. })
        ) {
            self.state().in_flight_history_requests.remove(grant);
        }
    }

    /// Probes every active remote `room_history_v1`-capable `GuestRoom` for missed history on
    /// reconnect so guests waking after >72h/7d sleep catch up even without a roster change.
    ///
    /// Gated by the per-grant exponential backoff ledger (`5m -> 30m -> 2h -> 24h`, 5-strike cap)
    /// so brief WS reconnects never storm dead/unresponsive hosts.
    pub(crate) async fn request_room_history_catchup_all(&self) {
        let now = self.now();
        let grants: Vec<GrantId> = {
            let st = self.state();
            let me = self.me();
            st.guest_rooms
                .iter()
                .filter(|(g, gr)| {
                    gr.host != me
                        && !st.revoked_received.contains(*g)
                        && st
                            .peer_grant_caps
                            .get(*g)
                            .is_some_and(|caps| caps.contains(CAP_ROOM_HISTORY_V1))
                })
                .map(|(g, _)| g.clone())
                .collect()
        };
        let mut reconcile_candidates = Vec::new();
        let mut ledger_dirty = false;
        for grant in grants {
            match self.check_grant_probe_allowed(&grant, now) {
                crate::room::persist::GrantProbeDecision::Send => {
                    self.maybe_request_room_history(&grant, 0, true).await;
                    if self.record_grant_probe_attempt(&grant, now) {
                        ledger_dirty = true;
                    }
                }
                crate::room::persist::GrantProbeDecision::Backoff => {}
                crate::room::persist::GrantProbeDecision::NeedsReconcile => {
                    reconcile_candidates.push(grant);
                }
            }
        }
        if ledger_dirty {
            self.persist_grant_probe_ledger().await;
        }
        if !reconcile_candidates.is_empty() {
            self.reconcile_unanswered_grants(&reconcile_candidates, now)
                .await;
        }
    }

    /// Guest side: handles an authenticated `Control::RoomHistoryReplay` from the room host,
    /// enforcing PolicyGuard-equivalent controls (paused, muted, muted_members, RepoPolicy,
    /// G12 tripwires, rate limit, fail-closed `audit_append`, active in-flight request, epoch
    /// binding, durable inbox-first persistence with rollback, Ring-0 `Cleared<InboundDelivery>`,
    /// and `awaiting_hook_proof` confinement).
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors the Control::RoomHistoryReplay wire fields"
    )]
    pub(crate) async fn handle_room_history_replay(
        &self,
        opened: &agentchat_crypto::Opened,
        body: &EnvelopeBody,
        grant: &GrantId,
        session: &SharedSessionId,
        from_seq: u64,
        to_seq: u64,
        truncated: bool,
        entries: Vec<RoomHistoryEntry>,
        epoch: u64,
    ) -> Result<(), EngineError> {
        let header = opened.header();
        if &header.grant != grant {
            return Err(EngineError::Forbidden(
                "room_history_replay grant mismatch".to_string(),
            ));
        }
        let now = self.now();
        if self.state().revoked_received.contains(grant) {
            return Err(EngineError::Forbidden("grant revoked".to_string()));
        }
        let local_grant = self
            .inner
            .store
            .grant(grant)
            .await?
            .filter(|g| !g.revoked && g.expires_at.is_none_or(|e| e > now))
            .ok_or_else(|| {
                EngineError::Forbidden(
                    "room_history_replay grant is missing, revoked, or expired".to_string(),
                )
            })?;
        // G5 mute (`F-01`): drop silently when the local grant is muted.
        if local_grant.muted {
            return Ok(());
        }
        let local_session = self
            .inner
            .store
            .get_shared_session(&local_grant.session)
            .await?
            .filter(|s| !s.stopped)
            .ok_or_else(|| {
                EngineError::Forbidden(
                    "room_history_replay rejected on stopped session".to_string(),
                )
            })?;

        // Per-grant rate limit + fail-closed `audit_append` (`F-03`) BEFORE mutating any state.
        let allowed = {
            let limits = self.limits();
            let mut st = self.state();
            check_history_rate_limit(
                &mut st.history_replay_rate,
                grant,
                now,
                limits.rate_window_s,
                limits.grant_requests_per_window as usize,
            )
        };
        let audit_receipt = Receipt {
            envelope_id: header.id.clone(),
            evaluated_at: now,
            stages: vec![StageOutcome {
                stage: Stage::RateAndBudget,
                passed: allowed,
                note: Some(if allowed {
                    "control:room_history_replay".to_string()
                } else {
                    "g8:room_history_replay_rate_limited".to_string()
                }),
            }],
            redactions: 0,
        };
        self.inner
            .store
            .audit_append(&audit_receipt)
            .await
            .map_err(|e| EngineError::Unavailable(format!("audit append failed: {e}")))?;
        if !allowed {
            return Err(EngineError::Policy(ReasonCode::RateLimited));
        }

        // Validate host binding, epoch, active in-flight request, and crash-replay idempotence
        // WITHOUT mutating `GuestRoom` or popping `in_flight_history_requests` prematurely (`F-03`, `F-07`, `F-11`).
        let (guest_room, in_memory_inbox_ids, already_enqueued_replay) = {
            let st = self.state();
            let Some(gr) = st.guest_rooms.get(grant).cloned() else {
                return Err(EngineError::Forbidden(
                    "room_history_replay for unknown guest room".to_string(),
                ));
            };
            if gr.host != header.from || gr.host_session != *session {
                return Err(EngineError::Forbidden(
                    "room_history_replay host or session mismatch".to_string(),
                ));
            }
            // Epoch binding (`F-11`): drop stale old-epoch replays without clearing the new
            // epoch's in-flight request or mutating `last_seen_history_seq`.
            if epoch != 0 && gr.epoch != 0 && epoch != gr.epoch {
                return Ok(());
            }
            // Crash-replay idempotence (`F-07`): if this exact replay envelope already persisted
            // its digest in `st.inbox` before a crash, only advance the cursor/seen IDs.
            let already_enqueued = st.inbox.iter().any(|e| {
                e.source_envelope_id.as_ref() == Some(&header.id)
                    && e.peer_route_grant.as_ref() == Some(grant)
            });
            if !already_enqueued {
                // Unsolicited replay gating (`F-03`): require an active in-flight request within
                // the bounded acceptance window.
                let has_active_request =
                    st.in_flight_history_requests
                        .get(grant)
                        .is_some_and(|&(_, sent_at)| {
                            now.as_millis().saturating_sub(sent_at.as_millis())
                                <= HISTORY_REPLAY_ACCEPT_WINDOW_MS
                        });
                if !has_active_request {
                    return Err(EngineError::Forbidden(
                        "unsolicited room history replay".to_string(),
                    ));
                }
            }
            let inbox_ids: BTreeSet<EnvelopeId> = st
                .inbox
                .iter()
                .filter_map(|e| e.source_envelope_id.clone())
                .collect();
            (gr, inbox_ids, already_enqueued)
        };

        if already_enqueued_replay {
            self.advance_guest_room_history_cursor(
                grant, &entries, &entries, from_seq, to_seq, epoch,
            )
            .await;
            return Ok(());
        }

        // Deduplicate against `GuestRoom.seen_envelope_ids`, in-memory inbox, and 7-day SQLite
        // `seen_envelopes` (`F-08`), and filter out per-member muted authors (`F-01`).
        let mut unseen = Vec::new();
        for entry in &entries {
            let already_seen = guest_room.seen_envelope_ids.contains(&entry.envelope_id)
                || in_memory_inbox_ids.contains(&entry.envelope_id)
                || matches!(
                    self.inner.store.is_envelope_seen(&entry.envelope_id).await,
                    Ok(true)
                );
            let muted_author = guest_room.muted_members.contains(&entry.author.participant);
            if !already_seen && !muted_author {
                unseen.push(entry.clone());
            }
        }

        if unseen.is_empty() {
            self.advance_guest_room_history_cursor(grant, &entries, &[], from_seq, to_seq, epoch)
                .await;
            return Ok(());
        }
        unseen.sort_by_key(|e| e.seq);

        let own_display = self.display_name();
        let safe_room_title = sanitize_label(&guest_room.title, MAX_LABEL_CHARS, "Group chat");
        let host_member = guest_room.members.iter().find(|m| m.host);
        let from_display = host_member.map_or_else(
            || format_safe_peer_member_label("", &safe_room_title, None, &own_display),
            |m| format_safe_peer_member_label(&m.handle, &m.display_name, None, &own_display),
        );
        let participants = roster_participant_labels(&guest_room.members);

        let first_seq = unseen.first().map_or(from_seq, |e| e.seq);
        let last_seq = unseen.last().map_or(to_seq, |e| e.seq);
        let count = unseen.len();
        let mut digest = String::new();
        if truncated {
            digest.push_str(&format!(
                "Missed room messages while offline ({count} shown, seq {first_seq}..={last_seq}, older messages trimmed):\n"
            ));
        } else {
            digest.push_str(&format!(
                "Missed room messages while offline ({count} messages, seq {first_seq}..={last_seq}):\n"
            ));
        }
        // G12 tripwire scan across every unseen entry AND combined digest (`F-01`), plus
        // roster-verified speaker disambiguation & per-line addressee labels (`F-14`).
        let mut risk_chips: Vec<String> = Vec::new();
        for entry in &unseen {
            let author_label = self.guest_room_author_label(&entry.author, &guest_room.members);
            let (clean_text, _) = sanitize(&entry.text);
            for chip in crate::tripwire::scan(&clean_text) {
                if !risk_chips.contains(&chip) {
                    risk_chips.push(chip);
                }
            }
            let single_line = clean_text.replace('\n', " ");
            let ts_str = format_utc_timestamp(entry.sent_at);
            if entry.to.is_empty() {
                digest.push_str(&format!("[{ts_str}] {author_label}: {single_line}\n"));
            } else {
                let to_label = resolve_to_label(&entry.to, &entry.to_sessions, &guest_room.members);
                digest.push_str(&format!(
                    "[{ts_str}] {author_label} -> {to_label}: {single_line}\n"
                ));
            }
        }
        let (sanitized_digest, _) = sanitize(digest.trim_end());
        for chip in crate::tripwire::scan(&sanitized_digest) {
            if !risk_chips.contains(&chip) {
                risk_chips.push(chip);
            }
        }

        let local_endpoint = guest_room.local_endpoint.clone();
        let thread = guest_room
            .default_thread
            .clone()
            .or_else(|| unseen.first().map(|e| e.thread.clone()))
            .unwrap_or_else(|| body.thread.clone());
        let task = self.inner.ids.task();

        // Full PolicyGuard-equivalent live eligibility check (`F-01`, `F-16`, Law L8, Fitz 1a):
        // paused, local_grant.mode.min(local_session.mode), RepoPolicy (fail-closed,
        // disable_auto_answer + max_mode), and G12 tripwires (informational on unclamped live
        // harness sessions; held as `human_only` when explicitly clamped to `ReadOnly`).
        let paused = self.state().paused;
        let repo = self.repo_policy_fail_closed(&local_session);
        let mut effective_mode = local_grant.mode.min(local_session.mode);
        if let Some(ref rp) = repo {
            if rp.disable_auto_answer {
                effective_mode = AnsweringMode::AskMeFirst;
            } else if let Some(cap) = rp.max_mode {
                effective_mode = effective_mode.min(cap);
            }
        }
        let live_cap = self.turn_base_capability(Some(&local_session), true);
        let guard = self.guard_status(&local_endpoint);
        let live_mode_eligible = !paused
            && !delegated_cannot_clamp(guard, live_cap, self.account_read_scope())
            && effective_mode == AnsweringMode::LiveReadOnly
            && (live_cap != ConfineCapability::ReadOnly || risk_chips.is_empty());
        let guard_admits_live = guard.admits_live();

        let catchup_room_tag = RoomTag {
            session: guest_room.host_session.clone(),
            seq: last_seq,
            author: None,
            to: Vec::new(),
            reply_expected: false,
            quiet: false,
            auto: false,
            in_reply_to: None,
            to_sessions: Vec::new(),
            auto_paused_notice: false,
            private: None,
        };
        let catchup_delivery = if live_mode_eligible {
            build_room_catchup_delivery(
                opened,
                body,
                task.clone(),
                thread.clone(),
                local_session.id.clone(),
                catchup_room_tag,
                sanitized_digest.clone(),
                risk_chips.clone(),
                now,
            )
        } else {
            None
        };
        let store_as_live = live_mode_eligible && catchup_delivery.is_some();
        let live_enforced = store_as_live && guard_admits_live;
        let awaiting_hook_proof = store_as_live && !guard_admits_live;

        let mut replayed_refs: Vec<AttachmentRef> = Vec::new();
        let max_atts = usize::from(self.limits().attach_max_per_message);
        for entry in &unseen {
            for att in &entry.attachments {
                if replayed_refs.len() >= max_atts {
                    break;
                }
                replayed_refs.push(att.clone());
            }
        }
        let replayed_attachments = self
            .ingest_inbound_attachments(
                grant,
                &task,
                Some(&local_endpoint),
                &from_display,
                PeerOrigin::Peer,
                &replayed_refs,
                false,
            )
            .await;

        let item = InboxItem {
            ticket: task.clone(),
            thread: thread.clone(),
            from_display: from_display.clone(),
            intent: Intent::Ask,
            framed_text: sanitized_digest,
            received_at: now,
            turns_remaining: None,
            source: PeerOrigin::Peer,
            from_device: None,
            item_kind: Some(if store_as_live {
                InboxItemKind::Request
            } else {
                InboxItemKind::Inform
            }),
            room: Some(safe_room_title.clone()),
            to: Some("everyone".to_string()),
            participants,
            reply_expected: Some(false),
            private: false,
            attachments: replayed_attachments,
        };

        let entry = InboxEntry {
            endpoint: Some(local_endpoint.clone()),
            item,
            is_note: false,
            human_only: !store_as_live,
            awaiting_hook_proof,
            lease: None,
            nudged: false,
            last_ring_floor: false,
            live_capability: store_as_live.then_some(live_cap),
            owner_approved: false,
            peer: Some(guest_room.host.clone()),
            session_closed_title: None,
            origin_evidence: None,
            peer_route_grant: Some(grant.clone()),
            session: Some(local_session.id.clone()),
            seq: 0,
            reply_optional: true,
            quiet_ride_along: false,
            room_session: Some(guest_room.host_session.clone()),
            room_host: Some(guest_room.host.clone()),
            private_room: None,
            source_envelope_id: Some(header.id.clone()),
            explicit_read_only_clamp: store_as_live && live_cap == ConfineCapability::ReadOnly,
            requeue_count: 0,
        };

        let stored_ticket = if store_as_live {
            Some(Ticket {
                task: task.clone(),
                thread: thread.clone(),
                direction: Direction::Inbound,
                peer: guest_room.host.clone(),
                grant: grant.clone(),
                session: Some(local_session.id.clone()),
                endpoint: Some(local_endpoint.clone()),
                intent: Intent::Ask,
                state: TaskState::Working,
                reason: None,
                reply_text: None,
                provenance: None,
                reply_source: PeerOrigin::Peer,
                reply_from: None,
                origin_evidence: None,
                seq: 0,
                created_at: now,
                waiting: 0,
                content_waiters: 0,
                live_approved: true,
                room: super::RoomTicketMeta {
                    reply_optional: true,
                    room_session: Some(guest_room.host_session.clone()),
                    room_host: Some(guest_room.host.clone()),
                    room_author_label: Some(from_display.clone()),
                    room_to_label: Some("everyone".to_string()),
                    private_room: None,
                },
            })
        } else {
            None
        };

        // Stage inbox, ticket, and Ring-0 `Cleared<InboundDelivery>` and persist inbox STRICTLY
        // BEFORE advancing cursor/seen IDs, rolling back completely on error (`F-07`).
        let mut evicted_entries: Vec<(usize, InboxEntry)> = Vec::new();
        {
            let mut st = self.state();
            // Cap unread catch-up digests per room so a compromised host cannot bloat `st.inbox` (`F-03`).
            let unread_digest_indices: Vec<usize> = st
                .inbox
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    e.endpoint.as_ref() == Some(&local_endpoint)
                        && e.lease.is_none()
                        && e.reply_optional
                        && e.room_session.as_ref() == Some(&guest_room.host_session)
                        && e.item
                            .framed_text
                            .starts_with("Missed room messages while offline (")
                })
                .map(|(i, _)| i)
                .collect();
            if unread_digest_indices.len() >= MAX_UNREAD_CATCHUP_DIGESTS_PER_ROOM {
                let drop_n = unread_digest_indices.len() + 1 - MAX_UNREAD_CATCHUP_DIGESTS_PER_ROOM;
                for idx in unread_digest_indices.into_iter().take(drop_n).rev() {
                    let removed = st.inbox.remove(idx);
                    evicted_entries.push((idx, removed));
                }
            }
            if let Some(ref ticket) = stored_ticket {
                st.tickets.insert(task.clone(), ticket.clone());
            }
            if let Some(delivery) = catchup_delivery {
                st.live_deliveries.insert(task.clone(), delivery);
            }
            st.inbox.push(entry);
        }

        if let Err(err) = self.persist_inbox_strict().await {
            // Roll back staged memory mutations so retries see clean state and unchanged cursors (`F-07`).
            let mut st = self.state();
            st.inbox.retain(|e| e.item.ticket != task);
            for (idx, prev) in evicted_entries.into_iter().rev() {
                let pos = idx.min(st.inbox.len());
                st.inbox.insert(pos, prev);
            }
            st.tickets.remove(&task);
            st.live_deliveries.remove(&task);
            st.inbound_tickets.remove(&task);
            return Err(err);
        }

        // Persist auxiliary ticket & Ring-0 live delivery records (surviving daemon restarts, `F-06`).
        if let Some(ref stored) = stored_ticket {
            let _ = self
                .inner
                .store
                .task_set(&task, TaskState::Working, None, None)
                .await;
            self.record_stored_inbound_ticket(stored).await;
            self.persist_live_deliveries().await;
        }
        if !evicted_entries.is_empty() {
            {
                let mut st = self.state();
                for (_, removed) in &evicted_entries {
                    st.live_deliveries.remove(&removed.item.ticket);
                    st.inbound_tickets.remove(&removed.item.ticket);
                    if let Some(t) = st.tickets.get_mut(&removed.item.ticket) {
                        t.state = TaskState::Completed;
                    }
                }
            }
            self.persist_live_deliveries().await;
            self.persist_inbound_tickets().await;
        }

        // ONLY AFTER `persist_inbox_strict()` succeeds: advance cursor & seen/replayed IDs (`F-07`, `F-08`).
        self.advance_guest_room_history_cursor(grant, &entries, &unseen, from_seq, to_seq, epoch)
            .await;

        if live_enforced {
            let incoming_route = PeerRouteKey::Room {
                host: guest_room.host.clone(),
                session: guest_room.host_session.clone(),
            };
            let busy = match self.confined_turn(&local_endpoint) {
                None => false,
                Some(turn) => {
                    let turn_route = self.peer_route_key_for_turn(&turn);
                    !(turn.phase == agentchat_policy::confine::ConfinePhase::Cooling
                        && turn_route == incoming_route)
                }
            } || self.is_human_turn_active(&local_endpoint);
            if !busy {
                let catchup_base = SafeLabel::new(&format!("{safe_room_title} ({count} missed)"))
                    .as_str()
                    .to_string();
                let topic = self.decorate_wake_title(&local_endpoint, &catchup_base);
                if let Some(bell) = build_room_catchup_doorbell(
                    opened,
                    body,
                    &from_display,
                    &topic,
                    task.clone(),
                    now,
                ) {
                    // Never stamp `last_ring_floor = true` on `reply_optional` catch-up digests (`F-10`).
                    let _ = self
                        .ring_with_ledger_detailed(&task, &local_endpoint, bell)
                        .await;
                }
            }
        }
        self.bump();
        Ok(())
    }

    async fn advance_guest_room_history_cursor(
        &self,
        grant: &GrantId,
        all_entries: &[RoomHistoryEntry],
        unseen_entries: &[RoomHistoryEntry],
        from_seq: u64,
        to_seq: u64,
        epoch: u64,
    ) {
        let max_entry_seq = all_entries.iter().map(|e| e.seq).max().unwrap_or(0);
        {
            let mut st = self.state();
            st.in_flight_history_requests.remove(grant);
            if let Some(gr) = st.guest_rooms.get_mut(grant) {
                if all_entries.is_empty() {
                    // Empty replay advances cursor ONLY when epoch matches and `from_seq == to_seq` (`F-11`).
                    let epoch_ok = epoch == 0 || gr.epoch == 0 || epoch == gr.epoch;
                    if epoch_ok && from_seq == to_seq {
                        gr.last_seen_history_seq = gr.last_seen_history_seq.max(to_seq);
                    }
                } else {
                    let new_cursor = gr.last_seen_history_seq.max(to_seq).max(max_entry_seq);
                    gr.last_seen_history_seq = new_cursor;
                    for entry in all_entries {
                        gr.record_seen_envelope(entry.envelope_id.clone());
                    }
                    // Record non-directed unseen IDs so late-arriving 7-day mailbox copies do not
                    // duplicate what the catch-up digest already surfaced (`F-08`).
                    for entry in unseen_entries {
                        if !entry.reply_expected {
                            gr.record_replayed_envelope(entry.envelope_id.clone());
                        }
                    }
                }
            }
        }
        self.persist_rooms().await;
    }
}
