//! Encrypted host room history ring buffer and guest catch-up replay (`ICR ROOM-HISTORY-001`,
//! `"room_history_v1"`).
//!
//! Architecture invariants:
//! - Zero SQLite schema bump: persisted encrypted in `SecretStore` key `agentchat/room-history`.
//! - Strictly capability-gated: `Control::RoomHistoryRequest` and `Control::RoomHistoryReplay`
//!   are NEVER emitted to peers lacking `"room_history_v1"` in `SessionConnect.caps`/`RoomState.caps`.
//! - Fail-closed authorization: host verifies active, non-revoked `HostRoomMember` membership;
//!   guest verifies active `GuestRoom` host binding and deduplicates against the 7-day mailbox.
//! - Confinement (Invariant I3): catch-up summaries enter live sessions strictly under
//!   `reply_optional = true` (`ConfinePhase::Cooling`, `ConfineCapability::ReadOnly`, zero Stop
//!   nag, zero `NoAnswer` escalation), and stay `human_only = true` in non-live modes.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use agentchat_ipc_contract::InboxItem;
use agentchat_policy::confine::ConfineCapability;
use agentchat_policy::{
    GuardStatus, InboxItemKind, PeerOrigin, SafeLabel, build_room_catchup_doorbell, sanitize,
};
use agentchat_protocol::{
    AnsweringMode, BodyKind, CAP_ROOM_HISTORY_V1, Control, EnvelopeBody, EnvelopeHeader,
    EnvelopeId, GrantId, Intent, ParticipantId, RoomAuthor, RoomHistoryEntry, SharedSessionId,
    TaskState, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};

use super::{format_safe_peer_member_label, roster_participant_labels};
use crate::engine::{
    Direction, Engine, EngineError, InboxEntry, MAX_LABEL_CHARS, Ticket, sanitize_label,
};
use crate::origin::PeerRouteKey;

/// Per-entry stored text cap (bytes) so host history stays bounded in memory/SecretStore while
/// preserving full normal room messages and allowing dynamic replay byte-budget slicing.
pub(crate) const MAX_HISTORY_ENTRY_TEXT_BYTES: usize = 16_384;

/// Cooldown before a guest re-issues an identical in-flight `Control::RoomHistoryRequest`.
const HISTORY_REQUEST_DEDUP_WINDOW_MS: u64 = 30_000;

/// Encrypted `SecretStore` payload for `agentchat/room-history`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredRoomHistory {
    #[serde(default)]
    pub entries: BTreeMap<SharedSessionId, VecDeque<RoomHistoryEntry>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_envelopes: BTreeMap<SharedSessionId, BTreeMap<GrantId, BTreeMap<u64, EnvelopeId>>>,
}

/// Typed Parameter Object for recording a delivered room post or reply in the host ring buffer.
pub(crate) struct RoomHistoryRecordSpec {
    pub room_session: SharedSessionId,
    pub envelope_id: EnvelopeId,
    pub sent_at: Timestamp,
    pub thread: ThreadId,
    pub author: RoomAuthor,
    pub to: Vec<ParticipantId>,
    pub reply_expected: bool,
    pub text: String,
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

impl Engine {
    /// Appends one delivered room post or reply to the host room's bounded encrypted ring buffer
    /// and advances `HostRoom.latest_history_seq`. Returns `Some(seq)` if recorded.
    pub(crate) async fn record_room_history_entry(
        &self,
        spec: RoomHistoryRecordSpec,
    ) -> Option<u64> {
        let max_entries = usize::from(self.limits().room_history_max_entries).max(1);
        let text = truncate_utf8_bytes(&spec.text, MAX_HISTORY_ENTRY_TEXT_BYTES);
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
                reply_expected: spec.reply_expected,
                text,
            });
            while q.len() > max_entries {
                q.pop_front();
            }
            let oldest_seq = q.front().map_or(next_seq, |e| e.seq);
            if let Some(by_member) = st.room_history_member_envelopes.get_mut(&spec.room_session) {
                for map in by_member.values_mut() {
                    map.retain(|s, _| *s >= oldest_seq);
                }
                by_member.retain(|_, map| !map.is_empty());
            }
            next_seq
        };
        self.persist_rooms().await;
        self.persist_room_history().await;
        Some(seq)
    }

    /// Associates per-member fan-out `EnvelopeId`s with a recorded `history_seq` so later
    /// `Control::RoomHistoryReplay` messages carry the exact `EnvelopeId` each member received
    /// (enabling exact deduplication against 7-day mailbox delivery).
    pub(crate) async fn record_room_history_member_envelopes(
        &self,
        room_session: &SharedSessionId,
        seq: u64,
        delivered: Vec<(GrantId, EnvelopeId)>,
    ) {
        if delivered.is_empty() {
            return;
        }
        {
            let mut st = self.state();
            let oldest_seq = st
                .room_history
                .get(room_session)
                .and_then(|q| q.front().map(|e| e.seq))
                .unwrap_or(seq);
            if seq < oldest_seq {
                return;
            }
            let by_member = st
                .room_history_member_envelopes
                .entry(room_session.clone())
                .or_default();
            for (member_grant, env_id) in delivered {
                let seq_map = by_member.entry(member_grant).or_default();
                seq_map.insert(seq, env_id);
                seq_map.retain(|s, _| *s >= oldest_seq);
            }
        }
        self.persist_room_history().await;
    }

    /// Records a room `EnvelopeId` observed by a guest (inbound live/mailbox or own outbound
    /// post) so a subsequent `Control::RoomHistoryReplay` never duplicates it.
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

    /// Host side: handles an authenticated `Control::RoomHistoryRequest` from an active
    /// `room_history_v1`-capable room member (strictly fail-closed for removed/revoked members).
    pub(crate) async fn handle_room_history_request(
        &self,
        header: &EnvelopeHeader,
        grant: &GrantId,
        session: &SharedSessionId,
        after_seq: u64,
        limit: u16,
    ) -> Result<(), EngineError> {
        if &header.grant != grant {
            return Err(EngineError::Forbidden(
                "room_history_request grant mismatch".to_string(),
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

        let max_entries = usize::from(self.limits().room_history_max_entries).max(1);
        let cap = if limit == 0 {
            max_entries
        } else {
            usize::from(limit).min(max_entries)
        };

        let (member_session, mut entries, mut truncated, latest_seq) = {
            let st = self.state();
            let hr = st
                .host_rooms
                .get(session)
                .filter(|hr| hr.active)
                .ok_or_else(|| {
                    EngineError::Forbidden("room_history_request for inactive room".to_string())
                })?;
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
            let has_history_cap = st
                .peer_grant_caps
                .get(grant)
                .is_some_and(|caps| caps.contains(CAP_ROOM_HISTORY_V1));
            if !has_history_cap {
                return Err(EngineError::Forbidden(
                    "room_history_request peer did not advertise room_history_v1".to_string(),
                ));
            }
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
                member.session.clone(),
                matched,
                trunc,
                hr.latest_history_seq,
            )
        };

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

        let _ = self.send_body(&header.from, grant, body, false).await?;
        Ok(())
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
            Some((gr.host, gr.host_session, gr.last_seen_history_seq))
        };
        let Some((host, host_session, after_seq)) = req_spec else {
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
    pub(crate) async fn request_room_history_catchup_all(&self) {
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
        for grant in grants {
            self.maybe_request_room_history(&grant, 0, true).await;
        }
    }

    /// Guest side: handles an authenticated `Control::RoomHistoryReplay` from the room host,
    /// deduplicates against envelopes already delivered via the 7-day mailbox, and enqueues ONE
    /// compact chronological catch-up summary (`reply_optional = true`, `Cooling`, zero Stop nag).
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

        let (guest_room, in_memory_inbox_ids) = {
            let mut st = self.state();
            st.in_flight_history_requests.remove(grant);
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
            let inbox_ids: BTreeSet<EnvelopeId> = st
                .inbox
                .iter()
                .filter_map(|e| e.source_envelope_id.clone())
                .collect();
            (gr, inbox_ids)
        };

        let mut unseen = Vec::new();
        for entry in &entries {
            let already_seen = guest_room.seen_envelope_ids.contains(&entry.envelope_id)
                || in_memory_inbox_ids.contains(&entry.envelope_id)
                || matches!(
                    self.inner
                        .store
                        .inbox_is_processed(&entry.envelope_id)
                        .await,
                    Ok(Some(_))
                );
            if !already_seen {
                unseen.push(entry.clone());
            }
        }

        // Advance guest cursor and record all replayed envelope IDs before emitting catch-up.
        let max_entry_seq = entries.iter().map(|e| e.seq).max().unwrap_or(0);
        let new_cursor = guest_room
            .last_seen_history_seq
            .max(to_seq)
            .max(max_entry_seq);
        {
            let mut st = self.state();
            if let Some(gr) = st.guest_rooms.get_mut(grant) {
                gr.last_seen_history_seq = gr.last_seen_history_seq.max(new_cursor);
                for entry in &entries {
                    gr.record_seen_envelope(entry.envelope_id.clone());
                }
            }
        }
        self.persist_rooms().await;

        if unseen.is_empty() {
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
        for entry in &unseen {
            let author_label = format_safe_peer_member_label(
                &entry.author.handle,
                &entry.author.display_name,
                None,
                &own_display,
            );
            let (clean_text, _) = sanitize(&entry.text);
            let single_line = clean_text.replace('\n', " ");
            let ts_str = format_utc_timestamp(entry.sent_at);
            digest.push_str(&format!("[{ts_str}] {author_label}: {single_line}\n"));
        }
        let (sanitized_digest, _) = sanitize(digest.trim_end());

        let local_endpoint = guest_room.local_endpoint.clone();
        let thread = guest_room
            .default_thread
            .clone()
            .or_else(|| unseen.first().map(|e| e.thread.clone()))
            .unwrap_or_else(|| body.thread.clone());
        let task = self.inner.ids.task();

        let live_enforced = local_session.mode == AnsweringMode::LiveReadOnly
            && self.guard_status(&local_endpoint) == GuardStatus::Enforced;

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
            item_kind: Some(if live_enforced {
                InboxItemKind::Request
            } else {
                InboxItemKind::Inform
            }),
            room: Some(safe_room_title.clone()),
            to: Some("everyone".to_string()),
            participants,
            reply_expected: Some(false),
        };

        let entry = InboxEntry {
            endpoint: Some(local_endpoint.clone()),
            item,
            is_note: false,
            human_only: !live_enforced,
            lease: None,
            nudged: false,
            last_ring_floor: false,
            live_capability: live_enforced.then_some(ConfineCapability::ReadOnly),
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
            source_envelope_id: Some(header.id.clone()),
        };

        let stored_ticket = if live_enforced {
            let ticket = Ticket {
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
                },
            };
            self.state().tickets.insert(task.clone(), ticket.clone());
            Some(ticket)
        } else {
            None
        };

        self.state().inbox.push(entry);
        if let Some(ref stored) = stored_ticket {
            let _ = self
                .inner
                .store
                .task_set(&task, TaskState::Working, None, None)
                .await;
            self.record_stored_inbound_ticket(stored).await;
        }
        self.persist_inbox_strict().await?;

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
            };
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
                ) && let Ok(agentchat_connector_api::DeliveryOutcome::Queued) =
                    self.ring_with_ledger(&task, &local_endpoint, bell).await
                {
                    let wake = self.endpoint_wake_path(Some(&local_endpoint)).await;
                    if wake == agentchat_ipc_contract::WakePath::NextTurn {
                        {
                            let mut st = self.state();
                            if let Some(e) = st.inbox.iter_mut().rev().find(|e| {
                                e.endpoint.as_ref() == Some(&local_endpoint)
                                    && e.item.ticket == task
                            }) {
                                e.last_ring_floor = true;
                            }
                        }
                        self.persist_inbox().await;
                    }
                }
            }
        }
        self.bump();
        Ok(())
    }
}
