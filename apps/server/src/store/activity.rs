//! Content-free activity metadata (enum + counters only).

use std::collections::HashMap;

use agentchat_protocol::{ParticipantId, SharedSessionId};
use agentchat_server_contract::{ActivityEventDto, ActivityEventKind};
use laravel::db;

use super::{shares, users};
use crate::domain::settings::{mode_str, parse_mode};
use crate::domain::{from_ts, to_ts};

#[derive(Clone, Debug, db::FromRow)]
pub struct ActivityRow {
    pub id: i64,
    pub kind: String,
    pub peer_user_id: Option<i64>,
    pub shared_session_id: Option<i64>,
    pub answering_mode: Option<String>,
    pub outcome: String,
    pub redactions: i64,
    pub duration_ms: i64,
    pub at: i64,
}

/// `outcome` must be a short machine token (`answered`, `held`, ...): never free text, so no
/// plaintext can ride along in activity metadata.
#[must_use]
pub fn is_outcome_token(outcome: &str) -> bool {
    !outcome.is_empty()
        && outcome.len() <= 32
        && outcome
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn kind_str(kind: ActivityEventKind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

pub async fn record(
    user_id: i64,
    device_id: i64,
    event: &ActivityEventDto,
    peer_user_id: Option<i64>,
    shared_session_id: Option<i64>,
) -> laravel::Result<()> {
    let kind = kind_str(event.kind);
    let mode = event.answering_mode.map(mode_str);
    let outcome = event.outcome.as_str();
    let redactions = i64::from(event.redactions);
    let duration = i64::from(event.duration_ms);
    let at = from_ts(event.at);
    db::query!(
        "INSERT INTO activity (user_id, device_id, kind, peer_user_id, shared_session_id, \
         answering_mode, outcome, redactions, duration_ms, at) VALUES ({user_id}, {device_id}, \
         {kind}, {peer_user_id}, {shared_session_id}, {mode}, {outcome}, {redactions}, \
         {duration}, {at})"
    )
    .insert()
    .await?;
    Ok(())
}

/// The most recent events for a participant, newest first, as wire DTOs.
pub async fn recent(user_id: i64, limit: i64) -> laravel::Result<Vec<ActivityEventDto>> {
    let rows = db::query!(
        "SELECT id, kind, peer_user_id, shared_session_id, answering_mode, outcome, redactions, \
         duration_ms, at FROM activity WHERE user_id = {user_id} ORDER BY at DESC, id DESC \
         LIMIT {limit}"
    )
    .select_as::<ActivityRow>()
    .await?;
    let mut events = Vec::with_capacity(rows.len());
    for row in rows {
        let kind: ActivityEventKind =
            serde_json::from_value(serde_json::Value::String(row.kind.clone()))
                .map_err(|_| super::corrupt("activity kind"))?;
        let peer: Option<ParticipantId> = match row.peer_user_id {
            Some(id) => match users::find(id).await? {
                Some(user) => Some(user.participant()?),
                None => None,
            },
            None => None,
        };
        let session: Option<SharedSessionId> = match row.shared_session_id {
            Some(id) => match shares::find_session(id).await? {
                Some(session) => Some(session.session_id()?),
                None => None,
            },
            None => None,
        };
        events.push(ActivityEventDto {
            kind,
            peer,
            shared_session: session,
            answering_mode: row.answering_mode.as_deref().and_then(parse_mode),
            outcome: row.outcome,
            redactions: u32::try_from(row.redactions).unwrap_or(u32::MAX),
            duration_ms: u32::try_from(row.duration_ms).unwrap_or(u32::MAX),
            at: to_ts(row.at),
        });
    }
    Ok(events)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SessionActivityCounts {
    pub answered: u32,
    pub needs_you: u32,
}

#[derive(Debug, db::FromRow)]
struct SessionActivityCountRow {
    shared_session_id: i64,
    kind: String,
    cnt: i64,
}

fn accumulate_counts(rows: &[SessionActivityCountRow]) -> HashMap<i64, SessionActivityCounts> {
    let mut held_by_session: HashMap<i64, u32> = HashMap::new();
    let mut resolved_by_session: HashMap<i64, u32> = HashMap::new();
    let mut out: HashMap<i64, SessionActivityCounts> = HashMap::new();
    for row in rows {
        let entry = out.entry(row.shared_session_id).or_default();
        let count = u32::try_from(row.cnt).unwrap_or(u32::MAX);
        match row.kind.as_str() {
            "auto_answered" => {
                entry.answered = entry.answered.saturating_add(count);
            }
            "owner_approved" => {
                entry.answered = entry.answered.saturating_add(count);
                let r = resolved_by_session
                    .entry(row.shared_session_id)
                    .or_default();
                *r = r.saturating_add(count);
            }
            "owner_declined" => {
                let r = resolved_by_session
                    .entry(row.shared_session_id)
                    .or_default();
                *r = r.saturating_add(count);
            }
            "held_for_owner" => {
                let h = held_by_session.entry(row.shared_session_id).or_default();
                *h = h.saturating_add(count);
            }
            _ => {}
        }
    }
    for (sid, held) in held_by_session {
        let resolved = resolved_by_session.get(&sid).copied().unwrap_or(0);
        out.entry(sid).or_default().needs_you = held.saturating_sub(resolved);
    }
    out
}

/// Batched answered and held counts per session in one query (zero N+1).
pub async fn counts_for_sessions(
    session_ids: &[i64],
) -> laravel::Result<HashMap<i64, SessionActivityCounts>> {
    if session_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = db::query!(
        "SELECT shared_session_id, kind, COUNT(*) AS cnt FROM activity \
         WHERE shared_session_id IN ({...session_ids}) \
         GROUP BY shared_session_id, kind"
    )
    .select_as::<SessionActivityCountRow>()
    .await?;
    Ok(accumulate_counts(&rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcomes_are_machine_tokens_only() {
        assert!(is_outcome_token("answered"));
        assert!(is_outcome_token("held_for_owner"));
        assert!(!is_outcome_token(""));
        assert!(!is_outcome_token("Answered"));
        assert!(!is_outcome_token("the secret plan is"));
        assert!(!is_outcome_token(&"a".repeat(33)));
    }

    #[test]
    fn needs_you_clears_once_holds_are_approved_or_declined() {
        let rows = vec![
            SessionActivityCountRow {
                shared_session_id: 1,
                kind: "held_for_owner".to_string(),
                cnt: 2,
            },
            SessionActivityCountRow {
                shared_session_id: 1,
                kind: "owner_approved".to_string(),
                cnt: 2,
            },
            SessionActivityCountRow {
                shared_session_id: 2,
                kind: "held_for_owner".to_string(),
                cnt: 3,
            },
            SessionActivityCountRow {
                shared_session_id: 2,
                kind: "owner_approved".to_string(),
                cnt: 1,
            },
            SessionActivityCountRow {
                shared_session_id: 2,
                kind: "owner_declined".to_string(),
                cnt: 1,
            },
        ];
        let counts = accumulate_counts(&rows);
        assert_eq!(counts[&1].answered, 2);
        assert_eq!(counts[&1].needs_you, 0);
        assert_eq!(counts[&2].answered, 1);
        assert_eq!(counts[&2].needs_you, 1);
    }
}
