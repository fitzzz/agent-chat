//! Content-free activity metadata (enum + counters only).

use std::collections::HashMap;

use agentchat_protocol::{ParticipantId, SharedSessionId};
use agentchat_server_contract::{ActivityEventDto, ActivityEventKind};
use laravel::db;

use crate::domain::settings::{mode_str, parse_mode};
use crate::domain::{from_ts, to_ts};

#[derive(Clone, Debug, db::FromRow)]
pub struct ActivityRow {
    pub id: i64,
    pub kind: String,
    /// The peer's public participant id (joined in the same query; `NULL` when absent).
    pub peer_public_id: Option<String>,
    /// The session's public `ss_` id (joined in the same query; `NULL` when absent).
    pub session_public_id: Option<String>,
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

/// The most recent events for a participant, newest first, as wire DTOs. Peer and session public
/// ids are joined in the one query (zero N+1 at any `limit`).
pub async fn recent(user_id: i64, limit: i64) -> laravel::Result<Vec<ActivityEventDto>> {
    let rows = db::query!(
        "SELECT a.id, a.kind, pu.public_id AS peer_public_id, s.public_id AS session_public_id, \
         a.answering_mode, a.outcome, a.redactions, a.duration_ms, a.at FROM activity a \
         LEFT JOIN users pu ON pu.id = a.peer_user_id \
         LEFT JOIN shared_sessions s ON s.id = a.shared_session_id \
         WHERE a.user_id = {user_id} ORDER BY a.at DESC, a.id DESC LIMIT {limit}"
    )
    .select_as::<ActivityRow>()
    .await?;
    let mut events = Vec::with_capacity(rows.len());
    for row in rows {
        let kind: ActivityEventKind =
            serde_json::from_value(serde_json::Value::String(row.kind.clone()))
                .map_err(|_| super::corrupt("activity kind"))?;
        let peer = row
            .peer_public_id
            .as_deref()
            .map(|id| ParticipantId::parse(id).map_err(|_| super::corrupt("participant id")))
            .transpose()?;
        let session = row
            .session_public_id
            .as_deref()
            .map(|id| SharedSessionId::parse(id).map_err(|_| super::corrupt("shared session id")))
            .transpose()?;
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
struct SessionActivityEventRow {
    shared_session_id: i64,
    kind: String,
}

/// Folds chronologically ordered activity events per session into answered and open-hold counts.
///
/// A `request_received` arriving while a hold is open (sent by pre-fix daemons whose late
/// `mcp.reply` cleared a `HoldReason::NoAnswer` hold locally without posting `owner_approved`)
/// clears one open hold, while normal `request_received` events before a later hold never reduce
/// the later hold.
fn accumulate_counts(rows: &[SessionActivityEventRow]) -> HashMap<i64, SessionActivityCounts> {
    let mut out: HashMap<i64, SessionActivityCounts> = HashMap::new();
    for row in rows {
        let entry = out.entry(row.shared_session_id).or_default();
        match row.kind.as_str() {
            "auto_answered" => {
                entry.answered = entry.answered.saturating_add(1);
            }
            "owner_approved" => {
                entry.answered = entry.answered.saturating_add(1);
                entry.needs_you = entry.needs_you.saturating_sub(1);
            }
            "owner_declined" | "request_received" => {
                entry.needs_you = entry.needs_you.saturating_sub(1);
            }
            "held_for_owner" => {
                entry.needs_you = entry.needs_you.saturating_add(1);
            }
            _ => {}
        }
    }
    out
}

/// Batched answered and held counts per session in one query (zero N+1), restricted to events
/// reported by the session's own owning device so peers cannot distort the owner's hold counters.
pub async fn counts_for_sessions(
    session_ids: &[i64],
) -> laravel::Result<HashMap<i64, SessionActivityCounts>> {
    if session_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = db::query!(
        "SELECT a.shared_session_id, a.kind FROM activity a \
         JOIN shared_sessions s ON s.id = a.shared_session_id \
         WHERE a.shared_session_id IN ({...session_ids}) \
           AND a.device_id = s.device_id \
           AND a.kind IN ('auto_answered', 'owner_approved', 'owner_declined', 'held_for_owner', 'request_received') \
         ORDER BY a.shared_session_id ASC, a.at ASC, a.id ASC"
    )
    .select_as::<SessionActivityEventRow>()
    .await?;
    Ok(accumulate_counts(&rows))
}

/// Viewer-relative tunnel traffic for one session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficCounts {
    /// Requests this side's agent sent to the peer (`request_sent`).
    pub sent: u32,
    /// Requests this side answered for the peer (`request_received`, plus the pre-tunnel
    /// `auto_answered` and `owner_approved` kinds so existing rows keep counting).
    pub received: u32,
    /// Requests answered automatically or after approval (`auto_answered` + `owner_approved`).
    pub answered: u32,
}

/// The activity kinds that feed [`TrafficCounts`].
const TRAFFIC_KINDS: [&str; 4] = [
    "request_sent",
    "request_received",
    "auto_answered",
    "owner_approved",
];

#[derive(Clone, Copy, Debug, db::FromRow)]
struct TrafficScopeRow {
    id: i64,
    device_id: i64,
}

#[derive(Clone, Copy, Debug, db::FromRow)]
struct PairingRow {
    grantee_session_id: i64,
    owner_session_id: i64,
}

#[derive(Clone, Debug, db::FromRow)]
struct TrafficRow {
    shared_session_id: i64,
    device_id: i64,
    kind: String,
    cnt: i64,
}

fn add(target: &mut u32, count: i64) {
    *target = target.saturating_add(u32::try_from(count).unwrap_or(u32::MAX));
}

/// Pure aggregation behind [`session_traffic_counts`].
///
/// A session's own device is the only poster that speaks for that side of the tunnel, so every
/// session counts the events its own device recorded against it. A grantee session also counts
/// the events its device recorded against the paired owner session (daemons that predate the
/// paired `S_B` tagged their traffic with the owner's session id), which never double counts
/// because the owner session only counts its own device's events.
fn accumulate_traffic(
    sessions: &[TrafficScopeRow],
    pairings: &[PairingRow],
    rows: &[TrafficRow],
) -> HashMap<i64, TrafficCounts> {
    let mut by_scope: HashMap<(i64, i64), TrafficCounts> = HashMap::new();
    for row in rows {
        let entry = by_scope
            .entry((row.shared_session_id, row.device_id))
            .or_default();
        match row.kind.as_str() {
            "request_sent" => add(&mut entry.sent, row.cnt),
            "request_received" => add(&mut entry.received, row.cnt),
            "auto_answered" | "owner_approved" => {
                add(&mut entry.received, row.cnt);
                add(&mut entry.answered, row.cnt);
            }
            _ => {}
        }
    }
    let mut owners_by_grantee: HashMap<i64, std::collections::HashSet<i64>> = HashMap::new();
    for pairing in pairings {
        if pairing.owner_session_id != pairing.grantee_session_id {
            owners_by_grantee
                .entry(pairing.grantee_session_id)
                .or_default()
                .insert(pairing.owner_session_id);
        }
    }
    let mut out: HashMap<i64, TrafficCounts> = HashMap::new();
    for session in sessions {
        let mut total = by_scope
            .get(&(session.id, session.device_id))
            .copied()
            .unwrap_or_default();
        if let Some(owner_sessions) = owners_by_grantee.get(&session.id) {
            for &owner_session_id in owner_sessions {
                if let Some(legacy) = by_scope.get(&(owner_session_id, session.device_id)) {
                    total.sent = total.sent.saturating_add(legacy.sent);
                    total.received = total.received.saturating_add(legacy.received);
                    total.answered = total.answered.saturating_add(legacy.answered);
                }
            }
        }
        out.insert(session.id, total);
    }
    out
}

/// Viewer-relative `sent` / `received` / `answered` counts for every shared session hosted on one
/// of `user_id`'s devices, keyed by `shared_sessions.id` (three queries, zero N+1). Both ends of a
/// connected tunnel exist in `shared_sessions` (`S_A` owner, `S_B` grantee), so each side shows
/// its own "X sent · Y received".
pub async fn session_traffic_counts(user_id: i64) -> laravel::Result<HashMap<i64, TrafficCounts>> {
    let sessions = db::query!(
        "SELECT s.id, s.device_id FROM shared_sessions s JOIN devices d ON d.id = s.device_id \
         WHERE d.user_id = {user_id}"
    )
    .select_as::<TrafficScopeRow>()
    .await?;
    if sessions.is_empty() {
        return Ok(HashMap::new());
    }
    let session_ids: Vec<i64> = sessions.iter().map(|s| s.id).collect();
    let pairings = db::query!(
        "SELECT DISTINCT gs.id AS grantee_session_id, g.shared_session_id AS owner_session_id \
         FROM grants g JOIN shared_sessions gs ON gs.public_id = g.grantee_shared_session_id \
         WHERE gs.id IN ({...session_ids})"
    )
    .select_as::<PairingRow>()
    .await?;
    let kinds: Vec<&str> = TRAFFIC_KINDS.to_vec();
    let rows = db::query!(
        "SELECT shared_session_id, device_id, kind, COUNT(*) AS cnt FROM activity \
         WHERE user_id = {user_id} AND shared_session_id IS NOT NULL AND kind IN ({...kinds}) \
         GROUP BY shared_session_id, device_id, kind"
    )
    .select_as::<TrafficRow>()
    .await?;
    Ok(accumulate_traffic(&sessions, &pairings, &rows))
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

    fn event_row(shared_session_id: i64, kind: &str) -> SessionActivityEventRow {
        SessionActivityEventRow {
            shared_session_id,
            kind: kind.to_string(),
        }
    }

    #[test]
    fn needs_you_clears_once_holds_are_approved_declined_or_answered_later() {
        let rows = vec![
            // Session 1: 2 holds cleared by 2 owner_approved
            event_row(1, "held_for_owner"),
            event_row(1, "held_for_owner"),
            event_row(1, "owner_approved"),
            event_row(1, "owner_approved"),
            // Session 2: 3 holds, 1 approved + 1 declined -> 1 still needs_you
            event_row(2, "held_for_owner"),
            event_row(2, "held_for_owner"),
            event_row(2, "held_for_owner"),
            event_row(2, "owner_approved"),
            event_row(2, "owner_declined"),
            // Session 3: late mcp.reply (`request_received`) AFTER a NoAnswer hold clears it
            event_row(3, "held_for_owner"),
            event_row(3, "request_received"),
            // Session 4: earlier normal `request_received` must NOT clear a later real hold
            event_row(4, "request_received"),
            event_row(4, "request_received"),
            event_row(4, "held_for_owner"),
        ];
        let counts = accumulate_counts(&rows);
        assert_eq!(counts[&1].answered, 2);
        assert_eq!(counts[&1].needs_you, 0);
        assert_eq!(counts[&2].answered, 1);
        assert_eq!(counts[&2].needs_you, 1);
        assert_eq!(counts[&3].needs_you, 0);
        assert_eq!(counts[&4].needs_you, 1);
    }

    fn traffic(shared_session_id: i64, device_id: i64, kind: &str, cnt: i64) -> TrafficRow {
        TrafficRow {
            shared_session_id,
            device_id,
            kind: kind.to_owned(),
            cnt,
        }
    }

    #[test]
    fn traffic_is_viewer_relative_on_both_ends_of_a_tunnel() {
        // S_A = 1 on device 10 (owner); S_B = 2 on device 20 (grantee, paired to S_A).
        let sessions = [
            TrafficScopeRow {
                id: 1,
                device_id: 10,
            },
            TrafficScopeRow {
                id: 2,
                device_id: 20,
            },
        ];
        let pairings = [PairingRow {
            grantee_session_id: 2,
            owner_session_id: 1,
        }];
        let rows = [
            traffic(1, 10, "request_sent", 2),
            traffic(1, 10, "request_received", 3),
            traffic(1, 10, "auto_answered", 1),
            traffic(1, 10, "held_for_owner", 9),
            traffic(2, 20, "request_sent", 3),
            traffic(2, 20, "request_received", 2),
            // A pre-tunnel grantee daemon tagged its send with the owner's session id.
            traffic(1, 20, "request_sent", 1),
        ];
        let counts = accumulate_traffic(&sessions, &pairings, &rows);
        assert_eq!(
            counts[&1],
            TrafficCounts {
                sent: 2,
                received: 4,
                answered: 1,
            }
        );
        assert_eq!(
            counts[&2],
            TrafficCounts {
                sent: 4,
                received: 2,
                answered: 0,
            }
        );
    }

    #[test]
    fn same_account_devices_never_double_count() {
        // One participant owns both ends (desktop device 10 shares S_A = 1 to laptop device 11,
        // which paired S_B = 2). Each side counts only what its own device recorded.
        let sessions = [
            TrafficScopeRow {
                id: 1,
                device_id: 10,
            },
            TrafficScopeRow {
                id: 2,
                device_id: 11,
            },
        ];
        let pairings = [PairingRow {
            grantee_session_id: 2,
            owner_session_id: 1,
        }];
        let rows = [
            traffic(1, 10, "request_sent", 5),
            traffic(1, 10, "owner_approved", 1),
            traffic(2, 11, "request_received", 5),
        ];
        let counts = accumulate_traffic(&sessions, &pairings, &rows);
        assert_eq!((counts[&1].sent, counts[&1].received), (5, 1));
        assert_eq!((counts[&2].sent, counts[&2].received), (0, 5));
        let empty = accumulate_traffic(&sessions[..1], &[], &[]);
        assert_eq!(empty[&1], TrafficCounts::default());
    }

    #[test]
    fn duplicate_pairings_never_double_count_legacy_traffic() {
        let sessions = [
            TrafficScopeRow {
                id: 1,
                device_id: 10,
            },
            TrafficScopeRow {
                id: 2,
                device_id: 20,
            },
        ];
        // Two separate grants between the same owner and grantee sessions.
        let pairings = [
            PairingRow {
                grantee_session_id: 2,
                owner_session_id: 1,
            },
            PairingRow {
                grantee_session_id: 2,
                owner_session_id: 1,
            },
        ];
        let rows = [traffic(1, 20, "request_sent", 1)];
        let counts = accumulate_traffic(&sessions, &pairings, &rows);
        assert_eq!(counts[&2].sent, 1);
    }
}
