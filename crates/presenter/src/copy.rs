//! Plain-language copy catalog.
//!
//! Every human-facing string a view renders is produced here, so Round-2 UI templates never
//! invent wording and never show raw identifiers. Pure functions only (Ring 0).

use agentchat_policy::HoldReason;
use agentchat_protocol::{AnsweringMode, Intent};
use agentchat_viewmodel::{ConnectionState, RiskChip};

/// Shown instead of a teammate name that is missing or looks like a raw identifier.
pub const UNKNOWN_TEAMMATE: &str = "Someone on your team";
/// Shown instead of a session title that is missing or looks like a raw identifier.
pub const UNTITLED_SESSION: &str = "Untitled session";
/// Shown instead of a "runs in" label that is missing or looks like a raw identifier.
pub const UNKNOWN_HOST: &str = "A terminal";
/// Replacement for identifier-like fragments inside longer copy.
pub const ID_PLACEHOLDER: &str = "…";
/// Longest peer message excerpt a card carries (characters).
pub const MAX_CARD_TEXT_CHARS: usize = 2_000;
/// Longest single-line label (titles, names, summaries) a view carries (characters).
pub const MAX_LABEL_CHARS: usize = 120;

// --- Approval choice labels (shared with views that pick specific choices) ---

pub const CHOICE_SEND_DRAFT: &str = "Send this draft";
pub const CHOICE_SHARED_FILES: &str = "Answer from shared files";
pub const CHOICE_SIDE_HELPER: &str = "Let a read-only helper answer";
pub const CHOICE_PASS_TO_SESSION: &str = "Pass to my session";
pub const CHOICE_LET_SESSION_ACT: &str = "Let my session do this";
pub const CHOICE_DECLINE: &str = "Decline";
pub const CHOICE_MUTE: &str = "Mute this sender";

// --- Desktop shell (tray menu and notifications) ---

pub const MENU_REVIEW: &str = "Review…";
pub const MENU_SHARED_SESSIONS: &str = "Shared sessions";
pub const MENU_STOP_SHARING: &str = "Stop sharing";
pub const MENU_QUIT: &str = "Quit tray";
pub const SETTING_ACCEPT: &str = "Allow this change";
pub const SETTING_DECLINE: &str = "Keep my setting";
pub const NOTIFY_REVIEW: &str = "Review";
pub const NOTIFY_DECLINE: &str = "Decline";
pub const NOTIFY_SHARED_FILES: &str = "Shared files only";
pub const NOTIFY_REPLY_BODY: &str = "Open your agent session or check inbox to read it.";
pub const NOTIFY_REPLY_DELIVERED_BODY: &str = "Delivered to your open agent session.";
pub const NOTIFY_ANSWERED_BODY: &str = "Reply sent — check Activity for details.";

/// Every answering mode, least privileged first (for mode pickers).
pub const ANSWERING_MODES: [AnsweringMode; 3] = [
    AnsweringMode::AskMeFirst,
    AnsweringMode::SharedContextOnly,
    AnsweringMode::ReadOnlySideHelper,
];

/// Tray headline while the shell has no snapshot yet.
#[must_use]
pub fn shell_connecting(display_name: &str) -> String {
    format!("Connecting to {display_name}…")
}

/// Tray headline when the daemon cannot be reached.
#[must_use]
pub fn shell_unreachable(display_name: &str) -> String {
    format!("{display_name} isn't running — requests will wait")
}

/// Notification title for a held request.
#[must_use]
pub fn notification_title(from_display: &str, intent: Intent) -> String {
    format!(
        "{} {}",
        humane_label(from_display, UNKNOWN_TEAMMATE),
        intent_phrase(intent)
    )
}

#[must_use]
pub fn intent_phrase(intent: Intent) -> &'static str {
    match intent {
        Intent::Ask => "is asking a question",
        Intent::Inform => "shared an update",
        Intent::RequestAction => "is asking your agent to do something",
        Intent::Handoff => "wants to hand work to your agent",
        _ => "sent a request",
    }
}

#[must_use]
pub fn hold_reason_text(reason: HoldReason) -> &'static str {
    match reason {
        HoldReason::IntentRequiresOwner => "Requests like this always need your OK.",
        HoldReason::SensitiveContent => "It may touch secrets or private files.",
        HoldReason::NeedsPrivateContext => "Answering needs files you haven't shared.",
        HoldReason::LoopBreaker => "The agents were going back and forth, so it paused here.",
        HoldReason::DraftNeedsReview => "A reply is drafted and waiting for your look.",
        HoldReason::AskMeFirstMode => "You asked to approve everything in this session.",
        HoldReason::Paused => "It arrived while sharing was paused.",
        HoldReason::BudgetExceeded => "This session hit today's request limit.",
    }
}

/// Risk chips the presenter derives from the hold reason, intent, and sender verification.
#[must_use]
pub fn derived_risk_chips(reason: HoldReason, intent: Intent, verified: bool) -> Vec<RiskChip> {
    let mut chips = Vec::new();
    if !verified {
        chips.push(chip("Sender not verified", true));
    }
    match intent {
        Intent::RequestAction => chips.push(chip("Wants an action, not just an answer", true)),
        Intent::Handoff => chips.push(chip("Hands over a task", false)),
        _ => {}
    }
    match reason {
        HoldReason::SensitiveContent => chips.push(chip("May contain secrets", true)),
        HoldReason::NeedsPrivateContext => chips.push(chip("Needs unshared files", false)),
        HoldReason::LoopBreaker => chips.push(chip("Agent back-and-forth", false)),
        HoldReason::BudgetExceeded => chips.push(chip("Over daily limit", false)),
        HoldReason::IntentRequiresOwner
        | HoldReason::DraftNeedsReview
        | HoldReason::AskMeFirstMode
        | HoldReason::Paused => {}
    }
    chips
}

fn chip(label: &str, severe: bool) -> RiskChip {
    RiskChip {
        label: label.to_string(),
        severe,
    }
}

#[must_use]
pub fn mode_label(mode: AnsweringMode) -> &'static str {
    match mode {
        AnsweringMode::AskMeFirst => "Ask me first",
        AnsweringMode::SharedContextOnly => "Answer from shared files",
        AnsweringMode::ReadOnlySideHelper => "Read-only helper answers",
    }
}

#[must_use]
pub fn connection_phrase(state: ConnectionState) -> &'static str {
    match state {
        ConnectionState::Connected => "Connected",
        ConnectionState::DirectLan => "Connected on your office network",
        ConnectionState::RelayOnly => "Connected through your team server",
        ConnectionState::Reconnecting => "Reconnecting…",
        ConnectionState::Disconnected => "Offline",
    }
}

#[must_use]
pub fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// Crockford base32 alphabet used by ULIDs (uppercase, no I L O U).
fn is_crockford(c: char) -> bool {
    matches!(c.to_ascii_uppercase(), '0'..='9' | 'A'..='H' | 'J' | 'K' | 'M' | 'N' | 'P'..='T' | 'V'..='Z')
}

fn is_ulid_body(s: &str) -> bool {
    s.len() == 26
        && s.chars().all(is_crockford)
        && s.chars().any(|c| c.is_ascii_digit())
        && s.chars().any(|c| c.is_ascii_alphabetic())
}

fn is_uuid(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8usize, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.chars().all(|c| c.is_ascii_hexdigit()))
}

fn is_long_hex(s: &str) -> bool {
    s.len() >= 16
        && s.chars().all(|c| c.is_ascii_hexdigit())
        && s.chars().any(|c| c.is_ascii_digit())
}

/// `true` when `token` is a raw machine identifier (prefixed ULID, bare ULID, UUID, long hex).
#[must_use]
pub fn looks_like_raw_id(token: &str) -> bool {
    if is_uuid(token) || is_ulid_body(token) || is_long_hex(token) {
        return true;
    }
    if let Some((prefix, body)) = token.split_once('_') {
        let prefix_ok =
            (2..=3).contains(&prefix.len()) && prefix.chars().all(|c| c.is_ascii_lowercase());
        return prefix_ok && (is_ulid_body(body) || is_long_hex(body));
    }
    false
}

fn is_id_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Replaces identifier-looking words inside `text` with [`ID_PLACEHOLDER`].
#[must_use]
pub fn scrub_ids(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut word = String::new();
    for c in text.chars() {
        if is_id_char(c) {
            word.push(c);
        } else {
            flush_word(&mut out, &mut word);
            out.push(c);
        }
    }
    flush_word(&mut out, &mut word);
    out
}

fn flush_word(out: &mut String, word: &mut String) {
    if word.is_empty() {
        return;
    }
    if looks_like_raw_id(word) {
        out.push_str(ID_PLACEHOLDER);
    } else {
        out.push_str(word);
    }
    word.clear();
}

/// Removes control characters (keeping newlines and tabs when `multiline`).
#[must_use]
pub fn strip_controls(text: &str, multiline: bool) -> String {
    text.chars()
        .filter(|c| !c.is_control() || (multiline && (*c == '\n' || *c == '\t')))
        .collect()
}

/// Truncates to `max` characters, appending an ellipsis when shortened.
#[must_use]
pub fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// A single-line, ID-free label; falls back when empty or entirely an identifier.
#[must_use]
pub fn humane_label(raw: &str, fallback: &str) -> String {
    let flat = strip_controls(raw, false);
    let trimmed = flat.trim();
    if trimmed.is_empty() || looks_like_raw_id(trimmed) {
        return fallback.to_string();
    }
    let scrubbed = scrub_ids(trimmed);
    if scrubbed
        .trim()
        .chars()
        .all(|c| c == '…' || c.is_whitespace())
    {
        return fallback.to_string();
    }
    truncate_chars(&scrubbed, MAX_LABEL_CHARS)
}

/// Peer message text for a card: control characters stripped and length-capped.
///
/// Peer text is never scrubbed of identifiers (it is quoted content, not product copy), but it
/// is always rendered as data by views.
#[must_use]
pub fn card_text(raw: &str) -> String {
    truncate_chars(strip_controls(raw, true).trim(), MAX_CARD_TEXT_CHARS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_raw_identifiers() {
        assert!(looks_like_raw_id("hd_01JF3Z8Q7W5V9X2K4M6N8P0R1S"));
        assert!(looks_like_raw_id("01JF3Z8Q7W5V9X2K4M6N8P0R1S"));
        assert!(looks_like_raw_id("123e4567-e89b-12d3-a456-426614174000"));
        assert!(looks_like_raw_id("deadbeefcafe0123456789"));
        assert!(!looks_like_raw_id("api-refactor"));
        assert!(!looks_like_raw_id("Payments_service"));
        assert!(!looks_like_raw_id("ABCDEFGHJKMNPQRSTVWXYZABCD"));
    }

    #[test]
    fn scrubs_ids_inside_copy() {
        assert_eq!(
            scrub_ids("Session ss_01JF3Z8Q7W5V9X2K4M6N8P0R1S stopped"),
            "Session … stopped"
        );
        assert_eq!(humane_label("ss_01JF3Z8Q7W5V9X2K4M6N8P0R1S", "X"), "X");
        assert_eq!(humane_label("  ", "X"), "X");
        assert_eq!(humane_label("api\u{7}-refactor", "X"), "api-refactor");
    }

    #[test]
    fn truncates_long_text() {
        let long = "a".repeat(MAX_LABEL_CHARS + 10);
        let label = humane_label(&long, "X");
        assert_eq!(label.chars().count(), MAX_LABEL_CHARS);
        assert!(label.ends_with('…'));
    }

    #[test]
    fn plural_forms() {
        assert_eq!(plural(1, "request", "requests"), "1 request");
        assert_eq!(plural(3, "request", "requests"), "3 requests");
    }
}
