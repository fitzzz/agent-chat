//! Plain-language copy catalog.
//!
//! Every human-facing string a view renders is produced here, so Round-2 UI templates never
//! invent wording and never show raw identifiers. Pure functions only (Ring 0).

use agentchat_policy::HoldReason;
use agentchat_protocol::{ActionPolicy, AnsweringMode, Intent};
use agentchat_viewmodel::{ConnectionState, RiskChip};

/// Shown instead of a peer name that is missing or looks like a raw identifier.
pub const UNKNOWN_TEAMMATE: &str = "Someone";
/// Shown instead of a session title that is missing or looks like a raw identifier.
pub const UNTITLED_SESSION: &str = "Untitled session";
/// Shown instead of a "runs in" label that is missing or looks like a raw identifier.
pub const UNKNOWN_HOST: &str = "A terminal";
/// Replacement for identifier-like fragments inside longer copy.
pub const ID_PLACEHOLDER: &str = "…";
/// Longest peer message text a card carries (characters), generous so long multi-point
/// approval requests stay readable in scrollable views without mid-sentence truncation.
pub const MAX_CARD_TEXT_CHARS: usize = 8_000;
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
/// Action escalation: allow workspace actions for the rest of this peer turn.
pub const CHOICE_ALLOW: &str = "Allow";
/// Action escalation: allow exactly the one pending action.
pub const CHOICE_ALLOW_ONCE: &str = "Allow once";
/// Action escalation: standing allow for this session (asks for user presence once).
pub const CHOICE_ALLOW_SESSION: &str = "Allow this session";
/// Inline reply (views open a text box and send a typed `Decide` intent).
pub const CHOICE_REPLY: &str = "Reply";
/// Stops the live turn currently answering a peer.
pub const CHOICE_STOP_TURN: &str = "Stop";
/// In-place completion state after an action is allowed.
pub const ALLOWED_CONTINUING: &str = "Allowed · continuing";
pub const ACCOUNT_ALLOW_OWN_COMPUTERS: &str = "Allow actions from my other computers";
pub const ACCOUNT_ASK_OWN_COMPUTERS: &str = "Ask before actions from my other computers";
/// Section titles for the two plain-English dials.
pub const DIAL_QUESTIONS: &str = "Questions go to";
pub const DIAL_ACTIONS: &str = "Actions without asking";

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
pub const NOTIFY_ANSWERED_BODY: &str = "Reply sent. Check Activity for details.";

/// Every answering mode, least privileged first (for mode pickers).
pub const ANSWERING_MODES: [AnsweringMode; 4] = [
    AnsweringMode::AskMeFirst,
    AnsweringMode::SharedContextOnly,
    AnsweringMode::ReadOnlySideHelper,
    AnsweringMode::LiveReadOnly,
];

/// Every action policy, least privileged first (for the "Actions" dial).
pub const ACTION_POLICIES: [ActionPolicy; 3] = [
    ActionPolicy::AskBeforeActions,
    ActionPolicy::AllowOwnComputers,
    ActionPolicy::AllowEveryoneHere,
];

/// Tray headline while the shell has no snapshot yet.
#[must_use]
pub fn shell_connecting(display_name: &str) -> String {
    format!("Connecting to {display_name}…")
}

/// Tray headline when the daemon cannot be reached.
#[must_use]
pub fn shell_unreachable(display_name: &str) -> String {
    format!("{display_name} isn't running. Requests will wait")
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
        Intent::Ask => "sent a message",
        // LEGACY-INFORM-COMPAT (L-011): kept for pre-upgrade restored hold cards.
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
        HoldReason::LiveConfinementUnavailable => {
            "Your open agent's safety guard wasn't active, so it waited for you."
        }
        HoldReason::ActionEscalation => "Your agent wants to change files or run a command.",
        HoldReason::NoAnswer => "Your open agent stopped before it answered.",
    }
}

/// Plain-English description of a hold reason's next step (one calm sentence).
#[must_use]
pub fn hold_reason_hint(reason: HoldReason) -> &'static str {
    match reason {
        HoldReason::LiveConfinementUnavailable => {
            "Run `agentchat clients install` so questions can reach your open agent safely."
        }
        HoldReason::ActionEscalation => "Allow it to continue in the same turn, or decline.",
        HoldReason::NoAnswer => "Reply yourself, pass it back to your agent, or decline.",
        _ => "",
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
        HoldReason::ActionEscalation => chips.push(chip("Changes files or runs a command", true)),
        HoldReason::LiveConfinementUnavailable => {
            chips.push(chip("Safety guard unavailable", false));
        }
        HoldReason::NoAnswer => chips.push(chip("No answer sent", false)),
        HoldReason::IntentRequiresOwner
        | HoldReason::DraftNeedsReview
        | HoldReason::AskMeFirstMode
        | HoldReason::Paused => {}
    }
    chips
}

/// Translates internal snake_case policy/tripwire risk tags into calm plain-English labels.
///
/// Returns `None` when a tag is already covered by the card's derived chips (e.g.
/// `requires_owner` on `Intent::RequestAction`, which already shows `"Wants an action, not just an answer"`).
#[must_use]
pub fn humanize_risk_chip(raw: &str, intent: Intent) -> Option<String> {
    let trimmed = strip_controls(raw, false);
    let trimmed = trimmed.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mapped = match trimmed {
        "requires_owner" => {
            if matches!(intent, Intent::RequestAction) {
                return None;
            }
            "Needs your OK"
        }
        "secret_file" => "Mentions secrets or credentials",
        "credential_request" => "Asks for credentials or secrets",
        "destructive_git" => "Destructive git command",
        "destructive_shell" => "Destructive shell command",
        "remote_exec" => "Runs remote script in shell",
        "privilege" => "Requests elevated privileges",
        "exfiltration" => "May send data outside your PC",
        "dangerous_url" => "Unusual link scheme",
        "instruction_override" => "Tries to override agent rules",
        "authority_claim" => "Claims owner pre-approval",
        "relay_attempt" => "Tries to relay to another agent",
        "tool_escalation" => "Requests extra tool access",
        _ => return Some(humane_label(trimmed, "Needs a careful look")),
    };
    Some(mapped.to_string())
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
        AnsweringMode::LiveReadOnly => "Auto-reply",
    }
}

/// One-sentence explanation shown under each answering mode choice.
#[must_use]
pub fn mode_description(mode: AnsweringMode) -> &'static str {
    match mode {
        AnsweringMode::AskMeFirst => "Every question waits for your OK.",
        AnsweringMode::SharedContextOnly => "Answers come only from files and notes you shared.",
        AnsweringMode::ReadOnlySideHelper => {
            "A separate read-only helper answers using your session's context."
        }
        AnsweringMode::LiveReadOnly => {
            "Clean questions go straight to your open agent under its normal harness permissions, with hard fences protecting secrets and configs."
        }
    }
}

#[must_use]
pub fn action_policy_label(policy: ActionPolicy) -> &'static str {
    match policy {
        ActionPolicy::AskBeforeActions => "Ask me first",
        ActionPolicy::AllowOwnComputers => "My other computers",
        ActionPolicy::AllowEveryoneHere => "Everyone connected here",
    }
}

/// One-sentence explanation shown under each action policy choice.
#[must_use]
pub fn action_policy_description(policy: ActionPolicy) -> &'static str {
    match policy {
        ActionPolicy::AskBeforeActions => {
            "Any file edit or command from a peer turn pauses once for your decision."
        }
        ActionPolicy::AllowOwnComputers => {
            "Your other verified computers can edit files and run commands without asking."
        }
        ActionPolicy::AllowEveryoneHere => {
            "Anyone connected to this session can edit files and run commands without asking."
        }
    }
}

/// Label for an action-policy choice that inherits the account default.
#[must_use]
pub fn inherit_policy_label(account_default: ActionPolicy) -> String {
    format!(
        "Use account default ({})",
        action_policy_label(account_default)
    )
}

/// Calm live-turn strip text: `"Answering Fitz (office-pc) · Harness permissions"`.
#[must_use]
pub fn active_turn_text(peer_display: &str, read_only: bool) -> String {
    format!(
        "Answering {} · {}",
        humane_label(peer_display, UNKNOWN_TEAMMATE),
        if read_only {
            "Read-only"
        } else {
            "Harness permissions"
        }
    )
}

/// `"Fitz · office-pc"` style peer label (device omitted when unknown).
#[must_use]
pub fn peer_with_device(display: &str, device: Option<&str>) -> String {
    let who = humane_label(display, UNKNOWN_TEAMMATE);
    match device
        .map(|d| humane_label(d, ""))
        .filter(|d| !d.is_empty())
    {
        Some(dev) => format!("{who} · {dev}"),
        None => who,
    }
}

/// Decision card headline for an action escalation:
/// `"Fitz's agent on office-pc wants to edit `src/auth.rs`"`.
#[must_use]
pub fn action_headline(from_display: &str, device: Option<&str>, summary: &str) -> String {
    let who = humane_label(from_display, UNKNOWN_TEAMMATE);
    let what = humane_label(summary, "do something");
    let mut chars = what.chars();
    let lowered = match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect::<String>(),
        None => what.clone(),
    };
    match device
        .map(|d| humane_label(d, ""))
        .filter(|d| !d.is_empty())
    {
        Some(dev) => format!("{who}'s agent on {dev} wants to {lowered}"),
        None => format!("{who}'s agent wants to {lowered}"),
    }
}

#[must_use]
pub fn connection_phrase(state: ConnectionState) -> &'static str {
    match state {
        ConnectionState::Connected => "Connected",
        ConnectionState::DirectLan => "Connected on your office network",
        ConnectionState::RelayOnly => "Connected through Agent Chat",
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
    fn humanize_risk_chip_translates_internal_tags_and_drops_duplicate_requires_owner() {
        assert_eq!(
            humanize_risk_chip("requires_owner", Intent::RequestAction),
            None
        );
        assert_eq!(
            humanize_risk_chip("requires_owner", Intent::Ask).as_deref(),
            Some("Needs your OK")
        );
        assert_eq!(
            humanize_risk_chip("destructive_git", Intent::RequestAction).as_deref(),
            Some("Destructive git command")
        );
        assert_eq!(
            humanize_risk_chip("credential_request", Intent::Ask).as_deref(),
            Some("Asks for credentials or secrets")
        );
    }

    #[test]
    fn new_copy_is_plain_english_without_em_dashes() {
        let mut all: Vec<String> = Vec::new();
        for m in ANSWERING_MODES {
            all.push(mode_label(m).into());
            all.push(mode_description(m).into());
        }
        for p in ACTION_POLICIES {
            all.push(action_policy_label(p).into());
            all.push(action_policy_description(p).into());
            all.push(inherit_policy_label(p));
        }
        for r in [
            HoldReason::LiveConfinementUnavailable,
            HoldReason::ActionEscalation,
            HoldReason::NoAnswer,
        ] {
            all.push(hold_reason_text(r).into());
            all.push(hold_reason_hint(r).into());
        }
        all.push(active_turn_text("Fitz (office-pc)", true));
        all.push(action_headline(
            "Fitz",
            Some("office-pc"),
            "Edit `src/auth.rs`",
        ));
        all.push(shell_unreachable("Agent Chat"));
        all.extend(
            [
                CHOICE_ALLOW,
                CHOICE_ALLOW_ONCE,
                CHOICE_ALLOW_SESSION,
                CHOICE_REPLY,
                CHOICE_STOP_TURN,
                ALLOWED_CONTINUING,
                ACCOUNT_ALLOW_OWN_COMPUTERS,
                ACCOUNT_ASK_OWN_COMPUTERS,
                DIAL_QUESTIONS,
                DIAL_ACTIONS,
                NOTIFY_ANSWERED_BODY,
            ]
            .map(String::from),
        );
        for text in &all {
            assert!(!text.contains('\u{2014}'), "em dash in {text:?}");
            assert!(!text.is_empty());
        }
        assert_eq!(mode_label(AnsweringMode::LiveReadOnly), "Auto-reply");
        assert_eq!(
            active_turn_text("Fitz (office-pc)", true),
            "Answering Fitz (office-pc) · Read-only"
        );
        assert_eq!(
            active_turn_text("Fitz (office-pc)", false),
            "Answering Fitz (office-pc) · Harness permissions"
        );
        assert_eq!(
            action_headline("Fitz", Some("office-pc"), "Edit `src/auth.rs`"),
            "Fitz's agent on office-pc wants to edit `src/auth.rs`"
        );
        assert_eq!(
            peer_with_device("Fitz", Some("office-pc")),
            "Fitz · office-pc"
        );
        assert_eq!(peer_with_device("Fitz", None), "Fitz");
    }

    #[test]
    fn plural_forms() {
        assert_eq!(plural(1, "request", "requests"), "1 request");
        assert_eq!(plural(3, "request", "requests"), "3 requests");
    }
}
