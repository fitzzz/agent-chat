//! Chrome copy for the native desktop panel: section titles, dial labels, and the in-place
//! completion phrases. Request text, headlines, choice labels, and session titles always come
//! from the presenter's `TrayView`; nothing here names an identifier.
//!
//! Rules (guarded by tests): plain English, Inter only, zero em dashes, zero raw IDs.

use agentchat_protocol::{ActionPolicy, AnsweringMode, Intent};

pub const STATUS_READY: &str = "Ready";
pub const STATUS_ANSWERING: &str = "Answering…";
pub const STATUS_PAUSED: &str = "Paused";
pub const STATUS_OFFLINE: &str = "Offline";

pub const PAUSE_SWITCH: &str = "Sharing";
pub const STOP_TURN: &str = "Stop";
pub const LIVE_READ_ONLY: &str = "Read-only";
pub const LIVE_CAN_EDIT: &str = "Harness permissions";

pub const SECTION_NEEDS_YOU: &str = "Needs you";
pub const SECTION_SESSIONS: &str = "Shared sessions";
pub const SESSIONS_EMPTY: &str = "No shared sessions yet. Ask your agent to share this session.";
pub const SESSION_WAITING_FOR_PEER: &str = "Waiting for someone to connect";
pub const SESSION_DETAILS_SHOW: &str = "Settings";
pub const SESSION_DETAILS_HIDE: &str = "Done";
pub const COPY_LINK: &str = "Copy link";
pub const COPIED: &str = "Copied";
pub const STOP_SHARING: &str = "Stop sharing";
pub const DISCONNECT: &str = "Disconnect";

pub const DIAL_QUESTIONS: &str = "Questions go to";
pub const DIAL_ACTIONS: &str = "Actions without asking";
pub const ACTIONS_ACCOUNT_DEFAULT: &str = "Use account default";

pub const SETTING_ACCEPT: &str = "Allow this change";
pub const SETTING_DECLINE: &str = "Keep my setting";
pub const DISMISS: &str = "Dismiss";

pub const QUICK_CONNECT_PLACEHOLDER: &str = "Paste a share link…";
pub const QUICK_CONNECT_BUTTON: &str = "Connect";
pub const QUICK_CONNECT_SENT: &str = "Connecting…";

pub const OPEN_WEB_PORTAL: &str = "Open Web Portal";
pub const QUIT: &str = "Quit";

pub const REPLY: &str = "Reply";
pub const REPLY_PLACEHOLDER: &str = "Write a reply…";
pub const REPLY_SEND: &str = "Send";
pub const REPLY_CANCEL: &str = "Cancel";
pub const LATER: &str = "Later";
pub const MORE_IN_PANEL_ONE: &str = "1 more in the panel";

pub const DONE_ALLOWED: &str = "Allowed · continuing";
pub const DONE_DECLINED: &str = "Declined";
pub const DONE_REPLIED: &str = "Reply sent";
pub const DONE_MUTED: &str = "Muted";
pub const DONE_GENERIC: &str = "Done · continuing";

pub const WAITING_CAPTION: &str = "Your agent is waiting";

/// Right-click fallback menu.
pub const MENU_OPEN_PANEL: &str = "Open panel";

/// `"3 more in the panel"`.
#[must_use]
pub fn more_in_panel(n: usize) -> String {
    if n == 1 {
        MORE_IN_PANEL_ONE.to_string()
    } else {
        format!("{n} more in the panel")
    }
}

/// `"Your agent is waiting · 18s"`.
#[must_use]
pub fn waiting_caption(seconds_left: u64) -> String {
    format!("{WAITING_CAPTION} · {seconds_left}s")
}

/// The four answering modes in the order the panel offers them (recommended first).
pub const QUESTION_OPTIONS: [AnsweringMode; 4] = [
    AnsweringMode::LiveReadOnly,
    AnsweringMode::ReadOnlySideHelper,
    AnsweringMode::SharedContextOnly,
    AnsweringMode::AskMeFirst,
];

#[must_use]
pub fn question_label(mode: AnsweringMode) -> &'static str {
    match mode {
        AnsweringMode::LiveReadOnly => "Auto-reply",
        AnsweringMode::ReadOnlySideHelper => "Read-only helper",
        AnsweringMode::SharedContextOnly => "Shared files only",
        AnsweringMode::AskMeFirst => "Ask me first",
    }
}

/// The action-policy dial: `None` inherits the account-wide default.
pub const ACTION_OPTIONS: [Option<ActionPolicy>; 4] = [
    None,
    Some(ActionPolicy::AskBeforeActions),
    Some(ActionPolicy::AllowOwnComputers),
    Some(ActionPolicy::AllowEveryoneHere),
];

#[must_use]
pub fn action_label(policy: Option<ActionPolicy>) -> &'static str {
    match policy {
        None => ACTIONS_ACCOUNT_DEFAULT,
        Some(ActionPolicy::AskBeforeActions) => "Ask me first",
        Some(ActionPolicy::AllowOwnComputers) => "My other computers",
        Some(ActionPolicy::AllowEveryoneHere) => "Everyone connected here",
    }
}

/// What a held request is, in one plain sentence (used when no action preview exists).
#[must_use]
pub fn request_title(from: &str, intent: Intent) -> String {
    let phrase = match intent {
        Intent::Ask => "sent a message",
        // LEGACY-INFORM-COMPAT (L-011): kept for pre-upgrade restored hold cards.
        Intent::Inform => "shared an update",
        Intent::RequestAction => "wants your agent to do something",
        Intent::Handoff => "wants to hand work to your agent",
        _ => "sent a request",
    };
    format!("{from} {phrase}")
}

/// `"Fitz's agent on office-pc wants to edit"`.
#[must_use]
pub fn action_title(from: &str, device: Option<&str>, verb: &str) -> String {
    let owner = possessive(from);
    let verb = verb.trim();
    let verb = if verb.is_empty() {
        "take an action"
    } else {
        verb
    };
    match device.map(str::trim).filter(|d| !d.is_empty()) {
        Some(device) => format!("{owner} agent on {device} wants to {verb}"),
        None => format!("{owner} agent wants to {verb}"),
    }
}

/// `"Answering Fitz · Read-only"`.
#[must_use]
pub fn live_turn(peer: &str, read_only: bool) -> String {
    let scope = if read_only {
        LIVE_READ_ONLY
    } else {
        LIVE_CAN_EDIT
    };
    format!("Answering {peer} · {scope}")
}

fn possessive(name: &str) -> String {
    if name.ends_with('s') || name.ends_with('S') {
        format!("{name}'")
    } else {
        format!("{name}'s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentences_read_naturally() {
        assert_eq!(
            action_title("Fitz", Some("office-pc"), "edit"),
            "Fitz's agent on office-pc wants to edit"
        );
        assert_eq!(
            action_title("Chris", None, " "),
            "Chris' agent wants to take an action"
        );
        assert_eq!(live_turn("Fitz", true), "Answering Fitz · Read-only");
        assert_eq!(
            live_turn("Fitz", false),
            "Answering Fitz · Harness permissions"
        );
        assert_eq!(request_title("Bob", Intent::Ask), "Bob sent a message");
        assert_eq!(more_in_panel(1), "1 more in the panel");
        assert_eq!(more_in_panel(4), "4 more in the panel");
        assert_eq!(waiting_caption(18), "Your agent is waiting · 18s");
    }

    #[test]
    fn dials_cover_every_option_once() {
        let modes: std::collections::BTreeSet<_> = QUESTION_OPTIONS.iter().collect();
        assert_eq!(modes.len(), 4);
        assert_eq!(QUESTION_OPTIONS[0], AnsweringMode::LiveReadOnly);
        let labels: std::collections::BTreeSet<_> =
            ACTION_OPTIONS.iter().map(|p| action_label(*p)).collect();
        assert_eq!(labels.len(), 4);
    }

    #[test]
    fn chrome_copy_has_no_em_dashes() {
        let all = [
            STATUS_READY,
            STATUS_ANSWERING,
            STATUS_PAUSED,
            STATUS_OFFLINE,
            PAUSE_SWITCH,
            STOP_TURN,
            LIVE_READ_ONLY,
            LIVE_CAN_EDIT,
            SECTION_NEEDS_YOU,
            SECTION_SESSIONS,
            SESSIONS_EMPTY,
            SESSION_WAITING_FOR_PEER,
            SESSION_DETAILS_SHOW,
            SESSION_DETAILS_HIDE,
            COPY_LINK,
            COPIED,
            STOP_SHARING,
            DISCONNECT,
            DIAL_QUESTIONS,
            DIAL_ACTIONS,
            ACTIONS_ACCOUNT_DEFAULT,
            SETTING_ACCEPT,
            SETTING_DECLINE,
            DISMISS,
            QUICK_CONNECT_PLACEHOLDER,
            QUICK_CONNECT_BUTTON,
            QUICK_CONNECT_SENT,
            OPEN_WEB_PORTAL,
            QUIT,
            REPLY,
            REPLY_PLACEHOLDER,
            REPLY_SEND,
            REPLY_CANCEL,
            LATER,
            DONE_ALLOWED,
            DONE_DECLINED,
            DONE_REPLIED,
            DONE_MUTED,
            DONE_GENERIC,
            WAITING_CAPTION,
            MENU_OPEN_PANEL,
        ];
        for s in all
            .iter()
            .copied()
            .chain(QUESTION_OPTIONS.iter().map(|m| question_label(*m)))
            .chain(ACTION_OPTIONS.iter().map(|p| action_label(*p)))
        {
            assert!(!s.contains('\u{2014}'), "{s}");
            assert!(!s.is_empty());
        }
    }
}
