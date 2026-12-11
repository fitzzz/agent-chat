//! Desktop notifications for held requests, used ONLY when no native desktop panel is available
//! (headless trays or GTK unavailable): show new holds once, keep their action buttons bound to
//! the current revision's tokens, and withdraw them as soon as a hold is resolved anywhere (tray,
//! CLI, web). Clicking a notification never launches a terminal; it opens the web portal.
//!
//! Routine reply and background-answer toasts are retired: a 15-turn agent-to-agent exchange
//! produces zero notifications. Live progress shows in the tray icon (`Active`) and popover.

use std::collections::BTreeMap;

use agentchat_platform_api::{Notification, NotificationAction};
use agentchat_presenter::copy;
use agentchat_viewmodel::{ApprovalCard, ViewIntent};

use crate::projection::MenuTarget;

pub const ACTION_REVIEW: &str = "review";
pub const ACTION_DECLINE: &str = "decline";
pub const ACTION_SHARED_FILES: &str = "shared-files";
/// Longest notification body excerpt (characters).
pub const BODY_CHARS: usize = 240;

/// Diff result for one snapshot.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AlertChanges {
    pub show: Vec<Notification>,
    pub dismiss: Vec<String>,
}

#[derive(Debug, Default)]
pub struct AlertTracker {
    cards: BTreeMap<String, ApprovalCard>,
}

fn excerpt(text: &str) -> String {
    copy::truncate_chars(&text.replace('\n', " "), BODY_CHARS)
}

fn severe(card: &ApprovalCard) -> bool {
    !card.from_verified || card.risk_chips.iter().any(|c| c.severe)
}

fn notification(card: &ApprovalCard) -> Notification {
    let mut actions = vec![NotificationAction {
        id: ACTION_REVIEW.to_string(),
        label: copy::NOTIFY_REVIEW.to_string(),
    }];
    if card.choices.iter().any(|c| c.label == copy::CHOICE_DECLINE) {
        actions.push(NotificationAction {
            id: ACTION_DECLINE.to_string(),
            label: copy::NOTIFY_DECLINE.to_string(),
        });
    }
    // One-click approval only for the narrowest answer, and never for risky requests.
    if !severe(card)
        && card
            .choices
            .iter()
            .any(|c| c.label == copy::CHOICE_SHARED_FILES)
    {
        actions.push(NotificationAction {
            id: ACTION_SHARED_FILES.to_string(),
            label: copy::NOTIFY_SHARED_FILES.to_string(),
        });
    }
    Notification {
        key: card.hold.to_string(),
        title: copy::notification_title(&card.from_display, card.intent),
        body: excerpt(&card.text),
        urgent: severe(card),
        actions,
    }
}

impl AlertTracker {
    /// Updates from the current waiting list.
    pub fn update(&mut self, waiting: &[ApprovalCard]) -> AlertChanges {
        let mut changes = AlertChanges::default();
        let current: BTreeMap<String, ApprovalCard> = waiting
            .iter()
            .map(|c| (c.hold.to_string(), c.clone()))
            .collect();
        for key in self.cards.keys() {
            if !current.contains_key(key) {
                changes.dismiss.push(key.clone());
            }
        }
        for (key, card) in &current {
            if !self.cards.contains_key(key) {
                changes.show.push(notification(card));
            }
        }
        self.cards = current;
        changes
    }

    /// Reverts tracking for a notification whose `show` failed so the next snapshot retries it.
    pub fn mark_show_failed(&mut self, key: &str) {
        self.cards.remove(key);
    }

    /// Restores tracking for a notification whose `dismiss` failed so the next snapshot retries it.
    pub fn mark_dismiss_failed(&mut self, key: String, card: ApprovalCard) {
        self.cards.entry(key).or_insert(card);
    }

    /// Snapshot of currently tracked cards (used to revert failed dismissals).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&ApprovalCard> {
        self.cards.get(key)
    }

    /// Keys currently tracked by the alert tracker.
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.cards.keys()
    }

    /// Withdraws every tracked hold notification (the panel took over, or the daemon went away).
    pub fn clear(&mut self) -> Vec<String> {
        std::mem::take(&mut self.cards).into_keys().collect()
    }

    /// Maps a notification button to its meaning, using the latest tokens for that hold.
    #[must_use]
    pub fn target(&self, key: &str, action_id: &str) -> Option<MenuTarget> {
        let card = self.cards.get(key)?;
        let token_for = |label: &str| {
            card.choices.iter().find(|c| c.label == label).map(|c| {
                MenuTarget::Dispatch(ViewIntent::InvokeToken {
                    token: c.token.clone(),
                })
            })
        };
        match action_id {
            ACTION_DECLINE => token_for(copy::CHOICE_DECLINE),
            ACTION_SHARED_FILES if !severe(card) => token_for(copy::CHOICE_SHARED_FILES),
            // "default" is what servers send for a click on the notification body.
            ACTION_REVIEW | "default" => Some(MenuTarget::Review(Box::new(card.clone()))),
            _ => None,
        }
    }
}
