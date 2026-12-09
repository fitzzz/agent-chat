//! Desktop notifications for held requests and background replies/answers: show new holds once,
//! keep their action buttons bound to the current revision's tokens, withdraw hold notifications
//! as soon as a hold is resolved anywhere (tray, CLI, web), and show clean, content-free toasts
//! when a teammate replies or your agent finishes answering in the background.

use std::collections::{BTreeMap, BTreeSet};

use agentchat_platform_api::{Notification, NotificationAction};
use agentchat_presenter::copy;
use agentchat_viewmodel::{ActivityItem, ApprovalCard, ViewIntent};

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
    activity_seeded: bool,
    activity_seen: BTreeSet<(u64, String)>,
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

fn activity_notification(item: &ActivityItem) -> Option<Notification> {
    let (title, body) = if item.summary.contains(" replied on ") {
        if let Some(stripped) = item.summary.strip_suffix(" (delivered)") {
            (stripped.to_string(), copy::NOTIFY_REPLY_DELIVERED_BODY)
        } else {
            (item.summary.clone(), copy::NOTIFY_REPLY_BODY)
        }
    } else if item.summary.starts_with("Your agent answered ") {
        (item.summary.clone(), copy::NOTIFY_ANSWERED_BODY)
    } else {
        return None;
    };
    Some(Notification {
        key: format!("activity:{}:{}", item.at.0, item.summary),
        title,
        body: body.to_string(),
        urgent: false,
        actions: Vec::new(),
    })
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

    /// Marks the next `Activity` snapshot as a baseline (on initial subscribe or reconnect) so
    /// historical items are never replayed as fresh desktop toasts.
    pub fn mark_activity_reconnecting(&mut self) {
        self.activity_seeded = false;
    }

    /// Diffs the `Activity` snapshot (newest first) and emits plain-English, content-free desktop
    /// toasts for newly arrived replies and background agent answers.
    pub fn update_activity(&mut self, items: &[ActivityItem]) -> Vec<Notification> {
        let current: BTreeSet<(u64, String)> =
            items.iter().map(|i| (i.at.0, i.summary.clone())).collect();
        if !self.activity_seeded {
            self.activity_seeded = true;
            self.activity_seen = current;
            return Vec::new();
        }
        let mut show = Vec::new();
        for item in items.iter().rev() {
            let key = (item.at.0, item.summary.clone());
            if !self.activity_seen.contains(&key)
                && let Some(note) = activity_notification(item)
            {
                show.push(note);
            }
        }
        self.activity_seen = current;
        show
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
            ACTION_REVIEW | "default" => Some(MenuTarget::Review(card.clone())),
            _ => None,
        }
    }
}
