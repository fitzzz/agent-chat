//! Pure routing from presenter snapshots to the native desktop panel (`PanelHost`).
//!
//! A request that newly needs the owner pops the floating decision card once; a request resolved
//! anywhere (panel, CLI, web) withdraws it. Nothing here launches terminals: the panel replaces
//! the old floating `agentchat review` popup.

use std::collections::BTreeSet;

use agentchat_platform_api::PanelCommand;
use agentchat_presenter::copy;
use agentchat_protocol::HoldId;
use agentchat_viewmodel::{ApprovalCard, ConnectionState, Tone, TrayView};

/// Tracks which held requests have a floating decision card.
#[derive(Debug, Default)]
pub struct DecisionRouter {
    shown: BTreeSet<HoldId>,
}

impl DecisionRouter {
    /// `ShowDecision` for every newly waiting request (oldest first), `HideDecision` for every
    /// request no longer waiting.
    pub fn update(&mut self, waiting: &[ApprovalCard]) -> Vec<PanelCommand> {
        let current: BTreeSet<HoldId> = waiting.iter().map(|c| c.hold.clone()).collect();
        let mut commands: Vec<PanelCommand> = self
            .shown
            .difference(&current)
            .cloned()
            .map(PanelCommand::HideDecision)
            .collect();
        commands.extend(
            waiting
                .iter()
                .filter(|c| !self.shown.contains(&c.hold))
                .cloned()
                .map(PanelCommand::ShowDecision),
        );
        self.shown = current;
        commands
    }

    #[must_use]
    pub fn is_shown(&self, hold: &HoldId) -> bool {
        self.shown.contains(hold)
    }

    /// Reverts a failed `ShowDecision` so the next snapshot retries showing it.
    pub fn mark_show_failed(&mut self, hold: &HoldId) {
        self.shown.remove(hold);
    }

    /// Reverts a failed `HideDecision` so the next snapshot retries hiding it.
    pub fn mark_hide_failed(&mut self, hold: HoldId) {
        self.shown.insert(hold);
    }
}

/// What the panel shows while the daemon is unreachable: nothing actionable, calm offline copy.
#[must_use]
pub fn offline_view(display_name: &str) -> TrayView {
    TrayView {
        headline: copy::shell_unreachable(display_name),
        tone: Tone::Offline,
        waiting: Vec::new(),
        sessions: Vec::new(),
        paused: false,
        connection: ConnectionState::Disconnected,
        setting_requests: Vec::new(),
        actions: Vec::new(),
        active_turn: None,
        allow_own_computer_actions: false,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail loudly")]

    use agentchat_policy::HoldReason;
    use agentchat_protocol::{Intent, Timestamp};

    use super::*;

    fn card(n: u8) -> ApprovalCard {
        ApprovalCard {
            hold: HoldId::from_timestamp_and_random(1_796_807_520_000, [n; 10]),
            from_display: "Bob".into(),
            from_verified: true,
            session_title: "payments".into(),
            intent: Intent::Ask,
            why_held: HoldReason::AskMeFirstMode,
            text: "Q".into(),
            risk_chips: Vec::new(),
            draft: None,
            choices: Vec::new(),
            received_at: Timestamp(u64::from(n)),
            peer_device: None,
            action_request: None,
            attachments: Vec::new(),
        }
    }

    #[test]
    fn shows_new_requests_once_and_hides_resolved_ones() {
        let mut r = DecisionRouter::default();
        assert_eq!(
            r.update(&[card(1), card(2)]),
            vec![
                PanelCommand::ShowDecision(card(1)),
                PanelCommand::ShowDecision(card(2))
            ]
        );
        // A new revision of the same requests (fresh tokens) pops nothing again.
        assert!(r.update(&[card(1), card(2)]).is_empty());
        assert!(r.is_shown(&card(2).hold));
        assert_eq!(
            r.update(&[card(2), card(3)]),
            vec![
                PanelCommand::HideDecision(card(1).hold),
                PanelCommand::ShowDecision(card(3))
            ]
        );
        assert_eq!(
            r.update(&[]),
            vec![
                PanelCommand::HideDecision(card(2).hold),
                PanelCommand::HideDecision(card(3).hold)
            ]
        );
        assert!(!r.is_shown(&card(2).hold));
    }

    #[test]
    fn offline_view_is_calm_and_empty() {
        let v = offline_view("Agent Chat");
        assert_eq!(v.tone, Tone::Offline);
        assert!(v.waiting.is_empty() && v.sessions.is_empty() && v.actions.is_empty());
        assert!(v.headline.starts_with("Agent Chat"));
    }
}
