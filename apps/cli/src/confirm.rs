//! Daemon-issued typed confirmation codes for approvals from the CLI.
//!
//! Approvals from a terminal (`ClientKind::Cli`) require (1) a real TTY and (2) typing the
//! 6-digit confirmation code minted by `agentchatd` on the pending [`ApprovalCard`], so a request
//! can't be approved by a piped script or by an agent writing to stdin. OS-level presence (polkit)
//! is also enforced by the daemon when installed.

use agentchat_viewmodel::ApprovalCard;

/// Length of the daemon-issued confirmation code (6 ASCII digits).
pub const CODE_LEN: usize = 6;

const CHIP_PREFIX: &str = "confirm code ";

/// Extracts the daemon-issued 6-digit confirmation code from a pending [`ApprovalCard`].
///
/// The daemon attaches a non-severe chip labeled `"confirm code NNNNNN"` to every pending hold.
#[must_use]
pub fn extract_confirm_code(card: &ApprovalCard) -> Option<String> {
    card.risk_chips.iter().find_map(|chip| {
        if chip.severe {
            return None;
        }
        let code = chip.label.trim().strip_prefix(CHIP_PREFIX)?.trim();
        (code.len() == CODE_LEN && code.bytes().all(|b| b.is_ascii_digit()))
            .then(|| code.to_string())
    })
}

/// Whitespace-tolerant comparison of typed input with the daemon-issued confirmation code.
#[must_use]
pub fn matches(typed: &str, code: &str) -> bool {
    !code.is_empty() && typed.trim() == code
}

#[cfg(test)]
mod tests {
    use agentchat_policy::HoldReason;
    use agentchat_protocol::{HoldId, Intent, Timestamp};
    use agentchat_viewmodel::RiskChip;

    use super::*;

    fn card_with_chips(risk_chips: Vec<RiskChip>) -> ApprovalCard {
        ApprovalCard {
            hold: HoldId::from_timestamp_and_random(1, [9; 10]),
            from_display: "Bob".into(),
            from_verified: true,
            session_title: "payments-api".into(),
            intent: Intent::Ask,
            why_held: HoldReason::AskMeFirstMode,
            text: "hi".into(),
            risk_chips,
            draft: None,
            choices: Vec::new(),
            received_at: Timestamp(1),
            action_request: None,
            peer_device: None,
            attachments: Vec::new(),
        }
    }

    #[test]
    fn extracts_daemon_six_digit_code_from_non_severe_chip() {
        let card = card_with_chips(vec![
            RiskChip {
                label: "May contain secrets".into(),
                severe: true,
            },
            RiskChip {
                label: "confirm code 042918".into(),
                severe: false,
            },
        ]);
        assert_eq!(extract_confirm_code(&card).as_deref(), Some("042918"));
        assert!(matches(" 042918\n", "042918"));
        assert!(!matches("042919", "042918"));
        assert!(!matches("", ""));
    }

    #[test]
    fn ignores_severe_or_malformed_chips_and_missing_codes() {
        let severe_spoof = card_with_chips(vec![RiskChip {
            label: "confirm code 123456".into(),
            severe: true,
        }]);
        assert_eq!(extract_confirm_code(&severe_spoof), None);

        let wrong_len = card_with_chips(vec![RiskChip {
            label: "confirm code 1234".into(),
            severe: false,
        }]);
        assert_eq!(extract_confirm_code(&wrong_len), None);

        let non_digit = card_with_chips(vec![RiskChip {
            label: "confirm code 12345a".into(),
            severe: false,
        }]);
        assert_eq!(extract_confirm_code(&non_digit), None);

        let empty = card_with_chips(Vec::new());
        assert_eq!(extract_confirm_code(&empty), None);
    }
}
