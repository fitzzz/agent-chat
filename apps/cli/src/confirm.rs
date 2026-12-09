//! Typed confirmation codes for approvals from the CLI.
//!
//! Approvals from a terminal require (1) a real TTY and (2) typing a short code shown on screen,
//! so a request can't be approved by a piped script or by an agent writing to stdin. The code is
//! derived from the hold id (Crockford base32, last four characters) so `agentchatd` can verify
//! `ApprovalDecideParams.confirm_code` without extra round trips; it is a deliberate-intent check,
//! not a secret. OS-level presence (polkit) is enforced by the daemon when installed.

use agentchat_protocol::HoldId;

/// Length of the confirmation code.
pub const CODE_LEN: usize = 4;

#[must_use]
pub fn confirm_code(hold: &HoldId) -> String {
    let s = hold.as_str();
    s[s.len().saturating_sub(CODE_LEN)..].to_ascii_uppercase()
}

/// Case-insensitive, whitespace-tolerant comparison of typed input with the code.
#[must_use]
pub fn matches(typed: &str, code: &str) -> bool {
    typed.trim().eq_ignore_ascii_case(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_stable_and_short() {
        let hold = HoldId::from_timestamp_and_random(1, [9; 10]);
        let code = confirm_code(&hold);
        assert_eq!(code.len(), CODE_LEN);
        assert_eq!(code, confirm_code(&hold));
        assert!(hold.as_str().to_ascii_uppercase().ends_with(&code));
        assert!(matches(&format!(" {} ", code.to_lowercase()), &code));
        assert!(!matches("0000", &code) || code == "0000");
    }
}
