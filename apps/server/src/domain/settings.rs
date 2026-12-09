//! Law L8 (Asymmetric Privilege): web changes may tighten immediately, but widening waits for one
//! local human confirmation on the owning device (`setting_requests`).

use agentchat_protocol::AnsweringMode;

/// How a requested answering-mode change relates to the current one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeChange {
    Unchanged,
    /// Lower privilege: applied immediately by the server and pushed to the device.
    Tighten,
    /// Higher privilege: queued as a `WidenAnsweringMode` setting request.
    Widen,
}

/// Classifies a requested change using `AnsweringMode`'s privilege order.
#[must_use]
pub fn classify_mode_change(current: AnsweringMode, requested: AnsweringMode) -> ModeChange {
    match requested.cmp(&current) {
        core::cmp::Ordering::Less => ModeChange::Tighten,
        core::cmp::Ordering::Equal => ModeChange::Unchanged,
        core::cmp::Ordering::Greater => ModeChange::Widen,
    }
}

/// Stable snake_case storage form of an answering mode.
#[must_use]
pub const fn mode_str(mode: AnsweringMode) -> &'static str {
    match mode {
        AnsweringMode::AskMeFirst => "ask_me_first",
        AnsweringMode::SharedContextOnly => "shared_context_only",
        AnsweringMode::ReadOnlySideHelper => "read_only_side_helper",
    }
}

/// Parses the storage form written by [`mode_str`].
#[must_use]
pub fn parse_mode(raw: &str) -> Option<AnsweringMode> {
    match raw {
        "ask_me_first" => Some(AnsweringMode::AskMeFirst),
        "shared_context_only" => Some(AnsweringMode::SharedContextOnly),
        "read_only_side_helper" => Some(AnsweringMode::ReadOnlySideHelper),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [AnsweringMode; 3] = [
        AnsweringMode::AskMeFirst,
        AnsweringMode::SharedContextOnly,
        AnsweringMode::ReadOnlySideHelper,
    ];

    #[test]
    fn only_strictly_lower_privilege_is_a_tightening() {
        for (i, current) in ALL.iter().enumerate() {
            for (j, requested) in ALL.iter().enumerate() {
                let expected = match j.cmp(&i) {
                    core::cmp::Ordering::Less => ModeChange::Tighten,
                    core::cmp::Ordering::Equal => ModeChange::Unchanged,
                    core::cmp::Ordering::Greater => ModeChange::Widen,
                };
                assert_eq!(classify_mode_change(*current, *requested), expected);
            }
        }
    }

    #[test]
    fn storage_form_matches_serde_and_roundtrips() {
        for mode in ALL {
            let serde = serde_json::to_value(mode).unwrap();
            assert_eq!(serde.as_str(), Some(mode_str(mode)));
            assert_eq!(parse_mode(mode_str(mode)), Some(mode));
        }
        assert_eq!(parse_mode("silent_side_helper"), None);
    }
}
