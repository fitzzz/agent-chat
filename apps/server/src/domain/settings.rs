//! Law L8 (Asymmetric Privilege): web changes may tighten immediately, but widening waits for one
//! local human confirmation on the owning device (`setting_requests`).
//!
//! Two independent dials govern every shared session (ICR `AUTO-LIVE-001`):
//! 1. [`AnsweringMode`] ("Questions go to"), ordered least to most privileged.
//! 2. [`ActionPolicy`] ("Actions in this session"), an optional per-session override of the
//!    account-wide "Actions from my other computers" default.

use agentchat_protocol::{ActionPolicy, AnsweringMode};

/// The answering mode a brand-new account starts with: clean questions go to the open agent under
/// a verified read-only lock, so information flows with zero clicks.
pub const DEFAULT_ANSWERING_MODE: AnsweringMode = AnsweringMode::LiveReadOnly;

/// "Actions from my other computers" is OFF for every new account.
pub const DEFAULT_ALLOW_OWN_COMPUTER_ACTIONS: bool = false;

/// Shared-session role of a session shared through a link.
pub const ROLE_OWNER: &str = "owner";
/// Shared-session role of the paired session a redeeming device registered for a grant.
pub const ROLE_GRANTEE: &str = "grantee";

/// How a requested change relates to the current one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeChange {
    Unchanged,
    /// Lower privilege: applied immediately by the server and pushed to the device.
    Tighten,
    /// Higher privilege: queued as a setting request for one local confirmation.
    Widen,
}

/// Classifies a requested change using `AnsweringMode`'s privilege order.
#[must_use]
pub fn classify_mode_change(current: AnsweringMode, requested: AnsweringMode) -> ModeChange {
    classify_order(current, requested)
}

fn classify_order<T: Ord>(current: T, requested: T) -> ModeChange {
    match requested.cmp(&current) {
        core::cmp::Ordering::Less => ModeChange::Tighten,
        core::cmp::Ordering::Equal => ModeChange::Unchanged,
        core::cmp::Ordering::Greater => ModeChange::Widen,
    }
}

/// The account-wide action policy a session inherits when it has no override.
#[must_use]
pub const fn account_action_policy(allow_own_computer_actions: bool) -> ActionPolicy {
    if allow_own_computer_actions {
        ActionPolicy::AllowOwnComputers
    } else {
        ActionPolicy::AskBeforeActions
    }
}

/// The policy that actually governs a session: its override, else the account default.
#[must_use]
pub const fn effective_action_policy(
    session_override: Option<ActionPolicy>,
    allow_own_computer_actions: bool,
) -> ActionPolicy {
    match session_override {
        Some(policy) => policy,
        None => account_action_policy(allow_own_computer_actions),
    }
}

/// How a requested per-session action-policy change relates to the current one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyChange {
    /// Same stored override: nothing to do.
    Unchanged,
    /// The effective policy does not get more privileged (a tightening, or a different stored
    /// override with the same effect): applied immediately.
    Apply,
    /// The effective policy gets more privileged: queued as a `SetSessionActionPolicy` request.
    Widen,
}

/// Classifies a per-session override change by comparing the *effective* policies before and
/// after, and treating removal of an explicit `AskBeforeActions` confinement clamp (`Some(AskBeforeActions) -> None`)
/// as a widening even when the account default is OFF (because clearing the override lifts explicit
/// read-only confinement on automatic Ask turns).
#[must_use]
pub fn classify_policy_change(
    current: Option<ActionPolicy>,
    requested: Option<ActionPolicy>,
    allow_own_computer_actions: bool,
) -> PolicyChange {
    if current == requested {
        return PolicyChange::Unchanged;
    }
    if current == Some(ActionPolicy::AskBeforeActions) && requested.is_none() {
        return PolicyChange::Widen;
    }
    let before = effective_action_policy(current, allow_own_computer_actions);
    let after = effective_action_policy(requested, allow_own_computer_actions);
    match classify_order(before, after) {
        ModeChange::Widen => PolicyChange::Widen,
        ModeChange::Tighten | ModeChange::Unchanged => PolicyChange::Apply,
    }
}

/// Classifies a change of the account-wide "Actions from my other computers" toggle.
#[must_use]
pub const fn classify_account_change(current: bool, requested: bool) -> ModeChange {
    match (current, requested) {
        (false, true) => ModeChange::Widen,
        (true, false) => ModeChange::Tighten,
        _ => ModeChange::Unchanged,
    }
}

/// Stable snake_case storage form of an answering mode.
#[must_use]
pub const fn mode_str(mode: AnsweringMode) -> &'static str {
    match mode {
        AnsweringMode::AskMeFirst => "ask_me_first",
        AnsweringMode::SharedContextOnly => "shared_context_only",
        AnsweringMode::ReadOnlySideHelper => "read_only_side_helper",
        AnsweringMode::LiveReadOnly => "live_read_only",
    }
}

/// Parses the storage form written by [`mode_str`].
#[must_use]
pub fn parse_mode(raw: &str) -> Option<AnsweringMode> {
    match raw {
        "ask_me_first" => Some(AnsweringMode::AskMeFirst),
        "shared_context_only" => Some(AnsweringMode::SharedContextOnly),
        "read_only_side_helper" => Some(AnsweringMode::ReadOnlySideHelper),
        "live_read_only" => Some(AnsweringMode::LiveReadOnly),
        _ => None,
    }
}

/// Stable snake_case storage form of an action policy.
#[must_use]
pub const fn policy_str(policy: ActionPolicy) -> &'static str {
    match policy {
        ActionPolicy::AskBeforeActions => "ask_before_actions",
        ActionPolicy::AllowOwnComputers => "allow_own_computers",
        ActionPolicy::AllowEveryoneHere => "allow_everyone_here",
    }
}

/// Parses the storage form written by [`policy_str`].
#[must_use]
pub fn parse_policy(raw: &str) -> Option<ActionPolicy> {
    match raw {
        "ask_before_actions" => Some(ActionPolicy::AskBeforeActions),
        "allow_own_computers" => Some(ActionPolicy::AllowOwnComputers),
        "allow_everyone_here" => Some(ActionPolicy::AllowEveryoneHere),
        _ => None,
    }
}

/// Parses a web form's per-session choice: a policy, or `default` / empty to inherit.
///
/// Returns `None` for an unknown value and `Some(None)` for "use the account default".
#[must_use]
pub fn parse_policy_choice(raw: &str) -> Option<Option<ActionPolicy>> {
    match raw.trim() {
        "" | "default" | "inherit" => Some(None),
        other => parse_policy(other).map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [AnsweringMode; 4] = [
        AnsweringMode::AskMeFirst,
        AnsweringMode::SharedContextOnly,
        AnsweringMode::ReadOnlySideHelper,
        AnsweringMode::LiveReadOnly,
    ];

    const POLICIES: [ActionPolicy; 3] = [
        ActionPolicy::AskBeforeActions,
        ActionPolicy::AllowOwnComputers,
        ActionPolicy::AllowEveryoneHere,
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
    fn live_read_only_is_the_new_account_default_and_the_widest_mode() {
        assert_eq!(DEFAULT_ANSWERING_MODE, AnsweringMode::LiveReadOnly);
        const { assert!(!DEFAULT_ALLOW_OWN_COMPUTER_ACTIONS) };
        for mode in ALL {
            assert!(mode <= AnsweringMode::LiveReadOnly);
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
        for policy in POLICIES {
            let serde = serde_json::to_value(policy).unwrap();
            assert_eq!(serde.as_str(), Some(policy_str(policy)));
            assert_eq!(parse_policy(policy_str(policy)), Some(policy));
            assert_eq!(parse_policy_choice(policy_str(policy)), Some(Some(policy)));
        }
        assert_eq!(parse_policy("allow_everything"), None);
        assert_eq!(parse_policy_choice("default"), Some(None));
        assert_eq!(parse_policy_choice(""), Some(None));
        assert_eq!(parse_policy_choice("root"), None);
    }

    #[test]
    fn effective_policy_inherits_the_account_default() {
        assert_eq!(
            effective_action_policy(None, false),
            ActionPolicy::AskBeforeActions
        );
        assert_eq!(
            effective_action_policy(None, true),
            ActionPolicy::AllowOwnComputers
        );
        assert_eq!(
            effective_action_policy(Some(ActionPolicy::AskBeforeActions), true),
            ActionPolicy::AskBeforeActions
        );
        assert_eq!(
            effective_action_policy(Some(ActionPolicy::AllowEveryoneHere), false),
            ActionPolicy::AllowEveryoneHere
        );
    }

    #[test]
    fn session_policy_changes_widen_only_when_the_effect_widens() {
        use PolicyChange::{Apply, Unchanged, Widen};
        // Explicit overrides follow the privilege order.
        for (i, current) in POLICIES.iter().enumerate() {
            for (j, requested) in POLICIES.iter().enumerate() {
                let expected = match j.cmp(&i) {
                    core::cmp::Ordering::Less => Apply,
                    core::cmp::Ordering::Equal => Unchanged,
                    core::cmp::Ordering::Greater => Widen,
                };
                for account in [false, true] {
                    assert_eq!(
                        classify_policy_change(Some(*current), Some(*requested), account),
                        expected
                    );
                }
            }
        }
        // Account default OFF: pinning "Ask me first" adds an explicit confinement clamp (Apply),
        // while clearing that explicit clamp back to default widens and needs local confirmation.
        assert_eq!(
            classify_policy_change(None, Some(ActionPolicy::AskBeforeActions), false),
            Apply
        );
        assert_eq!(
            classify_policy_change(Some(ActionPolicy::AskBeforeActions), None, false),
            Widen
        );
        assert_eq!(
            classify_policy_change(None, Some(ActionPolicy::AllowOwnComputers), false),
            Widen
        );
        assert_eq!(
            classify_policy_change(Some(ActionPolicy::AllowOwnComputers), None, false),
            Apply
        );
        // Account default ON: resetting from "Ask me first" to the default is a widening.
        assert_eq!(
            classify_policy_change(Some(ActionPolicy::AskBeforeActions), None, true),
            Widen
        );
        assert_eq!(
            classify_policy_change(Some(ActionPolicy::AllowEveryoneHere), None, true),
            Apply
        );
        assert_eq!(classify_policy_change(None, None, true), Unchanged);
    }

    #[test]
    fn account_toggle_widens_only_when_turned_on() {
        assert_eq!(classify_account_change(false, true), ModeChange::Widen);
        assert_eq!(classify_account_change(true, false), ModeChange::Tighten);
        assert_eq!(classify_account_change(true, true), ModeChange::Unchanged);
        assert_eq!(classify_account_change(false, false), ModeChange::Unchanged);
        assert_eq!(account_action_policy(false), ActionPolicy::AskBeforeActions);
        assert_eq!(account_action_policy(true), ActionPolicy::AllowOwnComputers);
    }
}
