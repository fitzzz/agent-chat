//! Allowlisted harness environment markers and the verified Herdr precedence rule.
//!
//! Markers are ONLY ever read from a kernel-identified process via
//! `ProcessInspector::env_vars(pid, MARKER_ALLOWLIST)` — never from caller-supplied arguments
//! (Law L9) and never via a full environment dump.

use std::collections::BTreeMap;

use agentchat_platform_api::{Pid, ProcessInspector};

/// Herdr-app / `hc` terminal id (takes strict precedence over every legacy `HERDR_*` marker).
pub const HC_TERMINAL_ID: &str = "HC_TERMINAL_ID";
/// Legacy Herdr pane id (only honored when `HC_TERMINAL_ID` is absent).
pub const HERDR_PANE_ID: &str = "HERDR_PANE_ID";
/// Exported globally by Dotfiles; meaningless without `HERDR_PANE_ID` and therefore ignored.
pub const HERDR_ENV: &str = "HERDR_ENV";
/// Paseo-managed child agent id.
pub const PASEO_AGENT_ID: &str = "PASEO_AGENT_ID";
/// T3 Code-managed thread id.
pub const T3CODE_THREAD_ID: &str = "T3CODE_THREAD_ID";

/// The ONLY environment variable names `SessionGraph` may read from another process.
/// Secrets (for example `CLAUDE_CODE_MESSAGING_TOKEN`) are deliberately absent.
pub const MARKER_ALLOWLIST: [&str; 5] = [
    HC_TERMINAL_ID,
    HERDR_PANE_ID,
    HERDR_ENV,
    PASEO_AGENT_ID,
    T3CODE_THREAD_ID,
];

/// Which enclosing host a process claims via its environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostMarker {
    /// Verified `hc` / herdr-app terminal (`HC_TERMINAL_ID`).
    HerdrTerminal(String),
    /// Legacy Herdr pane (`HERDR_PANE_ID`, only when no `HC_TERMINAL_ID`).
    HerdrLegacyPane(String),
    Paseo(String),
    T3Code(String),
}

impl HostMarker {
    /// Connector id of the host this marker points at.
    #[must_use]
    pub fn connector_id(&self) -> &'static str {
        match self {
            Self::HerdrTerminal(_) | Self::HerdrLegacyPane(_) => "herdr",
            Self::Paseo(_) => "paseo",
            Self::T3Code(_) => "t3code",
        }
    }

    #[must_use]
    pub fn native_id(&self) -> &str {
        match self {
            Self::HerdrTerminal(id)
            | Self::HerdrLegacyPane(id)
            | Self::Paseo(id)
            | Self::T3Code(id) => id,
        }
    }
}

fn non_empty<'a>(env: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    env.get(key).map(|v| v.trim()).filter(|v| !v.is_empty())
}

/// Applies the verified host precedence rule to an allowlisted env map:
/// 1. non-empty `HC_TERMINAL_ID` selects herdr-app/`hc` before any legacy `HERDR_*` variable;
/// 2. `HERDR_PANE_ID` selects legacy Herdr;
/// 3. bare `HERDR_ENV=1` without `HERDR_PANE_ID` is IGNORED (Dotfiles exports it globally);
/// 4. otherwise Paseo, then T3 Code markers.
#[must_use]
pub fn host_marker(env: &BTreeMap<String, String>) -> Option<HostMarker> {
    if let Some(id) = non_empty(env, HC_TERMINAL_ID) {
        return Some(HostMarker::HerdrTerminal(id.to_string()));
    }
    if let Some(pane) = non_empty(env, HERDR_PANE_ID) {
        return Some(HostMarker::HerdrLegacyPane(pane.to_string()));
    }
    if let Some(id) = non_empty(env, PASEO_AGENT_ID) {
        return Some(HostMarker::Paseo(id.to_string()));
    }
    if let Some(id) = non_empty(env, T3CODE_THREAD_ID) {
        return Some(HostMarker::T3Code(id.to_string()));
    }
    None
}

/// Reads ONLY the allowlisted markers of a kernel-identified process.
#[must_use]
pub fn read_markers(inspector: &dyn ProcessInspector, pid: Pid) -> BTreeMap<String, String> {
    inspector
        .env_vars(pid, &MARKER_ALLOWLIST)
        .into_iter()
        .filter(|(name, _)| MARKER_ALLOWLIST.contains(&name.as_str()))
        .map(|(name, value)| (name, value.as_str().to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn hc_terminal_id_beats_legacy_herdr_markers() {
        let m = host_marker(&env(&[
            (HC_TERMINAL_ID, "t7"),
            (HERDR_PANE_ID, "p3"),
            (HERDR_ENV, "1"),
        ]));
        assert_eq!(m, Some(HostMarker::HerdrTerminal("t7".to_string())));
    }

    #[test]
    fn bare_herdr_env_is_ignored() {
        assert_eq!(host_marker(&env(&[(HERDR_ENV, "1")])), None);
        assert_eq!(
            host_marker(&env(&[(HERDR_ENV, "1"), (HC_TERMINAL_ID, "   ")])),
            None
        );
    }

    #[test]
    fn legacy_pane_requires_pane_id() {
        assert_eq!(
            host_marker(&env(&[(HERDR_ENV, "1"), (HERDR_PANE_ID, "p9")])),
            Some(HostMarker::HerdrLegacyPane("p9".to_string()))
        );
    }

    #[test]
    fn paseo_and_t3_markers_map_to_their_hosts() {
        let p = host_marker(&env(&[(PASEO_AGENT_ID, "agent-1")]));
        assert_eq!(p.as_ref().map(HostMarker::connector_id), Some("paseo"));
        let t = host_marker(&env(&[(T3CODE_THREAD_ID, "th-1")]));
        assert_eq!(t.as_ref().map(HostMarker::connector_id), Some("t3code"));
    }

    #[test]
    fn allowlist_never_contains_secret_names() {
        for name in MARKER_ALLOWLIST {
            assert!(!name.contains("TOKEN") && !name.contains("KEY") && !name.contains("SECRET"));
        }
    }
}
