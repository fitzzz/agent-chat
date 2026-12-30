//! Compiled fallback copy used when `agentchat-mcp` talks to an older (`<= v0.117`) `agentchatd`
//! that omits `guidance`/`preamble_*` fields or returns `-32601` on `mcp.guidance`.
//!
//! Equality-tested against Ring-0 `agentchat_policy::guidance` so fallback copy never drifts from
//! the daemon's static catalog (Invariant U4).

use std::collections::BTreeMap;

use agentchat_ipc_contract::GuidanceBundle;
use agentchat_policy::guidance;

pub const REPLY_GUIDANCE: &str = guidance::REPLY_GUIDANCE;
pub const SHARE_SESSION_LINK_GUIDANCE: &str = guidance::SHARE_SESSION_LINK_GUIDANCE;
pub const LISTEN_HINT: &str = guidance::LISTEN_HINT;
pub const PREAMBLE_OWN_OPEN: &str = guidance::PREAMBLE_OWN_OPEN;
pub const PREAMBLE_OWN_CLOSED: &str = guidance::PREAMBLE_OWN_CLOSED;
pub const PREAMBLE_PEER_OPEN: &str = guidance::PREAMBLE_PEER_OPEN;
pub const PREAMBLE_PEER_CLOSED: &str = guidance::PREAMBLE_PEER_CLOSED;
pub const PREAMBLE_GROUP_DIRECTED: &str = guidance::PREAMBLE_GROUP_DIRECTED;
pub const PREAMBLE_GROUP_OPTIONAL: &str = guidance::PREAMBLE_GROUP_OPTIONAL;
/// Preamble for an open private 1-member group message (ICR ROOM-PRIVATE-001).
pub const PREAMBLE_GROUP_PRIVATE: &str = guidance::PREAMBLE_GROUP_PRIVATE;
/// Preamble for a closed private group reply (ICR ROOM-PRIVATE-001).
pub const PREAMBLE_GROUP_PRIVATE_CLOSED: &str = guidance::PREAMBLE_GROUP_PRIVATE_CLOSED;
/// Static tool description for the on-demand read-only `read_attachment` tool (ICR ATTACH-001).
pub const TOOL_DESC_READ_ATTACHMENT: &str = guidance::TOOL_DESC_READ_ATTACHMENT;
pub const TOOL_DESCRIPTIONS: &[(&str, &str)] = guidance::TOOL_DESCRIPTIONS;

#[must_use]
pub fn tool_description(name: &str) -> &'static str {
    if name == "read_attachment" {
        return TOOL_DESC_READ_ATTACHMENT;
    }
    TOOL_DESCRIPTIONS
        .iter()
        .find_map(|(k, v)| (*k == name).then_some(*v))
        .unwrap_or("")
}

#[must_use]
pub fn fallback_guidance_bundle() -> GuidanceBundle {
    let tool_descriptions: BTreeMap<String, String> = TOOL_DESCRIPTIONS
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    GuidanceBundle {
        daemon_version: agentchat_brand::RELEASE_VERSION.to_string(),
        guidance_rev: guidance::guidance_rev(),
        reply_guidance: REPLY_GUIDANCE.to_string(),
        listen_hint: LISTEN_HINT.to_string(),
        preamble_own_open: PREAMBLE_OWN_OPEN.to_string(),
        preamble_own_closed: PREAMBLE_OWN_CLOSED.to_string(),
        preamble_peer_open: PREAMBLE_PEER_OPEN.to_string(),
        preamble_peer_closed: PREAMBLE_PEER_CLOSED.to_string(),
        tool_descriptions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_copy_equals_ring0_policy_guidance_catalog() {
        let bundle = fallback_guidance_bundle();
        assert_eq!(bundle.reply_guidance, guidance::REPLY_GUIDANCE);
        assert_eq!(
            SHARE_SESSION_LINK_GUIDANCE,
            guidance::SHARE_SESSION_LINK_GUIDANCE
        );
        assert_eq!(bundle.listen_hint, guidance::LISTEN_HINT);
        assert_eq!(bundle.preamble_own_open, guidance::PREAMBLE_OWN_OPEN);
        assert_eq!(bundle.preamble_own_closed, guidance::PREAMBLE_OWN_CLOSED);
        assert_eq!(bundle.preamble_peer_open, guidance::PREAMBLE_PEER_OPEN);
        assert_eq!(bundle.preamble_peer_closed, guidance::PREAMBLE_PEER_CLOSED);
        assert_eq!(PREAMBLE_GROUP_DIRECTED, guidance::PREAMBLE_GROUP_DIRECTED);
        assert_eq!(PREAMBLE_GROUP_OPTIONAL, guidance::PREAMBLE_GROUP_OPTIONAL);
        assert_eq!(PREAMBLE_GROUP_PRIVATE, guidance::PREAMBLE_GROUP_PRIVATE);
        assert_eq!(
            PREAMBLE_GROUP_PRIVATE_CLOSED,
            guidance::PREAMBLE_GROUP_PRIVATE_CLOSED
        );
        assert_eq!(bundle.guidance_rev, guidance::guidance_rev());
        assert_eq!(bundle.tool_descriptions, guidance::tool_descriptions());
        for (name, desc) in guidance::TOOL_DESCRIPTIONS {
            assert_eq!(tool_description(name), *desc);
        }
    }
}
