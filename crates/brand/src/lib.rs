#![forbid(unsafe_code)]

//! Centralized product naming tokens generated at compile time from root `brand.toml`.
//!
//! Protocol cryptographic domain strings (`b"agentchat/v1"`, ALPN `b"agentchat/lan/1"`)
//! remain frozen in `agentchat-protocol` so rebranding never breaks wire signatures.

include!(concat!(env!("OUT_DIR"), "/version_generated.rs"));

/// Current MCP shim surface/ABI epoch. Bump ONLY when a shim-side surface/ABI change
/// (`tools_for_park`, `INSTRUCTIONS_*`, capabilities) changes its pinned hash (Invariant U7).
/// Epoch 2 (ICR MSG-UNIFY-001): `ask` tool schema omits retired `intent` and advertises `message_v1`.
/// Epoch 3 (ICR GROUP-CHAT-001): advertises `room_v1` and adds group-chat framing, roster, and
/// addressing rules to `INSTRUCTIONS_*`.
/// Epoch 4 (`p-17-agy-alwaysload-mcp-tools` -> Option A): removes `antigravity/alwaysLoad` from
/// `ask`, `close_session`, `inbox`, and `reply`, keeping only `listen` always-loaded in Antigravity.
/// Epoch 5 (ICR HUMAN-TURN-DEFER-001): `inbox` accepts `now` and the shim advertises
/// `inbox_defer_v1` (renders `deferred_count` during an active human turn).
/// Epoch 6 (ICR ROOM-PRIVATE-001): adds optional `visibility` (`all` by default, or `private`) to
/// the MCP `ask` schema, `CAP_ROOM_PRIVATE_V1` to `SHIM_CAPABILITIES`, and private-message rules to
/// `INSTRUCTIONS_*`.
/// Epoch 7: clarifies `share_session` tool schema (`mode` stays optional with flat `enum` listing
/// default Auto-reply `live_read_only` first and explicit omit-by-default guidance) and updates
/// `INSTRUCTIONS_*` so agents default to Auto-reply and always include the returned `share_url`.
/// Epoch 8 (ICR ATTACH-001): adds push-only E2EE attachments (`CAP_ATTACHMENTS_V1`), optional
/// `attachments` on `ask`/`reply`, and on-demand `read_attachment` tool support.
pub const SHIM_EPOCH: u32 = 8;

/// Minimum shim epoch recommended by the current daemon before showing a calm reload badge.
pub const MIN_RECOMMENDED_SHIM_EPOCH: u32 = 1;

/// Minimum shim epoch required by the current daemon (`0` = all legacy shims keep working).
pub const MIN_REQUIRED_SHIM_EPOCH: u32 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Brand {
    pub product_name: &'static str,
    pub display_name: &'static str,
    pub slug: &'static str,
    pub url_scheme: &'static str,
    pub reverse_dns: &'static str,
    pub env_prefix: &'static str,
    pub default_server_url: &'static str,
    pub bin_daemon: &'static str,
    pub bin_tray: &'static str,
    pub bin_cli: &'static str,
    pub bin_mcp: &'static str,
}

impl Brand {
    /// Compiled from root `brand.toml`.
    pub const CURRENT: Self = include!(concat!(env!("OUT_DIR"), "/brand_generated.rs"));

    #[must_use]
    pub fn env_var(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.env_prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brand_loaded_from_toml() {
        assert_eq!(Brand::CURRENT.product_name, "agent-chat");
        assert_eq!(Brand::CURRENT.display_name, "Agent Chat");
        assert_eq!(Brand::CURRENT.slug, "agentchat");
        assert_eq!(Brand::CURRENT.bin_daemon, "agentchatd");
        assert_eq!(Brand::CURRENT.bin_tray, "agentchat-tray");
        assert_eq!(Brand::CURRENT.bin_cli, "agentchat");
        assert_eq!(Brand::CURRENT.bin_mcp, "agentchat-mcp");
        assert_eq!(Brand::CURRENT.env_var("SERVER"), "AGENTCHAT_SERVER");
        assert_eq!(Brand::CURRENT.default_server_url, "https://agentchat.link");
    }

    #[test]
    fn release_version_and_shim_epoch_are_well_formed() {
        assert!(!RELEASE_VERSION.is_empty());
        assert_eq!(RELEASE_VERSION, RELEASE_VERSION.trim());
        let minor = RELEASE_VERSION
            .strip_prefix("0.")
            .expect("RELEASE_VERSION must start with 0.");
        assert_eq!(
            minor.len(),
            3,
            "RELEASE_VERSION must match 0.NNN: {RELEASE_VERSION}"
        );
        assert!(
            minor.bytes().all(|b| b.is_ascii_digit()),
            "RELEASE_VERSION minor must be 3 ASCII digits: {RELEASE_VERSION}"
        );
        assert!(!RELEASE_VERSION.contains('\u{2014}'));
        assert!(!RELEASE_VERSION.contains('\u{2013}'));
        assert_eq!(
            MIN_REQUIRED_SHIM_EPOCH, 0,
            "raising MIN_REQUIRED_SHIM_EPOCH requires human gate H-011"
        );
        const {
            assert!(SHIM_EPOCH >= MIN_RECOMMENDED_SHIM_EPOCH);
            #[allow(
                clippy::absurd_extreme_comparisons,
                reason = "MIN_REQUIRED_SHIM_EPOCH starts at 0 and may increase in future releases"
            )]
            {
                assert!(MIN_RECOMMENDED_SHIM_EPOCH >= MIN_REQUIRED_SHIM_EPOCH);
            }
        }
    }
}
