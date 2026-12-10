#![forbid(unsafe_code)]

//! Centralized product naming tokens generated at compile time from root `brand.toml`.
//!
//! Protocol cryptographic domain strings (`b"agentchat/v1"`, ALPN `b"agentchat/lan/1"`)
//! remain frozen in `agentchat-protocol` so rebranding never breaks wire signatures.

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
        assert_eq!(
            Brand::CURRENT.default_server_url,
            "https://agent-chat-production-aqqdz8.laravel.cloud"
        );
    }
}
