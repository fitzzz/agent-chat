//! `agent-chat` server settings read from the environment.

use laravel::config::Section;

/// Operational settings for the hosted (Laravel Cloud) and self-hosted (single binary) modes.
#[derive(Clone, Debug, Section)]
pub struct ServerSettings {
    /// Accept device bearer tokens over plain `http://` (self-hosted LAN only; shows a warning).
    #[env("AGENTCHAT_ALLOW_INSECURE_HTTP", default = false)]
    pub allow_insecure_http: bool,

    /// Fan-out hub: `local` (in-process broadcast) or `redis` (Valkey pub/sub across instances).
    #[env("AGENTCHAT_HUB", default = "local")]
    pub hub: String,

    /// Deployment-specific Redis hub namespace (prevents pub/sub collisions across deployments
    /// sharing one Redis service; defaults to a hash derived from `APP_URL` and server key).
    #[env("AGENTCHAT_HUB_NAMESPACE")]
    pub hub_namespace: Option<String>,

    /// Comma-separated list of trusted reverse-proxy IP addresses or CIDRs (for self-hosted TLS
    /// termination, e.g. `127.0.0.1,::1` or `10.0.0.0/8`). Empty trusts no proxies (except Laravel
    /// Cloud's built-in proxy handling).
    #[env("AGENTCHAT_TRUSTED_PROXIES")]
    pub trusted_proxies: Option<String>,

    /// Comma-separated list of additional trusted hostnames (for example a legacy vanity domain
    /// kept active alongside `APP_URL`, such as `agent-chat-production-aqqdz8.laravel.cloud`).
    #[env("AGENTCHAT_EXTRA_TRUSTED_HOSTS")]
    pub extra_trusted_hosts: Option<String>,

    /// Base64url 32-byte seed for the server's Ed25519 signing identity (`ServerInfo`).
    #[env("SERVER_SIGNING_KEY")]
    pub signing_key: Option<String>,

    /// Optional base URL hosting `agentchat-<os>-<arch>` release archives for `/install.sh`.
    #[env("AGENTCHAT_RELEASES_URL")]
    pub releases_url: Option<String>,

    /// Optional path to a signed connector compat feed (`index.json` + `index.json.sig`).
    #[env("AGENTCHAT_CONNECTOR_FEED")]
    pub connector_feed: Option<String>,

    /// Enable or disable the blind encrypted attachment blob store (`on` by default; set to
    /// `off` to omit `ServerInfo.blobs` and reject `/api/v1/blobs*`).
    #[env("AGENTCHAT_BLOBS", default = "on")]
    pub blobs: String,

    /// Optional named `laravel::storage` disk for encrypted blobs (e.g. `blobs`, `s3`, `local`).
    /// When unset, uses a configured `blobs` disk, a non-default cloud disk (`LARAVEL_CLOUD_DISK_CONFIG`),
    /// or a private unmounted local disk.
    #[env("AGENTCHAT_BLOB_DISK")]
    pub blob_disk: Option<String>,

    /// Optional local directory override for self-hosted private encrypted blob storage.
    #[env("AGENTCHAT_BLOB_DIR")]
    pub blob_dir: Option<String>,
}

impl ServerSettings {
    /// Whether the blind encrypted attachment blob store is enabled.
    #[must_use]
    pub fn blobs_enabled(&self) -> bool {
        !matches!(
            self.blobs.trim().to_ascii_lowercase().as_str(),
            "off" | "false" | "0" | "disabled" | "no"
        )
    }
}
