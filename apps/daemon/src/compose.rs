//! Wires the frozen WP-0 adapter factories into `DaemonParts` and runs the engine.

use std::path::Path;
use std::sync::Arc;

use agentchat_answering::{AnsweringConfig, default_answerers};
use agentchat_brand::Brand;
use agentchat_connector_api::{ConnectorEnv, ConnectorFactory};
use agentchat_connector_host::ConnectorHost;
use agentchat_crypto::DeviceSecret;
use agentchat_engine::{Daemon, DaemonConfig, DaemonParts};
use agentchat_platform_api::{DaemonPlatform, SecretStore};
use agentchat_ports::{Clock, Entropy, Link};
use agentchat_server_client::{ServerClient, ServerClientConfig};
use agentchat_store::SqliteStore;
use agentchat_transport::{HybridRouter, RouterConfig};
use agentchat_transport_iroh::{IrohLink, PeerAllowlist};
use tokio_util::sync::CancellationToken;

use crate::adapters::{OsClock, OsEntropy, ScrubbedSpawner, UnconfiguredRuntime};
use crate::platform_select;

/// Keychain entry holding the local database encryption key.
pub const STORE_KEY: &str = "store-key";
/// Keychain entry holding the LAN transport identity key.
pub const TRANSPORT_KEY: &str = "transport-key";
/// Keychain entry shared with `agentchat-engine::identity` holding the master device secret.
pub const DEVICE_SECRET_KEY: &str = "agentchat/device-secret";
/// Placeholder URL used before a team server is configured so `agentchatd` boots locally.
pub const UNCONFIGURED_SERVER_URL: &str = "https://unconfigured.invalid";
/// Local database file in `data_dir` (PLAN.md §6.2).
pub const DB_FILE: &str = "agentchat.db";
/// Mirrors `agentchat_platform_portable::ENDPOINT_FILE`: where OS-agnostic clients look up the
/// endpoint this daemon listens on.
pub const ENDPOINT_FILE: &str = "daemon.endpoint";

/// Reads a 32-byte key from the secret store, creating it from OS entropy on first run.
///
/// # Errors
/// The store is locked/unavailable or holds a malformed key (never silently replaced).
pub async fn load_or_create_key(
    secrets: &dyn SecretStore,
    name: &str,
    entropy: &dyn Entropy,
) -> Result<[u8; 32], String> {
    match secrets
        .get(name)
        .await
        .map_err(|e| format!("{name}: {e}"))?
    {
        Some(bytes) => parse_stored_key(name, &bytes),
        None => {
            let mut key = [0u8; 32];
            entropy.fill(&mut key);
            secrets
                .put(name, &key)
                .await
                .map_err(|e| format!("store {name}: {e}"))?;
            Ok(key)
        }
    }
}

/// Validates a stored key; a malformed key is an error, never silently replaced.
///
/// # Errors
/// The stored value is not exactly 32 bytes.
pub fn parse_stored_key(name: &str, bytes: &[u8]) -> Result<[u8; 32], String> {
    <[u8; 32]>::try_from(bytes)
        .map_err(|_| format!("{name} in the secret store is malformed; refusing to replace it"))
}

/// Records the listening endpoint for `agentchat` / `agentchat-mcp` (mode `0600` where supported).
///
/// # Errors
/// I/O failures.
pub fn record_endpoint(state_dir: &Path, endpoint: &str) -> Result<(), String> {
    platform_select::write_private_file(
        &state_dir.join(ENDPOINT_FILE),
        format!("{endpoint}\n").as_bytes(),
    )
    .map_err(|e| e.to_string())
}

/// All eight pilot connectors (each crate stays isolated; only the composition root sees them all).
#[must_use]
pub fn connector_factories() -> Vec<Box<dyn ConnectorFactory>> {
    vec![
        agentchat_connector_mcp_baseline::factory(),
        agentchat_connector_herdr::factory(),
        agentchat_connector_paseo::factory(),
        agentchat_connector_t3code::factory(),
        agentchat_connector_claude_code::factory(),
        agentchat_connector_codex::factory(),
        agentchat_connector_opencode::factory(),
        agentchat_connector_acp::factory(),
    ]
}

/// Builds every daemon part from the selected platform.
///
/// # Errors
/// Secret store, database, or server client failures.
pub async fn compose(
    platform: DaemonPlatform,
    server_url: Option<String>,
    allow_insecure_http: bool,
) -> Result<DaemonParts, String> {
    let clock: Arc<dyn Clock> = Arc::new(OsClock);
    let entropy: Arc<dyn Entropy> = Arc::new(OsEntropy);
    let state_dir = platform.paths.state_dir();
    std::fs::create_dir_all(&state_dir)
        .map_err(|e| format!("create {}: {e}", state_dir.display()))?;
    let data_dir = platform.paths.data_dir();
    std::fs::create_dir_all(&data_dir)
        .map_err(|e| format!("create {}: {e}", data_dir.display()))?;

    let store_key =
        load_or_create_key(platform.secrets.as_ref(), STORE_KEY, entropy.as_ref()).await?;
    let store = SqliteStore::open(&data_dir.join(DB_FILE), store_key)
        .map_err(|e| format!("open store: {e}"))?;

    let device_secret = load_or_create_key(
        platform.secrets.as_ref(),
        DEVICE_SECRET_KEY,
        entropy.as_ref(),
    )
    .await?;
    let base_url = server_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(UNCONFIGURED_SERVER_URL)
        .to_string();
    let server = ServerClient::new(ServerClientConfig {
        base_url,
        device_id: None,
        bearer_token: None,
        allow_insecure_http,
    })
    .map_err(|e| format!("server client: {e}"))?;
    server.set_relay_prover(Arc::new(DeviceSecret::from_bytes(device_secret)));
    let relay = server.relay_link();

    let transport_key =
        load_or_create_key(platform.secrets.as_ref(), TRANSPORT_KEY, entropy.as_ref()).await?;
    let direct: Option<Arc<dyn Link>> =
        match IrohLink::bind(transport_key, PeerAllowlist::new()).await {
            Ok(link) => Some(Arc::new(link)),
            Err(e) => {
                tracing::warn!(error = %e, "office-LAN direct link unavailable; relay only");
                None
            }
        };
    let link: Arc<dyn Link> = Arc::new(HybridRouter::new(
        direct,
        relay,
        RouterConfig::default(),
        Arc::clone(&clock),
    ));

    let env = ConnectorEnv {
        platform: platform.caps.clone(),
        processes: Arc::clone(&platform.processes),
        ipc: Arc::clone(&platform.ipc),
        spawner: Arc::new(ScrubbedSpawner),
        state_dir: state_dir.clone(),
    };
    // No compat-feed signing keys are trusted until a signed release pins them (Law L8).
    let endpoints = Arc::new(ConnectorHost::new(env, connector_factories(), Vec::new()));
    let answerers = default_answerers(
        AnsweringConfig::default(),
        Arc::new(UnconfiguredRuntime),
        Arc::clone(&platform.sandbox),
    );

    Ok(DaemonParts {
        platform,
        clock,
        entropy,
        store: Arc::new(store),
        link,
        directory: Arc::new(server),
        endpoints,
        answerers,
    })
}

/// Selects the platform, records the endpoint, composes the parts, and runs until shutdown.
///
/// # Errors
/// Any composition or engine failure, as a human-readable message.
pub async fn run(
    brand: Brand,
    server_url: Option<String>,
    allow_insecure_http: bool,
    shutdown: CancellationToken,
) -> Result<(), String> {
    let platform = platform_select::select_daemon_platform(&brand).map_err(|e| e.to_string())?;
    record_endpoint(
        &platform.paths.state_dir(),
        &platform.paths.daemon_socket_name(),
    )?;
    let cfg = DaemonConfig {
        brand,
        server_url: server_url.clone(),
        ..DaemonConfig::default()
    };
    let parts = compose(platform, server_url, allow_insecure_http).await?;
    Daemon::run(parts, cfg, shutdown)
        .await
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_keys_must_be_exactly_32_bytes() {
        assert_eq!(parse_stored_key("k", &[7; 32]).unwrap(), [7; 32]);
        assert!(parse_stored_key("k", &[7; 31]).is_err());
        assert!(parse_stored_key("k", &[]).is_err());
    }

    #[test]
    fn all_eight_connectors_are_wired_once() {
        let mut ids: Vec<String> = connector_factories()
            .iter()
            .map(|f| f.default_manifest().id)
            .collect();
        assert_eq!(ids.len(), 8);
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 8, "duplicate connector ids: {ids:?}");
    }

    #[test]
    fn endpoint_is_recorded_privately() {
        let dir = std::env::temp_dir().join(format!("agentchatd-endpoint-{}", std::process::id()));
        record_endpoint(&dir, "/run/user/1/agent-chat/daemon.sock").unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join(ENDPOINT_FILE)).unwrap(),
            "/run/user/1/agent-chat/daemon.sock\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
