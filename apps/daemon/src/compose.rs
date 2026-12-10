//! Wires the frozen WP-0 adapter factories into `DaemonParts` and runs the engine.

use std::path::Path;
use std::sync::Arc;

use agentchat_answering::{
    AnsweringConfig, ApiWorker, EmptyRepoReader, FsRepoReader, HttpModelClient, ModelEndpoint,
    ModelFlavor, TrackedFiles, default_answerers, default_scanner,
};
use agentchat_brand::Brand;
use agentchat_connector_api::{ConnectorEnv, ConnectorFactory};
use agentchat_connector_host::ConnectorHost;
use agentchat_crypto::DeviceSecret;
use agentchat_engine::{Daemon, DaemonConfig, DaemonParts, LocalIdentity, NamedSecret, RepoAccess};
use agentchat_platform_api::{DaemonPlatform, SecretStore};
use agentchat_ports::{AnswerError, Clock, Entropy, Link, SharedSessionRecord, WorkerRuntime};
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
/// Keychain entry holding the configured team server URL.
pub const SERVER_URL_KEY: &str = "agentchat/server-url";
/// Keychain entry holding the enrolled device bearer token.
pub const BEARER_TOKEN_KEY: &str = "agentchat/bearer-token";
/// Keychain entry holding an optional side-helper model profile (`key=value` or JSON).
pub const MODEL_PROFILE_KEY: &str = "agentchat/model-profile";
/// Placeholder URL used before a team server is configured so `agentchatd` boots locally.
pub const UNCONFIGURED_SERVER_URL: &str = "https://unconfigured.invalid";
/// Local database file in `data_dir` (PLAN.md §6.2).
pub const DB_FILE: &str = "agentchat.db";
/// Mirrors `agentchat_platform_portable::ENDPOINT_FILE`: where OS-agnostic clients look up the
/// endpoint this daemon listens on.
pub const ENDPOINT_FILE: &str = "daemon.endpoint";

/// Explicit allowlist of environment variable names whose exact values are fingerprinted by the
/// Outbound DLP Scanner (never calls `std::env::vars()`).
const ALLOWLISTED_SECRET_ENV_KEYS: &[&str] = &[
    "AGENTCHAT_MODEL_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENROUTER_API_KEY",
    "DEEPSEEK_API_KEY",
    "XAI_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "STRIPE_API_KEY",
    "STRIPE_SECRET_KEY",
    "SLACK_BOT_TOKEN",
    "SLACK_TOKEN",
    "DATABASE_URL",
    "REDIS_URL",
    "NPM_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "PYPI_API_TOKEN",
    "HF_TOKEN",
    "CLOUDFLARE_API_TOKEN",
    "VERCEL_TOKEN",
    "DIGITALOCEAN_ACCESS_TOKEN",
    "TWILIO_AUTH_TOKEN",
    "SENDGRID_API_KEY",
    "SENTRY_AUTH_TOKEN",
];

const MIN_SECRET_LEN: usize = 8;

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

/// All seven isolated external connectors (the Live MCP plane is built into `ConnectorHost`).
#[must_use]
pub fn connector_factories() -> Vec<Box<dyn ConnectorFactory>> {
    vec![
        agentchat_connector_herdr::factory(),
        agentchat_connector_paseo::factory(),
        agentchat_connector_t3code::factory(),
        agentchat_connector_claude_code::factory(),
        agentchat_connector_codex::factory(),
        agentchat_connector_opencode::factory(),
        agentchat_connector_acp::factory(),
    ]
}

fn is_loopback_http(raw: &str) -> bool {
    let Some(rest) = raw.trim().strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(after) = authority.strip_prefix('[') {
        after.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

/// Opens a session's jailed `FsRepoReader` + `.agentchat/policy.toml`, failing closed if the
/// policy file is a dangling symlink, unreadable, or malformed TOML.
pub fn open_session_repo(session: &SharedSessionRecord) -> Result<RepoAccess, AnswerError> {
    let Some(root) = session.repo_root.as_deref() else {
        return Ok(RepoAccess {
            reader: Arc::new(EmptyRepoReader),
            policy: None,
        });
    };
    let (reader, policy) =
        FsRepoReader::open_with_policy(root, &session.shared_paths, TrackedFiles::Git)?;
    Ok(RepoAccess { reader, policy })
}

/// Collects exact values of allowlisted environment secret keys for Outbound DLP fingerprinting.
#[must_use]
pub fn collect_local_secrets(extra: Vec<NamedSecret>) -> Vec<NamedSecret> {
    let mut out = extra;
    for key in ALLOWLISTED_SECRET_ENV_KEYS {
        if let Ok(val) = std::env::var(key)
            && val.len() >= MIN_SECRET_LEN
        {
            out.push(NamedSecret::new(format!("env:{key}"), val.into_bytes()));
        }
    }
    out
}

/// Parses a `key=value` or simple flat JSON model profile from `SecretStore`.
fn parse_model_profile(text: &str) -> Option<ModelEndpoint> {
    let mut flavor = ModelFlavor::OpenAiChatCompletions;
    let mut base_url: Option<String> = None;
    let mut model: Option<String> = None;
    let mut api_key: Option<String> = None;
    let mut timeout_ms: u64 = 30_000;

    let assign = |k: &str,
                  v: &str,
                  flavor: &mut ModelFlavor,
                  base_url: &mut Option<String>,
                  model: &mut Option<String>,
                  api_key: &mut Option<String>,
                  timeout_ms: &mut u64| {
        let val = v.trim();
        if val.is_empty() {
            return;
        }
        match k.trim().to_ascii_lowercase().as_str() {
            "flavor" | "provider" => {
                if val.eq_ignore_ascii_case("anthropic")
                    || val.eq_ignore_ascii_case("anthropic_messages")
                {
                    *flavor = ModelFlavor::AnthropicMessages;
                } else {
                    *flavor = ModelFlavor::OpenAiChatCompletions;
                }
            }
            "base_url" | "url" => *base_url = Some(val.to_string()),
            "model" | "model_name" => *model = Some(val.to_string()),
            "api_key" | "key" => *api_key = Some(val.to_string()),
            "timeout_ms" => {
                if let Ok(ms) = val.parse::<u64>() {
                    *timeout_ms = ms;
                }
            }
            _ => {}
        }
    };

    let trimmed = text.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        let obj =
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(trimmed).ok()?;
        for (k, v) in obj {
            match v {
                serde_json::Value::String(s) => assign(
                    &k,
                    &s,
                    &mut flavor,
                    &mut base_url,
                    &mut model,
                    &mut api_key,
                    &mut timeout_ms,
                ),
                serde_json::Value::Number(n) => {
                    let s = n.to_string();
                    assign(
                        &k,
                        &s,
                        &mut flavor,
                        &mut base_url,
                        &mut model,
                        &mut api_key,
                        &mut timeout_ms,
                    );
                }
                _ => {}
            }
        }
    } else {
        for line in trimmed.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                assign(
                    k,
                    v,
                    &mut flavor,
                    &mut base_url,
                    &mut model,
                    &mut api_key,
                    &mut timeout_ms,
                );
            }
        }
    }

    Some(ModelEndpoint {
        flavor,
        base_url: base_url?,
        model: model?,
        api_key,
        timeout_ms,
    })
}

/// Builds the configured model `WorkerRuntime` (OpenAI-compatible or Anthropic via env or
/// `SecretStore` profile), falling back cleanly to [`UnconfiguredRuntime`] when none is set.
pub async fn build_worker_runtime(
    secrets: &dyn SecretStore,
) -> (Arc<dyn WorkerRuntime>, Option<NamedSecret>) {
    let env_endpoint = || -> Option<ModelEndpoint> {
        let base_url = std::env::var("AGENTCHAT_MODEL_URL").ok()?;
        let model = std::env::var("AGENTCHAT_MODEL_NAME").ok()?;
        if base_url.trim().is_empty() || model.trim().is_empty() {
            return None;
        }
        let flavor = match std::env::var("AGENTCHAT_MODEL_FLAVOR")
            .ok()
            .as_deref()
            .map(str::trim)
        {
            Some(f)
                if f.eq_ignore_ascii_case("anthropic")
                    || f.eq_ignore_ascii_case("anthropic_messages") =>
            {
                ModelFlavor::AnthropicMessages
            }
            _ => ModelFlavor::OpenAiChatCompletions,
        };
        let api_key = std::env::var("AGENTCHAT_MODEL_API_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty());
        let timeout_ms = std::env::var("AGENTCHAT_MODEL_TIMEOUT_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(30_000);
        Some(ModelEndpoint {
            flavor,
            base_url: base_url.trim().to_string(),
            model: model.trim().to_string(),
            api_key,
            timeout_ms,
        })
    };

    let endpoint = match env_endpoint() {
        Some(ep) => Some(ep),
        None => secrets
            .get(MODEL_PROFILE_KEY)
            .await
            .ok()
            .flatten()
            .and_then(|raw| String::from_utf8(raw.to_vec()).ok())
            .and_then(|text| parse_model_profile(&text)),
    };

    let Some(endpoint) = endpoint else {
        return (Arc::new(UnconfiguredRuntime), None);
    };
    let secret = endpoint
        .api_key
        .as_ref()
        .filter(|k| k.len() >= MIN_SECRET_LEN)
        .map(|k| NamedSecret::new("model:api_key", k.as_bytes().to_vec()));
    match HttpModelClient::new(endpoint) {
        Ok(client) => (
            Arc::new(ApiWorker::new(Arc::new(client), default_scanner())),
            secret,
        ),
        Err(err) => {
            tracing::warn!(error = %err, "configured model runtime unavailable; falling back to UnconfiguredRuntime");
            (Arc::new(UnconfiguredRuntime), secret)
        }
    }
}

/// Composed daemon parts plus resolved configuration defaults (saved server URL, local secrets).
pub struct ComposedDaemon {
    pub parts: DaemonParts,
    pub direct_link: Option<Arc<IrohLink>>,
    pub configured_server_url: Option<String>,
    pub local_secrets: Vec<NamedSecret>,
}

/// Builds every daemon part from the selected platform, loading saved server URL, bearer token,
/// enrolled device id, jailed repo opener, DLP secrets, model runtime, and LAN allowlist.
///
/// # Errors
/// Secret store, database, or server client failures.
pub async fn compose(
    platform: DaemonPlatform,
    server_url: Option<String>,
    allow_insecure_http: bool,
) -> Result<ComposedDaemon, String> {
    let clock: Arc<dyn Clock> = Arc::new(OsClock);
    let entropy: Arc<dyn Entropy> = Arc::new(OsEntropy);
    let state_dir = platform.paths.state_dir();
    platform_select::ensure_private_dir(&state_dir)
        .map_err(|e| format!("create {}: {e}", state_dir.display()))?;
    let data_dir = platform.paths.data_dir();
    platform_select::ensure_private_dir(&data_dir)
        .map_err(|e| format!("create {}: {e}", data_dir.display()))?;

    let store_key =
        load_or_create_key(platform.secrets.as_ref(), STORE_KEY, entropy.as_ref()).await?;
    let device_secret = load_or_create_key(
        platform.secrets.as_ref(),
        DEVICE_SECRET_KEY,
        entropy.as_ref(),
    )
    .await?;
    let audit_key = agentchat_crypto::DeviceSecret::from_bytes(device_secret).derive_audit_key();
    let db_path = data_dir.join(DB_FILE);
    if !db_path.exists() {
        platform_select::write_private_file(&db_path, &[])
            .map_err(|e| format!("create {}: {e}", db_path.display()))?;
    }
    let store = SqliteStore::open_with_audit_key(&db_path, store_key, *audit_key)
        .map_err(|e| format!("open store: {e}"))?;
    platform_select::restrict_private_file(&db_path)
        .map_err(|e| format!("restrict {}: {e}", db_path.display()))?;

    // Load saved server URL, enrolled DeviceId, and bearer token from SecretStore.
    let saved_server_url = platform
        .secrets
        .get(SERVER_URL_KEY)
        .await
        .map_err(|e| format!("load {SERVER_URL_KEY}: {e}"))?
        .and_then(|raw| String::from_utf8(raw.to_vec()).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let configured_server_url = server_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(saved_server_url);

    let saved_device_id = LocalIdentity::load_enrolled_device(platform.secrets.as_ref())
        .await
        .map_err(|e| format!("load enrolled device: {e}"))?;
    let saved_bearer = platform
        .secrets
        .get(BEARER_TOKEN_KEY)
        .await
        .map_err(|e| format!("load {BEARER_TOKEN_KEY}: {e}"))?
        .and_then(|raw| String::from_utf8(raw.to_vec()).ok())
        .filter(|s| !s.is_empty());

    let mut extra_secrets = Vec::new();
    if let Some(tok) = &saved_bearer
        && tok.len() >= MIN_SECRET_LEN
    {
        extra_secrets.push(NamedSecret::new(
            "daemon:bearer_token",
            tok.as_bytes().to_vec(),
        ));
    }

    let base_url = configured_server_url
        .clone()
        .unwrap_or_else(|| UNCONFIGURED_SERVER_URL.to_string());
    let effective_insecure_http = allow_insecure_http || is_loopback_http(&base_url);
    let server = ServerClient::new(ServerClientConfig {
        base_url,
        device_id: saved_device_id.clone(),
        bearer_token: None,
        allow_insecure_http: effective_insecure_http,
    })
    .map_err(|e| format!("server client: {e}"))?;
    if let (Some(device), Some(token)) = (saved_device_id, saved_bearer) {
        server.set_credentials_str(device, token);
    }
    server.set_relay_prover(Arc::new(DeviceSecret::from_bytes(device_secret)));
    let relay = server.relay_link();

    let transport_key =
        load_or_create_key(platform.secrets.as_ref(), TRANSPORT_KEY, entropy.as_ref()).await?;
    let allowlist = PeerAllowlist::new();
    let direct_link: Option<Arc<IrohLink>> = match IrohLink::bind(transport_key, allowlist).await {
        Ok(link) => Some(Arc::new(link)),
        Err(e) => {
            tracing::warn!(error = %e, "office-LAN direct link unavailable; relay only");
            None
        }
    };
    let direct: Option<Arc<dyn Link>> =
        direct_link.as_ref().map(|l| Arc::clone(l) as Arc<dyn Link>);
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
    let (worker_runtime, model_secret) = build_worker_runtime(platform.secrets.as_ref()).await;
    if let Some(secret) = model_secret {
        extra_secrets.push(secret);
    }
    let answerers = default_answerers(
        AnsweringConfig::default(),
        worker_runtime,
        Arc::clone(&platform.sandbox),
    );
    let local_secrets = collect_local_secrets(extra_secrets);

    Ok(ComposedDaemon {
        parts: DaemonParts {
            platform,
            clock,
            entropy,
            store: Arc::new(store),
            link,
            directory: Arc::new(server),
            endpoints,
            answerers,
        },
        direct_link,
        configured_server_url,
        local_secrets,
    })
}

/// Picks a human-readable computer name for device enrollment (never `"Me"`).
#[must_use]
pub fn detect_device_name() -> String {
    if let Ok(raw) = std::env::var(Brand::CURRENT.env_var("DEVICE_NAME")) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(raw) = std::env::var(key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "This computer".to_string()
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
    let state_dir = platform.paths.state_dir();
    let socket_name = platform.paths.daemon_socket_name();
    let composed = compose(platform, server_url, allow_insecure_http).await?;
    record_endpoint(&state_dir, &socket_name)?;
    let cfg = DaemonConfig {
        brand,
        server_url: composed.configured_server_url,
        display_name: detect_device_name(),
        repo_opener: Some(Arc::new(open_session_repo)),
        write_private_file: Some(Arc::new(|path, contents| {
            platform_select::write_private_file(path, contents).map_err(|e| e.to_string())
        })),
        local_secrets: composed.local_secrets,
        ..DaemonConfig::default()
    };
    let direct_link = composed.direct_link;
    let res = Daemon::run(composed.parts, cfg, shutdown)
        .await
        .map_err(|e| e.to_string());
    if let Some(iroh) = direct_link {
        iroh.close().await;
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detected_device_name_is_non_empty_and_not_me() {
        let name = detect_device_name();
        assert!(!name.trim().is_empty());
        assert_ne!(name, "Me");
    }

    #[test]
    fn stored_keys_must_be_exactly_32_bytes() {
        assert_eq!(parse_stored_key("k", &[7; 32]).unwrap(), [7; 32]);
        assert!(parse_stored_key("k", &[7; 31]).is_err());
        assert!(parse_stored_key("k", &[]).is_err());
    }

    #[test]
    fn all_seven_connectors_are_wired_once() {
        let mut ids: Vec<String> = connector_factories()
            .iter()
            .map(|f| f.default_manifest().id)
            .collect();
        assert_eq!(ids.len(), 7);
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 7, "duplicate connector ids: {ids:?}");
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

    #[test]
    fn parse_model_profile_supports_kv_and_json() {
        let kv = parse_model_profile(
            "flavor=openai\nbase_url=http://127.0.0.1:11434\nmodel=qwen3\ntimeout_ms=15000\n",
        )
        .unwrap();
        assert_eq!(kv.flavor, ModelFlavor::OpenAiChatCompletions);
        assert_eq!(kv.base_url, "http://127.0.0.1:11434");
        assert_eq!(kv.model, "qwen3");
        assert_eq!(kv.timeout_ms, 15_000);
        assert!(kv.api_key.is_none());

        let js = parse_model_profile(
            r#"{"flavor":"anthropic","base_url":"https://api.anthropic.com","model":"claude-sonnet-4","api_key":"sk-ant-test-1234"}"#,
        )
        .unwrap();
        assert_eq!(js.flavor, ModelFlavor::AnthropicMessages);
        assert_eq!(js.model, "claude-sonnet-4");
        assert_eq!(js.api_key.as_deref(), Some("sk-ant-test-1234"));

        // Pretty-printed JSON with numeric timeout_ms and comma/colon inside api_key.
        let pretty = parse_model_profile(
            r#"{
                "flavor": "openai",
                "base_url": "https://openrouter.ai/api/v1",
                "model": "gpt-5",
                "api_key": "sk-or-v1,part2:colon",
                "timeout_ms": 45000
            }"#,
        )
        .unwrap();
        assert_eq!(pretty.flavor, ModelFlavor::OpenAiChatCompletions);
        assert_eq!(pretty.base_url, "https://openrouter.ai/api/v1");
        assert_eq!(pretty.model, "gpt-5");
        assert_eq!(pretty.api_key.as_deref(), Some("sk-or-v1,part2:colon"));
        assert_eq!(pretty.timeout_ms, 45_000);
    }

    #[test]
    fn is_loopback_http_rejects_prefix_bypasses() {
        assert!(is_loopback_http("http://localhost:8080"));
        assert!(is_loopback_http("http://127.0.0.1:8080"));
        assert!(is_loopback_http("http://[::1]:8080"));
        assert!(!is_loopback_http("http://localhost.evil.example"));
        assert!(!is_loopback_http("http://127.0.0.1.evil.example"));
        assert!(!is_loopback_http("https://localhost:8080"));
    }
}
