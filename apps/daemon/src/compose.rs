//! Wires the frozen WP-0 adapter factories into `DaemonParts` and runs the engine.

use std::path::Path;
use std::sync::{Arc, RwLock};

use agentchat_answering::{
    AnsweringConfig, ApiWorker, EmptyRepoReader, FsRepoReader, HttpModelClient, ModelEndpoint,
    ModelFlavor, SharedScanner, TrackedFiles, collect_workspace_dotenv_secrets,
    default_answerers_with_shared_scanner, default_scanner,
};
use agentchat_brand::Brand;
use agentchat_connector_api::bots::{BOT_CONNECTOR_ID, BotRegistry};
use agentchat_connector_api::{ConnectorEnv, ConnectorFactory};
use agentchat_connector_host::ConnectorHost;
use agentchat_crypto::DeviceSecret;
use agentchat_engine::{
    Daemon, DaemonConfig, DaemonParts, LocalIdentity, NamedSecret, RepoAccess, rng::IdGen,
};
use agentchat_platform_api::{DaemonPlatform, RuntimeProfile, SecretStore};
use agentchat_ports::{
    AnswerError, AttachmentVault, BlobStore, Clock, Entropy, Link, SharedSessionRecord,
    WorkerRuntime,
};
use agentchat_server_client::{HttpBlobStore, ServerClient, ServerClientConfig};
use agentchat_store::{FsAttachmentVault, SqliteStore};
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
/// Keychain entry shared with `agentchat-engine::identity` holding this device's ids and
/// encryption keys.
pub const IDENTITY_KEY: &str = "agentchat/identity";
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
/// Single-instance lock file under `state_dir` preventing concurrent daemon startup races.
pub const LOCK_FILE: &str = "daemon.lock";
/// Mirrors `agentchat_engine::engine::SERVER_URL_FILE`: where offline CLI commands (such as
/// `agentchat update` while `agentchatd` is stopped) read the configured server URL (`0600`).
pub const SERVER_URL_FILE: &str = "server_url";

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

/// Shortest secret the outbound scanner fingerprints (`agentchat_scanner::MIN_SECRET_LEN`).
const MIN_SECRET_LEN: usize = 12;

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

/// Mirrors the configured server URL to `<state_dir>/server_url` (`0600`) so offline CLI commands
/// never fall back to public cloud when `agentchatd` is stopped.
///
/// # Errors
/// I/O failures.
pub fn record_server_url(state_dir: &Path, server_url: &str) -> Result<(), String> {
    let trimmed = server_url.trim();
    if trimmed.is_empty() || trimmed == UNCONFIGURED_SERVER_URL {
        return Ok(());
    }
    platform_select::write_private_file(
        &state_dir.join(SERVER_URL_FILE),
        format!("{trimmed}\n").as_bytes(),
    )
    .map_err(|e| e.to_string())
}

fn restrict_pre_migration_snapshot_files(data_dir: &Path) {
    let meta = data_dir.join(agentchat_store::SNAPSHOT_METADATA_FILE);
    if meta.is_file() {
        let _ = platform_select::restrict_private_file(&meta);
        if let Ok(raw) = std::fs::read_to_string(&meta)
            && let Ok(rec) = serde_json::from_str::<agentchat_store::PreMigrationSnapshotRecord>(
                raw.trim_start_matches('\u{feff}'),
            )
            && !rec.snapshot_file.contains(['/', '\\'])
            && !rec.snapshot_file.contains("..")
        {
            let snap = data_dir.join(&rec.snapshot_file);
            if snap.is_file() {
                let _ = platform_select::restrict_private_file(&snap);
            }
        }
    }
}

/// The isolated external connectors (the Live MCP plane is built into `ConnectorHost`). The bot
/// connector exists only inside a managed container; everywhere else it is not even registered.
#[must_use]
pub fn connector_factories_for(profile: RuntimeProfile) -> Vec<Box<dyn ConnectorFactory>> {
    let mut factories = vec![
        agentchat_connector_herdr::factory(),
        agentchat_connector_paseo::factory(),
        agentchat_connector_t3code::factory(),
        agentchat_connector_claude_code::factory(),
        agentchat_connector_codex::factory(),
        agentchat_connector_opencode::factory(),
        agentchat_connector_acp::factory(),
    ];
    if profile == RuntimeProfile::Grokbot {
        factories.push(agentchat_connector_grokbot::factory());
    }
    factories
}

/// Whether to skip the direct office-LAN link. A managed container has no inbound network, so the
/// link could only advertise addresses nobody can reach.
fn relay_only(profile: RuntimeProfile, requested: Option<&str>) -> bool {
    profile == RuntimeProfile::Grokbot
        || requested.is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
}

/// Creates the bot registry's directories owner-only, or tightens them. The registry itself is
/// OS-agnostic and would create them with the ambient umask.
fn prepare_bot_dirs(state_dir: &Path) -> Result<(), String> {
    let bots = state_dir.join(BOT_CONNECTOR_ID);
    for dir in [bots.join("webhooks"), bots] {
        platform_select::ensure_private_dir(&dir)
            .map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Every secret in the bots' webhook files, for outbound fingerprinting.
fn collect_webhook_secrets(registry: &BotRegistry) -> Vec<NamedSecret> {
    let mut out = Vec::new();
    for bot in registry.list().unwrap_or_default() {
        let Ok(Some(hook)) = registry.webhook(&bot) else {
            continue;
        };
        let values = [
            ("url", Some(hook.url)),
            ("bearer", hook.bearer),
            ("hmac", hook.hmac_secret),
        ];
        for (what, value) in values {
            if let Some(value) = value.filter(|v| v.len() >= MIN_SECRET_LEN) {
                out.push(NamedSecret::new(
                    format!("webhook:{bot}:{what}"),
                    value.into_bytes(),
                ));
            }
        }
    }
    out
}

/// Refuses to start over an existing database whose key is gone. A new key could never open that
/// database, and in a managed container a new device identity would silently replace the one
/// teammates verified.
async fn refuse_orphaned_database(
    secrets: &dyn SecretStore,
    db_path: &Path,
    profile: RuntimeProfile,
) -> Result<(), String> {
    // Startup creates the empty file before SQLite writes to it.
    if !std::fs::metadata(db_path).is_ok_and(|m| m.len() > 0) {
        return Ok(());
    }
    let required: &[&str] = match profile {
        RuntimeProfile::Standard => &[STORE_KEY],
        RuntimeProfile::Grokbot => &[STORE_KEY, DEVICE_SECRET_KEY, IDENTITY_KEY],
    };
    for key in required {
        let stored = secrets.get(key).await.map_err(|e| format!("{key}: {e}"))?;
        if stored.is_none() {
            return Err(format!(
                "{} exists but its key `{key}` is missing from the secret store; restore the key, or move the database away to start over",
                db_path.display()
            ));
        }
    }
    Ok(())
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
    shared_scanner: SharedScanner,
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
            Arc::new(ApiWorker::with_shared_scanner(
                Arc::new(client),
                shared_scanner,
            )),
            secret,
        ),
        Err(err) => {
            tracing::warn!(error = %err, "configured model runtime unavailable; falling back to UnconfiguredRuntime");
            (Arc::new(UnconfiguredRuntime), secret)
        }
    }
}

/// Normalizes a server URL to `(scheme, host, effective_port, trimmed_path)` so credentials
/// enrolled against one server origin are never silently replayed against a different `--server`
/// override.
fn normalize_server_identity(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme, rest) = trimmed.split_once("://")?;
    let scheme_lc = scheme.to_ascii_lowercase();
    if scheme_lc != "http" && scheme_lc != "https" {
        return None;
    }
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
        None => (rest, String::new()),
    };
    let authority_lc = authority.to_ascii_lowercase();
    let normalized_authority = match scheme_lc.as_str() {
        "https" => authority_lc
            .strip_suffix(":443")
            .unwrap_or(&authority_lc)
            .to_string(),
        "http" => authority_lc
            .strip_suffix(":80")
            .unwrap_or(&authority_lc)
            .to_string(),
        _ => authority_lc,
    };
    Some(format!("{scheme_lc}://{normalized_authority}{path}"))
}

fn acquire_instance_lock(state_dir: &Path) -> Result<std::fs::File, String> {
    platform_select::ensure_private_dir(state_dir)
        .map_err(|e| format!("create {}: {e}", state_dir.display()))?;
    let lock_path = state_dir.join(LOCK_FILE);
    if let Ok(meta) = std::fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing symlinked or non-regular lock file {}",
            lock_path.display()
        ));
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("open {}: {e}", lock_path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(format!(
            "another agentchatd instance is already running for {}",
            state_dir.display()
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(format!("lock {}: {e}", lock_path.display())),
    }
}

/// Composed daemon parts plus resolved configuration defaults (saved server URL, local secrets).
pub struct ComposedDaemon {
    pub parts: DaemonParts,
    pub direct_link: Option<Arc<IrohLink>>,
    pub configured_server_url: Option<String>,
    pub local_secrets: Vec<NamedSecret>,
    pub shared_scanner: SharedScanner,
    _instance_lock: std::fs::File,
}

fn open_daemon_store(
    db_path: &Path,
    store_key: [u8; 32],
    audit_key: [u8; 32],
) -> Result<SqliteStore, String> {
    platform_select::create_private_file_if_missing(db_path)
        .map_err(|e| format!("create {}: {e}", db_path.display()))?;
    if let Some(preserved) = SqliteStore::restore_pre_migration_snapshot_if_newer(
        db_path,
        agentchat_store::SCHEMA_VERSION,
    )
    .map_err(|e| format!("restore pre-migration store snapshot: {e}"))?
    {
        tracing::warn!(
            preserved = %preserved.display(),
            "restored pre-migration SQLite snapshot after downgrade to older schema version"
        );
    }
    let store = SqliteStore::open_for_release(
        db_path,
        store_key,
        audit_key,
        agentchat_brand::RELEASE_VERSION,
    )
    .map_err(|e| format!("open store: {e}"))?;
    platform_select::restrict_private_file(db_path)
        .map_err(|e| format!("restrict {}: {e}", db_path.display()))?;
    Ok(store)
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
    let instance_lock = acquire_instance_lock(&state_dir)?;
    let data_dir = platform.paths.data_dir();
    platform_select::ensure_private_dir(&data_dir)
        .map_err(|e| format!("create {}: {e}", data_dir.display()))?;

    let profile = platform.caps.runtime_profile;
    if profile == RuntimeProfile::Grokbot {
        prepare_bot_dirs(&data_dir)?;
        if let Err(e) = BotRegistry::for_grokbot(&data_dir, &state_dir).ensure_migrated() {
            tracing::warn!(error = %e, "could not migrate legacy grokbot registry into data_dir");
        }
    }
    let db_path = data_dir.join(DB_FILE);
    refuse_orphaned_database(platform.secrets.as_ref(), &db_path, profile).await?;
    let store_key =
        load_or_create_key(platform.secrets.as_ref(), STORE_KEY, entropy.as_ref()).await?;
    let device_secret = load_or_create_key(
        platform.secrets.as_ref(),
        DEVICE_SECRET_KEY,
        entropy.as_ref(),
    )
    .await?;
    if profile == RuntimeProfile::Grokbot {
        // Store the identity before the database, or a first start that fails between the two
        // would look like a database whose identity was lost.
        let ids = IdGen::new(Arc::clone(&clock), Arc::clone(&entropy));
        LocalIdentity::load_or_create(
            platform.secrets.as_ref(),
            &ids,
            &detect_device_name(profile),
        )
        .await
        .map_err(|e| format!("load identity: {e}"))?;
    }
    let audit_key = agentchat_crypto::DeviceSecret::from_bytes(device_secret).derive_audit_key();
    let store = open_daemon_store(&db_path, store_key, *audit_key)?;
    restrict_pre_migration_snapshot_files(&data_dir);

    // Load saved server URL, enrolled DeviceId, and bearer token from SecretStore.
    let saved_server_url = platform
        .secrets
        .get(SERVER_URL_KEY)
        .await
        .map_err(|e| format!("load {SERVER_URL_KEY}: {e}"))?
        .and_then(|raw| String::from_utf8(raw.to_vec()).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let explicit_server_url = server_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let has_explicit_server = explicit_server_url.is_some();
    let server_origin_changed = match (&explicit_server_url, &saved_server_url) {
        (Some(explicit), Some(saved)) => {
            normalize_server_identity(explicit) != normalize_server_identity(saved)
        }
        (Some(_), None) => true,
        (None, _) => false,
    };
    let configured_server_url = explicit_server_url.or(saved_server_url);

    let saved_device_id = LocalIdentity::load_enrolled_device_for_server(
        platform.secrets.as_ref(),
        configured_server_url.as_deref(),
    )
    .await
    .map_err(|e| format!("load enrolled device: {e}"))?;
    let is_signed_out = platform
        .secrets
        .get("agentchat/signed-out")
        .await
        .ok()
        .flatten()
        .is_some();
    // Only mirror `state_dir/server_url` when not signed out (or explicitly passed `--server`),
    // so `sign_out` removal of the mirror survives daemon restarts (`astra-34`).
    if (saved_device_id.is_some() || has_explicit_server || !is_signed_out)
        && let Some(ref url) = configured_server_url
    {
        record_server_url(&state_dir, url)?;
    } else if is_signed_out && !has_explicit_server {
        let _ = std::fs::remove_file(state_dir.join(SERVER_URL_FILE));
    }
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
    let attach_device_id = if server_origin_changed {
        tracing::warn!(
            "explicit --server differs from saved server URL; detaching saved credentials to avoid cross-origin replay"
        );
        None
    } else {
        saved_device_id.clone()
    };
    let server = ServerClient::new(ServerClientConfig {
        base_url,
        device_id: attach_device_id.clone(),
        bearer_token: None,
        allow_insecure_http: effective_insecure_http,
    })
    .map_err(|e| format!("server client: {e}"))?;
    if !server_origin_changed && let (Some(device), Some(token)) = (saved_device_id, saved_bearer) {
        server.set_credentials_str(device, token);
    }
    server.set_relay_prover(Arc::new(DeviceSecret::from_bytes(device_secret)));
    let relay = server.relay_link();

    let relay_only_request = std::env::var(Brand::CURRENT.env_var("RELAY_ONLY")).ok();
    let direct_link: Option<Arc<IrohLink>> = if relay_only(profile, relay_only_request.as_deref()) {
        None
    } else {
        let transport_key =
            load_or_create_key(platform.secrets.as_ref(), TRANSPORT_KEY, entropy.as_ref()).await?;
        match IrohLink::bind(transport_key, PeerAllowlist::new()).await {
            Ok(link) => Some(Arc::new(link)),
            Err(e) => {
                tracing::warn!(error = %e, "office-LAN direct link unavailable; relay only");
                None
            }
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
        data_dir: data_dir.clone(),
    };
    // No compat-feed signing keys are trusted until a signed release pins them (Law L8).
    let endpoints = Arc::new(ConnectorHost::new(
        env,
        connector_factories_for(profile),
        Vec::new(),
    ));
    let shared_scanner: SharedScanner = Arc::new(RwLock::new(default_scanner()));
    let (worker_runtime, model_secret) =
        build_worker_runtime(platform.secrets.as_ref(), Arc::clone(&shared_scanner)).await;
    if let Some(secret) = model_secret {
        extra_secrets.push(secret);
    }
    let answerers = default_answerers_with_shared_scanner(
        AnsweringConfig::default(),
        worker_runtime,
        Arc::clone(&platform.sandbox),
        Arc::clone(&shared_scanner),
    );
    let local_secrets = collect_local_secrets(extra_secrets);

    let blobs: Arc<dyn BlobStore> = Arc::new(HttpBlobStore::new(server.clone()));
    let vault: Arc<dyn AttachmentVault> = Arc::new(FsAttachmentVault::new(
        data_dir.clone(),
        Arc::clone(&platform.fs),
        Arc::clone(&platform.files),
    ));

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
            blobs,
            vault,
        },
        direct_link,
        configured_server_url,
        local_secrets,
        shared_scanner,
        _instance_lock: instance_lock,
    })
}

/// Picks a human-readable computer name for device enrollment (never `"Me"`).
#[must_use]
pub fn detect_device_name(profile: RuntimeProfile) -> String {
    if let Ok(raw) = std::env::var(Brand::CURRENT.env_var("DEVICE_NAME")) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if profile == RuntimeProfile::Grokbot {
        // A container's host name is a random id that would tell teammates nothing.
        return "Grokbot".to_string();
    }
    if let Some(name) = platform_select::os_hostname() {
        return name;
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
    let data_dir = platform.paths.data_dir();
    let socket_name = platform.paths.daemon_socket_name();
    let profile = platform.caps.runtime_profile;
    let composed = compose(platform, server_url, allow_insecure_http).await?;
    record_endpoint(&state_dir, &socket_name)?;
    let cfg = DaemonConfig {
        brand,
        server_url: composed.configured_server_url,
        display_name: detect_device_name(profile),
        repo_opener: Some(Arc::new(open_session_repo)),
        write_private_file: Some(Arc::new(|path, contents| {
            platform_select::write_private_file(path, contents).map_err(|e| e.to_string())
        })),
        local_secrets: composed.local_secrets,
        shared_scanner: Some(composed.shared_scanner),
        workspace_secret_collector: Some(Arc::new(|root| {
            collect_workspace_dotenv_secrets(root)
                .into_iter()
                .map(|(label, value)| NamedSecret::new(label, value))
                .collect()
        })),
        host_secret_collector: (profile == RuntimeProfile::Grokbot).then(|| {
            let registry = BotRegistry::for_grokbot(&data_dir, &state_dir);
            Arc::new(move || collect_webhook_secrets(&registry))
                as agentchat_engine::HostSecretCollector
        }),
        ..DaemonConfig::default()
    };
    let direct_link = composed.direct_link;
    let _instance_lock = composed._instance_lock;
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
        let name = detect_device_name(RuntimeProfile::Standard);
        assert!(!name.trim().is_empty());
        assert_ne!(name, "Me");
        assert_ne!(name, "Grokbot");
        assert_eq!(detect_device_name(RuntimeProfile::Grokbot), "Grokbot");
    }

    #[test]
    fn stored_keys_must_be_exactly_32_bytes() {
        assert_eq!(parse_stored_key("k", &[7; 32]).unwrap(), [7; 32]);
        assert!(parse_stored_key("k", &[7; 31]).is_err());
        assert!(parse_stored_key("k", &[]).is_err());
    }

    #[test]
    fn connectors_are_wired_once_and_bots_only_in_a_managed_container() {
        let ids = |profile| {
            let mut ids: Vec<String> = connector_factories_for(profile)
                .iter()
                .map(|f| f.default_manifest().id)
                .collect();
            let wired = ids.len();
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), wired, "duplicate connector ids: {ids:?}");
            ids
        };
        let standard = ids(RuntimeProfile::Standard);
        assert_eq!(standard.len(), 7);
        assert!(!standard.iter().any(|id| id.contains("grok")));
        let managed = ids(RuntimeProfile::Grokbot);
        assert_eq!(managed.len(), 8);
        assert!(managed.iter().any(|id| id == "grokbot"));
    }

    #[test]
    fn direct_link_is_skipped_in_a_managed_container_or_on_request() {
        assert!(relay_only(RuntimeProfile::Grokbot, None));
        assert!(relay_only(RuntimeProfile::Standard, Some("1")));
        assert!(!relay_only(RuntimeProfile::Standard, None));
        assert!(!relay_only(RuntimeProfile::Standard, Some("0")));
    }

    #[cfg(unix)]
    #[test]
    fn bot_directories_are_created_and_kept_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!("agentchatd-botdirs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bots = root.join("grokbot");
        for _ in 0..2 {
            prepare_bot_dirs(&root).unwrap();
            for dir in [&bots, &bots.join("webhooks")] {
                let mode = std::fs::metadata(dir).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o700, "{}", dir.display());
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn webhook_secrets_are_collected_for_every_bot() {
        let dir = std::env::temp_dir().join(format!("agentchatd-hooks-{}", std::process::id()));
        let registry = BotRegistry::new(&dir);
        registry.add("it-bot").unwrap();
        registry.add("quiet").unwrap();
        registry
            .set_webhook(
                "it-bot",
                &agentchat_connector_api::bots::BotWebhook {
                    url: "https://hooks.example.com/t/abc".into(),
                    bearer: Some("bearer-value-1".into()),
                    hmac_secret: Some("hmac-value-1".into()),
                },
            )
            .unwrap();
        let labels: Vec<String> = collect_webhook_secrets(&registry)
            .into_iter()
            .map(|s| s.label)
            .collect();
        assert_eq!(
            labels,
            [
                "webhook:it-bot:url",
                "webhook:it-bot:bearer",
                "webhook:it-bot:hmac"
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_database_without_its_key_is_never_given_a_new_identity() {
        use RuntimeProfile::{Grokbot, Standard};
        let root = std::env::temp_dir().join(format!("agentchatd-orphan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let db = root.join(DB_FILE);
        let secrets = agentchat_testkit::FakeSecretStore::default();

        // First start: no database, or the empty file startup leaves before SQLite writes.
        refuse_orphaned_database(&secrets, &db, Grokbot)
            .await
            .unwrap();
        std::fs::write(&db, b"").unwrap();
        refuse_orphaned_database(&secrets, &db, Grokbot)
            .await
            .unwrap();

        std::fs::write(&db, b"SQLite format 3").unwrap();
        for profile in [Standard, Grokbot] {
            let err = refuse_orphaned_database(&secrets, &db, profile)
                .await
                .unwrap_err();
            assert!(err.contains(STORE_KEY), "{err}");
        }
        secrets.put(STORE_KEY, &[1; 32]).await.unwrap();
        refuse_orphaned_database(&secrets, &db, Standard)
            .await
            .unwrap();
        let err = refuse_orphaned_database(&secrets, &db, Grokbot)
            .await
            .unwrap_err();
        assert!(err.contains(DEVICE_SECRET_KEY), "{err}");
        secrets.put(DEVICE_SECRET_KEY, &[2; 32]).await.unwrap();
        let err = refuse_orphaned_database(&secrets, &db, Grokbot)
            .await
            .unwrap_err();
        assert!(err.contains(IDENTITY_KEY), "{err}");
        secrets.put(IDENTITY_KEY, b"{}").await.unwrap();
        refuse_orphaned_database(&secrets, &db, Grokbot)
            .await
            .unwrap();
        assert!(secrets.get(TRANSPORT_KEY).await.unwrap().is_none());
        let _ = std::fs::remove_dir_all(&root);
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
    fn instance_lock_prevents_competing_daemon_from_mutating_state() {
        let dir =
            std::env::temp_dir().join(format!("agentchatd-instance-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lock1 = acquire_instance_lock(&dir).expect("first daemon acquires lock");
        let err = acquire_instance_lock(&dir).expect_err("second daemon must be refused");
        assert!(err.contains("already running"), "{err}");
        drop(lock1);
        let _lock2 = acquire_instance_lock(&dir).expect("lock released cleanly");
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

    #[test]
    fn normalize_server_identity_and_instance_lock_prevent_cross_origin_and_double_start() {
        assert_eq!(
            normalize_server_identity("HTTPS://Chat.Example.COM:443/"),
            normalize_server_identity("https://chat.example.com")
        );
        assert_ne!(
            normalize_server_identity("https://chat.example.com"),
            normalize_server_identity("https://attacker.example.com")
        );
        let dir = std::env::temp_dir().join(format!("agentchatd-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let lock1 = acquire_instance_lock(&dir).unwrap();
        let err = acquire_instance_lock(&dir).unwrap_err();
        assert!(err.contains("already running"), "{err}");
        drop(lock1);
        let _lock2 = acquire_instance_lock(&dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn t11_open_daemon_store_aborts_on_restore_error_instead_of_opening_empty_db() {
        let dir =
            std::env::temp_dir().join(format!("agentchatd-restore-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join(DB_FILE);
        // Create a valid DB first, then write corrupt `store.snapshot.json` metadata.
        {
            let _ = SqliteStore::open(&db_path, [7u8; 32]).unwrap();
        }
        let orig_bytes = std::fs::read(&db_path).unwrap();
        std::fs::write(dir.join("store.snapshot.json"), b"{not-valid-json").unwrap();

        let err = match open_daemon_store(&db_path, [7u8; 32], [8u8; 32]) {
            Ok(_) => panic!("corrupt snapshot metadata must abort daemon startup"),
            Err(err) => err,
        };
        assert!(
            err.contains("restore pre-migration store snapshot"),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read(&db_path).unwrap(),
            orig_bytes,
            "original DB must remain untouched on restore error"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Live-on-metal standalone Codex verification driven by an external isolated PTY harness
    /// (`AGENTCHAT_LIVE_CODEX_CWD`, `AGENTCHAT_LIVE_CODEX_EXPECT=delivered|queued|refused`).
    /// Exercises the REAL production `DaemonPlatform`, `SqliteStore`, `ConnectorHost`,
    /// `CodexConnector`, and `Engine::handle_incoming` E2EE + PolicyGuard + Law L6 Doorbell path.
    #[tokio::test]
    #[ignore = "live standalone Codex E2E verification (set AGENTCHAT_LIVE_CODEX_CWD)"]
    async fn live_standalone_codex_discover_and_ring() {
        use std::collections::BTreeMap;

        use agentchat_crypto::{DeviceKeys, seal_at_rest, seal_envelope};
        use agentchat_engine::engine::StoredOutboundTicket;
        use agentchat_engine::pipeline::inbound::InboundOutcome;
        use agentchat_engine::rng::{IdGen, SeedRng};
        use agentchat_engine::{DaemonConfig, DaemonParts, Engine, LocalIdentity};
        use agentchat_ports::{
            AckToken, Endpoints as _, Incoming, LinkKind, PinnedPeerDevice, Store as _,
        };
        use agentchat_protocol::{
            AnsweredBy, BodyKind, CipherSuite, DeviceAddr, DeviceId, EnvelopeBody, EnvelopeHeader,
            EnvelopeId, GrantId, Intent, KemKeyId, PROTOCOL_VERSION, ParticipantId, Provenance,
            Reply, TaskId, TaskState, Timestamp, TrustLevel,
        };

        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .try_init();

        let target_cwd = std::path::PathBuf::from(
            std::env::var("AGENTCHAT_LIVE_CODEX_CWD")
                .expect("set AGENTCHAT_LIVE_CODEX_CWD to the live Codex workspace path"),
        );
        let expect_mode = std::env::var("AGENTCHAT_LIVE_CODEX_EXPECT")
            .unwrap_or_else(|_| "delivered".to_string());
        let expected_thread = std::env::var("AGENTCHAT_LIVE_CODEX_THREAD").ok();

        let platform = platform_select::select_daemon_platform(&Brand::CURRENT).unwrap();
        let state_dir = platform.paths.state_dir();
        let data_dir = platform.paths.data_dir();
        let env = ConnectorEnv {
            platform: platform.caps.clone(),
            processes: Arc::clone(&platform.processes),
            ipc: Arc::clone(&platform.ipc),
            spawner: Arc::new(ScrubbedSpawner),
            state_dir,
            data_dir: data_dir.clone(),
        };
        let host = Arc::new(ConnectorHost::new(
            env,
            connector_factories_for(RuntimeProfile::Standard),
            Vec::new(),
        ));

        let listed = host.list().await;
        let canon_target = std::fs::canonicalize(&target_cwd).unwrap_or(target_cwd);
        let ep = listed
            .iter()
            .find(|e| {
                e.connector_id == "codex"
                    && e.cwd.as_deref().is_some_and(|c| {
                        std::fs::canonicalize(c).unwrap_or_else(|_| c.to_path_buf()) == canon_target
                    })
                    && expected_thread
                        .as_deref()
                        .is_none_or(|tid| e.id.0.contains(tid))
            })
            .unwrap_or_else(|| {
                panic!("expected live codex endpoint in {canon_target:?}, got: {listed:?}")
            });
        println!(
            "DISCOVERED_ENDPOINT id={} connector={} wakes_by_itself={} runs_in={}",
            ep.id.0, ep.connector_id, ep.wakes_by_itself, ep.runs_in
        );
        assert!(
            ep.id.0.starts_with("ep_codex_") && ep.runs_in == "Codex",
            "must discover standalone Codex (not Herdr/Paseo): {ep:?}"
        );

        let clock: Arc<dyn Clock> = Arc::new(OsClock);
        let entropy: Arc<dyn Entropy> = Arc::new(OsEntropy);
        let store_key = [42u8; 32];
        std::fs::create_dir_all(&data_dir).unwrap();
        let db_path = data_dir.join(format!("live-verify-{}.db", std::process::id()));
        let store = Arc::new(SqliteStore::open(&db_path, store_key).unwrap());
        let ids = IdGen::new(Arc::clone(&clock), Arc::clone(&entropy));
        let identity =
            LocalIdentity::load_or_create(platform.secrets.as_ref(), &ids, "LiveVerifyBob")
                .await
                .unwrap();
        let view_key = *identity.view_key;
        let bob_addr = identity.me();
        let bob_pub = identity.public_keys();

        // Loopback refused port fails fast (<1 ms) with zero external traffic or DNS.
        let server = Arc::new(
            ServerClient::new(ServerClientConfig {
                base_url: "http://127.0.0.1:1".to_string(),
                device_id: None,
                bearer_token: None,
                allow_insecure_http: true,
            })
            .unwrap(),
        );
        let link = server.relay_link();
        let blobs = server.blob_store();
        let vault: Arc<dyn AttachmentVault> = Arc::new(FsAttachmentVault::new(
            data_dir.clone(),
            Arc::clone(&platform.fs),
            Arc::clone(&platform.files),
        ));
        let secrets_handle = Arc::clone(&platform.secrets);
        let engine = Engine::new(
            DaemonParts {
                platform,
                clock: Arc::clone(&clock),
                entropy,
                store: Arc::clone(&store) as Arc<dyn agentchat_ports::Store>,
                link,
                directory: server,
                endpoints: Arc::clone(&host) as Arc<dyn agentchat_ports::Endpoints>,
                answerers: Vec::new(),
                blobs,
                vault,
            },
            DaemonConfig::default(),
            identity,
        );

        // Pin Alice and seed one open outbound ticket addressed to the live Codex endpoint so
        // `Engine::handle_incoming` runs the full E2EE -> PolicyGuard -> Law L6 Doorbell ->
        // `ConnectorHost::ring` -> `CodexConnector::ring` production path.
        let now = clock.now();
        let ulid_a = "01HZX3F5K8Q4W9M2N6P7R8S9T0";
        let mut rng_a = SeedRng::new([7; 32]);
        let alice_keys = DeviceKeys::from_secret(
            &DeviceSecret::from_bytes([7; 32]),
            KemKeyId::parse(&format!("kem_{ulid_a}")).unwrap(),
            Timestamp(now.0.saturating_add(86_400_000)),
            &mut rng_a,
        );
        let alice_addr = DeviceAddr {
            participant: ParticipantId::parse(&format!("pt_{ulid_a}")).unwrap(),
            device: DeviceId::parse(&format!("dv_{ulid_a}")).unwrap(),
        };
        store
            .put_pinned_device(&PinnedPeerDevice {
                addr: alice_addr.clone(),
                keys: alice_keys.public_keys(),
                trust: TrustLevel::VerifiedByLink,
                display_name: "Alice".to_string(),
                revoked: false,
            })
            .await
            .unwrap();

        let task = ids.task();
        let thread = ids.thread();
        let grant = GrantId::parse(&format!("gr_{ulid_a}")).unwrap();
        store
            .task_set(&task, TaskState::Working, None, None)
            .await
            .unwrap();
        let mut outbound: BTreeMap<TaskId, StoredOutboundTicket> = BTreeMap::new();
        outbound.insert(
            task.clone(),
            StoredOutboundTicket {
                thread: thread.clone(),
                peer: alice_addr.clone(),
                grant: grant.clone(),
                session: None,
                endpoint: Some(ep.id.clone()),
                intent: Intent::Ask,
                created_at: now,
                room: Default::default(),
                reply_from: None,
            },
        );
        let pt = serde_json::to_vec(&outbound).unwrap();
        let mut rng_rest = SeedRng::new([11; 32]);
        let (ct, nonce) = seal_at_rest(
            &view_key,
            b"agentchat/v1/outbound-tickets",
            &pt,
            &mut rng_rest,
        )
        .unwrap();
        let mut blob = Vec::with_capacity(nonce.len() + ct.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        secrets_handle
            .put("agentchat/outbound-tickets", &blob)
            .await
            .unwrap();
        engine.reconcile_on_start().await;

        let env_id = EnvelopeId::parse(&format!("env_{ulid_a}")).unwrap();
        let header = EnvelopeHeader {
            v: PROTOCOL_VERSION,
            id: env_id.clone(),
            from: alice_addr,
            to: bob_addr,
            to_kem_key: bob_pub.kem_key_id.clone(),
            grant,
            sent_at: now,
            ttl_s: 600,
            suite: CipherSuite::X25519ChaCha20,
        };
        let body = EnvelopeBody {
            thread,
            task: task.clone(),
            seq: 1,
            hops: 0,
            target: None,
            binding_generation: 1,
            kind: BodyKind::Reply(Reply {
                text: "SECRET_PEER_PAYLOAD_MUST_NOT_LEAK_INTO_DOORBELL".to_string(),
                refs: Vec::new(),
                provenance: Provenance {
                    answered_by: AnsweredBy::SharedContext,
                    mode: None,
                    as_of: now,
                    needs_owner: false,
                    redactions: 0,
                    binding_generation: 1,
                    sources: Vec::new(),
                },
                author: None,
                attachments: Vec::new(),
            }),
        };
        let mut rng_seal = SeedRng::new([99; 32]);
        let sealed = seal_envelope(
            &header,
            &serde_json::to_vec(&body).unwrap(),
            &alice_keys,
            &bob_pub,
            &mut rng_seal,
        )
        .unwrap();

        match expect_mode.as_str() {
            "refused" => {
                assert!(
                    !ep.wakes_by_itself,
                    "detached codex thread must suppress wake: {ep:?}"
                );
                let graph_ep = host.endpoint(&ep.id).unwrap();
                assert!(
                    graph_ep.ladder.is_empty(),
                    "detached codex thread must have empty wake ladder: {graph_ep:?}"
                );
                let wake = format!("{:?}", engine.endpoint_wake_path(Some(&ep.id)).await);
                assert_eq!(wake, "NextTurn");
                let outcome = engine
                    .handle_incoming(Incoming {
                        envelope: sealed,
                        ack: AckToken {
                            link: LinkKind::Direct,
                            cursor: 1,
                            envelope_id: env_id,
                        },
                        received_via: LinkKind::Direct,
                    })
                    .await;
                assert_eq!(outcome, InboundOutcome::Processed);
                assert_eq!(engine.ticket(&task).unwrap().state, TaskState::Completed);
                println!("DETACHED_VERIFIED_SUPPRESSED=true wake_path={wake}");
            }
            "queued" => {
                assert!(
                    ep.wakes_by_itself,
                    "expected wakeable standalone codex: {ep:?}"
                );
                assert!(
                    ep.id.0.contains("queue-"),
                    "expected codex-queue-cli endpoint id, got: {}",
                    ep.id.0
                );
                let wake = format!("{:?}", engine.endpoint_wake_path(Some(&ep.id)).await);
                assert_eq!(wake, "Native");
                let outcome = engine
                    .handle_incoming(Incoming {
                        envelope: sealed,
                        ack: AckToken {
                            link: LinkKind::Direct,
                            cursor: 1,
                            envelope_id: env_id,
                        },
                        received_via: LinkKind::Direct,
                    })
                    .await;
                assert_eq!(outcome, InboundOutcome::Processed);
                assert_eq!(engine.ticket(&task).unwrap().state, TaskState::Completed);
                assert!(
                    store.incomplete_ring_attempts().await.unwrap().is_empty(),
                    "ring attempt must finish cleanly"
                );
                println!("RING_QUEUED_OK=true wake_path={wake}");
            }
            _ => {
                assert!(ep.wakes_by_itself, "expected wakeable daemon codex: {ep:?}");
                assert!(
                    !ep.id.0.contains("queue-") && !ep.id.0.contains("pid-"),
                    "expected daemon thread endpoint id, got: {}",
                    ep.id.0
                );
                let wake = format!("{:?}", engine.endpoint_wake_path(Some(&ep.id)).await);
                assert_eq!(wake, "Native");
                let outcome = engine
                    .handle_incoming(Incoming {
                        envelope: sealed,
                        ack: AckToken {
                            link: LinkKind::Direct,
                            cursor: 1,
                            envelope_id: env_id,
                        },
                        received_via: LinkKind::Direct,
                    })
                    .await;
                assert_eq!(outcome, InboundOutcome::Processed);
                assert_eq!(engine.ticket(&task).unwrap().state, TaskState::Completed);
                assert!(
                    store.incomplete_ring_attempts().await.unwrap().is_empty(),
                    "ring attempt must finish cleanly"
                );
                println!("RING_DELIVERED_OK=true wake_path={wake}");
            }
        }
    }
}
