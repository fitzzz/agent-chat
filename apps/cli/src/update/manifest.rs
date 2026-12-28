//! Version parsing, install receipt (`state_dir/install.json`), server/release discovery,
//! `release.json` parsing, and Ed25519 manifest signature verification.

use std::cmp::Ordering;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use agentchat_brand::Brand;
use agentchat_platform_api::AppPaths as _;
pub use agentchat_server_contract::ReleaseManifest;
use agentchat_server_contract::{
    InstallDiscoveryManifest, canonical_release_manifest_signing_bytes,
};
#[cfg(test)]
pub use agentchat_server_contract::{ReleaseSignature, ReleaseTargetRecord};
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::CliError;
use crate::ipc::Target;
use crate::update::fetch::{
    canonical_origin, fetch_bytes_optional, join_release_url, join_same_origin_release_url,
    validate_discovered_url, validate_remote_url,
};
use crate::update::report::VerificationLevel;
use crate::update::service::DaemonRpc;
use crate::update::{MAX_METADATA_BYTES, METADATA_TIMEOUT, UpdateOptions};

/// Parsed release version supporting `0.117`, `0.117.0`, `v0.118`, `1.2.3`, and `-prerelease`.
///
/// `Eq` and `Ord` are strictly consistent: trailing zero numeric segments are equal
/// (`0.117 == 0.117.0`).
#[derive(Clone, Debug)]
pub struct ReleaseVersion {
    raw: String,
    nums: Vec<u64>,
    pre: Option<String>,
}

impl ReleaseVersion {
    /// Parses a release version token (leading `v`/`V` and trailing metadata ignored).
    ///
    /// # Errors
    /// Returns `CliError::Io` when the version string has no valid numeric components.
    pub fn parse(input: &str) -> Result<Self, CliError> {
        let token = input
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches(['v', 'V']);
        if token.is_empty() {
            return Err(CliError::Io("empty version string".into()));
        }
        let (core, pre) = match token.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p.to_string())),
            Some((c, _)) => (c, None),
            None => (token, None),
        };
        let mut nums = Vec::new();
        for part in core.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(CliError::Io(format!("invalid version `{token}`")));
            }
            let n = part
                .parse::<u64>()
                .map_err(|_| CliError::Io(format!("invalid version `{token}`")))?;
            nums.push(n);
        }
        if nums.is_empty() {
            return Err(CliError::Io(format!("invalid version `{token}`")));
        }
        Ok(Self {
            raw: token.to_string(),
            nums,
            pre,
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl PartialEq for ReleaseVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for ReleaseVersion {}

impl Ord for ReleaseVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        let max_len = self.nums.len().max(other.nums.len());
        for i in 0..max_len {
            let a = self.nums.get(i).copied().unwrap_or(0);
            let b = other.nums.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
        match (&self.pre, &other.pre) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for ReleaseVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Trusted Ed25519 public key for verifying `release.json` signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedReleaseKey {
    pub key_id: String,
    pub verifying_key: [u8; 32],
}

/// Builds the canonical signing message for a `ReleaseManifest` via Ring-0
/// `agentchat_server_contract::canonical_release_manifest_signing_bytes` (preserving sorted
/// recursive object keys regardless of `serde_json` `preserve_order`).
///
/// # Errors
/// Returns `CliError::Io` if JSON serialization fails.
#[cfg(test)]
pub fn canonical_release_manifest_message(manifest: &ReleaseManifest) -> Result<Vec<u8>, CliError> {
    let raw = serde_json::to_vec(manifest)
        .map_err(|e| CliError::Io(format!("encode release manifest: {e}")))?;
    canonical_release_manifest_signing_bytes(&raw)
        .map_err(|e| CliError::Io(format!("canonicalize release manifest: {e}")))
}

/// Verifies `manifest.signatures` over the exact raw `release.json` bytes (preserving any future
/// additive fields!) against `trusted_keys` (`fable-16`, `astra-48`).
///
/// # Errors
/// Fails if `manifest_version != 1`, or if `trusted_keys` is non-empty and no valid signature matches.
pub fn verify_release_manifest_signatures_raw(
    raw_json: &[u8],
    manifest: &ReleaseManifest,
    trusted_keys: &[TrustedReleaseKey],
) -> Result<VerificationLevel, CliError> {
    if manifest.manifest_version != 1 {
        return Err(CliError::Io(format!(
            "unsupported release.json manifest_version {} (expected 1)",
            manifest.manifest_version
        )));
    }
    if trusted_keys.is_empty() {
        return Ok(VerificationLevel::Sha256Only);
    }

    let msg = canonical_release_manifest_signing_bytes(raw_json)
        .map_err(|e| CliError::Io(format!("canonicalize release manifest: {e}")))?;
    for sig in &manifest.signatures {
        let Some(trusted) = trusted_keys.iter().find(|k| k.key_id == sig.key_id) else {
            continue;
        };
        let Ok(raw_sig) =
            base64::engine::general_purpose::STANDARD.decode(sig.signature_b64.trim())
        else {
            continue;
        };
        let Ok(sig_bytes): Result<[u8; 64], _> = raw_sig.try_into() else {
            continue;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&trusted.verifying_key) else {
            continue;
        };
        let signature = Signature::from_bytes(&sig_bytes);
        if vk.verify_strict(&msg, &signature).is_ok() {
            return Ok(VerificationLevel::SignedManifest);
        }
    }

    Err(CliError::Io(
        "release.json signature verification failed: no valid Ed25519 signature from a trusted key"
            .into(),
    ))
}

/// Convenience wrapper for verifying an in-memory `ReleaseManifest` struct.
///
/// # Errors
/// See [`verify_release_manifest_signatures_raw`].
#[cfg(test)]
pub fn verify_release_manifest_signatures(
    manifest: &ReleaseManifest,
    trusted_keys: &[TrustedReleaseKey],
) -> Result<VerificationLevel, CliError> {
    let raw = serde_json::to_vec(manifest)
        .map_err(|e| CliError::Io(format!("encode release manifest: {e}")))?;
    verify_release_manifest_signatures_raw(&raw, manifest, trusted_keys)
}

/// Local install receipt persisted at `<state_dir>/install.json` for TOFU origin pinning,
/// install-channel detection, rollback metadata, and daemon staleness comparison.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallReceipt {
    #[serde(default = "default_receipt_version")]
    pub receipt_version: u32,
    /// `"script"`, `"local"`, or a package-manager name (`"pacman"`, `"homebrew"`, `"deb"`, etc.).
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(default)]
    pub bin_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub releases_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub releases_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<InstalledReleaseMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<PreviousInstallMeta>,
    #[serde(default)]
    pub installed_at_ms: u64,
    #[serde(default)]
    pub binaries: Vec<String>,
}

const fn default_receipt_version() -> u32 {
    1
}

fn default_channel() -> String {
    "script".to_string()
}

/// Active installed release metadata inside `install.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledReleaseMeta {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
}

/// Previous release snapshot retained for `agentchat update --rollback`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviousInstallMeta {
    pub version: String,
    pub tx_id: String,
    pub quarantine_dir: String,
    #[serde(default)]
    pub binaries: Vec<String>,
}

/// `supervisor` value for installs with no service manager: `agentchatd` is started when needed.
pub const SUPERVISOR_ON_DEMAND: &str = "on_demand";

/// `supervisor` value for macOS user LaunchAgent installs (`~/Library/LaunchAgents/dev.agentchat.daemon.plist`).
pub const SUPERVISOR_LAUNCHD_USER: &str = "launchd-user";

/// On-disk form of a receipt: its own fields plus the installer-owned supervisor.
#[derive(Serialize)]
struct StoredReceipt<'a> {
    #[serde(flatten)]
    receipt: &'a InstallReceipt,
    #[serde(skip_serializing_if = "Option::is_none")]
    supervisor: Option<String>,
}

impl InstallReceipt {
    /// What keeps `agentchatd` running, as recorded by the install script: `"systemd-user"`,
    /// [`SUPERVISOR_LAUNCHD_USER`], [`SUPERVISOR_ON_DEMAND`], or `None` for receipts written
    /// before the key existed.
    ///
    /// The installer owns this key, so it is read straight from `<state_dir>/install.json`
    /// rather than carried through update transactions; [`InstallReceipt::save`] keeps it.
    #[must_use]
    pub fn supervisor(state_dir: &Path) -> Option<String> {
        let raw = fs::read_to_string(Self::path(state_dir)).ok()?;
        let receipt: serde_json::Value =
            serde_json::from_str(raw.trim_start_matches('\u{feff}')).ok()?;
        receipt
            .get("supervisor")?
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    #[must_use]
    pub fn path(state_dir: &Path) -> PathBuf {
        state_dir.join("install.json")
    }

    /// Loads `<state_dir>/install.json`, distinguishing `NotFound` (`Ok(None)`) from unreadable
    /// or corrupt JSON (`Err`) so corrupt receipts fail closed instead of silently dropping TOFU
    /// origin pins or channel guards (`astra-03`, `fable-12`, `astra-41`).
    ///
    /// # Errors
    /// Returns `CliError::Io` when `install.json` exists but cannot be read or parsed.
    pub fn load_strict(state_dir: &Path) -> Result<Option<Self>, CliError> {
        let path = Self::path(state_dir);
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(CliError::Io(format!(
                    "read install receipt {}: {err}",
                    path.display()
                )));
            }
        };
        let trimmed = raw.trim_start_matches('\u{feff}');
        let parsed: Self = serde_json::from_str(trimmed).map_err(|err| {
            CliError::Io(format!(
                "corrupt install receipt {} (refusing to ignore pinned origin/channel): {err}",
                path.display()
            ))
        })?;
        Ok(Some(parsed))
    }

    /// Best-effort loader for tests/read-only callers (strips UTF-8 BOM).
    #[cfg(test)]
    #[must_use]
    pub fn load(state_dir: &Path) -> Option<Self> {
        Self::load_strict(state_dir).ok().flatten()
    }

    /// Atomically writes and fsyncs `<state_dir>/install.json` (`astra-09`), keeping the
    /// installer's recorded [`InstallReceipt::supervisor`].
    ///
    /// # Errors
    /// Returns `CliError::Io` on filesystem or encoding failures.
    pub fn save(&self, state_dir: &Path) -> Result<(), CliError> {
        fs::create_dir_all(state_dir)
            .map_err(|e| CliError::Io(format!("create state dir {}: {e}", state_dir.display())))?;
        let dest = Self::path(state_dir);
        let tmp = state_dir.join(format!(".install.json.tmp-{}", std::process::id()));
        let stored = StoredReceipt {
            receipt: self,
            supervisor: Self::supervisor(state_dir),
        };
        let mut body = serde_json::to_string_pretty(&stored)
            .map_err(|e| CliError::Io(format!("serialize install.json: {e}")))?;
        body.push('\n');
        let _ = fs::remove_file(&tmp);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| CliError::Io(format!("create {}: {e}", tmp.display())))?;
        file.write_all(body.as_bytes())
            .map_err(|e| CliError::Io(format!("write {}: {e}", tmp.display())))?;
        file.sync_all()
            .map_err(|e| CliError::Io(format!("sync {}: {e}", tmp.display())))?;
        drop(file);
        fs::rename(&tmp, &dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            CliError::Io(format!("rename install.json into {}: {e}", dest.display()))
        })?;
        Ok(())
    }
}

/// Where the server URL was discovered from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerDiscoverySource {
    ExplicitFlag,
    DaemonIpc,
    StateFile,
    InstallReceipt,
    LegacyUpdaterScript,
    EnvVar,
    BrandDefault,
}

impl ServerDiscoverySource {
    /// Returns `true` when the user or local machine explicitly enrolled a server (as opposed to
    /// falling back to the built-in default cloud URL).
    #[must_use]
    pub const fn is_explicitly_enrolled(self) -> bool {
        !matches!(self, Self::BrandDefault)
    }
}

/// Resolved server URL alongside its discovery provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedServer {
    pub url: Url,
    pub source: ServerDiscoverySource,
}

/// Resolves the enrolled server URL strictly read-only (never spawns `agentchatd`):
/// 1. `--server`
/// 2. Running daemon IPC (`daemon.status` -> `server_url`)
/// 3. `<state_dir>/server_url`
/// 4. `<state_dir>/install.json` -> `server_url`
/// 5. Legacy `<bin_dir>/agentchat-update` script `SERVER=` / `/install/unix` URL
/// 6. `AGENTCHAT_SERVER` env var
/// 7. `Brand::CURRENT.default_server_url`
///
/// # Errors
/// Fails if an explicitly configured server URL is malformed or uses an insecure scheme.
pub async fn resolve_server_url(
    target: &Target,
    bin_dir: &Path,
    explicit: Option<&str>,
    receipt: Option<&InstallReceipt>,
    brand: &Brand,
    rpc: &dyn DaemonRpc,
) -> Result<ResolvedServer, CliError> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ResolvedServer {
            url: validate_remote_url(raw, false)?,
            source: ServerDiscoverySource::ExplicitFlag,
        });
    }

    if let Ok(status) = rpc.status().await
        && let Some(url) = status
            .get("server_url")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return Ok(ResolvedServer {
            url: validate_remote_url(url, false)?,
            source: ServerDiscoverySource::DaemonIpc,
        });
    }

    let persisted = target.paths.state_dir().join("server_url");
    match fs::read_to_string(&persisted) {
        Ok(raw) => {
            let trimmed = raw.trim_start_matches('\u{feff}').trim();
            if !trimmed.is_empty() {
                return Ok(ResolvedServer {
                    url: validate_remote_url(trimmed, false)?,
                    source: ServerDiscoverySource::StateFile,
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CliError::Io(format!(
                "read enrolled server_url mirror {} (refusing silent fallback to public cloud): {err}",
                persisted.display()
            )));
        }
    }

    if let Some(raw) = receipt
        .and_then(|r| r.server_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(ResolvedServer {
            url: validate_remote_url(raw, false)?,
            source: ServerDiscoverySource::InstallReceipt,
        });
    }

    let legacy_updater = bin_dir.join(format!("{}-update", brand.bin_cli));
    if let Ok(script) = fs::read_to_string(&legacy_updater)
        && let Some(raw) = parse_server_from_legacy_updater(&script)
    {
        return Ok(ResolvedServer {
            url: validate_remote_url(&raw, false)?,
            source: ServerDiscoverySource::LegacyUpdaterScript,
        });
    }

    if let Ok(env_val) = std::env::var(brand.env_var("SERVER")) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return Ok(ResolvedServer {
                url: validate_remote_url(trimmed, false)?,
                source: ServerDiscoverySource::EnvVar,
            });
        }
    }

    Ok(ResolvedServer {
        url: validate_remote_url(brand.default_server_url, false)?,
        source: ServerDiscoverySource::BrandDefault,
    })
}

/// Outcome of resolving the release CDN URL plus optional enrolled server URL.
#[derive(Clone, Debug)]
pub struct ResolvedReleases {
    pub releases_url: Url,
    pub server_url: Option<Url>,
    pub origin_changed_from: Option<String>,
}

/// Resolves the release CDN base URL without silently leaking a self-hosted failure to public cloud.
///
/// Enforces TOFU origin pinning against `receipt.releases_origin`: if a relay server's manifest
/// advertises a different origin than the pinned origin and `--releases` was NOT explicitly passed,
/// mutating updates fail closed.
///
/// # Errors
/// Fails on invalid URLs, bad `contract_version`, SSRF violations, TOFU origin switches without
/// `--releases`, or unreachable enrolled servers.
pub async fn resolve_releases_url(
    target: &Target,
    bin_dir: &Path,
    opts: &UpdateOptions,
    receipt: Option<&InstallReceipt>,
    brand: &Brand,
    rpc: &dyn DaemonRpc,
    user_agent: &str,
) -> Result<ResolvedReleases, CliError> {
    let pinned_origin = receipt
        .and_then(|r| r.releases_origin.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if let Some(raw) = opts
        .releases
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let url = validate_remote_url(raw, true)?;
        let origin_changed_from = pinned_origin.filter(|p| *p != canonical_origin(&url));
        return Ok(ResolvedReleases {
            releases_url: url,
            server_url: opts
                .server
                .as_deref()
                .map(|s| validate_remote_url(s, false))
                .transpose()?,
            origin_changed_from,
        });
    }

    let env_releases = std::env::var(brand.env_var("RELEASES_URL"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // Resolve active server enrollment FIRST so a post-install self-hosted enrollment
    // (`--server`, `daemon.status`, or `<state_dir>/server_url`) is never permanently shadowed by
    // an older standalone GitHub `install.json` (`carbon-08`).
    let resolved_server =
        resolve_server_url(target, bin_dir, opts.server.as_deref(), receipt, brand, rpc).await?;

    let active_enrollment_overrides_standalone = matches!(
        resolved_server.source,
        ServerDiscoverySource::ExplicitFlag
            | ServerDiscoverySource::DaemonIpc
            | ServerDiscoverySource::StateFile
    );

    // If the receipt pinned a direct releases_url without a server_url and no active server
    // enrollment overrides it, prefer the pinned releases_url directly (`astra-02`).
    if !active_enrollment_overrides_standalone
        && let Some(r) = receipt
        && r.server_url.is_none()
        && let Some(pinned_url) = r.releases_url.as_deref().filter(|s| !s.is_empty())
    {
        let url = validate_remote_url(pinned_url, true)?;
        return Ok(ResolvedReleases {
            releases_url: url,
            server_url: None,
            origin_changed_from: None,
        });
    }

    // Only honor AGENTCHAT_RELEASES_URL env ahead of server discovery when no explicit server
    // was configured (neither --server nor an enrolled self-hosted server). Reject `file://` in
    // environment variables (`astra-57`): `file://` is only allowed via explicit `--releases`.
    if !resolved_server.source.is_explicitly_enrolled()
        && let Some(raw) = env_releases.as_deref()
    {
        let url = validate_remote_url(raw, false)?;
        let changed = enforce_tofu_pin(pinned_origin.as_deref(), &url, opts)?;
        return Ok(ResolvedReleases {
            releases_url: url,
            server_url: None,
            origin_changed_from: changed,
        });
    }

    // Step 1: Try GET <server>/install/manifest (strict contract_version == 1)
    if let Some(discovered) =
        discover_releases_from_manifest(&resolved_server.url, user_agent).await?
    {
        let changed = enforce_tofu_pin(pinned_origin.as_deref(), &discovered, opts)?;
        return Ok(ResolvedReleases {
            releases_url: discovered,
            server_url: Some(resolved_server.url),
            origin_changed_from: changed,
        });
    }

    // Step 2: Graceful fallback to older servers via GET <server>/install/unix (`RELEASES=...`)
    if let Some(discovered) =
        discover_releases_from_install_unix(&resolved_server.url, user_agent).await?
    {
        let changed = enforce_tofu_pin(pinned_origin.as_deref(), &discovered, opts)?;
        return Ok(ResolvedReleases {
            releases_url: discovered,
            server_url: Some(resolved_server.url),
            origin_changed_from: changed,
        });
    }

    // Step 3: Env fallback ONLY if not masking a self-hosted server misconfiguration
    if !resolved_server.source.is_explicitly_enrolled()
        && let Some(raw) = env_releases.as_deref()
    {
        let url = validate_remote_url(raw, false)?;
        let changed = enforce_tofu_pin(pinned_origin.as_deref(), &url, opts)?;
        return Ok(ResolvedReleases {
            releases_url: url,
            server_url: Some(resolved_server.url),
            origin_changed_from: changed,
        });
    }

    Err(CliError::Io(format!(
        "server {} did not advertise a release URL (pass `--releases <url>` or set {})",
        resolved_server.url.as_str().trim_end_matches('/'),
        brand.env_var("RELEASES_URL")
    )))
}

fn enforce_tofu_pin(
    pinned_origin: Option<&str>,
    discovered: &Url,
    opts: &UpdateOptions,
) -> Result<Option<String>, CliError> {
    let Some(pinned) = pinned_origin else {
        return Ok(None);
    };
    let actual = canonical_origin(discovered);
    if actual == pinned {
        return Ok(None);
    }
    if opts.check {
        return Ok(Some(pinned.to_string()));
    }
    Err(CliError::Usage(format!(
        "refusing unexpected release origin change from pinned `{pinned}` to `{actual}` (pass `--releases {}` explicitly to confirm switching release origins)",
        discovered.as_str().trim_end_matches('/')
    )))
}

/// Discovers `releases_url` from `<server>/install/manifest`, strictly enforcing
/// `contract_version == 1` and SSRF rules.
///
/// # Errors
/// Fails on transport errors, invalid JSON, unsupported `contract_version`, or SSRF URLs.
pub async fn discover_releases_from_manifest(
    server_url: &Url,
    user_agent: &str,
) -> Result<Option<Url>, CliError> {
    let manifest_url = join_release_url(server_url, "install/manifest")?;
    let Some(bytes) = fetch_bytes_optional(
        &manifest_url,
        MAX_METADATA_BYTES,
        METADATA_TIMEOUT,
        user_agent,
    )
    .await?
    else {
        return Ok(None);
    };
    let dto: InstallDiscoveryManifest = serde_json::from_slice(&bytes)
        .map_err(|e| CliError::Io(format!("invalid JSON from {manifest_url}: {e}")))?;
    if dto.contract_version != 1 {
        return Err(CliError::Io(format!(
            "unsupported install manifest contract_version {} from {manifest_url} (expected 1)",
            dto.contract_version
        )));
    }
    let Some(raw) = dto
        .releases_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    Ok(Some(validate_discovered_url(raw, server_url)?))
}

async fn discover_releases_from_install_unix(
    server_url: &Url,
    user_agent: &str,
) -> Result<Option<Url>, CliError> {
    let unix_url = join_release_url(server_url, "install/unix")?;
    let Some(bytes) =
        fetch_bytes_optional(&unix_url, MAX_METADATA_BYTES, METADATA_TIMEOUT, user_agent).await?
    else {
        return Ok(None);
    };
    let script = String::from_utf8_lossy(&bytes);
    let Some(raw) = parse_releases_from_install_script(&script) else {
        return Ok(None);
    };
    Ok(Some(validate_discovered_url(&raw, server_url)?))
}

/// Attempts to fetch and parse `<releases>/release.json`. Returns `Ok(None)` on 404/missing
/// ONLY when `trusted_keys` is empty; when signing keys are pinned, missing `release.json` fails
/// closed (`astra-04`).
///
/// # Errors
/// Fails on transport errors, malformed JSON, unsupported `manifest_version`, missing signed
/// manifest when keys are pinned, or signature failure.
pub async fn fetch_release_manifest(
    releases_url: &Url,
    trusted_keys: &[TrustedReleaseKey],
    user_agent: &str,
) -> Result<Option<(ReleaseManifest, VerificationLevel)>, CliError> {
    let url = join_same_origin_release_url(releases_url, "release.json")?;
    let Some(bytes) =
        fetch_bytes_optional(&url, MAX_METADATA_BYTES, METADATA_TIMEOUT, user_agent).await?
    else {
        if !trusted_keys.is_empty() {
            return Err(CliError::Io(format!(
                "signed release.json is required at {url} when trusted release signing keys are configured"
            )));
        }
        return Ok(None);
    };
    let manifest: ReleaseManifest = serde_json::from_slice(&bytes)
        .map_err(|e| CliError::Io(format!("invalid release.json from {url}: {e}")))?;
    let level = verify_release_manifest_signatures_raw(&bytes, &manifest, trusted_keys)?;
    Ok(Some((manifest, level)))
}

/// Fetches `<releases>/version.txt` if published.
///
/// # Errors
/// Fails on transport errors, non-UTF-8 content, or unparseable version tokens.
pub async fn fetch_remote_version(
    releases_url: &Url,
    user_agent: &str,
) -> Result<Option<ReleaseVersion>, CliError> {
    let version_url = join_same_origin_release_url(releases_url, "version.txt")?;
    let Some(bytes) = fetch_bytes_optional(
        &version_url,
        MAX_METADATA_BYTES,
        METADATA_TIMEOUT,
        user_agent,
    )
    .await?
    else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| CliError::Io("remote version.txt is not valid UTF-8".into()))?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(ReleaseVersion::parse(&text)?))
}

/// Extracts `RELEASES="..."` from an `/install/unix` or `packaging/install.sh` script without
/// executing anything.
#[must_use]
pub fn parse_releases_from_install_script(script: &str) -> Option<String> {
    for line in script.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("RELEASES=") else {
            continue;
        };
        let unquoted = strip_shell_quotes(rest);
        let candidate = if let Some(inner) = unquoted
            .strip_prefix("${")
            .and_then(|s| s.strip_suffix('}'))
        {
            inner.split_once(":-").map(|(_, default)| default)?
        } else {
            unquoted
        };
        let candidate = candidate.trim().trim_end_matches('/');
        if candidate.is_empty() || candidate.contains('$') || candidate.contains("__RELEASES_URL__")
        {
            return None;
        }
        return Some(candidate.to_string());
    }
    None
}

/// Extracts an enrolled server URL from a legacy `<bin_dir>/agentchat-update` script without
/// executing it. Supports both `SERVER="https://..."` lines and legacy `curl -fsSL "<url>/install/unix"`
/// lines generated by `<= v0.117` installers.
#[must_use]
pub fn parse_server_from_legacy_updater(script: &str) -> Option<String> {
    for line in script.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("SERVER=") {
            let candidate = strip_shell_quotes(rest).trim().trim_end_matches('/');
            if !candidate.is_empty()
                && !candidate.contains('$')
                && !candidate.contains("__SERVER_URL__")
            {
                return Some(candidate.to_string());
            }
        }
    }
    for token in script.split(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
        if let Some(prefix) = token.strip_suffix("/install/unix")
            && (prefix.starts_with("https://") || prefix.starts_with("http://"))
            && !prefix.contains('$')
        {
            return Some(prefix.trim_end_matches('/').to_string());
        }
    }
    None
}

fn strip_shell_quotes(raw: &str) -> &str {
    if (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
        || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2)
    {
        &raw[1..raw.len() - 1]
    } else {
        raw
    }
}

/// Looks up the expected lowercase 64-hex SHA-256 digest for `filename` in a `SHA256SUMS` file.
///
/// Skips malformed/1-token lines instead of aborting, and rejects conflicting duplicate digests
/// for the same filename (returning `None`, matching shell `lookup_sum`).
#[must_use]
pub fn lookup_sha256sum(contents: &str, filename: &str) -> Option<String> {
    let mut matched: Option<String> = None;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(digest), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let clean_name = name.trim_start_matches('*').trim_start_matches("./");
        if clean_name == filename {
            let lower = digest.to_ascii_lowercase();
            match &matched {
                Some(prev) if prev != &lower => return None,
                Some(_) => {}
                None => matched = Some(lower),
            }
        }
    }
    matched
}

/// Computes wall-clock Unix milliseconds for receipts and confine-marker expiry checks.
#[allow(
    clippy::disallowed_types,
    reason = "CLI updater adapter records wall-clock timestamps for install receipts and confine-marker expiry"
)]
#[must_use]
pub fn wall_clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipts_without_a_supervisor_stay_without_one() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(InstallReceipt::supervisor(dir.path()), None);

        fs::write(
            InstallReceipt::path(dir.path()),
            r#"{"receipt_version":1,"channel":"script","bin_dir":"/b"}"#,
        )
        .unwrap();
        let old = InstallReceipt::load_strict(dir.path()).unwrap().unwrap();
        assert_eq!(InstallReceipt::supervisor(dir.path()), None);
        old.save(dir.path()).unwrap();
        let saved = fs::read_to_string(InstallReceipt::path(dir.path())).unwrap();
        assert!(!saved.contains("supervisor"), "{saved}");
        assert_eq!(InstallReceipt::load(dir.path()), Some(old));
    }

    #[test]
    fn a_recorded_supervisor_survives_later_receipt_writes() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            InstallReceipt::path(dir.path()),
            "\u{feff}{\"channel\":\"script\",\"bin_dir\":\"/b\",\"supervisor\":\"on_demand\"}",
        )
        .unwrap();
        assert_eq!(
            InstallReceipt::supervisor(dir.path()).as_deref(),
            Some(SUPERVISOR_ON_DEMAND)
        );
        // An update builds a fresh receipt; it must not lose what the installer recorded.
        let next = InstallReceipt {
            channel: "script".into(),
            bin_dir: "/b2".into(),
            ..Default::default()
        };
        next.save(dir.path()).unwrap();
        next.save(dir.path()).unwrap();
        assert_eq!(
            InstallReceipt::supervisor(dir.path()).as_deref(),
            Some(SUPERVISOR_ON_DEMAND)
        );
        assert_eq!(InstallReceipt::load(dir.path()), Some(next));
    }

    #[test]
    fn launchd_user_supervisor_survives_receipt_saves() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            InstallReceipt::path(dir.path()),
            r#"{"channel":"script","bin_dir":"/b","supervisor":"launchd-user"}"#,
        )
        .unwrap();
        assert_eq!(
            InstallReceipt::supervisor(dir.path()).as_deref(),
            Some(SUPERVISOR_LAUNCHD_USER)
        );
        let next = InstallReceipt {
            channel: "script".into(),
            bin_dir: "/b2".into(),
            ..Default::default()
        };
        next.save(dir.path()).unwrap();
        assert_eq!(
            InstallReceipt::supervisor(dir.path()).as_deref(),
            Some(SUPERVISOR_LAUNCHD_USER)
        );
    }

    #[test]
    fn unusable_supervisor_values_are_ignored() {
        let dir = tempfile::tempdir().unwrap();
        for body in [
            r#"{"supervisor":""}"#,
            r#"{"supervisor":7}"#,
            r#"{"supervisor":null}"#,
            "[]",
            "not json",
        ] {
            fs::write(InstallReceipt::path(dir.path()), body).unwrap();
            assert_eq!(InstallReceipt::supervisor(dir.path()), None, "{body}");
        }
    }
}
