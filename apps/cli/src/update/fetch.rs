//! Hardened HTTP and local `file://` fetching with strict SSRF and redirect-downgrade guards.

use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use url::{Host, Url};

use crate::CliError;
use crate::update::{ArchiveFormat, PlatformTarget};

/// Maximum number of HTTP redirects followed for any metadata or archive download.
pub const MAX_REDIRECT_HOPS: usize = 5;

/// Approved cross-origin HTTPS release asset hosts when initial origin is `github.com`.
const APPROVED_GITHUB_ASSET_HOSTS: &[&str] = &[
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

/// Returns `true` when `ip` is loopback, unspecified (`0.0.0.0`/`::`), or link-local
/// (`169.254.0.0/16`, `fe80::/10`, including IPv4-mapped IPv6).
#[must_use]
pub fn is_local_or_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || v4.is_unspecified() || v4.is_link_local();
            }
            (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Returns `true` when `url` targets a loopback host (`localhost`, `127.0.0.0/8`, or `::1`).
#[must_use]
pub fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => normalize_domain(domain) == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Returns `true` when `url` targets loopback, unspecified (`0.0.0.0`/`::`), or link-local
/// addresses that a remote `https://` origin must never be allowed to redirect or advertise to.
#[must_use]
pub fn is_loopback_or_local_target(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => {
            let lower = normalize_domain(domain);
            lower == "localhost" || lower.ends_with(".localhost")
        }
        Some(Host::Ipv4(ip)) => is_local_or_link_local_ip(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => is_local_or_link_local_ip(IpAddr::V6(ip)),
        None => true,
    }
}

/// Validates a `release.json` target `archive` filename strictly as a single basename
/// (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`) ending with the platform archive extension
/// (`.tar.gz` or `.zip`), blocking URL schemes, traversal, percent-encoding, and path injection
/// (`fable-05`, `astra-01`, `carbon-10`).
///
/// # Errors
/// Returns `CliError::Usage` when `name` is not a strict single-segment archive filename.
pub fn validate_archive_filename(name: &str, platform: PlatformTarget) -> Result<(), CliError> {
    if name.is_empty() || name.len() > 128 {
        return Err(CliError::Usage(format!(
            "invalid release archive filename `{name}` (length must be 1..=128)"
        )));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(CliError::Usage(format!(
            "invalid release archive filename `{name}` (must start with an ASCII letter or digit)"
        )));
    }
    if name.contains("..")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CliError::Usage(format!(
            "invalid release archive filename `{name}` (only single basename [A-Za-z0-9._-] without `..` is allowed)"
        )));
    }
    let want_ext = match platform.format {
        ArchiveFormat::TarGz => ".tar.gz",
        ArchiveFormat::Zip => ".zip",
    };
    if !name.ends_with(want_ext) {
        return Err(CliError::Usage(format!(
            "invalid release archive filename `{name}` (expected `{want_ext}` extension)"
        )));
    }
    Ok(())
}

/// Joins a relative artifact/metadata filename onto `base` and asserts identical scheme, identical
/// canonical origin, prefix-contained path, and no query/fragment (`fable-05`, `astra-01`, `carbon-10`).
///
/// # Errors
/// Returns `CliError::Usage` if joining fails or escapes the base release origin/prefix.
pub fn join_same_origin_release_url(base: &Url, rel: &str) -> Result<Url, CliError> {
    if rel.contains('/')
        || rel.contains('\\')
        || rel.contains(':')
        || rel.contains('?')
        || rel.contains('#')
        || rel.contains('%')
        || rel.starts_with('.')
    {
        return Err(CliError::Usage(format!(
            "refusing non-basename release path `{rel}`"
        )));
    }
    let joined = join_release_url(base, rel)?;
    if joined.scheme() != base.scheme()
        || canonical_origin(&joined) != canonical_origin(base)
        || !joined.path().starts_with(base.path())
        || joined.query().is_some()
        || joined.fragment().is_some()
    {
        return Err(CliError::Usage(format!(
            "refusing release asset URL `{joined}` outside pinned release base `{base}`"
        )));
    }
    Ok(joined)
}

/// Returns the canonical origin (`scheme://host[:port]`) for TOFU pinning comparisons.
#[must_use]
pub fn canonical_origin(url: &Url) -> String {
    if url.scheme() == "file" {
        return url.as_str().trim_end_matches('/').to_string();
    }
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(port) => format!("{}://{host}:{port}", url.scheme()),
        None => format!("{}://{host}", url.scheme()),
    }
}

/// Validates a server or release base URL.
///
/// Allows `https://` anywhere, `http://` strictly on exact loopback hosts, and `file://` only
/// when `allow_file` is `true` (explicit `--releases file://...` in tests).
///
/// # Errors
/// Returns `CliError::Usage` when the URL is malformed, contains credentials, or uses an insecure scheme.
pub fn validate_remote_url(raw: &str, allow_file: bool) -> Result<Url, CliError> {
    let trimmed = raw.trim();
    let mut url = Url::parse(trimmed)
        .map_err(|e| CliError::Usage(format!("invalid URL `{trimmed}`: {e}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CliError::Usage(
            "URL must not contain embedded credentials".into(),
        ));
    }
    match url.scheme() {
        "https" => {
            if url.cannot_be_a_base() || url.host().is_none() {
                return Err(CliError::Usage(format!("URL `{trimmed}` needs a host")));
            }
        }
        "http" => {
            if !is_loopback_url(&url) {
                return Err(CliError::Usage(format!(
                    "refusing plain http:// URL `{trimmed}` (HTTPS is required except on localhost/127.0.0.1)"
                )));
            }
        }
        "file" if allow_file => {
            url.to_file_path()
                .map_err(|()| CliError::Usage(format!("invalid file:// URL `{trimmed}`")))?;
        }
        other => {
            return Err(CliError::Usage(format!(
                "unsupported URL scheme `{other}` in `{trimmed}`"
            )));
        }
    }
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

/// Validates a `releases_url` discovered from `source_url` (e.g. `/install/manifest` or `/install/unix`).
///
/// Blocks `file://` unconditionally and blocks remote `https://` servers from advertising
/// loopback/link-local or plain `http://` targets (remote-to-loopback SSRF defense).
///
/// # Errors
/// Returns `CliError::Usage` on any unsafe or SSRF-violating discovered URL.
pub fn validate_discovered_url(raw: &str, source_url: &Url) -> Result<Url, CliError> {
    let discovered = validate_remote_url(raw, false)?;
    let source_is_remote = !is_loopback_url(source_url);
    if source_is_remote {
        if discovered.scheme() != "https" {
            return Err(CliError::Usage(format!(
                "refusing non-HTTPS release URL `{}` advertised by remote server `{}`",
                discovered.as_str(),
                source_url.as_str()
            )));
        }
        if is_loopback_or_local_target(&discovered) {
            return Err(CliError::Usage(format!(
                "refusing remote-to-loopback/local release URL `{}` advertised by `{}`",
                discovered.as_str(),
                source_url.as_str()
            )));
        }
    }
    Ok(discovered)
}

/// Pure per-hop redirect policy validator (used by `reqwest::redirect::Policy::custom` and unit tests).
///
/// Enforces:
/// - Maximum of `MAX_REDIRECT_HOPS` redirects.
/// - No embedded credentials.
/// - Only `https` or loopback `http` schemes (never `file://`, `ftp://`, etc.).
/// - Zero HTTPS -> HTTP downgrades.
/// - Zero remote -> loopback/link-local SSRF redirects.
///
/// # Errors
/// Returns a human-readable rejection reason if the hop violates transport security policy.
pub fn check_redirect_hop(
    initial_url: &Url,
    prev_url: &Url,
    next_url: &Url,
    previous_hops: usize,
) -> Result<(), String> {
    if previous_hops >= MAX_REDIRECT_HOPS {
        return Err(format!("too many HTTP redirects (max {MAX_REDIRECT_HOPS})"));
    }
    if !next_url.username().is_empty() || next_url.password().is_some() {
        return Err("refusing redirect containing embedded credentials".into());
    }
    match next_url.scheme() {
        "https" => {}
        "http" => {
            if initial_url.scheme() == "https" || prev_url.scheme() == "https" {
                return Err(format!(
                    "refusing HTTPS-to-HTTP redirect downgrade to `{next_url}`"
                ));
            }
            if !is_loopback_url(next_url) {
                return Err(format!(
                    "refusing redirect to plain http:// non-loopback host `{next_url}`"
                ));
            }
        }
        other => {
            return Err(format!(
                "refusing redirect to unsupported URL scheme `{other}`"
            ));
        }
    }
    if (!is_loopback_url(initial_url) || !is_loopback_url(prev_url))
        && is_loopback_or_local_target(next_url)
    {
        return Err(format!(
            "refusing remote-to-loopback SSRF redirect to `{next_url}`"
        ));
    }
    // Prevent arbitrary cross-origin redirects away from a pinned release/server origin, while
    // still permitting GitHub Releases redirects to official GitHub asset CDNs (`astra-01`, `astra-02`).
    if canonical_origin(initial_url) != canonical_origin(next_url) {
        let initial_host = initial_url
            .host_str()
            .map(normalize_domain)
            .unwrap_or_default();
        let next_host = next_url
            .host_str()
            .map(normalize_domain)
            .unwrap_or_default();
        let github_asset_ok = initial_url.scheme() == "https"
            && next_url.scheme() == "https"
            && initial_host == "github.com"
            && APPROVED_GITHUB_ASSET_HOSTS.contains(&next_host.as_str());
        if !github_asset_ok {
            return Err(format!(
                "refusing cross-origin redirect from `{}` to `{}`",
                canonical_origin(initial_url),
                canonical_origin(next_url)
            ));
        }
    }
    Ok(())
}

/// Custom DNS resolver blocking DNS-rebinding SSRF to loopback, unspecified, or link-local IPs
/// (`127.0.0.0/8`, `169.254.0.0/16`, `::1`, `fe80::/10`, `::ffff:127.0.0.1`) whenever the initial
/// request origin is not loopback (`astra-01`).
struct SafeDnsResolver {
    allow_loopback: bool,
}

impl reqwest::dns::Resolve for SafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allow_loopback = self.allow_loopback;
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if !allow_loopback {
                for addr in &addrs {
                    if is_local_or_link_local_ip(addr.ip()) {
                        return Err(Box::new(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!(
                                "refusing DNS resolution of `{host}` to local/link-local address {}",
                                addr.ip()
                            ),
                        ))
                            as Box<dyn std::error::Error + Send + Sync>);
                    }
                }
            }
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Joins a relative path segment onto a validated base URL.
///
/// # Errors
/// Returns `CliError::Usage` if joining fails.
pub fn join_release_url(base: &Url, rel: &str) -> Result<Url, CliError> {
    base.join(rel)
        .map_err(|e| CliError::Usage(format!("join `{rel}` onto `{base}`: {e}")))
}

fn build_http_client(
    initial_url: &Url,
    timeout: Duration,
    user_agent: &str,
) -> Result<reqwest::Client, CliError> {
    use rustls_platform_verifier::BuilderVerifierExt as _;

    let https_only = initial_url.scheme() == "https";
    let initial_for_policy = initial_url.clone();

    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        let prev = attempt.previous().last().unwrap_or(&initial_for_policy);
        match check_redirect_hop(
            &initial_for_policy,
            prev,
            attempt.url(),
            attempt.previous().len(),
        ) {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                reason,
            )),
        }
    });

    let tls = rustls::ClientConfig::builder()
        .with_platform_verifier()
        .map(|b| b.with_no_client_auth());

    let allow_loopback = is_loopback_url(initial_url);
    let mut builder = reqwest::Client::builder()
        .user_agent(user_agent)
        .connect_timeout(Duration::from_secs(15))
        .timeout(timeout)
        .https_only(https_only)
        .dns_resolver(Arc::new(SafeDnsResolver { allow_loopback }))
        .redirect(policy);

    match tls {
        Ok(cfg) => {
            builder = builder.tls_backend_preconfigured(cfg);
        }
        Err(err) if !https_only => {
            tracing::debug!(error = %err, "TLS verifier unavailable for loopback HTTP request");
        }
        Err(err) => {
            return Err(CliError::Io(format!("initialize TLS verifier: {err}")));
        }
    }

    builder
        .build()
        .map_err(|e| CliError::Io(format!("build HTTP client: {e}")))
}

/// Downloads up to `max_bytes` from an `https://`, loopback `http://`, or `file://` URL.
///
/// # Errors
/// Fails on transport errors, redirect policy violations, non-2xx HTTP status, or size overflow.
pub async fn fetch_bytes(
    url: &Url,
    max_bytes: usize,
    timeout: Duration,
    user_agent: &str,
) -> Result<Vec<u8>, CliError> {
    if url.scheme() == "file" {
        let path = url
            .to_file_path()
            .map_err(|()| CliError::Usage(format!("invalid file URL `{url}`")))?;
        let meta = fs::metadata(&path)
            .map_err(|e| CliError::Io(format!("stat {}: {e}", path.display())))?;
        if usize::try_from(meta.len()).unwrap_or(usize::MAX) > max_bytes {
            return Err(CliError::Io(format!(
                "{} exceeds size limit ({max_bytes} bytes)",
                path.display()
            )));
        }
        return fs::read(&path).map_err(|e| CliError::Io(format!("read {}: {e}", path.display())));
    }

    let client = build_http_client(url, timeout, user_agent)?;
    let mut resp = client
        .get(url.clone())
        .send()
        .await
        .map_err(|e| CliError::Io(format!("GET {url}: {e}")))?;
    if !resp.status().is_success() {
        return Err(CliError::Io(format!("GET {url}: HTTP {}", resp.status())));
    }
    if let Some(len) = resp.content_length()
        && usize::try_from(len).unwrap_or(usize::MAX) > max_bytes
    {
        return Err(CliError::Io(format!(
            "GET {url}: response size {len} exceeds limit ({max_bytes} bytes)"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| CliError::Io(format!("read {url}: {e}")))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CliError::Io(format!(
                "GET {url}: response exceeded limit ({max_bytes} bytes)"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Like [`fetch_bytes`], returning `Ok(None)` for missing optional metadata (`404`, `405`, `410`,
/// or missing local file).
///
/// # Errors
/// Fails on transport errors, redirect policy violations, non-404 HTTP errors, or size overflow.
pub async fn fetch_bytes_optional(
    url: &Url,
    max_bytes: usize,
    timeout: Duration,
    user_agent: &str,
) -> Result<Option<Vec<u8>>, CliError> {
    if url.scheme() == "file" {
        let path = url
            .to_file_path()
            .map_err(|()| CliError::Usage(format!("invalid file URL `{url}`")))?;
        if !path.is_file() {
            return Ok(None);
        }
        return fetch_bytes(url, max_bytes, timeout, user_agent)
            .await
            .map(Some);
    }

    let client = build_http_client(url, timeout, user_agent)?;
    let mut resp = client
        .get(url.clone())
        .send()
        .await
        .map_err(|e| CliError::Io(format!("GET {url}: {e}")))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND
        || resp.status() == reqwest::StatusCode::GONE
        || resp.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED
    {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(CliError::Io(format!("GET {url}: HTTP {}", resp.status())));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| CliError::Io(format!("read {url}: {e}")))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CliError::Io(format!(
                "GET {url}: response exceeded limit ({max_bytes} bytes)"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Some(out))
}

/// Computes lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
