//! Hardened HTTP and local `file://` fetching with strict SSRF and redirect-downgrade guards.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use url::{Host, Url};

use crate::CliError;

/// Maximum number of HTTP redirects followed for any metadata or archive download.
pub const MAX_REDIRECT_HOPS: usize = 5;

/// Returns `true` when `url` targets an exact loopback host (`localhost`, `127.0.0.1`, or `::1`).
#[must_use]
pub fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        None => false,
    }
}

/// Returns `true` when `url` targets loopback, unspecified (`0.0.0.0`/`::`), or link-local
/// addresses that a remote `https://` origin must never be allowed to redirect or advertise to.
#[must_use]
pub fn is_loopback_or_local_target(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => {
            let lower = domain.to_ascii_lowercase();
            lower == "localhost" || lower.ends_with(".localhost")
        }
        Some(Host::Ipv4(ip)) => ip.is_loopback() || ip.is_unspecified() || ip.is_link_local(),
        Some(Host::Ipv6(ip)) => {
            if ip.is_loopback() || ip.is_unspecified() {
                return true;
            }
            // Reject IPv4-mapped IPv6 addresses targeting loopback/unspecified/link-local
            if let Some(v4) = ip.to_ipv4_mapped() {
                return v4.is_loopback() || v4.is_unspecified() || v4.is_link_local();
            }
            // fe80::/10 link-local IPv6
            (ip.segments()[0] & 0xffc0) == 0xfe80
        }
        None => true,
    }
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
    Ok(())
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

    let mut builder = reqwest::Client::builder()
        .user_agent(user_agent)
        .connect_timeout(Duration::from_secs(15))
        .timeout(timeout)
        .https_only(https_only)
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
