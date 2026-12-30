//! Pure, framework-independent server rules: limits, secrets, the relay relation check, the
//! tighten-only settings policy, and envelope header checks.

pub mod callback;
pub mod envelope;
pub mod limits;
pub mod relation;
pub mod secrets;
pub mod settings;

use agentchat_protocol::{DeviceId, GrantId, ParticipantId, ShareId, Timestamp};

/// The application clock in epoch milliseconds (time-travel aware in tests).
#[must_use]
pub fn now_ms() -> i64 {
    laravel::now().timestamp().as_millisecond()
}

/// The application clock as a protocol [`Timestamp`].
#[must_use]
pub fn now_ts() -> Timestamp {
    to_ts(now_ms())
}

/// Converts a stored epoch-millisecond column into a protocol [`Timestamp`].
#[must_use]
pub fn to_ts(ms: i64) -> Timestamp {
    Timestamp(u64::try_from(ms).unwrap_or(0))
}

/// Converts a protocol [`Timestamp`] into a storable epoch-millisecond value.
#[must_use]
pub fn from_ts(ts: Timestamp) -> i64 {
    i64::try_from(ts.as_millis()).unwrap_or(i64::MAX)
}

fn ulid_time() -> u64 {
    u64::try_from(now_ms()).unwrap_or(0)
}

/// Mints a fresh `pt_` participant identifier.
pub fn new_participant_id() -> laravel::Result<ParticipantId> {
    Ok(ParticipantId::from_timestamp_and_random(
        ulid_time(),
        secrets::random_bytes10()?,
    ))
}

/// Mints a fresh `dv_` device identifier.
pub fn new_device_id() -> laravel::Result<DeviceId> {
    Ok(DeviceId::from_timestamp_and_random(
        ulid_time(),
        secrets::random_bytes10()?,
    ))
}

/// Mints a fresh `sh_` share identifier.
pub fn new_share_id() -> laravel::Result<ShareId> {
    Ok(ShareId::from_timestamp_and_random(
        ulid_time(),
        secrets::random_bytes10()?,
    ))
}

/// Mints a fresh `gr_` grant identifier.
pub fn new_grant_id() -> laravel::Result<GrantId> {
    Ok(GrantId::from_timestamp_and_random(
        ulid_time(),
        secrets::random_bytes10()?,
    ))
}

/// Opaque setting-request identifier (`sr_<ulid>`); not a frozen protocol id type.
pub fn new_setting_request_id() -> laravel::Result<String> {
    let id = ParticipantId::from_timestamp_and_random(ulid_time(), secrets::random_bytes10()?);
    Ok(format!("sr_{}", id.ulid()))
}

/// Trims a human label and rejects empty, control-character, or oversized values.
#[must_use]
pub fn clean_label(raw: &str) -> Option<String> {
    clean_label_max(raw, limits::MAX_LABEL_CHARS)
}

/// Trims a human label and rejects empty, control-character, or values exceeding `max_chars`.
#[must_use]
pub fn clean_label_max(raw: &str, max_chars: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > max_chars
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Validates a normalized handle (`1..=64` ASCII chars in `a-z`, `0-9`, `.`, `-`, `_`),
/// rejecting reserved dot path segments `.` and `..`.
#[must_use]
pub fn is_valid_handle(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw != "."
        && raw != ".."
        && raw.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.'
        })
}

/// Validates a password against the shared character floor and bcrypt UTF-8 byte ceiling.
///
/// # Errors
///
/// Returns a user-facing validation message when the password is too short or exceeds 72 bytes.
pub fn validate_password(raw: &str) -> Result<(), &'static str> {
    if raw.chars().count() < limits::MIN_PASSWORD_LEN {
        return Err("Password must be at least 12 characters.");
    }
    if raw.len() > limits::MAX_PASSWORD_BYTES {
        return Err("Password must be 72 bytes or fewer.");
    }
    Ok(())
}

/// Validates that `APP_URL` is a root-only HTTP(S) origin with no path prefix, query, fragment,
/// or userinfo, returning the normalized origin without a trailing slash.
///
/// # Errors
///
/// Returns a description of why the URL cannot be used as a root-only server origin.
pub fn validate_server_origin(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err("APP_URL must start with http:// or https://");
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("APP_URL must use http or https");
    }
    if rest.is_empty()
        || rest
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '?' | '#' | '\\'))
    {
        return Err("APP_URL contains invalid characters, userinfo, query, or fragment");
    }
    let rest_no_trailing = rest.strip_suffix('/').unwrap_or(rest);
    if rest_no_trailing.contains('/') {
        return Err("APP_URL must be a root origin without a path prefix");
    }
    if rest_no_trailing.is_empty() {
        return Err("APP_URL must include a host");
    }
    let (host, port) = if let Some(after_open) = rest_no_trailing.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return Err("APP_URL has an unclosed IPv6 host");
        };
        if ipv6.is_empty() {
            return Err("APP_URL has an empty IPv6 host");
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return Err("APP_URL has an invalid host suffix");
        };
        (format!("[{ipv6}]"), port)
    } else if let Some((h, p)) = rest_no_trailing.rsplit_once(':') {
        if h.is_empty() {
            return Err("APP_URL must include a host");
        }
        (h.to_ascii_lowercase(), Some(p))
    } else {
        (rest_no_trailing.to_ascii_lowercase(), None)
    };
    if let Some(p) = port {
        let parsed: u16 = p.parse().map_err(|_| "APP_URL has an invalid port")?;
        if parsed == 0 {
            return Err("APP_URL port must be non-zero");
        }
        let is_default = (scheme == "https" && parsed == 443) || (scheme == "http" && parsed == 80);
        if is_default {
            return Ok(format!("{scheme}://{host}"));
        }
        return Ok(format!("{scheme}://{host}:{parsed}"));
    }
    Ok(format!("{scheme}://{host}"))
}

/// Computes the canonical origins advertised by `GET /.well-known/agent-chat`:
/// canonical `APP_URL` first, followed by any valid non-wildcard host from
/// `AGENTCHAT_EXTRA_TRUSTED_HOSTS` (trimmed, lowercased, using `APP_URL`'s scheme, deduplicated).
#[must_use]
pub fn advertised_server_origins(app_url: &str, extra_trusted_hosts: Option<&str>) -> Vec<String> {
    let primary = validate_server_origin(app_url)
        .ok()
        .and_then(|validated| agentchat_protocol::canonical_server_url(&validated));
    let Some(primary) = primary else {
        return Vec::new();
    };
    let Some((scheme, _)) = primary.split_once("://") else {
        return vec![primary];
    };
    let mut origins = vec![primary.clone()];
    if let Some(raw_hosts) = extra_trusted_hosts {
        for raw in raw_hosts.split(',') {
            let host = raw.trim().to_ascii_lowercase();
            if host.is_empty() || host.contains('*') {
                continue;
            }
            let candidate = format!("{scheme}://{host}");
            if let Ok(validated) = validate_server_origin(&candidate)
                && let Some(canonical) = agentchat_protocol::canonical_server_url(&validated)
                && !origins.contains(&canonical)
            {
                origins.push(canonical);
            }
        }
    }
    origins
}

/// Validates a normalized email address (`local@domain.tld`, no whitespace or control chars).
#[must_use]
pub fn is_valid_email(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 255 || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Some((local, domain)) = raw.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    let mut labels = domain.split('.');
    let mut label_count = 0usize;
    for label in &mut labels {
        if label.is_empty() {
            return false;
        }
        label_count += 1;
    }
    label_count >= 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_trimmed_and_bounded() {
        assert_eq!(clean_label("  laptop ").as_deref(), Some("laptop"));
        assert_eq!(clean_label("   "), None);
        assert_eq!(clean_label("bad\u{1b}[31m"), None);
        assert_eq!(clean_label(&"x".repeat(limits::MAX_LABEL_CHARS + 1)), None);
    }

    #[test]
    fn handle_and_email_validation_rules() {
        assert!(is_valid_handle("alice_1.dev-2"));
        assert!(!is_valid_handle(""));
        assert!(!is_valid_handle("."));
        assert!(!is_valid_handle(".."));
        assert!(!is_valid_handle("Alice"));
        assert!(!is_valid_handle("bad handle"));
        assert!(!is_valid_handle(&"a".repeat(65)));

        assert!(is_valid_email("alice@example.com"));
        assert!(is_valid_email("a+tag@sub.example.co"));
        assert!(!is_valid_email("alice"));
        assert!(!is_valid_email("alice@localhost"));
        assert!(!is_valid_email("alice@.example.com"));
        assert!(!is_valid_email("alice@example."));
        assert!(!is_valid_email("alice@a@b.com"));
        assert!(!is_valid_email("alice @example.com"));
    }

    #[test]
    fn password_and_server_origin_validation() {
        assert!(validate_password(&"a".repeat(12)).is_ok());
        assert!(validate_password(&"a".repeat(72)).is_ok());
        assert!(validate_password(&"a".repeat(11)).is_err());
        assert!(validate_password(&"a".repeat(73)).is_err());
        // 19 4-byte emoji = 76 bytes (> 72), even though only 19 characters.
        assert!(validate_password(&"\u{1F600}".repeat(19)).is_err());
        assert!(validate_password(&"\u{1F600}".repeat(18)).is_ok());

        assert_eq!(
            validate_server_origin("https://Chat.Example.com/"),
            Ok("https://chat.example.com".to_owned())
        );
        assert_eq!(
            validate_server_origin("https://chat.example.com:443"),
            Ok("https://chat.example.com".to_owned())
        );
        assert_eq!(
            validate_server_origin("http://127.0.0.1:8080/"),
            Ok("http://127.0.0.1:8080".to_owned())
        );
        assert!(validate_server_origin("https://chat.example.com/team").is_err());
        assert!(validate_server_origin("https://chat.example.com?x=1").is_err());
        assert!(validate_server_origin("https://user@chat.example.com").is_err());
        assert!(validate_server_origin("ftp://chat.example.com").is_err());
    }

    #[test]
    fn advertised_server_origins_normalizes_dedupes_and_filters_wildcards() {
        assert_eq!(
            advertised_server_origins(
                "https://AgentChat.Link/",
                Some(
                    " agent-chat-production-aqqdz8.laravel.cloud, *, *.agentchat.link, , AGENTCHAT.LINK, agentchat.link:443, AGENT-CHAT-PRODUCTION-AQQDZ8.LARAVEL.CLOUD, bad/host, http://wrong.scheme, mirror.agentchat.link:8443 "
                )
            ),
            vec![
                "https://agentchat.link".to_owned(),
                "https://agent-chat-production-aqqdz8.laravel.cloud".to_owned(),
                "https://mirror.agentchat.link:8443".to_owned(),
            ]
        );
        assert_eq!(
            advertised_server_origins("http://127.0.0.1:8080/", Some("localhost:8080, *")),
            vec![
                "http://127.0.0.1:8080".to_owned(),
                "http://localhost:8080".to_owned(),
            ]
        );
        assert_eq!(
            advertised_server_origins("https://agentchat.link", None),
            vec!["https://agentchat.link".to_owned()]
        );
    }
}
