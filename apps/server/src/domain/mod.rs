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
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > limits::MAX_LABEL_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Validates a normalized handle (`1..=64` ASCII chars in `a-z`, `0-9`, `.`, `-`, `_`).
#[must_use]
pub fn is_valid_handle(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.'
        })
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
}
