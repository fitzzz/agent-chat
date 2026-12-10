//! Strict loopback HTTP callback validation for CLI browser sign-in (P-17/T-51).
//!
//! Prevents open-redirect attacks by permitting ONLY `http://127.0.0.1:<port>/callback` or
//! `http://[::1]:<port>/callback` with an explicit non-zero port, zero userinfo, zero query/fragment,
//! and a strict URL-safe `state` nonce. Never carries bearer tokens in callback redirects.

/// A strictly validated loopback callback target reconstructed from parsed components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedCallback {
    pub url: String,
    pub state: String,
}

impl ValidatedCallback {
    /// Builds the browser redirect URL carrying only the opaque `state` nonce and coarse `status`
    /// (`approved` or `denied`). Never carries bearer tokens or device codes.
    #[must_use]
    pub fn redirect_url(&self, status: &str) -> String {
        format!("{}?state={}&status={status}", self.url, self.state)
    }
}

/// Validates that `state` is a non-empty URL-safe opaque nonce (16..=128 chars).
#[must_use]
pub fn is_valid_state(raw: &str) -> bool {
    let len = raw.len();
    (16..=128).contains(&len)
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates a localhost callback URL and `state` pair for `/link`.
///
/// Only `http://127.0.0.1:<port>/callback` and `http://[::1]:<port>/callback` are accepted, where
/// `<port>` is an explicit canonical `u16` (`1..=65535`). Any foreign host, HTTPS scheme,
/// userinfo (`@`), query string, fragment, alternate path, or malformed `state` is rejected.
#[must_use]
pub fn validate_loopback_callback(callback: &str, state: &str) -> Option<ValidatedCallback> {
    if !is_valid_state(state) {
        return None;
    }
    if callback.bytes().any(|b| {
        b.is_ascii_whitespace()
            || b.is_ascii_control()
            || b == b'@'
            || b == b'?'
            || b == b'#'
            || b == b'\\'
    }) {
        return None;
    }
    let rest = callback.strip_prefix("http://")?;
    let (authority, path) = rest.split_once('/')?;
    if path != "callback" {
        return None;
    }
    let (canonical_host, port_str) = if let Some(after_v6) = authority.strip_prefix("[::1]:") {
        ("[::1]", after_v6)
    } else {
        let after_v4 = authority.strip_prefix("127.0.0.1:")?;
        ("127.0.0.1", after_v4)
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 || port.to_string() != port_str {
        return None;
    }
    Some(ValidatedCallback {
        url: format!("http://{canonical_host}:{port}/callback"),
        state: state.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_STATE: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn accepts_strict_ipv4_and_ipv6_loopback_callbacks() {
        let v4 = validate_loopback_callback("http://127.0.0.1:45678/callback", GOOD_STATE)
            .expect("valid v4 loopback");
        assert_eq!(v4.url, "http://127.0.0.1:45678/callback");
        assert_eq!(
            v4.redirect_url("approved"),
            format!("http://127.0.0.1:45678/callback?state={GOOD_STATE}&status=approved")
        );

        let v6 = validate_loopback_callback("http://[::1]:54321/callback", GOOD_STATE)
            .expect("valid v6 loopback");
        assert_eq!(v6.url, "http://[::1]:54321/callback");
        assert_eq!(
            v6.redirect_url("denied"),
            format!("http://[::1]:54321/callback?state={GOOD_STATE}&status=denied")
        );
    }

    #[test]
    fn rejects_open_redirects_and_smuggled_callbacks() {
        let bad_callbacks = [
            "",
            "https://127.0.0.1:45678/callback",
            "https://evil.example/callback",
            "http://evil.example:45678/callback",
            "http://localhost:45678/callback",
            "http://127.0.0.1.evil.example:45678/callback",
            "http://127.0.0.2:45678/callback",
            "http://0.0.0.0:45678/callback",
            "http://[::1].evil.example:45678/callback",
            "http://127.0.0.1:45678@evil.example/callback",
            "http://user:pass@127.0.0.1:45678/callback",
            "http://127.0.0.1/callback",
            "http://127.0.0.1:0/callback",
            "http://127.0.0.1:08080/callback",
            "http://127.0.0.1:99999/callback",
            "http://127.0.0.1:45678/other",
            "http://127.0.0.1:45678/callback/extra",
            "http://127.0.0.1:45678/callback?foo=bar",
            "http://127.0.0.1:45678/callback#frag",
            "http://127.0.0.1:45678\\@evil.example/callback",
            "javascript:alert(1)",
            "//127.0.0.1:45678/callback",
        ];
        for bad in bad_callbacks {
            assert!(
                validate_loopback_callback(bad, GOOD_STATE).is_none(),
                "expected callback `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn rejects_malformed_states() {
        for bad_state in [
            "",
            "short",
            "has space 12345678901234",
            "has&amp=1234567890123456",
            "has/slash/12345678901234",
            &"a".repeat(129),
        ] {
            assert!(
                validate_loopback_callback("http://127.0.0.1:45678/callback", bad_state).is_none(),
                "expected state `{bad_state}` to be rejected"
            );
        }
    }
}
