//! Share-link handling for `agentchat open-url` / `agentchat connect`.
//!
//! Accepts:
//! - raw `https://<server>/s/<share>#v=1&k=<key>` links;
//! - canonical desktop handoffs `agentchat://open?server=<origin>&share=<id>#v=1&k=<key>`;
//! - legacy wrapped handoffs `agentchat://open?link=<percent-encoded https link>`.
//!
//! The `#fragment` key is validated locally and only ever handed to the local daemon; it is never
//! printed.

use agentchat_protocol::ShareLink;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkError {
    UnsupportedScheme,
    MissingLink,
    Invalid(String),
}

impl std::fmt::Display for LinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedScheme => write!(
                f,
                "only https:// share links and agentchat:// handoffs are supported"
            ),
            Self::MissingLink => write!(f, "the agentchat:// link does not contain a share link"),
            Self::Invalid(e) => write!(f, "this is not a valid share link ({e})"),
        }
    }
}

/// Decodes `%XX` escapes (and `+` as space) in a URL query component.
#[must_use]
pub fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = raw.get(i + 1..i + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn is_loopback_http(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("http://") else {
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

fn is_allowed_share_origin(raw: &str) -> bool {
    raw.starts_with("https://") || is_loopback_http(raw)
}

/// Normalizes `raw` to a validated `https://` (or loopback `http://`) share link.
///
/// # Errors
/// Unsupported schemes, missing or malformed links.
pub fn share_url(raw: &str, scheme: &str) -> Result<String, LinkError> {
    let raw = raw.trim();
    if is_allowed_share_origin(raw) {
        let parsed = ShareLink::parse_url(raw).map_err(|e| LinkError::Invalid(e.to_string()))?;
        return Ok(parsed.to_https_url());
    }
    let Some(rest) = raw.strip_prefix(&format!("{scheme}:")) else {
        return Err(LinkError::UnsupportedScheme);
    };
    let before_fragment = rest.split_once('#').map_or(rest, |(head, _)| head);
    let query = before_fragment
        .split_once('?')
        .map(|(_, q)| q)
        .ok_or(LinkError::MissingLink)?;
    if let Some(link) = query.split('&').find_map(|kv| kv.strip_prefix("link=")) {
        let decoded = percent_decode(link).ok_or(LinkError::MissingLink)?;
        if !is_allowed_share_origin(&decoded) {
            return Err(LinkError::UnsupportedScheme);
        }
        let parsed =
            ShareLink::parse_url(&decoded).map_err(|e| LinkError::Invalid(e.to_string()))?;
        return Ok(parsed.to_https_url());
    }
    let parsed = ShareLink::parse_url(raw).map_err(|e| LinkError::Invalid(e.to_string()))?;
    if !is_allowed_share_origin(&parsed.server) {
        return Err(LinkError::UnsupportedScheme);
    }
    Ok(parsed.to_https_url())
}

#[cfg(test)]
mod tests {
    use agentchat_protocol::ShareId;

    use super::*;

    fn sample_link() -> ShareLink {
        ShareLink {
            server: "https://chat.example.com".to_string(),
            share: ShareId::from_timestamp_and_random(1_765_000_000_000, [7u8; 10]),
            secret: [0x42; 32],
        }
    }

    #[test]
    fn decodes_percent_escapes() {
        assert_eq!(percent_decode("a%2Fb+c").as_deref(), Some("a/b c"));
        assert_eq!(percent_decode("%zz"), None);
        assert_eq!(percent_decode("%4"), None);
    }

    #[test]
    fn accepts_https_and_both_custom_scheme_handoff_formats() {
        let link = sample_link();
        let https = link.to_https_url();
        assert_eq!(share_url(&https, "agentchat").unwrap(), https);

        let (_, fragment) = https.split_once('#').unwrap();
        let canonical_handoff = format!(
            "agentchat://open?server=https%3A%2F%2Fchat.example.com&share={}#{fragment}",
            link.share
        );
        assert_eq!(share_url(&canonical_handoff, "agentchat").unwrap(), https);

        let wrapped = format!(
            "agentchat://open?link={}",
            https
                .replace(':', "%3A")
                .replace('/', "%2F")
                .replace('#', "%23")
                .replace('&', "%26")
                .replace('=', "%3D")
        );
        assert_eq!(share_url(&wrapped, "agentchat").unwrap(), https);
    }

    #[test]
    fn rejects_foreign_schemes_and_insecure_handoffs() {
        let link = sample_link();
        let https = link.to_https_url();
        let (_, fragment) = https.split_once('#').unwrap();
        assert_eq!(
            share_url("file:///etc/passwd", "agentchat"),
            Err(LinkError::UnsupportedScheme)
        );
        assert_eq!(
            share_url("http://x/s/y#k", "agentchat"),
            Err(LinkError::UnsupportedScheme)
        );
        assert_eq!(
            share_url("agentchat://open", "agentchat"),
            Err(LinkError::MissingLink)
        );
        assert_eq!(
            share_url("agentchat://open?link=http%3A%2F%2Fevil", "agentchat"),
            Err(LinkError::UnsupportedScheme)
        );
        assert_eq!(
            share_url(
                &format!(
                    "agentchat://open?server=http%3A%2F%2Fevil.example&share={}#{fragment}",
                    link.share
                ),
                "agentchat"
            ),
            Err(LinkError::UnsupportedScheme)
        );
        assert!(matches!(
            share_url("https://chat.example.com/not-a-share", "agentchat"),
            Err(LinkError::Invalid(_))
        ));
    }

    #[test]
    fn accepts_loopback_http_and_rejects_remote_http() {
        let mut local = sample_link();
        local.server = "http://127.0.0.1:8080".to_string();
        let url = local.to_https_url();
        assert_eq!(share_url(&url, "agentchat").unwrap(), url);

        let mut localhost = sample_link();
        localhost.server = "http://localhost:3000".to_string();
        let lh_url = localhost.to_https_url();
        assert_eq!(share_url(&lh_url, "agentchat").unwrap(), lh_url);

        let mut remote = sample_link();
        remote.server = "http://192.168.1.10:8080".to_string();
        assert_eq!(
            share_url(&remote.to_https_url(), "agentchat"),
            Err(LinkError::UnsupportedScheme)
        );
    }
}
