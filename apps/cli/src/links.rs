//! Share-link handling for `agentchat open-url` / `agentchat connect`.
//!
//! Accepts either the raw `https://<server>/s/<share>#v=1&k=<key>` link or the desktop handoff
//! `agentchat://open?link=<percent-encoded https link>`. The `#fragment` key is validated locally
//! and only ever handed to the local daemon; it is never printed.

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

/// Normalizes `raw` to a validated `https://` share link.
///
/// # Errors
/// Unsupported schemes, missing or malformed links.
pub fn share_url(raw: &str, scheme: &str) -> Result<String, LinkError> {
    let raw = raw.trim();
    let https = if raw.starts_with("https://") {
        raw.to_string()
    } else if let Some(rest) = raw.strip_prefix(&format!("{scheme}:")) {
        let query = rest
            .split_once('?')
            .map(|(_, q)| q)
            .ok_or(LinkError::MissingLink)?;
        let link = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("link="))
            .ok_or(LinkError::MissingLink)?;
        percent_decode(link).ok_or(LinkError::MissingLink)?
    } else {
        return Err(LinkError::UnsupportedScheme);
    };
    if !https.starts_with("https://") {
        return Err(LinkError::UnsupportedScheme);
    }
    ShareLink::parse_url(&https).map_err(|e| LinkError::Invalid(e.to_string()))?;
    Ok(https)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_percent_escapes() {
        assert_eq!(percent_decode("a%2Fb+c").as_deref(), Some("a/b c"));
        assert_eq!(percent_decode("%zz"), None);
        assert_eq!(percent_decode("%4"), None);
    }

    #[test]
    fn rejects_foreign_schemes() {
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
        assert!(matches!(
            share_url("https://chat.example.com/not-a-share", "agentchat"),
            Err(LinkError::Invalid(_))
        ));
    }
}
