//! Extractors for the frozen `agentchat-server-contract` DTOs.
//!
//! The contract types live in a Ring-0 crate and cannot carry `#[laravel::input]` validation
//! attributes, so these extractors deserialize them strictly and answer malformed input with a
//! `422` (or `413` for oversized bodies) through Laravel's error rendering.

use laravel::axum::body::{Body, to_bytes};
use laravel::axum::extract::{FromRequest, FromRequestParts};
use laravel::axum::http::Request as HttpRequest;
use laravel::axum::http::request::Parts;
use serde::de::DeserializeOwned;

/// Request bodies above 1 MiB are refused before parsing (envelopes are capped at 256 KiB).
pub const MAX_JSON_BODY_BYTES: usize = 1_048_576;

/// A JSON request body deserialized into a contract DTO.
#[derive(Debug)]
pub struct ApiJson<T>(pub T);

impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = laravel::Error;

    async fn from_request(request: HttpRequest<Body>, _state: &S) -> Result<Self, Self::Rejection> {
        let bytes = to_bytes(request.into_body(), MAX_JSON_BODY_BYTES)
            .await
            .map_err(|_| laravel::abort_with(413, "the request body is too large"))?;
        serde_json::from_slice(&bytes)
            .map(ApiJson)
            .map_err(|error| laravel::abort_with(422, format!("invalid request body: {error}")))
    }
}

/// Query-string parameters with typed accessors that answer bad values with a `422`.
#[derive(Debug, Default)]
pub struct QueryParams(pub std::collections::HashMap<String, String>);

impl QueryParams {
    #[must_use]
    pub fn parse(query: &str) -> Self {
        Self(
            query
                .split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| {
                    let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                    (percent_decode(key), percent_decode(value))
                })
                .collect(),
        )
    }

    #[must_use]
    pub fn string(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    /// An optional unsigned integer parameter.
    ///
    /// # Errors
    ///
    /// `422` when the parameter is present but not an unsigned integer.
    pub fn u64(&self, name: &str) -> laravel::Result<Option<u64>> {
        self.0
            .get(name)
            .map(|raw| {
                raw.parse::<u64>().map_err(|_| {
                    laravel::abort_with(422, format!("`{name}` must be an unsigned integer"))
                })
            })
            .transpose()
    }
}

impl<S> FromRequestParts<S> for QueryParams
where
    S: Send + Sync,
{
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self::parse(parts.uri.query().unwrap_or_default()))
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                match (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                    (Some(hi), Some(lo)) => {
                        out.push(hi << 4 | lo);
                        i += 2;
                    }
                    _ => out.push(b'%'),
                }
            }
            byte => out.push(byte),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_handles_plus_escapes_and_truncation() {
        assert_eq!(percent_decode("a+b%20c"), "a b c");
        assert_eq!(percent_decode("%7Ex"), "~x");
        assert_eq!(percent_decode("bad%2"), "bad%2");
        assert_eq!(percent_decode("%zz"), "%zz");
    }

    #[test]
    fn query_params_parse_and_type_check() {
        let params = QueryParams::parse("after=25&q=ali+b&wait=x&flag");
        assert_eq!(params.u64("after").unwrap(), Some(25));
        assert_eq!(params.string("q"), Some("ali b"));
        assert!(params.u64("wait").is_err());
        assert_eq!(params.u64("missing").unwrap(), None);
        assert_eq!(params.string("flag"), Some(""));
    }
}
