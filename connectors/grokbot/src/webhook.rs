//! The outbound half of the webhook door: one bounded HTTPS POST that never follows a redirect,
//! never uses a proxy, and never connects to an address that is not public.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use agentchat_connector_api::bots::{BotWebhook, is_blocked_webhook_ip};
use hmac::{Hmac, Mac as _};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::door::DoorError;

/// Carries `sha256=<hex HMAC-SHA256 of the body>` when the bot has a signing secret.
pub(crate) const SIGNATURE_HEADER: &str = "x-agentchat-signature";

/// Resolves names and drops every address a webhook must not reach. The connection uses exactly
/// the addresses returned here, so a name cannot change its answer after the check.
struct PublicOnly;

fn keep_public(addrs: impl Iterator<Item = SocketAddr>) -> Result<Vec<SocketAddr>, String> {
    let all: Vec<SocketAddr> = addrs.collect();
    if all.iter().any(|a| is_blocked_webhook_ip(a.ip())) {
        return Err("the webhook host resolves to an address that is not public".to_string());
    }
    Ok(all)
}

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            Ok(Box::new(keep_public(found)?.into_iter()) as Addrs)
        })
    }
}

#[allow(
    deprecated,
    reason = "ring is the workspace's only rustls provider; best-effort install so reqwest can build a client"
)]
pub(crate) fn client(timeout: Duration) -> Option<reqwest::Client> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(PublicOnly))
        .build()
        .ok()
}

fn sign(secret: &str, body: &[u8]) -> Option<String> {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(body);
    Some(format!(
        "sha256={}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

fn secret_header(value: &str) -> Result<HeaderValue, DoorError> {
    let mut header = HeaderValue::from_str(value)
        .map_err(|_| DoorError::Unreachable("webhook secret is not a valid header".to_string()))?;
    header.set_sensitive(true);
    Ok(header)
}

/// Posts `body`. Error texts never contain the URL, which is itself a secret.
pub(crate) async fn post(
    client: &reqwest::Client,
    url: &str,
    hook: &BotWebhook,
    body: &Value,
) -> Result<Value, DoorError> {
    let raw = body.to_string().into_bytes();
    let mut request = client.post(url).header(CONTENT_TYPE, "application/json");
    if let Some(token) = &hook.bearer {
        request = request.header(AUTHORIZATION, secret_header(&format!("Bearer {token}"))?);
    }
    if let Some(secret) = &hook.hmac_secret {
        let signature = sign(secret, &raw)
            .ok_or_else(|| DoorError::Unreachable("cannot sign the webhook".to_string()))?;
        request = request.header(SIGNATURE_HEADER, signature);
    }
    let response = request.body(raw).send().await.map_err(|e| {
        // A failed or timed-out connection sent nothing; after that the host may have it.
        if e.is_connect() || e.is_builder() {
            DoorError::Unreachable("the webhook host could not be reached".to_string())
        } else if e.is_timeout() {
            DoorError::Timeout
        } else {
            DoorError::Uncertain("the webhook connection broke".to_string())
        }
    })?;
    let status = response.status();
    if status.is_success() {
        Ok(json!({ "status": status.as_u16() }))
    } else {
        Err(DoorError::Rejected {
            code: i64::from(status.as_u16()),
            message: format!("webhook answered HTTP {}", status.as_u16()),
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    fn hook(bearer: Option<&str>, hmac: Option<&str>) -> BotWebhook {
        BotWebhook {
            url: "https://hooks.example.com/x".into(),
            bearer: bearer.map(Into::into),
            hmac_secret: hmac.map(Into::into),
        }
    }

    /// Answers one connection with `reply` (or never, when empty) and returns what it received.
    async fn server(reply: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            while !seen.ends_with(b"}") {
                let n = stream.read(&mut buf).await.unwrap();
                seen.extend_from_slice(&buf[..n]);
            }
            if reply.is_empty() {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            let _ = stream.write_all(reply.as_bytes()).await;
            String::from_utf8(seen).unwrap()
        });
        (url, task)
    }

    #[tokio::test]
    async fn posts_the_body_with_both_credentials() {
        let client = client(Duration::from_secs(5)).unwrap();
        let (url, seen) = server("HTTP/1.1 204 No Content\r\n\r\n").await;
        let body = json!({ "a": 1 });
        let out = post(&client, &url, &hook(Some("tok"), Some("key")), &body).await;
        assert_eq!(out, Ok(json!({ "status": 204 })));
        let seen = seen.await.unwrap();
        assert!(seen.starts_with("POST /hook HTTP/1.1\r\n"), "{seen}");
        assert!(seen.contains("authorization: Bearer tok\r\n"), "{seen}");
        assert!(
            seen.contains(&format!(
                "{SIGNATURE_HEADER}: {}\r\n",
                sign("key", b"{\"a\":1}").unwrap()
            )),
            "{seen}"
        );
        assert!(seen.ends_with("\r\n\r\n{\"a\":1}"), "{seen}");
    }

    #[test]
    fn signature_matches_a_known_hmac_vector() {
        // RFC 4231 test case 2.
        assert_eq!(
            sign("Jefe", b"what do ya want for nothing?").unwrap(),
            "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[tokio::test]
    async fn redirects_are_refused_and_silence_is_a_timeout() {
        let client = client(Duration::from_millis(300)).unwrap();
        let body = json!({});
        let (url, seen) =
            server("HTTP/1.1 307 Temporary Redirect\r\nlocation: http://127.0.0.1:1/\r\ncontent-length: 0\r\n\r\n")
                .await;
        let out = post(&client, &url, &hook(None, None), &body).await;
        assert!(
            matches!(out, Err(DoorError::Rejected { code: 307, .. })),
            "{out:?}"
        );
        seen.await.unwrap();

        let (url, _seen) = server("").await;
        let out = post(&client, &url, &hook(None, None), &body).await;
        assert_eq!(out, Err(DoorError::Timeout));
    }

    #[tokio::test]
    async fn names_that_resolve_to_this_machine_are_never_dialed() {
        let client = client(Duration::from_secs(5)).unwrap();
        let out = post(
            &client,
            "https://localhost/x",
            &hook(None, None),
            &json!({}),
        )
        .await;
        assert!(matches!(out, Err(DoorError::Unreachable(_))), "{out:?}");

        // One private answer among public ones poisons the whole name.
        let addr = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 0);
        assert!(keep_public([addr("1.1.1.1")].into_iter()).is_ok());
        assert!(keep_public([addr("1.1.1.1"), addr("10.0.0.1")].into_iter()).is_err());
    }
}
