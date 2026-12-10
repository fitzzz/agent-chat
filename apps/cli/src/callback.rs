//! Ephemeral localhost HTTP callback listener for browser sign-in (P-17/T-51).
//!
//! Binds `127.0.0.1:0`, mints a 32-byte random hex `state` nonce, builds the `/link` browser URL
//! carrying `callback` and `state`, and serves a single-shot HTML confirmation page once the
//! server redirects the browser back after approval or denial. Never receives bearer tokens in
//! query strings (the daemon claims the bearer token over the authenticated RFC 8628 poll).

use std::time::Duration;

use agentchat_platform_api::{SurfaceLauncher as _, SurfaceRequest};
use agentchat_platform_portable::{BrowserSurfaceLauncher, random_32, to_hex};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

use crate::CliError;

const MAX_HTTP_HEAD_BYTES: usize = 8 * 1024;
const CONN_READ_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallbackOutcome {
    Approved,
    Denied,
}

#[derive(Debug)]
pub struct CallbackListener {
    listener: TcpListener,
    port: u16,
    state: String,
}

impl CallbackListener {
    /// Binds an ephemeral loopback listener on `127.0.0.1:0` with a 32-byte random hex `state`.
    pub async fn bind() -> Result<Self, CliError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| CliError::Io(format!("bind localhost callback listener: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| CliError::Io(format!("read callback listener port: {e}")))?
            .port();
        let bytes =
            random_32().map_err(|e| CliError::Io(format!("generate callback state nonce: {e}")))?;
        Ok(Self {
            listener,
            port,
            state: to_hex(&bytes),
        })
    }

    #[cfg(test)]
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    #[cfg(test)]
    #[must_use]
    pub fn state(&self) -> &str {
        &self.state
    }

    #[must_use]
    pub fn callback_url(&self) -> String {
        format!("http://127.0.0.1:{}/callback", self.port)
    }

    /// Builds `<verification_uri>?code=<code>&callback=<encoded>&state=<nonce>`.
    #[must_use]
    pub fn build_browser_url(&self, verification_uri: &str, user_code: &str) -> String {
        let sep = if verification_uri.contains('?') {
            '&'
        } else {
            '?'
        };
        format!(
            "{verification_uri}{sep}code={}&callback={}&state={}",
            percent_encode(user_code),
            percent_encode(&self.callback_url()),
            percent_encode(&self.state),
        )
    }

    /// Accepts HTTP requests on the loopback port until a request arrives on `/callback` whose
    /// `state` matches this listener's nonce and carries `status=approved` or `status=denied`.
    pub async fn wait_for_decision(self) -> Result<CallbackOutcome, CliError> {
        loop {
            let (mut stream, _) = self
                .listener
                .accept()
                .await
                .map_err(|e| CliError::Io(format!("accept callback connection: {e}")))?;
            let Some(request_line) = read_request_line(&mut stream).await else {
                continue;
            };
            match parse_callback_request(&request_line, &self.state) {
                ParsedRequest::Approved => {
                    write_html_response(
                        &mut stream,
                        "200 OK",
                        "Signed in",
                        "Signed in to Agent Chat. You can close this tab.",
                    )
                    .await;
                    return Ok(CallbackOutcome::Approved);
                }
                ParsedRequest::Denied => {
                    write_html_response(
                        &mut stream,
                        "200 OK",
                        "Sign-in declined",
                        "Sign-in declined. You can close this tab.",
                    )
                    .await;
                    return Ok(CallbackOutcome::Denied);
                }
                ParsedRequest::InvalidState => {
                    write_html_response(
                        &mut stream,
                        "400 Bad Request",
                        "Invalid callback",
                        "Invalid sign-in callback state. Return to your terminal and try again.",
                    )
                    .await;
                }
                ParsedRequest::NotFound => {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            }
        }
    }
}

/// Opens `url` in the user's default browser via the portable surface launcher.
pub async fn open_in_browser(url: &str) -> Result<(), String> {
    BrowserSurfaceLauncher
        .open(SurfaceRequest::Web {
            url: url.to_owned(),
        })
        .await
        .map_err(|e| e.to_string())
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedRequest {
    Approved,
    Denied,
    InvalidState,
    NotFound,
}

fn parse_callback_request(request_line: &str, expected_state: &str) -> ParsedRequest {
    let mut parts = request_line.split_whitespace();
    let Some(method) = parts.next() else {
        return ParsedRequest::NotFound;
    };
    let Some(target) = parts.next() else {
        return ParsedRequest::NotFound;
    };
    if method != "GET" {
        return ParsedRequest::NotFound;
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    if path != "/callback" {
        return ParsedRequest::NotFound;
    }
    let mut state: Option<String> = None;
    let mut status: Option<String> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "state" {
                state = Some(percent_decode(v));
            } else if k == "status" {
                status = Some(percent_decode(v));
            }
        }
    }
    if state.as_deref() != Some(expected_state) {
        return ParsedRequest::InvalidState;
    }
    match status.as_deref() {
        Some("approved") => ParsedRequest::Approved,
        Some("denied") => ParsedRequest::Denied,
        _ => ParsedRequest::InvalidState,
    }
}

async fn read_request_line(stream: &mut tokio::net::TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let read_res = tokio::time::timeout(CONN_READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            let take = n.min(MAX_HTTP_HEAD_BYTES.saturating_sub(buf.len()));
            buf.extend_from_slice(&chunk[..take]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_HTTP_HEAD_BYTES {
                break;
            }
        }
        Some(())
    })
    .await
    .ok()
    .flatten();
    read_res?;
    let text = String::from_utf8_lossy(&buf);
    text.lines().next().map(str::to_owned)
}

async fn write_html_response(
    stream: &mut tokio::net::TcpStream,
    status_line: &str,
    title: &str,
    message: &str,
) {
    let body = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{title} | Agent Chat</title>\
         <style>body{{margin:0;min-height:100vh;display:grid;place-items:center;\
         background:#ffffff;color:#171717;font:15px/1.5 -apple-system,BlinkMacSystemFont,\
         \"Segoe UI\",Inter,sans-serif;}}main{{max-width:420px;padding:32px;border:1px solid #eaeaea;\
         border-radius:7px;text-align:center;}}h1{{margin:0 0 8px;font-size:20px;font-weight:650;\
         letter-spacing:-0.02em;}}p{{margin:0;color:#666666;}}</style></head>\
         <body><main><h1>{title}</h1><p>{message}</p></main></body></html>"
    );
    let response = format!(
        "HTTP/1.1 {status_line}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
}

/// RFC 3986 unreserved-only percent-encoding for query parameter values.
#[must_use]
pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_encoded_browser_url_and_parses_states() {
        assert_eq!(
            percent_encode("http://127.0.0.1:45678/callback"),
            "http%3A%2F%2F127.0.0.1%3A45678%2Fcallback"
        );
        assert_eq!(
            parse_callback_request(
                "GET /callback?state=abc123&status=approved HTTP/1.1",
                "abc123"
            ),
            ParsedRequest::Approved
        );
        assert_eq!(
            parse_callback_request(
                "GET /callback?state=abc123&status=denied HTTP/1.1",
                "abc123"
            ),
            ParsedRequest::Denied
        );
        assert_eq!(
            parse_callback_request(
                "GET /callback?state=wrong&status=approved HTTP/1.1",
                "abc123"
            ),
            ParsedRequest::InvalidState
        );
        assert_eq!(
            parse_callback_request("GET /favicon.ico HTTP/1.1", "abc123"),
            ParsedRequest::NotFound
        );
    }

    #[tokio::test]
    async fn loopback_listener_ignores_bad_state_and_serves_confirmation_html() {
        let listener = CallbackListener::bind().await.expect("bind");
        let port = listener.port();
        let state = listener.state().to_owned();
        assert_eq!(state.len(), 64);
        assert!(
            listener
                .build_browser_url("https://chat.test/link", "BCDF-GHJK")
                .contains(&format!("http%3A%2F%2F127.0.0.1%3A{port}%2Fcallback"))
        );

        let task = tokio::spawn(listener.wait_for_decision());

        // Stray request with wrong state gets 400 and does NOT finish the listener.
        let mut bad = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        bad.write_all(
            b"GET /callback?state=forged&status=approved HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        .await
        .expect("write");
        let mut bad_resp = String::new();
        bad.read_to_string(&mut bad_resp).await.expect("read");
        assert!(bad_resp.starts_with("HTTP/1.1 400 Bad Request"));

        // Valid state gets 200 OK with clean HTML confirmation and resolves Approved.
        let mut good = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        good.write_all(
            format!(
                "GET /callback?state={state}&status=approved HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write");
        let mut good_resp = String::new();
        good.read_to_string(&mut good_resp).await.expect("read");
        assert!(good_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(good_resp.contains("Signed in to Agent Chat. You can close this tab."));
        assert!(!good_resp.contains('—'));

        let outcome = task.await.expect("join").expect("outcome");
        assert_eq!(outcome, CallbackOutcome::Approved);
    }
}
