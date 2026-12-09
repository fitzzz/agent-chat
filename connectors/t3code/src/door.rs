//! T3 Code local `/ws` door: a minimal RFC 6455 client (loopback only) carrying JSON-RPC-style
//! `{id, method, params}` requests. Server pushes without our id are ignored, never answered.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DoorError {
    Rejected { code: i64, message: String },
    Timeout,
    Unreachable(String),
    Drift(String),
}

#[async_trait]
pub(crate) trait Door: Send + Sync {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError>;
}

/// Parsed `ws://<loopback>:<port>/<path>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WsUrl {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
}

impl WsUrl {
    pub(crate) fn parse(raw: &str) -> Result<Self, DoorError> {
        let rest = raw.strip_prefix("ws://").ok_or_else(|| {
            DoorError::Unreachable("T3 Code door is ws:// loopback only".to_string())
        })?;
        let (authority, path) = rest
            .split_once('/')
            .map_or((rest, "/".to_string()), |(a, p)| (a, format!("/{p}")));
        let (host, port) = authority
            .rsplit_once(':')
            .and_then(|(h, p)| Some((h.to_string(), p.parse::<u16>().ok()?)))
            .ok_or_else(|| DoorError::Unreachable(format!("bad ws url `{raw}`")))?;
        if !matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
            return Err(DoorError::Unreachable(format!("`{host}` is not loopback")));
        }
        Ok(Self { host, port, path })
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    for chunk in out.chunks_mut(8) {
        let mut h = RandomState::new().build_hasher();
        h.write_usize(chunk.as_ptr() as usize);
        let v = h.finish().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
    out
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Encodes one masked client text frame.
pub(crate) fn encode_text_frame(payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut frame = vec![0x81];
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | u8::try_from(len).unwrap_or(0));
    } else if let Ok(l16) = u16::try_from(len) {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&l16.to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    frame
}

const MAX_FRAME: u64 = 4 * 1024 * 1024;

/// Reads one (unmasked, server) frame: `(fin, opcode, payload)`.
async fn read_frame(stream: &mut TcpStream) -> Result<(bool, u8, Vec<u8>), DoorError> {
    let io = |e: std::io::Error| DoorError::Drift(e.to_string());
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.map_err(io)?;
    let fin = head[0] & 0x80 != 0;
    let opcode = head[0] & 0x0f;
    let masked = head[1] & 0x80 != 0;
    let mut len = u64::from(head[1] & 0x7f);
    if len == 126 {
        let mut b = [0u8; 2];
        stream.read_exact(&mut b).await.map_err(io)?;
        len = u64::from(u16::from_be_bytes(b));
    } else if len == 127 {
        let mut b = [0u8; 8];
        stream.read_exact(&mut b).await.map_err(io)?;
        len = u64::from_be_bytes(b);
    }
    if len > MAX_FRAME {
        return Err(DoorError::Drift("frame too large".to_string()));
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).await.map_err(io)?;
    }
    let mut payload = vec![0u8; usize::try_from(len).unwrap_or(0)];
    stream.read_exact(&mut payload).await.map_err(io)?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Ok((fin, opcode, payload))
}

pub(crate) struct WsDoor {
    pub(crate) url: WsUrl,
    pub(crate) bearer: Option<String>,
    pub(crate) timeout_ms: u64,
}

impl core::fmt::Debug for WsDoor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WsDoor")
            .field("url", &self.url)
            .finish_non_exhaustive()
    }
}

impl WsDoor {
    async fn connect(&self) -> Result<TcpStream, DoorError> {
        let host = if self.url.host == "[::1]" {
            "::1"
        } else {
            self.url.host.as_str()
        };
        let mut stream = TcpStream::connect((host, self.url.port))
            .await
            .map_err(|e| DoorError::Unreachable(e.to_string()))?;
        let key = base64(&random_bytes::<16>());
        let auth = self
            .bearer
            .as_ref()
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n{auth}\r\n",
            self.url.path, self.url.host, self.url.port
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| DoorError::Unreachable(e.to_string()))?;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() > 16 * 1024 {
                return Err(DoorError::Drift("oversized upgrade response".to_string()));
            }
            stream
                .read_exact(&mut byte)
                .await
                .map_err(|e| DoorError::Unreachable(e.to_string()))?;
            head.push(byte[0]);
        }
        let status = String::from_utf8_lossy(&head);
        if !status.starts_with("HTTP/1.1 101") {
            let line = status.lines().next().unwrap_or_default().to_string();
            return Err(if line.contains(" 401") || line.contains(" 403") {
                DoorError::Rejected {
                    code: 401,
                    message: line,
                }
            } else {
                DoorError::Unreachable(format!("upgrade refused: {line}"))
            });
        }
        Ok(stream)
    }
}

#[async_trait]
impl Door for WsDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        let mut request_sent = false;
        let exchange = async {
            let mut stream = self.connect().await?;
            let request = json!({ "id": 1, "method": method, "params": params }).to_string();
            let frame = encode_text_frame(request.as_bytes(), random_bytes::<4>());
            // Once we start writing the request frame, bytes may reach the server; any timeout
            // from this point onward must return `DoorError::Timeout` (mapped to `Uncertain`).
            request_sent = true;
            stream
                .write_all(&frame)
                .await
                .map_err(|e| DoorError::Unreachable(e.to_string()))?;
            let mut text = Vec::new();
            loop {
                let (fin, opcode, payload) = read_frame(&mut stream).await?;
                match opcode {
                    0x0 | 0x1 => {
                        if opcode == 0x1 && !text.is_empty() {
                            return Err(DoorError::Drift(
                                "new text frame before prior fragmented message finished"
                                    .to_string(),
                            ));
                        }
                        if text.len().saturating_add(payload.len()) as u64 > MAX_FRAME {
                            return Err(DoorError::Drift(
                                "fragmented message too large".to_string(),
                            ));
                        }
                        text.extend_from_slice(&payload);
                        if !fin {
                            continue;
                        }
                        let msg: Value = serde_json::from_slice(&text).map_err(|e| {
                            DoorError::Drift(format!("non-JSON WebSocket text frame: {e}"))
                        })?;
                        text.clear();
                        if msg.get("id").and_then(Value::as_u64) != Some(1) {
                            continue; // pushes / server requests are never answered
                        }
                        if let Some(err) = msg.get("error") {
                            return Err(DoorError::Rejected {
                                code: err.get("code").and_then(Value::as_i64).unwrap_or(-32_000),
                                message: err
                                    .get("message")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_string(),
                            });
                        }
                        return msg.get("result").cloned().ok_or_else(|| {
                            DoorError::Drift("response without result".to_string())
                        });
                    }
                    0x8 => return Err(DoorError::Drift("server closed the socket".to_string())),
                    0x9 => {
                        let mut pong = encode_text_frame(&payload, random_bytes::<4>());
                        pong[0] = 0x8A;
                        let _ = stream.write_all(&pong).await;
                    }
                    _ => {}
                }
            }
        };
        match tokio::time::timeout(Duration::from_millis(self.timeout_ms), exchange).await {
            Ok(result) => result,
            Err(_) if request_sent => Err(DoorError::Timeout),
            Err(_) => Err(DoorError::Unreachable(format!(
                "websocket connect/upgrade timed out after {} ms",
                self.timeout_ms
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn ws_url_is_loopback_only() {
        assert_eq!(
            WsUrl::parse("ws://127.0.0.1:3773/ws").unwrap(),
            WsUrl {
                host: "127.0.0.1".into(),
                port: 3773,
                path: "/ws".into()
            }
        );
        assert!(WsUrl::parse("ws://example.com:80/ws").is_err());
        assert!(WsUrl::parse("wss://127.0.0.1:443/ws").is_err());
    }

    #[test]
    fn frames_are_masked() {
        let f = encode_text_frame(b"hi", [1, 2, 3, 4]);
        assert_eq!(f, vec![0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]);
        let long = encode_text_frame(&[0u8; 300], [0; 4]);
        assert_eq!(&long[..4], &[0x81, 0x80 | 126, 1, 44]);
    }

    #[tokio::test]
    async fn ws_door_round_trip_against_loopback_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            let req = String::from_utf8(head).unwrap();
            assert!(req.contains("Authorization: Bearer t3-local"));
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await.unwrap();
            let (fin, op, payload) = read_frame(&mut s).await.unwrap();
            assert!(fin);
            assert_eq!(op, 1);
            let msg: Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(msg["method"], "orchestration.getSnapshot");
            for body in [
                json!({"type": "push", "channel": "orchestration.domainEvent"}),
                json!({"id": 1, "result": {"threads": []}}),
            ] {
                let bytes = body.to_string().into_bytes();
                let mut frame = vec![0x81, u8::try_from(bytes.len()).unwrap()];
                frame.extend(bytes);
                s.write_all(&frame).await.unwrap();
            }
        });
        let door = WsDoor {
            url: WsUrl::parse(&format!("ws://127.0.0.1:{port}/ws")).unwrap(),
            bearer: Some("t3-local".to_string()),
            timeout_ms: 2_000,
        };
        let got = door
            .call("orchestration.getSnapshot", json!({}))
            .await
            .unwrap();
        assert_eq!(got, json!({"threads": []}));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ws_door_times_out_during_connect_handshake_as_unreachable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
            // Hold the socket open without sending an HTTP 101 upgrade response.
            tokio::time::sleep(Duration::from_millis(500)).await;
        });
        let door = WsDoor {
            url: WsUrl::parse(&format!("ws://127.0.0.1:{port}/ws")).unwrap(),
            bearer: None,
            timeout_ms: 80,
        };
        let err = door
            .call("orchestration.dispatchCommand", json!({}))
            .await
            .unwrap_err();
        assert!(
            matches!(err, DoorError::Unreachable(_)),
            "pre-send connect timeout must be Unreachable (not Timeout/Uncertain), got {err:?}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn ws_door_enforces_single_end_to_end_deadline_returning_timeout_after_send() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            // Consume part of the single end-to-end deadline during handshake.
            tokio::time::sleep(Duration::from_millis(70)).await;
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await.unwrap();
            let _ = read_frame(&mut s).await;
            // Exceed the remaining end-to-end deadline after receiving the request.
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let door = WsDoor {
            url: WsUrl::parse(&format!("ws://127.0.0.1:{port}/ws")).unwrap(),
            bearer: None,
            timeout_ms: 120,
        };
        let err = door
            .call("orchestration.dispatchCommand", json!({}))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            DoorError::Timeout,
            "post-send timeout must return DoorError::Timeout (mapped to Uncertain)"
        );
        server.abort();
    }
}
