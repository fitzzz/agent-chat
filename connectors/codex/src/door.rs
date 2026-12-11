//! `codex app-server` control door (RFC 6455 WebSocket over `LocalIpc` or authenticated loopback
//! `ws://127.0.0.1`) plus the socket-free `codex queue` CLI door for standalone `--no-daemon` and
//! native Windows sessions.
//!
//! Every WebSocket connection performs an HTTP/1.1 101 upgrade (omitting any browser `Origin`
//! header), runs `initialize` (`capabilities.experimentalApi = true`) / `initialized`, sends
//! exactly one JSON-RPC lite request, and reads until the matching response. Server-initiated
//! requests — including `item/commandExecution/requestApproval` and every other approval prompt
//! belonging to the session's owner — are NEVER answered: nothing except our own request and
//! RFC 6455 pong frames is ever written.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher as _, Hasher as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agentchat_connector_api::{ConnectorEnv, SpawnRequest};
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

/// Maximum single WebSocket message size accepted (16 MiB, matching Codex app-server's header).
pub(crate) const MAX_FRAME: u64 = 16 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
static MASK_COUNTER: AtomicU64 = AtomicU64::new(1);

const QUEUE_CLI_ENV_ALLOWLIST: [&str; 15] = [
    "PATH",
    "HOME",
    "USER",
    "USERNAME",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DoorError {
    Rejected {
        code: i64,
        message: String,
    },
    Timeout,
    /// Transport loss or malformed acknowledgement after the request frame was sent (delivery is
    /// ambiguous; callers must return `DeliveryOutcome::Uncertain` and never double-ring).
    Uncertain(String),
    Unreachable(String),
    Drift(String),
}

#[async_trait]
pub(crate) trait Door: Send + Sync {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError>;

    async fn call_endpoint(
        &self,
        _endpoint: &ControlEndpoint,
        method: &str,
        params: Value,
    ) -> Result<Value, DoorError> {
        self.call(method, params).await
    }

    fn candidate_endpoints(&self) -> Vec<ControlEndpoint> {
        Vec::new()
    }
}

/// Parsed `ws://<loopback>:<port>/<path>` URL for authenticated local Codex app-server endpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WsUrl {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
}

impl WsUrl {
    pub(crate) fn parse(raw: &str) -> Result<Self, DoorError> {
        let rest = raw.strip_prefix("ws://").ok_or_else(|| {
            DoorError::Unreachable("codex loopback ws door accepts ws:// only".to_string())
        })?;
        let (authority, path) = rest
            .split_once('/')
            .map_or((rest, "/".to_string()), |(a, p)| (a, format!("/{p}")));
        let (host, port) = authority
            .rsplit_once(':')
            .and_then(|(h, p)| Some((h.to_string(), p.parse::<u16>().ok()?)))
            .ok_or_else(|| DoorError::Unreachable(format!("bad ws url `{raw}`")))?;
        if !matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
            return Err(DoorError::Unreachable(format!(
                "`{host}` is not a loopback address"
            )));
        }
        Ok(Self { host, port, path })
    }
}

/// Resolved transport target for `codex app-server`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ControlEndpoint {
    /// Local domain socket / IPC path (e.g. `<CODEX_HOME>/app-server-control/app-server-control.sock`).
    LocalSocket(String),
    /// Authenticated loopback WebSocket (`ws://127.0.0.1:<port>` + optional bearer token).
    LoopbackWs { url: WsUrl, bearer: Option<String> },
}

/// Resolves the control endpoint at call time (sessions and daemons come and go).
pub(crate) type Resolver = std::sync::Arc<dyn Fn() -> Option<ControlEndpoint> + Send + Sync>;

/// Enumerates all distinct active Codex control endpoints across candidate homes.
pub(crate) type MultiResolver = std::sync::Arc<dyn Fn() -> Vec<ControlEndpoint> + Send + Sync>;

pub(crate) struct ControlSocketDoor {
    pub(crate) env: ConnectorEnv,
    pub(crate) endpoint: Resolver,
    pub(crate) endpoints: MultiResolver,
    pub(crate) timeout_ms: u64,
    pub(crate) client_version: String,
}

impl core::fmt::Debug for ControlSocketDoor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ControlSocketDoor").finish_non_exhaustive()
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    let seq = MASK_COUNTER.fetch_add(1, Ordering::Relaxed);
    for (idx, chunk) in out.chunks_mut(8).enumerate() {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(seq);
        h.write_usize(idx);
        h.write_usize(chunk.as_ptr() as usize);
        let v = h.finish().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
    out
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(TABLE[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Encodes one masked RFC 6455 client frame (`first_byte` is e.g. `0x81` text or `0x8A` pong).
pub(crate) fn encode_masked_frame(first_byte: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len().saturating_add(14));
    frame.push(first_byte);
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

/// Reads one RFC 6455 frame: `(fin, opcode, payload)`.
pub(crate) async fn read_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(bool, u8, Vec<u8>), DoorError> {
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
        return Err(DoorError::Drift("websocket frame too large".to_string()));
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).await.map_err(io)?;
    }
    let payload_len = usize::try_from(len)
        .map_err(|_| DoorError::Drift("websocket frame exceeds addressable memory".to_string()))?;
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).await.map_err(io)?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Ok((fin, opcode, payload))
}

const WS_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(input.len() + 72);
    msg.extend_from_slice(input);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub(crate) fn ws_accept_for(key: &str) -> String {
    let mut combined = String::with_capacity(key.len() + WS_ACCEPT_GUID.len());
    combined.push_str(key);
    combined.push_str(WS_ACCEPT_GUID);
    base64(&sha1_digest(combined.as_bytes()))
}

fn validate_ws_handshake(head: &[u8], expected_key: &str) -> Result<(), DoorError> {
    let text = std::str::from_utf8(head)
        .map_err(|_| DoorError::Drift("non-UTF-8 websocket upgrade response".to_string()))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    if version != "HTTP/1.1" || code != "101" {
        return Err(if code == "401" || code == "403" {
            DoorError::Rejected {
                code: code.parse().unwrap_or(401),
                message: status_line.to_string(),
            }
        } else {
            DoorError::Unreachable(format!("codex websocket upgrade refused: {status_line}"))
        });
    }
    let mut has_upgrade_ws = false;
    let mut has_conn_upgrade = false;
    let mut accept_val: Option<&str> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(DoorError::Drift(
                "malformed websocket upgrade header".to_string(),
            ));
        };
        let name_lower = name.trim().to_ascii_lowercase();
        let val_trim = val.trim();
        match name_lower.as_str() {
            "upgrade" => {
                if val_trim.eq_ignore_ascii_case("websocket") {
                    has_upgrade_ws = true;
                }
            }
            "connection" => {
                if val_trim
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
                {
                    has_conn_upgrade = true;
                }
            }
            "sec-websocket-accept" => {
                accept_val = Some(val_trim);
            }
            _ => {}
        }
    }
    if !has_upgrade_ws || !has_conn_upgrade {
        return Err(DoorError::Drift(
            "codex websocket upgrade missing Upgrade/Connection headers".to_string(),
        ));
    }
    let expected_accept = ws_accept_for(expected_key);
    if accept_val != Some(expected_accept.as_str()) {
        return Err(DoorError::Drift(
            "codex websocket upgrade Sec-WebSocket-Accept mismatch".to_string(),
        ));
    }
    Ok(())
}

async fn ws_upgrade<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    path: &str,
    bearer: Option<&str>,
) -> Result<(), DoorError> {
    let key = base64(&random_bytes::<16>());
    let auth = bearer
        .map(str::trim)
        .filter(|t| !t.is_empty() && !t.contains('\r') && !t.contains('\n'))
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    // Deliberately omit any browser `Origin` header (Codex rejects foreign Origin headers).
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n{auth}\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| DoorError::Unreachable(e.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|e| DoorError::Unreachable(e.to_string()))?;

    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > MAX_HTTP_HEADER_BYTES {
            return Err(DoorError::Drift(
                "oversized websocket upgrade response".to_string(),
            ));
        }
        stream
            .read_exact(&mut byte)
            .await
            .map_err(|e| DoorError::Unreachable(e.to_string()))?;
        head.push(byte[0]);
    }
    validate_ws_handshake(&head, &key)?;
    Ok(())
}

async fn write_ws_json<S: AsyncWrite + Unpin>(
    stream: &mut S,
    msg: &Value,
) -> Result<(), DoorError> {
    let text = msg.to_string();
    let frame = encode_masked_frame(0x81, text.as_bytes(), random_bytes::<4>());
    stream
        .write_all(&frame)
        .await
        .map_err(|e| DoorError::Unreachable(e.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|e| DoorError::Unreachable(e.to_string()))
}

async fn read_ws_response<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    expected_id: u64,
) -> Result<Value, DoorError> {
    let mut text = Vec::new();
    loop {
        let (fin, opcode, payload) = read_frame(stream).await?;
        match opcode {
            0x0 | 0x1 => {
                if opcode == 0x1 && !text.is_empty() {
                    return Err(DoorError::Drift(
                        "new text frame before prior fragmented message finished".to_string(),
                    ));
                }
                if opcode == 0x0 && text.is_empty() {
                    return Err(DoorError::Drift(
                        "unexpected continuation frame without initial text frame".to_string(),
                    ));
                }
                if text.len().saturating_add(payload.len()) as u64 > MAX_FRAME {
                    return Err(DoorError::Drift(
                        "fragmented websocket message too large".to_string(),
                    ));
                }
                text.extend_from_slice(&payload);
                if !fin {
                    continue;
                }
                let msg: Value = serde_json::from_slice(&text)
                    .map_err(|e| DoorError::Drift(format!("non-JSON WebSocket frame: {e}")))?;
                text.clear();
                // Notifications and server->client requests (approvals!) are ignored, never answered.
                if msg.get("method").is_some() {
                    continue;
                }
                if msg.get("id").and_then(Value::as_u64) != Some(expected_id) {
                    continue;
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
                return msg
                    .get("result")
                    .cloned()
                    .ok_or_else(|| DoorError::Drift("response without result".to_string()));
            }
            0x8 => {
                return Err(DoorError::Drift(
                    "app-server closed the websocket connection".to_string(),
                ));
            }
            0x9 => {
                // RFC 6455 Ping -> masked Pong (transport keepalive only; never answers JSON-RPC).
                let pong = encode_masked_frame(0x8A, &payload, random_bytes::<4>());
                let _ = stream.write_all(&pong).await;
                let _ = stream.flush().await;
            }
            _ => {}
        }
    }
}

struct WsTarget<'a> {
    host: &'a str,
    path: &'a str,
    bearer: Option<&'a str>,
}

async fn run_ws_rpc<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: WsTarget<'_>,
    client_version: &str,
    method: &str,
    params: Value,
    request_sent: &mut bool,
) -> Result<Value, DoorError> {
    ws_upgrade(stream, target.host, target.path, target.bearer).await?;
    write_ws_json(
        stream,
        &json!({
            "id": 1,
            "method": "initialize",
            "params": {
                "clientInfo": {
                    "name": "agent-chat",
                    "title": "agent-chat",
                    "version": client_version,
                },
                "capabilities": {
                    "experimentalApi": true,
                },
            },
        }),
    )
    .await?;
    let _ = read_ws_response(stream, 1).await?;
    write_ws_json(stream, &json!({ "method": "initialized" })).await?;

    // Once we begin writing the actual RPC request frame, bytes may reach Codex; any timeout
    // from this point onward MUST return `DoorError::Timeout` (mapped to `Uncertain`).
    *request_sent = true;
    write_ws_json(
        stream,
        &json!({ "id": 2, "method": method, "params": params }),
    )
    .await?;
    read_ws_response(stream, 2).await
}

impl ControlSocketDoor {
    async fn call_on(
        &self,
        endpoint: ControlEndpoint,
        method: &str,
        params: Value,
    ) -> Result<Value, DoorError> {
        let mut request_sent = false;
        let exchange = async {
            match endpoint {
                ControlEndpoint::LocalSocket(path) => {
                    let mut stream = self
                        .env
                        .ipc
                        .connect(&path)
                        .await
                        .map_err(|e| DoorError::Unreachable(e.to_string()))?;
                    run_ws_rpc(
                        &mut stream,
                        WsTarget {
                            host: "localhost",
                            path: "/",
                            bearer: None,
                        },
                        &self.client_version,
                        method,
                        params,
                        &mut request_sent,
                    )
                    .await
                }
                ControlEndpoint::LoopbackWs { url, bearer } => {
                    let connect_host = if url.host == "[::1]" {
                        "::1"
                    } else {
                        url.host.as_str()
                    };
                    let mut stream = TcpStream::connect((connect_host, url.port))
                        .await
                        .map_err(|e| DoorError::Unreachable(e.to_string()))?;
                    let host_header = format!("{}:{}", url.host, url.port);
                    run_ws_rpc(
                        &mut stream,
                        WsTarget {
                            host: &host_header,
                            path: &url.path,
                            bearer: bearer.as_deref(),
                        },
                        &self.client_version,
                        method,
                        params,
                        &mut request_sent,
                    )
                    .await
                }
            }
        };
        match tokio::time::timeout(Duration::from_millis(self.timeout_ms), exchange).await {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err @ DoorError::Rejected { .. })) => Err(err),
            // Once the RPC request frame has begun writing, any transport loss or malformed reply
            // leaves delivery ambiguous — surface Uncertain so ConnectorHost never double-rings.
            Ok(Err(DoorError::Drift(m) | DoorError::Unreachable(m))) if request_sent => {
                Err(DoorError::Uncertain(m))
            }
            Ok(Err(other)) => Err(other),
            Err(_) if request_sent => Err(DoorError::Timeout),
            Err(_) => Err(DoorError::Unreachable(format!(
                "codex control websocket connect/initialize timed out after {} ms",
                self.timeout_ms
            ))),
        }
    }
}

#[async_trait]
impl Door for ControlSocketDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        let endpoint = (self.endpoint)()
            .ok_or_else(|| DoorError::Unreachable("no codex control endpoint".to_string()))?;
        self.call_on(endpoint, method, params).await
    }

    async fn call_endpoint(
        &self,
        endpoint: &ControlEndpoint,
        method: &str,
        params: Value,
    ) -> Result<Value, DoorError> {
        self.call_on(endpoint.clone(), method, params).await
    }

    fn candidate_endpoints(&self) -> Vec<ControlEndpoint> {
        (self.endpoints)()
    }
}

/// Socket-free `codex queue` CLI door using the scrubbed `SpawnPort`.
///
/// Enqueues a doorbell directly into Codex's durable per-thread queue without spawning or
/// requiring the shared app-server daemon. Embedded Codex TUIs poll their queue periodically and
/// render the doorbell turn visibly in the open terminal while preserving any unsent draft.
pub(crate) struct QueueCliDoor {
    pub(crate) env: ConnectorEnv,
    pub(crate) timeout_ms: u64,
}

impl core::fmt::Debug for QueueCliDoor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("QueueCliDoor")
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Door for QueueCliDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        if method != "codex.queue" {
            return Err(DoorError::Drift(format!(
                "unsupported queue cli method `{method}`"
            )));
        }
        let thread_id = params
            .get("threadId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DoorError::Drift("codex.queue missing threadId".to_string()))?;
        let message = params
            .get("message")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DoorError::Drift("codex.queue missing message".to_string()))?;
        let program = params
            .get("program")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map_or_else(|| PathBuf::from("codex"), PathBuf::from);
        let mut extra_env = Vec::new();
        if let Some(home) = params
            .get("codexHome")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            extra_env.push(("CODEX_HOME".to_string(), home.to_string()));
        }
        let request = SpawnRequest {
            program,
            args: vec![
                "queue".to_string(),
                "--disable".to_string(),
                "daemon_auto_start".to_string(),
                "--thread".to_string(),
                thread_id.to_string(),
                "--message".to_string(),
                message.to_string(),
            ],
            cwd: None,
            env_allowlist: QUEUE_CLI_ENV_ALLOWLIST
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            extra_env,
            stdin: None,
            timeout_ms: self.timeout_ms,
            max_stdout_bytes: 64 * 1024,
        };
        let output = self
            .env
            .spawner
            .run(request)
            .await
            .map_err(|e| DoorError::Unreachable(e.to_string()))?;
        if output.timed_out {
            return Err(DoorError::Timeout);
        }
        if output.exit_code == 0 {
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            return Ok(json!({ "queued": true, "stdout": stdout }));
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let message = if !stderr.is_empty() { stderr } else { stdout };
        Err(DoorError::Rejected {
            code: i64::from(output.exit_code),
            message,
        })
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
            WsUrl::parse("ws://127.0.0.1:4500").unwrap(),
            WsUrl {
                host: "127.0.0.1".into(),
                port: 4500,
                path: "/".into()
            }
        );
        assert_eq!(
            WsUrl::parse("ws://[::1]:4500/ws").unwrap(),
            WsUrl {
                host: "[::1]".into(),
                port: 4500,
                path: "/ws".into()
            }
        );
        assert!(WsUrl::parse("ws://example.com:80/").is_err());
        assert!(WsUrl::parse("wss://127.0.0.1:443/").is_err());
    }

    #[test]
    fn frames_are_masked() {
        let f = encode_masked_frame(0x81, b"hi", [1, 2, 3, 4]);
        assert_eq!(f, vec![0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]);
        let long = encode_masked_frame(0x81, &[0u8; 300], [0; 4]);
        assert_eq!(&long[..4], &[0x81, 0x80 | 126, 1, 44]);
    }

    #[test]
    fn ws_handshake_validates_status_headers_and_accept() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        assert_eq!(ws_accept_for(key), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert!(validate_ws_handshake(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            key,
        ).is_ok());
        assert!(validate_ws_handshake(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            key,
        ).is_err());
        assert!(validate_ws_handshake(
            b"HTTP/1.1 1010 Bogus\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            key,
        ).is_err());
    }
}
