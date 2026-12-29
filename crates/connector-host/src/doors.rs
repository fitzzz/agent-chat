//! Generic door drivers and the declarative `descriptor` connector runtime (layer 2).
//!
//! A descriptor connector is configured entirely by `connector.toml` `params`: which door each
//! operation uses (`cli`, `host_rpc`, `http_api`, `hooks`, `mcp_pull`), argv / method / route
//! templates, and JSON pointers used to read the harness's answers. Templates may reference only
//! `{session}` and `{text}` — and `{text}` is always the fixed daemon-authored Doorbell /
//! QuietNote rendering, never peer free text (Law L6).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorEvent,
    ConnectorFactory, ConnectorManifest, DeliveryOutcome, DetectedSession, DoorKind,
    IntegrationPlan, NativeSessionId, ProbeReport, RingMode, RingOptions, RungProbe, Runtime,
    SessionContext, SessionState, SpawnRequest,
};
use agentchat_platform_api::LocalIpc;
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

use crate::manifest::validate_connector_id;
use crate::spawn::{SAFE_ENV, check_argv};

const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const MAX_REPLY_BYTES: usize = 1_048_576;

/// Failure of one door exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DoorError {
    /// The harness answered with an error object / non-zero exit / non-2xx status.
    Rejected { code: i64, message: String },
    /// The request was sent but no answer arrived in time (delivery is uncertain).
    Timeout,
    /// Transport loss, close, or malformed reply after a mutating request was written.
    Uncertain(String),
    /// The door could not be reached at all (nothing was sent).
    Unreachable(String),
    /// The harness answered with something that is not the expected shape.
    Drift(String),
}

impl From<DoorError> for ConnectorError {
    fn from(e: DoorError) -> Self {
        match e {
            DoorError::Rejected { code, message } => {
                Self::Unavailable(format!("harness rejected request ({code}): {message}"))
            }
            DoorError::Timeout => Self::Timeout,
            DoorError::Uncertain(m) | DoorError::Unreachable(m) => Self::Unavailable(m),
            DoorError::Drift(m) => Self::Drift(m),
        }
    }
}

/// NDJSON JSON-RPC 2.0 client over a `LocalIpc` endpoint (one connection per call).
///
/// Server-initiated requests (for example approval prompts) are NEVER answered.
pub struct NdjsonRpcClient {
    ipc: Arc<dyn LocalIpc>,
    endpoint: String,
}

impl core::fmt::Debug for NdjsonRpcClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NdjsonRpcClient")
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

impl NdjsonRpcClient {
    #[must_use]
    pub fn new(ipc: Arc<dyn LocalIpc>, endpoint: impl Into<String>) -> Self {
        Self {
            ipc,
            endpoint: endpoint.into(),
        }
    }

    pub async fn call(
        &self,
        method: &str,
        params: Value,
        timeout_ms: u64,
    ) -> Result<Value, DoorError> {
        self.call_inner(method, params, timeout_ms, false).await
    }

    async fn call_inner(
        &self,
        method: &str,
        params: Value,
        timeout_ms: u64,
        mutating: bool,
    ) -> Result<Value, DoorError> {
        let mut request_sent = false;
        let exchange = async {
            let stream = self
                .ipc
                .connect(&self.endpoint)
                .await
                .map_err(|e| DoorError::Unreachable(e.to_string()))?;
            let (read, mut write) = tokio::io::split(stream);
            let request = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
            let mut line = request.to_string();
            line.push('\n');
            request_sent = true;
            let write_err = |e: std::io::Error| {
                if mutating {
                    DoorError::Uncertain(e.to_string())
                } else {
                    DoorError::Unreachable(e.to_string())
                }
            };
            write.write_all(line.as_bytes()).await.map_err(write_err)?;
            write.flush().await.map_err(write_err)?;
            let post_send_err = |msg: String| {
                if mutating {
                    DoorError::Uncertain(msg)
                } else {
                    DoorError::Drift(msg)
                }
            };
            let mut reader = BufReader::new(read);
            loop {
                let mut buf = Vec::new();
                let n = (&mut reader)
                    .take((MAX_REPLY_BYTES as u64) + 1)
                    .read_until(b'\n', &mut buf)
                    .await
                    .map_err(|e| post_send_err(e.to_string()))?;
                if n == 0 {
                    return Err(post_send_err("connection closed before reply".to_string()));
                }
                if buf.len() > MAX_REPLY_BYTES {
                    return Err(post_send_err("RPC reply exceeded size limit".to_string()));
                }
                let text = std::str::from_utf8(&buf)
                    .map_err(|_| post_send_err("non-UTF-8 RPC line".to_string()))?;
                let msg = serde_json::from_str::<Value>(text.trim()).map_err(|e| {
                    post_send_err(format!(
                        "malformed JSON-RPC line (line {}, col {}, {} bytes)",
                        e.line(),
                        e.column(),
                        buf.len()
                    ))
                })?;
                // Ignore notifications and server->client requests (never answered).
                if msg.get("method").is_some() {
                    continue;
                }
                if msg.get("id").and_then(Value::as_u64) != Some(1) {
                    continue;
                }
                return rpc_result(msg).map_err(|e| match e {
                    DoorError::Drift(m) if mutating => DoorError::Uncertain(m),
                    other => other,
                });
            }
        };
        match tokio::time::timeout(Duration::from_millis(timeout_ms), exchange).await {
            Ok(res) => res,
            Err(_) if request_sent => Err(DoorError::Timeout),
            Err(_) => Err(DoorError::Unreachable(format!(
                "RPC connect timed out after {timeout_ms} ms"
            ))),
        }
    }
}

/// Maps a JSON-RPC response object to a result.
pub fn rpc_result(msg: Value) -> Result<Value, DoorError> {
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
    msg.get("result")
        .cloned()
        .ok_or_else(|| DoorError::Drift("response has neither result nor error".to_string()))
}

/// Minimal loopback-only HTTP/1.1 JSON client (`http://127.0.0.1`, `localhost`, `[::1]`).
#[derive(Clone, Debug)]
pub struct LoopbackHttp {
    host: String,
    port: u16,
}

impl LoopbackHttp {
    /// Parses `http://<loopback>[:<port>]`; any non-loopback, userinfo, or TLS URL is refused.
    pub fn parse(base_url: &str) -> Result<Self, ConnectorError> {
        let rest = base_url.strip_prefix("http://").ok_or_else(|| {
            ConnectorError::InvalidManifest(
                "descriptor HTTP doors are http:// loopback only".to_string(),
            )
        })?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty()
            || authority.contains('@')
            || authority.chars().any(char::is_whitespace)
        {
            return Err(ConnectorError::InvalidManifest(format!(
                "bad authority in {base_url}"
            )));
        }
        let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
            let (inner, rest_port) = after_bracket.split_once(']').ok_or_else(|| {
                ConnectorError::InvalidManifest(format!("bad IPv6 host in {base_url}"))
            })?;
            let host = format!("[{inner}]");
            let port = if rest_port.is_empty() {
                80
            } else if let Some(p) = rest_port.strip_prefix(':') {
                p.parse::<u16>().map_err(|_| {
                    ConnectorError::InvalidManifest(format!("bad port in {base_url}"))
                })?
            } else {
                return Err(ConnectorError::InvalidManifest(format!(
                    "bad IPv6 authority in {base_url}"
                )));
            };
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (
                    h.to_string(),
                    p.parse::<u16>().map_err(|_| {
                        ConnectorError::InvalidManifest(format!("bad port in {base_url}"))
                    })?,
                ),
                None => (authority.to_string(), 80),
            }
        };
        if !matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
            return Err(ConnectorError::InvalidManifest(format!(
                "descriptor HTTP door host `{host}` is not loopback"
            )));
        }
        Ok(Self { host, port })
    }

    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        timeout_ms: u64,
    ) -> Result<Value, DoorError> {
        self.request_inner(method, path, body, timeout_ms, false)
            .await
    }

    async fn request_inner(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        timeout_ms: u64,
        mutating: bool,
    ) -> Result<Value, DoorError> {
        if method.is_empty() || !method.chars().all(|c| c.is_ascii_uppercase()) {
            return Err(DoorError::Unreachable(format!(
                "bad HTTP method `{method}`"
            )));
        }
        if !path.starts_with('/')
            || path
                .chars()
                .any(|c| c.is_ascii_control() || c.is_whitespace())
        {
            return Err(DoorError::Unreachable(format!("bad HTTP path `{path}`")));
        }
        let connect_host = if self.host == "[::1]" {
            "::1"
        } else {
            self.host.as_str()
        };
        let mut request_sent = false;
        let exchange = async {
            let mut stream = tokio::net::TcpStream::connect((connect_host, self.port))
                .await
                .map_err(|e| DoorError::Unreachable(e.to_string()))?;
            let payload = body.map(Value::to_string).unwrap_or_default();
            let head = format!(
                "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                self.host,
                self.port,
                payload.len()
            );
            request_sent = true;
            let write_err = |e: std::io::Error| {
                if mutating {
                    DoorError::Uncertain(e.to_string())
                } else {
                    DoorError::Unreachable(e.to_string())
                }
            };
            stream.write_all(head.as_bytes()).await.map_err(write_err)?;
            stream
                .write_all(payload.as_bytes())
                .await
                .map_err(write_err)?;
            stream.flush().await.map_err(write_err)?;
            let mut raw = Vec::new();
            let mut limited = (&mut stream).take((MAX_REPLY_BYTES as u64) + 1);
            limited.read_to_end(&mut raw).await.map_err(|e| {
                if mutating {
                    DoorError::Uncertain(e.to_string())
                } else {
                    DoorError::Drift(e.to_string())
                }
            })?;
            if raw.len() > MAX_REPLY_BYTES {
                return Err(if mutating {
                    DoorError::Uncertain("HTTP response exceeded size limit".to_string())
                } else {
                    DoorError::Drift("HTTP response exceeded size limit".to_string())
                });
            }
            Ok::<Vec<u8>, DoorError>(raw)
        };
        let raw = match tokio::time::timeout(Duration::from_millis(timeout_ms), exchange).await {
            Ok(res) => res?,
            Err(_) if request_sent => return Err(DoorError::Timeout),
            Err(_) => {
                return Err(DoorError::Unreachable(format!(
                    "HTTP connect timed out after {timeout_ms} ms"
                )));
            }
        };
        parse_http_response(&raw).map_err(|e| match e {
            DoorError::Drift(m) if mutating => DoorError::Uncertain(m),
            other => other,
        })
    }
}

/// Parses a raw HTTP/1.1 response into JSON (`null` for empty 2xx bodies).
pub fn parse_http_response(raw: &[u8]) -> Result<Value, DoorError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| DoorError::Drift("malformed HTTP response".to_string()))?;
    let head = std::str::from_utf8(&raw[..sep])
        .map_err(|_| DoorError::Drift("non-UTF-8 HTTP headers".to_string()))?;
    let raw_body = &raw[sep + 4..];
    let status: i64 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| DoorError::Drift("missing HTTP status".to_string()))?;
    let chunked = head.lines().skip(1).any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let body_bytes = if chunked {
        dechunk_bytes(raw_body, MAX_REPLY_BYTES)?
    } else {
        if raw_body.len() > MAX_REPLY_BYTES {
            return Err(DoorError::Drift(
                "HTTP response body exceeded size limit".to_string(),
            ));
        }
        raw_body.to_vec()
    };
    let body = std::str::from_utf8(&body_bytes)
        .map_err(|_| DoorError::Drift("non-UTF-8 HTTP body".to_string()))?;
    if !(200..300).contains(&status) {
        return Err(DoorError::Rejected {
            code: status,
            message: format!("HTTP {status} ({} bytes)", body_bytes.len()),
        });
    }
    if body.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(body.trim()).map_err(|e| {
        DoorError::Drift(format!(
            "non-JSON HTTP body (line {}, col {})",
            e.line(),
            e.column()
        ))
    })
}

fn dechunk_bytes(mut rest: &[u8], max_bytes: usize) -> Result<Vec<u8>, DoorError> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Err(DoorError::Drift(
                "truncated chunked HTTP size line".to_string(),
            ));
        };
        let size_line = std::str::from_utf8(&rest[..crlf])
            .map_err(|_| DoorError::Drift("non-UTF-8 chunk size".to_string()))?;
        let size_hex = size_line.split(';').next().unwrap_or_default().trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DoorError::Drift("invalid HTTP chunk size".to_string()));
        }
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| DoorError::Drift("HTTP chunk size overflow".to_string()))?;
        rest = &rest[crlf + 2..];
        if size == 0 {
            // Empty trailers (`\r\n`) or trailer lines terminated by `\r\n\r\n`.
            if rest == b"\r\n" || rest.ends_with(b"\r\n\r\n") {
                return Ok(out);
            }
            return Err(DoorError::Drift(
                "missing chunked HTTP terminator".to_string(),
            ));
        }
        if out.len().saturating_add(size) > max_bytes {
            return Err(DoorError::Drift(
                "chunked HTTP body exceeded size limit".to_string(),
            ));
        }
        if rest.len() < size + 2 || &rest[size..size + 2] != b"\r\n" {
            return Err(DoorError::Drift(
                "truncated or malformed HTTP chunk data".to_string(),
            ));
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// Reads a JSON pointer as a string (numbers are stringified).
#[must_use]
pub fn pointer_str(value: &Value, pointer: &str) -> Option<String> {
    match value.pointer(pointer)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Single-pass template expansion for `{session}` and `{text}` only (immune to double
/// substitution if a session id ever contains `{text}`).
fn fill_template(raw: &str, session: &str, text: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("{session}") {
            out.push_str(session);
            rest = after;
        } else if let Some(after) = rest.strip_prefix("{text}") {
            out.push_str(text);
            rest = after;
        } else {
            let Some(ch) = rest.chars().next() else {
                break;
            };
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

fn fill_value(value: &Value, session: &str, text: &str) -> Value {
    match value {
        Value::String(s) => Value::String(fill_template(s, session, text)),
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| fill_value(v, session, text)).collect())
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), fill_value(v, session, text)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// One configured operation of a descriptor connector.
#[derive(Clone, Debug, PartialEq)]
struct Op {
    door: DoorKind,
    spec: Map<String, Value>,
}

impl Op {
    fn str(&self, key: &str) -> Option<&str> {
        self.spec.get(key).and_then(Value::as_str)
    }
}

/// Declarative connector driven purely by manifest `params` (`runtime.kind = "descriptor"`).
pub struct DescriptorConnector {
    manifest: ConnectorManifest,
    ceiling: BTreeSet<Capability>,
    env: ConnectorEnv,
    timeout_ms: u64,
}

impl core::fmt::Debug for DescriptorConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DescriptorConnector")
            .field("id", &self.manifest.id)
            .finish()
    }
}

fn door_from_str(raw: &str) -> Result<DoorKind, ConnectorError> {
    serde_json::from_value(Value::String(raw.to_string()))
        .map_err(|_| ConnectorError::InvalidManifest(format!("unknown door `{raw}`")))
}

fn is_supported_descriptor_door(door: DoorKind) -> bool {
    matches!(
        door,
        DoorKind::Cli | DoorKind::HostRpc | DoorKind::HttpApi | DoorKind::Hooks
    )
}

fn op_capability(name: &str) -> Option<Capability> {
    match name {
        "discover" => Some(Capability::Discover),
        "ring" => Some(Capability::WakeIdle),
        "note" => Some(Capability::NoteNoWake),
        "context" => Some(Capability::ReadContext),
        _ => None,
    }
}

fn ensure_regular_dir_no_symlink(path: &std::path::Path) -> Result<(), DoorError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(DoorError::Unreachable(
                    "hook directory must be a regular directory, not a symlink".to_string(),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(path).map_err(|err| DoorError::Unreachable(err.to_string()))?;
            Ok(())
        }
        Err(e) => Err(DoorError::Unreachable(e.to_string())),
    }
}

impl DescriptorConnector {
    /// Builds a descriptor connector; the manifest must use `runtime.kind = "descriptor"`, have a
    /// portable connector ID, and every configured operation must use a supported descriptor door
    /// declared by its base manifest.
    pub fn new(manifest: ConnectorManifest, env: ConnectorEnv) -> Result<Self, ConnectorError> {
        Self::with_declared_doors(manifest, env, None)
    }

    pub(crate) fn with_declared_doors(
        manifest: ConnectorManifest,
        env: ConnectorEnv,
        base_doors: Option<&BTreeSet<DoorKind>>,
    ) -> Result<Self, ConnectorError> {
        if manifest.runtime != Runtime::Descriptor {
            return Err(ConnectorError::InvalidManifest(
                "descriptor connector requires runtime.kind = \"descriptor\"".to_string(),
            ));
        }
        validate_connector_id(&manifest.id)?;
        let effective_doors: BTreeSet<DoorKind> = manifest.rungs.iter().map(|r| r.door).collect();
        let allowed_doors = base_doors.unwrap_or(&effective_doors);
        for rung in &manifest.rungs {
            if !is_supported_descriptor_door(rung.door) {
                return Err(ConnectorError::InvalidManifest(format!(
                    "descriptor rung `{}` uses unsupported door {:?}",
                    rung.id, rung.door
                )));
            }
        }
        let me = Self {
            ceiling: manifest.max_capabilities.clone(),
            timeout_ms: manifest
                .params
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_TIMEOUT_MS),
            manifest,
            env,
        };
        for name in ["discover", "ring", "note", "context"] {
            if let Some(op) = me.op(name)? {
                if !is_supported_descriptor_door(op.door) {
                    return Err(ConnectorError::InvalidManifest(format!(
                        "operation `{name}` uses unsupported descriptor door {:?}",
                        op.door
                    )));
                }
                if !allowed_doors.contains(&op.door) {
                    return Err(ConnectorError::CeilingExceeded(format!(
                        "operation `{name}` uses door {:?} not declared by any rung",
                        op.door
                    )));
                }
                if let Some(args) = op.spec.get("args").and_then(Value::as_array) {
                    let args: Vec<String> = args
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect();
                    check_argv(&args)?;
                }
            }
        }
        Ok(me)
    }

    fn op(&self, name: &str) -> Result<Option<Op>, ConnectorError> {
        let Some(spec) = self
            .manifest
            .params
            .get("ops")
            .and_then(|o| o.get(name))
            .and_then(Value::as_object)
        else {
            return Ok(None);
        };
        let door = door_from_str(spec.get("door").and_then(Value::as_str).unwrap_or("cli"))?;
        Ok(Some(Op {
            door,
            spec: spec.clone(),
        }))
    }

    fn param(&self, key: &str) -> Option<&str> {
        self.manifest.params.get(key).and_then(Value::as_str)
    }

    fn op_rung_enabled(&self, op: &Op, required_cap: Capability) -> bool {
        let explicit_rung = op.str("rung");
        self.manifest.rungs.iter().any(|r| {
            r.door == op.door
                && r.capabilities.contains(&required_cap)
                && explicit_rung.is_none_or(|wanted| r.id == wanted)
        })
    }

    async fn exec(
        &self,
        op: &Op,
        required_cap: Capability,
        session: &str,
        text: &str,
        mutating: bool,
    ) -> Result<Value, DoorError> {
        if !self.op_rung_enabled(op, required_cap) {
            return Err(DoorError::Unreachable(format!(
                "door {:?} for {required_cap:?} disabled",
                op.door
            )));
        }
        match op.door {
            DoorKind::Cli => {
                let binary = self
                    .param("binary")
                    .ok_or_else(|| DoorError::Unreachable("params.binary missing".to_string()))?;
                if session.chars().any(char::is_control) {
                    return Err(DoorError::Rejected {
                        code: -1,
                        message: "invalid control character in session id".to_string(),
                    });
                }
                let args: Vec<String> = op
                    .spec
                    .get("args")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(|s| fill_template(s, session, text))
                            .collect()
                    })
                    .unwrap_or_default();
                check_argv(&args).map_err(|e| DoorError::Rejected {
                    code: -1,
                    message: e.to_string(),
                })?;
                let out = self
                    .env
                    .spawner
                    .run(SpawnRequest {
                        program: PathBuf::from(binary),
                        args,
                        cwd: None,
                        env_allowlist: SAFE_ENV.iter().map(|s| (*s).to_string()).collect(),
                        extra_env: Vec::new(),
                        stdin: None,
                        timeout_ms: self.timeout_ms,
                        max_stdout_bytes: MAX_REPLY_BYTES,
                    })
                    .await
                    .map_err(|e| DoorError::Unreachable(e.to_string()))?;
                if out.timed_out {
                    return Err(DoorError::Timeout);
                }
                if out.exit_code != 0 {
                    return Err(DoorError::Rejected {
                        code: i64::from(out.exit_code),
                        message: format!("CLI exited with code {}", out.exit_code),
                    });
                }
                let stdout = String::from_utf8_lossy(&out.stdout);
                if stdout.trim().is_empty() {
                    return Ok(Value::Null);
                }
                serde_json::from_str(stdout.trim()).map_err(|e| {
                    let msg = format!(
                        "CLI output is not JSON (line {}, col {})",
                        e.line(),
                        e.column()
                    );
                    if mutating {
                        DoorError::Uncertain(msg)
                    } else {
                        DoorError::Drift(msg)
                    }
                })
            }
            DoorKind::HostRpc => {
                let endpoint = self
                    .param("endpoint")
                    .ok_or_else(|| DoorError::Unreachable("params.endpoint missing".to_string()))?;
                let method = op
                    .str("method")
                    .ok_or_else(|| DoorError::Unreachable("op.method missing".to_string()))?;
                let params =
                    fill_value(op.spec.get("params").unwrap_or(&Value::Null), session, text);
                NdjsonRpcClient::new(self.env.ipc.clone(), endpoint)
                    .call_inner(method, params, self.timeout_ms, mutating)
                    .await
            }
            DoorKind::HttpApi => {
                let base = self
                    .param("base_url")
                    .ok_or_else(|| DoorError::Unreachable("params.base_url missing".to_string()))?;
                let http =
                    LoopbackHttp::parse(base).map_err(|e| DoorError::Unreachable(e.to_string()))?;
                let route = op
                    .str("http")
                    .ok_or_else(|| DoorError::Unreachable("op.http missing".to_string()))?;
                let (verb, path) = route
                    .split_once(' ')
                    .ok_or_else(|| DoorError::Unreachable(format!("bad route `{route}`")))?;
                let body = op.spec.get("body").map(|b| fill_value(b, session, text));
                http.request_inner(
                    verb,
                    &fill_template(path, session, text),
                    body.as_ref(),
                    self.timeout_ms,
                    mutating,
                )
                .await
            }
            DoorKind::Hooks => {
                validate_connector_id(&self.manifest.id)
                    .map_err(|e| DoorError::Unreachable(e.to_string()))?;
                std::fs::create_dir_all(&self.env.state_dir)
                    .map_err(|e| DoorError::Unreachable(e.to_string()))?;
                let hooks_root = self.env.state_dir.join("hooks");
                ensure_regular_dir_no_symlink(&hooks_root)?;
                let dir = hooks_root.join(&self.manifest.id);
                ensure_regular_dir_no_symlink(&dir)?;
                let path = dir.join("pending-notes.ndjson");
                if let Ok(meta) = std::fs::symlink_metadata(&path)
                    && (meta.file_type().is_symlink() || !meta.file_type().is_file())
                {
                    return Err(DoorError::Unreachable(
                        "hook note file must be a regular file, not a symlink".to_string(),
                    ));
                }
                let line = json!({ "session": session, "text": text }).to_string() + "\n";
                let mut opts = tokio::fs::OpenOptions::new();
                opts.create(true).append(true);
                let mut file = opts
                    .open(&path)
                    .await
                    .map_err(|e| DoorError::Unreachable(e.to_string()))?;
                file.write_all(line.as_bytes())
                    .await
                    .map_err(|e| DoorError::Unreachable(e.to_string()))?;
                file.flush()
                    .await
                    .map_err(|e| DoorError::Unreachable(e.to_string()))?;
                Ok(Value::Null)
            }
            DoorKind::McpLive | DoorKind::McpPull | DoorKind::LocalSocket | DoorKind::AcpStdio => {
                Err(DoorError::Unreachable(format!(
                    "door {:?} has no generic descriptor driver",
                    op.door
                )))
            }
        }
    }

    fn map_state(&self, raw: Option<&str>) -> SessionState {
        let Some(raw) = raw else {
            return SessionState::Unknown;
        };
        let mapped = self
            .manifest
            .params
            .get("state_map")
            .and_then(|m| m.get(raw))
            .and_then(Value::as_str)
            .unwrap_or(raw);
        serde_json::from_value(Value::String(mapped.to_string())).unwrap_or(SessionState::Unknown)
    }

    async fn sessions(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        let Some(op) = self.op("discover")? else {
            return Ok(Vec::new());
        };
        let raw = self.exec(&op, Capability::Discover, "", "", false).await?;
        let items = match op.str("items") {
            Some(ptr) if !ptr.is_empty() => raw.pointer(ptr).cloned().unwrap_or(Value::Null),
            _ => raw,
        };
        let Value::Array(items) = items else {
            return Err(ConnectorError::Drift(format!(
                "`{}` discover did not return a list",
                self.manifest.id
            )));
        };
        let id_ptr = op.str("id").unwrap_or("/id");
        let mut out = Vec::new();
        for item in &items {
            let Some(id) = pointer_str(item, id_ptr) else {
                return Err(ConnectorError::Drift(format!(
                    "`{}` session without id at {id_ptr}",
                    self.manifest.id
                )));
            };
            out.push(DetectedSession {
                native_id: NativeSessionId(id.clone()),
                title: op
                    .str("title")
                    .and_then(|p| pointer_str(item, p))
                    .unwrap_or(id),
                connector_id: self.manifest.id.clone(),
                role: self.manifest.role,
                state: self.map_state(
                    op.str("state")
                        .and_then(|p| pointer_str(item, p))
                        .as_deref(),
                ),
                process: None,
                cwd: op
                    .str("cwd")
                    .and_then(|p| pointer_str(item, p))
                    .map(PathBuf::from),
                repo_root: None,
                harness_version: None,
                metadata: Map::new(),
            });
        }
        Ok(out)
    }

    async fn deliver(
        &self,
        op_name: &str,
        session: &NativeSessionId,
        text: &str,
    ) -> Result<Option<Result<Value, DeliveryOutcome>>, ConnectorError> {
        let Some(op) = self.op(op_name)? else {
            return Ok(None);
        };
        let cap = op_capability(op_name).ok_or_else(|| {
            ConnectorError::InvalidManifest(format!("unknown operation `{op_name}`"))
        })?;
        match self.exec(&op, cap, &session.0, text, true).await {
            Ok(v) => Ok(Some(Ok(v))),
            Err(DoorError::Timeout | DoorError::Uncertain(_)) => {
                Ok(Some(Err(DeliveryOutcome::Uncertain)))
            }
            Err(e) => Err(e.into()),
        }
    }
}

#[async_trait]
impl Connector for DescriptorConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        self.ceiling.clone()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let discover = self.sessions().await;
        let available = discover.is_ok();
        Ok(ProbeReport {
            connector_id: self.manifest.id.clone(),
            harness_version: None,
            available,
            rungs: self
                .manifest
                .rungs
                .iter()
                .map(|r| RungProbe {
                    rung_id: r.id.clone(),
                    available,
                    detail: discover.as_ref().err().map(ToString::to_string),
                })
                .collect(),
        })
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        self.sessions().await
    }

    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        self.sessions()
            .await?
            .into_iter()
            .find(|s| &s.native_id == session)
            .map(|s| s.state)
            .ok_or_else(|| ConnectorError::SessionNotFound(session.0.clone()))
    }

    async fn ring(
        &self,
        session: &NativeSessionId,
        doorbell: Cleared<Doorbell>,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        if !self.ceiling.contains(&Capability::WakeIdle) {
            return Err(ConnectorError::CeilingExceeded("wake_idle".to_string()));
        }
        let state = match self.state(session).await {
            Ok(state) => state,
            Err(e) => {
                tracing::debug!(
                    connector = %self.manifest.id,
                    error = %e,
                    "descriptor state probe failed; refusing live ring"
                );
                return Ok(DeliveryOutcome::Refused {
                    state: SessionState::Unknown,
                });
            }
        };
        let ring_op = self.op("ring")?;
        let steers = ring_op
            .as_ref()
            .and_then(|op| op.spec.get("steers").and_then(Value::as_bool))
            .unwrap_or(false);
        let queues = self.ceiling.contains(&Capability::QueueBehindTurn)
            && ring_op
                .as_ref()
                .and_then(|op| op.spec.get("queues").and_then(Value::as_bool))
                .unwrap_or(false);
        match state {
            SessionState::Idle => {}
            SessionState::Busy if options.mode != RingMode::IdleOnly && (steers || queues) => {}
            SessionState::Busy
            | SessionState::Blocked
            | SessionState::HumanDrafting
            | SessionState::Unknown => {
                return Ok(DeliveryOutcome::Refused { state });
            }
        }
        match self
            .deliver("ring", session, &doorbell.get().render())
            .await
        {
            Ok(Some(Err(outcome))) => Ok(outcome),
            Ok(Some(Ok(_))) if state == SessionState::Busy && !steers => {
                Ok(DeliveryOutcome::Queued)
            }
            Ok(Some(Ok(v))) => Ok(DeliveryOutcome::Delivered {
                native_turn: pointer_str(&v, "/turn"),
            }),
            Ok(None) => Err(ConnectorError::Unavailable("no ring operation".to_string())),
            Err(ConnectorError::Timeout) => Ok(DeliveryOutcome::Uncertain),
            Err(e) => Err(e),
        }
    }

    async fn note(
        &self,
        session: &NativeSessionId,
        note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        if !self.ceiling.contains(&Capability::NoteNoWake) {
            return Err(ConnectorError::CeilingExceeded("note_no_wake".to_string()));
        }
        match self.deliver("note", session, &note.get().render()).await? {
            Some(Err(outcome)) => Ok(outcome),
            Some(Ok(_)) => Ok(DeliveryOutcome::Queued),
            None => Err(ConnectorError::Unavailable("no note operation".to_string())),
        }
    }

    async fn context(
        &self,
        _session: &NativeSessionId,
        _max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        Err(ConnectorError::Unavailable(
            "descriptor connectors expose no transcript context".to_string(),
        ))
    }

    fn events(&self) -> BoxStream<'static, ConnectorEvent> {
        Box::pin(stream::empty())
    }

    async fn integration_plan(&self) -> Result<IntegrationPlan, ConnectorError> {
        Ok(IntegrationPlan {
            connector_id: self.manifest.id.clone(),
            already_configured: true,
            steps: Vec::new(),
        })
    }

    async fn apply_integration(&self, _plan: &IntegrationPlan) -> Result<(), ConnectorError> {
        Ok(())
    }
}

/// Factory turning any `runtime.kind = "descriptor"` manifest into a connector.
#[derive(Debug, Clone)]
pub struct DescriptorFactory {
    manifest: ConnectorManifest,
}

impl DescriptorFactory {
    #[must_use]
    pub fn new(manifest: ConnectorManifest) -> Self {
        Self { manifest }
    }
}

impl ConnectorFactory for DescriptorFactory {
    fn default_manifest(&self) -> ConnectorManifest {
        self.manifest.clone()
    }

    fn create(
        &self,
        manifest: ConnectorManifest,
        env: ConnectorEnv,
    ) -> Result<Arc<dyn Connector>, ConnectorError> {
        let base_doors: BTreeSet<DoorKind> = self.manifest.rungs.iter().map(|r| r.door).collect();
        Ok(Arc::new(DescriptorConnector::with_declared_doors(
            manifest,
            env,
            Some(&base_doors),
        )?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_parse_is_loopback_only() {
        assert!(LoopbackHttp::parse("http://127.0.0.1:4096").is_ok());
        assert!(LoopbackHttp::parse("http://localhost:80/x").is_ok());
        assert!(LoopbackHttp::parse("http://[::1]").is_ok());
        assert!(LoopbackHttp::parse("http://[::1]:4096/x").is_ok());
        assert!(LoopbackHttp::parse("http://127.0.0.1:4096@evil.com").is_err());
        assert!(LoopbackHttp::parse("http://example.com:80").is_err());
        assert!(LoopbackHttp::parse("https://127.0.0.1:443").is_err());
    }

    #[test]
    fn http_response_parsing_handles_status_and_chunked() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}";
        assert_eq!(parse_http_response(ok).unwrap(), json!({"a": 1}));
        let empty = b"HTTP/1.1 204 No Content\r\n\r\n";
        assert_eq!(parse_http_response(empty).unwrap(), Value::Null);
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"a\":1}\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(chunked).unwrap(), json!({"a": 1}));
        let err = b"HTTP/1.1 404 Not Found\r\n\r\nnope";
        assert!(matches!(
            parse_http_response(err),
            Err(DoorError::Rejected { code: 404, .. })
        ));
    }

    #[test]
    fn templates_only_fill_session_and_text() {
        let v = fill_value(
            &json!({"id": "{session}", "parts": [{"text": "{text}"}], "x": "{other}"}),
            "s1",
            "[agent-chat] reply ready",
        );
        assert_eq!(
            v,
            json!({"id": "s1", "parts": [{"text": "[agent-chat] reply ready"}], "x": "{other}"})
        );
        // Single-pass: `{text}` inside a session id must not expand.
        assert_eq!(
            fill_template("{session}:{text}", "{text}", "bell"),
            "{text}:bell"
        );
    }

    #[test]
    fn rpc_result_maps_errors() {
        assert_eq!(rpc_result(json!({"id":1,"result":5})).unwrap(), json!(5));
        assert!(matches!(
            rpc_result(json!({"id":1,"error":{"code":-1,"message":"blocked"}})),
            Err(DoorError::Rejected { code: -1, .. })
        ));
        assert!(matches!(
            rpc_result(json!({"id":1})),
            Err(DoorError::Drift(_))
        ));
    }

    #[tokio::test]
    async fn descriptor_mutating_ring_post_write_eof_maps_to_uncertain() {
        use tokio::io::AsyncReadExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            // Ring POST -> read request, then immediately drop socket (EOF).
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await.unwrap();
            drop(s);
        });

        let toml_manifest = format!(
            r#"
schema = 1
id = "demo-http"
name = "Demo HTTP"
version = "0.1.0"
role = "agent"
max_capabilities = ["discover", "report_state", "wake_idle"]

[runtime]
kind = "descriptor"

[[rungs]]
id = "http"
priority = 1
door = "http_api"
capabilities = ["discover", "report_state", "wake_idle"]

[params]
base_url = "http://127.0.0.1:{port}"
timeout_ms = 2000

[params.ops.discover]
door = "http_api"
http = "GET /sessions"
id = "/id"
title = "/title"
state = "/state"

[params.ops.ring]
door = "http_api"
http = "POST /sessions/{{session}}/ring"
body = {{ text = "{{text}}" }}
"#
        );
        let manifest: ConnectorManifest = toml::from_str(&toml_manifest).unwrap();
        let state_dir =
            std::env::temp_dir().join(format!("agentchat-doors-eof-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state_dir);
        let platform = agentchat_testkit::fake_daemon_platform(state_dir.clone());
        let env = ConnectorEnv {
            platform: platform.caps,
            ipc: platform.ipc,
            processes: platform.processes,
            spawner: Arc::new(agentchat_testkit::FakeSpawner::default()),
            state_dir: state_dir.clone(),
            data_dir: state_dir.clone(),
        };
        let conn = DescriptorConnector::new(manifest, env).unwrap();
        let outcome = conn
            .deliver("ring", &NativeSessionId("s-1".into()), "wake")
            .await
            .unwrap();
        assert_eq!(outcome, Some(Err(DeliveryOutcome::Uncertain)));
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
