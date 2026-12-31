//! NDJSON JSON-RPC 2.0 local IPC authority server (Law L9).
//!
//! Defense in depth on every connection: (1) OS peer credentials (`same_user`) from the platform
//! `LocalIpc`; (2) a constant-time `ipc.cookie` check in the mandatory first `daemon.hello`;
//! (3) the `ClientKind` capability matrix (`ipc_contract::method_allowed`) on every call, plus
//! engine-side ownership rules (MCP shims act only for the kernel-PID-bound session, can never
//! decide holds, trust plugins, or widen modes). Frames are bounded by `Limits::ipc_max_frame_bytes`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agentchat_ipc_contract::{
    AccountSetActionPolicyParams, AccountSetAttachmentPolicyParams, AccountSetReadScopeParams,
    AckParams, ApprovalDecideParams, AskParams, AttachmentsExportParams, AttachmentsListParams,
    AttachmentsOpenParams, AttachmentsRemoveParams, AttachmentsRevokeParams, ClientBuildInfo,
    ClientKind, CloseParams, ConnectParams, DaemonBuildInfo, DaemonShutdownParams,
    DeviceConfirmOwnParams, DeviceForgetOwnParams, FindPeerParams, HelloParams, HelloResult,
    HookEventParams, IPC_VERSION, InboxParams, IpcMethod, JsonRpcError, JsonRpcNotification,
    JsonRpcRequest, JsonRpcResponse, PluginTrustParams, ReadAttachmentParams, ReadSharedParams,
    ReplyParams, SearchSharedParams, ShareOpenParams, ShareRevokeParams, ShareSessionParams,
    ShareSetActionPolicyParams, ShareSetModeParams, ShimRestartLevel, TicketStatusParams,
    ViewDispatchParams, ViewSnapshotNotification, ViewSubscribeParams, WaitParams, method_allowed,
    parse_close_params,
};
use agentchat_platform_api::{IpcConnection, IpcListener, Pid, PlatformError};
use agentchat_policy::OwnerDecision;
use agentchat_protocol::Timestamp;
use agentchat_viewmodel::{Screen, VIEW_CONTRACT_VERSION};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::cookie::IpcCookie;
use crate::engine::{Caller, ChangeOrigin, ConnId, ConnectedShimRecord, Engine, EngineError};

/// Maximum time a newly accepted local IPC connection has to complete `daemon.hello`.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(50);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(2);
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// JSON-RPC error codes used by the IPC server (engine errors map via `EngineError::code`).
pub mod codes {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const UNAUTHENTICATED: i32 = -32000;
    pub const FORBIDDEN: i32 = -32001;
    /// Returned BEFORE dispatch when the daemon is inside its `daemon.shutdown` drain window so
    /// callers can safely reconnect to the new boot without violating no-replay-after-dispatch.
    pub const DAEMON_RESTARTING: i32 = -32050;
}

const MAX_CLIENT_RELEASE_LEN: usize = 64;
const MAX_CLIENT_CAPABILITIES: usize = 32;
const MAX_CAPABILITY_TOKEN_LEN: usize = 64;

fn sanitize_client_build(mut build: ClientBuildInfo) -> Result<ClientBuildInfo, &'static str> {
    if build.release.len() > MAX_CLIENT_RELEASE_LEN || build.release.chars().any(char::is_control) {
        return Err("invalid client_build.release");
    }
    if build.capabilities.len() > MAX_CLIENT_CAPABILITIES {
        build.capabilities.truncate(MAX_CLIENT_CAPABILITIES);
    }
    build.capabilities.retain(|c| {
        !c.is_empty()
            && c.len() <= MAX_CAPABILITY_TOKEN_LEN
            && c.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    });
    Ok(build)
}

const fn allowed_during_restart(method: IpcMethod) -> bool {
    matches!(
        method,
        IpcMethod::DaemonStatus
            | IpcMethod::DaemonDoctor
            | IpcMethod::DaemonPrepareRestart
            | IpcMethod::DaemonShutdown
            | IpcMethod::McpGuidance
            | IpcMethod::McpStatus
            | IpcMethod::McpAck
            | IpcMethod::AccountSettings
            | IpcMethod::DeviceList
            | IpcMethod::ViewSubscribe
    )
}

#[derive(Debug, PartialEq, Eq)]
enum FrameError {
    TooLarge,
    Io,
}

/// Cancellation-safe reader for one `\n`-terminated frame of at most `max` bytes (None on clean
/// EOF). Partial bytes remain in caller-owned `out` if this future is cancelled inside
/// `tokio::select!`, preventing frame corruption when view notifications interleave with reads.
async fn read_frame_into<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max: usize,
) -> Result<Option<Vec<u8>>, FrameError> {
    loop {
        let buf = reader.fill_buf().await.map_err(|_| FrameError::Io)?;
        if buf.is_empty() {
            return Ok((!out.is_empty()).then(|| std::mem::take(out)));
        }
        if let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            if out.len() + pos > max {
                out.clear();
                return Err(FrameError::TooLarge);
            }
            out.extend_from_slice(&buf[..pos]);
            reader.consume(pos + 1);
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(Some(std::mem::take(out)));
        }
        let n = buf.len();
        if out.len() + n > max {
            out.clear();
            return Err(FrameError::TooLarge);
        }
        out.extend_from_slice(buf);
        reader.consume(n);
    }
}

enum WriteJsonOutcome {
    Ok,
    TooLarge,
    Io,
}

async fn write_json<W: AsyncWrite + Unpin, T: Serialize>(writer: &mut W, value: &T) -> bool {
    let Ok(mut line) = serde_json::to_vec(value) else {
        return false;
    };
    line.push(b'\n');
    writer.write_all(&line).await.is_ok() && writer.flush().await.is_ok()
}

/// Writes one NDJSON frame enforcing the negotiated `ipc_max_frame_bytes` ceiling (ES-08).
async fn write_json_bounded<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
    max_bytes: usize,
) -> WriteJsonOutcome {
    let Ok(mut line) = serde_json::to_vec(value) else {
        return WriteJsonOutcome::Io;
    };
    line.push(b'\n');
    if line.len() > max_bytes {
        return WriteJsonOutcome::TooLarge;
    }
    if writer.write_all(&line).await.is_ok() && writer.flush().await.is_ok() {
        WriteJsonOutcome::Ok
    } else {
        WriteJsonOutcome::Io
    }
}

fn ok_response(id: u64, result: Value) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0".to_string(),
        id,
        result: Some(result),
        error: None,
    }
}

fn err_response(id: u64, code: i32, message: impl Into<String>) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0".to_string(),
        id,
        result: None,
        error: Some(JsonRpcError {
            code,
            message: message.into(),
            data: None,
        }),
    }
}

fn params<T: DeserializeOwned>(value: Value) -> Result<T, EngineError> {
    serde_json::from_value(value).map_err(|e| EngineError::Invalid(format!("params: {e}")))
}

fn to_value<T: Serialize>(value: &T) -> Result<Value, EngineError> {
    serde_json::to_value(value).map_err(|e| EngineError::Internal(e.to_string()))
}

/// Per-connection authenticated session.
#[derive(Debug)]
struct Session {
    conn_id: ConnId,
    peer_pid: Option<Pid>,
    caller: Caller,
    screens: Vec<Screen>,
    is_legacy_antigravity_shim: bool,
}

/// RAII guard ensuring any unacked inbox leases owned by a connection are released on exit,
/// and unregistering live MCP IPC connections so dead-process shares can be reaped promptly.
struct ConnLeaseGuard {
    engine: Engine,
    conn_id: ConnId,
    mcp_endpoint: Option<agentchat_ports::EndpointId>,
}

impl Drop for ConnLeaseGuard {
    fn drop(&mut self) {
        self.engine.release_leases(self.conn_id);
        self.engine.unregister_connected_shim(self.conn_id);
        if let Some(ep) = &self.mcp_endpoint
            && self.engine.unregister_endpoint_conn(ep, self.conn_id)
            && tokio::runtime::Handle::try_current().is_ok()
        {
            let engine = self.engine.clone();
            let ep = ep.clone();
            self.engine.inner.tasks.spawn(async move {
                let _ = engine.reap_endpoint_if_dead(&ep).await;
            });
        }
    }
}

/// Local IPC authority server.
#[derive(Clone, Debug)]
pub struct IpcServer {
    engine: Engine,
    cookie: IpcCookie,
    previous_cookie: Option<(IpcCookie, Timestamp)>,
    handshake_timeout: Duration,
    max_connections: usize,
}

impl IpcServer {
    #[must_use]
    pub fn new(engine: Engine, cookie: IpcCookie) -> Self {
        let max_connections = engine.limits().ipc_max_connections;
        Self {
            engine,
            cookie,
            previous_cookie: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            max_connections,
        }
    }

    /// Configures a startup grace window accepting `previous` until `grace_until` (Invariant U6;
    /// gated strictly on `SO_PEERCRED` `same_user == true`).
    #[must_use]
    pub fn with_previous_cookie(
        mut self,
        previous: Option<IpcCookie>,
        grace_until: Timestamp,
    ) -> Self {
        self.previous_cookie = previous.map(|c| (c, grace_until));
        self
    }

    fn verify_cookie(&self, presented: &str, same_user: bool) -> bool {
        if self.cookie.verify(presented) {
            return true;
        }
        if same_user
            && let Some((prev, until)) = &self.previous_cookie
            && self.engine.now() <= *until
            && prev.verify(presented)
        {
            return true;
        }
        false
    }

    #[must_use]
    pub const fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections;
        self
    }

    /// Accept loop over a platform `IpcListener` until `shutdown`. Enforces a concurrency ceiling,
    /// retries transient accept errors with exponential backoff, bounds handshake duration, and
    /// drains active IPC handlers cleanly on shutdown (ES-72).
    pub async fn serve(self, listener: Box<dyn IpcListener>, shutdown: CancellationToken) {
        let slots = Arc::new(Semaphore::new(self.max_connections.max(1)));
        let this = Arc::new(self);
        let mut backoff = ACCEPT_BACKOFF_MIN;
        let mut active: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        loop {
            while active.try_join_next().is_some() {}
            let permit = tokio::select! {
                () = shutdown.cancelled() => break,
                p = Arc::clone(&slots).acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => break,
                },
            };
            tokio::select! {
                () = shutdown.cancelled() => break,
                conn = listener.accept() => match conn {
                    Ok(conn) => {
                        backoff = ACCEPT_BACKOFF_MIN;
                        let server = Arc::clone(&this);
                        let conn_shutdown = shutdown.clone();
                        active.spawn(async move {
                            let _permit = permit;
                            server.serve_connection_until(conn, conn_shutdown).await;
                        });
                    }
                    Err(PlatformError::Io(msg)) if msg == "listener closed" => {
                        drop(permit);
                        break;
                    }
                    Err(err) => {
                        drop(permit);
                        tracing::warn!(target: "agentchat::ipc", %err, ?backoff, "accept failed; retrying with backoff");
                        tokio::select! {
                            () = shutdown.cancelled() => break,
                            () = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                    }
                },
            }
        }
        // Bounded graceful drain of in-flight IPC connection handlers (ES-72).
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while active.join_next().await.is_some() {}
        })
        .await;
    }

    /// Serves one authenticated connection (handshake, dispatch loop, view pushes).
    pub async fn serve_connection(&self, conn: IpcConnection) {
        self.serve_connection_until(conn, CancellationToken::new())
            .await;
    }

    /// Serves one authenticated connection until EOF, error, or `shutdown`.
    pub async fn serve_connection_until(&self, conn: IpcConnection, shutdown: CancellationToken) {
        let max = self.engine.limits().ipc_max_frame_bytes;
        let peer = conn.peer;
        let (read_half, mut writer) = tokio::io::split(conn.stream);
        let mut reader = BufReader::new(read_half);
        let mut frame_buf = Vec::new();
        if !peer.same_user {
            let _ = write_json(
                &mut writer,
                &err_response(0, codes::UNAUTHENTICATED, "peer credentials rejected"),
            )
            .await;
            return;
        }
        let first = tokio::select! {
            () = shutdown.cancelled() => return,
            f = tokio::time::timeout(
                self.handshake_timeout,
                read_frame_into(&mut reader, &mut frame_buf, max),
            ) => match f {
                Ok(Ok(Some(frame))) => frame,
                Ok(Ok(None) | Err(FrameError::Io)) => return,
                Ok(Err(FrameError::TooLarge)) => {
                    let _ = write_json(
                        &mut writer,
                        &err_response(0, codes::INVALID_REQUEST, "frame too large"),
                    )
                    .await;
                    return;
                }
                Err(_) => {
                    let _ = write_json(
                        &mut writer,
                        &err_response(0, codes::UNAUTHENTICATED, "handshake timed out"),
                    )
                    .await;
                    return;
                }
            },
        };
        let (mut session, pending_shim, daemon_build, shim_ctx) =
            match self.handshake(&first, peer.pid, peer.same_user).await {
                Ok((session, resp, pending_shim, daemon_build, shim_ctx)) => {
                    if !write_json(&mut writer, &resp).await {
                        return;
                    }
                    (session, pending_shim, daemon_build, shim_ctx)
                }
                Err(resp) => {
                    let _ = write_json(&mut writer, &resp).await;
                    return;
                }
            };
        let mcp_endpoint = if session.caller.kind == ClientKind::McpShim {
            session.caller.endpoint.clone()
        } else {
            None
        };
        if let Some(rec) = pending_shim {
            self.engine.register_connected_shim(session.conn_id, rec);
        }
        if let Some(ep) = &mcp_endpoint {
            self.engine.register_endpoint_conn(ep, session.conn_id);
        }
        let _lease_guard = ConnLeaseGuard {
            engine: self.engine.clone(),
            conn_id: session.conn_id,
            mcp_endpoint: mcp_endpoint.clone(),
        };
        if let Some(ep) = &mcp_endpoint {
            self.engine
                .record_session_anchor_for_peer(ep, session.peer_pid, None)
                .await;
            // Inspect kernel-attested conversation identity (env/cmdline/codex marker), rebind any
            // matching parked endpoint onto `ep`, and unpark `ep` if it returned in place.
            self.engine
                .observe_mcp_conversation_and_resume(ep, session.peer_pid, &shim_ctx)
                .await;
            if daemon_build.restart_level == ShimRestartLevel::Required {
                self.engine.maybe_enqueue_required_restart_notice(ep).await;
            }
        }
        // `T-40` (`NEON-021`): Subscribe lazily to `views()` only when `ViewSubscribe` selects
        // non-empty screens (dropping when empty) so CLI/MCP/Hook connections never wake on view revs.
        let mut revs: Option<tokio::sync::broadcast::Receiver<u64>> = None;
        let mut restarting = self.engine.subscribe_restarting();
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                notice = restarting.recv() => {
                    if let Ok(reason) = notice {
                        let note = JsonRpcNotification {
                            jsonrpc: "2.0".to_string(),
                            method: "daemon.restarting".to_string(),
                            params: json!({ "reason": reason }),
                        };
                        if !write_json(&mut writer, &note).await {
                            return;
                        }
                    }
                }
                frame = read_frame_into(&mut reader, &mut frame_buf, max) => {
                    let frame = match frame {
                        Ok(Some(f)) => f,
                        Ok(None) | Err(FrameError::Io) => return,
                        Err(FrameError::TooLarge) => {
                            let _ = write_json(&mut writer, &err_response(0, codes::INVALID_REQUEST, "frame too large")).await;
                            return;
                        }
                    };
                    if !self
                        .handle_frame_io(
                            &mut session,
                            &frame,
                            &mut reader,
                            &mut frame_buf,
                            max,
                            &mut writer,
                            &shutdown,
                            &mut restarting,
                            &mut revs,
                        )
                        .await
                    {
                        return;
                    }
                }
                rev = async {
                    match revs.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if revs.is_some() => {
                    if rev.is_err() && matches!(rev, Err(tokio::sync::broadcast::error::RecvError::Closed)) {
                        return;
                    }
                    for screen in session.screens.clone() {
                        let note = JsonRpcNotification {
                            jsonrpc: "2.0".to_string(),
                            method: "view.snapshot".to_string(),
                            params: json!(ViewSnapshotNotification { snapshot: self.engine.views().snapshot(screen) }),
                        };
                        if !write_json(&mut writer, &note).await {
                            return;
                        }
                    }
                }
            }
        }
    }

    async fn handshake(
        &self,
        frame: &[u8],
        pid: Option<agentchat_platform_api::Pid>,
        same_user: bool,
    ) -> Result<
        (
            Session,
            JsonRpcResponse,
            Option<ConnectedShimRecord>,
            DaemonBuildInfo,
            agentchat_ipc_contract::ShimContext,
        ),
        Box<JsonRpcResponse>,
    > {
        let req: JsonRpcRequest = serde_json::from_slice(frame).map_err(|_| {
            Box::new(err_response(
                0,
                codes::PARSE_ERROR,
                "invalid JSON-RPC request",
            ))
        })?;
        if req.jsonrpc != "2.0" {
            return Err(Box::new(err_response(
                req.id,
                codes::INVALID_REQUEST,
                "jsonrpc must be 2.0",
            )));
        }
        if req.method != "daemon.hello" {
            return Err(Box::new(err_response(
                req.id,
                codes::UNAUTHENTICATED,
                "first message must be daemon.hello",
            )));
        }
        let hello: HelloParams = serde_json::from_value(req.params).map_err(|_| {
            Box::new(err_response(
                req.id,
                codes::INVALID_PARAMS,
                "invalid hello params",
            ))
        })?;
        if hello.ipc_version != IPC_VERSION {
            return Err(Box::new(err_response(
                req.id,
                codes::INVALID_REQUEST,
                "unsupported ipc_version",
            )));
        }
        if !self.verify_cookie(&hello.cookie, same_user) {
            return Err(Box::new(err_response(
                req.id,
                codes::UNAUTHENTICATED,
                "invalid ipc cookie",
            )));
        }
        if hello.client == ClientKind::Popup
            && !hello
                .popup_token
                .as_deref()
                .is_some_and(|t| self.engine.consume_popup_token(t))
        {
            return Err(Box::new(err_response(
                req.id,
                codes::UNAUTHENTICATED,
                "invalid popup token",
            )));
        }
        // Session binding comes ONLY from the kernel-attested peer PID (never a caller argument).
        let shim_ctx = hello.shim.clone().unwrap_or_default();
        let endpoint = match hello.client {
            ClientKind::McpShim | ClientKind::Hook | ClientKind::Cli => match pid {
                Some(_) => {
                    self.engine
                        .inner
                        .endpoints
                        .bind_client(pid, &shim_ctx)
                        .await
                }
                None => None,
            },
            ClientKind::Shell | ClientKind::View | ClientKind::Popup => None,
        };
        // Bots have no hooks, so a hook that claims to be one is forged.
        let endpoint = endpoint.filter(|ep| {
            hello.client != ClientKind::Hook || !crate::live::is_managed_bot_endpoint(ep)
        });
        let client_build = match hello.client_build {
            Some(b) => Some(
                sanitize_client_build(b)
                    .map_err(|msg| Box::new(err_response(req.id, codes::INVALID_PARAMS, msg)))?,
            ),
            None => None,
        };
        let proc_info = pid.and_then(|p| self.engine.inner.platform.processes.info(p));
        let started_at_ms = proc_info.as_ref().map(|p| p.started_at_ms);
        let exe_path = proc_info
            .as_ref()
            .and_then(|p| p.exe.as_ref())
            .map(|p| p.to_string_lossy().into_owned());
        let capabilities = client_build
            .as_ref()
            .map(|b| b.capabilities.iter().cloned().collect())
            .unwrap_or_default();
        let caller = Caller {
            kind: hello.client,
            tty: hello.client == ClientKind::Cli && hello.tty,
            endpoint: endpoint.clone(),
            capabilities,
        };
        let conn_id = ConnId(NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed));
        let pending_shim = if hello.client == ClientKind::McpShim {
            let harness = if let Some(ep) = &endpoint {
                self.engine
                    .inner
                    .endpoints
                    .list()
                    .await
                    .into_iter()
                    .find(|e| e.id == *ep)
                    .map(|e| e.runs_in)
            } else {
                None
            };
            Some(ConnectedShimRecord {
                peer_pid: pid,
                endpoint: endpoint.clone(),
                harness,
                client_build: client_build.clone(),
                started_at_ms,
                exe_path: exe_path.clone(),
            })
        } else {
            None
        };
        let shim_harness = pending_shim.as_ref().and_then(|s| s.harness.as_deref());
        let is_legacy_antigravity_shim =
            Engine::is_legacy_antigravity_shim(shim_harness, client_build.as_ref());
        let daemon_build = self.engine.daemon_build_info_with_harness(
            client_build.as_ref(),
            started_at_ms,
            exe_path.as_deref(),
            shim_harness,
        );
        let result = HelloResult {
            ipc_version: IPC_VERSION,
            view_contract: VIEW_CONTRACT_VERSION,
            bound_endpoint: endpoint.map(|e| e.0),
            daemon_build: Some(daemon_build.clone()),
        };
        let resp = ok_response(req.id, json!(result));
        Ok((
            Session {
                conn_id,
                peer_pid: pid,
                caller,
                screens: Vec::new(),
                is_legacy_antigravity_shim,
            },
            resp,
            pending_shim,
            daemon_build,
            shim_ctx,
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "connection I/O state for cancellation-safe mcp.wait, leased mcp.inbox/mcp.ask, and lazy view subscription"
    )]
    async fn handle_frame_io<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
        &self,
        session: &mut Session,
        frame: &[u8],
        reader: &mut R,
        frame_buf: &mut Vec<u8>,
        max: usize,
        writer: &mut W,
        shutdown: &CancellationToken,
        restarting: &mut tokio::sync::broadcast::Receiver<Option<String>>,
        revs: &mut Option<tokio::sync::broadcast::Receiver<u64>>,
    ) -> bool {
        let Ok(req) = serde_json::from_slice::<JsonRpcRequest>(frame) else {
            return write_json(
                writer,
                &err_response(0, codes::PARSE_ERROR, "invalid JSON-RPC request"),
            )
            .await;
        };
        let id = req.id;
        if req.jsonrpc != "2.0" {
            return write_json(
                writer,
                &err_response(id, codes::INVALID_REQUEST, "jsonrpc must be 2.0"),
            )
            .await;
        }
        let Ok(method) = serde_json::from_value::<IpcMethod>(Value::String(req.method.clone()))
        else {
            return write_json(
                writer,
                &err_response(
                    id,
                    codes::METHOD_NOT_FOUND,
                    format!("unknown method {}", req.method),
                ),
            )
            .await;
        };
        let first_time_setup = session.caller.kind == ClientKind::Cli
            && matches!(
                method,
                IpcMethod::SetupSetServer | IpcMethod::SetupStartLogin
            )
            && self.engine.allows_non_tty_grokbot_setup();
        if !method_allowed(session.caller.kind, method, session.caller.tty) && !first_time_setup {
            return write_json(
                writer,
                &err_response(
                    id,
                    codes::FORBIDDEN,
                    format!(
                        "{} is not permitted for {:?} clients",
                        req.method, session.caller.kind
                    ),
                ),
            )
            .await;
        }
        if self.engine.is_restarting() && !allowed_during_restart(method) {
            return write_json(
                writer,
                &err_response(
                    id,
                    codes::DAEMON_RESTARTING,
                    "daemon is restarting; reconnect to the new daemon",
                ),
            )
            .await;
        }

        match method {
            IpcMethod::McpWait => {
                let p: WaitParams = match params(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        return write_json(writer, &err_response(id, e.code(), e.to_string()))
                            .await;
                    }
                };
                let wait_fut = self.engine.wait_with_accept(
                    &session.caller,
                    session.conn_id,
                    session.peer_pid,
                    p,
                );
                let result = tokio::select! {
                    () = shutdown.cancelled() => return false,
                    notice = restarting.recv() => {
                        if let Ok(reason) = notice {
                            let note = JsonRpcNotification {
                                jsonrpc: "2.0".to_string(),
                                method: "daemon.restarting".to_string(),
                                params: json!({ "reason": reason }),
                            };
                            let _ = write_json(writer, &note).await;
                        }
                        return false;
                    }
                    eof = read_frame_into(reader, frame_buf, max) => match eof {
                        Ok(None) | Err(_) => return false,
                        Ok(Some(_)) => {
                            // Unexpected frame while wait is parked: cancel wait and close cleanly.
                            return false;
                        }
                    },
                    res = wait_fut => res,
                };
                let (resp, mut accept_guard, confine_rollback) = match result {
                    Ok((wait_res, _delivery, guard, rb)) => match to_value(&wait_res) {
                        Ok(v) => (ok_response(id, v), guard, rb),
                        Err(e) => {
                            if let Some(rb) = rb {
                                self.engine.rollback_confined_turns(rb).await;
                            }
                            self.engine.release_leases(session.conn_id);
                            (err_response(id, e.code(), e.to_string()), None, None)
                        }
                    },
                    Err(e) => (err_response(id, e.code(), e.to_string()), None, None),
                };
                match write_json_bounded(writer, &resp, max).await {
                    WriteJsonOutcome::Ok => {
                        if let Some(guard) = accept_guard.as_mut() {
                            guard.confirm_delivered();
                        }
                        // Disarm `confine_rollback`: content was written, confinement stays active.
                        drop(confine_rollback);
                        true
                    }
                    WriteJsonOutcome::TooLarge => {
                        drop(accept_guard);
                        if let Some(rb) = confine_rollback {
                            self.engine.rollback_confined_turns(rb).await;
                        }
                        self.engine.release_leases(session.conn_id);
                        write_json(
                            writer,
                            &err_response(
                                id,
                                codes::INVALID_REQUEST,
                                "response exceeds IPC frame limit",
                            ),
                        )
                        .await
                    }
                    WriteJsonOutcome::Io => {
                        drop(accept_guard);
                        if let Some(rb) = confine_rollback {
                            self.engine.rollback_confined_turns(rb).await;
                        }
                        self.engine.release_leases(session.conn_id);
                        false
                    }
                }
            }
            IpcMethod::McpInbox => {
                if session.caller.kind == ClientKind::McpShim && session.caller.endpoint.is_none() {
                    // An empty result would read as "no messages".
                    return write_json(
                        writer,
                        &err_response(
                            id,
                            codes::FORBIDDEN,
                            "session is not bound to an active agent endpoint; restart this MCP server (and verify --grokbot=<name> if multiple bots share this container)",
                        ),
                    )
                    .await;
                }
                let p: InboxParams = if req.params.is_null() {
                    InboxParams::default()
                } else {
                    match params(req.params) {
                        Ok(p) => p,
                        Err(e) => {
                            return write_json(writer, &err_response(id, e.code(), e.to_string()))
                                .await;
                        }
                    }
                };
                let (inbox_res, delivery_opt, confine_rollback) = self
                    .engine
                    .inbox_leased_with_rollback(&session.caller, session.conn_id, &p)
                    .await;
                let resp = match to_value(&inbox_res) {
                    Ok(v) => ok_response(id, v),
                    Err(e) => {
                        if let Some(rb) = confine_rollback {
                            self.engine.rollback_confined_turns(rb).await;
                        }
                        self.engine.release_leases(session.conn_id);
                        return write_json(writer, &err_response(id, e.code(), e.to_string()))
                            .await;
                    }
                };
                match write_json_bounded(writer, &resp, max).await {
                    WriteJsonOutcome::Ok => {
                        drop(confine_rollback);
                        if let Some(delivery) = delivery_opt {
                            let _ = self
                                .engine
                                .ack(&session.caller, session.conn_id, &AckParams { delivery })
                                .await;
                        }
                        true
                    }
                    WriteJsonOutcome::TooLarge => {
                        if let Some(rb) = confine_rollback {
                            self.engine.rollback_confined_turns(rb).await;
                        }
                        self.engine.release_leases(session.conn_id);
                        write_json(
                            writer,
                            &err_response(
                                id,
                                codes::INVALID_REQUEST,
                                "response exceeds IPC frame limit",
                            ),
                        )
                        .await
                    }
                    WriteJsonOutcome::Io => {
                        if let Some(rb) = confine_rollback {
                            self.engine.rollback_confined_turns(rb).await;
                        }
                        self.engine.release_leases(session.conn_id);
                        false
                    }
                }
            }
            IpcMethod::McpAsk => {
                // `T-20` (`AST-024`): Lease any inline `ask(wait_s > 0)` reply copy and commit
                // deletion ONLY after `write_json_bounded` returns `Ok` so client disconnect or
                // `TooLarge` leaves the unread reply intact in `inbox`.
                let p: AskParams = match params(req.params) {
                    Ok(p) => p,
                    Err(e) => {
                        return write_json(writer, &err_response(id, e.code(), e.to_string()))
                            .await;
                    }
                };
                let (resp, delivery_opt) = match self
                    .engine
                    .ask_leased(&session.caller, session.conn_id, p)
                    .await
                {
                    Ok((ask_res, delivery_opt)) => match to_value(&ask_res) {
                        Ok(v) => (ok_response(id, v), delivery_opt),
                        Err(e) => {
                            self.engine.release_leases(session.conn_id);
                            (err_response(id, e.code(), e.to_string()), None)
                        }
                    },
                    Err(e) => (err_response(id, e.code(), e.to_string()), None),
                };
                match write_json_bounded(writer, &resp, max).await {
                    WriteJsonOutcome::Ok => {
                        if let Some(delivery) = delivery_opt {
                            let _ = self
                                .engine
                                .ack(&session.caller, session.conn_id, &AckParams { delivery })
                                .await;
                        }
                        true
                    }
                    WriteJsonOutcome::TooLarge => {
                        self.engine.release_leases(session.conn_id);
                        write_json(
                            writer,
                            &err_response(
                                id,
                                codes::INVALID_REQUEST,
                                "response exceeds IPC frame limit",
                            ),
                        )
                        .await
                    }
                    WriteJsonOutcome::Io => {
                        self.engine.release_leases(session.conn_id);
                        false
                    }
                }
            }
            _ => {
                let resp = match self.dispatch(session, method, req.params, revs).await {
                    Ok(value) => ok_response(id, value),
                    Err(e) => err_response(id, e.code(), e.to_string()),
                };
                write_json(writer, &resp).await
            }
        }
    }

    async fn dispatch(
        &self,
        session: &mut Session,
        method: IpcMethod,
        raw: Value,
        revs: &mut Option<tokio::sync::broadcast::Receiver<u64>>,
    ) -> Result<Value, EngineError> {
        let engine = &self.engine;
        let caller = session.caller.clone();
        match method {
            IpcMethod::DaemonHello => {
                Err(EngineError::Invalid("already authenticated".to_string()))
            }
            IpcMethod::DaemonStatus => to_value(&engine.status().await),
            // `{"unread": true}` answers only that, without reading or leasing a message. Daemons
            // older than this ignore it and send the full report, which has no `unread` member.
            IpcMethod::DaemonDoctor if raw.get("unread") == Some(&Value::Bool(true)) => {
                Ok(json!({ "unread": engine.unread_count(&caller) }))
            }
            IpcMethod::DaemonDoctor => to_value(&engine.doctor().await),
            IpcMethod::ViewSubscribe => {
                let p: ViewSubscribeParams = params(raw)?;
                if p.screens.is_empty() {
                    *revs = None;
                } else if revs.is_none() {
                    // Subscribe BEFORE taking snapshots so zero concurrent revisions are missed.
                    *revs = Some(engine.views().subscribe());
                }
                session.screens = p.screens.clone();
                let snapshots: Vec<_> = p
                    .screens
                    .iter()
                    .map(|s| engine.views().snapshot(*s))
                    .collect();
                Ok(json!({ "snapshots": snapshots }))
            }
            IpcMethod::ViewDispatch => {
                let p: ViewDispatchParams = params(raw)?;
                engine.dispatch_view_intent(&caller, p.intent).await
            }
            IpcMethod::McpFindPeer => {
                let p: FindPeerParams = params(raw)?;
                to_value(&engine.find_peer_for(&caller, &p.query).await?)
            }
            IpcMethod::McpShareSession => {
                let p: ShareSessionParams = params(raw)?;
                if let Some(ep) = caller.endpoint.as_ref() {
                    engine
                        .record_session_anchor_for_peer(ep, session.peer_pid, None)
                        .await;
                }
                to_value(&engine.share_session(&caller, p).await?)
            }
            IpcMethod::McpAsk | IpcMethod::McpInbox | IpcMethod::McpWait => {
                // `T-40` (`NEON-018` / `CARBON-13`): Handled in outer `handle_frame_io` loop.
                Err(EngineError::Internal(
                    "handled in outer frame loop".to_string(),
                ))
            }
            IpcMethod::McpReply => {
                let p: ReplyParams = params(raw)?;
                to_value(&engine.reply(&caller, p).await?)
            }
            IpcMethod::McpStatus => {
                let p: TicketStatusParams = params(raw)?;
                if let Some(ep) = caller.endpoint.as_ref() {
                    engine.refresh_delegated_turn_deadline(ep).await;
                }
                to_value(&engine.ticket_status(&caller, &p)?)
            }
            IpcMethod::McpAck => {
                let p: AckParams = params(raw)?;
                engine.ack(&caller, session.conn_id, &p).await?;
                Ok(json!({ "acked": true }))
            }
            IpcMethod::ShareOpen => {
                let p: ShareOpenParams = params(raw)?;
                to_value(&engine.open_share_for_caller(&caller, &p.url).await?)
            }
            IpcMethod::ShareRevoke => {
                let p: ShareRevokeParams = params(raw)?;
                engine.revoke_share(&caller, &p.session).await?;
                Ok(json!({ "revoked": true }))
            }
            IpcMethod::ShareSetMode => {
                let p: ShareSetModeParams = params(raw)?;
                to_value(
                    &engine
                        .set_mode(&caller, &p.session, p.mode, ChangeOrigin::Local)
                        .await?,
                )
            }
            IpcMethod::ApprovalDecide => {
                let p: ApprovalDecideParams = params(raw)?;
                if p.decision != OwnerDecision::Decline {
                    engine.refuse_widening_during_delegated_turn()?;
                }
                to_value(
                    &engine
                        .decide(
                            &caller,
                            &p.hold,
                            p.decision,
                            p.edited_reply,
                            p.confirm_code.as_deref(),
                        )
                        .await?,
                )
            }
            IpcMethod::PluginTrust => {
                let p: PluginTrustParams = params(raw)?;
                engine
                    .trust_plugin(&caller, &p.publisher, &p.sha256_hex)
                    .await?;
                Ok(json!({ "trusted": true }))
            }
            IpcMethod::SetupSetServer => {
                let url = raw
                    .get("url")
                    .and_then(Value::as_str)
                    .ok_or_else(|| EngineError::Invalid("missing url".to_string()))?;
                engine.set_server(&caller, url).await?;
                Ok(json!({ "ok": true }))
            }
            IpcMethod::SetupStartLogin => to_value(&engine.start_login(&caller).await?),
            IpcMethod::SetupSignOut => {
                engine.sign_out(&caller).await?;
                Ok(json!({ "ok": true }))
            }
            IpcMethod::HookEvent => {
                let p: HookEventParams = params(raw)?;
                engine
                    .hook_event_from_peer(&caller, session.peer_pid, &p)
                    .await
            }
            IpcMethod::McpConnect => {
                let p: ConnectParams = params(raw)?;
                if let Some(ep) = caller.endpoint.as_ref() {
                    engine
                        .record_session_anchor_for_peer(ep, session.peer_pid, None)
                        .await;
                }
                to_value(&engine.connect_share(&caller, &p.url).await?)
            }
            IpcMethod::McpCloseSession => {
                let p: CloseParams = if raw.is_null() {
                    CloseParams::default()
                } else {
                    parse_close_params(&raw)
                        .map_err(|e| EngineError::Invalid(format!("params: {e}")))?
                };
                to_value(&engine.close_session(&caller, p).await?)
            }
            IpcMethod::McpReadShared => {
                let p: ReadSharedParams = params(raw)?;
                to_value(&engine.read_shared(&caller, &p).await?)
            }
            IpcMethod::McpSearchShared => {
                let p: SearchSharedParams = params(raw)?;
                to_value(&engine.search_shared(&caller, &p).await?)
            }
            IpcMethod::ShareSetActionPolicy => {
                let p: ShareSetActionPolicyParams = params(raw)?;
                let effective = engine
                    .set_session_action_policy(&caller, &p.session, p.policy, ChangeOrigin::Local)
                    .await?;
                Ok(json!({ "effective_action_policy": effective }))
            }
            IpcMethod::AccountSetActionPolicy => {
                let p: AccountSetActionPolicyParams = params(raw)?;
                let on = engine
                    .set_account_action_policy(
                        &caller,
                        p.allow_own_computer_actions,
                        ChangeOrigin::Local,
                    )
                    .await?;
                Ok(json!({ "allow_own_computer_actions": on }))
            }
            IpcMethod::AccountSetReadScope => {
                let p: AccountSetReadScopeParams = params(raw)?;
                let on = engine
                    .set_account_read_scope(&caller, p.restrict_reads_to_workspace)
                    .await?;
                Ok(json!({ "restrict_reads_to_workspace": on }))
            }
            IpcMethod::AccountSettings => to_value(&engine.account_settings(&caller)?),
            IpcMethod::DeviceList => to_value(&engine.list_own_devices(&caller).await?),
            IpcMethod::DeviceConfirmOwn => {
                let p: DeviceConfirmOwnParams = params(raw)?;
                engine.refuse_widening_during_delegated_turn()?;
                to_value(&engine.compat_confirm_own_device(&caller, &p.device).await?)
            }
            IpcMethod::DeviceForgetOwn => {
                let _p: DeviceForgetOwnParams = params(raw)?;
                if matches!(caller.kind, ClientKind::McpShim | ClientKind::Hook) {
                    return Err(EngineError::Forbidden(
                        "agents cannot manage linked devices".to_string(),
                    ));
                }
                Err(EngineError::Invalid(
                    "devices signed into your account are trusted automatically; remove a device from your account settings to revoke it"
                        .to_string(),
                ))
            }
            IpcMethod::McpGuidance => to_value(
                &engine.guidance_bundle_for_session(&caller, session.is_legacy_antigravity_shim),
            ),
            IpcMethod::DaemonPrepareRestart => to_value(&engine.prepare_restart()),
            IpcMethod::DaemonShutdown => {
                let p: DaemonShutdownParams = if raw.is_null() {
                    DaemonShutdownParams::default()
                } else {
                    params(raw)?
                };
                to_value(&engine.request_daemon_shutdown(p))
            }
            IpcMethod::McpReadAttachment => {
                let p: ReadAttachmentParams = params(raw)?;
                to_value(&engine.read_attachment(&caller, &p).await?)
            }
            IpcMethod::AttachmentsList => {
                let p: AttachmentsListParams = if raw.is_null() {
                    AttachmentsListParams::default()
                } else {
                    params(raw)?
                };
                to_value(&engine.attachments_list(&caller, &p)?)
            }
            IpcMethod::AttachmentsOpen => {
                let p: AttachmentsOpenParams = params(raw)?;
                to_value(&engine.attachments_open(&caller, &p).await?)
            }
            IpcMethod::AttachmentsExport => {
                let p: AttachmentsExportParams = params(raw)?;
                to_value(&engine.attachments_export(&caller, &p).await?)
            }
            IpcMethod::AttachmentsRemove => {
                let p: AttachmentsRemoveParams = if raw.is_null() {
                    AttachmentsRemoveParams::default()
                } else {
                    params(raw)?
                };
                to_value(&engine.attachments_remove(&caller, &p).await?)
            }
            IpcMethod::AttachmentsRevoke => {
                let p: AttachmentsRevokeParams = params(raw)?;
                to_value(&engine.attachments_revoke(&caller, &p).await?)
            }
            IpcMethod::AccountSetAttachmentPolicy => {
                let p: AccountSetAttachmentPolicyParams = params(raw)?;
                let policy = engine
                    .set_attachment_outbound_policy(&caller, p.policy)
                    .await?;
                Ok(json!({ "attachment_outbound_policy": policy }))
            }
        }
    }
}
