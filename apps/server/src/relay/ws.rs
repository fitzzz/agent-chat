//! `GET /relay/v1/ws`: the raw Axum WebSocket transport for [`super::session`].
//!
//! The upgrade handler spawns the protocol session with `laravel::task::spawn` (which carries the
//! application context: database, cache, config) and the socket pump only shuttles text frames.

use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::SplitSink;
use futures_util::{SinkExt as _, StreamExt as _};
use laravel::axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use laravel::container::Inject;
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};
use tokio::sync::mpsc;

use super::hub::Hub;
use super::session::{self, CLOSE_NORMAL, CLOSE_POLICY, CLOSE_PROTOCOL, Outbound};
use crate::config::ServerSettings;
use crate::domain::limits::{MAX_ENVELOPE_BYTES, WS_UPGRADES_PER_MINUTE_PER_IP};
use crate::domain::secrets::random_bytes32;

/// Largest client frame: one maximum envelope plus JSON framing headroom.
pub const MAX_FRAME_BYTES: usize = MAX_ENVELOPE_BYTES + 16_384;

/// Maximum time to wait for a stalled TCP WebSocket write before closing the socket.
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// RFC 6455 protocol-level WebSocket `Ping` keepalive interval (keeps connections alive past
/// 20 s / 60 s reverse-proxy idle timeouts without application-layer DB traffic).
pub const WS_PING_INTERVAL: Duration = Duration::from_secs(15);

/// Closes a socket that sends nothing for this long (three [`WS_PING_INTERVAL`]s), so a half-open
/// connection stops counting as live in the [`Hub`]. Clients Ping every 15 s, and every RFC 6455
/// client also answers the protocol Pings above.
pub const WS_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(45);

/// Bound on a best-effort close frame to a peer that may no longer be reading.
const WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// RFC 6455 "going away", sent when an outbound write stalls.
const CLOSE_GOING_AWAY: u16 = 1001;

/// Computes the canonical ASCII origin (`scheme://host[:port]`, default ports stripped) for the
/// upgrade request, honoring trusted reverse-proxy `X-Forwarded-Proto` / `X-Forwarded-Host`
/// headers (already stripped by Laravel for untrusted peers) and matching
/// `url::Url::origin().ascii_serialization()` on the client.
fn request_origin(request: &Request) -> laravel::Result<String> {
    // Reject requests missing both a trusted forwarded host and a Host header.
    let raw_host = request
        .header("x-forwarded-host")
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .or_else(|| {
            request
                .header("host")
                .map(str::trim)
                .filter(|v| !v.is_empty())
        })
        .ok_or_else(|| laravel::abort_with(400, "missing Host header"))?;
    if raw_host
        .bytes()
        .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return Err(laravel::abort_with(400, "invalid Host header"));
    }
    let origin = request.origin();
    crate::domain::validate_server_origin(&origin)
        .map_err(|_| laravel::abort_with(400, "invalid Host header"))
}

pub async fn upgrade(hub: Inject<Hub>, request: Request) -> laravel::Result<Response> {
    let config = laravel::config();
    if !crate::http::guards::transport_allowed(&request, config.section::<ServerSettings>()) {
        return Err(laravel::abort_with(403, "the relay requires https"));
    }
    let rate_key = format!("relay-ws-upgrade:{}", request.ip());
    if rate_limit::attempt(&rate_key, Limit::per_minute(WS_UPGRADES_PER_MINUTE_PER_IP))
        .await?
        .is_err()
    {
        return Err(laravel::abort_with(429, "too many relay connections"));
    }
    let origin = request_origin(&request)?;
    let (parts, _body) = request.into_http().into_parts();
    let mut parts = parts;
    let ws =
        <WebSocketUpgrade as laravel::axum::extract::FromRequestParts<()>>::from_request_parts(
            &mut parts,
            &(),
        )
        .await
        .map_err(|_| laravel::abort_with(426, "a WebSocket upgrade is required"))?;

    let preauth_permit = hub
        .try_acquire_preauth()
        .ok_or_else(|| laravel::abort_with(503, "too many pending relay handshakes"))?;

    let (in_tx, in_rx) = mpsc::channel::<String>(64);
    let (out_tx, out_rx) = mpsc::channel::<Outbound>(64);
    let nonce = random_bytes32()?;
    let hub: Arc<Hub> = hub.into();
    laravel::task::spawn(session::run_with_preauth_permit(
        in_rx,
        out_tx,
        hub,
        nonce,
        origin,
        Some(preauth_permit),
    ));

    Ok(ws
        .max_message_size(MAX_FRAME_BYTES)
        .max_frame_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| pump(socket, in_tx, out_rx))
        .into_response())
}

/// Moves frames between the socket and the session until either side ends.
///
/// The WebSocket is split into independent reader and writer halves so outbound `Deliver` bursts
/// from `session::serve` always drain to TCP even when `in_tx` is full from pipelined client
/// frames, preventing a bidirectional bounded-channel deadlock.
pub async fn pump(
    socket: WebSocket,
    in_tx: mpsc::Sender<String>,
    out_rx: mpsc::Receiver<Outbound>,
) {
    pump_with_timeouts(
        socket,
        in_tx,
        out_rx,
        WS_PING_INTERVAL,
        WS_READ_IDLE_TIMEOUT,
    )
    .await;
}

/// Like [`pump`] with an explicit RFC 6455 `Message::Ping` keepalive interval (used by tests).
pub async fn pump_with_ping_interval(
    socket: WebSocket,
    in_tx: mpsc::Sender<String>,
    out_rx: mpsc::Receiver<Outbound>,
    ping_interval: Duration,
) {
    // The floor keeps very short test intervals from closing sockets under scheduler jitter.
    let read_idle_timeout = ping_interval.saturating_mul(3).max(Duration::from_secs(1));
    pump_with_timeouts(socket, in_tx, out_rx, ping_interval, read_idle_timeout).await;
}

/// Sends a close frame, giving up after [`WS_CLOSE_TIMEOUT`].
async fn close_bounded(
    ws_sink: &mut SplitSink<WebSocket, Message>,
    code: u16,
    reason: &'static str,
) {
    let _ = tokio::time::timeout(
        WS_CLOSE_TIMEOUT,
        ws_sink.send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }))),
    )
    .await;
}

/// Like [`pump`] with explicit keepalive and read-idle timeouts.
///
/// A socket that yields no frame of any kind for `read_idle_timeout` is closed with
/// `1000 "idle timeout"`. Time spent waiting for the session to accept a frame does not count.
pub async fn pump_with_timeouts(
    socket: WebSocket,
    in_tx: mpsc::Sender<String>,
    mut out_rx: mpsc::Receiver<Outbound>,
    ping_interval: Duration,
    read_idle_timeout: Duration,
) {
    let (mut ws_sink, mut ws_stream) = socket.split();
    let (close_tx, mut close_rx) = mpsc::channel::<(u16, &'static str)>(1);

    let reader = async move {
        loop {
            let Ok(incoming) = tokio::time::timeout(read_idle_timeout, ws_stream.next()).await
            else {
                let _ = close_tx.try_send((CLOSE_NORMAL, "idle timeout"));
                // End the session now, even if the dead socket never accepts the close frame.
                drop(in_tx);
                let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, close_tx.closed()).await;
                return;
            };
            let Some(incoming) = incoming else { return };
            match incoming {
                Ok(Message::Text(text)) => {
                    if in_tx.send(text.as_str().to_owned()).await.is_err() {
                        return;
                    }
                }
                Ok(Message::Binary(_)) => {
                    let _ = close_tx.send((CLOSE_PROTOCOL, "text frames only")).await;
                    close_tx.closed().await;
                    return;
                }
                Ok(Message::Ping(_) | Message::Pong(_)) => {}
                Ok(Message::Close(_)) | Err(_) => return,
            }
        }
    };

    let writer = async move {
        let mut keepalive = tokio::time::interval(ping_interval);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await;
        loop {
            tokio::select! {
                biased;
                Some((code, reason)) = close_rx.recv() => {
                    close_bounded(&mut ws_sink, code, reason).await;
                    return;
                }
                _ = keepalive.tick() => {
                    let sent = tokio::time::timeout(
                        WS_WRITE_TIMEOUT,
                        ws_sink.send(Message::Ping(laravel::axum::body::Bytes::new())),
                    )
                    .await;
                    if sent.is_err() {
                        close_bounded(&mut ws_sink, CLOSE_GOING_AWAY, "write timeout").await;
                    }
                    if !matches!(sent, Ok(Ok(()))) {
                        return;
                    }
                }
                outgoing = out_rx.recv() => match outgoing {
                    Some(Outbound::Frame(frame)) => {
                        let Ok(text) = serde_json::to_string(&frame) else {
                            let _ = ws_sink
                                .send(Message::Close(Some(CloseFrame {
                                    code: CLOSE_POLICY,
                                    reason: "encoding failed".into(),
                                })))
                                .await;
                            return;
                        };
                        let sent = tokio::time::timeout(
                            WS_WRITE_TIMEOUT,
                            ws_sink.send(Message::Text(text.into())),
                        )
                        .await;
                        if sent.is_err() {
                            close_bounded(&mut ws_sink, CLOSE_GOING_AWAY, "write timeout").await;
                        }
                        if !matches!(sent, Ok(Ok(()))) {
                            return;
                        }
                    }
                    Some(Outbound::Close { code, reason }) => {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            ws_sink.send(Message::Close(Some(CloseFrame {
                                code,
                                reason: reason.into(),
                            }))),
                        )
                        .await;
                        return;
                    }
                    None => return,
                },
            }
        }
    };

    tokio::select! {
        () = reader => {}
        () = writer => {}
    }
}
