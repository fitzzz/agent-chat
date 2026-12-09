//! `GET /relay/v1/ws`: the raw Axum WebSocket transport for [`super::session`].
//!
//! The upgrade handler spawns the protocol session with `laravel::task::spawn` (which carries the
//! application context: database, cache, config) and the socket pump only shuttles text frames.

use std::sync::Arc;

use laravel::axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use laravel::container::Inject;
use laravel::prelude::*;
use tokio::sync::mpsc;

use super::hub::Hub;
use super::session::{self, CLOSE_POLICY, CLOSE_PROTOCOL, Outbound};
use crate::config::ServerSettings;
use crate::domain::limits::MAX_ENVELOPE_BYTES;
use crate::domain::secrets::random_bytes32;

/// Largest client frame: one maximum envelope plus JSON framing headroom.
pub const MAX_FRAME_BYTES: usize = MAX_ENVELOPE_BYTES + 16_384;

/// Computes the ASCII origin (`scheme://host[:port]`, default ports stripped) for the upgrade
/// request, matching `url::Url::origin().ascii_serialization()` on the client.
fn request_origin(request: &Request) -> laravel::Result<String> {
    let scheme = if request.is_secure() { "https" } else { "http" };
    let host_raw = request
        .header("host")
        .ok_or_else(|| laravel::abort_with(400, "missing Host header"))?
        .trim();
    if host_raw.is_empty()
        || host_raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return Err(laravel::abort_with(400, "invalid Host header"));
    }
    let lower = host_raw.to_ascii_lowercase();
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    let host = lower.strip_suffix(default_port).unwrap_or(&lower);
    Ok(format!("{scheme}://{host}"))
}

pub async fn upgrade(hub: Inject<Hub>, request: Request) -> laravel::Result<Response> {
    let config = laravel::config();
    if !crate::http::guards::transport_allowed(&request, config.section::<ServerSettings>()) {
        return Err(laravel::abort_with(403, "the relay requires https"));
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

    let (in_tx, in_rx) = mpsc::channel::<String>(64);
    let (out_tx, out_rx) = mpsc::channel::<Outbound>(64);
    let nonce = random_bytes32()?;
    let hub: Arc<Hub> = hub.into();
    laravel::task::spawn(session::run(in_rx, out_tx, hub, nonce, origin));

    Ok(ws
        .max_message_size(MAX_FRAME_BYTES)
        .max_frame_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| pump(socket, in_tx, out_rx))
        .into_response())
}

async fn close(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })))
        .await;
}

/// Moves frames between the socket and the session until either side ends.
pub async fn pump(
    mut socket: WebSocket,
    in_tx: mpsc::Sender<String>,
    mut out_rx: mpsc::Receiver<Outbound>,
) {
    loop {
        tokio::select! {
            incoming = socket.recv() => match incoming {
                Some(Ok(Message::Text(text))) => {
                    if in_tx.send(text.as_str().to_owned()).await.is_err() {
                        return;
                    }
                }
                Some(Ok(Message::Binary(_))) => {
                    close(&mut socket, CLOSE_PROTOCOL, "text frames only").await;
                    return;
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Close(_)) | Err(_)) | None => return,
            },
            outgoing = out_rx.recv() => match outgoing {
                Some(Outbound::Frame(frame)) => {
                    let Ok(text) = serde_json::to_string(&frame) else {
                        close(&mut socket, CLOSE_POLICY, "encoding failed").await;
                        return;
                    };
                    if socket.send(Message::Text(text.into())).await.is_err() {
                        return;
                    }
                }
                Some(Outbound::Close { code, reason }) => {
                    close(&mut socket, code, reason).await;
                    return;
                }
                None => return,
            },
        }
    }
}
