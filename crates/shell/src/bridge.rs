//! Optional loopback View bridge for Round-2 web-technology views (Tauri, WebView, local pages).
//!
//! Binds `127.0.0.1:0` only. Every request must carry `Authorization: Bearer <token>` (256-bit
//! CSPRNG token, compared in constant time) and a `Host` of `127.0.0.1:<port>` or
//! `localhost:<port>` (DNS-rebinding defense). No CORS headers are ever sent.
//!
//! - `GET  /v1/snapshot/{screen}`: latest `ViewSnapshot` JSON for `tray|setup|sessions|approvals|activity`
//! - `GET  /v1/events`: `text/event-stream` of `event: snapshot` frames (current state first)
//! - `POST /v1/dispatch`: body `{"intent": ViewIntent}`; queued for the daemon (`202 Accepted`)

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agentchat_ipc_contract::ViewDispatchParams;
use agentchat_viewmodel::{Screen, ScreenState, ViewIntent, ViewSnapshot};
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Serialize;
use tokio::io::AsyncWriteExt as _;
use tokio::sync::{mpsc, watch};
use tokio_util::codec::{BytesCodec, FramedRead};
use tokio_util::sync::CancellationToken;

use crate::ShellError;

/// Latest snapshot per screen plus a monotonically increasing connection generation so SSE
/// clients still receive fresh snapshots if the daemon restarts and resets `rev` to `1`.
#[derive(Clone, Debug, Default)]
pub struct BridgeFeed {
    pub generation: u64,
    pub screens: Snapshots,
}

/// Latest snapshot per screen.
pub type Snapshots = BTreeMap<String, ViewSnapshot>;

/// SSE keep-alive interval.
pub const KEEPALIVE: Duration = Duration::from_secs(15);

/// What a Round-2 view needs to connect (persisted as `ui-bridge.json`, mode `0600`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BridgeInfo {
    pub v: u16,
    pub url: String,
    pub token: String,
}

#[must_use]
pub fn screen_name(screen: Screen) -> &'static str {
    match screen {
        Screen::Tray => "tray",
        Screen::Setup => "setup",
        Screen::Sessions => "sessions",
        Screen::Approvals => "approvals",
        Screen::Activity => "activity",
    }
}

#[must_use]
pub fn screen_of(snapshot: &ViewSnapshot) -> Screen {
    match snapshot.state {
        ScreenState::Tray(_) => Screen::Tray,
        ScreenState::Setup(_) => Screen::Setup,
        ScreenState::Sessions(_) => Screen::Sessions,
        ScreenState::Approvals(_) => Screen::Approvals,
        ScreenState::Activity(_) => Screen::Activity,
    }
}

#[derive(Clone)]
struct BridgeState {
    token: Arc<String>,
    hosts: Arc<[String; 2]>,
    snapshots: watch::Receiver<BridgeFeed>,
    online: Arc<AtomicBool>,
    intents: mpsc::Sender<ViewIntent>,
    shutdown: CancellationToken,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

const TRAY_UI_HTML: &str = include_str!("../assets/tray.html");
const TRAY_UI_CSS: &str = include_str!("../assets/tray.css");
const TRAY_UI_JS: &str = include_str!("../assets/tray.js");
const INTER_FONT: &[u8] = include_bytes!("../assets/InterVariable.woff2");

const TRAY_UI_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
    font-src 'self'; connect-src 'self'; frame-ancestors 'none'";

fn check_host(state: &BridgeState, headers: &HeaderMap) -> Result<(), StatusCode> {
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    if state.hosts.iter().any(|h| h == host) {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

fn authorize(state: &BridgeState, headers: &HeaderMap) -> Result<(), StatusCode> {
    check_host(state, headers)?;
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or_default();
    if constant_time_eq(presented.as_bytes(), state.token.as_bytes()) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn tray_html(State(state): State<BridgeState>, headers: HeaderMap) -> Response {
    if let Err(code) = check_host(&state, &headers) {
        return code.into_response();
    }
    Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("content-security-policy", TRAY_UI_CSP)
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .body(Body::from(TRAY_UI_HTML))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn tray_css(State(state): State<BridgeState>, headers: HeaderMap) -> Response {
    if let Err(code) = check_host(&state, &headers) {
        return code.into_response();
    }
    Response::builder()
        .header(header::CONTENT_TYPE, "text/css; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-content-type-options", "nosniff")
        .body(Body::from(TRAY_UI_CSS))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn tray_js(State(state): State<BridgeState>, headers: HeaderMap) -> Response {
    if let Err(code) = check_host(&state, &headers) {
        return code.into_response();
    }
    Response::builder()
        .header(header::CONTENT_TYPE, "text/javascript; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-content-type-options", "nosniff")
        .body(Body::from(TRAY_UI_JS))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn tray_font(State(state): State<BridgeState>, headers: HeaderMap) -> Response {
    if let Err(code) = check_host(&state, &headers) {
        return code.into_response();
    }
    Response::builder()
        .header(header::CONTENT_TYPE, "font/woff2")
        .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
        .header("x-content-type-options", "nosniff")
        .body(Body::from(INTER_FONT))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn snapshot(
    State(state): State<BridgeState>,
    headers: HeaderMap,
    Path(screen): Path<String>,
) -> Response {
    if let Err(code) = authorize(&state, &headers) {
        return code.into_response();
    }
    let found = state.snapshots.borrow().screens.get(&screen).cloned();
    match found {
        Some(s) => axum::Json(s).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn dispatch(
    State(state): State<BridgeState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Err(code) = authorize(&state, &headers) {
        return code.into_response();
    }
    if !state.online.load(Ordering::Acquire) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let Ok(params) = serde_json::from_slice::<ViewDispatchParams>(&body) else {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    };
    match state.intents.try_send(params.intent) {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn events(State(state): State<BridgeState>, headers: HeaderMap) -> Response {
    if let Err(code) = authorize(&state, &headers) {
        return code.into_response();
    }
    let (mut tx, rx) = tokio::io::duplex(64 * 1024);
    let mut updates = state.snapshots.clone();
    let shutdown = state.shutdown.clone();
    tokio::spawn(async move {
        let mut sent: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        let mut keepalive = tokio::time::interval(KEEPALIVE);
        keepalive.tick().await;
        loop {
            let current = updates.borrow_and_update().clone();
            let generation = current.generation;
            for (screen, snap) in &current.screens {
                if sent.get(screen) == Some(&(generation, snap.rev)) {
                    continue;
                }
                let Ok(json) = serde_json::to_string(snap) else {
                    continue;
                };
                let frame = format!("event: snapshot\ndata: {json}\n\n");
                if tx.write_all(frame.as_bytes()).await.is_err() {
                    return;
                }
                sent.insert(screen.clone(), (generation, snap.rev));
            }
            tokio::select! {
                () = shutdown.cancelled() => return,
                changed = updates.changed() => if changed.is_err() { return },
                _ = keepalive.tick() => {
                    if tx.write_all(b": keep-alive\n\n").await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(FramedRead::new(rx, BytesCodec::new())))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Starts the bridge; it stops when `shutdown` is cancelled.
///
/// # Errors
/// The loopback listener cannot be bound.
pub async fn start_bridge(
    token: &[u8; 32],
    snapshots: watch::Receiver<BridgeFeed>,
    online: Arc<AtomicBool>,
    intents: mpsc::Sender<ViewIntent>,
    shutdown: CancellationToken,
) -> Result<(BridgeInfo, tokio::task::JoinHandle<()>), ShellError> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| ShellError::Bridge(format!("bind loopback: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| ShellError::Bridge(e.to_string()))?
        .port();
    let token_hex: String = token.iter().map(|b| format!("{b:02x}")).collect();
    let state = BridgeState {
        token: Arc::new(token_hex.clone()),
        hosts: Arc::new([format!("127.0.0.1:{port}"), format!("localhost:{port}")]),
        snapshots,
        online,
        intents,
        shutdown: shutdown.clone(),
    };
    let app = Router::new()
        .route("/", get(tray_html))
        .route("/tray", get(tray_html))
        .route("/assets/tray.css", get(tray_css))
        .route("/assets/tray.js", get(tray_js))
        .route("/assets/InterVariable.woff2", get(tray_font))
        .route("/v1/snapshot/{screen}", get(snapshot))
        .route("/v1/events", get(events))
        .route("/v1/dispatch", post(dispatch))
        .with_state(state);
    let task = tokio::spawn(async move {
        let served = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
        if let Err(e) = served {
            tracing::warn!(error = %e, "view bridge stopped");
        }
    });
    Ok((
        BridgeInfo {
            v: 1,
            url: format!("http://127.0.0.1:{port}"),
            token: token_hex,
        },
        task,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn tray_ui_assets_follow_locked_design_rules() {
        assert!(!TRAY_UI_CSS.contains("Geist Mono"));
        assert!(!TRAY_UI_CSS.contains("monospace"));
        assert!(!TRAY_UI_HTML.contains('\u{2014}'));
        assert!(!TRAY_UI_CSS.contains('\u{2014}'));
        assert!(!TRAY_UI_JS.contains('\u{2014}'));
        assert!(TRAY_UI_HTML.contains("Open Web Portal"));
        assert!(!TRAY_UI_HTML.contains("chat.acme.laravel.cloud"));
        assert!(TRAY_UI_CSS.contains(".decline-right"));
    }

    #[test]
    fn tray_ui_renders_live_turns_action_previews_and_both_dials() {
        assert!(TRAY_UI_HTML.contains("id=\"tray-live\""));
        assert!(TRAY_UI_HTML.contains("id=\"tray-sessions\""));
        for needle in [
            "active_turn",
            "stop_active_turn",
            "action_request",
            "command_preview",
            "wait_deadline_ms",
            "set_answering_mode",
            "set_session_action_policy",
            "Questions go to",
            "Actions without asking",
            "Auto-reply",
            "Everyone connected here",
        ] {
            assert!(TRAY_UI_JS.contains(needle), "{needle}");
        }
        assert!(TRAY_UI_CSS.contains(".live-strip"));
        assert!(!TRAY_UI_JS.contains("Geist"));
    }
}
