//! End-to-end shell behavior against a fake daemon speaking the real NDJSON JSON-RPC contract,
//! driven by the golden `contracts/fixtures/view/*.json` snapshots.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test helpers fail loudly"
)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_ipc_contract::{HelloResult, JsonRpcNotification, JsonRpcRequest, JsonRpcResponse};
use agentchat_platform_api::{
    IpcConnection, LocalIpc, Notification, NotificationEvent, Notifier, NotifierCapabilities,
    PlatformError, ShellPlatform, SurfaceLauncher, SurfaceRequest, TrayEvent, TrayHost, TrayIcon,
    TrayMenuItem, TrayModel,
};
use agentchat_shell::bridge::BridgeInfo;
use agentchat_shell::client::read_frame;
use agentchat_shell::{ShellConfig, run_shell};
use agentchat_testkit::{FakeLifecycle, FakeLocalIpc, FakePaths};
use agentchat_viewmodel::{Screen, ScreenState, TrayView, ViewIntent, ViewSnapshot};
use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const ENDPOINT: &str = "daemon-test";
const COOKIE: &str = "c0ffee";

fn fixture(name: &str) -> ViewSnapshot {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/fixtures/view")
        .join(format!("{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn tray_view(s: &ViewSnapshot) -> TrayView {
    match &s.state {
        ScreenState::Tray(t) => t.clone(),
        _ => panic!("not a tray fixture"),
    }
}

// --- Recording platform doubles ---

#[derive(Default)]
struct RecordingTray {
    models: Mutex<Vec<TrayModel>>,
    events: Mutex<Option<mpsc::Sender<TrayEvent>>>,
    stopped: Mutex<bool>,
}

#[async_trait]
impl TrayHost for RecordingTray {
    async fn start(
        &self,
        initial: TrayModel,
        events: mpsc::Sender<TrayEvent>,
    ) -> Result<(), PlatformError> {
        self.models.lock().unwrap().push(initial);
        *self.events.lock().unwrap() = Some(events);
        Ok(())
    }
    async fn apply(&self, model: TrayModel) -> Result<(), PlatformError> {
        self.models.lock().unwrap().push(model);
        Ok(())
    }
    async fn stop(&self) -> Result<(), PlatformError> {
        *self.stopped.lock().unwrap() = true;
        Ok(())
    }
}

#[derive(Default)]
struct RecordingNotifier {
    shown: Mutex<Vec<Notification>>,
    dismissed: Mutex<Vec<String>>,
    events: Mutex<Option<mpsc::Sender<NotificationEvent>>>,
}

#[async_trait]
impl Notifier for RecordingNotifier {
    async fn capabilities(&self) -> NotifierCapabilities {
        NotifierCapabilities {
            actions: true,
            persistence: true,
            markup: true,
        }
    }
    async fn start(&self, events: mpsc::Sender<NotificationEvent>) -> Result<(), PlatformError> {
        *self.events.lock().unwrap() = Some(events);
        Ok(())
    }
    async fn show(&self, notification: Notification) -> Result<(), PlatformError> {
        self.shown.lock().unwrap().push(notification);
        Ok(())
    }
    async fn dismiss(&self, key: &str) -> Result<(), PlatformError> {
        self.dismissed.lock().unwrap().push(key.to_string());
        Ok(())
    }
}

#[derive(Default)]
struct RecordingSurfaces {
    opened: Mutex<Vec<SurfaceRequest>>,
}

#[async_trait]
impl SurfaceLauncher for RecordingSurfaces {
    async fn open(&self, request: SurfaceRequest) -> Result<(), PlatformError> {
        self.opened.lock().unwrap().push(request);
        Ok(())
    }
}

struct Harness {
    ipc: FakeLocalIpc,
    tray: Arc<RecordingTray>,
    notifier: Arc<RecordingNotifier>,
    surfaces: Arc<RecordingSurfaces>,
    platform: ShellPlatform,
    _root: PathBuf,
}

fn harness() -> Harness {
    let ipc = FakeLocalIpc::default();
    let tray = Arc::new(RecordingTray::default());
    let notifier = Arc::new(RecordingNotifier::default());
    let surfaces = Arc::new(RecordingSurfaces::default());
    let root = std::env::temp_dir().join(format!("agentchat-shell-{}", std::process::id()));
    let platform = ShellPlatform {
        caps: agentchat_platform_api::PlatformCapabilities {
            os: agentchat_platform_api::Os::Linux,
            desktop: None,
            headless: false,
            has_native_tray: true,
            has_notification_actions: true,
            requires_daemon_claude_hold: false,
            supports_codex_control_socket: true,
            max_local_socket_path_bytes: 108,
        },
        paths: Arc::new(FakePaths { root: root.clone() }),
        ipc: Arc::new(ipc.clone()),
        tray: tray.clone(),
        notifier: notifier.clone(),
        surfaces: surfaces.clone(),
        lifecycle: Arc::new(FakeLifecycle),
    };
    Harness {
        ipc,
        tray,
        notifier,
        surfaces,
        platform,
        _root: root,
    }
}

/// The daemon side of one connection.
struct FakeDaemon {
    reader: BufReader<tokio::io::ReadHalf<Box<dyn agentchat_platform_api::IpcStream>>>,
    writer: tokio::io::WriteHalf<Box<dyn agentchat_platform_api::IpcStream>>,
    buf: Vec<u8>,
}

impl FakeDaemon {
    fn new(conn: IpcConnection) -> Self {
        let (r, w) = tokio::io::split(conn.stream);
        Self {
            reader: BufReader::new(r),
            writer: w,
            buf: Vec::new(),
        }
    }

    async fn next_request(&mut self) -> JsonRpcRequest {
        let more = tokio::time::timeout(
            Duration::from_secs(2),
            read_frame(&mut self.reader, &mut self.buf, 1 << 20),
        )
        .await
        .expect("request within 2s")
        .unwrap();
        assert!(more, "client hung up");
        serde_json::from_slice(&self.buf).unwrap()
    }

    async fn send(&mut self, value: &impl serde::Serialize) {
        let mut line = serde_json::to_string(value).unwrap();
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await.unwrap();
    }

    async fn reply(&mut self, id: u64, result: Value) {
        self.send(&JsonRpcResponse {
            jsonrpc: "2.0".into(),
            id,
            result: Some(result),
            error: None,
        })
        .await;
    }

    async fn push(&mut self, snapshot: &ViewSnapshot) {
        self.send(&JsonRpcNotification {
            jsonrpc: "2.0".into(),
            method: "view.snapshot".into(),
            params: json!({ "snapshot": snapshot }),
        })
        .await;
    }

    async fn handshake(&mut self, expect_screens: usize) {
        self.handshake_with(expect_screens, Value::Null).await;
    }

    async fn handshake_with(&mut self, expect_screens: usize, subscribe_result: Value) {
        let hello = self.next_request().await;
        assert_eq!(hello.method, "daemon.hello");
        assert_eq!(hello.params["client"], "shell");
        assert_eq!(hello.params["cookie"], COOKIE);
        assert_eq!(hello.params["ipc_version"], 1);
        self.reply(
            hello.id,
            serde_json::to_value(HelloResult {
                ipc_version: 1,
                view_contract: 1,
                bound_endpoint: None,
            })
            .unwrap(),
        )
        .await;
        let sub = self.next_request().await;
        assert_eq!(sub.method, "view.subscribe");
        assert_eq!(
            sub.params["screens"].as_array().unwrap().len(),
            expect_screens
        );
        self.reply(sub.id, subscribe_result).await;
    }

    async fn expect_dispatch_with(&mut self, result: Value) -> ViewIntent {
        let req = self.next_request().await;
        assert_eq!(req.method, "view.dispatch");
        self.reply(req.id, result).await;
        serde_json::from_value(req.params["intent"].clone()).unwrap()
    }

    async fn expect_dispatch(&mut self) -> ViewIntent {
        self.expect_dispatch_with(json!({ "accepted": true })).await
    }
}

async fn eventually<F: Fn() -> bool>(what: &str, f: F) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out waiting for {what}");
}

fn find_id(items: &[TrayMenuItem], label: &str) -> Option<String> {
    items.iter().find_map(|item| match item {
        TrayMenuItem::Action { id, label: l, .. } | TrayMenuItem::Toggle { id, label: l, .. }
            if l == label =>
        {
            Some(id.clone())
        }
        TrayMenuItem::Submenu { items, .. } => find_id(items, label),
        _ => None,
    })
}

fn config() -> ShellConfig {
    ShellConfig {
        endpoint: Some(ENDPOINT.into()),
        cookie: Some(COOKIE.into()),
        reconnect_delay: Some(Duration::from_millis(20)),
        ..ShellConfig::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tray_and_notifications_follow_snapshots_and_clicks_dispatch_tokens() {
    let h = harness();
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), config(), shutdown.clone()));

    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    daemon.handshake(2).await;

    let needs_you = fixture("tray-needs-you");
    let view = tray_view(&needs_you);
    daemon.push(&needs_you).await;
    eventually("needs-you model", || {
        h.tray
            .models
            .lock()
            .unwrap()
            .last()
            .is_some_and(|m| m.icon == TrayIcon::NeedsYou)
    })
    .await;
    let model = h.tray.models.lock().unwrap().last().cloned().unwrap();
    assert_eq!(model.tooltip, "2 requests need you");

    // Notifications: one per hold; the risky action request is urgent and has no one-click approve.
    eventually("two notifications", || {
        h.notifier.shown.lock().unwrap().len() == 2
    })
    .await;
    let shown = h.notifier.shown.lock().unwrap().clone();
    let risky = shown
        .iter()
        .find(|n| n.key == view.waiting[1].hold.to_string())
        .unwrap();
    assert!(risky.urgent);
    assert!(risky.actions.iter().all(|a| a.id != "shared-files"));
    let plain = shown
        .iter()
        .find(|n| n.key == view.waiting[0].hold.to_string())
        .unwrap();
    assert!(!plain.urgent);
    assert_eq!(plain.title, "Bob Tanaka is asking a question");
    assert!(plain.actions.iter().any(|a| a.id == "shared-files"));

    // A tray click sends the presenter-minted token for exactly that choice.
    let decline_id = format!(
        "card:1:choice:{}",
        view.waiting[1]
            .choices
            .iter()
            .position(|c| c.label == "Decline")
            .unwrap()
    );
    let tray_events = h.tray.events.lock().unwrap().clone().unwrap();
    tray_events
        .send(TrayEvent::MenuAction { id: decline_id })
        .await
        .unwrap();
    let decline_token = view.waiting[1]
        .choices
        .iter()
        .find(|c| c.label == "Decline")
        .unwrap()
        .token
        .clone();
    assert_eq!(
        daemon.expect_dispatch().await,
        ViewIntent::InvokeToken {
            token: decline_token
        }
    );

    // A notification button maps to the current token for that hold.
    let note_events = h.notifier.events.lock().unwrap().clone().unwrap();
    note_events
        .send(NotificationEvent::ActionInvoked {
            key: view.waiting[0].hold.to_string(),
            action_id: "shared-files".into(),
        })
        .await
        .unwrap();
    let shared = view.waiting[0]
        .choices
        .iter()
        .find(|c| c.label == "Answer from shared files")
        .unwrap()
        .token
        .clone();
    assert_eq!(
        daemon.expect_dispatch().await,
        ViewIntent::InvokeToken { token: shared }
    );

    // Mode toggles dispatch typed intents for the right session.
    let toggle = find_id(&model.items, "Read-only helper answers").unwrap();
    tray_events
        .send(TrayEvent::MenuAction { id: toggle })
        .await
        .unwrap();
    match daemon.expect_dispatch().await {
        ViewIntent::SetAnsweringMode { session, .. } => {
            assert_eq!(
                Some(session),
                view.sessions[0].shared.as_ref().map(|s| s.session.clone())
            );
        }
        other => panic!("unexpected intent {other:?}"),
    }

    // Review refreshes popup tokens via `Open(Approvals)` then opens the popup surface for that
    // hold; plain left-click `Activated` opens the web portal (never a raw terminal session dump).
    let review = find_id(&model.items, "Review…").unwrap();
    tray_events
        .send(TrayEvent::MenuAction { id: review })
        .await
        .unwrap();
    assert_eq!(
        daemon.expect_dispatch().await,
        ViewIntent::Open {
            screen: Screen::Approvals,
        }
    );
    tray_events.send(TrayEvent::Activated).await.unwrap();
    assert_eq!(
        daemon
            .expect_dispatch_with(json!({ "url": "https://chat.example.com/" }))
            .await,
        ViewIntent::OpenWeb {
            path: "/".to_string(),
        }
    );
    eventually("surfaces", || h.surfaces.opened.lock().unwrap().len() == 2).await;
    assert!(matches!(
        &h.surfaces.opened.lock().unwrap()[0],
        SurfaceRequest::Approval { hold, .. } if *hold == view.waiting[0].hold
    ));
    assert_eq!(
        h.surfaces.opened.lock().unwrap()[1],
        SurfaceRequest::Web {
            url: "https://chat.example.com/".to_string(),
        }
    );

    // Resolved holds are withdrawn everywhere.
    daemon.push(&fixture("tray-idle")).await;
    eventually("dismissals", || {
        h.notifier.dismissed.lock().unwrap().len() == 2
    })
    .await;
    eventually("idle icon", || {
        h.tray
            .models
            .lock()
            .unwrap()
            .last()
            .is_some_and(|m| m.icon == TrayIcon::Idle)
    })
    .await;

    // Quit from the menu ends the loop cleanly and stops the tray.
    tray_events
        .send(TrayEvent::MenuAction { id: "quit".into() })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), shell)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(*h.tray.stopped.lock().unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn shows_offline_then_reconnects() {
    let h = harness();
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), config(), shutdown.clone()));
    eventually("offline placeholder", || {
        h.tray
            .models
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.icon == TrayIcon::Offline)
    })
    .await;
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let mut daemon = FakeDaemon::new(
        tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap(),
    );
    daemon.handshake(2).await;
    daemon.push(&fixture("tray-paused")).await;
    eventually("paused icon", || {
        h.tray
            .models
            .lock()
            .unwrap()
            .last()
            .is_some_and(|m| m.icon == TrayIcon::Paused)
    })
    .await;
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), shell)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

async fn http(port: u16, raw: String) -> String {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                out.extend_from_slice(&buf[..n]);
                // SSE never ends: stop once the first event arrived.
                if out.windows(16).any(|w| w == b"event: snapshot\n") {
                    break;
                }
            }
            Ok(Err(e)) => panic!("{e}"),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn loopback_bridge_requires_token_and_host_and_forwards_intents() {
    let h = harness();
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let info: Arc<Mutex<Option<BridgeInfo>>> = Arc::default();
    let sink_info = Arc::clone(&info);
    let cfg = ShellConfig {
        enable_loopback_bridge: true,
        bridge_token: Some([0x42; 32]),
        bridge_sink: Some(Arc::new(move |i: &BridgeInfo| {
            *sink_info.lock().unwrap() = Some(i.clone());
            Ok(())
        })),
        ..config()
    };
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), cfg, shutdown.clone()));
    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    daemon.handshake(5).await;
    let snapshot = fixture("approvals-risky-action");
    daemon.push(&snapshot).await;

    let info = info.lock().unwrap().clone().unwrap();
    assert_eq!(info.token, "42".repeat(32));
    let port: u16 = info.url.rsplit(':').next().unwrap().parse().unwrap();
    let auth = format!("Authorization: Bearer {}\r\n", info.token);
    let host = format!("Host: 127.0.0.1:{port}\r\n");

    let mut body = String::new();
    for _ in 0..100 {
        body = http(
            port,
            format!("GET /v1/snapshot/approvals HTTP/1.1\r\n{host}{auth}Connection: close\r\n\r\n"),
        )
        .await;
        if body.starts_with("HTTP/1.1 200") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(body.starts_with("HTTP/1.1 200"), "{body}");
    assert!(body.contains("\"screen\":\"approvals\""));
    assert!(
        !body
            .to_ascii_lowercase()
            .contains("access-control-allow-origin")
    );

    let no_token = http(
        port,
        format!("GET /v1/snapshot/approvals HTTP/1.1\r\n{host}Connection: close\r\n\r\n"),
    )
    .await;
    assert!(no_token.starts_with("HTTP/1.1 401"), "{no_token}");
    let wrong_token = http(
        port,
        format!(
            "GET /v1/snapshot/approvals HTTP/1.1\r\n{host}Authorization: Bearer {}\r\nConnection: close\r\n\r\n",
            "00".repeat(32)
        ),
    )
    .await;
    assert!(wrong_token.starts_with("HTTP/1.1 401"), "{wrong_token}");
    let rebinding = http(
        port,
        format!("GET /v1/snapshot/approvals HTTP/1.1\r\nHost: evil.example:{port}\r\n{auth}Connection: close\r\n\r\n"),
    )
    .await;
    assert!(rebinding.starts_with("HTTP/1.1 403"), "{rebinding}");

    let events = http(port, format!("GET /v1/events HTTP/1.1\r\n{host}{auth}\r\n")).await;
    assert!(events.contains("text/event-stream"), "{events}");
    assert!(events.contains("event: snapshot\n"), "{events}");

    let intent = json!({ "intent": { "intent": "set_paused", "paused": true } }).to_string();
    let posted = http(
        port,
        format!(
            "POST /v1/dispatch HTTP/1.1\r\n{host}{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{intent}",
            intent.len()
        ),
    )
    .await;
    assert!(posted.starts_with("HTTP/1.1 202"), "{posted}");
    assert_eq!(
        daemon.expect_dispatch().await,
        ViewIntent::SetPaused { paused: true }
    );

    // Keep a second SSE connection open during shutdown to prove cancellation does not deadlock.
    let mut open_sse = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    open_sse
        .write_all(format!("GET /v1/events HTTP/1.1\r\n{host}{auth}\r\n").as_bytes())
        .await
        .unwrap();
    let mut sse_buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), open_sse.read(&mut sse_buf))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0);

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), shell)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(open_sse);
}

#[tokio::test(flavor = "multi_thread")]
async fn initial_subscribe_snapshots_envelope_renders_before_any_push() {
    let h = harness();
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), config(), shutdown.clone()));

    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    let needs_you = fixture("tray-needs-you");
    // Reply with canonical daemon `{ "snapshots": [...] }` and send NO push notifications.
    daemon
        .handshake_with(2, json!({ "snapshots": [&needs_you] }))
        .await;

    eventually("initial needs-you model from view.subscribe", || {
        h.tray
            .models
            .lock()
            .unwrap()
            .last()
            .is_some_and(|m| m.icon == TrayIcon::NeedsYou)
    })
    .await;
    let model = h.tray.models.lock().unwrap().last().cloned().unwrap();
    assert_eq!(model.tooltip, "2 requests need you");
    eventually("initial notifications from view.subscribe", || {
        h.notifier.shown.lock().unwrap().len() == 2
    })
    .await;

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), shell)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn activity_toasts_fire_for_new_replies_and_answers_without_replaying_history() {
    let h = harness();
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), config(), shutdown.clone()));

    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    let initial_activity: ViewSnapshot = serde_json::from_value(json!({
        "v": 1,
        "rev": 1,
        "screen": "activity",
        "state": {
            "items": [{
                "summary": "Fitz replied on old-session",
                "peer_display": "Fitz",
                "redactions": 0,
                "at": 1_000
            }],
            "paused": false
        }
    }))
    .unwrap();
    daemon
        .handshake_with(
            2,
            json!({ "snapshots": [&fixture("tray-idle"), &initial_activity] }),
        )
        .await;

    // Historical item in the initial subscribe snapshot must NOT toast.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(h.notifier.shown.lock().unwrap().is_empty());

    // New reply + new agent answer emit clean, content-free toasts.
    let updated_activity: ViewSnapshot = serde_json::from_value(json!({
        "v": 1,
        "rev": 2,
        "screen": "activity",
        "state": {
            "items": [
                {
                    "summary": "Your agent answered Fitz on agent-chat",
                    "peer_display": "Fitz",
                    "redactions": 0,
                    "at": 3_000
                },
                {
                    "summary": "Fitz replied on agent-chat",
                    "peer_display": "Fitz",
                    "redactions": 0,
                    "at": 2_000
                },
                {
                    "summary": "Fitz replied on old-session",
                    "peer_display": "Fitz",
                    "redactions": 0,
                    "at": 1_000
                }
            ],
            "paused": false
        }
    }))
    .unwrap();
    daemon.push(&updated_activity).await;
    eventually("two activity toasts", || {
        h.notifier.shown.lock().unwrap().len() == 2
    })
    .await;
    let shown = h.notifier.shown.lock().unwrap().clone();
    assert_eq!(shown[0].title, "Fitz replied on agent-chat");
    assert!(!shown[0].urgent);
    assert!(shown[0].actions.is_empty());
    assert_eq!(shown[1].title, "Your agent answered Fitz on agent-chat");
    assert!(!shown[1].urgent);
    assert!(shown[1].actions.is_empty());

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), shell)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn tray_sessions_and_activity_actions_open_web_routes() {
    let h = harness();
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), config(), shutdown.clone()));

    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    let tray_snap = fixture("tray-idle");
    let sessions_snap = fixture("sessions-shared");
    let activity_snap = fixture("activity-recent");
    daemon
        .handshake_with(2, json!({ "snapshots": [&tray_snap] }))
        .await;

    eventually("tray model populated", || {
        h.tray.models.lock().unwrap().len() >= 2
    })
    .await;
    let model = h.tray.models.lock().unwrap().last().unwrap().clone();
    let find_id = |label: &str| -> String {
        model
            .items
            .iter()
            .find_map(|item| match item {
                TrayMenuItem::Action { id, label: l, .. } if l == label => Some(id.clone()),
                _ => None,
            })
            .expect(label)
    };
    let sessions_id = find_id("Sessions");
    let activity_id = find_id("Activity");
    let tx = h.tray.events.lock().unwrap().clone().unwrap();

    tx.send(TrayEvent::MenuAction { id: sessions_id })
        .await
        .unwrap();
    let req = daemon.next_request().await;
    assert_eq!(req.method, "view.dispatch");
    daemon
        .reply(req.id, serde_json::to_value(&sessions_snap).unwrap())
        .await;
    let open_req = daemon.next_request().await;
    assert_eq!(open_req.method, "view.dispatch");
    assert_eq!(
        open_req.params["intent"],
        json!({ "intent": "open_web", "path": "/sessions" })
    );
    daemon
        .reply(
            open_req.id,
            json!({ "url": "https://chat.example.com/sessions" }),
        )
        .await;

    tx.send(TrayEvent::MenuAction { id: activity_id })
        .await
        .unwrap();
    let req = daemon.next_request().await;
    assert_eq!(req.method, "view.dispatch");
    daemon
        .reply(req.id, serde_json::to_value(&activity_snap).unwrap())
        .await;
    let open_req = daemon.next_request().await;
    assert_eq!(open_req.method, "view.dispatch");
    assert_eq!(
        open_req.params["intent"],
        json!({ "intent": "open_web", "path": "/activity" })
    );
    daemon
        .reply(
            open_req.id,
            json!({ "url": "https://chat.example.com/activity" }),
        )
        .await;

    eventually("two web surfaces opened", || {
        h.surfaces.opened.lock().unwrap().len() == 2
    })
    .await;
    assert_eq!(
        *h.surfaces.opened.lock().unwrap(),
        vec![
            SurfaceRequest::Web {
                url: "https://chat.example.com/sessions".to_string(),
            },
            SurfaceRequest::Web {
                url: "https://chat.example.com/activity".to_string(),
            },
        ]
    );

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), shell)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
