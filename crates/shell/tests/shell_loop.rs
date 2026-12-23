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
    PanelCommand, PanelEvent, PanelHost, PlatformError, ShellPlatform, SurfaceLauncher,
    SurfaceRequest, TrayEvent, TrayHost, TrayIcon, TrayMenuItem, TrayModel,
};
use agentchat_shell::bridge::BridgeInfo;
use agentchat_shell::client::read_frame;
use agentchat_shell::{ShellConfig, run_shell};
use agentchat_testkit::{FakeLifecycle, FakeLocalIpc, FakePaths};
use agentchat_viewmodel::{ScreenState, TrayView, ViewIntent, ViewSnapshot};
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

#[derive(Default)]
struct RecordingPanel {
    available: bool,
    fail_start: bool,
    started: Mutex<bool>,
    commands: Mutex<Vec<PanelCommand>>,
    events: Mutex<Option<mpsc::Sender<PanelEvent>>>,
    stopped: Mutex<bool>,
}

impl RecordingPanel {
    fn commands(&self) -> Vec<PanelCommand> {
        self.commands.lock().unwrap().clone()
    }

    fn has(&self, f: impl Fn(&PanelCommand) -> bool) -> bool {
        self.commands.lock().unwrap().iter().any(f)
    }
}

#[async_trait]
impl PanelHost for RecordingPanel {
    fn available(&self) -> bool {
        self.available && !(self.fail_start && *self.started.lock().unwrap())
    }
    async fn start(&self, events: mpsc::Sender<PanelEvent>) -> Result<(), PlatformError> {
        *self.started.lock().unwrap() = true;
        if self.fail_start {
            return Err(PlatformError::Unsupported("no GTK".into()));
        }
        *self.events.lock().unwrap() = Some(events);
        Ok(())
    }
    async fn send(&self, cmd: PanelCommand) -> Result<(), PlatformError> {
        self.commands.lock().unwrap().push(cmd);
        Ok(())
    }
    async fn stop(&self) -> Result<(), PlatformError> {
        *self.stopped.lock().unwrap() = true;
        Ok(())
    }
}

struct Harness {
    ipc: FakeLocalIpc,
    tray: Arc<RecordingTray>,
    notifier: Arc<RecordingNotifier>,
    surfaces: Arc<RecordingSurfaces>,
    panel: Arc<RecordingPanel>,
    platform: ShellPlatform,
    _root: PathBuf,
}

fn harness() -> Harness {
    harness_with(RecordingPanel::default())
}

fn panel_harness() -> Harness {
    harness_with(RecordingPanel {
        available: true,
        ..RecordingPanel::default()
    })
}

fn harness_with(panel: RecordingPanel) -> Harness {
    let ipc = FakeLocalIpc::default();
    let tray = Arc::new(RecordingTray::default());
    let notifier = Arc::new(RecordingNotifier::default());
    let surfaces = Arc::new(RecordingSurfaces::default());
    let panel = Arc::new(panel);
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
            runtime_profile: agentchat_platform_api::RuntimeProfile::Standard,
        },
        paths: Arc::new(FakePaths { root: root.clone() }),
        ipc: Arc::new(ipc.clone()),
        tray: tray.clone(),
        notifier: notifier.clone(),
        surfaces: surfaces.clone(),
        lifecycle: Arc::new(FakeLifecycle),
        panel: panel.clone(),
    };
    Harness {
        ipc,
        tray,
        notifier,
        surfaces,
        panel,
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

    async fn reply_err(&mut self, id: u64, code: i32, message: &str) {
        self.send(&JsonRpcResponse {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(agentchat_ipc_contract::JsonRpcError {
                code,
                message: message.to_string(),
                data: None,
            }),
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
                daemon_build: None,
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
    daemon.handshake(1).await;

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
    assert_eq!(plain.title, "Bob Tanaka sent a message");
    assert!(plain.actions.iter().any(|a| a.id == "shared-files"));

    // A tray click sends the presenter-minted token for exactly that choice.
    let decline_id = {
        let model = h.tray.models.lock().unwrap().last().unwrap().clone();
        let target_label = format!(
            "{} · {}",
            view.waiting[1].from_display, view.waiting[1].session_title
        );
        model
            .items
            .iter()
            .find_map(|item| match item {
                agentchat_platform_api::TrayMenuItem::Submenu { label, items }
                    if label == &target_label =>
                {
                    items.iter().find_map(|sub| match sub {
                        agentchat_platform_api::TrayMenuItem::Action { id, label, .. }
                            if label == "Decline" =>
                        {
                            Some(id.clone())
                        }
                        _ => None,
                    })
                }
                _ => None,
            })
            .expect("Decline action id present in tray model")
    };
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

    // Without a panel, Review and a plain left click both open the web portal: never a
    // terminal, never an `agentchat review` popup.
    let review = find_id(&model.items, "Review…").unwrap();
    tray_events
        .send(TrayEvent::MenuAction { id: review })
        .await
        .unwrap();
    assert_eq!(
        daemon
            .expect_dispatch_with(json!({ "url": "https://chat.example.com/" }))
            .await,
        ViewIntent::OpenWeb {
            path: "/".to_string(),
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
    assert!(h.surfaces.opened.lock().unwrap().iter().all(|r| *r
        == SurfaceRequest::Web {
            url: "https://chat.example.com/".to_string(),
        }));
    assert!(h.panel.commands().is_empty(), "no panel on this host");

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
    daemon.handshake(1).await;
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
        .handshake_with(1, json!({ "snapshots": [&needs_you] }))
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
async fn routine_replies_and_answers_never_toast() {
    let h = harness();
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), config(), shutdown.clone()));

    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    daemon
        .handshake_with(1, json!({ "snapshots": [&fixture("tray-idle")] }))
        .await;
    // Even if a daemon pushes activity, a 15-turn exchange produces zero notifications.
    for rev in 1..=15_u64 {
        let activity: ViewSnapshot = serde_json::from_value(json!({
            "v": 1,
            "rev": rev,
            "screen": "activity",
            "state": {
                "items": [{
                    "summary": format!("Your agent answered Fitz on agent-chat ({rev})"),
                    "peer_display": "Fitz",
                    "redactions": 0,
                    "at": rev * 1_000
                }, {
                    "summary": "Fitz replied on agent-chat",
                    "peer_display": "Fitz",
                    "redactions": 0,
                    "at": rev * 1_000 + 1
                }],
                "paused": false
            }
        }))
        .unwrap();
        daemon.push(&activity).await;
    }
    daemon.push(&fixture("tray-idle")).await;
    eventually("idle tray", || {
        h.tray
            .models
            .lock()
            .unwrap()
            .last()
            .is_some_and(|m| m.icon == TrayIcon::Idle)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(h.notifier.shown.lock().unwrap().is_empty());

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
        .handshake_with(1, json!({ "snapshots": [&tray_snap] }))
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

#[tokio::test(flavor = "multi_thread")]
async fn panel_hosts_get_popover_toggles_and_decision_cards_never_terminals() {
    let h = panel_harness();
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), config(), shutdown.clone()));

    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    daemon.handshake(1).await;
    assert!(*h.panel.started.lock().unwrap());

    let needs_you = fixture("tray-needs-you");
    let view = tray_view(&needs_you);
    daemon.push(&needs_you).await;
    eventually("decision cards for both holds", || {
        h.panel
            .commands()
            .iter()
            .filter(|c| matches!(c, PanelCommand::ShowDecision(_)))
            .count()
            == 2
    })
    .await;
    assert!(
        h.panel
            .has(|c| *c == PanelCommand::UpdateTray(view.clone()))
    );
    assert!(
        h.panel
            .has(|c| *c == PanelCommand::ShowDecision(view.waiting[0].clone()))
    );
    assert!(
        h.panel
            .has(|c| *c == PanelCommand::ShowDecision(view.waiting[1].clone()))
    );
    // The panel replaces hold notifications.
    assert!(h.notifier.shown.lock().unwrap().is_empty());

    // Right-click shows the crisp fallback menu; the icon still follows the tone.
    let model = h.tray.models.lock().unwrap().last().cloned().unwrap();
    assert_eq!(model.icon, TrayIcon::NeedsYou);
    let labels: Vec<String> = model
        .items
        .iter()
        .filter_map(|i| match i {
            TrayMenuItem::Action { label, .. } => Some(label.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        labels,
        [
            "Open panel",
            "Pause sharing",
            "Open Web Portal",
            "Quit tray"
        ]
    );

    // A new revision of the same holds never re-pops a card.
    let before = h.panel.commands().len();
    let mut next = needs_you.clone();
    next.rev += 1;
    daemon.push(&next).await;
    eventually("tray update for new revision", || {
        h.panel.commands().len() == before + 1
    })
    .await;

    // Left click toggles the popover; "Open panel" shows it.
    let tray_events = h.tray.events.lock().unwrap().clone().unwrap();
    tray_events.send(TrayEvent::Activated).await.unwrap();
    eventually("toggle", || {
        h.panel.has(|c| *c == PanelCommand::TogglePopover)
    })
    .await;
    tray_events
        .send(TrayEvent::MenuAction { id: "panel".into() })
        .await
        .unwrap();
    eventually("show popover", || {
        h.panel.has(|c| *c == PanelCommand::ShowPopover)
    })
    .await;

    // Panel clicks dispatch typed intents and tokens to the daemon.
    let panel_events = h.panel.events.lock().unwrap().clone().unwrap();
    let allow = view.waiting[0].choices[0].token.clone();
    panel_events
        .send(PanelEvent::Intent(ViewIntent::InvokeToken {
            token: allow.clone(),
        }))
        .await
        .unwrap();
    assert_eq!(
        daemon.expect_dispatch().await,
        ViewIntent::InvokeToken { token: allow }
    );
    let session = view.sessions[0].shared.as_ref().unwrap().session.clone();
    panel_events
        .send(PanelEvent::Intent(ViewIntent::SetSessionActionPolicy {
            session: session.clone(),
            policy: Some(agentchat_protocol::ActionPolicy::AllowOwnComputers),
        }))
        .await
        .unwrap();
    assert_eq!(
        daemon.expect_dispatch().await,
        ViewIntent::SetSessionActionPolicy {
            session,
            policy: Some(agentchat_protocol::ActionPolicy::AllowOwnComputers),
        }
    );
    panel_events
        .send(PanelEvent::Intent(ViewIntent::ConnectShareUrl {
            url: "https://chat.example.com/s/x#v=1&k=abc".into(),
        }))
        .await
        .unwrap();
    assert_eq!(
        daemon.expect_dispatch().await,
        ViewIntent::ConnectShareUrl {
            url: "https://chat.example.com/s/x#v=1&k=abc".into(),
        }
    );
    // Copy and close events are informational.
    panel_events
        .send(PanelEvent::CopyText("https://chat.example.com/s/x".into()))
        .await
        .unwrap();
    panel_events.send(PanelEvent::PopoverClosed).await.unwrap();
    // "Open Web Portal" resolves the portal URL through the daemon and opens the browser.
    panel_events
        .send(PanelEvent::OpenWeb("/".into()))
        .await
        .unwrap();
    assert_eq!(
        daemon
            .expect_dispatch_with(json!({ "url": "https://chat.example.com/" }))
            .await,
        ViewIntent::OpenWeb { path: "/".into() }
    );
    eventually("portal opened", || {
        h.surfaces.opened.lock().unwrap().len() == 1
    })
    .await;
    assert_eq!(
        h.surfaces.opened.lock().unwrap()[0],
        SurfaceRequest::Web {
            url: "https://chat.example.com/".into()
        }
    );

    // Resolved holds withdraw their cards.
    daemon.push(&fixture("tray-idle")).await;
    eventually("hide both decisions", || {
        h.panel
            .commands()
            .iter()
            .filter(|c| matches!(c, PanelCommand::HideDecision(_)))
            .count()
            == 2
    })
    .await;

    // Quit from the panel ends the loop and stops the panel and tray.
    panel_events.send(PanelEvent::QuitRequested).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), shell)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(*h.panel.stopped.lock().unwrap());
    assert!(*h.tray.stopped.lock().unwrap());
    assert!(
        h.surfaces
            .opened
            .lock()
            .unwrap()
            .iter()
            .all(|r| matches!(r, SurfaceRequest::Web { .. })),
        "the panel host never launches terminal surfaces"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn daemon_outage_clears_the_panel_and_approvals_open_the_popover() {
    let h = panel_harness();
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), config(), shutdown.clone()));

    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    let needs_you = fixture("tray-needs-you");
    let view = tray_view(&needs_you);
    daemon
        .handshake_with(1, json!({ "snapshots": [&needs_you] }))
        .await;
    eventually("cards shown", || {
        h.panel.has(|c| matches!(c, PanelCommand::ShowDecision(_)))
    })
    .await;

    // Presenter "Review requests" (Open Approvals) opens the popover, never a review popup.
    let panel_events = h.panel.events.lock().unwrap().clone().unwrap();
    panel_events
        .send(PanelEvent::Intent(ViewIntent::Open {
            screen: agentchat_viewmodel::Screen::Approvals,
        }))
        .await
        .unwrap();
    let approvals = fixture("approvals-risky-action");
    daemon
        .expect_dispatch_with(serde_json::to_value(&approvals).unwrap())
        .await;
    eventually("popover for approvals", || {
        h.panel.has(|c| *c == PanelCommand::ShowPopover)
    })
    .await;

    // The daemon goes away: cards are withdrawn and the panel shows the calm offline state.
    drop(daemon);
    eventually("offline panel", || {
        h.panel.has(|c| {
            matches!(c, PanelCommand::UpdateTray(v)
                if v.tone == agentchat_viewmodel::Tone::Offline && v.waiting.is_empty())
        })
    })
    .await;
    for card in &view.waiting {
        assert!(
            h.panel
                .has(|c| *c == PanelCommand::HideDecision(card.hold.clone()))
        );
    }
    eventually("offline icon", || {
        h.tray
            .models
            .lock()
            .unwrap()
            .last()
            .is_some_and(|m| m.icon == TrayIcon::Offline)
    })
    .await;
    assert!(h.surfaces.opened.lock().unwrap().is_empty());

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), shell)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn panel_start_failure_falls_back_to_notifications() {
    let h = harness_with(RecordingPanel {
        available: true,
        fail_start: true,
        ..RecordingPanel::default()
    });
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), config(), shutdown.clone()));
    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    daemon.handshake(1).await;
    daemon.push(&fixture("tray-needs-you")).await;
    eventually("fallback notifications", || {
        h.notifier.shown.lock().unwrap().len() == 2
    })
    .await;
    assert!(h.panel.commands().is_empty());
    // The full menu is back, with the request submenus.
    let model = h.tray.models.lock().unwrap().last().cloned().unwrap();
    assert!(find_id(&model.items, "Review…").is_some());

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), shell)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        !*h.panel.stopped.lock().unwrap(),
        "a panel that never started is not stopped"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_menu_id_is_ignored_and_bridge_returns_503_offline() {
    let h = harness();
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let info: Arc<Mutex<Option<BridgeInfo>>> = Arc::default();
    let sink_info = Arc::clone(&info);
    let cfg = ShellConfig {
        enable_loopback_bridge: true,
        bridge_token: Some([0x55; 32]),
        bridge_sink: Some(Arc::new(move |i: &BridgeInfo| {
            *sink_info.lock().unwrap() = Some(i.clone());
            Ok(())
        })),
        ..config()
    };
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), cfg, shutdown.clone()));

    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    let needs_you = fixture("tray-needs-you");
    daemon
        .handshake_with(5, json!({ "snapshots": [&needs_you] }))
        .await;

    eventually("needs-you tray model", || {
        h.tray
            .models
            .lock()
            .unwrap()
            .last()
            .is_some_and(|m| m.icon == TrayIcon::NeedsYou)
    })
    .await;
    let model1 = h.tray.models.lock().unwrap().last().cloned().unwrap();
    let stale_choice_id = model1
        .items
        .iter()
        .find_map(|item| match item {
            TrayMenuItem::Submenu { items, .. } => items.iter().find_map(|sub| match sub {
                TrayMenuItem::Action { id, .. } => Some(id.clone()),
                _ => None,
            }),
            _ => None,
        })
        .expect("choice id in gen 1");

    // Push a second snapshot so generation advances; clicking the stale menu id must do nothing.
    daemon.push(&fixture("tray-idle")).await;
    eventually("idle tray model", || {
        h.tray
            .models
            .lock()
            .unwrap()
            .last()
            .is_some_and(|m| m.icon == TrayIcon::Idle)
    })
    .await;
    let tx = h.tray.events.lock().unwrap().clone().unwrap();
    tx.send(TrayEvent::MenuAction {
        id: stale_choice_id,
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Disconnect daemon: bridge must report offline snapshot and reject dispatch with 503.
    drop(daemon);
    eventually("offline tray", || {
        h.tray
            .models
            .lock()
            .unwrap()
            .last()
            .is_some_and(|m| m.icon == TrayIcon::Offline)
    })
    .await;

    let bridge = info.lock().unwrap().clone().expect("bridge info");
    let port: u16 = bridge.url.rsplit(':').next().unwrap().parse().unwrap();
    let auth = format!("Authorization: Bearer {}\r\n", bridge.token);
    let host = format!("Host: 127.0.0.1:{port}\r\n");
    let payload = r#"{"intent":{"intent":"open","screen":"sessions"}}"#;
    let dispatch_res = http(
        port,
        format!(
            "POST /v1/dispatch HTTP/1.1\r\n{host}{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        ),
    )
    .await;
    assert!(
        dispatch_res.starts_with("HTTP/1.1 503"),
        "expected 503 offline dispatch, got: {dispatch_res}"
    );

    let snap_res = http(
        port,
        format!("GET /v1/snapshot/tray HTTP/1.1\r\n{host}{auth}Connection: close\r\n\r\n"),
    )
    .await;
    assert!(snap_res.starts_with("HTTP/1.1 200"), "{snap_res}");
    assert!(
        snap_res.contains("\"tone\":\"offline\""),
        "expected offline tray snapshot, got: {snap_res}"
    );

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), shell)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn panel_dispatch_failure_emits_action_failed_and_service_reset_reposts_alerts() {
    let h = panel_harness();
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), config(), shutdown.clone()));

    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    let needs_you = fixture("tray-needs-you");
    let view = tray_view(&needs_you);
    let hold_id = view.waiting[0].hold.clone();
    daemon
        .handshake_with(1, json!({ "snapshots": [&needs_you] }))
        .await;
    eventually("card shown", || {
        h.panel.has(|c| matches!(c, PanelCommand::ShowDecision(_)))
    })
    .await;

    let panel_events = h.panel.events.lock().unwrap().clone().unwrap();
    panel_events
        .send(PanelEvent::Intent(ViewIntent::Decide {
            hold: hold_id.clone(),
            decision: agentchat_policy::OwnerDecision::SendEditedReply,
            edited_reply: Some("Keep my draft".into()),
        }))
        .await
        .unwrap();
    let req = daemon.next_request().await;
    assert_eq!(req.method, "view.dispatch");
    daemon
        .reply_err(req.id, -32000, "temporary store busy")
        .await;
    eventually("action failed command sent", || {
        h.panel
            .has(|c| matches!(c, PanelCommand::ActionFailed { hold, .. } if *hold == hold_id))
    })
    .await;

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), shell)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // NotificationEvent::ServiceReset clears AlertTracker and reposts active holds.
    let h2 = harness();
    let listener2 = h2.ipc.bind(ENDPOINT).await.unwrap();
    let shutdown2 = CancellationToken::new();
    let shell2 = tokio::spawn(run_shell(h2.platform.clone(), config(), shutdown2.clone()));

    let mut daemon2 = FakeDaemon::new(listener2.accept().await.unwrap());
    daemon2.handshake(1).await;
    daemon2.push(&fixture("tray-needs-you")).await;
    eventually("initial alerts posted", || {
        h2.notifier.shown.lock().unwrap().len() == 2
    })
    .await;
    let note_events = h2.notifier.events.lock().unwrap().clone().unwrap();
    note_events
        .send(NotificationEvent::ServiceReset)
        .await
        .unwrap();
    eventually("alerts reposted after service reset", || {
        h2.notifier.shown.lock().unwrap().len() == 4
    })
    .await;

    shutdown2.cancel();
    tokio::time::timeout(Duration::from_secs(2), shell2)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn setting_confirmation_and_policy_failures_surface_visible_panel_feedback() {
    let h = panel_harness();
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let shutdown = CancellationToken::new();
    let shell = tokio::spawn(run_shell(h.platform.clone(), config(), shutdown.clone()));

    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    let setting_snap = fixture("tray-setting-request");
    let view = tray_view(&setting_snap);
    let setting_req = &view.setting_requests[0];
    let req_id = setting_req.request_id.clone();
    let accept_token = setting_req.accept_token.clone();
    daemon
        .handshake_with(1, json!({ "snapshots": [&setting_snap] }))
        .await;
    eventually("tray snapshot delivered", || {
        h.panel.has(|c| matches!(c, PanelCommand::UpdateTray(_)))
    })
    .await;

    let panel_events = h.panel.events.lock().unwrap().clone().unwrap();

    // 1. Missing/invalid polkit policy (-32001) surfaces exact path + safe two-step install hint.
    panel_events
        .send(PanelEvent::Intent(ViewIntent::InvokeToken {
            token: accept_token.clone(),
        }))
        .await
        .unwrap();
    let req = daemon.next_request().await;
    assert_eq!(req.method, "view.dispatch");
    daemon
        .reply_err(
            req.id,
            -32001,
            "user presence verification is unavailable: polkit policy file is missing or invalid",
        )
        .await;
    eventually("missing polkit policy error routed to setting card", || {
        h.panel.has(|c| {
            matches!(
                c,
                PanelCommand::DispatchFailed {
                    setting_request_id: Some(id),
                    message,
                } if id == &req_id
                    && message.contains("/usr/share/polkit-1/actions/dev.agentchat.policy")
                    && message.contains("print-polkit-policy")
                    && message.contains("[ -n \"$p\" ]")
            )
        })
    })
    .await;

    // 2. Cancelled/not-verified polkit check (-32001) surfaces plain-English guidance.
    panel_events
        .send(PanelEvent::Intent(ViewIntent::InvokeToken {
            token: accept_token,
        }))
        .await
        .unwrap();
    let req = daemon.next_request().await;
    assert_eq!(req.method, "view.dispatch");
    daemon
        .reply_err(req.id, -32001, "user presence was not verified")
        .await;
    eventually("presence not verified error routed to setting card", || {
        h.panel.has(|c| {
            matches!(
                c,
                PanelCommand::DispatchFailed {
                    setting_request_id: Some(id),
                    message,
                } if id == &req_id
                    && message.contains("OS confirmation did not succeed")
                    && message.contains("agentchat doctor")
            )
        })
    })
    .await;

    // 3. Non-setting panel action failure (e.g., policy dial) emits panel-wide DispatchFailed.
    let session_id = view.sessions[0].shared.as_ref().unwrap().session.clone();
    panel_events
        .send(PanelEvent::Intent(ViewIntent::SetSessionActionPolicy {
            session: session_id,
            policy: Some(agentchat_protocol::ActionPolicy::AllowEveryoneHere),
        }))
        .await
        .unwrap();
    let req = daemon.next_request().await;
    assert_eq!(req.method, "view.dispatch");
    daemon
        .reply_err(req.id, -32001, "user presence verification cancelled")
        .await;
    eventually("panel-wide DispatchFailed emitted", || {
        h.panel.has(|c| {
            matches!(
                c,
                PanelCommand::DispatchFailed {
                    setting_request_id: None,
                    message,
                } if message.contains("Confirmation was cancelled")
            )
        })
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
async fn slow_view_dispatch_does_not_block_snapshots_or_tray_and_handles_timeout() {
    let h = panel_harness();
    let listener = h.ipc.bind(ENDPOINT).await.unwrap();
    let shutdown = CancellationToken::new();
    let cfg = ShellConfig {
        dispatch_timeout: Some(Duration::from_millis(300)),
        ..config()
    };
    let shell = tokio::spawn(run_shell(h.platform.clone(), cfg, shutdown.clone()));

    let mut daemon = FakeDaemon::new(listener.accept().await.unwrap());
    let setting_snap = fixture("tray-setting-request");
    let view = tray_view(&setting_snap);
    let accept_token = view.setting_requests[0].accept_token.clone();
    daemon
        .handshake_with(1, json!({ "snapshots": [&setting_snap] }))
        .await;
    eventually("initial snapshot", || {
        h.panel.has(|c| matches!(c, PanelCommand::UpdateTray(_)))
    })
    .await;

    let panel_events = h.panel.events.lock().unwrap().clone().unwrap();
    let tray_events = h.tray.events.lock().unwrap().clone().unwrap();

    // Start a slow presence-gated view.dispatch and hold off replying.
    panel_events
        .send(PanelEvent::Intent(ViewIntent::InvokeToken {
            token: accept_token.clone(),
        }))
        .await
        .unwrap();
    let slow_req = daemon.next_request().await;
    assert_eq!(slow_req.method, "view.dispatch");

    // While slow_req is still in flight (simulating an open polkit prompt), snapshots and tray
    // clicks MUST continue to be processed immediately without waiting on slow_req.
    daemon.push(&fixture("tray-paused")).await;
    eventually("paused snapshot applied during in-flight dispatch", || {
        h.tray
            .models
            .lock()
            .unwrap()
            .last()
            .is_some_and(|m| m.icon == TrayIcon::Paused)
    })
    .await;
    tray_events.send(TrayEvent::Activated).await.unwrap();
    eventually("tray toggle delivered during in-flight dispatch", || {
        h.panel.has(|c| *c == PanelCommand::TogglePopover)
    })
    .await;

    // Now finish the slow dispatch cleanly: no DispatchFailed should be emitted.
    daemon.reply(slow_req.id, json!({ "accepted": true })).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !h.panel
            .has(|c| matches!(c, PanelCommand::DispatchFailed { .. })),
        "delayed success must not emit DispatchFailed"
    );

    // Trigger a dispatch that genuinely exceeds dispatch_timeout and verify clear non-misleading
    // timeout wording instead of "Action did not go through. Try again.".
    let session_id = view.sessions[0].shared.as_ref().unwrap().session.clone();
    panel_events
        .send(PanelEvent::Intent(ViewIntent::SetSessionActionPolicy {
            session: session_id,
            policy: Some(agentchat_protocol::ActionPolicy::AllowOwnComputers),
        }))
        .await
        .unwrap();
    let stalled_req = daemon.next_request().await;
    assert_eq!(stalled_req.method, "view.dispatch");
    eventually("timeout error routed with clear prompt message", || {
        h.panel.has(|c| {
            matches!(
                c,
                PanelCommand::DispatchFailed {
                    setting_request_id: None,
                    message,
                } if message.contains("still waiting for a system prompt")
                    && !message.contains("Action did not go through")
            )
        })
    })
    .await;

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), shell)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
