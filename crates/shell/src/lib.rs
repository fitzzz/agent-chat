#![forbid(unsafe_code)]

//! OS-agnostic desktop shell: an IPC view client that renders the daemon's `ViewSnapshot`s through
//! the platform tray, the native desktop panel (`PanelHost`), and the notifier, and turns clicks
//! back into `ViewIntent`s / `ActionToken`s (Law L5). Optionally serves the same snapshots to
//! Round-2 web views over a token-gated loopback HTTP/SSE bridge (see [`bridge`]).
//!
//! With a panel, a left click on the tray toggles the popover and requests that need the owner
//! pop the floating decision card; nothing ever launches a terminal. Without a panel (headless
//! or GTK unavailable), held requests fall back to desktop notifications and the web portal.
//!
//! The shell holds no business logic: what a click means is decided by presenter-minted tokens
//! that the daemon resolves; all copy comes from snapshots or `agentchat_presenter::copy`.

pub mod alerts;
pub mod bridge;
pub mod client;
pub mod panel;
pub mod projection;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use agentchat_brand::Brand;
use agentchat_ipc_contract::{
    ClientKind, ViewDispatchParams, ViewSnapshotNotification, ViewSubscribeParams,
};
use agentchat_platform_api::{
    NotificationEvent, PanelCommand, PanelEvent, ShellPlatform, SurfaceRequest, TrayEvent,
    TrayModel,
};
use agentchat_viewmodel::{Screen, ScreenState, TrayView, ViewIntent, ViewSnapshot};
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::alerts::AlertTracker;
use crate::bridge::{BridgeInfo, Snapshots, screen_name, screen_of, start_bridge};
use crate::client::{DaemonClient, decode_subscribe_snapshots, read_cookie};
use crate::panel::{DecisionRouter, offline_view};
use crate::projection::{MenuTarget, placeholder, project};

/// Persists bridge connection details (the tray writes `ui-bridge.json` with mode `0600`).
pub type BridgeSink = Arc<dyn Fn(&BridgeInfo) -> Result<(), String> + Send + Sync>;

/// Default pause between reconnect attempts.
pub const RECONNECT_DELAY: Duration = Duration::from_secs(2);

#[derive(Clone, Default)]
pub struct ShellConfig {
    /// Serve snapshots on `127.0.0.1:0` for Round-2 web views.
    pub enable_loopback_bridge: bool,
    /// 256-bit bearer token for the bridge (required when the bridge is enabled).
    pub bridge_token: Option<[u8; 32]>,
    /// Where to persist the bridge URL and token.
    pub bridge_sink: Option<BridgeSink>,
    /// Daemon endpoint override (defaults to `paths.daemon_socket_name()`).
    pub endpoint: Option<String>,
    /// IPC cookie override (defaults to `state_dir/ipc.cookie`).
    pub cookie: Option<String>,
    /// Reconnect delay override.
    pub reconnect_delay: Option<Duration>,
}

impl std::fmt::Debug for ShellConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellConfig")
            .field("enable_loopback_bridge", &self.enable_loopback_bridge)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ShellError {
    #[error("IPC connection error: {0}")]
    Ipc(String),
    #[error("daemon rejected the request ({code}): {message}")]
    Rejected { code: i32, message: String },
    #[error("platform error: {0}")]
    Platform(String),
    #[error("view bridge error: {0}")]
    Bridge(String),
}

/// Screens the shell subscribes to (routine activity toasts are retired, so the tray alone
/// drives the desktop unless the bridge serves every screen).
#[must_use]
pub fn subscribed_screens(bridge: bool) -> Vec<Screen> {
    if bridge {
        vec![
            Screen::Tray,
            Screen::Setup,
            Screen::Sessions,
            Screen::Approvals,
            Screen::Activity,
        ]
    } else {
        vec![Screen::Tray]
    }
}

enum Exit {
    Quit,
    Disconnected,
}

enum Event {
    Shutdown,
    Snapshot(Option<ViewSnapshot>),
    DaemonGone,
    Tray(TrayEvent),
    Notification(NotificationEvent),
    Panel(PanelEvent),
    Bridge(ViewIntent),
}

struct Shell {
    brand: Brand,
    platform: ShellPlatform,
    tray_running: bool,
    panel_running: bool,
    targets: BTreeMap<String, MenuTarget>,
    current_model: Option<TrayModel>,
    tray_view: Option<TrayView>,
    alerts: AlertTracker,
    decisions: DecisionRouter,
    snapshots: watch::Sender<Snapshots>,
    tray_rx: mpsc::Receiver<TrayEvent>,
    note_rx: mpsc::Receiver<NotificationEvent>,
    panel_rx: mpsc::Receiver<PanelEvent>,
    intent_rx: mpsc::Receiver<ViewIntent>,
}

impl Shell {
    /// The native panel is up and can take clicks and holds.
    fn panel(&self) -> bool {
        self.panel_running && self.platform.panel.available()
    }

    async fn panel_send(&self, cmd: PanelCommand) {
        if self.panel()
            && let Err(e) = self.platform.panel.send(cmd).await
        {
            tracing::warn!(error = %e, "desktop panel update failed");
        }
    }

    async fn show_notifications(&mut self, waiting: &[agentchat_viewmodel::ApprovalCard]) {
        let changes = self.alerts.update(waiting);
        for key in changes.dismiss {
            if let Err(e) = self.platform.notifier.dismiss(&key).await {
                tracing::debug!(error = %e, "notification dismiss failed");
            }
        }
        for note in changes.show {
            if let Err(e) = self.platform.notifier.show(note).await {
                tracing::warn!(error = %e, "notification failed");
            }
        }
    }

    /// Mirrors `view` into the panel (or the notification fallback).
    async fn route_view(&mut self, view: &TrayView) {
        if self.panel() {
            self.panel_send(PanelCommand::UpdateTray(view.clone()))
                .await;
            for cmd in self.decisions.update(&view.waiting) {
                self.panel_send(cmd).await;
            }
        } else {
            self.show_notifications(&view.waiting).await;
        }
    }

    async fn apply(&mut self, model: TrayModel, targets: BTreeMap<String, MenuTarget>) {
        self.targets = targets;
        if self.tray_running
            && self.current_model.as_ref() != Some(&model)
            && let Err(e) = self.platform.tray.apply(model.clone()).await
        {
            tracing::warn!(error = %e, "tray update failed");
        }
        self.current_model = Some(model);
    }

    async fn on_snapshot(&mut self, snapshot: ViewSnapshot) {
        let screen = screen_of(&snapshot);
        self.snapshots.send_modify(|all| {
            all.insert(screen_name(screen).to_string(), snapshot.clone());
        });
        if let ScreenState::Tray(view) = snapshot.state {
            let (model, targets) = project(&view, self.panel());
            self.apply(model, targets).await;
            self.route_view(&view).await;
            self.tray_view = Some(view);
        }
    }

    /// The daemon went away: calm offline state, nothing actionable left on screen.
    async fn on_offline(&mut self) {
        let (model, targets) = placeholder(&self.brand, false);
        self.apply(model, targets).await;
        self.tray_view = None;
        let view = offline_view(self.brand.display_name);
        self.route_view(&view).await;
    }

    /// Shows a held request: the floating decision card, or the web portal without a panel.
    async fn review(&self, card: agentchat_viewmodel::ApprovalCard, client: Option<&DaemonClient>) {
        if self.panel() {
            self.panel_send(PanelCommand::ShowDecision(card)).await;
        } else {
            self.open_web_or("/", client, None).await;
        }
    }

    async fn open(&self, request: SurfaceRequest) {
        if let Err(e) = self.platform.surfaces.open(request).await {
            tracing::warn!(error = %e, "could not open surface");
        }
    }

    async fn open_web_or(
        &self,
        path: &str,
        client: Option<&DaemonClient>,
        fallback: Option<SurfaceRequest>,
    ) {
        if let Some(resp) = dispatch(
            client,
            ViewIntent::OpenWeb {
                path: path.to_string(),
            },
        )
        .await
            && let Some(url) = openable_web_url(&resp)
        {
            self.open(SurfaceRequest::Web { url }).await;
            return;
        }
        if let Some(req) = fallback {
            self.open(req).await;
        }
    }

    async fn open_screen_surface(&self, state: ScreenState, client: Option<&DaemonClient>) {
        match state {
            ScreenState::Sessions(_) => {
                let fallback = (!self.panel()).then_some(SurfaceRequest::Sessions);
                self.open_web_or("/sessions", client, fallback).await;
            }
            ScreenState::Activity(_) => {
                self.open_web_or("/activity", client, None).await;
            }
            ScreenState::Setup(_) => {
                if self.panel() {
                    self.panel_send(PanelCommand::ShowPopover).await;
                } else {
                    self.open(SurfaceRequest::Setup).await;
                }
            }
            ScreenState::Approvals(_) => {
                // Every waiting request is inline in the popover; the portal lists them too.
                if self.panel() {
                    self.panel_send(PanelCommand::ShowPopover).await;
                } else {
                    self.open_web_or("/", client, None).await;
                }
            }
            ScreenState::Tray(_) => {
                self.panel_send(PanelCommand::ShowPopover).await;
            }
        }
    }

    /// Returns `true` when the user asked to quit.
    async fn act(&self, target: MenuTarget, client: Option<&DaemonClient>) -> bool {
        match target {
            MenuTarget::Quit => return true,
            MenuTarget::Review(card) => self.review(*card, client).await,
            MenuTarget::OpenPanel => self.panel_send(PanelCommand::ShowPopover).await,
            MenuTarget::Dispatch(intent) => {
                if let Some(resp) = dispatch(client, intent).await {
                    if let Some(url) = openable_web_url(&resp) {
                        self.open(SurfaceRequest::Web { url }).await;
                    } else if let Ok(snapshot) = serde_json::from_value::<ViewSnapshot>(resp) {
                        self.open_screen_surface(snapshot.state, client).await;
                    }
                }
            }
        }
        false
    }

    async fn on_tray(&mut self, event: TrayEvent, client: Option<&DaemonClient>) -> bool {
        match event {
            TrayEvent::MenuAction { id } => match self.targets.get(&id).cloned() {
                Some(target) => self.act(target, client).await,
                None => {
                    tracing::debug!(%id, "stale tray menu id ignored");
                    false
                }
            },
            TrayEvent::Activated => {
                // Left click toggles the native popover. Without a panel, open the web portal
                // (never a terminal session dump or confirmation-code prompt).
                if self.panel() {
                    self.panel_send(PanelCommand::TogglePopover).await;
                } else {
                    self.open_web_or("/", client, None).await;
                }
                false
            }
            TrayEvent::HostChanged => {
                if let Some(model) = self.current_model.clone()
                    && self.tray_running
                    && let Err(e) = self.platform.tray.apply(model).await
                {
                    tracing::warn!(error = %e, "tray re-apply failed");
                }
                false
            }
            TrayEvent::QuitRequested => true,
        }
    }

    async fn on_notification(
        &mut self,
        event: NotificationEvent,
        client: Option<&DaemonClient>,
    ) -> bool {
        match event {
            NotificationEvent::ActionInvoked { key, action_id } => {
                match self.alerts.target(&key, &action_id) {
                    Some(target) => self.act(target, client).await,
                    None => false,
                }
            }
            NotificationEvent::Closed { .. } => false,
        }
    }

    async fn on_panel(&mut self, event: PanelEvent, client: Option<&DaemonClient>) -> bool {
        match event {
            PanelEvent::Intent(intent) => self.act(MenuTarget::Dispatch(intent), client).await,
            PanelEvent::OpenWeb(path) => {
                self.open_web_or(&path, client, None).await;
                false
            }
            // The host already placed the text on the system clipboard.
            PanelEvent::CopyText(_) => false,
            PanelEvent::PopoverClosed => false,
            PanelEvent::QuitRequested => true,
        }
    }

    async fn next_event(
        &mut self,
        client: Option<&mut DaemonClient>,
        shutdown: &CancellationToken,
    ) -> Event {
        let daemon = async {
            match client {
                Some(c) => match c.next_notification().await {
                    Some(note) if note.method == "view.snapshot" => Event::Snapshot(
                        serde_json::from_value::<ViewSnapshotNotification>(note.params)
                            .ok()
                            .map(|n| n.snapshot),
                    ),
                    Some(_) => Event::Snapshot(None),
                    None => Event::DaemonGone,
                },
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = shutdown.cancelled() => Event::Shutdown,
            event = daemon => event,
            Some(e) = self.tray_rx.recv() => Event::Tray(e),
            Some(e) = self.note_rx.recv() => Event::Notification(e),
            Some(e) = self.panel_rx.recv() => Event::Panel(e),
            Some(i) = self.intent_rx.recv() => Event::Bridge(i),
        }
    }

    async fn session(&mut self, mut client: DaemonClient, shutdown: &CancellationToken) -> Exit {
        loop {
            let event = self.next_event(Some(&mut client), shutdown).await;
            let quit = match event {
                Event::Shutdown => return Exit::Quit,
                Event::DaemonGone => return Exit::Disconnected,
                Event::Snapshot(Some(s)) => {
                    self.on_snapshot(s).await;
                    false
                }
                Event::Snapshot(None) => false,
                Event::Tray(e) => self.on_tray(e, Some(&client)).await,
                Event::Notification(e) => self.on_notification(e, Some(&client)).await,
                Event::Panel(e) => self.on_panel(e, Some(&client)).await,
                Event::Bridge(intent) => {
                    self.act(MenuTarget::Dispatch(intent), Some(&client)).await
                }
            };
            if quit {
                return Exit::Quit;
            }
        }
    }

    /// Waits out the reconnect delay while still honoring quit clicks.
    async fn wait_offline(&mut self, delay: Duration, shutdown: &CancellationToken) -> bool {
        let deadline = tokio::time::sleep(delay);
        tokio::pin!(deadline);
        loop {
            let event = tokio::select! {
                () = &mut deadline => return false,
                e = self.next_event(None, shutdown) => e,
            };
            let quit = match event {
                Event::Shutdown => true,
                Event::Tray(e) => self.on_tray(e, None).await,
                Event::Notification(e) => self.on_notification(e, None).await,
                Event::Panel(e) => self.on_panel(e, None).await,
                Event::Bridge(_) => {
                    tracing::info!("daemon offline; view intent dropped");
                    false
                }
                Event::Snapshot(_) | Event::DaemonGone => false,
            };
            if quit {
                return true;
            }
        }
    }
}

async fn dispatch(client: Option<&DaemonClient>, intent: ViewIntent) -> Option<serde_json::Value> {
    let Some(client) = client else {
        tracing::info!("daemon offline; view intent dropped");
        return None;
    };
    match client
        .request::<_, serde_json::Value>("view.dispatch", &ViewDispatchParams { intent })
        .await
    {
        Ok(val) => Some(val),
        Err(e) => {
            tracing::warn!(error = %e, "view.dispatch failed");
            None
        }
    }
}

fn openable_web_url(resp: &serde_json::Value) -> Option<String> {
    if resp.get("code").is_some() {
        return None;
    }
    let url = resp.get("url").and_then(serde_json::Value::as_str)?;
    (url.starts_with("http://") || url.starts_with("https://")).then(|| url.to_string())
}

async fn connect(
    platform: &ShellPlatform,
    endpoint: &str,
    cookie_override: Option<&str>,
    screens: Vec<Screen>,
) -> Result<(DaemonClient, Vec<ViewSnapshot>), ShellError> {
    let client = DaemonClient::connect(platform.ipc.as_ref(), endpoint).await?;
    let cookie = match cookie_override {
        Some(c) => c.to_string(),
        None => read_cookie(&platform.paths.state_dir())?,
    };
    client.hello(ClientKind::Shell, cookie).await?;
    let initial: serde_json::Value = client
        .request("view.subscribe", &ViewSubscribeParams { screens })
        .await?;
    // The daemon returns `{ "snapshots": [...] }` inline (bare array accepted as fallback);
    // subsequent updates arrive as `view.snapshot` notifications.
    let snapshots = decode_subscribe_snapshots(initial);
    Ok((client, snapshots))
}

/// Runs the shell until quit or `shutdown`.
///
/// # Errors
/// Only configuration errors (bridge enabled without a token, bridge bind failure); daemon
/// outages are retried, and missing tray/notification support degrades gracefully.
pub async fn run_shell(
    platform: ShellPlatform,
    cfg: ShellConfig,
    shutdown: CancellationToken,
) -> Result<(), ShellError> {
    let brand = Brand::CURRENT;
    let (tray_tx, tray_rx) = mpsc::channel(32);
    let (note_tx, note_rx) = mpsc::channel(32);
    let (panel_tx, panel_rx) = mpsc::channel(32);
    let (intent_tx, intent_rx) = mpsc::channel(32);
    let (snap_tx, snap_rx) = watch::channel(Snapshots::new());

    let bridge_stop = shutdown.child_token();
    let bridge_task = if cfg.enable_loopback_bridge {
        let token = cfg
            .bridge_token
            .ok_or_else(|| ShellError::Bridge("bridge enabled without a token".into()))?;
        let (info, task) = start_bridge(&token, snap_rx, intent_tx, bridge_stop.clone()).await?;
        if let Some(sink) = &cfg.bridge_sink {
            sink(&info).map_err(ShellError::Bridge)?;
        }
        tracing::info!(url = %info.url, "view bridge listening");
        Some(task)
    } else {
        drop((snap_rx, intent_tx));
        None
    };

    let (model, targets) = placeholder(&brand, true);
    let tray_running = match platform.tray.start(model.clone(), tray_tx).await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(error = %e, "no system tray; running headless");
            false
        }
    };
    if let Err(e) = platform.notifier.start(note_tx).await {
        tracing::warn!(error = %e, "desktop notifications unavailable");
    }
    let panel_running = if platform.panel.available() {
        match platform.panel.start(panel_tx).await {
            Ok(()) => platform.panel.available(),
            Err(e) => {
                tracing::warn!(error = %e, "desktop panel unavailable; using notifications");
                false
            }
        }
    } else {
        drop(panel_tx);
        false
    };

    let endpoint = cfg
        .endpoint
        .clone()
        .unwrap_or_else(|| platform.paths.daemon_socket_name());
    let delay = cfg.reconnect_delay.unwrap_or(RECONNECT_DELAY);
    let screens = subscribed_screens(cfg.enable_loopback_bridge);
    let mut shell = Shell {
        brand,
        platform,
        tray_running,
        panel_running,
        targets,
        current_model: Some(model),
        tray_view: None,
        alerts: AlertTracker::default(),
        decisions: DecisionRouter::default(),
        snapshots: snap_tx,
        tray_rx,
        note_rx,
        panel_rx,
        intent_rx,
    };

    loop {
        if shutdown.is_cancelled() {
            break;
        }
        match connect(
            &shell.platform,
            &endpoint,
            cfg.cookie.as_deref(),
            screens.clone(),
        )
        .await
        {
            Ok((client, initial)) => {
                for snapshot in initial {
                    shell.on_snapshot(snapshot).await;
                }
                if let Exit::Quit = shell.session(client, &shutdown).await {
                    break;
                }
                tracing::info!("daemon connection closed; reconnecting");
            }
            Err(e) => tracing::debug!(error = %e, "daemon not reachable"),
        }
        shell.on_offline().await;
        if shell.wait_offline(delay, &shutdown).await {
            break;
        }
    }

    bridge_stop.cancel();
    if let Some(task) = bridge_task {
        let _ = task.await;
    }
    if shell.tray_running
        && let Err(e) = shell.platform.tray.stop().await
    {
        tracing::debug!(error = %e, "tray stop failed");
    }
    for key in shell.alerts.clear() {
        let _ = shell.platform.notifier.dismiss(&key).await;
    }
    if shell.panel_running
        && let Err(e) = shell.platform.panel.stop().await
    {
        tracing::debug!(error = %e, "panel stop failed");
    }
    Ok(())
}
