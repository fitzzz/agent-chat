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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use agentchat_brand::Brand;
use agentchat_ipc_contract::{
    ClientKind, ViewDispatchParams, ViewSnapshotNotification, ViewSubscribeParams,
};
use agentchat_platform_api::{
    Notification, NotificationEvent, Os, PanelCommand, PanelEvent, ShellPlatform, SurfaceRequest,
    TrayEvent, TrayModel,
};
use agentchat_viewmodel::{
    Screen, ScreenState, TrayView, VIEW_CONTRACT_VERSION, ViewIntent, ViewSnapshot,
};
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::alerts::AlertTracker;
use crate::bridge::{BridgeFeed, BridgeInfo, screen_name, screen_of, start_bridge};
use crate::client::{
    DaemonClient, DaemonRequester, INTERACTIVE_DISPATCH_TIMEOUT, decode_subscribe_snapshots,
    read_cookie,
};
use crate::panel::{DecisionRouter, offline_view};
use crate::projection::{MenuTarget, placeholder, project_with_gen};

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
    /// `view.dispatch` timeout override (defaults to [`client::INTERACTIVE_DISPATCH_TIMEOUT`], 135 s).
    pub dispatch_timeout: Option<Duration>,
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

impl ShellError {
    /// `true` when this error reflects an elapsed RPC request deadline.
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Ipc(msg) if msg.contains("timed out"))
    }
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
    DispatchDone(DispatchCompletion),
}

enum DispatchKind {
    Panel {
        hold: Option<agentchat_protocol::HoldId>,
        setting_request_id: Option<String>,
    },
    Action,
    OpenWeb {
        fallback: Option<SurfaceRequest>,
    },
}

struct DispatchCompletion {
    kind: DispatchKind,
    result: Result<serde_json::Value, String>,
}

/// Active connection dispatch handle for running `view.dispatch` RPCs asynchronously off the
/// `Shell::session` event loop so interactive OS prompts (e.g. polkit `pkcheck`) never freeze the
/// tray or snapshot updates.
struct AsyncDispatch {
    requester: DaemonRequester,
    tx: mpsc::Sender<DispatchCompletion>,
    in_flight: tokio::task::JoinSet<()>,
    timeout: Duration,
}

impl AsyncDispatch {
    fn new(
        requester: DaemonRequester,
        tx: mpsc::Sender<DispatchCompletion>,
        timeout: Duration,
    ) -> Self {
        Self {
            requester,
            tx,
            in_flight: tokio::task::JoinSet::new(),
            timeout,
        }
    }

    fn reap(&mut self) {
        while self.in_flight.try_join_next().is_some() {}
    }

    fn spawn(&mut self, intent: ViewIntent, is_linux: bool, kind: DispatchKind) {
        self.reap();
        let requester = self.requester.clone();
        let tx = self.tx.clone();
        let timeout = self.timeout;
        self.in_flight.spawn(async move {
            let result = dispatch_result(&requester, intent, is_linux, timeout).await;
            let _ = tx.send(DispatchCompletion { kind, result }).await;
        });
    }
}

struct Shell {
    brand: Brand,
    platform: ShellPlatform,
    tray_running: bool,
    panel_running: bool,
    menu_generation: u64,
    targets: BTreeMap<String, MenuTarget>,
    current_model: Option<TrayModel>,
    tray_view: Option<TrayView>,
    alerts: AlertTracker,
    decisions: DecisionRouter,
    snapshots: watch::Sender<BridgeFeed>,
    bridge_online: Arc<AtomicBool>,
    tray_rx: mpsc::Receiver<TrayEvent>,
    note_rx: mpsc::Receiver<NotificationEvent>,
    panel_rx: mpsc::Receiver<PanelEvent>,
    intent_rx: mpsc::Receiver<ViewIntent>,
    dispatch_timeout: Duration,
}

impl Shell {
    /// The native panel is up and can take clicks and holds.
    fn panel(&self) -> bool {
        self.panel_running && self.platform.panel.available()
    }

    async fn panel_send(&self, cmd: PanelCommand) -> bool {
        if !self.panel() {
            return false;
        }
        if let Err(e) = self.platform.panel.send(cmd).await {
            tracing::warn!(error = %e, "desktop panel update failed");
            return false;
        }
        true
    }

    async fn show_notifications(&mut self, waiting: &[agentchat_viewmodel::ApprovalCard]) {
        let waiting_keys: std::collections::BTreeSet<String> =
            waiting.iter().map(|c| c.hold.to_string()).collect();
        let dismissed_prev: Vec<(String, agentchat_viewmodel::ApprovalCard)> = self
            .alerts
            .keys()
            .filter(|k| !waiting_keys.contains(*k))
            .filter_map(|k| self.alerts.get(k).cloned().map(|c| (k.clone(), c)))
            .collect();
        let changes = self.alerts.update(waiting);
        for (key, prev_card) in dismissed_prev {
            if let Err(e) = self.platform.notifier.dismiss(&key).await {
                tracing::debug!(error = %e, "notification dismiss failed; will retry");
                self.alerts.mark_dismiss_failed(key, prev_card);
            }
        }
        for note in changes.show {
            let key = note.key.clone();
            if let Err(e) = self.platform.notifier.show(note).await {
                tracing::warn!(error = %e, "notification failed; will retry on next snapshot");
                self.alerts.mark_show_failed(&key);
            }
        }
    }

    /// Mirrors `view` into the panel (or falls back to notifications if panel delivery fails).
    async fn route_view(&mut self, view: &TrayView) {
        if self.panel() {
            let tray_ok = self
                .panel_send(PanelCommand::UpdateTray(view.clone()))
                .await;
            let mut any_decision_failed = false;
            for cmd in self.decisions.update(&view.waiting) {
                match cmd {
                    PanelCommand::ShowDecision(card) => {
                        let hold = card.hold.clone();
                        if !self.panel_send(PanelCommand::ShowDecision(card)).await {
                            self.decisions.mark_show_failed(&hold);
                            any_decision_failed = true;
                        }
                    }
                    PanelCommand::HideDecision(hold) => {
                        if !self
                            .panel_send(PanelCommand::HideDecision(hold.clone()))
                            .await
                        {
                            self.decisions.mark_hide_failed(hold);
                        }
                    }
                    other => {
                        let _ = self.panel_send(other).await;
                    }
                }
            }
            if !tray_ok || any_decision_failed {
                self.show_notifications(&view.waiting).await;
            }
        } else {
            self.show_notifications(&view.waiting).await;
        }
    }

    async fn apply(&mut self, model: TrayModel, targets: BTreeMap<String, MenuTarget>) {
        if self.tray_running
            && self.current_model.as_ref() != Some(&model)
            && let Err(e) = self.platform.tray.apply(model.clone()).await
        {
            tracing::warn!(error = %e, "tray update failed; keeping previous menu map and retrying");
            return;
        }
        self.targets = targets;
        self.current_model = Some(model);
    }

    async fn on_snapshot(&mut self, snapshot: ViewSnapshot) {
        let screen = screen_of(&snapshot);
        self.snapshots.send_modify(|feed| {
            feed.screens
                .insert(screen_name(screen).to_string(), snapshot.clone());
        });
        if let ScreenState::Tray(view) = snapshot.state {
            self.menu_generation = self.menu_generation.saturating_add(1);
            let (model, targets) = project_with_gen(&view, self.panel(), self.menu_generation);
            self.apply(model, targets).await;
            self.route_view(&view).await;
            self.tray_view = Some(view);
        }
    }

    /// The daemon went away: calm offline state, nothing actionable left on screen or bridge.
    async fn on_offline(&mut self) {
        self.bridge_online.store(false, Ordering::Release);
        let (model, targets) = placeholder(&self.brand, false);
        self.apply(model, targets).await;
        self.tray_view = None;
        let view = offline_view(self.brand.display_name);
        self.snapshots.send_modify(|feed| {
            feed.generation = feed.generation.saturating_add(1);
            feed.screens.clear();
            feed.screens.insert(
                screen_name(Screen::Tray).to_string(),
                ViewSnapshot {
                    v: VIEW_CONTRACT_VERSION,
                    rev: 0,
                    state: ScreenState::Tray(view.clone()),
                },
            );
        });
        self.route_view(&view).await;
    }

    /// Shows a held request: the floating decision card, or the web portal without a panel.
    async fn review(
        &self,
        card: agentchat_viewmodel::ApprovalCard,
        dispatcher: Option<&mut AsyncDispatch>,
    ) {
        if self.panel() && self.panel_send(PanelCommand::ShowDecision(card)).await {
            return;
        }
        self.open_web_or("/", dispatcher, None).await;
    }

    async fn open(&self, request: SurfaceRequest) {
        if let Err(e) = self.platform.surfaces.open(request).await {
            tracing::warn!(error = %e, "could not open surface");
        }
    }

    fn is_linux(&self) -> bool {
        self.platform.caps.os == Os::Linux
    }

    async fn show_error_notification(&self, message: &str) {
        let note = Notification {
            key: "dispatch-error".to_string(),
            title: format!("{} could not apply change", self.brand.display_name),
            body: message.to_string(),
            urgent: false,
            actions: Vec::new(),
        };
        if let Err(e) = self.platform.notifier.show(note).await {
            tracing::debug!(error = %e, "error notification unavailable");
        }
    }

    async fn open_web_or(
        &self,
        path: &str,
        dispatcher: Option<&mut AsyncDispatch>,
        fallback: Option<SurfaceRequest>,
    ) {
        if let Some(dispatcher) = dispatcher {
            dispatcher.spawn(
                ViewIntent::OpenWeb {
                    path: path.to_string(),
                },
                self.is_linux(),
                DispatchKind::OpenWeb { fallback },
            );
            return;
        }
        tracing::info!("daemon offline; view intent dropped");
        if let Some(req) = fallback {
            self.open(req).await;
        }
    }

    async fn open_screen_surface(
        &self,
        state: ScreenState,
        dispatcher: Option<&mut AsyncDispatch>,
    ) {
        match state {
            ScreenState::Sessions(_) => {
                let fallback = (!self.panel()).then_some(SurfaceRequest::Sessions);
                self.open_web_or("/sessions", dispatcher, fallback).await;
            }
            ScreenState::Activity(_) => {
                self.open_web_or("/activity", dispatcher, None).await;
            }
            ScreenState::Setup(_) => {
                if self.panel() && self.panel_send(PanelCommand::ShowPopover).await {
                    return;
                }
                self.open(SurfaceRequest::Setup).await;
            }
            ScreenState::Approvals(_) => {
                // Every waiting request is inline in the popover; the portal lists them too.
                if self.panel() && self.panel_send(PanelCommand::ShowPopover).await {
                    return;
                }
                self.open_web_or("/", dispatcher, None).await;
            }
            ScreenState::Tray(_) => {
                let _ = self.panel_send(PanelCommand::ShowPopover).await;
            }
        }
    }

    async fn finish_dispatch(
        &self,
        completion: DispatchCompletion,
        dispatcher: Option<&mut AsyncDispatch>,
    ) {
        match completion.kind {
            DispatchKind::Panel {
                hold,
                setting_request_id,
            } => match completion.result {
                Ok(resp) => {
                    if let Some(url) = openable_web_url(&resp) {
                        self.open(SurfaceRequest::Web { url }).await;
                    } else if let Ok(snapshot) = serde_json::from_value::<ViewSnapshot>(resp) {
                        self.open_screen_surface(snapshot.state, dispatcher).await;
                    }
                }
                Err(message) => {
                    if let Some(hold) = hold {
                        if !self
                            .panel_send(PanelCommand::ActionFailed {
                                hold,
                                message: message.clone(),
                            })
                            .await
                        {
                            self.show_error_notification(&message).await;
                        }
                    } else if !self
                        .panel_send(PanelCommand::DispatchFailed {
                            setting_request_id,
                            message: message.clone(),
                        })
                        .await
                    {
                        self.show_error_notification(&message).await;
                    }
                }
            },
            DispatchKind::Action => match completion.result {
                Ok(resp) => {
                    if let Some(url) = openable_web_url(&resp) {
                        self.open(SurfaceRequest::Web { url }).await;
                    } else if let Ok(snapshot) = serde_json::from_value::<ViewSnapshot>(resp) {
                        self.open_screen_surface(snapshot.state, dispatcher).await;
                    }
                }
                Err(message) => {
                    self.show_error_notification(&message).await;
                }
            },
            DispatchKind::OpenWeb { fallback } => {
                if let Ok(resp) = completion.result
                    && let Some(url) = openable_web_url(&resp)
                {
                    self.open(SurfaceRequest::Web { url }).await;
                    return;
                }
                if let Some(req) = fallback {
                    self.open(req).await;
                }
            }
        }
    }

    /// Returns `true` when the user asked to quit.
    async fn act(&self, target: MenuTarget, dispatcher: Option<&mut AsyncDispatch>) -> bool {
        match target {
            MenuTarget::Quit => return true,
            MenuTarget::Review(card) => self.review(*card, dispatcher).await,
            MenuTarget::OpenPanel => {
                let _ = self.panel_send(PanelCommand::ShowPopover).await;
            }
            MenuTarget::Dispatch(intent) => {
                if let Some(dispatcher) = dispatcher {
                    dispatcher.spawn(intent, self.is_linux(), DispatchKind::Action);
                } else {
                    tracing::info!("daemon offline; view intent dropped");
                    self.show_error_notification("Offline. Try again when connected.")
                        .await;
                }
            }
        }
        false
    }

    async fn on_tray(&mut self, event: TrayEvent, dispatcher: Option<&mut AsyncDispatch>) -> bool {
        match event {
            TrayEvent::MenuAction { id } => match self.targets.get(&id).cloned() {
                Some(target) => self.act(target, dispatcher).await,
                None => {
                    tracing::debug!(%id, "stale tray menu id ignored");
                    false
                }
            },
            TrayEvent::Activated => {
                // Left click toggles the native popover. Without a panel, open the web portal
                // (never a terminal session dump or confirmation-code prompt).
                if !self.panel() || !self.panel_send(PanelCommand::TogglePopover).await {
                    self.open_web_or("/", dispatcher, None).await;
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
        dispatcher: Option<&mut AsyncDispatch>,
    ) -> bool {
        match event {
            NotificationEvent::ActionInvoked { key, action_id } => {
                match self.alerts.target(&key, &action_id) {
                    Some(target) => self.act(target, dispatcher).await,
                    None => false,
                }
            }
            NotificationEvent::Closed { .. } => false,
            NotificationEvent::ServiceReset => {
                let had_alerts = !self.alerts.clear().is_empty();
                if (!self.panel() || had_alerts)
                    && let Some(view) = self.tray_view.clone()
                {
                    self.show_notifications(&view.waiting).await;
                }
                false
            }
        }
    }

    fn intent_hold_id(&self, intent: &ViewIntent) -> Option<agentchat_protocol::HoldId> {
        match intent {
            ViewIntent::Decide { hold, .. } => Some(hold.clone()),
            ViewIntent::InvokeToken { token } => self.tray_view.as_ref().and_then(|v| {
                v.waiting
                    .iter()
                    .find(|card| card.choices.iter().any(|c| &c.token == token))
                    .map(|card| card.hold.clone())
            }),
            _ => None,
        }
    }

    fn intent_setting_request_id(&self, intent: &ViewIntent) -> Option<String> {
        match intent {
            ViewIntent::ConfirmServerRequest { request_id, .. } => Some(request_id.clone()),
            ViewIntent::InvokeToken { token } => self.tray_view.as_ref().and_then(|v| {
                v.setting_requests
                    .iter()
                    .find(|req| &req.accept_token == token || &req.decline_token == token)
                    .map(|req| req.request_id.clone())
            }),
            _ => None,
        }
    }

    async fn on_panel(
        &mut self,
        event: PanelEvent,
        dispatcher: Option<&mut AsyncDispatch>,
    ) -> bool {
        match event {
            PanelEvent::Intent(intent) => {
                let hold = self.intent_hold_id(&intent);
                let setting_request_id = self.intent_setting_request_id(&intent);
                if let Some(dispatcher) = dispatcher {
                    dispatcher.spawn(
                        intent,
                        self.is_linux(),
                        DispatchKind::Panel {
                            hold,
                            setting_request_id,
                        },
                    );
                } else {
                    tracing::info!("daemon offline; view intent dropped");
                    self.finish_dispatch(
                        DispatchCompletion {
                            kind: DispatchKind::Panel {
                                hold,
                                setting_request_id,
                            },
                            result: Err("Offline. Try again when connected.".to_string()),
                        },
                        None,
                    )
                    .await;
                }
                false
            }
            PanelEvent::OpenWeb(path) => {
                self.open_web_or(&path, dispatcher, None).await;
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
        dispatch_rx: Option<&mut mpsc::Receiver<DispatchCompletion>>,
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
        let dispatch_done = async {
            match dispatch_rx {
                Some(rx) => match rx.recv().await {
                    Some(done) => Event::DispatchDone(done),
                    None => std::future::pending().await,
                },
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = shutdown.cancelled() => Event::Shutdown,
            event = daemon => event,
            event = dispatch_done => event,
            Some(e) = self.tray_rx.recv() => Event::Tray(e),
            Some(e) = self.note_rx.recv() => Event::Notification(e),
            Some(e) = self.panel_rx.recv() => Event::Panel(e),
            Some(i) = self.intent_rx.recv() => Event::Bridge(i),
        }
    }

    async fn session(&mut self, mut client: DaemonClient, shutdown: &CancellationToken) -> Exit {
        let (dispatch_tx, mut dispatch_rx) = mpsc::channel(64);
        let mut dispatcher =
            AsyncDispatch::new(client.requester(), dispatch_tx, self.dispatch_timeout);
        loop {
            let event = self
                .next_event(Some(&mut client), Some(&mut dispatch_rx), shutdown)
                .await;
            let quit = match event {
                Event::Shutdown => return Exit::Quit,
                Event::DaemonGone => return Exit::Disconnected,
                Event::Snapshot(Some(s)) => {
                    self.on_snapshot(s).await;
                    false
                }
                Event::Snapshot(None) => false,
                Event::Tray(e) => self.on_tray(e, Some(&mut dispatcher)).await,
                Event::Notification(e) => self.on_notification(e, Some(&mut dispatcher)).await,
                Event::Panel(e) => self.on_panel(e, Some(&mut dispatcher)).await,
                Event::Bridge(intent) => {
                    self.act(MenuTarget::Dispatch(intent), Some(&mut dispatcher))
                        .await
                }
                Event::DispatchDone(completion) => {
                    dispatcher.reap();
                    self.finish_dispatch(completion, Some(&mut dispatcher))
                        .await;
                    false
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
                e = self.next_event(None, None, shutdown) => e,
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
                Event::Snapshot(_) | Event::DaemonGone | Event::DispatchDone(_) => false,
            };
            if quit {
                return true;
            }
        }
    }
}

async fn dispatch_result(
    requester: &DaemonRequester,
    intent: ViewIntent,
    is_linux: bool,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    match requester
        .request_with_timeout::<_, serde_json::Value>(
            "view.dispatch",
            &ViewDispatchParams { intent },
            timeout,
        )
        .await
    {
        Ok(val) => Ok(val),
        Err(ShellError::Rejected { code, message }) => {
            tracing::warn!(code, message = %message, "view.dispatch rejected");
            Err(agentchat_presenter::copy::dispatch_error_message(
                &message, is_linux,
            ))
        }
        Err(e) if e.is_timeout() => {
            tracing::warn!(error = %e, "view.dispatch timed out");
            Err(
                "Confirmation is still waiting for a system prompt. Check for an authentication dialog or try again."
                    .to_string(),
            )
        }
        Err(e) => {
            tracing::warn!(error = %e, "view.dispatch failed");
            Err("Action did not go through. Try again.".to_string())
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
    let (snap_tx, snap_rx) = watch::channel(BridgeFeed::default());
    let bridge_online = Arc::new(AtomicBool::new(false));

    let bridge_stop = shutdown.child_token();
    let bridge_task = if cfg.enable_loopback_bridge {
        let token = cfg
            .bridge_token
            .ok_or_else(|| ShellError::Bridge("bridge enabled without a token".into()))?;
        let (info, task) = start_bridge(
            &token,
            snap_rx,
            Arc::clone(&bridge_online),
            intent_tx,
            bridge_stop.clone(),
        )
        .await?;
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

    let explicit_endpoint = cfg.endpoint.clone().filter(|e| !e.trim().is_empty());
    let delay = cfg.reconnect_delay.unwrap_or(RECONNECT_DELAY);
    let dispatch_timeout = cfg.dispatch_timeout.unwrap_or(INTERACTIVE_DISPATCH_TIMEOUT);
    let screens = subscribed_screens(cfg.enable_loopback_bridge);
    let mut shell = Shell {
        brand,
        platform,
        tray_running,
        panel_running,
        menu_generation: 0,
        targets,
        current_model: Some(model),
        tray_view: None,
        alerts: AlertTracker::default(),
        decisions: DecisionRouter::default(),
        snapshots: snap_tx,
        bridge_online,
        tray_rx,
        note_rx,
        panel_rx,
        intent_rx,
        dispatch_timeout,
    };

    loop {
        if shutdown.is_cancelled() {
            break;
        }
        let endpoint = explicit_endpoint.clone().unwrap_or_else(|| {
            discover_recorded_endpoint(
                &shell.platform.paths.state_dir(),
                shell.platform.paths.daemon_socket_name(),
            )
        });
        match connect(
            &shell.platform,
            &endpoint,
            cfg.cookie.as_deref(),
            screens.clone(),
        )
        .await
        {
            Ok((client, initial)) => {
                shell.bridge_online.store(true, Ordering::Release);
                shell.snapshots.send_modify(|feed| {
                    feed.generation = feed.generation.saturating_add(1);
                    feed.screens.clear();
                });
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

/// Reads `<state_dir>/daemon.endpoint` when present and non-empty so implicit shell reconnects
/// follow the daemon's recorded endpoint just like `agentchat` CLI and `agentchat-mcp`.
fn discover_recorded_endpoint(state_dir: &std::path::Path, fallback: String) -> String {
    if let Ok(raw) = std::fs::read_to_string(state_dir.join("daemon.endpoint")) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    fallback
}
