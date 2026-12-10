//! Headless stand-ins for desktop services: they report "unsupported" honestly so callers fall
//! back to the CLI and web views.

use agentchat_platform_api::{
    AutostartStatus, Lifecycle, Notification, NotificationEvent, Notifier, NotifierCapabilities,
    PanelCommand, PanelEvent, PanelHost, PlatformError, PresenceProof, SurfaceLauncher,
    SurfaceRequest, TrayEvent, TrayHost, TrayModel, UserPresence,
};
use async_trait::async_trait;
use tokio::sync::mpsc;

fn unsupported(what: &str) -> PlatformError {
    PlatformError::Unsupported(format!("{what} is not available on this platform yet"))
}

#[derive(Clone, Copy, Debug, Default)]
pub struct UnsupportedTray;

#[async_trait]
impl TrayHost for UnsupportedTray {
    async fn start(
        &self,
        _initial: TrayModel,
        _events: mpsc::Sender<TrayEvent>,
    ) -> Result<(), PlatformError> {
        Err(unsupported("a system tray"))
    }
    async fn apply(&self, _model: TrayModel) -> Result<(), PlatformError> {
        Err(unsupported("a system tray"))
    }
    async fn stop(&self) -> Result<(), PlatformError> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct UnsupportedNotifier;

#[async_trait]
impl Notifier for UnsupportedNotifier {
    async fn capabilities(&self) -> NotifierCapabilities {
        NotifierCapabilities::default()
    }
    async fn start(&self, _events: mpsc::Sender<NotificationEvent>) -> Result<(), PlatformError> {
        Err(unsupported("desktop notifications"))
    }
    async fn show(&self, _notification: Notification) -> Result<(), PlatformError> {
        Err(unsupported("desktop notifications"))
    }
    async fn dismiss(&self, _key: &str) -> Result<(), PlatformError> {
        Ok(())
    }
}

/// Portable "no native panel" host for headless sessions, macOS, Windows, and tests.
///
/// `available()` is always `false`, so the shell falls back to tray menus, notifications, and
/// the web portal. `start`/`stop` succeed (nothing to do) and `send` quietly drops commands so a
/// shell never fails just because no panel exists.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPanel;

#[async_trait]
impl PanelHost for NoPanel {
    fn available(&self) -> bool {
        false
    }
    async fn start(&self, _events: mpsc::Sender<PanelEvent>) -> Result<(), PlatformError> {
        Ok(())
    }
    async fn send(&self, _cmd: PanelCommand) -> Result<(), PlatformError> {
        Ok(())
    }
    async fn stop(&self) -> Result<(), PlatformError> {
        Ok(())
    }
}

/// Opens web URLs in the default browser; other surfaces need a terminal launcher.
#[derive(Clone, Copy, Debug, Default)]
pub struct BrowserSurfaceLauncher;

/// Accepts only `http`/`https` URLs without whitespace or control characters.
#[must_use]
pub fn is_safe_web_url(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://"))
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

#[async_trait]
impl SurfaceLauncher for BrowserSurfaceLauncher {
    async fn open(&self, request: SurfaceRequest) -> Result<(), PlatformError> {
        match request {
            SurfaceRequest::Web { url } if is_safe_web_url(&url) => open::that_detached(&url)
                .map_err(|e| PlatformError::Io(format!("open browser: {e}"))),
            SurfaceRequest::Web { .. } => Err(PlatformError::PermissionDenied(
                "only http(s) URLs can be opened".to_string(),
            )),
            SurfaceRequest::Setup | SurfaceRequest::Sessions | SurfaceRequest::Approval { .. } => {
                Err(unsupported("opening a terminal window"))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HeadlessLifecycle;

#[async_trait]
impl Lifecycle for HeadlessLifecycle {
    async fn autostart_status(&self) -> Result<AutostartStatus, PlatformError> {
        Ok(AutostartStatus::Unsupported)
    }
    async fn set_autostart(&self, _enabled: bool) -> Result<(), PlatformError> {
        Err(unsupported("autostart"))
    }
    async fn register_url_scheme(&self, _scheme: &str) -> Result<(), PlatformError> {
        Err(unsupported("URL scheme registration"))
    }
    async fn survives_logout(&self) -> bool {
        false
    }
}

/// No OS presence check: callers degrade to the typed confirmation code.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoPresence;

#[async_trait]
impl UserPresence for NoPresence {
    async fn available(&self) -> bool {
        false
    }
    async fn verify(&self, _reason: &str) -> Result<PresenceProof, PlatformError> {
        Err(unsupported("OS user-presence verification"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_url_allowlist() {
        assert!(is_safe_web_url("https://chat.example.com/s/x"));
        assert!(!is_safe_web_url("file:///etc/passwd"));
        assert!(!is_safe_web_url("https://a b"));
        assert!(!is_safe_web_url("javascript:alert(1)"));
    }

    #[tokio::test]
    async fn headless_services_report_unsupported() {
        assert!(
            BrowserSurfaceLauncher
                .open(SurfaceRequest::Setup)
                .await
                .is_err()
        );
        assert!(
            BrowserSurfaceLauncher
                .open(SurfaceRequest::Web {
                    url: "file:///x".into()
                })
                .await
                .is_err()
        );
        assert!(!NoPresence.available().await);
        assert!(NoPresence.verify("x").await.is_err());
        assert_eq!(
            HeadlessLifecycle.autostart_status().await.unwrap(),
            AutostartStatus::Unsupported
        );
        assert!(!UnsupportedNotifier.capabilities().await.actions);
    }

    #[tokio::test]
    async fn no_panel_is_unavailable_and_never_fails_the_shell() {
        let panel = NoPanel;
        assert!(!panel.available());
        let (tx, _rx) = mpsc::channel(1);
        panel.start(tx).await.unwrap();
        panel.send(PanelCommand::TogglePopover).await.unwrap();
        panel.send(PanelCommand::ShowPopover).await.unwrap();
        panel.send(PanelCommand::HidePopover).await.unwrap();
        panel.stop().await.unwrap();
    }
}
