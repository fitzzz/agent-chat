//! Native Linux desktop panel: a GTK4 + `gtk4-layer-shell` implementation of the Ring-1
//! `PanelHost`.
//!
//! Two surfaces, both anchored top-right on the Wayland overlay layer:
//! - `TrayPopoverWindow` ([`popover`], 360 px): toggled by a left click on the tray icon.
//! - `FloatingDecisionWindow` ([`decision`], 380 px): appears only when a request genuinely needs
//!   the owner, with `KeyboardMode::None` so it never steals focus.
//!
//! GTK runs on one dedicated `agentchat-gtk` OS thread for the life of the process (GTK cannot be
//! re-initialized on another thread): `PanelCommand`s cross over with
//! `glib::MainContext::invoke`, and `PanelEvent`s come back over the shell's `tokio` channel
//! with non-blocking `try_send`. Without `wlr-layer-shell` the surfaces fall back to undecorated
//! floating windows; without any display the platform uses `NoPanel` instead.
//!
//! [`copy`] and [`model`] are pure and always compiled; the GTK layer needs feature `desktop`.

pub mod copy;
pub mod model;

#[cfg(feature = "desktop")]
mod decision;
#[cfg(feature = "desktop")]
pub mod fonts;
#[cfg(feature = "desktop")]
mod popover;
#[cfg(feature = "desktop")]
pub mod ui;
#[cfg(feature = "desktop")]
mod widgets;

/// The panel stylesheet (monochrome, Inter Variable only).
pub const STYLE_CSS: &str = include_str!("style.css");

/// Whether the session has a display the panel can draw on.
#[must_use]
pub fn display_available(wayland_display: Option<&str>, x11_display: Option<&str>) -> bool {
    wayland_display.is_some_and(|d| !d.trim().is_empty())
        || x11_display.is_some_and(|d| !d.trim().is_empty())
}

#[cfg(feature = "desktop")]
pub use host::GtkPanelHost;

#[cfg(feature = "desktop")]
mod host {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use agentchat_brand::Brand;
    use agentchat_platform_api::{PanelCommand, PanelEvent, PanelHost, PlatformError};
    use async_trait::async_trait;
    use gtk4::glib;
    use tokio::sync::{mpsc, oneshot};

    use super::ui::{self, Emitter, EventSlot};
    use super::{STYLE_CSS, fonts};

    /// How long `start` waits for GTK to come up.
    const START_TIMEOUT: Duration = Duration::from_secs(15);

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum HostState {
        Idle,
        Starting,
        Running { layer_shell: bool },
        Failed(String),
    }

    /// GTK4 layer-shell `PanelHost`.
    pub struct GtkPanelHost {
        brand: Brand,
        display: bool,
        cache_dir: PathBuf,
        events: EventSlot,
        state: Arc<Mutex<HostState>>,
    }

    impl std::fmt::Debug for GtkPanelHost {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("GtkPanelHost")
                .field("display", &self.display)
                .field("state", &self.state())
                .finish_non_exhaustive()
        }
    }

    impl GtkPanelHost {
        /// `display` is whether the session has `WAYLAND_DISPLAY` or `DISPLAY`; `cache_dir` holds
        /// the extracted Inter Variable font.
        #[must_use]
        pub fn new(brand: Brand, display: bool, cache_dir: PathBuf) -> Self {
            Self {
                brand,
                display,
                cache_dir,
                events: Arc::new(Mutex::new(None)),
                state: Arc::new(Mutex::new(HostState::Idle)),
            }
        }

        fn state(&self) -> HostState {
            self.state
                .lock()
                .map_or_else(|_| HostState::Failed("poisoned".into()), |s| s.clone())
        }

        fn set_state(&self, next: HostState) {
            if let Ok(mut s) = self.state.lock() {
                *s = next;
            }
        }

        /// Whether the running panel uses `wlr-layer-shell` (vs. the floating-window fallback).
        #[must_use]
        pub fn uses_layer_shell(&self) -> bool {
            matches!(self.state(), HostState::Running { layer_shell: true })
        }
    }

    /// Body of the `agentchat-gtk` thread.
    fn gtk_thread(
        product: String,
        cache_dir: PathBuf,
        events: EventSlot,
        ready: oneshot::Sender<Result<bool, String>>,
    ) {
        if let Err(e) = gtk4::init() {
            let _ = ready.send(Err(format!("GTK could not start: {e}")));
            return;
        }
        match fonts::ensure_font_file(&cache_dir).and_then(|p| fonts::register(&p)) {
            Ok(()) => tracing::debug!("Inter Variable registered for the panel"),
            Err(e) => tracing::warn!(error = %e, "panel font not registered; using system sans"),
        }
        let Some(display) = gtk4::gdk::Display::default() else {
            let _ = ready.send(Err("no default display".into()));
            return;
        };
        let css = gtk4::CssProvider::new();
        css.load_from_string(STYLE_CSS);
        gtk4::style_context_add_provider_for_display(
            &display,
            &css,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
        let layer_shell = gtk4_layer_shell::is_supported();
        ui::install(Emitter::new(events), &product, layer_shell);
        let main_loop = glib::MainLoop::new(None, false);
        if ready.send(Ok(layer_shell)).is_err() {
            return;
        }
        main_loop.run();
    }

    #[async_trait]
    impl PanelHost for GtkPanelHost {
        fn available(&self) -> bool {
            self.display && !matches!(self.state(), HostState::Failed(_))
        }

        async fn start(&self, events: mpsc::Sender<PanelEvent>) -> Result<(), PlatformError> {
            if !self.display {
                return Err(PlatformError::Unsupported(
                    "no graphical session for the desktop panel".into(),
                ));
            }
            if let Ok(mut slot) = self.events.lock() {
                *slot = Some(events);
            }
            match self.state() {
                HostState::Running { .. } => return Ok(()),
                HostState::Failed(e) => return Err(PlatformError::Unsupported(e)),
                HostState::Starting => {
                    return Err(PlatformError::Io(
                        "desktop panel is already starting".into(),
                    ));
                }
                HostState::Idle => self.set_state(HostState::Starting),
            }
            let (tx, rx) = oneshot::channel();
            let product = self.brand.display_name.to_string();
            let cache_dir = self.cache_dir.clone();
            let slot = Arc::clone(&self.events);
            let spawned = std::thread::Builder::new()
                .name("agentchat-gtk".into())
                .spawn(move || gtk_thread(product, cache_dir, slot, tx));
            if let Err(e) = spawned {
                let reason = format!("could not start the GTK thread: {e}");
                self.set_state(HostState::Failed(reason.clone()));
                return Err(PlatformError::Io(reason));
            }
            let outcome = match tokio::time::timeout(START_TIMEOUT, rx).await {
                Ok(Ok(Ok(layer_shell))) => Ok(layer_shell),
                Ok(Ok(Err(reason))) => Err(reason),
                Ok(Err(_)) => Err("the GTK thread exited during start".to_string()),
                Err(_) => Err("the desktop panel did not start in time".to_string()),
            };
            match outcome {
                Ok(layer_shell) => {
                    if !layer_shell {
                        tracing::info!("no wlr-layer-shell; panel uses floating windows");
                    }
                    self.set_state(HostState::Running { layer_shell });
                    Ok(())
                }
                Err(reason) => {
                    self.set_state(HostState::Failed(reason.clone()));
                    Err(PlatformError::Unsupported(reason))
                }
            }
        }

        async fn send(&self, cmd: PanelCommand) -> Result<(), PlatformError> {
            if !matches!(self.state(), HostState::Running { .. }) {
                return Err(PlatformError::Unsupported(
                    "the desktop panel is not running".into(),
                ));
            }
            glib::MainContext::default().invoke(move || ui::dispatch(cmd));
            Ok(())
        }

        async fn stop(&self) -> Result<(), PlatformError> {
            if let Ok(mut slot) = self.events.lock() {
                *slot = None;
            }
            if matches!(self.state(), HostState::Running { .. }) {
                // GTK stays initialized on its thread (it cannot move threads); only hide.
                glib::MainContext::default().invoke(|| ui::with(|u| u.stop()));
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        #![allow(clippy::unwrap_used, reason = "tests fail loudly")]

        use super::*;

        #[tokio::test]
        async fn headless_host_is_unavailable_and_refuses_to_start() {
            let dir = tempfile::tempdir().unwrap();
            let host = GtkPanelHost::new(Brand::CURRENT, false, dir.path().to_path_buf());
            assert!(!host.available());
            let (tx, _rx) = mpsc::channel(4);
            assert!(matches!(
                host.start(tx).await,
                Err(PlatformError::Unsupported(_))
            ));
            assert!(host.send(PanelCommand::TogglePopover).await.is_err());
            assert!(host.stop().await.is_ok());
            assert!(!host.uses_layer_shell());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_detection() {
        assert!(!display_available(None, None));
        assert!(!display_available(Some(""), Some("  ")));
        assert!(display_available(Some("wayland-1"), None));
        assert!(display_available(None, Some(":0")));
    }

    #[test]
    fn stylesheet_follows_locked_design_rules() {
        assert!(STYLE_CSS.contains("font-family: \"Inter\", \"Inter Variable\", sans-serif;"));
        assert!(!STYLE_CSS.contains("Geist Mono"));
        assert!(!STYLE_CSS.contains("monospace"));
        assert!(!STYLE_CSS.contains('\u{2014}'));
        assert!(STYLE_CSS.contains(".decline-right"));
        for color in [
            "#FFFFFF", "#F7F7F7", "#111111", "#555555", "#E5E5E5", "#DC2626",
        ] {
            assert!(STYLE_CSS.contains(color), "{color}");
        }
        assert!(STYLE_CSS.contains("border-radius: 12px"));
        assert!(STYLE_CSS.contains("border-radius: 8px"));
        assert!(STYLE_CSS.contains("border-radius: 6px"));
        // `#DC2626` is reserved for decline text.
        assert_eq!(STYLE_CSS.matches("#DC2626").count(), 1);
    }
}
