//! StatusNotifierItem tray on `ksni 0.3.8` (works with Quickshell, Waybar, KDE, and GNOME's
//! AppIndicator extension). The tray renders a `TrayModel` and reports clicks as `TrayEvent`s; it
//! holds no product logic.

use std::sync::Mutex;

use agentchat_brand::Brand;
use agentchat_platform_api::{
    PlatformError, TrayEvent, TrayHost, TrayIcon, TrayMenuItem, TrayModel,
};
use async_trait::async_trait;
use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
use ksni::{Category, Icon, MenuItem, OfflineReason, Status, ToolTip, TrayMethods as _};
use tokio::sync::mpsc;

use crate::icons::{PIXMAP_SIZES, icon_name, pixmap};

/// The `ksni::Tray` implementation (public for the D-Bus integration test).
#[derive(Debug)]
pub struct SniTray {
    brand: Brand,
    model: TrayModel,
    events: mpsc::Sender<TrayEvent>,
    theme_path: String,
}

impl SniTray {
    fn emit(&self, event: TrayEvent) {
        if self.events.try_send(event).is_err() {
            tracing::warn!("tray event dropped (shell busy or gone)");
        }
    }
}

fn menu_items(items: &[TrayMenuItem]) -> Vec<MenuItem<SniTray>> {
    items
        .iter()
        .map(|item| match item {
            TrayMenuItem::Header { label } => StandardItem {
                label: label.clone(),
                enabled: false,
                ..StandardItem::default()
            }
            .into(),
            TrayMenuItem::Separator => MenuItem::Separator,
            TrayMenuItem::Action { id, label, enabled } => {
                let id = id.clone();
                StandardItem {
                    label: label.clone(),
                    enabled: *enabled,
                    activate: Box::new(move |t: &mut SniTray| {
                        t.emit(TrayEvent::MenuAction { id: id.clone() });
                    }),
                    ..StandardItem::default()
                }
                .into()
            }
            TrayMenuItem::Toggle {
                id,
                label,
                checked,
                enabled,
            } => {
                let id = id.clone();
                CheckmarkItem {
                    label: label.clone(),
                    checked: *checked,
                    enabled: *enabled,
                    activate: Box::new(move |t: &mut SniTray| {
                        t.emit(TrayEvent::MenuAction { id: id.clone() });
                    }),
                    ..CheckmarkItem::default()
                }
                .into()
            }
            TrayMenuItem::Submenu { label, items } => SubMenu {
                label: label.clone(),
                submenu: menu_items(items),
                ..SubMenu::default()
            }
            .into(),
        })
        .collect()
}

impl ksni::Tray for SniTray {
    // Left-click opens the native tray menu directly (ItemIsMenu = true, no Activate method) so
    // users get 1-click approve/decline/open-web instead of a floating terminal popup.
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        self.brand.reverse_dns.to_string()
    }

    fn title(&self) -> String {
        self.brand.display_name.to_string()
    }

    fn category(&self) -> Category {
        Category::Communications
    }

    fn status(&self) -> Status {
        if self.model.icon == TrayIcon::NeedsYou {
            Status::NeedsAttention
        } else {
            Status::Active
        }
    }

    fn icon_theme_path(&self) -> String {
        self.theme_path.clone()
    }

    fn icon_name(&self) -> String {
        icon_name(&self.brand, self.model.icon)
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        PIXMAP_SIZES
            .iter()
            .map(|&size| Icon {
                width: size,
                height: size,
                data: pixmap(self.model.icon, size),
            })
            .collect()
    }

    fn attention_icon_name(&self) -> String {
        icon_name(&self.brand, TrayIcon::NeedsYou)
    }

    fn attention_icon_pixmap(&self) -> Vec<Icon> {
        PIXMAP_SIZES
            .iter()
            .map(|&size| Icon {
                width: size,
                height: size,
                data: pixmap(TrayIcon::NeedsYou, size),
            })
            .collect()
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            title: self.brand.display_name.to_string(),
            description: self.model.tooltip.clone(),
            icon_name: String::new(),
            icon_pixmap: Vec::new(),
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.emit(TrayEvent::Activated);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        menu_items(&self.model.items)
    }

    fn watcher_online(&self) {
        self.emit(TrayEvent::HostChanged);
    }

    fn watcher_offline(&self, _reason: OfflineReason) -> bool {
        // Keep running: ksni re-registers when the bar (Quickshell, Waybar, ...) comes back.
        self.emit(TrayEvent::HostChanged);
        true
    }
}

pub struct KsniTrayHost {
    brand: Brand,
    theme_path: String,
    handle: Mutex<Option<ksni::Handle<SniTray>>>,
}

impl std::fmt::Debug for KsniTrayHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KsniTrayHost")
            .field("theme_path", &self.theme_path)
            .finish_non_exhaustive()
    }
}

impl KsniTrayHost {
    /// `theme_path` is the directory holding the installed symbolic SVGs (may be empty).
    #[must_use]
    pub fn new(brand: Brand, theme_path: String) -> Self {
        Self {
            brand,
            theme_path,
            handle: Mutex::new(None),
        }
    }

    fn current(&self) -> Option<ksni::Handle<SniTray>> {
        self.handle.lock().ok().and_then(|g| g.clone())
    }
}

#[async_trait]
impl TrayHost for KsniTrayHost {
    async fn start(
        &self,
        initial: TrayModel,
        events: mpsc::Sender<TrayEvent>,
    ) -> Result<(), PlatformError> {
        if let Some(existing) = self.current()
            && !existing.is_closed()
        {
            return self.apply(initial).await;
        }
        let tray = SniTray {
            brand: self.brand,
            model: initial,
            events,
            theme_path: self.theme_path.clone(),
        };
        let handle = tray
            .assume_sni_available(true)
            .spawn()
            .await
            .map_err(|e| PlatformError::Io(format!("start tray: {e}")))?;
        if let Ok(mut guard) = self.handle.lock() {
            *guard = Some(handle);
        }
        Ok(())
    }

    async fn apply(&self, model: TrayModel) -> Result<(), PlatformError> {
        let handle = self
            .current()
            .ok_or_else(|| PlatformError::Io("tray is not running".to_string()))?;
        handle
            .update(move |t| t.model = model)
            .await
            .ok_or_else(|| PlatformError::Io("tray service stopped".to_string()))
    }

    async fn stop(&self) -> Result<(), PlatformError> {
        let handle = self.handle.lock().ok().and_then(|mut g| g.take());
        if let Some(handle) = handle {
            handle.shutdown().await;
        }
        Ok(())
    }
}
