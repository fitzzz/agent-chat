//! A small `zbus 5` client for `org.freedesktop.Notifications` (spec 1.2).
//!
//! Replaces `notify-rust` (which pulls a second `zbus` major and loses notification handles on
//! Wayland). One long-lived task listens for `ActionInvoked` / `NotificationClosed`, forwarding
//! only signals for notifications this process created. `replaces_id` is tracked per
//! notification key so updates replace instead of stacking, and resolved items are withdrawn
//! with `CloseNotification`. Untrusted text is Pango-escaped when the server renders markup.

use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use agentchat_brand::Brand;
use agentchat_platform_api::{
    Notification, NotificationEvent, Notifier, NotifierCapabilities, PlatformError,
};
use async_trait::async_trait;
use tokio::sync::{OnceCell, RwLock, mpsc};
use zbus::export::futures_core::Stream;
use zbus::zvariant::Value;

use crate::markup::{pango_escape, strip_escapes_and_forbidden};

#[zbus::proxy(
    interface = "org.freedesktop.Notifications",
    default_service = "org.freedesktop.Notifications",
    default_path = "/org/freedesktop/Notifications"
)]
pub trait Notifications {
    fn get_capabilities(&self) -> zbus::Result<Vec<String>>;

    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors the 8-argument freedesktop Notify method"
    )]
    fn notify(
        &self,
        app_name: &str,
        replaces_id: u32,
        app_icon: &str,
        summary: &str,
        body: &str,
        actions: &[&str],
        hints: HashMap<&str, Value<'_>>,
        expire_timeout: i32,
    ) -> zbus::Result<u32>;

    fn close_notification(&self, id: u32) -> zbus::Result<()>;

    #[zbus(signal)]
    fn action_invoked(&self, id: u32, action_key: String) -> zbus::Result<()>;

    #[zbus(signal)]
    fn notification_closed(&self, id: u32, reason: u32) -> zbus::Result<()>;
}

fn dbus_err(context: &str, e: &zbus::Error) -> PlatformError {
    PlatformError::Io(format!("{context}: {e}"))
}

async fn next_item<S: Stream + Unpin>(stream: &mut S) -> Option<S::Item> {
    poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx)).await
}

/// Maps notification keys to server ids (and back) for `replaces_id` and signal filtering.
#[derive(Debug, Default)]
struct Ids {
    by_key: HashMap<String, u32>,
    by_id: HashMap<u32, String>,
}

impl Ids {
    fn insert(&mut self, key: &str, id: u32) {
        if id == 0 {
            return;
        }
        if let Some(old_id) = self.by_key.insert(key.to_string(), id)
            && old_id != id
        {
            self.by_id.remove(&old_id);
        }
        // Maintain a strict bijection: if the daemon reused `id` previously mapped to another key,
        // evict the stale reverse entry so dismissing or invoking never hits the wrong hold.
        if let Some(prev_key) = self.by_id.insert(id, key.to_string())
            && prev_key != key
            && self.by_key.get(&prev_key) == Some(&id)
        {
            self.by_key.remove(&prev_key);
        }
    }

    fn remove_id(&mut self, id: u32) -> Option<String> {
        let key = self.by_id.remove(&id)?;
        if self.by_key.get(&key) == Some(&id) {
            self.by_key.remove(&key);
        }
        Some(key)
    }

    fn clear(&mut self) {
        self.by_key.clear();
        self.by_id.clear();
    }
}

fn is_unknown_notification_method_error(name: &str, msg: Option<&str>) -> bool {
    if name == "org.freedesktop.DBus.Error.InvalidArgs" {
        return true;
    }
    let name_lc = name.to_ascii_lowercase();
    if name_lc.contains("unknownnotification")
        || name_lc.contains("invalidnotification")
        || name_lc.contains("notfound")
    {
        return true;
    }
    if let Some(m) = msg {
        let m_lc = m.to_ascii_lowercase();
        if m_lc.contains("unknown notification")
            || m_lc.contains("invalid notification")
            || m_lc.contains("notification not found")
            || m_lc.contains("no such notification")
        {
            return true;
        }
    }
    false
}

fn is_unknown_notification_error(e: &zbus::Error) -> bool {
    match e {
        zbus::Error::MethodError(name, msg, _) => {
            is_unknown_notification_method_error(name.as_str(), msg.as_deref())
        }
        zbus::Error::FDO(fdo) => matches!(**fdo, zbus::fdo::Error::InvalidArgs(_)),
        _ => false,
    }
}

pub struct FreedesktopNotifier {
    brand: Brand,
    conn: OnceCell<zbus::Connection>,
    caps: Arc<RwLock<Option<NotifierCapabilities>>>,
    ids: Arc<Mutex<Ids>>,
    listener: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl std::fmt::Debug for FreedesktopNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FreedesktopNotifier")
            .finish_non_exhaustive()
    }
}

impl Drop for FreedesktopNotifier {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.listener.lock()
            && let Some(task) = guard.take()
        {
            task.abort();
        }
    }
}

impl FreedesktopNotifier {
    /// Connects lazily to the session bus on first use.
    #[must_use]
    pub fn new(brand: Brand) -> Self {
        Self {
            brand,
            conn: OnceCell::new(),
            caps: Arc::new(RwLock::new(None)),
            ids: Arc::new(Mutex::new(Ids::default())),
            listener: Mutex::new(None),
        }
    }

    /// Uses an existing connection (tests, or a shared session connection).
    #[must_use]
    pub fn with_connection(brand: Brand, conn: zbus::Connection) -> Self {
        let n = Self::new(brand);
        let _ = n.conn.set(conn);
        n
    }

    async fn proxy(&self) -> Result<NotificationsProxy<'static>, PlatformError> {
        let conn = self
            .conn
            .get_or_try_init(|| async { zbus::Connection::session().await })
            .await
            .map_err(|e| dbus_err("connect session bus", &e))?
            .clone();
        NotificationsProxy::new(&conn)
            .await
            .map_err(|e| dbus_err("notifications proxy", &e))
    }

    fn ids(&self) -> std::sync::MutexGuard<'_, Ids> {
        match self.ids.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// Parses `GetCapabilities` strings.
#[must_use]
pub fn parse_capabilities(caps: &[String]) -> NotifierCapabilities {
    let has = |c: &str| caps.iter().any(|x| x == c);
    NotifierCapabilities {
        actions: has("actions"),
        persistence: has("persistence"),
        markup: has("body-markup"),
    }
}

fn plain(text: &str) -> String {
    strip_escapes_and_forbidden(text, true)
}

#[async_trait]
impl Notifier for FreedesktopNotifier {
    async fn capabilities(&self) -> NotifierCapabilities {
        if let Some(cached) = *self.caps.read().await {
            return cached;
        }
        let Ok(proxy) = self.proxy().await else {
            return NotifierCapabilities::default();
        };
        let Ok(raw_caps) = proxy.get_capabilities().await else {
            return NotifierCapabilities::default();
        };
        let parsed = parse_capabilities(&raw_caps);
        *self.caps.write().await = Some(parsed);
        parsed
    }

    async fn start(&self, events: mpsc::Sender<NotificationEvent>) -> Result<(), PlatformError> {
        let proxy = self.proxy().await?;
        let mut invoked = proxy
            .receive_action_invoked()
            .await
            .map_err(|e| dbus_err("subscribe ActionInvoked", &e))?;
        let mut closed = proxy
            .receive_notification_closed()
            .await
            .map_err(|e| dbus_err("subscribe NotificationClosed", &e))?;
        let mut owner_changed =
            if let Ok(dbus_proxy) = zbus::fdo::DBusProxy::new(proxy.inner().connection()).await {
                dbus_proxy.receive_name_owner_changed().await.ok()
            } else {
                None
            };
        let ids = Arc::clone(&self.ids);
        let caps = Arc::clone(&self.caps);
        let task = tokio::spawn(async move {
            loop {
                let event = tokio::select! {
                    signal = next_item(&mut invoked) => {
                        let Some(signal) = signal else { break };
                        let Ok(args) = signal.args() else { continue };
                        let key = ids.lock().ok().and_then(|g| g.by_id.get(&args.id).cloned());
                        key.map(|key| NotificationEvent::ActionInvoked {
                            key,
                            action_id: args.action_key.clone(),
                        })
                    }
                    signal = next_item(&mut closed) => {
                        let Some(signal) = signal else { break };
                        let Ok(args) = signal.args() else { continue };
                        let key = ids.lock().ok().and_then(|mut g| g.remove_id(args.id));
                        key.map(|key| NotificationEvent::Closed { key })
                    }
                    signal = async {
                        match owner_changed.as_mut() {
                            Some(stream) => next_item(stream).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        if let Some(sig) = signal
                            && let Ok(args) = sig.args()
                            && args.name().as_str() == "org.freedesktop.Notifications"
                        {
                            tracing::info!(
                                "notification daemon owner changed; clearing stale notification ID map and cached capabilities"
                            );
                            if let Ok(mut g) = ids.lock() {
                                g.clear();
                            }
                            *caps.write().await = None;
                            Some(NotificationEvent::ServiceReset)
                        } else {
                            None
                        }
                    }
                };
                if let Some(event) = event
                    && events.send(event).await.is_err()
                {
                    break;
                }
            }
        });
        if let Ok(mut guard) = self.listener.lock()
            && let Some(old) = guard.replace(task)
        {
            old.abort();
        }
        Ok(())
    }

    async fn show(&self, notification: Notification) -> Result<(), PlatformError> {
        let caps = self.capabilities().await;
        let proxy = self.proxy().await?;
        let body = if caps.markup {
            pango_escape(&notification.body)
        } else {
            plain(&notification.body)
        };
        let summary = plain(&notification.title);
        let mut flat: Vec<&str> = Vec::new();
        if caps.actions {
            for a in &notification.actions {
                flat.push(&a.id);
                flat.push(&a.label);
            }
        }
        let actionable = !notification.actions.is_empty();
        let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
        hints.insert(
            "urgency",
            Value::U8(if notification.urgent { 2 } else { 1 }),
        );
        hints.insert("desktop-entry", Value::from(self.brand.slug));
        hints.insert("category", Value::from("im.received"));
        if caps.persistence && (notification.urgent || actionable) {
            hints.insert("resident", Value::Bool(true));
        }
        let replaces = self
            .ids()
            .by_key
            .get(&notification.key)
            .copied()
            .unwrap_or(0);
        let icon = format!("{}-needs-you-symbolic", self.brand.slug);
        // Urgent holds wait until acted on (0); normal actionable holds request 30 s so the user
        // has time to notice and act; informational toasts use the server's default (-1).
        let expire_timeout = if notification.urgent {
            0
        } else if actionable {
            30_000
        } else {
            -1
        };
        let id = proxy
            .notify(
                self.brand.display_name,
                replaces,
                &icon,
                &summary,
                &body,
                &flat,
                hints,
                expire_timeout,
            )
            .await
            .map_err(|e| dbus_err("Notify", &e))?;
        self.ids().insert(&notification.key, id);
        Ok(())
    }

    async fn dismiss(&self, key: &str) -> Result<(), PlatformError> {
        let id = self.ids().by_key.get(key).copied();
        let Some(id) = id else { return Ok(()) };
        let proxy = self.proxy().await?;
        match proxy.close_notification(id).await {
            Ok(()) => {
                self.ids().remove_id(id);
                Ok(())
            }
            Err(e) if is_unknown_notification_error(&e) => {
                self.ids().remove_id(id);
                Ok(())
            }
            Err(e) => Err(dbus_err("CloseNotification", &e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_parsing() {
        let caps = parse_capabilities(&[
            "actions".into(),
            "persistence".into(),
            "body".into(),
            "body-markup".into(),
        ]);
        assert!(caps.actions && caps.persistence && caps.markup);
        assert_eq!(parse_capabilities(&[]), NotifierCapabilities::default());
    }

    #[test]
    fn id_map_replaces_and_forgets() {
        let mut ids = Ids::default();
        ids.insert("hold-a", 4);
        ids.insert("hold-a", 9);
        assert_eq!(ids.by_key.get("hold-a"), Some(&9));
        assert!(!ids.by_id.contains_key(&4));
        assert_eq!(ids.remove_id(9).as_deref(), Some("hold-a"));
        assert!(ids.by_key.is_empty());
        assert_eq!(ids.remove_id(77), None);

        // CM-115: reused notification ID must evict the previous key to preserve bijection.
        ids.insert("hold-old", 1);
        ids.insert("hold-new", 1);
        assert_eq!(ids.by_key.get("hold-old"), None);
        assert_eq!(ids.by_key.get("hold-new"), Some(&1));
        assert_eq!(ids.by_id.get(&1).map(String::as_str), Some("hold-new"));
    }

    #[test]
    fn unknown_notification_error_classification() {
        assert!(is_unknown_notification_method_error(
            "org.freedesktop.DBus.Error.InvalidArgs",
            Some("id not found"),
        ));
        assert!(is_unknown_notification_method_error(
            "org.freedesktop.Notifications.Error.UnknownNotification",
            None,
        ));
        assert!(is_unknown_notification_method_error(
            "org.freedesktop.DBus.Error.Failed",
            Some("Unknown notification 42"),
        ));
        // Transient D-Bus errors must keep the stored ID for retry.
        assert!(!is_unknown_notification_method_error(
            "org.freedesktop.DBus.Error.NoReply",
            Some("Did not receive a reply"),
        ));
        assert!(!is_unknown_notification_method_error(
            "org.freedesktop.DBus.Error.Failed",
            Some("temporary daemon busy"),
        ));
        assert!(is_unknown_notification_error(&zbus::Error::FDO(Box::new(
            zbus::fdo::Error::InvalidArgs("unknown id".into()),
        ))));
        assert!(!is_unknown_notification_error(&zbus::Error::FDO(Box::new(
            zbus::fdo::Error::Failed("transient".into()),
        ))));
    }

    #[test]
    fn plain_strips_ansi_and_bidi_controls() {
        assert_eq!(
            plain("Alice \u{202e}txt.exe\x1b[31m!\x1b[0m"),
            "Alice txt.exe!"
        );
    }
}
