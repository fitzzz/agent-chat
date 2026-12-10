//! `LinuxPlatform` conformance on a private, mock D-Bus session.
//!
//! A throwaway `dbus-daemon` (no service activation, so no real notification daemon or bar can
//! start) hosts a fake `org.kde.StatusNotifierWatcher` and a fake `org.freedesktop.Notifications`
//! server. The real `ksni` tray and the real `zbus 5` notifier talk to them exactly as they talk
//! to Quickshell on Omarchy.
//!
//! `ksni` always connects through `DBUS_SESSION_BUS_ADDRESS`, so the outer test re-executes this
//! binary with that variable pointing at the private bus and runs `mock_bus_session` inside it.
#![cfg(feature = "desktop")]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test helpers fail loudly"
)]

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_brand::Brand;
use agentchat_platform_api::conformance::{
    Expectations, daemon_platform_conforms, shell_platform_conforms,
};
use agentchat_platform_api::{
    Notification, NotificationAction, NotificationEvent, SandboxStrength, TrayEvent, TrayIcon,
    TrayMenuItem, TrayModel,
};
use agentchat_platform_linux::command::find_in_path;
use agentchat_platform_linux::{LinuxPlatform, SecretBackend};
use agentchat_platform_portable::PortablePaths;
use tokio::sync::mpsc;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{OwnedValue, Value};

const CHILD_ENV: &str = "AGENTCHAT_MOCK_DBUS_CHILD";

struct MockBus {
    child: Child,
    address: String,
    _dir: tempfile::TempDir,
}

impl MockBus {
    fn start() -> Option<Self> {
        let daemon = find_in_path("dbus-daemon", std::env::var_os("PATH"))?;
        let dir = tempfile::tempdir().ok()?;
        let config = dir.path().join("session.conf");
        std::fs::write(
            &config,
            format!(
                "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN\"\n \
                 \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n\
                 <busconfig><type>session</type>\
                 <listen>unix:path={}/bus</listen><auth>EXTERNAL</auth>\
                 <policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/>\
                 <allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>\n",
                dir.path().display()
            ),
        )
        .ok()?;
        let mut child = Command::new(daemon)
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--nopidfile", "--print-address=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut line = String::new();
        BufReader::new(child.stdout.take()?)
            .read_line(&mut line)
            .ok()?;
        let address = line.trim().to_string();
        (!address.is_empty()).then_some(Self {
            child,
            address,
            _dir: dir,
        })
    }
}

impl Drop for MockBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn linux_platform_conforms_on_mock_session_bus() {
    let Some(bus) = MockBus::start() else {
        // Hermetic CI images without dbus-daemon cannot host a private bus.
        eprintln!("dbus-daemon not installed; mock-session conformance not run");
        return;
    };
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["mock_bus_session", "--exact", "--ignored", "--nocapture"])
        .env("DBUS_SESSION_BUS_ADDRESS", &bus.address)
        .env(CHILD_ENV, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "mock-bus session failed:\n{stdout}\n{stderr}"
    );
}

// --- Fake StatusNotifierWatcher (what Quickshell provides on Omarchy) ---

#[derive(Clone, Default)]
struct Watcher {
    items: Arc<Mutex<Vec<String>>>,
}

#[zbus::interface(name = "org.kde.StatusNotifierWatcher")]
impl Watcher {
    fn register_status_notifier_item(&self, service: String) {
        self.items.lock().unwrap().push(service);
    }

    fn register_status_notifier_host(&self, _service: String) {}

    #[zbus(property)]
    fn is_status_notifier_host_registered(&self) -> bool {
        true
    }

    #[zbus(property)]
    fn protocol_version(&self) -> i32 {
        0
    }

    #[zbus(property)]
    fn registered_status_notifier_items(&self) -> Vec<String> {
        self.items.lock().unwrap().clone()
    }
}

// --- Fake org.freedesktop.Notifications server ---

#[derive(Clone, Debug)]
struct NotifyCall {
    replaces_id: u32,
    summary: String,
    body: String,
    actions: Vec<String>,
    urgency: Option<u8>,
}

#[derive(Clone, Default)]
struct Notifs {
    next_id: Arc<Mutex<u32>>,
    calls: Arc<Mutex<Vec<NotifyCall>>>,
    closed: Arc<Mutex<Vec<u32>>>,
    fail_next_close: Arc<Mutex<Option<zbus::fdo::Error>>>,
}

#[zbus::interface(name = "org.freedesktop.Notifications")]
impl Notifs {
    fn get_capabilities(&self) -> Vec<String> {
        [
            "actions",
            "body",
            "body-markup",
            "persistence",
            "icon-static",
        ]
        .iter()
        .map(ToString::to_string)
        .collect()
    }

    #[allow(clippy::too_many_arguments, reason = "freedesktop Notify signature")]
    fn notify(
        &self,
        _app_name: String,
        replaces_id: u32,
        _app_icon: String,
        summary: String,
        body: String,
        actions: Vec<String>,
        hints: HashMap<String, OwnedValue>,
        _expire_timeout: i32,
    ) -> u32 {
        let urgency = hints.get("urgency").and_then(|v| u8::try_from(v).ok());
        self.calls.lock().unwrap().push(NotifyCall {
            replaces_id,
            summary,
            body,
            actions,
            urgency,
        });
        if replaces_id != 0 {
            return replaces_id;
        }
        let mut next = self.next_id.lock().unwrap();
        *next += 1;
        *next
    }

    async fn close_notification(
        &self,
        id: u32,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> zbus::fdo::Result<()> {
        if let Some(err) = self.fail_next_close.lock().unwrap().take() {
            return Err(err);
        }
        self.closed.lock().unwrap().push(id);
        Self::notification_closed(&emitter, id, 3).await?;
        Ok(())
    }

    fn get_server_information(&self) -> (String, String, String, String) {
        ("mock".into(), "agent-chat".into(), "1".into(), "1.2".into())
    }

    #[zbus(signal)]
    async fn action_invoked(
        emitter: &SignalEmitter<'_>,
        id: u32,
        action_key: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn notification_closed(
        emitter: &SignalEmitter<'_>,
        id: u32,
        reason: u32,
    ) -> zbus::Result<()>;
}

async fn eventually<F: Fn() -> bool>(what: &str, f: F) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

async fn recv<T>(rx: &mut mpsc::Receiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("event within 2s")
        .expect("channel open")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "entry point re-executed inside a private D-Bus session by linux_platform_conforms_on_mock_session_bus"]
async fn mock_bus_session() {
    assert_eq!(
        std::env::var(CHILD_ENV).as_deref(),
        Ok("1"),
        "run via the outer test"
    );
    let brand = Brand::CURRENT;

    // Fake desktop services, each on its own connection like separate processes.
    let watcher = Watcher::default();
    let _watcher_conn = zbus::connection::Builder::session()
        .unwrap()
        .name("org.kde.StatusNotifierWatcher")
        .unwrap()
        .serve_at("/StatusNotifierWatcher", watcher.clone())
        .unwrap()
        .build()
        .await
        .unwrap();
    let notifs = Notifs::default();
    let notif_conn = zbus::connection::Builder::session()
        .unwrap()
        .name("org.freedesktop.Notifications")
        .unwrap()
        .serve_at("/org/freedesktop/Notifications", notifs.clone())
        .unwrap()
        .build()
        .await
        .unwrap();

    let root = tempfile::tempdir().unwrap();
    let platform = LinuxPlatform::new(&brand)
        .unwrap()
        .with_paths(PortablePaths::rooted(root.path()))
        .with_secrets(SecretBackend::File(root.path().join("secrets")));
    assert!(
        platform.caps().has_native_tray,
        "session bus must enable the tray"
    );

    // 1. Generic conformance (daemon over UDS + file secrets; shell with tray + notifications).
    let exp = Expectations {
        require_native_tray: true,
        require_notifications: true,
        require_sandbox: SandboxStrength::None,
        ipc_endpoint: root.path().join("rt/c.sock").to_string_lossy().into_owned(),
    };
    daemon_platform_conforms(&platform.daemon().unwrap(), &exp)
        .await
        .unwrap();
    let shell = platform.shell().unwrap();
    shell_platform_conforms(&shell, &exp).await.unwrap();

    // 2. Tray: registration, SNI properties, menu click, and left-click activation.
    let (tray_tx, mut tray_rx) = mpsc::channel(16);
    shell
        .tray
        .start(
            TrayModel {
                icon: TrayIcon::NeedsYou,
                tooltip: "1 request needs you".into(),
                items: vec![
                    TrayMenuItem::Header {
                        label: "1 request needs you".into(),
                    },
                    TrayMenuItem::Action {
                        id: "approve".into(),
                        label: "Answer from shared files".into(),
                        enabled: true,
                    },
                ],
            },
            tray_tx,
        )
        .await
        .unwrap();
    eventually("tray registration", || {
        watcher.items.lock().unwrap().len() >= 2
    })
    .await;
    let item = watcher.items.lock().unwrap().last().cloned().unwrap();
    let probe = zbus::Connection::session().await.unwrap();
    // No property cache: SNI announces changes with `NewIcon`/`NewStatus`, not PropertiesChanged.
    let sni: zbus::Proxy<'_> = zbus::proxy::Builder::new(&probe)
        .destination(item.clone())
        .unwrap()
        .path("/StatusNotifierItem")
        .unwrap()
        .interface("org.kde.StatusNotifierItem")
        .unwrap()
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await
        .unwrap();
    assert_eq!(
        sni.get_property::<String>("Id").await.unwrap(),
        "dev.agentchat"
    );
    assert_eq!(
        sni.get_property::<String>("Category").await.unwrap(),
        "Communications"
    );
    assert_eq!(
        sni.get_property::<String>("IconName").await.unwrap(),
        "agentchat-needs-you-symbolic"
    );
    assert_eq!(
        sni.get_property::<String>("Status").await.unwrap(),
        "NeedsAttention"
    );
    let pixmaps: Vec<(i32, i32, Vec<u8>)> = sni.get_property("IconPixmap").await.unwrap();
    assert_eq!(
        pixmaps.iter().map(|p| p.0).collect::<Vec<_>>(),
        [22, 44],
        "ARGB32 fallback pixmaps for HiDPI"
    );
    let attn_pixmaps: Vec<(i32, i32, Vec<u8>)> =
        sni.get_property("AttentionIconPixmap").await.unwrap();
    assert_eq!(
        attn_pixmaps.iter().map(|p| p.0).collect::<Vec<_>>(),
        [22, 44],
        "ARGB32 attention fallback pixmaps for NeedsAttention state"
    );
    let menu = zbus::Proxy::new(&probe, item.clone(), "/MenuBar", "com.canonical.dbusmenu")
        .await
        .unwrap();
    // ksni numbers items depth-first from 1: header = 1, action = 2.
    let _: () = menu
        .call("Event", &(2i32, "clicked", Value::from(0i32), 0u32))
        .await
        .unwrap();
    assert_eq!(
        recv(&mut tray_rx).await,
        TrayEvent::MenuAction {
            id: "approve".into()
        }
    );
    // Left-click toggles the native GTK popover: ItemIsMenu=false and Activate emits
    // `TrayEvent::Activated`; right-click still opens the fallback menu above.
    assert!(
        !sni.get_property::<bool>("ItemIsMenu").await.unwrap(),
        "tray must not advertise ItemIsMenu so left-click reaches Activate"
    );
    sni.call::<_, _, ()>("Activate", &(0i32, 0i32))
        .await
        .unwrap();
    assert_eq!(recv(&mut tray_rx).await, TrayEvent::Activated);
    shell
        .tray
        .apply(TrayModel {
            icon: TrayIcon::Paused,
            tooltip: "Paused".into(),
            items: vec![],
        })
        .await
        .unwrap();
    let mut updated = false;
    for _ in 0..100 {
        if sni.get_property::<String>("IconName").await.unwrap() == "agentchat-paused-symbolic" {
            updated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(updated, "tray icon follows the model");

    // 3. Notifications: escaping, actions, replaces_id, signal filtering, withdrawal.
    let (n_tx, mut n_rx) = mpsc::channel(16);
    shell.notifier.start(n_tx).await.unwrap();
    let caps = shell.notifier.capabilities().await;
    assert!(caps.actions && caps.persistence && caps.markup);
    let note = Notification {
        key: "hold-1".into(),
        title: "Bob Tanaka needs you".into(),
        body: "<b>run</b> `rm -rf` & push".into(),
        urgent: true,
        actions: vec![
            NotificationAction {
                id: "review".into(),
                label: "Review".into(),
            },
            NotificationAction {
                id: "decline".into(),
                label: "Decline".into(),
            },
        ],
    };
    shell.notifier.show(note.clone()).await.unwrap();
    shell.notifier.show(note).await.unwrap();
    let calls = notifs.calls.lock().unwrap().clone();
    let first = calls.iter().rev().nth(1).unwrap().clone();
    let second = calls.last().unwrap().clone();
    assert_eq!(first.body, "&lt;b&gt;run&lt;/b&gt; `rm -rf` &amp; push");
    assert_eq!(first.summary, "Bob Tanaka needs you");
    assert_eq!(first.actions, ["review", "Review", "decline", "Decline"]);
    assert_eq!(first.urgency, Some(2));
    assert_eq!(first.replaces_id, 0);
    let id = *notifs.next_id.lock().unwrap();
    assert_eq!(
        second.replaces_id, id,
        "same key replaces instead of stacking"
    );

    let iface = notif_conn
        .object_server()
        .interface::<_, Notifs>("/org/freedesktop/Notifications")
        .await
        .unwrap();
    // A foreign notification's action must never reach us.
    Notifs::action_invoked(iface.signal_emitter(), 9_999, "decline")
        .await
        .unwrap();
    Notifs::action_invoked(iface.signal_emitter(), id, "decline")
        .await
        .unwrap();
    assert_eq!(
        recv(&mut n_rx).await,
        NotificationEvent::ActionInvoked {
            key: "hold-1".into(),
            action_id: "decline".into()
        }
    );
    shell.notifier.dismiss("hold-1").await.unwrap();
    assert_eq!(notifs.closed.lock().unwrap().last(), Some(&id));
    shell.notifier.dismiss("hold-1").await.unwrap();
    assert_eq!(
        notifs.closed.lock().unwrap().len(),
        2,
        "conformance + one dismissal"
    );

    // 4. Transient D-Bus error keeps the stored notification ID so dismiss can be retried;
    //    an unknown-notification error clears the stale ID idempotently.
    shell
        .notifier
        .show(Notification {
            key: "hold-retry".into(),
            title: "Retry test".into(),
            body: "transient close failure".into(),
            urgent: false,
            actions: vec![],
        })
        .await
        .unwrap();
    let retry_id = *notifs.next_id.lock().unwrap();
    *notifs.fail_next_close.lock().unwrap() =
        Some(zbus::fdo::Error::Failed("transient bus hiccup".into()));
    assert!(
        shell.notifier.dismiss("hold-retry").await.is_err(),
        "transient D-Bus failure must be surfaced"
    );
    assert_ne!(
        notifs.closed.lock().unwrap().last(),
        Some(&retry_id),
        "failed CloseNotification must not have closed the notification"
    );
    shell.notifier.dismiss("hold-retry").await.unwrap();
    assert_eq!(
        notifs.closed.lock().unwrap().last(),
        Some(&retry_id),
        "retry must still have the stored ID and close the notification"
    );

    shell
        .notifier
        .show(Notification {
            key: "hold-gone".into(),
            title: "Gone test".into(),
            body: "already closed server-side".into(),
            urgent: false,
            actions: vec![],
        })
        .await
        .unwrap();
    *notifs.fail_next_close.lock().unwrap() = Some(zbus::fdo::Error::InvalidArgs(
        "unknown notification id".into(),
    ));
    shell.notifier.dismiss("hold-gone").await.unwrap();
    let closed_before = notifs.closed.lock().unwrap().len();
    shell.notifier.dismiss("hold-gone").await.unwrap();
    assert_eq!(
        notifs.closed.lock().unwrap().len(),
        closed_before,
        "unknown-notification error must remove the stale ID so follow-up dismiss is a no-op"
    );

    shell.tray.stop().await.unwrap();
}
