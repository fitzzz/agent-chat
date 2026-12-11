//! `agentchat dev serve-fixtures`: a stand-in daemon that replays the 17 golden
//! `contracts/fixtures/view/*.json` snapshots over real local IPC, so Round-2 UI entries (and the
//! tray) can be designed and demoed with zero daemon or server setup. Dispatched intents are
//! printed, never acted on.

use std::sync::Arc;
use std::time::Duration;

use agentchat_ipc_contract::{
    DaemonStatusResult, HelloResult, IPC_VERSION, JsonRpcError, JsonRpcNotification,
    JsonRpcRequest, JsonRpcResponse, ViewDispatchParams, ViewSubscribeParams,
};
use agentchat_platform_api::{IpcConnection, LocalIpc};
use agentchat_shell::bridge::{screen_name, screen_of};
use agentchat_shell::client::read_frame;
use agentchat_viewmodel::{Screen, VIEW_CONTRACT_VERSION, ViewSnapshot};
use serde_json::json;
use tokio::io::{AsyncWriteExt as _, BufReader};
use tokio::sync::Mutex;

macro_rules! fixture {
    ($name:literal) => {
        (
            $name,
            include_str!(concat!("../../../contracts/fixtures/view/", $name, ".json")),
        )
    };
}

/// The committed golden snapshots, embedded at build time.
pub const FIXTURES: [(&str, &str); 17] = [
    fixture!("activity-paused"),
    fixture!("activity-recent"),
    fixture!("approvals-action-request"),
    fixture!("approvals-ask-with-draft"),
    fixture!("approvals-empty"),
    fixture!("approvals-risky-action"),
    fixture!("sessions-empty"),
    fixture!("sessions-shared"),
    fixture!("setup-confirm-in-browser"),
    fixture!("setup-enter-server"),
    fixture!("setup-ready"),
    fixture!("tray-active-turn"),
    fixture!("tray-idle"),
    fixture!("tray-needs-you"),
    fixture!("tray-offline"),
    fixture!("tray-paused"),
    fixture!("tray-setting-request"),
];

/// Every fixture parsed, in name order.
///
/// # Errors
/// A committed fixture no longer matches the view contract.
pub fn load() -> Result<Vec<(&'static str, ViewSnapshot)>, String> {
    FIXTURES
        .iter()
        .map(|(name, json)| {
            serde_json::from_str(json)
                .map(|s| (*name, s))
                .map_err(|e| format!("fixture {name}: {e}"))
        })
        .collect()
}

/// Options for [`serve`].
#[derive(Clone, Debug)]
pub struct ServeOptions {
    pub endpoint: String,
    /// Rotate through matching fixtures this often (`None` = send each screen's first fixture only).
    pub interval: Option<Duration>,
    /// Stop after this many connections (tests); `None` serves forever.
    pub max_connections: Option<usize>,
}

/// Serves fixtures until `max_connections` have been handled (or forever).
///
/// # Errors
/// The endpoint cannot be bound or a fixture fails to parse.
pub async fn serve(ipc: Arc<dyn LocalIpc>, opts: ServeOptions) -> Result<(), String> {
    let fixtures = Arc::new(load()?);
    let listener = ipc.bind(&opts.endpoint).await.map_err(|e| e.to_string())?;
    eprintln!(
        "serving {} view fixtures on {} (connect with {}ENDPOINT={} and any cookie)",
        fixtures.len(),
        listener.endpoint_name(),
        agentchat_brand::Brand::CURRENT.env_prefix,
        listener.endpoint_name()
    );
    let mut handled = 0usize;
    let mut tasks = Vec::new();
    loop {
        if opts.max_connections.is_some_and(|m| handled >= m) {
            break;
        }
        let conn = listener.accept().await.map_err(|e| e.to_string())?;
        handled += 1;
        let fixtures = Arc::clone(&fixtures);
        let interval = opts.interval;
        tasks.push(tokio::spawn(async move {
            if let Err(e) = session(conn, fixtures, interval).await {
                eprintln!("fixture client disconnected: {e}");
            }
        }));
    }
    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}

fn matching(fixtures: &[(&str, ViewSnapshot)], screens: &[Screen]) -> Vec<ViewSnapshot> {
    fixtures
        .iter()
        .filter(|(_, s)| screens.contains(&screen_of(s)))
        .map(|(_, s)| s.clone())
        .collect()
}

async fn session(
    conn: IpcConnection,
    fixtures: Arc<Vec<(&'static str, ViewSnapshot)>>,
    interval: Option<Duration>,
) -> Result<(), String> {
    let (r, w) = tokio::io::split(conn.stream);
    let writer = Arc::new(Mutex::new(w));
    let mut reader = BufReader::new(r);
    let mut buf = Vec::new();
    let mut rotation: Option<tokio::task::JoinHandle<()>> = None;
    let result = loop {
        match read_frame(&mut reader, &mut buf, 1 << 20).await {
            Ok(true) => {}
            Ok(false) => break Ok(()),
            Err(e) => break Err(e.to_string()),
        }
        let Ok(req) = serde_json::from_slice::<JsonRpcRequest>(&buf) else {
            continue;
        };
        let (result, error) = match req.method.as_str() {
            "daemon.hello" => (
                serde_json::to_value(HelloResult {
                    ipc_version: IPC_VERSION,
                    view_contract: VIEW_CONTRACT_VERSION,
                    bound_endpoint: None,
                    daemon_build: None,
                })
                .ok(),
                None,
            ),
            "daemon.status" => (
                serde_json::to_value(DaemonStatusResult {
                    running: true,
                    connected: true,
                    server_url: Some("https://chat.example.com".into()),
                    active_sessions: 3,
                    pending_holds: 2,
                    paused: false,
                    daemon_version: Some(agentchat_brand::RELEASE_VERSION.to_string()),
                    boot_id: Some("boot_fixtures".to_string()),
                    connected_shims: Vec::new(),
                })
                .ok(),
                None,
            ),
            "view.subscribe" => {
                let screens = serde_json::from_value::<ViewSubscribeParams>(req.params.clone())
                    .map(|p| p.screens)
                    .unwrap_or_default();
                let selected = matching(&fixtures, &screens);
                let mut first_per_screen: Vec<ViewSnapshot> = Vec::new();
                for s in &selected {
                    if !first_per_screen
                        .iter()
                        .any(|f| screen_of(f) == screen_of(s))
                    {
                        first_per_screen.push(s.clone());
                    }
                }
                if let Some(old) = rotation.take() {
                    old.abort();
                }
                if let Some(period) = interval {
                    rotation = Some(tokio::spawn(rotate(Arc::clone(&writer), selected, period)));
                }
                (Some(json!({ "snapshots": first_per_screen })), None)
            }
            "view.dispatch" => {
                match serde_json::from_value::<ViewDispatchParams>(req.params.clone()) {
                    Ok(p) => eprintln!(
                        "view.dispatch {}",
                        serde_json::to_string(&p.intent).unwrap_or_default()
                    ),
                    Err(e) => eprintln!("view.dispatch with invalid intent: {e}"),
                }
                (Some(json!({ "accepted": true })), None)
            }
            other => (
                None,
                Some(JsonRpcError {
                    code: -32601,
                    message: format!("{other} is not available in fixture mode"),
                    data: None,
                }),
            ),
        };
        let response = JsonRpcResponse {
            jsonrpc: "2.0".into(),
            id: req.id,
            result,
            error,
        };
        if send(&writer, &response).await.is_err() {
            break Ok(());
        }
    };
    if let Some(task) = rotation {
        task.abort();
    }
    result
}

async fn send<W: tokio::io::AsyncWrite + Unpin>(
    writer: &Mutex<W>,
    value: &impl serde::Serialize,
) -> Result<(), String> {
    let mut line = serde_json::to_string(value).map_err(|e| e.to_string())?;
    line.push('\n');
    let mut w = writer.lock().await;
    w.write_all(line.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    w.flush().await.map_err(|e| e.to_string())
}

async fn rotate<W: tokio::io::AsyncWrite + Unpin>(
    writer: Arc<Mutex<W>>,
    snapshots: Vec<ViewSnapshot>,
    period: Duration,
) {
    if snapshots.is_empty() {
        return;
    }
    let mut ticker = tokio::time::interval(period);
    ticker.tick().await;
    for (i, snapshot) in snapshots.iter().cycle().enumerate() {
        ticker.tick().await;
        // Fresh revisions so views treat every replay as new state.
        let mut s = snapshot.clone();
        s.rev = s.rev.saturating_add(1_000 + u64::try_from(i).unwrap_or(0));
        let note = JsonRpcNotification {
            jsonrpc: "2.0".into(),
            method: "view.snapshot".into(),
            params: json!({ "snapshot": s }),
        };
        if send(&writer, &note).await.is_err() {
            return;
        }
    }
}

/// Human-readable fixture index for `agentchat dev fixtures`.
#[must_use]
pub fn index() -> Vec<String> {
    load()
        .unwrap_or_default()
        .iter()
        .map(|(name, s)| format!("{name:28} {}", screen_name(screen_of(s))))
        .collect()
}

#[cfg(test)]
mod tests {
    use agentchat_ipc_contract::ClientKind;
    use agentchat_platform_portable::PortableIpc;
    use agentchat_shell::client::DaemonClient;

    use super::*;

    #[test]
    fn all_seventeen_fixtures_parse() {
        let all = load().unwrap();
        assert_eq!(all.len(), 17);
        assert_eq!(index().len(), 17);
    }

    #[tokio::test]
    async fn serves_fixtures_over_real_local_ipc() {
        let dir = std::env::temp_dir().join(format!("agentchat-fixtures-{}", std::process::id()));
        let endpoint = dir.join("f.sock").to_string_lossy().into_owned();
        let server = tokio::spawn(serve(
            Arc::new(PortableIpc),
            ServeOptions {
                endpoint: endpoint.clone(),
                interval: Some(Duration::from_millis(10)),
                max_connections: Some(1),
            },
        ));
        let mut client = None;
        for _ in 0..100 {
            if let Ok(c) = DaemonClient::connect(&PortableIpc, &endpoint).await {
                client = Some(c);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut client = client.expect("fixture server listening");
        client.hello(ClientKind::View, "any".into()).await.unwrap();
        let raw_initial: serde_json::Value = client
            .request(
                "view.subscribe",
                &ViewSubscribeParams {
                    screens: vec![Screen::Tray, Screen::Approvals],
                },
            )
            .await
            .unwrap();
        assert!(
            raw_initial
                .get("snapshots")
                .is_some_and(serde_json::Value::is_array),
            "fixture server must match daemon view.subscribe envelope: {raw_initial}"
        );
        let initial = agentchat_shell::client::decode_subscribe_snapshots(raw_initial);
        assert_eq!(initial.len(), 2, "first fixture of each subscribed screen");
        let mut screens = std::collections::BTreeSet::new();
        for _ in 0..8 {
            let note = tokio::time::timeout(Duration::from_secs(2), client.next_notification())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(note.method, "view.snapshot");
            let s: agentchat_ipc_contract::ViewSnapshotNotification =
                serde_json::from_value(note.params).unwrap();
            screens.insert(screen_name(screen_of(&s.snapshot)));
        }
        assert_eq!(
            screens.into_iter().collect::<Vec<_>>(),
            ["approvals", "tray"]
        );
        let accepted: serde_json::Value = client
            .request(
                "view.dispatch",
                &ViewDispatchParams {
                    intent: agentchat_viewmodel::ViewIntent::SetPaused { paused: true },
                },
            )
            .await
            .unwrap();
        assert_eq!(accepted["accepted"], true);
        let refused = client
            .request::<_, serde_json::Value>("approval.decide", &serde_json::json!({}))
            .await;
        assert!(refused.is_err());
        drop(client);
        server.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
