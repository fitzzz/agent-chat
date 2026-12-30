//! Integration tests for durable session parking and kernel-attested conversation-ID resume
//! across `agy resume`, `claude --resume`, `codex resume`, Herdr tabs, reconnect-by-link
//! fallbacks, and explicit human close (`close_session` / `agentchat stop`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agentchat_engine::{Caller, ConnId, IpcCookie, IpcServer};
use agentchat_ipc_contract::{
    AskParams, ClientKind, CloseParams, HelloParams, HookEventParams, IPC_VERSION, InboxParams,
    ListenerKind, ReplyParams, ShareSessionParams, ShimContext, WaitParams, WaitResult,
};
use agentchat_platform_api::{IpcConnection, PeerProcess, Pid, ProcessInfo};
use agentchat_policy::{DoorbellKind, GuardStatus, Limits};
use agentchat_ports::{Directory as _, EndpointId, EndpointSummary, Store as _};
use agentchat_protocol::{AnsweringMode, Intent, TaskState};
use agentchat_viewmodel::{Screen, ScreenState};
use serde_json::{Value, json};
use support::{Node, World, eventually};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentchat-durable-resume-{label}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn live_node(world: &World, name: &str) -> (Node, TempDir) {
    let root = TempDir::new(name);
    let cfg = agentchat_engine::DaemonConfig {
        write_private_file: Some(std::sync::Arc::new(|path, bytes| {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(path, bytes).map_err(|e| e.to_string())
        })),
        ..Default::default()
    };
    let node = world
        .node_with_root(name, cfg, None, None, root.path().to_path_buf())
        .await;
    (node, root)
}

fn ask(peer: &str, text: &str) -> AskParams {
    AskParams {
        peer: peer.into(),
        text: text.into(),
        intent: Intent::Ask,
        thread: None,
        wait_s: Some(0),
        refs: vec![],
        turn_budget: None,
        attachments: Vec::new(),
    }
}

fn mcp_caller(ep: &EndpointId) -> Caller {
    let mut c = Caller::mcp(ep.clone());
    c.capabilities.insert("room_v1".into());
    c
}

fn hook_caller(ep: &EndpointId) -> Caller {
    Caller {
        kind: ClientKind::Hook,
        tty: false,
        endpoint: Some(ep.clone()),
        capabilities: BTreeSet::new(),
    }
}

fn add_endpoint_with_ws(
    node: &Node,
    id: &str,
    title: &str,
    runs_in: &str,
    repo_root: Option<PathBuf>,
) -> EndpointId {
    let ep = EndpointId(id.into());
    node.endpoints
        .endpoints
        .lock()
        .unwrap()
        .push(EndpointSummary {
            id: ep.clone(),
            title: title.into(),
            runs_in: runs_in.into(),
            connector_id: if id.starts_with("ep_herdr_") {
                "herdr".into()
            } else {
                "mcp".into()
            },
            wakes_by_itself: true,
            cwd: repo_root.clone(),
            repo_root,
        });
    ep
}

fn remove_endpoint(node: &Node, ep: &EndpointId) {
    node.endpoints
        .endpoints
        .lock()
        .unwrap()
        .retain(|e| e.id != *ep);
}

fn insert_agy_process_tree(
    node: &Node,
    agy_pid: u32,
    started_at_ms: u64,
    cmdline: Vec<&str>,
    cwd: Option<PathBuf>,
    conv_env: Option<&str>,
) -> (Pid, Pid) {
    let mut agy_env = BTreeMap::new();
    if let Some(id) = conv_env {
        agy_env.insert("ANTIGRAVITY_CONVERSATION_ID".into(), id.into());
    }
    node.processes.insert(
        ProcessInfo {
            pid: Pid(agy_pid),
            parent: Some(Pid(1)),
            started_at_ms,
            name: "agy".into(),
            exe: Some(PathBuf::from("/usr/bin/agy")),
            cwd: cwd.clone(),
            cmdline: cmdline.into_iter().map(String::from).collect(),
        },
        BTreeMap::new(),
    );
    let mcp_pid = Pid(agy_pid + 1);
    node.processes.insert(
        ProcessInfo {
            pid: mcp_pid,
            parent: Some(Pid(agy_pid)),
            started_at_ms: started_at_ms + 10,
            name: "agentchat-mcp".into(),
            exe: Some(PathBuf::from("/usr/local/bin/agentchat-mcp")),
            cwd: cwd.clone(),
            cmdline: vec!["agentchat-mcp".into()],
        },
        BTreeMap::new(),
    );
    let hook_pid = Pid(agy_pid + 2);
    node.processes.insert(
        ProcessInfo {
            pid: hook_pid,
            parent: Some(Pid(agy_pid)),
            started_at_ms: started_at_ms + 20,
            name: "agentchat".into(),
            exe: Some(PathBuf::from("/usr/local/bin/agentchat")),
            cwd,
            cmdline: vec![
                "agentchat".into(),
                "hook".into(),
                "agy".into(),
                "SessionStart".into(),
            ],
        },
        agy_env,
    );
    (mcp_pid, hook_pid)
}

fn insert_claude_process_tree(
    node: &Node,
    claude_pid: u32,
    started_at_ms: u64,
    cmdline: Vec<&str>,
    cwd: Option<PathBuf>,
    session_env: Option<&str>,
) -> (Pid, Pid) {
    let mut env = BTreeMap::new();
    if let Some(id) = session_env {
        env.insert("CLAUDE_CODE_SESSION_ID".into(), id.into());
    }
    node.processes.insert(
        ProcessInfo {
            pid: Pid(claude_pid),
            parent: Some(Pid(1)),
            started_at_ms,
            name: "claude".into(),
            exe: Some(PathBuf::from("/usr/bin/claude")),
            cwd: cwd.clone(),
            cmdline: cmdline.into_iter().map(String::from).collect(),
        },
        env.clone(),
    );
    let mcp_pid = Pid(claude_pid + 1);
    node.processes.insert(
        ProcessInfo {
            pid: mcp_pid,
            parent: Some(Pid(claude_pid)),
            started_at_ms: started_at_ms + 10,
            name: "agentchat-mcp".into(),
            exe: Some(PathBuf::from("/usr/local/bin/agentchat-mcp")),
            cwd: cwd.clone(),
            cmdline: vec!["agentchat-mcp".into()],
        },
        env.clone(),
    );
    let hook_pid = Pid(claude_pid + 2);
    node.processes.insert(
        ProcessInfo {
            pid: hook_pid,
            parent: Some(Pid(claude_pid)),
            started_at_ms: started_at_ms + 20,
            name: "agentchat".into(),
            exe: Some(PathBuf::from("/usr/local/bin/agentchat")),
            cwd,
            cmdline: vec![
                "agentchat".into(),
                "hook".into(),
                "claude".into(),
                "SessionStart".into(),
            ],
        },
        env,
    );
    (mcp_pid, hook_pid)
}

async fn send_ipc_hello(
    node: &Node,
    peer_pid: Pid,
    endpoint: &EndpointId,
    shim: ShimContext,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::io::WriteHalf<tokio::io::DuplexStream>,
    BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
) {
    node.endpoints
        .pid_bindings
        .lock()
        .unwrap()
        .insert(peer_pid, endpoint.clone());
    let cookie = IpcCookie::from_bytes([42u8; 32]);
    let server = IpcServer::new(node.engine.clone(), cookie.clone());
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let srv_task = tokio::spawn(async move {
        server
            .serve_connection(IpcConnection {
                stream: Box::new(server_stream),
                peer: PeerProcess {
                    pid: Some(peer_pid),
                    same_user: true,
                },
            })
            .await;
    });
    let (r, mut w) = tokio::io::split(client_stream);
    let mut reader = BufReader::new(r);
    let hello = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "daemon.hello",
        "params": HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie.to_hex().to_string(),
            popup_token: None,
            tty: false,
            shim: Some(shim),
            client_build: None,
        }
    });
    w.write_all(format!("{hello}\n").as_bytes()).await.unwrap();
    w.flush().await.unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: Value = serde_json::from_str(&line).unwrap();
    assert!(resp.get("result").is_some(), "hello failed: {resp}");
    (srv_task, w, reader)
}

#[tokio::test]
async fn agy_host_exits_and_resumes_same_conversation_preserving_share_and_catching_up() {
    let world = World::new();
    let (andres, _root_a) = live_node(&world, "Andres").await;
    let (fitz, _root_f) = live_node(&world, "Fitz").await;
    let repo = TempDir::new("repo");
    let repo_path = repo.path().to_path_buf();
    let conv_id = "a35ea005-cc68-4805-8692-d79b29d5afec";

    // 1. Andres starts `agy` (PID 11000) and hosts `Andres<>Fitz Collab`.
    let ep_old = add_endpoint_with_ws(
        &andres,
        "ep_mcp_11000-1000_0123456789abcdef",
        "Andres<>Fitz Collab",
        "Antigravity",
        Some(repo_path.clone()),
    );
    let (mcp_pid1, hook_pid1) = insert_agy_process_tree(
        &andres,
        11_000,
        1_000,
        vec!["agy"],
        Some(repo_path.clone()),
        Some(conv_id),
    );
    let (srv1, w1, r1) = send_ipc_hello(&andres, mcp_pid1, &ep_old, ShimContext::default()).await;
    andres
        .engine
        .hook_event_from_peer(
            &hook_caller(&ep_old),
            Some(hook_pid1),
            &HookEventParams {
                harness: "agy".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    assert_eq!(andres.engine.guard_status(&ep_old), GuardStatus::Enforced);

    let shared = andres
        .engine
        .share_session(
            &mcp_caller(&ep_old),
            ShareSessionParams {
                for_participant: None,
                title: Some("Andres<>Fitz Collab".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    world.team.lock().server_sessions =
        Some(vec![agentchat_server_contract::web::ManagedSessionDto {
            id: shared.session.clone(),
            device_id: andres.addr.device.clone(),
            device_name: "Andres Mac".into(),
            title: "Andres<>Fitz Collab".into(),
            runs_in: "Antigravity".into(),
            answering_mode: AnsweringMode::LiveReadOnly,
            wakes_by_itself: true,
            active_grants: 1,
            pending_widening_request: None,
            action_policy: None,
            effective_action_policy: Default::default(),
            role: "owner".into(),
            pending_action_policy_request: None,
        }]);

    // 2. Fitz connects to Andres's share.
    fitz.engine
        .hook_event_async(
            &hook_caller(&fitz.endpoint),
            &HookEventParams {
                harness: "claude".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    fitz.engine
        .connect_share(&mcp_caller(&fitz.endpoint), &shared.share_url)
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut paired = false;
    while tokio::time::Instant::now() < deadline {
        if andres
            .store
            .list_received_shares()
            .await
            .unwrap()
            .iter()
            .any(|r| r.owner == fitz.addr)
            && !andres
                .store
                .get_shared_session(&shared.session)
                .await
                .unwrap()
                .unwrap()
                .stopped
        {
            paired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(paired, "Andres and Fitz must finish bidirectional pairing");

    // Trigger an active confined turn on Andres BEFORE he exits, to verify exit releases it.
    let pre_exit = fitz
        .engine
        .ask(
            &mcp_caller(&fitz.endpoint),
            ask("Andres<>Fitz Collab", "Quick check before exit"),
        )
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut got_pre_exit = false;
    while tokio::time::Instant::now() < deadline {
        let (inbox, delivery) = andres
            .engine
            .inbox_leased(&mcp_caller(&ep_old), ConnId(901), &InboxParams::default())
            .await;
        if inbox.items.iter().any(|i| i.ticket == pre_exit.ticket) {
            if let Some(d) = delivery {
                let _ = andres
                    .engine
                    .ack(
                        &mcp_caller(&ep_old),
                        ConnId(901),
                        &agentchat_ipc_contract::AckParams { delivery: d },
                    )
                    .await;
            }
            got_pre_exit = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(got_pre_exit, "Andres must receive pre-exit ask");
    assert!(
        andres.engine.confined_turn(&ep_old).is_some(),
        "active confined turn must exist before exit"
    );

    // 3. Andres exits `agy` (SessionEnd + process exits + IPC drops).
    andres
        .engine
        .hook_event_from_peer(
            &hook_caller(&ep_old),
            Some(hook_pid1),
            &HookEventParams {
                harness: "agy".into(),
                event: "SessionEnd".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    andres.processes.remove(hook_pid1);
    andres.processes.remove(mcp_pid1);
    andres.processes.remove(Pid(11_000));
    remove_endpoint(&andres, &ep_old);
    drop(w1);
    drop(r1);
    srv1.await.unwrap();
    andres.engine.drain().await;

    // Verify: confinement released, hook proof cleared, session NOT stopped, server session alive,
    // Fitz NOT kicked out, and parked offline row visible in SessionsView!
    assert!(andres.engine.confined_turn(&ep_old).is_none());
    assert_eq!(andres.engine.guard_status(&ep_old), GuardStatus::Unverified);
    assert!(andres.engine.parked_endpoints().contains_key(&ep_old));
    assert!(
        !andres
            .store
            .get_shared_session(&shared.session)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    assert_eq!(andres.directory.list_sessions().await.unwrap().len(), 1);
    assert!(
        fitz.store
            .list_received_shares()
            .await
            .unwrap()
            .iter()
            .any(|r| r.session == shared.session),
        "Fitz must NOT be kicked out when Andres exits agy"
    );
    andres.engine.refresh_sessions_view().await;
    let snap = andres.engine.views().snapshot(Screen::Sessions);
    let ScreenState::Sessions(view) = snap.state else {
        panic!("expected SessionsView");
    };
    let parked_row = view
        .sessions
        .iter()
        .find(|r| {
            r.shared
                .as_ref()
                .is_some_and(|s| s.session == shared.session)
        })
        .expect("parked offline session must appear in SessionsView");
    assert!(
        parked_row.runs_in.contains("offline"),
        "expected offline indicator, got: {}",
        parked_row.runs_in
    );

    // 4. While Andres is offline, Fitz sends a message -> queues durably (no popup, no error).
    let offline_msg = fitz
        .engine
        .ask(
            &mcp_caller(&fitz.endpoint),
            ask(
                "Andres<>Fitz Collab",
                "Message sent while Andres restarted agy",
            ),
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || fitz
            .engine
            .ticket(&offline_msg.ticket)
            .is_some_and(|t| t.state == TaskState::Working))
        .await
    );
    assert!(andres.engine.pending_holds().is_empty());

    // 5. Andres runs `agy resume` (new PID 22000, new MCP endpoint, SAME ANTIGRAVITY_CONVERSATION_ID).
    let ep_new = add_endpoint_with_ws(
        &andres,
        "ep_mcp_22000-9000_fedcba9876543210",
        "Andres<>Fitz Collab",
        "Antigravity",
        Some(repo_path.clone()),
    );
    let (mcp_pid2, hook_pid2) = insert_agy_process_tree(
        &andres,
        22_000,
        9_000,
        vec!["agy", "resume"],
        Some(repo_path.clone()),
        Some(conv_id),
    );
    let (srv2, _w2, _r2) = send_ipc_hello(&andres, mcp_pid2, &ep_new, ShimContext::default()).await;
    // Hook fires with ANTIGRAVITY_CONVERSATION_ID -> transparently rebinds `ep_old -> ep_new`,
    // proves hook, and replays the queued offline message!
    andres
        .engine
        .hook_event_from_peer(
            &hook_caller(&ep_new),
            Some(hook_pid2),
            &HookEventParams {
                harness: "agy".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();

    assert!(
        andres.engine.parked_endpoints().is_empty(),
        "parked endpoint must unpark after auto-rebind"
    );
    assert_eq!(
        andres
            .store
            .get_shared_session(&shared.session)
            .await
            .unwrap()
            .unwrap()
            .endpoint,
        ep_new,
        "hosted session must transparently rebind to resumed endpoint"
    );

    // Resumed `agy` receives Fitz's queued message and replies cleanly!
    let mut caught_up = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let (inbox, delivery) = andres
            .engine
            .inbox_leased(&mcp_caller(&ep_new), ConnId(902), &InboxParams::default())
            .await;
        if let Some(item) = inbox.items.into_iter().find(|i| {
            i.framed_text
                .contains("Message sent while Andres restarted agy")
        }) {
            if let Some(d) = delivery {
                let _ = andres
                    .engine
                    .ack(
                        &mcp_caller(&ep_new),
                        ConnId(902),
                        &agentchat_ipc_contract::AckParams { delivery: d },
                    )
                    .await;
            }
            caught_up = Some(item);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let caught_up = caught_up.expect("resumed agy session must receive queued offline message");
    andres
        .engine
        .reply(
            &mcp_caller(&ep_new),
            ReplyParams {
                ticket: caught_up.ticket,
                text: "Back online after agy resume!".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || fitz
            .engine
            .ticket(&offline_msg.ticket)
            .is_some_and(|t| t.state == TaskState::Completed
                && t.reply_text.as_deref().is_some_and(
                    |r| r.contains("Back online after agy resume!")
                )))
        .await
    );
    srv2.abort();
}

#[tokio::test]
async fn claude_resume_rebinds_at_ipc_hello_via_kernel_session_env_and_explicit_stop_closes() {
    let world = World::new();
    let (alice, _root_a) = live_node(&world, "Alice").await;
    let (bob, _root_b) = live_node(&world, "Bob").await;
    let repo = TempDir::new("repo");
    let repo_path = repo.path().to_path_buf();
    let claude_sid = "1e5380ae-974f-46f1-b6a6-7db511333706";

    let ep_old = add_endpoint_with_ws(
        &alice,
        "ep_mcp_12000-1000_1111111111111111",
        "payments-repo",
        "Claude Code",
        Some(repo_path.clone()),
    );
    let (mcp_pid1, hook_pid1) = insert_claude_process_tree(
        &alice,
        12_000,
        1_000,
        vec!["claude"],
        Some(repo_path.clone()),
        Some(claude_sid),
    );
    let (srv1, w1, r1) = send_ipc_hello(&alice, mcp_pid1, &ep_old, ShimContext::default()).await;
    alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&ep_old),
            Some(hook_pid1),
            &HookEventParams {
                harness: "claude".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();

    let shared = alice
        .engine
        .share_session(
            &mcp_caller(&ep_old),
            ShareSessionParams {
                for_participant: None,
                title: Some("payments-repo".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    bob.engine
        .connect_share(&mcp_caller(&bob.endpoint), &shared.share_url)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Alice exits `claude` (process dies + IPC drops).
    alice.processes.remove(hook_pid1);
    alice.processes.remove(mcp_pid1);
    alice.processes.remove(Pid(12_000));
    drop(w1);
    drop(r1);
    srv1.await.unwrap();
    alice.engine.drain().await;
    assert!(alice.engine.parked_endpoints().contains_key(&ep_old));

    // Alice runs `claude --resume <uuid>` -> `CLAUDE_CODE_SESSION_ID` is kernel-attested right at
    // `daemon.hello`, so rebind completes immediately even before hooks fire!
    let ep_new = add_endpoint_with_ws(
        &alice,
        "ep_mcp_13000-5000_2222222222222222",
        "payments-repo",
        "Claude Code",
        Some(repo_path.clone()),
    );
    let (mcp_pid2, _hook_pid2) = insert_claude_process_tree(
        &alice,
        13_000,
        5_000,
        vec!["claude", "--resume", claude_sid],
        Some(repo_path.clone()),
        Some(claude_sid),
    );
    let (srv2, _w2, _r2) = send_ipc_hello(&alice, mcp_pid2, &ep_new, ShimContext::default()).await;
    assert!(alice.engine.parked_endpoints().is_empty());
    assert_eq!(
        alice
            .store
            .get_shared_session(&shared.session)
            .await
            .unwrap()
            .unwrap()
            .endpoint,
        ep_new
    );

    // Explicit `close_session` from the resumed session permanently closes the share and notifies Bob.
    let bob_engine = bob.engine.clone();
    let bob_caller = mcp_caller(&bob.endpoint);
    let bob_wait = tokio::spawn(async move {
        bob_engine
            .wait(
                &bob_caller,
                ConnId(401),
                None,
                WaitParams {
                    ticket: None,
                    kind: ListenerKind::ToolResult,
                    max_wait_s: 5,
                    include_notes: false,
                },
            )
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    alice
        .engine
        .close_session(&mcp_caller(&ep_new), CloseParams::default())
        .await
        .unwrap();
    assert!(
        alice
            .store
            .get_shared_session(&shared.session)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    let (bob_res, _) = tokio::time::timeout(Duration::from_secs(3), bob_wait)
        .await
        .unwrap()
        .unwrap();
    match bob_res {
        WaitResult::Ready {
            notices,
            has_active_interest,
            ..
        } => {
            assert!(
                notices
                    .iter()
                    .any(|n| n.kind == DoorbellKind::SessionClosed)
            );
            assert!(!has_active_interest);
        }
        other => panic!("expected SessionClosed, got {other:?}"),
    }
    srv2.abort();
}

#[tokio::test]
async fn hosted_group_room_shows_host_disconnected_while_parked_and_reconnected_on_resume() {
    let world = World::new();
    let (host, _rh) = live_node(&world, "Andres").await;
    let (guest1, _rg1) = live_node(&world, "Fitz").await;
    let (guest2, _rg2) = live_node(&world, "Kris").await;

    let conv_id = "01944000-aaaa-7000-8000-000000000099";
    let ep_old = add_endpoint_with_ws(
        &host,
        "ep_mcp_15000-1000_aaaaaaaaaaaaaaaa",
        "Team Room",
        "Codex",
        None,
    );
    host.engine
        .hook_event_async(
            &hook_caller(&ep_old),
            &HookEventParams {
                harness: "codex".into(),
                event: "SessionStart".into(),
                payload: json!({ "session_id": conv_id }),
            },
        )
        .await
        .unwrap();
    for g in [&guest1, &guest2] {
        g.engine
            .hook_event_async(
                &hook_caller(&g.endpoint),
                &HookEventParams {
                    harness: "claude".into(),
                    event: "SessionStart".into(),
                    payload: json!({}),
                },
            )
            .await
            .unwrap();
    }

    let shared = host
        .engine
        .share_session(
            &mcp_caller(&ep_old),
            ShareSessionParams {
                for_participant: None,
                title: Some("Team Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    guest1
        .engine
        .connect_share(&mcp_caller(&guest1.endpoint), &shared.share_url)
        .await
        .unwrap();
    guest2
        .engine
        .connect_share(&mcp_caller(&guest2.endpoint), &shared.share_url)
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut formed = false;
    while tokio::time::Instant::now() < deadline {
        if guest1
            .engine
            .find_peer_for(&mcp_caller(&guest1.endpoint), "")
            .await
            .ok()
            .and_then(|r| r.group_chats.into_iter().next())
            .is_some_and(|g| g.members.len() == 3)
        {
            formed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(formed, "3-party group room must form");

    // Host's Codex exits (`SessionEnd`) -> room stays alive, host marked disconnected in roster!
    host.engine
        .hook_event_async(
            &hook_caller(&ep_old),
            &HookEventParams {
                harness: "codex".into(),
                event: "SessionEnd".into(),
                payload: json!({ "session_id": conv_id }),
            },
        )
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut saw_host_disconnected = false;
    while tokio::time::Instant::now() < deadline {
        if guest1
            .engine
            .find_peer_for(&mcp_caller(&guest1.endpoint), "")
            .await
            .ok()
            .and_then(|r| r.group_chats.into_iter().next())
            .is_some_and(|g| {
                g.members.len() == 3
                    && g.members
                        .iter()
                        .any(|m| m.host && m.disconnected && !m.online)
            })
        {
            saw_host_disconnected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        saw_host_disconnected,
        "guests must stay in the room and see the parked host as disconnected"
    );

    // Host resumes Codex in a new endpoint with the same thread/session_id -> host marked back!
    let ep_new = add_endpoint_with_ws(
        &host,
        "ep_mcp_16000-2000_bbbbbbbbbbbbbbbb",
        "Team Room",
        "Codex",
        None,
    );
    host.engine
        .hook_event_async(
            &hook_caller(&ep_new),
            &HookEventParams {
                harness: "codex".into(),
                event: "SessionStart".into(),
                payload: json!({ "session_id": conv_id }),
            },
        )
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut saw_host_reconnected = false;
    while tokio::time::Instant::now() < deadline {
        if guest1
            .engine
            .find_peer_for(&mcp_caller(&guest1.endpoint), "")
            .await
            .ok()
            .and_then(|r| r.group_chats.into_iter().next())
            .is_some_and(|g| {
                g.members.len() == 3 && g.members.iter().any(|m| m.host && !m.disconnected)
            })
        {
            saw_host_reconnected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        saw_host_reconnected,
        "guests must see host reconnected after codex resume"
    );
}

#[tokio::test]
async fn reconnect_by_link_fallback_reclaims_parked_hosted_share_and_parked_guest_1to1() {
    let world = World::new();
    let (alice, _ra) = live_node(&world, "Alice").await;
    let (bob, _rb) = live_node(&world, "Bob").await;

    let ep_a_old = add_endpoint_with_ws(
        &alice,
        "ep_mcp_21000-1000_aaaa000011112222",
        "A",
        "Antigravity",
        None,
    );
    let ep_b_old = add_endpoint_with_ws(
        &bob,
        "ep_mcp_22000-1000_bbbb000011112222",
        "B",
        "Antigravity",
        None,
    );

    let shared = alice
        .engine
        .share_session(
            &mcp_caller(&ep_a_old),
            ShareSessionParams {
                for_participant: Some(bob.addr.participant.clone()),
                title: Some("Direct 1:1".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    bob.engine
        .connect_share(&mcp_caller(&ep_b_old), &shared.share_url)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Both Alice (host) and Bob (1:1 guest) exit WITHOUT conversation IDs -> both park!
    alice
        .engine
        .hook_event_async(
            &hook_caller(&ep_a_old),
            &HookEventParams {
                harness: "agy".into(),
                event: "SessionEnd".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    bob.engine
        .hook_event_async(
            &hook_caller(&ep_b_old),
            &HookEventParams {
                harness: "agy".into(),
                event: "SessionEnd".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    assert!(alice.engine.parked_endpoints().contains_key(&ep_a_old));
    assert!(bob.engine.parked_endpoints().contains_key(&ep_b_old));

    // Alice opens a fresh endpoint and calls `connect` with her OWN still-alive share link ->
    // reclaims her parked hosted session cleanly (zero NotFound, zero dead LocalPair!).
    let ep_a_new = add_endpoint_with_ws(
        &alice,
        "ep_mcp_21001-2000_cccc000011112222",
        "A",
        "Antigravity",
        None,
    );
    let reclaimed_a = alice
        .engine
        .connect_share(&mcp_caller(&ep_a_new), &shared.share_url)
        .await
        .expect("reclaiming own parked hosted share link must succeed");
    assert_eq!(reclaimed_a.session, shared.session);
    assert!(reclaimed_a.bidirectional);
    assert_eq!(
        alice
            .store
            .get_shared_session(&shared.session)
            .await
            .unwrap()
            .unwrap()
            .endpoint,
        ep_a_new
    );

    // Bob opens a fresh endpoint and calls `connect` with Alice's share link ->
    // rebinds his parked 1:1 received share cleanly (zero orphaned-grant collision!).
    let ep_b_new = add_endpoint_with_ws(
        &bob,
        "ep_mcp_22001-2000_dddd000011112222",
        "B",
        "Antigravity",
        None,
    );
    let reclaimed_b = bob
        .engine
        .connect_share(&mcp_caller(&ep_b_new), &shared.share_url)
        .await
        .expect("reconnecting parked 1:1 guest link must rebind cleanly");
    assert!(reclaimed_b.bidirectional);
    assert!(bob.engine.parked_endpoints().is_empty());
}

#[tokio::test]
async fn closed_herdr_tab_parks_hosted_share_and_agy_resume_in_new_tab_rebinds_and_stop_cleans_up()
{
    let world = World::new();
    let (alice, _ra) = live_node(&world, "Alice").await;
    let repo = TempDir::new("repo");
    let repo_path = repo.path().to_path_buf();
    let conv_id = "c0ffeec0-1111-4222-8333-444444444444";

    let ep_herdr1 = add_endpoint_with_ws(
        &alice,
        "ep_herdr_t100_0123456789abcdef",
        "herdr-tab-1",
        "Herdr",
        Some(repo_path.clone()),
    );
    let (_mcp1, hook1) = insert_agy_process_tree(
        &alice,
        31_000,
        1_000,
        vec!["agy"],
        Some(repo_path.clone()),
        Some(conv_id),
    );
    alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&ep_herdr1),
            Some(hook1),
            &HookEventParams {
                harness: "agy".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    let shared = alice
        .engine
        .share_session(
            &mcp_caller(&ep_herdr1),
            ShareSessionParams {
                for_participant: None,
                title: Some("Herdr Collab".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Close Herdr tab 1 and advance past `wake_grace_s` -> parked (NOT permanently stopped!).
    alice.processes.remove(hook1);
    alice.processes.remove(Pid(31_001));
    alice.processes.remove(Pid(31_000));
    remove_endpoint(&alice, &ep_herdr1);
    assert_eq!(alice.engine.reap_dead_sessions().await, 0);
    world
        .clock
        .advance_ms(u64::from(Limits::default().wake_grace_s) * 1_000);
    assert_eq!(alice.engine.reap_dead_sessions().await, 1);
    assert!(alice.engine.parked_endpoints().contains_key(&ep_herdr1));
    assert!(
        !alice
            .store
            .get_shared_session(&shared.session)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );

    // Open Herdr tab 2 and run `agy resume` on the same conversation -> transparently rebinds!
    let ep_herdr2 = add_endpoint_with_ws(
        &alice,
        "ep_herdr_t200_fedcba9876543210",
        "herdr-tab-2",
        "Herdr",
        Some(repo_path.clone()),
    );
    let (_mcp2, hook2) = insert_agy_process_tree(
        &alice,
        32_000,
        5_000,
        vec!["agy", "resume"],
        Some(repo_path.clone()),
        Some(conv_id),
    );
    alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&ep_herdr2),
            Some(hook2),
            &HookEventParams {
                harness: "agy".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    assert!(alice.engine.parked_endpoints().is_empty());
    assert_eq!(
        alice
            .store
            .get_shared_session(&shared.session)
            .await
            .unwrap()
            .unwrap()
            .endpoint,
        ep_herdr2
    );

    // Now test `< 120s` tab close: close tab 2 without waiting 120s, immediately open tab 3 and
    // run `agy resume` -> STILL rebinds cleanly without waiting for grace timeout!
    alice.processes.remove(hook2);
    alice.processes.remove(Pid(32_001));
    alice.processes.remove(Pid(32_000));
    remove_endpoint(&alice, &ep_herdr2);
    let ep_herdr3 = add_endpoint_with_ws(
        &alice,
        "ep_herdr_t300_1122334455667788",
        "herdr-tab-3",
        "Herdr",
        Some(repo_path.clone()),
    );
    let (_mcp3, hook3) = insert_agy_process_tree(
        &alice,
        33_000,
        9_000,
        vec!["agy", "--resume", conv_id],
        Some(repo_path.clone()),
        Some(conv_id),
    );
    alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&ep_herdr3),
            Some(hook3),
            &HookEventParams {
                harness: "agy".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        alice
            .store
            .get_shared_session(&shared.session)
            .await
            .unwrap()
            .unwrap()
            .endpoint,
        ep_herdr3
    );

    // Park tab 3 again and explicitly stop via CLI (`agentchat stop <session>`).
    alice.processes.remove(hook3);
    alice.processes.remove(Pid(33_001));
    alice.processes.remove(Pid(33_000));
    remove_endpoint(&alice, &ep_herdr3);
    assert_eq!(alice.engine.reap_dead_sessions().await, 0);
    world
        .clock
        .advance_ms(u64::from(Limits::default().wake_grace_s) * 1_000);
    assert_eq!(alice.engine.reap_dead_sessions().await, 1);
    assert!(alice.engine.parked_endpoints().contains_key(&ep_herdr3));

    alice
        .engine
        .close_session(
            &Caller::human(ClientKind::Cli),
            CloseParams {
                peer: Some(shared.session.as_str().to_string()),
                all: false,
            },
        )
        .await
        .unwrap();
    assert!(
        alice
            .store
            .get_shared_session(&shared.session)
            .await
            .unwrap()
            .unwrap()
            .stopped
    );
    assert!(alice.engine.parked_endpoints().is_empty());
}

#[tokio::test]
async fn different_conversation_or_different_repo_never_hijacks_parked_session() {
    let world = World::new();
    let (alice, _ra) = live_node(&world, "Alice").await;
    let repo_a = TempDir::new("iso-repo-a");
    let repo_b = TempDir::new("iso-repo-b");
    let conv_a = "aaaaaaaa-1111-4111-8111-111111111111";
    let conv_b = "bbbbbbbb-2222-4222-8222-222222222222";

    let ep_a = add_endpoint_with_ws(
        &alice,
        "ep_mcp_41000-1000_0000111122223333",
        "repo-a",
        "Antigravity",
        Some(repo_a.path().to_path_buf()),
    );
    let (_mcp_a, hook_a) = insert_agy_process_tree(
        &alice,
        41_000,
        1_000,
        vec!["agy"],
        Some(repo_a.path().to_path_buf()),
        Some(conv_a),
    );
    alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&ep_a),
            Some(hook_a),
            &HookEventParams {
                harness: "agy".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    let shared = alice
        .engine
        .share_session(
            &mcp_caller(&ep_a),
            ShareSessionParams {
                for_participant: None,
                title: Some("repo-a secret session".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: vec![],
                ttl_s: None,
            },
        )
        .await
        .unwrap();

    // Park conversation A.
    alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&ep_a),
            Some(hook_a),
            &HookEventParams {
                harness: "agy".into(),
                event: "SessionEnd".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    alice.processes.remove(hook_a);
    alice.processes.remove(Pid(41_001));
    alice.processes.remove(Pid(41_000));
    assert!(alice.engine.parked_endpoints().contains_key(&ep_a));

    // 1. Different conversation B in the SAME repo_a MUST NOT hijack parked conversation A!
    let ep_b = add_endpoint_with_ws(
        &alice,
        "ep_mcp_42000-2000_4444555566667777",
        "repo-a",
        "Antigravity",
        Some(repo_a.path().to_path_buf()),
    );
    let (_mcp_b, hook_b) = insert_agy_process_tree(
        &alice,
        42_000,
        2_000,
        vec!["agy"],
        Some(repo_a.path().to_path_buf()),
        Some(conv_b),
    );
    alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&ep_b),
            Some(hook_b),
            &HookEventParams {
                harness: "agy".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        alice
            .store
            .get_shared_session(&shared.session)
            .await
            .unwrap()
            .unwrap()
            .endpoint,
        ep_a,
        "different conversation in the same workspace must never hijack parked session"
    );
    assert!(alice.engine.parked_endpoints().contains_key(&ep_a));

    // 2. Same conversation ID in a DIFFERENT repo_b MUST NOT hijack parked repo_a session!
    let ep_c = add_endpoint_with_ws(
        &alice,
        "ep_mcp_43000-3000_88889999aaaabbbb",
        "repo-b",
        "Antigravity",
        Some(repo_b.path().to_path_buf()),
    );
    let (_mcp_c, hook_c) = insert_agy_process_tree(
        &alice,
        43_000,
        3_000,
        vec!["agy", "--resume", conv_a],
        Some(repo_b.path().to_path_buf()),
        Some(conv_a),
    );
    alice
        .engine
        .hook_event_from_peer(
            &hook_caller(&ep_c),
            Some(hook_c),
            &HookEventParams {
                harness: "agy".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        alice
            .store
            .get_shared_session(&shared.session)
            .await
            .unwrap()
            .unwrap()
            .endpoint,
        ep_a,
        "different workspace must never hijack parked session even with matching conversation id"
    );
    assert!(alice.engine.parked_endpoints().contains_key(&ep_a));
}
