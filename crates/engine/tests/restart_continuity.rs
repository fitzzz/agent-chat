#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests assert loudly on restart continuity invariants"
)]

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agentchat_engine::engine::SERVER_URL_FILE;
use agentchat_engine::wait::{gate_doorbell_kind, gate_wake_notice};
use agentchat_engine::{COOKIE_GRACE_S, Caller, ConnId, DaemonConfig, IpcCookie, IpcServer};
use agentchat_ipc_contract::{
    AckParams, AskParams, CAP_DOORBELL_FALLBACK_V1, ClientBuildInfo, ClientKind,
    DaemonShutdownParams, DaemonShutdownResult, DaemonStatusResult, HelloParams, HookEventParams,
    IPC_VERSION, InboxParams, JsonRpcRequest, JsonRpcResponse, ListenerKind, ReplyParams,
    ShimRestartLevel, WaitParams, WaitResult, WakeNotice,
};
use agentchat_platform_api::{IpcConnection, PeerProcess, Pid, ProcessInfo, SecretStore as _};
use agentchat_policy::{DoorbellKind, guidance};
use agentchat_ports::{Clock as _, Store as _};
use agentchat_protocol::{AnsweringMode, Intent, TaskId, TaskState};
use agentchat_testkit::SeededEntropy;
use serde_json::{Value, json};
use support::{Node, World, eventually, share_between};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio_util::sync::CancellationToken;

fn temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "agentchat-restart-continuity-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn connect_raw(
    server: &IpcServer,
    same_user: bool,
    pid: Option<Pid>,
    shutdown: CancellationToken,
) -> (
    tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
    tokio::io::WriteHalf<tokio::io::DuplexStream>,
    tokio::task::JoinHandle<()>,
) {
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let srv = server.clone();
    let handle = tokio::spawn(async move {
        srv.serve_connection_until(
            IpcConnection {
                stream: Box::new(server_stream),
                peer: PeerProcess { same_user, pid },
            },
            shutdown,
        )
        .await;
    });
    let (r, w) = tokio::io::split(client_stream);
    (BufReader::new(r).lines(), w, handle)
}

async fn send_rpc(
    w: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
    id: u64,
    method: &str,
    params: Value,
) {
    let req = JsonRpcRequest {
        jsonrpc: "2.0".into(),
        id,
        method: method.into(),
        params,
    };
    let line = format!("{}\n", serde_json::to_string(&req).unwrap());
    w.write_all(line.as_bytes()).await.unwrap();
    w.flush().await.unwrap();
}

async fn read_json(
    lines: &mut tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
) -> Value {
    let line = tokio::time::timeout(Duration::from_secs(2), lines.next_line())
        .await
        .expect("timed out reading IPC frame")
        .unwrap()
        .expect("unexpected IPC EOF");
    serde_json::from_str(&line).unwrap()
}

fn ask_params(peer: &str, text: &str, wait_s: u32) -> AskParams {
    AskParams {
        peer: peer.into(),
        text: text.into(),
        intent: Intent::Ask,
        thread: None,
        refs: vec![],
        wait_s: Some(wait_s),
        turn_budget: None,
        attachments: Vec::new(),
    }
}

async fn prove_hook(node: &Node) {
    let pid = Pid(9_001);
    node.processes.insert(
        ProcessInfo {
            pid,
            parent: None,
            started_at_ms: 100,
            name: "claude".into(),
            exe: Some(PathBuf::from("/usr/local/bin/claude")),
            cwd: None,
            cmdline: vec!["claude".into()],
        },
        BTreeMap::new(),
    );
    let hook_caller = Caller {
        kind: ClientKind::Hook,
        tty: false,
        endpoint: Some(node.endpoint.clone()),
        capabilities: BTreeSet::new(),
    };
    node.engine
        .hook_event_from_peer(
            &hook_caller,
            Some(pid),
            &HookEventParams {
                harness: "claude".into(),
                event: "SessionStart".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();
}

/// (a) 10s previous-cookie grace window with delayed bind-to-rotate:
/// - accepts the previous cookie during the 10s grace window when `same_user == true`,
/// - rejects the previous cookie once `FakeClock` advances past `COOKIE_GRACE_S`,
/// - rejects `!same_user` even with the current or previous cookie.
#[tokio::test]
async fn previous_cookie_grace_window_is_time_bounded_and_same_user_gated() {
    let world = World::new();
    let alice = world.node("Alice").await;

    let prev_cookie = IpcCookie::generate(&SeededEntropy::new(10));
    let new_cookie = IpcCookie::generate(&SeededEntropy::new(20));
    let grace_until = world.clock.now().saturating_add_secs(COOKIE_GRACE_S);
    let server = IpcServer::new(alice.engine.clone(), new_cookie.clone())
        .with_previous_cookie(Some(prev_cookie.clone()), grace_until);

    let shutdown = CancellationToken::new();

    // 1. Within grace window + same_user=true -> previous cookie succeeds and returns daemon_build.
    let (mut r1, mut w1, h1) = connect_raw(&server, true, Some(Pid(1001)), shutdown.clone()).await;
    send_rpc(
        &mut w1,
        1,
        "daemon.hello",
        serde_json::to_value(HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: prev_cookie.to_hex().to_string(),
            popup_token: None,
            tty: false,
            shim: None,
            client_build: None,
        })
        .unwrap(),
    )
    .await;
    let resp1: JsonRpcResponse = serde_json::from_value(read_json(&mut r1).await).unwrap();
    assert!(
        resp1.error.is_none(),
        "previous cookie must be accepted inside grace window: {resp1:?}"
    );
    let hello_res = resp1.result.unwrap();
    assert_eq!(
        hello_res["daemon_build"]["release"],
        agentchat_brand::RELEASE_VERSION
    );
    drop((r1, w1));
    h1.await.unwrap();

    // 2. same_user=false -> rejected even with valid current/previous cookie.
    let (mut r2, w2, h2) = connect_raw(&server, false, Some(Pid(1002)), shutdown.clone()).await;
    let err2: JsonRpcResponse = serde_json::from_value(read_json(&mut r2).await).unwrap();
    assert_eq!(err2.error.unwrap().code, -32000);
    drop((r2, w2));
    h2.await.unwrap();

    // 3. Advance FakeClock past COOKIE_GRACE_S -> previous cookie rejected, new cookie accepted.
    world.clock.advance_ms((COOKIE_GRACE_S + 1) * 1_000);
    let (mut r3, mut w3, h3) = connect_raw(&server, true, Some(Pid(1003)), shutdown.clone()).await;
    send_rpc(
        &mut w3,
        1,
        "daemon.hello",
        serde_json::to_value(HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: prev_cookie.to_hex().to_string(),
            popup_token: None,
            tty: false,
            shim: None,
            client_build: None,
        })
        .unwrap(),
    )
    .await;
    let resp3: JsonRpcResponse = serde_json::from_value(read_json(&mut r3).await).unwrap();
    assert_eq!(
        resp3.error.expect("expired previous cookie must fail").code,
        -32000
    );
    drop((r3, w3));
    h3.await.unwrap();

    let (mut r4, mut w4, h4) = connect_raw(&server, true, Some(Pid(1004)), shutdown.clone()).await;
    send_rpc(
        &mut w4,
        1,
        "daemon.hello",
        serde_json::to_value(HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: new_cookie.to_hex().to_string(),
            popup_token: None,
            tty: false,
            shim: None,
            client_build: None,
        })
        .unwrap(),
    )
    .await;
    let resp4: JsonRpcResponse = serde_json::from_value(read_json(&mut r4).await).unwrap();
    assert!(resp4.error.is_none());
    drop((r4, w4));
    h4.await.unwrap();
    shutdown.cancel();
}

async fn node_with_temp(world: &World, name: &str, label: &str) -> (Node, PathBuf) {
    let dir = temp_dir(label);
    let cfg = DaemonConfig {
        write_private_file: Some(Arc::new(|path: &Path, bytes: &[u8]| {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(path, bytes).map_err(|e| e.to_string())
        })),
        ..DaemonConfig::default()
    };
    let node = world
        .node_with_root(name, cfg, None, None, dir.clone())
        .await;
    (node, dir)
}

/// (b) Parked SEP-2663 `ask` Task survives daemon restart via rebuilt outbound `st.tickets`.
#[tokio::test]
async fn parked_sep2663_ask_ticket_survives_daemon_restart_via_rebuilt_outbound_tickets() {
    let world = World::new();
    let (alice, alice_dir) = node_with_temp(&world, "Alice", "parked-alice").await;
    let (mut bob, bob_dir) = node_with_temp(&world, "Bob", "parked-bob").await;

    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    prove_hook(&alice).await;

    // Bob sends an async `ask(wait_s: 0)` -> returns Submitted ticket.
    let asked = bob
        .engine
        .ask(
            &bob.me_mcp(),
            ask_params(&share.title, "What is the SLA?", 0),
        )
        .await
        .unwrap();
    assert_eq!(asked.state, TaskState::Submitted);
    let ticket = asked.ticket.clone();

    // Wait for Alice to receive the inbound question.
    assert!(
        eventually(2_000, || !alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .is_empty())
        .await
    );

    // Restart Bob's daemon BEFORE Alice replies (simulating self-update restart mid-ask).
    world.restart(&mut bob).await;

    // Reconnecting SEP-2663 ask Task calls `mcp.wait(ticket: Some(ticket))` on Bob's new daemon.
    let bob_engine = bob.engine.clone();
    let bob_caller = bob.me_mcp();
    let tk_wait = ticket.clone();
    let waiter = tokio::spawn(async move {
        bob_engine
            .wait(
                &bob_caller,
                ConnId(42),
                Some(Pid(2000)),
                WaitParams {
                    ticket: Some(tk_wait),
                    kind: ListenerKind::ToolResult,
                    max_wait_s: 5,
                    include_notes: false,
                },
            )
            .await
    });

    // Alice reads inbox and replies!
    let (inbox_res, _) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(1), &InboxParams::default())
        .await;
    assert_eq!(inbox_res.items.len(), 1);
    let reply_res = alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket: inbox_res.items[0].ticket.clone(),
                text: "99.95% uptime SLA.".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(
        reply_res
            .guidance
            .as_deref()
            .is_some_and(|g| g.contains("plain-English summary"))
    );

    // Bob's restarted waiter receives the completed reply cleanly instead of NotFound!
    let (wait_res, _) = tokio::time::timeout(Duration::from_secs(3), waiter)
        .await
        .expect("waiter should settle after Alice replies")
        .unwrap()
        .expect("rebuilt outbound ticket must not return NotFound");
    match wait_res {
        WaitResult::Ready {
            ticket: Some(status),
            ..
        } => {
            assert_eq!(status.ticket, ticket);
            assert_eq!(status.state, TaskState::Completed);
            assert_eq!(status.reply_text.as_deref(), Some("99.95% uptime SLA."));
        }
        other => panic!("expected Ready with settled ticket, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&alice_dir);
    let _ = std::fs::remove_dir_all(&bob_dir);
}

/// (c) Queued live question survives daemon restart BEFORE first `inbox`/`wait` release and
/// triggers `begin_confined_turns` + allows `mcp.reply` via rebuilt inbound `st.tickets`.
#[tokio::test]
async fn queued_live_question_survives_restart_and_triggers_confinement_on_release() {
    let world = World::new();
    let (mut alice, alice_dir) = node_with_temp(&world, "Alice", "queued-alice").await;
    let (bob, bob_dir) = node_with_temp(&world, "Bob", "queued-bob").await;

    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    prove_hook(&alice).await;

    // Bob asks Alice; question lands in Alice's persisted inbox BEFORE Alice calls `inbox`.
    bob.engine
        .ask(
            &bob.me_mcp(),
            ask_params(&share.title, "Does cache invalidate on write?", 0),
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || !alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .is_empty())
        .await
    );
    assert!(
        alice.engine.confined_turn(&alice.endpoint).is_none(),
        "confinement must NOT start before content release"
    );

    // Restart Alice's daemon BEFORE first `inbox`/`wait` release!
    world.restart(&mut alice).await;

    // Release the queued live question via `inbox_leased` on the restarted daemon.
    let (inbox_res, _) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(7), &InboxParams::default())
        .await;
    assert_eq!(inbox_res.items.len(), 1);
    let tk = inbox_res.items[0].ticket.clone();

    // Rebuilt inbound `st.tickets` MUST have allowed `begin_confined_turns` to start confinement!
    let turn = alice
        .engine
        .confined_turn(&alice.endpoint)
        .expect("confined turn must start on content release after daemon restart");
    assert_eq!(turn.ticket, tk);

    // And `prepare_restart` reports `ready == false` while that confined turn is Answering.
    let prep = alice.engine.prepare_restart();
    assert!(!prep.ready);
    assert_eq!(prep.active_confined_turns, 1);

    // `mcp.reply` succeeds cleanly on the rebuilt inbound ticket and moves turn to Cooling!
    let replied = alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket: tk,
                text: "Yes, write-through invalidation runs synchronously.".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(replied.state, TaskState::Completed);
    assert!(alice.engine.prepare_restart().ready);
    let _ = std::fs::remove_dir_all(&alice_dir);
    let _ = std::fs::remove_dir_all(&bob_dir);
}

/// (d) `daemon.shutdown` drains in-flight `ask(wait_s)` to `Submitted`, broadcasts
/// `daemon.restarting` to live IPC connections, and cancels the daemon shutdown token cleanly.
#[tokio::test]
async fn daemon_shutdown_drains_inflight_ask_and_broadcasts_restarting() {
    let world = World::new();
    let (alice, alice_dir) = node_with_temp(&world, "Alice", "shut-alice").await;
    let (bob, bob_dir) = node_with_temp(&world, "Bob", "shut-bob").await;

    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    prove_hook(&alice).await;

    let daemon_shutdown = CancellationToken::new();
    bob.engine.set_daemon_shutdown(daemon_shutdown.clone());

    let cookie = IpcCookie::generate(&SeededEntropy::new(77));
    let server = IpcServer::new(bob.engine.clone(), cookie.clone());

    // Open an idle MCP shim connection to Bob's IPC server so it receives `daemon.restarting`.
    let (mut mcp_r, mut mcp_w, mcp_h) =
        connect_raw(&server, true, Some(Pid(3001)), daemon_shutdown.clone()).await;
    send_rpc(
        &mut mcp_w,
        1,
        "daemon.hello",
        serde_json::to_value(HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie.to_hex().to_string(),
            popup_token: None,
            tty: false,
            shim: None,
            client_build: None,
        })
        .unwrap(),
    )
    .await;
    let _ = read_json(&mut mcp_r).await;

    // Start an in-flight inline `ask(wait_s: 20)` on Bob that would normally block 20s.
    let bob_eng = bob.engine.clone();
    let bob_caller = bob.me_mcp();
    let title = share.title.clone();
    let ask_task = tokio::spawn(async move {
        bob_eng
            .ask(&bob_caller, ask_params(&title, "Long running query", 20))
            .await
    });

    // Wait until Bob's ticket is registered as waiting.
    assert!(eventually(2_000, || bob.engine.tickets().iter().any(|t| t.waiting > 0)).await);

    // Call `daemon.shutdown` from a CLI connection.
    let (mut cli_r, mut cli_w, cli_h) =
        connect_raw(&server, true, Some(Pid(3002)), daemon_shutdown.clone()).await;
    send_rpc(
        &mut cli_w,
        1,
        "daemon.hello",
        serde_json::to_value(HelloParams {
            client: ClientKind::Cli,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie.to_hex().to_string(),
            popup_token: None,
            tty: false,
            shim: None,
            client_build: None,
        })
        .unwrap(),
    )
    .await;
    let _ = read_json(&mut cli_r).await;

    send_rpc(
        &mut cli_w,
        2,
        "daemon.shutdown",
        serde_json::to_value(DaemonShutdownParams {
            reason: Some("self-update".into()),
            drain_ms: Some(150),
        })
        .unwrap(),
    )
    .await;
    let shut_resp: JsonRpcResponse = serde_json::from_value(read_json(&mut cli_r).await).unwrap();
    let shut: DaemonShutdownResult = serde_json::from_value(shut_resp.result.unwrap()).unwrap();
    assert!(shut.accepted);
    assert_eq!(shut.draining_ms, 150);

    // Idle MCP connection receives `daemon.restarting` notification BEFORE shutdown cancels.
    let notif = read_json(&mut mcp_r).await;
    assert_eq!(notif["method"], "daemon.restarting");
    assert_eq!(notif["params"]["reason"], "self-update");

    // In-flight `ask(wait_s: 20)` drains immediately to `TaskState::Submitted` (well under 1s).
    let ask_res = tokio::time::timeout(Duration::from_secs(2), ask_task)
        .await
        .expect("ask(wait_s) must drain promptly on daemon.shutdown")
        .unwrap()
        .unwrap();
    assert_eq!(ask_res.state, TaskState::Submitted);

    // Outer daemon shutdown token cancels after `drain_ms`.
    tokio::time::timeout(Duration::from_secs(2), daemon_shutdown.cancelled())
        .await
        .expect("daemon shutdown token must cancel after drain_ms");
    drop((mcp_r, mcp_w, cli_r, cli_w));
    let _ = mcp_h.await;
    let _ = cli_h.await;
    let _ = std::fs::remove_dir_all(&alice_dir);
    let _ = std::fs::remove_dir_all(&bob_dir);
}

/// (e) `state_dir/server_url` mirror written on `set_server` & `reconcile_on_start`, removed on `sign_out`.
#[tokio::test]
async fn server_url_mirror_is_written_on_set_server_and_startup_and_removed_on_sign_out() {
    let world = World::new();
    let (mut alice, alice_dir) = node_with_temp(&world, "Alice", "mirror-alice").await;
    let mirror_path = alice.paths_root.join("state").join(SERVER_URL_FILE);

    alice
        .engine
        .set_server(&Node::shell(), "https://selfhosted.team.example/")
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(&mirror_path).unwrap(),
        "https://selfhosted.team.example\n"
    );

    // Delete mirror, restart daemon without CLI `--server` override -> `reconcile_on_start`
    // restores it from SecretStore.
    std::fs::remove_file(&mirror_path).unwrap();
    alice.cfg.server_url = None;
    world.restart(&mut alice).await;
    assert_eq!(
        std::fs::read_to_string(&mirror_path).unwrap(),
        "https://selfhosted.team.example\n"
    );

    // `sign_out` removes the mirror cleanly, and restarting while signed out MUST NOT resurrect it (`astra-34`).
    alice.engine.sign_out(&Node::shell()).await.unwrap();
    assert!(!mirror_path.exists());
    alice.cfg.server_url = None;
    world.restart(&mut alice).await;
    assert!(
        !mirror_path.exists(),
        "sign_out must keep state_dir/server_url removed across daemon restarts"
    );
    let _ = std::fs::remove_dir_all(&alice_dir);
}

/// (f) `DoorbellKind` legacy emission gate downgrades post-v0.117 kinds for un-negotiated shims
/// while preserving `WakeNotice.text`, and passes through when `doorbell_fallback_v1` is set.
#[test]
fn doorbell_kind_legacy_gate_downgrades_unnegotiated_post_v0117_kinds() {
    // Simulate a future post-v0.117 kind by restricting the legacy allowlist predicate.
    let legacy_only_pre_session_closed = |k: DoorbellKind| k != DoorbellKind::SessionClosed;
    assert_eq!(
        gate_doorbell_kind(
            DoorbellKind::SessionClosed,
            false,
            legacy_only_pre_session_closed
        ),
        DoorbellKind::NoteAvailable
    );
    assert_eq!(
        gate_doorbell_kind(
            DoorbellKind::SessionClosed,
            true,
            legacy_only_pre_session_closed
        ),
        DoorbellKind::SessionClosed
    );

    // Legacy v0.117 kinds pass through for both legacy and v0.118+ callers with text preserved.
    let notice = WakeNotice {
        kind: DoorbellKind::SessionClosed,
        ticket: TaskId::from_timestamp_and_random(1, [5; 10]),
        text: "[agent-chat] Alice closed the shared session billing.".into(),
    };
    let mut v118_caller = Caller::human(ClientKind::McpShim);
    v118_caller
        .capabilities
        .insert(CAP_DOORBELL_FALLBACK_V1.to_string());
    let legacy_caller = Caller::human(ClientKind::McpShim);
    assert_eq!(
        gate_wake_notice(notice.clone(), &legacy_caller).text,
        notice.text
    );
    assert_eq!(
        gate_wake_notice(notice.clone(), &v118_caller).kind,
        DoorbellKind::SessionClosed
    );
}

/// (g) `connected_shims` kernel-attested staleness via `ProcessInfo.started_at_ms` vs `install.json`
/// and deleted/`.old` exe paths.
#[tokio::test]
async fn connected_shims_reports_kernel_attested_staleness_and_restart_levels() {
    let world = World::new();
    let (alice, dir) = node_with_temp(&world, "Alice", "shims").await;

    // Seed `state_dir/install.json` with `installed_at_ms = 5_000`.
    let state_dir = alice.paths_root.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(
        state_dir.join("install.json"),
        json!({ "installed_at_ms": 5_000u64 }).to_string(),
    )
    .unwrap();

    // Seed two fake processes in `FakeProcessInspector`:
    // - PID 4100: legacy silent shim started BEFORE install (started_at_ms = 1_000, no client_build)
    // - PID 4200: fresh v0.118+ shim started AFTER install (started_at_ms = 9_000, current release & epoch)
    // - PID 4300: deleted/old binary shim (exe contains "(deleted)")
    alice.processes.insert(
        ProcessInfo {
            pid: Pid(4100),
            parent: None,
            started_at_ms: 1_000,
            name: "agentchat-mcp".into(),
            exe: Some(PathBuf::from("/home/u/.local/bin/agentchat-mcp")),
            cwd: None,
            cmdline: vec!["agentchat-mcp".into()],
        },
        BTreeMap::new(),
    );
    alice.processes.insert(
        ProcessInfo {
            pid: Pid(4200),
            parent: None,
            started_at_ms: 9_000,
            name: "agentchat-mcp".into(),
            exe: Some(PathBuf::from("/home/u/.local/bin/agentchat-mcp")),
            cwd: None,
            cmdline: vec!["agentchat-mcp".into()],
        },
        BTreeMap::new(),
    );
    alice.processes.insert(
        ProcessInfo {
            pid: Pid(4300),
            parent: None,
            started_at_ms: 9_500,
            name: "agentchat-mcp".into(),
            exe: Some(PathBuf::from("/home/u/.local/bin/agentchat-mcp (deleted)")),
            cwd: None,
            cmdline: vec!["agentchat-mcp".into()],
        },
        BTreeMap::new(),
    );

    let cookie = IpcCookie::generate(&SeededEntropy::new(88));
    let server = IpcServer::new(alice.engine.clone(), cookie.clone());
    let shutdown = CancellationToken::new();

    // Connect all 3 shims over real IpcServer handshakes.
    let (mut r1, mut w1, h1) = connect_raw(&server, true, Some(Pid(4100)), shutdown.clone()).await;
    send_rpc(
        &mut w1,
        1,
        "daemon.hello",
        serde_json::to_value(HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie.to_hex().to_string(),
            popup_token: None,
            tty: false,
            shim: None,
            client_build: None,
        })
        .unwrap(),
    )
    .await;
    let _ = read_json(&mut r1).await;

    let (mut r2, mut w2, h2) = connect_raw(&server, true, Some(Pid(4200)), shutdown.clone()).await;
    send_rpc(
        &mut w2,
        1,
        "daemon.hello",
        serde_json::to_value(HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie.to_hex().to_string(),
            popup_token: None,
            tty: false,
            shim: None,
            client_build: Some(ClientBuildInfo {
                release: agentchat_brand::RELEASE_VERSION.to_string(),
                shim_epoch: agentchat_brand::SHIM_EPOCH,
                capabilities: vec![],
            }),
        })
        .unwrap(),
    )
    .await;
    let _ = read_json(&mut r2).await;

    let (mut r3, mut w3, h3) = connect_raw(&server, true, Some(Pid(4300)), shutdown.clone()).await;
    send_rpc(
        &mut w3,
        1,
        "daemon.hello",
        serde_json::to_value(HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie.to_hex().to_string(),
            popup_token: None,
            tty: false,
            shim: None,
            client_build: Some(ClientBuildInfo {
                release: agentchat_brand::RELEASE_VERSION.to_string(),
                shim_epoch: agentchat_brand::SHIM_EPOCH,
                capabilities: vec![],
            }),
        })
        .unwrap(),
    )
    .await;
    let _ = read_json(&mut r3).await;

    let status: DaemonStatusResult = alice.engine.status().await;
    assert_eq!(
        status.daemon_version.as_deref(),
        Some(agentchat_brand::RELEASE_VERSION)
    );
    assert!(status.boot_id.is_some());
    assert_eq!(status.connected_shims.len(), 3);

    // Silent legacy shim (epoch 0, started_at_ms < installed_at_ms): stale=true, Recommended.
    let legacy = status
        .connected_shims
        .iter()
        .find(|s| s.release.is_none())
        .expect("legacy shim entry");
    assert!(legacy.stale);
    assert_eq!(legacy.shim_epoch, 0);
    assert_eq!(legacy.restart_level, ShimRestartLevel::Recommended);

    // Fresh current-release shim: stale=false, None.
    assert!(status.connected_shims.iter().any(|s| {
        s.release.as_deref() == Some(agentchat_brand::RELEASE_VERSION)
            && !s.stale
            && s.restart_level == ShimRestartLevel::None
    }));

    // Deleted-exe shim: stale=true, None (same epoch).
    assert!(status.connected_shims.iter().any(|s| {
        s.release.as_deref() == Some(agentchat_brand::RELEASE_VERSION)
            && s.stale
            && s.restart_level == ShimRestartLevel::None
    }));

    shutdown.cancel();
    drop((r1, w1, r2, w2, r3, w3));
    let _ = (h1.await, h2.await, h3.await);
    let _ = std::fs::remove_dir_all(&dir);
}

/// (h) Dual-socket MCP shim (IPC #1 + IPC #2) deduplicates to a single `connected_shims` entry,
/// UTF-8 BOM + mtime fallback on `install.json` work, and oversized `client_build.release` is
/// rejected at handshake (`fable-12`, `fable-13`, `fable-14`, `astra-31`, `astra-56`, `carbon-09`).
#[tokio::test]
async fn dual_socket_shims_deduplicate_bom_receipt_works_and_oversized_build_rejected() {
    let world = World::new();
    let (alice, dir) = node_with_temp(&world, "Alice", "dedup-shims").await;

    let state_dir = alice.paths_root.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    // Write a UTF-8 BOM receipt WITHOUT `installed_at_ms` so mtime fallback + BOM strip execute.
    std::fs::write(
        state_dir.join("install.json"),
        "\u{feff}{\"version\":\"0.121\"}",
    )
    .unwrap();

    alice.processes.insert(
        ProcessInfo {
            pid: Pid(5100),
            parent: None,
            started_at_ms: 1_000, // far older than current file mtime
            name: "agentchat-mcp".into(),
            exe: Some(PathBuf::from("/home/u/.local/bin/agentchat-mcp")),
            cwd: None,
            cmdline: vec!["agentchat-mcp".into()],
        },
        BTreeMap::new(),
    );

    let cookie = IpcCookie::generate(&SeededEntropy::new(91));
    let server = IpcServer::new(alice.engine.clone(), cookie.clone());
    let shutdown = CancellationToken::new();

    // Open TWO concurrent connections from the same shim PID (IPC #1 + IPC #2).
    let (mut r1, mut w1, h1) = connect_raw(&server, true, Some(Pid(5100)), shutdown.clone()).await;
    let (mut r2, mut w2, h2) = connect_raw(&server, true, Some(Pid(5100)), shutdown.clone()).await;
    for (r, w) in [(&mut r1, &mut w1), (&mut r2, &mut w2)] {
        send_rpc(
            w,
            1,
            "daemon.hello",
            serde_json::to_value(HelloParams {
                client: ClientKind::McpShim,
                ipc_version: IPC_VERSION,
                view_contract: None,
                cookie: cookie.to_hex().to_string(),
                popup_token: None,
                tty: false,
                shim: None,
                client_build: Some(ClientBuildInfo {
                    release: agentchat_brand::RELEASE_VERSION.to_string(),
                    shim_epoch: agentchat_brand::SHIM_EPOCH,
                    capabilities: vec!["daemon_guidance_v1".into()],
                }),
            })
            .unwrap(),
        )
        .await;
        let resp: JsonRpcResponse = serde_json::from_value(read_json(r).await).unwrap();
        assert!(resp.error.is_none());
    }

    let status = alice.engine.status().await;
    assert_eq!(
        status.connected_shims.len(),
        1,
        "IPC #1 and IPC #2 for the same shim PID must deduplicate to 1 entry"
    );
    assert!(
        status.connected_shims[0].stale,
        "BOM receipt without installed_at_ms must fall back to file mtime and detect older shim PID"
    );

    // Oversized `client_build.release` (>64 bytes) is rejected at handshake (`astra-56`).
    let (mut r3, mut w3, h3) = connect_raw(&server, true, Some(Pid(5101)), shutdown.clone()).await;
    send_rpc(
        &mut w3,
        1,
        "daemon.hello",
        serde_json::to_value(HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie.to_hex().to_string(),
            popup_token: None,
            tty: false,
            shim: None,
            client_build: Some(ClientBuildInfo {
                release: "x".repeat(128),
                shim_epoch: 1,
                capabilities: vec![],
            }),
        })
        .unwrap(),
    )
    .await;
    let resp3: JsonRpcResponse = serde_json::from_value(read_json(&mut r3).await).unwrap();
    assert_eq!(
        resp3.error.expect("oversized release rejected").code,
        -32602
    );

    shutdown.cancel();
    drop((r1, w1, r2, w2, r3, w3));
    let _ = (h1.await, h2.await, h3.await);
    let _ = std::fs::remove_dir_all(&dir);
}

/// (i) Reply completed BEFORE daemon restart is still returned to a reconnecting SEP-2663 `ask`
/// Task calling `mcp.wait(ticket: Some(ticket))` instead of failing with `NotFound` (`astra-21`).
#[tokio::test]
async fn reply_completed_before_restart_survives_for_reconnecting_ask_waiter() {
    let world = World::new();
    let (alice, alice_dir) = node_with_temp(&world, "Alice", "reply-pre-alice").await;
    let (mut bob, bob_dir) = node_with_temp(&world, "Bob", "reply-pre-bob").await;

    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    prove_hook(&alice).await;

    let asked = bob
        .engine
        .ask(&bob.me_mcp(), ask_params(&share.title, "Status check?", 0))
        .await
        .unwrap();
    let ticket = asked.ticket.clone();

    assert!(
        eventually(2_000, || !alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .is_empty())
        .await
    );
    let (inbox_res, _) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(1), &InboxParams::default())
        .await;
    alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket: inbox_res.items[0].ticket.clone(),
                text: "All green before restart.".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();

    // Wait for Bob to receive and persist the reply BEFORE Bob's daemon restarts!
    assert!(
        eventually(2_000, || {
            bob.engine
                .ticket(&ticket)
                .is_some_and(|t| t.state == TaskState::Completed)
        })
        .await
    );

    // Restart Bob's daemon AFTER completion!
    world.restart(&mut bob).await;

    // Parked SEP-2663 `ask` Task reconnects and calls `mcp.wait(ticket: Some(ticket))`.
    let (wait_res, _) = bob
        .engine
        .wait(
            &bob.me_mcp(),
            ConnId(99),
            Some(Pid(2000)),
            WaitParams {
                ticket: Some(ticket.clone()),
                kind: ListenerKind::ToolResult,
                max_wait_s: 2,
                include_notes: false,
            },
        )
        .await
        .expect("reconnecting wait for reply completed before restart must not return NotFound");
    match wait_res {
        WaitResult::Ready {
            ticket: Some(status),
            ..
        } => {
            assert_eq!(status.ticket, ticket);
            assert_eq!(status.state, TaskState::Completed);
            assert_eq!(
                status.reply_text.as_deref(),
                Some("All green before restart.")
            );
        }
        other => panic!("expected Ready with completed ticket, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&alice_dir);
    let _ = std::fs::remove_dir_all(&bob_dir);
}

/// (j) During `daemon.shutdown` drain: new mutating RPCs fail BEFORE dispatch with
/// `codes::DAEMON_RESTARTING` (-32050), parked `mcp.wait` receives `daemon.restarting` and
/// unwinds, and `mcp.close_session` enforces strict selector keys (`astra-25`, `astra-44`).
#[tokio::test]
async fn restarting_drain_rejects_mutations_unwinds_parked_wait_and_close_rejects_typos() {
    let world = World::new();
    let (alice, alice_dir) = node_with_temp(&world, "Alice", "drain-alice").await;
    let (bob, bob_dir) = node_with_temp(&world, "Bob", "drain-bob").await;
    let _share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;

    let daemon_shutdown = CancellationToken::new();
    alice.engine.set_daemon_shutdown(daemon_shutdown.clone());
    let cookie = IpcCookie::generate(&SeededEntropy::new(92));
    let server = IpcServer::new(alice.engine.clone(), cookie.clone());

    // Bind a real MCP shim connection for Alice.
    alice
        .endpoints
        .pid_bindings
        .lock()
        .unwrap()
        .insert(Pid(6001), alice.endpoint.clone());
    let (mut mcp_r, mut mcp_w, mcp_h) =
        connect_raw(&server, true, Some(Pid(6001)), daemon_shutdown.clone()).await;
    send_rpc(
        &mut mcp_w,
        1,
        "daemon.hello",
        serde_json::to_value(HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie.to_hex().to_string(),
            popup_token: None,
            tty: false,
            shim: None,
            client_build: None,
        })
        .unwrap(),
    )
    .await;
    let _ = read_json(&mut mcp_r).await;

    // 1. Strict `mcp.close_session` boundary rejects unknown selector keys and blank peer (`astra-44`).
    send_rpc(
        &mut mcp_w,
        2,
        "mcp.close_session",
        json!({ "target": "bob" }),
    )
    .await;
    let bad_close: JsonRpcResponse = serde_json::from_value(read_json(&mut mcp_r).await).unwrap();
    assert!(
        bad_close.error.is_some(),
        "typo'd close_session key must fail at raw IPC boundary: {bad_close:?}"
    );
    send_rpc(&mut mcp_w, 3, "mcp.close_session", json!({ "peer": "   " })).await;
    let blank_close: JsonRpcResponse = serde_json::from_value(read_json(&mut mcp_r).await).unwrap();
    assert!(blank_close.error.is_some());

    // 2. Park an `mcp.wait` connection on a second MCP socket.
    let (mut wait_r, mut wait_w, wait_h) =
        connect_raw(&server, true, Some(Pid(6001)), daemon_shutdown.clone()).await;
    send_rpc(
        &mut wait_w,
        1,
        "daemon.hello",
        serde_json::to_value(HelloParams {
            client: ClientKind::McpShim,
            ipc_version: IPC_VERSION,
            view_contract: None,
            cookie: cookie.to_hex().to_string(),
            popup_token: None,
            tty: false,
            shim: None,
            client_build: None,
        })
        .unwrap(),
    )
    .await;
    let _ = read_json(&mut wait_r).await;
    send_rpc(
        &mut wait_w,
        2,
        "mcp.wait",
        serde_json::to_value(WaitParams {
            ticket: None,
            kind: ListenerKind::ToolResult,
            max_wait_s: 30,
            include_notes: false,
        })
        .unwrap(),
    )
    .await;
    assert!(
        eventually(2_000, || alice.engine.prepare_restart().active_waits > 0).await,
        "parked mcp.wait must register before shutdown"
    );

    // Trigger `daemon.shutdown` with a 400ms drain window.
    let _ = alice.engine.request_daemon_shutdown(DaemonShutdownParams {
        reason: Some("upgrade-drain".into()),
        drain_ms: Some(400),
    });

    // Parked `mcp.wait` MUST receive `daemon.restarting` immediately (NOT wait for 30s or hard cancel).
    let wait_notif = read_json(&mut wait_r).await;
    assert_eq!(wait_notif["method"], "daemon.restarting");
    assert_eq!(wait_notif["params"]["reason"], "upgrade-drain");

    // On IPC #1, drain the `daemon.restarting` notification then attempt a mutating `mcp.inbox`:
    // it MUST be rejected BEFORE dispatch with `DAEMON_RESTARTING` (-32050).
    let idle_notif = read_json(&mut mcp_r).await;
    assert_eq!(idle_notif["method"], "daemon.restarting");
    send_rpc(&mut mcp_w, 4, "mcp.inbox", json!({})).await;
    let rej: JsonRpcResponse = serde_json::from_value(read_json(&mut mcp_r).await).unwrap();
    assert_eq!(
        rej.error.expect("mutating RPC during drain must fail").code,
        agentchat_engine::ipc::codes::DAEMON_RESTARTING
    );

    tokio::time::timeout(Duration::from_secs(2), daemon_shutdown.cancelled())
        .await
        .expect("daemon shutdown cancels after drain");
    drop((mcp_r, mcp_w, wait_r, wait_w));
    let _ = (mcp_h.await, wait_h.await);
    let _ = std::fs::remove_dir_all(&alice_dir);
    let _ = std::fs::remove_dir_all(&bob_dir);
}

/// (k) One-time `Required` shim-restart `DaemonNotice` + corrupted recovery state surfaced in
/// `doctor()` (`fable-14`, `astra-32`, `astra-55`).
#[tokio::test]
async fn required_restart_notice_is_once_per_boot_and_corrupt_recovery_surfaces_in_doctor() {
    let world = World::new();
    let (mut alice, dir) = node_with_temp(&world, "Alice", "notice-doctor").await;

    // Enqueue twice for the same endpoint in the same boot -> exactly 1 static DaemonNotice.
    alice
        .engine
        .maybe_enqueue_required_restart_notice(&alice.endpoint)
        .await;
    alice
        .engine
        .maybe_enqueue_required_restart_notice(&alice.endpoint)
        .await;
    let (inbox, _) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(10), &InboxParams::default())
        .await;
    assert_eq!(inbox.items.len(), 1);
    assert_eq!(
        inbox.items[0].item_kind,
        Some(agentchat_policy::InboxItemKind::DaemonNotice)
    );
    assert_eq!(
        inbox.items[0].framed_text,
        agentchat_policy::guidance::REQUIRED_SHIM_RESTART_NOTICE
    );

    // Corrupt persisted encrypted inbox blob and restart -> `doctor()` reports degraded recovery (`astra-55`).
    alice
        .secrets
        .put(
            "agentchat/pending-inbox-entries",
            b"corrupted-not-valid-aead-ciphertext-at-all",
        )
        .await
        .unwrap();
    world.restart(&mut alice).await;
    let doc = alice.engine.doctor().await;
    assert!(
        !doc.ok
            && doc
                .problems
                .iter()
                .any(|p| p.contains("agentchat/pending-inbox-entries")),
        "corrupted encrypted recovery secret must be reported in doctor(): {doc:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// (l) Two queued live questions survive a daemon restart (`live_deliveries` restored) so after Q1
/// is answered and its turn releases, Q2 is still queued and replyable (`fable-19`, `astra-23`),
/// and an already-terminal SQLite task row drops stale persisted live inbox entries (`astra-22`).
#[tokio::test]
async fn two_queued_live_questions_survive_restart_and_terminal_live_entry_is_dropped() {
    let world = World::new();
    let (mut alice, alice_dir) = node_with_temp(&world, "Alice", "two-live-alice").await;
    let (bob, bob_dir) = node_with_temp(&world, "Bob", "two-live-bob").await;

    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    prove_hook(&alice).await;

    // Bob sends TWO live questions before Alice reads inbox.
    let q1 = bob
        .engine
        .ask(&bob.me_mcp(), ask_params(&share.title, "Question one?", 0))
        .await
        .unwrap();
    let q2 = bob
        .engine
        .ask(&bob.me_mcp(), ask_params(&share.title, "Question two?", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || {
            alice.engine.queued_live_tickets(&alice.endpoint).len() == 2
        })
        .await
    );

    // Restart Alice BEFORE reading either question.
    world.restart(&mut alice).await;
    assert_eq!(alice.engine.queued_live_tickets(&alice.endpoint).len(), 2);

    // Read, ack, & reply to Q1 on restarted daemon.
    let (inbox1, delivery1) = alice
        .engine
        .inbox_leased(&alice.me_mcp(), ConnId(1), &InboxParams::default())
        .await;
    assert_eq!(inbox1.items.len(), 1);
    if let Some(delivery) = delivery1 {
        alice
            .engine
            .ack(&alice.me_mcp(), ConnId(1), &AckParams { delivery })
            .await
            .unwrap();
    }
    let tk1 = inbox1.items[0].ticket.clone();
    alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket: tk1.clone(),
                text: "Answer one.".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    // Simulate turn Stop hook releasing Q1's cooling turn so `ring_next_live` fires for Q2!
    let hook_caller = Caller {
        kind: ClientKind::Hook,
        tty: false,
        endpoint: Some(alice.endpoint.clone()),
        capabilities: BTreeSet::new(),
    };
    alice
        .engine
        .hook_event_from_peer(
            &hook_caller,
            Some(Pid(9_001)),
            &HookEventParams {
                harness: "claude".into(),
                event: "Stop".into(),
                payload: json!({}),
            },
        )
        .await
        .unwrap();

    // Now mark Q2 terminal in SQLite BEFORE a second restart (simulating crash between SQLite
    // commit and encrypted inbox persist) -> on restart, `load_inbox` MUST drop Q2 fail-closed (`astra-22`).
    let remaining_q2 = alice.engine.queued_live_tickets(&alice.endpoint);
    assert_eq!(remaining_q2.len(), 1);
    let tk2 = remaining_q2[0].clone();
    assert_ne!(tk1, tk2);
    let _ = (q1, q2);
    use agentchat_ports::Store as _;
    alice
        .store
        .task_set(&tk2, TaskState::Completed, None, Some("already answered"))
        .await
        .unwrap();
    world.restart(&mut alice).await;
    assert!(
        alice.engine.queued_live_tickets(&alice.endpoint).is_empty(),
        "already-terminal SQLite task row must prevent stale live inbox resurrection on restart"
    );

    let _ = std::fs::remove_dir_all(&alice_dir);
    let _ = std::fs::remove_dir_all(&bob_dir);
}

/// Every reason that keeps an unread message from its agent is named instead of "No messages.".
#[tokio::test]
async fn an_empty_read_names_what_keeps_the_waiting_message() {
    let read = async |node: &Node, conn: u64| {
        let (res, _) = node
            .engine
            .inbox_leased(&node.me_mcp(), ConnId(conn), &InboxParams::default())
            .await;
        (res.items.len(), res.withheld_count, res.guidance)
    };
    let withheld = |text: &str| (0, 1, Some(text.to_string()));

    for case in ["confinement", "paused", "owner"] {
        let world = World::new();
        let (mut alice, alice_dir) = node_with_temp(&world, "Alice", "withheld-alice").await;
        let (bob, bob_dir) = node_with_temp(&world, "Bob", "withheld-bob").await;
        let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
        prove_hook(&alice).await;
        bob.engine
            .ask(&bob.me_mcp(), ask_params(&share.title, "waiting", 0))
            .await
            .unwrap();
        assert!(
            eventually(2_000, || !alice
                .engine
                .queued_live_tickets(&alice.endpoint)
                .is_empty())
            .await
        );
        match case {
            "confinement" => {
                // The daemon comes back without the record that this harness runs our hooks.
                alice.secrets.delete("agentchat/hook-proofs").await.unwrap();
                world.restart(&mut alice).await;
                assert_eq!(
                    read(&alice, 1).await,
                    withheld(guidance::INBOX_WITHHELD_CONFINEMENT_GUIDANCE)
                );
                prove_hook(&alice).await;
                assert_eq!(read(&alice, 1).await.0, 1, "released once proven");
            }
            "paused" => {
                alice.engine.set_paused(true);
                assert_eq!(
                    read(&alice, 1).await,
                    withheld(guidance::INBOX_WITHHELD_PAUSED_GUIDANCE)
                );
            }
            _ => {
                // The owner turns on "ask me first" in the store before the agent reads.
                let mut session = alice
                    .store
                    .get_shared_session(&share.session)
                    .await
                    .unwrap()
                    .unwrap();
                session.mode = AnsweringMode::AskMeFirst;
                alice.store.put_shared_session(&session).await.unwrap();
                assert_eq!(
                    read(&alice, 1).await,
                    withheld(guidance::INBOX_WITHHELD_HELD_FOR_OWNER_GUIDANCE)
                );
                assert_eq!(alice.engine.pending_holds().len(), 1);
            }
        }
        let _ = std::fs::remove_dir_all(&alice_dir);
        let _ = std::fs::remove_dir_all(&bob_dir);
    }
}

#[tokio::test]
async fn an_answer_being_read_by_another_connection_is_named() {
    let world = World::new();
    let (alice, alice_dir) = node_with_temp(&world, "Alice", "leased-alice").await;
    let (bob, bob_dir) = node_with_temp(&world, "Bob", "leased-bob").await;
    let share = share_between(&alice, &bob, Some(AnsweringMode::LiveReadOnly)).await;
    prove_hook(&alice).await;
    let asked = bob
        .engine
        .ask(&bob.me_mcp(), ask_params(&share.title, "ready?", 0))
        .await
        .unwrap();
    assert!(
        eventually(2_000, || !alice
            .engine
            .queued_live_tickets(&alice.endpoint)
            .is_empty())
        .await
    );
    let read = async |node: &Node, conn: u64| {
        node.engine
            .inbox_leased(&node.me_mcp(), ConnId(conn), &InboxParams::default())
            .await
            .0
    };
    let ticket = read(&alice, 1).await.items[0].ticket.clone();
    alice
        .engine
        .reply(
            &alice.me_mcp(),
            ReplyParams {
                ticket,
                text: "Yes.".into(),
                refs: vec![],
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(
        eventually(2_000, || bob
            .engine
            .ticket(&asked.ticket)
            .is_some_and(|t| t.reply_text.is_some()))
        .await
    );
    assert!(eventually(2_000, || bob.endpoints.ring_count() > 0).await);

    assert_eq!(read(&bob, 1).await.items.len(), 1);
    let second = read(&bob, 2).await;
    assert!(second.items.is_empty());
    assert_eq!((second.withheld_count, second.deferred_count), (1, 0));
    assert_eq!(
        second.guidance.as_deref(),
        Some(guidance::INBOX_WITHHELD_LEASED_GUIDANCE)
    );
    // The first connection never confirmed it, so the message comes back.
    bob.engine.release_leases(ConnId(1));
    assert_eq!(read(&bob, 2).await.items.len(), 1);
    let _ = std::fs::remove_dir_all(&alice_dir);
    let _ = std::fs::remove_dir_all(&bob_dir);
}
