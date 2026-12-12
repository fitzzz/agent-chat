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
    AskParams, CAP_DOORBELL_FALLBACK_V1, ClientBuildInfo, ClientKind, DaemonShutdownParams,
    DaemonShutdownResult, DaemonStatusResult, HelloParams, HookEventParams, IPC_VERSION,
    InboxParams, JsonRpcRequest, JsonRpcResponse, ListenerKind, ReplyParams, ShimRestartLevel,
    WaitParams, WaitResult, WakeNotice,
};
use agentchat_platform_api::{IpcConnection, PeerProcess, Pid, ProcessInfo};
use agentchat_policy::DoorbellKind;
use agentchat_ports::Clock as _;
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
    }
}

async fn prove_hook(node: &Node) {
    let hook_caller = Caller {
        kind: ClientKind::Hook,
        tty: false,
        endpoint: Some(node.endpoint.clone()),
        capabilities: BTreeSet::new(),
    };
    node.engine
        .hook_event_async(
            &hook_caller,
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

    // `sign_out` removes the mirror cleanly.
    alice.engine.sign_out(&Node::shell()).await.unwrap();
    assert!(!mirror_path.exists());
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
