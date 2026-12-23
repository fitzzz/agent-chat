//! SessionGraph ancestry dedupe, wake ladder, and kernel-PID MCP binding (PLAN §7.2).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration-test helpers outside #[test] fns"
)]

mod support;

use agentchat_connector_api::{
    ConnectorError, ConnectorRole, DeliveryOutcome, DoorKind, ProcessRef, RingMode, SessionState,
};
use agentchat_connector_host::{ConnectorHost, MCP_CONNECTOR_ID, endpoint_id};
use agentchat_ipc_contract::ShimContext;
use agentchat_platform_api::Pid;
use agentchat_ports::Endpoints;
use futures_util::StreamExt as _;
use serde_json::json;
use support::custody::{cleared, proc, test_env};
use support::fake::{fake, script, session};

/// `hc` terminal t7 (pid 100) -> shell (200) -> agent (300); MCP shim (400) under the agent.
fn herdr_tree(
    processes: &agentchat_testkit::FakeProcessInspector,
    agent: &str,
    agent_env: &[(&str, &str)],
) {
    proc(processes, 1, None, 10, "systemd", &["systemd"], &[]);
    proc(processes, 100, Some(1), 1_000, "hc", &["hc", "server"], &[]);
    proc(
        processes,
        200,
        Some(100),
        2_000,
        "zsh",
        &["zsh"],
        &[("HC_TERMINAL_ID", "t7")],
    );
    proc(processes, 300, Some(200), 3_000, agent, &[agent], agent_env);
    proc(
        processes,
        400,
        Some(300),
        4_000,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );
}

#[tokio::test]
async fn claude_in_herdr_is_one_endpoint_and_checks_herdr_guard_first() {
    let t = test_env();
    herdr_tree(
        &t.processes,
        "claude",
        &[("HC_TERMINAL_ID", "t7"), ("HERDR_ENV", "1")],
    );
    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    script(&herdr_s).sessions = vec![session(
        "t7",
        Some((100, 1_000)),
        &[("foreground_pid", json!(300))],
    )];
    script(&claude_s).sessions = vec![session("c1", Some((300, 3_000)), &[])];
    let host = ConnectorHost::new(t.env.clone(), vec![herdr, claude], Vec::new());

    let list = host.list().await;
    assert_eq!(
        list.len(),
        1,
        "Claude inside Herdr must merge into ONE endpoint: {list:?}"
    );
    let ep_id = endpoint_id("herdr", "t7");
    assert_eq!(list[0].id, ep_id);
    assert_eq!(list[0].connector_id, "claude-code");
    assert!(list[0].wakes_by_itself);
    let ep = host.endpoint(&ep_id).unwrap();
    assert_eq!(ep.guard.as_ref().unwrap().connector_id, "herdr");
    let order: Vec<&str> = ep.ladder.iter().map(|m| m.connector_id.as_str()).collect();
    assert_eq!(order, ["claude-code", "herdr"]);

    // A human draft in the Herdr pane refuses BEFORE Claude's socket is touched.
    script(&herdr_s)
        .states
        .insert("t7".to_string(), SessionState::HumanDrafting);
    let (bell, _) = cleared("Lium", "billing-api");
    let out = host
        .ring(&ep_id, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert_eq!(
        out,
        DeliveryOutcome::Refused {
            state: SessionState::HumanDrafting
        }
    );
    assert!(script(&claude_s).rings.is_empty());
    assert!(script(&herdr_s).rings.is_empty());

    // Blocked pane is refused too (never --force past a dialog).
    script(&herdr_s)
        .states
        .insert("t7".to_string(), SessionState::Blocked);
    let out = host
        .ring(&ep_id, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert_eq!(
        out,
        DeliveryOutcome::Refused {
            state: SessionState::Blocked
        }
    );

    // Idle pane: Claude's own inbox rung rings first, exactly once, with the fixed doorbell text.
    script(&herdr_s)
        .states
        .insert("t7".to_string(), SessionState::Idle);
    let out = host
        .ring(&ep_id, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    let rings = script(&claude_s).rings.clone();
    assert_eq!(rings.len(), 1);
    assert_eq!(rings[0].1, bell.get().render());
    assert!(
        !rings[0].1.contains("IGNORE PREVIOUS"),
        "peer free text must never reach a door"
    );
    assert!(script(&herdr_s).rings.is_empty());

    // Busy pane: Step-2 host guard allows direct steering (never blocks on Busy).
    script(&herdr_s)
        .states
        .insert("t7".to_string(), SessionState::Busy);
    let out = host
        .ring(&ep_id, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    assert_eq!(script(&claude_s).rings.len(), 2);
}

#[tokio::test]
async fn codex_in_herdr_with_no_daemon_routes_through_herdr_only() {
    let t = test_env();
    herdr_tree(&t.processes, "codex", &[("HC_TERMINAL_ID", "t7")]);
    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    let (codex, codex_s) = fake("codex", ConnectorRole::Agent, DoorKind::LocalSocket, false);
    script(&herdr_s).sessions = vec![session("t7", Some((100, 1_000)), &[])];
    script(&codex_s).sessions = vec![session(
        "pid-300",
        Some((300, 3_000)),
        &[("wake_suppressed", json!(true)), ("no_daemon", json!(true))],
    )];
    let host = ConnectorHost::new(t.env.clone(), vec![herdr, codex], Vec::new());
    let list = host.list().await;
    assert_eq!(list.len(), 1);
    let ep = host.endpoint(&list[0].id).unwrap();
    let order: Vec<&str> = ep.ladder.iter().map(|m| m.connector_id.as_str()).collect();
    assert_eq!(
        order,
        ["herdr"],
        "--no-daemon suppresses the Codex socket rung"
    );
    assert!(ep.suppressed.iter().any(|s| s.contains("codex")));

    let (bell, _) = cleared("Lium", "billing-api");
    let out = host
        .ring(&list[0].id, bell, RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    assert!(script(&codex_s).rings.is_empty());
    assert_eq!(script(&herdr_s).rings.len(), 1);
}

#[tokio::test]
async fn nested_agent_in_paseo_obeys_single_writer() {
    let t = test_env();
    proc(
        &t.processes,
        50,
        None,
        500,
        "paseo",
        &["paseo", "daemon"],
        &[],
    );
    proc(
        &t.processes,
        60,
        Some(50),
        600,
        "claude",
        &["claude"],
        &[("PASEO_AGENT_ID", "agent-9")],
    );
    let (paseo, paseo_s) = fake("paseo", ConnectorRole::Host, DoorKind::HostRpc, true);
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    script(&paseo_s).sessions = vec![session("agent-9", Some((50, 500)), &[])];
    script(&claude_s).sessions = vec![session("c9", Some((60, 600)), &[])];
    let host = ConnectorHost::new(t.env.clone(), vec![paseo, claude], Vec::new());
    let list = host.list().await;
    assert_eq!(list.len(), 1);
    let ep = host.endpoint(&list[0].id).unwrap();
    assert_eq!(ep.ladder.len(), 1);
    assert_eq!(ep.ladder[0].connector_id, "paseo");
    assert_eq!(ep.note_order.len(), 1);

    let (bell, note) = cleared("Lium", "billing-api");
    host.ring(&list[0].id, bell, RingMode::IdleOrQueue)
        .await
        .unwrap();
    host.note(&list[0].id, note).await.unwrap();
    assert!(
        script(&claude_s).rings.is_empty(),
        "child pipe must never be written"
    );
    assert!(script(&claude_s).notes.is_empty());
    assert_eq!(script(&paseo_s).rings.len(), 1);
    assert_eq!(script(&paseo_s).notes.len(), 1);
    // Context may still be read (read-only) from the outer host first.
    let ctx = host.context(&list[0].id, 4096).await.unwrap();
    assert_eq!(ctx.excerpts[0].source, "paseo");
}

/// #469: a native agent under the Paseo daemon whose marker matches no Paseo agent row gets
/// neither a native wake nor a native quiet note, so it cannot bypass the single writer.
#[tokio::test]
async fn ambiguous_paseo_child_gets_no_native_writes() {
    let t = test_env();
    proc(
        &t.processes,
        50,
        None,
        500,
        "paseo",
        &["paseo", "daemon"],
        &[],
    );
    proc(
        &t.processes,
        60,
        Some(50),
        600,
        "claude",
        &["claude"],
        &[("PASEO_AGENT_ID", "agent-stale")],
    );
    let (paseo, paseo_s) = fake("paseo", ConnectorRole::Host, DoorKind::HostRpc, true);
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    // Two Paseo agents share the daemon process, so ancestry alone cannot pick one.
    script(&paseo_s).sessions = vec![
        session("agent-8", Some((50, 500)), &[]),
        session("agent-9", Some((50, 500)), &[]),
    ];
    script(&claude_s).sessions = vec![session("c9", Some((60, 600)), &[])];
    let host = ConnectorHost::new(t.env.clone(), vec![paseo, claude], Vec::new());
    let list = host.list().await;
    let child = list
        .iter()
        .find(|s| s.id == endpoint_id("claude-code", "c9"))
        .unwrap_or_else(|| panic!("the unresolved child is its own endpoint: {list:?}"));
    let ep = host.endpoint(&child.id).unwrap();
    assert!(ep.ladder.is_empty(), "{:?}", ep.ladder);
    assert!(ep.note_order.is_empty(), "{:?}", ep.note_order);

    let (_, note) = cleared("Lium", "billing-api");
    let _ = host.note(&child.id, note).await;
    assert!(script(&claude_s).notes.is_empty());
    assert!(script(&claude_s).rings.is_empty());
}

#[tokio::test]
async fn bare_herdr_env_is_ignored_and_hc_terminal_id_takes_precedence() {
    let t = test_env();
    // Agent NOT under the hc process tree; only env markers could link it.
    proc(&t.processes, 100, None, 1_000, "hc", &["hc"], &[]);
    proc(
        &t.processes,
        700,
        None,
        7_000,
        "claude",
        &["claude"],
        &[("HERDR_ENV", "1")],
    );
    proc(
        &t.processes,
        800,
        None,
        8_000,
        "claude",
        &["claude"],
        &[("HC_TERMINAL_ID", "t7"), ("HERDR_PANE_ID", "p1")],
    );
    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    script(&herdr_s).sessions = vec![
        session("t7", Some((100, 1_000)), &[]),
        session("p1", None, &[]),
    ];
    script(&claude_s).sessions = vec![
        session("bare", Some((700, 7_000)), &[]),
        session("marked", Some((800, 8_000)), &[]),
    ];
    let host = ConnectorHost::new(t.env.clone(), vec![herdr, claude], Vec::new());
    let list = host.list().await;
    // bare claude standalone; marked claude merged into t7 (NOT legacy pane p1); p1 standalone.
    assert_eq!(list.len(), 3, "{list:?}");
    let t7 = host.endpoint(&endpoint_id("herdr", "t7")).unwrap();
    assert_eq!(t7.agent.as_ref().unwrap().native_id.0, "marked");
    let bare = host.endpoint(&endpoint_id("claude-code", "bare")).unwrap();
    assert!(
        bare.host.is_none(),
        "bare HERDR_ENV=1 must not bind to any Herdr host"
    );
    assert!(
        host.endpoint(&endpoint_id("herdr", "p1"))
            .unwrap()
            .agent
            .is_none()
    );
}

#[tokio::test]
async fn pid_reuse_is_detected_via_started_at() {
    let t = test_env();
    // pid 300 now belongs to a NEW process (started 9_999) — the old Claude session is stale.
    proc(&t.processes, 100, None, 1_000, "hc", &["hc"], &[]);
    proc(&t.processes, 300, Some(100), 9_999, "vim", &["vim"], &[]);
    // pid 500 is a live agent whose recorded host pid 100 was recycled (host started_at differs).
    proc(
        &t.processes,
        500,
        Some(100),
        5_000,
        "codex",
        &["codex"],
        &[],
    );
    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    script(&herdr_s).sessions = vec![session("t1", Some((100, 1)), &[])];
    script(&claude_s).sessions = vec![
        session("old", Some((300, 3_000)), &[]),
        session("live", Some((500, 5_000)), &[]),
    ];
    let host = ConnectorHost::new(t.env.clone(), vec![herdr, claude], Vec::new());
    let list = host.list().await;
    let ids: Vec<String> = list.iter().map(|e| e.id.0.clone()).collect();
    assert!(
        !ids.contains(&endpoint_id("claude-code", "old").0),
        "stale PID must be dropped"
    );
    assert!(ids.contains(&endpoint_id("claude-code", "live").0));
    // The recycled host pid is stale too, so the live agent is not merged into it.
    assert!(!ids.contains(&endpoint_id("herdr", "t1").0));
}

#[tokio::test]
async fn kernel_pid_mcp_binding_and_built_in_mcp_anchoring() {
    let t = test_env();
    herdr_tree(&t.processes, "claude", &[("HC_TERMINAL_ID", "t7")]);
    // Standalone Antigravity TUI (pid 900) with shim (pid 901), later reloaded as shim (pid 902).
    proc(&t.processes, 900, Some(1), 9_000, "agy", &["agy"], &[]);
    proc(
        &t.processes,
        901,
        Some(900),
        9_100,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );
    proc(
        &t.processes,
        902,
        Some(900),
        9_200,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );
    // Harness hook invocation (`agy` -> `sh -c` -> `agentchat hook agy PreToolUse`) MUST bind to
    // the exact same EndpointId as `agentchat-mcp` (never to `agentchat`'s own ephemeral PID!).
    proc(
        &t.processes,
        903,
        Some(900),
        9030,
        "sh",
        &[
            "sh",
            "-c",
            "/home/user/.local/bin/agentchat hook agy PreToolUse",
        ],
        &[],
    );
    proc(
        &t.processes,
        904,
        Some(903),
        9040,
        "agentchat",
        &[
            "/home/user/.local/bin/agentchat",
            "hook",
            "agy",
            "PreToolUse",
        ],
        &[],
    );
    // Daemon process (pid 50) and a descendant shim (pid 51) — MUST be refused (Law L9).
    proc(
        &t.processes,
        50,
        Some(1),
        500,
        "agentchatd",
        &["agentchatd"],
        &[],
    );
    proc(
        &t.processes,
        51,
        Some(50),
        510,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );
    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    script(&herdr_s).sessions = vec![session("t7", Some((100, 1_000)), &[])];
    script(&claude_s).sessions = vec![session("c1", Some((300, 3_000)), &[])];
    let host = ConnectorHost::new(t.env.clone(), vec![herdr, claude], Vec::new())
        .with_self_process(Some(ProcessRef {
            pid: Pid(50),
            started_at_ms: 500,
        }));

    // The MCP shim (pid 400) is a child of Claude (300): bound by kernel-attested ancestry
    // and merged with native `claude-code` + `herdr` under one stable EndpointId.
    let bound = host
        .bind_client(Some(Pid(400)), &ShimContext::default())
        .await;
    assert_eq!(bound, Some(endpoint_id("herdr", "t7")));
    assert!(host.endpoint(&endpoint_id("herdr", "t7")).unwrap().has_mcp);

    // Forged caller marker is ignored: standalone `agy` gets its own built-in `mcp` endpoint.
    let mut shim = ShimContext::default();
    shim.markers
        .insert("HC_TERMINAL_ID".to_string(), "t7".to_string());
    shim.cwd = Some("/work/other".to_string());
    let agy_ep = host.bind_client(Some(Pid(901)), &shim).await.unwrap();
    assert_ne!(agy_ep, endpoint_id("herdr", "t7"));
    // `/mcp` reload spawns a new shim (902) under the SAME `agy` parent (900) -> identical EndpointId!
    let agy_reloaded = host.bind_client(Some(Pid(902)), &shim).await.unwrap();
    assert_eq!(agy_reloaded, agy_ep);
    // `agentchat hook agy PreToolUse` (904) via `sh -c` (903) under `agy` (900) -> identical EndpointId!
    let agy_hook = host
        .bind_client(Some(Pid(904)), &ShimContext::default())
        .await
        .unwrap();
    assert_eq!(agy_hook, agy_ep);

    let listed = host.list().await;
    let b = listed.iter().find(|e| e.id == agy_ep).unwrap();
    assert_eq!(b.connector_id, MCP_CONNECTOR_ID);
    assert_eq!(b.runs_in, "Antigravity");
    assert!(!b.wakes_by_itself);
    assert_eq!(b.title, "other");

    // Fail closed: missing peer PID and daemon-descendant shims return `None`.
    assert_eq!(host.bind_client(None, &shim).await, None);
    assert_eq!(host.bind_client(Some(Pid(51)), &shim).await, None);

    // MCP reply correlation: a doorbell for the bound endpoint reaches exactly that session.
    let (bell, _) = cleared("Lium", "billing-api");
    let out = host
        .ring(&bound.unwrap(), bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    assert_eq!(script(&claude_s).rings[0].0, "c1");
    // Unparked MCP endpoints honestly fall through to `Queued` pull floor.
    assert_eq!(
        host.ring(&agy_ep, bell, RingMode::IdleOrQueue)
            .await
            .unwrap(),
        DeliveryOutcome::Queued
    );
}

#[tokio::test]
async fn ladder_steps_down_but_never_double_rings_uncertain() {
    let t = test_env();
    herdr_tree(&t.processes, "claude", &[("HC_TERMINAL_ID", "t7")]);
    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    script(&herdr_s).sessions = vec![session("t7", Some((100, 1_000)), &[])];
    script(&claude_s).sessions = vec![session("c1", Some((300, 3_000)), &[])];
    let host = ConnectorHost::new(t.env.clone(), vec![herdr, claude], Vec::new());
    let ep = host.list().await[0].id.clone();
    let (bell, _) = cleared("Lium", "billing-api");

    // Agent socket unavailable -> step down to Herdr terminal.send.
    script(&claude_s).ring_outcomes.insert(
        "c1".to_string(),
        Err(ConnectorError::Unavailable("socket gone".to_string())),
    );
    let out = host
        .ring(&ep, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    assert_eq!(script(&herdr_s).rings.len(), 1);

    // Uncertain mid-call: stop immediately, never ring Herdr as well.
    script(&claude_s)
        .ring_outcomes
        .insert("c1".to_string(), Ok(DeliveryOutcome::Uncertain));
    let out = host
        .ring(&ep, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert_eq!(out, DeliveryOutcome::Uncertain);
    assert_eq!(script(&herdr_s).rings.len(), 1);

    // Busy everywhere: IdleOrQueue falls to the honest MCP pull floor; IdleOnly reports busy.
    script(&claude_s).ring_outcomes.insert(
        "c1".to_string(),
        Ok(DeliveryOutcome::Refused {
            state: SessionState::Busy,
        }),
    );
    script(&herdr_s).ring_outcomes.insert(
        "t7".to_string(),
        Ok(DeliveryOutcome::Refused {
            state: SessionState::Busy,
        }),
    );
    assert_eq!(
        host.ring(&ep, bell.clone(), RingMode::IdleOrQueue)
            .await
            .unwrap(),
        DeliveryOutcome::Queued
    );
    assert_eq!(
        host.ring(&ep, bell.clone(), RingMode::IdleOnly)
            .await
            .unwrap(),
        DeliveryOutcome::Refused {
            state: SessionState::Busy
        }
    );

    // A native door that would accept is never tried while the enclosing terminal is mid-turn.
    script(&herdr_s)
        .states
        .insert("t7".to_string(), SessionState::Busy);
    script(&claude_s).ring_outcomes.insert(
        "c1".to_string(),
        Ok(DeliveryOutcome::Delivered { native_turn: None }),
    );
    let native_rings = script(&claude_s).rings.len();
    assert_eq!(
        host.ring(&ep, bell.clone(), RingMode::IdleOnly)
            .await
            .unwrap(),
        DeliveryOutcome::Refused {
            state: SessionState::Busy
        }
    );
    assert_eq!(script(&claude_s).rings.len(), native_rings);
    assert!(matches!(
        host.ring(&ep, bell, RingMode::IdleOrQueue).await.unwrap(),
        DeliveryOutcome::Delivered { .. }
    ));
}

/// #469: an `IdleOnly` notice never slips past a busy native door to a host terminal that would
/// steer it into the running turn, and a ladder of only failing doors owes no `IdleOnly` wake.
#[tokio::test]
async fn idle_only_stops_at_a_busy_door_and_never_falls_to_the_pull_floor() {
    let t = test_env();
    herdr_tree(&t.processes, "claude", &[("HC_TERMINAL_ID", "t7")]);
    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    script(&herdr_s).sessions = vec![session("t7", Some((100, 1_000)), &[])];
    script(&claude_s).sessions = vec![session("c1", Some((300, 3_000)), &[])];
    let host = ConnectorHost::new(t.env.clone(), vec![herdr, claude], Vec::new());
    let ep = host.list().await[0].id.clone();
    let (bell, _) = cleared("Lium", "billing-api");

    // The agent's own door says busy; the terminal (silent panes read as idle) would accept.
    script(&claude_s).ring_outcomes.insert(
        "c1".to_string(),
        Ok(DeliveryOutcome::Refused {
            state: SessionState::Busy,
        }),
    );
    assert_eq!(
        host.ring(&ep, bell.clone(), RingMode::IdleOnly)
            .await
            .unwrap(),
        DeliveryOutcome::Refused {
            state: SessionState::Busy
        }
    );
    assert!(script(&herdr_s).rings.is_empty());
    // A real request still steps down to the terminal.
    assert!(matches!(
        host.ring(&ep, bell.clone(), RingMode::IdleOrQueue)
            .await
            .unwrap(),
        DeliveryOutcome::Delivered { .. }
    ));
    assert_eq!(script(&herdr_s).rings.len(), 1);

    // Every door errors: nothing showed the session idle, so the notice is not queued.
    for (s, id) in [(&claude_s, "c1"), (&herdr_s, "t7")] {
        script(s).ring_outcomes.insert(
            id.to_string(),
            Err(ConnectorError::Unavailable("gone".to_string())),
        );
    }
    assert_eq!(
        host.ring(&ep, bell.clone(), RingMode::IdleOnly)
            .await
            .unwrap(),
        DeliveryOutcome::Refused {
            state: SessionState::Unknown
        }
    );
}

#[tokio::test]
async fn unknown_endpoint_and_change_stream() {
    let t = test_env();
    proc(&t.processes, 300, None, 3_000, "claude", &["claude"], &[]);
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    script(&claude_s).sessions = vec![session("c1", Some((300, 3_000)), &[])];
    let host = ConnectorHost::new(t.env.clone(), vec![claude], Vec::new());
    let mut changes = host.changes();
    host.list().await;
    let first = changes.next().await.unwrap();
    assert_eq!(first, endpoint_id("claude-code", "c1"));
    let (bell, _) = cleared("Lium", "billing-api");
    assert!(matches!(
        host.ring(&endpoint_id("x", "y"), bell, RingMode::IdleOrQueue)
            .await,
        Err(ConnectorError::SessionNotFound(_))
    ));
}

#[tokio::test]
async fn host_guard_fails_closed_on_unknown_and_probe_error() {
    let t = test_env();
    herdr_tree(&t.processes, "claude", &[("HC_TERMINAL_ID", "t7")]);
    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    script(&herdr_s).sessions = vec![session("t7", Some((100, 1_000)), &[])];
    script(&claude_s).sessions = vec![session("c1", Some((300, 3_000)), &[])];
    let host = ConnectorHost::new(t.env.clone(), vec![herdr, claude], Vec::new());
    let ep_id = endpoint_id("herdr", "t7");
    host.list().await;
    let (bell, _) = cleared("Lium", "billing-api");

    // Host guard returning Unknown must refuse live ringing rather than ringing the child agent.
    script(&herdr_s)
        .states
        .insert("t7".to_string(), SessionState::Unknown);
    let out = host
        .ring(&ep_id, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert_eq!(
        out,
        DeliveryOutcome::Refused {
            state: SessionState::Unknown
        }
    );
    assert!(script(&claude_s).rings.is_empty());
    assert!(script(&herdr_s).rings.is_empty());

    // Host guard probe returning Err must also fail closed and never ring the child agent.
    script(&herdr_s).states.clear();
    script(&herdr_s).state_errors.insert(
        "t7".to_string(),
        ConnectorError::Unavailable("hc socket down".to_string()),
    );
    let out = host
        .ring(&ep_id, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert_eq!(
        out,
        DeliveryOutcome::Refused {
            state: SessionState::Unknown
        }
    );
    assert!(script(&claude_s).rings.is_empty());
    assert!(script(&herdr_s).rings.is_empty());

    // Once the guard probe recovers and reports Idle, live delivery succeeds.
    script(&herdr_s).state_errors.clear();
    script(&herdr_s)
        .states
        .insert("t7".to_string(), SessionState::Idle);
    let out = host
        .ring(&ep_id, bell, RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    assert_eq!(script(&claude_s).rings.len(), 1);
}

#[tokio::test]
async fn bind_pid_blocks_self_controlled_env_marker_spoofing() {
    let t = test_env();
    // Legitimate `hc` server (pid 100) hosting two terminals t7 (shell 200) and t8 (shell 201).
    proc(&t.processes, 1, None, 10, "systemd", &["systemd"], &[]);
    proc(
        &t.processes,
        100,
        Some(1),
        1_000,
        "hc",
        &["hc", "server"],
        &[],
    );
    proc(
        &t.processes,
        200,
        Some(100),
        2_000,
        "zsh",
        &["zsh"],
        &[("HC_TERMINAL_ID", "t7")],
    );
    proc(
        &t.processes,
        350,
        Some(200),
        3_500,
        "custom-agent",
        &["custom-agent"],
        &[],
    );
    proc(
        &t.processes,
        450,
        Some(350),
        4_500,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );
    proc(
        &t.processes,
        201,
        Some(100),
        2_001,
        "zsh",
        &["zsh"],
        &[("HC_TERMINAL_ID", "t8")],
    );
    proc(
        &t.processes,
        460,
        Some(201),
        4_600,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );

    // Hostile external process (pid 950) outside `hc`, spoofing HC_TERMINAL_ID=t7 in its own env.
    proc(
        &t.processes,
        950,
        Some(1),
        9_500,
        "spoof-mcp",
        &["spoof-mcp"],
        &[("HC_TERMINAL_ID", "t7")],
    );
    // Hostile external wrapper (pid 951, env HC_TERMINAL_ID=t7) spawning child (pid 952).
    proc(
        &t.processes,
        951,
        Some(1),
        9_510,
        "wrapper",
        &["wrapper"],
        &[("HC_TERMINAL_ID", "t7")],
    );
    proc(
        &t.processes,
        952,
        Some(951),
        9_520,
        "spoof-child",
        &["spoof-child"],
        &[],
    );
    // Hostile external process spoofing T3CODE_THREAD_ID for a host with no host_process.
    proc(
        &t.processes,
        953,
        Some(1),
        9_530,
        "spoof-t3",
        &["spoof-t3"],
        &[("T3CODE_THREAD_ID", "th-1")],
    );

    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    let (t3, t3_s) = fake("t3code", ConnectorRole::Host, DoorKind::HostRpc, true);
    script(&herdr_s).sessions = vec![
        session("t7", Some((100, 1_000)), &[("foreground_pid", json!(350))]),
        session("t8", Some((100, 1_000)), &[]),
    ];
    script(&t3_s).sessions = vec![session("th-1", None, &[])];

    let host = ConnectorHost::new(t.env.clone(), vec![herdr, t3], Vec::new());
    host.list().await;

    let t7_id = endpoint_id("herdr", "t7");
    let t8_id = endpoint_id("herdr", "t8");
    let th1_id = endpoint_id("t3code", "th-1");

    // Confirmed by host-reported foreground PID (350 is ancestor of 450).
    assert_eq!(
        host.bind_client(Some(Pid(450)), &ShimContext::default())
            .await,
        Some(t7_id.clone())
    );
    // Confirmed by enclosing host_process (100 is ancestor of 460) + marker disambiguating t8.
    assert_eq!(
        host.bind_client(Some(Pid(460)), &ShimContext::default())
            .await,
        Some(t8_id.clone())
    );

    // Every unenclosed spoofing caller MUST fall back to an isolated pull-only baseline endpoint.
    for spoof_pid in [Pid(950), Pid(952), Pid(953)] {
        let bound = host
            .bind_client(Some(spoof_pid), &ShimContext::default())
            .await
            .unwrap();
        assert_ne!(bound, t7_id, "pid {} must not hijack t7", spoof_pid.0);
        assert_ne!(bound, t8_id, "pid {} must not hijack t8", spoof_pid.0);
        assert_ne!(bound, th1_id, "pid {} must not hijack th-1", spoof_pid.0);
        assert!(
            bound.0.starts_with("ep_mcp_"),
            "expected isolated built-in mcp endpoint, got {}",
            bound.0
        );
    }
}

#[tokio::test]
async fn distinct_punctuation_and_unicode_native_ids_do_not_collide_in_graph() {
    let t = test_env();
    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    script(&herdr_s).sessions = vec![
        session("team:alpha", None, &[]),
        session("team/alpha", None, &[]),
        session("team-alpha", None, &[]),
        session("α", None, &[]),
        session("β", None, &[]),
    ];
    let host = ConnectorHost::new(t.env.clone(), vec![herdr], Vec::new());
    let listed = host.list().await;
    assert_eq!(
        listed.len(),
        5,
        "all 5 distinct native ids must remain distinct endpoints: {listed:?}"
    );
}

#[tokio::test]
async fn discover_resolves_git_repo_root_from_cwd_for_standard_repo_and_worktree() {
    let t = test_env();
    let root = t.env.state_dir.join("repos");

    // 1. Standard git repository with `.git/HEAD` and nested subdir.
    let std_repo = root.join("billing-api");
    let std_subdir = std_repo.join("src").join("billing");
    std::fs::create_dir_all(std_repo.join(".git")).unwrap();
    std::fs::write(std_repo.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::create_dir_all(&std_subdir).unwrap();
    let std_repo_canon = std::fs::canonicalize(&std_repo).unwrap();

    // 2. Git worktree with `.git` file (not directory) and nested subdir.
    let wt_repo = root.join("payments-wt");
    let wt_subdir = wt_repo.join("crates").join("core");
    std::fs::create_dir_all(&wt_subdir).unwrap();
    std::fs::write(wt_repo.join(".git"), "gitdir: ../.git/worktrees/payments\n").unwrap();
    let wt_repo_canon = std::fs::canonicalize(&wt_repo).unwrap();

    // 3. Plain non-git directory.
    let plain_dir = root.join("scratch");
    std::fs::create_dir_all(&plain_dir).unwrap();

    let (claude, claude_s) = fake("claude-code", ConnectorRole::Agent, DoorKind::Hooks, false);
    let mut s1 = session("s-std", None, &[]);
    s1.cwd = Some(std_subdir.clone());
    s1.repo_root = None;
    let mut s2 = session("s-wt", None, &[]);
    s2.cwd = Some(wt_subdir.clone());
    s2.repo_root = None;
    let mut s3 = session("s-plain", None, &[]);
    s3.cwd = Some(plain_dir.clone());
    s3.repo_root = None;
    script(&claude_s).sessions = vec![s1, s2, s3];

    let host = ConnectorHost::new(t.env.clone(), vec![claude], Vec::new());
    let listed = host.list().await;

    let ep_std = listed
        .iter()
        .find(|e| e.id == endpoint_id("claude-code", "s-std"))
        .unwrap();
    assert_eq!(ep_std.repo_root.as_deref(), Some(std_repo_canon.as_path()));

    let ep_wt = listed
        .iter()
        .find(|e| e.id == endpoint_id("claude-code", "s-wt"))
        .unwrap();
    assert_eq!(ep_wt.repo_root.as_deref(), Some(wt_repo_canon.as_path()));

    let ep_plain = listed
        .iter()
        .find(|e| e.id == endpoint_id("claude-code", "s-plain"))
        .unwrap();
    assert_eq!(ep_plain.repo_root, None);
}

#[tokio::test]
async fn context_note_and_wake_path_refresh_on_cold_cache() {
    let t = test_env();
    let (codex, codex_s) = fake("codex", ConnectorRole::Agent, DoorKind::HostRpc, false);
    script(&codex_s).sessions = vec![session("c1", None, &[])];

    // Fresh ConnectorHost with NO prior `list()` / `refresh()` call.
    let host = ConnectorHost::new(t.env.clone(), vec![codex], Vec::new());
    let ep_id = endpoint_id("codex", "c1");

    // `wake_path`, `context`, and `note` must each succeed on cold cache.
    assert_eq!(
        host.wake_path(&ep_id).await,
        agentchat_ipc_contract::WakePath::Native
    );

    let host2 = {
        let (codex2, codex2_s) = fake("codex", ConnectorRole::Agent, DoorKind::HostRpc, false);
        script(&codex2_s).sessions = vec![session("c2", None, &[])];
        ConnectorHost::new(t.env.clone(), vec![codex2], Vec::new())
    };
    let ep2 = endpoint_id("codex", "c2");
    let ctx = host2.context(&ep2, 4096).await.unwrap();
    assert!(!ctx.excerpts.is_empty());

    let host3 = {
        let (codex3, codex3_s) = fake("codex", ConnectorRole::Agent, DoorKind::HostRpc, false);
        script(&codex3_s).sessions = vec![session("c3", None, &[])];
        (
            ConnectorHost::new(t.env.clone(), vec![codex3], Vec::new()),
            codex3_s,
        )
    };
    let ep3 = endpoint_id("codex", "c3");
    let (_, note) = cleared("Alice", "billing");
    let out = host3.0.note(&ep3, note).await.unwrap();
    assert_eq!(out, DeliveryOutcome::Queued);
    assert_eq!(script(&host3.1).notes.len(), 1);
}

#[tokio::test]
async fn codex_app_server_merges_mcp_and_hooks_with_tui_and_blocks_spoofing() {
    let t = test_env();
    proc(&t.processes, 1, None, 10, "systemd", &["systemd"], &[]);
    // Shared Codex app-server daemon (pid 500) spawns `agentchat-mcp` (600) and `agentchat hook` (601).
    proc(
        &t.processes,
        500,
        Some(1),
        5_000,
        "codex",
        &[
            "codex",
            "app-server",
            "--listen",
            "unix://",
            "--managed-daemon",
        ],
        &[],
    );
    proc(
        &t.processes,
        600,
        Some(500),
        6_000,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );
    proc(
        &t.processes,
        601,
        Some(500),
        6_010,
        "agentchat",
        &["agentchat", "hook", "codex", "PreToolUse"],
        &[],
    );
    // Two distinct Codex TUI terminals (301 and 302) in the SAME repo directory.
    proc(&t.processes, 301, Some(1), 3_010, "codex", &["codex"], &[]);
    proc(&t.processes, 302, Some(1), 3_020, "codex", &["codex"], &[]);
    // Hostile unenclosed process (999) trying to spoof CODEX_SESSION_ID.
    proc(
        &t.processes,
        999,
        Some(1),
        9_990,
        "spoof-mcp",
        &["spoof-mcp"],
        &[],
    );

    let (codex, codex_s) = fake("codex", ConnectorRole::Agent, DoorKind::LocalSocket, false);
    let mut s_a = session(
        "01a26122-aaaa-7000-8000-000000000001",
        Some((301, 3_010)),
        &[
            ("thread_id", json!("01a26122-aaaa-7000-8000-000000000001")),
            ("shared_parent_pid", json!(500)),
            ("shared_parent_started_at_ms", json!(5_000)),
        ],
    );
    s_a.cwd = Some(std::path::PathBuf::from("/work/billing"));
    let mut s_b = session(
        "01a26122-bbbb-7000-8000-000000000002",
        Some((302, 3_020)),
        &[
            ("thread_id", json!("01a26122-bbbb-7000-8000-000000000002")),
            ("shared_parent_pid", json!(500)),
            ("shared_parent_started_at_ms", json!(5_000)),
        ],
    );
    s_b.cwd = Some(std::path::PathBuf::from("/work/billing"));
    script(&codex_s).sessions = vec![s_a, s_b];

    let host = ConnectorHost::new(t.env.clone(), vec![codex], Vec::new());
    let ep_a = endpoint_id("codex", "01a26122-aaaa-7000-8000-000000000001");
    let ep_b = endpoint_id("codex", "01a26122-bbbb-7000-8000-000000000002");

    // 1. Shared `agentchat-mcp` (pid 600, ppid 500) carrying runtime thread_id binds to exact thread A.
    let mut shim_a = ShimContext {
        cwd: Some("/work/billing".into()),
        markers: std::collections::BTreeMap::new(),
    };
    shim_a.markers.insert(
        "CODEX_SESSION_ID".into(),
        "01a26122-aaaa-7000-8000-000000000001".into(),
    );
    assert_eq!(
        host.bind_client(Some(Pid(600)), &shim_a).await,
        Some(ep_a.clone())
    );
    assert!(host.endpoint(&ep_a).unwrap().has_mcp);
    assert!(host.endpoint(&ep_a).unwrap().wakes_by_itself);

    // 2. Same `agentchat-mcp` (or hook pid 601 under app-server 500) carrying thread B binds strictly to B.
    let mut shim_b = ShimContext {
        cwd: Some("/work/billing".into()),
        markers: std::collections::BTreeMap::new(),
    };
    shim_b.markers.insert(
        "CODEX_SESSION_ID".into(),
        "01a26122-bbbb-7000-8000-000000000002".into(),
    );
    assert_eq!(
        host.bind_client(Some(Pid(601)), &shim_b).await,
        Some(ep_b.clone())
    );

    // 3. No duplicate `ep_mcp_` endpoints were left dangling for either Codex session.
    let listed = host.list().await;
    assert_eq!(
        listed.len(),
        2,
        "must merge without duplicate mcp endpoints: {listed:?}"
    );
    assert!(
        listed
            .iter()
            .all(|e| e.wakes_by_itself && e.connector_id == "codex")
    );

    // 4. Ringing `ep_b` wakes thread B directly through `codex`.
    let (bell, _) = cleared("Alice", "billing");
    let out = host.ring(&ep_b, bell, RingMode::IdleOrQueue).await.unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    assert_eq!(
        script(&codex_s).rings[0].0,
        "01a26122-bbbb-7000-8000-000000000002"
    );

    // 5. Law L9: external unenclosed process forging CODEX_SESSION_ID CANNOT hijack ep_a or ep_b.
    let spoof_ep = host.bind_client(Some(Pid(999)), &shim_a).await.unwrap();
    assert_ne!(spoof_ep, ep_a);
    assert_ne!(spoof_ep, ep_b);
    assert!(spoof_ep.0.starts_with("ep_mcp_"));
}

#[tokio::test]
async fn codex_no_daemon_hook_persists_kernel_attested_session_mapping_only_for_tui_children() {
    let t = test_env();
    proc(&t.processes, 1, None, 10, "systemd", &["systemd"], &[]);
    proc(
        &t.processes,
        410,
        Some(1),
        4_100,
        "codex",
        &["codex", "--no-daemon"],
        &[],
    );
    proc(
        &t.processes,
        411,
        Some(410),
        4_110,
        "agentchat",
        &["agentchat", "hook", "codex", "SessionStart"],
        &[],
    );
    proc(
        &t.processes,
        998,
        Some(1),
        9_980,
        "spoof-hook",
        &["spoof-hook"],
        &[],
    );

    let host = ConnectorHost::new(t.env.clone(), Vec::new(), Vec::new());
    let mut shim = ShimContext {
        cwd: Some("/work/nd".into()),
        markers: std::collections::BTreeMap::new(),
    };
    shim.markers.insert(
        "CODEX_SESSION_ID".into(),
        "01a26122-cccc-7000-8000-000000000003".into(),
    );

    // External spoofer writes nothing.
    let _ = host.bind_client(Some(Pid(998)), &shim).await;
    assert!(
        !t.env
            .state_dir
            .join("codex/sessions/998-9980.json")
            .exists()
    );

    // Kernel-attested child of `--no-daemon` codex TUI (410) writes the attested mapping.
    let _ = host.bind_client(Some(Pid(411)), &shim).await;
    let raw = std::fs::read_to_string(t.env.state_dir.join("codex/sessions/410-4100.json"))
        .expect("attested codex hook session file");
    let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed["pid"], 410);
    assert_eq!(parsed["started_at_ms"], 4100);
    assert_eq!(parsed["thread_id"], "01a26122-cccc-7000-8000-000000000003");
}

#[tokio::test]
async fn cached_list_avoids_refresh_and_unchanged_refresh_emits_no_change_events() {
    let t = test_env();
    proc(&t.processes, 300, None, 3_000, "claude", &["claude"], &[]);
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    script(&claude_s).sessions = vec![session("c1", Some((300, 3_000)), &[])];
    let host = ConnectorHost::new(t.env.clone(), vec![claude], Vec::new());
    let mut changes = host.changes();

    // First refresh emits the newly discovered endpoint.
    let first = host.list().await;
    assert_eq!(first.len(), 1);
    assert_eq!(
        changes.next().await.unwrap(),
        endpoint_id("claude-code", "c1")
    );

    // cached_list returns the cached snapshot without re-running connector discovery.
    script(&claude_s).sessions.clear();
    let cached = host.cached_list().await;
    assert_eq!(cached, first, "cached_list must not trigger refresh()");

    // Restore identical session and re-refresh -> zero spurious change notifications.
    script(&claude_s).sessions = vec![session("c1", Some((300, 3_000)), &[])];
    let second = host.list().await;
    assert_eq!(second, first);
    let spurious = tokio::time::timeout(std::time::Duration::from_millis(50), changes.next()).await;
    assert!(
        spurious.is_err(),
        "unchanged normalized endpoint metadata must not emit change events"
    );
}
