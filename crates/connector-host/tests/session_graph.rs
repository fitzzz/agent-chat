//! SessionGraph ancestry dedupe, wake ladder, and kernel-PID MCP binding (PLAN §7.2).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration-test helpers outside #[test] fns"
)]

mod support;

use agentchat_connector_api::{
    ConnectorError, ConnectorRole, DeliveryOutcome, DoorKind, RingMode, SessionState,
};
use agentchat_connector_host::{ConnectorHost, MCP_BASELINE_ID, endpoint_id};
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
async fn kernel_pid_mcp_binding_and_honest_baseline_fallback() {
    let t = test_env();
    herdr_tree(&t.processes, "claude", &[("HC_TERMINAL_ID", "t7")]);
    proc(
        &t.processes,
        900,
        None,
        9_000,
        "cursor-agent",
        &["cursor-agent"],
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
    let host = ConnectorHost::new(t.env.clone(), vec![herdr, claude], Vec::new());

    // The MCP shim (pid 400) is a child of Claude (300): bound by kernel-attested ancestry.
    let bound = host
        .bind_client(Some(Pid(400)), &ShimContext::default())
        .await;
    assert_eq!(bound, Some(endpoint_id("herdr", "t7")));

    // A forged caller marker is ignored: the unknown pid 900 gets an honest pull-only endpoint.
    let mut shim = ShimContext::default();
    shim.markers
        .insert("HC_TERMINAL_ID".to_string(), "t7".to_string());
    shim.cwd = Some("/work/other".to_string());
    let baseline = host.bind_client(Some(Pid(900)), &shim).await.unwrap();
    assert_ne!(baseline, endpoint_id("herdr", "t7"));
    let listed = host.list().await;
    let b = listed.iter().find(|e| e.id == baseline).unwrap();
    assert_eq!(b.connector_id, MCP_BASELINE_ID);
    assert!(!b.wakes_by_itself);
    assert_eq!(b.title, "other");

    // Unattested peers also get a pull-only endpoint, never someone else's session.
    let anon = host.bind_client(None, &shim).await.unwrap();
    assert!(anon.0.starts_with("ep_mcp-baseline_anon"));

    // MCP reply correlation: a doorbell for the bound endpoint reaches exactly that session.
    let (bell, _) = cleared("Lium", "billing-api");
    let out = host
        .ring(&bound.unwrap(), bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    assert_eq!(script(&claude_s).rings[0].0, "c1");
    // Pull-only endpoints are honestly queued for `inbox`.
    assert_eq!(
        host.ring(&baseline, bell, RingMode::IdleOrQueue)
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
        host.ring(&ep, bell, RingMode::IdleOnly).await.unwrap(),
        DeliveryOutcome::Refused {
            state: SessionState::Busy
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
