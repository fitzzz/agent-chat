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
            bound.0.starts_with("ep_mcp-baseline_"),
            "expected pull-only baseline, got {}",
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
async fn wake_pid_binds_per_turn_acp_child_to_same_endpoint_and_preserves_display_name() {
    let t = test_env();
    // Interactive `agy` (pid 300) and its MCP shim (pid 301).
    proc(&t.processes, 300, None, 3_000, "agy", &["agy"], &[]);
    proc(
        &t.processes,
        301,
        Some(300),
        3_100,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );
    // Daemon-spawned per-turn `agy acp --stdio` child (pid 400) and its MCP shim (pid 401).
    proc(
        &t.processes,
        400,
        None,
        4_000,
        "agy",
        &["agy", "acp", "--stdio"],
        &[],
    );
    proc(
        &t.processes,
        401,
        Some(400),
        4_100,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );

    let (acp, acp_s) = fake("acp", ConnectorRole::Agent, DoorKind::AcpStdio, false);
    script(&acp_s).sessions = vec![session(
        "antigravity:conv-1",
        Some((300, 3_000)),
        &[
            ("agent_display", json!("Antigravity")),
            ("wake_pid", json!(400)),
        ],
    )];

    let host = ConnectorHost::new(t.env.clone(), vec![acp], Vec::new());
    let listed = host.list().await;
    assert_eq!(listed.len(), 1);
    let expected_id = endpoint_id("acp", "antigravity:conv-1");
    assert_eq!(listed[0].id, expected_id);
    assert_eq!(listed[0].runs_in, "Antigravity");
    assert!(listed[0].wakes_by_itself);

    // Interactive TUI's MCP shim binds to the ACP endpoint.
    assert_eq!(
        host.bind_client(Some(Pid(301)), &ShimContext::default())
            .await,
        Some(expected_id.clone())
    );
    // Per-turn wake child's MCP shim binds to the EXACT SAME ACP endpoint.
    assert_eq!(
        host.bind_client(Some(Pid(401)), &ShimContext::default())
            .await,
        Some(expected_id)
    );
}

#[tokio::test]
async fn acp_in_herdr_prefers_herdr_before_acp_while_standalone_acp_keeps_acp_ladder() {
    let t = test_env();
    // `agy` inside Herdr terminal t7 (pid 300 under zsh 200 under hc 100).
    herdr_tree(&t.processes, "agy", &[("HC_TERMINAL_ID", "t7")]);
    // Standalone bare `agy` outside Herdr (pid 600).
    proc(&t.processes, 600, Some(1), 6_000, "agy", &["agy"], &[]);

    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    let (acp, acp_s) = fake("acp", ConnectorRole::Agent, DoorKind::AcpStdio, false);
    script(&herdr_s).sessions = vec![session(
        "t7",
        Some((100, 1_000)),
        &[("foreground_pid", json!(300))],
    )];
    script(&acp_s).sessions = vec![
        session(
            "antigravity:in-herdr",
            Some((300, 3_000)),
            &[
                ("agent_display", json!("Antigravity")),
                ("acp_resumable", json!(true)),
            ],
        ),
        session(
            "antigravity:bare",
            Some((600, 6_000)),
            &[
                ("agent_display", json!("Antigravity")),
                ("acp_resumable", json!(true)),
            ],
        ),
    ];

    let host = ConnectorHost::new(t.env.clone(), vec![herdr, acp], Vec::new());
    let listed = host.list().await;
    assert_eq!(
        listed.len(),
        2,
        "expected 1 merged + 1 standalone: {listed:?}"
    );

    let merged_id = endpoint_id("herdr", "t7");
    let merged = host.endpoint(&merged_id).unwrap();
    assert_eq!(merged.guard.as_ref().unwrap().connector_id, "herdr");
    let merged_order: Vec<&str> = merged
        .ladder
        .iter()
        .map(|m| m.connector_id.as_str())
        .collect();
    assert_eq!(merged_order, ["herdr", "acp"]);

    let bare_id = endpoint_id("acp", "antigravity:bare");
    let bare = host.endpoint(&bare_id).unwrap();
    assert!(bare.guard.is_none());
    let bare_order: Vec<&str> = bare
        .ladder
        .iter()
        .map(|m| m.connector_id.as_str())
        .collect();
    assert_eq!(bare_order, ["acp"]);

    // Idle Herdr tab: live delivery goes to `herdr` first (zero ACP background spawn).
    let (bell, _) = cleared("Fitz", "agent-chat");
    let out = host
        .ring(&merged_id, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    assert_eq!(script(&herdr_s).rings.len(), 1);
    assert!(script(&acp_s).rings.is_empty());

    // If Herdr door is unavailable, step down to ACP fallback.
    script(&herdr_s).ring_outcomes.insert(
        "t7".to_string(),
        Err(ConnectorError::Unavailable(
            "hc send unavailable".to_string(),
        )),
    );
    let out = host
        .ring(&merged_id, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    assert_eq!(script(&acp_s).rings.len(), 1);
    assert_eq!(script(&acp_s).rings[0].0, "antigravity:in-herdr");

    // Standalone bare ACP still rings ACP directly.
    let out = host
        .ring(&bare_id, bell, RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    assert_eq!(script(&acp_s).rings.len(), 2);
    assert_eq!(script(&acp_s).rings[1].0, "antigravity:bare");
}
