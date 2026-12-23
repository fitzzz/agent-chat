//! Unified 6-step Live MCP priority ladder, listener state machine, multi-window anchoring,
//! daemon-descendant refusal, Claude channel cmdline verification, and compat step-down tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration-test helpers outside #[test] fns"
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use agentchat_connector_api::{
    CompatAction, CompatEntry, ConnectorError, ConnectorRole, DeliveryOutcome, DoorKind, RingMode,
    SessionState, VerifiedCompatFeed,
};
use agentchat_connector_host::{ConnectorHost, MCP_CONNECTOR_ID, endpoint_id};
use agentchat_ipc_contract::{ListenerKind, ShimContext, WakePath};
use agentchat_platform_api::Pid;
use agentchat_ports::{Endpoints, ListenerWake};
use agentchat_protocol::Timestamp;
use futures_util::StreamExt as _;
use semver::VersionReq;
use serde_json::json;
use support::custody::{cleared, proc, test_env};
use support::fake::{fake, script, session};

#[tokio::test]
async fn single_writer_suppresses_live_mcp_listener() {
    let t = test_env();
    proc(&t.processes, 50, None, 500, "paseo", &["paseo"], &[]);
    proc(
        &t.processes,
        60,
        Some(50),
        600,
        "claude",
        &["claude"],
        &[("PASEO_AGENT_ID", "agent-9")],
    );
    proc(
        &t.processes,
        61,
        Some(60),
        610,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );
    let (paseo, paseo_s) = fake("paseo", ConnectorRole::Host, DoorKind::HostRpc, true);
    script(&paseo_s).sessions = vec![session("agent-9", Some((50, 500)), &[])];

    let host = ConnectorHost::new(t.env.clone(), vec![paseo], Vec::new());
    let ep = host
        .bind_client(Some(Pid(61)), &ShimContext::default())
        .await
        .unwrap();
    assert_eq!(ep, endpoint_id("paseo", "agent-9"));
    assert_eq!(host.wake_path(&ep).await, WakePath::Native);

    let err = host
        .attach_listener(&ep, Some(Pid(61)), ListenerKind::ToolResult)
        .await
        .unwrap_err();
    assert!(matches!(err, ConnectorError::Unavailable(_)));
}

#[tokio::test]
async fn unified_ladder_precedence_guards_gone_and_uncertain() {
    let t = test_env();
    proc(&t.processes, 1, None, 10, "systemd", &["systemd"], &[]);
    proc(&t.processes, 100, Some(1), 1_000, "hc", &["hc"], &[]);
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
        300,
        Some(200),
        3_000,
        "claude",
        &["claude"],
        &[("HC_TERMINAL_ID", "t7")],
    );
    proc(
        &t.processes,
        400,
        Some(300),
        4_000,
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
    script(&herdr_s).sessions = vec![session(
        "t7",
        Some((100, 1_000)),
        &[("foreground_pid", json!(300))],
    )];
    script(&claude_s).sessions = vec![session("c1", Some((300, 3_000)), &[])];

    let host = Arc::new(
        ConnectorHost::new(t.env.clone(), vec![herdr, claude], Vec::new())
            .with_listener_accept_timeout(Duration::from_millis(80))
            .with_wake_grace(Duration::from_secs(30)),
    );
    let ep = host
        .bind_client(Some(Pid(400)), &ShimContext::default())
        .await
        .unwrap();
    assert_eq!(ep, endpoint_id("herdr", "t7"));
    let (bell, _) = cleared("Lium", "billing-api");

    // 1. LiveListener beats native agent door and Herdr, AND succeeds even when Herdr reports
    //    `HumanDrafting` (MCP tool completion never writes PTY stdin).
    script(&herdr_s)
        .states
        .insert("t7".to_string(), SessionState::HumanDrafting);
    let mut listener = host
        .attach_listener(&ep, Some(Pid(400)), ListenerKind::ToolResult)
        .await
        .unwrap();
    let h1 = Arc::clone(&host);
    let ep1 = ep.clone();
    let b1 = bell.clone();
    let ring_task = tokio::spawn(async move { h1.ring(&ep1, b1, RingMode::IdleOrQueue).await });
    let wake = listener.wakes.next().await.unwrap();
    match wake {
        ListenerWake::Doorbell { bell: got, accept } => {
            assert_eq!(got.get().render(), bell.get().render());
            accept(true);
        }
        ListenerWake::Superseded => panic!("unexpected superseded"),
    }
    let out = ring_task.await.unwrap().unwrap();
    assert_eq!(out, DeliveryOutcome::Delivered { native_turn: None });
    assert!(script(&claude_s).rings.is_empty());
    assert!(script(&herdr_s).rings.is_empty());

    // 2. `Blocked` DOES block LiveListener (active permission prompt).
    let _listener2 = host
        .attach_listener(&ep, Some(Pid(400)), ListenerKind::ToolResult)
        .await
        .unwrap();
    script(&herdr_s)
        .states
        .insert("t7".to_string(), SessionState::Blocked);
    let out = host
        .ring(&ep, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert_eq!(
        out,
        DeliveryOutcome::Refused {
            state: SessionState::Blocked
        }
    );

    // 3. `accept(false)` (`Offer::Gone`) steps down cleanly to native `claude-code` door.
    script(&herdr_s)
        .states
        .insert("t7".to_string(), SessionState::Idle);
    let mut listener3 = host
        .attach_listener(&ep, Some(Pid(400)), ListenerKind::ToolResult)
        .await
        .unwrap();
    let h3 = Arc::clone(&host);
    let ep3 = ep.clone();
    let b3 = bell.clone();
    let ring_task = tokio::spawn(async move { h3.ring(&ep3, b3, RingMode::IdleOrQueue).await });
    if let Some(ListenerWake::Doorbell { accept, .. }) = listener3.wakes.next().await {
        accept(false);
    }
    let out = ring_task.await.unwrap().unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    assert_eq!(script(&claude_s).rings.len(), 1);

    // 4. Timeout / dropped accept (`Offer::Uncertain`) STOPS IMMEDIATELY — never rings Step 2!
    let mut listener4 = host
        .attach_listener(&ep, Some(Pid(400)), ListenerKind::ToolResult)
        .await
        .unwrap();
    let h4 = Arc::clone(&host);
    let ep4 = ep.clone();
    let b4 = bell.clone();
    let ring_task = tokio::spawn(async move { h4.ring(&ep4, b4, RingMode::IdleOrQueue).await });
    if let Some(ListenerWake::Doorbell { accept, .. }) = listener4.wakes.next().await {
        drop(accept); // Drop without calling accept -> Uncertain
    }
    let out = ring_task.await.unwrap().unwrap();
    assert_eq!(out, DeliveryOutcome::Uncertain);
    assert_eq!(
        script(&claude_s).rings.len(),
        1,
        "Uncertain must NEVER step down to another rung"
    );
}

#[tokio::test]
async fn concurrency_coalescing_and_single_grace_re_ring() {
    let t = test_env();
    proc(&t.processes, 300, None, 3_000, "claude", &["claude"], &[]);
    proc(
        &t.processes,
        301,
        Some(300),
        3_100,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    script(&claude_s).sessions = vec![session("c1", Some((300, 3_000)), &[])];

    let host = Arc::new(
        ConnectorHost::new(t.env.clone(), vec![claude], Vec::new())
            .with_wake_grace(Duration::from_millis(60)),
    );
    let ep = host
        .bind_client(Some(Pid(301)), &ShimContext::default())
        .await
        .unwrap();
    let mut listener = host
        .attach_listener(&ep, Some(Pid(301)), ListenerKind::ToolResult)
        .await
        .unwrap();

    // Consumer accepts exactly the first wake and does NOT re-park (simulating slow agent).
    let consumer = tokio::spawn(async move {
        let mut delivered = 0usize;
        if let Some(ListenerWake::Doorbell { accept, .. }) = listener.wakes.next().await {
            accept(true);
            delivered += 1;
        }
        delivered
    });

    // Fire 100 concurrent rings: first delivers to listener, next 99 coalesce while Waking!
    let mut handles = Vec::new();
    for i in 0..100 {
        let h = Arc::clone(&host);
        let ep_c = ep.clone();
        let (bell, _) = cleared("Lium", &format!("thread-{i}"));
        handles.push(tokio::spawn(async move {
            h.ring(&ep_c, bell, RingMode::IdleOrQueue).await.unwrap()
        }));
    }
    let mut delivered_count = 0usize;
    let mut queued_count = 0usize;
    for handle in handles {
        match handle.await.unwrap() {
            DeliveryOutcome::Delivered { .. } => delivered_count += 1,
            DeliveryOutcome::Queued => queued_count += 1,
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    assert_eq!(delivered_count, 1);
    assert_eq!(queued_count, 99);
    assert_eq!(consumer.await.unwrap(), 1);
    // While inside grace window, native door has NOT been rung.
    assert!(script(&claude_s).rings.is_empty());

    // After wake_grace expires without re-parking, retained bell rings Step 2 ONCE.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        script(&claude_s).rings.len(),
        1,
        "grace expiry must run at most one Step-2 re-ring"
    );
}

#[tokio::test]
async fn multi_window_ide_and_standalone_isolation_and_pruning() {
    let t = test_env();
    // Two standalone `agy` tabs in the SAME repo -> distinct EndpointIds.
    proc(&t.processes, 100, None, 1_000, "agy", &["agy"], &[]);
    proc(
        &t.processes,
        101,
        Some(100),
        1_100,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );
    proc(&t.processes, 200, None, 2_000, "agy", &["agy"], &[]);
    proc(
        &t.processes,
        201,
        Some(200),
        2_100,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );

    // One Cursor IDE process hosting two windows in different repos -> distinct EndpointIds!
    proc(&t.processes, 500, None, 5_000, "cursor", &["cursor"], &[]);
    proc(
        &t.processes,
        501,
        Some(500),
        5_100,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );
    proc(
        &t.processes,
        502,
        Some(500),
        5_200,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );

    let host = ConnectorHost::new(t.env.clone(), Vec::new(), Vec::new());

    let same_repo = ShimContext {
        cwd: Some("/work/shared".to_string()),
        ..ShimContext::default()
    };
    let agy_a = host.bind_client(Some(Pid(101)), &same_repo).await.unwrap();
    let agy_b = host.bind_client(Some(Pid(201)), &same_repo).await.unwrap();
    assert_ne!(
        agy_a, agy_b,
        "two standalone agy tabs in same repo must get isolated EndpointIds"
    );

    let cursor_a = host
        .bind_client(
            Some(Pid(501)),
            &ShimContext {
                cwd: Some("/work/repo-alpha".to_string()),
                ..ShimContext::default()
            },
        )
        .await
        .unwrap();
    let cursor_b = host
        .bind_client(
            Some(Pid(502)),
            &ShimContext {
                cwd: Some("/work/repo-beta".to_string()),
                ..ShimContext::default()
            },
        )
        .await
        .unwrap();
    assert_ne!(
        cursor_a, cursor_b,
        "two Cursor windows with distinct cwds must get isolated EndpointIds"
    );

    // Truthful WakePath & wakes_by_itself lifecycle on standalone MCP session.
    assert_eq!(host.wake_path(&agy_a).await, WakePath::NextTurn);
    let summary_before = host
        .list()
        .await
        .into_iter()
        .find(|s| s.id == agy_a)
        .unwrap();
    assert!(!summary_before.wakes_by_itself);

    let listener = host
        .attach_listener(&agy_a, Some(Pid(101)), ListenerKind::ToolResult)
        .await
        .unwrap();
    assert_eq!(host.wake_path(&agy_a).await, WakePath::Listening);
    let summary_parked = host
        .list()
        .await
        .into_iter()
        .find(|s| s.id == agy_a)
        .unwrap();
    assert!(summary_parked.wakes_by_itself);
    drop(listener);
    assert_eq!(host.wake_path(&agy_a).await, WakePath::NextTurn);

    // Stale dead anchors are pruned on refresh().
    t.processes.remove(Pid(200));
    t.processes.remove(Pid(201));
    let after = host.list().await;
    assert!(
        !after.iter().any(|s| s.id == agy_b),
        "dead MCP anchor must be pruned on refresh"
    );
}

#[tokio::test]
async fn claude_channel_cmdline_verification_and_compat_step_down() {
    let t = test_env();
    // Claude WITHOUT --channels flag.
    proc(&t.processes, 100, None, 1_000, "claude", &["claude"], &[]);
    proc(
        &t.processes,
        101,
        Some(100),
        1_100,
        "agentchat-mcp",
        &["agentchat-mcp", "--claude-channel"],
        &[],
    );
    // Claude WITH --dangerously-load-development-channels server:agent-chat.
    proc(
        &t.processes,
        200,
        None,
        2_000,
        "claude",
        &[
            "claude",
            "--dangerously-load-development-channels",
            "server:agent-chat",
        ],
        &[],
    );
    proc(
        &t.processes,
        201,
        Some(200),
        2_100,
        "agentchat-mcp",
        &["agentchat-mcp", "--claude-channel"],
        &[],
    );

    let clock = Arc::new(agentchat_testkit::FakeClock::new(10_000));
    let host = ConnectorHost::new(t.env.clone(), Vec::new(), Vec::new()).with_clock(clock);

    let ep_plain = host
        .bind_client(Some(Pid(101)), &ShimContext::default())
        .await
        .unwrap();
    let ep_chan = host
        .bind_client(Some(Pid(201)), &ShimContext::default())
        .await
        .unwrap();

    // Unverified claude process MUST be refused Channel attach.
    assert!(matches!(
        host.attach_listener(&ep_plain, Some(Pid(101)), ListenerKind::Channel)
            .await,
        Err(ConnectorError::Unavailable(_))
    ));
    // Verified claude process IS allowed Channel attach.
    let _chan_listener = host
        .attach_listener(&ep_chan, Some(Pid(201)), ListenerKind::Channel)
        .await
        .unwrap();
    assert_eq!(host.wake_path(&ep_chan).await, WakePath::Listening);

    // Compat feed disabling `mcp-live-listen` rejects new ToolResult attach and steps down cleanly!
    let feed = VerifiedCompatFeed {
        sequence: 1,
        issued_at: Timestamp(5_000),
        expires_at: Timestamp(90_000),
        entries: vec![CompatEntry {
            connector_id: MCP_CONNECTOR_ID.to_string(),
            version_req: VersionReq::STAR,
            os: None,
            rung_id: Some("mcp-live-listen".to_string()),
            action: CompatAction::DisableRung,
            reason: "broken rung".to_string(),
        }],
    };
    host.apply_compat_feed(&feed).await.unwrap();
    assert!(matches!(
        host.attach_listener(&ep_plain, Some(Pid(101)), ListenerKind::ToolResult)
            .await,
        Err(ConnectorError::Unavailable(_))
    ));
    // Channel rung remains unaffected by disabling `mcp-live-listen`.
    assert!(
        host.attach_listener(&ep_chan, Some(Pid(201)), ListenerKind::Channel)
            .await
            .is_ok()
    );
}

/// One listener wake has fired and the agent has not re-parked; `first` then `second` arrive while
/// it is still waking. Returns what the single grace-expiry re-ring sent to the native door.
async fn grace_re_ring_after(first: (&str, RingMode), second: (&str, RingMode)) -> Vec<String> {
    let t = test_env();
    proc(&t.processes, 300, None, 3_000, "claude", &["claude"], &[]);
    proc(
        &t.processes,
        301,
        Some(300),
        3_100,
        "agentchat-mcp",
        &["agentchat-mcp"],
        &[],
    );
    let (claude, claude_s) = fake(
        "claude-code",
        ConnectorRole::Agent,
        DoorKind::LocalSocket,
        false,
    );
    script(&claude_s).sessions = vec![session("c1", Some((300, 3_000)), &[])];
    let host = Arc::new(
        ConnectorHost::new(t.env.clone(), vec![claude], Vec::new())
            .with_wake_grace(Duration::from_millis(60)),
    );
    let ep = host
        .bind_client(Some(Pid(301)), &ShimContext::default())
        .await
        .unwrap();
    let mut listener = host
        .attach_listener(&ep, Some(Pid(301)), ListenerKind::ToolResult)
        .await
        .unwrap();
    let consumer = tokio::spawn(async move {
        if let Some(ListenerWake::Doorbell { accept, .. }) = listener.wakes.next().await {
            accept(true);
        }
    });
    let (opening, _) = cleared("Lium", "opening");
    host.ring(&ep, opening, RingMode::IdleOrQueue)
        .await
        .unwrap();
    consumer.await.unwrap();
    for (thread, mode) in [first, second] {
        let (bell, _) = cleared("Lium", thread);
        assert_eq!(
            host.ring(&ep, bell, mode).await.unwrap(),
            DeliveryOutcome::Queued
        );
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    let rings = script(&claude_s).rings.clone();
    rings.into_iter().map(|(_, text)| text).collect()
}

/// #469: a room notice arriving after a real request never takes over the request's retained
/// wake, whichever order they arrive in.
#[tokio::test]
async fn idle_only_notice_never_replaces_a_retained_real_wake() {
    for (first, second) in [
        (
            ("real-request", RingMode::IdleOrQueue),
            ("room-notice", RingMode::IdleOnly),
        ),
        (
            ("room-notice", RingMode::IdleOnly),
            ("real-request", RingMode::IdleOrQueue),
        ),
    ] {
        let rings = grace_re_ring_after(first, second).await;
        assert_eq!(rings.len(), 1, "one grace re-ring: {rings:?}");
        assert!(rings[0].contains("real-request"), "{rings:?}");
    }
}

/// #469: a channel listener pushes into a session that may be mid-turn, so an `IdleOnly` notice
/// is left to the state-checking doors; a real wake still uses the channel.
#[tokio::test]
async fn idle_only_notice_skips_a_parked_channel_listener() {
    let t = test_env();
    proc(
        &t.processes,
        200,
        None,
        2_000,
        "claude",
        &[
            "claude",
            "--dangerously-load-development-channels",
            "server:agent-chat",
        ],
        &[],
    );
    proc(
        &t.processes,
        201,
        Some(200),
        2_100,
        "agentchat-mcp",
        &["agentchat-mcp", "--claude-channel"],
        &[],
    );
    let host = Arc::new(
        ConnectorHost::new(t.env.clone(), Vec::new(), Vec::new())
            .with_listener_accept_timeout(Duration::from_millis(80)),
    );
    let ep = host
        .bind_client(Some(Pid(201)), &ShimContext::default())
        .await
        .unwrap();
    let mut chan = host
        .attach_listener(&ep, Some(Pid(201)), ListenerKind::Channel)
        .await
        .unwrap();
    let (bell, _) = cleared("Lium", "room-notice");
    let out = host
        .ring(&ep, bell.clone(), RingMode::IdleOnly)
        .await
        .unwrap();
    assert!(
        !matches!(out, DeliveryOutcome::Delivered { .. }),
        "an IdleOnly notice must not be pushed down the channel: {out:?}"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), chan.wakes.next())
            .await
            .is_err(),
        "the channel listener must not be offered the notice"
    );
    assert_eq!(host.wake_path(&ep).await, WakePath::Listening);

    let h = Arc::clone(&host);
    let ep2 = ep.clone();
    let ring = tokio::spawn(async move { h.ring(&ep2, bell, RingMode::IdleOrQueue).await });
    match chan.wakes.next().await {
        Some(ListenerWake::Doorbell { accept, .. }) => accept(true),
        other => panic!("a real wake must reach the channel: {}", other.is_some()),
    }
    assert!(matches!(
        ring.await.unwrap().unwrap(),
        DeliveryOutcome::Delivered { .. }
    ));
}
