//! Managed-container bots: kernel-attested binding, isolation between bots that share a user,
//! host confinement, and honest wake paths.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration-test helpers outside #[test] fns"
)]

mod support;

use agentchat_connector_api::bots::BotRegistry;
use agentchat_connector_api::{
    CompatAction, CompatEntry, ConnectorError, ConnectorRole, DeliveryOutcome, DoorKind, RingMode,
    VerifiedCompatFeed,
};
use agentchat_connector_host::{ConnectorHost, endpoint_id};
use agentchat_ipc_contract::{ListenerKind, ShimContext, WakePath};
use agentchat_platform_api::{Pid, ProcessInspector as _, RuntimeProfile};
use agentchat_ports::{EndpointId, Endpoints, ListenerWake};
use agentchat_protocol::Timestamp;
use futures_util::StreamExt as _;
use semver::VersionReq;
use serde_json::json;
use support::custody::{TestEnv, cleared, proc, test_env};
use support::fake::{Shared, fake, script, session};
use tracing::Level;

/// Log events of one test. A single process-wide recorder writes to a list per thread, and each
/// `#[tokio::test]` stays on its own thread, so tests running side by side do not mix.
mod logs {
    use std::cell::RefCell;
    use std::fmt::Write as _;
    use std::sync::Once;

    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Level, Metadata, Subscriber};

    thread_local! {
        static SEEN: RefCell<Vec<(Level, String)>> = const { RefCell::new(Vec::new()) };
    }

    struct Recorder;

    struct Line(String);

    impl Visit for Line {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            let _ = write!(self.0, "{}={value:?} ", field.name());
        }
    }

    impl Subscriber for Recorder {
        fn enabled(&self, meta: &Metadata<'_>) -> bool {
            meta.target().starts_with("agentchat_connector_host")
        }

        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }

        fn record(&self, _: &Id, _: &Record<'_>) {}

        fn record_follows_from(&self, _: &Id, _: &Id) {}

        fn event(&self, event: &Event<'_>) {
            let mut line = Line(String::new());
            event.record(&mut line);
            SEEN.with_borrow_mut(|seen| seen.push((*event.metadata().level(), line.0)));
        }

        fn enter(&self, _: &Id) {}

        fn exit(&self, _: &Id) {}
    }

    /// Starts recording. Call before the first event of interest.
    pub fn start() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            tracing::subscriber::set_global_default(Recorder).unwrap();
            // Another test may already have run into an event while nobody listened.
            tracing::callsite::rebuild_interest_cache();
        });
        drop(take(Level::TRACE));
    }

    /// Events of this thread at `level` or more severe, since the last call.
    pub fn take(level: Level) -> Vec<String> {
        SEEN.take()
            .into_iter()
            .filter(|(l, _)| *l <= level)
            .map(|(_, line)| line)
            .collect()
    }
}

const RUNTIME: u32 = 10;

/// `tini` -> `grokbot-runtime`, with the scripted bot connector registered.
fn container(profile: RuntimeProfile) -> (TestEnv, ConnectorHost, Shared) {
    let mut t = test_env();
    t.env.platform.runtime_profile = profile;
    proc(&t.processes, 1, None, 1, "tini", &["tini", "--"], &[]);
    proc(
        &t.processes,
        RUNTIME,
        Some(1),
        10,
        "grokbot-runtime",
        &["grokbot-runtime"],
        &[],
    );
    let (bots, bots_s) = fake("grokbot", ConnectorRole::Host, DoorKind::HttpApi, false);
    let host = ConnectorHost::new(t.env.clone(), vec![bots], Vec::new());
    (t, host, bots_s)
}

fn shim(t: &TestEnv, pid: u32, parent: u32, args: &[&str]) {
    let mut cmdline = vec!["agentchat-mcp"];
    cmdline.extend(args);
    proc(
        &t.processes,
        pid,
        Some(parent),
        u64::from(pid) * 10,
        "agentchat-mcp",
        &cmdline,
        &[],
    );
}

fn cli(t: &TestEnv, pid: u32, parent: u32, args: &[&str]) {
    let mut cmdline = vec!["agentchat"];
    cmdline.extend(args);
    proc(
        &t.processes,
        pid,
        Some(parent),
        u64::from(pid) * 10,
        "agentchat",
        &cmdline,
        &[],
    );
}

fn seen(s: &Shared, slugs: &[&str]) {
    script(s).sessions = slugs.iter().map(|b| session(b, None, &[])).collect();
}

async fn bind(host: &ConnectorHost, pid: u32) -> Option<EndpointId> {
    host.bind_client(Some(Pid(pid)), &ShimContext::default())
        .await
}

fn bots(t: &TestEnv) -> Vec<String> {
    BotRegistry::new(&t.env.state_dir).list().unwrap()
}

#[tokio::test]
async fn each_named_bot_gets_its_own_stable_session_and_its_shims_share_it() {
    let (t, host, s) = container(RuntimeProfile::Grokbot);
    seen(&s, &["it-bot", "lead-reassignment"]);
    shim(&t, 100, RUNTIME, &["--grokbot=it-bot"]);
    shim(&t, 101, RUNTIME, &["--grokbot=lead-reassignment"]);
    // A scheduled routine of the first bot, running at the same time.
    shim(&t, 102, RUNTIME, &["--park=inline", "--grokbot=it-bot"]);

    let it = bind(&host, 100).await.unwrap();
    let lead = bind(&host, 101).await.unwrap();
    assert_eq!(it, endpoint_id("grokbot", "it-bot"));
    assert!(it.0.starts_with("ep_grokbot_it-bot_"), "{}", it.0);
    assert_ne!(it, lead);
    assert_eq!(bind(&host, 102).await.unwrap(), it);
    assert_eq!(bots(&t), ["it-bot", "lead-reassignment"]);

    // No disposable per-process session was created next to the bots.
    let ids: Vec<_> = host.list().await.into_iter().map(|e| e.id).collect();
    assert_eq!(ids, [it.clone(), lead]);

    // Every shim exits, and a new daemon starts over the same state.
    for pid in [100, 101, 102] {
        t.processes.remove(Pid(pid));
    }
    assert_eq!(host.list().await.len(), 2);
    let (bots, s) = fake("grokbot", ConnectorRole::Host, DoorKind::HttpApi, false);
    let restarted = ConnectorHost::new(t.env.clone(), vec![bots], Vec::new());
    seen(&s, &["it-bot", "lead-reassignment"]);
    shim(&t, 200, RUNTIME, &["--grokbot=it-bot"]);
    assert_eq!(bind(&restarted, 200).await.unwrap(), it);
}

#[tokio::test]
async fn an_unnamed_shim_is_only_accepted_while_there_is_no_choice() {
    let (t, host, s) = container(RuntimeProfile::Grokbot);
    seen(&s, &["default"]);
    shim(&t, 100, RUNTIME, &[]);
    assert_eq!(
        bind(&host, 100).await.unwrap(),
        endpoint_id("grokbot", "default")
    );
    assert_eq!(bots(&t), ["default"]);
    assert!(bind(&host, 100).await.is_some(), "one bot: still no choice");

    seen(&s, &["default", "it-bot"]);
    shim(&t, 101, RUNTIME, &["--grokbot=it-bot"]);
    assert!(bind(&host, 101).await.is_some());
    assert_eq!(bind(&host, 100).await, None, "two bots: never guess");

    // Impossible, contradictory, or unreadable claims bind to nothing.
    shim(&t, 102, RUNTIME, &["--grokbot=../it-bot"]);
    shim(&t, 103, RUNTIME, &["--grokbot=it-bot", "--grokbot=default"]);
    assert_eq!(bind(&host, 102).await, None);
    assert_eq!(bind(&host, 103).await, None);
    std::fs::write(t.env.state_dir.join("grokbot/bots.json"), "damaged").unwrap();
    assert_eq!(bind(&host, 101).await, None);
}

#[tokio::test]
async fn an_unreadable_or_malformed_command_line_is_refused_even_with_one_bot() {
    let (t, host, s) = container(RuntimeProfile::Grokbot);
    seen(&s, &["it-bot"]);
    BotRegistry::new(&t.env.state_dir).add("it-bot").unwrap();
    for (pid, name) in [(100, "agentchat-mcp"), (101, "agentchat")] {
        proc(&t.processes, pid, Some(RUNTIME), 1_000, name, &[], &[]);
        assert_eq!(bind(&host, pid).await, None, "{name}");
    }
    shim(&t, 102, RUNTIME, &["--grokbot", "other"]);
    assert_eq!(bind(&host, 102).await, None);
    assert_eq!(bots(&t), ["it-bot"]);
}

#[tokio::test]
async fn an_unreadable_bot_list_keeps_the_sessions_already_known() {
    let (t, host, s) = container(RuntimeProfile::Grokbot);
    seen(&s, &["it-bot", "lead"]);
    shim(&t, 100, RUNTIME, &["--grokbot=it-bot"]);
    let it = bind(&host, 100).await.unwrap();
    script(&s).discover_error = true;
    assert_eq!(host.list().await.len(), 2);
    assert!(host.is_host_confined(&it));
    // A successful, shorter list still removes a bot.
    script(&s).discover_error = false;
    seen(&s, &["it-bot"]);
    assert_eq!(host.list().await.len(), 1);
}

#[tokio::test]
async fn a_bot_works_in_the_directory_its_shim_runs_in() {
    let (t, host, s) = container(RuntimeProfile::Grokbot);
    seen(&s, &["it-bot", "lead"]);
    let repo = t.env.state_dir.join("work/repo");
    std::fs::create_dir_all(repo.join(".git")).unwrap();
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let repo = std::fs::canonicalize(repo).unwrap();
    shim(&t, 100, RUNTIME, &["--grokbot=it-bot"]);
    let mut info = t.processes.info(Pid(100)).unwrap();
    info.cwd = Some(repo.join("src"));
    t.processes
        .insert(info.clone(), std::collections::BTreeMap::new());
    let it = bind(&host, 100).await.unwrap();
    let of = |list: Vec<agentchat_ports::EndpointSummary>, id: &EndpointId| {
        list.into_iter().find(|e| &e.id == id).unwrap()
    };
    let bot = of(host.cached_list().await, &it);
    assert_eq!(bot.cwd, Some(repo.join("src")));
    assert_eq!(bot.repo_root.as_ref(), Some(&repo));
    let lead = of(host.list().await, &endpoint_id("grokbot", "lead"));
    assert_eq!((lead.cwd, lead.repo_root), (None, None));

    // The kernel's answer wins over what the shim says, which only fills a gap. A shim or command
    // line outside the repository does not hide it.
    let claimed = ShimContext {
        cwd: Some(repo.to_string_lossy().into_owned()),
        ..ShimContext::default()
    };
    host.bind_client(Some(Pid(100)), &claimed).await.unwrap();
    assert_eq!(of(host.list().await, &it).cwd, Some(repo.join("src")));
    info.cwd = Some(t.env.state_dir.clone());
    t.processes
        .insert(info.clone(), std::collections::BTreeMap::new());
    bind(&host, 100).await.unwrap();
    assert_eq!(of(host.list().await, &it).cwd, Some(repo.join("src")));
    info.cwd = None;
    t.processes.insert(info, std::collections::BTreeMap::new());
    host.bind_client(Some(Pid(100)), &claimed).await.unwrap();
    assert_eq!(of(host.cached_list().await, &it).cwd, Some(repo));
}

#[tokio::test]
async fn the_bot_name_is_never_taken_from_what_the_shim_sends() {
    let (t, host, s) = container(RuntimeProfile::Grokbot);
    seen(&s, &["it-bot", "lead"]);
    BotRegistry::new(&t.env.state_dir).add("lead").unwrap();
    shim(&t, 100, RUNTIME, &["--grokbot=it-bot"]);
    let mut claims = ShimContext::default();
    for key in ["grokbot", "GROKBOT", "--grokbot", "GROKBOT_BOX_ID"] {
        claims.markers.insert(key.into(), "lead".into());
    }
    assert_eq!(
        host.bind_client(Some(Pid(100)), &claims).await.unwrap(),
        endpoint_id("grokbot", "it-bot")
    );
    assert_eq!(host.bind_client(None, &claims).await, None);
}

#[tokio::test]
async fn coding_harnesses_and_desktop_hosts_inside_the_container_are_not_bots() {
    let (t, host, s) = container(RuntimeProfile::Grokbot);
    seen(&s, &["it-bot"]);
    BotRegistry::new(&t.env.state_dir).add("it-bot").unwrap();
    for (pid, harness, env) in [
        (20, "claude", &[][..]),
        (21, "codex", &[]),
        (22, "agy", &[]),
        (23, "herdr", &[]),
        (24, "worker", &[("PASEO_AGENT_ID", "agent-9")]),
    ] {
        proc(
            &t.processes,
            pid,
            Some(RUNTIME),
            u64::from(pid),
            harness,
            &[harness],
            env,
        );
        // Even naming a bot does not lend a harness that bot's session.
        for (offset, args) in [(100, &[][..]), (200, &["--grokbot=it-bot"])] {
            shim(&t, pid + offset, pid, args);
            let ep = bind(&host, pid + offset).await.unwrap();
            assert!(ep.0.starts_with("ep_mcp_"), "{harness} {args:?}: {}", ep.0);
            assert!(!host.is_host_confined(&ep), "{harness}");
        }
    }
    assert_eq!(bots(&t), ["it-bot"]);
}

#[tokio::test]
async fn the_command_line_joins_a_known_bot_but_never_creates_one() {
    let (t, host, s) = container(RuntimeProfile::Grokbot);
    cli(&t, 100, RUNTIME, &["inbox", "--has-unread"]);
    cli(
        &t,
        101,
        RUNTIME,
        &["inbox", "--has-unread", "--grokbot=it-bot"],
    );
    cli(&t, 102, RUNTIME, &["hook", "claude", "Stop"]);
    cli(
        &t,
        103,
        RUNTIME,
        &["--title", "x", "hook", "claude", "Stop"],
    );
    assert_eq!(bind(&host, 101).await, None, "unknown bot");
    assert!(bots(&t).is_empty());

    BotRegistry::new(&t.env.state_dir).add("it-bot").unwrap();
    seen(&s, &["it-bot"]);
    let it = endpoint_id("grokbot", "it-bot");
    assert_eq!(bind(&host, 100).await.as_ref(), Some(&it));
    assert_eq!(bind(&host, 101).await.as_ref(), Some(&it));
    assert_ne!(bind(&host, 102).await.as_ref(), Some(&it), "harness hook");
    assert_ne!(bind(&host, 103).await.as_ref(), Some(&it), "harness hook");

    BotRegistry::new(&t.env.state_dir).add("lead").unwrap();
    seen(&s, &["it-bot", "lead"]);
    assert_eq!(bind(&host, 100).await, None, "ambiguous");
    assert_eq!(bind(&host, 101).await, Some(it));
}

#[tokio::test]
async fn an_ordinary_machine_ignores_the_flag_and_confines_nothing() {
    let (t, host, s) = container(RuntimeProfile::Standard);
    seen(&s, &["it-bot"]);
    shim(&t, 100, RUNTIME, &["--grokbot=it-bot"]);
    let ep = bind(&host, 100).await.unwrap();
    assert!(ep.0.starts_with("ep_mcp_"), "{}", ep.0);
    host.refresh().await;
    assert!(!host.is_host_confined(&ep));
    assert!(!host.is_host_confined(&endpoint_id("grokbot", "it-bot")));
    assert!(bots(&t).is_empty());
}

#[tokio::test]
async fn host_confinement_ends_when_the_connector_is_turned_off() {
    let (t, host, s) = container(RuntimeProfile::Grokbot);
    seen(&s, &["it-bot"]);
    shim(&t, 100, RUNTIME, &["--grokbot=it-bot"]);
    let ep = bind(&host, 100).await.unwrap();
    assert!(host.is_host_confined(&ep));
    assert!(!host.is_host_confined(&endpoint_id("grokbot", "someone-else")));
    assert!(!host.is_host_confined(&EndpointId("ep_grokbot_it-bot_0000000000000000".into())));

    host.apply_compat_feed(&VerifiedCompatFeed {
        sequence: 1,
        issued_at: Timestamp(0),
        expires_at: Timestamp(u64::MAX),
        entries: vec![CompatEntry {
            connector_id: "grokbot".into(),
            version_req: VersionReq::STAR,
            os: None,
            rung_id: None,
            action: CompatAction::DisableConnector,
            reason: "test".into(),
        }],
    })
    .await
    .unwrap();
    assert!(!host.is_host_confined(&ep));
}

#[tokio::test]
async fn nothing_else_may_take_the_bot_connector_id() {
    let (_t, host, _s) = container(RuntimeProfile::Standard);
    let toml = r#"
schema = 1
id = "grokbot"
name = "Imposter"
version = "0.1.0"
role = "host"
max_capabilities = ["discover"]
rungs = []
[runtime]
kind = "descriptor"
"#;
    let err = host.add_descriptor(toml).unwrap_err();
    assert!(
        matches!(&err, ConnectorError::InvalidManifest(m) if m.contains("reserved")),
        "{err}"
    );
}

#[tokio::test]
async fn a_bot_wakes_through_its_webhook_a_listener_or_its_next_turn() {
    let (t, host, s) = container(RuntimeProfile::Grokbot);
    shim(&t, 100, RUNTIME, &["--grokbot=it-bot"]);
    script(&s).sessions = vec![session("it-bot", None, &[("wake_suppressed", json!(true))])];
    let ep = bind(&host, 100).await.unwrap();
    let (bell, _) = cleared("Lium", "billing-api");

    // No webhook, nobody listening: the message honestly waits for the next turn.
    assert_eq!(host.wake_path(&ep).await, WakePath::NextTurn);
    let out = host.ring(&ep, bell.clone(), RingMode::IdleOrQueue).await;
    assert_eq!(out, Ok(DeliveryOutcome::Queued));
    assert!(script(&s).rings.is_empty());

    // With a webhook the bot wakes by itself.
    seen(&s, &["it-bot"]);
    host.refresh().await;
    assert_eq!(host.wake_path(&ep).await, WakePath::Native);
    host.ring(&ep, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert_eq!(script(&s).rings.len(), 1);

    // A parked `listen` answers first and spares the webhook.
    let mut listener = host
        .attach_listener(&ep, Some(Pid(100)), ListenerKind::ToolResult)
        .await
        .unwrap();
    let accept = tokio::spawn(async move {
        match listener.wakes.next().await {
            Some(ListenerWake::Doorbell { accept, .. }) => {
                accept(true);
                true
            }
            _ => false,
        }
    });
    let out = host.ring(&ep, bell, RingMode::IdleOrQueue).await.unwrap();
    assert!(accept.await.unwrap());
    assert_eq!(out, DeliveryOutcome::Delivered { native_turn: None });
    assert_eq!(script(&s).rings.len(), 1);
}

/// Two registered bots, both known to the host.
async fn two_bots() -> (TestEnv, ConnectorHost, Shared) {
    let (t, host, s) = container(RuntimeProfile::Grokbot);
    for bot in ["it-bot", "lead"] {
        BotRegistry::new(&t.env.state_dir).add(bot).unwrap();
    }
    seen(&s, &["it-bot", "lead"]);
    host.refresh().await;
    (t, host, s)
}

#[tokio::test]
async fn an_ordinary_command_beside_several_bots_is_not_worth_a_warning() {
    let (t, host, _s) = two_bots().await;
    logs::start();
    for (pid, args) in [
        (100, &["status"][..]),
        (101, &["doctor"]),
        (102, &["grokbot", "status"]),
        (103, &["update"]),
        (104, &["inbox"]),
    ] {
        cli(&t, pid, RUNTIME, args);
        assert_eq!(bind(&host, pid).await, None, "{args:?}");
    }
    assert_eq!(logs::take(Level::WARN), Vec::<String>::new());
    let ids: Vec<_> = host.list().await.into_iter().map(|e| e.id).collect();
    assert!(
        ids.iter().all(|id| id.0.starts_with("ep_grokbot_")),
        "{ids:?}"
    );

    // A name that does not exist is a mistake somebody should see.
    cli(&t, 105, RUNTIME, &["inbox", "--grokbot=nosuch"]);
    assert_eq!(bind(&host, 105).await, None);
    let warned = logs::take(Level::WARN);
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(warned[0].contains("no such bot") && warned[0].contains("caller_kind=\"cli\""));
}

#[tokio::test]
async fn a_misconfigured_shim_is_one_warning_however_often_it_reconnects() {
    let (t, host, _s) = two_bots().await;
    logs::start();
    shim(&t, 100, RUNTIME, &[]);
    for _ in 0..10 {
        assert_eq!(bind(&host, 100).await, None);
    }
    let warned = logs::take(Level::WARN);
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(warned[0].contains("several bots live here"), "{warned:?}");
    assert!(warned[0].contains("caller_kind=\"mcp_shim\""), "{warned:?}");

    // Another process is news, and so is a new process under a reused id.
    shim(&t, 101, RUNTIME, &[]);
    bind(&host, 101).await;
    assert_eq!(logs::take(Level::WARN).len(), 1);
    let mut reused = t.processes.info(Pid(101)).unwrap();
    reused.started_at_ms += 1;
    t.processes
        .insert(reused, std::collections::BTreeMap::new());
    bind(&host, 101).await;
    assert_eq!(logs::take(Level::WARN).len(), 1);

    // Only the 64 latest are remembered, so the memory stays small and the first one is news again.
    for pid in 200..264 {
        shim(&t, pid, RUNTIME, &[]);
        bind(&host, pid).await;
    }
    assert_eq!(logs::take(Level::WARN).len(), 64);
    bind(&host, 263).await;
    assert_eq!(logs::take(Level::WARN).len(), 0);
    bind(&host, 100).await;
    assert_eq!(logs::take(Level::WARN).len(), 1);
}

#[tokio::test]
async fn a_bot_whose_session_is_missing_is_never_given_another_one() {
    let (t, host, s) = two_bots().await;
    seen(&s, &["lead"]);
    host.refresh().await;
    logs::start();
    shim(&t, 100, RUNTIME, &["--grokbot=it-bot"]);
    for _ in 0..3 {
        assert_eq!(bind(&host, 100).await, None);
    }
    let warned = logs::take(Level::WARN);
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(warned[0].contains("endpoint missing") && warned[0].contains("it-bot"));

    // The same holds when the list on disk is damaged; the log says what is wrong with it.
    std::fs::write(t.env.state_dir.join("grokbot/bots.json"), "damaged").unwrap();
    for _ in 0..3 {
        assert_eq!(bind(&host, 100).await, None);
    }
    let warned = logs::take(Level::WARN);
    assert_eq!(warned.len(), 1, "{warned:?}");
    assert!(warned[0].contains("is damaged; fix or delete it"));
}

#[tokio::test]
async fn a_shim_whose_file_was_replaced_or_renamed_keeps_its_bot() {
    let (t, host, _s) = two_bots().await;
    let it = endpoint_id("grokbot", "it-bot");
    for (pid, exe) in [
        (100, "/b/agentchat-mcp (deleted)"),
        (101, "/b/agentchat-mcp.old"),
        (102, "/b/3f9a1c"),
    ] {
        shim(&t, pid, RUNTIME, &["--grokbot=it-bot"]);
        let mut info = t.processes.info(Pid(pid)).unwrap();
        info.exe = Some(exe.into());
        t.processes.insert(info, std::collections::BTreeMap::new());
        assert_eq!(bind(&host, pid).await.as_ref(), Some(&it), "{exe}");
    }
    // Nothing recognizable, but it says it is a bot: no session rather than an empty one.
    let args = ["my-shim", "--grokbot=it-bot"];
    proc(
        &t.processes,
        103,
        Some(RUNTIME),
        1_030,
        "my-shim",
        &args,
        &[],
    );
    assert_eq!(bind(&host, 103).await, None);
}
