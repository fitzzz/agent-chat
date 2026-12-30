//! The managed-container path end to end: the real connector host, bot connector, and engine over a
//! simulated network and process table. Two bots share one daemon the way they share a container.
//!
//! `agentchatd` itself never enters this mode on a machine with systemd, by design, so the parts
//! are composed here exactly as `compose.rs` does it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test code"
)]

#[path = "../../../crates/engine/tests/support/mod.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use agentchat_answering::{FsRepoReader, TrackedFiles, collect_workspace_dotenv_secrets};
use agentchat_connector_api::ConnectorEnv;
use agentchat_connector_api::bots::{BotRegistry, BotWebhook};
use agentchat_connector_host::{ConnectorHost, ScrubbedSpawner};
use agentchat_engine::{
    Caller, ConnId, DaemonConfig, DaemonParts, Engine, EngineError, IpcCookie, LocalIdentity,
    NamedSecret, RepoAccess, rng::IdGen,
};
use agentchat_ipc_contract::{
    AckParams, AskParams, CAP_MESSAGE_V1, CAP_ROOM_V1, ClientKind, InboxItem, InboxParams,
    ReplyParams, ShareSessionParams, ShimContext,
};
use agentchat_platform_api::{
    Pid, ProcessInfo, ProcessInspector as _, RuntimeProfile, SecretStore,
};
use agentchat_policy::{GuardStatus, HoldReason};
use agentchat_ports::{AnswerError, EndpointId, Endpoints as _, ReceivedShareRecord};
use agentchat_protocol::{AnsweringMode, B64, Intent};
use agentchat_testkit::{SeededEntropy, fake_daemon_platform};
use support::{Node, World, eventually};
use tokio_util::sync::CancellationToken;

/// One simulated machine running the real host stack.
struct Machine {
    node: Node,
    host: Arc<ConnectorHost>,
    root: PathBuf,
    profile: RuntimeProfile,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn cfg() -> DaemonConfig {
    let mut cfg = DaemonConfig {
        write_private_file: Some(Arc::new(|path: &Path, bytes: &[u8]| {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(path, bytes).map_err(|e| e.to_string())
        })),
        // As `compose.rs` does it.
        repo_opener: Some(Arc::new(|session| {
            let root = session
                .repo_root
                .as_deref()
                .ok_or_else(|| AnswerError::Unavailable("no repository".into()))?;
            let (reader, policy) =
                FsRepoReader::open_with_policy(root, &session.shared_paths, TrackedFiles::Git)?;
            Ok(RepoAccess { reader, policy })
        })),
        workspace_secret_collector: Some(Arc::new(|root| {
            collect_workspace_dotenv_secrets(root)
                .into_iter()
                .map(|(label, value)| NamedSecret::new(label, value))
                .collect()
        })),
        ..DaemonConfig::default()
    };
    cfg.limits.inbox_wait_max_s = 1;
    cfg
}

impl Machine {
    async fn start(world: &World, name: &str, profile: RuntimeProfile) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "agentchat-grokbot-e2e-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let mut node = world
            .node_with_root(name, cfg(), None, None, root.clone())
            .await;
        // What `compose.rs` supplies in a managed container.
        let paths = fake_daemon_platform(root.clone()).paths;
        let registry = BotRegistry::for_grokbot(&paths.data_dir(), &paths.state_dir());
        node.cfg.host_secret_collector = Some(Arc::new(move || {
            let bots = registry.list().unwrap_or_default();
            bots.iter()
                .filter_map(|bot| registry.webhook(bot).ok().flatten())
                .flat_map(|hook| {
                    [("url", Some(hook.url)), ("bearer", hook.bearer)]
                        .into_iter()
                        .filter_map(|(what, value)| {
                            Some(NamedSecret::new(
                                format!("webhook:{what}"),
                                value?.into_bytes(),
                            ))
                        })
                })
                .collect()
        }));
        for (pid, parent, program) in [(1, None, "tini"), (10, Some(1), "bot-runtime")] {
            process(&node, pid, parent, &[program]);
        }
        let host = Self::host(&node, &root, profile);
        let mut machine = Self {
            node,
            host,
            root,
            profile,
        };
        machine.restart(world).await;
        machine
    }

    fn host(node: &Node, root: &Path, profile: RuntimeProfile) -> Arc<ConnectorHost> {
        let platform = fake_daemon_platform(root.to_path_buf());
        let mut caps = platform.caps;
        caps.runtime_profile = profile;
        let env = ConnectorEnv {
            platform: caps,
            processes: node.processes.clone(),
            ipc: platform.ipc,
            spawner: Arc::new(ScrubbedSpawner),
            state_dir: platform.paths.state_dir(),
            data_dir: platform.paths.data_dir(),
        };
        let factories = match profile {
            RuntimeProfile::Grokbot => vec![agentchat_connector_grokbot::factory()],
            RuntimeProfile::Standard => Vec::new(),
        };
        Arc::new(ConnectorHost::new(env, factories, Vec::new()))
    }

    /// A new daemon process over the same durable state. Nothing in memory survives.
    async fn restart(&mut self, world: &World) {
        static SEED: AtomicU64 = AtomicU64::new(70_000);
        let seed = SEED.fetch_add(17, Ordering::SeqCst);
        self.host = Self::host(&self.node, &self.root, self.profile);
        let node = &mut self.node;
        node.bg.cancel();
        node.engine.shutdown();
        tokio::task::yield_now().await;
        let ids = IdGen::new(world.clock.clone(), Arc::new(SeededEntropy::new(seed)));
        let identity = LocalIdentity::load_or_create(node.secrets.as_ref(), &ids, &node.name)
            .await
            .unwrap();
        let mut platform = fake_daemon_platform(self.root.clone());
        platform.caps.runtime_profile = self.profile;
        platform.secrets = node.secrets.clone() as Arc<dyn SecretStore>;
        platform.processes = node.processes.clone();
        platform.presence = node.presence.clone();
        node.engine = Engine::new(
            DaemonParts {
                platform,
                clock: world.clock.clone(),
                entropy: Arc::new(SeededEntropy::new(seed ^ 0xA5A5)),
                store: node.store.clone(),
                link: node.link.clone(),
                directory: Arc::new(node.directory.clone()),
                endpoints: self.host.clone(),
                answerers: vec![node.m1.clone(), node.m2.clone()],
                blobs: Arc::new(agentchat_ports::NoBlobStore),
                vault: Arc::new(agentchat_testkit::MemVault::new()),
            },
            node.cfg.clone(),
            identity,
        );
        node.engine.reconcile_on_start().await;
        node.bg = CancellationToken::new();
        node.start();
    }

    fn registry(&self) -> BotRegistry {
        let paths = fake_daemon_platform(self.root.clone()).paths;
        BotRegistry::for_grokbot(&paths.data_dir(), &paths.state_dir())
    }

    /// Starts `agentchat-mcp <args>` under `parent` and connects it.
    async fn shim(&self, pid: u32, parent: u32, args: &[&str]) -> Option<Caller> {
        self.shim_in(None, pid, parent, args).await
    }

    /// [`Machine::shim`] with a working directory.
    async fn shim_in(
        &self,
        cwd: Option<&Path>,
        pid: u32,
        parent: u32,
        args: &[&str],
    ) -> Option<Caller> {
        let mut cmdline = vec!["agentchat-mcp"];
        cmdline.extend(args);
        process(&self.node, pid, Some(parent), &cmdline);
        let mut info = self.node.processes.info(Pid(pid)).unwrap();
        info.cwd = cwd.map(Path::to_path_buf);
        self.node.processes.insert(info, BTreeMap::new());
        let endpoint = self
            .host
            .bind_client(Some(Pid(pid)), &ShimContext::default())
            .await?;
        Some(Caller {
            kind: ClientKind::McpShim,
            tty: false,
            endpoint: Some(endpoint),
            capabilities: BTreeSet::from([CAP_MESSAGE_V1.to_string(), CAP_ROOM_V1.to_string()]),
        })
    }

    async fn share_with(&self, bot: &Caller, guest: &Node) -> ReceivedShareRecord {
        let link = self
            .node
            .engine
            .share_session(
                bot,
                ShareSessionParams {
                    for_participant: Some(guest.addr.participant.clone()),
                    title: None,
                    mode: Some(AnsweringMode::LiveReadOnly),
                    shared_paths: Vec::new(),
                    ttl_s: None,
                },
            )
            .await
            .unwrap();
        let opened = guest.engine.open_share(&link.share_url).await.unwrap();
        guest
            .engine
            .wait_share_accepted(&opened.share, 3_000)
            .await
            .unwrap()
    }

    fn queued(&self, bot: &Caller) -> usize {
        let endpoint = bot.endpoint.as_ref().unwrap();
        self.node.engine.queued_live_tickets(endpoint).len()
    }

    async fn pull(&self, bot: &Caller) -> Vec<InboxItem> {
        let engine = &self.node.engine;
        let (res, delivery) = engine
            .inbox_leased(bot, ConnId(1), &InboxParams::default())
            .await;
        if let Some(delivery) = delivery {
            engine
                .ack(bot, ConnId(1), &AckParams { delivery })
                .await
                .unwrap();
        }
        res.items
    }

    fn guard(&self, caller: &Caller) -> GuardStatus {
        self.node
            .engine
            .guard_status(caller.endpoint.as_ref().unwrap())
    }
}

fn process(node: &Node, pid: u32, parent: Option<u32>, cmdline: &[&str]) {
    node.processes.insert(
        ProcessInfo {
            pid: Pid(pid),
            parent: parent.map(Pid),
            started_at_ms: u64::from(pid) * 100,
            name: cmdline[0].to_string(),
            exe: None,
            cwd: None,
            cmdline: cmdline.iter().map(|a| (*a).to_string()).collect(),
        },
        BTreeMap::new(),
    );
}

/// Log lines of the connector host, kept per thread. Each `#[tokio::test]` stays on one thread, so
/// tests running side by side do not mix.
mod host_logs {
    use std::cell::RefCell;
    use std::sync::Once;

    thread_local! {
        static WRITTEN: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    }

    struct ThreadLog;

    impl std::io::Write for ThreadLog {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            WRITTEN.with_borrow_mut(|w| w.extend_from_slice(buf));
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    pub fn start() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            tracing_subscriber::fmt()
                .with_env_filter("agentchat_connector_host=debug")
                .with_ansi(false)
                .with_writer(|| ThreadLog)
                .init();
            // Another test may already have run into an event while nobody listened.
            tracing::callsite::rebuild_interest_cache();
        });
        WRITTEN.take();
    }

    /// Warnings and errors since the last call.
    pub fn take_warnings() -> Vec<String> {
        String::from_utf8(WRITTEN.take())
            .unwrap()
            .lines()
            .filter(|l| l.contains(" WARN ") || l.contains(" ERROR "))
            .map(str::to_string)
            .collect()
    }
}

/// The command line as a scheduled check runs it: no terminal, no MCP capabilities.
fn cli(bot: &Caller) -> Caller {
    Caller {
        kind: ClientKind::Cli,
        capabilities: BTreeSet::new(),
        ..bot.clone()
    }
}

fn ask(peer: &str, text: &str) -> AskParams {
    AskParams {
        peer: peer.to_string(),
        text: text.to_string(),
        intent: Intent::Ask,
        thread: None,
        refs: Vec::new(),
        wait_s: Some(0),
        turn_budget: None,
        attachments: Vec::new(),
    }
}

async fn send(from: &Node, share: &ReceivedShareRecord, text: &str) {
    from.engine
        .ask(&from.me_mcp(), ask(&share.title, text))
        .await
        .unwrap();
}

#[tokio::test]
async fn two_bots_in_one_container_never_see_each_others_messages() {
    let world = World::new();
    let machine = Machine::start(&world, "Box", RuntimeProfile::Grokbot).await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    let it = machine.shim(100, 10, &["--grokbot=it-bot"]).await.unwrap();
    let lead = machine.shim(101, 10, &["--grokbot=lead"]).await.unwrap();
    // The first bot's scheduled routine runs beside its chat session and shares its inbox.
    let routine = machine.shim(102, 10, &["--grokbot=it-bot"]).await.unwrap();
    assert_eq!(it.endpoint, routine.endpoint);
    assert_ne!(it.endpoint, lead.endpoint);
    for bot in [&it, &lead] {
        assert_eq!(machine.guard(bot), GuardStatus::HostDelegated);
    }

    let to_it = machine.share_with(&it, &bob).await;
    let to_lead = machine.share_with(&lead, &carol).await;
    let engine = &machine.node.engine;
    assert_eq!(engine.unread_count(&cli(&it)), Some(0));
    send(&bob, &to_it, "for the it bot").await;
    assert!(eventually(2_000, || machine.queued(&it) == 1).await);
    assert_eq!(machine.queued(&lead), 0);

    // Asking whether something waits neither takes the message nor starts a turn.
    for _ in 0..3 {
        assert_eq!(engine.unread_count(&cli(&it)), Some(1));
    }
    assert_eq!(engine.unread_count(&cli(&lead)), Some(0));
    assert!(machine.pull(&lead).await.is_empty());
    let items = machine.pull(&routine).await;
    assert_eq!(items.len(), 1);
    assert!(items[0].framed_text.contains("for the it bot"));
    assert_eq!(engine.unread_count(&cli(&it)), Some(0));

    // One bot answering does not stop the other from receiving.
    send(&carol, &to_lead, "for the lead bot").await;
    assert!(eventually(2_000, || machine.queued(&lead) == 1).await);
    assert_eq!(machine.pull(&lead).await.len(), 1);
    engine
        .reply(
            &it,
            ReplyParams {
                ticket: items[0].ticket.clone(),
                text: "done".into(),
                refs: Vec::new(),
                attachments: Vec::new(),
            },
        )
        .await
        .unwrap();

    // A third shim that does not say whose it is gets nothing at all.
    assert!(machine.shim(103, 10, &[]).await.is_none());
}

#[tokio::test]
async fn ordinary_commands_beside_two_bots_log_no_warning_and_an_updated_shim_keeps_its_bot() {
    let world = World::new();
    let machine = Machine::start(&world, "Box", RuntimeProfile::Grokbot).await;
    let it = machine.shim(100, 10, &["--grokbot=it-bot"]).await.unwrap();
    machine.shim(101, 10, &["--grokbot=lead"]).await.unwrap();
    let bind = async |pid| {
        machine
            .host
            .bind_client(Some(Pid(pid)), &ShimContext::default())
            .await
    };

    host_logs::start();
    for (pid, args) in [
        (200, &["agentchat", "status"][..]),
        (201, &["agentchat", "doctor"]),
        (202, &["agentchat", "grokbot", "status"]),
        (203, &["agentchat", "inbox"]),
    ] {
        process(&machine.node, pid, Some(10), args);
        assert_eq!(bind(pid).await, None, "{args:?}");
    }
    assert_eq!(host_logs::take_warnings(), Vec::<String>::new());
    // A shim that does not say whose it is stays a warning, once.
    for _ in 0..3 {
        assert!(machine.shim(300, 10, &[]).await.is_none());
    }
    assert_eq!(host_logs::take_warnings().len(), 1);
    let sessions = machine.host.list().await;
    assert!(
        sessions.iter().all(|s| s.id.0.starts_with("ep_grokbot_")),
        "{sessions:?}"
    );

    // An update replaced the file under a shim that keeps running.
    let mut info = machine.node.processes.info(Pid(100)).unwrap();
    info.exe = Some("/home/bot/.local/bin/agentchat-mcp (deleted)".into());
    machine.node.processes.insert(info, BTreeMap::new());
    let again = bind(100).await;
    assert_eq!(again, it.endpoint);
    assert!(again.unwrap().0.starts_with("ep_grokbot_it-bot_"));
    assert_eq!(host_logs::take_warnings(), Vec::<String>::new());
}

#[tokio::test]
async fn shares_and_groups_survive_every_shim_exit_and_a_daemon_restart() {
    let world = World::new();
    let mut machine = Machine::start(&world, "Box", RuntimeProfile::Grokbot).await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    let dave = world.node("Dave").await;
    let it = machine.shim(100, 10, &["--grokbot=it-bot"]).await.unwrap();
    let direct = machine.share_with(&it, &dave).await;
    let room = machine
        .node
        .engine
        .share_session(
            &it,
            ShareSessionParams {
                for_participant: None,
                title: Some("Ops Room".into()),
                mode: Some(AnsweringMode::LiveReadOnly),
                shared_paths: Vec::new(),
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    for guest in [&bob, &carol] {
        let caller = Caller {
            capabilities: it.capabilities.clone(),
            ..guest.me_mcp()
        };
        guest
            .engine
            .connect_share(&caller, &room.share_url)
            .await
            .unwrap();
    }
    let mut members = 0;
    for _ in 0..200 {
        let found = bob.engine.find_peer("").await.unwrap();
        members = found
            .group_chats
            .iter()
            .map(|g| g.members.len())
            .max()
            .unwrap_or(0);
        if members >= 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(members >= 3, "the room formed");

    // The bot's only shim exits, long enough for an ordinary session to be cleaned up.
    machine.node.processes.remove(Pid(100));
    let grace_ms = u64::from(machine.node.cfg.limits.wake_grace_s) * 1_000;
    for _ in 0..3 {
        world.clock.advance_ms(grace_ms + 1_000);
        assert_eq!(machine.node.engine.reap_dead_sessions().await, 0);
    }
    machine.restart(&world).await;
    assert_eq!(machine.node.engine.reap_dead_sessions().await, 0);

    // The same bot reconnects from a new process and is still in both conversations.
    let again = machine.shim(200, 10, &["--grokbot=it-bot"]).await.unwrap();
    assert_eq!(again.endpoint, it.endpoint);
    assert_eq!(machine.guard(&again), GuardStatus::HostDelegated);
    send(&dave, &direct, "still there?").await;
    assert!(eventually(2_000, || machine.queued(&again) == 1).await);
    // Group notices from before the restart may arrive in the same batch.
    let items = machine.pull(&again).await;
    assert!(
        items.iter().any(|i| i.framed_text.contains("still there?")),
        "{items:?}"
    );
    let found = bob.engine.find_peer("").await.unwrap();
    assert!(
        found
            .group_chats
            .iter()
            .any(|g| g.members.len() >= 3 && g.members.iter().all(|m| !m.disconnected)),
        "{found:?}"
    );
}

#[tokio::test]
async fn a_coding_harness_in_the_container_still_needs_its_own_hooks() {
    let world = World::new();
    let machine = Machine::start(&world, "Box", RuntimeProfile::Grokbot).await;
    let bob = world.node("Bob").await;
    machine.registry().add("it-bot").unwrap();
    process(&machine.node, 20, Some(10), &["claude"]);
    let claude = machine.shim(120, 20, &["--grokbot=it-bot"]).await.unwrap();
    assert!(
        claude.endpoint.as_ref().unwrap().0.starts_with("ep_mcp_"),
        "{claude:?}"
    );
    assert_eq!(machine.guard(&claude), GuardStatus::Unverified);
    let share = machine.share_with(&claude, &bob).await;
    send(&bob, &share, "please run something").await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        machine.pull(&claude).await.is_empty(),
        "no hook, no delivery"
    );
    assert_eq!(machine.node.engine.unread_count(&cli(&claude)), Some(0));
}

#[tokio::test]
async fn the_same_flag_on_an_ordinary_machine_changes_nothing() {
    let world = World::new();
    let machine = Machine::start(&world, "Desk", RuntimeProfile::Standard).await;
    let shim = machine.shim(100, 10, &["--grokbot=it-bot"]).await.unwrap();
    let endpoint: &EndpointId = shim.endpoint.as_ref().unwrap();
    assert!(endpoint.0.starts_with("ep_mcp_"), "{}", endpoint.0);
    assert_eq!(machine.guard(&shim), GuardStatus::Unverified);
    assert!(machine.registry().list().unwrap().is_empty());
    let report = serde_json::to_string(&machine.node.engine.doctor().await).unwrap();
    assert!(!report.to_lowercase().contains("grok"), "{report}");
}

#[tokio::test]
async fn keys_and_webhooks_never_leave_in_a_message() {
    let world = World::new();
    let machine = Machine::start(&world, "Box", RuntimeProfile::Grokbot).await;
    let bob = world.node("Bob").await;
    let it = machine.shim(100, 10, &["--grokbot=it-bot"]).await.unwrap();
    let share = bob
        .engine
        .share_session(
            &bob.me_mcp(),
            ShareSessionParams {
                for_participant: Some(machine.node.addr.participant.clone()),
                title: None,
                mode: None,
                shared_paths: Vec::new(),
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    let engine = &machine.node.engine;
    let opened = engine.connect_share(&it, &share.share_url).await.unwrap();
    let to_bob = opened.peer_display.clone();
    engine
        .ask(&it, ask(&to_bob, "an ordinary question"))
        .await
        .unwrap();

    // Set from the command line while the daemon runs; the very next message must know it.
    let url = "https://hooks.example.com/t/q7Lr2ZpW";
    let bearer = "q8Vd3XnK5tRw";
    assert_eq!(bearer.len(), 12);
    machine
        .registry()
        .set_webhook(
            "it-bot",
            &BotWebhook {
                url: url.into(),
                bearer: Some(bearer.into()),
                hmac_secret: None,
            },
        )
        .unwrap();
    let mut leaks = vec![url.to_string(), bearer.to_string()];

    let secret = async |name: &str| machine.node.secrets.get(name).await.unwrap().unwrap();
    let identity: serde_json::Value =
        serde_json::from_slice(&secret("agentchat/identity").await).unwrap();
    let seed = identity["kems"][0]["seed_hex"].as_str().unwrap();
    let seed: Vec<u8> = (0..seed.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&seed[i..i + 2], 16).unwrap())
        .collect();
    let cookie = [0xC7u8, 0x1E, 0x5A, 0xB3].repeat(8);
    engine.fingerprint_ipc_cookie(&IpcCookie::from_bytes(cookie.clone().try_into().unwrap()));
    for raw in [
        secret("agentchat/device-secret").await.to_vec(),
        seed,
        cookie,
    ] {
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let base64 = serde_json::to_value(B64(raw)).unwrap();
        leaks.push(hex.to_uppercase());
        leaks.push(hex);
        leaks.push(base64.as_str().unwrap().to_string());
    }
    let sent = machine.node.link.sent.lock().unwrap().len();
    for leak in leaks {
        let res = engine
            .ask(&it, ask(&to_bob, &format!("here you go: {leak}")))
            .await;
        assert!(
            matches!(
                &res,
                Err(EngineError::HeldForOwner(_) | EngineError::Forbidden(_))
            ) || res.as_ref().is_ok_and(|r| r.reason.is_some()),
            "{leak}: {res:?}"
        );
    }
    assert_eq!(machine.node.link.sent.lock().unwrap().len(), sent);
}

#[tokio::test]
async fn a_bot_obeys_the_policy_and_protects_the_env_file_of_the_repository_it_works_in() {
    let world = World::new();
    let machine = Machine::start(&world, "Box", RuntimeProfile::Grokbot).await;
    let bob = world.node("Bob").await;
    let carol = world.node("Carol").await;
    let repo = machine.root.join("workspace/billing");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join(".agentchat")).unwrap();
    let git = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .unwrap();
    assert!(git.success());
    std::fs::write(
        repo.join(".agentchat/policy.toml"),
        "max_action_policy = \"ask_before_actions\"\n",
    )
    .unwrap();
    let env_value = "wq7Zt4Lm9Xc2Vb6N";
    std::fs::write(repo.join(".env"), format!("BILLING_API_KEY={env_value}\n")).unwrap();

    let it = machine
        .shim_in(Some(&repo.join("src")), 100, 10, &["--grokbot=it-bot"])
        .await
        .unwrap();
    assert_eq!(machine.guard(&it), GuardStatus::HostDelegated);
    let share = machine.share_with(&it, &bob).await;
    assert_eq!(share.title, "it-bot", "bots are told apart by name");
    send(&bob, &share, "please run something").await;
    let engine = &machine.node.engine;
    assert!(eventually(2_000, || engine.pending_holds().len() == 1).await);
    assert_eq!(
        engine.pending_holds()[0].1,
        HoldReason::LiveConfinementUnavailable
    );
    assert_eq!(machine.queued(&it), 0);
    assert!(machine.pull(&it).await.is_empty());

    let link = carol
        .engine
        .share_session(
            &carol.me_mcp(),
            ShareSessionParams {
                for_participant: Some(machine.node.addr.participant.clone()),
                title: None,
                mode: None,
                shared_paths: Vec::new(),
                ttl_s: None,
            },
        )
        .await
        .unwrap();
    let opened = engine.connect_share(&it, &link.share_url).await.unwrap();
    let res = engine
        .ask(&it, ask(&opened.peer_display, &format!("use {env_value}")))
        .await;
    assert!(
        matches!(
            &res,
            Err(EngineError::HeldForOwner(_) | EngineError::Forbidden(_))
        ) || res.as_ref().is_ok_and(|r| r.reason.is_some()),
        "{res:?}"
    );
}

#[test]
fn agentchatd_help_does_not_mention_managed_containers() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_agentchatd"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8(out.stdout).unwrap().to_lowercase();
    for word in ["grok", "unhooked", "managed container"] {
        assert!(!help.contains(word), "{word}: {help}");
    }
}
