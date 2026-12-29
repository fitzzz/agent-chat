#![forbid(unsafe_code)]

//! Grokbot host connector: the bots registered in one managed Grokbot container.
//!
//! Each registered bot is one persistent session that outlives every MCP shim and daemon restart.
//! A bot may have a webhook, rung `grokbot-webhook`, that wakes it. That request leaves the
//! machine, so it carries only a fixed sentence, the bot's own name, and the opaque ticket: never
//! peer text, and not even the sanitized labels local doors may show (stricter than Law L6 asks).
//!
//! Outside a managed container the connector is inert.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_connector_api::bots::{BOT_CONNECTOR_ID, BotRegistry};
use agentchat_connector_api::{
    BoxStream, Capability, Connector, ConnectorEnv, ConnectorError, ConnectorEvent,
    ConnectorFactory, ConnectorManifest, ConnectorRole, DeliveryOutcome, DetectedSession,
    IntegrationPlan, NativeSessionId, ProbeReport, RingOptions, RungProbe, SessionContext,
    SessionState,
};
use agentchat_platform_api::{RuntimeProfile, validate_bot_slug};
use agentchat_policy::{Cleared, Doorbell, Limits, QuietNote};
use async_trait::async_trait;
use futures_util::stream;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

mod webhook;

pub const CONNECTOR_ID: &str = BOT_CONNECTOR_ID;
pub const RUNG_ID: &str = "grokbot-webhook";
/// The whole text a webhook ever carries.
pub const DOORBELL_MESSAGE: &str =
    "You have a new Agent Chat message. Call the inbox tool to read it.";
pub const DOORBELL_SCHEMA: &str = "agentchat.doorbell.v1";

const MANIFEST_TOML: &str = include_str!("../connector.toml");
const MAX_HTTP_TIMEOUT_MS: u64 = 5_000;
/// Pause before the one retry of a ring that nobody is waiting for.
const RETRY_DELAY: Duration = Duration::from_secs(5);
/// Mirrors `agentchat_connector_host::graph::META_WAKE_SUPPRESSED`.
const META_WAKE_SUPPRESSED: &str = "wake_suppressed";

/// Compiled capability ceiling (Law L8).
pub const CEILING: [Capability; 4] = [
    Capability::Discover,
    Capability::ReportState,
    Capability::WakeIdle,
    Capability::QueueBehindTurn,
];

mod door {
    use async_trait::async_trait;
    use serde_json::Value;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum DoorError {
        /// The host answered and refused.
        Rejected {
            code: i64,
            message: String,
        },
        Timeout,
        /// The request may have arrived; ringing again could wake the bot twice.
        Uncertain(String),
        /// Nothing was sent.
        Unreachable(String),
        /// The bot list is unreadable.
        Drift(String),
    }

    /// `bots.list {}` and `webhook.post {"bot": .., "body": ..}`.
    #[async_trait]
    pub(crate) trait Door: Send + Sync {
        async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError>;
    }
}

use crate::door::{Door, DoorError};

/// Production door: the registry on disk, and HTTPS.
struct LocalDoor {
    registry: BotRegistry,
    client: Option<reqwest::Client>,
}

#[async_trait]
impl Door for LocalDoor {
    async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
        match method {
            "bots.list" => {
                let drift =
                    |e: agentchat_connector_api::bots::BotError| DoorError::Drift(e.to_string());
                let bots = self
                    .registry
                    .list()
                    .map_err(drift)?
                    .into_iter()
                    .map(|slug| {
                        // A damaged webhook costs that bot its door, not its identity.
                        let webhook = matches!(self.registry.webhook(&slug), Ok(Some(hook)) if hook.validate().is_ok());
                        json!({ "slug": slug, "webhook": webhook })
                    })
                    .collect::<Vec<_>>();
                Ok(json!({ "bots": bots }))
            }
            "webhook.post" => {
                let bot = params
                    .get("bot")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let hook = self
                    .registry
                    .webhook(bot)
                    .map_err(|e| DoorError::Unreachable(e.to_string()))?
                    .ok_or_else(|| DoorError::Unreachable("no webhook configured".to_string()))?;
                let client = self
                    .client
                    .as_ref()
                    .ok_or_else(|| DoorError::Unreachable("HTTP client unavailable".to_string()))?;
                let url = hook
                    .validate()
                    .map_err(|e| DoorError::Unreachable(e.to_string()))?;
                let body = params.get("body").cloned().unwrap_or(Value::Null);
                webhook::post(client, url.as_str(), &hook, &body).await
            }
            other => Err(DoorError::Unreachable(format!("unknown call `{other}`"))),
        }
    }
}

fn map_err(e: DoorError) -> ConnectorError {
    match e {
        DoorError::Rejected { message, .. } => ConnectorError::Unavailable(message),
        DoorError::Timeout => ConnectorError::Timeout,
        DoorError::Uncertain(m) | DoorError::Unreachable(m) => ConnectorError::Unavailable(m),
        DoorError::Drift(m) => ConnectorError::Drift(m),
    }
}

impl DoorError {
    /// The bot was certainly not woken.
    fn not_woken(&self) -> bool {
        matches!(self, Self::Unreachable(_) | Self::Rejected { .. })
    }

    /// Not woken, for a reason that may pass within seconds.
    fn may_pass(&self) -> bool {
        matches!(self, Self::Unreachable(_))
            || matches!(self, Self::Rejected { code, .. } if *code >= 500)
    }
}

/// One bot's coalescing window: rings inside it share a single ring at its end.
struct Burst {
    until: Instant,
    pending: bool,
}

type Bursts = Arc<Mutex<BTreeMap<String, Burst>>>;

fn lock(bursts: &Bursts) -> std::sync::MutexGuard<'_, BTreeMap<String, Burst>> {
    bursts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub struct GrokbotConnector {
    manifest: ConnectorManifest,
    active: bool,
    door: Arc<dyn Door>,
    window: Duration,
    bursts: Bursts,
}

impl core::fmt::Debug for GrokbotConnector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GrokbotConnector")
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

/// The only thing a webhook ever receives.
fn doorbell_body(bot: &str, ticket: &str) -> Value {
    json!({
        "schema": DOORBELL_SCHEMA,
        "bot": bot,
        "ticket": ticket,
        "message": DOORBELL_MESSAGE,
    })
}

impl GrokbotConnector {
    fn with_door(manifest: ConnectorManifest, active: bool, door: Arc<dyn Door>) -> Self {
        Self {
            manifest,
            active,
            door,
            window: Duration::from_secs(u64::from(Limits::default().wake_grace_s)),
            bursts: Bursts::default(),
        }
    }

    async fn bots(&self) -> Result<Vec<(String, bool)>, ConnectorError> {
        if !self.active {
            return Ok(Vec::new());
        }
        let raw = self
            .door
            .call("bots.list", json!({}))
            .await
            .map_err(map_err)?;
        let drift = || ConnectorError::Drift("bot list has an unknown shape".to_string());
        raw.get("bots")
            .and_then(Value::as_array)
            .ok_or_else(drift)?
            .iter()
            .map(|bot| {
                let slug = bot.get("slug").and_then(Value::as_str).ok_or_else(drift)?;
                validate_bot_slug(slug).map_err(|_| drift())?;
                let webhook = bot.get("webhook").and_then(Value::as_bool).unwrap_or(false);
                Ok((slug.to_string(), webhook))
            })
            .collect()
    }

    /// Joins an open window (`true`: this ring is covered by the one at its end) or opens one.
    fn join_burst(&self, bot: &str, body: &Value) -> bool {
        let now = Instant::now();
        let mut bursts = lock(&self.bursts);
        let Some(burst) = bursts.get_mut(bot).filter(|b| b.until > now) else {
            bursts.insert(
                bot.to_string(),
                Burst {
                    until: now + self.window,
                    pending: false,
                },
            );
            return false;
        };
        if burst.pending {
            return true;
        }
        burst.pending = true;
        let (at, window) = (burst.until, self.window);
        // The connector alone keeps the windows alive. Once it was dropped, because the compat feed
        // disabled or replaced it, the late ring is dropped too.
        let (bursts, door) = (Arc::downgrade(&self.bursts), Arc::clone(&self.door));
        let (bot, params) = (bot.to_string(), json!({ "bot": bot, "body": body }));
        tokio::spawn(async move {
            tokio::time::sleep_until(at).await;
            {
                let Some(bursts) = bursts.upgrade() else {
                    return;
                };
                lock(&bursts).insert(
                    bot.clone(),
                    Burst {
                        until: Instant::now() + window,
                        pending: false,
                    },
                );
            }
            let mut result = door.call("webhook.post", params.clone()).await;
            if result.as_ref().is_err_and(DoorError::may_pass) {
                tokio::time::sleep(RETRY_DELAY).await;
                if bursts.strong_count() == 0 {
                    return;
                }
                result = door.call("webhook.post", params).await;
            }
            if let Err(e) = result {
                tracing::warn!(%bot, error = ?e, "coalesced webhook ring failed");
                // As for a direct ring: the next message must not wait behind this one.
                if e.not_woken()
                    && let Some(bursts) = bursts.upgrade()
                {
                    lock(&bursts).remove(&bot);
                }
            }
        });
        true
    }

    pub(crate) async fn ring_doorbell(
        &self,
        session: &NativeSessionId,
        doorbell: &Doorbell,
        _options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        if !self.active {
            return Err(ConnectorError::Unavailable(
                "not a managed container".to_string(),
            ));
        }
        if !self.manifest.rungs.iter().any(|r| r.id == RUNG_ID) {
            return Err(ConnectorError::Unavailable(format!(
                "rung `{RUNG_ID}` disabled"
            )));
        }
        let bot = session.0.as_str();
        let body = doorbell_body(bot, doorbell.ticket.as_str());
        if self.join_burst(bot, &body) {
            return Ok(DeliveryOutcome::Queued);
        }
        let params = json!({ "bot": bot, "body": body });
        match self.door.call("webhook.post", params).await {
            Ok(_) => Ok(DeliveryOutcome::Delivered { native_turn: None }),
            Err(e) if !e.not_woken() => Ok(DeliveryOutcome::Uncertain),
            Err(e) => {
                // The bot was not woken, so the next message must not wait behind this one.
                lock(&self.bursts).remove(bot);
                Err(map_err(e))
            }
        }
    }

    #[allow(
        clippy::unused_async,
        reason = "same signature as every other connector's quiet-note helper"
    )]
    pub(crate) async fn note_plain(
        &self,
        _session: &NativeSessionId,
        _note: &QuietNote,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        Err(ConnectorError::Unavailable(
            "a webhook always wakes the bot".to_string(),
        ))
    }
}

#[async_trait]
impl Connector for GrokbotConnector {
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }

    fn capability_ceiling(&self) -> BTreeSet<Capability> {
        CEILING.into_iter().collect()
    }

    async fn probe(&self) -> Result<ProbeReport, ConnectorError> {
        let detail = match self.bots().await {
            _ if !self.active => Some("not a managed container".to_string()),
            Ok(_) => None,
            Err(e) => Some(e.to_string()),
        };
        Ok(ProbeReport {
            connector_id: CONNECTOR_ID.to_string(),
            harness_version: None,
            available: detail.is_none(),
            rungs: self
                .manifest
                .rungs
                .iter()
                .map(|r| RungProbe {
                    rung_id: r.id.clone(),
                    available: detail.is_none(),
                    detail: detail.clone(),
                })
                .collect(),
        })
    }

    async fn discover(&self) -> Result<Vec<DetectedSession>, ConnectorError> {
        Ok(self
            .bots()
            .await?
            .into_iter()
            .map(|(slug, webhook)| {
                let mut metadata = Map::new();
                if !webhook {
                    metadata.insert(META_WAKE_SUPPRESSED.to_string(), json!(true));
                }
                DetectedSession {
                    native_id: NativeSessionId(slug.clone()),
                    title: slug,
                    connector_id: CONNECTOR_ID.to_string(),
                    role: ConnectorRole::Host,
                    state: SessionState::Idle,
                    process: None,
                    cwd: None,
                    repo_root: None,
                    harness_version: None,
                    metadata,
                }
            })
            .collect())
    }

    /// The container does not report what a bot is doing. `Unknown` would make the host guard
    /// refuse every ring, and a webhook cannot disturb a running turn, so a known bot is `Idle`.
    async fn state(&self, session: &NativeSessionId) -> Result<SessionState, ConnectorError> {
        if self
            .bots()
            .await?
            .iter()
            .any(|(slug, _)| *slug == session.0)
        {
            Ok(SessionState::Idle)
        } else {
            Err(ConnectorError::SessionNotFound(session.0.clone()))
        }
    }

    async fn ring(
        &self,
        session: &NativeSessionId,
        doorbell: Cleared<Doorbell>,
        options: RingOptions,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.ring_doorbell(session, doorbell.get(), options).await
    }

    async fn note(
        &self,
        session: &NativeSessionId,
        note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        self.note_plain(session, note.get()).await
    }

    async fn context(
        &self,
        _session: &NativeSessionId,
        _max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        Err(ConnectorError::Unavailable(
            "a managed bot exposes no transcript".to_string(),
        ))
    }

    fn events(&self) -> BoxStream<'static, ConnectorEvent> {
        Box::pin(stream::empty())
    }

    async fn integration_plan(&self) -> Result<IntegrationPlan, ConnectorError> {
        Ok(IntegrationPlan {
            connector_id: CONNECTOR_ID.to_string(),
            already_configured: true,
            steps: Vec::new(),
        })
    }

    async fn apply_integration(&self, _plan: &IntegrationPlan) -> Result<(), ConnectorError> {
        Ok(())
    }
}

pub fn bundled_manifest() -> Result<ConnectorManifest, ConnectorError> {
    toml::from_str(MANIFEST_TOML).map_err(|e| ConnectorError::InvalidManifest(e.to_string()))
}

fn fallback_manifest() -> ConnectorManifest {
    ConnectorManifest {
        schema: agentchat_connector_api::CONNECTOR_MANIFEST_SCHEMA,
        id: CONNECTOR_ID.to_string(),
        name: "Grokbot".to_string(),
        version: semver::Version::new(0, 1, 0),
        role: ConnectorRole::Host,
        detect: Vec::new(),
        max_capabilities: CEILING.into_iter().collect(),
        rungs: Vec::new(),
        runtime: agentchat_connector_api::Runtime::Builtin,
        params: Map::new(),
        used_surface: agentchat_connector_api::UsedSurface::default(),
    }
}

fn validate(manifest: &ConnectorManifest) -> Result<(), ConnectorError> {
    if manifest.id != CONNECTOR_ID {
        return Err(ConnectorError::InvalidManifest(format!(
            "manifest id `{}`",
            manifest.id
        )));
    }
    let ceiling: BTreeSet<Capability> = CEILING.into_iter().collect();
    if !manifest.max_capabilities.is_subset(&ceiling) {
        return Err(ConnectorError::CeilingExceeded(
            "grokbot manifest exceeds ceiling".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct Factory;

impl ConnectorFactory for Factory {
    fn default_manifest(&self) -> ConnectorManifest {
        bundled_manifest().unwrap_or_else(|_| fallback_manifest())
    }

    fn create(
        &self,
        manifest: ConnectorManifest,
        env: ConnectorEnv,
    ) -> Result<Arc<dyn Connector>, ConnectorError> {
        validate(&manifest)?;
        let timeout_ms = manifest
            .params
            .get("http_timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(MAX_HTTP_TIMEOUT_MS)
            .clamp(1, MAX_HTTP_TIMEOUT_MS);
        let door = LocalDoor {
            registry: BotRegistry::for_grokbot(&env.data_dir, &env.state_dir),
            client: webhook::client(Duration::from_millis(timeout_ms)),
        };
        Ok(Arc::new(GrokbotConnector::with_door(
            manifest,
            env.platform.runtime_profile == RuntimeProfile::Grokbot,
            Arc::new(door),
        )))
    }
}

#[must_use]
pub fn factory() -> Box<dyn ConnectorFactory> {
    Box::new(Factory)
}

#[cfg(test)]
#[path = "../../conformance/harness.rs"]
#[macro_use]
mod harness;

#[cfg(test)]
mod tests {
    use agentchat_connector_api::bots::BotWebhook;
    use agentchat_testkit::FakeSpawner;

    use super::*;
    use crate::harness::{Replay, TICKET, doorbell, hostile_doorbell, run_all, run_one, strings};

    replay_door!();
    replay_target!(GrokbotConnector);

    fn build(
        replay: Replay,
        _scenario: &crate::harness::replay::Scenario,
    ) -> Box<dyn crate::harness::Target> {
        Box::new(GrokbotConnector::with_door(
            bundled_manifest().unwrap(),
            true,
            Arc::new(ReplayDoor::new(replay, "grokbot")),
        ))
    }

    #[derive(Default)]
    struct CountingDoor {
        posts: Mutex<Vec<Value>>,
        fail: Mutex<Option<DoorError>>,
    }

    #[async_trait]
    impl Door for CountingDoor {
        async fn call(&self, method: &str, params: Value) -> Result<Value, DoorError> {
            assert_eq!(method, "webhook.post");
            self.posts.lock().unwrap().push(params);
            match self.fail.lock().unwrap().clone() {
                Some(e) => Err(e),
                None => Ok(json!({ "status": 200 })),
            }
        }
    }

    fn counting() -> (Arc<CountingDoor>, GrokbotConnector) {
        let door = Arc::new(CountingDoor::default());
        let connector =
            GrokbotConnector::with_door(bundled_manifest().unwrap(), true, door.clone());
        (door, connector)
    }

    async fn ring(c: &GrokbotConnector, bot: &str) -> Result<DeliveryOutcome, ConnectorError> {
        c.ring_doorbell(
            &NativeSessionId(bot.into()),
            &doorbell(),
            RingOptions::default(),
        )
        .await
    }

    #[tokio::test]
    async fn tier1_replay_conformance() {
        assert!(run_all(env!("CARGO_MANIFEST_DIR"), build).await >= 8);
    }

    #[tokio::test]
    async fn doorbell_only() {
        let bell = hostile_doorbell();
        let (out, observed) = run_one(
            env!("CARGO_MANIFEST_DIR"),
            "idle_wake_doorbell_only",
            &bell,
            build,
        )
        .await;
        assert_eq!(out["outcome"], "delivered");
        assert_eq!(observed.len(), 1);
        // Stricter than the local doors: not even sanitized peer or room labels leave the machine.
        let mut sent = strings(&observed[0].params);
        sent.sort();
        let mut allowed = [
            "it-bot",
            "it-bot",
            DOORBELL_SCHEMA,
            TICKET,
            DOORBELL_MESSAGE,
        ];
        allowed.sort_unstable();
        assert_eq!(sent, allowed);
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_rings_once_now_and_once_at_the_end_of_the_window() {
        let (door, connector) = counting();
        let delivered = Ok(DeliveryOutcome::Delivered { native_turn: None });
        assert_eq!(ring(&connector, "it-bot").await, delivered);
        for _ in 0..5 {
            assert_eq!(
                ring(&connector, "it-bot").await,
                Ok(DeliveryOutcome::Queued)
            );
        }
        // Another bot has its own window.
        assert_eq!(ring(&connector, "lead").await, delivered);
        assert_eq!(door.posts.lock().unwrap().len(), 2);

        tokio::time::sleep(connector.window + Duration::from_secs(1)).await;
        assert_eq!(door.posts.lock().unwrap().len(), 3);
        assert_eq!(door.posts.lock().unwrap()[2]["bot"], "it-bot");
        // That trailing ring opened a new window.
        assert_eq!(
            ring(&connector, "it-bot").await,
            Ok(DeliveryOutcome::Queued)
        );
        tokio::time::sleep(connector.window * 3).await;
        assert_eq!(door.posts.lock().unwrap().len(), 4);
        assert_eq!(ring(&connector, "it-bot").await, delivered);
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_ring_that_may_have_arrived_opens_a_window() {
        let (door, connector) = counting();
        *door.fail.lock().unwrap() = Some(DoorError::Unreachable("no webhook".into()));
        assert!(ring(&connector, "it-bot").await.is_err());
        assert!(ring(&connector, "it-bot").await.is_err());
        *door.fail.lock().unwrap() = Some(DoorError::Timeout);
        assert_eq!(
            ring(&connector, "it-bot").await,
            Ok(DeliveryOutcome::Uncertain)
        );
        assert_eq!(
            ring(&connector, "it-bot").await,
            Ok(DeliveryOutcome::Queued)
        );
        assert_eq!(door.posts.lock().unwrap().len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_late_ring_is_retried_once_and_then_opens_the_way_for_the_next() {
        for (error, late_posts) in [
            (DoorError::Unreachable("down".into()), 2),
            (
                DoorError::Rejected {
                    code: 503,
                    message: "busy".into(),
                },
                2,
            ),
            (
                DoorError::Rejected {
                    code: 410,
                    message: "gone".into(),
                },
                1,
            ),
        ] {
            let (door, connector) = counting();
            ring(&connector, "it-bot").await.unwrap();
            ring(&connector, "it-bot").await.unwrap();
            *door.fail.lock().unwrap() = Some(error);
            tokio::time::sleep(connector.window + RETRY_DELAY * 2).await;
            assert_eq!(door.posts.lock().unwrap().len(), 1 + late_posts);

            *door.fail.lock().unwrap() = None;
            assert_eq!(
                ring(&connector, "it-bot").await,
                Ok(DeliveryOutcome::Delivered { native_turn: None })
            );
        }
        // A ring that may have arrived is not repeated, and keeps its window.
        let (door, connector) = counting();
        ring(&connector, "it-bot").await.unwrap();
        ring(&connector, "it-bot").await.unwrap();
        *door.fail.lock().unwrap() = Some(DoorError::Timeout);
        tokio::time::sleep(connector.window + RETRY_DELAY * 2).await;
        assert_eq!(door.posts.lock().unwrap().len(), 2);
        assert_eq!(
            ring(&connector, "it-bot").await,
            Ok(DeliveryOutcome::Queued)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_connector_never_sends_its_late_ring() {
        let (door, connector) = counting();
        let window = connector.window;
        ring(&connector, "it-bot").await.unwrap();
        ring(&connector, "it-bot").await.unwrap();
        drop(connector);
        tokio::time::sleep(window * 2).await;
        assert_eq!(door.posts.lock().unwrap().len(), 1);

        // Nor does it retry one that was already under way.
        let (door, connector) = counting();
        ring(&connector, "it-bot").await.unwrap();
        ring(&connector, "it-bot").await.unwrap();
        *door.fail.lock().unwrap() = Some(DoorError::Unreachable("down".into()));
        tokio::time::sleep(window + RETRY_DELAY / 2).await;
        drop(connector);
        tokio::time::sleep(window).await;
        assert_eq!(door.posts.lock().unwrap().len(), 2);
    }

    fn real(
        profile: RuntimeProfile,
        manifest: ConnectorManifest,
    ) -> (Arc<dyn Connector>, ConnectorEnv) {
        let (mut env, _) = crate::harness::env(&json!({}), Arc::new(FakeSpawner::default()));
        env.platform.runtime_profile = profile;
        (factory().create(manifest, env.clone()).unwrap(), env)
    }

    #[tokio::test]
    async fn an_ordinary_machine_never_sees_a_bot() {
        let (connector, env) = real(RuntimeProfile::Standard, bundled_manifest().unwrap());
        BotRegistry::new(&env.state_dir).add("it-bot").unwrap();
        assert_eq!(connector.discover().await.unwrap(), Vec::new());
        assert!(!connector.probe().await.unwrap().available);
        assert!(
            connector
                .state(&NativeSessionId("it-bot".into()))
                .await
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&env.state_dir);
    }

    #[tokio::test]
    async fn the_registry_on_disk_drives_discovery_and_the_door() {
        // The compat feed can take the webhook rung away; the bots keep their identity.
        let mut no_rungs = bundled_manifest().unwrap();
        no_rungs.rungs.clear();
        let (connector, env) = real(RuntimeProfile::Grokbot, no_rungs);
        let registry = BotRegistry::new(&env.state_dir);
        registry.add("it-bot").unwrap();
        registry.add("lead").unwrap();
        registry
            .set_webhook(
                "lead",
                &BotWebhook {
                    url: "https://hooks.example.com/x".into(),
                    bearer: None,
                    hmac_secret: None,
                },
            )
            .unwrap();
        let sessions = connector.discover().await.unwrap();
        let seen: Vec<_> = sessions
            .iter()
            .map(|s| {
                (
                    s.native_id.0.as_str(),
                    s.metadata.contains_key(META_WAKE_SUPPRESSED),
                )
            })
            .collect();
        assert_eq!(seen, [("it-bot", true), ("lead", false)]);
        assert_eq!(
            connector.state(&NativeSessionId("lead".into())).await,
            Ok(SessionState::Idle)
        );

        // A stored webhook that no longer passes the rules is no door at all.
        std::fs::write(
            env.state_dir.join("grokbot/webhooks/lead.json"),
            r#"{"url":"http://hooks.example.com/x"}"#,
        )
        .unwrap();
        let sessions = connector.discover().await.unwrap();
        assert!(
            sessions
                .iter()
                .all(|s| s.metadata.contains_key(META_WAKE_SUPPRESSED))
        );

        std::fs::write(env.state_dir.join("grokbot/bots.json"), "[]").unwrap();
        assert!(matches!(
            connector.discover().await,
            Err(ConnectorError::Drift(_))
        ));
        let _ = std::fs::remove_dir_all(&env.state_dir);
    }

    #[test]
    fn bundled_manifest_stays_within_the_ceiling() {
        let m = bundled_manifest().unwrap();
        validate(&m).unwrap();
        assert_eq!(m.role, ConnectorRole::Host);
        assert_eq!(m.params["single_writer"], false);
        assert_eq!(
            fallback_manifest().max_capabilities,
            m.max_capabilities,
            "fallback matches the bundled manifest"
        );
    }
}
