#![forbid(unsafe_code)]

//! WP-3 headless, 100% ports-only daemon core engine (Law L4 / Rule A8).
//!
//! The engine depends only on Ring 0–1 contracts plus `crypto`/`scanner`/`policy`/`presenter`;
//! every adapter (store, links, directory, connectors, answerers, platform) is injected through
//! [`DaemonParts`]. It owns:
//!
//! - the inbound/outbound envelope pipelines ([`pipeline`]; `crypto::seal_envelope` is called
//!   solely from `pipeline/outbound.rs`, Rule A12),
//! - explicit single-session sharing with 3-key `#fragment` `ShareRedeem`/`ShareAccept` mutual
//!   key pinning ([`share`]),
//! - ticket / hold / `TaintedTurnLease` state machines, binding-generation cancellation of wider
//!   in-flight answer jobs, ring ledger + `DeliveryUncertain` restart reconciliation,
//! - tighten-only web setting requests (Law L8),
//! - the NDJSON JSON-RPC local IPC authority server ([`ipc`], Law L9),
//! - the ViewModel snapshot broadcaster ([`view`]) and the `doctor` self-check ([`doctor`]).

pub mod answer;
pub mod ask;
pub mod cookie;
pub mod doctor;
pub mod engine;
pub mod holds;
pub mod hooks;
pub mod identity;
pub mod ipc;
pub mod lifecycle;
pub mod pipeline;
pub mod rng;
pub mod settings;
pub mod share;
pub mod tripwire;
pub mod view;

use core::fmt;
use std::sync::Arc;

use agentchat_brand::Brand;
use agentchat_platform_api::DaemonPlatform;
use agentchat_policy::Limits;
use agentchat_ports::{
    AnswerError, Answerer, Clock, Directory, Endpoints, Entropy, Link, RepoReader,
    SharedSessionRecord, Store,
};
use agentchat_protocol::RepoPolicy;
use futures_util::future::BoxFuture;
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

pub use cookie::IpcCookie;
pub use doctor::DoctorReport;
pub use engine::{Caller, ChangeOrigin, Engine, EngineError, Ticket};
pub use identity::LocalIdentity;
pub use ipc::IpcServer;

/// Hard-denied path globs (PLAN.md §5.3) used by the engine's outbound path fence.
pub const HARD_DENIED_GLOBS: &[&str] = &[
    "**/.env*",
    "**/.ssh/**",
    "**/*.pem",
    "**/*.key",
    "**/id_*",
    "**/.aws/**",
    "**/.gnupg/**",
    "**/.kube/**",
    "**/.netrc",
    "**/.npmrc",
    "**/secrets/**",
];

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum DaemonError {
    #[error("daemon configuration error: {0}")]
    Config(String),
    #[error("IPC error: {0}")]
    Ipc(String),
    #[error("storage error: {0}")]
    Store(String),
    #[error("not yet implemented ({0})")]
    NotImplemented(&'static str),
}

/// Repository access for one shared session: a jailed `RepoReader` plus the repository's
/// `.agentchat/policy.toml` (used to clamp the answering mode).
#[derive(Clone)]
pub struct RepoAccess {
    pub reader: Arc<dyn RepoReader>,
    pub policy: Option<RepoPolicy>,
}

impl fmt::Debug for RepoAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepoAccess")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// Composition-root supplied opener (e.g. `agentchat_answering::FsRepoReader::open_with_policy`).
/// A plain closure keeps the engine free of any dependency on `agentchat-answering` (Law L4).
pub type RepoOpener =
    Arc<dyn Fn(&SharedSessionRecord) -> Result<RepoAccess, AnswerError> + Send + Sync>;

/// Exact local secret value fingerprinted by the Outbound Scanner (live env / `.env*` values).
#[derive(Clone)]
pub struct NamedSecret {
    pub label: String,
    pub value: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for NamedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamedSecret")
            .field("label", &self.label)
            .field("value_len", &self.value.len())
            .finish()
    }
}

#[derive(Clone)]
pub struct DaemonConfig {
    pub brand: Brand,
    pub limits: Limits,
    pub server_url: Option<String>,
    /// Display name used before RFC 8628 enrollment completes.
    pub display_name: String,
    /// Jailed repository access per shared session (None = notes-only Mode 1 context).
    pub repo_opener: Option<RepoOpener>,
    /// Exact-value secrets the Outbound Scanner must never let leave the device.
    pub local_secrets: Vec<NamedSecret>,
}

impl fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("brand", &self.brand.product_name)
            .field("limits", &self.limits)
            .field("server_url", &self.server_url)
            .field("display_name", &self.display_name)
            .field("repo_opener", &self.repo_opener.is_some())
            .field("local_secrets", &self.local_secrets.len())
            .finish()
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            brand: Brand::CURRENT,
            limits: Limits::default(),
            server_url: None,
            display_name: "Me".to_string(),
            repo_opener: None,
            local_secrets: Vec::new(),
        }
    }
}

pub struct DaemonParts {
    pub platform: DaemonPlatform,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub store: Arc<dyn Store>,
    pub link: Arc<dyn Link>,
    pub directory: Arc<dyn Directory>,
    pub endpoints: Arc<dyn Endpoints>,
    pub answerers: Vec<Arc<dyn Answerer>>,
}

impl fmt::Debug for DaemonParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonParts")
            .field("platform", &self.platform)
            .field("answerers", &self.answerers.len())
            .finish()
    }
}

#[derive(Debug)]
pub struct Daemon;

impl Daemon {
    /// Frozen WP-0 entry point: loads identity from the platform `SecretStore`, writes the IPC
    /// cookie, reconciles crash state, binds local IPC, and runs until `shutdown` fires.
    pub fn run(
        parts: DaemonParts,
        cfg: DaemonConfig,
        shutdown: CancellationToken,
    ) -> BoxFuture<'static, Result<(), DaemonError>> {
        Box::pin(async move {
            let ids = rng::IdGen::new(Arc::clone(&parts.clock), Arc::clone(&parts.entropy));
            let identity = LocalIdentity::load_or_create(
                parts.platform.secrets.as_ref(),
                &ids,
                &cfg.display_name,
            )
            .await?;
            let rotated = identity.rotated;
            let state_dir = parts.platform.paths.state_dir();
            let cookie =
                IpcCookie::ensure_file(&state_dir.join("ipc.cookie"), parts.entropy.as_ref())?;
            let socket = parts.platform.paths.daemon_socket_name();
            let ipc = Arc::clone(&parts.platform.ipc);
            let engine = Engine::new(parts, cfg, identity);
            if rotated {
                engine.publish_device_keys().await;
            }
            engine.reconcile_on_start().await;
            let listener = ipc
                .bind(&socket)
                .await
                .map_err(|e| DaemonError::Ipc(format!("bind {socket}: {e}")))?;
            let server = IpcServer::new(engine.clone(), cookie);
            let ipc_task = tokio::spawn(server.serve(listener, shutdown.clone()));
            let bg_task = tokio::spawn(engine.clone().run_background(shutdown.clone()));
            shutdown.cancelled().await;
            engine.shutdown();
            let _ = ipc_task.await;
            let _ = bg_task.await;
            engine.drain().await;
            Ok(())
        })
    }
}
