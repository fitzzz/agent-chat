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
pub mod attachments;
pub mod cookie;
pub mod doctor;
pub mod engine;
pub mod holds;
pub mod hooks;
pub mod human_turn;
pub mod identity;
pub mod ipc;
pub mod lifecycle;
pub mod live;
pub mod local;
mod managed;
pub mod origin;
pub mod pipeline;
pub mod resume;
pub mod rng;
pub mod room;
pub mod settings;
pub mod share;
pub mod tripwire;
pub mod tunnel;
pub mod view;
pub mod wait;

use core::fmt;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use agentchat_brand::Brand;
use agentchat_platform_api::DaemonPlatform;
use agentchat_policy::Limits;
use agentchat_ports::{
    AnswerError, Answerer, AttachmentVault, BlobStore, Clock, Directory, Endpoints, Entropy, Link,
    RepoReader, SharedSessionRecord, Store,
};
use agentchat_protocol::RepoPolicy;
use agentchat_scanner::Scanner;
use futures_util::future::BoxFuture;
use thiserror::Error;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

pub use cookie::IpcCookie;
pub use doctor::DoctorReport;
pub use engine::{Caller, ChangeOrigin, ConnId, Engine, EngineError, Ticket};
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

/// Composition-root supplied atomic private-file writer (`0600` file inside `0700` dir on Unix).
/// Keeps OS-specific file permissions out of the portable Ring-2 engine (Law L1 / Rule A6).
pub type PrivateFileWriter = Arc<dyn Fn(&Path, &[u8]) -> Result<(), String> + Send + Sync>;

/// Composition-root supplied collector of approved workspace secret values (e.g. `.env*` files)
/// so the portable Ring-2 engine can refresh DLP fingerprints without performing filesystem I/O.
pub type WorkspaceSecretCollector = Arc<dyn Fn(&Path) -> Vec<NamedSecret> + Send + Sync>;

/// Composition-root supplied reader of secrets that belong to the host environment.
pub type HostSecretCollector = Arc<dyn Fn() -> Vec<NamedSecret> + Send + Sync>;

/// Live-updatable Outbound Scanner handle shared between the engine and answering workers.
pub type SharedScanner = Arc<RwLock<Arc<Scanner>>>;

/// Exact local secret value fingerprinted by the Outbound Scanner (live env / `.env*` values).
#[derive(Clone)]
pub struct NamedSecret {
    pub label: String,
    pub value: Zeroizing<Vec<u8>>,
}

impl NamedSecret {
    #[must_use]
    pub fn new(label: impl Into<String>, value: Vec<u8>) -> Self {
        Self {
            label: label.into(),
            value: Zeroizing::new(value),
        }
    }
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
    /// Atomic owner-only file writer (`0600`) for `ipc.cookie` rotation on daemon start.
    pub write_private_file: Option<PrivateFileWriter>,
    /// Exact-value secrets the Outbound Scanner must never let leave the device.
    pub local_secrets: Vec<NamedSecret>,
    /// Optional shared scanner handle synchronized with answering workers (ES-16/ES-17).
    pub shared_scanner: Option<SharedScanner>,
    /// Optional workspace `.env*` secret collector invoked when sessions share a repo root.
    pub workspace_secret_collector: Option<WorkspaceSecretCollector>,
    /// Secrets the host environment keeps outside any workspace (a managed container's bot
    /// webhooks). Read again on every discovery pass, because the command line can change them.
    pub host_secret_collector: Option<HostSecretCollector>,
}

impl fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("brand", &self.brand.product_name)
            .field("limits", &self.limits)
            .field("server_url", &self.server_url)
            .field("display_name", &self.display_name)
            .field("repo_opener", &self.repo_opener.is_some())
            .field("write_private_file", &self.write_private_file.is_some())
            .field("local_secrets", &self.local_secrets.len())
            .field("shared_scanner", &self.shared_scanner.is_some())
            .field(
                "workspace_secret_collector",
                &self.workspace_secret_collector.is_some(),
            )
            .field(
                "host_secret_collector",
                &self.host_secret_collector.is_some(),
            )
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
            write_private_file: None,
            local_secrets: Vec::new(),
            shared_scanner: None,
            workspace_secret_collector: None,
            host_secret_collector: None,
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
    pub blobs: Arc<dyn BlobStore>,
    pub vault: Arc<dyn AttachmentVault>,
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
    /// Frozen WP-0 entry point: acquires the single-instance IPC listener FIRST, rotates and
    /// writes `ipc.cookie` privately, loads identity from `SecretStore`, reconciles crash state,
    /// publishes rotated/unpublished device keys, and supervises IPC + background tasks until
    /// `shutdown` fires or either task exits unexpectedly.
    pub fn run(
        parts: DaemonParts,
        cfg: DaemonConfig,
        shutdown: CancellationToken,
    ) -> BoxFuture<'static, Result<(), DaemonError>> {
        Box::pin(async move {
            // 1. Acquire single-instance lock / bind local IPC listener BEFORE mutating cookies,
            //    rotating/publishing device keys, or running crash reconciliation.
            let socket = parts.platform.paths.daemon_socket_name();
            let ipc = Arc::clone(&parts.platform.ipc);
            let listener = ipc
                .bind(&socket)
                .await
                .map_err(|e| DaemonError::Ipc(format!("bind {socket}: {e}")))?;

            // 2. Rotate `ipc.cookie` on every daemon start using private (`0600`) file writes,
            //    retaining the previous valid cookie for `COOKIE_GRACE_S` seconds (Invariant U6).
            let state_dir = parts.platform.paths.state_dir();
            let cookie_path = state_dir.join("ipc.cookie");
            let (cookie, previous_cookie) = match &cfg.write_private_file {
                Some(writer) => IpcCookie::rotate_file_returning_previous_with(
                    &cookie_path,
                    parts.entropy.as_ref(),
                    |p, b| writer(p, b),
                )?,
                None => {
                    IpcCookie::rotate_file_returning_previous(&cookie_path, parts.entropy.as_ref())?
                }
            };

            // 3. Load/create identity and construct the engine.
            let ids = rng::IdGen::new(Arc::clone(&parts.clock), Arc::clone(&parts.entropy));
            let identity = LocalIdentity::load_or_create(
                parts.platform.secrets.as_ref(),
                &ids,
                &cfg.display_name,
            )
            .await?;
            let engine = Engine::new(parts, cfg, identity);
            engine.set_daemon_shutdown(shutdown.clone());
            // Before anything can be sent.
            engine.fingerprint_ipc_cookie(&cookie);
            engine.refresh_managed_secrets().await;
            engine.reconcile_on_start().await;

            // 4. Compute the previous-cookie grace deadline AFTER startup reconciliation finishes
            //    so slow identity/store/key startup cannot consume the grace window before IPC
            //    accepts its first reconnection.
            let grace_until = engine.now().saturating_add_secs(COOKIE_GRACE_S);
            let server = IpcServer::new(engine.clone(), cookie)
                .with_previous_cookie(previous_cookie, grace_until);
            let ipc_task = tokio::spawn(server.serve(listener, shutdown.clone()));
            let bg_task = tokio::spawn(engine.clone().run_background(shutdown.clone()));
            supervise(engine, shutdown, ipc_task, bg_task).await
        })
    }
}

/// Upper bound on how long shutdown waits for tasks to drain before exiting anyway.
pub const SHUTDOWN_DRAIN: Duration = Duration::from_secs(3);

/// Previous-cookie startup grace window (seconds) so shims reconnecting across a daemon restart
/// survive the bind-to-rotate window (Invariant U6; gated on `SO_PEERCRED` `same_user == true`).
pub const COOKIE_GRACE_S: u64 = 10;

/// Default pre-shutdown drain window (milliseconds) for `daemon.shutdown` so in-flight inline
/// `ask(wait_s)` calls return `Submitted` and `daemon.restarting` notifications flush.
pub const PRE_SHUTDOWN_DRAIN_MS: u32 = 500;

/// Upper bound on caller-requested `daemon.shutdown` drain duration (milliseconds).
pub const MAX_SHUTDOWN_DRAIN_MS: u32 = 5_000;

/// Supervises the IPC and background tasks. `biased` polling checks `shutdown` FIRST, and a
/// task that finishes after cancellation is a clean exit, so SIGTERM always exits `0`; only a
/// task that stops on its own (or panics) while the daemon should keep running is an error.
pub async fn supervise(
    engine: Engine,
    shutdown: CancellationToken,
    mut ipc_task: JoinHandle<()>,
    mut bg_task: JoinHandle<()>,
) -> Result<(), DaemonError> {
    let exit_err: Option<DaemonError> = tokio::select! {
        biased;
        () = shutdown.cancelled() => None,
        res = &mut ipc_task => {
            if shutdown.is_cancelled() {
                None
            } else {
                match res {
                    Ok(()) => Some(DaemonError::Ipc("IPC server exited unexpectedly".to_string())),
                    Err(e) => Some(DaemonError::Ipc(format!("IPC server task panicked: {e}"))),
                }
            }
        }
        res = &mut bg_task => {
            if shutdown.is_cancelled() {
                None
            } else {
                match res {
                    Ok(()) => Some(DaemonError::Config("background loop exited unexpectedly".to_string())),
                    Err(e) => Some(DaemonError::Config(format!("background task panicked: {e}"))),
                }
            }
        }
    };
    shutdown.cancel();
    engine.shutdown();
    let drained = tokio::time::timeout(SHUTDOWN_DRAIN, async {
        if !ipc_task.is_finished() {
            let _ = (&mut ipc_task).await;
        }
        if !bg_task.is_finished() {
            let _ = (&mut bg_task).await;
        }
        engine.drain().await;
    })
    .await;
    if drained.is_err() {
        tracing::warn!(target: "agentchat::daemon", "shutdown drain exceeded {SHUTDOWN_DRAIN:?}; exiting");
        ipc_task.abort();
        bg_task.abort();
    }
    match exit_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}
