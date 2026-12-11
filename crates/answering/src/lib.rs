#![forbid(unsafe_code)]

//! WP-3 dual automatic answering engine behind `ports::Answerer`:
//!
//! - **Mode 1 `SharedContextOnly`** ([`SharedContextAnswerer`]): zero tools, zero transcript
//!   access; a single model turn over a BM25-ranked pack of git-tracked shared excerpts and
//!   owner-published notes. Insufficient context escalates with `NeedsPrivateContext`.
//! - **Mode 2 `ReadOnlySideHelper`** ([`SideHelperAnswerer`]): Mode 1 context plus a bounded,
//!   sanitized, pre-scanned live-session snapshot and the built-in 3-tool [`ApiWorker`]
//!   (`list_files`, `read_file`, `grep`) — zero shell/write/network by construction. Optional
//!   [`SandboxedWorker`] (`CliWorker`/`AcpWorker`) hard-refuses below `SandboxStrength::Filesystem`.
//!   Successful drafts request a quiet next-turn `Cleared<QuietNote>` (`emit_quiet_note`).
//!
//! Both modes only ever return `AnswerOutcome::Draft`/`AskOwner`; the engine routes every draft
//! through `policy::evaluate_outbound` before anything is sealed.

pub mod api_worker;
pub mod bm25;
pub mod model;
pub mod modes;
pub mod pack;
pub mod repo;
pub mod sandboxed;
pub mod sensitivity;

use std::io::Read as _;
use std::path::Path;
use std::sync::{Arc, RwLock};

use agentchat_platform_api::Sandbox;
use agentchat_ports::{Answerer, WorkerRuntime};
use agentchat_scanner::{
    LocalSecret, MIN_SECRET_LEN, PathPolicy, Scanner, is_secret_env_name, parse_dotenv,
};

pub use api_worker::{ApiWorker, READ_ONLY_TOOL_NAMES};
pub use model::{HttpModelClient, ModelClient, ModelEndpoint, ModelFlavor, StopReason};
pub use modes::{AnswerRouter, SharedContextAnswerer, SideHelperAnswerer};
pub use repo::{EmptyRepoReader, FsRepoReader, HARD_DENIED_GLOBS, TrackedFiles};
pub use sandboxed::{SandboxedWorker, SandboxedWorkerKind, SandboxedWorkerSpec};

/// Live-updatable handle to the device's Outbound Scanner so newly enrolled credentials
/// or workspace `.env` fingerprints immediately protect both prompt pre-scanning and
/// outbound DLP without a daemon restart.
pub type SharedScanner = Arc<RwLock<Arc<Scanner>>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnsweringConfig {
    /// Mode 1 context budget (`MODE1_CONTEXT_TOKENS`).
    pub max_context_tokens: usize,
    /// Mode 2 tool-call ceiling (also clamped by `Limits::side_helper_max_tool_calls`).
    pub max_tool_calls: u16,
    /// Permit `cli:`/`acp:` runtimes for Mode 2 (still requires a filesystem sandbox).
    pub allow_sandboxed_cli_worker: bool,
}

impl Default for AnsweringConfig {
    fn default() -> Self {
        Self {
            max_context_tokens: 16_384,
            max_tool_calls: 32,
            allow_sandboxed_cli_worker: false,
        }
    }
}

/// Builds a device-scoped Outbound Scanner with exact local-secret fingerprints and the
/// hard-denied path globs.
#[must_use]
pub fn build_device_scanner(secrets: &[LocalSecret<'_>], salt: [u8; 16]) -> Arc<Scanner> {
    let deny_globs = HARD_DENIED_GLOBS.iter().map(|g| (*g).to_string()).collect();
    match Scanner::new(
        Scanner::default_rules_toml(),
        secrets,
        PathPolicy {
            shared_roots: Vec::new(),
            deny_globs,
        },
        salt,
    ) {
        Ok(scanner) => Arc::new(scanner),
        // Hard-coded globs are valid; fall back to a glob-free scanner rather than panicking.
        Err(_) => Arc::new(
            Scanner::with_default_rules(secrets, PathPolicy::default(), salt).unwrap_or_else(
                |_| unreachable!("built-in rules with an empty path policy always build"),
            ),
        ),
    }
}

/// Baseline Outbound Scanner used to pre-scan excerpts before they enter a model prompt.
#[must_use]
pub fn default_scanner() -> Arc<Scanner> {
    build_device_scanner(&[], *b"agentchat/answer")
}

/// Safely reads secret-looking values from root `.env*` files inside a workspace for exact-value
/// DLP fingerprinting (never follows symlinks escaping `repo_root`, caps each file at 256 KiB).
#[must_use]
pub fn collect_workspace_dotenv_secrets(repo_root: &Path) -> Vec<(String, Vec<u8>)> {
    const MAX_DOTENV_BYTES: u64 = 256 * 1024;
    const CANDIDATES: &[&str] = &[
        ".env",
        ".env.local",
        ".env.development",
        ".env.development.local",
        ".env.production",
        ".env.production.local",
    ];
    let Ok(canonical_root) = std::fs::canonicalize(repo_root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for name in CANDIDATES {
        let candidate = canonical_root.join(name);
        let Ok(canonical_file) = std::fs::canonicalize(&candidate) else {
            continue;
        };
        if !canonical_file.starts_with(&canonical_root) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&canonical_file) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_DOTENV_BYTES {
            continue;
        }
        let Ok(file) = std::fs::File::open(&canonical_file) else {
            continue;
        };
        let mut buf = String::new();
        if file
            .take(MAX_DOTENV_BYTES.saturating_add(1))
            .read_to_string(&mut buf)
            .is_err()
        {
            continue;
        }
        for entry in parse_dotenv(&buf) {
            if is_secret_env_name(&entry.key) && entry.value.len() >= MIN_SECRET_LEN {
                out.push((
                    format!("dotenv:{name}:{}", entry.key),
                    entry.value.as_bytes().to_vec(),
                ));
            }
        }
    }
    out
}

/// Builds `[Mode 1, Mode 2]` answerers sharing one worker runtime and a live-updatable
/// device-scoped [`SharedScanner`].
#[must_use]
pub fn default_answerers_with_shared_scanner(
    cfg: AnsweringConfig,
    runtime: Arc<dyn WorkerRuntime>,
    sandbox: Arc<dyn Sandbox>,
    scanner: SharedScanner,
) -> Vec<Arc<dyn Answerer>> {
    vec![
        Arc::new(SharedContextAnswerer::with_shared_scanner(
            Arc::clone(&runtime),
            Arc::clone(&scanner),
            cfg.clone(),
        )),
        Arc::new(SideHelperAnswerer::with_shared_scanner(
            runtime, scanner, sandbox, cfg,
        )),
    ]
}

/// Builds `[Mode 1, Mode 2]` answerers sharing one worker runtime and a caller-supplied
/// device-scoped [`Scanner`] (with exact local-secret fingerprints) for prompt pre-scanning.
#[must_use]
pub fn default_answerers_with_scanner(
    cfg: AnsweringConfig,
    runtime: Arc<dyn WorkerRuntime>,
    sandbox: Arc<dyn Sandbox>,
    scanner: Arc<Scanner>,
) -> Vec<Arc<dyn Answerer>> {
    vec![
        Arc::new(SharedContextAnswerer::new(
            Arc::clone(&runtime),
            Arc::clone(&scanner),
            cfg.clone(),
        )),
        Arc::new(SideHelperAnswerer::new(runtime, scanner, sandbox, cfg)),
    ]
}

/// Frozen WP-0 factory: `[Mode 1, Mode 2]` answerers sharing one worker runtime and the
/// baseline [`default_scanner`]. Prefer [`default_answerers_with_scanner`] when a device-scoped
/// scanner with exact local secrets is available.
#[must_use]
pub fn default_answerers(
    cfg: AnsweringConfig,
    runtime: Arc<dyn WorkerRuntime>,
    sandbox: Arc<dyn Sandbox>,
) -> Vec<Arc<dyn Answerer>> {
    default_answerers_with_scanner(cfg, runtime, sandbox, default_scanner())
}

#[cfg(test)]
mod tests;
