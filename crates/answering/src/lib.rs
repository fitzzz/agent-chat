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

use std::sync::Arc;

use agentchat_platform_api::Sandbox;
use agentchat_ports::{Answerer, WorkerRuntime};
use agentchat_scanner::{PathPolicy, Scanner};

pub use api_worker::{ApiWorker, READ_ONLY_TOOL_NAMES};
pub use model::{HttpModelClient, ModelClient, ModelEndpoint, ModelFlavor};
pub use modes::{AnswerRouter, SharedContextAnswerer, SideHelperAnswerer};
pub use repo::{EmptyRepoReader, FsRepoReader, HARD_DENIED_GLOBS, TrackedFiles};
pub use sandboxed::{SandboxedWorker, SandboxedWorkerKind, SandboxedWorkerSpec};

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

/// Baseline Outbound Scanner used to pre-scan excerpts before they enter a model prompt.
#[must_use]
pub fn default_scanner() -> Arc<Scanner> {
    let deny_globs = HARD_DENIED_GLOBS.iter().map(|g| (*g).to_string()).collect();
    match Scanner::new(
        Scanner::default_rules_toml(),
        &[],
        PathPolicy {
            shared_roots: Vec::new(),
            deny_globs,
        },
        *b"agentchat/answer",
    ) {
        Ok(scanner) => Arc::new(scanner),
        // Hard-coded globs are valid; fall back to a glob-free scanner rather than panicking.
        Err(_) => Arc::new(
            Scanner::with_default_rules(&[], PathPolicy::default(), [0; 16]).unwrap_or_else(|_| {
                unreachable!("built-in rules with an empty path policy always build")
            }),
        ),
    }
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
