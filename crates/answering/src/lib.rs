#![forbid(unsafe_code)]

//! WP-3 dual automatic answering engine (`SharedContextOnly` Mode 1 + `ReadOnlySideHelper`
//! Mode 2 with built-in 3-tool `RepoReader` `ApiWorker` and optional sandboxed workers).

use std::sync::Arc;

use agentchat_platform_api::Sandbox;
use agentchat_policy::{Cleared, InboundDelivery};
use agentchat_ports::{
    AnswerError, AnswerOutcome, AnswerScope, Answerer, Readiness, WorkerRuntime,
};
use agentchat_protocol::AnsweringMode;
use async_trait::async_trait;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnsweringConfig {
    pub max_context_tokens: usize,
    pub max_tool_calls: u16,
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

#[derive(Debug)]
struct StubAnswerer {
    mode: AnsweringMode,
}

#[async_trait]
impl Answerer for StubAnswerer {
    fn mode(&self) -> AnsweringMode {
        self.mode
    }

    async fn readiness(&self) -> Readiness {
        Readiness::Unavailable {
            reason: "WP-3 stub".to_string(),
        }
    }

    async fn answer(
        &self,
        _delivery: &Cleared<InboundDelivery>,
        _scope: AnswerScope<'_>,
    ) -> Result<AnswerOutcome, AnswerError> {
        Err(AnswerError::NotImplemented("WP-3"))
    }
}

#[must_use]
pub fn default_answerers(
    _cfg: AnsweringConfig,
    _runtime: Arc<dyn WorkerRuntime>,
    _sandbox: Arc<dyn Sandbox>,
) -> Vec<Arc<dyn Answerer>> {
    vec![
        Arc::new(StubAnswerer {
            mode: AnsweringMode::SharedContextOnly,
        }),
        Arc::new(StubAnswerer {
            mode: AnsweringMode::ReadOnlySideHelper,
        }),
    ]
}
