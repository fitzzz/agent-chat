#![forbid(unsafe_code)]

//! WP-4 $0 pure-Rust Axum MockModel server (Anthropic Messages + OpenAI Responses/Completions SSE)
//! and Tier-1 replay / Tier-2 live contract verification runner.

use thiserror::Error;

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum MockModelError {
    #[error("mock model server error: {0}")]
    Server(String),
    #[error("not yet implemented ({0})")]
    NotImplemented(&'static str),
}

#[derive(Clone, Debug, Default)]
pub struct MockModelConfig {
    pub bind_addr: String,
}

pub async fn start_mock_server(_cfg: MockModelConfig) -> Result<(), MockModelError> {
    Err(MockModelError::NotImplemented("WP-4"))
}
