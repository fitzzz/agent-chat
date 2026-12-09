#![forbid(unsafe_code)]

//! WP-3 headless, 100% ports-only daemon core engine (Law L4 / Rule A8).

pub mod pipeline;

use core::fmt;
use std::sync::Arc;

use agentchat_brand::Brand;
use agentchat_platform_api::DaemonPlatform;
use agentchat_policy::Limits;
use agentchat_ports::{Answerer, Clock, Directory, Endpoints, Entropy, Link, Store};
use futures_util::future::BoxFuture;
use thiserror::Error;
use tokio_util::sync::CancellationToken;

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

#[derive(Clone, Debug)]
pub struct DaemonConfig {
    pub brand: Brand,
    pub limits: Limits,
    pub server_url: Option<String>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            brand: Brand::CURRENT,
            limits: Limits::default(),
            server_url: None,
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
    pub fn run(
        _parts: DaemonParts,
        _cfg: DaemonConfig,
        _shutdown: CancellationToken,
    ) -> BoxFuture<'static, Result<(), DaemonError>> {
        Box::pin(async { Err(DaemonError::NotImplemented("WP-3")) })
    }
}
