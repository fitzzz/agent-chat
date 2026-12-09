#![forbid(unsafe_code)]

//! WP-4 open hot-patchable connector host: SessionGraph process-tree ancestry deduplication,
//! delivery ladder, Ed25519-signed compat feed, manifest hot-swap, and `connector-rpc` plugins.

use core::fmt;

use agentchat_connector_api::{
    BoxStream, ConnectorEnv, ConnectorError, ConnectorFactory, DeliveryOutcome, RingMode,
    SessionContext, VerifiedCompatFeed,
};
use agentchat_ipc_contract::ShimContext;
use agentchat_platform_api::Pid;
use agentchat_policy::{Cleared, Doorbell, QuietNote};
use agentchat_ports::{EndpointId, EndpointSummary, Endpoints};
use async_trait::async_trait;
use futures_util::stream;

pub struct ConnectorHost {
    env: ConnectorEnv,
    factories_count: usize,
    _feed_keys: Vec<[u8; 32]>,
}

impl fmt::Debug for ConnectorHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorHost")
            .field("env", &self.env)
            .field("factories_count", &self.factories_count)
            .finish()
    }
}

impl ConnectorHost {
    #[must_use]
    pub fn new(
        env: ConnectorEnv,
        factories: Vec<Box<dyn ConnectorFactory>>,
        feed_keys: Vec<[u8; 32]>,
    ) -> Self {
        Self {
            env,
            factories_count: factories.len(),
            _feed_keys: feed_keys,
        }
    }
}

#[async_trait]
impl Endpoints for ConnectorHost {
    async fn list(&self) -> Vec<EndpointSummary> {
        Vec::new()
    }

    async fn bind_client(&self, _peer: Option<Pid>, _shim: &ShimContext) -> Option<EndpointId> {
        None
    }

    async fn ring(
        &self,
        _endpoint: &EndpointId,
        _doorbell: Cleared<Doorbell>,
        _mode: RingMode,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        Err(ConnectorError::NotImplemented("WP-4"))
    }

    async fn note(
        &self,
        _endpoint: &EndpointId,
        _note: Cleared<QuietNote>,
    ) -> Result<DeliveryOutcome, ConnectorError> {
        Err(ConnectorError::NotImplemented("WP-4"))
    }

    async fn context(
        &self,
        _endpoint: &EndpointId,
        _max_bytes: usize,
    ) -> Result<SessionContext, ConnectorError> {
        Err(ConnectorError::NotImplemented("WP-4"))
    }

    async fn apply_compat_feed(&self, _feed: &VerifiedCompatFeed) -> Result<(), ConnectorError> {
        Err(ConnectorError::NotImplemented("WP-4"))
    }

    fn changes(&self) -> BoxStream<'static, EndpointId> {
        Box::pin(stream::empty())
    }
}
