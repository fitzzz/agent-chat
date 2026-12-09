use core::fmt;
use std::sync::Arc;

use agentchat_connector_api::BoxStream;
use agentchat_ports::{
    AckToken, Clock, Disposition, Incoming, Link, LinkError, LinkKind, Reachability,
};
use agentchat_protocol::{DeviceAddr, SealedEnvelope};
use async_trait::async_trait;
use futures_util::stream;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterConfig {
    pub direct_connect_timeout_ms: u64,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            direct_connect_timeout_ms: 1_500,
        }
    }
}

/// Sole module allowed to call `Link::send` across the workspace (Law L10 / Rule A12).
pub struct HybridRouter {
    _direct: Option<Arc<dyn Link>>,
    _relay: Arc<dyn Link>,
    _cfg: RouterConfig,
    _clock: Arc<dyn Clock>,
}

impl fmt::Debug for HybridRouter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridRouter")
            .field("has_direct", &self._direct.is_some())
            .field("cfg", &self._cfg)
            .finish()
    }
}

impl HybridRouter {
    #[must_use]
    pub fn new(
        direct: Option<Arc<dyn Link>>,
        relay: Arc<dyn Link>,
        cfg: RouterConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            _direct: direct,
            _relay: relay,
            _cfg: cfg,
            _clock: clock,
        }
    }
}

#[async_trait]
impl Link for HybridRouter {
    fn kind(&self) -> LinkKind {
        LinkKind::Relay
    }

    async fn reachability(&self, _peer: &DeviceAddr) -> Reachability {
        Reachability::Offline
    }

    async fn send(
        &self,
        _to: &DeviceAddr,
        _envelope: &SealedEnvelope,
    ) -> Result<Disposition, LinkError> {
        Err(LinkError::NotImplemented("WP-2"))
    }

    fn incoming(&self) -> BoxStream<'static, Incoming> {
        Box::pin(stream::empty())
    }

    async fn ack(&self, _token: AckToken) -> Result<(), LinkError> {
        Err(LinkError::NotImplemented("WP-2"))
    }

    async fn update_peer_candidates(
        &self,
        _peer: &DeviceAddr,
        _transport_key: Option<&[u8]>,
        _candidates: &[String],
    ) -> Result<(), LinkError> {
        Err(LinkError::NotImplemented("WP-2"))
    }
}
