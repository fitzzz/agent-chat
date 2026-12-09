#![forbid(unsafe_code)]

//! WP-2 direct office LAN transport quarantining `iroh 1.6.0` (Rule A7).

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

use agentchat_connector_api::BoxStream;
use agentchat_ports::{AckToken, Disposition, Incoming, Link, LinkError, LinkKind, Reachability};
use agentchat_protocol::{DeviceAddr, SealedEnvelope};
use async_trait::async_trait;
use futures_util::future::BoxFuture;
use futures_util::stream;

#[derive(Clone, Debug, Default)]
pub struct PeerAllowlist {
    allowed: Arc<RwLock<BTreeSet<[u8; 32]>>>,
}

impl PeerAllowlist {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow(&self, transport_pubkey: [u8; 32]) {
        self.allowed
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(transport_pubkey);
    }

    #[must_use]
    pub fn contains(&self, transport_pubkey: &[u8; 32]) -> bool {
        self.allowed
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(transport_pubkey)
    }
}

#[derive(Debug)]
pub struct IrohLink {
    _allowlist: PeerAllowlist,
}

impl IrohLink {
    pub fn bind(
        _transport_key: [u8; 32],
        _allowlist: PeerAllowlist,
    ) -> BoxFuture<'static, Result<Self, LinkError>> {
        Box::pin(async { Err(LinkError::NotImplemented("WP-2")) })
    }
}

#[async_trait]
impl Link for IrohLink {
    fn kind(&self) -> LinkKind {
        LinkKind::Direct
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
