#![forbid(unsafe_code)]

//! WP-2 REST Directory client + raw WebSocket relay (`/relay/v1/ws`) with automatic
//! SSE (`/api/v1/mailbox/stream`) and HTTPS long-poll fallback.

use std::sync::Arc;

use agentchat_connector_api::BoxStream;
use agentchat_ports::{
    AckToken, Directory, DirectoryError, Disposition, Incoming, Link, LinkError, LinkKind,
    Reachability,
};
use agentchat_protocol::{DeviceAddr, DeviceId, ParticipantId, SealedEnvelope, ShareId};
use agentchat_server_contract::{
    ActivityEventDto, CreateShareRequest, DeviceLoginPollRequest, DeviceLoginPollResponse,
    DeviceLoginStartRequest, DeviceLoginStartResponse, DeviceRecord, DirectoryParticipant,
    PeerPresence, PresenceUpdate, RedeemShareRequest, RedeemShareResponse, ServerInfo,
    SettingRequestDto, ShareRecord, SignedConnectorFeedDto, UpdateDeviceKeysRequest,
};
use async_trait::async_trait;
use futures_util::stream;
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
pub struct ServerClientConfig {
    pub base_url: String,
    pub device_id: Option<DeviceId>,
    pub bearer_token: Option<Zeroizing<String>>,
    pub allow_insecure_http: bool,
}

#[derive(Clone, Debug)]
pub struct ServerClient {
    cfg: ServerClientConfig,
}

impl ServerClient {
    pub fn new(cfg: ServerClientConfig) -> Result<Self, DirectoryError> {
        Ok(Self { cfg })
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.cfg.base_url
    }

    #[must_use]
    pub fn relay_link(&self) -> Arc<dyn Link> {
        Arc::new(self.clone())
    }
}

#[async_trait]
impl Directory for ServerClient {
    async fn server_info(&self) -> Result<ServerInfo, DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn start_device_login(
        &self,
        _req: &DeviceLoginStartRequest,
    ) -> Result<DeviceLoginStartResponse, DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn poll_device_login(
        &self,
        _req: &DeviceLoginPollRequest,
    ) -> Result<DeviceLoginPollResponse, DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn update_device_keys(
        &self,
        _req: &UpdateDeviceKeysRequest,
    ) -> Result<(), DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn find_participants(
        &self,
        _query: &str,
    ) -> Result<Vec<DirectoryParticipant>, DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn devices(
        &self,
        _participant: &ParticipantId,
    ) -> Result<Vec<DeviceRecord>, DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn create_share(&self, _req: &CreateShareRequest) -> Result<ShareRecord, DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn get_share(&self, _share: &ShareId) -> Result<ShareRecord, DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn redeem_share(
        &self,
        _share: &ShareId,
        _req: &RedeemShareRequest,
    ) -> Result<RedeemShareResponse, DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn revoke_share(&self, _share: &ShareId) -> Result<(), DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn publish_presence(&self, _update: &PresenceUpdate) -> Result<(), DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn fetch_presence(
        &self,
        _participant: &ParticipantId,
    ) -> Result<Vec<PeerPresence>, DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn fetch_setting_requests(&self) -> Result<Vec<SettingRequestDto>, DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn ack_setting_request(&self, _id: &str, _accepted: bool) -> Result<(), DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn post_activity_meta(&self, _event: &ActivityEventDto) -> Result<(), DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }

    async fn fetch_connector_feed(&self) -> Result<Option<SignedConnectorFeedDto>, DirectoryError> {
        Err(DirectoryError::NotImplemented("WP-2"))
    }
}

#[async_trait]
impl Link for ServerClient {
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
