//! `DeviceTokens`: the stateless bearer-token guard for `/api/v1` device routes.
//!
//! The raw token is hashed with SHA-256 and looked up by hash; the database never stores it.
//! Tokens are refused over plain `http://` unless `AGENTCHAT_ALLOW_INSECURE_HTTP=1`.

use agentchat_protocol::{DeviceId, ParticipantId};
use laravel::auth::{Authenticatable, RequestGuard};
use laravel::hash::PasswordHash;
use laravel::prelude::*;

use crate::config::ServerSettings;
use crate::domain::secrets::sha256_hex;
use crate::store::devices::{self, DeviceRow};
use crate::store::users::{self, UserRow};

/// The authenticated principal on device routes: one device and its owning participant.
#[derive(Clone, Debug)]
pub struct DeviceUser {
    pub device: DeviceRow,
    pub user: UserRow,
}

impl DeviceUser {
    #[must_use]
    pub const fn device_pk(&self) -> i64 {
        self.device.id
    }

    #[must_use]
    pub const fn user_pk(&self) -> i64 {
        self.user.id
    }

    pub fn device_id(&self) -> laravel::Result<DeviceId> {
        self.device.device_id()
    }

    pub fn participant(&self) -> laravel::Result<ParticipantId> {
        self.user.participant()
    }
}

impl Authenticatable for DeviceUser {
    type Id = i64;

    fn auth_id(&self) -> i64 {
        self.device.id
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

/// Resolves the device behind a raw bearer token (shared by the guard and the WebSocket relay).
pub async fn device_for_token(token: &str) -> laravel::Result<Option<DeviceUser>> {
    let hash = sha256_hex(token);
    let Some(device) = devices::find_active_by_token_hash(&hash).await? else {
        return Ok(None);
    };
    let Some(user) = users::find(device.user_id).await? else {
        return Ok(None);
    };
    devices::touch(device.id).await?;
    Ok(Some(DeviceUser { device, user }))
}

/// Whether bearer tokens may travel over this request's scheme.
#[must_use]
pub fn transport_allowed(request: &Request, settings: &ServerSettings) -> bool {
    settings.allow_insecure_http || request.is_secure()
}

/// The `RequestGuard` registered with `Authenticate::via::<DeviceTokens>()`.
#[derive(Debug, Default)]
pub struct DeviceTokens;

impl RequestGuard for DeviceTokens {
    type User = DeviceUser;

    async fn user(&self, request: &Request) -> laravel::Result<Option<DeviceUser>> {
        let Some(token) = request.bearer_token() else {
            return Ok(None);
        };
        let config = laravel::config();
        if !transport_allowed(request, config.section::<ServerSettings>()) {
            return Err(laravel::abort_with(
                403,
                "device tokens require https (set AGENTCHAT_ALLOW_INSECURE_HTTP=1 only on a trusted LAN)",
            ));
        }
        device_for_token(token).await
    }
}
