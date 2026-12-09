//! The single relay intake pipeline shared by the WebSocket relay and `POST /api/v1/mailbox`.
//!
//! The steps, in order: size cap (`max_envelope_bytes`); per-device rate limit;
//! `crypto::verify_envelope` against the *authenticated* sender's Ed25519 key; sender binding;
//! version/TTL/skew; recipient + grant relation check; idempotent ciphertext insert; hub wake.
//!
//! The server never opens the ciphertext and never logs envelope bytes.

use agentchat_crypto::verify_envelope;
use agentchat_protocol::{EnvelopeHeader, EnvelopeId, ReasonCode, SealedEnvelope};
use agentchat_server_contract::MailboxPostOutcome;
use laravel::prelude::*;
use laravel::rate_limit::{self, Limit};

use super::hub::{Hub, HubEvent, Signal};
use crate::domain::envelope::{check_size, check_timing};
use crate::domain::limits::{RATE_WINDOW_S, RELAY_SENDS_PER_WINDOW};
use crate::domain::now_ms;
use crate::domain::relation::{Party, check_relation};
use crate::http::guards::DeviceUser;
use crate::store::mailbox::{self, Inserted, NewItem};
use crate::store::{devices, shares, users};

/// The id reported when a rejected envelope's header could not even be parsed.
#[must_use]
pub fn unknown_envelope_id() -> EnvelopeId {
    EnvelopeId::from_timestamp_and_random(0, [0; 10])
}

fn rejected(id: &EnvelopeId, code: ReasonCode) -> MailboxPostOutcome {
    tracing::debug!(?code, "relay rejected an envelope");
    MailboxPostOutcome::Rejected {
        id: id.clone(),
        code,
    }
}

/// Validates and stores one envelope from an authenticated device.
///
/// # Errors
///
/// Only infrastructure failures (database, cache) are errors; every policy outcome is a
/// [`MailboxPostOutcome`].
pub async fn submit(
    sender: &DeviceUser,
    sealed: &SealedEnvelope,
    hub: &Hub,
) -> laravel::Result<MailboxPostOutcome> {
    let unverified = serde_json::from_slice::<EnvelopeHeader>(sealed.hdr.as_bytes()).ok();
    let id = unverified
        .as_ref()
        .map_or_else(unknown_envelope_id, |header| header.id.clone());

    let size = match check_size(sealed) {
        Ok(size) => size,
        Err(code) => return Ok(rejected(&id, code)),
    };
    if unverified.is_none() {
        return Ok(rejected(&id, ReasonCode::PolicyDenied));
    }

    let key = format!("relay-send:{}", sender.device_pk());
    let window = i64::try_from(RATE_WINDOW_S).unwrap_or(600);
    if rate_limit::attempt(&key, Limit::per(RELAY_SENDS_PER_WINDOW, window.seconds()))
        .await?
        .is_err()
    {
        return Ok(rejected(&id, ReasonCode::RateLimited));
    }

    let Ok(header) = verify_envelope(sealed, &sender.device.keys()?) else {
        return Ok(rejected(&id, ReasonCode::NotAuthorized));
    };
    if header.from.device != sender.device_id()?
        || header.from.participant != sender.participant()?
    {
        return Ok(rejected(&id, ReasonCode::NotAuthorized));
    }

    let now = now_ms();
    let expires_at = match check_timing(&header, u64::try_from(now).unwrap_or(0)) {
        Ok(expires_at) => i64::try_from(expires_at).unwrap_or(i64::MAX),
        Err(code) => return Ok(rejected(&id, code)),
    };

    let Some(recipient) = devices::find_by_public_id(header.to.device.as_str()).await? else {
        return Ok(rejected(&id, ReasonCode::NotAuthorized));
    };
    let Some(recipient_user) = users::find(recipient.user_id).await? else {
        return Ok(rejected(&id, ReasonCode::NotAuthorized));
    };
    if recipient_user.participant()? != header.to.participant {
        return Ok(rejected(&id, ReasonCode::NotAuthorized));
    }

    let grant = shares::find_grant_by_public_id(header.grant.as_str()).await?;
    let relation = check_relation(
        Party {
            device: sender.device_pk(),
            user: sender.user_pk(),
            device_revoked: sender.device.revoked_at.is_some(),
        },
        Party {
            device: recipient.id,
            user: recipient.user_id,
            device_revoked: recipient.revoked_at.is_some(),
        },
        grant.as_ref().map(|grant| grant.facts(now)),
    );
    if let Err(code) = relation {
        return Ok(rejected(&id, code));
    }
    let Some(grant) = grant else {
        return Ok(rejected(&id, ReasonCode::NotAuthorized));
    };

    let inserted = mailbox::insert(NewItem {
        envelope_id: header.id.as_str(),
        to_device_id: recipient.id,
        from_device_id: sender.device_pk(),
        grant_id: grant.id,
        sealed,
        size_bytes: i64::try_from(size).unwrap_or(i64::MAX),
        expires_at,
    })
    .await?;

    match inserted {
        Inserted::New(cursor) => {
            hub.notify(HubEvent {
                device: recipient.id,
                signal: Signal::Mailbox {
                    head: u64::try_from(cursor).unwrap_or(0),
                },
            })
            .await;
            Ok(MailboxPostOutcome::Accepted {
                id: header.id,
                live: hub.is_connected(recipient.id),
            })
        }
        Inserted::Duplicate(_) => Ok(MailboxPostOutcome::Accepted {
            id: header.id,
            live: false,
        }),
        Inserted::Conflict => Ok(rejected(&id, ReasonCode::PolicyDenied)),
        Inserted::QuotaExceeded => Ok(rejected(&id, ReasonCode::RateLimited)),
    }
}
