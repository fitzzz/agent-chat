//! HTTPS fallbacks for networks that block WebSockets: `POST /api/v1/mailbox`, long-poll
//! `GET /api/v1/mailbox?after=&wait=`, native SSE `GET /api/v1/mailbox/stream`, and
//! `POST /api/v1/mailbox/ack`. All of them read the same `mailbox` table as the WebSocket relay.

use std::sync::Arc;
use std::time::Duration;

use agentchat_server_contract::sse::MailboxEvent;
use agentchat_server_contract::{
    MailboxAckRequest, MailboxPage, MailboxPostOutcome, MailboxPostRequest,
};
use laravel::auth::Authenticated;
use laravel::container::Inject;
use laravel::http::NoContent;
use laravel::http::sse::{Event, EventStream};
use laravel::prelude::*;
use tokio::sync::broadcast;

use super::hub::{Hub, Signal};
use super::submit::submit;
use crate::domain::limits::{LONG_POLL_MAX_S, SSE_MAX_STREAM_S};
use crate::http::extract::{ApiJson, QueryParams};
use crate::http::guards::DeviceUser;
use crate::store::{devices, mailbox};

/// `POST /api/v1/mailbox`
pub async fn post(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    ApiJson(body): ApiJson<MailboxPostRequest>,
) -> laravel::Result<Json<MailboxPostOutcome>> {
    Ok(Json(submit(&me, &body.envelope, &hub).await?))
}

/// `POST /api/v1/mailbox/ack`: durable recipient ACK deletes the single delivered row at `cursor`.
pub async fn ack(
    Authenticated(me): Authenticated<DeviceUser>,
    ApiJson(body): ApiJson<MailboxAckRequest>,
) -> laravel::Result<NoContent> {
    mailbox::ack(me.device_pk(), body.cursor).await?;
    Ok(NoContent)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitOutcome {
    Mail,
    Revoked,
    Timeout,
}

/// Waits until the hub signals new mail or revocation for `device`, or `timeout` passes.
async fn wait_for_mail(
    events: &mut broadcast::Receiver<super::hub::HubEvent>,
    device: i64,
    timeout: Duration,
) -> WaitOutcome {
    let wait = async {
        loop {
            match events.recv().await {
                Ok(event) if event.device == device => match event.signal {
                    Signal::Mailbox { .. } => return WaitOutcome::Mail,
                    Signal::Revoked => return WaitOutcome::Revoked,
                    Signal::Changed { .. } => {}
                },
                Ok(_) => {}
                Err(
                    broadcast::error::RecvError::Lagged(_) | broadcast::error::RecvError::Closed,
                ) => return WaitOutcome::Mail,
            }
        }
    };
    tokio::time::timeout(timeout, wait)
        .await
        .unwrap_or(WaitOutcome::Timeout)
}

async fn is_revoked(device: i64) -> laravel::Result<bool> {
    Ok(devices::find(device)
        .await?
        .is_none_or(|row| row.revoked_at.is_some()))
}

/// `GET /api/v1/mailbox?after=<cursor>&wait=<seconds>` (long-poll, `wait` capped at 25 s).
pub async fn long_poll(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    query: QueryParams,
) -> laravel::Result<Json<MailboxPage>> {
    let after = query.u64("after")?.unwrap_or(0);
    let wait = query.u64("wait")?.unwrap_or(0).min(LONG_POLL_MAX_S);
    let device = me.device_pk();
    // Subscribe before the first read so an insert between read and wait still wakes us.
    let mut events = hub.subscribe();
    let page = mailbox::page(device, after).await?;
    if !page.items.is_empty() || wait == 0 {
        return Ok(Json(page));
    }
    if wait_for_mail(&mut events, device, Duration::from_secs(wait)).await == WaitOutcome::Revoked
        || is_revoked(device).await?
    {
        return Err(laravel::abort_with(401, "device revoked"));
    }
    Ok(Json(mailbox::page(device, after).await?))
}

/// `GET /api/v1/mailbox/stream?after=<cursor>&max_s=<seconds>` (native SSE).
///
/// Sends the backlog as `deliver` events, then pushes `deliver`/`changed` events live until
/// `max_s` (capped at 300 s) passes; clients reconnect with their latest cursor.
pub async fn stream(
    Authenticated(me): Authenticated<DeviceUser>,
    hub: Inject<Hub>,
    query: QueryParams,
) -> laravel::Result<EventStream> {
    let after = query.u64("after")?.unwrap_or(0);
    let max_s = query
        .u64("max_s")?
        .unwrap_or(SSE_MAX_STREAM_S)
        .min(SSE_MAX_STREAM_S);
    let device = me.device_pk();
    let hub: Arc<Hub> = hub.into();

    let stream = EventStream::channel(async move |sender| {
        let _connection = hub.connect(device);
        let mut events = hub.subscribe();

        let drain = async |mut cursor: u64| -> laravel::Result<u64> {
            loop {
                let page = mailbox::page(device, cursor).await?;
                for item in page.items {
                    sender
                        .send(Event::new(
                            "deliver",
                            Json(MailboxEvent::Deliver {
                                cursor: item.cursor,
                                envelope: item.envelope,
                            }),
                        ))
                        .await?;
                }
                cursor = cursor.max(page.head);
                if !page.has_more {
                    return Ok(cursor);
                }
            }
        };

        let mut cursor = drain(after).await?;
        sender
            .send(Event::new(
                "available",
                Json(MailboxEvent::Available { head: cursor }),
            ))
            .await?;

        let deadline = tokio::time::sleep(Duration::from_secs(max_s));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                () = &mut deadline => break,
                event = events.recv() => match event {
                    Ok(event) if event.device == device => match event.signal {
                        Signal::Mailbox { .. } => {
                            cursor = drain(cursor).await?;
                        }
                        Signal::Changed { what } => {
                            sender
                                .send(Event::new("changed", Json(MailboxEvent::Changed { what })))
                                .await?;
                        }
                        Signal::Revoked => break,
                    },
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        if is_revoked(device).await? {
                            break;
                        }
                        cursor = drain(cursor).await?;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                },
            }
        }
        Ok(())
    });
    Ok(stream)
}
