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
use tokio::time::Instant;

use super::hub::{Hub, Signal};
use super::session::RECONCILE_INTERVAL;
use super::submit::submit;
use crate::domain::limits::{LONG_POLL_MAX_S, SSE_MAX_STREAM_S};
use crate::http::extract::{ApiJson, QueryParams};
use crate::http::guards::DeviceUser;
use crate::store::{devices, mailbox};

/// Maximum time a backlog-only (`max_s=0`) SSE send may stall on a slow consumer.
const SSE_STALL_TIMEOUT: Duration = Duration::from_secs(30);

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
                Ok(event) if matches!(event.signal, Signal::Resync) => return WaitOutcome::Mail,
                Ok(event) if event.device == device => match event.signal {
                    Signal::Mailbox { .. } | Signal::Resync => return WaitOutcome::Mail,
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
    // Subscribe before revalidating and reading so neither revocation nor new mail is missed.
    let mut events = hub.subscribe();
    if is_revoked(device).await? {
        return Err(laravel::abort_with(401, "device revoked"));
    }
    let page = mailbox::page(device, after).await?;
    if !page.items.is_empty() || wait == 0 {
        return Ok(Json(page));
    }
    let outcome = wait_for_mail(&mut events, device, Duration::from_secs(wait)).await;
    if is_revoked(device).await? {
        return Err(laravel::abort_with(401, "device revoked"));
    }
    let _ = outcome;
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
        // Subscribe BEFORE revalidating so a revocation in the startup gap is never missed.
        let mut events = hub.subscribe();
        if is_revoked(device).await? {
            return Ok(());
        }
        let _connection = hub.connect(device);
        let deadline = if max_s > 0 {
            Some(Instant::now() + Duration::from_secs(max_s))
        } else {
            None
        };

        let send_bounded = async |event: Event| -> laravel::Result<bool> {
            let timeout = match deadline {
                Some(limit) => {
                    let Some(rem) = limit.checked_duration_since(Instant::now()) else {
                        return Ok(false);
                    };
                    rem.min(SSE_STALL_TIMEOUT)
                }
                None => SSE_STALL_TIMEOUT,
            };
            match tokio::time::timeout(timeout, sender.send(event)).await {
                Ok(Ok(())) => Ok(true),
                Ok(Err(_)) | Err(_) => Ok(false),
            }
        };

        let drain = async |mut cursor: u64| -> laravel::Result<Option<u64>> {
            loop {
                if is_revoked(device).await? {
                    return Ok(None);
                }
                if deadline.is_some_and(|limit| Instant::now() >= limit) {
                    return Ok(None);
                }
                let page = mailbox::page(device, cursor).await?;
                for item in page.items {
                    if !send_bounded(Event::new(
                        "deliver",
                        Json(MailboxEvent::Deliver {
                            cursor: item.cursor,
                            envelope: item.envelope,
                        }),
                    ))
                    .await?
                    {
                        return Ok(None);
                    }
                }
                cursor = cursor.max(page.head);
                if !page.has_more {
                    return Ok(Some(cursor));
                }
            }
        };

        let Some(mut cursor) = drain(after).await? else {
            return Ok(());
        };
        if !send_bounded(Event::new(
            "available",
            Json(MailboxEvent::Available { head: cursor }),
        ))
        .await?
        {
            return Ok(());
        }

        // `max_s=0` explicitly requests backlog-only delivery and closes cleanly after `available`.
        let Some(deadline_instant) = deadline else {
            return Ok(());
        };

        let sleep = tokio::time::sleep_until(deadline_instant);
        tokio::pin!(sleep);
        let mut reconcile = tokio::time::interval(RECONCILE_INTERVAL);
        reconcile.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        reconcile.tick().await;

        loop {
            tokio::select! {
                () = &mut sleep => break,
                _ = reconcile.tick() => {
                    let Some(next) = drain(cursor).await? else { break };
                    cursor = next;
                }
                event = events.recv() => match event {
                    Ok(event) if matches!(event.signal, Signal::Resync) => {
                        let Some(next) = drain(cursor).await? else { break };
                        cursor = next;
                    }
                    Ok(event) if event.device == device => match event.signal {
                        Signal::Mailbox { .. } | Signal::Resync => {
                            let Some(next) = drain(cursor).await? else { break };
                            cursor = next;
                        }
                        Signal::Changed { what } => {
                            if is_revoked(device).await? {
                                break;
                            }
                            if !send_bounded(Event::new("changed", Json(MailboxEvent::Changed { what }))).await? {
                                break;
                            }
                        }
                        Signal::Revoked => {
                            if is_revoked(device).await? {
                                break;
                            }
                        }
                    },
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let Some(next) = drain(cursor).await? else { break };
                        cursor = next;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                },
            }
        }
        Ok(())
    })
    .keep_alive(15.seconds());
    Ok(stream)
}
