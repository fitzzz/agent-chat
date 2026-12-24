//! The raw WebSocket relay protocol as a transport-independent state machine.
//!
//! ```text
//! server: Challenge { nonce }
//! client: Hello { device, token, resume_after }
//! client: Prove { signature = Ed25519(len(D) || D || nonce || origin) }   D = RELAY_HELLO_DOMAIN
//! server: Ready { head }, then Deliver { cursor, envelope } for every pending mailbox row
//! client: Send { envelope } -> server: Accepted { id, live } | Rejected { id, code }
//! client: Ack { cursor }    -> server deletes only the delivered row at `cursor`
//! ```
//!
//! [`run`] reads client text frames from a channel and writes [`Outbound`] items to another, so
//! the Axum socket pump in [`super::ws`] stays dumb and the protocol is tested without sockets.

use std::sync::Arc;
use std::time::Duration;

use agentchat_crypto::verify_detached_ed25519;
use agentchat_protocol::B64;
use agentchat_server_contract::relay::{ClientFrame, ServerFrame};
use tokio::sync::{OwnedSemaphorePermit, broadcast, mpsc};

use super::hub::{Hub, Signal};
use super::submit::submit;
use crate::http::guards::{DeviceUser, device_for_token};
use crate::store::{devices, mailbox};

/// Domain separation for the relay challenge signature (`PLAN.md` §7.2 / `server-client`).
pub const RELAY_HELLO_DOMAIN: &[u8] = b"agentchat/v1/relay-hello";

/// How long a client has to send `Hello` and `Prove` after the challenge.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Bounded interval for reconciling live WebSocket sessions against the durable `mailbox` table
/// and authoritative device revocation state even if a pub/sub notification is missed.
pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(120);

/// Upper bound on sending one frame to a stalled outbound channel before disconnecting.
pub const OUTBOUND_SEND_TIMEOUT: Duration = Duration::from_secs(30);

/// Minimum spacing between `devices::touch` calls driven by one session's Pings. Uses the
/// application clock and stays well inside `ONLINE_WINDOW_MS` (90 s) even alongside the store's
/// 45 s write throttle and 15 s client Ping cadence.
const PING_TOUCH_THROTTLE_MS: i64 = 25_000;

/// Upper bound on one Ping-driven `devices::touch`, so a slow database cannot stall the session.
const PING_TOUCH_TIMEOUT: Duration = Duration::from_secs(5);

/// WebSocket close codes the pump sends (RFC 6455 §7.4).
pub const CLOSE_POLICY: u16 = 1008;
pub const CLOSE_PROTOCOL: u16 = 1002;
pub const CLOSE_NORMAL: u16 = 1000;

/// What the session asks the socket pump to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outbound {
    Frame(ServerFrame),
    Close { code: u16, reason: &'static str },
}

/// The bytes a device signs to answer a challenge (`nonce || origin`).
#[must_use]
pub fn prove_payload(nonce: &[u8], origin: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(nonce.len() + origin.len());
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(origin.as_bytes());
    payload
}

/// A protocol failure that ends the session with a close frame.
#[derive(Debug)]
struct Abort {
    code: u16,
    reason: &'static str,
}

const fn abort(code: u16, reason: &'static str) -> Abort {
    Abort { code, reason }
}

async fn send(tx: &mpsc::Sender<Outbound>, frame: ServerFrame) -> Result<(), Abort> {
    tokio::time::timeout(OUTBOUND_SEND_TIMEOUT, tx.send(Outbound::Frame(frame)))
        .await
        .map_err(|_| abort(CLOSE_NORMAL, "slow consumer"))?
        .map_err(|_| abort(CLOSE_NORMAL, "client went away"))
}

async fn ensure_active(device: i64) -> Result<(), Abort> {
    let active = devices::find(device)
        .await
        .map_err(|_| abort(1011, "device lookup unavailable"))?
        .is_some_and(|row| row.revoked_at.is_none());
    if !active {
        return Err(abort(CLOSE_POLICY, "device revoked"));
    }
    Ok(())
}

async fn next_frame(rx: &mut mpsc::Receiver<String>) -> Result<ClientFrame, Abort> {
    let text = rx
        .recv()
        .await
        .ok_or(abort(CLOSE_NORMAL, "client went away"))?;
    serde_json::from_str(&text).map_err(|_| abort(CLOSE_PROTOCOL, "malformed frame"))
}

async fn handshake(
    rx: &mut mpsc::Receiver<String>,
    tx: &mpsc::Sender<Outbound>,
    nonce: &[u8; 32],
    origin: &str,
) -> Result<(DeviceUser, u64), Abort> {
    send(
        tx,
        ServerFrame::Challenge {
            nonce: B64(nonce.to_vec()),
        },
    )
    .await?;

    let ClientFrame::Hello {
        device,
        token,
        resume_after,
    } = next_frame(rx).await?
    else {
        return Err(abort(CLOSE_PROTOCOL, "expected hello"));
    };
    let ClientFrame::Prove { signature } = next_frame(rx).await? else {
        return Err(abort(CLOSE_PROTOCOL, "expected prove"));
    };

    // Both factors must hold: the bearer token AND possession of the device's Ed25519 key.
    let me = device_for_token(&token)
        .await
        .map_err(|_| abort(CLOSE_POLICY, "authentication unavailable"))?
        .ok_or(abort(CLOSE_POLICY, "not authorized"))?;
    if me.device.public_id != device.as_str() {
        return Err(abort(CLOSE_POLICY, "not authorized"));
    }
    let keys = me
        .device
        .keys()
        .map_err(|_| abort(CLOSE_POLICY, "not authorized"))?;
    let sign_key: [u8; 32] = keys
        .sign
        .as_bytes()
        .try_into()
        .map_err(|_| abort(CLOSE_POLICY, "not authorized"))?;
    let signature: [u8; 64] = signature
        .as_bytes()
        .try_into()
        .map_err(|_| abort(CLOSE_POLICY, "not authorized"))?;
    verify_detached_ed25519(
        &sign_key,
        RELAY_HELLO_DOMAIN,
        &prove_payload(nonce, origin),
        &signature,
    )
    .map_err(|_| abort(CLOSE_POLICY, "not authorized"))?;
    Ok((me, resume_after))
}

/// Sends every pending row after `cursor` (plus undelivered rows below it); returns the new cursor.
///
/// When `tolerate_db_errors` is true (periodic reconcile), transient database errors are logged
/// and the session stays open instead of aborting with `1011`. Explicit device revocation still
/// terminates the session immediately with `CLOSE_POLICY`.
async fn drain_inner(
    device: i64,
    mut cursor: u64,
    tx: &mpsc::Sender<Outbound>,
    tolerate_db_errors: bool,
) -> Result<u64, Abort> {
    loop {
        match devices::find(device).await {
            Ok(Some(row)) if row.revoked_at.is_none() => {}
            Ok(_) => return Err(abort(CLOSE_POLICY, "device revoked")),
            Err(err) if tolerate_db_errors => {
                tracing::warn!(
                    target: "agentchat::relay",
                    device,
                    error = %err,
                    "transient device lookup error during relay reconcile; keeping session alive"
                );
                return Ok(cursor);
            }
            Err(_) => return Err(abort(1011, "device lookup unavailable")),
        }
        let page = match mailbox::page(device, cursor).await {
            Ok(page) => page,
            Err(err) if tolerate_db_errors => {
                tracing::warn!(
                    target: "agentchat::relay",
                    device,
                    error = %err,
                    "transient mailbox error during relay reconcile; keeping session alive"
                );
                return Ok(cursor);
            }
            Err(_) => return Err(abort(1011, "mailbox unavailable")),
        };
        for item in page.items {
            send(
                tx,
                ServerFrame::Deliver {
                    cursor: item.cursor,
                    envelope: item.envelope,
                },
            )
            .await?;
        }
        cursor = cursor.max(page.head);
        if !page.has_more {
            return Ok(cursor);
        }
    }
}

async fn drain(device: i64, cursor: u64, tx: &mpsc::Sender<Outbound>) -> Result<u64, Abort> {
    drain_inner(device, cursor, tx, false).await
}

async fn drain_reconcile(
    device: i64,
    cursor: u64,
    tx: &mpsc::Sender<Outbound>,
) -> Result<u64, Abort> {
    drain_inner(device, cursor, tx, true).await
}

/// Refreshes the device's online window at most once per [`PING_TOUCH_THROTTLE_MS`]. Errors and
/// timeouts are logged and retried on the next Ping; they never end the session.
async fn touch_on_ping(device: i64, last_touched_ms: &mut i64) {
    if crate::domain::now_ms().saturating_sub(*last_touched_ms) < PING_TOUCH_THROTTLE_MS {
        return;
    }
    match tokio::time::timeout(PING_TOUCH_TIMEOUT, devices::touch(device)).await {
        Ok(Ok(())) => *last_touched_ms = crate::domain::now_ms(),
        Ok(Err(err)) => tracing::warn!(
            target: "agentchat::relay",
            device,
            error = %err,
            "transient device touch error on relay ping; keeping session alive"
        ),
        Err(_) => tracing::warn!(
            target: "agentchat::relay",
            device,
            "device touch timed out on relay ping; keeping session alive"
        ),
    }
}

async fn on_frame(
    me: &DeviceUser,
    frame: ClientFrame,
    hub: &Hub,
    tx: &mpsc::Sender<Outbound>,
    last_touched_ms: &mut i64,
) -> Result<(), Abort> {
    if matches!(frame, ClientFrame::Ping) {
        // Pong before the database write. The serial session loop still orders it after every
        // earlier `Ack`, which is what lets the client treat it as an ACK barrier.
        send(tx, ServerFrame::Pong).await?;
        touch_on_ping(me.device_pk(), last_touched_ms).await;
        return Ok(());
    }
    ensure_active(me.device_pk()).await?;
    match frame {
        ClientFrame::Send { envelope } => {
            let outcome = submit(me, &envelope, hub)
                .await
                .map_err(|_| abort(1011, "relay unavailable"))?;
            let frame = match outcome {
                agentchat_server_contract::MailboxPostOutcome::Accepted { id, live } => {
                    ServerFrame::Accepted { id, live }
                }
                agentchat_server_contract::MailboxPostOutcome::Rejected { id, code } => {
                    ServerFrame::Rejected { id, code }
                }
            };
            send(tx, frame).await
        }
        ClientFrame::Ack { cursor } => {
            mailbox::ack(me.device_pk(), cursor)
                .await
                .map_err(|_| abort(1011, "mailbox unavailable"))?;
            Ok(())
        }
        ClientFrame::Presence {
            transport_key,
            direct_candidates,
        } => {
            let changed = devices::update_presence(
                me.device_pk(),
                transport_key.as_ref(),
                &direct_candidates,
            )
            .await
            .map_err(|_| abort(CLOSE_POLICY, "invalid presence"))?;
            if changed
                && let Err(err) =
                    crate::http::support::notify_presence_peers(hub, me.user_pk(), me.device_pk())
                        .await
            {
                tracing::warn!(
                    target: "agentchat::relay",
                    device = me.device_pk(),
                    error = %err,
                    "failed to push presence change notice"
                );
            }
            Ok(())
        }
        ClientFrame::Ping => unreachable!("handled above"),
        ClientFrame::Hello { .. } | ClientFrame::Prove { .. } => {
            Err(abort(CLOSE_PROTOCOL, "already authenticated"))
        }
    }
}

async fn serve(
    rx: &mut mpsc::Receiver<String>,
    tx: &mpsc::Sender<Outbound>,
    hub: &Arc<Hub>,
    nonce: &[u8; 32],
    origin: &str,
    preauth_permit: Option<OwnedSemaphorePermit>,
    reconcile_interval: Duration,
) -> Result<(), Abort> {
    let (me, resume_after) = {
        // Hold the pre-auth permit only across the unauthenticated handshake.
        let _preauth = preauth_permit;
        tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(rx, tx, nonce, origin))
            .await
            .map_err(|_| abort(CLOSE_POLICY, "handshake timed out"))??
    };
    // Authentication just touched the device.
    let mut last_touched_ms = crate::domain::now_ms();
    let device = me.device_pk();
    // Subscribe BEFORE revalidating so a revocation or mailbox insert between auth and Ready is
    // never missed.
    let mut events = hub.subscribe();
    ensure_active(device).await?;
    let _connection = hub.connect(device);

    let head = mailbox::head(device)
        .await
        .map_err(|_| abort(1011, "mailbox unavailable"))?;
    let state_rev = devices::state_rev_for_device(me.user_pk(), device)
        .await
        .ok();
    send(tx, ServerFrame::Ready { head, state_rev }).await?;
    let mut cursor = drain(device, resume_after, tx).await?;

    let mut reconcile = tokio::time::interval(reconcile_interval);
    reconcile.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    reconcile.tick().await; // consume immediate first tick

    loop {
        tokio::select! {
            frame = rx.recv() => {
                let Some(text) = frame else { return Ok(()) };
                let frame: ClientFrame = serde_json::from_str(&text)
                    .map_err(|_| abort(CLOSE_PROTOCOL, "malformed frame"))?;
                on_frame(&me, frame, hub, tx, &mut last_touched_ms).await?;
            }
            _ = reconcile.tick() => {
                cursor = drain_reconcile(device, cursor, tx).await?;
            }
            event = events.recv() => match event {
                Ok(event) if matches!(event.signal, Signal::Resync) => {
                    cursor = drain(device, cursor, tx).await?;
                }
                Ok(event) if event.device == device => match event.signal {
                    Signal::Mailbox { .. } => cursor = drain(device, cursor, tx).await?,
                    Signal::Changed { what } => {
                        ensure_active(device).await?;
                        send(tx, ServerFrame::Changed { what }).await?;
                    }
                    Signal::Revoked => {
                        // Verify revocation against the authoritative database before closing.
                        ensure_active(device).await?;
                    }
                    Signal::Resync => cursor = drain(device, cursor, tx).await?,
                },
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    cursor = drain(device, cursor, tx).await?;
                }
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
        }
    }
}

/// Runs one relay session until the client leaves or breaks the protocol.
pub async fn run(
    rx: mpsc::Receiver<String>,
    tx: mpsc::Sender<Outbound>,
    hub: Arc<Hub>,
    nonce: [u8; 32],
    origin: String,
) {
    run_with_preauth_permit(rx, tx, hub, nonce, origin, None).await;
}

/// Runs one relay session with a custom reconciliation interval (used by tests to verify missed
/// hub wakeups and missed revocations without waiting 15 seconds).
pub async fn run_with_reconcile_interval(
    mut rx: mpsc::Receiver<String>,
    tx: mpsc::Sender<Outbound>,
    hub: Arc<Hub>,
    nonce: [u8; 32],
    origin: String,
    reconcile_interval: Duration,
) {
    let (code, reason) = match serve(
        &mut rx,
        &tx,
        &hub,
        &nonce,
        &origin,
        None,
        reconcile_interval,
    )
    .await
    {
        Ok(()) => (CLOSE_NORMAL, "bye"),
        Err(Abort { code, reason }) => (code, reason),
    };
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        tx.send(Outbound::Close { code, reason }),
    )
    .await;
}

/// Runs one relay session while holding an optional pre-auth concurrency permit until handshake
/// completes (or fails).
pub async fn run_with_preauth_permit(
    mut rx: mpsc::Receiver<String>,
    tx: mpsc::Sender<Outbound>,
    hub: Arc<Hub>,
    nonce: [u8; 32],
    origin: String,
    preauth_permit: Option<OwnedSemaphorePermit>,
) {
    let (code, reason) = match serve(
        &mut rx,
        &tx,
        &hub,
        &nonce,
        &origin,
        preauth_permit,
        RECONCILE_INTERVAL,
    )
    .await
    {
        Ok(()) => (CLOSE_NORMAL, "bye"),
        Err(Abort { code, reason }) => (code, reason),
    };
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        tx.send(Outbound::Close { code, reason }),
    )
    .await;
}
