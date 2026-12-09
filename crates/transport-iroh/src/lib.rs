#![forbid(unsafe_code)]

//! WP-2 direct office LAN transport quarantining `iroh 1.6.0` (Rule A7).
//!
//! * `presets::Minimal` + `RelayMode::Disabled` + `clear_address_lookup()` + a server-fed
//!   [`MemoryLookup`]: zero n0 relays, zero pkarr/DNS publishing, zero mDNS.
//! * Peers are admitted ONLY when their iroh transport key is in the [`PeerAllowlist`]. The check
//!   runs in an `after_handshake` endpoint hook (connection refused before any application
//!   stream exists) and again before every stream is read, so a revoked peer is cut off at once
//!   and zero payload bytes from an unallowlisted peer are ever read.
//! * Wire framing per bidirectional stream: `u32be length || SealedEnvelope JSON`
//!   (`<= max_envelope_bytes`), answered by a single transport ACK byte written only after the
//!   daemon calls [`Link::ack`] — i.e. after `Store::inbox_accept` committed durably.

use core::fmt;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use agentchat_connector_api::BoxStream;
use agentchat_ports::{AckToken, Disposition, Incoming, Link, LinkError, LinkKind, Reachability};
use agentchat_protocol::{DeviceAddr, EnvelopeHeader, LAN_ALPN_V1, ReasonCode, SealedEnvelope};
use async_trait::async_trait;
use futures_util::future::{BoxFuture, Either, select};
use futures_util::stream;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{
    AfterHandshakeOutcome, Connection, EndpointHooks, RecvStream, SendStream, VarInt, presets,
};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayMode, SecretKey, TransportAddr};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// The single transport ACK byte written after durable local acceptance.
pub const TRANSPORT_ACK: u8 = 0x06;
/// Default frame ceiling (`policy::Limits::max_envelope_bytes`, docs/rules/limits.md).
pub const DEFAULT_MAX_ENVELOPE_BYTES: u32 = 262_144;
/// QUIC application close / stream stop code for unallowlisted or misbehaving peers.
const REJECT_CODE: u32 = 0x4143; // "AC"

/// Shared, live-updatable set of iroh transport public keys allowed to talk to this device.
///
/// The daemon keeps a clone and calls [`PeerAllowlist::allow`] / [`PeerAllowlist::revoke`] as
/// contacts are pinned or revoked; changes take effect for the next stream.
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

    /// Removes a peer; returns whether it was present.
    pub fn revoke(&self, transport_pubkey: &[u8; 32]) -> bool {
        self.allowed
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(transport_pubkey)
    }

    #[must_use]
    pub fn contains(&self, transport_pubkey: &[u8; 32]) -> bool {
        self.allowed
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(transport_pubkey)
    }
}

/// Tunables for [`IrohLink::bind_with`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IrohLinkConfig {
    /// Local UDP socket to bind (default `0.0.0.0:0`).
    pub bind_addr: SocketAddr,
    /// Maximum accepted `SealedEnvelope` frame size in bytes.
    pub max_envelope_bytes: u32,
    /// How long a received envelope waits for the daemon's durable `ack` before the stream is
    /// reset (the sender then retries or fails over to the relay).
    pub ack_timeout: Duration,
    /// Per-frame read deadline (slow-loris guard).
    pub read_timeout: Duration,
}

impl Default for IrohLinkConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            max_envelope_bytes: DEFAULT_MAX_ENVELOPE_BYTES,
            ack_timeout: Duration::from_secs(30),
            read_timeout: Duration::from_secs(10),
        }
    }
}

/// `after_handshake` hook: refuses any connection whose remote key is not allowlisted.
#[derive(Debug)]
struct AllowlistHook {
    allowlist: PeerAllowlist,
}

impl EndpointHooks for AllowlistHook {
    fn after_handshake<'a>(
        &'a self,
        conn: &'a Connection,
    ) -> impl Future<Output = AfterHandshakeOutcome> + Send + 'a {
        let allowed = self.allowlist.contains(conn.remote_id().as_bytes());
        async move {
            if allowed {
                AfterHandshakeOutcome::accept()
            } else {
                AfterHandshakeOutcome::Reject {
                    error_code: VarInt::from_u32(REJECT_CODE),
                    reason: b"peer not allowlisted".to_vec(),
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct PeerRoute {
    key: PublicKey,
    candidates: Vec<SocketAddr>,
}

struct Shared {
    endpoint: Endpoint,
    lookup: MemoryLookup,
    allowlist: PeerAllowlist,
    cfg: IrohLinkConfig,
    routes: RwLock<HashMap<DeviceAddr, PeerRoute>>,
    pool: Mutex<HashMap<PublicKey, Connection>>,
    pending_acks: Mutex<HashMap<u64, oneshot::Sender<()>>>,
    next_cursor: AtomicU64,
    incoming_tx: mpsc::UnboundedSender<Incoming>,
    shutdown: watch::Sender<bool>,
}

/// Direct office-LAN [`Link`] over iroh QUIC with relays disabled.
pub struct IrohLink {
    shared: Arc<Shared>,
    incoming_rx: Arc<AsyncMutex<Option<mpsc::UnboundedReceiver<Incoming>>>>,
    accept_task: JoinHandle<()>,
}

impl fmt::Debug for IrohLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohLink")
            .field(
                "endpoint_id",
                &self.shared.endpoint.id().fmt_short().to_string(),
            )
            .field("cfg", &self.shared.cfg)
            .finish()
    }
}

impl Drop for IrohLink {
    fn drop(&mut self) {
        let _ = self.shared.shutdown.send(true);
        self.accept_task.abort();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let endpoint = self.shared.endpoint.clone();
            handle.spawn(async move {
                endpoint.close().await;
            });
        }
    }
}

fn io_err(err: impl fmt::Display) -> LinkError {
    LinkError::Io(err.to_string())
}

impl IrohLink {
    /// Binds the LAN endpoint with default [`IrohLinkConfig`] (frozen WP-0 factory signature).
    pub fn bind(
        transport_key: [u8; 32],
        allowlist: PeerAllowlist,
    ) -> BoxFuture<'static, Result<Self, LinkError>> {
        Self::bind_with(transport_key, allowlist, IrohLinkConfig::default())
    }

    /// Binds the LAN endpoint with explicit tunables.
    pub fn bind_with(
        transport_key: [u8; 32],
        allowlist: PeerAllowlist,
        cfg: IrohLinkConfig,
    ) -> BoxFuture<'static, Result<Self, LinkError>> {
        Box::pin(async move {
            let lookup = MemoryLookup::with_provenance("agentchat-directory");
            let endpoint = Endpoint::builder(presets::Minimal)
                .secret_key(SecretKey::from_bytes(&transport_key))
                .relay_mode(RelayMode::Disabled)
                .clear_address_lookup()
                .address_lookup(lookup.clone())
                .alpns(vec![LAN_ALPN_V1.to_vec()])
                .hooks(AllowlistHook {
                    allowlist: allowlist.clone(),
                })
                .bind_addr(cfg.bind_addr)
                .map_err(io_err)?
                .bind()
                .await
                .map_err(io_err)?;
            let (incoming_tx, incoming_rx) = mpsc::unbounded_channel();
            let (shutdown, _) = watch::channel(false);
            let shared = Arc::new(Shared {
                endpoint,
                lookup,
                allowlist,
                cfg,
                routes: RwLock::new(HashMap::new()),
                pool: Mutex::new(HashMap::new()),
                pending_acks: Mutex::new(HashMap::new()),
                next_cursor: AtomicU64::new(0),
                incoming_tx,
                shutdown,
            });
            let accept_task = tokio::spawn(accept_loop(Arc::clone(&shared)));
            Ok(Self {
                shared,
                incoming_rx: Arc::new(AsyncMutex::new(Some(incoming_rx))),
                accept_task,
            })
        })
    }

    /// This device's iroh transport public key (published via `Directory::publish_presence`).
    #[must_use]
    pub fn transport_public_key(&self) -> [u8; 32] {
        *self.shared.endpoint.id().as_bytes()
    }

    /// Locally bound UDP sockets (unspecified IPs as bound).
    #[must_use]
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.shared.endpoint.bound_sockets()
    }

    /// Direct-address candidates suitable for presence publishing (`ip:port` strings).
    #[must_use]
    pub fn local_candidates(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .shared
            .endpoint
            .addr()
            .ip_addrs()
            .map(ToString::to_string)
            .collect();
        if out.is_empty() {
            out = self
                .bound_sockets()
                .into_iter()
                .filter(|s| !s.ip().is_unspecified())
                .map(|s| s.to_string())
                .collect();
        }
        out
    }

    /// Gracefully closes the endpoint and all connections.
    pub async fn close(&self) {
        let _ = self.shared.shutdown.send(true);
        self.accept_task.abort();
        self.shared.endpoint.close().await;
    }

    fn route_for(&self, peer: &DeviceAddr) -> Option<PeerRoute> {
        self.shared
            .routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer)
            .cloned()
    }

    async fn connection(&self, key: PublicKey) -> Result<(Connection, bool), LinkError> {
        let cached = self
            .shared
            .pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned();
        if let Some(conn) = cached
            && conn.close_reason().is_none()
        {
            return Ok((conn, true));
        }
        let conn = tokio::time::timeout(
            self.shared.cfg.read_timeout,
            self.shared.endpoint.connect(key, LAN_ALPN_V1),
        )
        .await
        .map_err(|_| LinkError::Timeout)?
        .map_err(|e| LinkError::Unreachable(e.to_string()))?;
        self.shared
            .pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, conn.clone());
        Ok((conn, false))
    }

    async fn send_on(&self, conn: &Connection, frame: &[u8]) -> Result<Disposition, LinkError> {
        let (mut send, mut recv) = conn.open_bi().await.map_err(io_err)?;
        send.write_all(frame).await.map_err(io_err)?;
        send.finish().map_err(io_err)?;
        let mut ack = [0u8; 1];
        tokio::time::timeout(self.shared.cfg.ack_timeout, recv.read_exact(&mut ack))
            .await
            .map_err(|_| LinkError::Timeout)?
            .map_err(|e| {
                LinkError::Unreachable(format!("peer did not acknowledge durably: {e}"))
            })?;
        if ack[0] == TRANSPORT_ACK {
            Ok(Disposition::DeliveredLive)
        } else {
            Err(LinkError::Io(format!(
                "unexpected transport ack byte {:#04x}",
                ack[0]
            )))
        }
    }
}

fn frame(envelope: &SealedEnvelope, max: u32) -> Result<Vec<u8>, LinkError> {
    let body = serde_json::to_vec(envelope).map_err(io_err)?;
    let len = u32::try_from(body.len()).map_err(|_| LinkError::Rejected(ReasonCode::TooLarge))?;
    if len > max {
        return Err(LinkError::Rejected(ReasonCode::TooLarge));
    }
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

async fn accept_loop(shared: Arc<Shared>) {
    while let Some(incoming) = shared.endpoint.accept().await {
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            // Handshake runs the allowlist hook; rejected peers never yield a Connection.
            let Ok(conn) = incoming.await else {
                return;
            };
            serve_connection(shared, conn).await;
        });
    }
}

async fn serve_connection(shared: Arc<Shared>, conn: Connection) {
    let peer = conn.remote_id();
    let mut shutdown = shared.shutdown.subscribe();
    loop {
        if *shutdown.borrow() {
            conn.close(VarInt::from_u32(0), b"closing");
            return;
        }
        // Re-checked before EVERY stream so revocation is immediate and no bytes are read.
        if !shared.allowlist.contains(peer.as_bytes()) {
            conn.close(VarInt::from_u32(REJECT_CODE), b"peer not allowlisted");
            return;
        }
        let accepted = {
            let accept = core::pin::pin!(conn.accept_bi());
            let shut = core::pin::pin!(shutdown.changed());
            match select(accept, shut).await {
                Either::Left((res, _)) => res,
                Either::Right((_, _)) => {
                    conn.close(VarInt::from_u32(0), b"closing");
                    return;
                }
            }
        };
        let Ok((send, recv)) = accepted else {
            return;
        };
        if !shared.allowlist.contains(peer.as_bytes()) {
            conn.close(VarInt::from_u32(REJECT_CODE), b"peer not allowlisted");
            return;
        }
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            if let Err(err) = serve_stream(&shared, peer, send, recv).await {
                tracing::debug!(error = %err, "lan stream dropped");
            }
        });
    }
}

async fn serve_stream(
    shared: &Shared,
    peer: PublicKey,
    mut send: SendStream,
    mut recv: RecvStream,
) -> Result<(), LinkError> {
    let read_timeout = shared.cfg.read_timeout;
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(read_timeout, recv.read_exact(&mut len_buf))
        .await
        .map_err(|_| LinkError::Timeout)?
        .map_err(io_err)?;
    let len = u32::from_be_bytes(len_buf);
    if len == 0 || len > shared.cfg.max_envelope_bytes {
        let _ = recv.stop(VarInt::from_u32(REJECT_CODE));
        let _ = send.reset(VarInt::from_u32(REJECT_CODE));
        return Err(LinkError::Rejected(ReasonCode::TooLarge));
    }
    let mut body = vec![0u8; len as usize];
    tokio::time::timeout(read_timeout, recv.read_exact(&mut body))
        .await
        .map_err(|_| LinkError::Timeout)?
        .map_err(io_err)?;
    let Ok(envelope) = serde_json::from_slice::<SealedEnvelope>(&body) else {
        let _ = send.reset(VarInt::from_u32(REJECT_CODE));
        return Err(LinkError::Io("malformed sealed envelope".into()));
    };
    let Ok(header) = serde_json::from_slice::<EnvelopeHeader>(envelope.hdr.as_bytes()) else {
        let _ = send.reset(VarInt::from_u32(REJECT_CODE));
        return Err(LinkError::Io("malformed envelope header".into()));
    };

    // A peer whose directory-published transport key is known must match the claimed sender.
    let claimed = shared
        .routes
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&header.from)
        .map(|r| r.key);
    if claimed.is_some_and(|k| k != peer) {
        let _ = send.reset(VarInt::from_u32(REJECT_CODE));
        return Err(LinkError::Rejected(ReasonCode::NotAuthorized));
    }

    let cursor = shared
        .next_cursor
        .fetch_add(1, Ordering::SeqCst)
        .saturating_add(1);
    let (ack_tx, ack_rx) = oneshot::channel();
    shared
        .pending_acks
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(cursor, ack_tx);
    let item = Incoming {
        envelope,
        ack: AckToken {
            link: LinkKind::Direct,
            cursor,
            envelope_id: header.id,
        },
        received_via: LinkKind::Direct,
    };
    if shared.incoming_tx.send(item).is_err() {
        shared
            .pending_acks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&cursor);
        return Err(LinkError::Io("incoming consumer dropped".into()));
    }
    let acked = tokio::time::timeout(shared.cfg.ack_timeout, ack_rx).await;
    shared
        .pending_acks
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&cursor);
    match acked {
        Ok(Ok(())) => {
            send.write_all(&[TRANSPORT_ACK]).await.map_err(io_err)?;
            send.finish().map_err(io_err)?;
            // Keep the stream open briefly until the peer has read the ACK byte, bounded so a
            // stalled peer cannot leak receiver tasks.
            let _ = tokio::time::timeout(shared.cfg.read_timeout, send.stopped()).await;
            Ok(())
        }
        _ => {
            let _ = send.reset(VarInt::from_u32(REJECT_CODE));
            Err(LinkError::Timeout)
        }
    }
}

#[async_trait]
impl Link for IrohLink {
    fn kind(&self) -> LinkKind {
        LinkKind::Direct
    }

    async fn reachability(&self, peer: &DeviceAddr) -> Reachability {
        match self.route_for(peer) {
            Some(route)
                if !route.candidates.is_empty()
                    && self.shared.allowlist.contains(route.key.as_bytes()) =>
            {
                Reachability::Online
            }
            _ => Reachability::Offline,
        }
    }

    async fn send(
        &self,
        to: &DeviceAddr,
        envelope: &SealedEnvelope,
    ) -> Result<Disposition, LinkError> {
        let route = self
            .route_for(to)
            .ok_or_else(|| LinkError::Unreachable("no direct candidates for peer".into()))?;
        if route.candidates.is_empty() {
            return Err(LinkError::Unreachable(
                "no direct candidates for peer".into(),
            ));
        }
        if !self.shared.allowlist.contains(route.key.as_bytes()) {
            return Err(LinkError::Unreachable("peer not allowlisted".into()));
        }
        let bytes = frame(envelope, self.shared.cfg.max_envelope_bytes)?;
        let (conn, was_cached) = self.connection(route.key).await?;
        match self.send_on(&conn, &bytes).await {
            Ok(d) => Ok(d),
            Err(first) => {
                // A pooled connection may have silently died (laptop sleep); retry once fresh.
                self.shared
                    .pool
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&route.key);
                if !was_cached || conn.close_reason().is_none() {
                    return Err(first);
                }
                let (fresh, _) = self.connection(route.key).await?;
                self.send_on(&fresh, &bytes).await
            }
        }
    }

    fn incoming(&self) -> BoxStream<'static, Incoming> {
        let holder = Arc::clone(&self.incoming_rx);
        Box::pin(stream::unfold(holder, |holder| async move {
            let mut guard = holder.lock().await;
            let item = match guard.as_mut() {
                Some(rx) => rx.recv().await,
                None => None,
            };
            drop(guard);
            item.map(|msg| (msg, holder))
        }))
    }

    async fn ack(&self, token: AckToken) -> Result<(), LinkError> {
        if token.link != LinkKind::Direct {
            return Err(LinkError::Io("ack token belongs to another link".into()));
        }
        let pending = self
            .shared
            .pending_acks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&token.cursor);
        if let Some(tx) = pending {
            // The stream may already have timed out; a late ack is harmless (peer retries).
            let _ = tx.send(());
        }
        Ok(())
    }

    async fn nack(&self, token: AckToken) -> Result<(), LinkError> {
        if token.link != LinkKind::Direct {
            return Err(LinkError::Io("nack token belongs to another link".into()));
        }
        // Dropping the pending oneshot wakes `serve_stream` immediately to reset the stream.
        self.shared
            .pending_acks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&token.cursor);
        Ok(())
    }

    fn local_presence(&self) -> Option<(Vec<u8>, Vec<String>)> {
        Some((
            self.transport_public_key().to_vec(),
            self.local_candidates(),
        ))
    }

    async fn allow_peer(&self, _peer: &DeviceAddr, transport_key: &[u8]) -> Result<(), LinkError> {
        let key_bytes: [u8; 32] = transport_key
            .try_into()
            .map_err(|_| LinkError::Io("transport key must be 32 bytes".into()))?;
        self.shared.allowlist.allow(key_bytes);
        Ok(())
    }

    async fn revoke_peer(&self, peer: &DeviceAddr) -> Result<(), LinkError> {
        let (removed, still_used) = {
            let mut routes = self
                .shared
                .routes
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let removed = routes.remove(peer);
            let still_used = removed
                .as_ref()
                .is_some_and(|r| routes.values().any(|other| other.key == r.key));
            (removed, still_used)
        };
        if let Some(route) = removed
            && !still_used
        {
            self.shared.allowlist.revoke(route.key.as_bytes());
            self.shared.lookup.remove_endpoint_info(route.key);
            if let Some(conn) = self
                .shared
                .pool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&route.key)
            {
                conn.close(VarInt::from_u32(REJECT_CODE), b"peer revoked");
            }
        }
        Ok(())
    }

    async fn update_peer_candidates(
        &self,
        peer: &DeviceAddr,
        transport_key: Option<&[u8]>,
        candidates: &[String],
    ) -> Result<(), LinkError> {
        let Some(raw_key) = transport_key else {
            let removed = self
                .shared
                .routes
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(peer);
            if let Some(route) = removed {
                self.shared.lookup.remove_endpoint_info(route.key);
                self.shared
                    .pool
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&route.key);
            }
            return Ok(());
        };
        let key_bytes: [u8; 32] = raw_key
            .try_into()
            .map_err(|_| LinkError::Io("transport key must be 32 bytes".into()))?;
        let key = PublicKey::from_bytes(&key_bytes).map_err(io_err)?;
        let addrs: Vec<SocketAddr> = candidates
            .iter()
            .filter_map(|c| c.parse::<SocketAddr>().ok())
            .collect();
        self.shared
            .lookup
            .set_endpoint_info(EndpointAddr::from_parts(
                key,
                addrs.iter().copied().map(TransportAddr::Ip),
            ));
        let previous = self
            .shared
            .routes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                peer.clone(),
                PeerRoute {
                    key,
                    candidates: addrs,
                },
            );
        if let Some(prev) = previous
            && prev.key != key
        {
            self.shared.lookup.remove_endpoint_info(prev.key);
            self.shared
                .pool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&prev.key);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_allow_revoke_contains() {
        let list = PeerAllowlist::new();
        let clone = list.clone();
        list.allow([1; 32]);
        assert!(clone.contains(&[1; 32]));
        assert!(!clone.contains(&[2; 32]));
        assert!(clone.revoke(&[1; 32]));
        assert!(!list.contains(&[1; 32]));
        assert!(!list.revoke(&[1; 32]));
    }

    #[test]
    fn frame_is_length_prefixed_and_bounded() {
        let env = SealedEnvelope {
            hdr: agentchat_protocol::B64(vec![1; 10]),
            enc: agentchat_protocol::B64(vec![2; 10]),
            ct: agentchat_protocol::B64(vec![3; 10]),
            sig: agentchat_protocol::B64(vec![4; 10]),
        };
        let f = frame(&env, 1_000).unwrap();
        let len = u32::from_be_bytes([f[0], f[1], f[2], f[3]]) as usize;
        assert_eq!(len, f.len() - 4);
        let back: SealedEnvelope = serde_json::from_slice(&f[4..]).unwrap();
        assert_eq!(back, env);
        assert_eq!(
            frame(&env, 8).unwrap_err(),
            LinkError::Rejected(ReasonCode::TooLarge)
        );
    }
}
