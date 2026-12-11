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
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// The single transport ACK byte written after durable local acceptance.
pub const TRANSPORT_ACK: u8 = 0x06;
/// Default frame ceiling (`policy::Limits::max_envelope_bytes`, docs/rules/limits.md).
pub const DEFAULT_MAX_ENVELOPE_BYTES: u32 = 262_144;
/// Server presence candidate ceiling (`apps/server/src/domain/limits.rs::MAX_DIRECT_CANDIDATES`).
pub const MAX_DIRECT_CANDIDATES: usize = 16;
/// Default bounded incoming delivery channel capacity.
pub const DEFAULT_INCOMING_CAPACITY: usize = 128;
/// Default aggregate concurrent inbound QUIC stream limit.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: usize = 128;
/// Default per-peer concurrent inbound QUIC stream limit.
pub const DEFAULT_MAX_STREAMS_PER_PEER: usize = 16;
/// Default freshness window for directory-supplied LAN peer candidates.
pub const DEFAULT_ROUTE_TTL: Duration = Duration::from_secs(300);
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

    /// Removes every transport key from the allowlist.
    pub fn clear(&self) {
        self.allowed
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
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
    /// Freshness TTL for directory-supplied peer candidate routes before failing over to relay.
    pub route_ttl: Duration,
    /// Bounded incoming channel capacity for envelopes awaiting engine acceptance.
    pub incoming_capacity: usize,
    /// Maximum aggregate concurrent inbound QUIC streams across all peers.
    pub max_concurrent_streams: usize,
    /// Maximum concurrent inbound QUIC streams from any single admitted peer.
    pub max_streams_per_peer: usize,
}

impl Default for IrohLinkConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            max_envelope_bytes: DEFAULT_MAX_ENVELOPE_BYTES,
            ack_timeout: Duration::from_secs(30),
            read_timeout: Duration::from_secs(10),
            route_ttl: DEFAULT_ROUTE_TTL,
            incoming_capacity: DEFAULT_INCOMING_CAPACITY,
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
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
    updated_at: tokio::time::Instant,
}

struct Shared {
    endpoint: Endpoint,
    lookup: MemoryLookup,
    allowlist: PeerAllowlist,
    cfg: IrohLinkConfig,
    /// Active directory candidate routes per peer device (bounded by `cfg.route_ttl`).
    routes: RwLock<HashMap<DeviceAddr, PeerRoute>>,
    /// Authoritative device-to-transport-key allowlist ownership, maintained independently of
    /// whether candidates are currently present so key rotation and revocation never orphan keys.
    peer_keys: RwLock<HashMap<DeviceAddr, PublicKey>>,
    pool: Mutex<HashMap<PublicKey, Connection>>,
    /// Active inbound connections per remote transport key so revocation closes them immediately.
    active_conns: Mutex<HashMap<PublicKey, Vec<Connection>>>,
    pending_acks: Mutex<HashMap<u64, oneshot::Sender<()>>>,
    next_cursor: AtomicU64,
    incoming_tx: mpsc::Sender<Incoming>,
    global_streams: Arc<Semaphore>,
    peer_streams: Mutex<HashMap<PublicKey, Arc<Semaphore>>>,
    shutdown: watch::Sender<bool>,
}

/// Direct office-LAN [`Link`] over iroh QUIC with relays disabled.
pub struct IrohLink {
    shared: Arc<Shared>,
    incoming_rx: Arc<AsyncMutex<Option<mpsc::Receiver<Incoming>>>>,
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
            let incoming_cap = cfg.incoming_capacity.max(1);
            let max_global = cfg.max_concurrent_streams.max(1);
            let (incoming_tx, incoming_rx) = mpsc::channel(incoming_cap);
            let (shutdown, _) = watch::channel(false);
            let shared = Arc::new(Shared {
                endpoint,
                lookup,
                allowlist,
                cfg,
                routes: RwLock::new(HashMap::new()),
                peer_keys: RwLock::new(HashMap::new()),
                pool: Mutex::new(HashMap::new()),
                active_conns: Mutex::new(HashMap::new()),
                pending_acks: Mutex::new(HashMap::new()),
                next_cursor: AtomicU64::new(0),
                incoming_tx,
                global_streams: Arc::new(Semaphore::new(max_global)),
                peer_streams: Mutex::new(HashMap::new()),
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

    /// Direct-address candidates suitable for presence publishing (`ip:port` strings),
    /// deduplicated, deterministically ranked, and capped to [`MAX_DIRECT_CANDIDATES`].
    #[must_use]
    pub fn local_candidates(&self) -> Vec<String> {
        let mut addrs: Vec<SocketAddr> = self.shared.endpoint.addr().ip_addrs().copied().collect();
        if addrs.is_empty() {
            addrs = self.bound_sockets();
        }
        rank_and_cap_candidates(addrs)
    }

    /// Gracefully closes the endpoint and all connections.
    pub async fn close(&self) {
        let _ = self.shared.shutdown.send(true);
        self.accept_task.abort();
        self.shared.endpoint.close().await;
    }

    fn route_for(&self, peer: &DeviceAddr) -> Option<PeerRoute> {
        let route = self
            .shared
            .routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer)
            .cloned()?;
        if route.updated_at.elapsed() > self.shared.cfg.route_ttl {
            return None;
        }
        Some(route)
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

/// Deterministically ranks and caps direct-address candidates to [`MAX_DIRECT_CANDIDATES`],
/// preferring LAN-routable private IPv4/ULA IPv6 over link-local and loopback addresses and
/// excluding unspecified/multicast addresses.
#[must_use]
pub fn rank_and_cap_candidates(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<String> {
    fn tier(ip: IpAddr) -> u8 {
        match ip {
            IpAddr::V4(v4) if v4.is_private() => 0,
            IpAddr::V6(v6) if (v6.segments()[0] & 0xfe00) == 0xfc00 => 1, // ULA fc00::/7
            IpAddr::V4(v4) if !v4.is_link_local() && !v4.is_loopback() => 2,
            IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) != 0xfe80 && !v6.is_loopback() => 3,
            IpAddr::V4(v4) if v4.is_link_local() => 4,
            IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => 5,
            IpAddr::V4(_) => 6,
            IpAddr::V6(_) => 7,
        }
    }

    let mut ranked: Vec<(u8, String)> = addrs
        .into_iter()
        .filter(|s| !s.ip().is_unspecified() && !s.ip().is_multicast())
        .map(|s| (tier(s.ip()), s.to_string()))
        .collect();
    ranked.sort();
    ranked.dedup();
    ranked
        .into_iter()
        .take(MAX_DIRECT_CANDIDATES)
        .map(|(_, s)| s)
        .collect()
}

impl Shared {
    fn key_is_still_owned(&self, key: PublicKey) -> bool {
        let in_peer_keys = self
            .peer_keys
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|&k| k == key);
        if in_peer_keys {
            return true;
        }
        self.routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|r| r.key == key)
    }

    fn close_connections_for_key(&self, key: PublicKey, reason: &'static [u8]) {
        if let Some(conn) = self
            .pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key)
        {
            conn.close(VarInt::from_u32(REJECT_CODE), reason);
        }
        if let Some(conns) = self
            .active_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key)
        {
            for conn in conns {
                conn.close(VarInt::from_u32(REJECT_CODE), reason);
            }
        }
        self.peer_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
    }

    fn revoke_key_if_unowned(&self, key: PublicKey, reason: &'static [u8]) {
        if !self.key_is_still_owned(key) {
            self.allowlist.revoke(key.as_bytes());
            self.lookup.remove_endpoint_info(key);
            self.close_connections_for_key(key, reason);
        }
    }

    fn register_active_conn(&self, peer: PublicKey, conn: &Connection) {
        let mut map = self.active_conns.lock().unwrap_or_else(|e| e.into_inner());
        let list = map.entry(peer).or_default();
        list.retain(|c| c.close_reason().is_none());
        list.push(conn.clone());
    }

    fn prune_active_conns(&self, peer: PublicKey) {
        let mut map = self.active_conns.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(list) = map.get_mut(&peer) {
            list.retain(|c| c.close_reason().is_none());
            if list.is_empty() {
                map.remove(&peer);
            }
        }
    }

    fn peer_semaphore(&self, peer: PublicKey) -> Arc<Semaphore> {
        let limit = self.cfg.max_streams_per_peer.max(1);
        let mut map = self.peer_streams.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(peer)
                .or_insert_with(|| Arc::new(Semaphore::new(limit))),
        )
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
    shared.register_active_conn(peer, &conn);
    let mut shutdown = shared.shutdown.subscribe();
    loop {
        if *shutdown.borrow() {
            conn.close(VarInt::from_u32(0), b"closing");
            break;
        }
        // Re-checked before EVERY stream so revocation is immediate and no bytes are read.
        if !shared.allowlist.contains(peer.as_bytes()) {
            conn.close(VarInt::from_u32(REJECT_CODE), b"peer not allowlisted");
            break;
        }
        let accepted = {
            let accept = core::pin::pin!(conn.accept_bi());
            let shut = core::pin::pin!(shutdown.changed());
            match select(accept, shut).await {
                Either::Left((res, _)) => res,
                Either::Right((_, _)) => {
                    conn.close(VarInt::from_u32(0), b"closing");
                    break;
                }
            }
        };
        let Ok((mut send, mut recv)) = accepted else {
            break;
        };
        if !shared.allowlist.contains(peer.as_bytes()) {
            conn.close(VarInt::from_u32(REJECT_CODE), b"peer not allowlisted");
            break;
        }
        // Acquire bounded per-peer and global stream permits BEFORE spawning / allocating body.
        let peer_sem = shared.peer_semaphore(peer);
        let Ok(peer_permit) = peer_sem.try_acquire_owned() else {
            let _ = recv.stop(VarInt::from_u32(REJECT_CODE));
            let _ = send.reset(VarInt::from_u32(REJECT_CODE));
            continue;
        };
        let Ok(global_permit) = Arc::clone(&shared.global_streams).try_acquire_owned() else {
            drop(peer_permit);
            let _ = recv.stop(VarInt::from_u32(REJECT_CODE));
            let _ = send.reset(VarInt::from_u32(REJECT_CODE));
            continue;
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let _permits = (peer_permit, global_permit);
            if let Err(err) = serve_stream(&shared, peer, send, recv).await {
                tracing::debug!(error = %err, "lan stream dropped");
            }
        });
    }
    shared.prune_active_conns(peer);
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

    // A peer whose known transport key is recorded (via allow_peer or directory presence) must
    // match the authenticated QUIC peer key for the claimed sender.
    let claimed = shared
        .peer_keys
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&header.from)
        .copied()
        .or_else(|| {
            shared
                .routes
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&header.from)
                .map(|r| r.key)
        });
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
    let enqueue_res =
        tokio::time::timeout(shared.cfg.ack_timeout, shared.incoming_tx.send(item)).await;
    if !matches!(enqueue_res, Ok(Ok(()))) {
        shared
            .pending_acks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&cursor);
        let _ = send.reset(VarInt::from_u32(REJECT_CODE));
        return Err(match enqueue_res {
            Err(_) => LinkError::Timeout,
            Ok(Err(_)) => LinkError::Io("incoming consumer dropped".into()),
            Ok(Ok(())) => unreachable!(),
        });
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
        let shared = Arc::clone(&self.shared);
        Box::pin(stream::unfold(
            (holder, shared),
            |(holder, shared)| async move {
                loop {
                    let item = {
                        let mut guard = holder.lock().await;
                        match guard.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => None,
                        }
                    };
                    match item {
                        Some(msg) => {
                            let still_waiting = shared
                                .pending_acks
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .contains_key(&msg.ack.cursor);
                            if still_waiting {
                                return Some((msg, (holder, shared)));
                            }
                            // Stream already timed out and reset before being dequeued; drop stale item.
                        }
                        None => return None,
                    }
                }
            },
        ))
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

    async fn allow_peer(&self, peer: &DeviceAddr, transport_key: &[u8]) -> Result<(), LinkError> {
        let key_bytes: [u8; 32] = transport_key
            .try_into()
            .map_err(|_| LinkError::Io("transport key must be 32 bytes".into()))?;
        let key = PublicKey::from_bytes(&key_bytes).map_err(io_err)?;
        self.shared.allowlist.allow(key_bytes);
        let previous = self
            .shared
            .peer_keys
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(peer.clone(), key);
        if let Some(prev_key) = previous
            && prev_key != key
        {
            // Clean up any stale route referencing the rotated-out key for this device.
            {
                let mut routes = self
                    .shared
                    .routes
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                if routes.get(peer).is_some_and(|r| r.key == prev_key) {
                    routes.remove(peer);
                }
            }
            self.shared
                .revoke_key_if_unowned(prev_key, b"peer transport key rotated");
        }
        Ok(())
    }

    async fn revoke_peer(&self, peer: &DeviceAddr) -> Result<(), LinkError> {
        let removed_route = self
            .shared
            .routes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(peer);
        let removed_key = self
            .shared
            .peer_keys
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(peer);
        if let Some(route) = removed_route {
            self.shared
                .revoke_key_if_unowned(route.key, b"peer revoked");
        }
        if let Some(key) = removed_key {
            self.shared.revoke_key_if_unowned(key, b"peer revoked");
        }
        Ok(())
    }

    async fn revoke_all_peers(&self) -> Result<(), LinkError> {
        let mut keys = BTreeSet::new();
        {
            let mut routes = self
                .shared
                .routes
                .write()
                .unwrap_or_else(|e| e.into_inner());
            for (_, r) in routes.drain() {
                keys.insert(r.key);
            }
        }
        {
            let mut peer_keys = self
                .shared
                .peer_keys
                .write()
                .unwrap_or_else(|e| e.into_inner());
            for (_, k) in peer_keys.drain() {
                keys.insert(k);
            }
        }
        self.shared.allowlist.clear();
        for key in keys {
            self.shared.lookup.remove_endpoint_info(key);
            self.shared.close_connections_for_key(key, b"signed out");
        }
        // Also close any remaining pooled/active connections that were admitted directly via PeerAllowlist.
        let extra_pool: Vec<Connection> = self
            .shared
            .pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, c)| c)
            .collect();
        for conn in extra_pool {
            conn.close(VarInt::from_u32(REJECT_CODE), b"signed out");
        }
        let extra_active: Vec<Connection> = self
            .shared
            .active_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .flat_map(|(_, v)| v)
            .collect();
        for conn in extra_active {
            conn.close(VarInt::from_u32(REJECT_CODE), b"signed out");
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
                let still_routed = self
                    .shared
                    .routes
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .values()
                    .any(|r| r.key == route.key);
                if !still_routed {
                    self.shared.lookup.remove_endpoint_info(route.key);
                    if let Some(conn) = self
                        .shared
                        .pool
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&route.key)
                    {
                        conn.close(VarInt::from_u32(REJECT_CODE), b"peer candidates removed");
                    }
                }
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
                    updated_at: tokio::time::Instant::now(),
                },
            );
        if let Some(prev) = previous
            && prev.key != key
        {
            self.shared.lookup.remove_endpoint_info(prev.key);
            if let Some(conn) = self
                .shared
                .pool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&prev.key)
            {
                conn.close(VarInt::from_u32(REJECT_CODE), b"peer transport key rotated");
            }
            self.shared
                .revoke_key_if_unowned(prev.key, b"peer transport key rotated");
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
