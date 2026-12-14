//! Cross-crate end-to-end integration test: real `agentchat-server-client` + encrypted
//! `agentchat-store` + `agentchat-transport::HybridRouter` + Ring-0 `crypto`/`scanner`/`policy`
//! talking over real HTTP + raw WebSocket (`/relay/v1/ws`) and SSE fallback to the live
//! `laravel-rust` server (`apps/server`).
//!
//! Exercises:
//! 1. Discovery (`GET /.well-known/agent-chat`) and RFC 8628 device enrollment (`ServerClient`).
//! 2. Directory & device key lookup across enrolled participants.
//! 3. Share creation with sealed `#fragment` descriptor + redemption with `redeem_token`.
//! 4. Live E2EE HPKE+Ed25519 ask & reply over WebSocket `/relay/v1/ws` (real `RELAY_HELLO_DOMAIN`
//!    `nonce || origin` challenge-prove handshake), persisted in encrypted local `SqliteStore`s,
//!    with durable relay ACK deleting server mailbox rows.
//! 5. Law L7 server blindness: neither plaintext message nor `#fragment` secret appears anywhere
//!    in the server's SQLite database.
//! 6. Offline queueing + automatic SSE fallback delivery when WebSocket prover is absent.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests fail loudly"
)]

mod support;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use agentchat_crypto::{
    DeviceKeys, derive_share_link_keys, open_envelope, open_share_descriptor, seal_envelope,
    seal_share_descriptor, verify_envelope,
};
use agentchat_policy::{
    GrantSnapshot, InboundContext, InboundVerdict, Limits, OutboundContext, OutboundVerdict,
    evaluate_inbound, evaluate_outbound,
};
use agentchat_ports::{
    Accepted, Clock, Directory as _, Disposition, Link as _, SharedSessionRecord, Store as _,
};
use agentchat_protocol::{
    AnsweredBy, AnsweringMode, B64, BodyKind, CipherSuite, DeviceAddr, DeviceId, EnvelopeBody,
    EnvelopeHeader, EnvelopeId, GrantId, Intent, PROTOCOL_VERSION, ParticipantId, Provenance,
    Reply, Request, ShareDescriptor, ShareId, SharedSessionId, TaskId, ThreadId, Timestamp,
};
use agentchat_scanner::{PathPolicy, Scanner};
use agentchat_server_client::{RelayMode, RelayTuning, ServerClient, ServerClientConfig};
use agentchat_server_contract::{
    CreateShareRequest, DeviceLoginPollRequest, DeviceLoginPollResponse, DeviceLoginStartRequest,
    RedeemShareRequest, SharePublicMeta,
};
use agentchat_store::SqliteStore;
use agentchat_transport::{HybridRouter, RouterConfig};
use app::store::{logins, mailbox, users};
use futures_util::StreamExt as _;
use laravel::db::{self, AssertSqlSafe};
use laravel::testing::prelude::*;
use support::{device_keys, now_ms, random10, random32, rng};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
struct LiveClock;

impl Clock for LiveClock {
    fn now(&self) -> Timestamp {
        Timestamp(now_ms())
    }
}

fn fast_tuning() -> RelayTuning {
    RelayTuning {
        handshake_timeout: Duration::from_secs(5),
        send_timeout: Duration::from_secs(5),
        ping_interval: Duration::from_secs(30),
        reconnect_min: Duration::from_millis(25),
        reconnect_max: Duration::from_millis(200),
        long_poll_wait_s: 2,
        retry_websocket_after: Duration::from_secs(300),
        max_event_bytes: 1_048_576,
    }
}

fn client_for(base_url: &str) -> ServerClient {
    ServerClient::with_tuning(
        ServerClientConfig {
            base_url: base_url.to_owned(),
            device_id: None,
            bearer_token: None,
            allow_insecure_http: true,
        },
        fast_tuning(),
    )
    .unwrap()
}

struct EnrolledClient {
    participant: ParticipantId,
    device: DeviceId,
    bearer_token: Zeroizing<String>,
    keys: Arc<DeviceKeys>,
    client: ServerClient,
    router: HybridRouter,
    store: SqliteStore,
    _dir: tempfile::TempDir,
}

impl EnrolledClient {
    fn addr(&self) -> DeviceAddr {
        DeviceAddr {
            participant: self.participant.clone(),
            device: self.device.clone(),
        }
    }
}

async fn enroll_via_server_client(
    base_url: &str,
    owner: &users::UserRow,
    device_name: &str,
    seed: u8,
) -> EnrolledClient {
    let mut r = rng(seed);
    let keys = Arc::new(device_keys(&mut r));
    let client = client_for(base_url);

    let start = client
        .start_device_login(&DeviceLoginStartRequest {
            device_name: device_name.to_owned(),
            os: "linux".to_owned(),
            device_keys: keys.public_keys(),
        })
        .await
        .unwrap();

    let login = logins::find_by_user_code(&start.user_code)
        .await
        .unwrap()
        .unwrap();
    assert!(logins::decide(login.id, owner.id, true).await.unwrap());

    let poll = client
        .poll_device_login(&DeviceLoginPollRequest {
            device_code: start.device_code,
        })
        .await
        .unwrap();
    let DeviceLoginPollResponse::Approved {
        participant,
        device,
        bearer_token,
        ..
    } = poll
    else {
        panic!("expected approved login, got {poll:?}");
    };
    assert_eq!(participant, owner.participant().unwrap());
    client.set_credentials(device.clone(), Zeroizing::new(bearer_token.clone()));

    let prover: Arc<dyn agentchat_server_client::RelayProver> = keys.clone();
    client.set_relay_prover(prover);

    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&dir.path().join("local.db"), random32(&mut r)).unwrap();
    let router = HybridRouter::new(
        None,
        client.relay_link(),
        RouterConfig::default(),
        Arc::new(LiveClock),
    );

    EnrolledClient {
        participant,
        device,
        bearer_token: Zeroizing::new(bearer_token),
        keys,
        client,
        router,
        store,
        _dir: dir,
    }
}

async fn wait_for_mode(client: &ServerClient, want: RelayMode) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if client.relay_mode() == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "timed out waiting for relay mode {want:?}, current mode is {:?}",
        client.relay_mode()
    );
}

#[laravel::test]
async fn local_clients_exchange_e2ee_messages_through_laravel_rust_server(app: Application) {
    let alice_user = support::user("alice").await;
    let bob_user = support::user("bob").await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server_router = app.into_router();
    let server_task = laravel::task::spawn(async move {
        let _ = laravel::axum::serve(listener, server_router.into_make_service()).await;
    });

    // 1. Discovery + RFC 8628 enrollment via real ServerClient.
    let probe = client_for(&base_url);
    let info = probe.server_info().await.unwrap();
    assert_eq!(info.api_version, PROTOCOL_VERSION);
    assert!(info.supports_ws_relay);
    assert!(info.supports_sse_fallback);

    let alice = enroll_via_server_client(&base_url, &alice_user, "Alice Laptop", 10).await;
    let bob = enroll_via_server_client(&base_url, &bob_user, "Bob Desktop", 20).await;

    // 2. Scoped directory & device key lookup: strangers are hidden until befriended or sharing.
    let before_friend = bob.client.find_participants("alice").await.unwrap();
    assert!(
        before_friend.is_empty(),
        "unrelated accounts must not leak in directory search"
    );
    app::store::friends::send_request(alice_user.id, bob_user.id)
        .await
        .unwrap();
    assert!(
        app::store::friends::accept(bob_user.id, alice_user.id)
            .await
            .unwrap()
    );
    let found = bob.client.find_participants("alice").await.unwrap();
    assert!(found.iter().any(|p| p.id == alice.participant));
    let alice_devices = bob.client.devices(&alice.participant).await.unwrap();
    let alice_dev_rec = alice_devices
        .iter()
        .find(|d| d.id == alice.device)
        .expect("alice device listed in directory");
    assert_eq!(alice_dev_rec.keys, alice.keys.public_keys());

    let bob_devices = alice.client.devices(&bob.participant).await.unwrap();
    let bob_dev_rec = bob_devices
        .iter()
        .find(|d| d.id == bob.device)
        .expect("bob device listed in directory");
    assert_eq!(bob_dev_rec.keys, bob.keys.public_keys());

    // 3. Alice creates a share with a sealed #fragment descriptor; Bob redeems it.
    let mut r = rng(30);
    let now = Timestamp(now_ms());
    let session_id = SharedSessionId::from_timestamp_and_random(now.0, random10(&mut r));
    let k_share = random32(&mut r);
    let share_salt = ShareId::from_timestamp_and_random(now.0, random10(&mut r));
    let derived = derive_share_link_keys(&k_share, &share_salt);
    let descriptor = ShareDescriptor {
        session_label: "billing-secret-label".into(),
        owner_display: "Alice".into(),
        harness: "Claude Code".into(),
        answering_hint: AnsweringMode::SharedContextOnly,
        created_at: now,
        group: false,
        owner_handle: None,
    };
    let sealed_desc = seal_share_descriptor(
        &derived.descriptor_aes_key,
        &share_salt,
        &serde_json::to_vec(&descriptor).unwrap(),
        &mut r,
    )
    .unwrap();
    let share_rec = alice
        .client
        .create_share(&CreateShareRequest {
            shared_session: session_id.clone(),
            title: "billing-api".into(),
            runs_in: "Claude Code".into(),
            answering_mode: AnsweringMode::SharedContextOnly,
            grantee: Some(bob.participant.clone()),
            sealed_descriptor: B64(sealed_desc),
            redeem_verifier: B64(derived.redeem_verifier.to_vec()),
            max_redemptions: 5,
            expires_at: now.saturating_add_secs(3_600),
            public_meta: SharePublicMeta::default(),
            group: false,
        })
        .await
        .unwrap();

    let redeem = bob
        .client
        .redeem_share(
            &share_rec.id,
            &RedeemShareRequest {
                redeem_token: B64(derived.redeem_token.to_vec()),
            },
        )
        .await
        .unwrap();
    let grant_id: GrantId = redeem.grant_id;
    assert_eq!(redeem.share.owner, alice.participant);
    assert_eq!(redeem.share.shared_session, session_id);

    // Persist Alice's local shared session in her encrypted SQLite store.
    alice
        .store
        .put_shared_session(&SharedSessionRecord {
            id: session_id.clone(),
            endpoint: agentchat_ports::EndpointId("ep-billing".into()),
            title: "billing-api".into(),
            runs_in: "Claude Code".into(),
            mode: AnsweringMode::SharedContextOnly,
            binding_generation: 0,
            repo_root: None,
            shared_paths: vec![".".into()],
            stopped: false,
            action_policy: None,
            is_grantee: false,
        })
        .await
        .unwrap();

    // 4. Bring both clients online over real raw WebSocket (`/relay/v1/ws`).
    let mut alice_in = alice.router.incoming();
    let mut bob_in = bob.router.incoming();
    wait_for_mode(&alice.client, RelayMode::WebSocket).await;
    wait_for_mode(&bob.client, RelayMode::WebSocket).await;

    // 5. Bob runs outbound policy + DLP scanner, seals E2EE envelope, reserves in SQLite outbox,
    //    and sends via HybridRouter -> ServerClient -> WebSocket relay.
    let scanner = Scanner::with_default_rules(&[], PathPolicy::default(), [1u8; 16]).unwrap();
    let limits = Limits::default();
    let ask_text = "Which webhook column is the idempotency key for billing retries?";
    let ask_id = EnvelopeId::from_timestamp_and_random(now.0, random10(&mut r));
    let thread_id = ThreadId::from_timestamp_and_random(now.0, random10(&mut r));
    let task_id = TaskId::from_timestamp_and_random(now.0, random10(&mut r));
    let ask_body = EnvelopeBody {
        thread: thread_id.clone(),
        task: task_id.clone(),
        seq: 0,
        hops: 0,
        target: Some(session_id.clone()),
        binding_generation: 0,
        kind: BodyKind::Request(Request {
            intent: Intent::Ask,
            text: ask_text.to_owned(),
            refs: Vec::new(),
            turn_budget: None,
            room: None,
        }),
    };
    let cleared_ask = match evaluate_outbound(
        ask_body,
        &OutboundContext {
            envelope_id: ask_id.clone(),
            now,
            limits: &limits,
            tainted_turn_active: false,
            allow_redacted_low: false,
        },
        &scanner,
    ) {
        OutboundVerdict::Send(msg) => msg,
        other => panic!("expected outbound ask to clear, got {other:?}"),
    };
    let ask_hdr = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: ask_id.clone(),
        from: bob.addr(),
        to: alice.addr(),
        to_kem_key: alice_dev_rec.keys.kem_key_id.clone(),
        grant: grant_id.clone(),
        sent_at: now,
        ttl_s: 600,
        suite: CipherSuite::X25519ChaCha20,
    };
    let ask_plaintext = serde_json::to_vec(&cleared_ask.get().body).unwrap();
    let ask_sealed = seal_envelope(
        &ask_hdr,
        &ask_plaintext,
        &bob.keys,
        &alice_dev_rec.keys,
        &mut r,
    )
    .unwrap();
    bob.store
        .outbox_reserve(
            cleared_ask,
            &alice.addr(),
            &ask_sealed,
            now,
            now.saturating_add_secs(600),
        )
        .await
        .unwrap();

    let disp = bob.router.send(&alice.addr(), &ask_sealed).await.unwrap();
    assert_eq!(disp, Disposition::DeliveredLive);

    // 6. Alice receives LIVE over WebSocket, opens HPKE+Ed25519, runs 13-stage PolicyGuard,
    //    commits durably to encrypted SqliteStore, and ACKs cursor.
    let incoming_ask = tokio::time::timeout(Duration::from_secs(5), alice_in.next())
        .await
        .expect("alice receives ask in time")
        .expect("alice stream open");
    let verified_hdr = verify_envelope(&incoming_ask.envelope, &bob_dev_rec.keys).unwrap();
    assert_eq!(verified_hdr.id, ask_id);
    let opened_ask = open_envelope(
        &incoming_ask.envelope,
        &bob.addr(),
        &bob_dev_rec.keys,
        &alice.addr(),
        &alice.keys,
    )
    .unwrap();
    let grant_snap = GrantSnapshot {
        id: grant_id.clone(),
        session: session_id.clone(),
        grantee_devices: vec![bob.addr()],
        intents: BTreeSet::from([Intent::Ask, Intent::Inform]),
        mode: AnsweringMode::SharedContextOnly,
        expires_at: Some(now.saturating_add_secs(3_600)),
        revoked: false,
        muted: false,
        action_policy: None,
    };
    let parsed_ask_body: EnvelopeBody = serde_json::from_slice(opened_ask.body()).unwrap();
    let cleared_in = match evaluate_inbound(
        &opened_ask,
        &parsed_ask_body,
        &InboundContext {
            now,
            limits: &limits,
            already_seen: false,
            sender_pinned: true,
            grant: Some(&grant_snap),
            matching_open_ticket: false,
            owner_paused: false,
            window_requests: 0,
            budget_exceeded: false,
            thread_auto_turns: 0,
            identical_repeat_count: 0,
            repo_policy: None,
            live_confinement_active: false,
            act_grant: None,
        },
    ) {
        InboundVerdict::Deliver(d) => d,
        other => panic!("expected inbound ask to clear, got {other:?}"),
    };
    assert_eq!(cleared_in.get().sanitized_text, ask_text);
    assert_eq!(
        alice
            .store
            .inbox_accept(&incoming_ask.envelope, &ask_id, now)
            .await
            .unwrap(),
        Accepted::New
    );
    alice.router.ack(incoming_ask.ack).await.unwrap();

    // Wait briefly for server ACK deletion to complete.
    let alice_dev_row = app::store::devices::find_by_public_id(alice.device.as_str())
        .await
        .unwrap()
        .unwrap();
    let ack_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < ack_deadline {
        if mailbox::head(alice_dev_row.id).await.unwrap() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(mailbox::head(alice_dev_row.id).await.unwrap(), 0);

    // 7. Alice sends an E2EE reply back to Bob through the relay.
    let reply_text = "Use the `event_id` column on `webhook_deliveries`.";
    let reply_id = EnvelopeId::from_timestamp_and_random(now.0, random10(&mut r));
    let reply_body = EnvelopeBody {
        thread: thread_id,
        task: task_id,
        seq: 1,
        hops: 0,
        target: Some(session_id.clone()),
        binding_generation: 0,
        kind: BodyKind::Reply(Reply {
            text: reply_text.to_owned(),
            refs: Vec::new(),
            provenance: Provenance {
                answered_by: AnsweredBy::SharedContext,
                mode: Some(AnsweringMode::SharedContextOnly),
                as_of: now,
                needs_owner: false,
                redactions: 0,
                binding_generation: 0,
                sources: Vec::new(),
            },
            author: None,
        }),
    };
    let cleared_reply = match evaluate_outbound(
        reply_body,
        &OutboundContext {
            envelope_id: reply_id.clone(),
            now,
            limits: &limits,
            tainted_turn_active: false,
            allow_redacted_low: false,
        },
        &scanner,
    ) {
        OutboundVerdict::Send(msg) => msg,
        other => panic!("expected outbound reply to clear, got {other:?}"),
    };
    let reply_hdr = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: reply_id.clone(),
        from: alice.addr(),
        to: bob.addr(),
        to_kem_key: bob_dev_rec.keys.kem_key_id.clone(),
        grant: grant_id.clone(),
        sent_at: now,
        ttl_s: 600,
        suite: CipherSuite::X25519ChaCha20,
    };
    let reply_sealed = seal_envelope(
        &reply_hdr,
        &serde_json::to_vec(&cleared_reply.get().body).unwrap(),
        &alice.keys,
        &bob_dev_rec.keys,
        &mut r,
    )
    .unwrap();
    assert_eq!(
        alice.router.send(&bob.addr(), &reply_sealed).await.unwrap(),
        Disposition::DeliveredLive
    );

    let incoming_reply = tokio::time::timeout(Duration::from_secs(5), bob_in.next())
        .await
        .expect("bob receives reply in time")
        .expect("bob stream open");
    let opened_reply = open_envelope(
        &incoming_reply.envelope,
        &alice.addr(),
        &alice_dev_rec.keys,
        &bob.addr(),
        &bob.keys,
    )
    .unwrap();
    let parsed_reply: EnvelopeBody = serde_json::from_slice(opened_reply.body()).unwrap();
    match &parsed_reply.kind {
        BodyKind::Reply(r) => assert_eq!(r.text, reply_text),
        other => panic!("expected reply body, got {other:?}"),
    }
    bob.router.ack(incoming_reply.ack).await.unwrap();

    // 8. Offline queue + automatic SSE fallback delivery when Alice reconnects without WS prover.
    drop(alice_in);
    alice.client.stop_relay();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let offline_text = "Second question queued while Alice was disconnected.";
    let offline_id = EnvelopeId::from_timestamp_and_random(now.0, random10(&mut r));
    let offline_body = EnvelopeBody {
        thread: ThreadId::from_timestamp_and_random(now.0, random10(&mut r)),
        task: TaskId::from_timestamp_and_random(now.0, random10(&mut r)),
        seq: 0,
        hops: 0,
        target: Some(session_id),
        binding_generation: 0,
        kind: BodyKind::Request(Request {
            intent: Intent::Ask,
            text: offline_text.to_owned(),
            refs: Vec::new(),
            turn_budget: None,
            room: None,
        }),
    };
    let offline_hdr = EnvelopeHeader {
        v: PROTOCOL_VERSION,
        id: offline_id.clone(),
        from: bob.addr(),
        to: alice.addr(),
        to_kem_key: alice_dev_rec.keys.kem_key_id.clone(),
        grant: grant_id,
        sent_at: now,
        ttl_s: 600,
        suite: CipherSuite::X25519ChaCha20,
    };
    let offline_sealed = seal_envelope(
        &offline_hdr,
        &serde_json::to_vec(&offline_body).unwrap(),
        &bob.keys,
        &alice_dev_rec.keys,
        &mut r,
    )
    .unwrap();
    let offline_disp = bob
        .router
        .send(&alice.addr(), &offline_sealed)
        .await
        .unwrap();
    assert_eq!(offline_disp, Disposition::QueuedOffline);

    // 9. Law L7 server-blindness check while the offline ciphertext row is sitting in `mailbox`:
    //    NONE of the plaintexts, sealed descriptor label, or `#fragment` secret appear in the DB!
    let k_share_hex = hex::encode(k_share);
    let k_share_b64 = B64(k_share.to_vec()).encode();
    let secrets_to_forbid = [
        ask_text,
        reply_text,
        offline_text,
        "webhook_deliveries",
        "billing-secret-label",
        &k_share_hex,
        &k_share_b64,
    ];
    let connection = db::default_connection().unwrap();
    let mut db_dump = String::new();
    for table in connection.schema().tables().await.unwrap() {
        for column in connection
            .schema()
            .columns(table.name.as_str())
            .await
            .unwrap()
        {
            let sql = format!(
                "SELECT CAST({} AS TEXT) AS v FROM {}",
                column.name, table.name
            );
            for row in connection.query(AssertSqlSafe(sql)).select().await.unwrap() {
                let value: Option<String> = row.try_get(0).unwrap_or(None);
                db_dump.push_str(&format!(
                    "{}.{}={}\n",
                    table.name,
                    column.name,
                    value.unwrap_or_default()
                ));
            }
        }
    }
    for forbidden in secrets_to_forbid {
        assert!(
            !db_dump.contains(forbidden),
            "Law L7 server blindness violated in server database: found `{forbidden}`"
        );
    }

    // Reconnect Alice using a ServerClient with bearer token but NO WS prover -> forces SSE!
    let alice_sse = ServerClient::with_tuning(
        ServerClientConfig {
            base_url: base_url.clone(),
            device_id: Some(alice.device.clone()),
            bearer_token: Some(alice.bearer_token.clone()),
            allow_insecure_http: true,
        },
        fast_tuning(),
    )
    .unwrap();
    let mut alice_sse_in = alice_sse.incoming();
    wait_for_mode(&alice_sse, RelayMode::Sse).await;

    let queued = tokio::time::timeout(Duration::from_secs(5), alice_sse_in.next())
        .await
        .expect("alice receives offline queued envelope over SSE")
        .expect("alice SSE stream open");
    let opened_offline = open_envelope(
        &queued.envelope,
        &bob.addr(),
        &bob_dev_rec.keys,
        &alice.addr(),
        &alice.keys,
    )
    .unwrap();
    assert_eq!(opened_offline.header().id, offline_id);
    let parsed_offline: EnvelopeBody = serde_json::from_slice(opened_offline.body()).unwrap();
    match &parsed_offline.kind {
        BodyKind::Request(req) => assert_eq!(req.text, offline_text),
        other => panic!("expected request body, got {other:?}"),
    }
    alice_sse.ack(queued.ack).await.unwrap();
    assert_eq!(mailbox::head(alice_dev_row.id).await.unwrap(), 0);

    alice_sse.stop_relay();
    bob.client.stop_relay();
    server_task.abort();
}

/// Minimal HTTP/1.1 request helper over loopback TCP so the E2E test exercises live routes
/// without adding any crate dependencies.
async fn http_request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, String, String) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(token) = bearer {
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let raw = String::from_utf8(raw).unwrap();
    let (head, rest) = raw.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut decoded = String::new();
        let mut cursor = rest;
        loop {
            let (len_hex, after_len) = cursor.split_once("\r\n").unwrap();
            let len = usize::from_str_radix(len_hex.trim(), 16).unwrap();
            if len == 0 {
                break;
            }
            decoded.push_str(&after_len[..len]);
            cursor = &after_len[len + 2..];
        }
        decoded
    } else {
        rest.to_owned()
    };
    (status, head.to_owned(), body)
}

/// Runs the real served `resources/js/share/landing.js` module under Node's WebCrypto to prove
/// HKDF salt (`share_id`), info (`agentchat/v1/share/descriptor`), and AES-256-GCM AAD
/// (`agentchat/v1/share-descriptor/<share_id>`) decrypt the live server descriptor identically.
fn open_via_landing_js(
    fragment: &str,
    share_id: &str,
    sealed_b64: &str,
    server_url: &str,
) -> serde_json::Value {
    let landing_js = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("resources/js/share/landing.js")
        .canonicalize()
        .unwrap();
    let script = r#"
        import { pathToFileURL } from 'node:url';
        const mod = await import(pathToFileURL(process.env.LANDING_JS).href);
        const secret = mod.parseFragment(process.env.SHARE_FRAGMENT);
        if (!secret) throw new Error('parseFragment returned null');
        const sealed = mod.b64urlDecode(process.env.SEALED_B64);
        const desc = await mod.openDescriptor(globalThis.crypto.subtle, secret, process.env.SHARE_ID, sealed);
        const handoff = mod.handoffUrl('agentchat', process.env.SERVER_URL, process.env.SHARE_ID, secret);
        console.log(JSON.stringify({ desc, handoff }));
    "#;
    let output = std::process::Command::new("node")
        .args(["--input-type=module", "-e", script])
        .env("LANDING_JS", landing_js)
        .env("SHARE_FRAGMENT", fragment)
        .env("SHARE_ID", share_id)
        .env("SEALED_B64", sealed_b64)
        .env("SERVER_URL", server_url)
        .output()
        .expect("node must be available to verify landing.js WebCrypto interoperability");
    assert!(
        output.status.success(),
        "landing.js WebCrypto decryption failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[laravel::test]
async fn client_minted_share_link_roundtrips_through_landing_descriptor_and_first_redeem(
    app: Application,
) {
    let alice_user = support::user("alice").await;
    let bob_user = support::user("bob").await;
    let carol_user = support::user("carol").await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server_router = app.into_router();
    let server_task = laravel::task::spawn(async move {
        let _ = laravel::axum::serve(listener, server_router.into_make_service()).await;
    });

    let alice = enroll_via_server_client(&base_url, &alice_user, "Alice Laptop", 31).await;
    let bob = enroll_via_server_client(&base_url, &bob_user, "Bob Desktop", 32).await;
    let carol = enroll_via_server_client(&base_url, &carol_user, "Carol Laptop", 33).await;

    // 1. Alice mints a ShareId client-side, seals descriptor bound to that exact ShareId as HKDF
    //    salt and AES-256-GCM AAD, and publishes it via POST /api/v1/shares.
    let mut r = rng(34);
    let now = Timestamp(now_ms());
    let client_share_id = ShareId::from_timestamp_and_random(now.0, random10(&mut r));
    let session_id = SharedSessionId::from_timestamp_and_random(now.0, random10(&mut r));
    let k_share = random32(&mut r);
    let derived = derive_share_link_keys(&k_share, &client_share_id);
    let descriptor = ShareDescriptor {
        session_label: "checkout-incident-triage".into(),
        owner_display: "Alice".into(),
        harness: "Claude Code".into(),
        answering_hint: AnsweringMode::SharedContextOnly,
        created_at: now,
        group: false,
        owner_handle: None,
    };
    let sealed_desc = seal_share_descriptor(
        &derived.descriptor_aes_key,
        &client_share_id,
        &serde_json::to_vec(&descriptor).unwrap(),
        &mut r,
    )
    .unwrap();
    let create_payload = serde_json::json!({
        "id": client_share_id,
        "shared_session": session_id,
        "title": "Checkout incident",
        "runs_in": "Claude Code",
        "answering_mode": AnsweringMode::SharedContextOnly,
        "sealed_descriptor": B64(sealed_desc.clone()),
        "redeem_verifier": B64(derived.redeem_verifier.to_vec()),
        "max_redemptions": 1,
        "expires_at": now.saturating_add_secs(3_600),
        "public_meta": { "harness": "Claude Code", "wakes_by_itself": false },
    })
    .to_string();

    let (status, headers, body) = http_request(
        addr,
        "POST",
        "/api/v1/shares",
        Some(alice.bearer_token.as_str()),
        Some(&create_payload),
    )
    .await;
    assert_eq!(status, 201, "create share failed: {body}");
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("cache-control: no-store")
    );
    let created: agentchat_server_contract::ShareRecord = serde_json::from_str(&body).unwrap();
    assert_eq!(created.id, client_share_id);

    // Reusing the same client-minted ShareId must conflict (409).
    let (dup_status, _, _) = http_request(
        addr,
        "POST",
        "/api/v1/shares",
        Some(alice.bearer_token.as_str()),
        Some(&create_payload),
    )
    .await;
    assert_eq!(dup_status, 409);

    // 2. Unauthenticated browser visits GET /s/{id} and fetches GET /api/v1/s/{id}/descriptor.
    let (landing_status, landing_headers, landing_html) =
        http_request(addr, "GET", &format!("/s/{client_share_id}"), None, None).await;
    assert_eq!(landing_status, 200);
    let landing_headers_lc = landing_headers.to_ascii_lowercase();
    assert!(landing_headers_lc.contains("referrer-policy: no-referrer"));
    assert!(landing_headers_lc.contains("cache-control: no-store"));
    assert!(!landing_headers_lc.contains("set-cookie:"));
    assert!(landing_html.contains(client_share_id.as_str()));
    assert!(!landing_html.contains("checkout-incident-triage"));

    let (desc_status, desc_headers, desc_body) = http_request(
        addr,
        "GET",
        &format!("/api/v1/s/{client_share_id}/descriptor"),
        None,
        None,
    )
    .await;
    assert_eq!(desc_status, 200, "descriptor fetch failed: {desc_body}");
    let desc_headers_lc = desc_headers.to_ascii_lowercase();
    assert!(desc_headers_lc.contains("cache-control: no-store"));
    assert!(desc_headers_lc.contains("referrer-policy: no-referrer"));
    let desc_resp: agentchat_server_contract::ShareDescriptorResponse =
        serde_json::from_str(&desc_body).unwrap();
    assert_eq!(desc_resp.share, client_share_id);
    assert_eq!(desc_resp.owner_display, "Alice");

    // 3. Open the fetched descriptor with BOTH Rust `agentchat_crypto` AND browser `landing.js`.
    let opened_rust = open_share_descriptor(
        &derived.descriptor_aes_key,
        &desc_resp.share,
        desc_resp.sealed_descriptor.as_bytes(),
    )
    .unwrap();
    let parsed_rust: ShareDescriptor = serde_json::from_slice(&opened_rust).unwrap();
    assert_eq!(parsed_rust, descriptor);

    let fragment = format!("#v=1&k={}", B64(k_share.to_vec()).encode());
    let opened_js = open_via_landing_js(
        &fragment,
        desc_resp.share.as_str(),
        &desc_resp.sealed_descriptor.encode(),
        &base_url,
    );
    assert_eq!(
        opened_js["desc"]["session_label"],
        "checkout-incident-triage"
    );
    assert_eq!(opened_js["desc"]["harness"], "Claude Code");
    assert_eq!(opened_js["desc"]["answering_hint"], "shared_context_only");
    assert!(opened_js["handoff"].as_str().unwrap().ends_with(&fragment));

    // 4. Also verify the pinned `landing.js` JSON fixture vector round-trips through the live server.
    let vectors_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/share_descriptor_vectors.json");
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(vectors_path).unwrap()).unwrap();
    let vec_json = vectors
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "share-descriptor-json")
        .unwrap();
    let vec_share_id = ShareId::parse(vec_json["share_id"].as_str().unwrap()).unwrap();
    let vec_session_id = SharedSessionId::from_timestamp_and_random(now.0, random10(&mut r));
    let vec_verifier = hex::decode(vec_json["redeem_verifier_hex"].as_str().unwrap()).unwrap();
    let vec_payload = serde_json::json!({
        "id": vec_share_id,
        "shared_session": vec_session_id,
        "title": "Pinned vector session",
        "runs_in": "claude-code",
        "answering_mode": AnsweringMode::SharedContextOnly,
        "sealed_descriptor": vec_json["sealed_b64url"].as_str().unwrap(),
        "redeem_verifier": B64(vec_verifier),
        "max_redemptions": 1,
        "expires_at": now.saturating_add_secs(3_600),
        "public_meta": { "harness": "claude-code", "wakes_by_itself": false },
    })
    .to_string();
    let (v_create, _, v_create_body) = http_request(
        addr,
        "POST",
        "/api/v1/shares",
        Some(alice.bearer_token.as_str()),
        Some(&vec_payload),
    )
    .await;
    assert_eq!(v_create, 201, "vector share create failed: {v_create_body}");
    let (v_desc_status, _, v_desc_body) = http_request(
        addr,
        "GET",
        &format!("/api/v1/s/{vec_share_id}/descriptor"),
        None,
        None,
    )
    .await;
    assert_eq!(v_desc_status, 200);
    let v_desc: agentchat_server_contract::ShareDescriptorResponse =
        serde_json::from_str(&v_desc_body).unwrap();
    let v_opened_js = open_via_landing_js(
        vec_json["fragment"].as_str().unwrap(),
        v_desc.share.as_str(),
        &v_desc.sealed_descriptor.encode(),
        &base_url,
    );
    assert_eq!(v_opened_js["desc"]["session_label"], "billing-api refactor");
    assert_eq!(v_opened_js["desc"]["harness"], "claude-code");

    // 5. First-time redeem flow via real `ServerClient`:
    //    - Before redeem, Bob cannot fetch `/api/v1/shares/{id}` (404).
    assert!(bob.client.get_share(&client_share_id).await.is_err());
    //    - Wrong redeem token is rejected (403).
    assert!(
        bob.client
            .redeem_share(
                &client_share_id,
                &RedeemShareRequest {
                    redeem_token: B64(vec![0xff; 32]),
                },
            )
            .await
            .is_err()
    );
    //    - First-time redeem with derived `redeem_token` succeeds and grants access.
    let redeemed = bob
        .client
        .redeem_share(
            &client_share_id,
            &RedeemShareRequest {
                redeem_token: B64(derived.redeem_token.to_vec()),
            },
        )
        .await
        .unwrap();
    assert_eq!(redeemed.share.id, client_share_id);
    assert_eq!(redeemed.share.owner, alice.participant);
    assert_eq!(redeemed.share.owner_keys, alice.keys.public_keys());
    let fetched = bob.client.get_share(&client_share_id).await.unwrap();
    assert_eq!(fetched.id, client_share_id);

    //    - Repeat redeem by Bob is idempotent (same grant_id).
    let redeemed_again = bob
        .client
        .redeem_share(
            &client_share_id,
            &RedeemShareRequest {
                redeem_token: B64(derived.redeem_token.to_vec()),
            },
        )
        .await
        .unwrap();
    assert_eq!(redeemed_again.grant_id, redeemed.grant_id);

    //    - Carol cannot redeem the exhausted single-use link (410).
    assert!(
        carol
            .client
            .redeem_share(
                &client_share_id,
                &RedeemShareRequest {
                    redeem_token: B64(derived.redeem_token.to_vec()),
                },
            )
            .await
            .is_err()
    );

    server_task.abort();
}
