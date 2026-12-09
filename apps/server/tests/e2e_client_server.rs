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
    DeviceKeys, derive_share_link_keys, open_envelope, seal_envelope, seal_share_descriptor,
    verify_envelope,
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

    // 2. Directory & device key lookup.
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
