//! `ServerClient` against an in-process fake relay: RFC 8628 enrollment, REST directory,
//! raw WebSocket challenge-prove-deliver-resume-ack, and automatic SSE / long-poll fallback.

#![cfg(test)]

mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use agentchat_connector_api::BoxStream;
use agentchat_ports::{Directory, DirectoryError, Disposition, Incoming, LinkKind, Reachability};
use agentchat_protocol::{
    B64, CipherSuite, DeviceAddr, EnvelopeHeader, EnvelopeId, GrantId, KemKeyId, ParticipantId,
    SealedEnvelope, Timestamp,
};
use agentchat_server_client::{RelayMode, RelayTuning, ServerClient, ServerClientConfig};
use agentchat_server_contract::{
    DeviceLoginPollResponse, DeviceLoginStartRequest, DirectoryParticipant, PresenceUpdate,
};
use futures_util::StreamExt as _;
use support::{FakeServer, NOW, device_addr, device_keys};
use zeroize::Zeroizing;

fn tuning() -> RelayTuning {
    RelayTuning {
        handshake_timeout: Duration::from_secs(3),
        send_timeout: Duration::from_secs(3),
        ping_interval: Duration::from_secs(5),
        reconnect_min: Duration::from_millis(20),
        reconnect_max: Duration::from_millis(100),
        long_poll_wait_s: 1,
        retry_websocket_after: Duration::from_millis(600),
        max_event_bytes: 1_048_576,
    }
}

fn client(server: &FakeServer) -> ServerClient {
    ServerClient::with_tuning(
        ServerClientConfig {
            base_url: server.origin.clone(),
            device_id: None,
            bearer_token: None,
            allow_insecure_http: true,
        },
        tuning(),
    )
    .unwrap()
}

/// Enrolled client with device credentials and a matching (or deliberately wrong) prover.
fn enrolled(server: &FakeServer, seed: u8, prover_seed: u8) -> (ServerClient, DeviceAddr) {
    let addr = device_addr(seed);
    let keys = device_keys(seed);
    let token = server.enroll(&addr, &keys);
    let c = client(server);
    c.set_credentials(addr.device.clone(), Zeroizing::new(token));
    c.set_relay_prover(Arc::new(device_keys(prover_seed)));
    (c, addr)
}

fn envelope(seed: u8, from: &DeviceAddr, to: &DeviceAddr) -> SealedEnvelope {
    let header = EnvelopeHeader {
        v: 1,
        id: EnvelopeId::from_timestamp_and_random(NOW, [seed; 10]),
        from: from.clone(),
        to: to.clone(),
        to_kem_key: KemKeyId::from_timestamp_and_random(NOW, [9; 10]),
        grant: GrantId::from_timestamp_and_random(NOW, [8; 10]),
        sent_at: Timestamp(NOW),
        ttl_s: 600,
        suite: CipherSuite::X25519ChaCha20,
    };
    SealedEnvelope {
        hdr: B64(serde_json::to_vec(&header).unwrap()),
        enc: B64(vec![seed; 32]),
        ct: B64(vec![seed; 64]),
        sig: B64(vec![seed; 64]),
    }
}

async fn eventually(what: &str, check: impl Fn() -> bool) {
    for _ in 0..200 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for: {what}");
}

async fn next(inbox: &mut BoxStream<'static, Incoming>) -> Incoming {
    tokio::time::timeout(Duration::from_secs(5), inbox.next())
        .await
        .expect("delivery within 5s")
        .expect("stream open")
}

async fn nothing(inbox: &mut BoxStream<'static, Incoming>) {
    assert!(
        tokio::time::timeout(Duration::from_millis(100), inbox.next())
            .await
            .is_err(),
        "unexpected extra delivery"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rfc8628_device_login_enrolls_and_authorizes_directory_calls() {
    let server = FakeServer::start().await;
    let c = client(&server);

    // Unauthenticated calls fail locally without leaking anything.
    assert_eq!(
        c.find_participants("bo").await.unwrap_err(),
        DirectoryError::Unauthorized
    );
    assert_eq!(c.server_info().await.unwrap().api_version, 1);

    let keys = device_keys(1);
    let start = c
        .start_device_login(&DeviceLoginStartRequest {
            device_name: "fitz-laptop".into(),
            os: "linux".into(),
            device_keys: agentchat_crypto::DeviceKeys::public_keys(&keys),
        })
        .await
        .unwrap();
    assert_eq!(start.user_code, "WDJB-MJHT");
    assert!(start.verification_uri.ends_with("/link"));
    let done = c.complete_device_login(&start).await.unwrap();
    let DeviceLoginPollResponse::Approved { device, .. } = done else {
        panic!("expected approval, got {done:?}");
    };
    assert_eq!(c.device_id(), Some(device));
    assert_eq!(c.bearer_token().unwrap().as_str(), "tok-approved-1");

    // Authenticated REST surface.
    let bob = ParticipantId::from_timestamp_and_random(NOW, [42; 10]);
    server.add_participant(DirectoryParticipant {
        id: bob.clone(),
        handle: "bob".into(),
        display_name: "Bob".into(),
        online: true,
        devices: Vec::new(),
    });
    let found = c.find_participants("bo").await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(c.devices(&bob).await.unwrap(), Vec::new());
    assert!(matches!(
        c.devices(&ParticipantId::from_timestamp_and_random(NOW, [43; 10]))
            .await,
        Err(DirectoryError::NotFound(_))
    ));
    c.publish_presence(&PresenceUpdate {
        transport_key: Some(B64(vec![7; 32])),
        direct_candidates: vec!["192.168.1.20:41641".into()],
    })
    .await
    .unwrap();
    let me = device_addr(200).participant;
    let presence = c.fetch_presence(&me).await.unwrap();
    assert_eq!(
        presence[0].direct_candidates,
        vec!["192.168.1.20:41641".to_string()]
    );
    assert_eq!(c.fetch_connector_feed().await.unwrap(), None);
    c.ack_setting_request("sr/1 x", true).await.unwrap();
    assert_eq!(
        server.state.lock().unwrap().setting_acks,
        vec![("sr/1 x".to_string(), true)]
    );

    // An unknown device code is a validation error, not a crash.
    let bogus = agentchat_server_contract::DeviceLoginPollRequest {
        device_code: "nope".into(),
    };
    assert!(matches!(
        c.poll_device_login(&bogus).await,
        Err(DirectoryError::Validation(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_challenge_prove_deliver_resume_ack() {
    let server = FakeServer::start().await;
    let (alice, alice_addr) = enrolled(&server, 1, 1);
    let (bob, bob_addr) = enrolled(&server, 2, 2);
    let alice_link = alice.relay_link();
    let bob_link = bob.relay_link();
    assert_eq!(bob_link.kind(), LinkKind::Relay);
    assert_eq!(
        bob_link.reachability(&alice_addr).await,
        Reachability::Degraded
    );

    let mut bob_in = bob_link.incoming();
    assert!(alice.start_relay());
    eventually("both on websocket", || {
        bob.relay_mode() == RelayMode::WebSocket && alice.relay_mode() == RelayMode::WebSocket
    })
    .await;
    assert_eq!(
        bob_link.reachability(&alice_addr).await,
        Reachability::Online
    );
    assert_eq!(server.ws_auth_failures(), 0);

    // Deliver live; the mailbox row survives until the durable ACK.
    let e1 = envelope(11, &alice_addr, &bob_addr);
    assert_eq!(
        alice_link.send(&bob_addr, &e1).await.unwrap(),
        Disposition::DeliveredLive
    );
    let got = next(&mut bob_in).await;
    assert_eq!(got.envelope, e1);
    assert_eq!(got.received_via, LinkKind::Relay);
    assert_eq!(server.mailbox_len(), 1);
    bob_link.ack(got.ack).await.unwrap();
    eventually("mailbox drained after ack", || server.mailbox_len() == 0).await;

    // Bob goes offline (laptop sleeps); two envelopes queue in the mailbox.
    bob.stop_relay();
    let e2 = envelope(12, &alice_addr, &bob_addr);
    let e3 = envelope(13, &alice_addr, &bob_addr);
    alice_link.send(&bob_addr, &e2).await.unwrap();
    alice_link.send(&bob_addr, &e3).await.unwrap();
    assert_eq!(server.mailbox_len(), 2);

    // Wake: reconnect resumes after the acked watermark and drains the backlog.
    assert!(bob.start_relay());
    let g2 = next(&mut bob_in).await;
    let g3 = next(&mut bob_in).await;
    assert_eq!((g2.envelope.clone(), g3.envelope.clone()), (e2, e3.clone()));
    assert_eq!(
        server.last_resume_after(&bob_addr.device),
        Some(got_cursor_floor(&g2))
    );
    bob_link.ack(g2.ack.clone()).await.unwrap();
    eventually("first backlog row deleted", || server.mailbox_len() == 1).await;

    // Deploy blip: every socket drops. Bob resumes after g2 and e3 is replayed, but because
    // it is still pending locally it is NOT surfaced twice.
    server.kick_all();
    eventually("bob reconnected", || {
        bob.relay_sessions(RelayMode::WebSocket) >= 3
    })
    .await;
    eventually("bob resumed after the acked watermark", || {
        server.last_resume_after(&bob_addr.device) == Some(g2.ack.cursor)
    })
    .await;
    nothing(&mut bob_in).await;
    bob_link.ack(g3.ack).await.unwrap();
    eventually("backlog drained", || server.mailbox_len() == 0).await;
    assert!(bob.relay_head() >= 3);
}

/// Bob had acked everything up to (but excluding) the first backlog cursor.
fn got_cursor_floor(first_backlog: &Incoming) -> u64 {
    first_backlog.ack.cursor - 1
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_device_key_fails_the_challenge_and_falls_back_to_bearer_sse() {
    let server = FakeServer::start().await;
    let (mallory, _addr) = enrolled(&server, 3, 99); // prover holds the wrong key
    let _inbox = mallory.relay_link().incoming();
    eventually("fallback to SSE", || mallory.relay_mode() == RelayMode::Sse).await;
    assert!(server.ws_auth_failures() >= 1);
    assert_eq!(mallory.relay_sessions(RelayMode::WebSocket), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sse_fallback_when_websocket_upgrade_is_blocked() {
    let server = FakeServer::start().await;
    server.ws_enabled.store(false, Ordering::SeqCst);
    let (alice, alice_addr) = enrolled(&server, 4, 4);
    let (bob, bob_addr) = enrolled(&server, 5, 5);
    let bob_link = bob.relay_link();
    let mut bob_in = bob_link.incoming();
    eventually("bob on SSE", || bob.relay_mode() == RelayMode::Sse).await;

    // Alice has no relay session at all: the send goes out as HTTPS POST /api/v1/mailbox.
    let e = envelope(21, &alice_addr, &bob_addr);
    assert_eq!(
        alice.relay_link().send(&bob_addr, &e).await.unwrap(),
        Disposition::DeliveredLive
    );
    let got = next(&mut bob_in).await;
    assert_eq!(got.envelope, e);
    assert_eq!(server.mailbox_len(), 1);
    // ACK over HTTPS POST /api/v1/mailbox/ack (no websocket available).
    bob_link.ack(got.ack).await.unwrap();
    assert_eq!(server.mailbox_len(), 0);
    nothing(&mut bob_in).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_poll_fallback_then_automatic_websocket_upgrade() {
    let server = FakeServer::start().await;
    server.ws_enabled.store(false, Ordering::SeqCst);
    server.sse_enabled.store(false, Ordering::SeqCst);
    let (alice, alice_addr) = enrolled(&server, 6, 6);
    let (bob, bob_addr) = enrolled(&server, 7, 7);
    let bob_link = bob.relay_link();

    // Queued while Bob is fully offline.
    let early = envelope(31, &alice_addr, &bob_addr);
    assert_eq!(
        alice.relay_link().send(&bob_addr, &early).await.unwrap(),
        Disposition::QueuedOffline
    );

    let mut bob_in = bob_link.incoming();
    eventually("bob on long-poll", || {
        bob.relay_mode() == RelayMode::LongPoll
    })
    .await;
    let got = next(&mut bob_in).await;
    assert_eq!(got.envelope, early);
    bob_link.ack(got.ack).await.unwrap();
    assert_eq!(server.mailbox_len(), 0);

    // A live envelope wakes the held poll.
    let live = envelope(32, &alice_addr, &bob_addr);
    alice.relay_link().send(&bob_addr, &live).await.unwrap();
    let got = next(&mut bob_in).await;
    assert_eq!(got.envelope, live);
    bob_link.ack(got.ack).await.unwrap();

    // Proxy goes away: the fallback session is recycled and WebSocket is retried.
    server.ws_enabled.store(true, Ordering::SeqCst);
    eventually("upgraded back to websocket", || {
        bob.relay_mode() == RelayMode::WebSocket
    })
    .await;
    assert_eq!(server.mailbox_len(), 0);
    nothing(&mut bob_in).await;
}
