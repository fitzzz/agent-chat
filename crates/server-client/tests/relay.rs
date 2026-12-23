//! `ServerClient` against an in-process fake relay: RFC 8628 enrollment, REST directory,
//! raw WebSocket challenge-prove-deliver-resume-ack, and automatic SSE / long-poll fallback.

#![cfg(test)]

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentchat_connector_api::BoxStream;
use agentchat_ports::{Directory, DirectoryError, Disposition, Incoming, LinkKind, Reachability};
use agentchat_protocol::{
    AnsweringMode, B64, CipherSuite, DeviceAddr, EnvelopeHeader, EnvelopeId, GrantId, KemKeyId,
    ParticipantId, SealedEnvelope, SharedSessionId, Timestamp,
};
use agentchat_server_client::{RelayMode, RelayTuning, ServerClient, ServerClientConfig};
use agentchat_server_contract::relay::{ClientFrame, ServerFrame};
use agentchat_server_contract::{
    ActivityEventDto, ActivityEventKind, CreateShareRequest, DeviceLoginPollResponse,
    DeviceLoginStartRequest, DirectoryParticipant, MailboxEnvelopeItem, MailboxPage,
    PresenceUpdate, RedeemShareRequest, SharePublicMeta, UpdateDeviceKeysRequest,
};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::routing::get;
use futures_util::StreamExt as _;
use support::{FakeServer, NOW, device_addr, device_keys};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::Instant;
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
    c.update_device_keys(&UpdateDeviceKeysRequest {
        keys: keys.public_keys(),
    })
    .await
    .unwrap();
    assert_eq!(server.state.lock().unwrap().key_updates, 1);

    let created = c
        .create_share(&CreateShareRequest {
            shared_session: SharedSessionId::from_timestamp_and_random(NOW, [60; 10]),
            title: "billing-api".into(),
            runs_in: "Herdr".into(),
            answering_mode: AnsweringMode::AskMeFirst,
            grantee: Some(bob.clone()),
            sealed_descriptor: B64(vec![1, 2, 3]),
            redeem_verifier: B64(vec![4; 32]),
            max_redemptions: 1,
            expires_at: Timestamp(NOW + 86_400_000),
            public_meta: SharePublicMeta::default(),
            group: false,
        })
        .await
        .unwrap();
    assert_eq!(c.get_share(&created.id).await.unwrap(), created);
    let redeemed = c
        .redeem_share(
            &created.id,
            &RedeemShareRequest {
                redeem_token: B64(vec![5; 32]),
                grantee_shared_session: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(redeemed.share.id, created.id);
    c.revoke_share(&created.id).await.unwrap();
    assert!(c.get_share(&created.id).await.unwrap().revoked);

    assert!(c.fetch_setting_requests().await.unwrap().is_empty());
    c.ack_setting_request("sr/1 x", true).await.unwrap();
    assert_eq!(
        server.state.lock().unwrap().setting_acks,
        vec![("sr/1 x".to_string(), true)]
    );
    assert!(matches!(
        c.ack_setting_request("..", true).await,
        Err(DirectoryError::Validation(_))
    ));
    c.post_activity_meta(&ActivityEventDto {
        kind: ActivityEventKind::AutoAnswered,
        peer: Some(bob),
        shared_session: None,
        answering_mode: Some(AnsweringMode::SharedContextOnly),
        outcome: "ok".into(),
        redactions: 0,
        duration_ms: 12,
        at: Timestamp(NOW),
    })
    .await
    .unwrap();
    assert_eq!(server.state.lock().unwrap().activity_events.len(), 1);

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn installing_prover_wakes_and_upgrades_to_websocket_and_missed_pong_reconnects() {
    let server = FakeServer::start().await;
    let addr = device_addr(11);
    let keys = device_keys(11);
    let token = server.enroll(&addr, &keys);

    // Long retry_websocket_after and backoff, short ping_interval so tests run quickly.
    let c = ServerClient::with_tuning(
        ServerClientConfig {
            base_url: server.origin.clone(),
            device_id: Some(addr.device.clone()),
            bearer_token: Some(Zeroizing::new(token)),
            allow_insecure_http: true,
        },
        RelayTuning {
            ping_interval: Duration::from_millis(40),
            reconnect_min: Duration::from_millis(20),
            reconnect_max: Duration::from_secs(30),
            retry_websocket_after: Duration::from_secs(60),
            ..tuning()
        },
    )
    .unwrap();

    // Without a prover, relay connects over bearer SSE.
    let _inbox = c.relay_link().incoming();
    eventually("started on SSE without prover", || {
        c.relay_mode() == RelayMode::Sse
    })
    .await;

    // Installing the prover wakes the fallback session immediately (not waiting 60s).
    c.set_relay_prover(Arc::new(keys));
    eventually("upgraded promptly to websocket", || {
        c.relay_mode() == RelayMode::WebSocket
    })
    .await;
    let initial_sessions = c.relay_sessions(RelayMode::WebSocket);

    // Server stops answering Pings (simulated half-open NAT socket): client detects missed Pong
    // and establishes a fresh WebSocket session.
    server.drop_pongs.store(true, Ordering::SeqCst);
    eventually("reconnected after missed pong", || {
        c.relay_sessions(RelayMode::WebSocket) > initial_sessions
    })
    .await;
    c.stop_relay();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_http_ack_carries_over_and_deletes_row_on_next_session() {
    let server = FakeServer::start().await;
    server.ws_enabled.store(false, Ordering::SeqCst);
    let (alice, alice_addr) = enrolled(&server, 12, 12);
    let (bob, bob_addr) = enrolled(&server, 13, 13);
    let bob_link = bob.relay_link();
    let mut bob_in = bob_link.incoming();
    eventually("bob on SSE", || bob.relay_mode() == RelayMode::Sse).await;

    let env = envelope(41, &alice_addr, &bob_addr);
    alice.relay_link().send(&bob_addr, &env).await.unwrap();
    let got = next(&mut bob_in).await;
    assert_eq!(server.mailbox_len(), 1);

    // Transient server failure during HTTP ACK: error surfaces, AND cursor is carried over.
    server.fail_http_ack.store(true, Ordering::SeqCst);
    assert!(bob_link.ack(got.ack).await.is_err());
    assert_eq!(server.mailbox_len(), 1);

    // Server recovers and WS becomes available; carry-over ACK deletes the mailbox row!
    server.fail_http_ack.store(false, Ordering::SeqCst);
    server.ws_enabled.store(true, Ordering::SeqCst);
    eventually("mailbox cleared by carry-over ack on reconnect", || {
        bob.relay_mode() == RelayMode::WebSocket && server.mailbox_len() == 0
    })
    .await;
    bob.stop_relay();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_share_with_id_public_descriptor_and_list_sessions() {
    let server = FakeServer::start().await;
    let (owner, owner_addr) = enrolled(&server, 21, 21);
    let anon = client(&server);

    let minted = agentchat_protocol::ShareId::from_timestamp_and_random(NOW, [99; 10]);
    let session_id = SharedSessionId::from_timestamp_and_random(NOW, [42; 10]);
    let created = owner
        .create_share_with_id(
            Some(&minted),
            &CreateShareRequest {
                shared_session: session_id.clone(),
                title: "billing-api".into(),
                runs_in: "Claude Code".into(),
                answering_mode: AnsweringMode::SharedContextOnly,
                grantee: None,
                sealed_descriptor: B64(vec![1; 40]),
                redeem_verifier: B64(vec![2; 32]),
                max_redemptions: 100,
                expires_at: Timestamp(NOW + 3_600_000),
                public_meta: SharePublicMeta::default(),
                group: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(created.id, minted);

    // Public descriptor endpoint works WITHOUT bearer auth!
    let desc = anon.get_share_descriptor(&minted).await.unwrap();
    assert_eq!(desc.share, minted);
    assert_eq!(desc.sealed_descriptor, B64(vec![1; 40]));

    // list_sessions hits GET /api/v1/sessions.
    server
        .state
        .lock()
        .unwrap()
        .sessions
        .push(agentchat_server_contract::web::ManagedSessionDto {
            id: session_id.clone(),
            device_id: owner_addr.device.clone(),
            device_name: "laptop".into(),
            title: "billing-api".into(),
            runs_in: "Claude Code".into(),
            answering_mode: AnsweringMode::AskMeFirst,
            wakes_by_itself: false,
            active_grants: 1,
            pending_widening_request: None,
            action_policy: None,
            effective_action_policy: Default::default(),
            role: String::new(),
            pending_action_policy_request: None,
        });
    let sessions = owner.list_sessions().await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].id, session_id);
    assert_eq!(sessions[0].answering_mode, AnsweringMode::AskMeFirst);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bidirectional_connect_and_action_policy_endpoints() {
    use agentchat_protocol::ActionPolicy;
    use agentchat_server_contract::{
        ConnectGrantRequest, UpdateAccountActionPolicyRequest, UpdateSessionActionPolicyRequest,
    };

    let server = FakeServer::start().await;
    let (grantee, grantee_addr) = enrolled(&server, 31, 31);
    let anon = client(&server);
    let grant = GrantId::from_timestamp_and_random(NOW, [31; 10]);
    let s_b = SharedSessionId::from_timestamp_and_random(NOW, [32; 10]);
    let req = ConnectGrantRequest {
        grantee_shared_session: s_b.clone(),
        title: "billing-api".into(),
        runs_in: "Codex".into(),
        answering_mode: AnsweringMode::LiveReadOnly,
        wakes_by_itself: true,
    };
    grantee.connect_grant(&grant, &req).await.unwrap();
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.connected_grants.len(), 1);
        assert_eq!(st.connected_grants[0].0, grant);
        assert_eq!(st.connected_grants[0].1, grantee_addr.device);
        assert_eq!(st.connected_grants[0].2, req);
    }
    // Unauthenticated callers are rejected.
    assert_eq!(
        anon.connect_grant(&grant, &req).await,
        Err(DirectoryError::Unauthorized)
    );

    grantee
        .set_session_action_policy(
            &s_b,
            &UpdateSessionActionPolicyRequest {
                action_policy: Some(ActionPolicy::AllowEveryoneHere),
            },
        )
        .await
        .unwrap();
    grantee
        .set_session_action_policy(
            &s_b,
            &UpdateSessionActionPolicyRequest {
                action_policy: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        server.state.lock().unwrap().session_action_policies,
        vec![
            (s_b.clone(), Some(ActionPolicy::AllowEveryoneHere)),
            (s_b, None)
        ]
    );

    assert!(
        !grantee
            .fetch_user_settings()
            .await
            .unwrap()
            .allow_own_computer_actions
    );
    grantee
        .set_account_action_policy(&UpdateAccountActionPolicyRequest {
            allow_own_computer_actions: true,
        })
        .await
        .unwrap();
    let settings = grantee.fetch_user_settings().await.unwrap();
    assert!(settings.allow_own_computer_actions);
    assert_eq!(settings.default_answering_mode, AnsweringMode::LiveReadOnly);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contiguous_ack_watermark_nack_retry_changed_notices_and_sign_out_liveness() {
    let server = FakeServer::start().await;
    let (alice, alice_addr) = enrolled(&server, 31, 31);
    let (bob, bob_addr) = enrolled(&server, 32, 32);
    let bob_link = bob.relay_link();
    let mut bob_in = bob_link.incoming();
    let mut bob_changes = bob_link.change_notices().expect("change notices stream");
    let mut bob_liveness = bob_link.liveness().expect("liveness stream");

    eventually("bob connected on WS", || {
        bob.relay_mode() == RelayMode::WebSocket
    })
    .await;
    assert!(bob_link.is_connected().await);
    // Drain liveness until Online is observed.
    let mut saw_online = false;
    for _ in 0..4 {
        if let Ok(Some(r)) =
            tokio::time::timeout(Duration::from_millis(200), bob_liveness.next()).await
            && r == Reachability::Online
        {
            saw_online = true;
            break;
        }
    }
    assert!(saw_online, "expected Reachability::Online from liveness()");

    // ServerFrame::Changed is forwarded through Link::change_notices().
    server.push_changed(&bob_addr.device, "sessions");
    let notice = tokio::time::timeout(Duration::from_secs(2), bob_changes.next())
        .await
        .expect("change notice")
        .expect("stream open");
    assert_eq!(notice, "sessions");

    // Deliver two envelopes: cursors 1 and 2.
    let e1 = envelope(61, &alice_addr, &bob_addr);
    let e2 = envelope(62, &alice_addr, &bob_addr);
    alice.relay_link().send(&bob_addr, &e1).await.unwrap();
    alice.relay_link().send(&bob_addr, &e2).await.unwrap();
    let got1 = next(&mut bob_in).await;
    let got2 = next(&mut bob_in).await;
    assert_eq!(server.mailbox_len(), 2);

    // Out-of-order ACK of cursor 2 deletes ONLY cursor 2 on the server, leaving cursor 1 intact.
    bob_link.ack(got2.ack.clone()).await.unwrap();
    eventually("out-of-order ACK deleted only cursor 2", || {
        server.mailbox_len() == 1
    })
    .await;

    // Nacking cursor 1 releases it for redelivery without deleting it on the server.
    bob_link.nack(got1.ack.clone()).await.unwrap();
    let redelivered = next(&mut bob_in).await;
    assert_eq!(redelivered.ack.cursor, got1.ack.cursor);
    assert_eq!(redelivered.envelope, e1);

    // Once cursor 1 is acked, its row is also deleted and the mailbox is completely empty.
    bob_link.ack(redelivered.ack).await.unwrap();
    eventually("per-cursor ACKs deleted all rows", || {
        server.mailbox_len() == 0
    })
    .await;

    // Sign-out clears credentials and disconnects the live relay immediately.
    bob.clear_credentials().await.unwrap();
    eventually("relay disconnected on sign-out", || {
        bob.relay_mode() == RelayMode::Disconnected
    })
    .await;
    assert!(!bob_link.is_connected().await);
    assert!(bob.bearer_token().is_none());
    assert_eq!(
        bob.find_participants("a").await.unwrap_err(),
        DirectoryError::Unauthorized
    );
    bob.stop_relay();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_change_clears_credentials_and_isolates_mailbox_acks() {
    // TC-11 & TC-15: switching servers clears prior credentials immediately, and a late ACK token
    // from server A cannot advance server B's resume floor or delete server B's mailbox row.
    let server_a = FakeServer::start().await;
    let server_b = FakeServer::start().await;

    let (alice_a, alice_a_addr) = enrolled(&server_a, 41, 41);
    let (bob, bob_a_addr) = enrolled(&server_a, 42, 42);
    let bob_link = bob.relay_link();
    let mut bob_in = bob_link.incoming();
    eventually("bob on server A WS", || {
        bob.relay_mode() == RelayMode::WebSocket
    })
    .await;

    // Leave one unacknowledged delivery from server A.
    let ea = envelope(101, &alice_a_addr, &bob_a_addr);
    alice_a.relay_link().send(&bob_a_addr, &ea).await.unwrap();
    let got_a = next(&mut bob_in).await;
    assert_eq!(got_a.envelope, ea);

    // Switch bob to server B: prior credentials must be cleared immediately.
    bob.reconfigure_url(&server_b.origin, true).unwrap();
    assert!(bob.bearer_token().is_none());
    assert!(bob.device_id().is_none());
    assert_eq!(
        bob.find_participants("x").await.unwrap_err(),
        DirectoryError::Unauthorized
    );

    // Now enroll bob on server B and deliver a fresh envelope at cursor 1.
    let (alice_b, alice_b_addr) = enrolled(&server_b, 43, 43);
    let bob_b_addr = device_addr(44);
    let bob_b_keys = device_keys(44);
    let bob_b_tok = server_b.enroll(&bob_b_addr, &bob_b_keys);
    bob.set_credentials(bob_b_addr.device.clone(), Zeroizing::new(bob_b_tok));
    bob.set_relay_prover(Arc::new(bob_b_keys));
    eventually("bob on server B WS", || {
        bob.relay_mode() == RelayMode::WebSocket
    })
    .await;

    let eb = envelope(102, &alice_b_addr, &bob_b_addr);
    alice_b.relay_link().send(&bob_b_addr, &eb).await.unwrap();
    let got_b = next(&mut bob_in).await;
    assert_eq!(got_b.envelope, eb);
    assert_eq!(server_b.mailbox_len(), 1);

    // Late ACK using server A's token (same cursor 1, different envelope_id) must be a no-op on B!
    bob_link.ack(got_a.ack).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        server_b.mailbox_len(),
        1,
        "stale server A ACK must not delete server B's row"
    );

    // Real ACK for server B deletes B's row cleanly.
    bob_link.ack(got_b.ack).await.unwrap();
    eventually("server B mailbox drained", || server_b.mailbox_len() == 0).await;
    bob.stop_relay();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn poll_device_login_is_side_effect_free_and_late_liveness_and_stop_relay_are_accurate() {
    // TC-12, TC-17 & TC-63
    let cfg_dbg = format!(
        "{:?}",
        ServerClientConfig {
            base_url: "https://chat.test".into(),
            device_id: None,
            bearer_token: Some(Zeroizing::new("secret-bearer-sentinel-99".into())),
            allow_insecure_http: false,
        }
    );
    assert!(!cfg_dbg.contains("secret-bearer-sentinel-99"));
    assert!(cfg_dbg.contains("[REDACTED]"));

    let server = FakeServer::start().await;
    let c = client(&server);
    let keys = device_keys(50);
    let start = c
        .start_device_login(&DeviceLoginStartRequest {
            device_name: "laptop".into(),
            os: "linux".into(),
            device_keys: agentchat_crypto::DeviceKeys::public_keys(&keys),
        })
        .await
        .unwrap();
    // Direct Directory::poll_device_login returns Approved without mutating credentials.
    let mut approved = None;
    for _ in 0..5 {
        match c
            .poll_device_login(&agentchat_server_contract::DeviceLoginPollRequest {
                device_code: start.device_code.clone(),
            })
            .await
            .unwrap()
        {
            DeviceLoginPollResponse::Approved {
                device,
                bearer_token,
                ..
            } => {
                approved = Some((device, bearer_token));
                break;
            }
            DeviceLoginPollResponse::Pending => {}
            other => panic!("unexpected poll response: {other:?}"),
        }
    }
    let (dev, tok) = approved.expect("expected approved response");
    assert!(
        c.bearer_token().is_none(),
        "Directory::poll_device_login must not install credentials as a side effect"
    );

    // Now install credentials, start relay BEFORE subscribing to liveness (TC-17).
    c.set_credentials(dev, Zeroizing::new(tok));
    c.set_relay_prover(Arc::new(keys));
    assert!(c.start_relay());
    eventually("connected on WS", || c.relay_mode() == RelayMode::WebSocket).await;

    let mut late_liveness = c.relay_link().liveness().expect("liveness");
    let first = tokio::time::timeout(Duration::from_secs(1), late_liveness.next())
        .await
        .expect("immediate liveness")
        .expect("stream open");
    assert_eq!(first, Reachability::Online);

    // stop_relay must immediately flip mode and is_connected to Disconnected / false.
    c.stop_relay();
    assert_eq!(c.relay_mode(), RelayMode::Disconnected);
    assert!(!c.relay_link().is_connected().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_ws_backlog_beyond_incoming_capacity_does_not_deadlock_outbound_sends() {
    // TC-20: > INCOMING_CHANNEL_CAPACITY envelopes queued offline must not block outbound WS sends
    // (such as peer receipts) while the daemon drains incoming serially.
    let server = FakeServer::start().await;
    let (alice, alice_addr) = enrolled(&server, 61, 61);
    let (bob, bob_addr) = enrolled(&server, 62, 62);
    let total = agentchat_server_client::INCOMING_CHANNEL_CAPACITY + 20;

    for i in 0..total {
        let mut rand = [0u8; 10];
        rand[0] = (i & 0xff) as u8;
        rand[1] = ((i >> 8) & 0xff) as u8;
        let header = EnvelopeHeader {
            v: 1,
            id: EnvelopeId::from_timestamp_and_random(NOW + i as u64, rand),
            from: alice_addr.clone(),
            to: bob_addr.clone(),
            to_kem_key: KemKeyId::from_timestamp_and_random(NOW, [9; 10]),
            grant: GrantId::from_timestamp_and_random(NOW, [8; 10]),
            sent_at: Timestamp(NOW),
            ttl_s: 600,
            suite: CipherSuite::X25519ChaCha20,
        };
        let env = SealedEnvelope {
            hdr: B64(serde_json::to_vec(&header).unwrap()),
            enc: B64(vec![1; 32]),
            ct: B64(vec![2; 64]),
            sig: B64(vec![3; 64]),
        };
        alice.relay_link().send(&bob_addr, &env).await.unwrap();
    }
    assert_eq!(server.mailbox_len(), total);

    // Bob connects and starts receiving the full backlog while sending a receipt back over WS.
    let bob_link = bob.relay_link();
    let mut bob_in = bob_link.incoming();
    eventually("bob on WS", || bob.relay_mode() == RelayMode::WebSocket).await;

    // Even before draining the 128-slot channel, Bob can send a receipt over WS promptly!
    let receipt_env = envelope(250, &bob_addr, &alice_addr);
    let sent = tokio::time::timeout(
        Duration::from_secs(2),
        bob_link.send(&alice_addr, &receipt_env),
    )
    .await
    .expect("WS send must not deadlock behind full incoming queue")
    .unwrap();
    assert_eq!(sent, Disposition::QueuedOffline);

    // Drain every single queued envelope and ACK it.
    let mut received = 0usize;
    while received < total {
        let item = next(&mut bob_in).await;
        bob_link.ack(item.ack).await.unwrap();
        received += 1;
    }
    assert_eq!(received, total);
    bob.stop_relay();
}

/// Ping interval for the scripted keepalive tests: long enough that the gaps between the 1x, 2x,
/// and 4x thresholds absorb scheduler jitter.
const PING: Duration = Duration::from_millis(200);

/// A relay that finishes the handshake and then hands the raw socket to the test, so keepalive
/// tests decide exactly which frames the client sees and when.
struct ScriptedRelay {
    client: ServerClient,
    sockets: mpsc::UnboundedReceiver<WebSocket>,
    /// Rows returned by `GET /api/v1/mailbox`, read when the request arrives.
    rows: Arc<Mutex<Vec<MailboxEnvelopeItem>>>,
    /// Each mailbox page waits for one permit before responding.
    page_gate: Arc<Semaphore>,
    page_requests: Arc<AtomicUsize>,
}

impl ScriptedRelay {
    async fn start() -> Self {
        let (socket_tx, sockets) = mpsc::unbounded_channel();
        let rows: Arc<Mutex<Vec<MailboxEnvelopeItem>>> = Arc::default();
        let page_gate = Arc::new(Semaphore::new(0));
        let page_requests = Arc::new(AtomicUsize::new(0));
        let mailbox = {
            let (rows, gate, requests) = (rows.clone(), page_gate.clone(), page_requests.clone());
            move || async move {
                let items = rows.lock().unwrap().clone();
                requests.fetch_add(1, Ordering::SeqCst);
                gate.acquire().await.unwrap().forget();
                axum::Json(MailboxPage {
                    head: items.last().map_or(0, |i| i.cursor),
                    items,
                    has_more: false,
                })
            }
        };
        let relay = move |ws: WebSocketUpgrade| async move {
            ws.on_upgrade(move |mut socket| async move {
                push(
                    &mut socket,
                    &ServerFrame::Challenge {
                        nonce: B64(vec![7; 32]),
                    },
                )
                .await;
                assert!(matches!(
                    client_frame(&mut socket).await,
                    ClientFrame::Hello { .. }
                ));
                assert!(matches!(
                    client_frame(&mut socket).await,
                    ClientFrame::Prove { .. }
                ));
                push(
                    &mut socket,
                    &ServerFrame::Ready {
                        head: 0,
                        state_rev: None,
                    },
                )
                .await;
                let _ = socket_tx.send(socket);
            })
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new()
            .route("/relay/v1/ws", get(relay))
            .route("/api/v1/mailbox", get(mailbox));
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = ServerClient::with_tuning(
            ServerClientConfig {
                base_url: origin,
                device_id: None,
                bearer_token: None,
                allow_insecure_http: true,
            },
            RelayTuning {
                ping_interval: PING,
                ..tuning()
            },
        )
        .unwrap();
        client.set_credentials(device_addr(1).device, Zeroizing::new("tok".into()));
        client.set_relay_prover(Arc::new(device_keys(1)));
        assert!(client.start_relay());
        Self {
            client,
            sockets,
            rows,
            page_gate,
            page_requests,
        }
    }

    /// The next socket to complete the handshake.
    async fn accept(&mut self) -> WebSocket {
        tokio::time::timeout(Duration::from_secs(5), self.sockets.recv())
            .await
            .expect("client connects within 5s")
            .unwrap()
    }

    fn sessions(&self) -> u64 {
        self.client.relay_sessions(RelayMode::WebSocket)
    }
}

async fn push(socket: &mut WebSocket, frame: &ServerFrame) {
    let text = serde_json::to_string(frame).unwrap();
    socket.send(Message::Text(text.into())).await.unwrap();
}

/// The next application frame from the client, skipping RFC 6455 control frames.
async fn client_frame(socket: &mut WebSocket) -> ClientFrame {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match socket.recv().await.expect("socket open").unwrap() {
                Message::Text(text) => return serde_json::from_str(text.as_str()).unwrap(),
                Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("unexpected client message {other:?}"),
            }
        }
    })
    .await
    .expect("client frame within 5s")
}

/// Closes cleanly, reading to the end so buffered server frames are never lost to a TCP reset.
async fn close(mut socket: WebSocket) {
    socket.send(Message::Close(None)).await.unwrap();
    while let Ok(Some(Ok(_))) = tokio::time::timeout(Duration::from_secs(5), socket.recv()).await {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pong_slower_than_one_ping_interval_does_not_disconnect() {
    let mut relay = ScriptedRelay::start().await;
    let mut socket = relay.accept().await;
    for _ in 0..3 {
        assert_eq!(client_frame(&mut socket).await, ClientFrame::Ping);
        tokio::time::sleep(PING * 3 / 2).await;
        push(&mut socket, &ServerFrame::Pong).await;
    }
    assert_eq!(client_frame(&mut socket).await, ClientFrame::Ping);
    assert_eq!(relay.sessions(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_server_is_dropped_after_two_ping_intervals() {
    let mut relay = ScriptedRelay::start().await;
    let mut socket = relay.accept().await;
    assert_eq!(client_frame(&mut socket).await, ClientFrame::Ping);
    let pinged = Instant::now();
    let _next = relay.accept().await;
    let elapsed = pinged.elapsed();
    // The lower bound allows for the gap between the client's write and this test's read.
    assert!(elapsed >= PING * 7 / 4, "dropped too early: {elapsed:?}");
    assert!(elapsed < PING * 4, "dropped too late: {elapsed:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbound_traffic_extends_the_pong_window_only_up_to_the_hard_cap() {
    let mut relay = ScriptedRelay::start().await;
    let mut socket = relay.accept().await;

    // Three intervals without a Pong, but with RFC Pings and data frames still arriving.
    assert_eq!(client_frame(&mut socket).await, ClientFrame::Ping);
    for _ in 0..3 {
        tokio::time::sleep(PING / 2).await;
        socket.send(Message::Ping("rfc".into())).await.unwrap();
        tokio::time::sleep(PING / 2).await;
        let what = "sessions".into();
        push(&mut socket, &ServerFrame::Changed { what }).await;
    }
    push(&mut socket, &ServerFrame::Pong).await;
    // Only one Ping was outstanding: the next one follows the Pong and the session survived.
    assert_eq!(client_frame(&mut socket).await, ClientFrame::Ping);
    assert_eq!(relay.sessions(), 1);

    // RFC Pings alone (a live socket writer behind a wedged session) hit the hard cap.
    let pinged = Instant::now();
    while socket.send(Message::Ping("rfc".into())).await.is_ok() {
        assert!(
            pinged.elapsed() < PING * 10,
            "a wedged session must be dropped"
        );
        tokio::time::sleep(PING / 4).await;
    }
    let elapsed = pinged.elapsed();
    assert!(elapsed >= PING * 3, "dropped too early: {elapsed:?}");
    let _next = relay.accept().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_retry_fetch_blocks_neither_keepalive_nor_live_delivery() {
    let mut relay = ScriptedRelay::start().await;
    let link = relay.client.relay_link();
    let mut inbox = link.incoming();
    let mut socket = relay.accept().await;
    let (me, peer) = (device_addr(1), device_addr(2));
    let row = |cursor: u8| MailboxEnvelopeItem {
        cursor: u64::from(cursor),
        envelope: envelope(cursor, &peer, &me),
    };
    let deliver = |item: MailboxEnvelopeItem| ServerFrame::Deliver {
        cursor: item.cursor,
        envelope: item.envelope,
    };

    // A NACK starts a retry pass whose HTTP page hangs on the gate.
    relay.rows.lock().unwrap().push(row(1));
    push(&mut socket, &deliver(row(1))).await;
    link.nack(next(&mut inbox).await.ack).await.unwrap();
    eventually("retry fetch in flight", || {
        relay.page_requests.load(Ordering::SeqCst) == 1
    })
    .await;

    // Meanwhile the socket still answers RFC Pings and completes Ping/Pong rounds.
    socket.send(Message::Ping("probe".into())).await.unwrap();
    let mut answered = false;
    let mut rounds = 0;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !answered || rounds < 2 {
            match socket.recv().await.unwrap().unwrap() {
                Message::Pong(payload) => answered |= payload.as_ref() == b"probe",
                Message::Text(text) => {
                    assert_eq!(
                        serde_json::from_str::<ClientFrame>(text.as_str()).unwrap(),
                        ClientFrame::Ping
                    );
                    push(&mut socket, &ServerFrame::Pong).await;
                    rounds += 1;
                }
                other => panic!("unexpected client message {other:?}"),
            }
        }
    })
    .await
    .expect("keepalive runs during a slow retry fetch");

    // A row that arrives and is NACKed after the page was cut must not be mistaken for expired.
    relay.rows.lock().unwrap().push(row(2));
    push(&mut socket, &deliver(row(2))).await;
    let live = next(&mut inbox).await;
    assert_eq!(live.ack.cursor, 2);
    link.nack(live.ack).await.unwrap();
    assert_eq!(relay.page_requests.load(Ordering::SeqCst), 1);

    relay.page_gate.add_permits(100);
    assert_eq!(next(&mut inbox).await.ack.cursor, 1);
    assert_eq!(next(&mut inbox).await.ack.cursor, 2);
    assert_eq!(relay.sessions(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_an_application_pong_confirms_the_acks_written_before_its_ping() {
    let mut relay = ScriptedRelay::start().await;
    let link = relay.client.relay_link();
    let mut inbox = link.incoming();
    let mut socket = relay.accept().await;
    let (me, peer) = (device_addr(1), device_addr(2));
    for cursor in [1u8, 2] {
        push(
            &mut socket,
            &ServerFrame::Deliver {
                cursor: u64::from(cursor),
                envelope: envelope(cursor, &peer, &me),
            },
        )
        .await;
    }
    let a = next(&mut inbox).await.ack;
    let b = next(&mut inbox).await.ack;

    // Ack A -> Ping -> Ack B. Pings that beat Ack A are answered and do not count.
    link.ack(a).await.unwrap();
    loop {
        match client_frame(&mut socket).await {
            ClientFrame::Ping => push(&mut socket, &ServerFrame::Pong).await,
            frame => {
                assert_eq!(frame, ClientFrame::Ack { cursor: 1 });
                break;
            }
        }
    }
    assert_eq!(client_frame(&mut socket).await, ClientFrame::Ping);
    link.ack(b).await.unwrap();
    assert_eq!(
        client_frame(&mut socket).await,
        ClientFrame::Ack { cursor: 2 }
    );
    // RFC Pong -> application Pong -> disconnect: A is confirmed and only B carries over.
    socket.send(Message::Pong("rfc".into())).await.unwrap();
    push(&mut socket, &ServerFrame::Pong).await;
    close(socket).await;

    let mut socket = relay.accept().await;
    assert_eq!(
        client_frame(&mut socket).await,
        ClientFrame::Ack { cursor: 2 }
    );
    assert_eq!(client_frame(&mut socket).await, ClientFrame::Ping);
    // An RFC Pong alone confirms nothing, so B carries over again.
    socket.send(Message::Pong("rfc".into())).await.unwrap();
    close(socket).await;

    let mut socket = relay.accept().await;
    assert_eq!(
        client_frame(&mut socket).await,
        ClientFrame::Ack { cursor: 2 }
    );
}
