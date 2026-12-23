//! Raw WebSocket relay: challenge -> hello/prove -> ready -> deliver -> resume -> ack, exercised
//! against the protocol state machine in-process and once over a real TCP socket.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;
#[path = "support/ws_client.rs"]
mod ws_client;

use std::sync::Arc;
use std::time::Duration;

use agentchat_protocol::B64;
use agentchat_server_contract::relay::{ClientFrame, ServerFrame};
use app::relay::hub::Hub;
use app::relay::session::{
    self, CLOSE_POLICY, CLOSE_PROTOCOL, Outbound, RELAY_HELLO_DOMAIN, prove_payload,
};
use laravel::testing::prelude::*;
use serde_json::json;
use support::{TestDevice, pair, seal};
use tokio::sync::mpsc;

const NONCE: [u8; 32] = [7; 32];
const ORIGIN: &str = "https://chat.example.test";

struct Session {
    tx: mpsc::Sender<String>,
    rx: mpsc::Receiver<Outbound>,
}

impl Session {
    async fn open() -> Self {
        let hub: Arc<Hub> = laravel::resolve::<Hub>().await.unwrap().into();
        let (in_tx, in_rx) = mpsc::channel(64);
        let (out_tx, out_rx) = mpsc::channel(64);
        laravel::task::spawn(session::run(in_rx, out_tx, hub, NONCE, ORIGIN.to_owned()));
        let mut session = Self {
            tx: in_tx,
            rx: out_rx,
        };
        assert_eq!(
            session.next().await,
            ServerFrame::Challenge {
                nonce: B64(NONCE.to_vec())
            }
        );
        session
    }

    async fn send(&self, frame: &ClientFrame) {
        self.tx
            .send(serde_json::to_string(frame).unwrap())
            .await
            .unwrap();
    }

    async fn outbound(&mut self) -> Outbound {
        tokio::time::timeout(Duration::from_secs(5), self.rx.recv())
            .await
            .expect("the relay answered in time")
            .expect("the session is alive")
    }

    async fn next(&mut self) -> ServerFrame {
        match self.outbound().await {
            Outbound::Frame(frame) => frame,
            Outbound::Close { code, reason } => panic!("closed {code}: {reason}"),
        }
    }

    async fn closed(&mut self) -> u16 {
        match self.outbound().await {
            Outbound::Close { code, .. } => code,
            Outbound::Frame(frame) => panic!("expected close, got {frame:?}"),
        }
    }

    fn quiet(&mut self) -> bool {
        self.rx.try_recv().is_err()
    }
}

fn hello(device: &TestDevice, resume_after: u64) -> ClientFrame {
    ClientFrame::Hello {
        device: device.id.clone(),
        token: device.token.clone(),
        resume_after,
    }
}

fn prove(device: &TestDevice, nonce: &[u8], origin: &str) -> ClientFrame {
    ClientFrame::Prove {
        signature: B64(device
            .keys
            .sign_detached(RELAY_HELLO_DOMAIN, &prove_payload(nonce, origin))
            .to_vec()),
    }
}

async fn connect(device: &TestDevice, resume_after: u64) -> (Session, u64) {
    let mut session = Session::open().await;
    session.send(&hello(device, resume_after)).await;
    session.send(&prove(device, &NONCE, ORIGIN)).await;
    match session.next().await {
        ServerFrame::Ready { head, .. } => (session, head),
        other => panic!("expected ready, got {other:?}"),
    }
}

#[laravel::test]
async fn challenge_prove_deliver_resume_and_ack(app: Application) {
    let p = pair(&app).await;

    // Bob sends while Alice is offline: stored in the mailbox (source of truth), not live.
    let (offline_id, offline) = seal(&p.bob, &p.alice, &p.grant, b"offline", 3_600, 70);
    let (mut bob, _) = connect(&p.bob, 0).await;
    bob.send(&ClientFrame::Send {
        envelope: offline.clone(),
    })
    .await;
    assert_eq!(
        bob.next().await,
        ServerFrame::Accepted {
            id: offline_id,
            live: false
        }
    );

    // Alice connects: Ready reports the head, then the backlog is replayed.
    let (mut alice, head) = connect(&p.alice, 0).await;
    let ServerFrame::Deliver {
        cursor: first,
        envelope,
    } = alice.next().await
    else {
        panic!("expected the offline envelope");
    };
    assert_eq!(first, head);
    assert_eq!(envelope, offline);

    // Live delivery while both are connected.
    let (live_id, live) = seal(&p.bob, &p.alice, &p.grant, b"live", 3_600, 71);
    bob.send(&ClientFrame::Send {
        envelope: live.clone(),
    })
    .await;
    assert_eq!(
        bob.next().await,
        ServerFrame::Accepted {
            id: live_id,
            live: true
        }
    );
    let ServerFrame::Deliver {
        cursor: second,
        envelope,
    } = alice.next().await
    else {
        panic!("expected live delivery");
    };
    assert!(second > first);
    assert_eq!(envelope, live);

    // Resume: a reconnect after `first` only replays what came later.
    drop(alice);
    let (mut alice, _) = connect(&p.alice, first).await;
    let ServerFrame::Deliver { cursor, .. } = alice.next().await else {
        panic!("expected the resumed envelope");
    };
    assert_eq!(cursor, second);

    // ACK hard-deletes ONLY the acknowledged cursor; `first` remains until explicitly ACKed.
    alice.send(&ClientFrame::Ack { cursor: second }).await;
    alice.send(&ClientFrame::Ping).await;
    assert_eq!(alice.next().await, ServerFrame::Pong);
    app.assert_database_count("mailbox", 1).await;
    alice.send(&ClientFrame::Ack { cursor: first }).await;
    alice.send(&ClientFrame::Ping).await;
    assert_eq!(alice.next().await, ServerFrame::Pong);
    app.assert_database_empty("mailbox").await;

    // Presence over the socket.
    alice
        .send(&ClientFrame::Presence {
            transport_key: Some(B64(vec![3; 32])),
            direct_candidates: vec!["10.0.0.2:7000".into()],
        })
        .await;
    alice.send(&ClientFrame::Ping).await;
    assert_eq!(alice.next().await, ServerFrame::Pong);
    app.assert_database_has(
        "devices",
        json!({ "id": p.alice.device_pk, "direct_candidates_json": "[\"10.0.0.2:7000\"]" }),
    )
    .await;
    assert!(alice.quiet());
    assert_eq!(
        bob.next().await,
        ServerFrame::Changed {
            what: "presence".into()
        }
    );

    // A rejected send is answered with a coarse reason code, and the session stays up.
    let (fake_id, mut forged) = seal(&p.bob, &p.alice, &p.grant, b"x", 3_600, 72);
    forged.ct.0[0] ^= 1;
    bob.send(&ClientFrame::Send { envelope: forged }).await;
    assert_eq!(
        bob.next().await,
        ServerFrame::Rejected {
            id: fake_id,
            code: agentchat_protocol::ReasonCode::NotAuthorized
        }
    );
}

#[laravel::test]
async fn the_handshake_needs_both_the_token_and_the_device_key(app: Application) {
    let p = pair(&app).await;

    // Right token, wrong key (Bob signs for Alice's device).
    let mut s = Session::open().await;
    s.send(&hello(&p.alice, 0)).await;
    s.send(&prove(&p.bob, &NONCE, ORIGIN)).await;
    assert_eq!(s.closed().await, CLOSE_POLICY);

    // Right key, wrong token.
    let mut s = Session::open().await;
    s.send(&ClientFrame::Hello {
        device: p.alice.id.clone(),
        token: "acdt_stolen".into(),
        resume_after: 0,
    })
    .await;
    s.send(&prove(&p.alice, &NONCE, ORIGIN)).await;
    assert_eq!(s.closed().await, CLOSE_POLICY);

    // Bob's token claiming Alice's device id.
    let mut s = Session::open().await;
    s.send(&ClientFrame::Hello {
        device: p.alice.id.clone(),
        token: p.bob.token.clone(),
        resume_after: 0,
    })
    .await;
    s.send(&prove(&p.bob, &NONCE, ORIGIN)).await;
    assert_eq!(s.closed().await, CLOSE_POLICY);

    // A signature over a different nonce (replay) fails.
    let mut s = Session::open().await;
    s.send(&hello(&p.alice, 0)).await;
    s.send(&prove(&p.alice, &[8; 32], ORIGIN)).await;
    assert_eq!(s.closed().await, CLOSE_POLICY);

    // A signature over a different origin fails.
    let mut s = Session::open().await;
    s.send(&hello(&p.alice, 0)).await;
    s.send(&prove(&p.alice, &NONCE, "https://other.example.test"))
        .await;
    assert_eq!(s.closed().await, CLOSE_POLICY);

    // Protocol violations close with 1002.
    let mut s = Session::open().await;
    s.send(&ClientFrame::Ping).await;
    assert_eq!(s.closed().await, CLOSE_PROTOCOL);
    let mut s = Session::open().await;
    s.tx.send("{not json".into()).await.unwrap();
    assert_eq!(s.closed().await, CLOSE_PROTOCOL);
    let (mut s, _) = connect(&p.alice, 0).await;
    s.send(&hello(&p.alice, 0)).await;
    assert_eq!(s.closed().await, CLOSE_PROTOCOL);
}

#[laravel::test]
async fn revoking_a_device_closes_its_live_socket(app: Application) {
    let p = pair(&app).await;
    let (mut alice, _) = connect(&p.alice, 0).await;
    let alice_user = app::store::users::find(p.alice.user_pk)
        .await
        .unwrap()
        .unwrap();
    app.post(format!("/devices/{}/revoke", p.alice.id))
        .acting_as(&alice_user)
        .await
        .assert_redirect();
    assert_eq!(alice.closed().await, CLOSE_POLICY);
}

#[laravel::test]
async fn grant_changes_are_pushed_as_changed_frames(app: Application) {
    let p = pair(&app).await;
    let (mut bob, _) = connect(&p.bob, 0).await;
    app.delete(format!("/api/v1/shares/{}", p.share.id))
        .token(&p.alice.token)
        .await
        .assert_no_content();
    assert_eq!(
        bob.next().await,
        ServerFrame::Changed {
            what: "grants".into()
        }
    );
}

#[laravel::test]
async fn the_relay_works_over_a_real_websocket(app: Application) {
    let p = pair(&app).await;
    let (envelope_id, sealed) = seal(&p.bob, &p.alice, &p.grant, b"over tcp", 3_600, 80);
    support::post_envelope(&app, &p.bob, &sealed).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = app.into_router();
    laravel::task::spawn(async move {
        let _ = laravel::axum::serve(listener, router.into_make_service()).await;
    });

    let mut socket = ws_client::WsClient::connect(addr, "/relay/v1/ws").await;
    let challenge = socket.recv_json().await;
    assert_eq!(challenge["type"], "challenge");
    let nonce = B64::decode(challenge["nonce"].as_str().unwrap()).unwrap();
    socket
        .send_text(&serde_json::to_string(&hello(&p.alice, 0)).unwrap())
        .await;
    let origin = "http://chat.test";
    socket
        .send_text(&serde_json::to_string(&prove(&p.alice, nonce.as_bytes(), origin)).unwrap())
        .await;
    assert_eq!(socket.recv_json().await["type"], "ready");
    let deliver = socket.recv_json().await;
    assert_eq!(deliver["type"], "deliver");
    let delivered: agentchat_protocol::SealedEnvelope =
        serde_json::from_value(deliver["envelope"].clone()).unwrap();
    assert_eq!(delivered, sealed);
    let header = agentchat_crypto::verify_envelope(&delivered, &p.bob.public_keys()).unwrap();
    assert_eq!(header.id, envelope_id);

    socket
        .send_text(
            &serde_json::to_string(&ClientFrame::Ack {
                cursor: deliver["cursor"].as_u64().unwrap(),
            })
            .unwrap(),
        )
        .await;
    socket.send_text(r#"{"type":"ping"}"#).await;
    assert_eq!(socket.recv_json().await["type"], "pong");
    assert_eq!(
        app::store::mailbox::head(p.alice.device_pk).await.unwrap(),
        0
    );
}

#[laravel::test]
async fn ws_upgrade_is_rate_limited_per_ip_and_caps_concurrent_preauth_sessions(app: Application) {
    use app::domain::limits::{WS_MAX_PREAUTH_SESSIONS, WS_UPGRADES_PER_MINUTE_PER_IP};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // 1. Per-IP upgrade rate limit (60/min/IP).
    for _ in 0..WS_UPGRADES_PER_MINUTE_PER_IP {
        app.get("/relay/v1/ws")
            .with_ip([203, 0, 113, 40])
            .await
            .assert_status(426);
    }
    app.get("/relay/v1/ws")
        .with_ip([203, 0, 113, 40])
        .await
        .assert_too_many_requests();
    // Another IP is unaffected.
    app.get("/relay/v1/ws")
        .with_ip([203, 0, 113, 41])
        .await
        .assert_status(426);

    // 2. Concurrent pre-auth session cap: fill all permits on the Hub and verify upgrade returns 503.
    let hub: Arc<Hub> = laravel::resolve::<Hub>().await.unwrap().into();
    let mut permits = Vec::with_capacity(WS_MAX_PREAUTH_SESSIONS);
    for _ in 0..WS_MAX_PREAUTH_SESSIONS {
        permits.push(hub.try_acquire_preauth().expect("preauth permit available"));
    }
    assert!(hub.try_acquire_preauth().is_none());

    let p = pair(&app).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = app.into_router();
    laravel::task::spawn(async move {
        let _ = laravel::axum::serve(listener, router.into_make_service()).await;
    });

    // While all pre-auth slots are held, a new WebSocket upgrade is rejected with 503.
    let mut rejected = tokio::net::TcpStream::connect(addr).await.unwrap();
    rejected
        .write_all(
            b"GET /relay/v1/ws HTTP/1.1\r\nHost: chat.test\r\nUpgrade: websocket\r\n\
              Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    let n = rejected.read(&mut buf).await.unwrap();
    let head = String::from_utf8_lossy(&buf[..n]);
    assert!(
        head.starts_with("HTTP/1.1 503"),
        "expected 503 when pre-auth cap is full, got: {head}"
    );

    // Releasing one permit lets a real WS handshake succeed and release its permit after auth.
    permits.pop();
    let mut socket = ws_client::WsClient::connect(addr, "/relay/v1/ws").await;
    let challenge = socket.recv_json().await;
    let nonce = B64::decode(challenge["nonce"].as_str().unwrap()).unwrap();
    socket
        .send_text(&serde_json::to_string(&hello(&p.alice, 0)).unwrap())
        .await;
    socket
        .send_text(
            &serde_json::to_string(&prove(&p.alice, nonce.as_bytes(), "http://chat.test")).unwrap(),
        )
        .await;
    assert_eq!(socket.recv_json().await["type"], "ready");

    // Once authenticated, the pre-auth permit has been released back to the Hub.
    let mut freed = None;
    for _ in 0..50 {
        if let Some(permit) = hub.try_acquire_preauth() {
            freed = Some(permit);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        freed.is_some(),
        "authenticated WS session must release its pre-auth permit"
    );
}

#[laravel::test]
async fn ws_pump_does_not_deadlock_under_bidirectional_burst_over_64_frames(app: Application) {
    let p = pair(&app).await;
    // Queue 120 offline mailbox envelopes (> 64-slot channel capacity) for Alice.
    for i in 0..120u8 {
        let (_, sealed) = seal(&p.bob, &p.alice, &p.grant, b"burst", 60, 20 + i);
        let outcome = support::post_envelope(&app, &p.bob, &sealed).await;
        assert_eq!(outcome["outcome"], "accepted");
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = app.into_router();
    laravel::task::spawn(async move {
        let _ = laravel::axum::serve(listener, router.into_make_service()).await;
    });

    let mut socket = ws_client::WsClient::connect(addr, "/relay/v1/ws").await;
    let challenge = socket.recv_json().await;
    let nonce = B64::decode(challenge["nonce"].as_str().unwrap()).unwrap();
    socket
        .send_text(&serde_json::to_string(&hello(&p.alice, 0)).unwrap())
        .await;
    socket
        .send_text(
            &serde_json::to_string(&prove(&p.alice, nonce.as_bytes(), "http://chat.test")).unwrap(),
        )
        .await;
    assert_eq!(socket.recv_json().await["type"], "ready");

    // Pipeline 120 Ping frames immediately BEFORE draining the 120 Deliver frames so both
    // `in_tx` (64) and `out_tx` (64) saturate simultaneously.
    for _ in 0..120 {
        socket.send_text(r#"{"type":"ping"}"#).await;
    }

    let mut delivered = 0usize;
    let mut pongs = 0usize;
    let drain = tokio::time::timeout(Duration::from_secs(5), async {
        while delivered < 120 || pongs < 120 {
            let msg = socket.recv_json().await;
            match msg["type"].as_str() {
                Some("deliver") => delivered += 1,
                Some("pong") => pongs += 1,
                other => panic!("unexpected frame during burst: {other:?}"),
            }
        }
    })
    .await;
    assert!(
        drain.is_ok(),
        "bidirectional burst timed out (deadlock): delivered={delivered}, pongs={pongs}"
    );
    assert_eq!(delivered, 120);
    assert_eq!(pongs, 120);
}

#[laravel::test]
async fn live_ws_reconciles_missed_hub_wakeup_and_missed_revocation(app: Application) {
    let p = pair(&app).await;
    let hub: Arc<Hub> = laravel::resolve::<Hub>().await.unwrap().into();
    let (in_tx, in_rx) = mpsc::channel(64);
    let (out_tx, out_rx) = mpsc::channel(64);
    let nonce = [0x44u8; 32];
    let origin = "https://chat.test";
    laravel::task::spawn(session::run_with_reconcile_interval(
        in_rx,
        out_tx,
        hub,
        nonce,
        origin.to_owned(),
        Duration::from_millis(50),
    ));

    let mut sess = Session {
        tx: in_tx,
        rx: out_rx,
    };
    let _challenge = sess.next().await;
    sess.send(&hello(&p.alice, 0)).await;
    sess.send(&prove(&p.alice, &nonce, origin)).await;
    assert!(matches!(sess.next().await, ServerFrame::Ready { .. }));

    // 1. Insert a mailbox row directly WITHOUT notifying the hub (simulates missed Redis/hub event, SV-05).
    let grant_row = app::store::shares::find_grant_by_public_id(p.grant.as_str())
        .await
        .unwrap()
        .unwrap();
    let (env_id, sealed) = seal(&p.bob, &p.alice, &p.grant, b"missed-wake", 3_600, 99);
    let sealed_json = serde_json::to_string(&sealed).unwrap();
    let expires_at = i64::try_from(support::now_ms()).unwrap() + 3_600_000;
    app::store::mailbox::insert(app::store::mailbox::NewItem {
        envelope_id: env_id.as_str(),
        to_device_id: p.alice.device_pk,
        from_device_id: p.bob.device_pk,
        grant_id: grant_row.id,
        sealed_json: &sealed_json,
        size_bytes: i64::try_from(sealed_json.len()).unwrap(),
        expires_at,
    })
    .await
    .unwrap();

    // Reconcile tick delivers the envelope without reconnect or another send!
    let delivered = sess.next().await;
    assert!(
        matches!(delivered, ServerFrame::Deliver { .. }),
        "expected Deliver from reconcile tick, got {delivered:?}"
    );

    // 2. Revoke the device directly in DB WITHOUT sending Signal::Revoked (simulates missed revocation, SV-06).
    assert!(
        app::store::devices::revoke(p.alice.device_pk, p.alice.user_pk)
            .await
            .unwrap()
    );
    assert_eq!(sess.closed().await, CLOSE_POLICY);
}

#[laravel::test]
async fn ws_pump_sends_rfc6455_protocol_ping_frames(_app: Application) {
    use laravel::axum::extract::ws::WebSocketUpgrade;
    use laravel::axum::routing::get;
    use tokio::sync::mpsc;

    let router = laravel::axum::Router::new().route(
        "/ping-test",
        get(|ws: WebSocketUpgrade| async move {
            ws.on_upgrade(|socket| async move {
                let (in_tx, _in_rx) = mpsc::channel::<String>(8);
                let (_out_tx, out_rx) = mpsc::channel::<Outbound>(8);
                app::relay::ws::pump_with_ping_interval(
                    socket,
                    in_tx,
                    out_rx,
                    std::time::Duration::from_millis(40),
                )
                .await;
            })
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = laravel::axum::serve(listener, router).await;
    });

    let mut client = ws_client::WsClient::connect(addr, "/ping-test").await;
    let (opcode, _payload) =
        tokio::time::timeout(std::time::Duration::from_secs(2), client.recv_raw())
            .await
            .expect("server must send RFC 6455 Ping within timeout");
    assert_eq!(opcode, 0x9, "expected RFC 6455 Ping frame (opcode 0x9)");
    server.abort();
}

#[laravel::test]
async fn ready_state_rev_and_presence_push_and_45s_touch_preserve_90s_windows(app: Application) {
    let p = pair(&app).await;

    // 1. ServerFrame::Ready advertises state_rev; unchanged reconnect sees identical state_rev.
    let mut s1 = Session::open().await;
    s1.send(&hello(&p.alice, 0)).await;
    s1.send(&prove(&p.alice, &NONCE, ORIGIN)).await;
    let rev1 = match s1.next().await {
        ServerFrame::Ready { state_rev, .. } => state_rev.expect("state_rev present"),
        other => panic!("expected Ready, got {other:?}"),
    };
    drop(s1);

    let mut s2 = Session::open().await;
    s2.send(&hello(&p.alice, 0)).await;
    s2.send(&prove(&p.alice, &NONCE, ORIGIN)).await;
    let rev2 = match s2.next().await {
        ServerFrame::Ready { state_rev, .. } => state_rev.expect("state_rev present"),
        other => panic!("expected Ready, got {other:?}"),
    };
    assert_eq!(rev1, rev2, "state_rev must remain stable without mutations");
    drop(s2);

    // Tightening session mode mutates state_rev immediately.
    app.put(format!("/api/v1/sessions/{}/mode", p.share.session))
        .token(&p.alice.token)
        .json(serde_json::json!({ "mode": "ask_me_first" }))
        .await
        .assert_no_content();
    let mut s3 = Session::open().await;
    s3.send(&hello(&p.alice, 0)).await;
    s3.send(&prove(&p.alice, &NONCE, ORIGIN)).await;
    let rev3 = match s3.next().await {
        ServerFrame::Ready { state_rev, .. } => state_rev.expect("state_rev present"),
        other => panic!("expected Ready, got {other:?}"),
    };
    assert_ne!(rev2, rev3, "session mode change must advance state_rev");

    // 2. ClientFrame::Presence pushes Changed("presence") to direct-grant peer ONLY when changed.
    let (mut bob, _) = connect(&p.bob, 0).await;
    let tk = agentchat_protocol::B64(vec![0x22; 32]);
    let cands = vec!["10.0.0.10:4444".to_string()];
    s3.send(&ClientFrame::Presence {
        transport_key: Some(tk.clone()),
        direct_candidates: cands.clone(),
    })
    .await;
    assert_eq!(
        bob.next().await,
        ServerFrame::Changed {
            what: "presence".into()
        }
    );
    // Re-sending identical presence must NOT emit another Changed("presence") storm.
    s3.send(&ClientFrame::Presence {
        transport_key: Some(tk.clone()),
        direct_candidates: cands.clone(),
    })
    .await;
    let dup = tokio::time::timeout(std::time::Duration::from_millis(80), bob.rx.recv()).await;
    assert!(dup.is_err(), "unchanged presence must not re-push Changed");

    // 3. devices::touch() 45s throttle refreshes fresh presence_at in-place across >90s
    // while keeping is_online() & has_fresh_presence() true, and NEVER resurrects NULL presence.
    let before = app::store::devices::find(p.alice.device_pk)
        .await
        .unwrap()
        .unwrap();
    let t0 = before.presence_at.expect("presence_at set");
    // At +30s (< 45s throttle), touch() is a no-op.
    app.travel(30.seconds());
    app::store::devices::touch(p.alice.device_pk).await.unwrap();
    let at_30 = app::store::devices::find(p.alice.device_pk)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(at_30.last_seen_at, before.last_seen_at);
    assert_eq!(at_30.presence_at, Some(t0));

    // At +50s (>= 45s throttle, < 90s window), touch() updates both last_seen_at and presence_at.
    app.travel(20.seconds());
    app::store::devices::touch(p.alice.device_pk).await.unwrap();
    let at_50 = app::store::devices::find(p.alice.device_pk)
        .await
        .unwrap()
        .unwrap();
    let now_50 = app::domain::now_ms();
    assert!(at_50.last_seen_at > before.last_seen_at);
    assert_eq!(at_50.presence_at, Some(at_50.last_seen_at));
    assert!(at_50.is_online(now_50));
    assert!(at_50.has_fresh_presence(now_50));

    // At +100s total (50s after the +50s touch -> past original 90s window!), touch() refreshes again
    // so both is_online() and has_fresh_presence() stay true indefinitely while connected!
    app.travel(50.seconds());
    app::store::devices::touch(p.alice.device_pk).await.unwrap();
    let at_100 = app::store::devices::find(p.alice.device_pk)
        .await
        .unwrap()
        .unwrap();
    let now_100 = app::domain::now_ms();
    assert!(at_100.is_online(now_100));
    assert!(at_100.has_fresh_presence(now_100));

    // Explicit withdrawal sets presence_at = NULL; subsequent touch() must leave it NULL!
    app::store::devices::update_presence(p.alice.device_pk, None, &[])
        .await
        .unwrap();
    app.travel(50.seconds());
    app::store::devices::touch(p.alice.device_pk).await.unwrap();
    let withdrawn = app::store::devices::find(p.alice.device_pk)
        .await
        .unwrap()
        .unwrap();
    assert!(withdrawn.presence_at.is_none());
    assert!(!withdrawn.has_fresh_presence(app::domain::now_ms()));
}

#[laravel::test]
async fn ping_pongs_promptly_and_throttles_touch_to_30s_within_the_90s_window(app: Application) {
    async fn last_seen(device: i64) -> i64 {
        app::store::devices::find(device)
            .await
            .unwrap()
            .unwrap()
            .last_seen_at
    }
    /// Two rounds: the serial session loop finishes the first Ping's touch before the second Pong.
    async fn ping(session: &mut Session) {
        for _ in 0..2 {
            session.send(&ClientFrame::Ping).await;
            assert_eq!(session.next().await, ServerFrame::Pong);
        }
    }

    let p = pair(&app).await;
    let device = p.alice.device_pk;
    let (mut alice, _) = connect(&p.alice, 0).await;

    // Backdate the row so the store's own 45 s throttle never hides a session-level touch.
    let backdated = app::domain::now_ms() - 60_000;
    laravel::db::query!("UPDATE devices SET last_seen_at = {backdated} WHERE id = {device}")
        .update()
        .await
        .unwrap();
    app.travel(20.seconds());
    ping(&mut alice).await;
    assert_eq!(last_seen(device).await, backdated, "touched before 30 s");

    app.travel(11.seconds());
    ping(&mut alice).await;
    let touched = last_seen(device).await;
    assert!(touched > backdated, "touched once 30 s have passed");

    // Pings 50 s apart keep the device online past the original 90 s window.
    for _ in 0..2 {
        app.travel(50.seconds());
        ping(&mut alice).await;
        let row = app::store::devices::find(device).await.unwrap().unwrap();
        assert!(row.is_online(app::domain::now_ms()));
    }
    assert!(last_seen(device).await >= touched + 100_000);
}

/// Runs one authenticated session for `device` behind `pump_with_timeouts` on a real socket.
async fn pumped_session(device: &TestDevice, read_idle_timeout: Duration) -> ws_client::WsClient {
    use laravel::axum::extract::ws::WebSocketUpgrade;

    let hub: Arc<Hub> = laravel::resolve::<Hub>().await.unwrap().into();
    let (in_tx, in_rx) = mpsc::channel::<String>(64);
    let (out_tx, out_rx) = mpsc::channel::<Outbound>(64);
    laravel::task::spawn(session::run(in_rx, out_tx, hub, NONCE, ORIGIN.to_owned()));
    let channels = Arc::new(std::sync::Mutex::new(Some((in_tx, out_rx))));
    let router = laravel::axum::Router::new().route(
        "/pump",
        laravel::axum::routing::get(move |ws: WebSocketUpgrade| async move {
            let (in_tx, out_rx) = channels.lock().unwrap().take().unwrap();
            ws.on_upgrade(move |socket| {
                app::relay::ws::pump_with_timeouts(
                    socket,
                    in_tx,
                    out_rx,
                    Duration::from_millis(50),
                    read_idle_timeout,
                )
            })
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = laravel::axum::serve(listener, router).await;
    });

    let mut socket = ws_client::WsClient::connect(addr, "/pump").await;
    assert_eq!(socket.recv_json().await["type"], "challenge");
    for frame in [hello(device, 0), prove(device, &NONCE, ORIGIN)] {
        socket
            .send_text(&serde_json::to_string(&frame).unwrap())
            .await;
    }
    assert_eq!(socket.recv_json().await["type"], "ready");
    socket
}

#[laravel::test]
async fn read_idle_timeout_drops_a_silent_client_but_keeps_a_pinging_one(app: Application) {
    let p = pair(&app).await;
    let hub: Arc<Hub> = laravel::resolve::<Hub>().await.unwrap().into();
    let idle = Duration::from_millis(500);

    // `WsClient` never answers RFC Pings, so it stands in for a half-open connection.
    let mut silent = pumped_session(&p.alice, idle).await;
    assert!(hub.is_connected(p.alice.device_pk));
    let closed = tokio::time::timeout(Duration::from_secs(5), silent.recv())
        .await
        .expect("an idle socket is closed");
    assert_eq!(closed, ws_client::Frame::Close(session::CLOSE_NORMAL));
    let mut connected = true;
    for _ in 0..100 {
        connected = hub.is_connected(p.alice.device_pk);
        if !connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!connected, "the dead socket must leave the hub");

    // A client that Pings outlives several idle windows.
    let mut pinging = pumped_session(&p.bob, idle).await;
    for _ in 0..15 {
        tokio::time::sleep(idle / 5).await;
        pinging.send_text(r#"{"type":"ping"}"#).await;
        assert_eq!(pinging.recv_json().await["type"], "pong");
    }
    assert!(hub.is_connected(p.bob.device_pk));
}
