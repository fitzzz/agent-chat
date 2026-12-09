//! Two in-process iroh 1.6 endpoints exchanging `SealedEnvelope`s on loopback with
//! `RelayMode::Disabled`, plus allowlist enforcement before any payload byte is read.

#![cfg(test)]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use agentchat_ports::{Disposition, Link, LinkError, LinkKind, Reachability};
use agentchat_protocol::{
    B64, CipherSuite, DeviceAddr, DeviceId, EnvelopeHeader, EnvelopeId, GrantId, KemKeyId,
    ParticipantId, SealedEnvelope, Timestamp,
};
use agentchat_transport_iroh::{IrohLink, IrohLinkConfig, PeerAllowlist};
use futures_util::StreamExt as _;

const NOW: u64 = 1_765_000_000_000;

fn addr(seed: u8) -> DeviceAddr {
    DeviceAddr {
        participant: ParticipantId::from_timestamp_and_random(NOW, [seed; 10]),
        device: DeviceId::from_timestamp_and_random(NOW, [seed.wrapping_add(50); 10]),
    }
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
        ct: B64(vec![seed; 200]),
        sig: B64(vec![seed; 64]),
    }
}

fn cfg() -> IrohLinkConfig {
    IrohLinkConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        ack_timeout: Duration::from_secs(5),
        read_timeout: Duration::from_secs(2),
        ..IrohLinkConfig::default()
    }
}

async fn bind(seed: u8, allowlist: PeerAllowlist) -> IrohLink {
    IrohLink::bind_with([seed; 32], allowlist, cfg())
        .await
        .unwrap()
}

fn loopback_candidate(link: &IrohLink) -> String {
    let sock = link
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .unwrap();
    SocketAddr::from((Ipv4Addr::LOCALHOST, sock.port())).to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_endpoints_exchange_sealed_envelope_with_durable_ack() {
    let (alice_addr, bob_addr) = (addr(1), addr(2));
    let alice_allow = PeerAllowlist::new();
    let bob_allow = PeerAllowlist::new();
    let alice = bind(11, alice_allow.clone()).await;
    let bob = bind(22, bob_allow.clone()).await;
    alice_allow.allow(bob.transport_public_key());
    bob_allow.allow(alice.transport_public_key());

    assert_eq!(alice.kind(), LinkKind::Direct);
    assert_eq!(alice.reachability(&bob_addr).await, Reachability::Offline);
    alice
        .update_peer_candidates(
            &bob_addr,
            Some(&bob.transport_public_key()),
            &[loopback_candidate(&bob)],
        )
        .await
        .unwrap();
    bob.update_peer_candidates(
        &alice_addr,
        Some(&alice.transport_public_key()),
        &[loopback_candidate(&alice)],
    )
    .await
    .unwrap();
    assert_eq!(alice.reachability(&bob_addr).await, Reachability::Online);

    let mut bob_in = bob.incoming();
    for seed in [31u8, 32] {
        let env = envelope(seed, &alice_addr, &bob_addr);
        let (sent, received) = tokio::join!(alice.send(&bob_addr, &env), async {
            let item = tokio::time::timeout(Duration::from_secs(10), bob_in.next())
                .await
                .unwrap()
                .unwrap();
            // The daemon commits `inbox_accept` and only then ACKs.
            bob.ack(item.ack.clone()).await.unwrap();
            item
        });
        assert_eq!(sent.unwrap(), Disposition::DeliveredLive);
        assert_eq!(received.envelope, env);
        assert_eq!(received.received_via, LinkKind::Direct);
        assert_eq!(received.ack.link, LinkKind::Direct);
        let hdr: EnvelopeHeader = serde_json::from_slice(env.hdr.as_bytes()).unwrap();
        assert_eq!(received.ack.envelope_id, hdr.id);
    }

    // Reverse direction over the same allowlisted pair.
    let mut alice_in = alice.incoming();
    let env = envelope(33, &bob_addr, &alice_addr);
    let (sent, received) = tokio::join!(bob.send(&alice_addr, &env), async {
        let item = alice_in.next().await.unwrap();
        alice.ack(item.ack.clone()).await.unwrap();
        item
    });
    assert_eq!(sent.unwrap(), Disposition::DeliveredLive);
    assert_eq!(received.envelope, env);
    alice.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unallowlisted_peer_is_rejected_before_any_payload_is_read() {
    let (mallory_addr, bob_addr) = (addr(3), addr(4));
    let mallory_allow = PeerAllowlist::new();
    let bob_allow = PeerAllowlist::new(); // Bob never allowlists Mallory.
    let mallory = bind(33, mallory_allow.clone()).await;
    let bob = bind(44, bob_allow).await;
    mallory_allow.allow(bob.transport_public_key());
    mallory
        .update_peer_candidates(
            &bob_addr,
            Some(&bob.transport_public_key()),
            &[loopback_candidate(&bob)],
        )
        .await
        .unwrap();

    let mut bob_in = bob.incoming();
    let env = envelope(41, &mallory_addr, &bob_addr);
    let result = tokio::time::timeout(Duration::from_secs(10), mallory.send(&bob_addr, &env))
        .await
        .expect("rejection must be prompt");
    assert!(
        matches!(result, Err(LinkError::Unreachable(_) | LinkError::Io(_))),
        "{result:?}"
    );
    // Nothing was surfaced to Bob's daemon.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), bob_in.next())
            .await
            .is_err()
    );
    mallory.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sender_refuses_unallowlisted_or_unknown_destinations_and_revocation_is_immediate() {
    let (alice_addr, bob_addr) = (addr(5), addr(6));
    let alice_allow = PeerAllowlist::new();
    let bob_allow = PeerAllowlist::new();
    let alice = bind(55, alice_allow.clone()).await;
    let bob = bind(66, bob_allow.clone()).await;
    bob_allow.allow(alice.transport_public_key());

    let env = envelope(51, &alice_addr, &bob_addr);
    // Unknown destination: no candidates published yet.
    assert!(matches!(
        alice.send(&bob_addr, &env).await,
        Err(LinkError::Unreachable(_))
    ));
    alice
        .update_peer_candidates(
            &bob_addr,
            Some(&bob.transport_public_key()),
            &[loopback_candidate(&bob)],
        )
        .await
        .unwrap();
    // Known but not allowlisted by the sender either.
    assert!(matches!(
        alice.send(&bob_addr, &env).await,
        Err(LinkError::Unreachable(_))
    ));
    assert_eq!(alice.reachability(&bob_addr).await, Reachability::Offline);

    alice_allow.allow(bob.transport_public_key());
    let mut bob_in = bob.incoming();
    let (sent, _) = tokio::join!(alice.send(&bob_addr, &env), async {
        let item = bob_in.next().await.unwrap();
        bob.ack(item.ack).await.unwrap();
    });
    assert_eq!(sent.unwrap(), Disposition::DeliveredLive);

    // Bob revokes Alice: the pooled connection is refused on the very next stream.
    assert!(bob_allow.revoke(&alice.transport_public_key()));
    let again = envelope(52, &alice_addr, &bob_addr);
    let result = tokio::time::timeout(Duration::from_secs(10), alice.send(&bob_addr, &again))
        .await
        .expect("revocation must be prompt");
    assert!(result.is_err(), "{result:?}");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), bob_in.next())
            .await
            .is_err()
    );

    // Clearing the transport key removes the route.
    alice
        .update_peer_candidates(&bob_addr, None, &[])
        .await
        .unwrap();
    assert_eq!(alice.reachability(&bob_addr).await, Reachability::Offline);
    alice.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_durable_ack_fails_the_send_so_the_router_can_retry() {
    let (alice_addr, bob_addr) = (addr(7), addr(8));
    let alice_allow = PeerAllowlist::new();
    let bob_allow = PeerAllowlist::new();
    let alice = bind(77, alice_allow.clone()).await;
    let bob = IrohLink::bind_with(
        [88; 32],
        bob_allow.clone(),
        IrohLinkConfig {
            ack_timeout: Duration::from_millis(50),
            ..cfg()
        },
    )
    .await
    .unwrap();
    alice_allow.allow(bob.transport_public_key());
    bob_allow.allow(alice.transport_public_key());
    alice
        .update_peer_candidates(
            &bob_addr,
            Some(&bob.transport_public_key()),
            &[loopback_candidate(&bob)],
        )
        .await
        .unwrap();
    let mut bob_in = bob.incoming();
    let env = envelope(71, &alice_addr, &bob_addr);
    let (sent, item) = tokio::join!(alice.send(&bob_addr, &env), bob_in.next());
    assert!(item.is_some());
    assert!(sent.is_err(), "send must fail without a durable ACK");
    alice.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claimed_sender_transport_key_mismatch_is_rejected() {
    let (alice_addr, bob_addr, carol_addr) = (addr(9), addr(10), addr(11));
    let alice_allow = PeerAllowlist::new();
    let bob_allow = PeerAllowlist::new();
    let alice = bind(91, alice_allow.clone()).await;
    let bob = bind(92, bob_allow.clone()).await;
    let carol = bind(93, PeerAllowlist::new()).await;
    alice_allow.allow(bob.transport_public_key());
    bob_allow.allow(alice.transport_public_key());
    bob_allow.allow(carol.transport_public_key());

    alice
        .update_peer_candidates(
            &bob_addr,
            Some(&bob.transport_public_key()),
            &[loopback_candidate(&bob)],
        )
        .await
        .unwrap();
    // Bob knows Carol's directory transport key.
    bob.update_peer_candidates(
        &carol_addr,
        Some(&carol.transport_public_key()),
        &[loopback_candidate(&carol)],
    )
    .await
    .unwrap();

    let mut bob_in = bob.incoming();
    // Allowlisted Alice tries to spoof `header.from = carol_addr`.
    let spoofed = envelope(94, &carol_addr, &bob_addr);
    let result = tokio::time::timeout(Duration::from_secs(5), alice.send(&bob_addr, &spoofed))
        .await
        .expect("mismatch must fail promptly");
    assert!(result.is_err(), "{result:?}");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), bob_in.next())
            .await
            .is_err()
    );

    // Dropping Bob without calling `close()` must tear down active connections so subsequent
    // sends from Alice fail cleanly rather than hanging.
    let legit = envelope(95, &alice_addr, &bob_addr);
    let (sent, _) = tokio::join!(alice.send(&bob_addr, &legit), async {
        let item = bob_in.next().await.unwrap();
        bob.ack(item.ack).await.unwrap();
    });
    assert_eq!(sent.unwrap(), Disposition::DeliveredLive);
    drop(bob);
    drop(bob_in);
    let after_drop = tokio::time::timeout(
        Duration::from_secs(5),
        alice.send(&bob_addr, &envelope(96, &alice_addr, &bob_addr)),
    )
    .await
    .expect("send after drop must fail promptly");
    assert!(after_drop.is_err(), "{after_drop:?}");

    alice.close().await;
    carol.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_trait_allow_peer_revoke_peer_local_presence_and_nack() {
    let (alice_addr, bob_addr) = (addr(21), addr(22));
    let alice = bind(121, PeerAllowlist::new()).await;
    let bob = bind(122, PeerAllowlist::new()).await;

    let (alice_pk, _alice_cands) = alice.local_presence().expect("local presence");
    let (bob_pk, _bob_cands) = bob.local_presence().expect("local presence");
    assert_eq!(alice_pk.as_slice(), alice.transport_public_key().as_slice());
    assert_eq!(bob_pk.as_slice(), bob.transport_public_key().as_slice());

    alice.allow_peer(&bob_addr, &bob_pk).await.unwrap();
    bob.allow_peer(&alice_addr, &alice_pk).await.unwrap();
    alice
        .update_peer_candidates(&bob_addr, Some(&bob_pk), &[loopback_candidate(&bob)])
        .await
        .unwrap();
    bob.update_peer_candidates(&alice_addr, Some(&alice_pk), &[loopback_candidate(&alice)])
        .await
        .unwrap();
    assert_eq!(alice.reachability(&bob_addr).await, Reachability::Online);

    // Nack immediately resets the stream instead of waiting for ack_timeout (5s).
    let mut bob_in = bob.incoming();
    let env = envelope(125, &alice_addr, &bob_addr);
    let started = tokio::time::Instant::now();
    let (sent, _) = tokio::join!(alice.send(&bob_addr, &env), async {
        let item = bob_in.next().await.unwrap();
        bob.nack(item.ack).await.unwrap();
    });
    assert!(sent.is_err(), "nacked direct send must fail");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "nack must reset promptly without waiting for ack_timeout"
    );

    // Revoking peer via Link::revoke_peer removes route and allowlist entry.
    alice.revoke_peer(&bob_addr).await.unwrap();
    assert_eq!(alice.reachability(&bob_addr).await, Reachability::Offline);
    alice.close().await;
    bob.close().await;
}
