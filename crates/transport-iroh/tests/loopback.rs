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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_revokes_old_key_and_revoke_works_after_candidate_removal() {
    // TC-25: rotating a peer's transport key revokes the old key, and removing candidates
    // before calling revoke_peer still revokes the key from the allowlist.
    let (alice_addr, bob_addr) = (addr(31), addr(32));
    let alice_old = bind(131, PeerAllowlist::new()).await;
    let alice_new = bind(132, PeerAllowlist::new()).await;
    let bob_allow = PeerAllowlist::new();
    let bob = bind(133, bob_allow.clone()).await;

    let old_pk = alice_old.transport_public_key();
    let new_pk = alice_new.transport_public_key();
    let bob_pk = bob.transport_public_key();

    bob.allow_peer(&alice_addr, &old_pk).await.unwrap();
    bob.update_peer_candidates(
        &alice_addr,
        Some(&old_pk),
        &[loopback_candidate(&alice_old)],
    )
    .await
    .unwrap();
    assert!(bob_allow.contains(&old_pk));

    // Rotate Alice to new_pk: old_pk must be revoked immediately from Bob's allowlist!
    bob.allow_peer(&alice_addr, &new_pk).await.unwrap();
    bob.update_peer_candidates(
        &alice_addr,
        Some(&new_pk),
        &[loopback_candidate(&alice_new)],
    )
    .await
    .unwrap();
    assert!(
        !bob_allow.contains(&old_pk),
        "rotated-out key must be revoked"
    );
    assert!(bob_allow.contains(&new_pk));

    // Confirm alice_old is rejected at handshake.
    alice_old.allow_peer(&bob_addr, &bob_pk).await.unwrap();
    alice_old
        .update_peer_candidates(&bob_addr, Some(&bob_pk), &[loopback_candidate(&bob)])
        .await
        .unwrap();
    let rejected = tokio::time::timeout(
        Duration::from_secs(5),
        alice_old.send(&bob_addr, &envelope(135, &alice_addr, &bob_addr)),
    )
    .await
    .expect("rejection must be prompt");
    assert!(rejected.is_err());

    // Remove candidates first, then revoke_peer: new_pk must STILL be revoked!
    bob.update_peer_candidates(&alice_addr, None, &[])
        .await
        .unwrap();
    bob.revoke_peer(&alice_addr).await.unwrap();
    assert!(
        !bob_allow.contains(&new_pk),
        "revoke_peer after candidate removal must still revoke key"
    );

    alice_old.close().await;
    alice_new.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_ttl_expires_stale_presence_and_revoke_all_peers_clears_allowlist() {
    // TC-26 & TC-13
    let bob_addr = addr(42);
    let alice_allow = PeerAllowlist::new();
    let alice = IrohLink::bind_with(
        [141; 32],
        alice_allow.clone(),
        IrohLinkConfig {
            route_ttl: Duration::from_millis(40),
            ..cfg()
        },
    )
    .await
    .unwrap();
    let bob = bind(142, PeerAllowlist::new()).await;
    let bob_pk = bob.transport_public_key();
    alice.allow_peer(&bob_addr, &bob_pk).await.unwrap();
    alice
        .update_peer_candidates(&bob_addr, Some(&bob_pk), &[loopback_candidate(&bob)])
        .await
        .unwrap();
    assert_eq!(alice.reachability(&bob_addr).await, Reachability::Online);

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        alice.reachability(&bob_addr).await,
        Reachability::Offline,
        "stale route must expire to Offline"
    );

    alice.revoke_all_peers().await.unwrap();
    assert!(!alice_allow.contains(&bob_pk));
    alice.close().await;
    bob.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bounded_lan_streams_reject_excess_concurrency_and_recover() {
    // TC-28: exceeding per-peer stream limit resets excess streams without premature ACK,
    // and traffic recovers once in-flight items are drained.
    let (alice_addr, bob_addr) = (addr(51), addr(52));
    let alice = bind(151, PeerAllowlist::new()).await;
    let bob = IrohLink::bind_with(
        [152; 32],
        PeerAllowlist::new(),
        IrohLinkConfig {
            ack_timeout: Duration::from_millis(120),
            incoming_capacity: 2,
            max_concurrent_streams: 2,
            max_streams_per_peer: 2,
            ..cfg()
        },
    )
    .await
    .unwrap();
    let alice_pk = alice.transport_public_key();
    let bob_pk = bob.transport_public_key();
    alice.allow_peer(&bob_addr, &bob_pk).await.unwrap();
    bob.allow_peer(&alice_addr, &alice_pk).await.unwrap();
    alice
        .update_peer_candidates(&bob_addr, Some(&bob_pk), &[loopback_candidate(&bob)])
        .await
        .unwrap();

    let mut bob_in = bob.incoming();
    let e1 = envelope(161, &alice_addr, &bob_addr);
    let e2 = envelope(162, &alice_addr, &bob_addr);
    let e3 = envelope(163, &alice_addr, &bob_addr);
    // Saturate the 2-stream limit without draining bob_in, then launch a 3rd concurrent send.
    let (r1, r2, r3) = tokio::join!(
        alice.send(&bob_addr, &e1),
        alice.send(&bob_addr, &e2),
        async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            alice.send(&bob_addr, &e3).await
        }
    );
    // All 3 failed (none falsely ACKed while consumer paused).
    assert!(r1.is_err() && r2.is_err() && r3.is_err());

    // After timeout cleanup, normal delivery recovers cleanly.
    let env = envelope(164, &alice_addr, &bob_addr);
    let (sent, got) = tokio::join!(alice.send(&bob_addr, &env), async {
        let item = tokio::time::timeout(Duration::from_secs(5), bob_in.next())
            .await
            .unwrap()
            .unwrap();
        bob.ack(item.ack.clone()).await.unwrap();
        item
    });
    assert_eq!(sent.unwrap(), Disposition::DeliveredLive);
    assert_eq!(got.envelope, env);
    alice.close().await;
    bob.close().await;
}

#[test]
fn rank_and_cap_candidates_enforces_server_limit_and_prefers_lan_private_addresses() {
    // TC-29: >= 17 candidates are deterministically ranked and capped to MAX_DIRECT_CANDIDATES (16).
    let mut addrs: Vec<SocketAddr> = (1..=20u8)
        .map(|i| SocketAddr::from((Ipv4Addr::new(192, 168, 1, i), 41641)))
        .collect();
    addrs.push(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 41641)));
    addrs.push(SocketAddr::from((Ipv4Addr::LOCALHOST, 41641)));
    addrs.push(SocketAddr::from((Ipv4Addr::new(192, 168, 1, 1), 41641))); // duplicate

    let capped = agentchat_transport_iroh::rank_and_cap_candidates(addrs);
    assert_eq!(
        capped.len(),
        agentchat_transport_iroh::MAX_DIRECT_CANDIDATES
    );
    assert!(capped.iter().all(|c| c.starts_with("192.168.1.")));
    assert!(!capped.iter().any(|c| c.starts_with("0.0.0.0")));
    assert!(!capped.iter().any(|c| c.starts_with("127.0.0.1")));
}
