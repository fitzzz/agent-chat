//! Hermetic tests for server domain alias interoperability (`ServerInfo.server_origins`).

#[cfg(test)]
mod support;

use agentchat_engine::{Caller, DaemonConfig, EngineError};
use agentchat_ipc_contract::{ClientKind, ShareSessionParams};
use agentchat_ports::Store as _;
use agentchat_protocol::{ShareLink, TrustLevel};
use support::World;

const PRIMARY_ORIGIN: &str = "https://agentchat.link";
const LEGACY_ORIGIN: &str = "https://agent-chat-production-aqqdz8.laravel.cloud";
const UNRELATED_ORIGIN: &str = "https://evil.example";

fn cfg_for(server_url: &str) -> DaemonConfig {
    DaemonConfig {
        server_url: Some(server_url.to_string()),
        ..DaemonConfig::default()
    }
}

fn human_cli() -> Caller {
    Caller {
        kind: ClientKind::Cli,
        tty: true,
        endpoint: None,
        capabilities: Default::default(),
    }
}

fn share_params(title: &str) -> ShareSessionParams {
    ShareSessionParams {
        for_participant: None,
        title: Some(title.into()),
        mode: None,
        shared_paths: vec![],
        ttl_s: None,
    }
}

#[tokio::test]
async fn legacy_device_opens_primary_share_link_cached_and_on_demand() {
    let world = World::new();
    world.team.lock().server_origins = vec![PRIMARY_ORIGIN.into(), LEGACY_ORIGIN.into()];

    let alice_primary = world
        .node_with("Alice", cfg_for(PRIMARY_ORIGIN), None, None)
        .await;
    let bob_legacy_cached = world
        .node_with("BobCached", cfg_for(LEGACY_ORIGIN), None, None)
        .await;
    let bob_legacy_ondemand = world
        .node_with("BobOnDemand", cfg_for(LEGACY_ORIGIN), None, None)
        .await;

    let shared = alice_primary
        .engine
        .share_session(&alice_primary.me_mcp(), share_params("primary-session"))
        .await
        .unwrap();
    assert!(
        shared
            .share_url
            .starts_with(&format!("{PRIMARY_ORIGIN}/s/sh_"))
    );

    // (a1) Cached path: refresh_server_info() caches alias origins so open_share needs zero extra fetch.
    bob_legacy_cached.engine.refresh_server_info().await;
    let calls_before_cached = world.team.lock().server_info_calls;
    let opened_cached = bob_legacy_cached
        .engine
        .open_share(&shared.share_url)
        .await
        .unwrap();
    assert_eq!(opened_cached.title, "primary-session");
    assert_eq!(
        world.team.lock().server_info_calls,
        calls_before_cached,
        "cached alias hit should not re-fetch /.well-known/agent-chat"
    );
    let received_cached = bob_legacy_cached
        .engine
        .wait_share_accepted(&opened_cached.share, 3_000)
        .await
        .unwrap();
    assert_eq!(received_cached.owner, alice_primary.addr);
    assert_eq!(
        bob_legacy_cached
            .store
            .get_pinned_device(&alice_primary.addr)
            .await
            .unwrap()
            .unwrap()
            .trust,
        TrustLevel::VerifiedByLink
    );
    // Existing device's configured server_url must NOT be altered.
    assert_eq!(
        bob_legacy_cached
            .engine
            .status()
            .await
            .server_url
            .as_deref(),
        Some(LEGACY_ORIGIN)
    );

    // (a2) On-demand refresh path: before any refresh_server_info(), open_share fetches once and succeeds.
    let calls_before_ondemand = world.team.lock().server_info_calls;
    let opened_ondemand = bob_legacy_ondemand
        .engine
        .open_share(&shared.share_url)
        .await
        .unwrap();
    assert_eq!(opened_ondemand.title, "primary-session");
    assert_eq!(
        world.team.lock().server_info_calls,
        calls_before_ondemand + 1,
        "cache miss should trigger exactly one on-demand refresh_server_info()"
    );
    let received_ondemand = bob_legacy_ondemand
        .engine
        .wait_share_accepted(&opened_ondemand.share, 3_000)
        .await
        .unwrap();
    assert_eq!(received_ondemand.owner, alice_primary.addr);
    assert_eq!(
        bob_legacy_ondemand
            .engine
            .status()
            .await
            .server_url
            .as_deref(),
        Some(LEGACY_ORIGIN)
    );
}

#[tokio::test]
async fn primary_device_opens_legacy_share_link_and_legacy_device_mints_primary_url() {
    let world = World::new();
    world.team.lock().server_origins = vec![PRIMARY_ORIGIN.into(), LEGACY_ORIGIN.into()];

    let alice_legacy = world
        .node_with("AliceLegacy", cfg_for(LEGACY_ORIGIN), None, None)
        .await;
    let bob_primary = world
        .node_with("BobPrimary", cfg_for(PRIMARY_ORIGIN), None, None)
        .await;

    // A device still signed into the legacy vanity domain automatically mints outgoing share
    // links with the server's canonical primary origin while keeping its configured server_url.
    let shared = alice_legacy
        .engine
        .share_session(&alice_legacy.me_mcp(), share_params("legacy-session"))
        .await
        .unwrap();
    assert!(
        shared
            .share_url
            .starts_with(&format!("{PRIMARY_ORIGIN}/s/sh_")),
        "expected canonical primary origin in minted share URL, got {}",
        shared.share_url
    );
    assert_eq!(
        alice_legacy.engine.status().await.server_url.as_deref(),
        Some(LEGACY_ORIGIN)
    );

    // A primary-domain device still opens an older-client link carrying the legacy vanity origin.
    let mut legacy_client_link = ShareLink::parse_url(&shared.share_url).unwrap();
    legacy_client_link.server = LEGACY_ORIGIN.to_string();
    let opened = bob_primary
        .engine
        .open_share(&legacy_client_link.to_https_url())
        .await
        .unwrap();
    assert_eq!(opened.title, "legacy-session");
    let received = bob_primary
        .engine
        .wait_share_accepted(&opened.share, 3_000)
        .await
        .unwrap();
    assert_eq!(received.owner, alice_legacy.addr);
    assert_eq!(
        bob_primary.engine.status().await.server_url.as_deref(),
        Some(PRIMARY_ORIGIN)
    );
}

#[tokio::test]
async fn unrelated_third_party_origin_is_rejected_after_on_demand_refresh() {
    let world = World::new();
    world.team.lock().server_origins = vec![PRIMARY_ORIGIN.into(), LEGACY_ORIGIN.into()];

    let alice = world
        .node_with("Alice", cfg_for(PRIMARY_ORIGIN), None, None)
        .await;
    let bob = world
        .node_with("Bob", cfg_for(LEGACY_ORIGIN), None, None)
        .await;

    let shared = alice
        .engine
        .share_session(&alice.me_mcp(), share_params("real-session"))
        .await
        .unwrap();
    let mut foreign_link = ShareLink::parse_url(&shared.share_url).unwrap();
    foreign_link.server = UNRELATED_ORIGIN.to_string();

    let calls_before = world.team.lock().server_info_calls;
    let err = bob
        .engine
        .open_share(&foreign_link.to_https_url())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        EngineError::Forbidden(
            "share link belongs to a different server than the one this device is signed into"
                .to_string()
        )
    );
    assert_eq!(world.team.lock().server_info_calls, calls_before + 1);
}

#[tokio::test]
async fn https_device_rejects_http_scheme_downgrade_alias_and_handles_zero_ttl() {
    let world = World::new();
    // Server advertises an HTTP downgrade of the primary domain alongside a valid HTTPS alias,
    // and reports mailbox_ttl_s = 0 to confirm alias population is not gated on mailbox_ttl_s > 0.
    world.team.lock().mailbox_ttl_s = Some(0);
    world.team.lock().server_origins = vec![
        "http://agentchat.link".into(),
        "https://agentchat.link".into(),
        "http://agent-chat-production-aqqdz8.laravel.cloud".into(),
    ];

    let alice = world
        .node_with("Alice", cfg_for(PRIMARY_ORIGIN), None, None)
        .await;
    let bob = world
        .node_with("Bob", cfg_for(LEGACY_ORIGIN), None, None)
        .await;

    let shared = alice
        .engine
        .share_session(&alice.me_mcp(), share_params("tls-session"))
        .await
        .unwrap();

    // HTTP downgrade link MUST be rejected even though the server listed `http://agentchat.link`.
    let mut downgrade_link = ShareLink::parse_url(&shared.share_url).unwrap();
    downgrade_link.server = "http://agentchat.link".to_string();
    let err = bob
        .engine
        .open_share(&downgrade_link.to_https_url())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        EngineError::Forbidden(
            "share link belongs to a different server than the one this device is signed into"
                .to_string()
        )
    );

    // Meanwhile, the matching-scheme HTTPS alias was still populated despite mailbox_ttl_s == 0.
    let opened = bob.engine.open_share(&shared.share_url).await.unwrap();
    assert_eq!(opened.title, "tls-session");
}

#[tokio::test]
async fn server_alias_origins_cleared_on_server_switch_and_sign_out() {
    let world = World::new();
    world.team.lock().server_origins = vec![PRIMARY_ORIGIN.into(), LEGACY_ORIGIN.into()];

    let alice = world
        .node_with("Alice", cfg_for(PRIMARY_ORIGIN), None, None)
        .await;
    let bob = world
        .node_with("Bob", cfg_for(LEGACY_ORIGIN), None, None)
        .await;

    let shared = alice
        .engine
        .share_session(&alice.me_mcp(), share_params("switch-session"))
        .await
        .unwrap();

    // Warm Bob's alias cache while signed into LEGACY_ORIGIN.
    bob.engine.refresh_server_info().await;

    // 1. Switching servers via set_server must clear old server_alias_origins.
    world.team.lock().server_origins = vec!["https://other-team.example".into()];
    bob.engine
        .set_server(&human_cli(), "https://other-team.example")
        .await
        .unwrap();

    let err = bob.engine.open_share(&shared.share_url).await.unwrap_err();
    assert_eq!(
        err,
        EngineError::Forbidden(
            "share link belongs to a different server than the one this device is signed into"
                .to_string()
        )
    );

    // 2. Re-warm aliases on LEGACY_ORIGIN, then sign out; server_alias_origins must be cleared
    //    so a link whose origin is no longer advertised is rejected rather than hitting stale cache.
    world.team.lock().server_origins = vec![PRIMARY_ORIGIN.into(), LEGACY_ORIGIN.into()];
    bob.engine
        .set_server(&human_cli(), LEGACY_ORIGIN)
        .await
        .unwrap();
    bob.engine.refresh_server_info().await;

    world.team.lock().server_origins = vec![LEGACY_ORIGIN.into()];
    bob.engine.sign_out(&human_cli()).await.unwrap();

    let err = bob.engine.open_share(&shared.share_url).await.unwrap_err();
    assert_eq!(
        err,
        EngineError::Forbidden(
            "share link belongs to a different server than the one this device is signed into"
                .to_string()
        )
    );
}
