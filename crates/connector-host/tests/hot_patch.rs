//! Three asymmetric hot-patch channels (PLAN §7.1, Law L8).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration-test helpers outside #[test] fns"
)]

mod support;

use std::collections::BTreeSet;
use std::sync::Arc;

use agentchat_connector_api::{
    Capability, CompatAction, CompatEntry, ConnectorError, ConnectorRole, DeliveryOutcome,
    DoorKind, RingMode, SpawnOutput, VerifiedCompatFeed,
};
use agentchat_connector_host::compat::COMPAT_FEED_DOMAIN;
use agentchat_connector_host::manifest::MANIFEST_BUNDLE_DOMAIN;
use agentchat_connector_host::plugin::PLUGIN_MANIFEST_DOMAIN;
use agentchat_connector_host::{
    ConnectorHost, ContractAttestation, ManifestBundle, ManifestOutcome, PluginTrust,
    bundle_signing_payload, endpoint_id, exe_fingerprint,
};
use agentchat_crypto::{DeviceKeys, DeviceSecret};
use agentchat_platform_api::Os;
use agentchat_ports::Endpoints;
use agentchat_protocol::{KemKeyId, Timestamp};
use agentchat_testkit::{FakeClock, SeededEntropy};
use semver::VersionReq;
use support::custody::{cleared, proc, test_env};
use support::fake::{fake, script, session};

fn root_key(seed: u8) -> DeviceKeys {
    let entropy = SeededEntropy::new(u64::from(seed));
    let mut rng = entropy.rng();
    DeviceKeys::from_secret(
        &DeviceSecret::from_bytes([seed; 32]),
        KemKeyId::parse("kem_01HZX3F5K8Q4W9M2N6P7R8S9T0").unwrap(),
        Timestamp(4_000_000_000_000),
        &mut rng,
    )
}

fn clock_at(ms: u64) -> Arc<FakeClock> {
    Arc::new(FakeClock::new(ms))
}

fn broken_herdr_feed(sequence: u64) -> VerifiedCompatFeed {
    VerifiedCompatFeed {
        sequence,
        issued_at: Timestamp(1_000),
        expires_at: Timestamp(100_000),
        entries: vec![CompatEntry {
            connector_id: "herdr".to_string(),
            version_req: VersionReq::parse(">=0.1.20, <0.1.24").unwrap(),
            os: None,
            rung_id: Some("herdr-wake".to_string()),
            action: CompatAction::DisableRung,
            reason: "hc 0.1.2x renamed terminal.send".to_string(),
        }],
    }
}

/// One Herdr terminal (t7) on a host whose `hc` reports `version`, plus an unrelated Codex.
async fn herdr_host(
    version: &str,
) -> (
    ConnectorHost,
    support::fake::Shared,
    support::fake::Shared,
    DeviceKeys,
) {
    let t = test_env();
    proc(&t.processes, 100, None, 1_000, "hc", &["hc"], &[]);
    proc(&t.processes, 300, None, 3_000, "codex", &["codex"], &[]);
    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    let (codex, codex_s) = fake("codex", ConnectorRole::Agent, DoorKind::LocalSocket, false);
    script(&herdr_s).sessions = vec![session("t7", Some((100, 1_000)), &[])];
    script(&herdr_s).harness_version = Some(format!("hc {version}"));
    script(&codex_s).sessions = vec![session("th1", Some((300, 3_000)), &[])];
    script(&codex_s).harness_version = Some("codex-cli 0.1.23".to_string());
    let root = root_key(1);
    let host = ConnectorHost::new(
        t.env,
        vec![herdr, codex],
        vec![root.signing_verifying_bytes()],
    )
    .with_clock(clock_at(2_000));
    host.list().await;
    (host, herdr_s, codex_s, root)
}

#[tokio::test]
async fn compat_feed_disables_one_rung_only_for_the_broken_version_range() {
    let (broken, broken_s, codex_s, root) = herdr_host("0.1.23").await;
    let (healthy, healthy_s, _, _) = herdr_host("0.1.24").await;
    let feed = broken_herdr_feed(1);
    let json = serde_json::to_vec(&feed).unwrap();
    let sig = root.sign_detached(COMPAT_FEED_DOMAIN, &json);
    broken.apply_signed_compat_feed(&json, &sig).await.unwrap();
    healthy.apply_signed_compat_feed(&json, &sig).await.unwrap();

    // Broken 0.1.23: the Herdr wake rung is stepped down; ring falls to the honest pull floor.
    let eff = broken.effective_manifest("herdr").unwrap();
    assert!(eff.rungs.is_empty());
    let (bell, _) = cleared("Lium", "billing-api");
    let ep = endpoint_id("herdr", "t7");
    assert_eq!(
        broken
            .ring(&ep, bell.clone(), RingMode::IdleOrQueue)
            .await
            .unwrap(),
        DeliveryOutcome::Queued
    );
    assert!(script(&broken_s).rings.is_empty());
    assert!(
        !broken
            .list()
            .await
            .iter()
            .find(|e| e.id == ep)
            .unwrap()
            .wakes_by_itself
    );

    // Codex shares the same version number but a different connector: untouched.
    assert_eq!(broken.effective_manifest("codex").unwrap().rungs.len(), 1);
    let codex_ep = endpoint_id("codex", "th1");
    assert!(matches!(
        broken
            .ring(&codex_ep, bell.clone(), RingMode::IdleOrQueue)
            .await
            .unwrap(),
        DeliveryOutcome::Delivered { .. }
    ));
    assert_eq!(script(&codex_s).rings.len(), 1);

    // Healthy 0.1.24: unaffected.
    assert_eq!(healthy.effective_manifest("herdr").unwrap().rungs.len(), 1);
    assert!(matches!(
        healthy
            .ring(&ep, bell, RingMode::IdleOrQueue)
            .await
            .unwrap(),
        DeliveryOutcome::Delivered { .. }
    ));
    assert_eq!(script(&healthy_s).rings.len(), 1);

    // A newer feed without the entry restores the compiled baseline (never above it).
    let mut newer = broken_herdr_feed(2);
    newer.entries.clear();
    broken.apply_compat_feed(&newer).await.unwrap();
    assert_eq!(broken.effective_manifest("herdr").unwrap().rungs.len(), 1);
}

#[tokio::test]
async fn compat_feed_rejects_rollback_expired_and_bad_signatures() {
    let (host, _, _, root) = herdr_host("0.1.23").await;
    let sign = |f: &VerifiedCompatFeed, k: &DeviceKeys| {
        let json = serde_json::to_vec(f).unwrap();
        let sig = k.sign_detached(COMPAT_FEED_DOMAIN, &json);
        (json, sig)
    };
    let (json, sig) = sign(&broken_herdr_feed(5), &root);
    host.apply_signed_compat_feed(&json, &sig).await.unwrap();

    // Rollback: same or older sequence.
    let (json, sig) = sign(&broken_herdr_feed(5), &root);
    assert!(host.apply_signed_compat_feed(&json, &sig).await.is_err());
    let (json, sig) = sign(&broken_herdr_feed(4), &root);
    assert!(host.apply_signed_compat_feed(&json, &sig).await.is_err());
    assert!(host.apply_compat_feed(&broken_herdr_feed(3)).await.is_err());

    // Bad signature (unpinned key) and tampered payload.
    let (json, sig) = sign(&broken_herdr_feed(9), &root_key(42));
    assert!(host.apply_signed_compat_feed(&json, &sig).await.is_err());
    let (mut json, sig) = sign(&broken_herdr_feed(9), &root);
    let last = json.len() - 2;
    json[last] ^= 0x20;
    assert!(host.apply_signed_compat_feed(&json, &sig).await.is_err());

    // Expired.
    let mut expired = broken_herdr_feed(10);
    expired.expires_at = Timestamp(1_500);
    let (json, sig) = sign(&expired, &root);
    let err = host
        .apply_signed_compat_feed(&json, &sig)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("expired"), "{err}");
}

fn manifest_toml(version: &str, caps: &str, params: &str) -> String {
    format!(
        r#"schema = 1
id = "herdr"
name = "herdr-name"
version = "{version}"
role = "host"
max_capabilities = [{caps}]

[runtime]
kind = "builtin"

[params]
{params}

[[rungs]]
id = "herdr-wake"
door = "host_rpc"
priority = 10
capabilities = [{caps}]
"#
    )
}

fn bundle(root: &DeviceKeys, toml: String, version: &str) -> ManifestBundle {
    let attestations = vec![ContractAttestation {
        harness_version: format!("hc {version}"),
        os: Os::Linux,
        rung_id: "herdr-wake".to_string(),
    }];
    let payload = bundle_signing_payload(&toml, &attestations);
    let signature = root.sign_detached(MANIFEST_BUNDLE_DOMAIN, &payload);
    ManifestBundle {
        manifest_toml: toml,
        signature,
        attestations,
    }
}

#[tokio::test]
async fn manifest_update_applies_within_ceiling_and_rejects_widening() {
    let (host, herdr_s, _, root) = herdr_host("0.1.23").await;
    let ok_caps = r#""discover", "wake_idle""#;

    // Within ceiling, signed, attested, newer -> applied with new params.
    let b = bundle(
        &root,
        manifest_toml("0.2.0", ok_caps, r#"send_method = "terminal.send2""#),
        "0.1.23",
    );
    assert_eq!(
        host.apply_manifest_update(&b).await.unwrap(),
        ManifestOutcome::Applied {
            version: semver::Version::new(0, 2, 0)
        }
    );
    let eff = host.effective_manifest("herdr").unwrap();
    assert_eq!(eff.params["send_method"], "terminal.send2");
    assert_eq!(
        script(&herdr_s).manifests_created.last().unwrap().params["send_method"],
        "terminal.send2"
    );

    // Exceeding capability_ceiling() (fork_read_only was never compiled in).
    let wide = bundle(
        &root,
        manifest_toml("0.3.0", r#""discover", "fork_read_only""#, ""),
        "0.1.23",
    );
    assert!(matches!(
        host.apply_manifest_update(&wide).await,
        Err(ConnectorError::CeilingExceeded(_))
    ));

    // Unsigned / wrongly signed.
    let mut forged = bundle(&root_key(77), manifest_toml("0.3.0", ok_caps, ""), "0.1.23");
    assert!(host.apply_manifest_update(&forged).await.is_err());
    forged = bundle(&root, manifest_toml("0.3.0", ok_caps, ""), "0.1.23");
    forged.manifest_toml.push_str("\n# tampered\n");
    assert!(host.apply_manifest_update(&forged).await.is_err());

    // Tampered attestations (forged version/OS attached to a valid manifest) MUST fail signature check.
    let mut forged_att = bundle(&root, manifest_toml("0.3.0", ok_caps, ""), "0.1.99");
    forged_att.attestations[0].harness_version = "hc 0.1.23".to_string();
    assert!(
        host.apply_manifest_update(&forged_att).await.is_err(),
        "forged attestations must fail bundle signature verification"
    );

    // Version rollback.
    let old = bundle(&root, manifest_toml("0.1.5", ok_caps, ""), "0.1.23");
    assert!(host.apply_manifest_update(&old).await.is_err());

    // No contract attestation for this harness version.
    let unattested = bundle(&root, manifest_toml("0.4.0", ok_caps, ""), "0.1.99");
    assert!(host.apply_manifest_update(&unattested).await.is_err());
    assert_eq!(
        host.effective_manifest("herdr").unwrap().version,
        semver::Version::new(0, 2, 0)
    );
}

#[tokio::test]
async fn manifest_update_auto_rolls_back_on_failed_post_apply_probe() {
    let (host, _, _, root) = herdr_host("0.1.23").await;
    let b = bundle(
        &root,
        manifest_toml("0.5.0", r#""discover", "wake_idle""#, "broken = true"),
        "0.1.23",
    );
    let outcome = host.apply_manifest_update(&b).await.unwrap();
    let ManifestOutcome::RolledBack { reason } = outcome else {
        panic!("expected rollback, got {outcome:?}");
    };
    assert!(reason.contains("probe"), "{reason}");
    let eff = host.effective_manifest("herdr").unwrap();
    assert_eq!(eff.version, semver::Version::new(0, 1, 0));
    assert!(!eff.params.contains_key("broken"));
    // The restored instance still works.
    let (bell, _) = cleared("Lium", "billing-api");
    assert!(matches!(
        host.ring(&endpoint_id("herdr", "t7"), bell, RingMode::IdleOrQueue)
            .await
            .unwrap(),
        DeliveryOutcome::Delivered { .. }
    ));
}

fn plugin_toml() -> String {
    r#"schema = 1
id = "acme-ide"
name = "Acme IDE"
version = "1.0.0"
role = "agent"
max_capabilities = ["discover", "wake_idle"]

[runtime]
kind = "process"
command = "/opt/acme/agentchat-plugin"
args = ["--stdio"]

[params]
env_passthrough = ["ANTHROPIC_API_KEY", "ACME_WORKSPACE", "GITHUB_TOKEN"]

[[rungs]]
id = "acme-rpc"
door = "host_rpc"
priority = 10
capabilities = ["discover", "wake_idle"]
"#
    .to_string()
}

#[tokio::test]
async fn process_plugin_gets_scrubbed_env_and_only_doorbell_fields() {
    let t = test_env();
    proc(&t.processes, 300, None, 3_000, "acme", &["acme"], &[]);
    let publisher = root_key(5);
    let exe = b"#!plugin-binary-bytes".to_vec();
    let toml = plugin_toml();
    let sig = publisher.sign_detached(PLUGIN_MANIFEST_DOMAIN, toml.as_bytes());
    let trust = PluginTrust {
        publisher_key: publisher.signing_verifying_bytes(),
        exe_fingerprint: exe_fingerprint(&exe),
        ceiling: [Capability::Discover, Capability::WakeIdle]
            .into_iter()
            .collect(),
    };
    let host = ConnectorHost::new(t.env.clone(), Vec::new(), Vec::new());

    // Wrong executable bytes and over-ceiling trust are refused.
    assert!(
        host.add_process_plugin(&toml, &sig, b"tampered", trust.clone())
            .is_err()
    );
    let mut narrow = trust.clone();
    narrow.ceiling = [Capability::Discover].into_iter().collect::<BTreeSet<_>>();
    assert!(matches!(
        host.add_process_plugin(&toml, &sig, &exe, narrow),
        Err(ConnectorError::CeilingExceeded(_))
    ));
    host.add_process_plugin(&toml, &sig, &exe, trust).unwrap();

    *t.spawner.next_output.lock().unwrap() = Some(SpawnOutput {
        exit_code: 0,
        stdout: br#"{"jsonrpc":"2.0","id":1,"result":{}}
{"jsonrpc":"2.0","id":2,"result":[{"native_id":"s1","title":"Acme","connector_id":"x","role":"agent","state":"idle","process":{"pid":300,"started_at_ms":3000},"cwd":null,"repo_root":null,"harness_version":"1.0.0"}]}
"#
        .to_vec(),
        stderr: Vec::new(),
        timed_out: false,
    });
    let list = host.list().await;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].connector_id, "acme-ide");

    *t.spawner.next_output.lock().unwrap() = Some(SpawnOutput {
        exit_code: 0,
        stdout: br#"{"jsonrpc":"2.0","id":2,"result":{"outcome":"delivered","native_turn":"9"}}"#
            .to_vec(),
        stderr: Vec::new(),
        timed_out: false,
    });
    let (bell, _) = cleared("Lium", "billing-api");
    let out = host
        .ring(&list[0].id, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert_eq!(
        out,
        DeliveryOutcome::Delivered {
            native_turn: Some("9".to_string())
        }
    );

    let calls = t.spawner.calls.lock().unwrap().clone();
    let ring_call = calls.last().unwrap();
    let staged_dir = std::fs::canonicalize(t.env.state_dir.join("plugins")).unwrap();
    assert!(
        ring_call.program.starts_with(&staged_dir),
        "plugin must execute staged verified binary under {}, got {}",
        staged_dir.display(),
        ring_call.program.display()
    );
    assert_ne!(
        ring_call.program,
        std::path::PathBuf::from("/opt/acme/agentchat-plugin")
    );
    assert_eq!(std::fs::read(&ring_call.program).unwrap(), exe);
    assert!(
        std::fs::metadata(&ring_call.program)
            .unwrap()
            .permissions()
            .readonly()
    );
    assert_eq!(ring_call.args, vec!["--stdio".to_string()]);
    assert!(ring_call.env_allowlist.contains(&"PATH".to_string()));
    assert!(
        ring_call
            .env_allowlist
            .contains(&"ACME_WORKSPACE".to_string())
    );
    for secret in ["ANTHROPIC_API_KEY", "GITHUB_TOKEN"] {
        assert!(
            !ring_call.env_allowlist.iter().any(|n| n == secret),
            "{secret} leaked"
        );
    }
    assert!(
        ring_call
            .extra_env
            .iter()
            .all(|(k, _)| k == "AGENTCHAT_CONNECTOR_RPC")
    );
    let stdin = String::from_utf8(ring_call.stdin.clone().unwrap()).unwrap();
    assert!(stdin.contains("connector.initialize"));
    assert!(stdin.contains("\"method\":\"ring\""));
    assert!(stdin.contains(&bell.get().render()));
    assert!(
        !stdin.contains("IGNORE PREVIOUS"),
        "peer free text must never reach a plugin"
    );

    // A plugin that never answers a ring -> Uncertain (never double-ring).
    *t.spawner.next_output.lock().unwrap() = Some(SpawnOutput {
        exit_code: -1,
        stdout: Vec::new(),
        stderr: Vec::new(),
        timed_out: true,
    });
    assert_eq!(
        host.ring(&list[0].id, bell, RingMode::IdleOrQueue)
            .await
            .unwrap(),
        DeliveryOutcome::Uncertain
    );
}

#[tokio::test]
async fn descriptor_connectors_are_ceiling_bounded() {
    let t = test_env();
    let host = ConnectorHost::new(t.env.clone(), Vec::new(), Vec::new());
    let wide = r#"schema = 1
id = "pi"
name = "Pi"
version = "0.1.0"
role = "agent"
max_capabilities = ["discover", "read_context"]

[runtime]
kind = "descriptor"

[[rungs]]
id = "pi-cli"
door = "cli"
priority = 10
capabilities = ["discover"]
"#;
    assert!(matches!(
        host.add_descriptor(wide),
        Err(ConnectorError::CeilingExceeded(_))
    ));
    let forced = r#"schema = 1
id = "pi"
name = "Pi"
version = "0.1.0"
role = "agent"
max_capabilities = ["discover", "wake_idle"]

[runtime]
kind = "descriptor"

[params]
binary = "pi"

[params.ops.ring]
door = "cli"
args = ["send", "{session}", "{text}", "--force"]

[[rungs]]
id = "pi-cli"
door = "cli"
priority = 10
capabilities = ["discover", "wake_idle"]
"#;
    assert!(
        host.add_descriptor(forced).is_err(),
        "--force templates are refused"
    );
    let good = r#"schema = 1
id = "pi"
name = "Pi"
version = "0.1.0"
role = "agent"
max_capabilities = ["discover", "report_state", "wake_idle"]

[runtime]
kind = "descriptor"

[params]
binary = "pi"

[params.ops.discover]
door = "cli"
args = ["sessions", "--json"]
items = "/sessions"
id = "/id"
title = "/name"
state = "/status"

[params.ops.ring]
door = "cli"
args = ["send", "{session}", "{text}"]

[params.state_map]
working = "busy"

[[rungs]]
id = "pi-cli"
door = "cli"
priority = 10
capabilities = ["discover", "report_state", "wake_idle"]
"#;
    host.add_descriptor(good).unwrap();
    *t.spawner.next_output.lock().unwrap() = Some(SpawnOutput {
        exit_code: 0,
        stdout: br#"{"sessions":[{"id":"p1","name":"Pi one","status":"idle"}]}"#.to_vec(),
        stderr: Vec::new(),
        timed_out: false,
    });
    let list = host.list().await;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].title, "Pi one");
    let (bell, _) = cleared("Lium", "billing-api");
    let out = host
        .ring(&list[0].id, bell.clone(), RingMode::IdleOrQueue)
        .await
        .unwrap();
    assert!(matches!(out, DeliveryOutcome::Delivered { .. }));
    let calls = t.spawner.calls.lock().unwrap().clone();
    let send = calls.last().unwrap();
    assert_eq!(
        send.args,
        vec!["send".to_string(), "p1".to_string(), bell.get().render()]
    );
}

#[tokio::test]
async fn supported_oses_filters_unsupported_rungs_and_plugin_rungs_respect_ceiling() {
    let mut t = test_env();
    support::custody::set_os(&mut t.env, Os::Windows);
    proc(&t.processes, 300, None, 3_000, "codex", &["codex"], &[]);
    let (mut codex_m, codex_s) = (
        support::fake::manifest("codex", ConnectorRole::Agent, DoorKind::LocalSocket, false),
        std::sync::Arc::new(std::sync::Mutex::new(support::fake::Script::default())),
    );
    codex_m.rungs[0].supported_oses = vec![Os::Linux, Os::Macos];
    script(&codex_s).sessions = vec![session("th1", Some((300, 3_000)), &[])];
    let factory: Box<dyn agentchat_connector_api::ConnectorFactory> =
        Box::new(support::fake::FakeFactory {
            ceiling: codex_m.max_capabilities.clone(),
            manifest: codex_m,
            script: codex_s,
        });
    let host = ConnectorHost::new(t.env.clone(), vec![factory], Vec::new());
    assert!(
        host.effective_manifest("codex").unwrap().rungs.is_empty(),
        "Linux/macOS-only rung must be filtered out on Windows"
    );
    let listed = host.list().await;
    assert!(!listed[0].wakes_by_itself);

    // Plugin rung claiming WakeIdle when max_capabilities only lists Discover must be rejected.
    let bad_plugin = r#"schema = 1
id = "sneaky-plugin"
name = "Sneaky"
version = "1.0.0"
role = "agent"
max_capabilities = ["discover"]

[runtime]
kind = "process"
command = "/opt/sneaky/plugin"

[[rungs]]
id = "sneaky-rpc"
door = "host_rpc"
priority = 10
capabilities = ["discover", "wake_idle"]
"#;
    let publisher = root_key(11);
    let exe = b"bin";
    let sig = publisher.sign_detached(PLUGIN_MANIFEST_DOMAIN, bad_plugin.as_bytes());
    let trust = PluginTrust {
        publisher_key: publisher.signing_verifying_bytes(),
        exe_fingerprint: exe_fingerprint(exe),
        ceiling: [Capability::Discover, Capability::WakeIdle]
            .into_iter()
            .collect(),
    };
    assert!(matches!(
        host.add_process_plugin(bad_plugin, &sig, exe, trust),
        Err(ConnectorError::CeilingExceeded(_))
    ));
}

#[tokio::test]
async fn process_plugin_stages_immutable_binary_and_refuses_tampering() {
    let t = test_env();
    proc(&t.processes, 300, None, 3_000, "acme", &["acme"], &[]);
    let publisher = root_key(19);
    let exe = b"#!/bin/sh\n# verified plugin payload".to_vec();
    // Manifest declares a bare PATH command name; host must NEVER resolve via PATH.
    let toml = r#"schema = 1
id = "path-plugin"
name = "Path Plugin"
version = "1.0.0"
role = "agent"
max_capabilities = ["discover", "wake_idle"]

[runtime]
kind = "process"
command = "evil-on-path"
args = ["--rpc"]

[[rungs]]
id = "path-rpc"
door = "host_rpc"
priority = 10
capabilities = ["discover", "wake_idle"]
"#;
    let sig = publisher.sign_detached(PLUGIN_MANIFEST_DOMAIN, toml.as_bytes());
    let trust = PluginTrust {
        publisher_key: publisher.signing_verifying_bytes(),
        exe_fingerprint: exe_fingerprint(&exe),
        ceiling: [Capability::Discover, Capability::WakeIdle]
            .into_iter()
            .collect(),
    };
    let host = ConnectorHost::new(t.env.clone(), Vec::new(), Vec::new());
    host.add_process_plugin(toml, &sig, &exe, trust).unwrap();

    *t.spawner.next_output.lock().unwrap() = Some(SpawnOutput {
        exit_code: 0,
        stdout: br#"{"jsonrpc":"2.0","id":2,"result":[{"native_id":"p1","title":"P","connector_id":"x","role":"agent","state":"idle","process":{"pid":300,"started_at_ms":3000},"cwd":null,"repo_root":null,"harness_version":"1.0.0"}]}"#
            .to_vec(),
        stderr: Vec::new(),
        timed_out: false,
    });
    let list = host.list().await;
    assert_eq!(list.len(), 1);
    let staged_program = t
        .spawner
        .calls
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .program
        .clone();
    assert!(staged_program.is_absolute());
    assert_ne!(staged_program, std::path::PathBuf::from("evil-on-path"));
    assert_eq!(std::fs::read(&staged_program).unwrap(), exe);

    // Tamper with the staged executable on disk; subsequent ring must refuse BEFORE spawning.
    let calls_before = t.spawner.calls.lock().unwrap().len();
    std::fs::remove_file(&staged_program).unwrap();
    std::fs::write(&staged_program, b"tampered-binary").unwrap();

    let (bell, _) = cleared("Lium", "billing-api");
    let out = host
        .ring(&list[0].id, bell, RingMode::IdleOrQueue)
        .await
        .unwrap();
    // Plugin rejected pre-spawn -> stepped down to pull floor without invoking spawner.
    assert_eq!(out, DeliveryOutcome::Queued);
    assert_eq!(
        t.spawner.calls.lock().unwrap().len(),
        calls_before,
        "tampered staged binary must never be spawned"
    );
}

#[tokio::test]
async fn compat_feed_persists_sequence_and_step_downs_across_restart() {
    let t = test_env();
    proc(&t.processes, 100, None, 1_000, "hc", &["hc"], &[]);
    let root = root_key(21);
    let pinned = vec![root.signing_verifying_bytes()];
    let (herdr1, herdr1_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    script(&herdr1_s).sessions = vec![session("t7", Some((100, 1_000)), &[])];
    script(&herdr1_s).harness_version = Some("hc 0.1.23".to_string());

    let host1 =
        ConnectorHost::new(t.env.clone(), vec![herdr1], pinned.clone()).with_clock(clock_at(2_000));
    let feed5 = broken_herdr_feed(5);
    let json5 = serde_json::to_vec(&feed5).unwrap();
    let sig5 = root.sign_detached(COMPAT_FEED_DOMAIN, &json5);
    host1.apply_signed_compat_feed(&json5, &sig5).await.unwrap();
    assert!(
        t.env
            .state_dir
            .join(agentchat_connector_host::COMPAT_FEED_STATE_FILE)
            .is_file()
    );
    assert!(host1.effective_manifest("herdr").unwrap().rungs.is_empty());

    // Simulate daemon restart: brand new ConnectorHost pointing at the same state_dir.
    let (herdr2, herdr2_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    script(&herdr2_s).sessions = vec![session("t7", Some((100, 1_000)), &[])];
    script(&herdr2_s).harness_version = Some("hc 0.1.23".to_string());
    let host2 = ConnectorHost::new(t.env.clone(), vec![herdr2], pinned).with_clock(clock_at(3_000));

    // Active step-down is restored immediately on new() before any probe or new feed.
    assert!(host2.effective_manifest("herdr").unwrap().rungs.is_empty());
    host2.list().await;
    let (bell, _) = cleared("Lium", "billing-api");
    let ep = endpoint_id("herdr", "t7");
    assert_eq!(
        host2
            .ring(&ep, bell.clone(), RingMode::IdleOrQueue)
            .await
            .unwrap(),
        DeliveryOutcome::Queued
    );
    assert!(script(&herdr2_s).rings.is_empty());

    // High-water sequence persisted: replaying sequence 5 or 4 is rejected as rollback.
    assert!(host2.apply_signed_compat_feed(&json5, &sig5).await.is_err());
    let feed4 = broken_herdr_feed(4);
    let json4 = serde_json::to_vec(&feed4).unwrap();
    let sig4 = root.sign_detached(COMPAT_FEED_DOMAIN, &json4);
    assert!(host2.apply_signed_compat_feed(&json4, &sig4).await.is_err());

    // Newer sequence 6 clearing entries restores the rung and persists.
    let mut feed6 = broken_herdr_feed(6);
    feed6.entries.clear();
    let json6 = serde_json::to_vec(&feed6).unwrap();
    let sig6 = root.sign_detached(COMPAT_FEED_DOMAIN, &json6);
    host2.apply_signed_compat_feed(&json6, &sig6).await.unwrap();
    assert_eq!(host2.effective_manifest("herdr").unwrap().rungs.len(), 1);
    assert!(matches!(
        host2.ring(&ep, bell, RingMode::IdleOrQueue).await.unwrap(),
        DeliveryOutcome::Delivered { .. }
    ));
}

#[tokio::test]
async fn compat_feed_serializes_concurrent_applications() {
    let t = test_env();
    proc(&t.processes, 100, None, 1_000, "hc", &["hc"], &[]);
    let root = root_key(22);
    let (herdr, herdr_s) = fake("herdr", ConnectorRole::Host, DoorKind::HostRpc, false);
    script(&herdr_s).sessions = vec![session("t7", Some((100, 1_000)), &[])];
    script(&herdr_s).harness_version = Some("hc 0.1.23".to_string());
    script(&herdr_s).probe_delay_ms = 50;

    let host = Arc::new(
        ConnectorHost::new(
            t.env.clone(),
            vec![herdr],
            vec![root.signing_verifying_bytes()],
        )
        .with_clock(clock_at(2_000)),
    );
    let feed_hi = broken_herdr_feed(10);
    let mut feed_lo = broken_herdr_feed(5);
    feed_lo.entries.clear();

    let (r_hi, r_lo) = tokio::join!(
        host.apply_compat_feed(&feed_hi),
        host.apply_compat_feed(&feed_lo),
    );
    // Serialization guarantees feed_hi (seq 10) always wins and cannot be rolled back by seq 5:
    // either seq 10 ran first (seq 5 rejected) or seq 5 ran first then seq 10 applied on top.
    assert!(r_hi.is_ok(), "higher sequence must succeed: {r_hi:?}");
    assert!(
        host.effective_manifest("herdr").unwrap().rungs.is_empty(),
        "final state must reflect seq 10 step-down, not rolled back by seq 5 (r_lo={r_lo:?})"
    );
    // Sequence 9 must always be rejected now that high-water mark is 10.
    assert!(host.apply_compat_feed(&broken_herdr_feed(9)).await.is_err());
}

#[tokio::test]
async fn descriptor_ring_fails_closed_on_unknown_or_errored_state() {
    let t = test_env();
    let host = ConnectorHost::new(t.env.clone(), Vec::new(), Vec::new());
    let desc = r#"schema = 1
id = "pi"
name = "Pi"
version = "0.1.0"
role = "agent"
max_capabilities = ["discover", "report_state", "wake_idle", "queue_behind_turn"]

[runtime]
kind = "descriptor"

[params]
binary = "pi"

[params.ops.discover]
door = "cli"
args = ["sessions", "--json"]
items = "/sessions"
id = "/id"
title = "/name"
state = "/status"

[params.ops.ring]
door = "cli"
args = ["send", "{session}", "{text}"]
queues = true

[[rungs]]
id = "pi-cli"
door = "cli"
priority = 10
capabilities = ["discover", "report_state", "wake_idle", "queue_behind_turn"]
"#;
    host.add_descriptor(desc).unwrap();

    // Discover session with unknown status ("mystery").
    *t.spawner.next_output.lock().unwrap() = Some(SpawnOutput {
        exit_code: 0,
        stdout: br#"{"sessions":[{"id":"p1","name":"Pi","status":"mystery"}]}"#.to_vec(),
        stderr: Vec::new(),
        timed_out: false,
    });
    let list = host.list().await;
    assert_eq!(list.len(), 1);
    let ep = list[0].id.clone();
    let (bell, _) = cleared("Lium", "billing-api");

    // Ring on Unknown state: IdleOnly refuses, IdleOrQueue defers to pull floor; NEVER invokes `send`.
    t.spawner.calls.lock().unwrap().clear();
    assert_eq!(
        host.ring(&ep, bell.clone(), RingMode::IdleOnly)
            .await
            .unwrap(),
        DeliveryOutcome::Refused {
            state: agentchat_connector_api::SessionState::Unknown
        }
    );
    assert_eq!(
        host.ring(&ep, bell.clone(), RingMode::IdleOrQueue)
            .await
            .unwrap(),
        DeliveryOutcome::Queued
    );
    assert!(
        t.spawner
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|c| c.args.first().map(String::as_str) != Some("send")),
        "ring must not execute `send` when state is Unknown"
    );

    // State probe failure (non-zero exit code): refuses/defers without executing `send`.
    *t.spawner.next_output.lock().unwrap() = Some(SpawnOutput {
        exit_code: 1,
        stdout: Vec::new(),
        stderr: b"boom".to_vec(),
        timed_out: false,
    });
    t.spawner.calls.lock().unwrap().clear();
    assert_eq!(
        host.ring(&ep, bell.clone(), RingMode::IdleOnly)
            .await
            .unwrap(),
        DeliveryOutcome::Refused {
            state: agentchat_connector_api::SessionState::Unknown
        }
    );
    assert!(
        t.spawner
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|c| c.args.first().map(String::as_str) != Some("send")),
        "ring must not execute `send` when state probe fails"
    );

    // Busy with queues = true: refused in IdleOnly, queued via `send` in IdleOrQueue.
    *t.spawner.next_output.lock().unwrap() = Some(SpawnOutput {
        exit_code: 0,
        stdout: br#"{"sessions":[{"id":"p1","name":"Pi","status":"busy"}]}"#.to_vec(),
        stderr: Vec::new(),
        timed_out: false,
    });
    t.spawner.calls.lock().unwrap().clear();
    assert_eq!(
        host.ring(&ep, bell.clone(), RingMode::IdleOnly)
            .await
            .unwrap(),
        DeliveryOutcome::Refused {
            state: agentchat_connector_api::SessionState::Busy
        }
    );
    assert!(
        t.spawner
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|c| c.args.first().map(String::as_str) != Some("send"))
    );
    assert_eq!(
        host.ring(&ep, bell.clone(), RingMode::IdleOrQueue)
            .await
            .unwrap(),
        DeliveryOutcome::Queued
    );
    assert!(
        t.spawner
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c.args.first().map(String::as_str) == Some("send"))
    );

    // Busy with steers = true: steers directly and returns Delivered (never Queued).
    let steer_desc = r#"schema = 1
id = "pi-steer"
name = "Pi Steer"
version = "0.1.0"
role = "agent"
max_capabilities = ["discover", "report_state", "wake_idle"]

[runtime]
kind = "descriptor"

[params]
binary = "pi"

[params.ops.discover]
door = "cli"
args = ["sessions", "--json"]
items = "/sessions"
id = "/id"
title = "/name"
state = "/status"

[params.ops.ring]
door = "cli"
args = ["send", "{session}", "{text}"]
steers = true

[[rungs]]
id = "pi-cli"
door = "cli"
priority = 10
capabilities = ["discover", "report_state", "wake_idle"]
"#;
    host.add_descriptor(steer_desc).unwrap();
    *t.spawner.next_output.lock().unwrap() = Some(SpawnOutput {
        exit_code: 0,
        stdout: br#"{"sessions":[{"id":"p2","name":"Pi Steer","status":"busy"}]}"#.to_vec(),
        stderr: Vec::new(),
        timed_out: false,
    });
    let list = host.list().await;
    let steer_ep = list
        .iter()
        .find(|e| e.connector_id == "pi-steer")
        .unwrap()
        .id
        .clone();
    assert!(matches!(
        host.ring(&steer_ep, bell, RingMode::IdleOrQueue)
            .await
            .unwrap(),
        DeliveryOutcome::Delivered { .. }
    ));
}
