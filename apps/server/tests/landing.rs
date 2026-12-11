//! `GET /s/{share}` zero-knowledge landing page: security headers, strict CSP, zero third-party
//! scripts, no cookies, and the WebCrypto descriptor vectors shared with `landing.test.mjs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail loudly"
)]

mod support;

use core::convert::Infallible;

use agentchat_crypto::{derive_share_link_keys, open_share_descriptor, seal_share_descriptor};
use agentchat_protocol::{AnsweringMode, B64, ShareDescriptor, ShareId, Timestamp};
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sha2::digest::common::rand_core::{TryCryptoRng, TryRng};
use support::{ShareOptions, create_share, enroll, user};

const VECTORS: &str = "tests/fixtures/share_descriptor_vectors.json";

/// The xorshift RNG from `agentchat-crypto`'s own unit tests, so vector 1 is byte-for-byte the
/// WP-1 `share_descriptor_and_at_rest_roundtrip` vector.
struct DeterministicRng(u64);

impl TryRng for DeterministicRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok((self.try_next_u64()? >> 32) as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        Ok(x)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let bytes = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for DeterministicRng {}

fn vector(name: &str, share: &ShareId, secret: [u8; 32], plaintext: &[u8], seed: u64) -> Value {
    let derived = derive_share_link_keys(&secret, share);
    let sealed = seal_share_descriptor(
        &derived.descriptor_aes_key,
        share,
        plaintext,
        &mut DeterministicRng(seed),
    )
    .unwrap();
    assert_eq!(
        open_share_descriptor(&derived.descriptor_aes_key, share, &sealed).unwrap(),
        plaintext
    );
    json!({
        "name": name,
        "share_id": share,
        "secret_b64url": B64(secret.to_vec()),
        "fragment": format!("#v=1&k={}", B64(secret.to_vec()).encode()),
        "k_desc_hex": hex::encode(derived.descriptor_aes_key),
        "redeem_verifier_hex": hex::encode(derived.redeem_verifier),
        "sealed_b64url": B64(sealed),
        "plaintext_utf8": String::from_utf8(plaintext.to_vec()).unwrap(),
    })
}

fn expected_vectors() -> Value {
    let wp1_share = ShareId::from_timestamp_and_random(1_700_000_000_000, [9; 10]);
    let descriptor = ShareDescriptor {
        session_label: "billing-api refactor".into(),
        owner_display: "Alice".into(),
        harness: "claude-code".into(),
        answering_hint: AnsweringMode::SharedContextOnly,
        created_at: Timestamp(1_800_000_000_000),
    };
    let json_share = ShareId::from_timestamp_and_random(1_800_000_000_000, [5; 10]);
    json!([
        vector(
            "wp1-crypto-unit-vector",
            &wp1_share,
            [0x42; 32],
            b"billing-api",
            0xCAFE_BABE_1234_5678
        ),
        vector(
            "share-descriptor-json",
            &json_share,
            [0x17; 32],
            &serde_json::to_vec(&descriptor).unwrap(),
            0x0123_4567_89AB_CDEF,
        ),
    ])
}

#[laravel::test]
fn webcrypto_vectors_match_agentchat_crypto() {
    let expected = expected_vectors();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTORS);
    if std::env::var("AGENTCHAT_UPDATE_VECTORS").as_deref() == Ok("1") {
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&expected).unwrap() + "\n",
        )
        .unwrap();
    }
    let committed: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        committed, expected,
        "regenerate with AGENTCHAT_UPDATE_VECTORS=1 if agentchat-crypto changed on purpose"
    );
}

#[laravel::test]
async fn the_landing_page_is_zero_knowledge_and_locked_down(app: Application) {
    let alice_user = user("alice").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let share = create_share(&app, &alice, ShareOptions::default(), 10).await;

    let response = app.get(format!("/s/{}", share.id)).await;
    response
        .assert_ok()
        .assert_header("referrer-policy", "no-referrer")
        .assert_header("cache-control", "no-store")
        .assert_header("x-frame-options", "DENY")
        .assert_header("x-content-type-options", "nosniff")
        .assert_header_contains("content-security-policy", "default-src 'none'")
        .assert_header_contains("content-security-policy", "script-src 'self'")
        .assert_header_contains("content-security-policy", "connect-src 'self'")
        .assert_header_contains("content-security-policy", "frame-ancestors 'none'")
        .assert_header_missing("set-cookie")
        .assert_see("Alice shared an agent session with you")
        .assert_see_html("<script type=\"module\" src=\"/s-assets/landing.js\"></script>");
    let csp = response
        .header("content-security-policy")
        .unwrap()
        .to_owned();
    assert!(
        !csp.contains("unsafe") && !csp.contains("http") && !csp.contains('*'),
        "{csp}"
    );

    let html = response.text();
    // Every script is first-party, and none is inline-executable.
    for tag in html.split("<script").skip(1) {
        let tag = tag.split('>').next().unwrap();
        assert!(
            tag.contains("src=\"/s-assets/") || tag.contains("type=\"application/json\""),
            "third-party or inline script: <script{tag}>"
        );
    }
    assert!(
        !html.contains("http://") && !html.contains("//cdn"),
        "no third-party origins"
    );
    // The page carries only public props: never the fragment secret or anything derived from it.
    let secret = B64(share.secret.to_vec()).encode();
    for leaked in [
        secret.as_str(),
        &hex::encode(share.secret),
        &hex::encode(share.derived.descriptor_aes_key),
        &B64(share.derived.redeem_token.to_vec()).encode(),
        "billing-api",
    ] {
        assert!(!html.contains(leaked), "landing page leaked {leaked}");
    }
    let props: Value = serde_json::from_str(
        html.split("id=\"share-props\">")
            .nth(1)
            .unwrap()
            .split("</script>")
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(props["share_id"], share.id.as_str());
    assert_eq!(props["server_url"], "https://chat.test");
    assert_eq!(
        props["install_commands"][0]["command"],
        "curl -fsSL https://chat.test/install/unix | sh -s -- --server https://chat.test"
    );

    app.get("/s-assets/landing.js")
        .await
        .assert_ok()
        .assert_header("content-type", "text/javascript; charset=utf-8")
        .assert_see("crypto.subtle")
        .assert_header_missing("set-cookie");
    app.get("/s-assets/landing.css").await.assert_ok();
}

#[laravel::test]
async fn unknown_revoked_and_expired_links_are_404_with_the_same_headers(app: Application) {
    let alice_user = user("alice").await;
    let alice = enroll(&app, &alice_user, "laptop", 1).await;
    let share = create_share(&app, &alice, ShareOptions::default(), 10).await;
    app.get("/s/sh_01J00000000000000000000000")
        .await
        .assert_not_found()
        .assert_header("referrer-policy", "no-referrer")
        .assert_header("cache-control", "no-store");
    app.travel(2.days());
    app.get(format!("/s/{}", share.id))
        .await
        .assert_not_found()
        .assert_see("This link is no longer available")
        .assert_header_contains("content-security-policy", "default-src 'none'");
}

#[laravel::test]
async fn install_manifest_returns_json_without_cookies(app: Application) {
    app.get("/install/manifest")
        .await
        .assert_ok()
        .assert_header("content-type", "application/json; charset=utf-8")
        .assert_header("cache-control", "no-cache")
        .assert_header("x-content-type-options", "nosniff")
        .assert_header_missing("set-cookie")
        .assert_see("\"contract_version\":1")
        .assert_see("\"server_url\":\"https://chat.test\"");
}

#[laravel::test]
async fn install_scripts_have_the_server_url_prefilled(app: Application) {
    for path in ["/install/unix", "/install.sh"] {
        app.get(path)
            .await
            .assert_ok()
            .assert_see("SERVER=\"https://chat.test\"")
            .assert_see("CLI=\"agentchat\"")
            .assert_see("tar -tzf")
            .assert_see("install.json")
            .assert_see("update \"\\$@\"")
            .assert_see("setup --server ${SERVER}")
            .assert_header("content-type", "text/x-shellscript; charset=utf-8");
    }
    app.get("/install.ps1")
        .await
        .assert_ok()
        .assert_see("'https://chat.test'")
        .assert_see("PROCESSOR_ARCHITECTURE")
        .assert_see("SHA256SUMS")
        .assert_see("Get-FileHash")
        .assert_see("setup --server $Server");

    let cmds = app::http::support::install_commands("https://chat.test");
    let win = cmds.iter().find(|c| c.os == "windows").unwrap();
    assert!(
        !win.command.contains("setup --server"),
        "Windows one-liner must not invoke setup twice (install.ps1 already runs setup): {}",
        win.command
    );
}

#[laravel::test]
async fn piped_install_script_prints_setup_next_step_without_crashing(app: Application) {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let script = app.get("/install.sh").await.assert_ok().text().to_owned();
    let dir = tempfile::tempdir().unwrap();
    let stub = dir.path().join("agentchat");
    // If `install.sh` mistakenly tries to `exec agentchat setup` on piped stdin, fail loudly.
    std::fs::write(
        &stub,
        "#!/bin/sh\necho 'must not run setup on piped stdin' >&2\nexit 99\n",
    )
    .unwrap();
    let chmod = Command::new("chmod").arg("+x").arg(&stub).status().unwrap();
    assert!(chmod.success());

    let path_env = format!(
        "{}:{}",
        dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut child = Command::new("sh")
        .args(["-s", "--", "--server", "https://chat.test"])
        .env("HOME", dir.path())
        .env("PATH", path_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "piped install.sh failed: status={:?}, stdout={stdout}, stderr={stderr}",
        output.status
    );
    assert!(
        stdout.contains("agentchat setup --server https://chat.test"),
        "expected next-step command in stdout, got: {stdout}"
    );
}
