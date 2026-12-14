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
        group: false,
        owner_handle: None,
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
        "curl -fsSL 'https://chat.test/install/unix' | sh -s -- --server 'https://chat.test'"
    );

    app.get("/s-assets/landing.js")
        .await
        .assert_ok()
        .assert_header("content-type", "text/javascript; charset=utf-8")
        .assert_see("crypto.subtle")
        .assert_see("invited you to a group chat:")
        .assert_see("Others who open this link join the same chat.")
        .assert_header_missing("set-cookie");
    app.get("/s-assets/landing.css").await.assert_ok();
}

#[laravel::test]
async fn group_share_landing_page_remains_zero_knowledge(app: Application) {
    let fitz_user = user("fitz").await;
    let fitz = enroll(&app, &fitz_user, "fitz-box", 77).await;
    let (mut body, share) = support::share_request(
        &fitz,
        &ShareOptions {
            label: "Business Automation Plan",
            max_redemptions: 100,
            ..ShareOptions::default()
        },
        78,
    );
    body["group"] = json!(true);
    app.post("/api/v1/shares")
        .token(&fitz.token)
        .json(body)
        .await
        .assert_created();

    let resp = app.get(format!("/s/{}", share.id)).await;
    resp.assert_ok()
        .assert_header("referrer-policy", "no-referrer")
        .assert_header("cache-control", "no-store")
        .assert_header_missing("set-cookie");
    let html = resp.text();
    // Server stays blind to descriptor plaintext and group copy (decoded client-side in landing.js).
    assert!(!html.contains("Business Automation Plan"));
    assert!(!html.contains("invited you to a group chat"));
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
        let resp = app.get(path).await;
        resp.assert_ok()
            .assert_see("SERVER=\"https://chat.test\"")
            .assert_see("CLI=\"agentchat\"")
            .assert_see("DAEMON=\"agentchatd\"")
            .assert_see("URL_SCHEME=\"agentchat\"")
            .assert_see("Exec=${EXEC_CLI} open-url %u")
            .assert_see("tar -tzf")
            .assert_see("tar -tvzf")
            .assert_see("install.json")
            .assert_see("installed_at_ms")
            .assert_see("update --help")
            .assert_header("content-type", "text/x-shellscript; charset=utf-8");
        assert!(
            !resp.text().contains("%h/.local/bin"),
            "desktop entry must not contain systemd %h specifier"
        );
    }
    let ps1 = app.get("/install.ps1").await;
    ps1.assert_ok()
        .assert_see("'https://chat.test'")
        .assert_see("PROCESSOR_ARCHITECTURE")
        .assert_see("SHA256SUMS")
        .assert_see("Get-FileHash -Algorithm SHA256")
        .assert_see("UTF8Encoding($false)")
        .assert_see("installed_at_ms")
        .assert_see("[string[]]$Parts = @(")
        .assert_see("setup --server $Server");

    let cmds = app::http::support::install_commands("https://chat.test");
    let win = cmds.iter().find(|c| c.os == "windows").unwrap();
    assert!(
        !win.command.contains("setup --server"),
        "Windows one-liner must not invoke setup twice (install.ps1 already runs setup): {}",
        win.command
    );
}

#[cfg(unix)]
fn build_tar_gz(dest: &std::path::Path, entries: &[(&str, &str)]) -> String {
    use sha2::{Digest as _, Sha256};
    use std::process::Command;

    let stage = tempfile::tempdir().unwrap();
    for (rel, content) in entries {
        let full = stage.path().join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&full, content).unwrap();
    }
    let mut tar = Command::new("tar");
    tar.arg("-czf").arg(dest).arg("-C").arg(stage.path());
    for (rel, _) in entries {
        tar.arg(rel);
    }
    assert!(tar.status().unwrap().success(), "tar create failed");
    let bytes = std::fs::read(dest).unwrap();
    hex::encode(Sha256::digest(bytes))
}

#[cfg(unix)]
#[laravel::test]
async fn piped_install_script_validates_archives_and_runs_isolated(app: Application) {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let run_script =
        |script: &str, args: &[&str], home: &std::path::Path, stub_bin: &std::path::Path| {
            let mut child = Command::new("sh")
                .args(args)
                .env("HOME", home)
                .env("XDG_CONFIG_HOME", home.join(".config"))
                .env("XDG_DATA_HOME", home.join(".local/share"))
                .env("XDG_STATE_HOME", home.join(".local/state"))
                .env("XDG_CACHE_HOME", home.join(".cache"))
                .env("XDG_RUNTIME_DIR", home.join(".runtime"))
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        stub_bin.display(),
                        std::env::var("PATH").unwrap_or_default()
                    ),
                )
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            if let Err(err) = child.stdin.take().unwrap().write_all(script.as_bytes())
                && err.kind() != std::io::ErrorKind::BrokenPipe
            {
                panic!("failed writing script to sh stdin: {err}");
            }
            child.wait_with_output().unwrap()
        };

    // 1. Default test server has no AGENTCHAT_RELEASES_URL: script must fail cleanly without touching HOME.
    let no_rel_script = app.get("/install.sh").await.assert_ok().text().to_owned();
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home with spaces");
    std::fs::create_dir_all(&home).unwrap();
    let stub_bin = root.path().join("stubs");
    std::fs::create_dir_all(&stub_bin).unwrap();
    let out = run_script(
        &no_rel_script,
        &["-s", "--", "--server", "https://chat.test"],
        &home,
        &stub_bin,
    );
    assert!(
        !out.status.success(),
        "missing releases URL must exit nonzero"
    );
    assert!(!home.join(".local/bin").exists());

    // 2. Reject unsafe --server overrides before any work.
    let rendered = app::http::handlers::web::install::render(
        include_str!("../resources/install/install.sh"),
        "https://chat.test",
        "https://releases.test",
    )
    .unwrap();
    for bad in [
        "https://chat.test;touch /tmp/pwn",
        "https://chat.test'$(id)",
        "http://evil.example",
    ] {
        let out = run_script(&rendered, &["-s", "--", "--server", bad], &home, &stub_bin);
        assert_eq!(out.status.code(), Some(2), "must reject bad server {bad}");
    }

    // 3. Isolated local fixture server via fake `curl` (no network, no real systemctl/xdg-mime).
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let archive_name = format!("agentchat-{os}-{arch}.tar.gz");
    let fixtures = root.path().join("fixtures");
    std::fs::create_dir_all(&fixtures).unwrap();

    // Fake curl reads files from $FIXTURES_DIR/<basename> and logs nothing outside temp.
    let curl_stub = stub_bin.join("curl");
    std::fs::write(
        &curl_stub,
        format!(
            "#!/bin/sh\nset -eu\nout=\"\"\nurl=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -o) out=\"$2\"; shift 2 ;;\n    --proto|--proto-redir) shift 2 ;;\n    -*) shift ;;\n    *) url=\"$1\"; shift ;;\n  esac\ndone\nbase=\"${{url##*/}}\"\nsrc=\"{}/$base\"\n[ -f \"$src\" ] || exit 22\nif [ -n \"$out\" ]; then cp \"$src\" \"$out\"; else cat \"$src\"; fi\n",
            fixtures.display()
        ),
    )
    .unwrap();
    assert!(
        Command::new("chmod")
            .arg("+x")
            .arg(&curl_stub)
            .status()
            .unwrap()
            .success()
    );

    // Fake systemctl & xdg-mime so host services are never touched.
    let service_log = root.path().join("service.log");
    for tool in ["systemctl", "xdg-mime"] {
        let p = stub_bin.join(tool);
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\necho \"{tool} $*\" >> \"{}\"\n",
                service_log.display()
            ),
        )
        .unwrap();
        assert!(
            Command::new("chmod")
                .arg("+x")
                .arg(&p)
                .status()
                .unwrap()
                .success()
        );
    }

    // 3a. Archive missing a required binary must fail BEFORE installing anything or touching services.
    let partial_sum = build_tar_gz(
        &fixtures.join(&archive_name),
        &[("agentchat/agentchat", "#!/bin/sh\necho cli\n")],
    );
    std::fs::write(
        fixtures.join("SHA256SUMS"),
        format!("{partial_sum}  {archive_name}\n"),
    )
    .unwrap();
    let partial_out = run_script(
        &rendered,
        &["-s", "--", "--server", "https://custom.example"],
        &home,
        &stub_bin,
    );
    assert!(
        !partial_out.status.success(),
        "missing required binaries must fail"
    );
    assert!(!home.join(".local/bin/agentchat").exists());
    assert!(!service_log.exists());

    // 3b. Valid nested archive installs all binaries, writes quoted updater & desktop entry without %h,
    //     and prints next-step command preserving custom --server.
    let valid_sum = build_tar_gz(
        &fixtures.join(&archive_name),
        &[
            ("agentchat/agentchat", "#!/bin/sh\necho cli\n"),
            ("agentchat/agentchatd", "#!/bin/sh\necho daemon\n"),
            ("agentchat/agentchat-mcp", "#!/bin/sh\necho mcp\n"),
            (
                "agentchat/agentchat-install",
                "#!/bin/sh\necho 'must not run interactive setup on piped stdin' >&2\nexit 99\n",
            ),
        ],
    );
    std::fs::write(
        fixtures.join("SHA256SUMS"),
        format!("{valid_sum}  {archive_name}\n"),
    )
    .unwrap();
    let ok_out = run_script(
        &rendered,
        &["-s", "--", "--server", "https://custom.example"],
        &home,
        &stub_bin,
    );
    let stdout = String::from_utf8_lossy(&ok_out.stdout);
    let stderr = String::from_utf8_lossy(&ok_out.stderr);
    assert!(
        ok_out.status.success(),
        "nested install failed: status={:?}, stdout={stdout}, stderr={stderr}",
        ok_out.status
    );
    assert!(home.join(".local/bin/agentchat").exists());
    assert!(home.join(".local/bin/agentchatd").exists());
    assert!(home.join(".local/bin/agentchat-mcp").exists());
    assert!(home.join(".local/bin/agentchat-install").exists());
    assert!(
        stdout.contains("--server 'https://custom.example'"),
        "expected custom --server in next-step stdout, got: {stdout}"
    );
    let updater = std::fs::read_to_string(home.join(".local/bin/agentchat-update")).unwrap();
    assert!(updater.contains("SERVER='https://custom.example'"));
    assert!(updater.contains("update --help"));
    assert!(!updater.contains("sh -c"));
    // Receipt and server_url mirror live in XDG state dir on both Linux and macOS.
    let state_dir = home.join(".local/state/agent-chat");
    let receipt_raw = std::fs::read_to_string(state_dir.join("install.json")).unwrap();
    let receipt: Value = serde_json::from_str(&receipt_raw).unwrap();
    assert_eq!(receipt["receipt_version"], 1);
    assert_eq!(receipt["server_url"], "https://custom.example");
    assert!(receipt["installed_at_ms"].as_u64().unwrap_or(0) > 0);
    let srv_mirror = std::fs::read_to_string(state_dir.join("server_url")).unwrap();
    assert_eq!(srv_mirror.trim(), "https://custom.example");
    if os == "linux" {
        let desktop = std::fs::read_to_string(
            home.join(".local/share/applications/agentchat-url-handler.desktop"),
        )
        .unwrap();
        assert!(!desktop.contains("%h"));
        assert!(desktop.contains("home with spaces/.local/bin/agentchat\" open-url %u"));
    }
}
