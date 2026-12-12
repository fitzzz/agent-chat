#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "adversarial CLI integration tests assert loudly"
)]

//! End-to-end adversarial CLI tests for `agentchat update`.

use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::process::Command;
use std::thread;

use serde_json::Value;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_agentchat")
}

#[test]
fn mutating_update_refused_when_live_confine_marker_exists() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_home = tmp.path().join("state");
    let run_dir = tmp.path().join("run");
    let confine_dir = run_dir.join("confine");
    let src_dir = tmp.path().join("release");
    let bin_dir = tmp.path().join("bin");
    for d in [&home, &state_home, &confine_dir, &src_dir, &bin_dir] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(
        confine_dir.join("active.json"),
        r#"{"expires_at":9999999999999}"#,
    )
    .unwrap();
    fs::write(
        src_dir.join("agentchat"),
        "#!/bin/sh\necho 'agentchat 9.999'\n",
    )
    .unwrap();
    fs::write(src_dir.join("version.txt"), "9.999\n").unwrap();

    let out = Command::new(cli_bin())
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state_home)
        .args(["--endpoint", &run_dir.join("daemon.sock").to_string_lossy()])
        .args(["update", "--from"])
        .arg(&src_dir)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .args(["--no-restart", "--yes"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("confined peer turn"),
        "expected confine refusal, got: {stderr}"
    );
}

#[test]
fn concurrent_update_blocked_by_self_update_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_home = tmp.path().join("state");
    let locks_dir = state_home.join("agent-chat").join("locks");
    let src_dir = tmp.path().join("release");
    let bin_dir = tmp.path().join("bin");
    for d in [&home, &locks_dir, &src_dir, &bin_dir] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(
        src_dir.join("agentchat"),
        "#!/bin/sh\necho 'agentchat 9.999'\n",
    )
    .unwrap();
    fs::write(src_dir.join("version.txt"), "9.999\n").unwrap();

    // Hold exclusive advisory lock in the test process.
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(locks_dir.join("self-update.lock"))
        .unwrap();
    lock_file.try_lock().unwrap();

    let out = Command::new(cli_bin())
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state_home)
        .args([
            "--endpoint",
            &tmp.path().join("run/daemon.sock").to_string_lossy(),
        ])
        .args(["update", "--from"])
        .arg(&src_dir)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .args(["--no-restart", "--yes"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("already running"),
        "expected lock contention error, got: {stderr}"
    );
}

#[test]
fn pre_swap_smoke_check_failure_leaves_live_binaries_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_home = tmp.path().join("state");
    let src_dir = tmp.path().join("release");
    let bin_dir = tmp.path().join("bin");
    for d in [&home, &state_home, &src_dir, &bin_dir] {
        fs::create_dir_all(d).unwrap();
    }

    let original = b"#!/bin/sh\necho 'agentchat 0.117'\n";
    fs::write(bin_dir.join("agentchat"), original).unwrap();
    // Broken new binary exits 1 on `--version`.
    fs::write(src_dir.join("agentchat"), "#!/bin/sh\nexit 1\n").unwrap();
    fs::write(src_dir.join("version.txt"), "9.999\n").unwrap();

    let out = Command::new(cli_bin())
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state_home)
        .args([
            "--endpoint",
            &tmp.path().join("run/daemon.sock").to_string_lossy(),
        ])
        .args(["update", "--from"])
        .arg(&src_dir)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .args(["--no-restart", "--yes"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("smoke check failed"),
        "expected smoke check error, got: {stderr}"
    );
    assert_eq!(fs::read(bin_dir.join("agentchat")).unwrap(), original);
}

#[test]
fn downgrade_refused_with_force_and_allowed_only_with_allow_downgrade() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_home = tmp.path().join("state");
    let src_dir = tmp.path().join("release");
    let bin_dir = tmp.path().join("bin");
    for d in [&home, &state_home, &src_dir, &bin_dir] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(
        src_dir.join("agentchat"),
        "#!/bin/sh\necho 'agentchat 0.100'\n",
    )
    .unwrap();
    fs::write(src_dir.join("version.txt"), "0.100\n").unwrap();

    // `--force` alone MUST refuse downgrading from current RELEASE_VERSION to 0.100.
    let refused = Command::new(cli_bin())
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state_home)
        .args([
            "--endpoint",
            &tmp.path().join("run/daemon.sock").to_string_lossy(),
        ])
        .args(["update", "--from"])
        .arg(&src_dir)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .args(["--force", "--no-restart", "--yes"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("refusing downgrade"),
        "expected anti-downgrade refusal, got: {stderr}"
    );

    // Explicit `--allow-downgrade` permits installing 0.100.
    let allowed = Command::new(cli_bin())
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state_home)
        .args([
            "--endpoint",
            &tmp.path().join("run/daemon.sock").to_string_lossy(),
        ])
        .args(["update", "--from"])
        .arg(&src_dir)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .args(["--allow-downgrade", "--no-restart", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(
        allowed.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    let report: Value = serde_json::from_slice(&allowed.stdout).unwrap();
    assert_eq!(report["status"], "updated");
    assert_eq!(report["latest_version"], "0.100");
}

#[test]
fn stopped_self_hosted_server_url_file_discovers_without_cloud_leak_and_blocks_bad_redirect() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_home = tmp.path().join("state");
    let state_app = state_home.join("agent-chat");
    let bin_dir = tmp.path().join("bin");
    for d in [&home, &state_app, &bin_dir] {
        fs::create_dir_all(d).unwrap();
    }

    // Spin up a tiny synchronous HTTP server that redirects `/install/manifest` to non-loopback `http://evil.example.com/`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_thread = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://evil.example.com/install/manifest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    fs::write(
        state_app.join("server_url"),
        format!("http://127.0.0.1:{port}\n"),
    )
    .unwrap();

    let out = Command::new(cli_bin())
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state_home)
        .args([
            "--endpoint",
            &tmp.path().join("run/daemon.sock").to_string_lossy(),
        ])
        .args(["update", "--check", "--bin-dir"])
        .arg(&bin_dir)
        .output()
        .unwrap();
    let _ = srv_thread.join();

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing redirect to plain http:// non-loopback host")
            || stderr.contains("redirect"),
        "expected redirect policy rejection without cloud fallback, got: {stderr}"
    );
}
