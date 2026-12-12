#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests assert loudly"
)]

//! End-to-end CLI binary tests for `agentchat update` and `agentchat --version`.

use std::fs;
use std::process::Command;

use serde_json::Value;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_agentchat")
}

#[test]
fn cli_version_matches_installer_version_txt() {
    let expected = include_str!("../../installer/version.txt").trim();
    assert_eq!(agentchat_brand::RELEASE_VERSION, expected);
    for flag in ["--version", "-V"] {
        let out = Command::new(cli_bin()).arg(flag).output().unwrap();
        assert!(
            out.status.success(),
            "flag {flag} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout.trim(), format!("agentchat {expected}"));
    }
}

#[test]
fn update_from_local_dir_check_install_and_rollback_json() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_home = tmp.path().join("state");
    let src_dir = tmp.path().join("release");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&state_home).unwrap();
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let suffix = std::env::consts::EXE_SUFFIX;
    let cli_name = format!("agentchat{suffix}");
    let daemon_name = format!("agentchatd{suffix}");
    let old_cli = b"#!/bin/sh\necho 'agentchat 0.117'\n";
    let old_daemon = b"#!/bin/sh\necho 'agentchatd 0.117'\n";
    fs::write(bin_dir.join(&cli_name), old_cli).unwrap();
    fs::write(bin_dir.join(&daemon_name), old_daemon).unwrap();

    let new_cli = b"#!/bin/sh\necho 'agentchat 9.999'\n";
    let new_daemon = b"#!/bin/sh\necho 'agentchatd 9.999'\n";
    fs::write(src_dir.join(&cli_name), new_cli).unwrap();
    fs::write(src_dir.join(&daemon_name), new_daemon).unwrap();
    fs::write(src_dir.join("version.txt"), "9.999\n").unwrap();

    // 1. `--check` does not write into `bin_dir` or `state_home`.
    let check = Command::new(cli_bin())
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state_home)
        .args([
            "--endpoint",
            &tmp.path().join("run/daemon.sock").to_string_lossy(),
        ])
        .args(["update", "--check", "--from"])
        .arg(&src_dir)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let check_json: Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(check_json["contract_version"], 1);
    assert_eq!(check_json["status"], "update_available");
    assert_eq!(check_json["latest_version"], "9.999");
    assert_eq!(check_json["applied"], false);
    assert_eq!(fs::read(bin_dir.join(&cli_name)).unwrap(), old_cli);

    // 2. Non-interactive override without `--yes` is refused by TTY gate!
    let no_yes = Command::new(cli_bin())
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
        .args(["--no-restart", "--json"])
        .output()
        .unwrap();
    assert!(!no_yes.status.success());
    let stderr = String::from_utf8_lossy(&no_yes.stderr);
    assert!(
        stderr.contains("needs an interactive terminal"),
        "expected NeedsTty gate, got: {stderr}"
    );

    // 3. Real local update with `--yes` smoke-checks and swaps binaries atomically.
    let apply = Command::new(cli_bin())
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
        .args(["--no-restart", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(
        apply.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let apply_json: Value = serde_json::from_slice(&apply.stdout).unwrap();
    assert_eq!(apply_json["contract_version"], 1);
    assert_eq!(apply_json["status"], "updated");
    assert_eq!(apply_json["applied"], true);
    assert_eq!(fs::read(bin_dir.join(&cli_name)).unwrap(), new_cli);
    assert_eq!(fs::read(bin_dir.join(&daemon_name)).unwrap(), new_daemon);

    // 4. Explicit `--rollback` restores the exact previous binaries!
    let rb = Command::new(cli_bin())
        .env("HOME", &home)
        .env("XDG_STATE_HOME", &state_home)
        .args([
            "--endpoint",
            &tmp.path().join("run/daemon.sock").to_string_lossy(),
        ])
        .args(["update", "--rollback", "--bin-dir"])
        .arg(&bin_dir)
        .args(["--no-restart", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(
        rb.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&rb.stderr)
    );
    let rb_json: Value = serde_json::from_slice(&rb.stdout).unwrap();
    assert_eq!(rb_json["status"], "rolled_back");
    assert_eq!(rb_json["applied"], true);
    assert_eq!(fs::read(bin_dir.join(&cli_name)).unwrap(), old_cli);
    assert_eq!(fs::read(bin_dir.join(&daemon_name)).unwrap(), old_daemon);
}

#[test]
fn update_refuses_plain_http_non_loopback_server() {
    let out = Command::new(cli_bin())
        .args(["update", "--check", "--server", "http://example.com"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing plain http://"),
        "expected HTTPS refusal, got: {stderr}"
    );
}
