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
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

use serde_json::Value;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_agentchat")
}

/// Applies full cross-OS state/config/data/runtime/AppData isolation so tests never touch the
/// host user's live profile (`astra-51`).
fn apply_isolated_env<'a>(cmd: &'a mut Command, home: &Path, state_home: &Path) -> &'a mut Command {
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_STATE_HOME", state_home)
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_RUNTIME_DIR", home.join(".runtime"))
        .env("APPDATA", home.join("AppData/Roaming"))
        .env("LOCALAPPDATA", home.join("AppData/Local"))
}

#[cfg(unix)]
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

    let mut cmd = Command::new(cli_bin());
    apply_isolated_env(&mut cmd, &home, &state_home);
    let out = cmd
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

#[cfg(unix)]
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

    let mut cmd = Command::new(cli_bin());
    apply_isolated_env(&mut cmd, &home, &state_home);
    let out = cmd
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

#[cfg(unix)]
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

    let mut cmd = Command::new(cli_bin());
    apply_isolated_env(&mut cmd, &home, &state_home);
    let out = cmd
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

#[cfg(unix)]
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
    let mut refused_cmd = Command::new(cli_bin());
    apply_isolated_env(&mut refused_cmd, &home, &state_home);
    let refused = refused_cmd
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
    let mut allowed_cmd = Command::new(cli_bin());
    apply_isolated_env(&mut allowed_cmd, &home, &state_home);
    let allowed = allowed_cmd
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

    // Spin up a tiny synchronous HTTP server with a bounded 5s accept deadline (`astra-51`) that
    // redirects `/install/manifest` to non-loopback `http://evil.example.com/`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_thread = thread::spawn(move || {
        for _ in 0..500 {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    let resp = "HTTP/1.1 302 Found\r\nLocation: http://evil.example.com/install/manifest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    fs::write(
        state_app.join("server_url"),
        format!("http://127.0.0.1:{port}\n"),
    )
    .unwrap();

    let mut check_cmd = Command::new(cli_bin());
    apply_isolated_env(&mut check_cmd, &home, &state_home);
    let out = check_cmd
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

#[cfg(unix)]
#[test]
fn quarantine_gc_never_follows_or_deletes_symlinked_quarantine_entry() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let state_home = tmp.path().join("state");
    let bin_dir = tmp.path().join("bin");
    let src_dir = tmp.path().join("release");
    let old_root = bin_dir.join(".agentchat-old");
    let outside = tmp.path().join("outside-target");
    for d in [&home, &state_home, &bin_dir, &src_dir, &old_root, &outside] {
        fs::create_dir_all(d).unwrap();
    }

    // Plant an external directory containing a spoofed `.agentchat-tx` marker and a sentinel file,
    // symlinked inside `<bin_dir>/.agentchat-old/tx-evil` (`astra-05`).
    fs::write(outside.join(".agentchat-tx"), b"tx-evil\n").unwrap();
    fs::write(outside.join("important.txt"), b"must-survive").unwrap();
    symlink(&outside, old_root.join("tx-evil")).unwrap();

    // Also plant an untagged real directory inside `.agentchat-old/`.
    let untagged = old_root.join("tx-not-ours");
    fs::create_dir_all(&untagged).unwrap();
    fs::write(untagged.join("sentinel.txt"), b"keep").unwrap();

    // Seed old + new binaries and run a real update (which runs post-commit quarantine GC).
    for (name, ver) in [("agentchat", "0.117"), ("agentchatd", "0.117")] {
        let p = bin_dir.join(name);
        fs::write(&p, format!("#!/bin/sh\necho '{name} {ver}'\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for (name, ver) in [("agentchat", "9.999"), ("agentchatd", "9.999")] {
        let p = src_dir.join(name);
        fs::write(&p, format!("#!/bin/sh\necho '{name} {ver}'\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(src_dir.join("version.txt"), "9.999\n").unwrap();

    let mut out_cmd = Command::new(cli_bin());
    apply_isolated_env(&mut out_cmd, &home, &state_home);
    let out = out_cmd
        .args([
            "--endpoint",
            &tmp.path().join("run/daemon.sock").to_string_lossy(),
            "update",
            "--from",
        ])
        .arg(&src_dir)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .args(["--no-restart", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read(outside.join("important.txt")).unwrap(),
        b"must-survive",
        "quarantine GC must never follow or delete external symlink targets"
    );
    assert_eq!(
        fs::read(untagged.join("sentinel.txt")).unwrap(),
        b"keep",
        "quarantine GC must never delete untagged directories"
    );
}
