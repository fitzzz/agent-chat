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

/// Applies full cross-OS state/config/data/runtime/AppData isolation to a CLI subprocess so tests
/// never read or mutate the host user's live profile (`astra-51`).
#[cfg(unix)]
fn apply_isolated_env<'a>(
    cmd: &'a mut Command,
    home: &std::path::Path,
    state_home: &std::path::Path,
) -> &'a mut Command {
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

#[cfg(unix)]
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
    let mut check_cmd = Command::new(cli_bin());
    apply_isolated_env(&mut check_cmd, &home, &state_home);
    let check = check_cmd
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
    let mut no_yes_cmd = Command::new(cli_bin());
    apply_isolated_env(&mut no_yes_cmd, &home, &state_home);
    let no_yes = no_yes_cmd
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
    let mut apply_cmd = Command::new(cli_bin());
    apply_isolated_env(&mut apply_cmd, &home, &state_home);
    let apply = apply_cmd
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
    let mut rb_cmd = Command::new(cli_bin());
    apply_isolated_env(&mut rb_cmd, &home, &state_home);
    let rb = rb_cmd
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

#[cfg(unix)]
#[test]
fn real_update_apply_clients_preserves_claude_channel_and_runs_when_up_to_date() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let config_home = tmp.path().join("config");
    let state_home = tmp.path().join("state");
    let src_dir = tmp.path().join("release");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&config_home).unwrap();
    fs::create_dir_all(&state_home).unwrap();
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    // Seed an executable `agentchat-mcp` in `bin_dir` and a Claude binary stub on PATH
    // so `agentchat clients apply --enable claude --claude-channel --yes` installs a real
    // `.claude.json` entry under `mcpServers["agent-chat"]`.
    let mcp_stub = bin_dir.join("agentchat-mcp");
    fs::write(&mcp_stub, b"#!/bin/sh\necho 'agentchat-mcp 9.999'\n").unwrap();
    fs::set_permissions(&mcp_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let claude_stub = bin_dir.join("claude");
    fs::write(&claude_stub, b"#!/bin/sh\necho '2.1.340 (Claude Code)'\n").unwrap();
    fs::set_permissions(&claude_stub, fs::Permissions::from_mode(0o755)).unwrap();

    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // 1. Configure Claude via the real `agentchat clients apply --enable claude --claude-channel --yes`.
    let seed = Command::new(cli_bin())
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &config_home)
        .env("XDG_STATE_HOME", &state_home)
        .env("PATH", &path_env)
        .args([
            "clients",
            "apply",
            "--enable",
            "claude",
            "--claude-channel",
            "--yes",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        seed.status.success(),
        "clients apply stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&seed.stderr),
        String::from_utf8_lossy(&seed.stdout)
    );
    let claude_json_path = home.join(".claude.json");
    let before: Value = serde_json::from_slice(&fs::read(&claude_json_path).unwrap()).unwrap();
    let before_args = before["mcpServers"]["agent-chat"]["args"]
        .as_array()
        .expect("Claude config must store mcpServers[\"agent-chat\"].args");
    assert!(
        before_args
            .iter()
            .any(|v| v.as_str() == Some("--claude-channel")),
        "seeded .claude.json must contain --claude-channel: {before}"
    );

    // 2. Introduce intentional drift in `.claude.json` (remove a hook or tweak command path while
    //    preserving `--claude-channel`) so drift repair has real work to do.
    let mut drifted = before.clone();
    drifted["mcpServers"]["agent-chat"]["command"] = serde_json::json!("/stale/path/agentchat-mcp");
    fs::write(
        &claude_json_path,
        serde_json::to_vec_pretty(&drifted).unwrap(),
    )
    .unwrap();

    // 3. Prepare local release dir whose `agentchat` wrapper prints `agentchat 9.999` on `--version`
    //    and delegates all other subcommands (`clients plan/apply`) to the real compiled CLI binary.
    let cli_wrapper = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'agentchat 9.999'; exit 0; fi\nexec '{}' \"$@\"\n",
        cli_bin()
    );
    let daemon_stub = b"#!/bin/sh\necho 'agentchatd 9.999'\n";
    let mcp_new_stub = b"#!/bin/sh\necho 'agentchat-mcp 9.999'\n";
    fs::write(src_dir.join("agentchat"), &cli_wrapper).unwrap();
    fs::write(src_dir.join("agentchatd"), daemon_stub).unwrap();
    fs::write(src_dir.join("agentchat-mcp"), mcp_new_stub).unwrap();
    fs::write(src_dir.join("version.txt"), "9.999\n").unwrap();
    for name in ["agentchat", "agentchatd", "agentchat-mcp"] {
        fs::set_permissions(src_dir.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }

    // 4. Run real `agentchat update --from <src_dir> --apply-clients --no-restart --yes --json`.
    let mut upd_cmd = Command::new(cli_bin());
    apply_isolated_env(&mut upd_cmd, &home, &state_home);
    let upd = upd_cmd
        .env("XDG_CONFIG_HOME", &config_home)
        .env("PATH", &path_env)
        .args([
            "--endpoint",
            &tmp.path().join("run/daemon.sock").to_string_lossy(),
            "update",
            "--from",
        ])
        .arg(&src_dir)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .args(["--apply-clients", "--no-restart", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(
        upd.status.success(),
        "update stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&upd.stderr),
        String::from_utf8_lossy(&upd.stdout)
    );
    let upd_json: Value = serde_json::from_slice(&upd.stdout).unwrap();
    assert_eq!(upd_json["status"], "updated");
    assert_eq!(upd_json["clients_applied"], true);

    // `--claude-channel` MUST survive under `mcpServers["agent-chat"]` (`fable-01`, `astra-16`, `carbon-03`)!
    let after: Value = serde_json::from_slice(&fs::read(&claude_json_path).unwrap()).unwrap();
    let after_args = after["mcpServers"]["agent-chat"]["args"]
        .as_array()
        .expect("Claude config must still contain mcpServers[\"agent-chat\"].args");
    assert!(
        after_args
            .iter()
            .any(|v| v.as_str() == Some("--claude-channel")),
        "update --apply-clients stripped --claude-channel: {after}"
    );
    assert_eq!(
        after["mcpServers"]["agent-chat"]["command"].as_str(),
        Some(bin_dir.join("agentchat-mcp").to_string_lossy().as_ref()),
        "drift repair must have restored agentchat-mcp path: {after}"
    );

    // 5. Re-introduce drift while already on the exact same version (`9.999` == current receipt)
    //    and confirm `update --from <same> --apply-clients --yes` STILL applies drift (`fable-21`, `astra-17`)!
    let mut drifted_again = after.clone();
    drifted_again["mcpServers"]["agent-chat"]["command"] =
        serde_json::json!("/stale/again/agentchat-mcp");
    fs::write(
        &claude_json_path,
        serde_json::to_vec_pretty(&drifted_again).unwrap(),
    )
    .unwrap();

    // Use matching `version.txt` = `9.999` (the installed receipt version) so `AST-014`
    // compares against the installed receipt (`9.999`) rather than the invoking binary's
    // compiled `RELEASE_VERSION`, exercising the `up_to_date` + `--apply-clients` path cleanly!
    let same_ver_src = tmp.path().join("release-same");
    fs::create_dir_all(&same_ver_src).unwrap();
    let current_ver = "9.999";
    let same_cli_wrapper = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'agentchat {current_ver}'; exit 0; fi\nexec '{}' \"$@\"\n",
        cli_bin()
    );
    fs::write(same_ver_src.join("agentchat"), &same_cli_wrapper).unwrap();
    fs::write(
        same_ver_src.join("agentchatd"),
        format!("#!/bin/sh\necho 'agentchatd {current_ver}'\n"),
    )
    .unwrap();
    fs::write(
        same_ver_src.join("agentchat-mcp"),
        format!("#!/bin/sh\necho 'agentchat-mcp {current_ver}'\n"),
    )
    .unwrap();
    fs::write(same_ver_src.join("version.txt"), format!("{current_ver}\n")).unwrap();
    for name in ["agentchat", "agentchatd", "agentchat-mcp"] {
        fs::set_permissions(same_ver_src.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }

    let mut same_upd_cmd = Command::new(cli_bin());
    apply_isolated_env(&mut same_upd_cmd, &home, &state_home);
    let same_upd = same_upd_cmd
        .env("XDG_CONFIG_HOME", &config_home)
        .env("PATH", &path_env)
        .args([
            "--endpoint",
            &tmp.path().join("run/daemon.sock").to_string_lossy(),
            "update",
            "--from",
        ])
        .arg(&same_ver_src)
        .arg("--bin-dir")
        .arg(&bin_dir)
        .args(["--apply-clients", "--no-restart", "--yes", "--json"])
        .output()
        .unwrap();
    assert!(
        same_upd.status.success(),
        "up_to_date --apply-clients stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&same_upd.stderr),
        String::from_utf8_lossy(&same_upd.stdout)
    );
    let same_json: Value = serde_json::from_slice(&same_upd.stdout).unwrap();
    assert_eq!(same_json["status"], "up_to_date");
    assert_eq!(same_json["clients_applied"], true);
    let repaired: Value = serde_json::from_slice(&fs::read(&claude_json_path).unwrap()).unwrap();
    assert_eq!(
        repaired["mcpServers"]["agent-chat"]["command"].as_str(),
        Some(bin_dir.join("agentchat-mcp").to_string_lossy().as_ref())
    );
    assert!(
        repaired["mcpServers"]["agent-chat"]["args"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("--claude-channel")),
        "up_to_date --apply-clients must also preserve --claude-channel"
    );
}
