//! End-to-end integration tests for `agentchat clients {list,plan,apply,rollback}`,
//! `agentchat setup --client`, and `agentchat doctor --json`.
//!
//! Integration tests under `tests/` are unscanned by Rule A6, so Unix symlink, file-mode (`0600`),
//! read-only target, and shim-safe binary probe tests live cleanly here.
#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests fail loudly"
)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

struct TestEnv {
    root: PathBuf,
    home: PathBuf,
    xdg_config: PathBuf,
    xdg_state: PathBuf,
    xdg_data: PathBuf,
    xdg_cache: PathBuf,
    work: PathBuf,
    bin_dir: PathBuf,
}

impl TestEnv {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "agentchat-cli-clients-it-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let xdg_config = root.join("xdg-config");
        let xdg_state = root.join("xdg-state");
        let xdg_data = root.join("xdg-data");
        let xdg_cache = root.join("xdg-cache");
        let work = root.join("work");
        let bin_dir = root.join("bin");
        for d in [
            &home,
            &xdg_config,
            &xdg_state,
            &xdg_data,
            &xdg_cache,
            &work,
            &bin_dir,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        Self {
            root,
            home,
            xdg_config,
            xdg_state,
            xdg_data,
            xdg_cache,
            work,
            bin_dir,
        }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_agentchat"));
        c.args(args)
            .current_dir(&self.work)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env("XDG_STATE_HOME", &self.xdg_state)
            .env("XDG_DATA_HOME", &self.xdg_data)
            .env("XDG_CACHE_HOME", &self.xdg_cache)
            .env("PATH", &self.bin_dir)
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CODEX_HOME")
            .env_remove("GEMINI_CLI_HOME")
            .env_remove("CURSOR_CONFIG_DIR")
            .env_remove("OPENCODE_CONFIG")
            .env_remove("OPENCODE_CONFIG_DIR")
            .env_remove("ANTIGRAVITY_GEMINI_DIR")
            .env_remove("ANTIGRAVITY_CONFIG_REL_DIR")
            .env_remove("AGENTCHAT_ENDPOINT")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    fn run_with_stdin(&self, args: &[&str], stdin_bytes: &[u8]) -> Output {
        let mut child = self.cmd(args).stdin(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[cfg(unix)]
fn write_executable_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn clients_json_lifecycle_list_plan_apply_stale_cas_and_rollback() {
    let env = TestEnv::new("lifecycle");
    let claude_mcp = env.home.join(".claude.json");
    let codex_toml = env.home.join(".codex").join("config.toml");
    std::fs::create_dir_all(codex_toml.parent().unwrap()).unwrap();

    let orig_claude = "{\n  \"unrelated\": 1.0000,\n  \"mcpServers\": {\n    \"other\": {\n      \"command\": \"foo\",\n      \"env\": {\n        \"API_KEY\": \"CANARY_SECRET_TOKEN\"\n      }\n    }\n  }\n}\n";
    let orig_codex = "# User comment\nmodel = \"o3\"\n\n[sandbox]\nmode = { read_only = true }\n";
    std::fs::write(&claude_mcp, orig_claude).unwrap();
    std::fs::write(&codex_toml, orig_codex).unwrap();

    // 1. `clients list --json`
    let list_out = env.run(&["clients", "list", "--json"]);
    assert_eq!(
        list_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_doc: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_doc["contract_version"], 1);
    assert_eq!(list_doc["clients"].as_array().unwrap().len(), 7);

    // 2. `clients plan --enable claude,codex --json` never leaks canary secret!
    let plan_out = env.run(&["clients", "plan", "--enable", "claude,codex", "--json"]);
    assert_eq!(
        plan_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_text = String::from_utf8(plan_out.stdout.clone()).unwrap();
    assert!(
        !plan_text.contains("CANARY_SECRET_TOKEN"),
        "secret leaked into plan JSON!"
    );
    let plan_doc: Value = serde_json::from_str(&plan_text).unwrap();
    assert_eq!(plan_doc["contract_version"], 1);
    assert_eq!(plan_doc["has_blocked"], false);
    assert_eq!(plan_doc["edits"].as_array().unwrap().len(), 4);

    // 3. TOCTOU stale-plan conflict: modify file on disk after planning, then apply stale plan.
    let modified_claude = orig_claude.replace("1.0000", "2.0000");
    std::fs::write(&claude_mcp, &modified_claude).unwrap();
    let stale_apply = env.run_with_stdin(
        &["clients", "apply", "--plan-stdin", "--yes", "--json"],
        plan_text.as_bytes(),
    );
    assert_ne!(stale_apply.status.code(), Some(0));
    let stale_err = String::from_utf8_lossy(&stale_apply.stderr);
    assert!(stale_err.contains("stale plan"), "stderr={stale_err}");
    // Nothing on disk was touched by the aborted stale plan.
    assert_eq!(
        std::fs::read_to_string(&claude_mcp).unwrap(),
        modified_claude
    );
    assert_eq!(std::fs::read_to_string(&codex_toml).unwrap(), orig_codex);

    // Restore original and re-plan cleanly.
    std::fs::write(&claude_mcp, orig_claude).unwrap();
    let fresh_plan = env.run(&["clients", "plan", "--enable", "claude,codex", "--json"]);
    assert_eq!(fresh_plan.status.code(), Some(0));

    // 4. `clients apply --plan-stdin --yes --json` commits atomically with state-dir backup.
    let apply_out = env.run_with_stdin(
        &["clients", "apply", "--plan-stdin", "--yes", "--json"],
        &fresh_plan.stdout,
    );
    assert_eq!(
        apply_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_doc: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
    assert_eq!(apply_doc["contract_version"], 1);
    let tx_id = apply_doc["tx_id"].as_str().unwrap().to_string();
    assert!(!tx_id.is_empty());
    // Unrelated float and TOML comments preserved byte-for-byte!
    let updated_claude = std::fs::read_to_string(&claude_mcp).unwrap();
    assert!(updated_claude.contains("\"unrelated\": 1.0000"));
    let updated_codex = std::fs::read_to_string(&codex_toml).unwrap();
    assert!(updated_codex.contains("# User comment"));
    assert!(updated_codex.contains("mode = { read_only = true }"));
    // No sibling .bak files!
    assert!(!env.home.join(".claude.json.bak").exists());
    assert!(!env.home.join(".codex").join("config.toml.bak").exists());

    // 5. `clients rollback <tx_id> --json` restores originals byte-for-byte and removes newly created files!
    let rb_out = env.run(&["clients", "rollback", &tx_id, "--json"]);
    assert_eq!(
        rb_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&rb_out.stderr)
    );
    let rb_doc: Value = serde_json::from_slice(&rb_out.stdout).unwrap();
    assert_eq!(rb_doc["contract_version"], 1);
    assert_eq!(std::fs::read_to_string(&claude_mcp).unwrap(), orig_claude);
    assert_eq!(std::fs::read_to_string(&codex_toml).unwrap(), orig_codex);
    assert!(!env.home.join(".claude").join("settings.json").exists());
    assert!(!env.home.join(".codex").join("hooks.json").exists());
}

#[test]
fn setup_and_doctor_parity_on_zero_byte_bom_utf16_wrong_root_and_jsonc() {
    let env = TestEnv::new("parity");

    // 1. 0-byte file: both setup and doctor treat as empty / non-error.
    let cursor_mcp = env.home.join(".cursor").join("mcp.json");
    std::fs::create_dir_all(cursor_mcp.parent().unwrap()).unwrap();
    std::fs::write(&cursor_mcp, b"").unwrap();
    let dry = env.run(&["setup", "--client", "cursor", "--dry-run"]);
    assert_eq!(dry.status.code(), Some(0));

    // 2. Non-object root (`[1, 2, 3]`): BOTH `clients plan` AND `doctor --json` report wrong_root!
    std::fs::write(&cursor_mcp, "[1, 2, 3]").unwrap();
    let bad_plan = env.run(&["clients", "plan", "--enable", "cursor", "--json"]);
    assert_ne!(bad_plan.status.code(), Some(0));
    let doc_out = env.run(&["doctor", "--json"]);
    // Daemon isn't running so exit is non-zero, stdout is pure valid JSON!
    let doc: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc["contract_version"], 1);
    let cursor_findings: Vec<&Value> = doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["harness"] == "cursor")
        .collect();
    assert!(
        cursor_findings
            .iter()
            .any(|f| f["code"] == "wrong_root" && f["ok"] == false),
        "findings={cursor_findings:?}"
    );

    // 3. UTF-16LE file rejected by BOTH `clients plan` and `doctor --json` without mutating bytes!
    let utf16_bytes = [0xFFu8, 0xFE, b'{', 0, b'}', 0];
    std::fs::write(&cursor_mcp, utf16_bytes).unwrap();
    let utf16_plan = env.run(&["clients", "plan", "--enable", "cursor", "--json"]);
    assert_ne!(utf16_plan.status.code(), Some(0));
    assert_eq!(std::fs::read(&cursor_mcp).unwrap(), utf16_bytes);
    let doc_out2 = env.run(&["doctor", "--json"]);
    let doc2: Value = serde_json::from_slice(&doc_out2.stdout).unwrap();
    assert!(
        doc2["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["harness"] == "cursor" && f["code"] == "unsupported_encoding"),
        "findings={}",
        doc2["findings"]
    );

    // 4. UTF-8 BOM + CRLF + JSONC comments + trailing comma + float preserved across install and --remove!
    let orig_jsonc = "\u{FEFF}{\r\n  // user comment\r\n  \"keepFloat\": 3.1400, /* block */\r\n  \"mcpServers\": {\r\n    \"sibling\": {\"command\": \"sib\"},\r\n  }\r\n}\r\n";
    std::fs::write(&cursor_mcp, orig_jsonc).unwrap();
    let install = env.run(&["setup", "--client", "cursor", "--yes", "--json"]);
    assert_eq!(
        install.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&install.stderr)
    );
    let after_install = std::fs::read_to_string(&cursor_mcp).unwrap();
    assert!(after_install.starts_with('\u{FEFF}'));
    assert!(after_install.contains("// user comment\r\n"));
    assert!(after_install.contains("\"keepFloat\": 3.1400, /* block */\r\n"));

    let remove = env.run(&["setup", "--client", "cursor", "--remove", "--yes", "--json"]);
    assert_eq!(remove.status.code(), Some(0));
    let after_remove = std::fs::read_to_string(&cursor_mcp).unwrap();
    assert!(after_remove.starts_with('\u{FEFF}'));
    assert!(after_remove.contains("// user comment\r\n"));
    assert!(after_remove.contains("\"keepFloat\": 3.1400, /* block */\r\n"));
    assert!(!after_remove.contains("agent-chat"));
}

#[test]
fn setup_flag_validation_and_tty_guards() {
    let env = TestEnv::new("guards");
    // `--dry-run`, `--remove`, `--yes` without `--client` must fail with usage error (exit 2).
    for flag in ["--dry-run", "--remove", "--yes", "--json"] {
        let out = env.run(&["setup", flag]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "flag {flag} should exit 2, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // `--dry-run` + `--server` must be rejected (never starts daemon or pairing).
    let out = env.run(&[
        "setup",
        "--client",
        "cursor",
        "--dry-run",
        "--server",
        "https://example.com",
    ]);
    assert_eq!(out.status.code(), Some(2));
    // Bare `setup` without TTY exits 2 (Law L9).
    let bare = env.run(&["setup"]);
    assert_eq!(bare.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn unix_symlink_preservation_dangling_refusal_readonly_block_and_0600_mode() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let env = TestEnv::new("unix-fs");
    let dotfiles = env.root.join("dotfiles");
    std::fs::create_dir_all(&dotfiles).unwrap();

    // 1. Writable symlink + 0600 permissions: symlink stays a symlink AND 0600 mode is preserved!
    let real_claude = dotfiles.join("claude.json");
    std::fs::write(&real_claude, "{\n  \"existing\": true\n}\n").unwrap();
    std::fs::set_permissions(&real_claude, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link_claude = env.home.join(".claude.json");
    symlink(&real_claude, &link_claude).unwrap();

    let plan_out = env.run(&["clients", "plan", "--enable", "claude", "--json"]);
    assert_eq!(plan_out.status.code(), Some(0));
    let plan_doc: Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    let mcp_edit = plan_doc["edits"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"].as_str().unwrap().ends_with(".claude.json"))
        .unwrap();
    assert!(mcp_edit["symlink_target"].as_str().is_some());

    let apply_out = env.run(&["clients", "apply", "--enable", "claude", "--yes", "--json"]);
    assert_eq!(
        apply_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    // Symlink MUST still be a symlink!
    assert!(
        std::fs::symlink_metadata(&link_claude)
            .unwrap()
            .file_type()
            .is_symlink(),
        "symlink was detached!"
    );
    // Real target updated AND mode is still 0600!
    let mode = std::fs::metadata(&real_claude)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "permissions downgraded from 0600 to {mode:o}");
    assert!(
        std::fs::read_to_string(&real_claude)
            .unwrap()
            .contains("agent-chat")
    );

    // 2. Dangling symlink: refused cleanly, never treated as new file.
    let dangling_cursor = env.home.join(".cursor").join("mcp.json");
    std::fs::create_dir_all(dangling_cursor.parent().unwrap()).unwrap();
    symlink(dotfiles.join("does-not-exist.json"), &dangling_cursor).unwrap();
    let dangling_plan = env.run(&["clients", "plan", "--enable", "cursor", "--json"]);
    assert_ne!(dangling_plan.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&dangling_plan.stderr).contains("dangling symlink"),
        "stderr={}",
        String::from_utf8_lossy(&dangling_plan.stderr)
    );
    assert!(
        std::fs::symlink_metadata(&dangling_cursor)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // 3. Read-only target via symlink: marked `blocked` with manual snippet; symlink never detached!
    let ro_target = dotfiles.join("ro-gemini.json");
    std::fs::write(&ro_target, "{}\n").unwrap();
    std::fs::set_permissions(&ro_target, std::fs::Permissions::from_mode(0o444)).unwrap();
    let ro_link = env.home.join(".gemini").join("settings.json");
    std::fs::create_dir_all(ro_link.parent().unwrap()).unwrap();
    symlink(&ro_target, &ro_link).unwrap();

    let ro_plan = env.run(&["clients", "plan", "--enable", "gemini", "--json"]);
    assert_eq!(
        ro_plan.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&ro_plan.stderr)
    );
    let ro_doc: Value = serde_json::from_slice(&ro_plan.stdout).unwrap();
    assert_eq!(ro_doc["has_blocked"], true);
    assert_eq!(ro_doc["edits"][0]["action"], "blocked");
    assert!(
        ro_doc["edits"][0]["blocked"]["manual_snippet"]
            .as_str()
            .unwrap()
            .contains("mcpServers")
    );
    let ro_apply = env.run(&["clients", "apply", "--enable", "gemini", "--yes", "--json"]);
    assert_ne!(ro_apply.status.code(), Some(0));
    assert!(
        std::fs::symlink_metadata(&ro_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // Restore write permission so Drop can clean up cleanly.
    std::fs::set_permissions(&ro_target, std::fs::Permissions::from_mode(0o644)).unwrap();
}

#[cfg(unix)]
#[test]
fn shim_safe_detection_ignores_dead_shims_and_detects_aliases_and_agy_version_gate() {
    let env = TestEnv::new("shim-probe");
    // Dead `gemini` shim exiting 1 -> must NOT be detected!
    write_executable_script(
        &env.bin_dir.join("gemini"),
        "#!/bin/sh\necho 'mise ERROR: gemini not installed' >&2\nexit 1\n",
    );
    // Live `cursor-agent` alias returning date version `2026.12.10-878bda3` -> MUST be detected!
    write_executable_script(
        &env.bin_dir.join("cursor-agent"),
        "#!/bin/sh\necho '2026.12.10-878bda3'\n",
    );
    // Live `zeditor` alias -> MUST be detected!
    write_executable_script(
        &env.bin_dir.join("zeditor"),
        "#!/bin/sh\necho 'Zed 0.200.1'\n",
    );
    // Old `agy 1.5.26` -> MUST be detected AND surface confinement deny gap warning!
    write_executable_script(&env.bin_dir.join("agy"), "#!/bin/sh\necho 'agy 1.5.26'\n");

    let list_out = env.run(&["clients", "list", "--json"]);
    assert_eq!(list_out.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let clients = doc["clients"].as_array().unwrap();
    let by_id = |id: &str| clients.iter().find(|c| c["id"] == id).unwrap();

    assert_eq!(
        by_id("gemini")["detected"],
        false,
        "dead shim must not detect"
    );
    assert!(by_id("gemini")["binary"].is_null());

    assert_eq!(by_id("cursor")["detected"], true);
    assert_eq!(by_id("cursor")["binary"]["name"], "cursor-agent");
    assert_eq!(by_id("cursor")["binary"]["version"], "2026.12.10-878bda3");

    assert_eq!(by_id("zed")["detected"], true);
    assert_eq!(by_id("zed")["binary"]["name"], "zeditor");

    assert_eq!(by_id("agy")["detected"], true);
    assert!(
        by_id("agy")["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("1.5.27")),
        "expected agy < 1.5.27 warning, got {:?}",
        by_id("agy")["warnings"]
    );
}

#[test]
fn env_overrides_and_workspace_flag_route_paths_honestly() {
    let env = TestEnv::new("env-overrides");
    let custom_claude = env.root.join("custom-claude");
    let custom_codex = env.root.join("custom-codex");
    let custom_opencode = env.root.join("custom-opencode").join("my-oc.jsonc");
    std::fs::create_dir_all(&custom_claude).unwrap();
    std::fs::create_dir_all(&custom_codex).unwrap();
    std::fs::create_dir_all(custom_opencode.parent().unwrap()).unwrap();

    let out = env
        .cmd(&[
            "clients",
            "plan",
            "--enable",
            "claude,codex,opencode",
            "--json",
        ])
        .env("CLAUDE_CONFIG_DIR", &custom_claude)
        .env("CODEX_HOME", &custom_codex)
        .env("OPENCODE_CONFIG", &custom_opencode)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let paths: Vec<&str> = doc["edits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&custom_claude.join(".claude.json").to_str().unwrap()));
    assert!(paths.contains(&custom_claude.join("settings.json").to_str().unwrap()));
    assert!(paths.contains(&custom_codex.join("config.toml").to_str().unwrap()));
    assert!(paths.contains(&custom_codex.join("hooks.json").to_str().unwrap()));
    assert!(paths.contains(&custom_opencode.to_str().unwrap()));

    // `--workspace` targets workspace-local paths across all 7 harnesses.
    let ws_out = env.run(&[
        "clients",
        "plan",
        "--enable",
        "agy,claude,codex,opencode,cursor,zed,gemini",
        "--workspace",
        "--json",
    ]);
    assert_eq!(ws_out.status.code(), Some(0));
    let ws_doc: Value = serde_json::from_slice(&ws_out.stdout).unwrap();
    let ws_paths: Vec<&str> = ws_doc["edits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert!(ws_paths.contains(&env.work.join(".mcp.json").to_str().unwrap()));
    assert!(
        ws_paths.contains(
            &env.work
                .join(".codex")
                .join("config.toml")
                .to_str()
                .unwrap()
        )
    );
    assert!(ws_paths.contains(&env.work.join(".cursor").join("mcp.json").to_str().unwrap()));
    assert!(ws_paths.contains(&env.work.join("opencode.json").to_str().unwrap()));
    assert!(
        ws_paths.contains(
            &env.work
                .join(".zed")
                .join("settings.json")
                .to_str()
                .unwrap()
        )
    );
    assert!(
        ws_paths.contains(
            &env.work
                .join(".gemini")
                .join("settings.json")
                .to_str()
                .unwrap()
        )
    );
    assert!(
        ws_paths.contains(
            &env.work
                .join(".agents")
                .join("hooks.json")
                .to_str()
                .unwrap()
        )
    );
}

#[cfg(unix)]
#[test]
fn unix_agy_1_5_24_compat_and_stale_override_cleanup_preserve_symlink_siblings_and_0600_mode() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let env = TestEnv::new("agy-1-5-24-e2e");
    write_executable_script(&env.bin_dir.join("agy"), "#!/bin/sh\necho 'agy 1.5.24'\n");

    let dotfiles = env.root.join("dotfiles");
    std::fs::create_dir_all(&dotfiles).unwrap();
    let real_mcp = dotfiles.join("mcp_config.json");
    std::fs::write(
        &real_mcp,
        r#"{
  // Dotfiles-managed Antigravity MCP config
  "mcpServers": {
    "higgsfield": {
      "command": "npx",
      "args": ["-y", "higgsfield-mcp"]
    },
    "agent-chat": {
      "command": "agentchat-mcp",
      "args": ["--park", "background"],
      "timeoutSeconds": -1,
      "tools": {
        "listen": { "eager": true, "background": "always" },
        "ask": { "eager": false },
        "inbox": { "eager": false },
        "reply": { "eager": false },
        "close_session": { "eager": false }
      }
    }
  }
}
"#,
    )
    .unwrap();
    std::fs::set_permissions(&real_mcp, std::fs::Permissions::from_mode(0o600)).unwrap();
    let agy_dir = env.home.join(".gemini").join("config");
    std::fs::create_dir_all(&agy_dir).unwrap();
    let link_mcp = agy_dir.join("mcp_config.json");
    symlink(&real_mcp, &link_mcp).unwrap();

    // 1. clients plan --enable agy --json reports 1.5.24 warning, fix_command, and restart_note.
    let plan_out = env.run(&["clients", "plan", "--enable", "agy", "--json"]);
    assert_eq!(plan_out.status.code(), Some(0));
    let plan_doc: Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(plan_doc["contract_version"], 1);
    assert!(
        plan_doc["restart_note"]
            .as_str()
            .is_some_and(|n| n.contains("Restart open sessions")),
        "missing restart_note: {plan_doc}"
    );
    let mcp_edit = plan_doc["edits"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"].as_str().unwrap().ends_with("mcp_config.json"))
        .expect("missing agy mcp edit");
    assert_eq!(mcp_edit["fix_command"], "agy update");
    assert!(
        mcp_edit["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| {
                let s = w.as_str().unwrap();
                s.contains("1.5.24") && s.contains("eager/alwaysLoad") && s.contains("hook error")
            }),
        "missing 1.5.24 warning: {mcp_edit}"
    );

    // 2. clients apply --enable agy --yes cleanly overwrites stale overrides while preserving
    //    sibling servers, symlink, and 0600 permissions.
    let apply_out = env.run(&["clients", "apply", "--enable", "agy", "--yes", "--json"]);
    assert_eq!(
        apply_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    assert!(
        std::fs::symlink_metadata(&link_mcp)
            .unwrap()
            .file_type()
            .is_symlink(),
        "symlink was detached!"
    );
    let mode = std::fs::metadata(&real_mcp).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "permissions changed from 0600 to {mode:o}");

    let after_raw = std::fs::read_to_string(&real_mcp).unwrap();
    assert!(after_raw.contains("// Dotfiles-managed Antigravity MCP config"));
    assert!(after_raw.contains("\"higgsfield\""));
    assert!(!after_raw.contains("\"eager\": false"));
    assert!(after_raw.contains("\"listen\""));

    // 3. doctor --json emits agy_version_warning with severity=warn and fix_command="agy update".
    let doc_out = env.run(&["doctor", "--json"]);
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    let agy_warn = doc_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["harness"] == "agy" && f["code"] == "agy_version_warning")
        .expect("doctor missing agy_version_warning");
    assert_eq!(agy_warn["severity"], "warn");
    assert_eq!(agy_warn["fix_command"], "agy update");
    assert!(
        agy_warn["message"]
            .as_str()
            .unwrap()
            .contains("eager/alwaysLoad")
    );
}
