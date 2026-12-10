//! Client harness configuration generator (`agentchat setup --client <harness>`) and coherence
//! diagnostics (`agentchat doctor`).
//!
//! All path resolution uses portable helpers (`etcetera` + `PlatformCapabilities::os`) with zero
//! target-OS conditionals (Rule A6). Every file edit previews exact target paths and diffs, creates
//! a `.bak` backup before atomic replacement, preserves unrelated keys, and is reversible via
//! `--remove`.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use agentchat_platform_api::Os;
use etcetera::base_strategy::BaseStrategy as _;
use serde_json::{Map, Value, json};

use crate::CliError;

/// Supported MCP client harnesses for `agentchat setup --client`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientHarness {
    Auto,
    Agy,
    Claude,
    Codex,
    OpenCode,
    Cursor,
    Zed,
    Gemini,
}

impl ClientHarness {
    /// Parses `--client <name>`.
    ///
    /// # Errors
    /// Returns a usage error on unknown client names.
    pub fn parse(raw: &str) -> Result<Self, CliError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "agy" | "antigravity" => Ok(Self::Agy),
            "claude" | "claude-code" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "opencode" => Ok(Self::OpenCode),
            "cursor" => Ok(Self::Cursor),
            "zed" => Ok(Self::Zed),
            "gemini" | "gemini-cli" => Ok(Self::Gemini),
            other => Err(CliError::Usage(format!(
                "unknown client {other:?} (use auto, agy, claude, codex, opencode, cursor, zed, or gemini)"
            ))),
        }
    }

    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Cursor => "cursor",
            Self::Zed => "zed",
            Self::Gemini => "gemini",
        }
    }
}

/// Options controlling `agentchat setup --client`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientSetupOptions {
    pub claude_channel: bool,
    pub workspace: bool,
    pub dry_run: bool,
    pub remove: bool,
}

/// Injectable environment context so client configuration planning and atomic writes are 100%
/// hermetic in tests.
#[derive(Clone, Debug)]
pub struct ClientContext {
    pub home: PathBuf,
    pub config_dir: PathBuf,
    pub cwd: PathBuf,
    pub codex_home: Option<PathBuf>,
    pub mcp_bin: String,
    pub cli_bin: String,
    pub os: Os,
}

impl ClientContext {
    /// Resolves host directories and installed binary paths using portable libraries.
    ///
    /// # Errors
    /// Fails when the user's home directory cannot be determined.
    pub fn detect() -> Result<Self, CliError> {
        let home = etcetera::home_dir()
            .map_err(|e| CliError::Io(format!("cannot determine home directory: {e}")))?;
        let config_dir = etcetera::choose_base_strategy()
            .map(|s| s.config_dir())
            .unwrap_or_else(|_| home.join(".config"));
        let cwd = std::env::current_dir().unwrap_or_else(|_| home.clone());
        let os = match std::env::consts::OS {
            "macos" => Os::Macos,
            "windows" => Os::Windows,
            _ => Os::Linux,
        };
        let current_exe = std::env::current_exe().ok();
        let sibling = |name: &str| -> Option<String> {
            let exe = current_exe.as_ref()?;
            let dir = exe.parent()?;
            let suffix = if os == Os::Windows { ".exe" } else { "" };
            let candidate = dir.join(format!("{name}{suffix}"));
            candidate
                .is_file()
                .then(|| candidate.to_string_lossy().into_owned())
        };
        let mcp_bin = which::which("agentchat-mcp")
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .or_else(|| sibling("agentchat-mcp"))
            .unwrap_or_else(|| "agentchat-mcp".to_string());
        let cli_bin = which::which("agentchat")
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .or_else(|| current_exe.map(|p| p.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "agentchat".to_string());
        let codex_home = std::env::var_os("CODEX_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Ok(Self {
            home,
            config_dir,
            cwd,
            codex_home,
            mcp_bin,
            cli_bin,
            os,
        })
    }

    #[must_use]
    pub fn agy_mcp_path(&self, workspace: bool) -> PathBuf {
        if workspace {
            self.cwd.join(".agents").join("mcp_config.json")
        } else {
            self.home
                .join(".gemini")
                .join("config")
                .join("mcp_config.json")
        }
    }

    #[must_use]
    pub fn agy_hooks_path(&self) -> PathBuf {
        self.home.join(".gemini").join("config").join("hooks.json")
    }

    #[must_use]
    pub fn claude_mcp_path(&self) -> PathBuf {
        self.home.join(".claude.json")
    }

    #[must_use]
    pub fn claude_hooks_path(&self) -> PathBuf {
        self.home.join(".claude").join("settings.json")
    }

    #[must_use]
    pub fn codex_home_dir(&self) -> PathBuf {
        self.codex_home
            .clone()
            .unwrap_or_else(|| self.home.join(".codex"))
    }

    #[must_use]
    pub fn codex_mcp_path(&self) -> PathBuf {
        self.codex_home_dir().join("config.toml")
    }

    #[must_use]
    pub fn codex_hooks_path(&self) -> PathBuf {
        self.codex_home_dir().join("hooks.json")
    }

    #[must_use]
    pub fn opencode_mcp_path(&self) -> PathBuf {
        self.config_dir.join("opencode").join("opencode.json")
    }

    #[must_use]
    pub fn cursor_mcp_path(&self) -> PathBuf {
        self.home.join(".cursor").join("mcp.json")
    }

    #[must_use]
    pub fn zed_settings_path(&self) -> PathBuf {
        match self.os {
            Os::Windows => self.config_dir.join("Zed").join("settings.json"),
            Os::Linux | Os::Macos => self.config_dir.join("zed").join("settings.json"),
        }
    }

    #[must_use]
    pub fn gemini_mcp_path(&self) -> PathBuf {
        self.home.join(".gemini").join("settings.json")
    }
}

/// One planned file modification (before/after content).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedEdit {
    pub path: PathBuf,
    pub before: Option<String>,
    pub after: String,
    pub notes: Vec<String>,
}

/// Coherence finding emitted by `agentchat doctor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoherenceCheck {
    pub ok: bool,
    pub message: String,
}

fn read_existing(path: &Path) -> Result<Option<String>, CliError> {
    if !path.exists() {
        return Ok(None);
    }
    std::fs::read_to_string(path)
        .map(Some)
        .map_err(|e| CliError::Io(format!("read {}: {e}", path.display())))
}

fn parse_json_object(path: &Path, raw: Option<&str>) -> Result<Map<String, Value>, CliError> {
    let Some(text) = raw.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(Map::new());
    };
    let val: Value = serde_json::from_str(text)
        .map_err(|e| CliError::Usage(format!("invalid JSON in {}: {e}", path.display())))?;
    val.as_object().cloned().ok_or_else(|| {
        CliError::Usage(format!(
            "expected a JSON object at top level of {}",
            path.display()
        ))
    })
}

fn pretty_json(obj: &Map<String, Value>) -> Result<String, CliError> {
    let mut s = serde_json::to_string_pretty(&Value::Object(obj.clone()))
        .map_err(|e| CliError::Io(e.to_string()))?;
    s.push('\n');
    Ok(s)
}

fn ensure_object_field<'a>(
    root: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Map<String, Value>, CliError> {
    let entry = root
        .entry(key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    entry
        .as_object_mut()
        .ok_or_else(|| CliError::Usage(format!("expected JSON object for `{key}`")))
}

fn is_agentchat_hook_entry(val: &Value, harness: &str) -> bool {
    let needle = format!("hook {harness}");
    if let Some(cmd) = val.get("command").and_then(Value::as_str)
        && cmd.contains("agentchat")
        && cmd.contains(&needle)
    {
        return true;
    }
    if let Some(hooks) = val.get("hooks").and_then(Value::as_array) {
        return hooks.iter().any(|h| {
            h.get("command")
                .and_then(Value::as_str)
                .is_some_and(|c| c.contains("agentchat") && c.contains(&needle))
        });
    }
    false
}

/// Quotes a CLI binary path for shell hook execution (`sh -c`, PowerShell, and `cmd.exe /c`)
/// whenever it contains whitespace or shell metacharacters.
fn quote_hook_bin(cli_bin: &str) -> String {
    let needs_quote = cli_bin.is_empty()
        || cli_bin.chars().any(|c| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '&' | '|' | ';' | '$' | '`')
        });
    if !needs_quote {
        return cli_bin.to_string();
    }
    let escaped = cli_bin.replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn upsert_hook_file(
    path: PathBuf,
    harness: &str,
    cli_bin: &str,
    events: &[&str],
    remove: bool,
) -> Result<Option<PlannedEdit>, CliError> {
    let before = read_existing(&path)?;
    if remove && before.is_none() {
        return Ok(None);
    }
    let mut root = parse_json_object(&path, before.as_deref())?;
    let hooks_obj = ensure_object_field(&mut root, "hooks")?;
    for event in events {
        let arr = hooks_obj
            .entry((*event).to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(list) = arr.as_array_mut() else {
            return Err(CliError::Usage(format!(
                "expected JSON array for hooks.{event} in {}",
                path.display()
            )));
        };
        list.retain(|entry| !is_agentchat_hook_entry(entry, harness));
        if !remove {
            let quoted = quote_hook_bin(cli_bin);
            let cmd = format!("{quoted} hook {harness} {event}");
            let mut hook_spec = json!({ "type": "command", "command": cmd });
            if harness == "codex"
                && let Some(spec_obj) = hook_spec.as_object_mut()
            {
                spec_obj.insert("statusMessage".to_string(), json!("agent-chat-hook"));
            }
            let mut entry = json!({
                "hooks": [hook_spec]
            });
            if *event == "PreToolUse"
                && let Some(obj) = entry.as_object_mut()
            {
                obj.insert("matcher".to_string(), json!("*"));
            }
            list.push(entry);
        }
    }
    if remove {
        hooks_obj.retain(|_, v| !v.as_array().is_some_and(Vec::is_empty));
    }
    let after = pretty_json(&root)?;
    if before.as_deref() == Some(after.as_str()) {
        return Ok(None);
    }
    Ok(Some(PlannedEdit {
        path,
        before,
        after,
        notes: Vec::new(),
    }))
}

/// Hook events Agent Chat installs for `agy 1.5.27` (`~/.gemini/config/hooks.json`).
pub const AGY_HOOK_EVENTS: [&str; 4] = ["SessionStart", "PreInvocation", "PreToolUse", "Stop"];

/// `agy 1.5.27` hook sets live under a top-level key per owner (`"agentchat": {...}`):
/// `SessionStart`, `PreInvocation`, and `Stop` are flat command lists, `PreToolUse` uses
/// `[{"matcher":"*","hooks":[...]}]`. Earlier releases wrote a broken `"hooks"` wrapper; its
/// Agent Chat entries are removed while every other owner's hooks stay untouched.
fn upsert_agy_hook_file(
    path: PathBuf,
    cli_bin: &str,
    remove: bool,
) -> Result<Option<PlannedEdit>, CliError> {
    let before = read_existing(&path)?;
    if remove && before.is_none() {
        return Ok(None);
    }
    let mut root = parse_json_object(&path, before.as_deref())?;
    let mut notes = Vec::new();
    // Legacy cleanup: strip Agent Chat entries from the old `"hooks"` wrapper.
    let mut drop_legacy = false;
    if let Some(legacy) = root.get_mut("hooks").and_then(Value::as_object_mut) {
        let mut removed = false;
        for list in legacy.values_mut().filter_map(Value::as_array_mut) {
            let before_len = list.len();
            list.retain(|entry| !is_agentchat_hook_entry(entry, "agy"));
            removed |= list.len() != before_len;
        }
        legacy.retain(|_, v| !v.as_array().is_some_and(Vec::is_empty));
        drop_legacy = legacy.is_empty();
        if removed {
            notes.push("Removed Agent Chat entries from the legacy `hooks` wrapper.".to_string());
        }
    }
    if drop_legacy {
        root.remove("hooks");
    }
    if remove {
        root.remove("agentchat");
    } else {
        let quoted = quote_hook_bin(cli_bin);
        let command = |event: &str| json!({ "type": "command", "command": format!("{quoted} hook agy {event}") });
        let mut set = Map::new();
        for event in AGY_HOOK_EVENTS {
            let entry = if event == "PreToolUse" {
                json!([{ "matcher": "*", "hooks": [command(event)] }])
            } else {
                json!([command(event)])
            };
            set.insert(event.to_string(), entry);
        }
        root.insert("agentchat".to_string(), Value::Object(set));
    }
    let after = pretty_json(&root)?;
    if before.as_deref() == Some(after.as_str()) {
        return Ok(None);
    }
    Ok(Some(PlannedEdit {
        path,
        before,
        after,
        notes,
    }))
}

fn plan_json_server_edit(
    path: PathBuf,
    container_key: &str,
    entry: Value,
    remove: bool,
    notes: Vec<String>,
) -> Result<Option<PlannedEdit>, CliError> {
    let before = read_existing(&path)?;
    if remove && before.is_none() {
        return Ok(None);
    }
    let mut root = parse_json_object(&path, before.as_deref())?;
    let servers = ensure_object_field(&mut root, container_key)?;
    if remove {
        servers.remove("agent-chat");
    } else {
        servers.insert("agent-chat".into(), entry);
    }
    let after = pretty_json(&root)?;
    if before.as_deref() == Some(after.as_str()) {
        return Ok(None);
    }
    Ok(Some(PlannedEdit {
        path,
        before,
        after,
        notes,
    }))
}

fn plan_codex_toml_edit(
    path: PathBuf,
    mcp_bin: &str,
    remove: bool,
) -> Result<Option<PlannedEdit>, CliError> {
    let before = read_existing(&path)?;
    if remove && before.is_none() {
        return Ok(None);
    }
    let mut doc: toml::Table = match before.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(text) => toml::from_str(text)
            .map_err(|e| CliError::Usage(format!("invalid TOML in {}: {e}", path.display())))?,
        None => toml::Table::new(),
    };
    if remove {
        if let Some(toml::Value::Table(servers)) = doc.get_mut("mcp_servers") {
            servers.remove("agent-chat");
        }
    } else {
        let servers = doc
            .entry("mcp_servers")
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        let toml::Value::Table(servers_tbl) = servers else {
            return Err(CliError::Usage(format!(
                "expected [mcp_servers] table in {}",
                path.display()
            )));
        };
        let mut entry = toml::Table::new();
        entry.insert("command".into(), toml::Value::String(mcp_bin.to_string()));
        servers_tbl.insert("agent-chat".into(), toml::Value::Table(entry));
    }
    let after = toml::to_string_pretty(&doc).map_err(|e| CliError::Io(e.to_string()))?;
    if before.as_deref() == Some(after.as_str()) {
        return Ok(None);
    }
    Ok(Some(PlannedEdit {
        path,
        before,
        after,
        notes: Vec::new(),
    }))
}

/// Detect installed harnesses in `ctx`.
#[must_use]
pub fn detect_harnesses(ctx: &ClientContext) -> Vec<ClientHarness> {
    let mut found = Vec::new();
    let has_bin = |name: &str| which::which(name).is_ok();
    if ctx.home.join(".gemini").join("config").is_dir() || has_bin("agy") {
        found.push(ClientHarness::Agy);
    }
    if ctx.home.join(".claude").is_dir() || ctx.claude_mcp_path().is_file() || has_bin("claude") {
        found.push(ClientHarness::Claude);
    }
    if ctx.codex_home_dir().is_dir() || has_bin("codex") {
        found.push(ClientHarness::Codex);
    }
    if ctx.config_dir.join("opencode").is_dir() || has_bin("opencode") {
        found.push(ClientHarness::OpenCode);
    }
    if ctx.home.join(".cursor").is_dir() || has_bin("cursor") {
        found.push(ClientHarness::Cursor);
    }
    if ctx.zed_settings_path().parent().is_some_and(Path::is_dir) || has_bin("zed") {
        found.push(ClientHarness::Zed);
    }
    if ctx.gemini_mcp_path().is_file() || has_bin("gemini") {
        found.push(ClientHarness::Gemini);
    }
    found
}

/// Computes the exact set of file edits for `harness` without touching the filesystem.
///
/// # Errors
/// Fails when an existing config file cannot be read or parsed.
pub fn plan_edits(
    ctx: &ClientContext,
    harness: ClientHarness,
    opts: &ClientSetupOptions,
) -> Result<Vec<PlannedEdit>, CliError> {
    let targets = if harness == ClientHarness::Auto {
        detect_harnesses(ctx)
    } else {
        vec![harness]
    };
    let mut edits = Vec::new();
    for target in targets {
        match target {
            ClientHarness::Auto => {}
            ClientHarness::Agy => {
                let entry = json!({
                    "command": ctx.mcp_bin,
                    "args": ["--park", "background"],
                    "timeoutSeconds": -1,
                    "tools": {
                        "listen": { "eager": true, "background": "always" }
                    }
                });
                if let Some(e) = plan_json_server_edit(
                    ctx.agy_mcp_path(opts.workspace),
                    "mcpServers",
                    entry,
                    opts.remove,
                    Vec::new(),
                )? {
                    edits.push(e);
                }
                if !opts.workspace
                    && let Some(e) =
                        upsert_agy_hook_file(ctx.agy_hooks_path(), &ctx.cli_bin, opts.remove)?
                {
                    edits.push(e);
                }
            }
            ClientHarness::Claude => {
                let mut notes = Vec::new();
                let entry = if opts.claude_channel {
                    if !opts.remove {
                        notes.push(
                            "Opt-in Claude Channel enabled. Launch Claude Code with: claude --dangerously-load-development-channels server:agent-chat"
                                .to_string(),
                        );
                    }
                    json!({
                        "command": ctx.mcp_bin,
                        "args": ["--claude-channel"],
                    })
                } else {
                    json!({
                        "command": ctx.mcp_bin,
                        "args": [],
                    })
                };
                if let Some(e) = plan_json_server_edit(
                    ctx.claude_mcp_path(),
                    "mcpServers",
                    entry,
                    opts.remove,
                    notes,
                )? {
                    edits.push(e);
                }
                if let Some(e) = upsert_hook_file(
                    ctx.claude_hooks_path(),
                    "claude",
                    &ctx.cli_bin,
                    &["SessionStart", "UserPromptSubmit", "PreToolUse", "Stop"],
                    opts.remove,
                )? {
                    edits.push(e);
                }
            }
            ClientHarness::Codex => {
                if let Some(e) =
                    plan_codex_toml_edit(ctx.codex_mcp_path(), &ctx.mcp_bin, opts.remove)?
                {
                    edits.push(e);
                }
                if let Some(mut e) = upsert_hook_file(
                    ctx.codex_hooks_path(),
                    "codex",
                    &ctx.cli_bin,
                    &["SessionStart", "UserPromptSubmit", "PreToolUse", "Stop"],
                    opts.remove,
                )? {
                    if !opts.remove {
                        e.notes.push(
                            "Codex prompts once on next launch to review newly added hooks; approve the Agent Chat hooks to enable live confinement and automatic standalone wake."
                                .to_string(),
                        );
                    }
                    edits.push(e);
                }
            }
            ClientHarness::OpenCode => {
                let entry = json!({
                    "type": "local",
                    "command": [ctx.mcp_bin],
                    "enabled": true,
                });
                if let Some(e) = plan_json_server_edit(
                    ctx.opencode_mcp_path(),
                    "mcp",
                    entry,
                    opts.remove,
                    Vec::new(),
                )? {
                    edits.push(e);
                }
            }
            ClientHarness::Cursor => {
                let entry = json!({
                    "command": ctx.mcp_bin,
                });
                if let Some(e) = plan_json_server_edit(
                    ctx.cursor_mcp_path(),
                    "mcpServers",
                    entry,
                    opts.remove,
                    Vec::new(),
                )? {
                    edits.push(e);
                }
            }
            ClientHarness::Zed => {
                let entry = json!({
                    "command": {
                        "path": ctx.mcp_bin,
                        "args": [],
                    }
                });
                if let Some(e) = plan_json_server_edit(
                    ctx.zed_settings_path(),
                    "context_servers",
                    entry,
                    opts.remove,
                    Vec::new(),
                )? {
                    edits.push(e);
                }
            }
            ClientHarness::Gemini => {
                let entry = json!({
                    "command": ctx.mcp_bin,
                });
                if let Some(e) = plan_json_server_edit(
                    ctx.gemini_mcp_path(),
                    "mcpServers",
                    entry,
                    opts.remove,
                    Vec::new(),
                )? {
                    edits.push(e);
                }
            }
        }
    }
    Ok(edits)
}

fn render_diff(edit: &PlannedEdit, out: &mut dyn Write) -> Result<(), CliError> {
    let io = |e: std::io::Error| CliError::Io(e.to_string());
    writeln!(out, "--- {}", edit.path.display()).map_err(io)?;
    if let Some(before) = &edit.before {
        writeln!(out, "Before:").map_err(io)?;
        for line in before.lines() {
            writeln!(out, "  - {line}").map_err(io)?;
        }
    } else {
        writeln!(out, "  (new file)").map_err(io)?;
    }
    writeln!(out, "After:").map_err(io)?;
    for line in edit.after.lines() {
        writeln!(out, "  + {line}").map_err(io)?;
    }
    for note in &edit.notes {
        writeln!(out, "Note: {note}").map_err(io)?;
    }
    Ok(())
}

/// Applies `edits` atomically, creating `<file>.bak` backups when files already existed.
///
/// # Errors
/// Fails on filesystem creation, backup, write, or rename errors.
pub fn apply_edits(edits: &[PlannedEdit]) -> Result<(), CliError> {
    let io = |ctx: &str, p: &Path, e: std::io::Error| {
        CliError::Io(format!("{ctx} {}: {e}", p.display()))
    };
    for edit in edits {
        if let Some(parent) = edit.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| io("create dir", parent, e))?;
        }
        if edit.before.is_some() && edit.path.is_file() {
            let mut backup = edit.path.as_os_str().to_os_string();
            backup.push(".bak");
            let backup_path = PathBuf::from(backup);
            std::fs::copy(&edit.path, &backup_path).map_err(|e| io("backup", &backup_path, e))?;
        }
        let mut tmp = edit.path.as_os_str().to_os_string();
        tmp.push(format!(".agentchat-tmp-{}", std::process::id()));
        let tmp_path = PathBuf::from(tmp);
        std::fs::write(&tmp_path, edit.after.as_bytes())
            .map_err(|e| io("write temp", &tmp_path, e))?;
        std::fs::rename(&tmp_path, &edit.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            io("replace", &edit.path, e)
        })?;
    }
    Ok(())
}

/// Interactive workflow for `agentchat setup --client`.
///
/// # Errors
/// Returns an error on parse failures, I/O errors, or user cancellation.
pub fn run_client_setup(
    ctx: &ClientContext,
    harness: ClientHarness,
    opts: &ClientSetupOptions,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let io = |e: std::io::Error| CliError::Io(e.to_string());
    let edits = plan_edits(ctx, harness, opts)?;
    if edits.is_empty() {
        writeln!(out, "No changes needed for client `{}`.", harness.slug()).map_err(io)?;
        return Ok(());
    }
    for edit in &edits {
        render_diff(edit, out)?;
    }
    if opts.dry_run {
        writeln!(out, "Dry run complete; no files were modified.").map_err(io)?;
        return Ok(());
    }
    write!(out, "Apply these changes? [y/N]: ").map_err(io)?;
    out.flush().map_err(io)?;
    let mut answer = String::new();
    input.read_line(&mut answer).map_err(io)?;
    let yes = matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
    if !yes {
        writeln!(out, "Cancelled; no files were modified.").map_err(io)?;
        return Ok(());
    }
    apply_edits(&edits)?;
    for edit in &edits {
        writeln!(out, "Updated {}", edit.path.display()).map_err(io)?;
    }
    Ok(())
}

fn check_agy_config(path: &Path, checks: &mut Vec<CoherenceCheck>) {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return;
    };
    if raw.trim().is_empty() {
        return;
    }
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        checks.push(CoherenceCheck {
            ok: false,
            message: format!("client config {}: invalid JSON", path.display()),
        });
        return;
    };
    let Some(entry) = val.get("mcpServers").and_then(|m| m.get("agent-chat")) else {
        return;
    };
    let args: Vec<&str> = entry
        .get("args")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let has_park_bg = args
        .windows(2)
        .any(|w| w[0] == "--park" && w[1] == "background")
        || args.contains(&"--park=background");
    let listen_bg_always = entry
        .get("tools")
        .and_then(|t| t.get("listen"))
        .and_then(|l| l.get("background"))
        .and_then(Value::as_str)
        == Some("always");
    let timeout_ok = entry
        .get("timeoutSeconds")
        .and_then(Value::as_i64)
        .is_none_or(|t| t < 0);

    if has_park_bg && !listen_bg_always {
        checks.push(CoherenceCheck {
            ok: false,
            message: format!(
                "agy config {}: `--park background` is set without `tools.listen.background: \"always\"` (run `agentchat setup --client agy`)",
                path.display()
            ),
        });
    } else if !has_park_bg && listen_bg_always {
        checks.push(CoherenceCheck {
            ok: false,
            message: format!(
                "agy config {}: `tools.listen.background: \"always\"` is set without `--park background` in args",
                path.display()
            ),
        });
    } else if has_park_bg && !timeout_ok {
        checks.push(CoherenceCheck {
            ok: false,
            message: format!(
                "agy config {}: `--park background` should use `timeoutSeconds: -1` so parked listen survives idle periods",
                path.display()
            ),
        });
    } else {
        checks.push(CoherenceCheck {
            ok: true,
            message: format!("agy config {} is coherent", path.display()),
        });
    }
}

fn check_agy_hooks(path: &Path, checks: &mut Vec<CoherenceCheck>) {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return;
    };
    if raw.trim().is_empty() {
        return;
    }
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        checks.push(CoherenceCheck {
            ok: false,
            message: format!("agy hooks {}: invalid JSON", path.display()),
        });
        return;
    };
    let legacy = val
        .get("hooks")
        .and_then(Value::as_object)
        .is_some_and(|h| {
            h.values()
                .filter_map(Value::as_array)
                .flatten()
                .any(|e| is_agentchat_hook_entry(e, "agy"))
        });
    let installed = val
        .get("agentchat")
        .and_then(Value::as_object)
        .is_some_and(|set| AGY_HOOK_EVENTS.iter().all(|e| set.contains_key(*e)));
    checks.push(if legacy {
        CoherenceCheck {
            ok: false,
            message: format!(
                "agy hooks {}: legacy `hooks` wrapper found (run `agentchat setup --client agy`)",
                path.display()
            ),
        }
    } else if installed {
        CoherenceCheck {
            ok: true,
            message: format!("agy hooks {} installed", path.display()),
        }
    } else {
        CoherenceCheck {
            ok: false,
            message: format!(
                "agy hooks {}: Agent Chat hooks missing (run `agentchat setup --client agy`)",
                path.display()
            ),
        }
    });
}

/// Checks local MCP client configs for coherence issues (used by `agentchat doctor`).
#[must_use]
pub fn check_client_configs(ctx: &ClientContext) -> Vec<CoherenceCheck> {
    let mut checks = Vec::new();
    check_agy_hooks(&ctx.agy_hooks_path(), &mut checks);
    check_agy_config(&ctx.agy_mcp_path(false), &mut checks);
    check_agy_config(&ctx.agy_mcp_path(true), &mut checks);
    if let Ok(raw) = std::fs::read_to_string(ctx.claude_mcp_path())
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && let Some(entry) = val.get("mcpServers").and_then(|m| m.get("agent-chat"))
    {
        let has_ch = entry
            .get("args")
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("--claude-channel")));
        checks.push(CoherenceCheck {
            ok: true,
            message: if has_ch {
                format!(
                    "claude config {} configured with --claude-channel (launch with --dangerously-load-development-channels server:agent-chat)",
                    ctx.claude_mcp_path().display()
                )
            } else {
                format!(
                    "claude config {} is configured",
                    ctx.claude_mcp_path().display()
                )
            },
        });
    }
    checks
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn temp_ctx(label: &str) -> (PathBuf, ClientContext) {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "agentchat-cli-clients-{label}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let ctx = ClientContext {
            home: root.join("home"),
            config_dir: root.join("config"),
            cwd: root.join("work"),
            codex_home: None,
            mcp_bin: "/opt/bin/agentchat-mcp".into(),
            cli_bin: "/opt/bin/agentchat".into(),
            os: Os::Linux,
        };
        std::fs::create_dir_all(&ctx.home).unwrap();
        std::fs::create_dir_all(&ctx.config_dir).unwrap();
        std::fs::create_dir_all(&ctx.cwd).unwrap();
        (root, ctx)
    }

    #[test]
    fn agy_setup_dry_run_apply_backup_preserve_and_remove() {
        let (root, ctx) = temp_ctx("agy");
        let mcp_path = ctx.agy_mcp_path(false);
        std::fs::create_dir_all(mcp_path.parent().unwrap()).unwrap();
        std::fs::write(
            &mcp_path,
            r#"{"mcpServers":{"other":{"command":"foo"}},"unrelated":true}"#,
        )
        .unwrap();

        // Dry run touches nothing.
        let mut out = Vec::new();
        run_client_setup(
            &ctx,
            ClientHarness::Agy,
            &ClientSetupOptions {
                dry_run: true,
                ..Default::default()
            },
            &mut Cursor::new(Vec::new()),
            &mut out,
        )
        .unwrap();
        let dry_text = String::from_utf8(out).unwrap();
        assert!(dry_text.contains("Dry run complete"));
        assert!(!ctx.agy_hooks_path().exists());

        // Apply with 'y' writes config + backup + hooks while preserving unrelated keys.
        let mut out = Vec::new();
        run_client_setup(
            &ctx,
            ClientHarness::Agy,
            &ClientSetupOptions::default(),
            &mut Cursor::new(b"y\n".to_vec()),
            &mut out,
        )
        .unwrap();
        let written: Value =
            serde_json::from_str(&std::fs::read_to_string(&mcp_path).unwrap()).unwrap();
        assert_eq!(written["unrelated"], true);
        assert_eq!(written["mcpServers"]["other"]["command"], "foo");
        let ac = &written["mcpServers"]["agent-chat"];
        assert_eq!(ac["command"], "/opt/bin/agentchat-mcp");
        assert_eq!(ac["args"], json!(["--park", "background"]));
        assert_eq!(ac["timeoutSeconds"], -1);
        assert_eq!(ac["tools"]["listen"]["eager"], true);
        assert_eq!(ac["tools"]["listen"]["background"], "always");
        assert!(PathBuf::from(format!("{}.bak", mcp_path.display())).is_file());

        // Doctor coherence checks (agy hooks + agy MCP config) pass on generated config.
        let checks = check_client_configs(&ctx);
        assert_eq!(checks.len(), 2);
        assert!(checks.iter().all(|c| c.ok), "{checks:?}");

        // agy 1.5.27 schema: top-level `agentchat` set; flat lists + matcher for PreToolUse.
        let hooks: Value =
            serde_json::from_str(&std::fs::read_to_string(ctx.agy_hooks_path()).unwrap()).unwrap();
        let set = &hooks["agentchat"];
        assert_eq!(
            set["PreToolUse"],
            json!([{"matcher": "*", "hooks": [{"type": "command", "command": "/opt/bin/agentchat hook agy PreToolUse"}]}])
        );
        assert_eq!(
            set["SessionStart"],
            json!([{"type": "command", "command": "/opt/bin/agentchat hook agy SessionStart"}])
        );
        assert_eq!(set["PreInvocation"].as_array().unwrap().len(), 1);
        assert_eq!(
            set["Stop"],
            json!([{"type": "command", "command": "/opt/bin/agentchat hook agy Stop"}])
        );
        assert!(hooks.get("hooks").is_none(), "no legacy wrapper");

        // --remove cleanly strips only agent-chat entries.
        let mut out = Vec::new();
        run_client_setup(
            &ctx,
            ClientHarness::Agy,
            &ClientSetupOptions {
                remove: true,
                ..Default::default()
            },
            &mut Cursor::new(b"yes\n".to_vec()),
            &mut out,
        )
        .unwrap();
        let after_rm: Value =
            serde_json::from_str(&std::fs::read_to_string(&mcp_path).unwrap()).unwrap();
        assert!(after_rm["mcpServers"].get("agent-chat").is_none());
        assert_eq!(after_rm["mcpServers"]["other"]["command"], "foo");
        assert_eq!(after_rm["unrelated"], true);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn agy_hooks_migrate_legacy_wrapper_and_preserve_other_owners() {
        let (root, ctx) = temp_ctx("agy-legacy");
        let path = ctx.agy_hooks_path();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            json!({
                "hooks": {
                    "PreToolUse": [
                        {"hooks": [{"type": "command", "command": "/opt/bin/agentchat hook agy PreToolUse"}]},
                        {"hooks": [{"type": "command", "command": "other-linter --check"}]}
                    ],
                    "SessionStart": [
                        {"hooks": [{"type": "command", "command": "/opt/bin/agentchat hook agy SessionStart"}]}
                    ]
                },
                "someone-else": {"Stop": [{"type": "command", "command": "notify-me"}]}
            })
            .to_string(),
        )
        .unwrap();
        let edit = upsert_agy_hook_file(path.clone(), "/opt/bin/agentchat", false)
            .unwrap()
            .unwrap();
        assert!(!edit.notes.is_empty());
        let after: Value = serde_json::from_str(&edit.after).unwrap();
        // Legacy Agent Chat entries gone, other owners untouched.
        assert_eq!(
            after["hooks"]["PreToolUse"],
            json!([{"hooks": [{"type": "command", "command": "other-linter --check"}]}])
        );
        assert!(after["hooks"].get("SessionStart").is_none());
        assert_eq!(after["someone-else"]["Stop"][0]["command"], "notify-me");
        // Key order depends on serde_json feature unification; compare as a set.
        let mut keys: Vec<String> = after["agentchat"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            ["PreInvocation", "PreToolUse", "SessionStart", "Stop"]
        );
        // Idempotent and removable.
        std::fs::write(&path, &edit.after).unwrap();
        assert!(
            upsert_agy_hook_file(path.clone(), "/opt/bin/agentchat", false)
                .unwrap()
                .is_none()
        );
        let removed = upsert_agy_hook_file(path.clone(), "/opt/bin/agentchat", true)
            .unwrap()
            .unwrap();
        let removed: Value = serde_json::from_str(&removed.after).unwrap();
        assert!(removed.get("agentchat").is_none());
        assert_eq!(removed["someone-else"]["Stop"][0]["command"], "notify-me");
        let mut checks = Vec::new();
        check_agy_hooks(&path, &mut checks);
        assert!(checks.iter().all(|c| c.ok), "{checks:?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn claude_and_codex_hooks_install_all_four_events_with_pre_tool_matcher() {
        for (event_list, harness) in [
            (
                ["SessionStart", "UserPromptSubmit", "PreToolUse", "Stop"],
                "claude",
            ),
            (
                ["SessionStart", "UserPromptSubmit", "PreToolUse", "Stop"],
                "codex",
            ),
        ] {
            let (root, _ctx) = temp_ctx(harness);
            let path = root.join(format!("{harness}-hooks.json"));
            let edit = upsert_hook_file(path, harness, "/opt/bin/agentchat", &event_list, false)
                .unwrap()
                .unwrap();
            let v: Value = serde_json::from_str(&edit.after).unwrap();
            for event in event_list {
                let entry = &v["hooks"][event][0];
                assert_eq!(
                    entry["hooks"][0]["command"],
                    format!("/opt/bin/agentchat hook {harness} {event}")
                );
                if harness == "codex" {
                    assert_eq!(entry["hooks"][0]["statusMessage"], "agent-chat-hook");
                } else {
                    assert!(entry["hooks"][0].get("statusMessage").is_none());
                }
                assert_eq!(entry.get("matcher").is_some(), event == "PreToolUse");
            }
            assert_eq!(v["hooks"]["PreToolUse"][0]["matcher"], "*");
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn claude_channel_and_codex_toml_apply_and_remove_cleanly() {
        let (root, ctx) = temp_ctx("claude-codex");
        // Claude with --claude-channel
        let mut out = Vec::new();
        run_client_setup(
            &ctx,
            ClientHarness::Claude,
            &ClientSetupOptions {
                claude_channel: true,
                ..Default::default()
            },
            &mut Cursor::new(b"y\n".to_vec()),
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("--dangerously-load-development-channels server:agent-chat"));
        let claude_json: Value =
            serde_json::from_str(&std::fs::read_to_string(ctx.claude_mcp_path()).unwrap()).unwrap();
        assert_eq!(
            claude_json["mcpServers"]["agent-chat"]["args"],
            json!(["--claude-channel"])
        );

        // Codex TOML preserving unrelated keys
        let codex_path = ctx.codex_mcp_path();
        std::fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
        std::fs::write(&codex_path, "model = \"o3\"\n").unwrap();
        let mut out = Vec::new();
        run_client_setup(
            &ctx,
            ClientHarness::Codex,
            &ClientSetupOptions::default(),
            &mut Cursor::new(b"y\n".to_vec()),
            &mut out,
        )
        .unwrap();
        let raw_toml = std::fs::read_to_string(&codex_path).unwrap();
        let parsed: toml::Table = toml::from_str(&raw_toml).unwrap();
        assert_eq!(parsed["model"].as_str(), Some("o3"));
        assert_eq!(
            parsed["mcp_servers"]["agent-chat"]["command"].as_str(),
            Some("/opt/bin/agentchat-mcp")
        );

        // Remove codex entry
        let mut out = Vec::new();
        run_client_setup(
            &ctx,
            ClientHarness::Codex,
            &ClientSetupOptions {
                remove: true,
                ..Default::default()
            },
            &mut Cursor::new(b"y\n".to_vec()),
            &mut out,
        )
        .unwrap();
        let parsed_after: toml::Table =
            toml::from_str(&std::fs::read_to_string(&codex_path).unwrap()).unwrap();
        assert_eq!(parsed_after["model"].as_str(), Some("o3"));
        assert!(
            parsed_after["mcp_servers"]
                .as_table()
                .unwrap()
                .get("agent-chat")
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn doctor_detects_incoherent_agy_background_config() {
        let (root, ctx) = temp_ctx("agy-incoherent");
        let mcp_path = ctx.agy_mcp_path(false);
        std::fs::create_dir_all(mcp_path.parent().unwrap()).unwrap();
        std::fs::write(
            &mcp_path,
            r#"{"mcpServers":{"agent-chat":{"command":"agentchat-mcp","args":["--park","background"]}}}"#,
        )
        .unwrap();
        let checks = check_client_configs(&ctx);
        assert_eq!(checks.len(), 1);
        assert!(!checks[0].ok);
        assert!(checks[0].message.contains("tools.listen.background"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hook_setup_quotes_cli_path_with_spaces_and_uninstalls_cleanly() {
        let (root, mut ctx) = temp_ctx("quoted-hook");
        ctx.cli_bin =
            "C:\\Users\\Jane Doe\\AppData\\Local\\Programs\\agentchat\\agentchat.exe".to_string();
        let settings_path = root.join("claude").join("settings.json");
        let edit = upsert_hook_file(
            settings_path.clone(),
            "claude",
            &ctx.cli_bin,
            &["PreToolUse", "Stop"],
            false,
        )
        .unwrap()
        .expect("planned edit");
        let parsed: Value = serde_json::from_str(&edit.after).unwrap();
        let cmd = parsed["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert_eq!(
            cmd,
            "\"C:\\Users\\Jane Doe\\AppData\\Local\\Programs\\agentchat\\agentchat.exe\" hook claude PreToolUse"
        );
        std::fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
        std::fs::write(&settings_path, &edit.after).unwrap();
        let removed = upsert_hook_file(
            settings_path,
            "claude",
            &ctx.cli_bin,
            &["PreToolUse", "Stop"],
            true,
        )
        .unwrap()
        .expect("planned removal");
        let after_rm: Value = serde_json::from_str(&removed.after).unwrap();
        assert!(after_rm["hooks"].as_object().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}
