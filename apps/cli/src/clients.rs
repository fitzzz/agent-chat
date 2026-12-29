//! Client harness configuration engine (`agentchat setup --client`, `agentchat clients ...`)
//! and 7-harness coherence diagnostics (`agentchat doctor`).
//!
//! All path resolution and file safety logic uses portable standard library and workspace crates
//! with zero target-OS conditional compilation (Rule A6). Every mutation uses surgical lossless
//! editing (JSONC span patching or `toml_edit`), symlink preservation, permission preservation,
//! advisory locking, SHA-256 compare-and-swap, state-directory backups with rollback, and
//! redacted structural diffs so user secrets never leak to stdout, stderr, JSON plans, or `Debug`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{File, OpenOptions, Permissions};
use std::io::{BufRead, Read as _, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use agentchat_brand::Brand;
use agentchat_platform_api::{AppPaths as _, Os};
use agentchat_platform_portable::{PortablePaths, random_32, to_hex};
use etcetera::base_strategy::BaseStrategy as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use crate::CliError;
use crate::jsonc::{
    ConfigDocState, ConfigFormat, SymlinkInspect, TextMeta, find_duplicate_key_along_path,
    inspect_symlink_chain, read_config_doc, surgical_remove_object_entry,
    surgical_upsert_object_entry, with_bom,
};

/// JSON contract version for the Charm Go installer and machine-readable CLI subcommands.
pub const CLIENTS_CONTRACT_VERSION: u32 = 1;

/// Hook command timeout in seconds (above `HOOK_IPC_TIMEOUT` = 28s and agy's 30s default).
pub const HOOK_TIMEOUT_SECONDS: u64 = 35;

/// OpenCode local MCP timeout in milliseconds (above the 25s Wait-or-Park `ask` budget).
pub const OPENCODE_MCP_TIMEOUT_MS: u64 = 60_000;

/// Minimum recommended OpenCode local MCP timeout in milliseconds before `doctor` warns.
const OPENCODE_MIN_SAFE_TIMEOUT_MS: u64 = 30_000;

/// Maximum retained backup transactions under `<state_dir>/backups/`.
const MAX_BACKUPS: usize = 20;

/// Subprocess probe timeout for shim-safe binary version checks.
const BINARY_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum bytes read from each stdout/stderr pipe during binary version probes (64 KiB).
const MAX_PROBE_OUTPUT_BYTES: u64 = 64 * 1024;

/// Hook events Agent Chat installs for `agy` (`~/.gemini/config/hooks.json`).
pub const AGY_HOOK_EVENTS: [&str; 4] = ["SessionStart", "PreInvocation", "PreToolUse", "Stop"];

/// Hook events Agent Chat installs for Claude Code and Codex.
pub const STANDARD_HOOK_EVENTS: [&str; 4] =
    ["SessionStart", "UserPromptSubmit", "PreToolUse", "Stop"];

/// Supported MCP client harnesses for `agentchat setup --client` and `agentchat clients`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    /// All 7 concrete harnesses in stable display order.
    pub const ALL_CONCRETE: [Self; 7] = [
        Self::Agy,
        Self::Claude,
        Self::Codex,
        Self::OpenCode,
        Self::Cursor,
        Self::Zed,
        Self::Gemini,
    ];

    /// Parses `--client <name>` or harness ID lists.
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
            "cursor" | "cursor-agent" => Ok(Self::Cursor),
            "zed" | "zeditor" => Ok(Self::Zed),
            "gemini" | "gemini-cli" => Ok(Self::Gemini),
            other => Err(CliError::Usage(format!(
                "unknown client {other:?} (use auto, agy, claude, codex, opencode, cursor, zed, or gemini)"
            ))),
        }
    }

    /// Parses a concrete harness ID (rejects `auto`).
    ///
    /// # Errors
    /// Returns a usage error on unknown names or `auto`.
    pub fn parse_concrete(raw: &str) -> Result<Self, CliError> {
        let parsed = Self::parse(raw)?;
        if parsed == Self::Auto {
            return Err(CliError::Usage(
                "concrete client id required (`auto` is not valid here)".to_string(),
            ));
        }
        Ok(parsed)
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

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Auto => "Auto-detect",
            Self::Agy => "Antigravity",
            Self::Claude => "Claude Code",
            Self::Codex => "Codex",
            Self::OpenCode => "OpenCode",
            Self::Cursor => "Cursor",
            Self::Zed => "Zed",
            Self::Gemini => "Gemini CLI",
        }
    }

    #[must_use]
    pub const fn hooks_supported(self) -> bool {
        matches!(self, Self::Agy | Self::Claude | Self::Codex)
    }

    #[must_use]
    pub const fn binary_aliases(self) -> &'static [&'static str] {
        match self {
            Self::Auto => &[],
            Self::Agy => &["agy", "antigravity"],
            Self::Claude => &["claude"],
            Self::Codex => &["codex"],
            Self::OpenCode => &["opencode"],
            Self::Cursor => &["cursor", "cursor-agent"],
            Self::Zed => &["zed", "zeditor"],
            Self::Gemini => &["gemini"],
        }
    }

    #[must_use]
    pub const fn provenance(self, os: Os) -> &'static str {
        if !matches!(os, Os::Linux) {
            return "unverified";
        }
        match self {
            Self::Claude | Self::Codex | Self::OpenCode => "verified_live",
            Self::Agy | Self::Cursor | Self::Gemini => "verified_binary",
            Self::Zed | Self::Auto => "unverified",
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
    pub yes: bool,
    pub json: bool,
}

/// Injectable environment context so client configuration planning, version checks, locking,
/// backups, and atomic writes are 100% hermetic in tests.
#[derive(Clone, Debug)]
pub struct ClientContext {
    pub home: PathBuf,
    pub config_dir: PathBuf,
    pub cwd: PathBuf,
    pub state_dir: PathBuf,
    pub claude_config_dir: Option<PathBuf>,
    pub codex_home: Option<PathBuf>,
    pub gemini_cli_home: Option<PathBuf>,
    pub cursor_config_dir: Option<PathBuf>,
    pub opencode_config: Option<PathBuf>,
    pub opencode_config_dir: Option<PathBuf>,
    pub agy_gemini_dir: Option<PathBuf>,
    pub agy_config_rel_dir: Option<String>,
    pub mcp_bin: String,
    pub cli_bin: String,
    pub os: Os,
    pub probe_binaries: bool,
    pub verify_binaries: bool,
    pub probed_versions: BTreeMap<String, String>,
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn env_string(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl ClientContext {
    /// Resolves host directories, env overrides, and installed binary paths using portable crates.
    ///
    /// # Errors
    /// Fails when the user's home directory cannot be determined.
    pub fn detect() -> Result<Self, CliError> {
        let brand = Brand::CURRENT;
        let home = etcetera::home_dir()
            .map_err(|e| CliError::Io(format!("cannot determine home directory: {e}")))?;
        let config_dir = etcetera::choose_base_strategy()
            .map(|s| s.config_dir())
            .unwrap_or_else(|_| home.join(".config"));
        let state_dir = PortablePaths::for_brand(&brand).map_or_else(
            |_| home.join(".local").join("state").join(brand.product_name),
            |p| p.state_dir(),
        );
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
        let mcp_bin = which::which(brand.bin_mcp)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .or_else(|| sibling(brand.bin_mcp))
            .unwrap_or_else(|| brand.bin_mcp.to_string());
        let cli_bin = which::which(brand.bin_cli)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .or_else(|| current_exe.map(|p| p.to_string_lossy().into_owned()))
            .unwrap_or_else(|| brand.bin_cli.to_string());

        Ok(Self {
            home,
            config_dir,
            cwd,
            state_dir,
            claude_config_dir: env_path("CLAUDE_CONFIG_DIR"),
            codex_home: env_path("CODEX_HOME"),
            gemini_cli_home: env_path("GEMINI_CLI_HOME"),
            cursor_config_dir: env_path("CURSOR_CONFIG_DIR"),
            opencode_config: env_path("OPENCODE_CONFIG"),
            opencode_config_dir: env_path("OPENCODE_CONFIG_DIR"),
            agy_gemini_dir: env_path("ANTIGRAVITY_GEMINI_DIR"),
            agy_config_rel_dir: env_string("ANTIGRAVITY_CONFIG_REL_DIR"),
            mcp_bin,
            cli_bin,
            os,
            probe_binaries: true,
            verify_binaries: true,
            probed_versions: BTreeMap::new(),
        })
    }

    fn anchor_path(&self, raw: &Path) -> PathBuf {
        let joined = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            self.cwd.join(raw)
        };
        normalize_abs_path(&joined)
    }

    #[must_use]
    pub fn agy_config_dir(&self) -> PathBuf {
        let base = self
            .agy_gemini_dir
            .as_deref()
            .map(|p| self.anchor_path(p))
            .unwrap_or_else(|| self.home.join(".gemini"));
        let rel = self.agy_config_rel_dir.as_deref().unwrap_or("config");
        normalize_abs_path(&base.join(rel))
    }

    #[must_use]
    pub fn agy_mcp_path(&self, workspace: bool) -> PathBuf {
        if workspace {
            self.cwd.join(".agents").join("mcp_config.json")
        } else {
            self.agy_config_dir().join("mcp_config.json")
        }
    }

    #[must_use]
    pub fn agy_hooks_path(&self) -> PathBuf {
        self.agy_hooks_path_for(false)
    }

    #[must_use]
    pub fn agy_hooks_path_for(&self, workspace: bool) -> PathBuf {
        if workspace {
            self.cwd.join(".agents").join("hooks.json")
        } else {
            self.agy_config_dir().join("hooks.json")
        }
    }

    #[must_use]
    pub fn claude_mcp_path(&self) -> PathBuf {
        self.claude_mcp_path_for(false)
    }

    #[must_use]
    pub fn claude_mcp_path_for(&self, workspace: bool) -> PathBuf {
        if workspace {
            self.cwd.join(".mcp.json")
        } else if let Some(dir) = &self.claude_config_dir {
            self.anchor_path(dir).join(".claude.json")
        } else {
            self.home.join(".claude.json")
        }
    }

    #[must_use]
    pub fn claude_hooks_path(&self) -> PathBuf {
        self.claude_hooks_path_for(false)
    }

    #[must_use]
    pub fn claude_hooks_path_for(&self, workspace: bool) -> PathBuf {
        if workspace {
            self.cwd.join(".claude").join("settings.local.json")
        } else if let Some(dir) = &self.claude_config_dir {
            self.anchor_path(dir).join("settings.json")
        } else {
            self.home.join(".claude").join("settings.json")
        }
    }

    #[must_use]
    pub fn codex_home_dir(&self) -> PathBuf {
        self.codex_home
            .as_deref()
            .map(|p| self.anchor_path(p))
            .unwrap_or_else(|| self.home.join(".codex"))
    }

    #[must_use]
    pub fn codex_mcp_path(&self) -> PathBuf {
        self.codex_mcp_path_for(false)
    }

    #[must_use]
    pub fn codex_mcp_path_for(&self, workspace: bool) -> PathBuf {
        if workspace {
            self.cwd.join(".codex").join("config.toml")
        } else {
            self.codex_home_dir().join("config.toml")
        }
    }

    #[must_use]
    pub fn codex_hooks_path_for(&self, workspace: bool) -> PathBuf {
        if workspace {
            self.cwd.join(".codex").join("hooks.json")
        } else {
            self.codex_home_dir().join("hooks.json")
        }
    }

    #[must_use]
    pub fn opencode_dir(&self) -> PathBuf {
        if let Some(dir) = &self.opencode_config_dir {
            return self.anchor_path(dir);
        }
        match self.os {
            Os::Windows => self.home.join(".config").join("opencode"),
            Os::Linux | Os::Macos => self.config_dir.join("opencode"),
        }
    }

    #[must_use]
    pub fn opencode_mcp_path(&self) -> PathBuf {
        self.opencode_mcp_path_for(false)
    }

    #[must_use]
    pub fn opencode_mcp_path_for(&self, workspace: bool) -> PathBuf {
        if workspace {
            let candidates = [
                self.cwd.join("opencode.jsonc"),
                self.cwd.join("opencode.json"),
                self.cwd.join(".opencode").join("opencode.jsonc"),
            ];
            for p in &candidates {
                if path_present(p) {
                    return p.clone();
                }
            }
            return self.cwd.join("opencode.json");
        }
        if let Some(explicit) = &self.opencode_config {
            return self.anchor_path(explicit);
        }
        let dir = self.opencode_dir();
        for name in ["opencode.jsonc", "opencode.json", "config.json"] {
            let candidate = dir.join(name);
            if path_present(&candidate) {
                return candidate;
            }
        }
        dir.join("opencode.json")
    }

    #[must_use]
    pub fn cursor_dir(&self) -> PathBuf {
        self.cursor_config_dir
            .as_deref()
            .map(|p| self.anchor_path(p))
            .unwrap_or_else(|| self.home.join(".cursor"))
    }

    #[must_use]
    pub fn cursor_mcp_path(&self) -> PathBuf {
        self.cursor_mcp_path_for(false)
    }

    #[must_use]
    pub fn cursor_mcp_path_for(&self, workspace: bool) -> PathBuf {
        if workspace {
            self.cwd.join(".cursor").join("mcp.json")
        } else {
            self.cursor_dir().join("mcp.json")
        }
    }

    #[must_use]
    pub fn zed_settings_path(&self) -> PathBuf {
        self.zed_settings_path_for(false)
    }

    #[must_use]
    pub fn zed_settings_path_for(&self, workspace: bool) -> PathBuf {
        if workspace {
            return self.cwd.join(".zed").join("settings.json");
        }
        match self.os {
            Os::Windows => self.config_dir.join("Zed").join("settings.json"),
            Os::Linux | Os::Macos => self.config_dir.join("zed").join("settings.json"),
        }
    }

    #[must_use]
    pub fn gemini_mcp_path(&self) -> PathBuf {
        self.gemini_mcp_path_for(false)
    }

    #[must_use]
    pub fn gemini_mcp_path_for(&self, workspace: bool) -> PathBuf {
        if workspace {
            return self.cwd.join(".gemini").join("settings.json");
        }
        if let Some(home) = &self.gemini_cli_home {
            self.anchor_path(home).join(".gemini").join("settings.json")
        } else {
            self.home.join(".gemini").join("settings.json")
        }
    }
}

/// Lexically normalizes `.` and `..` segments and canonicalizes the nearest existing ancestor
/// directory so plan/lock/ledger/backup path keys are stable and absolute.
fn normalize_abs_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(comp);
                }
            }
            other => normalized.push(other),
        }
    }
    if let Ok(canon) = std::fs::canonicalize(&normalized) {
        return canon;
    }
    let mut cur = normalized.as_path();
    let mut tail = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if parent.exists()
            && let Ok(mut base) = std::fs::canonicalize(parent)
        {
            for seg in tail.into_iter().rev() {
                base.push(seg);
            }
            return base;
        }
        if parent == cur {
            break;
        }
        cur = parent;
    }
    normalized
}

fn path_present(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Information discovered by probing a harness executable via `--version`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbedBinary {
    pub name: String,
    pub path: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semver: Option<(u64, u64, u64)>,
}

/// Parses the first `MAJOR.MINOR.PATCH` triple out of a CLI `--version` line while leaving date
/// and prerelease versions intact in the caller's raw string.
#[must_use]
pub fn parse_semver_triple(raw: &str) -> Option<(u64, u64, u64)> {
    for token in raw.split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == ',') {
        let trimmed = token.trim_start_matches('v').trim_end_matches('.');
        let base = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
        let parts: Vec<&str> = base.split('.').collect();
        if parts.len() == 3
            && let (Ok(maj), Ok(min), Ok(pat)) = (
                parts[0].parse::<u64>(),
                parts[1].parse::<u64>(),
                parts[2].parse::<u64>(),
            )
        {
            // Date versions such as `2026.12.10` are not semver triples.
            if maj >= 2000 {
                continue;
            }
            return Some((maj, min, pat));
        }
    }
    None
}

#[allow(
    clippy::disallowed_types,
    reason = "CLI binary version probe enforces a bounded wall-clock timeout"
)]
fn run_command_with_timeout(
    path: &Path,
    args: &[&str],
    timeout: Duration,
) -> Option<std::process::Output> {
    let mut child = Command::new(path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    let _out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = stdout_pipe {
            let _ = p.take(MAX_PROBE_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    let _err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = stderr_pipe {
            let _ = p.take(MAX_PROBE_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                std::thread::sleep(left.min(Duration::from_millis(20)));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let Some(status) = status else {
        // Child has been killed & reaped; let reader threads finish draining/closing without blocking caller indefinitely.
        return None;
    };
    let remaining_out = deadline.saturating_duration_since(std::time::Instant::now());
    let Ok(stdout) = out_rx.recv_timeout(remaining_out) else {
        return None;
    };
    let remaining_err = deadline.saturating_duration_since(std::time::Instant::now());
    let Ok(stderr) = err_rx.recv_timeout(remaining_err) else {
        return None;
    };
    Some(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// Probes an executable at `path` with `--version` using closed stdin and a 2-second timeout while
/// keeping `HOME`/`XDG_*` intact so `mise` shims do not fail with trust prompts. Rejects non-zero
/// exits (dead shims).
#[must_use]
pub fn probe_binary_at(path: &Path, name: &str) -> Option<ProbedBinary> {
    let output = run_command_with_timeout(path, &["--version"], BINARY_PROBE_TIMEOUT)?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let raw_line = if !stdout.is_empty() {
        stdout.lines().next().unwrap_or("").trim().to_string()
    } else {
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
    };
    if raw_line.is_empty() {
        return None;
    }
    let semver = parse_semver_triple(&raw_line);
    Some(ProbedBinary {
        name: name.to_string(),
        path: path.to_string_lossy().into_owned(),
        version: raw_line,
        semver,
    })
}

/// Shim-safe binary probe: resolves `bin` on `PATH` and verifies `<bin> --version` exits 0 within
/// 2 seconds.
#[must_use]
pub fn probe_binary_version(bin: &str) -> Option<ProbedBinary> {
    let resolved = which::which(bin).ok()?;
    probe_binary_at(&resolved, bin)
}

fn macos_fallback_binary_candidates(home: &Path, harness: ClientHarness) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    for &alias in harness.binary_aliases() {
        out.push((
            alias.to_string(),
            home.join(".local").join("bin").join(alias),
        ));
        out.push((
            alias.to_string(),
            PathBuf::from("/opt/homebrew/bin").join(alias),
        ));
        out.push((
            alias.to_string(),
            PathBuf::from("/usr/local/bin").join(alias),
        ));
        out.push((
            alias.to_string(),
            home.join(".cargo").join("bin").join(alias),
        ));
    }
    match harness {
        ClientHarness::Cursor => out.push((
            "cursor".to_string(),
            PathBuf::from("/Applications/Cursor.app/Contents/Resources/app/bin/cursor"),
        )),
        ClientHarness::Zed => out.push((
            "zed".to_string(),
            PathBuf::from("/Applications/Zed.app/Contents/MacOS/cli"),
        )),
        ClientHarness::Agy => out.push((
            "agy".to_string(),
            PathBuf::from("/Applications/Antigravity.app/Contents/Resources/app/bin/agy"),
        )),
        _ => {}
    }
    out
}

fn probe_harness_binary(ctx: &ClientContext, harness: ClientHarness) -> Option<ProbedBinary> {
    if let Some(injected) = ctx.probed_versions.get(harness.slug()) {
        return Some(ProbedBinary {
            name: harness.slug().to_string(),
            path: harness.slug().to_string(),
            version: injected.clone(),
            semver: parse_semver_triple(injected),
        });
    }
    if !ctx.probe_binaries {
        return None;
    }
    for alias in harness.binary_aliases() {
        if let Some(probed) = probe_binary_version(alias) {
            return Some(probed);
        }
    }
    if ctx.os == Os::Macos {
        for (name, candidate) in macos_fallback_binary_candidates(&ctx.home, harness) {
            if candidate.is_file()
                && let Some(probed) = probe_binary_at(&candidate, &name)
            {
                return Some(probed);
            }
        }
    }
    None
}

fn probe_codex_hooks_feature(codex_path: &Path) -> Option<bool> {
    let output = run_command_with_timeout(codex_path, &["features", "list"], BINARY_PROBE_TIMEOUT)?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.first().copied() == Some("hooks") {
            if cols
                .iter()
                .any(|c| c.eq_ignore_ascii_case("true") || c.eq_ignore_ascii_case("enabled"))
            {
                return Some(true);
            }
            if cols
                .iter()
                .any(|c| c.eq_ignore_ascii_case("false") || c.eq_ignore_ascii_case("disabled"))
            {
                return Some(false);
            }
        }
    }
    None
}

struct VersionAdvisory {
    message: String,
    fix_command: String,
}

fn agy_version_advisory(probed: &ProbedBinary) -> Option<VersionAdvisory> {
    let (maj, min, pat) = probed.semver?;
    if (maj, min, pat) < (1, 5, 25) {
        return Some(VersionAdvisory {
            message: format!(
                "Antigravity {} (< 1.5.25) drops eager/alwaysLoad MCP tools in agy acp/Paseo and blocks matching tool calls on hook error; upgrade to >= 1.5.27 and restart open sessions.",
                probed.version
            ),
            fix_command: "agy update".to_string(),
        });
    }
    if (maj, min, pat) < (1, 5, 27) {
        return Some(VersionAdvisory {
            message: format!(
                "Antigravity {} (< 1.5.27) has a PreToolUse confinement deny gap on tools without static permission resources; upgrade to >= 1.5.27 and restart open sessions.",
                probed.version
            ),
            fix_command: "agy update".to_string(),
        });
    }
    None
}

fn agy_version_warning(probed: &ProbedBinary) -> Option<String> {
    agy_version_advisory(probed).map(|a| a.message)
}

/// Action to take on one configuration file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditAction {
    Create,
    Update,
    Delete,
    Blocked,
}

/// Kind of subtree delta for redacted structural previews.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaOp {
    Add,
    Update,
    Remove,
}

/// One redacted structural change covering ONLY Agent Chat's own keys or hooks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuralDelta {
    pub op: DeltaOp,
    pub key_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Value>,
}

/// Explanation and copyable snippet emitted when a file is read-only or Nix-managed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedEdit {
    pub reason: String,
    pub manual_snippet: String,
}

/// One planned file modification (raw contents are kept in memory for commit but omitted from
/// `Debug`, diff previews, and JSON plans so unrelated secrets never leak).
#[derive(Clone, PartialEq, Eq)]
pub struct PlannedEdit {
    pub harness: String,
    pub path: PathBuf,
    pub real_path: PathBuf,
    pub symlink_target: Option<PathBuf>,
    pub action: EditAction,
    pub before: Option<String>,
    pub after: String,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    pub deltas: Vec<StructuralDelta>,
    pub notes: Vec<String>,
    pub warnings: Vec<String>,
    pub fix_command: Option<String>,
    pub blocked: Option<BlockedEdit>,
    pub created_containers: Vec<String>,
    pub removed_containers: Vec<String>,
}

impl fmt::Debug for PlannedEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlannedEdit")
            .field("harness", &self.harness)
            .field("path", &self.path)
            .field("real_path", &self.real_path)
            .field("symlink_target", &self.symlink_target)
            .field("action", &self.action)
            .field("before_sha256", &self.before_sha256)
            .field("after_sha256", &self.after_sha256)
            .field("deltas", &self.deltas)
            .field("notes", &self.notes)
            .field("warnings", &self.warnings)
            .field("fix_command", &self.fix_command)
            .field("blocked", &self.blocked)
            .finish()
    }
}

/// Redacted, serializable summary of a [`PlannedEdit`] (zero raw file contents).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedEditSummary {
    pub harness: String,
    pub path: String,
    pub real_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
    pub action: EditAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_sha256: Option<String>,
    pub deltas: Vec<StructuralDelta>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<BlockedEdit>,
}

impl PlannedEdit {
    #[must_use]
    pub fn summary(&self) -> PlannedEditSummary {
        PlannedEditSummary {
            harness: self.harness.clone(),
            path: self.path.to_string_lossy().into_owned(),
            real_path: self.real_path.to_string_lossy().into_owned(),
            symlink_target: self
                .symlink_target
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            action: self.action,
            before_sha256: self.before_sha256.clone(),
            after_sha256: self.after_sha256.clone(),
            deltas: self.deltas.clone(),
            notes: self.notes.clone(),
            warnings: self.warnings.clone(),
            fix_command: self.fix_command.clone(),
            blocked: self.blocked.clone(),
        }
    }
}

/// Severity of a `doctor` diagnostic finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckSeverity {
    Ok,
    Warn,
    Fail,
}

/// Coherence finding emitted by `agentchat doctor`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoherenceCheck {
    pub ok: bool,
    pub severity: CheckSeverity,
    pub harness: String,
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_command: Option<String>,
}

impl CoherenceCheck {
    fn ok(harness: &str, code: &str, path: Option<&Path>, message: String) -> Self {
        Self {
            ok: true,
            severity: CheckSeverity::Ok,
            harness: harness.to_string(),
            code: code.to_string(),
            message,
            path: path.map(|p| p.to_string_lossy().into_owned()),
            fix_command: None,
        }
    }

    fn warn(
        harness: &str,
        code: &str,
        path: Option<&Path>,
        message: String,
        fix_command: Option<String>,
    ) -> Self {
        Self {
            ok: true,
            severity: CheckSeverity::Warn,
            harness: harness.to_string(),
            code: code.to_string(),
            message,
            path: path.map(|p| p.to_string_lossy().into_owned()),
            fix_command,
        }
    }

    fn fail(
        harness: &str,
        code: &str,
        path: Option<&Path>,
        message: String,
        fix_command: Option<String>,
    ) -> Self {
        Self {
            ok: false,
            severity: CheckSeverity::Fail,
            harness: harness.to_string(),
            code: code.to_string(),
            message,
            path: path.map(|p| p.to_string_lossy().into_owned()),
            fix_command,
        }
    }
}

/// Result of committing a batch of [`PlannedEdit`]s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyResult {
    pub contract_version: u32,
    pub tx_id: String,
    pub backup_dir: String,
    pub updated_paths: Vec<String>,
    pub removed_paths: Vec<String>,
}

/// Result of rolling back a backup transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackResult {
    pub contract_version: u32,
    pub tx_id: String,
    pub restored_paths: Vec<String>,
    pub deleted_paths: Vec<String>,
}

/// File status metadata returned by `agentchat clients list --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientFileStatus {
    pub role: String,
    pub path: String,
    pub real_path: String,
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
    pub readonly: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    pub status: String,
}

/// Per-harness inventory item returned by `agentchat clients list --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInventoryItem {
    pub id: String,
    pub display_name: String,
    pub detected: bool,
    pub configured: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub claude_channel: bool,
    pub hooks_supported: bool,
    pub hooks_configured: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hooks_incomplete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<ProbedBinary>,
    pub provenance: String,
    pub files: Vec<ClientFileStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// JSON output of `agentchat clients list --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientListDocument {
    pub contract_version: u32,
    pub workspace: bool,
    pub clients: Vec<ClientInventoryItem>,
}

/// JSON output of `agentchat clients plan --json` (and stdin input for `clients apply --plan-stdin`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientPlanDocument {
    pub contract_version: u32,
    pub workspace: bool,
    pub claude_channel: bool,
    pub enable: Vec<String>,
    pub disable: Vec<String>,
    pub has_blocked: bool,
    pub edits: Vec<PlannedEditSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_note: Option<String>,
}

fn paseo_detected(ctx: &ClientContext) -> bool {
    if ctx.home.join(".paseo").is_dir() {
        return true;
    }
    if ctx.probe_binaries {
        if env_path("PASEO_HOME").is_some_and(|p| p.exists()) {
            return true;
        }
        if which::which("paseo").is_ok() {
            return true;
        }
    }
    false
}

fn plan_restart_note(ctx: &ClientContext, enabling: bool, edits: &[PlannedEdit]) -> Option<String> {
    if enabling
        && edits
            .iter()
            .any(|e| e.blocked.is_none() && e.action != EditAction::Delete)
    {
        if paseo_detected(ctx) {
            Some("Restart open agent sessions (or Paseo daemon) to load Agent Chat.".to_string())
        } else {
            Some("Restart open agent sessions to load Agent Chat.".to_string())
        }
    } else {
        None
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct InstallLedger {
    #[serde(default)]
    created_files: BTreeSet<String>,
    #[serde(default)]
    created_containers: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    configured_harnesses: BTreeSet<String>,
}

impl InstallLedger {
    fn path(state_dir: &Path) -> PathBuf {
        state_dir.join("harness-install.json")
    }

    fn load(state_dir: &Path) -> Self {
        let path = Self::path(state_dir);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    fn save(&self, state_dir: &Path) -> Result<(), CliError> {
        let path = Self::path(state_dir);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| CliError::Io(format!("create state dir {}: {e}", parent.display())))?;
        }
        let mut body = serde_json::to_string_pretty(self)
            .map_err(|e| CliError::Io(format!("serialize install ledger: {e}")))?;
        body.push('\n');
        write_atomic_preserving_perms(&path, body.as_bytes(), path.exists())
    }

    fn path_key(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }

    fn file_created_by_us(&self, real_path: &Path) -> bool {
        self.created_files.contains(&Self::path_key(real_path))
    }

    fn container_created_by_us(&self, real_path: &Path, container: &str) -> bool {
        self.created_containers
            .get(&Self::path_key(real_path))
            .is_some_and(|set| set.contains(container))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct LedgerDelta {
    #[serde(default)]
    harness: String,
    #[serde(default)]
    was_created_file: bool,
    #[serde(default)]
    was_configured_harness: bool,
    #[serde(default)]
    prev_containers: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BackupManifestEntry {
    index: usize,
    path: String,
    real_path: String,
    existed_before: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    before_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    after_sha256: Option<String>,
    action: EditAction,
    #[serde(default)]
    ledger_before: LedgerDelta,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BackupManifest {
    contract_version: u32,
    tx_id: String,
    entries: Vec<BackupManifestEntry>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[allow(
    clippy::disallowed_types,
    reason = "transaction IDs include wall-clock milliseconds so backup directories sort chronologically"
)]
fn now_epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn server_key() -> &'static str {
    Brand::CURRENT.product_name
}

fn agy_owner_key() -> &'static str {
    Brand::CURRENT.slug
}

fn legacy_server_keys() -> Vec<&'static str> {
    let cur = server_key();
    if cur == "agent-chat" {
        vec!["agent-chat"]
    } else {
        vec![cur, "agent-chat"]
    }
}

fn legacy_agy_owner_keys() -> Vec<&'static str> {
    let cur = agy_owner_key();
    if cur == "agentchat" {
        vec!["agentchat"]
    } else {
        vec![cur, "agentchat"]
    }
}

/// Resolution result for a target config path before planning or mutating it.
#[derive(Clone, Debug)]
struct ResolvedTarget {
    display_path: PathBuf,
    real_path: PathBuf,
    symlink_target: Option<PathBuf>,
    blocked_reason: Option<String>,
}

fn is_nix_store_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.starts_with("/nix/store/") || s.contains("/nix/store/")
}

fn nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.exists() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

fn check_write_blocked(real_path: &Path, exists: bool) -> Option<String> {
    if is_nix_store_path(real_path) {
        return Some(format!(
            "target {} is inside a read-only Nix store; edit your Nix/Home-Manager configuration instead",
            real_path.display()
        ));
    }
    if exists {
        if let Ok(meta) = std::fs::metadata(real_path)
            && meta.permissions().readonly()
        {
            return Some(format!(
                "target {} is read-only; adjust permissions or apply the snippet manually",
                real_path.display()
            ));
        }
        if let Err(err) = OpenOptions::new().write(true).open(real_path)
            && err.kind() == std::io::ErrorKind::PermissionDenied
        {
            return Some(format!(
                "target {} is not writable (permission denied); apply the snippet manually",
                real_path.display()
            ));
        }
    }
    if let Some(parent) = nearest_existing_ancestor(real_path)
        && let Ok(meta) = std::fs::metadata(&parent)
        && meta.permissions().readonly()
    {
        return Some(format!(
            "parent directory {} is read-only; apply the snippet manually",
            parent.display()
        ));
    }
    None
}

/// Allowlist-projects an arbitrary JSON subtree into a secret-safe structural summary for
/// [`StructuralDelta`], `PlannedEdit::Debug`, `--json` plans, and `render_diff`. Never copies
/// arbitrary `env`, `headers`, `Authorization`, tokens, custom args, or raw user hook commands.
fn redact_delta_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                match k.as_str() {
                    "type" | "source" | "statusMessage" | "matcher" => {
                        if let Some(s) = v.as_str() {
                            out.insert(k.clone(), Value::String(s.to_string()));
                        }
                    }
                    "enabled" | "disabled" | "eager" => {
                        if let Some(b) = v.as_bool() {
                            out.insert(k.clone(), Value::Bool(b));
                        }
                    }
                    "timeout" | "timeoutSeconds" => {
                        if v.is_number() {
                            out.insert(k.clone(), v.clone());
                        }
                    }
                    "command" => match v {
                        Value::String(s) => {
                            if let Some(bin) = extract_hook_command_binary(s) {
                                out.insert(k.clone(), Value::String(bin));
                            }
                        }
                        Value::Array(arr) => {
                            if let Some(first) = arr.first().and_then(Value::as_str) {
                                out.insert(k.clone(), json!([first]));
                            }
                        }
                        Value::Object(cmd_obj) => {
                            let mut safe_cmd = Map::new();
                            if let Some(p) = cmd_obj.get("path").and_then(Value::as_str) {
                                safe_cmd.insert("path".to_string(), Value::String(p.to_string()));
                            }
                            if let Some(args) = cmd_obj.get("args").and_then(Value::as_array) {
                                safe_cmd.insert("args".to_string(), redact_safe_args(args));
                            }
                            out.insert(k.clone(), Value::Object(safe_cmd));
                        }
                        _ => {}
                    },
                    "args" => {
                        if let Some(arr) = v.as_array() {
                            out.insert(k.clone(), redact_safe_args(arr));
                        }
                    }
                    "tools" => {
                        if let Some(tools_obj) = v.as_object() {
                            let mut safe_tools = Map::new();
                            for (tk, tv) in tools_obj {
                                if let Some(tobj) = tv.as_object() {
                                    let mut safe_t = Map::new();
                                    if let Some(e) = tobj.get("eager").and_then(Value::as_bool) {
                                        safe_t.insert("eager".to_string(), Value::Bool(e));
                                    }
                                    if let Some(bg) = tobj.get("background").and_then(Value::as_str)
                                    {
                                        safe_t.insert(
                                            "background".to_string(),
                                            Value::String(bg.to_string()),
                                        );
                                    }
                                    safe_tools.insert(tk.clone(), Value::Object(safe_t));
                                }
                            }
                            out.insert(k.clone(), Value::Object(safe_tools));
                        }
                    }
                    "hooks" => {
                        if let Some(arr) = v.as_array() {
                            out.insert(
                                k.clone(),
                                Value::Array(arr.iter().map(redact_delta_value).collect()),
                            );
                        }
                    }
                    // Agy owner-keyed hook maps: preserve event names and redacted handler summaries.
                    "SessionStart" | "PreInvocation" | "PreToolUse" | "Stop"
                    | "UserPromptSubmit" => {
                        if let Some(arr) = v.as_array() {
                            out.insert(
                                k.clone(),
                                Value::Array(arr.iter().map(redact_delta_value).collect()),
                            );
                        }
                    }
                    // Explicitly omit `env`, `headers`, and all unknown keys so secrets never leak.
                    _ => {}
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(redact_delta_value).collect()),
        Value::Bool(_) | Value::Number(_) | Value::Null => val.clone(),
        Value::String(_) => Value::String("<redacted>".to_string()),
    }
}

fn redact_safe_args(args: &[Value]) -> Value {
    const SAFE_FLAGS: &[&str] = &["--park", "background", "--claude-channel"];
    let safe: Vec<Value> = args
        .iter()
        .map(|a| match a.as_str() {
            Some(s) if SAFE_FLAGS.contains(&s) => Value::String(s.to_string()),
            _ => Value::String("<redacted>".to_string()),
        })
        .collect();
    Value::Array(safe)
}

/// Normalizes a display path by resolving `.` / `..` and canonicalizing existing ancestor
/// directories WITHOUT dereferencing a symlink at the final path component.
fn normalize_display_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(comp);
                }
            }
            other => normalized.push(other),
        }
    }
    if let (Some(parent), Some(name)) = (normalized.parent(), normalized.file_name()) {
        return normalize_abs_path(parent).join(name);
    }
    normalized
}

fn resolve_write_target(path: &Path) -> Result<ResolvedTarget, CliError> {
    let normalized_display = normalize_display_path(path);
    match inspect_symlink_chain(path) {
        SymlinkInspect::Missing => {
            let real_path = normalize_abs_path(path);
            let blocked_reason = check_write_blocked(&real_path, false);
            Ok(ResolvedTarget {
                display_path: normalized_display,
                real_path,
                symlink_target: None,
                blocked_reason,
            })
        }
        SymlinkInspect::Direct(p) => {
            let real_path = normalize_abs_path(&p);
            let blocked_reason = check_write_blocked(&real_path, true);
            Ok(ResolvedTarget {
                display_path: normalized_display,
                real_path,
                symlink_target: None,
                blocked_reason,
            })
        }
        SymlinkInspect::ResolvedSymlink {
            link_path,
            real_target,
        } => {
            let real_target = normalize_abs_path(&real_target);
            let blocked_reason = check_write_blocked(&real_target, true);
            Ok(ResolvedTarget {
                display_path: normalize_display_path(&link_path),
                real_path: real_target.clone(),
                symlink_target: Some(real_target),
                blocked_reason,
            })
        }
        SymlinkInspect::DanglingSymlink { link_path, target } => Err(CliError::Usage(format!(
            "refusing to modify dangling symlink {} -> {} (fix or remove the symlink first)",
            link_path.display(),
            target.display()
        ))),
        SymlinkInspect::Loop { link_path } => Err(CliError::Usage(format!(
            "refusing to modify symlink loop at {}",
            link_path.display()
        ))),
        SymlinkInspect::IoError(err) => {
            Err(CliError::Io(format!("inspect {}: {err}", path.display())))
        }
    }
}

/// Quotes a CLI binary path for shell hook execution using OS-appropriate quoting and rejecting
/// control characters or newlines.
///
/// # Errors
/// Returns a usage error if `cli_bin` is empty or contains control characters.
pub fn quote_hook_bin(cli_bin: &str, os: Os) -> Result<String, CliError> {
    if cli_bin.is_empty() {
        return Err(CliError::Usage(
            "CLI binary path for hook command cannot be empty".to_string(),
        ));
    }
    if cli_bin.chars().any(char::is_control) {
        return Err(CliError::Usage(
            "CLI binary path for hook command contains forbidden control characters".to_string(),
        ));
    }
    match os {
        Os::Linux | Os::Macos => {
            let safe = cli_bin
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'));
            if safe {
                return Ok(cli_bin.to_string());
            }
            let escaped = cli_bin.replace('\'', "'\\''");
            Ok(format!("'{escaped}'"))
        }
        Os::Windows => {
            let safe = cli_bin.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '/' | '\\' | ':' | '.' | '_' | '-')
            });
            if safe {
                return Ok(cli_bin.to_string());
            }
            let escaped = cli_bin.replace('"', "\\\"");
            Ok(format!("\"{escaped}\""))
        }
    }
}

/// Splits a hook command line into shell words, rejecting unquoted shell chaining or redirection
/// operators so user shell commands containing "agentchat hook ..." as arguments or chained calls
/// are never misidentified as Agent Chat-owned hooks.
fn split_hook_command_words(cmd: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = cmd.chars().peekable();

    while let Some(c) = chars.next() {
        if c.is_control() {
            return None;
        }
        match c {
            ' ' | '\t' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                let mut closed = false;
                for sc in chars.by_ref() {
                    if sc == '\'' {
                        closed = true;
                        break;
                    }
                    cur.push(sc);
                }
                if !closed {
                    return None;
                }
            }
            '"' => {
                in_word = true;
                let mut closed = false;
                while let Some(dc) = chars.next() {
                    if dc == '\\' {
                        let next = chars.next()?;
                        if matches!(next, '"' | '\\' | '$' | '`') {
                            cur.push(next);
                        } else {
                            cur.push('\\');
                            cur.push(next);
                        }
                        continue;
                    }
                    if dc == '"' {
                        closed = true;
                        break;
                    }
                    cur.push(dc);
                }
                if !closed {
                    return None;
                }
            }
            ';' | '|' | '&' | '>' | '<' | '`' | '(' | ')' => return None,
            '$' if chars.peek() == Some(&'(') => return None,
            '\\' => {
                in_word = true;
                let next = chars.next()?;
                cur.push(next);
            }
            other => {
                in_word = true;
                cur.push(other);
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    (!words.is_empty()).then_some(words)
}

fn is_known_cli_binary_name(bin: &str) -> bool {
    let base = Path::new(bin)
        .file_name()
        .and_then(|s| s.to_str())
        .or_else(|| bin.rsplit(['/', '\\']).next())
        .unwrap_or(bin);
    let stem = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".EXE"))
        .unwrap_or(base);
    stem.eq_ignore_ascii_case(Brand::CURRENT.bin_cli)
        || stem.eq_ignore_ascii_case("agentchat")
        || stem.eq_ignore_ascii_case("agent-chat")
}

fn is_agentchat_hook_command(cmd: &str, harness: &str) -> bool {
    let Some(words) = split_hook_command_words(cmd) else {
        return false;
    };
    if words.len() != 4 {
        return false;
    }
    is_known_cli_binary_name(&words[0])
        && words[1] == "hook"
        && words[2].eq_ignore_ascii_case(harness)
        && !words[3].is_empty()
        && words[3]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn is_wildcard_pretool_matcher(group: &Value) -> bool {
    group.get("matcher").and_then(Value::as_str).map(str::trim) == Some("*")
}

fn is_agentchat_hook_entry(val: &Value, harness: &str) -> bool {
    if let Some(cmd) = val.get("command").and_then(Value::as_str)
        && is_agentchat_hook_command(cmd, harness)
    {
        return true;
    }
    if let Some(hooks) = val.get("hooks").and_then(Value::as_array) {
        return hooks.iter().any(|h| {
            h.get("command")
                .and_then(Value::as_str)
                .is_some_and(|c| is_agentchat_hook_command(c, harness))
        });
    }
    false
}

fn entry_is_disabled_json(val: &Value) -> bool {
    val.get("disabled").and_then(Value::as_bool) == Some(true)
        || val.get("enabled").and_then(Value::as_bool) == Some(false)
}

fn apply_disabled_preservation_json(
    existing: Option<&Value>,
    new_entry: &mut Value,
    warnings: &mut Vec<String>,
) {
    let Some(old) = existing else {
        return;
    };
    if !entry_is_disabled_json(old) {
        return;
    }
    if let Some(obj) = new_entry.as_object_mut() {
        if old.get("disabled").and_then(Value::as_bool) == Some(true) {
            obj.insert("disabled".to_string(), Value::Bool(true));
        }
        if old.get("enabled").and_then(Value::as_bool) == Some(false) {
            obj.insert("enabled".to_string(), Value::Bool(false));
        }
    }
    warnings.push(
        "Existing Agent Chat entry is explicitly disabled; preserving its disabled flag instead of silently re-enabling."
            .to_string(),
    );
}

fn manual_json_snippet(path_segments: &[&str], value: &Value) -> String {
    let mut current = value.clone();
    for seg in path_segments.iter().rev() {
        let mut map = Map::new();
        map.insert((*seg).to_string(), current);
        current = Value::Object(map);
    }
    serde_json::to_string_pretty(&current).unwrap_or_else(|_| current.to_string())
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal edit builder taking explicit metadata and delta fields"
)]
fn build_planned_edit(
    harness: &str,
    target: &ResolvedTarget,
    before: Option<String>,
    after: String,
    delete_file: bool,
    deltas: Vec<StructuralDelta>,
    notes: Vec<String>,
    warnings: Vec<String>,
    manual_snippet: String,
    created_containers: Vec<String>,
    removed_containers: Vec<String>,
) -> Option<PlannedEdit> {
    if !delete_file && before.as_deref() == Some(after.as_str()) {
        return None;
    }
    let before_sha256 = before.as_deref().map(|s| sha256_hex(s.as_bytes()));
    let after_sha256 = if delete_file {
        None
    } else {
        Some(sha256_hex(after.as_bytes()))
    };
    let (action, blocked) = if let Some(reason) = &target.blocked_reason {
        (
            EditAction::Blocked,
            Some(BlockedEdit {
                reason: reason.clone(),
                manual_snippet,
            }),
        )
    } else if delete_file {
        (EditAction::Delete, None)
    } else if before.is_none() {
        (EditAction::Create, None)
    } else {
        (EditAction::Update, None)
    };
    Some(PlannedEdit {
        harness: harness.to_string(),
        path: target.display_path.clone(),
        real_path: target.real_path.clone(),
        symlink_target: target.symlink_target.clone(),
        action,
        before,
        after,
        before_sha256,
        after_sha256,
        deltas,
        notes,
        warnings,
        fix_command: None,
        blocked,
        created_containers,
        removed_containers,
    })
}

type LoadedJsonDoc = (Option<String>, Map<String, Value>, TextMeta);

fn load_json_doc_for_edit(path: &Path, format: ConfigFormat) -> Result<LoadedJsonDoc, CliError> {
    match read_config_doc(path, format) {
        ConfigDocState::Missing => Ok((None, Map::new(), TextMeta::default())),
        ConfigDocState::Empty { raw, meta } => Ok((Some(raw), Map::new(), meta)),
        ConfigDocState::ParsedJson { value, raw, meta } => Ok((Some(raw), value, meta)),
        ConfigDocState::DanglingSymlink { target } => Err(CliError::Usage(format!(
            "refusing to modify dangling symlink {} -> {}",
            path.display(),
            target.display()
        ))),
        ConfigDocState::UnsupportedEncoding { reason } => {
            Err(CliError::Usage(format!("{}: {reason}", path.display())))
        }
        ConfigDocState::InvalidSyntax { error, .. } => Err(CliError::Usage(format!(
            "invalid JSON in {}: {error}",
            path.display()
        ))),
        ConfigDocState::WrongRoot { found, .. } => Err(CliError::Usage(format!(
            "expected a JSON object at top level of {}, found {found}",
            path.display()
        ))),
        ConfigDocState::Unreadable { error } => {
            Err(CliError::Io(format!("read {}: {error}", path.display())))
        }
        ConfigDocState::ParsedToml { .. } => Err(CliError::Usage(format!(
            "expected JSON in {}",
            path.display()
        ))),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal helper passing explicit JSON server edit parameters"
)]
fn plan_json_server_edit(
    harness: &str,
    path: PathBuf,
    container_path: &[&str],
    mut entry: Value,
    format: ConfigFormat,
    remove: bool,
    notes: Vec<String>,
    ledger: &InstallLedger,
) -> Result<Option<PlannedEdit>, CliError> {
    let target = resolve_write_target(&path)?;
    let (before, root, _meta) = load_json_doc_for_edit(&path, format)?;
    if remove && (before.is_none() || root.is_empty()) {
        return Ok(None);
    }

    let mut warnings = Vec::new();
    let key = server_key();
    let mut full_path: Vec<&str> = container_path.to_vec();
    full_path.push(key);

    if remove {
        let mut current_raw = before.clone().unwrap_or_default();
        let mut current_root = root.clone();
        let mut deltas = Vec::new();
        let mut removed_containers = Vec::new();

        for candidate_key in legacy_server_keys() {
            let mut key_path: Vec<&str> = container_path.to_vec();
            key_path.push(candidate_key);
            if let Some(prev_val) = lookup_nested_value(&current_root, &key_path) {
                match surgical_remove_object_entry(&current_raw, &key_path, format) {
                    Ok(Some(patched)) => {
                        deltas.push(StructuralDelta {
                            op: DeltaOp::Remove,
                            key_path: key_path.join("."),
                            before: Some(redact_delta_value(prev_val)),
                            after: None,
                        });
                        current_raw = patched;
                        remove_nested_in_map(&mut current_root, &key_path);
                    }
                    Ok(None) => {}
                    Err(e) => {
                        return Err(CliError::Usage(format!(
                            "cannot update {}: {e}",
                            path.display()
                        )));
                    }
                }
            }
        }
        if deltas.is_empty() {
            return Ok(None);
        }

        // Prune emptied container(s) only if we emptied them and they were created by Agent Chat.
        for depth in (1..=container_path.len()).rev() {
            let sub = &container_path[..depth];
            let container_name = sub.join(".");
            let is_empty_obj = lookup_nested_value(&current_root, sub)
                .and_then(Value::as_object)
                .is_some_and(Map::is_empty);
            if is_empty_obj
                && ledger.container_created_by_us(&target.real_path, &container_name)
                && let Ok(Some(patched)) = surgical_remove_object_entry(&current_raw, sub, format)
            {
                current_raw = patched;
                remove_nested_in_map(&mut current_root, sub);
                removed_containers.push(container_name);
            }
        }

        let delete_file = current_root.is_empty() && ledger.file_created_by_us(&target.real_path);
        let snippet = format!("Remove `{}` from {}", full_path.join("."), path.display());
        return Ok(build_planned_edit(
            harness,
            &target,
            before,
            current_raw,
            delete_file,
            deltas,
            notes,
            warnings,
            snippet,
            Vec::new(),
            removed_containers,
        ));
    }

    // Install / update path
    // Validate existing intermediate containers are objects.
    let mut created_containers = Vec::new();
    {
        let mut cursor = &root;
        for depth in 0..container_path.len() {
            let seg = container_path[depth];
            match cursor.get(seg) {
                Some(Value::Object(child)) => cursor = child,
                Some(_) => {
                    return Err(CliError::Usage(format!(
                        "expected JSON object for `{}` in {}",
                        container_path[..=depth].join("."),
                        path.display()
                    )));
                }
                None => {
                    for rem in depth..container_path.len() {
                        created_containers.push(container_path[..=rem].join("."));
                    }
                    break;
                }
            }
        }
    }

    let existing = lookup_nested_value(&root, &full_path).cloned();
    apply_disabled_preservation_json(existing.as_ref(), &mut entry, &mut warnings);

    let source_raw = before.as_deref().unwrap_or("");
    if let Some(dup) = find_duplicate_key_along_path(source_raw, &full_path, format)
        .map_err(|e| CliError::Usage(format!("cannot inspect {}: {e}", path.display())))?
    {
        return Err(CliError::Usage(format!(
            "cannot update {}: duplicate JSON key `{dup}` makes this file ambiguous",
            path.display()
        )));
    }
    let after = surgical_upsert_object_entry(source_raw, &full_path, &entry, format)
        .map_err(|e| CliError::Usage(format!("cannot update {}: {e}", path.display())))?;

    if existing.as_ref() == Some(&entry) {
        return Ok(None);
    }

    let delta = StructuralDelta {
        op: if existing.is_some() {
            DeltaOp::Update
        } else {
            DeltaOp::Add
        },
        key_path: full_path.join("."),
        before: existing.as_ref().map(redact_delta_value),
        after: Some(redact_delta_value(&entry)),
    };
    let snippet = manual_json_snippet(&full_path, &entry);
    Ok(build_planned_edit(
        harness,
        &target,
        before,
        after,
        false,
        vec![delta],
        notes,
        warnings,
        snippet,
        created_containers,
        Vec::new(),
    ))
}

fn lookup_nested_value<'a>(root: &'a Map<String, Value>, path: &[&str]) -> Option<&'a Value> {
    let first = root.get(*path.first()?)?;
    let mut cur = first;
    for seg in &path[1..] {
        cur = cur.as_object()?.get(*seg)?;
    }
    Some(cur)
}

fn remove_nested_in_map(root: &mut Map<String, Value>, path: &[&str]) {
    if path.is_empty() {
        return;
    }
    if path.len() == 1 {
        root.remove(path[0]);
        return;
    }
    if let Some(Value::Object(child)) = root.get_mut(path[0]) {
        remove_nested_in_map(child, &path[1..]);
    }
}

fn plan_opencode_edit(
    ctx: &ClientContext,
    path: PathBuf,
    remove: bool,
    ledger: &InstallLedger,
) -> Result<Option<PlannedEdit>, CliError> {
    let target = resolve_write_target(&path)?;
    let (before, root, _) = load_json_doc_for_edit(&path, ConfigFormat::Jsonc)?;
    if remove && (before.is_none() || root.is_empty()) {
        return Ok(None);
    }

    let key = server_key();
    let has_native_servers = root
        .get("mcp")
        .and_then(Value::as_object)
        .and_then(|m| m.get("servers"))
        .is_some();
    let legacy_exists = root
        .get("mcp")
        .and_then(Value::as_object)
        .and_then(|m| m.get(key))
        .is_some_and(Value::is_object);

    if remove {
        let mut current_raw = before.clone().unwrap_or_default();
        let mut current_root = root.clone();
        let mut deltas = Vec::new();
        let mut removed_containers = Vec::new();

        for container in [&["mcp", "servers"][..], &["mcp"][..]] {
            for candidate_key in legacy_server_keys() {
                let mut kp: Vec<&str> = container.to_vec();
                kp.push(candidate_key);
                if let Some(prev) = lookup_nested_value(&current_root, &kp).cloned()
                    && let Ok(Some(patched)) =
                        surgical_remove_object_entry(&current_raw, &kp, ConfigFormat::Jsonc)
                {
                    deltas.push(StructuralDelta {
                        op: DeltaOp::Remove,
                        key_path: kp.join("."),
                        before: Some(redact_delta_value(&prev)),
                        after: None,
                    });
                    current_raw = patched;
                    remove_nested_in_map(&mut current_root, &kp);
                }
            }
        }
        if deltas.is_empty() {
            return Ok(None);
        }
        for sub in [&["mcp", "servers"][..], &["mcp"][..]] {
            let name = sub.join(".");
            let is_empty = lookup_nested_value(&current_root, sub)
                .and_then(Value::as_object)
                .is_some_and(Map::is_empty);
            if is_empty
                && ledger.container_created_by_us(&target.real_path, &name)
                && let Ok(Some(patched)) =
                    surgical_remove_object_entry(&current_raw, sub, ConfigFormat::Jsonc)
            {
                current_raw = patched;
                remove_nested_in_map(&mut current_root, sub);
                removed_containers.push(name);
            }
        }
        let delete_file = current_root.is_empty() && ledger.file_created_by_us(&target.real_path);
        return Ok(build_planned_edit(
            "opencode",
            &target,
            before,
            current_raw,
            delete_file,
            deltas,
            Vec::new(),
            Vec::new(),
            format!("Remove Agent Chat entry from {}", path.display()),
            Vec::new(),
            removed_containers,
        ));
    }

    // Preserve legacy `mcp.<name>` if it already exists and `mcp.servers` does not; otherwise write
    // OpenCode 2.5.1 native `mcp.servers.<name>`.
    let container_path: &[&str] = if legacy_exists && !has_native_servers {
        &["mcp"]
    } else {
        &["mcp", "servers"]
    };
    let mut full_path: Vec<&str> = container_path.to_vec();
    full_path.push(key);
    let existing = lookup_nested_value(&root, &full_path);
    let timeout = existing
        .and_then(|e| e.get("timeout"))
        .and_then(Value::as_u64)
        .filter(|&t| t >= OPENCODE_MCP_TIMEOUT_MS)
        .unwrap_or(OPENCODE_MCP_TIMEOUT_MS);

    let entry = json!({
        "type": "local",
        "command": [ctx.mcp_bin],
        "enabled": true,
        "timeout": timeout,
    });
    plan_json_server_edit(
        "opencode",
        path,
        container_path,
        entry,
        ConfigFormat::Jsonc,
        false,
        Vec::new(),
        ledger,
    )
}

fn plan_zed_edit(
    ctx: &ClientContext,
    path: PathBuf,
    remove: bool,
    ledger: &InstallLedger,
) -> Result<Option<PlannedEdit>, CliError> {
    if remove {
        return plan_json_server_edit(
            "zed",
            path,
            &["context_servers"],
            Value::Null,
            ConfigFormat::Jsonc,
            true,
            Vec::new(),
            ledger,
        );
    }
    let (_before, root, _) = load_json_doc_for_edit(&path, ConfigFormat::Jsonc)?;
    let existing = lookup_nested_value(&root, &["context_servers", server_key()]);
    let entry = if let Some(obj) = existing.and_then(Value::as_object)
        && obj.get("source").and_then(Value::as_str) == Some("custom")
        && obj.get("command").is_some_and(Value::is_string)
    {
        let mut updated = obj.clone();
        updated.insert("command".to_string(), json!(ctx.mcp_bin));
        Value::Object(updated)
    } else {
        json!({
            "command": {
                "path": ctx.mcp_bin,
                "args": [],
            }
        })
    };
    plan_json_server_edit(
        "zed",
        path,
        &["context_servers"],
        entry,
        ConfigFormat::Jsonc,
        false,
        Vec::new(),
        ledger,
    )
}

/// Finds the first existing Agent Chat hook command spec for `harness` in a hook event array
/// (either a direct command entry or nested inside a matcher group's `hooks` array).
fn find_existing_hook_spec<'a>(entries: &'a [Value], harness: &str) -> Option<&'a Value> {
    for entry in entries {
        if entry
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|c| is_agentchat_hook_command(c, harness))
        {
            return Some(entry);
        }
        if let Some(inner) = entry.get("hooks").and_then(Value::as_array) {
            for h in inner {
                if h.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|c| is_agentchat_hook_command(c, harness))
                {
                    return Some(h);
                }
            }
        }
    }
    None
}

/// Preserves any user-configured integer hook timeout `>= HOOK_TIMEOUT_SECONDS`, bumping only
/// missing or lower timeouts up to `HOOK_TIMEOUT_SECONDS`.
fn preserved_hook_timeout(existing: Option<&Value>) -> u64 {
    existing
        .and_then(|v| v.get("timeout"))
        .and_then(Value::as_u64)
        .filter(|&t| t >= HOOK_TIMEOUT_SECONDS)
        .unwrap_or(HOOK_TIMEOUT_SECONDS)
}

fn upsert_hook_file(
    path: PathBuf,
    harness: &str,
    cli_bin: &str,
    os: Os,
    events: &[&str],
    remove: bool,
    ledger: &InstallLedger,
) -> Result<Option<PlannedEdit>, CliError> {
    let target = resolve_write_target(&path)?;
    let (before, root, _meta) = load_json_doc_for_edit(&path, ConfigFormat::Json)?;
    if remove && (before.is_none() || root.is_empty()) {
        return Ok(None);
    }

    let mut warnings = Vec::new();
    let mut notes = Vec::new();
    if harness == "claude" && !remove {
        if root.get("disableAllHooks").and_then(Value::as_bool) == Some(true) {
            warnings.push(
                "Claude Code `disableAllHooks` is true in this settings file; Agent Chat hooks will not execute until it is disabled."
                    .to_string(),
            );
        }
        if root.get("allowManagedHooksOnly").and_then(Value::as_bool) == Some(true) {
            warnings.push(
                "Claude Code `allowManagedHooksOnly` is true in this settings file; user hooks will be ignored."
                    .to_string(),
            );
        }
    }

    if remove {
        let Some(hooks_obj) = root.get("hooks").and_then(Value::as_object) else {
            return Ok(None);
        };
        let mut current_raw = before.clone().unwrap_or_default();
        let mut current_hooks = hooks_obj.clone();
        let mut deltas = Vec::new();
        let mut removed_containers = Vec::new();

        for event in events {
            let Some(orig_val) = hooks_obj.get(*event) else {
                continue;
            };
            let Some(orig_list) = orig_val.as_array() else {
                return Err(CliError::Usage(format!(
                    "expected JSON array for hooks.{event} in {}",
                    path.display()
                )));
            };
            let mut new_list = Vec::with_capacity(orig_list.len());
            let mut changed_event = false;
            for group in orig_list {
                if let Some(cmd) = group.get("command").and_then(Value::as_str)
                    && is_agentchat_hook_command(cmd, harness)
                {
                    changed_event = true;
                    continue;
                }
                if let Some(group_obj) = group.as_object()
                    && let Some(inner) = group_obj.get("hooks").and_then(Value::as_array)
                {
                    let filtered: Vec<Value> = inner
                        .iter()
                        .filter(|h| {
                            !h.get("command")
                                .and_then(Value::as_str)
                                .is_some_and(|c| is_agentchat_hook_command(c, harness))
                        })
                        .cloned()
                        .collect();
                    if filtered.len() != inner.len() {
                        changed_event = true;
                        if !filtered.is_empty() {
                            let mut updated_group = group_obj.clone();
                            updated_group.insert("hooks".to_string(), Value::Array(filtered));
                            new_list.push(Value::Object(updated_group));
                        }
                        continue;
                    }
                }
                new_list.push(group.clone());
            }
            if !changed_event {
                continue;
            }
            deltas.push(StructuralDelta {
                op: DeltaOp::Remove,
                key_path: format!("hooks.{event}"),
                before: None,
                after: None,
            });
            if new_list.is_empty() {
                if let Ok(Some(patched)) = surgical_remove_object_entry(
                    &current_raw,
                    &["hooks", event],
                    ConfigFormat::Json,
                ) {
                    current_raw = patched;
                }
                current_hooks.remove(*event);
            } else {
                let updated_val = Value::Array(new_list);
                current_raw = surgical_upsert_object_entry(
                    &current_raw,
                    &["hooks", event],
                    &updated_val,
                    ConfigFormat::Json,
                )
                .map_err(|e| CliError::Usage(format!("cannot update {}: {e}", path.display())))?;
                current_hooks.insert((*event).to_string(), updated_val);
            }
        }
        if deltas.is_empty() {
            return Ok(None);
        }

        let mut remaining_root = root.clone();
        if current_hooks.is_empty() {
            if ledger.container_created_by_us(&target.real_path, "hooks")
                && let Ok(Some(patched)) =
                    surgical_remove_object_entry(&current_raw, &["hooks"], ConfigFormat::Json)
            {
                current_raw = patched;
                remaining_root.remove("hooks");
                removed_containers.push("hooks".to_string());
            } else {
                remaining_root.insert("hooks".to_string(), Value::Object(current_hooks));
            }
        } else {
            remaining_root.insert("hooks".to_string(), Value::Object(current_hooks));
        }

        let delete_file = remaining_root.is_empty() && ledger.file_created_by_us(&target.real_path);
        return Ok(build_planned_edit(
            harness,
            &target,
            before,
            current_raw,
            delete_file,
            deltas,
            notes,
            warnings,
            format!("Remove Agent Chat hooks from {}", path.display()),
            Vec::new(),
            removed_containers,
        ));
    }

    // Install / update hooks IN PLACE (preserving group/handler indices for Codex trusted_hash!).
    if let Some(existing_hooks) = root.get("hooks")
        && !existing_hooks.is_object()
    {
        return Err(CliError::Usage(format!(
            "expected JSON object for `hooks` in {}",
            path.display()
        )));
    }
    let created_containers = if root.contains_key("hooks") {
        Vec::new()
    } else {
        vec!["hooks".to_string()]
    };

    let quoted = quote_hook_bin(cli_bin, os)?;
    let mut current_raw = before.clone().unwrap_or_default();
    let mut deltas = Vec::new();
    let mut snippet_hooks = Map::new();

    for event in events {
        let existing_list = match root
            .get("hooks")
            .and_then(Value::as_object)
            .and_then(|h| h.get(*event))
        {
            Some(Value::Array(arr)) => arr.clone(),
            Some(_) => {
                return Err(CliError::Usage(format!(
                    "expected JSON array for hooks.{event} in {}",
                    path.display()
                )));
            }
            None => Vec::new(),
        };

        let timeout = preserved_hook_timeout(find_existing_hook_spec(&existing_list, harness));
        let cmd = format!("{quoted} hook {harness} {event}");
        let mut hook_spec = json!({
            "type": "command",
            "command": cmd,
            "timeout": timeout,
        });
        if harness == "codex"
            && let Some(spec_obj) = hook_spec.as_object_mut()
        {
            spec_obj.insert("statusMessage".to_string(), json!("agent-chat-hook"));
        }

        let mut new_group = json!({
            "hooks": [hook_spec.clone()]
        });
        if *event == "PreToolUse"
            && let Some(obj) = new_group.as_object_mut()
        {
            obj.insert("matcher".to_string(), json!("*"));
        }
        snippet_hooks.insert((*event).to_string(), Value::Array(vec![new_group.clone()]));

        let mut updated_list = existing_list.clone();
        let mut found_in_place = false;
        let mut prev_spec: Option<Value> = None;

        // First pass: locate the first Agent Chat hook and update it IN PLACE.
        let mut group_idx = 0usize;
        while group_idx < updated_list.len() {
            let is_direct = updated_list[group_idx]
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(|c| is_agentchat_hook_command(c, harness));
            if is_direct {
                if !found_in_place {
                    prev_spec = Some(updated_list[group_idx].clone());
                    updated_list[group_idx] = new_group.clone();
                    found_in_place = true;
                    group_idx += 1;
                } else {
                    updated_list.remove(group_idx);
                }
                continue;
            }
            if let Some(group_obj) = updated_list[group_idx].as_object_mut() {
                let matcher_is_wildcard = group_obj
                    .get("matcher")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    == Some("*");
                if let Some(inner) = group_obj.get_mut("hooks").and_then(Value::as_array_mut) {
                    let has_sibling_hooks = inner.iter().any(|h| {
                        !h.get("command")
                            .and_then(Value::as_str)
                            .is_some_and(|c| is_agentchat_hook_command(c, harness))
                    });
                    let narrow_shared_pretool =
                        *event == "PreToolUse" && !matcher_is_wildcard && has_sibling_hooks;

                    let mut inner_idx = 0usize;
                    let mut touched_group = false;
                    while inner_idx < inner.len() {
                        let is_ours = inner[inner_idx]
                            .get("command")
                            .and_then(Value::as_str)
                            .is_some_and(|c| is_agentchat_hook_command(c, harness));
                        if is_ours {
                            touched_group = true;
                            if narrow_shared_pretool {
                                // Never broaden a sibling user hook's narrow PreToolUse matcher;
                                // extract our hook so it gets its own `"matcher": "*"` group.
                                if prev_spec.is_none() {
                                    prev_spec = Some(inner[inner_idx].clone());
                                }
                                inner.remove(inner_idx);
                            } else if !found_in_place {
                                prev_spec = Some(inner[inner_idx].clone());
                                inner[inner_idx] = hook_spec.clone();
                                found_in_place = true;
                                inner_idx += 1;
                            } else {
                                inner.remove(inner_idx);
                            }
                        } else {
                            inner_idx += 1;
                        }
                    }
                    if touched_group && inner.is_empty() {
                        updated_list.remove(group_idx);
                        continue;
                    }
                    if touched_group && *event == "PreToolUse" && !narrow_shared_pretool {
                        group_obj.insert("matcher".to_string(), json!("*"));
                    }
                }
            }
            group_idx += 1;
        }

        if !found_in_place {
            updated_list.push(new_group);
        }

        if updated_list == existing_list {
            continue;
        }
        let updated_val = Value::Array(updated_list);
        current_raw = surgical_upsert_object_entry(
            &current_raw,
            &["hooks", event],
            &updated_val,
            ConfigFormat::Json,
        )
        .map_err(|e| CliError::Usage(format!("cannot update {}: {e}", path.display())))?;
        deltas.push(StructuralDelta {
            op: if prev_spec.is_some() {
                DeltaOp::Update
            } else {
                DeltaOp::Add
            },
            key_path: format!("hooks.{event}"),
            before: prev_spec.as_ref().map(redact_delta_value),
            after: Some(redact_delta_value(&hook_spec)),
        });
    }

    if deltas.is_empty() {
        return Ok(None);
    }

    if harness == "codex" {
        notes.push("Approve the Codex hooks the next time you launch it.".to_string());
    }

    let snippet = manual_json_snippet(&["hooks"], &Value::Object(snippet_hooks));
    Ok(build_planned_edit(
        harness,
        &target,
        before,
        current_raw,
        false,
        deltas,
        notes,
        warnings,
        snippet,
        created_containers,
        Vec::new(),
    ))
}

fn upsert_agy_hook_file(
    path: PathBuf,
    cli_bin: &str,
    os: Os,
    remove: bool,
    ledger: &InstallLedger,
) -> Result<Option<PlannedEdit>, CliError> {
    let target = resolve_write_target(&path)?;
    let (before, root, _meta) = load_json_doc_for_edit(&path, ConfigFormat::Jsonc)?;
    if remove && (before.is_none() || root.is_empty()) {
        return Ok(None);
    }

    let mut current_raw = before.clone().unwrap_or_default();
    let mut current_root = root.clone();
    let mut notes = Vec::new();
    let mut deltas = Vec::new();

    // Legacy cleanup: strip ONLY Agent Chat entries from an old `"hooks"` wrapper while preserving
    // any sibling commands and other owners.
    if let Some(legacy_obj) = root.get("hooks").and_then(Value::as_object) {
        let mut updated_legacy = legacy_obj.clone();
        let mut cleaned_any = false;
        for (ev, val) in legacy_obj {
            let Some(list) = val.as_array() else {
                continue;
            };
            let mut next_list = Vec::with_capacity(list.len());
            let mut changed_ev = false;
            for item in list {
                if let Some(cmd) = item.get("command").and_then(Value::as_str)
                    && is_agentchat_hook_command(cmd, "agy")
                {
                    changed_ev = true;
                    continue;
                }
                if let Some(group_obj) = item.as_object()
                    && let Some(inner) = group_obj.get("hooks").and_then(Value::as_array)
                {
                    let filtered: Vec<Value> = inner
                        .iter()
                        .filter(|h| {
                            !h.get("command")
                                .and_then(Value::as_str)
                                .is_some_and(|c| is_agentchat_hook_command(c, "agy"))
                        })
                        .cloned()
                        .collect();
                    if filtered.len() != inner.len() {
                        changed_ev = true;
                        if !filtered.is_empty() {
                            let mut next_group = group_obj.clone();
                            next_group.insert("hooks".to_string(), Value::Array(filtered));
                            next_list.push(Value::Object(next_group));
                        }
                        continue;
                    }
                }
                next_list.push(item.clone());
            }
            if changed_ev {
                cleaned_any = true;
                if next_list.is_empty() {
                    updated_legacy.remove(ev);
                } else {
                    updated_legacy.insert(ev.clone(), Value::Array(next_list));
                }
            }
        }
        if cleaned_any {
            notes.push("Removed Agent Chat entries from the legacy `hooks` wrapper.".to_string());
            deltas.push(StructuralDelta {
                op: DeltaOp::Remove,
                key_path: "hooks (legacy)".to_string(),
                before: None,
                after: None,
            });
            if updated_legacy.is_empty() {
                if let Ok(Some(patched)) =
                    surgical_remove_object_entry(&current_raw, &["hooks"], ConfigFormat::Jsonc)
                {
                    current_raw = patched;
                }
                current_root.remove("hooks");
            } else {
                let val = Value::Object(updated_legacy);
                current_raw = surgical_upsert_object_entry(
                    &current_raw,
                    &["hooks"],
                    &val,
                    ConfigFormat::Jsonc,
                )
                .map_err(|e| CliError::Usage(format!("cannot update {}: {e}", path.display())))?;
                current_root.insert("hooks".to_string(), val);
            }
        }
    }

    let owner = agy_owner_key();
    if remove {
        for candidate in legacy_agy_owner_keys() {
            if let Some(prev) = current_root.get(candidate).cloned()
                && let Ok(Some(patched)) =
                    surgical_remove_object_entry(&current_raw, &[candidate], ConfigFormat::Jsonc)
            {
                deltas.push(StructuralDelta {
                    op: DeltaOp::Remove,
                    key_path: candidate.to_string(),
                    before: Some(redact_delta_value(&prev)),
                    after: None,
                });
                current_raw = patched;
                current_root.remove(candidate);
            }
        }
        if deltas.is_empty() {
            return Ok(None);
        }
        let delete_file = current_root.is_empty() && ledger.file_created_by_us(&target.real_path);
        return Ok(build_planned_edit(
            "agy",
            &target,
            before,
            current_raw,
            delete_file,
            deltas,
            notes,
            Vec::new(),
            format!("Remove `{owner}` from {}", path.display()),
            Vec::new(),
            Vec::new(),
        ));
    }

    let existing = current_root.get(owner).cloned();
    let legacy_hooks = root.get("hooks").and_then(Value::as_object);
    let quoted = quote_hook_bin(cli_bin, os)?;
    let mut set = Map::new();
    for event in AGY_HOOK_EVENTS {
        let existing_spec = existing
            .as_ref()
            .and_then(Value::as_object)
            .and_then(|obj| obj.get(event))
            .and_then(Value::as_array)
            .and_then(|arr| find_existing_hook_spec(arr, "agy"))
            .or_else(|| {
                legacy_hooks
                    .and_then(|h| h.get(event))
                    .and_then(Value::as_array)
                    .and_then(|arr| find_existing_hook_spec(arr, "agy"))
            });
        let timeout = preserved_hook_timeout(existing_spec);
        let cmd_obj = json!({
            "type": "command",
            "command": format!("{quoted} hook agy {event}"),
            "timeout": timeout,
        });
        let entry = if event == "PreToolUse" {
            json!([{ "matcher": "*", "hooks": [cmd_obj] }])
        } else {
            json!([cmd_obj])
        };
        set.insert(event.to_string(), entry);
    }
    let desired = Value::Object(set);
    if existing.as_ref() != Some(&desired) {
        current_raw =
            surgical_upsert_object_entry(&current_raw, &[owner], &desired, ConfigFormat::Jsonc)
                .map_err(|e| CliError::Usage(format!("cannot update {}: {e}", path.display())))?;
        deltas.push(StructuralDelta {
            op: if existing.is_some() {
                DeltaOp::Update
            } else {
                DeltaOp::Add
            },
            key_path: owner.to_string(),
            before: existing.as_ref().map(redact_delta_value),
            after: Some(redact_delta_value(&desired)),
        });
    }

    if deltas.is_empty() {
        return Ok(None);
    }

    let snippet = manual_json_snippet(&[owner], &desired);
    Ok(build_planned_edit(
        "agy",
        &target,
        before,
        current_raw,
        false,
        deltas,
        notes,
        Vec::new(),
        snippet,
        Vec::new(),
        Vec::new(),
    ))
}

fn plan_codex_toml_edit(
    path: PathBuf,
    mcp_bin: &str,
    remove: bool,
    ledger: &InstallLedger,
) -> Result<Option<PlannedEdit>, CliError> {
    let target = resolve_write_target(&path)?;
    let (before, mut doc, meta) = match read_config_doc(&path, ConfigFormat::Toml) {
        ConfigDocState::Missing => (None, toml_edit::DocumentMut::new(), TextMeta::default()),
        ConfigDocState::Empty { raw, meta } => (Some(raw), toml_edit::DocumentMut::new(), meta),
        ConfigDocState::ParsedToml { doc, raw, meta } => (Some(raw), doc, meta),
        ConfigDocState::DanglingSymlink { target } => {
            return Err(CliError::Usage(format!(
                "refusing to modify dangling symlink {} -> {}",
                path.display(),
                target.display()
            )));
        }
        ConfigDocState::UnsupportedEncoding { reason } => {
            return Err(CliError::Usage(format!("{}: {reason}", path.display())));
        }
        ConfigDocState::InvalidSyntax { error, .. } => {
            return Err(CliError::Usage(format!(
                "invalid TOML in {}: {error}",
                path.display()
            )));
        }
        ConfigDocState::Unreadable { error } => {
            return Err(CliError::Io(format!("read {}: {error}", path.display())));
        }
        ConfigDocState::WrongRoot { .. } | ConfigDocState::ParsedJson { .. } => {
            return Err(CliError::Usage(format!(
                "expected TOML in {}",
                path.display()
            )));
        }
    };

    if remove && (before.is_none() || doc.is_empty()) {
        return Ok(None);
    }

    let key = server_key();
    let mut warnings = Vec::new();

    if remove {
        let Some(servers_item) = doc.get_mut("mcp_servers") else {
            return Ok(None);
        };
        let Some(servers_tbl) = servers_item.as_table_like_mut() else {
            return Err(CliError::Usage(format!(
                "expected [mcp_servers] table in {}",
                path.display()
            )));
        };
        let mut removed_any = false;
        let mut deltas = Vec::new();
        for candidate in legacy_server_keys() {
            if let Some(prev) = servers_tbl.remove(candidate) {
                removed_any = true;
                deltas.push(StructuralDelta {
                    op: DeltaOp::Remove,
                    key_path: format!("mcp_servers.{candidate}"),
                    before: prev
                        .as_table_like()
                        .and_then(|t| t.get("command"))
                        .and_then(toml_edit::Item::as_str)
                        .map(|c| json!({ "command": c })),
                    after: None,
                });
            }
        }
        if !removed_any {
            return Ok(None);
        }
        let mut removed_containers = Vec::new();
        if servers_tbl.is_empty()
            && ledger.container_created_by_us(&target.real_path, "mcp_servers")
        {
            doc.remove("mcp_servers");
            removed_containers.push("mcp_servers".to_string());
        }
        let body = normalize_eol(&doc.to_string(), meta.eol);
        let after = with_bom(&body, meta.has_bom);
        let delete_file = doc.is_empty() && ledger.file_created_by_us(&target.real_path);
        return Ok(build_planned_edit(
            "codex",
            &target,
            before,
            after,
            delete_file,
            deltas,
            Vec::new(),
            warnings,
            format!("Remove `[mcp_servers.{key}]` from {}", path.display()),
            Vec::new(),
            removed_containers,
        ));
    }

    let created_containers = if doc.contains_key("mcp_servers") {
        Vec::new()
    } else {
        vec!["mcp_servers".to_string()]
    };

    if let Some(existing_servers) = doc.get("mcp_servers")
        && existing_servers.as_table_like().is_none()
    {
        return Err(CliError::Usage(format!(
            "expected [mcp_servers] table in {}",
            path.display()
        )));
    }
    if !doc.contains_key("mcp_servers") {
        let mut tbl = toml_edit::Table::new();
        tbl.set_implicit(true);
        doc.insert("mcp_servers", toml_edit::Item::Table(tbl));
    }

    let Some(servers_tbl) = doc
        .get_mut("mcp_servers")
        .and_then(toml_edit::Item::as_table_like_mut)
    else {
        return Err(CliError::Usage(format!(
            "expected [mcp_servers] table in {}",
            path.display()
        )));
    };

    let prev_cmd = servers_tbl
        .get(key)
        .and_then(toml_edit::Item::as_table_like)
        .and_then(|t| t.get("command"))
        .and_then(toml_edit::Item::as_str)
        .map(ToString::to_string);

    let prev_disabled = servers_tbl
        .get(key)
        .and_then(toml_edit::Item::as_table_like)
        .is_some_and(|t| {
            t.get("enabled").and_then(toml_edit::Item::as_bool) == Some(false)
                || t.get("disabled").and_then(toml_edit::Item::as_bool) == Some(true)
        });
    if prev_disabled {
        warnings.push(
            "Existing Codex `agent-chat` entry is disabled; preserving its disabled flag instead of silently re-enabling."
                .to_string(),
        );
    }

    if prev_cmd.as_deref() == Some(mcp_bin) {
        return Ok(None);
    }

    if let Some(existing_entry) = servers_tbl
        .get_mut(key)
        .and_then(toml_edit::Item::as_table_like_mut)
    {
        existing_entry.insert("command", toml_edit::value(mcp_bin));
    } else {
        let mut entry = toml_edit::Table::new();
        entry.insert("command", toml_edit::value(mcp_bin));
        servers_tbl.insert(key, toml_edit::Item::Table(entry));
    }

    let mut body = normalize_eol(&doc.to_string(), meta.eol);
    if !body.ends_with('\n') && meta.trailing_newline {
        body.push_str(meta.eol);
    }
    let after = with_bom(&body, meta.has_bom);
    let delta = StructuralDelta {
        op: if prev_cmd.is_some() {
            DeltaOp::Update
        } else {
            DeltaOp::Add
        },
        key_path: format!("mcp_servers.{key}"),
        before: prev_cmd.map(|c| json!({ "command": c })),
        after: Some(json!({ "command": mcp_bin })),
    };
    let snippet = format!("[mcp_servers.{key}]\ncommand = \"{mcp_bin}\"\n");
    Ok(build_planned_edit(
        "codex",
        &target,
        before,
        after,
        false,
        vec![delta],
        Vec::new(),
        warnings,
        snippet,
        created_containers,
        Vec::new(),
    ))
}

fn normalize_eol(text: &str, eol: &str) -> String {
    if eol == "\r\n" {
        let lf_only = text.replace("\r\n", "\n");
        lf_only.replace('\n', "\r\n")
    } else {
        text.to_string()
    }
}

/// Detect installed harnesses in `ctx` using directory markers and shim-safe binary probes.
#[must_use]
pub fn detect_harnesses(ctx: &ClientContext) -> Vec<ClientHarness> {
    let mut found = Vec::new();
    for harness in ClientHarness::ALL_CONCRETE {
        if is_harness_detected(ctx, harness) {
            found.push(harness);
        }
    }
    found
}

fn is_harness_detected(ctx: &ClientContext, harness: ClientHarness) -> bool {
    let dir_present = match harness {
        ClientHarness::Auto => false,
        ClientHarness::Agy => {
            ctx.agy_config_dir().is_dir()
                || path_present(&ctx.agy_mcp_path(false))
                || path_present(&ctx.agy_hooks_path())
        }
        ClientHarness::Claude => {
            ctx.claude_hooks_path().parent().is_some_and(Path::is_dir)
                || path_present(&ctx.claude_mcp_path())
        }
        ClientHarness::Codex => {
            ctx.codex_home_dir().is_dir() || path_present(&ctx.codex_mcp_path())
        }
        ClientHarness::OpenCode => {
            ctx.opencode_dir().is_dir() || path_present(&ctx.opencode_mcp_path())
        }
        ClientHarness::Cursor => ctx.cursor_dir().is_dir() || path_present(&ctx.cursor_mcp_path()),
        ClientHarness::Zed => {
            ctx.zed_settings_path().parent().is_some_and(Path::is_dir)
                || path_present(&ctx.zed_settings_path())
        }
        ClientHarness::Gemini => path_present(&ctx.gemini_mcp_path()),
    };
    dir_present || probe_harness_binary(ctx, harness).is_some()
}

/// Computes the exact set of file edits for `harness` without touching the filesystem.
///
/// # Errors
/// Fails when an existing config file cannot be read or parsed or is a dangling symlink.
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
    let ledger = InstallLedger::load(&ctx.state_dir);
    let mut edits = Vec::new();
    for target in targets {
        plan_single_harness_edits(ctx, target, opts, &ledger, &mut edits)?;
    }
    validate_unique_edit_targets(&edits)?;
    Ok(edits)
}

fn plan_single_harness_edits(
    ctx: &ClientContext,
    target: ClientHarness,
    opts: &ClientSetupOptions,
    ledger: &InstallLedger,
    edits: &mut Vec<PlannedEdit>,
) -> Result<(), CliError> {
    match target {
        ClientHarness::Auto => {}
        ClientHarness::Agy => {
            let mut mcp_notes = Vec::new();
            if opts.workspace && !opts.remove {
                mcp_notes.push(
                    "Workspace `.agents/mcp_config.json` loading is currently unverified across Antigravity builds."
                        .to_string(),
                );
            }
            let entry = json!({
                "command": ctx.mcp_bin,
                "args": ["--park", "background"],
                "timeoutSeconds": -1,
                "tools": {
                    "listen": { "eager": true, "background": "always" }
                }
            });
            let agy_advisory = if !opts.remove {
                probe_harness_binary(ctx, ClientHarness::Agy)
                    .as_ref()
                    .and_then(agy_version_advisory)
            } else {
                None
            };
            if let Some(mut e) = plan_json_server_edit(
                "agy",
                ctx.agy_mcp_path(opts.workspace),
                &["mcpServers"],
                entry,
                ConfigFormat::Jsonc,
                opts.remove,
                mcp_notes,
                ledger,
            )? {
                if let Some(adv) = &agy_advisory {
                    e.warnings.push(adv.message.clone());
                    e.fix_command.get_or_insert_with(|| adv.fix_command.clone());
                }
                edits.push(e);
            }
            let hooks_path = ctx.agy_hooks_path_for(opts.workspace);
            if let Some(mut e) =
                upsert_agy_hook_file(hooks_path, &ctx.cli_bin, ctx.os, opts.remove, ledger)?
            {
                if let Some(adv) = agy_advisory {
                    e.warnings.push(adv.message);
                    e.fix_command.get_or_insert(adv.fix_command);
                }
                edits.push(e);
            }
        }
        ClientHarness::Claude => {
            let mut notes = Vec::new();
            if opts.workspace && !opts.remove {
                notes.push(
                    "Project `.mcp.json` entries require one-time user approval inside Claude Code."
                        .to_string(),
                );
            }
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
                "claude",
                ctx.claude_mcp_path_for(opts.workspace),
                &["mcpServers"],
                entry,
                ConfigFormat::Json,
                opts.remove,
                notes,
                ledger,
            )? {
                edits.push(e);
            }
            if let Some(e) = upsert_hook_file(
                ctx.claude_hooks_path_for(opts.workspace),
                "claude",
                &ctx.cli_bin,
                ctx.os,
                &STANDARD_HOOK_EVENTS,
                opts.remove,
                ledger,
            )? {
                edits.push(e);
            }
        }
        ClientHarness::Codex => {
            if let Some(e) = plan_codex_toml_edit(
                ctx.codex_mcp_path_for(opts.workspace),
                &ctx.mcp_bin,
                opts.remove,
                ledger,
            )? {
                edits.push(e);
            }
            let codex_hooks_disabled = if !opts.remove && ctx.probe_binaries {
                probe_harness_binary(ctx, ClientHarness::Codex)
                    .and_then(|b| probe_codex_hooks_feature(Path::new(&b.path)))
                    == Some(false)
            } else {
                false
            };
            if let Some(mut e) = upsert_hook_file(
                ctx.codex_hooks_path_for(opts.workspace),
                "codex",
                &ctx.cli_bin,
                ctx.os,
                &STANDARD_HOOK_EVENTS,
                opts.remove,
                ledger,
            )? {
                if codex_hooks_disabled {
                    e.warnings.push(
                        "Codex reports the `hooks` feature is disabled (`codex features list`); enable hooks or upgrade Codex before relying on live confinement."
                            .to_string(),
                    );
                }
                edits.push(e);
            }
        }
        ClientHarness::OpenCode => {
            if let Some(e) = plan_opencode_edit(
                ctx,
                ctx.opencode_mcp_path_for(opts.workspace),
                opts.remove,
                ledger,
            )? {
                edits.push(e);
            }
        }
        ClientHarness::Cursor => {
            let mut notes = Vec::new();
            if !opts.remove {
                notes.push(
                    "Cursor CLI requires approving new MCP servers: run `cursor-agent mcp enable agent-chat` (or pass `--approve-mcps`)."
                        .to_string(),
                );
            }
            let entry = json!({
                "command": ctx.mcp_bin,
            });
            if let Some(e) = plan_json_server_edit(
                "cursor",
                ctx.cursor_mcp_path_for(opts.workspace),
                &["mcpServers"],
                entry,
                ConfigFormat::Jsonc,
                opts.remove,
                notes,
                ledger,
            )? {
                edits.push(e);
            }
        }
        ClientHarness::Zed => {
            if let Some(e) = plan_zed_edit(
                ctx,
                ctx.zed_settings_path_for(opts.workspace),
                opts.remove,
                ledger,
            )? {
                edits.push(e);
            }
        }
        ClientHarness::Gemini => {
            let entry = json!({
                "command": ctx.mcp_bin,
            });
            if let Some(e) = plan_json_server_edit(
                "gemini",
                ctx.gemini_mcp_path_for(opts.workspace),
                &["mcpServers"],
                entry,
                ConfigFormat::JsoncNoTrailingComma,
                opts.remove,
                Vec::new(),
                ledger,
            )? {
                edits.push(e);
            }
        }
    }
    Ok(())
}

/// Renders a redacted structural diff for `edit` covering ONLY Agent Chat's own keys/hooks.
///
/// # Errors
/// Fails on I/O write errors.
pub fn render_diff(edit: &PlannedEdit, out: &mut dyn Write) -> Result<(), CliError> {
    let io = |e: std::io::Error| CliError::Io(e.to_string());
    let mut header = format!("--- {} [{}]", edit.path.display(), edit.harness);
    if let Some(sym) = &edit.symlink_target {
        header.push_str(&format!(" (via symlink -> {})", sym.display()));
    }
    match edit.action {
        EditAction::Create => header.push_str(" (new file)"),
        EditAction::Update => header.push_str(" (preserving existing permissions)"),
        EditAction::Delete => header.push_str(" (delete file)"),
        EditAction::Blocked => header.push_str(" (BLOCKED)"),
    }
    writeln!(out, "{header}").map_err(io)?;

    if let Some(blocked) = &edit.blocked {
        writeln!(out, "Blocked: {}", blocked.reason).map_err(io)?;
        writeln!(out, "Manual snippet:").map_err(io)?;
        for line in blocked.manual_snippet.lines() {
            writeln!(out, "  {line}").map_err(io)?;
        }
    } else {
        for delta in &edit.deltas {
            match delta.op {
                DeltaOp::Add => {
                    let after_str = delta
                        .after
                        .as_ref()
                        .and_then(|v| serde_json::to_string(v).ok())
                        .unwrap_or_default();
                    writeln!(out, "  + {}: {after_str}", delta.key_path).map_err(io)?;
                }
                DeltaOp::Update => {
                    let after_str = delta
                        .after
                        .as_ref()
                        .and_then(|v| serde_json::to_string(v).ok())
                        .unwrap_or_default();
                    writeln!(out, "  ~ {}: {after_str}", delta.key_path).map_err(io)?;
                }
                DeltaOp::Remove => {
                    writeln!(out, "  - {}", delta.key_path).map_err(io)?;
                }
            }
        }
    }

    for warning in &edit.warnings {
        writeln!(out, "Warning: {warning}").map_err(io)?;
    }
    if let Some(fix) = &edit.fix_command {
        writeln!(out, "Fix: {fix}").map_err(io)?;
    }
    for note in &edit.notes {
        writeln!(out, "Note: {note}").map_err(io)?;
    }
    Ok(())
}

fn ensure_non_symlink_dir(dir: &Path) -> Result<(), CliError> {
    if let Ok(meta) = std::fs::symlink_metadata(dir)
        && meta.file_type().is_symlink()
    {
        return Err(CliError::Usage(format!(
            "refusing to use symlinked state directory {}",
            dir.display()
        )));
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| CliError::Io(format!("create dir {}: {e}", dir.display())))
}

fn validate_unique_edit_targets(edits: &[PlannedEdit]) -> Result<(), CliError> {
    let mut seen: BTreeMap<&Path, &str> = BTreeMap::new();
    for edit in edits {
        if let Some(prev_harness) = seen.insert(edit.real_path.as_path(), edit.harness.as_str()) {
            return Err(CliError::Usage(format!(
                "conflicting planned edits target the same file {} (harnesses `{prev_harness}` and `{}`)",
                edit.real_path.display(),
                edit.harness
            )));
        }
    }
    Ok(())
}

fn write_exclusive_backup_file(
    path: &Path,
    bytes: &[u8],
    orig_perms: Option<&Permissions>,
) -> Result<(), CliError> {
    let io = |ctx: &str, e: std::io::Error| CliError::Io(format!("{ctx} {}: {e}", path.display()));
    let write_res = (|| -> Result<(), CliError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| io("create backup", e))?;
        if let Some(perms) = orig_perms {
            std::fs::set_permissions(path, perms.clone())
                .map_err(|e| io("preserve backup permissions on", e))?;
        }
        file.write_all(bytes).map_err(|e| io("write backup", e))?;
        file.sync_all().map_err(|e| io("sync backup", e))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}

fn write_atomic_preserving_perms(
    real_target: &Path,
    bytes: &[u8],
    existed: bool,
) -> Result<(), CliError> {
    let existing_perms = if existed {
        std::fs::metadata(real_target).ok().map(|m| m.permissions())
    } else {
        None
    };
    write_atomic_with_perms(real_target, bytes, existing_perms)
}

fn write_atomic_with_perms(
    real_target: &Path,
    bytes: &[u8],
    perms_to_apply: Option<Permissions>,
) -> Result<(), CliError> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let io = |ctx: &str, p: &Path, e: std::io::Error| {
        CliError::Io(format!("{ctx} {}: {e}", p.display()))
    };

    let parent = real_target.parent().ok_or_else(|| {
        CliError::Io(format!(
            "cannot determine parent of {}",
            real_target.display()
        ))
    })?;
    std::fs::create_dir_all(parent).map_err(|e| io("create dir", parent, e))?;

    let rnd = random_32().map_err(|e| CliError::Io(format!("entropy: {e}")))?;
    let nonce = to_hex(&rnd[..8]);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = real_target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let tmp_path = parent.join(format!(
        ".{file_name}.agentchat-tmp-{}-{seq}-{nonce}",
        std::process::id()
    ));

    let write_res = (|| -> Result<(), CliError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| io("create temp", &tmp_path, e))?;
        if let Some(perms) = perms_to_apply {
            std::fs::set_permissions(&tmp_path, perms)
                .map_err(|e| io("preserve permissions on", &tmp_path, e))?;
        }
        file.write_all(bytes)
            .map_err(|e| io("write temp", &tmp_path, e))?;
        file.sync_all().map_err(|e| io("sync temp", &tmp_path, e))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    std::fs::rename(&tmp_path, real_target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        io("replace", real_target, e)
    })
}

fn acquire_path_locks(state_dir: &Path, real_paths: &[PathBuf]) -> Result<Vec<File>, CliError> {
    let locks_dir = state_dir.join("locks");
    ensure_non_symlink_dir(&locks_dir)?;

    let mut unique: Vec<String> = real_paths
        .iter()
        .map(|p| normalize_abs_path(p).to_string_lossy().into_owned())
        .collect();
    unique.sort();
    unique.dedup();

    let mut handles = Vec::with_capacity(unique.len());
    for key in unique {
        let lock_path = locks_dir.join(format!("{}.lock", sha256_hex(key.as_bytes())));
        if let Ok(meta) = std::fs::symlink_metadata(&lock_path)
            && meta.file_type().is_symlink()
        {
            return Err(CliError::Usage(format!(
                "refusing symlinked lock file {}",
                lock_path.display()
            )));
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| CliError::Io(format!("open lock {}: {e}", lock_path.display())))?;
        file.lock()
            .map_err(|e| CliError::Io(format!("lock {}: {e}", lock_path.display())))?;
        handles.push(file);
    }
    Ok(handles)
}

fn prune_old_backups(backups_root: &Path) {
    let Ok(entries) = std::fs::read_dir(backups_root) else {
        return;
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    if dirs.len() <= MAX_BACKUPS {
        return;
    }
    dirs.sort();
    let drop_count = dirs.len().saturating_sub(MAX_BACKUPS);
    for old in dirs.into_iter().take(drop_count) {
        let _ = std::fs::remove_dir_all(old);
    }
}

/// Applies `edits` transactionally under per-path advisory locks with SHA-256 compare-and-swap,
/// state-directory backups, permission/symlink preservation, and automatic rollback if a later
/// file fails.
///
/// # Errors
/// Fails if any edit is blocked, if any file changed on disk since planning (stale plan / CAS
/// conflict), or on filesystem I/O errors.
pub fn apply_edits_with_state(
    state_dir: &Path,
    edits: &[PlannedEdit],
) -> Result<ApplyResult, CliError> {
    if edits.is_empty() {
        return Ok(ApplyResult {
            contract_version: CLIENTS_CONTRACT_VERSION,
            tx_id: String::new(),
            backup_dir: String::new(),
            updated_paths: Vec::new(),
            removed_paths: Vec::new(),
        });
    }
    if let Some(blocked) = edits.iter().find(|e| e.blocked.is_some()) {
        let reason = blocked
            .blocked
            .as_ref()
            .map_or("target is read-only", |b| b.reason.as_str());
        return Err(CliError::Usage(format!(
            "cannot apply edit to {}: {reason}",
            blocked.path.display()
        )));
    }
    validate_unique_edit_targets(edits)?;

    let mut lock_paths: Vec<PathBuf> = edits.iter().map(|e| e.real_path.clone()).collect();
    lock_paths.push(InstallLedger::path(state_dir));
    let _locks = acquire_path_locks(state_dir, &lock_paths)?;

    apply_edits_locked(state_dir, edits)
}

fn apply_edits_locked(state_dir: &Path, edits: &[PlannedEdit]) -> Result<ApplyResult, CliError> {
    if edits.is_empty() {
        return Ok(ApplyResult {
            contract_version: CLIENTS_CONTRACT_VERSION,
            tx_id: String::new(),
            backup_dir: String::new(),
            updated_paths: Vec::new(),
            removed_paths: Vec::new(),
        });
    }
    if let Some(blocked) = edits.iter().find(|e| e.blocked.is_some()) {
        let reason = blocked
            .blocked
            .as_ref()
            .map_or("target is read-only", |b| b.reason.as_str());
        return Err(CliError::Usage(format!(
            "cannot apply edit to {}: {reason}",
            blocked.path.display()
        )));
    }
    validate_unique_edit_targets(edits)?;

    // Phase 1: Compare-and-swap check + original permission capture before mutating any file.
    let mut disk_originals: Vec<Option<Vec<u8>>> = Vec::with_capacity(edits.len());
    let mut disk_perms: Vec<Option<Permissions>> = Vec::with_capacity(edits.len());
    for edit in edits {
        let (current_bytes, current_perms) = match std::fs::read(&edit.real_path) {
            Ok(b) => {
                let perms = std::fs::metadata(&edit.real_path)
                    .ok()
                    .map(|m| m.permissions());
                (Some(b), perms)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
            Err(e) => {
                return Err(CliError::Io(format!(
                    "read {} for conflict check: {e}",
                    edit.real_path.display()
                )));
            }
        };
        let current_sha = current_bytes.as_deref().map(sha256_hex);
        if current_sha != edit.before_sha256 {
            return Err(CliError::Usage(format!(
                "stale plan: {} changed on disk since planning (re-run plan before applying)",
                edit.path.display()
            )));
        }
        disk_originals.push(current_bytes);
        disk_perms.push(current_perms);
    }

    // Snapshot pre-apply ledger state under the ledger lock before committing.
    let prev_ledger = InstallLedger::load(state_dir);

    // Phase 2: Write backups and manifest under `<state_dir>/backups/<tx_id>/`.
    let rnd = random_32().map_err(|e| CliError::Io(format!("entropy: {e}")))?;
    let nonce = to_hex(&rnd[..6]);
    let tx_id = format!("tx-{:016}-{nonce}", now_epoch_ms());
    let backups_root = state_dir.join("backups");
    ensure_non_symlink_dir(&backups_root)?;
    let backup_dir = backups_root.join(&tx_id);
    ensure_non_symlink_dir(&backup_dir)?;

    let mut manifest_entries = Vec::with_capacity(edits.len());
    for (idx, (edit, (orig, orig_perms))) in edits
        .iter()
        .zip(disk_originals.iter().zip(disk_perms.iter()))
        .enumerate()
    {
        let backup_file = if let Some(bytes) = orig {
            let fname = format!("file-{idx}.orig");
            write_exclusive_backup_file(&backup_dir.join(&fname), bytes, orig_perms.as_ref())?;
            Some(fname)
        } else {
            None
        };
        let path_key = InstallLedger::path_key(&edit.real_path);
        let ledger_before = LedgerDelta {
            harness: edit.harness.clone(),
            was_created_file: prev_ledger.created_files.contains(&path_key),
            was_configured_harness: prev_ledger.configured_harnesses.contains(&edit.harness),
            prev_containers: prev_ledger
                .created_containers
                .get(&path_key)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default(),
        };
        manifest_entries.push(BackupManifestEntry {
            index: idx,
            path: edit.path.to_string_lossy().into_owned(),
            real_path: edit.real_path.to_string_lossy().into_owned(),
            existed_before: orig.is_some(),
            backup_file,
            before_sha256: edit.before_sha256.clone(),
            after_sha256: edit.after_sha256.clone(),
            action: edit.action,
            ledger_before,
        });
    }
    let manifest = BackupManifest {
        contract_version: CLIENTS_CONTRACT_VERSION,
        tx_id: tx_id.clone(),
        entries: manifest_entries,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| CliError::Io(format!("serialize backup manifest: {e}")))?;
    write_atomic_preserving_perms(&backup_dir.join("manifest.json"), &manifest_bytes, false)?;
    prune_old_backups(&backups_root);

    // Phase 3: Commit each edit sequentially; roll back earlier files on any failure.
    let mut applied: Vec<usize> = Vec::with_capacity(edits.len());
    let mut updated_paths = Vec::new();
    let mut removed_paths = Vec::new();

    for (idx, edit) in edits.iter().enumerate() {
        let step_res = match edit.action {
            EditAction::Delete => {
                if edit.real_path.exists() {
                    std::fs::remove_file(&edit.real_path).map_err(|e| {
                        CliError::Io(format!("remove {}: {e}", edit.real_path.display()))
                    })
                } else {
                    Ok(())
                }
            }
            EditAction::Create | EditAction::Update => write_atomic_with_perms(
                &edit.real_path,
                edit.after.as_bytes(),
                disk_perms[idx].clone(),
            ),
            EditAction::Blocked => Err(CliError::Usage(format!(
                "blocked edit for {}",
                edit.path.display()
            ))),
        };
        match step_res {
            Ok(()) => {
                applied.push(idx);
                if edit.action == EditAction::Delete {
                    removed_paths.push(edit.path.to_string_lossy().into_owned());
                } else {
                    updated_paths.push(edit.path.to_string_lossy().into_owned());
                }
            }
            Err(err) => {
                return Err(compensate_applied_edits(
                    edits,
                    &applied,
                    &disk_originals,
                    &disk_perms,
                    &tx_id,
                    err,
                ));
            }
        }
    }

    // Phase 4: Update install ledger under the already-held ledger lock; compensate all edits if
    // persisting the ledger fails so files and ledger never diverge.
    let mut ledger = prev_ledger;
    for edit in edits {
        let key = InstallLedger::path_key(&edit.real_path);
        match edit.action {
            EditAction::Create => {
                ledger.created_files.insert(key.clone());
                ledger.configured_harnesses.insert(edit.harness.clone());
            }
            EditAction::Update => {
                let is_remove_only =
                    !edit.deltas.is_empty() && edit.deltas.iter().all(|d| d.op == DeltaOp::Remove);
                if is_remove_only {
                    ledger.configured_harnesses.remove(&edit.harness);
                } else {
                    ledger.configured_harnesses.insert(edit.harness.clone());
                }
            }
            EditAction::Delete => {
                ledger.created_files.remove(&key);
                ledger.created_containers.remove(&key);
                ledger.configured_harnesses.remove(&edit.harness);
            }
            EditAction::Blocked => {}
        }
        if !edit.created_containers.is_empty() {
            let set = ledger.created_containers.entry(key.clone()).or_default();
            for c in &edit.created_containers {
                set.insert(c.clone());
            }
        }
        if !edit.removed_containers.is_empty()
            && let Some(set) = ledger.created_containers.get_mut(&key)
        {
            for c in &edit.removed_containers {
                set.remove(c);
            }
            if set.is_empty() {
                ledger.created_containers.remove(&key);
            }
        }
    }
    if let Err(err) = ledger.save(state_dir) {
        return Err(compensate_applied_edits(
            edits,
            &applied,
            &disk_originals,
            &disk_perms,
            &tx_id,
            err,
        ));
    }

    Ok(ApplyResult {
        contract_version: CLIENTS_CONTRACT_VERSION,
        tx_id,
        backup_dir: backup_dir.to_string_lossy().into_owned(),
        updated_paths,
        removed_paths,
    })
}

fn compensate_applied_edits(
    edits: &[PlannedEdit],
    applied: &[usize],
    disk_originals: &[Option<Vec<u8>>],
    disk_perms: &[Option<std::fs::Permissions>],
    tx_id: &str,
    err: CliError,
) -> CliError {
    let mut rollback_failures = Vec::new();
    for &rev_idx in applied.iter().rev() {
        let prev_edit = &edits[rev_idx];
        if let Some(orig_bytes) = &disk_originals[rev_idx] {
            if let Err(rb_err) = write_atomic_with_perms(
                &prev_edit.real_path,
                orig_bytes,
                disk_perms[rev_idx].clone(),
            ) {
                rollback_failures.push(format!("{}: {rb_err}", prev_edit.real_path.display()));
            }
        } else if let Err(rb_err) = std::fs::remove_file(&prev_edit.real_path)
            && rb_err.kind() != std::io::ErrorKind::NotFound
        {
            rollback_failures.push(format!("{}: {rb_err}", prev_edit.real_path.display()));
        }
    }
    if rollback_failures.is_empty() {
        CliError::Io(format!(
            "{err} (rolled back earlier edits in transaction {tx_id})"
        ))
    } else {
        CliError::Io(format!(
            "{err}; INCOMPLETE rollback in transaction {tx_id} — manual recovery may be required (`agentchat clients rollback {tx_id}`): {}",
            rollback_failures.join("; ")
        ))
    }
}

/// Restores all files modified in backup transaction `tx_id` after verifying under locks that
/// every target still matches its recorded post-apply state (or is already restored) and
/// preloading all backup files.
///
/// # Errors
/// Fails on invalid `tx_id`, missing/corrupt manifest or backup, post-apply human drift on any
/// target, or filesystem errors.
pub fn rollback_transaction(state_dir: &Path, tx_id: &str) -> Result<RollbackResult, CliError> {
    if tx_id.is_empty()
        || !tx_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(CliError::Usage(format!("invalid transaction id `{tx_id}`")));
    }
    let backup_dir = state_dir.join("backups").join(tx_id);
    let manifest_path = backup_dir.join("manifest.json");
    let raw = std::fs::read_to_string(&manifest_path).map_err(|e| {
        CliError::Usage(format!(
            "transaction `{tx_id}` not found at {}: {e}",
            manifest_path.display()
        ))
    })?;
    let manifest: BackupManifest = serde_json::from_str(&raw)
        .map_err(|e| CliError::Io(format!("invalid backup manifest: {e}")))?;

    let mut lock_paths: Vec<PathBuf> = Vec::with_capacity(manifest.entries.len() + 1);
    for entry in &manifest.entries {
        let rp = PathBuf::from(&entry.real_path);
        if !rp.is_absolute() {
            return Err(CliError::Usage(format!(
                "refusing rollback for non-absolute historical path `{}` in transaction `{tx_id}`",
                entry.real_path
            )));
        }
        lock_paths.push(rp);
    }
    lock_paths.push(InstallLedger::path(state_dir));
    let _locks = acquire_path_locks(state_dir, &lock_paths)?;

    enum RollbackStep<'a> {
        SkipAlreadyRestored,
        Restore {
            entry: &'a BackupManifestEntry,
            bytes: Vec<u8>,
            perms: Option<Permissions>,
        },
        Delete {
            entry: &'a BackupManifestEntry,
        },
    }

    // Phase 1: Preflight EVERY target for drift and preload all backups before mutating anything.
    let mut plan: Vec<RollbackStep<'_>> = Vec::with_capacity(manifest.entries.len());
    for entry in manifest.entries.iter().rev() {
        let real_path = PathBuf::from(&entry.real_path);
        let current_bytes = match std::fs::read(&real_path) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(CliError::Io(format!(
                    "read {} for rollback preflight: {e}",
                    real_path.display()
                )));
            }
        };
        let current_sha = current_bytes.as_deref().map(sha256_hex);

        if current_sha == entry.before_sha256 {
            plan.push(RollbackStep::SkipAlreadyRestored);
            continue;
        }
        if current_sha != entry.after_sha256 {
            return Err(CliError::Usage(format!(
                "refusing rollback of `{tx_id}`: {} was modified after the transaction (no files were changed)",
                entry.path
            )));
        }

        if entry.existed_before {
            let Some(backup_name) = &entry.backup_file else {
                return Err(CliError::Io(format!(
                    "manifest entry {} missing backup file",
                    entry.index
                )));
            };
            let backup_file_path = backup_dir.join(backup_name);
            let orig_bytes = std::fs::read(&backup_file_path)
                .map_err(|e| CliError::Io(format!("read backup {backup_name} for {tx_id}: {e}")))?;
            if entry
                .before_sha256
                .as_deref()
                .is_some_and(|expected| sha256_hex(&orig_bytes) != expected)
            {
                return Err(CliError::Io(format!(
                    "backup {backup_name} for `{tx_id}` failed integrity check"
                )));
            }
            // Prefer current file permissions if file still exists, else restore backup file's
            // preserved permissions (handles `EditAction::Delete` rollback without losing 0600!).
            let perms = std::fs::metadata(&real_path)
                .or_else(|_| std::fs::metadata(&backup_file_path))
                .ok()
                .map(|m| m.permissions());
            plan.push(RollbackStep::Restore {
                entry,
                bytes: orig_bytes,
                perms,
            });
        } else {
            plan.push(RollbackStep::Delete { entry });
        }
    }

    // Phase 2: Execute verified restores/deletes.
    let mut restored_paths = Vec::new();
    let mut deleted_paths = Vec::new();
    for step in plan {
        match step {
            RollbackStep::SkipAlreadyRestored => {}
            RollbackStep::Restore {
                entry,
                bytes,
                perms,
            } => {
                let real_path = PathBuf::from(&entry.real_path);
                write_atomic_with_perms(&real_path, &bytes, perms)?;
                restored_paths.push(entry.path.clone());
            }
            RollbackStep::Delete { entry } => {
                let real_path = PathBuf::from(&entry.real_path);
                if real_path.exists() {
                    std::fs::remove_file(&real_path).map_err(|e| {
                        CliError::Io(format!("remove {}: {e}", real_path.display()))
                    })?;
                    deleted_paths.push(entry.path.clone());
                }
            }
        }
    }

    // Phase 3: Restore ledger ownership metadata for the rolled-back targets.
    let mut ledger = InstallLedger::load(state_dir);
    for entry in manifest.entries.iter().rev() {
        let key = InstallLedger::path_key(Path::new(&entry.real_path));
        if entry.ledger_before.was_created_file {
            ledger.created_files.insert(key.clone());
        } else {
            ledger.created_files.remove(&key);
        }
        if entry.ledger_before.prev_containers.is_empty() {
            ledger.created_containers.remove(&key);
        } else {
            ledger.created_containers.insert(
                key,
                entry
                    .ledger_before
                    .prev_containers
                    .iter()
                    .cloned()
                    .collect(),
            );
        }
        if !entry.ledger_before.harness.is_empty() {
            if entry.ledger_before.was_configured_harness {
                ledger
                    .configured_harnesses
                    .insert(entry.ledger_before.harness.clone());
            } else {
                ledger
                    .configured_harnesses
                    .remove(&entry.ledger_before.harness);
            }
        }
    }
    ledger.save(state_dir)?;

    Ok(RollbackResult {
        contract_version: CLIENTS_CONTRACT_VERSION,
        tx_id: tx_id.to_string(),
        restored_paths,
        deleted_paths,
    })
}

/// Interactive or `--yes` / `--json` workflow for `agentchat setup --client`.
///
/// # Errors
/// Returns an error on parse failures, I/O errors, or blocked targets.
pub fn run_client_setup(
    ctx: &ClientContext,
    harness: ClientHarness,
    opts: &ClientSetupOptions,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let io = |e: std::io::Error| CliError::Io(e.to_string());
    if opts.json && !opts.dry_run && !opts.yes {
        return Err(CliError::Usage(
            "`--json` with `--client` requires `--dry-run` or `--yes` (non-interactive mode)"
                .to_string(),
        ));
    }
    let edits = plan_edits(ctx, harness, opts)?;
    if opts.json && opts.dry_run {
        let doc = ClientPlanDocument {
            contract_version: CLIENTS_CONTRACT_VERSION,
            workspace: opts.workspace,
            claude_channel: opts.claude_channel,
            enable: if opts.remove {
                Vec::new()
            } else {
                vec![harness.slug().to_string()]
            },
            disable: if opts.remove {
                vec![harness.slug().to_string()]
            } else {
                Vec::new()
            },
            has_blocked: edits.iter().any(|e| e.blocked.is_some()),
            restart_note: plan_restart_note(ctx, !opts.remove, &edits),
            edits: edits.iter().map(PlannedEdit::summary).collect(),
        };
        let line = serde_json::to_string_pretty(&doc).map_err(|e| CliError::Io(e.to_string()))?;
        writeln!(out, "{line}").map_err(io)?;
        return Ok(());
    }
    if edits.is_empty() {
        if opts.json {
            let empty_res = ApplyResult {
                contract_version: CLIENTS_CONTRACT_VERSION,
                tx_id: String::new(),
                backup_dir: String::new(),
                updated_paths: Vec::new(),
                removed_paths: Vec::new(),
            };
            let line = serde_json::to_string_pretty(&empty_res)
                .map_err(|e| CliError::Io(e.to_string()))?;
            writeln!(out, "{line}").map_err(io)?;
        } else {
            writeln!(out, "No changes needed for client `{}`.", harness.slug()).map_err(io)?;
        }
        return Ok(());
    }
    if !opts.json {
        for edit in &edits {
            render_diff(edit, out)?;
        }
    }
    if opts.dry_run {
        writeln!(out, "Dry run complete; no files were modified.").map_err(io)?;
        return Ok(());
    }
    if !opts.yes {
        write!(out, "Apply these changes? [y/N]: ").map_err(io)?;
        out.flush().map_err(io)?;
        let mut answer = String::new();
        input.read_line(&mut answer).map_err(io)?;
        let yes = matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
        if !yes {
            writeln!(out, "Cancelled; no files were modified.").map_err(io)?;
            return Ok(());
        }
    }
    let result = apply_edits_with_state(&ctx.state_dir, &edits)?;
    if opts.json {
        let line =
            serde_json::to_string_pretty(&result).map_err(|e| CliError::Io(e.to_string()))?;
        writeln!(out, "{line}").map_err(io)?;
    } else {
        for path in &result.updated_paths {
            writeln!(out, "Updated {path}").map_err(io)?;
        }
        for path in &result.removed_paths {
            writeln!(out, "Removed {path}").map_err(io)?;
        }
        writeln!(
            out,
            "Backup saved: {} (rollback with `agentchat clients rollback {}`)",
            result.backup_dir, result.tx_id
        )
        .map_err(io)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Charm Go Installer JSON CLI helpers (`clients list / plan / apply / rollback`)
// ---------------------------------------------------------------------------

fn inspect_file_status(role: &str, path: &Path, format: ConfigFormat) -> ClientFileStatus {
    let (real_path, symlink_target, exists, readonly, blocked_reason) =
        match inspect_symlink_chain(path) {
            SymlinkInspect::Missing => {
                let blocked = check_write_blocked(path, false);
                (path.to_path_buf(), None, false, blocked.is_some(), blocked)
            }
            SymlinkInspect::Direct(p) => {
                let blocked = check_write_blocked(&p, true);
                let ro = std::fs::metadata(&p)
                    .map(|m| m.permissions().readonly())
                    .unwrap_or(false)
                    || blocked.is_some();
                (p, None, true, ro, blocked)
            }
            SymlinkInspect::ResolvedSymlink { real_target, .. } => {
                let blocked = check_write_blocked(&real_target, true);
                let ro = std::fs::metadata(&real_target)
                    .map(|m| m.permissions().readonly())
                    .unwrap_or(false)
                    || blocked.is_some();
                (real_target.clone(), Some(real_target), true, ro, blocked)
            }
            SymlinkInspect::DanglingSymlink { target, .. } => (
                target.clone(),
                Some(target.clone()),
                false,
                true,
                Some(format!("dangling symlink -> {}", target.display())),
            ),
            SymlinkInspect::Loop { .. } => (
                path.to_path_buf(),
                None,
                false,
                true,
                Some("symlink loop".to_string()),
            ),
            SymlinkInspect::IoError(e) => (path.to_path_buf(), None, false, true, Some(e)),
        };

    let status = match read_config_doc(path, format) {
        ConfigDocState::Missing => "missing",
        ConfigDocState::Empty { .. } => "empty",
        ConfigDocState::ParsedJson { .. } | ConfigDocState::ParsedToml { .. } => "valid",
        ConfigDocState::InvalidSyntax { .. } => "invalid_syntax",
        ConfigDocState::UnsupportedEncoding { .. } => "unsupported_encoding",
        ConfigDocState::WrongRoot { .. } => "wrong_root",
        ConfigDocState::DanglingSymlink { .. } => "dangling_symlink",
        ConfigDocState::Unreadable { .. } => "unreadable",
    };

    ClientFileStatus {
        role: role.to_string(),
        path: path.to_string_lossy().into_owned(),
        real_path: real_path.to_string_lossy().into_owned(),
        exists,
        symlink_target: symlink_target.map(|p| p.to_string_lossy().into_owned()),
        readonly,
        blocked_reason,
        status: status.to_string(),
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct McpEntryStatus {
    configured: bool,
    disabled: bool,
    claude_channel: bool,
}

fn inspect_json_mcp(
    path: &Path,
    format: ConfigFormat,
    container_paths: &[&[&str]],
) -> McpEntryStatus {
    let ConfigDocState::ParsedJson { value, .. } = read_config_doc(path, format) else {
        return McpEntryStatus::default();
    };
    for container in container_paths {
        for key in legacy_server_keys() {
            let mut full: Vec<&str> = container.to_vec();
            full.push(key);
            if let Some(entry) = lookup_nested_value(&value, &full) {
                let disabled = entry.get("disabled").and_then(Value::as_bool) == Some(true)
                    || entry.get("enabled").and_then(Value::as_bool) == Some(false);
                let claude_channel =
                    entry
                        .get("args")
                        .and_then(Value::as_array)
                        .is_some_and(|args| {
                            args.iter().any(|a| a.as_str() == Some("--claude-channel"))
                        });
                return McpEntryStatus {
                    configured: true,
                    disabled,
                    claude_channel,
                };
            }
        }
    }
    McpEntryStatus::default()
}

fn inspect_codex_mcp(path: &Path) -> McpEntryStatus {
    let ConfigDocState::ParsedToml { doc, .. } = read_config_doc(path, ConfigFormat::Toml) else {
        return McpEntryStatus::default();
    };
    let Some(servers) = doc
        .get("mcp_servers")
        .and_then(toml_edit::Item::as_table_like)
    else {
        return McpEntryStatus::default();
    };
    for key in legacy_server_keys() {
        if let Some(entry) = servers.get(key) {
            let disabled = entry.as_table_like().is_some_and(|t| {
                t.get("enabled").and_then(toml_edit::Item::as_bool) == Some(false)
                    || t.get("disabled").and_then(toml_edit::Item::as_bool) == Some(true)
            });
            return McpEntryStatus {
                configured: true,
                disabled,
                claude_channel: false,
            };
        }
    }
    McpEntryStatus::default()
}

fn inspect_standard_hooks(path: &Path, harness: &str) -> (bool, bool) {
    let ConfigDocState::ParsedJson { value, .. } = read_config_doc(path, ConfigFormat::Json) else {
        return (false, false);
    };
    let Some(hooks) = value.get("hooks").and_then(Value::as_object) else {
        return (false, false);
    };
    let any_present = hooks
        .values()
        .filter_map(Value::as_array)
        .flatten()
        .any(|e| is_agentchat_hook_entry(e, harness));
    if !any_present {
        return (false, false);
    }
    let all_present = STANDARD_HOOK_EVENTS.iter().all(|event| {
        hooks
            .get(*event)
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|e| is_agentchat_hook_entry(e, harness)))
    });
    (true, !all_present)
}

fn inspect_agy_hooks(path: &Path) -> (bool, bool) {
    let ConfigDocState::ParsedJson { value, .. } = read_config_doc(path, ConfigFormat::Jsonc)
    else {
        return (false, false);
    };
    let any_present = legacy_agy_owner_keys().iter().any(|owner| {
        value
            .get(*owner)
            .and_then(Value::as_object)
            .is_some_and(|set| AGY_HOOK_EVENTS.iter().any(|e| set.contains_key(*e)))
    });
    if !any_present {
        return (false, false);
    }
    let all_present = legacy_agy_owner_keys().iter().any(|owner| {
        value
            .get(*owner)
            .and_then(Value::as_object)
            .is_some_and(|set| AGY_HOOK_EVENTS.iter().all(|e| set.contains_key(*e)))
    });
    (true, !all_present)
}

/// Builds the full 7-harness inventory document for `agentchat clients list --json`.
#[must_use]
pub fn list_clients(ctx: &ClientContext, workspace: bool) -> ClientListDocument {
    let mut clients = Vec::with_capacity(ClientHarness::ALL_CONCRETE.len());
    for harness in ClientHarness::ALL_CONCRETE {
        let binary = probe_harness_binary(ctx, harness);
        let detected = is_harness_detected(ctx, harness);
        let mut files = Vec::new();
        let mut warnings = Vec::new();
        let (mcp_status, hooks_configured, hooks_incomplete) = match harness {
            ClientHarness::Agy => {
                let mcp = ctx.agy_mcp_path(workspace);
                let hooks = ctx.agy_hooks_path_for(workspace);
                files.push(inspect_file_status("mcp", &mcp, ConfigFormat::Jsonc));
                files.push(inspect_file_status("hooks", &hooks, ConfigFormat::Jsonc));
                if let Some(b) = &binary
                    && let Some(w) = agy_version_warning(b)
                {
                    warnings.push(w);
                }
                let (hc, hi) = inspect_agy_hooks(&hooks);
                (
                    inspect_json_mcp(&mcp, ConfigFormat::Jsonc, &[&["mcpServers"]]),
                    hc,
                    hi,
                )
            }
            ClientHarness::Claude => {
                let mcp = ctx.claude_mcp_path_for(workspace);
                let hooks = ctx.claude_hooks_path_for(workspace);
                files.push(inspect_file_status("mcp", &mcp, ConfigFormat::Json));
                files.push(inspect_file_status("hooks", &hooks, ConfigFormat::Json));
                let (hc, hi) = inspect_standard_hooks(&hooks, "claude");
                (
                    inspect_json_mcp(&mcp, ConfigFormat::Json, &[&["mcpServers"]]),
                    hc,
                    hi,
                )
            }
            ClientHarness::Codex => {
                let mcp = ctx.codex_mcp_path_for(workspace);
                let hooks = ctx.codex_hooks_path_for(workspace);
                files.push(inspect_file_status("mcp", &mcp, ConfigFormat::Toml));
                files.push(inspect_file_status("hooks", &hooks, ConfigFormat::Json));
                let (hc, hi) = inspect_standard_hooks(&hooks, "codex");
                (inspect_codex_mcp(&mcp), hc, hi)
            }
            ClientHarness::OpenCode => {
                let mcp = ctx.opencode_mcp_path_for(workspace);
                files.push(inspect_file_status("mcp", &mcp, ConfigFormat::Jsonc));
                (
                    inspect_json_mcp(&mcp, ConfigFormat::Jsonc, &[&["mcp", "servers"], &["mcp"]]),
                    false,
                    false,
                )
            }
            ClientHarness::Cursor => {
                let mcp = ctx.cursor_mcp_path_for(workspace);
                files.push(inspect_file_status("mcp", &mcp, ConfigFormat::Jsonc));
                (
                    inspect_json_mcp(&mcp, ConfigFormat::Jsonc, &[&["mcpServers"]]),
                    false,
                    false,
                )
            }
            ClientHarness::Zed => {
                let mcp = ctx.zed_settings_path_for(workspace);
                files.push(inspect_file_status("mcp", &mcp, ConfigFormat::Jsonc));
                (
                    inspect_json_mcp(&mcp, ConfigFormat::Jsonc, &[&["context_servers"]]),
                    false,
                    false,
                )
            }
            ClientHarness::Gemini => {
                let mcp = ctx.gemini_mcp_path_for(workspace);
                files.push(inspect_file_status(
                    "mcp",
                    &mcp,
                    ConfigFormat::JsoncNoTrailingComma,
                ));
                (
                    inspect_json_mcp(&mcp, ConfigFormat::JsoncNoTrailingComma, &[&["mcpServers"]]),
                    false,
                    false,
                )
            }
            ClientHarness::Auto => (McpEntryStatus::default(), false, false),
        };
        clients.push(ClientInventoryItem {
            id: harness.slug().to_string(),
            display_name: harness.display_name().to_string(),
            detected,
            configured: mcp_status.configured,
            disabled: mcp_status.disabled,
            claude_channel: matches!(harness, ClientHarness::Claude) && mcp_status.claude_channel,
            hooks_supported: harness.hooks_supported(),
            hooks_configured,
            hooks_incomplete,
            binary,
            provenance: harness.provenance(ctx.os).to_string(),
            files,
            warnings,
        });
    }
    ClientListDocument {
        contract_version: CLIENTS_CONTRACT_VERSION,
        workspace,
        clients,
    }
}

/// Plans combined `--enable` and `--disable` changes across multiple harnesses.
///
/// # Errors
/// Fails on unknown client IDs, overlapping enable/disable IDs, or config parse errors.
pub fn plan_clients_delta(
    ctx: &ClientContext,
    enable_raw: &[String],
    disable_raw: &[String],
    workspace: bool,
    claude_channel: bool,
) -> Result<(ClientPlanDocument, Vec<PlannedEdit>), CliError> {
    let mut enable_set = BTreeSet::new();
    let mut disable_set = BTreeSet::new();
    for raw in enable_raw {
        enable_set.insert(ClientHarness::parse_concrete(raw)?);
    }
    for raw in disable_raw {
        let h = ClientHarness::parse_concrete(raw)?;
        if enable_set.contains(&h) {
            return Err(CliError::Usage(format!(
                "client `{}` cannot be in both --enable and --disable",
                h.slug()
            )));
        }
        disable_set.insert(h);
    }
    let ledger = InstallLedger::load(&ctx.state_dir);
    let mut edits = Vec::new();
    for h in &enable_set {
        let opts = ClientSetupOptions {
            claude_channel,
            workspace,
            dry_run: true,
            remove: false,
            yes: false,
            json: true,
        };
        plan_single_harness_edits(ctx, *h, &opts, &ledger, &mut edits)?;
    }
    for h in &disable_set {
        let opts = ClientSetupOptions {
            claude_channel: false,
            workspace,
            dry_run: true,
            remove: true,
            yes: false,
            json: true,
        };
        plan_single_harness_edits(ctx, *h, &opts, &ledger, &mut edits)?;
    }
    validate_unique_edit_targets(&edits)?;

    let doc = ClientPlanDocument {
        contract_version: CLIENTS_CONTRACT_VERSION,
        workspace,
        claude_channel,
        enable: enable_set.iter().map(|h| h.slug().to_string()).collect(),
        disable: disable_set.iter().map(|h| h.slug().to_string()).collect(),
        has_blocked: edits.iter().any(|e| e.blocked.is_some()),
        restart_note: plan_restart_note(ctx, !enable_set.is_empty(), &edits),
        edits: edits.iter().map(PlannedEdit::summary).collect(),
    };
    Ok((doc, edits))
}

/// Applies a previously generated [`ClientPlanDocument`] (from `--plan-stdin`), re-planning
/// against the live filesystem and enforcing compare-and-swap against the plan's recorded
/// `before_sha256` hashes so concurrent modifications are caught cleanly.
///
/// # Errors
/// Fails on unsupported contract version, stale plan / hash mismatch, blocked edits, or I/O errors.
pub fn apply_plan_document(
    ctx: &ClientContext,
    plan: &ClientPlanDocument,
) -> Result<ApplyResult, CliError> {
    if plan.contract_version != CLIENTS_CONTRACT_VERSION {
        return Err(CliError::Usage(format!(
            "unsupported plan contract_version {} (expected {CLIENTS_CONTRACT_VERSION})",
            plan.contract_version
        )));
    }
    if plan.has_blocked || plan.edits.iter().any(|e| e.action == EditAction::Blocked) {
        return Err(CliError::Usage(
            "plan contains blocked read-only targets; resolve them or apply manual snippets first"
                .to_string(),
        ));
    }

    let mut expected_by_real: BTreeMap<PathBuf, &PlannedEditSummary> = BTreeMap::new();
    let mut lock_paths: Vec<PathBuf> = Vec::with_capacity(plan.edits.len() + 1);
    for edit in &plan.edits {
        let normalized = normalize_abs_path(Path::new(&edit.real_path));
        if expected_by_real.insert(normalized.clone(), edit).is_some() {
            return Err(CliError::Usage(format!(
                "invalid plan: duplicate target {} in reviewed plan",
                edit.real_path
            )));
        }
        lock_paths.push(normalized);
    }
    lock_paths.push(InstallLedger::path(&ctx.state_dir));
    let _locks = acquire_path_locks(&ctx.state_dir, &lock_paths)?;

    let (_, fresh_edits) = plan_clients_delta(
        ctx,
        &plan.enable,
        &plan.disable,
        plan.workspace,
        plan.claude_channel,
    )?;

    if fresh_edits.len() != expected_by_real.len() {
        return Err(CliError::Usage(
            "stale plan: files on disk changed since planning (re-run `agentchat clients plan`)"
                .to_string(),
        ));
    }
    for edit in &fresh_edits {
        let normalized = normalize_abs_path(&edit.real_path);
        let Some(expected) = expected_by_real.get(&normalized) else {
            return Err(CliError::Usage(format!(
                "stale plan: unexpected target {} not present in reviewed plan",
                edit.path.display()
            )));
        };
        if edit.harness != expected.harness
            || edit.action != expected.action
            || edit.before_sha256 != expected.before_sha256
            || edit.after_sha256 != expected.after_sha256
        {
            return Err(CliError::Usage(format!(
                "stale plan: intended edit for {} changed since review (re-run `agentchat clients plan`)",
                edit.path.display()
            )));
        }
    }

    apply_edits_locked(&ctx.state_dir, &fresh_edits)
}

/// Reads and parses a [`ClientPlanDocument`] from `reader`.
///
/// # Errors
/// Fails on I/O or JSON syntax errors.
pub fn read_plan_document(reader: &mut dyn std::io::Read) -> Result<ClientPlanDocument, CliError> {
    let mut buf = String::new();
    reader
        .take(2 * 1024 * 1024)
        .read_to_string(&mut buf)
        .map_err(|e| CliError::Io(e.to_string()))?;
    serde_json::from_str(&buf).map_err(|e| {
        CliError::Usage(format!(
            "invalid plan JSON on stdin at line {}, column {}",
            e.line(),
            e.column()
        ))
    })
}

// ---------------------------------------------------------------------------
// 7-Harness `doctor` Coherence Engine (shared `read_config_doc` parity)
// ---------------------------------------------------------------------------

fn command_exists_on_disk(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        Path::new(trimmed).is_file()
    } else {
        which::which(trimmed).is_ok()
    }
}

fn extract_hook_command_binary(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let mut out = String::new();
        let mut chars = rest.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\'' {
                if chars.peek() == Some(&'\\') {
                    // Handle POSIX `'\''` escaped single quote sequence.
                    let mut clone = chars.clone();
                    let _ = clone.next();
                    if clone.next() == Some('\'') && clone.next() == Some('\'') {
                        let _ = chars.next();
                        let _ = chars.next();
                        let _ = chars.next();
                        out.push('\'');
                        continue;
                    }
                }
                return Some(out);
            }
            out.push(c);
        }
        return Some(out);
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            if c == '\\'
                && let Some(next) = chars.next()
            {
                if next == '"' {
                    out.push('"');
                } else {
                    out.push('\\');
                    out.push(next);
                }
                continue;
            }
            if c == '"' {
                return Some(out);
            }
            out.push(c);
        }
        return Some(out);
    }
    trimmed.split_whitespace().next().map(ToString::to_string)
}

fn check_doc_read_errors(
    harness: &str,
    path: &Path,
    state: &ConfigDocState,
    checks: &mut Vec<CoherenceCheck>,
) -> bool {
    let fix = Some(format!("agentchat setup --client {harness}"));
    match state {
        ConfigDocState::Missing | ConfigDocState::Empty { .. } => false,
        ConfigDocState::ParsedJson { .. } | ConfigDocState::ParsedToml { .. } => true,
        ConfigDocState::DanglingSymlink { target } => {
            checks.push(CoherenceCheck::fail(
                harness,
                "dangling_symlink",
                Some(path),
                format!(
                    "{harness} config {}: dangling symlink -> {}",
                    path.display(),
                    target.display()
                ),
                None,
            ));
            false
        }
        ConfigDocState::UnsupportedEncoding { reason } => {
            checks.push(CoherenceCheck::fail(
                harness,
                "unsupported_encoding",
                Some(path),
                format!("{harness} config {}: {reason}", path.display()),
                None,
            ));
            false
        }
        ConfigDocState::InvalidSyntax { error, .. } => {
            checks.push(CoherenceCheck::fail(
                harness,
                "invalid_syntax",
                Some(path),
                format!(
                    "{harness} config {}: invalid syntax ({error})",
                    path.display()
                ),
                None,
            ));
            false
        }
        ConfigDocState::WrongRoot { found, .. } => {
            checks.push(CoherenceCheck::fail(
                harness,
                "wrong_root",
                Some(path),
                format!(
                    "{harness} config {}: expected top-level object, found {found}",
                    path.display()
                ),
                None,
            ));
            false
        }
        ConfigDocState::Unreadable { error } => {
            checks.push(CoherenceCheck::fail(
                harness,
                "unreadable",
                Some(path),
                format!("{harness} config {}: unreadable ({error})", path.display()),
                fix,
            ));
            false
        }
    }
}

fn check_configured_binary(
    ctx: &ClientContext,
    harness: &str,
    path: &Path,
    bin: &str,
    role: &str,
    checks: &mut Vec<CoherenceCheck>,
) -> bool {
    if !ctx.verify_binaries {
        return true;
    }
    if command_exists_on_disk(bin) {
        return true;
    }
    checks.push(CoherenceCheck::fail(
        harness,
        "binary_missing",
        Some(path),
        format!(
            "{harness} {role} {}: configured binary `{bin}` not found on disk",
            path.display()
        ),
        Some(format!("agentchat setup --client {harness}")),
    ));
    false
}

fn check_agy_config(ctx: &ClientContext, path: &Path, checks: &mut Vec<CoherenceCheck>) -> bool {
    let state = read_config_doc(path, ConfigFormat::Jsonc);
    if !check_doc_read_errors("agy", path, &state, checks) {
        return false;
    }
    let ConfigDocState::ParsedJson { value: val, .. } = state else {
        return false;
    };
    let Some(entry) = legacy_server_keys()
        .into_iter()
        .find_map(|k| val.get("mcpServers").and_then(|m| m.get(k)))
    else {
        return false;
    };

    if let Some(cmd) = entry.get("command").and_then(Value::as_str) {
        let _ = check_configured_binary(ctx, "agy", path, cmd, "config", checks);
    }

    if entry_is_disabled_json(entry) {
        checks.push(CoherenceCheck::warn(
            "agy",
            "entry_disabled",
            Some(path),
            format!(
                "agy config {}: Agent Chat MCP server is currently disabled",
                path.display()
            ),
            None,
        ));
    }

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
        checks.push(CoherenceCheck::fail(
            "agy",
            "agy_park_missing_listen_bg",
            Some(path),
            format!(
                "agy config {}: `--park background` is set without `tools.listen.background: \"always\"` (run `agentchat setup --client agy`)",
                path.display()
            ),
            Some("agentchat setup --client agy".to_string()),
        ));
    } else if !has_park_bg && listen_bg_always {
        checks.push(CoherenceCheck::fail(
            "agy",
            "agy_listen_bg_missing_park",
            Some(path),
            format!(
                "agy config {}: `tools.listen.background: \"always\"` is set without `--park background` in args",
                path.display()
            ),
            Some("agentchat setup --client agy".to_string()),
        ));
    } else if has_park_bg && !timeout_ok {
        checks.push(CoherenceCheck::fail(
            "agy",
            "agy_timeout_not_negative",
            Some(path),
            format!(
                "agy config {}: `--park background` should use `timeoutSeconds: -1` so parked listen survives idle periods",
                path.display()
            ),
            Some("agentchat setup --client agy".to_string()),
        ));
    } else {
        checks.push(CoherenceCheck::ok(
            "agy",
            "agy_mcp_ok",
            Some(path),
            format!("agy config {} is coherent", path.display()),
        ));
    }
    true
}

fn check_agy_hooks(
    ctx: &ClientContext,
    path: &Path,
    agy_expected_configured: bool,
    checks: &mut Vec<CoherenceCheck>,
) {
    let state = read_config_doc(path, ConfigFormat::Jsonc);
    if !check_doc_read_errors("agy", path, &state, checks) {
        return;
    }
    let ConfigDocState::ParsedJson { value: val, .. } = state else {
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
    if legacy {
        checks.push(CoherenceCheck::fail(
            "agy",
            "agy_legacy_hooks_wrapper",
            Some(path),
            format!(
                "agy hooks {}: legacy `hooks` wrapper found (run `agentchat setup --client agy`)",
                path.display()
            ),
            Some("agentchat setup --client agy".to_string()),
        ));
        return;
    }

    let owner_set = legacy_agy_owner_keys()
        .into_iter()
        .find_map(|k| val.get(k).and_then(Value::as_object));

    match owner_set {
        Some(set) => {
            let complete = AGY_HOOK_EVENTS.iter().all(|e| set.contains_key(*e));
            if !complete {
                checks.push(CoherenceCheck::fail(
                    "agy",
                    "agy_hooks_incomplete",
                    Some(path),
                    format!(
                        "agy hooks {}: Agent Chat hook set is incomplete (run `agentchat setup --client agy`)",
                        path.display()
                    ),
                    Some("agentchat setup --client agy".to_string()),
                ));
                return;
            }
            let pretool_wildcard =
                set.get("PreToolUse")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter().any(|group| {
                            is_wildcard_pretool_matcher(group)
                                && is_agentchat_hook_entry(group, "agy")
                        })
                    });
            if !pretool_wildcard {
                checks.push(CoherenceCheck::fail(
                    "agy",
                    "agy_pretool_matcher_narrow",
                    Some(path),
                    format!(
                        "agy hooks {}: PreToolUse matcher must be `*` so live confinement covers all tools (run `agentchat setup --client agy`)",
                        path.display()
                    ),
                    Some("agentchat setup --client agy".to_string()),
                ));
                return;
            }
            if ctx.verify_binaries {
                for ev in AGY_HOOK_EVENTS {
                    if let Some(arr) = set.get(ev).and_then(Value::as_array) {
                        for item in arr {
                            let cmd = item.get("command").and_then(Value::as_str).or_else(|| {
                                item.get("hooks")
                                    .and_then(Value::as_array)
                                    .and_then(|h| h.first())
                                    .and_then(|x| x.get("command"))
                                    .and_then(Value::as_str)
                            });
                            if let Some(c) = cmd
                                && let Some(bin) = extract_hook_command_binary(c)
                                && !check_configured_binary(ctx, "agy", path, &bin, "hooks", checks)
                            {
                                return;
                            }
                        }
                    }
                }
            }
            checks.push(CoherenceCheck::ok(
                "agy",
                "agy_hooks_ok",
                Some(path),
                format!("agy hooks {} installed", path.display()),
            ));
        }
        None => {
            // Only flag missing agy hooks if agy MCP is configured or the install ledger expects
            // agy to be configured. Never false-fail when other owners exist or after `--remove`!
            if agy_expected_configured {
                checks.push(CoherenceCheck::fail(
                    "agy",
                    "agy_hooks_missing",
                    Some(path),
                    format!(
                        "agy hooks {}: Agent Chat hooks missing (run `agentchat setup --client agy`)",
                        path.display()
                    ),
                    Some("agentchat setup --client agy".to_string()),
                ));
            }
        }
    }
}

fn check_standard_hooks_file(
    ctx: &ClientContext,
    harness: &str,
    path: &Path,
    checks: &mut Vec<CoherenceCheck>,
) {
    let state = read_config_doc(path, ConfigFormat::Json);
    if !check_doc_read_errors(harness, path, &state, checks) {
        return;
    }
    let ConfigDocState::ParsedJson { value: val, .. } = state else {
        return;
    };
    let Some(hooks) = val.get("hooks").and_then(Value::as_object) else {
        return;
    };
    let mut found_events = BTreeSet::new();
    let mut pretool_wildcard = false;
    let mut hook_bins = BTreeSet::new();
    for (ev, entry_val) in hooks {
        let Some(arr) = entry_val.as_array() else {
            continue;
        };
        for group in arr {
            if is_agentchat_hook_entry(group, harness) {
                found_events.insert(ev.as_str());
                if ev == "PreToolUse" && is_wildcard_pretool_matcher(group) {
                    pretool_wildcard = true;
                }
                if let Some(cmd) = group.get("command").and_then(Value::as_str)
                    && is_agentchat_hook_command(cmd, harness)
                    && let Some(bin) = extract_hook_command_binary(cmd)
                {
                    hook_bins.insert(bin);
                }
                if let Some(inner) = group.get("hooks").and_then(Value::as_array) {
                    for h in inner {
                        if let Some(cmd) = h.get("command").and_then(Value::as_str)
                            && is_agentchat_hook_command(cmd, harness)
                            && let Some(bin) = extract_hook_command_binary(cmd)
                        {
                            hook_bins.insert(bin);
                        }
                    }
                }
            }
        }
    }
    if found_events.is_empty() {
        return;
    }
    if harness == "claude" {
        if val.get("disableAllHooks").and_then(Value::as_bool) == Some(true) {
            checks.push(CoherenceCheck::warn(
                "claude",
                "claude_hooks_disabled",
                Some(path),
                format!(
                    "claude hooks {}: `disableAllHooks` is true; Agent Chat hooks are inactive",
                    path.display()
                ),
                None,
            ));
        }
        if val.get("allowManagedHooksOnly").and_then(Value::as_bool) == Some(true) {
            checks.push(CoherenceCheck::warn(
                "claude",
                "claude_managed_hooks_only",
                Some(path),
                format!(
                    "claude hooks {}: `allowManagedHooksOnly` is true; user hooks are ignored",
                    path.display()
                ),
                None,
            ));
        }
    }
    for bin in &hook_bins {
        let _ = check_configured_binary(ctx, harness, path, bin, "hooks", checks);
    }
    if found_events.contains("PreToolUse") && !pretool_wildcard {
        checks.push(CoherenceCheck::fail(
            harness,
            "pretool_matcher_narrow",
            Some(path),
            format!(
                "{harness} hooks {}: PreToolUse matcher must be `*` so live confinement covers all tools (run `agentchat setup --client {harness}`)",
                path.display()
            ),
            Some(format!("agentchat setup --client {harness}")),
        ));
    } else if STANDARD_HOOK_EVENTS
        .iter()
        .all(|ev| found_events.contains(ev))
    {
        checks.push(CoherenceCheck::ok(
            harness,
            "hooks_ok",
            Some(path),
            format!("{harness} hooks {} installed", path.display()),
        ));
    } else {
        checks.push(CoherenceCheck::fail(
            harness,
            "hooks_incomplete",
            Some(path),
            format!(
                "{harness} hooks {}: missing one or more required hook events (run `agentchat setup --client {harness}`)",
                path.display()
            ),
            Some(format!("agentchat setup --client {harness}")),
        ));
    }
}

fn check_claude_mcp(ctx: &ClientContext, path: &Path, checks: &mut Vec<CoherenceCheck>) {
    let state = read_config_doc(path, ConfigFormat::Json);
    if !check_doc_read_errors("claude", path, &state, checks) {
        return;
    }
    let ConfigDocState::ParsedJson { value: val, .. } = state else {
        return;
    };
    let Some(entry) = legacy_server_keys()
        .into_iter()
        .find_map(|k| val.get("mcpServers").and_then(|m| m.get(k)))
    else {
        return;
    };
    if let Some(cmd) = entry.get("command").and_then(Value::as_str) {
        let _ = check_configured_binary(ctx, "claude", path, cmd, "config", checks);
    }
    let has_ch = entry
        .get("args")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("--claude-channel")));
    checks.push(CoherenceCheck::ok(
        "claude",
        "claude_mcp_ok",
        Some(path),
        if has_ch {
            format!(
                "claude config {} configured with --claude-channel (launch with --dangerously-load-development-channels server:agent-chat)",
                path.display()
            )
        } else {
            format!("claude config {} is configured", path.display())
        },
    ));
}

fn check_codex_toml(ctx: &ClientContext, path: &Path, checks: &mut Vec<CoherenceCheck>) {
    let state = read_config_doc(path, ConfigFormat::Toml);
    if !check_doc_read_errors("codex", path, &state, checks) {
        return;
    }
    let ConfigDocState::ParsedToml { doc, .. } = state else {
        return;
    };
    let Some(servers) = doc
        .get("mcp_servers")
        .and_then(toml_edit::Item::as_table_like)
    else {
        return;
    };
    let Some(entry) = legacy_server_keys()
        .into_iter()
        .find_map(|k| servers.get(k).and_then(toml_edit::Item::as_table_like))
    else {
        return;
    };
    if let Some(cmd) = entry.get("command").and_then(toml_edit::Item::as_str) {
        let _ = check_configured_binary(ctx, "codex", path, cmd, "config", checks);
        checks.push(CoherenceCheck::ok(
            "codex",
            "codex_mcp_ok",
            Some(path),
            format!("codex config {} is configured", path.display()),
        ));
    } else {
        checks.push(CoherenceCheck::fail(
            "codex",
            "codex_mcp_missing_command",
            Some(path),
            format!(
                "codex config {}: [mcp_servers.agent-chat] is missing `command`",
                path.display()
            ),
            Some("agentchat setup --client codex".to_string()),
        ));
    }
}

fn check_opencode_config(ctx: &ClientContext, path: &Path, checks: &mut Vec<CoherenceCheck>) {
    let state = read_config_doc(path, ConfigFormat::Jsonc);
    if !check_doc_read_errors("opencode", path, &state, checks) {
        return;
    }
    let ConfigDocState::ParsedJson { value: val, .. } = state else {
        return;
    };
    let entry = legacy_server_keys().into_iter().find_map(|k| {
        lookup_nested_value(&val, &["mcp", "servers", k])
            .or_else(|| lookup_nested_value(&val, &["mcp", k]))
    });
    let Some(entry) = entry else {
        return;
    };
    if let Some(cmd) = entry
        .get("command")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
    {
        let _ = check_configured_binary(ctx, "opencode", path, cmd, "config", checks);
    } else {
        checks.push(CoherenceCheck::fail(
            "opencode",
            "opencode_mcp_missing_command",
            Some(path),
            format!(
                "opencode config {}: Agent Chat entry missing non-empty `command` array",
                path.display()
            ),
            Some("agentchat setup --client opencode".to_string()),
        ));
        return;
    }
    let timeout_ms = entry.get("timeout").and_then(Value::as_u64);
    if timeout_ms.is_none_or(|t| t < OPENCODE_MIN_SAFE_TIMEOUT_MS) {
        checks.push(CoherenceCheck::warn(
            "opencode",
            "opencode_timeout_too_low",
            Some(path),
            format!(
                "opencode config {}: `timeout` is missing or below {OPENCODE_MIN_SAFE_TIMEOUT_MS}ms (OpenCode defaults to 5000ms, which can kill 25s `ask` calls; run `agentchat setup --client opencode`)",
                path.display()
            ),
            Some("agentchat setup --client opencode".to_string()),
        ));
    } else {
        checks.push(CoherenceCheck::ok(
            "opencode",
            "opencode_mcp_ok",
            Some(path),
            format!("opencode config {} is configured", path.display()),
        ));
    }
}

fn check_simple_mcp_jsonc(
    ctx: &ClientContext,
    harness: &str,
    path: &Path,
    container: &str,
    format: ConfigFormat,
    checks: &mut Vec<CoherenceCheck>,
) {
    let state = read_config_doc(path, format);
    if !check_doc_read_errors(harness, path, &state, checks) {
        return;
    }
    let ConfigDocState::ParsedJson { value: val, .. } = state else {
        return;
    };
    let Some(entry) = legacy_server_keys()
        .into_iter()
        .find_map(|k| val.get(container).and_then(|m| m.get(k)))
    else {
        return;
    };
    let cmd = entry.get("command").and_then(Value::as_str).or_else(|| {
        entry
            .get("command")
            .and_then(|c| c.get("path"))
            .and_then(Value::as_str)
    });
    if let Some(bin) = cmd {
        let _ = check_configured_binary(ctx, harness, path, bin, "config", checks);
        checks.push(CoherenceCheck::ok(
            harness,
            &format!("{harness}_mcp_ok"),
            Some(path),
            format!("{harness} config {} is configured", path.display()),
        ));
    } else {
        checks.push(CoherenceCheck::fail(
            harness,
            &format!("{harness}_mcp_missing_command"),
            Some(path),
            format!(
                "{harness} config {}: Agent Chat entry missing `command`",
                path.display()
            ),
            Some(format!("agentchat setup --client {harness}")),
        ));
    }
}

/// Checks all 7 local MCP client harness configs and hooks for syntax, schema coherence, binary
/// existence, and version-gate warnings (used by `agentchat doctor` and `agentchat doctor --json`).
#[must_use]
pub fn check_client_configs(ctx: &ClientContext) -> Vec<CoherenceCheck> {
    let mut checks = Vec::new();
    let ledger = InstallLedger::load(&ctx.state_dir);

    // 1. Antigravity (global + workspace MCP & hooks + version gate)
    let agy_global_mcp = check_agy_config(ctx, &ctx.agy_mcp_path(false), &mut checks);
    let _ = check_agy_config(ctx, &ctx.agy_mcp_path(true), &mut checks);
    let agy_expected = agy_global_mcp || ledger.configured_harnesses.contains("agy");
    check_agy_hooks(ctx, &ctx.agy_hooks_path(), agy_expected, &mut checks);
    if let Some(probed) = probe_harness_binary(ctx, ClientHarness::Agy)
        && let Some(advisory) = agy_version_advisory(&probed)
    {
        checks.push(CoherenceCheck::warn(
            "agy",
            "agy_version_warning",
            None,
            advisory.message,
            Some(advisory.fix_command),
        ));
    }

    // 2. Claude Code
    check_claude_mcp(ctx, &ctx.claude_mcp_path_for(false), &mut checks);
    check_claude_mcp(ctx, &ctx.claude_mcp_path_for(true), &mut checks);
    check_standard_hooks_file(
        ctx,
        "claude",
        &ctx.claude_hooks_path_for(false),
        &mut checks,
    );
    check_standard_hooks_file(ctx, "claude", &ctx.claude_hooks_path_for(true), &mut checks);

    // 3. Codex
    check_codex_toml(ctx, &ctx.codex_mcp_path_for(false), &mut checks);
    check_codex_toml(ctx, &ctx.codex_mcp_path_for(true), &mut checks);
    check_standard_hooks_file(ctx, "codex", &ctx.codex_hooks_path_for(false), &mut checks);
    check_standard_hooks_file(ctx, "codex", &ctx.codex_hooks_path_for(true), &mut checks);

    // 4. OpenCode
    check_opencode_config(ctx, &ctx.opencode_mcp_path_for(false), &mut checks);
    check_opencode_config(ctx, &ctx.opencode_mcp_path_for(true), &mut checks);

    // 5. Cursor
    check_simple_mcp_jsonc(
        ctx,
        "cursor",
        &ctx.cursor_mcp_path_for(false),
        "mcpServers",
        ConfigFormat::Jsonc,
        &mut checks,
    );
    check_simple_mcp_jsonc(
        ctx,
        "cursor",
        &ctx.cursor_mcp_path_for(true),
        "mcpServers",
        ConfigFormat::Jsonc,
        &mut checks,
    );

    // 6. Zed
    check_simple_mcp_jsonc(
        ctx,
        "zed",
        &ctx.zed_settings_path_for(false),
        "context_servers",
        ConfigFormat::Jsonc,
        &mut checks,
    );
    check_simple_mcp_jsonc(
        ctx,
        "zed",
        &ctx.zed_settings_path_for(true),
        "context_servers",
        ConfigFormat::Jsonc,
        &mut checks,
    );

    // 7. Gemini CLI (accepts comments, rejects trailing commas in 0.64.0)
    check_simple_mcp_jsonc(
        ctx,
        "gemini",
        &ctx.gemini_mcp_path_for(false),
        "mcpServers",
        ConfigFormat::JsoncNoTrailingComma,
        &mut checks,
    );
    check_simple_mcp_jsonc(
        ctx,
        "gemini",
        &ctx.gemini_mcp_path_for(true),
        "mcpServers",
        ConfigFormat::JsoncNoTrailingComma,
        &mut checks,
    );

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
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let ctx = ClientContext {
            home: root.join("home"),
            config_dir: root.join("config"),
            cwd: root.join("work"),
            state_dir: root.join("state"),
            claude_config_dir: None,
            codex_home: None,
            gemini_cli_home: None,
            cursor_config_dir: None,
            opencode_config: None,
            opencode_config_dir: None,
            agy_gemini_dir: None,
            agy_config_rel_dir: None,
            mcp_bin: "/opt/bin/agentchat-mcp".into(),
            cli_bin: "/opt/bin/agentchat".into(),
            os: Os::Linux,
            probe_binaries: false,
            verify_binaries: false,
            probed_versions: BTreeMap::new(),
        };
        std::fs::create_dir_all(&ctx.home).unwrap();
        std::fs::create_dir_all(&ctx.config_dir).unwrap();
        std::fs::create_dir_all(&ctx.cwd).unwrap();
        std::fs::create_dir_all(&ctx.state_dir).unwrap();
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

        // Apply with 'y' writes config + state-dir backup + hooks while preserving unrelated keys.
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
        // No sibling .bak clutter; backups live in `<state_dir>/backups/`.
        assert!(!PathBuf::from(format!("{}.bak", mcp_path.display())).exists());
        assert!(ctx.state_dir.join("backups").is_dir());

        // Doctor coherence checks (agy hooks + agy MCP config) pass on generated config.
        let checks = check_client_configs(&ctx);
        assert_eq!(checks.len(), 2, "{checks:?}");
        assert!(checks.iter().all(|c| c.ok), "{checks:?}");

        // agy schema: top-level `agentchat` set; flat lists + matcher for PreToolUse + timeout 35.
        let hooks: Value =
            serde_json::from_str(&std::fs::read_to_string(ctx.agy_hooks_path()).unwrap()).unwrap();
        let set = &hooks["agentchat"];
        assert_eq!(
            set["PreToolUse"],
            json!([{"matcher": "*", "hooks": [{"type": "command", "command": "/opt/bin/agentchat hook agy PreToolUse", "timeout": 35}]}])
        );
        assert_eq!(
            set["SessionStart"],
            json!([{"type": "command", "command": "/opt/bin/agentchat hook agy SessionStart", "timeout": 35}])
        );
        assert_eq!(set["PreInvocation"].as_array().unwrap().len(), 1);
        assert_eq!(
            set["Stop"],
            json!([{"type": "command", "command": "/opt/bin/agentchat hook agy Stop", "timeout": 35}])
        );
        assert!(hooks.get("hooks").is_none(), "no legacy wrapper");

        // --remove cleanly strips only agent-chat entries and deletes the hooks file we created.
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
        assert!(!ctx.agy_hooks_path().exists());

        // Doctor stays completely clean after `--remove`!
        let checks_after_rm = check_client_configs(&ctx);
        assert!(checks_after_rm.iter().all(|c| c.ok), "{checks_after_rm:?}");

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
        let ledger = InstallLedger::default();
        let edit = upsert_agy_hook_file(
            path.clone(),
            "/opt/bin/agentchat",
            Os::Linux,
            false,
            &ledger,
        )
        .unwrap()
        .unwrap();
        assert!(!edit.notes.is_empty());
        let after: Value = serde_json::from_str(&edit.after).unwrap();
        assert_eq!(
            after["hooks"]["PreToolUse"],
            json!([{"hooks": [{"type": "command", "command": "other-linter --check"}]}])
        );
        assert!(after["hooks"].get("SessionStart").is_none());
        assert_eq!(after["someone-else"]["Stop"][0]["command"], "notify-me");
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
            upsert_agy_hook_file(
                path.clone(),
                "/opt/bin/agentchat",
                Os::Linux,
                false,
                &ledger
            )
            .unwrap()
            .is_none()
        );
        let removed_edit =
            upsert_agy_hook_file(path.clone(), "/opt/bin/agentchat", Os::Linux, true, &ledger)
                .unwrap()
                .unwrap();
        let removed: Value = serde_json::from_str(&removed_edit.after).unwrap();
        assert!(removed.get("agentchat").is_none());
        assert_eq!(removed["someone-else"]["Stop"][0]["command"], "notify-me");

        // Write removed file to disk and verify doctor does NOT false-fail when agy is not configured!
        std::fs::write(&path, &removed_edit.after).unwrap();
        let mut checks = Vec::new();
        check_agy_hooks(&ctx, &path, false, &mut checks);
        assert!(checks.iter().all(|c| c.ok), "{checks:?}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn claude_and_codex_hooks_install_in_place_preserving_codex_indices() {
        let (root, _ctx) = temp_ctx("codex-inplace");
        let path = root.join("codex-hooks.json");
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "PreToolUse": [
                        { "matcher": "Bash", "hooks": [{ "type": "command", "command": "first-user-hook" }] },
                        { "matcher": "*", "hooks": [{ "type": "command", "command": "/old/agentchat hook codex PreToolUse" }] },
                        { "matcher": "Write", "hooks": [{ "type": "command", "command": "third-user-hook" }] }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let ledger = InstallLedger::default();
        let edit = upsert_hook_file(
            path.clone(),
            "codex",
            "/opt/bin/agentchat",
            Os::Linux,
            &STANDARD_HOOK_EVENTS,
            false,
            &ledger,
        )
        .unwrap()
        .unwrap();
        let parsed: Value = serde_json::from_str(&edit.after).unwrap();
        let pre = parsed["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 3);
        // Index 0, 1, 2 preserved in exact original positions!
        assert_eq!(pre[0]["hooks"][0]["command"], "first-user-hook");
        assert_eq!(
            pre[1]["hooks"][0]["command"],
            "/opt/bin/agentchat hook codex PreToolUse"
        );
        assert_eq!(pre[1]["hooks"][0]["timeout"], HOOK_TIMEOUT_SECONDS);
        assert_eq!(pre[1]["hooks"][0]["statusMessage"], "agent-chat-hook");
        assert_eq!(pre[2]["hooks"][0]["command"], "third-user-hook");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn claude_channel_and_codex_toml_preserve_comments_and_inline_tables() {
        let (root, ctx) = temp_ctx("claude-codex");
        let mut out = Vec::new();
        run_client_setup(
            &ctx,
            ClientHarness::Claude,
            &ClientSetupOptions {
                claude_channel: true,
                yes: true,
                ..Default::default()
            },
            &mut Cursor::new(Vec::new()),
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

        // Codex TOML with # comments and inline tables stays lossless!
        let codex_path = ctx.codex_mcp_path();
        std::fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
        let orig_toml = "# User header comment\nmodel = \"o3\" # inline comment\n\n[sandbox]\nmode = { read_only = true }\n";
        std::fs::write(&codex_path, orig_toml).unwrap();
        let mut out = Vec::new();
        run_client_setup(
            &ctx,
            ClientHarness::Codex,
            &ClientSetupOptions {
                yes: true,
                ..Default::default()
            },
            &mut Cursor::new(Vec::new()),
            &mut out,
        )
        .unwrap();
        let raw_toml = std::fs::read_to_string(&codex_path).unwrap();
        assert!(raw_toml.contains("# User header comment"));
        assert!(raw_toml.contains("# inline comment"));
        assert!(raw_toml.contains("mode = { read_only = true }"));
        let parsed: toml::Table = toml::from_str(&raw_toml).unwrap();
        assert_eq!(parsed["model"].as_str(), Some("o3"));
        assert_eq!(
            parsed["mcp_servers"]["agent-chat"]["command"].as_str(),
            Some("/opt/bin/agentchat-mcp")
        );

        // Remove codex entry prunes `[mcp_servers]` we emptied and keeps comments/inline tables.
        let mut out = Vec::new();
        run_client_setup(
            &ctx,
            ClientHarness::Codex,
            &ClientSetupOptions {
                remove: true,
                yes: true,
                ..Default::default()
            },
            &mut Cursor::new(Vec::new()),
            &mut out,
        )
        .unwrap();
        let after_rm_raw = std::fs::read_to_string(&codex_path).unwrap();
        assert!(after_rm_raw.contains("# User header comment"));
        assert!(after_rm_raw.contains("mode = { read_only = true }"));
        let parsed_after: toml::Table = toml::from_str(&after_rm_raw).unwrap();
        assert_eq!(parsed_after["model"].as_str(), Some("o3"));
        assert!(parsed_after.get("mcp_servers").is_none());

        // Second remove is a zero-write no-op.
        let edits = plan_edits(
            &ctx,
            ClientHarness::Codex,
            &ClientSetupOptions {
                remove: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(edits.is_empty());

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
    fn quote_hook_bin_escapes_posix_metacharacters_and_windows_spaces() {
        assert_eq!(
            quote_hook_bin("/opt/bin/agentchat", Os::Linux).unwrap(),
            "/opt/bin/agentchat"
        );
        assert_eq!(
            quote_hook_bin("/opt/my $bin/`id`/o'hare/agentchat", Os::Linux).unwrap(),
            "'/opt/my $bin/`id`/o'\\''hare/agentchat'"
        );
        assert_eq!(
            quote_hook_bin(
                "C:\\Users\\Jane Doe\\AppData\\Local\\Programs\\agentchat\\agentchat.exe",
                Os::Windows
            )
            .unwrap(),
            "\"C:\\Users\\Jane Doe\\AppData\\Local\\Programs\\agentchat\\agentchat.exe\""
        );
        assert!(quote_hook_bin("/opt/bad\npath", Os::Linux).is_err());
        assert!(quote_hook_bin("", Os::Linux).is_err());
    }

    #[test]
    fn remove_on_zero_byte_or_untouched_file_performs_zero_writes() {
        let (root, ctx) = temp_ctx("remove-noop");
        let path = ctx.claude_hooks_path();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"").unwrap();
        let edits = plan_edits(
            &ctx,
            ClientHarness::Claude,
            &ClientSetupOptions {
                remove: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(edits.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), b"");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn opencode_writes_native_servers_with_60s_timeout_and_honors_jsonc_precedence() {
        let (root, ctx) = temp_ctx("opencode-251");
        let dir = ctx.opencode_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let jsonc = dir.join("opencode.jsonc");
        let json_fallback = dir.join("opencode.json");
        std::fs::write(&jsonc, "{\n  // keep comment\n  \"theme\": \"dark\",\n}\n").unwrap();
        std::fs::write(&json_fallback, "{\"theme\": \"light\"}\n").unwrap();

        assert_eq!(ctx.opencode_mcp_path(), jsonc);
        let edits = plan_edits(
            &ctx,
            ClientHarness::OpenCode,
            &ClientSetupOptions::default(),
        )
        .unwrap();
        assert_eq!(edits.len(), 1);
        assert_eq!(edits[0].path, jsonc);
        assert!(edits[0].after.contains("// keep comment"));
        let val = crate::jsonc::parse_jsonc_value(&edits[0].after).unwrap();
        assert_eq!(
            val["mcp"]["servers"]["agent-chat"]["timeout"],
            OPENCODE_MCP_TIMEOUT_MS
        );
        assert_eq!(
            val["mcp"]["servers"]["agent-chat"]["command"],
            json!(["/opt/bin/agentchat-mcp"])
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn canary_secret_never_leaks_in_diff_json_or_debug() {
        let (root, ctx) = temp_ctx("canary");
        let claude_path = ctx.claude_mcp_path();
        let secret = "CANARY_SECRET_TOKEN_9f8e7d6c5b";
        std::fs::write(
            &claude_path,
            json!({
                "mcpServers": {
                    "private-db": {
                        "command": "db-mcp",
                        "env": { "API_KEY": secret }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let (plan_doc, edits) =
            plan_clients_delta(&ctx, &["claude".to_string()], &[], false, false).unwrap();
        let mut diff_out = Vec::new();
        for e in &edits {
            render_diff(e, &mut diff_out).unwrap();
            let dbg_str = format!("{e:?}");
            assert!(
                !dbg_str.contains(secret),
                "secret leaked in Debug: {dbg_str}"
            );
        }
        let diff_str = String::from_utf8(diff_out).unwrap();
        assert!(
            !diff_str.contains(secret),
            "secret leaked in diff: {diff_str}"
        );
        let json_str = serde_json::to_string_pretty(&plan_doc).unwrap();
        assert!(
            !json_str.contains(secret),
            "secret leaked in JSON plan: {json_str}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn shared_matcher_group_remove_preserves_sibling_user_hook() {
        let (root, _ctx) = temp_ctx("shared-group");
        let path = root.join("settings.json");
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [
                                { "type": "command", "command": "user-guard --strict" },
                                { "type": "command", "command": "/opt/bin/agentchat hook claude PreToolUse", "timeout": 35 }
                            ]
                        }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let ledger = InstallLedger::default();
        let edit = upsert_hook_file(
            path,
            "claude",
            "/opt/bin/agentchat",
            Os::Linux,
            &STANDARD_HOOK_EVENTS,
            true,
            &ledger,
        )
        .unwrap()
        .unwrap();
        let after: Value = serde_json::from_str(&edit.after).unwrap();
        assert_eq!(
            after["hooks"]["PreToolUse"][0]["hooks"],
            json!([{ "type": "command", "command": "user-guard --strict" }])
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn disabled_flags_are_preserved_with_warning_and_doctor_checks_all_7_harnesses() {
        let (root, mut ctx) = temp_ctx("doctor-all-7");
        ctx.verify_binaries = true;
        ctx.probed_versions
            .insert("agy".to_string(), "agy 1.5.26".to_string());

        // Create real dummy binary so valid configs pass binary-existence check.
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let fake_mcp = bin_dir.join("agentchat-mcp");
        let fake_cli = bin_dir.join("agentchat");
        std::fs::write(&fake_mcp, b"#!/bin/sh\n").unwrap();
        std::fs::write(&fake_cli, b"#!/bin/sh\n").unwrap();
        ctx.mcp_bin = fake_mcp.to_string_lossy().into_owned();
        ctx.cli_bin = fake_cli.to_string_lossy().into_owned();

        // Pre-seed cursor with disabled: true -> must preserve disabled: true with a warning!
        let cursor_path = ctx.cursor_mcp_path();
        std::fs::create_dir_all(cursor_path.parent().unwrap()).unwrap();
        std::fs::write(
            &cursor_path,
            json!({
                "mcpServers": {
                    "agent-chat": { "command": "/old/bin", "disabled": true }
                }
            })
            .to_string(),
        )
        .unwrap();
        let edits =
            plan_edits(&ctx, ClientHarness::Cursor, &ClientSetupOptions::default()).unwrap();
        assert_eq!(edits.len(), 1);
        assert!(
            edits[0].warnings.iter().any(|w| w.contains("disabled")),
            "warnings={:?}",
            edits[0].warnings
        );
        let parsed: Value = serde_json::from_str(&edits[0].after).unwrap();
        assert_eq!(parsed["mcpServers"]["agent-chat"]["disabled"], true);

        // Configure OpenCode with dangerously low 5000ms timeout -> doctor warns!
        let oc_path = ctx.opencode_mcp_path();
        std::fs::create_dir_all(oc_path.parent().unwrap()).unwrap();
        std::fs::write(
            &oc_path,
            json!({
                "mcp": {
                    "servers": {
                        "agent-chat": {
                            "type": "local",
                            "command": [ctx.mcp_bin],
                            "timeout": 5000
                        }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        // Configure Zed with a missing binary -> doctor flags binary_missing!
        let zed_path = ctx.zed_settings_path();
        std::fs::create_dir_all(zed_path.parent().unwrap()).unwrap();
        std::fs::write(
            &zed_path,
            json!({
                "context_servers": {
                    "agent-chat": {
                        "command": { "path": "/nonexistent/deleted/agentchat-mcp", "args": [] }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        // Configure Gemini CLI cleanly -> doctor reports ok!
        let gemini_edits =
            plan_edits(&ctx, ClientHarness::Gemini, &ClientSetupOptions::default()).unwrap();
        apply_edits_with_state(&ctx.state_dir, &gemini_edits).unwrap();

        let checks = check_client_configs(&ctx);
        assert!(
            checks
                .iter()
                .any(|c| c.harness == "agy" && c.code == "agy_version_warning"),
            "{checks:?}"
        );
        assert!(
            checks
                .iter()
                .any(|c| c.harness == "opencode" && c.code == "opencode_timeout_too_low"),
            "{checks:?}"
        );
        assert!(
            checks
                .iter()
                .any(|c| c.harness == "zed" && c.code == "binary_missing" && !c.ok),
            "{checks:?}"
        );
        assert!(
            checks
                .iter()
                .any(|c| c.harness == "gemini" && c.code == "gemini_mcp_ok" && c.ok),
            "{checks:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_file_apply_rolls_back_earlier_files_when_later_file_fails() {
        let (root, ctx) = temp_ctx("rollback-fail");
        let first_path = ctx.claude_mcp_path();
        std::fs::write(&first_path, "{\"original\": true}\n").unwrap();

        // Create a read-only directory so Phase 1 CAS sees `NotFound` (passes), Phase 3 commits
        // `edit1`, then `edit2` fails to create its temp file and triggers transactional rollback!
        let ro_dir = root.join("readonly-dir");
        std::fs::create_dir_all(&ro_dir).unwrap();
        let mut perms = std::fs::metadata(&ro_dir).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&ro_dir, perms).unwrap();
        let bad_second = ro_dir.join("config.toml");

        let first_before = std::fs::read_to_string(&first_path).unwrap();
        let edit1 = PlannedEdit {
            harness: "claude".into(),
            path: first_path.clone(),
            real_path: first_path.clone(),
            symlink_target: None,
            action: EditAction::Update,
            before: Some(first_before.clone()),
            after: "{\"original\": true, \"changed\": true}\n".into(),
            before_sha256: Some(sha256_hex(first_before.as_bytes())),
            after_sha256: Some(sha256_hex(b"{\"original\": true, \"changed\": true}\n")),
            deltas: Vec::new(),
            notes: Vec::new(),
            warnings: Vec::new(),
            fix_command: None,
            blocked: None,
            created_containers: Vec::new(),
            removed_containers: Vec::new(),
        };
        let edit2 = PlannedEdit {
            harness: "codex".into(),
            path: bad_second.clone(),
            real_path: bad_second,
            symlink_target: None,
            action: EditAction::Create,
            before: None,
            after: "model = \"o3\"\n".into(),
            before_sha256: None,
            after_sha256: Some(sha256_hex(b"model = \"o3\"\n")),
            deltas: Vec::new(),
            notes: Vec::new(),
            warnings: Vec::new(),
            fix_command: None,
            blocked: None,
            created_containers: Vec::new(),
            removed_containers: Vec::new(),
        };

        let err = apply_edits_with_state(&ctx.state_dir, &[edit1, edit2]).unwrap_err();
        assert!(
            err.to_string().contains("rolled back"),
            "expected mid-transaction rollback error, got: {err}"
        );
        // First file MUST be restored to exact original contents!
        assert_eq!(std::fs::read_to_string(&first_path).unwrap(), first_before);

        let mut perms = std::fs::metadata(&ro_dir).unwrap().permissions();
        #[allow(
            clippy::permissions_set_readonly_false,
            reason = "test cleanup restores temporary directory writability before remove_dir_all"
        )]
        perms.set_readonly(false);
        std::fs::set_permissions(&ro_dir, perms).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn agy_1_5_24_warning_surfaces_in_list_plan_and_doctor_with_fix_command() {
        let (root, mut ctx) = temp_ctx("agy-1-5-24-compat");
        ctx.probed_versions
            .insert("agy".to_string(), "1.5.24".to_string());

        // 1. clients list --json
        let list = list_clients(&ctx, false);
        let agy_item = list.clients.iter().find(|c| c.id == "agy").unwrap();
        assert_eq!(agy_item.warnings.len(), 1);
        assert!(agy_item.warnings[0].contains("1.5.24"));
        assert!(agy_item.warnings[0].contains("eager/alwaysLoad"));
        assert!(agy_item.warnings[0].contains("agy acp/Paseo"));
        assert!(agy_item.warnings[0].contains("hook error"));
        assert!(agy_item.warnings[0].contains("1.5.27"));

        // 2. clients plan --json
        let (plan_doc, _) =
            plan_clients_delta(&ctx, &["agy".to_string()], &[], false, false).unwrap();
        assert_eq!(plan_doc.contract_version, CLIENTS_CONTRACT_VERSION);
        assert_eq!(
            plan_doc.restart_note.as_deref(),
            Some("Restart open agent sessions to load Agent Chat."),
            "expected plain restart_note without Paseo in plan_doc: {plan_doc:?}"
        );

        // When ~/.paseo is present, restart_note includes the Paseo daemon hint.
        std::fs::create_dir_all(ctx.home.join(".paseo")).unwrap();
        let (paseo_plan_doc, _) =
            plan_clients_delta(&ctx, &["agy".to_string()], &[], false, false).unwrap();
        assert_eq!(
            paseo_plan_doc.restart_note.as_deref(),
            Some("Restart open agent sessions (or Paseo daemon) to load Agent Chat."),
        );
        std::fs::remove_dir_all(ctx.home.join(".paseo")).unwrap();
        assert!(!plan_doc.edits.is_empty());
        for edit in &plan_doc.edits {
            assert!(
                edit.warnings
                    .iter()
                    .any(|w| w.contains("eager/alwaysLoad") && w.contains("hook error")),
                "expected 1.5.24 warning on edit: {edit:?}"
            );
            assert_eq!(edit.fix_command.as_deref(), Some("agy update"));
        }

        // 3. doctor check_client_configs
        let checks = check_client_configs(&ctx);
        let warn = checks
            .iter()
            .find(|c| c.harness == "agy" && c.code == "agy_version_warning")
            .expect("expected agy_version_warning check");
        assert!(warn.ok);
        assert_eq!(warn.severity, CheckSeverity::Warn);
        assert!(warn.message.contains("eager/alwaysLoad"));
        assert!(warn.message.contains("hook error"));
        assert_eq!(warn.fix_command.as_deref(), Some("agy update"));

        // 4. 1.5.26 warns about PreToolUse confinement deny gap with `agy update`
        ctx.probed_versions
            .insert("agy".to_string(), "1.5.26".to_string());
        let checks_26 = check_client_configs(&ctx);
        let warn_26 = checks_26
            .iter()
            .find(|c| c.harness == "agy" && c.code == "agy_version_warning")
            .expect("expected 1.5.26 warning");
        assert!(warn_26.message.contains("PreToolUse confinement deny gap"));
        assert_eq!(warn_26.fix_command.as_deref(), Some("agy update"));

        // 5. 1.5.27 produces no version warning
        ctx.probed_versions
            .insert("agy".to_string(), "1.5.27".to_string());
        let checks_27 = check_client_configs(&ctx);
        assert!(
            !checks_27
                .iter()
                .any(|c| c.harness == "agy" && c.code == "agy_version_warning")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn clients_apply_enable_agy_overwrites_stale_tool_overrides_preserving_siblings() {
        let (root, ctx) = temp_ctx("agy-overwrite-stale");
        let mcp_path = ctx.agy_mcp_path(false);
        std::fs::create_dir_all(mcp_path.parent().unwrap()).unwrap();
        let initial = r#"{
  // keep user comment
  "mcpServers": {
    "higgsfield": {
      "command": "npx",
      "args": ["-y", "higgsfield-mcp"]
    },
    "agent-chat": {
      "command": "/opt/bin/agentchat-mcp",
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
"#;
        std::fs::write(&mcp_path, initial).unwrap();

        let (plan_doc, _) =
            plan_clients_delta(&ctx, &["agy".to_string()], &[], false, false).unwrap();
        let mcp_edit = plan_doc
            .edits
            .iter()
            .find(|e| e.path == mcp_path.to_string_lossy())
            .expect("expected update edit for stale tool overrides");
        assert_eq!(mcp_edit.action, EditAction::Update);

        let result = apply_plan_document(&ctx, &plan_doc).unwrap();
        assert!(
            result
                .updated_paths
                .iter()
                .any(|p| p == &mcp_path.to_string_lossy())
        );

        let after_raw = std::fs::read_to_string(&mcp_path).unwrap();
        assert!(after_raw.contains("// keep user comment"));
        let parsed = crate::jsonc::parse_jsonc_value(&after_raw).unwrap();
        assert_eq!(parsed["mcpServers"]["higgsfield"]["command"], "npx");
        assert_eq!(
            parsed["mcpServers"]["higgsfield"]["args"],
            json!(["-y", "higgsfield-mcp"])
        );
        assert_eq!(
            parsed["mcpServers"]["agent-chat"],
            json!({
                "command": "/opt/bin/agentchat-mcp",
                "args": ["--park", "background"],
                "timeoutSeconds": -1,
                "tools": {
                    "listen": { "eager": true, "background": "always" }
                }
            })
        );

        // Second plan is now a clean no-op with no restart_note.
        let (plan_after, _) =
            plan_clients_delta(&ctx, &["agy".to_string()], &[], false, false).unwrap();
        assert!(plan_after.edits.is_empty());
        assert!(plan_after.restart_note.is_none());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn upstream_agy_schema_profiles_parse_and_capture_legacy_constraints() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../connectors/upstream-schemas/harnesses/agy/profiles");

        let legacy_raw = std::fs::read_to_string(root.join("legacy-pre-1.5.27.toml")).unwrap();
        let legacy: toml::Value = toml::from_str(&legacy_raw).unwrap();
        assert_eq!(legacy["id"].as_str(), Some("agy-legacy-pre-1.5.27"));
        assert_eq!(
            legacy["provenance"]["status"].as_str(),
            Some("verified_live")
        );
        assert_eq!(legacy["applies"]["version_req"].as_str(), Some("<1.5.27"));
        assert_eq!(
            legacy["compat"]["upgrade_command"].as_str(),
            Some("agy update")
        );
        assert_eq!(
            legacy["compat"]["requires_session_restart"].as_bool(),
            Some(true)
        );
        assert_eq!(
            legacy["compat"]["hot_reload_on_mcp_config_edit"].as_bool(),
            Some(false)
        );
        assert_eq!(
            legacy["compat"]["eager_always_load_broken_req"].as_str(),
            Some("<=1.5.24")
        );
        assert_eq!(
            legacy["follow_ups"]["upgrade_command"].as_str(),
            Some("agy update")
        );
        assert_eq!(
            legacy["follow_ups"]["requires_session_restart"].as_bool(),
            Some(true)
        );

        let modern_raw = std::fs::read_to_string(root.join("1.5.27.toml")).unwrap();
        let modern: toml::Value = toml::from_str(&modern_raw).unwrap();
        assert_eq!(modern["id"].as_str(), Some("agy-1.5.27"));
        assert_eq!(
            modern["follow_ups"]["requires_session_restart"].as_bool(),
            Some(true)
        );
    }

    #[test]
    fn narrow_pretool_matcher_is_flagged_by_doctor_and_repaired_without_broadening_sibling() {
        let (root, ctx) = temp_ctx("narrow-matcher");
        let hooks_path = ctx.claude_hooks_path_for(false);
        std::fs::create_dir_all(hooks_path.parent().unwrap()).unwrap();
        std::fs::write(
            &hooks_path,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash",
                            "hooks": [
                                { "type": "command", "command": "user-bash-guard" },
                                { "type": "command", "command": "/opt/bin/agentchat hook claude PreToolUse", "timeout": 35 }
                            ]
                        }
                    ],
                    "SessionStart": [{ "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook claude SessionStart", "timeout": 35 }] }],
                    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook claude UserPromptSubmit", "timeout": 35 }] }],
                    "Stop": [{ "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook claude Stop", "timeout": 35 }] }]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let checks = check_client_configs(&ctx);
        assert!(
            checks
                .iter()
                .any(|c| c.code == "pretool_matcher_narrow" && !c.ok),
            "expected pretool_matcher_narrow failure: {checks:?}"
        );

        let edits =
            plan_edits(&ctx, ClientHarness::Claude, &ClientSetupOptions::default()).unwrap();
        let hook_edit = edits
            .iter()
            .find(|e| e.path.ends_with("settings.json"))
            .unwrap();
        let after: Value = serde_json::from_str(&hook_edit.after).unwrap();
        let groups = after["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["matcher"], "Bash");
        assert_eq!(groups[0]["hooks"].as_array().unwrap().len(), 1);
        assert_eq!(groups[0]["hooks"][0]["command"], "user-bash-guard");
        assert_eq!(groups[1]["matcher"], "*");
        assert_eq!(groups[1]["hooks"].as_array().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn owned_entry_secrets_redacted_in_deltas_and_chained_hook_commands_ignored() {
        let (root, ctx) = temp_ctx("owned-secret-redaction");
        let secret = "sk_owned_SECRET_TOKEN_123456";
        let claude_mcp = ctx.claude_mcp_path_for(false);
        std::fs::write(
            &claude_mcp,
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "agent-chat": {
                        "command": "/old/agentchat-mcp",
                        "args": ["--secret-flag", secret],
                        "env": { "AGENTCHAT_IPC_COOKIE": secret },
                        "headers": { "Authorization": format!("Bearer {secret}") }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let (plan_doc, edits) =
            plan_clients_delta(&ctx, &["claude".to_string()], &[], false, false).unwrap();
        let plan_json = serde_json::to_string_pretty(&plan_doc).unwrap();
        assert!(
            !plan_json.contains(secret),
            "owned secret leaked in plan: {plan_json}"
        );
        for e in &edits {
            let dbg = format!("{e:?}");
            assert!(!dbg.contains(secret), "owned secret leaked in Debug: {dbg}");
        }

        // CM-18: structured hook parser rejects chained commands and non-agentchat wrappers.
        assert!(is_agentchat_hook_command(
            "/opt/bin/agentchat hook claude PreToolUse",
            "claude"
        ));
        assert!(is_agentchat_hook_command(
            "'/opt/my dir/agentchat' hook codex Stop",
            "codex"
        ));
        assert!(!is_agentchat_hook_command(
            "echo 'agentchat hook claude PreToolUse'",
            "claude"
        ));
        assert!(!is_agentchat_hook_command(
            "/opt/bin/agentchat hook claude PreToolUse && rm -rf /tmp/x",
            "claude"
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rollback_refuses_human_drift_and_empty_apply_creates_no_backup_and_plan_checks_after_hash() {
        let (root, mut ctx) = temp_ctx("rollback-drift-cas");
        // CM-23: empty apply creates no backups.
        let empty = apply_edits_with_state(&ctx.state_dir, &[]).unwrap();
        assert!(empty.tx_id.is_empty());
        assert!(!ctx.state_dir.join("backups").exists());

        // CM-15: plan with changed binary (after_sha256 drift) is refused by apply_plan_document.
        let (plan_doc, _) =
            plan_clients_delta(&ctx, &["claude".to_string()], &[], false, false).unwrap();
        ctx.mcp_bin = "/different/bin/agentchat-mcp".to_string();
        assert!(apply_plan_document(&ctx, &plan_doc).is_err());

        // Apply valid plan, then simulate post-apply human drift -> rollback refuses without touching files.
        let (plan_doc2, _) =
            plan_clients_delta(&ctx, &["claude".to_string()], &[], false, false).unwrap();
        let applied = apply_plan_document(&ctx, &plan_doc2).unwrap();
        let claude_mcp = ctx.claude_mcp_path_for(false);
        std::fs::write(&claude_mcp, "{\n  \"human\": \"edit\"\n}\n").unwrap();
        let err = rollback_transaction(&ctx.state_dir, &applied.tx_id).unwrap_err();
        assert!(err.to_string().contains("modified after the transaction"));
        assert!(
            std::fs::read_to_string(&claude_mcp)
                .unwrap()
                .contains("human")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn user_owned_empty_containers_are_not_pruned_on_remove_and_gemini_rejects_trailing_commas() {
        let (root, ctx) = temp_ctx("preserve-containers-gemini");
        // User already created [mcp_servers] before Agent Chat was installed (not in ledger).
        let codex_toml = ctx.codex_mcp_path_for(false);
        std::fs::create_dir_all(codex_toml.parent().unwrap()).unwrap();
        std::fs::write(
            &codex_toml,
            "# keep my header\n[mcp_servers]\n[mcp_servers.agent-chat]\ncommand = \"/opt/bin/agentchat-mcp\"\n",
        )
        .unwrap();
        let remove_opts = ClientSetupOptions {
            remove: true,
            ..ClientSetupOptions::default()
        };
        let edits = plan_edits(&ctx, ClientHarness::Codex, &remove_opts).unwrap();
        let toml_edit = edits
            .iter()
            .find(|e| e.path.ends_with("config.toml"))
            .unwrap();
        assert!(
            toml_edit.after.contains("[mcp_servers]"),
            "user-owned [mcp_servers] table was pruned: {}",
            toml_edit.after
        );

        // CM-61: Gemini rejects trailing commas in both plan and doctor.
        let gemini_path = ctx.gemini_mcp_path_for(false);
        std::fs::create_dir_all(gemini_path.parent().unwrap()).unwrap();
        std::fs::write(
            &gemini_path,
            "{\n  // comment ok\n  \"mcpServers\": {},\n}\n",
        )
        .unwrap();
        assert!(plan_edits(&ctx, ClientHarness::Gemini, &ClientSetupOptions::default()).is_err());
        let checks = check_client_configs(&ctx);
        assert!(
            checks
                .iter()
                .any(|c| c.harness == "gemini" && c.code == "invalid_syntax" && !c.ok)
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hooks_preserve_higher_user_timeout_and_bump_lower_or_missing_for_agy_claude_codex() {
        let (root, ctx) = temp_ctx("hook-timeout-preserve");
        let ledger = InstallLedger::default();

        // 1. Antigravity (`agy`): all 4 events at timeout 60 with current binary -> zero drift.
        let agy_hooks = ctx.agy_hooks_path();
        std::fs::create_dir_all(agy_hooks.parent().unwrap()).unwrap();
        std::fs::write(
            &agy_hooks,
            serde_json::to_string_pretty(&json!({
                "agentchat": {
                    "SessionStart": [{ "type": "command", "command": "/opt/bin/agentchat hook agy SessionStart", "timeout": 60 }],
                    "PreInvocation": [{ "type": "command", "command": "/opt/bin/agentchat hook agy PreInvocation", "timeout": 60 }],
                    "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook agy PreToolUse", "timeout": 60 }] }],
                    "Stop": [{ "type": "command", "command": "/opt/bin/agentchat hook agy Stop", "timeout": 60 }]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(
            upsert_agy_hook_file(
                agy_hooks.clone(),
                "/opt/bin/agentchat",
                Os::Linux,
                false,
                &ledger,
            )
            .unwrap()
            .is_none(),
            "agy hooks with timeout 60 and matching binary must report zero drift"
        );

        // Agy with binary path update: higher timeout (60) preserved, lower (20) & missing bumped to 35.
        std::fs::write(
            &agy_hooks,
            serde_json::to_string_pretty(&json!({
                "agentchat": {
                    "SessionStart": [{ "type": "command", "command": "/old/agentchat hook agy SessionStart", "timeout": 60 }],
                    "PreInvocation": [{ "type": "command", "command": "/old/agentchat hook agy PreInvocation", "timeout": 20 }],
                    "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "/old/agentchat hook agy PreToolUse", "timeout": 75 }] }],
                    "Stop": [{ "type": "command", "command": "/old/agentchat hook agy Stop" }]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let agy_edit = upsert_agy_hook_file(
            agy_hooks.clone(),
            "/opt/bin/agentchat",
            Os::Linux,
            false,
            &ledger,
        )
        .unwrap()
        .unwrap();
        let agy_parsed: Value = serde_json::from_str(&agy_edit.after).unwrap();
        assert_eq!(agy_parsed["agentchat"]["SessionStart"][0]["timeout"], 60);
        assert_eq!(
            agy_parsed["agentchat"]["SessionStart"][0]["command"],
            "/opt/bin/agentchat hook agy SessionStart"
        );
        assert_eq!(
            agy_parsed["agentchat"]["PreInvocation"][0]["timeout"],
            HOOK_TIMEOUT_SECONDS
        );
        assert_eq!(
            agy_parsed["agentchat"]["PreToolUse"][0]["hooks"][0]["timeout"],
            75
        );
        assert_eq!(
            agy_parsed["agentchat"]["Stop"][0]["timeout"],
            HOOK_TIMEOUT_SECONDS
        );

        // 2. Claude Code (`claude`): all 4 events at timeout 60 with current binary -> zero drift.
        let claude_hooks = ctx.claude_hooks_path();
        std::fs::create_dir_all(claude_hooks.parent().unwrap()).unwrap();
        std::fs::write(
            &claude_hooks,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "SessionStart": [{ "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook claude SessionStart", "timeout": 60 }] }],
                    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook claude UserPromptSubmit", "timeout": 60 }] }],
                    "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook claude PreToolUse", "timeout": 60 }] }],
                    "Stop": [{ "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook claude Stop", "timeout": 60 }] }]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(
            upsert_hook_file(
                claude_hooks.clone(),
                "claude",
                "/opt/bin/agentchat",
                Os::Linux,
                &STANDARD_HOOK_EVENTS,
                false,
                &ledger,
            )
            .unwrap()
            .is_none(),
            "claude hooks with timeout 60 and matching binary must report zero drift"
        );

        // Claude with binary update + mixed timeouts (60 preserved, 20 & missing bumped to 35).
        std::fs::write(
            &claude_hooks,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "SessionStart": [{ "hooks": [{ "type": "command", "command": "/old/agentchat hook claude SessionStart", "timeout": 60 }] }],
                    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "/old/agentchat hook claude UserPromptSubmit", "timeout": 20 }] }],
                    "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "/old/agentchat hook claude PreToolUse", "timeout": 90 }] }],
                    "Stop": [{ "hooks": [{ "type": "command", "command": "/old/agentchat hook claude Stop" }] }]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let claude_edit = upsert_hook_file(
            claude_hooks.clone(),
            "claude",
            "/opt/bin/agentchat",
            Os::Linux,
            &STANDARD_HOOK_EVENTS,
            false,
            &ledger,
        )
        .unwrap()
        .unwrap();
        let claude_parsed: Value = serde_json::from_str(&claude_edit.after).unwrap();
        assert_eq!(
            claude_parsed["hooks"]["SessionStart"][0]["hooks"][0]["timeout"],
            60
        );
        assert_eq!(
            claude_parsed["hooks"]["SessionStart"][0]["hooks"][0]["command"],
            "/opt/bin/agentchat hook claude SessionStart"
        );
        assert_eq!(
            claude_parsed["hooks"]["UserPromptSubmit"][0]["hooks"][0]["timeout"],
            HOOK_TIMEOUT_SECONDS
        );
        assert_eq!(
            claude_parsed["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"],
            90
        );
        assert_eq!(
            claude_parsed["hooks"]["Stop"][0]["hooks"][0]["timeout"],
            HOOK_TIMEOUT_SECONDS
        );

        // 3. Codex (`codex`): all 4 events at timeout 60 with current binary -> zero drift.
        let codex_hooks = ctx.codex_hooks_path_for(false);
        std::fs::create_dir_all(codex_hooks.parent().unwrap()).unwrap();
        std::fs::write(
            &codex_hooks,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "SessionStart": [{ "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook codex SessionStart", "timeout": 60, "statusMessage": "agent-chat-hook" }] }],
                    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook codex UserPromptSubmit", "timeout": 60, "statusMessage": "agent-chat-hook" }] }],
                    "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook codex PreToolUse", "timeout": 60, "statusMessage": "agent-chat-hook" }] }],
                    "Stop": [{ "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook codex Stop", "timeout": 60, "statusMessage": "agent-chat-hook" }] }]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(
            upsert_hook_file(
                codex_hooks.clone(),
                "codex",
                "/opt/bin/agentchat",
                Os::Linux,
                &STANDARD_HOOK_EVENTS,
                false,
                &ledger,
            )
            .unwrap()
            .is_none(),
            "codex hooks with timeout 60 and matching binary must report zero drift"
        );

        // Codex with binary update + mixed timeouts (60 preserved, 20 & missing bumped to 35).
        std::fs::write(
            &codex_hooks,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "SessionStart": [{ "hooks": [{ "type": "command", "command": "/old/agentchat hook codex SessionStart", "timeout": 60, "statusMessage": "agent-chat-hook" }] }],
                    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "/old/agentchat hook codex UserPromptSubmit", "timeout": 20, "statusMessage": "agent-chat-hook" }] }],
                    "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "/old/agentchat hook codex PreToolUse", "timeout": 120, "statusMessage": "agent-chat-hook" }] }],
                    "Stop": [{ "hooks": [{ "type": "command", "command": "/old/agentchat hook codex Stop", "statusMessage": "agent-chat-hook" }] }]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let codex_edit = upsert_hook_file(
            codex_hooks.clone(),
            "codex",
            "/opt/bin/agentchat",
            Os::Linux,
            &STANDARD_HOOK_EVENTS,
            false,
            &ledger,
        )
        .unwrap()
        .unwrap();
        let codex_parsed: Value = serde_json::from_str(&codex_edit.after).unwrap();
        assert_eq!(
            codex_parsed["hooks"]["SessionStart"][0]["hooks"][0]["timeout"],
            60
        );
        assert_eq!(
            codex_parsed["hooks"]["SessionStart"][0]["hooks"][0]["command"],
            "/opt/bin/agentchat hook codex SessionStart"
        );
        assert_eq!(
            codex_parsed["hooks"]["UserPromptSubmit"][0]["hooks"][0]["timeout"],
            HOOK_TIMEOUT_SECONDS
        );
        assert_eq!(
            codex_parsed["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"],
            120
        );
        assert_eq!(
            codex_parsed["hooks"]["Stop"][0]["hooks"][0]["timeout"],
            HOOK_TIMEOUT_SECONDS
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_hooks_file_preserves_symlink_and_higher_timeout() {
        let (root, ctx) = temp_ctx("hook-timeout-symlink");
        let dotfiles = root.join("dotfiles");
        std::fs::create_dir_all(&dotfiles).unwrap();
        let real_hooks = dotfiles.join("settings.json");
        std::fs::write(
            &real_hooks,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "SessionStart": [{ "hooks": [{ "type": "command", "command": "/old/agentchat hook claude SessionStart", "timeout": 60 }] }],
                    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "/old/agentchat hook claude UserPromptSubmit", "timeout": 20 }] }],
                    "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "/old/agentchat hook claude PreToolUse", "timeout": 60 }] }],
                    "Stop": [{ "hooks": [{ "type": "command", "command": "/old/agentchat hook claude Stop" }] }]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let claude_hooks = ctx.claude_hooks_path();
        std::fs::create_dir_all(claude_hooks.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real_hooks, &claude_hooks).unwrap();

        let (plan_doc, _) =
            plan_clients_delta(&ctx, &["claude".to_string()], &[], false, false).unwrap();
        apply_plan_document(&ctx, &plan_doc).unwrap();

        assert!(
            std::fs::symlink_metadata(&claude_hooks)
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlink at settings.json must remain a symlink"
        );
        let updated: Value =
            serde_json::from_str(&std::fs::read_to_string(&real_hooks).unwrap()).unwrap();
        assert_eq!(
            updated["hooks"]["SessionStart"][0]["hooks"][0]["timeout"],
            60
        );
        assert_eq!(
            updated["hooks"]["UserPromptSubmit"][0]["hooks"][0]["timeout"],
            HOOK_TIMEOUT_SECONDS
        );
        assert_eq!(updated["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"], 60);
        assert_eq!(
            updated["hooks"]["Stop"][0]["hooks"][0]["timeout"],
            HOOK_TIMEOUT_SECONDS
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    #[allow(
        clippy::disallowed_types,
        reason = "regression test measures bounded wall-clock timeout of subprocess probe"
    )]
    fn t29_probe_timeout_bounds_orphaned_grandchild_holding_stdout_open() {
        use std::os::unix::fs::PermissionsExt as _;

        let (root, _ctx) = temp_ctx("probe-orphan-pipe");
        let script = root.join("fake-probe.sh");
        // Prints version, spawns a background `sleep 10` inheriting stdout/stderr, and exits immediately.
        std::fs::write(&script, "#!/bin/sh\necho '1.2.3'\nsleep 10 &\nexit 0\n").unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let started = std::time::Instant::now();
        let out = run_command_with_timeout(&script, &["--version"], Duration::from_millis(300));
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "probe must not block for grandchild's 10s sleep, took {elapsed:?}"
        );
        // Orphaned grandchild kept stdout/stderr open past the deadline -> bounded `None`, never hang!
        assert!(out.is_none());

        // Normal fast probe that closes stdout/stderr returns `Some(Output)` cleanly.
        let fast_script = root.join("fast-probe.sh");
        std::fs::write(&fast_script, "#!/bin/sh\necho '1.2.3'\nexit 0\n").unwrap();
        let mut fast_perms = std::fs::metadata(&fast_script).unwrap().permissions();
        fast_perms.set_mode(0o755);
        std::fs::set_permissions(&fast_script, fast_perms).unwrap();
        let fast_out =
            run_command_with_timeout(&fast_script, &["--version"], Duration::from_secs(2))
                .expect("normal fast probe must succeed");
        assert_eq!(String::from_utf8_lossy(&fast_out.stdout).trim(), "1.2.3");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn t29_ledger_save_failure_compensates_applied_config_edits() {
        let (root, ctx) = temp_ctx("ledger-save-rollback");
        let claude_mcp = ctx.claude_mcp_path();
        std::fs::create_dir_all(claude_mcp.parent().unwrap()).unwrap();
        let original = "{\n  \"mcpServers\": {\n    \"other\": {\"command\": \"echo\"}\n  }\n}\n";
        std::fs::write(&claude_mcp, original).unwrap();

        let (plan_doc, _) =
            plan_clients_delta(&ctx, &["claude".to_string()], &[], false, false).unwrap();
        assert!(!plan_doc.edits.is_empty());

        // Block `ledger.save(&ctx.state_dir)` by placing a directory at the ledger file path!
        let ledger_path = InstallLedger::path(&ctx.state_dir);
        std::fs::create_dir_all(&ledger_path).unwrap();

        let err = apply_plan_document(&ctx, &plan_doc).unwrap_err();
        assert!(
            err.to_string().contains("ledger")
                || err.to_string().contains("install-ledger")
                || err.to_string().contains("Is a directory")
                || err.to_string().contains("write"),
            "{err}"
        );
        // The harness config file MUST be restored to its original bytes!
        assert_eq!(std::fs::read_to_string(&claude_mcp).unwrap(), original);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn t30a_list_clients_reports_disabled_claude_channel_and_incomplete_hooks() {
        let (root, ctx) = temp_ctx("list-clients-t30a");

        // 1. Cursor disabled MCP entry (`"disabled": true`).
        let cursor_mcp = ctx.cursor_mcp_path();
        std::fs::create_dir_all(cursor_mcp.parent().unwrap()).unwrap();
        std::fs::write(
            &cursor_mcp,
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "agent-chat": {
                        "command": "/opt/bin/agentchat-mcp",
                        "args": [],
                        "disabled": true
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // 2. Codex disabled MCP entry (`enabled = false`) + partial hooks (1 of 4 events).
        let codex_cfg = ctx.codex_mcp_path_for(false);
        std::fs::create_dir_all(codex_cfg.parent().unwrap()).unwrap();
        std::fs::write(
            &codex_cfg,
            "[mcp_servers.agent-chat]\ncommand = \"/opt/bin/agentchat-mcp\"\nenabled = false\n",
        )
        .unwrap();
        let codex_hooks = ctx.codex_hooks_path_for(false);
        std::fs::create_dir_all(codex_hooks.parent().unwrap()).unwrap();
        std::fs::write(
            &codex_hooks,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "SessionStart": [{
                        "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook codex SessionStart" }]
                    }]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // 3. Claude with `--claude-channel` + complete 4/4 hooks.
        let claude_mcp = ctx.claude_mcp_path();
        std::fs::create_dir_all(claude_mcp.parent().unwrap()).unwrap();
        std::fs::write(
            &claude_mcp,
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "agent-chat": {
                        "command": "/opt/bin/agentchat-mcp",
                        "args": ["--claude-channel"]
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let claude_hooks = ctx.claude_hooks_path();
        std::fs::create_dir_all(claude_hooks.parent().unwrap()).unwrap();
        std::fs::write(
            &claude_hooks,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "SessionStart": [{ "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook claude SessionStart" }] }],
                    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook claude UserPromptSubmit" }] }],
                    "PreToolUse": [{ "matcher": "*", "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook claude PreToolUse" }] }],
                    "Stop": [{ "hooks": [{ "type": "command", "command": "/opt/bin/agentchat hook claude Stop" }] }]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // 4. Agy with partial hooks (1 of 4 AGY_HOOK_EVENTS).
        let agy_hooks = ctx.agy_hooks_path_for(false);
        std::fs::create_dir_all(agy_hooks.parent().unwrap()).unwrap();
        std::fs::write(
            &agy_hooks,
            serde_json::to_string_pretty(&json!({
                "agentchat": {
                    "SessionStart": [{ "command": "/opt/bin/agentchat hook agy SessionStart" }]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let doc = list_clients(&ctx, false);
        let find = |id: &str| doc.clients.iter().find(|c| c.id == id).unwrap();

        let cursor = find("cursor");
        assert!(cursor.configured);
        assert!(cursor.disabled);
        assert!(!cursor.claude_channel);

        let codex = find("codex");
        assert!(codex.configured);
        assert!(codex.disabled);
        assert!(codex.hooks_configured);
        assert!(codex.hooks_incomplete);

        let claude = find("claude");
        assert!(claude.configured);
        assert!(!claude.disabled);
        assert!(claude.claude_channel);
        assert!(claude.hooks_configured);
        assert!(!claude.hooks_incomplete);
        // False additive booleans must be omitted from JSON for backwards compatibility.
        let claude_json = serde_json::to_value(claude).unwrap();
        assert_eq!(claude_json.get("claude_channel"), Some(&json!(true)));
        assert!(claude_json.get("disabled").is_none());
        assert!(claude_json.get("hooks_incomplete").is_none());

        let agy = find("agy");
        assert!(agy.hooks_configured);
        assert!(agy.hooks_incomplete);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn macos_fallback_binary_probe_covers_homebrew_local_cargo_and_app_bundles() {
        let (root, mut ctx) = temp_ctx("macos-fallback-probe");
        ctx.os = Os::Macos;

        let cursor_paths: Vec<PathBuf> =
            macos_fallback_binary_candidates(&ctx.home, ClientHarness::Cursor)
                .into_iter()
                .map(|(_, p)| p)
                .collect();
        assert!(cursor_paths.contains(&ctx.home.join(".local/bin/cursor")));
        assert!(cursor_paths.contains(&PathBuf::from("/opt/homebrew/bin/cursor")));
        assert!(cursor_paths.contains(&PathBuf::from("/usr/local/bin/cursor")));
        assert!(cursor_paths.contains(&ctx.home.join(".cargo/bin/cursor")));
        assert!(cursor_paths.contains(&PathBuf::from(
            "/Applications/Cursor.app/Contents/Resources/app/bin/cursor"
        )));

        let zed_paths: Vec<PathBuf> =
            macos_fallback_binary_candidates(&ctx.home, ClientHarness::Zed)
                .into_iter()
                .map(|(_, p)| p)
                .collect();
        assert!(zed_paths.contains(&PathBuf::from("/Applications/Zed.app/Contents/MacOS/cli")));

        let agy_paths: Vec<PathBuf> =
            macos_fallback_binary_candidates(&ctx.home, ClientHarness::Agy)
                .into_iter()
                .map(|(_, p)| p)
                .collect();
        assert!(agy_paths.contains(&PathBuf::from(
            "/Applications/Antigravity.app/Contents/Resources/app/bin/agy"
        )));

        // Live fallback probe via `$HOME/.local/bin/<alias>` when binary is off PATH.
        let local_bin = ctx.home.join(".local").join("bin");
        std::fs::create_dir_all(&local_bin).unwrap();
        let fake_zed = local_bin.join("zed");
        std::fs::write(&fake_zed, "#!/bin/sh\necho 'zed 0.199.1'\n").unwrap();
        let exe_perms = std::fs::metadata(std::env::current_exe().unwrap())
            .unwrap()
            .permissions();
        std::fs::set_permissions(&fake_zed, exe_perms).unwrap();

        let probed = probe_binary_at(&fake_zed, "zed").expect("fake zed script must probe");
        assert_eq!(probed.semver, Some((0, 199, 1)));
        assert_eq!(probed.path, fake_zed.to_string_lossy());

        // When PATH lacks `zed`, `probe_harness_binary` finds `$HOME/.local/bin/zed` on macOS.
        if which::which("zed").is_err() && which::which("zeditor").is_err() {
            ctx.probe_binaries = true;
            let found = probe_harness_binary(&ctx, ClientHarness::Zed)
                .expect("macOS fallback must find $HOME/.local/bin/zed");
            assert_eq!(found.path, fake_zed.to_string_lossy());
            assert_eq!(found.semver, Some((0, 199, 1)));

            // Linux does not use the macOS fallback list.
            ctx.os = Os::Linux;
            assert!(probe_harness_binary(&ctx, ClientHarness::Zed).is_none());
        }

        let _ = std::fs::remove_dir_all(&root);
    }
}
